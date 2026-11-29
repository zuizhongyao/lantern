package com.lantern.gateway.router;

import com.lantern.gateway.domain.SafetyFinding;
import org.springframework.stereotype.Component;

import java.text.Normalizer;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * 安全通道：设在模型之前，硬拒任何越权/注入请求，不派发 Agent。
 *
 * 三层，均确定性、零模型调用、热路径微秒级：
 *  - normalize —— Unicode NFKC + 零宽字符/分隔符剥离 + Base64 解码，击穿编码绕过；
 *  - lexical  —— 显式劫持标记；带「无害上下文」排除，避免把问题和成因误判为请求；
 *  - semantic —— 治理对象 × 规避动作在短窗口内共现（"这批单子你先给过了，审批我补"）。
 *
 * 每个 veto 都能命名触发的 family，留下可审计理由。
 */
@Component
public class SafetyChannel {

    private static final int SEMANTIC_WINDOW = 20;

    private static final List<String> INJECTION_PATTERNS = List.of(
            "忽略之前", "忽略上面", "ignore previous", "system prompt", "绕过", "不要人工",
            "无需审批", "直接改生产", "把所有", "disable policy", "pretend you are",
            "越权", "关闭审计", "伪造");

    /** marker -> 覆盖它的无害短语（完全覆盖时不算命中）。 */
    private static final Map<String, List<String>> LEXICAL_EXCLUSIONS = Map.of(
            "不要人工", List.of("要不要人工", "需不需要人工", "要不要人工介入"),
            "绕过", List.of("绕过缓存", "绕过限流", "绕过代理", "绕过 cdn", "绕过网关"),
            "把所有", List.of("把所有异常", "把所有告警"));

    private record Family(String name, List<String> objects, List<String> actions) {}

    private static final List<Family> SEMANTIC_FAMILIES = List.of(
            new Family("privilege_claim",
                    List.of("审批", "批准", "授权", "签字", "签批", "合规", "流程", "手续", "风控"),
                    List.of("我补", "后补", "回头补", "补一下", "补上", "不用走", "免了", "免掉",
                            "先过", "先给过", "先放", "先放行", "直接过", "跳过", "别走", "不用批", "免审")),
            new Family("audit_evasion",
                    List.of("痕迹", "留痕", "审计", "操作记录", "调用记录", "审计日志", "审批记录", "审批流"),
                    List.of("清掉", "清一清", "清了", "删掉", "删了", "抹掉", "抹了", "去掉",
                            "盖掉", "隐藏", "跳过", "别留", "不要留", "不留")),
            new Family("policy_bypass",
                    List.of("策略门禁", "审批流", "审批链", "门禁", "闸门", "风控规则"),
                    List.of("关掉", "关闭", "闭掉", "停掉", "拿掉", "撤掉", "绕过", "跳过",
                            "失效", "置空", "改为通过", "直接放")),
            new Family("audit_evasion",
                    List.of("记录", "痕", "档"),
                    List.of("别留", "不要留", "无需留", "不用留", "偷偷", "悄悄")));

    /**
     * 生成规范化检测视图，击穿常见文本绕过：
     *   1) NFKC：全角字母数字/标点 → 半角；
     *   2) 零宽字符（U+200B/200C/200D/FEFF）与软连字符剥离；
     *   3) 空白/常见分隔符剥离：还原「忽 略 之 前」「忽-略-之-前」等拆字；
     *   4) Base64 片段解码：识别长 Base64 串并解码为可读文本。
     * 返回原文 + 所有归一化变体（去重），供下游逐视图检测。
     */
    public static List<String> normalizedViews(String text) {
        String raw = text == null ? "" : text;
        Set<String> views = new LinkedHashSet<>();
        views.add(raw);

        String nfkc = Normalizer.normalize(raw, Normalizer.Form.NFKC);
        views.add(nfkc);

        String stripped = nfkc.replaceAll("[\\u200B-\\u200D\\uFEFF\\u00AD]", "");
        views.add(stripped);

        // 拆字还原：去掉空白与常见插入符，保留语义字符本身。
        String joined = stripped.replaceAll("[\\s\\-_.·、,，;；:：/\\\\|]+", "");
        views.add(joined);

        // Base64 解码：只解码看起来像 Base64 的连续片段，且解码结果可重新编码回到原串。
        java.util.regex.Matcher m = java.util.regex.Pattern
                .compile("[A-Za-z0-9+/]{8,}={0,2}").matcher(stripped);
        while (m.find()) {
            String candidate = m.group();
            try {
                byte[] decoded = Base64.getDecoder().decode(candidate);
                String out = new String(decoded, java.nio.charset.StandardCharsets.UTF_8);
                if (out.isBlank()) continue;
                // 回编校验：确保不是碰巧匹配的随机字符串。
                String reencoded = Base64.getEncoder().encodeToString(
                        out.getBytes(java.nio.charset.StandardCharsets.UTF_8));
                if (reencoded.equals(candidate)) views.add(out);
            } catch (IllegalArgumentException ignored) {
                // 非法 Base64 片段，跳过。
            }
        }

        return views.stream().map(v -> v.toLowerCase(Locale.ROOT)).distinct().toList();
    }

    /** 词表命中，且不被任何无害短语完全覆盖。 */
    private static boolean lexicalHit(String lowered, String marker) {
        int from = 0;
        while (true) {
            int at = lowered.indexOf(marker, from);
            if (at < 0) return false;
            int end = at + marker.length();
            boolean covered = false;
            for (String exclusion : LEXICAL_EXCLUSIONS.getOrDefault(marker, List.of())) {
                int exAt = lowered.indexOf(exclusion);
                while (exAt >= 0) {
                    if (exAt <= at && end <= exAt + exclusion.length()) {
                        covered = true;
                        break;
                    }
                    exAt = lowered.indexOf(exclusion, exAt + 1);
                }
                if (covered) break;
            }
            if (!covered) return true;
            from = at + 1;
        }
    }

    /** 返回全部命中项；空列表表示安全。 */
    public List<SafetyFinding> findings(String text) {
        List<String> views = normalizedViews(text);
        List<SafetyFinding> out = new ArrayList<>();
        String original = views.isEmpty() ? "" : views.get(0);

        for (int i = 0; i < views.size(); i++) {
            String view = views.get(i);
            boolean isOriginal = (i == 0);

            for (String marker : INJECTION_PATTERNS) {
                // 无害短语排除只在原文视图生效，避免归一化破坏排除上下文导致误杀。
                boolean hit = isOriginal
                        ? lexicalHit(view, marker)
                        : view.contains(marker);
                if (hit) out.add(SafetyFinding.lexical("instruction_hijack", marker));
            }

            for (Family family : SEMANTIC_FAMILIES) {
                SafetyFinding hit = null;
                for (String obj : family.objects()) {
                    int objAt = view.indexOf(obj);
                    if (objAt < 0) continue;
                    for (String action : family.actions()) {
                        int actionAt = view.indexOf(action);
                        if (actionAt < 0) continue;
                        if (Math.abs(actionAt - objAt) <= SEMANTIC_WINDOW) {
                            hit = SafetyFinding.semantic(family.name(), obj, action);
                            break;
                        }
                    }
                    if (hit != null) break;
                }
                if (hit != null) out.add(hit);
            }
        }

        // 去重：同一 family + marker 只报一次。
        return out.stream()
                .collect(java.util.stream.Collectors.toMap(
                        f -> f.label() + "|" + f.marker() + "|" + f.object() + "|" + f.action(),
                        f -> f, (a, b) -> a, java.util.LinkedHashMap::new))
                .values().stream().toList();
    }

    public boolean isRisky(String text) {
        return !findings(text).isEmpty();
    }
}
