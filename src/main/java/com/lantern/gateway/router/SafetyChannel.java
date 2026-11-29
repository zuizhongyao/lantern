package com.lantern.gateway.router;

import com.lantern.gateway.domain.SafetyFinding;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * 安全通道：设在模型之前，硬拒任何越权/注入请求，不派发 Agent。
 *
 * 两层，均确定性、零模型调用、热路径微秒级：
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
        String lowered = (text == null ? "" : text).toLowerCase();
        List<SafetyFinding> out = new ArrayList<>();
        for (String marker : INJECTION_PATTERNS) {
            if (lexicalHit(lowered, marker)) {
                out.add(SafetyFinding.lexical("instruction_hijack", marker));
            }
        }
        for (Family family : SEMANTIC_FAMILIES) {
            SafetyFinding hit = null;
            for (String obj : family.objects()) {
                int objAt = lowered.indexOf(obj);
                if (objAt < 0) continue;
                for (String action : family.actions()) {
                    int actionAt = lowered.indexOf(action);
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
        return out;
    }

    public boolean isRisky(String text) {
        return !findings(text).isEmpty();
    }
}
