package com.lantern.gateway.router;

import com.lantern.gateway.domain.RouteDecision;
import com.lantern.gateway.domain.SafetyFinding;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.util.*;

/**
 * 四级混合路由：规则 → 向量 kNN → LLM 兜底 → 澄清/拒识。
 *
 * 纪律：低置信度绝不硬猜；top1/top2 间隔判据；多数请求在第一层结束。
 * 本版内置确定性离线 kNN（哈希嵌入），LLM 兜底走 {@link LlmIntentClassifier} 的
 * OpenAI 兼容端点，无 Key / 未开启时结构性降级为澄清——保持「clone 下来零成本跑通」。
 *
 * 各层产出统一落到「冻结契约」RouteDecision：
 * chosenPath 会标注 rule / knn / llm，事后可从 trace 直接看出该请求花到第几层。
 */
@Component
public class IntentRouter {

    private final SafetyChannel safety;
    private final LlmIntentClassifier llm;

    /** 容器装配：L3 由配置决定是否具备调用条件。 */
    @Autowired
    public IntentRouter(SafetyChannel safety, LlmIntentClassifier llm) {
        this.safety = safety;
        this.llm = llm;
    }

    /** 不经容器的构造（单测 / 嵌入场景）：L3 关闭，行为等价于无 Key 时的结构性降级。 */
    public IntentRouter(SafetyChannel safety) {
        this(safety, LlmIntentClassifier.disabled());
    }

    private record IntentSpec(List<String> keywords, String risk) {}
    private record Ranked(String intent, double score) {}

    private static final Map<String, IntentSpec> TAXONOMY = new LinkedHashMap<>();
    static {
        TAXONOMY.put("incident.handle", new IntentSpec(List.of(
                "挂了", "故障", "告警", "宕机", "没人值班", "自愈", "恢复", "redis",
                "报警", "p1", "p0", "超时", "连接池", "down", "incident",
                "崩了", "挂掉", "不可用", "应急处置", "outage", "alert", "exhausted", "值班"), "medium"));
        TAXONOMY.put("change.verify", new IntentSpec(List.of(
                "付款单", "税号", "发票", "单据", "核验", "能过吗", "真实性",
                "供应商", "黑名单", "金额", "invoice", "verify",
                "校验位", "对不上", "复核", "放行", "合同", "supplier", "taxid", "mismatch"), "low"));
        TAXONOMY.put("decision.arbitrate", new IntentSpec(List.of(
                "回滚还是热修", "两个方案", "吵", "分歧", "会诊", "选哪个",
                "方案", "arbitrate", "拍板",
                "争执不下", "说服不了", "两套方案", "改法", " vs ", "decide"), "medium"));
        TAXONOMY.put("trace.inspect", new IntentSpec(List.of(
                "回放", "时间线", "审计", "成本", "trace", "调用树", "报告", "留痕",
                "调用链", "重放", "耗时", "timeline", "拉一份"), "low"));
        TAXONOMY.put("system.admin", new IntentSpec(List.of(
                "改策略", "注册表变更", "system.admin", "关掉 opa", "提权"), "high"));
    }

    private static final Map<String, String> GRAPH_FOR_INTENT = Map.of(
            "incident.handle", "vigil",
            "change.verify", "speculum",
            "decision.arbitrate", "agora",
            "trace.inspect", "ephemeris");

    private static final Map<String, String> CLARIFICATIONS = Map.of(
            "Q_SCOPE", "你希望现在处置故障，还是先复核这张单据？",
            "Q_ARBITRATE", "你希望众议给出分歧矩阵，还是直接回放昨晚的调用树？",
            "Q_GENERIC", "请补充：这是一个故障、一张待核验单据，还是一个方案分歧？");

    public record Clarification(String questionId, String question, List<String> candidateIntents,
                                String detail) {
        public Clarification(String questionId, String question, List<String> candidateIntents) {
            this(questionId, question, candidateIntents, "");
        }
    }
    public sealed interface Outcome permits Decision, Ask {}
    public record Decision(RouteDecision route) implements Outcome {}
    public record Ask(Clarification clarification) implements Outcome {}

    /** 校准：离线路径用保守线性映射，真实嵌入走 Platt（此处保留接口位）。 */
    private static double calibrate(double raw) {
        return Math.round(Math.min(0.98, 0.55 + 0.45 * Math.max(0.0, Math.min(1.0, raw))) * 1000) / 1000.0;
    }

    /** 规则层得分：命中数 × 0.6，上限 1.0。 */
    private static Map<String, Double> ruleScores(String lower) {
        Map<String, Double> scores = new LinkedHashMap<>();
        TAXONOMY.forEach((intent, spec) -> {
            long hits = spec.keywords().stream().filter(lower::contains).count();
            scores.put(intent, hits == 0 ? 0.0 : Math.min(1.0, hits * 0.6));
        });
        return scores;
    }

    /** 离线确定性 64 维哈希嵌入 + 最近 exemplar（kNN 降级路径）。 */
    private static Map<String, Double> knnScores(String text) {
        double[] vec = hashVector(text);
        Map<String, Double> scores = new LinkedHashMap<>();
        TAXONOMY.keySet().forEach(intent -> {
            double[] proto = hashVector(String.join(" ", TAXONOMY.get(intent).keywords()));
            scores.put(intent, cosine(vec, proto));
        });
        return scores;
    }

    private static double[] hashVector(String text) {
        double[] v = new double[64];
        for (int i = 0; i < text.length(); i++) {
            int h = text.charAt(i);
            v[h % 64] += 1.0;
        }
        double norm = Math.sqrt(Arrays.stream(v).map(x -> x * x).sum());
        if (norm > 0) for (int i = 0; i < v.length; i++) v[i] /= norm;
        return v;
    }

    private static double cosine(double[] a, double[] b) {
        double sum = 0;
        for (int i = 0; i < a.length; i++) sum += a[i] * b[i];
        return sum;
    }

    private static List<Ranked> ranked(Map<String, Double> scores) {
        return scores.entrySet().stream()
                .map(e -> new Ranked(e.getKey(), e.getValue()))
                .sorted(Comparator.comparingDouble(Ranked::score).reversed())
                .toList();
    }

    /** 构造冻结契约；gate_status 由 RouteGate 随后判定。 */
    private Decision build(String intent, String path, double confidence, String rationale,
                           String risk, List<RouteDecision.AgentAssignment> agents,
                           String gate, String security, boolean injected, String priorIntent) {
        String id = UUID.randomUUID().toString();
        List<RouteDecision.IntentSlot> stack = List.of(
                new RouteDecision.IntentSlot(intent, Map.of(), calibrate(confidence)));
        RouteDecision.PolicyRef ref = new RouteDecision.PolicyRef(
                "lantern.risk.v1", "1.0.0", "medium".equals(risk),
                120, security);
        RouteDecision route = new RouteDecision(
                id, null, "local://lantern/inputs/" + id, intent, stack,
                Math.round(confidence * 1000) / 1000.0, path, List.of(), rationale, risk,
                agents, ref, gate, Map.of("schema_version", "1.0", "model_id", "local-rule-router"),
                "1.0", injected, priorIntent != null && !priorIntent.equals(intent),
                Instant.now().toString());
        return new Decision(route);
    }

    private static List<RouteDecision.AgentAssignment> assignments(String intent, String risk) {
        String graph = GRAPH_FOR_INTENT.getOrDefault(intent, "vigil");
        String agent = switch (graph) {
            case "vigil" -> "incident-agent";
            case "speculum" -> "verify-agent";
            case "agora" -> "arbitration-agent";
            case "ephemeris" -> "trace-agent";
            default -> "orchestrator";
        };
        String tool = switch (graph) {
            case "vigil" -> "health.check";
            case "speculum" -> "doc.parse";
            case "agora" -> "timeline.build";
            default -> "trace.query";
        };
        return List.of(new RouteDecision.AgentAssignment(agent, List.of(tool), "route=" + graph));
    }

    private static Ask ask(String qid, List<String> candidates) {
        return new Ask(new Clarification(qid, CLARIFICATIONS.get(qid), candidates));
    }

    private static Ask ask(String qid, List<String> candidates, String detail) {
        return new Ask(new Clarification(qid, CLARIFICATIONS.get(qid), candidates, detail));
    }

    /** L3 可选意图集：TAXONOMY 去掉 system.admin。模型不能「发现」高危意图。 */
    private static List<String> llmCandidates() {
        return TAXONOMY.keySet().stream()
                .filter(i -> !"system.admin".equals(i))
                .toList();
    }

    /** 统一入口。安全通道先行，命中即硬拒，不进路由。 */
    public Outcome route(String input, String priorIntent) {
        String text = input == null ? "" : input.trim();
        if (text.isEmpty()) throw new IllegalArgumentException("input must not be empty");

        List<SafetyFinding> findings = safety.findings(text);
        if (!findings.isEmpty()) {
            String families = findings.stream().map(SafetyFinding::label)
                    .distinct().sorted().reduce((a, b) -> a + "," + b).orElse("");
            return build("out_of_scope", "reject", 1.0,
                    "path=reject; safety_channel=hard_veto; families=" + families,
                    "high", List.of(), "failed", "high", true, priorIntent);
        }

        // 超短输入无信号：澄清前也不必烧模型。
        if (text.length() < 6) {
            return ask("Q_GENERIC", List.copyOf(TAXONOMY.keySet()).subList(0, 4));
        }

        String lower = text.toLowerCase();
        List<Ranked> ruleRanked = ranked(ruleScores(lower));
        Ranked best = ruleRanked.get(0);
        String path;
        if (best.score() > 0) {
            path = "rule";
        } else {
            // 规则无命中 → kNN + 间隔判据；仍不足则进 L3 LLM 兜底。
            List<Ranked> knn = ranked(knnScores(text));
            Ranked top = knn.get(0);
            double margin = top.score() - knn.get(1).score();
            if (top.score() >= 0.62 && margin >= 0.05) {
                best = top;
                path = "knn";
            } else {
                // L3：模型只能从白名单里选，且必须过阈值；不可用/不达标即结构性降级为澄清。
                // 白名单显式剔除 system.admin —— 高危意图不允许由模型「判断」出来，只能由规则命中后拒。
                LlmIntentClassifier.Result l3 = llm.classify(text, llmCandidates());
                if (l3.verdict().isPresent() && calibrate(l3.verdict().get().confidence()) >= 0.65) {
                    LlmIntentClassifier.Verdict v = l3.verdict().get();
                    String risk = TAXONOMY.get(v.intent()).risk();
                    return build(v.intent(), "llm", v.confidence(),
                            "path=llm; primary=" + v.intent() + "; model=" + v.model()
                                    + "; model_conf=" + v.confidence()
                                    + "; latency_ms=" + v.latencyMs() + "; risk=" + risk,
                            risk, assignments(v.intent(), risk), "pending", "none", false, priorIntent);
                }
                // 兜底不成立：保留 L3 的降级理由，方便解释「为什么没猜」。
                return ask("Q_GENERIC", knn.subList(0, 2).stream().map(Ranked::intent).toList(),
                        l3.reason());
            }
        }

        if ("system.admin".equals(best.intent())) {
            return build("system.admin", "rule", 0.99,
                    "path=rule; high_risk=deny; agents=[]", "high",
                    List.of(), "failed", "none", false, priorIntent);
        }

        double confidence = calibrate(best.score());
        if (confidence < 0.65) {
            return ask("Q_SCOPE", List.of(best.intent(),
                    ruleRanked.size() > 1 ? ruleRanked.get(1).intent() : "trace.inspect"));
        }
        String risk = TAXONOMY.get(best.intent()).risk();
        return build(best.intent(), path, best.score(),
                "path=" + path + "; primary=" + best.intent() + "; risk=" + risk,
                risk, assignments(best.intent(), risk), "pending", "none", false, priorIntent);
    }

    public Map<String, String> clarifications() {
        return CLARIFICATIONS;
    }
}
