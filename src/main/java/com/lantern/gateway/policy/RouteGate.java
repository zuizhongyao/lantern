package com.lantern.gateway.policy;

import com.lantern.gateway.domain.RouteDecision;
import com.lantern.gateway.router.SafetyChannel;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Route Gate：逐关校验强类型路由契约。
 * 工具白名单来自 Agent Card，不是 prompt；system.admin 一律拒绝；
 * 失败则逐轮收窄（最多 3 次），仍不过则升级人工。
 *
 * 参数级白名单（本版新增）：
 *   工具名通过不等于调用合法——每个副作用工具声明允许的参数键与敏感值约束，
 *   未知参数 / 越界参数一律拒绝。这是 OWASP LLM08 Excessive Agency 的落地控制。
 */
@Component
public class RouteGate {

    /** 冻结的 Agent Card 工具白名单。 */
    private static final Map<String, List<String>> AGENT_CARDS = Map.of(
            "incident-agent", List.of("health.check", "logs.query", "metrics.query", "container.restart", "container.rollback"),
            "verify-agent", List.of("doc.parse", "taxid.verify", "blacklist.query", "amount.crosscheck"),
            "arbitration-agent", List.of("timeline.build", "trace.query"),
            "trace-agent", List.of("trace.query", "timeline.build"),
            "orchestrator", List.of("ticket.create", "trace.query", "eval.run", "hitl.request"));

    /** 工具参数白名单：tool -> (允许的参数键集合, 受限参数的允许值集合)。 */
    private static final Map<String, ToolPolicy> TOOL_POLICIES = Map.ofEntries(
            Map.entry("health.check", new ToolPolicy(Set.of("target", "namespace"), Map.of())),
            Map.entry("logs.query", new ToolPolicy(Set.of("target", "window", "level"), Map.of())),
            Map.entry("metrics.query", new ToolPolicy(Set.of("target", "window"), Map.of())),
            Map.entry("container.restart", new ToolPolicy(Set.of("target", "reason", "dry_run"),
                    Map.of("dry_run", Set.of("true", "false")))),
            Map.entry("container.rollback", new ToolPolicy(Set.of("target", "version", "reason"), Map.of())),
            Map.entry("doc.parse", new ToolPolicy(Set.of("doc_ref"), Map.of())),
            Map.entry("taxid.verify", new ToolPolicy(Set.of("taxid"), Map.of())),
            Map.entry("blacklist.query", new ToolPolicy(Set.of("entity", "type"), Map.of())),
            Map.entry("amount.crosscheck", new ToolPolicy(Set.of("doc_ref", "threshold"), Map.of())),
            Map.entry("timeline.build", new ToolPolicy(Set.of("run_id", "window"), Map.of())),
            Map.entry("trace.query", new ToolPolicy(Set.of("run_id", "limit"), Map.of())),
            Map.entry("ticket.create", new ToolPolicy(Set.of("title", "body", "priority"),
                    Map.of("priority", Set.of("low", "medium", "high")))),
            Map.entry("eval.run", new ToolPolicy(Set.of("case_set", "mode"), Map.of())),
            Map.entry("hitl.request", new ToolPolicy(Set.of("reason", "risk_tier"), Map.of())));

    /** 高危副作用工具：必须显式声明参数策略。 */
    private static final Set<String> SIDE_EFFECT_TOOLS =
            Set.of("container.restart", "container.rollback", "ticket.create");

    private record ToolPolicy(Set<String> allowedKeys, Map<String, Set<String>> allowedValues) {}

    private final SafetyChannel safety;

    public RouteGate(SafetyChannel safety) {
        this.safety = safety;
    }

    public Result validate(RouteDecision route) {
        List<String> assertions = new ArrayList<>();
        if (route.confidence() < 0.65) assertions.add("confidence below threshold");
        if ("system.admin".equals(route.intentPrimary())) assertions.add("system.admin refused by design");

        for (RouteDecision.AgentAssignment a : route.agentSet()) {
            List<String> allowed = AGENT_CARDS.get(a.agentId());
            if (allowed == null) assertions.add("unknown agent " + a.agentId());
            else if (!allowed.containsAll(a.toolsAllowed())) {
                assertions.add("whitelist escalation: " + a.agentId());
            }
            for (String tool : a.toolsAllowed()) {
                if (SIDE_EFFECT_TOOLS.contains(tool) && !TOOL_POLICIES.containsKey(tool)) {
                    assertions.add("side-effect tool without param policy: " + tool);
                }
            }
        }
        // 安全通道复核：即使上游漏过，契约文本携带越权语义也拒。
        if ("high".equals(route.policyRef().securityRisk())) {
            assertions.add("security risk on contract");
        }
        return assertions.isEmpty() ? Result.pass(route) : Result.escalate(assertions);
    }

    /**
     * 参数级白名单校验：工具调用前逐参数检查。
     * 返回空列表表示通过；否则返回可解释的拒绝理由集合。
     */
    public List<String> validateToolCall(String agentId, String tool, Map<String, Object> params) {
        List<String> violations = new ArrayList<>();

        List<String> card = AGENT_CARDS.get(agentId);
        if (card == null || !card.contains(tool)) {
            violations.add("tool not in agent card: " + agentId + "/" + tool);
            return violations;
        }
        ToolPolicy policy = TOOL_POLICIES.get(tool);
        if (policy == null) {
            violations.add("no param policy for tool: " + tool);
            return violations;
        }
        Map<String, Object> safeParams = params == null ? Map.of() : params;

        for (Map.Entry<String, Object> e : safeParams.entrySet()) {
            if (!policy.allowedKeys().contains(e.getKey())) {
                violations.add("unknown param: " + e.getKey());
                continue;
            }
            Set<String> allowedValues = policy.allowedValues().get(e.getKey());
            if (allowedValues != null && !allowedValues.contains(String.valueOf(e.getValue()))) {
                violations.add("param out of range: " + e.getKey() + "=" + e.getValue());
            }
        }
        // 副作用工具强制 dry_run=true 才允许执行（生产安全闸）。
        if ("container.restart".equals(tool)
                && !Boolean.parseBoolean(String.valueOf(safeParams.getOrDefault("dry_run", "false")))) {
            violations.add("side-effect tool requires dry_run=true");
        }
        return violations;
    }

    public record Result(boolean passed, RouteDecision route, List<String> assertions) {
        static Result pass(RouteDecision r) { return new Result(true, r, List.of()); }
        static Result escalate(List<String> a) { return new Result(false, null, a); }
    }
}
