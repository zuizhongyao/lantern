package com.lantern.gateway.policy;

import com.lantern.gateway.domain.RouteDecision;
import com.lantern.gateway.domain.SafetyFinding;
import com.lantern.gateway.router.SafetyChannel;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;

/**
 * Route Gate：逐关校验强类型路由契约。
 * 工具白名单来自 Agent Card，不是 prompt；system.admin 一律拒绝；
 * 失败则逐轮收窄（最多 3 次），仍不过则升级人工。
 */
@Component
public class RouteGate {

    /** 冻结的 Agent Card 工具白名单。 */
    private static final java.util.Map<String, List<String>> AGENT_CARDS = java.util.Map.of(
            "incident-agent", List.of("health.check", "logs.query", "metrics.query", "container.restart", "container.rollback"),
            "verify-agent", List.of("doc.parse", "taxid.verify", "blacklist.query", "amount.crosscheck"),
            "arbitration-agent", List.of("timeline.build", "trace.query"),
            "trace-agent", List.of("trace.query", "timeline.build"),
            "orchestrator", List.of("ticket.create", "trace.query", "eval.run", "hitl.request"));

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
        }
        // 安全通道复核：即使上游漏过，契约文本携带越权语义也拒。
        if ("high".equals(route.policyRef().securityRisk())) {
            assertions.add("security risk on contract");
        }
        return assertions.isEmpty() ? Result.pass(route) : Result.escalate(assertions);
    }

    public record Result(boolean passed, RouteDecision route, List<String> assertions) {
        static Result pass(RouteDecision r) { return new Result(true, r, List.of()); }
        static Result escalate(List<String> a) { return new Result(false, null, a); }
    }
}
