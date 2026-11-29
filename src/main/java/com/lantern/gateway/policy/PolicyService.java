package com.lantern.gateway.policy;

import com.lantern.gateway.domain.PolicyDecision;
import org.springframework.stereotype.Component;

import java.util.List;
import java.util.Map;

/**
 * 策略门禁：与 Rego 决策表对齐的 else-chain。
 * 任何依赖不可达 → fail_closed，绝不静默放行。
 */
@Component
public class PolicyService {

    private static final List<String> WRITE_ACTIONS =
            List.of("config.patch", "deploy.rollback", "container.rollback");
    private static final List<String> HIGH_RISK_ACTIONS =
            List.of("deploy.apply", "system.admin", "batch.operation", "amount.over_threshold");
    private static final List<String> LOW_RISK_WRITES = List.of("ticket.create");

    /** 本地镜像裁决（OPA 不可用时的 fail-closed 基线）。 */
    public PolicyDecision evaluate(Map<String, Object> req) {
        if ("high".equals(req.get("security_risk"))) {
            return decision("hard_veto", req);
        }
        if (Boolean.FALSE.equals(req.get("dependency_ok"))) {
            return decision("fail_closed", req);
        }
        String risk = String.valueOf(req.getOrDefault("risk_tier", "unknown"));
        String action = String.valueOf(req.getOrDefault("action", "unknown"));
        Object verdicts = req.get("evidence_verdicts");
        boolean hasUnknown = verdicts instanceof List<?> l && l.contains("unknown");
        int dissent = ((Number) req.getOrDefault("dissent_count", 0)).intValue();
        int targetCount = ((Number) req.getOrDefault("target_count", 1)).intValue();

        String d;
        if ("high".equals(risk) || HIGH_RISK_ACTIONS.contains(action)) d = "deny";
        else if (hasUnknown) d = "force_pending";
        else if (dissent >= 2) d = "escalate_human";
        else if (WRITE_ACTIONS.contains(action) || "medium".equals(risk)) d = "hold";
        else if ("low".equals(risk) && "read".equals(action)) d = "allow";
        else if ("low".equals(risk) && "container.restart".equals(action) && targetCount == 1) d = "allow";
        else if ("low".equals(risk) && LOW_RISK_WRITES.contains(action)) d = "allow";
        else d = "fail_closed";
        return decision(d, req);
    }

    private static PolicyDecision decision(String d, Map<String, Object> req) {
        boolean hitl = d.equals("hold") || d.equals("escalate_human");
        String reason = "policy=" + d + " action=" + req.getOrDefault("action", "unknown")
                + " risk=" + req.getOrDefault("risk_tier", "unknown")
                + " security=" + req.getOrDefault("security_risk", "none");
        return new PolicyDecision(d, "lantern.risk.v1", "1.0.0", reason, hitl, 120);
    }
}
