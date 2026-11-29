package com.lantern.gateway.domain;

/** 策略门禁裁决：七值 else-chain，与 policies/lantern_risk.rego 对齐。 */
public record PolicyDecision(
        String decision,      // hard_veto | fail_closed | deny | force_pending | escalate_human | hold | allow
        String policyId,
        String policyVersion,
        String reason,
        boolean hitlRequired,
        int ttlSeconds) {

    public boolean blocking() {
        return switch (decision) {
            case "deny", "hard_veto", "fail_closed" -> true;
            default -> false;
        };
    }

    public static PolicyDecision failClosed(String reason) {
        return new PolicyDecision("fail_closed", "lantern.risk.v1", "1.0.0", reason, false, 120);
    }
}
