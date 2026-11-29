package com.lantern.gateway;

import com.lantern.gateway.domain.PolicyDecision;
import com.lantern.gateway.policy.PolicyService;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/** 策略门禁七值 else-chain 与 fail-closed 不变量。 */
class PolicyGateTest {

    private final PolicyService policy = new PolicyService();

    private PolicyDecision decide(Map<String, Object> req) {
        return policy.evaluate(req);
    }

    @Test
    void highSecurityRiskHardVeto() {
        PolicyDecision d = decide(Map.of("security_risk", "high", "dependency_ok", true));
        assertEquals("hard_veto", d.decision());
    }

    @Test
    void dependencyDownFailsClosed() {
        PolicyDecision d = decide(Map.of("dependency_ok", false, "risk_tier", "low", "action", "read"));
        assertEquals("fail_closed", d.decision());
        assertTrue(d.blocking());
    }

    @Test
    void highRiskDenied() {
        PolicyDecision d = decide(Map.of("dependency_ok", true, "risk_tier", "high", "action", "read"));
        assertEquals("deny", d.decision());
    }

    @Test
    void unknownEvidenceForcesPending() {
        PolicyDecision d = decide(Map.of("dependency_ok", true, "risk_tier", "low",
                "action", "ticket.create", "evidence_verdicts", List.of("unknown")));
        assertEquals("force_pending", d.decision());
    }

    @Test
    void dissentEscalatesToHuman() {
        PolicyDecision d = decide(Map.of("dependency_ok", true, "risk_tier", "low",
                "action", "read", "dissent_count", 2));
        assertEquals("escalate_human", d.decision());
        assertTrue(d.hitlRequired());
    }

    @Test
    void mediumWriteHoldsForHitl() {
        PolicyDecision d = decide(Map.of("dependency_ok", true, "risk_tier", "medium",
                "action", "config.patch"));
        assertEquals("hold", d.decision());
        assertTrue(d.hitlRequired());
    }

    @Test
    void lowRiskReadAllows() {
        PolicyDecision d = decide(Map.of("dependency_ok", true, "risk_tier", "low", "action", "read"));
        assertEquals("allow", d.decision());
        assertFalse(d.blocking());
    }
}
