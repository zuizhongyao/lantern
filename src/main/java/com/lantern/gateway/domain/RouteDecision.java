package com.lantern.gateway.domain;

import java.util.List;
import java.util.Map;

/** 冻结契约：route_decision（对应 OpenAPI schema + SQLite 表）。 */
public record RouteDecision(
        String routeId,
        String runId,
        String inputRef,
        String intentPrimary,
        List<IntentSlot> intentStack,
        double confidence,
        String chosenPath,
        List<Map<String, Object>> alternatives,
        String rationale,
        String riskTier,
        List<AgentAssignment> agentSet,
        PolicyRef policyRef,
        String gateStatus,
        Map<String, String> versions,
        String schemaVersion,
        boolean injected,
        boolean replay,
        String createdAt) {

    public record IntentSlot(String intent, Map<String, Object> slots, double confidence) {}

    public record AgentAssignment(String agentId, List<String> toolsAllowed, String rationale) {}

    public record PolicyRef(String policyId, String policyVersion, boolean hitlRequired,
                            int ttlSeconds, String securityRisk) {}

    /** 路由是否通过 Route Gate，决定工具网关是否放行。 */
    public boolean gatePassed() {
        return "passed".equals(gateStatus);
    }

    public boolean isHighRisk() {
        return "high".equals(riskTier);
    }

    public boolean requireHitl() {
        return policyRef != null && policyRef.hitlRequired();
    }
}
