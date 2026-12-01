package com.lantern.gateway.api;

import com.lantern.gateway.config.SaTokenConfigure;
import com.lantern.gateway.domain.PolicyDecision;
import com.lantern.gateway.domain.RouteDecision;
import com.lantern.gateway.domain.SafetyFinding;
import com.lantern.gateway.domain.TraceEvent;
import com.lantern.gateway.policy.DependencyHealth;
import com.lantern.gateway.policy.PolicyService;
import com.lantern.gateway.policy.RouteGate;
import com.lantern.gateway.router.IntentRouter;
import com.lantern.gateway.store.GatewayStore;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.*;

/**
 * 网关编排：统一入口 → 安全通道 → 路由 → Route Gate → 策略门禁 → 决策留痕。
 * 每一步都落 trace；拒绝也留证。
 */
@Service
public class GatewayService {

    private final IntentRouter router;
    private final RouteGate gate;
    private final PolicyService policy;
    private final GatewayStore store;
    private final DependencyHealth dependencyHealth;
    private final com.lantern.gateway.router.LlmIntentClassifier llm;

    public GatewayService(IntentRouter router, RouteGate gate, PolicyService policy,
                          GatewayStore store, DependencyHealth dependencyHealth,
                          com.lantern.gateway.router.LlmIntentClassifier llm) {
        this.router = router;
        this.gate = gate;
        this.policy = policy;
        this.store = store;
        this.dependencyHealth = dependencyHealth;
        this.llm = llm;
    }

    public record RouteResult(Map<String, Object> response, String kind) {}

    /** 统一入口 /intents:route（兼容旧测试，身份匿名）。 */
    public RouteResult route(String input, String priorIntent) {
        return route(input, priorIntent, "anonymous");
    }

    /** 统一入口：actor 由鉴权层注入，显式传入不依赖 ThreadLocal。 */
    public RouteResult route(String input, String priorIntent, String actor) {
        IntentRouter.Outcome outcome = router.route(input, priorIntent);

        if (outcome instanceof IntentRouter.Ask ask) {
            return new RouteResult(Map.of(
                    "kind", "clarification",
                    "questionId", ask.clarification().questionId(),
                    "question", ask.clarification().question(),
                    "candidateIntents", ask.clarification().candidateIntents(),
                    // L3 降级理由（如 llm=no_api_key / llm=below_threshold），说明为什么没猜。
                    "detail", ask.clarification().detail()), "clarification");
        }

        RouteDecision route = ((IntentRouter.Decision) outcome).route();

        // 第一条 trace 必须是路由决策。
        store.saveTrace(GatewayStore.trace(route.routeId(), route.routeId(),
                "route_decision", "router",
                route.chosenPath() + ":" + route.intentPrimary(), route.injected()));

        // 第二条：调用方身份（谁发起的）。鉴权层注入，不参与路由判定。
        String safeActor = (actor == null || actor.isBlank()) ? "anonymous" : actor;
        store.saveTrace(GatewayStore.trace(route.routeId(), route.routeId(),
                "auth.identity", safeActor,
                "actor=" + safeActor + ";roles=" + SaTokenConfigure.ROLES, false));

        // Route Gate：失败则收窄/升级，不派发工具。
        RouteGate.Result gated = gate.validate(route);
        String finalStatus;
        if (gated.passed()) {
            finalStatus = "passed";
            route = new RouteDecision(route.routeId(), route.runId(), route.inputRef(),
                    route.intentPrimary(), route.intentStack(), route.confidence(), route.chosenPath(),
                    route.alternatives(), route.rationale(), route.riskTier(), route.agentSet(),
                    route.policyRef(), finalStatus, route.versions(), route.schemaVersion(),
                    route.injected(), route.replay(), route.createdAt());
        } else {
            finalStatus = "escalated";
            store.saveTrace(GatewayStore.trace(route.routeId(), route.routeId(),
                    "route_gate.escalated", "route-gate",
                    String.join(";", gated.assertions()), false));
        }
        store.saveRoute(route);
        store.updateGate(route.routeId(), finalStatus);

        // 策略门禁复核：契约携带的风险 + 真实依赖健康进入七值裁决。
        // dependency_ok 来自探针而非硬编码 true，兑现「依赖不可达 fail-closed」。
        PolicyDecision pd = policy.evaluate(Map.of(
                "action", "read",
                "risk_tier", route.riskTier(),
                "security_risk", route.policyRef().securityRisk(),
                "dependency_ok", dependencyHealth.coreStoreAvailable(),
                "evidence_verdicts", List.of(),
                "dissent_count", 0,
                "target_count", 1));
        store.saveTrace(GatewayStore.trace(route.routeId(), route.routeId(),
                "policy.evaluate", "policy-gate", pd.decision(), false));

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("kind", "decision");
        body.put("actor", safeActor);
        body.put("route", route);
        body.put("gateStatus", finalStatus);
        body.put("policyDecision", pd.decision());
        body.put("hitlRequired", pd.hitlRequired());
        return new RouteResult(body, "decision");
    }

    /** HITL 决策：actor 由鉴权层显式传入，不信任请求体。 */
    public Map<String, Object> decideHitl(String requestId, String decision, String reason, String actor) {
        String effectiveActor = (actor == null || actor.isBlank()) ? "anonymous" : actor;
        if (!Set.of("approve", "reject").contains(decision)) {
            throw new IllegalArgumentException("decision must be approve or reject");
        }
        if ("approve".equals(decision) && (reason == null || reason.length() < 5)) {
            throw new IllegalArgumentException("approval reason must be at least 5 chars");
        }
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("requestId", requestId);
        row.put("status", "approve".equals(decision) ? "approved" : "rejected");
        row.put("decidedBy", effectiveActor);
        row.put("decisionReason", reason);
        row.put("decidedAt", Instant.now().toString());
        return row;
    }

    public Map<String, Object> health() {
        Map<String, Object> h = new LinkedHashMap<>();
        h.put("status", "UP");
        h.put("service", "lantern-gateway");
        h.put("traceEvents", store.traceCount());
        // L3 运行状态：只读、不含密钥。missing=disabled|no_api_key 说明当前是结构性降级。
        h.put("llmFallback", llm.status());
        return h;
    }

    public Map<String, Object> trace(String routeId) {
        return Map.of("routeId", routeId, "events", store.traceByRoute(routeId));
    }

    /** 审计链完整性校验，供 auditor 端点调用。 */
    public Map<String, Object> traceIntegrity() {
        return store.verifyIntegrity();
    }

    public List<Map<String, Object>> policies() {
        return List.of(Map.of("policyId", "lantern.risk.v1", "version", "1.0.0"));
    }
}
