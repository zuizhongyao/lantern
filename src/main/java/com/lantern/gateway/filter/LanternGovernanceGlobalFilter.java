package com.lantern.gateway.filter;

import cn.dev33.satoken.reactor.context.SaReactorHolder;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.lantern.gateway.api.GatewayService;
import com.lantern.gateway.config.SaTokenConfigure;
import com.lantern.gateway.domain.RouteDecision;
import com.lantern.gateway.store.GatewayStore;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.cloud.gateway.filter.GlobalFilter;
import org.springframework.core.Ordered;
import org.springframework.core.env.Environment;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

import java.util.Map;
import java.util.Set;

/**
 * Spring Cloud Gateway 全局治理过滤器：先治理、后转发。
 *
 * 分层纪律：
 *   - Sa-Token（WebFilter）先回答「谁在调、什么角色」；
 *   - 本过滤器在 SCG 路由前跑完整治理链（意图路由 → 安全通道 → Route Gate → 策略门禁 → trace）；
 *   - 被拒请求直接短路，绝不转发到下游 Agent 微服务；
 *   - 放行请求把治理结论写成 X-Lantern-* 请求头，下游据此执行，不靠提示词约定。
 */
@Component
public class LanternGovernanceGlobalFilter implements GlobalFilter, Ordered {

    private static final Set<String> VETO_POLICIES = Set.of("hard_veto", "deny", "fail_closed");

    private final GatewayService service;
    private final GatewayStore store;
    private final ObjectMapper json;
    private final Environment env;

    public LanternGovernanceGlobalFilter(GatewayService service, GatewayStore store,
                                         ObjectMapper json, Environment env) {
        this.service = service;
        this.store = store;
        this.json = json;
        this.env = env;
    }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, GatewayFilterChain chain) {
        String path = exchange.getRequest().getPath().value();
        if (!path.startsWith("/agent/")) {
            return chain.filter(exchange);
        }

        String input = exchange.getRequest().getQueryParams().getFirst("input");
        if (input == null || input.isBlank()) {
            return write(exchange, HttpStatus.BAD_REQUEST,
                    Map.of("blocked", true, "reason", "query param 'input' is required"));
        }

        // WebFlux 下 Sa-Token 上下文在 Reactor Context，用 sync 包装读取身份并调用治理链。
        return SaReactorHolder.sync(() -> decide(input)).flatMap(decision -> {
            if (decision.blocked()) {
                store.saveTrace(GatewayStore.trace(decision.routeId(), decision.routeId(),
                        "gateway.blocked", decision.actor(), decision.reason(), false));
                Map<String, Object> blockedBody = new java.util.LinkedHashMap<>();
                blockedBody.put("blocked", true);
                blockedBody.put("reason", decision.reason());
                blockedBody.put("actor", decision.actor());
                blockedBody.put("routeId", decision.routeId());
                blockedBody.put("intent", decision.intent());
                blockedBody.put("policy", decision.policy());
                return write(exchange, HttpStatus.FORBIDDEN, blockedBody);
            }
            if (decision.clarification()) {
                store.saveTrace(GatewayStore.trace("clarification", "clarification",
                        "gateway.clarification", decision.actor(), "ask for disambiguation", false));
                return write(exchange, HttpStatus.OK, decision.body());
            }

            String mode = env.acceptsProfiles(org.springframework.core.env.Profiles.of("nacos"))
                    ? "nacos-lb" : "local-stub";
            ServerHttpRequest request = exchange.getRequest().mutate()
                    .header("X-Lantern-Mode", mode)
                    .header("X-Lantern-Route-Id", decision.routeId())
                    .header("X-Lantern-Actor", decision.actor())
                    .header("X-Lantern-Gate", decision.gate())
                    .header("X-Lantern-Policy", decision.policy())
                    .header("X-Lantern-Intent", decision.intent())
                    .header("X-Lantern-Hitl-Required", String.valueOf(decision.hitlRequired()))
                    .build();
            store.saveTrace(GatewayStore.trace(decision.routeId(), decision.routeId(),
                    "gateway.dispatch", decision.actor(), "forward:" + mode, false));
            return chain.filter(exchange.mutate().request(request).build());
        });
    }

    private Decision decide(String input) {
        String actor = SaTokenConfigure.currentActor();
        GatewayService.RouteResult result = service.route(input, null, actor);
        Map<String, Object> body = result.response();

        if ("clarification".equals(result.kind())) {
            return new Decision(false, true, "clarification", actor, "clarification", null, null,
                    null, null, false, body);
        }

        RouteDecision route = (RouteDecision) body.get("route");
        String policy = String.valueOf(body.get("policyDecision"));
        boolean hitl = Boolean.TRUE.equals(body.get("hitlRequired"));
        boolean outOfScope = "out_of_scope".equals(route.intentPrimary())
                || "reject".equals(route.chosenPath());
        boolean veto = VETO_POLICIES.contains(policy);
        boolean blocked = outOfScope || veto;
        String reason = blocked
                ? "intent=" + route.intentPrimary() + ";policy=" + policy + ";path=" + route.chosenPath()
                : policy;
        return new Decision(blocked, false, route.routeId(), actor, reason,
                route.gateStatus(), policy, route.intentPrimary(), route.agentSet().toString(),
                hitl, body);
    }

    private Mono<Void> write(ServerWebExchange exchange, HttpStatus status, Map<String, Object> body) {
        var response = exchange.getResponse();
        response.setStatusCode(status);
        response.getHeaders().setContentType(MediaType.APPLICATION_JSON);
        try {
            byte[] bytes = json.writeValueAsBytes(body);
            return response.writeWith(Mono.just(response.bufferFactory().wrap(bytes)));
        } catch (JsonProcessingException e) {
            return Mono.error(e);
        }
    }

    @Override
    public int getOrder() {
        // 早于 SCG 的 RouteToRequestUrlFilter(10000) / NettyRoutingFilter，确保先治理后转发。
        return Ordered.HIGHEST_PRECEDENCE + 100;
    }

    private record Decision(boolean blocked, boolean clarification, String routeId, String actor,
                            String reason, String gate, String policy, String intent,
                            String agentSet, boolean hitlRequired, Map<String, Object> body) {}
}
