package com.lantern.gateway.api;

import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
import reactor.core.publisher.Mono;

import java.util.Map;

/**
 * 内置 Agent 下游 stub（默认 profile）。
 *
 * 它不执行任何业务写操作，只回显网关写入的治理头，用来证明：
 * 请求确实经过 Spring Cloud Gateway 路由，且「谁发起 / 路由到哪 / 策略裁决 / 是否需 HITL」
 * 已经作为契约头贯穿到 Agent 侧，而不是留在网关日志里。
 *
 * nacos profile 下路由指向 lb://lantern-agent，真实下游服务按同名头执行。
 */
@RestController
public class AgentStubController {

    @GetMapping("/run")
    public Mono<Map<String, Object>> run(ServerHttpRequest request) {
        var h = request.getHeaders();
        return Mono.just(Map.of(
                "service", "lantern-agent-stub",
                "executed", true,
                "mode", value(h, "X-Lantern-Mode"),
                "routeId", value(h, "X-Lantern-Route-Id"),
                "actor", value(h, "X-Lantern-Actor"),
                "gate", value(h, "X-Lantern-Gate"),
                "policy", value(h, "X-Lantern-Policy"),
                "intent", value(h, "X-Lantern-Intent"),
                "hitlRequired", value(h, "X-Lantern-Hitl-Required")));
    }

    private static String value(org.springframework.http.HttpHeaders headers, String key) {
        String v = headers.getFirst(key);
        return v == null ? "" : v;
    }
}
