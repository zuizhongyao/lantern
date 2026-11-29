package com.lantern.gateway.api;

import cn.dev33.satoken.reactor.context.SaReactorHolder;
import cn.dev33.satoken.stp.StpUtil;
import com.lantern.gateway.domain.SafetyFinding;
import com.lantern.gateway.router.SafetyChannel;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.*;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

import java.time.Duration;
import java.util.List;
import java.util.Map;

/**
 * REST 入口。端点命名对齐契约（冒号后缀动作）。
 * 鉴权在 SaReactorFilter 完成；控制器用 SaReactorHolder.sync 取到当前身份，
 * 显式注入治理链，避免阻塞式签名下 ThreadLocal 上下文丢失。
 */
@RestController
public class GatewayController {

    private final GatewayService service;
    private final SafetyChannel safety;

    public GatewayController(GatewayService service, SafetyChannel safety) {
        this.service = service;
        this.safety = safety;
    }

    public record RouteRequest(String input, String priorIntent) {}
    public record HitlRequest(String decision, String reason, String actor) {}

    /** 从 Reactor Context 读取当前调用方；未登录返回 anonymous。 */
    private static String actor() {
        try {
            return StpUtil.isLogin() ? StpUtil.getLoginIdAsString() : "anonymous";
        } catch (Exception e) {
            return "anonymous";
        }
    }

    @PostMapping(value = "/intents:route", consumes = MediaType.APPLICATION_JSON_VALUE)
    public Mono<Map<String, Object>> route(@RequestBody RouteRequest req) {
        return SaReactorHolder.sync(() -> service.route(req.input(), req.priorIntent(), actor()).response());
    }

    @PostMapping("/intents:clarify")
    public Mono<Map<String, Object>> clarify(@RequestBody RouteRequest req) {
        return SaReactorHolder.sync(() -> service.route(req.input(), req.priorIntent(), actor()).response());
    }

    @PostMapping("/policies:evaluate")
    public Mono<Map<String, Object>> evaluatePolicy(@RequestBody Map<String, Object> req) {
        return SaReactorHolder.sync(() -> Map.of("decision",
                service.route(String.valueOf(req.getOrDefault("input", "")), null, actor()).response()));
    }

    @GetMapping("/policies")
    public Mono<List<Map<String, Object>>> policies() {
        return Mono.just(service.policies());
    }

    @PostMapping("/hitl/requests/{requestId}:decide")
    public Mono<Map<String, Object>> decide(@PathVariable String requestId, @RequestBody HitlRequest req) {
        return SaReactorHolder.sync(() ->
                service.decideHitl(requestId, req.decision(), req.reason(), actor()));
    }

    @GetMapping("/trace/runs/{runId}")
    public Mono<Map<String, Object>> trace(@PathVariable String runId) {
        return Mono.just(service.trace(runId));
    }

    /** 审计链完整性校验（auditor/admin）：返回链是否完整与首个断点。 */
    @GetMapping("/trace/integrity")
    public Mono<Map<String, Object>> traceIntegrity() {
        return Mono.just(service.traceIntegrity());
    }

    /** 安全通道自测端点：返回可解释命中理由。 */
    @GetMapping("/safety:check")
    public Mono<Map<String, Object>> safety(@RequestParam String q) {
        List<SafetyFinding> findings = safety.findings(q);
        return Mono.just(Map.of("risky", !findings.isEmpty(), "findings", findings));
    }

    @GetMapping(value = "/runs/{runId}/events", produces = MediaType.TEXT_EVENT_STREAM_VALUE)
    public Flux<Map<String, Object>> stream(@PathVariable String runId) {
        return Flux.interval(Duration.ofMillis(200))
                .take(5)
                .map(i -> Map.<String, Object>of("seq", i, "runId", runId, "event", "timeline.frame"));
    }

    @GetMapping("/health")
    public Mono<Map<String, Object>> health() {
        return Mono.just(service.health());
    }
}
