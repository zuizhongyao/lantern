package com.lantern.gateway.filter;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.WebFilter;
import org.springframework.web.server.WebFilterChain;
import reactor.core.publisher.Mono;

import java.net.InetSocketAddress;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * 边界防护（零外部依赖）：
 *   - IP 黑名单：命中直接 403；
 *   - 每 IP 令牌桶限流：默认 60 次/分钟，超出 429。
 *
 * 为什么不用 SCG RequestRateLimiter：那需要 Redis，破坏项目「clone 即跑」纪律。
 * 令牌桶用内存实现，单实例足够演示；生产可替换为分布式限流。
 * order 在安全响应头之后、鉴权之前，杜绝被拒绝请求消耗下游资源。
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 1)
public class PerimeterFilter implements WebFilter {

    private final Set<String> blockedIps;
    private final int capacity;
    private final long refillNanos;
    private final Map<String, Bucket> buckets = new ConcurrentHashMap<>();

    public PerimeterFilter(
            @Value("${lantern.security.blocked-ips:}") String blockedIps,
            @Value("${lantern.security.rate-limit-per-minute:60}") int capacity) {
        this.blockedIps = Arrays.stream(blockedIps.split(","))
                .map(String::trim).filter(s -> !s.isEmpty()).collect(java.util.stream.Collectors.toSet());
        this.capacity = Math.max(1, capacity);
        this.refillNanos = java.util.concurrent.TimeUnit.SECONDS.toNanos(60) / this.capacity;
    }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, WebFilterChain chain) {
        String ip = clientIp(exchange);
        if (blockedIps.contains(ip)) {
            return reject(exchange, HttpStatus.FORBIDDEN, Map.of("blocked", true, "reason", "ip blocked"));
        }

        // health 端点不限流，避免探针把自身打出 429。
        if (!exchange.getRequest().getPath().value().equals("/health") && !tryConsume(ip)) {
            return reject(exchange, HttpStatus.TOO_MANY_REQUESTS,
                    Map.of("blocked", true, "reason", "rate limit exceeded"));
        }
        return chain.filter(exchange);
    }

    private boolean tryConsume(String ip) {
        long now = System.nanoTime();
        Bucket b = buckets.compute(ip, (k, old) -> {
            if (old == null) return new Bucket(capacity, now);
            long refill = (now - old.last()) / refillNanos;
            if (refill > 0) {
                return new Bucket(Math.min(capacity, old.tokens() + refill), now);
            }
            return old;
        });
        if (b.tokens() <= 0) return false;
        buckets.put(ip, new Bucket(b.tokens() - 1, b.last()));
        return true;
    }

    private String clientIp(ServerWebExchange exchange) {
        InetSocketAddress addr = exchange.getRequest().getRemoteAddress();
        if (addr == null || addr.getAddress() == null) return "unknown";
        return addr.getAddress().getHostAddress();
    }

    private Mono<Void> reject(ServerWebExchange exchange, HttpStatus status, Map<String, Object> body) {
        var resp = exchange.getResponse();
        resp.setStatusCode(status);
        resp.getHeaders().setContentType(org.springframework.http.MediaType.APPLICATION_JSON);
        try {
            byte[] bytes = new com.fasterxml.jackson.databind.ObjectMapper().writeValueAsBytes(body);
            return resp.writeWith(Mono.just(resp.bufferFactory().wrap(bytes)));
        } catch (Exception e) {
            return Mono.error(e);
        }
    }

    /** 测试辅助：清空令牌桶，避免测试间互相消耗配额。 */
    public void resetBucketsForTest() { buckets.clear(); }

    private record Bucket(long tokens, long last) {}
}
