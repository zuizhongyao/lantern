package com.lantern.gateway.filter;

import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpHeaders;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.WebFilter;
import org.springframework.web.server.WebFilterChain;
import reactor.core.publisher.Mono;

/**
 * 安全响应头：OWASP 推荐的 Web 基线加固（ASVS 14.4）。
 *   - X-Content-Type-Options: nosniff —— 阻止 MIME 嗅探；
 *   - X-Frame-Options: DENY —— 阻止点击劫持；
 *   - Content-Security-Policy —— 收紧资源加载；
 *   - Referrer-Policy —— 减少来源信息泄露；
 *   - Cache-Control（仅敏感端点）—— 阻止审计/令牌响应被缓存。
 *
 * 放在 Sa-Token 与 SCG 治理链之前（order 最高），确保所有响应都带安全头。
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE)
public class SecurityHeadersFilter implements WebFilter {

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, WebFilterChain chain) {
        HttpHeaders h = exchange.getResponse().getHeaders();
        h.set("X-Content-Type-Options", "nosniff");
        h.set("X-Frame-Options", "DENY");
        h.set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'");
        h.set("Referrer-Policy", "no-referrer");
        h.set("X-XSS-Protection", "1; mode=block");

        String path = exchange.getRequest().getPath().value();
        if (path.startsWith("/auth/") || path.startsWith("/trace/") || path.startsWith("/agent/")) {
            h.set("Cache-Control", "no-store");
            h.set("Pragma", "no-cache");
        }
        return chain.filter(exchange);
    }
}
