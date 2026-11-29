package com.lantern.gateway.config;

import org.springframework.cloud.gateway.route.RouteLocator;
import org.springframework.cloud.gateway.route.builder.RouteLocatorBuilder;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;

/**
 * Spring Cloud Gateway 路由表。
 *
 * 双 profile 设计：
 *   - 默认（无 nacos profile）：/agent/** → forward:/run 内置 agent stub。
 *     零外部中间件、零注册中心，clone 下来一键复跑全部治理断言。
 *   - nacos profile：/agent/** → lb://lantern-agent，由 Nacos 服务发现解析实例，
 *     stripPrefix(1) 后打到下游 Agent 微服务的 /run。
 *
 * 治理不在路由表里做：统一由 LanternGovernanceGlobalFilter 前置执行，
 * 保证「先治理、后转发」——被拒的请求根本不会到达下游。
 */
@Configuration
public class GatewayRoutes {

    @Bean
    @Profile("!nacos")
    public RouteLocator localRouteLocator(RouteLocatorBuilder builder) {
        return builder.routes()
                .route("lantern-agent-local", r -> r
                        .path("/agent/**")
                        .uri("forward:/run"))
                .build();
    }

    @Bean
    @Profile("nacos")
    public RouteLocator nacosRouteLocator(RouteLocatorBuilder builder) {
        return builder.routes()
                .route("lantern-agent-nacos", r -> r
                        .path("/agent/**")
                        .filters(f -> f.stripPrefix(1))
                        .uri("lb://lantern-agent"))
                .build();
    }
}
