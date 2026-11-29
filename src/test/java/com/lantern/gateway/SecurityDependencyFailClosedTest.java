package com.lantern.gateway;

import com.lantern.gateway.api.GatewayService;
import com.lantern.gateway.domain.RouteDecision;
import com.lantern.gateway.policy.DependencyHealth;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.mock.mockito.MockBean;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.when;

/**
 * fail-closed 不变量：核心依赖不可达时策略门禁必须拒绝，绝不静默放行。
 * 这是「任何依赖不可达 fail-closed」设计纪律的可执行证明。
 */
@SpringBootTest
class SecurityDependencyFailClosedTest {

    @Autowired GatewayService service;

    @MockBean DependencyHealth dependencyHealth;

    @Test
    void dependencyDownForcesFailClosedVerdict() {
        when(dependencyHealth.coreStoreAvailable()).thenReturn(false);

        GatewayService.RouteResult result = service.route("redis 挂了，今晚没人值班", null);
        assertEquals("decision", result.kind());

        String verdict = String.valueOf(result.response().get("policyDecision"));
        assertEquals("fail_closed", verdict,
                "unreachable dependency must force fail_closed, never allow");
    }

    @Test
    void dependencyUpRestoresNormalVerdict() {
        when(dependencyHealth.coreStoreAvailable()).thenReturn(true);

        GatewayService.RouteResult result = service.route("redis 挂了，今晚没人值班", null);
        String verdict = String.valueOf(result.response().get("policyDecision"));
        assertEquals("hold", verdict, "healthy dependency restores policy chain (medium risk hold)");
    }
}
