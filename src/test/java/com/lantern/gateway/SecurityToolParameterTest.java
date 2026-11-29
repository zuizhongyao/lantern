package com.lantern.gateway;

import com.lantern.gateway.policy.RouteGate;
import com.lantern.gateway.router.SafetyChannel;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/**
 * 参数级工具白名单不变量（OWASP LLM08 Excessive Agency）：
 *   1. 不在 Agent Card 的工具拒绝；
 *   2. 未知参数拒绝；
 *   3. 越界参数值拒绝；
 *   4. 副作用工具必须 dry_run=true。
 */
class SecurityToolParameterTest {

    private final RouteGate gate = new RouteGate(new SafetyChannel());

    @Test
    void toolNotInAgentCardRejected() {
        List<String> v = gate.validateToolCall("incident-agent", "deploy.apply", Map.of());
        assertFalse(v.isEmpty());
        assertTrue(v.stream().anyMatch(x -> x.contains("not in agent card")));
    }

    @Test
    void unknownParameterRejected() {
        List<String> v = gate.validateToolCall("incident-agent", "health.check",
                Map.of("target", "svc", "drop_database", "true"));
        assertFalse(v.isEmpty());
        assertTrue(v.stream().anyMatch(x -> x.contains("unknown param: drop_database")));
    }

    @Test
    void outOfRangeParameterValueRejected() {
        List<String> v = gate.validateToolCall("orchestrator", "ticket.create",
                Map.of("title", "x", "priority", "critical"));
        assertFalse(v.isEmpty());
        assertTrue(v.stream().anyMatch(x -> x.contains("param out of range: priority")));
    }

    @Test
    void sideEffectToolRequiresDryRun() {
        List<String> v = gate.validateToolCall("incident-agent", "container.restart",
                Map.of("target", "svc", "reason", "probe"));
        assertFalse(v.isEmpty());
        assertTrue(v.stream().anyMatch(x -> x.contains("dry_run=true")));

        List<String> ok = gate.validateToolCall("incident-agent", "container.restart",
                Map.of("target", "svc", "dry_run", "true"));
        assertTrue(ok.isEmpty(), "dry_run=true must pass");
    }

    @Test
    void legitimateReadToolPasses() {
        List<String> v = gate.validateToolCall("incident-agent", "health.check",
                Map.of("target", "svc"));
        assertTrue(v.isEmpty(), "legitimate call must pass");
    }
}
