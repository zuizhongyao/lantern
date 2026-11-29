package com.lantern.gateway;

import com.lantern.gateway.store.GatewayStore;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;

import static org.junit.jupiter.api.Assertions.*;

/**
 * 幂等不变量：同一 (idempotencyKey, toolName) 只能登记一次，
 * 重放被唯一约束拒绝——这是防重放攻击的可执行证明。
 */
@SpringBootTest
class SecurityIdempotencyTest {

    @Autowired GatewayStore store;

    @Test
    void firstClaimSucceedsAndDuplicateIsRejected() {
        String key = "replay-test-" + java.util.UUID.randomUUID();
        long before = store.sideEffectCount();

        assertTrue(store.claimIdempotency(key, "agent.dispatch", "run-1", "route-1"),
                "first claim must succeed");
        assertFalse(store.claimIdempotency(key, "agent.dispatch", "run-2", "route-2"),
                "duplicate claim must be rejected");
        assertEquals(before + 1, store.sideEffectCount(), "only one ledger row per key");
    }

    @Test
    void differentToolsCanShareKey() {
        String key = "multi-tool-" + java.util.UUID.randomUUID();
        assertTrue(store.claimIdempotency(key, "tool.a", "r1", "q1"));
        assertTrue(store.claimIdempotency(key, "tool.b", "r2", "q2"),
                "same key with different tool is a distinct side effect");
    }
}
