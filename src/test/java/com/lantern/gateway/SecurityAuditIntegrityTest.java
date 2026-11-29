package com.lantern.gateway;

import com.lantern.gateway.api.GatewayService;
import com.lantern.gateway.store.GatewayStore;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/**
 * 审计完整性不变量（「决策即证据」的可执行证明）：
 *   1. 正常写入的哈希链校验通过；
 *   2. 篡改任一历史事件会被检测并定位断点；
 *   3. 篡改后恢复原值，链重新有效（避免污染共享内存库）。
 */
@SpringBootTest
class SecurityAuditIntegrityTest {

    @Autowired GatewayStore store;
    @Autowired GatewayService service;

    @Test
    void intactChainVerifies() {
        Map<String, Object> report = store.verifyIntegrity();
        assertEquals(Boolean.TRUE, report.get("chainValid"),
                "intact chain must verify; report=" + report);
        assertEquals("", report.get("brokenAt"));
    }

    @Test
    void tamperedEventBreaksChainThenRecovers() {
        service.route("redis 挂了，今晚没人值班", null);
        String eventId = store.anyEventId();
        assertNotNull(eventId);
        String original = store.outputRefOf(eventId);

        try {
            store.tamperForTest(eventId, "forged-output");
            Map<String, Object> report = store.verifyIntegrity();
            assertEquals(Boolean.FALSE, report.get("chainValid"), "tampering must be detected");
            assertEquals(eventId, report.get("brokenAt"), "first broken link must be located");
        } finally {
            // 恢复原值，避免污染共享 H2 内存库影响其他测试。
            store.tamperForTest(eventId, original);
        }

        Map<String, Object> after = store.verifyIntegrity();
        assertEquals(Boolean.TRUE, after.get("chainValid"), "chain must recover after restore");
    }
}
