package com.lantern.gateway;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.lantern.gateway.api.AuthController;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.client.TestRestTemplate;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.http.*;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/**
 * 会话安全不变量（红队视角）：
 *   1. 口令以 BCrypt 哈希存储，源码无明文；
 *   2. 连续失败触发临时锁定；
 *   3. logout 后 Token 立即失效。
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class SecuritySessionTest {

    @LocalServerPort int port;
    @Autowired TestRestTemplate rest;
    private final ObjectMapper json = new ObjectMapper();

    private String url(String path) { return "http://127.0.0.1:" + port + path; }

    private ResponseEntity<String> login(String user, String pass) {
        HttpHeaders h = new HttpHeaders();
        h.setContentType(MediaType.APPLICATION_JSON);
        return rest.postForEntity(url("/auth/login"),
                new HttpEntity<>(Map.of("username", user, "password", pass), h), String.class);
    }

    private String token(ResponseEntity<String> resp) {
        try {
            Map<?, ?> body = json.readValue(resp.getBody(), Map.class);
            Object data = body.get("data");
            return data instanceof Map<?, ?> d ? String.valueOf(d.get("token")) : null;
        } catch (Exception e) { return null; }
    }

    private int code(ResponseEntity<String> resp) {
        try { return ((Number) json.readValue(resp.getBody(), Map.class).get("code")).intValue(); }
        catch (Exception e) { return -1; }
    }

    @Test
    void passwordsStoredAsBcryptHashNotPlaintext() {
        for (var entry : AuthController.ACCOUNTS.entrySet()) {
            String stored = entry.getValue()[0];
            assertTrue(stored.startsWith("$2a$") || stored.startsWith("$2b$"),
                    "password must be BCrypt hash, not plaintext: " + entry.getKey());
            assertFalse(stored.contains("op@123") || stored.contains("ap@123")
                            || stored.contains("au@123") || stored.contains("ad@123"),
                    "plaintext password must not appear in account table");
        }
    }

    @Test
    void validPlaintextPasswordStillLogsIn() {
        ResponseEntity<String> resp = login("operator", "op@123");
        assertEquals(200, resp.getStatusCode().value());
        assertNotNull(token(resp), "demo password must still work after hashing");
    }

    @Test
    void fiveFailuresLockAccount() {
        AuthController.resetFailures("auditor");
        for (int i = 0; i < 5; i++) {
            assertEquals(401, code(login("auditor", "wrong-" + i)),
                    "attempt " + (i + 1) + " should fail with 401");
        }
        // 第 6 次即便口令正确也被锁定（423）。
        assertEquals(423, code(login("auditor", "au@123")),
                "account must be locked after max attempts");
        AuthController.resetFailures("auditor");
    }

    @Test
    void logoutInvalidatesToken() {
        String token = token(login("operator", "op@123"));
        assertNotNull(token);

        HttpHeaders h = new HttpHeaders();
        h.set("satoken", token);
        ResponseEntity<String> out = rest.exchange(url("/auth/logout"),
                HttpMethod.POST, new HttpEntity<>(h), String.class);
        assertEquals(200, out.getStatusCode().value());

        // logout 后同一 Token 访问受保护端点应被拒。
        ResponseEntity<String> after = rest.exchange(url("/auth/me"),
                HttpMethod.GET, new HttpEntity<>(h), String.class);
        assertEquals(403, after.getStatusCode().value(), "token must be invalid after logout");
    }
}
