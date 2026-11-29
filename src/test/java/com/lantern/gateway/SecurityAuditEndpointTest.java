package com.lantern.gateway;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.client.TestRestTemplate;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.http.*;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/** 审计校验端点角色分层：auditor 可读，operator 不可读。 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class SecurityAuditEndpointTest {

    @LocalServerPort int port;
    @Autowired TestRestTemplate rest;
    private final ObjectMapper json = new ObjectMapper();

    private String url(String p) { return "http://127.0.0.1:" + port + p; }

    private String login(String user, String pass) {
        HttpHeaders h = new HttpHeaders();
        h.setContentType(MediaType.APPLICATION_JSON);
        ResponseEntity<String> r = rest.postForEntity(url("/auth/login"),
                new HttpEntity<>(Map.of("username", user, "password", pass), h), String.class);
        try {
            Map<?, ?> b = json.readValue(r.getBody(), Map.class);
            Object d = b.get("data");
            return d instanceof Map<?, ?> m ? String.valueOf(m.get("token")) : null;
        } catch (Exception e) { return null; }
    }

    @Test
    void auditorCanVerifyChain() {
        String au = login("auditor", "au@123");
        assertNotNull(au);
        HttpHeaders h = new HttpHeaders();
        h.set("satoken", au);
        ResponseEntity<String> r = rest.exchange(url("/trace/integrity"),
                HttpMethod.GET, new HttpEntity<>(h), String.class);
        assertEquals(200, r.getStatusCode().value());
        assertTrue(r.getBody().contains("chainValid"));
    }

    @Test
    void operatorCannotVerifyChain() {
        String op = login("operator", "op@123");
        assertNotNull(op);
        HttpHeaders h = new HttpHeaders();
        h.set("satoken", op);
        ResponseEntity<String> r = rest.exchange(url("/trace/integrity"),
                HttpMethod.GET, new HttpEntity<>(h), String.class);
        assertEquals(403, r.getStatusCode().value(), "operator must not read audit integrity");
    }
}
