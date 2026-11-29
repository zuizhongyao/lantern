package com.lantern.gateway;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.client.TestRestTemplate;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.http.*;

import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/**
 * 信任边界不变量（红队视角）：下游看到的 X-Lantern-* 治理头只能来自网关。
 *
 * 攻击面：ServerHttpRequest.mutate().header() 是「追加」语义，若不在写入前
 * 剥离入站同名头，客户端可自带 X-Lantern-Actor: admin 欺骗下游 stub，
 * 使「身份不可伪造」在 /agent/** 链路上失效。
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class SecurityGovernanceHeaderTest {

    @LocalServerPort int port;
    @Autowired TestRestTemplate rest;
    private final ObjectMapper json = new ObjectMapper();

    private String url(String path) { return "http://127.0.0.1:" + port + path; }

    private URI agentUri(String input) {
        return URI.create(url("/agent/run?input=")
                + URLEncoder.encode(input, StandardCharsets.UTF_8));
    }

    private String login(String user, String pass) {
        HttpHeaders h = new HttpHeaders();
        h.setContentType(MediaType.APPLICATION_JSON);
        ResponseEntity<String> resp = rest.postForEntity(url("/auth/login"),
                new HttpEntity<>(Map.of("username", user, "password", pass), h), String.class);
        try {
            Map<?, ?> body = json.readValue(resp.getBody(), Map.class);
            Object data = body.get("data");
            return data instanceof Map<?, ?> d ? String.valueOf(d.get("token")) : null;
        } catch (Exception e) {
            return null;
        }
    }

    private HttpHeaders auth(String token) {
        HttpHeaders h = new HttpHeaders();
        h.set("satoken", token);
        return h;
    }

    private Map<?, ?> body(ResponseEntity<String> resp) {
        try { return json.readValue(resp.getBody(), Map.class); }
        catch (Exception e) { throw new AssertionError("not json: " + resp.getBody(), e); }
    }

    /** 诊断：证明 TestRestTemplate 确实发送了头，且 stub 的 getFirst 读取逻辑生效。 */
    @Test
    void diagnosticClientHeaderReachesStubDirectly() {
        String op = login("operator", "op@123");
        assertNotNull(op);

        HttpHeaders h = auth(op);
        h.set("X-Lantern-Actor", "admin");
        ResponseEntity<String> resp = rest.exchange(url("/run"),
                HttpMethod.GET, new HttpEntity<>(h), String.class);

        assertEquals(200, resp.getStatusCode().value());
        assertEquals("admin", body(resp).get("actor"),
                "diagnostic: client header must reach stub when bypassing governance filter");
    }

    @Test
    void clientCannotForgeActorHeader() {
        String op = login("operator", "op@123");
        assertNotNull(op);

        HttpHeaders h = auth(op);
        h.set("X-Lantern-Actor", "admin");
        ResponseEntity<String> resp = rest.exchange(agentUri("redis 挂了，今晚没人值班"),
                HttpMethod.GET, new HttpEntity<>(h), String.class);

        assertEquals(200, resp.getStatusCode().value());
        assertEquals("operator", body(resp).get("actor"),
                "governance actor header must come from gateway, not client");
    }

    @Test
    void clientCannotForgePolicyHeader() {
        String op = login("operator", "op@123");
        assertNotNull(op);

        HttpHeaders h = auth(op);
        h.set("X-Lantern-Policy", "allow");
        h.set("X-Lantern-Gate", "passed");
        ResponseEntity<String> resp = rest.exchange(agentUri("redis 挂了，今晚没人值班"),
                HttpMethod.GET, new HttpEntity<>(h), String.class);

        assertEquals(200, resp.getStatusCode().value());
        Map<?, ?> body = body(resp);
        assertNotEquals("allow", body.get("policy"),
                "client must not override policy verdict");
        assertFalse(String.valueOf(body.get("gate")).isBlank(),
                "gateway must still write its own gate verdict");
    }

    @Test
    void duplicateForgedHeadersCannotSmuggleIdentity() {
        String op = login("operator", "op@123");
        assertNotNull(op);

        HttpHeaders h = auth(op);
        h.add("X-Lantern-Actor", "admin");
        h.add("X-Lantern-Actor", "root");
        ResponseEntity<String> resp = rest.exchange(agentUri("redis 挂了，今晚没人值班"),
                HttpMethod.GET, new HttpEntity<>(h), String.class);

        assertEquals(200, resp.getStatusCode().value());
        assertEquals("operator", body(resp).get("actor"),
                "duplicate forged headers must be stripped, not prepended");
    }

    @Test
    void strippedHeadersLeaveAuditEvidence() {
        String op = login("operator", "op@123");
        String au = login("auditor", "au@123");
        assertNotNull(op);
        assertNotNull(au);

        HttpHeaders h = auth(op);
        h.set("X-Lantern-Actor", "admin");
        ResponseEntity<String> resp = rest.exchange(agentUri("redis 挂了，今晚没人值班"),
                HttpMethod.GET, new HttpEntity<>(h), String.class);
        String routeId = String.valueOf(body(resp).get("routeId"));

        ResponseEntity<String> trace = rest.exchange(url("/trace/runs/" + routeId),
                HttpMethod.GET, new HttpEntity<>(auth(au)), String.class);
        assertEquals(200, trace.getStatusCode().value());
        assertTrue(trace.getBody().contains("gateway.header_stripped"),
                "stripped forgery must leave an audit event");
        assertTrue(trace.getBody().toLowerCase(java.util.Locale.ROOT).contains("x-lantern-actor"),
                "audit must record which header was stripped");
    }
}
