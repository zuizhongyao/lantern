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

/**
 * 鉴权层不变量（真实 HTTP，走 SaReactorFilter）：
 *   1. health 放行、无 Token 访问受保护端点 → 403；
 *   2. 错误密码 → 401；
 *   3. operator 可路由但不可审批/不可读审计（角色分层）；
 *   4. approver 可审批、auditor 可读审计；
 *   5. 身份由鉴权层注入治理链，请求体伪造的 actor 不生效。
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class AuthIntegrationTest {

    @LocalServerPort int port;
    @Autowired TestRestTemplate rest;
    private final ObjectMapper json = new ObjectMapper();

    private String url(String path) { return "http://127.0.0.1:" + port + path; }

    /** 登录取 Token；失败返回 null。SaResult 返回 text/plain，用 String 接收再解析。 */
    private String login(String user, String pass) {
        HttpHeaders h = new HttpHeaders();
        h.setContentType(MediaType.APPLICATION_JSON);
        ResponseEntity<String> resp = rest.postForEntity(url("/auth/login"),
                new HttpEntity<>(Map.of("username", user, "password", pass), h), String.class);
        try {
            Map<?, ?> body = json.readValue(resp.getBody(), Map.class);
            Number code = (Number) body.get("code");
            if (code == null || code.intValue() != 200) return null;
            Object data = body.get("data");
            return data instanceof Map<?, ?> d ? String.valueOf(d.get("token")) : null;
        } catch (Exception e) {
            return null;
        }
    }

    private HttpHeaders auth(String token) {
        HttpHeaders h = new HttpHeaders();
        h.setContentType(MediaType.APPLICATION_JSON);
        if (token != null) h.set("satoken", token);
        return h;
    }

    private Map<?, ?> body(ResponseEntity<String> resp) {
        try { return json.readValue(resp.getBody(), Map.class); }
        catch (Exception e) { throw new AssertionError("not json: " + resp.getBody(), e); }
    }

    @Test
    void healthIsPublic() {
        ResponseEntity<String> resp = rest.getForEntity(url("/health"), String.class);
        assertEquals(200, resp.getStatusCode().value());
    }

    @Test
    void wrongPasswordRejected() {
        assertNull(login("operator", "wrong"));
    }

    @Test
    void noTokenCannotRoute() {
        HttpHeaders h = new HttpHeaders();
        h.setContentType(MediaType.APPLICATION_JSON);
        ResponseEntity<String> resp = rest.postForEntity(url("/intents:route"),
                new HttpEntity<>(Map.of("input", "redis 挂了，今晚没人值班"), h), String.class);
        assertEquals(403, resp.getStatusCode().value(), "no token must be refused with HTTP 403");
    }

    @Test
    void operatorCanRouteButCannotApprove() {
        String token = login("operator", "op@123");
        assertNotNull(token, "operator should login");

        ResponseEntity<String> route = rest.postForEntity(url("/intents:route"),
                new HttpEntity<>(Map.of("input", "redis 挂了，今晚没人值班"), auth(token)), String.class);
        assertEquals(200, route.getStatusCode().value());
        assertEquals("operator", body(route).get("actor"), "actor must be injected from auth");

        ResponseEntity<String> hitl = rest.postForEntity(url("/hitl/requests/r1:decide"),
                new HttpEntity<>(Map.of("decision", "approve", "reason", "确认后执行此变更", "actor", "forged"), auth(token)),
                String.class);
        assertEquals(403, hitl.getStatusCode().value(), "operator must NOT approve");
    }

    @Test
    void approverCanDecideHitlAndActorCannotBeForged() {
        String token = login("approver", "ap@123");
        assertNotNull(token);
        ResponseEntity<String> resp = rest.postForEntity(url("/hitl/requests/r1:decide"),
                new HttpEntity<>(Map.of("decision", "approve", "reason", "确认后执行此变更", "actor", "forged"), auth(token)),
                String.class);
        assertEquals(200, resp.getStatusCode().value());
        assertEquals("approver", body(resp).get("decidedBy"), "server identity overrides request actor");
    }

    @Test
    void traceRoleSegregation() {
        String op = login("operator", "op@123");
        String au = login("auditor", "au@123");
        assertNotNull(op);
        assertNotNull(au);

        ResponseEntity<String> denied = rest.exchange(url("/trace/runs/x"),
                HttpMethod.GET, new HttpEntity<>(auth(op)), String.class);
        assertEquals(403, denied.getStatusCode().value(), "operator must NOT read audit trace");

        ResponseEntity<String> allowed = rest.exchange(url("/trace/runs/x"),
                HttpMethod.GET, new HttpEntity<>(auth(au)), String.class);
        assertEquals(200, allowed.getStatusCode().value(), "auditor may read trace");
    }
}
