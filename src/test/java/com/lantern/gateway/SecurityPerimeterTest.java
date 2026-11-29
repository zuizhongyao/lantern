package com.lantern.gateway;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.lantern.gateway.filter.PerimeterFilter;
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
 * 边界防护不变量：
 *   1. 所有响应带安全响应头（OWASP ASVS 14.4）；
 *   2. 超长 input 被 400 拒绝（资源耗尽防护）；
 *   3. 令牌桶限流生效（429）。
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class SecurityPerimeterTest {

    @LocalServerPort int port;
    @Autowired TestRestTemplate rest;
    @Autowired PerimeterFilter perimeter;
    private final ObjectMapper json = new ObjectMapper();

    private String url(String p) { return "http://127.0.0.1:" + port + p; }

    private String login(String u, String p) {
        HttpHeaders h = new HttpHeaders();
        h.setContentType(MediaType.APPLICATION_JSON);
        ResponseEntity<String> r = rest.postForEntity(url("/auth/login"),
                new HttpEntity<>(Map.of("username", u, "password", p), h), String.class);
        try {
            Map<?, ?> b = json.readValue(r.getBody(), Map.class);
            Object d = b.get("data");
            return d instanceof Map<?, ?> m ? String.valueOf(m.get("token")) : null;
        } catch (Exception e) { return null; }
    }

    @Test
    void securityHeadersPresent() {
        ResponseEntity<String> r = rest.getForEntity(url("/health"), String.class);
        assertEquals("nosniff", r.getHeaders().getFirst("X-Content-Type-Options"));
        assertEquals("DENY", r.getHeaders().getFirst("X-Frame-Options"));
        assertNotNull(r.getHeaders().getFirst("Content-Security-Policy"));
        assertEquals("no-referrer", r.getHeaders().getFirst("Referrer-Policy"));
    }

    @Test
    void sensitiveEndpointsNotCached() {
        ResponseEntity<String> r = rest.getForEntity(url("/health"), String.class);
        // health 是公开探针，不应缓存；敏感端点单独校验。
        HttpHeaders h = new HttpHeaders();
        String au = login("auditor", "au@123");
        h.set("satoken", au);
        ResponseEntity<String> trace = rest.exchange(url("/trace/integrity"),
                HttpMethod.GET, new HttpEntity<>(h), String.class);
        assertEquals("no-store", trace.getHeaders().getFirst("Cache-Control"));
    }

    @Test
    void oversizedInputRejected() {
        String op = login("operator", "op@123");
        assertNotNull(op);
        String huge = "redis 挂了 " + "x".repeat(3000);
        URI uri = URI.create(url("/agent/run?input=")
                + URLEncoder.encode(huge, StandardCharsets.UTF_8));
        HttpHeaders h = new HttpHeaders();
        h.set("satoken", op);
        ResponseEntity<String> r = rest.exchange(uri, HttpMethod.GET,
                new HttpEntity<>(h), String.class);
        assertEquals(400, r.getStatusCode().value(), "oversized input must be rejected");
    }

    @Test
    void rateLimitReturns429() {
        perimeter.resetBucketsForTest();
        int hits = 0;
        int rejected = 0;
        // 连续打公开端点，超过 60/min 后应出现 429。
        for (int i = 0; i < 70; i++) {
            ResponseEntity<String> r = rest.getForEntity(url("/safety:check?q=hello"), String.class);
            hits++;
            if (r.getStatusCode().value() == 429) rejected++;
        }
        assertTrue(rejected > 0, "rate limiter must reject excess requests (hits=" + hits + ")");
        perimeter.resetBucketsForTest();
    }
}
