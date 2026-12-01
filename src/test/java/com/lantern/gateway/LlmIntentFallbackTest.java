package com.lantern.gateway;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.lantern.gateway.domain.RouteDecision;
import com.lantern.gateway.router.IntentRouter;
import com.lantern.gateway.router.LlmIntentClassifier;
import com.lantern.gateway.router.SafetyChannel;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

/**
 * L3 LLM 兜底的真实 HTTP 往返测试。
 *
 * 用 JDK 内置 HttpServer 起一个假的 OpenAI 兼容端点（零外部依赖，clone 即跑），
 * 验证四件事：
 *   1) 真的发出了 /chat/completions 请求，模型裁决能一路变成 RouteDecision；
 *   2) 模型自造/越界意图被代码白名单作废，不构成授权；
 *   3) 无 Key 时结构性降级，且**一次请求都不发**；
 *   4) 超时/非 2xx/坏 JSON 全部降级为澄清，绝不猜意图。
 *
 * 这些断言对应「约束写在架构里，不写在提示词里」——模型只是建议，边界在服务端。
 */
class LlmIntentFallbackTest {

    private HttpServer server;
    private final ObjectMapper json = new ObjectMapper();
    private final AtomicReference<String> lastRequestBody = new AtomicReference<>();
    private final AtomicReference<String> lastAuthHeader = new AtomicReference<>();
    private final AtomicInteger hits = new AtomicInteger();

    @BeforeEach
    void startFakeGateway() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/v1/chat/completions", this::handle);
        server.setExecutor(null);
        server.start();
    }

    @AfterEach
    void stop() {
        if (server != null) server.stop(0);
    }

    private String baseUrl() {
        return "http://127.0.0.1:" + server.getAddress().getPort() + "/v1";
    }

    /** 由子类/用例提前设置：假模型的 HTTP 状态码与 content 内容。 */
    private volatile int replyStatus = 200;
    private volatile String replyContent = "";
    private volatile long replyDelayMs = 0;

    private void handle(HttpExchange ex) throws IOException {
        hits.incrementAndGet();
        lastRequestBody.set(new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
        lastAuthHeader.set(ex.getRequestHeaders().getFirst("Authorization"));
        try {
            if (replyDelayMs > 0) Thread.sleep(replyDelayMs);
        } catch (InterruptedException ignored) {
            Thread.currentThread().interrupt();
        }
        String body = json.writeValueAsString(java.util.Map.of(
                "choices", java.util.List.of(java.util.Map.of(
                        "message", java.util.Map.of("role", "assistant", "content", replyContent)))));
        byte[] bytes = replyStatus / 100 == 2 ? body.getBytes(StandardCharsets.UTF_8)
                : "{\"error\":\"boom\"}".getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().add("Content-Type", "application/json");
        ex.sendResponseHeaders(replyStatus, bytes.length);
        try (OutputStream os = ex.getResponseBody()) {
            os.write(bytes);
        }
    }

    private IntentRouter routerWith(String apiKey, int timeoutMs) {
        LlmIntentClassifier l3 = LlmIntentClassifier.forEndpoint(
                baseUrl(), apiKey, "fake-model", timeoutMs, 0.7, json);
        return new IntentRouter(new SafetyChannel(), l3);
    }

    /** 一句 L1 规则不命中、L2 间隔也不足的业务口语，才会真走到 L3。 */
    private static final String AMBIGUOUS = "这批单子你看下怎么弄比较合适";

    @Test
    void modelVerdictBecomesRouteDecisionOverRealHttp() {
        replyContent = "{\"intent\":\"change.verify\",\"confidence\":0.92}";
        RouteDecision r = ((IntentRouter.Decision) routerWith("sk-test", 1500)
                .route(AMBIGUOUS, null)).route();

        assertEquals("llm", r.chosenPath(), "chosenPath must record L3 was the deciding layer");
        assertEquals("change.verify", r.intentPrimary());
        assertEquals("pending", r.gateStatus());
        assertTrue(r.rationale().contains("model=fake-model"), "rationale must carry model provenance");
        assertFalse(r.agentSet().isEmpty(), "a valid LLM verdict still goes through the contract");
        assertEquals(1, hits.get(), "exactly one call, no retry storm");
        assertTrue(lastRequestBody.get().contains("\"model\""), "payload must target chat/completions");
        assertEquals("Bearer sk-test", lastAuthHeader.get(), "key travels as Bearer header");
    }

    @Test
    void intentOutsideWhitelistIsVoided() {
        // 模型返回一个不存在的意图：哪怕格式完全合法，也必须在代码层作废。
        replyContent = "{\"intent\":\"system.admin\",\"confidence\":0.99}";
        IntentRouter.Outcome o = routerWith("sk-test", 1500).route(AMBIGUOUS, null);

        assertInstanceOf(IntentRouter.Ask.class, o, "out-of-whitelist intent must not become a decision");
        assertEquals("Q_GENERIC", ((IntentRouter.Ask) o).clarification().questionId());
        assertEquals("llm=intent_not_allowed", ((IntentRouter.Ask) o).clarification().detail());
    }

    @Test
    void lowModelConfidenceFallsBackToClarification() {
        replyContent = "{\"intent\":\"change.verify\",\"confidence\":0.42}";
        IntentRouter.Outcome o = routerWith("sk-test", 1500).route(AMBIGUOUS, null);

        assertInstanceOf(IntentRouter.Ask.class, o);
        assertEquals("llm=below_threshold", ((IntentRouter.Ask) o).clarification().detail());
    }

    @Test
    void noApiKeyDegradesStructurallyWithoutAnyRequest() {
        IntentRouter.Outcome o = routerWith("", 1500).route(AMBIGUOUS, null);

        assertInstanceOf(IntentRouter.Ask.class, o);
        assertEquals("llm=no_api_key", ((IntentRouter.Ask) o).clarification().detail());
        assertEquals(0, hits.get(), "no key must not even open a connection");
    }

    @Test
    void non2xxDegradesToClarification() {
        replyStatus = 429;
        IntentRouter.Outcome o = routerWith("sk-test", 1500).route(AMBIGUOUS, null);

        assertInstanceOf(IntentRouter.Ask.class, o);
        assertEquals("llm=http_429", ((IntentRouter.Ask) o).clarification().detail());
    }

    @Test
    void malformedJsonDegradesToClarification() {
        replyContent = "这不是 JSON";
        IntentRouter.Outcome o = routerWith("sk-test", 1500).route(AMBIGUOUS, null);

        assertInstanceOf(IntentRouter.Ask.class, o);
        assertEquals("llm=unparsable", ((IntentRouter.Ask) o).clarification().detail());
    }

    @Test
    void timeoutDegradesInsteadOfHanging() {
        replyDelayMs = 600;
        IntentRouter.Outcome o = routerWith("sk-test", 200).route(AMBIGUOUS, null);

        assertInstanceOf(IntentRouter.Ask.class, o);
        assertEquals("llm=timeout", ((IntentRouter.Ask) o).clarification().detail());
    }

    @Test
    void fencedJsonIsTolerated() {
        // 部分兼容网关无视 response_format，把 JSON 包进 ```json 围栏。
        replyContent = "```json\n{\"intent\":\"change.verify\",\"confidence\":0.88}\n```";
        RouteDecision r = ((IntentRouter.Decision) routerWith("sk-test", 1500)
                .route(AMBIGUOUS, null)).route();

        assertEquals("llm", r.chosenPath());
        assertEquals("change.verify", r.intentPrimary());
    }

    @Test
    void ruleLayerStillWinsAndLlmIsNeverCalled() {
        // 成本纪律：能由规则确定的请求，不该花一次模型调用。
        RouteDecision r = ((IntentRouter.Decision) routerWith("sk-test", 1500)
                .route("redis 挂了，今晚没人值班", null)).route();

        assertEquals("rule", r.chosenPath());
        assertEquals(0, hits.get(), "L1 hit must short-circuit before L3");
    }
}