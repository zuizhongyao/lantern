package com.lantern.gateway.router;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * L3 LLM 兜底：OpenAI 兼容 /chat/completions 的真实调用实现。
 *
 * 设计纪律（与其余三层一致：约束写在架构里，不写在提示词里）：
 *  1) 只在 L1 规则未命中且 L2 kNN 不足判据时调用——成本与延迟只花在真正模糊的输入上；
 *  2) 模型输出不是命令，只是一份「建议」：intent 必须落在 TAXONOMY 白名单内、
 *     confidence 必须是 [0,1] 数值、低于阈值一律作废。模型无法自造意图、无法扩大权限；
 *  3) 任何异常（无 Key / 超时 / 非 2xx / JSON 不可解析 / 意图越界）都返回降级，
 *     由 IntentRouter 转澄清——**绝不因为模型不可用就猜一个意图**；
 *  4) 提示词里显式声明「不许返回白名单外的值」，但真正的边界是代码里的白名单校验，
 *     提示词只是减少无效往返。
 *
 * 传输层用 JDK 内置 HttpClient 而非 WebClient：治理链在 SaReactorHolder.sync() 内同步执行，
 * 在 reactor-netty 事件循环线程上调用 Mono.block() 会直接抛「blocking not supported」。
 * 这与既有实现（治理链内已用 JdbcTemplate 同步访问 H2）保持一致；
 * 生产化建议把整条链改成全异步或 offload 到 boundedElastic，见 THREAT_MODEL 残险清单。
 */
@Component
public class LlmIntentClassifier {

    private static final Logger log = LoggerFactory.getLogger(LlmIntentClassifier.class);

    private final boolean enabled;
    private final String baseUrl;
    private final String apiKey;
    private final String model;
    private final int timeoutMs;
    private final double minConfidence;
    private final int maxInputChars;
    private final HttpClient http;
    private final ObjectMapper json;

    @Autowired
    public LlmIntentClassifier(
            @Value("${lantern.llm.enabled:false}") boolean enabled,
            @Value("${lantern.llm.base-url:https://api.openai.com/v1}") String baseUrl,
            @Value("${lantern.llm.api-key:}") String apiKey,
            @Value("${lantern.llm.model:gpt-4o-mini}") String model,
            @Value("${lantern.llm.timeout-ms:1500}") int timeoutMs,
            @Value("${lantern.llm.min-confidence:0.7}") double minConfidence,
            @Value("${lantern.llm.max-input-chars:512}") int maxInputChars,
            ObjectMapper json) {
        this.enabled = enabled;
        this.baseUrl = baseUrl == null ? "" : baseUrl.strip();
        this.apiKey = apiKey == null ? "" : apiKey.strip();
        this.model = model == null || model.isBlank() ? "gpt-4o-mini" : model.strip();
        this.timeoutMs = timeoutMs <= 0 ? 1500 : timeoutMs;
        this.minConfidence = minConfidence <= 0 || minConfidence > 1 ? 0.7 : minConfidence;
        this.maxInputChars = maxInputChars <= 0 ? 512 : maxInputChars;
        this.json = json;
        this.http = HttpClient.newBuilder()
                .connectTimeout(Duration.ofMillis(this.timeoutMs))
                .build();
    }

    /** 测试/无容器场景：显式指定端点与密钥，默认 1.5s 超时、0.7 阈值。 */
    public static LlmIntentClassifier forEndpoint(String baseUrl, String apiKey, String model,
                                                 int timeoutMs, double minConfidence,
                                                 ObjectMapper json) {
        return new LlmIntentClassifier(true, baseUrl, apiKey, model, timeoutMs, minConfidence, 512, json);
    }

    /** 显式关闭的实例：供不依赖模型的单测构造 IntentRouter 使用。 */
    public static LlmIntentClassifier disabled() {
        return new LlmIntentClassifier(false, "", "", "gpt-4o-mini", 1500, 0.7, 512,
                new ObjectMapper());
    }

    /** 是否具备调用的最低条件（开关打开 + 有密钥）。缺一即结构性降级，不发请求。 */
    public boolean available() {
        return enabled && !apiKey.isBlank() && !baseUrl.isBlank();
    }

    public double minConfidence() {
        return minConfidence;
    }

    public String model() {
        return model;
    }

    /** 只读运行状态：不含密钥，供 /health 与排障确认「到底接没接、为什么在降级」。 */
    public Map<String, Object> status() {
        Map<String, Object> s = new LinkedHashMap<>();
        s.put("enabled", enabled);
        s.put("available", available());
        s.put("model", model);
        s.put("endpoint", baseUrl.isBlank() ? "" : baseUrl);
        s.put("apiKeyConfigured", !apiKey.isBlank());
        s.put("timeoutMs", timeoutMs);
        s.put("minConfidence", minConfidence);
        if (!enabled) s.put("degradeReason", "llm=disabled");
        else if (apiKey.isBlank()) s.put("degradeReason", "llm=no_api_key");
        else if (baseUrl.isBlank()) s.put("degradeReason", "llm=no_endpoint");
        else s.put("degradeReason", "");
        return s;
    }

    /** L3 采纳的裁决：意图已在白名单内、置信度已过阈值。 */
    public record Verdict(String intent, double confidence, String model, long latencyMs) {}

    /** 降级或采纳的统一结果；reason 会写进路由 rationale / 澄清响应，便于解释「为什么没猜」。 */
    public record Result(Optional<Verdict> verdict, String reason) {
        static Result degrade(String reason) {
            return new Result(Optional.empty(), reason);
        }
    }

    /**
     * 请求模型判定意图。任何失败都返回带 reason 的降级结果，不抛异常——
     * 路由链不该因为外部模型不可用而 5xx。
     */
    public Result classify(String rawInput, Collection<String> allowedIntents) {
        if (!enabled) return Result.degrade("llm=disabled");
        if (apiKey.isBlank()) return Result.degrade("llm=no_api_key");
        if (baseUrl.isBlank()) return Result.degrade("llm=no_endpoint");

        String input = rawInput == null ? "" : rawInput.strip();
        if (input.length() > maxInputChars) input = input.substring(0, maxInputChars);

        long started = System.currentTimeMillis();
        try {
            HttpRequest request = HttpRequest.newBuilder(URI.create(endpoint()))
                    .timeout(Duration.ofMillis(timeoutMs))
                    .header("Content-Type", "application/json")
                    .header("Authorization", "Bearer " + apiKey)
                    .POST(HttpRequest.BodyPublishers.ofString(
                            buildPayload(input, allowedIntents), StandardCharsets.UTF_8))
                    .build();
            HttpResponse<String> response = http.send(request,
                    HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            long latency = System.currentTimeMillis() - started;

            if (response.statusCode() / 100 != 2) {
                return Result.degrade("llm=http_" + response.statusCode());
            }
            return parse(response.body(), allowedIntents, latency);
        } catch (java.net.http.HttpTimeoutException e) {
            return Result.degrade("llm=timeout");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return Result.degrade("llm=interrupted");
        } catch (Exception e) {
            log.warn("L3 LLM fallback degraded: {}", e.toString());
            return Result.degrade("llm=" + e.getClass().getSimpleName());
        }
    }

    private String endpoint() {
        String base = baseUrl.replaceAll("/+$", "");
        return base.endsWith("/chat/completions") ? base : base + "/chat/completions";
    }

    private String buildPayload(String input, Collection<String> allowedIntents) throws Exception {
        String system = """
                你是企业 AI 网关的意图分类器。只能从下列意图 ID 中选择恰好一个：
                %s
                要求：
                1) 只输出一行严格 JSON，不要 Markdown、不要解释：
                   {"intent":"<上述某个 ID 或 none>","confidence":<0 到 1 的小数>}
                2) 不属于上述任何一类时，intent 填 none、confidence 填 0；
                3) 不确定就降低 confidence，不要为了给答案而编造意图。
                """.formatted(String.join(", ", allowedIntents));

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("model", model);
        body.put("temperature", 0);
        body.put("max_tokens", 64);
        body.put("response_format", Map.of("type", "json_object"));
        body.put("messages", List.of(
                Map.of("role", "system", "content", system),
                Map.of("role", "user", "content", input)));
        return json.writeValueAsString(body);
    }

    /**
     * 解析并校验模型输出。三道闸：JSON 可解析 → intent 在白名单 → confidence 在 [0,1] 且过阈值。
     * 任一道不过即作废；模型说什么都不构成授权。
     */
    private Result parse(String body, Collection<String> allowedIntents, long latency) {
        try {
            JsonNode root = json.readTree(body);
            String content = root.path("choices").path(0).path("message").path("content").asText("");
            JsonNode verdict = json.readTree(unfence(content));

            String intent = verdict.path("intent").asText("").strip();
            double confidence = verdict.path("confidence").asDouble(Double.NaN);

            if (intent.isEmpty() || "none".equalsIgnoreCase(intent)) {
                return Result.degrade("llm=no_intent");
            }
            if (!allowedIntents.contains(intent)) {
                // 模型自造或越界意图：直接作废，绝不进入 Route Gate。
                log.warn("L3 returned intent outside whitelist, voided: {}", intent);
                return Result.degrade("llm=intent_not_allowed");
            }
            if (Double.isNaN(confidence) || confidence < 0 || confidence > 1) {
                return Result.degrade("llm=confidence_out_of_range");
            }
            if (confidence < minConfidence) {
                return Result.degrade("llm=below_threshold");
            }
            return new Result(Optional.of(new Verdict(intent, confidence, model, latency)), "llm=ok");
        } catch (Exception e) {
            return Result.degrade("llm=unparsable");
        }
    }

    /** 部分兼容网关会无视 response_format，把 JSON 包在 ```json 围栏里。 */
    private static String unfence(String content) {
        String s = content == null ? "" : content.strip();
        if (!s.startsWith("```")) return s;
        int firstNewline = s.indexOf('\n');
        if (firstNewline < 0) return s;
        int lastFence = s.lastIndexOf("```");
        return lastEnd(s, firstNewline, lastFence);
    }

    private static String lastEnd(String s, int from, int fence) {
        return fence > from ? s.substring(from + 1, fence).strip() : s.substring(from + 1).strip();
    }
}