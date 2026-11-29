package com.lantern.gateway.store;

import com.lantern.gateway.domain.RouteDecision;
import com.lantern.gateway.domain.TraceEvent;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * 持久化：H2 内存库（零容器，clone 即可跑）。
 * 事实层逐字保留、永不摘要；按 traceId 可回放。
 *
 * 审计完整性（本版新增）：
 *   trace_event 采用哈希链 + HMAC-SHA256 签名——每条事件的 entry_hash 由
 *   「前一条 entry_hash + 本条事实字段 + HMAC 密钥」计算，任何对历史事件的
 *   篡改都会导致后续链断裂，verifyIntegrity() 可定位首个断点。
 *   这是「决策即证据」从口号到可验证证据的落地。
 */
@Repository
public class GatewayStore {

    private static final String GENESIS = "0".repeat(64);
    private static final String HMAC_ALGO = "HmacSHA256";
    private static final String KEY_ENV = "LANTERN_AUDIT_HMAC_KEY";
    private static final String DEFAULT_KEY = "lantern-demo-audit-key-change-in-production";

    private final JdbcTemplate jdbc;
    private final byte[] hmacKey;

    public GatewayStore(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
        String key = System.getenv(KEY_ENV);
        this.hmacKey = (key == null || key.isBlank() ? DEFAULT_KEY : key)
                .getBytes(StandardCharsets.UTF_8);
    }

    public void saveRoute(RouteDecision r) {
        jdbc.update("""
                INSERT INTO route_decision (id, input_ref, intent_primary, confidence, chosen_path,
                    rationale, risk_tier, agent_set, policy_ref, gate_status, versions, injected,
                    replay, created_at, updated_at)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """,
                r.routeId(), r.inputRef(), r.intentPrimary(), r.confidence(), r.chosenPath(),
                r.rationale(), r.riskTier(), String.valueOf(r.agentSet()),
                String.valueOf(r.policyRef()), r.gateStatus(), String.valueOf(r.versions()),
                r.injected() ? 1 : 0, r.replay() ? 1 : 0,
                r.createdAt(), r.createdAt());
    }

    public void updateGate(String routeId, String status) {
        jdbc.update("UPDATE route_decision SET gate_status=? WHERE id=?", status, routeId);
    }

    public Map<String, Object> getRoute(String routeId) {
        List<Map<String, Object>> rows = jdbc.queryForList(
                "SELECT * FROM route_decision WHERE id=?", routeId);
        return rows.isEmpty() ? null : rows.get(0);
    }

    /** 写审计事件并接入哈希链。synchronized 保证「查尾→计算→写入」原子性。 */
    public synchronized void saveTrace(TraceEvent e) {
        String prev = lastHash();
        String entry = computeEntryHash(prev, e);
        jdbc.update("""
                INSERT INTO trace_event (id, trace_id, route_id, run_id, span_id, parent_span_id,
                    agent_id, actor, action, input_ref, output_ref, latency_ms, injected, replay,
                    created_at, updated_at, prev_hash, entry_hash)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """,
                e.eventId(), e.traceId(), e.routeId(), e.runId(), e.spanId(), e.parentSpanId(),
                e.agentId(), e.actor(), e.action(), e.inputRef(), e.outputRef(), e.latencyMs(),
                e.injected() ? 1 : 0, e.replay() ? 1 : 0,
                e.createdAt().toString(), e.createdAt().toString(), prev, entry);
    }

    private String lastHash() {
        List<String> rows = jdbc.queryForList(
                "SELECT entry_hash FROM trace_event ORDER BY seq DESC LIMIT 1", String.class);
        return rows.isEmpty() ? GENESIS : rows.get(0);
    }

    /** HMAC-SHA256(prev_hash | 事实字段)，事实字段用 \u001f 分隔防止拼接歧义。 */
    private String computeEntryHash(String prev, TraceEvent e) {
        String fields = String.join("\u001f",
                e.eventId(), e.traceId(), e.routeId(), e.runId(), e.spanId(),
                String.valueOf(e.parentSpanId()), String.valueOf(e.agentId()),
                e.actor(), e.action(), String.valueOf(e.inputRef()),
                String.valueOf(e.outputRef()), String.valueOf(e.latencyMs()),
                String.valueOf(e.injected()), String.valueOf(e.replay()),
                e.createdAt().toString());
        return hmac(prev + "\u001f" + fields);
    }

    private String hmac(String data) {
        try {
            Mac mac = Mac.getInstance(HMAC_ALGO);
            mac.init(new SecretKeySpec(hmacKey, HMAC_ALGO));
            return HexFormat.of().formatHex(mac.doFinal(data.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception ex) {
            throw new IllegalStateException("HMAC init failed", ex);
        }
    }

    /**
     * 校验整条审计链：逐条重算 entry_hash 并核对 prev_hash 衔接。
     * 返回校验报告；brokenAt 非 null 表示首个断点（null 表示链完整）。
     */
    public Map<String, Object> verifyIntegrity() {
        List<Map<String, Object>> rows = jdbc.queryForList(
                "SELECT * FROM trace_event ORDER BY seq ASC");
        String expectedPrev = GENESIS;
        String brokenAt = null;
        int checked = 0;

        for (Map<String, Object> row : rows) {
            String actualPrev = String.valueOf(row.get("PREV_HASH"));
            String actualHash = String.valueOf(row.get("ENTRY_HASH"));
            TraceEvent e = rowToEvent(row);
            String computed = computeEntryHash(expectedPrev, e);

            if (!expectedPrev.equals(actualPrev) || !computed.equals(actualHash)) {
                brokenAt = String.valueOf(row.get("ID"));
                break;
            }
            expectedPrev = actualHash;
            checked++;
        }
        return Map.of(
                "chainValid", brokenAt == null,
                "eventsChecked", checked,
                "totalEvents", rows.size(),
                "brokenAt", brokenAt == null ? "" : brokenAt);
    }

    private TraceEvent rowToEvent(Map<String, Object> r) {
        return new TraceEvent(
                String.valueOf(r.get("ID")),
                String.valueOf(r.get("TRACE_ID")),
                String.valueOf(r.get("ROUTE_ID")),
                String.valueOf(r.get("RUN_ID")),
                String.valueOf(r.get("SPAN_ID")),
                r.get("PARENT_SPAN_ID") == null ? null : String.valueOf(r.get("PARENT_SPAN_ID")),
                r.get("AGENT_ID") == null ? null : String.valueOf(r.get("AGENT_ID")),
                String.valueOf(r.get("ACTOR")),
                String.valueOf(r.get("ACTION")),
                r.get("INPUT_REF") == null ? null : String.valueOf(r.get("INPUT_REF")),
                r.get("OUTPUT_REF") == null ? null : String.valueOf(r.get("OUTPUT_REF")),
                ((Number) r.get("LATENCY_MS")).longValue(),
                ((Number) r.get("INJECTED")).intValue() == 1,
                ((Number) r.get("REPLAY")).intValue() == 1,
                Instant.parse(String.valueOf(r.get("CREATED_AT"))));
    }

    /** 测试用：直接篡改某条事件的 output_ref，模拟审计日志被改。 */
    public void tamperForTest(String eventId, String forgedOutput) {
        jdbc.update("UPDATE trace_event SET output_ref=? WHERE id=?", forgedOutput, eventId);
    }

    /** 测试用：读取事件原始 output_ref，便于篡改后恢复，避免污染共享内存库。 */
    public String outputRefOf(String eventId) {
        List<String> rows = jdbc.queryForList(
                "SELECT output_ref FROM trace_event WHERE id=?", String.class, eventId);
        return rows.isEmpty() ? null : rows.get(0);
    }

    /** 测试用：取任意一条事件的 id。 */
    public String anyEventId() {
        List<String> rows = jdbc.queryForList("SELECT id FROM trace_event LIMIT 1", String.class);
        return rows.isEmpty() ? null : rows.get(0);
    }

    public List<Map<String, Object>> traceByRun(String runId) {
        return jdbc.queryForList(
                "SELECT action, actor, agent_id, output_ref, created_at FROM trace_event WHERE run_id=? ORDER BY created_at",
                runId);
    }

    public List<Map<String, Object>> traceByRoute(String routeId) {
        return jdbc.queryForList(
                "SELECT action, actor, agent_id, output_ref, created_at FROM trace_event WHERE route_id=? ORDER BY created_at",
                routeId);
    }

    public long traceCount() {
        return jdbc.queryForObject("SELECT COUNT(*) FROM trace_event", Long.class);
    }

    /**
     * 幂等登记：同一 (idempotencyKey, toolName) 只允许首次写入。
     * 返回 true 表示首次登记成功；false 表示重放，需拒绝派发。
     * 依赖数据库唯一约束 uq_idem 做原子判定，避免检查-写入竞态。
     */
    public boolean claimIdempotency(String idempotencyKey, String toolName, String runId, String routeId) {
        try {
            jdbc.update("""
                    INSERT INTO side_effect_ledger
                        (id, idempotency_key, tool_name, run_id, route_id, result_ref, status, created_at)
                    VALUES (?,?,?,?,?,?,?,?)
                    """,
                    java.util.UUID.randomUUID().toString(), idempotencyKey, toolName,
                    runId, routeId, null, "claimed", Instant.now().toString());
            return true;
        } catch (org.springframework.dao.DuplicateKeyException e) {
            return false;
        }
    }

    public long sideEffectCount() {
        return jdbc.queryForObject("SELECT COUNT(*) FROM side_effect_ledger", Long.class);
    }

    public static TraceEvent trace(String traceId, String routeId, String action, String actor,
                                   String outputRef, boolean injected) {
        String span = UUID.randomUUID().toString().substring(0, 8);
        return new TraceEvent(UUID.randomUUID().toString(), traceId, routeId, routeId,
                span, null, null, actor, action, null, outputRef, 0, injected, false, Instant.now());
    }
}
