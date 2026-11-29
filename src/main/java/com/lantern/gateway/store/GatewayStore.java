package com.lantern.gateway.store;

import com.lantern.gateway.domain.RouteDecision;
import com.lantern.gateway.domain.TraceEvent;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * 持久化：H2 内存库（零容器，clone 即可跑）。
 * 事实层逐字保留、永不摘要；按 traceId 可回放。
 */
@Repository
public class GatewayStore {

    private final JdbcTemplate jdbc;

    public GatewayStore(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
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

    public void saveTrace(TraceEvent e) {
        jdbc.update("""
                INSERT INTO trace_event (id, trace_id, route_id, run_id, span_id, parent_span_id,
                    agent_id, actor, action, input_ref, output_ref, latency_ms, injected, replay,
                    created_at, updated_at)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """,
                e.eventId(), e.traceId(), e.routeId(), e.runId(), e.spanId(), e.parentSpanId(),
                e.agentId(), e.actor(), e.action(), e.inputRef(), e.outputRef(), e.latencyMs(),
                e.injected() ? 1 : 0, e.replay() ? 1 : 0,
                e.createdAt().toString(), e.createdAt().toString());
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

    public static TraceEvent trace(String traceId, String routeId, String action, String actor,
                                   String outputRef, boolean injected) {
        String span = UUID.randomUUID().toString().substring(0, 8);
        return new TraceEvent(UUID.randomUUID().toString(), traceId, routeId, routeId,
                span, null, null, actor, action, null, outputRef, 0, injected, false, Instant.now());
    }
}
