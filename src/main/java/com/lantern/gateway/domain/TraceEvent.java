package com.lantern.gateway.domain;

import java.time.Instant;

/** 决策即证据：每条 trace 一行，事实层永不摘要。 */
public record TraceEvent(
        String eventId,
        String traceId,
        String routeId,
        String runId,
        String spanId,
        String parentSpanId,
        String agentId,
        String actor,
        String action,
        String inputRef,
        String outputRef,
        long latencyMs,
        boolean injected,
        boolean replay,
        Instant createdAt) {}
