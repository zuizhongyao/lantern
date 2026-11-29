-- 提灯 Java 网关 · H2 零容器 schema（对齐 Python 版 12 表的核心 4 表）
CREATE TABLE IF NOT EXISTS route_decision (
  id VARCHAR(64) PRIMARY KEY,
  input_ref VARCHAR(256),
  intent_primary VARCHAR(64) NOT NULL,
  confidence DOUBLE NOT NULL,
  chosen_path VARCHAR(32) NOT NULL,
  rationale CLOB NOT NULL,
  risk_tier VARCHAR(16) NOT NULL,
  agent_set CLOB,
  policy_ref CLOB,
  gate_status VARCHAR(16) NOT NULL DEFAULT 'pending',
  versions CLOB,
  injected INT NOT NULL DEFAULT 0,
  replay INT NOT NULL DEFAULT 0,
  created_at VARCHAR(40) NOT NULL,
  updated_at VARCHAR(40) NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_route_intent ON route_decision(intent_primary);

CREATE TABLE IF NOT EXISTS trace_event (
  id VARCHAR(64) PRIMARY KEY,
  trace_id VARCHAR(64) NOT NULL,
  route_id VARCHAR(64),
  run_id VARCHAR(64),
  span_id VARCHAR(32) NOT NULL,
  parent_span_id VARCHAR(32),
  agent_id VARCHAR(64),
  actor VARCHAR(64) NOT NULL,
  action VARCHAR(64) NOT NULL,
  input_ref CLOB,
  output_ref CLOB,
  latency_ms BIGINT NOT NULL DEFAULT 0,
  injected INT NOT NULL DEFAULT 0,
  replay INT NOT NULL DEFAULT 0,
  created_at VARCHAR(40) NOT NULL,
  updated_at VARCHAR(40) NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_trace_route ON trace_event(route_id);
CREATE INDEX IF NOT EXISTS idx_trace_run ON trace_event(run_id);

CREATE TABLE IF NOT EXISTS hitl_request (
  id VARCHAR(64) PRIMARY KEY,
  route_id VARCHAR(64),
  reason CLOB NOT NULL,
  risk_tier VARCHAR(16) NOT NULL,
  status VARCHAR(16) NOT NULL DEFAULT 'pending',
  ttl_seconds INT NOT NULL DEFAULT 120,
  requested_at VARCHAR(40) NOT NULL,
  expires_at VARCHAR(40) NOT NULL,
  decided_by VARCHAR(64),
  decision VARCHAR(16),
  created_at VARCHAR(40) NOT NULL,
  updated_at VARCHAR(40) NOT NULL
);

CREATE TABLE IF NOT EXISTS side_effect_ledger (
  id VARCHAR(64) PRIMARY KEY,
  idempotency_key VARCHAR(256) NOT NULL,
  tool_name VARCHAR(64) NOT NULL,
  run_id VARCHAR(64),
  route_id VARCHAR(64),
  result_ref VARCHAR(256),
  status VARCHAR(16) NOT NULL DEFAULT 'done',
  created_at VARCHAR(40) NOT NULL,
  CONSTRAINT uq_idem UNIQUE (idempotency_key, tool_name)
);
