CREATE TABLE IF NOT EXISTS pinned_tools (
    id SERIAL PRIMARY KEY,
    server_id VARCHAR(128) NOT NULL,
    tool_name VARCHAR(256) NOT NULL,
    schema_hash VARCHAR(64) NOT NULL,
    approved_schema_json JSONB NOT NULL,
    pending_schema_json JSONB,
    status VARCHAR(32) NOT NULL, -- APPROVED, PENDING_APPROVAL, DRIFT_DETECTED, QUARANTINED
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW(),
    UNIQUE(server_id, tool_name)
);

CREATE TABLE IF NOT EXISTS approval_requests (
    id UUID PRIMARY KEY,
    session_id VARCHAR(128) NOT NULL,
    server_id VARCHAR(128) NOT NULL,
    tool_name VARCHAR(256) NOT NULL,
    arguments_json JSONB NOT NULL,
    taint_sources_json JSONB NOT NULL,
    status VARCHAR(32) NOT NULL, -- PENDING, APPROVED, DENIED, EXPIRED
    created_at TIMESTAMPTZ DEFAULT NOW(),
    resolved_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS audit_events (
    id BIGSERIAL PRIMARY KEY,
    session_id VARCHAR(128),
    server_id VARCHAR(128),
    method VARCHAR(64),
    tool_name VARCHAR(256),
    decision VARCHAR(64) NOT NULL,
    reason TEXT,
    detector_score FLOAT,
    latency_ms FLOAT,
    prev_hash VARCHAR(64),
    row_hash VARCHAR(64),
    signature VARCHAR(128),
    created_at TIMESTAMPTZ DEFAULT NOW()
);
