CREATE TABLE IF NOT EXISTS live_state (
    broadcaster_user_id BIGINT PRIMARY KEY,
    is_live BOOLEAN NOT NULL DEFAULT FALSE,
    live_stream_id TEXT,
    started_at TEXT,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
