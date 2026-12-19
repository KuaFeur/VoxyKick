CREATE TABLE IF NOT EXISTS webhook_inbox (
    message_id TEXT PRIMARY KEY,
    subscription_id TEXT,
    event_type TEXT NOT NULL,
    payload JSONB NOT NULL,
    received_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS deliveries (
    id BIGSERIAL PRIMARY KEY,
    message_id TEXT NOT NULL UNIQUE REFERENCES webhook_inbox(message_id) ON DELETE CASCADE,
    target_url TEXT NOT NULL,
    payload JSONB NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    delivered_at TIMESTAMPTZ,
    last_error TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS deliveries_pending_idx
    ON deliveries (next_attempt_at, created_at)
    WHERE delivered_at IS NULL;
