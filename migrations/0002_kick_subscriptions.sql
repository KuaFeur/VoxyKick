CREATE TABLE IF NOT EXISTS kick_subscriptions (
    broadcaster_user_id BIGINT PRIMARY KEY,
    subscription_id TEXT,
    registered_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
