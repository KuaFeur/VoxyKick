ALTER TABLE kick_subscriptions
    ADD COLUMN IF NOT EXISTS last_seen_at TIMESTAMPTZ;

UPDATE kick_subscriptions
SET last_seen_at = registered_at
WHERE last_seen_at IS NULL;
