ALTER TABLE kick_subscriptions
    ADD COLUMN IF NOT EXISTS last_webhook_at TIMESTAMPTZ;
