CREATE INDEX IF NOT EXISTS webhook_inbox_received_at_idx
    ON webhook_inbox (received_at);
