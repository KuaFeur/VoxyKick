CREATE TABLE IF NOT EXISTS kick_broadcasters (
    broadcaster_user_id BIGINT PRIMARY KEY CHECK (broadcaster_user_id > 0),
    added_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
