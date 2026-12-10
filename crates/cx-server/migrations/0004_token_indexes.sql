CREATE INDEX IF NOT EXISTS idx_access_tokens_user_created
    ON access_tokens (user_id, created_at DESC);
