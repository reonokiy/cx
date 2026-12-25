CREATE TABLE IF NOT EXISTS devices (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    device_name TEXT NOT NULL,
    os TEXT,
    arch TEXT,
    cli_version TEXT,
    last_ip TEXT,
    allowed_profiles JSONB,
    created_at BIGINT NOT NULL,
    last_seen_at BIGINT NOT NULL,
    revoked_at BIGINT
);

CREATE INDEX IF NOT EXISTS idx_devices_user_id ON devices(user_id, created_at DESC);

ALTER TABLE refresh_tokens ADD COLUMN IF NOT EXISTS device_id TEXT REFERENCES devices(id) ON DELETE SET NULL;
CREATE INDEX IF NOT EXISTS idx_refresh_tokens_device_id ON refresh_tokens(device_id);

ALTER TABLE access_tokens ADD COLUMN IF NOT EXISTS device_id TEXT REFERENCES devices(id) ON DELETE SET NULL;
CREATE INDEX IF NOT EXISTS idx_access_tokens_device_id ON access_tokens(device_id);

ALTER TABLE cli_logins ADD COLUMN IF NOT EXISTS device_name TEXT;
ALTER TABLE cli_logins ADD COLUMN IF NOT EXISTS device_os TEXT;
ALTER TABLE cli_logins ADD COLUMN IF NOT EXISTS device_arch TEXT;
ALTER TABLE cli_logins ADD COLUMN IF NOT EXISTS device_cli_version TEXT;
ALTER TABLE cli_logins ADD COLUMN IF NOT EXISTS client_ip TEXT;

-- Backfill existing active CLI refresh tokens as devices so already-logged-in devices appear immediately.
INSERT INTO devices (id, user_id, device_name, created_at, last_seen_at)
SELECT
    rt.id,
    rt.user_id,
    COALESCE(NULLIF(rt.name, 'oidc-cli-login'), 'CLI device'),
    rt.created_at,
    COALESCE(rt.last_used_at, rt.created_at)
FROM refresh_tokens rt
WHERE rt.revoked_at IS NULL
  AND (rt.expires_at IS NULL OR rt.expires_at > EXTRACT(EPOCH FROM NOW())::BIGINT)
ON CONFLICT (id) DO NOTHING;

UPDATE refresh_tokens rt
SET device_id = rt.id
WHERE rt.device_id IS NULL
  AND EXISTS (SELECT 1 FROM devices d WHERE d.id = rt.id);
