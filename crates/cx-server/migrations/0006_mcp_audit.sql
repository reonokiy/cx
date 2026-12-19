ALTER TABLE audit_logs
    ADD COLUMN IF NOT EXISTS mcp_method TEXT,
    ADD COLUMN IF NOT EXISTS mcp_tool TEXT;

CREATE TABLE IF NOT EXISTS profile_mcp_servers (
    profile_name TEXT NOT NULL REFERENCES profiles(name) ON DELETE CASCADE,
    id TEXT NOT NULL,
    name TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',
    url TEXT NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    auth_mode TEXT NOT NULL DEFAULT 'bearer',
    auth_header TEXT,
    auth_scheme TEXT,
    secret_binding JSONB,
    protocol TEXT,
    preset TEXT,
    rules JSONB NOT NULL DEFAULT '[]'::jsonb,
    allow_insecure_http BOOLEAN NOT NULL DEFAULT FALSE,
    updated_by TEXT NOT NULL,
    updated_at BIGINT NOT NULL,
    PRIMARY KEY (profile_name, id)
);
