DROP INDEX IF EXISTS idx_profile_platforms_unique_named_provider;

CREATE TABLE IF NOT EXISTS custom_providers (
    id TEXT PRIMARY KEY,
    manifest_toml TEXT NOT NULL,
    updated_by TEXT NOT NULL,
    updated_at BIGINT NOT NULL,
    created_at BIGINT NOT NULL
);
