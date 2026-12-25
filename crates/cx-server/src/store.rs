use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Mutex;

use async_trait::async_trait;
use chrono::Utc;
use cx_crypto::{EncryptedSecretBlob, EnvelopeCipher, VirtualKeySpec, hash_secret_hex};
use cx_plugin::{
    McpAuthMode, McpServerSpec, PlatformRoutingOverride, PlatformSpec, PolicyRuleConfig,
    ProfileSpec, SecretBinding, SecretScope,
};
use cx_protocol::{DefaultRouteAction, DeviceSummary, ScopedTokenSummary, VirtualKeySummary};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use sqlx::types::Json;
use sqlx::{PgPool, Row};
use thiserror::Error;
use uuid::Uuid;

use crate::config::{PostgresConfig, PostgresSslMode};

pub const WEB_CONSOLE_TOKEN_NAME: &str = "oidc-web-console";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevokeOutcome {
    Revoked,
    NotFound,
    Forbidden,
}

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("postgres error: {0}")]
    Sqlx(#[from] sqlx::Error),
    #[error("migration error: {0}")]
    Migrate(#[from] sqlx::migrate::MigrateError),
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("crypto error: {0}")]
    Crypto(#[from] cx_crypto::envelope::CryptoError),
    #[error("database secret encryption is not configured (set CX_MASTER_KEY or [security].master_key_env)")]
    MasterKeyNotConfigured,
}

#[derive(Debug, Clone)]
pub struct UserRecord {
    pub id: String,
    pub oidc_issuer: String,
    pub oidc_subject: String,
    pub email: String,
    pub display_name: String,
    pub avatar_url: Option<String>,
    pub groups: Vec<String>,
    pub status: String,
}

#[derive(Debug, Clone)]
pub struct AuthPrincipal {
    pub user: UserRecord,
    /// Optional profile restriction when authenticated via a scoped PAT or restricted device.
    pub allowed_profiles: Option<Vec<String>>,
    /// Linked CLI device ID when authenticated via a CLI login access token.
    pub device_id: Option<String>,
}

fn merge_allowed_profiles(
    token_profiles: Option<Vec<String>>,
    device_profiles: Option<Vec<String>>,
) -> Option<Vec<String>> {
    match (token_profiles, device_profiles) {
        (Some(t), Some(d)) => Some(t.into_iter().filter(|p| d.contains(p)).collect()),
        (Some(t), None) => Some(t),
        (None, Some(d)) => Some(d),
        (None, None) => None,
    }
}

#[derive(Debug, Clone)]
pub struct CliLoginRecord {
    pub login_id: String,
    pub user_code: String,
    pub poll_secret_hash: String,
    pub oidc_state: String,
    pub oidc_nonce: String,
    pub pkce_verifier: String,
    pub status: String,
    pub approved_token: Option<String>,
    pub approved_access_token_expires_at: Option<i64>,
    pub approved_refresh_token: Option<String>,
    pub approved_user_id: Option<String>,
    pub device_name: Option<String>,
    pub device_os: Option<String>,
    pub device_arch: Option<String>,
    pub device_cli_version: Option<String>,
    pub client_ip: Option<String>,
    pub expires_at: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct StoredProfile {
    pub spec: ProfileSpec,
    pub revision: String,
    pub updated_by: String,
    pub updated_at: i64,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct StoredCustomProvider {
    pub id: String,
    pub manifest_toml: String,
    pub updated_by: String,
    pub updated_at: i64,
    pub created_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretMeta {
    pub name: String,
    pub scope: SecretScope,
    pub updated_at: i64,
    /// Sorted field key names stored inside the encrypted secret (never values).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<String>,
}

/// Decrypt a stored blob and return only its sorted field *names* (never values).
fn decrypted_field_names(
    cipher: Option<&EnvelopeCipher>,
    blob: &EncryptedSecretBlob,
) -> Vec<String> {
    let Some(cipher) = cipher else {
        return Vec::new();
    };
    let Ok(pt) = cipher.decrypt_secret(blob) else {
        return Vec::new();
    };
    serde_json::from_str::<BTreeMap<String, String>>(secrecy::ExposeSecret::expose_secret(&pt))
        .map(|m| m.keys().cloned().collect())
        .unwrap_or_default()
}

/// Merge `incoming` over the existing decrypted secret (if any) so sibling fields survive.
fn merge_secret_fields(
    cipher: &EnvelopeCipher,
    existing: Option<&EncryptedSecretBlob>,
    incoming: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, String>, StoreError> {
    let mut merged: BTreeMap<String, String> = match existing {
        Some(blob) => {
            let pt = cipher.decrypt_secret(blob)?;
            serde_json::from_str(secrecy::ExposeSecret::expose_secret(&pt))?
        }
        None => BTreeMap::new(),
    };
    for (k, v) in incoming {
        merged.insert(k.clone(), v.clone());
    }
    Ok(merged)
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditEvent {
    pub occurred_at: i64,
    pub user_id: String,
    pub user_email: String,
    pub session_id: String,
    pub profile_name: String,
    pub platform_id: String,
    pub route_tier: String,
    pub target_host: String,
    pub target_port: u16,
    pub http_method: Option<String>,
    pub http_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_method: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_tool: Option<String>,
    pub status_code: Option<u16>,
    pub decision: String,
    pub deny_reason: Option<String>,
    pub client_ip: String,
    pub latency_ms: u64,
}

#[derive(Serialize)]
pub struct AuditEntry {
    pub id: i64,
    #[serde(flatten)]
    pub event: AuditEvent,
}

pub struct AuditFilter {
    pub user_id: Option<String>,
    pub allowed_profiles: Option<Vec<String>>,
    pub profile: Option<String>,
    pub platform: Option<String>,
    pub decision: Option<String>,
    pub search: Option<String>,
    pub before: Option<i64>,
    pub limit: i64,
}

#[async_trait]
pub trait ServerStore: Send + Sync {
    async fn upsert_user(
        &self,
        issuer: &str,
        subject: &str,
        email: &str,
        display_name: &str,
        avatar_url: Option<&str>,
        groups: &[String],
    ) -> Result<UserRecord, StoreError>;

    async fn get_user_by_id(&self, user_id: &str) -> Result<Option<UserRecord>, StoreError>;

    async fn insert_access_token(
        &self,
        user_id: &str,
        name: &str,
        raw_token: &str,
        allowed_profiles: Option<&[String]>,
        expires_at: i64,
    ) -> Result<String, StoreError> {
        self.insert_access_token_for_device(
            user_id,
            name,
            raw_token,
            allowed_profiles,
            expires_at,
            None,
        )
        .await
    }

    async fn insert_access_token_for_device(
        &self,
        user_id: &str,
        name: &str,
        raw_token: &str,
        allowed_profiles: Option<&[String]>,
        expires_at: i64,
        device_id: Option<&str>,
    ) -> Result<String, StoreError>;

    async fn verify_access_token(&self, raw_token: &str) -> Result<Option<AuthPrincipal>, StoreError>;
    async fn revoke_access_token(&self, raw_token: &str) -> Result<(), StoreError>;

    async fn list_access_tokens_for_user(
        &self,
        user_id: &str,
    ) -> Result<Vec<ScopedTokenSummary>, StoreError>;

    async fn revoke_access_token_by_id(
        &self,
        token_id: &str,
        actor_user_id: &str,
        is_admin: bool,
    ) -> Result<RevokeOutcome, StoreError>;

    async fn create_device(
        &self,
        user_id: &str,
        device_name: &str,
        os: Option<&str>,
        arch: Option<&str>,
        cli_version: Option<&str>,
        last_ip: Option<&str>,
    ) -> Result<String, StoreError>;

    async fn list_devices(&self, user_id: Option<&str>) -> Result<Vec<DeviceSummary>, StoreError>;

    async fn touch_device(&self, device_id: &str, client_ip: Option<&str>) -> Result<(), StoreError>;

    async fn revoke_device_by_id(
        &self,
        device_id: &str,
        actor_user_id: &str,
        is_admin: bool,
    ) -> Result<RevokeOutcome, StoreError>;

    async fn insert_refresh_token(
        &self,
        user_id: &str,
        name: &str,
        raw_token: &str,
        expires_at: Option<i64>,
        device_id: Option<&str>,
    ) -> Result<String, StoreError>;

    async fn rotate_refresh_token(
        &self,
        raw_refresh_token: &str,
        new_raw_refresh_token: &str,
        new_refresh_expires_at: Option<i64>,
        new_raw_access_token: &str,
        new_access_expires_at: i64,
        client_ip: Option<&str>,
    ) -> Result<Option<UserRecord>, StoreError>;

    async fn revoke_refresh_token(&self, raw_refresh_token: &str) -> Result<(), StoreError>;

    async fn create_cli_login(&self, rec: &CliLoginRecord) -> Result<(), StoreError>;
    async fn get_cli_login_by_code(&self, user_code: &str) -> Result<Option<CliLoginRecord>, StoreError>;
    async fn get_cli_login_by_state(&self, oidc_state: &str) -> Result<Option<CliLoginRecord>, StoreError>;
    async fn get_cli_login_by_id(&self, login_id: &str) -> Result<Option<CliLoginRecord>, StoreError>;
    async fn approve_cli_login(
        &self,
        login_id: &str,
        user_id: &str,
        issued_access_token: &str,
        issued_access_token_expires_at: Option<i64>,
        issued_refresh_token: Option<&str>,
    ) -> Result<(), StoreError>;
    async fn consume_cli_login(&self, login_id: &str) -> Result<(), StoreError>;
    async fn consume_cli_login_if_status(
        &self,
        login_id: &str,
        expected_status: &str,
    ) -> Result<bool, StoreError>;

    async fn create_virtual_key(
        &self,
        owner_user_id: &str,
        profile_name: &str,
        platform_id: &str,
        raw_vk: &str,
        expires_at: Option<i64>,
    ) -> Result<String, StoreError>;

    /// Active virtual key hashes grouped by `platform_id` for `(owner_user_id, profile_name)`.
    async fn list_active_virtual_key_hashes(
        &self,
        owner_user_id: &str,
        profile_name: &str,
    ) -> Result<BTreeMap<String, Vec<String>>, StoreError>;

    async fn list_virtual_keys_for_user(
        &self,
        user_id: &str,
        profile_filter: Option<&str>,
    ) -> Result<Vec<VirtualKeySummary>, StoreError>;

    async fn delete_virtual_key_by_id(
        &self,
        key_id: &str,
        actor_user_id: &str,
        is_admin: bool,
    ) -> Result<RevokeOutcome, StoreError>;

    fn has_master_key(&self) -> bool;

    async fn upsert_encrypted_secret(
        &self,
        name: &str,
        scope: &str,
        owner_user_id: Option<&str>,
        fields: &BTreeMap<String, String>,
    ) -> Result<(), StoreError>;

    async fn get_encrypted_secret(
        &self,
        name: &str,
        scope: &str,
        owner_user_id: Option<&str>,
    ) -> Result<Option<BTreeMap<String, SecretString>>, StoreError>;

    /// List configured secret metadata (never decrypts or returns plaintext):
    /// all `shared` secrets plus `personal` secrets owned by `owner_user_id`.
    async fn list_secret_metadata(&self, owner_user_id: &str) -> Result<Vec<SecretMeta>, StoreError>;

    async fn delete_encrypted_secret(
        &self,
        name: &str,
        scope: &str,
        owner_user_id: Option<&str>,
    ) -> Result<bool, StoreError>;

    async fn revoke_session(&self, session_id: &str) -> Result<(), StoreError>;
    async fn is_session_revoked(&self, session_id: &str) -> Result<bool, StoreError>;

    async fn record_audit(&self, ev: &AuditEvent) -> Result<(), StoreError>;
    async fn count_audit_logs(&self) -> Result<i64, StoreError>;
    async fn list_audit(&self, filter: AuditFilter) -> Result<Vec<AuditEntry>, StoreError>;

    // --- Profile CRUD (PostgreSQL single source of truth) ---
    async fn list_profiles(&self) -> Result<Vec<StoredProfile>, StoreError>;
    async fn get_profile(&self, name: &str) -> Result<Option<StoredProfile>, StoreError>;
    async fn create_profile(
        &self,
        spec: &ProfileSpec,
        revision: &str,
        actor: &str,
    ) -> Result<Option<StoredProfile>, StoreError>;
    async fn update_profile(
        &self,
        spec: &ProfileSpec,
        expected_revision: &str,
        new_revision: &str,
        actor: &str,
    ) -> Result<Option<StoredProfile>, StoreError>;
    async fn delete_profile(&self, name: &str) -> Result<bool, StoreError>;

    // --- Custom Provider CRUD ---
    async fn list_custom_providers(&self) -> Result<Vec<StoredCustomProvider>, StoreError>;
    async fn get_custom_provider(&self, id: &str)
    -> Result<Option<StoredCustomProvider>, StoreError>;
    async fn create_custom_provider(
        &self,
        id: &str,
        manifest_toml: &str,
        actor: &str,
    ) -> Result<Option<StoredCustomProvider>, StoreError>;
    async fn update_custom_provider(
        &self,
        id: &str,
        manifest_toml: &str,
        actor: &str,
    ) -> Result<Option<StoredCustomProvider>, StoreError>;
    async fn delete_custom_provider(&self, id: &str) -> Result<bool, StoreError>;

    // --- Server-scoped persistent settings (e.g. AWS OIDC RSA signing key) ---
    /// Returns a setting value decrypted with the store's master key when it was stored encrypted.
    async fn get_setting(&self, key: &str) -> Result<Option<String>, StoreError>;
    /// Atomically initializes `key` with `initial` when absent and returns the stored value.
    async fn get_or_init_setting(&self, key: &str, initial: &str) -> Result<String, StoreError>;
    /// Upserts a persistent server setting (encrypted when master key is configured).
    async fn set_setting(&self, key: &str, value: &str) -> Result<(), StoreError>;
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "format", rename_all = "snake_case")]
enum StoredSetting {
    Plain { value: String },
    Encrypted { blob: EncryptedSecretBlob },
}

fn encode_setting(cipher: Option<&EnvelopeCipher>, plaintext: &str) -> Result<String, StoreError> {
    let record = match cipher {
        Some(cipher) => StoredSetting::Encrypted {
            blob: cipher.encrypt_secret(&SecretString::from(plaintext.to_string()))?,
        },
        None => StoredSetting::Plain {
            value: plaintext.to_string(),
        },
    };
    Ok(serde_json::to_string(&record)?)
}

fn decode_setting(cipher: Option<&EnvelopeCipher>, raw: &str) -> Result<String, StoreError> {
    let record: StoredSetting = serde_json::from_str(raw)?;
    match record {
        StoredSetting::Plain { value } => Ok(value),
        StoredSetting::Encrypted { blob } => {
            let cipher = cipher.ok_or(StoreError::MasterKeyNotConfigured)?;
            let secret = cipher.decrypt_secret(&blob)?;
            Ok(secret.expose_secret().to_string())
        }
    }
}

fn fallback_to_str(action: DefaultRouteAction) -> &'static str {
    match action {
        DefaultRouteAction::ClientPassthrough => "client_passthrough",
        DefaultRouteAction::Deny => "deny",
    }
}

fn fallback_from_str(s: &str) -> DefaultRouteAction {
    match s {
        "deny" => DefaultRouteAction::Deny,
        _ => DefaultRouteAction::ClientPassthrough,
    }
}

fn row_to_stored_custom_provider(
    r: sqlx::postgres::PgRow,
) -> Result<StoredCustomProvider, StoreError> {
    Ok(StoredCustomProvider {
        id: r.try_get("id")?,
        manifest_toml: r.try_get("manifest_toml")?,
        updated_by: r.try_get("updated_by")?,
        updated_at: r.try_get("updated_at")?,
        created_at: r.try_get("created_at")?,
    })
}

// ============================ POSTGRESQL STORE ============================

pub struct PostgresStore {
    pool: PgPool,
    cipher: Option<EnvelopeCipher>,
}

impl PostgresStore {
    pub async fn connect(
        pg: &PostgresConfig,
        cipher: Option<EnvelopeCipher>,
    ) -> Result<Self, StoreError> {
        let ssl_mode = match pg.ssl_mode {
            PostgresSslMode::Disable => PgSslMode::Disable,
            PostgresSslMode::Allow => PgSslMode::Allow,
            PostgresSslMode::Prefer => PgSslMode::Prefer,
            PostgresSslMode::Require => PgSslMode::Require,
            PostgresSslMode::VerifyCa => PgSslMode::VerifyCa,
            PostgresSslMode::VerifyFull => PgSslMode::VerifyFull,
        };

        let mut opts = PgConnectOptions::new()
            .host(&pg.host)
            .port(pg.port)
            .database(&pg.database)
            .username(&pg.username)
            .ssl_mode(ssl_mode);

        if let Some(pwd) = pg.resolve_password() {
            opts = opts.password(&pwd);
        }

        let pool = PgPoolOptions::new()
            .max_connections(pg.max_connections)
            .connect_with(opts)
            .await?;

        sqlx::migrate!("./migrations").run(&pool).await?;

        Ok(Self { pool, cipher })
    }

    async fn query_cli_login(&self, sql: &str, val: &str) -> Result<Option<CliLoginRecord>, StoreError> {
        let row = sqlx::query(sql)
            .bind(val)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.map(|r| CliLoginRecord {
            login_id: r.get("login_id"),
            user_code: r.get("user_code"),
            poll_secret_hash: r.get("poll_secret_hash"),
            oidc_state: r.get("oidc_state"),
            oidc_nonce: r.get("oidc_nonce"),
            pkce_verifier: r.get("pkce_verifier"),
            status: r.get("status"),
            approved_token: r.get("approved_token"),
            approved_access_token_expires_at: r.get("approved_access_token_expires_at"),
            approved_refresh_token: r.get("approved_refresh_token"),
            approved_user_id: r.get("approved_user_id"),
            device_name: r.get("device_name"),
            device_os: r.get("device_os"),
            device_arch: r.get("device_arch"),
            device_cli_version: r.get("device_cli_version"),
            client_ip: r.get("client_ip"),
            expires_at: r.get("expires_at"),
        }))
    }

    async fn load_platforms_for_profiles(
        &self,
        profile_names: &[String],
    ) -> Result<BTreeMap<String, Vec<PlatformSpec>>, StoreError> {
        if profile_names.is_empty() {
            return Ok(BTreeMap::new());
        }
        let rows = sqlx::query(
            r#"
            SELECT profile_name, id, provider_id, params, secret_bindings, preset, rules,
                   routing_override, virtual_key_override, allow_insecure_http
            FROM profile_platforms
            WHERE profile_name = ANY($1)
            ORDER BY profile_name ASC, id ASC
            "#,
        )
        .bind(profile_names)
        .fetch_all(&self.pool)
        .await?;

        let mut map: BTreeMap<String, Vec<PlatformSpec>> = BTreeMap::new();
        for row in rows {
            let profile_name: String = row.try_get("profile_name")?;
            let params: Json<BTreeMap<String, String>> = row.try_get("params")?;
            let secrets: Json<BTreeMap<String, SecretBinding>> = row.try_get("secret_bindings")?;
            let rules: Json<Vec<PolicyRuleConfig>> = row.try_get("rules")?;
            let routing: Json<PlatformRoutingOverride> = row.try_get("routing_override")?;
            let vk_override: Option<Json<VirtualKeySpec>> =
                row.try_get("virtual_key_override")?;
            map.entry(profile_name).or_default().push(PlatformSpec {
                id: row.try_get("id")?,
                provider_id: row.try_get("provider_id")?,
                params: params.0,
                secrets: secrets.0,
                virtual_key_override: vk_override.map(|v| v.0),
                preset: row.try_get("preset")?,
                rules: rules.0,
                routing: routing.0,
                allow_insecure_http: row.try_get("allow_insecure_http")?,
            });
        }
        Ok(map)
    }

    async fn load_mcp_servers_for_profiles(
        &self,
        profile_names: &[String],
    ) -> Result<BTreeMap<String, Vec<McpServerSpec>>, StoreError> {
        if profile_names.is_empty() {
            return Ok(BTreeMap::new());
        }
        let rows = sqlx::query(
            r#"
            SELECT profile_name, id, name, description, url, enabled, auth_mode,
                   auth_header, auth_scheme, secret_binding, protocol, preset,
                   rules, allow_insecure_http
            FROM profile_mcp_servers
            WHERE profile_name = ANY($1)
            ORDER BY profile_name ASC, id ASC
            "#,
        )
        .bind(profile_names)
        .fetch_all(&self.pool)
        .await?;

        let mut map: BTreeMap<String, Vec<McpServerSpec>> = BTreeMap::new();
        for row in rows {
            let profile_name: String = row.try_get("profile_name")?;
            let auth_mode_str: String = row.try_get("auth_mode")?;
            let secret: Option<Json<SecretBinding>> = row.try_get("secret_binding")?;
            let rules: Json<Vec<PolicyRuleConfig>> = row.try_get("rules")?;
            map.entry(profile_name).or_default().push(McpServerSpec {
                id: row.try_get("id")?,
                name: row.try_get("name")?,
                description: row.try_get("description")?,
                url: row.try_get("url")?,
                enabled: row.try_get("enabled")?,
                auth_mode: auth_mode_from_str(&auth_mode_str),
                auth_header: row.try_get("auth_header")?,
                auth_scheme: row.try_get("auth_scheme")?,
                secret: secret.map(|s| s.0),
                protocol: row.try_get("protocol")?,
                preset: row.try_get("preset")?,
                rules: rules.0,
                allow_insecure_http: row.try_get("allow_insecure_http")?,
            });
        }
        Ok(map)
    }

    async fn insert_mcp_servers_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        profile_name: &str,
        mcp_servers: &[McpServerSpec],
        actor: &str,
        now: i64,
    ) -> Result<(), sqlx::Error> {
        for m in mcp_servers {
            sqlx::query(
                r#"
                INSERT INTO profile_mcp_servers (
                    profile_name, id, name, description, url, enabled, auth_mode,
                    auth_header, auth_scheme, secret_binding, protocol, preset,
                    rules, allow_insecure_http, updated_by, updated_at
                )
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)
                "#,
            )
            .bind(profile_name)
            .bind(&m.id)
            .bind(&m.name)
            .bind(&m.description)
            .bind(&m.url)
            .bind(m.enabled)
            .bind(auth_mode_to_str(m.auth_mode))
            .bind(&m.auth_header)
            .bind(&m.auth_scheme)
            .bind(m.secret.as_ref().map(Json))
            .bind(&m.protocol)
            .bind(&m.preset)
            .bind(Json(&m.rules))
            .bind(m.allow_insecure_http)
            .bind(actor)
            .bind(now)
            .execute(&mut **tx)
            .await?;
        }
        Ok(())
    }
}

fn auth_mode_to_str(mode: McpAuthMode) -> &'static str {
    match mode {
        McpAuthMode::Bearer => "bearer",
        McpAuthMode::Header => "header",
        McpAuthMode::None => "none",
    }
}

fn auth_mode_from_str(s: &str) -> McpAuthMode {
    match s {
        "header" => McpAuthMode::Header,
        "none" => McpAuthMode::None,
        _ => McpAuthMode::Bearer,
    }
}

#[async_trait]
impl ServerStore for PostgresStore {
    async fn upsert_user(
        &self,
        issuer: &str,
        subject: &str,
        email: &str,
        display_name: &str,
        avatar_url: Option<&str>,
        groups: &[String],
    ) -> Result<UserRecord, StoreError> {
        let now = Utc::now().timestamp();
        let new_id = Uuid::new_v4().to_string();
        let groups_vec = groups.to_vec();

        let row = sqlx::query(
            r#"
            INSERT INTO users (id, oidc_issuer, oidc_subject, email, display_name, avatar_url, groups, status, created_at, last_login_at)
            VALUES ($1, $2, $3, $4, $5, $6, $7, 'active', $8, $8)
            ON CONFLICT (oidc_issuer, oidc_subject) DO UPDATE SET
                email = EXCLUDED.email,
                display_name = EXCLUDED.display_name,
                avatar_url = COALESCE(EXCLUDED.avatar_url, users.avatar_url),
                groups = EXCLUDED.groups,
                last_login_at = EXCLUDED.last_login_at
            RETURNING id, status, avatar_url
            "#,
        )
        .bind(&new_id)
        .bind(issuer)
        .bind(subject)
        .bind(email)
        .bind(display_name)
        .bind(avatar_url)
        .bind(Json(&groups_vec))
        .bind(now)
        .fetch_one(&self.pool)
        .await?;

        Ok(UserRecord {
            id: row.get("id"),
            oidc_issuer: issuer.to_string(),
            oidc_subject: subject.to_string(),
            email: email.to_string(),
            display_name: display_name.to_string(),
            avatar_url: row.get("avatar_url"),
            groups: groups_vec,
            status: row.get("status"),
        })
    }

    async fn get_user_by_id(&self, user_id: &str) -> Result<Option<UserRecord>, StoreError> {
        let row = sqlx::query(
            "SELECT id, oidc_issuer, oidc_subject, email, display_name, avatar_url, groups, status FROM users WHERE id = $1",
        )
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await?;

        Ok(row.map(|r| {
            let groups: Json<Vec<String>> = r.get("groups");
            UserRecord {
                id: r.get("id"),
                oidc_issuer: r.get("oidc_issuer"),
                oidc_subject: r.get("oidc_subject"),
                email: r.get("email"),
                display_name: r.get("display_name"),
                avatar_url: r.get("avatar_url"),
                groups: groups.0,
                status: r.get("status"),
            }
        }))
    }

    async fn insert_access_token_for_device(
        &self,
        user_id: &str,
        name: &str,
        raw_token: &str,
        allowed_profiles: Option<&[String]>,
        expires_at: i64,
        device_id: Option<&str>,
    ) -> Result<String, StoreError> {
        let id = Uuid::new_v4().to_string();
        let token_hash = hash_secret_hex(raw_token);
        let profiles = allowed_profiles.map(|s| Json(s.to_vec()));
        let now = Utc::now().timestamp();

        let row = sqlx::query(
            r#"
            INSERT INTO access_tokens (id, user_id, name, token_hash, allowed_profiles, expires_at, created_at, device_id)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
            ON CONFLICT (token_hash) DO UPDATE SET
                user_id = EXCLUDED.user_id,
                name = EXCLUDED.name,
                allowed_profiles = EXCLUDED.allowed_profiles,
                expires_at = EXCLUDED.expires_at,
                revoked_at = NULL,
                device_id = EXCLUDED.device_id
            RETURNING id
            "#,
        )
        .bind(&id)
        .bind(user_id)
        .bind(name)
        .bind(&token_hash)
        .bind(profiles)
        .bind(expires_at)
        .bind(now)
        .bind(device_id)
        .fetch_one(&self.pool)
        .await?;

        Ok(row.get("id"))
    }

    async fn verify_access_token(&self, raw_token: &str) -> Result<Option<AuthPrincipal>, StoreError> {
        let token_hash = hash_secret_hex(raw_token);
        let now = Utc::now().timestamp();

        let row = sqlx::query(
            r#"
            SELECT t.allowed_profiles, t.expires_at, t.revoked_at, t.device_id,
                   d.revoked_at AS device_revoked_at, d.allowed_profiles AS device_allowed_profiles,
                   u.id, u.oidc_issuer, u.oidc_subject, u.email, u.display_name, u.avatar_url, u.groups, u.status
            FROM access_tokens t
            JOIN users u ON u.id = t.user_id
            LEFT JOIN devices d ON d.id = t.device_id
            WHERE t.token_hash = $1
            "#,
        )
        .bind(&token_hash)
        .fetch_optional(&self.pool)
        .await?;

        let Some(r) = row else {
            return Ok(None);
        };
        let revoked_at: Option<i64> = r.get("revoked_at");
        let device_revoked_at: Option<i64> = r.get("device_revoked_at");
        let expires_at: i64 = r.get("expires_at");
        let status: String = r.get("status");
        if revoked_at.is_some()
            || device_revoked_at.is_some()
            || now > expires_at
            || status != "active"
        {
            return Ok(None);
        }

        let groups: Json<Vec<String>> = r.get("groups");
        let allowed_profiles: Option<Json<Vec<String>>> = r.get("allowed_profiles");
        let device_allowed_profiles: Option<Json<Vec<String>>> = r.get("device_allowed_profiles");
        let device_id: Option<String> = r.get("device_id");
        Ok(Some(AuthPrincipal {
            user: UserRecord {
                id: r.get("id"),
                oidc_issuer: r.get("oidc_issuer"),
                oidc_subject: r.get("oidc_subject"),
                email: r.get("email"),
                display_name: r.get("display_name"),
                avatar_url: r.get("avatar_url"),
                groups: groups.0,
                status,
            },
            allowed_profiles: merge_allowed_profiles(
                allowed_profiles.map(|j| j.0),
                device_allowed_profiles.map(|j| j.0),
            ),
            device_id,
        }))
    }

    async fn revoke_access_token(&self, raw_token: &str) -> Result<(), StoreError> {
        let token_hash = hash_secret_hex(raw_token);
        let now = Utc::now().timestamp();
        sqlx::query(
            "UPDATE access_tokens SET revoked_at = $2 WHERE token_hash = $1 AND revoked_at IS NULL",
        )
        .bind(&token_hash)
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn list_access_tokens_for_user(
        &self,
        user_id: &str,
    ) -> Result<Vec<ScopedTokenSummary>, StoreError> {
        let rows = sqlx::query(
            r#"
            SELECT id, name, allowed_profiles, created_at, expires_at, revoked_at
            FROM access_tokens
            WHERE user_id = $1
              AND name <> $2
            ORDER BY created_at DESC, id DESC
            "#,
        )
        .bind(user_id)
        .bind(WEB_CONSOLE_TOKEN_NAME)
        .fetch_all(&self.pool)
        .await?;

        rows.into_iter()
            .map(|r| {
                let allowed_profiles: Option<Json<Vec<String>>> =
                    r.try_get("allowed_profiles")?;
                Ok(ScopedTokenSummary {
                    id: r.try_get("id")?,
                    name: r.try_get("name")?,
                    allowed_profiles: allowed_profiles.map(|j| j.0),
                    created_at: r.try_get("created_at")?,
                    expires_at: r.try_get("expires_at")?,
                    revoked_at: r.try_get("revoked_at")?,
                })
            })
            .collect()
    }

    async fn revoke_access_token_by_id(
        &self,
        token_id: &str,
        actor_user_id: &str,
        is_admin: bool,
    ) -> Result<RevokeOutcome, StoreError> {
        let row = sqlx::query(
            "SELECT user_id FROM access_tokens WHERE id = $1 AND name <> $2",
        )
        .bind(token_id)
        .bind(WEB_CONSOLE_TOKEN_NAME)
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else {
            return Ok(RevokeOutcome::NotFound);
        };
        let owner_id: String = row.try_get("user_id")?;
        if !is_admin && owner_id != actor_user_id {
            return Ok(RevokeOutcome::Forbidden);
        }
        let now = Utc::now().timestamp();
        sqlx::query(
            "UPDATE access_tokens SET revoked_at = COALESCE(revoked_at, $2) WHERE id = $1",
        )
        .bind(token_id)
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(RevokeOutcome::Revoked)
    }

    async fn create_device(
        &self,
        user_id: &str,
        device_name: &str,
        os: Option<&str>,
        arch: Option<&str>,
        cli_version: Option<&str>,
        last_ip: Option<&str>,
    ) -> Result<String, StoreError> {
        let now = Utc::now().timestamp();
        let id = Uuid::new_v4().to_string();
        sqlx::query(
            r#"
            INSERT INTO devices (id, user_id, device_name, os, arch, cli_version, last_ip, created_at, last_seen_at)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $8)
            "#,
        )
        .bind(&id)
        .bind(user_id)
        .bind(device_name)
        .bind(os)
        .bind(arch)
        .bind(cli_version)
        .bind(last_ip)
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(id)
    }

    async fn list_devices(&self, user_id: Option<&str>) -> Result<Vec<DeviceSummary>, StoreError> {
        let rows = if let Some(uid) = user_id {
            sqlx::query(
                r#"
                SELECT d.id, d.user_id, u.email AS user_email, u.display_name AS user_display_name,
                       d.device_name, d.os, d.arch, d.cli_version, d.last_ip,
                       d.allowed_profiles, d.created_at, d.last_seen_at, d.revoked_at
                FROM devices d
                JOIN users u ON u.id = d.user_id
                WHERE d.user_id = $1
                ORDER BY (d.revoked_at IS NOT NULL) ASC, d.last_seen_at DESC, d.created_at DESC, d.id DESC
                "#,
            )
            .bind(uid)
            .fetch_all(&self.pool)
            .await?
        } else {
            sqlx::query(
                r#"
                SELECT d.id, d.user_id, u.email AS user_email, u.display_name AS user_display_name,
                       d.device_name, d.os, d.arch, d.cli_version, d.last_ip,
                       d.allowed_profiles, d.created_at, d.last_seen_at, d.revoked_at
                FROM devices d
                JOIN users u ON u.id = d.user_id
                ORDER BY (d.revoked_at IS NOT NULL) ASC, d.last_seen_at DESC, d.created_at DESC, d.id DESC
                "#,
            )
            .fetch_all(&self.pool)
            .await?
        };

        rows.into_iter()
            .map(|r| {
                let allowed_profiles: Option<Json<Vec<String>>> =
                    r.try_get("allowed_profiles")?;
                Ok(DeviceSummary {
                    id: r.try_get("id")?,
                    user_id: r.try_get("user_id")?,
                    user_email: r.try_get("user_email")?,
                    user_display_name: r.try_get("user_display_name")?,
                    device_name: r.try_get("device_name")?,
                    os: r.try_get("os")?,
                    arch: r.try_get("arch")?,
                    cli_version: r.try_get("cli_version")?,
                    last_ip: r.try_get("last_ip")?,
                    allowed_profiles: allowed_profiles.map(|j| j.0),
                    created_at: r.try_get("created_at")?,
                    last_seen_at: r.try_get("last_seen_at")?,
                    revoked_at: r.try_get("revoked_at")?,
                })
            })
            .collect()
    }

    async fn touch_device(&self, device_id: &str, client_ip: Option<&str>) -> Result<(), StoreError> {
        let now = Utc::now().timestamp();
        sqlx::query(
            r#"
            UPDATE devices
            SET last_seen_at = $2,
                last_ip = COALESCE($3, last_ip)
            WHERE id = $1
            "#,
        )
        .bind(device_id)
        .bind(now)
        .bind(client_ip)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn revoke_device_by_id(
        &self,
        device_id: &str,
        actor_user_id: &str,
        is_admin: bool,
    ) -> Result<RevokeOutcome, StoreError> {
        let row = sqlx::query("SELECT user_id FROM devices WHERE id = $1")
            .bind(device_id)
            .fetch_optional(&self.pool)
            .await?;
        let Some(row) = row else {
            return Ok(RevokeOutcome::NotFound);
        };
        let owner_id: String = row.try_get("user_id")?;
        if !is_admin && owner_id != actor_user_id {
            return Ok(RevokeOutcome::Forbidden);
        }
        let now = Utc::now().timestamp();
        let mut tx = self.pool.begin().await?;
        sqlx::query(
            "UPDATE devices SET revoked_at = COALESCE(revoked_at, $2) WHERE id = $1",
        )
        .bind(device_id)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "UPDATE refresh_tokens SET revoked_at = COALESCE(revoked_at, $2) WHERE device_id = $1",
        )
        .bind(device_id)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "UPDATE access_tokens SET revoked_at = COALESCE(revoked_at, $2) WHERE device_id = $1",
        )
        .bind(device_id)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(RevokeOutcome::Revoked)
    }

    async fn insert_refresh_token(
        &self,
        user_id: &str,
        name: &str,
        raw_token: &str,
        expires_at: Option<i64>,
        device_id: Option<&str>,
    ) -> Result<String, StoreError> {
        let now = Utc::now().timestamp();
        let id = Uuid::new_v4().to_string();
        let token_hash = hash_secret_hex(raw_token);

        sqlx::query(
            r#"
            INSERT INTO refresh_tokens (id, user_id, name, token_hash, expires_at, created_at, device_id)
            VALUES ($1, $2, $3, $4, $5, $6, $7)
            "#,
        )
        .bind(&id)
        .bind(user_id)
        .bind(name)
        .bind(&token_hash)
        .bind(expires_at)
        .bind(now)
        .bind(device_id)
        .execute(&self.pool)
        .await?;

        Ok(id)
    }

    async fn rotate_refresh_token(
        &self,
        raw_refresh_token: &str,
        new_raw_refresh_token: &str,
        new_refresh_expires_at: Option<i64>,
        new_raw_access_token: &str,
        new_access_expires_at: i64,
        client_ip: Option<&str>,
    ) -> Result<Option<UserRecord>, StoreError> {
        let now = Utc::now().timestamp();
        let old_hash = hash_secret_hex(raw_refresh_token);
        let new_rt_id = Uuid::new_v4().to_string();
        let new_rt_hash = hash_secret_hex(new_raw_refresh_token);
        let new_at_id = Uuid::new_v4().to_string();
        let new_at_hash = hash_secret_hex(new_raw_access_token);

        let mut tx = self.pool.begin().await?;
        let row = sqlx::query(
            r#"
            SELECT rt.id AS rt_id, rt.name AS rt_name, rt.expires_at, rt.revoked_at, rt.device_id,
                   d.revoked_at AS device_revoked_at, d.allowed_profiles AS device_allowed_profiles,
                   u.id, u.oidc_issuer, u.oidc_subject, u.email, u.display_name, u.avatar_url, u.groups, u.status
            FROM refresh_tokens rt
            JOIN users u ON u.id = rt.user_id
            LEFT JOIN devices d ON d.id = rt.device_id
            WHERE rt.token_hash = $1
            FOR UPDATE OF rt
            "#,
        )
        .bind(&old_hash)
        .fetch_optional(&mut *tx)
        .await?;

        let Some(r) = row else {
            tx.rollback().await?;
            return Ok(None);
        };
        let rt_id: String = r.get("rt_id");
        let rt_name: String = r.get("rt_name");
        let expires_at: Option<i64> = r.get("expires_at");
        let revoked_at: Option<i64> = r.get("revoked_at");
        let device_id: Option<String> = r.get("device_id");
        let device_revoked_at: Option<i64> = r.get("device_revoked_at");
        let device_allowed_profiles: Option<Json<Vec<String>>> = r.get("device_allowed_profiles");
        let status: String = r.get("status");
        if revoked_at.is_some()
            || device_revoked_at.is_some()
            || expires_at.is_some_and(|exp| now > exp)
            || status != "active"
        {
            tx.rollback().await?;
            return Ok(None);
        }

        let updated = sqlx::query(
            r#"
            UPDATE refresh_tokens
            SET revoked_at = $2, replaced_by = $3, last_used_at = $2
            WHERE id = $1 AND revoked_at IS NULL
            "#,
        )
        .bind(&rt_id)
        .bind(now)
        .bind(&new_rt_id)
        .execute(&mut *tx)
        .await?;
        if updated.rows_affected() != 1 {
            tx.rollback().await?;
            return Ok(None);
        }

        let user_id: String = r.get("id");
        sqlx::query(
            r#"
            INSERT INTO refresh_tokens (id, user_id, name, token_hash, expires_at, created_at, device_id)
            VALUES ($1, $2, $3, $4, $5, $6, $7)
            "#,
        )
        .bind(&new_rt_id)
        .bind(&user_id)
        .bind(&rt_name)
        .bind(&new_rt_hash)
        .bind(new_refresh_expires_at)
        .bind(now)
        .bind(device_id.as_deref())
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            r#"
            INSERT INTO access_tokens (id, user_id, name, token_hash, allowed_profiles, expires_at, created_at, device_id)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
            "#,
        )
        .bind(&new_at_id)
        .bind(&user_id)
        .bind("oidc-cli-login")
        .bind(&new_at_hash)
        .bind(device_allowed_profiles)
        .bind(new_access_expires_at)
        .bind(now)
        .bind(device_id.as_deref())
        .execute(&mut *tx)
        .await?;

        if let Some(ref did) = device_id {
            sqlx::query(
                r#"
                UPDATE devices
                SET last_seen_at = $2,
                    last_ip = COALESCE($3, last_ip)
                WHERE id = $1
                "#,
            )
            .bind(did)
            .bind(now)
            .bind(client_ip)
            .execute(&mut *tx)
            .await?;
        }

        tx.commit().await?;

        let groups: Json<Vec<String>> = r.get("groups");
        Ok(Some(UserRecord {
            id: user_id,
            oidc_issuer: r.get("oidc_issuer"),
            oidc_subject: r.get("oidc_subject"),
            email: r.get("email"),
            display_name: r.get("display_name"),
            avatar_url: r.get("avatar_url"),
            groups: groups.0,
            status,
        }))
    }

    async fn revoke_refresh_token(&self, raw_refresh_token: &str) -> Result<(), StoreError> {
        let token_hash = hash_secret_hex(raw_refresh_token);
        let now = Utc::now().timestamp();
        let row = sqlx::query(
            "UPDATE refresh_tokens SET revoked_at = COALESCE(revoked_at, $2) WHERE token_hash = $1 RETURNING device_id",
        )
        .bind(&token_hash)
        .bind(now)
        .fetch_optional(&self.pool)
        .await?;
        if let Some(r) = row {
            let device_id: Option<String> = r.try_get("device_id")?;
            if let Some(did) = device_id {
                sqlx::query(
                    "UPDATE devices SET revoked_at = COALESCE(revoked_at, $2) WHERE id = $1",
                )
                .bind(&did)
                .bind(now)
                .execute(&self.pool)
                .await?;
                sqlx::query(
                    "UPDATE access_tokens SET revoked_at = COALESCE(revoked_at, $2) WHERE device_id = $1",
                )
                .bind(&did)
                .bind(now)
                .execute(&self.pool)
                .await?;
            }
        }
        Ok(())
    }

    async fn create_cli_login(&self, rec: &CliLoginRecord) -> Result<(), StoreError> {
        sqlx::query(
            r#"
            INSERT INTO cli_logins (
                login_id, user_code, poll_secret_hash, oidc_state, oidc_nonce, pkce_verifier,
                status, device_name, device_os, device_arch, device_cli_version, client_ip, expires_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
            "#,
        )
        .bind(&rec.login_id)
        .bind(&rec.user_code)
        .bind(&rec.poll_secret_hash)
        .bind(&rec.oidc_state)
        .bind(&rec.oidc_nonce)
        .bind(&rec.pkce_verifier)
        .bind(&rec.status)
        .bind(&rec.device_name)
        .bind(&rec.device_os)
        .bind(&rec.device_arch)
        .bind(&rec.device_cli_version)
        .bind(&rec.client_ip)
        .bind(rec.expires_at)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get_cli_login_by_code(&self, user_code: &str) -> Result<Option<CliLoginRecord>, StoreError> {
        self.query_cli_login(
            "SELECT login_id, user_code, poll_secret_hash, oidc_state, oidc_nonce, pkce_verifier, status, approved_token, approved_access_token_expires_at, approved_refresh_token, approved_user_id, device_name, device_os, device_arch, device_cli_version, client_ip, expires_at FROM cli_logins WHERE user_code = $1",
            user_code,
        )
        .await
    }

    async fn get_cli_login_by_state(&self, oidc_state: &str) -> Result<Option<CliLoginRecord>, StoreError> {
        self.query_cli_login(
            "SELECT login_id, user_code, poll_secret_hash, oidc_state, oidc_nonce, pkce_verifier, status, approved_token, approved_access_token_expires_at, approved_refresh_token, approved_user_id, device_name, device_os, device_arch, device_cli_version, client_ip, expires_at FROM cli_logins WHERE oidc_state = $1",
            oidc_state,
        )
        .await
    }

    async fn get_cli_login_by_id(&self, login_id: &str) -> Result<Option<CliLoginRecord>, StoreError> {
        self.query_cli_login(
            "SELECT login_id, user_code, poll_secret_hash, oidc_state, oidc_nonce, pkce_verifier, status, approved_token, approved_access_token_expires_at, approved_refresh_token, approved_user_id, device_name, device_os, device_arch, device_cli_version, client_ip, expires_at FROM cli_logins WHERE login_id = $1",
            login_id,
        )
        .await
    }

    async fn approve_cli_login(
        &self,
        login_id: &str,
        user_id: &str,
        issued_access_token: &str,
        issued_access_token_expires_at: Option<i64>,
        issued_refresh_token: Option<&str>,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "UPDATE cli_logins SET status = 'approved', approved_user_id = $1, approved_token = $2, approved_access_token_expires_at = $3, approved_refresh_token = $4 WHERE login_id = $5",
        )
        .bind(user_id)
        .bind(issued_access_token)
        .bind(issued_access_token_expires_at)
        .bind(issued_refresh_token)
        .bind(login_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn consume_cli_login(&self, login_id: &str) -> Result<(), StoreError> {
        sqlx::query("UPDATE cli_logins SET status = 'consumed', approved_token = NULL, approved_access_token_expires_at = NULL, approved_refresh_token = NULL WHERE login_id = $1")
            .bind(login_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn consume_cli_login_if_status(
        &self,
        login_id: &str,
        expected_status: &str,
    ) -> Result<bool, StoreError> {
        let result = sqlx::query(
            "UPDATE cli_logins SET status = 'consumed', approved_token = NULL, approved_access_token_expires_at = NULL, approved_refresh_token = NULL WHERE login_id = $1 AND status = $2",
        )
        .bind(login_id)
        .bind(expected_status)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() == 1)
    }

    async fn create_virtual_key(
        &self,
        owner_user_id: &str,
        profile_name: &str,
        platform_id: &str,
        raw_vk: &str,
        expires_at: Option<i64>,
    ) -> Result<String, StoreError> {
        let id = Uuid::new_v4().to_string();
        let key_hash = hash_secret_hex(raw_vk);
        let now = Utc::now().timestamp();
        sqlx::query(
            r#"
            INSERT INTO virtual_keys (id, key_hash, owner_user_id, profile_name, platform_id, expires_at, created_at)
            VALUES ($1, $2, $3, $4, $5, $6, $7)
            "#,
        )
        .bind(&id)
        .bind(&key_hash)
        .bind(owner_user_id)
        .bind(profile_name)
        .bind(platform_id)
        .bind(expires_at)
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(id)
    }

    async fn list_active_virtual_key_hashes(
        &self,
        owner_user_id: &str,
        profile_name: &str,
    ) -> Result<BTreeMap<String, Vec<String>>, StoreError> {
        let now = Utc::now().timestamp();
        let rows = sqlx::query(
            r#"
            SELECT platform_id, key_hash FROM virtual_keys
            WHERE owner_user_id = $1 AND profile_name = $2
              AND revoked_at IS NULL
              AND (expires_at IS NULL OR expires_at > $3)
            "#,
        )
        .bind(owner_user_id)
        .bind(profile_name)
        .bind(now)
        .fetch_all(&self.pool)
        .await?;

        let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for row in rows {
            let platform_id: String = row.get("platform_id");
            let key_hash: String = row.get("key_hash");
            out.entry(platform_id).or_default().push(key_hash);
        }
        Ok(out)
    }

    async fn list_virtual_keys_for_user(
        &self,
        user_id: &str,
        profile_filter: Option<&str>,
    ) -> Result<Vec<VirtualKeySummary>, StoreError> {
        let rows = sqlx::query(
            r#"
            SELECT id, profile_name, platform_id, created_at, expires_at
            FROM virtual_keys
            WHERE owner_user_id = $1
              AND revoked_at IS NULL
              AND ($2::text IS NULL OR profile_name = $2)
            ORDER BY created_at DESC, id DESC
            "#,
        )
        .bind(user_id)
        .bind(profile_filter)
        .fetch_all(&self.pool)
        .await?;

        rows.into_iter()
            .map(|r| {
                Ok(VirtualKeySummary {
                    id: r.try_get("id")?,
                    profile_name: r.try_get("profile_name")?,
                    platform_id: r.try_get("platform_id")?,
                    created_at: r.try_get("created_at")?,
                    expires_at: r.try_get("expires_at")?,
                })
            })
            .collect()
    }

    async fn delete_virtual_key_by_id(
        &self,
        key_id: &str,
        actor_user_id: &str,
        is_admin: bool,
    ) -> Result<RevokeOutcome, StoreError> {
        let row = sqlx::query(
            "SELECT owner_user_id FROM virtual_keys WHERE id = $1 AND revoked_at IS NULL",
        )
        .bind(key_id)
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else {
            return Ok(RevokeOutcome::NotFound);
        };
        let owner_id: String = row.try_get("owner_user_id")?;
        if !is_admin && owner_id != actor_user_id {
            return Ok(RevokeOutcome::Forbidden);
        }
        let now = Utc::now().timestamp();
        let res = sqlx::query(
            "UPDATE virtual_keys SET revoked_at = $2 WHERE id = $1 AND revoked_at IS NULL",
        )
        .bind(key_id)
        .bind(now)
        .execute(&self.pool)
        .await?;
        if res.rows_affected() == 0 {
            return Ok(RevokeOutcome::NotFound);
        }
        Ok(RevokeOutcome::Revoked)
    }

    fn has_master_key(&self) -> bool {
        self.cipher.is_some()
    }

    async fn upsert_encrypted_secret(
        &self,
        name: &str,
        scope: &str,
        owner_user_id: Option<&str>,
        fields: &BTreeMap<String, String>,
    ) -> Result<(), StoreError> {
        let cipher = self
            .cipher
            .as_ref()
            .ok_or(StoreError::MasterKeyNotConfigured)?;
        let mut tx = self.pool.begin().await?;
        let existing = sqlx::query(
            "SELECT blob FROM secrets WHERE name = $1 AND scope = $2 AND owner_user_id = $3 FOR UPDATE",
        )
        .bind(name)
        .bind(scope)
        .bind(owner_user_id.unwrap_or(""))
        .fetch_optional(&mut *tx)
        .await?;
        let existing_blob: Option<Json<EncryptedSecretBlob>> = existing.map(|r| r.get("blob"));
        let merged = merge_secret_fields(cipher, existing_blob.as_ref().map(|b| &b.0), fields)?;
        let json = serde_json::to_string(&merged)?;
        let blob = cipher.encrypt_secret(&SecretString::from(json))?;
        let now = Utc::now().timestamp();

        sqlx::query(
            r#"
            INSERT INTO secrets (name, scope, owner_user_id, blob, updated_at)
            VALUES ($1, $2, $3, $4, $5)
            ON CONFLICT (name, scope, owner_user_id) DO UPDATE SET
                blob = EXCLUDED.blob,
                updated_at = EXCLUDED.updated_at
            "#,
        )
        .bind(name)
        .bind(scope)
        .bind(owner_user_id.unwrap_or(""))
        .bind(Json(blob))
        .bind(now)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    async fn get_encrypted_secret(
        &self,
        name: &str,
        scope: &str,
        owner_user_id: Option<&str>,
    ) -> Result<Option<BTreeMap<String, SecretString>>, StoreError> {
        let cipher = self
            .cipher
            .as_ref()
            .ok_or(StoreError::MasterKeyNotConfigured)?;
        let row = sqlx::query(
            "SELECT blob FROM secrets WHERE name = $1 AND scope = $2 AND owner_user_id = $3",
        )
        .bind(name)
        .bind(scope)
        .bind(owner_user_id.unwrap_or(""))
        .fetch_optional(&self.pool)
        .await?;

        let Some(r) = row else {
            return Ok(None);
        };
        let blob: Json<EncryptedSecretBlob> = r.get("blob");
        let pt = cipher.decrypt_secret(&blob.0)?;
        let raw_map: BTreeMap<String, String> =
            serde_json::from_str(secrecy::ExposeSecret::expose_secret(&pt))?;
        Ok(Some(
            raw_map
                .into_iter()
                .map(|(k, v)| (k, SecretString::from(v)))
                .collect(),
        ))
    }

    async fn list_secret_metadata(&self, owner_user_id: &str) -> Result<Vec<SecretMeta>, StoreError> {
        let rows = sqlx::query(
            r#"
            SELECT name, scope, updated_at, blob
            FROM secrets
            WHERE (scope = 'shared' AND owner_user_id = '')
               OR (scope = 'personal' AND owner_user_id = $1)
            ORDER BY scope ASC, name ASC
            "#,
        )
        .bind(owner_user_id)
        .fetch_all(&self.pool)
        .await?;

        Ok(rows
            .into_iter()
            .map(|r| {
                let scope_str: String = r.get("scope");
                let blob: Json<EncryptedSecretBlob> = r.get("blob");
                SecretMeta {
                    name: r.get("name"),
                    scope: if scope_str == "personal" {
                        SecretScope::Personal
                    } else {
                        SecretScope::Shared
                    },
                    updated_at: r.get("updated_at"),
                    fields: decrypted_field_names(self.cipher.as_ref(), &blob.0),
                }
            })
            .collect())
    }

    async fn delete_encrypted_secret(
        &self,
        name: &str,
        scope: &str,
        owner_user_id: Option<&str>,
    ) -> Result<bool, StoreError> {
        let res = match (scope, owner_user_id) {
            ("shared", None) => {
                sqlx::query(
                    "DELETE FROM secrets WHERE name = $1 AND scope = 'shared' AND owner_user_id = ''",
                )
                .bind(name)
                .execute(&self.pool)
                .await?
            }
            ("personal", Some(uid)) if !uid.is_empty() => {
                sqlx::query(
                    "DELETE FROM secrets WHERE name = $1 AND scope = 'personal' AND owner_user_id = $2",
                )
                .bind(name)
                .bind(uid)
                .execute(&self.pool)
                .await?
            }
            _ => return Ok(false),
        };
        Ok(res.rows_affected() > 0)
    }

    async fn revoke_session(&self, session_id: &str) -> Result<(), StoreError> {
        let now = Utc::now().timestamp();
        sqlx::query(
            "INSERT INTO revoked_sessions (session_id, revoked_at) VALUES ($1, $2) ON CONFLICT (session_id) DO NOTHING",
        )
        .bind(session_id)
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn is_session_revoked(&self, session_id: &str) -> Result<bool, StoreError> {
        let row = sqlx::query("SELECT 1 FROM revoked_sessions WHERE session_id = $1")
            .bind(session_id)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.is_some())
    }

    async fn record_audit(&self, ev: &AuditEvent) -> Result<(), StoreError> {
        sqlx::query(
            r#"
            INSERT INTO audit_logs (
                occurred_at, user_id, user_email, session_id, profile_name, platform_id,
                route_tier, target_host, target_port, http_method, http_path, mcp_method, mcp_tool,
                status_code, decision, deny_reason, client_ip, latency_ms
            ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18)
            "#,
        )
        .bind(ev.occurred_at)
        .bind(&ev.user_id)
        .bind(&ev.user_email)
        .bind(&ev.session_id)
        .bind(&ev.profile_name)
        .bind(&ev.platform_id)
        .bind(&ev.route_tier)
        .bind(&ev.target_host)
        .bind(ev.target_port as i32)
        .bind(&ev.http_method)
        .bind(&ev.http_path)
        .bind(&ev.mcp_method)
        .bind(&ev.mcp_tool)
        .bind(ev.status_code.map(|c| c as i32))
        .bind(&ev.decision)
        .bind(&ev.deny_reason)
        .bind(&ev.client_ip)
        .bind(ev.latency_ms as i64)
        .execute(&self.pool)
        .await?;

        Ok(())
    }

    async fn count_audit_logs(&self) -> Result<i64, StoreError> {
        let row = sqlx::query("SELECT COUNT(*) AS cnt FROM audit_logs")
            .fetch_one(&self.pool)
            .await?;
        Ok(row.get("cnt"))
    }

    async fn list_audit(&self, f: AuditFilter) -> Result<Vec<AuditEntry>, StoreError> {
        let rows = sqlx::query(
            r#"SELECT * FROM audit_logs
                WHERE ($1::text IS NULL OR user_id = $1)
                AND ($2::text[] IS NULL OR profile_name = ANY($2))
                AND ($3::text IS NULL OR profile_name = $3)
                AND ($4::text IS NULL OR platform_id = $4)
                AND ($5::text IS NULL OR decision = $5)
                AND ($6::text IS NULL OR
                    strpos(lower(concat_ws(' ', user_email, profile_name, platform_id, target_host, http_path, mcp_method, mcp_tool, session_id)), lower($6)) > 0)
                AND id < COALESCE($7, 9223372036854775807)
                ORDER BY id DESC LIMIT $8"#,
        )
        .bind(f.user_id)
        .bind(f.allowed_profiles)
        .bind(f.profile)
        .bind(f.platform)
        .bind(f.decision)
        .bind(f.search)
        .bind(f.before)
        .bind(f.limit)
        .fetch_all(&self.pool)
        .await?;

        rows.into_iter()
            .map(|row| {
                Ok(AuditEntry {
                    id: row.try_get("id")?,
                    event: AuditEvent {
                        occurred_at: row.try_get("occurred_at")?,
                        user_id: row.try_get("user_id")?,
                        user_email: row.try_get("user_email")?,
                        session_id: row.try_get("session_id")?,
                        profile_name: row.try_get("profile_name")?,
                        platform_id: row.try_get::<String, _>("platform_id").unwrap_or_default(),
                        route_tier: row.try_get("route_tier")?,
                        target_host: row.try_get("target_host")?,
                        target_port: row.try_get::<i32, _>("target_port")? as u16,
                        http_method: row.try_get("http_method")?,
                        http_path: row.try_get("http_path")?,
                        mcp_method: row.try_get("mcp_method").unwrap_or(None),
                        mcp_tool: row.try_get("mcp_tool").unwrap_or(None),
                        status_code: row
                            .try_get::<Option<i32>, _>("status_code")?
                            .map(|c| c as u16),
                        decision: row.try_get("decision")?,
                        deny_reason: row.try_get("deny_reason")?,
                        client_ip: row.try_get("client_ip")?,
                        latency_ms: row.try_get::<i64, _>("latency_ms")? as u64,
                    },
                })
            })
            .collect()
    }

    async fn list_profiles(&self) -> Result<Vec<StoredProfile>, StoreError> {
        let rows = sqlx::query(
            r#"
            SELECT name, description, allow_groups, allow_users, deny_hosts, fallback_action,
                   revision, updated_by, updated_at, created_at
            FROM profiles
            ORDER BY name ASC
            "#,
        )
        .fetch_all(&self.pool)
        .await?;

        let names: Vec<String> = rows.iter().map(|r| r.get("name")).collect();
        let mut platforms_map = self.load_platforms_for_profiles(&names).await?;
        let mut mcp_map = self.load_mcp_servers_for_profiles(&names).await?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let name: String = row.try_get("name")?;
            let allow_groups: Json<Vec<String>> = row.try_get("allow_groups")?;
            let allow_users: Json<Vec<String>> = row.try_get("allow_users")?;
            let deny_hosts: Json<Vec<String>> = row.try_get("deny_hosts")?;
            let fallback_str: String = row.try_get("fallback_action")?;
            let platforms = platforms_map.remove(&name).unwrap_or_default();
            let mcp_servers = mcp_map.remove(&name).unwrap_or_default();
            out.push(StoredProfile {
                spec: ProfileSpec {
                    name,
                    description: row.try_get("description")?,
                    allowed_groups: allow_groups.0,
                    allowed_users: allow_users.0,
                    deny_hosts: deny_hosts.0,
                    fallback: fallback_from_str(&fallback_str),
                    platforms,
                    mcp_servers,
                },
                revision: row.try_get("revision")?,
                updated_by: row.try_get("updated_by")?,
                updated_at: row.try_get("updated_at")?,
                created_at: row.try_get("created_at")?,
            });
        }
        Ok(out)
    }

    async fn get_profile(&self, name: &str) -> Result<Option<StoredProfile>, StoreError> {
        let row = sqlx::query(
            r#"
            SELECT name, description, allow_groups, allow_users, deny_hosts, fallback_action,
                   revision, updated_by, updated_at, created_at
            FROM profiles
            WHERE name = $1
            "#,
        )
        .bind(name)
        .fetch_optional(&self.pool)
        .await?;

        let Some(row) = row else {
            return Ok(None);
        };
        let mut platforms_map = self
            .load_platforms_for_profiles(&[name.to_string()])
            .await?;
        let mut mcp_map = self
            .load_mcp_servers_for_profiles(&[name.to_string()])
            .await?;
        let allow_groups: Json<Vec<String>> = row.try_get("allow_groups")?;
        let allow_users: Json<Vec<String>> = row.try_get("allow_users")?;
        let deny_hosts: Json<Vec<String>> = row.try_get("deny_hosts")?;
        let fallback_str: String = row.try_get("fallback_action")?;
        Ok(Some(StoredProfile {
            spec: ProfileSpec {
                name: row.try_get("name")?,
                description: row.try_get("description")?,
                allowed_groups: allow_groups.0,
                allowed_users: allow_users.0,
                deny_hosts: deny_hosts.0,
                fallback: fallback_from_str(&fallback_str),
                platforms: platforms_map.remove(name).unwrap_or_default(),
                mcp_servers: mcp_map.remove(name).unwrap_or_default(),
            },
            revision: row.try_get("revision")?,
            updated_by: row.try_get("updated_by")?,
            updated_at: row.try_get("updated_at")?,
            created_at: row.try_get("created_at")?,
        }))
    }

    async fn create_profile(
        &self,
        spec: &ProfileSpec,
        revision: &str,
        actor: &str,
    ) -> Result<Option<StoredProfile>, StoreError> {
        let now = Utc::now().timestamp();
        let mut tx = self.pool.begin().await?;
        let inserted = sqlx::query(
            r#"
            INSERT INTO profiles (
                name, description, allow_groups, allow_users, deny_hosts, fallback_action,
                revision, updated_by, updated_at, created_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $9)
            ON CONFLICT (name) DO NOTHING
            "#,
        )
        .bind(&spec.name)
        .bind(&spec.description)
        .bind(Json(&spec.allowed_groups))
        .bind(Json(&spec.allowed_users))
        .bind(Json(&spec.deny_hosts))
        .bind(fallback_to_str(spec.fallback))
        .bind(revision)
        .bind(actor)
        .bind(now)
        .execute(&mut *tx)
        .await?;

        if inserted.rows_affected() == 0 {
            tx.rollback().await?;
            return Ok(None);
        }

        for p in &spec.platforms {
            sqlx::query(
                r#"
                INSERT INTO profile_platforms (
                    profile_name, id, provider_id, params, secret_bindings, preset, rules,
                    routing_override, virtual_key_override, allow_insecure_http, updated_by, updated_at
                )
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
                "#,
            )
            .bind(&spec.name)
            .bind(&p.id)
            .bind(&p.provider_id)
            .bind(Json(&p.params))
            .bind(Json(&p.secrets))
            .bind(&p.preset)
            .bind(Json(&p.rules))
            .bind(Json(&p.routing))
            .bind(p.virtual_key_override.as_ref().map(Json))
            .bind(p.allow_insecure_http)
            .bind(actor)
            .bind(now)
            .execute(&mut *tx)
            .await?;
        }

        Self::insert_mcp_servers_tx(&mut tx, &spec.name, &spec.mcp_servers, actor, now).await?;

        tx.commit().await?;
        Ok(Some(StoredProfile {
            spec: spec.clone(),
            revision: revision.to_string(),
            updated_by: actor.to_string(),
            updated_at: now,
            created_at: now,
        }))
    }

    async fn update_profile(
        &self,
        spec: &ProfileSpec,
        expected_revision: &str,
        new_revision: &str,
        actor: &str,
    ) -> Result<Option<StoredProfile>, StoreError> {
        let now = Utc::now().timestamp();
        let mut tx = self.pool.begin().await?;
        let row = sqlx::query(
            r#"
            UPDATE profiles
            SET description = $2,
                allow_groups = $3,
                allow_users = $4,
                deny_hosts = $5,
                fallback_action = $6,
                revision = $7,
                updated_by = $8,
                updated_at = $9
            WHERE name = $1 AND revision = $10
            RETURNING created_at
            "#,
        )
        .bind(&spec.name)
        .bind(&spec.description)
        .bind(Json(&spec.allowed_groups))
        .bind(Json(&spec.allowed_users))
        .bind(Json(&spec.deny_hosts))
        .bind(fallback_to_str(spec.fallback))
        .bind(new_revision)
        .bind(actor)
        .bind(now)
        .bind(expected_revision)
        .fetch_optional(&mut *tx)
        .await?;

        let Some(row) = row else {
            tx.rollback().await?;
            return Ok(None);
        };
        let created_at: i64 = row.try_get("created_at")?;

        sqlx::query("DELETE FROM profile_platforms WHERE profile_name = $1")
            .bind(&spec.name)
            .execute(&mut *tx)
            .await?;

        sqlx::query("DELETE FROM profile_mcp_servers WHERE profile_name = $1")
            .bind(&spec.name)
            .execute(&mut *tx)
            .await?;

        for p in &spec.platforms {
            sqlx::query(
                r#"
                INSERT INTO profile_platforms (
                    profile_name, id, provider_id, params, secret_bindings, preset, rules,
                    routing_override, virtual_key_override, allow_insecure_http, updated_by, updated_at
                )
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
                "#,
            )
            .bind(&spec.name)
            .bind(&p.id)
            .bind(&p.provider_id)
            .bind(Json(&p.params))
            .bind(Json(&p.secrets))
            .bind(&p.preset)
            .bind(Json(&p.rules))
            .bind(Json(&p.routing))
            .bind(p.virtual_key_override.as_ref().map(Json))
            .bind(p.allow_insecure_http)
            .bind(actor)
            .bind(now)
            .execute(&mut *tx)
            .await?;
        }

        Self::insert_mcp_servers_tx(&mut tx, &spec.name, &spec.mcp_servers, actor, now).await?;

        tx.commit().await?;
        Ok(Some(StoredProfile {
            spec: spec.clone(),
            revision: new_revision.to_string(),
            updated_by: actor.to_string(),
            updated_at: now,
            created_at,
        }))
    }

    async fn delete_profile(&self, name: &str) -> Result<bool, StoreError> {
        let res = sqlx::query("DELETE FROM profiles WHERE name = $1")
            .bind(name)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() == 1)
    }

    async fn list_custom_providers(&self) -> Result<Vec<StoredCustomProvider>, StoreError> {
        let rows = sqlx::query(
            r#"
            SELECT id, manifest_toml, updated_by, updated_at, created_at
            FROM custom_providers
            ORDER BY id ASC
            "#,
        )
        .fetch_all(&self.pool)
        .await?;

        rows.into_iter().map(row_to_stored_custom_provider).collect()
    }

    async fn get_custom_provider(
        &self,
        id: &str,
    ) -> Result<Option<StoredCustomProvider>, StoreError> {
        let row = sqlx::query(
            r#"
            SELECT id, manifest_toml, updated_by, updated_at, created_at
            FROM custom_providers
            WHERE id = $1
            "#,
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;

        row.map(row_to_stored_custom_provider).transpose()
    }

    async fn create_custom_provider(
        &self,
        id: &str,
        manifest_toml: &str,
        actor: &str,
    ) -> Result<Option<StoredCustomProvider>, StoreError> {
        let now = Utc::now().timestamp();
        let row = sqlx::query(
            r#"
            INSERT INTO custom_providers (id, manifest_toml, updated_by, updated_at, created_at)
            VALUES ($1, $2, $3, $4, $4)
            ON CONFLICT (id) DO NOTHING
            RETURNING id, manifest_toml, updated_by, updated_at, created_at
            "#,
        )
        .bind(id)
        .bind(manifest_toml)
        .bind(actor)
        .bind(now)
        .fetch_optional(&self.pool)
        .await?;

        row.map(row_to_stored_custom_provider).transpose()
    }

    async fn update_custom_provider(
        &self,
        id: &str,
        manifest_toml: &str,
        actor: &str,
    ) -> Result<Option<StoredCustomProvider>, StoreError> {
        let now = Utc::now().timestamp();
        let row = sqlx::query(
            r#"
            UPDATE custom_providers
            SET manifest_toml = $2,
                updated_by = $3,
                updated_at = $4
            WHERE id = $1
            RETURNING id, manifest_toml, updated_by, updated_at, created_at
            "#,
        )
        .bind(id)
        .bind(manifest_toml)
        .bind(actor)
        .bind(now)
        .fetch_optional(&self.pool)
        .await?;

        row.map(row_to_stored_custom_provider).transpose()
    }

    async fn delete_custom_provider(&self, id: &str) -> Result<bool, StoreError> {
        let res = sqlx::query("DELETE FROM custom_providers WHERE id = $1")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() == 1)
    }
    async fn get_setting(&self, key: &str) -> Result<Option<String>, StoreError> {
        let row = sqlx::query("SELECT value FROM server_settings WHERE key = $1")
            .bind(key)
            .fetch_optional(&self.pool)
            .await?;
        match row {
            Some(row) => {
                let raw: String = row.get("value");
                Ok(Some(decode_setting(self.cipher.as_ref(), &raw)?))
            }
            None => Ok(None),
        }
    }

    async fn get_or_init_setting(&self, key: &str, initial: &str) -> Result<String, StoreError> {
        let encoded = encode_setting(self.cipher.as_ref(), initial)?;
        let now = Utc::now().timestamp();
        sqlx::query(
            "INSERT INTO server_settings (key, value, updated_at) VALUES ($1, $2, $3) ON CONFLICT (key) DO NOTHING",
        )
        .bind(key)
        .bind(&encoded)
        .bind(now)
        .execute(&self.pool)
        .await?;
        let row = sqlx::query("SELECT value FROM server_settings WHERE key = $1")
            .bind(key)
            .fetch_one(&self.pool)
            .await?;
        let raw: String = row.get("value");
        decode_setting(self.cipher.as_ref(), &raw)
    }

    async fn set_setting(&self, key: &str, value: &str) -> Result<(), StoreError> {
        let encoded = encode_setting(self.cipher.as_ref(), value)?;
        let now = Utc::now().timestamp();
        sqlx::query(
            "INSERT INTO server_settings (key, value, updated_at) VALUES ($1, $2, $3) \
             ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = EXCLUDED.updated_at",
        )
        .bind(key)
        .bind(&encoded)
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(())
    }
}

// ============================ IN-MEMORY STORE (FOR UNIT/OFFLINE TESTS ONLY) ============================

#[derive(Clone)]
struct MemAccessToken {
    id: String,
    user_id: String,
    name: String,
    allowed_profiles: Option<Vec<String>>,
    device_id: Option<String>,
    created_at: i64,
    expires_at: i64,
    revoked_at: Option<i64>,
    seq: u64,
}

#[derive(Clone)]
struct MemDevice {
    id: String,
    user_id: String,
    device_name: String,
    os: Option<String>,
    arch: Option<String>,
    cli_version: Option<String>,
    last_ip: Option<String>,
    allowed_profiles: Option<Vec<String>>,
    created_at: i64,
    last_seen_at: i64,
    revoked_at: Option<i64>,
    seq: u64,
}

#[derive(Clone)]
struct MemVirtualKey {
    id: String,
    key_hash: String,
    owner_user_id: String,
    profile_name: String,
    platform_id: String,
    created_at: i64,
    expires_at: Option<i64>,
    revoked_at: Option<i64>,
    seq: u64,
}

#[derive(Clone)]
struct MemRefreshToken {
    _id: String,
    user_id: String,
    name: String,
    device_id: Option<String>,
    expires_at: Option<i64>,
    revoked_at: Option<i64>,
    replaced_by: Option<String>,
}

#[derive(Default)]
struct MemInner {
    users: HashMap<String, UserRecord>,
    oidc_index: HashMap<(String, String), String>,
    tokens: HashMap<String, MemAccessToken>,
    devices: HashMap<String, MemDevice>,
    refresh_tokens: HashMap<String, MemRefreshToken>,
    cli_logins: HashMap<String, CliLoginRecord>,
    virtual_keys: Vec<MemVirtualKey>,
    /// (name, scope, owner_user_id) -> (blob, updated_at)
    secrets: HashMap<(String, String, String), (EncryptedSecretBlob, i64)>,
    revoked_sessions: HashSet<String>,
    audits: Vec<AuditEvent>,
    profiles: BTreeMap<String, StoredProfile>,
    custom_providers: BTreeMap<String, StoredCustomProvider>,
    settings: HashMap<String, String>,
    next_seq: u64,
}

/// Pure in-memory store strictly for unit/offline tests when a PostgreSQL daemon isn't running.
/// Production `cx-server serve` always uses `PostgresStore`.
pub struct MemoryStore {
    inner: Mutex<MemInner>,
    cipher: Option<EnvelopeCipher>,
}

impl MemoryStore {
    pub fn new(cipher: Option<EnvelopeCipher>) -> Self {
        Self {
            inner: Mutex::new(MemInner::default()),
            cipher,
        }
    }
}

#[async_trait]
impl ServerStore for MemoryStore {
    async fn upsert_user(
        &self,
        issuer: &str,
        subject: &str,
        email: &str,
        display_name: &str,
        avatar_url: Option<&str>,
        groups: &[String],
    ) -> Result<UserRecord, StoreError> {
        let mut st = self.inner.lock().unwrap();
        let key = (issuer.to_string(), subject.to_string());
        let id = st
            .oidc_index
            .entry(key)
            .or_insert_with(|| Uuid::new_v4().to_string())
            .clone();
        let existing = st.users.get(&id);
        let status = existing
            .map(|u| u.status.clone())
            .unwrap_or_else(|| "active".to_string());
        let merged_avatar = avatar_url
            .map(ToString::to_string)
            .or_else(|| existing.and_then(|u| u.avatar_url.clone()));
        let rec = UserRecord {
            id: id.clone(),
            oidc_issuer: issuer.to_string(),
            oidc_subject: subject.to_string(),
            email: email.to_string(),
            display_name: display_name.to_string(),
            avatar_url: merged_avatar,
            groups: groups.to_vec(),
            status,
        };
        st.users.insert(id, rec.clone());
        Ok(rec)
    }

    async fn get_user_by_id(&self, user_id: &str) -> Result<Option<UserRecord>, StoreError> {
        Ok(self.inner.lock().unwrap().users.get(user_id).cloned())
    }

    async fn insert_access_token_for_device(
        &self,
        user_id: &str,
        name: &str,
        raw_token: &str,
        allowed_profiles: Option<&[String]>,
        expires_at: i64,
        device_id: Option<&str>,
    ) -> Result<String, StoreError> {
        let mut st = self.inner.lock().unwrap();
        let token_hash = hash_secret_hex(raw_token);
        if let Some(existing) = st.tokens.get_mut(&token_hash) {
            existing.user_id = user_id.to_string();
            existing.name = name.to_string();
            existing.allowed_profiles = allowed_profiles.map(|s| s.to_vec());
            existing.device_id = device_id.map(str::to_string);
            existing.expires_at = expires_at;
            existing.revoked_at = None;
            return Ok(existing.id.clone());
        }
        st.next_seq += 1;
        let seq = st.next_seq;
        let id = Uuid::new_v4().to_string();
        let now = Utc::now().timestamp();
        st.tokens.insert(
            token_hash,
            MemAccessToken {
                id: id.clone(),
                user_id: user_id.to_string(),
                name: name.to_string(),
                allowed_profiles: allowed_profiles.map(|s| s.to_vec()),
                device_id: device_id.map(str::to_string),
                created_at: now,
                expires_at,
                revoked_at: None,
                seq,
            },
        );
        Ok(id)
    }

    async fn verify_access_token(&self, raw_token: &str) -> Result<Option<AuthPrincipal>, StoreError> {
        let st = self.inner.lock().unwrap();
        let now = Utc::now().timestamp();
        let Some(entry) = st.tokens.get(&hash_secret_hex(raw_token)) else {
            return Ok(None);
        };
        if entry.revoked_at.is_some() || now > entry.expires_at {
            return Ok(None);
        }
        let device_profiles = if let Some(ref did) = entry.device_id {
            if let Some(dev) = st.devices.get(did) {
                if dev.revoked_at.is_some() {
                    return Ok(None);
                }
                dev.allowed_profiles.clone()
            } else {
                None
            }
        } else {
            None
        };
        let Some(user) = st.users.get(&entry.user_id).cloned() else {
            return Ok(None);
        };
        if user.status != "active" {
            return Ok(None);
        }
        Ok(Some(AuthPrincipal {
            user,
            allowed_profiles: merge_allowed_profiles(entry.allowed_profiles.clone(), device_profiles),
            device_id: entry.device_id.clone(),
        }))
    }

    async fn revoke_access_token(&self, raw_token: &str) -> Result<(), StoreError> {
        let mut st = self.inner.lock().unwrap();
        if let Some(entry) = st.tokens.get_mut(&hash_secret_hex(raw_token)) {
            if entry.revoked_at.is_none() {
                entry.revoked_at = Some(Utc::now().timestamp());
            }
        }
        Ok(())
    }

    async fn list_access_tokens_for_user(
        &self,
        user_id: &str,
    ) -> Result<Vec<ScopedTokenSummary>, StoreError> {
        let st = self.inner.lock().unwrap();
        let mut matches: Vec<&MemAccessToken> = st
            .tokens
            .values()
            .filter(|t| t.user_id == user_id && t.name != WEB_CONSOLE_TOKEN_NAME)
            .collect();
        matches.sort_by(|a, b| (b.created_at, b.seq).cmp(&(a.created_at, a.seq)));
        Ok(matches
            .into_iter()
            .map(|t| ScopedTokenSummary {
                id: t.id.clone(),
                name: t.name.clone(),
                allowed_profiles: t.allowed_profiles.clone(),
                created_at: t.created_at,
                expires_at: t.expires_at,
                revoked_at: t.revoked_at,
            })
            .collect())
    }

    async fn revoke_access_token_by_id(
        &self,
        token_id: &str,
        actor_user_id: &str,
        is_admin: bool,
    ) -> Result<RevokeOutcome, StoreError> {
        let mut st = self.inner.lock().unwrap();
        let Some(entry) = st
            .tokens
            .values_mut()
            .find(|t| t.id == token_id && t.name != WEB_CONSOLE_TOKEN_NAME)
        else {
            return Ok(RevokeOutcome::NotFound);
        };
        if !is_admin && entry.user_id != actor_user_id {
            return Ok(RevokeOutcome::Forbidden);
        }
        if entry.revoked_at.is_none() {
            entry.revoked_at = Some(Utc::now().timestamp());
        }
        Ok(RevokeOutcome::Revoked)
    }

    async fn create_cli_login(&self, rec: &CliLoginRecord) -> Result<(), StoreError> {
        self.inner
            .lock()
            .unwrap()
            .cli_logins
            .insert(rec.login_id.clone(), rec.clone());
        Ok(())
    }

    async fn get_cli_login_by_code(&self, user_code: &str) -> Result<Option<CliLoginRecord>, StoreError> {
        Ok(self
            .inner
            .lock()
            .unwrap()
            .cli_logins
            .values()
            .find(|r| r.user_code == user_code)
            .cloned())
    }

    async fn get_cli_login_by_state(&self, oidc_state: &str) -> Result<Option<CliLoginRecord>, StoreError> {
        Ok(self
            .inner
            .lock()
            .unwrap()
            .cli_logins
            .values()
            .find(|r| r.oidc_state == oidc_state)
            .cloned())
    }

    async fn get_cli_login_by_id(&self, login_id: &str) -> Result<Option<CliLoginRecord>, StoreError> {
        Ok(self.inner.lock().unwrap().cli_logins.get(login_id).cloned())
    }

    async fn create_device(
        &self,
        user_id: &str,
        device_name: &str,
        os: Option<&str>,
        arch: Option<&str>,
        cli_version: Option<&str>,
        last_ip: Option<&str>,
    ) -> Result<String, StoreError> {
        let mut st = self.inner.lock().unwrap();
        st.next_seq += 1;
        let seq = st.next_seq;
        let id = Uuid::new_v4().to_string();
        let now = Utc::now().timestamp();
        st.devices.insert(
            id.clone(),
            MemDevice {
                id: id.clone(),
                user_id: user_id.to_string(),
                device_name: device_name.to_string(),
                os: os.map(str::to_string),
                arch: arch.map(str::to_string),
                cli_version: cli_version.map(str::to_string),
                last_ip: last_ip.map(str::to_string),
                allowed_profiles: None,
                created_at: now,
                last_seen_at: now,
                revoked_at: None,
                seq,
            },
        );
        Ok(id)
    }

    async fn list_devices(&self, user_id: Option<&str>) -> Result<Vec<DeviceSummary>, StoreError> {
        let st = self.inner.lock().unwrap();
        let mut matches: Vec<&MemDevice> = st
            .devices
            .values()
            .filter(|d| user_id.is_none_or(|uid| d.user_id == uid))
            .collect();
        matches.sort_by(|a, b| {
            let a_rev = a.revoked_at.is_some();
            let b_rev = b.revoked_at.is_some();
            a_rev
                .cmp(&b_rev)
                .then_with(|| b.last_seen_at.cmp(&a.last_seen_at))
                .then_with(|| b.created_at.cmp(&a.created_at))
                .then_with(|| b.seq.cmp(&a.seq))
        });
        Ok(matches
            .into_iter()
            .filter_map(|d| {
                let user = st.users.get(&d.user_id)?;
                Some(DeviceSummary {
                    id: d.id.clone(),
                    user_id: d.user_id.clone(),
                    user_email: user.email.clone(),
                    user_display_name: user.display_name.clone(),
                    device_name: d.device_name.clone(),
                    os: d.os.clone(),
                    arch: d.arch.clone(),
                    cli_version: d.cli_version.clone(),
                    last_ip: d.last_ip.clone(),
                    allowed_profiles: d.allowed_profiles.clone(),
                    created_at: d.created_at,
                    last_seen_at: d.last_seen_at,
                    revoked_at: d.revoked_at,
                })
            })
            .collect())
    }

    async fn touch_device(&self, device_id: &str, client_ip: Option<&str>) -> Result<(), StoreError> {
        let mut st = self.inner.lock().unwrap();
        if let Some(dev) = st.devices.get_mut(device_id) {
            dev.last_seen_at = Utc::now().timestamp();
            if let Some(ip) = client_ip {
                dev.last_ip = Some(ip.to_string());
            }
        }
        Ok(())
    }

    async fn revoke_device_by_id(
        &self,
        device_id: &str,
        actor_user_id: &str,
        is_admin: bool,
    ) -> Result<RevokeOutcome, StoreError> {
        let mut st = self.inner.lock().unwrap();
        let Some(owner_id) = st.devices.get(device_id).map(|d| d.user_id.clone()) else {
            return Ok(RevokeOutcome::NotFound);
        };
        if !is_admin && owner_id != actor_user_id {
            return Ok(RevokeOutcome::Forbidden);
        }
        let now = Utc::now().timestamp();
        if let Some(dev) = st.devices.get_mut(device_id) {
            if dev.revoked_at.is_none() {
                dev.revoked_at = Some(now);
            }
        }
        for rt in st.refresh_tokens.values_mut() {
            if rt.device_id.as_deref() == Some(device_id) && rt.revoked_at.is_none() {
                rt.revoked_at = Some(now);
            }
        }
        for at in st.tokens.values_mut() {
            if at.device_id.as_deref() == Some(device_id) && at.revoked_at.is_none() {
                at.revoked_at = Some(now);
            }
        }
        Ok(RevokeOutcome::Revoked)
    }

    async fn insert_refresh_token(
        &self,
        user_id: &str,
        name: &str,
        raw_token: &str,
        expires_at: Option<i64>,
        device_id: Option<&str>,
    ) -> Result<String, StoreError> {
        let mut st = self.inner.lock().unwrap();
        let id = Uuid::new_v4().to_string();
        let token_hash = hash_secret_hex(raw_token);
        st.refresh_tokens.insert(
            token_hash,
            MemRefreshToken {
                _id: id.clone(),
                user_id: user_id.to_string(),
                name: name.to_string(),
                device_id: device_id.map(str::to_string),
                expires_at,
                revoked_at: None,
                replaced_by: None,
            },
        );
        Ok(id)
    }

    async fn rotate_refresh_token(
        &self,
        raw_refresh_token: &str,
        new_raw_refresh_token: &str,
        new_refresh_expires_at: Option<i64>,
        new_raw_access_token: &str,
        new_access_expires_at: i64,
        client_ip: Option<&str>,
    ) -> Result<Option<UserRecord>, StoreError> {
        let mut st = self.inner.lock().unwrap();
        let now = Utc::now().timestamp();
        let old_hash = hash_secret_hex(raw_refresh_token);
        let (user_id, rt_name, device_id) = {
            let Some(existing) = st.refresh_tokens.get(&old_hash) else {
                return Ok(None);
            };
            if existing.revoked_at.is_some()
                || existing.expires_at.is_some_and(|exp| now > exp)
            {
                return Ok(None);
            }
            (
                existing.user_id.clone(),
                existing.name.clone(),
                existing.device_id.clone(),
            )
        };
        let device_allowed_profiles = if let Some(ref did) = device_id {
            if let Some(dev) = st.devices.get(did) {
                if dev.revoked_at.is_some() {
                    return Ok(None);
                }
                dev.allowed_profiles.clone()
            } else {
                None
            }
        } else {
            None
        };
        let Some(user) = st.users.get(&user_id).cloned() else {
            return Ok(None);
        };
        if user.status != "active" {
            return Ok(None);
        }

        let new_rt_id = Uuid::new_v4().to_string();
        if let Some(existing) = st.refresh_tokens.get_mut(&old_hash) {
            existing.revoked_at = Some(now);
            existing.replaced_by = Some(new_rt_id.clone());
        }

        st.refresh_tokens.insert(
            hash_secret_hex(new_raw_refresh_token),
            MemRefreshToken {
                _id: new_rt_id,
                user_id: user_id.clone(),
                name: rt_name,
                device_id: device_id.clone(),
                expires_at: new_refresh_expires_at,
                revoked_at: None,
                replaced_by: None,
            },
        );

        let seq = st.next_seq;
        st.next_seq += 1;
        st.tokens.insert(
            hash_secret_hex(new_raw_access_token),
            MemAccessToken {
                id: Uuid::new_v4().to_string(),
                user_id,
                name: "oidc-cli-login".into(),
                allowed_profiles: device_allowed_profiles,
                device_id: device_id.clone(),
                created_at: now,
                expires_at: new_access_expires_at,
                revoked_at: None,
                seq,
            },
        );

        if let Some(ref did) = device_id {
            if let Some(dev) = st.devices.get_mut(did) {
                dev.last_seen_at = now;
                if let Some(ip) = client_ip {
                    dev.last_ip = Some(ip.to_string());
                }
            }
        }

        Ok(Some(user))
    }

    async fn revoke_refresh_token(&self, raw_refresh_token: &str) -> Result<(), StoreError> {
        let mut st = self.inner.lock().unwrap();
        let now = Utc::now().timestamp();
        let device_id = if let Some(entry) = st.refresh_tokens.get_mut(&hash_secret_hex(raw_refresh_token)) {
            if entry.revoked_at.is_none() {
                entry.revoked_at = Some(now);
            }
            entry.device_id.clone()
        } else {
            None
        };
        if let Some(did) = device_id {
            if let Some(dev) = st.devices.get_mut(&did) {
                if dev.revoked_at.is_none() {
                    dev.revoked_at = Some(now);
                }
            }
            for at in st.tokens.values_mut() {
                if at.device_id.as_deref() == Some(did.as_str()) && at.revoked_at.is_none() {
                    at.revoked_at = Some(now);
                }
            }
        }
        Ok(())
    }

    async fn approve_cli_login(
        &self,
        login_id: &str,
        user_id: &str,
        issued_access_token: &str,
        issued_access_token_expires_at: Option<i64>,
        issued_refresh_token: Option<&str>,
    ) -> Result<(), StoreError> {
        if let Some(rec) = self.inner.lock().unwrap().cli_logins.get_mut(login_id) {
            rec.status = "approved".into();
            rec.approved_user_id = Some(user_id.into());
            rec.approved_token = Some(issued_access_token.into());
            rec.approved_access_token_expires_at = issued_access_token_expires_at;
            rec.approved_refresh_token = issued_refresh_token.map(str::to_string);
        }
        Ok(())
    }

    async fn consume_cli_login(&self, login_id: &str) -> Result<(), StoreError> {
        if let Some(rec) = self.inner.lock().unwrap().cli_logins.get_mut(login_id) {
            rec.status = "consumed".into();
            rec.approved_token = None;
            rec.approved_access_token_expires_at = None;
            rec.approved_refresh_token = None;
        }
        Ok(())
    }

    async fn consume_cli_login_if_status(
        &self,
        login_id: &str,
        expected_status: &str,
    ) -> Result<bool, StoreError> {
        let mut st = self.inner.lock().unwrap();
        let Some(rec) = st.cli_logins.get_mut(login_id) else {
            return Ok(false);
        };
        if rec.status != expected_status {
            return Ok(false);
        }
        rec.status = "consumed".into();
        rec.approved_token = None;
        rec.approved_access_token_expires_at = None;
        rec.approved_refresh_token = None;
        Ok(true)
    }

    async fn create_virtual_key(
        &self,
        owner_user_id: &str,
        profile_name: &str,
        platform_id: &str,
        raw_vk: &str,
        expires_at: Option<i64>,
    ) -> Result<String, StoreError> {
        let mut st = self.inner.lock().unwrap();
        st.next_seq += 1;
        let seq = st.next_seq;
        let id = Uuid::new_v4().to_string();
        let now = Utc::now().timestamp();
        st.virtual_keys.push(MemVirtualKey {
            id: id.clone(),
            key_hash: hash_secret_hex(raw_vk),
            owner_user_id: owner_user_id.into(),
            profile_name: profile_name.into(),
            platform_id: platform_id.into(),
            created_at: now,
            expires_at,
            revoked_at: None,
            seq,
        });
        Ok(id)
    }

    async fn list_active_virtual_key_hashes(
        &self,
        owner_user_id: &str,
        profile_name: &str,
    ) -> Result<BTreeMap<String, Vec<String>>, StoreError> {
        let now = Utc::now().timestamp();
        let st = self.inner.lock().unwrap();
        let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for vk in &st.virtual_keys {
            if vk.owner_user_id == owner_user_id
                && vk.profile_name == profile_name
                && vk.revoked_at.is_none()
                && vk.expires_at.map(|e| e > now).unwrap_or(true)
            {
                out.entry(vk.platform_id.clone())
                    .or_default()
                    .push(vk.key_hash.clone());
            }
        }
        Ok(out)
    }

    async fn list_virtual_keys_for_user(
        &self,
        user_id: &str,
        profile_filter: Option<&str>,
    ) -> Result<Vec<VirtualKeySummary>, StoreError> {
        let st = self.inner.lock().unwrap();
        let mut matches: Vec<&MemVirtualKey> = st
            .virtual_keys
            .iter()
            .filter(|vk| {
                vk.owner_user_id == user_id
                    && vk.revoked_at.is_none()
                    && profile_filter.is_none_or(|p| vk.profile_name == p)
            })
            .collect();
        matches.sort_by(|a, b| (b.created_at, b.seq).cmp(&(a.created_at, a.seq)));
        Ok(matches
            .into_iter()
            .map(|vk| VirtualKeySummary {
                id: vk.id.clone(),
                profile_name: vk.profile_name.clone(),
                platform_id: vk.platform_id.clone(),
                created_at: vk.created_at,
                expires_at: vk.expires_at,
            })
            .collect())
    }

    async fn delete_virtual_key_by_id(
        &self,
        key_id: &str,
        actor_user_id: &str,
        is_admin: bool,
    ) -> Result<RevokeOutcome, StoreError> {
        let mut st = self.inner.lock().unwrap();
        let Some(vk) = st
            .virtual_keys
            .iter_mut()
            .find(|vk| vk.id == key_id && vk.revoked_at.is_none())
        else {
            return Ok(RevokeOutcome::NotFound);
        };
        if !is_admin && vk.owner_user_id != actor_user_id {
            return Ok(RevokeOutcome::Forbidden);
        }
        vk.revoked_at = Some(Utc::now().timestamp());
        Ok(RevokeOutcome::Revoked)
    }

    fn has_master_key(&self) -> bool {
        self.cipher.is_some()
    }

    async fn upsert_encrypted_secret(
        &self,
        name: &str,
        scope: &str,
        owner_user_id: Option<&str>,
        fields: &BTreeMap<String, String>,
    ) -> Result<(), StoreError> {
        let cipher = self
            .cipher
            .as_ref()
            .ok_or(StoreError::MasterKeyNotConfigured)?;
        let key = (
            name.to_string(),
            scope.to_string(),
            owner_user_id.unwrap_or("").to_string(),
        );
        let mut st = self.inner.lock().unwrap();
        let merged = merge_secret_fields(cipher, st.secrets.get(&key).map(|(b, _)| b), fields)?;
        let json = serde_json::to_string(&merged)?;
        let blob = cipher.encrypt_secret(&SecretString::from(json))?;
        let now = Utc::now().timestamp();
        st.secrets.insert(key, (blob, now));
        Ok(())
    }

    async fn get_encrypted_secret(
        &self,
        name: &str,
        scope: &str,
        owner_user_id: Option<&str>,
    ) -> Result<Option<BTreeMap<String, SecretString>>, StoreError> {
        let cipher = self
            .cipher
            .as_ref()
            .ok_or(StoreError::MasterKeyNotConfigured)?;
        let entry = self
            .inner
            .lock()
            .unwrap()
            .secrets
            .get(&(
                name.into(),
                scope.into(),
                owner_user_id.unwrap_or("").into(),
            ))
            .cloned();
        let Some((blob, _)) = entry else {
            return Ok(None);
        };
        let pt = cipher.decrypt_secret(&blob)?;
        let raw_map: BTreeMap<String, String> =
            serde_json::from_str(secrecy::ExposeSecret::expose_secret(&pt))?;
        Ok(Some(
            raw_map
                .into_iter()
                .map(|(k, v)| (k, SecretString::from(v)))
                .collect(),
        ))
    }

    async fn list_secret_metadata(&self, owner_user_id: &str) -> Result<Vec<SecretMeta>, StoreError> {
        let st = self.inner.lock().unwrap();
        let mut out: Vec<SecretMeta> = st
            .secrets
            .iter()
            .filter_map(|((name, scope, owner), (blob, updated_at))| {
                if (scope == "shared" && owner.is_empty())
                    || (scope == "personal" && owner == owner_user_id)
                {
                    Some(SecretMeta {
                        name: name.clone(),
                        scope: if scope == "personal" {
                            SecretScope::Personal
                        } else {
                            SecretScope::Shared
                        },
                        updated_at: *updated_at,
                        fields: decrypted_field_names(self.cipher.as_ref(), blob),
                    })
                } else {
                    None
                }
            })
            .collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    async fn delete_encrypted_secret(
        &self,
        name: &str,
        scope: &str,
        owner_user_id: Option<&str>,
    ) -> Result<bool, StoreError> {
        let key = match (scope, owner_user_id) {
            ("shared", None) => (name.to_string(), "shared".to_string(), String::new()),
            ("personal", Some(uid)) if !uid.is_empty() => {
                (name.to_string(), "personal".to_string(), uid.to_string())
            }
            _ => return Ok(false),
        };
        Ok(self.inner.lock().unwrap().secrets.remove(&key).is_some())
    }

    async fn revoke_session(&self, session_id: &str) -> Result<(), StoreError> {
        self.inner
            .lock()
            .unwrap()
            .revoked_sessions
            .insert(session_id.into());
        Ok(())
    }

    async fn is_session_revoked(&self, session_id: &str) -> Result<bool, StoreError> {
        Ok(self
            .inner
            .lock()
            .unwrap()
            .revoked_sessions
            .contains(session_id))
    }

    async fn record_audit(&self, ev: &AuditEvent) -> Result<(), StoreError> {
        self.inner.lock().unwrap().audits.push(ev.clone());
        Ok(())
    }

    async fn count_audit_logs(&self) -> Result<i64, StoreError> {
        Ok(self.inner.lock().unwrap().audits.len() as i64)
    }

    async fn list_audit(&self, f: AuditFilter) -> Result<Vec<AuditEntry>, StoreError> {
        let inner = self.inner.lock().unwrap();
        let search = f.search.map(|term| term.to_lowercase());
        Ok(inner
            .audits
            .iter()
            .enumerate()
            .rev()
            .filter_map(|(index, event)| {
                let id = index as i64 + 1;
                let matches = f.before.is_none_or(|before| id < before)
                    && f.user_id.as_ref().is_none_or(|v| v == &event.user_id)
                    && f.allowed_profiles
                        .as_ref()
                        .is_none_or(|v| v.contains(&event.profile_name))
                    && f.profile.as_ref().is_none_or(|v| v == &event.profile_name)
                    && f.platform.as_ref().is_none_or(|v| v == &event.platform_id)
                    && f.decision.as_ref().is_none_or(|v| v == &event.decision)
                    && search.as_ref().is_none_or(|term| {
                        format!(
                            "{} {} {} {} {} {} {} {}",
                            event.user_email,
                            event.profile_name,
                            event.platform_id,
                            event.target_host,
                            event.http_path.as_deref().unwrap_or_default(),
                            event.mcp_method.as_deref().unwrap_or_default(),
                            event.mcp_tool.as_deref().unwrap_or_default(),
                            event.session_id
                        )
                        .to_lowercase()
                        .contains(term)
                    });
                matches.then(|| AuditEntry {
                    id,
                    event: event.clone(),
                })
            })
            .take(f.limit as usize)
            .collect())
    }

    async fn list_profiles(&self) -> Result<Vec<StoredProfile>, StoreError> {
        Ok(self
            .inner
            .lock()
            .unwrap()
            .profiles
            .values()
            .cloned()
            .collect())
    }

    async fn get_profile(&self, name: &str) -> Result<Option<StoredProfile>, StoreError> {
        Ok(self.inner.lock().unwrap().profiles.get(name).cloned())
    }

    async fn create_profile(
        &self,
        spec: &ProfileSpec,
        revision: &str,
        actor: &str,
    ) -> Result<Option<StoredProfile>, StoreError> {
        let mut inner = self.inner.lock().unwrap();
        if inner.profiles.contains_key(&spec.name) {
            return Ok(None);
        }
        let now = Utc::now().timestamp();
        let stored = StoredProfile {
            spec: spec.clone(),
            revision: revision.to_string(),
            updated_by: actor.to_string(),
            updated_at: now,
            created_at: now,
        };
        inner.profiles.insert(spec.name.clone(), stored.clone());
        Ok(Some(stored))
    }

    async fn update_profile(
        &self,
        spec: &ProfileSpec,
        expected_revision: &str,
        new_revision: &str,
        actor: &str,
    ) -> Result<Option<StoredProfile>, StoreError> {
        let mut inner = self.inner.lock().unwrap();
        let Some(existing) = inner.profiles.get(&spec.name) else {
            return Ok(None);
        };
        if existing.revision != expected_revision {
            return Ok(None);
        }
        let now = Utc::now().timestamp();
        let stored = StoredProfile {
            spec: spec.clone(),
            revision: new_revision.to_string(),
            updated_by: actor.to_string(),
            updated_at: now,
            created_at: existing.created_at,
        };
        inner.profiles.insert(spec.name.clone(), stored.clone());
        Ok(Some(stored))
    }

    async fn delete_profile(&self, name: &str) -> Result<bool, StoreError> {
        Ok(self.inner.lock().unwrap().profiles.remove(name).is_some())
    }

    async fn list_custom_providers(&self) -> Result<Vec<StoredCustomProvider>, StoreError> {
        Ok(self
            .inner
            .lock()
            .unwrap()
            .custom_providers
            .values()
            .cloned()
            .collect())
    }

    async fn get_custom_provider(
        &self,
        id: &str,
    ) -> Result<Option<StoredCustomProvider>, StoreError> {
        Ok(self
            .inner
            .lock()
            .unwrap()
            .custom_providers
            .get(id)
            .cloned())
    }

    async fn create_custom_provider(
        &self,
        id: &str,
        manifest_toml: &str,
        actor: &str,
    ) -> Result<Option<StoredCustomProvider>, StoreError> {
        let mut inner = self.inner.lock().unwrap();
        if inner.custom_providers.contains_key(id) {
            return Ok(None);
        }
        let now = Utc::now().timestamp();
        let stored = StoredCustomProvider {
            id: id.to_string(),
            manifest_toml: manifest_toml.to_string(),
            updated_by: actor.to_string(),
            updated_at: now,
            created_at: now,
        };
        inner.custom_providers.insert(id.to_string(), stored.clone());
        Ok(Some(stored))
    }

    async fn update_custom_provider(
        &self,
        id: &str,
        manifest_toml: &str,
        actor: &str,
    ) -> Result<Option<StoredCustomProvider>, StoreError> {
        let mut inner = self.inner.lock().unwrap();
        let Some(existing) = inner.custom_providers.get_mut(id) else {
            return Ok(None);
        };
        let now = Utc::now().timestamp();
        existing.manifest_toml = manifest_toml.to_string();
        existing.updated_by = actor.to_string();
        existing.updated_at = now;
        Ok(Some(existing.clone()))
    }

    async fn delete_custom_provider(&self, id: &str) -> Result<bool, StoreError> {
        Ok(self
            .inner
            .lock()
            .unwrap()
            .custom_providers
            .remove(id)
            .is_some())
    }

    async fn get_setting(&self, key: &str) -> Result<Option<String>, StoreError> {
        let raw = self.inner.lock().unwrap().settings.get(key).cloned();
        match raw {
            Some(raw) => Ok(Some(decode_setting(self.cipher.as_ref(), &raw)?)),
            None => Ok(None),
        }
    }

    async fn get_or_init_setting(&self, key: &str, initial: &str) -> Result<String, StoreError> {
        let encoded = encode_setting(self.cipher.as_ref(), initial)?;
        let raw = {
            let mut st = self.inner.lock().unwrap();
            st.settings
                .entry(key.to_string())
                .or_insert_with(|| encoded.clone())
                .clone()
        };
        decode_setting(self.cipher.as_ref(), &raw)
    }

    async fn set_setting(&self, key: &str, value: &str) -> Result<(), StoreError> {
        let encoded = encode_setting(self.cipher.as_ref(), value)?;
        let mut st = self.inner.lock().unwrap();
        st.settings.insert(key.to_string(), encoded);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use base64::Engine;
    use cx_crypto::EnvelopeCipher;
    use cx_plugin::SecretScope;

    use super::{MemoryStore, ServerStore};

    #[tokio::test]
    async fn memory_store_server_settings_encrypt_and_initialize_once() {
        let cipher = EnvelopeCipher::from_base64(
            &base64::engine::general_purpose::STANDARD.encode([11u8; 32]),
        )
        .unwrap();
        let store = MemoryStore::new(Some(cipher));
        assert!(store.get_setting("k").await.unwrap().is_none());
        let first = store.get_or_init_setting("k", "plain-one").await.unwrap();
        assert_eq!(first, "plain-one");
        let second = store.get_or_init_setting("k", "ignored").await.unwrap();
        assert_eq!(second, "plain-one");
        assert_eq!(store.get_setting("k").await.unwrap().as_deref(), Some("plain-one"));

        let raw = store
            .inner
            .lock()
            .unwrap()
            .settings
            .get("k")
            .cloned()
            .unwrap();
        assert!(!raw.contains("plain-one"), "stored setting must be encrypted");
        assert!(raw.contains("encrypted"));

        // Plaintext store fallback still round-trips when no master key is configured.
        let plain = MemoryStore::new(None);
        plain
            .get_or_init_setting("p", "plain-value")
            .await
            .unwrap();
        assert_eq!(
            plain.get_setting("p").await.unwrap().as_deref(),
            Some("plain-value")
        );
    }

    #[tokio::test]
    async fn memory_store_secret_delete_respects_scope_and_owner() {
        let cipher = EnvelopeCipher::from_base64(
            &base64::engine::general_purpose::STANDARD.encode([7u8; 32]),
        )
        .unwrap();
        let store = MemoryStore::new(Some(cipher));

        let fields = BTreeMap::from([("token".to_string(), "ghp_secret_value".to_string())]);
        store
            .upsert_encrypted_secret("dev/github", "personal", Some("alice"), &fields)
            .await
            .unwrap();
        store
            .upsert_encrypted_secret("dev/github", "personal", Some("bob"), &fields)
            .await
            .unwrap();
        store
            .upsert_encrypted_secret("dev/github", "shared", None, &fields)
            .await
            .unwrap();

        // Wrong owner/scope combinations never delete matching names
        assert!(!store.delete_encrypted_secret("dev/github", "personal", None).await.unwrap());
        assert!(!store.delete_encrypted_secret("dev/github", "personal", Some("")).await.unwrap());
        assert!(!store.delete_encrypted_secret("dev/github", "shared", Some("alice")).await.unwrap());
        assert!(!store.delete_encrypted_secret("missing", "personal", Some("alice")).await.unwrap());
        assert!(!store.delete_encrypted_secret("dev/github", "invalid", None).await.unwrap());

        // Delete alice's personal secret only
        assert!(store.delete_encrypted_secret("dev/github", "personal", Some("alice")).await.unwrap());
        assert!(!store.delete_encrypted_secret("dev/github", "personal", Some("alice")).await.unwrap());
        assert!(store.get_encrypted_secret("dev/github", "personal", Some("alice")).await.unwrap().is_none());
        assert!(store.get_encrypted_secret("dev/github", "personal", Some("bob")).await.unwrap().is_some());
        assert!(store.get_encrypted_secret("dev/github", "shared", None).await.unwrap().is_some());

        // Delete shared secret only
        assert!(store.delete_encrypted_secret("dev/github", "shared", None).await.unwrap());
        assert!(!store.delete_encrypted_secret("dev/github", "shared", None).await.unwrap());
        assert!(store.get_encrypted_secret("dev/github", "shared", None).await.unwrap().is_none());
        assert!(store.get_encrypted_secret("dev/github", "personal", Some("bob")).await.unwrap().is_some());

        let bob_meta = store.list_secret_metadata("bob").await.unwrap();
        assert_eq!(bob_meta.len(), 1);
        assert_eq!(bob_meta[0].name, "dev/github");
        assert_eq!(bob_meta[0].scope, SecretScope::Personal);
    }

    #[tokio::test]
    async fn memory_store_merges_multi_field_secrets_and_lists_field_names() {
        use secrecy::ExposeSecret;
        let cipher = EnvelopeCipher::from_base64(
            &base64::engine::general_purpose::STANDARD.encode([9u8; 32]),
        )
        .unwrap();
        let store = MemoryStore::new(Some(cipher));

        store
            .upsert_encrypted_secret(
                "prod/aws",
                "shared",
                None,
                &BTreeMap::from([("access_key_id".to_string(), "AKIAREAL".to_string())]),
            )
            .await
            .unwrap();
        store
            .upsert_encrypted_secret(
                "prod/aws",
                "shared",
                None,
                &BTreeMap::from([("secret_access_key".to_string(), "s3cr3t".to_string())]),
            )
            .await
            .unwrap();
        // Overwrite one sibling; the other is preserved.
        store
            .upsert_encrypted_secret(
                "prod/aws",
                "shared",
                None,
                &BTreeMap::from([("access_key_id".to_string(), "AKIANEW".to_string())]),
            )
            .await
            .unwrap();
        // Different owner/scope remains independent.
        store
            .upsert_encrypted_secret(
                "prod/aws",
                "personal",
                Some("alice"),
                &BTreeMap::from([("session_token".to_string(), "tok".to_string())]),
            )
            .await
            .unwrap();

        let map = store
            .get_encrypted_secret("prod/aws", "shared", None)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(map["access_key_id"].expose_secret(), "AKIANEW");
        assert_eq!(map["secret_access_key"].expose_secret(), "s3cr3t");
        assert_eq!(map.len(), 2);

        let meta = store.list_secret_metadata("alice").await.unwrap();
        let shared = meta.iter().find(|m| m.scope == SecretScope::Shared).unwrap();
        assert_eq!(shared.fields, vec!["access_key_id", "secret_access_key"]);
        let personal = meta.iter().find(|m| m.scope == SecretScope::Personal).unwrap();
        assert_eq!(personal.fields, vec!["session_token"]);
        let json = serde_json::to_string(&meta).unwrap();
        assert!(!json.contains("AKIANEW") && !json.contains("s3cr3t"));

        // Without a master key, listing falls back to empty field names.
        let nokey = MemoryStore::new(None);
        assert!(nokey.list_secret_metadata("alice").await.unwrap().is_empty());
    }
}
