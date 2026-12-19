use std::fs;
use std::io::Read;
use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{Context, bail};
use cx_plugin::{
    McpAuthMode, McpServerSpec, PlatformSpec, PolicyRuleConfig, ProviderCatalogEntry,
    ProviderSource, SecretScope,
};
use cx_protocol::{DefaultRouteAction, UpsertSecretRequest};
use reqwest::Method;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::commands::ClientCredentials;

// ============================================================================
// Console & Control-Plane Wire DTOs (matching cx-server & web/src/lib/api.ts)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConsoleAuthConfig {
    pub oidc_enabled: bool,
    pub session_active: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretMeta {
    pub name: String,
    pub scope: SecretScope,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretSlotStatus {
    pub slot: String,
    pub source: String,
    pub scope: Option<SecretScope>,
    pub name: Option<String>,
    pub field: String,
    pub configured: bool,
    pub updated_at: Option<i64>,
    pub can_edit: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlatformOverview {
    pub id: String,
    pub provider_id: String,
    pub provider_name: String,
    pub provider_icon: Option<String>,
    pub preset: Option<String>,
    pub custom_rule_count: usize,
    pub inject_hosts: Vec<String>,
    pub server_tunnel_hosts: Vec<String>,
    #[serde(default)]
    pub mcp_endpoints: Vec<String>,
    pub secrets: Vec<SecretSlotStatus>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpServerOverview {
    pub id: String,
    pub name: String,
    pub description: String,
    pub url: String,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub enabled: bool,
    pub auth_mode: McpAuthMode,
    #[serde(default)]
    pub effective_auth_header: Option<String>,
    #[serde(default)]
    pub effective_auth_scheme: Option<String>,
    #[serde(default)]
    pub preset: Option<String>,
    #[serde(default)]
    pub custom_rule_count: usize,
    #[serde(default)]
    pub protocol: Option<String>,
    #[serde(default)]
    pub allow_insecure_http: bool,
    #[serde(default)]
    pub secrets: Vec<SecretSlotStatus>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileOverview {
    pub name: String,
    pub description: String,
    pub allowed_groups: Vec<String>,
    pub allowed_users: Vec<String>,
    pub fallback: DefaultRouteAction,
    pub can_issue_keys: bool,
    pub revision: String,
    pub updated_by: String,
    pub updated_at: i64,
    pub platforms: Vec<PlatformOverview>,
    #[serde(default)]
    pub mcp_servers: Vec<McpServerOverview>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConsoleContext {
    pub email: String,
    pub display_name: String,
    #[serde(default)]
    pub avatar_url: Option<String>,
    pub admin: bool,
    pub encryption_ready: bool,
    pub providers: Vec<ProviderCatalogEntry>,
    pub profiles: Vec<ProfileOverview>,
    pub shared_secrets: Vec<SecretMeta>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlatformDetail {
    pub spec: PlatformSpec,
    pub provider_name: String,
    pub provider_icon: Option<String>,
    #[serde(default)]
    pub available_inject_hosts: Vec<String>,
    pub inject_hosts: Vec<String>,
    pub server_tunnel_hosts: Vec<String>,
    #[serde(default)]
    pub mcp_endpoints: Vec<String>,
    pub preset_rules: Vec<PolicyRuleConfig>,
    pub secret_fields: Vec<String>,
    pub secrets: Vec<SecretSlotStatus>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpServerDetail {
    pub spec: McpServerSpec,
    pub host: String,
    pub port: u16,
    pub path: String,
    #[serde(default)]
    pub effective_auth_header: Option<String>,
    #[serde(default)]
    pub effective_auth_scheme: Option<String>,
    #[serde(default)]
    pub preset_rules: Vec<PolicyRuleConfig>,
    #[serde(default)]
    pub secret_fields: Vec<String>,
    #[serde(default)]
    pub secrets: Vec<SecretSlotStatus>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileDetail {
    pub name: String,
    pub description: String,
    pub allowed_groups: Vec<String>,
    pub allowed_users: Vec<String>,
    pub deny_hosts: Vec<String>,
    pub fallback: DefaultRouteAction,
    pub can_issue_keys: bool,
    pub revision: String,
    pub updated_by: String,
    pub updated_at: i64,
    pub created_at: i64,
    pub platforms: Vec<PlatformDetail>,
    #[serde(default)]
    pub mcp_servers: Vec<McpServerDetail>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateProfileInput {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub allowed_groups: Vec<String>,
    #[serde(default)]
    pub allowed_users: Vec<String>,
    #[serde(default)]
    pub deny_hosts: Vec<String>,
    #[serde(default)]
    pub fallback: DefaultRouteAction,
    #[serde(default)]
    pub platforms: Vec<PlatformSpec>,
    #[serde(default)]
    pub mcp_servers: Vec<McpServerSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateProfileInput {
    pub revision: String,
    pub description: String,
    pub allowed_groups: Vec<String>,
    pub allowed_users: Vec<String>,
    pub deny_hosts: Vec<String>,
    pub fallback: DefaultRouteAction,
    pub platforms: Vec<PlatformSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_servers: Option<Vec<McpServerSpec>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomProviderInput {
    pub manifest_toml: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidateCustomProviderResponse {
    pub catalog_entry: ProviderCatalogEntry,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomProviderDetail {
    pub id: String,
    pub name: String,
    pub icon: Option<String>,
    pub version: String,
    pub description: String,
    pub allow_multiple: bool,
    pub manifest_toml: String,
    pub updated_by: String,
    pub updated_at: i64,
    pub created_at: i64,
    pub used_by_profiles: Vec<String>,
    pub catalog_entry: ProviderCatalogEntry,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub id: i64,
    pub occurred_at: i64,
    #[serde(default)]
    pub user_id: Option<String>,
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditPage {
    pub events: Vec<AuditEntry>,
    pub next: Option<i64>,
}

#[derive(Debug, Default, Serialize)]
pub struct AuditQueryParams {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decision: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub search: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub before: Option<i64>,
}

// ============================================================================
// Credential Resolution & Shared HTTP Client
// ============================================================================

pub fn extract_url_host(server_url: &str) -> Option<String> {
    let trimmed = server_url.trim();
    let without_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(trimmed);
    let authority = without_scheme.split('/').next()?.trim();
    let authority = authority
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or(authority);
    let host = if let Some(rest) = authority.strip_prefix('[') {
        rest.split(']').next()?
    } else {
        authority.split(':').next()?
    };
    let host = host.trim().trim_end_matches('.');
    (!host.is_empty()).then(|| host.to_string())
}

fn env_points_at_active_proxy() -> bool {
    let Ok(proxy_addr) = std::env::var("CX_ACTIVE_PROXY") else {
        return false;
    };
    let proxy_addr = proxy_addr.trim();
    if proxy_addr.is_empty() {
        return false;
    }
    [
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
        "ALL_PROXY",
        "all_proxy",
    ]
    .iter()
    .any(|var| {
        std::env::var(var)
            .ok()
            .is_some_and(|val| val.contains(proxy_addr))
    })
}

pub fn build_direct_http_client(connect_timeout: Duration, timeout: Duration) -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .connect_timeout(connect_timeout)
        .timeout(timeout)
        .build()
        .unwrap_or_else(|_| reqwest::Client::new())
}

pub fn build_http_client() -> reqwest::Client {
    let mut builder = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30));
    if env_points_at_active_proxy() {
        builder = builder.no_proxy();
    }
    builder.build().unwrap_or_else(|_| reqwest::Client::new())
}

pub fn validate_server_url(raw: &str) -> anyhow::Result<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    let rest = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"));
    match rest {
        Some(r) if !r.is_empty() && !r.starts_with('/') && !r.contains(char::is_whitespace) => {
            Ok(trimmed.to_string())
        }
        _ => bail!(
            "invalid server URL `{raw}`: expected an http:// or https:// URL\n  hint: run `cx login --server https://cx.example.com`"
        ),
    }
}

pub fn validate_id_segment<'a>(
    id: &'a str,
    kind: &str,
    list_cmd: &str,
) -> anyhow::Result<&'a str> {
    let trimmed = id.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.contains(char::is_whitespace)
    {
        bail!("invalid {kind} ID `{id}`\n  hint: run `{list_cmd}` to see valid IDs");
    }
    Ok(trimmed)
}

/// Resolve client credentials using `CX_TOKEN`, `CX_SERVER`, and `CX_PROFILE` overrides
/// layered over `~/.config/cx/credentials.json`.
pub fn resolve_credentials_from(
    saved: anyhow::Result<ClientCredentials>,
    env_server: Option<&str>,
    env_token: Option<&str>,
    env_profile: Option<&str>,
) -> anyhow::Result<ClientCredentials> {
    let env_server = env_server.map(str::trim).filter(|s| !s.is_empty());
    let env_token = env_token.map(str::trim).filter(|s| !s.is_empty());
    let env_profile = env_profile.map(str::trim).filter(|s| !s.is_empty());

    if let Some(token) = env_token {
        let saved_ok = saved.ok();
        let server_url = match env_server {
            Some(s) => validate_server_url(s)?,
            None => match saved_ok.as_ref() {
                Some(c) => c.server_url.clone(),
                None => bail!(
                    "CX_TOKEN is set without CX_SERVER (and no saved credentials were found)\n  hint: set CX_SERVER=<url> or sign in with `cx login --server <url> --token <pat>`"
                ),
            },
        };
        let quic_ca_path = saved_ok
            .as_ref()
            .filter(|c| c.server_url == server_url)
            .and_then(|c| c.quic_ca_path.clone());
        let default_profile = env_profile
            .map(str::to_string)
            .or_else(|| saved_ok.and_then(|c| c.default_profile));
        return Ok(ClientCredentials {
            server_url,
            access_token: token.to_string(),
            quic_ca_path,
            default_profile,
        });
    }

    let mut creds = saved?;
    if let Some(server) = env_server {
        let server_url = validate_server_url(server)?;
        if creds.server_url != server_url {
            creds.quic_ca_path = None;
        }
        creds.server_url = server_url;
    }
    if let Some(profile) = env_profile {
        creds.default_profile = Some(profile.to_string());
    }
    Ok(creds)
}

pub fn format_reqwest_cause(err: &reqwest::Error) -> String {
    let mut current: Option<&dyn std::error::Error> = Some(err);
    let mut deepest = err.to_string();
    while let Some(src) = current {
        deepest = src.to_string();
        current = src.source();
    }
    deepest
}

pub async fn send_control_request(
    req: reqwest::RequestBuilder,
    server_url: &str,
) -> anyhow::Result<reqwest::Response> {
    req.send().await.map_err(|e| {
        let cause = format_reqwest_cause(&e);
        if e.is_timeout() {
            anyhow::anyhow!(
                "timed out reaching cx-server at {server_url} ({cause})\n  hint: verify cx-server is running and reachable, check the URL with `cx login --server <url>`, or run `cx doctor`"
            )
        } else if e.is_connect() {
            anyhow::anyhow!(
                "could not connect to cx-server at {server_url} ({cause})\n  hint: check that cx-server is running and the URL is correct (`cx login --server <url>`), or run `cx doctor`"
            )
        } else {
            anyhow::anyhow!(
                "request to cx-server at {server_url} failed ({cause})\n  hint: verify connectivity with `cx doctor`"
            )
        }
    })
}

fn extract_error_detail(raw_body: &str) -> String {
    let trimmed = raw_body.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.starts_with('{')
        && let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed)
        && let Some(msg) = val
            .get("message")
            .or_else(|| val.get("error"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
    {
        return msg.to_string();
    }
    trimmed.to_string()
}

pub async fn ensure_ok(
    resp: reqwest::Response,
    action: &str,
    server_url: &str,
    hint_override: Option<&str>,
) -> anyhow::Result<reqwest::Response> {
    let status = resp.status();
    if status.is_success() {
        return Ok(resp);
    }
    let body = resp.text().await.unwrap_or_default();
    let detail = extract_error_detail(&body);
    let detail_suffix = if detail.is_empty() {
        String::new()
    } else {
        format!(": {detail}")
    };
    match status.as_u16() {
        401 => bail!(
            "{action} failed: authentication expired or invalid (HTTP 401){detail_suffix}\n  hint: sign in again with `cx login` (or `cx login --server {server_url} --token <pat>`)"
        ),
        403 => {
            let hint = hint_override.unwrap_or(
                "verify your account groups with `cx whoami` and accessible profiles with `cx profile list`",
            );
            bail!("{action} failed: access denied (HTTP 403){detail_suffix}\n  hint: {hint}");
        }
        404 => {
            let hint =
                hint_override.unwrap_or("run `cx profile list` to inspect available resources");
            bail!("{action} failed: not found (HTTP 404){detail_suffix}\n  hint: {hint}");
        }
        409 => {
            let hint = hint_override.unwrap_or(
                "resource conflict; fetch the latest state and retry",
            );
            bail!("{action} failed: conflict (HTTP 409){detail_suffix}\n  hint: {hint}");
        }
        400 => {
            if let Some(hint) = hint_override {
                bail!("{action} failed (HTTP 400){detail_suffix}\n  hint: {hint}");
            }
            bail!("{action} failed (HTTP 400){detail_suffix}");
        }
        500..=599 => bail!(
            "{action} failed: cx-server error (HTTP {status}){detail_suffix}\n  hint: check server health with `cx doctor` or inspect cx-server logs"
        ),
        _ => {
            if let Some(hint) = hint_override {
                bail!("{action} failed (HTTP {status}){detail_suffix}\n  hint: {hint}");
            }
            bail!("{action} failed (HTTP {status}){detail_suffix}");
        }
    }
}

#[derive(Clone)]
pub struct ApiClient {
    http: reqwest::Client,
    pub creds: ClientCredentials,
}

impl ApiClient {
    pub fn from_env() -> anyhow::Result<Self> {
        let creds = ClientCredentials::load()?;
        Ok(Self {
            http: build_http_client(),
            creds,
        })
    }

    pub fn new(creds: ClientCredentials) -> Self {
        Self {
            http: build_http_client(),
            creds,
        }
    }

    pub fn server_url(&self) -> &str {
        &self.creds.server_url
    }

    pub fn default_profile(&self) -> Option<&str> {
        self.creds.default_profile.as_deref()
    }

    pub fn resolve_profile(&self, explicit: Option<String>) -> anyhow::Result<String> {
        resolve_profile_name(explicit, self.creds.default_profile.clone())
    }

    pub async fn request_raw(
        &self,
        method: Method,
        path: &str,
    ) -> anyhow::Result<reqwest::Response> {
        let url = format!("{}{}", self.creds.server_url, path);
        let req = self
            .http
            .request(method, url)
            .bearer_auth(&self.creds.access_token);
        send_control_request(req, &self.creds.server_url).await
    }

    pub async fn request_raw_query<Q: Serialize + ?Sized>(
        &self,
        method: Method,
        path: &str,
        query: &Q,
    ) -> anyhow::Result<reqwest::Response> {
        let url = format!("{}{}", self.creds.server_url, path);
        let req = self
            .http
            .request(method, url)
            .bearer_auth(&self.creds.access_token)
            .query(query);
        send_control_request(req, &self.creds.server_url).await
    }

    pub async fn get_json<T: DeserializeOwned>(
        &self,
        path: &str,
        action: &str,
        hint: Option<&str>,
    ) -> anyhow::Result<T> {
        let resp = self.request_raw(Method::GET, path).await?;
        Ok(ensure_ok(resp, action, &self.creds.server_url, hint)
            .await?
            .json()
            .await?)
    }

    pub async fn get_json_query<T: DeserializeOwned, Q: Serialize + ?Sized>(
        &self,
        path: &str,
        query: &Q,
        action: &str,
        hint: Option<&str>,
    ) -> anyhow::Result<T> {
        let resp = self.request_raw_query(Method::GET, path, query).await?;
        Ok(ensure_ok(resp, action, &self.creds.server_url, hint)
            .await?
            .json()
            .await?)
    }

    pub async fn post_json<B: Serialize + ?Sized, T: DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
        action: &str,
        hint: Option<&str>,
    ) -> anyhow::Result<T> {
        let url = format!("{}{}", self.creds.server_url, path);
        let resp = send_control_request(
            self.http
                .post(url)
                .bearer_auth(&self.creds.access_token)
                .json(body),
            &self.creds.server_url,
        )
        .await?;
        Ok(ensure_ok(resp, action, &self.creds.server_url, hint)
            .await?
            .json()
            .await?)
    }

    pub async fn post_no_content<B: Serialize + ?Sized>(
        &self,
        path: &str,
        body: &B,
        action: &str,
        hint: Option<&str>,
    ) -> anyhow::Result<()> {
        let url = format!("{}{}", self.creds.server_url, path);
        let resp = send_control_request(
            self.http
                .post(url)
                .bearer_auth(&self.creds.access_token)
                .json(body),
            &self.creds.server_url,
        )
        .await?;
        ensure_ok(resp, action, &self.creds.server_url, hint).await?;
        Ok(())
    }

    pub async fn put_json<B: Serialize + ?Sized, T: DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
        action: &str,
        hint: Option<&str>,
    ) -> anyhow::Result<T> {
        let url = format!("{}{}", self.creds.server_url, path);
        let resp = send_control_request(
            self.http
                .put(url)
                .bearer_auth(&self.creds.access_token)
                .json(body),
            &self.creds.server_url,
        )
        .await?;
        Ok(ensure_ok(resp, action, &self.creds.server_url, hint)
            .await?
            .json()
            .await?)
    }

    pub async fn delete(
        &self,
        path: &str,
        action: &str,
        hint: Option<&str>,
    ) -> anyhow::Result<()> {
        let resp = self.request_raw(Method::DELETE, path).await?;
        ensure_ok(resp, action, &self.creds.server_url, hint).await?;
        Ok(())
    }

    pub async fn delete_query<Q: Serialize + ?Sized>(
        &self,
        path: &str,
        query: &Q,
        action: &str,
        hint: Option<&str>,
    ) -> anyhow::Result<()> {
        let resp = self.request_raw_query(Method::DELETE, path, query).await?;
        ensure_ok(resp, action, &self.creds.server_url, hint).await?;
        Ok(())
    }

    pub async fn check_healthz(&self) -> (bool, u64, Option<String>) {
        let started = Instant::now();
        let res = self
            .http
            .get(format!("{}/healthz", self.creds.server_url))
            .timeout(Duration::from_secs(5))
            .send()
            .await;
        let latency_ms = started.elapsed().as_millis().max(1) as u64;
        match res {
            Ok(resp) => {
                let status = resp.status();
                let text = resp.text().await.unwrap_or_default();
                if status.is_success() && text.trim() == "ok" {
                    (true, latency_ms, None)
                } else {
                    (false, latency_ms, Some(format!("HTTP {status}")))
                }
            }
            Err(e) => (false, 0, Some(format_reqwest_cause(&e))),
        }
    }

    pub async fn fetch_auth_config(&self) -> Option<ConsoleAuthConfig> {
        let resp = self
            .http
            .get(format!("{}/v1/console/auth-config", self.creds.server_url))
            .timeout(Duration::from_secs(5))
            .send()
            .await
            .ok()?;
        if !resp.status().is_success() {
            return None;
        }
        resp.json::<ConsoleAuthConfig>().await.ok()
    }

    pub async fn get_console_context(&self) -> anyhow::Result<ConsoleContext> {
        self.get_json("/v1/console", "fetch console context", None)
            .await
    }

    pub async fn get_profile_detail(&self, profile: &str) -> anyhow::Result<ProfileDetail> {
        let seg = validate_id_segment(profile, "profile", "cx profile list")?;
        self.get_json(
            &format!("/v1/console/profiles/{seg}"),
            &format!("fetch profile `{seg}`"),
            Some("run `cx profile list` to inspect accessible profiles"),
        )
        .await
    }

    pub async fn update_profile(
        &self,
        profile: &str,
        input: &UpdateProfileInput,
    ) -> anyhow::Result<ProfileDetail> {
        let seg = validate_id_segment(profile, "profile", "cx profile list")?;
        self.put_json(
            &format!("/v1/console/profiles/{seg}"),
            input,
            &format!("update profile `{seg}`"),
            Some("reload current profile state and retry if revision changed"),
        )
        .await
    }

    pub async fn list_mcp_servers(&self, profile: &str) -> anyhow::Result<Vec<McpServerOverview>> {
        let seg = validate_id_segment(profile, "profile", "cx profile list")?;
        self.get_json(
            &format!("/v1/console/profiles/{seg}/mcp"),
            &format!("list MCP servers on profile `{seg}`"),
            Some("run `cx profile list` to inspect accessible profiles"),
        )
        .await
    }

    pub async fn get_mcp_server(&self, profile: &str, id: &str) -> anyhow::Result<McpServerDetail> {
        let pseg = validate_id_segment(profile, "profile", "cx profile list")?;
        let mseg = validate_id_segment(id, "MCP server", &format!("cx mcp list -p {pseg}"))?;
        self.get_json(
            &format!("/v1/console/profiles/{pseg}/mcp/{mseg}"),
            &format!("fetch MCP server `{mseg}` on profile `{pseg}`"),
            Some(&format!("run `cx mcp list -p {pseg}` to list MCP servers")),
        )
        .await
    }

    pub async fn create_mcp_server(
        &self,
        profile: &str,
        spec: &McpServerSpec,
    ) -> anyhow::Result<McpServerDetail> {
        let seg = validate_id_segment(profile, "profile", "cx profile list")?;
        self.post_json(
            &format!("/v1/console/profiles/{seg}/mcp"),
            spec,
            &format!("create MCP server `{}` on profile `{seg}`", spec.id),
            Some("creating MCP servers requires an administrator token"),
        )
        .await
    }

    pub async fn update_mcp_server(
        &self,
        profile: &str,
        id: &str,
        spec: &McpServerSpec,
    ) -> anyhow::Result<McpServerDetail> {
        let pseg = validate_id_segment(profile, "profile", "cx profile list")?;
        let mseg = validate_id_segment(id, "MCP server", &format!("cx mcp list -p {pseg}"))?;
        self.put_json(
            &format!("/v1/console/profiles/{pseg}/mcp/{mseg}"),
            spec,
            &format!("update MCP server `{mseg}` on profile `{pseg}`"),
            Some("updating MCP servers requires an administrator token"),
        )
        .await
    }

    pub async fn delete_mcp_server(&self, profile: &str, id: &str) -> anyhow::Result<()> {
        let pseg = validate_id_segment(profile, "profile", "cx profile list")?;
        let mseg = validate_id_segment(id, "MCP server", &format!("cx mcp list -p {pseg}"))?;
        self.delete(
            &format!("/v1/console/profiles/{pseg}/mcp/{mseg}"),
            &format!("remove MCP server `{mseg}` from profile `{pseg}`"),
            Some("removing MCP servers requires an administrator token"),
        )
        .await
    }

    pub async fn upsert_secret(
        &self,
        scope: SecretScope,
        name: &str,
        fields: std::collections::BTreeMap<String, String>,
    ) -> anyhow::Result<()> {
        let scope_str = secret_scope_label(scope).to_string();
        self.post_no_content(
            "/v1/secrets",
            &UpsertSecretRequest {
                name: name.to_string(),
                scope: scope_str.clone(),
                fields,
            },
            &format!("save {scope_str} secret `{name}`"),
            Some("shared secrets require an administrator token; personal secrets require an unscoped user token"),
        )
        .await
    }
}

// ============================================================================
// Shared CLI Helpers
// ============================================================================

pub fn resolve_profile_name(
    explicit: Option<String>,
    default_profile: Option<String>,
) -> anyhow::Result<String> {
    explicit
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or(default_profile)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "no profile specified and no default profile is configured\n  hint: pass `-p <name>`, set CX_PROFILE, or run `cx profile use <name>`"
            )
        })
}

pub fn read_text_input(path: &Path, kind: &str) -> anyhow::Result<String> {
    if path == Path::new("-") {
        let mut buf = String::new();
        std::io::stdin()
            .read_to_string(&mut buf)
            .with_context(|| format!("failed to read {kind} from stdin"))?;
        return Ok(buf);
    }
    fs::read_to_string(path).with_context(|| format!("failed to read {kind} `{}`", path.display()))
}

pub fn parse_kv_pair_with_redaction(
    raw: &str,
    flag_name: &str,
    redact_value: bool,
) -> anyhow::Result<(String, String)> {
    let parsed = raw
        .split_once('=')
        .map(|(k, v)| (k.trim(), v))
        .filter(|(k, _)| !k.is_empty());
    match parsed {
        Some((key, val)) => Ok((key.to_string(), val.to_string())),
        None if redact_value => {
            bail!("invalid `{flag_name}` value: expected KEY=VALUE with non-empty KEY");
        }
        None if !raw.contains('=') => {
            bail!("invalid `{flag_name}` entry `{raw}`: expected KEY=VALUE");
        }
        None => {
            bail!("invalid `{flag_name}` entry `{raw}`: key cannot be empty");
        }
    }
}

pub fn parse_kv_pair(raw: &str, flag_name: &str) -> anyhow::Result<(String, String)> {
    parse_kv_pair_with_redaction(raw, flag_name, flag_name == "--field")
}

pub fn parse_secret_field(raw: &str) -> anyhow::Result<(String, String)> {
    parse_kv_pair_with_redaction(raw, "--field", true)
}

pub fn clean_list(items: Vec<String>) -> Vec<String> {
    items
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

pub fn print_json<T: Serialize + ?Sized>(value: &T) -> anyhow::Result<()> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

pub fn provider_source_label(source: ProviderSource) -> &'static str {
    match source {
        ProviderSource::Builtin => "builtin",
        ProviderSource::File => "file",
        ProviderSource::Custom => "custom",
    }
}

pub fn secret_scope_label(scope: SecretScope) -> &'static str {
    match scope {
        SecretScope::Shared => "shared",
        SecretScope::Personal => "personal",
    }
}

pub fn fallback_label(action: DefaultRouteAction) -> &'static str {
    match action {
        DefaultRouteAction::ClientPassthrough => "client-passthrough",
        DefaultRouteAction::Deny => "deny",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_creds(server: &str, token: &str, profile: Option<&str>) -> ClientCredentials {
        ClientCredentials {
            server_url: server.into(),
            access_token: token.into(),
            quic_ca_path: Some("/tmp/ca.pem".into()),
            default_profile: profile.map(str::to_string),
        }
    }

    #[test]
    fn resolve_credentials_env_only_without_file() {
        let missing = Err(anyhow::anyhow!("not logged in"));
        let creds = resolve_credentials_from(
            missing,
            Some("https://cx.example.com/"),
            Some("cx_pat_123"),
            Some("prod"),
        )
        .unwrap();
        assert_eq!(creds.server_url, "https://cx.example.com");
        assert_eq!(creds.access_token, "cx_pat_123");
        assert_eq!(creds.default_profile.as_deref(), Some("prod"));
        assert_eq!(creds.quic_ca_path, None);
    }

    #[test]
    fn resolve_credentials_cx_token_without_server_or_file_fails() {
        let missing = Err(anyhow::anyhow!("not logged in"));
        let err = resolve_credentials_from(missing, None, Some("cx_pat_123"), None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("CX_SERVER"), "got: {err}");
    }

    #[test]
    fn resolve_credentials_cx_token_reuses_saved_server_and_profile() {
        let saved = Ok(sample_creds("https://saved.example.com", "old_tok", Some("dev")));
        let creds = resolve_credentials_from(saved, None, Some("new_tok"), None).unwrap();
        assert_eq!(creds.server_url, "https://saved.example.com");
        assert_eq!(creds.access_token, "new_tok");
        assert_eq!(creds.default_profile.as_deref(), Some("dev"));
        assert_eq!(creds.quic_ca_path.as_deref(), Some(Path::new("/tmp/ca.pem")));
    }

    #[test]
    fn resolve_credentials_saved_file_with_env_overrides() {
        let saved = Ok(sample_creds("https://saved.example.com", "saved_tok", Some("dev")));
        let creds = resolve_credentials_from(
            saved,
            Some("https://override.example.com"),
            None,
            Some("staging"),
        )
        .unwrap();
        assert_eq!(creds.server_url, "https://override.example.com");
        assert_eq!(creds.access_token, "saved_tok");
        assert_eq!(creds.default_profile.as_deref(), Some("staging"));
        // Server URL changed, so saved CA for old server is cleared
        assert_eq!(creds.quic_ca_path, None);
    }

    #[test]
    fn resolve_credentials_without_token_propagates_missing_file_error() {
        let missing = Err(anyhow::anyhow!("not logged in"));
        let err = resolve_credentials_from(missing, Some("https://cx.example.com"), None, None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("not logged in"), "got: {err}");
    }

    #[test]
    fn extract_error_detail_handles_plain_and_json() {
        assert_eq!(extract_error_detail("  profile not found \n"), "profile not found");
        assert_eq!(
            extract_error_detail(r#"{"error":"conflict","message":"stale revision"}"#),
            "stale revision"
        );
        assert_eq!(
            extract_error_detail(r#"{"error":"forbidden"}"#),
            "forbidden"
        );
    }

    #[test]
    fn parse_secret_field_redacts_malformed_input() {
        let missing_eq = "ghp_super_secret_without_equals";
        let err1 = parse_secret_field(missing_eq).unwrap_err().to_string();
        assert!(!err1.contains(missing_eq), "leaked secret: {err1}");
        assert!(err1.contains("KEY=VALUE"), "got: {err1}");

        let empty_key = "  =ghp_super_secret_empty_key";
        let err2 = parse_secret_field(empty_key).unwrap_err().to_string();
        assert!(!err2.contains("ghp_super_secret_empty_key"), "leaked secret: {err2}");

        let err3 = parse_kv_pair(missing_eq, "--field").unwrap_err().to_string();
        assert!(!err3.contains(missing_eq), "leaked secret: {err3}");

        let err4 = parse_kv_pair("=ghp_secret", "--field").unwrap_err().to_string();
        assert!(!err4.contains("ghp_secret"), "leaked secret: {err4}");

        assert_eq!(
            parse_secret_field(" token =ghp_valid_123 ").unwrap(),
            ("token".to_string(), "ghp_valid_123 ".to_string())
        );

        let param_err = parse_kv_pair("bad_param", "--param").unwrap_err().to_string();
        assert!(param_err.contains("bad_param"), "got: {param_err}");
    }

    #[test]
    fn validate_id_segment_rejects_dot_segments() {
        assert!(validate_id_segment(".", "profile", "cx profile list").is_err());
        assert!(validate_id_segment("..", "profile", "cx profile list").is_err());
        assert!(validate_id_segment(" . ", "provider", "cx provider list").is_err());
        assert!(validate_id_segment(" .. ", "provider", "cx provider list").is_err());
        assert_eq!(
            validate_id_segment("my.profile", "profile", "cx profile list").unwrap(),
            "my.profile"
        );
    }
}
