use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use chrono::Utc;
use cx_crypto::{constant_time_eq_str, generate_random_token, hash_secret_hex};
use cx_plugin::{
    McpAuthMode, McpServerSpec, PlatformSpec, PolicyRuleConfig, ProfileSpec, ProviderCatalogEntry,
    ProviderManifest, ProviderRegistry, ProviderSource, ResolvedMcpServer, ResolvedProfile,
    SecretBinding, SecretScope,
};
use cx_protocol::DefaultRouteAction;
use secrecy::ExposeSecret;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::controlplane::{
    CONSOLE_OAUTH2_TX_COOKIE, CONSOLE_OIDC_TX_COOKIE, CONSOLE_SESSION_COOKIE, ControlPlaneState,
    PendingOauth2Connect, PendingOauth2DeviceConnect, WEB_OIDC_PENDING_STATUS,
    authenticate_request, build_cookie, check_console_csrf, extract_cookie, is_https_external_url,
};
use crate::oauth2_refresh::{
    Oauth2CodeExchangeRequest, Oauth2DeviceAuthRequest, Oauth2DevicePollOutcome,
    Oauth2DevicePollRequest, build_authorize_url,
};
use crate::store::{
    AuditEntry, AuditFilter, AuthPrincipal, CliLoginRecord, SecretMeta, StoreError,
    StoredCustomProvider, StoredProfile,
};

type ApiError = (StatusCode, String);

pub fn router() -> Router<Arc<ControlPlaneState>> {
    Router::new()
        .route("/", get(|| async { serve_asset("index.html").await }))
        .route("/favicon.svg", get(|| async { serve_asset("favicon.svg").await }))
        .route("/favicon.ico", get(|| async { serve_asset("favicon.svg").await }))
        .route("/assets/{file}", get(asset))
        .route("/v1/console/auth-config", get(auth_config))
        .route("/v1/console/auth/oidc/start", get(oidc_start))
        .route("/v1/console/auth/logout", post(logout))
        .route("/v1/console", get(context))
        .route(
            "/v1/console/providers",
            get(list_custom_providers).post(create_custom_provider),
        )
        .route(
            "/v1/console/providers/validate",
            post(validate_custom_provider),
        )
        .route(
            "/v1/console/providers/{id}",
            put(update_custom_provider).delete(delete_custom_provider),
        )
        .route("/v1/console/profiles", post(create_profile))
        .route(
            "/v1/console/profiles/{profile}",
            get(get_profile).put(update_profile).delete(delete_profile),
        )
        .route(
            "/v1/console/profiles/{profile}/platforms/{platform}/oauth2/start",
            post(oauth2_connect_start),
        )
        .route(
            "/v1/console/profiles/{profile}/platforms/{platform}/oauth2/device/start",
            post(oauth2_device_start),
        )
        .route(
            "/v1/console/profiles/{profile}/platforms/{platform}/oauth2/device/poll",
            post(oauth2_device_poll),
        )
        .route("/v1/console/oauth2/callback", get(oauth2_connect_callback))
        .route(
            "/v1/console/profiles/{profile}/mcp",
            get(list_mcp_servers).post(create_mcp_server),
        )
        .route(
            "/v1/console/profiles/{profile}/mcp/{id}",
            get(get_mcp_server)
                .put(update_mcp_server)
                .delete(delete_mcp_server),
        )
        .route("/v1/console/audit", get(audit))
}

#[derive(Serialize)]
struct ConsoleAuthConfig {
    oidc_enabled: bool,
    session_active: bool,
}

async fn auth_config(
    State(state): State<Arc<ControlPlaneState>>,
    headers: HeaderMap,
) -> Json<ConsoleAuthConfig> {
    let session_active = match extract_cookie(&headers, CONSOLE_SESSION_COOKIE) {
        Some(cookie_token) => state
            .store
            .verify_access_token(&cookie_token)
            .await
            .ok()
            .flatten()
            .is_some(),
        None => false,
    };
    Json(ConsoleAuthConfig {
        oidc_enabled: state.oidc.is_some(),
        session_active,
    })
}

async fn oidc_start(State(state): State<Arc<ControlPlaneState>>) -> Response {
    let Some(oidc) = state.oidc.as_ref() else {
        return Redirect::to("/?auth_error=oidc_not_configured").into_response();
    };

    let login_id = Uuid::new_v4().to_string();
    let user_code = format!("WEB-{}", generate_random_token("", 16));
    let tx_secret = generate_random_token("cxtx_", 32);
    let oidc_state = generate_random_token("cxweb_", 24);
    let oidc_nonce = generate_random_token("cxnc_", 24);
    let pkce_verifier = generate_random_token("", 48);
    let expires_in_secs = 300i64;
    let expires_at = Utc::now().timestamp() + expires_in_secs;

    if let Err(error) = state
        .store
        .create_cli_login(&CliLoginRecord {
            login_id,
            user_code,
            poll_secret_hash: hash_secret_hex(&tx_secret),
            oidc_state: oidc_state.clone(),
            oidc_nonce: oidc_nonce.clone(),
            pkce_verifier: pkce_verifier.clone(),
            status: WEB_OIDC_PENDING_STATUS.into(),
            approved_token: None,
            approved_access_token_expires_at: None,
            approved_refresh_token: None,
            approved_user_id: None,
            device_name: None,
            device_os: None,
            device_arch: None,
            device_cli_version: None,
            client_ip: None,
            expires_at,
        })
        .await
    {
        tracing::error!(%error, "failed persisting web console OIDC login state");
        return Redirect::to("/?auth_error=oidc_failed").into_response();
    }

    let auth_url = match oidc
        .build_authorize_url(&oidc_state, &oidc_nonce, &pkce_verifier)
        .await
    {
        Ok(url) => url,
        Err(error) => {
            tracing::warn!(%error, "failed building OIDC authorize URL for web console");
            return Redirect::to("/?auth_error=oidc_provider_unreachable").into_response();
        }
    };

    let secure = is_https_external_url(&state.external_url);
    let mut response = Redirect::temporary(&auth_url).into_response();
    if let Ok(val) = HeaderValue::from_str(&build_cookie(
        CONSOLE_OIDC_TX_COOKIE,
        &tx_secret,
        expires_in_secs,
        secure,
    )) {
        response.headers_mut().append(header::SET_COOKIE, val);
    }
    response
}

async fn logout(
    State(state): State<Arc<ControlPlaneState>>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    check_console_csrf(&headers)?;
    if let Some(cookie_token) = extract_cookie(&headers, CONSOLE_SESSION_COOKIE) {
        if let Err(error) = state.store.revoke_access_token(&cookie_token).await {
            tracing::error!(%error, "failed revoking console session token on logout");
        }
    }
    let secure = is_https_external_url(&state.external_url);
    let mut response = StatusCode::NO_CONTENT.into_response();
    if let Ok(clear_session) =
        HeaderValue::from_str(&build_cookie(CONSOLE_SESSION_COOKIE, "", 0, secure))
    {
        response
            .headers_mut()
            .append(header::SET_COOKIE, clear_session);
    }
    Ok(response)
}

async fn asset(Path(file): Path<String>) -> Response {
    if !file
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))
        || ![".js", ".css", ".woff2"]
            .iter()
            .any(|suffix| file.ends_with(suffix))
    {
        return StatusCode::NOT_FOUND.into_response();
    }
    serve_asset(&format!("assets/{file}")).await
}

async fn serve_asset(file: &str) -> Response {
    let root = std::env::var_os("CX_WEB_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("web/dist"));
    let content_type = match file.rsplit('.').next() {
        Some("html") => "text/html; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("js") => "text/javascript; charset=utf-8",
        Some("svg") => "image/svg+xml; charset=utf-8",
        _ => "font/woff2",
    };
    match tokio::fs::read(root.join(file)).await {
        Ok(bytes) => (
            [
                (header::CONTENT_TYPE, content_type),
                (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
                (header::CACHE_CONTROL, "no-cache"),
                (
                    header::CONTENT_SECURITY_POLICY,
                    "default-src 'self'; img-src 'self' data: https:; style-src 'self' 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'",
                ),
            ],
            bytes,
        )
            .into_response(),
        Err(_) if file == "index.html" => (
            StatusCode::SERVICE_UNAVAILABLE,
            "Web console assets are unavailable. Build web/dist or set CX_WEB_DIR.",
        )
            .into_response(),
        Err(_) => StatusCode::NOT_FOUND.into_response(),
    }
}

fn is_admin(state: &ControlPlaneState, principal: &AuthPrincipal) -> bool {
    principal.allowed_profiles.is_none()
        && principal
            .user
            .groups
            .iter()
            .any(|group| state.admin_groups.contains(group))
}

async fn require_admin(
    state: &ControlPlaneState,
    headers: &HeaderMap,
) -> Result<AuthPrincipal, ApiError> {
    let principal = authenticate_request(state, headers).await?;
    if !is_admin(state, &principal) {
        return Err((
            StatusCode::FORBIDDEN,
            "an unscoped administrator token is required".into(),
        ));
    }
    Ok(principal)
}

fn store_error(error: StoreError) -> ApiError {
    tracing::error!(%error, "console storage operation failed");
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        "console storage operation failed".into(),
    )
}

#[derive(Serialize)]
struct SecretSlotStatus {
    slot: String,
    source: String,
    scope: Option<SecretScope>,
    name: Option<String>,
    field: String,
    configured: bool,
    updated_at: Option<i64>,
    can_edit: bool,
}

#[derive(Serialize)]
struct Oauth2ConnectInfo {
    flow: String,
    authorize_url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    callback_url: Option<String>,
    default_scopes: Vec<String>,
    client_credentials_ready: bool,
    can_connect: bool,
}

#[derive(Serialize)]
struct PlatformOverview {
    id: String,
    provider_id: String,
    provider_name: String,
    provider_icon: Option<String>,
    preset: Option<String>,
    custom_rule_count: usize,
    inject_hosts: Vec<String>,
    server_tunnel_hosts: Vec<String>,
    #[serde(default)]
    mcp_endpoints: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    web_identity_role_arn: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    oauth2_connect: Option<Oauth2ConnectInfo>,
    secrets: Vec<SecretSlotStatus>,
}

#[derive(Serialize)]
struct McpServerOverview {
    id: String,
    name: String,
    description: String,
    url: String,
    host: String,
    port: u16,
    path: String,
    enabled: bool,
    auth_mode: McpAuthMode,
    effective_auth_header: Option<String>,
    effective_auth_scheme: Option<String>,
    preset: Option<String>,
    custom_rule_count: usize,
    protocol: Option<String>,
    allow_insecure_http: bool,
    secrets: Vec<SecretSlotStatus>,
}

#[derive(Serialize)]
struct ProfileOverview {
    name: String,
    description: String,
    allowed_groups: Vec<String>,
    allowed_users: Vec<String>,
    fallback: DefaultRouteAction,
    can_issue_keys: bool,
    revision: String,
    updated_by: String,
    updated_at: i64,
    platforms: Vec<PlatformOverview>,
    #[serde(default)]
    mcp_servers: Vec<McpServerOverview>,
}

/// `(scope, name)` -> `(updated_at, stored field names)` for every visible DB secret.
type SecretIndex = HashMap<(SecretScope, String), (i64, Vec<String>)>;

#[derive(Serialize)]
struct ConsoleContext {
    email: String,
    display_name: String,
    avatar_url: Option<String>,
    admin: bool,
    encryption_ready: bool,
    providers: Vec<ProviderCatalogEntry>,
    profiles: Vec<ProfileOverview>,
    shared_secrets: Vec<SecretMeta>,
}

fn build_slot_statuses(
    secret_fields: &[String],
    secret_bindings: &BTreeMap<String, SecretBinding>,
    secret_index: &SecretIndex,
    admin: bool,
    can_write_personal: bool,
) -> Vec<SecretSlotStatus> {
    let mut slots: Vec<String> = secret_fields.to_vec();
    for slot in secret_bindings.keys() {
        if !slots.contains(slot) {
            slots.push(slot.clone());
        }
    }

    slots
        .into_iter()
        .map(|slot| match secret_bindings.get(&slot) {
            Some(SecretBinding::Db { scope, name, field }) => {
                let target_field = field.clone().unwrap_or_else(|| slot.clone());
                let entry = secret_index.get(&(*scope, name.clone()));
                let updated_at = entry.map(|(ts, _)| *ts);
                // A multi-field secret only counts as configured for this slot when it
                // actually holds the targeted field (legacy metadata without fields => true).
                let configured = entry
                    .is_some_and(|(_, fields)| fields.is_empty() || fields.contains(&target_field));
                let can_edit = match scope {
                    SecretScope::Shared => admin,
                    SecretScope::Personal => can_write_personal,
                };
                SecretSlotStatus {
                    field: target_field,
                    slot,
                    source: "db".into(),
                    scope: Some(*scope),
                    name: Some(name.clone()),
                    configured,
                    updated_at,
                    can_edit,
                }
            }
            Some(SecretBinding::Env { var }) => SecretSlotStatus {
                field: slot.clone(),
                slot,
                source: "env".into(),
                scope: None,
                name: Some(var.clone()),
                configured: std::env::var(var).is_ok(),
                updated_at: None,
                can_edit: false,
            },
            Some(SecretBinding::Inline { .. }) => SecretSlotStatus {
                field: slot.clone(),
                slot,
                source: "inline".into(),
                scope: None,
                name: None,
                configured: true,
                updated_at: None,
                can_edit: false,
            },
            None => SecretSlotStatus {
                field: slot.clone(),
                slot,
                source: "unconfigured".into(),
                scope: None,
                name: None,
                configured: false,
                updated_at: None,
                can_edit: false,
            },
        })
        .collect()
}

fn build_secret_statuses(
    platform: &cx_plugin::ResolvedPlatform,
    secret_index: &SecretIndex,
    admin: bool,
    can_write_personal: bool,
) -> Vec<SecretSlotStatus> {
    build_slot_statuses(
        &platform.secret_fields,
        &platform.secret_bindings,
        secret_index,
        admin,
        can_write_personal,
    )
}

fn build_mcp_secret_statuses(
    mcp: &ResolvedMcpServer,
    secret_index: &SecretIndex,
    admin: bool,
    can_write_personal: bool,
) -> Vec<SecretSlotStatus> {
    build_slot_statuses(
        &mcp.secret_fields,
        &mcp.secret_bindings,
        secret_index,
        admin,
        can_write_personal,
    )
}

fn build_mcp_overview(
    mcp: &ResolvedMcpServer,
    secret_index: &SecretIndex,
    admin: bool,
    can_write_personal: bool,
) -> McpServerOverview {
    McpServerOverview {
        id: mcp.id.clone(),
        name: mcp.name.clone(),
        description: mcp.description.clone(),
        url: mcp.url.clone(),
        host: mcp.host.clone(),
        port: mcp.port,
        path: mcp.path_only.clone(),
        enabled: mcp.enabled,
        auth_mode: mcp.auth_mode,
        effective_auth_header: mcp.effective_auth_header.clone(),
        effective_auth_scheme: mcp.effective_auth_scheme.clone(),
        preset: mcp.preset.clone(),
        custom_rule_count: mcp.custom_rules.len(),
        protocol: mcp.spec.protocol.clone(),
        allow_insecure_http: mcp.spec.allow_insecure_http,
        secrets: build_mcp_secret_statuses(mcp, secret_index, admin, can_write_personal),
    }
}

async fn context(
    State(state): State<Arc<ControlPlaneState>>,
    headers: HeaderMap,
) -> Result<Json<ConsoleContext>, ApiError> {
    let principal = authenticate_request(&state, &headers).await?;
    let admin = is_admin(&state, &principal);
    let can_write_personal = principal.allowed_profiles.is_none();

    let stored_list = state.store.list_profiles().await.map_err(store_error)?;
    let secret_meta = state
        .store
        .list_secret_metadata(&principal.user.id)
        .await
        .map_err(store_error)?;
    let secret_index: SecretIndex = secret_meta
        .iter()
        .map(|m| ((m.scope, m.name.clone()), (m.updated_at, m.fields.clone())))
        .collect();

    let shared_secrets: Vec<SecretMeta> = if admin {
        secret_meta
            .into_iter()
            .filter(|m| m.scope == SecretScope::Shared)
            .collect()
    } else {
        Vec::new()
    };

    let resolved_map = state.profiles.load();
    let mut profiles = Vec::new();

    for stored in stored_list {
        let Some(resolved) = resolved_map.get(&stored.spec.name) else {
            continue;
        };
        let permitted = resolved.user_has_access(
            &principal.user.id,
            &principal.user.email,
            &principal.user.groups,
        ) && principal
            .allowed_profiles
            .as_ref()
            .is_none_or(|p| p.contains(&resolved.name));
        if !admin && !permitted {
            continue;
        }
        let mut platforms = Vec::with_capacity(resolved.platforms.len());
        for plat in resolved.platforms.values() {
            let secrets = build_secret_statuses(
                plat,
                &secret_index,
                admin,
                can_write_personal && permitted,
            );
            let oauth2_connect = build_oauth2_connect_info(
                plat,
                &secrets,
                &state.external_url,
                state.store.has_master_key(),
                state.store.as_ref(),
                &principal.user.id,
            )
            .await;
            platforms.push(PlatformOverview {
                id: plat.id.clone(),
                provider_id: plat.provider_id.clone(),
                provider_name: plat.provider_name.clone(),
                provider_icon: plat.provider_icon.clone(),
                preset: plat.preset.clone(),
                custom_rule_count: plat.custom_rules.len(),
                inject_hosts: plat.inject_hosts.clone(),
                server_tunnel_hosts: plat.server_tunnel_hosts.clone(),
                mcp_endpoints: plat.mcp_endpoints.iter().map(|m| m.url.clone()).collect(),
                web_identity_role_arn: plat.web_identity_role_arn.clone(),
                oauth2_connect,
                secrets,
            });
        }

        let mcp_servers = resolved
            .mcp_servers
            .values()
            .map(|mcp| {
                build_mcp_overview(
                    mcp,
                    &secret_index,
                    admin,
                    can_write_personal && permitted,
                )
            })
            .collect();

        profiles.push(ProfileOverview {
            name: resolved.name.clone(),
            description: resolved.description.clone(),
            allowed_groups: resolved.allowed_groups.clone(),
            allowed_users: resolved.allowed_users.clone(),
            fallback: resolved.routing.default_action,
            can_issue_keys: permitted,
            revision: stored.revision,
            updated_by: stored.updated_by,
            updated_at: stored.updated_at,
            platforms,
            mcp_servers,
        });
    }

    Ok(Json(ConsoleContext {
        email: principal.user.email,
        display_name: principal.user.display_name,
        avatar_url: principal.user.avatar_url,
        admin,
        encryption_ready: state.store.has_master_key(),
        providers: state.registry.list_provider_catalog(),
        profiles,
        shared_secrets,
    }))
}

#[derive(Serialize)]
struct PlatformDetail {
    spec: PlatformSpec,
    provider_name: String,
    provider_icon: Option<String>,
    available_inject_hosts: Vec<String>,
    inject_hosts: Vec<String>,
    server_tunnel_hosts: Vec<String>,
    #[serde(default)]
    mcp_endpoints: Vec<String>,
    preset_rules: Vec<PolicyRuleConfig>,
    secret_fields: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    web_identity_role_arn: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    oauth2_connect: Option<Oauth2ConnectInfo>,
    secrets: Vec<SecretSlotStatus>,
}

#[derive(Serialize)]
struct McpServerDetail {
    spec: McpServerSpec,
    host: String,
    port: u16,
    path: String,
    effective_auth_header: Option<String>,
    effective_auth_scheme: Option<String>,
    preset_rules: Vec<PolicyRuleConfig>,
    secret_fields: Vec<String>,
    secrets: Vec<SecretSlotStatus>,
}

#[derive(Serialize)]
struct ProfileDetail {
    name: String,
    description: String,
    allowed_groups: Vec<String>,
    allowed_users: Vec<String>,
    deny_hosts: Vec<String>,
    fallback: DefaultRouteAction,
    can_issue_keys: bool,
    revision: String,
    updated_by: String,
    updated_at: i64,
    created_at: i64,
    platforms: Vec<PlatformDetail>,
    #[serde(default)]
    mcp_servers: Vec<McpServerDetail>,
}

fn build_mcp_detail(
    mcp: &ResolvedMcpServer,
    secret_index: &SecretIndex,
    admin: bool,
    can_write_personal: bool,
) -> McpServerDetail {
    McpServerDetail {
        spec: mcp.spec.clone(),
        host: mcp.host.clone(),
        port: mcp.port,
        path: mcp.path_only.clone(),
        effective_auth_header: mcp.effective_auth_header.clone(),
        effective_auth_scheme: mcp.effective_auth_scheme.clone(),
        preset_rules: mcp.preset_rules.clone(),
        secret_fields: mcp.secret_fields.clone(),
        secrets: build_mcp_secret_statuses(mcp, secret_index, admin, can_write_personal),
    }
}

fn oauth2_scopes_setting_key(
    secret_scope: &str,
    owner_user_id: Option<&str>,
    secret_name: &str,
) -> String {
    let owner = owner_user_id.unwrap_or("_shared");
    format!("oauth2_scopes:{secret_scope}:{owner}:{secret_name}")
}

async fn build_oauth2_connect_info(
    plat: &cx_plugin::ResolvedPlatform,
    secrets: &[SecretSlotStatus],
    external_url: &str,
    encryption_ready: bool,
    store: &dyn crate::store::ServerStore,
    user_id: &str,
) -> Option<Oauth2ConnectInfo> {
    let info = plat
        .injectors
        .iter()
        .find_map(|inj| inj.oauth2_refresh_info())?;
    let (flow, authorize_url, callback_url) = if let Some(auth_url) = info.authorize_url {
        (
            "authorization_code".to_string(),
            auth_url.to_string(),
            Some(format!(
                "{}/v1/console/oauth2/callback",
                external_url.trim_end_matches('/')
            )),
        )
    } else if let Some(dev_url) = info.device_authorize_url {
        ("device_code".to_string(), dev_url.to_string(), None)
    } else {
        return None;
    };
    let slot_ready = |field: &str| {
        secrets
            .iter()
            .find(|s| s.slot == field)
            .map(|s| s.configured)
            .unwrap_or(false)
    };
    let client_id_ready = info.static_client_id.is_some() || slot_ready(info.client_id_field);
    let client_secret_ready = info.client_secret_field.map(slot_ready).unwrap_or(true);
    let client_credentials_ready = client_id_ready && client_secret_ready;
    let can_edit_refresh = secrets
        .iter()
        .find(|s| s.slot == info.refresh_token_field)
        .map(|s| s.can_edit && s.source == "db")
        .unwrap_or(false);
    let mut effective_scopes = info.default_scopes.to_vec();
    if let Some(SecretBinding::Db { scope, name, .. }) =
        plat.secret_bindings.get(info.refresh_token_field)
    {
        let (scope_str, owner) = match scope {
            SecretScope::Shared => ("shared", None),
            SecretScope::Personal => ("personal", Some(user_id)),
        };
        let key = oauth2_scopes_setting_key(scope_str, owner, name);
        if let Ok(Some(raw)) = store.get_setting(&key).await
            && let Ok(saved) = serde_json::from_str::<Vec<String>>(&raw)
            && !saved.is_empty()
        {
            effective_scopes = saved;
        }
    }
    Some(Oauth2ConnectInfo {
        flow,
        authorize_url,
        callback_url,
        default_scopes: effective_scopes,
        client_credentials_ready,
        can_connect: encryption_ready && can_edit_refresh && client_credentials_ready,
    })
}

async fn build_profile_detail(
    stored: StoredProfile,
    resolved: &ResolvedProfile,
    secret_index: &SecretIndex,
    admin: bool,
    permitted: bool,
    can_write_personal: bool,
    external_url: &str,
    encryption_ready: bool,
    store: &dyn crate::store::ServerStore,
    user_id: &str,
) -> ProfileDetail {
    let spec_by_id: BTreeMap<String, PlatformSpec> = stored
        .spec
        .platforms
        .into_iter()
        .map(|p| (p.id.clone(), p))
        .collect();

    let mut platforms = Vec::new();
    for plat in resolved.platforms.values() {
        let Some(spec) = spec_by_id.get(&plat.id).cloned() else {
            continue;
        };
        let secrets = build_secret_statuses(
            plat,
            secret_index,
            admin,
            can_write_personal && permitted,
        );
        let oauth2_connect = build_oauth2_connect_info(
            plat,
            &secrets,
            external_url,
            encryption_ready,
            store,
            user_id,
        )
        .await;
        platforms.push(PlatformDetail {
            spec,
            provider_name: plat.provider_name.clone(),
            provider_icon: plat.provider_icon.clone(),
            available_inject_hosts: plat.available_inject_hosts.clone(),
            inject_hosts: plat.inject_hosts.clone(),
            server_tunnel_hosts: plat.server_tunnel_hosts.clone(),
            mcp_endpoints: plat.mcp_endpoints.iter().map(|m| m.url.clone()).collect(),
            preset_rules: plat.preset_rules.clone(),
            secret_fields: plat.secret_fields.clone(),
            web_identity_role_arn: plat.web_identity_role_arn.clone(),
            oauth2_connect,
            secrets,
        });
    }

    let mcp_servers = resolved
        .mcp_servers
        .values()
        .map(|mcp| {
            build_mcp_detail(
                mcp,
                secret_index,
                admin,
                can_write_personal && permitted,
            )
        })
        .collect();

    ProfileDetail {
        name: stored.spec.name,
        description: stored.spec.description,
        allowed_groups: stored.spec.allowed_groups,
        allowed_users: stored.spec.allowed_users,
        deny_hosts: stored.spec.deny_hosts,
        fallback: stored.spec.fallback,
        can_issue_keys: permitted,
        revision: stored.revision,
        updated_by: stored.updated_by,
        updated_at: stored.updated_at,
        created_at: stored.created_at,
        platforms,
        mcp_servers,
    }
}

async fn get_profile(
    State(state): State<Arc<ControlPlaneState>>,
    headers: HeaderMap,
    Path(profile_name): Path<String>,
) -> Result<Json<ProfileDetail>, ApiError> {
    let principal = authenticate_request(&state, &headers).await?;
    let admin = is_admin(&state, &principal);
    let stored = state
        .store
        .get_profile(&profile_name)
        .await
        .map_err(store_error)?
        .ok_or((StatusCode::NOT_FOUND, "profile not found".into()))?;
    let resolved = state
        .profiles
        .load()
        .get(&profile_name)
        .cloned()
        .ok_or((StatusCode::NOT_FOUND, "profile not found".into()))?;

    let permitted = resolved.user_has_access(
        &principal.user.id,
        &principal.user.email,
        &principal.user.groups,
    ) && principal
        .allowed_profiles
        .as_ref()
        .is_none_or(|p| p.contains(&resolved.name));
    if !admin && !permitted {
        return Err((StatusCode::FORBIDDEN, "forbidden for this profile".into()));
    }

    let secret_meta = state
        .store
        .list_secret_metadata(&principal.user.id)
        .await
        .map_err(store_error)?;
    let secret_index: SecretIndex = secret_meta
        .into_iter()
        .map(|m| ((m.scope, m.name), (m.updated_at, m.fields)))
        .collect();

    Ok(Json(
        build_profile_detail(
            stored,
            &resolved,
            &secret_index,
            admin,
            permitted,
            principal.allowed_profiles.is_none(),
            &state.external_url,
            state.store.has_master_key(),
            state.store.as_ref(),
            &principal.user.id,
        )
        .await,
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateProfileInput {
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    allowed_groups: Vec<String>,
    #[serde(default)]
    allowed_users: Vec<String>,
    #[serde(default)]
    deny_hosts: Vec<String>,
    #[serde(default)]
    fallback: DefaultRouteAction,
    #[serde(default)]
    platforms: Vec<PlatformSpec>,
    #[serde(default)]
    mcp_servers: Vec<McpServerSpec>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateProfileInput {
    revision: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    allowed_groups: Vec<String>,
    #[serde(default)]
    allowed_users: Vec<String>,
    #[serde(default)]
    deny_hosts: Vec<String>,
    #[serde(default)]
    fallback: DefaultRouteAction,
    #[serde(default)]
    platforms: Vec<PlatformSpec>,
    #[serde(default)]
    mcp_servers: Option<Vec<McpServerSpec>>,
}

fn validate_rules_within_limits(owner: &str, rules: &[PolicyRuleConfig]) -> Result<(), ApiError> {
    if rules.len() > 250
        || rules.iter().any(|rule| {
            [
                &rule.hosts,
                &rule.paths,
                &rule.methods,
                &rule.mcp_methods,
                &rule.mcp_tools,
            ]
            .iter()
            .any(|parts| {
                parts.len() > 100
                    || parts
                        .iter()
                        .any(|value| value.len() > 1024 || value.trim().is_empty())
            })
        })
    {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("{owner} policy exceeds rule limits or contains empty match values"),
        ));
    }
    Ok(())
}

fn validate_profile_limits(spec: &ProfileSpec) -> Result<(), ApiError> {
    if spec.description.len() > 512 {
        return Err((
            StatusCode::BAD_REQUEST,
            "profile description exceeds 512 characters".into(),
        ));
    }
    if spec.platforms.len() > 64 {
        return Err((
            StatusCode::BAD_REQUEST,
            "profile exceeds maximum of 64 attached platforms".into(),
        ));
    }
    if spec.mcp_servers.len() > 64 {
        return Err((
            StatusCode::BAD_REQUEST,
            "profile exceeds maximum of 64 configured MCP servers".into(),
        ));
    }
    for plat in &spec.platforms {
        validate_rules_within_limits(&format!("platform '{}'", plat.id), &plat.rules)?;
        for (slot, binding) in &plat.secrets {
            if let SecretBinding::Db { name, .. } = binding {
                if name.trim().is_empty() || name.len() > 128 {
                    return Err((
                        StatusCode::BAD_REQUEST,
                        format!(
                            "platform '{}' secret '{}' must have a non-empty name (<=128 chars)",
                            plat.id, slot
                        ),
                    ));
                }
            }
        }
    }
    for mcp in &spec.mcp_servers {
        validate_rules_within_limits(&format!("MCP server '{}'", mcp.id), &mcp.rules)?;
        if let Some(SecretBinding::Db { name, .. }) = &mcp.secret
            && (name.trim().is_empty() || name.len() > 128)
        {
            return Err((
                StatusCode::BAD_REQUEST,
                format!(
                    "MCP server '{}' secret must have a non-empty name (<=128 chars)",
                    mcp.id
                ),
            ));
        }
    }
    Ok(())
}

fn trim_non_empty(items: Vec<String>) -> Vec<String> {
    items
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn trim_optional_string(value: Option<String>) -> Option<String> {
    value
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn normalize_mcp_server_spec(mut spec: McpServerSpec) -> McpServerSpec {
    spec.id = spec.id.trim().to_string();
    spec.name = spec.name.trim().to_string();
    spec.description = spec.description.trim().to_string();
    spec.url = spec.url.trim().to_string();
    spec.auth_header = trim_optional_string(spec.auth_header);
    spec.auth_scheme = spec.auth_scheme.map(|s| s.trim().to_string());
    spec.protocol = trim_optional_string(spec.protocol);
    spec.preset = trim_optional_string(spec.preset);
    spec
}

async fn load_secret_index(
    state: &ControlPlaneState,
    user_id: &str,
) -> Result<SecretIndex, ApiError> {
    let secret_meta = state
        .store
        .list_secret_metadata(user_id)
        .await
        .map_err(store_error)?;
    Ok(secret_meta
        .into_iter()
        .map(|m| ((m.scope, m.name), (m.updated_at, m.fields)))
        .collect())
}

async fn load_profile_for_read(
    state: &ControlPlaneState,
    headers: &HeaderMap,
    profile_name: &str,
) -> Result<(AuthPrincipal, bool, bool, Arc<ResolvedProfile>), ApiError> {
    let principal = authenticate_request(state, headers).await?;
    let admin = is_admin(state, &principal);
    let resolved = state
        .profiles
        .load()
        .get(profile_name)
        .cloned()
        .ok_or((StatusCode::NOT_FOUND, "profile not found".into()))?;
    let permitted = resolved.user_has_access(
        &principal.user.id,
        &principal.user.email,
        &principal.user.groups,
    ) && principal
        .allowed_profiles
        .as_ref()
        .is_none_or(|p| p.contains(&resolved.name));
    if !admin && !permitted {
        return Err((StatusCode::FORBIDDEN, "forbidden for this profile".into()));
    }
    Ok((principal, admin, permitted, resolved))
}

async fn mutate_profile_with_reload<F>(
    state: &ControlPlaneState,
    profile_name: &str,
    actor: &str,
    expected_revision: Option<&str>,
    mutator: F,
) -> Result<(StoredProfile, Arc<ResolvedProfile>), ApiError>
where
    F: FnOnce(&StoredProfile) -> Result<ProfileSpec, ApiError>,
{
    let new_revision = Uuid::new_v4().to_string();
    let _guard = state.profile_write.lock().await;
    let existing = state
        .store
        .get_profile(profile_name)
        .await
        .map_err(store_error)?
        .ok_or((StatusCode::NOT_FOUND, "profile not found".into()))?;
    let spec = mutator(&existing)?;
    validate_profile_limits(&spec)?;
    let resolved = state
        .registry
        .resolve_profile(&spec)
        .map_err(|error| (StatusCode::BAD_REQUEST, error.to_string()))?;
    let expected = expected_revision.unwrap_or(&existing.revision);
    let Some(stored) = state
        .store
        .update_profile(&spec, expected, &new_revision, actor)
        .await
        .map_err(store_error)?
    else {
        return Err((
            StatusCode::CONFLICT,
            "profile changed since it was opened. Reload and try again.".into(),
        ));
    };
    let resolved_arc = Arc::new(resolved);
    let mut next = (**state.profiles.load()).clone();
    next.insert(profile_name.to_string(), Arc::clone(&resolved_arc));
    state.profiles.store(Arc::new(next));
    Ok((stored, resolved_arc))
}

async fn create_profile(
    State(state): State<Arc<ControlPlaneState>>,
    headers: HeaderMap,
    Json(input): Json<CreateProfileInput>,
) -> Result<(StatusCode, Json<ProfileDetail>), ApiError> {
    let principal = require_admin(&state, &headers).await?;
    let spec = ProfileSpec {
        name: input.name.trim().to_string(),
        description: input.description.trim().to_string(),
        allowed_groups: trim_non_empty(input.allowed_groups),
        allowed_users: trim_non_empty(input.allowed_users),
        deny_hosts: trim_non_empty(input.deny_hosts),
        fallback: input.fallback,
        platforms: input.platforms,
        mcp_servers: input
            .mcp_servers
            .into_iter()
            .map(normalize_mcp_server_spec)
            .collect(),
    };
    validate_profile_limits(&spec)?;

    let revision = Uuid::new_v4().to_string();
    let actor = principal.user.email.clone();
    let uid = principal.user.id.clone();
    let groups = principal.user.groups.clone();

    let (stored, resolved_arc) = {
        let _guard = state.profile_write.lock().await;
        let resolved = state
            .registry
            .resolve_profile(&spec)
            .map_err(|error| (StatusCode::BAD_REQUEST, error.to_string()))?;
        let Some(stored) = state
            .store
            .create_profile(&spec, &revision, &actor)
            .await
            .map_err(store_error)?
        else {
            return Err((
                StatusCode::CONFLICT,
                format!("profile '{}' already exists", spec.name),
            ));
        };
        let resolved_arc = Arc::new(resolved);
        let mut next = (**state.profiles.load()).clone();
        next.insert(spec.name.clone(), Arc::clone(&resolved_arc));
        state.profiles.store(Arc::new(next));
        (stored, resolved_arc)
    };

    let secret_index = load_secret_index(&state, &uid).await?;
    let permitted = resolved_arc.user_has_access(&uid, &actor, &groups);

    Ok((
        StatusCode::CREATED,
        Json(
            build_profile_detail(
                stored,
                &resolved_arc,
                &secret_index,
                true,
                permitted,
                true,
                &state.external_url,
                state.store.has_master_key(),
                state.store.as_ref(),
                &principal.user.id,
            )
            .await,
        ),
    ))
}

async fn update_profile(
    State(state): State<Arc<ControlPlaneState>>,
    headers: HeaderMap,
    Path(profile_name): Path<String>,
    Json(input): Json<UpdateProfileInput>,
) -> Result<Json<ProfileDetail>, ApiError> {
    let principal = require_admin(&state, &headers).await?;
    let actor = principal.user.email.clone();
    let uid = principal.user.id.clone();
    let groups = principal.user.groups.clone();

    let expected_revision = input.revision.clone();
    let mut_profile_name = profile_name.clone();
    let (stored, resolved_arc) = mutate_profile_with_reload(
        &state,
        &profile_name,
        &actor,
        Some(&expected_revision),
        move |existing| {
            let mcp_servers = match input.mcp_servers {
                Some(list) => list.into_iter().map(normalize_mcp_server_spec).collect(),
                None => existing.spec.mcp_servers.clone(),
            };
            Ok(ProfileSpec {
                name: mut_profile_name,
                description: input.description.trim().to_string(),
                allowed_groups: trim_non_empty(input.allowed_groups),
                allowed_users: trim_non_empty(input.allowed_users),
                deny_hosts: trim_non_empty(input.deny_hosts),
                fallback: input.fallback,
                platforms: input.platforms,
                mcp_servers,
            })
        },
    )
    .await?;

    let secret_index = load_secret_index(&state, &uid).await?;
    let permitted = resolved_arc.user_has_access(&uid, &actor, &groups);

    Ok(Json(
        build_profile_detail(
            stored,
            &resolved_arc,
            &secret_index,
            true,
            permitted,
            true,
            &state.external_url,
            state.store.has_master_key(),
            state.store.as_ref(),
            &principal.user.id,
        )
        .await,
    ))
}

#[derive(Deserialize)]
struct Oauth2ConnectStartRequest {
    #[serde(default)]
    scopes: Vec<String>,
}

#[derive(Serialize)]
struct Oauth2ConnectStartResponse {
    authorize_url: String,
    callback_url: String,
}

async fn resolve_db_secret_field(
    state: &ControlPlaneState,
    binding: &SecretBinding,
    user_id: &str,
    fallback_field: &str,
) -> Result<String, ApiError> {
    match binding {
        SecretBinding::Db { scope, name, field } => {
            let scope_str = match scope {
                SecretScope::Shared => "shared",
                SecretScope::Personal => "personal",
            };
            let owner = match scope {
                SecretScope::Shared => None,
                SecretScope::Personal => Some(user_id),
            };
            let field_name = field.as_deref().unwrap_or(fallback_field);
            let map = state
                .store
                .get_encrypted_secret(name, scope_str, owner)
                .await
                .map_err(store_error)?
                .ok_or_else(|| {
                    (
                        StatusCode::BAD_REQUEST,
                        format!("secret '{name}' is not configured yet"),
                    )
                })?;
            let val = map.get(field_name).ok_or_else(|| {
                (
                    StatusCode::BAD_REQUEST,
                    format!("secret field '{field_name}' is not configured in '{name}'"),
                )
            })?;
            Ok(val.expose_secret().to_string())
        }
        SecretBinding::Env { var } => std::env::var(var).map_err(|_| {
            (
                StatusCode::BAD_REQUEST,
                format!("env secret '{var}' is not set"),
            )
        }),
        SecretBinding::Inline { value } => Ok(value.clone()),
    }
}

struct ResolvedOauth2ConnectTarget {
    authorize_url: Option<String>,
    device_authorize_url: Option<String>,
    token_url: String,
    extra_auth_params: BTreeMap<String, String>,
    secret_scope: String,
    secret_owner_user_id: Option<String>,
    secret_name: String,
    refresh_token_field: String,
    client_id: String,
    client_secret: Option<secrecy::SecretString>,
    scopes: Vec<String>,
}

async fn resolve_oauth2_connect_target(
    state: &ControlPlaneState,
    principal: &AuthPrincipal,
    profile_name: &str,
    platform_id: &str,
    requested_scopes: Vec<String>,
) -> Result<ResolvedOauth2ConnectTarget, ApiError> {
    let admin = is_admin(state, principal);

    if !state.store.has_master_key() {
        return Err((
            StatusCode::BAD_REQUEST,
            "server master key (CX_MASTER_KEY) is required to store encrypted OAuth2 refresh tokens"
                .into(),
        ));
    }

    let resolved_map = state.profiles.load();
    let resolved = resolved_map
        .get(profile_name)
        .ok_or_else(|| (StatusCode::NOT_FOUND, format!("profile '{profile_name}' not found")))?;
    let permitted = resolved.user_has_access(
        &principal.user.id,
        &principal.user.email,
        &principal.user.groups,
    ) && principal
        .allowed_profiles
        .as_ref()
        .map(|set| set.iter().any(|p| p == profile_name))
        .unwrap_or(true);
    if !admin && !permitted {
        return Err((StatusCode::FORBIDDEN, "access denied to profile".into()));
    }
    let plat = resolved.platforms.get(platform_id).ok_or_else(|| {
        (
            StatusCode::NOT_FOUND,
            format!("platform '{platform_id}' not found in profile '{profile_name}'"),
        )
    })?;
    let info = plat
        .injectors
        .iter()
        .find_map(|inj| inj.oauth2_refresh_info())
        .ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                format!("platform '{platform_id}' does not use oauth2_refresh"),
            )
        })?;

    // Check permission & DB binding for storing refresh_token.
    let refresh_binding = plat
        .secret_bindings
        .get(info.refresh_token_field)
        .ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                format!("missing secret binding for '{}'", info.refresh_token_field),
            )
        })?;
    let (secret_scope, secret_owner_user_id, secret_name, refresh_token_field) = match refresh_binding
    {
        SecretBinding::Db { scope, name, field } => match scope {
            SecretScope::Shared => {
                if !admin {
                    return Err((
                        StatusCode::FORBIDDEN,
                        "only admins can authorize shared OAuth2 credentials".into(),
                    ));
                }
                (
                    "shared".to_string(),
                    None,
                    name.clone(),
                    field
                        .as_deref()
                        .unwrap_or(info.refresh_token_field)
                        .to_string(),
                )
            }
            SecretScope::Personal => {
                if principal.allowed_profiles.is_some() {
                    return Err((
                        StatusCode::FORBIDDEN,
                        "scoped tokens cannot modify personal OAuth2 credentials".into(),
                    ));
                }
                (
                    "personal".to_string(),
                    Some(principal.user.id.clone()),
                    name.clone(),
                    field
                        .as_deref()
                        .unwrap_or(info.refresh_token_field)
                        .to_string(),
                )
            }
        },
        _ => {
            return Err((
                StatusCode::BAD_REQUEST,
                "OAuth2 connect requires a DB-backed secret binding for refresh_token".into(),
            ));
        }
    };

    let client_id = if let Some(static_cid) = info.static_client_id {
        static_cid.to_string()
    } else {
        let client_id_binding = plat
            .secret_bindings
            .get(info.client_id_field)
            .ok_or_else(|| {
                (
                    StatusCode::BAD_REQUEST,
                    format!("missing secret binding for '{}'", info.client_id_field),
                )
            })?;
        resolve_db_secret_field(state, client_id_binding, &principal.user.id, info.client_id_field)
            .await?
    };

    let client_secret = match info.client_secret_field {
        Some(cs_field) => {
            let cs_binding = plat.secret_bindings.get(cs_field).ok_or_else(|| {
                (
                    StatusCode::BAD_REQUEST,
                    format!("missing secret binding for '{cs_field}'"),
                )
            })?;
            Some(secrecy::SecretString::from(
                resolve_db_secret_field(state, cs_binding, &principal.user.id, cs_field).await?,
            ))
        }
        None => None,
    };

    let scopes: Vec<String> = if requested_scopes.is_empty() {
        info.default_scopes.to_vec()
    } else {
        requested_scopes
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect()
    };

    Ok(ResolvedOauth2ConnectTarget {
        authorize_url: info.authorize_url.map(str::to_string),
        device_authorize_url: info.device_authorize_url.map(str::to_string),
        token_url: info.token_url.to_string(),
        extra_auth_params: info.extra_auth_params.clone(),
        secret_scope,
        secret_owner_user_id,
        secret_name,
        refresh_token_field,
        client_id,
        client_secret,
        scopes,
    })
}

async fn persist_oauth2_refresh_token(
    state: &ControlPlaneState,
    profile: &str,
    platform_id: &str,
    secret_scope: &str,
    secret_owner_user_id: Option<&str>,
    secret_name: &str,
    refresh_token_field: &str,
    refresh_token: &str,
    granted_scopes: Vec<String>,
    requested_scopes: Vec<String>,
) -> Result<(), String> {
    let mut fields = BTreeMap::new();
    fields.insert(refresh_token_field.to_string(), refresh_token.to_string());
    state
        .store
        .upsert_encrypted_secret(secret_name, secret_scope, secret_owner_user_id, &fields)
        .await
        .map_err(|err| {
            tracing::error!(
                profile = %profile,
                platform = %platform_id,
                error = %err,
                "failed persisting OAuth2 refresh_token"
            );
            "failed_to_save_refresh_token".to_string()
        })?;

    let scopes_to_save = if !granted_scopes.is_empty() {
        granted_scopes
    } else {
        requested_scopes
    };
    if !scopes_to_save.is_empty()
        && let Ok(serialized) = serde_json::to_string(&scopes_to_save)
    {
        let key = oauth2_scopes_setting_key(secret_scope, secret_owner_user_id, secret_name);
        if let Err(err) = state.store.set_setting(&key, &serialized).await {
            tracing::warn!(
                profile = %profile,
                platform = %platform_id,
                error = %err,
                "failed persisting granted OAuth2 scopes"
            );
        }
    }
    Ok(())
}

async fn oauth2_connect_start(
    State(state): State<Arc<ControlPlaneState>>,
    headers: HeaderMap,
    Path((profile_name, platform_id)): Path<(String, String)>,
    Json(req): Json<Oauth2ConnectStartRequest>,
) -> Result<Response, ApiError> {
    check_console_csrf(&headers)?;
    let principal = authenticate_request(&state, &headers).await?;
    let target = resolve_oauth2_connect_target(
        &state,
        &principal,
        &profile_name,
        &platform_id,
        req.scopes,
    )
    .await?;
    let authorize_url_base = target.authorize_url.as_deref().ok_or_else(|| {
        (
            StatusCode::BAD_REQUEST,
            format!("platform '{platform_id}' has no OAuth2 authorize_url configured"),
        )
    })?;

    let callback_url = format!(
        "{}/v1/console/oauth2/callback",
        state.external_url.trim_end_matches('/')
    );
    let oauth_state = generate_random_token("cxoa2_", 24);
    let tx_secret = generate_random_token("cxo2tx_", 32);
    let pkce_verifier = generate_random_token("", 48);
    let expires_in_secs = 600i64;
    let now = Utc::now().timestamp();

    let authorize_url = build_authorize_url(
        authorize_url_base,
        &target.client_id,
        &callback_url,
        &target.scopes,
        &oauth_state,
        &pkce_verifier,
        &target.extra_auth_params,
    );

    {
        let mut pending = state.oauth2_pending.write().await;
        pending.retain(|_, tx| tx.expires_at > now);
        pending.insert(
            oauth_state,
            PendingOauth2Connect {
                tx_secret_hash: hash_secret_hex(&tx_secret),
                user_id: principal.user.id.clone(),
                profile: profile_name,
                platform_id,
                secret_scope: target.secret_scope,
                secret_owner_user_id: target.secret_owner_user_id,
                secret_name: target.secret_name,
                refresh_token_field: target.refresh_token_field,
                token_url: target.token_url,
                client_id: target.client_id,
                client_secret: target.client_secret,
                redirect_uri: callback_url.clone(),
                pkce_verifier,
                requested_scopes: target.scopes,
                expires_at: now + expires_in_secs,
            },
        );
    }

    let secure = is_https_external_url(&state.external_url);
    let mut response = Json(Oauth2ConnectStartResponse {
        authorize_url,
        callback_url,
    })
    .into_response();
    if let Ok(val) = HeaderValue::from_str(&build_cookie(
        CONSOLE_OAUTH2_TX_COOKIE,
        &tx_secret,
        expires_in_secs,
        secure,
    )) {
        response.headers_mut().append(header::SET_COOKIE, val);
    }
    Ok(response)
}

#[derive(Serialize)]
struct Oauth2DeviceStartResponse {
    tx_id: String,
    user_code: String,
    verification_uri: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    verification_uri_complete: Option<String>,
    expires_in: u64,
    interval: u64,
}

#[derive(Deserialize)]
struct Oauth2DevicePollInput {
    tx_id: String,
}

#[derive(Serialize)]
struct Oauth2DevicePollResponse {
    status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

async fn oauth2_device_start(
    State(state): State<Arc<ControlPlaneState>>,
    headers: HeaderMap,
    Path((profile_name, platform_id)): Path<(String, String)>,
    Json(req): Json<Oauth2ConnectStartRequest>,
) -> Result<Json<Oauth2DeviceStartResponse>, ApiError> {
    check_console_csrf(&headers)?;
    let principal = authenticate_request(&state, &headers).await?;
    let target = resolve_oauth2_connect_target(
        &state,
        &principal,
        &profile_name,
        &platform_id,
        req.scopes,
    )
    .await?;
    let device_authorize_url = target.device_authorize_url.as_deref().ok_or_else(|| {
        (
            StatusCode::BAD_REQUEST,
            format!("platform '{platform_id}' has no OAuth2 device_authorize_url configured"),
        )
    })?;
    let oauth2_client = state.oauth2_refresh.as_ref().ok_or_else(|| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "OAuth2 client unavailable".into(),
        )
    })?;

    let started = oauth2_client
        .start_device_authorization(&Oauth2DeviceAuthRequest {
            device_authorize_url,
            client_id: &target.client_id,
            client_secret: target.client_secret.as_ref().map(|s| s.expose_secret()),
            scopes: &target.scopes,
        })
        .await
        .map_err(|err| (StatusCode::BAD_GATEWAY, err))?;

    let tx_id = generate_random_token("cxo2dev_", 24);
    let now = Utc::now().timestamp();
    {
        let mut pending = state.oauth2_device_pending.write().await;
        pending.retain(|_, tx| tx.expires_at > now);
        pending.insert(
            tx_id.clone(),
            PendingOauth2DeviceConnect {
                user_id: principal.user.id.clone(),
                profile: profile_name,
                platform_id,
                secret_scope: target.secret_scope,
                secret_owner_user_id: target.secret_owner_user_id,
                secret_name: target.secret_name,
                refresh_token_field: target.refresh_token_field,
                token_url: target.token_url,
                client_id: target.client_id,
                client_secret: target.client_secret,
                device_code: started.device_code,
                requested_scopes: target.scopes,
                expires_at: now + started.expires_in as i64,
            },
        );
    }

    Ok(Json(Oauth2DeviceStartResponse {
        tx_id,
        user_code: started.user_code,
        verification_uri: started.verification_uri,
        verification_uri_complete: started.verification_uri_complete,
        expires_in: started.expires_in,
        interval: started.interval,
    }))
}

async fn oauth2_device_poll(
    State(state): State<Arc<ControlPlaneState>>,
    headers: HeaderMap,
    Path((profile_name, platform_id)): Path<(String, String)>,
    Json(req): Json<Oauth2DevicePollInput>,
) -> Result<Json<Oauth2DevicePollResponse>, ApiError> {
    check_console_csrf(&headers)?;
    let principal = authenticate_request(&state, &headers).await?;
    let oauth2_client = state.oauth2_refresh.as_ref().ok_or_else(|| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "OAuth2 client unavailable".into(),
        )
    })?;

    let now = Utc::now().timestamp();
    let (token_url, client_id, client_secret, device_code) = {
        let mut pending = state.oauth2_device_pending.write().await;
        let Some(tx) = pending.get(&req.tx_id) else {
            return Ok(Json(Oauth2DevicePollResponse {
                status: "expired".into(),
                error: Some("device authorization session not found or expired".into()),
            }));
        };
        if tx.user_id != principal.user.id
            || tx.profile != profile_name
            || tx.platform_id != platform_id
        {
            return Err((StatusCode::FORBIDDEN, "device transaction mismatch".into()));
        }
        if now > tx.expires_at {
            pending.remove(&req.tx_id);
            return Ok(Json(Oauth2DevicePollResponse {
                status: "expired".into(),
                error: None,
            }));
        }
        (
            tx.token_url.clone(),
            tx.client_id.clone(),
            tx.client_secret.clone(),
            tx.device_code.clone(),
        )
    };

    let outcome = oauth2_client
        .poll_device_token(&Oauth2DevicePollRequest {
            token_url: &token_url,
            client_id: &client_id,
            client_secret: client_secret.as_ref().map(|s| s.expose_secret()),
            device_code: device_code.expose_secret(),
        })
        .await
        .map_err(|err| (StatusCode::BAD_GATEWAY, err))?;

    match outcome {
        Oauth2DevicePollOutcome::Pending => Ok(Json(Oauth2DevicePollResponse {
            status: "pending".into(),
            error: None,
        })),
        Oauth2DevicePollOutcome::SlowDown => Ok(Json(Oauth2DevicePollResponse {
            status: "slow_down".into(),
            error: None,
        })),
        Oauth2DevicePollOutcome::Expired => {
            state.oauth2_device_pending.write().await.remove(&req.tx_id);
            Ok(Json(Oauth2DevicePollResponse {
                status: "expired".into(),
                error: None,
            }))
        }
        Oauth2DevicePollOutcome::Denied(detail) => {
            state.oauth2_device_pending.write().await.remove(&req.tx_id);
            Ok(Json(Oauth2DevicePollResponse {
                status: "denied".into(),
                error: Some(detail),
            }))
        }
        Oauth2DevicePollOutcome::Complete(exchanged) => {
            let tx = state
                .oauth2_device_pending
                .write()
                .await
                .remove(&req.tx_id)
                .ok_or_else(|| {
                    (
                        StatusCode::GONE,
                        "device authorization transaction already consumed".into(),
                    )
                })?;
            persist_oauth2_refresh_token(
                &state,
                &tx.profile,
                &tx.platform_id,
                &tx.secret_scope,
                tx.secret_owner_user_id.as_deref(),
                &tx.secret_name,
                &tx.refresh_token_field,
                exchanged.refresh_token.expose_secret(),
                exchanged.granted_scopes,
                tx.requested_scopes,
            )
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
            Ok(Json(Oauth2DevicePollResponse {
                status: "connected".into(),
                error: None,
            }))
        }
    }
}

#[derive(Deserialize)]
struct Oauth2CallbackQuery {
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    error_description: Option<String>,
}

fn oauth2_redirect(profile: Option<&str>, key: &str, value: &str, secure: bool) -> Response {
    let encoded = crate::oauth2_refresh::percent_encode(value);
    let target = match profile {
        Some(p) => format!("/?{key}={encoded}#/{p}/platforms"),
        None => format!("/?{key}={encoded}"),
    };
    let mut response = Redirect::to(&target).into_response();
    if let Ok(clear) = HeaderValue::from_str(&build_cookie(CONSOLE_OAUTH2_TX_COOKIE, "", 0, secure))
    {
        response.headers_mut().append(header::SET_COOKIE, clear);
    }
    response
}

async fn oauth2_connect_callback(
    State(state): State<Arc<ControlPlaneState>>,
    headers: HeaderMap,
    Query(query): Query<Oauth2CallbackQuery>,
) -> Response {
    let secure = is_https_external_url(&state.external_url);
    // Browser top-level OAuth2 redirects do not send `X-CX-Console: 1` (and carry
    // `Sec-Fetch-Site: cross-site`); CSRF is enforced via `state` + `cx_oauth2_tx` cookie.
    let Some(session_cookie) = extract_cookie(&headers, CONSOLE_SESSION_COOKIE) else {
        return oauth2_redirect(None, "oauth2_error", "session_expired", secure);
    };
    let Ok(Some(principal)) = state.store.verify_access_token(&session_cookie).await else {
        return oauth2_redirect(None, "oauth2_error", "session_expired", secure);
    };
    let Some(tx_cookie) = extract_cookie(&headers, CONSOLE_OAUTH2_TX_COOKIE) else {
        return oauth2_redirect(None, "oauth2_error", "missing_tx_cookie", secure);
    };
    let Some(oauth_state) = query.state.as_deref().filter(|s| !s.is_empty()) else {
        return oauth2_redirect(None, "oauth2_error", "missing_state", secure);
    };

    let tx = {
        let mut pending = state.oauth2_pending.write().await;
        pending.remove(oauth_state)
    };
    let Some(tx) = tx else {
        return oauth2_redirect(None, "oauth2_error", "invalid_or_expired_state", secure);
    };

    if Utc::now().timestamp() > tx.expires_at
        || !constant_time_eq_str(&hash_secret_hex(&tx_cookie), &tx.tx_secret_hash)
        || principal.user.id != tx.user_id
    {
        return oauth2_redirect(
            Some(&tx.profile),
            "oauth2_error",
            "state_verification_failed",
            secure,
        );
    }

    if let Some(err) = query.error.as_deref().filter(|s| !s.is_empty()) {
        let detail = query
            .error_description
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(|d| format!("{err}: {d}"))
            .unwrap_or_else(|| err.to_string());
        return oauth2_redirect(Some(&tx.profile), "oauth2_error", &detail, secure);
    }

    let Some(code) = query.code.as_deref().filter(|s| !s.is_empty()) else {
        return oauth2_redirect(Some(&tx.profile), "oauth2_error", "missing_code", secure);
    };

    let Some(oauth2_client) = state.oauth2_refresh.as_ref() else {
        return oauth2_redirect(
            Some(&tx.profile),
            "oauth2_error",
            "oauth2_client_unavailable",
            secure,
        );
    };

    let exchanged = match oauth2_client
        .exchange_authorization_code(&Oauth2CodeExchangeRequest {
            token_url: &tx.token_url,
            client_id: &tx.client_id,
            client_secret: tx.client_secret.as_ref().map(|s| s.expose_secret()),
            code,
            redirect_uri: &tx.redirect_uri,
            pkce_verifier: &tx.pkce_verifier,
        })
        .await
    {
        Ok(res) => res,
        Err(err) => {
            tracing::warn!(
                profile = %tx.profile,
                platform = %tx.platform_id,
                error = %err,
                "OAuth2 authorization code exchange failed"
            );
            return oauth2_redirect(Some(&tx.profile), "oauth2_error", &err, secure);
        }
    };

    if let Err(err) = persist_oauth2_refresh_token(
        &state,
        &tx.profile,
        &tx.platform_id,
        &tx.secret_scope,
        tx.secret_owner_user_id.as_deref(),
        &tx.secret_name,
        &tx.refresh_token_field,
        exchanged.refresh_token.expose_secret(),
        exchanged.granted_scopes,
        tx.requested_scopes,
    )
    .await
    {
        return oauth2_redirect(Some(&tx.profile), "oauth2_error", &err, secure);
    }

    oauth2_redirect(
        Some(&tx.profile),
        "oauth2_connected",
        &tx.platform_id,
        secure,
    )
}

async fn delete_profile(
    State(state): State<Arc<ControlPlaneState>>,
    headers: HeaderMap,
    Path(profile_name): Path<String>,
) -> Result<StatusCode, ApiError> {
    let _ = require_admin(&state, &headers).await?;
    let _guard = state.profile_write.lock().await;
    let deleted = state
        .store
        .delete_profile(&profile_name)
        .await
        .map_err(store_error)?;
    if !deleted {
        return Err((StatusCode::NOT_FOUND, "profile not found".into()));
    }
    let mut next = (**state.profiles.load()).clone();
    next.remove(&profile_name);
    state.profiles.store(Arc::new(next));
    Ok(StatusCode::NO_CONTENT)
}

async fn list_mcp_servers(
    State(state): State<Arc<ControlPlaneState>>,
    headers: HeaderMap,
    Path(profile_name): Path<String>,
) -> Result<Json<Vec<McpServerOverview>>, ApiError> {
    let (principal, admin, permitted, resolved) =
        load_profile_for_read(&state, &headers, &profile_name).await?;
    let secret_index = load_secret_index(&state, &principal.user.id).await?;
    let can_write_personal = principal.allowed_profiles.is_none() && permitted;
    let items = resolved
        .mcp_servers
        .values()
        .map(|mcp| build_mcp_overview(mcp, &secret_index, admin, can_write_personal))
        .collect();
    Ok(Json(items))
}

async fn get_mcp_server(
    State(state): State<Arc<ControlPlaneState>>,
    headers: HeaderMap,
    Path((profile_name, mcp_id)): Path<(String, String)>,
) -> Result<Json<McpServerDetail>, ApiError> {
    let (principal, admin, permitted, resolved) =
        load_profile_for_read(&state, &headers, &profile_name).await?;
    let mcp = resolved.mcp_servers.get(&mcp_id).ok_or((
        StatusCode::NOT_FOUND,
        format!("MCP server '{mcp_id}' not found in profile '{profile_name}'"),
    ))?;
    let secret_index = load_secret_index(&state, &principal.user.id).await?;
    let can_write_personal = principal.allowed_profiles.is_none() && permitted;
    Ok(Json(build_mcp_detail(
        mcp,
        &secret_index,
        admin,
        can_write_personal,
    )))
}

async fn create_mcp_server(
    State(state): State<Arc<ControlPlaneState>>,
    headers: HeaderMap,
    Path(profile_name): Path<String>,
    Json(input): Json<McpServerSpec>,
) -> Result<(StatusCode, Json<McpServerDetail>), ApiError> {
    let principal = require_admin(&state, &headers).await?;
    let actor = principal.user.email.clone();
    let uid = principal.user.id.clone();
    let groups = principal.user.groups.clone();
    let spec_input = normalize_mcp_server_spec(input);
    let target_id = spec_input.id.clone();
    if target_id.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "MCP server id cannot be empty".into()));
    }

    let mcp_id_for_check = target_id.clone();
    let (_, resolved_arc) =
        mutate_profile_with_reload(&state, &profile_name, &actor, None, move |existing| {
            if existing
                .spec
                .mcp_servers
                .iter()
                .any(|m| m.id == mcp_id_for_check)
            {
                return Err((
                    StatusCode::CONFLICT,
                    format!(
                        "MCP server '{mcp_id_for_check}' already exists in profile '{}'",
                        existing.spec.name
                    ),
                ));
            }
            let mut next = existing.spec.clone();
            next.mcp_servers.push(spec_input);
            Ok(next)
        })
        .await?;

    let mcp = resolved_arc.mcp_servers.get(&target_id).ok_or((
        StatusCode::INTERNAL_SERVER_ERROR,
        "created MCP server missing from resolved profile".into(),
    ))?;
    let secret_index = load_secret_index(&state, &uid).await?;
    let permitted = resolved_arc.user_has_access(&uid, &actor, &groups);
    Ok((
        StatusCode::CREATED,
        Json(build_mcp_detail(mcp, &secret_index, true, permitted)),
    ))
}

async fn update_mcp_server(
    State(state): State<Arc<ControlPlaneState>>,
    headers: HeaderMap,
    Path((profile_name, mcp_id)): Path<(String, String)>,
    Json(input): Json<McpServerSpec>,
) -> Result<Json<McpServerDetail>, ApiError> {
    let principal = require_admin(&state, &headers).await?;
    let actor = principal.user.email.clone();
    let uid = principal.user.id.clone();
    let groups = principal.user.groups.clone();
    let mut spec_input = normalize_mcp_server_spec(input);
    if spec_input.id.is_empty() {
        spec_input.id = mcp_id.clone();
    } else if spec_input.id != mcp_id {
        return Err((
            StatusCode::BAD_REQUEST,
            format!(
                "MCP server id '{}' does not match URL path id '{}'",
                spec_input.id, mcp_id
            ),
        ));
    }

    let path_id = mcp_id.clone();
    let (_, resolved_arc) =
        mutate_profile_with_reload(&state, &profile_name, &actor, None, move |existing| {
            let mut next = existing.spec.clone();
            let Some(pos) = next.mcp_servers.iter().position(|m| m.id == path_id) else {
                return Err((
                    StatusCode::NOT_FOUND,
                    format!(
                        "MCP server '{path_id}' not found in profile '{}'",
                        existing.spec.name
                    ),
                ));
            };
            next.mcp_servers[pos] = spec_input;
            Ok(next)
        })
        .await?;

    let mcp = resolved_arc.mcp_servers.get(&mcp_id).ok_or((
        StatusCode::INTERNAL_SERVER_ERROR,
        "updated MCP server missing from resolved profile".into(),
    ))?;
    let secret_index = load_secret_index(&state, &uid).await?;
    let permitted = resolved_arc.user_has_access(&uid, &actor, &groups);
    Ok(Json(build_mcp_detail(
        mcp,
        &secret_index,
        true,
        permitted,
    )))
}

async fn delete_mcp_server(
    State(state): State<Arc<ControlPlaneState>>,
    headers: HeaderMap,
    Path((profile_name, mcp_id)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    let principal = require_admin(&state, &headers).await?;
    let actor = principal.user.email.clone();
    let path_id = mcp_id.clone();

    mutate_profile_with_reload(&state, &profile_name, &actor, None, move |existing| {
        let mut next = existing.spec.clone();
        let before = next.mcp_servers.len();
        next.mcp_servers.retain(|m| m.id != path_id);
        if next.mcp_servers.len() == before {
            return Err((
                StatusCode::NOT_FOUND,
                format!(
                    "MCP server '{path_id}' not found in profile '{}'",
                    existing.spec.name
                ),
            ));
        }
        Ok(next)
    })
    .await?;

    Ok(StatusCode::NO_CONTENT)
}

const MAX_CUSTOM_MANIFEST_BYTES: usize = 64 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CustomProviderInput {
    manifest_toml: String,
}

#[derive(Serialize)]
struct ValidateCustomProviderResponse {
    catalog_entry: ProviderCatalogEntry,
}

#[derive(Serialize)]
struct CustomProviderDetail {
    id: String,
    name: String,
    icon: Option<String>,
    version: String,
    description: String,
    allow_multiple: bool,
    manifest_toml: String,
    updated_by: String,
    updated_at: i64,
    created_at: i64,
    used_by_profiles: Vec<String>,
    catalog_entry: ProviderCatalogEntry,
}

fn map_plugin_api_error(error: cx_plugin::PluginError) -> ApiError {
    match error {
        cx_plugin::PluginError::ProtectedProviderId(_) => {
            (StatusCode::CONFLICT, error.to_string())
        }
        other => (StatusCode::BAD_REQUEST, other.to_string()),
    }
}

fn validate_custom_toml_and_id(
    registry: &ProviderRegistry,
    raw_toml: &str,
) -> Result<ProviderManifest, ApiError> {
    if raw_toml.len() > MAX_CUSTOM_MANIFEST_BYTES {
        return Err((
            StatusCode::BAD_REQUEST,
            format!(
                "manifest_toml exceeds maximum size of {} bytes",
                MAX_CUSTOM_MANIFEST_BYTES
            ),
        ));
    }
    let manifest = registry
        .validate_custom_manifest(raw_toml)
        .map_err(map_plugin_api_error)?;
    if registry.is_protected_provider_id(&manifest.id) {
        return Err((
            StatusCode::CONFLICT,
            format!(
                "provider id '{}' is reserved by a built-in or file provider",
                manifest.id
            ),
        ));
    }
    if manifest.id == "validate" {
        return Err((
            StatusCode::BAD_REQUEST,
            "provider id 'validate' is reserved".into(),
        ));
    }
    Ok(manifest)
}

fn build_used_by_index(profiles: &[StoredProfile]) -> HashMap<String, Vec<String>> {
    let mut map: HashMap<String, BTreeSet<String>> = HashMap::new();
    for profile in profiles {
        for platform in &profile.spec.platforms {
            map.entry(platform.provider_id.clone())
                .or_default()
                .insert(profile.spec.name.clone());
        }
    }
    map.into_iter()
        .map(|(provider_id, names)| (provider_id, names.into_iter().collect()))
        .collect()
}

fn build_valid_custom_map(
    registry: &ProviderRegistry,
    existing: &[StoredCustomProvider],
) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for cp in existing {
        if registry.is_protected_provider_id(&cp.id) {
            tracing::error!(
                provider_id = %cp.id,
                "skipping stored custom provider conflicting with built-in or file provider"
            );
            continue;
        }
        match registry.validate_custom_manifest(&cp.manifest_toml) {
            Ok(manifest) if manifest.id == cp.id => {
                map.insert(cp.id.clone(), cp.manifest_toml.clone());
            }
            Ok(manifest) => {
                tracing::error!(
                    stored_id = %cp.id,
                    manifest_id = %manifest.id,
                    "skipping stored custom provider with mismatched manifest id"
                );
            }
            Err(error) => {
                tracing::error!(
                    provider_id = %cp.id,
                    %error,
                    "skipping invalid stored custom provider"
                );
            }
        }
    }
    map
}

fn build_custom_provider_detail(
    stored: StoredCustomProvider,
    catalog_entry: ProviderCatalogEntry,
    used_by_profiles: Vec<String>,
) -> CustomProviderDetail {
    CustomProviderDetail {
        id: stored.id,
        name: catalog_entry.name.clone(),
        icon: catalog_entry.icon.clone(),
        version: catalog_entry.version.clone(),
        description: catalog_entry.description.clone(),
        allow_multiple: catalog_entry.allow_multiple,
        manifest_toml: stored.manifest_toml,
        updated_by: stored.updated_by,
        updated_at: stored.updated_at,
        created_at: stored.created_at,
        used_by_profiles,
        catalog_entry,
    }
}

async fn preview_and_resolve_profiles(
    state: &ControlPlaneState,
    candidate_map: &BTreeMap<String, String>,
) -> Result<(Vec<StoredProfile>, BTreeMap<String, Arc<ResolvedProfile>>), ApiError> {
    let candidate_registry = state
        .registry
        .preview_with_custom(candidate_map)
        .map_err(map_plugin_api_error)?;

    let stored_profiles = state.store.list_profiles().await.map_err(store_error)?;
    let mut resolved_map = BTreeMap::new();
    for stored in &stored_profiles {
        let resolved = candidate_registry.resolve_profile(&stored.spec).map_err(|e| {
            (
                StatusCode::BAD_REQUEST,
                format!(
                    "custom provider change breaks existing profile '{}': {e}",
                    stored.spec.name
                ),
            )
        })?;
        resolved_map.insert(resolved.name.clone(), Arc::new(resolved));
    }
    Ok((stored_profiles, resolved_map))
}

fn commit_custom_providers(
    state: &ControlPlaneState,
    candidate_map: &BTreeMap<String, String>,
    next_profiles: BTreeMap<String, Arc<ResolvedProfile>>,
) -> Result<(), ApiError> {
    state
        .registry
        .replace_custom_providers(candidate_map)
        .map_err(|error| (StatusCode::INTERNAL_SERVER_ERROR, error.to_string()))?;
    state.profiles.store(Arc::new(next_profiles));
    Ok(())
}

async fn list_custom_providers(
    State(state): State<Arc<ControlPlaneState>>,
    headers: HeaderMap,
) -> Result<Json<Vec<CustomProviderDetail>>, ApiError> {
    let _ = require_admin(&state, &headers).await?;
    let stored_providers = state
        .store
        .list_custom_providers()
        .await
        .map_err(store_error)?;
    let stored_profiles = state.store.list_profiles().await.map_err(store_error)?;
    let used_by_index = build_used_by_index(&stored_profiles);

    let active_catalog: HashMap<String, ProviderCatalogEntry> = state
        .registry
        .list_provider_catalog()
        .into_iter()
        .filter(|entry| entry.source == ProviderSource::Custom)
        .map(|entry| (entry.id.clone(), entry))
        .collect();

    let mut out = Vec::with_capacity(stored_providers.len());
    for stored in stored_providers {
        let catalog_entry = if let Some(entry) = active_catalog.get(&stored.id) {
            entry.clone()
        } else {
            match state.registry.validate_custom_manifest(&stored.manifest_toml) {
                Ok(manifest) => {
                    ProviderRegistry::catalog_entry_for_manifest(&manifest, ProviderSource::Custom)
                }
                Err(error) => {
                    tracing::warn!(
                        provider_id = %stored.id,
                        %error,
                        "stored custom provider failed validation; parsing fallback entry"
                    );
                    let Ok(mut manifest) = toml::from_str::<ProviderManifest>(&stored.manifest_toml) else {
                        continue;
                    };
                    manifest.icon = None;
                    ProviderRegistry::catalog_entry_for_manifest(&manifest, ProviderSource::Custom)
                }
            }
        };
        let used_by_profiles = used_by_index.get(&stored.id).cloned().unwrap_or_default();
        out.push(build_custom_provider_detail(
            stored,
            catalog_entry,
            used_by_profiles,
        ));
    }

    Ok(Json(out))
}

async fn validate_custom_provider(
    State(state): State<Arc<ControlPlaneState>>,
    headers: HeaderMap,
    Json(input): Json<CustomProviderInput>,
) -> Result<Json<ValidateCustomProviderResponse>, ApiError> {
    let _ = require_admin(&state, &headers).await?;
    let manifest = validate_custom_toml_and_id(&state.registry, &input.manifest_toml)?;
    let catalog_entry =
        ProviderRegistry::catalog_entry_for_manifest(&manifest, ProviderSource::Custom);
    Ok(Json(ValidateCustomProviderResponse { catalog_entry }))
}

async fn create_custom_provider(
    State(state): State<Arc<ControlPlaneState>>,
    headers: HeaderMap,
    Json(input): Json<CustomProviderInput>,
) -> Result<(StatusCode, Json<CustomProviderDetail>), ApiError> {
    let principal = require_admin(&state, &headers).await?;
    let manifest = validate_custom_toml_and_id(&state.registry, &input.manifest_toml)?;
    let catalog_entry =
        ProviderRegistry::catalog_entry_for_manifest(&manifest, ProviderSource::Custom);

    let _guard = state.profile_write.lock().await;
    let existing = state
        .store
        .list_custom_providers()
        .await
        .map_err(store_error)?;
    if existing.iter().any(|cp| cp.id == manifest.id) {
        return Err((
            StatusCode::CONFLICT,
            format!("custom provider '{}' already exists", manifest.id),
        ));
    }

    let mut candidate_map = build_valid_custom_map(&state.registry, &existing);
    candidate_map.insert(manifest.id.clone(), input.manifest_toml.clone());

    let (stored_profiles, next_profiles) =
        preview_and_resolve_profiles(&state, &candidate_map).await?;
    let used_by_profiles = build_used_by_index(&stored_profiles)
        .remove(&manifest.id)
        .unwrap_or_default();

    let Some(stored) = state
        .store
        .create_custom_provider(&manifest.id, &input.manifest_toml, &principal.user.email)
        .await
        .map_err(store_error)?
    else {
        return Err((
            StatusCode::CONFLICT,
            format!("custom provider '{}' already exists", manifest.id),
        ));
    };

    commit_custom_providers(&state, &candidate_map, next_profiles)?;

    Ok((
        StatusCode::CREATED,
        Json(build_custom_provider_detail(
            stored,
            catalog_entry,
            used_by_profiles,
        )),
    ))
}

async fn update_custom_provider(
    State(state): State<Arc<ControlPlaneState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(input): Json<CustomProviderInput>,
) -> Result<Json<CustomProviderDetail>, ApiError> {
    let principal = require_admin(&state, &headers).await?;
    if state.registry.is_protected_provider_id(&id) {
        return Err((
            StatusCode::CONFLICT,
            format!(
                "provider '{}' is a protected built-in or file provider",
                id
            ),
        ));
    }
    let manifest = validate_custom_toml_and_id(&state.registry, &input.manifest_toml)?;
    if manifest.id != id {
        return Err((
            StatusCode::BAD_REQUEST,
            format!(
                "manifest id '{}' does not match path provider id '{}'",
                manifest.id, id
            ),
        ));
    }
    let catalog_entry =
        ProviderRegistry::catalog_entry_for_manifest(&manifest, ProviderSource::Custom);

    let _guard = state.profile_write.lock().await;
    let existing = state
        .store
        .list_custom_providers()
        .await
        .map_err(store_error)?;
    if !existing.iter().any(|cp| cp.id == id) {
        return Err((
            StatusCode::NOT_FOUND,
            format!("custom provider '{}' not found", id),
        ));
    }

    let mut candidate_map = build_valid_custom_map(&state.registry, &existing);
    candidate_map.insert(id.clone(), input.manifest_toml.clone());

    let (stored_profiles, next_profiles) =
        preview_and_resolve_profiles(&state, &candidate_map).await?;
    let used_by_profiles = build_used_by_index(&stored_profiles)
        .remove(&id)
        .unwrap_or_default();

    let Some(stored) = state
        .store
        .update_custom_provider(&id, &input.manifest_toml, &principal.user.email)
        .await
        .map_err(store_error)?
    else {
        return Err((
            StatusCode::NOT_FOUND,
            format!("custom provider '{}' not found", id),
        ));
    };

    commit_custom_providers(&state, &candidate_map, next_profiles)?;

    Ok(Json(build_custom_provider_detail(
        stored,
        catalog_entry,
        used_by_profiles,
    )))
}

async fn delete_custom_provider(
    State(state): State<Arc<ControlPlaneState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    let _ = require_admin(&state, &headers).await?;
    if state.registry.is_protected_provider_id(&id) {
        return Err((
            StatusCode::CONFLICT,
            format!(
                "provider '{}' is a protected built-in or file provider",
                id
            ),
        ));
    }

    let _guard = state.profile_write.lock().await;
    let existing = state
        .store
        .list_custom_providers()
        .await
        .map_err(store_error)?;
    if !existing.iter().any(|cp| cp.id == id) {
        return Err((
            StatusCode::NOT_FOUND,
            format!("custom provider '{}' not found", id),
        ));
    }

    let stored_profiles = state.store.list_profiles().await.map_err(store_error)?;
    let blocking_profiles: Vec<String> = stored_profiles
        .iter()
        .filter(|prof| prof.spec.platforms.iter().any(|plat| plat.provider_id == id))
        .map(|prof| prof.spec.name.clone())
        .collect();
    if !blocking_profiles.is_empty() {
        return Err((
            StatusCode::CONFLICT,
            format!(
                "custom provider '{}' is attached to profile(s): {}",
                id,
                blocking_profiles.join(", ")
            ),
        ));
    }

    let mut candidate_map = build_valid_custom_map(&state.registry, &existing);
    candidate_map.remove(&id);

    let (_, next_profiles) = preview_and_resolve_profiles(&state, &candidate_map).await?;

    let deleted = state
        .store
        .delete_custom_provider(&id)
        .await
        .map_err(store_error)?;
    if !deleted {
        return Err((
            StatusCode::NOT_FOUND,
            format!("custom provider '{}' not found", id),
        ));
    }

    commit_custom_providers(&state, &candidate_map, next_profiles)?;

    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct AuditQuery {
    profile: Option<String>,
    platform: Option<String>,
    decision: Option<String>,
    search: Option<String>,
    before: Option<i64>,
}

#[derive(Serialize)]
struct AuditPage {
    events: Vec<AuditEntry>,
    next: Option<i64>,
}

async fn audit(
    State(state): State<Arc<ControlPlaneState>>,
    headers: HeaderMap,
    Query(query): Query<AuditQuery>,
) -> Result<Json<AuditPage>, ApiError> {
    const PAGE_SIZE: usize = 25;
    let principal = authenticate_request(&state, &headers).await?;
    let user_id = (!is_admin(&state, &principal)).then_some(principal.user.id);
    let search = query
        .search
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty());
    let platform = query
        .platform
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty());
    if search.as_ref().is_some_and(|value| value.len() > 256)
        || query.before.is_some_and(|value| value < 1)
    {
        return Err((StatusCode::BAD_REQUEST, "invalid audit filter".into()));
    }
    let mut events = state
        .store
        .list_audit(AuditFilter {
            user_id,
            allowed_profiles: principal.allowed_profiles,
            profile: query.profile,
            platform,
            decision: query.decision,
            search,
            before: query.before,
            limit: PAGE_SIZE as i64 + 1,
        })
        .await
        .map_err(store_error)?;
    let next = (events.len() > PAGE_SIZE).then(|| events[PAGE_SIZE - 1].id);
    events.truncate(PAGE_SIZE);
    Ok(Json(AuditPage { events, next }))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};

    use arc_swap::ArcSwap;
    use axum::extract::State as AxumState;
    use axum::routing::{get as axum_get, post as axum_post};
    use axum::{Form, Json as AxumJson, Router as AxumRouter};
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use cx_crypto::{EnvelopeCipher, SessionSigner};
    use cx_plugin::{HostPatternValidator, ProviderRegistry};
    use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
    use sha2::{Digest, Sha256};
    use tokio::net::TcpListener;

    use crate::config::OidcConfig;
    use crate::controlplane::{ControlPlaneState, build_router};
    use crate::oidc::OidcClient;
    use crate::store::{MemoryStore, ServerStore};

    const TEST_EC_PRIVATE_PEM: &str = "\
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgl4P92xktvaTF0Ay9
8/3nP2u24NHwzwLVDDvjgDy92kihRANCAASQES5RikN/eB2ytkdYfWsbTWiqQtGc
r49a8s8FnaNbeuNPfdPIBXSLROjI7BWGVChJmETldRIkW5Lu3Tm8C6IG
-----END PRIVATE KEY-----";
    const TEST_EC_X: &str = "kBEuUYpDf3gdsrZHWH1rG01oqkLRnK-PWvLPBZ2jW3o";
    const TEST_EC_Y: &str = "409908gFdItE6MjsFYZUKEmYROV1EiRbku7dObwLogY";

    #[derive(Clone)]
    struct MockIdpState {
        issuer: String,
        expected_nonce: Arc<Mutex<String>>,
        expected_challenge: Arc<Mutex<String>>,
    }

    async fn start_mock_oidc_provider() -> (String, Arc<Mutex<String>>, Arc<Mutex<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let issuer = format!("http://{addr}");
        let expected_nonce = Arc::new(Mutex::new(String::new()));
        let expected_challenge = Arc::new(Mutex::new(String::new()));
        let state = MockIdpState {
            issuer: issuer.clone(),
            expected_nonce: Arc::clone(&expected_nonce),
            expected_challenge: Arc::clone(&expected_challenge),
        };

        let app = AxumRouter::new()
            .route(
                "/.well-known/openid-configuration",
                axum_get(|AxumState(s): AxumState<MockIdpState>| async move {
                    AxumJson(serde_json::json!({
                        "issuer": s.issuer,
                        "authorization_endpoint": format!("{}/authorize", s.issuer),
                        "token_endpoint": format!("{}/token", s.issuer),
                        "jwks_uri": format!("{}/jwks.json", s.issuer),
                    }))
                }),
            )
            .route(
                "/jwks.json",
                axum_get(|| async {
                    AxumJson(serde_json::json!({
                        "keys": [{
                            "kty": "EC",
                            "crv": "P-256",
                            "kid": "test-es256",
                            "use": "sig",
                            "alg": "ES256",
                            "x": TEST_EC_X,
                            "y": TEST_EC_Y
                        }]
                    }))
                }),
            )
            .route(
                "/token",
                axum_post(
                    |AxumState(s): AxumState<MockIdpState>,
                     Form(form): Form<BTreeMap<String, String>>| async move {
                        let verifier = form.get("code_verifier").cloned().unwrap_or_default();
                        let computed_challenge =
                            URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
                        assert_eq!(computed_challenge, *s.expected_challenge.lock().unwrap());
                        assert_eq!(form.get("code").map(String::as_str), Some("mock-auth-code"));
                        let nonce = s.expected_nonce.lock().unwrap().clone();
                        let now = chrono::Utc::now().timestamp();
                        let claims = serde_json::json!({
                            "iss": s.issuer,
                            "sub": "user-oidc-42",
                            "aud": "cx-web-test",
                            "exp": now + 600,
                            "iat": now,
                            "nonce": nonce,
                            "email": "oidc-admin@example.com",
                            "name": "OIDC Admin",
                            "picture": "https://id.example.com/avatar.png",
                            "groups": ["cx-admins", "eng"]
                        });
                        let mut header = Header::new(Algorithm::ES256);
                        header.kid = Some("test-es256".into());
                        let key = EncodingKey::from_ec_pem(TEST_EC_PRIVATE_PEM.as_bytes()).unwrap();
                        let id_token = encode(&header, &claims, &key).unwrap();
                        AxumJson(serde_json::json!({ "id_token": id_token }))
                    },
                ),
            )
            .with_state(state);

        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        (issuer, expected_nonce, expected_challenge)
    }

    fn cookie_pair_from_set_cookie(
        headers: &reqwest::header::HeaderMap,
        name: &str,
    ) -> Option<String> {
        for val in headers.get_all(reqwest::header::SET_COOKIE) {
            let Ok(s) = val.to_str() else { continue };
            if let Some(first) = s.split(';').next() {
                if let Some((k, v)) = first.split_once('=') {
                    if k.trim() == name {
                        return Some(format!("{}={}", k.trim(), v.trim()));
                    }
                }
            }
        }
        None
    }

    #[tokio::test]
    async fn web_console_oidc_login_csrf_protection_and_logout_flow() {
        let (issuer, expected_nonce, expected_challenge) = start_mock_oidc_provider().await;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = listener.local_addr().unwrap();
        let external_url = format!("http://{server_addr}");

        let oidc_cfg = OidcConfig {
            issuer: issuer.clone(),
            client_id: "cx-web-test".into(),
            client_secret_env: None,
            client_secret_inline: Some("mock-secret".into()),
            scopes: vec!["openid".into(), "profile".into(), "email".into()],
            groups_claim: "groups".into(),
            admin_groups: vec!["cx-admins".into()],
        };
        let oidc = OidcClient::new(oidc_cfg, &external_url);
        let cipher = EnvelopeCipher::from_base64(
            &base64::engine::general_purpose::STANDARD.encode([7u8; 32]),
        )
        .unwrap();
        let store: Arc<dyn ServerStore> = Arc::new(MemoryStore::new(Some(cipher)));
        let registry = ProviderRegistry::new(
            None,
            true,
            HostPatternValidator {
                allow_private_targets: true,
                allow_apex_wildcard: false,
            },
        )
        .unwrap();

        let state = Arc::new(ControlPlaneState {
            external_url: external_url.clone(),
            quic_public_addr: "127.0.0.1:8443".into(),
            quic_server_name: "localhost".into(),
            session_ttl_secs: 600,
            cli_access_token_ttl_secs: crate::config::default_cli_access_token_ttl(),
            cli_refresh_token_ttl_secs: None,
            trusted_proxies: vec![],
            admin_groups: vec!["cx-admins".into()],
            signer: SessionSigner::generate(),
            store,
            oidc: Some(oidc),
            aws_oidc: None,
            oauth2_refresh: None,
            oauth2_pending: tokio::sync::RwLock::new(std::collections::HashMap::new()),
            oauth2_device_pending: tokio::sync::RwLock::new(std::collections::HashMap::new()),
            profiles: Arc::new(ArcSwap::from_pointee(BTreeMap::new())),
            registry,
            profile_write: tokio::sync::Mutex::new(()),
        });

        let app = build_router(state);
        tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await
            .unwrap();
        });

        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();

        // 1. Public auth config reports OIDC enabled
        let cfg: serde_json::Value = client
            .get(format!("{external_url}/v1/console/auth-config"))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(cfg["oidc_enabled"], true);
        assert!(cfg.get("oidc_issuer").is_none());
        assert_eq!(cfg["session_active"], false);

        // 2. Start OIDC login -> redirects to IdP authorize endpoint and sets HttpOnly tx cookie
        let start_resp = client
            .get(format!("{external_url}/v1/console/auth/oidc/start"))
            .send()
            .await
            .unwrap();
        assert_eq!(start_resp.status(), reqwest::StatusCode::TEMPORARY_REDIRECT);
        let tx_cookie = cookie_pair_from_set_cookie(start_resp.headers(), "cx_oidc_tx")
            .expect("expected cx_oidc_tx cookie");
        let location = start_resp
            .headers()
            .get(reqwest::header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap();
        let auth_url = reqwest::Url::parse(location).unwrap();
        let params: BTreeMap<String, String> = auth_url.query_pairs().into_owned().collect();
        let oidc_state = params.get("state").unwrap().clone();
        assert!(oidc_state.starts_with("cxweb_"));
        *expected_nonce.lock().unwrap() = params.get("nonce").unwrap().clone();
        *expected_challenge.lock().unwrap() = params.get("code_challenge").unwrap().clone();

        // 3. Login CSRF check: callback without cx_oidc_tx cookie must fail cleanly
        let csrf_cb = client
            .get(format!(
                "{external_url}/v1/auth/oidc/callback?code=mock-auth-code&state={oidc_state}"
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(csrf_cb.status(), reqwest::StatusCode::SEE_OTHER);
        assert_eq!(
            csrf_cb.headers().get(reqwest::header::LOCATION).unwrap(),
            "/?auth_error=oidc_invalid_session"
        );
        assert!(cookie_pair_from_set_cookie(csrf_cb.headers(), "cx_console_session").is_none());

        // 4. Valid callback with cx_oidc_tx cookie -> sets HttpOnly cx_console_session & redirects to /
        let ok_cb = client
            .get(format!(
                "{external_url}/v1/auth/oidc/callback?code=mock-auth-code&state={oidc_state}"
            ))
            .header(reqwest::header::COOKIE, &tx_cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(ok_cb.status(), reqwest::StatusCode::SEE_OTHER);
        assert_eq!(
            ok_cb.headers().get(reqwest::header::LOCATION).unwrap(),
            "/"
        );
        let session_cookie = cookie_pair_from_set_cookie(ok_cb.headers(), "cx_console_session")
            .expect("expected cx_console_session cookie");
        assert!(session_cookie.starts_with("cx_console_session=cx_web_"));

        // 5. Replay protection
        let replay_cb = client
            .get(format!(
                "{external_url}/v1/auth/oidc/callback?code=mock-auth-code&state={oidc_state}"
            ))
            .header(reqwest::header::COOKIE, &tx_cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(replay_cb.status(), reqwest::StatusCode::SEE_OTHER);
        assert_eq!(
            replay_cb.headers().get(reqwest::header::LOCATION).unwrap(),
            "/?auth_error=oidc_expired"
        );
        assert!(cookie_pair_from_set_cookie(replay_cb.headers(), "cx_console_session").is_none());

        // 6. Cookie auth without X-CX-Console CSRF header must be rejected (403)
        let missing_csrf = client
            .get(format!("{external_url}/v1/console"))
            .header(reqwest::header::COOKIE, &session_cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(missing_csrf.status(), reqwest::StatusCode::FORBIDDEN);

        // 7. Cross-site Fetch with cookie must be rejected (403)
        let cross_site = client
            .get(format!("{external_url}/v1/console"))
            .header(reqwest::header::COOKIE, &session_cookie)
            .header("X-CX-Console", "1")
            .header("Sec-Fetch-Site", "cross-site")
            .send()
            .await
            .unwrap();
        assert_eq!(cross_site.status(), reqwest::StatusCode::FORBIDDEN);

        // 8. Create a multi-platform DB Profile (github + openai + two generic-http instances)
        let create_resp = client
            .post(format!("{external_url}/v1/console/profiles"))
            .header(reqwest::header::COOKIE, &session_cookie)
            .header("X-CX-Console", "1")
            .json(&serde_json::json!({
                "name": "coding-agent",
                "description": "Multi-platform agent profile",
                "allowed_groups": ["eng", "cx-admins"],
                "fallback": "client_passthrough",
                "platforms": [
                    {
                        "id": "github",
                        "provider_id": "github",
                        "preset": "readonly",
                        "secrets": {
                            "token": { "source": "db", "scope": "shared", "name": "coding-agent/github" }
                        }
                    },
                    {
                        "id": "openai",
                        "provider_id": "openai",
                        "preset": "full",
                        "secrets": {
                            "api_key": { "source": "db", "scope": "personal", "name": "openai" }
                        }
                    },
                    {
                        "id": "jira",
                        "provider_id": "generic-http",
                        "params": { "host": "jira.example.com", "env_var": "JIRA_TOKEN" },
                        "preset": "full",
                        "secrets": {
                            "token": { "source": "db", "scope": "shared", "name": "jira-shared" }
                        }
                    },
                    {
                        "id": "billing",
                        "provider_id": "generic-http",
                        "params": { "host": "billing.example.com", "env_var": "BILLING_TOKEN" },
                        "preset": "full"
                    }
                ]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(create_resp.status(), reqwest::StatusCode::CREATED);
        let created: serde_json::Value = create_resp.json().await.unwrap();
        assert_eq!(created["name"], "coding-agent");
        assert_eq!(created["platforms"].as_array().unwrap().len(), 4);
        let rev1 = created["revision"].as_str().unwrap().to_string();

        // 9. Save shared secret and verify secret status flips to configured = true without leaking plaintext
        let save_secret = client
            .post(format!("{external_url}/v1/secrets"))
            .header(reqwest::header::COOKIE, &session_cookie)
            .header("X-CX-Console", "1")
            .json(&serde_json::json!({
                "name": "coding-agent/github",
                "scope": "shared",
                "fields": { "token": "ghp_super_secret" }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(save_secret.status(), reqwest::StatusCode::NO_CONTENT);

        let console_ctx: serde_json::Value = client
            .get(format!("{external_url}/v1/console"))
            .header(reqwest::header::COOKIE, &session_cookie)
            .header("X-CX-Console", "1")
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(console_ctx["email"], "oidc-admin@example.com");
        assert_eq!(console_ctx["avatar_url"], "https://id.example.com/avatar.png");
        assert_eq!(console_ctx["admin"], true);
        let gh_plat = console_ctx["profiles"][0]["platforms"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["id"] == "github")
            .unwrap();
        assert_eq!(gh_plat["secrets"][0]["configured"], true);
        assert!(!console_ctx.to_string().contains("ghp_super_secret"));

        // 10. Stale revision update returns 409; valid revision update succeeds; delete removes profile
        let stale_put = client
            .put(format!("{external_url}/v1/console/profiles/coding-agent"))
            .header(reqwest::header::COOKIE, &session_cookie)
            .header("X-CX-Console", "1")
            .json(&serde_json::json!({
                "revision": "wrong-rev",
                "description": "Updated",
                "allowed_groups": ["eng"],
                "platforms": []
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(stale_put.status(), reqwest::StatusCode::CONFLICT);

        let ok_put = client
            .put(format!("{external_url}/v1/console/profiles/coding-agent"))
            .header(reqwest::header::COOKIE, &session_cookie)
            .header("X-CX-Console", "1")
            .json(&serde_json::json!({
                "revision": rev1,
                "description": "Updated desc",
                "allowed_groups": ["eng", "cx-admins"],
                "platforms": []
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(ok_put.status(), reqwest::StatusCode::OK);

        let del_resp = client
            .delete(format!("{external_url}/v1/console/profiles/coding-agent"))
            .header(reqwest::header::COOKIE, &session_cookie)
            .header("X-CX-Console", "1")
            .send()
            .await
            .unwrap();
        assert_eq!(del_resp.status(), reqwest::StatusCode::NO_CONTENT);

        // 11. Logout revokes token in store and clears session cookie
        let logout_resp = client
            .post(format!("{external_url}/v1/console/auth/logout"))
            .header(reqwest::header::COOKIE, &session_cookie)
            .header("X-CX-Console", "1")
            .send()
            .await
            .unwrap();
        assert_eq!(logout_resp.status(), reqwest::StatusCode::NO_CONTENT);
        assert_eq!(
            cookie_pair_from_set_cookie(logout_resp.headers(), "cx_console_session").as_deref(),
            Some("cx_console_session=")
        );

        let after_logout = client
            .get(format!("{external_url}/v1/console"))
            .header(reqwest::header::COOKIE, &session_cookie)
            .header("X-CX-Console", "1")
            .send()
            .await
            .unwrap();
        assert_eq!(after_logout.status(), reqwest::StatusCode::UNAUTHORIZED);
    }

    struct CustomProviderTestEnv {
        base_url: String,
        admin_token: String,
        member_token: String,
        scoped_admin_token: String,
        state: Arc<ControlPlaneState>,
    }

    async fn spawn_custom_provider_test_server(
        providers_dir: Option<std::path::PathBuf>,
    ) -> CustomProviderTestEnv {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let external_url = format!("http://{addr}");

        let cipher = EnvelopeCipher::from_base64(
            &base64::engine::general_purpose::STANDARD.encode([5u8; 32]),
        )
        .unwrap();
        let store: Arc<dyn ServerStore> = Arc::new(MemoryStore::new(Some(cipher)));
        let registry = ProviderRegistry::new(
            providers_dir,
            true,
            HostPatternValidator {
                allow_private_targets: false,
                allow_apex_wildcard: false,
            },
        )
        .unwrap();

        let admin = store
            .upsert_user(
                "https://idp.example.com",
                "admin-sub",
                "admin@example.com",
                "Admin User",
                None,
                &["cx-admins".into(), "eng".into()],
            )
            .await
            .unwrap();
        let member = store
            .upsert_user(
                "https://idp.example.com",
                "member-sub",
                "member@example.com",
                "Member User",
                None,
                &["eng".into()],
            )
            .await
            .unwrap();

        let now = chrono::Utc::now().timestamp();
        let admin_token = "cx_at_custom_admin".to_string();
        let member_token = "cx_at_custom_member".to_string();
        let scoped_admin_token = "cx_pat_custom_scoped_admin".to_string();
        store
            .insert_access_token(&admin.id, "admin-cli", &admin_token, None, now + 3600)
            .await
            .unwrap();
        store
            .insert_access_token(&member.id, "member-cli", &member_token, None, now + 3600)
            .await
            .unwrap();
        store
            .insert_access_token(
                &admin.id,
                "admin-scoped-pat",
                &scoped_admin_token,
                Some(&["dev".into()]),
                now + 3600,
            )
            .await
            .unwrap();

        let state = Arc::new(ControlPlaneState {
            external_url: external_url.clone(),
            quic_public_addr: "127.0.0.1:8443".into(),
            quic_server_name: "localhost".into(),
            session_ttl_secs: 600,
            cli_access_token_ttl_secs: crate::config::default_cli_access_token_ttl(),
            cli_refresh_token_ttl_secs: None,
            trusted_proxies: vec![],
            admin_groups: vec!["cx-admins".into()],
            signer: SessionSigner::generate(),
            store,
            oidc: None,
            aws_oidc: None,
            oauth2_refresh: None,
            oauth2_pending: tokio::sync::RwLock::new(std::collections::HashMap::new()),
            oauth2_device_pending: tokio::sync::RwLock::new(std::collections::HashMap::new()),
            profiles: Arc::new(ArcSwap::from_pointee(BTreeMap::new())),
            registry,
            profile_write: tokio::sync::Mutex::new(()),
        });

        let app = build_router(Arc::clone(&state));
        tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await
            .unwrap();
        });

        CustomProviderTestEnv {
            base_url: external_url,
            admin_token,
            member_token,
            scoped_admin_token,
            state,
        }
    }

    fn custom_git_manifest(
        id: &str,
        version: &str,
        description: &str,
        extra_passthrough: Option<&str>,
        include_readonly: bool,
    ) -> String {
        let passthrough_block = match extra_passthrough {
            Some(host) => format!("[passthrough]\nhosts = [\"{host}\"]\nports = [443]\n"),
            None => String::new(),
        };
        let readonly_block = if include_readonly {
            r#"
[[presets.readonly]]
effect = "allow"
methods = ["GET", "HEAD"]
hosts = ["{{host}}"]
paths = ["/api/v1/**"]

[[presets.readonly]]
effect = "allow"
methods = ["GET", "POST"]
hosts = ["{{host}}"]
paths = ["/*/*/info/refs", "/*/*/git-upload-pack"]
"#
        } else {
            ""
        };
        format!(
            r#"id = "{id}"
name = "Custom Git"
icon = "code"
version = "{version}"
description = "{description}"
allow_multiple = true

[virtual_key]
format = "random"
prefix = "cg_cx_"
length = 32
charset = "alnum"

[params]
host = {{ required = true, label = "Host" }}
env_var = {{ default = "CUSTOM_GIT_TOKEN", label = "Env Var" }}

[env]
"{{{{env_var}}}}" = "{{{{virtual_key}}}}"

[[git]]
host = "{{{{host}}}}"
rewrite_from = ["git@{{{{host}}}}:", "ssh://git@{{{{host}}}}/"]
username = "x-access-token"

[[inject]]
id = "api-bearer"
hosts = ["{{{{host}}}}"]
mode = "bearer"
accept_schemes = ["Bearer", "token"]
inject_scheme = "Bearer"
secret = "token"

[[inject]]
id = "git-basic"
hosts = ["{{{{host}}}}"]
mode = "basic"
username = "x-access-token"
secret = "token"

{passthrough_block}
{readonly_block}
[[presets.full]]
effect = "allow"
methods = ["*"]
hosts = ["{{{{host}}}}"]
paths = ["/**"]
"#
        )
    }

    #[tokio::test]
    async fn custom_provider_authz_validation_and_protected_ids() {
        let providers_dir =
            std::env::temp_dir().join(format!("cx-file-prov-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&providers_dir).unwrap();
        std::fs::write(
            providers_dir.join("file-only.toml"),
            r#"id = "file-only"
name = "File Provider"
version = "1.0.0"

[virtual_key]
format = "random"
prefix = "fo_cx_"
length = 32
charset = "alnum"

[[inject]]
id = "hdr"
hosts = ["api.fileonly.example.com"]
mode = "bearer"
secret = "token"
"#,
        )
        .unwrap();

        let env = spawn_custom_provider_test_server(Some(providers_dir.clone())).await;
        let client = reqwest::Client::new();
        let valid_toml = custom_git_manifest("custom-forge", "1.0.0", "Custom Forge", None, true);

        // 1. Unauthenticated -> 401
        let unauth = client
            .get(format!("{}/v1/console/providers", env.base_url))
            .send()
            .await
            .unwrap();
        assert_eq!(unauth.status(), reqwest::StatusCode::UNAUTHORIZED);

        // 2. Non-admin & scoped PAT -> 403 on every custom provider endpoint
        for tok in [&env.member_token, &env.scoped_admin_token] {
            let list_resp = client
                .get(format!("{}/v1/console/providers", env.base_url))
                .bearer_auth(tok)
                .send()
                .await
                .unwrap();
            assert_eq!(list_resp.status(), reqwest::StatusCode::FORBIDDEN);

            let val_resp = client
                .post(format!("{}/v1/console/providers/validate", env.base_url))
                .bearer_auth(tok)
                .json(&serde_json::json!({ "manifest_toml": valid_toml }))
                .send()
                .await
                .unwrap();
            assert_eq!(val_resp.status(), reqwest::StatusCode::FORBIDDEN);

            let create_resp = client
                .post(format!("{}/v1/console/providers", env.base_url))
                .bearer_auth(tok)
                .json(&serde_json::json!({ "manifest_toml": valid_toml }))
                .send()
                .await
                .unwrap();
            assert_eq!(create_resp.status(), reqwest::StatusCode::FORBIDDEN);

            let update_resp = client
                .put(format!("{}/v1/console/providers/custom-forge", env.base_url))
                .bearer_auth(tok)
                .json(&serde_json::json!({ "manifest_toml": valid_toml }))
                .send()
                .await
                .unwrap();
            assert_eq!(update_resp.status(), reqwest::StatusCode::FORBIDDEN);

            let delete_resp = client
                .delete(format!("{}/v1/console/providers/custom-forge", env.base_url))
                .bearer_auth(tok)
                .send()
                .await
                .unwrap();
            assert_eq!(delete_resp.status(), reqwest::StatusCode::FORBIDDEN);
        }

        // 3. Protected built-in and file provider IDs -> 409 Conflict
        for protected_id in ["github", "forgejo", "huggingface", "generic-http", "file-only"] {
            let protected_toml =
                custom_git_manifest(protected_id, "1.0.0", "Hijack attempt", None, true);

            let val_resp = client
                .post(format!("{}/v1/console/providers/validate", env.base_url))
                .bearer_auth(&env.admin_token)
                .json(&serde_json::json!({ "manifest_toml": protected_toml }))
                .send()
                .await
                .unwrap();
            assert_eq!(
                val_resp.status(),
                reqwest::StatusCode::CONFLICT,
                "validate should 409 for protected id {protected_id}"
            );

            let post_resp = client
                .post(format!("{}/v1/console/providers", env.base_url))
                .bearer_auth(&env.admin_token)
                .json(&serde_json::json!({ "manifest_toml": protected_toml }))
                .send()
                .await
                .unwrap();
            assert_eq!(
                post_resp.status(),
                reqwest::StatusCode::CONFLICT,
                "create should 409 for protected id {protected_id}"
            );

            let put_resp = client
                .put(format!(
                    "{}/v1/console/providers/{protected_id}",
                    env.base_url
                ))
                .bearer_auth(&env.admin_token)
                .json(&serde_json::json!({ "manifest_toml": protected_toml }))
                .send()
                .await
                .unwrap();
            assert_eq!(
                put_resp.status(),
                reqwest::StatusCode::CONFLICT,
                "update should 409 for protected id {protected_id}"
            );

            let del_resp = client
                .delete(format!(
                    "{}/v1/console/providers/{protected_id}",
                    env.base_url
                ))
                .bearer_auth(&env.admin_token)
                .send()
                .await
                .unwrap();
            assert_eq!(
                del_resp.status(),
                reqwest::StatusCode::CONFLICT,
                "delete should 409 for protected id {protected_id}"
            );
        }

        // 4. Size cap (> 64 KiB) & manifest security validation -> 400 Bad Request
        let oversized = format!("{valid_toml}\n# {}", "a".repeat(65 * 1024));
        let bad_cases = [
            ("oversized", oversized),
            (
                "svg_icon",
                valid_toml.replace(
                    "icon = \"code\"",
                    "icon = \"data:image/svg+xml;base64,PHN2Zz48L3N2Zz4=\"",
                ),
            ),
            (
                "plaintext_http",
                valid_toml.replace("mode = \"bearer\"", "schemes = [\"http\"]\nmode = \"bearer\""),
            ),
            (
                "bad_env_var",
                valid_toml.replace("\"{{env_var}}\" = \"{{virtual_key}}\"", "\"123BAD\" = \"{{virtual_key}}\""),
            ),
            (
                "bad_header",
                valid_toml.replace(
                    "mode = \"bearer\"",
                    "mode = \"header\"\nheader = \"Bad Header:\"",
                ),
            ),
            (
                "private_ip_host",
                valid_toml.replace("hosts = [\"{{host}}\"]", "hosts = [\"127.0.0.1\"]"),
            ),
        ];
        for (label, bad_toml) in bad_cases {
            let resp = client
                .post(format!("{}/v1/console/providers/validate", env.base_url))
                .bearer_auth(&env.admin_token)
                .json(&serde_json::json!({ "manifest_toml": bad_toml }))
                .send()
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                reqwest::StatusCode::BAD_REQUEST,
                "validate should reject {label} with 400"
            );
        }

        // 5. Valid /validate returns 200 with ProviderCatalogEntry (source = "custom")
        let ok_val = client
            .post(format!("{}/v1/console/providers/validate", env.base_url))
            .bearer_auth(&env.admin_token)
            .json(&serde_json::json!({ "manifest_toml": valid_toml }))
            .send()
            .await
            .unwrap();
        assert_eq!(ok_val.status(), reqwest::StatusCode::OK);
        let val_body: serde_json::Value = ok_val.json().await.unwrap();
        assert_eq!(val_body["catalog_entry"]["id"], "custom-forge");
        assert_eq!(val_body["catalog_entry"]["source"], "custom");
        assert_eq!(val_body["catalog_entry"]["allow_multiple"], true);
        assert_eq!(
            val_body["catalog_entry"]["secret_fields"],
            serde_json::json!(["token"])
        );

        let _ = std::fs::remove_dir_all(&providers_dir);
    }

    #[tokio::test]
    async fn custom_provider_lifecycle_multi_mount_hot_reload_and_delete_guard() {
        let env = spawn_custom_provider_test_server(None).await;
        let client = reqwest::Client::new();
        let initial_toml =
            custom_git_manifest("custom-forge", "1.0.0", "Initial Forge", None, true);

        // 1. Create custom provider -> 201 Created
        let create_resp = client
            .post(format!("{}/v1/console/providers", env.base_url))
            .bearer_auth(&env.admin_token)
            .json(&serde_json::json!({ "manifest_toml": initial_toml }))
            .send()
            .await
            .unwrap();
        assert_eq!(create_resp.status(), reqwest::StatusCode::CREATED);
        let created: serde_json::Value = create_resp.json().await.unwrap();
        assert_eq!(created["id"], "custom-forge");
        assert_eq!(created["name"], "Custom Git");
        assert_eq!(created["allow_multiple"], true);
        assert_eq!(created["used_by_profiles"], serde_json::json!([]));
        assert_eq!(created["catalog_entry"]["source"], "custom");
        let created_at = created["created_at"].as_i64().unwrap();

        // Duplicate create -> 409 Conflict
        let dup_resp = client
            .post(format!("{}/v1/console/providers", env.base_url))
            .bearer_auth(&env.admin_token)
            .json(&serde_json::json!({ "manifest_toml": initial_toml }))
            .send()
            .await
            .unwrap();
        assert_eq!(dup_resp.status(), reqwest::StatusCode::CONFLICT);

        // Verify GET /v1/console and GET /v1/console/providers expose custom-forge
        let console_ctx: serde_json::Value = client
            .get(format!("{}/v1/console", env.base_url))
            .bearer_auth(&env.admin_token)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        let ctx_providers = console_ctx["providers"].as_array().unwrap();
        let custom_in_ctx = ctx_providers
            .iter()
            .find(|p| p["id"] == "custom-forge")
            .expect("custom-forge should be in console catalog");
        assert_eq!(custom_in_ctx["source"], "custom");
        assert!(ctx_providers.iter().any(|p| p["id"] == "forgejo" && p["source"] == "builtin"));
        assert!(ctx_providers.iter().any(|p| p["id"] == "huggingface" && p["source"] == "builtin"));

        // 2. Mount TWO instances of custom-forge in a single profile
        let prof_resp = client
            .post(format!("{}/v1/console/profiles", env.base_url))
            .bearer_auth(&env.admin_token)
            .json(&serde_json::json!({
                "name": "multi-custom",
                "description": "Two custom instances",
                "allowed_groups": ["eng", "cx-admins"],
                "fallback": "client_passthrough",
                "platforms": [
                    {
                        "id": "forge-alpha",
                        "provider_id": "custom-forge",
                        "params": { "host": "alpha.git.example.com", "env_var": "ALPHA_GIT_TOKEN" },
                        "preset": "readonly"
                    },
                    {
                        "id": "forge-beta",
                        "provider_id": "custom-forge",
                        "params": { "host": "beta.git.example.com", "env_var": "BETA_GIT_TOKEN" },
                        "preset": "full"
                    }
                ]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(prof_resp.status(), reqwest::StatusCode::CREATED);
        let prof_json: serde_json::Value = prof_resp.json().await.unwrap();
        let rev1 = prof_json["revision"].as_str().unwrap().to_string();

        // GET /v1/console/providers reports deduplicated used_by_profiles
        let list_resp: serde_json::Value = client
            .get(format!("{}/v1/console/providers", env.base_url))
            .bearer_auth(&env.admin_token)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(list_resp.as_array().unwrap().len(), 1);
        assert_eq!(
            list_resp[0]["used_by_profiles"],
            serde_json::json!(["multi-custom"])
        );

        // Session launch includes both custom instances' env vars
        let sess_resp: cx_protocol::CreateSessionResponse = client
            .post(format!("{}/v1/sessions", env.base_url))
            .bearer_auth(&env.member_token)
            .json(&cx_protocol::CreateSessionRequest {
                profile: "multi-custom".into(),
            })
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(sess_resp.client.env_inject.contains_key("ALPHA_GIT_TOKEN"));
        assert!(sess_resp.client.env_inject.contains_key("BETA_GIT_TOKEN"));
        assert!(sess_resp.routing.server_tunnel_hosts.is_empty());

        // 3. PUT edge cases: mismatch -> 400, not found -> 404, breaking update -> 400 + atomic abort
        let mismatch_resp = client
            .put(format!("{}/v1/console/providers/other-id", env.base_url))
            .bearer_auth(&env.admin_token)
            .json(&serde_json::json!({ "manifest_toml": initial_toml }))
            .send()
            .await
            .unwrap();
        assert_eq!(mismatch_resp.status(), reqwest::StatusCode::BAD_REQUEST);

        let missing_toml = custom_git_manifest("missing-id", "1.0.0", "Missing", None, true);
        let not_found_resp = client
            .put(format!("{}/v1/console/providers/missing-id", env.base_url))
            .bearer_auth(&env.admin_token)
            .json(&serde_json::json!({ "manifest_toml": missing_toml }))
            .send()
            .await
            .unwrap();
        assert_eq!(not_found_resp.status(), reqwest::StatusCode::NOT_FOUND);

        // Breaking update: remove `readonly` preset while `forge-alpha` uses `preset = "readonly"`
        let breaking_toml =
            custom_git_manifest("custom-forge", "1.1.0", "Breaking", None, false);
        let break_resp = client
            .put(format!(
                "{}/v1/console/providers/custom-forge",
                env.base_url
            ))
            .bearer_auth(&env.admin_token)
            .json(&serde_json::json!({ "manifest_toml": breaking_toml }))
            .send()
            .await
            .unwrap();
        assert_eq!(break_resp.status(), reqwest::StatusCode::BAD_REQUEST);

        // Verify store & live registry remained at version 1.0.0
        let stored_after_fail = env
            .state
            .store
            .get_custom_provider("custom-forge")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored_after_fail.manifest_toml, initial_toml);

        // 4. Valid live hot-reload update -> 200 OK & immediately visible in live sessions
        let updated_toml = custom_git_manifest(
            "custom-forge",
            "1.1.0",
            "Updated Forge",
            Some("lfs.custom.example.com"),
            true,
        );
        let update_resp = client
            .put(format!(
                "{}/v1/console/providers/custom-forge",
                env.base_url
            ))
            .bearer_auth(&env.admin_token)
            .json(&serde_json::json!({ "manifest_toml": updated_toml }))
            .send()
            .await
            .unwrap();
        assert_eq!(update_resp.status(), reqwest::StatusCode::OK);
        let updated: serde_json::Value = update_resp.json().await.unwrap();
        assert_eq!(updated["version"], "1.1.0");
        assert_eq!(updated["description"], "Updated Forge");
        assert_eq!(updated["created_at"], created_at);
        assert_eq!(
            updated["used_by_profiles"],
            serde_json::json!(["multi-custom"])
        );

        let sess_after: cx_protocol::CreateSessionResponse = client
            .post(format!("{}/v1/sessions", env.base_url))
            .bearer_auth(&env.member_token)
            .json(&cx_protocol::CreateSessionRequest {
                profile: "multi-custom".into(),
            })
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            sess_after
                .routing
                .server_tunnel_hosts
                .contains(&"lfs.custom.example.com".to_string())
        );

        // 5. Block DELETE while attached -> 409 Conflict naming blocking profile
        let blocked_del = client
            .delete(format!(
                "{}/v1/console/providers/custom-forge",
                env.base_url
            ))
            .bearer_auth(&env.admin_token)
            .send()
            .await
            .unwrap();
        assert_eq!(blocked_del.status(), reqwest::StatusCode::CONFLICT);
        let blocked_msg = blocked_del.text().await.unwrap();
        assert!(
            blocked_msg.contains("multi-custom"),
            "expected blocking profile name in 409 message, got: {blocked_msg}"
        );

        // 6. Detach custom-forge from profile, then DELETE -> 204 No Content
        let detach_resp = client
            .put(format!(
                "{}/v1/console/profiles/multi-custom",
                env.base_url
            ))
            .bearer_auth(&env.admin_token)
            .json(&serde_json::json!({
                "revision": rev1,
                "description": "Detached",
                "allowed_groups": ["eng", "cx-admins"],
                "platforms": []
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(detach_resp.status(), reqwest::StatusCode::OK);

        let del_resp = client
            .delete(format!(
                "{}/v1/console/providers/custom-forge",
                env.base_url
            ))
            .bearer_auth(&env.admin_token)
            .send()
            .await
            .unwrap();
        assert_eq!(del_resp.status(), reqwest::StatusCode::NO_CONTENT);

        let del_again = client
            .delete(format!(
                "{}/v1/console/providers/custom-forge",
                env.base_url
            ))
            .bearer_auth(&env.admin_token)
            .send()
            .await
            .unwrap();
        assert_eq!(del_again.status(), reqwest::StatusCode::NOT_FOUND);

        let final_list: Vec<serde_json::Value> = client
            .get(format!("{}/v1/console/providers", env.base_url))
            .bearer_auth(&env.admin_token)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(final_list.is_empty());

        let final_ctx: serde_json::Value = client
            .get(format!("{}/v1/console", env.base_url))
            .bearer_auth(&env.admin_token)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            !final_ctx["providers"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p["id"] == "custom-forge")
        );
    }

    #[tokio::test]
    async fn console_mcp_server_crud_shared_hosts_and_rbac() {
        let providers_dir =
            std::env::temp_dir().join(format!("cx-mcp-crud-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&providers_dir).unwrap();
        let env = spawn_custom_provider_test_server(Some(providers_dir)).await;
        let client = reqwest::Client::new();

        // Create base profile allowing eng group
        let create_prof = client
            .post(format!("{}/v1/console/profiles", env.base_url))
            .bearer_auth(&env.admin_token)
            .json(&serde_json::json!({
                "name": "mcp-ops",
                "description": "MCP profile",
                "allowed_groups": ["eng"],
                "platforms": []
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(create_prof.status(), reqwest::StatusCode::CREATED);

        // Add two MCP servers sharing the same host across distinct paths with different auth modes
        let ops_resp = client
            .post(format!("{}/v1/console/profiles/mcp-ops/mcp", env.base_url))
            .bearer_auth(&env.admin_token)
            .json(&serde_json::json!({
                "id": "ops-mcp",
                "name": "Ops MCP",
                "url": "https://gateway.example.com/ops/mcp",
                "auth_mode": "bearer",
                "secret": { "source": "db", "scope": "shared", "name": "ops_tok" },
                "preset": "readonly"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(ops_resp.status(), reqwest::StatusCode::CREATED);
        let ops_detail: serde_json::Value = ops_resp.json().await.unwrap();
        assert_eq!(ops_detail["spec"]["id"], "ops-mcp");
        assert_eq!(ops_detail["path"], "/ops/mcp");
        assert_eq!(ops_detail["effective_auth_header"], "Authorization");

        let docs_resp = client
            .post(format!("{}/v1/console/profiles/mcp-ops/mcp", env.base_url))
            .bearer_auth(&env.admin_token)
            .json(&serde_json::json!({
                "id": "docs-mcp",
                "name": "Docs MCP",
                "url": "https://gateway.example.com/docs/mcp",
                "auth_mode": "header",
                "auth_header": "X-API-Key",
                "auth_scheme": "",
                "secret": { "source": "db", "scope": "shared", "name": "docs_key" },
                "preset": "discovery"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(docs_resp.status(), reqwest::StatusCode::CREATED);

        // Duplicate endpoint path (even with trailing slash) on the same host returns 400
        let overlap_resp = client
            .post(format!("{}/v1/console/profiles/mcp-ops/mcp", env.base_url))
            .bearer_auth(&env.admin_token)
            .json(&serde_json::json!({
                "id": "overlap-mcp",
                "url": "https://gateway.example.com/ops/mcp/",
                "auth_mode": "none",
                "preset": "none"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(overlap_resp.status(), reqwest::StatusCode::BAD_REQUEST);

        // Permitted non-admin member can GET list & detail, but cannot mutate
        let member_list: Vec<serde_json::Value> = client
            .get(format!("{}/v1/console/profiles/mcp-ops/mcp", env.base_url))
            .bearer_auth(&env.member_token)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(member_list.len(), 2);

        let member_get = client
            .get(format!(
                "{}/v1/console/profiles/mcp-ops/mcp/docs-mcp",
                env.base_url
            ))
            .bearer_auth(&env.member_token)
            .send()
            .await
            .unwrap();
        assert_eq!(member_get.status(), reqwest::StatusCode::OK);

        let member_post = client
            .post(format!("{}/v1/console/profiles/mcp-ops/mcp", env.base_url))
            .bearer_auth(&env.member_token)
            .json(&serde_json::json!({
                "id": "forbidden-mcp",
                "url": "https://other.example.com/mcp",
                "auth_mode": "none",
                "preset": "none"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(member_post.status(), reqwest::StatusCode::FORBIDDEN);

        // Updating profile metadata without `mcp_servers` preserves existing MCP servers
        let profile_before: serde_json::Value = client
            .get(format!("{}/v1/console/profiles/mcp-ops", env.base_url))
            .bearer_auth(&env.admin_token)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(profile_before["mcp_servers"].as_array().unwrap().len(), 2);

        let put_profile = client
            .put(format!("{}/v1/console/profiles/mcp-ops", env.base_url))
            .bearer_auth(&env.admin_token)
            .json(&serde_json::json!({
                "revision": profile_before["revision"],
                "description": "Updated description only",
                "allowed_groups": ["eng"],
                "platforms": []
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(put_profile.status(), reqwest::StatusCode::OK);
        let profile_after: serde_json::Value = put_profile.json().await.unwrap();
        assert_eq!(profile_after["mcp_servers"].as_array().unwrap().len(), 2);

        // PUT update and DELETE cleanup
        let update_ops = client
            .put(format!(
                "{}/v1/console/profiles/mcp-ops/mcp/ops-mcp",
                env.base_url
            ))
            .bearer_auth(&env.admin_token)
            .json(&serde_json::json!({
                "id": "ops-mcp",
                "name": "Ops MCP Updated",
                "url": "https://gateway.example.com/ops/mcp",
                "enabled": false,
                "auth_mode": "none",
                "preset": "full"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(update_ops.status(), reqwest::StatusCode::OK);
        let updated_ops: serde_json::Value = update_ops.json().await.unwrap();
        assert_eq!(updated_ops["spec"]["enabled"], false);
        assert_eq!(updated_ops["spec"]["auth_mode"], "none");

        let del_docs = client
            .delete(format!(
                "{}/v1/console/profiles/mcp-ops/mcp/docs-mcp",
                env.base_url
            ))
            .bearer_auth(&env.admin_token)
            .send()
            .await
            .unwrap();
        assert_eq!(del_docs.status(), reqwest::StatusCode::NO_CONTENT);

        let remaining: Vec<serde_json::Value> = client
            .get(format!("{}/v1/console/profiles/mcp-ops/mcp", env.base_url))
            .bearer_auth(&env.admin_token)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0]["id"], "ops-mcp");
    }

    #[test]
    fn slot_configured_is_per_field_for_multi_field_secrets() {
        use super::{SecretIndex, build_slot_statuses};
        use cx_plugin::{SecretBinding, SecretScope};

        let db = |field: &str| SecretBinding::Db {
            scope: SecretScope::Shared,
            name: "prod/aws".into(),
            field: Some(field.into()),
        };
        let bindings = BTreeMap::from([
            ("access_key_id".to_string(), db("access_key_id")),
            ("secret_access_key".to_string(), db("secret_access_key")),
        ]);
        let slots = vec!["access_key_id".to_string(), "secret_access_key".to_string()];

        // Only the access key has been saved so far.
        let mut index = SecretIndex::new();
        index.insert(
            (SecretScope::Shared, "prod/aws".into()),
            (100, vec!["access_key_id".to_string()]),
        );
        let st = build_slot_statuses(&slots, &bindings, &index, true, true);
        assert!(st.iter().find(|s| s.slot == "access_key_id").unwrap().configured);
        assert!(!st.iter().find(|s| s.slot == "secret_access_key").unwrap().configured);

        // Both fields present.
        index.insert(
            (SecretScope::Shared, "prod/aws".into()),
            (
                101,
                vec!["access_key_id".to_string(), "secret_access_key".to_string()],
            ),
        );
        let st = build_slot_statuses(&slots, &bindings, &index, true, true);
        assert!(st.iter().all(|s| s.configured && s.updated_at == Some(101)));

        // Legacy metadata without field names stays configured; missing secret is unconfigured.
        index.insert((SecretScope::Shared, "prod/aws".into()), (5, vec![]));
        let st = build_slot_statuses(&slots, &bindings, &index, true, true);
        assert!(st.iter().all(|s| s.configured));
        let st = build_slot_statuses(&slots, &bindings, &SecretIndex::new(), true, true);
        assert!(st.iter().all(|s| !s.configured));
    }
}
