use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::Arc;

use arc_swap::ArcSwap;
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use chrono::Utc;
use cx_crypto::{
    SessionClaims, SessionSigner, constant_time_eq_str, generate_random_token, hash_secret_hex,
};
use cx_plugin::{ProviderRegistry, ResolvedProfile, SecretScope};
use cx_protocol::{
    CliLoginPollRequest, CliLoginPollResponse, CliLoginStartRequest, CliLoginStartResponse,
    CliLogoutRequest, CliRefreshTokenRequest, CliRefreshTokenResponse, CreateScopedTokenRequest,
    CreateScopedTokenResponse, CreateSessionRequest, CreateSessionResponse,
    CreateVirtualKeyRequest, CreateVirtualKeyResponse, DeviceSummary, ProfilePlatformSummary,
    ProfileSummary, ScopedTokenSummary, UpsertSecretRequest, UserSummary, VirtualKeySummary,
};
use ipnet::IpNet;
use serde::Deserialize;
use uuid::Uuid;

use crate::aws_oidc::AwsOidcIssuer;
use crate::oauth2_refresh::Oauth2RefreshClient;
use crate::oidc::OidcClient;
use crate::store::{
    AuthPrincipal, CliLoginRecord, RevokeOutcome, SecretMeta, ServerStore, UserRecord,
    WEB_CONSOLE_TOKEN_NAME,
};

pub const CONSOLE_OAUTH2_TX_COOKIE: &str = "cx_oauth2_tx";

pub struct PendingOauth2Connect {
    pub tx_secret_hash: String,
    pub user_id: String,
    pub profile: String,
    pub platform_id: String,
    pub secret_scope: String,
    pub secret_owner_user_id: Option<String>,
    pub secret_name: String,
    pub refresh_token_field: String,
    pub token_url: String,
    pub client_id: String,
    pub client_secret: Option<secrecy::SecretString>,
    pub redirect_uri: String,
    pub pkce_verifier: String,
    pub requested_scopes: Vec<String>,
    pub expires_at: i64,
}

pub struct PendingOauth2DeviceConnect {
    pub user_id: String,
    pub profile: String,
    pub platform_id: String,
    pub secret_scope: String,
    pub secret_owner_user_id: Option<String>,
    pub secret_name: String,
    pub refresh_token_field: String,
    pub token_url: String,
    pub client_id: String,
    pub client_secret: Option<secrecy::SecretString>,
    pub device_code: secrecy::SecretString,
    pub requested_scopes: Vec<String>,
    pub expires_at: i64,
}

pub struct ControlPlaneState {
    pub external_url: String,
    pub quic_public_addr: String,
    pub quic_server_name: String,
    pub session_ttl_secs: u64,
    pub cli_access_token_ttl_secs: u64,
    pub cli_refresh_token_ttl_secs: Option<u64>,
    pub trusted_proxies: Vec<IpNet>,
    pub admin_groups: Vec<String>,
    pub signer: SessionSigner,
    pub store: Arc<dyn ServerStore>,
    pub oidc: Option<Arc<OidcClient>>,
    /// Built-in OIDC issuer used for AWS Web Identity tokens; endpoints are public.
    pub aws_oidc: Option<Arc<AwsOidcIssuer>>,
    pub oauth2_refresh: Option<Arc<Oauth2RefreshClient>>,
    pub oauth2_pending: tokio::sync::RwLock<HashMap<String, PendingOauth2Connect>>,
    pub oauth2_device_pending: tokio::sync::RwLock<HashMap<String, PendingOauth2DeviceConnect>>,
    pub profiles: Arc<ArcSwap<BTreeMap<String, Arc<ResolvedProfile>>>>,
    pub registry: ProviderRegistry,
    pub profile_write: tokio::sync::Mutex<()>,
}

pub fn build_router(state: Arc<ControlPlaneState>) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/.well-known/openid-configuration", get(aws_oidc_discovery))
        .route("/.well-known/jwks.json", get(aws_oidc_jwks))
        .route("/v1/auth/cli/start", post(cli_login_start))
        .route("/auth/cli", get(cli_login_browser_start))
        .route("/v1/auth/oidc/callback", get(oidc_callback))
        .route("/v1/auth/cli/poll", post(cli_login_poll))
        .route("/v1/auth/cli/refresh", post(cli_token_refresh))
        .route("/v1/auth/cli/logout", post(cli_logout))
        .route("/v1/whoami", get(whoami))
        .route("/v1/profiles", get(list_profiles))
        .route("/v1/sessions", post(create_session))
        .route("/v1/sessions/{id}", delete(revoke_session))
        .route(
            "/v1/tokens",
            get(list_scoped_tokens).post(create_scoped_token),
        )
        .route("/v1/tokens/{id}", delete(revoke_scoped_token))
        .route("/v1/devices", get(list_devices))
        .route("/v1/devices/{id}", delete(revoke_device))
        .route(
            "/v1/virtual-keys",
            get(list_virtual_keys).post(create_virtual_key),
        )
        .route("/v1/virtual-keys/{id}", delete(delete_virtual_key))
        .route(
            "/v1/secrets",
            get(list_secrets).post(upsert_secret).delete(delete_secret),
        )
        .merge(crate::console::router())
        .layer(axum::middleware::map_response(
            |mut response: axum::response::Response| async move {
                response
                    .headers_mut()
                    .entry(axum::http::header::CACHE_CONTROL)
                    .or_insert(axum::http::HeaderValue::from_static("no-store"));
                response
            },
        ))
        .with_state(state)
}

async fn healthz() -> &'static str {
    "ok"
}

async fn aws_oidc_discovery(State(state): State<Arc<ControlPlaneState>>) -> Response {
    let Some(issuer) = state.aws_oidc.as_ref() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let mut resp = Json(issuer.discovery_document()).into_response();
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=300"),
    );
    resp
}

async fn aws_oidc_jwks(State(state): State<Arc<ControlPlaneState>>) -> Response {
    let Some(issuer) = state.aws_oidc.as_ref() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    match issuer.jwks_document().await {
        Ok(doc) => {
            let mut resp = Json(doc).into_response();
            resp.headers_mut().insert(
                header::CACHE_CONTROL,
                HeaderValue::from_static("public, max-age=300"),
            );
            resp
        }
        Err(error) => {
            tracing::error!(error = %error, "failed to serve AWS OIDC JWKS");
            (StatusCode::INTERNAL_SERVER_ERROR, error).into_response()
        }
    }
}

fn extract_client_ip(
    peer: SocketAddr,
    headers: &HeaderMap,
    trusted_proxies: &[IpNet],
) -> String {
    let peer_trusted = trusted_proxies.iter().any(|net| net.contains(&peer.ip()));
    if peer_trusted {
        if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
            if let Some(first) = xff.split(',').next().map(str::trim) {
                if !first.is_empty() {
                    return first.to_string();
                }
            }
        }
        if let Some(real_ip) = headers.get("x-real-ip").and_then(|v| v.to_str().ok()) {
            let trimmed = real_ip.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    peer.ip().to_string()
}

pub(crate) const CONSOLE_SESSION_COOKIE: &str = "cx_console_session";
pub(crate) const CONSOLE_OIDC_TX_COOKIE: &str = "cx_oidc_tx";
pub(crate) const CONSOLE_CSRF_HEADER: &str = "x-cx-console";
pub(crate) const WEB_OIDC_PENDING_STATUS: &str = "web_pending";
pub(crate) const WEB_SESSION_TTL_SECS: i64 = 24 * 3600;

pub(crate) fn is_https_external_url(external_url: &str) -> bool {
    external_url
        .trim_start()
        .to_ascii_lowercase()
        .starts_with("https://")
}

pub(crate) fn extract_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    for raw in headers.get_all(header::COOKIE) {
        let Ok(cookie_header) = raw.to_str() else {
            continue;
        };
        for pair in cookie_header.split(';') {
            let Some((k, v)) = pair.trim().split_once('=') else {
                continue;
            };
            if k.trim() == name {
                let value = v.trim();
                if !value.is_empty() {
                    return Some(value.to_string());
                }
            }
        }
    }
    None
}

pub(crate) fn build_cookie(name: &str, value: &str, max_age_secs: i64, secure: bool) -> String {
    let secure_attr = if secure { "; Secure" } else { "" };
    format!(
        "{name}={value}; HttpOnly; SameSite=Lax; Path=/; Max-Age={max_age_secs}{secure_attr}"
    )
}

pub(crate) fn check_console_csrf(headers: &HeaderMap) -> Result<(), (StatusCode, String)> {
    let has_header = headers
        .get(CONSOLE_CSRF_HEADER)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim() == "1");
    if !has_header {
        return Err((
            StatusCode::FORBIDDEN,
            "missing required X-CX-Console header for cookie authentication".into(),
        ));
    }
    if let Some(site) = headers
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
    {
        if site.eq_ignore_ascii_case("cross-site") {
            return Err((
                StatusCode::FORBIDDEN,
                "cross-site cookie authentication is forbidden".into(),
            ));
        }
    }
    Ok(())
}

pub(crate) async fn authenticate_request(
    state: &ControlPlaneState,
    headers: &HeaderMap,
) -> Result<AuthPrincipal, (StatusCode, String)> {
    if let Some(auth) = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        let token = auth
            .strip_prefix("Bearer ")
            .or_else(|| auth.strip_prefix("bearer "))
            .map(str::trim)
            .ok_or((StatusCode::UNAUTHORIZED, "expected Bearer token".into()))?;

        return state
            .store
            .verify_access_token(token)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
            .ok_or((StatusCode::UNAUTHORIZED, "invalid or expired token".into()));
    }

    if let Some(cookie_token) = extract_cookie(headers, CONSOLE_SESSION_COOKIE) {
        check_console_csrf(headers)?;
        return state
            .store
            .verify_access_token(&cookie_token)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
            .ok_or((StatusCode::UNAUTHORIZED, "invalid or expired session".into()));
    }

    Err((StatusCode::UNAUTHORIZED, "missing Authorization header".into()))
}

fn is_admin_principal(state: &ControlPlaneState, principal: &AuthPrincipal) -> bool {
    principal.allowed_profiles.is_none()
        && principal
            .user
            .groups
            .iter()
            .any(|group| state.admin_groups.contains(group))
}

fn scoped_token_within_allowed(allowed: &[String], target_profiles: Option<&[String]>) -> bool {
    match target_profiles {
        Some(profiles) if !profiles.is_empty() => {
            profiles.iter().all(|profile| allowed.contains(profile))
        }
        _ => false,
    }
}

fn to_user_summary(u: &UserRecord) -> UserSummary {
    UserSummary {
        id: u.id.clone(),
        email: u.email.clone(),
        display_name: u.display_name.clone(),
        avatar_url: u.avatar_url.clone(),
        groups: u.groups.clone(),
    }
}

// --- OIDC Server-Relayed CLI Login ---

fn clean_device_field(value: Option<&str>, max_chars: usize) -> Option<String> {
    let trimmed = value?.trim();
    if trimmed.is_empty() {
        return None;
    }
    let cleaned: String = trimmed
        .chars()
        .filter(|c| !c.is_control())
        .take(max_chars)
        .collect();
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

async fn cli_login_start(
    State(state): State<Arc<ControlPlaneState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Option<Json<CliLoginStartRequest>>,
) -> Result<Json<CliLoginStartResponse>, (StatusCode, String)> {
    if state.oidc.is_none() {
        return Err((
            StatusCode::BAD_REQUEST,
            "OIDC is not configured on this server; use `cx login --token <pat>`".into(),
        ));
    }
    let meta = body.map(|Json(req)| req).unwrap_or_default();
    let client_ip = Some(extract_client_ip(peer, &headers, &state.trusted_proxies));
    let login_id = Uuid::new_v4().to_string();
    let user_code = format!(
        "{}-{}",
        generate_random_token("", 4).to_ascii_uppercase(),
        generate_random_token("", 4).to_ascii_uppercase()
    );
    let poll_secret = generate_random_token("cxpoll_", 32);
    let oidc_state = generate_random_token("cxst_", 24);
    let oidc_nonce = generate_random_token("cxnc_", 24);
    let pkce_verifier = generate_random_token("", 48);
    let expires_in_secs = 300u64;
    let expires_at = Utc::now().timestamp() + expires_in_secs as i64;

    state
        .store
        .create_cli_login(&CliLoginRecord {
            login_id: login_id.clone(),
            user_code: user_code.clone(),
            poll_secret_hash: hash_secret_hex(&poll_secret),
            oidc_state,
            oidc_nonce,
            pkce_verifier,
            status: "pending".into(),
            approved_token: None,
            approved_access_token_expires_at: None,
            approved_refresh_token: None,
            approved_user_id: None,
            device_name: clean_device_field(meta.device_name.as_deref(), 128),
            device_os: clean_device_field(meta.os.as_deref(), 64),
            device_arch: clean_device_field(meta.arch.as_deref(), 64),
            device_cli_version: clean_device_field(meta.cli_version.as_deref(), 64),
            client_ip,
            expires_at,
        })
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let verification_url = format!(
        "{}/auth/cli?code={}",
        state.external_url.trim_end_matches('/'),
        user_code
    );

    Ok(Json(CliLoginStartResponse {
        login_id,
        user_code,
        poll_secret,
        verification_url,
        expires_in_secs,
    }))
}

#[derive(Deserialize)]
struct BrowserLoginQuery {
    code: Option<String>,
}

async fn cli_login_browser_start(
    State(state): State<Arc<ControlPlaneState>>,
    Query(q): Query<BrowserLoginQuery>,
) -> Response {
    let Some(oidc) = state.oidc.as_ref() else {
        return cli_auth_redirect("error", Some("oidc_not_configured"), None, None);
    };

    let code = q
        .code
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let Some(code) = code else {
        return cli_auth_redirect("error", Some("missing_code"), None, None);
    };

    let rec = match state.store.get_cli_login_by_code(code).await {
        Ok(Some(rec)) => rec,
        Ok(None) => {
            return cli_auth_redirect("error", Some("invalid_code"), None, None);
        }
        Err(error) => {
            tracing::error!(%error, "failed loading CLI login by code");
            return cli_auth_redirect("error", Some("server_error"), None, None);
        }
    };

    if rec.status != "pending" || Utc::now().timestamp() > rec.expires_at {
        return cli_auth_redirect("warning", Some("expired"), None, None);
    }

    match oidc
        .build_authorize_url(&rec.oidc_state, &rec.oidc_nonce, &rec.pkce_verifier)
        .await
    {
        Ok(auth_url) => Redirect::temporary(&auth_url).into_response(),
        Err(error) => {
            tracing::warn!(%error, "failed building OIDC authorize URL for CLI login");
            cli_auth_redirect("error", Some("provider_unreachable"), None, None)
        }
    }
}

#[derive(Deserialize)]
struct OidcCallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

fn truncate_param(value: &str, max_chars: usize) -> &str {
    match value.char_indices().nth(max_chars) {
        Some((idx, _)) => &value[..idx],
        None => value,
    }
}

fn cli_auth_redirect(
    status: &str,
    code: Option<&str>,
    email: Option<&str>,
    name: Option<&str>,
) -> Response {
    let mut url = reqwest::Url::parse("http://localhost/").expect("static base url");
    {
        let mut qp = url.query_pairs_mut();
        qp.append_pair("status", status);
        if let Some(code) = code.filter(|s| !s.is_empty()) {
            qp.append_pair("code", code);
        }
        if let Some(email) = email.map(str::trim).filter(|s| !s.is_empty()) {
            qp.append_pair("email", truncate_param(email, 256));
        }
        if let Some(name) = name.map(str::trim).filter(|s| !s.is_empty()) {
            qp.append_pair("name", truncate_param(name, 256));
        }
    }
    let query = url.query().unwrap_or("");
    Redirect::to(&format!("/#/cli-auth?{query}")).into_response()
}

fn web_oidc_error_redirect(code: &str, secure: bool) -> Response {
    let mut response = Redirect::to(&format!("/?auth_error={code}")).into_response();
    if let Ok(clear_tx) = HeaderValue::from_str(&build_cookie(CONSOLE_OIDC_TX_COOKIE, "", 0, secure))
    {
        response.headers_mut().append(header::SET_COOKIE, clear_tx);
    }
    response
}

async fn oidc_callback(
    State(state): State<Arc<ControlPlaneState>>,
    headers: HeaderMap,
    Query(q): Query<OidcCallbackQuery>,
) -> Response {
    let Some(oidc) = state.oidc.as_ref() else {
        return cli_auth_redirect("error", Some("oidc_not_configured"), None, None);
    };

    let secure = is_https_external_url(&state.external_url);
    let Some(state_param) = q.state.as_deref() else {
        return cli_auth_redirect("error", Some("missing_state"), None, None);
    };

    let rec = match state.store.get_cli_login_by_state(state_param).await {
        Ok(rec) => rec,
        Err(error) => {
            tracing::error!(%error, "failed loading OIDC login state");
            return cli_auth_redirect("error", Some("server_error"), None, None);
        }
    };

    let Some(rec) = rec else {
        if state_param.starts_with("cxweb_") {
            return web_oidc_error_redirect("oidc_expired", secure);
        }
        return cli_auth_redirect("warning", Some("invalid_state"), None, None);
    };

    if rec.status == WEB_OIDC_PENDING_STATUS || rec.oidc_state.starts_with("cxweb_") {
        if rec.status != WEB_OIDC_PENDING_STATUS {
            return web_oidc_error_redirect("oidc_expired", secure);
        }
        let tx_ok = extract_cookie(&headers, CONSOLE_OIDC_TX_COOKIE)
            .is_some_and(|tx| constant_time_eq_str(&hash_secret_hex(&tx), &rec.poll_secret_hash));
        if !tx_ok {
            return web_oidc_error_redirect("oidc_invalid_session", secure);
        }

        if let Some(err_code) = q.error.as_deref() {
            let _ = state
                .store
                .consume_cli_login_if_status(&rec.login_id, WEB_OIDC_PENDING_STATUS)
                .await;
            tracing::warn!(
                error = %err_code,
                description = ?q.error_description,
                "web console OIDC provider returned error"
            );
            let mapped = if err_code == "access_denied" {
                "oidc_access_denied"
            } else {
                "oidc_failed"
            };
            return web_oidc_error_redirect(mapped, secure);
        }

        if Utc::now().timestamp() > rec.expires_at {
            let _ = state
                .store
                .consume_cli_login_if_status(&rec.login_id, WEB_OIDC_PENDING_STATUS)
                .await;
            return web_oidc_error_redirect("oidc_expired", secure);
        }

        let Some(code) = q.code.as_deref() else {
            return web_oidc_error_redirect("oidc_failed", secure);
        };

        let claimed = match state
            .store
            .consume_cli_login_if_status(&rec.login_id, WEB_OIDC_PENDING_STATUS)
            .await
        {
            Ok(claimed) => claimed,
            Err(error) => {
                tracing::error!(%error, "failed claiming web console OIDC login");
                return web_oidc_error_redirect("oidc_failed", secure);
            }
        };
        if !claimed {
            return web_oidc_error_redirect("oidc_expired", secure);
        }

        let identity = match oidc
            .exchange_and_verify(code, &rec.pkce_verifier, &rec.oidc_nonce)
            .await
        {
            Ok(id) => id,
            Err(err) => {
                tracing::warn!(error = %err, "web console OIDC token verification failed");
                return web_oidc_error_redirect("oidc_verification_failed", secure);
            }
        };

        let user = match state
            .store
            .upsert_user(
                &identity.issuer,
                &identity.subject,
                &identity.email,
                &identity.display_name,
                identity.avatar_url.as_deref(),
                &identity.groups,
            )
            .await
        {
            Ok(user) => user,
            Err(error) => {
                tracing::error!(%error, "failed upserting user during web console OIDC login");
                return web_oidc_error_redirect("oidc_failed", secure);
            }
        };

        let raw_access_token = generate_random_token("cx_web_", 40);
        let token_exp = Utc::now().timestamp() + WEB_SESSION_TTL_SECS;
        if let Err(error) = state
            .store
            .insert_access_token(
                &user.id,
                WEB_CONSOLE_TOKEN_NAME,
                &raw_access_token,
                None,
                token_exp,
            )
            .await
        {
            tracing::error!(%error, "failed creating web console access token");
            return web_oidc_error_redirect("oidc_failed", secure);
        }

        let mut response = Redirect::to("/").into_response();
        let session_cookie = build_cookie(
            CONSOLE_SESSION_COOKIE,
            &raw_access_token,
            WEB_SESSION_TTL_SECS,
            secure,
        );
        let clear_tx_cookie = build_cookie(CONSOLE_OIDC_TX_COOKIE, "", 0, secure);
        if let Ok(val) = HeaderValue::from_str(&session_cookie) {
            response.headers_mut().append(header::SET_COOKIE, val);
        }
        if let Ok(val) = HeaderValue::from_str(&clear_tx_cookie) {
            response.headers_mut().append(header::SET_COOKIE, val);
        }
        return response;
    }

    if let Some(err_code) = q.error.as_deref() {
        tracing::warn!(
            error = %err_code,
            description = ?q.error_description,
            "CLI OIDC provider returned error"
        );
        let code = if err_code == "access_denied" {
            "access_denied"
        } else {
            "provider_error"
        };
        return cli_auth_redirect("error", Some(code), None, None);
    }

    if rec.status != "pending" || Utc::now().timestamp() > rec.expires_at {
        return cli_auth_redirect("warning", Some("expired"), None, None);
    }

    let Some(code) = q.code else {
        return cli_auth_redirect("error", Some("missing_code"), None, None);
    };

    let identity = match oidc
        .exchange_and_verify(&code, &rec.pkce_verifier, &rec.oidc_nonce)
        .await
    {
        Ok(id) => id,
        Err(error) => {
            tracing::warn!(%error, "CLI OIDC token verification failed");
            return cli_auth_redirect("error", Some("verification_failed"), None, None);
        }
    };

    let user = match state
        .store
        .upsert_user(
            &identity.issuer,
            &identity.subject,
            &identity.email,
            &identity.display_name,
            identity.avatar_url.as_deref(),
            &identity.groups,
        )
        .await
    {
        Ok(user) => user,
        Err(error) => {
            tracing::error!(%error, "failed upserting user during CLI OIDC callback");
            return cli_auth_redirect("error", Some("server_error"), None, None);
        }
    };

    let now = Utc::now().timestamp();
    let device_name = rec.device_name.as_deref().unwrap_or("CLI device");
    let device_id = match state
        .store
        .create_device(
            &user.id,
            device_name,
            rec.device_os.as_deref(),
            rec.device_arch.as_deref(),
            rec.device_cli_version.as_deref(),
            rec.client_ip.as_deref(),
        )
        .await
    {
        Ok(id) => id,
        Err(error) => {
            tracing::error!(%error, "failed creating CLI device record");
            return cli_auth_redirect("error", Some("server_error"), None, None);
        }
    };

    let raw_access_token = generate_random_token("cx_at_", 40);
    let token_exp = now + state.cli_access_token_ttl_secs.max(60) as i64;
    if let Err(error) = state
        .store
        .insert_access_token_for_device(
            &user.id,
            "oidc-cli-login",
            &raw_access_token,
            None,
            token_exp,
            Some(&device_id),
        )
        .await
    {
        tracing::error!(%error, "failed storing CLI access token");
        return cli_auth_redirect("error", Some("server_error"), None, None);
    }

    let raw_refresh_token = generate_random_token("cx_rt_", 48);
    let refresh_exp = state
        .cli_refresh_token_ttl_secs
        .filter(|&ttl| ttl > 0)
        .map(|ttl| now + ttl as i64);
    if let Err(error) = state
        .store
        .insert_refresh_token(
            &user.id,
            "oidc-cli-login",
            &raw_refresh_token,
            refresh_exp,
            Some(&device_id),
        )
        .await
    {
        tracing::error!(%error, "failed storing CLI refresh token");
        return cli_auth_redirect("error", Some("server_error"), None, None);
    }

    if let Err(error) = state
        .store
        .approve_cli_login(
            &rec.login_id,
            &user.id,
            &raw_access_token,
            Some(token_exp),
            Some(&raw_refresh_token),
        )
        .await
    {
        tracing::error!(%error, "failed approving CLI login");
        return cli_auth_redirect("error", Some("server_error"), None, None);
    }

    cli_auth_redirect("ok", None, Some(&user.email), Some(&user.display_name))
}

async fn cli_login_poll(
    State(state): State<Arc<ControlPlaneState>>,
    Json(req): Json<CliLoginPollRequest>,
) -> Result<Json<CliLoginPollResponse>, (StatusCode, String)> {
    let rec = state
        .store
        .get_cli_login_by_id(&req.login_id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .ok_or((StatusCode::NOT_FOUND, "unknown login_id".into()))?;

    if rec.status == WEB_OIDC_PENDING_STATUS {
        return Err((StatusCode::BAD_REQUEST, "not a CLI login session".into()));
    }

    if !constant_time_eq_str(&hash_secret_hex(&req.poll_secret), &rec.poll_secret_hash) {
        return Err((StatusCode::UNAUTHORIZED, "invalid poll_secret".into()));
    }

    if Utc::now().timestamp() > rec.expires_at && rec.status == "pending" {
        return Ok(Json(CliLoginPollResponse {
            status: "expired".into(),
            access_token: None,
            access_token_expires_at: None,
            refresh_token: None,
            user: None,
        }));
    }

    if rec.status == "approved" {
        let user = match rec.approved_user_id.as_deref() {
            Some(uid) => state
                .store
                .get_user_by_id(uid)
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
                .map(|u| to_user_summary(&u)),
            None => None,
        };
        let _ = state.store.consume_cli_login(&rec.login_id).await;
        return Ok(Json(CliLoginPollResponse {
            status: "approved".into(),
            access_token: rec.approved_token,
            access_token_expires_at: rec.approved_access_token_expires_at,
            refresh_token: rec.approved_refresh_token,
            user,
        }));
    }

    Ok(Json(CliLoginPollResponse {
        status: rec.status,
        access_token: None,
        access_token_expires_at: None,
        refresh_token: None,
        user: None,
    }))
}

async fn cli_token_refresh(
    State(state): State<Arc<ControlPlaneState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<CliRefreshTokenRequest>,
) -> Result<Json<CliRefreshTokenResponse>, (StatusCode, String)> {
    let raw_rt = req.refresh_token.trim();
    if raw_rt.is_empty() || !raw_rt.starts_with("cx_rt_") {
        return Err((StatusCode::UNAUTHORIZED, "invalid or expired refresh token".into()));
    }

    let now = Utc::now().timestamp();
    let new_access_token = generate_random_token("cx_at_", 40);
    let new_access_expires_at = now + state.cli_access_token_ttl_secs.max(60) as i64;
    let new_refresh_token = generate_random_token("cx_rt_", 48);
    let new_refresh_expires_at = state
        .cli_refresh_token_ttl_secs
        .filter(|&ttl| ttl > 0)
        .map(|ttl| now + ttl as i64);
    let client_ip = Some(extract_client_ip(peer, &headers, &state.trusted_proxies));

    let user = state
        .store
        .rotate_refresh_token(
            raw_rt,
            &new_refresh_token,
            new_refresh_expires_at,
            &new_access_token,
            new_access_expires_at,
            client_ip.as_deref(),
        )
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let Some(_user) = user else {
        return Err((StatusCode::UNAUTHORIZED, "invalid or expired refresh token".into()));
    };

    Ok(Json(CliRefreshTokenResponse {
        access_token: new_access_token,
        access_token_expires_at: new_access_expires_at,
        refresh_token: new_refresh_token,
    }))
}

async fn cli_logout(
    State(state): State<Arc<ControlPlaneState>>,
    headers: HeaderMap,
    body: Option<Json<CliLogoutRequest>>,
) -> Result<StatusCode, (StatusCode, String)> {
    if let Some(auth_val) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        if let Some(raw_at) = auth_val.strip_prefix("Bearer ").map(str::trim)
            && !raw_at.is_empty()
        {
            let _ = state.store.revoke_access_token(raw_at).await;
        }
    }
    if let Some(Json(req)) = body {
        if let Some(raw_rt) = req.refresh_token.as_deref().map(str::trim)
            && !raw_rt.is_empty()
        {
            let _ = state.store.revoke_refresh_token(raw_rt).await;
        }
    }
    Ok(StatusCode::NO_CONTENT)
}

// --- Identity, Profiles, Sessions & Keys ---

async fn whoami(
    State(state): State<Arc<ControlPlaneState>>,
    headers: HeaderMap,
) -> Result<Json<UserSummary>, (StatusCode, String)> {
    let principal = authenticate_request(&state, &headers).await?;
    Ok(Json(to_user_summary(&principal.user)))
}

async fn list_profiles(
    State(state): State<Arc<ControlPlaneState>>,
    headers: HeaderMap,
) -> Result<Json<Vec<ProfileSummary>>, (StatusCode, String)> {
    let principal = authenticate_request(&state, &headers).await?;
    let list = state
        .profiles
        .load()
        .values()
        .filter(|p| {
            let group_ok = p.user_has_access(
                &principal.user.id,
                &principal.user.email,
                &principal.user.groups,
            );
            let scope_ok = principal
                .allowed_profiles
                .as_ref()
                .map(|allowed| allowed.iter().any(|a| a == &p.name))
                .unwrap_or(true);
            group_ok && scope_ok
        })
        .map(|p| ProfileSummary {
            name: p.name.clone(),
            description: p.description.clone(),
            platforms: p
                .platforms
                .values()
                .map(|plat| ProfilePlatformSummary {
                    id: plat.id.clone(),
                    provider_id: plat.provider_id.clone(),
                    inject_hosts: plat.inject_hosts.clone(),
                    server_tunnel_hosts: plat.server_tunnel_hosts.clone(),
                })
                .collect(),
            inject_hosts: p.routing.inject_hosts.clone(),
            server_tunnel_hosts: p.routing.server_tunnel_hosts.clone(),
            default_action: p.routing.default_action,
        })
        .collect();
    Ok(Json(list))
}

async fn create_session(
    State(state): State<Arc<ControlPlaneState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<CreateSessionRequest>,
) -> Result<Json<CreateSessionResponse>, (StatusCode, String)> {
    let principal = authenticate_request(&state, &headers).await?;
    let profile = state
        .profiles
        .load_full()
        .get(&req.profile)
        .cloned()
        .ok_or((
            StatusCode::NOT_FOUND,
            format!("profile '{}' not found", req.profile),
        ))?;

    if !profile.user_has_access(
        &principal.user.id,
        &principal.user.email,
        &principal.user.groups,
    ) {
        return Err((
            StatusCode::FORBIDDEN,
            format!("user lacks RBAC access to profile '{}'", req.profile),
        ));
    }
    if let Some(allowed) = &principal.allowed_profiles {
        if !allowed.iter().any(|p| p == &req.profile) {
            return Err((
                StatusCode::FORBIDDEN,
                format!("scoped token cannot access profile '{}'", req.profile),
            ));
        }
    }

    let session_id = format!("sess_{}", Uuid::new_v4().simple());
    let ephemeral_vks = profile.generate_ephemeral_virtual_keys();
    let vk_hashes: BTreeMap<String, String> = ephemeral_vks
        .iter()
        .map(|(platform_id, vk)| (platform_id.clone(), hash_secret_hex(vk)))
        .collect();
    let now = Utc::now().timestamp();
    let exp = now + state.session_ttl_secs as i64;
    let client_ip = extract_client_ip(peer, &headers, &state.trusted_proxies);
    if let Some(ref device_id) = principal.device_id {
        let _ = state.store.touch_device(device_id, Some(&client_ip)).await;
    }

    let claims = SessionClaims {
        sid: session_id.clone(),
        uid: principal.user.id.clone(),
        email: principal.user.email.clone(),
        groups: principal.user.groups.clone(),
        profile: profile.name.clone(),
        vk_hashes,
        client_ip,
        iat: now,
        exp,
    };

    let session_token = state
        .signer
        .sign(&claims)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let client = profile.build_client_launch_spec(&ephemeral_vks);

    Ok(Json(CreateSessionResponse {
        session_id,
        session_token,
        expires_at: exp,
        quic_endpoint: state.quic_public_addr.clone(),
        quic_server_name: state.quic_server_name.clone(),
        profile: profile.name.clone(),
        routing: profile.routing.clone(),
        client,
    }))
}

async fn revoke_session(
    State(state): State<Arc<ControlPlaneState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    let _ = authenticate_request(&state, &headers).await?;
    state
        .store
        .revoke_session(&id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(StatusCode::NO_CONTENT)
}

async fn list_scoped_tokens(
    State(state): State<Arc<ControlPlaneState>>,
    headers: HeaderMap,
) -> Result<Json<Vec<ScopedTokenSummary>>, (StatusCode, String)> {
    let principal = authenticate_request(&state, &headers).await?;
    let mut tokens = state
        .store
        .list_access_tokens_for_user(&principal.user.id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    if let Some(allowed) = &principal.allowed_profiles {
        tokens.retain(|tok| scoped_token_within_allowed(allowed, tok.allowed_profiles.as_deref()));
    }

    Ok(Json(tokens))
}

async fn create_scoped_token(
    State(state): State<Arc<ControlPlaneState>>,
    headers: HeaderMap,
    Json(req): Json<CreateScopedTokenRequest>,
) -> Result<Json<CreateScopedTokenResponse>, (StatusCode, String)> {
    let principal = authenticate_request(&state, &headers).await?;
    let name = req.name.trim();
    if name.is_empty() || name.len() > 128 {
        return Err((
            StatusCode::BAD_REQUEST,
            "token name must be between 1 and 128 characters".into(),
        ));
    }
    if name == WEB_CONSOLE_TOKEN_NAME {
        return Err((StatusCode::BAD_REQUEST, "token name is reserved".into()));
    }
    if principal.allowed_profiles.as_ref().is_some_and(|allowed| {
        req.profiles.is_empty()
            || req
                .profiles
                .iter()
                .any(|profile| !allowed.contains(profile))
    }) {
        return Err((
            StatusCode::FORBIDDEN,
            "token cannot grant broader profile access".into(),
        ));
    }
    let profiles = state.profiles.load_full();
    for p in &req.profiles {
        let Some(prof) = profiles.get(p) else {
            return Err((StatusCode::NOT_FOUND, format!("profile '{p}' not found")));
        };
        if !prof.user_has_access(
            &principal.user.id,
            &principal.user.email,
            &principal.user.groups,
        ) {
            return Err((
                StatusCode::FORBIDDEN,
                format!("cannot grant access to profile '{p}'"),
            ));
        }
    }

    let raw_token = generate_random_token("cx_pat_", 40);
    let ttl = req.ttl_secs.unwrap_or(30 * 24 * 3600);
    let ttl_i64 = i64::try_from(ttl)
        .ok()
        .filter(|seconds| *seconds > 0)
        .ok_or((StatusCode::BAD_REQUEST, "invalid token lifetime".into()))?;
    let expires_at = Utc::now()
        .timestamp()
        .checked_add(ttl_i64)
        .ok_or((StatusCode::BAD_REQUEST, "invalid token lifetime".into()))?;
    let profiles_opt = if req.profiles.is_empty() {
        None
    } else {
        Some(req.profiles.as_slice())
    };
    let id = state
        .store
        .insert_access_token(
            &principal.user.id,
            name,
            &raw_token,
            profiles_opt,
            expires_at,
        )
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    Ok(Json(CreateScopedTokenResponse {
        id,
        token: raw_token,
        expires_at,
    }))
}

async fn revoke_scoped_token(
    State(state): State<Arc<ControlPlaneState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    let principal = authenticate_request(&state, &headers).await?;
    if let Some(allowed) = &principal.allowed_profiles {
        let own_tokens = state
            .store
            .list_access_tokens_for_user(&principal.user.id)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        if let Some(target) = own_tokens.iter().find(|tok| tok.id == id) {
            if !scoped_token_within_allowed(allowed, target.allowed_profiles.as_deref()) {
                return Err((
                    StatusCode::FORBIDDEN,
                    "scoped token cannot revoke a token with broader profile access".into(),
                ));
            }
        }
    }

    let is_admin = is_admin_principal(&state, &principal);
    match state
        .store
        .revoke_access_token_by_id(&id, &principal.user.id, is_admin)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
    {
        RevokeOutcome::Revoked => Ok(StatusCode::NO_CONTENT),
        RevokeOutcome::NotFound => Err((StatusCode::NOT_FOUND, "token not found".into())),
        RevokeOutcome::Forbidden => {
            Err((StatusCode::FORBIDDEN, "forbidden to revoke this token".into()))
        }
    }
}

#[derive(Deserialize)]
struct ListDevicesQuery {
    #[serde(default)]
    scope: Option<String>,
}

async fn list_devices(
    State(state): State<Arc<ControlPlaneState>>,
    headers: HeaderMap,
    Query(query): Query<ListDevicesQuery>,
) -> Result<Json<Vec<DeviceSummary>>, (StatusCode, String)> {
    let principal = authenticate_request(&state, &headers).await?;
    let all_users = matches!(query.scope.as_deref(), Some("all"));
    let is_admin = is_admin_principal(&state, &principal);
    if all_users && !is_admin {
        return Err((
            StatusCode::FORBIDDEN,
            "admin privileges required to list all users' devices".into(),
        ));
    }
    let filter_user = if all_users {
        None
    } else {
        Some(principal.user.id.as_str())
    };
    let devices = state
        .store
        .list_devices(filter_user)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(devices))
}

async fn revoke_device(
    State(state): State<Arc<ControlPlaneState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    let principal = authenticate_request(&state, &headers).await?;
    if principal.allowed_profiles.is_some() {
        return Err((
            StatusCode::FORBIDDEN,
            "scoped token cannot revoke logged-in devices".into(),
        ));
    }
    let is_admin = is_admin_principal(&state, &principal);
    match state
        .store
        .revoke_device_by_id(&id, &principal.user.id, is_admin)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
    {
        RevokeOutcome::Revoked => Ok(StatusCode::NO_CONTENT),
        RevokeOutcome::NotFound => Err((StatusCode::NOT_FOUND, "device not found".into())),
        RevokeOutcome::Forbidden => {
            Err((StatusCode::FORBIDDEN, "forbidden to revoke this device".into()))
        }
    }
}

#[derive(Deserialize)]
struct ListVirtualKeysQuery {
    profile: Option<String>,
}

async fn list_virtual_keys(
    State(state): State<Arc<ControlPlaneState>>,
    headers: HeaderMap,
    Query(query): Query<ListVirtualKeysQuery>,
) -> Result<Json<Vec<VirtualKeySummary>>, (StatusCode, String)> {
    let principal = authenticate_request(&state, &headers).await?;
    let profile_filter = query
        .profile
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    if let (Some(profile), Some(allowed)) = (&profile_filter, &principal.allowed_profiles) {
        if !allowed.contains(profile) {
            return Err((
                StatusCode::FORBIDDEN,
                format!("token cannot access profile '{profile}'"),
            ));
        }
    }

    let mut keys = state
        .store
        .list_virtual_keys_for_user(&principal.user.id, profile_filter.as_deref())
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    if let Some(allowed) = &principal.allowed_profiles {
        keys.retain(|vk| allowed.contains(&vk.profile_name));
    }

    Ok(Json(keys))
}

async fn delete_virtual_key(
    State(state): State<Arc<ControlPlaneState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    let principal = authenticate_request(&state, &headers).await?;
    if let Some(allowed) = &principal.allowed_profiles {
        let own_keys = state
            .store
            .list_virtual_keys_for_user(&principal.user.id, None)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        if let Some(target) = own_keys.iter().find(|vk| vk.id == id) {
            if !allowed.contains(&target.profile_name) {
                return Err((
                    StatusCode::FORBIDDEN,
                    format!(
                        "scoped token cannot revoke virtual key for profile '{}'",
                        target.profile_name
                    ),
                ));
            }
        }
    }

    let is_admin = is_admin_principal(&state, &principal);
    match state
        .store
        .delete_virtual_key_by_id(&id, &principal.user.id, is_admin)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
    {
        RevokeOutcome::Revoked => Ok(StatusCode::NO_CONTENT),
        RevokeOutcome::NotFound => Err((StatusCode::NOT_FOUND, "virtual key not found".into())),
        RevokeOutcome::Forbidden => Err((
            StatusCode::FORBIDDEN,
            "forbidden to revoke this virtual key".into(),
        )),
    }
}

async fn create_virtual_key(
    State(state): State<Arc<ControlPlaneState>>,
    headers: HeaderMap,
    Json(req): Json<CreateVirtualKeyRequest>,
) -> Result<Json<CreateVirtualKeyResponse>, (StatusCode, String)> {
    let principal = authenticate_request(&state, &headers).await?;
    let profile = state
        .profiles
        .load_full()
        .get(&req.profile)
        .cloned()
        .ok_or((
            StatusCode::NOT_FOUND,
            format!("profile '{}' not found", req.profile),
        ))?;
    if !profile.user_has_access(
        &principal.user.id,
        &principal.user.email,
        &principal.user.groups,
    ) {
        return Err((StatusCode::FORBIDDEN, "forbidden for this profile".into()));
    }

    if principal
        .allowed_profiles
        .as_ref()
        .is_some_and(|allowed| !allowed.contains(&req.profile))
    {
        return Err((
            StatusCode::FORBIDDEN,
            "token cannot access this profile".into(),
        ));
    }
    let (target_id, vk_spec) = match req.platform.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(plat_id) => {
            if let Some(plat) = profile.platforms.get(plat_id) {
                (&plat.id, &plat.virtual_key)
            } else if let Some(mcp) = profile.mcp_servers.get(plat_id) {
                (&mcp.id, &mcp.virtual_key)
            } else {
                return Err((
                    StatusCode::NOT_FOUND,
                    format!("platform '{}' not found in profile '{}'", plat_id, profile.name),
                ));
            }
        }
        None if profile.platforms.len() == 1 => {
            let plat = profile.platforms.values().next().unwrap();
            (&plat.id, &plat.virtual_key)
        }
        None if profile.platforms.is_empty() => {
            return Err((
                StatusCode::BAD_REQUEST,
                format!("profile '{}' has no attached platforms", profile.name),
            ));
        }
        None => {
            return Err((
                StatusCode::BAD_REQUEST,
                format!(
                    "profile '{}' has multiple platforms; specify 'platform'",
                    profile.name
                ),
            ));
        }
    };

    let vk = vk_spec.generate();
    let expires_at = req
        .ttl_secs
        .map(|seconds| {
            i64::try_from(seconds)
                .ok()
                .filter(|seconds| *seconds > 0)
                .and_then(|seconds| Utc::now().timestamp().checked_add(seconds))
                .ok_or((StatusCode::BAD_REQUEST, "invalid key lifetime".into()))
        })
        .transpose()?;
    let id = state
        .store
        .create_virtual_key(&principal.user.id, &profile.name, target_id, &vk, expires_at)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    Ok(Json(CreateVirtualKeyResponse {
        id,
        virtual_key: vk,
        profile: profile.name.clone(),
        platform: target_id.clone(),
        expires_at,
    }))
}

#[derive(Deserialize)]
struct ListSecretsQuery {
    scope: Option<String>,
}

#[derive(Deserialize)]
struct DeleteSecretQuery {
    scope: Option<String>,
    name: Option<String>,
}

async fn authenticate_unscoped_secret_principal(
    state: &ControlPlaneState,
    headers: &HeaderMap,
) -> Result<AuthPrincipal, (StatusCode, String)> {
    let principal = authenticate_request(state, headers).await?;
    if principal.allowed_profiles.is_some() {
        return Err((
            StatusCode::FORBIDDEN,
            "unscoped token required to manage secrets".into(),
        ));
    }
    Ok(principal)
}

fn parse_secret_scope(raw: &str) -> Result<SecretScope, (StatusCode, String)> {
    match raw {
        "shared" => Ok(SecretScope::Shared),
        "personal" => Ok(SecretScope::Personal),
        _ => Err((
            StatusCode::BAD_REQUEST,
            "scope must be 'shared' or 'personal'".into(),
        )),
    }
}

fn secret_scope_as_str(scope: SecretScope) -> &'static str {
    match scope {
        SecretScope::Shared => "shared",
        SecretScope::Personal => "personal",
    }
}

fn resolve_secret_scope_owner<'a>(
    state: &ControlPlaneState,
    principal: &'a AuthPrincipal,
    raw_scope: &str,
) -> Result<(SecretScope, Option<&'a str>), (StatusCode, String)> {
    match parse_secret_scope(raw_scope)? {
        SecretScope::Shared => {
            if !is_admin_principal(state, principal) {
                return Err((
                    StatusCode::FORBIDDEN,
                    "admin group membership required for shared secrets".into(),
                ));
            }
            Ok((SecretScope::Shared, None))
        }
        SecretScope::Personal => Ok((SecretScope::Personal, Some(principal.user.id.as_str()))),
    }
}

async fn list_secrets(
    State(state): State<Arc<ControlPlaneState>>,
    headers: HeaderMap,
    Query(query): Query<ListSecretsQuery>,
) -> Result<Json<Vec<SecretMeta>>, (StatusCode, String)> {
    let principal = authenticate_unscoped_secret_principal(&state, &headers).await?;
    let is_admin = is_admin_principal(&state, &principal);
    let scope_filter = query
        .scope
        .as_deref()
        .map(|raw| resolve_secret_scope_owner(&state, &principal, raw).map(|(scope, _)| scope))
        .transpose()?;

    let mut secrets = state
        .store
        .list_secret_metadata(&principal.user.id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    secrets.retain(|meta| match scope_filter {
        Some(SecretScope::Shared) => is_admin && meta.scope == SecretScope::Shared,
        Some(SecretScope::Personal) => meta.scope == SecretScope::Personal,
        None => {
            meta.scope == SecretScope::Personal || (is_admin && meta.scope == SecretScope::Shared)
        }
    });

    Ok(Json(secrets))
}

async fn upsert_secret(
    State(state): State<Arc<ControlPlaneState>>,
    headers: HeaderMap,
    Json(req): Json<UpsertSecretRequest>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    let principal = authenticate_unscoped_secret_principal(&state, &headers).await?;
    let (scope, owner) = resolve_secret_scope_owner(&state, &principal, &req.scope)?;

    state
        .store
        .upsert_encrypted_secret(&req.name, secret_scope_as_str(scope), owner, &req.fields)
        .await
        .map_err(|e| match e {
            crate::store::StoreError::MasterKeyNotConfigured => {
                (StatusCode::SERVICE_UNAVAILABLE, e.to_string())
            }
            other => (StatusCode::INTERNAL_SERVER_ERROR, other.to_string()),
        })?;
    Ok(StatusCode::NO_CONTENT)
}

async fn delete_secret(
    State(state): State<Arc<ControlPlaneState>>,
    headers: HeaderMap,
    Query(query): Query<DeleteSecretQuery>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    let principal = authenticate_unscoped_secret_principal(&state, &headers).await?;
    let name = query.name.as_deref().map(str::trim).unwrap_or("");
    if name.is_empty() || name.chars().count() > 128 {
        return Err((
            StatusCode::BAD_REQUEST,
            "secret name must be between 1 and 128 characters".into(),
        ));
    }

    let raw_scope = query.scope.as_deref().ok_or_else(|| {
        (
            StatusCode::BAD_REQUEST,
            "scope must be 'shared' or 'personal'".into(),
        )
    })?;
    let (scope, owner) = resolve_secret_scope_owner(&state, &principal, raw_scope)?;

    let deleted = state
        .store
        .delete_encrypted_secret(name, secret_scope_as_str(scope), owner)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    if deleted {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err((StatusCode::NOT_FOUND, format!("secret '{name}' not found")))
    }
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
    use chrono::Utc;
    use cx_crypto::{EnvelopeCipher, SessionSigner};
    use cx_plugin::{
        HostPatternValidator, PlatformRoutingOverride, PlatformSpec, ProfileSpec, ProviderRegistry,
        ResolvedProfile, SecretScope,
    };
    use cx_protocol::{
        CliLoginPollRequest, CliLoginPollResponse, CliLoginStartResponse, CliLogoutRequest,
        CliRefreshTokenRequest, CliRefreshTokenResponse, CreateScopedTokenRequest,
        CreateScopedTokenResponse, CreateVirtualKeyRequest, CreateVirtualKeyResponse,
        DefaultRouteAction, ScopedTokenSummary, UpsertSecretRequest, UserSummary,
        VirtualKeySummary,
    };
    use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
    use sha2::{Digest, Sha256};
    use tokio::net::TcpListener;

    use crate::config::OidcConfig;
    use crate::controlplane::{CONSOLE_SESSION_COOKIE, ControlPlaneState, build_router};
    use crate::aws_oidc::AwsOidcIssuer;
use crate::oidc::OidcClient;
    use crate::store::{MemoryStore, SecretMeta, ServerStore, WEB_CONSOLE_TOKEN_NAME};

    const TEST_EC_PRIVATE_PEM: &str = "\
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgl4P92xktvaTF0Ay9
8/3nP2u24NHwzwLVDDvjgDy92kihRANCAASQES5RikN/eB2ytkdYfWsbTWiqQtGc
r49a8s8FnaNbeuNPfdPIBXSLROjI7BWGVChJmETldRIkW5Lu3Tm8C6IG
-----END PRIVATE KEY-----";
    const TEST_EC_X: &str = "kBEuUYpDf3gdsrZHWH1rG01oqkLRnK-PWvLPBZ2jW3o";
    const TEST_EC_Y: &str = "409908gFdItE6MjsFYZUKEmYROV1EiRbku7dObwLogY";

    fn build_test_registry() -> ProviderRegistry {
        ProviderRegistry::new(
            None,
            true,
            HostPatternValidator {
                allow_private_targets: true,
                allow_apex_wildcard: false,
            },
        )
        .unwrap()
    }

    fn resolve_test_profiles(registry: &ProviderRegistry) -> BTreeMap<String, Arc<ResolvedProfile>> {
        let mut map = BTreeMap::new();
        for (name, groups) in [
            ("dev", vec!["eng".to_string(), "cx-admins".to_string()]),
            ("prod", vec!["eng".to_string(), "cx-admins".to_string()]),
        ] {
            let spec = ProfileSpec {
                name: name.into(),
                description: format!("{name} profile"),
                allowed_groups: groups,
                allowed_users: vec![],
                deny_hosts: vec![],
                fallback: DefaultRouteAction::ClientPassthrough,
                mcp_servers: vec![],
                platforms: vec![
                    PlatformSpec {
                        id: "github".into(),
                        provider_id: "github".into(),
                        params: BTreeMap::new(),
                        secrets: BTreeMap::new(),
                        virtual_key_override: None,
                        preset: Some("readonly".into()),
                        rules: vec![],
                        routing: PlatformRoutingOverride::default(),
                        allow_insecure_http: false,
                    },
                    PlatformSpec {
                        id: "openai".into(),
                        provider_id: "openai".into(),
                        params: BTreeMap::new(),
                        secrets: BTreeMap::new(),
                        virtual_key_override: None,
                        preset: Some("full".into()),
                        rules: vec![],
                        routing: PlatformRoutingOverride::default(),
                        allow_insecure_http: false,
                    },
                ],
            };
            let resolved = registry.resolve_profile(&spec).unwrap();
            map.insert(name.into(), Arc::new(resolved));
        }
        map
    }

    async fn spawn_test_server(
        oidc_cfg: Option<OidcConfig>,
    ) -> (String, Arc<dyn ServerStore>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let external_url = format!("http://{addr}");

        let cipher = EnvelopeCipher::from_base64(
            &base64::engine::general_purpose::STANDARD.encode([9u8; 32]),
        )
        .unwrap();
        let store: Arc<dyn ServerStore> = Arc::new(MemoryStore::new(Some(cipher)));
        let registry = build_test_registry();
        let profiles = resolve_test_profiles(&registry);
        let oidc = oidc_cfg.map(|cfg| OidcClient::new(cfg, &external_url));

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
            store: Arc::clone(&store),
            oidc,
            aws_oidc: Some(AwsOidcIssuer::new(&external_url, Arc::clone(&store))),
            oauth2_refresh: None,
            oauth2_pending: tokio::sync::RwLock::new(std::collections::HashMap::new()),
            oauth2_device_pending: tokio::sync::RwLock::new(std::collections::HashMap::new()),
            profiles: Arc::new(ArcSwap::from_pointee(profiles)),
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

        (external_url, store)
    }

    #[tokio::test]
    async fn token_list_and_revoke_lifecycle_cookie_bearer_scoped_and_admin() {
        let (base_url, store) = spawn_test_server(None).await;
        let now = chrono::Utc::now().timestamp();

        let alice = store
            .upsert_user(
                "https://idp.example.com",
                "alice",
                "alice@example.com",
                "Alice",
                None,
                &["eng".into()],
            )
            .await
            .unwrap();
        let admin = store
            .upsert_user(
                "https://idp.example.com",
                "admin",
                "admin@example.com",
                "Admin",
                None,
                &["cx-admins".into(), "eng".into()],
            )
            .await
            .unwrap();

        let alice_web_cookie_tok = "cx_web_alice_session_secret";
        store
            .insert_access_token(
                &alice.id,
                WEB_CONSOLE_TOKEN_NAME,
                alice_web_cookie_tok,
                None,
                now + 3600,
            )
            .await
            .unwrap();
        let alice_bearer = "cx_at_alice_unscoped";
        let alice_cli_id = store
            .insert_access_token(&alice.id, "oidc-cli-login", alice_bearer, None, now + 3600)
            .await
            .unwrap();

        let admin_bearer = "cx_at_admin_unscoped";
        store
            .insert_access_token(&admin.id, "oidc-cli-login", admin_bearer, None, now + 3600)
            .await
            .unwrap();

        let client = reqwest::Client::new();
        let alice_cookie = format!("{CONSOLE_SESSION_COOKIE}={alice_web_cookie_tok}");

        // Validation: empty name, reserved name, zero TTL
        let bad_name = client
            .post(format!("{base_url}/v1/tokens"))
            .header(reqwest::header::COOKIE, &alice_cookie)
            .header("X-CX-Console", "1")
            .json(&CreateScopedTokenRequest {
                name: "   ".into(),
                profiles: vec!["dev".into()],
                ttl_secs: Some(3600),
            })
            .send()
            .await
            .unwrap();
        assert_eq!(bad_name.status(), reqwest::StatusCode::BAD_REQUEST);

        let reserved_name = client
            .post(format!("{base_url}/v1/tokens"))
            .bearer_auth(alice_bearer)
            .json(&CreateScopedTokenRequest {
                name: WEB_CONSOLE_TOKEN_NAME.into(),
                profiles: vec!["dev".into()],
                ttl_secs: Some(3600),
            })
            .send()
            .await
            .unwrap();
        assert_eq!(reserved_name.status(), reqwest::StatusCode::BAD_REQUEST);

        let zero_ttl = client
            .post(format!("{base_url}/v1/tokens"))
            .bearer_auth(alice_bearer)
            .json(&CreateScopedTokenRequest {
                name: "bad-ttl".into(),
                profiles: vec!["dev".into()],
                ttl_secs: Some(0),
            })
            .send()
            .await
            .unwrap();
        assert_eq!(zero_ttl.status(), reqwest::StatusCode::BAD_REQUEST);

        // Create two PATs: dev-pat via cookie auth, prod-pat via bearer auth
        let pat_dev: CreateScopedTokenResponse = client
            .post(format!("{base_url}/v1/tokens"))
            .header(reqwest::header::COOKIE, &alice_cookie)
            .header("X-CX-Console", "1")
            .json(&CreateScopedTokenRequest {
                name: "dev-pat".into(),
                profiles: vec!["dev".into()],
                ttl_secs: Some(3600),
            })
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();

        let pat_prod: CreateScopedTokenResponse = client
            .post(format!("{base_url}/v1/tokens"))
            .bearer_auth(alice_bearer)
            .json(&CreateScopedTokenRequest {
                name: "prod-pat".into(),
                profiles: vec!["prod".into()],
                ttl_secs: Some(7200),
            })
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();

        // Cookie auth without CSRF header fails (403)
        let missing_csrf = client
            .get(format!("{base_url}/v1/tokens"))
            .header(reqwest::header::COOKIE, &alice_cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(missing_csrf.status(), reqwest::StatusCode::FORBIDDEN);

        // List via cookie auth -> newest first, excludes oidc-web-console, never leaks secrets
        let raw_list_resp = client
            .get(format!("{base_url}/v1/tokens"))
            .header(reqwest::header::COOKIE, &alice_cookie)
            .header("X-CX-Console", "1")
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(!raw_list_resp.contains(&pat_dev.token));
        assert!(!raw_list_resp.contains(&pat_prod.token));
        assert!(!raw_list_resp.contains(alice_bearer));
        assert!(!raw_list_resp.contains(alice_web_cookie_tok));
        assert!(!raw_list_resp.contains("token_hash"));

        let listed: Vec<ScopedTokenSummary> = serde_json::from_str(&raw_list_resp).unwrap();
        let names: Vec<&str> = listed.iter().map(|t| t.name.as_str()).collect();
        assert_eq!(names, vec!["prod-pat", "dev-pat", "oidc-cli-login"]);
        assert_eq!(listed[0].allowed_profiles, Some(vec!["prod".into()]));
        assert_eq!(listed[1].allowed_profiles, Some(vec!["dev".into()]));
        assert_eq!(listed[2].allowed_profiles, None);
        assert!(listed.iter().all(|t| t.revoked_at.is_none()));

        // Scoped dev PAT only sees dev-scoped tokens and cannot revoke prod or unscoped tokens
        let scoped_list: Vec<ScopedTokenSummary> = client
            .get(format!("{base_url}/v1/tokens"))
            .bearer_auth(&pat_dev.token)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(scoped_list.len(), 1);
        assert_eq!(scoped_list[0].id, pat_dev.id);

        let scoped_revoke_prod = client
            .delete(format!("{base_url}/v1/tokens/{}", pat_prod.id))
            .bearer_auth(&pat_dev.token)
            .send()
            .await
            .unwrap();
        assert_eq!(scoped_revoke_prod.status(), reqwest::StatusCode::FORBIDDEN);

        let scoped_revoke_unscoped = client
            .delete(format!("{base_url}/v1/tokens/{alice_cli_id}"))
            .bearer_auth(&pat_dev.token)
            .send()
            .await
            .unwrap();
        assert_eq!(
            scoped_revoke_unscoped.status(),
            reqwest::StatusCode::FORBIDDEN
        );

        // Owner revokes dev-pat via cookie -> 204, idempotent second revoke -> 204, token now 401
        let revoke_dev = client
            .delete(format!("{base_url}/v1/tokens/{}", pat_dev.id))
            .header(reqwest::header::COOKIE, &alice_cookie)
            .header("X-CX-Console", "1")
            .send()
            .await
            .unwrap();
        assert_eq!(revoke_dev.status(), reqwest::StatusCode::NO_CONTENT);

        let revoke_dev_again = client
            .delete(format!("{base_url}/v1/tokens/{}", pat_dev.id))
            .bearer_auth(alice_bearer)
            .send()
            .await
            .unwrap();
        assert_eq!(revoke_dev_again.status(), reqwest::StatusCode::NO_CONTENT);

        let revoked_auth = client
            .get(format!("{base_url}/v1/whoami"))
            .bearer_auth(&pat_dev.token)
            .send()
            .await
            .unwrap();
        assert_eq!(revoked_auth.status(), reqwest::StatusCode::UNAUTHORIZED);

        let listed_after: Vec<ScopedTokenSummary> = client
            .get(format!("{base_url}/v1/tokens"))
            .bearer_auth(alice_bearer)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        let dev_entry = listed_after.iter().find(|t| t.id == pat_dev.id).unwrap();
        assert!(dev_entry.revoked_at.is_some());

        // Non-admin (alice) cannot revoke admin's token; admin CAN revoke alice's prod-pat
        let admin_tokens: Vec<ScopedTokenSummary> = client
            .get(format!("{base_url}/v1/tokens"))
            .bearer_auth(admin_bearer)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        let alice_revoke_admin = client
            .delete(format!("{base_url}/v1/tokens/{}", admin_tokens[0].id))
            .bearer_auth(alice_bearer)
            .send()
            .await
            .unwrap();
        assert_eq!(alice_revoke_admin.status(), reqwest::StatusCode::FORBIDDEN);

        let admin_revoke_alice = client
            .delete(format!("{base_url}/v1/tokens/{}", pat_prod.id))
            .bearer_auth(admin_bearer)
            .send()
            .await
            .unwrap();
        assert_eq!(
            admin_revoke_alice.status(),
            reqwest::StatusCode::NO_CONTENT
        );

        let missing_id = client
            .delete(format!("{base_url}/v1/tokens/nonexistent-id"))
            .bearer_auth(alice_bearer)
            .send()
            .await
            .unwrap();
        assert_eq!(missing_id.status(), reqwest::StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn virtual_key_list_filter_and_delete_lifecycle() {
        let (base_url, store) = spawn_test_server(None).await;
        let now = chrono::Utc::now().timestamp();

        let alice = store
            .upsert_user(
                "https://idp.example.com",
                "alice",
                "alice@example.com",
                "Alice",
                None,
                &["eng".into()],
            )
            .await
            .unwrap();
        let bob = store
            .upsert_user(
                "https://idp.example.com",
                "bob",
                "bob@example.com",
                "Bob",
                None,
                &["eng".into()],
            )
            .await
            .unwrap();
        let admin = store
            .upsert_user(
                "https://idp.example.com",
                "admin",
                "admin@example.com",
                "Admin",
                None,
                &["cx-admins".into(), "eng".into()],
            )
            .await
            .unwrap();

        let alice_cookie_tok = "cx_web_alice_vk";
        store
            .insert_access_token(
                &alice.id,
                WEB_CONSOLE_TOKEN_NAME,
                alice_cookie_tok,
                None,
                now + 3600,
            )
            .await
            .unwrap();
        let alice_bearer = "cx_at_alice_vk";
        store
            .insert_access_token(&alice.id, "alice-cli", alice_bearer, None, now + 3600)
            .await
            .unwrap();
        let alice_dev_pat = "cx_pat_alice_dev_only";
        store
            .insert_access_token(
                &alice.id,
                "dev-only",
                alice_dev_pat,
                Some(&["dev".into()]),
                now + 3600,
            )
            .await
            .unwrap();
        let bob_bearer = "cx_at_bob_vk";
        store
            .insert_access_token(&bob.id, "bob-cli", bob_bearer, None, now + 3600)
            .await
            .unwrap();
        let admin_bearer = "cx_at_admin_vk";
        store
            .insert_access_token(&admin.id, "admin-cli", admin_bearer, None, now + 3600)
            .await
            .unwrap();

        let client = reqwest::Client::new();
        let alice_cookie = format!("{CONSOLE_SESSION_COOKIE}={alice_cookie_tok}");

        // Create two virtual keys for alice across dev & prod
        let vk_dev: CreateVirtualKeyResponse = client
            .post(format!("{base_url}/v1/virtual-keys"))
            .header(reqwest::header::COOKIE, &alice_cookie)
            .header("X-CX-Console", "1")
            .json(&CreateVirtualKeyRequest {
                profile: "dev".into(),
                platform: Some("github".into()),
                ttl_secs: Some(3600),
            })
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();

        let vk_prod: CreateVirtualKeyResponse = client
            .post(format!("{base_url}/v1/virtual-keys"))
            .bearer_auth(alice_bearer)
            .json(&CreateVirtualKeyRequest {
                profile: "prod".into(),
                platform: Some("openai".into()),
                ttl_secs: None,
            })
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();

        // List all via cookie auth: newest first, never leaks virtual_key/hash
        let raw_list = client
            .get(format!("{base_url}/v1/virtual-keys"))
            .header(reqwest::header::COOKIE, &alice_cookie)
            .header("X-CX-Console", "1")
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(!raw_list.contains(&vk_dev.virtual_key));
        assert!(!raw_list.contains(&vk_prod.virtual_key));
        assert!(!raw_list.contains("key_hash"));

        let all_keys: Vec<VirtualKeySummary> = serde_json::from_str(&raw_list).unwrap();
        assert_eq!(all_keys.len(), 2);
        assert_eq!(all_keys[0].id, vk_prod.id);
        assert_eq!(all_keys[0].profile_name, "prod");
        assert_eq!(all_keys[0].platform_id, "openai");
        assert_eq!(all_keys[0].expires_at, None);
        assert_eq!(all_keys[1].id, vk_dev.id);
        assert_eq!(all_keys[1].profile_name, "dev");
        assert_eq!(all_keys[1].platform_id, "github");
        assert!(all_keys[1].expires_at.is_some());

        // Filter by profile
        let dev_only: Vec<VirtualKeySummary> = client
            .get(format!("{base_url}/v1/virtual-keys?profile=dev"))
            .bearer_auth(alice_bearer)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(dev_only.len(), 1);
        assert_eq!(dev_only[0].id, vk_dev.id);

        // Scoped dev PAT: sees only dev keys, 403 on ?profile=prod, 403 on deleting prod key
        let scoped_list: Vec<VirtualKeySummary> = client
            .get(format!("{base_url}/v1/virtual-keys"))
            .bearer_auth(alice_dev_pat)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(scoped_list.len(), 1);
        assert_eq!(scoped_list[0].id, vk_dev.id);

        let scoped_filter_prod = client
            .get(format!("{base_url}/v1/virtual-keys?profile=prod"))
            .bearer_auth(alice_dev_pat)
            .send()
            .await
            .unwrap();
        assert_eq!(scoped_filter_prod.status(), reqwest::StatusCode::FORBIDDEN);

        let scoped_delete_prod = client
            .delete(format!("{base_url}/v1/virtual-keys/{}", vk_prod.id))
            .bearer_auth(alice_dev_pat)
            .send()
            .await
            .unwrap();
        assert_eq!(scoped_delete_prod.status(), reqwest::StatusCode::FORBIDDEN);

        // Active hash map currently contains alice's dev/github key
        let hashes_before = store
            .list_active_virtual_key_hashes(&alice.id, "dev")
            .await
            .unwrap();
        assert_eq!(hashes_before.get("github").map(Vec::len), Some(1));

        // Bob (non-admin) cannot delete alice's key (403)
        let bob_delete = client
            .delete(format!("{base_url}/v1/virtual-keys/{}", vk_dev.id))
            .bearer_auth(bob_bearer)
            .send()
            .await
            .unwrap();
        assert_eq!(bob_delete.status(), reqwest::StatusCode::FORBIDDEN);

        // Alice deletes own dev key via cookie -> 204, removed from list & active hashes, 2nd delete -> 404
        let alice_delete = client
            .delete(format!("{base_url}/v1/virtual-keys/{}", vk_dev.id))
            .header(reqwest::header::COOKIE, &alice_cookie)
            .header("X-CX-Console", "1")
            .send()
            .await
            .unwrap();
        assert_eq!(alice_delete.status(), reqwest::StatusCode::NO_CONTENT);

        let hashes_after = store
            .list_active_virtual_key_hashes(&alice.id, "dev")
            .await
            .unwrap();
        assert!(hashes_after.is_empty());

        let alice_delete_again = client
            .delete(format!("{base_url}/v1/virtual-keys/{}", vk_dev.id))
            .bearer_auth(alice_bearer)
            .send()
            .await
            .unwrap();
        assert_eq!(alice_delete_again.status(), reqwest::StatusCode::NOT_FOUND);

        // Admin deletes alice's remaining prod key -> 204
        let admin_delete = client
            .delete(format!("{base_url}/v1/virtual-keys/{}", vk_prod.id))
            .bearer_auth(admin_bearer)
            .send()
            .await
            .unwrap();
        assert_eq!(admin_delete.status(), reqwest::StatusCode::NO_CONTENT);

        let remaining: Vec<VirtualKeySummary> = client
            .get(format!("{base_url}/v1/virtual-keys"))
            .bearer_auth(alice_bearer)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(remaining.is_empty());
    }

    #[derive(Clone)]
    struct MockCliIdpState {
        issuer: String,
        expected_nonce: Arc<Mutex<String>>,
        expected_challenge: Arc<Mutex<String>>,
    }

    async fn start_mock_cli_oidc_idp() -> (String, Arc<Mutex<String>>, Arc<Mutex<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let issuer = format!("http://{addr}");
        let expected_nonce = Arc::new(Mutex::new(String::new()));
        let expected_challenge = Arc::new(Mutex::new(String::new()));
        let state = MockCliIdpState {
            issuer: issuer.clone(),
            expected_nonce: Arc::clone(&expected_nonce),
            expected_challenge: Arc::clone(&expected_challenge),
        };

        let app = AxumRouter::new()
            .route(
                "/.well-known/openid-configuration",
                axum_get(|AxumState(s): AxumState<MockCliIdpState>| async move {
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
                            "kid": "cli-test-es256",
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
                    |AxumState(s): AxumState<MockCliIdpState>,
                     Form(form): Form<BTreeMap<String, String>>| async move {
                        let verifier = form.get("code_verifier").cloned().unwrap_or_default();
                        let computed_challenge =
                            URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
                        assert_eq!(computed_challenge, *s.expected_challenge.lock().unwrap());
                        let nonce = s.expected_nonce.lock().unwrap().clone();
                        let now = chrono::Utc::now().timestamp();
                        let claims = serde_json::json!({
                            "iss": s.issuer,
                            "sub": "cli-user-1",
                            "aud": "cx-cli-test",
                            "exp": now + 600,
                            "iat": now,
                            "nonce": nonce,
                            "email": "alice+<script>alert(1)</script>@example.com",
                            "name": "Alice <Admin>",
                            "groups": ["eng"]
                        });
                        let mut header = Header::new(Algorithm::ES256);
                        header.kid = Some("cli-test-es256".into());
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

    fn parse_cli_auth_redirect(resp: &reqwest::Response) -> (String, BTreeMap<String, String>) {
        assert_eq!(resp.status(), reqwest::StatusCode::SEE_OTHER);
        let location = resp
            .headers()
            .get(reqwest::header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(
            location.starts_with("/#/cli-auth?"),
            "unexpected redirect location: {location}"
        );
        let query = location.trim_start_matches("/#/cli-auth?");
        let parsed = reqwest::Url::parse(&format!("http://localhost/?{query}")).unwrap();
        let params: BTreeMap<String, String> = parsed.query_pairs().into_owned().collect();
        (location, params)
    }

    #[tokio::test]
    async fn cli_oidc_callback_redirects_to_frontend_route() {
        let (issuer, expected_nonce, expected_challenge) = start_mock_cli_oidc_idp().await;
        let oidc_cfg = OidcConfig {
            issuer,
            client_id: "cx-cli-test".into(),
            client_secret_env: None,
            client_secret_inline: Some("secret".into()),
            scopes: vec!["openid".into(), "profile".into(), "email".into()],
            groups_claim: "groups".into(),
            admin_groups: vec!["cx-admins".into()],
        };
        let (base_url, _store) = spawn_test_server(Some(oidc_cfg)).await;

        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();

        // Missing code & unknown code redirect cleanly to frontend CLI auth route
        let missing_code = client
            .get(format!("{base_url}/auth/cli"))
            .send()
            .await
            .unwrap();
        let (_, missing_params) = parse_cli_auth_redirect(&missing_code);
        assert_eq!(missing_params.get("status").map(String::as_str), Some("error"));
        assert_eq!(missing_params.get("code").map(String::as_str), Some("missing_code"));

        let unknown_code = client
            .get(format!("{base_url}/auth/cli?code=NOPE-1234"))
            .send()
            .await
            .unwrap();
        let (_, unknown_params) = parse_cli_auth_redirect(&unknown_code);
        assert_eq!(unknown_params.get("status").map(String::as_str), Some("error"));
        assert_eq!(unknown_params.get("code").map(String::as_str), Some("invalid_code"));

        // Start a real CLI login flow
        let start: CliLoginStartResponse = client
            .post(format!("{base_url}/v1/auth/cli/start"))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();

        let redirect_resp = client.get(&start.verification_url).send().await.unwrap();
        assert_eq!(
            redirect_resp.status(),
            reqwest::StatusCode::TEMPORARY_REDIRECT
        );
        let auth_url = reqwest::Url::parse(
            redirect_resp
                .headers()
                .get(reqwest::header::LOCATION)
                .unwrap()
                .to_str()
                .unwrap(),
        )
        .unwrap();
        let params: BTreeMap<String, String> = auth_url.query_pairs().into_owned().collect();
        let oidc_state = params.get("state").unwrap().clone();
        *expected_nonce.lock().unwrap() = params.get("nonce").unwrap().clone();
        *expected_challenge.lock().unwrap() = params.get("code_challenge").unwrap().clone();

        // Error callback maps error code without reflecting untrusted error_description
        let err_cb = client
            .get(format!(
                "{base_url}/v1/auth/oidc/callback?state={oidc_state}&error=access_denied&error_description=%3Cscript%3Ealert(1)%3C%2Fscript%3E"
            ))
            .send()
            .await
            .unwrap();
        let (err_location, err_params) = parse_cli_auth_redirect(&err_cb);
        assert!(!err_location.contains("script"));
        assert_eq!(err_params.get("status").map(String::as_str), Some("error"));
        assert_eq!(err_params.get("code").map(String::as_str), Some("access_denied"));

        // Success callback redirects with URL-encoded email & name in the hash fragment
        let ok_cb = client
            .get(format!(
                "{base_url}/v1/auth/oidc/callback?state={oidc_state}&code=cli-auth-code"
            ))
            .send()
            .await
            .unwrap();
        let (ok_location, ok_params) = parse_cli_auth_redirect(&ok_cb);
        assert!(!ok_location.contains("<script>"));
        assert_eq!(ok_params.get("status").map(String::as_str), Some("ok"));
        assert_eq!(
            ok_params.get("email").map(String::as_str),
            Some("alice+<script>alert(1)</script>@example.com")
        );
        assert_eq!(
            ok_params.get("name").map(String::as_str),
            Some("Alice <Admin>")
        );

        // Replay of already-approved callback redirects with warning expired status
        let replay_cb = client
            .get(format!(
                "{base_url}/v1/auth/oidc/callback?state={oidc_state}&code=cli-auth-code"
            ))
            .send()
            .await
            .unwrap();
        let (_, replay_params) = parse_cli_auth_redirect(&replay_cb);
        assert_eq!(replay_params.get("status").map(String::as_str), Some("warning"));
        assert_eq!(replay_params.get("code").map(String::as_str), Some("expired"));

        // Poll delivers token and token works on /v1/whoami & /v1/tokens
        let poll: CliLoginPollResponse = client
            .post(format!("{base_url}/v1/auth/cli/poll"))
            .json(&CliLoginPollRequest {
                login_id: start.login_id,
                poll_secret: start.poll_secret,
            })
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(poll.status, "approved");
        let token = poll.access_token.unwrap();
        let access_exp = poll.access_token_expires_at.expect("access_token_expires_at");
        assert!(access_exp > Utc::now().timestamp());
        let rt1 = poll.refresh_token.expect("refresh_token");
        assert!(rt1.starts_with("cx_rt_"));
        let whoami: UserSummary = client
            .get(format!("{base_url}/v1/whoami"))
            .bearer_auth(&token)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(whoami.email, "alice+<script>alert(1)</script>@example.com");

        let tokens: Vec<ScopedTokenSummary> = client
            .get(format!("{base_url}/v1/tokens"))
            .bearer_auth(&token)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(tokens.len(), 1);
        assert_eq!(tokens[0].name, "oidc-cli-login");

        // Refresh token rotation: rt1 -> (at2, rt2)
        let refreshed1: CliRefreshTokenResponse = client
            .post(format!("{base_url}/v1/auth/cli/refresh"))
            .json(&CliRefreshTokenRequest {
                refresh_token: rt1.clone(),
            })
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(refreshed1.access_token.starts_with("cx_at_"));
        assert!(refreshed1.refresh_token.starts_with("cx_rt_"));
        assert_ne!(refreshed1.access_token, token);
        assert_ne!(refreshed1.refresh_token, rt1);

        // Replaying old refresh token rt1 must be rejected with 401
        let replay_rt1 = client
            .post(format!("{base_url}/v1/auth/cli/refresh"))
            .json(&CliRefreshTokenRequest { refresh_token: rt1 })
            .send()
            .await
            .unwrap();
        assert_eq!(replay_rt1.status(), reqwest::StatusCode::UNAUTHORIZED);

        // New access token works on /v1/whoami
        let whoami2: UserSummary = client
            .get(format!("{base_url}/v1/whoami"))
            .bearer_auth(&refreshed1.access_token)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(whoami2.email, "alice+<script>alert(1)</script>@example.com");

        // Chained rotation: rt2 -> (at3, rt3)
        let refreshed2: CliRefreshTokenResponse = client
            .post(format!("{base_url}/v1/auth/cli/refresh"))
            .json(&CliRefreshTokenRequest {
                refresh_token: refreshed1.refresh_token.clone(),
            })
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_ne!(refreshed2.refresh_token, refreshed1.refresh_token);

        // Logout revokes both access_token and refresh_token
        let logout_resp = client
            .post(format!("{base_url}/v1/auth/cli/logout"))
            .bearer_auth(&refreshed2.access_token)
            .json(&CliLogoutRequest {
                refresh_token: Some(refreshed2.refresh_token.clone()),
            })
            .send()
            .await
            .unwrap();
        assert_eq!(logout_resp.status(), reqwest::StatusCode::NO_CONTENT);

        let after_logout_whoami = client
            .get(format!("{base_url}/v1/whoami"))
            .bearer_auth(&refreshed2.access_token)
            .send()
            .await
            .unwrap();
        assert_eq!(after_logout_whoami.status(), reqwest::StatusCode::UNAUTHORIZED);

        let after_logout_refresh = client
            .post(format!("{base_url}/v1/auth/cli/refresh"))
            .json(&CliRefreshTokenRequest {
                refresh_token: refreshed2.refresh_token,
            })
            .send()
            .await
            .unwrap();
        assert_eq!(after_logout_refresh.status(), reqwest::StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn secrets_list_and_delete_rbac_and_slash_names() {
        let (base_url, store) = spawn_test_server(None).await;
        let now = chrono::Utc::now().timestamp();

        let alice = store
            .upsert_user(
                "https://idp.example.com",
                "alice",
                "alice@example.com",
                "Alice",
                None,
                &["eng".into()],
            )
            .await
            .unwrap();
        let bob = store
            .upsert_user(
                "https://idp.example.com",
                "bob",
                "bob@example.com",
                "Bob",
                None,
                &["eng".into()],
            )
            .await
            .unwrap();
        let admin = store
            .upsert_user(
                "https://idp.example.com",
                "admin",
                "admin@example.com",
                "Admin",
                None,
                &["cx-admins".into(), "eng".into()],
            )
            .await
            .unwrap();

        let alice_bearer = "cx_at_alice_secrets";
        store
            .insert_access_token(&alice.id, "alice-cli", alice_bearer, None, now + 3600)
            .await
            .unwrap();
        let bob_bearer = "cx_at_bob_secrets";
        store
            .insert_access_token(&bob.id, "bob-cli", bob_bearer, None, now + 3600)
            .await
            .unwrap();
        let admin_bearer = "cx_at_admin_secrets";
        store
            .insert_access_token(&admin.id, "admin-cli", admin_bearer, None, now + 3600)
            .await
            .unwrap();
        let admin_scoped_pat = "cx_pat_admin_scoped";
        store
            .insert_access_token(
                &admin.id,
                "admin-dev-only",
                admin_scoped_pat,
                Some(&["dev".into()]),
                now + 3600,
            )
            .await
            .unwrap();

        let client = reqwest::Client::new();

        // Unauthenticated requests fail with 401
        assert_eq!(
            client
                .get(format!("{base_url}/v1/secrets"))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            client
                .delete(format!("{base_url}/v1/secrets"))
                .query(&[("scope", "personal"), ("name", "dev/github")])
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::UNAUTHORIZED
        );

        // Seed personal and shared secrets (including slash names and colliding names across scopes/users)
        let alice_secret_pt = "ghp_alice_super_secret";
        let bob_secret_pt = "ghp_bob_super_secret";
        let admin_personal_pt = "sk_admin_personal_secret";
        let shared_ci_pt = "ghp_shared_ci_secret";
        let shared_slash_pt = "ghp_shared_dev_github_secret";

        for (bearer, name, scope, val) in [
            (alice_bearer, "dev/github", "personal", alice_secret_pt),
            (alice_bearer, "openai-personal", "personal", "sk_alice_personal"),
            (bob_bearer, "dev/github", "personal", bob_secret_pt),
            (bob_bearer, "bob-only", "personal", "bob_only_val"),
            (admin_bearer, "admin-personal", "personal", admin_personal_pt),
            (admin_bearer, "shared/ci", "shared", shared_ci_pt),
            (admin_bearer, "dev/github", "shared", shared_slash_pt),
        ] {
            let resp = client
                .post(format!("{base_url}/v1/secrets"))
                .bearer_auth(bearer)
                .json(&UpsertSecretRequest {
                    name: name.into(),
                    scope: scope.into(),
                    fields: BTreeMap::from([("token".into(), val.into())]),
                })
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), reqwest::StatusCode::NO_CONTENT);
        }

        // Scoped PAT (even belonging to an admin) is rejected with 403 on GET and DELETE
        for resp in [
            client
                .get(format!("{base_url}/v1/secrets"))
                .bearer_auth(admin_scoped_pat)
                .send()
                .await
                .unwrap(),
            client
                .get(format!("{base_url}/v1/secrets"))
                .query(&[("scope", "personal")])
                .bearer_auth(admin_scoped_pat)
                .send()
                .await
                .unwrap(),
            client
                .get(format!("{base_url}/v1/secrets"))
                .query(&[("scope", "shared")])
                .bearer_auth(admin_scoped_pat)
                .send()
                .await
                .unwrap(),
            client
                .delete(format!("{base_url}/v1/secrets"))
                .query(&[("scope", "personal"), ("name", "admin-personal")])
                .bearer_auth(admin_scoped_pat)
                .send()
                .await
                .unwrap(),
        ] {
            assert_eq!(resp.status(), reqwest::StatusCode::FORBIDDEN);
        }

        // Invalid ?scope=... returns 400
        for bad_scope in ["", "org", "all"] {
            let resp = client
                .get(format!("{base_url}/v1/secrets"))
                .query(&[("scope", bad_scope)])
                .bearer_auth(admin_bearer)
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);
        }

        // Non-admin GET /v1/secrets?scope=shared -> 403
        let alice_shared_get = client
            .get(format!("{base_url}/v1/secrets"))
            .query(&[("scope", "shared")])
            .bearer_auth(alice_bearer)
            .send()
            .await
            .unwrap();
        assert_eq!(alice_shared_get.status(), reqwest::StatusCode::FORBIDDEN);

        // Non-admin GET /v1/secrets (omitted scope) -> only caller's personal secrets, never shared, never plaintext
        let alice_all_raw = client
            .get(format!("{base_url}/v1/secrets"))
            .bearer_auth(alice_bearer)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .text()
            .await
            .unwrap();
        for secret_val in [
            alice_secret_pt,
            "sk_alice_personal",
            bob_secret_pt,
            shared_ci_pt,
            shared_slash_pt,
        ] {
            assert!(!alice_all_raw.contains(secret_val));
        }
        let alice_all: Vec<SecretMeta> = serde_json::from_str(&alice_all_raw).unwrap();
        let alice_pairs: Vec<(&str, SecretScope)> = alice_all
            .iter()
            .map(|m| (m.name.as_str(), m.scope))
            .collect();
        assert_eq!(
            alice_pairs,
            vec![
                ("dev/github", SecretScope::Personal),
                ("openai-personal", SecretScope::Personal),
            ]
        );

        let alice_personal: Vec<SecretMeta> = client
            .get(format!("{base_url}/v1/secrets"))
            .query(&[("scope", "personal")])
            .bearer_auth(alice_bearer)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(alice_personal, alice_all);

        // Admin GET /v1/secrets (omitted scope) -> admin personal + shared, never alice/bob personal, never plaintext
        let admin_all_raw = client
            .get(format!("{base_url}/v1/secrets"))
            .bearer_auth(admin_bearer)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .text()
            .await
            .unwrap();
        for secret_val in [
            admin_personal_pt,
            shared_ci_pt,
            shared_slash_pt,
            alice_secret_pt,
            bob_secret_pt,
        ] {
            assert!(!admin_all_raw.contains(secret_val));
        }
        let admin_all: Vec<SecretMeta> = serde_json::from_str(&admin_all_raw).unwrap();
        let admin_pairs: Vec<(&str, SecretScope)> = admin_all
            .iter()
            .map(|m| (m.name.as_str(), m.scope))
            .collect();
        assert_eq!(
            admin_pairs,
            vec![
                ("admin-personal", SecretScope::Personal),
                ("dev/github", SecretScope::Shared),
                ("shared/ci", SecretScope::Shared),
            ]
        );

        let admin_shared: Vec<SecretMeta> = client
            .get(format!("{base_url}/v1/secrets"))
            .query(&[("scope", "shared")])
            .bearer_auth(admin_bearer)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            admin_shared
                .iter()
                .map(|m| (m.name.as_str(), m.scope))
                .collect::<Vec<_>>(),
            vec![
                ("dev/github", SecretScope::Shared),
                ("shared/ci", SecretScope::Shared),
            ]
        );

        let admin_personal: Vec<SecretMeta> = client
            .get(format!("{base_url}/v1/secrets"))
            .query(&[("scope", "personal")])
            .bearer_auth(admin_bearer)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            admin_personal
                .iter()
                .map(|m| (m.name.as_str(), m.scope))
                .collect::<Vec<_>>(),
            vec![("admin-personal", SecretScope::Personal)]
        );

        // DELETE validation errors -> 400
        let too_long_name = "x".repeat(129);
        for query in [
            vec![("scope", "personal")],
            vec![("scope", "personal"), ("name", "   ")],
            vec![("scope", "personal"), ("name", too_long_name.as_str())],
            vec![("name", "dev/github")],
            vec![("scope", "invalid"), ("name", "dev/github")],
            vec![("scope", ""), ("name", "dev/github")],
        ] {
            let resp = client
                .delete(format!("{base_url}/v1/secrets"))
                .query(&query)
                .bearer_auth(admin_bearer)
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);
        }

        // Non-admin cannot delete shared secret -> 403, secret remains
        let alice_del_shared = client
            .delete(format!("{base_url}/v1/secrets"))
            .query(&[("scope", "shared"), ("name", "shared/ci")])
            .bearer_auth(alice_bearer)
            .send()
            .await
            .unwrap();
        assert_eq!(alice_del_shared.status(), reqwest::StatusCode::FORBIDDEN);
        assert!(
            store
                .get_encrypted_secret("shared/ci", "shared", None)
                .await
                .unwrap()
                .is_some()
        );

        // Nonexistent or other user's personal secret -> 404
        for name in ["does-not-exist", "bob-only"] {
            let resp = client
                .delete(format!("{base_url}/v1/secrets"))
                .query(&[("scope", "personal"), ("name", name)])
                .bearer_auth(alice_bearer)
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), reqwest::StatusCode::NOT_FOUND);
        }
        assert!(
            store
                .get_encrypted_secret("bob-only", "personal", Some(&bob.id))
                .await
                .unwrap()
                .is_some()
        );

        // Alice deletes her personal slash-named secret `dev/github` (with trimming) -> 204
        let alice_del_slash = client
            .delete(format!("{base_url}/v1/secrets"))
            .query(&[("scope", "personal"), ("name", " dev/github ")])
            .bearer_auth(alice_bearer)
            .send()
            .await
            .unwrap();
        assert_eq!(alice_del_slash.status(), reqwest::StatusCode::NO_CONTENT);

        // Second delete -> 404
        let alice_del_again = client
            .delete(format!("{base_url}/v1/secrets"))
            .query(&[("scope", "personal"), ("name", "dev/github")])
            .bearer_auth(alice_bearer)
            .send()
            .await
            .unwrap();
        assert_eq!(alice_del_again.status(), reqwest::StatusCode::NOT_FOUND);

        // Bob's and shared `dev/github` are untouched; Alice only has `openai-personal`
        assert!(
            store
                .get_encrypted_secret("dev/github", "personal", Some(&alice.id))
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .get_encrypted_secret("dev/github", "personal", Some(&bob.id))
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            store
                .get_encrypted_secret("dev/github", "shared", None)
                .await
                .unwrap()
                .is_some()
        );

        let alice_after: Vec<SecretMeta> = client
            .get(format!("{base_url}/v1/secrets"))
            .bearer_auth(alice_bearer)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            alice_after.iter().map(|m| m.name.as_str()).collect::<Vec<_>>(),
            vec!["openai-personal"]
        );

        // Admin deletes shared `dev/github` -> 204, then 404 on repeat
        let admin_del_shared = client
            .delete(format!("{base_url}/v1/secrets"))
            .query(&[("scope", "shared"), ("name", "dev/github")])
            .bearer_auth(admin_bearer)
            .send()
            .await
            .unwrap();
        assert_eq!(admin_del_shared.status(), reqwest::StatusCode::NO_CONTENT);

        let admin_del_shared_again = client
            .delete(format!("{base_url}/v1/secrets"))
            .query(&[("scope", "shared"), ("name", "dev/github")])
            .bearer_auth(admin_bearer)
            .send()
            .await
            .unwrap();
        assert_eq!(
            admin_del_shared_again.status(),
            reqwest::StatusCode::NOT_FOUND
        );

        let admin_shared_after: Vec<SecretMeta> = client
            .get(format!("{base_url}/v1/secrets"))
            .query(&[("scope", "shared")])
            .bearer_auth(admin_bearer)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            admin_shared_after
                .iter()
                .map(|m| m.name.as_str())
                .collect::<Vec<_>>(),
            vec!["shared/ci"]
        );
    }

    #[tokio::test]
    async fn device_list_and_revoke_lifecycle() {
        let (base_url, store) = spawn_test_server(None).await;
        let now = Utc::now().timestamp();

        let alice = store
            .upsert_user("iss", "alice-dev", "alice@example.com", "Alice", None, &[])
            .await
            .unwrap();
        let bob = store
            .upsert_user("iss", "bob-dev", "bob@example.com", "Bob", None, &[])
            .await
            .unwrap();
        let admin = store
            .upsert_user(
                "iss",
                "admin-dev",
                "admin@example.com",
                "Admin",
                None,
                &["cx-admins".into()],
            )
            .await
            .unwrap();

        let alice_dev_id = store
            .create_device(
                &alice.id,
                "alice-laptop",
                Some("linux"),
                Some("x86_64"),
                Some("0.1.0-beta.12"),
                Some("10.0.0.2"),
            )
            .await
            .unwrap();
        let alice_at = "cx_at_alice_dev_token";
        let alice_rt = "cx_rt_alice_dev_refresh_token";
        store
            .insert_access_token_for_device(
                &alice.id,
                "oidc-cli-login",
                alice_at,
                None,
                now + 3600,
                Some(&alice_dev_id),
            )
            .await
            .unwrap();
        store
            .insert_refresh_token(
                &alice.id,
                "oidc-cli-login",
                alice_rt,
                None,
                Some(&alice_dev_id),
            )
            .await
            .unwrap();

        let bob_dev_id = store
            .create_device(
                &bob.id,
                "bob-macbook",
                Some("macos"),
                Some("aarch64"),
                Some("0.1.0-beta.12"),
                Some("10.0.0.3"),
            )
            .await
            .unwrap();
        let bob_at = "cx_at_bob_dev_token";
        store
            .insert_access_token_for_device(
                &bob.id,
                "oidc-cli-login",
                bob_at,
                None,
                now + 3600,
                Some(&bob_dev_id),
            )
            .await
            .unwrap();

        let admin_at = "cx_at_admin_console_token";
        store
            .insert_access_token(&admin.id, WEB_CONSOLE_TOKEN_NAME, admin_at, None, now + 3600)
            .await
            .unwrap();

        let client = reqwest::Client::new();

        // Alice sees only her own device
        let alice_devices: Vec<cx_protocol::DeviceSummary> = client
            .get(format!("{base_url}/v1/devices"))
            .bearer_auth(alice_at)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(alice_devices.len(), 1);
        assert_eq!(alice_devices[0].id, alice_dev_id);
        assert_eq!(alice_devices[0].device_name, "alice-laptop");
        assert_eq!(alice_devices[0].os.as_deref(), Some("linux"));
        assert!(alice_devices[0].revoked_at.is_none());

        // Non-admin requesting scope=all -> 403
        let non_admin_all = client
            .get(format!("{base_url}/v1/devices?scope=all"))
            .bearer_auth(alice_at)
            .send()
            .await
            .unwrap();
        assert_eq!(non_admin_all.status(), reqwest::StatusCode::FORBIDDEN);

        // Alice cannot revoke Bob's device -> 403
        let alice_revoke_bob = client
            .delete(format!("{base_url}/v1/devices/{bob_dev_id}"))
            .bearer_auth(alice_at)
            .send()
            .await
            .unwrap();
        assert_eq!(alice_revoke_bob.status(), reqwest::StatusCode::FORBIDDEN);

        // Admin sees all users' devices with scope=all
        let all_devices: Vec<cx_protocol::DeviceSummary> = client
            .get(format!("{base_url}/v1/devices?scope=all"))
            .bearer_auth(admin_at)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(all_devices.len(), 2);

        // Admin revokes Alice's device -> immediately invalidates both access_token and refresh_token
        let revoke_resp = client
            .delete(format!("{base_url}/v1/devices/{alice_dev_id}"))
            .bearer_auth(admin_at)
            .send()
            .await
            .unwrap();
        assert_eq!(revoke_resp.status(), reqwest::StatusCode::NO_CONTENT);

        let whoami_after = client
            .get(format!("{base_url}/v1/whoami"))
            .bearer_auth(alice_at)
            .send()
            .await
            .unwrap();
        assert_eq!(whoami_after.status(), reqwest::StatusCode::UNAUTHORIZED);

        let refresh_after = client
            .post(format!("{base_url}/v1/auth/cli/refresh"))
            .json(&CliRefreshTokenRequest {
                refresh_token: alice_rt.to_string(),
            })
            .send()
            .await
            .unwrap();
        assert_eq!(refresh_after.status(), reqwest::StatusCode::UNAUTHORIZED);

        // Device remains visible with revoked_at populated
        let all_after: Vec<cx_protocol::DeviceSummary> = client
            .get(format!("{base_url}/v1/devices?scope=all"))
            .bearer_auth(admin_at)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        let alice_after = all_after.iter().find(|d| d.id == alice_dev_id).unwrap();
        assert!(alice_after.revoked_at.is_some());
    }
}
