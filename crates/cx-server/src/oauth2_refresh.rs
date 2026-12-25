//! OAuth2 `refresh_token` → short-lived `access_token` exchange & in-memory cache.
//!
//! Used by injectors with `mode = "oauth2_refresh"` (such as the built-in `google-workspace`
//! provider for Gmail, Drive, Calendar, Docs, Sheets, etc.). The server stores encrypted
//! `client_id`, optional `client_secret`, and `refresh_token`, exchanges them on demand at
//! `token_url` over SSRF-checked HTTPS, caches the resulting `access_token` until shortly before
//! expiration, and injects it into upstream requests as a Bearer token.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use http::{Request, header};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::sync::RwLock;
use tokio_rustls::TlsConnector;

use crate::ssrf::{SsrfPolicy, ssrf_safe_connect};

/// Refresh cached access tokens this many seconds before their advertised expiry.
const REFRESH_MARGIN_SECS: u64 = 120;
const DEFAULT_EXPIRES_IN_SECS: u64 = 3600;
const MAX_CACHE_ENTRIES: usize = 1024;

#[derive(Debug, Clone)]
pub struct CachedAccessToken {
    access_token: SecretString,
    refresh_after: Instant,
}

impl CachedAccessToken {
    pub fn access_token(&self) -> &str {
        self.access_token.expose_secret()
    }

    pub fn needs_refresh(&self, now: Instant) -> bool {
        now >= self.refresh_after
    }
}

pub struct Oauth2RefreshRequest<'a> {
    pub token_url: &'a str,
    pub client_id: &'a str,
    pub client_secret: Option<&'a str>,
    pub refresh_token: &'a str,
    pub scope: Option<&'a str>,
}

#[derive(Debug)]
pub struct Oauth2RefreshOutcome {
    pub token: Arc<CachedAccessToken>,
    /// Populated only on a live refresh when the upstream OAuth2 server rotates the
    /// `refresh_token` and returns a new value distinct from the presented one.
    pub rotated_refresh_token: Option<SecretString>,
}

pub struct Oauth2CodeExchangeRequest<'a> {
    pub token_url: &'a str,
    pub client_id: &'a str,
    pub client_secret: Option<&'a str>,
    pub code: &'a str,
    pub redirect_uri: &'a str,
    pub pkce_verifier: &'a str,
}

#[derive(Debug)]
pub struct Oauth2CodeExchangeResult {
    pub refresh_token: SecretString,
    pub granted_scopes: Vec<String>,
}

pub struct Oauth2DeviceAuthRequest<'a> {
    pub device_authorize_url: &'a str,
    pub client_id: &'a str,
    pub client_secret: Option<&'a str>,
    pub scopes: &'a [String],
}

#[derive(Debug, Clone)]
pub struct Oauth2DeviceAuthResponse {
    pub device_code: SecretString,
    pub user_code: String,
    pub verification_uri: String,
    pub verification_uri_complete: Option<String>,
    pub expires_in: u64,
    pub interval: u64,
}

pub struct Oauth2DevicePollRequest<'a> {
    pub token_url: &'a str,
    pub client_id: &'a str,
    pub client_secret: Option<&'a str>,
    pub device_code: &'a str,
}

#[derive(Debug)]
pub enum Oauth2DevicePollOutcome {
    Pending,
    SlowDown,
    Complete(Oauth2CodeExchangeResult),
    Denied(String),
    Expired,
}

pub fn build_authorize_url(
    authorize_url: &str,
    client_id: &str,
    redirect_uri: &str,
    scopes: &[String],
    state: &str,
    pkce_verifier: &str,
    extra_params: &BTreeMap<String, String>,
) -> String {
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(pkce_verifier.as_bytes()));
    let scope_str = scopes
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    let mut pairs: Vec<(&str, &str)> = vec![
        ("response_type", "code"),
        ("client_id", client_id),
        ("redirect_uri", redirect_uri),
        ("state", state),
        ("code_challenge", &challenge),
        ("code_challenge_method", "S256"),
    ];
    if !scope_str.is_empty() {
        pairs.push(("scope", &scope_str));
    }
    for (k, v) in extra_params {
        if !matches!(
            k.as_str(),
            "response_type"
                | "client_id"
                | "redirect_uri"
                | "state"
                | "scope"
                | "code_challenge"
                | "code_challenge_method"
        ) {
            pairs.push((k.as_str(), v.as_str()));
        }
    }
    let sep = if authorize_url.contains('?') { "&" } else { "?" };
    format!("{authorize_url}{sep}{}", form_encode_pairs(&pairs))
}

pub struct Oauth2RefreshClient {
    ssrf_policy: Arc<SsrfPolicy>,
    tls: TlsConnector,
    cache: RwLock<HashMap<String, Arc<CachedAccessToken>>>,
}

impl Oauth2RefreshClient {
    pub fn new(ssrf_policy: Arc<SsrfPolicy>, tls: TlsConnector) -> Arc<Self> {
        Arc::new(Self {
            ssrf_policy,
            tls,
            cache: RwLock::new(HashMap::new()),
        })
    }

    pub async fn exchange_refresh_token(
        &self,
        req: &Oauth2RefreshRequest<'_>,
    ) -> Result<Oauth2RefreshOutcome, String> {
        let cache_key = build_cache_key(req);
        let now = Instant::now();
        if let Some(cached) = self.cache.read().await.get(&cache_key).cloned()
            && !cached.needs_refresh(now)
        {
            return Ok(Oauth2RefreshOutcome {
                token: cached,
                rotated_refresh_token: None,
            });
        }

        let parsed = parse_https_token_url(req.token_url)?;
        let mut pairs: Vec<(&str, &str)> = vec![
            ("grant_type", "refresh_token"),
            ("refresh_token", req.refresh_token),
            ("client_id", req.client_id),
        ];
        if let Some(secret) = req.client_secret.filter(|s| !s.is_empty()) {
            pairs.push(("client_secret", secret));
        }
        if let Some(scope) = req.scope.filter(|s| !s.trim().is_empty()) {
            pairs.push(("scope", scope.trim()));
        }
        let form_body = form_encode_pairs(&pairs);

        let resp_body = self.post_form(&parsed, form_body).await?;
        let token_resp = parse_token_response(&resp_body)?;

        let rotated_refresh_token = token_resp
            .refresh_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != req.refresh_token)
            .map(|s| SecretString::from(s.to_string()));

        let expires_in = token_resp.expires_in.unwrap_or(DEFAULT_EXPIRES_IN_SECS);
        let margin = (expires_in / 2).min(REFRESH_MARGIN_SECS);
        let ttl = expires_in.saturating_sub(margin).max(1);
        let cached = Arc::new(CachedAccessToken {
            access_token: SecretString::from(token_resp.access_token),
            refresh_after: Instant::now() + Duration::from_secs(ttl),
        });
        let mut guard = self.cache.write().await;
        if guard.len() >= MAX_CACHE_ENTRIES {
            let now = Instant::now();
            guard.retain(|_, v| !v.needs_refresh(now));
            if guard.len() >= MAX_CACHE_ENTRIES {
                guard.clear();
            }
        }
        guard.insert(cache_key, Arc::clone(&cached));
        if let Some(rotated) = &rotated_refresh_token {
            let rotated_key = build_cache_key(&Oauth2RefreshRequest {
                token_url: req.token_url,
                client_id: req.client_id,
                client_secret: req.client_secret,
                refresh_token: rotated.expose_secret(),
                scope: req.scope,
            });
            guard.insert(rotated_key, Arc::clone(&cached));
        }
        Ok(Oauth2RefreshOutcome {
            token: cached,
            rotated_refresh_token,
        })
    }

    pub async fn start_device_authorization(
        &self,
        req: &Oauth2DeviceAuthRequest<'_>,
    ) -> Result<Oauth2DeviceAuthResponse, String> {
        let parsed = parse_https_token_url(req.device_authorize_url)?;
        let scope_str = req
            .scopes
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        let mut pairs: Vec<(&str, &str)> = vec![("client_id", req.client_id)];
        if let Some(secret) = req.client_secret.filter(|s| !s.is_empty()) {
            pairs.push(("client_secret", secret));
        }
        if !scope_str.is_empty() {
            pairs.push(("scope", &scope_str));
        }
        let form_body = form_encode_pairs(&pairs);
        let resp_body = self.post_form(&parsed, form_body).await?;
        parse_device_auth_response(&resp_body)
    }

    pub async fn poll_device_token(
        &self,
        req: &Oauth2DevicePollRequest<'_>,
    ) -> Result<Oauth2DevicePollOutcome, String> {
        let parsed = parse_https_token_url(req.token_url)?;
        let mut pairs: Vec<(&str, &str)> = vec![
            ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
            ("device_code", req.device_code),
            ("client_id", req.client_id),
        ];
        if let Some(secret) = req.client_secret.filter(|s| !s.is_empty()) {
            pairs.push(("client_secret", secret));
        }
        let form_body = form_encode_pairs(&pairs);
        let (status, resp_body) = self.post_form_raw(&parsed, form_body).await?;
        parse_device_poll_response(status, &resp_body)
    }

    pub async fn exchange_authorization_code(
        &self,
        req: &Oauth2CodeExchangeRequest<'_>,
    ) -> Result<Oauth2CodeExchangeResult, String> {
        let parsed = parse_https_token_url(req.token_url)?;
        let mut pairs: Vec<(&str, &str)> = vec![
            ("grant_type", "authorization_code"),
            ("code", req.code),
            ("redirect_uri", req.redirect_uri),
            ("client_id", req.client_id),
            ("code_verifier", req.pkce_verifier),
        ];
        if let Some(secret) = req.client_secret.filter(|s| !s.is_empty()) {
            pairs.push(("client_secret", secret));
        }
        let form_body = form_encode_pairs(&pairs);
        let resp_body = self.post_form(&parsed, form_body).await?;
        let parsed_resp: Oauth2CodeTokenResponse = serde_json::from_str(&resp_body)
            .map_err(|e| format!("failed to parse OAuth2 token response JSON: {e}"))?;
        let Some(refresh_token) = parsed_resp
            .refresh_token
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
        else {
            return Err(
                "OAuth2 provider did not return a refresh_token (ensure offline access / consent prompt is enabled)"
                    .to_string(),
            );
        };
        let granted_scopes: Vec<String> = parsed_resp
            .scope
            .as_deref()
            .map(|s| {
                s.split_whitespace()
                    .map(str::trim)
                    .filter(|t| !t.is_empty())
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        Ok(Oauth2CodeExchangeResult {
            refresh_token: SecretString::from(refresh_token),
            granted_scopes,
        })
    }

    async fn post_form(&self, target: &ParsedTokenUrl, body: String) -> Result<String, String> {
        let (status, text) = self.post_form_raw(target, body).await?;
        if !status.is_success() {
            return Err(format!(
                "OAuth2 token HTTP {}: {}",
                status.as_u16(),
                extract_oauth2_error(&text)
            ));
        }
        Ok(text)
    }

    async fn post_form_raw(
        &self,
        target: &ParsedTokenUrl,
        body: String,
    ) -> Result<(http::StatusCode, String), String> {
        let tcp = tokio::time::timeout(
            Duration::from_secs(10),
            ssrf_safe_connect(&target.host, target.port, &self.ssrf_policy),
        )
        .await
        .map_err(|_| "OAuth2 token endpoint connect timed out".to_string())?
        .map_err(|e| format!("OAuth2 token endpoint connect failed: {e}"))?;

        let server_name = ServerName::try_from(target.host.clone())
            .map_err(|_| format!("invalid OAuth2 token host '{}'", target.host))?;
        let tls_stream = tokio::time::timeout(
            Duration::from_secs(10),
            self.tls.connect(server_name, tcp),
        )
        .await
        .map_err(|_| "OAuth2 token endpoint TLS handshake timed out".to_string())?
        .map_err(|e| format!("OAuth2 token endpoint TLS handshake failed: {e}"))?;

        let io = TokioIo::new(tls_stream);
        let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
            .await
            .map_err(|e| format!("OAuth2 token endpoint HTTP handshake failed: {e}"))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let host_header = if target.port == 443 {
            target.host.clone()
        } else {
            format!("{}:{}", target.host, target.port)
        };
        let request = Request::builder()
            .method("POST")
            .uri(&target.path_and_query)
            .header(header::HOST, host_header)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::ACCEPT, "application/json")
            .header(header::USER_AGENT, "cx-server/oauth2-refresh")
            .header(header::CONTENT_LENGTH, body.len().to_string())
            .body(Full::new(Bytes::from(body)))
            .map_err(|e| format!("OAuth2 token request build failed: {e}"))?;

        let response = tokio::time::timeout(Duration::from_secs(15), sender.send_request(request))
            .await
            .map_err(|_| "OAuth2 token request timed out".to_string())?
            .map_err(|e| format!("OAuth2 token request failed: {e}"))?;
        let status = response.status();
        let bytes = response
            .into_body()
            .collect()
            .await
            .map_err(|e| format!("OAuth2 token response read failed: {e}"))?
            .to_bytes();
        let text = String::from_utf8_lossy(&bytes).to_string();
        Ok((status, text))
    }
}

#[derive(Debug, PartialEq, Eq)]
struct ParsedTokenUrl {
    host: String,
    port: u16,
    path_and_query: String,
}

fn parse_https_token_url(raw: &str) -> Result<ParsedTokenUrl, String> {
    let trimmed = raw.trim();
    let Some(rest) = trimmed.strip_prefix("https://") else {
        return Err(format!("OAuth2 token_url must use https:// (got '{raw}')"));
    };
    let (authority, path_and_query) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].to_string()),
        None => (rest, "/".to_string()),
    };
    let (host, port) = if let Some((h, p)) = authority.rsplit_once(':') {
        let port: u16 = p
            .parse()
            .map_err(|_| format!("invalid port in OAuth2 token_url '{raw}'"))?;
        (h.to_string(), port)
    } else {
        (authority.to_string(), 443)
    };
    if host.is_empty() {
        return Err(format!("missing host in OAuth2 token_url '{raw}'"));
    }
    Ok(ParsedTokenUrl {
        host,
        port,
        path_and_query,
    })
}

fn build_cache_key(req: &Oauth2RefreshRequest<'_>) -> String {
    let mut hasher = Sha256::new();
    hasher.update(req.token_url.as_bytes());
    hasher.update([0u8]);
    hasher.update(req.client_id.as_bytes());
    hasher.update([0u8]);
    hasher.update(req.client_secret.unwrap_or("").as_bytes());
    hasher.update([0u8]);
    hasher.update(req.refresh_token.as_bytes());
    hasher.update([0u8]);
    hasher.update(req.scope.unwrap_or("").as_bytes());
    URL_SAFE_NO_PAD.encode(hasher.finalize())
}

#[derive(Debug, Deserialize)]
struct Oauth2TokenResponse {
    access_token: String,
    #[serde(default)]
    expires_in: Option<u64>,
    #[serde(default)]
    refresh_token: Option<String>,
}

#[derive(Debug, Deserialize)]
struct Oauth2DeviceAuthRawResponse {
    device_code: String,
    user_code: String,
    verification_uri: String,
    #[serde(default)]
    verification_uri_complete: Option<String>,
    #[serde(default)]
    expires_in: Option<u64>,
    #[serde(default)]
    interval: Option<u64>,
}

fn parse_device_auth_response(body: &str) -> Result<Oauth2DeviceAuthResponse, String> {
    let parsed: Oauth2DeviceAuthRawResponse = serde_json::from_str(body)
        .map_err(|e| format!("failed to parse OAuth2 device authorization JSON: {e}"))?;
    if parsed.device_code.trim().is_empty()
        || parsed.user_code.trim().is_empty()
        || parsed.verification_uri.trim().is_empty()
    {
        return Err("OAuth2 device authorization response missing required fields".to_string());
    }
    Ok(Oauth2DeviceAuthResponse {
        device_code: SecretString::from(parsed.device_code),
        user_code: parsed.user_code,
        verification_uri: parsed.verification_uri,
        verification_uri_complete: parsed
            .verification_uri_complete
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
        expires_in: parsed.expires_in.unwrap_or(600).clamp(30, 3600),
        interval: parsed.interval.unwrap_or(5).clamp(1, 30),
    })
}

fn parse_device_poll_response(
    status: http::StatusCode,
    body: &str,
) -> Result<Oauth2DevicePollOutcome, String> {
    if status.is_success() {
        let parsed_resp: Oauth2CodeTokenResponse = serde_json::from_str(body)
            .map_err(|e| format!("failed to parse OAuth2 device token response JSON: {e}"))?;
        let Some(refresh_token) = parsed_resp
            .refresh_token
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
        else {
            return Err(
                "OAuth2 provider did not return a refresh_token (ensure offline_access scope is requested)"
                    .to_string(),
            );
        };
        let granted_scopes: Vec<String> = parsed_resp
            .scope
            .as_deref()
            .map(|s| {
                s.split_whitespace()
                    .map(str::trim)
                    .filter(|t| !t.is_empty())
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        return Ok(Oauth2DevicePollOutcome::Complete(Oauth2CodeExchangeResult {
            refresh_token: SecretString::from(refresh_token),
            granted_scopes,
        }));
    }

    if let Ok(err) = serde_json::from_str::<Oauth2ErrorResponse>(body)
        && let Some(code) = err.error.as_deref()
    {
        match code {
            "authorization_pending" => return Ok(Oauth2DevicePollOutcome::Pending),
            "slow_down" => return Ok(Oauth2DevicePollOutcome::SlowDown),
            "expired_token" => return Ok(Oauth2DevicePollOutcome::Expired),
            "access_denied" => {
                let detail = err
                    .error_description
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| "access_denied".to_string());
                return Ok(Oauth2DevicePollOutcome::Denied(detail));
            }
            _ => {}
        }
    }

    Err(format!(
        "OAuth2 token HTTP {}: {}",
        status.as_u16(),
        extract_oauth2_error(body)
    ))
}

#[derive(Debug, Deserialize)]
struct Oauth2CodeTokenResponse {
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    scope: Option<String>,
}

#[derive(Debug, Deserialize)]
struct Oauth2ErrorResponse {
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    error_description: Option<String>,
}

fn parse_token_response(body: &str) -> Result<Oauth2TokenResponse, String> {
    let parsed: Oauth2TokenResponse = serde_json::from_str(body)
        .map_err(|e| format!("failed to parse OAuth2 token response JSON: {e}"))?;
    if parsed.access_token.trim().is_empty() {
        return Err("OAuth2 token response contained empty access_token".to_string());
    }
    Ok(parsed)
}

fn extract_oauth2_error(body: &str) -> String {
    if let Ok(err) = serde_json::from_str::<Oauth2ErrorResponse>(body) {
        match (err.error, err.error_description) {
            (Some(code), Some(desc)) if !desc.trim().is_empty() => {
                return format!("{code}: {desc}");
            }
            (Some(code), _) => return code,
            (None, Some(desc)) if !desc.trim().is_empty() => return desc,
            _ => {}
        }
    }
    let trimmed = body.trim();
    if trimmed.is_empty() {
        "empty error response".to_string()
    } else {
        trimmed.chars().take(240).collect()
    }
}

pub(crate) fn percent_encode(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    form_encode_into(raw, &mut out);
    out
}

fn form_encode_pairs(pairs: &[(&str, &str)]) -> String {
    let mut out = String::new();
    for (k, v) in pairs {
        if !out.is_empty() {
            out.push('&');
        }
        form_encode_into(k, &mut out);
        out.push('=');
        form_encode_into(v, &mut out);
    }
    out
}

fn form_encode_into(raw: &str, out: &mut String) {
    for b in raw.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*b as char)
            }
            _ => {
                out.push('%');
                const HEX: &[u8; 16] = b"0123456789ABCDEF";
                out.push(HEX[(b >> 4) as usize] as char);
                out.push(HEX[(b & 0x0f) as usize] as char);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_https_token_urls() {
        assert_eq!(
            parse_https_token_url("https://oauth2.googleapis.com/token").unwrap(),
            ParsedTokenUrl {
                host: "oauth2.googleapis.com".into(),
                port: 443,
                path_and_query: "/token".into(),
            }
        );
        assert_eq!(
            parse_https_token_url("https://auth.example.com:8443/oauth/token?x=1").unwrap(),
            ParsedTokenUrl {
                host: "auth.example.com".into(),
                port: 8443,
                path_and_query: "/oauth/token?x=1".into(),
            }
        );
        assert!(parse_https_token_url("http://oauth2.googleapis.com/token").is_err());
        assert!(parse_https_token_url("https:///token").is_err());
    }

    #[test]
    fn parses_token_and_error_json() {
        let ok = parse_token_response(r#"{"access_token":"ya29.real","expires_in":3599}"#).unwrap();
        assert_eq!(ok.access_token, "ya29.real");
        assert_eq!(ok.expires_in, Some(3599));

        assert!(parse_token_response(r#"{"access_token":""}"#).is_err());
        assert_eq!(
            extract_oauth2_error(
                r#"{"error":"invalid_grant","error_description":"Token has been expired or revoked."}"#
            ),
            "invalid_grant: Token has been expired or revoked."
        );
    }

    #[test]
    fn cache_key_changes_when_refresh_token_or_scope_changes() {
        let a = Oauth2RefreshRequest {
            token_url: "https://oauth2.googleapis.com/token",
            client_id: "cid",
            client_secret: Some("csec"),
            refresh_token: "rt1",
            scope: None,
        };
        let b = Oauth2RefreshRequest {
            refresh_token: "rt2",
            ..a
        };
        assert_ne!(build_cache_key(&a), build_cache_key(&b));
    }

    #[test]
    fn builds_pkce_authorize_url_with_extra_params() {
        let mut extra = BTreeMap::new();
        extra.insert("access_type".into(), "offline".into());
        extra.insert("prompt".into(), "consent".into());
        let url = build_authorize_url(
            "https://accounts.google.com/o/oauth2/v2/auth",
            "cid-123",
            "https://cx.internal.nokiy.net/v1/console/oauth2/callback",
            &[
                "https://www.googleapis.com/auth/gmail.readonly".into(),
                "https://www.googleapis.com/auth/drive.readonly".into(),
            ],
            "cxoa2_state",
            "verifier-secret-value",
            &extra,
        );
        assert!(url.starts_with("https://accounts.google.com/o/oauth2/v2/auth?"));
        assert!(url.contains("response_type=code"));
        assert!(url.contains("client_id=cid-123"));
        assert!(url.contains("code_challenge_method=S256"));
        assert!(url.contains("access_type=offline"));
        assert!(url.contains("prompt=consent"));
        assert!(url.contains("state=cxoa2_state"));
    }

    #[test]
    fn parses_device_auth_and_poll_outcomes() {
        let started = parse_device_auth_response(
            r#"{
                "device_code": "dev-secret-123",
                "user_code": "ABCD-EFGH",
                "verification_uri": "https://www.servercontrolpanel.de/realms/scp/device",
                "verification_uri_complete": "https://www.servercontrolpanel.de/realms/scp/device?user_code=ABCD-EFGH",
                "expires_in": 600,
                "interval": 5
            }"#,
        )
        .unwrap();
        assert_eq!(started.device_code.expose_secret(), "dev-secret-123");
        assert_eq!(started.user_code, "ABCD-EFGH");
        assert_eq!(started.expires_in, 600);
        assert_eq!(started.interval, 5);
        assert!(started.verification_uri_complete.is_some());

        assert!(matches!(
            parse_device_poll_response(
                http::StatusCode::BAD_REQUEST,
                r#"{"error":"authorization_pending"}"#,
            )
            .unwrap(),
            Oauth2DevicePollOutcome::Pending
        ));
        assert!(matches!(
            parse_device_poll_response(
                http::StatusCode::BAD_REQUEST,
                r#"{"error":"slow_down"}"#,
            )
            .unwrap(),
            Oauth2DevicePollOutcome::SlowDown
        ));
        assert!(matches!(
            parse_device_poll_response(
                http::StatusCode::BAD_REQUEST,
                r#"{"error":"expired_token"}"#,
            )
            .unwrap(),
            Oauth2DevicePollOutcome::Expired
        ));
        assert!(matches!(
            parse_device_poll_response(
                http::StatusCode::BAD_REQUEST,
                r#"{"error":"access_denied","error_description":"User cancelled"}"#,
            )
            .unwrap(),
            Oauth2DevicePollOutcome::Denied(ref msg) if msg == "User cancelled"
        ));

        match parse_device_poll_response(
            http::StatusCode::OK,
            r#"{"access_token":"at","refresh_token":"rt-offline-1","scope":"openid offline_access"}"#,
        )
        .unwrap()
        {
            Oauth2DevicePollOutcome::Complete(res) => {
                assert_eq!(res.refresh_token.expose_secret(), "rt-offline-1");
                assert_eq!(res.granted_scopes, vec!["openid", "offline_access"]);
            }
            other => panic!("expected Complete, got {other:?}"),
        }
    }

    #[test]
    fn parses_rotated_refresh_token_from_token_response() {
        let resp = parse_token_response(
            r#"{"access_token":"at-new","expires_in":300,"refresh_token":"rt-rotated"}"#,
        )
        .unwrap();
        assert_eq!(resp.access_token, "at-new");
        assert_eq!(resp.expires_in, Some(300));
        assert_eq!(resp.refresh_token.as_deref(), Some("rt-rotated"));
    }
}
