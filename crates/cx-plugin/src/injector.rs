use std::collections::BTreeMap;

use async_trait::async_trait;
use base64::Engine;
use cx_crypto::{constant_time_eq_str, hash_secret_hex};
use cx_protocol::host_matches_pattern;
use secrecy::{ExposeSecret, SecretString};
use thiserror::Error;

pub type ResolvedSecretMap = BTreeMap<String, SecretString>;

/// Strictly header/metadata-only HTTP request view exposed to `AuthInjector`.
/// The HTTP body is intentionally omitted so injectors can NEVER perform unsafe global body replacement.
#[derive(Debug, Clone)]
pub struct UpstreamHttpRequest {
    pub method: String,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path_and_query: String,
    pub headers: Vec<(String, Vec<u8>)>,
}

pub struct InjectionContext<'a> {
    /// Allowed virtual key SHA-256 hex digests for this session (ephemeral key + optional static keys).
    pub allowed_vk_hashes: &'a [String],
    /// Lowercase hex SHA-256 of the (fully buffered, de-chunked) request body.
    /// Used by AWS SigV4 re-signing; `None` is treated as the empty-body hash.
    pub body_sha256: Option<&'a str>,
}

impl<'a> InjectionContext<'a> {
    pub fn matches_virtual_key(&self, presented: &str) -> bool {
        let candidate_hash = hash_secret_hex(presented);
        self.allowed_vk_hashes
            .iter()
            .any(|expected| constant_time_eq_str(&candidate_hash, expected))
    }
}

/// AWS SigV4 credential field names and optional keyless Web Identity configuration.
#[derive(Debug, Clone, Copy)]
pub struct AwsSigV4Info<'a> {
    pub access_key_field: &'a str,
    pub secret_key_field: &'a str,
    pub session_token_field: Option<&'a str>,
    pub web_identity_role_arn: Option<&'a str>,
    pub web_identity_region: Option<&'a str>,
}

/// OAuth2 refresh-token exchange metadata for injectors that exchange a stored `refresh_token`
/// for a short-lived `access_token` on the server before injecting `Authorization: Bearer`.
#[derive(Debug, Clone, Copy)]
pub struct Oauth2RefreshInfo<'a> {
    pub authorize_url: Option<&'a str>,
    pub device_authorize_url: Option<&'a str>,
    pub token_url: &'a str,
    pub static_client_id: Option<&'a str>,
    pub client_id_field: &'a str,
    pub client_secret_field: Option<&'a str>,
    pub refresh_token_field: &'a str,
    pub access_token_field: &'a str,
    pub scope: Option<&'a str>,
    pub default_scopes: &'a [String],
    pub extra_auth_params: &'a BTreeMap<String, String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InjectionOutcome {
    Injected,
    NoMatchingCredentialPresented,
}

#[derive(Debug, Error)]
pub enum InjectionError {
    #[error("missing required secret field '{0}'")]
    MissingSecretField(String),
    #[error("invalid virtual key presented for host '{0}'")]
    InvalidVirtualKey(String),
    #[error("malformed authorization header")]
    MalformedHeader,
    #[error("malformed AWS payload: {0}")]
    MalformedAwsPayload(String),
}

#[async_trait]
pub trait AuthInjector: Send + Sync {
    fn id(&self) -> &str;
    fn allowed_hosts(&self) -> &[String];
    fn allowed_schemes(&self) -> &[String];

    fn matches_target(&self, host: &str, scheme: &str) -> bool {
        let host_lc = host.trim_end_matches('.').to_ascii_lowercase();
        let scheme_lc = scheme.to_ascii_lowercase();
        self.allowed_schemes()
            .iter()
            .any(|s| s.eq_ignore_ascii_case(&scheme_lc))
            && self
                .allowed_hosts()
                .iter()
                .any(|p| host_matches_pattern(&host_lc, p))
    }

    /// Whether this injector re-signs requests with AWS SigV4 (requires buffered, de-chunked bodies).
    fn is_aws_sigv4(&self) -> bool {
        false
    }

    /// AWS SigV4 field names / keyless role metadata, for injectors that re-sign AWS requests.
    fn aws_sigv4_info(&self) -> Option<AwsSigV4Info<'_>> {
        None
    }

    /// OAuth2 refresh-token exchange metadata, for injectors backed by short-lived OAuth2 access tokens.
    fn oauth2_refresh_info(&self) -> Option<Oauth2RefreshInfo<'_>> {
        None
    }

    async fn inject(
        &self,
        req: &mut UpstreamHttpRequest,
        ctx: &InjectionContext<'_>,
        secret: &ResolvedSecretMap,
    ) -> Result<InjectionOutcome, InjectionError>;
}

/// Replaces `Authorization: <Bearer|token> <virtual_key>` with `<inject_scheme> <real_secret>`.
pub struct BearerHeaderInjector {
    pub id: String,
    pub hosts: Vec<String>,
    pub schemes: Vec<String>,
    pub header: String,
    pub match_schemes: Vec<String>,
    pub inject_scheme: String,
    pub secret_field: String,
}

#[async_trait]
impl AuthInjector for BearerHeaderInjector {
    fn id(&self) -> &str {
        &self.id
    }

    fn allowed_hosts(&self) -> &[String] {
        &self.hosts
    }

    fn allowed_schemes(&self) -> &[String] {
        &self.schemes
    }

    async fn inject(
        &self,
        req: &mut UpstreamHttpRequest,
        ctx: &InjectionContext<'_>,
        secret: &ResolvedSecretMap,
    ) -> Result<InjectionOutcome, InjectionError> {
        let Some(real_val) = secret.get(&self.secret_field) else {
            return Err(InjectionError::MissingSecretField(self.secret_field.clone()));
        };

        let mut injected = false;
        for (name, val) in &mut req.headers {
            if !name.eq_ignore_ascii_case(&self.header) {
                continue;
            }
            let Ok(val_str) = std::str::from_utf8(val) else {
                return Err(InjectionError::MalformedHeader);
            };
            let trimmed = val_str.trim();
            let mut parts = trimmed.splitn(2, char::is_whitespace);
            let scheme = parts.next().unwrap_or("");
            let presented = parts.next().map(str::trim).unwrap_or("");

            if !self
                .match_schemes
                .iter()
                .any(|s| s.eq_ignore_ascii_case(scheme))
            {
                continue;
            }

            if !ctx.matches_virtual_key(presented) {
                return Err(InjectionError::InvalidVirtualKey(req.host.clone()));
            }

            let new_val = if self.inject_scheme.is_empty() {
                real_val.expose_secret().to_string()
            } else {
                format!("{} {}", self.inject_scheme, real_val.expose_secret())
            };
            *val = new_val.into_bytes();
            injected = true;
        }

        if injected {
            Ok(InjectionOutcome::Injected)
        } else {
            Ok(InjectionOutcome::NoMatchingCredentialPresented)
        }
    }
}

/// Exchanges a stored OAuth2 `refresh_token` for a short-lived `access_token` on the server
/// (via `oauth2_refresh_info`) and injects it into the request header just like `BearerHeaderInjector`.
pub struct Oauth2RefreshInjector {
    pub inner: BearerHeaderInjector,
    pub authorize_url: Option<String>,
    pub device_authorize_url: Option<String>,
    pub token_url: String,
    pub static_client_id: Option<String>,
    pub client_id_field: String,
    pub client_secret_field: Option<String>,
    pub refresh_token_field: String,
    pub scope: Option<String>,
    pub default_scopes: Vec<String>,
    pub extra_auth_params: BTreeMap<String, String>,
}

#[async_trait]
impl AuthInjector for Oauth2RefreshInjector {
    fn id(&self) -> &str {
        self.inner.id()
    }

    fn allowed_hosts(&self) -> &[String] {
        self.inner.allowed_hosts()
    }

    fn allowed_schemes(&self) -> &[String] {
        self.inner.allowed_schemes()
    }

    fn oauth2_refresh_info(&self) -> Option<Oauth2RefreshInfo<'_>> {
        Some(Oauth2RefreshInfo {
            authorize_url: self.authorize_url.as_deref(),
            device_authorize_url: self.device_authorize_url.as_deref(),
            token_url: &self.token_url,
            static_client_id: self.static_client_id.as_deref(),
            client_id_field: &self.client_id_field,
            client_secret_field: self.client_secret_field.as_deref(),
            refresh_token_field: &self.refresh_token_field,
            access_token_field: &self.inner.secret_field,
            scope: self.scope.as_deref(),
            default_scopes: &self.default_scopes,
            extra_auth_params: &self.extra_auth_params,
        })
    }

    async fn inject(
        &self,
        req: &mut UpstreamHttpRequest,
        ctx: &InjectionContext<'_>,
        secret: &ResolvedSecretMap,
    ) -> Result<InjectionOutcome, InjectionError> {
        self.inner.inject(req, ctx, secret).await
    }
}

/// Replaces HTTP Basic Auth password (used by `git` over HTTPS) when it matches the virtual key.
pub struct BasicAuthInjector {
    pub id: String,
    pub hosts: Vec<String>,
    pub schemes: Vec<String>,
    pub expected_username: Option<String>,
    pub inject_username: String,
    pub password_field: String,
}

#[async_trait]
impl AuthInjector for BasicAuthInjector {
    fn id(&self) -> &str {
        &self.id
    }

    fn allowed_hosts(&self) -> &[String] {
        &self.hosts
    }

    fn allowed_schemes(&self) -> &[String] {
        &self.schemes
    }

    async fn inject(
        &self,
        req: &mut UpstreamHttpRequest,
        ctx: &InjectionContext<'_>,
        secret: &ResolvedSecretMap,
    ) -> Result<InjectionOutcome, InjectionError> {
        let Some(real_val) = secret.get(&self.password_field) else {
            return Err(InjectionError::MissingSecretField(
                self.password_field.clone(),
            ));
        };

        let mut injected = false;
        for (name, val) in &mut req.headers {
            if !name.eq_ignore_ascii_case("authorization") {
                continue;
            }
            let Ok(val_str) = std::str::from_utf8(val) else {
                return Err(InjectionError::MalformedHeader);
            };
            let trimmed = val_str.trim();
            let Some(rest) = trimmed
                .strip_prefix("Basic ")
                .or_else(|| trimmed.strip_prefix("basic "))
            else {
                continue;
            };
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(rest.trim())
                .map_err(|_| InjectionError::MalformedHeader)?;
            let decoded_str =
                String::from_utf8(decoded).map_err(|_| InjectionError::MalformedHeader)?;
            let (user, pass) = decoded_str
                .split_once(':')
                .ok_or(InjectionError::MalformedHeader)?;

            if let Some(expected_u) = &self.expected_username {
                if user != expected_u {
                    return Err(InjectionError::InvalidVirtualKey(req.host.clone()));
                }
            }
            // Git may place the token in password (with `x-access-token`) or username when password is empty.
            let matched = ctx.matches_virtual_key(pass)
                || (pass.is_empty() && ctx.matches_virtual_key(user));
            if !matched {
                return Err(InjectionError::InvalidVirtualKey(req.host.clone()));
            }

            let raw_pair = format!("{}:{}", self.inject_username, real_val.expose_secret());
            let encoded = base64::engine::general_purpose::STANDARD.encode(raw_pair.as_bytes());
            *val = format!("Basic {encoded}").into_bytes();
            injected = true;
        }

        if injected {
            Ok(InjectionOutcome::Injected)
        } else {
            Ok(InjectionOutcome::NoMatchingCredentialPresented)
        }
    }
}

/// Replaces raw or scheme-prefixed token in an arbitrary header (e.g. `X-API-Key: <vk>`).
pub struct HeaderTokenInjector {
    pub id: String,
    pub hosts: Vec<String>,
    pub schemes: Vec<String>,
    pub header: String,
    pub inject_scheme: String,
    pub secret_field: String,
}

#[async_trait]
impl AuthInjector for HeaderTokenInjector {
    fn id(&self) -> &str {
        &self.id
    }

    fn allowed_hosts(&self) -> &[String] {
        &self.hosts
    }

    fn allowed_schemes(&self) -> &[String] {
        &self.schemes
    }

    async fn inject(
        &self,
        req: &mut UpstreamHttpRequest,
        ctx: &InjectionContext<'_>,
        secret: &ResolvedSecretMap,
    ) -> Result<InjectionOutcome, InjectionError> {
        let Some(real_val) = secret.get(&self.secret_field) else {
            return Err(InjectionError::MissingSecretField(self.secret_field.clone()));
        };

        let mut injected = false;
        for (name, val) in &mut req.headers {
            if !name.eq_ignore_ascii_case(&self.header) {
                continue;
            }
            let Ok(val_str) = std::str::from_utf8(val) else {
                return Err(InjectionError::MalformedHeader);
            };
            let trimmed = val_str.trim();
            let presented = if !self.inject_scheme.is_empty() {
                let mut parts = trimmed.splitn(2, char::is_whitespace);
                let first = parts.next().unwrap_or("");
                if first.eq_ignore_ascii_case(&self.inject_scheme) {
                    parts.next().map(str::trim).unwrap_or("")
                } else {
                    trimmed
                }
            } else {
                trimmed
            };

            if !ctx.matches_virtual_key(presented) {
                return Err(InjectionError::InvalidVirtualKey(req.host.clone()));
            }

            let new_val = if self.inject_scheme.is_empty() {
                real_val.expose_secret().to_string()
            } else {
                format!("{} {}", self.inject_scheme, real_val.expose_secret())
            };
            *val = new_val.into_bytes();
            injected = true;
        }

        if injected {
            Ok(InjectionOutcome::Injected)
        } else {
            Ok(InjectionOutcome::NoMatchingCredentialPresented)
        }
    }
}

/// RFC 3986 unreserved characters are kept literal; all other bytes are percent-encoded
/// when writing a secret value into a URL query parameter.
const QUERY_VALUE_ENCODE_SET: &percent_encoding::AsciiSet = &percent_encoding::NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

/// Replaces a URL query parameter value (e.g. `?t=<vk>&q=123`) with the real secret
/// when the presented value matches the session's virtual key.
pub struct QueryParamInjector {
    pub id: String,
    pub hosts: Vec<String>,
    pub schemes: Vec<String>,
    pub query_param: String,
    pub secret_field: String,
}

#[async_trait]
impl AuthInjector for QueryParamInjector {
    fn id(&self) -> &str {
        &self.id
    }

    fn allowed_hosts(&self) -> &[String] {
        &self.hosts
    }

    fn allowed_schemes(&self) -> &[String] {
        &self.schemes
    }

    async fn inject(
        &self,
        req: &mut UpstreamHttpRequest,
        ctx: &InjectionContext<'_>,
        secret: &ResolvedSecretMap,
    ) -> Result<InjectionOutcome, InjectionError> {
        let Some(real_val) = secret.get(&self.secret_field) else {
            return Err(InjectionError::MissingSecretField(self.secret_field.clone()));
        };

        let (before_frag, fragment) = match req.path_and_query.split_once('#') {
            Some((b, f)) => (b, Some(f)),
            None => (req.path_and_query.as_str(), None),
        };
        let Some((path, query)) = before_frag.split_once('?') else {
            return Ok(InjectionOutcome::NoMatchingCredentialPresented);
        };

        let mut injected = false;
        let mut out_segments = Vec::new();
        for segment in query.split('&') {
            if segment.is_empty() {
                out_segments.push(String::new());
                continue;
            }
            let (raw_key, raw_val) = match segment.split_once('=') {
                Some((k, v)) => (k, Some(v)),
                None => (segment, None),
            };
            let decoded_key = percent_encoding::percent_decode_str(raw_key).decode_utf8_lossy();
            if decoded_key != self.query_param {
                out_segments.push(segment.to_string());
                continue;
            }

            let presented_raw = raw_val.unwrap_or("");
            let presented = percent_encoding::percent_decode_str(presented_raw)
                .decode_utf8()
                .map_err(|_| InjectionError::InvalidVirtualKey(req.host.clone()))?;
            if !ctx.matches_virtual_key(&presented) {
                return Err(InjectionError::InvalidVirtualKey(req.host.clone()));
            }

            let encoded_real =
                percent_encoding::utf8_percent_encode(real_val.expose_secret(), QUERY_VALUE_ENCODE_SET)
                    .to_string();
            out_segments.push(format!("{raw_key}={encoded_real}"));
            injected = true;
        }

        if injected {
            let mut rebuilt = format!("{path}?{}", out_segments.join("&"));
            if let Some(frag) = fragment {
                rebuilt.push('#');
                rebuilt.push_str(frag);
            }
            req.path_and_query = rebuilt;
            Ok(InjectionOutcome::Injected)
        } else {
            Ok(InjectionOutcome::NoMatchingCredentialPresented)
        }
    }
}

/// RFC 3986 path-segment safe characters kept literal (including `:` used by Telegram bot tokens);
/// delimiters like `/`, `?`, `#`, whitespace and control bytes are percent-encoded.
const PATH_SEGMENT_ENCODE_SET: &percent_encoding::AsciiSet = &percent_encoding::NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~')
    .remove(b':');

/// Replaces a virtual key embedded immediately after a fixed URL path prefix
/// (e.g. `path_prefix = "/bot"` matches `/bot<vk>/sendMessage`, and `path_prefix = "/file/bot"`
/// matches `/file/bot<vk>/photos/1.jpg`).
pub struct PathPrefixInjector {
    pub id: String,
    pub hosts: Vec<String>,
    pub schemes: Vec<String>,
    pub path_prefix: String,
    pub secret_field: String,
}

#[async_trait]
impl AuthInjector for PathPrefixInjector {
    fn id(&self) -> &str {
        &self.id
    }

    fn allowed_hosts(&self) -> &[String] {
        &self.hosts
    }

    fn allowed_schemes(&self) -> &[String] {
        &self.schemes
    }

    async fn inject(
        &self,
        req: &mut UpstreamHttpRequest,
        ctx: &InjectionContext<'_>,
        secret: &ResolvedSecretMap,
    ) -> Result<InjectionOutcome, InjectionError> {
        let Some(real_val) = secret.get(&self.secret_field) else {
            return Err(InjectionError::MissingSecretField(self.secret_field.clone()));
        };

        let (path, suffix) = match req.path_and_query.find(['?', '#']) {
            Some(idx) => (&req.path_and_query[..idx], &req.path_and_query[idx..]),
            None => (req.path_and_query.as_str(), ""),
        };

        let Some(after_prefix) = path.strip_prefix(&self.path_prefix) else {
            return Ok(InjectionOutcome::NoMatchingCredentialPresented);
        };
        let (presented_raw, rest_path) = match after_prefix.find('/') {
            Some(idx) => (&after_prefix[..idx], &after_prefix[idx..]),
            None => (after_prefix, ""),
        };
        if presented_raw.is_empty() {
            return Err(InjectionError::InvalidVirtualKey(req.host.clone()));
        }

        let presented = percent_encoding::percent_decode_str(presented_raw)
            .decode_utf8()
            .map_err(|_| InjectionError::InvalidVirtualKey(req.host.clone()))?;
        if !ctx.matches_virtual_key(&presented) {
            return Err(InjectionError::InvalidVirtualKey(req.host.clone()));
        }

        let encoded_real = percent_encoding::utf8_percent_encode(
            real_val.expose_secret(),
            PATH_SEGMENT_ENCODE_SET,
        )
        .to_string();
        req.path_and_query = format!(
            "{}{}{}{}",
            self.path_prefix, encoded_real, rest_path, suffix
        );
        Ok(InjectionOutcome::Injected)
    }
}

/// Transparently re-signs AWS SigV4 requests (header or presigned-query auth), replacing the
/// client's virtual access key / secret with the real credentials held by the server.
pub struct AwsSigV4Injector {
    pub id: String,
    pub hosts: Vec<String>,
    pub schemes: Vec<String>,
    pub access_key_field: String,
    pub secret_key_field: String,
    pub session_token_field: Option<String>,
    pub region_override: Option<String>,
    pub service_override: Option<String>,
    pub role_arn: Option<String>,
    pub web_identity_region: Option<String>,
}

#[async_trait]
impl AuthInjector for AwsSigV4Injector {
    fn id(&self) -> &str {
        &self.id
    }

    fn allowed_hosts(&self) -> &[String] {
        &self.hosts
    }

    fn allowed_schemes(&self) -> &[String] {
        &self.schemes
    }

    fn is_aws_sigv4(&self) -> bool {
        true
    }

    fn aws_sigv4_info(&self) -> Option<AwsSigV4Info<'_>> {
        Some(AwsSigV4Info {
            access_key_field: &self.access_key_field,
            secret_key_field: &self.secret_key_field,
            session_token_field: self.session_token_field.as_deref(),
            web_identity_role_arn: self.role_arn.as_deref(),
            web_identity_region: self.web_identity_region.as_deref(),
        })
    }

    async fn inject(
        &self,
        req: &mut UpstreamHttpRequest,
        ctx: &InjectionContext<'_>,
        secret: &ResolvedSecretMap,
    ) -> Result<InjectionOutcome, InjectionError> {
        let Some(access_key) = secret.get(&self.access_key_field) else {
            return Err(InjectionError::MissingSecretField(
                self.access_key_field.clone(),
            ));
        };
        let Some(secret_key) = secret.get(&self.secret_key_field) else {
            return Err(InjectionError::MissingSecretField(
                self.secret_key_field.clone(),
            ));
        };
        let session_token = self
            .session_token_field
            .as_ref()
            .and_then(|f| secret.get(f))
            .map(|t| t.expose_secret().to_string());
        crate::sigv4::resign_aws_sigv4(
            req,
            ctx,
            access_key.expose_secret(),
            secret_key.expose_secret(),
            session_token.as_deref(),
            self.region_override.as_deref(),
            self.service_override.as_deref(),
        )
    }
}
