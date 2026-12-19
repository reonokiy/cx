//! Built-in OIDC issuer + AWS STS `AssumeRoleWithWebIdentity` client.
//!
//! `cx-server` exposes a standards-compliant OIDC discovery document and JWKS under its
//! `external_url`. For profiles/platforms configured with an AWS `role_arn`, each request
//! receives a short-lived RS256 JWT whose `sub` identifies the cx profile and user
//! (`profile:<name>:user:<email>`); the server exchanges it with AWS STS for short-lived
//! `ASIA...` credentials and caches them in memory until shortly before expiry.
//!
//! No long-lived AWS access keys are stored or sent to the client in this mode.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use http::{Request, header};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use rsa::RsaPrivateKey;
use rsa::pkcs8::{DecodePrivateKey, EncodePrivateKey, LineEnding};
use rsa::traits::PublicKeyParts;
use rustls::pki_types::ServerName;
use secrecy::{ExposeSecret, SecretString};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio_rustls::TlsConnector;
use uuid::Uuid;

use crate::ssrf::{SsrfPolicy, ssrf_safe_connect};
use crate::store::ServerStore;

const OIDC_SETTING_KEY: &str = "aws_oidc_rsa_private_key_pem_v1";
const STS_AUDIENCE: &str = "sts.amazonaws.com";
const STS_VERSION: &str = "2011-06-15";
const STS_DEFAULT_DURATION_SECS: i64 = 3600;
/// Refresh cached STS credentials this long before AWS reports they expire.
const STS_REFRESH_MARGIN_SECS: i64 = 300;
const TOKEN_TTL_SECS: i64 = 300;

struct OidcKeyMaterial {
    private_pem: SecretString,
    kid: String,
    jwk: Value,
    bits: u32,
}

impl OidcKeyMaterial {
    fn from_pem(pem: String) -> Result<Self, String> {
        let key = RsaPrivateKey::from_pkcs8_pem(pem.trim())
            .map_err(|e| format!("failed to parse stored AWS OIDC RSA key: {e}"))?;
        let public = key.to_public_key();
        let bits = (public.size() as u32) * 8;
        let n = URL_SAFE_NO_PAD.encode(public.n().to_bytes_be());
        let e = URL_SAFE_NO_PAD.encode(public.e().to_bytes_be());
        let mut hasher = Sha256::new();
        hasher.update(public.n().to_bytes_be());
        hasher.update([0u8]);
        hasher.update(public.e().to_bytes_be());
        let digest = hasher.finalize();
        let kid = URL_SAFE_NO_PAD.encode(&digest[..16]);
        let jwk = json!({
            "kty": "RSA",
            "use": "sig",
            "alg": "RS256",
            "kid": kid,
            "n": n,
            "e": e,
        });
        Ok(Self {
            private_pem: SecretString::from(pem),
            kid,
            jwk,
            bits,
        })
    }

    fn encoding_key(&self) -> Result<EncodingKey, String> {
        EncodingKey::from_rsa_pem(self.private_pem.expose_secret().as_bytes())
            .map_err(|e| format!("invalid AWS OIDC RSA key: {e}"))
    }
}

fn generate_rsa_key_pem(rsa_bits: u32) -> Result<String, String> {
    let mut rng = rand::thread_rng();
    let key = RsaPrivateKey::new(&mut rng, rsa_bits as usize)
        .map_err(|e| format!("failed to generate {rsa_bits}-bit AWS OIDC RSA key: {e}"))?;
    let pem = key
        .to_pkcs8_pem(LineEnding::LF)
        .map_err(|e| format!("failed to encode AWS OIDC RSA key: {e}"))?;
    Ok(pem.to_string())
}

/// Shared OIDC issuer for AWS Web Identity tokens.
pub struct AwsOidcIssuer {
    issuer: String,
    rsa_bits: u32,
    store: Arc<dyn ServerStore>,
    key: tokio::sync::Mutex<Option<Arc<OidcKeyMaterial>>>,
}

pub struct WebIdentityTokenRequest<'a> {
    pub profile_name: &'a str,
    pub user_email: &'a str,
    pub user_id: &'a str,
    pub platform_id: &'a str,
    pub session_id: &'a str,
}

#[derive(Debug, Serialize)]
struct AwsWebIdentityClaims {
    iss: String,
    aud: String,
    sub: String,
    iat: i64,
    nbf: i64,
    exp: i64,
    jti: String,
    email: String,
    cx_profile: String,
    cx_user: String,
    cx_user_id: String,
    cx_platform: String,
    cx_session: String,
}

impl AwsOidcIssuer {
    pub fn new(external_url: &str, store: Arc<dyn ServerStore>) -> Arc<Self> {
        Self::new_with_rsa_bits(
            external_url,
            store,
            crate::config::default_aws_oidc_rsa_bits(),
        )
    }

    pub fn new_with_rsa_bits(
        external_url: &str,
        store: Arc<dyn ServerStore>,
        rsa_bits: u32,
    ) -> Arc<Self> {
        Arc::new(Self {
            issuer: external_url.trim_end_matches('/').to_string(),
            rsa_bits,
            store,
            key: tokio::sync::Mutex::new(None),
        })
    }

    pub fn rsa_bits(&self) -> u32 {
        self.rsa_bits
    }

    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    pub fn jwks_uri(&self) -> String {
        format!("{}/.well-known/jwks.json", self.issuer)
    }

    /// Public OIDC discovery document (served at `/.well-known/openid-configuration`).
    pub fn discovery_document(&self) -> Value {
        json!({
            "issuer": self.issuer,
            "jwks_uri": self.jwks_uri(),
            "response_types_supported": ["id_token"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["RS256"],
            "scopes_supported": ["openid"],
            "claims_supported": [
                "sub", "aud", "iss", "exp", "iat", "nbf", "jti",
                "email", "cx_profile", "cx_user", "cx_user_id",
                "cx_platform", "cx_session"
            ],
        })
    }

    async fn ensure_key(&self) -> Result<Arc<OidcKeyMaterial>, String> {
        {
            let guard = self.key.lock().await;
            if let Some(key) = guard.as_ref() {
                return Ok(Arc::clone(key));
            }
        }
        // Load or lazily generate the RSA signing key outside the hot path.
        let stored = self
            .store
            .get_setting(OIDC_SETTING_KEY)
            .await
            .map_err(|e| format!("failed to load AWS OIDC signing key: {e}"))?;
        let pem = match stored {
            Some(pem) => pem,
            None => {
                let rsa_bits = self.rsa_bits;
                let generated = tokio::task::spawn_blocking(move || generate_rsa_key_pem(rsa_bits))
                    .await
                    .map_err(|e| format!("AWS OIDC key generation task failed: {e}"))??;
                self.store
                    .get_or_init_setting(OIDC_SETTING_KEY, &generated)
                    .await
                    .map_err(|e| format!("failed to persist AWS OIDC signing key: {e}"))?
            }
        };
        let material = Arc::new(OidcKeyMaterial::from_pem(pem)?);
        if material.bits != self.rsa_bits {
            tracing::warn!(
                stored_bits = material.bits,
                configured_bits = self.rsa_bits,
                "stored AWS OIDC signing key size differs from [security].aws_oidc_rsa_bits; keeping existing key (reset the persisted key to rotate)"
            );
        } else {
            tracing::debug!(
                rsa_bits = material.bits,
                "loaded AWS OIDC signing key"
            );
        }
        let mut guard = self.key.lock().await;
        if let Some(existing) = guard.as_ref() {
            return Ok(Arc::clone(existing));
        }
        *guard = Some(Arc::clone(&material));
        Ok(material)
    }

    /// Public JWKS document (served at `/.well-known/jwks.json`).
    pub async fn jwks_document(&self) -> Result<Value, String> {
        let key = self.ensure_key().await?;
        Ok(json!({ "keys": [key.jwk.clone()] }))
    }

    /// Issue a short-lived RS256 JWT suitable for AWS `AssumeRoleWithWebIdentity`.
    pub async fn issue_web_identity_token(
        &self,
        req: &WebIdentityTokenRequest<'_>,
    ) -> Result<String, String> {
        let key = self.ensure_key().await?;
        let now = Utc::now().timestamp();
        let email_lc = req.user_email.trim().to_ascii_lowercase();
        let claims = AwsWebIdentityClaims {
            iss: self.issuer.clone(),
            aud: STS_AUDIENCE.to_string(),
            sub: format!("profile:{}:user:{}", req.profile_name, email_lc),
            iat: now,
            nbf: now - 5,
            exp: now + TOKEN_TTL_SECS,
            jti: Uuid::new_v4().to_string(),
            email: email_lc.clone(),
            cx_profile: req.profile_name.to_string(),
            cx_user: email_lc,
            cx_user_id: req.user_id.to_string(),
            cx_platform: req.platform_id.to_string(),
            cx_session: req.session_id.to_string(),
        };
        let mut header = Header::new(Algorithm::RS256);
        header.typ = Some("JWT".to_string());
        header.kid = Some(key.kid.clone());
        encode(&header, &claims, &key.encoding_key()?).map_err(|e| {
            format!("failed to sign AWS Web Identity token: {e}")
        })
    }
}

/// Short-lived STS credentials resolved for one request/user.
#[derive(Clone, Debug)]
pub struct StsCredentials {
    pub access_key_id: SecretString,
    pub secret_access_key: SecretString,
    pub session_token: SecretString,
    pub expires_at: i64,
}

impl StsCredentials {
    pub fn access_key_id(&self) -> &str {
        self.access_key_id.expose_secret()
    }
    pub fn secret_access_key(&self) -> &str {
        self.secret_access_key.expose_secret()
    }
    pub fn session_token(&self) -> &str {
        self.session_token.expose_secret()
    }
}

pub struct StsWebIdentityRequest<'a> {
    pub role_arn: &'a str,
    pub region: Option<&'a str>,
    pub profile_name: &'a str,
    pub platform_id: &'a str,
    pub user_email: &'a str,
    pub user_id: &'a str,
    pub session_id: &'a str,
}

/// AWS STS client that exchanges cx-issued Web Identity JWTs for temporary credentials.
pub struct AwsStsClient {
    issuer: Arc<AwsOidcIssuer>,
    cache: tokio::sync::Mutex<HashMap<String, Arc<StsCredentials>>>,
    ssrf_policy: Arc<SsrfPolicy>,
    tls: TlsConnector,
}

impl AwsStsClient {
    pub fn new(
        issuer: Arc<AwsOidcIssuer>,
        ssrf_policy: Arc<SsrfPolicy>,
        tls: TlsConnector,
    ) -> Arc<Self> {
        Arc::new(Self {
            issuer,
            cache: tokio::sync::Mutex::new(HashMap::new()),
            ssrf_policy,
            tls,
        })
    }

    pub async fn assume_role_with_web_identity(
        &self,
        req: &StsWebIdentityRequest<'_>,
    ) -> Result<Arc<StsCredentials>, String> {
        let session_name = sanitize_role_session_name(req.user_email);
        let sts_host = sts_endpoint_host(req.region);
        let now = Utc::now().timestamp();
        let cache_key = format!(
            "{}|{}|{}|{}|{}|{}|{}|{}",
            self.issuer.issuer(),
            req.role_arn,
            sts_host,
            session_name,
            req.profile_name,
            req.platform_id,
            req.user_id,
            req.user_email.to_ascii_lowercase()
        );
        {
            let cache = self.cache.lock().await;
            if let Some(cached) = cache.get(&cache_key)
                && cached.expires_at > now + STS_REFRESH_MARGIN_SECS
            {
                return Ok(Arc::clone(cached));
            }
        }

        let token = self
            .issuer
            .issue_web_identity_token(&WebIdentityTokenRequest {
                profile_name: req.profile_name,
                user_email: req.user_email,
                user_id: req.user_id,
                platform_id: req.platform_id,
                session_id: req.session_id,
            })
            .await?;
        let body = form_encode_pairs(&[
            ("Action", "AssumeRoleWithWebIdentity"),
            ("Version", STS_VERSION),
            ("RoleArn", req.role_arn),
            ("RoleSessionName", &session_name),
            ("WebIdentityToken", &token),
            ("DurationSeconds", &STS_DEFAULT_DURATION_SECS.to_string()),
        ]);
        let response_text = self.post_sts(&sts_host, body).await?;
        let creds = Arc::new(parse_sts_credentials(&response_text, now)?);
        self.cache
            .lock()
            .await
            .insert(cache_key, Arc::clone(&creds));
        Ok(creds)
    }

    async fn post_sts(&self, sts_host: &str, body: String) -> Result<String, String> {
        let tcp = tokio::time::timeout(
            Duration::from_secs(10),
            ssrf_safe_connect(sts_host, 443, &self.ssrf_policy),
        )
        .await
        .map_err(|_| "AWS STS connect timed out".to_string())?
        .map_err(|e| format!("AWS STS connect failed: {e}"))?;
        let server_name = ServerName::try_from(sts_host.to_string())
            .map_err(|_| format!("invalid AWS STS host '{sts_host}'"))?;
        let tls_stream = tokio::time::timeout(
            Duration::from_secs(10),
            self.tls.connect(server_name, tcp),
        )
        .await
        .map_err(|_| "AWS STS TLS handshake timed out".to_string())?
        .map_err(|e| format!("AWS STS TLS handshake failed: {e}"))?;

        let io = TokioIo::new(tls_stream);
        let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
            .await
            .map_err(|e| format!("AWS STS HTTP handshake failed: {e}"))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let request = Request::builder()
            .method("POST")
            .uri("/")
            .header(header::HOST, sts_host)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::USER_AGENT, "cx-server/aws-web-identity")
            .header(header::CONTENT_LENGTH, body.len().to_string())
            .body(Full::new(Bytes::from(body)))
            .map_err(|e| format!("AWS STS request build failed: {e}"))?;

        let response = tokio::time::timeout(Duration::from_secs(15), sender.send_request(request))
            .await
            .map_err(|_| "AWS STS request timed out".to_string())?
            .map_err(|e| format!("AWS STS request failed: {e}"))?;
        let status = response.status();
        let bytes = response
            .into_body()
            .collect()
            .await
            .map_err(|e| format!("AWS STS response read failed: {e}"))?
            .to_bytes();
        let text = String::from_utf8_lossy(&bytes).to_string();
        if !status.is_success() {
            return Err(format!(
                "AWS STS HTTP {}: {}",
                status.as_u16(),
                extract_sts_error(&text)
            ));
        }
        Ok(text)
    }
}

fn sts_endpoint_host(region: Option<&str>) -> String {
    let region = region.map(str::trim).unwrap_or("");
    let safe = !region.is_empty()
        && region.len() <= 32
        && region
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if safe && region.starts_with("cn-") {
        format!("sts.{region}.amazonaws.com.cn")
    } else if safe && region.starts_with("us-gov-") {
        format!("sts.{region}.amazonaws.com")
    } else {
        "sts.amazonaws.com".to_string()
    }
}

fn sanitize_role_session_name(email: &str) -> String {
    let mut cleaned: String = email
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '+' | '=' | ',' | '.' | '@' | '-' | '_') {
                c
            } else {
                '-'
            }
        })
        .collect();
    if cleaned.trim_matches('-').is_empty() {
        cleaned = "cx-user".to_string();
    }
    if cleaned.len() > 64 {
        let digest = Sha256::digest(email.as_bytes());
        let suffix = URL_SAFE_NO_PAD.encode(&digest[..6]);
        cleaned.truncate(55);
        cleaned.push('-');
        cleaned.push_str(&suffix);
    }
    if cleaned.len() < 2 {
        cleaned = format!("cx-{cleaned}");
    }
    cleaned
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
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
}

fn xml_unescape(raw: &str) -> String {
    raw.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    Some(xml_unescape(xml[start..end].trim()))
}

fn extract_sts_error(xml: &str) -> String {
    let code = extract_xml_tag(xml, "Code").unwrap_or_else(|| "UnknownError".to_string());
    let message = extract_xml_tag(xml, "Message").unwrap_or_default();
    let mut detail = if message.is_empty() {
        code
    } else {
        format!("{code}: {message}")
    };
    if detail.len() > 400 {
        detail.truncate(400);
    }
    detail
}

fn parse_sts_credentials(xml: &str, now: i64) -> Result<StsCredentials, String> {
    if xml.contains("<ErrorResponse") || xml.contains("<Error>") {
        return Err(format!("AWS STS error: {}", extract_sts_error(xml)));
    }
    let access_key_id = extract_xml_tag(xml, "AccessKeyId")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "AWS STS response missing AccessKeyId".to_string())?;
    let secret_access_key = extract_xml_tag(xml, "SecretAccessKey")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "AWS STS response missing SecretAccessKey".to_string())?;
    let session_token = extract_xml_tag(xml, "SessionToken")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "AWS STS response missing SessionToken".to_string())?;
    let expiration = extract_xml_tag(xml, "Expiration")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "AWS STS response missing Expiration".to_string())?;
    let expires_at = DateTime::parse_from_rfc3339(&expiration)
        .map_err(|e| format!("invalid AWS STS Expiration '{expiration}': {e}"))?
        .with_timezone(&Utc)
        .timestamp();
    if expires_at <= now {
        return Err("AWS STS returned already-expired credentials".to_string());
    }
    Ok(StsCredentials {
        access_key_id: SecretString::from(access_key_id),
        secret_access_key: SecretString::from(secret_access_key),
        session_token: SecretString::from(session_token),
        expires_at,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::MemoryStore;

    #[test]
    fn parses_sts_success_and_error_xml() {
        let xml = r#"<AssumeRoleWithWebIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
          <AssumeRoleWithWebIdentityResult>
            <Credentials>
              <AccessKeyId>ASIAEXAMPLE123</AccessKeyId>
              <SecretAccessKey>secret+/=&amp;x</SecretAccessKey>
              <SessionToken>token-abc</SessionToken>
              <Expiration>2030-01-01T00:00:00Z</Expiration>
            </Credentials>
            <SubjectFromWebIdentityToken>sub</SubjectFromWebIdentityToken>
          </AssumeRoleWithWebIdentityResult>
          <ResponseMetadata><RequestId>req</RequestId></ResponseMetadata>
        </AssumeRoleWithWebIdentityResponse>"#;
        let creds = parse_sts_credentials(xml, 1_700_000_000).unwrap();
        assert_eq!(creds.access_key_id(), "ASIAEXAMPLE123");
        assert_eq!(creds.secret_access_key(), "secret+/=&x");
        assert_eq!(creds.session_token(), "token-abc");
        assert_eq!(creds.expires_at, 1_893_456_000);

        let err = parse_sts_credentials(
            "<ErrorResponse><Error><Code>AccessDenied</Code><Message>not allowed &lt;here&gt;</Message></Error></ErrorResponse>",
            1,
        )
        .unwrap_err();
        assert!(err.contains("AccessDenied") && err.contains("not allowed <here>"), "{err}");
        assert!(parse_sts_credentials("<Unknown/>", 1).is_err());
    }

    #[test]
    fn sanitizes_role_session_name_and_sts_endpoint() {
        assert_eq!(sanitize_role_session_name("Alice@Example.com"), "Alice@Example.com");
        assert_eq!(sanitize_role_session_name("a/../b c"), "a-..-b-c");
        assert_eq!(sanitize_role_session_name(""), "cx-user");
        assert_eq!(sanitize_role_session_name("x"), "cx-x");
        let long = format!("{}@example.com", "a".repeat(80));
        let s = sanitize_role_session_name(&long);
        assert_eq!(s.len(), 64);
        assert!(s.contains('-'));

        assert_eq!(sts_endpoint_host(Some("us-east-1")), "sts.amazonaws.com");
        assert_eq!(sts_endpoint_host(Some("cn-north-1")), "sts.cn-north-1.amazonaws.com.cn");
        assert_eq!(sts_endpoint_host(Some("us-gov-west-1")), "sts.us-gov-west-1.amazonaws.com");
        assert_eq!(sts_endpoint_host(Some("auto")), "sts.amazonaws.com");
        assert_eq!(sts_endpoint_host(Some("bad host")), "sts.amazonaws.com");
    }

    #[test]
    fn form_encode_escapes_arn_and_token() {
        let body = form_encode_pairs(&[
            ("Action", "AssumeRoleWithWebIdentity"),
            ("RoleArn", "arn:aws:iam::123456789012:role/cx-dev"),
        ]);
        assert_eq!(
            body,
            "Action=AssumeRoleWithWebIdentity&RoleArn=arn%3Aaws%3Aiam%3A%3A123456789012%3Arole%2Fcx-dev"
        );
    }

    #[tokio::test]
    async fn issuer_persists_key_and_issues_verifiable_jwt_claims() {
        let cipher = cx_crypto::EnvelopeCipher::from_base64(
            &base64::engine::general_purpose::STANDARD.encode([3u8; 32]),
        )
        .unwrap();
        let store: Arc<dyn ServerStore> = Arc::new(MemoryStore::new(Some(cipher)));
        // Default configuration requests 4096-bit RSA keys.
        let default_issuer =
            AwsOidcIssuer::new("https://cx.example.com", Arc::new(MemoryStore::new(None)));
        assert_eq!(default_issuer.rsa_bits(), 4096);

        // Use 2048 here to keep this test fast; other tests cover longer key generation.
        let issuer = AwsOidcIssuer::new_with_rsa_bits(
            "https://cx.example.com/",
            Arc::clone(&store),
            2048,
        );
        assert_eq!(issuer.issuer(), "https://cx.example.com");
        assert_eq!(issuer.rsa_bits(), 2048);
        let doc = issuer.discovery_document();
        assert_eq!(doc["issuer"], "https://cx.example.com");
        assert_eq!(doc["jwks_uri"], "https://cx.example.com/.well-known/jwks.json");
        let jwks = issuer.jwks_document().await.unwrap();
        let kid = jwks["keys"][0]["kid"].as_str().unwrap().to_string();
        assert_eq!(jwks["keys"][0]["alg"], "RS256");
        let jwk = &jwks["keys"][0];

        let token = issuer
            .issue_web_identity_token(&WebIdentityTokenRequest {
                profile_name: "dev",
                user_email: "Alice@Example.com",
                user_id: "user-1",
                platform_id: "aws",
                session_id: "sess-1",
            })
            .await
            .unwrap();
        let header = jsonwebtoken::decode_header(&token).unwrap();
        assert_eq!(header.alg, Algorithm::RS256);
        assert_eq!(header.kid.as_deref(), Some(kid.as_str()));

        let mut validation = jsonwebtoken::Validation::new(Algorithm::RS256);
        validation.set_audience(&["sts.amazonaws.com"]);
        validation.set_issuer(&["https://cx.example.com"]);
        let key = jsonwebtoken::DecodingKey::from_rsa_components(
            jwk["n"].as_str().unwrap(),
            jwk["e"].as_str().unwrap(),
        )
        .unwrap();
        let decoded = jsonwebtoken::decode::<serde_json::Value>(&token, &key, &validation).unwrap();
        let claims = decoded.claims;
        assert_eq!(claims["sub"], "profile:dev:user:alice@example.com");
        assert_eq!(claims["cx_profile"], "dev");
        assert_eq!(claims["cx_platform"], "aws");
        assert_eq!(claims["email"], "alice@example.com");

        // A second issuer instance against the same store reuses the persisted key.
        let issuer2 =
            AwsOidcIssuer::new_with_rsa_bits("https://cx.example.com", store, 2048);
        let jwks2 = issuer2.jwks_document().await.unwrap();
        assert_eq!(jwks2["keys"][0]["kid"].as_str(), Some(kid.as_str()));
    }

    #[tokio::test]
    async fn issuer_supports_configured_longer_rsa_key_sizes() {
        let store: Arc<dyn ServerStore> = Arc::new(MemoryStore::new(None));
        let issuer = AwsOidcIssuer::new_with_rsa_bits("https://cx.example.com", store, 3072);
        assert_eq!(issuer.rsa_bits(), 3072);
        let jwks = issuer.jwks_document().await.unwrap();
        let n = URL_SAFE_NO_PAD.decode(jwks["keys"][0]["n"].as_str().unwrap()).unwrap();
        assert_eq!(n.len(), 384, "3072-bit RSA modulus should be 384 bytes");
    }
}
