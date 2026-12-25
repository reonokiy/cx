use std::collections::BTreeMap;
use std::io::BufReader;
use std::sync::Arc;
use std::time::Instant;

use async_trait::async_trait;
use bytes::Bytes;
use chrono::Utc;
use cx_crypto::{SessionClaims, SessionVerifier};
use cx_plugin::{
    AuthInjector, CompiledPolicy, InjectionContext, InjectionOutcome, L7Target, PolicyDecision,
    ResolvedProfile, ResolvedSecretMap, SecretBinding, SecretScope, UpstreamHttpRequest,
};
use cx_protocol::{
    AuthHello, ConnectAck, ConnectMeta, CxGatewayError, RequestMeta, ResponseMeta, RouteDecision,
    write_frame,
};
use cx_tunnel::TunnelHandler;
use http::{HeaderName, HeaderValue, Method, Request, Uri};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use quinn::{RecvStream, SendStream};
use rustls::RootCertStore;
use rustls::pki_types::ServerName;
use secrecy::{ExposeSecret, SecretString};
use tokio_rustls::TlsConnector;
use tracing::{debug, info, warn};

use crate::aws_oidc::{AwsStsClient, StsWebIdentityRequest};
use crate::oauth2_refresh::{Oauth2RefreshClient, Oauth2RefreshRequest};
use crate::scrubber::{scrub_bytes, scrub_headers};
use crate::ssrf::{SsrfPolicy, ssrf_safe_connect};
use crate::store::{AuditEvent, ServerStore};

const MAX_BODY_BYTES: usize = 64 * 1024 * 1024;
const MAX_SSE_EVENT_BYTES: usize = 8 * 1024 * 1024;

struct L7Owner<'a> {
    id: &'a str,
    policy: &'a CompiledPolicy,
    secret_bindings: &'a BTreeMap<String, SecretBinding>,
    optional_secret_fields: &'a [String],
    injectors: &'a [Arc<dyn AuthInjector>],
    allow_insecure_http: bool,
}

enum UpstreamBody {
    Buffered(Bytes),
    SseStream(hyper::body::Incoming),
}

pub struct AuthenticatedSession {
    pub claims: SessionClaims,
    pub profile: Arc<ResolvedProfile>,
    /// Allowed virtual key hashes strictly partitioned by `platform_id`.
    pub allowed_vk_hashes: BTreeMap<String, Vec<String>>,
}

pub struct DataPlaneHandler {
    pub verifier: SessionVerifier,
    pub store: Arc<dyn ServerStore>,
    pub profiles: Arc<arc_swap::ArcSwap<BTreeMap<String, Arc<ResolvedProfile>>>>,
    pub ssrf_policy: Arc<SsrfPolicy>,
    pub upstream_tls: TlsConnector,
    pub aws_sts: Arc<AwsStsClient>,
    pub oauth2_refresh: Arc<Oauth2RefreshClient>,
}

impl DataPlaneHandler {
    pub fn build_upstream_tls(extra_ca_pem: Option<&str>) -> anyhow::Result<TlsConnector> {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let native = rustls_native_certs::load_native_certs();
        for cert in native.certs {
            let _ = roots.add(cert);
        }
        if let Some(pem) = extra_ca_pem {
            let mut reader = BufReader::new(pem.as_bytes());
            for cert in rustls_pemfile::certs(&mut reader) {
                roots.add(cert?)?;
            }
        }
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(TlsConnector::from(Arc::new(tls_cfg)))
    }

    async fn persist_rotated_refresh_token(
        &self,
        bindings: &BTreeMap<String, SecretBinding>,
        slot: &str,
        owner_user_id: &str,
        new_refresh_token: &str,
        platform_id: &str,
    ) {
        let Some(SecretBinding::Db { scope, name, field }) = bindings.get(slot) else {
            return;
        };
        let (scope_str, owner) = match scope {
            SecretScope::Shared => ("shared", None),
            SecretScope::Personal => ("personal", Some(owner_user_id)),
        };
        let key = field.as_deref().unwrap_or(slot).to_string();
        let mut fields = BTreeMap::new();
        fields.insert(key, new_refresh_token.to_string());
        if let Err(err) = self
            .store
            .upsert_encrypted_secret(name, scope_str, owner, &fields)
            .await
        {
            warn!(
                platform = %platform_id,
                secret = %name,
                error = %err,
                "failed persisting rotated OAuth2 refresh_token"
            );
        }
    }

    async fn resolve_secret_map(
        &self,
        bindings: &BTreeMap<String, SecretBinding>,
        optional_fields: &[String],
        owner_user_id: &str,
        skip_fields: &[String],
    ) -> Result<ResolvedSecretMap, String> {
        let mut out = BTreeMap::new();
        // Decrypted DB secret maps cached per `(scope, name)` for the duration of this call.
        let mut db_cache: BTreeMap<(String, String), BTreeMap<String, SecretString>> =
            BTreeMap::new();
        for (field, binding) in bindings {
            // Keyless AWS Web Identity supplies these fields from STS instead of static credentials.
            if skip_fields.iter().any(|f| f == field) {
                continue;
            }
            let resolved: Result<SecretString, String> = async {
                Ok(match binding {
                    SecretBinding::Env { var } => {
                        let v = std::env::var(var)
                            .map_err(|_| format!("missing environment secret '{var}'"))?;
                        SecretString::from(v)
                    }
                    SecretBinding::Inline { value } => SecretString::from(value.clone()),
                    SecretBinding::Db {
                        scope,
                        name,
                        field: db_field,
                    } => {
                        let key_name = db_field.as_deref().unwrap_or(field.as_str());
                        let (scope_str, owner) = match scope {
                            SecretScope::Shared => ("shared", None),
                            SecretScope::Personal => ("personal", Some(owner_user_id)),
                        };
                        let cache_key = (scope_str.to_string(), name.clone());
                        if !db_cache.contains_key(&cache_key) {
                            let map = self
                                .store
                                .get_encrypted_secret(name, scope_str, owner)
                                .await
                                .map_err(|e| {
                                    format!("failed decrypting {scope_str} secret '{name}': {e}")
                                })?
                                .ok_or_else(|| {
                                    format!("{scope_str} secret '{name}' not found in DB")
                                })?;
                            db_cache.insert(cache_key.clone(), map);
                        }
                        db_cache[&cache_key].get(key_name).cloned().ok_or_else(|| {
                            format!("field '{key_name}' missing in {scope_str} secret '{name}'")
                        })?
                    }
                })
            }
            .await;
            match resolved {
                Ok(val) => {
                    out.insert(field.clone(), val);
                }
                // Optional fields (e.g. STS `session_token`) are skipped when unavailable.
                Err(_) if optional_fields.contains(field) => {}
                Err(e) => return Err(e),
            }
        }
        // Optional fields that live inside an already-loaded DB secret map are picked up
        // automatically so they are used for signing *and* scrubbed from responses.
        for opt in optional_fields {
            if out.contains_key(opt) || skip_fields.iter().any(|f| f == opt) {
                continue;
            }
            if let Some(v) = db_cache.values().find_map(|m| m.get(opt)) {
                out.insert(opt.clone(), v.clone());
            }
        }
        Ok(out)
    }
}

#[async_trait]
impl TunnelHandler for DataPlaneHandler {
    type Session = AuthenticatedSession;

    async fn authenticate(&self, hello: AuthHello) -> Result<Arc<Self::Session>, CxGatewayError> {
        let claims = self
            .verifier
            .verify(&hello.session_token)
            .map_err(|e| CxGatewayError::new("UNAUTHORIZED", e.to_string()))?;

        if self
            .store
            .is_session_revoked(&claims.sid)
            .await
            .unwrap_or(false)
        {
            return Err(CxGatewayError::new("SESSION_REVOKED", "session was revoked"));
        }

        let profile = self
            .profiles
            .load()
            .get(&claims.profile)
            .cloned()
            .ok_or_else(|| {
                CxGatewayError::new("UNKNOWN_PROFILE", format!("profile '{}' not found", claims.profile))
            })?;

        let mut allowed_vk_hashes: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (platform_id, ephemeral_hash) in &claims.vk_hashes {
            allowed_vk_hashes
                .entry(platform_id.clone())
                .or_default()
                .push(ephemeral_hash.clone());
        }
        if let Ok(static_map) = self
            .store
            .list_active_virtual_key_hashes(&claims.uid, &claims.profile)
            .await
        {
            for (platform_id, hashes) in static_map {
                allowed_vk_hashes
                    .entry(platform_id)
                    .or_default()
                    .extend(hashes);
            }
        }

        info!(
            user = %claims.email,
            profile = %claims.profile,
            sid = %claims.sid,
            client_ip = %claims.client_ip,
            "QUIC session authenticated"
        );

        Ok(Arc::new(AuthenticatedSession {
            claims,
            profile,
            allowed_vk_hashes,
        }))
    }

    async fn handle_l7(
        &self,
        session: Arc<Self::Session>,
        meta: RequestMeta,
        mut send: SendStream,
        mut recv: RecvStream,
    ) {
        let started = Instant::now();

        // Always read the latest profile snapshot so WebUI rule/platform edits apply immediately.
        let profiles = self.profiles.load_full();
        let Some(profile) = profiles.get(&session.profile.name) else {
            let reason = format!("profile '{}' no longer exists", session.profile.name);
            self.record_l7_audit(
                &session,
                "",
                &meta,
                None,
                "deny",
                Some(403),
                "deny",
                Some(reason.clone()),
                started,
            )
            .await;
            let _ = write_l7_error(&mut send, 403, "PROFILE_REMOVED", &reason).await;
            return;
        };

        let route = profile.routing.resolve(&meta.host, meta.port);
        let target = profile.find_l7_target(&meta.host, meta.port, &meta.path_and_query);
        let platform_id = match target {
            Some(L7Target::Mcp(m)) => m.id.as_str(),
            Some(L7Target::Platform(p)) => p.id.as_str(),
            None => "",
        };

        let route_tier = match route {
            RouteDecision::Inject => "inject",
            RouteDecision::ServerHttpPassthrough => "server_http_passthrough",
            _ => {
                let reason = format!(
                    "host '{}' is not allowed for L7 processing on profile '{}'",
                    meta.host, profile.name
                );
                self.record_l7_audit(
                    &session,
                    platform_id,
                    &meta,
                    None,
                    "deny",
                    Some(403),
                    "deny",
                    Some(reason.clone()),
                    started,
                )
                .await;
                let _ = write_l7_error(&mut send, 403, "HOST_NOT_ALLOWED", &reason).await;
                return;
            }
        };

        let Some(target) = target else {
            let reason = format!(
                "no platform owns host '{}' in profile '{}'",
                meta.host, profile.name
            );
            self.record_l7_audit(
                &session,
                "",
                &meta,
                None,
                route_tier,
                Some(403),
                "deny",
                Some(reason.clone()),
                started,
            )
            .await;
            let _ = write_l7_error(&mut send, 403, "PLATFORM_NOT_FOUND", &reason).await;
            return;
        };

        let owner = match target {
            L7Target::Mcp(m) => L7Owner {
                id: &m.id,
                policy: &m.policy,
                secret_bindings: &m.secret_bindings,
                optional_secret_fields: &[],
                injectors: &m.injectors,
                allow_insecure_http: m.spec.allow_insecure_http,
            },
            L7Target::Platform(p) => L7Owner {
                id: &p.id,
                policy: &p.policy,
                secret_bindings: &p.secret_bindings,
                optional_secret_fields: &p.optional_secret_fields,
                injectors: &p.injectors,
                allow_insecure_http: p.injectors.iter().any(|inj| {
                    inj.allowed_schemes()
                        .iter()
                        .any(|s| s.eq_ignore_ascii_case("http"))
                }),
            },
        };

        if !meta.scheme.eq_ignore_ascii_case("https")
            && !(meta.scheme.eq_ignore_ascii_case("http") && owner.allow_insecure_http)
        {
            let reason = format!(
                "insecure scheme '{}' disallowed for '{}'",
                meta.scheme, owner.id
            );
            let effective_tier = if owner.injectors.is_empty() {
                "server_http_passthrough"
            } else {
                route_tier
            };
            self.record_l7_audit(
                &session,
                owner.id,
                &meta,
                None,
                effective_tier,
                Some(400),
                "deny",
                Some(reason.clone()),
                started,
            )
            .await;
            let _ = write_l7_error(&mut send, 400, "INSECURE_SCHEME", &reason).await;
            return;
        }

        let effective_route_tier = if owner.injectors.is_empty() {
            "server_http_passthrough"
        } else {
            route_tier
        };

        // Fast pre-body HTTP policy check before buffering request body
        if let Some(PolicyDecision::Deny(reason)) = owner.policy.evaluate_http_precheck(
            &meta.method,
            &meta.host,
            &meta.path_and_query,
        ) {
            self.record_l7_audit(
                &session,
                owner.id,
                &meta,
                None,
                effective_route_tier,
                Some(403),
                "deny",
                Some(reason.clone()),
                started,
            )
            .await;
            let _ = write_l7_error(&mut send, 403, "POLICY_DENIED", &reason).await;
            return;
        }

        // Read streaming request body up to safety limit
        let mut req_body = Vec::new();
        let mut chunk = [0u8; 16 * 1024];
        loop {
            match recv.read(&mut chunk).await {
                Ok(Some(n)) => {
                    if req_body.len() + n > MAX_BODY_BYTES {
                        let _ = write_l7_error(
                            &mut send,
                            413,
                            "PAYLOAD_TOO_LARGE",
                            "request body exceeded limit",
                        )
                        .await;
                        return;
                    }
                    req_body.extend_from_slice(&chunk[..n]);
                }
                Ok(None) => break,
                Err(e) => {
                    warn!(error = %e, "failed reading L7 request body from QUIC stream");
                    return;
                }
            }
        }

        // Full L7 + read-only JSON-RPC MCP policy check
        let (policy_decision, mcp_audit) = owner.policy.evaluate_with_request(
            &meta.method,
            &meta.host,
            &meta.path_and_query,
            &meta.headers,
            &req_body,
        );
        if let PolicyDecision::Deny(reason) = policy_decision {
            self.record_l7_audit(
                &session,
                owner.id,
                &meta,
                mcp_audit.as_ref(),
                effective_route_tier,
                Some(403),
                "deny",
                Some(reason.clone()),
                started,
            )
            .await;
            let _ = write_l7_error(&mut send, 403, "POLICY_DENIED", &reason).await;
            return;
        }

        let mut upstream_req = UpstreamHttpRequest {
            method: meta.method.clone(),
            scheme: meta.scheme.clone(),
            host: meta.host.clone(),
            port: meta.port,
            path_and_query: meta.path_and_query.clone(),
            headers: meta.headers.clone(),
        };

        // Platform/MCP-scoped secret injection (ONLY resolves & scrubs the owning target's secrets)
        let mut secrets_for_scrub: Vec<SecretString> = Vec::new();
        if owner.injectors.is_empty() {
            upstream_req.headers.retain(|(_, v)| {
                !std::str::from_utf8(v).is_ok_and(|s| s.contains("cx_mcp_"))
            });
        } else if route == RouteDecision::Inject {
            let matching_injectors: Vec<_> = owner
                .injectors
                .iter()
                .filter(|inj| inj.matches_target(&upstream_req.host, &upstream_req.scheme))
                .collect();

            if !matching_injectors.is_empty() {
                // Keyless AWS Web Identity: for aws_sigv4 injectors with a rendered role_arn, fetch
                // cached STS credentials and override the static AK/SK fields.
                type KeylessPlan = (
                    String,
                    Option<String>,
                    String,
                    String,
                    Option<String>,
                );
                let mut keyless_plan: Vec<KeylessPlan> = Vec::new();
                for inj in &matching_injectors {
                    let Some(info) = inj.aws_sigv4_info() else {
                        continue;
                    };
                    let Some(role_arn) = info
                        .web_identity_role_arn
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    else {
                        continue;
                    };
                    keyless_plan.push((
                        role_arn.to_string(),
                        info.web_identity_region.map(str::to_string),
                        info.access_key_field.to_string(),
                        info.secret_key_field.to_string(),
                        info.session_token_field.map(str::to_string),
                    ));
                }
                let skip_fields: Vec<String> = keyless_plan
                    .iter()
                    .flat_map(|(_, _, ak, sk, tok)| {
                        let mut fields = vec![ak.clone(), sk.clone()];
                        if let Some(tok) = tok {
                            fields.push(tok.clone());
                        }
                        fields
                    })
                    .collect();

                // AWS SigV4 re-signing needs the plain (de-chunked) body and its SHA-256.
                let needs_sigv4 =
                    !keyless_plan.is_empty() || matching_injectors.iter().any(|inj| inj.is_aws_sigv4());
                let mut body_hash: Option<String> = None;
                if needs_sigv4 {
                    match cx_plugin::sigv4::normalize_aws_streaming_body(
                        &mut upstream_req.headers,
                        &req_body,
                    ) {
                        Ok(Some(decoded)) => req_body = decoded,
                        Ok(None) => {}
                        Err(e) => {
                            let msg = e.to_string();
                            self.record_l7_audit(
                                &session,
                                owner.id,
                                &meta,
                                mcp_audit.as_ref(),
                                effective_route_tier,
                                Some(400),
                                "deny",
                                Some(msg.clone()),
                                started,
                            )
                            .await;
                            let _ = write_l7_error(&mut send, 400, "MALFORMED_AWS_PAYLOAD", &msg)
                                .await;
                            return;
                        }
                    }
                    body_hash = Some(cx_plugin::sigv4::sha256_hex(&req_body));
                }

                let mut secret_map = match self
                    .resolve_secret_map(
                        owner.secret_bindings,
                        owner.optional_secret_fields,
                        &session.claims.uid,
                        &skip_fields,
                    )
                    .await
                {
                    Ok(m) => m,
                    Err(e) => {
                        self.record_l7_audit(
                            &session,
                            owner.id,
                            &meta,
                            mcp_audit.as_ref(),
                            effective_route_tier,
                            Some(502),
                            "deny",
                            Some(e.clone()),
                            started,
                        )
                        .await;
                        let _ = write_l7_error(&mut send, 502, "SECRET_UNAVAILABLE", &e).await;
                        return;
                    }
                };

                for (role_arn, region, ak_field, sk_field, tok_field) in &keyless_plan {
                    match self
                        .aws_sts
                        .assume_role_with_web_identity(&StsWebIdentityRequest {
                            role_arn,
                            region: region.as_deref(),
                            profile_name: &session.profile.name,
                            platform_id: owner.id,
                            user_email: &session.claims.email,
                            user_id: &session.claims.uid,
                            session_id: &session.claims.sid,
                        })
                        .await
                    {
                        Ok(creds) => {
                            secret_map.insert(
                                ak_field.clone(),
                                SecretString::from(creds.access_key_id().to_string()),
                            );
                            secret_map.insert(
                                sk_field.clone(),
                                SecretString::from(creds.secret_access_key().to_string()),
                            );
                            if let Some(tok_field) = tok_field {
                                secret_map.insert(
                                    tok_field.clone(),
                                    SecretString::from(creds.session_token().to_string()),
                                );
                            }
                        }
                        Err(e) => {
                            let msg = format!("AWS Web Identity credential exchange failed: {e}");
                            self.record_l7_audit(
                                &session,
                                owner.id,
                                &meta,
                                mcp_audit.as_ref(),
                                effective_route_tier,
                                Some(502),
                                "deny",
                                Some(msg.clone()),
                                started,
                            )
                            .await;
                            let _ =
                                write_l7_error(&mut send, 502, "AWS_WEB_IDENTITY_FAILED", &msg)
                                    .await;
                            return;
                        }
                    }
                }

                for inj in &matching_injectors {
                    let Some(info) = inj.oauth2_refresh_info() else {
                        continue;
                    };
                    let client_id_owned = if let Some(static_cid) = info.static_client_id {
                        static_cid.to_string()
                    } else if let Some(client_id) = secret_map.get(info.client_id_field) {
                        client_id.expose_secret().to_string()
                    } else {
                        let msg = format!(
                            "missing required OAuth2 secret field '{}'",
                            info.client_id_field
                        );
                        self.record_l7_audit(
                            &session,
                            owner.id,
                            &meta,
                            mcp_audit.as_ref(),
                            effective_route_tier,
                            Some(502),
                            "deny",
                            Some(msg.clone()),
                            started,
                        )
                        .await;
                        let _ = write_l7_error(&mut send, 502, "SECRET_UNAVAILABLE", &msg).await;
                        return;
                    };
                    let client_secret = match info.client_secret_field {
                        Some(field) => match secret_map.get(field) {
                            Some(val) => Some(val.expose_secret().to_string()),
                            None => {
                                let msg =
                                    format!("missing required OAuth2 secret field '{field}'");
                                self.record_l7_audit(
                                    &session,
                                    owner.id,
                                    &meta,
                                    mcp_audit.as_ref(),
                                    effective_route_tier,
                                    Some(502),
                                    "deny",
                                    Some(msg.clone()),
                                    started,
                                )
                                .await;
                                let _ =
                                    write_l7_error(&mut send, 502, "SECRET_UNAVAILABLE", &msg)
                                        .await;
                                return;
                            }
                        },
                        None => None,
                    };
                    let Some(refresh_token) = secret_map.get(info.refresh_token_field) else {
                        let msg = format!(
                            "missing required OAuth2 secret field '{}'",
                            info.refresh_token_field
                        );
                        self.record_l7_audit(
                            &session,
                            owner.id,
                            &meta,
                            mcp_audit.as_ref(),
                            effective_route_tier,
                            Some(502),
                            "deny",
                            Some(msg.clone()),
                            started,
                        )
                        .await;
                        let _ = write_l7_error(&mut send, 502, "SECRET_UNAVAILABLE", &msg).await;
                        return;
                    };
                    let refresh_token_owned = refresh_token.expose_secret().to_string();
                    match self
                        .oauth2_refresh
                        .exchange_refresh_token(&Oauth2RefreshRequest {
                            token_url: info.token_url,
                            client_id: &client_id_owned,
                            client_secret: client_secret.as_deref(),
                            refresh_token: &refresh_token_owned,
                            scope: info.scope,
                        })
                        .await
                    {
                        Ok(outcome) => {
                            secret_map.insert(
                                info.access_token_field.to_string(),
                                SecretString::from(outcome.token.access_token().to_string()),
                            );
                            if let Some(rotated) = outcome.rotated_refresh_token {
                                self.persist_rotated_refresh_token(
                                    owner.secret_bindings,
                                    info.refresh_token_field,
                                    &session.claims.uid,
                                    rotated.expose_secret(),
                                    owner.id,
                                )
                                .await;
                            }
                        }
                        Err(e) => {
                            let msg = format!("OAuth2 refresh token exchange failed: {e}");
                            self.record_l7_audit(
                                &session,
                                owner.id,
                                &meta,
                                mcp_audit.as_ref(),
                                effective_route_tier,
                                Some(502),
                                "deny",
                                Some(msg.clone()),
                                started,
                            )
                            .await;
                            let _ =
                                write_l7_error(&mut send, 502, "OAUTH2_REFRESH_FAILED", &msg)
                                    .await;
                            return;
                        }
                    }
                }

                let empty_hashes = Vec::new();
                let target_vk_hashes = session
                    .allowed_vk_hashes
                    .get(owner.id)
                    .unwrap_or(&empty_hashes);
                let ctx = InjectionContext {
                    allowed_vk_hashes: target_vk_hashes,
                    body_sha256: body_hash.as_deref(),
                };

                for inj in matching_injectors {
                    match inj.inject(&mut upstream_req, &ctx, &secret_map).await {
                        Ok(InjectionOutcome::Injected) => {
                            debug!(
                                platform = %owner.id,
                                injector = inj.id(),
                                host = %upstream_req.host,
                                "credential injected"
                            );
                        }
                        Ok(InjectionOutcome::NoMatchingCredentialPresented) => {}
                        Err(e) => {
                            let msg = e.to_string();
                            self.record_l7_audit(
                                &session,
                                owner.id,
                                &meta,
                                mcp_audit.as_ref(),
                                effective_route_tier,
                                Some(403),
                                "deny",
                                Some(msg.clone()),
                                started,
                            )
                            .await;
                            let _ = write_l7_error(&mut send, 403, "INVALID_VIRTUAL_KEY", &msg).await;
                            return;
                        }
                    }
                }

                secrets_for_scrub.extend(secret_map.into_values());
            }
        }

        // Forward upstream with SSRF-safe dialer and NO automatic redirects.
        match self.forward_upstream(&upstream_req, Bytes::from(req_body)).await {
            Ok((status, mut resp_headers, UpstreamBody::Buffered(resp_body))) => {
                let secret_refs: Vec<&SecretString> = secrets_for_scrub.iter().collect();
                scrub_headers(&mut resp_headers, &secret_refs);
                let scrubbed_body = scrub_bytes(&resp_body, &secret_refs);

                if scrubbed_body.len() != resp_body.len() {
                    resp_headers.retain(|(k, _)| !k.eq_ignore_ascii_case("content-length"));
                    resp_headers.push((
                        "content-length".into(),
                        scrubbed_body.len().to_string().into_bytes(),
                    ));
                }

                self.record_l7_audit(
                    &session,
                    owner.id,
                    &meta,
                    mcp_audit.as_ref(),
                    effective_route_tier,
                    Some(status),
                    "allow",
                    None,
                    started,
                )
                .await;

                let resp_meta = ResponseMeta {
                    status,
                    headers: resp_headers,
                    cx_error: None,
                };
                if write_frame(&mut send, &resp_meta).await.is_ok() {
                    let _ = send.write_all(&scrubbed_body).await;
                    let _ = send.finish();
                }
            }
            Ok((status, mut resp_headers, UpstreamBody::SseStream(mut incoming))) => {
                let secret_refs: Vec<&SecretString> = secrets_for_scrub.iter().collect();
                scrub_headers(&mut resp_headers, &secret_refs);
                resp_headers.retain(|(k, _)| !k.eq_ignore_ascii_case("content-length"));

                self.record_l7_audit(
                    &session,
                    owner.id,
                    &meta,
                    mcp_audit.as_ref(),
                    effective_route_tier,
                    Some(status),
                    "allow",
                    None,
                    started,
                )
                .await;

                let resp_meta = ResponseMeta {
                    status,
                    headers: resp_headers,
                    cx_error: None,
                };
                if write_frame(&mut send, &resp_meta).await.is_err() {
                    return;
                }

                let mut pending = Vec::new();
                while let Some(frame_res) = incoming.frame().await {
                    let Ok(frame) = frame_res else {
                        break;
                    };
                    let Ok(data) = frame.into_data() else {
                        continue;
                    };
                    if pending.len() + data.len() > MAX_SSE_EVENT_BYTES {
                        warn!(host = %meta.host, "SSE event exceeded 8 MiB scrubbing buffer");
                        break;
                    }
                    pending.extend_from_slice(&data);
                    while let Some(boundary) = find_sse_event_boundary(&pending) {
                        let event_bytes: Vec<u8> = pending.drain(..boundary).collect();
                        let scrubbed = scrub_bytes(&event_bytes, &secret_refs);
                        if send.write_all(&scrubbed).await.is_err() {
                            return;
                        }
                    }
                }
                if !pending.is_empty() {
                    let scrubbed = scrub_bytes(&pending, &secret_refs);
                    let _ = send.write_all(&scrubbed).await;
                }
                let _ = send.finish();
            }
            Err(err) => {
                let msg = err.to_string();
                self.record_l7_audit(
                    &session,
                    owner.id,
                    &meta,
                    mcp_audit.as_ref(),
                    effective_route_tier,
                    Some(502),
                    "deny",
                    Some(msg.clone()),
                    started,
                )
                .await;
                let _ = write_l7_error(&mut send, 502, "UPSTREAM_ERROR", &msg).await;
            }
        }
    }

    async fn handle_l4(
        &self,
        session: Arc<Self::Session>,
        meta: ConnectMeta,
        mut send: SendStream,
        mut recv: RecvStream,
    ) {
        let started = Instant::now();
        let profiles = self.profiles.load_full();
        let profile = profiles
            .get(&session.profile.name)
            .unwrap_or(&session.profile);
        let platform_id = profile
            .find_platform_for_l4_host(&meta.host, meta.port)
            .map(|p| p.id.as_str())
            .unwrap_or("");
        let route = profile.routing.resolve(&meta.host, meta.port);
        if route != RouteDecision::ServerTunnel {
            let reason = format!(
                "L4 server_tunnel denied for {}:{} on profile '{}'",
                meta.host, meta.port, profile.name
            );
            self.record_l4_audit(
                &session,
                platform_id,
                &meta,
                "deny",
                Some(reason.clone()),
                started,
            )
            .await;
            let _ = write_frame(
                &mut send,
                &ConnectAck {
                    ok: false,
                    error: Some(CxGatewayError::new("L4_DENIED", reason)),
                },
            )
            .await;
            let _ = send.finish();
            return;
        }

        let mut upstream = match ssrf_safe_connect(&meta.host, meta.port, &self.ssrf_policy).await {
            Ok(s) => s,
            Err(e) => {
                let reason = e.to_string();
                self.record_l4_audit(
                    &session,
                    platform_id,
                    &meta,
                    "deny",
                    Some(reason.clone()),
                    started,
                )
                .await;
                let _ = write_frame(
                    &mut send,
                    &ConnectAck {
                        ok: false,
                        error: Some(CxGatewayError::new("UPSTREAM_DIAL_FAILED", reason)),
                    },
                )
                .await;
                let _ = send.finish();
                return;
            }
        };

        if write_frame(&mut send, &ConnectAck { ok: true, error: None })
            .await
            .is_err()
        {
            return;
        }

        let (mut up_r, mut up_w) = upstream.split();
        let c2s = tokio::io::copy(&mut recv, &mut up_w);
        let s2c = tokio::io::copy(&mut up_r, &mut send);
        let _ = tokio::join!(c2s, s2c);
        self.record_l4_audit(&session, platform_id, &meta, "allow", None, started)
            .await;
        let _ = send.finish();
    }
}

impl DataPlaneHandler {
    async fn forward_upstream(
        &self,
        req: &UpstreamHttpRequest,
        body: Bytes,
    ) -> anyhow::Result<(u16, Vec<(String, Vec<u8>)>, UpstreamBody)> {
        let tcp = ssrf_safe_connect(&req.host, req.port, &self.ssrf_policy).await?;

        let method = Method::from_bytes(req.method.as_bytes())?;
        let uri: Uri = req.path_and_query.parse()?;
        let mut builder = Request::builder().method(method).uri(uri);

        let mut has_host = false;
        for (name, val) in &req.headers {
            if is_hop_by_hop(name) || name.eq_ignore_ascii_case("content-length") {
                continue;
            }
            if name.eq_ignore_ascii_case("host") {
                has_host = true;
            }
            if let (Ok(hn), Ok(hv)) = (
                HeaderName::from_bytes(name.as_bytes()),
                HeaderValue::from_bytes(val),
            ) {
                builder = builder.header(hn, hv);
            }
        }
        if !has_host {
            let host_hdr = if (req.scheme == "https" && req.port == 443)
                || (req.scheme == "http" && req.port == 80)
            {
                req.host.clone()
            } else {
                format!("{}:{}", req.host, req.port)
            };
            builder = builder.header(http::header::HOST, host_hdr);
        }

        let http_req = builder.body(Full::new(body))?;

        let resp = if req.scheme.eq_ignore_ascii_case("https") {
            let server_name = ServerName::try_from(req.host.clone())?;
            let tls_stream = self.upstream_tls.connect(server_name, tcp).await?;
            let io = TokioIo::new(tls_stream);
            let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await?;
            tokio::spawn(async move {
                if let Err(e) = conn.await {
                    debug!(error = %e, "upstream TLS HTTP/1 connection closed");
                }
            });
            sender.send_request(http_req).await?
        } else {
            let io = TokioIo::new(tcp);
            let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await?;
            tokio::spawn(async move {
                if let Err(e) = conn.await {
                    debug!(error = %e, "upstream HTTP/1 connection closed");
                }
            });
            sender.send_request(http_req).await?
        };

        let status = resp.status().as_u16();
        let mut resp_headers = Vec::new();
        for (k, v) in resp.headers() {
            if is_hop_by_hop(k.as_str()) {
                continue;
            }
            resp_headers.push((k.as_str().to_string(), v.as_bytes().to_vec()));
        }
        let is_sse = is_sse_headers(&resp_headers);
        if is_sse {
            Ok((status, resp_headers, UpstreamBody::SseStream(resp.into_body())))
        } else {
            let resp_body = resp.into_body().collect().await?.to_bytes();
            Ok((status, resp_headers, UpstreamBody::Buffered(resp_body)))
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn record_l7_audit(
        &self,
        session: &AuthenticatedSession,
        platform_id: &str,
        meta: &RequestMeta,
        mcp_audit: Option<&(String, Option<String>)>,
        route_tier: &str,
        status_code: Option<u16>,
        decision: &str,
        deny_reason: Option<String>,
        started: Instant,
    ) {
        let path_only = meta
            .path_and_query
            .split_once('?')
            .map(|(p, _)| p)
            .unwrap_or(&meta.path_and_query)
            .to_string();
        let (mcp_method, mcp_tool) = match mcp_audit {
            Some((m, t)) => (Some(m.clone()), t.clone()),
            None => (None, None),
        };
        if let Err(e) = self
            .store
            .record_audit(&AuditEvent {
                occurred_at: Utc::now().timestamp(),
                user_id: session.claims.uid.clone(),
                user_email: session.claims.email.clone(),
                session_id: session.claims.sid.clone(),
                profile_name: session.profile.name.clone(),
                platform_id: platform_id.to_string(),
                route_tier: route_tier.to_string(),
                target_host: meta.host.clone(),
                target_port: meta.port,
                http_method: Some(meta.method.clone()),
                http_path: Some(path_only),
                mcp_method,
                mcp_tool,
                status_code,
                decision: decision.to_string(),
                deny_reason,
                client_ip: session.claims.client_ip.clone(),
                latency_ms: started.elapsed().as_millis() as u64,
            })
            .await
        {
            warn!(error = %e, host = %meta.host, "failed to persist L7 audit event");
        }
    }

    async fn record_l4_audit(
        &self,
        session: &AuthenticatedSession,
        platform_id: &str,
        meta: &ConnectMeta,
        decision: &str,
        deny_reason: Option<String>,
        started: Instant,
    ) {
        if let Err(e) = self
            .store
            .record_audit(&AuditEvent {
                occurred_at: Utc::now().timestamp(),
                user_id: session.claims.uid.clone(),
                user_email: session.claims.email.clone(),
                session_id: session.claims.sid.clone(),
                profile_name: session.profile.name.clone(),
                platform_id: platform_id.to_string(),
                route_tier: "server_tunnel".into(),
                target_host: meta.host.clone(),
                target_port: meta.port,
                http_method: None,
                http_path: None,
                mcp_method: None,
                mcp_tool: None,
                status_code: None,
                decision: decision.to_string(),
                deny_reason,
                client_ip: session.claims.client_ip.clone(),
                latency_ms: started.elapsed().as_millis() as u64,
            })
            .await
        {
            warn!(error = %e, host = %meta.host, "failed to persist L4 audit event");
        }
    }
}

fn is_sse_headers(headers: &[(String, Vec<u8>)]) -> bool {
    headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("content-type")
            && std::str::from_utf8(v)
                .ok()
                .and_then(|s| s.split(';').next())
                .is_some_and(|mime| mime.trim().eq_ignore_ascii_case("text/event-stream"))
    })
}

fn find_sse_event_boundary(buf: &[u8]) -> Option<usize> {
    let mut i = 0;
    while i < buf.len() {
        if i + 2 <= buf.len() && &buf[i..i + 2] == b"\n\n" {
            return Some(i + 2);
        }
        if i + 4 <= buf.len() && &buf[i..i + 4] == b"\r\n\r\n" {
            return Some(i + 4);
        }
        if i + 2 <= buf.len() && &buf[i..i + 2] == b"\r\r" {
            return Some(i + 2);
        }
        i += 1;
    }
    None
}

async fn write_l7_error(
    send: &mut SendStream,
    status: u16,
    code: &str,
    message: &str,
) -> anyhow::Result<()> {
    let body = serde_json::json!({ "error": code, "message": message }).to_string();
    let meta = ResponseMeta {
        status,
        headers: vec![
            ("content-type".into(), b"application/json".to_vec()),
            ("content-length".into(), body.len().to_string().into_bytes()),
        ],
        cx_error: Some(CxGatewayError::new(code, message)),
    };
    write_frame(send, &meta).await?;
    send.write_all(body.as_bytes()).await?;
    let _ = send.finish();
    Ok(())
}

fn is_hop_by_hop(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_sse_headers_and_event_boundaries() {
        assert!(is_sse_headers(&[(
            "Content-Type".into(),
            b"text/event-stream; charset=utf-8".to_vec()
        )]));
        assert!(!is_sse_headers(&[(
            "content-type".into(),
            b"application/json".to_vec()
        )]));

        assert_eq!(
            find_sse_event_boundary(b"data: {\"a\":1}\n\ndata: {\"b\":2}\n\n"),
            Some(15)
        );
        assert_eq!(
            find_sse_event_boundary(b"event: message\r\ndata: hello\r\n\r\n"),
            Some(31)
        );
        assert_eq!(find_sse_event_boundary(b"data: partial\n"), None);
    }
}
