//! End-to-end AWS SigV4 proxy tests.
//!
//! Pipeline under test (all live, in-process):
//!   reqwest (signs with VIRTUAL `AKIACX...` key) -> `cx` daemon proxy (MITM + vk translation)
//!   -> QUIC -> `cx-server` (policy + SigV4 re-signing with the REAL key) -> mock AWS upstream.
//!
//! The mock upstream *independently* recomputes AWS SigV4 (HMAC-SHA256) with the real credentials
//! and rejects any mismatch or any leaked virtual key.

use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use cx_cli::commands::ClientCredentials;
use cx_cli::daemon::{build_vk_translation_map, start_daemon_proxy_with_creds};
use cx_crypto::EphemeralCa;
use cx_plugin::{
    PlatformRoutingOverride, PlatformSpec, PolicyEffect, PolicyRuleConfig, ProfileSpec,
    SecretBinding,
};
use cx_protocol::DefaultRouteAction;
use cx_server::config::{
    BootstrapUserConfig, DirsConfig, HttpConfig, PostgresConfig, QuicConfig, SecurityConfig,
    ServerFileConfig,
};
use cx_server::start_server_with_store;
use cx_server::store::{MemoryStore, ServerStore};
use hmac::{Hmac, Mac};
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

const REAL_AKID: &str = "AKIAIOSFODNN7EXAMPLE";
const REAL_SK: &str = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
const REAL_SESSION_TOKEN: &str = "REAL_SESSION_TOKEN_FQoGZXIvYXdzEXAMPLE";
const VIRTUAL_SECRET: &str = "cx-virtual-secret-do-not-use-directly";
const REGION: &str = "us-east-1";

const STS_HOST: &str = "sts.us-east-1.amazonaws.com";
const EC2_HOST: &str = "ec2.us-east-1.amazonaws.com";
const S3_HOST: &str = "s3.us-east-1.amazonaws.com";
const GLOBAL_STS_HOST: &str = "sts.amazonaws.com";
const VIRTUAL_BUCKET_HOST: &str = "my-bucket.s3.us-east-1.amazonaws.com";
const NEW_SERVICE_HOST: &str = "newservice.us-east-1.amazonaws.com";
const ROLE_ARN: &str = "arn:aws:iam::123456789012:role/cx-e2e";
const TEMP_AKID: &str = "ASIACXTEMPE2EKEY0001";
const TEMP_SK: &str = "TEMP_SECRET_KEY_FOR_STS_WEB_IDENTITY_E2E";
const TEMP_SESSION_TOKEN: &str = "TEMP_SESSION_TOKEN_FROM_STS_MOCK";

type HmacSha256 = Hmac<Sha256>;

// ---------------------------------------------------------------------------------------------
// Independent SigV4 implementation (used by both the client signer and the mock verifier)
// ---------------------------------------------------------------------------------------------

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

fn hmac(key: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut m = HmacSha256::new_from_slice(key).unwrap();
    m.update(msg);
    m.finalize().into_bytes().to_vec()
}

fn uri_encode(s: &str, keep_slash: bool) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else if b == b'/' && keep_slash {
            out.push('/');
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn uri_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn canonical_query(query: &str) -> String {
    if query.is_empty() {
        return String::new();
    }
    let mut pairs: Vec<(String, String)> = query
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            (uri_encode(&uri_decode(k), false), uri_encode(&uri_decode(v), false))
        })
        .collect();
    pairs.sort();
    pairs
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

/// `headers` are (name, value) pairs; only those in `signed` (lowercase, sorted) are used.
#[allow(clippy::too_many_arguments)]
fn compute_signature(
    sk: &str,
    method: &str,
    path: &str,
    query: &str,
    headers: &[(String, String)],
    signed: &[String],
    payload_hash: &str,
    amz_date: &str,
    scope_date: &str,
    region: &str,
    service: &str,
) -> String {
    let canonical_uri = if service == "s3" {
        path.to_string()
    } else {
        // Non-S3 services double-encode the (already encoded) wire path.
        uri_encode(path, true)
    };
    let mut canon_headers = String::new();
    for name in signed {
        let vals: Vec<String> = headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.split_whitespace().collect::<Vec<_>>().join(" "))
            .collect();
        assert!(!vals.is_empty(), "signed header '{name}' missing from request");
        canon_headers.push_str(&format!("{name}:{}\n", vals.join(",")));
    }
    let canonical_request = format!(
        "{method}\n{canonical_uri}\n{}\n{canon_headers}\n{}\n{payload_hash}",
        canonical_query(query),
        signed.join(";"),
    );
    let scope = format!("{scope_date}/{region}/{service}/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );
    let k_date = hmac(format!("AWS4{sk}").as_bytes(), scope_date.as_bytes());
    let k_region = hmac(&k_date, region.as_bytes());
    let k_service = hmac(&k_region, service.as_bytes());
    let k_signing = hmac(&k_service, b"aws4_request");
    hex::encode(hmac(&k_signing, string_to_sign.as_bytes()))
}

fn amz_now() -> (String, String) {
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64;
    let days = secs.div_euclid(86400);
    let rem = secs.rem_euclid(86400);
    // civil-from-days (Howard Hinnant)
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    let date = format!("{y:04}{m:02}{d:02}");
    let amz = format!("{date}T{:02}{:02}{:02}Z", rem / 3600, (rem % 3600) / 60, rem % 60);
    (amz, date)
}

/// A request signed by the "client" (awscli) with the VIRTUAL credentials.
struct ClientSigned {
    headers: Vec<(String, String)>,
}

#[allow(clippy::too_many_arguments)]
fn client_sign(
    vk: &str,
    method: &str,
    host: &str,
    path: &str,
    query: &str,
    service: &str,
    mut extra_headers: Vec<(String, String)>,
    payload_hash: &str,
) -> ClientSigned {
    let (amz_date, date) = amz_now();
    extra_headers.push(("host".into(), host.into()));
    extra_headers.push(("x-amz-date".into(), amz_date.clone()));
    extra_headers.push(("x-amz-content-sha256".into(), payload_hash.into()));
    let mut signed: Vec<String> = extra_headers
        .iter()
        .filter(|(n, _)| {
            let n = n.to_ascii_lowercase();
            n == "host" || n == "content-type" || n.starts_with("x-amz-")
        })
        .map(|(n, _)| n.to_ascii_lowercase())
        .collect();
    signed.sort();
    signed.dedup();
    let sig = compute_signature(
        VIRTUAL_SECRET,
        method,
        path,
        query,
        &extra_headers,
        &signed,
        payload_hash,
        &amz_date,
        &date,
        REGION,
        service,
    );
    extra_headers.push((
        "authorization".into(),
        format!(
            "AWS4-HMAC-SHA256 Credential={vk}/{date}/{REGION}/{service}/aws4_request, SignedHeaders={}, Signature={sig}",
            signed.join(";")
        ),
    ));
    ClientSigned { headers: extra_headers }
}

// ---------------------------------------------------------------------------------------------
// Mock AWS upstream with independent SigV4 verification
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct Seen {
    method: String,
    host: String,
    path_and_query: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    verdict: Result<(), String>,
}

impl Seen {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

#[derive(Clone, Debug)]
struct ExpectedCreds {
    akid: String,
    secret: String,
    session_token: Option<String>,
}

#[derive(Clone, Debug)]
struct StsSeen {
    form: BTreeMap<String, String>,
}

fn parse_form_body(body: &str) -> BTreeMap<String, String> {
    body.split('&')
        .filter(|p| !p.is_empty())
        .filter_map(|pair| {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            Some((
                uri_decode(&k.replace('+', " ")),
                uri_decode(&v.replace('+', " ")),
            ))
        })
        .collect()
}

fn verify_sigv4(
    method: &str,
    path_and_query: &str,
    headers: &[(String, String)],
    body: &[u8],
    expected: &ExpectedCreds,
) -> Result<(), String> {
    let hdr = |n: &str| {
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(n))
            .map(|(_, v)| v.clone())
    };

    // Nothing virtual may ever reach the real upstream.
    for (n, v) in headers {
        if v.contains("AKIACX") || v.contains(VIRTUAL_SECRET) {
            return Err(format!("virtual credential leaked in header '{n}': {v}"));
        }
    }
    if path_and_query.contains("AKIACX") {
        return Err("virtual key leaked in path/query".into());
    }

    let auth = hdr("authorization").ok_or("missing Authorization header")?;
    let rest = auth
        .strip_prefix("AWS4-HMAC-SHA256")
        .ok_or("Authorization is not AWS4-HMAC-SHA256")?
        .trim();
    let (mut cred, mut signed_hdrs, mut sig) = (None, None, None);
    for part in rest.split(',') {
        let part = part.trim();
        if let Some(v) = part.strip_prefix("Credential=") {
            cred = Some(v.to_string());
        } else if let Some(v) = part.strip_prefix("SignedHeaders=") {
            signed_hdrs = Some(v.to_string());
        } else if let Some(v) = part.strip_prefix("Signature=") {
            sig = Some(v.to_string());
        }
    }
    let cred = cred.ok_or("missing Credential")?;
    let signed_hdrs = signed_hdrs.ok_or("missing SignedHeaders")?;
    let sig = sig.ok_or("missing Signature")?;
    let scope: Vec<&str> = cred.split('/').collect();
    if scope.len() != 5 || scope[4] != "aws4_request" {
        return Err(format!("bad credential scope '{cred}'"));
    }
    if scope[0] != expected.akid {
        return Err(format!(
            "access key id is '{}', expected '{}'",
            scope[0], expected.akid
        ));
    }
    let (scope_date, region, service) = (scope[1], scope[2], scope[3]);
    let amz_date = hdr("x-amz-date").ok_or("missing x-amz-date")?;
    if !amz_date.starts_with(scope_date) {
        return Err(format!("x-amz-date {amz_date} does not match scope date {scope_date}"));
    }
    let signed: Vec<String> = signed_hdrs.split(';').map(str::to_string).collect();
    if !signed.contains(&"host".to_string()) {
        return Err("host header not signed".into());
    }

    match (expected.session_token.as_deref(), hdr("x-amz-security-token")) {
        (Some(t), Some(got)) if got == t => {
            if !signed.contains(&"x-amz-security-token".to_string()) {
                return Err("x-amz-security-token present but not signed".into());
            }
        }
        (Some(_), got) => return Err(format!("wrong/missing x-amz-security-token: {got:?}")),
        (None, Some(got)) => return Err(format!("unexpected x-amz-security-token: {got}")),
        (None, None) => {}
    }

    let body_hash = sha256_hex(body);
    let payload_hash = match hdr("x-amz-content-sha256") {
        Some(h) if h == "UNSIGNED-PAYLOAD" => h,
        Some(h) => {
            if h != body_hash {
                return Err(format!(
                    "x-amz-content-sha256 '{h}' != sha256(body) '{body_hash}'"
                ));
            }
            h
        }
        None => body_hash,
    };

    let (path, query) = path_and_query.split_once('?').unwrap_or((path_and_query, ""));
    let expected_sig = compute_signature(
        &expected.secret,
        method,
        path,
        query,
        headers,
        &signed,
        &payload_hash,
        &amz_date,
        scope_date,
        region,
        service,
    );
    if expected_sig != sig {
        return Err(format!("SignatureDoesNotMatch: expected {expected_sig}, got {sig}"));
    }
    Ok(())
}

fn mock_sts_xml(creds: &ExpectedCreds) -> String {
    format!(
        r#"<AssumeRoleWithWebIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <AssumeRoleWithWebIdentityResult>
    <Credentials>
      <AccessKeyId>{}</AccessKeyId>
      <SecretAccessKey>{}</SecretAccessKey>
      <SessionToken>{}</SessionToken>
      <Expiration>2099-01-01T00:00:00Z</Expiration>
    </Credentials>
  </AssumeRoleWithWebIdentityResult>
  <ResponseMetadata><RequestId>req-e2e</RequestId></ResponseMetadata>
</AssumeRoleWithWebIdentityResponse>"#,
        creds.akid,
        creds.secret,
        creds.session_token.as_deref().unwrap_or_default()
    )
}

async fn start_mock_aws_upstream(
    sans: &[&str],
    expected: ExpectedCreds,
    sts_credentials: Option<ExpectedCreds>,
) -> (
    SocketAddr,
    String,
    Arc<Mutex<Vec<Seen>>>,
    Arc<Mutex<Vec<StsSeen>>>,
) {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut params =
        CertificateParams::new(sans.iter().map(|s| (*s).to_string()).collect::<Vec<_>>()).unwrap();
    params.not_before = rcgen::date_time_ymd(2025, 1, 1);
    params.not_after = rcgen::date_time_ymd(2035, 1, 1);
    let cert = params.self_signed(&key).unwrap();
    let cert_pem = cert.pem();
    let cert_der: CertificateDer<'static> = cert.der().clone();
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen: Arc<Mutex<Vec<Seen>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_out = Arc::clone(&seen);
    let sts_seen: Arc<Mutex<Vec<StsSeen>>> = Arc::new(Mutex::new(Vec::new()));
    let sts_seen_out = Arc::clone(&sts_seen);

    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let seen = Arc::clone(&seen);
            let sts_seen = Arc::clone(&sts_seen);
            let expected = expected.clone();
            let sts_credentials = sts_credentials.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let io = TokioIo::new(tls);
                let svc = service_fn(move |req: Request<Incoming>| {
                    let seen = Arc::clone(&seen);
                    let sts_seen = Arc::clone(&sts_seen);
                    let expected = expected.clone();
                    let sts_credentials = sts_credentials.clone();
                    async move {
                        let method = req.method().to_string();
                        let pq = req
                            .uri()
                            .path_and_query()
                            .map(|p| p.as_str().to_string())
                            .unwrap_or_else(|| "/".into());
                        let headers: Vec<(String, String)> = req
                            .headers()
                            .iter()
                            .map(|(n, v)| {
                                (n.as_str().to_string(), String::from_utf8_lossy(v.as_bytes()).to_string())
                            })
                            .collect();
                        let body = req.into_body().collect().await.unwrap().to_bytes().to_vec();
                        let host = headers
                            .iter()
                            .find(|(n, _)| n == "host")
                            .map(|(_, v)| v.clone())
                            .unwrap_or_default();

                        if host == GLOBAL_STS_HOST && let Some(sts_creds) = sts_credentials {
                            let form = parse_form_body(&String::from_utf8_lossy(&body));
                            sts_seen.lock().unwrap().push(StsSeen { form });
                            let xml = mock_sts_xml(&sts_creds);
                            return Ok::<_, std::convert::Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header("content-type", "text/xml")
                                    .body(Full::new(Bytes::from(xml)))
                                    .unwrap(),
                            );
                        }

                        let verdict = verify_sigv4(&method, &pq, &headers, &body, &expected);
                        seen.lock().unwrap().push(Seen {
                            method,
                            host,
                            path_and_query: pq,
                            headers,
                            body,
                            verdict: verdict.clone(),
                        });
                        let (status, text) = match verdict {
                            Ok(()) => (StatusCode::OK, "sigv4_ok".to_string()),
                            Err(e) => (StatusCode::FORBIDDEN, format!("sigv4_bad: {e}")),
                        };
                        Ok::<_, std::convert::Infallible>(
                            Response::builder()
                                .status(status)
                                .header("content-type", "text/plain")
                                .body(Full::new(Bytes::from(text)))
                                .unwrap(),
                        )
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(io, svc)
                    .await;
            });
        }
    });

    (addr, cert_pem, seen_out, sts_seen_out)
}

// ---------------------------------------------------------------------------------------------
// Live environment: mock upstream + cx-server (QUIC) + cx daemon proxy
// ---------------------------------------------------------------------------------------------

struct AwsEnv {
    tmp_dir: PathBuf,
    seen: Arc<Mutex<Vec<Seen>>>,
    sts_seen: Arc<Mutex<Vec<StsSeen>>>,
    mgr: Arc<cx_cli::daemon::DaemonSessionManager>,
    state: cx_cli::daemon::DaemonStateFile,
    shutdown_tx: tokio::sync::watch::Sender<bool>,
    client: reqwest::Client,
    initial_vk: String,
    http_base: String,
    _server: cx_server::RunningServer,
}

impl AwsEnv {
    fn seen_len(&self) -> usize {
        self.seen.lock().unwrap().len()
    }
    fn last_seen(&self) -> Seen {
        self.seen.lock().unwrap().last().cloned().expect("upstream saw no request")
    }
    fn sts_len(&self) -> usize {
        self.sts_seen.lock().unwrap().len()
    }
    fn first_sts(&self) -> StsSeen {
        self.sts_seen
            .lock()
            .unwrap()
            .first()
            .cloned()
            .expect("mock STS saw no request")
    }
}

impl Drop for AwsEnv {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        let _ = fs::remove_dir_all(&self.tmp_dir);
    }
}

enum EnvAuth {
    Static { session_token: Option<&'static str> },
    Keyless { role_arn: &'static str },
}

async fn start_env(
    name: &str,
    session_ttl_secs: u64,
    session_token: Option<&'static str>,
    preset: &str,
) -> AwsEnv {
    start_env_with_auth(
        name,
        session_ttl_secs,
        preset,
        EnvAuth::Static { session_token },
    )
    .await
}

async fn start_keyless_env(
    name: &str,
    session_ttl_secs: u64,
    preset: &str,
    role_arn: &'static str,
) -> AwsEnv {
    start_env_with_auth(
        name,
        session_ttl_secs,
        preset,
        EnvAuth::Keyless { role_arn },
    )
    .await
}

async fn start_env_with_auth(
    name: &str,
    session_ttl_secs: u64,
    preset: &str,
    auth: EnvAuth,
) -> AwsEnv {
    let keyless = matches!(auth, EnvAuth::Keyless { .. });
    let static_session_token = match &auth {
        EnvAuth::Static { session_token } => *session_token,
        EnvAuth::Keyless { .. } => None,
    };
    let expected = if keyless {
        ExpectedCreds {
            akid: TEMP_AKID.into(),
            secret: TEMP_SK.into(),
            session_token: Some(TEMP_SESSION_TOKEN.into()),
        }
    } else {
        ExpectedCreds {
            akid: REAL_AKID.into(),
            secret: REAL_SK.into(),
            session_token: static_session_token.map(str::to_string),
        }
    };
    let sts_credentials = keyless.then(|| ExpectedCreds {
        akid: TEMP_AKID.into(),
        secret: TEMP_SK.into(),
        session_token: Some(TEMP_SESSION_TOKEN.into()),
    });
    let (up_addr, up_ca_pem, seen, sts_seen) = start_mock_aws_upstream(
        &[
            STS_HOST,
            EC2_HOST,
            S3_HOST,
            GLOBAL_STS_HOST,
            "*.s3.us-east-1.amazonaws.com",
            "*.us-east-1.amazonaws.com",
        ],
        expected,
        sts_credentials,
    )
    .await;

    let tmp_dir = std::env::temp_dir().join(format!("cx-aws-e2e-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir).unwrap();

    let (quic_cert_pem, quic_key_pem) =
        EphemeralCa::generate_dev_server_cert(&["localhost", "127.0.0.1"]).unwrap();
    let quic_cert_path = tmp_dir.join("quic-cert.pem");
    let quic_key_path = tmp_dir.join("quic-key.pem");
    fs::write(&quic_cert_path, &quic_cert_pem).unwrap();
    fs::write(&quic_key_path, &quic_key_pem).unwrap();

    let mut upstream_overrides = BTreeMap::new();
    for h in [
        STS_HOST,
        EC2_HOST,
        S3_HOST,
        GLOBAL_STS_HOST,
        VIRTUAL_BUCKET_HOST,
        NEW_SERVICE_HOST,
    ] {
        upstream_overrides.insert(h.to_string(), up_addr.to_string());
    }

    let mut secrets = if keyless {
        BTreeMap::new()
    } else {
        BTreeMap::from([
            (
                "access_key_id".to_string(),
                SecretBinding::Inline { value: REAL_AKID.into() },
            ),
            (
                "secret_access_key".to_string(),
                SecretBinding::Inline { value: REAL_SK.into() },
            ),
        ])
    };
    if let Some(tok) = static_session_token {
        secrets.insert(
            "session_token".into(),
            SecretBinding::Inline { value: tok.into() },
        );
    }
    let mut params = BTreeMap::from([("region".into(), REGION.into())]);
    if let EnvAuth::Keyless { role_arn } = &auth {
        params.insert("role_arn".into(), (*role_arn).into());
    }

    let profile = ProfileSpec {
        name: "aws-dev".into(),
        description: "AWS SigV4 E2E profile".into(),
        allowed_groups: vec!["eng".into()],
        allowed_users: vec![],
        deny_hosts: vec![],
        fallback: DefaultRouteAction::ClientPassthrough,
        platforms: vec![PlatformSpec {
            id: "aws".into(),
            provider_id: "aws".into(),
            params,
            secrets,
            virtual_key_override: None,
            preset: Some(preset.into()),
            rules: vec![
                // Custom allow rule narrowing writes to a single bucket (path-style).
                PolicyRuleConfig {
                    effect: PolicyEffect::Allow,
                    methods: vec!["PUT".into()],
                    hosts: vec![S3_HOST.into()],
                    paths: vec!["/my-bucket/**".into()],
                    mcp_methods: vec![],
                    mcp_tools: vec![],
                    aws_actions: vec![],
                },
                // Virtual-hosted S3 writes for a single bucket host.
                PolicyRuleConfig {
                    effect: PolicyEffect::Allow,
                    methods: vec!["PUT".into()],
                    hosts: vec![VIRTUAL_BUCKET_HOST.into()],
                    paths: vec!["/**".into()],
                    mcp_methods: vec![],
                    mcp_tools: vec![],
                    aws_actions: vec![],
                },
            ],
            routing: PlatformRoutingOverride::default(),
            allow_insecure_http: false,
        }],
        mcp_servers: vec![],
    };

    let server_cfg = ServerFileConfig {
        http: HttpConfig {
            listen: "127.0.0.1:0".into(),
            external_url: "http://127.0.0.1".into(),
            trusted_proxies: vec!["127.0.0.1/32".into()],
        },
        quic: QuicConfig {
            listen: "127.0.0.1:0".into(),
            public_addr: "127.0.0.1:0".into(),
            server_name: Some("localhost".into()),
            cert: quic_cert_path.clone(),
            key: quic_key_path,
            cert_reload_secs: 0,
            keep_alive_secs: 10,
            max_idle_timeout_secs: 30,
            max_concurrent_bidi_streams: 64,
        },
        oidc: None,
        postgres: PostgresConfig::default(),
        security: SecurityConfig {
            block_private_ips: true,
            allow_private_cidrs: vec![],
            allow_private_dns_targets: vec![],
            allow_private_targets: false,
            session_ttl_secs: session_ttl_secs,
            master_key_env: "UNUSED".into(),
            master_key_inline: None,
            upstream_overrides,
            extra_upstream_ca_pem: Some(up_ca_pem),
            aws_oidc_rsa_bits: 2048,
            aws_oidc_issuer: None,
            ..SecurityConfig::default()
        },
        dirs: DirsConfig {
            providers: None,
            enable_builtin_providers: true,
        },
        bootstrap_users: vec![BootstrapUserConfig {
            email: "alice@example.com".into(),
            display_name: Some("Alice".into()),
            groups: vec!["eng".into(), "cx-admins".into()],
            token: Some("cx_alice_aws_token".into()),
            token_env: None,
        }],
    };

    let store: Arc<dyn ServerStore> = Arc::new(MemoryStore::new(None));
    store
        .create_profile(&profile, "rev-1", "alice@example.com")
        .await
        .unwrap()
        .unwrap();

    let running = start_server_with_store(server_cfg, store).await.unwrap();
    let http_base = format!("http://{}", running.http_addr);

    let daemon_dir = tmp_dir.join("daemon");
    let creds = ClientCredentials {
        server_url: http_base.clone(),
        access_token: "cx_alice_aws_token".into(),
        access_token_expires_at: None,
        refresh_token: None,
        quic_ca_path: Some(quic_cert_path),
        default_profile: Some("aws-dev".into()),
    };
    let (mgr, state, shutdown_tx) = start_daemon_proxy_with_creds(
        &daemon_dir,
        creds,
        "aws-dev".into(),
        Duration::from_secs(5),
    )
    .await
    .unwrap();

    let initial_vk = state
        .client
        .env_inject
        .get("AWS_ACCESS_KEY_ID")
        .expect("aws provider must inject AWS_ACCESS_KEY_ID")
        .clone();
    assert!(initial_vk.starts_with("AKIACX"), "virtual key: {initial_vk}");
    assert_ne!(initial_vk, REAL_AKID);
    assert_eq!(
        state.client.env_inject.get("AWS_SECRET_ACCESS_KEY").map(String::as_str),
        Some(VIRTUAL_SECRET)
    );
    assert_eq!(
        state.client.env_inject.get("AWS_REGION").map(String::as_str),
        Some(REGION)
    );

    let ca_cert =
        reqwest::Certificate::from_pem(&fs::read(&state.ca_extra_path).unwrap()).unwrap();
    let proxy_url = format!("http://cx:{}@{}", state.proxy_nonce, state.proxy_addr);
    let client = reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(&proxy_url).unwrap())
        .add_root_certificate(ca_cert)
        .timeout(Duration::from_secs(20))
        .build()
        .unwrap();

    AwsEnv {
        tmp_dir,
        seen,
        sts_seen,
        mgr,
        state,
        shutdown_tx,
        client,
        initial_vk,
        http_base,
        _server: running,
    }
}

async fn send(
    client: &reqwest::Client,
    method: &str,
    host: &str,
    path_and_query: &str,
    signed: ClientSigned,
    body: Vec<u8>,
) -> (reqwest::StatusCode, String) {
    let mut req = client.request(
        method.parse().unwrap(),
        format!("https://{host}{path_and_query}"),
    );
    for (n, v) in signed.headers {
        // reqwest derives Host from the URL.
        if n != "host" {
            req = req.header(n, v);
        }
    }
    let resp = req.body(body).send().await.unwrap();
    let status = resp.status();
    (status, resp.text().await.unwrap_or_default())
}

fn sts_get_caller_identity(vk: &str, extra: Vec<(String, String)>) -> (ClientSigned, Vec<u8>) {
    let body = b"Action=GetCallerIdentity&Version=2011-06-15".to_vec();
    let mut headers = vec![(
        "content-type".to_string(),
        "application/x-www-form-urlencoded; charset=utf-8".to_string(),
    )];
    headers.extend(extra);
    let signed = client_sign(vk, "POST", STS_HOST, "/", "", "sts", headers, &sha256_hex(&body));
    (signed, body)
}

// ---------------------------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn aws_sts_get_caller_identity_is_resigned_with_real_key_and_session_token() {
    let env = start_env("sts", 600, Some(REAL_SESSION_TOKEN), "readonly").await;

    // The client also (wrongly) presents its own security token: it must be replaced by the real one.
    let (signed, body) = sts_get_caller_identity(
        &env.initial_vk,
        vec![("x-amz-security-token".into(), "CLIENT_BOGUS_TOKEN".into())],
    );
    let (status, text) = send(&env.client, "POST", STS_HOST, "/", signed, body).await;
    assert_eq!(status, reqwest::StatusCode::OK, "body: {text}");
    assert_eq!(text, "sigv4_ok");

    let seen = env.last_seen();
    assert_eq!(seen.method, "POST");
    assert_eq!(seen.path_and_query, "/");
    assert_eq!(seen.host, STS_HOST);
    assert_eq!(seen.body, b"Action=GetCallerIdentity&Version=2011-06-15");
    assert!(seen.verdict.is_ok(), "{:?}", seen.verdict);
    assert_eq!(seen.header("x-amz-security-token"), Some(REAL_SESSION_TOKEN));
    let auth = seen.header("authorization").unwrap();
    assert!(auth.contains(&format!("Credential={REAL_AKID}/")), "auth: {auth}");
    assert!(!auth.contains("AKIACX"));
    assert!(!seen.headers.iter().any(|(_, v)| v.contains("CLIENT_BOGUS_TOKEN")));
    assert_eq!(env.seen_len(), 1);

    // A second identical call keeps working (fresh signature every time).
    let (signed, body) = sts_get_caller_identity(&env.initial_vk, vec![]);
    let (status, text) = send(&env.client, "POST", STS_HOST, "/", signed, body).await;
    assert_eq!(status, reqwest::StatusCode::OK, "body: {text}");
    assert_eq!(env.seen_len(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn aws_sts_without_session_token_is_resigned_and_rejects_forged_virtual_key() {
    let env = start_env("notoken", 600, None, "readonly").await;

    let (signed, body) = sts_get_caller_identity(&env.initial_vk, vec![]);
    let (status, text) = send(&env.client, "POST", STS_HOST, "/", signed, body).await;
    assert_eq!(status, reqwest::StatusCode::OK, "body: {text}");
    let seen = env.last_seen();
    assert!(seen.header("x-amz-security-token").is_none());
    assert!(seen.verdict.is_ok(), "{:?}", seen.verdict);

    // A forged / unknown virtual key (not issued to this session) must be refused by cx-server
    // and must never reach the upstream.
    let before = env.seen_len();
    let (signed, body) = sts_get_caller_identity("AKIACXFORGEDFORGED00", vec![]);
    let (status, _text) = send(&env.client, "POST", STS_HOST, "/", signed, body).await;
    assert_ne!(status, reqwest::StatusCode::OK);
    assert_eq!(env.seen_len(), before, "forged key must not reach upstream");

    // Presenting the REAL access key id directly must also never reach upstream.
    let (signed, body) = sts_get_caller_identity(REAL_AKID, vec![]);
    let (status, _text) = send(&env.client, "POST", STS_HOST, "/", signed, body).await;
    assert_ne!(status, reqwest::StatusCode::OK);
    assert_eq!(env.seen_len(), before, "non-virtual key must not reach upstream");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn aws_readonly_preset_blocks_mutating_actions_before_upstream() {
    let env = start_env("readonly", 600, Some(REAL_SESSION_TOKEN), "readonly").await;

    // Allowed read-only action reaches upstream.
    let (signed, body) = sts_get_caller_identity(&env.initial_vk, vec![]);
    let (status, text) = send(&env.client, "POST", STS_HOST, "/", signed, body).await;
    assert_eq!(status, reqwest::StatusCode::OK, "body: {text}");
    assert_eq!(env.seen_len(), 1);

    // POST Action=TerminateInstances -> 403 from cx-server, upstream untouched.
    let body = b"Action=TerminateInstances&InstanceId.1=i-0123456789abcdef0&Version=2016-11-15"
        .to_vec();
    let signed = client_sign(
        &env.initial_vk,
        "POST",
        EC2_HOST,
        "/",
        "",
        "ec2",
        vec![(
            "content-type".into(),
            "application/x-www-form-urlencoded; charset=utf-8".into(),
        )],
        &sha256_hex(&body),
    );
    let (status, text) = send(&env.client, "POST", EC2_HOST, "/", signed, body).await;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN, "body: {text}");
    assert_eq!(env.seen_len(), 1, "blocked POST must not reach upstream");

    // GET /?Action=TerminateInstances (query-string action) -> also 403.
    let q = "Action=TerminateInstances&InstanceId.1=i-0123456789abcdef0&Version=2016-11-15";
    let signed = client_sign(
        &env.initial_vk,
        "GET",
        EC2_HOST,
        "/",
        q,
        "ec2",
        vec![],
        &sha256_hex(b""),
    );
    let (status, text) = send(&env.client, "GET", EC2_HOST, &format!("/?{q}"), signed, vec![]).await;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN, "body: {text}");
    assert_eq!(env.seen_len(), 1, "blocked GET must not reach upstream");

    // Plain S3 reads (GET, no `Action`) are allowed by readonly and re-signed incl. canonical query.
    let q = "list-type=2&prefix=a%2Fb&max-keys=10";
    let signed = client_sign(
        &env.initial_vk,
        "GET",
        S3_HOST,
        "/my-bucket",
        q,
        "s3",
        vec![],
        &sha256_hex(b""),
    );
    let (status, text) =
        send(&env.client, "GET", S3_HOST, &format!("/my-bucket?{q}"), signed, vec![]).await;
    assert_eq!(status, reqwest::StatusCode::OK, "body: {text}");
    assert_eq!(env.seen_len(), 2);
    assert!(env.last_seen().verdict.is_ok(), "{:?}", env.last_seen().verdict);

    // S3 writes outside the custom `/my-bucket/**` allow rule are denied under readonly.
    let body = b"nope".to_vec();
    let signed = client_sign(
        &env.initial_vk,
        "PUT",
        S3_HOST,
        "/other-bucket/x.txt",
        "",
        "s3",
        vec![],
        &sha256_hex(&body),
    );
    let (status, text) = send(&env.client, "PUT", S3_HOST, "/other-bucket/x.txt", signed, body).await;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN, "body: {text}");
    assert_eq!(env.seen_len(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn aws_s3_chunked_put_is_decoded_and_resigned_with_exact_payload_hash() {
    let env = start_env("s3chunked", 600, None, "readonly").await;

    let payload = b"hello aws world";
    let zero_sig = "0".repeat(64);
    let mut wire = Vec::new();
    wire.extend_from_slice(
        format!("{:x};chunk-signature={zero_sig}\r\n", payload.len()).as_bytes(),
    );
    wire.extend_from_slice(payload);
    wire.extend_from_slice(b"\r\n");
    wire.extend_from_slice(format!("0;chunk-signature={zero_sig}\r\n\r\n").as_bytes());

    let signed = client_sign(
        &env.initial_vk,
        "PUT",
        S3_HOST,
        "/my-bucket/hello.txt",
        "",
        "s3",
        vec![
            ("content-encoding".into(), "aws-chunked".into()),
            ("x-amz-decoded-content-length".into(), payload.len().to_string()),
        ],
        "STREAMING-AWS4-HMAC-SHA256-PAYLOAD",
    );
    let (status, text) = send(
        &env.client,
        "PUT",
        S3_HOST,
        "/my-bucket/hello.txt",
        signed,
        wire,
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK, "body: {text}");
    assert_eq!(text, "sigv4_ok");

    let seen = env.last_seen();
    assert_eq!(seen.method, "PUT");
    assert_eq!(seen.path_and_query, "/my-bucket/hello.txt");
    assert_eq!(seen.body, payload, "upstream must receive decoded raw bytes");
    assert_eq!(
        seen.header("x-amz-content-sha256"),
        Some(sha256_hex(payload).as_str()),
        "x-amz-content-sha256 must be the exact SHA-256 of the decoded body"
    );
    assert!(
        seen.header("content-encoding")
            .map_or(true, |v| !v.to_ascii_lowercase().contains("aws-chunked")),
        "aws-chunked must be stripped from Content-Encoding"
    );
    assert!(seen.header("x-amz-decoded-content-length").is_none());
    assert!(seen.verdict.is_ok(), "{:?}", seen.verdict);
    assert_eq!(env.seen_len(), 1);

    // A plain (non-chunked) PUT inside the allowed bucket is also re-signed correctly.
    let body = b"plain payload".to_vec();
    let signed = client_sign(
        &env.initial_vk,
        "PUT",
        S3_HOST,
        "/my-bucket/dir/a%20b.txt",
        "",
        "s3",
        vec![],
        &sha256_hex(&body),
    );
    let (status, text) = send(
        &env.client,
        "PUT",
        S3_HOST,
        "/my-bucket/dir/a%20b.txt",
        signed,
        body,
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK, "body: {text}");
    assert!(env.last_seen().verdict.is_ok(), "{:?}", env.last_seen().verdict);

    // Malformed aws-chunked framing is rejected by cx-server (never forwarded).
    let before = env.seen_len();
    let signed = client_sign(
        &env.initial_vk,
        "PUT",
        S3_HOST,
        "/my-bucket/bad.txt",
        "",
        "s3",
        vec![("content-encoding".into(), "aws-chunked".into())],
        "STREAMING-AWS4-HMAC-SHA256-PAYLOAD",
    );
    let (status, _text) = send(
        &env.client,
        "PUT",
        S3_HOST,
        "/my-bucket/bad.txt",
        signed,
        b"zz;chunk-signature=x\r\ngarbage".to_vec(),
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::BAD_REQUEST);
    assert_eq!(env.seen_len(), before);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn aws_daemon_session_rotation_translates_virtual_key_in_authorization_header() {
    // Short session TTL => daemon proactively renews and the virtual key rotates.
    let env = start_env("rotate", 6, Some(REAL_SESSION_TOKEN), "readonly").await;
    let old_vk = env.initial_vk.clone();

    let (signed, body) = sts_get_caller_identity(&old_vk, vec![]);
    let (status, text) = send(&env.client, "POST", STS_HOST, "/", signed, body).await;
    assert_eq!(status, reqwest::StatusCode::OK, "pre-rotation body: {text}");

    let start = Instant::now();
    let mut rotated = false;
    while start.elapsed() < Duration::from_secs(12) {
        let h = env.mgr.health_response();
        if h.renewals >= 1 && h.session_id != env.state.initial_session_id {
            rotated = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    assert!(rotated, "expected background session renewal within 12s");

    // Sanity: the translation map maps the old AWS virtual key to a different (new) one.
    let map = build_vk_translation_map(
        &env.state.client,
        &cx_protocol::ClientLaunchSpec {
            env_inject: BTreeMap::from([("AWS_ACCESS_KEY_ID".into(), "AKIACX_new".into())]),
            git_rewrites: vec![],
            files: vec![],
            mcp_servers: vec![],
        },
    );
    assert_eq!(map.get(&old_vk).map(String::as_str), Some("AKIACX_new"));

    // Let the initial session fully expire as well.
    let elapsed = start.elapsed();
    if elapsed < Duration::from_secs(7) {
        tokio::time::sleep(Duration::from_secs(7) - elapsed).await;
    }

    // The shell still holds the OLD virtual key (no `cx activate` re-run); the daemon rewrites
    // `Credential=<old>/...` to the rotated key so cx-server accepts and re-signs.
    for _ in 0..2 {
        let (signed, body) = sts_get_caller_identity(&old_vk, vec![]);
        let (status, text) = send(&env.client, "POST", STS_HOST, "/", signed, body).await;
        assert_eq!(status, reqwest::StatusCode::OK, "post-rotation body: {text}");
        assert_eq!(text, "sigv4_ok");
        let seen = env.last_seen();
        assert!(seen.verdict.is_ok(), "{:?}", seen.verdict);
        assert!(seen.header("authorization").unwrap().contains(REAL_AKID));
    }
    assert_eq!(env.seen_len(), 3);
}


#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn aws_wildcard_service_hosts_and_s3_virtual_hosted_style_are_supported() {
    let env = start_env("wildcard", 600, None, "readonly").await;

    // Any AWS service endpoint (including services not enumerated in the old hardcoded list)
    // matches the wildcard provider hosts and is re-signed.
    let q = "x=1";
    let signed = client_sign(
        &env.initial_vk,
        "GET",
        NEW_SERVICE_HOST,
        "/v1/thing",
        q,
        "newservice",
        vec![],
        &sha256_hex(b""),
    );
    let (status, text) =
        send(&env.client, "GET", NEW_SERVICE_HOST, "/v1/thing?x=1", signed, vec![]).await;
    assert_eq!(status, reqwest::StatusCode::OK, "body: {text}");
    assert_eq!(text, "sigv4_ok");
    let seen = env.last_seen();
    assert_eq!(seen.host, NEW_SERVICE_HOST);
    assert!(seen.verdict.is_ok(), "{:?}", seen.verdict);
    assert!(seen.header("authorization").unwrap().contains(REAL_AKID));

    // S3 virtual-hosted style: bucket is in the Host header, key in the path.
    let signed = client_sign(
        &env.initial_vk,
        "GET",
        VIRTUAL_BUCKET_HOST,
        "/obj.txt",
        "list-type=2",
        "s3",
        vec![],
        &sha256_hex(b""),
    );
    let (status, text) = send(
        &env.client,
        "GET",
        VIRTUAL_BUCKET_HOST,
        "/obj.txt?list-type=2",
        signed,
        vec![],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK, "body: {text}");
    let seen = env.last_seen();
    assert_eq!(seen.host, VIRTUAL_BUCKET_HOST);
    assert_eq!(seen.path_and_query, "/obj.txt?list-type=2");
    assert!(seen.verdict.is_ok(), "{:?}", seen.verdict);

    // Virtual-hosted PUT allowed by the explicit bucket-host rule is re-signed with S3 rules.
    let body = b"virtual-hosted payload".to_vec();
    let signed = client_sign(
        &env.initial_vk,
        "PUT",
        VIRTUAL_BUCKET_HOST,
        "/dir/a%20b.txt",
        "",
        "s3",
        vec![(
            "content-type".into(),
            "application/octet-stream".into(),
        )],
        &sha256_hex(&body),
    );
    let (status, text) = send(
        &env.client,
        "PUT",
        VIRTUAL_BUCKET_HOST,
        "/dir/a%20b.txt",
        signed,
        body,
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK, "body: {text}");
    let seen = env.last_seen();
    assert_eq!(seen.host, VIRTUAL_BUCKET_HOST);
    assert_eq!(seen.method, "PUT");
    assert_eq!(seen.body, b"virtual-hosted payload");
    assert!(seen.verdict.is_ok(), "{:?}", seen.verdict);

    // A different virtual-hosted bucket is still denied under readonly before reaching upstream.
    let before = env.seen_len();
    let body = b"nope".to_vec();
    let other_host = "other-bucket.s3.us-east-1.amazonaws.com";
    let signed = client_sign(
        &env.initial_vk,
        "PUT",
        other_host,
        "/x.txt",
        "",
        "s3",
        vec![],
        &sha256_hex(&body),
    );
    let (status, _text) = send(&env.client, "PUT", other_host, "/x.txt", signed, body).await;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN);
    assert_eq!(env.seen_len(), before);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn aws_keyless_web_identity_exchanges_oidc_jwt_for_sts_credentials_and_resigns() {
    let env = start_keyless_env("keyless", 600, "readonly", ROLE_ARN).await;

    // Policy denial happens before any STS exchange.
    let body = b"Action=TerminateInstances&InstanceId.1=i-0123456789abcdef0&Version=2016-11-15"
        .to_vec();
    let signed = client_sign(
        &env.initial_vk,
        "POST",
        EC2_HOST,
        "/",
        "",
        "ec2",
        vec![(
            "content-type".into(),
            "application/x-www-form-urlencoded; charset=utf-8".into(),
        )],
        &sha256_hex(&body),
    );
    let (status, text) = send(&env.client, "POST", EC2_HOST, "/", signed, body).await;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN, "body: {text}");
    assert_eq!(env.seen_len(), 0);
    assert_eq!(env.sts_len(), 0, "denied request must not trigger STS");

    // Allowed request triggers one Web Identity exchange and re-signs with temporary creds.
    let (signed, body) = sts_get_caller_identity(&env.initial_vk, vec![]);
    let (status, text) = send(&env.client, "POST", STS_HOST, "/", signed, body).await;
    assert_eq!(status, reqwest::StatusCode::OK, "body: {text}");
    assert_eq!(text, "sigv4_ok");
    assert_eq!(env.seen_len(), 1);
    assert_eq!(env.sts_len(), 1);

    let seen = env.last_seen();
    assert_eq!(seen.host, STS_HOST);
    assert_eq!(seen.header("x-amz-security-token"), Some(TEMP_SESSION_TOKEN));
    let auth = seen.header("authorization").unwrap();
    assert!(
        auth.contains(&format!("Credential={TEMP_AKID}/")),
        "authorization should use STS temporary key: {auth}"
    );
    assert!(!auth.contains("AKIACX"));
    assert!(seen.verdict.is_ok(), "{:?}", seen.verdict);

    // Inspect the STS request and the OIDC token it carried.
    let sts = env.first_sts();
    assert_eq!(sts.form.get("Action").map(String::as_str), Some("AssumeRoleWithWebIdentity"));
    assert_eq!(sts.form.get("Version").map(String::as_str), Some("2011-06-15"));
    assert_eq!(sts.form.get("RoleArn").map(String::as_str), Some(ROLE_ARN));
    assert_eq!(
        sts.form.get("RoleSessionName").map(String::as_str),
        Some("alice@example.com")
    );
    assert_eq!(sts.form.get("DurationSeconds").map(String::as_str), Some("3600"));
    let token = sts
        .form
        .get("WebIdentityToken")
        .expect("STS form must include WebIdentityToken");

    // Discovery + JWKS endpoints are served publicly and the JWT verifies against the JWKS.
    let http = reqwest::Client::new();
    let discovery: serde_json::Value = http
        .get(format!("{}/.well-known/openid-configuration", env.http_base))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(discovery["issuer"], "http://127.0.0.1");
    assert_eq!(
        discovery["jwks_uri"],
        "http://127.0.0.1/.well-known/jwks.json"
    );
    assert_eq!(discovery["id_token_signing_alg_values_supported"][0], "RS256");
    let jwks: serde_json::Value = http
        .get(format!("{}/.well-known/jwks.json", env.http_base))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let jwk = &jwks["keys"][0];
    assert_eq!(jwk["kty"], "RSA");
    assert_eq!(jwk["alg"], "RS256");

    let header = jsonwebtoken::decode_header(token).unwrap();
    assert_eq!(header.alg, jsonwebtoken::Algorithm::RS256);
    assert_eq!(header.kid.as_deref(), jwk["kid"].as_str());
    let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::RS256);
    validation.set_audience(&["sts.amazonaws.com"]);
    validation.set_issuer(&["http://127.0.0.1"]);
    let key = jsonwebtoken::DecodingKey::from_rsa_components(
        jwk["n"].as_str().unwrap(),
        jwk["e"].as_str().unwrap(),
    )
    .unwrap();
    let decoded = jsonwebtoken::decode::<serde_json::Value>(token, &key, &validation).unwrap();
    let claims = decoded.claims;
    assert_eq!(claims["sub"], "profile:aws-dev:user:alice@example.com");
    assert_eq!(claims["aud"], "sts.amazonaws.com");
    assert_eq!(claims["cx_profile"], "aws-dev");
    assert_eq!(claims["cx_platform"], "aws");
    assert_eq!(claims["email"], "alice@example.com");

    // Second request within cache TTL reuses cached STS credentials (no new STS call).
    let (signed, body) = sts_get_caller_identity(&env.initial_vk, vec![]);
    let (status, text) = send(&env.client, "POST", STS_HOST, "/", signed, body).await;
    assert_eq!(status, reqwest::StatusCode::OK, "body: {text}");
    assert_eq!(env.sts_len(), 1, "cached STS credentials should be reused");
    assert_eq!(env.seen_len(), 2);
    assert!(env.last_seen().verdict.is_ok(), "{:?}", env.last_seen().verdict);
}
