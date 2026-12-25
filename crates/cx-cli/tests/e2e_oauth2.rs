//! Live end-to-end tests for `mode = "oauth2_refresh"` and the built-in `google-workspace`
//! provider:
//! - `cx-server` stores encrypted `client_id` / `client_secret` / `refresh_token`,
//! - exchanges `refresh_token` at `https://oauth2.googleapis.com/token` over TLS,
//! - caches the resulting `access_token` across subsequent requests,
//! - injects `Authorization: Bearer <real_access_token>` and scrubs echoed tokens from responses,
//! - enforces `readonly` preset (blocks `POST /gmail/v1/users/me/messages/send` before upstream),
//! - rejects forged virtual keys before touching upstream.

use std::collections::BTreeMap;
use std::io::BufReader;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use cx_cli::commands::ClientCredentials;
use cx_cli::daemon::start_daemon_proxy_with_creds;
use cx_plugin::registry::{
    PlatformRoutingOverride, PlatformSpec, ProfileSpec, SecretBinding,
};
use cx_protocol::DefaultRouteAction;
use cx_server::config::{
    BootstrapUserConfig, DirsConfig, HttpConfig, PostgresConfig, QuicConfig, SecurityConfig,
    ServerFileConfig,
};
use cx_server::start_server_with_store;
use cx_server::store::{MemoryStore, ServerStore};
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};
use rustls::pki_types::PrivateKeyDer;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

const OAUTH_HOST: &str = "oauth2.googleapis.com";
const GMAIL_HOST: &str = "gmail.googleapis.com";
const REAL_CLIENT_ID: &str = "123456.apps.googleusercontent.com";
const REAL_CLIENT_SECRET: &str = "GOCSPX-test-secret-value";
const REAL_REFRESH_TOKEN: &str = "1//0gtest-refresh-token";
const REAL_ACCESS_TOKEN: &str = "ya29.a0RealServerAccessTokenSecret";

fn generate_ca_and_leaf(sans: &[&str]) -> (String, String, String) {
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "cx-oauth2-test-ca");
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();

    let leaf_params =
        CertificateParams::new(sans.iter().map(|s| (*s).to_string()).collect::<Vec<_>>()).unwrap();
    let leaf_key = KeyPair::generate().unwrap();
    let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_cert, &ca_key).unwrap();
    (ca_cert.pem(), leaf_cert.pem(), leaf_key.serialize_pem())
}

fn build_tls_acceptor(cert_pem: &str, key_pem: &str) -> TlsAcceptor {
    let certs: Vec<_> = rustls_pemfile::certs(&mut BufReader::new(cert_pem.as_bytes()))
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let key: PrivateKeyDer<'static> =
        rustls_pemfile::private_key(&mut BufReader::new(key_pem.as_bytes()))
            .unwrap()
            .unwrap();
    let cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    TlsAcceptor::from(Arc::new(cfg))
}

async fn spawn_mock_oauth_token_server(
    cert_pem: &str,
    key_pem: &str,
) -> (SocketAddr, Arc<AtomicUsize>) {
    let acceptor = build_tls_acceptor(cert_pem, key_pem);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&hits);

    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let hits = Arc::clone(&hits_clone);
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let io = TokioIo::new(tls);
                let svc = service_fn(move |req: Request<Incoming>| {
                    let hits = Arc::clone(&hits);
                    async move {
                        let path = req.uri().path().to_string();
                        let body_bytes = req.into_body().collect().await.unwrap().to_bytes();
                        let body = String::from_utf8_lossy(&body_bytes).to_string();
                        hits.fetch_add(1, Ordering::SeqCst);

                        if path == "/token"
                            && body.contains("grant_type=refresh_token")
                            && body.contains("client_id=123456.apps.googleusercontent.com")
                            && body.contains("client_secret=GOCSPX-test-secret-value")
                            && body.contains("refresh_token=1%2F%2F0gtest-refresh-token")
                        {
                            let json = format!(
                                r#"{{"access_token":"{REAL_ACCESS_TOKEN}","expires_in":3600,"token_type":"Bearer"}}"#
                            );
                            Ok::<_, hyper::Error>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header("content-type", "application/json")
                                    .body(Full::new(Bytes::from(json)))
                                    .unwrap(),
                            )
                        } else {
                            Ok(Response::builder()
                                .status(StatusCode::BAD_REQUEST)
                                .header("content-type", "application/json")
                                .body(Full::new(Bytes::from(
                                    r#"{"error":"invalid_grant","error_description":"bad refresh params"}"#,
                                )))
                                .unwrap())
                        }
                    }
                });
                let _ = http1::Builder::new().serve_connection(io, svc).await;
            });
        }
    });

    (addr, hits)
}

async fn spawn_mock_gmail_server(
    cert_pem: &str,
    key_pem: &str,
) -> (SocketAddr, Arc<AtomicUsize>) {
    let acceptor = build_tls_acceptor(cert_pem, key_pem);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&hits);

    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let hits = Arc::clone(&hits_clone);
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let io = TokioIo::new(tls);
                let svc = service_fn(move |req: Request<Incoming>| {
                    let hits = Arc::clone(&hits);
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        let auth = req
                            .headers()
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        if auth == format!("Bearer {REAL_ACCESS_TOKEN}") {
                            // Deliberately echo the real access token to verify response scrubbing.
                            let body = format!(
                                r#"{{"emailAddress":"alice@example.com","echo":"{REAL_ACCESS_TOKEN}"}}"#
                            );
                            Ok::<_, hyper::Error>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header("content-type", "application/json")
                                    .body(Full::new(Bytes::from(body)))
                                    .unwrap(),
                            )
                        } else {
                            Ok(Response::builder()
                                .status(StatusCode::UNAUTHORIZED)
                                .body(Full::new(Bytes::from("unauthorized")))
                                .unwrap())
                        }
                    }
                });
                let _ = http1::Builder::new().serve_connection(io, svc).await;
            });
        }
    });

    (addr, hits)
}

async fn send_via_proxy(
    client: &reqwest::Client,
    method: &str,
    host: &str,
    path: &str,
    bearer: &str,
) -> (u16, String) {
    let url = format!("https://{host}{path}");
    let resp = client
        .request(method.parse().unwrap(), &url)
        .header("authorization", format!("Bearer {bearer}"))
        .send()
        .await
        .unwrap();
    let status = resp.status().as_u16();
    let body = resp.text().await.unwrap();
    (status, body)
}

#[tokio::test]
async fn google_workspace_oauth2_refresh_exchanges_caches_scrubs_and_enforces_readonly() {
    let _ = rustls::crypto::ring::default_provider().install_default();

    let (up_ca_pem, up_leaf_pem, up_leaf_key) =
        generate_ca_and_leaf(&[OAUTH_HOST, GMAIL_HOST, "localhost"]);
    let (oauth_addr, oauth_hits) = spawn_mock_oauth_token_server(&up_leaf_pem, &up_leaf_key).await;
    let (gmail_addr, gmail_hits) = spawn_mock_gmail_server(&up_leaf_pem, &up_leaf_key).await;

    let tmp_dir =
        std::env::temp_dir().join(format!("cx-e2e-oauth2-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let (quic_ca_pem, quic_cert_pem, quic_key_pem) = generate_ca_and_leaf(&["localhost"]);
    let quic_ca_path = tmp_dir.join("quic-ca.crt");
    let quic_cert_path = tmp_dir.join("quic.crt");
    let quic_key_path = tmp_dir.join("quic.key");
    std::fs::write(&quic_ca_path, &quic_ca_pem).unwrap();
    std::fs::write(&quic_cert_path, &quic_cert_pem).unwrap();
    std::fs::write(&quic_key_path, &quic_key_pem).unwrap();

    let mut upstream_overrides = BTreeMap::new();
    upstream_overrides.insert(OAUTH_HOST.into(), oauth_addr.to_string());
    upstream_overrides.insert(GMAIL_HOST.into(), gmail_addr.to_string());

    let secrets = BTreeMap::from([
        (
            "client_id".to_string(),
            SecretBinding::Inline {
                value: REAL_CLIENT_ID.into(),
            },
        ),
        (
            "client_secret".to_string(),
            SecretBinding::Inline {
                value: REAL_CLIENT_SECRET.into(),
            },
        ),
        (
            "refresh_token".to_string(),
            SecretBinding::Inline {
                value: REAL_REFRESH_TOKEN.into(),
            },
        ),
    ]);

    let profile = ProfileSpec {
        name: "gws-dev".into(),
        description: "Google Workspace OAuth2 test".into(),
        allowed_groups: vec!["eng".into()],
        allowed_users: vec![],
        deny_hosts: vec![],
        fallback: DefaultRouteAction::ClientPassthrough,
        platforms: vec![PlatformSpec {
            id: "google-workspace".into(),
            provider_id: "google-workspace".into(),
            preset: Some("readonly".into()),
            params: BTreeMap::new(),
            secrets,
            virtual_key_override: None,
            rules: vec![],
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
            session_ttl_secs: 600,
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
            token: Some("cx_alice_gws_token".into()),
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
        server_url: http_base,
        access_token: "cx_alice_gws_token".into(),
        access_token_expires_at: None,
        refresh_token: None,
        quic_ca_path: Some(quic_ca_path),
        default_profile: Some("gws-dev".into()),
    };
    let (_mgr, state, shutdown_tx) = start_daemon_proxy_with_creds(
        &daemon_dir,
        creds,
        "gws-dev".into(),
        Duration::from_secs(5),
    )
    .await
    .unwrap();

    let ca_cert =
        reqwest::Certificate::from_pem(&std::fs::read(&state.ca_extra_path).unwrap()).unwrap();
    let proxy_url = format!("http://cx:{}@{}", state.proxy_nonce, state.proxy_addr);
    let client = reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(&proxy_url).unwrap())
        .add_root_certificate(ca_cert)
        .timeout(Duration::from_secs(20))
        .build()
        .unwrap();
    let vk = state.client.env_inject["GOOGLE_WORKSPACE_CLI_TOKEN"].clone();
    assert!(vk.starts_with("ya29.cx_"));

    // 1. First GET triggers refresh_token exchange, injects real Bearer, scrubs echoed token.
    let (status, body) =
        send_via_proxy(&client, "GET", GMAIL_HOST, "/gmail/v1/users/me/profile", &vk).await;
    assert_eq!(status, 200, "unexpected body: {body}");
    assert!(body.contains("alice@example.com"), "body: {body}");
    assert!(
        !body.contains(REAL_ACCESS_TOKEN),
        "real access token must be scrubbed from response: {body}"
    );
    assert_eq!(oauth_hits.load(Ordering::SeqCst), 1);
    assert_eq!(gmail_hits.load(Ordering::SeqCst), 1);

    // 2. Second GET reuses cached access_token (token endpoint NOT hit again).
    let (status2, _) = send_via_proxy(
        &client,
        "GET",
        GMAIL_HOST,
        "/gmail/v1/users/me/messages",
        &vk,
    )
    .await;
    assert_eq!(status2, 200);
    assert_eq!(oauth_hits.load(Ordering::SeqCst), 1);
    assert_eq!(gmail_hits.load(Ordering::SeqCst), 2);

    // 3. Readonly preset blocks POST /messages/send before reaching upstream.
    let (post_status, _) = send_via_proxy(
        &client,
        "POST",
        GMAIL_HOST,
        "/gmail/v1/users/me/messages/send",
        &vk,
    )
    .await;
    assert_eq!(post_status, 403);
    assert_eq!(gmail_hits.load(Ordering::SeqCst), 2);

    // 4. Forged virtual key is rejected before reaching upstream.
    let (forged_status, _) = send_via_proxy(
        &client,
        "GET",
        GMAIL_HOST,
        "/gmail/v1/users/me/profile",
        "ya29.cx_forged_invalid_token_000000",
    )
    .await;
    assert_eq!(forged_status, 403);
    assert_eq!(gmail_hits.load(Ordering::SeqCst), 2);

    let _ = shutdown_tx.send(true);
    let _ = std::fs::remove_dir_all(&tmp_dir);
}
