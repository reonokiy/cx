use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use cx_cli::commands::ClientCredentials;
use cx_cli::daemon::{build_vk_translation_map, start_daemon_proxy_with_creds};
use cx_crypto::{EphemeralCa, VirtualKeyCharset, VirtualKeyFormat, VirtualKeySpec};
use cx_plugin::{PlatformRoutingOverride, PlatformSpec, ProfileSpec, SecretBinding};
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
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

const REAL_GITHUB_SECRET: &str = "ghp_REAL_DAEMON_TEST_SECRET_778899";

async fn start_mock_https_upstream(
    sans: &[&str],
    handler: impl Fn(String, String, Option<String>) -> (StatusCode, String) + Send + Sync + 'static,
) -> (SocketAddr, String) {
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
    let handler = Arc::new(handler);

    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let handler = Arc::clone(&handler);
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let io = TokioIo::new(tls);
                let svc = service_fn(move |req: Request<Incoming>| {
                    let handler = Arc::clone(&handler);
                    async move {
                        let method = req.method().to_string();
                        let path = req
                            .uri()
                            .path_and_query()
                            .map(|pq| pq.as_str().to_string())
                            .unwrap_or_else(|| "/".into());
                        let auth = req
                            .headers()
                            .get(http::header::AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            .map(ToString::to_string);
                        let _ = req.into_body().collect().await;
                        let (status, body) = handler(method, path, auth);
                        Ok::<_, std::convert::Infallible>(
                            Response::builder()
                                .status(status)
                                .header("content-type", "text/plain")
                                .body(Full::new(Bytes::from(body)))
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

    (addr, cert_pem)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn daemon_proxy_rotates_expired_session_and_shell_activation_works_e2e() {
    let (gh_addr, gh_ca_pem) =
        start_mock_https_upstream(&["api.github.com"], |_method, path, auth| {
            let ok = auth.as_deref() == Some(&format!("Bearer {REAL_GITHUB_SECRET}"));
            if ok {
                (StatusCode::OK, format!("upstream_ok path={path}"))
            } else {
                (StatusCode::UNAUTHORIZED, format!("bad_auth:{auth:?}"))
            }
        })
        .await;

    let tmp_dir = std::env::temp_dir().join(format!("cx-daemon-e2e-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir).unwrap();

    let (quic_cert_pem, quic_key_pem) =
        EphemeralCa::generate_dev_server_cert(&["localhost", "127.0.0.1"]).unwrap();
    let quic_cert_path = tmp_dir.join("quic-cert.pem");
    let quic_key_path = tmp_dir.join("quic-key.pem");
    fs::write(&quic_cert_path, &quic_cert_pem).unwrap();
    fs::write(&quic_key_path, &quic_key_pem).unwrap();

    let mut upstream_overrides = BTreeMap::new();
    upstream_overrides.insert("api.github.com".into(), gh_addr.to_string());

    let profile = ProfileSpec {
        name: "dev".into(),
        description: "Daemon E2E profile".into(),
        allowed_groups: vec!["eng".into()],
        allowed_users: vec![],
        deny_hosts: vec![],
        fallback: DefaultRouteAction::ClientPassthrough,
        platforms: vec![PlatformSpec {
            id: "github".into(),
            provider_id: "github".into(),
            params: BTreeMap::new(),
            secrets: BTreeMap::from([(
                "token".into(),
                SecretBinding::Inline {
                    value: REAL_GITHUB_SECRET.into(),
                },
            )]),
            virtual_key_override: Some(VirtualKeySpec {
                format: VirtualKeyFormat::Random,
                prefix: "gho_cx_".into(),
                suffix: String::new(),
                length: 32,
                charset: VirtualKeyCharset::Alnum,
            }),
            preset: Some("full".into()),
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
            session_ttl_secs: 6,
            master_key_env: "UNUSED".into(),
            master_key_inline: None,
            upstream_overrides,
            extra_upstream_ca_pem: Some(gh_ca_pem),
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
            token: Some("cx_alice_daemon_token".into()),
            token_env: None,
        }],
    };

    let cli_profile = ProfileSpec {
        name: "dev-cli".into(),
        description: "Daemon CLI zero-config E2E profile".into(),
        allowed_groups: vec!["eng".into()],
        allowed_users: vec![],
        deny_hosts: vec![],
        fallback: DefaultRouteAction::ClientPassthrough,
        platforms: vec![
            profile.platforms[0].clone(),
            PlatformSpec {
                id: "forgejo".into(),
                provider_id: "forgejo".into(),
                params: BTreeMap::from([("host".into(), "git.nokiy.net".into())]),
                secrets: BTreeMap::from([(
                    "token".into(),
                    SecretBinding::Inline {
                        value: "fj_REAL_DAEMON_TEST_SECRET_112233".into(),
                    },
                )]),
                virtual_key_override: Some(VirtualKeySpec {
                    format: VirtualKeyFormat::Random,
                    prefix: "fj_cx_".into(),
                    suffix: String::new(),
                    length: 32,
                    charset: VirtualKeyCharset::Alnum,
                }),
                preset: Some("full".into()),
                rules: vec![],
                routing: PlatformRoutingOverride::default(),
                allow_insecure_http: false,
            },
        ],
        mcp_servers: vec![],
    };

    let store: Arc<dyn ServerStore> = Arc::new(MemoryStore::new(None));
    store
        .create_profile(&profile, "rev-1", "alice@example.com")
        .await
        .unwrap()
        .unwrap();
    store
        .create_profile(&cli_profile, "rev-1", "alice@example.com")
        .await
        .unwrap()
        .unwrap();

    let running = start_server_with_store(server_cfg, store).await.unwrap();
    let http_base = format!("http://{}", running.http_addr);

    // Part A: Test direct daemon startup + proactive session renewal + virtual key translation
    let daemon_dir = tmp_dir.join("daemon-direct");
    let creds = ClientCredentials {
        server_url: http_base.clone(),
        access_token: "cx_alice_daemon_token".into(),
        access_token_expires_at: None,
        refresh_token: None,
        quic_ca_path: Some(quic_cert_path.clone()),
        default_profile: Some("dev".into()),
    };
    let (mgr, state, shutdown_tx) =
        start_daemon_proxy_with_creds(&daemon_dir, creds, "dev".into(), Duration::from_secs(5))
            .await
            .unwrap();
    let initial_gh_vk = state.client.env_inject.get("GH_TOKEN").unwrap().clone();
    let ca_cert =
        reqwest::Certificate::from_pem(&fs::read(&state.ca_extra_path).unwrap()).unwrap();

    // Unauthenticated health probe MUST return 407
    let direct_http = reqwest::Client::builder().no_proxy().build().unwrap();
    let unauth = direct_http
        .get(format!("http://{}/__cx_healthz", state.proxy_addr))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), reqwest::StatusCode::PROXY_AUTHENTICATION_REQUIRED);

    // Proxied HTTPS request using initial shell virtual key succeeds immediately
    let proxy_url = format!("http://cx:{}@{}", state.proxy_nonce, state.proxy_addr);
    let proxied = reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(&proxy_url).unwrap())
        .add_root_certificate(ca_cert)
        .build()
        .unwrap();

    let r1 = proxied
        .get("https://api.github.com/user")
        .bearer_auth(&initial_gh_vk)
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), reqwest::StatusCode::OK);
    assert_eq!(r1.text().await.unwrap(), "upstream_ok path=/user");

    // Wait for background renewal (session_ttl_secs = 6 => renews after ~4s, and wait >7s so initial session is also past exp)
    let start = Instant::now();
    let mut rotated = false;
    while start.elapsed() < Duration::from_secs(12) {
        let h = mgr.health_response();
        if h.renewals >= 1 && h.session_id != state.initial_session_id {
            let map = build_vk_translation_map(
                &state.client,
                &cx_protocol::ClientLaunchSpec {
                    env_inject: BTreeMap::from([("GH_TOKEN".into(), "gho_other".into())]),
                    git_rewrites: vec![],
                    files: vec![],
                    mcp_servers: vec![],
                },
            );
            assert_eq!(map.get(&initial_gh_vk).map(String::as_str), Some("gho_other"));
            rotated = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    assert!(rotated, "expected background renewal within 12s");

    //Wait until initial session expiry has elapsed completely too
    let elapsed = start.elapsed();
    if elapsed < Duration::from_secs(7) {
        tokio::time::sleep(Duration::from_secs(7) - elapsed).await;
    }

    // Presenting the EXACT SAME initial shell virtual key still succeeds via transparent translation!
    let r2 = proxied
        .get("https://api.github.com/repos/reonokiy/cx")
        .bearer_auth(&initial_gh_vk)
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), reqwest::StatusCode::OK);
    assert_eq!(
        r2.text().await.unwrap(),
        "upstream_ok path=/repos/reonokiy/cx"
    );

    let _ = shutdown_tx.send(true);

    // Part B: End-to-end CLI binary test (`eval "$(cx activate bash)"`, daemon reuse, `cx status`, `cx_deactivate`, `cx daemon stop`)
    let runtime_dir = tmp_dir.join("xdg-runtime");
    let xdg_data_dir = tmp_dir.join("xdg-data");
    let xdg_config_dir = tmp_dir.join("xdg-config");
    fs::create_dir_all(&runtime_dir).unwrap();
    fs::create_dir_all(&xdg_data_dir).unwrap();
    fs::create_dir_all(&xdg_config_dir).unwrap();
    let cx_bin = env!("CARGO_BIN_EXE_cx");
    let ca_arg = quic_cert_path.display().to_string();

    let bash_script = format!(
        r#"
set -euo pipefail
export PATH="/usr/bin:/bin"
export XDG_RUNTIME_DIR="{xdg}"
export XDG_DATA_HOME="{xdg_data}"
export XDG_CONFIG_HOME="{xdg_cfg}"
export HOME="{home}"
export CX_SERVER="{server}"
export CX_TOKEN="cx_alice_daemon_token"
export CX_PROFILE="dev-cli"

trap '"{cx}" daemon stop --all >/dev/null 2>&1 || true' EXIT

# Save credentials with --quic-ca so detached daemon loads them cleanly
"{cx}" login --server "$CX_SERVER" --token "$CX_TOKEN" --quic-ca "{ca}" --default-profile dev-cli >/dev/null
unset CX_SERVER CX_TOKEN CX_PROFILE

eval "$("{cx}" activate bash)"
FIRST_PID=$("{cx}" daemon status --json | /usr/bin/python3 -c 'import json,sys; d=json.load(sys.stdin); print(d[0]["pid"])')
FIRST_PROXY="$CX_ACTIVE_PROXY"
test -n "$GH_TOKEN"
test "$FJ_FALLBACK_HOST" = "https://git.nokiy.net"
test -z "${{FORGEJO_TOKEN:-}}"
test -n "${{FORGEJO_API_TOKEN:-}}"
test -n "$HTTPS_PROXY"
test -f "$SSL_CERT_FILE"
test -n "${{CX_ACTIVE_SHIM_DIR:-}}"
test -x "$CX_ACTIVE_SHIM_DIR/fj"
test -x "$CX_ACTIVE_SHIM_DIR/gh"
echo "$PATH" | grep -Fq "$CX_ACTIVE_SHIM_DIR"

# Declarative client file sync must populate forgejo-cli/keys.json under isolated XDG_DATA_HOME
KEYS_FILE="$XDG_DATA_HOME/forgejo-cli/keys.json"
test -f "$KEYS_FILE"
/usr/bin/python3 -c '
import json, sys
d = json.load(open(sys.argv[1]))
e = d["hosts"]["git.nokiy.net"]
assert e["type"] == "Application", e
assert e["token"].startswith("fj_cx_"), e
' "$KEYS_FILE"

# Calling cx status inside activated shell must NOT loop back through proxy
"{cx}" status --json >/dev/null

# Re-activating in the same or second terminal reuses the exact same daemon PID & proxy port
eval "$("{cx}" activate bash)"
SECOND_PID=$("{cx}" daemon status --json | /usr/bin/python3 -c 'import json,sys; d=json.load(sys.stdin); print(d[0]["pid"])')
test "$FIRST_PID" = "$SECOND_PID"
test "$FIRST_PROXY" = "$CX_ACTIVE_PROXY"

# `cx daemon restart` must wait for lock release and cleanly swap to a new PID without lock error
RESTART_PID=$("{cx}" daemon restart --json | /usr/bin/python3 -c 'import json,sys; print(json.load(sys.stdin)["pid"])')
test "$RESTART_PID" != "$FIRST_PID"

SHIM_BEFORE="$CX_ACTIVE_SHIM_DIR"
cx_deactivate
test -z "${{GH_TOKEN:-}}"
test -z "${{FJ_FALLBACK_HOST:-}}"
test -z "${{HTTPS_PROXY:-}}"
test -z "${{CX_ACTIVE_PROXY:-}}"
test -z "${{CX_ACTIVE_SHIM_DIR:-}}"
! echo "$PATH" | grep -Fq "$SHIM_BEFORE"

"{cx}" daemon stop
AFTER_COUNT=$("{cx}" daemon status --json | /usr/bin/python3 -c 'import json,sys; print(len(json.load(sys.stdin)))')
test "$AFTER_COUNT" = "0"
echo "E2E_CLI_ACTIVATE_OK pid=$FIRST_PID->$RESTART_PID"
"#,
        xdg = runtime_dir.display(),
        xdg_data = xdg_data_dir.display(),
        xdg_cfg = xdg_config_dir.display(),
        home = tmp_dir.join("home").display(),
        server = http_base,
        cx = cx_bin,
        ca = ca_arg,
    );
    fs::create_dir_all(tmp_dir.join("home")).unwrap();

    let out = tokio::task::spawn_blocking(move || {
        Command::new("bash")
            .args(["-c", &bash_script])
            .env_remove("GH_TOKEN")
            .env_remove("HTTPS_PROXY")
            .env_remove("https_proxy")
            .env_remove("HTTP_PROXY")
            .env_remove("http_proxy")
            .env_remove("ALL_PROXY")
            .env_remove("all_proxy")
            .output()
            .expect("bash must run")
    })
    .await
    .unwrap();

    assert!(
        out.status.success(),
        "CLI activate E2E failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("E2E_CLI_ACTIVATE_OK pid="), "got:\n{stdout}");

    let _ = fs::remove_dir_all(&tmp_dir);
}
