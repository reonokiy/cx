use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command as StdCommand, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use cx_crypto::{EnvelopeCipher, EphemeralCa};
use cx_plugin::ProfileSpec;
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
use serde_json::{Value, json};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::process::ChildStdin;
use tokio::sync::Mutex;
use tokio_rustls::TlsAcceptor;

const ADMIN_TOKEN: &str = "cx_alice_mcp_e2e_token";
const REAL_OPS_SECRET: &str = "mcp_REAL_OPS_SECRET_VAL_e2e_99887766";
const REAL_KEYED_SECRET: &str = "mcp_REAL_KEYED_SECRET_VAL_e2e_44556677";

type InitializedHeaderRecord = (String, Option<String>, Option<String>);

struct GatewayState {
    bad_auth: AtomicUsize,
    vk_leak: AtomicUsize,
    public_auth_leak: AtomicUsize,
    delete_calls: AtomicUsize,
    delete_cluster_hits: AtomicUsize,
    ops_tools_hits: AtomicUsize,
    ops_status_hits: AtomicUsize,
    keyed_doc_hits: AtomicUsize,
    public_ping_hits: AtomicUsize,
    initialized_headers: Mutex<Vec<InitializedHeaderRecord>>,
}

impl GatewayState {
    fn new() -> Self {
        Self {
            bad_auth: AtomicUsize::new(0),
            vk_leak: AtomicUsize::new(0),
            public_auth_leak: AtomicUsize::new(0),
            delete_calls: AtomicUsize::new(0),
            delete_cluster_hits: AtomicUsize::new(0),
            ops_tools_hits: AtomicUsize::new(0),
            ops_status_hits: AtomicUsize::new(0),
            keyed_doc_hits: AtomicUsize::new(0),
            public_ping_hits: AtomicUsize::new(0),
            initialized_headers: Mutex::new(Vec::new()),
        }
    }
}

struct IsolatedEnv {
    home: PathBuf,
    xdg_config: PathBuf,
    xdg_data: PathBuf,
    xdg_runtime: PathBuf,
}

impl IsolatedEnv {
    fn apply_std(&self, cmd: &mut StdCommand) {
        cmd.env("PATH", "/usr/bin:/bin")
            .env("HOME", &self.home)
            .env("XDG_CONFIG_HOME", &self.xdg_config)
            .env("XDG_DATA_HOME", &self.xdg_data)
            .env("XDG_RUNTIME_DIR", &self.xdg_runtime);
        for key in [
            "CX_SERVER",
            "CX_TOKEN",
            "CX_PROFILE",
            "CX_QUIC_CA",
            "CX_MCPX_CONFIG",
            "CX_MCP_DAEMON_ENDPOINT",
            "CX_ACTIVE_SHIM_DIR",
            "CX_ACTIVE_PROXY",
            "CX_ACTIVE_PROFILE",
            "CX_BIN",
            "HTTPS_PROXY",
            "https_proxy",
            "HTTP_PROXY",
            "http_proxy",
            "ALL_PROXY",
            "all_proxy",
            "NO_PROXY",
            "no_proxy",
        ] {
            cmd.env_remove(key);
        }
    }

    fn apply_tokio(&self, cmd: &mut tokio::process::Command) {
        cmd.env("PATH", "/usr/bin:/bin")
            .env("HOME", &self.home)
            .env("XDG_CONFIG_HOME", &self.xdg_config)
            .env("XDG_DATA_HOME", &self.xdg_data)
            .env("XDG_RUNTIME_DIR", &self.xdg_runtime);
        for key in [
            "CX_SERVER",
            "CX_TOKEN",
            "CX_PROFILE",
            "CX_QUIC_CA",
            "CX_MCPX_CONFIG",
            "CX_MCP_DAEMON_ENDPOINT",
            "CX_ACTIVE_SHIM_DIR",
            "CX_ACTIVE_PROXY",
            "CX_ACTIVE_PROFILE",
            "CX_BIN",
            "HTTPS_PROXY",
            "https_proxy",
            "HTTP_PROXY",
            "http_proxy",
            "ALL_PROXY",
            "all_proxy",
            "NO_PROXY",
            "no_proxy",
        ] {
            cmd.env_remove(key);
        }
    }
}

fn header_str(headers: &http::HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
}

async fn start_shared_host_mcp_gateway(
    san_host: &str,
    state: Arc<GatewayState>,
) -> (SocketAddr, String) {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut params = CertificateParams::new(vec![san_host.to_string()]).unwrap();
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

    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let io = TokioIo::new(tls);
                let svc = service_fn(move |req: Request<Incoming>| {
                    let state = Arc::clone(&state);
                    async move {
                        let method = req.method().as_str().to_string();
                        let path = req
                            .uri()
                            .path_and_query()
                            .map(|pq| pq.as_str().to_string())
                            .unwrap_or_else(|| "/".into());

                        for val in req.headers().values() {
                            if val.to_str().is_ok_and(|s| s.contains("cx_mcp_")) {
                                state.vk_leak.fetch_add(1, Ordering::SeqCst);
                            }
                        }

                        let expected_session = match path.as_str() {
                            "/ops/mcp" => {
                                let auth = header_str(req.headers(), "authorization");
                                if auth.as_deref() != Some(&format!("Bearer {REAL_OPS_SECRET}")) {
                                    state.bad_auth.fetch_add(1, Ordering::SeqCst);
                                    let _ = req.into_body().collect().await;
                                    return Ok::<_, std::convert::Infallible>(
                                        Response::builder()
                                            .status(StatusCode::UNAUTHORIZED)
                                            .body(Full::new(Bytes::from("unauthorized ops")))
                                            .unwrap(),
                                    );
                                }
                                "sess-ops-1"
                            }
                            "/keyed/mcp" => {
                                let hdr = header_str(req.headers(), "x-api-key");
                                if hdr.as_deref() != Some(REAL_KEYED_SECRET)
                                    || req.headers().contains_key("authorization")
                                {
                                    state.bad_auth.fetch_add(1, Ordering::SeqCst);
                                    let _ = req.into_body().collect().await;
                                    return Ok(Response::builder()
                                        .status(StatusCode::UNAUTHORIZED)
                                        .body(Full::new(Bytes::from("unauthorized keyed")))
                                        .unwrap());
                                }
                                "sess-keyed-1"
                            }
                            "/public/mcp" => {
                                if req.headers().contains_key("authorization")
                                    || req.headers().contains_key("x-api-key")
                                {
                                    state.public_auth_leak.fetch_add(1, Ordering::SeqCst);
                                    let _ = req.into_body().collect().await;
                                    return Ok(Response::builder()
                                        .status(StatusCode::BAD_REQUEST)
                                        .body(Full::new(Bytes::from("unexpected auth header on none route")))
                                        .unwrap());
                                }
                                "sess-public-1"
                            }
                            _ => {
                                let _ = req.into_body().collect().await;
                                return Ok(Response::builder()
                                    .status(StatusCode::NOT_FOUND)
                                    .body(Full::new(Bytes::from("unknown mcp path")))
                                    .unwrap());
                            }
                        };

                        let mcp_sid = header_str(req.headers(), "mcp-session-id");
                        let mcp_pv = header_str(req.headers(), "mcp-protocol-version");
                        let body_bytes = req
                            .into_body()
                            .collect()
                            .await
                            .map(|b| b.to_bytes())
                            .unwrap_or_default();

                        if method == "DELETE" {
                            if mcp_sid.as_deref() == Some(expected_session) {
                                state.delete_calls.fetch_add(1, Ordering::SeqCst);
                                return Ok(Response::builder()
                                    .status(StatusCode::NO_CONTENT)
                                    .body(Full::new(Bytes::new()))
                                    .unwrap());
                            }
                            return Ok(Response::builder()
                                .status(StatusCode::BAD_REQUEST)
                                .body(Full::new(Bytes::from("missing session")))
                                .unwrap());
                        }

                        if method != "POST" {
                            return Ok(Response::builder()
                                .status(StatusCode::METHOD_NOT_ALLOWED)
                                .body(Full::new(Bytes::new()))
                                .unwrap());
                        }

                        let Ok(payload) = serde_json::from_slice::<Value>(&body_bytes) else {
                            return Ok(Response::builder()
                                .status(StatusCode::BAD_REQUEST)
                                .body(Full::new(Bytes::from("invalid json")))
                                .unwrap());
                        };
                        let rpc_method = payload.get("method").and_then(Value::as_str);
                        let req_id = payload.get("id").cloned().unwrap_or(Value::Null);

                        match rpc_method {
                            Some("initialize") => {
                                let resp_json = json!({
                                    "jsonrpc": "2.0",
                                    "id": req_id,
                                    "result": {
                                        "protocolVersion": "2025-03-26",
                                        "capabilities": { "tools": {} },
                                        "serverInfo": { "name": format!("mock-{path}"), "version": "1.0.0" }
                                    }
                                });
                                Ok(Response::builder()
                                    .status(StatusCode::OK)
                                    .header("content-type", "application/json")
                                    .header("mcp-session-id", expected_session)
                                    .body(Full::new(Bytes::from(resp_json.to_string())))
                                    .unwrap())
                            }
                            Some("notifications/initialized") => {
                                state
                                    .initialized_headers
                                    .lock()
                                    .await
                                    .push((path.clone(), mcp_sid, mcp_pv));
                                Ok(Response::builder()
                                    .status(StatusCode::ACCEPTED)
                                    .body(Full::new(Bytes::new()))
                                    .unwrap())
                            }
                            Some("tools/list") => {
                                if mcp_sid.as_deref() != Some(expected_session) {
                                    return Ok(Response::builder()
                                        .status(StatusCode::NOT_FOUND)
                                        .body(Full::new(Bytes::from("unknown session")))
                                        .unwrap());
                                }
                                let tools = match path.as_str() {
                                    "/ops/mcp" => {
                                        state.ops_tools_hits.fetch_add(1, Ordering::SeqCst);
                                        json!([
                                            {
                                                "name": "get_status",
                                                "description": "Get cluster status",
                                                "inputSchema": { "type": "object" }
                                            },
                                            {
                                                "name": "delete_cluster",
                                                "description": "Delete cluster",
                                                "inputSchema": { "type": "object" }
                                            }
                                        ])
                                    }
                                    "/keyed/mcp" => json!([
                                        {
                                            "name": "get_doc",
                                            "description": "Fetch keyed doc",
                                            "inputSchema": { "type": "object" }
                                        }
                                    ]),
                                    "/public/mcp" => json!([
                                        {
                                            "name": "get_ping",
                                            "description": "Public ping",
                                            "inputSchema": { "type": "object" }
                                        }
                                    ]),
                                    _ => unreachable!(),
                                };
                                let resp_json = json!({
                                    "jsonrpc": "2.0",
                                    "id": req_id,
                                    "result": { "tools": tools }
                                });
                                Ok(Response::builder()
                                    .status(StatusCode::OK)
                                    .header("content-type", "application/json")
                                    .header("mcp-session-id", expected_session)
                                    .body(Full::new(Bytes::from(resp_json.to_string())))
                                    .unwrap())
                            }
                            Some("tools/call") => {
                                if mcp_sid.as_deref() != Some(expected_session) {
                                    return Ok(Response::builder()
                                        .status(StatusCode::NOT_FOUND)
                                        .body(Full::new(Bytes::from("unknown session")))
                                        .unwrap());
                                }
                                let tool = payload
                                    .pointer("/params/name")
                                    .and_then(Value::as_str)
                                    .unwrap_or("");
                                match (path.as_str(), tool) {
                                    ("/ops/mcp", "delete_cluster") => {
                                        state.delete_cluster_hits.fetch_add(1, Ordering::SeqCst);
                                        Ok(Response::builder()
                                            .status(StatusCode::INTERNAL_SERVER_ERROR)
                                            .body(Full::new(Bytes::from("must be blocked by policy")))
                                            .unwrap())
                                    }
                                    ("/ops/mcp", "get_status") => {
                                        state.ops_status_hits.fetch_add(1, Ordering::SeqCst);
                                        let progress = json!({
                                            "jsonrpc": "2.0",
                                            "method": "notifications/message",
                                            "params": {
                                                "level": "info",
                                                "data": "probing cluster"
                                            }
                                        });
                                        let result = json!({
                                            "jsonrpc": "2.0",
                                            "id": req_id,
                                            "result": {
                                                "content": [{
                                                    "type": "text",
                                                    "text": format!("cluster=healthy leaked={REAL_OPS_SECRET}")
                                                }]
                                            }
                                        });
                                        let sse_body = format!(
                                            ": keepalive\n\nevent: message\ndata: {}\n\nevent: message\ndata: {}\n\n",
                                            progress, result
                                        );
                                        Ok(Response::builder()
                                            .status(StatusCode::OK)
                                            .header("content-type", "text/event-stream")
                                            .header("cache-control", "no-cache")
                                            .header("mcp-session-id", expected_session)
                                            .body(Full::new(Bytes::from(sse_body)))
                                            .unwrap())
                                    }
                                    ("/keyed/mcp", "get_doc") => {
                                        state.keyed_doc_hits.fetch_add(1, Ordering::SeqCst);
                                        let topic = payload
                                            .pointer("/params/arguments/topic")
                                            .and_then(Value::as_str)
                                            .unwrap_or("default");
                                        let resp_json = json!({
                                            "jsonrpc": "2.0",
                                            "id": req_id,
                                            "result": {
                                                "content": [{
                                                    "type": "text",
                                                    "text": format!("doc: server-stored keyed topic={topic}")
                                                }]
                                            }
                                        });
                                        Ok(Response::builder()
                                            .status(StatusCode::OK)
                                            .header("content-type", "application/json")
                                            .header("mcp-session-id", expected_session)
                                            .body(Full::new(Bytes::from(resp_json.to_string())))
                                            .unwrap())
                                    }
                                    ("/public/mcp", "get_ping") => {
                                        state.public_ping_hits.fetch_add(1, Ordering::SeqCst);
                                        let resp_json = json!({
                                            "jsonrpc": "2.0",
                                            "id": req_id,
                                            "result": {
                                                "content": [{
                                                    "type": "text",
                                                    "text": "pong: public none auth"
                                                }]
                                            }
                                        });
                                        Ok(Response::builder()
                                            .status(StatusCode::OK)
                                            .header("content-type", "application/json")
                                            .header("mcp-session-id", expected_session)
                                            .body(Full::new(Bytes::from(resp_json.to_string())))
                                            .unwrap())
                                    }
                                    (_, other) => Ok(Response::builder()
                                        .status(StatusCode::NOT_FOUND)
                                        .body(Full::new(Bytes::from(format!("unknown tool {other}"))))
                                        .unwrap()),
                                }
                            }
                            other => Ok(Response::builder()
                                .status(StatusCode::BAD_REQUEST)
                                .body(Full::new(Bytes::from(format!("unsupported method {other:?}"))))
                                .unwrap()),
                        }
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

fn run_cx_with_stdin(
    env: &IsolatedEnv,
    args: &[&str],
    stdin_data: Option<&str>,
    extra_env: &[(&str, &str)],
) -> String {
    let mut cmd = StdCommand::new(env!("CARGO_BIN_EXE_cx"));
    cmd.args(args);
    env.apply_std(&mut cmd);
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("failed spawning cx CLI");
    if let Some(input) = stdin_data {
        use std::io::Write;
        if let Some(mut s) = child.stdin.take() {
            s.write_all(input.as_bytes()).unwrap();
        }
    }
    let out = child.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(
        out.status.success(),
        "cx {:?} failed (status={:?})\nstdout:\n{}\nstderr:\n{}",
        args,
        out.status.code(),
        stdout,
        stderr
    );
    stdout
}

fn run_cx(env: &IsolatedEnv, args: &[&str]) -> String {
    run_cx_with_stdin(env, args, None, &[])
}

async fn write_rpc_line(stdin: &mut ChildStdin, payload: &Value) {
    let mut line = serde_json::to_string(payload).unwrap();
    line.push('\n');
    stdin.write_all(line.as_bytes()).await.unwrap();
    stdin.flush().await.unwrap();
}

async fn read_rpc_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    stderr_buf: &Arc<Mutex<String>>,
) -> Value {
    let mut line = String::new();
    match tokio::time::timeout(Duration::from_secs(10), reader.read_line(&mut line)).await {
        Ok(Ok(0)) => {
            let err = stderr_buf.lock().await.clone();
            panic!("cx mcp stdio closed stdout unexpectedly; stderr:\n{err}");
        }
        Ok(Ok(_)) => serde_json::from_str(line.trim()).unwrap_or_else(|e| {
            panic!("invalid JSON-RPC line `{}`: {e}", line.trim());
        }),
        Ok(Err(e)) => panic!("error reading stdio stdout: {e}"),
        Err(_) => {
            let err = stderr_buf.lock().await.clone();
            panic!("timed out reading JSON-RPC line from cx mcp stdio; stderr:\n{err}");
        }
    }
}

fn ensure_no_secrets(text: &str, context: &str) {
    for secret in [REAL_OPS_SECRET, REAL_KEYED_SECRET] {
        assert!(
            !text.contains(secret),
            "{context} leaked real upstream secret!"
        );
    }
    assert!(
        !text.contains("cx_mcp_"),
        "{context} contained a virtual key!"
    );
}

fn collect_all_files(root: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            collect_all_files(&p, out);
        } else {
            out.push(p);
        }
    }
}

fn assert_zero_local_mcp_config_files(env: &IsolatedEnv) {
    let mut files = Vec::new();
    collect_all_files(&env.home, &mut files);
    collect_all_files(&env.xdg_config, &mut files);
    collect_all_files(&env.xdg_data, &mut files);
    for f in files {
        let name = f.file_name().and_then(|s| s.to_str()).unwrap_or("");
        assert!(
            !matches!(
                name,
                "mcpx.toml" | ".claude.json" | ".mcp.json" | "opencode.json"
            ),
            "unexpected local MCP config file materialized on disk: {}",
            f.display()
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mcp_server_stored_zero_file_live_mcpx_and_stdio_e2e() {
    let gw = Arc::new(GatewayState::new());
    let (gw_addr, gw_ca_pem) =
        start_shared_host_mcp_gateway("gateway.mcp.example.com", Arc::clone(&gw)).await;

    let tmp_dir = std::env::temp_dir().join(format!("cx-mcp-e2e-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_dir);
    let env = Arc::new(IsolatedEnv {
        home: tmp_dir.join("home"),
        xdg_config: tmp_dir.join("xdg-config"),
        xdg_data: tmp_dir.join("xdg-data"),
        xdg_runtime: tmp_dir.join("xdg-runtime"),
    });
    fs::create_dir_all(&env.home).unwrap();
    fs::create_dir_all(&env.xdg_config).unwrap();
    fs::create_dir_all(&env.xdg_data).unwrap();
    fs::create_dir_all(&env.xdg_runtime).unwrap();

    let (quic_cert_pem, quic_key_pem) =
        EphemeralCa::generate_dev_server_cert(&["localhost", "127.0.0.1"]).unwrap();
    let quic_cert_path = tmp_dir.join("quic-cert.pem");
    let quic_key_path = tmp_dir.join("quic-key.pem");
    fs::write(&quic_cert_path, &quic_cert_pem).unwrap();
    fs::write(&quic_key_path, &quic_key_pem).unwrap();

    let mut upstream_overrides = BTreeMap::new();
    upstream_overrides.insert("gateway.mcp.example.com".into(), gw_addr.to_string());

    let (cipher, master_b64) = EnvelopeCipher::generate_random();

    let profile = ProfileSpec {
        name: "dev".into(),
        description: "First-class server-stored MCP E2E profile".into(),
        allowed_groups: vec!["eng".into()],
        allowed_users: vec![],
        deny_hosts: vec![],
        fallback: DefaultRouteAction::ClientPassthrough,
        platforms: vec![],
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
            session_ttl_secs: 3,
            master_key_env: "UNUSED".into(),
            master_key_inline: Some(master_b64),
            upstream_overrides,
            extra_upstream_ca_pem: Some(gw_ca_pem),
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
            token: Some(ADMIN_TOKEN.into()),
            token_env: None,
        }],
    };

    let store: Arc<dyn ServerStore> = Arc::new(MemoryStore::new(Some(cipher)));
    store
        .create_profile(&profile, "rev-1", "alice@example.com")
        .await
        .unwrap();

    let running = start_server_with_store(server_cfg, store).await.unwrap();
    let http_base = format!("http://{}", running.http_addr);
    let ca_str = quic_cert_path.display().to_string();

    tokio::task::spawn_blocking({
        let env_ref = Arc::clone(&env);
        let http_base = http_base.clone();
        let ext_bin = tmp_dir.join("ext-bin");
        move || {
            run_cx(
                &env_ref,
                &[
                    "login",
                    "--server",
                    &http_base,
                    "--token",
                    ADMIN_TOKEN,
                    "--quic-ca",
                    &ca_str,
                    "--default-profile",
                    "dev",
                ],
            );

            // 1. Add two MCP servers sharing the same host across distinct paths & auth modes
            run_cx_with_stdin(
                &env_ref,
                &[
                    "mcp",
                    "add",
                    "ops-mcp",
                    "--url",
                    "https://gateway.mcp.example.com/ops/mcp",
                    "--auth-mode",
                    "bearer",
                    "--preset",
                    "readonly",
                    "--secret-value-stdin",
                ],
                Some(REAL_OPS_SECRET),
                &[],
            );
            run_cx(
                &env_ref,
                &[
                    "mcp",
                    "rule",
                    "add",
                    "ops-mcp",
                    "--effect",
                    "deny",
                    "--mcp-methods",
                    "tools/call",
                    "--mcp-tools",
                    "delete_*",
                ],
            );

            run_cx_with_stdin(
                &env_ref,
                &[
                    "mcp",
                    "add",
                    "keyed-mcp",
                    "--url",
                    "https://gateway.mcp.example.com/keyed/mcp",
                    "--auth-mode",
                    "header",
                    "--auth-header",
                    "X-API-Key",
                    "--preset",
                    "readonly",
                    "--secret-value-env",
                    "TEST_KEYED_SECRET",
                ],
                None,
                &[("TEST_KEYED_SECRET", REAL_KEYED_SECRET)],
            );

            // 2. Verify list, show, simulate, and per-server stdout configs
            let list_out = run_cx(&env_ref, &["mcp", "list", "--json"]);
            ensure_no_secrets(&list_out, "cx mcp list --json");
            let listed: Value = serde_json::from_str(&list_out).unwrap();
            let servers = listed.as_array().expect("mcp list JSON array");
            assert_eq!(servers.len(), 2);
            let ids: BTreeSet<&str> = servers
                .iter()
                .map(|s| s["id"].as_str().unwrap())
                .collect();
            assert_eq!(ids, BTreeSet::from(["ops-mcp", "keyed-mcp"]));

            let show_out = run_cx(&env_ref, &["mcp", "show", "ops-mcp", "--json"]);
            ensure_no_secrets(&show_out, "cx mcp show ops-mcp");
            let shown: Value = serde_json::from_str(&show_out).unwrap();
            assert_eq!(shown["host"], "gateway.mcp.example.com");
            assert_eq!(shown["path"], "/ops/mcp");

            let sim_deny: Value = serde_json::from_str(&run_cx(
                &env_ref,
                &[
                    "mcp",
                    "simulate",
                    "ops-mcp",
                    "--mcp-method",
                    "tools/call",
                    "--mcp-tool",
                    "delete_cluster",
                    "--json",
                ],
            ))
            .unwrap();
            assert_eq!(sim_deny["decision"], "deny");

            let claude_out = run_cx(&env_ref, &["mcp", "config", "claude"]);
            let claude_json: Value = serde_json::from_str(&claude_out).unwrap();
            assert!(claude_json["mcpServers"].get("cx").is_none());
            assert_eq!(
                claude_json["mcpServers"]["ops-mcp"]["args"],
                json!(["mcp", "stdio", "ops-mcp"])
            );
            assert_eq!(
                claude_json["mcpServers"]["keyed-mcp"]["args"],
                json!(["mcp", "stdio", "keyed-mcp"])
            );

            let codex_out = run_cx(&env_ref, &["mcp", "config", "codex", "ops-mcp", "-p", "dev"]);
            assert!(codex_out.contains("[mcp_servers.ops-mcp]"));
            assert!(codex_out.contains("args = [\"mcp\", \"stdio\", \"ops-mcp\", \"--profile\", \"dev\"]"));

            let cove_out = run_cx(&env_ref, &["mcp", "config", "cove", "keyed-mcp"]);
            let cove_json: Value = serde_json::from_str(&cove_out).unwrap();
            assert_eq!(
                cove_json["mcp"]["keyed-mcp"]["command"],
                json!(["cx", "mcp", "stdio", "keyed-mcp"])
            );

            // 3. Direct live CLI tools & calls over QUIC across Bearer and Header auth modes
            let ops_tools_out = run_cx(&env_ref, &["mcp", "tools", "ops-mcp", "--json"]);
            ensure_no_secrets(&ops_tools_out, "cx mcp tools ops-mcp");
            let ops_tools: Value = serde_json::from_str(&ops_tools_out).unwrap();
            assert_eq!(ops_tools.as_array().unwrap().len(), 2);

            let ops_call_out = run_cx(&env_ref, &["mcp", "call", "ops-mcp", "get_status", "--json"]);
            ensure_no_secrets(&ops_call_out, "cx mcp call ops-mcp get_status");
            assert!(ops_call_out.contains("cluster=healthy leaked=[REDACTED]"));

            let keyed_call_out = run_cx(
                &env_ref,
                &["mcp", "call", "keyed-mcp", "get_doc", "topic=network", "--json"],
            );
            ensure_no_secrets(&keyed_call_out, "cx mcp call keyed-mcp get_doc");
            assert!(keyed_call_out.contains("doc: server-stored keyed topic=network"));

            // 4. Activated shell `mcpx` shim: live queries, dynamic MCP addition, and external mcpx forwarding
            fs::create_dir_all(&ext_bin).unwrap();
            let mock_ext_mcpx = ext_bin.join("mcpx");
            fs::write(
                &mock_ext_mcpx,
                "#!/bin/sh\nprintf 'EXT_MCPX:%s\\n' \"$*\"\n",
            )
            .unwrap();
            fs::set_permissions(&mock_ext_mcpx, fs::Permissions::from_mode(0o755)).unwrap();

            let bash_script = format!(
                r#"
set -euo pipefail
trap '"{cx}" daemon stop --all >/dev/null 2>&1 || true' EXIT

eval "$("{cx}" activate bash)"
test -n "${{CX_MCP_DAEMON_ENDPOINT:-}}"
test -x "$CX_ACTIVE_SHIM_DIR/mcpx"

# A. Initial live list, tools, and shorthand tool call (native fallback without external mcpx)
LIST1=$(mcpx --output json servers list)
echo "$LIST1" | /usr/bin/python3 -c '
import json, sys
d = json.load(sys.stdin)
names = sorted(x["name"] for x in d)
assert names == ["keyed-mcp", "ops-mcp"], d
assert all(x["transport"] == "streamable-http" for x in d), d
'

TOOLS1=$(mcpx tools ops-mcp --output json)
echo "$TOOLS1" | /usr/bin/python3 -c '
import json, sys
t = json.load(sys.stdin)
names = sorted(x["name"] for x in t)
assert names == ["delete_cluster", "get_status"], t
'

CALL1=$(mcpx ops-mcp get_status)
echo "$CALL1" | grep -Fq "cluster=healthy leaked=[REDACTED]"

# B. Dynamically add a 3rd shared-host MCP (`--auth-mode none`) while daemon is already running!
"{cx}" mcp add public-mcp --url https://gateway.mcp.example.com/public/mcp --auth-mode none --preset readonly >/dev/null

LIST2=$(mcpx --output json servers list)
echo "$LIST2" | /usr/bin/python3 -c '
import json, sys
d = json.load(sys.stdin)
names = sorted(x["name"] for x in d)
assert names == ["keyed-mcp", "ops-mcp", "public-mcp"], d
'

PING_OUT=$(mcpx call public-mcp get_ping)
echo "$PING_OUT" | grep -Fq "pong: public none auth"

# C. When an external `mcpx` binary exists on PATH after shim dir, shim delegates with --url <daemon>/ops-mcp
OLD_PATH="$PATH"
export PATH="$CX_ACTIVE_SHIM_DIR:{ext}:/usr/bin:/bin"
DELEGATED=$(mcpx tools ops-mcp --output json)
export PATH="$OLD_PATH"
echo "$DELEGATED" | grep -Fq "EXT_MCPX:--url $CX_MCP_DAEMON_ENDPOINT/ops-mcp tools --output json"

cx_deactivate
"{cx}" daemon stop --all
"#,
                cx = env!("CARGO_BIN_EXE_cx"),
                ext = ext_bin.display(),
            );
            let mut bash_cmd = StdCommand::new("/bin/bash");
            bash_cmd.args(["-c", &bash_script]);
            env_ref.apply_std(&mut bash_cmd);
            let bash_out = bash_cmd.output().expect("bash failed");
            let b_stdout = String::from_utf8_lossy(&bash_out.stdout);
            let b_stderr = String::from_utf8_lossy(&bash_out.stderr);
            assert!(
                bash_out.status.success(),
                "activated mcpx shim bash script failed:\nstdout:\n{b_stdout}\nstderr:\n{b_stderr}"
            );
            ensure_no_secrets(&b_stdout, "bash mcpx shim stdout");
            ensure_no_secrets(&b_stderr, "bash mcpx shim stderr");

            // Assert ZERO local mcpx.toml / IDE MCP files anywhere in isolated dirs
            assert_zero_local_mcp_config_files(&env_ref);
        }
    })
    .await
    .unwrap();

    // 5. Long-lived `cx mcp stdio ops-mcp` bridge across 3s QUIC TTL + SSE scrubbing + -32003 deny + DELETE on EOF
    let mut stdio_cmd = tokio::process::Command::new(env!("CARGO_BIN_EXE_cx"));
    stdio_cmd
        .args(["mcp", "stdio", "ops-mcp"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    env.apply_tokio(&mut stdio_cmd);
    let mut child = stdio_cmd.spawn().expect("spawn cx mcp stdio ops-mcp");
    let mut child_stdin = child.stdin.take().unwrap();
    let child_stdout = child.stdout.take().unwrap();
    let child_stderr = child.stderr.take().unwrap();

    let stderr_buf = Arc::new(Mutex::new(String::new()));
    let stderr_buf_bg = Arc::clone(&stderr_buf);
    tokio::spawn(async move {
        let mut r = BufReader::new(child_stderr);
        let mut s = String::new();
        while let Ok(n) = r.read_line(&mut s).await {
            if n == 0 {
                break;
            }
            stderr_buf_bg.lock().await.push_str(&s);
            s.clear();
        }
    });
    let mut rpc_out = BufReader::new(child_stdout);

    // Initialize + initialized
    write_rpc_line(
        &mut child_stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": { "name": "e2e-stdio", "version": "0.1.0" }
            }
        }),
    )
    .await;
    let init_resp = read_rpc_line(&mut rpc_out, &stderr_buf).await;
    assert_eq!(init_resp["id"], 1);
    assert_eq!(init_resp["result"]["protocolVersion"], "2025-03-26");
    ensure_no_secrets(&init_resp.to_string(), "stdio initialize");

    write_rpc_line(
        &mut child_stdin,
        &json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
    )
    .await;

    // Unprefixed `tools/list` on single-server bridge (`get_status`, NOT `ops-mcp__get_status`)
    write_rpc_line(
        &mut child_stdin,
        &json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} }),
    )
    .await;
    let list_resp = read_rpc_line(&mut rpc_out, &stderr_buf).await;
    assert_eq!(list_resp["id"], 2);
    let tool_names: BTreeSet<&str> = list_resp["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(tool_names, BTreeSet::from(["get_status", "delete_cluster"]));

    // SSE tool call + secret scrubbing
    write_rpc_line(
        &mut child_stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": { "name": "get_status", "arguments": {} }
        }),
    )
    .await;
    let sse_notif = read_rpc_line(&mut rpc_out, &stderr_buf).await;
    assert_eq!(sse_notif["method"], "notifications/message");
    let sse_res = read_rpc_line(&mut rpc_out, &stderr_buf).await;
    assert_eq!(sse_res["id"], 3);
    let txt = sse_res["result"]["content"][0]["text"].as_str().unwrap();
    assert!(txt.contains("cluster=healthy leaked=[REDACTED]"), "got: {txt}");
    ensure_no_secrets(txt, "stdio SSE tool response");

    // Policy deny -> JSON-RPC -32003
    write_rpc_line(
        &mut child_stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": { "name": "delete_cluster", "arguments": {} }
        }),
    )
    .await;
    let deny_resp = read_rpc_line(&mut rpc_out, &stderr_buf).await;
    assert_eq!(deny_resp["id"], 4);
    assert_eq!(deny_resp["error"]["code"], -32003);
    assert_eq!(gw.delete_cluster_hits.load(Ordering::SeqCst), 0);

    // Sleep past 3s QUIC TTL and confirm session renewal seamlessly keeps working
    tokio::time::sleep(Duration::from_millis(3600)).await;
    write_rpc_line(
        &mut child_stdin,
        &json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": { "name": "get_status", "arguments": {} }
        }),
    )
    .await;
    let notif2 = read_rpc_line(&mut rpc_out, &stderr_buf).await;
    assert_eq!(notif2["method"], "notifications/message");
    let res2 = read_rpc_line(&mut rpc_out, &stderr_buf).await;
    assert_eq!(res2["id"], 5);
    assert!(
        res2["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("cluster=healthy")
    );

    drop(child_stdin);
    let exit_status = tokio::time::timeout(Duration::from_secs(10), child.wait())
        .await
        .expect("timed out waiting for cx mcp stdio exit")
        .unwrap();
    assert!(exit_status.success());

    // Upstream security invariants
    assert_eq!(gw.bad_auth.load(Ordering::SeqCst), 0);
    assert_eq!(gw.vk_leak.load(Ordering::SeqCst), 0);
    assert_eq!(gw.public_auth_leak.load(Ordering::SeqCst), 0);
    assert!(gw.delete_calls.load(Ordering::SeqCst) >= 1);
    assert!(gw.ops_status_hits.load(Ordering::SeqCst) >= 4);
    assert!(gw.keyed_doc_hits.load(Ordering::SeqCst) >= 1);
    assert!(gw.public_ping_hits.load(Ordering::SeqCst) >= 1);

    // 6. Audit logs verify MCP method/tool/deny attribution
    let audit_out = tokio::task::spawn_blocking({
        let env_ref = Arc::clone(&env);
        move || run_cx(&env_ref, &["audit", "list", "-p", "dev", "--limit", "50", "--json"])
    })
    .await
    .unwrap();
    ensure_no_secrets(&audit_out, "cx audit list");
    let events: Vec<Value> = serde_json::from_str(&audit_out).unwrap();
    assert!(events.iter().any(|e| {
        e["platform_id"] == "ops-mcp"
            && e["mcp_method"] == "tools/call"
            && e["mcp_tool"] == "delete_cluster"
            && e["decision"] == "deny"
    }));
    assert!(events.iter().any(|e| {
        e["platform_id"] == "keyed-mcp"
            && e["mcp_method"] == "tools/call"
            && e["mcp_tool"] == "get_doc"
            && e["decision"] == "allow"
    }));
    assert!(events.iter().any(|e| {
        e["platform_id"] == "public-mcp"
            && e["mcp_method"] == "tools/call"
            && e["mcp_tool"] == "get_ping"
            && e["decision"] == "allow"
    }));

    assert_zero_local_mcp_config_files(&env);
    drop(running);
    let _ = fs::remove_dir_all(&tmp_dir);
}
