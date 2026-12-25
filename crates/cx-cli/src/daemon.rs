use std::collections::BTreeMap;
use std::convert::Infallible;
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::net::SocketAddr;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, bail};
use bytes::Bytes;
use cx_crypto::{EphemeralCa, generate_random_token, hash_secret_hex};
use cx_plugin::parse_mcp_endpoint_url;
use cx_protocol::{
    ClientLaunchSpec, ClientMcpServerSpec, ConnectMeta, CreateSessionRequest,
    CreateSessionResponse, RequestMeta, ResponseMeta, RouteDecision, RoutingPolicy, read_frame,
};
use cx_tunnel::{QuicClientTlsOptions, QuicTuning, QuicTunnelClient};
use http::{HeaderName, HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Frame, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto as hyper_auto;
use serde::{Deserialize, Serialize};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex as AsyncMutex, mpsc};
use tokio_rustls::TlsAcceptor;
use tracing::{debug, info, warn};
use uuid::Uuid;

use crate::cli::ShellArg;
use crate::client_env::{
    FlockGuard, sync_client_files, verify_private_owned_dir, write_client_shims,
    write_daemon_mcpx_shim, write_private_file_atomic, write_python_sitecustomize,
};
use crate::commands::{
    ClientCredentials, format_table, format_unix_ts, send_authed_control_request,
};
use crate::console_api::{
    McpServerOverview, build_direct_http_client, ensure_ok, extract_url_host, print_json,
    validate_id_segment,
};
use crate::proxy_fallback::{
    build_proxy_basic_auth, check_proxy_basic_auth, parse_host_port, proxy_auth_required_response,
};
use crate::router::{
    error_response, forward_meta_over_tunnel, read_l7_response, translate_virtual_key_headers,
    translate_virtual_key_query,
};
use crate::runner::{
    CONFLICTING_AWS_ENV_VARS, format_quic_connect_error, resolve_socket_addr, shell_single_quote,
};

const CA_BUNDLE_ENV_VARS: &[&str] = &[
    "SSL_CERT_FILE",
    "CURL_CA_BUNDLE",
    "GIT_SSL_CAINFO",
    "REQUESTS_CA_BUNDLE",
    "PIP_CERT",
    "AWS_CA_BUNDLE",
    "CARGO_HTTP_CAINFO",
    "DENO_CERT",
];

const PROXY_ENV_VARS: &[&str] = &[
    "HTTPS_PROXY",
    "https_proxy",
    "HTTP_PROXY",
    "http_proxy",
    "ALL_PROXY",
    "all_proxy",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonStateFile {
    pub pid: u32,
    pub server_url: String,
    pub profile: String,
    pub proxy_addr: String,
    pub proxy_nonce: String,
    #[serde(default)]
    pub mcp_nonce: String,
    pub ca_bundle_path: PathBuf,
    pub ca_extra_path: PathBuf,
    pub started_at: i64,
    pub initial_session_id: String,
    pub client: ClientLaunchSpec,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shim_bin_dir: Option<PathBuf>,
}

type DaemonBody = BoxBody<Bytes, Infallible>;

fn box_full_response(resp: Response<Full<Bytes>>) -> Response<DaemonBody> {
    resp.map(|b| b.boxed())
}

struct ChannelBody {
    rx: mpsc::Receiver<Bytes>,
}

impl Body for ChannelBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(chunk)) => Poll::Ready(Some(Ok(Frame::data(chunk)))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonHealthResponse {
    pub ok: bool,
    pub pid: u32,
    pub server_url: String,
    pub profile: String,
    pub proxy_addr: String,
    pub started_at: i64,
    pub session_id: String,
    pub expires_at: i64,
    pub renewals: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct DaemonStatusEntry {
    pub profile: String,
    pub server_url: String,
    pub running: bool,
    pub active: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxy_addr: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub started_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub renewals: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub log_path: Option<PathBuf>,
}

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn runtime_daemons_base_dir() -> anyhow::Result<PathBuf> {
    let root = std::env::var_os("XDG_RUNTIME_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(format!("/tmp/cx-{}", nix::unistd::getuid())));
    let cx_dir = root.join("cx");
    verify_private_owned_dir(&cx_dir)?;
    let daemons_dir = cx_dir.join("daemons");
    verify_private_owned_dir(&daemons_dir)?;
    Ok(daemons_dir)
}

pub fn daemon_dir_for(server_url: &str, profile: &str) -> anyhow::Result<PathBuf> {
    let base = runtime_daemons_base_dir()?;
    let safe_profile: String = profile
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .take(32)
        .collect();
    let safe_profile = if safe_profile.is_empty() {
        "profile"
    } else {
        safe_profile.as_str()
    };
    let hash = hash_secret_hex(&format!("{server_url}\0{profile}"));
    let dir = base.join(format!("{safe_profile}-{}", &hash[..12]));
    verify_private_owned_dir(&dir)?;
    Ok(dir)
}

pub fn build_vk_translation_map(
    initial: &ClientLaunchSpec,
    current: &ClientLaunchSpec,
) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for (env_key, init_vk) in &initial.env_inject {
        if !init_vk.is_empty()
            && let Some(curr_vk) = current.env_inject.get(env_key)
            && !curr_vk.is_empty()
            && init_vk != curr_vk
        {
            map.insert(init_vk.clone(), curr_vk.clone());
        }
    }
    for init_git in &initial.git_rewrites {
        if init_git.virtual_key.is_empty() {
            continue;
        }
        if let Some(curr_git) = current
            .git_rewrites
            .iter()
            .find(|g| g.host.eq_ignore_ascii_case(&init_git.host))
            && !curr_git.virtual_key.is_empty()
            && init_git.virtual_key != curr_git.virtual_key
        {
            map.insert(init_git.virtual_key.clone(), curr_git.virtual_key.clone());
        }
    }
    for init_f in &initial.files {
        if init_f.virtual_key.is_empty() {
            continue;
        }
        if let Some(curr_f) = current.files.iter().find(|f| {
            f.root == init_f.root && f.rel_path == init_f.rel_path && f.key_path == init_f.key_path
        }) && !curr_f.virtual_key.is_empty()
            && init_f.virtual_key != curr_f.virtual_key
        {
            map.insert(init_f.virtual_key.clone(), curr_f.virtual_key.clone());
        }
    }
    for init_m in &initial.mcp_servers {
        if init_m.virtual_key.is_empty() {
            continue;
        }
        if let Some(curr_m) = current.mcp_servers.iter().find(|m| m.id == init_m.id)
            && !curr_m.virtual_key.is_empty()
            && init_m.virtual_key != curr_m.virtual_key
        {
            map.insert(init_m.virtual_key.clone(), curr_m.virtual_key.clone());
        }
    }
    map
}

pub fn compute_refresh_delay_secs(now: i64, expires_at: i64) -> u64 {
    let remaining = expires_at.saturating_sub(now);
    if remaining <= 2 {
        return 1;
    }
    let lead = if remaining <= 5 {
        1
    } else {
        (remaining / 3).clamp(2, 300)
    };
    remaining.saturating_sub(lead).max(1) as u64
}

async fn create_session_direct(
    http: &reqwest::Client,
    creds: &tokio::sync::RwLock<ClientCredentials>,
    profile: &str,
) -> anyhow::Result<CreateSessionResponse> {
    let server_url = creds.read().await.server_url.clone();
    let resp = send_authed_control_request(http, creds, |h, base, tok| {
        h.post(format!("{base}/v1/sessions"))
            .bearer_auth(tok)
            .json(&CreateSessionRequest {
                profile: profile.to_string(),
            })
    })
    .await?;
    ensure_ok(
        resp,
        &format!("create cx session for profile `{profile}`"),
        &server_url,
        Some("run `cx profile list` to inspect accessible profiles"),
    )
    .await?
    .json()
    .await
    .map_err(Into::into)
}

async fn connect_tunnel_for_session(
    session: &CreateSessionResponse,
    quic_ca_pem: Option<String>,
    connect_timeout: Duration,
) -> anyhow::Result<QuicTunnelClient> {
    let has_custom_ca = quic_ca_pem.is_some();
    let quic_addr = tokio::time::timeout(connect_timeout, resolve_socket_addr(&session.quic_endpoint))
        .await
        .map_err(|_| {
            anyhow::anyhow!(
                "timed out resolving QUIC endpoint `{}`",
                session.quic_endpoint
            )
        })??;

    let tls_opts = QuicClientTlsOptions {
        extra_ca_pem: quic_ca_pem,
    };
    let tuning = QuicTuning::default();
    let connect_fut = QuicTunnelClient::connect(
        quic_addr,
        &session.quic_server_name,
        &session.session_token,
        &tls_opts,
        &tuning,
    );

    tokio::time::timeout(connect_timeout, connect_fut)
        .await
        .map_err(|_| anyhow::anyhow!("QUIC connect timed out after {}s", connect_timeout.as_secs()))?
        .map_err(|e| {
            format_quic_connect_error(
                &session.quic_endpoint,
                &session.quic_server_name,
                has_custom_ca,
                &e.into(),
            )
        })
}

async fn revoke_session_best_effort(
    http: &reqwest::Client,
    creds: &ClientCredentials,
    session_id: &str,
) {
    let url = format!("{}/v1/sessions/{session_id}", creds.server_url);
    let _ = tokio::time::timeout(
        Duration::from_secs(2),
        http.delete(url).bearer_auth(&creds.access_token).send(),
    )
    .await;
}

#[derive(Clone)]
struct ActiveDaemonSession {
    session_id: String,
    expires_at: i64,
    policy: RoutingPolicy,
    tunnel: QuicTunnelClient,
    vk_map: BTreeMap<String, String>,
    mcp_servers: Vec<ClientMcpServerSpec>,
    mcp_fingerprint: Option<String>,
}

pub struct DaemonSessionManager {
    http: reqwest::Client,
    server_url: String,
    creds: tokio::sync::RwLock<ClientCredentials>,
    profile: String,
    quic_ca_pem: Option<String>,
    connect_timeout: Duration,
    ca: Arc<EphemeralCa>,
    initial_client: ClientLaunchSpec,
    active: RwLock<Arc<ActiveDaemonSession>>,
    refresh_mutex: AsyncMutex<()>,
    renewals: AtomicU64,
    proxy_addr: SocketAddr,
    mcp_nonce: String,
    started_at: i64,
}

impl DaemonSessionManager {
    pub fn ca(&self) -> &Arc<EphemeralCa> {
        &self.ca
    }

    pub fn profile(&self) -> &str {
        &self.profile
    }

    fn current(&self) -> Arc<ActiveDaemonSession> {
        Arc::clone(&self.active.read().expect("daemon session lock poisoned"))
    }

    async fn fresh_snapshot(&self) -> Arc<ActiveDaemonSession> {
        let snap = self.current();
        if now_unix_secs() >= snap.expires_at.saturating_sub(2)
            && let Ok(refreshed) = self.refresh_if_stale(&snap.session_id).await
        {
            return refreshed;
        }
        snap
    }

    async fn refresh_with_fingerprint(
        &self,
        expected_old_sid: &str,
        mcp_fingerprint: Option<String>,
    ) -> anyhow::Result<Arc<ActiveDaemonSession>> {
        let _guard = self.refresh_mutex.lock().await;
        let current = self.current();
        if current.session_id != expected_old_sid {
            if mcp_fingerprint.is_some()
                && current.mcp_fingerprint.as_deref() != mcp_fingerprint.as_deref()
            {
                // Still proceed to refresh so newly added MCP servers get fresh virtual keys.
            } else {
                return Ok(current);
            }
        }

        let new_session = create_session_direct(&self.http, &self.creds, &self.profile).await?;
        let new_tunnel = connect_tunnel_for_session(
            &new_session,
            self.quic_ca_pem.clone(),
            self.connect_timeout,
        )
        .await?;
        let vk_map = build_vk_translation_map(&self.initial_client, &new_session.client);

        let next = Arc::new(ActiveDaemonSession {
            session_id: new_session.session_id,
            expires_at: new_session.expires_at,
            policy: new_session.routing,
            tunnel: new_tunnel,
            vk_map,
            mcp_servers: new_session.client.mcp_servers,
            mcp_fingerprint,
        });

        let old_tunnel = {
            let mut w = self.active.write().expect("daemon session lock poisoned");
            let prev = Arc::clone(&w);
            *w = Arc::clone(&next);
            prev.tunnel.clone()
        };
        let old_sid = current.session_id.clone();
        self.renewals.fetch_add(1, Ordering::Relaxed);

        let http = self.http.clone();
        let creds = self.creds.read().await.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(30)).await;
            old_tunnel.close();
            revoke_session_best_effort(&http, &creds, &old_sid).await;
        });

        info!(
            profile = %self.profile,
            new_session_id = %next.session_id,
            "renewed cx daemon session"
        );
        Ok(next)
    }

    async fn refresh_if_stale(
        &self,
        expected_old_sid: &str,
    ) -> anyhow::Result<Arc<ActiveDaemonSession>> {
        self.refresh_with_fingerprint(expected_old_sid, None).await
    }

    pub fn health_response(&self) -> DaemonHealthResponse {
        let snap = self.current();
        DaemonHealthResponse {
            ok: true,
            pid: std::process::id(),
            server_url: self.server_url.clone(),
            profile: self.profile.clone(),
            proxy_addr: self.proxy_addr.to_string(),
            started_at: self.started_at,
            session_id: snap.session_id.clone(),
            expires_at: snap.expires_at,
            renewals: self.renewals.load(Ordering::Relaxed),
        }
    }
}

pub fn load_quic_ca_pem(creds: &ClientCredentials) -> anyhow::Result<Option<String>> {
    match creds.quic_ca_path.as_ref() {
        Some(path) => {
            let pem = fs::read_to_string(path).with_context(|| {
                format!(
                    "failed to read configured --quic-ca file `{}`",
                    path.display()
                )
            })?;
            Ok(Some(pem))
        }
        None => Ok(None),
    }
}

fn redirect_stdout_to_devnull() {
    if let Ok(devnull) = OpenOptions::new().write(true).open("/dev/null") {
        let _ = unsafe { libc::dup2(devnull.as_raw_fd(), libc::STDOUT_FILENO) };
    }
}

/// Start a bound daemon proxy without detached stdio/stdout-fd tricks (reusable in E2E tests).
pub async fn start_daemon_proxy_with_creds(
    dir: &Path,
    creds: ClientCredentials,
    profile: String,
    connect_timeout: Duration,
) -> anyhow::Result<(Arc<DaemonSessionManager>, DaemonStateFile, tokio::sync::watch::Sender<bool>)> {
    verify_private_owned_dir(dir)?;
    let http = build_direct_http_client(connect_timeout, Duration::from_secs(30));
    let server_url = creds.server_url.clone();
    let quic_ca_pem = load_quic_ca_pem(&creds)?;
    let creds_lock = tokio::sync::RwLock::new(creds);
    let session = create_session_direct(&http, &creds_lock, &profile).await?;
    let tunnel = connect_tunnel_for_session(&session, quic_ca_pem.clone(), connect_timeout).await?;

    let ca = Arc::new(EphemeralCa::generate()?);
    let ca_bundle_path = dir.join("ca-bundle.pem");
    let ca_extra_path = dir.join("ca-extra.pem");
    write_private_file_atomic(&ca_bundle_path, ca.build_merged_system_ca_bundle().as_bytes())?;
    write_private_file_atomic(&ca_extra_path, ca.ca_pem().as_bytes())?;
    if let Err(e) = write_python_sitecustomize(&dir.join("python")) {
        warn!(error = %e, "failed to write runtime Python sitecustomize hook");
    }

    if let Err(e) = sync_client_files(&session.client.files) {
        warn!(error = %e, "failed to sync client credential files");
    }
    let bin_dir = dir.join("bin");
    if let Err(e) = write_client_shims(&bin_dir, &session.client) {
        warn!(error = %e, "failed to write client shims");
    }
    write_daemon_mcpx_shim(&bin_dir)?;
    let shim_bin_dir = Some(bin_dir);

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let proxy_addr = listener.local_addr()?;
    let proxy_nonce = generate_random_token("", 24);
    let mcp_nonce = generate_random_token("", 24);
    let expected_auth = build_proxy_basic_auth(&proxy_nonce);
    let started_at = now_unix_secs();

    let active_session = Arc::new(ActiveDaemonSession {
        session_id: session.session_id.clone(),
        expires_at: session.expires_at,
        policy: session.routing.clone(),
        tunnel,
        vk_map: BTreeMap::new(),
        mcp_servers: session.client.mcp_servers.clone(),
        mcp_fingerprint: None,
    });

    let mgr = Arc::new(DaemonSessionManager {
        http,
        server_url: server_url.clone(),
        creds: creds_lock,
        profile: profile.clone(),
        quic_ca_pem,
        connect_timeout,
        ca,
        initial_client: session.client.clone(),
        active: RwLock::new(active_session),
        refresh_mutex: AsyncMutex::new(()),
        renewals: AtomicU64::new(0),
        proxy_addr,
        mcp_nonce: mcp_nonce.clone(),
        started_at,
    });

    let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);

    // Accept HTTP / HTTPS CONNECT requests
    let accept_mgr = Arc::clone(&mgr);
    let auth_clone = expected_auth.clone();
    let mut accept_shutdown = shutdown_tx.subscribe();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = accept_shutdown.changed() => {
                    if *accept_shutdown.borrow() {
                        break;
                    }
                }
                res = listener.accept() => {
                    let Ok((stream, _)) = res else {
                        break;
                    };
                    let conn_mgr = Arc::clone(&accept_mgr);
                    let expected = auth_clone.clone();
                    tokio::spawn(async move {
                        let io = TokioIo::new(stream);
                        let svc = service_fn(move |req: Request<Incoming>| {
                            let m = Arc::clone(&conn_mgr);
                            let auth = expected.clone();
                            async move {
                                Ok::<_, std::convert::Infallible>(
                                    handle_daemon_proxy_request(req, m, &auth).await,
                                )
                            }
                        });
                        if let Err(e) = http1::Builder::new()
                            .preserve_header_case(true)
                            .serve_connection(io, svc)
                            .with_upgrades()
                            .await
                        {
                            debug!(error = %e, "daemon proxy connection closed");
                        }
                    });
                }
            }
        }
    });

    // Proactive background session renewal task
    let renew_mgr = Arc::clone(&mgr);
    tokio::spawn(async move {
        loop {
            let snap = renew_mgr.current();
            let delay = compute_refresh_delay_secs(now_unix_secs(), snap.expires_at);
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(delay)) => {
                    let curr = renew_mgr.current();
                    if let Err(e) = renew_mgr.refresh_if_stale(&curr.session_id).await {
                        warn!(error = %e, "background cx daemon session renewal failed; retrying in 5s");
                        tokio::select! {
                            _ = tokio::time::sleep(Duration::from_secs(5)) => {}
                            _ = shutdown_rx.changed() => {
                                if *shutdown_rx.borrow() {
                                    break;
                                }
                            }
                        }
                    }
                }
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
            }
        }
    });

    let state = DaemonStateFile {
        pid: std::process::id(),
        server_url,
        profile,
        proxy_addr: proxy_addr.to_string(),
        proxy_nonce,
        mcp_nonce,
        ca_bundle_path,
        ca_extra_path,
        started_at,
        initial_session_id: session.session_id,
        client: session.client,
        shim_bin_dir,
    };
    let state_path = dir.join("state.json");
    write_private_file_atomic(&state_path, &serde_json::to_vec_pretty(&state)?)?;

    Ok((mgr, state, shutdown_tx))
}

fn json_error_body(status: StatusCode, code: &str, message: &str) -> Response<DaemonBody> {
    let body = serde_json::json!({
        "error": code,
        "message": message,
    });
    Response::builder()
        .status(status)
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(serde_json::to_vec(&body).unwrap_or_default())).boxed())
        .unwrap()
}

fn compute_mcp_overview_fingerprint(overviews: &[McpServerOverview]) -> String {
    let mut parts: Vec<String> = overviews
        .iter()
        .map(|m| {
            format!(
                "{}|{}|{}|{:?}|{:?}|{:?}|{:?}",
                m.id,
                m.enabled,
                m.url,
                m.auth_mode,
                m.effective_auth_header,
                m.effective_auth_scheme,
                m.protocol
            )
        })
        .collect();
    parts.sort();
    parts.join("\n")
}

async fn handle_daemon_mcp_request(
    req: Request<Incoming>,
    mgr: Arc<DaemonSessionManager>,
) -> Response<DaemonBody> {
    let raw_path = req.uri().path().to_string();
    let rest = raw_path.strip_prefix("/__cx_mcp/").unwrap_or("");
    let (nonce_seg, sub_path) = match rest.split_once('/') {
        Some((n, s)) => (n, Some(s.trim_end_matches('/'))),
        None => (rest, None),
    };
    if nonce_seg.is_empty() || nonce_seg != mgr.mcp_nonce {
        return json_error_body(
            StatusCode::FORBIDDEN,
            "INVALID_MCP_NONCE",
            "invalid daemon MCP capability nonce",
        );
    }

    match sub_path.filter(|s| !s.is_empty()) {
        None => {
            if req.method() != Method::GET {
                return json_error_body(
                    StatusCode::METHOD_NOT_ALLOWED,
                    "METHOD_NOT_ALLOWED",
                    "GET required to list active MCP servers",
                );
            }
            let Ok(pseg) = validate_id_segment(&mgr.profile, "profile", "cx profile list") else {
                return json_error_body(
                    StatusCode::BAD_REQUEST,
                    "INVALID_PROFILE",
                    "invalid daemon profile name",
                );
            };
            let mut snap = mgr.fresh_snapshot().await;
            let list_path = format!("/v1/console/profiles/{pseg}/mcp");
            if let Ok(resp) = send_authed_control_request(&mgr.http, &mgr.creds, |h, base, tok| {
                h.get(format!("{base}{list_path}")).bearer_auth(tok)
            })
            .await
                && resp.status().is_success()
                && let Ok(overviews) = resp.json::<Vec<McpServerOverview>>().await
            {
                let fp = compute_mcp_overview_fingerprint(&overviews);
                let missing_enabled = overviews
                    .iter()
                    .filter(|o| o.enabled)
                    .any(|o| !snap.mcp_servers.iter().any(|m| m.id == o.id && m.url == o.url));
                let stale_disabled = overviews
                    .iter()
                    .filter(|o| !o.enabled)
                    .any(|o| snap.mcp_servers.iter().any(|m| m.id == o.id));
                if (missing_enabled
                    || stale_disabled
                    || snap.mcp_fingerprint.as_deref() != Some(&fp))
                    && let Ok(refreshed) = mgr
                        .refresh_with_fingerprint(&snap.session_id, Some(fp))
                        .await
                {
                    snap = refreshed;
                }
            }
            let payload = serde_json::to_vec(&snap.mcp_servers).unwrap_or_else(|_| b"[]".to_vec());
            Response::builder()
                .status(StatusCode::OK)
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from(payload)).boxed())
                .unwrap()
        }
        Some(target_seg) => {
            if !matches!(
                *req.method(),
                Method::POST | Method::GET | Method::DELETE
            ) {
                return json_error_body(
                    StatusCode::METHOD_NOT_ALLOWED,
                    "METHOD_NOT_ALLOWED",
                    "MCP loopback endpoint accepts POST, GET, or DELETE",
                );
            }
            let server_id = target_seg
                .split('/')
                .next()
                .unwrap_or("")
                .trim()
                .to_string();
            let mut snap = mgr.fresh_snapshot().await;
            let mut found = snap.mcp_servers.iter().find(|m| m.id == server_id).cloned();
            if found.is_none()
                && let Ok(refreshed) = mgr.refresh_with_fingerprint(&snap.session_id, None).await
            {
                snap = refreshed;
                found = snap.mcp_servers.iter().find(|m| m.id == server_id).cloned();
            }
            let Some(mcp_spec) = found else {
                return json_error_body(
                    StatusCode::NOT_FOUND,
                    "UNKNOWN_MCP_SERVER",
                    &format!(
                        "MCP server '{server_id}' not found on profile '{}'",
                        mgr.profile
                    ),
                );
            };
            let Ok(parsed) = parse_mcp_endpoint_url(&mcp_spec.url, true) else {
                return json_error_body(
                    StatusCode::BAD_GATEWAY,
                    "INVALID_MCP_URL",
                    "invalid upstream MCP server URL",
                );
            };

            let method = req.method().as_str().to_string();
            let mut headers = Vec::new();
            let mut has_protocol_version = false;
            for (k, v) in req.headers() {
                let name = k.as_str();
                if name.eq_ignore_ascii_case("host")
                    || name.eq_ignore_ascii_case("connection")
                    || name.eq_ignore_ascii_case("content-length")
                    || name.eq_ignore_ascii_case("proxy-authorization")
                {
                    continue;
                }
                if mcp_spec
                    .auth_header
                    .as_deref()
                    .is_some_and(|ah| !mcp_spec.virtual_key.is_empty() && name.eq_ignore_ascii_case(ah))
                {
                    continue;
                }
                if name.eq_ignore_ascii_case("mcp-protocol-version") {
                    has_protocol_version = true;
                }
                headers.push((name.to_string(), v.as_bytes().to_vec()));
            }
            if !has_protocol_version
                && let Some(ref pv) = mcp_spec.protocol
                && !pv.trim().is_empty()
            {
                headers.push((
                    "mcp-protocol-version".to_string(),
                    pv.trim().as_bytes().to_vec(),
                ));
            }
            headers.push((
                "host".to_string(),
                if (parsed.scheme == "https" && parsed.port == 443)
                    || (parsed.scheme == "http" && parsed.port == 80)
                {
                    parsed.host.as_bytes().to_vec()
                } else {
                    format!("{}:{}", parsed.host, parsed.port).into_bytes()
                },
            ));
            let body_bytes = match req.into_body().collect().await {
                Ok(c) => c.to_bytes(),
                Err(e) => {
                    return json_error_body(
                        StatusCode::BAD_GATEWAY,
                        "READ_BODY_FAILED",
                        &format!("failed reading MCP client request body: {e}"),
                    );
                }
            };

            let mut attempted = false;
            let (resp_meta, q_recv) = loop {
                let mut iter_headers = headers.clone();
                if let Some(ref hdr_name) = mcp_spec.auth_header
                    && !mcp_spec.virtual_key.is_empty()
                {
                    let current_vk = snap
                        .mcp_servers
                        .iter()
                        .find(|m| m.id == server_id)
                        .map(|m| m.virtual_key.as_str())
                        .filter(|v| !v.is_empty())
                        .unwrap_or(&mcp_spec.virtual_key);
                    let hdr_val = match mcp_spec.auth_scheme.as_deref() {
                        Some(sc) if !sc.is_empty() => format!("{sc} {current_vk}"),
                        _ => current_vk.to_string(),
                    };
                    iter_headers.push((hdr_name.clone(), hdr_val.into_bytes()));
                }
                let meta = RequestMeta {
                    request_id: Uuid::new_v4().to_string(),
                    method: method.clone(),
                    scheme: parsed.scheme.clone(),
                    host: parsed.host.clone(),
                    port: parsed.port,
                    path_and_query: parsed.path_and_query.clone(),
                    headers: iter_headers,
                    profile_hint: Some(mgr.profile.clone()),
                };
                match snap.tunnel.open_l7_stream(&meta).await {
                    Ok((mut q_send, mut q_recv)) => {
                        if !body_bytes.is_empty()
                            && let Err(e) = q_send.write_all(&body_bytes).await
                        {
                            if !attempted
                                && let Ok(snap2) =
                                    mgr.refresh_if_stale(&snap.session_id).await
                            {
                                snap = snap2;
                                attempted = true;
                                continue;
                            }
                            return json_error_body(
                                StatusCode::BAD_GATEWAY,
                                "QUIC_WRITE_FAILED",
                                &format!("failed writing MCP request to QUIC tunnel: {e}"),
                            );
                        }
                        let _ = q_send.finish();
                        match read_frame::<_, ResponseMeta>(&mut q_recv).await {
                            Ok(rm) => break (rm, q_recv),
                            Err(e)
                                if !attempted
                                    && let Ok(snap2) =
                                        mgr.refresh_if_stale(&snap.session_id).await =>
                            {
                                snap = snap2;
                                attempted = true;
                                debug!(error = %e, "retrying daemon MCP request on renewed session");
                                continue;
                            }
                            Err(e) => {
                                return json_error_body(
                                    StatusCode::BAD_GATEWAY,
                                    "QUIC_READ_FAILED",
                                    &format!("failed reading MCP response meta: {e}"),
                                );
                            }
                        }
                    }
                    Err(first_err) if !attempted => {
                        attempted = true;
                        let Ok(snap2) = mgr.refresh_if_stale(&snap.session_id).await else {
                            return json_error_body(
                                StatusCode::BAD_GATEWAY,
                                "QUIC_STREAM_FAILED",
                                &format!("failed opening QUIC L7 stream: {first_err}"),
                            );
                        };
                        snap = snap2;
                    }
                    Err(e) => {
                        return json_error_body(
                            StatusCode::BAD_GATEWAY,
                            "QUIC_STREAM_FAILED",
                            &format!("failed opening QUIC L7 stream: {e}"),
                        );
                    }
                }
            };

            let status = StatusCode::from_u16(resp_meta.status).unwrap_or(StatusCode::BAD_GATEWAY);
            let mut builder = Response::builder().status(status);
            for (k, v) in &resp_meta.headers {
                if k.eq_ignore_ascii_case("transfer-encoding")
                    || k.eq_ignore_ascii_case("content-length")
                    || k.eq_ignore_ascii_case("connection")
                {
                    continue;
                }
                if let (Ok(hn), Ok(hv)) =
                    (HeaderName::from_bytes(k.as_bytes()), HeaderValue::from_bytes(v))
                {
                    builder = builder.header(hn, hv);
                }
            }

            let (tx, rx) = mpsc::channel::<Bytes>(32);
            tokio::spawn(async move {
                let mut q_recv = q_recv;
                let mut buf = [0u8; 16 * 1024];
                loop {
                    match q_recv.read(&mut buf).await {
                        Ok(Some(0)) => continue,
                        Ok(Some(n)) => {
                            if tx.send(Bytes::copy_from_slice(&buf[..n])).await.is_err() {
                                break;
                            }
                        }
                        Ok(None) | Err(_) => break,
                    }
                }
            });

            builder
                .body(ChannelBody { rx }.boxed())
                .unwrap_or_else(|_| {
                    json_error_body(
                        StatusCode::BAD_GATEWAY,
                        "RESPONSE_BUILD_ERROR",
                        "failed constructing HTTP MCP response",
                    )
                })
        }
    }
}

async fn handle_daemon_proxy_request(
    req: Request<Incoming>,
    mgr: Arc<DaemonSessionManager>,
    expected_auth: &str,
) -> Response<DaemonBody> {
    if req.uri().scheme().is_none()
        && req.uri().path().starts_with("/__cx_mcp/")
        && req
            .uri()
            .host()
            .is_none_or(|h| matches!(h, "127.0.0.1" | "::1" | "[::1]" | "localhost"))
    {
        return handle_daemon_mcp_request(req, mgr).await;
    }

    if !check_proxy_basic_auth(&req, expected_auth) {
        return box_full_response(proxy_auth_required_response());
    }

    if req.method() == Method::GET && req.uri().path() == "/__cx_healthz" {
        let host_is_local = req
            .uri()
            .host()
            .is_none_or(|h| matches!(h, "127.0.0.1" | "::1" | "[::1]" | "localhost"));
        if host_is_local {
            let health = mgr.health_response();
            let body = serde_json::to_vec(&health).unwrap_or_else(|_| b"{}".to_vec());
            return Response::builder()
                .status(StatusCode::OK)
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from(body)).boxed())
                .unwrap();
        }
    }

    if req.method() == Method::CONNECT {
        let authority = req.uri().authority().map(|a| a.as_str()).unwrap_or("");
        let Some((host, port)) = parse_host_port(authority, 443) else {
            return Response::builder()
                .status(StatusCode::BAD_REQUEST)
                .body(Full::new(Bytes::from("invalid CONNECT authority")).boxed())
                .unwrap();
        };

        tokio::spawn(async move {
            match hyper::upgrade::on(req).await {
                Ok(upgraded) => {
                    let io = TokioIo::new(upgraded);
                    dispatch_daemon_connect_stream(mgr, io, host, port).await;
                }
                Err(e) => warn!(error = %e, "daemon CONNECT upgrade failed"),
            }
        });

        return Response::builder()
            .status(StatusCode::OK)
            .body(Full::new(Bytes::new()).boxed())
            .unwrap();
    }

    let host = req
        .uri()
        .host()
        .map(ToString::to_string)
        .or_else(|| {
            req.headers()
                .get(http::header::HOST)
                .and_then(|v| v.to_str().ok())
                .map(|h| h.split(':').next().unwrap_or(h).to_string())
        })
        .unwrap_or_default();
    let port = req.uri().port_u16().unwrap_or(80);
    let snap = mgr.fresh_snapshot().await;
    match snap.policy.resolve(&host, port) {
        RouteDecision::Deny => {
            warn!(host = %host, port, "plain HTTP request denied by policy");
            box_full_response(error_response(
                StatusCode::FORBIDDEN,
                &format!("denied by routing policy ({host})"),
            ))
        }
        RouteDecision::Inject | RouteDecision::ServerHttpPassthrough => {
            box_full_response(forward_daemon_http(&mgr, req, "http", &host, port).await)
        }
        RouteDecision::ClientPassthrough | RouteDecision::ServerTunnel => {
            box_full_response(error_response(
                StatusCode::BAD_GATEWAY,
                "plain HTTP forwarding requires inject or server_http_passthrough policy",
            ))
        }
    }
}

async fn dispatch_daemon_connect_stream<S>(
    mgr: Arc<DaemonSessionManager>,
    mut stream: S,
    target_host: String,
    target_port: u16,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let snap = mgr.fresh_snapshot().await;
    let decision = snap.policy.resolve(&target_host, target_port);
    debug!(host = %target_host, port = target_port, ?decision, "daemon routing CONNECT");

    match decision {
        RouteDecision::Deny => {
            warn!(host = %target_host, port = target_port, "daemon blocked host by routing policy");
        }
        RouteDecision::Inject | RouteDecision::ServerHttpPassthrough => {
            let tls_cfg = match mgr.ca().server_config_for_host(&target_host) {
                Ok(c) => c,
                Err(e) => {
                    warn!(host = %target_host, error = %e, "failed generating ephemeral leaf cert");
                    return;
                }
            };
            let acceptor = TlsAcceptor::from(tls_cfg);
            let tls_stream = match acceptor.accept(stream).await {
                Ok(s) => s,
                Err(e) => {
                    debug!(host = %target_host, error = %e, "daemon MITM TLS handshake failed");
                    return;
                }
            };
            let req_mgr = Arc::clone(&mgr);
            let host = target_host.clone();
            let svc = service_fn(move |req: Request<Incoming>| {
                let m = Arc::clone(&req_mgr);
                let h = host.clone();
                async move {
                    Ok::<_, std::convert::Infallible>(
                        forward_daemon_http(&m, req, "https", &h, target_port).await,
                    )
                }
            });
            if let Err(e) = hyper_auto::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(tls_stream), svc)
                .await
            {
                debug!(host = %target_host, error = %e, "daemon MITM HTTP connection ended");
            }
        }
        RouteDecision::ServerTunnel => {
            let meta = ConnectMeta {
                host: target_host.clone(),
                port: target_port,
                profile_hint: Some(mgr.profile().to_string()),
            };
            let (mut q_send, mut q_recv) = match snap.tunnel.open_l4_stream(&meta).await {
                Ok(pair) => pair,
                Err(first_err) => {
                    let Ok(snap2) = mgr.refresh_if_stale(&snap.session_id).await else {
                        warn!(host = %target_host, error = %first_err, "daemon L4 server_tunnel failed");
                        return;
                    };
                    match snap2.tunnel.open_l4_stream(&meta).await {
                        Ok(pair) => pair,
                        Err(e) => {
                            warn!(host = %target_host, error = %e, "daemon L4 server_tunnel retry failed");
                            return;
                        }
                    }
                }
            };
            let (mut c_r, mut c_w) = tokio::io::split(stream);
            let c2s = tokio::io::copy(&mut c_r, &mut q_send);
            let s2c = tokio::io::copy(&mut q_recv, &mut c_w);
            let _ = tokio::join!(c2s, s2c);
            let _ = q_send.finish();
        }
        RouteDecision::ClientPassthrough => {
            let dial_target = format!("{target_host}:{target_port}");
            match TcpStream::connect(&dial_target).await {
                Ok(mut upstream) => {
                    let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
                }
                Err(e) => {
                    debug!(target = %dial_target, error = %e, "daemon Tier 3 direct dial failed");
                }
            }
        }
    }
}

async fn forward_daemon_http(
    mgr: &DaemonSessionManager,
    req: Request<Incoming>,
    scheme: &str,
    host: &str,
    port: u16,
) -> Response<Full<Bytes>> {
    let method = req.method().as_str().to_string();
    let path_and_query = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());
    let raw_headers: Vec<(String, Vec<u8>)> = req
        .headers()
        .iter()
        .map(|(k, v)| (k.as_str().to_string(), v.as_bytes().to_vec()))
        .collect();
    let body_bytes = match req.into_body().collect().await {
        Ok(c) => c.to_bytes(),
        Err(e) => {
            return error_response(
                StatusCode::BAD_GATEWAY,
                &format!("failed reading client request body: {e}"),
            );
        }
    };

    let snap = mgr.fresh_snapshot().await;
    let mut headers1 = raw_headers.clone();
    translate_virtual_key_headers(&mut headers1, &snap.vk_map);
    let path_and_query1 = translate_virtual_key_query(&path_and_query, &snap.vk_map);
    let meta1 = RequestMeta {
        request_id: Uuid::new_v4().to_string(),
        method: method.clone(),
        scheme: scheme.to_string(),
        host: host.to_string(),
        port,
        path_and_query: path_and_query1,
        headers: headers1,
        profile_hint: Some(mgr.profile().to_string()),
    };

    let (mut q_send, q_recv) = match snap.tunnel.open_l7_stream(&meta1).await {
        Ok(pair) => pair,
        Err(first_err) => {
            let Ok(snap2) = mgr.refresh_if_stale(&snap.session_id).await else {
                return error_response(
                    StatusCode::BAD_GATEWAY,
                    &format!("failed opening QUIC L7 stream: {first_err}"),
                );
            };
            let mut headers2 = raw_headers;
            translate_virtual_key_headers(&mut headers2, &snap2.vk_map);
            let path_and_query2 = translate_virtual_key_query(&path_and_query, &snap2.vk_map);
            let meta2 = RequestMeta {
                request_id: Uuid::new_v4().to_string(),
                method,
                scheme: scheme.to_string(),
                host: host.to_string(),
                port,
                path_and_query: path_and_query2,
                headers: headers2,
                profile_hint: Some(mgr.profile().to_string()),
            };
            match snap2.tunnel.open_l7_stream(&meta2).await {
                Ok(pair) => pair,
                Err(e) => {
                    return error_response(
                        StatusCode::BAD_GATEWAY,
                        &format!("failed opening QUIC L7 stream after reconnect: {e}"),
                    );
                }
            }
        }
    };

    if let Err(e) = q_send.write_all(&body_bytes).await {
        return error_response(
            StatusCode::BAD_GATEWAY,
            &format!("failed writing body to QUIC stream: {e}"),
        );
    }
    let _ = q_send.finish();

    read_l7_response(q_recv).await
}

/// Silence unused helper warning when building without `forward_meta_over_tunnel` directly here.
pub(crate) async fn _reuse_router_forward(
    tunnel: &QuicTunnelClient,
    meta: &RequestMeta,
    body: &[u8],
) -> Response<Full<Bytes>> {
    forward_meta_over_tunnel(tunnel, meta, body).await
}

pub async fn run_daemon_serve(
    dir: PathBuf,
    profile: String,
    connect_timeout_secs: u64,
) -> anyhow::Result<()> {
    verify_private_owned_dir(&dir)?;
    let _pid_lock = FlockGuard::try_lock_nonblocking(&dir.join("daemon.pid.lock"))?
        .ok_or_else(|| anyhow::anyhow!("another cx daemon is already holding `{}`", dir.display()))?;

    let creds = ClientCredentials::load()?;
    let timeout = Duration::from_secs(connect_timeout_secs.max(1));
    let (mgr, _state, shutdown_tx) =
        start_daemon_proxy_with_creds(&dir, creds.clone(), profile, timeout).await?;

    println!("READY");
    let _ = std::io::stdout().flush();
    redirect_stdout_to_devnull();

    wait_for_shutdown_signal().await;
    let _ = shutdown_tx.send(true);

    // Clear state.json immediately so racing callers start a clean instance rather than probing a dying PID.
    let _ = fs::remove_file(dir.join("state.json"));
    let snap = mgr.current();
    snap.tunnel.close();
    revoke_session_best_effort(&mgr.http, &creds, &snap.session_id).await;
    Ok(())
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

fn read_state_file(dir: &Path) -> Option<DaemonStateFile> {
    let raw = fs::read_to_string(dir.join("state.json")).ok()?;
    serde_json::from_str::<DaemonStateFile>(&raw).ok()
}

async fn probe_daemon_health(state: &DaemonStateFile) -> Option<DaemonHealthResponse> {
    let http = build_direct_http_client(Duration::from_secs(1), Duration::from_secs(2));
    let auth = build_proxy_basic_auth(&state.proxy_nonce);
    let url = format!("http://{}/__cx_healthz", state.proxy_addr);
    let resp = http
        .get(url)
        .header(reqwest::header::PROXY_AUTHORIZATION, auth)
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let health = resp.json::<DaemonHealthResponse>().await.ok()?;
    if health.ok && health.pid == state.pid && health.profile == state.profile {
        Some(health)
    } else {
        None
    }
}

fn read_log_tail(log_path: &Path, max_lines: usize) -> Option<String> {
    let raw = fs::read_to_string(log_path).ok()?;
    let lines: Vec<&str> = raw.lines().filter(|l| !l.trim().is_empty()).collect();
    if lines.is_empty() {
        return None;
    }
    let start = lines.len().saturating_sub(max_lines);
    Some(lines[start..].join("\n"))
}

pub async fn ensure_daemon_running(
    creds: &ClientCredentials,
    profile: &str,
    connect_timeout_secs: u64,
) -> anyhow::Result<(DaemonStateFile, DaemonHealthResponse, bool)> {
    let dir = daemon_dir_for(&creds.server_url, profile)?;
    let lock_path = dir.join("start.lock");
    let _lock = tokio::task::spawn_blocking(move || FlockGuard::lock_blocking(&lock_path))
        .await??;

    if let Some(mut existing) = read_state_file(&dir)
        && existing.server_url == creds.server_url
        && existing.profile == profile
        && !existing.mcp_nonce.is_empty()
        && existing.ca_bundle_path.exists()
        && existing.ca_extra_path.exists()
        && let Some(health) = probe_daemon_health(&existing).await
    {
        if let Err(e) = sync_client_files(&existing.client.files) {
            warn!(error = %e, "failed to sync client credential files");
        }
        let bin_dir = dir.join("bin");
        if let Err(e) = write_client_shims(&bin_dir, &existing.client) {
            warn!(error = %e, "failed to refresh client shims");
        }
        write_daemon_mcpx_shim(&bin_dir)?;
        existing.shim_bin_dir = Some(bin_dir);
        if let Err(e) = write_python_sitecustomize(&dir.join("python")) {
            warn!(error = %e, "failed to refresh runtime Python sitecustomize hook");
        }
        return Ok((existing, health, false));
    }

    // Stale state cleanup before spawning new daemon
    let _ = fs::remove_file(dir.join("state.json"));
    let log_path = dir.join("daemon.log");
    let stderr_file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(&log_path)
        .with_context(|| format!("failed to open daemon log `{}`", log_path.display()))?;

    let self_exe = std::env::current_exe().context("cannot locate current cx executable")?;
    let mut cmd = Command::new(self_exe);
    cmd.arg("__daemon-serve")
        .arg("--dir")
        .arg(&dir)
        .arg("--profile")
        .arg(profile)
        .arg("--connect-timeout-secs")
        .arg(connect_timeout_secs.max(1).to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::from(stderr_file));

    #[cfg(unix)]
    unsafe {
        use std::os::unix::process::CommandExt;
        cmd.pre_exec(|| {
            if libc::setsid() == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let mut child = cmd.spawn().context("failed to spawn background cx daemon")?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| anyhow::anyhow!("missing stdout pipe from daemon child"))?;

    let wait_timeout = Duration::from_secs(connect_timeout_secs.saturating_add(10));
    let ready_res = tokio::time::timeout(
        wait_timeout,
        tokio::task::spawn_blocking(move || -> anyhow::Result<String> {
            let mut reader = BufReader::new(stdout);
            let mut line = String::new();
            reader.read_line(&mut line)?;
            Ok(line)
        }),
    )
    .await;

    let ready_line = match ready_res {
        Ok(Ok(Ok(line))) => line,
        Ok(Ok(Err(e))) => {
            let _ = child.kill();
            let _ = child.wait();
            bail!("failed reading daemon startup handshake ({e})");
        }
        Ok(Err(e)) => {
            let _ = child.kill();
            let _ = child.wait();
            bail!("daemon startup wait task failed ({e})");
        }
        Err(_) => {
            let _ = child.kill();
            let _ = child.wait();
            let log_hint = read_log_tail(&log_path, 6)
                .map(|t| format!("\ndetails:\n{t}"))
                .unwrap_or_default();
            bail!("timed out waiting for cx daemon startup{log_hint}");
        }
    };

    if ready_line.trim() != "READY" {
        let status = child.wait().ok();
        let tail = read_log_tail(&log_path, 12).unwrap_or_else(|| "no log output".into());
        bail!(
            "cx daemon failed to start ({})\n{tail}",
            status
                .map(|s| s.to_string())
                .unwrap_or_else(|| "exited unexpectedly".into())
        );
    }

    // Leave child running detached in its own session.
    drop(child);

    let state = read_state_file(&dir).ok_or_else(|| {
        anyhow::anyhow!(
            "cx daemon reported READY but `{}` is missing",
            dir.join("state.json").display()
        )
    })?;
    let health = probe_daemon_health(&state).await.ok_or_else(|| {
        anyhow::anyhow!(
            "cx daemon started (pid {}) but health check at {} failed",
            state.pid,
            state.proxy_addr
        )
    })?;
    Ok((state, health, true))
}

fn pid_looks_like_cx_daemon(pid: u32) -> bool {
    let comm_path = format!("/proc/{pid}/comm");
    if let Ok(comm) = fs::read_to_string(comm_path)
        && comm.trim().starts_with("cx")
    {
        return true;
    }
    let cmdline_path = format!("/proc/{pid}/cmdline");
    if let Ok(bytes) = fs::read(cmdline_path) {
        let text = String::from_utf8_lossy(&bytes);
        return text.contains("__daemon-serve");
    }
    false
}

async fn stop_daemon_dir(dir: &Path) -> anyhow::Result<Option<(String, u32)>> {
    let lock_path = dir.join("start.lock");
    let lock_path_clone = lock_path.clone();
    let _lock = tokio::task::spawn_blocking(move || FlockGuard::lock_blocking(&lock_path_clone))
        .await??;

    let Some(state) = read_state_file(dir) else {
        return Ok(None);
    };
    let live_pid = match probe_daemon_health(&state).await {
        Some(h) => h.pid,
        None if pid_looks_like_cx_daemon(state.pid) => state.pid,
        None => {
            let _ = fs::remove_file(dir.join("state.json"));
            return Ok(None);
        }
    };

    let pid_i32 = i32::try_from(live_pid).context("daemon pid out of range")?;
    let _ = nix::sys::signal::kill(
        nix::unistd::Pid::from_raw(pid_i32),
        nix::sys::signal::Signal::SIGTERM,
    );

    let pid_lock_path = dir.join("daemon.pid.lock");
    let mut lock_released = false;
    for _ in 0..70 {
        if let Ok(Some(guard)) = FlockGuard::try_lock_nonblocking(&pid_lock_path) {
            drop(guard);
            lock_released = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    if !lock_released && pid_looks_like_cx_daemon(live_pid) {
        let _ = nix::sys::signal::kill(
            nix::unistd::Pid::from_raw(pid_i32),
            nix::sys::signal::Signal::SIGKILL,
        );
        for _ in 0..20 {
            if let Ok(Some(guard)) = FlockGuard::try_lock_nonblocking(&pid_lock_path) {
                drop(guard);
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
    let _ = fs::remove_file(dir.join("state.json"));
    Ok(Some((state.profile, live_pid)))
}

async fn collect_all_daemon_statuses(creds: Option<&ClientCredentials>) -> anyhow::Result<Vec<DaemonStatusEntry>> {
    let base = runtime_daemons_base_dir()?;
    let active_profile = std::env::var("CX_ACTIVE_PROFILE").ok();
    let active_proxy = std::env::var("CX_ACTIVE_PROXY").ok();
    let mut entries = Vec::new();

    if let Ok(rd) = fs::read_dir(&base) {
        for item in rd.flatten() {
            let path = item.path();
            if !path.is_dir() {
                continue;
            }
            let Some(state) = read_state_file(&path) else {
                continue;
            };
            if let Some(c) = creds
                && state.server_url != c.server_url
            {
                continue;
            }
            let health = probe_daemon_health(&state).await;
            let running = health.is_some();
            let active = running
                && active_profile.as_deref() == Some(state.profile.as_str())
                && active_proxy.as_deref() == Some(state.proxy_addr.as_str());
            entries.push(DaemonStatusEntry {
                profile: state.profile,
                server_url: state.server_url,
                running,
                active,
                pid: health.as_ref().map(|h| h.pid).or(Some(state.pid)),
                proxy_addr: Some(state.proxy_addr),
                session_id: health.as_ref().map(|h| h.session_id.clone()),
                started_at: Some(state.started_at),
                expires_at: health.as_ref().map(|h| h.expires_at),
                renewals: health.as_ref().map(|h| h.renewals),
                log_path: Some(path.join("daemon.log")),
            });
        }
    }
    entries.sort_by(|a, b| a.profile.cmp(&b.profile));
    Ok(entries)
}

pub(crate) fn resolve_profile_for_creds(
    explicit: Option<String>,
    creds: &ClientCredentials,
) -> anyhow::Result<String> {
    if let Some(p) = explicit.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {
        return Ok(p);
    }
    if let Ok(active) = std::env::var("CX_ACTIVE_PROFILE")
        && !active.trim().is_empty()
    {
        return Ok(active);
    }
    if let Some(def) = creds.default_profile.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(def.to_string());
    }
    bail!("no profile specified and no default profile configured\n  hint: pass `-p <name>` or set one with `cx profile use <name>`")
}

// ============================================================================
// Shell Activation Script Generation (`cx activate`)
// ============================================================================

fn fish_quote(s: &str) -> String {
    format!("'{}'", s.replace('\\', "\\\\").replace('\'', "\\'"))
}

fn build_no_proxy_prefix(server_url: &str) -> String {
    let mut parts = vec![
        "127.0.0.1".to_string(),
        "::1".to_string(),
        "localhost".to_string(),
    ];
    if let Some(host) = extract_url_host(server_url)
        && !parts.iter().any(|p| p.eq_ignore_ascii_case(&host))
    {
        parts.push(host);
    }
    parts.join(",")
}

fn build_git_cred_map_json(spec: &ClientLaunchSpec) -> Option<String> {
    if spec.git_rewrites.is_empty() {
        return None;
    }
    let mut map = BTreeMap::new();
    for rule in &spec.git_rewrites {
        map.insert(
            rule.host.to_ascii_lowercase(),
            serde_json::json!({
                "user": rule.credential_username,
                "vkey": rule.virtual_key,
            }),
        );
    }
    serde_json::to_string(&map).ok()
}

fn is_valid_shell_var_name(k: &str) -> bool {
    !k.is_empty()
        && !k.starts_with(|c: char| c.is_ascii_digit())
        && k.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

pub fn render_activate_script(
    shell: ShellArg,
    state: &DaemonStateFile,
    self_exe: &str,
) -> String {
    let proxy_url = format!("http://cx:{}@{}", state.proxy_nonce, state.proxy_addr);
    let no_proxy_prefix = build_no_proxy_prefix(&state.server_url);
    let bundle_str = state.ca_bundle_path.display().to_string();
    let extra_str = state.ca_extra_path.display().to_string();
    let git_cred_json = build_git_cred_map_json(&state.client);
    let quoted_exe = shell_single_quote(self_exe);

    let mut kv_exports: Vec<(String, String)> = Vec::new();
    for key in PROXY_ENV_VARS {
        kv_exports.push(((*key).to_string(), proxy_url.clone()));
    }
    for key in CA_BUNDLE_ENV_VARS {
        kv_exports.push(((*key).to_string(), bundle_str.clone()));
    }
    kv_exports.push(("NODE_EXTRA_CA_CERTS".to_string(), extra_str));
    kv_exports.push(("CX_ACTIVE_PROFILE".to_string(), state.profile.clone()));
    kv_exports.push(("CX_ACTIVE_PROXY".to_string(), state.proxy_addr.clone()));
    kv_exports.push(("CX_BIN".to_string(), self_exe.to_string()));
    if !state.mcp_nonce.is_empty() {
        kv_exports.push((
            "CX_MCP_DAEMON_ENDPOINT".to_string(),
            format!("http://{}/__cx_mcp/{}", state.proxy_addr, state.mcp_nonce),
        ));
    }
    let shim_dir_str = state
        .shim_bin_dir
        .as_ref()
        .map(|p| p.display().to_string())
        .filter(|s| !s.is_empty());
    if let Some(ref shim_dir) = shim_dir_str {
        kv_exports.push(("CX_ACTIVE_SHIM_DIR".to_string(), shim_dir.clone()));
    }
    let python_dir_str = state
        .ca_bundle_path
        .parent()
        .map(|d| d.join("python"))
        .filter(|d| d.join("sitecustomize.py").is_file())
        .map(|d| d.display().to_string());
    if let Some(ref py_dir) = python_dir_str {
        kv_exports.push(("CX_ACTIVE_PYTHONPATH_DIR".to_string(), py_dir.clone()));
    }
    for (k, v) in &state.client.env_inject {
        if is_valid_shell_var_name(k) {
            kv_exports.push((k.clone(), v.clone()));
        }
    }
    if let Some(ref map_json) = git_cred_json {
        kv_exports.push(("CX_GIT_CRED_MAP".to_string(), map_json.clone()));
    }

    let isolate_aws = state
        .client
        .env_inject
        .get("AWS_ACCESS_KEY_ID")
        .is_some_and(|v| !v.is_empty())
        && !std::env::var("CX_ALLOW_HOST_AWS_CONFIG")
            .ok()
            .is_some_and(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes" | "YES"));
    let mut unset_vars: Vec<String> = Vec::new();
    if isolate_aws {
        if let Some(dir) = state.shim_bin_dir.as_deref().and_then(Path::parent) {
            for (key, rel) in [
                ("AWS_CONFIG_FILE", "aws-config/config"),
                ("AWS_SHARED_CREDENTIALS_FILE", "aws-config/credentials"),
            ] {
                if !state.client.env_inject.contains_key(key) {
                    kv_exports.push((key.to_string(), dir.join(rel).display().to_string()));
                }
            }
        }
        unset_vars = CONFLICTING_AWS_ENV_VARS
            .iter()
            .filter(|k| !state.client.env_inject.contains_key(**k))
            .map(|k| (*k).to_string())
            .collect();
    }

    let mut git_pairs: Vec<(String, String)> = Vec::new();
    for rule in &state.client.git_rewrites {
        for from_prefix in &rule.from {
            git_pairs.push((
                format!("url.https://{}/.insteadOf", rule.host),
                from_prefix.clone(),
            ));
        }
        let helper_key = format!("credential.https://{}.helper", rule.host);
        git_pairs.push((helper_key.clone(), String::new()));
        git_pairs.push((helper_key, format!("!{quoted_exe} git-credential")));
    }

    let mut managed_vars: Vec<String> = kv_exports.iter().map(|(k, _)| k.clone()).collect();
    managed_vars.push("NO_PROXY".into());
    managed_vars.push("no_proxy".into());
    managed_vars.extend(unset_vars.iter().cloned());
    if !git_pairs.is_empty() {
        managed_vars.push("GIT_CONFIG_COUNT".into());
        managed_vars.push("CX_ORIG_GIT_CONFIG_COUNT".into());
    }

    match shell {
        ShellArg::Bash | ShellArg::Zsh => render_posix_activate(
            shell,
            &kv_exports,
            &no_proxy_prefix,
            shim_dir_str.as_deref(),
            python_dir_str.as_deref(),
            &git_pairs,
            &managed_vars,
            &unset_vars,
        ),
        ShellArg::Fish => render_fish_activate(
            &kv_exports,
            &no_proxy_prefix,
            shim_dir_str.as_deref(),
            python_dir_str.as_deref(),
            &git_pairs,
            &managed_vars,
            &unset_vars,
        ),
    }
}

fn render_posix_activate(
    shell: ShellArg,
    kv_exports: &[(String, String)],
    no_proxy_prefix: &str,
    shim_bin_dir: Option<&str>,
    python_site_dir: Option<&str>,
    git_pairs: &[(String, String)],
    managed_vars: &[String],
    unset_vars: &[String],
) -> String {
    let mut out = String::new();
    match shell {
        ShellArg::Bash => {
            writeln!(
                out,
                "if declare -F cx_deactivate >/dev/null 2>&1; then cx_deactivate; fi"
            )
            .unwrap();
        }
        ShellArg::Zsh => {
            writeln!(
                out,
                "if typeset -f cx_deactivate >/dev/null 2>&1; then cx_deactivate; fi"
            )
            .unwrap();
        }
        ShellArg::Fish => unreachable!(),
    }

    for var in managed_vars {
        writeln!(
            out,
            "if [ -n \"${{{var}+x}}\" ]; then _cx_had_{var}=1; _cx_old_{var}=\"${var}\"; else _cx_had_{var}=0; unset _cx_old_{var}; fi"
        )
        .unwrap();
    }

    for (k, v) in kv_exports {
        writeln!(out, "export {k}={}", shell_single_quote(v)).unwrap();
    }
    for var in unset_vars {
        writeln!(out, "unset {var}").unwrap();
    }

    let q_no_proxy = shell_single_quote(no_proxy_prefix);
    writeln!(
        out,
        "_cx_np_orig=\"${{NO_PROXY:-${{no_proxy:-}}}}\""
    )
    .unwrap();
    writeln!(
        out,
        "export NO_PROXY={q_no_proxy}\"${{_cx_np_orig:+,$_cx_np_orig}}\""
    )
    .unwrap();
    writeln!(out, "export no_proxy=\"$NO_PROXY\"").unwrap();
    writeln!(out, "unset _cx_np_orig").unwrap();

    if let Some(shim_dir) = shim_bin_dir {
        writeln!(
            out,
            "export PATH={}\"${{PATH:+:$PATH}}\"",
            shell_single_quote(shim_dir)
        )
        .unwrap();
    }
    if let Some(py_dir) = python_site_dir {
        writeln!(
            out,
            "export PYTHONPATH={}\"${{PYTHONPATH:+:$PYTHONPATH}}\"",
            shell_single_quote(py_dir)
        )
        .unwrap();
    }

    if !git_pairs.is_empty() {
        writeln!(out, "_cx_git_base=\"${{GIT_CONFIG_COUNT:-0}}\"").unwrap();
        writeln!(
            out,
            "case \"$_cx_git_base\" in ''|*[!0-9]*) _cx_git_base=0 ;; esac"
        )
        .unwrap();
        writeln!(
            out,
            "export CX_ORIG_GIT_CONFIG_COUNT=\"${{GIT_CONFIG_COUNT-}}\""
        )
        .unwrap();
        for (idx, (gk, gv)) in git_pairs.iter().enumerate() {
            writeln!(
                out,
                "export \"GIT_CONFIG_KEY_$((_cx_git_base + {idx}))\"={}",
                shell_single_quote(gk)
            )
            .unwrap();
            writeln!(
                out,
                "export \"GIT_CONFIG_VALUE_$((_cx_git_base + {idx}))\"={}",
                shell_single_quote(gv)
            )
            .unwrap();
        }
        writeln!(out, "_cx_git_added={}", git_pairs.len()).unwrap();
        writeln!(
            out,
            "export GIT_CONFIG_COUNT=\"$((_cx_git_base + _cx_git_added))\""
        )
        .unwrap();
    }

    writeln!(out, "cx_deactivate() {{").unwrap();
    if shim_bin_dir.is_some() {
        writeln!(out, "  if [ -n \"${{CX_ACTIVE_SHIM_DIR:-}}\" ]; then").unwrap();
        writeln!(out, "    _cx_p_rem=\"${{PATH:-}}\"").unwrap();
        writeln!(out, "    _cx_p_new=\"\"").unwrap();
        writeln!(out, "    while [ -n \"$_cx_p_rem\" ]; do").unwrap();
        writeln!(out, "      case \"$_cx_p_rem\" in").unwrap();
        writeln!(
            out,
            "        *:*) _cx_p_one=\"${{_cx_p_rem%%:*}}\"; _cx_p_rem=\"${{_cx_p_rem#*:}}\" ;;"
        )
        .unwrap();
        writeln!(
            out,
            "        *) _cx_p_one=\"$_cx_p_rem\"; _cx_p_rem=\"\" ;;"
        )
        .unwrap();
        writeln!(out, "      esac").unwrap();
        writeln!(
            out,
            "      if [ -n \"$_cx_p_one\" ] && [ \"$_cx_p_one\" != \"$CX_ACTIVE_SHIM_DIR\" ]; then"
        )
        .unwrap();
        writeln!(
            out,
            "        _cx_p_new=\"${{_cx_p_new:+$_cx_p_new:}}$_cx_p_one\""
        )
        .unwrap();
        writeln!(out, "      fi").unwrap();
        writeln!(out, "    done").unwrap();
        writeln!(out, "    export PATH=\"$_cx_p_new\"").unwrap();
        writeln!(out, "    unset _cx_p_rem _cx_p_new _cx_p_one").unwrap();
        writeln!(out, "  fi").unwrap();
    }
    if python_site_dir.is_some() {
        writeln!(
            out,
            "  if [ -n \"${{CX_ACTIVE_PYTHONPATH_DIR:-}}\" ]; then"
        )
        .unwrap();
        writeln!(out, "    _cx_py_rem=\"${{PYTHONPATH:-}}\"").unwrap();
        writeln!(out, "    _cx_py_new=\"\"").unwrap();
        writeln!(out, "    while [ -n \"$_cx_py_rem\" ]; do").unwrap();
        writeln!(out, "      case \"$_cx_py_rem\" in").unwrap();
        writeln!(
            out,
            "        *:*) _cx_py_one=\"${{_cx_py_rem%%:*}}\"; _cx_py_rem=\"${{_cx_py_rem#*:}}\" ;;"
        )
        .unwrap();
        writeln!(
            out,
            "        *) _cx_py_one=\"$_cx_py_rem\"; _cx_py_rem=\"\" ;;"
        )
        .unwrap();
        writeln!(out, "      esac").unwrap();
        writeln!(
            out,
            "      if [ -n \"$_cx_py_one\" ] && [ \"$_cx_py_one\" != \"$CX_ACTIVE_PYTHONPATH_DIR\" ]; then"
        )
        .unwrap();
        writeln!(
            out,
            "        _cx_py_new=\"${{_cx_py_new:+$_cx_py_new:}}$_cx_py_one\""
        )
        .unwrap();
        writeln!(out, "      fi").unwrap();
        writeln!(out, "    done").unwrap();
        writeln!(
            out,
            "    if [ -n \"$_cx_py_new\" ]; then export PYTHONPATH=\"$_cx_py_new\"; else unset PYTHONPATH; fi"
        )
        .unwrap();
        writeln!(out, "    unset _cx_py_rem _cx_py_new _cx_py_one").unwrap();
        writeln!(out, "  fi").unwrap();
    }
    if !git_pairs.is_empty() {
        writeln!(out, "  _cx_i=\"${{_cx_git_base:-0}}\"").unwrap();
        writeln!(
            out,
            "  _cx_max=$((_cx_i + ${{_cx_git_added:-0}}))"
        )
        .unwrap();
        writeln!(out, "  while [ \"$_cx_i\" -lt \"$_cx_max\" ]; do").unwrap();
        writeln!(
            out,
            "    unset \"GIT_CONFIG_KEY_${{_cx_i}}\" \"GIT_CONFIG_VALUE_${{_cx_i}}\""
        )
        .unwrap();
        writeln!(out, "    _cx_i=$((_cx_i + 1))").unwrap();
        writeln!(out, "  done").unwrap();
        writeln!(out, "  unset _cx_i _cx_max _cx_git_base _cx_git_added").unwrap();
    }
    for var in managed_vars {
        writeln!(
            out,
            "  if [ \"${{_cx_had_{var}:-0}}\" = \"1\" ]; then export {var}=\"$_cx_old_{var}\"; else unset {var}; fi"
        )
        .unwrap();
        writeln!(out, "  unset _cx_had_{var} _cx_old_{var}").unwrap();
    }
    writeln!(out, "  unset -f cx_deactivate").unwrap();
    writeln!(out, "}}").unwrap();
    out
}

fn render_fish_activate(
    kv_exports: &[(String, String)],
    no_proxy_prefix: &str,
    shim_bin_dir: Option<&str>,
    python_site_dir: Option<&str>,
    git_pairs: &[(String, String)],
    managed_vars: &[String],
    unset_vars: &[String],
) -> String {
    let mut out = String::new();
    writeln!(out, "if functions -q cx_deactivate; cx_deactivate; end").unwrap();

    for var in managed_vars {
        writeln!(
            out,
            "if set -q {var}; set -g _cx_had_{var} 1; set -g _cx_old_{var} \"${var}\"; else; set -g _cx_had_{var} 0; set -e _cx_old_{var}; end"
        )
        .unwrap();
    }

    for (k, v) in kv_exports {
        writeln!(out, "set -gx {k} {}", fish_quote(v)).unwrap();
    }
    for var in unset_vars {
        writeln!(out, "set -e {var}").unwrap();
    }

    let q_no_proxy = fish_quote(no_proxy_prefix);
    writeln!(out, "set -l _cx_np_orig ''").unwrap();
    writeln!(
        out,
        "if set -q NO_PROXY; and test -n \"$NO_PROXY\"; set _cx_np_orig \"$NO_PROXY\"; else if set -q no_proxy; and test -n \"$no_proxy\"; set _cx_np_orig \"$no_proxy\"; end"
    )
    .unwrap();
    writeln!(
        out,
        "if test -n \"$_cx_np_orig\"; set -gx NO_PROXY {q_no_proxy}\",$_cx_np_orig\"; else; set -gx NO_PROXY {q_no_proxy}; end"
    )
    .unwrap();
    writeln!(out, "set -gx no_proxy \"$NO_PROXY\"").unwrap();

    if let Some(shim_dir) = shim_bin_dir {
        writeln!(out, "set -gx PATH {} $PATH", fish_quote(shim_dir)).unwrap();
    }
    if let Some(py_dir) = python_site_dir {
        let q_py = fish_quote(py_dir);
        writeln!(
            out,
            "if set -q PYTHONPATH; and test -n \"$PYTHONPATH\"; set -gx PYTHONPATH {q_py}\":$PYTHONPATH\"; else; set -gx PYTHONPATH {q_py}; end"
        )
        .unwrap();
    }

    if !git_pairs.is_empty() {
        writeln!(out, "set -g _cx_git_base 0").unwrap();
        writeln!(
            out,
            "if set -q GIT_CONFIG_COUNT; and string match -qr '^[0-9]+$' -- \"$GIT_CONFIG_COUNT\"; set -g _cx_git_base \"$GIT_CONFIG_COUNT\"; set -gx CX_ORIG_GIT_CONFIG_COUNT \"$GIT_CONFIG_COUNT\"; else; set -gx CX_ORIG_GIT_CONFIG_COUNT ''; end"
        )
        .unwrap();
        for (idx, (gk, gv)) in git_pairs.iter().enumerate() {
            writeln!(
                out,
                "set -l _cx_idx (math $_cx_git_base + {idx}); set -gx \"GIT_CONFIG_KEY_$_cx_idx\" {}; set -gx \"GIT_CONFIG_VALUE_$_cx_idx\" {}",
                fish_quote(gk),
                fish_quote(gv)
            )
            .unwrap();
        }
        writeln!(out, "set -g _cx_git_added {}", git_pairs.len()).unwrap();
        writeln!(
            out,
            "set -gx GIT_CONFIG_COUNT (math $_cx_git_base + $_cx_git_added)"
        )
        .unwrap();
    }

    writeln!(out, "function cx_deactivate").unwrap();
    if shim_bin_dir.is_some() {
        writeln!(
            out,
            "  if set -q CX_ACTIVE_SHIM_DIR; set -gx PATH (string match -v -- \"$CX_ACTIVE_SHIM_DIR\" $PATH); end"
        )
        .unwrap();
    }
    if python_site_dir.is_some() {
        writeln!(
            out,
            "  if set -q CX_ACTIVE_PYTHONPATH_DIR; set -l _cx_py_rest (string split : -- \"$PYTHONPATH\" | string match -v -- \"$CX_ACTIVE_PYTHONPATH_DIR\" | string match -r '.+'); if test (count $_cx_py_rest) -gt 0; set -gx PYTHONPATH (string join : $_cx_py_rest); else; set -e PYTHONPATH; end; end"
        )
        .unwrap();
    }
    if !git_pairs.is_empty() {
        writeln!(
            out,
            "  if test $_cx_git_added -gt 0"
        )
        .unwrap();
        writeln!(
            out,
            "    for _cx_i in (seq $_cx_git_base (math $_cx_git_base + $_cx_git_added - 1))"
        )
        .unwrap();
        writeln!(
            out,
            "      set -e \"GIT_CONFIG_KEY_$_cx_i\" \"GIT_CONFIG_VALUE_$_cx_i\""
        )
        .unwrap();
        writeln!(out, "    end").unwrap();
        writeln!(out, "  end").unwrap();
        writeln!(out, "  set -e _cx_git_base _cx_git_added").unwrap();
    }
    for var in managed_vars {
        writeln!(
            out,
            "  if test \"$_cx_had_{var}\" = '1'; set -gx {var} \"$_cx_old_{var}\"; else; set -e {var}; end"
        )
        .unwrap();
        writeln!(out, "  set -e _cx_had_{var} _cx_old_{var}").unwrap();
    }
    writeln!(out, "  functions -e cx_deactivate").unwrap();
    writeln!(out, "end").unwrap();
    out
}

pub async fn cmd_activate(
    shell: ShellArg,
    profile_opt: Option<String>,
    soft: bool,
    timeout_secs: Option<u64>,
) -> anyhow::Result<i32> {
    let timeout = timeout_secs.unwrap_or(if soft { 3 } else { 10 });
    let res: anyhow::Result<String> = async {
        let creds = ClientCredentials::load()?;
        let profile = resolve_profile_for_creds(profile_opt, &creds)?;
        let (state, _health, _started) = ensure_daemon_running(&creds, &profile, timeout).await?;
        let self_exe = std::env::current_exe()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|_| "cx".into());
        Ok(render_activate_script(shell, &state, &self_exe))
    }
    .await;

    match res {
        Ok(script) => {
            print!("{script}");
            Ok(0)
        }
        Err(e) if soft => {
            let first_line = e
                .to_string()
                .lines()
                .next()
                .unwrap_or("daemon startup failed")
                .trim()
                .to_string();
            eprintln!("cx activate (soft): {first_line}");
            Ok(0)
        }
        Err(e) => Err(e),
    }
}

pub async fn cmd_daemon_status(profile_opt: Option<String>, json: bool) -> anyhow::Result<()> {
    let creds = ClientCredentials::load().ok();
    let entries = if let Some(ref prof) = profile_opt {
        let prof = prof.trim().to_string();
        let all = collect_all_daemon_statuses(creds.as_ref()).await?;
        let matching: Vec<DaemonStatusEntry> =
            all.into_iter().filter(|e| e.profile == prof).collect();
        if matching.is_empty() {
            let server_url = creds
                .as_ref()
                .map(|c| c.server_url.clone())
                .unwrap_or_default();
            vec![DaemonStatusEntry {
                profile: prof,
                server_url,
                running: false,
                active: false,
                pid: None,
                proxy_addr: None,
                session_id: None,
                started_at: None,
                expires_at: None,
                renewals: None,
                log_path: None,
            }]
        } else {
            matching
        }
    } else {
        collect_all_daemon_statuses(creds.as_ref()).await?
    };

    if json {
        return print_json(&entries);
    }

    if entries.is_empty() {
        println!("No running cx daemons.");
        println!("  hint: activate in your shell with `eval \"$(cx activate bash)\"` or run `cx daemon start`");
        return Ok(());
    }

    let rows: Vec<Vec<String>> = entries
        .iter()
        .map(|e| {
            let marker = if e.active { "*" } else { " " };
            vec![
                marker.to_string(),
                e.profile.clone(),
                if e.running { "running" } else { "stopped" }.to_string(),
                e.pid.map(|p| p.to_string()).unwrap_or_else(|| "-".into()),
                e.proxy_addr.clone().unwrap_or_else(|| "-".into()),
                e.expires_at
                    .map(format_unix_ts)
                    .unwrap_or_else(|| "-".into()),
                e.renewals
                    .map(|r| r.to_string())
                    .unwrap_or_else(|| "-".into()),
                e.session_id.clone().unwrap_or_else(|| "-".into()),
            ]
        })
        .collect();
    print!(
        "{}",
        format_table(
            &[
                "", "PROFILE", "STATUS", "PID", "PROXY", "SESSION EXPIRES", "RENEWALS",
                "SESSION ID"
            ],
            &rows
        )
    );
    Ok(())
}

pub async fn cmd_daemon_start(profile_opt: Option<String>, json: bool) -> anyhow::Result<()> {
    let creds = ClientCredentials::load()?;
    let profile = resolve_profile_for_creds(profile_opt, &creds)?;
    let (state, health, newly_started) = ensure_daemon_running(&creds, &profile, 10).await?;
    let active = std::env::var("CX_ACTIVE_PROFILE").ok().as_deref() == Some(profile.as_str())
        && std::env::var("CX_ACTIVE_PROXY").ok().as_deref() == Some(state.proxy_addr.as_str());
    let dir = daemon_dir_for(&creds.server_url, &profile)?;
    let entry = DaemonStatusEntry {
        profile: state.profile.clone(),
        server_url: state.server_url.clone(),
        running: true,
        active,
        pid: Some(health.pid),
        proxy_addr: Some(state.proxy_addr.clone()),
        session_id: Some(health.session_id.clone()),
        started_at: Some(state.started_at),
        expires_at: Some(health.expires_at),
        renewals: Some(health.renewals),
        log_path: Some(dir.join("daemon.log")),
    };
    if json {
        return print_json(&entry);
    }
    let verb = if newly_started {
        "Started"
    } else {
        "Daemon already running for"
    };
    println!(
        "{verb} profile `{}` (pid: {}, proxy: {}, session expires: {}).",
        state.profile,
        health.pid,
        state.proxy_addr,
        format_unix_ts(health.expires_at)
    );
    if !active {
        println!(
            "  hint: activate in your current shell with `eval \"$(cx activate bash -p {})\"`",
            state.profile
        );
    }
    Ok(())
}

pub async fn cmd_daemon_stop(profile_opt: Option<String>, all: bool) -> anyhow::Result<()> {
    if all {
        let base = runtime_daemons_base_dir()?;
        let mut stopped = Vec::new();
        if let Ok(rd) = fs::read_dir(&base) {
            for item in rd.flatten() {
                let path = item.path();
                if path.is_dir()
                    && let Some(info) = stop_daemon_dir(&path).await?
                {
                    stopped.push(info);
                }
            }
        }
        if stopped.is_empty() {
            println!("No running cx daemons.");
        } else {
            for (prof, pid) in stopped {
                println!("Stopped cx daemon for profile `{prof}` (pid {pid}).");
            }
        }
        return Ok(());
    }

    let creds = ClientCredentials::load()?;
    let profile = resolve_profile_for_creds(profile_opt, &creds)?;
    let dir = daemon_dir_for(&creds.server_url, &profile)?;
    match stop_daemon_dir(&dir).await? {
        Some((prof, pid)) => {
            println!("Stopped cx daemon for profile `{prof}` (pid {pid}).");
        }
        None => {
            println!("No running cx daemon found for profile `{profile}`.");
        }
    }
    Ok(())
}

pub async fn cmd_daemon_restart(profile_opt: Option<String>, json: bool) -> anyhow::Result<()> {
    let creds = ClientCredentials::load()?;
    let profile = resolve_profile_for_creds(profile_opt.clone(), &creds)?;
    let dir = daemon_dir_for(&creds.server_url, &profile)?;
    let _ = stop_daemon_dir(&dir).await?;
    cmd_daemon_start(Some(profile), json).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use cx_protocol::GitRewriteRule;

    #[test]
    fn vk_translation_map_pairs_env_and_git_rewrites() {
        use cx_protocol::{ClientFileFormat, ClientFileRoot, ClientFileSpec};

        let init = ClientLaunchSpec {
            env_inject: BTreeMap::from([
                ("GH_TOKEN".into(), "gho_init_1".into()),
                ("FORGEJO_API_TOKEN".into(), "fj_init_1".into()),
            ]),
            git_rewrites: vec![GitRewriteRule {
                host: "git.nokiy.net".into(),
                from: vec!["git@git.nokiy.net:".into()],
                credential_username: "x-access-token".into(),
                virtual_key: "fj_init_1".into(),
            }],
            files: vec![ClientFileSpec {
                root: ClientFileRoot::XdgData,
                rel_path: "forgejo-cli/keys.json".into(),
                format: ClientFileFormat::JsonMerge,
                key_path: vec!["hosts".into(), "git.nokiy.net".into()],
                value: serde_json::json!({"type": "Application", "token": "fj_file_1"}),
                defaults: None,
                virtual_key: "fj_file_1".into(),
                virtual_key_prefix: "fj_cx_".into(),
            }],
            mcp_servers: vec![],
        };
        let rotated = ClientLaunchSpec {
            env_inject: BTreeMap::from([
                ("GH_TOKEN".into(), "gho_rot_2".into()),
                ("FORGEJO_API_TOKEN".into(), "fj_rot_2".into()),
            ]),
            git_rewrites: vec![GitRewriteRule {
                host: "git.nokiy.net".into(),
                from: vec!["git@git.nokiy.net:".into()],
                credential_username: "x-access-token".into(),
                virtual_key: "fj_rot_2".into(),
            }],
            files: vec![ClientFileSpec {
                root: ClientFileRoot::XdgData,
                rel_path: "forgejo-cli/keys.json".into(),
                format: ClientFileFormat::JsonMerge,
                key_path: vec!["hosts".into(), "git.nokiy.net".into()],
                value: serde_json::json!({"type": "Application", "token": "fj_file_2"}),
                defaults: None,
                virtual_key: "fj_file_2".into(),
                virtual_key_prefix: "fj_cx_".into(),
            }],
            mcp_servers: vec![],
        };
        let map = build_vk_translation_map(&init, &rotated);
        assert_eq!(map.get("gho_init_1").map(String::as_str), Some("gho_rot_2"));
        assert_eq!(map.get("fj_init_1").map(String::as_str), Some("fj_rot_2"));
        assert_eq!(map.get("fj_file_1").map(String::as_str), Some("fj_file_2"));
    }

    #[test]
    fn compute_refresh_delay_scales_with_ttl() {
        assert_eq!(compute_refresh_delay_secs(1000, 1900), 600);
        assert_eq!(compute_refresh_delay_secs(1000, 1006), 4);
        assert_eq!(compute_refresh_delay_secs(1000, 1004), 3);
        assert_eq!(compute_refresh_delay_secs(1000, 1001), 1);
    }

    fn sample_daemon_state() -> DaemonStateFile {
        DaemonStateFile {
            pid: 4242,
            server_url: "https://cx.internal.nokiy.net".into(),
            profile: "default".into(),
            proxy_addr: "127.0.0.1:43125".into(),
            proxy_nonce: "nonce123".into(),
            mcp_nonce: "mcpnonce123".into(),
            ca_bundle_path: PathBuf::from("/tmp/cx-test/ca-bundle.pem"),
            ca_extra_path: PathBuf::from("/tmp/cx-test/ca-extra.pem"),
            started_at: 1_700_000_000,
            initial_session_id: "sess_1".into(),
            client: ClientLaunchSpec {
                env_inject: BTreeMap::from([("GH_TOKEN".into(), "gho_cx_test123".into())]),
                git_rewrites: vec![GitRewriteRule {
                    host: "git.nokiy.net".into(),
                    from: vec!["git@git.nokiy.net:".into()],
                    credential_username: "x-access-token".into(),
                    virtual_key: "fj_cx_test456".into(),
                }],
                files: vec![],
                mcp_servers: vec![],
            },
            shim_bin_dir: Some(PathBuf::from("/tmp/cx-test/bin")),
        }
    }

    #[test]
    fn bash_activate_and_deactivate_restores_prior_env_and_is_idempotent() {
        let state = sample_daemon_state();
        let script = render_activate_script(ShellArg::Bash, &state, "/opt/cx");

        let driver = "set -euo pipefail\n\
             export PATH='/usr/local/bin:/usr/bin'\n\
             export HTTPS_PROXY='http://corp.proxy:8080'\n\
             export NO_PROXY='corp.local'\n\
             export GIT_CONFIG_COUNT=1\n\
             export GIT_CONFIG_KEY_0='user.name'\n\
             export GIT_CONFIG_VALUE_0='Alice'\n\
             eval \"$1\"\n\
             printf 'ACTIVE_GH=%s\\n' \"$GH_TOKEN\"\n\
             printf 'ACTIVE_PROXY=%s\\n' \"$HTTPS_PROXY\"\n\
             printf 'ACTIVE_NOPROXY=%s\\n' \"$NO_PROXY\"\n\
             printf 'ACTIVE_SHIM=%s\\n' \"$CX_ACTIVE_SHIM_DIR\"\n\
             printf 'ACTIVE_PATH=%s\\n' \"$PATH\"\n\
             printf 'ACTIVE_GCC=%s\\n' \"$GIT_CONFIG_COUNT\"\n\
             eval \"$1\"\n\
             printf 'RE_ACTIVE_GCC=%s\\n' \"$GIT_CONFIG_COUNT\"\n\
             printf 'RE_ACTIVE_PATH=%s\\n' \"$PATH\"\n\
             cx_deactivate\n\
             printf 'REST_GH=%s\\n' \"${GH_TOKEN:-<unset>}\"\n\
             printf 'REST_PROXY=%s\\n' \"$HTTPS_PROXY\"\n\
             printf 'REST_NOPROXY=%s\\n' \"$NO_PROXY\"\n\
             printf 'REST_SHIM=%s\\n' \"${CX_ACTIVE_SHIM_DIR:-<unset>}\"\n\
             printf 'REST_PATH=%s\\n' \"$PATH\"\n\
             printf 'REST_GCC=%s\\n' \"$GIT_CONFIG_COUNT\"\n\
             printf 'REST_KEY1=%s\\n' \"${GIT_CONFIG_KEY_1:-<unset>}\"\n";

        let output = Command::new("bash")
            .args(["-c", driver, "bash", &script])
            .env_remove("GH_TOKEN")
            .env_remove("CX_ACTIVE_SHIM_DIR")
            .output()
            .expect("bash must run");
        assert!(
            output.status.success(),
            "bash failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let out = String::from_utf8_lossy(&output.stdout);
        assert!(out.contains("ACTIVE_GH=gho_cx_test123\n"), "got:\n{out}");
        assert!(
            out.contains("ACTIVE_PROXY=http://cx:nonce123@127.0.0.1:43125\n"),
            "got:\n{out}"
        );
        assert!(
            out.contains("ACTIVE_NOPROXY=127.0.0.1,::1,localhost,cx.internal.nokiy.net,corp.local\n"),
            "got:\n{out}"
        );
        assert!(out.contains("ACTIVE_SHIM=/tmp/cx-test/bin\n"), "got:\n{out}");
        assert!(
            out.contains("ACTIVE_PATH=/tmp/cx-test/bin:/usr/local/bin:/usr/bin\n"),
            "got:\n{out}"
        );
        assert!(out.contains("ACTIVE_GCC=4\n"), "got:\n{out}");
        assert!(out.contains("RE_ACTIVE_GCC=4\n"), "got:\n{out}");
        assert!(
            out.contains("RE_ACTIVE_PATH=/tmp/cx-test/bin:/usr/local/bin:/usr/bin\n"),
            "got:\n{out}"
        );
        assert!(out.contains("REST_GH=<unset>\n"), "got:\n{out}");
        assert!(out.contains("REST_PROXY=http://corp.proxy:8080\n"), "got:\n{out}");
        assert!(out.contains("REST_NOPROXY=corp.local\n"), "got:\n{out}");
        assert!(out.contains("REST_SHIM=<unset>\n"), "got:\n{out}");
        assert!(out.contains("REST_PATH=/usr/local/bin:/usr/bin\n"), "got:\n{out}");
        assert!(out.contains("REST_GCC=1\n"), "got:\n{out}");
        assert!(out.contains("REST_KEY1=<unset>\n"), "got:\n{out}");
    }

    #[test]
    fn zsh_and_fish_activate_scripts_pass_syntax_check_if_installed() {
        let state = sample_daemon_state();
        for (bin, flag, shell) in [
            ("zsh", "-n", ShellArg::Zsh),
            ("fish", "-n", ShellArg::Fish),
        ] {
            if Command::new(bin).arg("--version").output().is_err() {
                continue;
            }
            let script = render_activate_script(shell, &state, "/opt/cx");
            let mut child = Command::new(bin)
                .arg(flag)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            child.stdin.as_mut().unwrap().write_all(script.as_bytes()).unwrap();
            let out = child.wait_with_output().unwrap();
            assert!(
                out.status.success(),
                "{bin} -n failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }

    fn aws_daemon_state() -> DaemonStateFile {
        let mut state = sample_daemon_state();
        state.client.env_inject = BTreeMap::from([
            ("AWS_ACCESS_KEY_ID".into(), "AKIA_cx_test".into()),
            ("AWS_SECRET_ACCESS_KEY".into(), "secret_cx_test".into()),
        ]);
        state
    }

    #[test]
    fn aws_activate_scripts_unset_host_vars_and_restore_on_deactivate() {
        if std::env::var("CX_ALLOW_HOST_AWS_CONFIG").is_ok() {
            return;
        }
        let state = aws_daemon_state();

        for shell in [ShellArg::Bash, ShellArg::Zsh] {
            let script = render_activate_script(shell, &state, "/opt/cx");
            assert!(script.contains("unset AWS_PROFILE\n"), "got:\n{script}");
            assert!(script.contains("unset AWS_SESSION_TOKEN\n"), "got:\n{script}");
            assert!(script.contains("_cx_had_AWS_PROFILE"), "got:\n{script}");
            assert!(
                script.contains("export AWS_CONFIG_FILE='/tmp/cx-test/aws-config/config'"),
                "got:\n{script}"
            );
            assert!(
                script.contains(
                    "export AWS_SHARED_CREDENTIALS_FILE='/tmp/cx-test/aws-config/credentials'"
                ),
                "got:\n{script}"
            );
        }

        let (bin, driver_args): (&str, Vec<&str>) = ("bash", vec!["-c"]);
        let script = render_activate_script(ShellArg::Bash, &state, "/opt/cx");
        let driver = "set -euo pipefail\n\
             export AWS_PROFILE=host-profile\n\
             export AWS_SESSION_TOKEN=host-token\n\
             unset AWS_CONFIG_FILE\n\
             eval \"$1\"\n\
             printf 'A_PROFILE=%s\\n' \"${AWS_PROFILE:-<unset>}\"\n\
             printf 'A_TOKEN=%s\\n' \"${AWS_SESSION_TOKEN:-<unset>}\"\n\
             printf 'A_CFG=%s\\n' \"$AWS_CONFIG_FILE\"\n\
             printf 'A_CREDS=%s\\n' \"$AWS_SHARED_CREDENTIALS_FILE\"\n\
             printf 'A_KEY=%s\\n' \"$AWS_ACCESS_KEY_ID\"\n\
             cx_deactivate\n\
             printf 'R_PROFILE=%s\\n' \"${AWS_PROFILE:-<unset>}\"\n\
             printf 'R_TOKEN=%s\\n' \"${AWS_SESSION_TOKEN:-<unset>}\"\n\
             printf 'R_CFG=%s\\n' \"${AWS_CONFIG_FILE:-<unset>}\"\n\
             printf 'R_KEY=%s\\n' \"${AWS_ACCESS_KEY_ID:-<unset>}\"\n";
        let output = Command::new(bin)
            .args(driver_args)
            .args([driver, "bash", &script])
            .env_remove("AWS_ACCESS_KEY_ID")
            .output()
            .expect("bash must run");
        assert!(
            output.status.success(),
            "bash failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let out = String::from_utf8_lossy(&output.stdout);
        assert!(out.contains("A_PROFILE=<unset>\n"), "got:\n{out}");
        assert!(out.contains("A_TOKEN=<unset>\n"), "got:\n{out}");
        assert!(out.contains("A_CFG=/tmp/cx-test/aws-config/config\n"), "got:\n{out}");
        assert!(
            out.contains("A_CREDS=/tmp/cx-test/aws-config/credentials\n"),
            "got:\n{out}"
        );
        assert!(out.contains("A_KEY=AKIA_cx_test\n"), "got:\n{out}");
        assert!(out.contains("R_PROFILE=host-profile\n"), "got:\n{out}");
        assert!(out.contains("R_TOKEN=host-token\n"), "got:\n{out}");
        assert!(out.contains("R_CFG=<unset>\n"), "got:\n{out}");
        assert!(out.contains("R_KEY=<unset>\n"), "got:\n{out}");

        // Fish: structural checks always; behavioral round trip when fish is installed.
        let fish_script = render_activate_script(ShellArg::Fish, &state, "/opt/cx");
        assert!(fish_script.contains("set -e AWS_PROFILE\n"), "got:\n{fish_script}");
        assert!(fish_script.contains("set -e AWS_SESSION_TOKEN\n"), "got:\n{fish_script}");
        assert!(
            fish_script.contains("set -gx AWS_CONFIG_FILE '/tmp/cx-test/aws-config/config'"),
            "got:\n{fish_script}"
        );
        if Command::new("fish").arg("--version").output().is_ok() {
            let fish_driver = "set -gx AWS_PROFILE host-profile\n\
                 set -gx AWS_SESSION_TOKEN host-token\n\
                 set -e AWS_CONFIG_FILE\n\
                 source (echo $CX_SCRIPT | psub)\n\
                 echo \"A_PROFILE=\"(set -q AWS_PROFILE; and echo $AWS_PROFILE; or echo '<unset>')\n\
                 echo \"A_CFG=$AWS_CONFIG_FILE\"\n\
                 cx_deactivate\n\
                 echo \"R_PROFILE=\"(set -q AWS_PROFILE; and echo $AWS_PROFILE; or echo '<unset>')\n\
                 echo \"R_TOKEN=\"(set -q AWS_SESSION_TOKEN; and echo $AWS_SESSION_TOKEN; or echo '<unset>')\n\
                 echo \"R_CFG=\"(set -q AWS_CONFIG_FILE; and echo $AWS_CONFIG_FILE; or echo '<unset>')\n";
            let output = Command::new("fish")
                .args(["-c", fish_driver])
                .env("CX_SCRIPT", &fish_script)
                .output()
                .unwrap();
            let out = String::from_utf8_lossy(&output.stdout);
            assert!(out.contains("A_PROFILE=<unset>\n"), "got:\n{out}");
            assert!(out.contains("A_CFG=/tmp/cx-test/aws-config/config\n"), "got:\n{out}");
            assert!(out.contains("R_PROFILE=host-profile\n"), "got:\n{out}");
            assert!(out.contains("R_TOKEN=host-token\n"), "got:\n{out}");
            assert!(out.contains("R_CFG=<unset>\n"), "got:\n{out}");
        }
    }

    #[test]
    fn aws_activate_scripts_are_noop_without_virtual_aws_keys() {
        let state = sample_daemon_state();
        let script = render_activate_script(ShellArg::Bash, &state, "/opt/cx");
        assert!(!script.contains("AWS_PROFILE"), "got:\n{script}");
        assert!(!script.contains("AWS_CONFIG_FILE"), "got:\n{script}");
    }
}
