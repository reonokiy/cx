use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;

use anyhow::{Context, bail};
use cx_crypto::{EphemeralCa, generate_random_token};
use cx_protocol::{CreateSessionResponse, GitRewriteRule};
use cx_tunnel::{QuicClientTlsOptions, QuicTuning, QuicTunnelClient};
use tokio::net::lookup_host;
use tokio::process::Command;
use tracing::{info, warn};

use crate::client_env::{
    ScopedClientFilesGuard, strip_dir_from_path, write_client_shims, write_python_sitecustomize,
};
use crate::netns::{create_bootstrap_socketpair, diagnose_netns, recv_tun_fd, send_ready_ack};
use crate::netstack::{LinuxTunIo, run_netstack};
use crate::proxy_fallback::LocalFallbackProxy;
use crate::router::TrafficRouter;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InterceptMode {
    /// Approach 2 (Primary): Linux Rootless NetNS + `cx0` TUN + `smoltcp` + Fake-IP + SNI
    Netns,
    /// Fallback: Local HTTP CONNECT proxy (for restricted containers / AppArmor without userns)
    Proxy,
    /// Use NetNS when permitted by kernel/AppArmor, else warn & fall back to Proxy
    Auto,
}

/// Drop guard deleting temporary tmpfs files (`ca.pem`, `resolv.conf`, `nsswitch.conf`).
struct TempRuntimeDir {
    dir: PathBuf,
}

impl TempRuntimeDir {
    fn create() -> anyhow::Result<Self> {
        let base = std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(format!("/tmp/cx-{}", nix::unistd::getuid())));
        let dir = base.join("cx").join(format!(
            "sess-{}-{}",
            std::process::id(),
            generate_random_token("", 8)
        ));
        fs::create_dir_all(&dir)?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
        Ok(Self { dir })
    }

    fn write_private(&self, filename: &str, content: &str) -> anyhow::Result<PathBuf> {
        let path = self.dir.join(filename);
        fs::write(&path, content)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        Ok(path)
    }

    fn create_private_dir(&self, dirname: &str) -> anyhow::Result<PathBuf> {
        let path = self.dir.join(dirname);
        fs::create_dir_all(&path)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o500))?;
        Ok(path)
    }
}

pub fn env_allow_host_keyring() -> bool {
    std::env::var("CX_ALLOW_HOST_KEYRING").is_ok_and(|v| {
        matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes"
        )
    })
}

impl Drop for TempRuntimeDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

pub async fn execute_command(
    session: &CreateSessionResponse,
    quic_ca_pem: Option<String>,
    mode: InterceptMode,
    cmd: &[String],
) -> anyhow::Result<i32> {
    execute_command_with_options(session, quic_ca_pem, mode, false, cmd).await
}

pub async fn execute_command_with_options(
    session: &CreateSessionResponse,
    quic_ca_pem: Option<String>,
    mode: InterceptMode,
    allow_host_keyring: bool,
    cmd: &[String],
) -> anyhow::Result<i32> {
    if cmd.is_empty() {
        bail!(
            "no command provided\n  hint: run `cx exec [OPTIONS] [--] <CMD>...` (e.g. `cx exec gh api user`)"
        );
    }

    let effective_mode = match mode {
        InterceptMode::Netns => InterceptMode::Netns,
        InterceptMode::Proxy => InterceptMode::Proxy,
        InterceptMode::Auto => {
            let diag = diagnose_netns();
            if diag.tun_accessible && diag.unshare_works {
                InterceptMode::Netns
            } else {
                warn!(
                    reason = %diag.details,
                    "unprivileged netns unavailable on this host; falling back to --mode proxy (run `cx doctor` for AppArmor fix)"
                );
                InterceptMode::Proxy
            }
        }
    };

    // 1. Connect QUIC data plane on Host NetNS
    let has_custom_ca = quic_ca_pem.is_some();
    let quic_addr = resolve_socket_addr(&session.quic_endpoint).await?;
    let tunnel = QuicTunnelClient::connect(
        quic_addr,
        &session.quic_server_name,
        &session.session_token,
        &QuicClientTlsOptions {
            extra_ca_pem: quic_ca_pem,
        },
        &QuicTuning::default(),
    )
    .await
    .map_err(|e| {
        format_quic_connect_error(
            &session.quic_endpoint,
            &session.quic_server_name,
            has_custom_ca,
            &e.into(),
        )
    })?;

    // 2. Generate ephemeral P-256 Root CA and write tmpfs CA files
    let ca = Arc::new(EphemeralCa::generate()?);
    let runtime_dir = TempRuntimeDir::create()?;
    let merged_ca_path = runtime_dir.write_private("ca-bundle.pem", &ca.build_merged_system_ca_bundle())?;
    let extra_ca_path = runtime_dir.write_private("ca-extra.pem", ca.ca_pem())?;
    if let Err(e) = write_python_sitecustomize(&runtime_dir.dir.join("python")) {
        warn!(error = %e, "failed to write runtime Python sitecustomize hook");
    }

    let router = Arc::new(TrafficRouter {
        policy: session.routing.clone(),
        profile: session.profile.clone(),
        ca,
        tunnel: tunnel.clone(),
        direct_overrides: Arc::new(BTreeMap::new()),
    });

    // 3. Prepare runtime client shims, declarative credential files, and sanitized child environment
    let bin_dir = runtime_dir.dir.join("bin");
    let shim_dir_opt = if write_client_shims(&bin_dir, &session.client)? {
        Some(bin_dir.as_path())
    } else {
        None
    };
    let mut files_guard = ScopedClientFilesGuard::apply(&session.client.files)?;

    let isolate_host_keyring = !(allow_host_keyring || env_allow_host_keyring());
    let child_env = build_child_env(
        &merged_ca_path,
        &extra_ca_path,
        &session.client.env_inject,
        &session.client.git_rewrites,
        shim_dir_opt,
        isolate_host_keyring,
    );

    let exit_code = match effective_mode {
        InterceptMode::Netns => {
            run_with_netns(router, &runtime_dir, &child_env, isolate_host_keyring, cmd)
                .await
                .map_err(|e| {
                    let detail = format_error_chain_dedup(&e);
                    anyhow::anyhow!(
                        "Rootless NetNS execution failed ({detail})\n  hint: run `cx doctor` for AppArmor/userns setup instructions, or retry with `cx exec --mode proxy -- <command>`"
                    )
                })?
        }
        InterceptMode::Proxy => {
            let mut proxy_env = child_env;
            let nonce = generate_random_token("", 24);
            let proxy = LocalFallbackProxy::start(router, &nonce).await?;
            let proxy_url = format!("http://cx:{nonce}@{}", proxy.addr);
            for k in [
                "HTTPS_PROXY",
                "https_proxy",
                "HTTP_PROXY",
                "http_proxy",
                "ALL_PROXY",
                "all_proxy",
            ] {
                proxy_env.insert(k.into(), proxy_url.clone());
            }
            proxy_env.insert("NO_PROXY".into(), "127.0.0.1,::1,localhost".into());
            proxy_env.insert("no_proxy".into(), "127.0.0.1,::1,localhost".into());

            run_child_process(&cmd[0], &cmd[1..], &proxy_env).await?
        }
        InterceptMode::Auto => unreachable!(),
    };

    files_guard.restore();
    tunnel.close();
    Ok(exit_code)
}

async fn run_with_netns(
    router: Arc<TrafficRouter>,
    runtime_dir: &TempRuntimeDir,
    child_env: &BTreeMap<String, String>,
    isolate_host_keyring: bool,
    cmd: &[String],
) -> anyhow::Result<i32> {
    let resolv_path = runtime_dir.write_private(
        "resolv.conf",
        "nameserver 10.200.0.1\noptions edns0 single-request\n",
    )?;
    let nsswitch_content = build_clean_nsswitch();
    let nsswitch_path = runtime_dir.write_private("nsswitch.conf", &nsswitch_content)?;
    let mask_paths = if isolate_host_keyring {
        Some((
            runtime_dir.write_private("mask-bus", "")?,
            runtime_dir.create_private_dir("mask-keyring")?,
        ))
    } else {
        None
    };

    let (parent_sock, child_sock) = create_bootstrap_socketpair()?;
    let child_sock_raw = child_sock.as_raw_fd();

    // Ensure child_sock stays open across exec of `/proc/self/exe` (clear FD_CLOEXEC)
    unsafe {
        let flags = libc::fcntl(child_sock_raw, libc::F_GETFD);
        libc::fcntl(child_sock_raw, libc::F_SETFD, flags & !libc::FD_CLOEXEC);
    }

    let self_exe = std::env::current_exe().context("cannot locate current cx executable")?;
    let mut c = Command::new(self_exe);
    c.arg("__netns-init")
        .arg("--sock-fd")
        .arg(child_sock_raw.to_string())
        .arg("--resolv")
        .arg(&resolv_path)
        .arg("--nsswitch")
        .arg(&nsswitch_path);
    if let Some((ref mask_file, ref mask_dir)) = mask_paths {
        c.arg("--mask-file")
            .arg(mask_file)
            .arg("--mask-dir")
            .arg(mask_dir);
    }
    c.arg("--")
        .args(cmd)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .env_clear()
        .envs(child_env);

    let mut child = c.spawn().context("failed to spawn __netns-init helper")?;
    drop(child_sock); // parent does not need child's socket end

    // Receive `tun_fd` from isolated netns helper via `SCM_RIGHTS`
    let parent_raw = parent_sock.as_raw_fd();
    let tun_fd = tokio::task::spawn_blocking(move || recv_tun_fd(parent_raw))
        .await??;

    // Start `smoltcp` userspace stack on `tun_fd` BEFORE releasing child to `execvp`
    let tun_io = Arc::new(LinuxTunIo::new(tun_fd)?);
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let netstack_task = tokio::spawn(run_netstack(tun_io, router, shutdown_rx));

    // Tell helper we are ready; helper closes bootstrap FDs and execvp's the real CLI!
    send_ready_ack(parent_sock.as_raw_fd())?;
    drop(parent_sock);
    info!("Rootless NetNS transparent stack active");

    let status = wait_child_forwarding_signals(&mut child).await?;
    let _ = shutdown_tx.send(true);
    let _ = netstack_task.await;

    Ok(exit_status_to_code(status))
}

async fn run_child_process(
    program: &str,
    args: &[String],
    child_env: &BTreeMap<String, String>,
) -> anyhow::Result<i32> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .env_clear()
        .envs(child_env)
        .spawn()
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                anyhow::anyhow!(
                    "command `{program}` not found in PATH\n  hint: check that `{program}` is installed and available in your PATH"
                )
            } else {
                anyhow::anyhow!("failed to spawn `{program}`: {e}")
            }
        })?;

    let status = wait_child_forwarding_signals(&mut child).await?;
    Ok(exit_status_to_code(status))
}

async fn wait_child_forwarding_signals(
    child: &mut tokio::process::Child,
) -> anyhow::Result<std::process::ExitStatus> {
    let mut sigterm =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    loop {
        tokio::select! {
            status = child.wait() => return Ok(status?),
            _ = tokio::signal::ctrl_c() => {
                if let Some(pid) = child.id() {
                    let _ = nix::sys::signal::kill(
                        nix::unistd::Pid::from_raw(pid as i32),
                        nix::sys::signal::Signal::SIGINT,
                    );
                }
            }
            _ = sigterm.recv() => {
                if let Some(pid) = child.id() {
                    let _ = nix::sys::signal::kill(
                        nix::unistd::Pid::from_raw(pid as i32),
                        nix::sys::signal::Signal::SIGTERM,
                    );
                }
            }
        }
    }
}

fn exit_status_to_code(status: std::process::ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        code
    } else if let Some(sig) = status.signal() {
        128 + sig
    } else {
        1
    }
}

pub(crate) fn shell_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn is_activated_proxy_val(val: &str, active_proxy: Option<&str>) -> bool {
    active_proxy
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .is_some_and(|addr| val.contains(addr))
}

/// Ambient AWS credential/profile variables scrubbed whenever cx injects virtual AWS keys.
pub(crate) const CONFLICTING_AWS_ENV_VARS: &[&str] = &[
    "AWS_SESSION_TOKEN",
    "AWS_SECURITY_TOKEN",
    "AWS_PROFILE",
    "AWS_DEFAULT_PROFILE",
    "AWS_WEB_IDENTITY_TOKEN_FILE",
    "AWS_ROLE_ARN",
    "AWS_ROLE_SESSION_NAME",
    "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
    "AWS_CONTAINER_CREDENTIALS_FULL_URI",
    "AWS_CONTAINER_AUTHORIZATION_TOKEN",
    "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE",
];

/// Sanitize parent environment (stripping `CX_*` auth vars!) and inject CA + virtual key + git rewrite.
fn build_child_env(
    merged_ca_path: &Path,
    extra_ca_path: &Path,
    env_inject: &BTreeMap<String, String>,
    git_rewrites: &[GitRewriteRule],
    shim_bin_dir: Option<&Path>,
    isolate_host_keyring: bool,
) -> BTreeMap<String, String> {
    let self_exe = std::env::current_exe()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| "cx".into());
    build_child_env_from(
        std::env::vars(),
        merged_ca_path,
        extra_ca_path,
        env_inject,
        git_rewrites,
        shim_bin_dir,
        &self_exe,
        isolate_host_keyring,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_child_env_from<I>(
    base_vars: I,
    merged_ca_path: &Path,
    extra_ca_path: &Path,
    env_inject: &BTreeMap<String, String>,
    git_rewrites: &[GitRewriteRule],
    shim_bin_dir: Option<&Path>,
    self_exe: &str,
    isolate_host_keyring: bool,
) -> BTreeMap<String, String>
where
    I: IntoIterator<Item = (String, String)>,
{
    let mut allow_host_aws = false;
    let mut env: BTreeMap<String, String> = base_vars
        .into_iter()
        .inspect(|(k, v)| {
            if k == "CX_ALLOW_HOST_AWS_CONFIG" {
                allow_host_aws = matches!(v.trim(), "1" | "true" | "TRUE" | "yes" | "YES");
            }
        })
        .filter(|(k, _)| !is_sensitive_cx_env(k))
        .collect();
    let isolate_aws = !allow_host_aws
        && env_inject
            .get("AWS_ACCESS_KEY_ID")
            .is_some_and(|v| !v.is_empty());

    if let Some(old_shim_dir) = env.remove("CX_ACTIVE_SHIM_DIR")
        && let Some(path_val) = env.get("PATH").cloned()
    {
        env.insert("PATH".into(), strip_dir_from_path(&path_val, &old_shim_dir));
    }
    if let Some(old_py_dir) = env.remove("CX_ACTIVE_PYTHONPATH_DIR")
        && let Some(py_val) = env.get("PYTHONPATH").cloned()
    {
        let stripped = strip_dir_from_path(&py_val, &old_py_dir);
        if stripped.is_empty() {
            env.remove("PYTHONPATH");
        } else {
            env.insert("PYTHONPATH".into(), stripped);
        }
    }

    // If invoked from inside a `cx activate` shell, clear its host-loopback proxy variables
    // (unreachable inside NetNS) and rewind appended GIT_CONFIG_* entries before injecting ours.
    let active_proxy = env.remove("CX_ACTIVE_PROXY");
    env.remove("CX_ACTIVE_PROFILE");
    if active_proxy.is_some() {
        for key in [
            "HTTPS_PROXY",
            "https_proxy",
            "HTTP_PROXY",
            "http_proxy",
            "ALL_PROXY",
            "all_proxy",
        ] {
            if env
                .get(key)
                .is_some_and(|v| is_activated_proxy_val(v, active_proxy.as_deref()))
            {
                env.remove(key);
            }
        }
        env.remove("CX_GIT_CRED_MAP");
    }
    if let Some(orig_raw) = env.remove("CX_ORIG_GIT_CONFIG_COUNT") {
        let total = env
            .get("GIT_CONFIG_COUNT")
            .and_then(|s| s.trim().parse::<usize>().ok())
            .unwrap_or(0);
        let orig_trimmed = orig_raw.trim();
        let orig_count = if orig_trimmed.is_empty() {
            env.remove("GIT_CONFIG_COUNT");
            0
        } else if let Ok(n) = orig_trimmed.parse::<usize>() {
            env.insert("GIT_CONFIG_COUNT".into(), n.to_string());
            n
        } else {
            env.remove("GIT_CONFIG_COUNT");
            0
        };
        for idx in orig_count..total {
            env.remove(&format!("GIT_CONFIG_KEY_{idx}"));
            env.remove(&format!("GIT_CONFIG_VALUE_{idx}"));
        }
    }

    if isolate_host_keyring {
        for key in [
            "GNOME_KEYRING_CONTROL",
            "GNOME_KEYRING_PID",
            "KWALLET5_SOCKET",
            "SECRET_SERVICE_BUS_NAME",
        ] {
            env.remove(key);
        }
        // Explicitly point D-Bus at an unusable path rather than clearing it,
        // preventing godbus/libdbus from falling back to `$XDG_RUNTIME_DIR/bus`.
        env.insert("DBUS_SESSION_BUS_ADDRESS".into(), "unix:path=/dev/null".into());
    }

    let ca_str = merged_ca_path.display().to_string();
    for k in [
        "SSL_CERT_FILE",
        "CURL_CA_BUNDLE",
        "GIT_SSL_CAINFO",
        "REQUESTS_CA_BUNDLE",
        "PIP_CERT",
        "AWS_CA_BUNDLE",
        "CARGO_HTTP_CAINFO",
        "DENO_CERT",
    ] {
        env.insert(k.into(), ca_str.clone());
    }
    env.insert(
        "NODE_EXTRA_CA_CERTS".into(),
        extra_ca_path.display().to_string(),
    );

    if isolate_aws {
        for key in CONFLICTING_AWS_ENV_VARS {
            env.remove(*key);
        }
    }

    for (k, v) in env_inject {
        env.insert(k.clone(), v.clone());
    }

    if isolate_aws
        && let Some(cfg_root) = shim_bin_dir.and_then(Path::parent)
    {
        let cfg_file = cfg_root.join("aws-config/config");
        let creds_file = cfg_root.join("aws-config/credentials");
        if cfg_file.exists() && creds_file.exists() {
            env.entry("AWS_CONFIG_FILE".into())
                .or_insert_with(|| cfg_file.display().to_string());
            env.entry("AWS_SHARED_CREDENTIALS_FILE".into())
                .or_insert_with(|| creds_file.display().to_string());
        }
    }

    if let Some(dir) = shim_bin_dir {
        let dir_str = dir.display().to_string();
        let updated = match env.get("PATH").map(String::as_str) {
            Some(p) if !p.is_empty() => format!("{dir_str}:{p}"),
            _ => dir_str,
        };
        env.insert("PATH".into(), updated);
    }

    if let Some(py_dir) = merged_ca_path
        .parent()
        .map(|p| p.join("python"))
        .filter(|d| d.join("sitecustomize.py").is_file())
    {
        let dir_str = py_dir.display().to_string();
        let updated = match env.get("PYTHONPATH").map(String::as_str) {
            Some(p) if !p.is_empty() => format!("{dir_str}:{p}"),
            _ => dir_str,
        };
        env.insert("PYTHONPATH".into(), updated);
    }

    // Declarative git HTTPS rewrite + host-indexed virtual credential helper via GIT_CONFIG_COUNT
    if !git_rewrites.is_empty() {
        let mut count: usize = env
            .get("GIT_CONFIG_COUNT")
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);

        let quoted_exe = shell_single_quote(self_exe);
        let mut git_cred_map = BTreeMap::new();
        for rule in git_rewrites {
            for from_prefix in &rule.from {
                env.insert(
                    format!("GIT_CONFIG_KEY_{count}"),
                    format!("url.https://{}/.insteadOf", rule.host),
                );
                env.insert(format!("GIT_CONFIG_VALUE_{count}"), from_prefix.clone());
                count += 1;
            }
            // Empty value clears inherited system/global/local helpers for this URL before setting ours.
            let helper_key = format!("credential.https://{}.helper", rule.host);
            env.insert(format!("GIT_CONFIG_KEY_{count}"), helper_key.clone());
            env.insert(format!("GIT_CONFIG_VALUE_{count}"), String::new());
            count += 1;

            env.insert(format!("GIT_CONFIG_KEY_{count}"), helper_key);
            env.insert(
                format!("GIT_CONFIG_VALUE_{count}"),
                format!("!{quoted_exe} git-credential"),
            );
            count += 1;

            git_cred_map.insert(
                rule.host.to_ascii_lowercase(),
                serde_json::json!({
                    "user": rule.credential_username,
                    "vkey": rule.virtual_key,
                }),
            );
        }
        if let Ok(serialized) = serde_json::to_string(&git_cred_map) {
            env.insert("CX_GIT_CRED_MAP".into(), serialized);
        }
        env.insert("GIT_CONFIG_COUNT".into(), count.to_string());
    }

    env
}

fn is_sensitive_cx_env(key: &str) -> bool {
    let up = key.to_ascii_uppercase();
    up.starts_with("CX_")
        && !up.starts_with("CX_GIT_CRED_")
        && !matches!(
            up.as_str(),
            "CX_ACTIVE_PROXY"
                | "CX_ACTIVE_PROFILE"
                | "CX_ACTIVE_SHIM_DIR"
                | "CX_ORIG_GIT_CONFIG_COUNT"
        )
}

fn build_clean_nsswitch() -> String {
    let mut out = String::new();
    let mut saw_hosts = false;
    if let Ok(raw) = fs::read_to_string("/etc/nsswitch.conf") {
        for line in raw.lines() {
            if line.trim_start().starts_with("hosts:") {
                out.push_str("hosts: files dns\n");
                saw_hosts = true;
            } else {
                out.push_str(line);
                out.push('\n');
            }
        }
    }
    if !saw_hosts {
        out.push_str("hosts: files dns\n");
    }
    out
}

pub(crate) async fn resolve_socket_addr(endpoint: &str) -> anyhow::Result<SocketAddr> {
    if let Ok(sa) = endpoint.parse::<SocketAddr>() {
        return Ok(sa);
    }
    let mut addrs = lookup_host(endpoint).await.map_err(|e| {
        anyhow::anyhow!(
            "could not resolve QUIC endpoint `{endpoint}` ({e})\n  hint: check your network connection and server QUIC address, or run `cx doctor`"
        )
    })?;
    addrs.next().ok_or_else(|| {
        anyhow::anyhow!(
            "could not resolve QUIC endpoint `{endpoint}` (no addresses returned)\n  hint: check your network connection and server QUIC address, or run `cx doctor`"
        )
    })
}

pub(crate) fn format_error_chain_dedup(err: &anyhow::Error) -> String {
    let mut parts: Vec<String> = Vec::new();
    for cause in err.chain() {
        let s = cause.to_string();
        if s.is_empty() {
            continue;
        }
        // Skip redundant inner `#[from]` causes already interpolated into an outer `#[error("...: {0}")]`.
        if parts.last().is_some_and(|prev| prev.contains(&s)) {
            continue;
        }
        parts.push(s);
    }
    parts.join(": ")
}

pub(crate) fn format_quic_connect_error(
    endpoint: &str,
    server_name: &str,
    has_custom_ca: bool,
    err: &anyhow::Error,
) -> anyhow::Error {
    let raw = format_error_chain_dedup(err);
    let lower = raw.to_ascii_lowercase();
    let is_tls = lower.contains("certificate")
        || lower.contains("crypto")
        || lower.contains("tls")
        || lower.contains("ca pem")
        || lower.contains("unknown issuer")
        || lower.contains("unknownissuer")
        || lower.contains("invalidpeer")
        || lower.contains("badcertificate")
        || lower.contains("self-signed")
        || lower.contains("handshake");
    let is_auth = lower.contains("auth")
        || lower.contains("unauthorized")
        || lower.contains("session")
        || lower.contains("token")
        || lower.contains("rejected");

    if is_tls {
        if has_custom_ca {
            anyhow::anyhow!(
                "failed to connect QUIC tunnel at {endpoint} (server_name={server_name}): {raw}\n  hint: QUIC TLS verification failed with your configured --quic-ca; verify the CA PEM matches cx-server's QUIC certificate (`cx login --quic-ca <path>`) or run `cx doctor`"
            )
        } else {
            anyhow::anyhow!(
                "failed to connect QUIC tunnel at {endpoint} (server_name={server_name}): {raw}\n  hint: QUIC TLS verification failed; for self-signed or private CA certificates, re-login with `cx login --quic-ca <path-to-ca.pem>`"
            )
        }
    } else if is_auth {
        anyhow::anyhow!(
            "QUIC tunnel authentication failed at {endpoint}: {raw}\n  hint: your session or credentials may have expired; run `cx login` and retry"
        )
    } else {
        anyhow::anyhow!(
            "failed to connect QUIC tunnel at {endpoint}: {raw}\n  hint: verify UDP traffic to {endpoint} is reachable and cx-server's QUIC listener is running; run `cx doctor` for diagnostics"
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, thiserror::Error)]
    #[error("the cryptographic handshake failed: error 46: peer certificate error")]
    struct InnerHandshakeErr;

    #[derive(Debug, thiserror::Error)]
    #[error("quic connection error: {0}")]
    struct OuterTunnelErr(#[from] InnerHandshakeErr);

    #[test]
    fn quic_connect_error_deduplicates_nested_thiserror_causes() {
        let err: anyhow::Error = OuterTunnelErr(InnerHandshakeErr).into();
        let msg = format_quic_connect_error("127.0.0.1:4433", "localhost", false, &err).to_string();
        let needle = "the cryptographic handshake failed: error 46: peer certificate error";
        assert_eq!(
            msg.matches(needle).count(),
            1,
            "expected error detail once, got: {msg}"
        );
        assert!(msg.contains("cx login --quic-ca"), "got: {msg}");
    }

    #[test]
    fn quic_connect_error_suggests_quic_ca_on_tls_failure() {
        let err = anyhow::anyhow!("connection error: crypto error: UnknownIssuer");
        let msg = format_quic_connect_error("127.0.0.1:4433", "localhost", false, &err).to_string();
        assert!(msg.contains("cx login --quic-ca"), "got: {msg}");

        let msg_with_ca =
            format_quic_connect_error("127.0.0.1:4433", "localhost", true, &err).to_string();
        assert!(msg_with_ca.contains("configured --quic-ca"), "got: {msg_with_ca}");
    }

    #[test]
    fn quic_connect_error_suggests_login_on_auth_failure() {
        let err = anyhow::anyhow!("QUIC auth rejected: session expired");
        let msg = format_quic_connect_error("127.0.0.1:4433", "localhost", false, &err).to_string();
        assert!(msg.contains("cx login"), "got: {msg}");
    }

    #[test]
    fn quic_connect_error_suggests_udp_and_doctor_on_timeout() {
        let err = anyhow::anyhow!("timed out");
        let msg = format_quic_connect_error("127.0.0.1:4433", "localhost", false, &err).to_string();
        assert!(msg.contains("UDP") && msg.contains("cx doctor"), "got: {msg}");
    }

    #[test]
    fn child_env_isolates_host_keyring_by_default_and_allows_opt_out() {
        let base = vec![
            ("PATH".into(), "/usr/bin".into()),
            ("CX_SERVER".into(), "https://cx.example.com".into()),
            ("DBUS_SESSION_BUS_ADDRESS".into(), "unix:path=/run/user/1000/bus".into()),
            ("GNOME_KEYRING_CONTROL".into(), "/run/user/1000/keyring".into()),
            ("GNOME_KEYRING_PID".into(), "3755".into()),
            ("KWALLET5_SOCKET".into(), "/run/user/1000/kwallet5.socket".into()),
            ("SECRET_SERVICE_BUS_NAME".into(), "org.freedesktop.secrets".into()),
        ];

        let isolated = build_child_env_from(
            base.clone(),
            Path::new("/tmp/ca.pem"),
            Path::new("/tmp/extra.pem"),
            &BTreeMap::new(),
            &[],
            None,
            "/usr/local/bin/cx",
            true,
        );
        assert!(!isolated.contains_key("CX_SERVER"));
        assert_eq!(
            isolated.get("DBUS_SESSION_BUS_ADDRESS").map(String::as_str),
            Some("unix:path=/dev/null")
        );
        for removed in [
            "GNOME_KEYRING_CONTROL",
            "GNOME_KEYRING_PID",
            "KWALLET5_SOCKET",
            "SECRET_SERVICE_BUS_NAME",
        ] {
            assert!(!isolated.contains_key(removed), "expected {removed} to be stripped");
        }

        let shared = build_child_env_from(
            base,
            Path::new("/tmp/ca.pem"),
            Path::new("/tmp/extra.pem"),
            &BTreeMap::new(),
            &[],
            None,
            "/usr/local/bin/cx",
            false,
        );
        assert_eq!(
            shared.get("DBUS_SESSION_BUS_ADDRESS").map(String::as_str),
            Some("unix:path=/run/user/1000/bus")
        );
        assert_eq!(
            shared.get("GNOME_KEYRING_CONTROL").map(String::as_str),
            Some("/run/user/1000/keyring")
        );
        assert_eq!(shared.get("GNOME_KEYRING_PID").map(String::as_str), Some("3755"));
        assert_eq!(
            shared.get("KWALLET5_SOCKET").map(String::as_str),
            Some("/run/user/1000/kwallet5.socket")
        );
        assert_eq!(
            shared.get("SECRET_SERVICE_BUS_NAME").map(String::as_str),
            Some("org.freedesktop.secrets")
        );
    }

    #[test]
    fn child_env_resets_git_credential_helper_and_quotes_exe_preserving_existing_entries() {
        let base = vec![
            ("GIT_CONFIG_COUNT".into(), "1".into()),
            ("GIT_CONFIG_KEY_0".into(), "user.name".into()),
            ("GIT_CONFIG_VALUE_0".into(), "Tester".into()),
        ];
        let rewrites = vec![GitRewriteRule {
            host: "git.nokiy.net".into(),
            from: vec!["git@git.nokiy.net:".into()],
            credential_username: "x-access-token".into(),
            virtual_key: "fj_cx_test".into(),
        }];

        let env = build_child_env_from(
            base,
            Path::new("/tmp/ca.pem"),
            Path::new("/tmp/extra.pem"),
            &BTreeMap::new(),
            &rewrites,
            None,
            "/opt/my's tools/cx",
            true,
        );

        assert_eq!(env.get("GIT_CONFIG_COUNT").map(String::as_str), Some("4"));
        assert_eq!(env.get("GIT_CONFIG_KEY_0").map(String::as_str), Some("user.name"));
        assert_eq!(env.get("GIT_CONFIG_VALUE_0").map(String::as_str), Some("Tester"));
        assert_eq!(
            env.get("GIT_CONFIG_KEY_1").map(String::as_str),
            Some("url.https://git.nokiy.net/.insteadOf")
        );
        assert_eq!(
            env.get("GIT_CONFIG_VALUE_1").map(String::as_str),
            Some("git@git.nokiy.net:")
        );
        assert_eq!(
            env.get("GIT_CONFIG_KEY_2").map(String::as_str),
            Some("credential.https://git.nokiy.net.helper")
        );
        assert_eq!(env.get("GIT_CONFIG_VALUE_2").map(String::as_str), Some(""));
        assert_eq!(
            env.get("GIT_CONFIG_KEY_3").map(String::as_str),
            Some("credential.https://git.nokiy.net.helper")
        );
        assert_eq!(
            env.get("GIT_CONFIG_VALUE_3").map(String::as_str),
            Some("!'/opt/my'\\''s tools/cx' git-credential")
        );
    }

    #[test]
    fn child_env_strips_activated_daemon_proxy_and_deduplicates_git_config() {
        let base = vec![
            ("PATH".into(), "/tmp/daemon-shim:/usr/local/bin:/usr/bin".into()),
            ("CX_ACTIVE_PROFILE".into(), "default".into()),
            ("CX_ACTIVE_PROXY".into(), "127.0.0.1:43125".into()),
            ("CX_ACTIVE_SHIM_DIR".into(), "/tmp/daemon-shim".into()),
            (
                "HTTPS_PROXY".into(),
                "http://cx:secret@127.0.0.1:43125".into(),
            ),
            (
                "https_proxy".into(),
                "http://cx:secret@127.0.0.1:43125".into(),
            ),
            ("CX_ORIG_GIT_CONFIG_COUNT".into(), "1".into()),
            ("GIT_CONFIG_COUNT".into(), "4".into()),
            ("GIT_CONFIG_KEY_0".into(), "user.name".into()),
            ("GIT_CONFIG_VALUE_0".into(), "Tester".into()),
            (
                "GIT_CONFIG_KEY_1".into(),
                "url.https://github.com/.insteadOf".into(),
            ),
            ("GIT_CONFIG_VALUE_1".into(), "git@github.com:".into()),
            (
                "GIT_CONFIG_KEY_2".into(),
                "credential.https://github.com.helper".into(),
            ),
            ("GIT_CONFIG_VALUE_2".into(), "".into()),
            (
                "GIT_CONFIG_KEY_3".into(),
                "credential.https://github.com.helper".into(),
            ),
            (
                "GIT_CONFIG_VALUE_3".into(),
                "!'cx' git-credential".into(),
            ),
        ];
        let rewrites = vec![GitRewriteRule {
            host: "git.nokiy.net".into(),
            from: vec!["git@git.nokiy.net:".into()],
            credential_username: "x-access-token".into(),
            virtual_key: "fj_cx_new".into(),
        }];

        let env = build_child_env_from(
            base,
            Path::new("/tmp/ca.pem"),
            Path::new("/tmp/extra.pem"),
            &BTreeMap::new(),
            &rewrites,
            Some(Path::new("/tmp/exec-shim")),
            "/usr/local/bin/cx",
            true,
        );
        assert!(!env.contains_key("CX_ACTIVE_PROXY"));
        assert!(!env.contains_key("CX_ACTIVE_PROFILE"));
        assert!(!env.contains_key("CX_ACTIVE_SHIM_DIR"));
        assert!(!env.contains_key("CX_ORIG_GIT_CONFIG_COUNT"));
        assert!(!env.contains_key("HTTPS_PROXY"));
        assert!(!env.contains_key("https_proxy"));
        assert_eq!(
            env.get("PATH").map(String::as_str),
            Some("/tmp/exec-shim:/usr/local/bin:/usr/bin")
        );
        assert_eq!(env.get("GIT_CONFIG_COUNT").map(String::as_str), Some("4"));
        assert_eq!(env.get("GIT_CONFIG_KEY_0").map(String::as_str), Some("user.name"));
        assert_eq!(
            env.get("GIT_CONFIG_KEY_1").map(String::as_str),
            Some("url.https://git.nokiy.net/.insteadOf")
        );
    }

    #[test]
    fn child_env_isolates_host_aws_config_and_allows_opt_out() {
        let root = std::env::temp_dir().join(format!(
            "cx-runner-aws-{}-{}",
            std::process::id(),
            generate_random_token("", 6)
        ));
        let bin = root.join("bin");
        let cfg = root.join("aws-config");
        fs::create_dir_all(&bin).unwrap();
        fs::create_dir_all(&cfg).unwrap();
        fs::write(cfg.join("config"), "[default]\n").unwrap();
        fs::write(cfg.join("credentials"), "# stub\n").unwrap();

        let mut base: Vec<(String, String)> = vec![("PATH".into(), "/usr/bin".into())];
        for k in CONFLICTING_AWS_ENV_VARS {
            base.push(((*k).into(), "host".into()));
        }
        let inject = BTreeMap::from([
            ("AWS_ACCESS_KEY_ID".to_string(), "AKIA_cx".to_string()),
            ("AWS_SECRET_ACCESS_KEY".to_string(), "sk".to_string()),
        ]);

        let isolated = build_child_env_from(
            base.clone(),
            Path::new("/tmp/ca.pem"),
            Path::new("/tmp/extra.pem"),
            &inject,
            &[],
            Some(bin.as_path()),
            "/usr/local/bin/cx",
            true,
        );
        for k in CONFLICTING_AWS_ENV_VARS {
            assert!(!isolated.contains_key(*k), "expected {k} stripped");
        }
        assert_eq!(isolated.get("AWS_ACCESS_KEY_ID").map(String::as_str), Some("AKIA_cx"));
        assert_eq!(
            isolated.get("AWS_CONFIG_FILE").map(String::as_str),
            Some(cfg.join("config").to_str().unwrap())
        );
        assert_eq!(
            isolated.get("AWS_SHARED_CREDENTIALS_FILE").map(String::as_str),
            Some(cfg.join("credentials").to_str().unwrap())
        );

        // Without virtual AWS keys nothing is touched.
        let untouched = build_child_env_from(
            base.clone(),
            Path::new("/tmp/ca.pem"),
            Path::new("/tmp/extra.pem"),
            &BTreeMap::new(),
            &[],
            Some(bin.as_path()),
            "/usr/local/bin/cx",
            true,
        );
        assert_eq!(untouched.get("AWS_PROFILE").map(String::as_str), Some("host"));
        assert!(!untouched.contains_key("AWS_CONFIG_FILE"));

        // CX_ALLOW_HOST_AWS_CONFIG=1 bypasses isolation.
        base.push(("CX_ALLOW_HOST_AWS_CONFIG".into(), "1".into()));
        let bypass = build_child_env_from(
            base,
            Path::new("/tmp/ca.pem"),
            Path::new("/tmp/extra.pem"),
            &inject,
            &[],
            Some(bin.as_path()),
            "/usr/local/bin/cx",
            true,
        );
        assert_eq!(bypass.get("AWS_PROFILE").map(String::as_str), Some("host"));
        assert_eq!(bypass.get("AWS_SESSION_TOKEN").map(String::as_str), Some("host"));
        assert!(!bypass.contains_key("AWS_CONFIG_FILE"));
        assert!(!bypass.contains_key("AWS_SHARED_CREDENTIALS_FILE"));
        assert!(!bypass.contains_key("CX_ALLOW_HOST_AWS_CONFIG"));

        let _ = fs::remove_dir_all(&root);
    }
}
