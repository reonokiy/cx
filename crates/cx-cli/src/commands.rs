use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::AsRawFd;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, bail};
use cx_protocol::{
    CliLoginPollRequest, CliLoginPollResponse, CliLoginStartRequest, CliLoginStartResponse,
    CliLogoutRequest, CliRefreshTokenRequest, CliRefreshTokenResponse, CreateScopedTokenRequest,
    CreateScopedTokenResponse, CreateSessionRequest, CreateSessionResponse,
    CreateVirtualKeyRequest, CreateVirtualKeyResponse, ProfileSummary, ScopedTokenSummary,
    UserSummary, VirtualKeySummary,
};
use serde::{Deserialize, Serialize};

use crate::console_api::{
    ApiClient, ConsoleContext, build_http_client, ensure_ok, fallback_label, format_reqwest_cause,
    print_json, resolve_credentials_from, send_control_request, validate_id_segment,
    validate_server_url,
};
use crate::netns::diagnose_netns;
use crate::runner::{InterceptMode, execute_command_with_options};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientCredentials {
    pub server_url: String,
    pub access_token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_token_expires_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    #[serde(default)]
    pub quic_ca_path: Option<PathBuf>,
    #[serde(default)]
    pub default_profile: Option<String>,
}

const ACCESS_TOKEN_PROACTIVE_REFRESH_MARGIN_SECS: i64 = 300;

struct CredentialsFileLock {
    _file: fs::File,
}

impl CredentialsFileLock {
    async fn acquire() -> Option<Self> {
        let lock_path = ClientCredentials::default_path()
            .ok()?
            .with_extension("lock");
        tokio::task::spawn_blocking(move || {
            if let Some(parent) = lock_path.parent() {
                fs::create_dir_all(parent).ok()?;
                let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
            }
            let file = fs::OpenOptions::new()
                .create(true)
                .truncate(false)
                .read(true)
                .write(true)
                .open(&lock_path)
                .ok()?;
            let _ = fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o600));
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
            if rc != 0 {
                return None;
            }
            Some(Self { _file: file })
        })
        .await
        .ok()
        .flatten()
    }
}

impl ClientCredentials {
    pub fn default_path() -> anyhow::Result<PathBuf> {
        let dir = dirs::config_dir()
            .context("could not locate user config directory (HOME / XDG_CONFIG_HOME not set)")?
            .join("cx");
        Ok(dir.join("credentials.json"))
    }

    pub fn needs_proactive_refresh(&self) -> bool {
        self.refresh_token.is_some()
            && self
                .access_token_expires_at
                .is_some_and(|exp| now_unix_secs() + ACCESS_TOKEN_PROACTIVE_REFRESH_MARGIN_SECS >= exp)
    }

    /// Attempt to refresh the access token using the stored `refresh_token` (with rotation).
    /// Coordinates across concurrent local `cx` processes via an exclusive lockfile so two
    /// processes never race to consume the same single-use refresh token.
    /// Returns `true` if `self.access_token` was updated (either from disk or from `/v1/auth/cli/refresh`).
    pub async fn refresh_if_possible(&mut self, http: &reqwest::Client) -> bool {
        if self.refresh_token.is_none() {
            return false;
        }
        let _lock = CredentialsFileLock::acquire().await;

        // Re-check disk under the lock: a sibling process (e.g. `cx daemon` or another terminal)
        // may have already rotated the token while we were waiting.
        let disk_same_server = Self::load_saved()
            .ok()
            .filter(|disk| disk.server_url == self.server_url);

        if let Some(ref disk) = disk_same_server {
            if disk.access_token != self.access_token && !disk.needs_proactive_refresh() {
                self.access_token = disk.access_token.clone();
                self.access_token_expires_at = disk.access_token_expires_at;
                self.refresh_token = disk.refresh_token.clone();
                return true;
            }
        }

        let Some(rt) = disk_same_server
            .as_ref()
            .and_then(|d| d.refresh_token.clone())
            .or_else(|| self.refresh_token.clone())
        else {
            return false;
        };

        let resp = match http
            .post(format!("{}/v1/auth/cli/refresh", self.server_url))
            .json(&CliRefreshTokenRequest { refresh_token: rt })
            .send()
            .await
        {
            Ok(r) => r,
            Err(_) => return false,
        };

        if !resp.status().is_success() {
            return false;
        }

        let Ok(refreshed) = resp.json::<CliRefreshTokenResponse>().await else {
            return false;
        };

        self.access_token = refreshed.access_token;
        self.access_token_expires_at = Some(refreshed.access_token_expires_at);
        self.refresh_token = Some(refreshed.refresh_token);

        // Persist rotated credentials atomically, preserving non-token fields from disk if present.
        let mut to_save = disk_same_server.unwrap_or_else(|| self.clone());
        to_save.access_token = self.access_token.clone();
        to_save.access_token_expires_at = self.access_token_expires_at;
        to_save.refresh_token = self.refresh_token.clone();
        let _ = to_save.save();

        true
    }

    pub fn load_saved() -> anyhow::Result<Self> {
        let path = Self::default_path()?;
        let raw = match fs::read_to_string(&path) {
            Ok(raw) => raw,
            Err(e) if e.kind() == ErrorKind::NotFound => {
                bail!(
                    "not logged in (no credentials found at {})\n  hint: sign in with `cx login --server <url>` (or `cx login --server <url> --token <pat>`)",
                    path.display()
                );
            }
            Err(e) => {
                bail!(
                    "could not read credentials at {}: {e}\n  hint: check file permissions or sign in again with `cx login --server <url>`",
                    path.display()
                );
            }
        };
        serde_json::from_str(&raw).map_err(|e| {
            anyhow::anyhow!(
                "credentials file at {} is invalid ({e})\n  hint: reset with `cx logout` and sign in again with `cx login --server <url>`",
                path.display()
            )
        })
    }

    pub fn load() -> anyhow::Result<Self> {
        let env_server = std::env::var("CX_SERVER").ok();
        let env_token = std::env::var("CX_TOKEN").ok();
        let env_profile = std::env::var("CX_PROFILE").ok();
        let saved = Self::load_saved();
        resolve_credentials_from(
            saved,
            env_server.as_deref(),
            env_token.as_deref(),
            env_profile.as_deref(),
        )
    }

    pub fn save(&self) -> anyhow::Result<PathBuf> {
        let path = Self::default_path()?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
            fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
        }
        let json = serde_json::to_string_pretty(self)?;
        let tmp_path = path.with_extension(format!(
            "json.tmp.{}.{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        fs::write(&tmp_path, json)?;
        fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))?;
        fs::rename(&tmp_path, &path)?;
        Ok(path)
    }
}

/// Send an authenticated control-plane HTTP request with automatic proactive + reactive (HTTP 401)
/// refresh token rotation. Safe under concurrent callers within the same process and across
/// multiple local `cx` processes.
pub async fn send_authed_control_request<F>(
    http: &reqwest::Client,
    creds: &tokio::sync::RwLock<ClientCredentials>,
    build: F,
) -> anyhow::Result<reqwest::Response>
where
    F: Fn(&reqwest::Client, &str, &str) -> reqwest::RequestBuilder,
{
    if creds.read().await.needs_proactive_refresh() {
        let mut w = creds.write().await;
        if w.needs_proactive_refresh() {
            let _ = w.refresh_if_possible(http).await;
        }
    }

    let (server_url, token_used) = {
        let r = creds.read().await;
        (r.server_url.clone(), r.access_token.clone())
    };

    let resp = send_control_request(build(http, &server_url, &token_used), &server_url).await?;
    if resp.status() != reqwest::StatusCode::UNAUTHORIZED {
        return Ok(resp);
    }

    let retry_token = {
        let mut w = creds.write().await;
        if w.access_token != token_used {
            Some(w.access_token.clone())
        } else if w.refresh_if_possible(http).await {
            Some(w.access_token.clone())
        } else {
            None
        }
    };

    match retry_token {
        Some(new_token) => {
            send_control_request(build(http, &server_url, &new_token), &server_url).await
        }
        None => Ok(resp),
    }
}

fn format_groups(groups: &[String]) -> String {
    if groups.is_empty() {
        "(none)".to_string()
    } else {
        groups.join(", ")
    }
}

fn detect_device_hostname() -> Option<String> {
    if let Ok(raw) = fs::read_to_string("/etc/hostname") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    if let Ok(env_host) = std::env::var("HOSTNAME") {
        let trimmed = env_host.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    if let Ok(out) = std::process::Command::new("hostname").output()
        && out.status.success()
    {
        let text = String::from_utf8_lossy(&out.stdout);
        let trimmed = text.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    None
}

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn split_unix_ts(secs: i64) -> (i64, u64, i64, i64, i64) {
    let days = secs.div_euclid(86_400);
    let secs_of_day = secs.rem_euclid(86_400);
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    // Howard Hinnant's civil_from_days algorithm (exact proleptic Gregorian calendar).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (year, m, d as i64, hour * 3600 + minute * 60 + second, second)
}

pub(crate) fn format_unix_ts(secs: i64) -> String {
    let (year, m, d, tod, _) = split_unix_ts(secs);
    let hour = tod / 3_600;
    let minute = (tod % 3_600) / 60;
    format!("{year:04}-{m:02}-{d:02} {hour:02}:{minute:02}Z")
}

pub(crate) fn format_unix_ts_secs(secs: i64) -> String {
    let (year, m, d, tod, second) = split_unix_ts(secs);
    let hour = tod / 3_600;
    let minute = (tod % 3_600) / 60;
    format!("{year:04}-{m:02}-{d:02} {hour:02}:{minute:02}:{second:02}Z")
}

fn char_display_width(c: char) -> usize {
    if c.is_control()
        || matches!(
            c as u32,
            0x0300..=0x036F
                | 0x1AB0..=0x1AFF
                | 0x1DC0..=0x1DFF
                | 0x200B..=0x200F
                | 0x20D0..=0x20FF
                | 0xFE00..=0xFE0F
                | 0xFE20..=0xFE2F
                | 0xFEFF
        )
    {
        return 0;
    }
    if matches!(
        c as u32,
        0x1100..=0x115F
            | 0x2329..=0x232A
            | 0x2E80..=0x303E
            | 0x3040..=0x33BF
            | 0x3400..=0x4DBF
            | 0x4E00..=0xA4CF
            | 0xA960..=0xA97C
            | 0xAC00..=0xD7A3
            | 0xF900..=0xFAFF
            | 0xFE10..=0xFE19
            | 0xFE30..=0xFE6B
            | 0xFF01..=0xFF60
            | 0xFFE0..=0xFFE6
            | 0x1F300..=0x1FAFF
            | 0x20000..=0x3FFFD
    ) {
        return 2;
    }
    1
}

pub(crate) fn display_width(s: &str) -> usize {
    s.chars().map(char_display_width).sum()
}

fn detect_terminal_width() -> Option<usize> {
    if let Ok(cols_raw) = std::env::var("COLUMNS")
        && let Ok(w) = cols_raw.trim().parse::<usize>()
        && w > 0
    {
        return Some(w);
    }
    if unsafe { libc::isatty(libc::STDOUT_FILENO) } == 1 {
        let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
        if unsafe { libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &mut ws) } == 0
            && ws.ws_col > 0
        {
            return Some(ws.ws_col as usize);
        }
    }
    None
}

fn hard_wrap_segment(text: &str, max_col_width: usize) -> Vec<String> {
    if max_col_width == 0 || display_width(text) <= max_col_width {
        return vec![text.to_string()];
    }
    let mut lines = Vec::new();
    let mut cur = String::new();
    let mut cur_w = 0usize;
    for ch in text.chars() {
        let cw = char_display_width(ch);
        if !cur.is_empty() && cur_w + cw > max_col_width {
            lines.push(std::mem::take(&mut cur));
            cur_w = 0;
        }
        cur.push(ch);
        cur_w += cw;
    }
    if !cur.is_empty() {
        lines.push(cur);
    }
    lines
}

fn wrap_table_cell(cell: &str, max_col_width: usize) -> Vec<String> {
    if max_col_width == 0 || display_width(cell) <= max_col_width {
        return vec![cell.to_string()];
    }
    if !cell.contains(", ") {
        return hard_wrap_segment(cell, max_col_width);
    }

    let raw_parts: Vec<&str> = cell.split(", ").collect();
    let mut lines = Vec::new();
    let mut cur = String::new();
    let mut cur_w = 0usize;

    for (idx, part) in raw_parts.iter().enumerate() {
        let token = if idx + 1 < raw_parts.len() {
            format!("{part},")
        } else {
            (*part).to_string()
        };
        let token_w = display_width(&token);
        if token_w > max_col_width {
            if !cur.is_empty() {
                lines.push(std::mem::take(&mut cur));
                cur_w = 0;
            }
            lines.extend(hard_wrap_segment(&token, max_col_width));
        } else if cur.is_empty() {
            cur = token;
            cur_w = token_w;
        } else if cur_w + 1 + token_w <= max_col_width {
            cur.push(' ');
            cur.push_str(&token);
            cur_w += 1 + token_w;
        } else {
            lines.push(std::mem::take(&mut cur));
            cur = token;
            cur_w = token_w;
        }
    }
    if !cur.is_empty() {
        lines.push(cur);
    }
    if lines.is_empty() {
        vec![cell.to_string()]
    } else {
        lines
    }
}

pub(crate) fn format_table_with_width(
    headers: &[&str],
    rows: &[Vec<String>],
    max_width: Option<usize>,
) -> String {
    let cols = headers.len();
    if cols == 0 {
        return String::new();
    }
    let mut widths: Vec<usize> = headers.iter().map(|h| display_width(h)).collect();
    for row in rows {
        for (i, cell) in row.iter().enumerate().take(cols) {
            widths[i] = widths[i].max(display_width(cell));
        }
    }

    let min_widths: Vec<usize> = headers
        .iter()
        .enumerate()
        .map(|(i, h)| widths[i].min(display_width(h).max(10)))
        .collect();
    let gaps = 2 * cols.saturating_sub(1);
    if let Some(limit) = max_width
        && limit >= 40
    {
        while widths.iter().sum::<usize>() + gaps > limit {
            let Some((idx, _)) = widths
                .iter()
                .enumerate()
                .filter(|(i, w)| **w > min_widths[*i])
                .max_by_key(|(_, w)| **w)
            else {
                break;
            };
            widths[idx] -= 1;
        }
    }

    let mut out = String::new();
    let push_cells = |buf: &mut String, cells: &[&str]| {
        let mut line = String::new();
        for (i, &cell) in cells.iter().enumerate().take(cols) {
            if i > 0 {
                line.push_str("  ");
            }
            let pad = widths[i].saturating_sub(display_width(cell));
            line.push_str(cell);
            if i + 1 < cols {
                for _ in 0..pad {
                    line.push(' ');
                }
            }
        }
        buf.push_str(line.trim_end());
        buf.push('\n');
    };

    push_cells(&mut out, headers);
    for row in rows {
        let wrapped: Vec<Vec<String>> = (0..cols)
            .map(|i| {
                let cell = row.get(i).map(String::as_str).unwrap_or("");
                wrap_table_cell(cell, widths[i])
            })
            .collect();
        let max_lines = wrapped.iter().map(Vec::len).max().unwrap_or(1);
        for line_idx in 0..max_lines {
            let refs: Vec<&str> = wrapped
                .iter()
                .map(|col_lines| col_lines.get(line_idx).map(String::as_str).unwrap_or(""))
                .collect();
            push_cells(&mut out, &refs);
        }
    }
    out
}

pub(crate) fn format_table(headers: &[&str], rows: &[Vec<String>]) -> String {
    format_table_with_width(headers, rows, detect_terminal_width())
}

pub(crate) fn render_profiles_table(
    profiles: &[ProfileSummary],
    default_profile: Option<&str>,
) -> String {
    let rows: Vec<Vec<String>> = profiles
        .iter()
        .map(|p| {
            let marker = if default_profile == Some(p.name.as_str()) {
                "*"
            } else {
                " "
            };
            let plats = if p.platforms.is_empty() {
                "-".to_string()
            } else if p.platforms.len() <= 4 {
                p.platforms
                    .iter()
                    .map(|pl| pl.id.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            } else {
                let head = p.platforms[..4]
                    .iter()
                    .map(|pl| pl.id.as_str())
                    .collect::<Vec<_>>()
                    .join(", ");
                format!("{head} (+{} more)", p.platforms.len() - 4)
            };
            let hosts = match (p.inject_hosts.len(), p.server_tunnel_hosts.len()) {
                (0, 0) => "-".to_string(),
                (i, 0) => format!("{i} inject"),
                (0, t) => format!("{t} passthrough"),
                (i, t) => format!("{i} inject, {t} passthrough"),
            };
            let fallback = fallback_label(p.default_action).to_string();
            vec![marker.to_string(), p.name.clone(), plats, hosts, fallback]
        })
        .collect();
    format_table(&["", "PROFILE", "PLATFORMS", "HOSTS", "FALLBACK"], &rows)
}

pub(crate) fn render_tokens_table(tokens: &[ScopedTokenSummary], now_secs: i64) -> String {
    let rows: Vec<Vec<String>> = tokens
        .iter()
        .map(|t| {
            let profiles = match &t.allowed_profiles {
                None => "* (all)".to_string(),
                Some(list) if list.is_empty() => "-".to_string(),
                Some(list) => list.join(", "),
            };
            let status = if t.revoked_at.is_some() {
                "revoked"
            } else if t.expires_at <= now_secs {
                "expired"
            } else {
                "active"
            };
            vec![
                t.id.clone(),
                t.name.clone(),
                profiles,
                status.to_string(),
                format_unix_ts(t.created_at),
                format_unix_ts(t.expires_at),
            ]
        })
        .collect();
    format_table(
        &["ID", "NAME", "PROFILES", "STATUS", "CREATED", "EXPIRES"],
        &rows,
    )
}

pub(crate) fn render_virtual_keys_table(keys: &[VirtualKeySummary], now_secs: i64) -> String {
    let rows: Vec<Vec<String>> = keys
        .iter()
        .map(|k| {
            let status = if k.expires_at.is_some_and(|exp| exp <= now_secs) {
                "expired"
            } else {
                "active"
            };
            let expires = k
                .expires_at
                .map(format_unix_ts)
                .unwrap_or_else(|| "never".to_string());
            vec![
                k.id.clone(),
                k.profile_name.clone(),
                k.platform_id.clone(),
                status.to_string(),
                format_unix_ts(k.created_at),
                expires,
            ]
        })
        .collect();
    format_table(
        &["ID", "PROFILE", "PLATFORM", "STATUS", "CREATED", "EXPIRES"],
        &rows,
    )
}

fn try_open_browser(url: &str) -> bool {
    let has_gui = std::env::var_os("DISPLAY").is_some()
        || std::env::var_os("WAYLAND_DISPLAY").is_some();
    if !has_gui {
        return false;
    }
    std::process::Command::new("xdg-open")
        .arg(url)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .is_ok()
}

pub async fn cmd_login(
    server: Option<String>,
    token: Option<String>,
    quic_ca: Option<PathBuf>,
    default_profile: Option<String>,
) -> anyhow::Result<()> {
    let existing = ClientCredentials::load_saved().ok();
    let server_raw = server
        .or_else(|| existing.as_ref().map(|c| c.server_url.clone()))
        .ok_or_else(|| {
            anyhow::anyhow!(
                "missing --server <url> (and CX_SERVER is not set)\n  hint: run `cx login --server https://cx.example.com` (or export CX_SERVER=...)"
            )
        })?;
    let server_url = validate_server_url(&server_raw)?;

    // Validate --quic-ca early so typos fail immediately instead of later on `cx exec`.
    let resolved_quic_ca = if let Some(path) = quic_ca {
        if let Err(e) = fs::read_to_string(&path) {
            bail!(
                "cannot read --quic-ca file `{}` ({e})\n  hint: pass an existing PEM CA file with `cx login --quic-ca <path-to-ca.pem>`",
                path.display()
            );
        }
        Some(fs::canonicalize(&path).unwrap_or(path))
    } else {
        existing
            .as_ref()
            .filter(|c| c.server_url == server_url)
            .and_then(|c| c.quic_ca_path.clone())
    };

    let http = build_http_client();

    let (access_token, access_token_expires_at, refresh_token) = if let Some(tok) = token {
        let resp = send_control_request(
            http.get(format!("{server_url}/v1/whoami")).bearer_auth(&tok),
            &server_url,
        )
        .await?;
        if !resp.status().is_success() {
            let status = resp.status();
            let detail = resp.text().await.unwrap_or_default();
            let detail = detail.trim();
            let suffix = if detail.is_empty() {
                String::new()
            } else {
                format!(": {detail}")
            };
            if status.as_u16() == 401 {
                bail!(
                    "token authentication failed (HTTP 401){suffix}\n  hint: check that the token is valid and not revoked/expired, issue a new PAT in the Web Console, or sign in interactively with `cx login --server {server_url}`"
                );
            }
            bail!(
                "token authentication failed (HTTP {status}){suffix}\n  hint: verify the server URL and run `cx doctor`"
            );
        }
        let user: UserSummary = resp.json().await?;
        println!("Authenticated as {} ({})", user.email, user.display_name);
        (tok, None, None)
    } else {
        // Server-relayed OIDC login (works on headless Linux SSH and desktop!)
        let device_meta = CliLoginStartRequest {
            device_name: detect_device_hostname(),
            os: Some(std::env::consts::OS.to_string()),
            arch: Some(std::env::consts::ARCH.to_string()),
            cli_version: Some(env!("CARGO_PKG_VERSION").to_string()),
        };
        let start_resp = send_control_request(
            http.post(format!("{server_url}/v1/auth/cli/start"))
                .json(&device_meta),
            &server_url,
        )
        .await?;
        if !start_resp.status().is_success() {
            let status = start_resp.status();
            let detail = start_resp.text().await.unwrap_or_default();
            let detail = detail.trim();
            let suffix = if detail.is_empty() {
                String::new()
            } else {
                format!(": {detail}")
            };
            bail!(
                "OIDC login start failed (HTTP {status}){suffix}\n  hint: if OIDC is not enabled on this server, sign in with a PAT via `cx login --server {server_url} --token <pat>`"
            );
        }
        let start: CliLoginStartResponse = start_resp.json().await?;
        if try_open_browser(&start.verification_url) {
            println!("Opened browser to sign in. If it didn't open, visit:");
        } else {
            println!("Open this URL in any browser to sign in:");
        }
        println!("  {}", start.verification_url);
        println!("  Verification code: {}", start.user_code);
        println!("Waiting for approval...");

        let deadline = tokio::time::Instant::now() + Duration::from_secs(start.expires_in_secs);
        loop {
            if tokio::time::Instant::now() > deadline {
                bail!(
                    "login timed out waiting for browser approval\n  hint: run `cx login --server {server_url}` to start a new login"
                );
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
            let poll_resp = send_control_request(
                http.post(format!("{server_url}/v1/auth/cli/poll"))
                    .json(&CliLoginPollRequest {
                        login_id: start.login_id.clone(),
                        poll_secret: start.poll_secret.clone(),
                    }),
                &server_url,
            )
            .await?;
            let poll: CliLoginPollResponse =
                ensure_ok(poll_resp, "poll CLI login", &server_url, None)
                    .await?
                    .json()
                    .await?;

            match poll.status.as_str() {
                "approved" => {
                    let tok = poll
                        .access_token
                        .context("server approved login without access_token")?;
                    if let Some(user) = poll.user {
                        println!("Signed in as {} ({})", user.email, user.display_name);
                    }
                    break (tok, poll.access_token_expires_at, poll.refresh_token);
                }
                "expired" => bail!(
                    "login code expired\n  hint: run `cx login --server {server_url}` to try again"
                ),
                _ => continue,
            }
        }
    };

    // Auto-select default profile when omitted: keep previous if still valid,
    // otherwise pick the sole profile or "default" if available.
    let explicit_profile = default_profile.clone();
    let mut resolved_default_profile = default_profile.or_else(|| {
        existing
            .as_ref()
            .filter(|c| c.server_url == server_url)
            .and_then(|c| c.default_profile.clone())
    });
    if let Ok(resp) = http
        .get(format!("{server_url}/v1/profiles"))
        .bearer_auth(&access_token)
        .send()
        .await
        && let Ok(profiles) = resp.json::<Vec<ProfileSummary>>().await
        && !profiles.is_empty()
    {
        if let Some(ref current) = resolved_default_profile {
            if !profiles.iter().any(|p| &p.name == current) {
                if explicit_profile.as_deref() == Some(current.as_str()) {
                    let avail = profiles
                        .iter()
                        .map(|p| p.name.as_str())
                        .collect::<Vec<_>>()
                        .join(", ");
                    eprintln!(
                        "warning: requested --default-profile `{current}` was not found (available: {avail})"
                    );
                }
                resolved_default_profile = None;
            }
        }
        if resolved_default_profile.is_none() {
            if profiles.len() == 1 {
                resolved_default_profile = Some(profiles[0].name.clone());
            } else if let Some(def) = profiles.iter().find(|p| p.name == "default") {
                resolved_default_profile = Some(def.name.clone());
            }
        }
    }

    let creds = ClientCredentials {
        server_url,
        access_token,
        access_token_expires_at,
        refresh_token,
        quic_ca_path: resolved_quic_ca,
        default_profile: resolved_default_profile.clone(),
    };
    let saved = creds.save()?;
    println!("Credentials saved to {} (mode 0600)", saved.display());
    if let Some(prof) = resolved_default_profile {
        println!("Default profile: {prof}");
        println!("Try: cx exec <command>  (or: cx profile list)");
    } else {
        println!("Run `cx profile list` and `cx profile use <name>` to set a default profile.");
    }
    Ok(())
}

pub async fn cmd_logout() -> anyhow::Result<()> {
    let path = ClientCredentials::default_path()?;
    if path.exists() {
        if let Ok(creds) = ClientCredentials::load_saved()
            && (creds.refresh_token.is_some() || creds.access_token.starts_with("cx_at_"))
        {
            let http = build_http_client();
            let _ = tokio::time::timeout(
                Duration::from_secs(3),
                http.post(format!("{}/v1/auth/cli/logout", creds.server_url))
                    .bearer_auth(&creds.access_token)
                    .json(&CliLogoutRequest {
                        refresh_token: creds.refresh_token,
                    })
                    .send(),
            )
            .await;
        }
        fs::remove_file(&path)?;
        println!("Signed out (removed {}).", path.display());
    } else {
        println!("Already signed out.");
    }
    Ok(())
}

pub(crate) fn suggest_env_var(platform: &str) -> String {
    let mut out = String::new();
    let mut prev_underscore = true;
    for ch in platform.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_uppercase());
            prev_underscore = false;
        } else if !prev_underscore {
            out.push('_');
            prev_underscore = true;
        }
    }
    let trimmed = out.trim_matches('_');
    if trimmed.is_empty() {
        "API_TOKEN".to_string()
    } else {
        format!("{trimmed}_TOKEN")
    }
}

#[derive(Serialize)]
struct WhoamiOutput {
    server_url: String,
    default_profile: Option<String>,
    id: String,
    email: String,
    display_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    avatar_url: Option<String>,
    groups: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    admin: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    encryption_ready: Option<bool>,
}

pub async fn cmd_whoami(json: bool) -> anyhow::Result<()> {
    let api = ApiClient::from_env()?;
    let user: UserSummary = api.get_json("/v1/whoami", "whoami", None).await?;
    let console: Option<ConsoleContext> = match api.request_raw(reqwest::Method::GET, "/v1/console").await {
        Ok(resp) if resp.status().is_success() => resp.json().await.ok(),
        _ => None,
    };
    let admin = console.as_ref().map(|c| c.admin);
    let encryption_ready = console.as_ref().map(|c| c.encryption_ready);

    if json {
        return print_json(&WhoamiOutput {
            server_url: api.server_url().to_string(),
            default_profile: api.default_profile().map(str::to_string),
            id: user.id,
            email: user.email,
            display_name: user.display_name,
            avatar_url: user.avatar_url,
            groups: user.groups,
            admin,
            encryption_ready,
        });
    }

    println!("Server:          {}", api.server_url());
    println!("User:            {} ({})", user.email, user.display_name);
    println!("ID:              {}", user.id);
    println!("Groups:          {}", format_groups(&user.groups));
    println!(
        "Default profile: {}",
        api.default_profile().unwrap_or("(not set)")
    );
    if let Some(is_admin) = admin {
        println!("Admin:           {}", if is_admin { "yes" } else { "no" });
    }
    if let Some(enc) = encryption_ready {
        println!(
            "Encryption:      {}",
            if enc { "ready" } else { "not configured" }
        );
    }
    Ok(())
}

pub async fn cmd_profile_list(json: bool) -> anyhow::Result<()> {
    let api = ApiClient::from_env()?;
    let profiles: Vec<ProfileSummary> = api.get_json("/v1/profiles", "list profiles", None).await?;
    if json {
        return print_json(&profiles);
    }
    if profiles.is_empty() {
        println!("No profiles available for your account.");
        return Ok(());
    }
    print!(
        "{}",
        render_profiles_table(&profiles, api.default_profile())
    );
    Ok(())
}

pub async fn cmd_profile_use(name: String) -> anyhow::Result<()> {
    let api = ApiClient::from_env()?;
    let profiles: Vec<ProfileSummary> = api.get_json("/v1/profiles", "list profiles", None).await?;
    if !profiles.iter().any(|p| p.name == name) {
        let available: Vec<&str> = profiles.iter().map(|p| p.name.as_str()).collect();
        if available.is_empty() {
            bail!(
                "profile `{name}` not found (no profiles are accessible to your account)\n  hint: check your identity and groups with `cx whoami`"
            );
        }
        bail!(
            "profile `{name}` not found or not accessible (available: {})\n  hint: run `cx profile list` to inspect profiles, then `cx profile use <name>`",
            available.join(", ")
        );
    }
    let mut saved = ClientCredentials::load_saved().map_err(|_| {
        anyhow::anyhow!(
            "cannot persist default profile without saved credentials\n  hint: sign in with `cx login --server {} --default-profile {name}` or set CX_PROFILE={name}",
            api.server_url()
        )
    })?;
    saved.default_profile = Some(name.clone());
    saved.save()?;
    println!("Default profile set to `{name}`.");
    Ok(())
}

pub async fn cmd_key_create(
    profile_opt: Option<String>,
    platform: Option<String>,
    ttl_secs: Option<u64>,
    json: bool,
) -> anyhow::Result<()> {
    let api = ApiClient::from_env()?;
    let profile = api.resolve_profile(profile_opt)?;
    let resp: CreateVirtualKeyResponse = api
        .post_json(
            "/v1/virtual-keys",
            &CreateVirtualKeyRequest {
                profile,
                platform,
                ttl_secs,
            },
            "create virtual key",
            Some("run `cx profile list` to check available profiles and platform IDs"),
        )
        .await?;
    if json {
        return print_json(&resp);
    }
    let env_var = suggest_env_var(&resp.platform);
    println!(
        "Virtual key created (id: {}, profile: {}, platform: {}):",
        resp.id, resp.profile, resp.platform
    );
    println!("  {}", resp.virtual_key);
    println!("  export {env_var}=\"{}\"", resp.virtual_key);
    if let Some(exp) = resp.expires_at {
        println!("Expires: {}", format_unix_ts(exp));
    }
    println!("Note: this key is a harmless placeholder; it only works when executed via `cx exec`.");
    Ok(())
}

pub async fn cmd_key_list(profile: Option<String>, json: bool) -> anyhow::Result<()> {
    let api = ApiClient::from_env()?;
    let query: Vec<(&str, &str)> = profile
        .as_deref()
        .map(|p| vec![("profile", p)])
        .unwrap_or_default();
    let keys: Vec<VirtualKeySummary> = api
        .get_json_query(
            "/v1/virtual-keys",
            &query,
            "list virtual keys",
            Some("run `cx profile list` to check accessible profiles"),
        )
        .await?;
    if json {
        return print_json(&keys);
    }
    if keys.is_empty() {
        if let Some(prof) = profile {
            println!(
                "No virtual keys found for profile `{prof}`. Create one with `cx key create -p {prof}`."
            );
        } else {
            println!("No virtual keys found. Create one with `cx key create`.");
        }
        return Ok(());
    }
    print!("{}", render_virtual_keys_table(&keys, now_unix_secs()));
    Ok(())
}

pub async fn cmd_key_revoke(id: String) -> anyhow::Result<()> {
    let id = validate_id_segment(&id, "virtual key", "cx key list")?;
    let api = ApiClient::from_env()?;
    api.delete(
        &format!("/v1/virtual-keys/{id}"),
        &format!("revoke virtual key `{id}`"),
        Some("run `cx key list` to view active virtual keys and their IDs"),
    )
    .await?;
    println!("Revoked virtual key `{id}`.");
    Ok(())
}

pub async fn cmd_token_create(
    name: String,
    mut profiles: Vec<String>,
    ttl_secs: Option<u64>,
    json: bool,
) -> anyhow::Result<()> {
    let api = ApiClient::from_env()?;
    if profiles.is_empty() {
        if let Some(def) = api.default_profile() {
            profiles.push(def.to_string());
        } else {
            bail!(
                "no profiles specified and no default profile is configured\n  hint: pass `--profiles <p1,p2>` or set a default profile with `cx profile use <name>`"
            );
        }
    }
    let resp: CreateScopedTokenResponse = api
        .post_json(
            "/v1/tokens",
            &CreateScopedTokenRequest {
                name,
                profiles: profiles.clone(),
                ttl_secs,
            },
            "create scoped token",
            Some("run `cx profile list` to verify accessible profile names"),
        )
        .await?;
    if json {
        return print_json(&resp);
    }
    println!(
        "Scoped access token created (id: {}, expires: {}):",
        resp.id,
        format_unix_ts(resp.expires_at)
    );
    println!("  {}", resp.token);
    if let Some(first_profile) = profiles.first() {
        println!(
            "  cx login --server \"{}\" --token \"{}\" --default-profile \"{}\"",
            api.server_url(),
            resp.token,
            first_profile
        );
    }
    Ok(())
}

pub async fn cmd_token_list(json: bool) -> anyhow::Result<()> {
    let api = ApiClient::from_env()?;
    let tokens: Vec<ScopedTokenSummary> =
        api.get_json("/v1/tokens", "list scoped tokens", None).await?;
    if json {
        return print_json(&tokens);
    }
    if tokens.is_empty() {
        println!("No scoped access tokens found. Create one with `cx token create --name <name>`.");
        return Ok(());
    }
    print!("{}", render_tokens_table(&tokens, now_unix_secs()));
    Ok(())
}

pub async fn cmd_token_revoke(id: String) -> anyhow::Result<()> {
    let id = validate_id_segment(&id, "token", "cx token list")?;
    let api = ApiClient::from_env()?;
    api.delete(
        &format!("/v1/tokens/{id}"),
        &format!("revoke scoped token `{id}`"),
        Some("run `cx token list` to view your tokens and their IDs"),
    )
    .await?;
    println!("Revoked scoped access token `{id}`.");
    Ok(())
}

pub async fn cmd_exec(
    profile_opt: Option<String>,
    mode: InterceptMode,
    allow_host_keyring: bool,
    cmd: Vec<String>,
) -> anyhow::Result<i32> {
    let creds = tokio::sync::RwLock::new(ClientCredentials::load()?);
    let http = build_http_client();
    let (server_url, default_profile, quic_ca_path) = {
        let r = creds.read().await;
        (
            r.server_url.clone(),
            r.default_profile.clone(),
            r.quic_ca_path.clone(),
        )
    };
    let profile = match profile_opt.or(default_profile) {
        Some(p) => p,
        None => {
            let hint = match send_authed_control_request(&http, &creds, |h, base, tok| {
                h.get(format!("{base}/v1/profiles")).bearer_auth(tok)
            })
            .await
            {
                Ok(resp) if resp.status().is_success() => resp
                    .json::<Vec<ProfileSummary>>()
                    .await
                    .ok()
                    .map(|list| {
                        list.into_iter()
                            .map(|p| p.name)
                            .collect::<Vec<_>>()
                            .join(", ")
                    })
                    .filter(|s| !s.is_empty()),
                _ => None,
            };
            if let Some(names) = hint {
                bail!(
                    "no profile specified and no default profile is configured (available: {names})\n  hint: pass `-p <name>`, set CX_PROFILE, or run `cx profile use <name>`"
                );
            }
            bail!(
                "no profile specified and no default profile is configured\n  hint: pass `-p <name>`, set CX_PROFILE, or run `cx profile list` and `cx profile use <name>`"
            );
        }
    };

    let resp = send_authed_control_request(&http, &creds, |h, base, tok| {
        h.post(format!("{base}/v1/sessions"))
            .bearer_auth(tok)
            .json(&CreateSessionRequest {
                profile: profile.clone(),
            })
    })
    .await?;
    let session: CreateSessionResponse = ensure_ok(
        resp,
        &format!("create cx session for profile `{profile}`"),
        &server_url,
        Some("run `cx profile list` to see available profiles, or switch default with `cx profile use <name>`"),
    )
    .await?
    .json()
    .await?;

    let quic_ca_pem = match quic_ca_path.as_ref() {
        Some(path) => match fs::read_to_string(path) {
            Ok(pem) => Some(pem),
            Err(e) => bail!(
                "failed to read configured --quic-ca file `{}` ({e})\n  hint: update the CA path with `cx login --quic-ca <path-to-ca.pem>`",
                path.display()
            ),
        },
        None => None,
    };

    let code = execute_command_with_options(&session, quic_ca_pem, mode, allow_host_keyring, &cmd).await?;

    // Best-effort immediate session revocation on exit
    let access_token = creds.read().await.access_token.clone();
    let _ = http
        .delete(format!(
            "{}/v1/sessions/{}",
            server_url, session.session_id
        ))
        .bearer_auth(&access_token)
        .send()
        .await;

    Ok(code)
}

pub fn cmd_git_credential(op: Option<&str>) {
    if op != Some("get") {
        return;
    }
    // Parse `host=...` from git credential stdin
    let mut requested_host = String::new();
    let mut input = String::new();
    if std::io::Read::read_to_string(&mut std::io::stdin(), &mut input).is_ok() {
        for line in input.lines() {
            if let Some(h) = line.strip_prefix("host=") {
                requested_host = h.trim().to_ascii_lowercase();
                break;
            }
        }
    }
    if let Ok(raw_map) = std::env::var("CX_GIT_CRED_MAP") {
        if let Ok(map) =
            serde_json::from_str::<std::collections::BTreeMap<String, serde_json::Value>>(&raw_map)
        {
            let entry = if !requested_host.is_empty() {
                map.get(&requested_host)
            } else if map.len() == 1 {
                map.values().next()
            } else {
                None
            };
            if let Some(entry) = entry {
                if let (Some(user), Some(vkey)) = (
                    entry.get("user").and_then(|v| v.as_str()),
                    entry.get("vkey").and_then(|v| v.as_str()),
                ) {
                    println!("username={user}");
                    println!("password={vkey}");
                    return;
                }
            }
        }
    }
    if let (Ok(user), Ok(vkey)) = (
        std::env::var("CX_GIT_CRED_USER"),
        std::env::var("CX_GIT_CRED_VKEY"),
    ) {
        println!("username={user}");
        println!("password={vkey}");
    }
}

#[derive(Serialize)]
struct DoctorNetnsReport {
    tun_accessible: bool,
    unshare_works: bool,
    apparmor_restrict_userns: bool,
    details: String,
}

#[derive(Serialize)]
struct DoctorReport {
    netns: DoctorNetnsReport,
    logged_in: bool,
    server_url: Option<String>,
    default_profile: Option<String>,
    quic_ca_path: Option<String>,
    quic_ca_ok: Option<bool>,
    control_plane_ok: Option<bool>,
    control_plane_latency_ms: Option<u64>,
    control_plane_error: Option<String>,
    auth_ok: Option<bool>,
    user_email: Option<String>,
    auth_error: Option<String>,
}

pub async fn cmd_doctor(json: bool) -> anyhow::Result<()> {
    let diag = diagnose_netns();

    if json {
        let mut report = DoctorReport {
            netns: DoctorNetnsReport {
                tun_accessible: diag.tun_accessible,
                unshare_works: diag.unshare_works,
                apparmor_restrict_userns: diag.apparmor_restrict_userns,
                details: diag.details.clone(),
            },
            logged_in: false,
            server_url: None,
            default_profile: None,
            quic_ca_path: None,
            quic_ca_ok: None,
            control_plane_ok: None,
            control_plane_latency_ms: None,
            control_plane_error: None,
            auth_ok: None,
            user_email: None,
            auth_error: None,
        };
        if let Ok(creds) = ClientCredentials::load() {
            report.logged_in = true;
            report.server_url = Some(creds.server_url.clone());
            report.default_profile = creds.default_profile.clone();
            if let Some(ref ca_path) = creds.quic_ca_path {
                report.quic_ca_path = Some(ca_path.display().to_string());
                report.quic_ca_ok = Some(fs::metadata(ca_path).is_ok());
            }
            let api = ApiClient::new(creds.clone());
            let (cp_ok, cp_ms, cp_err) = api.check_healthz().await;
            report.control_plane_ok = Some(cp_ok);
            report.control_plane_latency_ms = (cp_ms > 0).then_some(cp_ms);
            report.control_plane_error = cp_err;

            match api.request_raw(reqwest::Method::GET, "/v1/whoami").await {
                Ok(r) if r.status().is_success() => {
                    report.auth_ok = Some(true);
                    if let Ok(u) = r.json::<UserSummary>().await {
                        report.user_email = Some(u.email);
                    }
                }
                Ok(r) => {
                    report.auth_ok = Some(false);
                    report.auth_error = Some(format!("HTTP {}", r.status()));
                }
                Err(e) => {
                    report.auth_ok = Some(false);
                    report.auth_error = Some(e.to_string());
                }
            }
        }
        return print_json(&report);
    }

    println!("=== cx doctor (Linux) ===");
    println!(
        "  /dev/net/tun readable/writable: {}",
        if diag.tun_accessible { "OK" } else { "FAILED" }
    );
    println!(
        "  Unprivileged User+Net NS:       {} ({})",
        if diag.unshare_works { "OK" } else { "BLOCKED" },
        diag.details
    );
    println!("  Host Keyring / D-Bus isolation: OK (isolated by default; pass --allow-host-keyring to share)");

    if !diag.unshare_works && diag.apparmor_restrict_userns {
        let exe = std::env::current_exe()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|_| "/usr/local/bin/cx".into());
        println!("\n  [Hint] Ubuntu AppArmor restricts unprivileged userns (`apparmor_restrict_unprivileged_userns=1`).");
        println!("  To permanently enable Rootless NetNS transparent mode for `cx`, install /etc/apparmor.d/cx:");
        println!("    abi <abi/4.0>,");
        println!("    include <tunables/global>");
        println!("    profile cx {exe} flags=(unconfined) {{");
        println!("      userns,");
        println!("      @{{exec_path}} mrix,");
        println!("    }}");
        println!("  Then run: sudo apparmor_parser -r /etc/apparmor.d/cx");
        println!("  Or run with `cx exec --mode proxy ...` in restricted environments.");
    }

    match ClientCredentials::load() {
        Ok(creds) => {
            println!("\n  Configured server: {}", creds.server_url);
            println!(
                "  Default profile:   {}",
                creds.default_profile.as_deref().unwrap_or("(not set)")
            );
            if let Some(ref ca_path) = creds.quic_ca_path {
                if fs::metadata(ca_path).is_ok() {
                    println!("  QUIC CA file:      OK ({})", ca_path.display());
                } else {
                    println!(
                        "  QUIC CA file:      MISSING ({} — update with `cx login --quic-ca <path>`)",
                        ca_path.display()
                    );
                }
            }
            let http = build_http_client();
            match http
                .get(format!("{}/healthz", creds.server_url))
                .timeout(Duration::from_secs(5))
                .send()
                .await
            {
                Ok(r) if r.status().is_success() => println!("  Control plane:     OK"),
                Ok(r) => println!("  Control plane:     HTTP {}", r.status()),
                Err(e) => println!(
                    "  Control plane:     FAILED ({} — verify server URL with `cx login --server <url>`)",
                    format_reqwest_cause(&e)
                ),
            }
            let api = ApiClient::new(creds.clone());
            match api.request_raw(reqwest::Method::GET, "/v1/whoami").await {
                Ok(r) if r.status().is_success() => {
                    if let Ok(u) = r.json::<UserSummary>().await {
                        println!("  Authentication:    OK ({})", u.email);
                    } else {
                        println!("  Authentication:    OK");
                    }
                    if creds.default_profile.is_none() {
                        println!(
                            "  [Hint] No default profile set; run `cx profile list` and `cx profile use <name>`."
                        );
                    }
                }
                Ok(r) => println!(
                    "  Authentication:    FAILED (HTTP {} — run `cx login` to re-authenticate)",
                    r.status()
                ),
                Err(e) => println!("  Authentication:    FAILED ({e})"),
            }
        }
        Err(_) => {
            println!("\n  Not logged in yet (`cx login --server <url>`).");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use cx_protocol::{DefaultRouteAction, ProfilePlatformSummary};

    #[test]
    fn unix_ts_formatting_is_exact() {
        assert_eq!(format_unix_ts(0), "1970-01-01 00:00Z");
        assert_eq!(format_unix_ts(1_700_000_000), "2023-11-14 22:13Z");
        assert_eq!(format_unix_ts(1_709_164_800), "2024-02-29 00:00Z");
        assert_eq!(format_unix_ts(951_782_400), "2000-02-29 00:00Z");
        assert_eq!(format_unix_ts(1_796_920_800), "2026-12-10 16:40Z");
    }

    #[test]
    fn validate_server_url_checks_scheme_and_trims() {
        assert_eq!(
            validate_server_url("https://cx.example.com/").unwrap(),
            "https://cx.example.com"
        );
        assert_eq!(
            validate_server_url("  http://127.0.0.1:8080///  ").unwrap(),
            "http://127.0.0.1:8080"
        );
        let err = validate_server_url("127.0.0.1:8080").unwrap_err().to_string();
        assert!(err.contains("cx login --server"), "got: {err}");
        assert!(validate_server_url("ftp://example.com").is_err());
        assert!(validate_server_url("https://").is_err());
    }

    #[test]
    fn validate_id_segment_rejects_traversal_and_blank() {
        assert_eq!(
            validate_id_segment("550e8400-e29b-41d4-a716-446655440000", "token", "cx token list")
                .unwrap(),
            "550e8400-e29b-41d4-a716-446655440000"
        );
        assert_eq!(
            validate_id_segment("my.profile", "profile", "cx profile list").unwrap(),
            "my.profile"
        );
        assert!(validate_id_segment("", "token", "cx token list").is_err());
        assert!(validate_id_segment(".", "profile", "cx profile list").is_err());
        assert!(validate_id_segment("..", "profile", "cx profile list").is_err());
        assert!(validate_id_segment(" . ", "token", "cx token list").is_err());
        assert!(validate_id_segment(" .. ", "token", "cx token list").is_err());
        assert!(validate_id_segment("../other", "token", "cx token list").is_err());
        assert!(validate_id_segment("a?b=c", "key", "cx key list").is_err());
    }

    #[test]
    fn render_profiles_table_aligns_columns() {
        let profiles = vec![
            ProfileSummary {
                name: "dev".into(),
                description: String::new(),
                platforms: vec![ProfilePlatformSummary {
                    id: "github".into(),
                    provider_id: "github".into(),
                    inject_hosts: vec!["api.github.com".into(), "github.com".into()],
                    server_tunnel_hosts: vec!["*.githubusercontent.com".into()],
                }],
                inject_hosts: vec!["api.github.com".into(), "github.com".into()],
                server_tunnel_hosts: vec!["*.githubusercontent.com".into()],
                default_action: DefaultRouteAction::ClientPassthrough,
            },
            ProfileSummary {
                name: "production-west".into(),
                description: String::new(),
                platforms: vec![],
                inject_hosts: vec![],
                server_tunnel_hosts: vec![],
                default_action: DefaultRouteAction::Deny,
            },
        ];
        let table = render_profiles_table(&profiles, Some("dev"));
        let lines: Vec<&str> = table.lines().collect();
        assert_eq!(lines.len(), 3);
        assert_eq!(
            lines[0],
            "   PROFILE          PLATFORMS  HOSTS                    FALLBACK"
        );
        assert_eq!(
            lines[1],
            "*  dev              github     2 inject, 1 passthrough  client-passthrough"
        );
        assert_eq!(
            lines[2],
            "   production-west  -          -                        deny"
        );
    }

    #[test]
    fn format_table_aligns_cjk_wide_characters() {
        let rows = vec![
            vec!["forgejo".into(), "Forgejo".into(), "builtin".into()],
            vec!["generic-http".into(), "自定义 HTTP".into(), "builtin".into()],
        ];
        let table = format_table_with_width(&["ID", "NAME", "SOURCE"], &rows, None);
        let lines: Vec<&str> = table.lines().collect();
        assert_eq!(lines.len(), 3);
        let col_offset = |line: &str| {
            let byte_idx = line.find("builtin").unwrap();
            display_width(&line[..byte_idx])
        };
        assert_eq!(col_offset(lines[1]), col_offset(lines[2]));
    }

    #[test]
    fn format_table_with_width_wraps_long_host_lists_with_hanging_indent() {
        let rows = vec![vec![
            "github".into(),
            "api.github.com, uploads.github.com, github.com".into(),
            "1/1 ready".into(),
        ]];
        let table = format_table_with_width(&["ID", "INJECT HOSTS", "SECRETS"], &rows, Some(48));
        let lines: Vec<&str> = table.lines().collect();
        assert!(lines.len() >= 3, "expected wrapped continuation lines, got:\n{table}");
        let header_hosts_col = lines[0].find("INJECT HOSTS").unwrap();
        let header_secrets_col = lines[0].find("SECRETS").unwrap();
        assert_eq!(lines[1].find("1/1 ready").unwrap(), header_secrets_col);
        assert!(lines[2][..header_hosts_col].chars().all(|c| c == ' '));
        assert!(!lines[2][header_hosts_col..].trim_start().is_empty());
        assert!(!lines[2][header_hosts_col..].starts_with(' '));
    }

    #[test]
    fn render_tokens_table_formats_status_and_scope() {
        let now = 1_700_000_000;
        let tokens = vec![
            ScopedTokenSummary {
                id: "tok-1".into(),
                name: "ci-bot".into(),
                allowed_profiles: Some(vec!["dev".into(), "staging".into()]),
                created_at: now - 3600,
                expires_at: now + 3600,
                revoked_at: None,
            },
            ScopedTokenSummary {
                id: "tok-2".into(),
                name: "old-key".into(),
                allowed_profiles: None,
                created_at: now - 7200,
                expires_at: now - 60,
                revoked_at: None,
            },
            ScopedTokenSummary {
                id: "tok-3".into(),
                name: "revoked-key".into(),
                allowed_profiles: Some(vec!["prod".into()]),
                created_at: now - 7200,
                expires_at: now + 7200,
                revoked_at: Some(now - 30),
            },
        ];
        let table = render_tokens_table(&tokens, now);
        let lines: Vec<&str> = table.lines().collect();
        assert_eq!(lines.len(), 4);
        assert!(lines[0].starts_with("ID     NAME"));
        assert!(lines[1].contains("dev, staging") && lines[1].contains("active"));
        assert!(lines[2].contains("* (all)") && lines[2].contains("expired"));
        assert!(lines[3].contains("prod") && lines[3].contains("revoked"));
    }

    #[test]
    fn render_virtual_keys_table_formats_status_and_expiry() {
        let now = 1_700_000_000;
        let keys = vec![
            VirtualKeySummary {
                id: "vk-1".into(),
                profile_name: "dev".into(),
                platform_id: "github".into(),
                created_at: now - 600,
                expires_at: None,
            },
            VirtualKeySummary {
                id: "vk-2".into(),
                profile_name: "staging".into(),
                platform_id: "openai".into(),
                created_at: now - 3600,
                expires_at: Some(now - 10),
            },
        ];
        let table = render_virtual_keys_table(&keys, now);
        let lines: Vec<&str> = table.lines().collect();
        assert_eq!(lines.len(), 3);
        assert!(lines[0].starts_with("ID    PROFILE"));
        assert!(lines[1].contains("active") && lines[1].ends_with("never"));
        assert!(lines[2].contains("expired") && lines[2].contains("2023-11-14"));
    }

    #[test]
    fn suggest_env_var_normalizes_platform_ids() {
        assert_eq!(suggest_env_var("github"), "GITHUB_TOKEN");
        assert_eq!(suggest_env_var("my-custom.api"), "MY_CUSTOM_API_TOKEN");
        assert_eq!(suggest_env_var("___"), "API_TOKEN");
    }
}
