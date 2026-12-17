use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, bail};
use cx_protocol::{
    CliLoginPollRequest, CliLoginPollResponse, CliLoginStartResponse, CreateScopedTokenRequest,
    CreateScopedTokenResponse, CreateSessionRequest, CreateSessionResponse,
    CreateVirtualKeyRequest, CreateVirtualKeyResponse, ProfileSummary, ScopedTokenSummary,
    UserSummary, VirtualKeySummary,
};
use serde::{Deserialize, Serialize};

use crate::netns::diagnose_netns;
use crate::runner::{InterceptMode, execute_command_with_options};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientCredentials {
    pub server_url: String,
    pub access_token: String,
    #[serde(default)]
    pub quic_ca_path: Option<PathBuf>,
    #[serde(default)]
    pub default_profile: Option<String>,
}

impl ClientCredentials {
    pub fn default_path() -> anyhow::Result<PathBuf> {
        let dir = dirs::config_dir()
            .context("could not locate user config directory (HOME / XDG_CONFIG_HOME not set)")?
            .join("cx");
        Ok(dir.join("credentials.json"))
    }

    pub fn load() -> anyhow::Result<Self> {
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

    pub fn save(&self) -> anyhow::Result<PathBuf> {
        let path = Self::default_path()?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
            fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
        }
        let json = serde_json::to_string_pretty(self)?;
        fs::write(&path, json)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        Ok(path)
    }
}

fn build_http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .build()
        .unwrap_or_else(|_| reqwest::Client::new())
}

fn validate_server_url(raw: &str) -> anyhow::Result<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    let rest = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"));
    match rest {
        Some(r) if !r.is_empty() && !r.starts_with('/') && !r.contains(char::is_whitespace) => {
            Ok(trimmed.to_string())
        }
        _ => bail!(
            "invalid server URL `{raw}`: expected an http:// or https:// URL\n  hint: run `cx login --server https://cx.example.com`"
        ),
    }
}

fn validate_id_segment<'a>(id: &'a str, kind: &str, list_cmd: &str) -> anyhow::Result<&'a str> {
    let trimmed = id.trim();
    if trimmed.is_empty()
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.contains(char::is_whitespace)
    {
        bail!("invalid {kind} ID `{id}`\n  hint: run `{list_cmd}` to see valid IDs");
    }
    Ok(trimmed)
}

fn format_reqwest_cause(err: &reqwest::Error) -> String {
    let mut current: Option<&dyn std::error::Error> = Some(err);
    let mut deepest = err.to_string();
    while let Some(src) = current {
        deepest = src.to_string();
        current = src.source();
    }
    deepest
}

async fn send_control_request(
    req: reqwest::RequestBuilder,
    server_url: &str,
) -> anyhow::Result<reqwest::Response> {
    req.send().await.map_err(|e| {
        let cause = format_reqwest_cause(&e);
        if e.is_timeout() {
            anyhow::anyhow!(
                "timed out reaching cx-server at {server_url} ({cause})\n  hint: verify cx-server is running and reachable, check the URL with `cx login --server <url>`, or run `cx doctor`"
            )
        } else if e.is_connect() {
            anyhow::anyhow!(
                "could not connect to cx-server at {server_url} ({cause})\n  hint: check that cx-server is running and the URL is correct (`cx login --server <url>`), or run `cx doctor`"
            )
        } else {
            anyhow::anyhow!(
                "request to cx-server at {server_url} failed ({cause})\n  hint: verify connectivity with `cx doctor`"
            )
        }
    })
}

fn format_groups(groups: &[String]) -> String {
    if groups.is_empty() {
        "(none)".to_string()
    } else {
        groups.join(", ")
    }
}

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub(crate) fn format_unix_ts(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let secs_of_day = secs.rem_euclid(86_400);
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;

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
    format!("{year:04}-{m:02}-{d:02} {hour:02}:{minute:02}Z")
}

pub(crate) fn format_table(headers: &[&str], rows: &[Vec<String>]) -> String {
    let cols = headers.len();
    let mut widths: Vec<usize> = headers.iter().map(|h| h.chars().count()).collect();
    for row in rows {
        for (i, cell) in row.iter().enumerate().take(cols) {
            widths[i] = widths[i].max(cell.chars().count());
        }
    }

    let mut out = String::new();
    let write_row = |buf: &mut String, cells: &[&str]| {
        let mut line = String::new();
        for (i, &cell) in cells.iter().enumerate().take(cols) {
            if i > 0 {
                line.push_str("  ");
            }
            let pad = widths[i].saturating_sub(cell.chars().count());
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

    write_row(&mut out, headers);
    for row in rows {
        let refs: Vec<&str> = row.iter().map(String::as_str).collect();
        write_row(&mut out, &refs);
    }
    out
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
            } else {
                p.platforms
                    .iter()
                    .map(|pl| pl.id.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let hosts = if p.inject_hosts.is_empty() {
                "-".to_string()
            } else {
                p.inject_hosts.join(", ")
            };
            vec![marker.to_string(), p.name.clone(), plats, hosts]
        })
        .collect();
    format_table(&["", "PROFILE", "PLATFORMS", "INJECT HOSTS"], &rows)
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
    let existing = ClientCredentials::load().ok();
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

    let access_token = if let Some(tok) = token {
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
        println!(
            "Authenticated as {} ({}) [groups: {}]",
            user.email,
            user.display_name,
            format_groups(&user.groups)
        );
        tok
    } else {
        // Server-relayed OIDC login (works on headless Linux SSH and desktop!)
        let start_resp = send_control_request(
            http.post(format!("{server_url}/v1/auth/cli/start")),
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
                        println!(
                            "Signed in as {} ({}) [groups: {}]",
                            user.email,
                            user.display_name,
                            format_groups(&user.groups)
                        );
                    }
                    break tok;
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

pub fn cmd_logout() -> anyhow::Result<()> {
    let path = ClientCredentials::default_path()?;
    if path.exists() {
        fs::remove_file(&path)?;
        println!("Signed out (removed {}).", path.display());
    } else {
        println!("Already signed out.");
    }
    Ok(())
}

async fn ensure_ok(
    resp: reqwest::Response,
    action: &str,
    server_url: &str,
    hint_override: Option<&str>,
) -> anyhow::Result<reqwest::Response> {
    let status = resp.status();
    if status.is_success() {
        return Ok(resp);
    }
    let body = resp.text().await.unwrap_or_default();
    let detail = body.trim();
    let detail_suffix = if detail.is_empty() {
        String::new()
    } else {
        format!(": {detail}")
    };
    match status.as_u16() {
        401 => bail!(
            "{action} failed: authentication expired or invalid (HTTP 401){detail_suffix}\n  hint: sign in again with `cx login` (or `cx login --server {server_url} --token <pat>`)"
        ),
        403 => {
            let hint = hint_override.unwrap_or(
                "verify your account groups with `cx whoami` and accessible profiles with `cx profile list`",
            );
            bail!("{action} failed: access denied (HTTP 403){detail_suffix}\n  hint: {hint}");
        }
        404 => {
            let hint =
                hint_override.unwrap_or("run `cx profile list` to inspect available resources");
            bail!("{action} failed: not found (HTTP 404){detail_suffix}\n  hint: {hint}");
        }
        400 => {
            if let Some(hint) = hint_override {
                bail!("{action} failed (HTTP 400){detail_suffix}\n  hint: {hint}");
            }
            bail!("{action} failed (HTTP 400){detail_suffix}");
        }
        500..=599 => bail!(
            "{action} failed: cx-server error (HTTP {status}){detail_suffix}\n  hint: check server health with `cx doctor` or inspect cx-server logs"
        ),
        _ => {
            if let Some(hint) = hint_override {
                bail!("{action} failed (HTTP {status}){detail_suffix}\n  hint: {hint}");
            }
            bail!("{action} failed (HTTP {status}){detail_suffix}");
        }
    }
}

fn suggest_env_var(platform: &str) -> String {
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

pub async fn cmd_whoami() -> anyhow::Result<()> {
    let creds = ClientCredentials::load()?;
    let http = build_http_client();
    let resp = send_control_request(
        http.get(format!("{}/v1/whoami", creds.server_url))
            .bearer_auth(&creds.access_token),
        &creds.server_url,
    )
    .await?;
    let user: UserSummary = ensure_ok(resp, "whoami", &creds.server_url, None)
        .await?
        .json()
        .await?;
    println!("Server:          {}", creds.server_url);
    println!("User:            {} ({})", user.email, user.display_name);
    println!("ID:              {}", user.id);
    println!("Groups:          {}", format_groups(&user.groups));
    println!(
        "Default profile: {}",
        creds.default_profile.as_deref().unwrap_or("(not set)")
    );
    Ok(())
}

pub async fn cmd_profile_list() -> anyhow::Result<()> {
    let creds = ClientCredentials::load()?;
    let http = build_http_client();
    let resp = send_control_request(
        http.get(format!("{}/v1/profiles", creds.server_url))
            .bearer_auth(&creds.access_token),
        &creds.server_url,
    )
    .await?;
    let profiles: Vec<ProfileSummary> = ensure_ok(resp, "list profiles", &creds.server_url, None)
        .await?
        .json()
        .await?;
    if profiles.is_empty() {
        println!("No profiles available for your account.");
        return Ok(());
    }
    print!(
        "{}",
        render_profiles_table(&profiles, creds.default_profile.as_deref())
    );
    Ok(())
}

pub async fn cmd_profile_use(name: String) -> anyhow::Result<()> {
    let mut creds = ClientCredentials::load()?;
    let http = build_http_client();
    let resp = send_control_request(
        http.get(format!("{}/v1/profiles", creds.server_url))
            .bearer_auth(&creds.access_token),
        &creds.server_url,
    )
    .await?;
    let profiles: Vec<ProfileSummary> = ensure_ok(resp, "list profiles", &creds.server_url, None)
        .await?
        .json()
        .await?;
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
    creds.default_profile = Some(name.clone());
    creds.save()?;
    println!("Default profile set to `{name}`.");
    Ok(())
}

pub async fn cmd_key_create(
    profile_opt: Option<String>,
    platform: Option<String>,
    ttl_secs: Option<u64>,
) -> anyhow::Result<()> {
    let creds = ClientCredentials::load()?;
    let profile = profile_opt
        .or(creds.default_profile.clone())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "no profile specified and no default profile is configured\n  hint: pass `-p <name>`, set CX_PROFILE, or run `cx profile use <name>`"
            )
        })?;
    let http = build_http_client();
    let raw_resp = send_control_request(
        http.post(format!("{}/v1/virtual-keys", creds.server_url))
            .bearer_auth(&creds.access_token)
            .json(&CreateVirtualKeyRequest {
                profile,
                platform,
                ttl_secs,
            }),
        &creds.server_url,
    )
    .await?;
    let resp: CreateVirtualKeyResponse = ensure_ok(
        raw_resp,
        "create virtual key",
        &creds.server_url,
        Some("run `cx profile list` to check available profiles and platform IDs"),
    )
    .await?
    .json()
    .await?;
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

pub async fn cmd_key_list(profile: Option<String>) -> anyhow::Result<()> {
    let creds = ClientCredentials::load()?;
    let http = build_http_client();
    let mut req = http
        .get(format!("{}/v1/virtual-keys", creds.server_url))
        .bearer_auth(&creds.access_token);
    if let Some(ref prof) = profile {
        req = req.query(&[("profile", prof.as_str())]);
    }
    let resp = send_control_request(req, &creds.server_url).await?;
    let keys: Vec<VirtualKeySummary> = ensure_ok(
        resp,
        "list virtual keys",
        &creds.server_url,
        Some("run `cx profile list` to check accessible profiles"),
    )
    .await?
    .json()
    .await?;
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
    let creds = ClientCredentials::load()?;
    let http = build_http_client();
    let resp = send_control_request(
        http.delete(format!("{}/v1/virtual-keys/{id}", creds.server_url))
            .bearer_auth(&creds.access_token),
        &creds.server_url,
    )
    .await?;
    ensure_ok(
        resp,
        &format!("revoke virtual key `{id}`"),
        &creds.server_url,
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
) -> anyhow::Result<()> {
    let creds = ClientCredentials::load()?;
    if profiles.is_empty() {
        if let Some(def) = creds.default_profile.clone() {
            profiles.push(def);
        } else {
            bail!(
                "no profiles specified and no default profile is configured\n  hint: pass `--profiles <p1,p2>` or set a default profile with `cx profile use <name>`"
            );
        }
    }
    let http = build_http_client();
    let raw_resp = send_control_request(
        http.post(format!("{}/v1/tokens", creds.server_url))
            .bearer_auth(&creds.access_token)
            .json(&CreateScopedTokenRequest {
                name,
                profiles: profiles.clone(),
                ttl_secs,
            }),
        &creds.server_url,
    )
    .await?;
    let resp: CreateScopedTokenResponse = ensure_ok(
        raw_resp,
        "create scoped token",
        &creds.server_url,
        Some("run `cx profile list` to verify accessible profile names"),
    )
    .await?
    .json()
    .await?;
    println!(
        "Scoped access token created (id: {}, expires: {}):",
        resp.id,
        format_unix_ts(resp.expires_at)
    );
    println!("  {}", resp.token);
    if let Some(first_profile) = profiles.first() {
        println!(
            "  cx login --server \"{}\" --token \"{}\" --default-profile \"{}\"",
            creds.server_url, resp.token, first_profile
        );
    }
    Ok(())
}

pub async fn cmd_token_list() -> anyhow::Result<()> {
    let creds = ClientCredentials::load()?;
    let http = build_http_client();
    let resp = send_control_request(
        http.get(format!("{}/v1/tokens", creds.server_url))
            .bearer_auth(&creds.access_token),
        &creds.server_url,
    )
    .await?;
    let tokens: Vec<ScopedTokenSummary> = ensure_ok(
        resp,
        "list scoped tokens",
        &creds.server_url,
        None,
    )
    .await?
    .json()
    .await?;
    if tokens.is_empty() {
        println!("No scoped access tokens found. Create one with `cx token create --name <name>`.");
        return Ok(());
    }
    print!("{}", render_tokens_table(&tokens, now_unix_secs()));
    Ok(())
}

pub async fn cmd_token_revoke(id: String) -> anyhow::Result<()> {
    let id = validate_id_segment(&id, "token", "cx token list")?;
    let creds = ClientCredentials::load()?;
    let http = build_http_client();
    let resp = send_control_request(
        http.delete(format!("{}/v1/tokens/{id}", creds.server_url))
            .bearer_auth(&creds.access_token),
        &creds.server_url,
    )
    .await?;
    ensure_ok(
        resp,
        &format!("revoke scoped token `{id}`"),
        &creds.server_url,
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
    let creds = ClientCredentials::load()?;
    let http = build_http_client();
    let profile = match profile_opt.or(creds.default_profile.clone()) {
        Some(p) => p,
        None => {
            let hint = match http
                .get(format!("{}/v1/profiles", creds.server_url))
                .bearer_auth(&creds.access_token)
                .send()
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

    let resp = send_control_request(
        http.post(format!("{}/v1/sessions", creds.server_url))
            .bearer_auth(&creds.access_token)
            .json(&CreateSessionRequest {
                profile: profile.clone(),
            }),
        &creds.server_url,
    )
    .await?;
    let session: CreateSessionResponse = ensure_ok(
        resp,
        &format!("create cx session for profile `{profile}`"),
        &creds.server_url,
        Some("run `cx profile list` to see available profiles, or switch default with `cx profile use <name>`"),
    )
    .await?
    .json()
    .await?;

    let quic_ca_pem = match creds.quic_ca_path.as_ref() {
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
    let _ = http
        .delete(format!(
            "{}/v1/sessions/{}",
            creds.server_url, session.session_id
        ))
        .bearer_auth(&creds.access_token)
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

pub async fn cmd_doctor() -> anyhow::Result<()> {
    println!("=== cx doctor (Linux) ===");
    let diag = diagnose_netns();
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
            match http
                .get(format!("{}/v1/whoami", creds.server_url))
                .bearer_auth(&creds.access_token)
                .timeout(Duration::from_secs(5))
                .send()
                .await
            {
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
                Err(e) => println!(
                    "  Authentication:    FAILED ({})",
                    format_reqwest_cause(&e)
                ),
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
        assert!(validate_id_segment("", "token", "cx token list").is_err());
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
                    inject_hosts: vec!["api.github.com".into()],
                    server_tunnel_hosts: vec![],
                }],
                inject_hosts: vec!["api.github.com".into(), "github.com".into()],
                server_tunnel_hosts: vec![],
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
        assert_eq!(lines[0], "   PROFILE          PLATFORMS  INJECT HOSTS");
        assert_eq!(
            lines[1],
            "*  dev              github     api.github.com, github.com"
        );
        assert_eq!(lines[2], "   production-west  -          -");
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
