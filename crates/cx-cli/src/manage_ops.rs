use std::collections::{BTreeMap, HashMap};
use std::fmt::Write;
use std::fs;
use std::io::Read;

use anyhow::{Context, bail};
use cx_plugin::SecretScope;
use cx_protocol::UpsertSecretRequest;
use reqwest::Method;
use serde::Serialize;

use crate::commands::{format_table, format_unix_ts, format_unix_ts_secs};
use crate::console_api::{
    ApiClient, AuditEntry, AuditPage, AuditQueryParams, ConsoleAuthConfig, ConsoleContext,
    ProfileOverview, SecretMeta, ensure_ok, fallback_label, parse_kv_pair, parse_secret_field,
    print_json, secret_scope_label, validate_id_segment,
};

// ============================================================================
// Status Overview (`cx status`)
// ============================================================================

#[derive(Debug, Clone, Serialize)]
pub struct HostActivityStat {
    pub host: String,
    pub total: usize,
    pub allow: usize,
    pub deny: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditSummary {
    pub total: usize,
    pub allow: usize,
    pub deny: usize,
    pub avg_latency_ms: Option<u64>,
    pub top_hosts: Vec<HostActivityStat>,
}

#[derive(Debug, Serialize)]
struct HealthStatus {
    ok: bool,
    latency_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

#[derive(Debug, Serialize)]
struct StatusAccount {
    email: String,
    display_name: String,
    admin: bool,
    encryption_ready: bool,
}

#[derive(Debug, Serialize)]
struct StatusOutput {
    server_url: String,
    health: HealthStatus,
    auth_config: ConsoleAuthConfig,
    account: StatusAccount,
    active_profile: Option<ProfileOverview>,
    audit_summary: Option<AuditSummary>,
}

pub fn compute_audit_summary(events: &[AuditEntry]) -> AuditSummary {
    let total = events.len();
    let allow = events.iter().filter(|e| e.decision == "allow").count();
    let deny = events.iter().filter(|e| e.decision == "deny").count();
    let avg_latency_ms = if total > 0 {
        let sum: u64 = events.iter().map(|e| e.latency_ms).sum();
        Some((sum + (total as u64) / 2) / (total as u64))
    } else {
        None
    };

    let mut by_host: HashMap<&str, (usize, usize, usize)> = HashMap::new();
    for ev in events {
        let entry = by_host.entry(ev.target_host.as_str()).or_insert((0, 0, 0));
        entry.0 += 1;
        if ev.decision == "deny" {
            entry.2 += 1;
        } else {
            entry.1 += 1;
        }
    }
    let mut top_hosts: Vec<HostActivityStat> = by_host
        .into_iter()
        .map(|(host, (t, a, d))| HostActivityStat {
            host: host.to_string(),
            total: t,
            allow: a,
            deny: d,
        })
        .collect();
    top_hosts.sort_by(|a, b| b.total.cmp(&a.total).then_with(|| a.host.cmp(&b.host)));
    top_hosts.truncate(6);

    AuditSummary {
        total,
        allow,
        deny,
        avg_latency_ms,
        top_hosts,
    }
}

fn select_status_profile<'a>(
    ctx: &'a ConsoleContext,
    explicit: Option<&str>,
    default_profile: Option<&str>,
) -> anyhow::Result<Option<&'a ProfileOverview>> {
    if let Some(name) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        let found = ctx.profiles.iter().find(|p| p.name == name).ok_or_else(|| {
            let avail: Vec<&str> = ctx.profiles.iter().map(|p| p.name.as_str()).collect();
            if avail.is_empty() {
                anyhow::anyhow!("profile `{name}` not found (no accessible profiles)")
            } else {
                anyhow::anyhow!(
                    "profile `{name}` not found or not accessible (available: {})",
                    avail.join(", ")
                )
            }
        })?;
        return Ok(Some(found));
    }

    if let Some(def) = default_profile
        && let Some(found) = ctx.profiles.iter().find(|p| p.name == def)
    {
        return Ok(Some(found));
    }

    Ok(ctx
        .profiles
        .iter()
        .find(|p| p.name == "default")
        .or_else(|| ctx.profiles.first()))
}

pub async fn cmd_status(profile: Option<String>, json: bool) -> anyhow::Result<()> {
    let api = ApiClient::from_env()?;
    let (health_fut, auth_cfg_fut, console_fut) = tokio::join!(
        api.check_healthz(),
        api.fetch_auth_config(),
        api.get_console_context(),
    );
    let (health_ok, health_ms, health_error) = health_fut;
    let auth_config = auth_cfg_fut.unwrap_or(ConsoleAuthConfig {
        oidc_enabled: false,
        session_active: false,
    });
    let ctx = console_fut?;
    let active = select_status_profile(&ctx, profile.as_deref(), api.default_profile())?.cloned();

    let audit_summary = if let Some(ref prof) = active {
        let query = AuditQueryParams {
            profile: Some(prof.name.clone()),
            ..Default::default()
        };
        let page: AuditPage = api
            .get_json_query(
                "/v1/console/audit",
                &query,
                "fetch recent audit summary",
                None,
            )
            .await?;
        Some(compute_audit_summary(&page.events))
    } else {
        None
    };

    if json {
        return print_json(&StatusOutput {
            server_url: api.server_url().to_string(),
            health: HealthStatus {
                ok: health_ok,
                latency_ms: health_ms,
                error: health_error,
            },
            auth_config,
            account: StatusAccount {
                email: ctx.email,
                display_name: ctx.display_name,
                admin: ctx.admin,
                encryption_ready: ctx.encryption_ready,
            },
            active_profile: active,
            audit_summary,
        });
    }

    let health_label = if health_ok {
        format!("ok ({health_ms} ms)")
    } else {
        format!(
            "FAILED ({})",
            health_error.as_deref().unwrap_or("unhealthy")
        )
    };
    println!("Server:          {} [{}]", api.server_url(), health_label);
    println!(
        "OIDC login:      {}",
        if auth_config.oidc_enabled {
            "enabled"
        } else {
            "disabled"
        }
    );
    println!(
        "Account:         {} ({}) [admin: {}]",
        ctx.email,
        ctx.display_name,
        if ctx.admin { "yes" } else { "no" }
    );
    println!(
        "Encryption:      {}",
        if ctx.encryption_ready {
            "ready"
        } else {
            "not configured"
        }
    );

    match active {
        None => {
            println!("\nActive profile:  (none)");
        }
        Some(prof) => {
            println!(
                "\nActive profile:  {} (fallback: {}, platforms: {}, revision: {})",
                prof.name,
                fallback_label(prof.fallback),
                prof.platforms.len(),
                prof.revision
            );
            if !prof.platforms.is_empty() {
                let rows: Vec<Vec<String>> = prof
                    .platforms
                    .iter()
                    .map(|p| {
                        let ready = p.secrets.iter().filter(|s| s.configured).count();
                        let total = p.secrets.len();
                        let sec_str = if total == 0 {
                            "-".into()
                        } else if ready == total {
                            format!("{ready}/{total} ready")
                        } else {
                            let missing: Vec<&str> = p
                                .secrets
                                .iter()
                                .filter(|s| !s.configured)
                                .map(|s| s.slot.as_str())
                                .collect();
                            format!("{ready}/{total} (missing: {})", missing.join(", "))
                        };
                        vec![
                            p.id.clone(),
                            p.provider_id.clone(),
                            p.preset.clone().unwrap_or_else(|| "none".into()),
                            p.custom_rule_count.to_string(),
                            if p.inject_hosts.is_empty() {
                                "-".into()
                            } else {
                                p.inject_hosts.join(", ")
                            },
                            sec_str,
                        ]
                    })
                    .collect();
                println!("\nPlatforms:");
                print!(
                    "{}",
                    format_table(
                        &["ID", "PROVIDER", "PRESET", "RULES", "INJECT HOSTS", "SECRETS"],
                        &rows,
                    )
                );
            }
            if let Some(summary) = audit_summary {
                let avg = summary
                    .avg_latency_ms
                    .map(|ms| format!("{ms} ms"))
                    .unwrap_or_else(|| "-".into());
                println!(
                    "\nRecent audit:    total={}, allow={}, deny={}, avg_latency={avg}",
                    summary.total, summary.allow, summary.deny
                );
                if !summary.top_hosts.is_empty() {
                    let host_rows: Vec<Vec<String>> = summary
                        .top_hosts
                        .iter()
                        .map(|h| {
                            vec![
                                h.host.clone(),
                                h.total.to_string(),
                                h.allow.to_string(),
                                h.deny.to_string(),
                            ]
                        })
                        .collect();
                    println!("\nTop hosts:");
                    print!(
                        "{}",
                        format_table(&["HOST", "TOTAL", "ALLOW", "DENY"], &host_rows)
                    );
                }
            }
        }
    }
    Ok(())
}

// ============================================================================
// Encrypted Secrets (`cx secret`, never prints secret values)
// ============================================================================

#[derive(Debug, Clone)]
pub struct SecretSetOpts {
    pub name: String,
    pub scope: SecretScope,
    pub fields: Vec<String>,
    pub field_files: Vec<String>,
    pub stdin: bool,
    pub slot: String,
}

pub fn extract_secrets_from_console(
    ctx: &ConsoleContext,
    scope_filter: Option<SecretScope>,
) -> anyhow::Result<Vec<SecretMeta>> {
    if scope_filter == Some(SecretScope::Shared) && !ctx.admin {
        bail!(
            "list shared secrets failed: access denied (admin group membership required for shared secrets)\n  hint: omit --scope or use --scope personal"
        );
    }

    let mut dedup: BTreeMap<(u8, String), SecretMeta> = BTreeMap::new();
    let scope_rank = |s: SecretScope| match s {
        SecretScope::Shared => 0u8,
        SecretScope::Personal => 1u8,
    };

    if ctx.admin && scope_filter.is_none_or(|s| s == SecretScope::Shared) {
        for s in &ctx.shared_secrets {
            dedup.insert((scope_rank(s.scope), s.name.clone()), s.clone());
        }
    }

    for prof in &ctx.profiles {
        for plat in &prof.platforms {
            for slot in &plat.secrets {
                if slot.source != "db" || !slot.configured {
                    continue;
                }
                let (Some(scope), Some(name)) = (slot.scope, slot.name.as_ref()) else {
                    continue;
                };
                if scope == SecretScope::Shared && !ctx.admin {
                    continue;
                }
                if let Some(target) = scope_filter
                    && scope != target
                {
                    continue;
                }
                let updated_at = slot.updated_at.unwrap_or(0);
                let key = (scope_rank(scope), name.clone());
                dedup
                    .entry(key)
                    .and_modify(|existing| {
                        if updated_at > existing.updated_at {
                            existing.updated_at = updated_at;
                        }
                    })
                    .or_insert_with(|| SecretMeta {
                        name: name.clone(),
                        scope,
                        updated_at,
                    });
            }
        }
    }

    Ok(dedup.into_values().collect())
}

pub async fn cmd_secret_list(scope: Option<SecretScope>, json: bool) -> anyhow::Result<()> {
    let api = ApiClient::from_env()?;
    let query: Vec<(&str, &str)> = scope
        .map(|s| vec![("scope", secret_scope_label(s))])
        .unwrap_or_default();
    let resp = api
        .request_raw_query(Method::GET, "/v1/secrets", &query)
        .await?;

    let secrets: Vec<SecretMeta> = if matches!(resp.status().as_u16(), 404 | 405) {
        let ctx = api.get_console_context().await?;
        extract_secrets_from_console(&ctx, scope)?
    } else {
        ensure_ok(
            resp,
            "list secrets",
            api.server_url(),
            Some("listing secrets requires an unscoped access token"),
        )
        .await?
        .json()
        .await?
    };

    if json {
        return print_json(&secrets);
    }
    if secrets.is_empty() {
        println!("No configured encrypted secrets found.");
        return Ok(());
    }
    let rows: Vec<Vec<String>> = secrets
        .iter()
        .map(|s| {
            vec![
                secret_scope_label(s.scope).to_string(),
                s.name.clone(),
                if s.updated_at > 0 {
                    format_unix_ts(s.updated_at)
                } else {
                    "-".into()
                },
            ]
        })
        .collect();
    print!("{}", format_table(&["SCOPE", "NAME", "UPDATED"], &rows));
    Ok(())
}

fn validate_secret_name(raw: &str) -> anyhow::Result<String> {
    let name = raw.trim();
    if name.is_empty() || name.len() > 128 {
        bail!("secret name must be between 1 and 128 characters");
    }
    Ok(name.to_string())
}

pub fn collect_secret_fields_from_inputs(
    fields: &[String],
    field_files: &[String],
    stdin_value: Option<String>,
    stdin_slot: &str,
) -> anyhow::Result<BTreeMap<String, String>> {
    let mut map = BTreeMap::new();

    for raw in fields {
        let (slot, val) = parse_secret_field(raw)?;
        if val.trim().is_empty() {
            bail!("secret value for slot `{slot}` cannot be empty");
        }
        map.insert(slot, val);
    }

    for raw in field_files {
        let (slot, path_str) = parse_kv_pair(raw, "--field-file")?;
        let path = path_str.trim();
        if path.is_empty() {
            bail!("missing file path for `--field-file {slot}=...`");
        }
        let content = fs::read_to_string(path)
            .with_context(|| format!("failed to read secret file for slot `{slot}` at `{path}`"))?;
        let trimmed = content.trim_end_matches(&['\r', '\n'][..]);
        if trimmed.trim().is_empty() {
            bail!("secret file `{path}` for slot `{slot}` is empty");
        }
        map.insert(slot, trimmed.to_string());
    }

    if let Some(raw_stdin) = stdin_value {
        let slot = stdin_slot.trim();
        if slot.is_empty() {
            bail!("--slot cannot be empty");
        }
        let trimmed = raw_stdin.trim_end_matches(&['\r', '\n'][..]);
        if trimmed.trim().is_empty() {
            bail!("stdin secret value for slot `{slot}` is empty");
        }
        map.insert(slot.to_string(), trimmed.to_string());
    }

    if map.is_empty() {
        bail!(
            "missing secret input\n  hint: pass `--field <SLOT=VALUE>`, `--field-file <SLOT=PATH>`, or `--stdin`"
        );
    }

    Ok(map)
}

pub async fn cmd_secret_set(opts: SecretSetOpts) -> anyhow::Result<()> {
    let name = validate_secret_name(&opts.name)?;
    let stdin_value = if opts.stdin {
        let mut buf = String::new();
        std::io::stdin()
            .read_to_string(&mut buf)
            .context("failed to read secret from stdin")?;
        Some(buf)
    } else {
        None
    };

    let fields = collect_secret_fields_from_inputs(
        &opts.fields,
        &opts.field_files,
        stdin_value,
        &opts.slot,
    )?;
    let slot_names: Vec<String> = fields.keys().cloned().collect();
    let scope_str = secret_scope_label(opts.scope).to_string();

    let api = ApiClient::from_env()?;
    api.post_no_content(
        "/v1/secrets",
        &UpsertSecretRequest {
            name: name.clone(),
            scope: scope_str.clone(),
            fields,
        },
        &format!("set {scope_str} secret `{name}`"),
        Some("setting shared secrets requires an unscoped administrator token; personal secrets require an unscoped user token"),
    )
    .await?;

    println!(
        "Saved {scope_str} secret `{name}` (fields: {}).",
        slot_names.join(", ")
    );
    Ok(())
}

pub async fn cmd_secret_delete(name: String, scope: SecretScope) -> anyhow::Result<()> {
    let name = validate_secret_name(&name)?;
    let scope_str = secret_scope_label(scope);
    let api = ApiClient::from_env()?;
    api.delete_query(
        "/v1/secrets",
        &[("scope", scope_str), ("name", name.as_str())],
        &format!("delete {scope_str} secret `{name}`"),
        Some("deleting shared secrets requires an unscoped administrator token"),
    )
    .await?;
    println!("Deleted {scope_str} secret `{name}`.");
    Ok(())
}

// ============================================================================
// Audit Logs & Session Revocation (`cx audit`, `cx session`)
// ============================================================================

#[derive(Debug, Clone)]
pub struct AuditListOpts {
    pub profile: Option<String>,
    pub all_profiles: bool,
    pub platform: Option<String>,
    pub decision: Option<String>,
    pub search: Option<String>,
    pub before: Option<i64>,
    pub limit: usize,
    pub json: bool,
    pub csv: bool,
}

pub fn escape_csv_cell(raw: &str) -> String {
    let first = raw.bytes().next();
    let safe = if matches!(first, Some(b'=' | b'+' | b'-' | b'@' | b'\t' | b'\r')) {
        format!("'{raw}")
    } else {
        raw.to_string()
    };
    if safe.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", safe.replace('"', "\"\""))
    } else {
        safe
    }
}

pub fn format_audit_csv(events: &[AuditEntry]) -> String {
    let mut out = String::from(
        "id,occurred_at,decision,http_method,target_host,target_port,http_path,mcp_method,mcp_tool,status_code,latency_ms,user_email,profile_name,route_tier,client_ip,session_id,deny_reason\n",
    );
    for e in events {
        let id = e.id.to_string();
        let occurred_at = format_unix_ts_secs(e.occurred_at);
        let method = e.http_method.as_deref().unwrap_or("TCP");
        let port = e.target_port.to_string();
        let path = e.http_path.as_deref().unwrap_or("");
        let mcp_method = e.mcp_method.as_deref().unwrap_or("");
        let mcp_tool = e.mcp_tool.as_deref().unwrap_or("");
        let status = e
            .status_code
            .map(|c| c.to_string())
            .unwrap_or_default();
        let latency = e.latency_ms.to_string();
        let deny_reason = e.deny_reason.as_deref().unwrap_or("");

        let cells = [
            id.as_str(),
            occurred_at.as_str(),
            e.decision.as_str(),
            method,
            e.target_host.as_str(),
            port.as_str(),
            path,
            mcp_method,
            mcp_tool,
            status.as_str(),
            latency.as_str(),
            e.user_email.as_str(),
            e.profile_name.as_str(),
            e.route_tier.as_str(),
            e.client_ip.as_str(),
            e.session_id.as_str(),
            deny_reason,
        ];
        for (idx, cell) in cells.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            out.push_str(&escape_csv_cell(cell));
        }
        out.push('\n');
    }
    out
}

pub async fn cmd_audit_list(opts: AuditListOpts) -> anyhow::Result<()> {
    if opts.limit == 0 || opts.limit > 500 {
        bail!("--limit must be between 1 and 500");
    }
    if let Some(before) = opts.before
        && before < 1
    {
        bail!("--before cursor must be >= 1");
    }

    let api = ApiClient::from_env()?;
    let profile = if opts.all_profiles {
        None
    } else {
        opts.profile
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| api.default_profile().map(str::to_string))
    };

    let mut collected: Vec<AuditEntry> = Vec::new();
    let mut cursor = opts.before;

    while collected.len() < opts.limit {
        let query = AuditQueryParams {
            profile: profile.clone(),
            platform: opts.platform.clone(),
            decision: opts.decision.clone(),
            search: opts.search.clone(),
            before: cursor,
        };
        let page: AuditPage = api
            .get_json_query("/v1/console/audit", &query, "list audit events", None)
            .await?;
        if page.events.is_empty() {
            break;
        }
        collected.extend(page.events);
        if collected.len() >= opts.limit {
            break;
        }
        match page.next {
            Some(next_id) if cursor.is_none_or(|prev| next_id < prev) => {
                cursor = Some(next_id);
            }
            _ => break,
        }
    }
    collected.truncate(opts.limit);

    if opts.json {
        return print_json(&collected);
    }
    if opts.csv {
        print!("{}", format_audit_csv(&collected));
        return Ok(());
    }
    if collected.is_empty() {
        println!("No audit events found.");
        return Ok(());
    }

    let rows: Vec<Vec<String>> = collected
        .iter()
        .map(|e| {
            let method = e.http_method.as_deref().unwrap_or("TCP");
            let port_part = if e.target_port == 443 {
                String::new()
            } else {
                format!(":{}", e.target_port)
            };
            let mcp_suffix = match (&e.mcp_method, &e.mcp_tool) {
                (Some(m), Some(t)) => format!(" [{m}:{t}]"),
                (Some(m), None) => format!(" [{m}]"),
                (None, Some(t)) => format!(" [tools/call:{t}]"),
                (None, None) => String::new(),
            };
            let target = format!(
                "{}{}{}{}",
                e.target_host,
                port_part,
                e.http_path.as_deref().unwrap_or(""),
                mcp_suffix
            );
            vec![
                e.id.to_string(),
                format_unix_ts_secs(e.occurred_at),
                e.decision.clone(),
                method.to_string(),
                target,
                e.status_code
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| "-".into()),
                format!("{}ms", e.latency_ms),
                e.profile_name.clone(),
                if e.platform_id.is_empty() {
                    "-".into()
                } else {
                    e.platform_id.clone()
                },
                e.route_tier.clone(),
            ]
        })
        .collect();
    print!(
        "{}",
        format_table(
            &[
                "ID", "TIME", "DECISION", "METHOD", "TARGET", "STATUS", "LATENCY", "PROFILE",
                "PLATFORM", "TIER"
            ],
            &rows,
        )
    );
    Ok(())
}

pub async fn cmd_audit_show(event_id: i64, json: bool) -> anyhow::Result<()> {
    if event_id < 1 {
        bail!("event ID must be >= 1");
    }
    let before = event_id
        .checked_add(1)
        .ok_or_else(|| anyhow::anyhow!("event ID {event_id} is out of range"))?;
    let api = ApiClient::from_env()?;
    let query = AuditQueryParams {
        before: Some(before),
        ..Default::default()
    };
    let page: AuditPage = api
        .get_json_query(
            "/v1/console/audit",
            &query,
            &format!("fetch audit event #{event_id}"),
            None,
        )
        .await?;
    let ev = page
        .events
        .into_iter()
        .find(|e| e.id == event_id)
        .ok_or_else(|| anyhow::anyhow!("audit event #{event_id} not found (or not accessible)"))?;

    if json {
        return print_json(&ev);
    }

    let mut out = String::new();
    let method = ev.http_method.as_deref().unwrap_or("TCP");
    let port_part = if ev.target_port == 443 {
        String::new()
    } else {
        format!(":{}", ev.target_port)
    };
    writeln!(out, "Event ID:   #{}", ev.id).unwrap();
    writeln!(out, "Occurred:   {}", format_unix_ts_secs(ev.occurred_at)).unwrap();
    writeln!(out, "Decision:   {}", ev.decision).unwrap();
    if let Some(code) = ev.status_code {
        writeln!(out, "Status:     {code}").unwrap();
    }
    writeln!(
        out,
        "Request:    {method} {}{}{}",
        ev.target_host,
        port_part,
        ev.http_path.as_deref().unwrap_or("")
    )
    .unwrap();
    if let Some(ref m) = ev.mcp_method {
        writeln!(out, "MCP method: {m}").unwrap();
    }
    if let Some(ref t) = ev.mcp_tool {
        writeln!(out, "MCP tool:   {t}").unwrap();
    }
    writeln!(out, "Latency:    {} ms", ev.latency_ms).unwrap();
    writeln!(out, "Profile:    {}", ev.profile_name).unwrap();
    writeln!(
        out,
        "Platform:   {}",
        if ev.platform_id.is_empty() {
            "-"
        } else {
            &ev.platform_id
        }
    )
    .unwrap();
    writeln!(out, "Route tier: {}", ev.route_tier).unwrap();
    writeln!(out, "User:       {}", ev.user_email).unwrap();
    writeln!(out, "Client IP:  {}", ev.client_ip).unwrap();
    writeln!(out, "Session ID: {}", ev.session_id).unwrap();
    if let Some(ref reason) = ev.deny_reason {
        writeln!(out, "Deny reason: {reason}").unwrap();
    }
    print!("{out}");
    Ok(())
}

pub async fn cmd_session_revoke(session_id: String) -> anyhow::Result<()> {
    let seg = validate_id_segment(&session_id, "session", "cx audit list")?;
    let api = ApiClient::from_env()?;
    api.delete(
        &format!("/v1/sessions/{seg}"),
        &format!("revoke session `{seg}`"),
        None,
    )
    .await?;
    println!("Revoked session `{seg}`.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::console_api::{PlatformOverview, SecretSlotStatus};
    use cx_protocol::DefaultRouteAction;

    #[test]
    fn csv_escaping_and_formula_injection_defense() {
        assert_eq!(escape_csv_cell("normal"), "normal");
        assert_eq!(escape_csv_cell("a,b"), "\"a,b\"");
        assert_eq!(escape_csv_cell("say \"hi\""), "\"say \"\"hi\"\"\"");
        assert_eq!(escape_csv_cell("=SUM(A1)"), "'=SUM(A1)");
        assert_eq!(escape_csv_cell("+cmd"), "'+cmd");
        assert_eq!(escape_csv_cell("-1"), "'-1");
        assert_eq!(escape_csv_cell("@evil"), "'@evil");
        assert_eq!(escape_csv_cell("=1,2"), "\"'=1,2\"");
    }

    #[test]
    fn format_audit_csv_matches_web_columns_and_rfc4180() {
        let events = vec![AuditEntry {
            id: 42,
            occurred_at: 1_700_000_000,
            user_id: Some("u1".into()),
            user_email: "alice@example.com".into(),
            session_id: "sess_abc".into(),
            profile_name: "dev".into(),
            platform_id: "github".into(),
            route_tier: "inject".into(),
            target_host: "api.github.com".into(),
            target_port: 443,
            http_method: Some("POST".into()),
            http_path: Some("/repos/org/repo,1/issues".into()),
            mcp_method: Some("tools/call".into()),
            mcp_tool: Some("get_status".into()),
            status_code: Some(403),
            decision: "deny".into(),
            deny_reason: Some("=denied by rule \"#1\"".into()),
            client_ip: "127.0.0.1".into(),
            latency_ms: 12,
        }];
        let csv = format_audit_csv(&events);
        let lines: Vec<&str> = csv.lines().collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(
            lines[0],
            "id,occurred_at,decision,http_method,target_host,target_port,http_path,mcp_method,mcp_tool,status_code,latency_ms,user_email,profile_name,route_tier,client_ip,session_id,deny_reason"
        );
        assert_eq!(
            lines[1],
            "42,2023-11-14 22:13:20Z,deny,POST,api.github.com,443,\"/repos/org/repo,1/issues\",tools/call,get_status,403,12,alice@example.com,dev,inject,127.0.0.1,sess_abc,\"'=denied by rule \"\"#1\"\"\""
        );
    }

    #[test]
    fn extract_secrets_fallback_deduplicates_and_enforces_admin_for_shared() {
        let ctx_admin = ConsoleContext {
            email: "admin@example.com".into(),
            display_name: "Admin".into(),
            avatar_url: None,
            admin: true,
            encryption_ready: true,
            providers: vec![],
            shared_secrets: vec![SecretMeta {
                name: "dev/github".into(),
                scope: SecretScope::Shared,
                updated_at: 100,
            }],
            profiles: vec![ProfileOverview {
                name: "dev".into(),
                description: String::new(),
                allowed_groups: vec![],
                allowed_users: vec![],
                fallback: DefaultRouteAction::ClientPassthrough,
                can_issue_keys: true,
                revision: "r1".into(),
                updated_by: "admin".into(),
                updated_at: 100,
                platforms: vec![PlatformOverview {
                    id: "github".into(),
                    provider_id: "github".into(),
                    provider_name: "GitHub".into(),
                    provider_icon: None,
                    preset: Some("readonly".into()),
                    custom_rule_count: 0,
                    inject_hosts: vec![],
                    server_tunnel_hosts: vec![],
                    mcp_endpoints: vec![],
                    secrets: vec![
                        SecretSlotStatus {
                            slot: "token".into(),
                            source: "db".into(),
                            scope: Some(SecretScope::Shared),
                            name: Some("dev/github".into()),
                            field: "token".into(),
                            configured: true,
                            updated_at: Some(200),
                            can_edit: true,
                        },
                        SecretSlotStatus {
                            slot: "personal_tok".into(),
                            source: "db".into(),
                            scope: Some(SecretScope::Personal),
                            name: Some("my-tok".into()),
                            field: "token".into(),
                            configured: true,
                            updated_at: Some(300),
                            can_edit: true,
                        },
                    ],
                }],
                mcp_servers: vec![],
            }],
        };

        let all = extract_secrets_from_console(&ctx_admin, None).unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].scope, SecretScope::Shared);
        assert_eq!(all[0].name, "dev/github");
        assert_eq!(all[0].updated_at, 200);
        assert_eq!(all[1].scope, SecretScope::Personal);
        assert_eq!(all[1].name, "my-tok");

        let mut ctx_member = ctx_admin;
        ctx_member.admin = false;
        assert!(extract_secrets_from_console(&ctx_member, Some(SecretScope::Shared)).is_err());
        let member_all = extract_secrets_from_console(&ctx_member, None).unwrap();
        assert_eq!(member_all.len(), 1);
        assert_eq!(member_all[0].scope, SecretScope::Personal);
    }

    #[test]
    fn collect_secret_fields_rejects_empty_and_preserves_values() {
        assert!(collect_secret_fields_from_inputs(&[], &[], None, "token").is_err());
        assert!(
            collect_secret_fields_from_inputs(&["token=   ".into()], &[], None, "token").is_err()
        );
        let fields = collect_secret_fields_from_inputs(
            &["api_key=secret-1".into()],
            &[],
            Some("ghp_abc123\n".into()),
            "token",
        )
        .unwrap();
        assert_eq!(fields.get("api_key").map(String::as_str), Some("secret-1"));
        assert_eq!(fields.get("token").map(String::as_str), Some("ghp_abc123"));
    }

    #[test]
    fn collect_secret_fields_redacts_malformed_field_errors() {
        let err_missing_eq = collect_secret_fields_from_inputs(
            &["ghp_do_not_echo_this_secret".into()],
            &[],
            None,
            "token",
        )
        .unwrap_err()
        .to_string();
        assert!(
            !err_missing_eq.contains("ghp_do_not_echo_this_secret"),
            "leaked secret: {err_missing_eq}"
        );

        let err_empty_key = collect_secret_fields_from_inputs(
            &["=ghp_do_not_echo_empty_key".into()],
            &[],
            None,
            "token",
        )
        .unwrap_err()
        .to_string();
        assert!(
            !err_empty_key.contains("ghp_do_not_echo_empty_key"),
            "leaked secret: {err_empty_key}"
        );
    }

    #[test]
    fn compute_audit_summary_aggregates_counts_latency_and_top_hosts() {
        let mk = |id, host: &str, decision: &str, latency_ms| AuditEntry {
            id,
            occurred_at: 1000,
            user_id: None,
            user_email: "u@example.com".into(),
            session_id: "s1".into(),
            profile_name: "dev".into(),
            platform_id: "github".into(),
            route_tier: "inject".into(),
            target_host: host.into(),
            target_port: 443,
            http_method: Some("GET".into()),
            http_path: Some("/".into()),
            mcp_method: None,
            mcp_tool: None,
            status_code: Some(200),
            decision: decision.into(),
            deny_reason: None,
            client_ip: "127.0.0.1".into(),
            latency_ms,
        };
        let summary = compute_audit_summary(&[
            mk(1, "api.github.com", "allow", 10),
            mk(2, "api.github.com", "deny", 20),
            mk(3, "api.openai.com", "allow", 30),
        ]);
        assert_eq!(summary.total, 3);
        assert_eq!(summary.allow, 2);
        assert_eq!(summary.deny, 1);
        assert_eq!(summary.avg_latency_ms, Some(20));
        assert_eq!(summary.top_hosts[0].host, "api.github.com");
        assert_eq!(summary.top_hosts[0].total, 2);
        assert_eq!(summary.top_hosts[0].allow, 1);
        assert_eq!(summary.top_hosts[0].deny, 1);
    }
}
