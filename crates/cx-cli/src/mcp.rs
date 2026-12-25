use std::collections::BTreeMap;
use std::env;
use std::ffi::OsString;
use std::fmt::Write as _;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, bail};
use clap::ValueEnum;
use cx_plugin::{
    CompiledPolicy, McpAuthMode, McpServerSpec, PolicyDecision, PolicyEffect, PolicyRuleConfig,
    SecretBinding, SecretScope, parse_mcp_endpoint_url,
};
use cx_protocol::{
    ClientMcpServerSpec, CreateSessionRequest, CreateSessionResponse, RequestMeta, ResponseMeta,
    read_frame,
};
use cx_tunnel::QuicTunnelClient;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::sync::{Mutex as AsyncMutex, RwLock};
use tokio::task::JoinSet;
use tracing::{debug, info, warn};
use uuid::Uuid;

use crate::commands::{ClientCredentials, format_table, send_authed_control_request};
use crate::console_api::{
    ApiClient, McpServerDetail, McpServerOverview, build_direct_http_client, clean_list,
    ensure_ok, print_json, secret_scope_label, validate_id_segment,
};
use crate::daemon::{compute_refresh_delay_secs, load_quic_ca_pem, resolve_profile_for_creds};
use crate::manage_platform::{
    SimulateResult, insert_rule_at, normalize_rule_methods, remove_rule_1based, render_rules_table,
    single_rule_matches,
};
use crate::runner::{format_quic_connect_error, resolve_socket_addr};

const MAX_STDIO_MESSAGE_BYTES: usize = 16 * 1024 * 1024;
const MAX_HTTP_RESPONSE_BYTES: usize = 64 * 1024 * 1024;
const MCP_DEFAULT_PROTOCOL_VERSION: &str = "2025-03-26";

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum McpClientTarget {
    /// Standard MCP JSON (`mcpServers`) for Claude Code / Cursor / Desktop
    #[value(aliases = ["claude-code", "mcp-json", "cursor"])]
    Claude,
    /// OpenAI Codex CLI (`mcp_servers`)
    Codex,
    /// Cove Code / OpenCode MCP config JSON (`mcp`)
    #[value(alias = "opencode")]
    Cove,
}

#[derive(Debug, Clone)]
pub struct McpAddOpts {
    pub id: String,
    pub url: String,
    pub name: Option<String>,
    pub description: Option<String>,
    pub auth_mode: McpAuthMode,
    pub auth_header: Option<String>,
    pub auth_scheme: Option<String>,
    pub secret_scope: Option<SecretScope>,
    pub secret_name: Option<String>,
    pub secret_field: Option<String>,
    pub secret_env: Option<String>,
    pub secret_value_stdin: bool,
    pub secret_value_env: Option<String>,
    pub preset: Option<String>,
    pub protocol: Option<String>,
    pub allow_insecure_http: bool,
    pub enabled: bool,
    pub profile: Option<String>,
    pub json: bool,
}

#[derive(Debug, Clone)]
pub struct McpUpdateOpts {
    pub id: String,
    pub url: Option<String>,
    pub name: Option<String>,
    pub description: Option<String>,
    pub auth_mode: Option<McpAuthMode>,
    pub auth_header: Option<String>,
    pub auth_scheme: Option<String>,
    pub secret_scope: Option<SecretScope>,
    pub secret_name: Option<String>,
    pub secret_field: Option<String>,
    pub secret_env: Option<String>,
    pub secret_value_stdin: bool,
    pub secret_value_env: Option<String>,
    pub clear_secret: bool,
    pub preset: Option<String>,
    pub protocol: Option<String>,
    pub allow_insecure_http: Option<bool>,
    pub enabled: Option<bool>,
    pub profile: Option<String>,
    pub json: bool,
}

#[derive(Debug, Clone)]
pub struct McpRuleAddOpts {
    pub id: String,
    pub profile: Option<String>,
    pub effect: PolicyEffect,
    pub methods: Option<Vec<String>>,
    pub hosts: Option<Vec<String>>,
    pub paths: Option<Vec<String>>,
    pub mcp_methods: Option<Vec<String>>,
    pub mcp_tools: Option<Vec<String>>,
    pub at: Option<usize>,
    pub json: bool,
}

#[derive(Debug, Clone)]
pub struct McpSimulateOpts {
    pub id: String,
    pub mcp_method: String,
    pub mcp_tool: Option<String>,
    pub method: String,
    pub path: Option<String>,
    pub profile: Option<String>,
    pub json: bool,
}

#[derive(Debug, Clone)]
pub struct McpCallOpts {
    pub id: String,
    pub tool: String,
    pub args_json: Option<String>,
    pub kv_args: Vec<String>,
    pub profile: Option<String>,
    pub json: bool,
}

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn trim_opt(val: Option<String>) -> Option<String> {
    val.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

fn auth_mode_label(mode: McpAuthMode) -> &'static str {
    match mode {
        McpAuthMode::Bearer => "bearer",
        McpAuthMode::Header => "header",
        McpAuthMode::None => "none",
    }
}

fn format_mcp_auth_overview(m: &McpServerOverview) -> String {
    match (&m.effective_auth_header, &m.effective_auth_scheme) {
        (Some(h), Some(sc)) if !sc.is_empty() => format!("{} ({h}: {sc})", auth_mode_label(m.auth_mode)),
        (Some(h), _) => format!("{} ({h})", auth_mode_label(m.auth_mode)),
        (None, _) => "none".into(),
    }
}

fn format_mcp_secret_readiness(detail: &McpServerDetail) -> String {
    if detail.spec.auth_mode == McpAuthMode::None || detail.secrets.is_empty() {
        return "none required".into();
    }
    let configured = detail.secrets.iter().filter(|s| s.configured).count();
    let total = detail.secrets.len();
    let summary: Vec<String> = detail
        .secrets
        .iter()
        .map(|s| match (&s.source[..], s.scope, &s.name) {
            ("db", Some(sc), Some(name)) => {
                let state = if s.configured { "ready" } else { "missing" };
                format!("{}:{} ({state})", secret_scope_label(sc), name)
            }
            ("env", _, Some(var)) => {
                let state = if s.configured { "set" } else { "unset" };
                format!("env:{var} ({state})")
            }
            _ => {
                let state = if s.configured { "ready" } else { "unconfigured" };
                format!("{} ({state})", s.slot)
            }
        })
        .collect();
    format!("{configured}/{total} [{}]", summary.join(", "))
}

fn read_secret_value_inputs(stdin: bool, env_var: Option<&str>) -> anyhow::Result<Option<String>> {
    if stdin {
        let mut buf = String::new();
        std::io::stdin()
            .read_to_string(&mut buf)
            .context("failed to read secret token from stdin")?;
        let trimmed = buf.trim_end_matches(&['\r', '\n'][..]).to_string();
        if trimmed.trim().is_empty() {
            bail!("secret value from stdin is empty");
        }
        return Ok(Some(trimmed));
    }
    if let Some(var) = env_var.map(str::trim).filter(|s| !s.is_empty()) {
        let val = env::var(var).with_context(|| format!("environment variable `{var}` is not set"))?;
        if val.trim().is_empty() {
            bail!("environment variable `{var}` is empty");
        }
        return Ok(Some(val));
    }
    Ok(None)
}

async fn upload_mcp_db_secret_if_requested(
    api: &ApiClient,
    profile_name: &str,
    mcp_id: &str,
    secret_binding: Option<&SecretBinding>,
    value: Option<String>,
) -> anyhow::Result<()> {
    let Some(val) = value else {
        return Ok(());
    };
    let (scope, name, field) = match secret_binding {
        Some(SecretBinding::Db { scope, name, field }) => (
            *scope,
            name.clone(),
            field.clone().unwrap_or_else(|| "token".to_string()),
        ),
        Some(SecretBinding::Env { .. }) | Some(SecretBinding::Inline { .. }) => {
            bail!("cannot upload secret value when binding source is env or inline");
        }
        None => (
            SecretScope::Shared,
            format!("{profile_name}/mcp/{mcp_id}"),
            "token".to_string(),
        ),
    };
    api.upsert_secret(scope, &name, BTreeMap::from([(field, val)]))
        .await
}

// ============================================================================
// Server-Stored MCP Management Commands (`cx mcp ...`)
// ============================================================================

pub async fn cmd_mcp_list(profile_opt: Option<String>, json: bool) -> anyhow::Result<()> {
    let api = ApiClient::from_env()?;
    let profile = api.resolve_profile(profile_opt)?;
    let servers = api.list_mcp_servers(&profile).await?;

    if json {
        return print_json(&servers);
    }
    if servers.is_empty() {
        println!("No MCP servers configured on profile `{profile}`.");
        println!(
            "  hint: add one with `cx mcp add my-mcp --url https://mcp.example.com/mcp -p {profile}`"
        );
        return Ok(());
    }

    let rows: Vec<Vec<String>> = servers
        .iter()
        .map(|s| {
            vec![
                s.id.clone(),
                if s.enabled { "enabled" } else { "disabled" }.into(),
                format_mcp_auth_overview(s),
                s.preset.clone().unwrap_or_else(|| "none".into()),
                s.custom_rule_count.to_string(),
                s.url.clone(),
            ]
        })
        .collect();
    print!(
        "{}",
        format_table(&["ID", "STATUS", "AUTH", "PRESET", "RULES", "URL"], &rows)
    );
    Ok(())
}

pub async fn cmd_mcp_show(
    id: String,
    profile_opt: Option<String>,
    export: bool,
    json: bool,
) -> anyhow::Result<()> {
    let api = ApiClient::from_env()?;
    let profile = api.resolve_profile(profile_opt)?;
    let detail = api.get_mcp_server(&profile, id.trim()).await?;

    if export {
        return print_json(&detail.spec);
    }
    if json {
        return print_json(&detail);
    }

    println!("ID:             {}", detail.spec.id);
    println!("Profile:        {profile}");
    println!(
        "Name:           {}",
        if detail.spec.name.is_empty() {
            &detail.spec.id
        } else {
            &detail.spec.name
        }
    );
    if !detail.spec.description.is_empty() {
        println!("Description:    {}", detail.spec.description);
    }
    println!("URL:            {}", detail.spec.url);
    println!("Target:         {}:{} ({})", detail.host, detail.port, detail.path);
    println!(
        "Enabled:        {}",
        if detail.spec.enabled { "yes" } else { "no" }
    );
    println!("Auth Mode:      {}", auth_mode_label(detail.spec.auth_mode));
    if let Some(ref hdr) = detail.effective_auth_header {
        let scheme = detail
            .effective_auth_scheme
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or("<bare token>");
        println!("Auth Header:    {hdr} ({scheme})");
    }
    println!("Secret:         {}", format_mcp_secret_readiness(&detail));
    println!(
        "Preset:         {} ({} preset rules, {} custom rules)",
        detail.spec.preset.as_deref().unwrap_or("none"),
        detail.preset_rules.len(),
        detail.spec.rules.len()
    );
    if let Some(ref proto) = detail.spec.protocol {
        println!("Protocol:       {proto}");
    }
    if detail.spec.allow_insecure_http {
        println!("Plain HTTP:     allowed");
    }
    if !detail.spec.rules.is_empty() {
        println!("\nCustom rules:");
        print!("{}", render_rules_table(&detail.spec.rules));
    }
    Ok(())
}

pub async fn cmd_mcp_add(opts: McpAddOpts) -> anyhow::Result<()> {
    let api = ApiClient::from_env()?;
    let profile = api.resolve_profile(opts.profile)?;
    let id = validate_id_segment(&opts.id, "MCP server", &format!("cx mcp list -p {profile}"))?;
    let clean_url = opts.url.trim().to_string();
    let _ = parse_mcp_endpoint_url(&clean_url, opts.allow_insecure_http)
        .map_err(|e| anyhow::anyhow!("invalid MCP URL `{clean_url}`: {e}"))?;

    if opts.auth_mode == McpAuthMode::Header
        && trim_opt(opts.auth_header.clone()).is_none()
    {
        bail!("--auth-header <HEADER> is required when `--auth-mode header` is used");
    }
    if opts.auth_mode == McpAuthMode::None
        && (opts.secret_env.is_some()
            || opts.secret_name.is_some()
            || opts.secret_scope.is_some()
            || opts.secret_field.is_some()
            || opts.secret_value_stdin
            || opts.secret_value_env.is_some())
    {
        bail!("--secret-* options cannot be combined with `--auth-mode none`");
    }

    let secret_value = read_secret_value_inputs(
        opts.secret_value_stdin,
        opts.secret_value_env.as_deref(),
    )?;

    let secret = if opts.auth_mode == McpAuthMode::None {
        None
    } else if let Some(var) = trim_opt(opts.secret_env) {
        Some(SecretBinding::Env { var })
    } else if opts.secret_scope.is_some() || opts.secret_name.is_some() || opts.secret_field.is_some() {
        let scope = opts.secret_scope.unwrap_or(SecretScope::Shared);
        let name = trim_opt(opts.secret_name)
            .unwrap_or_else(|| format!("{profile}/mcp/{id}"));
        Some(SecretBinding::Db {
            scope,
            name,
            field: trim_opt(opts.secret_field).or_else(|| Some("token".to_string())),
        })
    } else if secret_value.is_some() {
        Some(SecretBinding::Db {
            scope: SecretScope::Shared,
            name: format!("{profile}/mcp/{id}"),
            field: Some("token".to_string()),
        })
    } else {
        None
    };

    upload_mcp_db_secret_if_requested(&api, &profile, id, secret.as_ref(), secret_value).await?;

    let spec = McpServerSpec {
        id: id.to_string(),
        name: trim_opt(opts.name).unwrap_or_else(|| id.to_string()),
        description: trim_opt(opts.description).unwrap_or_default(),
        url: clean_url,
        enabled: opts.enabled,
        auth_mode: opts.auth_mode,
        auth_header: trim_opt(opts.auth_header),
        auth_scheme: opts.auth_scheme.map(|s| s.trim().to_string()),
        secret,
        protocol: trim_opt(opts.protocol),
        preset: Some(
            trim_opt(opts.preset).unwrap_or_else(|| "readonly".to_string()),
        ),
        rules: Vec::new(),
        allow_insecure_http: opts.allow_insecure_http,
    };

    let created = api.create_mcp_server(&profile, &spec).await?;
    if opts.json {
        return print_json(&created);
    }
    println!(
        "Added MCP server `{}` ({}) to profile `{profile}`.",
        created.spec.id, created.spec.url
    );
    Ok(())
}

pub async fn cmd_mcp_update(opts: McpUpdateOpts) -> anyhow::Result<()> {
    let api = ApiClient::from_env()?;
    let profile = api.resolve_profile(opts.profile)?;
    let id = validate_id_segment(&opts.id, "MCP server", &format!("cx mcp list -p {profile}"))?;
    let current = api.get_mcp_server(&profile, id).await?;
    let mut spec = current.spec.clone();

    if let Some(url) = opts.url {
        spec.url = url.trim().to_string();
    }
    if let Some(name) = opts.name {
        spec.name = name.trim().to_string();
    }
    if let Some(desc) = opts.description {
        spec.description = desc.trim().to_string();
    }
    if let Some(mode) = opts.auth_mode {
        spec.auth_mode = mode;
        if mode == McpAuthMode::None {
            spec.auth_header = None;
            spec.auth_scheme = None;
            spec.secret = None;
        }
    }
    if let Some(hdr) = opts.auth_header {
        spec.auth_header = trim_opt(Some(hdr));
    }
    if let Some(scheme) = opts.auth_scheme {
        spec.auth_scheme = Some(scheme.trim().to_string());
    }
    if opts.clear_secret {
        spec.secret = None;
    } else if let Some(var) = trim_opt(opts.secret_env) {
        spec.secret = Some(SecretBinding::Env { var });
    } else if opts.secret_scope.is_some() || opts.secret_name.is_some() || opts.secret_field.is_some() {
        let (prev_scope, prev_name, prev_field) = match &spec.secret {
            Some(SecretBinding::Db { scope, name, field }) => {
                (*scope, Some(name.clone()), field.clone())
            }
            _ => (SecretScope::Shared, None, Some("token".to_string())),
        };
        let scope = opts.secret_scope.unwrap_or(prev_scope);
        let name = trim_opt(opts.secret_name)
            .or(prev_name)
            .unwrap_or_else(|| format!("{profile}/mcp/{id}"));
        let field = trim_opt(opts.secret_field).or(prev_field);
        spec.secret = Some(SecretBinding::Db { scope, name, field });
    }

    if let Some(preset) = opts.preset {
        spec.preset = Some(preset.trim().to_string());
    }
    if let Some(proto) = opts.protocol {
        spec.protocol = trim_opt(Some(proto));
    }
    if let Some(allow_http) = opts.allow_insecure_http {
        spec.allow_insecure_http = allow_http;
    }
    if let Some(enabled) = opts.enabled {
        spec.enabled = enabled;
    }

    let secret_value = read_secret_value_inputs(
        opts.secret_value_stdin,
        opts.secret_value_env.as_deref(),
    )?;
    if spec.auth_mode == McpAuthMode::None && secret_value.is_some() {
        bail!("cannot store secret value when `--auth-mode none` is set");
    }
    if secret_value.is_some() && spec.secret.is_none() {
        spec.secret = Some(SecretBinding::Db {
            scope: SecretScope::Shared,
            name: format!("{profile}/mcp/{id}"),
            field: Some("token".to_string()),
        });
    }
    upload_mcp_db_secret_if_requested(&api, &profile, id, spec.secret.as_ref(), secret_value).await?;

    let updated = api.update_mcp_server(&profile, id, &spec).await?;
    if opts.json {
        return print_json(&updated);
    }
    println!(
        "Updated MCP server `{}` in profile `{profile}`.",
        updated.spec.id
    );
    Ok(())
}

pub async fn cmd_mcp_remove(id: String, profile_opt: Option<String>) -> anyhow::Result<()> {
    let api = ApiClient::from_env()?;
    let profile = api.resolve_profile(profile_opt)?;
    let mcp_id = validate_id_segment(&id, "MCP server", &format!("cx mcp list -p {profile}"))?;
    api.delete_mcp_server(&profile, mcp_id).await?;
    println!("Removed MCP server `{mcp_id}` from profile `{profile}`.");
    Ok(())
}

pub async fn cmd_mcp_rule_list(
    id: String,
    profile_opt: Option<String>,
    include_preset: bool,
    json: bool,
) -> anyhow::Result<()> {
    let api = ApiClient::from_env()?;
    let profile = api.resolve_profile(profile_opt)?;
    let detail = api.get_mcp_server(&profile, id.trim()).await?;

    if json {
        return print_json(&serde_json::json!({
            "profile": profile,
            "id": detail.spec.id,
            "preset": detail.spec.preset,
            "preset_rules": include_preset.then_some(&detail.preset_rules),
            "custom_rules": &detail.spec.rules,
        }));
    }

    if include_preset {
        println!(
            "Preset `{}` rules ({}):",
            detail.spec.preset.as_deref().unwrap_or("none"),
            detail.preset_rules.len()
        );
        if !detail.preset_rules.is_empty() {
            print!("{}", render_rules_table(&detail.preset_rules));
        }
        println!();
    }

    println!(
        "Custom rules for `{}/mcp/{}` ({}):",
        profile,
        detail.spec.id,
        detail.spec.rules.len()
    );
    if detail.spec.rules.is_empty() {
        println!("(none)");
    } else {
        print!("{}", render_rules_table(&detail.spec.rules));
    }
    Ok(())
}

pub async fn cmd_mcp_rule_add(opts: McpRuleAddOpts) -> anyhow::Result<()> {
    let api = ApiClient::from_env()?;
    let profile = api.resolve_profile(opts.profile)?;
    let detail = api.get_mcp_server(&profile, opts.id.trim()).await?;
    let mut spec = detail.spec.clone();

    let methods = match opts.methods {
        Some(m) => normalize_rule_methods(m),
        None => vec!["*".to_string()],
    };
    let hosts = opts.hosts.map(clean_list).unwrap_or_default();
    // Keep empty `paths` unless explicitly passed: `resolve_mcp_server` scopes empty `paths`
    // cleanly to this MCP endpoint's base path, whereas `/**` fails validation for subpath URLs.
    let paths = opts.paths.map(clean_list).unwrap_or_default();
    let mcp_methods = opts.mcp_methods.map(clean_list).unwrap_or_default();
    let mcp_tools = opts.mcp_tools.map(clean_list).unwrap_or_default();

    let rule = PolicyRuleConfig {
        effect: opts.effect,
        methods,
        hosts,
        paths,
        mcp_methods,
        mcp_tools,
        aws_actions: vec![],
    };
    let inserted_at = insert_rule_at(&mut spec.rules, rule, opts.at)?;
    let updated = api.update_mcp_server(&profile, &spec.id, &spec).await?;
    if opts.json {
        return print_json(&updated);
    }
    println!(
        "Added rule #{inserted_at} on MCP server `{}/{}` (total: {} custom rules).",
        profile,
        updated.spec.id,
        updated.spec.rules.len()
    );
    Ok(())
}

pub async fn cmd_mcp_rule_remove(
    id: String,
    index: usize,
    profile_opt: Option<String>,
    json: bool,
) -> anyhow::Result<()> {
    let api = ApiClient::from_env()?;
    let profile = api.resolve_profile(profile_opt)?;
    let detail = api.get_mcp_server(&profile, id.trim()).await?;
    let mut spec = detail.spec.clone();
    let removed = remove_rule_1based(&mut spec.rules, index)?;
    let updated = api.update_mcp_server(&profile, &spec.id, &spec).await?;
    if json {
        return print_json(&serde_json::json!({
            "removed": removed,
            "mcp_server": updated,
        }));
    }
    println!(
        "Removed rule #{index} from `{}/{}` ({} custom rules remaining).",
        profile,
        updated.spec.id,
        updated.spec.rules.len()
    );
    Ok(())
}

pub async fn cmd_mcp_rule_clear(
    id: String,
    profile_opt: Option<String>,
    json: bool,
) -> anyhow::Result<()> {
    let api = ApiClient::from_env()?;
    let profile = api.resolve_profile(profile_opt)?;
    let detail = api.get_mcp_server(&profile, id.trim()).await?;
    let mut spec = detail.spec.clone();
    let count = spec.rules.len();
    spec.rules.clear();
    let updated = api.update_mcp_server(&profile, &spec.id, &spec).await?;
    if json {
        return print_json(&updated);
    }
    println!(
        "Cleared {count} custom rule(s) from `{}/{}`.",
        profile, updated.spec.id
    );
    Ok(())
}

pub async fn cmd_mcp_rule_preset(
    id: String,
    preset: String,
    profile_opt: Option<String>,
    json: bool,
) -> anyhow::Result<()> {
    let api = ApiClient::from_env()?;
    let profile = api.resolve_profile(profile_opt)?;
    let detail = api.get_mcp_server(&profile, id.trim()).await?;
    let mut spec = detail.spec.clone();
    spec.preset = Some(preset.trim().to_string());
    let updated = api.update_mcp_server(&profile, &spec.id, &spec).await?;
    if json {
        return print_json(&updated);
    }
    println!(
        "Set preset on `{}/{}` to `{}`.",
        profile,
        updated.spec.id,
        updated.spec.preset.as_deref().unwrap_or("none")
    );
    Ok(())
}

fn scope_mcp_rule_for_eval(detail: &McpServerDetail, rule: &PolicyRuleConfig) -> PolicyRuleConfig {
    let base = detail.path.trim_end_matches('/');
    let default_paths = if base.is_empty() {
        vec!["/**".to_string()]
    } else {
        vec![base.to_string(), format!("{base}/"), format!("{base}/**")]
    };
    PolicyRuleConfig {
        effect: rule.effect,
        methods: rule.methods.clone(),
        hosts: if rule.hosts.is_empty() {
            vec![detail.host.clone()]
        } else {
            rule.hosts.clone()
        },
        paths: if rule.paths.is_empty() {
            default_paths
        } else {
            rule.paths.clone()
        },
        mcp_methods: rule.mcp_methods.clone(),
        mcp_tools: rule.mcp_tools.clone(),
        aws_actions: rule.aws_actions.clone(),
    }
}

pub fn simulate_mcp_policy(
    profile_name: &str,
    detail: &McpServerDetail,
    method_raw: &str,
    path_raw: Option<&str>,
    mcp_method_raw: &str,
    mcp_tool_raw: Option<&str>,
) -> anyhow::Result<SimulateResult> {
    let method = {
        let m = method_raw.trim().to_ascii_uppercase();
        if m.is_empty() { "POST".to_string() } else { m }
    };
    let host = detail.host.clone();
    let path = match path_raw.map(str::trim).filter(|s| !s.is_empty()) {
        Some(p) if p.starts_with('/') => p.to_string(),
        Some(p) => format!("/{p}"),
        None => detail.path.clone(),
    };
    let path_only = path.split_once('?').map(|(p, _)| p).unwrap_or(&path);
    let mcp_tool = trim_opt(mcp_tool_raw.map(str::to_string));
    let mcp_method = trim_opt(Some(mcp_method_raw.to_string()))
        .or_else(|| mcp_tool.as_ref().map(|_| "tools/call".to_string()));

    let custom_rules: Vec<PolicyRuleConfig> = detail
        .spec
        .rules
        .iter()
        .map(|r| scope_mcp_rule_for_eval(detail, r))
        .collect();
    let mut combined = Vec::with_capacity(detail.preset_rules.len() + custom_rules.len());
    combined.extend(detail.preset_rules.iter().cloned());
    combined.extend(custom_rules.iter().cloned());
    let compiled = CompiledPolicy::compile(&combined)?;
    let policy_decision = compiled.evaluate_simulated(
        &method,
        &host,
        &path,
        mcp_method.as_deref(),
        mcp_tool.as_deref(),
    );

    let mut first_allow: Option<(&'static str, usize, PolicyRuleConfig)> = None;
    let mut deny_hit: Option<(&'static str, usize, PolicyRuleConfig)> = None;

    for (src, slice) in [
        ("preset", detail.preset_rules.as_slice()),
        ("custom", custom_rules.as_slice()),
    ] {
        if deny_hit.is_some() {
            break;
        }
        for (idx, rule) in slice.iter().enumerate() {
            if !single_rule_matches(
                rule,
                &method,
                &host,
                &path,
                mcp_method.as_deref(),
                mcp_tool.as_deref(),
            )? {
                continue;
            }
            match rule.effect {
                PolicyEffect::Deny => {
                    deny_hit = Some((src, idx + 1, rule.clone()));
                    break;
                }
                PolicyEffect::Allow if first_allow.is_none() => {
                    first_allow = Some((src, idx + 1, rule.clone()));
                }
                PolicyEffect::Allow => {}
            }
        }
    }

    let (decision, source, matched_rule_index, matched_rule, reason) =
        match (policy_decision, deny_hit, first_allow) {
            (PolicyDecision::Deny(_), Some((src, idx, rule)), _) => (
                "deny".to_string(),
                src.to_string(),
                Some(idx),
                Some(rule),
                format!("matched {src} deny rule #{idx}"),
            ),
            (PolicyDecision::Allow, None, Some((src, idx, rule))) => (
                "allow".to_string(),
                src.to_string(),
                Some(idx),
                Some(rule),
                format!("matched {src} allow rule #{idx}"),
            ),
            (PolicyDecision::Deny(msg), _, _) => (
                "deny".to_string(),
                "default_deny".to_string(),
                None,
                None,
                msg,
            ),
            (PolicyDecision::Allow, _, _) => (
                "allow".to_string(),
                "preset".to_string(),
                None,
                None,
                "allowed by policy".to_string(),
            ),
        };

    let suggested_rule_cmd = (decision == "deny").then(|| {
        let mut cmd = format!(
            "cx mcp rule add -p {profile_name} {} --effect allow --methods {method} --paths {path_only}",
            detail.spec.id
        );
        if let Some(ref mm) = mcp_method {
            let _ = write!(cmd, " --mcp-methods {mm}");
        }
        if let Some(ref mt) = mcp_tool {
            let _ = write!(cmd, " --mcp-tools {mt}");
        }
        cmd
    });

    Ok(SimulateResult {
        profile: profile_name.to_string(),
        platform: detail.spec.id.clone(),
        preset: detail.spec.preset.clone(),
        method,
        host,
        path,
        mcp_method,
        mcp_tool,
        decision,
        source,
        matched_rule_index,
        matched_rule,
        reason,
        host_in_inject_hosts: true,
        host_in_profile_deny_hosts: false,
        suggested_rule_cmd,
    })
}

pub async fn cmd_mcp_simulate(opts: McpSimulateOpts) -> anyhow::Result<()> {
    let api = ApiClient::from_env()?;
    let profile = api.resolve_profile(opts.profile)?;
    let detail = api.get_mcp_server(&profile, opts.id.trim()).await?;
    let result = simulate_mcp_policy(
        &profile,
        &detail,
        &opts.method,
        opts.path.as_deref(),
        &opts.mcp_method,
        opts.mcp_tool.as_deref(),
    )?;
    if opts.json {
        return print_json(&result);
    }

    println!("Profile:  {}", result.profile);
    println!(
        "MCP:      {} (preset: {})",
        result.platform,
        result.preset.as_deref().unwrap_or("none")
    );
    println!("Request:  {} {}{}", result.method, result.host, result.path);
    println!(
        "RPC:      {}{}",
        result.mcp_method.as_deref().unwrap_or("*"),
        result
            .mcp_tool
            .as_deref()
            .map(|t| format!(":{t}"))
            .unwrap_or_default()
    );
    println!("Decision: {}", result.decision);
    match result.matched_rule_index {
        Some(idx) => println!("Source:   {} rule #{idx} ({})", result.source, result.reason),
        None => println!("Source:   {} ({})", result.source, result.reason),
    }
    if let Some(ref hint) = result.suggested_rule_cmd {
        println!("Hint:     add an allow rule with:");
        println!("  {hint}");
    }
    Ok(())
}

// ============================================================================
// Per-Server Stdout Config Generation (`cx mcp config`) — Zero Local Files
// ============================================================================

fn format_toml_key(key: &str) -> String {
    if !key.is_empty()
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        key.to_string()
    } else {
        serde_json::to_string(key).unwrap_or_else(|_| format!("\"{key}\""))
    }
}

fn format_toml_array(items: &[String]) -> anyhow::Result<String> {
    let encoded = items
        .iter()
        .map(serde_json::to_string)
        .collect::<Result<Vec<_>, _>>()?
        .join(", ");
    Ok(format!("[{encoded}]"))
}

fn stdio_args_for_server(server_id: &str, explicit_profile: Option<&str>) -> Vec<String> {
    let mut args = vec![
        "mcp".to_string(),
        "stdio".to_string(),
        server_id.to_string(),
    ];
    if let Some(profile) = explicit_profile.map(str::trim).filter(|s| !s.is_empty()) {
        args.push("--profile".to_string());
        args.push(profile.to_string());
    }
    args
}

pub fn render_mcp_client_configs(
    client: McpClientTarget,
    server_ids: &[String],
    explicit_profile: Option<&str>,
) -> anyhow::Result<String> {
    if server_ids.is_empty() {
        bail!("no enabled MCP servers selected for config rendering");
    }
    match client {
        McpClientTarget::Claude => {
            let mut map = serde_json::Map::new();
            for id in server_ids {
                map.insert(
                    id.clone(),
                    serde_json::json!({
                        "command": "cx",
                        "args": stdio_args_for_server(id, explicit_profile),
                    }),
                );
            }
            let doc = serde_json::json!({ "mcpServers": map });
            Ok(format!("{}\n", serde_json::to_string_pretty(&doc)?))
        }
        McpClientTarget::Codex => {
            let mut out = String::new();
            for (idx, id) in server_ids.iter().enumerate() {
                if idx > 0 {
                    out.push('\n');
                }
                let args_toml = format_toml_array(&stdio_args_for_server(id, explicit_profile))?;
                writeln!(out, "[mcp_servers.{}]", format_toml_key(id)).unwrap();
                writeln!(out, "command = \"cx\"").unwrap();
                writeln!(out, "args = {args_toml}").unwrap();
            }
            Ok(out)
        }
        McpClientTarget::Cove => {
            let mut map = serde_json::Map::new();
            for id in server_ids {
                let mut cmd = Vec::with_capacity(5);
                cmd.push("cx".to_string());
                cmd.extend(stdio_args_for_server(id, explicit_profile));
                map.insert(
                    id.clone(),
                    serde_json::json!({
                        "type": "local",
                        "command": cmd,
                        "enabled": true,
                    }),
                );
            }
            let doc = serde_json::json!({ "mcp": map });
            Ok(format!("{}\n", serde_json::to_string_pretty(&doc)?))
        }
    }
}

pub async fn cmd_mcp_config(
    client: McpClientTarget,
    id: Option<String>,
    profile_opt: Option<String>,
) -> anyhow::Result<()> {
    let explicit_profile = profile_opt
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let creds = ClientCredentials::load()?;
    let effective_profile = resolve_profile_for_creds(
        explicit_profile
            .clone()
            .or_else(|| env::var("CX_PROFILE").ok()),
        &creds,
    )?;

    let servers = fetch_profile_mcp_servers_with_creds(&creds, &effective_profile).await?;
    let selected_ids = if let Some(filter) = trim_opt(id) {
        vec![find_mcp_server(&servers, &filter)?.id.clone()]
    } else if servers.is_empty() {
        bail!(
            "no enabled MCP servers configured on profile `{effective_profile}`\n  \
             hint: add one with `cx mcp add my-mcp --url https://mcp.example.com/mcp -p {effective_profile}`"
        );
    } else {
        servers.into_iter().map(|s| s.id).collect()
    };

    print!(
        "{}",
        render_mcp_client_configs(client, &selected_ids, explicit_profile.as_deref())?
    );
    Ok(())
}

// ============================================================================
// Session / QUIC / SSE Infrastructure (Live Queries & Single-Server Bridge)
// ============================================================================

async fn create_session_with_creds(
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

pub async fn fetch_profile_mcp_servers_with_creds(
    creds: &ClientCredentials,
    profile: &str,
) -> anyhow::Result<Vec<ClientMcpServerSpec>> {
    let http = build_direct_http_client(Duration::from_secs(5), Duration::from_secs(15));
    let creds_lock = tokio::sync::RwLock::new(creds.clone());
    let session = create_session_with_creds(&http, &creds_lock, profile).await?;
    let latest_creds = creds_lock.read().await.clone();
    revoke_session_best_effort(&http, &latest_creds, &session.session_id).await;
    Ok(session.client.mcp_servers)
}

pub fn find_mcp_server<'a>(
    servers: &'a [ClientMcpServerSpec],
    id: &str,
) -> anyhow::Result<&'a ClientMcpServerSpec> {
    if let Some(exact) = servers.iter().find(|s| s.id == id) {
        return Ok(exact);
    }
    if let Some(by_platform) = servers.iter().find(|s| s.platform_id == id) {
        return Ok(by_platform);
    }
    let avail: Vec<&str> = servers.iter().map(|s| s.id.as_str()).collect();
    if avail.is_empty() {
        bail!("MCP server `{id}` not found (no enabled MCP servers on this profile)");
    }
    bail!(
        "MCP server `{id}` not found (available: {})",
        avail.join(", ")
    );
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StdioFraming {
    Newline,
    ContentLength,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseEvent {
    pub event: String,
    pub data: String,
}

#[derive(Default)]
pub struct SseParser {
    line_buf: Vec<u8>,
    event_type: String,
    data_lines: Vec<String>,
}

impl SseParser {
    pub fn push(&mut self, chunk: &[u8]) -> Vec<SseEvent> {
        let mut events = Vec::new();
        for &b in chunk {
            if b == b'\n' {
                if self.line_buf.last() == Some(&b'\r') {
                    self.line_buf.pop();
                }
                let line = String::from_utf8_lossy(&self.line_buf).into_owned();
                self.line_buf.clear();
                self.process_line(&line, &mut events);
            } else {
                self.line_buf.push(b);
            }
        }
        events
    }

    pub fn finish(&mut self) -> Vec<SseEvent> {
        let mut events = Vec::new();
        if !self.line_buf.is_empty() {
            if self.line_buf.last() == Some(&b'\r') {
                self.line_buf.pop();
            }
            let line = String::from_utf8_lossy(&self.line_buf).into_owned();
            self.line_buf.clear();
            self.process_line(&line, &mut events);
        }
        self.flush_event(&mut events);
        events
    }

    fn process_line(&mut self, line: &str, events: &mut Vec<SseEvent>) {
        if line.is_empty() {
            self.flush_event(events);
            return;
        }
        if line.starts_with(':') {
            return;
        }
        let (field, val) = match line.split_once(':') {
            Some((f, v)) => (f, v.strip_prefix(' ').unwrap_or(v)),
            None => (line, ""),
        };
        match field {
            "event" => self.event_type = val.to_string(),
            "data" => self.data_lines.push(val.to_string()),
            _ => {}
        }
    }

    fn flush_event(&mut self, events: &mut Vec<SseEvent>) {
        if self.data_lines.is_empty() {
            self.event_type.clear();
            return;
        }
        let data = self.data_lines.join("\n");
        self.data_lines.clear();
        let event = if self.event_type.is_empty() {
            "message".to_string()
        } else {
            std::mem::take(&mut self.event_type)
        };
        events.push(SseEvent { event, data });
    }
}

pub async fn read_stdio_frame<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    framing: &mut Option<StdioFraming>,
) -> anyhow::Result<Option<serde_json::Value>> {
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).await?;
        if n == 0 {
            return Ok(None);
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed
            .to_ascii_lowercase()
            .starts_with("content-length:")
        {
            *framing = Some(StdioFraming::ContentLength);
            let (_, len_raw) = trimmed
                .split_once(':')
                .ok_or_else(|| anyhow::anyhow!("malformed Content-Length header"))?;
            let content_len: usize = len_raw
                .trim()
                .parse()
                .context("invalid Content-Length integer")?;
            if content_len > MAX_STDIO_MESSAGE_BYTES {
                bail!("stdio JSON-RPC frame exceeds {MAX_STDIO_MESSAGE_BYTES} byte limit");
            }
            loop {
                let mut hdr = String::new();
                let hn = reader.read_line(&mut hdr).await?;
                if hn == 0 {
                    bail!("unexpected EOF while reading stdio headers");
                }
                if hdr.trim().is_empty() {
                    break;
                }
            }
            let mut body = vec![0u8; content_len];
            reader.read_exact(&mut body).await?;
            let val: serde_json::Value = serde_json::from_slice(&body)
                .context("invalid JSON-RPC frame in Content-Length payload")?;
            return Ok(Some(val));
        }

        if framing.is_none() {
            *framing = Some(StdioFraming::Newline);
        }
        let val: serde_json::Value =
            serde_json::from_str(trimmed).context("invalid JSON-RPC line on stdin")?;
        return Ok(Some(val));
    }
}

pub fn encode_stdio_frame(
    framing: StdioFraming,
    msg: &serde_json::Value,
) -> anyhow::Result<Vec<u8>> {
    let payload = serde_json::to_vec(msg)?;
    match framing {
        StdioFraming::Newline => {
            let mut out = Vec::with_capacity(payload.len() + 1);
            out.extend_from_slice(&payload);
            out.push(b'\n');
            Ok(out)
        }
        StdioFraming::ContentLength => {
            let header = format!("Content-Length: {}\r\n\r\n", payload.len());
            let mut out = Vec::with_capacity(header.len() + payload.len());
            out.extend_from_slice(header.as_bytes());
            out.extend_from_slice(&payload);
            Ok(out)
        }
    }
}

#[derive(Clone)]
struct ActiveBridgeSession {
    session_id: String,
    expires_at: i64,
    tunnel: QuicTunnelClient,
    mcp_servers: Vec<ClientMcpServerSpec>,
}

struct BridgeSessionManager {
    http: reqwest::Client,
    creds: tokio::sync::RwLock<ClientCredentials>,
    profile: String,
    target_id: String,
    quic_ca_pem: Option<String>,
    connect_timeout: Duration,
    active: RwLock<Arc<ActiveBridgeSession>>,
    refresh_mutex: AsyncMutex<()>,
}

impl BridgeSessionManager {
    async fn connect_initial(
        creds: ClientCredentials,
        profile: String,
        target_id: String,
    ) -> anyhow::Result<Arc<Self>> {
        let connect_timeout = Duration::from_secs(10);
        let http = build_direct_http_client(connect_timeout, Duration::from_secs(30));
        let quic_ca_pem = load_quic_ca_pem(&creds)?;
        let creds_lock = tokio::sync::RwLock::new(creds);
        let session = create_session_with_creds(&http, &creds_lock, &profile).await?;
        if let Err(err) = find_mcp_server(&session.client.mcp_servers, &target_id) {
            let latest = creds_lock.read().await.clone();
            revoke_session_best_effort(&http, &latest, &session.session_id).await;
            return Err(err);
        }
        let tunnel = connect_bridge_tunnel(&session, quic_ca_pem.clone(), connect_timeout).await?;

        Ok(Arc::new(Self {
            http,
            creds: creds_lock,
            profile,
            target_id,
            quic_ca_pem,
            connect_timeout,
            active: RwLock::new(Arc::new(ActiveBridgeSession {
                session_id: session.session_id,
                expires_at: session.expires_at,
                tunnel,
                mcp_servers: session.client.mcp_servers,
            })),
            refresh_mutex: AsyncMutex::new(()),
        }))
    }

    async fn current(&self) -> Arc<ActiveBridgeSession> {
        Arc::clone(&*self.active.read().await)
    }

    async fn fresh(&self) -> Arc<ActiveBridgeSession> {
        let snap = self.current().await;
        if now_unix_secs() >= snap.expires_at.saturating_sub(2)
            && let Ok(refreshed) = self.refresh_if_matches(&snap.session_id).await
        {
            return refreshed;
        }
        snap
    }

    async fn refresh_if_matches(
        &self,
        expected_sid: &str,
    ) -> anyhow::Result<Arc<ActiveBridgeSession>> {
        let _guard = self.refresh_mutex.lock().await;
        let current = self.current().await;
        if current.session_id != expected_sid {
            return Ok(current);
        }

        let new_session = create_session_with_creds(&self.http, &self.creds, &self.profile).await?;
        if let Err(err) = find_mcp_server(&new_session.client.mcp_servers, &self.target_id) {
            let latest = self.creds.read().await.clone();
            revoke_session_best_effort(&self.http, &latest, &new_session.session_id).await;
            return Err(err);
        }
        let new_tunnel =
            connect_bridge_tunnel(&new_session, self.quic_ca_pem.clone(), self.connect_timeout)
                .await?;

        let next = Arc::new(ActiveBridgeSession {
            session_id: new_session.session_id,
            expires_at: new_session.expires_at,
            tunnel: new_tunnel,
            mcp_servers: new_session.client.mcp_servers,
        });

        let old_tunnel = {
            let mut w = self.active.write().await;
            let prev = Arc::clone(&w);
            *w = Arc::clone(&next);
            prev.tunnel.clone()
        };

        let http = self.http.clone();
        let creds = self.creds.read().await.clone();
        let old_sid = current.session_id.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(10)).await;
            old_tunnel.close();
            revoke_session_best_effort(&http, &creds, &old_sid).await;
        });

        info!(
            profile = %self.profile,
            mcp = %self.target_id,
            new_session_id = %next.session_id,
            "renewed cx MCP session"
        );
        Ok(next)
    }

    async fn shutdown(&self) {
        let cur = self.current().await;
        cur.tunnel.close();
        let latest = self.creds.read().await.clone();
        revoke_session_best_effort(&self.http, &latest, &cur.session_id).await;
    }
}

async fn connect_bridge_tunnel(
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
    let tls_opts = cx_tunnel::QuicClientTlsOptions {
        extra_ca_pem: quic_ca_pem,
    };
    let tuning = cx_tunnel::QuicTuning::default();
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

enum BridgeOutput {
    Stdout(AsyncMutex<tokio::io::Stdout>, StdioFraming),
    StderrProgress,
}

struct StdoutWriter {
    mode: BridgeOutput,
}

impl StdoutWriter {
    fn new(framing: StdioFraming) -> Arc<Self> {
        Arc::new(Self {
            mode: BridgeOutput::Stdout(AsyncMutex::new(tokio::io::stdout()), framing),
        })
    }

    fn stderr_only() -> Arc<Self> {
        Arc::new(Self {
            mode: BridgeOutput::StderrProgress,
        })
    }

    async fn write_json(&self, val: &serde_json::Value) -> anyhow::Result<()> {
        match &self.mode {
            BridgeOutput::Stdout(inner, framing) => {
                let bytes = encode_stdio_frame(*framing, val)?;
                let mut out = inner.lock().await;
                out.write_all(&bytes).await?;
                out.flush().await?;
            }
            BridgeOutput::StderrProgress => {
                if let Some(method) = val.get("method").and_then(serde_json::Value::as_str) {
                    eprintln!("[mcp notification] {method}");
                }
            }
        }
        Ok(())
    }
}

#[derive(Default)]
struct McpProtocolState {
    mcp_session_id: Option<String>,
    protocol_version: Option<String>,
    cached_initialize: Option<serde_json::Value>,
    cached_initialized: Option<serde_json::Value>,
}

struct UpstreamClient {
    server_id: String,
    sessions: Arc<BridgeSessionManager>,
    scheme: String,
    host: String,
    port: u16,
    path_and_query: String,
    proto_state: RwLock<McpProtocolState>,
    recovery_lock: AsyncMutex<()>,
    init_lock: AsyncMutex<()>,
    initialized: AtomicBool,
    reinit_seq: AtomicU64,
    stdout: Arc<StdoutWriter>,
}

impl UpstreamClient {
    fn new(
        spec: &ClientMcpServerSpec,
        sessions: Arc<BridgeSessionManager>,
        stdout: Arc<StdoutWriter>,
    ) -> anyhow::Result<Arc<Self>> {
        let parsed = parse_mcp_endpoint_url(&spec.url, true)
            .map_err(|e| anyhow::anyhow!("invalid MCP endpoint URL `{}`: {e}", spec.url))?;
        Ok(Arc::new(Self {
            server_id: spec.id.clone(),
            sessions,
            scheme: parsed.scheme,
            host: parsed.host,
            port: parsed.port,
            path_and_query: parsed.path_and_query,
            proto_state: RwLock::new(McpProtocolState {
                protocol_version: spec.protocol.clone(),
                ..Default::default()
            }),
            recovery_lock: AsyncMutex::new(()),
            init_lock: AsyncMutex::new(()),
            initialized: AtomicBool::new(false),
            reinit_seq: AtomicU64::new(0),
            stdout,
        }))
    }

    async fn build_request_meta(
        &self,
        method: &str,
        snap: &ActiveBridgeSession,
        has_json_body: bool,
    ) -> anyhow::Result<(RequestMeta, Option<String>)> {
        let mcp_spec = find_mcp_server(&snap.mcp_servers, &self.server_id)?;
        let (mcp_session_id, protocol_version) = {
            let st = self.proto_state.read().await;
            (st.mcp_session_id.clone(), st.protocol_version.clone())
        };

        let mut headers = Vec::new();
        headers.push((
            "host".into(),
            if (self.scheme == "https" && self.port == 443)
                || (self.scheme == "http" && self.port == 80)
            {
                self.host.as_bytes().to_vec()
            } else {
                format!("{}:{}", self.host, self.port).into_bytes()
            },
        ));
        headers.push((
            "accept".into(),
            b"application/json, text/event-stream".to_vec(),
        ));
        if has_json_body {
            headers.push(("content-type".into(), b"application/json".to_vec()));
        }
        if let Some(ref sid) = mcp_session_id {
            headers.push(("mcp-session-id".into(), sid.as_bytes().to_vec()));
        }
        if let Some(ref pv) = protocol_version {
            headers.push(("mcp-protocol-version".into(), pv.as_bytes().to_vec()));
        }
        if let Some(ref hdr_name) = mcp_spec.auth_header
            && !mcp_spec.virtual_key.is_empty()
        {
            let hdr_val = match mcp_spec.auth_scheme.as_deref() {
                Some(scheme) if !scheme.is_empty() => {
                    format!("{scheme} {}", mcp_spec.virtual_key)
                }
                _ => mcp_spec.virtual_key.clone(),
            };
            headers.push((hdr_name.clone(), hdr_val.into_bytes()));
        }

        let meta = RequestMeta {
            request_id: Uuid::new_v4().to_string(),
            method: method.to_string(),
            scheme: self.scheme.clone(),
            host: self.host.clone(),
            port: self.port,
            path_and_query: self.path_and_query.clone(),
            headers,
            profile_hint: Some(self.sessions.profile.clone()),
        };
        Ok((meta, mcp_session_id))
    }

    async fn open_and_send_l7(
        &self,
        method: &str,
        body: &[u8],
    ) -> anyhow::Result<(ResponseMeta, quinn::RecvStream, Option<String>)> {
        let mut snap = self.sessions.fresh().await;
        for attempt in 0..2 {
            let (meta, sent_sid) = self
                .build_request_meta(method, &snap, !body.is_empty())
                .await?;
            match snap.tunnel.open_l7_stream(&meta).await {
                Ok((mut q_send, mut q_recv)) => {
                    if !body.is_empty()
                        && let Err(e) = q_send.write_all(body).await
                    {
                        if attempt == 0 {
                            snap = self.sessions.refresh_if_matches(&snap.session_id).await?;
                            continue;
                        }
                        bail!("failed writing request to QUIC tunnel: {e}");
                    }
                    let _ = q_send.finish();
                    match read_frame::<_, ResponseMeta>(&mut q_recv).await {
                        Ok(resp_meta) => return Ok((resp_meta, q_recv, sent_sid)),
                        Err(e) if attempt == 0 => {
                            debug!(error = %e, "QUIC stream interrupted before ResponseMeta; reconnecting session");
                            snap = self.sessions.refresh_if_matches(&snap.session_id).await?;
                            continue;
                        }
                        Err(e) => bail!("failed reading ResponseMeta from cx-server: {e}"),
                    }
                }
                Err(e) if attempt == 0 => {
                    debug!(error = %e, "QUIC open_l7_stream failed; reconnecting session");
                    snap = self.sessions.refresh_if_matches(&snap.session_id).await?;
                }
                Err(e) => bail!("failed opening QUIC stream to cx-server: {e}"),
            }
        }
        bail!("exhausted QUIC stream reconnect attempts")
    }

    async fn capture_response_headers(&self, resp_headers: &[(String, Vec<u8>)]) {
        for (k, v) in resp_headers {
            if k.eq_ignore_ascii_case("mcp-session-id")
                && let Ok(sid) = std::str::from_utf8(v)
            {
                let trimmed = sid.trim();
                if !trimmed.is_empty() {
                    let mut st = self.proto_state.write().await;
                    st.mcp_session_id = Some(trimmed.to_string());
                }
            }
        }
    }

    async fn maybe_capture_init_protocol_version(&self, msg: &serde_json::Value) {
        if let Some(pv) = msg
            .get("result")
            .and_then(|r| r.get("protocolVersion"))
            .and_then(serde_json::Value::as_str)
            && !pv.trim().is_empty()
        {
            let mut st = self.proto_state.write().await;
            st.protocol_version = Some(pv.trim().to_string());
        }
    }

    async fn recover_expired_mcp_session(&self, expired_sid: &str) -> anyhow::Result<bool> {
        let _guard = self.recovery_lock.lock().await;
        let (init_req, initialized_notif) = {
            let mut st = self.proto_state.write().await;
            if st.mcp_session_id.as_deref() != Some(expired_sid) {
                return Ok(st.mcp_session_id.is_some());
            }
            st.mcp_session_id = None;
            let Some(init) = st.cached_initialize.clone() else {
                return Ok(false);
            };
            (init, st.cached_initialized.clone())
        };

        let mut synthetic_init = init_req;
        let seq = self.reinit_seq.fetch_add(1, Ordering::Relaxed) + 1;
        if let Some(obj) = synthetic_init.as_object_mut() {
            obj.insert(
                "id".into(),
                serde_json::Value::String(format!("cx-reinit-{seq}")),
            );
        }
        let body = serde_json::to_vec(&synthetic_init)?;
        let (resp_meta, mut q_recv, _) = self.open_and_send_l7("POST", &body).await?;
        let resp_bytes = q_recv.read_to_end(MAX_HTTP_RESPONSE_BYTES).await?;
        if !(200..300).contains(&resp_meta.status) {
            bail!(
                "MCP session recovery initialize failed (HTTP {})",
                resp_meta.status
            );
        }
        self.capture_response_headers(&resp_meta.headers).await;
        if let Some(val) = extract_init_response_json(&resp_meta.headers, &resp_bytes) {
            self.maybe_capture_init_protocol_version(&val).await;
        }

        if let Some(notif) = initialized_notif {
            let notif_bytes = serde_json::to_vec(&notif)?;
            let (n_meta, mut n_recv, _) = self.open_and_send_l7("POST", &notif_bytes).await?;
            let _ = n_recv.read_to_end(1024 * 1024).await;
            self.capture_response_headers(&n_meta.headers).await;
        }
        Ok(true)
    }

    async fn send_delete_session_best_effort(&self) {
        let has_sid = self.proto_state.read().await.mcp_session_id.is_some();
        if !has_sid {
            return;
        }
        let _ = tokio::time::timeout(Duration::from_secs(1), async {
            if let Ok((_, mut recv, _)) = self.open_and_send_l7("DELETE", b"").await {
                let _ = recv.read_to_end(64 * 1024).await;
            }
        })
        .await;
        let mut st = self.proto_state.write().await;
        st.mcp_session_id = None;
        self.initialized.store(false, Ordering::Release);
    }

    async fn send_post(
        &self,
        msg: &serde_json::Value,
        stream_to_stdout: bool,
    ) -> anyhow::Result<Option<serde_json::Value>> {
        let rpc_method = msg
            .get("method")
            .and_then(serde_json::Value::as_str)
            .map(str::to_string);
        let req_id = msg.get("id").cloned();

        if rpc_method.as_deref() == Some("initialize") {
            self.send_delete_session_best_effort().await;
            let mut st = self.proto_state.write().await;
            st.mcp_session_id = None;
            st.protocol_version = msg
                .get("params")
                .and_then(|p| p.get("protocolVersion"))
                .and_then(serde_json::Value::as_str)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            st.cached_initialize = Some(msg.clone());
        } else if rpc_method.as_deref() == Some("notifications/initialized") {
            let mut st = self.proto_state.write().await;
            st.cached_initialized = Some(msg.clone());
        }

        let body_bytes = serde_json::to_vec(msg)?;

        for attempt in 0..2 {
            let (resp_meta, mut q_recv, sent_sid) =
                self.open_and_send_l7("POST", &body_bytes).await?;

            if resp_meta.status == 404
                && attempt == 0
                && rpc_method.as_deref() != Some("initialize")
                && let Some(stale_sid) = sent_sid
            {
                let _ = q_recv.read_to_end(1024 * 1024).await;
                if self.recover_expired_mcp_session(&stale_sid).await? {
                    continue;
                }
            }

            self.capture_response_headers(&resp_meta.headers).await;

            if matches!(resp_meta.status, 202 | 204) {
                let _ = q_recv.read_to_end(1024 * 1024).await;
                return Ok(None);
            }

            if !(200..300).contains(&resp_meta.status) {
                let err_body = q_recv.read_to_end(1024 * 1024).await.unwrap_or_default();
                let detail = format_gateway_or_http_error(
                    resp_meta.status,
                    &err_body,
                    resp_meta.cx_error.as_ref(),
                );
                let err_val =
                    build_http_rejected_jsonrpc(msg, req_id.as_ref(), resp_meta.status, &detail);
                if stream_to_stdout {
                    if let Some(val) = err_val {
                        self.stdout.write_json(&val).await?;
                    } else {
                        warn!(status = resp_meta.status, detail = %detail, "MCP notification rejected");
                    }
                    return Ok(None);
                }
                return Ok(err_val);
            }

            let is_sse = has_sse_content_type(&resp_meta.headers);
            if is_sse {
                let mut parser = SseParser::default();
                let mut buf = [0u8; 16 * 1024];
                let mut final_resp = None;
                while let Some(n) = q_recv.read(&mut buf).await? {
                    for ev in parser.push(&buf[..n]) {
                        if let Some(resp) = self
                            .process_sse_event(
                                ev,
                                rpc_method.as_deref(),
                                req_id.as_ref(),
                                stream_to_stdout,
                            )
                            .await?
                        {
                            final_resp = Some(resp);
                        }
                    }
                }
                for ev in parser.finish() {
                    if let Some(resp) = self
                        .process_sse_event(
                            ev,
                            rpc_method.as_deref(),
                            req_id.as_ref(),
                            stream_to_stdout,
                        )
                        .await?
                    {
                        final_resp = Some(resp);
                    }
                }
                return Ok(final_resp);
            }

            let resp_bytes = q_recv.read_to_end(MAX_HTTP_RESPONSE_BYTES).await?;
            if resp_bytes.iter().all(|b| b.is_ascii_whitespace()) {
                return Ok(None);
            }
            let parsed: serde_json::Value = serde_json::from_slice(&resp_bytes).with_context(|| {
                format!(
                    "MCP HTTP {} response was neither SSE nor valid JSON",
                    resp_meta.status
                )
            })?;
            if rpc_method.as_deref() == Some("initialize") {
                self.maybe_capture_init_protocol_version(&parsed).await;
            }
            if stream_to_stdout {
                self.stdout.write_json(&parsed).await?;
                return Ok(None);
            }
            return Ok(Some(parsed));
        }
        Ok(None)
    }

    async fn process_sse_event(
        &self,
        ev: SseEvent,
        rpc_method: Option<&str>,
        req_id: Option<&serde_json::Value>,
        stream_to_stdout: bool,
    ) -> anyhow::Result<Option<serde_json::Value>> {
        if ev.event != "message" || ev.data.trim().is_empty() {
            return Ok(None);
        }
        let val: serde_json::Value = serde_json::from_str(&ev.data)
            .with_context(|| "invalid JSON-RPC event in MCP SSE stream")?;
        if rpc_method == Some("initialize") {
            self.maybe_capture_init_protocol_version(&val).await;
        }
        if stream_to_stdout {
            self.stdout.write_json(&val).await?;
            return Ok(None);
        }
        if req_id.is_some()
            && val.get("id").is_some_and(|v| !v.is_null())
            && (val.get("result").is_some() || val.get("error").is_some())
        {
            return Ok(Some(val));
        }
        self.stdout.write_json(&val).await?;
        Ok(None)
    }

    async fn ensure_initialized(&self) -> anyhow::Result<()> {
        if self.initialized.load(Ordering::Acquire) {
            return Ok(());
        }
        let _guard = self.init_lock.lock().await;
        if self.initialized.load(Ordering::Acquire) {
            return Ok(());
        }
        let protocol_version = self
            .proto_state
            .read()
            .await
            .protocol_version
            .clone()
            .unwrap_or_else(|| MCP_DEFAULT_PROTOCOL_VERSION.to_string());
        let seq = self.reinit_seq.fetch_add(1, Ordering::Relaxed) + 1;
        let init_req = serde_json::json!({
            "jsonrpc": "2.0",
            "id": format!("cx-cli-init-{seq}"),
            "method": "initialize",
            "params": {
                "protocolVersion": protocol_version,
                "capabilities": {},
                "clientInfo": { "name": "cx", "version": env!("CARGO_PKG_VERSION") }
            },
        });
        let notif_req = serde_json::json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized",
        });

        let init_resp = self.send_post(&init_req, false).await?;
        if let Some(ref resp) = init_resp
            && let Some(err) = resp.get("error")
        {
            bail!("MCP `{}` initialize rejected: {}", self.server_id, err);
        }
        let notif_resp = self.send_post(&notif_req, false).await?;
        if let Some(ref resp) = notif_resp
            && let Some(err) = resp.get("error")
        {
            bail!(
                "MCP `{}` notifications/initialized rejected: {}",
                self.server_id,
                err
            );
        }
        self.initialized.store(true, Ordering::Release);
        Ok(())
    }
}

fn build_http_rejected_jsonrpc(
    msg: &serde_json::Value,
    req_id: Option<&serde_json::Value>,
    status: u16,
    detail: &str,
) -> Option<serde_json::Value> {
    if let Some(items) = msg.as_array() {
        let mut batch_errs = Vec::new();
        for item in items {
            if let Some(id_val) = item.get("id") {
                batch_errs.push(serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": id_val,
                    "error": {
                        "code": -32003,
                        "message": detail,
                        "data": { "http_status": status }
                    }
                }));
            }
        }
        (!batch_errs.is_empty()).then_some(serde_json::Value::Array(batch_errs))
    } else {
        req_id.map(|id_val| {
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": id_val,
                "error": {
                    "code": -32003,
                    "message": detail,
                    "data": { "http_status": status }
                }
            })
        })
    }
}

fn has_sse_content_type(headers: &[(String, Vec<u8>)]) -> bool {
    headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("content-type")
            && std::str::from_utf8(v)
                .ok()
                .and_then(|s| s.split(';').next())
                .is_some_and(|mime| mime.trim().eq_ignore_ascii_case("text/event-stream"))
    })
}

fn extract_init_response_json(
    headers: &[(String, Vec<u8>)],
    body: &[u8],
) -> Option<serde_json::Value> {
    if has_sse_content_type(headers) {
        let mut parser = SseParser::default();
        let mut events = parser.push(body);
        events.extend(parser.finish());
        for ev in events {
            if ev.event == "message"
                && !ev.data.trim().is_empty()
                && let Ok(val) = serde_json::from_str::<serde_json::Value>(&ev.data)
                && val.get("result").is_some()
            {
                return Some(val);
            }
        }
        None
    } else {
        serde_json::from_slice::<serde_json::Value>(body).ok()
    }
}

fn format_gateway_or_http_error(
    status: u16,
    body: &[u8],
    cx_error: Option<&cx_protocol::CxGatewayError>,
) -> String {
    if let Ok(json) = serde_json::from_slice::<serde_json::Value>(body)
        && let Some(msg) = json
            .get("message")
            .or_else(|| json.get("error").and_then(|e| e.get("message")))
            .and_then(serde_json::Value::as_str)
    {
        if let Some(code) = json.get("error").and_then(serde_json::Value::as_str) {
            return format!("{code}: {msg}");
        }
        return msg.to_string();
    }
    if let Some(ce) = cx_error {
        return format!("{}: {}", ce.code, ce.message);
    }
    let text = String::from_utf8_lossy(body);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        format!("upstream MCP returned HTTP {status}")
    } else {
        trimmed.to_string()
    }
}

fn jsonrpc_error(id: &serde_json::Value, code: i64, message: impl Into<String>) -> serde_json::Value {
    serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message.into(),
        }
    })
}

fn jsonrpc_error_bail(server_id: &str, resp: &serde_json::Value) -> anyhow::Error {
    if let Some(err) = resp.get("error") {
        let code = err.get("code").and_then(serde_json::Value::as_i64).unwrap_or(-32000);
        let msg = err
            .get("message")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("unknown MCP error");
        anyhow::anyhow!("MCP `{server_id}` error ({code}): {msg}")
    } else {
        anyhow::anyhow!("unexpected empty MCP response from `{server_id}`")
    }
}

fn parse_loose_scalar(raw: &str) -> serde_json::Value {
    let trimmed = raw.trim();
    if trimmed == "true" {
        return serde_json::Value::Bool(true);
    }
    if trimmed == "false" {
        return serde_json::Value::Bool(false);
    }
    if trimmed == "null" {
        return serde_json::Value::Null;
    }
    if (trimmed.starts_with('{') && trimmed.ends_with('}'))
        || (trimmed.starts_with('[') && trimmed.ends_with(']'))
        || trimmed.parse::<i64>().is_ok()
        || trimmed.parse::<f64>().is_ok()
    {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(trimmed) {
            return v;
        }
    }
    serde_json::Value::String(raw.to_string())
}

fn build_tool_arguments(
    args_json: Option<&str>,
    kv_args: &[String],
) -> anyhow::Result<serde_json::Value> {
    let mut obj = match args_json.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => {
            let parsed: serde_json::Value =
                serde_json::from_str(raw).context("invalid JSON passed to `--args`")?;
            let serde_json::Value::Object(map) = parsed else {
                bail!("`--args` must decode to a JSON object");
            };
            map
        }
        None => serde_json::Map::new(),
    };
    for raw in kv_args {
        let Some((k, v)) = raw.split_once('=') else {
            bail!("invalid argument `{raw}` (expected `key=value` or `--args JSON`)");
        };
        let key = k.trim();
        if key.is_empty() {
            bail!("argument key cannot be empty in `{raw}`");
        }
        obj.insert(key.to_string(), parse_loose_scalar(v));
    }
    Ok(serde_json::Value::Object(obj))
}

fn print_tools_table(tools: &[serde_json::Value]) {
    if tools.is_empty() {
        println!("(no tools reported)");
        return;
    }
    let rows: Vec<Vec<String>> = tools
        .iter()
        .map(|t| {
            let name = t
                .get("name")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .to_string();
            let desc = t
                .get("description")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .lines()
                .next()
                .unwrap_or("")
                .trim()
                .to_string();
            vec![name, desc]
        })
        .collect();
    print!("{}", format_table(&["TOOL", "DESCRIPTION"], &rows));
}

fn print_call_result_text(result: &serde_json::Value) {
    let is_error = result
        .get("isError")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    if let Some(items) = result.get("content").and_then(serde_json::Value::as_array) {
        let mut printed = false;
        for item in items {
            if let Some(txt) = item.get("text").and_then(serde_json::Value::as_str) {
                println!("{txt}");
                printed = true;
            } else {
                println!(
                    "{}",
                    serde_json::to_string_pretty(item).unwrap_or_else(|_| item.to_string())
                );
                printed = true;
            }
        }
        if printed {
            if is_error {
                std::process::exit(1);
            }
            return;
        }
    }
    println!(
        "{}",
        serde_json::to_string_pretty(result).unwrap_or_else(|_| result.to_string())
    );
    if is_error {
        std::process::exit(1);
    }
}

// ============================================================================
// Live QUIC Client Consumption Commands (`cx mcp tools`, `cx mcp call`, `cx mcp stdio`)
// ============================================================================

async fn fetch_live_tools_over_quic(client: &UpstreamClient) -> anyhow::Result<Vec<serde_json::Value>> {
    client.ensure_initialized().await?;
    let mut all_tools = Vec::new();
    let mut cursor: Option<String> = None;
    let mut page = 0u64;
    loop {
        page += 1;
        let params = match cursor {
            Some(ref c) => serde_json::json!({ "cursor": c }),
            None => serde_json::json!({}),
        };
        let req = serde_json::json!({
            "jsonrpc": "2.0",
            "id": format!("cx-cli-tools-{page}"),
            "method": "tools/list",
            "params": params,
        });
        let resp = client
            .send_post(&req, false)
            .await?
            .ok_or_else(|| anyhow::anyhow!("MCP `{}` returned no tools/list response", client.server_id))?;
        if resp.get("error").is_some() {
            return Err(jsonrpc_error_bail(&client.server_id, &resp));
        }
        let Some(result) = resp.get("result") else {
            return Err(jsonrpc_error_bail(&client.server_id, &resp));
        };
        if let Some(arr) = result.get("tools").and_then(serde_json::Value::as_array) {
            all_tools.extend(arr.iter().cloned());
        }
        let next = result
            .get("nextCursor")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        if next.is_none() || page >= 32 {
            break;
        }
        cursor = next;
    }
    Ok(all_tools)
}

pub async fn cmd_mcp_tools(
    id: String,
    profile_opt: Option<String>,
    json: bool,
) -> anyhow::Result<()> {
    let target_id = id.trim().to_string();
    let creds = ClientCredentials::load()?;
    let profile = resolve_profile_for_creds(profile_opt, &creds)?;
    let sessions = BridgeSessionManager::connect_initial(creds, profile, target_id.clone()).await?;
    let snap = sessions.current().await;
    let spec = find_mcp_server(&snap.mcp_servers, &target_id)?.clone();
    let client = UpstreamClient::new(&spec, Arc::clone(&sessions), StdoutWriter::stderr_only())?;

    let res = fetch_live_tools_over_quic(&client).await;
    client.send_delete_session_best_effort().await;
    sessions.shutdown().await;
    let tools = res?;

    if json {
        return print_json(&tools);
    }
    print_tools_table(&tools);
    Ok(())
}

pub async fn cmd_mcp_call(opts: McpCallOpts) -> anyhow::Result<()> {
    let arguments = build_tool_arguments(opts.args_json.as_deref(), &opts.kv_args)?;
    let target_id = opts.id.trim().to_string();
    let creds = ClientCredentials::load()?;
    let profile = resolve_profile_for_creds(opts.profile, &creds)?;
    let sessions = BridgeSessionManager::connect_initial(creds, profile, target_id.clone()).await?;
    let snap = sessions.current().await;
    let spec = find_mcp_server(&snap.mcp_servers, &target_id)?.clone();
    let client = UpstreamClient::new(&spec, Arc::clone(&sessions), StdoutWriter::stderr_only())?;

    let res = async {
        client.ensure_initialized().await?;
        let req = serde_json::json!({
            "jsonrpc": "2.0",
            "id": "cx-cli-call-1",
            "method": "tools/call",
            "params": {
                "name": opts.tool,
                "arguments": arguments,
            },
        });
        let resp = client
            .send_post(&req, false)
            .await?
            .ok_or_else(|| anyhow::anyhow!("MCP `{target_id}` returned no tools/call response"))?;
        if resp.get("error").is_some() {
            return Err(jsonrpc_error_bail(&target_id, &resp));
        }
        Ok(resp.get("result").cloned().unwrap_or(resp))
    }
    .await;

    client.send_delete_session_best_effort().await;
    sessions.shutdown().await;
    let result = res?;

    if opts.json {
        return print_json(&result);
    }
    print_call_result_text(&result);
    Ok(())
}

pub async fn cmd_mcp_stdio(id: String, profile_opt: Option<String>) -> anyhow::Result<()> {
    let target_id = id.trim().to_string();
    if target_id.is_empty() {
        bail!("MCP server ID cannot be empty (e.g. `cx mcp stdio ops-mcp`)");
    }
    let creds = ClientCredentials::load()?;
    let profile = resolve_profile_for_creds(profile_opt, &creds)?;
    let sessions = BridgeSessionManager::connect_initial(creds, profile, target_id.clone()).await?;

    let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
    let renew_mgr = Arc::clone(&sessions);
    tokio::spawn(async move {
        loop {
            let snap = renew_mgr.current().await;
            let delay = compute_refresh_delay_secs(now_unix_secs(), snap.expires_at);
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(delay)) => {
                    let cur = renew_mgr.current().await;
                    if let Err(e) = renew_mgr.refresh_if_matches(&cur.session_id).await {
                        warn!(error = %e, "cx MCP stdio session renewal failed; retrying in 5s");
                        tokio::select! {
                            _ = tokio::time::sleep(Duration::from_secs(5)) => {}
                            _ = stop_rx.changed() => {
                                if *stop_rx.borrow() {
                                    break;
                                }
                            }
                        }
                    }
                }
                _ = stop_rx.changed() => {
                    if *stop_rx.borrow() {
                        break;
                    }
                }
            }
        }
    });

    let mut stdin = BufReader::new(tokio::io::stdin());
    let mut detected_framing: Option<StdioFraming> = None;

    let first_msg = tokio::select! {
        res = read_stdio_frame(&mut stdin, &mut detected_framing) => res?,
        _ = tokio::signal::ctrl_c() => None,
    };

    let Some(first) = first_msg else {
        let _ = stop_tx.send(true);
        sessions.shutdown().await;
        return Ok(());
    };

    let framing = detected_framing.unwrap_or(StdioFraming::Newline);
    let stdout = StdoutWriter::new(framing);
    let initial = sessions.current().await;
    let spec = find_mcp_server(&initial.mcp_servers, &target_id)?;
    let client = UpstreamClient::new(spec, Arc::clone(&sessions), stdout)?;

    let mut inflight = JoinSet::new();

    if first.get("method").and_then(serde_json::Value::as_str) == Some("initialize") {
        if let Err(e) = client.send_post(&first, true).await {
            warn!(error = %e, "MCP initialize exchange error");
        }
    } else {
        let c = Arc::clone(&client);
        inflight.spawn(async move {
            let req_id = first.get("id").cloned();
            if let Err(e) = c.send_post(&first, true).await {
                if let Some(id_val) = req_id {
                    let _ = c
                        .stdout
                        .write_json(&jsonrpc_error(&id_val, -32000, e.to_string()))
                        .await;
                } else {
                    warn!(error = %e, "MCP stdio request failed");
                }
            }
        });
    }

    loop {
        let next_msg = tokio::select! {
            biased;
            res = read_stdio_frame(&mut stdin, &mut detected_framing) => match res {
                Ok(v) => v,
                Err(e) => {
                    warn!(error = %e, "failed reading MCP stdio frame");
                    None
                }
            },
            Some(joined) = inflight.join_next(), if !inflight.is_empty() => {
                let _ = joined;
                continue;
            }
            _ = tokio::signal::ctrl_c() => None,
        };

        let Some(msg) = next_msg else {
            break;
        };

        let method_opt = msg.get("method").and_then(serde_json::Value::as_str);
        if matches!(method_opt, Some("initialize" | "notifications/initialized")) {
            while let Some(joined) = inflight.join_next().await {
                let _ = joined;
            }
            if let Err(e) = client.send_post(&msg, true).await {
                warn!(error = %e, "MCP handshake message failed");
            }
        } else {
            let c = Arc::clone(&client);
            inflight.spawn(async move {
                let req_id = msg.get("id").cloned();
                if let Err(e) = c.send_post(&msg, true).await {
                    if let Some(id_val) = req_id {
                        let _ = c
                            .stdout
                            .write_json(&jsonrpc_error(&id_val, -32000, e.to_string()))
                            .await;
                    } else {
                        warn!(error = %e, "MCP stdio message failed");
                    }
                }
            });
        }
    }

    while let Some(joined) = inflight.join_next().await {
        let _ = joined;
    }

    let _ = stop_tx.send(true);
    client.send_delete_session_best_effort().await;
    sessions.shutdown().await;
    Ok(())
}

// ============================================================================
// Runtime `mcpx` Shim (`cx mcp __shim-mcpx`) — Zero Local `mcpx.toml`
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
enum McpxShimIntent {
    Passthrough,
    ServersList { output: String },
    TargetServer {
        server: String,
        strip_index: usize,
        output: String,
        subcommand: McpxTargetKind,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum McpxTargetKind {
    Tools,
    Call { tool: String, tail_start: usize },
}

fn find_external_binary(bin_name: &str) -> Option<PathBuf> {
    let shim_dir = env::var_os("CX_ACTIVE_SHIM_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let shim_canon = shim_dir
        .as_ref()
        .and_then(|d| std::fs::canonicalize(d).ok());
    let path_os = env::var_os("PATH")?;
    for dir in env::split_paths(&path_os) {
        if let Some(ref sd) = shim_dir
            && &dir == sd
        {
            continue;
        }
        if let Some(ref sc) = shim_canon
            && std::fs::canonicalize(&dir).ok().as_ref() == Some(sc)
        {
            continue;
        }
        let candidate = dir.join(bin_name);
        if candidate.is_file() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if let Ok(meta) = candidate.metadata()
                    && (meta.permissions().mode() & 0o111) != 0
                {
                    return Some(candidate);
                }
            }
            #[cfg(not(unix))]
            return Some(candidate);
        }
    }
    None
}

fn parse_mcpx_shim_intent(args: &[String]) -> McpxShimIntent {
    let mut output = "text".to_string();
    let mut positional: Vec<(usize, &str)> = Vec::new();
    let mut saw_explicit_url = false;
    let mut i = 0usize;
    let mut after_double_dash = false;

    while i < args.len() {
        let a = args[i].as_str();
        if !after_double_dash && a == "--" {
            after_double_dash = true;
            i += 1;
            continue;
        }
        if !after_double_dash {
            if a == "--url" || a.starts_with("--url=") {
                saw_explicit_url = true;
            }
            if let Some(v) = a.strip_prefix("--output=") {
                output = v.to_string();
                i += 1;
                continue;
            }
            if (a == "--output" || a == "-o") && i + 1 < args.len() {
                output = args[i + 1].clone();
                i += 2;
                continue;
            }
            if matches!(
                a,
                "--url" | "--profile" | "--config" | "--protocol" | "--timeout" | "--token-env" | "--schema-registry"
            ) {
                i += if i + 1 < args.len() { 2 } else { 1 };
                continue;
            }
            if a.starts_with('-') {
                i += 1;
                continue;
            }
        }
        // Only record leading positional command tokens before any flags after subcommand once found
        if positional.is_empty()
            || positional[0].1 == "servers"
            || (positional[0].1 == "tools" && positional.len() < 2)
            || (positional[0].1 == "call" && positional.len() < 3)
            || (!matches!(
                positional[0].1,
                "servers" | "tools" | "call" | "profiles" | "auth" | "complete" | "help"
            ) && positional.len() < 2)
        {
            positional.push((i, a));
        }
        i += 1;
    }

    if saw_explicit_url || positional.is_empty() {
        return McpxShimIntent::Passthrough;
    }

    match positional[0].1 {
        "servers" => {
            if positional.get(1).is_none_or(|(_, sub)| *sub == "list") {
                McpxShimIntent::ServersList { output }
            } else {
                McpxShimIntent::Passthrough
            }
        }
        "tools" => {
            if let Some((idx, srv)) = positional.get(1) {
                McpxShimIntent::TargetServer {
                    server: (*srv).to_string(),
                    strip_index: *idx,
                    output,
                    subcommand: McpxTargetKind::Tools,
                }
            } else {
                McpxShimIntent::Passthrough
            }
        }
        "call" => {
            if let (Some((srv_idx, srv)), Some((tool_idx, tool))) =
                (positional.get(1), positional.get(2))
            {
                McpxShimIntent::TargetServer {
                    server: (*srv).to_string(),
                    strip_index: *srv_idx,
                    output,
                    subcommand: McpxTargetKind::Call {
                        tool: (*tool).to_string(),
                        tail_start: *tool_idx + 1,
                    },
                }
            } else {
                McpxShimIntent::Passthrough
            }
        }
        "profiles" | "auth" | "complete" | "help" => McpxShimIntent::Passthrough,
        srv => {
            if let Some((tool_idx, tool)) = positional.get(1) {
                McpxShimIntent::TargetServer {
                    server: srv.to_string(),
                    strip_index: positional[0].0,
                    output,
                    subcommand: McpxTargetKind::Call {
                        tool: (*tool).to_string(),
                        tail_start: *tool_idx + 1,
                    },
                }
            } else {
                McpxShimIntent::Passthrough
            }
        }
    }
}

fn spawn_external_mcpx(bin: &Path, args: &[OsString]) -> anyhow::Result<i32> {
    let mut cmd = Command::new(bin);
    cmd.args(args);
    if let Some(shim_dir) = env::var_os("CX_ACTIVE_SHIM_DIR").filter(|s| !s.is_empty())
        && let Some(path_os) = env::var_os("PATH")
    {
        let shim_canon = std::fs::canonicalize(Path::new(&shim_dir)).ok();
        let filtered: Vec<PathBuf> = env::split_paths(&path_os)
            .filter(|dir| {
                dir.as_os_str() != shim_dir
                    && shim_canon
                        .as_ref()
                        .is_none_or(|sc| std::fs::canonicalize(dir).ok().as_ref() != Some(sc))
            })
            .collect();
        if let Ok(joined) = env::join_paths(filtered) {
            cmd.env("PATH", joined);
        }
    }
    let status = cmd
        .status()
        .with_context(|| format!("failed executing `{}`", bin.display()))?;
    Ok(status.code().unwrap_or(1))
}

async fn native_http_mcp_exchange(
    http: &reqwest::Client,
    endpoint_url: &str,
    session_id: &mut Option<String>,
    protocol_version: &str,
    payload: &serde_json::Value,
) -> anyhow::Result<Option<serde_json::Value>> {
    let mut req = http
        .post(endpoint_url)
        .header(http::header::ACCEPT, "application/json, text/event-stream")
        .header(http::header::CONTENT_TYPE, "application/json")
        .header("mcp-protocol-version", protocol_version)
        .json(payload);
    if let Some(sid) = session_id.as_deref() {
        req = req.header("mcp-session-id", sid);
    }
    let resp = req
        .send()
        .await
        .with_context(|| format!("request to daemon MCP endpoint `{endpoint_url}` failed"))?;
    let status = resp.status();
    if let Some(sid_hdr) = resp
        .headers()
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        *session_id = Some(sid_hdr.to_string());
    }
    let is_sse = resp
        .headers()
        .get(http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(';').next())
        .is_some_and(|m| m.trim().eq_ignore_ascii_case("text/event-stream"));
    let body = resp.bytes().await?;
    if matches!(status.as_u16(), 202 | 204) {
        return Ok(None);
    }
    if !status.is_success() {
        let msg = String::from_utf8_lossy(&body);
        bail!("MCP HTTP {status}: {}", msg.trim());
    }
    if body.iter().all(|b| b.is_ascii_whitespace()) {
        return Ok(None);
    }
    if is_sse {
        let mut parser = SseParser::default();
        let mut events = parser.push(&body);
        events.extend(parser.finish());
        for ev in events.into_iter().rev() {
            if ev.event == "message"
                && !ev.data.trim().is_empty()
                && let Ok(val) = serde_json::from_str::<serde_json::Value>(&ev.data)
            {
                return Ok(Some(val));
            }
        }
        return Ok(None);
    }
    Ok(Some(serde_json::from_slice(&body)?))
}

async fn native_http_mcp_initialize(
    http: &reqwest::Client,
    endpoint_url: &str,
) -> anyhow::Result<(Option<String>, String)> {
    let mut sid = None;
    let mut pv = MCP_DEFAULT_PROTOCOL_VERSION.to_string();
    let init_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": "mcpx-shim-init",
        "method": "initialize",
        "params": {
            "protocolVersion": pv,
            "capabilities": {},
            "clientInfo": { "name": "cx-mcpx-shim", "version": env!("CARGO_PKG_VERSION") }
        }
    });
    if let Some(resp) = native_http_mcp_exchange(http, endpoint_url, &mut sid, &pv, &init_req).await?
        && let Some(neg_pv) = resp
            .get("result")
            .and_then(|r| r.get("protocolVersion"))
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
    {
        pv = neg_pv.to_string();
    }
    let notif = serde_json::json!({
        "jsonrpc": "2.0",
        "method": "notifications/initialized",
    });
    let _ = native_http_mcp_exchange(http, endpoint_url, &mut sid, &pv, &notif).await?;
    Ok((sid, pv))
}

fn parse_mcpx_call_tail_args(tail: &[String]) -> anyhow::Result<serde_json::Value> {
    let mut obj = serde_json::Map::new();
    let mut i = 0usize;
    while i < tail.len() {
        let tok = tail[i].as_str();
        if tok == "--output" || tok == "-o" || tok == "--protocol" || tok == "--timeout" {
            i += if i + 1 < tail.len() { 2 } else { 1 };
            continue;
        }
        if tok.starts_with("--output=")
            || tok.starts_with("--protocol=")
            || tok.starts_with("--timeout=")
        {
            i += 1;
            continue;
        }
        if tok == "--args" && i + 1 < tail.len() {
            let parsed: serde_json::Value =
                serde_json::from_str(&tail[i + 1]).context("invalid JSON passed to --args")?;
            let serde_json::Value::Object(map) = parsed else {
                bail!("--args must decode to a JSON object");
            };
            for (k, v) in map {
                obj.insert(k, v);
            }
            i += 2;
            continue;
        }
        if let Some(raw_flag) = tok.strip_prefix("--") {
            if let Some((k, v)) = raw_flag.split_once('=') {
                obj.insert(k.to_string(), parse_loose_scalar(v));
                i += 1;
            } else if i + 1 < tail.len() && !tail[i + 1].starts_with("--") {
                obj.insert(raw_flag.to_string(), parse_loose_scalar(&tail[i + 1]));
                i += 2;
            } else {
                obj.insert(raw_flag.to_string(), serde_json::Value::Bool(true));
                i += 1;
            }
            continue;
        }
        if let Some((k, v)) = tok.split_once('=') {
            obj.insert(k.trim().to_string(), parse_loose_scalar(v));
            i += 1;
            continue;
        }
        i += 1;
    }
    Ok(serde_json::Value::Object(obj))
}

pub async fn cmd_shim_mcpx(args: Vec<String>) -> anyhow::Result<()> {
    let external = find_external_binary("mcpx");
    let intent = parse_mcpx_shim_intent(&args);
    let daemon_endpoint = trim_opt(env::var("CX_MCP_DAEMON_ENDPOINT").ok());

    match intent {
        McpxShimIntent::Passthrough => {
            if let Some(bin) = external {
                let raw: Vec<OsString> = args.into_iter().map(OsString::from).collect();
                let code = spawn_external_mcpx(&bin, &raw)?;
                if code != 0 {
                    std::process::exit(code);
                }
                return Ok(());
            }
            bail!(
                "supported `mcpx` shim commands without an external `mcpx` binary are:\n  \
                 mcpx servers list [--output json]\n  \
                 mcpx tools <server> [--output json]\n  \
                 mcpx call <server> <tool> [key=value | --key value]\n  \
                 mcpx <server> <tool> [key=value | --key value]"
            );
        }
        McpxShimIntent::ServersList { output } => {
            let Some(base_ep) = daemon_endpoint else {
                if let Some(bin) = external {
                    let raw: Vec<OsString> = args.into_iter().map(OsString::from).collect();
                    let code = spawn_external_mcpx(&bin, &raw)?;
                    if code != 0 {
                        std::process::exit(code);
                    }
                    return Ok(());
                }
                bail!("no active cx daemon MCP endpoint (run `eval \"$(cx activate bash)\"`)");
            };
            let http = build_direct_http_client(Duration::from_secs(3), Duration::from_secs(15));
            let resp = http
                .get(&base_ep)
                .send()
                .await
                .with_context(|| format!("failed querying cx daemon MCP list `{base_ep}`"))?;
            if !resp.status().is_success() {
                let status = resp.status();
                let body = resp.text().await.unwrap_or_default();
                bail!("daemon MCP list failed (HTTP {status}): {}", body.trim());
            }
            let servers: Vec<ClientMcpServerSpec> = resp.json().await?;
            if output == "json" {
                let entries: Vec<serde_json::Value> = servers
                    .iter()
                    .map(|s| {
                        serde_json::json!({
                            "name": s.id,
                            "transport": "streamable-http",
                        })
                    })
                    .collect();
                return print_json(&entries);
            }
            for s in servers {
                println!("{}\tstreamable-http", s.id);
            }
            Ok(())
        }
        McpxShimIntent::TargetServer {
            server,
            strip_index,
            output,
            subcommand,
        } => {
            let Some(base_ep) = daemon_endpoint else {
                if let Some(bin) = external {
                    let raw: Vec<OsString> = args.into_iter().map(OsString::from).collect();
                    let code = spawn_external_mcpx(&bin, &raw)?;
                    if code != 0 {
                        std::process::exit(code);
                    }
                    return Ok(());
                }
                bail!("no active cx daemon MCP endpoint (run `eval \"$(cx activate bash)\"`)");
            };
            let target_url = format!("{}/{}", base_ep.trim_end_matches('/'), server);

            if let Some(bin) = external {
                let mut forwarded: Vec<OsString> = Vec::with_capacity(args.len() + 2);
                forwarded.push(OsString::from("--url"));
                forwarded.push(OsString::from(&target_url));
                for (idx, a) in args.iter().enumerate() {
                    if idx != strip_index {
                        forwarded.push(OsString::from(a));
                    }
                }
                let code = spawn_external_mcpx(&bin, &forwarded)?;
                if code != 0 {
                    std::process::exit(code);
                }
                return Ok(());
            }

            let http = build_direct_http_client(Duration::from_secs(5), Duration::from_secs(60));
            let (mut sid, pv) = native_http_mcp_initialize(&http, &target_url).await?;

            match subcommand {
                McpxTargetKind::Tools => {
                    let req = serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": "mcpx-shim-tools",
                        "method": "tools/list",
                        "params": {},
                    });
                    let resp = native_http_mcp_exchange(&http, &target_url, &mut sid, &pv, &req)
                        .await?
                        .ok_or_else(|| anyhow::anyhow!("MCP `{server}` returned no tools/list response"))?;
                    if resp.get("error").is_some() {
                        return Err(jsonrpc_error_bail(&server, &resp));
                    }
                    let tools = resp
                        .get("result")
                        .and_then(|r| r.get("tools"))
                        .and_then(serde_json::Value::as_array)
                        .cloned()
                        .unwrap_or_default();
                    if output == "json" {
                        print_json(&tools)?;
                    } else {
                        print_tools_table(&tools);
                    }
                }
                McpxTargetKind::Call { tool, tail_start } => {
                    let arguments = parse_mcpx_call_tail_args(&args[tail_start..])?;
                    let req = serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": "mcpx-shim-call",
                        "method": "tools/call",
                        "params": {
                            "name": tool,
                            "arguments": arguments,
                        },
                    });
                    let resp = native_http_mcp_exchange(&http, &target_url, &mut sid, &pv, &req)
                        .await?
                        .ok_or_else(|| anyhow::anyhow!("MCP `{server}` returned no tools/call response"))?;
                    if resp.get("error").is_some() {
                        return Err(jsonrpc_error_bail(&server, &resp));
                    }
                    let result = resp.get("result").cloned().unwrap_or(resp);
                    if output == "json" {
                        print_json(&result)?;
                    } else {
                        print_call_result_text(&result);
                    }
                }
            }
            if let Some(ref s) = sid {
                let _ = http
                    .delete(&target_url)
                    .header("mcp-session-id", s)
                    .header("mcp-protocol-version", &pv)
                    .send()
                    .await;
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_mcp_client_configs_emits_per_server_entries_without_hub() {
        let ids = vec!["ops-mcp".to_string(), "docs-mcp".to_string()];
        let claude: serde_json::Value = serde_json::from_str(
            &render_mcp_client_configs(McpClientTarget::Claude, &ids, Some("prod")).unwrap(),
        )
        .unwrap();
        assert!(claude["mcpServers"].get("cx").is_none());
        assert_eq!(
            claude["mcpServers"]["ops-mcp"]["args"],
            serde_json::json!(["mcp", "stdio", "ops-mcp", "--profile", "prod"])
        );
        assert_eq!(
            claude["mcpServers"]["docs-mcp"]["args"],
            serde_json::json!(["mcp", "stdio", "docs-mcp", "--profile", "prod"])
        );

        let cove: serde_json::Value = serde_json::from_str(
            &render_mcp_client_configs(McpClientTarget::Cove, &[ids[0].clone()], None).unwrap(),
        )
        .unwrap();
        assert_eq!(cove["mcp"]["ops-mcp"]["type"], "local");
        assert_eq!(
            cove["mcp"]["ops-mcp"]["command"],
            serde_json::json!(["cx", "mcp", "stdio", "ops-mcp"])
        );

        let codex = render_mcp_client_configs(McpClientTarget::Codex, &ids, None).unwrap();
        assert!(codex.contains("[mcp_servers.ops-mcp]"));
        assert!(codex.contains("[mcp_servers.docs-mcp]"));
        assert!(codex.contains("args = [\"mcp\", \"stdio\", \"ops-mcp\"]"));
    }

    #[test]
    fn parse_mcpx_shim_intent_handles_list_tools_call_shorthand_and_url() {
        assert_eq!(
            parse_mcpx_shim_intent(&["--output".into(), "json".into(), "servers".into(), "list".into()]),
            McpxShimIntent::ServersList {
                output: "json".into()
            }
        );
        assert_eq!(
            parse_mcpx_shim_intent(&["tools".into(), "ops-mcp".into()]),
            McpxShimIntent::TargetServer {
                server: "ops-mcp".into(),
                strip_index: 1,
                output: "text".into(),
                subcommand: McpxTargetKind::Tools,
            }
        );
        assert_eq!(
            parse_mcpx_shim_intent(&[
                "--output=json".into(),
                "call".into(),
                "ops-mcp".into(),
                "get_status".into(),
                "env=prod".into(),
            ]),
            McpxShimIntent::TargetServer {
                server: "ops-mcp".into(),
                strip_index: 2,
                output: "json".into(),
                subcommand: McpxTargetKind::Call {
                    tool: "get_status".into(),
                    tail_start: 4,
                },
            }
        );
        assert_eq!(
            parse_mcpx_shim_intent(&["ops-mcp".into(), "get_status".into(), "--env=prod".into()]),
            McpxShimIntent::TargetServer {
                server: "ops-mcp".into(),
                strip_index: 0,
                output: "text".into(),
                subcommand: McpxTargetKind::Call {
                    tool: "get_status".into(),
                    tail_start: 2,
                },
            }
        );
        assert_eq!(
            parse_mcpx_shim_intent(&[
                "--url".into(),
                "https://manual.example.com/mcp".into(),
                "tools".into(),
            ]),
            McpxShimIntent::Passthrough
        );
    }

    #[test]
    fn sse_parser_handles_lf_crlf_multiline_and_chunk_splits() {
        let mut parser = SseParser::default();
        assert!(
            parser
                .push(b": keepalive\nevent: message\r\ndata: {\"jsonrpc\":\"2.0\",")
                .is_empty()
        );
        let evs = parser.push(b"\r\ndata: \"id\":1,\"result\":{}}\r\n\r\ndata: {\"jsonrpc\":\"2.0\"}\n");
        assert_eq!(evs.len(), 1);
        assert_eq!(evs[0].event, "message");
        assert_eq!(evs[0].data, "{\"jsonrpc\":\"2.0\",\n\"id\":1,\"result\":{}}");
        let tail = parser.finish();
        assert_eq!(tail.len(), 1);
        assert_eq!(tail[0].data, "{\"jsonrpc\":\"2.0\"}");
    }

    #[tokio::test]
    async fn stdio_framing_reads_and_encodes_both_newline_and_content_length() {
        let cl_payload = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
        let wire = format!(
            "Content-Length: {}\r\nContent-Type: application/vscode-jsonrpc; charset=utf-8\r\n\r\n{}",
            cl_payload.len(),
            cl_payload
        );
        let mut reader = BufReader::new(wire.as_bytes());
        let mut framing = None;
        let val = read_stdio_frame(&mut reader, &mut framing).await.unwrap().unwrap();
        assert_eq!(framing, Some(StdioFraming::ContentLength));
        assert_eq!(val["method"], "ping");

        let encoded_cl = encode_stdio_frame(StdioFraming::ContentLength, &val).unwrap();
        assert!(
            std::str::from_utf8(&encoded_cl)
                .unwrap()
                .starts_with("Content-Length: ")
        );

        let nl = b"\n{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}\n";
        let mut nl_reader = BufReader::new(&nl[..]);
        let mut nl_framing = None;
        let v2 = read_stdio_frame(&mut nl_reader, &mut nl_framing)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(nl_framing, Some(StdioFraming::Newline));
        assert_eq!(v2["method"], "tools/list");
    }
}
