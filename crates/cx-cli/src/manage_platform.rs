use std::collections::BTreeMap;
use std::fmt::Write;

use anyhow::{Context, bail};
use cx_plugin::manifest::render_params;
use cx_plugin::{
    CompiledPolicy, GENERIC_HTTP_PROVIDER_ID, PlatformRoutingOverride, PlatformSpec,
    PolicyDecision, PolicyEffect, PolicyRuleConfig, ProviderCatalogEntry, SecretBinding,
    SecretScope, validate_identifier,
};
use cx_protocol::host_matches_pattern;
use serde::Serialize;

use crate::commands::{format_table, format_unix_ts, suggest_env_var};
use crate::console_api::{
    ApiClient, PlatformDetail, ProfileDetail, UpdateProfileInput, clean_list, parse_kv_pair,
    print_json, secret_scope_label,
};

#[derive(Debug, Clone, Default)]
pub struct PlatformAddOpts {
    pub provider_id: String,
    pub profile: Option<String>,
    pub id: Option<String>,
    pub params: Vec<String>,
    pub preset: Option<String>,
    pub secret_scope: Option<SecretScope>,
    pub secret_name: Option<String>,
    pub inject_hosts: Option<Vec<String>>,
    pub passthrough_hosts: Option<Vec<String>>,
    pub passthrough_ports: Option<Vec<u16>>,
    pub allow_insecure_http: bool,
    pub json: bool,
}

#[derive(Debug, Clone, Default)]
pub struct PlatformUpdateOpts {
    pub platform_id: String,
    pub profile: Option<String>,
    pub preset: Option<String>,
    pub params: Vec<String>,
    pub unset_params: Vec<String>,
    pub inject_hosts: Option<Vec<String>>,
    pub reset_inject_hosts: bool,
    pub passthrough_hosts: Option<Vec<String>>,
    pub reset_passthrough_hosts: bool,
    pub passthrough_ports: Option<Vec<u16>>,
    pub reset_passthrough_ports: bool,
    pub allow_insecure_http: Option<bool>,
    pub json: bool,
}

#[derive(Debug, Clone)]
pub enum SecretBindTarget {
    Db {
        scope: SecretScope,
        name: Option<String>,
        field: Option<String>,
    },
    Env {
        var: String,
    },
}

#[derive(Debug, Clone)]
pub struct PlatformBindSecretOpts {
    pub platform_id: String,
    pub profile: Option<String>,
    pub slot: String,
    pub target: SecretBindTarget,
    pub json: bool,
}

#[derive(Debug, Clone)]
pub struct PlatformSimulateOpts {
    pub platform_id: Option<String>,
    pub profile: Option<String>,
    pub method: String,
    pub host: String,
    pub path: String,
    pub mcp_method: Option<String>,
    pub mcp_tool: Option<String>,
    pub json: bool,
}

#[derive(Debug, Clone)]
pub struct RuleAddOpts {
    pub profile: Option<String>,
    pub platform: Option<String>,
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
pub struct RuleUpdateOpts {
    pub index: usize,
    pub profile: Option<String>,
    pub platform: Option<String>,
    pub effect: Option<PolicyEffect>,
    pub methods: Option<Vec<String>>,
    pub hosts: Option<Vec<String>>,
    pub paths: Option<Vec<String>>,
    pub mcp_methods: Option<Vec<String>>,
    pub mcp_tools: Option<Vec<String>>,
    pub json: bool,
}

fn profile_update_with_platforms(
    detail: &ProfileDetail,
    platforms: Vec<PlatformSpec>,
) -> UpdateProfileInput {
    UpdateProfileInput {
        revision: detail.revision.clone(),
        description: detail.description.clone(),
        allowed_groups: detail.allowed_groups.clone(),
        allowed_users: detail.allowed_users.clone(),
        deny_hosts: detail.deny_hosts.clone(),
        fallback: detail.fallback,
        platforms,
        mcp_servers: None,
    }
}

fn find_platform<'a>(
    detail: &'a ProfileDetail,
    platform_id: &str,
) -> anyhow::Result<&'a PlatformDetail> {
    detail
        .platforms
        .iter()
        .find(|p| p.spec.id == platform_id)
        .ok_or_else(|| {
            let avail: Vec<&str> = detail.platforms.iter().map(|p| p.spec.id.as_str()).collect();
            if avail.is_empty() {
                anyhow::anyhow!(
                    "platform `{platform_id}` not found (profile `{}` has no attached platforms)",
                    detail.name
                )
            } else {
                anyhow::anyhow!(
                    "platform `{platform_id}` not found in profile `{}` (available: {})",
                    detail.name,
                    avail.join(", ")
                )
            }
        })
}

pub fn resolve_platform_in_profile<'a>(
    detail: &'a ProfileDetail,
    platform_id: Option<&str>,
    host_hint: Option<&str>,
) -> anyhow::Result<&'a PlatformDetail> {
    if let Some(id) = platform_id.map(str::trim).filter(|s| !s.is_empty()) {
        return find_platform(detail, id);
    }

    if detail.platforms.is_empty() {
        bail!(
            "profile `{}` has no attached platforms\n  hint: attach one with `cx platform add <provider> -p {}`",
            detail.name,
            detail.name
        );
    }

    if let Some(host) = host_hint.map(str::trim).filter(|s| !s.is_empty()) {
        let host_lc = host.trim_end_matches('.').to_ascii_lowercase();
        if let Some(matched) = detail.platforms.iter().find(|p| {
            p.inject_hosts
                .iter()
                .any(|pat| host_matches_pattern(&host_lc, pat))
        }) {
            return Ok(matched);
        }
    }

    if detail.platforms.len() == 1 {
        return Ok(&detail.platforms[0]);
    }

    let avail: Vec<&str> = detail.platforms.iter().map(|p| p.spec.id.as_str()).collect();
    bail!(
        "profile `{}` has multiple platforms ({}); specify `--platform <ID>` (or platform ID)",
        detail.name,
        avail.join(", ")
    );
}

pub fn default_preset_for_provider(provider: &ProviderCatalogEntry) -> Option<String> {
    if provider.presets.contains_key("readonly") {
        Some("readonly".to_string())
    } else if provider.presets.contains_key("full") {
        Some("full".to_string())
    } else {
        provider.presets.keys().next().cloned()
    }
}

pub fn build_new_platform_spec(
    profile_name: &str,
    existing_ids: &[String],
    provider: &ProviderCatalogEntry,
    opts: &PlatformAddOpts,
) -> anyhow::Result<PlatformSpec> {
    let id = if provider.allow_multiple {
        match opts.id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(explicit) => {
                let norm = explicit.to_ascii_lowercase();
                validate_identifier(&norm)
                    .with_context(|| format!("invalid platform ID `{explicit}`"))?;
                norm
            }
            None if provider.id != GENERIC_HTTP_PROVIDER_ID
                && !existing_ids.iter().any(|e| e == &provider.id) =>
            {
                provider.id.clone()
            }
            None => bail!(
                "provider `{}` allows multiple instances; specify `--id <PLATFORM_ID>`",
                provider.id
            ),
        }
    } else {
        if let Some(explicit) = opts.id.as_deref().map(str::trim).filter(|s| !s.is_empty())
            && !explicit.eq_ignore_ascii_case(&provider.id)
        {
            bail!(
                "named provider `{}` must use platform ID `{}` (got `{explicit}`)",
                provider.id,
                provider.id
            );
        }
        provider.id.clone()
    };

    if existing_ids.iter().any(|e| e == &id) {
        bail!("platform `{id}` is already attached to profile `{profile_name}`");
    }

    let mut user_params = BTreeMap::new();
    for raw in &opts.params {
        let (k, v) = parse_kv_pair(raw, "--param")?;
        user_params.insert(k, v.trim().to_string());
    }

    let mut defaults = BTreeMap::new();
    for p in &provider.params {
        if let Some(ref d) = p.default {
            defaults.insert(p.name.clone(), d.clone());
        }
    }
    if provider.allow_multiple
        && provider.params.iter().any(|p| p.name == "env_var")
        && !user_params.contains_key("env_var")
    {
        defaults.insert("env_var".to_string(), suggest_env_var(&id));
    }

    let mut cleaned_params = BTreeMap::new();
    for p in &provider.params {
        let val = user_params
            .get(&p.name)
            .cloned()
            .or_else(|| defaults.get(&p.name).cloned())
            .unwrap_or_default();
        let val = val.trim().to_string();
        if p.required && val.is_empty() {
            bail!(
                "provider `{}` requires `--param {}=<VALUE>`",
                provider.id,
                p.name
            );
        }
        if !val.is_empty() && (p.required || val != p.default.as_deref().unwrap_or("")) {
            cleaned_params.insert(p.name.clone(), val);
        }
    }
    for (k, v) in user_params {
        if !provider.params.iter().any(|p| p.name == k) && !v.is_empty() {
            cleaned_params.insert(k, v);
        }
    }

    let preset = match opts.preset.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(p) if p.eq_ignore_ascii_case("none") => None,
        Some(p) => {
            if !provider.presets.contains_key(p) {
                let avail: Vec<&str> = provider.presets.keys().map(String::as_str).collect();
                bail!(
                    "unknown preset `{p}` for provider `{}` (available: {})",
                    provider.id,
                    if avail.is_empty() {
                        "none".to_string()
                    } else {
                        avail.join(", ")
                    }
                );
            }
            Some(p.to_string())
        }
        None => default_preset_for_provider(provider),
    };

    let mut secrets = BTreeMap::new();
    if !provider.secret_fields.is_empty() {
        let scope = opts.secret_scope.unwrap_or(SecretScope::Shared);
        let default_name = match scope {
            SecretScope::Shared => format!("{profile_name}/{id}"),
            SecretScope::Personal => id.clone(),
        };
        let target_name = opts
            .secret_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&default_name)
            .to_string();
        for field in &provider.secret_fields {
            secrets.insert(
                field.clone(),
                SecretBinding::Db {
                    scope,
                    name: target_name.clone(),
                    field: None,
                },
            );
        }
    }

    Ok(PlatformSpec {
        id,
        provider_id: provider.id.clone(),
        params: cleaned_params,
        secrets,
        virtual_key_override: None,
        preset,
        rules: Vec::new(),
        routing: PlatformRoutingOverride {
            inject_hosts: opts.inject_hosts.clone().map(clean_list),
            passthrough_hosts: opts.passthrough_hosts.clone().map(clean_list),
            passthrough_ports: opts.passthrough_ports.clone(),
        },
        allow_insecure_http: opts.allow_insecure_http,
    })
}

pub fn apply_platform_updates(
    mut spec: PlatformSpec,
    provider: Option<&ProviderCatalogEntry>,
    opts: &PlatformUpdateOpts,
) -> anyhow::Result<PlatformSpec> {
    let has_changes = opts.preset.is_some()
        || !opts.params.is_empty()
        || !opts.unset_params.is_empty()
        || opts.inject_hosts.is_some()
        || opts.reset_inject_hosts
        || opts.passthrough_hosts.is_some()
        || opts.reset_passthrough_hosts
        || opts.passthrough_ports.is_some()
        || opts.reset_passthrough_ports
        || opts.allow_insecure_http.is_some();

    if !has_changes {
        bail!(
            "no platform updates specified\n  hint: pass --preset, --param, --unset-param, --inject-hosts, --passthrough-hosts, --passthrough-ports, or --allow-insecure-http"
        );
    }

    if let Some(raw_preset) = opts.preset.as_deref().map(str::trim) {
        if raw_preset.eq_ignore_ascii_case("none") {
            spec.preset = None;
        } else {
            if let Some(prov) = provider
                && !prov.presets.contains_key(raw_preset)
            {
                let avail: Vec<&str> = prov.presets.keys().map(String::as_str).collect();
                bail!(
                    "unknown preset `{raw_preset}` for provider `{}` (available: {})",
                    prov.id,
                    if avail.is_empty() {
                        "none".to_string()
                    } else {
                        avail.join(", ")
                    }
                );
            }
            spec.preset = Some(raw_preset.to_string());
        }
    }

    for key in &opts.unset_params {
        spec.params.remove(key.trim());
    }
    for raw in &opts.params {
        let (k, v) = parse_kv_pair(raw, "--param")?;
        spec.params.insert(k, v.trim().to_string());
    }

    if opts.reset_inject_hosts {
        spec.routing.inject_hosts = None;
    } else if let Some(ref hosts) = opts.inject_hosts {
        spec.routing.inject_hosts = Some(clean_list(hosts.clone()));
    }

    if opts.reset_passthrough_hosts {
        spec.routing.passthrough_hosts = None;
    } else if let Some(ref hosts) = opts.passthrough_hosts {
        spec.routing.passthrough_hosts = Some(clean_list(hosts.clone()));
    }

    if opts.reset_passthrough_ports {
        spec.routing.passthrough_ports = None;
    } else if let Some(ref ports) = opts.passthrough_ports {
        spec.routing.passthrough_ports = Some(ports.clone());
    }

    if let Some(allow_http) = opts.allow_insecure_http {
        spec.allow_insecure_http = allow_http;
    }

    Ok(spec)
}

fn format_secret_binding_summary(plat: &PlatformDetail) -> String {
    if plat.secrets.is_empty() {
        return "-".into();
    }
    let ready = plat.secrets.iter().filter(|s| s.configured).count();
    let total = plat.secrets.len();
    if ready == total {
        format!("{ready}/{total} ready")
    } else {
        let missing: Vec<&str> = plat
            .secrets
            .iter()
            .filter(|s| !s.configured)
            .map(|s| s.slot.as_str())
            .collect();
        format!("{ready}/{total} (missing: {})", missing.join(", "))
    }
}

fn render_platform_detail(detail: &PlatformDetail) -> String {
    let mut out = String::new();
    writeln!(out, "Platform:            {}", detail.spec.id).unwrap();
    writeln!(
        out,
        "Provider:            {} ({})",
        detail.provider_name, detail.spec.provider_id
    )
    .unwrap();
    writeln!(
        out,
        "Preset:              {}",
        detail.spec.preset.as_deref().unwrap_or("none")
    )
    .unwrap();
    writeln!(
        out,
        "Allow insecure HTTP: {}",
        detail.spec.allow_insecure_http
    )
    .unwrap();
    writeln!(
        out,
        "Inject hosts:        {}",
        if detail.inject_hosts.is_empty() {
            "(none)".into()
        } else {
            detail.inject_hosts.join(", ")
        }
    )
    .unwrap();
    if !detail.available_inject_hosts.is_empty()
        && detail.available_inject_hosts != detail.inject_hosts
    {
        writeln!(
            out,
            "Available hosts:     {}",
            detail.available_inject_hosts.join(", ")
        )
        .unwrap();
    }
    if !detail.server_tunnel_hosts.is_empty() {
        writeln!(
            out,
            "Tunnel passthrough:  {}",
            detail.server_tunnel_hosts.join(", ")
        )
        .unwrap();
    }
    if let Some(ref ports) = detail.spec.routing.passthrough_ports {
        writeln!(
            out,
            "Passthrough ports:   {}",
            ports
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        )
        .unwrap();
    }

    if !detail.mcp_endpoints.is_empty() {
        writeln!(
            out,
            "MCP endpoints:       {}",
            detail.mcp_endpoints.join(", ")
        )
        .unwrap();
    }

    if detail.spec.params.is_empty() {
        writeln!(out, "Params:              (defaults)").unwrap();
    } else {
        writeln!(out, "Params:").unwrap();
        for (k, v) in &detail.spec.params {
            writeln!(out, "  {k} = {v}").unwrap();
        }
    }

    if detail.secrets.is_empty() {
        writeln!(out, "\nSecrets:             (none)").unwrap();
    } else {
        writeln!(out, "\nSecrets:").unwrap();
        let rows: Vec<Vec<String>> = detail
            .secrets
            .iter()
            .map(|s| {
                vec![
                    s.slot.clone(),
                    s.source.clone(),
                    s.scope.map(secret_scope_label).unwrap_or("-").to_string(),
                    s.name.clone().unwrap_or_else(|| "-".into()),
                    s.field.clone(),
                    if s.configured { "ready" } else { "missing" }.to_string(),
                    s.updated_at
                        .map(format_unix_ts)
                        .unwrap_or_else(|| "-".into()),
                ]
            })
            .collect();
        out.push_str(&format_table(
            &["SLOT", "SOURCE", "SCOPE", "NAME", "FIELD", "STATUS", "UPDATED"],
            &rows,
        ));
    }

    if !detail.preset_rules.is_empty() {
        writeln!(out, "\nPreset rules ({}):", detail.preset_rules.len()).unwrap();
        out.push_str(&render_rules_table(&detail.preset_rules));
    }
    if detail.spec.rules.is_empty() {
        writeln!(out, "\nCustom rules:        (none)").unwrap();
    } else {
        writeln!(out, "\nCustom rules ({}):", detail.spec.rules.len()).unwrap();
        out.push_str(&render_rules_table(&detail.spec.rules));
    }
    out
}

pub async fn cmd_platform_list(profile: Option<String>, json: bool) -> anyhow::Result<()> {
    let api = ApiClient::from_env()?;
    let profile_name = api.resolve_profile(profile)?;
    let detail = api.get_profile_detail(&profile_name).await?;
    if json {
        return print_json(&detail.platforms);
    }
    if detail.platforms.is_empty() {
        println!("No platforms attached to profile `{}`.", detail.name);
        return Ok(());
    }
    let rows: Vec<Vec<String>> = detail
        .platforms
        .iter()
        .map(|p| {
            vec![
                p.spec.id.clone(),
                p.spec.provider_id.clone(),
                p.spec.preset.clone().unwrap_or_else(|| "none".into()),
                p.spec.rules.len().to_string(),
                if p.inject_hosts.is_empty() {
                    "-".into()
                } else {
                    p.inject_hosts.join(", ")
                },
                format_secret_binding_summary(p),
            ]
        })
        .collect();
    print!(
        "{}",
        format_table(
            &["ID", "PROVIDER", "PRESET", "RULES", "INJECT HOSTS", "SECRETS"],
            &rows,
        )
    );
    Ok(())
}

pub async fn cmd_platform_show(
    platform_id: String,
    profile: Option<String>,
    json: bool,
) -> anyhow::Result<()> {
    let api = ApiClient::from_env()?;
    let profile_name = api.resolve_profile(profile)?;
    let detail = api.get_profile_detail(&profile_name).await?;
    let plat = find_platform(&detail, platform_id.trim())?;
    if json {
        return print_json(plat);
    }
    print!("{}", render_platform_detail(plat));
    Ok(())
}

pub async fn cmd_platform_add(opts: PlatformAddOpts) -> anyhow::Result<()> {
    let api = ApiClient::from_env()?;
    let profile_name = api.resolve_profile(opts.profile.clone())?;
    let ctx = api.get_console_context().await?;
    let provider = ctx
        .providers
        .iter()
        .find(|p| p.id == opts.provider_id.trim())
        .ok_or_else(|| {
            let ids: Vec<&str> = ctx.providers.iter().map(|p| p.id.as_str()).collect();
            anyhow::anyhow!(
                "provider `{}` not found (available: {})",
                opts.provider_id,
                ids.join(", ")
            )
        })?;
    let detail = api.get_profile_detail(&profile_name).await?;
    let existing_ids: Vec<String> = detail.platforms.iter().map(|p| p.spec.id.clone()).collect();
    let new_spec = build_new_platform_spec(&detail.name, &existing_ids, provider, &opts)?;
    let new_id = new_spec.id.clone();

    let mut platforms: Vec<PlatformSpec> = detail.platforms.iter().map(|p| p.spec.clone()).collect();
    platforms.push(new_spec);
    let updated = api
        .update_profile(&detail.name, &profile_update_with_platforms(&detail, platforms))
        .await?;
    let added = find_platform(&updated, &new_id)?;
    if opts.json {
        return print_json(added);
    }
    println!(
        "Attached platform `{}` (provider: {}, preset: {}) to profile `{}`.",
        added.spec.id,
        added.spec.provider_id,
        added.spec.preset.as_deref().unwrap_or("none"),
        updated.name
    );
    Ok(())
}

pub async fn cmd_platform_update(opts: PlatformUpdateOpts) -> anyhow::Result<()> {
    let api = ApiClient::from_env()?;
    let profile_name = api.resolve_profile(opts.profile.clone())?;
    let detail = api.get_profile_detail(&profile_name).await?;
    let existing = find_platform(&detail, opts.platform_id.trim())?;
    let provider_id = existing.spec.provider_id.clone();

    let provider = if opts.preset.is_some() {
        api.get_console_context()
            .await
            .ok()
            .and_then(|ctx| ctx.providers.into_iter().find(|p| p.id == provider_id))
    } else {
        None
    };

    let mut platforms: Vec<PlatformSpec> = Vec::with_capacity(detail.platforms.len());
    for plat in &detail.platforms {
        if plat.spec.id == existing.spec.id {
            platforms.push(apply_platform_updates(
                plat.spec.clone(),
                provider.as_ref(),
                &opts,
            )?);
        } else {
            platforms.push(plat.spec.clone());
        }
    }

    let updated = api
        .update_profile(&detail.name, &profile_update_with_platforms(&detail, platforms))
        .await?;
    let plat_out = find_platform(&updated, &existing.spec.id)?;
    if opts.json {
        return print_json(plat_out);
    }
    println!(
        "Updated platform `{}` in profile `{}`.",
        plat_out.spec.id, updated.name
    );
    Ok(())
}

pub async fn cmd_platform_bind_secret(opts: PlatformBindSecretOpts) -> anyhow::Result<()> {
    let api = ApiClient::from_env()?;
    let profile_name = api.resolve_profile(opts.profile.clone())?;
    let detail = api.get_profile_detail(&profile_name).await?;
    let existing = find_platform(&detail, opts.platform_id.trim())?;
    let slot = opts.slot.trim().to_string();
    if slot.is_empty() {
        bail!("--slot cannot be empty");
    }
    if !existing.secret_fields.is_empty()
        && !existing.secret_fields.contains(&slot)
        && !existing.spec.secrets.contains_key(&slot)
    {
        bail!(
            "unknown secret slot `{slot}` on platform `{}` (available: {})",
            existing.spec.id,
            existing.secret_fields.join(", ")
        );
    }

    let binding = match &opts.target {
        SecretBindTarget::Db { scope, name, field } => {
            let default_name = match scope {
                SecretScope::Shared => format!("{}/{}", detail.name, existing.spec.id),
                SecretScope::Personal => existing.spec.id.clone(),
            };
            let resolved_name = name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(&default_name)
                .to_string();
            let resolved_field = field
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            SecretBinding::Db {
                scope: *scope,
                name: resolved_name,
                field: resolved_field,
            }
        }
        SecretBindTarget::Env { var } => {
            let trimmed = var.trim();
            if trimmed.is_empty() {
                bail!("--env variable name cannot be empty");
            }
            SecretBinding::Env {
                var: trimmed.to_string(),
            }
        }
    };

    let mut platforms: Vec<PlatformSpec> = detail.platforms.iter().map(|p| p.spec.clone()).collect();
    for p in &mut platforms {
        if p.id == existing.spec.id {
            p.secrets.insert(slot.clone(), binding.clone());
        }
    }

    let updated = api
        .update_profile(&detail.name, &profile_update_with_platforms(&detail, platforms))
        .await?;
    let plat_out = find_platform(&updated, &existing.spec.id)?;
    if opts.json {
        return print_json(plat_out);
    }
    match &binding {
        SecretBinding::Db { scope, name, field } => {
            let f = field.as_deref().unwrap_or(&slot);
            println!(
                "Bound secret slot `{slot}` on `{}/{}` to {} secret `{name}` (field `{f}`).",
                updated.name, plat_out.spec.id, secret_scope_label(*scope)
            );
        }
        SecretBinding::Env { var } => {
            println!(
                "Bound secret slot `{slot}` on `{}/{}` to server env `{var}`.",
                updated.name, plat_out.spec.id
            );
        }
        SecretBinding::Inline { .. } => {}
    }
    Ok(())
}

pub async fn cmd_platform_remove(
    platform_id: String,
    profile: Option<String>,
) -> anyhow::Result<()> {
    let api = ApiClient::from_env()?;
    let profile_name = api.resolve_profile(profile)?;
    let detail = api.get_profile_detail(&profile_name).await?;
    let target = find_platform(&detail, platform_id.trim())?;
    let removed_id = target.spec.id.clone();
    let platforms: Vec<PlatformSpec> = detail
        .platforms
        .iter()
        .filter(|p| p.spec.id != removed_id)
        .map(|p| p.spec.clone())
        .collect();
    api.update_profile(&detail.name, &profile_update_with_platforms(&detail, platforms))
        .await?;
    println!("Removed platform `{removed_id}` from profile `{}`.", detail.name);
    Ok(())
}

// ============================================================================
// Policy Simulator (using cx_plugin::CompiledPolicy)
// ============================================================================

#[derive(Debug, Clone, Serialize)]
pub struct SimulateResult {
    pub profile: String,
    pub platform: String,
    pub preset: Option<String>,
    pub method: String,
    pub host: String,
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mcp_method: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mcp_tool: Option<String>,
    pub decision: String,
    pub source: String,
    pub matched_rule_index: Option<usize>,
    pub matched_rule: Option<PolicyRuleConfig>,
    pub reason: String,
    pub host_in_inject_hosts: bool,
    pub host_in_profile_deny_hosts: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suggested_rule_cmd: Option<String>,
}

fn resolve_platform_params(
    spec_params: &BTreeMap<String, String>,
    provider: Option<&ProviderCatalogEntry>,
) -> BTreeMap<String, String> {
    let mut resolved = BTreeMap::new();
    if let Some(prov) = provider {
        for p in &prov.params {
            if let Some(ref d) = p.default {
                resolved.insert(p.name.clone(), d.clone());
            }
        }
    }
    for (k, v) in spec_params {
        let trimmed = v.trim();
        if !trimmed.is_empty() {
            resolved.insert(k.clone(), trimmed.to_string());
        }
    }
    resolved
}

fn render_custom_rule_params(
    rule: &PolicyRuleConfig,
    params: &BTreeMap<String, String>,
) -> PolicyRuleConfig {
    if params.is_empty() {
        return rule.clone();
    }
    PolicyRuleConfig {
        effect: rule.effect,
        methods: rule.methods.clone(),
        hosts: rule
            .hosts
            .iter()
            .map(|h| render_params(h, params))
            .collect(),
        paths: rule
            .paths
            .iter()
            .map(|p| render_params(p, params))
            .collect(),
        mcp_methods: rule
            .mcp_methods
            .iter()
            .map(|m| render_params(m, params))
            .collect(),
        mcp_tools: rule
            .mcp_tools
            .iter()
            .map(|t| render_params(t, params))
            .collect(),
        aws_actions: rule.aws_actions.clone(),
    }
}

pub(crate) fn single_rule_matches(
    rule: &PolicyRuleConfig,
    method: &str,
    host: &str,
    path_and_query: &str,
    mcp_method: Option<&str>,
    mcp_tool: Option<&str>,
) -> anyhow::Result<bool> {
    let probe = PolicyRuleConfig {
        effect: PolicyEffect::Allow,
        methods: rule.methods.clone(),
        hosts: rule.hosts.clone(),
        paths: rule.paths.clone(),
        mcp_methods: rule.mcp_methods.clone(),
        mcp_tools: rule.mcp_tools.clone(),
        aws_actions: rule.aws_actions.clone(),
    };
    let compiled = CompiledPolicy::compile(&[probe])?;
    Ok(matches!(
        compiled.evaluate_simulated(method, host, path_and_query, mcp_method, mcp_tool),
        PolicyDecision::Allow
    ))
}

#[allow(clippy::too_many_arguments)]
pub fn simulate_platform_policy(
    profile_name: &str,
    profile_deny_hosts: &[String],
    platform: &PlatformDetail,
    provider: Option<&ProviderCatalogEntry>,
    method_raw: &str,
    host_raw: &str,
    path_raw: &str,
    mcp_method_raw: Option<&str>,
    mcp_tool_raw: Option<&str>,
) -> anyhow::Result<SimulateResult> {
    let method = {
        let m = method_raw.trim().to_ascii_uppercase();
        if m.is_empty() { "GET".to_string() } else { m }
    };
    let host = host_raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        bail!("--host cannot be empty");
    }
    let path = {
        let p = path_raw.trim();
        if p.is_empty() {
            "/".to_string()
        } else if p.starts_with('/') {
            p.to_string()
        } else {
            format!("/{p}")
        }
    };
    let path_only = path.split_once('?').map(|(p, _)| p).unwrap_or(&path);
    let mcp_tool = mcp_tool_raw
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let mcp_method = mcp_method_raw
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| mcp_tool.as_ref().map(|_| "tools/call".to_string()));

    let resolved_params = resolve_platform_params(&platform.spec.params, provider);
    let custom_rules: Vec<PolicyRuleConfig> = platform
        .spec
        .rules
        .iter()
        .map(|r| render_custom_rule_params(r, &resolved_params))
        .collect();

    let mut combined = Vec::with_capacity(platform.preset_rules.len() + custom_rules.len());
    combined.extend(platform.preset_rules.iter().cloned());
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

    for (idx, rule) in platform.preset_rules.iter().enumerate() {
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
                deny_hit = Some(("preset", idx + 1, rule.clone()));
                break;
            }
            PolicyEffect::Allow if first_allow.is_none() => {
                first_allow = Some(("preset", idx + 1, rule.clone()));
            }
            PolicyEffect::Allow => {}
        }
    }

    if deny_hit.is_none() {
        for (idx, rule) in custom_rules.iter().enumerate() {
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
                    deny_hit = Some(("custom", idx + 1, rule.clone()));
                    break;
                }
                PolicyEffect::Allow if first_allow.is_none() => {
                    first_allow = Some(("custom", idx + 1, rule.clone()));
                }
                PolicyEffect::Allow => {}
            }
        }
    }

    let (decision, source, matched_rule_index, matched_rule, reason) = match (policy_decision, deny_hit, first_allow) {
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

    let host_in_inject_hosts = platform
        .inject_hosts
        .iter()
        .any(|pat| host_matches_pattern(&host, pat));
    let host_in_profile_deny_hosts = profile_deny_hosts
        .iter()
        .any(|pat| host_matches_pattern(&host, pat));

    let suggested_rule_cmd = (decision == "deny").then(|| {
        let mut cmd = format!(
            "cx rule add -p {profile_name} --platform {} --effect allow --methods {method} --hosts {host} --paths {path_only}",
            platform.spec.id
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
        platform: platform.spec.id.clone(),
        preset: platform.spec.preset.clone(),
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
        host_in_inject_hosts,
        host_in_profile_deny_hosts,
        suggested_rule_cmd,
    })
}

pub async fn cmd_platform_simulate(opts: PlatformSimulateOpts) -> anyhow::Result<()> {
    let api = ApiClient::from_env()?;
    let profile_name = api.resolve_profile(opts.profile.clone())?;
    let detail = api.get_profile_detail(&profile_name).await?;
    let plat = resolve_platform_in_profile(
        &detail,
        opts.platform_id.as_deref(),
        Some(&opts.host),
    )?;
    let needs_provider_defaults = plat.spec.rules.iter().any(|r| {
        r.hosts
            .iter()
            .chain(r.paths.iter())
            .chain(r.mcp_methods.iter())
            .chain(r.mcp_tools.iter())
            .chain(r.aws_actions.iter())
            .any(|s| s.contains("{{"))
    });
    let provider = if needs_provider_defaults {
        api.get_console_context()
            .await
            .ok()
            .and_then(|ctx| ctx.providers.into_iter().find(|p| p.id == plat.spec.provider_id))
    } else {
        None
    };
    let result = simulate_platform_policy(
        &detail.name,
        &detail.deny_hosts,
        plat,
        provider.as_ref(),
        &opts.method,
        &opts.host,
        &opts.path,
        opts.mcp_method.as_deref(),
        opts.mcp_tool.as_deref(),
    )?;
    if opts.json {
        return print_json(&result);
    }

    println!("Profile:  {}", result.profile);
    println!(
        "Platform: {} (preset: {})",
        result.platform,
        result.preset.as_deref().unwrap_or("none")
    );
    println!("Request:  {} {}{}", result.method, result.host, result.path);
    if result.mcp_method.is_some() || result.mcp_tool.is_some() {
        let label = match (&result.mcp_method, &result.mcp_tool) {
            (Some(m), Some(t)) => format!("{m}:{t}"),
            (Some(m), None) => m.clone(),
            (None, Some(t)) => format!("tools/call:{t}"),
            (None, None) => unreachable!(),
        };
        println!("MCP:      {label}");
    }
    println!("Decision: {}", result.decision);
    match result.matched_rule_index {
        Some(idx) => println!("Source:   {} rule #{idx} ({})", result.source, result.reason),
        None => println!("Source:   {} ({})", result.source, result.reason),
    }
    if result.host_in_profile_deny_hosts {
        println!(
            "Warning:  host `{}` is listed in profile `deny_hosts` and will be blocked at routing tier 0.",
            result.host
        );
    } else if !result.host_in_inject_hosts {
        println!(
            "Note:     host `{}` is not in platform `{}` inject_hosts ({}).",
            result.host,
            result.platform,
            if plat.inject_hosts.is_empty() {
                "none".into()
            } else {
                plat.inject_hosts.join(", ")
            }
        );
    }
    if let Some(ref cmd) = result.suggested_rule_cmd {
        println!("Hint:     To allow this request, run:");
        println!("          {cmd}");
        if result.decision == "deny" && result.source != "default_deny" {
            println!(
                "          (Note: an explicit deny rule matched; remove or adjust the deny rule because explicit deny overrides allow rules.)"
            );
        }
    }
    Ok(())
}

// ============================================================================
// Custom Access Rules (`cx rule`, 1-based indexing)
// ============================================================================

#[derive(Serialize)]
struct RuleListOutput {
    profile: String,
    platform: String,
    preset: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    preset_rules: Option<Vec<PolicyRuleConfig>>,
    custom_rules: Vec<PolicyRuleConfig>,
}

fn format_effect(effect: PolicyEffect) -> &'static str {
    match effect {
        PolicyEffect::Allow => "allow",
        PolicyEffect::Deny => "deny",
    }
}

fn format_rule_mcp(r: &PolicyRuleConfig) -> String {
    let mcp = match (r.mcp_methods.is_empty(), r.mcp_tools.is_empty()) {
        (true, true) => String::new(),
        (false, true) => r.mcp_methods.join(", "),
        (true, false) => format!("tools: {}", r.mcp_tools.join(", ")),
        (false, false) => format!("{} [tools: {}]", r.mcp_methods.join(", "), r.mcp_tools.join(", ")),
    };
    let aws = if r.aws_actions.is_empty() {
        String::new()
    } else {
        format!("aws: {}", r.aws_actions.join(", "))
    };
    match (mcp.is_empty(), aws.is_empty()) {
        (true, true) => "-".to_string(),
        (false, true) => mcp,
        (true, false) => aws,
        (false, false) => format!("{mcp} | {aws}"),
    }
}

pub(crate) fn render_rules_table(rules: &[PolicyRuleConfig]) -> String {
    let rows: Vec<Vec<String>> = rules
        .iter()
        .enumerate()
        .map(|(idx, r)| {
            let methods = if r.methods.is_empty() {
                "*".to_string()
            } else {
                r.methods.join(", ")
            };
            let hosts = if r.hosts.is_empty() {
                "*".to_string()
            } else {
                r.hosts.join(", ")
            };
            let paths = if r.paths.is_empty() {
                "/**".to_string()
            } else {
                r.paths.join(", ")
            };
            vec![
                (idx + 1).to_string(),
                format_effect(r.effect).to_string(),
                methods,
                hosts,
                paths,
                format_rule_mcp(r),
            ]
        })
        .collect();
    format_table(&["#", "EFFECT", "METHODS", "HOSTS", "PATHS", "MCP"], &rows)
}

pub fn validate_1based_index(index: usize, len: usize, allow_end: bool) -> anyhow::Result<usize> {
    let max = if allow_end { len + 1 } else { len };
    if index == 0 || index > max {
        if len == 0 && !allow_end {
            bail!("rule index {index} out of bounds: platform has no custom rules");
        }
        bail!("rule index {index} out of bounds (expected 1..={max})");
    }
    Ok(index - 1)
}

pub fn normalize_rule_methods(raw: Vec<String>) -> Vec<String> {
    let cleaned = clean_list(raw);
    if cleaned.is_empty() {
        vec!["*".to_string()]
    } else {
        cleaned
            .into_iter()
            .map(|m| m.to_ascii_uppercase())
            .collect()
    }
}

pub fn normalize_rule_paths(raw: Vec<String>) -> Vec<String> {
    let cleaned = clean_list(raw);
    if cleaned.is_empty() {
        vec!["/**".to_string()]
    } else {
        cleaned
    }
}

pub fn insert_rule_at(
    rules: &mut Vec<PolicyRuleConfig>,
    rule: PolicyRuleConfig,
    at_1based: Option<usize>,
) -> anyhow::Result<usize> {
    CompiledPolicy::compile(std::slice::from_ref(&rule))?;
    let pos = match at_1based {
        Some(idx) => validate_1based_index(idx, rules.len(), true)?,
        None => rules.len(),
    };
    rules.insert(pos, rule);
    Ok(pos + 1)
}

#[allow(clippy::too_many_arguments)]
pub fn update_rule_at(
    rules: &mut [PolicyRuleConfig],
    index_1based: usize,
    effect: Option<PolicyEffect>,
    methods: Option<Vec<String>>,
    hosts: Option<Vec<String>>,
    paths: Option<Vec<String>>,
    mcp_methods: Option<Vec<String>>,
    mcp_tools: Option<Vec<String>>,
    aws_actions: Option<Vec<String>>,
) -> anyhow::Result<()> {
    if effect.is_none()
        && methods.is_none()
        && hosts.is_none()
        && paths.is_none()
        && mcp_methods.is_none()
        && mcp_tools.is_none()
        && aws_actions.is_none()
    {
        bail!(
            "no rule fields specified; pass --effect, --methods, --hosts, --paths, --mcp-methods, --mcp-tools, or --aws-actions"
        );
    }
    let idx = validate_1based_index(index_1based, rules.len(), false)?;
    let mut next = rules[idx].clone();
    if let Some(e) = effect {
        next.effect = e;
    }
    if let Some(m) = methods {
        next.methods = normalize_rule_methods(m);
    }
    if let Some(h) = hosts {
        next.hosts = clean_list(h);
    }
    if let Some(p) = paths {
        next.paths = normalize_rule_paths(p);
    }
    if let Some(mm) = mcp_methods {
        next.mcp_methods = clean_list(mm);
    }
    if let Some(mt) = mcp_tools {
        next.mcp_tools = clean_list(mt);
    }
    if let Some(aa) = aws_actions {
        next.aws_actions = clean_list(aa);
    }
    CompiledPolicy::compile(std::slice::from_ref(&next))?;
    rules[idx] = next;
    Ok(())
}

pub fn move_rule_1based(
    rules: &mut Vec<PolicyRuleConfig>,
    from_1based: usize,
    to_1based: usize,
) -> anyhow::Result<()> {
    let from = validate_1based_index(from_1based, rules.len(), false)?;
    let to = validate_1based_index(to_1based, rules.len(), false)?;
    if from == to {
        return Ok(());
    }
    let item = rules.remove(from);
    rules.insert(to, item);
    Ok(())
}

pub fn remove_rule_1based(
    rules: &mut Vec<PolicyRuleConfig>,
    index_1based: usize,
) -> anyhow::Result<PolicyRuleConfig> {
    let idx = validate_1based_index(index_1based, rules.len(), false)?;
    Ok(rules.remove(idx))
}

async fn save_platform_rules(
    api: &ApiClient,
    detail: &ProfileDetail,
    platform_id: &str,
    new_rules: Vec<PolicyRuleConfig>,
) -> anyhow::Result<ProfileDetail> {
    let mut platforms: Vec<PlatformSpec> = detail.platforms.iter().map(|p| p.spec.clone()).collect();
    for p in &mut platforms {
        if p.id == platform_id {
            p.rules = new_rules;
            break;
        }
    }
    api.update_profile(&detail.name, &profile_update_with_platforms(detail, platforms))
        .await
}

pub async fn cmd_rule_list(
    profile: Option<String>,
    platform: Option<String>,
    include_preset: bool,
    json: bool,
) -> anyhow::Result<()> {
    let api = ApiClient::from_env()?;
    let profile_name = api.resolve_profile(profile)?;
    let detail = api.get_profile_detail(&profile_name).await?;
    let plat = resolve_platform_in_profile(&detail, platform.as_deref(), None)?;

    if json {
        return print_json(&RuleListOutput {
            profile: detail.name.clone(),
            platform: plat.spec.id.clone(),
            preset: plat.spec.preset.clone(),
            preset_rules: include_preset.then(|| plat.preset_rules.clone()),
            custom_rules: plat.spec.rules.clone(),
        });
    }

    if include_preset {
        println!(
            "Preset `{}` rules ({}):",
            plat.spec.preset.as_deref().unwrap_or("none"),
            plat.preset_rules.len()
        );
        if !plat.preset_rules.is_empty() {
            print!("{}", render_rules_table(&plat.preset_rules));
        }
        println!();
    }

    println!(
        "Custom rules for `{}/{}` ({}):",
        detail.name,
        plat.spec.id,
        plat.spec.rules.len()
    );
    if plat.spec.rules.is_empty() {
        println!("(none)");
    } else {
        print!("{}", render_rules_table(&plat.spec.rules));
    }
    Ok(())
}

pub async fn cmd_rule_add(opts: RuleAddOpts) -> anyhow::Result<()> {
    cmd_rule_add_with_aws(opts, None).await
}

/// Same as [`cmd_rule_add`], with `--aws-actions` globs (e.g. `Get*,List*,Describe*`).
pub async fn cmd_rule_add_with_aws(
    opts: RuleAddOpts,
    aws_actions: Option<Vec<String>>,
) -> anyhow::Result<()> {
    let api = ApiClient::from_env()?;
    let profile_name = api.resolve_profile(opts.profile.clone())?;
    let detail = api.get_profile_detail(&profile_name).await?;
    let plat = resolve_platform_in_profile(&detail, opts.platform.as_deref(), None)?;
    let plat_id = plat.spec.id.clone();

    let rule = PolicyRuleConfig {
        effect: opts.effect,
        methods: normalize_rule_methods(opts.methods.unwrap_or_default()),
        hosts: clean_list(opts.hosts.unwrap_or_default()),
        paths: normalize_rule_paths(opts.paths.unwrap_or_default()),
        mcp_methods: clean_list(opts.mcp_methods.unwrap_or_default()),
        mcp_tools: clean_list(opts.mcp_tools.unwrap_or_default()),
        aws_actions: clean_list(aws_actions.unwrap_or_default()),
    };
    CompiledPolicy::compile(std::slice::from_ref(&rule))?;
    let mut rules = plat.spec.rules.clone();
    let idx = insert_rule_at(&mut rules, rule, opts.at)?;
    let updated = save_platform_rules(&api, &detail, &plat_id, rules).await?;
    let updated_plat = find_platform(&updated, &plat_id)?;
    if opts.json {
        return print_json(updated_plat);
    }
    println!(
        "Added custom rule #{idx} to `{}/{}` ({} total custom rules).",
        updated.name,
        plat_id,
        updated_plat.spec.rules.len()
    );
    Ok(())
}

pub async fn cmd_rule_update(opts: RuleUpdateOpts) -> anyhow::Result<()> {
    cmd_rule_update_with_aws(opts, None).await
}

/// Same as [`cmd_rule_update`], with optional `--aws-actions` globs.
pub async fn cmd_rule_update_with_aws(
    opts: RuleUpdateOpts,
    aws_actions: Option<Vec<String>>,
) -> anyhow::Result<()> {
    let api = ApiClient::from_env()?;
    let profile_name = api.resolve_profile(opts.profile.clone())?;
    let detail = api.get_profile_detail(&profile_name).await?;
    let plat = resolve_platform_in_profile(&detail, opts.platform.as_deref(), None)?;
    let plat_id = plat.spec.id.clone();

    let mut rules = plat.spec.rules.clone();
    update_rule_at(
        &mut rules,
        opts.index,
        opts.effect,
        opts.methods,
        opts.hosts,
        opts.paths,
        opts.mcp_methods,
        opts.mcp_tools,
        aws_actions,
    )?;
    let updated = save_platform_rules(&api, &detail, &plat_id, rules).await?;
    let updated_plat = find_platform(&updated, &plat_id)?;
    if opts.json {
        return print_json(updated_plat);
    }
    println!(
        "Updated custom rule #{} in `{}/{}`.",
        opts.index, updated.name, plat_id
    );
    Ok(())
}

pub async fn cmd_rule_move(
    from_index: usize,
    to_index: usize,
    profile: Option<String>,
    platform: Option<String>,
    json: bool,
) -> anyhow::Result<()> {
    let api = ApiClient::from_env()?;
    let profile_name = api.resolve_profile(profile)?;
    let detail = api.get_profile_detail(&profile_name).await?;
    let plat = resolve_platform_in_profile(&detail, platform.as_deref(), None)?;
    let plat_id = plat.spec.id.clone();

    let mut rules = plat.spec.rules.clone();
    move_rule_1based(&mut rules, from_index, to_index)?;
    let updated = save_platform_rules(&api, &detail, &plat_id, rules).await?;
    let updated_plat = find_platform(&updated, &plat_id)?;
    if json {
        return print_json(updated_plat);
    }
    println!(
        "Moved custom rule #{from_index} to #{to_index} in `{}/{}`.",
        updated.name, plat_id
    );
    Ok(())
}

pub async fn cmd_rule_remove(
    index: usize,
    profile: Option<String>,
    platform: Option<String>,
    json: bool,
) -> anyhow::Result<()> {
    let api = ApiClient::from_env()?;
    let profile_name = api.resolve_profile(profile)?;
    let detail = api.get_profile_detail(&profile_name).await?;
    let plat = resolve_platform_in_profile(&detail, platform.as_deref(), None)?;
    let plat_id = plat.spec.id.clone();

    let mut rules = plat.spec.rules.clone();
    remove_rule_1based(&mut rules, index)?;
    let updated = save_platform_rules(&api, &detail, &plat_id, rules).await?;
    let updated_plat = find_platform(&updated, &plat_id)?;
    if json {
        return print_json(updated_plat);
    }
    println!(
        "Removed custom rule #{index} from `{}/{}`.",
        updated.name, plat_id
    );
    Ok(())
}

pub async fn cmd_rule_clear(
    profile: Option<String>,
    platform: Option<String>,
) -> anyhow::Result<()> {
    let api = ApiClient::from_env()?;
    let profile_name = api.resolve_profile(profile)?;
    let detail = api.get_profile_detail(&profile_name).await?;
    let plat = resolve_platform_in_profile(&detail, platform.as_deref(), None)?;
    let plat_id = plat.spec.id.clone();
    let count = plat.spec.rules.len();
    save_platform_rules(&api, &detail, &plat_id, Vec::new()).await?;
    println!("Cleared {count} custom rule(s) from `{}/{}`.", detail.name, plat_id);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use cx_plugin::ProviderParamInfo;
    use cx_protocol::DefaultRouteAction;

    fn github_provider() -> ProviderCatalogEntry {
        ProviderCatalogEntry {
            id: "github".into(),
            name: "GitHub".into(),
            icon: Some("github".into()),
            version: "1.0.0".into(),
            description: "GitHub API".into(),
            source: ProviderSource::Builtin,
            allow_multiple: false,
            params: vec![ProviderParamInfo {
                name: "api_host".into(),
                label: None,
                description: None,
                required: false,
                default: Some("api.github.com".into()),
            }],
            secret_fields: vec!["token".into()],
            default_inject_hosts: vec!["api.github.com".into()],
            default_passthrough_hosts: vec![],
            default_mcp_endpoints: vec![],
            web_identity_param: None,
            presets: BTreeMap::from([
                (
                    "readonly".into(),
                    vec![PolicyRuleConfig {
                        effect: PolicyEffect::Allow,
                        methods: vec!["GET".into(), "HEAD".into()],
                        hosts: vec!["api.github.com".into()],
                        paths: vec!["/**".into()],
                        mcp_methods: vec![],
                        mcp_tools: vec![],
                        aws_actions: vec![],
                    }],
                ),
                (
                    "full".into(),
                    vec![PolicyRuleConfig {
                        effect: PolicyEffect::Allow,
                        methods: vec!["*".into()],
                        hosts: vec!["api.github.com".into()],
                        paths: vec!["/**".into()],
                        mcp_methods: vec![],
                        mcp_tools: vec![],
                        aws_actions: vec![],
                    }],
                ),
            ]),
        }
    }

    fn generic_provider() -> ProviderCatalogEntry {
        ProviderCatalogEntry {
            id: "generic-http".into(),
            name: "Custom HTTP".into(),
            icon: Some("globe".into()),
            version: "1.0.0".into(),
            description: "Generic HTTP".into(),
            source: ProviderSource::Builtin,
            allow_multiple: true,
            params: vec![
                ProviderParamInfo {
                    name: "host".into(),
                    label: None,
                    description: None,
                    required: true,
                    default: None,
                },
                ProviderParamInfo {
                    name: "env_var".into(),
                    label: None,
                    description: None,
                    required: false,
                    default: Some("API_TOKEN".into()),
                },
            ],
            secret_fields: vec!["token".into()],
            default_inject_hosts: vec![],
            default_passthrough_hosts: vec![],
            default_mcp_endpoints: vec![],
            web_identity_param: None,
            presets: BTreeMap::from([(
                "full".into(),
                vec![PolicyRuleConfig {
                    effect: PolicyEffect::Allow,
                    methods: vec!["*".into()],
                    hosts: vec!["{{host}}".into()],
                    paths: vec!["/**".into()],
                    mcp_methods: vec![],
                    mcp_tools: vec![],
                    aws_actions: vec![],
                }],
            )]),
        }
    }

    use cx_plugin::ProviderSource;

    fn sample_platform_detail(
        id: &str,
        inject_hosts: Vec<&str>,
        preset_rules: Vec<PolicyRuleConfig>,
        custom_rules: Vec<PolicyRuleConfig>,
    ) -> PlatformDetail {
        PlatformDetail {
            spec: PlatformSpec {
                id: id.into(),
                provider_id: id.into(),
                params: BTreeMap::new(),
                secrets: BTreeMap::new(),
                virtual_key_override: None,
                preset: Some("readonly".into()),
                rules: custom_rules,
                routing: PlatformRoutingOverride::default(),
                allow_insecure_http: false,
            },
            provider_name: id.into(),
            provider_icon: None,
            available_inject_hosts: inject_hosts.iter().map(|s| (*s).to_string()).collect(),
            inject_hosts: inject_hosts.iter().map(|s| (*s).to_string()).collect(),
            server_tunnel_hosts: vec![],
            mcp_endpoints: vec![],
            preset_rules,
            secret_fields: vec!["token".into()],
            secrets: vec![],
        }
    }

    #[test]
    fn build_new_platform_mirrors_add_dialog_defaults() {
        let gh = github_provider();
        let spec = build_new_platform_spec(
            "dev",
            &[],
            &gh,
            &PlatformAddOpts {
                provider_id: "github".into(),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(spec.id, "github");
        assert_eq!(spec.preset.as_deref(), Some("readonly"));
        assert!(spec.params.is_empty());
        assert_eq!(
            spec.secrets.get("token"),
            Some(&SecretBinding::Db {
                scope: SecretScope::Shared,
                name: "dev/github".into(),
                field: None
            })
        );

        let generic = generic_provider();
        let jira = build_new_platform_spec(
            "dev",
            &["github".into()],
            &generic,
            &PlatformAddOpts {
                provider_id: "generic-http".into(),
                id: Some("jira".into()),
                params: vec!["host=jira.example.com".into()],
                secret_scope: Some(SecretScope::Personal),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(jira.id, "jira");
        assert_eq!(jira.preset.as_deref(), Some("full"));
        assert_eq!(jira.params.get("host").map(String::as_str), Some("jira.example.com"));
        assert_eq!(jira.params.get("env_var").map(String::as_str), Some("JIRA_TOKEN"));
        assert_eq!(
            jira.secrets.get("token"),
            Some(&SecretBinding::Db {
                scope: SecretScope::Personal,
                name: "jira".into(),
                field: None
            })
        );
    }

    #[test]
    fn simulate_matches_compiled_policy_precedence_and_indices() {
        let preset_rules = vec![PolicyRuleConfig {
            effect: PolicyEffect::Allow,
            methods: vec!["GET".into(), "HEAD".into()],
            hosts: vec!["api.github.com".into()],
            paths: vec!["/repos/org/**".into()],
            mcp_methods: vec![],
            mcp_tools: vec![],
            aws_actions: vec![],
        }];
        let custom_rules = vec![
            PolicyRuleConfig {
                effect: PolicyEffect::Allow,
                methods: vec!["POST".into()],
                hosts: vec!["api.github.com".into()],
                paths: vec!["/repos/org/*/issues".into()],
                mcp_methods: vec![],
                mcp_tools: vec![],
                aws_actions: vec![],
            },
            PolicyRuleConfig {
                effect: PolicyEffect::Deny,
                methods: vec!["*".into()],
                hosts: vec!["api.github.com".into()],
                paths: vec!["/repos/org/secret/**".into()],
                mcp_methods: vec![],
                mcp_tools: vec![],
                aws_actions: vec![],
            },
        ];
        let plat = sample_platform_detail(
            "github",
            vec!["api.github.com"],
            preset_rules,
            custom_rules,
        );

        let r1 = simulate_platform_policy(
            "dev",
            &[],
            &plat,
            None,
            "GET",
            "api.github.com",
            "/repos/org/cx",
            None,
            None,
        )
        .unwrap();
        assert_eq!(r1.decision, "allow");
        assert_eq!(r1.source, "preset");
        assert_eq!(r1.matched_rule_index, Some(1));

        // Explicit custom deny overrides preset allow
        let r2 = simulate_platform_policy(
            "dev",
            &[],
            &plat,
            None,
            "GET",
            "api.github.com",
            "/repos/org/secret/keys",
            None,
            None,
        )
        .unwrap();
        assert_eq!(r2.decision, "deny");
        assert_eq!(r2.source, "custom");
        assert_eq!(r2.matched_rule_index, Some(2));

        let r3 = simulate_platform_policy(
            "dev",
            &[],
            &plat,
            None,
            "POST",
            "api.github.com",
            "/repos/org/cx/issues",
            None,
            None,
        )
        .unwrap();
        assert_eq!(r3.decision, "allow");
        assert_eq!(r3.source, "custom");
        assert_eq!(r3.matched_rule_index, Some(1));

        let r4 = simulate_platform_policy(
            "dev",
            &[],
            &plat,
            None,
            "DELETE",
            "api.github.com",
            "/repos/org/cx/issues/1",
            None,
            None,
        )
        .unwrap();
        assert_eq!(r4.decision, "deny");
        assert_eq!(r4.source, "default_deny");
        assert_eq!(r4.matched_rule_index, None);
        assert!(
            r4.suggested_rule_cmd
                .as_deref()
                .unwrap()
                .contains("cx rule add -p dev --platform github --effect allow --methods DELETE")
        );
    }

    #[test]
    fn simulate_resolves_provider_default_params_in_custom_rules() {
        let gh = github_provider();
        let custom_rules = vec![PolicyRuleConfig {
            effect: PolicyEffect::Allow,
            methods: vec!["POST".into()],
            hosts: vec!["{{api_host}}".into()],
            paths: vec!["/repos/org/*/issues".into()],
            mcp_methods: vec![],
            mcp_tools: vec![],
            aws_actions: vec![],
        }];
        let mut plat = sample_platform_detail(
            "github",
            vec!["api.github.com"],
            vec![],
            custom_rules,
        );

        // Non-overridden param uses provider default (`api.github.com`)
        let default_allow = simulate_platform_policy(
            "dev",
            &[],
            &plat,
            Some(&gh),
            "POST",
            "api.github.com",
            "/repos/org/cx/issues",
            None,
            None,
        )
        .unwrap();
        assert_eq!(default_allow.decision, "allow");
        assert_eq!(default_allow.source, "custom");
        assert_eq!(default_allow.matched_rule_index, Some(1));
        assert_eq!(
            default_allow.matched_rule.as_ref().unwrap().hosts,
            vec!["api.github.com"]
        );

        let default_deny = simulate_platform_policy(
            "dev",
            &[],
            &plat,
            Some(&gh),
            "POST",
            "ghe.example.com",
            "/repos/org/cx/issues",
            None,
            None,
        )
        .unwrap();
        assert_eq!(default_deny.decision, "deny");
        assert_eq!(default_deny.source, "default_deny");

        // Whitespace-only spec override falls back to provider default, matching resolve_profile
        plat.spec.params.insert("api_host".into(), "   ".into());
        let blank_override = simulate_platform_policy(
            "dev",
            &[],
            &plat,
            Some(&gh),
            "POST",
            "api.github.com",
            "/repos/org/cx/issues",
            None,
            None,
        )
        .unwrap();
        assert_eq!(blank_override.decision, "allow");

        // Non-empty spec override overlays provider default
        plat.spec
            .params
            .insert("api_host".into(), " ghe.example.com ".into());
        let overridden_allow = simulate_platform_policy(
            "dev",
            &[],
            &plat,
            Some(&gh),
            "POST",
            "ghe.example.com",
            "/repos/org/cx/issues",
            None,
            None,
        )
        .unwrap();
        assert_eq!(overridden_allow.decision, "allow");
        assert_eq!(
            overridden_allow.matched_rule.as_ref().unwrap().hosts,
            vec!["ghe.example.com"]
        );

        let overridden_deny = simulate_platform_policy(
            "dev",
            &[],
            &plat,
            Some(&gh),
            "POST",
            "api.github.com",
            "/repos/org/cx/issues",
            None,
            None,
        )
        .unwrap();
        assert_eq!(overridden_deny.decision, "deny");
    }

    #[test]
    fn rule_1based_indexing_insert_update_move_remove() {
        let mut rules = Vec::new();
        let r1 = PolicyRuleConfig {
            effect: PolicyEffect::Allow,
            methods: vec!["GET".into()],
            hosts: vec!["api.github.com".into()],
            paths: vec!["/user".into()],
            mcp_methods: vec![],
            mcp_tools: vec![],
            aws_actions: vec![],
        };
        let r2 = PolicyRuleConfig {
            effect: PolicyEffect::Deny,
            methods: vec!["DELETE".into()],
            hosts: vec!["api.github.com".into()],
            paths: vec!["/**".into()],
            mcp_methods: vec![],
            mcp_tools: vec![],
            aws_actions: vec![],
        };

        assert_eq!(insert_rule_at(&mut rules, r1, None).unwrap(), 1);
        assert_eq!(insert_rule_at(&mut rules, r2, Some(1)).unwrap(), 1);
        assert_eq!(rules[0].effect, PolicyEffect::Deny);
        assert_eq!(rules[1].effect, PolicyEffect::Allow);

        // 0-based or out-of-range rejected
        assert!(validate_1based_index(0, rules.len(), false).is_err());
        assert!(validate_1based_index(3, rules.len(), false).is_err());
        assert!(validate_1based_index(4, rules.len(), true).is_err());

        move_rule_1based(&mut rules, 1, 2).unwrap();
        assert_eq!(rules[0].effect, PolicyEffect::Allow);
        assert_eq!(rules[1].effect, PolicyEffect::Deny);

        update_rule_at(
            &mut rules,
            1,
            None,
            Some(vec!["get".into(), "head".into()]),
            None,
            None,
            Some(vec!["tools/call".into()]),
            Some(vec!["get_*".into()]),
            Some(vec!["Describe*".into()]),
        )
        .unwrap();
        assert_eq!(rules[0].aws_actions, vec!["Describe*"]);
        assert_eq!(rules[0].methods, vec!["GET", "HEAD"]);
        assert_eq!(rules[0].mcp_methods, vec!["tools/call"]);
        assert_eq!(rules[0].mcp_tools, vec!["get_*"]);

        let removed = remove_rule_1based(&mut rules, 2).unwrap();
        assert_eq!(removed.effect, PolicyEffect::Deny);
        assert_eq!(rules.len(), 1);
    }

    #[test]
    fn simulate_mcp_method_and_tool_suggests_mcp_rule_flags() {
        let preset_rules = vec![PolicyRuleConfig {
            effect: PolicyEffect::Allow,
            methods: vec!["POST".into()],
            hosts: vec!["mcp.example.com".into()],
            paths: vec!["/mcp".into()],
            mcp_methods: vec!["tools/call".into()],
            mcp_tools: vec!["get_*".into()],
            aws_actions: vec![],
        }];
        let plat = sample_platform_detail("ops-mcp", vec!["mcp.example.com"], preset_rules, vec![]);

        let allowed = simulate_platform_policy(
            "dev",
            &[],
            &plat,
            None,
            "POST",
            "mcp.example.com",
            "/mcp",
            Some("tools/call"),
            Some("get_status"),
        )
        .unwrap();
        assert_eq!(allowed.decision, "allow");
        assert_eq!(allowed.source, "preset");

        let denied = simulate_platform_policy(
            "dev",
            &[],
            &plat,
            None,
            "POST",
            "mcp.example.com",
            "/mcp",
            None,
            Some("delete_cluster"),
        )
        .unwrap();
        assert_eq!(denied.decision, "deny");
        assert_eq!(denied.mcp_method.as_deref(), Some("tools/call"));
        assert!(
            denied
                .suggested_rule_cmd
                .as_deref()
                .unwrap()
                .contains("--mcp-methods tools/call --mcp-tools delete_cluster")
        );
    }

    #[test]
    fn resolve_platform_infers_single_and_by_host() {
        let profile = ProfileDetail {
            name: "dev".into(),
            description: String::new(),
            allowed_groups: vec![],
            allowed_users: vec![],
            deny_hosts: vec![],
            fallback: DefaultRouteAction::ClientPassthrough,
            can_issue_keys: true,
            revision: "r1".into(),
            updated_by: "a".into(),
            updated_at: 0,
            created_at: 0,
            platforms: vec![
                sample_platform_detail("github", vec!["api.github.com", "github.com"], vec![], vec![]),
                sample_platform_detail("openai", vec!["api.openai.com"], vec![], vec![]),
            ],
            mcp_servers: vec![],
        };

        let p = resolve_platform_in_profile(&profile, None, Some("api.openai.com")).unwrap();
        assert_eq!(p.spec.id, "openai");
        assert!(resolve_platform_in_profile(&profile, None, Some("other.com")).is_err());
        assert!(resolve_platform_in_profile(&profile, None, None).is_err());
    }

    #[test]
    fn apply_platform_updates_handles_routing_resets_and_params() {
        let spec = PlatformSpec {
            id: "github".into(),
            provider_id: "github".into(),
            params: BTreeMap::from([("api_host".into(), "ghe.internal".into())]),
            secrets: BTreeMap::new(),
            virtual_key_override: None,
            preset: Some("readonly".into()),
            rules: vec![],
            routing: PlatformRoutingOverride {
                inject_hosts: Some(vec!["ghe.internal".into()]),
                passthrough_hosts: Some(vec!["raw.ghe.internal".into()]),
                passthrough_ports: Some(vec![443, 8443]),
            },
            allow_insecure_http: false,
        };
        let next = apply_platform_updates(
            spec,
            None,
            &PlatformUpdateOpts {
                platform_id: "github".into(),
                preset: Some("none".into()),
                unset_params: vec!["api_host".into()],
                params: vec!["extra=1".into()],
                reset_inject_hosts: true,
                reset_passthrough_hosts: true,
                reset_passthrough_ports: true,
                allow_insecure_http: Some(true),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(next.preset, None);
        assert_eq!(next.params.get("api_host"), None);
        assert_eq!(next.params.get("extra").map(String::as_str), Some("1"));
        assert_eq!(next.routing.inject_hosts, None);
        assert_eq!(next.routing.passthrough_hosts, None);
        assert_eq!(next.routing.passthrough_ports, None);
        assert!(next.allow_insecure_http);
    }
}
