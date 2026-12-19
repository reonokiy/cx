use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use cx_plugin::{ProviderCatalogEntry, ProviderManifest, ProviderSource};
use cx_protocol::DefaultRouteAction;
use serde::Deserialize;

use crate::commands::{format_table, format_unix_ts};
use crate::console_api::{
    ApiClient, CreateProfileInput, CustomProviderDetail, CustomProviderInput, PlatformDetail,
    ProfileDetail, UpdateProfileInput, ValidateCustomProviderResponse, clean_list, fallback_label,
    print_json, provider_source_label, read_text_input, validate_id_segment,
};

#[derive(Debug, Clone)]
pub struct ProfileCreateOpts {
    pub name: Option<String>,
    pub description: Option<String>,
    pub groups: Option<Vec<String>>,
    pub users: Option<Vec<String>>,
    pub fallback: Option<DefaultRouteAction>,
    pub deny_hosts: Option<Vec<String>>,
    pub from_json: Option<PathBuf>,
    pub json: bool,
}

#[derive(Debug, Clone, Default)]
pub struct ProfileUpdateOpts {
    pub name: Option<String>,
    pub description: Option<String>,
    pub groups: Option<Vec<String>>,
    pub clear_groups: bool,
    pub users: Option<Vec<String>>,
    pub clear_users: bool,
    pub fallback: Option<DefaultRouteAction>,
    pub deny_hosts: Option<Vec<String>>,
    pub add_deny_hosts: Vec<String>,
    pub remove_deny_hosts: Vec<String>,
    pub clear_deny_hosts: bool,
    pub from_json: Option<PathBuf>,
    pub json: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfilePatchFile {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub revision: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub allowed_groups: Option<Vec<String>>,
    #[serde(default)]
    pub allowed_users: Option<Vec<String>>,
    #[serde(default)]
    pub deny_hosts: Option<Vec<String>>,
    #[serde(default)]
    pub fallback: Option<DefaultRouteAction>,
    #[serde(default)]
    pub platforms: Option<Vec<cx_plugin::PlatformSpec>>,
    #[serde(default)]
    pub mcp_servers: Option<Vec<cx_plugin::McpServerSpec>>,
}

pub fn export_profile_input(detail: &ProfileDetail) -> CreateProfileInput {
    CreateProfileInput {
        name: detail.name.clone(),
        description: detail.description.clone(),
        allowed_groups: detail.allowed_groups.clone(),
        allowed_users: detail.allowed_users.clone(),
        deny_hosts: detail.deny_hosts.clone(),
        fallback: detail.fallback,
        platforms: detail.platforms.iter().map(|p| p.spec.clone()).collect(),
        mcp_servers: detail.mcp_servers.iter().map(|m| m.spec.clone()).collect(),
    }
}

pub fn build_create_profile_input(
    opts: &ProfileCreateOpts,
    from_json_raw: Option<&str>,
) -> anyhow::Result<CreateProfileInput> {
    let mut input = if let Some(raw) = from_json_raw {
        serde_json::from_str::<CreateProfileInput>(raw)
            .context("invalid profile JSON (expected CreateProfileInput schema)")?
    } else {
        CreateProfileInput {
            name: String::new(),
            description: String::new(),
            allowed_groups: Vec::new(),
            allowed_users: Vec::new(),
            deny_hosts: Vec::new(),
            fallback: DefaultRouteAction::ClientPassthrough,
            platforms: Vec::new(),
            mcp_servers: Vec::new(),
        }
    };

    if let Some(ref name) = opts.name {
        input.name = name.trim().to_string();
    } else {
        input.name = input.name.trim().to_string();
    }
    if input.name.is_empty() {
        bail!(
            "missing profile name\n  hint: pass `cx profile create <NAME>` or include `\"name\"` in `--from-json`"
        );
    }

    if let Some(ref desc) = opts.description {
        input.description = desc.trim().to_string();
    }
    if let Some(ref groups) = opts.groups {
        input.allowed_groups = clean_list(groups.clone());
    }
    if let Some(ref users) = opts.users {
        input.allowed_users = clean_list(users.clone());
    }
    if let Some(fallback) = opts.fallback {
        input.fallback = fallback;
    }
    if let Some(ref deny_hosts) = opts.deny_hosts {
        input.deny_hosts = clean_list(deny_hosts.clone());
    }

    Ok(input)
}

pub fn apply_profile_updates(
    detail: &ProfileDetail,
    patch: Option<ProfilePatchFile>,
    opts: &ProfileUpdateOpts,
) -> anyhow::Result<UpdateProfileInput> {
    let has_flag_updates = opts.description.is_some()
        || opts.groups.is_some()
        || opts.clear_groups
        || opts.users.is_some()
        || opts.clear_users
        || opts.fallback.is_some()
        || opts.deny_hosts.is_some()
        || !opts.add_deny_hosts.is_empty()
        || !opts.remove_deny_hosts.is_empty()
        || opts.clear_deny_hosts;

    if patch.is_none() && !has_flag_updates {
        bail!(
            "no profile updates specified\n  hint: pass --description, --groups, --users, --fallback, --deny-hosts, or --from-json"
        );
    }

    let mut revision = detail.revision.clone();
    let mut description = detail.description.clone();
    let mut allowed_groups = detail.allowed_groups.clone();
    let mut allowed_users = detail.allowed_users.clone();
    let mut deny_hosts = detail.deny_hosts.clone();
    let mut fallback = detail.fallback;
    let mut platforms: Vec<cx_plugin::PlatformSpec> =
        detail.platforms.iter().map(|p| p.spec.clone()).collect();
    let mut mcp_servers: Option<Vec<cx_plugin::McpServerSpec>> = None;

    if let Some(file) = patch {
        if let Some(rev) = file.revision {
            revision = rev;
        }
        if let Some(desc) = file.description {
            description = desc.trim().to_string();
        }
        if let Some(groups) = file.allowed_groups {
            allowed_groups = clean_list(groups);
        }
        if let Some(users) = file.allowed_users {
            allowed_users = clean_list(users);
        }
        if let Some(hosts) = file.deny_hosts {
            deny_hosts = clean_list(hosts);
        }
        if let Some(fb) = file.fallback {
            fallback = fb;
        }
        if let Some(plats) = file.platforms {
            platforms = plats;
        }
        if let Some(mcps) = file.mcp_servers {
            mcp_servers = Some(mcps);
        }
    }

    if let Some(ref desc) = opts.description {
        description = desc.trim().to_string();
    }
    if opts.clear_groups {
        allowed_groups.clear();
    } else if let Some(ref groups) = opts.groups {
        allowed_groups = clean_list(groups.clone());
    }
    if opts.clear_users {
        allowed_users.clear();
    } else if let Some(ref users) = opts.users {
        allowed_users = clean_list(users.clone());
    }
    if let Some(fb) = opts.fallback {
        fallback = fb;
    }

    if opts.clear_deny_hosts {
        deny_hosts.clear();
    } else if let Some(ref hosts) = opts.deny_hosts {
        deny_hosts = clean_list(hosts.clone());
    }
    if !opts.remove_deny_hosts.is_empty() {
        let to_remove: Vec<String> = clean_list(opts.remove_deny_hosts.clone())
            .into_iter()
            .map(|h| h.to_ascii_lowercase())
            .collect();
        deny_hosts.retain(|h| !to_remove.contains(&h.trim().to_ascii_lowercase()));
    }
    for host in clean_list(opts.add_deny_hosts.clone()) {
        if !deny_hosts
            .iter()
            .any(|existing| existing.eq_ignore_ascii_case(&host))
        {
            deny_hosts.push(host);
        }
    }

    Ok(UpdateProfileInput {
        revision,
        description,
        allowed_groups,
        allowed_users,
        deny_hosts,
        fallback,
        platforms,
        mcp_servers,
    })
}

fn format_secret_readiness(plat: &PlatformDetail) -> String {
    if plat.secrets.is_empty() {
        return "-".to_string();
    }
    let configured = plat.secrets.iter().filter(|s| s.configured).count();
    let total = plat.secrets.len();
    if configured == total {
        format!("{configured}/{total} ready")
    } else {
        let missing: Vec<&str> = plat
            .secrets
            .iter()
            .filter(|s| !s.configured)
            .map(|s| s.slot.as_str())
            .collect();
        format!("{configured}/{total} (missing: {})", missing.join(", "))
    }
}

fn render_profile_detail(detail: &ProfileDetail) -> String {
    let mut out = String::new();
    use std::fmt::Write;
    writeln!(out, "Profile:        {}", detail.name).unwrap();
    if !detail.description.is_empty() {
        writeln!(out, "Description:    {}", detail.description).unwrap();
    }
    writeln!(out, "Fallback:       {}", fallback_label(detail.fallback)).unwrap();
    writeln!(
        out,
        "Allowed groups: {}",
        if detail.allowed_groups.is_empty() {
            "(none)".into()
        } else {
            detail.allowed_groups.join(", ")
        }
    )
    .unwrap();
    writeln!(
        out,
        "Allowed users:  {}",
        if detail.allowed_users.is_empty() {
            "(none)".into()
        } else {
            detail.allowed_users.join(", ")
        }
    )
    .unwrap();
    writeln!(
        out,
        "Deny hosts:     {}",
        if detail.deny_hosts.is_empty() {
            "(none)".into()
        } else {
            detail.deny_hosts.join(", ")
        }
    )
    .unwrap();
    writeln!(out, "Can issue keys: {}", detail.can_issue_keys).unwrap();
    writeln!(out, "Revision:       {}", detail.revision).unwrap();
    writeln!(
        out,
        "Updated:        {} by {}",
        format_unix_ts(detail.updated_at),
        detail.updated_by
    )
    .unwrap();

    if detail.platforms.is_empty() {
        writeln!(out, "\nPlatforms:      (none)").unwrap();
    } else {
        writeln!(out, "\nPlatforms:").unwrap();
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
                    format_secret_readiness(p),
                ]
            })
            .collect();
        out.push_str(&format_table(
            &["ID", "PROVIDER", "PRESET", "RULES", "INJECT HOSTS", "SECRETS"],
            &rows,
        ));
    }

    if detail.mcp_servers.is_empty() {
        writeln!(out, "\nMCP Servers:    (none)").unwrap();
    } else {
        writeln!(out, "\nMCP Servers:").unwrap();
        let rows: Vec<Vec<String>> = detail
            .mcp_servers
            .iter()
            .map(|m| {
                vec![
                    m.spec.id.clone(),
                    if m.spec.enabled { "enabled" } else { "disabled" }.into(),
                    serde_json::to_string(&m.spec.auth_mode)
                        .unwrap_or_else(|_| "\"bearer\"".into())
                        .trim_matches('"')
                        .to_string(),
                    m.spec.preset.clone().unwrap_or_else(|| "none".into()),
                    m.spec.rules.len().to_string(),
                    m.spec.url.clone(),
                ]
            })
            .collect();
        out.push_str(&format_table(
            &["ID", "STATUS", "AUTH", "PRESET", "RULES", "URL"],
            &rows,
        ));
    }
    out
}

pub async fn cmd_profile_show(
    name: Option<String>,
    export: bool,
    json: bool,
) -> anyhow::Result<()> {
    let api = ApiClient::from_env()?;
    let profile = api.resolve_profile(name)?;
    let detail = api.get_profile_detail(&profile).await?;
    if export {
        return print_json(&export_profile_input(&detail));
    }
    if json {
        return print_json(&detail);
    }
    print!("{}", render_profile_detail(&detail));
    Ok(())
}

pub async fn cmd_profile_create(opts: ProfileCreateOpts) -> anyhow::Result<()> {
    let api = ApiClient::from_env()?;
    let from_json_raw = opts
        .from_json
        .as_deref()
        .map(|p| read_text_input(p, "profile JSON"))
        .transpose()?;
    let input = build_create_profile_input(&opts, from_json_raw.as_deref())?;
    let created: ProfileDetail = api
        .post_json(
            "/v1/console/profiles",
            &input,
            &format!("create profile `{}`", input.name),
            Some("creating profiles requires an unscoped administrator token"),
        )
        .await?;
    if opts.json {
        return print_json(&created);
    }
    println!(
        "Created profile `{}` (revision: {}, fallback: {}, platforms: {}).",
        created.name,
        created.revision,
        fallback_label(created.fallback),
        created.platforms.len()
    );
    Ok(())
}

pub async fn cmd_profile_update(opts: ProfileUpdateOpts) -> anyhow::Result<()> {
    let api = ApiClient::from_env()?;
    let profile = api.resolve_profile(opts.name.clone())?;
    let detail = api.get_profile_detail(&profile).await?;
    let patch = opts
        .from_json
        .as_deref()
        .map(|p| {
            let raw = read_text_input(p, "profile JSON")?;
            serde_json::from_str::<ProfilePatchFile>(&raw)
                .context("invalid profile JSON (expected CreateProfileInput or UpdateProfileInput schema)")
        })
        .transpose()?;
    let input = apply_profile_updates(&detail, patch, &opts)?;
    let updated = api.update_profile(&profile, &input).await?;
    if opts.json {
        return print_json(&updated);
    }
    println!(
        "Updated profile `{}` (revision: {}, fallback: {}, platforms: {}).",
        updated.name,
        updated.revision,
        fallback_label(updated.fallback),
        updated.platforms.len()
    );
    Ok(())
}

pub async fn cmd_profile_delete(name: String) -> anyhow::Result<()> {
    let seg = validate_id_segment(&name, "profile", "cx profile list")?;
    let api = ApiClient::from_env()?;
    api.delete(
        &format!("/v1/console/profiles/{seg}"),
        &format!("delete profile `{seg}`"),
        Some("deleting profiles requires an unscoped administrator token"),
    )
    .await?;
    println!("Deleted profile `{seg}`.");
    Ok(())
}

// ============================================================================
// Provider Catalog & Custom Provider Management
// ============================================================================

fn render_providers_table(providers: &[ProviderCatalogEntry]) -> String {
    let rows: Vec<Vec<String>> = providers
        .iter()
        .map(|p| {
            let presets = if p.presets.is_empty() {
                "-".into()
            } else {
                p.presets.keys().cloned().collect::<Vec<_>>().join(", ")
            };
            let hosts = if p.default_inject_hosts.is_empty() {
                "-".into()
            } else {
                p.default_inject_hosts.join(", ")
            };
            vec![
                p.id.clone(),
                p.name.clone(),
                provider_source_label(p.source).to_string(),
                p.version.clone(),
                if p.allow_multiple { "yes" } else { "no" }.to_string(),
                presets,
                hosts,
            ]
        })
        .collect();
    format_table(
        &["ID", "NAME", "SOURCE", "VERSION", "MULTI", "PRESETS", "DEFAULT HOSTS"],
        &rows,
    )
}

fn render_provider_detail(
    entry: &ProviderCatalogEntry,
    custom: Option<&CustomProviderDetail>,
) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    writeln!(out, "ID:             {}", entry.id).unwrap();
    writeln!(out, "Name:           {}", entry.name).unwrap();
    writeln!(out, "Source:         {}", provider_source_label(entry.source)).unwrap();
    writeln!(out, "Version:        {}", entry.version).unwrap();
    writeln!(out, "Allow multiple: {}", entry.allow_multiple).unwrap();
    if !entry.description.is_empty() {
        writeln!(out, "Description:    {}", entry.description).unwrap();
    }
    if let Some(c) = custom {
        writeln!(
            out,
            "Used by:        {}",
            if c.used_by_profiles.is_empty() {
                "(none)".into()
            } else {
                c.used_by_profiles.join(", ")
            }
        )
        .unwrap();
        writeln!(
            out,
            "Updated:        {} by {}",
            format_unix_ts(c.updated_at),
            c.updated_by
        )
        .unwrap();
    }
    if entry.params.is_empty() {
        writeln!(out, "Params:         (none)").unwrap();
    } else {
        writeln!(out, "Params:").unwrap();
        for p in &entry.params {
            let req = if p.required { "required" } else { "optional" };
            let def = p
                .default
                .as_deref()
                .map(|d| format!(", default={d}"))
                .unwrap_or_default();
            let desc = p
                .description
                .as_deref()
                .map(|d| format!(" — {d}"))
                .unwrap_or_default();
            writeln!(out, "  - {} ({req}{def}){desc}", p.name).unwrap();
        }
    }
    writeln!(
        out,
        "Secret fields:  {}",
        if entry.secret_fields.is_empty() {
            "(none)".into()
        } else {
            entry.secret_fields.join(", ")
        }
    )
    .unwrap();
    writeln!(
        out,
        "Inject hosts:   {}",
        if entry.default_inject_hosts.is_empty() {
            "(none)".into()
        } else {
            entry.default_inject_hosts.join(", ")
        }
    )
    .unwrap();
    if !entry.default_passthrough_hosts.is_empty() {
        writeln!(
            out,
            "Passthrough:    {}",
            entry.default_passthrough_hosts.join(", ")
        )
        .unwrap();
    }
    if entry.presets.is_empty() {
        writeln!(out, "Presets:        (none)").unwrap();
    } else {
        writeln!(out, "Presets:").unwrap();
        for (name, rules) in &entry.presets {
            writeln!(out, "  - {name} ({} rules)", rules.len()).unwrap();
        }
    }
    out
}

pub async fn cmd_provider_list(
    source: Option<ProviderSource>,
    json: bool,
) -> anyhow::Result<()> {
    let api = ApiClient::from_env()?;
    let ctx = api.get_console_context().await?;
    let providers: Vec<ProviderCatalogEntry> = match source {
        Some(target) => ctx
            .providers
            .into_iter()
            .filter(|p| p.source == target)
            .collect(),
        None => ctx.providers,
    };
    if json {
        return print_json(&providers);
    }
    if providers.is_empty() {
        println!("No matching providers found.");
        return Ok(());
    }
    print!("{}", render_providers_table(&providers));
    Ok(())
}

pub async fn cmd_provider_show(
    id: String,
    toml_only: bool,
    json: bool,
) -> anyhow::Result<()> {
    let id = validate_id_segment(&id, "provider", "cx provider list")?;
    let api = ApiClient::from_env()?;

    if toml_only {
        let custom_list: Vec<CustomProviderDetail> = api
            .get_json(
                "/v1/console/providers",
                "list custom providers",
                Some("exporting raw manifest TOML requires an unscoped administrator token"),
            )
            .await?;
        if let Some(found) = custom_list.into_iter().find(|p| p.id == id) {
            if found.manifest_toml.ends_with('\n') {
                print!("{}", found.manifest_toml);
            } else {
                println!("{}", found.manifest_toml);
            }
            return Ok(());
        }
        if let Ok(ctx) = api.get_console_context().await
            && let Some(entry) = ctx.providers.into_iter().find(|p| p.id == id)
        {
            bail!(
                "provider `{id}` is a {} provider; raw `--toml` export is only available for custom providers",
                provider_source_label(entry.source)
            );
        }
        bail!("custom provider `{id}` not found\n  hint: run `cx provider list` to see available providers");
    }

    let ctx = api.get_console_context().await?;
    let entry = ctx
        .providers
        .into_iter()
        .find(|p| p.id == id)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "provider `{id}` not found\n  hint: run `cx provider list` to see available providers"
            )
        })?;

    let custom_detail = if ctx.admin && entry.source == ProviderSource::Custom {
        api.get_json::<Vec<CustomProviderDetail>>(
            "/v1/console/providers",
            "list custom providers",
            None,
        )
        .await
        .ok()
        .and_then(|list| list.into_iter().find(|p| p.id == id))
    } else {
        None
    };

    if json {
        if let Some(detail) = custom_detail {
            return print_json(&detail);
        }
        return print_json(&entry);
    }

    print!("{}", render_provider_detail(&entry, custom_detail.as_ref()));
    Ok(())
}

fn read_provider_manifest(file: &Path) -> anyhow::Result<String> {
    let raw = read_text_input(file, "provider manifest").map_err(|e| {
        anyhow::anyhow!(
            "{e}\n  hint: pass `<FILE>`, `-f <FILE>`, or `-` for stdin"
        )
    })?;
    if raw.trim().is_empty() {
        bail!("provider manifest is empty");
    }
    Ok(raw)
}

pub fn infer_provider_id_from_toml(raw_toml: &str) -> anyhow::Result<String> {
    let manifest: ProviderManifest = toml::from_str(raw_toml)
        .context("failed to parse provider manifest TOML to infer provider id")?;
    let id = validate_id_segment(&manifest.id, "provider", "cx provider list")?;
    Ok(id.to_string())
}

pub async fn cmd_provider_validate(file: PathBuf, json: bool) -> anyhow::Result<()> {
    let api = ApiClient::from_env()?;
    let manifest_toml = read_provider_manifest(&file)?;
    let resp: ValidateCustomProviderResponse = api
        .post_json(
            "/v1/console/providers/validate",
            &CustomProviderInput { manifest_toml },
            "validate custom provider",
            Some("validating custom providers requires an unscoped administrator token"),
        )
        .await?;
    if json {
        return print_json(&resp);
    }
    println!(
        "Valid custom provider manifest: {} ({} v{})",
        resp.catalog_entry.id, resp.catalog_entry.name, resp.catalog_entry.version
    );
    print!("{}", render_provider_detail(&resp.catalog_entry, None));
    Ok(())
}

pub async fn cmd_provider_create(file: PathBuf, json: bool) -> anyhow::Result<()> {
    let api = ApiClient::from_env()?;
    let manifest_toml = read_provider_manifest(&file)?;
    let created: CustomProviderDetail = api
        .post_json(
            "/v1/console/providers",
            &CustomProviderInput { manifest_toml },
            "create custom provider",
            Some("creating custom providers requires an unscoped administrator token"),
        )
        .await?;
    if json {
        return print_json(&created);
    }
    println!(
        "Created custom provider `{}` ({} v{}).",
        created.id, created.name, created.version
    );
    Ok(())
}

pub async fn cmd_provider_update(
    id: Option<String>,
    file: PathBuf,
    json: bool,
) -> anyhow::Result<()> {
    let api = ApiClient::from_env()?;
    let manifest_toml = read_provider_manifest(&file)?;
    let resolved_id = match id {
        Some(explicit) => validate_id_segment(&explicit, "provider", "cx provider list")?.to_string(),
        None => infer_provider_id_from_toml(&manifest_toml)?,
    };
    let updated: CustomProviderDetail = api
        .put_json(
            &format!("/v1/console/providers/{resolved_id}"),
            &CustomProviderInput { manifest_toml },
            &format!("update custom provider `{resolved_id}`"),
            Some("updating custom providers requires an unscoped administrator token"),
        )
        .await?;
    if json {
        return print_json(&updated);
    }
    println!(
        "Updated custom provider `{}` ({} v{}).",
        updated.id, updated.name, updated.version
    );
    Ok(())
}

pub async fn cmd_provider_apply(file: PathBuf, json: bool) -> anyhow::Result<()> {
    let api = ApiClient::from_env()?;
    let manifest_toml = read_provider_manifest(&file)?;
    let id = infer_provider_id_from_toml(&manifest_toml)?;

    let existing: Vec<CustomProviderDetail> = api
        .get_json(
            "/v1/console/providers",
            "list custom providers",
            Some("applying custom providers requires an unscoped administrator token"),
        )
        .await?;
    let exists = existing.iter().any(|p| p.id == id);

    let (detail, verb): (CustomProviderDetail, &str) = if exists {
        let updated = api
            .put_json(
                &format!("/v1/console/providers/{id}"),
                &CustomProviderInput { manifest_toml },
                &format!("update custom provider `{id}`"),
                None,
            )
            .await?;
        (updated, "updated")
    } else {
        let created = api
            .post_json(
                "/v1/console/providers",
                &CustomProviderInput { manifest_toml },
                &format!("create custom provider `{id}`"),
                None,
            )
            .await?;
        (created, "created")
    };

    if json {
        return print_json(&detail);
    }
    println!(
        "Applied custom provider `{}` ({} v{}, {verb}).",
        detail.id, detail.name, detail.version
    );
    Ok(())
}

pub async fn cmd_provider_delete(id: String) -> anyhow::Result<()> {
    let id = validate_id_segment(&id, "provider", "cx provider list")?;
    let api = ApiClient::from_env()?;
    api.delete(
        &format!("/v1/console/providers/{id}"),
        &format!("delete custom provider `{id}`"),
        Some("detach the provider from any profiles first if it is currently in use"),
    )
    .await?;
    println!("Deleted custom provider `{id}`.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::console_api::{PlatformDetail, SecretSlotStatus};
    use cx_plugin::{PlatformRoutingOverride, PlatformSpec, SecretBinding, SecretScope};
    use std::collections::BTreeMap;

    fn sample_profile_detail() -> ProfileDetail {
        ProfileDetail {
            name: "dev".into(),
            description: "Dev environment".into(),
            allowed_groups: vec!["eng".into()],
            allowed_users: vec!["alice@example.com".into()],
            deny_hosts: vec!["blocked.example.com".into(), "evil.example.com".into()],
            fallback: DefaultRouteAction::ClientPassthrough,
            can_issue_keys: true,
            revision: "rev-1".into(),
            updated_by: "admin@example.com".into(),
            updated_at: 1_700_000_000,
            created_at: 1_700_000_000,
            platforms: vec![PlatformDetail {
                spec: PlatformSpec {
                    id: "github".into(),
                    provider_id: "github".into(),
                    params: BTreeMap::new(),
                    secrets: BTreeMap::from([(
                        "token".into(),
                        SecretBinding::Db {
                            scope: SecretScope::Shared,
                            name: "dev/github".into(),
                            field: None,
                        },
                    )]),
                    virtual_key_override: None,
                    preset: Some("readonly".into()),
                    rules: vec![],
                    routing: PlatformRoutingOverride::default(),
                    allow_insecure_http: false,
                },
                provider_name: "GitHub".into(),
                provider_icon: Some("github".into()),
                available_inject_hosts: vec!["api.github.com".into()],
                inject_hosts: vec!["api.github.com".into()],
                server_tunnel_hosts: vec![],
                mcp_endpoints: vec![],
                preset_rules: vec![],
                secret_fields: vec!["token".into()],
                secrets: vec![SecretSlotStatus {
                    slot: "token".into(),
                    source: "db".into(),
                    scope: Some(SecretScope::Shared),
                    name: Some("dev/github".into()),
                    field: "token".into(),
                    configured: true,
                    updated_at: Some(1_700_000_000),
                    can_edit: true,
                }],
            }],
            mcp_servers: vec![],
        }
    }

    #[test]
    fn profile_update_preserves_revision_and_platforms_and_diffs_deny_hosts() {
        let detail = sample_profile_detail();
        let opts = ProfileUpdateOpts {
            clear_groups: true,
            fallback: Some(DefaultRouteAction::Deny),
            remove_deny_hosts: vec!["EVIL.EXAMPLE.COM".into()],
            add_deny_hosts: vec!["new-bad.example.com".into(), "blocked.example.com".into()],
            ..Default::default()
        };
        let input = apply_profile_updates(&detail, None, &opts).unwrap();
        assert_eq!(input.revision, "rev-1");
        assert_eq!(input.description, "Dev environment");
        assert!(input.allowed_groups.is_empty());
        assert_eq!(input.allowed_users, vec!["alice@example.com"]);
        assert_eq!(input.fallback, DefaultRouteAction::Deny);
        assert_eq!(
            input.deny_hosts,
            vec!["blocked.example.com", "new-bad.example.com"]
        );
        assert_eq!(input.platforms.len(), 1);
        assert_eq!(input.platforms[0].id, "github");
    }

    #[test]
    fn profile_export_and_reimport_roundtrip() {
        let detail = sample_profile_detail();
        let exported = export_profile_input(&detail);
        let json = serde_json::to_string_pretty(&exported).unwrap();

        let opts = ProfileCreateOpts {
            name: Some("staging".into()),
            description: Some("Staging clone".into()),
            groups: None,
            users: None,
            fallback: None,
            deny_hosts: None,
            from_json: None,
            json: false,
        };
        let built = build_create_profile_input(&opts, Some(&json)).unwrap();
        assert_eq!(built.name, "staging");
        assert_eq!(built.description, "Staging clone");
        assert_eq!(built.allowed_groups, vec!["eng"]);
        assert_eq!(built.platforms.len(), 1);
        assert_eq!(built.platforms[0].id, "github");
    }

    #[test]
    fn profile_update_requires_changes() {
        let detail = sample_profile_detail();
        let err = apply_profile_updates(&detail, None, &ProfileUpdateOpts::default())
            .unwrap_err()
            .to_string();
        assert!(err.contains("no profile updates"), "got: {err}");
    }

    #[test]
    fn infer_provider_id_parses_toml_id() {
        let toml = r#"
id = "acme-api"
name = "Acme"
"#;
        assert_eq!(infer_provider_id_from_toml(toml).unwrap(), "acme-api");
    }
}
