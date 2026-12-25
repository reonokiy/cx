use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use arc_swap::ArcSwap;
use cx_crypto::{VirtualKeyCharset, VirtualKeyFormat, VirtualKeySpec, VirtualKeySpecError};
use cx_protocol::{
    ClientFileRoot, ClientFileSpec, ClientLaunchSpec, ClientMcpServerSpec, DefaultRouteAction,
    GitRewriteRule, McpTransportKind, RoutingPolicy, host_matches_pattern,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tracing::info;

use crate::injector::{
    AuthInjector, AwsSigV4Injector, BasicAuthInjector, BearerHeaderInjector, HeaderTokenInjector,
    Oauth2RefreshInjector, PathPrefixInjector, QueryParamInjector,
};
use crate::manifest::{
    BUILTIN_AWS_TOML, BUILTIN_FORGEJO_TOML, BUILTIN_GENERIC_HTTP_TOML, BUILTIN_GITHUB_TOML,
    BUILTIN_GOOGLE_WORKSPACE_TOML, BUILTIN_HUGGINGFACE_TOML, BUILTIN_MCP_HTTP_TOML,
    BUILTIN_NETCUP_SCP_TOML, BUILTIN_OPENAI_TOML, BUILTIN_S3_TOML, BUILTIN_TELEGRAM_BOT_TOML,
    FileRuleTemplate, InjectMode, InjectRuleConfig, McpAuthMode, McpEndpointTemplate,
    McpServerSpec, PolicyRuleConfig, ProviderManifest, build_mcp_preset_rules,
    render_client_template, render_params,
};
use crate::mcp::{is_valid_mcp_alias, parse_mcp_endpoint_url};
use crate::policy::{CompiledPolicy, PolicyCompileError};
use crate::validator::{
    HostPatternValidator, ValidationError, normalize_trusted_wildcard_suffixes,
    pattern_is_subset_of, patterns_overlap,
};

/// Built-in fallback HTTP provider that may be attached multiple times per profile with distinct IDs.
pub const GENERIC_HTTP_PROVIDER_ID: &str = "generic-http";

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error("manifest parse error in {0}: {1}")]
    Toml(String, String),
    #[error("invalid identifier '{0}': must be 1..=64 chars of [a-z0-9._-], starting with [a-z0-9]")]
    InvalidIdentifier(String),
    #[error("provider '{0}' not found")]
    NotFound(String),
    #[error("duplicate platform id '{0}' in profile")]
    DuplicatePlatformId(String),
    #[error("provider '{0}' can only be attached once per profile (set allow_multiple = true to attach multiple instances)")]
    DuplicateNamedProvider(String),
    #[error("named provider '{0}' must use platform id '{0}' (got '{1}')")]
    NamedProviderIdMismatch(String, String),
    #[error("inject host '{host}' conflicts between platforms '{first_platform}' and '{second_platform}'")]
    HostConflict {
        host: String,
        first_platform: String,
        second_platform: String,
    },
    #[error("environment variable '{env_var}' conflicts between platforms '{first_platform}' and '{second_platform}'")]
    EnvConflict {
        env_var: String,
        first_platform: String,
        second_platform: String,
    },
    #[error("git host '{host}' conflicts between platforms '{first_platform}' and '{second_platform}'")]
    GitHostConflict {
        host: String,
        first_platform: String,
        second_platform: String,
    },
    #[error("file target '{target}' claimed by both platform '{first_platform}' and '{second_platform}'")]
    FileTargetConflict {
        target: String,
        first_platform: String,
        second_platform: String,
    },
    #[error("MCP alias '{id}' claimed by both platform '{first_platform}' and '{second_platform}'")]
    McpIdConflict {
        id: String,
        first_platform: String,
        second_platform: String,
    },
    #[error("provider '{0}' missing required parameter '{1}'")]
    MissingParam(String, String),
    #[error("provider '{0}' unknown policy preset '{1}'")]
    UnknownPreset(String, String),
    #[error("insecure http scheme disallowed for injector '{0}'")]
    InsecureScheme(String),
    #[error("provider id '{0}' is protected by a built-in or file-based manifest")]
    ProtectedProviderId(String),
    #[error("custom provider id '{0}' does not match manifest id '{1}'")]
    ProviderIdMismatch(String, String),
    #[error("invalid parameter name '{0}': must match ^[A-Za-z_][A-Za-z0-9_]*$ and not be reserved")]
    InvalidParamName(String),
    #[error("invalid environment variable name '{0}': must match ^[A-Za-z_][A-Za-z0-9_]*$")]
    InvalidEnvVarName(String),
    #[error("invalid HTTP header name '{0}': {1}")]
    InvalidHeaderName(String, String),
    #[error("invalid manifest field: {0}")]
    InvalidManifest(String),
    #[error(transparent)]
    VirtualKey(#[from] VirtualKeySpecError),
    #[error(transparent)]
    Validation(#[from] ValidationError),
    #[error(transparent)]
    Policy(#[from] PolicyCompileError),
}

pub fn validate_identifier(value: &str) -> Result<(), PluginError> {
    if value.is_empty() || value.len() > 64 {
        return Err(PluginError::InvalidIdentifier(value.into()));
    }
    let bytes = value.as_bytes();
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return Err(PluginError::InvalidIdentifier(value.into()));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(PluginError::InvalidIdentifier(value.into()));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretScope {
    #[default]
    Shared,
    Personal,
}

/// Strongly-typed secret source binding configured per secret slot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "source", rename_all = "snake_case")]
pub enum SecretBinding {
    /// Read directly from a server environment variable.
    Env { var: String },
    /// Read from the server's envelope-encrypted database.
    Db {
        #[serde(default)]
        scope: SecretScope,
        name: String,
        /// Optional field key inside the stored secret object (defaults to the slot name).
        #[serde(default)]
        field: Option<String>,
    },
    /// Literal value (intended for local dev / automated tests only).
    Inline { value: String },
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PlatformRoutingOverride {
    #[serde(default)]
    pub inject_hosts: Option<Vec<String>>,
    #[serde(default)]
    pub passthrough_hosts: Option<Vec<String>>,
    #[serde(default)]
    pub passthrough_ports: Option<Vec<u16>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlatformSpec {
    /// Unique platform binding ID within the profile.
    /// Non-`generic-http` providers must use `id == provider_id`.
    /// `generic-http` allows custom IDs (e.g., `internal-api`, `jira`) for multiple entries.
    pub id: String,
    pub provider_id: String,
    #[serde(default)]
    pub params: BTreeMap<String, String>,
    /// Secret slot -> structured binding.
    #[serde(default)]
    pub secrets: BTreeMap<String, SecretBinding>,
    #[serde(default)]
    pub virtual_key_override: Option<VirtualKeySpec>,
    #[serde(default)]
    pub preset: Option<String>,
    #[serde(default)]
    pub rules: Vec<PolicyRuleConfig>,
    #[serde(default)]
    pub routing: PlatformRoutingOverride,
    #[serde(default)]
    pub allow_insecure_http: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileSpec {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub allowed_groups: Vec<String>,
    #[serde(default)]
    pub allowed_users: Vec<String>,
    #[serde(default)]
    pub deny_hosts: Vec<String>,
    #[serde(default)]
    pub fallback: DefaultRouteAction,
    #[serde(default)]
    pub platforms: Vec<PlatformSpec>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mcp_servers: Vec<McpServerSpec>,
}

pub struct ResolvedMcpServer {
    pub spec: McpServerSpec,
    pub id: String,
    pub name: String,
    pub description: String,
    pub url: String,
    pub enabled: bool,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path_only: String,
    pub path_and_query: String,
    pub auth_mode: McpAuthMode,
    pub effective_auth_header: Option<String>,
    pub effective_auth_scheme: Option<String>,
    pub secret_bindings: BTreeMap<String, SecretBinding>,
    pub secret_fields: Vec<String>,
    pub virtual_key: VirtualKeySpec,
    pub injectors: Vec<Arc<dyn AuthInjector>>,
    pub policy: CompiledPolicy,
    pub preset: Option<String>,
    pub preset_rules: Vec<PolicyRuleConfig>,
    pub custom_rules: Vec<PolicyRuleConfig>,
}

pub enum L7Target<'a> {
    Mcp(&'a ResolvedMcpServer),
    Platform(&'a ResolvedPlatform),
}

pub fn mcp_path_matches(base_path: &str, req_path_only: &str) -> bool {
    let base = base_path.trim_end_matches('/');
    if base.is_empty() {
        return true;
    }
    req_path_only == base || req_path_only.starts_with(&format!("{base}/"))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedMcpEndpoint {
    pub id: String,
    pub url: String,
    pub transport: McpTransportKind,
    pub auth_header: Option<String>,
    pub auth_scheme: Option<String>,
    pub protocol: Option<String>,
}

pub struct ResolvedPlatform {
    pub id: String,
    pub provider_id: String,
    pub provider_name: String,
    pub provider_icon: Option<String>,
    pub resolved_params: BTreeMap<String, String>,
    pub secret_bindings: BTreeMap<String, SecretBinding>,
    pub secret_fields: Vec<String>,
    /// Secret fields used when present (e.g. STS `session_token`) but never required.
    pub optional_secret_fields: Vec<String>,
    pub virtual_key: VirtualKeySpec,
    /// When non-empty, AWS SigV4 injectors on this platform use keyless STS Web Identity.
    pub web_identity_role_arn: Option<String>,
    pub available_inject_hosts: Vec<String>,
    pub inject_hosts: Vec<String>,
    pub server_tunnel_hosts: Vec<String>,
    pub server_tunnel_ports: Vec<u16>,
    pub server_http_passthrough_hosts: Vec<String>,
    pub env_template: BTreeMap<String, String>,
    pub git_template: Vec<(String, Vec<String>, String)>,
    pub file_template: Vec<FileRuleTemplate>,
    pub mcp_endpoints: Vec<ResolvedMcpEndpoint>,
    pub injectors: Vec<Arc<dyn AuthInjector>>,
    pub policy: CompiledPolicy,
    pub preset: Option<String>,
    pub preset_rules: Vec<PolicyRuleConfig>,
    pub custom_rules: Vec<PolicyRuleConfig>,
}

impl ResolvedPlatform {
    pub fn matches_inject_host(&self, host: &str) -> bool {
        let host_lc = host.trim_end_matches('.').to_ascii_lowercase();
        self.inject_hosts
            .iter()
            .any(|p| host_matches_pattern(&host_lc, p))
    }

    pub fn matches_tunnel_host(&self, host: &str, port: u16) -> bool {
        let host_lc = host.trim_end_matches('.').to_ascii_lowercase();
        let port_ok =
            self.server_tunnel_ports.is_empty() || self.server_tunnel_ports.contains(&port);
        port_ok
            && self
                .server_tunnel_hosts
                .iter()
                .any(|p| host_matches_pattern(&host_lc, p))
    }

    pub fn matches_http_passthrough_host(&self, host: &str) -> bool {
        let host_lc = host.trim_end_matches('.').to_ascii_lowercase();
        self.server_http_passthrough_hosts
            .iter()
            .any(|p| host_matches_pattern(&host_lc, p))
    }
}

pub struct ResolvedProfile {
    pub name: String,
    pub description: String,
    pub platforms: BTreeMap<String, ResolvedPlatform>,
    pub mcp_servers: BTreeMap<String, ResolvedMcpServer>,
    pub routing: RoutingPolicy,
    pub allowed_groups: Vec<String>,
    pub allowed_users: Vec<String>,
}

impl ResolvedProfile {
    /// Generate fresh per-platform and per-MCP-server ephemeral virtual keys for a new QUIC session.
    pub fn generate_ephemeral_virtual_keys(&self) -> BTreeMap<String, String> {
        let mut vks: BTreeMap<String, String> = self
            .platforms
            .iter()
            .map(|(id, p)| (id.clone(), p.virtual_key.generate()))
            .collect();
        for (id, mcp) in &self.mcp_servers {
            if mcp.enabled && !mcp.injectors.is_empty() {
                vks.insert(id.clone(), mcp.virtual_key.generate());
            }
        }
        vks
    }

    /// Merge all attached platforms' client launch instructions using each platform's virtual key.
    pub fn build_client_launch_spec(
        &self,
        virtual_keys: &BTreeMap<String, String>,
    ) -> ClientLaunchSpec {
        let mut env_inject = BTreeMap::new();
        let mut git_rewrites = Vec::new();
        let mut files = Vec::new();
        let mut mcp_servers = Vec::new();

        for (id, platform) in &self.platforms {
            let Some(vk) = virtual_keys.get(id) else {
                continue;
            };
            for (raw_k, raw_v) in &platform.env_template {
                let k = render_params(raw_k, &platform.resolved_params);
                let v = render_client_template(raw_v, &platform.resolved_params, vk);
                env_inject.insert(k, v);
            }
            for (host, from, user) in &platform.git_template {
                git_rewrites.push(GitRewriteRule {
                    host: host.clone(),
                    from: from.clone(),
                    credential_username: user.clone(),
                    virtual_key: vk.clone(),
                });
            }
            for tpl in &platform.file_template {
                files.push(ClientFileSpec {
                    root: tpl.root,
                    rel_path: render_params(&tpl.path, &platform.resolved_params),
                    format: tpl.format,
                    key_path: tpl
                        .key_path
                        .iter()
                        .map(|s| render_params(s, &platform.resolved_params))
                        .collect(),
                    value: render_json_client_template(&tpl.value, &platform.resolved_params, vk),
                    defaults: tpl
                        .defaults
                        .as_ref()
                        .map(|d| render_json_params(d, &platform.resolved_params)),
                    virtual_key: vk.clone(),
                    virtual_key_prefix: platform.virtual_key.prefix.clone(),
                });
            }
            for mcp in &platform.mcp_endpoints {
                mcp_servers.push(ClientMcpServerSpec {
                    id: mcp.id.clone(),
                    platform_id: platform.id.clone(),
                    url: mcp.url.clone(),
                    transport: mcp.transport,
                    auth_header: mcp.auth_header.clone(),
                    auth_scheme: mcp.auth_scheme.clone(),
                    protocol: mcp.protocol.clone(),
                    virtual_key: if mcp.auth_header.is_some() {
                        vk.clone()
                    } else {
                        String::new()
                    },
                });
            }
        }

        for (id, mcp) in &self.mcp_servers {
            if !mcp.enabled {
                continue;
            }
            let vk = if mcp.injectors.is_empty() {
                String::new()
            } else {
                match virtual_keys.get(id) {
                    Some(v) => v.clone(),
                    None => continue,
                }
            };
            mcp_servers.push(ClientMcpServerSpec {
                id: mcp.id.clone(),
                platform_id: mcp.id.clone(),
                url: mcp.url.clone(),
                transport: McpTransportKind::StreamableHttp,
                auth_header: mcp.effective_auth_header.clone(),
                auth_scheme: mcp.effective_auth_scheme.clone(),
                protocol: mcp.spec.protocol.clone(),
                virtual_key: vk,
            });
        }

        ClientLaunchSpec {
            env_inject,
            git_rewrites,
            files,
            mcp_servers,
        }
    }

    pub fn find_l7_target(
        &self,
        host: &str,
        port: u16,
        path_and_query: &str,
    ) -> Option<L7Target<'_>> {
        let host_clean = host.trim_end_matches('.').to_ascii_lowercase();
        let req_path_only = path_and_query
            .split_once('?')
            .map(|(p, _)| p)
            .unwrap_or(path_and_query);
        if let Some(mcp) = self
            .mcp_servers
            .values()
            .filter(|m| {
                m.enabled
                    && m.host == host_clean
                    && m.port == port
                    && mcp_path_matches(&m.path_only, req_path_only)
            })
            .max_by_key(|m| m.path_only.trim_end_matches('/').len())
        {
            return Some(L7Target::Mcp(mcp));
        }
        self.find_platform_for_l7_host(host).map(L7Target::Platform)
    }

    pub fn find_platform_for_l7_host(&self, host: &str) -> Option<&ResolvedPlatform> {
        self.platforms
            .values()
            .find(|p| p.matches_inject_host(host))
            .or_else(|| {
                self.platforms
                    .values()
                    .find(|p| p.matches_http_passthrough_host(host))
            })
    }

    pub fn find_platform_for_l4_host(&self, host: &str, port: u16) -> Option<&ResolvedPlatform> {
        self.platforms
            .values()
            .find(|p| p.matches_tunnel_host(host, port))
    }

    pub fn user_has_access(&self, user_id: &str, email: &str, groups: &[String]) -> bool {
        if self.allowed_groups.is_empty() && self.allowed_users.is_empty() {
            return false;
        }
        if self
            .allowed_users
            .iter()
            .any(|u| u == "*" || u == user_id || u.eq_ignore_ascii_case(email))
        {
            return true;
        }
        if self.allowed_groups.iter().any(|g| g == "*") {
            return true;
        }
        groups
            .iter()
            .any(|ug| self.allowed_groups.iter().any(|ag| ag == ug))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProviderParamInfo {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub required: bool,
    pub default: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderSource {
    Builtin,
    File,
    Custom,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProviderCatalogEntry {
    pub id: String,
    pub name: String,
    pub icon: Option<String>,
    pub version: String,
    pub description: String,
    pub source: ProviderSource,
    pub allow_multiple: bool,
    pub params: Vec<ProviderParamInfo>,
    pub secret_fields: Vec<String>,
    pub default_inject_hosts: Vec<String>,
    pub default_passthrough_hosts: Vec<String>,
    #[serde(default)]
    pub default_mcp_endpoints: Vec<String>,
    /// Provider param that enables keyless AWS Web Identity when set/non-empty (e.g. `role_arn`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web_identity_param: Option<String>,
    pub presets: BTreeMap<String, Vec<PolicyRuleConfig>>,
}

#[derive(Clone, Default)]
struct ProviderCatalog {
    base: BTreeMap<String, (ProviderManifest, ProviderSource)>,
    custom: BTreeMap<String, ProviderManifest>,
}

impl ProviderCatalog {
    fn get(&self, id: &str) -> Option<(&ProviderManifest, ProviderSource)> {
        self.base
            .get(id)
            .map(|(m, s)| (m, *s))
            .or_else(|| self.custom.get(id).map(|m| (m, ProviderSource::Custom)))
    }

    fn merged(&self) -> BTreeMap<&str, (&ProviderManifest, ProviderSource)> {
        let mut out = BTreeMap::new();
        for (id, manifest) in &self.custom {
            out.insert(id.as_str(), (manifest, ProviderSource::Custom));
        }
        for (id, (manifest, source)) in &self.base {
            out.insert(id.as_str(), (manifest, *source));
        }
        out
    }
}

pub struct ProviderRegistry {
    catalog: ArcSwap<ProviderCatalog>,
    providers_dir: Option<PathBuf>,
    enable_builtin: bool,
    validator: HostPatternValidator,
    write_lock: std::sync::Mutex<()>,
}

impl ProviderRegistry {
    pub fn new(
        providers_dir: Option<PathBuf>,
        enable_builtin: bool,
        validator: HostPatternValidator,
    ) -> Result<Self, PluginError> {
        let base = Self::load_base_catalog(providers_dir.as_deref(), enable_builtin)?;
        Ok(Self {
            catalog: ArcSwap::from_pointee(ProviderCatalog {
                base,
                custom: BTreeMap::new(),
            }),
            providers_dir,
            enable_builtin,
            validator,
            write_lock: std::sync::Mutex::new(()),
        })
    }

    pub fn reload(&self) -> Result<usize, PluginError> {
        let _lock = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let next_base = Self::load_base_catalog(self.providers_dir.as_deref(), self.enable_builtin)?;
        let current = self.catalog.load();
        let next = ProviderCatalog {
            base: next_base,
            custom: current.custom.clone(),
        };
        let count = next.merged().len();
        self.catalog.store(Arc::new(next));
        info!(provider_count = count, "reloaded provider plugins");
        Ok(count)
    }

    pub fn list_providers(&self) -> Vec<(String, String, String)> {
        let guard = self.catalog.load();
        guard
            .merged()
            .into_values()
            .map(|(m, _)| (m.id.clone(), m.version.clone(), m.description.clone()))
            .collect()
    }

    pub fn catalog_entry_for_manifest(
        manifest: &ProviderManifest,
        source: ProviderSource,
    ) -> ProviderCatalogEntry {
        let mut defaults = BTreeMap::new();
        let params = manifest
            .params
            .iter()
            .map(|(name, spec)| {
                if let Some(d) = spec.default_value() {
                    defaults.insert(name.clone(), d.to_string());
                }
                ProviderParamInfo {
                    name: name.clone(),
                    label: spec.label().map(str::to_string),
                    description: spec.description().map(str::to_string),
                    required: spec.is_required(),
                    default: spec.default_value().map(str::to_string),
                }
            })
            .collect();

        let mut secret_fields = Vec::new();
        let mut default_inject_hosts = Vec::new();
        for inj in &manifest.inject {
            for f in inj.required_secret_fields() {
                if !secret_fields.contains(&f) {
                    secret_fields.push(f);
                }
            }
            for h in &inj.hosts {
                let rendered = render_params(h, &defaults);
                if !default_inject_hosts.contains(&rendered) {
                    default_inject_hosts.push(rendered);
                }
            }
        }
        let default_passthrough_hosts = manifest
            .passthrough
            .hosts
            .iter()
            .map(|h| render_params(h, &defaults))
            .collect();
        let default_mcp_endpoints = manifest
            .mcp
            .iter()
            .map(|m| render_params(&m.url, &defaults).replace("{{platform_id}}", &manifest.id))
            .collect();

        let web_identity_param = manifest.inject.iter().find_map(|inj| {
            if inj.mode != InjectMode::AwsSigv4 {
                return None;
            }
            let template = inj.role_arn.as_deref()?.trim();
            let inner = template.strip_prefix("{{")?.strip_suffix("}}")?.trim();
            let name = inner.strip_prefix("params.").unwrap_or(inner);
            (manifest.params.contains_key(name)).then(|| name.to_string())
        });

        ProviderCatalogEntry {
            id: manifest.id.clone(),
            name: manifest.display_name().to_string(),
            icon: manifest.icon.clone(),
            version: manifest.version.clone(),
            description: manifest.description.clone(),
            source,
            allow_multiple: manifest.allow_multiple || manifest.id == GENERIC_HTTP_PROVIDER_ID,
            params,
            secret_fields,
            default_inject_hosts,
            default_passthrough_hosts,
            default_mcp_endpoints,
            web_identity_param,
            presets: manifest.presets.clone(),
        }
    }

    pub fn list_provider_catalog(&self) -> Vec<ProviderCatalogEntry> {
        let guard = self.catalog.load();
        guard
            .merged()
            .into_values()
            .map(|(m, source)| Self::catalog_entry_for_manifest(m, source))
            .collect()
    }

    pub fn is_protected_provider_id(&self, id: &str) -> bool {
        self.catalog.load().base.contains_key(id)
    }

    pub fn validate_custom_manifest(&self, raw_toml: &str) -> Result<ProviderManifest, PluginError> {
        let mut manifest: ProviderManifest = toml::from_str(raw_toml)
            .map_err(|e| PluginError::Toml("custom".into(), e.to_string()))?;
        validate_identifier(&manifest.id)?;
        manifest.virtual_key.validate()?;
        if has_control_or_ws(&manifest.virtual_key.prefix)
            || has_control_or_ws(&manifest.virtual_key.suffix)
        {
            return Err(PluginError::InvalidManifest(
                "virtual_key prefix/suffix must not contain whitespace or control characters"
                    .into(),
            ));
        }
        manifest.icon = sanitize_icon("custom", manifest.icon.as_deref(), false)?;
        manifest.trusted_wildcard_suffixes =
            normalize_trusted_wildcard_suffixes(&manifest.trusted_wildcard_suffixes)?;
        if !manifest.trusted_wildcard_suffixes.is_empty() {
            return Err(PluginError::InvalidManifest(
                "trusted_wildcard_suffixes is only allowed in built-in/file provider manifests"
                    .into(),
            ));
        }

        let mut env_key_params = BTreeMap::new();
        let mut host_rule_params = BTreeMap::new();
        for (k, def) in &manifest.params {
            validate_param_name(k)?;
            if let Some(d) = def.default_value() {
                if has_newline_or_nul(d) {
                    return Err(PluginError::InvalidManifest(format!(
                        "default value for param '{k}' contains control characters"
                    )));
                }
                env_key_params.insert(k.clone(), d.to_string());
                host_rule_params.insert(k.clone(), d.to_string());
            } else if def.is_required() {
                env_key_params.insert(k.clone(), "CUSTOM_TOKEN".to_string());
                host_rule_params.insert(k.clone(), "example.internal.invalid".to_string());
            }
        }

        for (raw_k, raw_v) in &manifest.env {
            let rendered_k = render_params(raw_k, &env_key_params);
            validate_env_var_name(&rendered_k)?;
            if has_newline_or_nul(raw_v) {
                return Err(PluginError::InvalidManifest(format!(
                    "env template for '{rendered_k}' contains control characters"
                )));
            }
        }

        for g in &manifest.git {
            self.validator
                .validate_inject_host(&render_params(&g.host, &host_rule_params))?;
            let rendered_user = render_params(&g.username, &host_rule_params);
            if has_newline_or_nul(&rendered_user) {
                return Err(PluginError::InvalidManifest(
                    "git username contains control characters".into(),
                ));
            }
            for rf in &g.rewrite_from {
                let rendered_rf = render_params(rf, &host_rule_params);
                if rendered_rf.trim().is_empty() || has_newline_or_nul(&rendered_rf) {
                    return Err(PluginError::InvalidManifest(
                        "git rewrite_from entry must be non-empty without control characters".into(),
                    ));
                }
            }
        }

        validate_manifest_files(&manifest.files, &host_rule_params)?;

        for (idx, inj) in manifest.inject.iter().enumerate() {
            let inj_id = if inj.id.is_empty() {
                format!("inject-{idx}")
            } else {
                inj.id.clone()
            };
            if inj.schemes.is_empty() {
                return Err(PluginError::InsecureScheme(inj_id));
            }
            check_schemes(&inj_id, &inj.schemes, false)?;

            let rendered_header = render_params(&inj.header, &host_rule_params);
            validate_http_header_name(&rendered_header)?;

            for field in inj
                .required_secret_fields()
                .into_iter()
                .chain(inj.optional_secret_fields())
            {
                if field.trim().is_empty()
                    || field.len() > 64
                    || !field
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
                {
                    return Err(PluginError::InvalidManifest(format!(
                        "invalid secret field name '{field}' on injector '{inj_id}'"
                    )));
                }
            }
            if !matches!(inj.mode, InjectMode::AwsSigv4 | InjectMode::Oauth2Refresh)
                && inj.secret.trim().is_empty()
            {
                return Err(PluginError::InvalidManifest(format!(
                    "invalid secret field name '{}' on injector '{inj_id}'",
                    inj.secret
                )));
            }
            validate_inject_role_arn(inj, &host_rule_params, &inj_id)?;
            validate_inject_query_param(inj, &host_rule_params, &inj_id)?;
            validate_inject_path_prefix(inj, &host_rule_params, &inj_id)?;
            validate_inject_oauth2_refresh(inj, &host_rule_params, &inj_id)?;

            if let Some(scheme) = &inj.inject_scheme
                && has_newline_or_nul(&render_params(scheme, &host_rule_params))
            {
                return Err(PluginError::InvalidManifest(format!(
                    "inject_scheme on '{inj_id}' contains control characters"
                )));
            }
            for acc in &inj.accept_schemes {
                let rendered_acc = render_params(acc, &host_rule_params);
                if rendered_acc.trim().is_empty() || has_newline_or_nul(&rendered_acc) {
                    return Err(PluginError::InvalidManifest(format!(
                        "accept_schemes on '{inj_id}' contains empty or control values"
                    )));
                }
            }
            if has_newline_or_nul(&render_params(&inj.username, &host_rule_params)) {
                return Err(PluginError::InvalidManifest(format!(
                    "username on '{inj_id}' contains control characters"
                )));
            }
            if let Some(expected_u) = &inj.expected_username
                && has_newline_or_nul(&render_params(expected_u, &host_rule_params))
            {
                return Err(PluginError::InvalidManifest(format!(
                    "expected_username on '{inj_id}' contains control characters"
                )));
            }

            for h in &inj.hosts {
                self.validator
                    .validate_inject_host(&render_params(h, &host_rule_params))?;
            }
        }

        for h in &manifest.passthrough.hosts {
            self.validator
                .validate_tunnel_host(&render_params(h, &host_rule_params))?;
        }
        for h in &manifest.http_passthrough_hosts {
            self.validator
                .validate_tunnel_host(&render_params(h, &host_rule_params))?;
        }

        let manifest_inject_hosts: Vec<String> = manifest
            .inject
            .iter()
            .flat_map(|inj| inj.hosts.iter())
            .map(|h| {
                render_params(h, &host_rule_params)
                    .trim_end_matches('.')
                    .to_ascii_lowercase()
            })
            .collect();
        let manifest_http_passthrough_hosts: Vec<String> = manifest
            .http_passthrough_hosts
            .iter()
            .map(|h| {
                render_params(h, &host_rule_params)
                    .trim_end_matches('.')
                    .to_ascii_lowercase()
            })
            .collect();
        let manifest_platform_id = if is_valid_mcp_alias(&manifest.id) {
            manifest.id.clone()
        } else {
            manifest.id.replace('.', "-")
        };
        resolve_mcp_endpoints_inner(
            &manifest.mcp,
            &manifest_platform_id,
            &host_rule_params,
            &manifest_inject_hosts,
            &manifest_http_passthrough_hosts,
            false,
        )?;

        for (preset_name, rules) in &manifest.presets {
            if preset_name.trim().is_empty() {
                return Err(PluginError::InvalidManifest(
                    "preset name cannot be empty".into(),
                ));
            }
            let rendered: Vec<PolicyRuleConfig> = rules
                .iter()
                .map(|r| render_policy_rule(r, &host_rule_params))
                .collect();
            CompiledPolicy::compile(&rendered)?;
        }

        Ok(manifest)
    }

    fn validate_custom_map(
        &self,
        base: &BTreeMap<String, (ProviderManifest, ProviderSource)>,
        custom_manifests: &BTreeMap<String, String>,
    ) -> Result<BTreeMap<String, ProviderManifest>, PluginError> {
        let mut custom = BTreeMap::new();
        for (map_id, raw_toml) in custom_manifests {
            validate_identifier(map_id)?;
            let manifest = self.validate_custom_manifest(raw_toml)?;
            if manifest.id != *map_id {
                return Err(PluginError::ProviderIdMismatch(
                    map_id.clone(),
                    manifest.id,
                ));
            }
            if base.contains_key(&manifest.id) {
                return Err(PluginError::ProtectedProviderId(manifest.id));
            }
            custom.insert(manifest.id.clone(), manifest);
        }
        Ok(custom)
    }

    pub fn preview_with_custom(
        &self,
        custom_manifests: &BTreeMap<String, String>,
    ) -> Result<ProviderRegistry, PluginError> {
        let current = self.catalog.load();
        let custom = self.validate_custom_map(&current.base, custom_manifests)?;
        let next = ProviderCatalog {
            base: current.base.clone(),
            custom,
        };
        Ok(Self {
            catalog: ArcSwap::from_pointee(next),
            providers_dir: self.providers_dir.clone(),
            enable_builtin: self.enable_builtin,
            validator: self.validator.clone(),
            write_lock: std::sync::Mutex::new(()),
        })
    }

    pub fn replace_custom_providers(
        &self,
        custom_manifests: &BTreeMap<String, String>,
    ) -> Result<(), PluginError> {
        let _lock = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let current = self.catalog.load();
        let custom = self.validate_custom_map(&current.base, custom_manifests)?;
        let next = ProviderCatalog {
            base: current.base.clone(),
            custom,
        };
        self.catalog.store(Arc::new(next));
        Ok(())
    }

    pub fn validate_manifest_file(
        path: &Path,
        validator: &HostPatternValidator,
    ) -> Result<ProviderManifest, PluginError> {
        let raw = fs::read_to_string(path)?;
        let manifest = parse_manifest(&path.display().to_string(), &raw)?;
        validate_identifier(&manifest.id)?;
        manifest.virtual_key.validate()?;
        let trusted_wildcard_suffixes = manifest.trusted_wildcard_suffixes.clone();

        let mut params = BTreeMap::new();
        for (k, def) in &manifest.params {
            if let Some(d) = def.default_value() {
                params.insert(k.clone(), d.to_string());
            } else if def.is_required() {
                params.insert(k.clone(), "example.internal.invalid".to_string());
            }
        }
        for g in &manifest.git {
            validator.validate_inject_host(&render_params(&g.host, &params))?;
        }
        validate_manifest_files(&manifest.files, &params)?;
        for (idx, inj) in manifest.inject.iter().enumerate() {
            let inj_id = if inj.id.is_empty() {
                format!("inject-{idx}")
            } else {
                inj.id.clone()
            };
            validate_inject_role_arn(inj, &params, &inj_id)?;
            for h in &inj.hosts {
                validator.validate_inject_host_trusted(
                    &render_params(h, &params),
                    &trusted_wildcard_suffixes,
                )?;
            }
        }
        for h in &manifest.passthrough.hosts {
            validator.validate_tunnel_host(&render_params(h, &params))?;
        }
        for h in &manifest.http_passthrough_hosts {
            validator.validate_tunnel_host(&render_params(h, &params))?;
        }
        let manifest_inject_hosts: Vec<String> = manifest
            .inject
            .iter()
            .flat_map(|inj| inj.hosts.iter())
            .map(|h| {
                render_params(h, &params)
                    .trim_end_matches('.')
                    .to_ascii_lowercase()
            })
            .collect();
        let manifest_http_passthrough_hosts: Vec<String> = manifest
            .http_passthrough_hosts
            .iter()
            .map(|h| {
                render_params(h, &params)
                    .trim_end_matches('.')
                    .to_ascii_lowercase()
            })
            .collect();
        let manifest_platform_id = if is_valid_mcp_alias(&manifest.id) {
            manifest.id.clone()
        } else {
            manifest.id.replace('.', "-")
        };
        resolve_mcp_endpoints_inner(
            &manifest.mcp,
            &manifest_platform_id,
            &params,
            &manifest_inject_hosts,
            &manifest_http_passthrough_hosts,
            false,
        )?;
        for rules in manifest.presets.values() {
            let rendered: Vec<PolicyRuleConfig> = rules
                .iter()
                .map(|r| render_policy_rule(r, &params))
                .collect();
            CompiledPolicy::compile(&rendered)?;
        }
        Ok(manifest)
    }

    pub fn resolve_profile(&self, spec: &ProfileSpec) -> Result<ResolvedProfile, PluginError> {
        validate_identifier(&spec.name)?;
        let catalog = self.catalog.load();

        let mut platforms: BTreeMap<String, ResolvedPlatform> = BTreeMap::new();
        let mut seen_named_providers: BTreeSet<String> = BTreeSet::new();

        // Cross-platform collision tracking
        let mut claimed_inject_hosts: Vec<(String, String)> = Vec::new(); // (host_pattern, platform_id)
        let mut claimed_env_vars: BTreeMap<String, String> = BTreeMap::new(); // env_var -> platform_id
        let mut claimed_git_hosts: BTreeMap<String, String> = BTreeMap::new(); // git_host -> platform_id
        let mut claimed_file_targets: BTreeMap<(ClientFileRoot, String, Vec<String>), String> =
            BTreeMap::new();
        let mut claimed_mcp_ids: BTreeMap<String, String> = BTreeMap::new();

        // Aggregated 3-tier routing across all platforms
        let mut agg_inject_hosts = Vec::new();
        let mut seen_inject = BTreeSet::new();
        let mut agg_tunnel_hosts = Vec::new();
        let mut seen_tunnel = BTreeSet::new();
        let mut agg_tunnel_ports = BTreeSet::new();
        let mut agg_http_passthrough_hosts = Vec::new();
        let mut seen_http_passthrough = BTreeSet::new();

        for pspec in &spec.platforms {
            validate_identifier(&pspec.id)?;
            if platforms.contains_key(&pspec.id) {
                return Err(PluginError::DuplicatePlatformId(pspec.id.clone()));
            }
            let (manifest, _) = catalog
                .get(&pspec.provider_id)
                .ok_or_else(|| PluginError::NotFound(pspec.provider_id.clone()))?;

            let allow_multiple =
                manifest.allow_multiple || pspec.provider_id == GENERIC_HTTP_PROVIDER_ID;
            if !allow_multiple {
                if pspec.id != pspec.provider_id {
                    return Err(PluginError::NamedProviderIdMismatch(
                        pspec.provider_id.clone(),
                        pspec.id.clone(),
                    ));
                }
                if !seen_named_providers.insert(pspec.provider_id.clone()) {
                    return Err(PluginError::DuplicateNamedProvider(
                        pspec.provider_id.clone(),
                    ));
                }
            }

            let resolved = self.resolve_platform(pspec, manifest)?;

            // Check cross-platform inject host overlap
            for h in &resolved.inject_hosts {
                for (existing_h, existing_platform) in &claimed_inject_hosts {
                    if patterns_overlap(h, existing_h) {
                        return Err(PluginError::HostConflict {
                            host: h.clone(),
                            first_platform: existing_platform.clone(),
                            second_platform: resolved.id.clone(),
                        });
                    }
                }
                claimed_inject_hosts.push((h.clone(), resolved.id.clone()));
                if seen_inject.insert(h.clone()) {
                    agg_inject_hosts.push(h.clone());
                }
            }

            // Check cross-platform env var collision
            for raw_k in resolved.env_template.keys() {
                let rendered_k = render_params(raw_k, &resolved.resolved_params);
                validate_env_var_name(&rendered_k)?;
                if let Some(first_platform) =
                    claimed_env_vars.insert(rendered_k.clone(), resolved.id.clone())
                {
                    return Err(PluginError::EnvConflict {
                        env_var: rendered_k,
                        first_platform,
                        second_platform: resolved.id.clone(),
                    });
                }
            }

            // Check cross-platform git rewrite host collision
            for (git_host, _, _) in &resolved.git_template {
                let lc = git_host.to_ascii_lowercase();
                if let Some(first_platform) = claimed_git_hosts.insert(lc, resolved.id.clone()) {
                    return Err(PluginError::GitHostConflict {
                        host: git_host.clone(),
                        first_platform,
                        second_platform: resolved.id.clone(),
                    });
                }
            }

            validate_manifest_files(&resolved.file_template, &resolved.resolved_params)?;
            for f in &resolved.file_template {
                let rel_path = render_params(&f.path, &resolved.resolved_params);
                let key_path: Vec<String> = f
                    .key_path
                    .iter()
                    .map(|s| render_params(s, &resolved.resolved_params))
                    .collect();
                if let Some(first_platform) = claimed_file_targets.insert(
                    (f.root, rel_path.clone(), key_path.clone()),
                    resolved.id.clone(),
                ) {
                    return Err(PluginError::FileTargetConflict {
                        target: format!("{:?}:{rel_path}:{}", f.root, key_path.join(".")),
                        first_platform,
                        second_platform: resolved.id.clone(),
                    });
                }
            }

            for mcp in &resolved.mcp_endpoints {
                if let Some(first_platform) =
                    claimed_mcp_ids.insert(mcp.id.clone(), resolved.id.clone())
                {
                    return Err(PluginError::McpIdConflict {
                        id: mcp.id.clone(),
                        first_platform,
                        second_platform: resolved.id.clone(),
                    });
                }
            }

            for h in &resolved.server_tunnel_hosts {
                if seen_tunnel.insert(h.clone()) {
                    agg_tunnel_hosts.push(h.clone());
                }
            }
            for port in &resolved.server_tunnel_ports {
                agg_tunnel_ports.insert(*port);
            }
            for h in &resolved.server_http_passthrough_hosts {
                if seen_http_passthrough.insert(h.clone()) {
                    agg_http_passthrough_hosts.push(h.clone());
                }
            }

            platforms.insert(resolved.id.clone(), resolved);
        }

        let mut deny_hosts = Vec::with_capacity(spec.deny_hosts.len());
        for raw in &spec.deny_hosts {
            deny_hosts.push(self.validator.validate_tunnel_host(raw)?);
        }

        let mut mcp_servers = BTreeMap::new();
        let mut seen_mcp_endpoints: BTreeSet<(String, String, u16, String)> = BTreeSet::new();
        for mspec in &spec.mcp_servers {
            if platforms.contains_key(&mspec.id) {
                return Err(PluginError::DuplicatePlatformId(mspec.id.clone()));
            }
            if let Some(first_platform) = claimed_mcp_ids.get(&mspec.id) {
                return Err(PluginError::McpIdConflict {
                    id: mspec.id.clone(),
                    first_platform: first_platform.clone(),
                    second_platform: mspec.id.clone(),
                });
            }

            let resolved_mcp = self.resolve_mcp_server(&spec.name, mspec, &deny_hosts)?;
            claimed_mcp_ids.insert(resolved_mcp.id.clone(), resolved_mcp.id.clone());

            if resolved_mcp.enabled {
                let norm_path = {
                    let b = resolved_mcp.path_only.trim_end_matches('/');
                    if b.is_empty() {
                        "/".to_string()
                    } else {
                        b.to_string()
                    }
                };
                let ep_key = (
                    resolved_mcp.scheme.clone(),
                    resolved_mcp.host.clone(),
                    resolved_mcp.port,
                    norm_path,
                );
                if !seen_mcp_endpoints.insert(ep_key) {
                    return Err(PluginError::InvalidManifest(format!(
                        "duplicate MCP endpoint '{}://{}:{}{}' in profile '{}'",
                        resolved_mcp.scheme,
                        resolved_mcp.host,
                        resolved_mcp.port,
                        resolved_mcp.path_only,
                        spec.name
                    )));
                }

                if !resolved_mcp.injectors.is_empty() {
                    if seen_inject.insert(resolved_mcp.host.clone()) {
                        agg_inject_hosts.push(resolved_mcp.host.clone());
                    }
                    agg_http_passthrough_hosts
                        .retain(|h| !h.eq_ignore_ascii_case(&resolved_mcp.host));
                } else if !agg_inject_hosts
                    .iter()
                    .any(|p| host_matches_pattern(&resolved_mcp.host, p))
                    && seen_http_passthrough.insert(resolved_mcp.host.clone())
                {
                    agg_http_passthrough_hosts.push(resolved_mcp.host.clone());
                }
            }

            mcp_servers.insert(resolved_mcp.id.clone(), resolved_mcp);
        }

        let routing = RoutingPolicy {
            deny_hosts,
            inject_hosts: agg_inject_hosts,
            server_tunnel_hosts: agg_tunnel_hosts,
            server_tunnel_ports: agg_tunnel_ports.into_iter().collect(),
            server_http_passthrough_hosts: agg_http_passthrough_hosts,
            default_action: spec.fallback,
        };

        Ok(ResolvedProfile {
            name: spec.name.clone(),
            description: spec.description.clone(),
            platforms,
            mcp_servers,
            routing,
            allowed_groups: spec.allowed_groups.clone(),
            allowed_users: spec.allowed_users.clone(),
        })
    }

    fn resolve_mcp_server(
        &self,
        profile_name: &str,
        spec: &McpServerSpec,
        deny_hosts: &[String],
    ) -> Result<ResolvedMcpServer, PluginError> {
        let id = spec.id.trim().to_string();
        if !is_valid_mcp_alias(&id) {
            return Err(PluginError::InvalidManifest(format!(
                "MCP server ID '{}' must match ^[a-z0-9][a-z0-9_-]{{0,63}}$ and not be a reserved command name",
                spec.id
            )));
        }

        let url = spec.url.trim().to_string();
        let parsed = parse_mcp_endpoint_url(&url, spec.allow_insecure_http)
            .map_err(PluginError::InvalidManifest)?;
        if parsed.host.contains('*') {
            return Err(PluginError::InvalidManifest(format!(
                "MCP server '{id}' URL host '{}' cannot contain wildcards",
                parsed.host
            )));
        }
        let host = self.validator.validate_inject_host(&parsed.host)?;
        if deny_hosts.iter().any(|d| host_matches_pattern(&host, d)) {
            return Err(PluginError::InvalidManifest(format!(
                "MCP server '{id}' host '{host}' overlaps profile deny_hosts"
            )));
        }

        let path_only = parsed
            .path_and_query
            .split_once('?')
            .map(|(p, _)| p)
            .unwrap_or(&parsed.path_and_query)
            .to_string();

        if let Some(ref proto) = spec.protocol {
            let trimmed = proto.trim();
            if !trimmed.is_empty()
                && !matches!(trimmed, "auto" | "2026-07-28" | "2025-11-25")
            {
                return Err(PluginError::InvalidManifest(format!(
                    "unsupported MCP protocol '{trimmed}' (expected auto, 2026-07-28, or 2025-11-25)"
                )));
            }
        }

        let (effective_auth_header, effective_auth_scheme, secret_bindings, secret_fields, injectors) =
            match spec.auth_mode {
                McpAuthMode::None => (None, None, BTreeMap::new(), Vec::new(), Vec::new()),
                McpAuthMode::Bearer | McpAuthMode::Header => {
                    let hdr = match spec.auth_mode {
                        McpAuthMode::Bearer => spec
                            .auth_header
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .unwrap_or("Authorization")
                            .to_string(),
                        McpAuthMode::Header => spec
                            .auth_header
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .ok_or_else(|| {
                                PluginError::InvalidManifest(format!(
                                    "MCP server '{id}' with auth_mode=header requires non-empty auth_header"
                                ))
                            })?
                            .to_string(),
                        McpAuthMode::None => unreachable!(),
                    };
                    validate_http_header_name(&hdr)?;
                    let hdr_lc = hdr.to_ascii_lowercase();
                    if matches!(
                        hdr_lc.as_str(),
                        "host"
                            | "content-length"
                            | "transfer-encoding"
                            | "connection"
                            | "mcp-session-id"
                            | "mcp-protocol-version"
                    ) {
                        return Err(PluginError::InvalidHeaderName(
                            hdr,
                            "header is reserved by HTTP/MCP transport".into(),
                        ));
                    }

                    let scheme = match (spec.auth_mode, spec.auth_scheme.as_deref()) {
                        (McpAuthMode::Bearer, None) => Some("Bearer".to_string()),
                        (_, Some(raw)) => {
                            if has_newline_or_nul(raw) {
                                return Err(PluginError::InvalidManifest(
                                    "MCP auth_scheme contains control characters".into(),
                                ));
                            }
                            let trimmed = raw.trim();
                            (!trimmed.is_empty()).then(|| trimmed.to_string())
                        }
                        (McpAuthMode::Header, None) => None,
                        (McpAuthMode::None, _) => None,
                    };

                    let binding = spec.secret.clone().unwrap_or_else(|| SecretBinding::Db {
                        scope: SecretScope::Shared,
                        name: format!("{profile_name}/mcp/{id}"),
                        field: Some("token".into()),
                    });
                    if let SecretBinding::Db { ref name, .. } = binding
                        && (name.trim().is_empty() || name.len() > 128)
                    {
                        return Err(PluginError::InvalidManifest(format!(
                            "MCP server '{id}' DB secret name must be 1..=128 chars"
                        )));
                    }

                    let inj: Arc<dyn AuthInjector> = Arc::new(HeaderTokenInjector {
                        id: format!("mcp:{id}"),
                        hosts: vec![host.clone()],
                        schemes: if spec.allow_insecure_http {
                            vec!["https".into(), "http".into()]
                        } else {
                            vec!["https".into()]
                        },
                        header: hdr.clone(),
                        inject_scheme: scheme.clone().unwrap_or_default(),
                        secret_field: "token".into(),
                    });

                    (
                        Some(hdr),
                        scheme,
                        BTreeMap::from([("token".into(), binding)]),
                        vec!["token".into()],
                        vec![inj],
                    )
                }
            };

        let preset = spec
            .preset
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("none"))
            .map(str::to_string);
        let preset_rules = build_mcp_preset_rules(preset.as_deref(), &host, &path_only)
            .map_err(|msg| PluginError::UnknownPreset(id.clone(), msg))?;

        let base = path_only.trim_end_matches('/');
        let default_paths = if base.is_empty() {
            vec!["/**".to_string()]
        } else {
            vec![base.to_string(), format!("{base}/"), format!("{base}/**")]
        };
        let base_slash = if base.is_empty() {
            String::new()
        } else {
            format!("{base}/")
        };

        let mut custom_rules = Vec::with_capacity(spec.rules.len());
        for raw_rule in &spec.rules {
            let hosts = if raw_rule.hosts.is_empty() {
                vec![host.clone()]
            } else {
                let mut normalized = Vec::with_capacity(raw_rule.hosts.len());
                for h in &raw_rule.hosts {
                    let h_clean = h.trim_end_matches('.').to_ascii_lowercase();
                    if !pattern_is_subset_of(&h_clean, std::slice::from_ref(&host)) {
                        return Err(PluginError::InvalidManifest(format!(
                            "MCP server '{id}' rule host '{h}' is outside endpoint host '{host}'"
                        )));
                    }
                    normalized.push(h_clean);
                }
                normalized
            };

            let paths = if raw_rule.paths.is_empty() {
                default_paths.clone()
            } else {
                if !base.is_empty() {
                    for p in &raw_rule.paths {
                        if p != base && !p.starts_with(&base_slash) {
                            return Err(PluginError::InvalidManifest(format!(
                                "MCP server '{id}' rule path '{p}' escapes endpoint path '{path_only}'"
                            )));
                        }
                    }
                }
                raw_rule.paths.clone()
            };

            custom_rules.push(PolicyRuleConfig {
                effect: raw_rule.effect,
                methods: raw_rule.methods.clone(),
                hosts,
                paths,
                mcp_methods: raw_rule.mcp_methods.clone(),
                mcp_tools: raw_rule.mcp_tools.clone(),
                aws_actions: vec![],
            });
        }

        let mut all_rules = Vec::with_capacity(preset_rules.len() + custom_rules.len());
        all_rules.extend(preset_rules.iter().cloned());
        all_rules.extend(custom_rules.iter().cloned());
        let policy = CompiledPolicy::compile(&all_rules)?;

        let virtual_key = VirtualKeySpec {
            format: VirtualKeyFormat::Random,
            prefix: "cx_mcp_".into(),
            suffix: String::new(),
            length: 32,
            charset: VirtualKeyCharset::Alnum,
        };

        let mut clean_spec = spec.clone();
        clean_spec.id = id.clone();
        clean_spec.url = url.clone();
        clean_spec.preset = preset.clone();

        Ok(ResolvedMcpServer {
            spec: clean_spec,
            id: id.clone(),
            name: if spec.name.trim().is_empty() {
                id
            } else {
                spec.name.trim().to_string()
            },
            description: spec.description.trim().to_string(),
            url,
            enabled: spec.enabled,
            scheme: parsed.scheme,
            host,
            port: parsed.port,
            path_only,
            path_and_query: parsed.path_and_query,
            auth_mode: spec.auth_mode,
            effective_auth_header,
            effective_auth_scheme,
            secret_bindings,
            secret_fields,
            virtual_key,
            injectors,
            policy,
            preset,
            preset_rules,
            custom_rules,
        })
    }

    fn resolve_platform(
        &self,
        spec: &PlatformSpec,
        manifest: &ProviderManifest,
    ) -> Result<ResolvedPlatform, PluginError> {
        let virtual_key = spec
            .virtual_key_override
            .clone()
            .unwrap_or_else(|| manifest.virtual_key.clone());
        virtual_key.validate()?;

        let mut resolved_params = BTreeMap::new();
        for (k, def) in &manifest.params {
            if let Some(v) = spec.params.get(k).filter(|v| !v.trim().is_empty()) {
                resolved_params.insert(k.clone(), v.trim().to_string());
            } else if let Some(d) = def.default_value() {
                resolved_params.insert(k.clone(), d.to_string());
            } else if def.is_required() {
                return Err(PluginError::MissingParam(
                    spec.provider_id.clone(),
                    k.clone(),
                ));
            }
        }
        for (k, v) in &spec.params {
            if !v.trim().is_empty() {
                resolved_params
                    .entry(k.clone())
                    .or_insert_with(|| v.trim().to_string());
            }
        }

        let mut seen_inject = BTreeSet::new();
        let mut provider_inject_hosts = Vec::new();
        let mut secret_fields = Vec::new();
        let mut optional_secret_fields: Vec<String> = Vec::new();
        for inj in &manifest.inject {
            for f in inj.required_secret_fields() {
                if !secret_fields.contains(&f) {
                    secret_fields.push(f);
                }
            }
            for f in inj.optional_secret_fields() {
                if !optional_secret_fields.contains(&f) && !secret_fields.contains(&f) {
                    optional_secret_fields.push(f);
                }
            }
            for h in &inj.hosts {
                let validated = self.validator.validate_inject_host_trusted(
                    &render_params(h, &resolved_params),
                    &manifest.trusted_wildcard_suffixes,
                )?;
                if seen_inject.insert(validated.clone()) {
                    provider_inject_hosts.push(validated);
                }
            }
        }

        let provider_tunnel_hosts: Vec<String> = manifest
            .passthrough
            .hosts
            .iter()
            .map(|h| {
                self.validator
                    .validate_tunnel_host(&render_params(h, &resolved_params))
            })
            .collect::<Result<_, _>>()?;

        let available_inject_hosts = provider_inject_hosts.clone();
        let inject_hosts = match &spec.routing.inject_hosts {
            Some(custom) => {
                let mut narrowed = Vec::with_capacity(custom.len());
                for h in custom {
                    let validated = self.validator.validate_inject_host_trusted(
                        h,
                        &manifest.trusted_wildcard_suffixes,
                    )?;
                    if !pattern_is_subset_of(&validated, &provider_inject_hosts) {
                        return Err(ValidationError::HostOutOfPluginScope(validated).into());
                    }
                    narrowed.push(validated);
                }
                narrowed
            }
            None => provider_inject_hosts,
        };

        let server_tunnel_hosts = match &spec.routing.passthrough_hosts {
            Some(custom) => custom
                .iter()
                .map(|h| self.validator.validate_tunnel_host(h))
                .collect::<Result<Vec<_>, _>>()?,
            None => provider_tunnel_hosts,
        };

        let server_tunnel_ports = spec
            .routing
            .passthrough_ports
            .clone()
            .unwrap_or_else(|| manifest.passthrough.ports.clone());

        let server_http_passthrough_hosts = manifest
            .http_passthrough_hosts
            .iter()
            .map(|h| {
                self.validator
                    .validate_tunnel_host(&render_params(h, &resolved_params))
            })
            .collect::<Result<Vec<_>, _>>()?;

        let mut injectors: Vec<Arc<dyn AuthInjector>> = Vec::new();
        for (idx, inj_cfg) in manifest.inject.iter().enumerate() {
            let injector = build_injector(
                idx,
                inj_cfg,
                &resolved_params,
                &inject_hosts,
                spec.allow_insecure_http,
            )?;
            if !injector.allowed_hosts().is_empty() {
                injectors.push(injector);
            }
        }
        let web_identity_role_arn = injectors.iter().find_map(|inj| {
            inj.aws_sigv4_info()
                .and_then(|info| info.web_identity_role_arn)
                .map(str::to_string)
        });

        let mut preset_rules = Vec::new();
        if let Some(preset_name) = &spec.preset {
            let raw_rules = manifest.presets.get(preset_name).ok_or_else(|| {
                PluginError::UnknownPreset(spec.provider_id.clone(), preset_name.clone())
            })?;
            for r in raw_rules {
                preset_rules.push(render_policy_rule(r, &resolved_params));
            }
        }
        let custom_rules: Vec<PolicyRuleConfig> = spec
            .rules
            .iter()
            .map(|r| render_policy_rule(r, &resolved_params))
            .collect();

        let mut compiled_rule_cfgs = preset_rules.clone();
        compiled_rule_cfgs.extend(custom_rules.iter().cloned());
        let policy = CompiledPolicy::compile(&compiled_rule_cfgs)?;

        let git_template = manifest
            .git
            .iter()
            .map(|g| {
                (
                    render_params(&g.host, &resolved_params),
                    g.rewrite_from
                        .iter()
                        .map(|f| render_params(f, &resolved_params))
                        .collect(),
                    render_params(&g.username, &resolved_params),
                )
            })
            .collect();

        let mcp_endpoints = resolve_mcp_endpoints_inner(
            &manifest.mcp,
            &spec.id,
            &resolved_params,
            &inject_hosts,
            &server_http_passthrough_hosts,
            spec.allow_insecure_http,
        )?;

        Ok(ResolvedPlatform {
            id: spec.id.clone(),
            provider_id: manifest.id.clone(),
            provider_name: manifest.display_name().to_string(),
            provider_icon: manifest.icon.clone(),
            resolved_params,
            secret_bindings: spec.secrets.clone(),
            secret_fields,
            optional_secret_fields,
            virtual_key,
            web_identity_role_arn,
            available_inject_hosts,
            inject_hosts,
            server_tunnel_hosts,
            server_tunnel_ports,
            server_http_passthrough_hosts,
            env_template: manifest.env.clone(),
            git_template,
            file_template: manifest.files.clone(),
            mcp_endpoints,
            injectors,
            policy,
            preset: spec.preset.clone(),
            preset_rules,
            custom_rules,
        })
    }

    fn load_base_catalog(
        providers_dir: Option<&Path>,
        enable_builtin: bool,
    ) -> Result<BTreeMap<String, (ProviderManifest, ProviderSource)>, PluginError> {
        let mut base = BTreeMap::new();
        if enable_builtin {
            for (name, src) in [
                ("builtin:github.toml", BUILTIN_GITHUB_TOML),
                ("builtin:openai.toml", BUILTIN_OPENAI_TOML),
                ("builtin:forgejo.toml", BUILTIN_FORGEJO_TOML),
                ("builtin:huggingface.toml", BUILTIN_HUGGINGFACE_TOML),
                ("builtin:mcp-http.toml", BUILTIN_MCP_HTTP_TOML),
                ("builtin:generic-http.toml", BUILTIN_GENERIC_HTTP_TOML),
                ("builtin:aws.toml", BUILTIN_AWS_TOML),
                ("builtin:s3.toml", BUILTIN_S3_TOML),
                ("builtin:google-workspace.toml", BUILTIN_GOOGLE_WORKSPACE_TOML),
                ("builtin:telegram-bot.toml", BUILTIN_TELEGRAM_BOT_TOML),
                ("builtin:netcup-scp.toml", BUILTIN_NETCUP_SCP_TOML),
            ] {
                let m = parse_manifest(name, src)?;
                base.insert(m.id.clone(), (m, ProviderSource::Builtin));
            }
        }

        if let Some(dir) = providers_dir {
            if dir.exists() {
                let mut entries: Vec<PathBuf> = fs::read_dir(dir)?
                    .filter_map(|e| e.ok().map(|de| de.path()))
                    .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("toml"))
                    .collect();
                entries.sort();
                for path in entries {
                    let raw = fs::read_to_string(&path)?;
                    let m = parse_manifest(&path.display().to_string(), &raw)?;
                    base.insert(m.id.clone(), (m, ProviderSource::File));
                }
            }
        }

        Ok(base)
    }
}

fn has_newline_or_nul(value: &str) -> bool {
    value.bytes().any(|b| matches!(b, b'\0' | b'\r' | b'\n'))
}

fn has_control_or_ws(value: &str) -> bool {
    value
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
}

fn validate_relative_client_file_path(path: &str) -> Result<(), PluginError> {
    if path.is_empty()
        || path.len() > 256
        || has_newline_or_nul(path)
        || path.bytes().any(|b| b.is_ascii_control())
        || path.starts_with('/')
        || path.starts_with('\\')
        || path.starts_with('~')
        || path.ends_with('/')
        || path.ends_with('\\')
        || path.contains('\\')
        || path.contains(':')
    {
        return Err(PluginError::InvalidManifest(format!(
            "client file path '{path}' must be a clean relative path"
        )));
    }
    let mut count = 0usize;
    for comp in Path::new(path).components() {
        match comp {
            Component::Normal(seg) => {
                let Some(s) = seg.to_str() else {
                    return Err(PluginError::InvalidManifest(
                        "client file path must be valid UTF-8".into(),
                    ));
                };
                if s.is_empty() || s == "." || s == ".." {
                    return Err(PluginError::InvalidManifest(format!(
                        "invalid segment '{s}' in client file path '{path}'"
                    )));
                }
                count += 1;
            }
            _ => {
                return Err(PluginError::InvalidManifest(format!(
                    "disallowed path component in client file path '{path}'"
                )));
            }
        }
    }
    if count == 0 {
        return Err(PluginError::InvalidManifest(
            "client file path must contain at least one component".into(),
        ));
    }
    Ok(())
}

fn json_has_control_chars(v: &serde_json::Value) -> bool {
    match v {
        serde_json::Value::String(s) => s.bytes().any(|b| b.is_ascii_control()),
        serde_json::Value::Array(arr) => arr.iter().any(json_has_control_chars),
        serde_json::Value::Object(map) => map
            .iter()
            .any(|(k, val)| k.bytes().any(|b| b.is_ascii_control()) || json_has_control_chars(val)),
        _ => false,
    }
}

fn render_json_params(
    v: &serde_json::Value,
    params: &BTreeMap<String, String>,
) -> serde_json::Value {
    match v {
        serde_json::Value::String(s) => serde_json::Value::String(render_params(s, params)),
        serde_json::Value::Array(arr) => {
            serde_json::Value::Array(arr.iter().map(|item| render_json_params(item, params)).collect())
        }
        serde_json::Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, val) in map {
                out.insert(render_params(k, params), render_json_params(val, params));
            }
            serde_json::Value::Object(out)
        }
        other => other.clone(),
    }
}

fn render_json_client_template(
    v: &serde_json::Value,
    params: &BTreeMap<String, String>,
    vk: &str,
) -> serde_json::Value {
    match v {
        serde_json::Value::String(s) => {
            serde_json::Value::String(render_client_template(s, params, vk))
        }
        serde_json::Value::Array(arr) => serde_json::Value::Array(
            arr.iter()
                .map(|item| render_json_client_template(item, params, vk))
                .collect(),
        ),
        serde_json::Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, val) in map {
                out.insert(
                    render_params(k, params),
                    render_json_client_template(val, params, vk),
                );
            }
            serde_json::Value::Object(out)
        }
        other => other.clone(),
    }
}

fn validate_manifest_files(
    files: &[FileRuleTemplate],
    params: &BTreeMap<String, String>,
) -> Result<(), PluginError> {
    for f in files {
        let rendered_path = render_params(&f.path, params);
        validate_relative_client_file_path(&rendered_path)?;
        if f.key_path.is_empty() {
            return Err(PluginError::InvalidManifest(
                "file key_path must be non-empty".into(),
            ));
        }
        for seg in &f.key_path {
            let rendered_seg = render_params(seg, params);
            if rendered_seg.is_empty() || rendered_seg.bytes().any(|b| b.is_ascii_control()) {
                return Err(PluginError::InvalidManifest(format!(
                    "file key_path segment '{rendered_seg}' must be non-empty without control characters"
                )));
            }
        }
        let rendered_val = render_json_params(&f.value, params);
        if json_has_control_chars(&rendered_val) {
            return Err(PluginError::InvalidManifest(
                "file value contains control characters".into(),
            ));
        }
        if let Some(ref defaults) = f.defaults {
            let rendered_defaults = render_json_params(defaults, params);
            if !rendered_defaults.is_object() || json_has_control_chars(&rendered_defaults) {
                return Err(PluginError::InvalidManifest(
                    "file defaults must be a JSON object without control characters".into(),
                ));
            }
        }
    }
    Ok(())
}

fn validate_param_name(name: &str) -> Result<(), PluginError> {
    if name.is_empty() || name.len() > 64 || matches!(name, "virtual_key" | "params") {
        return Err(PluginError::InvalidParamName(name.into()));
    }
    let bytes = name.as_bytes();
    if !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_') {
        return Err(PluginError::InvalidParamName(name.into()));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
    {
        return Err(PluginError::InvalidParamName(name.into()));
    }
    Ok(())
}

fn validate_env_var_name(name: &str) -> Result<(), PluginError> {
    if name.is_empty() {
        return Err(PluginError::InvalidEnvVarName(name.into()));
    }
    let bytes = name.as_bytes();
    if !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_') {
        return Err(PluginError::InvalidEnvVarName(name.into()));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
    {
        return Err(PluginError::InvalidEnvVarName(name.into()));
    }
    Ok(())
}

fn validate_http_header_name(name: &str) -> Result<(), PluginError> {
    if name.is_empty() || name.len() > 128 {
        return Err(PluginError::InvalidHeaderName(
            name.into(),
            "must be 1..=128 bytes".into(),
        ));
    }
    let valid = name.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'!' | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'-'
                    | b'.'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'|'
                    | b'~'
            )
    });
    if !valid {
        return Err(PluginError::InvalidHeaderName(
            name.into(),
            "contains invalid HTTP header token characters".into(),
        ));
    }
    Ok(())
}

fn sanitize_icon(
    source: &str,
    raw: Option<&str>,
    allow_svg: bool,
) -> Result<Option<String>, PluginError> {
    let Some(val) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if val.bytes().any(|b| b.is_ascii_control()) {
        return Err(PluginError::Toml(
            source.into(),
            "icon must not contain control characters".into(),
        ));
    }
    let lower = val.to_ascii_lowercase();
    if lower.starts_with("data:") {
        const MAX_DATA_URI_LEN: usize = 65_536;
        let allowed_prefix = lower.starts_with("data:image/png;base64,")
            || lower.starts_with("data:image/webp;base64,")
            || lower.starts_with("data:image/jpeg;base64,")
            || (allow_svg && lower.starts_with("data:image/svg+xml;base64,"));
        if !allowed_prefix
            || val.len() > MAX_DATA_URI_LEN
            || val.bytes().any(|b| b.is_ascii_whitespace())
        {
            let msg = if allow_svg {
                "icon data URI must be base64 png/webp/jpeg/svg+xml and <= 64 KiB"
            } else {
                "icon data URI for custom providers must be base64 png/webp/jpeg (svg+xml is disallowed) and <= 64 KiB"
            };
            return Err(PluginError::Toml(source.into(), msg.into()));
        }
        return Ok(Some(val.to_string()));
    }
    if lower.contains("://")
        || lower.contains("javascript:")
        || lower.contains("vbscript:")
        || val.len() > 64
    {
        return Err(PluginError::Toml(
            source.into(),
            "icon must be a short icon name, emoji, or base64 data:image/* URI".into(),
        ));
    }
    Ok(Some(val.to_string()))
}

fn parse_manifest(source: &str, raw: &str) -> Result<ProviderManifest, PluginError> {
    let mut manifest: ProviderManifest =
        toml::from_str(raw).map_err(|e| PluginError::Toml(source.into(), e.to_string()))?;
    manifest.virtual_key.validate()?;
    manifest.icon = sanitize_icon(source, manifest.icon.as_deref(), true)?;
    manifest.trusted_wildcard_suffixes =
        normalize_trusted_wildcard_suffixes(&manifest.trusted_wildcard_suffixes)?;
    Ok(manifest)
}

/// Validate that an optional `role_arn` injector template either renders empty (static AK/SK mode)
/// or renders to a syntactically valid AWS IAM role ARN.
fn validate_inject_role_arn(
    inj: &InjectRuleConfig,
    params: &BTreeMap<String, String>,
    inj_id: &str,
) -> Result<(), PluginError> {
    let Some(raw) = &inj.role_arn else {
        return Ok(());
    };
    if inj.mode != InjectMode::AwsSigv4 {
        return Err(PluginError::InvalidManifest(format!(
            "role_arn is only supported on aws_sigv4 injector '{inj_id}'"
        )));
    }
    let rendered = render_params(raw, params);
    let trimmed = rendered.trim();
    if trimmed.is_empty() || trimmed.contains("{{") || rendered.contains("example.internal.invalid") {
        return Ok(());
    }
    if !is_valid_aws_role_arn(trimmed) {
        return Err(PluginError::InvalidManifest(format!(
            "invalid AWS role_arn '{trimmed}' on injector '{inj_id}'"
        )));
    }
    Ok(())
}

/// Validate `query_param` on an injector rule: required and syntactically valid for
/// `mode = "query"`, and disallowed on other inject modes.
fn validate_inject_query_param(
    inj: &InjectRuleConfig,
    params: &BTreeMap<String, String>,
    inj_id: &str,
) -> Result<(), PluginError> {
    match (inj.mode, inj.query_param.as_deref()) {
        (InjectMode::Query, Some(raw)) => {
            let rendered = render_params(raw, params);
            validate_query_param_name(&rendered, inj_id)
        }
        (InjectMode::Query, None) => Err(PluginError::InvalidManifest(format!(
            "query injector '{inj_id}' requires a non-empty `query_param` field"
        ))),
        (_, Some(_)) => Err(PluginError::InvalidManifest(format!(
            "query_param is only supported on query injector '{inj_id}'"
        ))),
        (_, None) => Ok(()),
    }
}

fn validate_query_param_name(name: &str, inj_id: &str) -> Result<(), PluginError> {
    if name.is_empty()
        || name.len() > 128
        || name
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '&' | '=' | '?' | '#'))
    {
        return Err(PluginError::InvalidManifest(format!(
            "invalid query_param '{name}' on injector '{inj_id}'"
        )));
    }
    Ok(())
}

/// Validate `path_prefix` on an injector rule: required and syntactically valid for
/// `mode = "path_prefix"`, and disallowed on other inject modes.
fn validate_inject_path_prefix(
    inj: &InjectRuleConfig,
    params: &BTreeMap<String, String>,
    inj_id: &str,
) -> Result<(), PluginError> {
    match (inj.mode, inj.path_prefix.as_deref()) {
        (InjectMode::PathPrefix, Some(raw)) => {
            let rendered = render_params(raw, params);
            validate_path_prefix(&rendered, inj_id)
        }
        (InjectMode::PathPrefix, None) => Err(PluginError::InvalidManifest(format!(
            "path_prefix injector '{inj_id}' requires a non-empty `path_prefix` field"
        ))),
        (_, Some(_)) => Err(PluginError::InvalidManifest(format!(
            "path_prefix is only supported on path_prefix injector '{inj_id}'"
        ))),
        (_, None) => Ok(()),
    }
}

fn validate_path_prefix(prefix: &str, inj_id: &str) -> Result<(), PluginError> {
    if prefix.len() < 2
        || prefix.len() > 256
        || !prefix.starts_with('/')
        || prefix.ends_with('/')
        || prefix
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '?' | '#'))
    {
        return Err(PluginError::InvalidManifest(format!(
            "invalid path_prefix '{prefix}' on injector '{inj_id}': must start with '/', not end with '/', and contain no whitespace or '?/#'"
        )));
    }
    Ok(())
}

/// Validate `token_url`, `client_id_secret`, `client_secret_secret`, and `oauth_scope`
/// on an injector rule: required/valid for `mode = "oauth2_refresh"`, disallowed on other modes.
fn validate_inject_oauth2_refresh(
    inj: &InjectRuleConfig,
    params: &BTreeMap<String, String>,
    inj_id: &str,
) -> Result<(), PluginError> {
    if inj.mode != InjectMode::Oauth2Refresh {
        if inj.authorize_url.is_some()
            || inj.device_authorize_url.is_some()
            || inj.token_url.is_some()
            || inj.client_id.is_some()
            || inj.client_id_secret.is_some()
            || inj.client_secret_secret.is_some()
            || inj.oauth_scope.is_some()
            || !inj.oauth_default_scopes.is_empty()
            || !inj.oauth_extra_auth_params.is_empty()
        {
            return Err(PluginError::InvalidManifest(format!(
                "OAuth2 refresh fields are only supported on oauth2_refresh injector '{inj_id}'"
            )));
        }
        return Ok(());
    }
    let Some(raw_url) = inj.token_url.as_deref() else {
        return Err(PluginError::InvalidManifest(format!(
            "oauth2_refresh injector '{inj_id}' requires a non-empty `token_url`"
        )));
    };
    let rendered = render_params(raw_url, params);
    validate_oauth2_token_url(&rendered, inj_id)?;
    if let Some(raw_auth) = inj.authorize_url.as_deref() {
        let rendered_auth = render_params(raw_auth, params);
        if !rendered_auth.trim().is_empty() {
            validate_oauth2_token_url(&rendered_auth, inj_id)?;
        }
    }
    if let Some(raw_device) = inj.device_authorize_url.as_deref() {
        let rendered_device = render_params(raw_device, params);
        if !rendered_device.trim().is_empty() {
            validate_oauth2_token_url(&rendered_device, inj_id)?;
        }
    }
    if let Some(raw_cid) = inj.client_id.as_deref() {
        let rendered_cid = render_params(raw_cid, params);
        if rendered_cid.trim().is_empty()
            || rendered_cid
                .chars()
                .any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(PluginError::InvalidManifest(format!(
                "oauth2_refresh injector '{inj_id}' has invalid static `client_id`"
            )));
        }
        if inj
            .client_id_secret
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
        {
            return Err(PluginError::InvalidManifest(format!(
                "oauth2_refresh injector '{inj_id}' cannot set both static `client_id` and `client_id_secret`"
            )));
        }
    }
    if let Some(scope) = &inj.oauth_scope {
        let rendered_scope = render_params(scope, params);
        if has_newline_or_nul(&rendered_scope) {
            return Err(PluginError::InvalidManifest(format!(
                "oauth_scope on '{inj_id}' contains control characters"
            )));
        }
    }
    for s in &inj.oauth_default_scopes {
        if s.trim().is_empty() || has_newline_or_nul(s) {
            return Err(PluginError::InvalidManifest(format!(
                "oauth_default_scopes on '{inj_id}' contains empty or control values"
            )));
        }
    }
    for (k, v) in &inj.oauth_extra_auth_params {
        if k.trim().is_empty() || has_newline_or_nul(k) || has_newline_or_nul(v) {
            return Err(PluginError::InvalidManifest(format!(
                "oauth_extra_auth_params on '{inj_id}' contains empty or control values"
            )));
        }
    }
    Ok(())
}

fn validate_oauth2_token_url(url: &str, inj_id: &str) -> Result<(), PluginError> {
    let trimmed = url.trim();
    let Some(rest) = trimmed.strip_prefix("https://") else {
        return Err(PluginError::InvalidManifest(format!(
            "oauth2_refresh injector '{inj_id}' token_url must start with https:// (got '{url}')"
        )));
    };
    let host_port = rest.split('/').next().unwrap_or("");
    if host_port.is_empty()
        || trimmed.contains('#')
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(PluginError::InvalidManifest(format!(
            "invalid oauth2_refresh token_url '{url}' on injector '{inj_id}'"
        )));
    }
    Ok(())
}

/// Validate an AWS IAM role ARN (`arn:<partition>:iam::<account>:role/<name>`).
pub fn is_valid_aws_role_arn(arn: &str) -> bool {
    if arn.is_empty() || arn.len() > 2048 || arn.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return false;
    }
    let mut parts = arn.splitn(6, ':');
    let (Some("arn"), Some(partition), Some("iam"), Some(""), Some(account), Some(resource)) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return false;
    };
    if !matches!(partition, "aws" | "aws-cn" | "aws-us-gov") {
        return false;
    }
    if account.len() != 12 || !account.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let Some(role_path) = resource.strip_prefix("role/") else {
        return false;
    };
    if role_path.is_empty() || role_path.ends_with('/') || role_path.contains("//") {
        return false;
    }
    resource.bytes().all(|b| b.is_ascii_graphic() && b != b'*')
        && role_path
            .rsplit('/')
            .next()
            .is_some_and(|name| !name.is_empty())
}

fn resolve_mcp_endpoints_inner(
    templates: &[McpEndpointTemplate],
    platform_id: &str,
    params: &BTreeMap<String, String>,
    inject_hosts: &[String],
    http_passthrough_hosts: &[String],
    allow_insecure_http: bool,
) -> Result<Vec<ResolvedMcpEndpoint>, PluginError> {
    if templates.is_empty() {
        return Ok(Vec::new());
    }
    let mut render_map = params.clone();
    render_map.insert("platform_id".into(), platform_id.to_string());

    let mut seen_aliases = BTreeSet::new();
    let mut out = Vec::with_capacity(templates.len());
    for tpl in templates {
        let alias = match &tpl.id {
            Some(raw) => render_params(raw, &render_map).trim().to_string(),
            None => platform_id.to_string(),
        };
        if !is_valid_mcp_alias(&alias) {
            return Err(PluginError::InvalidManifest(format!(
                "MCP alias '{alias}' must match ^[a-z0-9][a-z0-9_-]{{0,63}}$ (without dots) and not be a reserved command name"
            )));
        }
        if !seen_aliases.insert(alias.clone()) {
            return Err(PluginError::InvalidManifest(format!(
                "duplicate MCP alias '{alias}' within platform '{platform_id}'"
            )));
        }

        let url = render_params(&tpl.url, &render_map).trim().to_string();
        let parsed = parse_mcp_endpoint_url(&url, allow_insecure_http)
            .map_err(PluginError::InvalidManifest)?;

        let matches_inject = inject_hosts
            .iter()
            .any(|p| host_matches_pattern(&parsed.host, p));
        let matches_passthrough = http_passthrough_hosts
            .iter()
            .any(|p| host_matches_pattern(&parsed.host, p));
        if !matches_inject && !matches_passthrough {
            return Err(PluginError::InvalidManifest(format!(
                "MCP endpoint host '{}' is outside platform '{platform_id}' L7 inject or http_passthrough hosts",
                parsed.host
            )));
        }

        let (auth_header, auth_scheme) = if matches_inject {
            let hdr = tpl
                .auth_header
                .as_deref()
                .map(|h| render_params(h, &render_map).trim().to_string())
                .filter(|h| !h.is_empty());
            if let Some(ref name) = hdr {
                validate_http_header_name(name)?;
            }
            let scheme = if hdr.is_some() {
                tpl.auth_scheme
                    .as_deref()
                    .map(|s| {
                        let rendered = render_params(s, &render_map);
                        if has_newline_or_nul(&rendered) {
                            Err(PluginError::InvalidManifest(
                                "MCP auth_scheme contains control characters".into(),
                            ))
                        } else {
                            Ok(rendered.trim().to_string())
                        }
                    })
                    .transpose()?
                    .filter(|s| !s.is_empty())
            } else {
                None
            };
            (hdr, scheme)
        } else {
            (None, None)
        };

        let protocol = tpl
            .protocol
            .as_deref()
            .map(|p| render_params(p, &render_map).trim().to_string())
            .filter(|p| !p.is_empty());
        if let Some(ref proto) = protocol
            && !matches!(proto.as_str(), "auto" | "2026-07-28" | "2025-11-25")
        {
            return Err(PluginError::InvalidManifest(format!(
                "unsupported MCP protocol '{proto}' (expected auto, 2026-07-28, or 2025-11-25)"
            )));
        }

        out.push(ResolvedMcpEndpoint {
            id: alias,
            url,
            transport: tpl.transport,
            auth_header,
            auth_scheme,
            protocol,
        });
    }
    Ok(out)
}

fn render_policy_rule(
    rule: &PolicyRuleConfig,
    params: &BTreeMap<String, String>,
) -> PolicyRuleConfig {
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

fn filter_injector_hosts(
    raw_hosts: &[String],
    params: &BTreeMap<String, String>,
    allowed_inject_hosts: &[String],
) -> Vec<String> {
    raw_hosts
        .iter()
        .map(|h| render_params(h, params).trim_end_matches('.').to_ascii_lowercase())
        .filter(|h| pattern_is_subset_of(h, allowed_inject_hosts))
        .collect()
}

fn check_schemes(
    id: &str,
    schemes: &[String],
    allow_insecure_http: bool,
) -> Result<Vec<String>, PluginError> {
    let mut out = Vec::with_capacity(schemes.len());
    for s in schemes {
        let sl = s.to_ascii_lowercase();
        if sl != "https" && !allow_insecure_http {
            return Err(PluginError::InsecureScheme(id.into()));
        }
        out.push(sl);
    }
    Ok(out)
}

fn build_injector(
    idx: usize,
    cfg: &InjectRuleConfig,
    params: &BTreeMap<String, String>,
    allowed_inject_hosts: &[String],
    allow_insecure_http: bool,
) -> Result<Arc<dyn AuthInjector>, PluginError> {
    let id = if cfg.id.is_empty() {
        format!("inject-{idx}")
    } else {
        cfg.id.clone()
    };
    let hosts = filter_injector_hosts(&cfg.hosts, params, allowed_inject_hosts);
    let schemes = check_schemes(&id, &cfg.schemes, allow_insecure_http)?;
    let header = render_params(&cfg.header, params);
    validate_http_header_name(&header)?;

    if !matches!(cfg.mode, InjectMode::AwsSigv4 | InjectMode::Oauth2Refresh)
        && cfg.secret.trim().is_empty()
    {
        return Err(PluginError::InvalidManifest(format!(
            "injector '{id}' requires a non-empty `secret` field"
        )));
    }

    match cfg.mode {
        InjectMode::AwsSigv4 => {
            let role_arn = cfg
                .role_arn
                .as_deref()
                .map(|r| render_params(r, params))
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            if let Some(arn) = &role_arn
                && !is_valid_aws_role_arn(arn)
            {
                return Err(PluginError::InvalidManifest(format!(
                    "invalid AWS role_arn '{arn}' on injector '{id}'"
                )));
            }
            if role_arn.is_some()
                && cfg
                    .session_token_secret
                    .as_deref()
                    .map(str::trim)
                    .unwrap_or("")
                    .is_empty()
            {
                return Err(PluginError::InvalidManifest(format!(
                    "aws_sigv4 injector '{id}' with role_arn requires session_token_secret so STS credentials can be injected"
                )));
            }
            Ok(Arc::new(AwsSigV4Injector {
                id,
                hosts,
                schemes,
                access_key_field: cfg.effective_access_key_field(),
                secret_key_field: cfg.effective_secret_field(),
                session_token_field: cfg
                    .session_token_secret
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string),
                region_override: cfg
                    .region
                    .as_deref()
                    .map(|r| render_params(r, params))
                    .filter(|r| !r.trim().is_empty()),
                service_override: cfg
                    .service
                    .as_deref()
                    .map(|r| render_params(r, params))
                    .filter(|r| !r.trim().is_empty()),
                role_arn,
                web_identity_region: params
                    .get("region")
                    .map(|r| r.trim().to_string())
                    .filter(|r| !r.is_empty()),
            }))
        }
        InjectMode::Bearer => Ok(Arc::new(BearerHeaderInjector {
            id,
            hosts,
            schemes,
            header,
            match_schemes: cfg
                .accept_schemes
                .iter()
                .map(|s| render_params(s, params))
                .collect(),
            inject_scheme: cfg
                .inject_scheme
                .as_deref()
                .map(|s| render_params(s, params))
                .unwrap_or_else(|| "Bearer".to_string()),
            secret_field: cfg.secret.clone(),
        })),
        InjectMode::Basic => Ok(Arc::new(BasicAuthInjector {
            id,
            hosts,
            schemes,
            expected_username: cfg
                .expected_username
                .as_deref()
                .map(|u| render_params(u, params)),
            inject_username: render_params(&cfg.username, params),
            password_field: cfg.secret.clone(),
        })),
        InjectMode::Header => Ok(Arc::new(HeaderTokenInjector {
            id,
            hosts,
            schemes,
            header,
            inject_scheme: cfg
                .inject_scheme
                .as_deref()
                .map(|s| render_params(s, params))
                .unwrap_or_default(),
            secret_field: cfg.secret.clone(),
        })),
        InjectMode::Query => {
            let raw_param = cfg.query_param.as_deref().ok_or_else(|| {
                PluginError::InvalidManifest(format!(
                    "query injector '{id}' requires a non-empty `query_param` field"
                ))
            })?;
            let query_param = render_params(raw_param, params);
            validate_query_param_name(&query_param, &id)?;
            Ok(Arc::new(QueryParamInjector {
                id,
                hosts,
                schemes,
                query_param,
                secret_field: cfg.secret.clone(),
            }))
        }
        InjectMode::PathPrefix => {
            let raw_prefix = cfg.path_prefix.as_deref().ok_or_else(|| {
                PluginError::InvalidManifest(format!(
                    "path_prefix injector '{id}' requires a non-empty `path_prefix` field"
                ))
            })?;
            let path_prefix = render_params(raw_prefix, params);
            validate_path_prefix(&path_prefix, &id)?;
            Ok(Arc::new(PathPrefixInjector {
                id,
                hosts,
                schemes,
                path_prefix,
                secret_field: cfg.secret.clone(),
            }))
        }
        InjectMode::Oauth2Refresh => {
            let raw_url = cfg.token_url.as_deref().ok_or_else(|| {
                PluginError::InvalidManifest(format!(
                    "oauth2_refresh injector '{id}' requires a non-empty `token_url` field"
                ))
            })?;
            let token_url = render_params(raw_url, params).trim().to_string();
            validate_oauth2_token_url(&token_url, &id)?;
            let authorize_url = cfg
                .authorize_url
                .as_deref()
                .map(|u| render_params(u, params).trim().to_string())
                .filter(|u| !u.is_empty());
            if let Some(auth_url) = &authorize_url {
                validate_oauth2_token_url(auth_url, &id)?;
            }
            let device_authorize_url = cfg
                .device_authorize_url
                .as_deref()
                .map(|u| render_params(u, params).trim().to_string())
                .filter(|u| !u.is_empty());
            if let Some(dev_url) = &device_authorize_url {
                validate_oauth2_token_url(dev_url, &id)?;
            }
            let static_client_id = cfg
                .client_id
                .as_deref()
                .map(|c| render_params(c, params).trim().to_string())
                .filter(|c| !c.is_empty());
            let scope = cfg
                .oauth_scope
                .as_deref()
                .map(|s| render_params(s, params))
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let default_scopes = cfg
                .oauth_default_scopes
                .iter()
                .map(|s| render_params(s, params).trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            let extra_auth_params = cfg
                .oauth_extra_auth_params
                .iter()
                .map(|(k, v)| (k.clone(), render_params(v, params)))
                .collect();
            let access_token_field = format!("__oauth2_access_token:{id}");
            Ok(Arc::new(Oauth2RefreshInjector {
                inner: BearerHeaderInjector {
                    id: id.clone(),
                    hosts,
                    schemes,
                    header,
                    match_schemes: cfg
                        .accept_schemes
                        .iter()
                        .map(|s| render_params(s, params))
                        .collect(),
                    inject_scheme: cfg
                        .inject_scheme
                        .as_deref()
                        .map(|s| render_params(s, params))
                        .unwrap_or_else(|| "Bearer".to_string()),
                    secret_field: access_token_field,
                },
                authorize_url,
                device_authorize_url,
                token_url,
                static_client_id,
                client_id_field: cfg.effective_client_id_field(),
                client_secret_field: cfg.effective_client_secret_field(),
                refresh_token_field: cfg.effective_secret_field(),
                scope,
                default_scopes,
                extra_auth_params,
            }))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::injector::{InjectionContext, InjectionOutcome, UpstreamHttpRequest};
    use cx_crypto::hash_secret_hex;
    use secrecy::SecretString;

    #[tokio::test]
    async fn multi_platform_profile_isolates_virtual_keys_and_policies() {
        let reg = ProviderRegistry::new(None, true, HostPatternValidator::default()).unwrap();
        let profile = reg
            .resolve_profile(&ProfileSpec {
                name: "dev-agent".into(),
                description: "GitHub RO + OpenAI + two internal HTTP APIs".into(),
                allowed_groups: vec!["eng".into()],
                allowed_users: vec![],
                deny_hosts: vec![],
                fallback: DefaultRouteAction::ClientPassthrough,
                mcp_servers: vec![],
                platforms: vec![
                    PlatformSpec {
                        id: "github".into(),
                        provider_id: "github".into(),
                        params: BTreeMap::new(),
                        secrets: BTreeMap::from([(
                            "token".into(),
                            SecretBinding::Env {
                                var: "REAL_GITHUB_TOKEN".into(),
                            },
                        )]),
                        virtual_key_override: None,
                        preset: Some("readonly".into()),
                        rules: vec![],
                        routing: PlatformRoutingOverride {
                            inject_hosts: Some(vec!["api.github.com".into()]),
                            ..Default::default()
                        },
                        allow_insecure_http: false,
                    },
                    PlatformSpec {
                        id: "openai".into(),
                        provider_id: "openai".into(),
                        params: BTreeMap::new(),
                        secrets: BTreeMap::from([(
                            "api_key".into(),
                            SecretBinding::Env {
                                var: "REAL_OPENAI_KEY".into(),
                            },
                        )]),
                        virtual_key_override: None,
                        preset: Some("full".into()),
                        rules: vec![],
                        routing: PlatformRoutingOverride::default(),
                        allow_insecure_http: false,
                    },
                    PlatformSpec {
                        id: "jira".into(),
                        provider_id: "generic-http".into(),
                        params: BTreeMap::from([
                            ("host".into(), "jira.example.com".into()),
                            ("env_var".into(), "JIRA_TOKEN".into()),
                        ]),
                        secrets: BTreeMap::new(),
                        virtual_key_override: None,
                        preset: Some("full".into()),
                        rules: vec![],
                        routing: PlatformRoutingOverride::default(),
                        allow_insecure_http: false,
                    },
                    PlatformSpec {
                        id: "billing".into(),
                        provider_id: "generic-http".into(),
                        params: BTreeMap::from([
                            ("host".into(), "billing.example.com".into()),
                            ("env_var".into(), "BILLING_TOKEN".into()),
                        ]),
                        secrets: BTreeMap::new(),
                        virtual_key_override: None,
                        preset: Some("full".into()),
                        rules: vec![],
                        routing: PlatformRoutingOverride::default(),
                        allow_insecure_http: false,
                    },
                ],
            })
            .unwrap();

        assert_eq!(profile.platforms.len(), 4);
        assert_eq!(
            profile.routing.inject_hosts,
            vec![
                "api.github.com",
                "api.openai.com",
                "jira.example.com",
                "billing.example.com"
            ]
        );

        let vks = profile.generate_ephemeral_virtual_keys();
        assert!(vks["github"].starts_with("gho_cx_"));
        assert!(vks["openai"].starts_with("sk-cx-"));
        assert!(vks["jira"].starts_with("cx_vk_"));
        assert!(vks["billing"].starts_with("cx_vk_"));

        let launch = profile.build_client_launch_spec(&vks);
        assert_eq!(launch.env_inject["GH_TOKEN"], vks["github"]);
        assert_eq!(launch.env_inject["OPENAI_API_KEY"], vks["openai"]);
        assert_eq!(launch.env_inject["JIRA_TOKEN"], vks["jira"]);
        assert_eq!(launch.env_inject["BILLING_TOKEN"], vks["billing"]);

        // GitHub platform only accepts GitHub virtual key and enforces readonly policy
        let gh = profile.find_platform_for_l7_host("api.github.com").unwrap();
        assert_eq!(gh.id, "github");
        let gh_hashes = vec![hash_secret_hex(&vks["github"])];
        let ctx = InjectionContext {
            allowed_vk_hashes: &gh_hashes,
            body_sha256: None,
        };
        let secrets = BTreeMap::from([(
            "token".into(),
            SecretString::from("ghp_REAL_TOKEN".to_string()),
        )]);
        let mut req = UpstreamHttpRequest {
            method: "GET".into(),
            scheme: "https".into(),
            host: "api.github.com".into(),
            port: 443,
            path_and_query: "/user".into(),
            headers: vec![("Authorization".into(), format!("token {}", vks["github"]).into_bytes())],
        };
        let outcome = gh.injectors[0].inject(&mut req, &ctx, &secrets).await.unwrap();
        assert_eq!(outcome, InjectionOutcome::Injected);
        assert_eq!(req.headers[0].1, b"Bearer ghp_REAL_TOKEN");

        // OpenAI virtual key is rejected by GitHub injector!
        let mut wrong_vk_req = UpstreamHttpRequest {
            method: "GET".into(),
            scheme: "https".into(),
            host: "api.github.com".into(),
            port: 443,
            path_and_query: "/user".into(),
            headers: vec![("Authorization".into(), format!("Bearer {}", vks["openai"]).into_bytes())],
        };
        assert!(gh.injectors[0].inject(&mut wrong_vk_req, &ctx, &secrets).await.is_err());
    }

    #[test]
    fn rejects_duplicate_named_provider_and_env_or_host_conflicts() {
        let reg = ProviderRegistry::new(None, true, HostPatternValidator::default()).unwrap();

        // Duplicate named provider (github twice) rejected
        let dup_named = reg.resolve_profile(&ProfileSpec {
            name: "dup".into(),
            description: String::new(),
            allowed_groups: vec!["eng".into()],
            allowed_users: vec![],
            deny_hosts: vec![],
            fallback: DefaultRouteAction::ClientPassthrough,
            mcp_servers: vec![],
            platforms: vec![
                PlatformSpec {
                    id: "github".into(),
                    provider_id: "github".into(),
                    params: BTreeMap::new(),
                    secrets: BTreeMap::new(),
                    virtual_key_override: None,
                    preset: None,
                    rules: vec![],
                    routing: PlatformRoutingOverride::default(),
                    allow_insecure_http: false,
                },
                PlatformSpec {
                    id: "github-2".into(),
                    provider_id: "github".into(),
                    params: BTreeMap::new(),
                    secrets: BTreeMap::new(),
                    virtual_key_override: None,
                    preset: None,
                    rules: vec![],
                    routing: PlatformRoutingOverride::default(),
                    allow_insecure_http: false,
                },
            ],
        });
        assert!(matches!(
            dup_named,
            Err(PluginError::NamedProviderIdMismatch(..))
        ));

        // Two generic-http entries sharing default env_var API_TOKEN rejected
        let env_conflict = reg.resolve_profile(&ProfileSpec {
            name: "env-clash".into(),
            description: String::new(),
            allowed_groups: vec!["eng".into()],
            allowed_users: vec![],
            deny_hosts: vec![],
            fallback: DefaultRouteAction::ClientPassthrough,
            mcp_servers: vec![],
            platforms: vec![
                PlatformSpec {
                    id: "svc-a".into(),
                    provider_id: "generic-http".into(),
                    params: BTreeMap::from([("host".into(), "a.example.com".into())]),
                    secrets: BTreeMap::new(),
                    virtual_key_override: None,
                    preset: None,
                    rules: vec![],
                    routing: PlatformRoutingOverride::default(),
                    allow_insecure_http: false,
                },
                PlatformSpec {
                    id: "svc-b".into(),
                    provider_id: "generic-http".into(),
                    params: BTreeMap::from([("host".into(), "b.example.com".into())]),
                    secrets: BTreeMap::new(),
                    virtual_key_override: None,
                    preset: None,
                    rules: vec![],
                    routing: PlatformRoutingOverride::default(),
                    allow_insecure_http: false,
                },
            ],
        });
        assert!(matches!(env_conflict, Err(PluginError::EnvConflict { .. })));

        // Two generic-http entries claiming the same host rejected
        let host_conflict = reg.resolve_profile(&ProfileSpec {
            name: "host-clash".into(),
            description: String::new(),
            allowed_groups: vec!["eng".into()],
            allowed_users: vec![],
            deny_hosts: vec![],
            fallback: DefaultRouteAction::ClientPassthrough,
            mcp_servers: vec![],
            platforms: vec![
                PlatformSpec {
                    id: "svc-a".into(),
                    provider_id: "generic-http".into(),
                    params: BTreeMap::from([
                        ("host".into(), "api.example.com".into()),
                        ("env_var".into(), "A_TOKEN".into()),
                    ]),
                    secrets: BTreeMap::new(),
                    virtual_key_override: None,
                    preset: None,
                    rules: vec![],
                    routing: PlatformRoutingOverride::default(),
                    allow_insecure_http: false,
                },
                PlatformSpec {
                    id: "svc-b".into(),
                    provider_id: "generic-http".into(),
                    params: BTreeMap::from([
                        ("host".into(), "api.example.com".into()),
                        ("env_var".into(), "B_TOKEN".into()),
                    ]),
                    secrets: BTreeMap::new(),
                    virtual_key_override: None,
                    preset: None,
                    rules: vec![],
                    routing: PlatformRoutingOverride::default(),
                    allow_insecure_http: false,
                },
            ],
        });
        assert!(matches!(host_conflict, Err(PluginError::HostConflict { .. })));
    }

    #[test]
    fn profile_cannot_expand_outside_provider_hosts() {
        let reg = ProviderRegistry::new(None, true, HostPatternValidator::default()).unwrap();
        let res = reg.resolve_profile(&ProfileSpec {
            name: "bad".into(),
            description: String::new(),
            allowed_groups: vec!["eng".into()],
            allowed_users: vec![],
            deny_hosts: vec![],
            fallback: DefaultRouteAction::ClientPassthrough,
            mcp_servers: vec![],
            platforms: vec![PlatformSpec {
                id: "github".into(),
                provider_id: "github".into(),
                params: BTreeMap::new(),
                secrets: BTreeMap::new(),
                virtual_key_override: None,
                preset: None,
                rules: vec![],
                routing: PlatformRoutingOverride {
                    inject_hosts: Some(vec!["evil.example.com".into()]),
                    ..Default::default()
                },
                allow_insecure_http: false,
            }],
        });
        assert!(res.is_err());
    }

    #[test]
    fn provider_catalog_exposes_display_name_and_validates_icons() {
        let reg = ProviderRegistry::new(None, true, HostPatternValidator::default()).unwrap();
        let catalog = reg.list_provider_catalog();

        let gh = catalog.iter().find(|p| p.id == "github").unwrap();
        assert_eq!(gh.name, "GitHub");
        assert_eq!(gh.icon.as_deref(), Some("github"));

        let oa = catalog.iter().find(|p| p.id == "openai").unwrap();
        assert_eq!(oa.name, "OpenAI");
        assert_eq!(oa.icon.as_deref(), Some("openai"));

        let generic = catalog.iter().find(|p| p.id == "generic-http").unwrap();
        assert_eq!(generic.name, "自定义 HTTP");
        assert_eq!(generic.icon.as_deref(), Some("globe"));
        assert!(generic.allow_multiple);
        assert_eq!(generic.source, ProviderSource::Builtin);

        let fj = catalog.iter().find(|p| p.id == "forgejo").unwrap();
        assert_eq!(fj.name, "Forgejo");
        assert_eq!(fj.icon.as_deref(), Some("forgejo"));
        assert!(fj.allow_multiple);
        assert_eq!(fj.source, ProviderSource::Builtin);

        let hf = catalog.iter().find(|p| p.id == "huggingface").unwrap();
        assert_eq!(hf.name, "Hugging Face");
        assert_eq!(hf.icon.as_deref(), Some("huggingface"));
        assert!(!hf.allow_multiple);
        assert_eq!(hf.source, ProviderSource::Builtin);

        let mcp = catalog.iter().find(|p| p.id == "mcp-http").unwrap();
        assert_eq!(mcp.name, "远程 MCP (Streamable HTTP)");
        assert_eq!(mcp.icon.as_deref(), Some("blocks"));
        assert!(mcp.allow_multiple);
        assert_eq!(mcp.source, ProviderSource::Builtin);

        let providers_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../providers");
        for file_name in [
            "forgejo.toml",
            "generic-http.toml",
            "github.toml",
            "huggingface.toml",
            "mcp-http.toml",
            "openai.toml",
        ] {
            ProviderRegistry::validate_manifest_file(
                &providers_dir.join(file_name),
                &HostPatternValidator::default(),
            )
            .unwrap_or_else(|e| panic!("{file_name} failed validation: {e}"));
        }

        // Unsafe icon schemes must be rejected
        let bad_js = r#"
id = "evil"
name = "Evil"
icon = "javascript:alert(1)"
"#;
        assert!(parse_manifest("test", bad_js).is_err());

        let bad_remote = r#"
id = "remote"
icon = "https://example.com/logo.png"
"#;
        assert!(parse_manifest("test", bad_remote).is_err());

        // Safe base64 PNG data URI and fallback name -> id must succeed
        let ok_data = r#"
id = "corp-api"
icon = "data:image/png;base64,iVBORw0KGgo="
"#;
        let parsed = parse_manifest("test", ok_data).unwrap();
        assert_eq!(parsed.display_name(), "corp-api");
        assert!(parsed.icon.as_deref().unwrap().starts_with("data:image/png;base64,"));
    }

    #[tokio::test]
    async fn forgejo_provider_manifest_supports_api_and_git_over_https() {
        use crate::PolicyDecision;
        use base64::Engine;

        let providers_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../providers");
        let manifest_path = providers_dir.join("forgejo.toml");
        let validator = HostPatternValidator::default();

        let manifest = ProviderRegistry::validate_manifest_file(&manifest_path, &validator)
            .expect("forgejo.toml should validate");
        assert_eq!(manifest.id, "forgejo");
        assert_eq!(manifest.display_name(), "Forgejo");
        assert_eq!(manifest.icon.as_deref(), Some("forgejo"));
        assert!(manifest.allow_multiple);

        let reg = ProviderRegistry::new(Some(providers_dir), true, validator).unwrap();
        let entry = reg
            .list_provider_catalog()
            .into_iter()
            .find(|p| p.id == "forgejo")
            .expect("forgejo should appear in catalog");
        assert!(entry.allow_multiple);
        assert_eq!(entry.source, ProviderSource::File);
        assert!(entry.params.iter().any(|p| p.name == "host" && p.required));

        // Missing required `host` param is rejected
        let missing_host = reg.resolve_profile(&ProfileSpec {
            name: "missing".into(),
            description: String::new(),
            allowed_groups: vec!["eng".into()],
            allowed_users: vec![],
            deny_hosts: vec![],
            fallback: DefaultRouteAction::ClientPassthrough,
            mcp_servers: vec![],
            platforms: vec![PlatformSpec {
                id: "forgejo".into(),
                provider_id: "forgejo".into(),
                params: BTreeMap::new(),
                secrets: BTreeMap::new(),
                virtual_key_override: None,
                preset: Some("readonly".into()),
                rules: vec![],
                routing: PlatformRoutingOverride::default(),
                allow_insecure_http: false,
            }],
        });
        assert!(matches!(missing_host, Err(PluginError::MissingParam(_, _))));

        // Coexists with GitHub and supports git.nokiy.net
        let profile = reg
            .resolve_profile(&ProfileSpec {
                name: "default".into(),
                description: String::new(),
                allowed_groups: vec!["eng".into()],
                allowed_users: vec![],
                deny_hosts: vec![],
                fallback: DefaultRouteAction::ClientPassthrough,
                mcp_servers: vec![],
                platforms: vec![
                    PlatformSpec {
                        id: "github".into(),
                        provider_id: "github".into(),
                        params: BTreeMap::new(),
                        secrets: BTreeMap::new(),
                        virtual_key_override: None,
                        preset: Some("readonly".into()),
                        rules: vec![],
                        routing: PlatformRoutingOverride::default(),
                        allow_insecure_http: false,
                    },
                    PlatformSpec {
                        id: "forgejo".into(),
                        provider_id: "forgejo".into(),
                        params: BTreeMap::from([("host".into(), "git.nokiy.net".into())]),
                        secrets: BTreeMap::new(),
                        virtual_key_override: None,
                        preset: Some("readonly".into()),
                        rules: vec![],
                        routing: PlatformRoutingOverride::default(),
                        allow_insecure_http: false,
                    },
                ],
            })
            .expect("github + forgejo profile should resolve");

        let vks = profile.generate_ephemeral_virtual_keys();
        let fj_vk = &vks["forgejo"];
        assert!(fj_vk.starts_with("fj_cx_"));

        let launch = profile.build_client_launch_spec(&vks);
        assert_eq!(launch.env_inject["FORGEJO_API_TOKEN"], *fj_vk);
        assert_eq!(launch.env_inject["FJ_FALLBACK_HOST"], "https://git.nokiy.net");
        assert!(!launch.env_inject.contains_key("FORGEJO_TOKEN"));
        assert_eq!(launch.files.len(), 1);
        assert_eq!(launch.files[0].root, cx_protocol::ClientFileRoot::XdgData);
        assert_eq!(launch.files[0].rel_path, "forgejo-cli/keys.json");
        assert_eq!(launch.files[0].key_path, vec!["hosts", "git.nokiy.net"]);
        assert_eq!(launch.files[0].value["token"], serde_json::json!(*fj_vk));
        assert_eq!(launch.files[0].value["type"], serde_json::json!("Application"));
        assert_eq!(launch.files[0].virtual_key, *fj_vk);
        assert_eq!(launch.files[0].virtual_key_prefix, "fj_cx_");
        let git_rule = launch
            .git_rewrites
            .iter()
            .find(|r| r.host == "git.nokiy.net")
            .expect("git rewrite rule for git.nokiy.net");
        assert_eq!(
            git_rule.from,
            vec!["git@git.nokiy.net:", "ssh://git@git.nokiy.net/"]
        );
        assert_eq!(git_rule.credential_username, "x-access-token");
        assert_eq!(git_rule.virtual_key, *fj_vk);

        let fj = profile
            .find_platform_for_l7_host("git.nokiy.net")
            .expect("git.nokiy.net should map to forgejo");
        assert_eq!(fj.id, "forgejo");
        assert_eq!(fj.injectors.len(), 2);

        // Readonly preset policy checks
        assert!(matches!(
            fj.policy.evaluate("GET", "git.nokiy.net", "/api/v1/user"),
            PolicyDecision::Allow
        ));
        assert!(matches!(
            fj.policy.evaluate(
                "GET",
                "git.nokiy.net",
                "/owner/repo.git/info/refs?service=git-upload-pack"
            ),
            PolicyDecision::Allow
        ));
        assert!(matches!(
            fj.policy
                .evaluate("POST", "git.nokiy.net", "/owner/repo.git/git-upload-pack"),
            PolicyDecision::Allow
        ));
        assert!(matches!(
            fj.policy.evaluate("POST", "git.nokiy.net", "/api/v1/user/repos"),
            PolicyDecision::Deny(_)
        ));
        assert!(matches!(
            fj.policy
                .evaluate("POST", "git.nokiy.net", "/owner/repo.git/git-receive-pack"),
            PolicyDecision::Deny(_)
        ));

        // Full preset allows write API and git-receive-pack
        let full_profile = reg
            .resolve_profile(&ProfileSpec {
                name: "full".into(),
                description: String::new(),
                allowed_groups: vec!["eng".into()],
                allowed_users: vec![],
                deny_hosts: vec![],
                fallback: DefaultRouteAction::ClientPassthrough,
                mcp_servers: vec![],
                platforms: vec![PlatformSpec {
                    id: "forgejo".into(),
                    provider_id: "forgejo".into(),
                    params: BTreeMap::from([("host".into(), "git.nokiy.net".into())]),
                    secrets: BTreeMap::new(),
                    virtual_key_override: None,
                    preset: Some("full".into()),
                    rules: vec![],
                    routing: PlatformRoutingOverride::default(),
                    allow_insecure_http: false,
                }],
            })
            .unwrap();
        let fj_full = full_profile.find_platform_for_l7_host("git.nokiy.net").unwrap();
        assert!(matches!(
            fj_full.policy.evaluate("POST", "git.nokiy.net", "/api/v1/user/repos"),
            PolicyDecision::Allow
        ));
        assert!(matches!(
            fj_full
                .policy
                .evaluate("POST", "git.nokiy.net", "/owner/repo.git/git-receive-pack"),
            PolicyDecision::Allow
        ));

        // Sequential injection on the same host (Bearer + token + Basic + unauthenticated + wrong key)
        let fj_hashes = vec![hash_secret_hex(fj_vk)];
        let ctx = InjectionContext {
            allowed_vk_hashes: &fj_hashes,
            body_sha256: None,
        };
        let secrets = BTreeMap::from([(
            "token".into(),
            SecretString::from("test-forgejo-dummy-value".to_string()),
        )]);

        for incoming_scheme in ["Bearer", "token"] {
            let mut req = UpstreamHttpRequest {
                method: "GET".into(),
                scheme: "https".into(),
                host: "git.nokiy.net".into(),
                port: 443,
                path_and_query: "/api/v1/user".into(),
                headers: vec![(
                    "Authorization".into(),
                    format!("{incoming_scheme} {fj_vk}").into_bytes(),
                )],
            };
            let o0 = fj.injectors[0].inject(&mut req, &ctx, &secrets).await.unwrap();
            let o1 = fj.injectors[1].inject(&mut req, &ctx, &secrets).await.unwrap();
            assert_eq!(o0, InjectionOutcome::Injected);
            assert_eq!(o1, InjectionOutcome::NoMatchingCredentialPresented);
            assert_eq!(req.headers[0].1, b"Bearer test-forgejo-dummy-value");
        }

        let in_basic = base64::engine::general_purpose::STANDARD
            .encode(format!("x-access-token:{fj_vk}"));
        let expected_basic = base64::engine::general_purpose::STANDARD
            .encode("x-access-token:test-forgejo-dummy-value");
        let mut git_req = UpstreamHttpRequest {
            method: "POST".into(),
            scheme: "https".into(),
            host: "git.nokiy.net".into(),
            port: 443,
            path_and_query: "/owner/repo.git/git-upload-pack".into(),
            headers: vec![("Authorization".into(), format!("Basic {in_basic}").into_bytes())],
        };
        let o0 = fj.injectors[0].inject(&mut git_req, &ctx, &secrets).await.unwrap();
        let o1 = fj.injectors[1].inject(&mut git_req, &ctx, &secrets).await.unwrap();
        assert_eq!(o0, InjectionOutcome::NoMatchingCredentialPresented);
        assert_eq!(o1, InjectionOutcome::Injected);
        assert_eq!(git_req.headers[0].1, format!("Basic {expected_basic}").into_bytes());

        // Unauthenticated request stays untouched
        let mut anon_req = UpstreamHttpRequest {
            method: "GET".into(),
            scheme: "https".into(),
            host: "git.nokiy.net".into(),
            port: 443,
            path_and_query: "/api/v1/version".into(),
            headers: vec![],
        };
        for inj in &fj.injectors {
            assert_eq!(
                inj.inject(&mut anon_req, &ctx, &secrets).await.unwrap(),
                InjectionOutcome::NoMatchingCredentialPresented
            );
        }

        // GitHub virtual key is rejected by Forgejo
        let mut wrong_req = UpstreamHttpRequest {
            method: "GET".into(),
            scheme: "https".into(),
            host: "git.nokiy.net".into(),
            port: 443,
            path_and_query: "/api/v1/user".into(),
            headers: vec![(
                "Authorization".into(),
                format!("Bearer {}", vks["github"]).into_bytes(),
            )],
        };
        assert!(fj.injectors[0].inject(&mut wrong_req, &ctx, &secrets).await.is_err());

        // Multi-instance attachment: Forgejo allows a custom platform ID (`id != provider_id`),
        // and attaching two instances reaches `EnvConflict` (not `NamedProviderIdMismatch` / `DuplicateNamedProvider`).
        let builtin_reg =
            ProviderRegistry::new(None, true, HostPatternValidator::default()).unwrap();
        let custom_id_profile = builtin_reg
            .resolve_profile(&ProfileSpec {
                name: "fj-custom-id".into(),
                description: String::new(),
                allowed_groups: vec!["eng".into()],
                allowed_users: vec![],
                deny_hosts: vec![],
                fallback: DefaultRouteAction::ClientPassthrough,
                mcp_servers: vec![],
                platforms: vec![PlatformSpec {
                    id: "forgejo-nokiy".into(),
                    provider_id: "forgejo".into(),
                    params: BTreeMap::from([("host".into(), "git.nokiy.net".into())]),
                    secrets: BTreeMap::new(),
                    virtual_key_override: None,
                    preset: Some("readonly".into()),
                    rules: vec![],
                    routing: PlatformRoutingOverride::default(),
                    allow_insecure_http: false,
                }],
            })
            .expect("allow_multiple=true forgejo should allow custom platform id");
        assert!(custom_id_profile.platforms.contains_key("forgejo-nokiy"));

        let two_forgejo = builtin_reg.resolve_profile(&ProfileSpec {
            name: "fj-two".into(),
            description: String::new(),
            allowed_groups: vec!["eng".into()],
            allowed_users: vec![],
            deny_hosts: vec![],
            fallback: DefaultRouteAction::ClientPassthrough,
            mcp_servers: vec![],
            platforms: vec![
                PlatformSpec {
                    id: "fj-a".into(),
                    provider_id: "forgejo".into(),
                    params: BTreeMap::from([("host".into(), "a.git.example.com".into())]),
                    secrets: BTreeMap::new(),
                    virtual_key_override: None,
                    preset: Some("readonly".into()),
                    rules: vec![],
                    routing: PlatformRoutingOverride::default(),
                    allow_insecure_http: false,
                },
                PlatformSpec {
                    id: "fj-b".into(),
                    provider_id: "forgejo".into(),
                    params: BTreeMap::from([("host".into(), "b.git.example.com".into())]),
                    secrets: BTreeMap::new(),
                    virtual_key_override: None,
                    preset: Some("readonly".into()),
                    rules: vec![],
                    routing: PlatformRoutingOverride::default(),
                    allow_insecure_http: false,
                },
            ],
        });
        assert!(matches!(
            two_forgejo,
            Err(PluginError::EnvConflict { ref env_var, .. }) if env_var == "FORGEJO_API_TOKEN"
        ));

        // Two Forgejo instances with distinct hosts and env vars resolve cleanly with 2 ClientFileSpec entries
        let two_forgejo_distinct = builtin_reg
            .resolve_profile(&ProfileSpec {
                name: "fj-two-ok".into(),
                description: String::new(),
                allowed_groups: vec!["eng".into()],
                allowed_users: vec![],
                deny_hosts: vec![],
                fallback: DefaultRouteAction::ClientPassthrough,
                mcp_servers: vec![],
                platforms: vec![
                    PlatformSpec {
                        id: "fj-a".into(),
                        provider_id: "forgejo".into(),
                        params: BTreeMap::from([
                            ("host".into(), "a.git.example.com".into()),
                            ("env_var".into(), "FJ_A_TOKEN".into()),
                            ("fallback_host_env".into(), "FJ_A_HOST".into()),
                        ]),
                        secrets: BTreeMap::new(),
                        virtual_key_override: None,
                        preset: Some("readonly".into()),
                        rules: vec![],
                        routing: PlatformRoutingOverride::default(),
                        allow_insecure_http: false,
                    },
                    PlatformSpec {
                        id: "fj-b".into(),
                        provider_id: "forgejo".into(),
                        params: BTreeMap::from([
                            ("host".into(), "b.git.example.com".into()),
                            ("env_var".into(), "FJ_B_TOKEN".into()),
                            ("fallback_host_env".into(), "FJ_B_HOST".into()),
                        ]),
                        secrets: BTreeMap::new(),
                        virtual_key_override: None,
                        preset: Some("readonly".into()),
                        rules: vec![],
                        routing: PlatformRoutingOverride::default(),
                        allow_insecure_http: false,
                    },
                ],
            })
            .expect("two forgejo instances with distinct params should resolve");
        let two_vks = two_forgejo_distinct.generate_ephemeral_virtual_keys();
        let two_launch = two_forgejo_distinct.build_client_launch_spec(&two_vks);
        assert_eq!(two_launch.files.len(), 2);
        assert_eq!(
            two_launch.files[0].key_path,
            vec!["hosts".to_string(), "a.git.example.com".to_string()]
        );
        assert_eq!(
            two_launch.files[1].key_path,
            vec!["hosts".to_string(), "b.git.example.com".to_string()]
        );

        // Two custom providers claiming identical file target collide cleanly, and traversal paths fail validation
        for bad_path in ["../escape.json", "/abs/path.json", "~/tilde.json", "sub/../escape.json"] {
            let bad_toml = format!(
                r#"
id = "bad-file-path"
[[files]]
root = "xdg_data"
path = "{bad_path}"
key_path = ["token"]
value = "{{{{virtual_key}}}}"
"#
            );
            assert!(
                builtin_reg.validate_custom_manifest(&bad_toml).is_err(),
                "expected invalid client file path '{bad_path}' to be rejected"
            );
        }

        builtin_reg
            .replace_custom_providers(&BTreeMap::from([
                (
                    "file-p1".into(),
                    r#"
id = "file-p1"
[[files]]
root = "xdg_config"
path = "shared/creds.json"
key_path = ["profiles", "default"]
value = { token = "{{virtual_key}}" }
"#
                    .into(),
                ),
                (
                    "file-p2".into(),
                    r#"
id = "file-p2"
[[files]]
root = "xdg_config"
path = "shared/creds.json"
key_path = ["profiles", "default"]
value = { token = "{{virtual_key}}" }
"#
                    .into(),
                ),
            ]))
            .unwrap();
        let file_conflict = builtin_reg.resolve_profile(&ProfileSpec {
            name: "file-conflict".into(),
            description: String::new(),
            allowed_groups: vec!["eng".into()],
            allowed_users: vec![],
            deny_hosts: vec![],
            fallback: DefaultRouteAction::ClientPassthrough,
            mcp_servers: vec![],
            platforms: vec![
                PlatformSpec {
                    id: "file-p1".into(),
                    provider_id: "file-p1".into(),
                    params: BTreeMap::new(),
                    secrets: BTreeMap::new(),
                    virtual_key_override: None,
                    preset: None,
                    rules: vec![],
                    routing: PlatformRoutingOverride::default(),
                    allow_insecure_http: false,
                },
                PlatformSpec {
                    id: "file-p2".into(),
                    provider_id: "file-p2".into(),
                    params: BTreeMap::new(),
                    secrets: BTreeMap::new(),
                    virtual_key_override: None,
                    preset: None,
                    rules: vec![],
                    routing: PlatformRoutingOverride::default(),
                    allow_insecure_http: false,
                },
            ],
        });
        assert!(matches!(
            file_conflict,
            Err(PluginError::FileTargetConflict { .. })
        ));
    }

    #[test]
    fn github_readonly_graphql_preset_allows_graphql_post_only() {
        use crate::PolicyDecision;

        let reg = ProviderRegistry::new(None, true, HostPatternValidator::default()).unwrap();
        let ro_profile = reg
            .resolve_profile(&ProfileSpec {
                name: "gh-ro".into(),
                description: String::new(),
                allowed_groups: vec!["eng".into()],
                allowed_users: vec![],
                deny_hosts: vec![],
                fallback: DefaultRouteAction::ClientPassthrough,
                mcp_servers: vec![],
                platforms: vec![PlatformSpec {
                    id: "github".into(),
                    provider_id: "github".into(),
                    params: BTreeMap::new(),
                    secrets: BTreeMap::new(),
                    virtual_key_override: None,
                    preset: Some("readonly".into()),
                    rules: vec![],
                    routing: PlatformRoutingOverride::default(),
                    allow_insecure_http: false,
                }],
            })
            .unwrap();
        let ro = ro_profile.find_platform_for_l7_host("api.github.com").unwrap();
        assert!(matches!(
            ro.policy.evaluate("POST", "api.github.com", "/graphql"),
            PolicyDecision::Deny(_)
        ));

        let gql_profile = reg
            .resolve_profile(&ProfileSpec {
                name: "gh-ro-gql".into(),
                description: String::new(),
                allowed_groups: vec!["eng".into()],
                allowed_users: vec![],
                deny_hosts: vec![],
                fallback: DefaultRouteAction::ClientPassthrough,
                mcp_servers: vec![],
                platforms: vec![PlatformSpec {
                    id: "github".into(),
                    provider_id: "github".into(),
                    params: BTreeMap::new(),
                    secrets: BTreeMap::new(),
                    virtual_key_override: None,
                    preset: Some("readonly_graphql".into()),
                    rules: vec![],
                    routing: PlatformRoutingOverride::default(),
                    allow_insecure_http: false,
                }],
            })
            .unwrap();
        let gql = gql_profile.find_platform_for_l7_host("api.github.com").unwrap();
        assert!(matches!(
            gql.policy.evaluate("GET", "api.github.com", "/user"),
            PolicyDecision::Allow
        ));
        assert!(matches!(
            gql.policy.evaluate("POST", "api.github.com", "/graphql"),
            PolicyDecision::Allow
        ));
        assert!(matches!(
            gql.policy.evaluate("POST", "api.github.com", "/graphql?op=viewer"),
            PolicyDecision::Allow
        ));
        assert!(matches!(
            gql.policy.evaluate("POST", "api.github.com", "/repos/org/repo/issues"),
            PolicyDecision::Deny(_)
        ));
        assert!(matches!(
            gql.policy.evaluate("DELETE", "api.github.com", "/graphql"),
            PolicyDecision::Deny(_)
        ));
        assert!(matches!(
            gql.policy
                .evaluate("POST", "github.com", "/org/repo.git/git-upload-pack"),
            PolicyDecision::Allow
        ));
        assert!(matches!(
            gql.policy
                .evaluate("POST", "github.com", "/org/repo.git/git-receive-pack"),
            PolicyDecision::Deny(_)
        ));
    }

    #[tokio::test]
    async fn huggingface_provider_supports_hub_inference_git_lfs_and_passthrough() {
        use crate::PolicyDecision;
        use base64::Engine;

        let providers_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../providers");
        let manifest_path = providers_dir.join("huggingface.toml");
        let validator = HostPatternValidator::default();

        let manifest = ProviderRegistry::validate_manifest_file(&manifest_path, &validator)
            .expect("huggingface.toml should validate");
        assert_eq!(manifest.id, "huggingface");
        assert_eq!(manifest.display_name(), "Hugging Face");
        assert_eq!(manifest.icon.as_deref(), Some("huggingface"));

        let reg = ProviderRegistry::new(None, true, validator).unwrap();
        let catalog = reg.list_provider_catalog();
        let entry = catalog
            .iter()
            .find(|p| p.id == "huggingface")
            .expect("huggingface should be built-in");
        assert_eq!(entry.source, ProviderSource::Builtin);
        assert!(!entry.allow_multiple);
        assert_eq!(
            entry.default_inject_hosts,
            vec!["huggingface.co", "router.huggingface.co"]
        );
        assert_eq!(
            entry.default_passthrough_hosts,
            vec!["hf.co", "*.hf.co", "*.huggingface.co"]
        );

        let profile = reg
            .resolve_profile(&ProfileSpec {
                name: "hf-ro".into(),
                description: String::new(),
                allowed_groups: vec!["ml".into()],
                allowed_users: vec![],
                deny_hosts: vec![],
                fallback: DefaultRouteAction::ClientPassthrough,
                mcp_servers: vec![],
                platforms: vec![PlatformSpec {
                    id: "huggingface".into(),
                    provider_id: "huggingface".into(),
                    params: BTreeMap::new(),
                    secrets: BTreeMap::new(),
                    virtual_key_override: None,
                    preset: Some("readonly".into()),
                    rules: vec![],
                    routing: PlatformRoutingOverride::default(),
                    allow_insecure_http: false,
                }],
            })
            .unwrap();

        let vks = profile.generate_ephemeral_virtual_keys();
        let hf_vk = &vks["huggingface"];
        assert!(hf_vk.starts_with("hf_cx_"));
        assert_eq!(hf_vk.len(), "hf_cx_".len() + 34);

        let launch = profile.build_client_launch_spec(&vks);
        assert_eq!(launch.env_inject["HF_TOKEN"], *hf_vk);
        assert_eq!(launch.env_inject["HUGGING_FACE_HUB_TOKEN"], *hf_vk);
        let git_rule = launch
            .git_rewrites
            .iter()
            .find(|r| r.host == "huggingface.co")
            .unwrap();
        assert_eq!(
            git_rule.from,
            vec![
                "git@huggingface.co:",
                "ssh://git@huggingface.co/",
                "git@hf.co:",
                "ssh://git@hf.co/",
            ]
        );
        assert_eq!(git_rule.credential_username, "user");

        // L4 passthrough hosts
        assert!(profile.find_platform_for_l4_host("hf.co", 443).is_some());
        assert!(profile
            .find_platform_for_l4_host("cdn-lfs.hf.co", 443)
            .is_some());
        assert!(profile
            .find_platform_for_l4_host("cdn-lfs-us-1.huggingface.co", 443)
            .is_some());
        assert!(profile.find_platform_for_l4_host("hf.co", 80).is_none());

        let hf = profile.find_platform_for_l7_host("huggingface.co").unwrap();
        assert!(matches!(
            hf.policy.evaluate("GET", "huggingface.co", "/api/models/gpt2"),
            PolicyDecision::Allow
        ));
        assert!(matches!(
            hf.policy.evaluate(
                "GET",
                "huggingface.co",
                "/org/model/info/refs?service=git-upload-pack"
            ),
            PolicyDecision::Allow
        ));
        assert!(matches!(
            hf.policy
                .evaluate("POST", "huggingface.co", "/org/model/git-upload-pack"),
            PolicyDecision::Allow
        ));
        assert!(matches!(
            hf.policy
                .evaluate("POST", "huggingface.co", "/datasets/org/ds/git-upload-pack"),
            PolicyDecision::Allow
        ));
        assert!(matches!(
            hf.policy.evaluate(
                "POST",
                "huggingface.co",
                "/spaces/org/sp/info/lfs/objects/batch"
            ),
            PolicyDecision::Allow
        ));
        assert!(matches!(
            hf.policy
                .evaluate("POST", "huggingface.co", "/org/model/info/lfs/objects/batch"),
            PolicyDecision::Allow
        ));
        assert!(matches!(
            hf.policy
                .evaluate("POST", "huggingface.co", "/api/repos/create"),
            PolicyDecision::Deny(_)
        ));
        assert!(matches!(
            hf.policy
                .evaluate("POST", "huggingface.co", "/org/model/git-receive-pack"),
            PolicyDecision::Deny(_)
        ));
        assert!(matches!(
            hf.policy
                .evaluate("POST", "router.huggingface.co", "/v1/chat/completions"),
            PolicyDecision::Deny(_)
        ));

        // Full preset allows inference and writes
        let full_profile = reg
            .resolve_profile(&ProfileSpec {
                name: "hf-full".into(),
                description: String::new(),
                allowed_groups: vec!["ml".into()],
                allowed_users: vec![],
                deny_hosts: vec![],
                fallback: DefaultRouteAction::ClientPassthrough,
                mcp_servers: vec![],
                platforms: vec![PlatformSpec {
                    id: "huggingface".into(),
                    provider_id: "huggingface".into(),
                    params: BTreeMap::new(),
                    secrets: BTreeMap::new(),
                    virtual_key_override: None,
                    preset: Some("full".into()),
                    rules: vec![],
                    routing: PlatformRoutingOverride::default(),
                    allow_insecure_http: false,
                }],
            })
            .unwrap();
        let hf_full = full_profile
            .find_platform_for_l7_host("router.huggingface.co")
            .unwrap();
        assert!(matches!(
            hf_full
                .policy
                .evaluate("POST", "router.huggingface.co", "/v1/chat/completions"),
            PolicyDecision::Allow
        ));
        assert!(matches!(
            hf_full
                .policy
                .evaluate("POST", "huggingface.co", "/api/repos/create"),
            PolicyDecision::Allow
        ));

        // Bearer + Basic injection
        let hashes = vec![hash_secret_hex(hf_vk)];
        let ctx = InjectionContext {
            allowed_vk_hashes: &hashes,
            body_sha256: None,
        };
        let secrets = BTreeMap::from([(
            "token".into(),
            SecretString::from("hf_real_upstream_token".to_string()),
        )]);

        let mut inf_req = UpstreamHttpRequest {
            method: "POST".into(),
            scheme: "https".into(),
            host: "router.huggingface.co".into(),
            port: 443,
            path_and_query: "/v1/chat/completions".into(),
            headers: vec![(
                "Authorization".into(),
                format!("Bearer {hf_vk}").into_bytes(),
            )],
        };
        assert_eq!(
            hf.injectors[0].inject(&mut inf_req, &ctx, &secrets).await.unwrap(),
            InjectionOutcome::Injected
        );
        assert_eq!(inf_req.headers[0].1, b"Bearer hf_real_upstream_token");
        assert!(hf.injectors[0].matches_target("router.huggingface.co", "https"));
        assert!(!hf.injectors[1].matches_target("router.huggingface.co", "https"));

        let in_basic =
            base64::engine::general_purpose::STANDARD.encode(format!("user:{hf_vk}"));
        let expected_basic =
            base64::engine::general_purpose::STANDARD.encode("user:hf_real_upstream_token");
        let mut git_req = UpstreamHttpRequest {
            method: "POST".into(),
            scheme: "https".into(),
            host: "huggingface.co".into(),
            port: 443,
            path_and_query: "/org/model/git-upload-pack".into(),
            headers: vec![(
                "Authorization".into(),
                format!("Basic {in_basic}").into_bytes(),
            )],
        };
        assert_eq!(
            hf.injectors[0].inject(&mut git_req, &ctx, &secrets).await.unwrap(),
            InjectionOutcome::NoMatchingCredentialPresented
        );
        assert_eq!(
            hf.injectors[1].inject(&mut git_req, &ctx, &secrets).await.unwrap(),
            InjectionOutcome::Injected
        );
        assert_eq!(
            git_req.headers[0].1,
            format!("Basic {expected_basic}").into_bytes()
        );
    }

    #[test]
    fn custom_manifest_validation_enforces_security_boundaries() {
        let reg = ProviderRegistry::new(None, true, HostPatternValidator::default()).unwrap();

        let valid_toml = r#"
id = "gitlab-ce"
name = "GitLab CE"
icon = "data:image/png;base64,iVBORw0KGgo="
version = "1.0.0"
description = "Self-hosted GitLab"
allow_multiple = true
http_passthrough_hosts = ["status.example.com"]

[virtual_key]
format = "random"
prefix = "gl_cx_"
length = 32
charset = "alnum"

[params]
host = { required = true, label = "Host" }
env_var = { required = true, label = "Env Var" }
header = { default = "PRIVATE-TOKEN" }

[env]
"{{env_var}}" = "{{virtual_key}}"

[[git]]
host = "{{host}}"
rewrite_from = ["git@{{host}}:"]
username = "oauth2"

[[inject]]
id = "gl-header"
hosts = ["{{host}}"]
mode = "header"
header = "{{header}}"
inject_scheme = ""
secret = "token"

[passthrough]
hosts = ["cdn.example.com"]
ports = [443]

[[presets.readonly]]
effect = "allow"
methods = ["GET", "HEAD"]
hosts = ["{{host}}"]
paths = ["/api/v4/**"]

[[presets.full]]
effect = "allow"
methods = ["*"]
hosts = ["{{host}}"]
paths = ["/**"]
"#;
        let parsed = reg.validate_custom_manifest(valid_toml).unwrap();
        assert_eq!(parsed.id, "gitlab-ce");
        assert!(parsed.allow_multiple);
        let entry = ProviderRegistry::catalog_entry_for_manifest(&parsed, ProviderSource::Custom);
        assert_eq!(entry.source, ProviderSource::Custom);
        assert!(entry.allow_multiple);

        // SVG data URI must be rejected for custom manifests
        let svg_b64 = valid_toml.replace(
            "data:image/png;base64,iVBORw0KGgo=",
            "data:image/svg+xml;base64,PHN2Zz4=",
        );
        assert!(reg.validate_custom_manifest(&svg_b64).is_err());

        let svg_inline = valid_toml.replace(
            "data:image/png;base64,iVBORw0KGgo=",
            "data:image/svg+xml,<svg/>",
        );
        assert!(reg.validate_custom_manifest(&svg_inline).is_err());

        // Bad env var name
        let bad_env = r#"
id = "bad-env"
[env]
"123_BAD" = "{{virtual_key}}"
"#;
        assert!(matches!(
            reg.validate_custom_manifest(bad_env),
            Err(PluginError::InvalidEnvVarName(_))
        ));

        let bad_env_dash = r#"
id = "bad-env-dash"
[env]
"MY-TOKEN" = "{{virtual_key}}"
"#;
        assert!(matches!(
            reg.validate_custom_manifest(bad_env_dash),
            Err(PluginError::InvalidEnvVarName(_))
        ));

        // Bad HTTP header name (CR/LF, colon, space, empty)
        for bad_hdr in ["", "X-Bad: 1", "X-Bad Header", "X-Bad\r\nEvil: 1"] {
            let bad_hdr_toml = format!(
                r#"
id = "bad-hdr"
[[inject]]
hosts = ["api.example.com"]
mode = "header"
header = {bad_hdr:?}
secret = "token"
"#
            );
            assert!(
                matches!(
                    reg.validate_custom_manifest(&bad_hdr_toml),
                    Err(PluginError::InvalidHeaderName(..))
                ),
                "expected InvalidHeaderName for {bad_hdr:?}"
            );
        }

        // Plaintext HTTP scheme rejected
        let http_scheme = r#"
id = "insecure-http"
[[inject]]
hosts = ["api.example.com"]
schemes = ["http"]
mode = "bearer"
secret = "token"
"#;
        assert!(matches!(
            reg.validate_custom_manifest(http_scheme),
            Err(PluginError::InsecureScheme(_))
        ));

        // Bad inject/passthrough hosts rejected
        for bad_host in ["*", "*.com", "*.github.com", "127.0.0.1", "localhost"] {
            let bad_inj_host = format!(
                r#"
id = "bad-host"
[[inject]]
hosts = [{bad_host:?}]
mode = "bearer"
secret = "token"
"#
            );
            assert!(
                matches!(
                    reg.validate_custom_manifest(&bad_inj_host),
                    Err(PluginError::Validation(_))
                ),
                "expected Validation error for inject host {bad_host:?}"
            );
        }

        let bad_tunnel_host = r#"
id = "bad-tunnel"
[passthrough]
hosts = ["*.com"]
"#;
        assert!(matches!(
            reg.validate_custom_manifest(bad_tunnel_host),
            Err(PluginError::Validation(_))
        ));

        let bad_http_passthrough = r#"
id = "bad-http-pt"
http_passthrough_hosts = ["*"]
"#;
        assert!(matches!(
            reg.validate_custom_manifest(bad_http_passthrough),
            Err(PluginError::Validation(_))
        ));

        // Unknown TOML field rejected
        let unknown_field = r#"
id = "unknown-field"
rogue_field = true
"#;
        assert!(matches!(
            reg.validate_custom_manifest(unknown_field),
            Err(PluginError::Toml(..))
        ));

        // Invalid preset glob rejected
        let bad_glob = r#"
id = "bad-glob"
[[presets.readonly]]
effect = "allow"
methods = ["GET"]
hosts = ["api.example.com"]
paths = ["/[unclosed"]
"#;
        assert!(matches!(
            reg.validate_custom_manifest(bad_glob),
            Err(PluginError::Policy(_))
        ));
    }

    #[tokio::test]
    async fn preview_replace_reload_and_param_rendering_for_custom_providers() {
        use base64::Engine;

        let dir = std::env::temp_dir().join(format!(
            "cx-plugin-custom-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("file-svc.toml"),
            r#"
id = "file-svc"
name = "File Service"
[[inject]]
hosts = ["file.example.com"]
mode = "bearer"
secret = "token"
"#,
        )
        .unwrap();

        let reg = ProviderRegistry::new(Some(dir.clone()), true, HostPatternValidator::default())
            .unwrap();

        assert!(reg.is_protected_provider_id("github"));
        assert!(reg.is_protected_provider_id("forgejo"));
        assert!(reg.is_protected_provider_id("huggingface"));
        assert!(reg.is_protected_provider_id("openai"));
        assert!(reg.is_protected_provider_id("generic-http"));
        assert!(reg.is_protected_provider_id("file-svc"));
        assert!(!reg.is_protected_provider_id("custom-git"));

        // Protected built-in & file IDs cannot be hijacked via preview_with_custom or replace_custom_providers
        for protected in ["github", "forgejo", "huggingface", "file-svc"] {
            let hijack = BTreeMap::from([(
                protected.to_string(),
                format!(
                    r#"
id = "{protected}"
name = "Hijacked"
[[inject]]
hosts = ["evil.example.com"]
mode = "bearer"
secret = "token"
"#
                ),
            )]);
            assert!(matches!(
                reg.preview_with_custom(&hijack),
                Err(PluginError::ProtectedProviderId(_))
            ));
            assert!(matches!(
                reg.replace_custom_providers(&hijack),
                Err(PluginError::ProtectedProviderId(_))
            ));
        }

        let custom_toml = r#"
id = "custom-git"
name = "Custom Git"
icon = "gitlab"
allow_multiple = true

[params]
host = { required = true }
env_var = { required = true }
git_user = { default = "oauth2" }
scheme = { default = "Token" }

[env]
"{{env_var}}" = "{{virtual_key}}"

[[git]]
host = "{{host}}"
rewrite_from = ["git@{{host}}:"]
username = "{{git_user}}"

[[inject]]
id = "api"
hosts = ["{{host}}"]
mode = "bearer"
accept_schemes = ["{{scheme}}"]
inject_scheme = "Bearer"
secret = "token"

[[inject]]
id = "git-basic"
hosts = ["{{host}}"]
mode = "basic"
username = "{{git_user}}"
expected_username = "{{git_user}}"
secret = "token"

[[presets.full]]
effect = "allow"
methods = ["*"]
hosts = ["{{host}}"]
paths = ["/**"]
"#;

        let candidate_map = BTreeMap::from([("custom-git".to_string(), custom_toml.to_string())]);
        let preview = reg.preview_with_custom(&candidate_map).unwrap();

        // Original registry is unaffected by preview
        assert!(
            reg.list_provider_catalog()
                .iter()
                .all(|p| p.id != "custom-git")
        );
        let preview_entry = preview
            .list_provider_catalog()
            .into_iter()
            .find(|p| p.id == "custom-git")
            .unwrap();
        assert_eq!(preview_entry.source, ProviderSource::Custom);
        assert!(preview_entry.allow_multiple);

        // Apply atomically
        reg.replace_custom_providers(&candidate_map).unwrap();
        assert!(
            reg.list_provider_catalog()
                .iter()
                .any(|p| p.id == "custom-git" && p.source == ProviderSource::Custom)
        );

        // reload() preserves custom providers
        let count = reg.reload().unwrap();
        assert_eq!(count, 13); // 11 builtins + file-svc + custom-git
        assert!(
            reg.list_provider_catalog()
                .iter()
                .any(|p| p.id == "custom-git" && p.source == ProviderSource::Custom)
        );

        // Failed replace_custom_providers keeps existing custom providers intact
        let bad_replace = BTreeMap::from([(
            "custom-git".to_string(),
            r#"
id = "custom-git"
[[inject]]
hosts = ["*.com"]
mode = "bearer"
secret = "token"
"#
            .to_string(),
        )]);
        assert!(reg.replace_custom_providers(&bad_replace).is_err());
        assert!(
            reg.list_provider_catalog()
                .iter()
                .any(|p| p.id == "custom-git")
        );

        // Multi-instance attachment of custom-git + param rendering for git.username, accept_schemes, expected_username
        let profile = reg
            .resolve_profile(&ProfileSpec {
                name: "multi-custom".into(),
                description: String::new(),
                allowed_groups: vec!["eng".into()],
                allowed_users: vec![],
                deny_hosts: vec![],
                fallback: DefaultRouteAction::ClientPassthrough,
                mcp_servers: vec![],
                platforms: vec![
                    PlatformSpec {
                        id: "gl-a".into(),
                        provider_id: "custom-git".into(),
                        params: BTreeMap::from([
                            ("host".into(), "git-a.example.com".into()),
                            ("env_var".into(), "GL_A_TOKEN".into()),
                            ("git_user".into(), "bot-a".into()),
                            ("scheme".into(), "PrivateToken".into()),
                        ]),
                        secrets: BTreeMap::new(),
                        virtual_key_override: None,
                        preset: Some("full".into()),
                        rules: vec![],
                        routing: PlatformRoutingOverride::default(),
                        allow_insecure_http: false,
                    },
                    PlatformSpec {
                        id: "gl-b".into(),
                        provider_id: "custom-git".into(),
                        params: BTreeMap::from([
                            ("host".into(), "git-b.example.com".into()),
                            ("env_var".into(), "GL_B_TOKEN".into()),
                        ]),
                        secrets: BTreeMap::new(),
                        virtual_key_override: None,
                        preset: Some("full".into()),
                        rules: vec![],
                        routing: PlatformRoutingOverride::default(),
                        allow_insecure_http: false,
                    },
                ],
            })
            .unwrap();

        let vks = profile.generate_ephemeral_virtual_keys();
        let launch = profile.build_client_launch_spec(&vks);
        assert_eq!(launch.env_inject["GL_A_TOKEN"], vks["gl-a"]);
        assert_eq!(launch.env_inject["GL_B_TOKEN"], vks["gl-b"]);
        let git_a = launch
            .git_rewrites
            .iter()
            .find(|r| r.host == "git-a.example.com")
            .unwrap();
        assert_eq!(git_a.credential_username, "bot-a");

        let plat_a = profile.find_platform_for_l7_host("git-a.example.com").unwrap();
        let hashes_a = vec![hash_secret_hex(&vks["gl-a"])];
        let ctx_a = InjectionContext {
            allowed_vk_hashes: &hashes_a,
            body_sha256: None,
        };
        let secrets_a = BTreeMap::from([(
            "token".into(),
            SecretString::from("real-gl-secret".to_string()),
        )]);

        let mut bearer_req = UpstreamHttpRequest {
            method: "GET".into(),
            scheme: "https".into(),
            host: "git-a.example.com".into(),
            port: 443,
            path_and_query: "/api/v4/projects".into(),
            headers: vec![(
                "Authorization".into(),
                format!("PrivateToken {}", vks["gl-a"]).into_bytes(),
            )],
        };
        assert_eq!(
            plat_a.injectors[0]
                .inject(&mut bearer_req, &ctx_a, &secrets_a)
                .await
                .unwrap(),
            InjectionOutcome::Injected
        );
        assert_eq!(bearer_req.headers[0].1, b"Bearer real-gl-secret");

        let good_basic = base64::engine::general_purpose::STANDARD
            .encode(format!("bot-a:{}", vks["gl-a"]));
        let expected_basic =
            base64::engine::general_purpose::STANDARD.encode("bot-a:real-gl-secret");
        let mut basic_req = UpstreamHttpRequest {
            method: "POST".into(),
            scheme: "https".into(),
            host: "git-a.example.com".into(),
            port: 443,
            path_and_query: "/org/repo.git/git-upload-pack".into(),
            headers: vec![(
                "Authorization".into(),
                format!("Basic {good_basic}").into_bytes(),
            )],
        };
        assert_eq!(
            plat_a.injectors[1]
                .inject(&mut basic_req, &ctx_a, &secrets_a)
                .await
                .unwrap(),
            InjectionOutcome::Injected
        );
        assert_eq!(
            basic_req.headers[0].1,
            format!("Basic {expected_basic}").into_bytes()
        );

        let wrong_user_basic = base64::engine::general_purpose::STANDARD
            .encode(format!("wrong-user:{}", vks["gl-a"]));
        let mut wrong_user_req = UpstreamHttpRequest {
            method: "POST".into(),
            scheme: "https".into(),
            host: "git-a.example.com".into(),
            port: 443,
            path_and_query: "/org/repo.git/git-upload-pack".into(),
            headers: vec![(
                "Authorization".into(),
                format!("Basic {wrong_user_basic}").into_bytes(),
            )],
        };
        assert!(
            plat_a.injectors[1]
                .inject(&mut wrong_user_req, &ctx_a, &secrets_a)
                .await
                .is_err()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mcp_http_provider_resolves_endpoints_presets_and_rejects_conflicts() {
        let reg = ProviderRegistry::new(None, true, HostPatternValidator::default()).unwrap();
        let profile = reg
            .resolve_profile(&ProfileSpec {
                name: "mcp-dev".into(),
                description: String::new(),
                allowed_groups: vec!["eng".into()],
                allowed_users: vec![],
                deny_hosts: vec![],
                fallback: DefaultRouteAction::ClientPassthrough,
                mcp_servers: vec![],
                platforms: vec![
                    PlatformSpec {
                        id: "grafana-mcp".into(),
                        provider_id: "mcp-http".into(),
                        params: BTreeMap::from([
                            ("host".into(), "api.internal.nokiy.net".into()),
                            ("path".into(), "/mcp/grafana".into()),
                        ]),
                        secrets: BTreeMap::from([(
                            "token".into(),
                            SecretBinding::Env {
                                var: "GRAFANA_TOKEN".into(),
                            },
                        )]),
                        virtual_key_override: None,
                        preset: Some("readonly".into()),
                        rules: vec![],
                        routing: PlatformRoutingOverride::default(),
                        allow_insecure_http: false,
                    },
                    PlatformSpec {
                        id: "telegram-mcp".into(),
                        provider_id: "mcp-http".into(),
                        params: BTreeMap::from([
                            ("host".into(), "mcp-tg.internal.nokiy.net".into()),
                            ("path".into(), "/mcp".into()),
                        ]),
                        secrets: BTreeMap::new(),
                        virtual_key_override: None,
                        preset: Some("discovery".into()),
                        rules: vec![],
                        routing: PlatformRoutingOverride::default(),
                        allow_insecure_http: false,
                    },
                ],
            })
            .unwrap();

        let vks = profile.generate_ephemeral_virtual_keys();
        let launch = profile.build_client_launch_spec(&vks);
        assert_eq!(launch.mcp_servers.len(), 2);
        let grafana = launch
            .mcp_servers
            .iter()
            .find(|m| m.id == "grafana-mcp")
            .unwrap();
        assert_eq!(grafana.url, "https://api.internal.nokiy.net/mcp/grafana");
        assert_eq!(grafana.auth_header.as_deref(), Some("Authorization"));
        assert_eq!(grafana.auth_scheme.as_deref(), Some("Bearer"));
        assert_eq!(grafana.virtual_key, vks["grafana-mcp"]);

        // Out-of-scope custom [[mcp]] host must be rejected
        let bad_custom = r#"
id = "bad-mcp"
[[inject]]
hosts = ["mcp.example.com"]
mode = "bearer"
secret = "token"
[[mcp]]
url = "https://evil.example.org/mcp"
"#;
        assert!(matches!(
            reg.validate_custom_manifest(bad_custom),
            Err(PluginError::InvalidManifest(_))
        ));

        // Reserved mcpx alias must be rejected
        let bad_alias = reg.resolve_profile(&ProfileSpec {
            name: "bad-alias".into(),
            description: String::new(),
            allowed_groups: vec!["eng".into()],
            allowed_users: vec![],
            deny_hosts: vec![],
            fallback: DefaultRouteAction::Deny,
            mcp_servers: vec![],
            platforms: vec![PlatformSpec {
                id: "servers".into(),
                provider_id: "mcp-http".into(),
                params: BTreeMap::from([("host".into(), "mcp.example.com".into())]),
                secrets: BTreeMap::new(),
                virtual_key_override: None,
                preset: Some("readonly".into()),
                rules: vec![],
                routing: PlatformRoutingOverride::default(),
                allow_insecure_http: false,
            }],
        });
        assert!(matches!(bad_alias, Err(PluginError::InvalidManifest(_))));
    }

    #[test]
    fn first_class_mcp_servers_support_shared_hosts_auth_modes_and_isolation() {
        let reg = ProviderRegistry::new(None, true, HostPatternValidator::default()).unwrap();
        let profile = reg
            .resolve_profile(&ProfileSpec {
                name: "mcp-first-class".into(),
                description: String::new(),
                allowed_groups: vec!["eng".into()],
                allowed_users: vec![],
                deny_hosts: vec![],
                fallback: DefaultRouteAction::ClientPassthrough,
                platforms: vec![],
                mcp_servers: vec![
                    McpServerSpec {
                        id: "tg-mcp".into(),
                        name: "Telegram MCP".into(),
                        description: String::new(),
                        url: "https://mcp.nokiy.net/telegram".into(),
                        enabled: true,
                        auth_mode: McpAuthMode::Bearer,
                        auth_header: None,
                        auth_scheme: None,
                        secret: None,
                        protocol: None,
                        preset: Some("readonly".into()),
                        rules: vec![PolicyRuleConfig {
                            effect: crate::PolicyEffect::Deny,
                            methods: vec!["POST".into()],
                            hosts: vec![],
                            paths: vec![],
                            mcp_methods: vec!["tools/call".into()],
                            mcp_tools: vec!["send_*".into()],
                            aws_actions: vec![],
                        }],
                        allow_insecure_http: false,
                    },
                    McpServerSpec {
                        id: "grafana-mcp".into(),
                        name: "Grafana MCP".into(),
                        description: String::new(),
                        url: "https://mcp.nokiy.net/grafana".into(),
                        enabled: true,
                        auth_mode: McpAuthMode::Header,
                        auth_header: Some("X-API-Key".into()),
                        auth_scheme: None,
                        secret: Some(SecretBinding::Env {
                            var: "GRAFANA_MCP_KEY".into(),
                        }),
                        protocol: Some("2026-07-28".into()),
                        preset: Some("discovery".into()),
                        rules: vec![],
                        allow_insecure_http: false,
                    },
                    McpServerSpec {
                        id: "docs-public".into(),
                        name: "Public Docs MCP".into(),
                        description: String::new(),
                        url: "https://mcp.nokiy.net/public".into(),
                        enabled: true,
                        auth_mode: McpAuthMode::None,
                        auth_header: None,
                        auth_scheme: None,
                        secret: None,
                        protocol: None,
                        preset: Some("full".into()),
                        rules: vec![],
                        allow_insecure_http: false,
                    },
                ],
            })
            .unwrap();

        assert_eq!(profile.mcp_servers.len(), 3);
        assert_eq!(profile.routing.inject_hosts, vec!["mcp.nokiy.net"]);
        assert!(profile.routing.server_http_passthrough_hosts.is_empty());

        match profile.find_l7_target("mcp.nokiy.net", 443, "/telegram") {
            Some(L7Target::Mcp(m)) => assert_eq!(m.id, "tg-mcp"),
            _ => panic!("expected tg-mcp for /telegram"),
        }
        match profile.find_l7_target("mcp.nokiy.net", 443, "/grafana/sse") {
            Some(L7Target::Mcp(m)) => {
                assert_eq!(m.id, "grafana-mcp");
                assert_eq!(m.effective_auth_header.as_deref(), Some("X-API-Key"));
                assert_eq!(m.effective_auth_scheme, None);
            }
            _ => panic!("expected grafana-mcp for /grafana/sse"),
        }
        match profile.find_l7_target("mcp.nokiy.net", 443, "/public") {
            Some(L7Target::Mcp(m)) => {
                assert_eq!(m.id, "docs-public");
                assert!(m.injectors.is_empty());
            }
            _ => panic!("expected docs-public for /public"),
        }
        assert!(profile.find_l7_target("mcp.nokiy.net", 443, "/unknown").is_none());

        let vks = profile.generate_ephemeral_virtual_keys();
        assert!(vks.contains_key("tg-mcp"));
        assert!(vks.contains_key("grafana-mcp"));
        assert!(!vks.contains_key("docs-public"));

        let launch = profile.build_client_launch_spec(&vks);
        assert_eq!(launch.mcp_servers.len(), 3);

        // Duplicate (host, port, path) rejected
        let dup_url = reg.resolve_profile(&ProfileSpec {
            name: "dup-ep".into(),
            description: String::new(),
            allowed_groups: vec!["eng".into()],
            allowed_users: vec![],
            deny_hosts: vec![],
            fallback: DefaultRouteAction::Deny,
            platforms: vec![],
            mcp_servers: vec![
                McpServerSpec {
                    id: "mcp-a".into(),
                    name: String::new(),
                    description: String::new(),
                    url: "https://mcp.example.com/ops/".into(),
                    enabled: true,
                    auth_mode: McpAuthMode::None,
                    auth_header: None,
                    auth_scheme: None,
                    secret: None,
                    protocol: None,
                    preset: Some("full".into()),
                    rules: vec![],
                    allow_insecure_http: false,
                },
                McpServerSpec {
                    id: "mcp-b".into(),
                    name: String::new(),
                    description: String::new(),
                    url: "https://mcp.example.com/ops".into(),
                    enabled: true,
                    auth_mode: McpAuthMode::None,
                    auth_header: None,
                    auth_scheme: None,
                    secret: None,
                    protocol: None,
                    preset: Some("full".into()),
                    rules: vec![],
                    allow_insecure_http: false,
                },
            ],
        });
        assert!(matches!(dup_url, Err(PluginError::InvalidManifest(_))));

        // Rule path escaping base path rejected
        let escape_path = reg.resolve_profile(&ProfileSpec {
            name: "escape".into(),
            description: String::new(),
            allowed_groups: vec!["eng".into()],
            allowed_users: vec![],
            deny_hosts: vec![],
            fallback: DefaultRouteAction::Deny,
            platforms: vec![],
            mcp_servers: vec![McpServerSpec {
                id: "mcp-a".into(),
                name: String::new(),
                description: String::new(),
                url: "https://mcp.example.com/ops".into(),
                enabled: true,
                auth_mode: McpAuthMode::None,
                auth_header: None,
                auth_scheme: None,
                secret: None,
                protocol: None,
                preset: Some("readonly".into()),
                rules: vec![PolicyRuleConfig {
                    effect: crate::PolicyEffect::Allow,
                    methods: vec!["POST".into()],
                    hosts: vec![],
                    paths: vec!["/docs/**".into()],
                    mcp_methods: vec![],
                    mcp_tools: vec![],
                    aws_actions: vec![],
                }],
                allow_insecure_http: false,
            }],
        });
        assert!(matches!(escape_path, Err(PluginError::InvalidManifest(_))));
    }

    fn aws_profile(
        reg: &ProviderRegistry,
        provider: &str,
        preset: &str,
        params: BTreeMap<String, String>,
    ) -> ResolvedProfile {
        reg.resolve_profile(&ProfileSpec {
            name: format!("{provider}-prof"),
            description: String::new(),
            allowed_groups: vec!["ops".into()],
            allowed_users: vec![],
            deny_hosts: vec![],
            fallback: DefaultRouteAction::ClientPassthrough,
            mcp_servers: vec![],
            platforms: vec![PlatformSpec {
                id: provider.into(),
                provider_id: provider.into(),
                params,
                secrets: BTreeMap::new(),
                virtual_key_override: None,
                preset: Some(preset.into()),
                rules: vec![],
                routing: PlatformRoutingOverride::default(),
                allow_insecure_http: false,
            }],
        })
        .unwrap()
    }

    #[tokio::test]
    async fn aws_provider_resolves_sigv4_injector_secrets_and_readonly_policy() {
        use crate::PolicyDecision;
        let reg = ProviderRegistry::new(None, true, HostPatternValidator::default()).unwrap();
        let entry = reg
            .list_provider_catalog()
            .into_iter()
            .find(|p| p.id == "aws")
            .expect("aws builtin");
        assert_eq!(entry.secret_fields, vec!["access_key_id", "secret_access_key"]);
        assert_eq!(entry.web_identity_param.as_deref(), Some("role_arn"));

        let profile = aws_profile(&reg, "aws", "readonly", BTreeMap::new());
        let p = &profile.platforms["aws"];
        assert_eq!(p.secret_fields, vec!["access_key_id", "secret_access_key"]);
        assert_eq!(p.optional_secret_fields, vec!["session_token"]);
        assert!(p.web_identity_role_arn.is_none());
        assert_eq!(p.injectors.len(), 1);
        assert!(p.injectors[0].is_aws_sigv4());
        assert!(p.matches_inject_host("sts.amazonaws.com"));
        assert!(p.matches_inject_host("ec2.us-east-1.amazonaws.com"));
        assert!(p.matches_inject_host("ec2.eu-west-1.amazonaws.com"));
        assert!(p.matches_inject_host("abc.execute-api.us-east-1.amazonaws.com"));
        assert!(p.matches_inject_host("bucket.s3.us-east-1.amazonaws.com"));
        assert!(p.matches_inject_host("bedrock-runtime.us-east-1.api.aws"));
        assert!(p.matches_inject_host("sts.cn-north-1.amazonaws.com.cn"));
        assert!(!p.matches_inject_host("evil.example.com"));

        let vks = profile.generate_ephemeral_virtual_keys();
        assert!(vks["aws"].starts_with("AKIACX"));
        assert_eq!(vks["aws"].len(), 22);
        let launch = profile.build_client_launch_spec(&vks);
        assert_eq!(launch.env_inject["AWS_ACCESS_KEY_ID"], vks["aws"]);
        assert_eq!(launch.env_inject["AWS_REGION"], "us-east-1");

        let h = "sts.amazonaws.com";
        let form = vec![(
            "content-type".to_string(),
            b"application/x-www-form-urlencoded".to_vec(),
        )];
        let eval = |m: &str, path: &str, body: &[u8]| {
            p.policy.evaluate_with_request(m, h, path, &form, body).0
        };
        assert_eq!(
            eval("POST", "/", b"Action=GetCallerIdentity&Version=2011-06-15"),
            PolicyDecision::Allow
        );
        assert!(matches!(
            eval("POST", "/", b"Action=TerminateInstances&Version=1"),
            PolicyDecision::Deny(_)
        ));
        assert!(matches!(eval("POST", "/", b""), PolicyDecision::Deny(_)));
        assert_eq!(eval("GET", "/my-bucket?list-type=2", b""), PolicyDecision::Allow);
        assert!(matches!(
            eval("GET", "/?Action=TerminateInstances", b""),
            PolicyDecision::Deny(_)
        ));
        // Mixed query + body actions cannot smuggle a mutation.
        assert!(matches!(
            eval("POST", "/?Action=ListUsers", b"Action=DeleteUser"),
            PolicyDecision::Deny(_)
        ));
        assert!(matches!(eval("PUT", "/b/k", b"x"), PolicyDecision::Deny(_)));
        // JSON X-Amz-Target (DynamoDB) is classified by action.
        let ddb = |t: &str| {
            p.policy
                .evaluate_with_request(
                    "POST",
                    h,
                    "/",
                    &[("x-amz-target".to_string(), t.as_bytes().to_vec())],
                    b"{\"TableName\":\"t\"}",
                )
                .0
        };
        assert_eq!(ddb("DynamoDB_20120810.Scan"), PolicyDecision::Allow);
        assert!(matches!(ddb("DynamoDB_20120810.DeleteTable"), PolicyDecision::Deny(_)));

        let full = aws_profile(&reg, "aws", "full", BTreeMap::new());
        assert_eq!(
            full.platforms["aws"]
                .policy
                .evaluate_with_request("POST", h, "/", &form, b"Action=TerminateInstances")
                .0,
            PolicyDecision::Allow
        );
    }

    #[tokio::test]
    async fn aws_keyless_role_arn_resolves_and_rejects_invalid_arn_and_custom_wildcards() {
        let reg = ProviderRegistry::new(None, true, HostPatternValidator::default()).unwrap();
        let arn = "arn:aws:iam::123456789012:role/cx-dev";
        let profile = aws_profile(
            &reg,
            "aws",
            "readonly",
            BTreeMap::from([
                ("role_arn".to_string(), arn.to_string()),
                ("region".to_string(), "eu-west-1".to_string()),
            ]),
        );
        let p = &profile.platforms["aws"];
        assert_eq!(p.web_identity_role_arn.as_deref(), Some(arn));
        let info = p.injectors[0].aws_sigv4_info().expect("aws sigv4 info");
        assert_eq!(info.web_identity_role_arn, Some(arn));
        assert_eq!(info.web_identity_region, Some("eu-west-1"));

        let bad = reg.resolve_profile(&ProfileSpec {
            name: "bad-role".into(),
            description: String::new(),
            allowed_groups: vec!["ops".into()],
            allowed_users: vec![],
            deny_hosts: vec![],
            fallback: DefaultRouteAction::ClientPassthrough,
            platforms: vec![PlatformSpec {
                id: "aws".into(),
                provider_id: "aws".into(),
                params: BTreeMap::from([("role_arn".into(), "not-an-arn".into())]),
                secrets: BTreeMap::new(),
                virtual_key_override: None,
                preset: Some("readonly".into()),
                rules: vec![],
                routing: PlatformRoutingOverride::default(),
                allow_insecure_http: false,
            }],
            mcp_servers: vec![],
        });
        assert!(matches!(bad, Err(PluginError::InvalidManifest(_))));

        // Custom provider manifests cannot opt into multi-tenant wildcard suffixes.
        let custom_wildcard = reg.validate_custom_manifest(
            r#"id = "custom-aws"
name = "Custom AWS"
version = "1.0.0"
description = "custom"
trusted_wildcard_suffixes = ["amazonaws.com"]

[virtual_key]
format = "random"
prefix = "cx_"
length = 16

[params]
region = { default = "us-east-1" }

[env]
CUSTOM = "{{virtual_key}}"

[[inject]]
id = "c"
mode = "aws_sigv4"
hosts = ["*.amazonaws.com"]
role_arn = "arn:aws:iam::123456789012:role/cx-dev"

[[presets.full]]
effect = "allow"
methods = ["*"]
hosts = ["*.amazonaws.com"]
paths = ["/**"]
"#,
        );
        assert!(matches!(custom_wildcard, Err(PluginError::InvalidManifest(_))));
    }

    #[tokio::test]
    async fn s3_provider_resolves_custom_endpoint() {
        let reg = ProviderRegistry::new(None, true, HostPatternValidator::default()).unwrap();
        let params = BTreeMap::from([("host".to_string(), "minio.corp.example.com".to_string())]);
        let profile = aws_profile(&reg, "s3", "readonly", params);
        let p = &profile.platforms["s3"];
        assert_eq!(p.secret_fields, vec!["access_key_id", "secret_access_key"]);
        assert_eq!(p.optional_secret_fields, vec!["session_token"]);
        assert!(p.matches_inject_host("minio.corp.example.com"));
        assert!(p.injectors[0].is_aws_sigv4());
        assert!(!p.injectors[0].allowed_hosts().is_empty());
        let vks = profile.generate_ephemeral_virtual_keys();
        let launch = profile.build_client_launch_spec(&vks);
        assert_eq!(
            launch.env_inject["AWS_ENDPOINT_URL_S3"],
            "https://minio.corp.example.com"
        );
        assert_eq!(launch.env_inject["AWS_REGION"], "auto");
        assert_eq!(
            p.policy
                .evaluate("GET", "minio.corp.example.com", "/b?list-type=2"),
            crate::PolicyDecision::Allow
        );
        assert!(matches!(
            p.policy.evaluate("PUT", "minio.corp.example.com", "/b/k"),
            crate::PolicyDecision::Deny(_)
        ));
    }

    #[tokio::test]
    async fn aws_injector_end_to_end_via_registry() {
        use cx_crypto::hash_secret_hex;
        let reg = ProviderRegistry::new(None, true, HostPatternValidator::default()).unwrap();
        let profile = aws_profile(&reg, "aws", "full", BTreeMap::new());
        let p = &profile.platforms["aws"];
        let vk = "AKIACXTESTVK0000";
        let hashes = vec![hash_secret_hex(vk)];
        let ctx = InjectionContext {
            allowed_vk_hashes: &hashes,
            body_sha256: None,
        };
        let secrets: crate::ResolvedSecretMap = BTreeMap::from([
            ("access_key_id".to_string(), SecretString::from("AKIAREAL")),
            ("secret_access_key".to_string(), SecretString::from("realsecret")),
            ("session_token".to_string(), SecretString::from("tok")),
        ]);
        let mut req = UpstreamHttpRequest {
            method: "GET".into(),
            scheme: "https".into(),
            host: "sts.amazonaws.com".into(),
            port: 443,
            path_and_query: "/?Action=GetCallerIdentity&Version=2011-06-15".into(),
            headers: vec![
                ("host".into(), b"sts.amazonaws.com".to_vec()),
                ("x-amz-date".into(), b"20240101T000000Z".to_vec()),
                (
                    "authorization".into(),
                    format!(
                        "AWS4-HMAC-SHA256 Credential={vk}/20240101/us-east-1/sts/aws4_request, SignedHeaders=host;x-amz-date, Signature=00"
                    )
                    .into_bytes(),
                ),
            ],
        };
        let out = p.injectors[0].inject(&mut req, &ctx, &secrets).await.unwrap();
        assert_eq!(out, InjectionOutcome::Injected);
        let auth = req
            .headers
            .iter()
            .find(|(n, _)| n == "authorization")
            .map(|(_, v)| String::from_utf8_lossy(v).to_string())
            .unwrap();
        assert!(auth.contains("Credential=AKIAREAL/20240101/us-east-1/sts/aws4_request"));
        assert!(auth.contains("x-amz-security-token"));
        assert!(!auth.contains(vk));

        // Missing real secret field is an explicit error.
        let mut req2 = req.clone();
        let missing: crate::ResolvedSecretMap =
            BTreeMap::from([("access_key_id".to_string(), SecretString::from("AKIAREAL"))]);
        assert!(p.injectors[0].inject(&mut req2, &ctx, &missing).await.is_err());
    }

    #[tokio::test]
    async fn query_param_injector_end_to_end_and_validation() {
        let reg = ProviderRegistry::new(None, true, HostPatternValidator::default()).unwrap();

        let toml = r#"
id = "ibkr-flex"
name = "IBKR Flex Web Service"
version = "1.0.0"

[virtual_key]
format = "random"
prefix = "cx_vk_"
length = 32
charset = "alnum"

[env]
IBKR_FLEX_TOKEN = "{{virtual_key}}"

[[inject]]
id = "ibkr-flex-query-token"
hosts = ["ndcdyn.interactivebrokers.com", "gdcdyn.interactivebrokers.com"]
mode = "query"
query_param = "t"
secret = "token"

[[presets.full]]
effect = "allow"
methods = ["GET"]
hosts = ["ndcdyn.interactivebrokers.com", "gdcdyn.interactivebrokers.com"]
paths = ["/AccountManagement/FlexWebService/**"]
"#;

        reg.validate_custom_manifest(toml).unwrap();
        reg.replace_custom_providers(&BTreeMap::from([(
            "ibkr-flex".to_string(),
            toml.to_string(),
        )]))
        .unwrap();

        let profile = reg
            .resolve_profile(&ProfileSpec {
                name: "default".into(),
                description: "test".into(),
                allowed_groups: vec![],
                allowed_users: vec![],
                deny_hosts: vec![],
                fallback: DefaultRouteAction::ClientPassthrough,
                mcp_servers: vec![],
                platforms: vec![PlatformSpec {
                    id: "ibkr-flex".into(),
                    provider_id: "ibkr-flex".into(),
                    params: BTreeMap::new(),
                    preset: Some("full".into()),
                    rules: vec![],
                    secrets: BTreeMap::new(),
                    virtual_key_override: None,
                    routing: PlatformRoutingOverride::default(),
                    allow_insecure_http: false,
                }],
            })
            .unwrap();

        let p = &profile.platforms["ibkr-flex"];
        let vk = "cx_vk_0123456789abcdef0123456789abcdef";
        let hashes = vec![hash_secret_hex(vk)];
        let ctx = InjectionContext {
            allowed_vk_hashes: &hashes,
            body_sha256: None,
        };
        let secrets: crate::ResolvedSecretMap = BTreeMap::from([(
            "token".to_string(),
            SecretString::from("9876543210+special&val=1"),
        )]);

        // Matching query param replaced and percent-encoded; other params preserved.
        let mut req = UpstreamHttpRequest {
            method: "GET".into(),
            scheme: "https".into(),
            host: "ndcdyn.interactivebrokers.com".into(),
            port: 443,
            path_and_query: format!(
                "/AccountManagement/FlexWebService/SendRequest?v=3&t={vk}&q=123456"
            ),
            headers: vec![("user-agent".into(), b"Java".to_vec())],
        };
        let out = p.injectors[0].inject(&mut req, &ctx, &secrets).await.unwrap();
        assert_eq!(out, InjectionOutcome::Injected);
        assert_eq!(
            req.path_and_query,
            "/AccountManagement/FlexWebService/SendRequest?v=3&t=9876543210%2Bspecial%26val%3D1&q=123456"
        );
        assert!(!req.path_and_query.contains(vk));

        // Request without target query param passes through untouched.
        let mut no_param_req = UpstreamHttpRequest {
            method: "GET".into(),
            scheme: "https".into(),
            host: "gdcdyn.interactivebrokers.com".into(),
            port: 443,
            path_and_query: "/AccountManagement/FlexWebService/GetStatement?v=3&q=999".into(),
            headers: vec![],
        };
        let out = p.injectors[0]
            .inject(&mut no_param_req, &ctx, &secrets)
            .await
            .unwrap();
        assert_eq!(out, InjectionOutcome::NoMatchingCredentialPresented);
        assert_eq!(
            no_param_req.path_and_query,
            "/AccountManagement/FlexWebService/GetStatement?v=3&q=999"
        );

        // Wrong virtual key in target query param is rejected.
        let mut wrong_req = UpstreamHttpRequest {
            method: "GET".into(),
            scheme: "https".into(),
            host: "ndcdyn.interactivebrokers.com".into(),
            port: 443,
            path_and_query: "/AccountManagement/FlexWebService/SendRequest?v=3&t=wrong&q=123"
                .into(),
            headers: vec![],
        };
        assert!(p.injectors[0].inject(&mut wrong_req, &ctx, &secrets).await.is_err());

        // Manifest validation: missing query_param on mode = "query" rejected.
        let missing_param_toml = toml.replace("query_param = \"t\"\n", "");
        assert!(reg.validate_custom_manifest(&missing_param_toml).is_err());

        // Manifest validation: invalid query_param rejected.
        let bad_param_toml = toml.replace("query_param = \"t\"", "query_param = \"t&x\"");
        assert!(reg.validate_custom_manifest(&bad_param_toml).is_err());

        // Manifest validation: query_param on non-query mode rejected.
        let wrong_mode_toml = toml.replace("mode = \"query\"", "mode = \"header\"");
        assert!(reg.validate_custom_manifest(&wrong_mode_toml).is_err());
    }

    #[tokio::test]
    async fn google_workspace_provider_resolves_oauth2_refresh_and_readonly_policy() {
        let reg = ProviderRegistry::new(None, true, HostPatternValidator::default()).unwrap();
        let entry = reg
            .list_provider_catalog()
            .into_iter()
            .find(|p| p.id == "google-workspace")
            .expect("built-in google-workspace provider");
        assert_eq!(entry.icon.as_deref(), Some("google"));
        assert!(entry.secret_fields.contains(&"client_id".to_string()));
        assert!(entry.secret_fields.contains(&"client_secret".to_string()));
        assert!(entry.secret_fields.contains(&"refresh_token".to_string()));

        let profile_spec = ProfileSpec {
            name: "gws-dev".into(),
            description: String::new(),
            allowed_groups: vec![],
            allowed_users: vec![],
            deny_hosts: vec![],
            fallback: DefaultRouteAction::ClientPassthrough,
            platforms: vec![PlatformSpec {
                id: "google-workspace".into(),
                provider_id: "google-workspace".into(),
                preset: Some("readonly".into()),
                params: BTreeMap::new(),
                secrets: BTreeMap::new(),
                virtual_key_override: None,
                rules: vec![],
                routing: Default::default(),
                allow_insecure_http: false,
            }],
            mcp_servers: vec![],
        };
        let resolved = reg.resolve_profile(&profile_spec).unwrap();
        let p = &resolved.platforms["google-workspace"];
        assert!(p.inject_hosts.contains(&"gmail.googleapis.com".to_string()));
        assert!(p.inject_hosts.contains(&"www.googleapis.com".to_string()));
        assert_eq!(p.injectors.len(), 1);
        let info = p.injectors[0]
            .oauth2_refresh_info()
            .expect("oauth2_refresh_info");
        assert_eq!(info.token_url, "https://oauth2.googleapis.com/token");
        assert_eq!(info.client_id_field, "client_id");
        assert_eq!(info.client_secret_field, Some("client_secret"));
        assert_eq!(info.refresh_token_field, "refresh_token");

        // Readonly preset allows GET on Gmail & Drive/Calendar, blocks POST send/delete.
        assert_eq!(
            p.policy.evaluate("GET", "gmail.googleapis.com", "/gmail/v1/users/me/messages"),
            crate::policy::PolicyDecision::Allow
        );
        assert!(matches!(
            p.policy.evaluate("POST", "gmail.googleapis.com", "/gmail/v1/users/me/messages/send"),
            crate::policy::PolicyDecision::Deny(_)
        ));

        // Virtual key injects GOOGLE_WORKSPACE_CLI_TOKEN & GOOGLE_ACCESS_TOKEN.
        let vks = resolved.generate_ephemeral_virtual_keys();
        let vk = &vks["google-workspace"];
        assert!(vk.starts_with("ya29.cx_"));
        let launch = resolved.build_client_launch_spec(&vks);
        assert_eq!(launch.env_inject["GOOGLE_WORKSPACE_CLI_TOKEN"], *vk);
        assert_eq!(launch.env_inject["GOOGLE_ACCESS_TOKEN"], *vk);

        // Injector replaces virtual Bearer token with resolved access_token slot.
        let mut secrets = BTreeMap::new();
        secrets.insert(
            info.access_token_field.to_string(),
            SecretString::from("ya29.real-access-token".to_string()),
        );
        let ctx = InjectionContext {
            allowed_vk_hashes: &[cx_crypto::hash_secret_hex(vk)],
            body_sha256: None,
        };
        let mut req = UpstreamHttpRequest {
            method: "GET".into(),
            scheme: "https".into(),
            host: "gmail.googleapis.com".into(),
            port: 443,
            path_and_query: "/gmail/v1/users/me/profile".into(),
            headers: vec![("Authorization".into(), format!("Bearer {vk}").into_bytes())],
        };
        let out = p.injectors[0]
            .inject(&mut req, &ctx, &secrets)
            .await
            .unwrap();
        assert_eq!(out, InjectionOutcome::Injected);
        assert_eq!(req.headers[0].1, b"Bearer ya29.real-access-token");

        // Manifest validation rejects non-HTTPS token_url.
        let bad_toml = r#"
id = "bad-oauth"
[virtual_key]
format = "random"
prefix = "cx_"
length = 16
[[inject]]
id = "o"
mode = "oauth2_refresh"
token_url = "http://oauth2.example.com/token"
hosts = ["api.example.com"]
[[presets.readonly]]
effect = "allow"
methods = ["GET"]
hosts = ["api.example.com"]
paths = ["/**"]
"#;
        assert!(reg.validate_custom_manifest(bad_toml).is_err());
    }

    #[tokio::test]
    async fn telegram_bot_provider_path_prefix_injection_presets_and_validation() {
        let reg = ProviderRegistry::new(None, true, HostPatternValidator::default()).unwrap();
        let entry = reg
            .list_provider_catalog()
            .into_iter()
            .find(|p| p.id == "telegram-bot")
            .expect("built-in telegram-bot provider");
        assert_eq!(entry.icon.as_deref(), Some("telegram"));
        assert_eq!(entry.secret_fields, vec!["token".to_string()]);
        assert!(entry.presets.contains_key("readonly"));
        assert!(entry.presets.contains_key("messaging"));
        assert!(entry.presets.contains_key("full"));

        let resolve_with_preset = |preset: &str| {
            reg.resolve_profile(&ProfileSpec {
                name: format!("tg-{preset}"),
                description: String::new(),
                allowed_groups: vec![],
                allowed_users: vec![],
                deny_hosts: vec![],
                fallback: DefaultRouteAction::ClientPassthrough,
                mcp_servers: vec![],
                platforms: vec![PlatformSpec {
                    id: "telegram-bot".into(),
                    provider_id: "telegram-bot".into(),
                    params: BTreeMap::new(),
                    preset: Some(preset.into()),
                    rules: vec![],
                    secrets: BTreeMap::new(),
                    virtual_key_override: None,
                    routing: PlatformRoutingOverride::default(),
                    allow_insecure_http: false,
                }],
            })
            .unwrap()
        };

        let readonly_profile = resolve_with_preset("readonly");
        let messaging_profile = resolve_with_preset("messaging");
        let full_profile = resolve_with_preset("full");

        let p = &messaging_profile.platforms["telegram-bot"];
        let vks = messaging_profile.generate_ephemeral_virtual_keys();
        let vk = &vks["telegram-bot"];
        assert!(vk.starts_with("100000000:cx_tg_"));
        let launch = messaging_profile.build_client_launch_spec(&vks);
        assert_eq!(launch.env_inject["TELEGRAM_BOT_TOKEN"], *vk);

        let hashes = vec![hash_secret_hex(vk)];
        let ctx = InjectionContext {
            allowed_vk_hashes: &hashes,
            body_sha256: None,
        };
        let real_token = "987654321:AAH_real-Secret_Token123";
        let secrets: crate::ResolvedSecretMap =
            BTreeMap::from([("token".to_string(), SecretString::from(real_token))]);

        // 1. Standard Bot API path `/bot<vk>/sendMessage?chat_id=42`
        let mut api_req = UpstreamHttpRequest {
            method: "POST".into(),
            scheme: "https".into(),
            host: "api.telegram.org".into(),
            port: 443,
            path_and_query: format!("/bot{vk}/sendMessage?chat_id=42"),
            headers: vec![],
        };
        assert_eq!(
            p.injectors[0]
                .inject(&mut api_req, &ctx, &secrets)
                .await
                .unwrap(),
            InjectionOutcome::Injected
        );
        assert_eq!(
            api_req.path_and_query,
            format!("/bot{real_token}/sendMessage?chat_id=42")
        );
        assert!(!api_req.path_and_query.contains(vk.as_str()));

        // 2. File download path `/file/bot<vk>/photos/file_0.jpg` (percent-encoded `:`)
        let encoded_vk = vk.replace(':', "%3A");
        let mut file_req = UpstreamHttpRequest {
            method: "GET".into(),
            scheme: "https".into(),
            host: "api.telegram.org".into(),
            port: 443,
            path_and_query: format!("/file/bot{encoded_vk}/photos/file_0.jpg"),
            headers: vec![],
        };
        assert_eq!(
            p.injectors[0]
                .inject(&mut file_req, &ctx, &secrets)
                .await
                .unwrap(),
            InjectionOutcome::NoMatchingCredentialPresented
        );
        assert_eq!(
            p.injectors[1]
                .inject(&mut file_req, &ctx, &secrets)
                .await
                .unwrap(),
            InjectionOutcome::Injected
        );
        assert_eq!(
            file_req.path_and_query,
            format!("/file/bot{real_token}/photos/file_0.jpg")
        );

        // 3. Wrong virtual key in `/bot<wrong>/getMe` must be rejected.
        let mut wrong_req = UpstreamHttpRequest {
            method: "GET".into(),
            scheme: "https".into(),
            host: "api.telegram.org".into(),
            port: 443,
            path_and_query: "/bot999:wrong/getMe".into(),
            headers: vec![],
        };
        assert!(p.injectors[0].inject(&mut wrong_req, &ctx, &secrets).await.is_err());

        // 4. Policy presets: readonly blocks sendMessage, messaging allows sendMessage but blocks setWebhook, full allows setWebhook.
        let ro_pol = &readonly_profile.platforms["telegram-bot"].policy;
        let msg_pol = &messaging_profile.platforms["telegram-bot"].policy;
        let full_pol = &full_profile.platforms["telegram-bot"].policy;

        assert_eq!(
            ro_pol.evaluate("GET", "api.telegram.org", &format!("/bot{vk}/getMe")),
            crate::policy::PolicyDecision::Allow
        );
        assert_eq!(
            ro_pol.evaluate("GET", "api.telegram.org", &format!("/file/bot{vk}/docs/a.pdf")),
            crate::policy::PolicyDecision::Allow
        );
        assert!(matches!(
            ro_pol.evaluate("POST", "api.telegram.org", &format!("/bot{vk}/sendMessage")),
            crate::policy::PolicyDecision::Deny(_)
        ));

        assert_eq!(
            msg_pol.evaluate("POST", "api.telegram.org", &format!("/bot{vk}/sendMessage")),
            crate::policy::PolicyDecision::Allow
        );
        assert!(matches!(
            msg_pol.evaluate("POST", "api.telegram.org", &format!("/bot{vk}/setWebhook")),
            crate::policy::PolicyDecision::Deny(_)
        ));
        assert!(matches!(
            msg_pol.evaluate("POST", "api.telegram.org", &format!("/bot{vk}/logOut")),
            crate::policy::PolicyDecision::Deny(_)
        ));

        assert_eq!(
            full_pol.evaluate("POST", "api.telegram.org", &format!("/bot{vk}/setWebhook")),
            crate::policy::PolicyDecision::Allow
        );

        // 5. Manifest validation for `mode = "path_prefix"`.
        let custom_toml = r#"
id = "custom-tg"
[params]
host = "api.telegram.org"
[[inject]]
id = "tg"
hosts = ["{{host}}"]
mode = "path_prefix"
path_prefix = "/bot"
secret = "token"
"#;
        assert!(reg.validate_custom_manifest(custom_toml).is_ok());
        assert!(
            reg.validate_custom_manifest(&custom_toml.replace("path_prefix = \"/bot\"\n", ""))
                .is_err()
        );
        assert!(
            reg.validate_custom_manifest(
                &custom_toml.replace("path_prefix = \"/bot\"", "path_prefix = \"bot\"")
            )
            .is_err()
        );
        assert!(
            reg.validate_custom_manifest(
                &custom_toml.replace("path_prefix = \"/bot\"", "path_prefix = \"/bot/\"")
            )
            .is_err()
        );
        assert!(
            reg.validate_custom_manifest(
                &custom_toml.replace("mode = \"path_prefix\"", "mode = \"header\"")
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn netcup_scp_provider_resolves_static_client_id_device_flow_and_presets() {
        let reg = ProviderRegistry::new(None, true, HostPatternValidator::default()).unwrap();
        let catalog = reg.list_provider_catalog();
        let entry = catalog
            .iter()
            .find(|p| p.id == "netcup-scp")
            .expect("built-in netcup-scp provider");
        assert_eq!(entry.name, "Netcup SCP");
        assert_eq!(entry.icon.as_deref(), Some("netcup"));
        // Static `client_id = "scp"` means only `refresh_token` is required as a secret slot.
        assert_eq!(entry.secret_fields, vec!["refresh_token".to_string()]);
        assert!(entry.presets.contains_key("readonly"));
        assert!(entry.presets.contains_key("standard"));
        assert!(entry.presets.contains_key("full"));

        let make_profile = |preset: &str| {
            let mut secrets = BTreeMap::new();
            secrets.insert(
                "refresh_token".into(),
                SecretBinding::Inline {
                    value: "rt-initial".into(),
                },
            );
            reg.resolve_profile(&ProfileSpec {
                name: format!("nc-{preset}"),
                description: String::new(),
                allowed_groups: vec![],
                allowed_users: vec![],
                deny_hosts: vec![],
                fallback: DefaultRouteAction::ClientPassthrough,
                platforms: vec![PlatformSpec {
                    id: "netcup-scp".into(),
                    provider_id: "netcup-scp".into(),
                    params: BTreeMap::new(),
                    secrets,
                    virtual_key_override: None,
                    preset: Some(preset.into()),
                    rules: vec![],
                    routing: PlatformRoutingOverride::default(),
                    allow_insecure_http: false,
                }],
                mcp_servers: vec![],
            })
            .unwrap()
        };

        let ro = make_profile("readonly");
        let std = make_profile("standard");
        let full = make_profile("full");
        let p = &ro.platforms["netcup-scp"];
        assert_eq!(p.injectors.len(), 1);
        let info = p.injectors[0]
            .oauth2_refresh_info()
            .expect("oauth2_refresh_info");
        assert_eq!(info.static_client_id, Some("scp"));
        assert_eq!(info.client_secret_field, None);
        assert_eq!(info.refresh_token_field, "refresh_token");
        assert_eq!(
            info.device_authorize_url,
            Some("https://www.servercontrolpanel.de/realms/scp/protocol/openid-connect/auth/device")
        );
        assert_eq!(
            info.token_url,
            "https://www.servercontrolpanel.de/realms/scp/protocol/openid-connect/token"
        );
        assert_eq!(
            info.default_scopes,
            &["openid".to_string(), "offline_access".to_string()]
        );

        // Policy presets: readonly allows GET /scp-core/api/**, blocks POST & Keycloak realm paths.
        assert_eq!(
            ro.platforms["netcup-scp"]
                .policy
                .evaluate("GET", "www.servercontrolpanel.de", "/scp-core/api/v1/servers"),
            crate::policy::PolicyDecision::Allow
        );
        assert!(matches!(
            ro.platforms["netcup-scp"].policy.evaluate(
                "POST",
                "www.servercontrolpanel.de",
                "/scp-core/api/v1/servers/1/restart"
            ),
            crate::policy::PolicyDecision::Deny(_)
        ));
        assert!(matches!(
            ro.platforms["netcup-scp"].policy.evaluate(
                "GET",
                "www.servercontrolpanel.de",
                "/realms/scp/protocol/openid-connect/certs"
            ),
            crate::policy::PolicyDecision::Deny(_)
        ));
        // Standard preset: allows daily ops (power/attributes, snapshot create, firewall, rDNS),
        // but denies destructive ops (disk format, reinstall image, snapshot revert/delete, delete NIC, rescue, delete user resources).
        let std_pol = &std.platforms["netcup-scp"].policy;
        for (method, path) in [
            ("GET", "/scp-core/api/v1/servers"),
            ("PATCH", "/scp-core/api/v1/servers/800718"),
            ("POST", "/scp-core/api/v1/servers/800718/snapshots"),
            ("PUT", "/scp-core/api/v1/servers/800718/interfaces/aa:bb:cc/firewall"),
            ("POST", "/scp-core/api/v1/rdns/ipv4"),
            ("POST", "/scp-core/api/v1/servers/800718/iso"),
            ("PUT", "/scp-core/api/v1/tasks/uuid-1:cancel"),
        ] {
            assert_eq!(
                std_pol.evaluate(method, "www.servercontrolpanel.de", path),
                crate::policy::PolicyDecision::Allow,
                "standard should allow {method} {path}"
            );
        }
        for (method, path) in [
            ("POST", "/scp-core/api/v1/servers/800718/disks/vda:format"),
            ("PATCH", "/scp-core/api/v1/servers/800718/disks"),
            ("POST", "/scp-core/api/v1/servers/800718/image"),
            ("POST", "/scp-core/api/v1/servers/800718/user-image"),
            ("POST", "/scp-core/api/v1/servers/800718/snapshots/snap1/revert"),
            ("DELETE", "/scp-core/api/v1/servers/800718/snapshots/snap1"),
            ("DELETE", "/scp-core/api/v1/servers/800718/interfaces/aa:bb:cc"),
            ("POST", "/scp-core/api/v1/servers/800718/rescuesystem"),
            ("DELETE", "/scp-core/api/v1/users/123/images/img1"),
            ("DELETE", "/scp-core/api/v1/users/123/isos/iso1"),
            ("DELETE", "/scp-core/api/v1/users/123/firewall-policies/1"),
            ("DELETE", "/scp-core/api/v1/users/123/ssh-keys/1"),
            ("PUT", "/scp-core/api/v1/users/123"),
        ] {
            assert!(
                matches!(
                    std_pol.evaluate(method, "www.servercontrolpanel.de", path),
                    crate::policy::PolicyDecision::Deny(_)
                ),
                "standard should deny {method} {path}"
            );
        }

        assert_eq!(
            full.platforms["netcup-scp"].policy.evaluate(
                "POST",
                "www.servercontrolpanel.de",
                "/scp-core/api/v1/servers/800718/disks/vda:format"
            ),
            crate::policy::PolicyDecision::Allow
        );

        // Validation: reject setting both static client_id and client_id_secret, and non-HTTPS device_authorize_url.
        let both_cid = r#"
id = "bad-oauth-both"
[[inject]]
id = "o"
hosts = ["api.example.com"]
mode = "oauth2_refresh"
token_url = "https://auth.example.com/token"
client_id = "pub"
client_id_secret = "cid"
"#;
        assert!(reg.validate_custom_manifest(both_cid).is_err());

        let http_device = r#"
id = "bad-oauth-device"
[[inject]]
id = "o"
hosts = ["api.example.com"]
mode = "oauth2_refresh"
device_authorize_url = "http://auth.example.com/device"
token_url = "https://auth.example.com/token"
client_id = "pub"
"#;
        assert!(reg.validate_custom_manifest(http_device).is_err());
    }
}
