use std::collections::BTreeMap;

use cx_crypto::VirtualKeySpec;
use cx_protocol::{ClientFileFormat, ClientFileRoot, DefaultRouteAction};
use serde::{Deserialize, Serialize};

pub const BUILTIN_GITHUB_TOML: &str = include_str!("../../../providers/github.toml");
pub const BUILTIN_OPENAI_TOML: &str = include_str!("../../../providers/openai.toml");
pub const BUILTIN_FORGEJO_TOML: &str = include_str!("../../../providers/forgejo.toml");
pub const BUILTIN_HUGGINGFACE_TOML: &str = include_str!("../../../providers/huggingface.toml");
pub const BUILTIN_MCP_HTTP_TOML: &str = include_str!("../../../providers/mcp-http.toml");
pub const BUILTIN_GENERIC_HTTP_TOML: &str = include_str!("../../../providers/generic-http.toml");
pub const BUILTIN_AWS_TOML: &str = include_str!("../../../providers/aws.toml");
pub const BUILTIN_S3_TOML: &str = include_str!("../../../providers/s3.toml");
pub const BUILTIN_GOOGLE_WORKSPACE_TOML: &str =
    include_str!("../../../providers/google-workspace.toml");
pub const BUILTIN_TELEGRAM_BOT_TOML: &str = include_str!("../../../providers/telegram-bot.toml");
pub const BUILTIN_NETCUP_SCP_TOML: &str = include_str!("../../../providers/netcup-scp.toml");

/// Clean declarative service provider manifest (`providers/<id>.toml`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderManifest {
    pub id: String,
    /// Human-readable display name distinct from machine `id` (defaults to `id` when omitted).
    #[serde(default)]
    pub name: Option<String>,
    /// Optional icon identifier (e.g. `"github"`, `"openai"`, `"globe"`), emoji, or `data:image/...` URI.
    #[serde(default)]
    pub icon: Option<String>,
    #[serde(default = "default_version")]
    pub version: String,
    #[serde(default)]
    pub description: String,
    /// Whether a single profile may attach multiple instances of this provider with distinct IDs.
    #[serde(default)]
    pub allow_multiple: bool,
    /// Dedicated section controlling how virtual placeholder keys are generated.
    #[serde(default)]
    pub virtual_key: VirtualKeySpec,
    /// Parameter definitions: either a bare default string (`api_host = "api.github.com"`)
    /// or `{ required = true }` / `{ default = "..." }`.
    #[serde(default)]
    pub params: BTreeMap<String, ParamSpec>,
    /// Environment variables injected into client `cx exec` subprocesses.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Optional declarative Git SSH->HTTPS rewrite rules for the client.
    #[serde(default)]
    pub git: Vec<GitRuleTemplate>,
    /// Optional declarative client config/credential file merge rules (e.g. `$XDG_DATA_HOME/forgejo-cli/keys.json`).
    #[serde(default)]
    pub files: Vec<FileRuleTemplate>,
    /// Optional declarative remote MCP server endpoints (Streamable HTTP) exposed via `cx mcp stdio`.
    #[serde(default)]
    pub mcp: Vec<McpEndpointTemplate>,
    /// Tier 1 credential injection rules. Their hosts are automatically aggregated
    /// as the provider's Tier 1 `inject_hosts` (single source of truth).
    #[serde(default)]
    pub inject: Vec<InjectRuleConfig>,
    /// Tier 2 server-side L4 passthrough (no TLS MITM, zero secret injection).
    #[serde(default)]
    pub passthrough: PassthroughTemplate,
    /// Optional Tier 2b L7 audited HTTP passthrough hosts (zero secret injection).
    #[serde(default)]
    pub http_passthrough_hosts: Vec<String>,
    /// Built-in/file-only opt-in allowlist of multi-tenant wildcard suffixes for inject hosts.
    /// Custom provider manifests from the console are rejected if they set this field.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trusted_wildcard_suffixes: Vec<String>,
    /// Default Tier 3 fallback action when a host matches neither inject nor passthrough.
    #[serde(default)]
    pub fallback: DefaultRouteAction,
    /// Structured policy presets (`[[presets.readonly]]`, `[[presets.full]]`).
    #[serde(default)]
    pub presets: BTreeMap<String, Vec<PolicyRuleConfig>>,
}

fn default_version() -> String {
    "1.0.0".to_string()
}

impl ProviderManifest {
    /// Resolved UI display name (falls back to `id` when `name` is omitted or blank).
    pub fn display_name(&self) -> &str {
        self.name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.id)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum ParamSpec {
    Default(String),
    Detailed {
        #[serde(default)]
        required: bool,
        #[serde(default)]
        default: Option<String>,
        #[serde(default)]
        label: Option<String>,
        #[serde(default)]
        description: Option<String>,
    },
}

impl ParamSpec {
    pub fn default_value(&self) -> Option<&str> {
        match self {
            Self::Default(s) => Some(s.as_str()),
            Self::Detailed { default, .. } => default.as_deref(),
        }
    }

    pub fn is_required(&self) -> bool {
        match self {
            Self::Default(_) => false,
            Self::Detailed {
                required, default, ..
            } => *required && default.is_none(),
        }
    }

    pub fn label(&self) -> Option<&str> {
        match self {
            Self::Default(_) => None,
            Self::Detailed { label, .. } => label
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty()),
        }
    }

    pub fn description(&self) -> Option<&str> {
        match self {
            Self::Default(_) => None,
            Self::Detailed { description, .. } => description
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty()),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PassthroughTemplate {
    #[serde(default)]
    pub hosts: Vec<String>,
    #[serde(default = "default_https_ports")]
    pub ports: Vec<u16>,
}

fn default_https_ports() -> Vec<u16> {
    vec![443]
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GitRuleTemplate {
    pub host: String,
    #[serde(default)]
    pub rewrite_from: Vec<String>,
    #[serde(default = "default_git_user")]
    pub username: String,
}

fn default_git_user() -> String {
    "x-access-token".to_string()
}

/// Declarative client-side file merge template (rendered per-session with virtual key & params).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileRuleTemplate {
    pub root: ClientFileRoot,
    pub path: String,
    #[serde(default = "default_file_format")]
    pub format: ClientFileFormat,
    pub key_path: Vec<String>,
    pub value: serde_json::Value,
    #[serde(default)]
    pub defaults: Option<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpEndpointTemplate {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub url: String,
    #[serde(default)]
    pub transport: cx_protocol::McpTransportKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_header: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_scheme: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
}

fn default_file_format() -> ClientFileFormat {
    ClientFileFormat::JsonMerge
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InjectMode {
    Bearer,
    Basic,
    Header,
    Query,
    PathPrefix,
    AwsSigv4,
    Oauth2Refresh,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InjectRuleConfig {
    #[serde(default)]
    pub id: String,
    pub hosts: Vec<String>,
    #[serde(default = "default_https_schemes")]
    pub schemes: Vec<String>,
    pub mode: InjectMode,
    /// Target header name (defaults to `Authorization`).
    #[serde(default = "default_auth_header")]
    pub header: String,
    /// Target URL query parameter name for `mode = "query"` (e.g. `t`, `api_key`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query_param: Option<String>,
    /// Leading URL path prefix immediately followed by the token segment for `mode = "path_prefix"`
    /// (e.g. `"/bot"` for `/bot<token>/sendMessage` or `"/file/bot"` for `/file/bot<token>/...`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_prefix: Option<String>,
    /// Accepted incoming schemes for `mode = "bearer"` (defaults to `["Bearer"]`).
    #[serde(default = "default_bearer_accept")]
    pub accept_schemes: Vec<String>,
    /// Outgoing scheme prefix for `bearer` / `header` (empty string injects bare token).
    #[serde(default)]
    pub inject_scheme: Option<String>,
    /// Username injected for `mode = "basic"`.
    #[serde(default = "default_git_user")]
    pub username: String,
    /// Optional expected incoming username for `mode = "basic"`.
    #[serde(default)]
    pub expected_username: Option<String>,
    /// Secret field key referenced in Profile's `[secret]` section (e.g. `token`, `api_key`).
    /// For `mode = "aws_sigv4"` this is the secret access key field (default `secret_access_key`).
    #[serde(default)]
    pub secret: String,
    /// `aws_sigv4`: secret field holding the real access key id (default `access_key_id`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_key_secret: Option<String>,
    /// `aws_sigv4`: optional secret field holding an STS session token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_token_secret: Option<String>,
    /// `aws_sigv4`: optional signing region override (otherwise taken from the client's credential scope).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    /// `aws_sigv4`: optional signing service override (otherwise taken from the client's credential scope).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    /// `aws_sigv4`: optional AWS IAM Role ARN template rendered from platform params.
    /// When non-empty the server signs requests with short-lived STS credentials obtained
    /// via OIDC `AssumeRoleWithWebIdentity` instead of static AK/SK secrets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role_arn: Option<String>,
    /// `oauth2_refresh`: optional HTTPS OAuth2 authorization endpoint URL
    /// (e.g. `https://accounts.google.com/o/oauth2/v2/auth`) used by the Web Console's
    /// built-in OAuth2 Connect flow to obtain and store a `refresh_token`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorize_url: Option<String>,
    /// `oauth2_refresh`: optional HTTPS OAuth2 Device Authorization endpoint URL (RFC 8628,
    /// e.g. `https://www.servercontrolpanel.de/realms/scp/protocol/openid-connect/auth/device`)
    /// used by public CLI/device clients to obtain a `refresh_token` without a redirect URI.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_authorize_url: Option<String>,
    /// `oauth2_refresh`: HTTPS OAuth2 token endpoint URL (e.g. `https://oauth2.googleapis.com/token`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_url: Option<String>,
    /// `oauth2_refresh`: optional static public OAuth2 `client_id` (e.g. `"scp"` for Keycloak
    /// public clients). When set, `client_id` is not required as a secret slot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    /// `oauth2_refresh`: secret field holding the OAuth2 `client_id` (default `client_id`,
    /// ignored when static `client_id` is configured).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id_secret: Option<String>,
    /// `oauth2_refresh`: optional secret field holding the OAuth2 `client_secret`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret_secret: Option<String>,
    /// `oauth2_refresh`: optional space-separated OAuth2 `scope` parameter sent on refresh.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oauth_scope: Option<String>,
    /// `oauth2_refresh`: default scopes pre-filled in the Web Console OAuth2 Connect flow.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub oauth_default_scopes: Vec<String>,
    /// `oauth2_refresh`: extra query parameters appended to `authorize_url`
    /// (e.g. `access_type = "offline"`, `prompt = "consent"` for Google).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub oauth_extra_auth_params: BTreeMap<String, String>,
}

impl InjectRuleConfig {
    /// Effective secret field holding the primary secret
    /// (`secret_access_key` for `aws_sigv4`, `refresh_token` for `oauth2_refresh`).
    pub fn effective_secret_field(&self) -> String {
        if self.secret.trim().is_empty() {
            match self.mode {
                InjectMode::AwsSigv4 => "secret_access_key".to_string(),
                InjectMode::Oauth2Refresh => "refresh_token".to_string(),
                _ => self.secret.clone(),
            }
        } else {
            self.secret.clone()
        }
    }

    /// Effective access-key secret field for `aws_sigv4`.
    pub fn effective_access_key_field(&self) -> String {
        self.access_key_secret
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("access_key_id")
            .to_string()
    }

    /// Static public OAuth2 `client_id` configured directly on the injector, if any.
    pub fn static_client_id(&self) -> Option<&str> {
        self.client_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
    }

    /// Effective client-id secret field for `oauth2_refresh`.
    pub fn effective_client_id_field(&self) -> String {
        self.client_id_secret
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("client_id")
            .to_string()
    }

    /// Effective optional client-secret field for `oauth2_refresh`.
    pub fn effective_client_secret_field(&self) -> Option<String> {
        self.client_secret_secret
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    }

    /// Secret fields that MUST be resolvable for this injector.
    pub fn required_secret_fields(&self) -> Vec<String> {
        let mut out = Vec::new();
        match self.mode {
            InjectMode::AwsSigv4 => {
                out.push(self.effective_access_key_field());
                let sec = self.effective_secret_field();
                if !out.contains(&sec) {
                    out.push(sec);
                }
            }
            InjectMode::Oauth2Refresh => {
                if self.static_client_id().is_none() {
                    out.push(self.effective_client_id_field());
                }
                if let Some(cs) = self.effective_client_secret_field()
                    && !out.contains(&cs)
                {
                    out.push(cs);
                }
                let rt = self.effective_secret_field();
                if !out.contains(&rt) {
                    out.push(rt);
                }
            }
            _ => {
                if !self.secret.is_empty() {
                    out.push(self.secret.clone());
                }
            }
        }
        out
    }

    /// Secret fields that are used when present but never required.
    pub fn optional_secret_fields(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.mode == InjectMode::AwsSigv4 {
            if let Some(tok) = self
                .session_token_secret
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                out.push(tok.to_string());
            }
        }
        out
    }
}

fn default_https_schemes() -> Vec<String> {
    vec!["https".into()]
}

fn default_auth_header() -> String {
    "Authorization".into()
}

fn default_bearer_accept() -> Vec<String> {
    vec!["Bearer".into()]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyEffect {
    Allow,
    Deny,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyRuleConfig {
    pub effect: PolicyEffect,
    #[serde(default = "default_wildcard_methods")]
    pub methods: Vec<String>,
    #[serde(default)]
    pub hosts: Vec<String>,
    #[serde(default = "default_wildcard_paths")]
    pub paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mcp_methods: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mcp_tools: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aws_actions: Vec<String>,
}

fn default_wildcard_methods() -> Vec<String> {
    vec!["*".into()]
}

fn default_wildcard_paths() -> Vec<String> {
    vec!["/**".into()]
}

fn default_true() -> bool {
    true
}

fn default_mcp_preset() -> Option<String> {
    Some("readonly".into())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpAuthMode {
    #[default]
    Bearer,
    Header,
    None,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpServerSpec {
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub url: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub auth_mode: McpAuthMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_header: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_scheme: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<crate::registry::SecretBinding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    #[serde(default = "default_mcp_preset")]
    pub preset: Option<String>,
    #[serde(default)]
    pub rules: Vec<PolicyRuleConfig>,
    #[serde(default)]
    pub allow_insecure_http: bool,
}

pub fn build_mcp_preset_rules(
    preset: Option<&str>,
    host: &str,
    path_only: &str,
) -> Result<Vec<PolicyRuleConfig>, String> {
    let Some(name) = preset.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(Vec::new());
    };
    if name.eq_ignore_ascii_case("none") {
        return Ok(Vec::new());
    }

    let host_lc = host.trim_end_matches('.').to_ascii_lowercase();
    let base = path_only.trim_end_matches('/');
    let (exact_paths, full_paths) = if base.is_empty() {
        (vec!["/".to_string()], vec!["/**".to_string()])
    } else {
        (
            vec![base.to_string(), format!("{base}/")],
            vec![base.to_string(), format!("{base}/"), format!("{base}/**")],
        )
    };

    match name {
        "discovery" => Ok(vec![
            PolicyRuleConfig {
                effect: PolicyEffect::Allow,
                methods: vec!["GET".into(), "DELETE".into()],
                hosts: vec![host_lc.clone()],
                paths: exact_paths.clone(),
                mcp_methods: vec![],
                mcp_tools: vec![],
                aws_actions: vec![],
            },
            PolicyRuleConfig {
                effect: PolicyEffect::Allow,
                methods: vec!["POST".into()],
                hosts: vec![host_lc],
                paths: exact_paths,
                mcp_methods: vec![
                    "initialize".into(),
                    "notifications/*".into(),
                    "ping".into(),
                    "tools/list".into(),
                    "resources/list".into(),
                    "resources/templates/list".into(),
                    "prompts/list".into(),
                    "completion/complete".into(),
                    "logging/setLevel".into(),
                ],
                mcp_tools: vec![],
                aws_actions: vec![],
            },
        ]),
        "readonly" => Ok(vec![
            PolicyRuleConfig {
                effect: PolicyEffect::Allow,
                methods: vec!["GET".into(), "DELETE".into()],
                hosts: vec![host_lc.clone()],
                paths: exact_paths.clone(),
                mcp_methods: vec![],
                mcp_tools: vec![],
                aws_actions: vec![],
            },
            PolicyRuleConfig {
                effect: PolicyEffect::Allow,
                methods: vec!["POST".into()],
                hosts: vec![host_lc.clone()],
                paths: exact_paths.clone(),
                mcp_methods: vec![
                    "initialize".into(),
                    "notifications/*".into(),
                    "ping".into(),
                    "tools/list".into(),
                    "resources/list".into(),
                    "resources/templates/list".into(),
                    "resources/read".into(),
                    "prompts/list".into(),
                    "prompts/get".into(),
                    "completion/complete".into(),
                    "logging/setLevel".into(),
                ],
                mcp_tools: vec![],
                aws_actions: vec![],
            },
            PolicyRuleConfig {
                effect: PolicyEffect::Allow,
                methods: vec!["POST".into()],
                hosts: vec![host_lc],
                paths: exact_paths,
                mcp_methods: vec!["tools/call".into()],
                mcp_tools: vec![
                    "get_*".into(),
                    "list_*".into(),
                    "read_*".into(),
                    "search_*".into(),
                    "find_*".into(),
                    "query_*".into(),
                    "describe_*".into(),
                    "fetch_*".into(),
                    "inspect_*".into(),
                    "show_*".into(),
                    "count_*".into(),
                    "check_*".into(),
                    "status*".into(),
                    "whoami*".into(),
                ],
                aws_actions: vec![],
            },
        ]),
        "full" => Ok(vec![PolicyRuleConfig {
            effect: PolicyEffect::Allow,
            methods: vec!["*".into()],
            hosts: vec![host_lc],
            paths: full_paths,
            mcp_methods: vec![],
            mcp_tools: vec![],
                aws_actions: vec![],
        }]),
        other => Err(format!("unknown MCP policy preset '{other}'")),
    }
}

/// Interpolate both short `{{key}}` and legacy `{{params.key}}` placeholders.
pub fn render_params(template: &str, params: &BTreeMap<String, String>) -> String {
    let mut out = template.to_string();
    for (k, v) in params {
        out = out.replace(&format!("{{{{params.{k}}}}}"), v);
        out = out.replace(&format!("{{{{{k}}}}}"), v);
    }
    out
}

/// Interpolate `{{virtual_key}}` plus parameter placeholders.
pub fn render_client_template(
    template: &str,
    params: &BTreeMap<String, String>,
    virtual_key: &str,
) -> String {
    render_params(template, params).replace("{{virtual_key}}", virtual_key)
}
