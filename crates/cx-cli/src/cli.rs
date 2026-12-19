use std::os::fd::RawFd;
use std::path::PathBuf;

use anyhow::bail;
use clap::{Parser, Subcommand, ValueEnum, ValueHint};
use cx_plugin::{McpAuthMode, PolicyEffect, ProviderSource, SecretScope};
use cx_protocol::DefaultRouteAction;

use crate::runner::InterceptMode;

#[derive(Debug, Parser)]
#[command(
    name = "cx",
    version,
    about = "Secretless CLI credential-injecting proxy (Linux Rootless NetNS + QUIC)",
    long_about = "Secretless CLI credential-injecting proxy.\n\n\
        `cx` authenticates to a cx-server control plane, opens a short-lived QUIC tunnel,\n\
        and transparently injects upstream credentials on the server side so real secrets\n\
        never touch your workstation or child process environment.",
    after_help = "Examples:\n  \
        cx login --server https://cx.example.com\n  \
        cx status\n  \
        cx profile list\n  \
        cx platform list -p dev\n  \
        cx exec gh api user\n  \
        cx doctor"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ModeArg {
    /// Linux Rootless NetNS + TUN + smoltcp transparent interception
    Netns,
    /// Local HTTP CONNECT proxy fallback (for restricted containers / AppArmor)
    Proxy,
    /// Use NetNS when permitted by kernel/AppArmor, otherwise fall back to proxy
    Auto,
}

impl From<ModeArg> for InterceptMode {
    fn from(v: ModeArg) -> Self {
        match v {
            ModeArg::Netns => InterceptMode::Netns,
            ModeArg::Proxy => InterceptMode::Proxy,
            ModeArg::Auto => InterceptMode::Auto,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ShellArg {
    /// GNU Bash completion script
    Bash,
    /// Zsh completion script
    Zsh,
    /// Fish completion script
    Fish,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum FallbackArg {
    /// Allow unmatched hosts directly via client passthrough
    #[value(name = "client-passthrough", alias = "client_passthrough")]
    ClientPassthrough,
    /// Deny unmatched hosts unless allowed by an attached platform
    Deny,
}

impl From<FallbackArg> for DefaultRouteAction {
    fn from(v: FallbackArg) -> Self {
        match v {
            FallbackArg::ClientPassthrough => DefaultRouteAction::ClientPassthrough,
            FallbackArg::Deny => DefaultRouteAction::Deny,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ProviderSourceArg {
    Builtin,
    File,
    Custom,
}

impl From<ProviderSourceArg> for ProviderSource {
    fn from(v: ProviderSourceArg) -> Self {
        match v {
            ProviderSourceArg::Builtin => ProviderSource::Builtin,
            ProviderSourceArg::File => ProviderSource::File,
            ProviderSourceArg::Custom => ProviderSource::Custom,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum SecretScopeArg {
    Shared,
    Personal,
}

impl From<SecretScopeArg> for SecretScope {
    fn from(v: SecretScopeArg) -> Self {
        match v {
            SecretScopeArg::Shared => SecretScope::Shared,
            SecretScopeArg::Personal => SecretScope::Personal,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum PolicyEffectArg {
    Allow,
    Deny,
}

impl From<PolicyEffectArg> for PolicyEffect {
    fn from(v: PolicyEffectArg) -> Self {
        match v {
            PolicyEffectArg::Allow => PolicyEffect::Allow,
            PolicyEffectArg::Deny => PolicyEffect::Deny,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum McpAuthModeArg {
    Bearer,
    Header,
    None,
}

impl From<McpAuthModeArg> for McpAuthMode {
    fn from(v: McpAuthModeArg) -> Self {
        match v {
            McpAuthModeArg::Bearer => McpAuthMode::Bearer,
            McpAuthModeArg::Header => McpAuthMode::Header,
            McpAuthModeArg::None => McpAuthMode::None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum DecisionArg {
    Allow,
    Deny,
}

impl DecisionArg {
    pub fn as_str(self) -> &'static str {
        match self {
            DecisionArg::Allow => "allow",
            DecisionArg::Deny => "deny",
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Sign in to cx-server via browser OIDC or a scoped access token (--token)
    #[command(
        after_help = "Examples:\n  \
            cx login --server https://cx.example.com\n  \
            cx login --server https://cx.example.com --token cx_pat_...\n  \
            cx login --server http://127.0.0.1:8080 --quic-ca ./dev-ca.pem --default-profile dev"
    )]
    Login {
        /// cx-server HTTP(S) base URL (defaults to CX_SERVER or previously saved server)
        #[arg(long, env = "CX_SERVER", value_name = "URL")]
        server: Option<String>,
        /// Scoped personal access token (PAT) for non-interactive / CI login
        #[arg(long, value_name = "PAT")]
        token: Option<String>,
        /// Optional CA PEM file for self-signed or private-CA QUIC certificates
        #[arg(long, value_name = "PATH", value_hint = ValueHint::FilePath)]
        quic_ca: Option<PathBuf>,
        /// Default profile to activate after login
        #[arg(long, value_name = "NAME")]
        default_profile: Option<String>,
    },
    /// Remove local cx credentials from this machine
    Logout,
    /// Show the currently authenticated identity, server, and default profile
    Whoami {
        /// Output JSON
        #[arg(long)]
        json: bool,
    },
    /// Show control-plane health, account, active profile readiness, and recent audit activity
    Status {
        /// Profile name to inspect (defaults to active default profile)
        #[arg(short, long, value_name = "NAME")]
        profile: Option<String>,
        /// Output JSON
        #[arg(long)]
        json: bool,
    },
    /// Manage profiles, access controls, routing policies, and attached platforms
    Profile {
        #[command(subcommand)]
        action: ProfileAction,
    },
    /// Browse the provider catalog and manage custom provider TOML manifests
    Provider {
        #[command(subcommand)]
        action: ProviderAction,
    },
    /// Attach, configure, bind secrets, and simulate policies for profile platforms
    Platform {
        #[command(subcommand)]
        action: PlatformAction,
    },
    /// Manage custom L7 HTTP policy rules on a platform (1-based rule indices)
    Rule {
        #[command(subcommand)]
        action: RuleAction,
    },
    /// Manage encrypted secret metadata and credentials (never prints secret values)
    Secret {
        #[command(subcommand)]
        action: SecretAction,
    },
    /// Manage static placeholder virtual keys
    Key {
        #[command(subcommand)]
        action: KeyAction,
    },
    /// Manage scoped personal access tokens (PATs) for CI and automation
    Token {
        #[command(subcommand)]
        action: TokenAction,
    },
    /// Query and export control-plane audit logs
    Audit {
        #[command(subcommand)]
        action: AuditAction,
    },
    /// Manage active proxy tunnel sessions
    Session {
        #[command(subcommand)]
        action: SessionAction,
    },
    /// Emit shell hook to activate background proxy listening (e.g. `eval "$(cx activate bash)"`)
    #[command(
        after_help = "Examples:\n  \
            eval \"$(cx activate bash)\"\n  \
            eval \"$(cx activate bash --soft)\"   # safe for ~/.bashrc\n  \
            eval \"$(cx activate zsh -p dev)\"\n  \
            cx activate fish | source\n\n\
        Deactivate inside the shell with: cx_deactivate"
    )]
    Activate {
        /// Target shell syntax
        #[arg(value_enum)]
        shell: ShellArg,
        /// Profile name to activate (defaults to saved default profile or CX_PROFILE)
        #[arg(short, long, env = "CX_PROFILE", value_name = "NAME")]
        profile: Option<String>,
        /// Warn and exit 0 instead of failing if cx-server is unreachable (recommended in ~/.bashrc)
        #[arg(long)]
        soft: bool,
        /// Daemon connect timeout in seconds (defaults to 3 with --soft, 10 otherwise)
        #[arg(long, value_name = "SECS")]
        timeout_secs: Option<u64>,
    },
    /// Manage persistent user-space background proxy daemons used by `cx activate`
    Daemon {
        #[command(subcommand)]
        action: DaemonAction,
    },
    /// Manage server-stored MCP servers and run live tools, calls, and stdio bridges
    Mcp {
        #[command(subcommand)]
        action: McpAction,
    },
    /// Execute a command with transparent secretless credential injection
    #[command(
        after_help = "Examples:\n  \
            cx exec gh api user\n  \
            cx exec -p dev -- gh api user\n  \
            cx exec curl -s https://api.github.com/user\n  \
            cx exec --mode proxy -- git push origin main\n\n\
        Note: `--` is optional unless the command itself starts with `-`."
    )]
    Exec {
        /// Profile name to activate (defaults to saved default profile or CX_PROFILE)
        #[arg(short, long, env = "CX_PROFILE", value_name = "NAME")]
        profile: Option<String>,
        /// Traffic interception mode
        #[arg(long, value_enum, default_value_t = ModeArg::Auto)]
        mode: ModeArg,
        /// Allow child processes to access the host D-Bus session bus and desktop keyring (isolated by default)
        #[arg(long)]
        allow_host_keyring: bool,
        /// Command and arguments to execute inside the cx session
        #[arg(trailing_var_arg = true, required = true, value_name = "CMD")]
        cmd: Vec<String>,
    },
    /// Check Linux NetNS, /dev/net/tun, AppArmor, QUIC CA, and server connectivity
    Doctor {
        /// Output JSON
        #[arg(long)]
        json: bool,
    },
    /// Generate shell completion scripts for bash, zsh, or fish
    #[command(
        after_help = "Examples:\n  \
            Bash: cx completions bash > ~/.local/share/bash-completion/completions/cx\n  \
            Zsh:  cx completions zsh  > \"${fpath[1]}/_cx\"\n  \
            Fish: cx completions fish > ~/.config/fish/completions/cx.fish"
    )]
    Completions {
        /// Target shell to generate completions for
        #[arg(value_enum)]
        shell: ShellArg,
    },
    /// Internal git credential helper invoked by git inside `cx exec`
    #[command(hide = true)]
    GitCredential { op: Option<String> },
    /// Internal single-threaded Rootless NetNS initializer
    #[command(name = "__netns-init", hide = true)]
    NetnsInit {
        #[arg(long)]
        sock_fd: RawFd,
        #[arg(long)]
        resolv: PathBuf,
        #[arg(long)]
        nsswitch: PathBuf,
        #[arg(long)]
        mask_file: Option<PathBuf>,
        #[arg(long)]
        mask_dir: Option<PathBuf>,
        #[arg(last = true, required = true)]
        cmd: Vec<String>,
    },
    /// Internal single-threaded Rootless NetNS capability probe
    #[command(name = "__netns-probe", hide = true)]
    NetnsProbe,
    /// Internal persistent background proxy daemon process
    #[command(name = "__daemon-serve", hide = true)]
    DaemonServe {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        profile: String,
        #[arg(long, default_value_t = 10)]
        connect_timeout_secs: u64,
    },
}

#[derive(Debug, Subcommand)]
pub enum ProfileAction {
    /// List profiles accessible to your account
    List {
        /// Output JSON
        #[arg(long)]
        json: bool,
    },
    /// Set the default profile used by `cx exec` and `cx key create`
    #[command(after_help = "Example:\n  cx profile use dev")]
    Use {
        /// Name of the profile to set as default
        name: String,
    },
    /// Show detailed configuration and attached platforms for a profile
    Show {
        /// Profile name (defaults to default profile)
        name: Option<String>,
        /// Export as CreateProfileInput-compatible JSON
        #[arg(long)]
        export: bool,
        /// Output JSON
        #[arg(long)]
        json: bool,
    },
    /// Create a new profile (admin)
    Create {
        /// Profile name (optional when provided in --from-json)
        name: Option<String>,
        /// Human-readable description
        #[arg(long, value_name = "TEXT")]
        description: Option<String>,
        /// Comma-separated allowed OIDC groups
        #[arg(long, value_delimiter = ',', value_name = "G1,G2")]
        groups: Option<Vec<String>>,
        /// Comma-separated allowed user emails/IDs
        #[arg(long, value_delimiter = ',', value_name = "U1,U2")]
        users: Option<Vec<String>>,
        /// Default routing action for unmatched hosts
        #[arg(long, value_enum)]
        fallback: Option<FallbackArg>,
        /// Comma-separated denied host patterns
        #[arg(long = "deny-hosts", value_delimiter = ',', value_name = "H1,H2")]
        deny_hosts: Option<Vec<String>>,
        /// Load CreateProfileInput JSON from file path or `-` for stdin
        #[arg(long = "from-json", value_name = "FILE", value_hint = ValueHint::FilePath)]
        from_json: Option<PathBuf>,
        /// Output JSON
        #[arg(long)]
        json: bool,
    },
    /// Update an existing profile while preserving untouched fields and platforms (admin)
    Update {
        /// Profile name (defaults to default profile)
        name: Option<String>,
        /// Human-readable description
        #[arg(long, value_name = "TEXT")]
        description: Option<String>,
        /// Replace allowed OIDC groups (comma-separated)
        #[arg(long, value_delimiter = ',', value_name = "G1,G2", conflicts_with = "clear_groups")]
        groups: Option<Vec<String>>,
        /// Clear all allowed groups
        #[arg(long = "clear-groups")]
        clear_groups: bool,
        /// Replace allowed users (comma-separated)
        #[arg(long, value_delimiter = ',', value_name = "U1,U2", conflicts_with = "clear_users")]
        users: Option<Vec<String>>,
        /// Clear all allowed users
        #[arg(long = "clear-users")]
        clear_users: bool,
        /// Default routing action for unmatched hosts
        #[arg(long, value_enum)]
        fallback: Option<FallbackArg>,
        /// Replace denied host patterns (comma-separated)
        #[arg(long = "deny-hosts", value_delimiter = ',', value_name = "H1,H2", conflicts_with = "clear_deny_hosts")]
        deny_hosts: Option<Vec<String>>,
        /// Append host pattern(s) to deny_hosts
        #[arg(long = "add-deny-host", value_delimiter = ',', value_name = "HOST")]
        add_deny_hosts: Vec<String>,
        /// Remove host pattern(s) from deny_hosts
        #[arg(long = "remove-deny-host", value_delimiter = ',', value_name = "HOST")]
        remove_deny_hosts: Vec<String>,
        /// Clear all denied host patterns
        #[arg(long = "clear-deny-hosts")]
        clear_deny_hosts: bool,
        /// Load profile patch JSON from file path or `-` for stdin
        #[arg(long = "from-json", value_name = "FILE", value_hint = ValueHint::FilePath)]
        from_json: Option<PathBuf>,
        /// Output JSON
        #[arg(long)]
        json: bool,
    },
    /// Delete a profile permanently (admin)
    Delete {
        /// Profile name to delete
        name: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum ProviderAction {
    /// List providers in the catalog
    List {
        /// Filter by provider source
        #[arg(long, value_enum)]
        source: Option<ProviderSourceArg>,
        /// Output JSON
        #[arg(long)]
        json: bool,
    },
    /// Show provider metadata or export raw custom provider TOML (--toml)
    Show {
        /// Provider ID
        id: String,
        /// Print raw manifest_toml for a custom provider (admin)
        #[arg(long, conflicts_with = "json")]
        toml: bool,
        /// Output JSON
        #[arg(long)]
        json: bool,
    },
    /// Validate a custom provider TOML manifest without saving (admin)
    Validate {
        /// Path to provider manifest TOML file, or `-` for stdin
        #[arg(short = 'f', long = "file", value_name = "FILE", value_hint = ValueHint::FilePath, conflicts_with = "positional_file")]
        file: Option<PathBuf>,
        /// Path to provider manifest TOML file, or `-` for stdin
        #[arg(value_name = "FILE", value_hint = ValueHint::FilePath)]
        positional_file: Option<PathBuf>,
        /// Output JSON
        #[arg(long)]
        json: bool,
    },
    /// Create a new custom provider from a TOML manifest (admin)
    Create {
        /// Path to provider manifest TOML file, or `-` for stdin
        #[arg(short = 'f', long = "file", value_name = "FILE", value_hint = ValueHint::FilePath, conflicts_with = "positional_file")]
        file: Option<PathBuf>,
        /// Path to provider manifest TOML file, or `-` for stdin
        #[arg(value_name = "FILE", value_hint = ValueHint::FilePath)]
        positional_file: Option<PathBuf>,
        /// Output JSON
        #[arg(long)]
        json: bool,
    },
    /// Update an existing custom provider from a TOML manifest (admin)
    Update {
        /// Custom provider ID (inferred from manifest TOML if omitted)
        #[arg(value_name = "ID")]
        id_or_file: Option<String>,
        /// Path to provider manifest TOML file, or `-` for stdin
        #[arg(value_name = "FILE", value_hint = ValueHint::FilePath)]
        positional_file: Option<PathBuf>,
        /// Path to provider manifest TOML file, or `-` for stdin
        #[arg(short = 'f', long = "file", value_name = "FILE", value_hint = ValueHint::FilePath, conflicts_with = "positional_file")]
        file: Option<PathBuf>,
        /// Output JSON
        #[arg(long)]
        json: bool,
    },
    /// Create or update a custom provider idempotently from TOML (admin)
    Apply {
        /// Path to provider manifest TOML file, or `-` for stdin
        #[arg(short = 'f', long = "file", value_name = "FILE", value_hint = ValueHint::FilePath, conflicts_with = "positional_file")]
        file: Option<PathBuf>,
        /// Path to provider manifest TOML file, or `-` for stdin
        #[arg(value_name = "FILE", value_hint = ValueHint::FilePath)]
        positional_file: Option<PathBuf>,
        /// Output JSON
        #[arg(long)]
        json: bool,
    },
    /// Delete an unused custom provider (admin)
    Delete {
        /// Custom provider ID to delete
        id: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum PlatformAction {
    /// List platforms attached to a profile
    List {
        /// Profile name (defaults to default profile)
        #[arg(short, long, value_name = "NAME")]
        profile: Option<String>,
        /// Output JSON
        #[arg(long)]
        json: bool,
    },
    /// Show detailed configuration, secret slots, and rules for a platform
    Show {
        /// Platform ID
        platform_id: String,
        /// Profile name (defaults to default profile)
        #[arg(short, long, value_name = "NAME")]
        profile: Option<String>,
        /// Output JSON
        #[arg(long)]
        json: bool,
    },
    /// Attach a provider as a platform on a profile (admin)
    Add {
        /// Provider ID from `cx provider list`
        provider_id: String,
        /// Profile name (defaults to default profile)
        #[arg(short, long, value_name = "NAME")]
        profile: Option<String>,
        /// Custom platform ID (required for generic-http or duplicate multi-instance providers)
        #[arg(long, value_name = "PLATFORM_ID")]
        id: Option<String>,
        /// Provider parameter override (repeatable)
        #[arg(long = "param", value_name = "KEY=VALUE")]
        params: Vec<String>,
        /// Policy preset name or `none` (defaults to readonly -> full -> first -> none)
        #[arg(long, value_name = "PRESET|none")]
        preset: Option<String>,
        /// Secret binding scope (defaults to shared)
        #[arg(long = "secret-scope", value_enum)]
        secret_scope: Option<SecretScopeArg>,
        /// Secret binding name (defaults to `{profile}/{id}` for shared or `{id}` for personal)
        #[arg(long = "secret-name", value_name = "NAME")]
        secret_name: Option<String>,
        /// Override Tier 1 inject hosts (comma-separated)
        #[arg(long = "inject-hosts", value_delimiter = ',', value_name = "H1,H2")]
        inject_hosts: Option<Vec<String>>,
        /// Override Tier 2 passthrough hosts (comma-separated)
        #[arg(long = "passthrough-hosts", value_delimiter = ',', value_name = "H1,H2")]
        passthrough_hosts: Option<Vec<String>>,
        /// Override Tier 2 passthrough ports (comma-separated)
        #[arg(long = "passthrough-ports", value_delimiter = ',', value_name = "P1,P2")]
        passthrough_ports: Option<Vec<u16>>,
        /// Allow plaintext HTTP upstream injection
        #[arg(long = "allow-insecure-http")]
        allow_insecure_http: bool,
        /// Output JSON
        #[arg(long)]
        json: bool,
    },
    /// Update platform preset, parameters, or routing overrides (admin)
    Update {
        /// Platform ID
        platform_id: String,
        /// Profile name (defaults to default profile)
        #[arg(short, long, value_name = "NAME")]
        profile: Option<String>,
        /// Policy preset name or `none`
        #[arg(long, value_name = "PRESET|none")]
        preset: Option<String>,
        /// Set or update parameter (repeatable)
        #[arg(long = "param", value_name = "KEY=VALUE")]
        params: Vec<String>,
        /// Remove parameter key (repeatable)
        #[arg(long = "unset-param", value_name = "KEY")]
        unset_params: Vec<String>,
        /// Override Tier 1 inject hosts (comma-separated)
        #[arg(long = "inject-hosts", value_delimiter = ',', value_name = "H1,H2", conflicts_with = "reset_inject_hosts")]
        inject_hosts: Option<Vec<String>>,
        /// Reset inject hosts to provider default
        #[arg(long = "reset-inject-hosts")]
        reset_inject_hosts: bool,
        /// Override Tier 2 passthrough hosts (comma-separated)
        #[arg(long = "passthrough-hosts", value_delimiter = ',', value_name = "H1,H2", conflicts_with = "reset_passthrough_hosts")]
        passthrough_hosts: Option<Vec<String>>,
        /// Reset passthrough hosts to provider default
        #[arg(long = "reset-passthrough-hosts")]
        reset_passthrough_hosts: bool,
        /// Override Tier 2 passthrough ports (comma-separated)
        #[arg(long = "passthrough-ports", value_delimiter = ',', value_name = "P1,P2", conflicts_with = "reset_passthrough_ports")]
        passthrough_ports: Option<Vec<u16>>,
        /// Reset passthrough ports to provider default
        #[arg(long = "reset-passthrough-ports")]
        reset_passthrough_ports: bool,
        /// Allow plaintext HTTP upstream injection (true/false)
        #[arg(long = "allow-insecure-http", value_name = "BOOL")]
        allow_insecure_http: Option<bool>,
        /// Output JSON
        #[arg(long)]
        json: bool,
    },
    /// Bind a platform secret slot to an encrypted DB secret or server env variable (admin)
    #[command(name = "bind-secret")]
    BindSecret {
        /// Platform ID
        platform_id: String,
        /// Profile name (defaults to default profile)
        #[arg(short, long, value_name = "NAME")]
        profile: Option<String>,
        /// Secret slot name (e.g. token, api_key)
        #[arg(long, value_name = "SLOT")]
        slot: String,
        /// Encrypted DB secret scope
        #[arg(long, value_enum, conflicts_with = "env", required_unless_present = "env")]
        scope: Option<SecretScopeArg>,
        /// Encrypted DB secret name (defaults to `{profile}/{platform}` or `{platform}`)
        #[arg(long, value_name = "SECRET_NAME", conflicts_with = "env")]
        name: Option<String>,
        /// Field key inside the encrypted DB secret (defaults to slot name)
        #[arg(long, value_name = "FIELD", conflicts_with = "env")]
        field: Option<String>,
        /// Server environment variable name
        #[arg(long, value_name = "ENV_VAR", conflicts_with_all = ["scope", "name", "field"])]
        env: Option<String>,
        /// Output JSON
        #[arg(long)]
        json: bool,
    },
    /// Detach a platform from a profile (admin)
    Remove {
        /// Platform ID to remove
        platform_id: String,
        /// Profile name (defaults to default profile)
        #[arg(short, long, value_name = "NAME")]
        profile: Option<String>,
    },
    /// Simulate L7 HTTP policy evaluation for a request against preset and custom rules
    Simulate {
        /// Platform ID (auto-inferred when profile has 1 platform or --host matches inject_hosts)
        platform_id: Option<String>,
        /// Profile name (defaults to default profile)
        #[arg(short, long, value_name = "NAME")]
        profile: Option<String>,
        /// HTTP method
        #[arg(long, default_value = "GET", value_name = "METHOD")]
        method: String,
        /// Target hostname
        #[arg(long, value_name = "HOST")]
        host: String,
        /// Request path
        #[arg(long, default_value = "/", value_name = "PATH")]
        path: String,
        /// Optional JSON-RPC MCP method to simulate (e.g. `tools/list`, `tools/call`)
        #[arg(long = "mcp-method", value_name = "METHOD")]
        mcp_method: Option<String>,
        /// Optional MCP tool name to simulate when method is `tools/call`
        #[arg(long = "mcp-tool", value_name = "TOOL")]
        mcp_tool: Option<String>,
        /// Output JSON
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum RuleAction {
    /// List custom rules (and optionally preset rules) on a platform
    List {
        /// Profile name (defaults to default profile)
        #[arg(short, long, value_name = "NAME")]
        profile: Option<String>,
        /// Platform ID (auto-inferred when profile has 1 platform)
        #[arg(long, value_name = "ID")]
        platform: Option<String>,
        /// Include preset rules in output
        #[arg(long = "include-preset")]
        include_preset: bool,
        /// Output JSON
        #[arg(long)]
        json: bool,
    },
    /// Add a custom L7 policy rule (admin)
    Add {
        /// Profile name (defaults to default profile)
        #[arg(short, long, value_name = "NAME")]
        profile: Option<String>,
        /// Platform ID (auto-inferred when profile has 1 platform)
        #[arg(long, value_name = "ID")]
        platform: Option<String>,
        /// Rule effect
        #[arg(long, value_enum)]
        effect: PolicyEffectArg,
        /// HTTP methods (comma-separated, e.g. GET,POST; defaults to *)
        #[arg(long, value_delimiter = ',', value_name = "M1,M2")]
        methods: Option<Vec<String>>,
        /// Target host patterns (comma-separated; defaults to all hosts)
        #[arg(long, value_delimiter = ',', value_name = "H1,H2")]
        hosts: Option<Vec<String>>,
        /// Path globs (comma-separated or repeatable; defaults to /**)
        #[arg(long, value_name = "P1,P2")]
        paths: Option<Vec<String>>,
        /// Optional MCP JSON-RPC method globs (comma-separated or repeatable)
        #[arg(long = "mcp-methods", value_name = "M1,M2")]
        mcp_methods: Option<Vec<String>>,
        /// Optional MCP tool name globs for `tools/call` (comma-separated or repeatable)
        #[arg(long = "mcp-tools", value_name = "T1,T2")]
        mcp_tools: Option<Vec<String>>,
        /// Optional AWS action globs (comma-separated, e.g. Get*,List*,Describe*)
        #[arg(long = "aws-actions", value_delimiter = ',', value_name = "A1,A2")]
        aws_actions: Option<Vec<String>>,
        /// 1-based position to insert at (defaults to appending at end)
        #[arg(long, value_name = "1_BASED_INDEX")]
        at: Option<usize>,
        /// Output JSON
        #[arg(long)]
        json: bool,
    },
    /// Update an existing custom rule by 1-based index (admin)
    Update {
        /// 1-based rule index
        index: usize,
        /// Profile name (defaults to default profile)
        #[arg(short, long, value_name = "NAME")]
        profile: Option<String>,
        /// Platform ID (auto-inferred when profile has 1 platform)
        #[arg(long, value_name = "ID")]
        platform: Option<String>,
        /// Rule effect
        #[arg(long, value_enum)]
        effect: Option<PolicyEffectArg>,
        /// Replace HTTP methods (comma-separated)
        #[arg(long, value_delimiter = ',', value_name = "M1,M2")]
        methods: Option<Vec<String>>,
        /// Replace host patterns (comma-separated)
        #[arg(long, value_delimiter = ',', value_name = "H1,H2")]
        hosts: Option<Vec<String>>,
        /// Replace path globs (comma-separated or repeatable)
        #[arg(long, value_name = "P1,P2")]
        paths: Option<Vec<String>>,
        /// Replace MCP JSON-RPC method globs (pass `""` to clear)
        #[arg(long = "mcp-methods", value_name = "M1,M2")]
        mcp_methods: Option<Vec<String>>,
        /// Replace MCP tool name globs (pass `""` to clear)
        #[arg(long = "mcp-tools", value_name = "T1,T2")]
        mcp_tools: Option<Vec<String>>,
        /// Replace AWS action globs (comma-separated; pass `""` to clear)
        #[arg(long = "aws-actions", value_delimiter = ',', value_name = "A1,A2")]
        aws_actions: Option<Vec<String>>,
        /// Output JSON
        #[arg(long)]
        json: bool,
    },
    /// Move a custom rule from one 1-based position to another (admin)
    Move {
        /// Current 1-based rule index
        from_index: usize,
        /// Target 1-based rule index
        to_index: usize,
        /// Profile name (defaults to default profile)
        #[arg(short, long, value_name = "NAME")]
        profile: Option<String>,
        /// Platform ID (auto-inferred when profile has 1 platform)
        #[arg(long, value_name = "ID")]
        platform: Option<String>,
        /// Output JSON
        #[arg(long)]
        json: bool,
    },
    /// Remove a custom rule by 1-based index (admin)
    Remove {
        /// 1-based rule index
        index: usize,
        /// Profile name (defaults to default profile)
        #[arg(short, long, value_name = "NAME")]
        profile: Option<String>,
        /// Platform ID (auto-inferred when profile has 1 platform)
        #[arg(long, value_name = "ID")]
        platform: Option<String>,
        /// Output JSON
        #[arg(long)]
        json: bool,
    },
    /// Remove all custom rules from a platform (admin)
    Clear {
        /// Profile name (defaults to default profile)
        #[arg(short, long, value_name = "NAME")]
        profile: Option<String>,
        /// Platform ID (auto-inferred when profile has 1 platform)
        #[arg(long, value_name = "ID")]
        platform: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum SecretAction {
    /// List configured encrypted secret metadata (never prints secret values)
    List {
        /// Filter by secret scope
        #[arg(long, value_enum)]
        scope: Option<SecretScopeArg>,
        /// Output JSON
        #[arg(long)]
        json: bool,
    },
    /// Create or rotate an encrypted secret without echoing plaintext
    Set {
        /// Secret name (e.g. `dev/github` or `github`)
        name: String,
        /// Secret scope
        #[arg(long, value_enum, default_value_t = SecretScopeArg::Personal)]
        scope: SecretScopeArg,
        /// Inline field assignment (repeatable)
        #[arg(long = "field", value_name = "SLOT=VALUE")]
        fields: Vec<String>,
        /// Read field value from file (repeatable)
        #[arg(long = "field-file", value_name = "SLOT=PATH")]
        field_files: Vec<String>,
        /// Read secret value from stdin into `--slot`
        #[arg(long)]
        stdin: bool,
        /// Target field slot when reading from `--stdin`
        #[arg(long, default_value = "token", value_name = "SLOT")]
        slot: String,
    },
    /// Delete an encrypted secret by name and scope
    Delete {
        /// Secret name (e.g. `dev/github`)
        name: String,
        /// Secret scope
        #[arg(long, value_enum, default_value_t = SecretScopeArg::Personal)]
        scope: SecretScopeArg,
    },
}

#[derive(Debug, Subcommand)]
pub enum KeyAction {
    /// Generate a static placeholder virtual key for a profile/platform
    #[command(
        after_help = "Examples:\n  \
            cx key create\n  \
            cx key create -p dev --platform github --ttl-secs 86400"
    )]
    Create {
        /// Profile name (defaults to your default profile or CX_PROFILE)
        #[arg(short, long, env = "CX_PROFILE", value_name = "NAME")]
        profile: Option<String>,
        /// Target platform ID inside the profile (optional when profile has 1 platform)
        #[arg(long, value_name = "ID")]
        platform: Option<String>,
        /// Optional lifetime in seconds (defaults to server policy)
        #[arg(long, value_name = "SECONDS")]
        ttl_secs: Option<u64>,
        /// Output JSON
        #[arg(long)]
        json: bool,
    },
    /// List your active and expired placeholder virtual keys
    #[command(
        after_help = "Examples:\n  \
            cx key list\n  \
            cx key list --profile dev"
    )]
    List {
        /// Filter virtual keys to a specific profile
        #[arg(short, long, value_name = "NAME")]
        profile: Option<String>,
        /// Output JSON
        #[arg(long)]
        json: bool,
    },
    /// Revoke a virtual key immediately by its ID
    #[command(after_help = "Example:\n  cx key revoke <key-id>")]
    Revoke {
        /// Virtual key ID (find IDs with `cx key list`)
        id: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum TokenAction {
    /// Issue a scoped personal access token (PAT) for CI / automation
    #[command(
        after_help = "Examples:\n  \
            cx token create --name ci-deploy\n  \
            cx token create --name ci-deploy --profiles dev,staging --ttl-secs 86400"
    )]
    Create {
        /// Human-readable label for the token
        #[arg(long, value_name = "NAME")]
        name: String,
        /// Comma-separated profile names (defaults to your default profile)
        #[arg(long, value_delimiter = ',', value_name = "PROFILES")]
        profiles: Vec<String>,
        /// Optional lifetime in seconds (defaults to server policy)
        #[arg(long, value_name = "SECONDS")]
        ttl_secs: Option<u64>,
        /// Output JSON
        #[arg(long)]
        json: bool,
    },
    /// List your issued scoped personal access tokens (PATs)
    List {
        /// Output JSON
        #[arg(long)]
        json: bool,
    },
    /// Revoke a scoped personal access token (PAT) by its ID
    #[command(after_help = "Example:\n  cx token revoke <token-id>")]
    Revoke {
        /// Token ID (find IDs with `cx token list`)
        id: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum AuditAction {
    /// List audit events with filtering and pagination
    List {
        /// Profile name (defaults to default profile unless --all-profiles is set)
        #[arg(short, long, value_name = "NAME", conflicts_with = "all_profiles")]
        profile: Option<String>,
        /// Query across all accessible profiles
        #[arg(long = "all-profiles")]
        all_profiles: bool,
        /// Filter by platform ID
        #[arg(long, value_name = "ID")]
        platform: Option<String>,
        /// Filter by policy decision
        #[arg(long, value_enum)]
        decision: Option<DecisionArg>,
        /// Search host, path, user email, or session ID
        #[arg(long, value_name = "QUERY")]
        search: Option<String>,
        /// Fetch events strictly before this event ID
        #[arg(long, value_name = "ID")]
        before: Option<i64>,
        /// Maximum number of events to return (1..=500)
        #[arg(long, default_value_t = 25, value_name = "N")]
        limit: usize,
        /// Output JSON
        #[arg(long, conflicts_with = "csv")]
        json: bool,
        /// Output RFC 4180 CSV
        #[arg(long, conflicts_with = "json")]
        csv: bool,
    },
    /// Show detailed metadata for a single audit event
    Show {
        /// Audit event ID
        event_id: i64,
        /// Output JSON
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum SessionAction {
    /// Revoke an active QUIC proxy session immediately by session ID
    Revoke {
        /// Session ID (e.g. `sess_...`)
        session_id: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum DaemonAction {
    /// Show status of background cx proxy daemons
    Status {
        /// Filter to a specific profile
        #[arg(short, long, value_name = "NAME")]
        profile: Option<String>,
        /// Output JSON
        #[arg(long)]
        json: bool,
    },
    /// Start or ensure the background proxy daemon is running for a profile
    Start {
        /// Profile name (defaults to active/default profile or CX_PROFILE)
        #[arg(short, long, env = "CX_PROFILE", value_name = "NAME")]
        profile: Option<String>,
        /// Output JSON
        #[arg(long)]
        json: bool,
    },
    /// Stop one or all background cx proxy daemons
    Stop {
        /// Profile name (defaults to active/default profile or CX_PROFILE)
        #[arg(short, long, env = "CX_PROFILE", value_name = "NAME", conflicts_with = "all")]
        profile: Option<String>,
        /// Stop all running cx daemons for this user
        #[arg(long, conflicts_with = "profile")]
        all: bool,
    },
    /// Restart the background proxy daemon for a profile
    Restart {
        /// Profile name (defaults to active/default profile or CX_PROFILE)
        #[arg(short, long, env = "CX_PROFILE", value_name = "NAME")]
        profile: Option<String>,
        /// Output JSON
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum McpRuleAction {
    /// List rules configured on a server-stored MCP server
    List {
        /// MCP server ID
        id: String,
        /// Profile name (defaults to default profile)
        #[arg(short, long, env = "CX_PROFILE", value_name = "NAME")]
        profile: Option<String>,
        /// Include expanded preset rules in output
        #[arg(long = "include-preset")]
        include_preset: bool,
        /// Output JSON
        #[arg(long)]
        json: bool,
    },
    /// Add a custom MCP policy rule (admin)
    Add {
        /// MCP server ID
        id: String,
        /// Profile name (defaults to default profile)
        #[arg(short, long, env = "CX_PROFILE", value_name = "NAME")]
        profile: Option<String>,
        /// Rule effect
        #[arg(long, value_enum)]
        effect: PolicyEffectArg,
        /// HTTP methods (comma-separated; defaults to *)
        #[arg(long, value_delimiter = ',', value_name = "M1,M2")]
        methods: Option<Vec<String>>,
        /// Target host patterns (defaults to endpoint host)
        #[arg(long, value_delimiter = ',', value_name = "H1,H2")]
        hosts: Option<Vec<String>>,
        /// Path globs scoped to the MCP endpoint (defaults to endpoint paths)
        #[arg(long, value_name = "P1,P2")]
        paths: Option<Vec<String>>,
        /// MCP JSON-RPC method globs (comma-separated or repeatable)
        #[arg(long = "mcp-methods", value_name = "M1,M2")]
        mcp_methods: Option<Vec<String>>,
        /// MCP tool name globs for `tools/call` (comma-separated or repeatable)
        #[arg(long = "mcp-tools", value_name = "T1,T2")]
        mcp_tools: Option<Vec<String>>,
        /// 1-based position to insert at (defaults to appending at end)
        #[arg(long, value_name = "1_BASED_INDEX")]
        at: Option<usize>,
        /// Output JSON
        #[arg(long)]
        json: bool,
    },
    /// Remove a custom rule by 1-based index (admin)
    Remove {
        /// MCP server ID
        id: String,
        /// 1-based rule index
        index: usize,
        /// Profile name (defaults to default profile)
        #[arg(short, long, env = "CX_PROFILE", value_name = "NAME")]
        profile: Option<String>,
        /// Output JSON
        #[arg(long)]
        json: bool,
    },
    /// Clear all custom rules from an MCP server (admin)
    Clear {
        /// MCP server ID
        id: String,
        /// Profile name (defaults to default profile)
        #[arg(short, long, env = "CX_PROFILE", value_name = "NAME")]
        profile: Option<String>,
        /// Output JSON
        #[arg(long)]
        json: bool,
    },
    /// Change the policy preset on an MCP server (`discovery`, `readonly`, `full`, or `none`) (admin)
    Preset {
        /// MCP server ID
        id: String,
        /// Preset name (`discovery`, `readonly`, `full`, or `none`)
        preset: String,
        /// Profile name (defaults to default profile)
        #[arg(short, long, env = "CX_PROFILE", value_name = "NAME")]
        profile: Option<String>,
        /// Output JSON
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum McpAction {
    /// List server-stored MCP servers configured on a profile
    List {
        /// Profile name (defaults to saved default profile or CX_PROFILE)
        #[arg(short, long, env = "CX_PROFILE", value_name = "NAME")]
        profile: Option<String>,
        /// Output JSON
        #[arg(long)]
        json: bool,
    },
    /// Show detailed configuration, credentials, and rules for an MCP server
    Show {
        /// MCP server ID
        id: String,
        /// Profile name (defaults to saved default profile or CX_PROFILE)
        #[arg(short, long, env = "CX_PROFILE", value_name = "NAME")]
        profile: Option<String>,
        /// Export McpServerSpec JSON
        #[arg(long)]
        export: bool,
        /// Output JSON
        #[arg(long)]
        json: bool,
    },
    /// Add a first-class MCP server directly on cx-server (admin)
    Add {
        /// MCP server ID
        id: String,
        /// Upstream Streamable HTTP MCP endpoint URL
        #[arg(long, value_name = "URL")]
        url: String,
        /// Human-friendly display name
        #[arg(long)]
        name: Option<String>,
        /// Optional description
        #[arg(long)]
        description: Option<String>,
        /// Upstream authentication injection mode
        #[arg(long = "auth-mode", value_enum, default_value_t = McpAuthModeArg::Bearer)]
        auth_mode: McpAuthModeArg,
        /// Upstream HTTP header name (required for `--auth-mode header`)
        #[arg(long = "auth-header", value_name = "HEADER")]
        auth_header: Option<String>,
        /// Optional header scheme prefix (defaults to `Bearer` for `--auth-mode bearer`, empty for `header`)
        #[arg(long = "auth-scheme", value_name = "SCHEME")]
        auth_scheme: Option<String>,
        /// Encrypted DB secret scope (defaults to shared)
        #[arg(long = "secret-scope", value_enum)]
        secret_scope: Option<SecretScopeArg>,
        /// Encrypted DB secret name (defaults to `{profile}/mcp/{id}`)
        #[arg(long = "secret-name", value_name = "NAME")]
        secret_name: Option<String>,
        /// Encrypted DB secret field key (defaults to `token`)
        #[arg(long = "secret-field", value_name = "FIELD")]
        secret_field: Option<String>,
        /// Bind upstream secret to a server environment variable instead of DB
        #[arg(long = "secret-env", value_name = "ENV_VAR", conflicts_with_all = ["secret_scope", "secret_name", "secret_field", "secret_value_stdin", "secret_value_env"])]
        secret_env: Option<String>,
        /// Upload the secret token value from stdin into the bound DB secret
        #[arg(long = "secret-value-stdin", conflicts_with = "secret_value_env")]
        secret_value_stdin: bool,
        /// Upload the secret token value from a local env var into the bound DB secret
        #[arg(long = "secret-value-env", value_name = "ENV_VAR")]
        secret_value_env: Option<String>,
        /// Policy preset (`discovery`, `readonly`, `full`, or `none`)
        #[arg(long, value_name = "PRESET|none")]
        preset: Option<String>,
        /// Default `Mcp-Protocol-Version` header value
        #[arg(long, value_name = "VERSION")]
        protocol: Option<String>,
        /// Allow plaintext `http://` upstream endpoint
        #[arg(long = "allow-insecure-http")]
        allow_insecure_http: bool,
        /// Create disabled (retained on server without routing traffic)
        #[arg(long)]
        disabled: bool,
        /// Profile name (defaults to saved default profile or CX_PROFILE)
        #[arg(short, long, env = "CX_PROFILE", value_name = "NAME")]
        profile: Option<String>,
        /// Output JSON
        #[arg(long)]
        json: bool,
    },
    /// Update a server-stored MCP server on cx-server (admin)
    Update {
        /// MCP server ID
        id: String,
        /// Upstream Streamable HTTP MCP endpoint URL
        #[arg(long, value_name = "URL")]
        url: Option<String>,
        /// Display name
        #[arg(long)]
        name: Option<String>,
        /// Description
        #[arg(long)]
        description: Option<String>,
        /// Upstream authentication injection mode
        #[arg(long = "auth-mode", value_enum)]
        auth_mode: Option<McpAuthModeArg>,
        /// Upstream HTTP header name
        #[arg(long = "auth-header", value_name = "HEADER")]
        auth_header: Option<String>,
        /// Header scheme prefix
        #[arg(long = "auth-scheme", value_name = "SCHEME")]
        auth_scheme: Option<String>,
        /// Encrypted DB secret scope
        #[arg(long = "secret-scope", value_enum, conflicts_with = "clear_secret")]
        secret_scope: Option<SecretScopeArg>,
        /// Encrypted DB secret name
        #[arg(long = "secret-name", value_name = "NAME", conflicts_with = "clear_secret")]
        secret_name: Option<String>,
        /// Encrypted DB secret field key
        #[arg(long = "secret-field", value_name = "FIELD", conflicts_with = "clear_secret")]
        secret_field: Option<String>,
        /// Bind upstream secret to a server environment variable
        #[arg(long = "secret-env", value_name = "ENV_VAR", conflicts_with_all = ["secret_scope", "secret_name", "secret_field", "secret_value_stdin", "secret_value_env", "clear_secret"])]
        secret_env: Option<String>,
        /// Upload secret value from stdin into DB secret
        #[arg(long = "secret-value-stdin", conflicts_with = "secret_value_env")]
        secret_value_stdin: bool,
        /// Upload secret value from env var into DB secret
        #[arg(long = "secret-value-env", value_name = "ENV_VAR")]
        secret_value_env: Option<String>,
        /// Clear explicit secret binding
        #[arg(long = "clear-secret")]
        clear_secret: bool,
        /// Policy preset (`discovery`, `readonly`, `full`, or `none`)
        #[arg(long, value_name = "PRESET|none")]
        preset: Option<String>,
        /// Default `Mcp-Protocol-Version` header value (pass empty string to clear)
        #[arg(long, value_name = "VERSION")]
        protocol: Option<String>,
        /// Enable or disable plaintext `http://` upstream injection (`true` / `false`)
        #[arg(long = "allow-insecure-http", value_name = "BOOL")]
        allow_insecure_http: Option<bool>,
        /// Enable this MCP server
        #[arg(long, conflicts_with = "disable")]
        enable: bool,
        /// Disable this MCP server
        #[arg(long, conflicts_with = "enable")]
        disable: bool,
        /// Profile name (defaults to saved default profile or CX_PROFILE)
        #[arg(short, long, env = "CX_PROFILE", value_name = "NAME")]
        profile: Option<String>,
        /// Output JSON
        #[arg(long)]
        json: bool,
    },
    /// Remove an MCP server from a profile (admin)
    Remove {
        /// MCP server ID
        id: String,
        /// Profile name (defaults to saved default profile or CX_PROFILE)
        #[arg(short, long, env = "CX_PROFILE", value_name = "NAME")]
        profile: Option<String>,
    },
    /// Manage policy rules on a server-stored MCP server (admin)
    Rule {
        #[command(subcommand)]
        action: McpRuleAction,
    },
    /// Simulate whether an MCP JSON-RPC request would be allowed or denied
    Simulate {
        /// MCP server ID
        id: String,
        /// MCP JSON-RPC method (e.g. tools/list, tools/call)
        #[arg(long = "mcp-method", value_name = "METHOD")]
        mcp_method: String,
        /// Optional MCP tool name for tools/call
        #[arg(long = "mcp-tool", value_name = "TOOL")]
        mcp_tool: Option<String>,
        /// HTTP method
        #[arg(long, default_value = "POST")]
        method: String,
        /// Override request path (defaults to the MCP server endpoint path)
        #[arg(long, value_name = "PATH")]
        path: Option<String>,
        /// Profile name (defaults to saved default profile or CX_PROFILE)
        #[arg(short, long, env = "CX_PROFILE", value_name = "NAME")]
        profile: Option<String>,
        /// Output JSON
        #[arg(long)]
        json: bool,
    },
    /// List live tools from an MCP server over the cx QUIC tunnel (zero local files)
    Tools {
        /// MCP server ID
        id: String,
        /// Profile name (defaults to saved default profile or CX_PROFILE)
        #[arg(short, long, env = "CX_PROFILE", value_name = "NAME")]
        profile: Option<String>,
        /// Output JSON
        #[arg(long)]
        json: bool,
    },
    /// Invoke a live tool on an MCP server over the cx QUIC tunnel
    Call {
        /// MCP server ID
        id: String,
        /// Tool name exposed by the MCP server
        tool: String,
        /// JSON object arguments string
        #[arg(long = "args", value_name = "JSON")]
        args_json: Option<String>,
        /// Key=value tool arguments (e.g. query=hello count=5)
        #[arg(value_name = "KEY=VALUE")]
        kv_args: Vec<String>,
        /// Profile name (defaults to saved default profile or CX_PROFILE)
        #[arg(short, long, env = "CX_PROFILE", value_name = "NAME")]
        profile: Option<String>,
        /// Output JSON
        #[arg(long)]
        json: bool,
    },
    /// Run a secretless 1:1 local stdio bridge for a single MCP server over cx QUIC tunnel
    Stdio {
        /// MCP server ID
        id: String,
        /// Profile name (defaults to saved default profile or CX_PROFILE)
        #[arg(short, long, env = "CX_PROFILE", value_name = "NAME")]
        profile: Option<String>,
    },
    /// Print secretless per-server MCP client snippets to stdout (writes zero local files)
    Config {
        /// Target client configuration format
        #[arg(value_enum)]
        client: crate::mcp::McpClientTarget,
        /// Optional MCP server ID (omit to print separate per-server entries for all enabled servers)
        id: Option<String>,
        /// Pin a specific profile in generated args (`--profile NAME`)
        #[arg(short, long, value_name = "NAME")]
        profile: Option<String>,
    },
    /// Internal runtime shim entrypoint invoked by activated shell `mcpx` wrapper
    #[command(name = "__shim-mcpx", hide = true)]
    ShimMcpx {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
}

pub fn resolve_manifest_file_arg(
    file: Option<PathBuf>,
    positional: Option<PathBuf>,
) -> anyhow::Result<PathBuf> {
    match (file, positional) {
        (Some(f), None) => Ok(f),
        (None, Some(p)) => Ok(p),
        (Some(_), Some(_)) => bail!("cannot specify manifest file both with `-f/--file` and positionally"),
        (None, None) => bail!(
            "missing provider manifest file path\n  hint: pass `<FILE>`, `-f <FILE>`, or `-` for stdin"
        ),
    }
}

pub fn resolve_provider_update_args(
    id_or_file: Option<String>,
    positional_file: Option<PathBuf>,
    file: Option<PathBuf>,
) -> anyhow::Result<(Option<String>, PathBuf)> {
    match (id_or_file, positional_file, file) {
        (Some(id), Some(pos), None) => Ok((Some(id), pos)),
        (Some(id), None, Some(f)) => Ok((Some(id), f)),
        (None, None, Some(f)) => Ok((None, f)),
        (Some(only_pos), None, None) => Ok((None, PathBuf::from(only_pos))),
        (None, None, None) => bail!(
            "missing provider manifest file path\n  hint: pass `[ID] -f <FILE>`, `[ID] <FILE>`, or `-f <FILE>` (or `-` for stdin)"
        ),
        (_, Some(_), Some(_)) => bail!("cannot specify manifest file both with `-f/--file` and positionally"),
        (None, Some(pos), None) => Ok((None, pos)),
    }
}

pub fn split_brace_aware_csv(raw_items: Vec<String>) -> Vec<String> {
    let mut out = Vec::new();
    for item in raw_items {
        let mut depth = 0usize;
        let mut start = 0usize;
        for (idx, ch) in item.char_indices() {
            match ch {
                '{' => depth += 1,
                '}' => depth = depth.saturating_sub(1),
                ',' if depth == 0 => {
                    let part = item[start..idx].trim();
                    if !part.is_empty() {
                        out.push(part.to_string());
                    }
                    start = idx + 1;
                }
                _ => {}
            }
        }
        let tail = item[start..].trim();
        if !tail.is_empty() {
            out.push(tail.to_string());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::{CommandFactory, error::ErrorKind};

    fn parse_exec_full(
        args: &[&str],
    ) -> Result<(Option<String>, ModeArg, bool, Vec<String>), clap::Error> {
        let mut full = vec!["cx", "exec"];
        full.extend_from_slice(args);
        let cli = Cli::try_parse_from(full)?;
        match cli.command {
            Commands::Exec {
                profile,
                mode,
                allow_host_keyring,
                cmd,
            } => Ok((profile, mode, allow_host_keyring, cmd)),
            other => panic!("expected Exec, got {other:?}"),
        }
    }

    fn parse_exec(args: &[&str]) -> Result<(Option<String>, ModeArg, Vec<String>), clap::Error> {
        let (profile, mode, _, cmd) = parse_exec_full(args)?;
        Ok((profile, mode, cmd))
    }

    #[test]
    fn cli_debug_assert_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn exec_without_double_dash_basic() {
        let (profile, mode, cmd) = parse_exec(&["gh", "api", "user"]).unwrap();
        assert_eq!(profile, None);
        assert_eq!(mode, ModeArg::Auto);
        assert_eq!(cmd, vec!["gh", "api", "user"]);
    }

    #[test]
    fn exec_with_profile_and_double_dash() {
        let (profile, mode, cmd) = parse_exec(&["-p", "dev", "--", "gh", "api", "user"]).unwrap();
        assert_eq!(profile.as_deref(), Some("dev"));
        assert_eq!(mode, ModeArg::Auto);
        assert_eq!(cmd, vec!["gh", "api", "user"]);
    }

    #[test]
    fn exec_with_profile_without_double_dash() {
        let (profile, mode, cmd) = parse_exec(&["-p", "dev", "gh", "api", "user"]).unwrap();
        assert_eq!(profile.as_deref(), Some("dev"));
        assert_eq!(mode, ModeArg::Auto);
        assert_eq!(cmd, vec!["gh", "api", "user"]);
    }

    #[test]
    fn exec_child_flags_without_double_dash() {
        let (profile, mode, cmd) =
            parse_exec(&["curl", "-s", "https://api.github.com/user"]).unwrap();
        assert_eq!(profile, None);
        assert_eq!(mode, ModeArg::Auto);
        assert_eq!(cmd, vec!["curl", "-s", "https://api.github.com/user"]);
    }

    #[test]
    fn exec_child_has_p_and_h_flags_without_double_dash() {
        let (profile, _, cmd) = parse_exec(&["mkdir", "-p", "/tmp/a/b"]).unwrap();
        assert_eq!(profile, None);
        assert_eq!(cmd, vec!["mkdir", "-p", "/tmp/a/b"]);

        let (profile, _, cmd) = parse_exec(&["curl", "-h"]).unwrap();
        assert_eq!(profile, None);
        assert_eq!(cmd, vec!["curl", "-h"]);

        let (profile, _, cmd) = parse_exec(&["curl", "--help"]).unwrap();
        assert_eq!(profile, None);
        assert_eq!(cmd, vec!["curl", "--help"]);

        let (profile, mode, cmd) = parse_exec(&[
            "-p",
            "dev",
            "--mode",
            "proxy",
            "ssh",
            "-p",
            "2222",
            "--mode",
            "foo",
            "-h",
        ])
        .unwrap();
        assert_eq!(profile.as_deref(), Some("dev"));
        assert_eq!(mode, ModeArg::Proxy);
        assert_eq!(cmd, vec!["ssh", "-p", "2222", "--mode", "foo", "-h"]);
    }

    #[test]
    fn exec_own_help_still_works() {
        let err = parse_exec(&["-h"]).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::DisplayHelp);
        let err = parse_exec(&["--help"]).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::DisplayHelp);
    }

    #[test]
    fn exec_preserves_inner_double_dash() {
        let (_, _, cmd) = parse_exec(&["git", "checkout", "--", "src/main.rs"]).unwrap();
        assert_eq!(cmd, vec!["git", "checkout", "--", "src/main.rs"]);

        let (profile, _, cmd) =
            parse_exec(&["-p", "dev", "--", "git", "checkout", "--", "src/main.rs"]).unwrap();
        assert_eq!(profile.as_deref(), Some("dev"));
        assert_eq!(cmd, vec!["git", "checkout", "--", "src/main.rs"]);
    }

    #[test]
    fn exec_double_dash_with_hyphen_leading_command() {
        let (profile, _, cmd) = parse_exec(&["--", "-weird", "-p", "foo"]).unwrap();
        assert_eq!(profile, None);
        assert_eq!(cmd, vec!["-weird", "-p", "foo"]);
    }

    #[test]
    fn exec_missing_command_errors() {
        assert!(parse_exec(&[]).is_err());
        assert!(parse_exec(&["--"]).is_err());
        assert!(parse_exec(&["-p", "dev"]).is_err());
        assert!(parse_exec(&["-p", "dev", "--"]).is_err());
    }

    #[test]
    fn exec_unknown_flag_before_command_errors() {
        let res = parse_exec(&["--prof", "dev", "gh", "api", "user"]);
        assert!(res.is_err(), "expected error for unknown flag --prof, got {res:?}");

        let res = parse_exec(&["-x", "gh", "api", "user"]);
        assert!(res.is_err(), "expected error for unknown short flag -x, got {res:?}");

        let res = parse_exec(&["--mode", "invalid", "gh", "api", "user"]);
        assert!(res.is_err(), "expected error for invalid --mode value, got {res:?}");
    }

    #[test]
    fn exec_equals_flags_and_complex_child_args() {
        let (profile, mode, cmd) = parse_exec(&[
            "--profile=staging",
            "--mode=netns",
            "curl",
            "-sSL",
            "-H",
            "Accept: application/json",
            "-p",
            "https://api.github.com/user",
        ])
        .unwrap();
        assert_eq!(profile.as_deref(), Some("staging"));
        assert_eq!(mode, ModeArg::Netns);
        assert_eq!(
            cmd,
            vec![
                "curl",
                "-sSL",
                "-H",
                "Accept: application/json",
                "-p",
                "https://api.github.com/user"
            ]
        );
    }

    #[test]
    fn exec_child_version_flag_passes_through() {
        let (_, _, cmd) = parse_exec(&["curl", "-V"]).unwrap();
        assert_eq!(cmd, vec!["curl", "-V"]);

        let (_, _, cmd) = parse_exec(&["git", "--version"]).unwrap();
        assert_eq!(cmd, vec!["git", "--version"]);
    }

    #[test]
    fn exec_profile_and_double_dash_with_hyphen_command() {
        let (profile, mode, cmd) =
            parse_exec(&["-p", "dev", "--mode", "proxy", "--", "--weird-bin", "-p", "-h"]).unwrap();
        assert_eq!(profile.as_deref(), Some("dev"));
        assert_eq!(mode, ModeArg::Proxy);
        assert_eq!(cmd, vec!["--weird-bin", "-p", "-h"]);
    }

    #[test]
    fn exec_shell_command_with_flags() {
        let (profile, _, cmd) =
            parse_exec(&["-p", "dev", "sh", "-c", "curl -s https://api.github.com/user"]).unwrap();
        assert_eq!(profile.as_deref(), Some("dev"));
        assert_eq!(cmd, vec!["sh", "-c", "curl -s https://api.github.com/user"]);
    }

    #[test]
    fn token_and_key_lifecycle_subcommands_parse() {
        let cli = Cli::try_parse_from(["cx", "token", "list"]).unwrap();
        assert!(matches!(
            cli.command,
            Commands::Token {
                action: TokenAction::List { json: false }
            }
        ));

        let cli = Cli::try_parse_from(["cx", "token", "list", "--json"]).unwrap();
        assert!(matches!(
            cli.command,
            Commands::Token {
                action: TokenAction::List { json: true }
            }
        ));

        let cli = Cli::try_parse_from(["cx", "token", "revoke", "tok-123"]).unwrap();
        match cli.command {
            Commands::Token {
                action: TokenAction::Revoke { id },
            } => assert_eq!(id, "tok-123"),
            other => panic!("unexpected: {other:?}"),
        }

        let cli = Cli::try_parse_from(["cx", "key", "list"]).unwrap();
        match cli.command {
            Commands::Key {
                action: KeyAction::List { profile, json },
            } => {
                assert_eq!(profile, None);
                assert!(!json);
            }
            other => panic!("unexpected: {other:?}"),
        }

        let cli = Cli::try_parse_from(["cx", "key", "list", "--profile", "dev", "--json"]).unwrap();
        match cli.command {
            Commands::Key {
                action: KeyAction::List { profile, json },
            } => {
                assert_eq!(profile.as_deref(), Some("dev"));
                assert!(json);
            }
            other => panic!("unexpected: {other:?}"),
        }

        let cli = Cli::try_parse_from(["cx", "key", "list", "-p", "prod"]).unwrap();
        match cli.command {
            Commands::Key {
                action: KeyAction::List { profile, .. },
            } => assert_eq!(profile.as_deref(), Some("prod")),
            other => panic!("unexpected: {other:?}"),
        }

        let cli = Cli::try_parse_from(["cx", "key", "revoke", "vk-456"]).unwrap();
        match cli.command {
            Commands::Key {
                action: KeyAction::Revoke { id },
            } => assert_eq!(id, "vk-456"),
            other => panic!("unexpected: {other:?}"),
        }

        let cli = Cli::try_parse_from(["cx", "completions", "fish"]).unwrap();
        assert!(matches!(
            cli.command,
            Commands::Completions {
                shell: ShellArg::Fish
            }
        ));
    }

    #[test]
    fn exec_allow_host_keyring_flag_before_and_after_command() {
        let (_, _, allow, cmd) = parse_exec_full(&["--allow-host-keyring", "gh", "auth", "status"]).unwrap();
        assert!(allow);
        assert_eq!(cmd, vec!["gh", "auth", "status"]);

        let (_, _, allow, cmd) = parse_exec_full(&["gh", "auth", "status", "--allow-host-keyring"]).unwrap();
        assert!(!allow);
        assert_eq!(cmd, vec!["gh", "auth", "status", "--allow-host-keyring"]);
    }

    #[test]
    fn console_management_subcommands_parse_cleanly() {
        let cli = Cli::try_parse_from(["cx", "status", "-p", "dev", "--json"]).unwrap();
        assert!(matches!(cli.command, Commands::Status { profile: Some(_), json: true }));

        let cli = Cli::try_parse_from([
            "cx", "profile", "create", "dev", "--groups", "eng,ops", "--fallback", "deny",
            "--deny-hosts", "evil.com,bad.org", "--json",
        ]).unwrap();
        match cli.command {
            Commands::Profile {
                action: ProfileAction::Create { name, groups, fallback, deny_hosts, json, .. },
            } => {
                assert_eq!(name.as_deref(), Some("dev"));
                assert_eq!(groups.unwrap(), vec!["eng", "ops"]);
                assert_eq!(fallback, Some(FallbackArg::Deny));
                assert_eq!(deny_hosts.unwrap(), vec!["evil.com", "bad.org"]);
                assert!(json);
            }
            other => panic!("unexpected: {other:?}"),
        }

        let cli = Cli::try_parse_from([
            "cx", "profile", "update", "dev", "--clear-groups", "--add-deny-host", "a.com",
            "--remove-deny-host", "b.com",
        ]).unwrap();
        assert!(matches!(cli.command, Commands::Profile { action: ProfileAction::Update { clear_groups: true, .. } }));

        // Conflicting --groups and --clear-groups rejected
        assert!(Cli::try_parse_from(["cx", "profile", "update", "dev", "--groups", "eng", "--clear-groups"]).is_err());

        // Provider validate/update positional & -f combinations
        let cli = Cli::try_parse_from(["cx", "provider", "validate", "-"]).unwrap();
        match cli.command {
            Commands::Provider {
                action: ProviderAction::Validate { file, positional_file, .. },
            } => assert_eq!(resolve_manifest_file_arg(file, positional_file).unwrap(), PathBuf::from("-")),
            other => panic!("unexpected: {other:?}"),
        }

        for (args, exp_id, exp_file) in [
            (&["my-id", "-f", "p.toml"][..], Some("my-id"), "p.toml"),
            (&["my-id", "p.toml"][..], Some("my-id"), "p.toml"),
            (&["-f", "p.toml"][..], None, "p.toml"),
            (&["p.toml"][..], None, "p.toml"),
            (&["-"][..], None, "-"),
        ] {
            let mut full = vec!["cx", "provider", "update"];
            full.extend_from_slice(args);
            let cli = Cli::try_parse_from(full).unwrap();
            match cli.command {
                Commands::Provider {
                    action: ProviderAction::Update { id_or_file, positional_file, file, .. },
                } => {
                    let (id, path) = resolve_provider_update_args(id_or_file, positional_file, file).unwrap();
                    assert_eq!(id.as_deref(), exp_id);
                    assert_eq!(path, PathBuf::from(exp_file));
                }
                other => panic!("unexpected: {other:?}"),
            }
        }

        // Platform update --allow-insecure-http true/false
        let cli = Cli::try_parse_from([
            "cx", "platform", "update", "github", "-p", "dev", "--allow-insecure-http", "true",
        ]).unwrap();
        assert!(matches!(
            cli.command,
            Commands::Platform { action: PlatformAction::Update { allow_insecure_http: Some(true), .. } }
        ));

        // Platform bind-secret conflicts
        assert!(Cli::try_parse_from([
            "cx", "platform", "bind-secret", "github", "--slot", "token", "--scope", "shared", "--env", "GH_TOKEN",
        ]).is_err());
        assert!(Cli::try_parse_from([
            "cx", "platform", "bind-secret", "github", "--slot", "token",
        ]).is_err());
        assert!(Cli::try_parse_from([
            "cx", "platform", "bind-secret", "github", "--slot", "token", "--env", "GH_TOKEN",
        ]).is_ok());

        // Rule add/move
        let cli = Cli::try_parse_from([
            "cx", "rule", "add", "--effect", "allow", "--methods", "GET,POST",
            "--hosts", "api.github.com", "--paths", "/repos/{a,b}/**,/user", "--at", "1",
        ]).unwrap();
        match cli.command {
            Commands::Rule { action: RuleAction::Add { paths, at, .. } } => {
                assert_eq!(
                    split_brace_aware_csv(paths.unwrap()),
                    vec!["/repos/{a,b}/**", "/user"]
                );
                assert_eq!(at, Some(1));
            }
            other => panic!("unexpected: {other:?}"),
        }

        // Secret set & delete
        let cli = Cli::try_parse_from([
            "cx", "rule", "add", "--effect", "allow", "--hosts", "s3.us-east-1.amazonaws.com",
            "--aws-actions", "Get*,List*,Describe*",
        ]).unwrap();
        match cli.command {
            Commands::Rule { action: RuleAction::Add { aws_actions, .. } } => {
                assert_eq!(
                    aws_actions,
                    Some(vec!["Get*".to_string(), "List*".to_string(), "Describe*".to_string()])
                );
            }
            other => panic!("unexpected: {other:?}"),
        }
        let cli = Cli::try_parse_from(["cx", "rule", "update", "2", "--aws-actions", "s3:Get*"]).unwrap();
        assert!(matches!(
            cli.command,
            Commands::Rule { action: RuleAction::Update { aws_actions: Some(_), .. } }
        ));

        // Secret set & delete
        let cli = Cli::try_parse_from([
            "cx", "secret", "set", "dev/github", "--scope", "shared", "--stdin", "--slot", "token",
        ]).unwrap();
        assert!(matches!(
            cli.command,
            Commands::Secret { action: SecretAction::Set { scope: SecretScopeArg::Shared, stdin: true, .. } }
        ));

        // Audit list conflicts
        assert!(Cli::try_parse_from(["cx", "audit", "list", "-p", "dev", "--all-profiles"]).is_err());
        assert!(Cli::try_parse_from(["cx", "audit", "list", "--json", "--csv"]).is_err());
        let cli = Cli::try_parse_from([
            "cx", "audit", "list", "--all-profiles", "--decision", "deny", "--limit", "100", "--csv",
        ]).unwrap();
        assert!(matches!(
            cli.command,
            Commands::Audit { action: AuditAction::List { all_profiles: true, decision: Some(DecisionArg::Deny), limit: 100, csv: true, .. } }
        ));

        // Activate & Daemon subcommands
        let cli = Cli::try_parse_from([
            "cx", "activate", "bash", "-p", "dev", "--soft", "--timeout-secs", "4",
        ]).unwrap();
        assert!(matches!(
            cli.command,
            Commands::Activate { shell: ShellArg::Bash, profile: Some(_), soft: true, timeout_secs: Some(4) }
        ));
        assert!(Cli::try_parse_from(["cx", "daemon", "status", "--json"]).is_ok());
        assert!(Cli::try_parse_from(["cx", "daemon", "stop", "--all"]).is_ok());
        assert!(Cli::try_parse_from(["cx", "daemon", "stop", "-p", "dev", "--all"]).is_err());
    }
}
