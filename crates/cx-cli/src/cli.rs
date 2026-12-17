use std::os::fd::RawFd;
use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};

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
        cx profile list\n  \
        cx profile use dev\n  \
        cx exec gh api user\n  \
        cx exec -p dev -- curl -s https://api.github.com/user\n  \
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
        #[arg(long, value_name = "PATH", value_hint = clap::ValueHint::FilePath)]
        quic_ca: Option<PathBuf>,
        /// Default profile to activate after login
        #[arg(long, value_name = "NAME")]
        default_profile: Option<String>,
    },
    /// Remove local cx credentials from this machine
    Logout,
    /// Show the currently authenticated identity, server, and default profile
    Whoami,
    /// List accessible profiles or switch the default profile
    Profile {
        #[command(subcommand)]
        action: ProfileAction,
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
        #[arg(
            trailing_var_arg = true,
            required = true,
            value_name = "CMD"
        )]
        cmd: Vec<String>,
    },
    /// Check Linux NetNS, /dev/net/tun, AppArmor, QUIC CA, and server connectivity
    Doctor,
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
    GitCredential {
        op: Option<String>,
    },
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
}

#[derive(Debug, Subcommand)]
pub enum ProfileAction {
    /// List profiles accessible to your account
    List,
    /// Set the default profile used by `cx exec` and `cx key create`
    #[command(after_help = "Example:\n  cx profile use dev")]
    Use {
        /// Name of the profile to set as default
        name: String,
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
    },
    /// List your issued scoped personal access tokens (PATs)
    List,
    /// Revoke a scoped personal access token (PAT) by its ID
    #[command(after_help = "Example:\n  cx token revoke <token-id>")]
    Revoke {
        /// Token ID (find IDs with `cx token list`)
        id: String,
    },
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
                action: TokenAction::List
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
                action: KeyAction::List { profile },
            } => assert_eq!(profile, None),
            other => panic!("unexpected: {other:?}"),
        }

        let cli = Cli::try_parse_from(["cx", "key", "list", "--profile", "dev"]).unwrap();
        match cli.command {
            Commands::Key {
                action: KeyAction::List { profile },
            } => assert_eq!(profile.as_deref(), Some("dev")),
            other => panic!("unexpected: {other:?}"),
        }

        let cli = Cli::try_parse_from(["cx", "key", "list", "-p", "prod"]).unwrap();
        match cli.command {
            Commands::Key {
                action: KeyAction::List { profile },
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
}
