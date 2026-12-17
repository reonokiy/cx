use clap::Parser;
use cx_cli::cli::{Cli, Commands, KeyAction, ProfileAction, TokenAction};
use cx_cli::commands::{
    cmd_doctor, cmd_exec, cmd_git_credential, cmd_key_create, cmd_key_list, cmd_key_revoke,
    cmd_login, cmd_logout, cmd_profile_list, cmd_profile_use, cmd_token_create, cmd_token_list,
    cmd_token_revoke, cmd_whoami,
};
use cx_cli::completions::generate_completions;
use cx_cli::netns::{run_netns_init, run_netns_probe};
use tracing_subscriber::EnvFilter;

fn main() {
    // CRITICAL: Run `__netns-init` strictly single-threaded BEFORE constructing Tokio runtime!
    let cli = Cli::parse();
    if let Commands::NetnsInit {
        sock_fd,
        resolv,
        nsswitch,
        mask_file,
        mask_dir,
        cmd,
    } = cli.command
    {
        if let Err(e) = run_netns_init(
            sock_fd,
            &resolv,
            &nsswitch,
            mask_file.as_deref(),
            mask_dir.as_deref(),
            &cmd,
        ) {
            eprintln!("cx error: {e:#}");
            std::process::exit(126);
        }
        return;
    }

    if matches!(cli.command, Commands::NetnsProbe) {
        if let Err(e) = run_netns_probe() {
            eprintln!("{e:#}");
            std::process::exit(1);
        }
        return;
    }

    if let Commands::GitCredential { op } = cli.command {
        cmd_git_credential(op.as_deref());
        return;
    }

    if let Commands::Completions { shell } = cli.command {
        print!("{}", generate_completions(shell));
        return;
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn")),
        )
        .with_writer(std::io::stderr)
        .init();

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("failed to build tokio runtime");

    let res = rt.block_on(async move {
        match cli.command {
            Commands::Login {
                server,
                token,
                quic_ca,
                default_profile,
            } => {
                cmd_login(server, token, quic_ca, default_profile).await?;
                Ok::<i32, anyhow::Error>(0)
            }
            Commands::Logout => {
                cmd_logout()?;
                Ok(0)
            }
            Commands::Whoami => {
                cmd_whoami().await?;
                Ok(0)
            }
            Commands::Profile {
                action: ProfileAction::List,
            } => {
                cmd_profile_list().await?;
                Ok(0)
            }
            Commands::Profile {
                action: ProfileAction::Use { name },
            } => {
                cmd_profile_use(name).await?;
                Ok(0)
            }
            Commands::Key {
                action:
                    KeyAction::Create {
                        profile,
                        platform,
                        ttl_secs,
                    },
            } => {
                cmd_key_create(profile, platform, ttl_secs).await?;
                Ok(0)
            }
            Commands::Key {
                action: KeyAction::List { profile },
            } => {
                cmd_key_list(profile).await?;
                Ok(0)
            }
            Commands::Key {
                action: KeyAction::Revoke { id },
            } => {
                cmd_key_revoke(id).await?;
                Ok(0)
            }
            Commands::Token {
                action:
                    TokenAction::Create {
                        name,
                        profiles,
                        ttl_secs,
                    },
            } => {
                cmd_token_create(name, profiles, ttl_secs).await?;
                Ok(0)
            }
            Commands::Token {
                action: TokenAction::List,
            } => {
                cmd_token_list().await?;
                Ok(0)
            }
            Commands::Token {
                action: TokenAction::Revoke { id },
            } => {
                cmd_token_revoke(id).await?;
                Ok(0)
            }
            Commands::Exec {
                profile,
                mode,
                allow_host_keyring,
                cmd,
            } => cmd_exec(profile, mode.into(), allow_host_keyring, cmd).await,
            Commands::Doctor => {
                cmd_doctor().await?;
                Ok(0)
            }
            Commands::Completions { .. }
            | Commands::GitCredential { .. }
            | Commands::NetnsInit { .. }
            | Commands::NetnsProbe => unreachable!(),
        }
    });

    match res {
        Ok(code) => std::process::exit(code),
        Err(e) => {
            eprintln!("cx error: {e:#}");
            std::process::exit(1);
        }
    }
}
