use clap::Parser;
use cx_cli::cli::{
    AuditAction, Cli, Commands, DaemonAction, KeyAction, McpAction, McpRuleAction, PlatformAction,
    ProfileAction, ProviderAction, RuleAction, SecretAction, SessionAction, TokenAction,
    resolve_manifest_file_arg, resolve_provider_update_args, split_brace_aware_csv,
};
use cx_cli::commands::{
    cmd_doctor, cmd_exec, cmd_git_credential, cmd_key_create, cmd_key_list, cmd_key_revoke,
    cmd_login, cmd_logout, cmd_profile_list, cmd_profile_use, cmd_token_create, cmd_token_list,
    cmd_token_revoke, cmd_whoami,
};
use cx_cli::completions::generate_completions;
use cx_cli::daemon::{
    cmd_activate, cmd_daemon_restart, cmd_daemon_start, cmd_daemon_status, cmd_daemon_stop,
    run_daemon_serve,
};
use cx_cli::manage_ops::{
    AuditListOpts, SecretSetOpts, cmd_audit_list, cmd_audit_show, cmd_secret_delete,
    cmd_secret_list, cmd_secret_set, cmd_session_revoke, cmd_status,
};
use cx_cli::manage_platform::{
    PlatformAddOpts, PlatformBindSecretOpts, PlatformSimulateOpts, PlatformUpdateOpts,
    RuleAddOpts, RuleUpdateOpts, SecretBindTarget, cmd_platform_add, cmd_platform_bind_secret,
    cmd_platform_list, cmd_platform_remove, cmd_platform_show, cmd_platform_simulate,
    cmd_platform_update, cmd_rule_add_with_aws, cmd_rule_clear, cmd_rule_list, cmd_rule_move,
    cmd_rule_remove, cmd_rule_update_with_aws,
};
use cx_cli::manage_profile::{
    ProfileCreateOpts, ProfileUpdateOpts, cmd_profile_create, cmd_profile_delete,
    cmd_profile_show, cmd_profile_update, cmd_provider_apply, cmd_provider_create,
    cmd_provider_delete, cmd_provider_list, cmd_provider_show, cmd_provider_update,
    cmd_provider_validate,
};
use cx_cli::mcp::{
    McpAddOpts, McpCallOpts, McpRuleAddOpts, McpSimulateOpts, McpUpdateOpts, cmd_mcp_add,
    cmd_mcp_call, cmd_mcp_config, cmd_mcp_list, cmd_mcp_remove, cmd_mcp_rule_add,
    cmd_mcp_rule_clear, cmd_mcp_rule_list, cmd_mcp_rule_preset, cmd_mcp_rule_remove, cmd_mcp_show,
    cmd_mcp_simulate, cmd_mcp_stdio, cmd_mcp_tools, cmd_mcp_update, cmd_shim_mcpx,
};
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

    let res = rt.block_on(async move { dispatch_command(cli.command).await });

    match res {
        Ok(code) => std::process::exit(code),
        Err(e) => {
            eprintln!("cx error: {e:#}");
            std::process::exit(1);
        }
    }
}

async fn dispatch_command(command: Commands) -> anyhow::Result<i32> {
    match command {
        Commands::Login {
            server,
            token,
            quic_ca,
            default_profile,
        } => {
            cmd_login(server, token, quic_ca, default_profile).await?;
            Ok(0)
        }
        Commands::Logout => {
            cmd_logout().await?;
            Ok(0)
        }
        Commands::Whoami { json } => {
            cmd_whoami(json).await?;
            Ok(0)
        }
        Commands::Status { profile, json } => {
            cmd_status(profile, json).await?;
            Ok(0)
        }
        Commands::Profile { action } => {
            dispatch_profile(action).await?;
            Ok(0)
        }
        Commands::Provider { action } => {
            dispatch_provider(action).await?;
            Ok(0)
        }
        Commands::Platform { action } => {
            dispatch_platform(action).await?;
            Ok(0)
        }
        Commands::Rule { action } => {
            dispatch_rule(action).await?;
            Ok(0)
        }
        Commands::Secret { action } => {
            dispatch_secret(action).await?;
            Ok(0)
        }
        Commands::Key { action } => {
            dispatch_key(action).await?;
            Ok(0)
        }
        Commands::Token { action } => {
            dispatch_token(action).await?;
            Ok(0)
        }
        Commands::Audit { action } => {
            dispatch_audit(action).await?;
            Ok(0)
        }
        Commands::Session {
            action: SessionAction::Revoke { session_id },
        } => {
            cmd_session_revoke(session_id).await?;
            Ok(0)
        }
        Commands::Activate {
            shell,
            profile,
            soft,
            timeout_secs,
        } => cmd_activate(shell, profile, soft, timeout_secs).await,
        Commands::Daemon { action } => {
            dispatch_daemon(action).await?;
            Ok(0)
        }
        Commands::Mcp { action } => {
            dispatch_mcp(action).await?;
            Ok(0)
        }
        Commands::DaemonServe {
            dir,
            profile,
            connect_timeout_secs,
        } => {
            run_daemon_serve(dir, profile, connect_timeout_secs).await?;
            Ok(0)
        }
        Commands::Exec {
            profile,
            mode,
            allow_host_keyring,
            cmd,
        } => cmd_exec(profile, mode.into(), allow_host_keyring, cmd).await,
        Commands::Doctor { json } => {
            cmd_doctor(json).await?;
            Ok(0)
        }
        Commands::Completions { .. }
        | Commands::GitCredential { .. }
        | Commands::NetnsInit { .. }
        | Commands::NetnsProbe => unreachable!(),
    }
}

async fn dispatch_profile(action: ProfileAction) -> anyhow::Result<()> {
    match action {
        ProfileAction::List { json } => cmd_profile_list(json).await,
        ProfileAction::Use { name } => cmd_profile_use(name).await,
        ProfileAction::Show { name, export, json } => cmd_profile_show(name, export, json).await,
        ProfileAction::Create {
            name,
            description,
            groups,
            users,
            fallback,
            deny_hosts,
            from_json,
            json,
        } => {
            cmd_profile_create(ProfileCreateOpts {
                name,
                description,
                groups,
                users,
                fallback: fallback.map(Into::into),
                deny_hosts,
                from_json,
                json,
            })
            .await
        }
        ProfileAction::Update {
            name,
            description,
            groups,
            clear_groups,
            users,
            clear_users,
            fallback,
            deny_hosts,
            add_deny_hosts,
            remove_deny_hosts,
            clear_deny_hosts,
            from_json,
            json,
        } => {
            cmd_profile_update(ProfileUpdateOpts {
                name,
                description,
                groups,
                clear_groups,
                users,
                clear_users,
                fallback: fallback.map(Into::into),
                deny_hosts,
                add_deny_hosts,
                remove_deny_hosts,
                clear_deny_hosts,
                from_json,
                json,
            })
            .await
        }
        ProfileAction::Delete { name } => cmd_profile_delete(name).await,
    }
}

async fn dispatch_provider(action: ProviderAction) -> anyhow::Result<()> {
    match action {
        ProviderAction::List { source, json } => {
            cmd_provider_list(source.map(Into::into), json).await
        }
        ProviderAction::Show { id, toml, json } => cmd_provider_show(id, toml, json).await,
        ProviderAction::Validate {
            file,
            positional_file,
            json,
        } => {
            let path = resolve_manifest_file_arg(file, positional_file)?;
            cmd_provider_validate(path, json).await
        }
        ProviderAction::Create {
            file,
            positional_file,
            json,
        } => {
            let path = resolve_manifest_file_arg(file, positional_file)?;
            cmd_provider_create(path, json).await
        }
        ProviderAction::Update {
            id_or_file,
            positional_file,
            file,
            json,
        } => {
            let (id, path) = resolve_provider_update_args(id_or_file, positional_file, file)?;
            cmd_provider_update(id, path, json).await
        }
        ProviderAction::Apply {
            file,
            positional_file,
            json,
        } => {
            let path = resolve_manifest_file_arg(file, positional_file)?;
            cmd_provider_apply(path, json).await
        }
        ProviderAction::Delete { id } => cmd_provider_delete(id).await,
    }
}

async fn dispatch_platform(action: PlatformAction) -> anyhow::Result<()> {
    match action {
        PlatformAction::List { profile, json } => cmd_platform_list(profile, json).await,
        PlatformAction::Show {
            platform_id,
            profile,
            json,
        } => cmd_platform_show(platform_id, profile, json).await,
        PlatformAction::Add {
            provider_id,
            profile,
            id,
            params,
            preset,
            secret_scope,
            secret_name,
            inject_hosts,
            passthrough_hosts,
            passthrough_ports,
            allow_insecure_http,
            json,
        } => {
            cmd_platform_add(PlatformAddOpts {
                provider_id,
                profile,
                id,
                params,
                preset,
                secret_scope: secret_scope.map(Into::into),
                secret_name,
                inject_hosts,
                passthrough_hosts,
                passthrough_ports,
                allow_insecure_http,
                json,
            })
            .await
        }
        PlatformAction::Update {
            platform_id,
            profile,
            preset,
            params,
            unset_params,
            inject_hosts,
            reset_inject_hosts,
            passthrough_hosts,
            reset_passthrough_hosts,
            passthrough_ports,
            reset_passthrough_ports,
            allow_insecure_http,
            json,
        } => {
            cmd_platform_update(PlatformUpdateOpts {
                platform_id,
                profile,
                preset,
                params,
                unset_params,
                inject_hosts,
                reset_inject_hosts,
                passthrough_hosts,
                reset_passthrough_hosts,
                passthrough_ports,
                reset_passthrough_ports,
                allow_insecure_http,
                json,
            })
            .await
        }
        PlatformAction::BindSecret {
            platform_id,
            profile,
            slot,
            scope,
            name,
            field,
            env,
            json,
        } => {
            let target = match (scope, env) {
                (Some(sc), None) => SecretBindTarget::Db {
                    scope: sc.into(),
                    name,
                    field,
                },
                (None, Some(var)) => SecretBindTarget::Env { var },
                _ => unreachable!("clap enforces exactly one of --scope or --env"),
            };
            cmd_platform_bind_secret(PlatformBindSecretOpts {
                platform_id,
                profile,
                slot,
                target,
                json,
            })
            .await
        }
        PlatformAction::Remove {
            platform_id,
            profile,
        } => cmd_platform_remove(platform_id, profile).await,
        PlatformAction::Simulate {
            platform_id,
            profile,
            method,
            host,
            path,
            mcp_method,
            mcp_tool,
            json,
        } => {
            cmd_platform_simulate(PlatformSimulateOpts {
                platform_id,
                profile,
                method,
                host,
                path,
                mcp_method,
                mcp_tool,
                json,
            })
            .await
        }
    }
}

async fn dispatch_rule(action: RuleAction) -> anyhow::Result<()> {
    match action {
        RuleAction::List {
            profile,
            platform,
            include_preset,
            json,
        } => cmd_rule_list(profile, platform, include_preset, json).await,
        RuleAction::Add {
            profile,
            platform,
            effect,
            methods,
            hosts,
            paths,
            mcp_methods,
            mcp_tools,
            aws_actions,
            at,
            json,
        } => {
            cmd_rule_add_with_aws(
                RuleAddOpts {
                    profile,
                    platform,
                    effect: effect.into(),
                    methods,
                    hosts,
                    paths: paths.map(split_brace_aware_csv),
                    mcp_methods: mcp_methods.map(split_brace_aware_csv),
                    mcp_tools: mcp_tools.map(split_brace_aware_csv),
                    at,
                    json,
                },
                aws_actions,
            )
            .await
        }
        RuleAction::Update {
            index,
            profile,
            platform,
            effect,
            methods,
            hosts,
            paths,
            mcp_methods,
            mcp_tools,
            aws_actions,
            json,
        } => {
            cmd_rule_update_with_aws(
                RuleUpdateOpts {
                    index,
                    profile,
                    platform,
                    effect: effect.map(Into::into),
                    methods,
                    hosts,
                    paths: paths.map(split_brace_aware_csv),
                    mcp_methods: mcp_methods.map(split_brace_aware_csv),
                    mcp_tools: mcp_tools.map(split_brace_aware_csv),
                    json,
                },
                aws_actions,
            )
            .await
        }
        RuleAction::Move {
            from_index,
            to_index,
            profile,
            platform,
            json,
        } => cmd_rule_move(from_index, to_index, profile, platform, json).await,
        RuleAction::Remove {
            index,
            profile,
            platform,
            json,
        } => cmd_rule_remove(index, profile, platform, json).await,
        RuleAction::Clear { profile, platform } => cmd_rule_clear(profile, platform).await,
    }
}

async fn dispatch_secret(action: SecretAction) -> anyhow::Result<()> {
    match action {
        SecretAction::List { scope, json } => cmd_secret_list(scope.map(Into::into), json).await,
        SecretAction::Set {
            name,
            scope,
            fields,
            field_files,
            stdin,
            slot,
        } => {
            cmd_secret_set(SecretSetOpts {
                name,
                scope: scope.into(),
                fields,
                field_files,
                stdin,
                slot,
            })
            .await
        }
        SecretAction::Delete { name, scope } => cmd_secret_delete(name, scope.into()).await,
    }
}

async fn dispatch_key(action: KeyAction) -> anyhow::Result<()> {
    match action {
        KeyAction::Create {
            profile,
            platform,
            ttl_secs,
            json,
        } => cmd_key_create(profile, platform, ttl_secs, json).await,
        KeyAction::List { profile, json } => cmd_key_list(profile, json).await,
        KeyAction::Revoke { id } => cmd_key_revoke(id).await,
    }
}

async fn dispatch_token(action: TokenAction) -> anyhow::Result<()> {
    match action {
        TokenAction::Create {
            name,
            profiles,
            ttl_secs,
            json,
        } => cmd_token_create(name, profiles, ttl_secs, json).await,
        TokenAction::List { json } => cmd_token_list(json).await,
        TokenAction::Revoke { id } => cmd_token_revoke(id).await,
    }
}

async fn dispatch_audit(action: AuditAction) -> anyhow::Result<()> {
    match action {
        AuditAction::List {
            profile,
            all_profiles,
            platform,
            decision,
            search,
            before,
            limit,
            json,
            csv,
        } => {
            cmd_audit_list(AuditListOpts {
                profile,
                all_profiles,
                platform,
                decision: decision.map(|d| d.as_str().to_string()),
                search,
                before,
                limit,
                json,
                csv,
            })
            .await
        }
        AuditAction::Show { event_id, json } => cmd_audit_show(event_id, json).await,
    }
}

async fn dispatch_daemon(action: DaemonAction) -> anyhow::Result<()> {
    match action {
        DaemonAction::Status { profile, json } => cmd_daemon_status(profile, json).await,
        DaemonAction::Start { profile, json } => cmd_daemon_start(profile, json).await,
        DaemonAction::Stop { profile, all } => cmd_daemon_stop(profile, all).await,
        DaemonAction::Restart { profile, json } => cmd_daemon_restart(profile, json).await,
    }
}

async fn dispatch_mcp(action: McpAction) -> anyhow::Result<()> {
    match action {
        McpAction::List { profile, json } => cmd_mcp_list(profile, json).await,
        McpAction::Show {
            id,
            profile,
            export,
            json,
        } => cmd_mcp_show(id, profile, export, json).await,
        McpAction::Add {
            id,
            url,
            name,
            description,
            auth_mode,
            auth_header,
            auth_scheme,
            secret_scope,
            secret_name,
            secret_field,
            secret_env,
            secret_value_stdin,
            secret_value_env,
            preset,
            protocol,
            allow_insecure_http,
            disabled,
            profile,
            json,
        } => {
            cmd_mcp_add(McpAddOpts {
                id,
                url,
                name,
                description,
                auth_mode: auth_mode.into(),
                auth_header,
                auth_scheme,
                secret_scope: secret_scope.map(Into::into),
                secret_name,
                secret_field,
                secret_env,
                secret_value_stdin,
                secret_value_env,
                preset,
                protocol,
                allow_insecure_http,
                enabled: !disabled,
                profile,
                json,
            })
            .await
        }
        McpAction::Update {
            id,
            url,
            name,
            description,
            auth_mode,
            auth_header,
            auth_scheme,
            secret_scope,
            secret_name,
            secret_field,
            secret_env,
            secret_value_stdin,
            secret_value_env,
            clear_secret,
            preset,
            protocol,
            allow_insecure_http,
            enable,
            disable,
            profile,
            json,
        } => {
            let enabled = if enable {
                Some(true)
            } else if disable {
                Some(false)
            } else {
                None
            };
            cmd_mcp_update(McpUpdateOpts {
                id,
                url,
                name,
                description,
                auth_mode: auth_mode.map(Into::into),
                auth_header,
                auth_scheme,
                secret_scope: secret_scope.map(Into::into),
                secret_name,
                secret_field,
                secret_env,
                secret_value_stdin,
                secret_value_env,
                clear_secret,
                preset,
                protocol,
                allow_insecure_http,
                enabled,
                profile,
                json,
            })
            .await
        }
        McpAction::Remove { id, profile } => cmd_mcp_remove(id, profile).await,
        McpAction::Rule { action } => dispatch_mcp_rule(action).await,
        McpAction::Simulate {
            id,
            mcp_method,
            mcp_tool,
            method,
            path,
            profile,
            json,
        } => {
            cmd_mcp_simulate(McpSimulateOpts {
                id,
                mcp_method,
                mcp_tool,
                method,
                path,
                profile,
                json,
            })
            .await
        }
        McpAction::Tools { id, profile, json } => cmd_mcp_tools(id, profile, json).await,
        McpAction::Call {
            id,
            tool,
            args_json,
            kv_args,
            profile,
            json,
        } => {
            cmd_mcp_call(McpCallOpts {
                id,
                tool,
                args_json,
                kv_args,
                profile,
                json,
            })
            .await
        }
        McpAction::Stdio { id, profile } => cmd_mcp_stdio(id, profile).await,
        McpAction::Config {
            client,
            id,
            profile,
        } => cmd_mcp_config(client, id, profile).await,
        McpAction::ShimMcpx { args } => cmd_shim_mcpx(args).await,
    }
}

async fn dispatch_mcp_rule(action: McpRuleAction) -> anyhow::Result<()> {
    match action {
        McpRuleAction::List {
            id,
            profile,
            include_preset,
            json,
        } => cmd_mcp_rule_list(id, profile, include_preset, json).await,
        McpRuleAction::Add {
            id,
            profile,
            effect,
            methods,
            hosts,
            paths,
            mcp_methods,
            mcp_tools,
            at,
            json,
        } => {
            cmd_mcp_rule_add(McpRuleAddOpts {
                id,
                profile,
                effect: effect.into(),
                methods,
                hosts,
                paths: paths.map(split_brace_aware_csv),
                mcp_methods: mcp_methods.map(split_brace_aware_csv),
                mcp_tools: mcp_tools.map(split_brace_aware_csv),
                at,
                json,
            })
            .await
        }
        McpRuleAction::Remove {
            id,
            index,
            profile,
            json,
        } => cmd_mcp_rule_remove(id, index, profile, json).await,
        McpRuleAction::Clear { id, profile, json } => cmd_mcp_rule_clear(id, profile, json).await,
        McpRuleAction::Preset {
            id,
            preset,
            profile,
            json,
        } => cmd_mcp_rule_preset(id, preset, profile, json).await,
    }
}
