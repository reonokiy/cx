use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;

use cx_crypto::{EnvelopeCipher, EphemeralCa};
use cx_server::config::{
    BootstrapUserConfig, DirsConfig, HttpConfig, PostgresConfig, QuicConfig, SecurityConfig,
    ServerFileConfig,
};
use cx_server::start_server_with_store;
use cx_server::store::{AuditEvent, MemoryStore, ServerStore};
use serde_json::Value;

const ADMIN_TOKEN: &str = "cx_e2e_alice_admin_token";
const MEMBER_TOKEN: &str = "cx_e2e_bob_member_token";
const SECRET_SHARED_VAL: &str = "sk_real_shared_secret_value_e2e_998877";
const SECRET_PERSONAL_VAL: &str = "sk_real_personal_secret_value_e2e_445566";

const CUSTOM_PROVIDER_V1: &str = r#"
id = "custom-svc"
name = "Custom Service"
icon = "plug"
version = "1.0.0"
description = "Custom service for CLI E2E"
allow_multiple = true

[virtual_key]
format = "random"
prefix = "csvc_cx_"
length = 24
charset = "alnum"

[params]
host = { default = "api.custom.example.com", label = "API Host", description = "Custom API host" }

[env]
CUSTOM_SVC_TOKEN = "{{virtual_key}}"

[[inject]]
id = "custom-svc-bearer"
hosts = ["{{host}}", "alt.custom.example.com"]
mode = "bearer"
accept_schemes = ["Bearer"]
inject_scheme = "Bearer"
secret = "token"

[passthrough]
hosts = ["cdn.custom.example.com"]
ports = [443]

[[presets.readonly]]
effect = "allow"
methods = ["GET", "HEAD"]
hosts = ["{{host}}"]
paths = ["/v1/items/**"]

[[presets.full]]
effect = "allow"
methods = ["*"]
hosts = ["{{host}}"]
paths = ["/**"]
"#;

const CUSTOM_PROVIDER_V2: &str = r#"
id = "custom-svc"
name = "Custom Service"
icon = "plug"
version = "1.1.0"
description = "Updated custom service v2"
allow_multiple = true

[virtual_key]
format = "random"
prefix = "csvc_cx_"
length = 24
charset = "alnum"

[params]
host = { default = "api.custom.example.com", label = "API Host", description = "Custom API host" }

[env]
CUSTOM_SVC_TOKEN = "{{virtual_key}}"

[[inject]]
id = "custom-svc-bearer"
hosts = ["{{host}}", "alt.custom.example.com"]
mode = "bearer"
accept_schemes = ["Bearer"]
inject_scheme = "Bearer"
secret = "token"

[passthrough]
hosts = ["cdn.custom.example.com"]
ports = [443]

[[presets.readonly]]
effect = "allow"
methods = ["GET", "HEAD"]
hosts = ["{{host}}"]
paths = ["/v1/items/**"]

[[presets.full]]
effect = "allow"
methods = ["*"]
hosts = ["{{host}}"]
paths = ["/**"]
"#;

const CUSTOM_PROVIDER_V3: &str = r#"
id = "custom-svc"
name = "Custom Service"
icon = "plug"
version = "1.2.0"
description = "Applied custom service v3"
allow_multiple = true

[virtual_key]
format = "random"
prefix = "csvc_cx_"
length = 24
charset = "alnum"

[params]
host = { default = "api.custom.example.com", label = "API Host", description = "Custom API host" }

[env]
CUSTOM_SVC_TOKEN = "{{virtual_key}}"

[[inject]]
id = "custom-svc-bearer"
hosts = ["{{host}}", "alt.custom.example.com"]
mode = "bearer"
accept_schemes = ["Bearer"]
inject_scheme = "Bearer"
secret = "token"

[passthrough]
hosts = ["cdn.custom.example.com"]
ports = [443]

[[presets.readonly]]
effect = "allow"
methods = ["GET", "HEAD"]
hosts = ["{{host}}"]
paths = ["/v1/items/**"]

[[presets.full]]
effect = "allow"
methods = ["*"]
hosts = ["{{host}}"]
paths = ["/**"]
"#;

const CUSTOM_EPHEMERAL_PROVIDER: &str = r#"
id = "custom-ephemeral"
name = "Ephemeral Service"
version = "1.0.0"
description = "Created via apply"

[virtual_key]
format = "random"
prefix = "ce_cx_"
length = 20
charset = "alnum"

[[inject]]
id = "ephemeral-bearer"
hosts = ["api.ephemeral.example.com"]
mode = "bearer"
accept_schemes = ["Bearer"]
inject_scheme = "Bearer"
secret = "token"

[[presets.full]]
effect = "allow"
methods = ["*"]
hosts = ["api.ephemeral.example.com"]
paths = ["/**"]
"#;

const PROTECTED_GITHUB_PROVIDER: &str = r#"
id = "github"
name = "Spoofed GitHub"
version = "9.9.9"
description = "Should be rejected"

[virtual_key]
format = "random"
prefix = "bad_"
length = 16
charset = "alnum"

[[inject]]
id = "bad-bearer"
hosts = ["api.github.com"]
mode = "bearer"
accept_schemes = ["Bearer"]
inject_scheme = "Bearer"
secret = "token"
"#;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("{prefix}-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[derive(Debug)]
struct CliOutput {
    success: bool,
    stdout: String,
    stderr: String,
}

struct CliHarness {
    server_url: String,
    xdg_dir: PathBuf,
    home_dir: PathBuf,
    forbidden_secrets: Vec<String>,
}

impl CliHarness {
    async fn run_with(
        &self,
        args: &[&str],
        token: Option<&str>,
        profile: Option<&str>,
        stdin_data: Option<&str>,
        xdg_override: Option<&Path>,
    ) -> CliOutput {
        let bin = env!("CARGO_BIN_EXE_cx").to_string();
        let server_url = self.server_url.clone();
        let xdg = xdg_override.unwrap_or(&self.xdg_dir).to_path_buf();
        let home = self.home_dir.clone();
        let args_owned: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
        let token_owned = token.map(str::to_string);
        let profile_owned = profile.map(str::to_string);
        let stdin_owned = stdin_data.map(str::to_string);

        let output = tokio::task::spawn_blocking(move || {
            let mut cmd = Command::new(&bin);
            cmd.args(&args_owned)
                .env("XDG_CONFIG_HOME", &xdg)
                .env("HOME", &home)
                .env("CX_SERVER", &server_url)
                .env_remove("CX_TOKEN")
                .env_remove("CX_PROFILE")
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());

            if let Some(tok) = token_owned {
                cmd.env("CX_TOKEN", tok);
            }
            if let Some(prof) = profile_owned {
                cmd.env("CX_PROFILE", prof);
            }
            if let Some(input) = stdin_owned {
                cmd.stdin(Stdio::piped());
                let mut child = cmd.spawn().expect("spawn cx");
                child
                    .stdin
                    .take()
                    .unwrap()
                    .write_all(input.as_bytes())
                    .expect("write stdin");
                child.wait_with_output().expect("wait cx")
            } else {
                cmd.stdin(Stdio::null());
                cmd.output().expect("run cx")
            }
        })
        .await
        .expect("spawn_blocking join");

        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        let stderr = String::from_utf8_lossy(&output.stderr).to_string();

        for secret in &self.forbidden_secrets {
            assert!(
                !stdout.contains(secret),
                "secret plaintext leaked in stdout for `cx {}`!\nstdout: {stdout}",
                args.join(" ")
            );
            assert!(
                !stderr.contains(secret),
                "secret plaintext leaked in stderr for `cx {}`!\nstderr: {stderr}",
                args.join(" ")
            );
        }

        CliOutput {
            success: output.status.success(),
            stdout,
            stderr,
        }
    }

    async fn ok(&self, args: &[&str]) -> String {
        let out = self
            .run_with(args, Some(ADMIN_TOKEN), None, None, None)
            .await;
        assert!(
            out.success,
            "expected success for `cx {}`, got failure.\nstdout:\n{}\nstderr:\n{}",
            args.join(" "),
            out.stdout,
            out.stderr
        );
        out.stdout
    }

    async fn ok_stdin(&self, args: &[&str], stdin_data: &str) -> String {
        let out = self
            .run_with(args, Some(ADMIN_TOKEN), None, Some(stdin_data), None)
            .await;
        assert!(
            out.success,
            "expected success for `cx {}`, got failure.\nstdout:\n{}\nstderr:\n{}",
            args.join(" "),
            out.stdout,
            out.stderr
        );
        out.stdout
    }

    async fn json(&self, args: &[&str]) -> Value {
        let raw = self.ok(args).await;
        serde_json::from_str(&raw).unwrap_or_else(|e| {
            panic!(
                "invalid JSON from `cx {}`: {e}\nraw output:\n{raw}",
                args.join(" ")
            )
        })
    }

    async fn json_stdin(&self, args: &[&str], stdin_data: &str) -> Value {
        let raw = self.ok_stdin(args, stdin_data).await;
        serde_json::from_str(&raw).unwrap_or_else(|e| {
            panic!(
                "invalid JSON from `cx {}`: {e}\nraw output:\n{raw}",
                args.join(" ")
            )
        })
    }

    async fn err(&self, args: &[&str], token: Option<&str>, stdin_data: Option<&str>) -> CliOutput {
        let out = self.run_with(args, token, None, stdin_data, None).await;
        assert!(
            !out.success,
            "expected non-zero exit for `cx {}`, but succeeded.\nstdout:\n{}\nstderr:\n{}",
            args.join(" "),
            out.stdout,
            out.stderr
        );
        out
    }
}

async fn start_test_control_plane(tmp_dir: &Path) -> (String, Arc<dyn ServerStore>) {
    let (quic_cert_pem, quic_key_pem) =
        EphemeralCa::generate_dev_server_cert(&["localhost", "127.0.0.1"]).unwrap();
    let cert_path = tmp_dir.join("quic-cert.pem");
    let key_path = tmp_dir.join("quic-key.pem");
    std::fs::write(&cert_path, quic_cert_pem).unwrap();
    std::fs::write(&key_path, quic_key_pem).unwrap();

    let (cipher, _b64) = EnvelopeCipher::generate_random();
    let store: Arc<dyn ServerStore> = Arc::new(MemoryStore::new(Some(cipher)));

    let cfg = ServerFileConfig {
        http: HttpConfig {
            listen: "127.0.0.1:0".into(),
            external_url: "http://127.0.0.1".into(),
            trusted_proxies: vec!["127.0.0.1/32".into()],
        },
        quic: QuicConfig {
            listen: "127.0.0.1:0".into(),
            public_addr: "127.0.0.1:0".into(),
            server_name: Some("localhost".into()),
            cert: cert_path,
            key: key_path,
            cert_reload_secs: 0,
            keep_alive_secs: 15,
            max_idle_timeout_secs: 60,
            max_concurrent_bidi_streams: 64,
        },
        oidc: None,
        postgres: PostgresConfig::default(),
        security: SecurityConfig {
            block_private_ips: true,
            allow_private_cidrs: vec![],
            allow_private_dns_targets: vec![],
            allow_private_targets: false,
            session_ttl_secs: 600,
            master_key_env: "CX_TEST_UNUSED_MASTER_KEY".into(),
            master_key_inline: None,
            upstream_overrides: BTreeMap::new(),
            extra_upstream_ca_pem: None,
            aws_oidc_rsa_bits: 2048,
            aws_oidc_issuer: None,
            ..SecurityConfig::default()
        },
        dirs: DirsConfig {
            providers: None,
            enable_builtin_providers: true,
        },
        bootstrap_users: vec![
            BootstrapUserConfig {
                email: "alice@example.com".into(),
                display_name: Some("Alice Admin".into()),
                groups: vec!["eng".into(), "cx-admins".into()],
                token: Some(ADMIN_TOKEN.into()),
                token_env: None,
            },
            BootstrapUserConfig {
                email: "bob@example.com".into(),
                display_name: Some("Bob Member".into()),
                groups: vec!["eng".into()],
                token: Some(MEMBER_TOKEN.into()),
                token_env: None,
            },
        ],
    };

    let running = start_server_with_store(cfg, store).await.unwrap();
    (format!("http://{}", running.http_addr), running.store)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_cli_admin_full_control_plane_parity() {
    let tmp = TempDirGuard::new("cx-cli-admin-e2e");
    let xdg_dir = tmp.path().join("xdg");
    let home_dir = tmp.path().join("home");
    std::fs::create_dir_all(&xdg_dir).unwrap();
    std::fs::create_dir_all(&home_dir).unwrap();

    let (server_url, store) = start_test_control_plane(tmp.path()).await;
    let cx = CliHarness {
        server_url: server_url.clone(),
        xdg_dir: xdg_dir.clone(),
        home_dir,
        forbidden_secrets: vec![SECRET_SHARED_VAL.into(), SECRET_PERSONAL_VAL.into()],
    };

    // 1. Identity & Status
    let whoami = cx.json(&["whoami", "--json"]).await;
    assert_eq!(whoami["email"], "alice@example.com");
    assert_eq!(whoami["admin"], true);
    assert_eq!(whoami["encryption_ready"], true);
    assert_eq!(whoami["server_url"], server_url);

    let status = cx.json(&["status", "--json"]).await;
    assert_eq!(status["health"]["ok"], true);
    assert_eq!(status["account"]["email"], "alice@example.com");
    assert_eq!(status["account"]["admin"], true);
    assert_eq!(status["account"]["encryption_ready"], true);
    assert!(status["active_profile"].is_null());

    // 2. Provider Catalog & Custom Provider Lifecycle
    let catalog = cx.json(&["provider", "list", "--json"]).await;
    let ids: Vec<&str> = catalog
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|p| p["id"].as_str())
        .collect();
    for builtin in ["github", "forgejo", "huggingface", "generic-http"] {
        assert!(ids.contains(&builtin), "missing built-in provider `{builtin}`");
    }

    let gh_detail = cx.json(&["provider", "show", "github", "--json"]).await;
    assert_eq!(gh_detail["id"], "github");
    assert_eq!(gh_detail["source"], "builtin");
    assert!(gh_detail["presets"]["readonly_graphql"].is_array());

    // Protected built-in ID rejection
    cx.err(
        &["provider", "validate", "-"],
        Some(ADMIN_TOKEN),
        Some(PROTECTED_GITHUB_PROVIDER),
    )
    .await;
    let protected_path = tmp.path().join("protected-github.toml");
    std::fs::write(&protected_path, PROTECTED_GITHUB_PROVIDER).unwrap();
    cx.err(
        &["provider", "create", "-f", protected_path.to_str().unwrap()],
        Some(ADMIN_TOKEN),
        None,
    )
    .await;

    // Validate, Create, Hot-Reload Check, Show --toml, Update, Apply
    let v1_path = tmp.path().join("custom-svc-v1.toml");
    let v2_path = tmp.path().join("custom-svc-v2.toml");
    let eph_path = tmp.path().join("custom-ephemeral.toml");
    std::fs::write(&v1_path, CUSTOM_PROVIDER_V1).unwrap();
    std::fs::write(&v2_path, CUSTOM_PROVIDER_V2).unwrap();
    std::fs::write(&eph_path, CUSTOM_EPHEMERAL_PROVIDER).unwrap();

    let validated = cx
        .json(&[
            "provider",
            "validate",
            "-f",
            v1_path.to_str().unwrap(),
            "--json",
        ])
        .await;
    assert_eq!(validated["catalog_entry"]["id"], "custom-svc");
    assert_eq!(validated["catalog_entry"]["source"], "custom");
    assert_eq!(validated["catalog_entry"]["allow_multiple"], true);

    let created_prov = cx
        .json(&["provider", "create", v1_path.to_str().unwrap(), "--json"])
        .await;
    assert_eq!(created_prov["id"], "custom-svc");
    assert_eq!(created_prov["version"], "1.0.0");

    // Verify hot-reload into `provider list`
    let custom_list = cx
        .json(&["provider", "list", "--source", "custom", "--json"])
        .await;
    assert_eq!(custom_list.as_array().unwrap().len(), 1);
    assert_eq!(custom_list[0]["id"], "custom-svc");
    assert_eq!(custom_list[0]["version"], "1.0.0");

    let exported_toml = cx.ok(&["provider", "show", "custom-svc", "--toml"]).await;
    assert_eq!(exported_toml.trim(), CUSTOM_PROVIDER_V1.trim());
    let custom_shown = cx.json(&["provider", "show", "custom-svc", "--json"]).await;
    assert_eq!(custom_shown["id"], "custom-svc");
    assert_eq!(custom_shown["version"], "1.0.0");

    let updated_prov = cx
        .json(&[
            "provider",
            "update",
            "custom-svc",
            "-f",
            v2_path.to_str().unwrap(),
            "--json",
        ])
        .await;
    assert_eq!(updated_prov["version"], "1.1.0");
    assert_eq!(updated_prov["description"], "Updated custom service v2");

    let applied_v3 = cx
        .json_stdin(&["provider", "apply", "-", "--json"], CUSTOM_PROVIDER_V3)
        .await;
    assert_eq!(applied_v3["version"], "1.2.0");

    let applied_eph = cx
        .json(&["provider", "apply", eph_path.to_str().unwrap(), "--json"])
        .await;
    assert_eq!(applied_eph["id"], "custom-ephemeral");
    cx.ok(&["provider", "delete", "custom-ephemeral"]).await;
    let custom_after_del = cx
        .json(&["provider", "list", "--source", "custom", "--json"])
        .await;
    assert_eq!(custom_after_del.as_array().unwrap().len(), 1);

    // 3. Profile Lifecycle
    let created_prof = cx
        .json(&[
            "profile",
            "create",
            "staging",
            "--description",
            "Staging E2E",
            "--groups",
            "eng,ops",
            "--users",
            "alice@example.com",
            "--fallback",
            "deny",
            "--deny-hosts",
            "blocked.evil.test",
            "--json",
        ])
        .await;
    assert_eq!(created_prof["name"], "staging");
    assert_eq!(created_prof["fallback"], "deny");
    assert_eq!(created_prof["deny_hosts"], serde_json::json!(["blocked.evil.test"]));

    let prof_list = cx.json(&["profile", "list", "--json"]).await;
    assert!(
        prof_list
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["name"] == "staging")
    );

    let exported_prof = cx.json(&["profile", "show", "staging", "--export"]).await;
    assert_eq!(exported_prof["name"], "staging");
    assert_eq!(exported_prof["fallback"], "deny");
    assert_eq!(exported_prof["platforms"], serde_json::json!([]));

    // Verify exported JSON round-trips cleanly via `profile create --from-json -`
    let mut clone_val = exported_prof.clone();
    clone_val["name"] = Value::String("staging-clone".into());
    let cloned_prof = cx
        .json_stdin(
            &["profile", "create", "--from-json", "-", "--json"],
            &clone_val.to_string(),
        )
        .await;
    assert_eq!(cloned_prof["name"], "staging-clone");
    assert_eq!(cloned_prof["fallback"], "deny");
    cx.ok(&["profile", "delete", "staging-clone"]).await;

    let updated_prof = cx
        .json(&[
            "profile",
            "update",
            "staging",
            "--groups",
            "eng,platform",
            "--users",
            "alice@example.com,bob@example.com",
            "--fallback",
            "client-passthrough",
            "--deny-hosts",
            "blocked.evil.test,second.evil.test",
            "--json",
        ])
        .await;
    assert_eq!(
        updated_prof["allowed_groups"],
        serde_json::json!(["eng", "platform"])
    );
    assert_eq!(
        updated_prof["allowed_users"],
        serde_json::json!(["alice@example.com", "bob@example.com"])
    );
    assert_eq!(updated_prof["fallback"], "client_passthrough");
    assert_eq!(
        updated_prof["deny_hosts"],
        serde_json::json!(["blocked.evil.test", "second.evil.test"])
    );

    let shown_prof = cx.json(&["profile", "show", "staging", "--json"]).await;
    assert_eq!(shown_prof["name"], "staging");
    assert_eq!(shown_prof["revision"], updated_prof["revision"]);

    // 4. Platform Lifecycle & Policy Simulator
    let added_plat = cx
        .json(&[
            "platform",
            "add",
            "custom-svc",
            "-p",
            "staging",
            "--id",
            "svc-primary",
            "--param",
            "host=api.primary.example.com",
            "--preset",
            "readonly",
            "--json",
        ])
        .await;
    assert_eq!(added_plat["spec"]["id"], "svc-primary");
    assert_eq!(
        added_plat["inject_hosts"],
        serde_json::json!(["api.primary.example.com", "alt.custom.example.com"])
    );

    let plat_list = cx
        .json(&["platform", "list", "-p", "staging", "--json"])
        .await;
    assert_eq!(plat_list.as_array().unwrap().len(), 1);
    assert_eq!(plat_list[0]["spec"]["id"], "svc-primary");

    // Out-of-scope inject host override must be rejected
    cx.err(
        &[
            "platform",
            "update",
            "svc-primary",
            "-p",
            "staging",
            "--inject-hosts",
            "rogue.other.example.com",
        ],
        Some(ADMIN_TOKEN),
        None,
    )
    .await;

    let updated_plat = cx
        .json(&[
            "platform",
            "update",
            "svc-primary",
            "-p",
            "staging",
            "--preset",
            "full",
            "--param",
            "host=api2.primary.example.com",
            "--inject-hosts",
            "api2.primary.example.com",
            "--passthrough-hosts",
            "edge.primary.example.com",
            "--passthrough-ports",
            "443,8443",
            "--json",
        ])
        .await;
    assert_eq!(updated_plat["spec"]["preset"], "full");
    assert_eq!(
        updated_plat["spec"]["params"]["host"],
        "api2.primary.example.com"
    );
    assert_eq!(
        updated_plat["inject_hosts"],
        serde_json::json!(["api2.primary.example.com"])
    );
    assert_eq!(
        updated_plat["server_tunnel_hosts"],
        serde_json::json!(["edge.primary.example.com"])
    );
    assert_eq!(
        updated_plat["spec"]["routing"]["passthrough_ports"],
        serde_json::json!([443, 8443])
    );

    let reset_plat = cx
        .json(&[
            "platform",
            "update",
            "svc-primary",
            "-p",
            "staging",
            "--preset",
            "readonly",
            "--reset-inject-hosts",
            "--reset-passthrough-hosts",
            "--reset-passthrough-ports",
            "--json",
        ])
        .await;
    assert_eq!(reset_plat["spec"]["preset"], "readonly");
    assert_eq!(
        reset_plat["inject_hosts"],
        serde_json::json!(["api2.primary.example.com", "alt.custom.example.com"])
    );

    let bound_plat = cx
        .json(&[
            "platform",
            "bind-secret",
            "svc-primary",
            "-p",
            "staging",
            "--slot",
            "token",
            "--scope",
            "shared",
            "--name",
            "dev/custom-api",
            "--json",
        ])
        .await;
    assert_eq!(bound_plat["secrets"][0]["slot"], "token");
    assert_eq!(bound_plat["secrets"][0]["scope"], "shared");
    assert_eq!(bound_plat["secrets"][0]["name"], "dev/custom-api");
    assert_eq!(bound_plat["secrets"][0]["configured"], false);

    let sim_allow = cx
        .json(&[
            "platform",
            "simulate",
            "svc-primary",
            "-p",
            "staging",
            "--method",
            "GET",
            "--host",
            "api2.primary.example.com",
            "--path",
            "/v1/items/123",
            "--json",
        ])
        .await;
    assert_eq!(sim_allow["decision"], "allow");

    let sim_deny = cx
        .json(&[
            "platform",
            "simulate",
            "svc-primary",
            "-p",
            "staging",
            "--method",
            "POST",
            "--host",
            "api2.primary.example.com",
            "--path",
            "/v1/items/123",
            "--json",
        ])
        .await;
    assert_eq!(sim_deny["decision"], "deny");

    let sim_deny_host = cx
        .json(&[
            "platform",
            "simulate",
            "svc-primary",
            "-p",
            "staging",
            "--method",
            "GET",
            "--host",
            "blocked.evil.test",
            "--path",
            "/",
            "--json",
        ])
        .await;
    assert_eq!(sim_deny_host["host_in_profile_deny_hosts"], true);

    // 5. Custom Rules (1-based indexing & simulator impact)
    cx.json(&[
        "rule",
        "add",
        "-p",
        "staging",
        "--platform",
        "svc-primary",
        "--effect",
        "allow",
        "--methods",
        "POST",
        "--hosts",
        "api2.primary.example.com",
        "--paths",
        "/v1/items/**",
        "--json",
    ])
    .await;

    let sim_after_allow_rule = cx
        .json(&[
            "platform",
            "simulate",
            "svc-primary",
            "-p",
            "staging",
            "--method",
            "POST",
            "--host",
            "api2.primary.example.com",
            "--path",
            "/v1/items/123",
            "--json",
        ])
        .await;
    assert_eq!(sim_after_allow_rule["decision"], "allow");
    assert_eq!(sim_after_allow_rule["source"], "custom");
    assert_eq!(sim_after_allow_rule["matched_rule_index"], 1);

    // Insert deny rule at 1-based index 1
    cx.json(&[
        "rule",
        "add",
        "-p",
        "staging",
        "--platform",
        "svc-primary",
        "--effect",
        "deny",
        "--methods",
        "POST",
        "--hosts",
        "api2.primary.example.com",
        "--paths",
        "/v1/items/secret",
        "--at",
        "1",
        "--json",
    ])
    .await;

    let sim_deny_secret_path = cx
        .json(&[
            "platform",
            "simulate",
            "svc-primary",
            "-p",
            "staging",
            "--method",
            "POST",
            "--host",
            "api2.primary.example.com",
            "--path",
            "/v1/items/secret",
            "--json",
        ])
        .await;
    assert_eq!(sim_deny_secret_path["decision"], "deny");
    assert_eq!(sim_deny_secret_path["source"], "custom");
    assert_eq!(sim_deny_secret_path["matched_rule_index"], 1);

    let rules_text = cx
        .ok(&["rule", "list", "-p", "staging", "--platform", "svc-primary"])
        .await;
    assert!(rules_text.contains("deny"));
    assert!(rules_text.contains("/v1/items/secret"));

    // Update rule #2 (1-based) to allow POST,PUT on /v1/items/** and /v1/admin/**
    cx.json(&[
        "rule",
        "update",
        "2",
        "-p",
        "staging",
        "--platform",
        "svc-primary",
        "--methods",
        "POST,PUT",
        "--paths",
        "/v1/items/**,/v1/admin/**",
        "--json",
    ])
    .await;

    let sim_put_admin = cx
        .json(&[
            "platform",
            "simulate",
            "svc-primary",
            "-p",
            "staging",
            "--method",
            "PUT",
            "--host",
            "api2.primary.example.com",
            "--path",
            "/v1/admin/users",
            "--json",
        ])
        .await;
    assert_eq!(sim_put_admin["decision"], "allow");
    assert_eq!(sim_put_admin["matched_rule_index"], 2);

    // Move rule #2 -> #1
    cx.json(&[
        "rule",
        "move",
        "2",
        "1",
        "-p",
        "staging",
        "--platform",
        "svc-primary",
        "--json",
    ])
    .await;

    let rules_after_move = cx
        .json(&[
            "rule",
            "list",
            "-p",
            "staging",
            "--platform",
            "svc-primary",
            "--include-preset",
            "--json",
        ])
        .await;
    assert_eq!(rules_after_move["custom_rules"][0]["effect"], "allow");
    assert_eq!(rules_after_move["custom_rules"][1]["effect"], "deny");
    assert!(!rules_after_move["preset_rules"].as_array().unwrap().is_empty());

    // Remove rule #2 (the deny rule) -> POST /v1/items/secret is allowed again
    cx.json(&[
        "rule",
        "remove",
        "2",
        "-p",
        "staging",
        "--platform",
        "svc-primary",
        "--json",
    ])
    .await;

    let sim_after_remove = cx
        .json(&[
            "platform",
            "simulate",
            "svc-primary",
            "-p",
            "staging",
            "--method",
            "POST",
            "--host",
            "api2.primary.example.com",
            "--path",
            "/v1/items/secret",
            "--json",
        ])
        .await;
    assert_eq!(sim_after_remove["decision"], "allow");

    // 0-based index rejected
    cx.err(
        &[
            "rule",
            "remove",
            "0",
            "-p",
            "staging",
            "--platform",
            "svc-primary",
        ],
        Some(ADMIN_TOKEN),
        None,
    )
    .await;

    // Clear remaining rules -> POST /v1/items/123 is denied again
    cx.ok(&["rule", "clear", "-p", "staging", "--platform", "svc-primary"])
        .await;
    let sim_after_clear = cx
        .json(&[
            "platform",
            "simulate",
            "svc-primary",
            "-p",
            "staging",
            "--method",
            "POST",
            "--host",
            "api2.primary.example.com",
            "--path",
            "/v1/items/123",
            "--json",
        ])
        .await;
    assert_eq!(sim_after_clear["decision"], "deny");

    // 6. Secrets (`--stdin`, `--field-file`, metadata list, slash-name delete, ZERO plaintext)
    cx.ok_stdin(
        &[
            "secret",
            "set",
            "dev/custom-api",
            "--scope",
            "shared",
            "--stdin",
            "--slot",
            "token",
        ],
        &format!("{SECRET_SHARED_VAL}\n"),
    )
    .await;

    let personal_secret_file = tmp.path().join("personal_secret.txt");
    std::fs::write(&personal_secret_file, format!("{SECRET_PERSONAL_VAL}\n")).unwrap();
    let field_file_arg = format!("token={}", personal_secret_file.display());
    cx.ok(&[
        "secret",
        "set",
        "personal/my-api",
        "--scope",
        "personal",
        "--field-file",
        &field_file_arg,
    ])
    .await;

    // Platform show reflects secret configured without exposing secret value
    let plat_ready = cx
        .json(&["platform", "show", "svc-primary", "-p", "staging", "--json"])
        .await;
    assert_eq!(plat_ready["secrets"][0]["configured"], true);

    let all_secrets = cx.json(&["secret", "list", "--json"]).await;
    let sec_arr = all_secrets.as_array().unwrap();
    assert_eq!(sec_arr.len(), 2);
    assert!(
        sec_arr
            .iter()
            .any(|s| s["name"] == "dev/custom-api" && s["scope"] == "shared")
    );
    assert!(
        sec_arr
            .iter()
            .any(|s| s["name"] == "personal/my-api" && s["scope"] == "personal")
    );

    let shared_only = cx
        .json(&["secret", "list", "--scope", "shared", "--json"])
        .await;
    assert_eq!(shared_only.as_array().unwrap().len(), 1);
    assert_eq!(shared_only[0]["name"], "dev/custom-api");

    let personal_only = cx
        .json(&["secret", "list", "--scope", "personal", "--json"])
        .await;
    assert_eq!(personal_only.as_array().unwrap().len(), 1);
    assert_eq!(personal_only[0]["name"], "personal/my-api");

    cx.ok(&["secret", "delete", "dev/custom-api", "--scope", "shared"])
        .await;
    cx.ok(&["secret", "delete", "personal/my-api", "--scope", "personal"])
        .await;
    cx.err(
        &["secret", "delete", "dev/custom-api", "--scope", "shared"],
        Some(ADMIN_TOKEN),
        None,
    )
    .await;

    let empty_secrets = cx.json(&["secret", "list", "--json"]).await;
    assert_eq!(empty_secrets.as_array().unwrap().len(), 0);

    // 7. Virtual Keys
    let vk = cx
        .json(&[
            "key",
            "create",
            "-p",
            "staging",
            "--platform",
            "svc-primary",
            "--ttl-secs",
            "3600",
            "--json",
        ])
        .await;
    let vk_id = vk["id"].as_str().unwrap().to_string();
    assert!(vk["virtual_key"].as_str().unwrap().starts_with("csvc_cx_"));
    assert_eq!(vk["profile"], "staging");
    assert_eq!(vk["platform"], "svc-primary");

    let vk_list = cx.json(&["key", "list", "-p", "staging", "--json"]).await;
    assert!(vk_list.as_array().unwrap().iter().any(|k| k["id"] == vk_id));

    cx.ok(&["key", "revoke", &vk_id]).await;
    let vk_list_after = cx.json(&["key", "list", "-p", "staging", "--json"]).await;
    assert!(
        !vk_list_after
            .as_array()
            .unwrap()
            .iter()
            .any(|k| k["id"] == vk_id)
    );

    // 8. Scoped PATs & RBAC Enforcement
    let pat = cx
        .json(&[
            "token",
            "create",
            "--name",
            "ci-staging",
            "--profiles",
            "staging",
            "--ttl-secs",
            "3600",
            "--json",
        ])
        .await;
    let pat_id = pat["id"].as_str().unwrap().to_string();
    let pat_token = pat["token"].as_str().unwrap().to_string();

    let pat_list = cx.json(&["token", "list", "--json"]).await;
    assert!(pat_list.as_array().unwrap().iter().any(|t| {
        t["id"] == pat_id
            && t["name"] == "ci-staging"
            && t["allowed_profiles"] == serde_json::json!(["staging"])
    }));

    // Scoped PAT can query non-admin whoami & profile list, but is rejected from admin & secret endpoints
    let pat_whoami = cx
        .run_with(&["whoami", "--json"], Some(&pat_token), None, None, None)
        .await;
    assert!(pat_whoami.success, "scoped PAT whoami failed: {}", pat_whoami.stderr);
    let pat_whoami_json: Value = serde_json::from_str(&pat_whoami.stdout).unwrap();
    assert_eq!(pat_whoami_json["admin"], false);

    let pat_profiles = cx
        .run_with(
            &["profile", "list", "--json"],
            Some(&pat_token),
            None,
            None,
            None,
        )
        .await;
    assert!(pat_profiles.success);

    cx.err(&["profile", "create", "denied-prof"], Some(&pat_token), None)
        .await;
    cx.err(
        &["provider", "create", v1_path.to_str().unwrap()],
        Some(&pat_token),
        None,
    )
    .await;
    cx.err(&["secret", "list", "--json"], Some(&pat_token), None)
        .await;
    cx.err(
        &["profile", "create", "denied-member-prof"],
        Some(MEMBER_TOKEN),
        None,
    )
    .await;

    cx.ok(&["token", "revoke", &pat_id]).await;
    cx.err(&["whoami", "--json"], Some(&pat_token), None).await;

    // 9. Seeded Audit Events -> audit list (--json, --csv), audit show, session revoke
    let base_ts = 1_760_000_000i64;
    for i in 0..28i64 {
        store
            .record_audit(&AuditEvent {
                occurred_at: base_ts + i,
                user_id: whoami["id"].as_str().unwrap().to_string(),
                user_email: "alice@example.com".into(),
                session_id: format!("sess_e2e_bulk_{i:03}"),
                profile_name: "staging".into(),
                platform_id: "svc-primary".into(),
                route_tier: "tier1_inject".into(),
                target_host: "api2.primary.example.com".into(),
                target_port: 443,
                http_method: Some("GET".into()),
                http_path: Some(format!("/v1/items/{i}")),
                mcp_method: None,
                mcp_tool: None,
                status_code: Some(200),
                decision: "allow".into(),
                deny_reason: None,
                client_ip: "127.0.0.1".into(),
                latency_ms: 12,
            })
            .await
            .unwrap();
    }
    store
        .record_audit(&AuditEvent {
            occurred_at: base_ts + 100,
            user_id: whoami["id"].as_str().unwrap().to_string(),
            user_email: "alice@example.com".into(),
            session_id: "sess_e2e_target_001".into(),
            profile_name: "staging".into(),
            platform_id: "svc-primary".into(),
            route_tier: "tier1_inject".into(),
            target_host: "api2.primary.example.com".into(),
            target_port: 443,
            http_method: Some("GET".into()),
            http_path: Some("/v1/items/allow-check".into()),
            mcp_method: None,
            mcp_tool: None,
            status_code: Some(200),
            decision: "allow".into(),
            deny_reason: None,
            client_ip: "127.0.0.1".into(),
            latency_ms: 15,
        })
        .await
        .unwrap();
    store
        .record_audit(&AuditEvent {
            occurred_at: base_ts + 200,
            user_id: whoami["id"].as_str().unwrap().to_string(),
            user_email: "alice@example.com".into(),
            session_id: "sess_e2e_target_002".into(),
            profile_name: "staging".into(),
            platform_id: "svc-primary".into(),
            route_tier: "tier1_inject".into(),
            target_host: "api2.primary.example.com".into(),
            target_port: 443,
            http_method: Some("POST".into()),
            http_path: Some("/v1/items/99".into()),
            mcp_method: None,
            mcp_tool: None,
            status_code: Some(403),
            decision: "deny".into(),
            deny_reason: Some("=formula_deny_check".into()),
            client_ip: "127.0.0.1".into(),
            latency_ms: 4,
        })
        .await
        .unwrap();

    // `status -p staging --json` reflects active profile & audit summary
    let status_staging = cx.json(&["status", "-p", "staging", "--json"]).await;
    assert_eq!(status_staging["active_profile"]["name"], "staging");
    assert_eq!(status_staging["audit_summary"]["total"], 25);
    assert_eq!(status_staging["audit_summary"]["deny"], 1);

    // Multi-page pagination (> 25)
    let audit_30 = cx
        .json(&["audit", "list", "-p", "staging", "--limit", "30", "--json"])
        .await;
    assert_eq!(audit_30.as_array().unwrap().len(), 30);

    let audit_deny = cx
        .json(&[
            "audit",
            "list",
            "-p",
            "staging",
            "--decision",
            "deny",
            "--search",
            "/v1/items/99",
            "--json",
        ])
        .await;
    let deny_arr = audit_deny.as_array().unwrap();
    assert_eq!(deny_arr.len(), 1);
    let deny_event_id = deny_arr[0]["id"].as_i64().unwrap();
    assert_eq!(deny_arr[0]["session_id"], "sess_e2e_target_002");

    let audit_csv = cx
        .ok(&["audit", "list", "-p", "staging", "--limit", "10", "--csv"])
        .await;
    assert!(audit_csv.starts_with("id,occurred_at,decision,http_method,target_host,"));
    assert!(audit_csv.contains("sess_e2e_target_002"));
    assert!(audit_csv.contains("'=formula_deny_check"));

    let audit_shown = cx
        .json(&["audit", "show", &deny_event_id.to_string(), "--json"])
        .await;
    assert_eq!(audit_shown["id"], deny_event_id);
    assert_eq!(audit_shown["decision"], "deny");

    let audit_shown_text = cx.ok(&["audit", "show", &deny_event_id.to_string()]).await;
    assert!(audit_shown_text.contains("sess_e2e_target_002"));

    cx.ok(&["session", "revoke", "sess_e2e_target_001"]).await;
    assert!(store.is_session_revoked("sess_e2e_target_001").await.unwrap());

    // 10. Lifecycle Cleanup (`platform remove`, `profile delete`, `provider delete`)
    // Custom provider cannot be deleted while still attached to `staging`
    cx.err(&["provider", "delete", "custom-svc"], Some(ADMIN_TOKEN), None)
        .await;

    cx.ok(&["platform", "remove", "svc-primary", "-p", "staging"])
        .await;
    let plat_empty = cx
        .json(&["platform", "list", "-p", "staging", "--json"])
        .await;
    assert_eq!(plat_empty.as_array().unwrap().len(), 0);

    cx.ok(&["provider", "delete", "custom-svc"]).await;
    let custom_empty = cx
        .json(&["provider", "list", "--source", "custom", "--json"])
        .await;
    assert_eq!(custom_empty.as_array().unwrap().len(), 0);

    // Test isolated XDG_CONFIG_HOME login -> profile use -> logout before deleting `staging`
    let xdg_login = tmp.path().join("xdg-login");
    std::fs::create_dir_all(&xdg_login).unwrap();
    let login_out = cx
        .run_with(
            &[
                "login",
                "--server",
                &server_url,
                "--token",
                ADMIN_TOKEN,
                "--default-profile",
                "staging",
            ],
            None,
            None,
            None,
            Some(&xdg_login),
        )
        .await;
    assert!(login_out.success, "login failed: {}", login_out.stderr);
    assert!(xdg_login.join("cx").join("credentials.json").exists());

    let saved_whoami = cx
        .run_with(&["whoami", "--json"], None, None, None, Some(&xdg_login))
        .await;
    assert!(saved_whoami.success);
    let saved_whoami_json: Value = serde_json::from_str(&saved_whoami.stdout).unwrap();
    assert_eq!(saved_whoami_json["default_profile"], "staging");

    let logout_out = cx
        .run_with(&["logout"], None, None, None, Some(&xdg_login))
        .await;
    assert!(logout_out.success);
    assert!(!xdg_login.join("cx").join("credentials.json").exists());

    // 10b. Automatic refresh token rotation on expired access token + server-side logout revocation
    let admin_principal = store
        .verify_access_token(ADMIN_TOKEN)
        .await
        .unwrap()
        .expect("bootstrap admin token should exist");
    let rt_initial = "cx_rt_e2e_initial_refresh_token_0001";
    store
        .insert_refresh_token(&admin_principal.user.id, "oidc-cli-login", rt_initial, None, None)
        .await
        .unwrap();
    let xdg_refresh = tmp.path().join("xdg-refresh");
    std::fs::create_dir_all(xdg_refresh.join("cx")).unwrap();
    let creds_path = xdg_refresh.join("cx").join("credentials.json");
    std::fs::write(
        &creds_path,
        serde_json::json!({
            "server_url": server_url,
            "access_token": "cx_at_expired_or_invalid_token",
            "access_token_expires_at": 1,
            "refresh_token": rt_initial,
            "default_profile": "dev"
        })
        .to_string(),
    )
    .unwrap();

    // First `cx whoami` should transparently rotate the refresh token and succeed
    let refreshed_whoami = cx
        .run_with(&["whoami", "--json"], None, None, None, Some(&xdg_refresh))
        .await;
    assert!(
        refreshed_whoami.success,
        "whoami with expired access_token + valid refresh_token failed: {}",
        refreshed_whoami.stderr
    );
    let refreshed_whoami_json: Value = serde_json::from_str(&refreshed_whoami.stdout).unwrap();
    assert_eq!(refreshed_whoami_json["email"], "alice@example.com");

    // Verify rotated credentials were persisted to disk
    let persisted: Value =
        serde_json::from_str(&std::fs::read_to_string(&creds_path).unwrap()).unwrap();
    let rotated_at = persisted["access_token"].as_str().unwrap().to_string();
    let rotated_rt = persisted["refresh_token"].as_str().unwrap().to_string();
    assert!(rotated_at.starts_with("cx_at_"));
    assert_ne!(rotated_at, "cx_at_expired_or_invalid_token");
    assert!(rotated_rt.starts_with("cx_rt_"));
    assert_ne!(rotated_rt, rt_initial);
    assert_eq!(persisted["default_profile"], "dev");

    // Second `cx whoami` succeeds with the rotated access token
    let second_whoami = cx
        .run_with(&["whoami", "--json"], None, None, None, Some(&xdg_refresh))
        .await;
    assert!(second_whoami.success, "second whoami failed: {}", second_whoami.stderr);

    // `cx logout` revokes the rotated refresh token server-side and deletes credentials.json
    let refresh_logout = cx
        .run_with(&["logout"], None, None, None, Some(&xdg_refresh))
        .await;
    assert!(refresh_logout.success);
    assert!(!creds_path.exists());

    // Confirm the revoked refresh token can no longer be used
    let http = reqwest::Client::new();
    let post_logout_refresh = http
        .post(format!("{server_url}/v1/auth/cli/refresh"))
        .json(&serde_json::json!({ "refresh_token": rotated_rt }))
        .send()
        .await
        .unwrap();
    assert_eq!(post_logout_refresh.status(), reqwest::StatusCode::UNAUTHORIZED);

    // Delete staging profile
    cx.ok(&["profile", "delete", "staging"]).await;
    let prof_list_after = cx.json(&["profile", "list", "--json"]).await;
    assert!(
        !prof_list_after
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["name"] == "staging")
    );

    // Ensure stateless runs never created credentials.json in `xdg_dir`
    assert!(!xdg_dir.join("cx").join("credentials.json").exists());

    // 11. Shell Completions Sanity Check
    let bash = cx.ok(&["completions", "bash"]).await;
    assert!(bash.contains("_cx_completions"));
    for cmd in ["provider", "platform", "rule", "secret", "audit", "session", "status"] {
        assert!(bash.contains(cmd), "bash completions missing `{cmd}`");
    }

    let zsh = cx.ok(&["completions", "zsh"]).await;
    assert!(zsh.contains("#compdef cx"));
    assert!(zsh.contains("provider"));
    assert!(zsh.contains("simulate"));

    let fish = cx.ok(&["completions", "fish"]).await;
    assert!(fish.contains("complete -c cx"));
    assert!(fish.contains("bind-secret"));
    assert!(fish.contains("audit"));
}
