<img src="assets/icon.svg" width="64" height="64" alt="">

# cx

Secretless CLI credential-injecting proxy for Linux (`Rootless NetNS` + `smoltcp` + `QUIC` + `OIDC` + `PostgreSQL`).

Clients never see real upstream secrets—`cx` runs target CLIs (e.g. `gh`, `curl`, `git`) inside an unprivileged user/network/mount namespace with placeholder virtual keys, transparently intercepts matching HTTPS traffic via Fake-IP DNS + TLS SNI verification, and forwards it over an authenticated QUIC tunnel to `cx-server`, which enforces RBAC/L7 policy and injects the real secret server-side.

## Client Installation (`mise`)

### 1. From GitHub Releases (Recommended)

```bash
# Latest stable release
mise use -g github:reonokiy/cx@latest

# Or pin a specific version
mise use -g github:reonokiy/cx@0.1.0
```

### 2. Local Source Build via `mise` (Before Releasing / Local Dev)

```bash
# Build release `cx` and register into mise as `http:cx@local` (zero-network local link)
mise run install-local

# Or register AND activate globally right away (`mise use -g http:cx@local`)
mise run install-local-global
```

Once you publish a GitHub Release, switch seamlessly to the GitHub backend:

```bash
mise unuse -g http:cx && mise use -g github:reonokiy/cx@latest
```

Verify your Linux Rootless NetNS environment:

```bash
cx --version
cx doctor
```

## Web 控制台

启动服务器后，直接访问 HTTP 控制面根路径，例如 `http://127.0.0.1:8080/`。通过反向代理对外部署时，使用 HTTPS。

- **OIDC 单点登录**：Web 控制台仅通过 **OIDC** 登录（复用 `{external_url}/v1/auth/oidc/callback` 回调地址，使用 PKCE S256、防登录 CSRF 事务 Cookie 及 `HttpOnly; SameSite=Lax` 会话 Cookie 鉴权，退出时在服务端吊销会话令牌）。
- **本地开发（内置 Dex）**：仓库提供开箱即用且可自定义的本地 Dex + PostgreSQL 开发配置（[`deploy/dev/`](deploy/dev/)），默认预置管理员 `admin@example.com`（`cx-admins`, `eng`）与普通成员 `dev@example.com`（`eng`），密码均为 `password`：
  ```bash
  mise run dev-server
  # 停止本地依赖容器：mise run dev-down
  ```
- **多平台 Profile 工作区（全量持久化到 PostgreSQL）**：在左上角切换或新建 `Profile`，每个 Profile 可同时挂载多个上游平台（具名平台如 `github` / `openai` 每 Profile 最多挂载一次；`generic-http` 可按不同标识添加多个自定义 HTTP 服务）。服务端在运行时严格按域名隔离各平台的虚拟密钥、访问策略与上游凭据。
- **平台与规则**：按平台独立管理策略预设（支持展开预览预设内置规则）、自定义 HTTP/MCP/AWS Action 允许/拒绝规则、策略模拟器、域名收窄，以及共享/个人加密凭据（后端返回配置状态但绝不回显明文；个人凭据默认按平台跨 Profile 复用；支持 OAuth2 Authorization Code + PKCE 与 RFC 8628 Device Flow 一键授权）。修改保存后当前实例立即热生效。
- **审计日志与设备管理**：审计日志自动限定到当前 Profile，支持按平台、允许或拒绝判定筛选、搜索主机/路径/用户/会话，并支持详情抽屉反查、会话吊销与 CSV/JSON 导出；同时提供已登录 CLI 设备列表与一键吊销（支持 CLI Refresh Token 自动轮换）。普通用户查看自己的记录，管理员可查看全部记录。
- **设置与令牌**：支持管理员修改当前 Profile 的 OIDC 访问权限组、兜底出网策略与删除 Profile，以及按需为指定平台签发静态虚拟密钥或限定范围的个人访问令牌（`cx_pat_`）。

Docker 镜像会打包控制台。本地运行 Rust 服务时，先在仓库根目录构建前端资源。

```bash
npm --prefix web ci
npm --prefix web run build
```

服务默认从当前目录下的 `web/dist` 读取资源，也可通过 `CX_WEB_DIR` 指定。开发时可运行 `npm --prefix web run dev`，Vite 会把 API 请求转发到 `http://127.0.0.1:8080`，也可通过 `CX_API_ORIGIN` 修改目标。

## CLI 管理与查询 (CLI Console Management & Query)

Web 控制台中的全部配置与查询能力均可通过 `cx` CLI 直接完成（控制面查询/只读与个人命令支持常规登录态；`Profile`、`Provider`、平台配置、自定义规则与 `shared` 作用域凭据管理需使用**未限定作用域的管理员令牌**，`personal` 凭据需使用未限定作用域的用户令牌）。

> **无状态自动化 / CI（Stateless Automation）**：直接设置 `CX_SERVER` 与 `CX_TOKEN` 环境变量即可在不执行 `cx login`（无本地 `~/.config/cx/credentials.json`）的情况下执行所有 CLI 管理、查询与 `cx exec` 命令；可选设置 `CX_PROFILE` 指定默认 Profile。

```bash
export CX_SERVER="https://cx.example.com"
export CX_TOKEN="cx_at_..."           # 未限定作用域令牌（管理与凭据写入）；`cx exec`/只读查询亦可用 `cx_pat_...`
export CX_PROFILE="dev"                # 可选：替代 -p <profile> 与本地默认 Profile
```

### 1. 环境与只读查询（Identity, Status & Diagnostics）

- `cx whoami [--json]`：查看当前认证身份、所属组别、`CX_SERVER`、默认 Profile，以及控制面可达时的 `admin` 与 `encryption_ready` 状态。
- `cx status [-p|--profile <name>] [--json]`：聚合检查 `/healthz` 健康与延迟、OIDC 开关、账号权限、加密主密钥就绪状态、当前 Profile 各平台凭据就绪度，以及近期审计摘要（总请求数、`allow`/`deny` 统计、平均延迟与 Top Hosts）。
- `cx doctor [--json]`：检查本机 Linux Rootless NetNS（`/dev/net/tun`、`unshare`、AppArmor）、Keyring/D-Bus 隔离、QUIC CA 与控制面连通性，支持 `--json` 输出。

```bash
cx whoami --json
cx status -p dev
cx doctor --json
```

### 2. Profile 管理与配置（Profiles）

- `cx profile list [--json]`：列出当前账号可访问的 Profile。
- `cx profile use <name>`：切换本地默认 Profile。
- `cx profile show [name] [--export] [--json]`：查看 Profile 详情（访问控制、兜底策略、`deny_hosts`、已挂载平台与凭据状态）；`--export` 导出与 `CreateProfileInput` 兼容的 JSON。
- `cx profile create [name] [--description <text>] [--groups <g1,g2>] [--users <u1,u2>] [--fallback client-passthrough|deny] [--deny-hosts <h1,h2>] [--from-json <file|->] [--json]`：创建 Profile，支持通过 `--from-json` 从文件或标准输入 `-` 导入完整配置。
- `cx profile update [name] [--description <text>] [--groups <g1,g2> | --clear-groups] [--users <u1,u2> | --clear-users] [--fallback client-passthrough|deny] [--deny-hosts <h1,h2> | --add-deny-host <host> | --remove-deny-host <host> | --clear-deny-hosts] [--from-json <file|->] [--json]`：增量修改访问控制或出网策略，自动携带当前 `revision` 并发校验并保留未修改字段及已挂载平台。
- `cx profile delete <name>`：永久删除指定 Profile。

```bash
# 导出已有 Profile 并在修订后导入新环境
cx profile show dev --export > dev-profile.json
cx profile create staging --from-json dev-profile.json --fallback deny

# 更新访问控制与拒绝域名（保留已挂载平台）
cx profile update staging --groups cx-admins,eng --add-deny-host internal.corp --json
```

### 3. Provider 目录与自定义模板（Providers & Custom TOML）

- `cx provider list [--source builtin|file|custom] [--json]`：列出 Provider 目录，可按来源（`builtin`、`file`、`custom`）过滤。
- `cx provider show <id> [--toml] [--json]`：查看 Provider 参数、凭据槽位、默认注入/透传域名与预设策略；对自定义 Provider 传入 `--toml` 可导出原始 `manifest_toml`。
- `cx provider validate [-f|--file] <file.toml|-> [--json]`：在不落库的情况下校验自定义 Provider TOML 模板。
- `cx provider create [-f|--file] <file.toml|-> [--json]`：创建自定义 Provider（支持 `-f <file.toml>`、位置参数或 `-f -` 从 stdin 读取）。
- `cx provider update [id] [-f|--file] <file.toml|-> [--json]`：更新自定义 Provider（省略 `[id]` 时自动从 TOML manifest 的 `id` 字段推断）。
- `cx provider apply [-f|--file] <file.toml|-> [--json]`：幂等应用自定义 Provider（不存在则创建，已存在则更新）。
- `cx provider delete <id>`：删除未绑定到任何 Profile 的自定义 Provider。

```bash
cx provider list --source custom
cx provider show my-api --toml > my-api.toml
cat my-api.toml | cx provider validate -f -
cx provider apply -f my-api.toml
```

### 4. 平台挂载、参数、路由覆盖、凭据绑定与策略模拟（Platforms）

- `cx platform list [-p|--profile <name>] [--json]`：查看 Profile 已挂载的平台摘要。
- `cx platform show <platform_id> [-p|--profile <name>] [--json]`：查看平台参数、注入/透传域名、凭据槽位绑定状态及预设/自定义规则。
- `cx platform add <provider_id> [-p|--profile <name>] [--id <platform_id>] [--param <key=value>...] [--preset <preset|none>] [--secret-scope shared|personal] [--secret-name <name>] [--inject-hosts <h1,h2>] [--passthrough-hosts <h1,h2>] [--passthrough-ports <p1,p2>] [--allow-insecure-http] [--json]`：挂载平台到 Profile（`generic-http` 或多实例 Provider 需通过 `--id` 区分实例；`--preset` 默认按 `readonly -> full -> 首个可用预设 -> none` 自动选择，并自动将 `secret_fields` 绑定到 `{profile}/{id}` 或 `{id}`）。
- `cx platform update <platform_id> [-p|--profile <name>] [--preset <preset|none>] [--param <key=value>...] [--unset-param <key>...] [--inject-hosts <h1,h2> | --reset-inject-hosts] [--passthrough-hosts <h1,h2> | --reset-passthrough-hosts] [--passthrough-ports <p1,p2> | --reset-passthrough-ports] [--allow-insecure-http <true|false>] [--json]`：调整预设、参数与域名/端口覆盖或重置为 Provider 默认值。
- `cx platform bind-secret <platform_id> [-p|--profile <name>] --slot <slot> (--scope shared|personal [--name <secret_name>] [--field <field>] | --env <env_var>) [--json]`：将平台凭据槽位绑定到加密数据库凭据或服务端环境变量。
- `cx platform remove <platform_id> [-p|--profile <name>]`：从 Profile 中移除平台。
- `cx platform simulate [platform_id] [-p|--profile <name>] [--method <METHOD>] --host <host> [--path <path>] [--json]`：使用与服务端相同的 `CompiledPolicy` 规则引擎模拟 L7 策略判定（默认 `--method GET`、`--path /`，单平台或匹配 `inject_hosts` 时可省略 `platform_id`；拒绝时自动给出建议的 `cx rule add` 命令）。

```bash
cx platform add forgejo -p dev --id corp-git --param host=git.example.com --preset readonly
cx platform bind-secret corp-git -p dev --slot token --scope shared --name dev/corp-git
cx platform simulate -p dev --method POST --host git.example.com --path /api/v1/repos
```

### 5. 自定义访问规则（L7 Rules，1-based 序号）

规则序号与 Web 控制台保持一致，均采用 **1-based** 索引（`1` 表示第一条自定义规则）；当 Profile 仅挂载一个平台时可省略 `--platform <id>`：

- `cx rule list [-p|--profile <name>] [--platform <id>] [--include-preset] [--json]`：列出自定义规则（`--include-preset` 同时展示预设内置规则）。
- `cx rule add [-p|--profile <name>] [--platform <id>] --effect allow|deny [--methods <m1,m2>] [--hosts <h1,h2>] [--paths <p1,p2>] [--at <1_based_index>] [--json]`：追加或按 `--at` 插入规则（`--methods` 默认 `*`，`--paths` 默认 `/**` 并支持如 `/repos/{org,user}/**` 的花括号模式）。
- `cx rule update <index> [-p|--profile <name>] [--platform <id>] [--effect allow|deny] [--methods <m1,m2>] [--hosts <h1,h2>] [--paths <p1,p2>] [--json]`：修改指定序号规则。
- `cx rule move <from_index> <to_index> [-p|--profile <name>] [--platform <id>] [--json]`：移动规则优先级顺序。
- `cx rule remove <index> [-p|--profile <name>] [--platform <id>] [--json]`：删除指定序号规则。
- `cx rule clear [-p|--profile <name>] [--platform <id>]`：清空全部自定义规则。

```bash
cx rule list -p dev --platform github --include-preset
cx rule add -p dev --platform github --effect allow --methods POST --hosts api.github.com --paths /graphql --at 1
cx rule move 2 1 -p dev --platform github
```

### 6. 加密凭据管理（Encrypted Secrets，不回显明文）

服务端与 CLI 均**绝不返回或打印明文凭据**，所有写入均经服务端信封加密落库：

- `cx secret list [--scope shared|personal] [--json]`：列出已配置的加密凭据元数据（名称、作用域、更新时间；若服务端版本较旧自动回退至 `/v1/console` 元数据）。
- `cx secret set <name> [--scope shared|personal] [--field <slot=value>...] [--field-file <slot=path>...] [--stdin] [--slot <slot>]`：写入或轮换凭据（默认 `--scope personal`；通过 `--stdin` 写入时默认目标槽位为 `--slot token`，也可通过 `--field-file` 从文件读取以避免明文残留于命令历史）。
- `cx secret delete <name> [--scope shared|personal]`：按名称与作用域（默认 `personal`）删除凭据，支持含 `/` 的名称（如 `dev/github`）。

```bash
printf '%s' "$GITHUB_PAT" | cx secret set dev/github --scope shared --stdin
cx secret set my-api --scope personal --field-file token=./api.key --field-file secret=./api.sec
cx secret list --json
cx secret delete dev/github --scope shared
```

### 7. 虚拟密钥、PAT、审计日志与会话吊销（Keys, Tokens, Audit & Sessions）

- **虚拟密钥 (`cx key`)**：`cx key create [-p|--profile <name>] [--platform <id>] [--ttl-secs <seconds>] [--json]`、`cx key list [-p|--profile <name>] [--json]`、`cx key revoke <id>`。
- **个人访问令牌 (`cx token`)**：`cx token create --name <name> [--profiles <p1,p2>] [--ttl-secs <seconds>] [--json]`、`cx token list [--json]`、`cx token revoke <id>`。
- **审计日志 (`cx audit`)**：
  - `cx audit list [-p|--profile <name> | --all-profiles] [--platform <id>] [--decision allow|deny] [--search <query>] [--before <id>] [--limit <1..500>] [--json | --csv]`：默认查询当前默认 Profile（自动游标分页至 `--limit`，默认 `25`，上限 `500`），支持 `--json` 与兼容 Web 导出列/防公式注入的 RFC 4180 `--csv`。
  - `cx audit show <event_id> [--json]`：反查单条审计事件完整上下文（含 `session_id`、`route_tier`、`deny_reason` 等）。
- **会话吊销 (`cx session`)**：`cx session revoke <session_id>` 立即吊销活跃的 QUIC 代理会话（如 `sess_...`）。

```bash
cx key create -p dev --platform github --json
cx token create --name ci-deploy --profiles dev,staging --ttl-secs 86400 --json
cx audit list -p dev --decision deny --limit 100 --csv > deny-audit.csv
cx audit show 42 --json
cx session revoke sess_0123456789abcdef
```

### 8. Shell 初始化自动监听（`cx activate` 与用户态后台守护进程 `cx daemon`）

如果希望在交互式终端中像 `mise activate` 一样初始化后直接运行 `gh`、`hf`、`git`、`curl`、`python` 等工具（无需每次显式加 `cx exec` 或逐个命令做别名），可以激活用户态后台监听守护进程：

```bash
# 当前终端立即启用默认 Profile
eval "$(cx activate bash)"

# 写入 ~/.bashrc（离线或连不上服务端时仅警告并保持 exit 0）
eval "$(cx activate bash --soft)"

# Zsh / Fish
eval "$(cx activate zsh -p dev)"
cx activate fish | source

# 退出当前 Shell 的代理注入并恢复原有环境变量
cx_deactivate
```

- **单实例复用与自动续期**：守护进程按 `(server_url, profile)` 复用 `$XDG_RUNTIME_DIR/cx/daemons` 下的单实例（首个终端拉起，后续终端毫秒级复用），后台在 Session 过期前自动续期并在本地透明映射虚拟密钥。
- **跨机器无感客户端托管（`[[files]]`、运行时 Shim 与 Python CA 钩子）**：针对读取本地凭据文件而非环境变量的工具（如 `fj` 的 `$XDG_DATA_HOME/forgejo-cli/keys.json`），服务端 `[[files]]` 模板会以 `0600` 权限原子合并当前主机条目并自动备份已有真实凭据；当注入 `FJ_FALLBACK_HOST` 时，还会自动把轻量 `fj` shim 置于运行时 `PATH`。同时 `cx exec` 与 `cx activate` 会通过运行时 `PYTHONPATH` 注入极轻量的 `sitecustomize.py`，自动让依赖 `certifi` 或直接调用 `requests.Session.send` 的 Python CLI（如 `vastai`）无感信任 `cx` 运行时 CA 与代理设置（退出时 `cx_deactivate` 自动恢复）。
- **日常管理**：
  - `cx daemon status [--profile <name>] [--json]`
  - `cx daemon start [-p <name>] [--json]`
  - `cx daemon stop [-p <name> | --all]`
  - `cx daemon restart [-p <name>] [--json]`
- 对于不遵守 `HTTPS_PROXY` 环境变量的极少数程序，仍可随时使用 `cx exec -- <command>` 走内核级 Rootless NetNS 透明劫持。

### 9. AWS 与 S3 兼容存储代理（AWS SigV4 透明重签名 / OIDC 无密钥）

内置 `aws` 与 `s3` Provider 支持 `awscli` / SDK 等工具：客户端只持有占位的虚拟 `AWS_ACCESS_KEY_ID`，`cx-server` 校验虚拟密钥后在服务端**透明重新计算 SigV4 签名**（支持 header 鉴权、presigned 查询串与 `aws-chunked` 流式上传），注入真实凭据后转发上游，响应中若出现真实凭据同样会被擦除。

`aws` Provider 默认以内置可信通配域覆盖 **全部 AWS 服务端点与 S3 虚拟主机风格域名**（`*.amazonaws.com`、`*.amazonaws.com.cn`、`*.api.aws`），不再依赖硬编码服务列表，例如 `bucket.s3.us-east-1.amazonaws.com`、`newservice.us-east-1.amazonaws.com` 均可直接通过策略控制；客户端 SDK 对 AWS 端点使用 `addressing_style = auto`（自动虚拟主机/路径风格），而自定义 `s3` Provider（R2/MinIO/Ceph 等）仍使用精确 `host` 与 `path` 风格。

```bash
# 挂载 AWS（通配域覆盖所有服务；region 决定默认签名区域）
cx platform add aws -p dev --param region=us-east-1 --preset readonly

# 挂载 S3 兼容存储（Cloudflare R2 / MinIO / Ceph / OSS 等，host 为不含协议的端点域名）
cx platform add s3 -p dev --id r2 --param host=<account>.r2.cloudflarestorage.com --param region=auto --preset readonly
```

#### 方式 A：静态/临时 AK/SK（多字段加密凭据）

AWS 凭据为**多字段**加密凭据，依次写入同名凭据时会自动合并字段（不会覆盖已有的同级字段；列表接口只返回字段名，绝不返回明文）：

```bash
cx secret set dev/aws --scope shared --field access_key_id=AKIA... --field secret_access_key=...
# 使用 STS 临时凭据时可额外写入（可选）
cx secret set dev/aws --scope shared --field session_token=...
```

#### 方式 B：无密钥认证（内置 OIDC Issuer + STS `AssumeRoleWithWebIdentity`）

`cx-server` 自身提供一个只读 OIDC Issuer（`{external_url}/.well-known/openid-configuration` 与 `{external_url}/.well-known/jwks.json`，RS256 签名密钥加密持久化于数据库）。平台参数填写 `role_arn` 后**无需录入任何 AWS AK/SK**：

1. 确保 OIDC Issuer 地址为 AWS 可访问的公网 HTTPS 地址，并建议配置 `CX_MASTER_KEY` 加密保存签名密钥：
   - 默认直接使用 `[http].external_url`（例如 `https://cx.example.com`）。
   - 若控制面 `external_url` 仅内网可达，可在 `[security]` 中设置独立的 `aws_oidc_issuer = "https://oidc.example.com"`，公网反代只需转发 `GET /.well-known/openid-configuration` 与 `GET /.well-known/jwks.json` 两个只读路径到内网 `cx-server`（其余路径返回 404）。
   - 签名密钥默认 RSA 4096 位，也可在 `[security]` 中显式设置 `aws_oidc_rsa_bits = 2048` / `3072` / `4096`（仅首次生成密钥时生效；已有部署如更换长度需先重置持久化密钥）。
2. 在 AWS IAM 中把 `https://cx.example.com` 添加为 **OpenID Connect Identity Provider**，Audience 填 `sts.amazonaws.com`。
3. 创建 IAM Role，信任策略按 Profile / 用户收窄（JWT 的 `sub` 形如 `profile:<profile>:user:<email>`，`aud` 固定为 `sts.amazonaws.com`）：

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Principal": { "Federated": "arn:aws:iam::<account-id>:oidc-provider/cx.example.com" },
    "Action": "sts:AssumeRoleWithWebIdentity",
    "Condition": {
      "StringEquals": { "cx.example.com:aud": "sts.amazonaws.com" },
      "StringLike": { "cx.example.com:sub": "profile:dev:user:*" }
    }
  }]
}
```

4. 挂载平台时只需填写 `role_arn`（`s3` Provider 连接 AWS S3 时同样适用）：

```bash
cx platform add aws -p dev --param region=us-east-1 \
  --param role_arn=arn:aws:iam::123456789012:role/cx-dev --preset readonly
```

请求到达时，`cx-server` 实时签发 5 分钟有效的 Web Identity JWT 并调用 STS 换取短期 `ASIA...` 凭据（内存缓存至过期前 5 分钟自动续期），再用它重签上游请求；CloudTrail 中的 `RoleSessionName` 为当前 `cx` 用户邮箱，真实密钥完全不出现在客户端或数据库凭据表中。未填写 `role_arn` 时仍使用方式 A 的静态凭据；失败时返回 `502 AWS_WEB_IDENTITY_FAILED` 并写入审计。

#### 策略与高级用法

可用 L7 规则进一步收窄 S3 路径，或按 AWS Action（`?Action=` 查询串、`X-Amz-Target` 头或表单 `Action=`）限制 API 调用：

```bash
# 路径风格：仅允许对指定 Bucket 读写（host 为 s3.us-east-1.amazonaws.com）
cx rule add -p dev --platform aws --effect allow --methods GET,PUT --hosts s3.us-east-1.amazonaws.com --paths "/my-bucket/**"

# 虚拟主机风格：按 Bucket 精确域名限定（通配规则仅支持最左一级 *）
cx rule add -p dev --platform aws --effect allow --methods PUT --hosts my-bucket.s3.us-east-1.amazonaws.com --paths "/**"

# 仅允许指定 AWS Action（支持 glob，如 Describe*）；Web 控制台规则表的「MCP」列会以 `aws:` 展示
cx rule add -p dev --platform aws --effect allow --methods '*' --hosts sts.amazonaws.com --aws-actions GetCallerIdentity
```

> 带 `aws_actions` 的规则仅在请求携带可识别的 AWS Action 时才会命中；当同一 `(host, path)` 存在 Action 规则时，仅放行 `GET`/`HEAD` 的无 Action 规则不会放行 `?Action=...` 请求。

之后即可通过 `cx activate` 激活的终端或 `cx exec` 直接使用 `awscli`，无需本地保存真实密钥：

```bash
eval "$(cx activate bash -p dev)"
aws sts get-caller-identity
aws s3 ls

# 或一次性执行
cx exec -p dev -- aws sts get-caller-identity
cx exec -p dev -- aws s3 ls s3://my-bucket/
```

> 默认情况下 `cx` 会隔离宿主机的 `~/.aws` 配置（避免真实密钥泄露进沙箱）；若确需读取宿主 AWS 配置/Profile，请显式设置 `CX_ALLOW_HOST_AWS_CONFIG=1`。

### 10. Google Workspace（Gmail / Drive / Calendar / Docs / Sheets，OAuth2 自动刷新）

内置 `google-workspace` Provider 基于通用 `mode = "oauth2_refresh"` 注入模式：服务端加密保存 OAuth2 的 `client_id`、`client_secret` 和 `refresh_token`，请求到达时自动向 `https://oauth2.googleapis.com/token` 换取并缓存短期 `access_token`（过期前自动续期，若上游轮换 `refresh_token` 会自动加密回写），以 `Authorization: Bearer` 注入上游请求，并自动从响应中擦除真实令牌。

在 Web 控制台填好 `client_id` 和 `client_secret` 后，可直接点击 **「连接账号并获取 Refresh Token」** 通过内置 OAuth2 Authorization Code + PKCE 流程完成授权并持久化已授权 Scope（也可通过 CLI 手动写入）。

客户端只持有虚拟占位密钥 `GOOGLE_WORKSPACE_CLI_TOKEN`（直接兼容 Google 官方 [`gws` CLI](https://github.com/googleworkspace/cli) 及 `gws mcp`）与 `GOOGLE_ACCESS_TOKEN`（便于 `curl` / SDK 使用）：

```bash
# 挂载 Google Workspace（readonly 仅允许 GET/HEAD 读操作；full 允许读写）
cx platform add google-workspace -p default --preset readonly

# 手动写入多字段加密凭据（或直接在 Web 控制台一键 OAuth2 授权获取 refresh_token）
cx secret set default/google-workspace --scope shared \
  --field client_id=... \
  --field client_secret=... \
  --field refresh_token=...

# 可选：用 L7 规则按服务/路径进一步收窄（例如仅允许读 Gmail 和读写 Calendar）
cx rule add -p default --platform google-workspace --effect allow \
  --methods GET --hosts gmail.googleapis.com --paths "/gmail/v1/users/me/**"
cx rule add -p default --platform google-workspace --effect allow \
  --methods GET,POST,PATCH,DELETE --hosts www.googleapis.com --paths "/calendar/v3/**"

# 无密钥直接调用 gws / curl
cx exec -p default -- gws gmail users messages list --params '{"userId":"me","maxResults":5}'
cx exec -p default -- gws drive files list --params '{"pageSize":10}'
cx exec -p default -- gws calendar events list --params '{"calendarId":"primary","maxResults":5}'
```

### 11. Telegram Bot API（路径前缀注入 `path_prefix`）

内置 `telegram-bot` Provider 基于 `mode = "path_prefix"`，自动将 `/bot<virtual_key>/...` 与 `/file/bot<virtual_key>/...` 中的虚拟 Token 替换为真实 Bot Token，并内置三档策略预设：

- `readonly`：仅允许查询 Bot/群组信息、拉取更新与下载文件
- `messaging`：适合 AI Agent 日常收发与主动推送，禁止修改 Webhook、踢人/封禁、登出等管理操作
- `full`：全部 Bot API 方法

```bash
cx platform add telegram-bot -p default --preset messaging
printf '%s' "$TELEGRAM_BOT_TOKEN" | cx secret set default/telegram-bot --scope shared --stdin
cx exec -p default -- curl -s "https://api.telegram.org/bot${TELEGRAM_BOT_TOKEN}/getMe"
```

### 12. Netcup SCP REST API（OAuth2 Device Flow + 静态公开 `client_id`）

内置 `netcup-scp` Provider 基于 `mode = "oauth2_refresh"` 的公开客户端与 RFC 8628 Device Authorization Flow（无需配置第三方回调地址或 `client_secret`），服务端自动用 `offline_access` `refresh_token` 换取短期 Keycloak `access_token` 并在上游轮换时自动回写。

内置三档策略预设：
- `readonly`：仅允许 `GET` / `HEAD` 查询服务器、监控、网络与任务状态
- `standard`：日常运维（允许开关机、创建快照、防火墙/rDNS/VLAN/ISO 等），**显式拒绝**格式化磁盘、重装系统、快照回滚/删除、删除网卡、开启救援系统、修改磁盘驱动及删除账号级资源等高危破坏性操作
- `full`：全部 `/scp-core/api/**` 权限

```bash
cx platform add netcup-scp -p default --preset standard
# 在 Web 控制台对应平台点击「发起设备码授权（Device Flow）」完成 Netcup 登录确认后即可直接调用：
cx exec -p default -- curl -s -H "Authorization: Bearer $NETCUP_SCP_TOKEN" \
  https://www.servercontrolpanel.de/scp-core/api/v1/servers
```

## Server Deployment (Docker / GHCR)

Multi-arch images (`linux/amd64`, `linux/arm64`) are published to GHCR on every `v*` release:

```bash
docker pull ghcr.io/reonokiy/cx-server:latest
```

Or build locally:

```bash
# Fast local build (uses host Rust + debian:bookworm-slim, ~145MB)
mise run docker-build

# Or self-contained multi-stage Docker build (no host Rust required)
mise run docker-build-full
```

See [deploy/docker-compose.example.yml](deploy/docker-compose.example.yml), [deploy/server.docker.toml.example](deploy/server.docker.toml.example), and [deploy/nginx.conf.example](deploy/nginx.conf.example) for a complete PostgreSQL 17 + `cx-server` setup.

### Docker Compose + Nginx 部署步骤

1. 准备目录并复制示例配置（域名 `cx.example.com` 需解析到服务器公网 IP）：

```bash
mkdir -p /opt/cx/{providers,profiles,certs} && cd /opt/cx
cp /path/to/cx/deploy/server.docker.toml.example server.toml
cp /path/to/cx/deploy/docker-compose.example.yml docker-compose.yml
# 把证书放到 /opt/cx/certs/fullchain.pem 与 /opt/cx/certs/privkey.pem
```

2. 编辑 `server.toml`：
   - `[http].external_url = "https://cx.example.com"`（HTTPS、无端口、无末尾斜杠；AWS Web Identity 会从这里拉取 discovery/JWKS）。
   - `[oidc]` 指向你的登录 IdP，并在环境变量设置 `CX_OIDC_CLIENT_SECRET`。
   - `[quic].cert / key` 指向容器内 `/etc/cx/certs/...`；`public_addr = "cx.example.com:443"`（经 Nginx `stream` UDP 443 转发到 `127.0.0.1:8443`）。
   - `[security].aws_oidc_rsa_bits` 默认 `4096`，需要时显式改 `2048` / `3072`。

3. 准备 `.env`（`CX_MASTER_KEY` 用于加密 DB 凭据与 AWS OIDC 签名私钥）：

```bash
cat > .env <<EOF
CX_POSTGRES_PASSWORD=$(openssl rand -base64 24 | tr -d '/+=' | cut -c1-24)
CX_MASTER_KEY=$(openssl rand -base64 32)
CX_OIDC_CLIENT_SECRET=replace-with-your-idp-secret
# 使用已发布 GHCR 镜像时填版本号或 latest；使用本地构建镜像时设为 local
CX_SERVER_TAG=latest
EOF
chmod 600 .env
```

4. 准备镜像：
   - **使用 GHCR 预构建镜像（推荐）**：直接拉取 `ghcr.io/reonokiy/cx-server:latest`（或指定版本如 `0.1.0`）。
   - **本地构建**：在仓库根目录执行 `mise run docker-build-full`（生成 `ghcr.io/reonokiy/cx-server:local`），并将 `.env` 中 `CX_SERVER_TAG` 设为 `local`。

5. 配置 Nginx（`deploy/nginx.conf.example`，需要 `ngx_stream_module`），TLS 证书使用 `fullchain.pem`/`privkey.pem`；防火墙开放 `443/tcp` 与 `443/udp`（只经 Nginx 暴露 QUIC 时请将 compose 中 `8443/udp` 改为 `127.0.0.1:8443:8443/udp` 或限制端口）。启动：

```bash
docker compose up -d --wait
docker compose logs -f cx-server
curl -fsS https://cx.example.com/healthz
curl -fsS https://cx.example.com/.well-known/openid-configuration | jq '.issuer, .jwks_uri'
curl -fsS https://cx.example.com/.well-known/jwks.json | jq '.keys[0] | {kty, alg, kid}'
```

6. 启用 AWS 无密钥：在 AWS IAM 把 `https://cx.example.com` 添加为 OIDC Identity Provider（Audience `sts.amazonaws.com`），创建按 `sub` 收窄的 IAM Role（示例见上文「方式 B」），然后挂载平台：

```bash
cx login --server https://cx.example.com
cx platform add aws -p dev --param region=us-east-1 \
  --param role_arn=arn:aws:iam::<account-id>:role/cx-dev --preset readonly
```

> 数据库迁移 `0007_server_settings.sql` 会在新版 `cx-server` 启动时自动执行；`/etc/cx/providers` 仅用于自定义/文件 Provider，内置 `aws`/`s3` 已编译进镜像。若 `cx-server` 收不到 AWS STS 响应，检查服务器出站 HTTPS 到 `sts.amazonaws.com`（中国区为 `sts.<region>.amazonaws.com.cn`）是否放行。

## Release Workflow

Push a semantic version tag to trigger [`.github/workflows/release.yml`](.github/workflows/release.yml):

```bash
git tag v0.1.0
git push origin v0.1.0
```

This automatically:
1. Builds native `x86_64-unknown-linux-gnu` and `aarch64-unknown-linux-gnu` CLI archives (`cx-<tag>-<target>.tar.gz` + `.sha256` + `SHA256SUMS.txt`) with build provenance attestations and publishes a GitHub Release ready for `mise use -g github:reonokiy/cx`.
2. Builds native `linux/amd64` and `linux/arm64` `cx-server` container images and publishes a multi-arch manifest to `ghcr.io/reonokiy/cx-server`.
