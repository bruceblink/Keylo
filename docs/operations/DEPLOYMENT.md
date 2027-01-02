# Keylo 部署手册

本手册包含 Keylo v3.0.4 和 Console v1.0.3 的发布基线。正式资产以各自发行页为准。
Keylo 3.0.4 特例的历史部署评估见本页末尾。当前候选 v3.1.0-rc.1 包含 K31-01 和 K31-02。
候选部署须核对迁移与配对规格。发布和生产验收状态以各自记录为准。
已发布的 Keylo [v3.0.2](https://github.com/bruceblink/Keylo/releases/tag/v3.0.2)
配对 Console [v1.0.1](https://github.com/bruceblink/keylo-console/releases/tag/v1.0.1)。
部署该版本时使用 [v3.0.2 部署手册](https://github.com/bruceblink/Keylo/blob/v3.0.2/docs/operations/DEPLOYMENT.md)
及同一标签的脚本，并按发行清单核验镜像签名和摘要。已发布的 v3.0.4 使用 OpenAPI 1.23.0，
共 149 项操作。该版本规格的 SHA-256 为
`6415d7761cbd55f92a2c27c36aa54fed33f215ba09ab20a5cf9d646a517f064d`。
配对 Console 的接口和验收须单独核对。主线 Keylo 为 AGPL，v3.0.2 已发布版本保持 MIT。
从 2.x 等旧版本进入 PostgreSQL-only 的 3.0 时须全新安装。旧版本恢复使用对应标签的手册和备份。
已运行的 3.0.2 使用本节的同系列升级流程，保留数据库、管理员及 TOTP。

## Fly.io 部署与发布顺序

### v3.1.0-rc.1 候选升级

候选使用 OpenAPI 1.25.0，共 158 项操作。配对 Console 须按精确提交和规格摘要核对。
在停止旧实例及其他写入方后，备份数据库并验证恢复方案。使用迁移身份执行迁移，
再用受限运行身份启动候选。迁移会检查规范化邮箱碰撞。发现碰撞时须由账号所有者分别处理，
不得合并账号。旧邮箱标记和历史链接不会自动授予恢复资格。

账户邮件开关默认为启用。邮件提供方为 `disabled` 或配置不可用时，不提供邮件恢复能力。
按[账户邮件运维说明](SMTP_OPERATIONS.md)核对 HTTPS 公共地址、Resend API 凭据、配对 Console 页面、
来源及 CSRF 设置，并在获准的测试环境验证真实收信。生产部署期间使用维护模式阻止业务请求。
配置与验收通过后开放服务，无须单独设置启用开关。需要关闭账户邮件时设置
`ACCOUNT_EMAIL_ENABLED=false` 并重启所有实例。开放前核对 Fly 环境中没有遗留的关闭设置。
配置须包含 `MAIL_PROVIDER=resend` 和有效的
`OIDC_PUBLIC_ISSUER`。

Fly 配置省略 `ACCOUNT_EMAIL_ENABLED`。配置设置 `MAIL_PROVIDER=resend`、`RESEND_FROM` 和
`RESEND_API_URL`，后者为完整投递端点 `https://api.resend.com/emails`。
部署前通过受保护的 Fly secret 设置 `RESEND_API_KEY`。Keylo 使用该值调用 Resend HTTPS API。
禁止记录凭据值。此配置不需要 SMTP 凭据或密文文件挂载。请求超时使用提供方默认值。
在精确 main 提交的 CI 通过后，可先运行 Fly 工作流并选择 `build_only=true`。该运行生成
`keylo-candidate-<run_id>-<attempt>` 产物，不访问 Fly。维护窗口内在同一 main 提交运行工作流，
将成功的预构建运行 ID 填入 `prepared_run_id`。工作流核对运行、产物、镜像标签与摘要后部署。
默认不填写该参数时，工作流仍直接构建并部署。完成后端与配对 Console 验收后，另行通过
解除维护模式并核对公开页面及真实收信。

回退先关闭账户邮件并重启，撤销未完成的邮箱请求和重置链接。保留已生效邮箱、凭据版本、
TOTP、恢复码及会话撤销结果。旧版本若无法识别这些状态，须保持维护并按备份恢复方案处理，
不得直接回退数据库。已签发的自包含 OIDC 访问令牌由接收方按原有效期处理。

### 3.0.4 临时维护模式

在停止旧实例和业务写入后，通过 Fly 暂存环境设置 `KEYLO_MAINTENANCE_MODE=true`，
再部署验收镜像。未设置或设置为 `false` 时关闭。其他值会使服务启动失败。
开启时仅允许无查询参数的 GET `/healthz`、`/readyz` 和 `/api/v1/bootstrap`。
其余请求返回 503，并禁止缓存。直接访问 Fly 地址也受此限制。
维护模式暂停本进程的 Console 作业、撤权发布和安全状态清理。它只控制 HTTP 入口和这些后台任务，
无法阻止其他进程、数据库连接或单独运行的迁移命令写入。运行实例须设置
`RUN_DATABASE_MIGRATIONS=false`，并单独停止旧实例及其他写入方。

核对公网探针、安装状态、服务提交和镜像摘要。维护期间无法通过普通业务接口验收登录。
配对业务验收应在隔离环境完成。生产开放后再进行获准的账号和权限核查。
验收失败时保持维护，按备份恢复方案处理数据库并回退对应版本。
验收通过并获准开放后，移除该环境设置，确认服务重启、探针和业务入口恢复。
同时移除 Cloudflare 临时维护路由，核对原路由和缓存行为。

在目标环境准备独立 PostgreSQL 数据库，执行迁移并限制运行角色权限。通过受保护的渠道设置 Fly 应用密钥 `DATABASE_URL`、`DATABASE_PASSWORD_ENC`、`DATABASE_PASSWORD_KEY`、`KEYLO_JWT_PRIVATE_B64`、`KEYLO_JWT_PUBLIC_B64`、`MFA_SECRET_KEY` 和 `KEYLO_INSTALLATION_CREDENTIAL`。JWT 密钥的文件挂载见 [fly.toml](../../fly.toml)。首次安装完成前，保留安装凭据供管理员私下使用。安装完成后按部署流程撤销一次性凭据。

为 Fly 应用 `keylo` 分配公开 IPv6 地址。将 `keylo.likanug.top` 的 Cloudflare 代理 AAAA 记录指向该地址。完成 Fly 域名证书签发，设置该主机名的 Cloudflare 回源模式为 Full (strict)。保留 Fly 域名验证所需的 DNS 记录。

在 main 提交的完整 CI 成功后，手动运行 [Fly 部署验收](../../.github/workflows/fly-deploy.yml)。工作流使用 `fly-acceptance` 环境的应用专用 `FLY_API_TOKEN`。限制该环境只允许 main 部署，定期轮换令牌。工作流按提交构建候选镜像，部署后检查 Fly 机器、地址和 Cloudflare 公开入口，并保存验收证据。首次安装尚未完成时，健康检查可通过，readiness 返回 `setup_incomplete`。管理员须在安装向导中绑定验证器，完成后再核对 readiness 和双因素登录。

### 已安装的 3.0.2 升级

部署前备份 PostgreSQL、迁移账本、JWT、MFA 和数据库连接密钥及部署配置。
在隔离环境核验恢复能力。确认连接的是原数据库，安装状态为 `ready`，原管理员可用 TOTP 登录。
不要重新运行安装向导、生成密钥或执行管理员引导。保留原有用户和验证器记录。

使用本次候选二进制及独立迁移身份执行 `keylo migrate`。按下文配置迁移连接，
设 `RUN_DATABASE_MIGRATIONS=true` 和 `ENABLE_SUPER_ADMIN_BOOTSTRAP=false`。
迁移身份须有目标 schema 的迁移权限。运行身份须在迁移后获得新增表的所需权限，
并保持对迁移账本只读。可设置 `DATABASE_RUNTIME_ROLE` 让迁移命令授予这些权限。
完成后恢复运行身份和 `RUN_DATABASE_MIGRATIONS=false`。Fly 工作流不执行数据库迁移。
迁移失败时保留原库和账本，检查错误后修复并重试，暂不部署新镜像。
显式执行 `migrate` 或 `provision-migrate` 时，程序在迁移后检查安装完成标记。
已安装实例只执行迁移、运行权限和密钥环检查，跳过默认客户端及管理员播种。
首次安装仍执行原初始化步骤。显式 `seed-admin` 仍会更新指定的管理客户端。

新增安装权限仅在能确认原始安装者且无相应撤权记录时补授。核查平台权限时不要手工重建管理员。
部署后须确认 `/readyz` 为 200、bootstrap 为 `ready`，并由原管理员完成密码和新 TOTP 登录。
核对平台敏感操作的权限与审计。仅健康检查或 `setup_required` 不能证明升级成功。
需要回退时先核对旧程序与已迁移数据库的兼容性。无法兼容时，按已验证的恢复方案同时恢复
数据库、密钥和原版本配置，评估升级后的写入影响。禁止直接降低迁移版本或重置 TOTP。

当前源码另包含 P1–P5 表精简迁移，验收状态见[开发计划](../plans/01-keylo-development-plan.md)。
这些迁移删除旧表。升级前须停止旧版本实例和后台写入，并验证独立备份可恢复。
详细前置检查与回退边界见[数据表精简方案](../design/05-database-consolidation.md)。

原生令牌默认受众为 `keylo`。如显式设置 `JWT_AUDIENCES`，须包含 `keylo`。
检查原生客户端的受众配置并重新登录。旧 `admin-backend` 用户令牌不能用于要求 `keylo` 的接口。
机器客户端若仍约定使用 `admin-backend`，须单独核对其签发和接收配置。

同一提交的 Fly 验收成功后，按 [Release 规范](RELEASE_POLICY.md)创建 Tag。发布工作流读取该次验收的 digest，核验并签名同一个镜像。验收失败时检查工作流和服务状态，修复后重新运行验收。

## 本机快速安装

准备 Docker Compose 和配对的 Console 源码。在 Keylo 仓库执行

```bash
docker compose -f compose.quick.yml up -d --build
docker compose -f compose.quick.yml ps -a
```

模板默认从 `../keylo-console` 构建独立 Console。源码目录不同时，设置
`KEYLO_CONSOLE_CONTEXT`。已有配对的本地镜像时，设置 `KEYLO_IMAGE` 和
`KEYLO_CONSOLE_IMAGE`，然后执行
`docker compose -f compose.quick.yml up -d --no-build`。
模板不会拉取尚未发布的 Keylo 或 Console 镜像。
快速模板使用独立的 `keylo-quick` 项目名和卷。需要多个独立环境时，
可在所有 Compose 命令中使用相同的 `-p <项目名>`，并为各环境设置不同端口。
不要将快速模板的项目名设为高级部署的项目名。

默认打开 `http://localhost:8080/setup`。模板使用 `saas-platform`。
通过 `KEYLO_MODE` 选择其他部署模式。通过 `KEYLO_CONSOLE_PORT` 修改本机端口时，
默认公开地址会同步变化。设置 `KEYLO_PUBLIC_URL` 可明确指定公开地址。
`MFA_REQUIRE_FOR_ADMINS=true` 可要求管理员登记多因素认证。
本人 TOTP 设置需要所有 Keylo 实例使用相同且稳定的 `MFA_SECRET_KEY`。缺少有效密钥时，
Console 报告 TOTP 设置不可用。升级后保留现有加密密钥和已启用的因子。
快速模板允许本机 HTTP，仅用于本机体验和验收。生产环境请使用高级模板并配置 HTTPS。

安装码保存在受限卷中。将其复制到仓库外的受限文件，再用本机安全编辑器查看。
以下命令不会输出安装码。

```bash
install -d -m 700 "$HOME/.config/keylo"
umask 077
docker compose -f compose.quick.yml cp \
  secrets:/secrets/install/installation-credential \
  "$HOME/.config/keylo/quick-installation-credential"
chmod 600 "$HOME/.config/keylo/quick-installation-credential"
```

在安装页面输入安装码并创建管理员。完成后核验
`curl -fsS http://localhost:2345/readyz` 和 Console 登录。安装码不能再次创建管理员。
完成安装后安全处理复制的文件。不要将安装码写入命令、日志或仓库。

`secrets` 首次生成持久化密钥。重启时复用原值。复制中断后，服务从受限源卷恢复缺失文件。
文件与源卷不一致，或源卷丢失但其他密钥仍存在时，启动会停止。请从同一恢复点恢复密钥卷。
不要删除数据库卷或重新生成密钥。数据库卷已存在但所有密钥卷丢失时，数据库认证会失败。
请恢复原密钥。备份数据库时，同时备份源密钥卷和部署配置，并限制备份访问。

快速模板中的 JWT 文件只读。该模板不支持在线轮换 JWT 密钥。
需要轮换时，使用高级模板配置可写密钥目录和对应轮换文件路径，并先验证备份与恢复。
不要直接修改快速模板的派生密钥文件。需要修改密钥时，先完成迁移方案。

## 外部 PostgreSQL 和非交互安装

以下步骤在 Keylo 仓库根目录执行。示例使用独立空数据库和已有迁移身份。迁移身份须拥有
目标数据库和 schema 的迁移权限，并可创建受限登录角色。不要连接旧版本数据库。
运行进程使用独立的受限身份。数据库网络、TLS 和访问规则由部署环境配置。
执行前核对当前环境变量和仓库根目录的 `.env`。清除会覆盖下方文件配置的旧密钥变量。

### 使用 `verify-full` 验证数据库证书

需要验证外部 PostgreSQL 证书时，可在下方迁移和运行身份的 `DATABASE_URL` 中分别加入
`?sslmode=verify-full&sslrootcert=/absolute/path/ca.crt`。例如
`postgres://keylo_migrator@db.example:5432/keylo?sslmode=verify-full&sslrootcert=/absolute/path/ca.crt`。
运行身份改用对应用户名，保留相同的验证参数。通过下方独立的密码文件提供密码。
请将证书路径替换为 Keylo 实际运行环境中可读取的绝对路径。容器运行时须挂载 CA 文件，
并确认 Keylo 服务账号可读取该文件。

连接地址的主机名须与服务器证书匹配。使用 HAProxy TCP 透传时，Keylo 验证的是固定代理地址
中的主机名。每个可能接收连接的 PostgreSQL 节点证书都须在 SAN 中包含该主机名。
本机验收使用 TLS 1.3 作为服务端最低版本。生产环境须根据目标环境的安全策略单独配置和验收。
连接参数说明见 [PostgreSQL 证书验证](https://www.postgresql.org/docs/17/libpq-ssl.html)和
[SQLx PostgreSQL 连接选项](https://docs.rs/sqlx/0.9.1/sqlx/postgres/struct.PgConnectOptions.html)。

先准备仓库外的受限目录。以下命令要求目录尚不存在。目录已存在时，停止操作并核对原密钥。

```bash
KEYLO_PRIVATE_DIR="$HOME/.config/keylo/external-new"
install -d -m 700 "$HOME/.config/keylo"
mkdir -m 700 "$KEYLO_PRIVATE_DIR"
```

用安全编辑器将现有迁移身份的数据库密码写入
`$KEYLO_PRIVATE_DIR/.database_password`，并将文件权限设为 600。该密码须与数据库中
迁移身份的密码一致。不要将密码写入命令或终端历史。

全新安装可使用仓库脚本生成密码密文、解密 key、JWT 密钥、MFA 密钥和安装码。
脚本会复用上一步提供的迁移密码，并为运行身份生成独立密码。运行密码明文与对应密文
表示同一个密码。迁移命令使用该明文创建运行角色并验证登录。

```bash
(
  set -e
  umask 077
  test -s "$KEYLO_PRIVATE_DIR/.database_password"
  python3 -m venv "$HOME/.config/keylo/tools-venv"
  "$HOME/.config/keylo/tools-venv/bin/python" -m pip install cryptography
  py="$HOME/.config/keylo/tools-venv/bin/python"
  "$py" scripts/secret_tool.py generate-deployment \
    --secret-dir "$KEYLO_PRIVATE_DIR" --keep-database-plain
  "$py" scripts/secret_tool.py generate-rsa \
    --out-private "$KEYLO_PRIVATE_DIR/jwt-private.pem" \
    --out-public "$KEYLO_PRIVATE_DIR/jwt-public.pem"
  "$py" scripts/secret_tool.py generate-key --out "$KEYLO_PRIVATE_DIR/mfa-key"
  "$py" scripts/secret_tool.py generate-key --out "$KEYLO_PRIVATE_DIR/installation-credential"
)
```

生成命令仅用于全新安装。不要对已有部署重复执行。备份密钥文件并限制访问。
如需从源码构建二进制，先执行 `rustup run stable rustc -Vv` 核对工具链，
再执行 `cargo build --locked --release --bin keylo`。
也可将 `KEYLO_BIN` 设置为已核验的配对二进制路径。

```bash
KEYLO_BIN="${KEYLO_BIN:-$PWD/target/release/keylo}"
export DATABASE_URL=postgres://keylo_migrator@db.example:5432/keylo
export DATABASE_PASSWORD_ENC_FILE="$KEYLO_PRIVATE_DIR/.database_password.enc"
export DATABASE_PASSWORD_KEY_FILE="$KEYLO_PRIVATE_DIR/.database_password.key"
export DATABASE_RUNTIME_ROLE=keylo_runtime
export DATABASE_RUNTIME_PASSWORD_FILE="$KEYLO_PRIVATE_DIR/.database_runtime_password"
export JWT_PRIVATE_KEY_PATH="$KEYLO_PRIVATE_DIR/jwt-private.pem"
export JWT_PUBLIC_KEY_PATH="$KEYLO_PRIVATE_DIR/jwt-public.pem"
export MFA_SECRET_KEY_FILE="$KEYLO_PRIVATE_DIR/mfa-key"
export KEYLO_INSTALLATION_CREDENTIAL_FILE="$KEYLO_PRIVATE_DIR/installation-credential"
export OIDC_PUBLIC_ISSUER=https://identity.example.com
export CORS_ALLOWED_ORIGINS=https://identity.example.com
export SERVER_ADDR=127.0.0.1
export SERVER_PORT=2345
export ENABLE_SUPER_ADMIN_BOOTSTRAP=false
export KEYLO_MODE=saas-platform
export ENVIRONMENT=production
export RUN_DATABASE_MIGRATIONS=true
"$KEYLO_BIN" provision-migrate
```

命令创建或核验受限运行角色，验证该角色的密码，再执行迁移和权限授权。
已有角色权限异常、拥有对象或密码不匹配时，命令会停止。修复角色或恢复正确密码后再执行。
重复执行不会重建数据库。数据库的网络、TLS 和访问规则须由部署环境配置。
数据库服务不得将密码写入日志。执行角色创建时应核对服务端的语句日志配置。
迁移使用独立数据库连接设置全局范围，以写入受行级安全策略保护的迁移数据。
迁移成功或失败后都会关闭该连接。运行连接不会继承该范围。
迁移失败时，保留数据库和迁移账本，修复权限或连接问题后重新执行迁移。

随后切换为运行身份。为运行进程准备单独的受限目录，只复制运行所需文件。
生产环境应使用独立服务账号及文件权限，禁止运行进程读取迁移密码文件。

```bash
KEYLO_RUNTIME_DIR="$HOME/.config/keylo/external-runtime"
mkdir -m 700 "$KEYLO_RUNTIME_DIR"
install -m 600 "$KEYLO_PRIVATE_DIR/.database_runtime_password.enc" \
  "$KEYLO_PRIVATE_DIR/.database_runtime_password.key" \
  "$KEYLO_PRIVATE_DIR/jwt-private.pem" "$KEYLO_PRIVATE_DIR/jwt-public.pem" \
  "$KEYLO_PRIVATE_DIR/mfa-key" "$KEYLO_PRIVATE_DIR/installation-credential" "$KEYLO_RUNTIME_DIR/"
```

取消迁移密码相关变量，设置运行密码密文和 key 文件。

```bash
unset DATABASE_RUNTIME_PASSWORD_FILE DATABASE_RUNTIME_ROLE
export DATABASE_URL=postgres://keylo_runtime@db.example:5432/keylo
export DATABASE_PASSWORD_ENC_FILE="$KEYLO_RUNTIME_DIR/.database_runtime_password.enc"
export DATABASE_PASSWORD_KEY_FILE="$KEYLO_RUNTIME_DIR/.database_runtime_password.key"
export JWT_PRIVATE_KEY_PATH="$KEYLO_RUNTIME_DIR/jwt-private.pem"
export JWT_PUBLIC_KEY_PATH="$KEYLO_RUNTIME_DIR/jwt-public.pem"
export MFA_SECRET_KEY_FILE="$KEYLO_RUNTIME_DIR/mfa-key"
export KEYLO_INSTALLATION_CREDENTIAL_FILE="$KEYLO_RUNTIME_DIR/installation-credential"
export RUN_DATABASE_MIGRATIONS=false
"$KEYLO_BIN" init < "$KEYLO_RUNTIME_DIR/installation.json" &&
  unset KEYLO_INSTALLATION_CREDENTIAL_FILE &&
  "$KEYLO_BIN" serve
```

执行上面的 `init` 前，将以下平台安装请求保存为 `$KEYLO_RUNTIME_DIR/installation.json`，权限设为 600。
请通过安全编辑器填写实际密码，并将示例公开地址替换为实际地址。
配置中已有安装码时，输入文件可省略 `installation_credential`。公开地址须与 issuer 一致。

```json
{
  "mode": "platform",
  "deployment_mode": "saas-platform",
  "site_name": "Keylo",
  "public_url": "https://identity.example.com",
  "organization_name": "Example",
  "administrator": {
    "username": "admin",
    "password": "<通过安全编辑器填写>"
  }
}
```

开启管理员多因素认证时，平台请求还须包含 `totp`，其中 `secret` 为 32 字符无填充大写 Base32，
`code` 为该密钥当前的一次性验证码。请保护输入文件并在安装后按安全要求处理。
其他模式使用对应的 `deployment_mode`。`saas-platform` 使用 `site_name` 作为运营方名称，不传 `organization_name`，不创建客户。
`standalone-iam` 和 `standalone-pki` 不得填写组织名称。`standalone-admin` 可按需填写。
输入无效、安装码错误或数据库已安装时，命令会失败并保留现有数据。
`init` 与浏览器安装使用相同服务。安装成功输出管理员标识符，只有创建客户组织时才有对应组织标识符。

需要浏览器安装时，完成运行目录和环境变量配置后，跳过 `init`，直接执行
`"$KEYLO_BIN" serve`，保留安装码文件配置。
将 Console 和 API 通过同一 HTTPS 来源部署，按第 4 节配置代理。浏览器访问来源须与
`OIDC_PUBLIC_ISSUER` 和 `CORS_ALLOWED_ORIGINS` 一致。安装后撤下安装码配置。
运行环境应单独配置受限身份及其密码文件，不得挂载迁移身份的密码文件。

## 1. 部署边界

Compose 包含 `postgres`、`keylo-migrate` 和 `keylo`。PostgreSQL 首次初始化创建迁移身份和受限运行身份。迁移服务执行 SQLx 迁移并授予运行身份所需的表和序列权限。Keylo 使用运行身份启动，不执行迁移。

本手册提供源码构建和隔离验收步骤。生产使用前，须完成目标环境的镜像、网络、权限、备份恢复和安全验收。
已发布 v3.0.2 的镜像及签名见[发行清单](https://github.com/bruceblink/Keylo/releases/tag/v3.0.2)。
当前开发主线的本地构建不构成已签名的发布产物。

## 2. 准备配置

如需初始化管理员使用多因素认证，在首次启动和安装前设置
`MFA_REQUIRE_FOR_ADMINS=true`。保留稳定的 `MFA_SECRET_KEY`。启动后读取
`/api/v1/bootstrap`，确认 `mfa_setup_required` 为 `true`，再使用安装码创建管理员。
向导须完成 TOTP 验证。旧组织安装请求无法绑定 TOTP，启用该策略时须使用平台安装流程。
安装码仅用于首次初始化，完成后不能再创建管理员。

在独立检出目录中核对源码提交、工作树和 Rust 工具链。准备新的数据库卷。旧版本数据库和部署备份只用于独立恢复原版本。

```bash
cp .env.example .env
python3 -m venv .venv
.venv/bin/python -m pip install cryptography
.venv/bin/python scripts/secret_tool.py generate-deployment --keep-database-plain
.venv/bin/python scripts/secret_tool.py generate-rsa
```

仅在全新环境生成密钥。已有环境必须恢复原密钥。保护 `.secrets`、`keys` 和配置文件。内置 PostgreSQL 首次初始化需要 `.secrets/.database_password` 和 `.secrets/.database_runtime_password`。保留并保护这两个文件，直到确认卷已初始化且不再需要重建。数据库密码密文和解密 key 必须与对应角色密码匹配。

在受保护的部署环境中设置 `ENVIRONMENT`、`OIDC_PUBLIC_ISSUER` 和 `MFA_SECRET_KEY`。生产 issuer 使用公开 HTTPS 地址。MFA 密钥保持稳定，并按实现要求提供。通过 `SECURITY_STATE_NAMESPACE` 设置安全状态命名空间，默认值为 `keylo`。连接同一数据库的实例必须使用相同值。

根据 [密文配置](SECRET_ENCRYPTION.md) 和 [JWT 密钥轮换](KEY_ROTATION.md)设置文件权限及备份。生产环境必须限制 PostgreSQL 宿主机端口访问。不要公开渲染后的 Compose 配置或日志。

## 3. 构建和启动

确认配置文件和密钥来源后，执行：

```bash
docker compose config --quiet
docker compose build keylo keylo-migrate
```

首次启动 Keylo 前，先准备下方安装覆盖配置和第 4 节的 Console 覆盖配置。第 4 节的启动命令会先等待 PostgreSQL 健康和迁移服务成功退出。失败时检查脱敏日志、数据库角色和迁移账本。

首次安装完成前，`/readyz` 可返回 `setup_incomplete`。限制安装期间的访问。将一次性安装凭据放在仓库外的受限文件中，通过 Compose 覆盖配置将文件挂载为 secret，并将 `KEYLO_INSTALLATION_CREDENTIAL_FILE` 设置为容器内路径。不要在命令参数或日志中写入凭据。通过同源 Console 的 `/setup` 填写站点、公开地址和管理员信息。使用 `saas-platform` 时只建立运营方和平台管理员，不传客户组织名称。零客户安装至少需要兼容 OpenAPI 1.26.0 的 Console。首次写入个人账号前，还须确认 Console 已适配 OpenAPI 1.27.0 的三类账号列表和详情；旧安装表单收到 409 时先升级客户端。安装后撤下凭据挂载，重建 Keylo，并核验 `/readyz` 返回 200。

首次安装可使用以下覆盖配置。将文件保存为部署目录中的 `compose.install.yml`，通过受保护的环境提供凭据文件的绝对路径。

```yaml
services:
  keylo:
    environment:
      KEYLO_INSTALLATION_CREDENTIAL_FILE: /run/secrets/keylo_installation_credential
    secrets:
      - source: installation_credential
        target: keylo_installation_credential
secrets:
  installation_credential:
    file: ${KEYLO_INSTALLATION_CREDENTIAL_PATH:?Set an absolute path outside the repository}
```

```bash
docker compose -f docker-compose.yml -f compose.install.yml -f compose.console.yml config --quiet
```

第 4 节使用两个覆盖文件一起启动 Keylo 和 Console。启动前不要单独启动不带安装凭据的 Keylo。安装凭据只在首次安装期间挂载。

## 4. Console 和同源代理

Console 独立构建和部署。使用与当前 Keylo OpenAPI 配对并经过验证的 Console 版本。通过同一 HTTPS 来源访问 Console 和 API。将 `/api/v1` 及其子路径转发至 Keylo。按启用的协议转发 OIDC 发现、JWKS、令牌、授权、密码恢复和邮箱验证路径。

可将以下覆盖配置保存为 `compose.console.yml`。将 `KEYLO_CONSOLE_IMAGE` 设置为已核验的配对镜像引用。外层 HTTPS 代理通过回环端口访问 Console。

```yaml
services:
  console:
    image: ${KEYLO_CONSOLE_IMAGE:?Set the verified Console image}
    restart: unless-stopped
    ports:
      - "127.0.0.1:8080:8080"
    environment:
      KEYLO_API_ORIGIN: http://keylo:2345
    networks:
      - keylo_public_network
```

```bash
docker compose -f docker-compose.yml -f compose.install.yml -f compose.console.yml up -d --no-build keylo console
docker compose -f docker-compose.yml -f compose.install.yml -f compose.console.yml ps -a
curl -fsS http://127.0.0.1:2345/healthz
curl -fsS http://127.0.0.1:2345/api/v1/bootstrap
```

确认 PostgreSQL 健康、`keylo-migrate` 已退出且退出码为 0，bootstrap 返回 `setup_required`，再通过 Console 完成安装。安装成功后移除安装覆盖文件，保留 Console 配置并重建 Keylo。

```bash
docker compose -f docker-compose.yml -f compose.console.yml up -d --no-build --force-recreate --no-deps keylo
docker compose -f docker-compose.yml -f compose.console.yml restart console
curl -fsS http://127.0.0.1:2345/readyz
curl -fsS http://127.0.0.1:2345/api/v1/bootstrap
```

确认 readiness 返回 200 且 bootstrap 返回 `ready`。若检查失败，限制访问并检查脱敏日志。

Keylo 能连接数据库但数据库处于只读状态时，`/readyz` 返回 HTTP 503。
响应包含 `error_code=database_not_ready` 和 `checks.database=read_only`。此时 `/healthz`
仍返回 200。检查 Keylo 的数据库地址是否指向可写主库，修正连接目标后再次请求 `/readyz`。
可使用以下命令查看状态码和响应体。

```bash
curl -sS -i http://127.0.0.1:2345/readyz
```

外层代理将页面请求交给 Console，将 `/v1/oidc/authorize`、`/v1/oidc/login`、`/v1/oidc/consent`、`/v1/auth/password-reset/request`、`/v1/auth/password-reset/confirm` 和 `/v1/auth/email-verification/confirm` 转发至 Keylo。按实际使用的协议转发其公开端点。Console 的 API 代理负责将 `/api/v1` 请求转发至 Keylo。

代理须保留方法、路径、查询、请求体、Cookie、`Accept`、`Set-Cookie` 和 `Location`。静态页面回退规则不得接管 API 或协议请求。核验浏览器登录、退出和会话。将 `CORS_ALLOWED_ORIGINS` 和公开 issuer 配置为实际允许的来源。

## 5. 验收与发布产物

- 核对 PostgreSQL 版本、迁移结果、运行角色权限和数据库备份。运行角色不得拥有建表、截断表或绕过行级安全策略的权限。
- 使用默认角色名称时，可通过数据库容器核对角色属性和权限。自定义运行角色时替换查询中的角色名。预期各布尔值均为 false。
- 确认 `/healthz`、`/readyz` 返回 200。验证登录、MFA、JWT/JWKS、OIDC、授权、撤销和审计。验证数据库故障时安全操作拒绝继续。
- 使用隔离数据库执行 [开发测试](../guides/DEVELOPMENT_TESTING.md) 和机器撤销验收。跨主机故障恢复须在目标环境单独验证。
- 正式发布镜像须按 [Release 规范](RELEASE_POLICY.md)核对源码 SHA、架构、镜像 digest、Cosign 签名身份、SBOM、provenance 和资产校验和。正式生产交付使用已验签并完成环境验收的镜像。上述 `keylo` Fly 环境在发布前按精确 main CI 提交部署候选镜像，核验并记录 digest。Release 对该 digest 签名并生成发布证据。源码本地构建不提供这些发布证据。

```bash
docker compose exec -T postgres sh -c '
  PGPASSWORD="$(cat /run/secrets/.database_password)" psql -U keylo_migrator -d keylo -X -v ON_ERROR_STOP=1 -c "
    SELECT rolsuper, rolcreatedb, rolcreaterole, rolbypassrls, rolinherit,
      has_schema_privilege(rolname, '\''public'\'', '\''CREATE'\'') AS can_create,
      has_table_privilege(rolname, '\''public.machine_revocation_stream'\'', '\''TRUNCATE'\'') AS can_truncate,
      has_table_privilege(rolname, '\''public._sqlx_migrations'\'', '\''INSERT'\'') AS can_write_migrations
    FROM pg_roles WHERE rolname = '\''keylo_runtime'\'';"
'
```

发布后使用实际 Tag 和发行页记录的镜像 digest 验签。将 `KEYLO_IMAGE` 设置为包含 digest 的镜像引用，将 `RELEASE_TAG` 设置为已核验的发布 Tag。

```bash
cosign verify "$KEYLO_IMAGE" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity "https://github.com/bruceblink/Keylo/.github/workflows/release.yml@refs/tags/$RELEASE_TAG"
```

## 6. 备份和恢复

备份 PostgreSQL 数据、SQLx 迁移账本、JWT/MFA 密钥、数据库凭据及配置。按权限保护备份，在隔离环境验证恢复。保留与恢复点匹配的镜像和 Console 配置。

恢复前停止写入并评估恢复点之后的数据损失。恢复到独立环境，核验迁移账本、角色、登录、撤销记录和各实例的重放状态。旧二进制不得连接不兼容的新库。失败时保留脱敏诊断和原备份，按已验证的恢复点恢复原部署。

禁止在生产环境执行 `docker compose down -v`、删除迁移账本或在没有备份时重新初始化数据库。scratch 容器不提供 Shell，使用宿主机 Docker 和 HTTP 探针排障。

### P1–P5 迁移检查与恢复

执行迁移前，在授权的迁移连接中核查旧会话的数量和最晚到期时间。以下查询仅输出统计值。
旧表删除后不再执行这些查询。

```sql
BEGIN;
SELECT set_config('keylo.scope', 'global', true);
SELECT count(*), max(expires_at) FROM public.sessions WHERE expires_at > now();
SELECT count(*), max(expires_at) FROM public.refresh_tokens
WHERE NOT revoked AND revoked_at IS NULL AND expires_at > now();
ROLLBACK;
```

P1 遇到未过期旧会话时停止。等待到期后重试。P2 允许有完整匹配新会话链的旧副本。
若缺少匹配记录，先等待旧令牌到期。若旧记录已撤销或过期但关联新会话仍有效，
核查并通过受支持的会话管理接口撤销对应新会话，再重试。不要修改旧记录来绕过检查。
迁移错误只报告数量。核查时限制访问，不输出令牌或摘要。

P3 核对平台角色、安装授权与撤权状态。P4 核对各类历史的版本及前后快照。
P5 核对平台和组织字典、软删除记录及明细顺序。迁移检查失败时保留账本和原数据，
在隔离副本定位原因。修复后使用同一候选重新执行迁移。

迁移后使用新版本启动并验证登录、刷新轮换与重放拒绝、账号停用、权限撤销、
审计查询及跨组织字典隔离。回退须先停止写入，核查备份后新增的业务和撤权数据。
旧程序不能直接连接新结构。按验证过的恢复点恢复数据库、密钥和匹配的程序。
恢复点之后的写入不会自动保留，恢复前须确定处理方式。

## v3.0.4 特例候选的部署评估

本节保留从已安装的 Keylo v3.0.3 升级到冻结功能源码 `4cf8a797` 的历史评估。配对 Console
冻结功能源码为 `adcc7ef`。Keylo v3.0.4 和 Console v1.0.3 已发布。部署时须按对应标签核对规格和产物。
其他起点及 3.1 开发版本须单独验证。

### 迁移与阻断条件

| 迁移 | 变化与停止条件 |
| --- | --- |
| [040000](../../migrations/20270101040000_add_console_session_lifetime.sql) | 为 Console 会话回填空闲时限和登录标识，保留原绝对截止时间。已过期会话不得恢复。检查策略默认值及旧会话过期行为。 |
| [050000](../../migrations/20270101050000_add_console_session_policy_audit.sql) | 扩展平台审计约束。原约束缺失、未验证或与已知版本不同会停止。保留原审计记录。 |
| [060000](../../migrations/20270101060000_drop_legacy_sessions.sql) | 删除旧 `sessions`。存在未过期记录时停止。停旧实例后等待到期，再重新检查。 |
| [070000](../../migrations/20270101070000_drop_legacy_refresh_tokens.sql) | 删除旧 `refresh_tokens`。未过期且未撤销的旧令牌须有匹配的客户端、令牌摘要和新刷新会话链。旧副本失效但新会话仍有效时也停止。通过受支持流程处理后重试。 |
| [080000](../../migrations/20270101080000_use_principal_roles.sql) | 将平台角色统一到 `principal_roles`，删除 `user_roles`。缺失主体映射、角色范围或类型冲突、无法证明的单源绑定、安装授权异常均阻止迁移。仅符合规则的内部用户旧绑定可回填。保留组织角色、非人类主体角色及已有安装授权。 |
| [090000](../../migrations/20270101090000_consolidate_object_change_history.sql) | 合并角色、权限和资源历史。按类型核对完整快照和版本。复制冲突或数据不一致时停止。资源历史仍受租户和组织限制。 |
| [100000](../../migrations/20270101100000_consolidate_console_dictionaries.sql) | 合并平台和组织字典及字典项。核对范围、租户、版本、软删除和顺序。缺表、约束冲突或复制差异时停止。 |
| [110000](../../migrations/20270101110000_add_console_totp_enrollment.sql) | 在 Console 会话表增加待绑定 TOTP 的加密密钥、登记摘要、期限及尝试次数。锁等待超时或约束检查失败时停止。已有 TOTP 不应改变。 |

新版本删除旧表并改变角色、历史和字典访问方式。旧版本与新数据库存在不兼容窗口。
升级前停止旧 Keylo、Console 写入、后台任务和所有旧版本实例。不要混跑两个版本。
迁移期间的表锁可能阻塞读写。先在隔离副本测量耗时和锁等待，再安排维护窗口。
超时或失败时保留账本和错误计数，检查已提交的迁移及原数据状态。SQLx 按各迁移事务记录结果。
不要手工修改迁移账本、删除旧记录或放宽检查来继续升级。

### 只读预检

使用实际迁移身份，在已确认的目标库执行 [3.0.4 预检](../../scripts/keylo_304_preflight.sql)。
脚本要求成功的 157 条迁移、对应旧表、迁移身份的对象所有权和显式全局上下文。
脚本在只读事务中检查数据，只输出聚合计数。连接角色不匹配、结构不符或阻断计数非零时退出失败。
`legacy_roles_to_copy` 是待回填数量，允许符合迁移规则的内部用户绑定。
此预检适用于已安装平台管理员的部署。平台管理员计数要求可用密码和已启用 TOTP。
平台管理员计数为零时停止。仅有组织管理员的安装须先制定单独的升级与恢复方案。
预检不验证 SQLx 文件校验和，也不代替迁移中的完整历史、字典和约束检查。

通过受保护的 PostgreSQL 服务配置连接。以下示例的服务名和角色名须替换为已核验的部署配置。
服务配置或受限密码文件负责认证。禁止将密码放在连接命令或日志中。

```bash
PGSERVICE=keylo_migrator \
PGOPTIONS='-c keylo.preflight_expected_role=keylo_migrator' \
  psql -X -qAt -v ON_ERROR_STOP=1 -f scripts/keylo_304_preflight.sql
```

预检快照不能阻止后续写入。正式迁移前停止写入并重跑预检。预检失败时停止升级，
在隔离副本核查原因。不要输出账号、令牌、密码摘要、密钥或业务记录。

上线前由首位管理员实际使用现有验证器登录，并核验独立恢复安排。恢复安排可使用预先配置并验证的
验证器备份，或经独立授权且已验证的管理连续性方案。安装凭证和 `MFA_SECRET_KEY` 不能替代个人验证码。
3.0.4 Console 不生成或消费恢复码。账号没有可用验证器及其备份时，无法直接自助换绑。
此时停止上线，按已授权的恢复方案处理。禁止绕过 MFA、重新安装或删除数据库。

### 上线判断与回退

1. 固定两仓提交和配对 OpenAPI 摘要，核对 CI、镜像来源及签名。没有已授权的发布或部署操作时停止在评估阶段。
2. 备份数据库、迁移账本、JWT 和 MFA 密钥、数据库凭据及部署配置。在隔离环境恢复并核对原管理员 TOTP 登录。
3. 停止写入，执行只读预检，使用候选迁移身份执行 `keylo migrate`。核对运行角色权限和迁移校验和。
   迁移失败时不启动新版本。根据账本核对已提交步骤，保留现场并在隔离副本定位原因。
4. 启动配对版本后检查 `/readyz`、bootstrap、原管理员登录和 TOTP。核对角色继承、安装专属授权、
   撤权后重授不恢复专属授权、审计记录、刷新轮换与重放拒绝、跨组织字典和历史查询。
   验证 Console 会话超时、主动续期及本人 TOTP 启停。核对原生用户令牌受众 `keylo`。
5. 任何关键检查失败、原管理员无法登录、授权扩大、审计缺失或恢复方案未验证时停止开放流量。
   只在验收证据对应当前候选后作上线决定。健康检查单独通过不足以批准上线。

旧程序不能连接已删除旧表的数据库。回退须先停止新版本写入，核对升级后的业务变更、撤权和审计，
再决定恢复配对的数据库备份、密钥、配置及旧版本。恢复点之后的写入不会自动保留。
有新数据时先制定保留和补偿方案，不能直接覆盖。禁止回退迁移账本或重新生成 TOTP 密钥。

历史验证使用合成账号。真实 SQLx 前缀测试覆盖 153 和 157 条迁移升级到 165 条，
核对账号、TOTP、授权和审计，并验证登录。两套 Neon 隔离库验证了 159→164→165 的迁移链，
19 组数据核对一致。该证据不覆盖目标生产数据、网络、密钥恢复、发布签名或实际上线。
