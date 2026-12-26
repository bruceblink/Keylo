# <img src="web/src/assets/keylo-mark.png" width="48" height="48" alt="Keylo"> Keylo

> **Platform 3.0 研发方向（2026-12-21）：** Keylo 是全新设计的统一身份、访问与信任平台，目标包括标准 IAM、RBAC + ABAC、SaaS 多租户、逐 API 授权、TLS/mTLS、工作负载身份和可独立启用的私有 PKI/CA 管理；可接入外部 CA。不实现 Keystone 历史接口兼容层。v3.0.0-rc.2 已通过预发布验收，新增信任能力仍是设计目标；ForgeLab 接入延后。[总体架构](docs/design/KEYLO_PLATFORM_3_ARCHITECTURE.md) · [身份与信任架构](docs/design/KEYLO_IDENTITY_TRUST_ARCHITECTURE.md) · [新增研发计划](docs/plans/KEYLO_IDENTITY_TRUST_DEVELOPMENT_PLAN.md) · [历史迁移计划](docs/plans/KEYLO_KEYSTONE_MIGRATION_PLAN.md)。以下功能及部署说明须按实际版本核对。

**Keylo** 是一个轻量、可扩展的 **统一认证与授权中心**，为多服务系统提供统一的 JWT 签发、会话管理和 OAuth 支持。

快速上手建议：

* 文档导航见 [docs/README.md](docs/README.md)
* Keylo Console 管理台接入见[统一开发计划](docs/plans/08-keylo-console-integration.md)、[后端接口设计](docs/design/01-keylo-console-api.md)和 [OpenAPI](docs/design/keylo.openapi.json)。入口、安装和会话接口按阶段 02 实现。各阶段的挂载状态和验收结果见计划及规格。
* 完整使用步骤见 [docs/guides/END_TO_END_QUICKSTART.md](docs/guides/END_TO_END_QUICKSTART.md)
* 完整接口定义见 [docs/reference/API_REFERENCE.md](docs/reference/API_REFERENCE.md)
* 主线设计与能力边界见 [docs/design/KEYLO_DEVELOPMENT_BLUEPRINT.md](docs/design/KEYLO_DEVELOPMENT_BLUEPRINT.md)
* 线性开发主线与功能清单见 [docs/plans/KEYLO_DEVELOPMENT_PLAN.md](docs/plans/KEYLO_DEVELOPMENT_PLAN.md)
* 多客户端权限建模见 [docs/integrations/MULTI_CLIENT_RBAC_INTEGRATION.md](docs/integrations/MULTI_CLIENT_RBAC_INTEGRATION.md)
* 统一密文配置格式见 [docs/operations/SECRET_ENCRYPTION.md](docs/operations/SECRET_ENCRYPTION.md)
* 版本变更见 [CHANGELOG.md](CHANGELOG.md)，发布门禁见 [Release 规范](docs/operations/RELEASE_POLICY.md)。
* 当前稳定版本为 [v2.2.0](https://github.com/bruceblink/Keylo/releases/tag/v2.2.0)（2026-12-11）。已验收预发布版本为 [v3.0.0-rc.2](https://github.com/bruceblink/Keylo/releases/tag/v3.0.0-rc.2)；annotated Tag、GHCR digest `sha256:6396a7a5c95893b6369000491ce08ee5260d66ba659abea6312d1f09bdf033cb`、Cosign、SBOM/provenance 和四个 Release 资产均已核验。本次全新安装范围不要求生产部署、历史数据迁移或受控切换；预发布不覆盖稳定版本。历史候选说明见 [v3.0.0-rc.1 升级与验收说明](docs/operations/UPGRADE_3_0_0_RC_1.md)，未来生产部署见 [生产部署手册](docs/operations/DEPLOYMENT.md)。实际发布以 [GitHub Releases](https://github.com/bruceblink/Keylo/releases) 及镜像验收证据为准。

---

## 🚀 特性

* ✅ 基于 RS256 的 JWT 签发与验证，内置 JWKS 公钥发布
* ✅ `/v1/auth/token`（用户认证）、`/v1/admin/token`（管理令牌）、`/v1/auth/refresh`、`/v1/auth/logout`、`/v1/auth/me` 核心 API
* ✅ 用户 Token 内省与服务 Token 内省
* ✅ 服务凭证模式与 `service_access` Token
* ✅ GitHub OAuth 登录，可扩展其他 OAuth 提供商
* ✅ RBAC、管理员客户端、审计日志与黑名单机制
* ✅ Keylo 2.0 Principal 统一主体模型，支持用户、服务和客户端授权
* ✅ 资源树、统一授权检查、Principal refresh session 和可配置单会话策略
* ✅ PostgreSQL 自动迁移，Redis 可选增强限流、锁定和 OAuth state
* ✅ 使用 Axum 0.8 + Tokio 的模块化 Rust 服务架构
* ✅ Docker / GHCR 镜像发布支持
* ✅ 客户端密钥 bcrypt 哈希存储，杜绝明文泄露风险
* ✅ 生产环境强制 Redis 限流，连接、计数更新或超时失败时拒绝认证限流请求，禁止降级为内存模式
* ✅ 密码复杂度策略（大写、小写、数字、特殊字符）
* ✅ 可配置 SMTP 账户邮件投递，支持一次性令牌失败撤销和生产密文密码校验
* ✅ OAuth state 原子消费（GETDEL）；生产环境或已配置 Redis 时固定使用 Redis，存储不可用返回 HTTP 503，不降级为进程内存
* ✅ 服务 Token audience 严格校验
* ✅ 数据库连接池大小可通过 `DB_POOL_SIZE` 环境变量配置
* ✅ 启动默认 fail-fast：数据库初始化失败不会静默降级，除非显式启用 `ALLOW_IN_MEMORY_FALLBACK`
* ✅ 登录/内省限流优先使用真实连接 IP，仅在 `TRUST_PROXY_HEADERS=true` 时信任代理头
* ✅ Refresh Token 轮换为一次性原子消费，旧 refresh token 不可并发复用

---

## 📋 前置要求

* Rust 1.100.1（通过 [Rustup](https://rustup.rs/) 使用仓库的 `rust-toolchain.toml`，这是当前开发、CI 和镜像构建基线，不代表已验证的最低支持版本）。
* 本地开发检查需要 Rustfmt 和 Clippy；执行 LLVM 覆盖率时还需要 `llvm-tools-preview`。
* PostgreSQL 17+；完整真实依赖测试需要 Docker 与 Docker Compose，生产部署还需要 Redis。
* Node.js 24（构建托管 Web UI）；Go 1.27.3 和 JDK 21 只用于对应第三方接入样例的验证。

```bash
rustup show active-toolchain
rustup component add rustfmt clippy
```

工具链升级须同步 `rust-toolchain.toml`、CI 和两个 Dockerfile 的固定版本，并完成当前生产镜像与测试回归；不再依赖浮动的 Rust stable 标签。

---

## 🧪 测试

Keylo 包含单元、HTTP、数据库、SMTP 和负载测试。真实依赖测试必须显式配置
`TEST_DATABASE_URL` 和所需的 Mailpit 参数；缺配置、连接、迁移或初始化失败都会使测试失败，
不会跳过断言或回退内存路由。
除需要真实 PostgreSQL 的集成联调外，测试实现统一使用 Rust 单元测试或 Rust API mock；Python 仅保留发布、部署和历史文档工具，不作为测试入口。
历史 K0 Python 研究执行器及其专用工作流已经删除；历史结果只保留在历史文档中，当前验收入口以 `cargo test` 和仓库测试脚本为准。

以下分组无需 PostgreSQL 或 Mailpit。完整库测试中的真实 OAuth HTTPS 回归使用 Rust 编写的本地测试服务，并需要支持 `req -addext` 的 OpenSSL 命令行工具；仅在测试期间使用本地临时 CA 和 loopback 服务，不修改系统信任库或生产 TLS 配置。

```bash
cargo test --lib
cargo test --test load_test
cargo test --test integration_test tests::dependency_free::
```

### OAuth 登录与独立账户关联的显式数据库验收

真实 PostgreSQL 专项依赖已准备好的隔离测试数据库和 OpenSSL。
配置 `TEST_DATABASE_URL` 后，在仓库根目录分别执行：

```bash
cargo test --locked --lib routes::oauth::authorization_url_tests::legacy_oauth_public_callback_persists_user_and_signs_jwt -- --ignored --exact --test-threads=1
cargo test --locked --lib routes::oauth::authorization_url_tests::legacy_oauth_account_link_persists_existing_user -- --ignored --exact --test-threads=1
```

公开登录专项验证真实 HTTPS 上游通信、公开登录回调、用户及 OAuth account 和 Principal 持久化、
JWT 验签与一次性事务消费。独立账户关联专项验证正式认证及管理鉴权、关联现有用户、
关联审计、账户列表以及重复提交拒绝。仅使用隔离测试数据库，不使用生产数据库；
测试会创建合成账户、角色及提供商等测试记录。

### OAuth 专项验收边界

以上两项数据库专项不包含在默认 `cargo test --lib` 中；CI 通过独立的 Rust ignored 测试步骤执行。
本地完整验收必须显式执行两个精确命令，并使用隔离测试数据库。连接 URL 使用 `127.0.0.1` 或 `::1`、显式
端口、用户名、密码和数据库名。禁止使用生产实例、生产转发端口或共享业务数据库。

### 运行所有测试

使用提供的测试脚本（推荐）：

```bash
# Linux/macOS
./scripts/run_tests.sh

# Windows (PowerShell)
./scripts/run_tests.ps1
```

脚本需要 Bash 或 PowerShell、Docker、Cargo、OpenSSL 和 curl；脚本会使用本机 Docker 启动 PostgreSQL 17 和 Mailpit，验证真实 SMTP 投递、
服务重启及测试故障退出行为；测试完成后自动清理本轮临时服务、匿名卷和凭据。
故障检查只操作新建的 `keylo_fault_` 临时数据库，不修改配置中的测试数据库。
SMTP 生产配置和密文密码生成见
[密文配置](docs/operations/SECRET_ENCRYPTION.md)。

### 手动运行测试

1. **启动测试数据库**：

```bash
mkdir -p .secrets
python -m pip install cryptography
python scripts/secret_tool.py generate-deployment --keep-database-plain
docker run -d --name keylo-test-db \
  -e POSTGRES_PASSWORD_FILE=/run/secrets/.database_password \
  -e POSTGRES_DB=keylo_test \
  -v $(pwd)/.secrets/.database_password:/run/secrets/.database_password:ro \
  -p 5432:5432 postgres:17
docker run -d --name keylo-test-mail \
  -p 127.0.0.1:11025:1025 -p 127.0.0.1:18025:8025 \
  axllent/mailpit:v1.21.8
```

1. **设置环境变量**：

```bash
export TEST_DATABASE_URL="$(python3 - <<'PY'
from pathlib import Path
from urllib.parse import quote
password = Path('.secrets/.database_password').read_text().strip()
print(f'postgres://postgres:{quote(password, safe="")}@127.0.0.1:5432/keylo_test')
PY
)"
export DATABASE_PASSWORD_ENC_FILE="./.secrets/.database_password.enc"
export DATABASE_PASSWORD_KEY_FILE="./.secrets/.database_password.key"
export SMTP_TEST_HOST="127.0.0.1"
export SMTP_TEST_PORT="11025"
export SMTP_TEST_API_URL="http://127.0.0.1:18025/api/v1/messages"
export SMTP_TEST_CONTAINER_NAME="keylo-test-mail"
```

1. **运行不同类型的测试**：

```bash
# 单元测试
cargo test --lib

# 集成测试
cargo test --test integration_test

# 数据库集成测试
cargo test --test database_integration_test

# 负载测试
cargo test --test load_test

# 所有测试（数据库用例会共享 fixture，使用单线程）
cargo test --workspace --all-targets -- --test-threads=1

# 真实连接、迁移、初始化和认证失败路径由 Rust 集成测试覆盖
cargo test --workspace --all-targets -- --test-threads=1
```

### 测试覆盖率

使用 LLVM 源码覆盖率，确保真实依赖测试所需的 PostgreSQL 和 Mailpit 已启动，并配置相应测试环境变量：

```bash
rustup component add llvm-tools-preview
cargo install cargo-llvm-cov --version 0.9.2 --locked
cargo llvm-cov --locked --lib --tests --html -- --test-threads=1
```

### CI/CD

GitHub Actions 质量流水线保留四个 job。Security Audit 先执行范围判定，其他三个适用的 job 随后并行执行：

* Run Tests：Rustfmt、严格 Clippy、真实依赖的完整 Rust 测试及 LLVM 覆盖率、故障探针和受控/真实服务 Chromium 回归。功能测试与覆盖率只运行一遍；真实浏览器回归复用本次编译的 Keylo 和前端产物。
* Production Compose：构建静态链接 scratch 镜像，执行实际生产 Compose 首启、readiness、重启及 MFA/JWT 恢复回归。
* Security Audit：统一判定 PR 验收范围并验证范围规则；需要安全审计时使用预编译 cargo-audit 检查锁定依赖，保留既有安全审计规则。main push 始终执行安全审计。
* Integration Examples：Markdown 相对链接检查、Node、Go、Rust、Spring 接入样例回归。

Rust 依赖编译缓存根据工具链、依赖锁文件和 CI 构建配置隔离；Docker BuildKit 缓存依赖构建层，Node、Go 和 Gradle 复用对应依赖缓存。旧覆盖率数据不得作为新提交的验收证据。`main` 的 push 仍要求四个 job 及全部必要步骤通过；仅取消同一 PR 或同一分支中被新提交取代的旧 CI，不取消独立的 main 验收。纯文档改动不触发质量 CI：排除根目录 `docs/`、Markdown/MDX、reStructuredText、AsciiDoc 和无扩展名的 README、CHANGELOG、CONTRIBUTING。仅向 `main` 提交的 push 与以 `main` 为目标的 PR 触发质量 CI；本地 Git Hook 安装脚本单独变更不触发。PR 根据合并树与其第一父提交的差异选择验收范围：仅接入样例变更执行 Integration Examples，仅审计配置变更执行 Security Audit，仅测试代码变更执行 Run Tests，Web 运行代码变更执行 Run Tests 和 Production Compose，Rust 服务或迁移变更执行 Run Tests、Production Compose 和 Integration Examples。依赖、工具链、CI、Release、Docker、脚本及无法可靠分类的变更执行完整验收。多个范围取并集；无可靠差异时执行完整验收。不适用的 Run Tests、Production Compose 和 Integration Examples 在 Job 调度层跳过，不申请 Runner、不启动服务容器；Security Audit 保留轻量范围判定，按需执行审计。只有明确的 false 输出允许跳过；缺失或异常范围输出按需执行检查，范围判定失败阻止验收。main push 强制四项全部执行。触发路径覆盖现有代码、构建配置、样例和脚本目录内的新文件；其他根路径不在触发范围。跳过不代表已执行测试。PR 仍验证当前覆盖率，但仅 main push 上传 Codecov。Release 工作流与发布门禁脚本变更也触发质量 CI。正式 Tag 只能指向版本一致且精确 SHA 的独立 main CI 已通过的提交；独立 Release 工作流负责候选镜像验收、签名、digest 核验和 GitHub Release。详见 [Release 规范](docs/operations/RELEASE_POLICY.md)。LLVM 与历史 Tarpaulin 覆盖率的统计口径可能不同。

### 第三方集成

第三方系统对接 Keylo 的登录流程、Token 内省和服务接入方式见 [docs/integrations/THIRD_PARTY_INTEGRATION.md](docs/integrations/THIRD_PARTY_INTEGRATION.md)。

Spring、Node、Go、Rust 等资源服务的最小接入模板见 [docs/integrations/README.md](docs/integrations/README.md)。

多客户端统一用户池与 API 级授权接入说明见 [docs/integrations/MULTI_CLIENT_RBAC_INTEGRATION.md](docs/integrations/MULTI_CLIENT_RBAC_INTEGRATION.md)。

完整接口清单见 [docs/reference/API_REFERENCE.md](docs/reference/API_REFERENCE.md)。

如果你是以 AgileBoot 这类 Spring Boot 管理后台接入 Keylo，可进一步参考 [docs/integrations/AGILEBOOT_INTEGRATION.md](docs/integrations/AGILEBOOT_INTEGRATION.md)。

### 生产部署与发布说明

Keylo 当前的本地部署、密钥和运行边界见文档导航；历史发布说明只用于追溯：

* [docs/README.md](docs/README.md)
* [docs/operations/SECRET_ENCRYPTION.md](docs/operations/SECRET_ENCRYPTION.md)
* [docs/operations/KEY_ROTATION.md](docs/operations/KEY_ROTATION.md)
* [传统 OAuth Provider 凭据密钥环与加密契约](docs/operations/PROVIDER_CREDENTIAL_KEYRING.md)
* [历史凭据事务迁移](docs/operations/OAUTH_PROVIDER_CREDENTIAL_MIGRATION.md)
* [事务轮换与密文备份恢复（未发布开发线）](docs/operations/OAUTH_PROVIDER_CREDENTIAL_ROTATION.md)
* [历史 OAuth 上游凭据处置离线预审（未发布开发候选）](docs/operations/OAUTH_DISPOSITION_PREFLIGHT.md)
* [生产部署手册](docs/operations/DEPLOYMENT.md)
* [Release 规范](docs/operations/RELEASE_POLICY.md)
* [CHANGELOG.md](CHANGELOG.md)
* [docs/archive/releases/README.md](docs/archive/releases/README.md)

---

## 🔧 开发

### 1. 克隆项目

```bash
git clone https://github.com/bruceblink/Keylo.git
cd keylo
```

### 2. 配置环境变量

复制 `.env.example` 到 `.env`:

```bash
cp .env.example .env
```

编辑 `.env` 设置你的配置：

```bash
JWT_ISSUER=keylo
JWT_KEY_ID_PATH=./keys/key-id
# 生产环境建议使用路径方式加载 RSA 密钥
JWT_PRIVATE_KEY_PATH=./keys/private.pem
JWT_PUBLIC_KEY_PATH=./keys/public.pem
DATABASE_URL=postgres://keylo_migrator@localhost:5432/keylo
DATABASE_PASSWORD_ENC_FILE=./.secrets/.database_password.enc
DATABASE_PASSWORD_KEY_FILE=./.secrets/.database_password.key
SERVER_ADDR=127.0.0.1
SERVER_PORT=2345
ENVIRONMENT=development
```

生产环境必须提供有效 RSA 密钥；开发环境仍保留原有自动生成规则。指定 JWT 文件路径后，不会回退读取另一个默认文件。已有文件为空或无法读取时拒绝启动。

托管 JWT 密钥轮换要求文件是唯一密钥来源。不要设置内联 PEM、active/passive kid 或 passive 到期时间覆盖变量；固定密钥部署仍可正常签发和验证，但管理轮换、回滚和退役将返回 HTTP 409。迁移前应备份密钥并把当前实际 kid 和密钥材料完整保存到对应文件，再取消环境覆盖。详见 [JWT 密钥轮换](docs/operations/KEY_ROTATION.md)。

### 3. 启动 PostgreSQL (使用 Docker Compose)

```bash
mkdir -p .secrets
python -m pip install cryptography
python scripts/secret_tool.py generate-deployment --keep-database-plain
docker compose up -d
```

`scripts/secret_tool.py` 是合并后的统一密钥工具。Keylo 常用 `generate-deployment`、`generate-redis`、`generate-rsa` 和 `decrypt`；周边 Compose/Keystone 场景可使用 `generate-keystone-deployment`、`generate-jwt-secret` 以及 `generate-rsa --format der-env`。Keylo 与 Keystone 的 Redis secret 都使用 `.redis.acl`、`.redis_password.enc` 和 `.redis_password.key`，密文内容为 Redis 密码本身。完整说明见 [docs/operations/SECRET_ENCRYPTION.md](docs/operations/SECRET_ENCRYPTION.md)。

如果需要自定义数据库密码，先写入 `.secrets/.database_password`，再执行 `generate-deployment --keep-database-plain`。该命令还会生成 `keylo_runtime` 的密文和首次 PostgreSQL 初始化所需的 `.secrets/.database_runtime_password`。如果使用外部数据库，或 PostgreSQL 已经完成初始化且不再需要新的数据库卷，可以在确认备份和卷边界后删除这两个明文文件：

```bash
python scripts/secret_tool.py generate-deployment
```

这将启动：

* PostgreSQL 数据库 (监听 `5432`)
* Redis 服务（不映射宿主机端口，仅 Keylo 内部网络访问）

等待数据库准备好：

```bash
docker-compose ps
```

### 4. 构建并运行

```bash
cargo run
```

服务将在 `http://127.0.0.1:2345` 启动。

查看日志：

```bash
RUST_LOG=keylo=debug cargo run
```

---

## 🔑 API 快速指引

为避免 README 与实现长期漂移，完整接口说明统一收敛到专门文档：

* 全量接口与鉴权规则： [docs/reference/API_REFERENCE.md](docs/reference/API_REFERENCE.md)
* 多客户端统一用户池与 RBAC： [docs/integrations/MULTI_CLIENT_RBAC_INTEGRATION.md](docs/integrations/MULTI_CLIENT_RBAC_INTEGRATION.md)
* 第三方系统对接： [docs/integrations/THIRD_PARTY_INTEGRATION.md](docs/integrations/THIRD_PARTY_INTEGRATION.md)
* 接入模板： [docs/integrations/README.md](docs/integrations/README.md)
* AgileBoot 对接： [docs/integrations/AGILEBOOT_INTEGRATION.md](docs/integrations/AGILEBOOT_INTEGRATION.md)

### 常用接口（快速确认）

* 公开：`POST /v1/auth/token`、`POST /v1/admin/token`、`POST /v1/auth/refresh`、`POST /v1/service/token`
* 用户：`GET /v1/auth/me`、`POST /v1/auth/logout`、`POST /v1/user/change-password`
* 管理：`/v1/admin/*`、`/v1/admin/users/*`、`/v1/admin/services/*`、`/v1/admin/identity-sources/*`
* RBAC：`/api/rbac/*`
* OAuth：公开流程 `/v1/auth/oauth/*`，管理接口 `/api/oauth/*`

### Refresh Token 说明（重要）

当前实现中：

* `POST /v1/admin/token` 返回 `access_token + refresh_token`
* `POST /v1/auth/token` 当前仅返回 `access_token`

即：`POST /v1/auth/refresh` 所使用的 `refresh_token` 主要来源于管理客户端登录链路。

---

## 🏗️ 项目结构

```text
src/
├── main.rs          # 启动入口，服务器初始化
├── lib.rs           # 库根模块
├── config.rs        # 环境配置管理
├── state.rs         # AppState 定义，应用全局状态
├── startup.rs       # 路由初始化，应用启动逻辑
├── db/              # 数据访问层
├── handlers/        # HTTP handlers
├── middleware/      # 鉴权与授权中间件
├── models/          # 领域模型
├── routes/          # 路由定义（auth/user/rbac/oauth/service/identity）
├── errors.rs        # 错误定义
└── utils.rs         # 工具函数

docs/                # 按设计、参考、指南、集成、运维和归档分类的文档
migrations/          # SQLx 迁移脚本
tests/               # 集成与负载测试
Dockerfile           # 容器镜像配置
docker-compose.yml   # 开发环境容器编排
Cargo.toml           # 项目依赖配置
```

---

## 🛠️ 技术栈

| 组件 | 技术 | 版本 |
| ------ | ------ | ------ |
| Web 框架 | Axum | 0.8 |
| 异步运行时 | Tokio | 1.0 |
| JWT | jsonwebtoken | 10 |
| 数据库 | SQLx | 0.9.1 |
| 数据库系统 | PostgreSQL | 17+ |
| 日志 | tracing | 0.1 |
| 序列化 | serde | 1.0 |

---

## 📝 环境变量配置

| 变量 | 默认值 | 说明 |
| ------ | -------- | ------ |
| `JWT_ISSUER` | `keylo` | JWT 签发方 |
| `JWT_KEY_ID` | `keylo-rs256-1`（未配置时的初始回退值） | 显式设置时覆盖文件中的 active kid，仅用于固定密钥部署；不允许管理轮换 |
| `JWT_AUDIENCES` | `admin-backend,crawler` | 用户/管理 access token 可接受的 audience 白名单 |
| `JWT_PRIVATE_KEY_PATH` | `./keys/private.pem` | RSA 私钥文件路径 |
| `JWT_PUBLIC_KEY_PATH` | `./keys/public.pem` | RSA 公钥文件路径 |
| `JWT_PRIVATE_KEY_PEM` | `` | RSA 私钥 PEM 内容，可替代路径 |
| `JWT_PUBLIC_KEY_PEM` | `` | RSA 公钥 PEM 内容，可替代路径 |
| `JWT_KEY_ID_PATH` | `./keys/key-id` | 管理轮换时持久化当前 active `kid` 的文件路径 |
| `JWT_PASSIVE_PRIVATE_KEY_PATH` | `./keys/passive-private.pem` | 回滚用的 passive RSA 私钥文件路径，可选 |
| `JWT_PASSIVE_PUBLIC_KEY_PATH` | `./keys/passive-public.pem` | overlap 期间发布的 passive RSA 公钥文件路径，可选 |
| `JWT_PASSIVE_KEY_ID_PATH` | `./keys/passive-key-id` | passive `kid` 文件路径，可选 |
| `JWT_PASSIVE_KEY_EXPIRES_AT_PATH` | `./keys/passive-key-expires-at` | passive 绝对 Unix 到期时间文件路径；重启时缺失则不恢复 passive key |
| `JWT_PASSIVE_PRIVATE_KEY_PEM` | `` | passive 私钥 PEM 内容，可替代路径 |
| `JWT_PASSIVE_PUBLIC_KEY_PEM` | `` | passive 公钥 PEM 内容，可替代路径 |
| `JWT_PASSIVE_KEY_ID` | `` | passive `kid`，必须与 passive 公钥一起配置 |
| `JWT_KEY_OVERLAP_SECONDS` | `300` | 轮换后旧 key 保留为 passive 的秒数，范围 `1..2592000` |
| `DATABASE_URL` | `` | 数据库连接字符串（数据库模式必填） |
| `SERVER_ADDR` | `127.0.0.1`（容器镜像为 `0.0.0.0`） | 服务器监听地址 |
| `SERVER_PORT` | `2345` | 服务器监听端口 |
| `TLS_ENABLED` | `false` | 是否启用入站 TLS listener；启用时只接受 TLS 1.3 |
| `TLS_CERT_PATH` | `` | TLS 服务器证书 PEM 路径；启用 TLS 时必填 |
| `TLS_KEY_PATH` | `` | TLS 服务器私钥 PEM 路径；启用 TLS 时必填 |
| `TLS_PROTOCOL` | `tls1.3` | 入站 TLS 协议；当前只允许 TLS 1.3 |
| `TLS_ADDR` | `SERVER_ADDR` | TLS listener 地址覆盖；未设置时使用 `SERVER_ADDR` |
| `TLS_PORT` | `SERVER_PORT` | TLS listener 端口覆盖；未设置时使用 `SERVER_PORT` |
| `ENVIRONMENT` | `development` | 运行环境 |
| `TOKEN_EXPIRY_SECONDS` | `900` | Token 过期时间（秒） |
| `REFRESH_TOKEN_EXPIRY_SECONDS` | `2592000` | 刷新 Token 过期时间（秒） |
| `MAX_FAILED_LOGIN_ATTEMPTS` | `5` | 连续登录失败锁定阈值 |
| `LOGIN_LOCKOUT_SECONDS` | `300` | 登录锁定时长（秒） |
| `AUTH_RATE_LIMIT_WINDOW_SECONDS` | `60` | 登录限流窗口（秒） |
| `AUTH_RATE_LIMIT_MAX_REQUESTS` | `30` | 限流窗口内单主体最大请求数 |
| `AUTH_GLOBAL_RATE_LIMIT_MAX_REQUESTS` | `300` | 限流窗口内全局最大请求数 |
| `SESSION_POLICY` | `multi_session` | 浏览器会话独立执行此策略。两种单会话模式撤销该用户的旧浏览器会话 |
| `MFA_REQUIRE_FOR_ADMINS` | `false` | 是否对内部员工类平台管理员要求多因素认证。已启用 TOTP 的用户仍须验证 |
| `TRUST_PROXY_HEADERS` | `false` | 是否信任 `X-Forwarded-For` / `X-Real-IP`；关闭时使用连接 peer IP |
| `CORS_ALLOWED_ORIGINS` | `http://localhost:5173,http://127.0.0.1:5173,http://localhost:4173,http://127.0.0.1:4173` | 允许浏览器跨域携带凭证访问的 Origin 白名单，逗号分隔 |
| `KEYLO_INSTALLATION_CREDENTIAL` | 空 | Console 首次安装凭据。非空时优先于文件配置。与 `ENABLE_SUPER_ADMIN_BOOTSTRAP=true` 互斥。仅通过安全的部署环境提供 |
| `KEYLO_INSTALLATION_CREDENTIAL_FILE` | 空 | 安装凭据文件路径。环境变量未提供非空值时读取。文件不可读或内容为空时数据库启动检查失败。文件应仅允许服务账号读取 |
| `ADMIN_CLIENT_ID` | `cli-admin-root` | 管理员客户端 ID |
| `REDIS_HOST` | `redis` | Redis 主机名或 IP |
| `REDIS_PORT` | `6379` | Redis 端口 |
| `REDIS_USERNAME` | `keylo` | Redis ACL 用户名 |
| `REDIS_DATABASE` | `` | Redis database 编号（可选） |
| `REDIS_PASSWORD_ENC` | `` | AES-256-GCM 加密后的 Redis 密码；生产环境必须使用 |
| `REDIS_PASSWORD_ENC_FILE` | `./.secrets/.redis_password.enc` / `/run/secrets/.redis_password.enc` | Redis 密码密文文件路径 |
| `REDIS_PASSWORD_KEY` | `` | Redis 密码解密 key；建议改用文件路径 |
| `REDIS_PASSWORD_KEY_FILE` | `./.secrets/.redis_password.key` / `/run/secrets/.redis_password.key` | Redis 密码解密 key 文件路径 |
| `REDIS_URL` | `` | 明文 Redis 地址；仅用于非生产调试 |
| `REDIS_URL_FILE` | `` | 明文 Redis 地址文件；仅用于非生产调试 |
| `REDIS_KEY_PREFIX` | `keylo` | Redis key 前缀（多环境隔离） |
| `DB_POOL_SIZE` | `10` | 数据库连接池最大连接数 |
| `ALLOW_IN_MEMORY_FALLBACK` | `false` | 非生产环境是否允许数据库初始化失败后启动无数据库路由；默认关闭 |
| `AUDIT_LOG_RETENTION_DAYS` | `30` | 审计日志保留天数 |
| `SERVICE_TOKEN_EXPIRY_SECONDS` | `3600` | 服务 Token 过期时间（秒） |
| `ENABLE_SUPER_ADMIN_BOOTSTRAP` | `false` | 是否启用超级管理员首启引导。不能与 Console 安装凭据同时启用 |
| `SUPER_ADMIN_USERNAME` | `` | 超级管理员用户名（引导启用时） |
| `SUPER_ADMIN_EMAIL` | `` | 超级管理员邮箱（引导启用时） |
| `SUPER_ADMIN_PASSWORD` | `` | 超级管理员初始密码（引导启用时） |
| `RUST_LOG` | `keylo=debug,axum=info` | 日志级别；HTTP 访问日志由 `keylo::middleware::http_log` 输出 |
| `LOG_TO_FILE` | `true` | 是否同时写入文件日志 |
| `LOG_DIR` | `./logs` | 文件日志目录；Docker Compose 中为 `/app/logs` |
| `LOG_FILE_PREFIX` | `keylo` | 文件日志名前缀，按天滚动归档 |
| `HTTP_LOG_BODY_MAX_BYTES` | `8192` | HTTP 访问日志中请求/响应报文体的最大记录字节数；`0` 表示不记录报文体 |

HTTP 访问日志默认记录请求者 IP、请求方法、URI、HTTP 版本、响应状态码、耗时、请求头摘要、请求体和响应体。`Authorization`、Cookie、密码、secret、access token、refresh token 等敏感字段会在写入日志前脱敏；客户端 IP 默认使用 TCP peer IP，只有 `TRUST_PROXY_HEADERS=true` 时才信任 `X-Forwarded-For` / `X-Real-IP`。

## 🔐 JWKS

Keylo 默认使用 RS256 签发 JWT，并通过 `/.well-known/jwks.json` 暴露 active 与 overlap 期间 live passive 的公开验签密钥集合。平台管理员可通过密钥管理接口执行轮换、回滚和提前下线，完整 runbook 见 [`docs/operations/KEY_ROTATION.md`](docs/operations/KEY_ROTATION.md)。

* 生产环境必须提前生成、挂载并备份固定 RSA 密钥；缺少显式密钥配置时启动会拒绝自动生成
* 下游系统推荐优先使用 JWKS 做本地验签
* 需要统一吊销控制时，继续结合 `/v1/auth/introspect` 和 `/v1/service/introspect`

### RSA 密钥生成

本地开发未配置私钥/公钥时，Keylo 会自动生成随机 RSA 密钥对并写入默认或指定路径；生产环境必须显式提供固定密钥，禁止自动生成。

推荐使用 `secret_tool.py` 生成 2048 位或以上的 RSA 密钥对：

```bash
python -m pip install cryptography
python scripts/secret_tool.py generate-rsa
```

默认写入 `keys/private.pem` 和 `keys/public.pem`。如需自定义位数或路径：

```bash
python scripts/secret_tool.py generate-rsa \
  --bits 3072 \
  --out-private /opt/keylo/keys/private.pem \
  --out-public /opt/keylo/keys/public.pem
```

如果在 Linux 服务器部署，建议进一步限制私钥权限：

```bash
chmod 600 keys/private.pem
chmod 644 keys/public.pem
```

随后配置环境变量：

```env
JWT_KEY_ID_PATH=./keys/key-id
JWT_PRIVATE_KEY_PATH=./keys/private.pem
JWT_PUBLIC_KEY_PATH=./keys/public.pem
```

如果使用 Docker Compose，默认会把 `${JWT_KEYS_DIR:-./keys}` 挂载到容器 `/app/keys`，因此容器内推荐配置为：

```env
JWT_PRIVATE_KEY_PATH=/app/keys/private.pem
JWT_PUBLIC_KEY_PATH=/app/keys/public.pem
```

## 🩺 健康检查

Keylo 提供标准探针端点，便于容器编排和网关探活：

* `GET /healthz`：进程存活检查（liveness）
* `GET /readyz`：依赖就绪检查（readiness），会返回数据库/Redis 的检查状态；默认缺少数据库时返回 `503`。响应只包含稳定的公开错误，不会回显连接地址、凭据或底层依赖错误。
* `GET /metrics`：Prometheus 文本指标，包含固定基数的 HTTP 请求数、状态码类别、在途请求数、HTTP 与数据库/Redis 就绪探针延迟直方图及成功/失败次数、认证成功/失败、限流拒绝、授权拒绝与已确认 refresh replay；不包含 URI、用户、主机或 token 标签。

示例：

```bash
curl http://127.0.0.1:2345/healthz
curl http://127.0.0.1:2345/readyz
curl http://127.0.0.1:2345/metrics
```

---

## 🗄️ 数据库迁移

服务启动时会自动执行 `migrations/` 下的 SQLx 迁移，并初始化默认客户端。当前版本迁移覆盖用户、客户端、刷新 Token、OAuth、RBAC、审计日志和服务客户端等核心表结构。

---

> 测试命令与测试脚本请以本文前面的“🧪 测试”章节为准。

---

## 🐳 使用 Docker 部署

### 使用 GitHub Container Registry 镜像

`v2.2.0` 已于 2026-12-11 正式发布；历史流水线没有 Cosign 签名步骤，不得声称其满足新 Release 规范。以下命令仅用于获取历史发布标签，生产部署应先核验实际 digest、完成备份和恢复演练，并采用 [生产部署手册](docs/operations/DEPLOYMENT.md) 中的 digest 固定流程。升级自 v2.1.2 时另读 [v2.2.0 升级与发布前检查](docs/operations/UPGRADE_2_2_0.md)。

```bash
docker pull ghcr.io/bruceblink/keylo:v2.2.0
```

`v3.0.0-rc.2` 已完成版本元数据、离线产物门禁、annotated Tag、GHCR candidate、SBOM/provenance、Cosign 和 GitHub Release 验收。本次全新安装以本机 Docker Compose 验收为交付边界，不要求生产部署、历史数据迁移或受控回滚窗口。预发布 Release 不覆盖稳定 `latest` 或 `2.2` 标签；未来需要生产部署时，参见 [生产部署手册](docs/operations/DEPLOYMENT.md)。

### 运行容器

生产环境请使用 [生产部署手册](docs/operations/DEPLOYMENT.md) 的 Compose 流程；该流程包含 PostgreSQL、Redis、OIDC 公开 issuer、MFA 稳定密钥、JWT 密钥、加密凭据及数据卷。不要直接使用缺少这些前提的简化 docker run 命令。

### 本地构建镜像

```bash
docker build -t keylo:backend .
docker build --target bundled -t keylo:bundled .
```

默认目标是 `backend`。该模式只构建 Keylo 后端，不运行 npm，也不把 `web/dist` 放入镜像。`bundled` 是可选目标，会把前端页面和静态资源放入同一个镜像。`--target runtime` 仍然可用，并指向 `backend`。

Rust 1.100.1 构建阶段使用 Debian 13（Trixie）稳定版。Node.js 24 只用于 `bundled` 目标。`Dockerfile-local` 提供相同的 `backend`、`bundled` 和 `runtime` 目标。Rust 按容器原生架构编译为 musl 静态可执行文件。镜像构建会检查编译器版本和 ELF 动态依赖。当前 Release 工作流和 CI 镜像验收目标均为 linux/amd64。arm64 构建不代表已验收的发布支持。

默认的 `backend` 镜像提供 Keylo 后端服务和 API。它还会处理 `/setup`、`/setup/admin` 和 `/setup/account` 请求。这些页面会显示前端未构建提示。需要浏览器页面和静态资源时，可选 `bundled` 模式，将它们与后端一起打包。

Docker Compose 的本地构建默认使用 `backend`。要构建合并镜像，请设置同一个模式变量，让 `keylo` 和 `keylo-migrate` 使用同一目标：

```bash
KEYLO_PACKAGE_MODE=bundled docker compose up -d --build
```

Buildx 可导出根文件系统 tar 或 Docker 镜像 tar。根文件系统 tar 可用于检查、传输或归档。Docker 镜像 tar 可通过 `docker load` 导入本机镜像库：

```bash
docker buildx build --target backend --output type=tar,dest=keylo-backend-rootfs.tar .
docker buildx build --target bundled --output type=tar,dest=keylo-bundled-rootfs.tar .
docker buildx build --target backend -t keylo:backend --output type=docker,dest=keylo-backend-image.tar .
docker buildx build --target bundled -t keylo:bundled --output type=docker,dest=keylo-bundled-image.tar .
```

运行阶段使用 `scratch`，不安装 Shell、OpenSSL、curl 或包管理器。容器内健康检查执行 `/app/keylo healthcheck`，以本机 `/readyz` 返回 HTTP 200 为成功条件。排障使用宿主机的 `docker compose logs keylo`、`docker inspect` 与 HTTP 探针，不依赖进入容器执行 Shell。

JWT 密钥、加密凭据、数据库及日志仍通过原有挂载和服务提供，不写入运行镜像。完整生产 Compose 启动及重启测试由 CI 验收。

### Docker Compose 开发依赖

```bash
docker-compose up -d
docker-compose ps
docker-compose logs -f postgres
```

如果你希望在容器中直接运行 Keylo，请确保同时提供 PostgreSQL、Redis 和 RSA 密钥文件；生产环境不再支持 `JWT_SECRET` 这种共享密钥模式。

当前仓库的 [docker-compose.yml](docker-compose.yml) 默认按生产模板组织：

* `keylo` 服务默认监听 `0.0.0.0:2345`
* compose 与本地统一使用同名变量（如 `DATABASE_URL`），Redis 生产环境通过 `REDIS_PASSWORD_ENC_FILE` 和 `REDIS_PASSWORD_KEY_FILE` 读取密码密文配置
* `ADMIN_CLIENT_ID` 默认是 `cli-admin-root`；`ADMIN_CLIENT_SECRET` 可在 `.env` 中配置，未配置时在首次 setup 页面录入
* 默认挂载 `${JWT_KEYS_DIR:-./keys}` 到 `/app/keys`
* Redis 默认启用，满足生产环境的限流、登录锁定和 OAuth state 依赖
* Redis 不映射宿主机端口，只加入 `keylo_redis_network` 专用内部网络；不要让其他服务加入该网络
* Redis 通过 `./.secrets/.redis.acl` 启用 ACL，Keylo 通过 `./.secrets/.redis_password.enc` 和 `./.secrets/.redis_password.key` 在内存中解密 Redis 密码

本地源码构建可使用 `docker compose up -d --build`。生产首次部署或升级必须使用已核验镜像 digest、保留持久卷并执行 [生产部署手册](docs/operations/DEPLOYMENT.md)；不得把 `docker compose down -v` 用于常规部署。Compose 服务名为 `keylo`（容器名为 `keylo-service`），查看日志使用 `docker compose logs -f keylo`。

---

## ✨ 当前核心能力

### 1. 统一认证

* 支持用户登录、客户端登录和用户注册
* 支持 Access Token / Refresh Token（当前 refresh 主要用于管理客户端链路）
* 支持 `me`、登出和黑名单

### 2. 服务间鉴权

* 支持服务客户端注册与密钥轮换
* 支持 `service_access` Token 签发
* 支持服务 Token 内省与用户 Token 内省

### 3. 第三方集成

* 默认使用 RS256 与 JWKS
* 下游系统可本地验签
* 高敏接口可叠加内省做实时吊销校验
* 提供身份源注册中心，统一登记 local password、OAuth2、OIDC upstream 和 LDAP 身份源元数据

### 4. 安装向导

* 安装向导默认启用；首次未完成 setup 时访问 `/` 会进入 `/setup`
* 如需关闭安装向导，可设置 `ENABLE_SETUP_WIZARD=false`
* 首次 setup 未完成时访问 `/` 会进入 `/setup`；初始化完成后 `/` 返回服务状态 JSON
* 非生产环境未配置 RSA 密钥文件时，Keylo 会自动生成随机 RSA 密钥对并通过 JWKS 发布公钥；生产环境必须显式挂载固定密钥
* React 前端位于 `web/`，构建后由 Keylo 托管 `/setup`
* 设计说明见 [docs/design/SETUP_WIZARD_DESIGN.md](docs/design/SETUP_WIZARD_DESIGN.md)

### 5. 运维与安全基线

* 启动时自动执行 SQLx 迁移
* 启动会提前校验 RSA 密钥、数据库 URL、Token 时长等关键配置；管理员客户端密钥可从 `.env` 读取，未配置时在首次 setup 初始化时录入
* 生产环境额外强制要求 Redis
* 非生产环境默认同样对数据库初始化 fail-fast；仅在显式设置 `ALLOW_IN_MEMORY_FALLBACK=true` 时允许无数据库模式，且仍要求 RSA 密钥等基础配置
* Refresh Token 轮换会原子消费旧 token，旧 refresh token 不能再次使用
* 支持审计日志、限流、登录锁定和 OAuth state 管理

---

## 🚦 开发主线

当前已交付能力、下一切片和未排期边界统一维护在[线性开发主线与功能清单](docs/plans/KEYLO_DEVELOPMENT_PLAN.md)，不再在 README 中保留另一份演进列表。

---

## 📖 开发指南

### 添加新的认证 Provider

在 `src/routes/oauth.rs` 和对应 handler 中注册新的 OAuth 提供商逻辑。

### 添加新的身份源类型

先扩展 `identity_sources.source_type` 的迁移约束、`src/handlers/identity.rs` 的支持类型校验和 API 文档，再接入具体登录流程。当前身份源接口是注册中心能力，不会自动替代现有 OAuth 登录路径。

### 自定义 Claims

编辑 `src/models/jwt.rs` 中的 Claims 结构与签发逻辑，并同步评估内省与下游验签兼容性。

### 数据库操作

新增表结构时，优先在 `migrations/` 中追加 SQLx 迁移，再更新 `src/db/` 下的数据访问层。

---

## ⚠️ 安全建议

1. **生产环境**:

* 使用 RSA 2048 位或更高密钥
* 私钥只保留在 Keylo 服务端
* 设置 `ENVIRONMENT=production`
* 显式配置 Redis 密码密文配置（`REDIS_PASSWORD_ENC_FILE` 与 `REDIS_PASSWORD_KEY_FILE`）；管理客户端密钥可在 `.env` 中配置，未配置时在首次 setup 页面录入
* 仅在反向代理可信且已覆盖客户端真实地址时设置 `TRUST_PROXY_HEADERS=true`
* 为外部访问启用 HTTPS 和反向代理

1. **下游系统**:

* 优先通过 JWKS 获取公钥并做本地验签
* 在 `kid` 不匹配或验签失败时刷新 JWKS 缓存
* 对强实时吊销场景补充调用内省接口

1. **数据库与运行环境**:

* 使用强数据库密码并限制网络暴露
* 定期备份 PostgreSQL 数据
* 不要在生产环境启用开发密钥或数据库失败回退模式

---

## 🤝 贡献

欢迎提交 Issue 和 Pull Request，详细开发约定见 [CONTRIBUTING.md](CONTRIBUTING.md)。

---

## 📄 许可证

MIT License - 查看 [LICENSE](LICENSE) 文件

---

## 💬 支持

* 📧 提交 Issue: [GitHub Issues](https://github.com/bruceblink/Keylo/issues)
* 💡 讨论: [GitHub Discussions](https://github.com/bruceblink/Keylo/discussions)

---

**Last Updated**: 2026年12月13日
