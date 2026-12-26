# Keylo 开发测试指南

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
[密文配置](../operations/SECRET_ENCRYPTION.md)。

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

2. **设置环境变量**：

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

3. **运行不同类型的测试**：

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

Rust 依赖编译缓存根据工具链、依赖锁文件和 CI 构建配置隔离；Docker BuildKit 缓存依赖构建层，Node、Go 和 Gradle 复用对应依赖缓存。旧覆盖率数据不得作为新提交的验收证据。`main` 的 push 仍要求四个 job 及全部必要步骤通过；仅取消同一 PR 或同一分支中被新提交取代的旧 CI，不取消独立的 main 验收。纯文档改动不触发质量 CI：排除根目录 `docs/`、Markdown/MDX、reStructuredText、AsciiDoc 和无扩展名的 README、CHANGELOG、CONTRIBUTING。仅向 `main` 提交的 push 与以 `main` 为目标的 PR 触发质量 CI；本地 Git Hook 安装脚本单独变更不触发。PR 根据合并树与其第一父提交的差异选择验收范围：仅接入样例变更执行 Integration Examples，仅审计配置变更执行 Security Audit，仅测试代码变更执行 Run Tests，Web 运行代码变更执行 Run Tests 和 Production Compose，Rust 服务或迁移变更执行 Run Tests、Production Compose 和 Integration Examples。依赖、工具链、CI、Release、Docker、脚本及无法可靠分类的变更执行完整验收。多个范围取并集；无可靠差异时执行完整验收。不适用的 Run Tests、Production Compose 和 Integration Examples 在 Job 调度层跳过，不申请 Runner、不启动服务容器；Security Audit 保留轻量范围判定，按需执行审计。只有明确的 false 输出允许跳过；缺失或异常范围输出按需执行检查，范围判定失败阻止验收。main push 强制四项全部执行。触发路径覆盖现有代码、构建配置、样例和脚本目录内的新文件；其他根路径不在触发范围。跳过不代表已执行测试。PR 仍验证当前覆盖率，但仅 main push 上传 Codecov。Release 工作流与发布门禁脚本变更也触发质量 CI。正式 Tag 只能指向版本一致且精确 SHA 的独立 main CI 已通过的提交；独立 Release 工作流负责候选镜像验收、签名、digest 核验和 GitHub Release。详见 [Release 规范](../operations/RELEASE_POLICY.md)。LLVM 与历史 Tarpaulin 覆盖率的统计口径可能不同。
