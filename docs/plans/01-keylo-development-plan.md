# Keylo 与 Keylo Console 主线开发计划

当前源码提供独立的高级 Compose 模板和快速模板。高级模板内置 PostgreSQL。
外部 PostgreSQL 使用独立 CLI 流程。快速模板用于本机安装，自动生成并保存密钥，
服务以只读方式读取密钥。运行时通过
`SECURITY_STATE_NAMESPACE` 隔离安全状态，默认值为 `keylo`。机器撤销事件在
PostgreSQL 内发布和重放。旧版本不复用新模板或数据库。各版本的验证和发布状态
须按对应提交单独记录。已发布的 v3.0.0 镜像保持原有行为。

## 当前基线与执行顺序

- 平台安装管理员的资源写权限调整见[平台安装管理员的资源权限](02-platform-installation-permissions.md)。该项需单独完成隔离验收。

- 已发布的 Keylo `v3.0.1` 对应 `601d289c389d52c79fbbd14a3ca53e75d5156002`。
  PostgreSQL-only 版本需要全新安装。Keylo `v3.0.0` 和 Console `v1.0.0`
  保留各自的发布记录。Console `v1.0.0` 对应 `b50b3b5`，配对 Keylo `v3.0.0`。
- 08.43 记录 Fly.io、Cloudflare 和 Neon 的在线部署检查及 Keylo 发布结果。
  08.44 记录 Console `1.0.1` 候选与 Keylo `v3.0.1` 的本机配对验收。
  08.45 记录 Cloudflare 同源只读预览和接口检查。
  08.46 评估正式同源路由候选和上线前的认证要求。
  08.47 记录 OIDC 双因素认证修复和 Keylo `v3.0.2` 候选验收。Console 配对候选准备中。
  08.48 记录 Keylo `v3.0.2`、Console `1.0.1` 的部署前检查和迁移恢复验收。
  08.49 记录发布候选的 CI 回归、修复与复验结果。
  配对版本发布后，先核对获准的线上同源验收入口。首位管理员自行完成安装和验证器绑定，
  验证登录后再核对面向普通用户的正式路由。
  本文历史章节的“待发布”“暂缓”等表述适用于当时的候选。
- 08.1 组织应用只读目录、08.1.1 至 08.1.5 安装流程、08.2 组织应用生命周期和
  08.3 OIDC 客户端接入已完成本机验收。首装 MFA 配置修正已单独验收。
- 08.4 自定义角色权限变更审计和 08.5 平台证书续期只读告警已完成本机验收。
  首次安装凭据限制账号创建。部署端启用 `MFA_REQUIRE_FOR_ADMINS=true` 时，
  须验证 TOTP 才能完成平台安装。TOTP 自身优化仍暂缓。
  08.6 平台证书续期恢复入口和 08.7 平台证书撤销审计修复已完成本机验收。
  08.8 平台信任域和签发策略审计修复已完成本机验收。不启动 K11。
  08.9 最后一名组织管理员保护和 08.10 平台证书续期恢复与签发结果已完成本机验收。
  08.11 平台证书撤销与 CRL 发布、08.12 手动主备切换、08.13 受限角色切换均已完成
  本机验收。08.14 只读数据库就绪检查修复、08.15 连续手动切换、08.16 自动切换本机评估
  均已完成。08.17 已完成单机选择性网络中断评估。08.18 已完成外部 PostgreSQL
  `verify-full` 本机主备切换评估。08.19 已完成组织应用权限委派修复的本机验收。
  08.20 已完成常规平台证书续期结果的本机补验。08.21 组织应用摘要刷新权限修复已完成本机验收。
  08.22 已修复过期平台证书续期恢复准入，配对验收结果见该节。
  08.23 已完成 Console 后续维护的本机验收，结果见该节。
  08.24 已完成当前双仓候选的四模式本机安装和跨集群逻辑恢复验收，结果见该节。
  08.25 已完成当前候选部署包的本机预演，结果见该节。
  08.26 已完成双实例 Console 首装和 MFA 登录的本机验收，结果见该节。
  08.27 已修复双实例默认客户端初始化冲突，机器撤销和跨语言 TLS 的本机结果见该节。
  08.28 已完成签发中断与结果恢复的本机验收，结果见该节。
  08.29 已完成 Console 平台证书撤销至 CRL 的本机联调验收，结果见该节。
  08.30 已完成私有 CA 跨集群快照恢复与 CRL 的本机验收，结果见该节。
  08.31 已完成私有 CA 的 PostgreSQL 时间点恢复本机验收，结果见该节。
  08.32 已修复 CRL 工作进程并发验收的同步问题，结果见该节。
  08.33 已完成机器证书撤销跨集群恢复的本机验收，结果见该节。
  08.34 已完成真实 HAProxy 可信机器代理的本机验收，结果见该节。
  08.35 已完成 HAProxy 两级中间 CA 链转发的本机验收，结果见该节。
  08.36 完成双进程证书续期批量扫描与签发验收，结果见该节。
  08.37 完成双进程续期策略隔离的本机验收，结果见该节。
  08.38 双进程持续续期负载与签发锁顺序修复的本机结果见该节。
  08.39 双仓当前候选的本机回归与安装验证见该节。
  08.40 四模式 PostgreSQL 停服与恢复验收见该节。
  08.41 首个管理员双因素登录会话边界的本机验收见该节。
  08.42 首个管理员双因素认证的跨集群备份恢复见该节。
  08.43 Keylo `v3.0.1` 在线部署检查和正式发布见该节。
  08.44 Console `1.0.1` 与 Keylo `v3.0.1` 的本机配对验收见该节。
  08.45 Cloudflare 同源只读预览的部署和接口检查见该节。
  08.46 正式同源路由候选和认证要求见该节。
  08.47 OIDC 登录双因素认证修复和配对验收见该节。
  08.48 发布前部署与数据库恢复检查见该节。
  08.49 发布候选的 CI 回归和修复见该节。
  跨主机部署、目标网络和生产恢复目标仍待验证。
  Keylo `v3.0.1` 移除 Redis 和旧版状态迁移支持。当前 Keylo `v3.0.2` 候选为
  `c2bc43acaf8703ddc31741ae3b88b38fb5856b4e`，Console 配对候选为
  `31b2a48f83a7122324507398c3f18f79771c0572`。两者使用 OpenAPI `1.16.1`。
  Console 的正式标签和发行须另行核验。

### 3.0.x 收尾

PostgreSQL-only 的 Keylo 提交为 `499eccb150c2167205618847684591c10dd1966a`，
配对 Console 提交为 `e163ab5e057d202f7261520322e387aa205589f6`。
Keylo 计划更新提交为 `44bffbe9`。以上源码尚不构成新的正式发行版本。

- Rust 1.101.0 的格式、全目标检查、严格 Clippy 和构建通过。62 项脚本检查通过。
  PostgreSQL 17.12 安全状态、OAuth、角色及 Console 专项共 71 项通过。
  双清理进程、机器撤销 4/4、本机 T7 生命周期负载与恢复检查通过。
- Linux ARM64 本地生产 Compose 模板启动、重启和停库恢复检查通过。
  配对真实安装和登录的后台无头浏览器验证通过。Console 静态检查、610 项单测、
  5 项相关浏览器组件测试和 199 项模拟端到端测试通过。
- Mailpit 1.21.8 使用动态端口时，重启后端口发生变化。固定端口并为每个测试
  隔离来源限流命名空间后，SMTP 和用户两组共 20 项通过。
- `499eccb1` 独立源码执行
  `cargo test --workspace --locked --offline --no-fail-fast -j 8 -- --test-threads=1`。
  固定 Mailpit 后全套一次通过，1,226 项通过，330 项默认忽略。
- 以上为本机候选证据。尚未确认新的正式发布、远端 CI、完整生产或在线验收。
  失败时保留已发布镜像，修复候选。不得将旧库直接接入新模板。

### 08.1 组织应用只读目录

本机验收完成并已推送。Keylo 为 `878b1eba83c4f06534948b7f6aaa1356d4a385e4`，
Console 为 `2202446ce80a0dce92abdfc7cbda5e0d35bf6c64`。OpenAPI `1.10.0` 共
124 个操作，SHA-256 为 `9dd5c7c560ba392639d3f6dbea4a981f1592eb2ef2e2a23e35af4f9c67ecf9ae`。

- 目录通过 `GET /api/v1/organizations/{organization_id}/applications` 读取，
  使用 `organization.applications.read`。查询参数为 `q`、`status`、`page`、
  `page_size`，支持搜索、状态过滤和分页。条目包含 `id`、`name`、`slug`、`kind`、
  `status`，不返回密钥、联系人或 API URL。两仓须配套部署，旧 Console
  的严格权限枚举无法识别新增权限。
- Keylo 格式、全目标检查、严格 Clippy、构建、96 项规格检查和 4 项工作区标签单测通过。
  真实 PostgreSQL 的应用与工作区持久化、跨组织和租户隔离及权限拒绝检查通过。
- Console 静态检查和构建、614 项单测、152 项无头组件测试及 202 项模拟端到端测试通过。
  Linux ARM64 Docker 双镜像和 PostgreSQL 17.12 的后台真实 Playwright 2/2 通过。
  覆盖全新安装登录、26 条应用、搜索、状态、分页、320px 布局和切换组织。
  撤权后接口返回 403，页面移除旧数据，恢复权限后可重新读取。

本节记录组织应用只读目录完成时的验收。后续安装流程的配对提交及验证见下节。

### 08.1.1 安装与管理员设计

已完成。平台安装创建平台管理员。`saas-platform` 必须创建初始组织，
接口允许 `standalone-admin` 创建组织，`standalone-iam` 和 `standalone-pki` 不创建组织。
Web 向导仅在 `saas-platform` 创建初始组织。
旧请求继续创建仅有组织角色的管理员。部署决定运行模式和公开地址，向导核对配置。
TOTP 可按管理员认证策略选用。要求多因素认证时，安装须先核验并绑定 TOTP。
安装在事务中保存账号、角色、设置和审计记录，成功后关闭入口。

### 08.1.2 Docker 快速安装

已完成。独立快速模板用于本机安装，首次启动生成并保存密钥，重启复用原密钥。
服务只读挂载密钥。Linux ARM64 Docker 和 PostgreSQL 17.12 的一键模板重复启动后，
密钥和管理员保持不变。停库后恢复成功，后端 IP 变化后代理恢复访问。
运维文档记录安装、重启和故障处理命令。暂停服务时保留数据库和密钥。

### 08.1.3 Web 安装向导

已完成。向导提供欢迎、环境检查、运行模式与公开地址、站点名称、平台管理员和
按模式创建初始组织的步骤。TOTP 绑定验证真实验证码。安装完成后进入登录流程，
结果未知时重新读取安装状态。Console 的 618 项单测、152 项无头组件测试和
206 项静态无头模拟端到端测试通过。Docker 中两条独立真实 Playwright 流程通过，
覆盖 SaaS 初始组织和独立平台必需 TOTP。桌面 1280px 和 320px 布局检查通过。

### 08.1.4 外部 PostgreSQL 与非交互安装

已完成。外部 PostgreSQL 使用独立的 `keylo provision-migrate`、`keylo init` 和
`keylo serve` 流程。高级模板继续使用内置 PostgreSQL。初始化通过安全输入读取凭据。
空库和已有 84 条迁移的中断库分别使用无超级用户权限、无 `BYPASSRLS` 的
`CREATEROLE` 库所有者完成 146 条迁移。错误地址、安装凭据和运行角色密码均被拒绝。
重复初始化被拒绝，重启通过。在线部署和 DNS 调整继续暂停。

### 08.1.5 安装验收

本机功能和专项验收完成。Keylo 配对提交为 `2bfa54a37784de91d0f78e1f93901c64aadd338c`，
Console 为 `22cddd986c6de118cc4ee33cb9274cbe1da8d77e`。OpenAPI `1.11.0` 共 124 个操作，
SHA-256 为 `5d760a86b18fd5a479157f05fbcec6c5d9c934fda563d0372a9e0f25874d9978`。

- Rust 1.101.0 的格式、全目标检查、严格 Clippy 和构建通过。64 项脚本检查、
  97 项规格检查和 12 项 PostgreSQL 专项通过。专项包含应用 1 项、旧安装 1 项、
  平台安装 1 项、组织 2 项、会话 6 项和迁移范围 1 项。
- 迁移演练 1 项、OIDC 10 项，以及原 CI 历史链接和限流窗口回归在本机通过。
  全量 Rust 测试执行 `cargo test --workspace --locked --offline --no-fail-fast -j 8 -- --test-threads=1`，
  1,233 项通过，0 项失败，333 项默认忽略。专项结果单独记录，不与全量数量相加。
- Console 静态检查和构建通过。主要复验命令包括 `cargo fmt --all -- --check`、
  `cargo clippy --workspace --all-targets --locked -- -D warnings`、
  `corepack pnpm check:static`、`corepack pnpm build`、`corepack pnpm test`、
  `corepack pnpm test:browser` 和 `corepack pnpm test:e2e`。部署步骤见
  [部署手册](../operations/DEPLOYMENT.md)。
- Docker Linux ARM64 的快速和高级模板均已完成本机验证。Console 真实浏览器测试在
  独立本机安装环境中后台无头运行。回退时保留原数据和密钥。
- 当前候选 `20043e83` 在隔离 Docker PostgreSQL 17.12 中复验
  `keylo_console_installation_platform::platform_installation_and_totp_login`，1/1 通过。
  缺少 TOTP 时拒绝安装，并发请求只安装一次，绑定验证码不可复用，新验证码可登录。
- 线上部署和正式发布尚未执行。本轮未等待远端 CI。下一开发项为 08.2。

08.29 复验首装保护。启用 `MFA_REQUIRE_FOR_ADMINS=true` 后，缺少 TOTP 的安装请求被拒绝。
绑定后密码登录返回 202。绑定时使用的验证码被拒绝，新验证码验证后才取得管理会话。
双实例并发安装仅创建一个管理员。正式部署时须在首次启动和安装前显式启用该配置。
线上部署和 TOTP 优化继续暂缓。验证范围见 08.29。

### Console 后续维护

Knip 报告 1 个历史未用导出和 42 个 catalog 项。Gitleaks 本机未安装。
这些维护项不影响本次本机业务验收，后续单独处理。

#### 首装 MFA 配置修正

Keylo 提交为 [`832efb608bbac076d185bb49dc23718d9c3aaa9f`](https://github.com/bruceblink/Keylo/commit/832efb608bbac076d185bb49dc23718d9c3aaa9f)。
服务端对所有首装请求执行已启用的 MFA 策略。生产 Compose 的默认配置和启用配置映射均已验证。
独立候选的格式、严格 Clippy、构建、策略单测 1 项、受限 PostgreSQL 平台安装登录 1 项、
生产 Compose 回归和启用强制 MFA 的真实无头 `real installation and MFA login` 1 项均通过。
以 `019df806` 为基线，`administrator_mfa_policy_applies_to_each_installation_format`
复验 1/1 通过。隔离 `docker compose config` 检查确认 `docker-compose.yml` 和
`compose.quick.yml` 默认均为 `false`，显式设置 `true` 时均正确传递。
首装 PostgreSQL 专项 2/2 通过。在线部署和手机真机扫码未验证。

### 08.2 组织应用创建与状态管理

依赖 08.1 的资源归属与读取权限。增加创建、编辑和启停操作，分别检查写权限、
资源版本和操作 ID。验收事务、审计、重复提交、版本冲突和跨组织拒绝。Console
验证表单与结果查询。失败时保留原状态，结果未知时先查询原操作 ID。

本机验收与配对提交核对完成。Keylo 为 `98a902994b4989e778aa53944df044373a56b614`。
OpenAPI `1.12.0` 共 128 个操作，SHA-256 为
`85af6c044493347b422a5f08197aaa0ccc367fe63c1291ba16d34c745ae9a7b8`。
Console 配对提交为 `00955c8c626d1d2b50eef3345ab689e517156e5c`。
两仓远端 main 已核对到上述提交。

- Rust 1.101.0 的格式、全目标检查、严格 Clippy 和构建通过。99 项规格检查、
  64 项脚本检查和 PowerShell 链接检查通过。全量执行
  `cargo test --workspace --locked --offline --no-fail-fast -j 8 -- --test-threads=1`，
  1,235 项通过，0 项失败，334 项默认忽略。
- 6 项 PostgreSQL 专项通过。应用生命周期 1 项、原应用目录 1 项、组织 2 项、
  首装 1 项、迁移范围 1 项。新专项验证同名并发、重复请求、版本冲突、读写权限和
  组织隔离。审计或回执写入失败时，应用变更回滚。已启用 TOTP 的管理员按现有规则
  完成二次验证，原请求成功并可重放。专项在最终测试文件修改后单独运行，
  不与全量测试数量相加。
- 旧 API 更新后的版本检查通过。该项使用仅属于一个组织的经理账号。
  旧审计触发器会拒绝无法确定唯一租户归属的请求。
- Console 静态检查和构建、622 项单测、152 项组件测试及 211 项模拟端到端测试通过。
  Linux ARM64、PostgreSQL 17.12 的两项独立真实 Playwright 流程通过，覆盖首装和应用生命周期。
  应用、审计、回执记录数分别为 1、4、4。快速和生产模板检查通过。
- 本轮未执行线上部署和正式发布。下一开发项为 08.3。

### 08.3 OIDC 客户端与首个应用接入

依赖 08.2 的应用生命周期。定义客户端配置、回调地址校验和凭据交付规则，提供首个
应用接入向导及示例。验收真实授权码与 PKCE 流程、拒绝、回调和凭据轮换边界。
失败时保留原客户端配置。凭据不得进入列表和日志。

验收范围如下

- 应用管理员按当前组织权限读取、绑定、更新和轮换客户端。检查版本变化、权限撤销、
  回调校验、操作重放、审计与回执写入失败时的事务回滚。
- 机密凭据只在首次成功响应交付。结果未知时先查询原操作，随后由管理员明确轮换。
- 使用现有安装和 TOTP 验证机制。通过真实授权码与 S256 PKCE 流程核对允许、拒绝和回调。
- 独立部署、外部身份提供方和正式发布验收需分别记录实际环境及结果。

#### 08.3 本机验收

Keylo 提交为 [`a16903f464769b55ad39d26b07b40cb2783e2315`](https://github.com/bruceblink/Keylo/commit/a16903f464769b55ad39d26b07b40cb2783e2315)。
Console 配对提交为 [`132849c7d5bfdb0f2ebbd4dc0b8e7c46c3b4dd0f`](https://github.com/bruceblink/Keylo-console/commit/132849c7d5bfdb0f2ebbd4dc0b8e7c46c3b4dd0f)。
两仓均已推送并核对远端 main。
OpenAPI `1.13.0` 共 132 个操作，SHA-256 为
`a22bb22811a4c8e42e6b29234f5453d47f1c0ec4e3e0900d96e388b912901b0f`。

- Rust 格式、全工作区全目标检查、严格 Clippy 和构建通过。
  `cargo test --workspace --locked --offline --no-fail-fast -j 8 -- --test-threads=1`
  共 1,242 项通过，0 项失败，336 项默认忽略。规格 101 项、脚本 64 项和文档链接检查通过。
- 显式运行 `application_oidc_storage`、`keylo_console_application_oidc`、
  `keylo_console_installation` 和 `keylo_console_installation_platform` 的 PostgreSQL
  验收，共 4 项通过。两份新迁移各重复运行两次通过。
- Spring 4 项测试和 `bootJar` 通过。Linux ARM64、Docker PostgreSQL 17.12 上真实
  Playwright 3 项通过，覆盖首装与会话、应用生命周期、Spring S256 授权允许与拒绝、
  机密轮换和新旧密钥使用。普通读取不返回密钥。数据库有 149 条迁移记录、
  1 条客户端绑定、2 条审计和 2 条完成回执，含密钥回执为 0 条。
- Console 静态检查和构建、627 项单测、152 项无头组件测试、212 项无头模拟端到端测试
  及代理验证 9 项通过。公开客户端仅完成本地 API 和 Spring 单测验证。
- 公开客户端真实浏览器、线上部署、远端 CI 和新发布均未验收。

#### 08.3 公开客户端本机补验

公开客户端真实浏览器补验通过。Linux ARM64 运行镜像从已提交归档构建。Keylo 为
`b39c363b2c03a08041903ffb8fda4bd33c24e468`，Console 为
`f09409ed66609a29f44422c2df77b8c4f6378b74`。Console 测试脚本提交为
[`9be7bde33a11c31aca6f8ae64eb31a9c5d95c7c1`](https://github.com/bruceblink/Keylo-console/commit/9be7bde33a11c31aca6f8ae64eb31a9c5d95c7c1)。
测试脚本已推送，远端 Console main 已核对。
OpenAPI `1.16.0` 共 135 个操作，原始 SHA-256 为
`5669c2b3d42a365c421ee080e83f20dec34bd6b960193eff2cb522905332827c`。

- Compose 快速模板使用隔离 PostgreSQL 17.12，151 条迁移成功。检查确认 Keylo 使用受限
  运行角色连接数据库。该角色无超级用户和 `BYPASSRLS` 权限。后台浏览器创建合成 SaaS 管理员和组织，
  安装返回 201。本轮 OIDC 测试关闭 MFA，首装和 TOTP 产品行为不在本轮范围内。
- API、Console 签发地址和 Spring 分别使用本机回环端口 52410、58410、58304。
  Spring 使用 `OIDC_CLIENT_AUTH_METHOD=none`，未设置密钥环境变量。公开客户端注册和
  普通读取均不返回密钥。两轮后数据库有 2 个公开客户端，密钥哈希为 0 条。另有
  2 个机密客户端和 2 条密钥哈希。
- `--project=real --grep 'real (public )?application OIDC integration'` 通过 2/2，
  用时 12.3 秒。浏览器核对 S256、拒绝回调的 `access_denied` 且无授权码或会话，
  以及成功回调的授权码、签发方和真实 Spring 会话。机密客户端轮次保留轮换验证。
- JDK 25 执行 `bash ./gradlew --offline --rerun-tasks test bootJar`，4 项测试通过并重新生成 JAR。
  Console 全量静态检查、OIDC 与同意页模拟测试 2/2、OIDC 单测 3/3、Keylo 规格专项
  1/1 通过。Compose 容器、网络、卷、本地镜像标签及合成凭据均已清理。
- 产品代码、数据库结构和 API 未变。本机验收未等待 GitHub CI。线上部署和发布未执行。

### 08.4 组织自定义角色权限变更审计

依赖现有组织角色编辑和操作回执。只扩展 `role.replace` 的权限变更审计与 Console
审计详情。角色创建、启停、成员角色分配和权限委派规则保持原有语义。
本项已完成本机验收。云部署和 TOTP 优化暂缓。

#### 实施范围

- Keylo 在角色编辑事务内读取已保存的权限名称，比较提交后的权限集合。仅在集合实际
  变化时，将变更前后权限名称保存到该次 `role.replace` 审计。名称使用权限标识符，
  按固定顺序保存，便于稳定展示。空集合与缺少历史明细须明确区分。
- 角色、权限、审计和操作回执在同一事务提交。审计或回执写入失败时回滚角色变更。
  失败请求、仅改名、权限集合相同或仅顺序变化时不保存权限变更明细。保留现有结果记录和
  回执行为。重放须使用相同操作 ID 和相同请求内容，并重新检查当前权限。符合条件时返回
  原回执，不重复写入审计或修改角色。请求内容冲突或权限已撤销时拒绝重放。
- 新增组织审计响应字段，区分角色权限变化与现有成员角色变化字段。旧审计行仍可读取。
  旧 Console 使用严格响应结构，即使新增字段可选，也须固定并配套部署 Keylo 与 Console 版本。
  查询每次检查当前 `organization.audit.read` 和 `organization.roles.read`，并沿用
  当前组织和目标角色可见性规则。撤权、跨组织或角色不可见时不得返回受限角色明细。
  成员角色分配仍使用原有字段及其读取权限和可见性过滤。
- 通过新版本迁移调整必要的审计约束与存储。保留已有迁移和历史记录，不为旧记录推算
  权限。迁移须可重跑，并验证中断后恢复。Console 更新配对 OpenAPI 与类型，在审计详情
  展示权限变更前、变更后、新增和移除的名称。旧行缺少明细时仍可打开详情，保留原字段。

#### 验收与回退

- 先写回归测试。覆盖权限增删、集合不变、仅改名、失败、旧记录、重复请求、操作 ID 冲突，
  以及审计和回执写入失败的事务回滚。验证现有成员角色分配与审计不变。
- 使用本机 Docker PostgreSQL 17.12 隔离库和独立受限运行角色，验证迁移重跑、组织隔离、
  当前审计与角色读取权限、目标角色可见性、撤权及恢复。检查审计和回执数量与内容。
- Keylo 执行 `cargo fmt --all -- --check`、`cargo check --locked --workspace --all-targets`、
  `cargo clippy --locked --workspace --all-targets -- -D warnings`、`cargo build --locked`，
  并执行 `cargo test --locked --test keylo_console_changes organization_role_edit_acceptance -- --ignored --test-threads=1`。
  使用隔离测试库配置 `TEST_DATABASE_URL`。新增审计专项须显式执行并记录实际命令。
- Console 执行 `corepack pnpm check:static`、`corepack pnpm build`、`corepack pnpm test`，
  以及相关后台无头浏览器测试。验证旧行、新增和移除展示、撤权清屏及桌面和窄屏布局。
  真实联调使用配对版本和合成账号，记录结果并清理临时资源。
- 升级须配对 Keylo、Console 和 OpenAPI 摘要，先备份并核对迁移记录。回退前检查旧版
  对新迁移记录和新数据的兼容性，并在隔离库验证。若须恢复升级前备份，先停止写入，保存
  升级后的数据库及审计、回执备份。回退只能恢复到已验证的备份位置，并使用配套版本。
  不改写已共享迁移。
  本项不执行云部署或发布。

#### 08.4 本机验收

Keylo 提交为 [`d875782c374ace899f33a4aebd103e927160d8b5`](https://github.com/bruceblink/Keylo/commit/d875782c374ace899f33a4aebd103e927160d8b5)，
Console 配对提交为 [`04d6afdf304fecb8fec5795412899f73ff00ba5b`](https://github.com/bruceblink/Keylo-console/commit/04d6afdf304fecb8fec5795412899f73ff00ba5b)。
两仓均已推送，并核对远端 main。
OpenAPI `1.14.0` 共 132 个操作，SHA-256 为
`30fff43f893e6f97bea1ae8974dad44514da43049d73519ada27cef85c109ff9`。

- Rust 1.101.0 的格式、全目标检查、严格 Clippy 和构建通过。执行
  `cargo test --workspace --locked --offline --no-fail-fast -j 8 -- --test-threads=1`，
  1,244 项通过，0 项失败，336 项默认忽略。API 规格 102/102、脚本 64/64、
  Markdown 链接和 CI YAML 检查通过。
- 使用隔离 PostgreSQL 执行
  `cargo test --locked --offline --test keylo_console_changes --test keylo_console_owned_role_schema -- --ignored --test-threads=1`，
  13/13 通过。覆盖当前权限检查、撤权、历史行、角色编辑重放与冲突，以及审计和回执
  写入失败时的事务回滚。新迁移在完整库和仅首列已创建的隔离库中各重跑两次通过。
  历史行的新增权限明细保持为空。
- Console 静态检查和构建、630 项 Node 单测、156 项 Chromium 组件测试、
  撤权后的 5 项相关测试和 212 项模拟端到端测试通过。
  Linux ARM64 Quick Compose 使用 PostgreSQL 17.12，2 项真实后台无头测试通过。
  角色审计核对 1647 和 320 像素布局、四组权限、滚动和无横向溢出。
  数据库有 150 条成功迁移、1 条预期快照和 3 条目标操作完成回执。
  测试 Compose 服务、数据卷和镜像已清理并核对。

以上结果仅覆盖 08.4 本机候选。公开客户端真实浏览器、线上部署、GitHub CI 和新发布
未在本次验收范围内。

### 08.5 平台证书续期只读告警

本机功能和配对镜像验收完成。复用私有 CA 的续期告警查询和平台证书读取权限。Keylo 提供
`GET /api/v1/platform/certificate-renewal-alerts`，配对 OpenAPI `1.15.0`，共 133 个操作。
Console 在现有平台证书页面提供只读告警视图，保留证书目录入口。

Keylo 提交为 `20043e832b4e335aaa256c82a763e2deedae7fa9`，已推送并核对远端规格摘要。
Console 配对提交为 `c2dc6236c6731394957ed2ab5de0cf7fbff35848`，已推送并核对 main。
OpenAPI SHA-256 为 `7fa8a5e2f405c1e5e6c8bffda578860e8847045dab6b3e82a934855bf9ca7e4a`。

#### 范围与行为

- 每次请求检查当前 `platform.private_ca.certificates.read` 权限。沿用平台证书目录的
  `resources` 和组织管理模式限制，支持 SaaS 模式。仅返回证书和信任域的
  `tenant_id`、`organization_id` 均为 NULL 的平台记录。组织记录不得进入结果。
- 使用证书有效期和当前 UTC 时间区分已过期与临期。默认包含已过期和未来 30 天内到期的
  证书。`within_days` 只调整临期范围，允许 1–365 天。通过 `severity` 筛选到期状态。
  排除已撤销、已被替换和尚未生效的证书，同时排除存在撤销记录的证书。
- 按到期时间和证书 ID 升序分页。返回证书 ID、主题、信任域名称、到期时间、告警分类，
  以及最新续期和恢复任务的状态。任务状态可为空，表示没有对应任务。各类任务按创建时间和
  ID 判定最新。不得返回任务 ID、错误码、证书正文或签名材料。
- Console 提供到期状态和临期范围筛选、分页、加载、空结果和错误提示。撤权后清除旧结果并显示权限提示。
  本视图不提供续期、恢复、撤销或其他写入操作。

#### 验收与回退

- Rust 1.101.0 的格式、全目标检查、严格 Clippy 和构建通过。工作区测试 1,246 项通过，
  0 项失败，338 项默认忽略。显式执行的 3 项 PostgreSQL 专项通过，覆盖新接口、
  原证书目录和既有恢复权限。103 项规格检查、64 项脚本检查、PowerShell 文档链接与
  CI YAML 检查通过。
- Console 静态检查、构建、共享规格和开发代理 5 项检查通过。632 项单测、160 项无头
  组件测试、补充复跑 3 项及 213 项模拟端到端测试通过。静态检查和单测使用从上述
  Keylo 提交提取的规格复跑。两仓暂存内容的 Gitleaks 检查通过。
- Linux ARM64 Docker 双镜像使用 PostgreSQL 17.12 和无超级用户、无 `BYPASSRLS` 的
  运行角色。隔离库包含 150 条迁移、29 张证书和 4 个任务。后台真实 Playwright 2/2
  通过，覆盖安装会话和续期只读告警。验证默认 25 条、7 天筛选 8 条、到期筛选、分页、
  320px 布局及组织管理员读取拒绝。测试连接真实 API 和数据库。
- 隔离回退使用 Keylo `049bc9d6e81965d465ac39df38594236f468e942` 和 Console
  `04d6afdf304fecb8fec5795412899f73ff00ba5b`。新旧版本共用同一隔离数据库。
  切换后原证书目录验收通过，迁移、证书和任务数量不变。隔离服务及卷均已清理。
- 本项未引入迁移或恢复写操作。未等待远端 CI，云部署与新发布尚未执行。

### 08.6 平台证书续期恢复入口

本机验收通过。复用 08.5 的证书告警和现有恢复执行器。仅处理当前证书最新的失败续期任务，
并核对既有签发记录。恢复执行器沿用原签发记录，不发起新签发。保留现有证书和 08.5 的行为。
TOTP 自身优化和云部署继续暂缓。

平台审计约束限制可用动作。使用已冻结的迁移
`20261230170000_add_console_platform_renewal_recovery_audit.sql` 扩展证书动作，
保留旧约束允许的动作和所有历史迁移。

#### 接口与权限

- Keylo 提供 `GET/POST /api/v1/platform/certificates/{certificate_id}/renewal-recovery`。
  操作 ID 分别为 `getPlatformCertificateRenewalRecovery` 和
  `queuePlatformCertificateRenewalRecovery`。配对 OpenAPI 为 `1.16.0`，共 135 个操作。
- 复用平台证书读取和写入权限。每次请求检查当前权限和平台资源归属。Console 通过同源
  客户端访问。写入要求绑定本次操作的 TOTP 证明、强 `ETag` 和 UUID 幂等键。
- GET 可恢复时返回 200、`{certificate_id}` 和 `ETag`。证书不属于平台时返回 404。
  无可用失败任务、无原签发记录、证书已撤销或替换，或已有等待、执行或成功的恢复时，
  返回 409 和 `invalid_transition`。
- POST 接收空 JSON 对象，接受后返回 202，响应示例为
  `{"certificate_id":"<certificate_id>","status":"queued"}`。
  响应不包含内部任务标识、错误详情或签发材料。结果未知时查询既有操作回执。
- 入队、任务审计、产品审计、操作回执和 TOTP 证明消费须在同一事务完成。
  任一环节失败时回滚。Console 显示可恢复状态，提交前完成 TOTP 验证。

#### 验收与回退

- 使用受限 PostgreSQL 角色验证平台范围、实时权限、任务与签发记录、状态冲突、并发幂等
  和事务回滚。验证证明消费失败时不留下任务、审计或回执。
- 按改动风险执行 Rust 格式、全目标检查、严格 Clippy、构建、相关测试和 OpenAPI 校验。
  Console 执行静态检查、构建和相关测试。后台无头浏览器验证成功入队、权限拒绝、
  版本冲突及结果未知时的回执查询。
- 使用隔离数据库和配对双镜像验证联调与旧版证书目录回退。回退前检查在途恢复任务。
  旧版会拒绝新增的 SQLx 迁移记录。先停止写入并保留升级后备份，在独立数据库恢复
  升级前备份，再切换到旧配对服务。不得改写迁移记录。记录实际结果与资源清理情况。
  本轮不等待远端 CI。

#### 本机验收记录

Keylo 提交 [`8c338514b3dcc9610b880a0771b739005a4e694e`](https://github.com/bruceblink/Keylo/commit/8c338514b3dcc9610b880a0771b739005a4e694e)，
Console 提交 [`f09409ed66609a29f44422c2df77b8c4f6378b74`](https://github.com/bruceblink/Keylo-console/commit/f09409ed66609a29f44422c2df77b8c4f6378b74)。
两仓均已推送并核对各自 main。远端 Console 固定的 Keylo 提交和规格摘要一致。
两仓暂存内容的 Gitleaks 检查通过。

- Rust 1.101.0 格式、工作区全目标检查、严格 Clippy 和构建通过。OpenAPI `1.16.0`
  共 135 个操作，SHA-256 为 `5669c2b3d42a365c421ee080e83f20dec34bd6b960193eff2cb522905332827c`。
  105 项规格、72 项 Python 脚本、CI YAML 和 Markdown 链接检查通过。
  `cargo test --workspace --locked --offline --no-fail-fast -j 8 -- --test-threads=1`
  共 1,250 项通过、0 项失败、340 项默认忽略。显式 PostgreSQL 6 项和邮件及账号 20 项单独记录。
- PostgreSQL 17.12 专项 6 项通过。恢复及迁移 2 项、告警 2 项、旧执行器原签发查询与
  权限 2 项。固定 Mailpit 1.21.8 端口后，邮件及账号测试 20/20 通过。动态端口曾导致
  两项失败，既有 600 秒 MFA 测试在固定时窗边界出现一次断言失败。离开边界后复跑通过。
  该复跑未修改产品或测试。
- Node.js 24.22.2、pnpm 12.30.1 的 Console 静态检查、构建、636 项 Node 测试、
  163 项 Chromium Browser Mode 和 216 项模拟端到端测试通过。
  配对规格 23 个文件、112/112 项检查通过。使用精确 Keylo 规格复跑静态检查和 636 项单测通过。
- Linux ARM64 双镜像真实 Playwright 1/1 通过。SaaS 双身份初始管理员通过 HTTP 登录，
  验证 TOTP 后获得 202。Keylo 使用受限 PostgreSQL 运行角色。验证 320px 布局、
  缺少签发记录、活动任务、组织隔离、审计和回执。隔离库含
  151 条迁移、4 张证书、6 个任务和 1 条恢复审计。新队列输入与原任务一致。任务创建者
  和平台审计保留人类身份，调度系统审计使用全局范围。
- 旧 Keylo 服务 `a21c40628bde94bf37652bc4f961e211d1c3383e` 拒绝 151 条迁移记录。
  Console 配对回退至 `c2dc6236c6731394957ed2ab5de0cf7fbff35848`。保留升级后备份，
  在独立库恢复升级前备份，得到 150 条迁移、4 张证书、5 个任务和 0 条恢复审计。
  旧版真实 Chromium 的 MFA 登录、原证书目录和告警通过。新版数据库保留已核对。
  两个隔离 Docker 项目的容器、网络、卷和四个镜像均已清理并核对。
- 未等待或读取 GitHub CI。云部署和发行尚未执行。

### 08.7 平台证书撤销审计修复

本机验收通过。08.5 的真实联调发现，具有平台权限和组织成员身份的管理员撤销平台证书时，
原身份与信任审计写入触发租户范围检查，接口返回 503。现已修复该撤销路径。
本项未新增迁移。保留现有事务、TOTP、权限检查和 OpenAPI。

- 平台撤销的身份信任审计写入全局系统事件，保留证书 ID、撤销记录 ID 和新增 `operation_id`。
  平台产品审计与操作回执保留真人身份和操作关联。撤销原因仅保留在撤销记录中。
- 修改前，受限 PostgreSQL 17.12 角色的真实专项返回 503。Linux ARM64 双镜像的 SaaS
  双身份账号在有效 TOTP 后执行撤销也返回 503。合成证书仍为 `issued`，未留下撤销或平台审计。
- 修复后 Rust 1.101.0 格式、全目标检查、严格 Clippy 和构建通过。2 项单测、105 项规格、
  9 项 PostgreSQL 专项通过。专项包含平台证书目录、撤销和策略目录 3 项，续期恢复 2 项，
  CRL 3 项及全局审计读取 1 项。本项未执行全量工作区测试。
- 同源真实 Playwright 撤销用例 1/1 通过。验证 HTTP 200、320px 布局、双身份登录和 TOTP，
  并核对审计与回执。回退至 Keylo `f191ca0526c09d72f4625f559b02c8bb26f50dc9` 和配对
  Console 后，旧版浏览器读取已撤销证书返回 200。151 条迁移不变，撤销、审计和回执核对一致。
  两个 Compose 项目和三个临时镜像已清理。Keylo 暂存 Gitleaks 检查通过。

Keylo 实现提交为 [`f0ba3f631bc49d0baddb90fe7b7fc3dfaa93f10b`](https://github.com/bruceblink/Keylo/commit/f0ba3f631bc49d0baddb90fe7b7fc3dfaa93f10b)。
Console 配对复验使用 [`f09409ed66609a29f44422c2df77b8c4f6378b74`](https://github.com/bruceblink/Keylo-console/commit/f09409ed66609a29f44422c2df77b8c4f6378b74)。
Keylo main 已推送并核对。Console 配对 main 已核对。
Console 源码和 OpenAPI `1.16.0` 保持不变。规格共 135 个操作，SHA-256 为
`5669c2b3d42a365c421ee080e83f20dec34bd6b960193eff2cb522905332827c`。
本轮不等待 CI，未执行云部署或发布。

### 08.8 平台信任域和签发策略审计核查

本机验收通过。已修复 `platform_trust_domain_store::disable` 和 `platform_profile_store::activate`。
使用受限 PostgreSQL 角色和双身份真实会话验证平台信任域停用与签发策略激活。本项未新增迁移。

- 保留两项原有纯文本审计详情中的目标 ID、原事件名、事务、TOTP、`ETag`、权限和重放规则。
  全局系统审计与真人平台产品审计使用同一随机审计 ID 关联。客户端操作 ID 不作为通用日志主键。
  保持 OpenAPI、旧管理接口和 Console 源码不变。
- 在基线和候选中分别使用受限角色验证双身份、原资源归属和权限。核查失败时业务状态、
  审计及回执原子回滚。使用现有 Console 和双镜像后台无头验证两项真实操作。
- 在隔离环境让旧配对读取同一数据库，核对变更后的状态和审计。验收后记录实际结果和提交，
  云部署、发布和等待远端 CI 继续暂缓。

#### 本机验收记录

Keylo 实现提交为 [`0c04f907cc129c1ddbc60f09ef80f94d3d80f4ac`](https://github.com/bruceblink/Keylo/commit/0c04f907cc129c1ddbc60f09ef80f94d3d80f4ac)，
已推送 main，本地 `origin/main` 与提交一致。Console 配对为
[`f09409ed66609a29f44422c2df77b8c4f6378b74`](https://github.com/bruceblink/Keylo-console/commit/f09409ed66609a29f44422c2df77b8c4f6378b74)，源码保持不变。

- 基线 Keylo `3fadc7ce`、Console `f09409ed66609a29f44422c2df77b8c4f6378b74`。
  PostgreSQL 17.12 受限角色的真实 HTTP 双身份专项两项均返回 503。Linux ARM64 双镜像
  同源后台 Chromium 在有效 TOTP 后也返回 503/503。目标仍为 `active` 和 `draft`。
  两项操作对应的产品审计、系统审计及回执均为 0。
- 候选 Rust 1.101.0 格式、工作区全目标检查、严格 Clippy 和构建通过。显式 PostgreSQL
  专项 8/8 通过，包含信任域单身份与双身份、策略单身份与双身份 4 项，证书撤销 1 项、
  续期恢复 2 项和全局旧审计读取 1 项。系统审计写入失败时，业务、证明、回执和两条
  日志一起回滚。原证明可重试，随后成功重放。
- Rust 全量执行 `cargo test --workspace --locked --offline --no-fail-fast -j 8 -- --test-threads=1`，
  1,250 项通过、0 项失败、342 项默认忽略。显式 PostgreSQL 8 项另计。两条现有 CI 命令
  分别选中单身份和双身份测试，各 2 项通过。已用相同参数在本机运行并解析 YAML。
  Keylo 暂存 Gitleaks 检查通过。未运行或等待远端 CI。
- 真实 Playwright 2/2 通过，覆盖 HTTP 200、后台 320px、登录与 TOTP、两项操作、
  审计和回执。SQL 核对全局系统审计的 `actor`、`tenant_id` 为 NULL，纯文本 `detail`
  保留目标 ID，并与真人产品审计使用同一随机 ID。相关资源状态正常。
- 151 条迁移保持不变。旧版同库回退后，真实 Chromium 读取 `disabled` 信任域和
  `active` 策略均返回 200，审计和回执复核一致。两个隔离 Compose 项目的容器、网络、卷
  和三个镜像均已清理。
- OpenAPI `1.16.0` 共 135 个操作，SHA-256 保持为
  `5669c2b3d42a365c421ee080e83f20dec34bd6b960193eff2cb522905332827c`。

### 08.9 最后一名组织管理员保护补验

本机验收通过。使用现有产品行为补验平台管理员停用账号时的最后一名组织管理员保护。
本轮仅增加 Console 测试，Keylo 和 Console 产品源码保持不变。

#### 本机验证记录

Keylo 运行版本为 `09db34187ba946b09b44dae966c59ed7485185b8`，Console 为
`9be7bde33a11c31aca6f8ae64eb31a9c5d95c7c1`。Linux ARM64 快速 Compose 使用
PostgreSQL 17.12，151 条迁移成功。检查实际连接确认运行角色无超级用户和
`BYPASSRLS` 权限。Console、Keylo 和 PostgreSQL 使用回环端口 58411、52411、55471。

- 通过真实 SaaS 安装创建合成管理员 A 和组织，安装返回 201。本隔离环境的全局 MFA
  强制策略关闭。A 自愿绑定 TOTP，登录时须验证 TOTP。登录返回 202，验证返回 200。B 具备账号读取、
  写入和审计权限，不具备组织权限。C 为普通组织成员。
- 使用 `KEYLO_E2E_LAST_ADMIN_ACCOUNT=1` 启用真实用例
  `real platform account disable preserves the last organization administrator`。
  测试要求上述隔离账号、组织和真实服务。B 使用原强 `ETag` 和有效操作 ID 尝试停用 A。
  页面显示 `last_admin` 的 409 说明。A 仍为启用状态，`ETag` 不变，原会话和组织权限仍有效。
  通过 API 核对失败回执和唯一关联的平台审计。两项平台真实测试分别执行，通过 2/2。
- 隔离 PostgreSQL 的 `platform_account_status_acceptance` 和
  `organization_changes_acceptance` 通过 2/2，覆盖权限、角色变更、最后管理员、并发和审计。
  Console 无头模拟平台账号状态测试 4/4、无头组件测试 8/8、全量静态检查通过。
- 四项相关真实浏览器用例在后台顺序执行，全部通过，用时约 2.5 分钟。覆盖授予组织管理员及审计、
  撤销组织管理员及最后管理员保护、平台账号状态变更后的会话撤销及审计、停用保护。
  候选文件 SHA-256 在复跑前后保持一致。早先账号状态用例因合成成员用户名与 ID 相同，
  出现重复的页面详情文本。仅调整隔离测试用户名后，原断言通过。
- 最终数据库核对仅有一名启用的组织管理员，A 仍启用。两轮独立运行共留下 2 条失败的
  `account.disable` 审计，每轮通过 API 核对 1 条。A 的成功停用记录为 0。
  Compose 容器、网络、卷、自建镜像标签、临时凭据和临时目录均已清理，测试端口不再监听。

Console 测试提交为 [`7947d965e3ca92e8a5ee0c10c30e588fe54a02f9`](https://github.com/bruceblink/Keylo-console/commit/7947d965e3ca92e8a5ee0c10c30e588fe54a02f9)。
已推送并核对远端 Console main，工作区干净。
Gitleaks 和 Vite 暂存检查通过。本机验收未等待 GitHub CI。线上部署和发布未执行。

### 08.10 平台证书续期恢复与签发结果补验

本机验收通过。增加测试，连接 08.6 产品恢复 HTTP 接口、真实工作进程和独立 OpenSSL 测试 CA。
CSR 来源进程和测试 CA 是两个独立进程，均通过 Unix socket 与测试服务交互。
产品代码、数据库结构和 API 保持不变。
测试数据与旧管理路径共用。08.6 已验证浏览器入队，本轮验证入队后的处理过程。

#### 本机验收记录

基线 Keylo 为 `627f4528e419a87b4252cedcdac5f11b645c352a`。测试提交为
[`102c86519e04c3a4067f8dd1d964d2c11ba4ee2f`](https://github.com/bruceblink/Keylo/commit/102c86519e04c3a4067f8dd1d964d2c11ba4ee2f)。
已推送并核对远端 Keylo main。Console main 为
`7947d965e3ca92e8a5ee0c10c30e588fe54a02f9`。使用 macOS aarch64、Rust 1.101.0、
OpenSSL 4.1.0 和本机隔离 Docker PostgreSQL 17.12。Console 源码未变，远端 main 已核对。
数据库仅含合成数据。

- 测试通过进程内 Axum 发送产品 HTTP 请求，使用真实会话 Cookie、双身份账号、
  TOTP 二次验证、强 `ETag` 和操作键。入队返回 202，重放返回相同响应。
  核对一份操作回执和一条平台审计记录。本轮使用 HTTP 测试客户端，无需浏览器。
- 工作进程使用无超级用户和 `BYPASSRLS` 权限的连接池领取任务。核对原 CA 签发记录的
  证书摘要和订单 ID。独立 OpenSSL CA 生成真实证书链，使用根证书验证通过。
  CA 仅签名一次。终态 GET 和新 POST 均返回 409。
- 使用 `TEST_DATABASE_URL` 执行
  `cargo test --locked --offline --test keylo_console_renewal_recovery_pg product_console_recovery_uses_original_ca_result_once -- --ignored --exact`，
  1/1 通过，用时 5.14 秒。
- 使用 `TEST_DATABASE_URL` 执行
  `cargo test --locked --offline --test keylo_console_renewal_recovery_pg --test private_ca_renewal_runtime_acceptance -- --ignored --test-threads=1`，
  产品恢复 3/3、工作进程 8/8，共 11/11 通过。`renewal_process_is_disabled_by_default`
  独立测试 1/1 通过。
  相邻 PostgreSQL 用例 15 项通过，其中 2 项与合并回归重合，不重复计数。
- OpenAPI `1.16.0` 共 135 个操作，SHA-256 为
  `5669c2b3d42a365c421ee080e83f20dec34bd6b960193eff2cb522905332827c`。105 项规格检查通过。
  Rust 格式、工作区全目标严格 Clippy、构建和差异检查通过。暂存格式和 Gitleaks 检查通过。
- 专用数据库和角色数量均为 0。容器、网络、卷和临时凭据已清理，端口已关闭。
  回退只涉及测试文件。本机测试不覆盖生产 CA 或 HSM。云部署、发布和等待远端 CI 继续暂缓。

### 08.11 平台证书撤销与 CRL 发布补验

本机验收通过。通过产品 HTTP 路由撤销平台证书，验证工作进程发布 CRL 后的实际 HTTP 响应和
OpenSSL 证书检查。产品行为、数据库结构和 API 保持不变。

#### 本机验收记录

基线 Keylo 为 `3ccee599a2403a74e0a14e133b1ed3f727953acc`，Console 为
`7947d965e3ca92e8a5ee0c10c30e588fe54a02f9`。使用 macOS ARM64、Rust 1.101.0、
OpenSSL 4.1.0 和 Docker PostgreSQL 17.12 Linux ARM64。隔离库使用回环端口 55473。
测试提交为 [`07bdb12e0b44a8c6e32ea02540744e23bdcef71f`](https://github.com/bruceblink/Keylo/commit/07bdb12e0b44a8c6e32ea02540744e23bdcef71f)，
测试数据修复提交为 [`8aa86c6149201c8bf78074495778e7c8892cc9e8`](https://github.com/bruceblink/Keylo/commit/8aa86c6149201c8bf78074495778e7c8892cc9e8)。
两项提交已推送并核对远端 Keylo main。Console 源码保持不变，远端 main 已核对且无分歧。

- 进程内产品路由使用双身份账号、真实会话、TOTP、`ETag` 和操作 ID。工作进程使用
  受限 PostgreSQL 角色及校验对端 UID 的 Unix socket 签名适配器。受保护的测试数据
  预先生成 OpenSSL 签名 CRL。公开 CRL 接口通过回环 HTTP 提供响应。
- 撤销前，OpenSSL 使用下载的 CRL 验证同序列号的 A、B 两张证书。撤销 A 后，其旧 CRL 的
  HTTP 请求返回 503，B 保持不变。发布 A 的新 CRL 后返回 200、`application/pkix-crl`
  和 `Cache-Control: no-store`。OpenSSL 使用下载内容拒绝已撤销的 A，接受 B。
- `cargo test --locked --offline --test keylo_console_platform_accounts platform_certificate_revocation_crl_acceptance -- --ignored --exact`
  首次通过 1/1，用时 6.17 秒。已有 PostgreSQL 撤销、CRL HTTP、OpenSSL 工作进程和发布
  测试共 4 项通过，OpenAPI 规格 105 项通过。
- 相邻两个工作进程测试曾失败。固定签名 CRL 的 `nextUpdate` 为
  2026-12-30 05:32:40 UTC，测试时已过期。测试改用 OpenSSL 生成的当前 CRL 和实际
  测试证书序列号、指纹，保留现有有效期检查。另一个超时断言的原始尝试次数和状态未记录，
  无法确定当时原因。测试延长首个工作进程的轮询间隔，让独立恢复进程领取重试任务。
- 使用隔离 `TEST_DATABASE_URL` 执行
  `cargo test --locked --offline --test keylo_console_platform_accounts --test private_ca_crl_http_acceptance --test private_ca_crl_openssl_worker_acceptance --test private_ca_crl_publication --test private_ca_crl_worker_process_acceptance -- --ignored --test-threads=1`，
  19/19 通过。`keylo_console_platform_accounts` 14 项，CRL HTTP、OpenSSL 工作进程和发布各 1 项，原生工作进程
  2 项。最后两项用时 11.17 秒。共享签名适配器测试数据后，新撤销用例也通过。
- OpenAPI `1.16.0` 共 135 个操作，SHA-256 为
  `5669c2b3d42a365c421ee080e83f20dec34bd6b960193eff2cb522905332827c`。105 项规格、
  Rust 格式、工作区全目标严格 Clippy、构建、Gitleaks 和差异检查通过。
- 测试后专用数据库和角色数量均为 0。专用容器、网络、卷、临时凭据和目录已清理，
  回环端口 55473 已关闭。

本机验证未使用浏览器，也不覆盖分布式缓存、生产 CA 或 mTLS 握手。
云部署、发布和等待远端 CI 继续暂缓。

### 08.12 PostgreSQL 主备切换与管理台操作补验

本机验收通过。使用真实 Keylo `standalone-admin` HTTP 会话，在本机 PostgreSQL 流复制环境中
手动切换主备和 TCP 代理。此项验证管理台操作的服务端行为，浏览器界面不在范围内。

#### 本机验收记录

基线 Keylo 为 `e6aa786606ed1d87df78f14b55dbbc615ec57ae3`，Console main 为
`7947d965e3ca92e8a5ee0c10c30e588fe54a02f9`。使用 macOS ARM64、Rust 1.101.0 和
Docker PostgreSQL 17.12 Linux ARM64。主备端口为 55474、55475，回环代理端口为 55005。
测试提交为 [`4c1fea80cc31e52caa8fc03caa1eac7cbf1abade`](https://github.com/bruceblink/Keylo/commit/4c1fea80cc31e52caa8fc03caa1eac7cbf1abade)，
已推送并核对远端 Keylo main。Console main 已核对，无分歧。
现有迁移和初始化测试环境使用数据库属主角色。实际检查显示 `rolsuper=true`、
`rolbypassrls=true`。

- 停主库前，备库只读且已同步资料、回执、审计和已确认的调度任务。停止主库，手动提升备库
  并切换代理。同一 `/readyz` 从 200 变为 503，再恢复 200。发起停库至 503 为 426ms，
  停库完成至 503 为 7ms。提升和切换代理后，探测开始至 200 为 30ms。503 至 200 为 216ms。
- 已确认的 1 条调度记录保留，丢失 0 条。原审计保留，新调度任务和审计成功。原会话及
  CSRF 继续使用。原 `ETag` 和相同 UUID 重放返回相同结果和 `ETag`，仅有一份回执和一条审计。
  使用当前 `ETag` 的新 PUT 成功。最终数据库有 1 个更新账号、2 份完成回执和 2 条审计。
- 使用 T7 测试环境执行
  `cargo test --locked --offline --test t7_postgres_failover_acceptance -- --ignored --nocapture --test-threads=1`，
  候选 1/1 通过，用时 8.05 秒。归档包含测试文件。OpenAPI 摘要保持为
  `5669c2b3d42a365c421ee080e83f20dec34bd6b960193eff2cb522905332827c`。
  切换测试使用高权限数据库属主角色。
  另以常规受限角色运行 `keylo_console_changes` 的 `personal_profile_` 测试 3/3 通过，
  该组未执行主备切换。
- 从基线 main 的独立克隆执行
  `CARGO_NET_OFFLINE=true bash scripts/t7_postgres_failover_acceptance.sh e6aa786606ed1d87df78f14b55dbbc615ec57ae3`。
  归档 SHA-256 为 `51a43247c4d00df83b346c9cb9c3d631aae3fe8534cb929d0d11be1cd6aeb3c7`。
  主备和代理端口为 54940、54941、55141。基线 1/1 通过，用时 6.92 秒。发起停库至 503
  为 501ms，503 至 200 为 207ms。已确认的 1 条任务保留，丢失 0 条。
- Bash 语法、Rust 格式、工作区全目标检查和严格 Clippy、构建、暂存 Gitleaks 与差异检查通过。
  基线与候选 Compose 资源、独立克隆及临时凭据均已清理，端口已关闭。

本机候选首次临时调用使用 `postgresql://`，现有测试工具要求 `postgres://`，仅修正临时调用。
本轮不证明生产服务恢复时间或数据恢复目标。云部署、发布和等待远端 CI 继续暂缓。

### 08.13 受限 PostgreSQL 角色主备切换补验

本机验收通过。在本机手动提升备库并切换 TCP 代理，验证 Keylo `standalone-admin`
HTTP 会话。浏览器界面不在本项范围内。

#### 本机验收记录

基线 Keylo 为 `019df80605775d9b0629b69382e7cdfa39fb5577`，测试提交为
[`da8ff46edb08a9756cfe97fffac6dc2f935c0dea`](https://github.com/bruceblink/Keylo/commit/da8ff46edb08a9756cfe97fffac6dc2f935c0dea)。
已推送并核对远端 Keylo main。Console main 为
`7947d965e3ca92e8a5ee0c10c30e588fe54a02f9`，已核对且源码未变。
使用 macOS ARM64、Rust 1.101.0 和 Docker PostgreSQL 17.12 Linux ARM64。
主备端口为 55476、55477，回环代理端口为 56185。

- 属主先执行 151 条迁移并创建合成管理员。Keylo 关闭启动迁移和自动初始化，
  通过独立 TCP 连接使用无超级用户、复制、数据库所有权和 `BYPASSRLS` 权限的角色。
  切换前后核对实际连接角色。更新迁移账本返回 `42501`，主库、备库和提升后的账本记录一致。
- 停库请求至 `/readyz` 返回 503 为 416ms，停库完成至 503 为 6ms。提升备库并切换
  代理后，探测开始至 200 为 28ms，503 至 200 为 198ms。这些时间来自本机测试。
- 原会话和 CSRF 继续使用。相同 UUID 和原 `ETag` 重放返回原结果和 `ETag`，
  仅有一份原回执和一条审计。使用当前 `ETag` 的新 PUT 成功。最终有 1 个更新账号、
  2 份完成回执和 2 条成功的资料审计。已确认的 1 条调度任务保留，新任务和审计成功。
- 在隔离 Compose 环境执行
  `cargo test --locked --offline --test t7_postgres_failover_acceptance -- --ignored --nocapture --test-threads=1`，
  1/1 通过，用时 6.90 秒。已核对提交归档包含脚本清单的 10 个文件，未执行归档脚本全流程。
- 在提升后的 PostgreSQL 容器内另建数据库，`t7_dual_process_acceptance` 1/1 通过。
  常规受限角色的 `keylo_console_changes` 中 `personal_profile_` 3/3 通过。
  `keylo_console_installation` 和 `keylo_console_installation_platform` 各 1/1 通过，
  覆盖缺少 TOTP 时拒绝安装及首次登录。OpenAPI 105/105 通过，摘要保持为
  `5669c2b3d42a365c421ee080e83f20dec34bd6b960193eff2cb522905332827c`。
- 格式、脚本语法、工作区全目标检查、严格 Clippy、构建、暂存 Gitleaks 和差异检查通过。
  本次 Compose 资源及临时凭据已清理，所有测试端口已核对关闭。
  本项不证明生产恢复时间或数据恢复目标。云部署、发布和等待远端 CI 继续暂缓。

### 08.14 只读数据库就绪检查修复

本机验收通过。数据库可连接但处于只读状态时，Keylo 的就绪检查须拒绝就绪。

#### 本机验收记录

基线 Keylo 为 `8239cedfd0911f7741b747ba0dd083e72dd89d3a`，修复提交为
[`17a35447bd158b9efd477b1e100c04c2d6b8f46f`](https://github.com/bruceblink/Keylo/commit/17a35447bd158b9efd477b1e100c04c2d6b8f46f)。
源码树为 `82b19eba21e2def3cba29141c451500cf8b7857d`。已推送并核对远端 Keylo main。
Console main 为 `7947d965e3ca92e8a5ee0c10c30e588fe54a02f9`，已核对且源码未变。

- 在基线上运行新增的真实主备测试，7.20 秒后失败。受限运行角色已连接热备库，测试预期
  `/readyz` 返回 503，实际返回 200。修复将仅检查数据库能否连接的查询改为查询
  `transaction_read_only`，保留两秒查询超时。只读时返回 503、`error_code=database_not_ready`
  和 `checks.database=read_only`。
  模式依赖状态为 `not_ready`，`/healthz` 返回 200，并记录就绪失败指标。
- 使用 macOS ARM64、Rust 1.101.0 和隔离 Docker PostgreSQL 17.12 Linux ARM64。
  `cargo test --locked --offline --test t7_postgres_failover_acceptance -- --ignored --nocapture --test-threads=1`
  通过 1/1，用时 7.42 秒。主库、备库和代理使用回环端口 56935、56936、56972。
  停库至观察到 503 为 438ms，停库完成至 503 为 7ms。首次 503 至 200 为 226ms，包含只读阶段。
  提升后探测开始至 200 为 7ms。这些时间仅来自本机测试。
- 切换前后使用同一运行角色和会话。原请求重放返回原结果，迁移账本保持 151 条且记录一致。
  新 PUT 成功，最终有 2 份完成回执和 2 条成功的更新审计。已确认的 1 条调度任务保留，
  新任务和审计成功。
- 执行 `cargo test --locked --offline --test readiness_fault_matrix --test mode_route_matrix --test keylo_console_api_spec --test standalone_pki_acceptance -- --include-ignored --test-threads=1`。
  就绪检查 4/4、模式路由 6/6、API 规格 105/105、独立 PKI 2/2 通过。就绪检查覆盖空库
  尚未完成 Keylo 初始化，以及数据库正常可写的场景。独立 PKI 包含四种真实进程模式。
- `python3 scripts/test_runtime_candidate.py` 通过 5/5。格式、全目标检查和构建、严格 Clippy、
  Bash 语法、Gitleaks 与差异和链接检查通过。OpenAPI SHA-256 保持为
  `5669c2b3d42a365c421ee080e83f20dec34bd6b960193eff2cb522905332827c`。
- 两个测试 Compose 项目、私有临时目录和凭据已清理。四个 PostgreSQL 端口及两个代理端口
  均已核对关闭。未执行正式发布或线上部署，未等待 GitHub CI。

### 08.15 备库重建与连续手动切换补验

本机验收通过。在本机流复制环境完成首次提升后，重建独立备库，再执行第二次手动切换。
验证真实 Keylo 会话、受限运行角色和调度任务。

#### 本机验收记录

基线 Keylo 为 `e6db05a0b667823027b7591130004c2229356534`，测试提交为
[`575f1af7f77aab4f992cfb2d44adbf61cc81b5ec`](https://github.com/bruceblink/Keylo/commit/575f1af7f77aab4f992cfb2d44adbf61cc81b5ec)。
已推送并核对远端 Keylo main。测试源码树为
`31c3233c2485d4a35b949e242e965dce7aff698e`。Console main 为
`7947d965e3ca92e8a5ee0c10c30e588fe54a02f9`，源码未变。
使用 macOS ARM64、Rust 1.101.0 和 Docker PostgreSQL 17.12 Linux ARM64。
主备端口为 57767、57768、57769，回环代理端口为 57812。

- 首次测试在提升后等待替代备库健康时失败，用时 73.71 秒。`pg_stat_progress_basebackup`
  显示 `waiting for checkpoint to finish`。测试环境改用 `pg_basebackup --checkpoint=fast`。
  只调整测试备库备份方式，保留原超时和验收条件。
- 执行 `cargo test --locked --offline --test t7_postgres_failover_acceptance -- --ignored --nocapture --test-threads=1`，
  1/1 通过，用时 15.09 秒。首次提升后，独立卷上的新备库从 `standby` 接收 WAL，
  状态为 `streaming`。原主库保持停止。备份后 Keylo 提交新任务，任务及审计通过 WAL
  同步到新备库，先前记录也保留。
- 第二次切换前，原主库和首次提升的库均已停止。代理先指向只读的新备库，数据库拒绝写入。
  Keylo 实际连接使用受限角色，`/readyz` 返回 503 和 `read_only`，`/healthz` 返回 200。
  提升后 `/readyz` 返回 200。原会话和 CSRF 仍可使用，原操作重放返回原结果及一份回执和一条审计。
  新写入成功。
- 第二次提升后，`pg_is_in_recovery=false`，数据库可写。运行角色无超级用户、`BYPASSRLS`
  或复制权限。151 条成功迁移记录与原账本一致。最终有 3 份资料回执、3 条成功审计和
  4 条合成调度任务。已等待确认的样本未丢失。
- 首次停库至 503 为 523ms，503 至 200 为 234ms。第二次停库至 503 为 349ms，
  提升完成后探测开始至 200 为 7ms。以上时间仅来自本机测试。
- 格式、Bash 和 Shell 语法、全目标检查和构建、严格 Clippy、Gitleaks 及 API 规格
  105/105 通过。OpenAPI SHA-256 保持为
  `5669c2b3d42a365c421ee080e83f20dec34bd6b960193eff2cb522905332827c`。

#### 归档回归

独立克隆中使用临时提交 `4174bb6bbe2d388e7cd73be26ef9892f5c493741` 执行
`CARGO_BUILD_JOBS=8 CARGO_NET_OFFLINE=true bash scripts/t7_postgres_failover_acceptance.sh 4174bb6bbe2d388e7cd73be26ef9892f5c493741`。
该提交的源码树与测试提交一致。归档 SHA-256 为
`62a2926e57fd2cd93004ec274b6f69dd0b6ea3c640dad8adba7cd546d31c1ec5`。
脚本核对 10 个文件存在并输出其 SHA-256。格式、检查、严格 Clippy、构建和真实 PostgreSQL 测试 1/1
通过，测试用时 17.90 秒。首次 503 至 200 为 227ms。第二次停库至 503 为 431ms，
提升完成至探测返回 200 为 7ms。

工作区和归档测试的容器、卷、网络、临时克隆、文件与凭据均已清理，已核对测试端口关闭。
本项不证明生产 RTO/RPO。云部署、发布和等待远端 CI 继续暂缓。

### 08.16 PostgreSQL 自动切换本机评估

本机评估完成。单台 macOS ARM64 主机上的隔离 Docker Compose 环境验证了主库停止后的
自动提升、Keylo 写入恢复、旧主库作为备库重新加入，以及 etcd 失去多数节点时的只读保护。
跨主机部署、网络分区和生产恢复目标仍需在目标环境验证。

#### 候选与环境

Keylo main 为 `9c8961fdd578820a5fd6ae87ef2c8096db22e9e4`，Console main 为
`7947d965e3ca92e8a5ee0c10c30e588fe54a02f9`。使用 Rust stable 1.101.0 执行
`cargo build --locked --offline --bin keylo`。二进制 SHA-256 为
`12ea8faf3d3003662249a2a2df61be90bf6a9c8f88b9ec9bc0ef8f788c8cd340`。
数据库为 PostgreSQL 17.12 Debian Linux ARM64。编排使用 Patroni 5.0.0
（psycopg 3.3.11）、三节点 etcd 3.5.21 和 HAProxy 3.2.3。
HAProxy 使用固定回环地址 `127.0.0.1:56479`，Keylo HTTP 端口为 59299。
Keylo 通过稳定的数据库连接地址访问代理。

初始主库为 `pg2`，`pg3` 为流复制同步备库，`pg1` 为流复制异步备库。
Patroni 启用严格同步，要求一台同步备库，设置 `synchronous_commit=on`、
`ttl=20`、`loop_wait=5`、`retry_timeout=5`。数据库启用数据校验和与
`wal_log_hints`，Patroni 配置 `use_pg_rewind=true`。HAProxy 每秒检查 Patroni
`/primary`，连续失败两次后移除节点，成功一次后恢复。测试前修正代理的回环绑定和
Patroni 5 的凭据环境变量名，再执行有效测试。拓扑参考 Patroni 的
[复制模式](https://patroni.github.io/latest/replication_modes.html)、
[REST API](https://patroni.github.io/latest/rest_api.html) 和
[DCS 故障处理](https://patroni.github.io/latest/dcs_failsafe_mode.html)说明。

#### 自动切换与数据核查

- 使用隔离的合成凭据执行原生 `keylo provision-migrate`、`keylo init` 和
  `keylo serve`。启动时不执行迁移。实际运行角色无超级用户、`BYPASSRLS` 或复制权限，
  也无迁移账本写权限。故障前通过 Console HTTP 提交成功，保存 ETag 和请求 UUID。
- 三个 etcd 端点均报告提案成功。停止 `etcd1` 后，`etcd2` 和 `etcd3`
  的 `etcdctl endpoint health` 均通过。执行 `docker compose stop --timeout 0 pg2`，
  主库退出码为 137。Patroni 自动选出 `pg3`，未发出手动提升命令。Keylo PID 保持为 63823。
- 从停止命令开始计时，2.280 秒首次观察到就绪失败，16.566 秒首次检测到恢复，
  16.765 秒确认新主库、HTTP 200 和数据库可写。采样记录 35 次 HTTP 503 和一次传输失败。
  时间仅代表本机此次测试。
- 切换后核对 Keylo 实际运行角色。原会话 Cookie、CSRF、ETag、重放结果及回执和审计标识均保留。
  重放后原操作仍只有一份回执和一条审计。新 PUT 成功，合计两份完成回执和两条成功审计。
  切换前后 151 条有序迁移记录完全一致。已确认的抽样数据未发现丢失。
- 执行 `docker compose start pg2` 后，命令返回 1.393 秒时确认旧主库已从 `pg3`
  接收流复制，处于只读状态，且两份回执均存在。

#### etcd 多数节点丢失与恢复

随后停止第二个 etcd 节点。`etcd3` 无法提交健康检查提案，三个 PostgreSQL 节点均观察为只读。
代理健康检查收敛前，有一次 `SELECT 1` 成功返回。后续探测确认代理拒绝新的
SQL 连接，`psql` 退出码为 2。此项仅检查数据库连接和只读状态，未测试写入请求或应用 HTTP 503。

保持 `etcd1` 停止，启动 `etcd2` 恢复两个投票节点。启动命令返回 1.826 秒后确认仅 `pg3`
可写，另两台为备库。通过代理查询核对两份回执和 151 条迁移记录。
测试结束后已删除隔离 Compose 的卷、网络、容器、自建本地镜像和临时凭据，并核对两个 TCP 端口关闭。
本项未修改 Keylo 运行时代码、OpenAPI、交付配置或依赖。未执行云部署，未等待远端 CI。
生产 RTO/RPO 仍需在目标环境分别验收。
`cargo test --locked --offline --test keylo_console_api_spec --quiet` 通过 105/105。
OpenAPI SHA-256 为 `5669c2b3d42a365c421ee080e83f20dec34bd6b960193eff2cb522905332827c`。

### 08.17 PostgreSQL 主库控制网络中断本机评估

单台 macOS ARM64 主机上的隔离 Docker 环境完成了选择性网络中断评估。实验仅断开
旧主库的控制网络，保留数据网络。该环境用于观察这一种故障，不代表跨主机部署拓扑。
跨主机、目标网络和生产 RTO/RPO 仍须在目标环境验收。

#### 候选与环境

Keylo main 为 `97fe1ef29ddb23275848e2743ad0121d6eadb639`，Console main 为
`7947d965e3ca92e8a5ee0c10c30e588fe54a02f9`。两仓均与各自的 `origin/main` 一致。
使用 Rust stable 1.101.0 在 macOS ARM64 原生执行 `cargo build --locked --offline --bin keylo`。
二进制 SHA-256 为 `12ea8faf3d3003662249a2a2df61be90bf6a9c8f88b9ec9bc0ef8f788c8cd340`。
`cargo test --locked --offline --test keylo_console_api_spec --quiet` 通过 105/105。
OpenAPI SHA-256 为 `5669c2b3d42a365c421ee080e83f20dec34bd6b960193eff2cb522905332827c`。

Docker 使用独立的 Linux ARM64 控制网络和数据网络。HAProxy 只在回环地址
`127.0.0.1:56479` 提供入口，Keylo HTTP 端口为 60214。环境使用 PostgreSQL 17.12、
Patroni 5.0.0、三个 etcd 3.5.21 投票节点和 HAProxy 3.2.3。
Patroni 设置 `failsafe_mode=false`，启用严格同步且要求一台同步备库。
`ttl=20`、`loop_wait=5`、`retry_timeout=5`，PostgreSQL 的 `synchronous_commit=on`。
数据库启用数据校验和与 `wal_log_hints`，Patroni 启用 `use_pg_rewind`。
故障前 `pg2` 为主库，`pg1` 为同步备库，`pg3` 为异步备库。
三个 etcd 节点在故障前和故障期间均通过健康检查。

#### 中断、切换与数据核查

- 使用合成数据执行原生 `keylo provision-migrate`、`keylo init` 和 `keylo serve`。
  服务使用受限登录角色，启动时不执行迁移。故障前通过 Console HTTP 完成一次操作。
- 使用限定到 `pg2` 控制网络的 `docker network disconnect`。`pg2` 容器的进程 ID
  和重启次数未变。从 `pg2` 仍能通过数据网络连接三个数据库节点，但无法连接三个 etcd
  节点。断开后的探测曾观察到三个 Patroni `/primary` 均返回 HTTP 503。
  测试未发出数据库停止或手动提升命令。
- 从隔离请求开始，0.511 秒首次确认隔离，7.716 秒首次未取得旧主库的 SQL 探测结果，
  8.758 秒确认旧主库只读。19.465 秒确认新的 DCS 主节点 `pg1` 可写。
  Keylo 的 `/readyz` 在 8.660 秒首次返回未就绪，在 20.457 秒恢复 HTTP 200。
  Keylo 进程 ID 保持为 19522。期间记录 24 次 HTTP 503，无传输错误。
  新主库原本是同步备库。上述时间仅适用于本次本机测试。
- 共采样 40 轮，其中 39 轮完整，一轮缺少 SQL 结果。相邻采样开始时间的最大间隔为
  1.037 秒。每轮已取得的结果中最多有一个可写节点。采样不能证明整个切换期间始终没有双主。
- `pg2` 仍与控制网络隔离时，直接检查确认只有 `pg1` 的 `/primary` 返回 HTTP 200，
  `pg2` 和 `pg3` 均返回 503。旧 `pg2` 拒绝 `BEGIN READ WRITE`，返回 SQLSTATE
  `0A000` 和 `cannot set transaction read-write mode during recovery`。
- 切换后通过 Console HTTP 使用原会话 Cookie、CSRF 和 ETag。同键重放返回原操作结果，
  未新增回执或审计记录，原标识保持不变。新 PUT 成功。核对故障前后 Keylo 的实际运行角色，
  均无超级用户、`BYPASSRLS`、复制或迁移账本写权限。151 条有序迁移账本记录一致，
  存在两份完成回执和两条成功审计记录。
- 使用 `docker network connect` 恢复旧主库的控制网络。重连命令返回 0.832 秒后，
  探测确认 `pg2` 从 `pg1` 的数据地址接收流复制，处于只读状态，且两份回执均存在。
  三个 etcd 节点均可连接，只有 `pg1` 的 `/primary` 返回 HTTP 200。

测试后已核对专用 Compose 容器、网络、卷、自建测试镜像和私有临时文件均已删除，
两个回环端口均已关闭。未进行云部署，未等待远端 CI。网络操作和 Patroni 行为参考
[Docker 网络断开说明](https://docs.docker.com/reference/cli/docker/network/disconnect/)与
[Patroni DCS 故障处理说明](https://patroni.github.io/latest/dcs_failsafe_mode.html)。

### 08.18 外部 PostgreSQL 证书验证与自动切换本机评估

单台 macOS ARM64 主机上的隔离 Docker 环境完成了 `verify-full` 连接和主库停止后的
自动切换评估。跨主机网络、生产证书策略和生产 RTO/RPO 仍须在目标环境验收。

#### 候选与环境

Keylo 候选为 `90b86a5e7bf13e99e23a2ef1102ae697c98d3ed8`，Console 为
`7947d965e3ca92e8a5ee0c10c30e588fe54a02f9`。使用 Rust stable 1.101.0 在 macOS ARM64
原生执行 `cargo build --locked --offline --bin keylo`。二进制 SHA-256 为
`12ea8faf3d3003662249a2a2df61be90bf6a9c8f88b9ec9bc0ef8f788c8cd340`。
`cargo test --locked --offline --test keylo_console_api_spec --quiet` 通过 105/105。
OpenAPI SHA-256 为 `5669c2b3d42a365c421ee080e83f20dec34bd6b960193eff2cb522905332827c`。

Docker 使用 Linux ARM64 PostgreSQL 17.12 Debian、Patroni 5.0.0、三个健康的
etcd 3.5.21 节点和 HAProxy 3.2.3。HAProxy 在固定 `localhost:56479` 上透传 TCP，
Keylo HTTP 使用回环端口 60983。独立核验使用 OpenSSL 3.5.9。
三个节点各有不同的合成叶证书，DNS SAN 均包含 `localhost` 和该节点内部别名，
没有 IP SAN。测试使用独立的可信 CA 和错误 CA，不修改系统信任库。
凭据和私钥仅保存在临时受限文件中。PostgreSQL 使用 `hostssl`，显式拒绝明文，
本次实验将最低 TLS 版本设为 1.3。生产环境的版本策略须单独确定。

#### 证书与故障验收

- 使用无密码的数据库 URL，查询参数为 `sslmode=verify-full` 和绝对路径 `sslrootcert`。
  工作流程继续使用单独的密码来源。通过固定代理地址执行真实 `provision-migrate`、
  `init` 和 `serve`。运行角色无超级用户、`BYPASSRLS`、复制或迁移账本写权限。
  服务启动时不执行迁移。
- 独立 OpenSSL PostgreSQL STARTTLS 探测在切换前后均通过可信证书及主机名验证，
  并拒绝错误签发者和 IP 主机名不匹配。初始 `pg1` 的叶证书 SHA-256 为
  `c9133a4a4f749f2f9f2649898f93e940bc7e3babc7e1d4ee7c8a14d0fdc40cf9`。
  新主库 `pg3` 的叶证书 SHA-256 为
  `8e1bdca2edffd93f99aa89d8e6f7aed5df67bcbb0d932d257937a422b6c6a7f0`。
- 实际 Keylo `serve` 分别将错误 CA 和主机名不匹配识别为 `UnknownIssuer` 和名称验证失败。
  使用相同凭据和套接字地址，分别修改证书验证参数后，`provision-migrate` 均以退出码 1
  结束。空库未创建用户表或运行角色。通过代理连接初始主库 `pg1` 时，
  `psql sslmode=disable` 和 OpenSSL TLS 1.2 探测均被拒绝。此项检查未在新主库重复执行。
- Patroni 启用严格同步并要求一台同步备库。初始 `pg1` 为主库，`pg3` 为流复制同步备库，
  `pg2` 为流复制异步备库。切换前后核对数据库复制连接使用 `verify-full` 和 TLS 1.3。
  实际 Keylo 连接的 `pg_stat_ssl` 在 `pg1` 为 4/4 加密，在 `pg3` 为 2/2 加密，
  密码套件为 `TLS_AES_256_GCM_SHA384`。
- 执行 `docker compose stop --timeout 0 pg1`，旧主库退出码为 137。Patroni 自动选举
  原同步备库 `pg3`，未执行手动提升。Keylo 进程 ID 保持为 46343。从停止请求开始，
  2.278 秒首次观察到未就绪，18.634 秒首次观察到恢复，18.799 秒确认新主库可写且服务就绪。
  采样记录 45 次 HTTP 503 和一次传输错误。时间仅适用于本机此次测试。
- 真实 Console HTTP 会话的 Cookie、CSRF、ETag 和资料操作重放结果均保留。重放未产生重复
  回执或审计，新 PUT 成功。最终有两份完成回执和两条成功审计。151 条完整、有序的迁移
  记录在切换前后完全一致。启动旧 `pg1` 后，1.430 秒确认其通过 `verify-full` 和 TLS 1.3
  从 `pg3` 的数据地址接收流复制，处于只读状态。两份回执均存在，`pg3` 仍为主库。

测试后已删除本次 Compose 容器、卷、网络、自建镜像、合成证书、私钥和凭据文件，
并核对两个回环端口关闭。未执行在线部署，未等待远端 CI。
外部数据库配置见[部署手册](../operations/DEPLOYMENT.md)。

### 08.19 组织应用权限委派修复

本机已完成真实 PostgreSQL 和后台无头浏览器验收。产品角色权限目录允许的权限与
数据库角色函数的旧名单相差 9 项。真实 PostgreSQL 中，
`GET /organizations/{organization_id}/role-permissions` 可返回
组织应用权限，但使用这些权限创建合法角色时，数据库拒绝写入，接口返回 HTTP 503。

新增 SQLx 迁移 `20261230180000_sync_console_delegable_permissions.sql`，使数据库允许
委派的权限与现有产品目录一致，共 30 项。角色管理的三项权限、未知权限和平台权限仍被拒绝。
迁移不新增授权，不修改 API，也不改变已有角色权限记录。迁移可重复执行。

#### 候选与迁移验证

Keylo 基线为 `c37eeed78f4d8b076b265fa2f53dc6e6c002c0f3`。本轮迁移和测试的候选树为
`9f6bf406816a55176a19572230f108901ae51274`，不含本次计划文档。
配对 Console 为 `7947d965e3ca92e8a5ee0c10c30e588fe54a02f9`。OpenAPI SHA-256 为
`5669c2b3d42a365c421ee080e83f20dec34bd6b960193eff2cb522905332827c`。
Rust stable 1.101.0 的构建二进制 SHA-256 为
`d2e876a7caef0b402e513fa3a17233f9492f08dbdebb540f1897b79de0918d4b`。
`cargo fmt --all -- --check`、`cargo check --workspace --all-targets --locked --offline`、
`cargo clippy --workspace --all-targets --locked --offline -- -D warnings` 和
`cargo build --locked --offline --bin keylo` 均通过。

在 Docker Linux ARM64 PostgreSQL 17.12 隔离环境中，旧程序的 151 条迁移记录和各条
SHA-384 均匹配。候选执行 `keylo migrate` 两次，每次均有 152 条正确记录，原 151 条不变。
数据库函数允许的 30 项与产品目录一致，原有 `role_permissions` 记录不变。
独立执行该 SQL 文件两次也通过。测试仅使用合成数据。

#### 权限与应用验收

- 真实 PostgreSQL 专项 9/9 通过。覆盖组织角色分配、创建、编辑和状态，角色数据约束与
  迁移重跑，应用生命周期、应用目录、应用 OIDC 和受限迁移角色。使用
  `cargo test --locked --offline` 运行 `keylo_console_changes`、
  `keylo_console_owned_role_schema`、`keylo_console_application_lifecycle`、
  `keylo_console_applications`、`keylo_console_application_oidc` 和
  `postgres_migration_scope`，按用例名称使用 `-- --ignored --exact --test-threads=1`。
  `cargo test --locked --offline --test keylo_console_api_spec --quiet` 通过 105/105。
- 通过真实接口创建具有应用读写权限的角色。普通成员先被拒绝，管理员分配角色后，
  成员使用原会话创建和编辑应用。创建请求同键重放返回原结果，回执和审计各一条。
  撤权后，成员读取、编辑、同键重放和读取原回执均返回 403。成员原有角色与已创建的
  应用保留，成功操作的回执和审计未重复。被拒绝的编辑未改变应用，也未写入成功记录。
- 同租户的其他组织和跨租户组织所拥有的角色均不能分配给当前组织成员。
  拒绝后成员角色和版本保持不变。
- 随后由 Cargo 测试生成的 Keylo 二进制 SHA-256 为
  `0017e02dca02c3cfa7728eaf6c73f18ddc255fa563674dec01e4dd89db1ec534`，源码相同。
  Playwright 1.66.1 和 Chromium 161.0.8219.4 的真实同源后台无头浏览器验收 1/1 通过。
  安装返回 201，登录返回 200。创建角色时勾选“查看组织应用”和“管理组织应用”，
  POST 返回 201。重新打开详情时 GET 返回 200，显示两项权限。审计 GET 返回 200，
  有一条对应 `role.create`。SQL 核对两项权限已写入、迁移已成功、运行角色受限。

测试后已核对专用 Keylo 和 Vite 进程及回环端口关闭，独立数据库、角色和临时目录删除。
升级测试库、容器、网络、卷和本机私有目录均已清理，回环端口 `61977` 已关闭。
在线部署、TOTP 和 K11 按现有计划暂缓。本机验收完成后直接提交推送。

### 08.20 常规平台证书续期结果补验

本机使用真实 PostgreSQL、产品路由、续期执行器和 OpenSSL 测试 CA，验证常规续期。
测试初始只有源证书和原订单，没有预建续期订单。源证书为合成元数据，新证书由测试 CA 实际签名。
本轮代码只修改两个测试文件，没有修改产品行为或 API。

#### 候选与测试环境

Keylo 基线为 `e500b48bd4500b50b1036bdec4f93cb154cc451f`。不含计划文档的最终测试树为
`a7576dd668bf0b3a31bf4577b0f05eccadd85288`。配对 Console 为
`7947d965e3ca92e8a5ee0c10c30e588fe54a02f9`。OpenAPI SHA-256 为
`5669c2b3d42a365c421ee080e83f20dec34bd6b960193eff2cb522905332827c`。
环境使用 macOS ARM64、Rust 1.101.0、OpenSSL 4.1.0 和 Docker Linux ARM64 PostgreSQL 17.12。
数据库监听 `127.0.0.1:63925`。测试使用隔离数据库和受限运行角色。
`cargo fmt --all -- --check`、`cargo check --workspace --all-targets --locked --offline`、
`cargo clippy --workspace --all-targets --locked --offline -- -D warnings` 和
`cargo build --locked --offline --bin keylo` 均通过。`git diff --check` 通过。

#### 续期结果与重复处理检查

- `product_console_normal_renewal_uses_ca_result_once` 通过。产品告警的 `renewal_status`
  依次为 `null`、`queued`、`succeeded`。入队后尚无续期订单，现有续期执行器领取任务后自动创建订单。
- 续期执行器在测试进程内运行。CSR 来源与 OpenSSL 测试 CA 分别在独立子进程中运行，通过 Unix socket 通信。
  CA 只签名一次。数据库保留一条续期订单、一条任务、一条签发领取记录、一条新证书记录和一条签发审计。
  原证书仍为 `issued`。
- 签发结果回查成功。证书链、根证书摘要、叶证书摘要、序列号、CSR 和有效期均与签发记录匹配。
  产品证书目录和详情返回匹配的元数据，未返回 CSR、证书正文或内部绑定信息。
- 再次扫描和处理没有产生新任务、订单、签名或审计。平台 HTTP 使用真实路由的进程内请求。
  本次未使用系统浏览器或生产 CA。

#### 最终回归与清理

本机 API 与续期执行器集成验收通过。以下第一条命令共 15/15 通过，四组分别为 4、2、8、1 项。
第二条命令 1/1 通过。真实 PostgreSQL 回归合计 16/16 通过。OpenAPI 规格检查 105/105 通过。
前两条命令需要在子进程环境中设置 `TEST_DATABASE_URL`，连接本机隔离 PostgreSQL。
准备测试的数据库身份须具备创建和清理测试数据库及角色的权限。

```sh
cargo test --locked --offline --test keylo_console_renewal_recovery_pg --test keylo_console_platform_renewal_alerts_pg --test private_ca_renewal_runtime_acceptance --test private_ca_openssl_signer_postgres_acceptance -- --ignored --test-threads=1
cargo test --locked --offline --test keylo_console_platform_accounts platform_certificate_revocation_crl_acceptance -- --ignored --exact --test-threads=1
cargo test --locked --offline --test keylo_console_api_spec --quiet
```

清理时，容器内查询确认隔离数据库和测试角色均为 0。测试容器、卷、网络和私有临时目录已删除。
回环端口 `127.0.0.1:63925` 已关闭。跨主机部署、生产恢复目标、在线验收、TOTP 和 K11 仍按原计划处理。

### 08.21 组织应用摘要刷新权限修复

仅有 `organization.applications.read` 和组织应用 OIDC 权限、没有应用写权限的用户，
可以打开应用摘要抽屉。原刷新操作会请求仅允许应用写权限访问的管理详情接口，因而返回 403。
修复后，摘要使用现有应用目录查询刷新。应用管理员仍可刷新管理详情。
本次不修改产品 API、数据库或角色授权。

#### 候选与专项检查

Keylo 基线为 `29050d631c0edcff8d639b7c454e4d9c77fb8fd1`，配对 Console 基线为
`7947d965e3ca92e8a5ee0c10c30e588fe54a02f9`。OpenAPI SHA-256 为
`5669c2b3d42a365c421ee080e83f20dec34bd6b960193eff2cb522905332827c`，
与 Console CI 固定的规格文件摘要一致。
Console 提交为 `e0153ae36eb56e01a0c35a0374ecdb1f90162543`，已推送至 main。
远端提交一致，工作树干净。
Keylo 本机 PostgreSQL 17.12 的应用目录、生命周期和 OIDC 管理专项 3/3 通过。
独立 OpenAPI 规格检查 105/105 通过。Console 使用 Node 24.22.2、pnpm 12.30.1。
新增模拟测试在原 Console 基线上失败，复现摘要刷新请求错误接口的问题。
真实基线使用无头 Chromium 161.0.8219.4。实际自定义角色仅有应用读和 OIDC 读写权限。
成员点击摘要刷新后，管理详情 GET 返回 403，目录 GET 可返回 200。
Keylo 二进制 SHA-256 为 `d2e876a7caef0b402e513fa3a17233f9492f08dbdebb540f1897b79de0918d4b`。
Console 候选树为 `1f9ae48891f77aedafc4d63f0b78cbd5026d1a3c`，归档 SHA-256 为
`13e2fe6826a5a9e018643dc0fca966ea7c8b68b6114373e1b97a143f1e329c33`。
最终 `pnpm check:static`（类型、lint、格式）、
`pnpm test`（123 个文件，636/636）、`pnpm build` 和无头 Playwright contract 12/12 均通过。
测试用 `KEYLO_OPENAPI_FILE` 配对实际规格。扩大模拟测试用时 20.6 秒。

```sh
KEYLO_E2E_STATIC_PREVIEW=1 PLAYWRIGHT_CHANNEL=chromium pnpm --dir apps/admin exec playwright test -c playwright.keylo.config.ts --project=contract --grep '应用摘要刷新|有应用写权限时刷新|应用 OIDC 配置|application lifecycle|application conflict|uncertain application write|application creation|组织应用目录'
```

#### 真实浏览器验收

隔离环境使用 PostgreSQL 17.12。浏览器访问回环端口 `64889` 上的 Console。同源代理将 API 请求转发至回环端口 `64888` 上的 Keylo。
无头 Chromium 161.0.8219.4 中，委派成员登录并打开应用摘要。管理员修改同一应用名称后，
成员点击刷新。目录 GET `/api/v1/organizations/{organization_id}/applications` 返回 200，
页面显示新名称。刷新时浏览器未请求管理详情。OIDC 向导 GET 返回 200。
管理员刷新管理详情 GET 返回 200，编辑和停用入口可见。
委派成员创建公开客户端 POST 返回 201。该账号重新登录后，配置 GET 返回 200，
类型和 ID 与保存结果一致，响应未包含密钥。本轮未执行 OAuth 授权流程。08.3 记录了该流程的历史验收。

#### 清理与验收范围

Console 暂存内容的 Gitleaks 扫描未发现泄漏。提交钩子的 Vite lint 和格式检查通过。
隔离数据库与角色数量均为 0。临时 Keylo、Console 进程和目录、隔离 PostgreSQL 容器、卷和网络、
临时二进制、归档和工具路径均已清理。回环端口 `64734`、`64888`、`64889`、`4173` 均已关闭。
本轮完成本机验收。本轮未等待 GitHub CI。线上部署和正式发布未执行。
嵌套命令通过任务局部 PATH 使用 pnpm 12.30.1。系统全局 pnpm 仍为 12.18.0。

### 08.22 过期平台证书续期恢复准入修复

产品恢复入口原先允许状态为 `expired` 的证书，也允许状态仍为 `issued` 但当前时间已达到
`not_after` 的证书。真实 PostgreSQL 测试使用匹配的原任务和签发领取记录，复现 GET
返回 200。现有续期执行器检查证书状态和期限，已会拒绝保存以此类证书为源的续期结果。
修复后，GET 和新 POST 对这两种情况均返回 409 `invalid_transition`。
拒绝时保留失败审计和失败回执，不消费 TOTP 证明，不创建恢复任务。已成功请求仍可重放原回执。
证书历史和续期告警仍可读取。Console 只对未过期的失败告警显示恢复操作。
本次不新增迁移，不修改执行器、原路径、权限或 TOTP 要求。

#### 候选与专项检查

Keylo 基线为 `2a3c05b1dc795d84aff7270fbd86761506839cf9`，Console 基线为
`e0153ae36eb56e01a0c35a0374ecdb1f90162543`。OpenAPI `1.16.1` 共 135 个操作，
SHA-256 为 `b9c54345718d117ea93d0ce52e248395b92c8a82ae3ad0deb87eabdb7bd9df05`。
Keylo 代码、规格和测试树为 `937e985c0e7d9898e23859d2e8d7640e2e5b3fb1`。
Keylo 代码提交为 `0145a78c61017ba30076993deba7034adba53d8b`，已推送，远端核对一致。
真实服务候选二进制 SHA-256 为 `39ab8fcdcb6edbb30e1a5a903e07f938be568edc2217a2d3291a73dfc030b21c`。
结构化比较仅发现 `info.version` 和两个续期恢复操作说明变化。
后端真实 PostgreSQL 定向测试 3/3、OpenAPI 检查 105/105 通过。
OpenAPI Node 10/10 通过。旧前端代码的组件测试复现了过期告警显示恢复按钮的问题。
Rust 格式、全目标检查、严格 Clippy 和构建通过。

真实 PostgreSQL 17.12 回归共 16/16 通过。第一条命令的三组分别为 5、2、8 项，
第二条命令 1/1 通过。测试使用本机隔离数据库，需在子进程环境中设置 `TEST_DATABASE_URL`。

```sh
cargo test --locked --offline --test keylo_console_renewal_recovery_pg --test keylo_console_platform_renewal_alerts_pg --test private_ca_renewal_runtime_acceptance -- --ignored --test-threads=1
cargo test --locked --offline --test keylo_console_platform_accounts platform_certificate_revocation_crl_acceptance -- --ignored --exact --test-threads=1
cargo test --locked --offline --test keylo_console_api_spec --quiet
cargo fmt --all -- --check
cargo check --workspace --all-targets --locked --offline
cargo clippy --workspace --all-targets --locked --offline -- -D warnings
cargo build --locked --offline --bin keylo
```

Markdown 链接检查和暂存内容的 Gitleaks 扫描通过。

#### Console 与真实浏览器配对验收

Console 提交为 `819989bb4bc04dc3bad45cb02e8e062010912c26`，已推送，远端 main 核对一致。
提交树为 `d58e685329860767daeeb0fa7a3f6cc68daae493`。CI 固定 Keylo `0145a78c` 和上述
OpenAPI 摘要。真实运行候选树为 `d18b153267d8e89ca5050d483c11422eced148f0`。
生产组件 SHA-256 为 `0be7d8c1aacb247f5c10f0557cd40b0b6552e98371c28bc99f6a0443ff1524de`，
最终提交中的组件与运行候选一致。后续差异仅涉及 CI 固定版本、文档、测试断言和 lint 修正。
运行候选归档 SHA-256 为 `6fa087c82411b6339ca6df400414f34d5900c59533050c486f1f042c1e0e1e01`。

Console 的 `pnpm check:static`、`pnpm test` 和 `pnpm build` 通过。单测 636/636，
无头组件测试 7/7，无头模拟端到端测试 5/5。暂存提交钩子和 Gitleaks 通过。
嵌套命令通过局部 PATH 使用 pnpm 12.30.1。

无头 Chromium 161.0.8219.4 使用真实 Keylo、Console 和隔离 PostgreSQL 17.12。
登录返回 202 后返回 200。旧版过期告警显示恢复按钮，恢复 GET 返回 200。
修复后过期行同时显示“已过期”和“失败”，页面没有恢复按钮，直接 GET 返回 409
`invalid_transition`。未过期证书 GET 返回 200，向导 POST 返回 428。TOTP 验证后 POST
返回 202，回执 GET 返回 200 且状态为 `completed`。平台审计 GET 返回 200，恰有一条记录。
数据库检查确认未过期证书只有一条 `queued` 任务。过期证书的原任务仍为 `failed`，
证书仍为 `issued`，有效期已结束。

#### 清理与验收边界

隔离服务使用 Console 端口 `50470`、Keylo 端口 `50469` 和 PostgreSQL 端口 `50392`。
真实代理私有目录、后台前后端进程、专用数据库和两个角色均已清理。
PostgreSQL 查询确认隔离数据库和额外角色均为 0。Docker 容器、卷、网络和私有目录已删除。
回环端口 `50392`、`50469`、`50470` 和 `4173` 均已关闭。
本轮本机配对验收通过，未等待 GitHub CI，不执行在线部署或正式发布。

### 08.23 Console 后续维护验收

本节清理 Console 未用目录项和内部导出，修正 Knip 命令和测试文档。
变更不改变产品接口或权限。配对测试基线为 Keylo `0649c9efb846a8d02caa08a8e718489afa6c85c0`、
Console `819989bb4bc04dc3bad45cb02e8e062010912c26`。Console CI 固定 Keylo 规格提交
`0145a78c61017ba30076993deba7034adba53d8b`。OpenAPI `1.16.1` 的 SHA-256 为
`b9c54345718d117ea93d0ce52e248395b92c8a82ae3ad0deb87eabdb7bd9df05`。

本机使用 Node 24.22.2、pnpm 12.30.1 和 Knip 6.57.0。基线 Knip 退出码为 1，
报告 42 个未引用的 catalog 项、4 个模块内部 schema 导出和 1 个外部 `java`。
`java` 由 JDK 提供。候选删除 42 个 catalog 项，只移除 4 处 schema 的 `export`，
保留 schema 定义及其使用代码。Knip 配置仅对 `admin` 下使用外部 JDK `java` 的情况生效。
测试文档补充 JDK 21+ 和 Gitleaks 的要求。已有生成物的工作区中，候选 Knip 退出码为 0。
干净归档首次直接运行 Knip 时，因 Paraglide 模块尚未生成而无法解析。候选将仓库
`pnpm knip` 脚本改为先调用已有的 `@likanug-console/admin` 的 `i18n:compile`。

工作区三个 `package.json` 的依赖声明、锁文件和剩余 catalog 版本及供应链配置与基线的
逐字节或结构化比较通过。根 `package.json` 仅调整上述脚本。锁文件 SHA-256 为
`230653cfd840c0ff209da41074b663637eb836cee16c53a342b23f27f6044d65`。
Gitleaks 8.30.1 使用仓库已有忽略清单扫描 125 个历史提交，发现数为 0。
工具通过任务临时 PATH 使用，未安装或修改全局配置。

候选树为 `26df89b9d2e4967282377dff7885016d17b4b50a`。分别将基线提交和候选树通过
`git archive` 解包到新目录，执行 `pnpm install --offline --frozen-lockfile --ignore-scripts`
和 `pnpm build`。按产物路径比较 SHA-256，73/73 个产物字节一致。
干净候选的 `pnpm knip --no-progress` 生成翻译模块后退出 0。`pnpm check:static`、
`pnpm test --maxWorkers=3`（123 个文件，636 项）和 `pnpm test:dev-config`（5/5）通过。
`node --test scripts/ci/select-checks.test.ts scripts/docker/nginx/validate-origin.test.mjs`
通过 9/9。`python3 -B -m unittest discover -s scripts/ci -p 'test_*.py'` 通过 5/5。
Keylo 只读规格测试 105/105 通过，配对 OpenAPI 文件摘要与本节一致。
Gitleaks 8.30.1 通过任务 PATH 执行 `pnpm check:secrets`，暂存内容未发现泄漏。

干净归档的后台无头组件测试通过。
`pnpm --dir apps/admin exec vp test run --config vitest.browser.config.ts --maxWorkers=2`，
33 个文件，164/164，用时 22.29 秒。后台无头端到端测试
`KEYLO_E2E_STATIC_PREVIEW=1 PLAYWRIGHT_CHANNEL=chromium pnpm test:e2e` 221/221 通过，
用时约 4.5 分钟。
本次仅清理维护项，未启动真实 Keylo 或数据库。真实服务和 Spring 行为不在本次验收范围。

Console 提交为 `b53126410715bda2ee6f3e4d112af3e62a794920`，已正常推送到 main。
远端与本地一致，工作区干净，提交树与测试树一致。Vite 提交钩子的 lint、格式检查和
Gitleaks 暂存扫描均通过。任务创建的基线、初次候选和最终候选归档目录及其依赖、
构建与测试输出和临时 pnpm shim 均已删除，后台预览端口 `4173` 已关闭。
测试使用独立预览服务。本机维护范围已验收，未等待 GitHub CI，未执行生产部署。

### 08.24 当前双仓候选四模式安装验收

Keylo 候选为 `00f1b5021be270e1e822757e92934d955792d0c4`，
Console 候选为 `b53126410715bda2ee6f3e4d112af3e62a794920`。两仓开始时均在
`main`，与 `origin/main` 无分叉，工作区干净。使用 `git archive` 冻结源码。
Console 固定的 Keylo 规格提交为 `0145a78c61017ba30076993deba7034adba53d8b`，
与候选运行代码和 OpenAPI 一致。OpenAPI `1.16.1` 的 SHA-256 为
`b9c54345718d117ea93d0ce52e248395b92c8a82ae3ad0deb87eabdb7bd9df05`。
152 个迁移文件的树 SHA-256 为
`fa864b50c63b1cff52b16c7b681bb4fc29ea71a45637622fa478008ea294044b`。
摘要按含 `migrations/` 的相对路径排序，依次计算路径、NUL 和文件 SHA-256 原始字节。
Console 镜像内 73 个静态文件的树 SHA-256 为
`75e3ffefd9e1aa97b93000d90a49543aefbe2baee9351772843cb12965655402`，
使用 `dist/` 下的相对路径和同一计算方式。

本机使用 Docker Engine 29.10.1、Compose 5.8.1、Rust 1.101.0、Node 24.22.2、
pnpm 12.30.1 和 Playwright 1.66.1。两个 linux/arm64 镜像分别使用 Dockerfile 的
`backend` 和 `runner` 目标构建，并标记对应修订。Keylo 镜像清单摘要为
`sha256:ef44be02c57fcc0c8c6051a3b9d067b836294f4d8f51cd44ccf5d4e59152211d`，
Console 镜像清单摘要为
`sha256:5f4519a4bd3447b86aea6b57a26e5701b228caf557450ece7291c367b35b29c2`。
Console 以 `nginx` 用户运行。

`cargo fmt --all -- --check`、
`cargo clippy --locked --offline --workspace --all-targets -- -D warnings`、
`cargo build --locked --offline` 和
`cargo test --locked --offline --test keylo_console_api_spec` 通过，规格测试 105/105。
Console 执行 `pnpm install --offline --frozen-lockfile --ignore-scripts` 和
`pnpm check:static` 通过。首次嵌套调用命中本机 pnpm 12.18.0，版本检查失败。
临时调整任务 PATH 后使用项目指定的 12.30.1 复验通过。

`standalone-admin`、`standalone-iam`、`saas-platform` 和 `standalone-pki` 分别使用
独立的快速 Compose 项目和 PostgreSQL 数据卷。PostgreSQL 镜像为 `postgres:17-alpine`，
实际版本为 17.12。Keylo 与 Console 只在回环地址的动态端口开放，数据库未开放主机端口。
各项目只有 secrets、postgres、migrate、keylo 和 console 服务。
安装前，同源与直连 bootstrap 均返回 `setup_required`，MFA 可用且必须绑定。
两个镜像的健康接口返回 200，Keylo `/readyz` 返回 503。缺少安装凭据或 TOTP 时各返回 400。
每模式执行真实后台无头 Chromium 安装和 MFA 登录用例，各 1/1 通过。
配对 Console 使用 `KEYLO_E2E_REAL=1`、`KEYLO_E2E_MFA_INSTALLATION=1` 和
`PLAYWRIGHT_CHANNEL=chromium`，运行 Playwright `test -c playwright.keylo.config.ts`
及 `--project=real --grep 'real installation and MFA login'`。
包含 TOTP 绑定的安装请求返回 201，密码登录返回 202，新验证码验证返回 200，
随后进入管理概览。重复安装返回 409。

安装后就绪检查和 bootstrap 状态正常。每库有 1 个管理员、1 个平台角色绑定、
1 个 MFA 绑定和 152 条成功迁移。仅 `saas-platform` 创建 1 个客户组织，其他模式为 0。
四个运行角色均无超级用户和 `BYPASSRLS` 权限。`standalone-pki` 另核对数据库属主为迁移角色。
重启 Keylo 和 Console 后，就绪检查返回 200，数据库记录保持一致。四个项目的容器、卷和网络已清理，
重新枚举确认无残留。

`CARGO_NET_OFFLINE=true bash scripts/t7_cross_cluster_restore_acceptance.sh` 退出码为 0。
独立 Docker PostgreSQL 17.12 源集群和目标集群使用回环端口 `55909` 和 `55910`。
脚本确认两个集群不同，`seed`、`after_snapshot` 和 `verify` 阶段各 1/1 通过。
通过 `pg_dump` 和 `pg_restore` 恢复到目标集群后，迁移账本一致，重跑迁移成功。
快照前的角色分配和记录保留，快照后创建的账号和审计记录未进入目标库。
重建受限 RLS 角色后，跨租户访问被拒绝。真实 Keylo SaaS 进程连接目标库，
使用已有合成账号登录并核对应用与审计操作。脚本清理独立资源后，按项目标签枚举的
容器、卷和网络均为空。此项未验证 TOTP 恢复或生产恢复指标。
本轮构建的两个镜像及其标签、隔离归档、运行器、镜像 tar、依赖和临时 PATH 已删除。
复查 10 个回环端口均已关闭，原有 Docker 服务仍在运行。

本次沿用现有 TOTP 策略和实现。部署时可在首次安装前设置
`MFA_REQUIRE_FOR_ADMINS=true`。未等待 GitHub CI，未执行在线部署、DNS 调整或发布。
完整 T7、跨主机部署、目标网络、生产恢复目标及手机真机扫码仍待验证。

### 08.25 当前候选部署包本机预演

Keylo 候选为 `6813054816bebcaeeeecccad0d2b9782552036b2`，
Console 候选为 `b53126410715bda2ee6f3e4d112af3e62a794920`。两仓 `main` 与
`origin/main` 均无分叉，使用 `git archive` 冻结源码。Console 固定的 Keylo 规格来源为
`0145a78c61017ba30076993deba7034adba53d8b`。此后 Keylo 仅修改计划文档。
OpenAPI `1.16.1` 的 SHA-256 为
`b9c54345718d117ea93d0ce52e248395b92c8a82ae3ad0deb87eabdb7bd9df05`。

本机使用 Docker Engine 29.10.1、Compose 5.8.1 和 Rust 1.101.0。Console 使用
Node 24.22.2、pnpm 12.30.1 和 Playwright 1.66.1。冻结目录中执行
`pnpm install --offline --frozen-lockfile --ignore-scripts` 和
`KEYLO_BUILD_LICENSES=1 pnpm build` 通过。使用仓库的 `release_image.py pack`
按 `--directory` 和 `--output` 参数整理产物，随后执行 `package` 检查通过。
首次误用 `--dist` 参数时命令退出 2，改用脚本已有参数后通过。
73 个静态文件的树 SHA-256 为
`75e3ffefd9e1aa97b93000d90a49543aefbe2baee9351772843cb12965655402`，
与 08.24 一致。依赖许可文件 SHA-256 为
`49068acf83a7453010edbfcef7470a1029b73c1af627572d78c0ccb2454f8c59`。
Keylo 的 64 项 Python 检查、Console 的 5 项发布检查和 7 项 Node 检查通过。

Keylo 原版 `backend` 目标的 AMD64 构建在 QEMU 执行 `rustc --version` 时发生
SIGSEGV，应用编译尚未开始。ARM64 原版 `backend` 构建通过，运行清单摘要为
`sha256:b6e17f28004fc9c273203aba9554a91a8106c5263f6bf364045da93149b7f40b`。
`verify_package_mode.py` 验证并导出的静态 ELF SHA-256 为
`43cc26fd80713f8885d245416397d0c36d1a57b30f7fc78d88ba0229d7ff8901`。

AMD64 运行预演使用隔离的 macOS ARM64 Rust 1.101.0 工具链副本、经官方 SHA-256
核对的 `x86_64-unknown-linux-musl` 标准库和 Zig 0.17.1。
`cargo build --locked --offline --release --bin keylo --target x86_64-unknown-linux-musl`
通过。Zig 报告忽略已弃用的链接优化设置。按原 scratch 运行配置组装镜像后，
`verify_package_mode.py` 通过。ELF64 x86_64 无 `PT_INTERP` 和 `DT_NEEDED`。
导出文件与构建产物的 SHA-256 均为
`f4b31b81fd113b8298c3c6c7ba0e9d3806994d737173e624f2bec5b2211b6a4f`。
容器版本输出为 `keylo 3.0.0`。镜像索引摘要为
`sha256:e41c18c647823e9f368a4781fac4d58cfe0cbe75cd134c021a6ee2b8915d153e`，
运行清单摘要为 `sha256:007fa2de7aca893bebb8807e42f91299e816547955422dc7a2b2a65240f6db37`。
这项交叉构建提供本机 AMD64 运行证据。原版 AMD64 发布构建仍须在可执行该工具链的环境验证。

两种 Keylo 镜像分别执行 `scripts/check_production_compose.py --image`，均退出 0。
测试覆盖模板、首装就绪、JWT 签名密钥轮换与中断恢复、重启后 TOTP 和恢复码、
迁移与运行角色、两实例共享 OAuth 消费和登录限流、OAuth 授权与回调接口，以及 PostgreSQL 停库恢复。
测试使用临时 Python 环境中的 cryptography 51.0.1。

Console 的 AMD64 和 ARM64 镜像均使用 `release` 目标构建。运行清单摘要分别为
`sha256:ffeb5640bceead43211cc6c6ef5b14551cfa45c4be9b3016cedbfeead1e9ef83` 和
`sha256:a386420bbbfeaea44db60a37b048adb8c7f6fd06ed815af3c5feae354808755d`。
分别用临时私有标签执行 `docker save`、压缩和 SHA-256 校验。移除该标签后执行
`docker load`，核对镜像 ID、架构、修订、版本和 `nginx` 用户。底层镜像层可能由本机复用。
运行时检查非 root 用户、三种许可文本、页面深链、静态资源缓存和缺失资源 404、
安全响应头及无上游配置的 API 404。两种 Console 均通过同源 bootstrap、SaaS 首装和
真实无头浏览器 TOTP 登录。两种架构的本地归档 SHA-256 分别为
`56d17d353877ef8bf00e8d5539a77b1e1a81e0f8bca5917f07e1bc6ac8a66f00` 和
`f85c096886efdf6da6d6d6235e725095c1529f629d4afaf6f0942bd864be6862`。
各架构使用 PostgreSQL 17.12，完成 152 条迁移。Playwright 以
`KEYLO_E2E_REAL=1`、`KEYLO_E2E_MFA_INSTALLATION=1` 和 `PLAYWRIGHT_CHANNEL=chromium`
运行 `playwright test -c playwright.keylo.config.ts --project=real --grep 'real installation and MFA login'`，
每架构 1/1 通过。ARM64 首轮 HTTP 检查失败，原运行器未记录具体路径和状态码。
运行器增加等待同源 bootstrap 返回 200 后复验通过，原有断言保持不变。

已公开的 Keylo `v3.0.0` 指向 `17b2c82a3b6d65f85374f020ed32e21a8c5bf6bd`，
实际下载六项附件，五个文件的 SHA-256 校验和 `release_artifact_gate.py verify` 通过。
Console `v1.0.0` 指向 `b50b3b53d8c99cb2974e036a6c9650af8d1174cc`，下载四项附件，
三个文件的 SHA-256 校验通过。两个归档的架构描述符、版本、修订和镜像名称与元数据一致。
Keylo 和 Console 的 GHCR 正式标签摘要分别为
`sha256:bca4337d94b58c227b04583df1b381b43514e649767324c0296663432fcb42d4` 和
`sha256:b28629a6585c42634673a1c6b7cbdf4edb51c818ac2641923edaff3509f9d88a`。
Cosign 3.1.7 按各自 Release 工作流的标签身份和 GitHub OIDC 签发方验签通过。
历史发行附件仅核对下载字节和元数据，未启动或导入其归档。

本轮使用 macOS ARM64 上的 Docker。AMD64 运行使用仿真，ARM64 使用本机架构。
本轮容器、卷、网络及测试私有标签经枚举均无残留。四个候选镜像和标签、临时目录、
归档、工具环境及下载的历史附件均已删除。13 个已观测的回环端口已关闭，原有 Docker 服务仍在运行。
未创建新标签或发布版本，未执行在线部署和 DNS 调整。完整 T7、跨主机部署、目标网络及
生产恢复目标仍待验证。

### 08.26 双实例 Console 首装验收

本轮基线 Keylo 为 `4d3d794913cad81ba7edb95314e38e0f20821125`，
Console 为 `b53126410715bda2ee6f3e4d112af3e62a794920`。两仓 `main` 与
`origin/main` 均无分叉。验收代码候选树为 `f49364d21acdd1f8818be00b5b66550dc524658a`，
仅新增 `tests/keylo_console_installation_cluster.rs`，并在
`scripts/t7_dual_process_acceptance.sh` 接入该测试。产品代码、API 和 Console 均未修改。

两个真实 Keylo 进程连接同一隔离 PostgreSQL，使用受限运行角色和相同的 JWT、MFA 配置。
两个独立 HTTP 客户端提交不同合成用户名的有效安装请求。测试先持有安装锁，
确认两个数据库连接均在等待同一事务级锁后释放。两个请求分别返回 201 和 409，
两实例的 bootstrap 均显示安装完成。数据库中只有 1 条获胜用户、平台管理员绑定、
已启用的 TOTP、安装审计和完成标记。

获胜账号在另一实例提交密码后返回 202。绑定时使用的验证码返回 401，
新的验证码返回 200，并取得预期的平台权限。测试通过真实 HTTP 验证该流程，
本次未执行浏览器界面检查。沿用现有 TOTP 策略。

本机使用 Rust 1.101.0、Docker Engine 29.10.1、Compose 5.8.1。
`CARGO_NET_OFFLINE=true bash scripts/t7_dual_process_acceptance.sh` 退出 0。
隔离 PostgreSQL 17.12 使用回环端口 `57636`。原双实例调度幂等和租户隔离用例
1/1 通过，用时 6.60 秒。新增 `concurrent_console_installation_across_real_instances`
1/1 通过，用时 4.72 秒。
相同候选在新的 PostgreSQL 17.12 回环端口 `57741` 复验脚本，退出 0。
原用例和新增用例各 1/1 通过，分别用时 7.62 秒和 3.24 秒。
复查容器、卷和网络均无残留，端口已关闭。

基线的 Console 安装、单实例平台安装与 TOTP、旧超级管理员并发启动专项各 1/1 通过。
独立 PostgreSQL 17.12 使用回环端口 `57556`。测试结束后，临时数据库、角色、进程、
容器、卷和网络均已清理，已观测的 PostgreSQL 回环端口均已关闭。

`cargo fmt --all -- --check`、`cargo check --locked --offline --workspace --all-targets`、
`cargo clippy --locked --offline --workspace --all-targets -- -D warnings`、
`cargo build --locked --offline` 和
`cargo test --locked --offline --test keylo_console_api_spec --quiet` 通过。
规格检查 105/105 通过，`bash -n scripts/t7_dual_process_acceptance.sh` 通过。
本次未等待 GitHub CI，未执行在线部署。跨主机和完整 T7 验收仍待完成。

### 08.27 双实例默认客户端初始化与机器撤销验收

本轮基线 Keylo 为 `539ea2d26480d2981eea68511dcb8ebdae259d4f`，
Console 为 `b53126410715bda2ee6f3e4d112af3e62a794920`。两仓 `main` 与
`origin/main` 均无分叉。最终代码候选树为 `1e3d84049f30a727e2ce5fc45f07839b0734e1be`。
本轮未修改 Console、OpenAPI 或数据库迁移。

基线执行 `CARGO_NET_OFFLINE=true bash scripts/machine_revocation_outbox_acceptance.sh`，
在独立 PostgreSQL 17.12 回环端口 `57849` 上退出 101。4 项通过 3 项。
两个启用迁移的 Keylo 进程同时启动时，一方因 `principals_pkey` 冲突退出。
默认 Web 客户端先提交，随后单独写入对应主体。两个进程首次写入同一主体时发生冲突。

修复将每个默认客户端与对应主体的写入放入同一事务。相同客户端的更新行锁使并发写入
按顺序执行。主体继续按 `(principal_type, ref_id)` 更新。`src/db/client_seed.rs`
集中管理原有客户端初始化函数，`db` 模块继续导出这些函数。
`tests/default_client_seed_concurrency.rs` 先持有主体表锁，再启动两个初始化请求。
测试确认两个写入均被阻塞，并从独立连接核对客户端尚未提交。旧实现复现客户端提前可见，
回归测试退出 101。新测试已接入 `scripts/machine_revocation_outbox_acceptance.sh`。

`T7_CARGO_TARGET_DIR="$PWD/target" CARGO_NET_OFFLINE=true bash scripts/t7_tls_client_acceptance.sh`
在独立 PostgreSQL 17.12 回环端口 `57850` 上退出 0，跨语言用例 1/1 通过，用时 7.63 秒。
Rust、Go 和 Java 客户端分别验证可信服务器 HTTPS、拒绝不可信 CA、拒绝错误主机名、
注册客户端证书的双向 TLS 成功、缺少客户端证书被拒绝、以及不可信客户端证书被拒绝。
脚本的格式、全目标检查、严格 Clippy 和构建通过。
环境为 macOS 27.2.1 ARM64、Rust 1.101.0、Go 1.27.5、Java 和 Javac 25.0.5.0.3、
OpenSSL 4.1.0、Docker 29.10.1 和 Compose 5.8.1。[Go 稳定版页面](https://go.dev/dl/)
与本机版本均已核对。两项测试的容器、卷和网络均已清理，回环端口已关闭。

`cargo test --locked --offline --lib --test keylo_console_api_spec --quiet` 的库测试
500/500 通过，5 项按默认设置忽略。规格测试 105/105 通过。
`CARGO_NET_OFFLINE=true bash scripts/t7_dual_process_acceptance.sh` 在隔离 PostgreSQL
17.12 回环端口 `58686` 上退出 0，原双实例和 Console 首装 MFA 用例各 1/1 通过。
64 项 Python 检查和脚本语法检查通过。

最终候选在独立 PostgreSQL 17.12 回环端口 `58890` 上执行
`CARGO_NET_OFFLINE=true bash scripts/machine_revocation_outbox_acceptance.sh`，退出 0。
新增并发用例 1/1 通过，用时 1.57 秒。原机器撤销用例 4/4 通过，用时 7.09 秒。
测试确认发布恢复后两实例关闭已撤销身份的连接，其他连接继续工作。确认写入失败时事务回滚，
独立消费者可以重放，迟提交事件按可见顺序发布。
测试进程改用临时生成的共享 JWT 密钥和独立工作目录，清空继承环境后设置所需变量。

同一候选在独立 PostgreSQL 17.12 回环端口 `58643` 上复验跨语言 TLS 脚本，退出 0。
用例 1/1 通过，用时 7.27 秒。格式、全目标检查、严格 Clippy 和构建通过。
机器撤销和 TLS 专项使用启用迁移的测试身份。生产 Compose 使用单独的受限运行角色验收。

从 `fdb5ab81e23a97b38b180f37bc33e5328bd7a259` 的冻结源码构建 ARM64 `backend` 镜像。
该树与最终代码树的生产输入一致。镜像索引 SHA-256 为
`944f0e4174750260ec0f4f7d9034b812c928980ea6fae1f04c5ed36e8ecf1191`，
运行清单 SHA-256 为 `99d6583756fb36b50b1eeba6e5ec242357f1765c46081b92de6bba6ae247ef16`。
`verify_package_mode.py` 验证通过。导出的静态 ARM64 ELF SHA-256 为
`515139f4c98182e4e469f874d2be19b806081bc69acadc2adf423270ca8cd080`。

使用临时 Python 环境中的 cryptography 51.0.1。`CANDIDATE_IMAGE` 指向上段记录摘要的 ARM64 候选镜像。
执行 `python -B scripts/check_production_compose.py --image "$CANDIDATE_IMAGE"`，
退出 0。验收覆盖迁移角色和受限运行角色、初始化和就绪检查、JWT 轮换和中断回退、
重启后的 MFA 与恢复码、两个真实进程共享 OAuth 消费和登录限流，以及数据库停机恢复。

复查各测试项目的容器、卷和网络均无残留。7 个已观测的回环端口均已关闭。
候选镜像、临时归档、Python 环境和导出二进制已删除，原有服务仍在运行。
本轮未等待 GitHub CI，未执行部署或发布。真实跨主机、生产恢复和完整 T7 验收仍待完成。

### 08.28 本机签发中断与结果恢复验收

Keylo 基线为 `7d98a29e972f3aba7438839972c887c23fecabf2`，树为
`9b87c39641c76ce4e4e1f69d96a4e0c94cf05050`。Console 为
`b53126410715bda2ee6f3e4d112af3e62a794920`。两仓工作区起始干净，
`main` 与 `origin/main` 均无分叉。本轮依据 T7 矩阵第 3.2 节和证书生命周期的现有入口验收。

本机使用 ARM64、Rust 1.101.0、OpenSSL 4.1.0、Docker Engine 29.10.1、
Compose 5.8.1 和 PostgreSQL 17.12。数据库使用 `postgres:17-alpine`，
Compose 模板为 `tests/fixtures/acme/state-compose.yaml`。测试使用合成资料和独立测试 CA。

`CARGO_NET_OFFLINE=true bash scripts/private_acme_signer_call_state_acceptance.sh`
在回环端口 `59522` 上退出 0，用例 1/1 通过，用时 2.00 秒。测试确认签发请求尚未发送时
允许重试，已发送但结果未知时不再次签发。错误绑定和范围请求被拒绝。

`CARGO_NET_OFFLINE=true bash scripts/private_acme_signer_result_recovery_acceptance.sh`
在回环端口 `59523` 上退出 0，用例 1/1 通过，用时 2.16 秒。真实测试 signer 重启后，
按原准入记录和策略只读查询结果。响应丢失时保留未知状态，错误绑定和范围被拒绝。

在隔离 PostgreSQL 回环端口 `59521` 上执行
`cargo test --locked --offline --test private_ca_renewal_runtime_acceptance --test private_ca_renewal_worker_signer_acceptance --test private_ca_signer_failure_db_acceptance -- --ignored --test-threads=1`，
退出 0。三个目标分别通过 8/8、5/5 和 2/2，用时 41.79、4.12 和 1.73 秒。
同一目标默认运行的非忽略用例 3/3 通过，15 项忽略用例已在前述专项中执行。

续期进程先观察签发服务不可用，再启动延迟的 signer。首次响应超时后，
进程从原请求读取结果。数据库仅有一条签名调用记录和一个签发记录，测试 CA 只签名一次。
测试还覆盖 CSR 变化、签发中源证书撤销或过期、相同根下签发 CA 不匹配、越权查询和操作，
以及任务范围。缺少 Unix signer socket 时保留待处理订单并重试。错误根或范围被拒绝，
制品不匹配按永久失败处理。签发数据库测试确认审计写入失败会回滚，
丢失提交确认时报告未知。重复提交同一请求仍返回同一证书，审计只写入一次。

`cargo test --locked --offline --test private_ca_signer_service --test private_ca_signer_client --test private_ca_signer_ipc --test private_ca_renewal_issuer --quiet`
通过 34 项。加上三个数据库目标的默认用例 3 项，共 37 项无需 PostgreSQL 的检查通过。
17 项 PostgreSQL 专项均通过。三个 Compose 项目的容器、卷和网络已按项目标签核对为空，
回环端口 `59521`、`59522` 和 `59523` 已关闭。

本轮未修改产品代码、迁移或 Console，未等待 GitHub CI。生产 CA、KMS、HSM、外部签发、
跨主机和真实目标部署仍按既有计划暂缓验收。

### 08.29 Console 撤销至 CRL 验收

Keylo 基线为 `13dc512216bed37b7e914aa8f4e770b55ddefb19`，Console 为
`b53126410715bda2ee6f3e4d112af3e62a794920`。OpenAPI `1.16.1` 的 SHA-256 为
`b9c54345718d117ea93d0ce52e248395b92c8a82ae3ad0deb87eabdb7bd9df05`，
与 Console 固定的规格摘要一致。

`cargo test --locked --offline --test keylo_console_installation --test keylo_console_installation_cluster --test keylo_console_installation_platform -- --ignored --test-threads=1`
通过 3/3。真实 Keylo 原生二进制连接隔离 Docker PostgreSQL 17.12 的受限角色。
Vite 同源代理和后台 Chromium 执行 Console 的 `real installation and MFA login`，
1/1 通过，用时 16.8 秒。首装保护结果见 08.1.5。

`cargo test --locked --offline --test keylo_console_platform_accounts --test private_ca_crl_http_acceptance --test private_ca_crl_openssl_worker_acceptance --test private_ca_crl_publication --test private_ca_crl_worker_process_acceptance -- --ignored --test-threads=1`
仓库已有测试 19/19 通过。下方浏览器联调另用临时快照，将 Axum 产品路由和 CRL 路由
分别绑定到回环 HTTP 端口。联调在测试进程内运行，未启动独立 Keylo 服务进程。
测试使用隔离 PostgreSQL 的受限角色、Vite 同源代理、真实 CRL 调度、Unix signer 和 OpenSSL。

原 Playwright 用例 `real platform certificate revocation requires TOTP and records audit`
在后台 Chromium 运行。两个签发者各签发一张序列号相同的合成叶证书，两张证书起初均通过验证。
撤销其中一张证书前须完成二次验证。撤销后核对 Console 状态、操作回执、平台审计和
系统审计关联的证书 ID 与操作 ID。系统审计不含租户 ID。
签发者 A 的旧 CRL 返回 503，重新发布后返回 200。OpenSSL 拒绝已撤销证书。
签发者 B 的 CRL 字节保持一致，其证书继续通过验证。

临时测试执行 `cargo test --locked --offline --test keylo_console_platform_accounts real_browser_revocation_publishes_verified_crl -- --ignored --exact --test-threads=1 --nocapture`，
1/1 通过，用时 71.75 秒。测试文件仅存在于临时快照。
首次运行的 PATH 选中 LibreSSL 3.3.6，CSR 阶段返回 `private_ca_csr_key_unsupported`。
同一诊断二进制在 LibreSSL 下失败，在 Homebrew OpenSSL 4.1.0 下通过。
显式选择 OpenSSL 后完整流程通过，原断言保持不变。

Console `pnpm check:static` 和 `pnpm build` 通过。隔离数据库容器、卷和网络已清理。
本轮未等待 GitHub CI，未执行云部署或发布。生产部署和 TOTP 优化继续暂缓。

### 08.30 私有 CA 跨集群恢复与 CRL 验收

Keylo 基线为 `468329ddabf62206753f3e9da543fb8734bf8934`，Console 为
`b53126410715bda2ee6f3e4d112af3e62a794920`。两仓与远端同步。
最终候选树 `35e47ecfada34098e2fce4a757e391c743562666` 仅修改四个脚本和测试文件。
范围对应 [T7 故障与恢复矩阵](../acceptance/07-t7-product-acceptance-matrix.md#32-故障与恢复矩阵)和
[私有 CA 快照恢复演练](../acceptance/07-t7-product-acceptance-matrix.md#737-私有-ca-快照恢复演练)。

`PATH=/opt/homebrew/bin:$PATH CARGO_NET_OFFLINE=true bash scripts/t7_cross_cluster_restore_acceptance.sh`
通过。两个独立 Docker PostgreSQL 17.12 集群使用回环端口 `62097` 和 `62098`，
镜像为 `postgres:17-alpine`。脚本确认两个集群的 system identifier 不同，使用
`pg_dump --no-owner --no-acl` 和 `pg_restore --exit-on-error --no-owner --no-acl` 恢复。
`seed`、`after_snapshot` 和 `verify` 各 1/1 通过，用时 1.10、0.09 和 2.53 秒。
原有 IAM、RLS、登录和应用写入检查均通过。

两个签发者各签发序列号相同的合成叶证书。A 的证书在备份前撤销，B 的证书在备份后
仅在源库撤销。目标库核对签发记录、DER SHA-256、证书订单、签发者绑定和原撤销 ID。
实际 Keylo 二进制以独立受限运行角色启动。测试确认该角色不拥有数据库，也无超级用户和
`BYPASSRLS` 权限。通过 HTTP 读取恢复的两份 CRL，摘要一致。OpenSSL 拒绝 A 的证书，
B 的证书仍通过验证。
目标库随后撤销 B 的证书。旧 CRL 返回 503，调度和真实 Unix 签名套接字发布后返回 200。
OpenSSL 拒绝 B 的证书，A 的 CRL 字节保持一致。目标撤销使用现有数据库业务函数，
CRL 下载通过真实 Keylo HTTP 完成。此项未运行浏览器。

首次候选在 `after_snapshot` 使用整域快照函数，合法的不同签发者同序列证书触发
`private_ca_crl_snapshot_duplicate_serial`。改用签发者快照后复验通过，保留两次撤销及其他断言。

`cargo fmt --all -- --check`、`cargo check --workspace --all-targets --locked --offline`、
`cargo clippy --workspace --all-targets --locked --offline -- -D warnings`、
`cargo build --locked --offline` 和脚本语法检查通过。
`cargo test --locked --offline --test private_ca_backup_restore_acceptance --test private_ca_crl_http_acceptance --test private_ca_crl_publication --test private_ca_crl_openssl_worker_acceptance --test private_ca_crl_worker_process_acceptance -- --ignored --test-threads=1`
数据库专项 6/6 通过。`cargo test --locked --offline --test private_ca_crl_worker_process_acceptance -- --test-threads=1`
另有 socket 目录清理用例 1/1 通过。独立数据库使用回环端口 `62000`。

本机使用 macOS ARM64、Rust 1.101.0、OpenSSL 4.1.0、Docker Engine 29.10.1 和 Compose 5.8.1。
验收项目的容器、卷和网络已清理，数据库端口已关闭。结果覆盖同机隔离环境的快照时间点。
生产跨主机、恢复点之后撤销记录的补录与核验、生产签名密钥和 RTO/RPO 仍待验收。
本轮未等待 GitHub CI，未部署或发布。

### 08.31 私有 CA 的 PostgreSQL 时间点恢复验收

Keylo 基线为 `5666e5ae99f9a29c3d9e7cc6cf544f184950281e`，Console 为
`b53126410715bda2ee6f3e4d112af3e62a794920`。两仓与远端同步。
候选树 `0912984952e601e0c669d222b4c8667d9813b565` 修改七个脚本、夹具和测试文件。
验收范围见 [T7 故障与恢复矩阵](../acceptance/07-t7-product-acceptance-matrix.md#32-故障与恢复矩阵)和
[私有 CA 快照恢复演练](../acceptance/07-t7-product-acceptance-matrix.md#737-私有-ca-快照恢复演练)。

`PATH=/opt/homebrew/bin:$PATH CARGO_NET_OFFLINE=true bash scripts/t7_private_ca_pitr_acceptance.sh`
退出 0。Docker `postgres:17-alpine` 实际版本为 17.12，源和目标分别使用回环端口
`62892`、`62893`。脚本用 `pg_basebackup --wal-method=stream --checkpoint=fast` 做物理备份，
用 `pg_verifybackup` 检查，再用 `pg_create_restore_point` 创建恢复点。WAL 归档覆盖恢复点
和晚于该点的标记。脚本停止源库，从独立数据卷和只读 WAL 归档恢复并提升目标，再重启目标。
源库保持停止。目标保留 system identifier，切换时间线，已退出恢复状态。恢复点之后的标记表不存在。
`seed`、`after_snapshot`、`verify_pitr` 各 1/1 通过，用时 1.08、0.09 和 1.39 秒。
恢复步骤参见 [PostgreSQL 17 时间点恢复文档](https://www.postgresql.org/docs/17/continuous-archiving.html)。

签发者 A 和 B 各签发一张序列号相同的合成叶证书。A 的证书在备份前撤销，A 随后发布 CRL。
B 的证书在备份后、恢复点前撤销，B 尚未更新 CRL。目标保留两条原撤销记录的 ID、签发者绑定和 DER 摘要。
真实 Keylo 使用受限角色通过 HTTP 读取 A 的原 CRL，B 的旧 CRL 返回 503。
调度和 Unix 签名套接字发布 B 的新 CRL 后返回 200。OpenSSL 拒绝 B 的证书，
A 的 CRL 字节保持一致。目标无需重新撤销 B。

`CARGO_NET_OFFLINE=true bash scripts/t7_cross_cluster_restore_acceptance.sh` 的三个阶段仍通过 3/3。
Rust 格式、全目标检查、严格 Clippy、构建、`bash -n`、两项 `sh -n` 和 Compose 配置检查均通过。
私有 CA 备份恢复与 CRL 数据库专项使用 08.30 中相同的命令，在独立 PostgreSQL 回环端口
`62958` 上通过 6/6。
另行执行 `cargo test --locked --offline --test private_ca_crl_worker_process_acceptance -- --test-threads=1`，
socket 目录清理用例 1/1 通过。

首次与时间点恢复并行运行旧回归时，worker 并发用例有一次断言失败。原用例未输出进程退出详情，
原因尚未确认。停止并行后原专项完整通过。
本机使用 macOS ARM64、Rust 1.101.0、Docker Engine 29.10.1、Compose 5.8.1 和 OpenSSL 4.1.0。
本轮隔离验收项目的容器、卷和网络已清理，数据库端口已关闭。结果限于同机合成数据。
生产跨主机、归档介质、密钥和 RPO/RTO 仍待验收。未等待 GitHub CI，未部署或发布。

### 08.32 CRL 工作进程并发验收修复

Keylo 基线为 `4e61e153a8259ec727aa26565f09814009c4054d`，Console 为
`b53126410715bda2ee6f3e4d112af3e62a794920`。两仓与远端无分叉。
候选树 `4ce6abc7dec05b79f1d3b5c7be753d295081c1d8` 仅修改
`tests/support/private_ca_crl_worker_process_competition.rs`。

本机使用 macOS ARM64、Rust 1.101.0、Docker 29.10.1、Compose 5.8.1、OpenSSL 4.1.0。
Docker `postgres:17-alpine` 实际版本为 17.12。基线串行执行
`cargo test --locked --offline --test private_ca_crl_worker_process_acceptance -- --ignored --test-threads=1`，
在回环端口 `63357` 上通过 2/2。

旧逻辑的临时副本在第一进程持有任务并发出签名请求时锁住 `_sqlx_migrations`。
测试通过独立 `application_name` 和 `pg_locks` 确认第二进程等待未获的 `AccessShareLock`。
原流程发送 SIGINT 后，第一进程退出 0，第二进程在迁移查询仍被阻塞时以信号 2 结束。
干净退出断言失败，用例退出 101。该次使用回环端口 `63541`，用时 7.74 秒。
这次复现证明了提前退出路径。08.31 偶发失败缺少进程退出详情，尚无法确认原因相同。

新测试移除固定 300 毫秒等待和签名响应的固定 2 秒延迟。第二进程使用独立连接名。
测试查询本库 [PostgreSQL 17 `pg_stat_activity`](https://www.postgresql.org/docs/17/monitoring-stats.html#MONITORING-PG-STAT-ACTIVITY-VIEW)，
确认该连接的任务领取事务已提交且连接空闲，并核对第一进程仍持有未过期的领取记录。
有超时的同步信号随后释放签名响应。Tokio 的 `block_in_place` 处理同步等待。
测试继续核对两个进程正常退出、未监听 HTTP、仅领取和签名一次，以及完成审计。
失败时补充退出状态和脱敏类别。初次同步实现未通过第一进程持有任务的断言，调整后通过。

第二个临时副本继续锁住迁移表，确认第二进程等待后延迟 2.5 秒释放。修正用例在回环端口
`64062` 上通过 1/1，用时 8.11 秒。控制用例使用
`cargo test --locked --offline --test private_ca_crl_worker_process_acceptance private_ca_crl_worker_process_is_opt_in_and_recovers_expired_work -- --ignored --exact --test-threads=1 --nocapture`。

最终执行 `cargo test --locked --offline --test private_ca_crl_worker_process_acceptance --test private_ca_crl_http_acceptance --test private_ca_crl_publication --test private_ca_crl_openssl_worker_acceptance -- --ignored --test-threads=1`，
在端口 `63876` 上通过 5/5。非忽略的 socket 目录清理用例另通过 1/1。
工作进程专项与 `CARGO_NET_OFFLINE=true bash scripts/t7_private_ca_pitr_acceptance.sh` 并行时，
分别通过 2/2 和 3/3，端口为 `63976` 和 `63977`、`63978`。

`cargo fmt --all -- --check`、`cargo check --workspace --all-targets --locked --offline`、
`cargo clippy --workspace --all-targets --locked --offline -- -D warnings`、
`cargo build --locked --offline` 和差异检查通过。本机测试资源已清理。
本轮未等待远端 CI，未执行云部署、发布或生产验收。

### 08.33 机器证书撤销跨集群恢复验收

Keylo 基线为 `9828fcf00478e9cc574dd38203971c82c0ff9b2c`，Console 为
`b53126410715bda2ee6f3e4d112af3e62a794920`。两仓与远端同步。
候选树 `69d6c0e856e4f655eca98c7af48cb534b4aae9b3` 修改四个脚本和测试文件。
验收对应 [T7 故障与恢复矩阵](../acceptance/07-t7-product-acceptance-matrix.md#32-故障与恢复矩阵)和
[恢复后核查说明](../operations/PRIVATE_CA_RENEWAL_CRL_PROXY.md)。

`PATH=/opt/homebrew/bin:$PATH CARGO_NET_OFFLINE=true bash scripts/t7_cross_cluster_restore_acceptance.sh`
通过。两个独立 Docker PostgreSQL 17.12 集群使用回环端口 `65347`、`65348`。
脚本保留原 `pg_dump` 和 `pg_restore` 流程，并在原 `verify` 前执行机器证书撤销核查。
五个阶段各 1/1 通过，依次用时 1.12、0.37、0.09、1.50 和 2.60 秒。
两个真实 Keylo 使用 HTTP 端口 `65393`、`65395` 和双向 TLS 端口 `65394`、`65396`。

源库中，合成机器证书 A 已撤销并发布，B 已撤销且等待发布，C 仍有效。
目标启动前核对 outbox ID、A 的发布序号和 B 的待发布状态。两个 Keylo 使用非库属主、
无超级用户和 `BYPASSRLS` 权限的角色，启动时不执行迁移。
目标先锁住 stream 表，阻止 B 发布。两实例请求时均关闭 A、B 的可信 TLS 连接，C 返回 200。
释放锁后，B 在 A 之后发布一次，保留原 outbox ID。A 的记录和序号保持一致。
两实例再次确认 A、B 无法访问业务接口，C 返回 200。

第一实例重启并就绪后，先建立 C 的空闲 TLS 连接。检查 A、B 时保持 C 连接。
新进程完成 A、B 的可信握手后主动关闭连接，无需发送 HTTP。
C 沿原连接发送请求仍返回 200。该结果确认实例从恢复后的 stream 加载撤销记录。

首轮候选在 `verify` 预期返回 403，实际收到 Rustls `UnexpectedEof`。产品在撤销后主动关闭传输。
测试改为在可信握手成功后接受指定的连接关闭结果或明确的 403，超时和其他错误仍判为失败。

原机器撤销脚本在端口 `64827` 上通过 5/5。原时间点恢复脚本在 `64825`、`64826` 上通过 3/3。
机器监听和信任包轮换测试各 1/1 通过，使用端口 `65127`。
`cargo fmt --all -- --check`、`cargo check --workspace --all-targets --locked --offline`、
`cargo clippy --workspace --all-targets --locked --offline -- -D warnings`、
`cargo build --locked --offline`、`bash -n` 和差异检查通过。

本机使用 macOS ARM64、Rust 1.101.0、Docker 29.10.1、Compose 5.8.1 和 OpenSSL 4.1.0。
隔离容器、卷、网络及观测端口均已核对清理。测试使用同机合成数据。
真实跨主机、生产信任分发和恢复指标仍待验收。未等待 CI，未部署或发布。

### 08.34 HAProxy 可信机器代理验收

Keylo 基线为 `dd418c6fd4a61bac0ab78edbd20d14d9e89577f9`，Console 为
`b53126410715bda2ee6f3e4d112af3e62a794920`。两仓与远端同步。
七个脚本和测试文件的候选树为 `bbfff8918f99a868e4baea3144119c37f337f46a`。
Keylo 后端镜像使用上述基线的 Git 归档，归档 SHA-256 为
`cee4a8a663df481237056518a51cc8f8d8b84b6583a1489687ba1c9739146b0f`。
本机 Linux ARM64 镜像标识为
`sha256:c18a5fe3edcfc3692d71a02f39713ddc34bd347793f91cbb82d1045d2f52b5b8`。

`PATH=/opt/homebrew/bin:$PATH CARGO_NET_OFFLINE=true bash scripts/t7_machine_haproxy_acceptance.sh dd418c6fd4a61bac0ab78edbd20d14d9e89577f9`
退出 0。独立 Docker PostgreSQL 17.12 使用回环端口 `50628`，HAProxy 3.2.3 使用
`50629`。Keylo 未开放宿主机端口。Keylo 使用独立于库属主的受限角色。该角色的
`rolsuper` 和 `rolbypassrls` 均为 `false`。
初始化和撤销测试各 1/1 通过，分别用时 0.89 秒和 0.07 秒。

客户端证书由测试根直接签发。有效请求中的外部证书头被替换，Keylo 返回预期的
机器身份。受信 CA 签发但未登记的客户端返回 403。缺少证书或证书不受信任的客户端被 TLS 拒绝。
代理使用错误的上游信任根时返回 503，恢复后再次核验身份成功。Keylo 配置错误代理摘要时返回 403，
恢复后再次核验身份成功。撤销客户端绑定后，请求返回 403。

旧测试证书在 OpenSSL 4.1 下缺少签发者密钥标识，严格校验报错 85。测试证书生成过程现显式设置
`authorityKeyIdentifier` 和 `subjectKeyIdentifier`。原 Python 代理与原生监听器测试在 OpenSSL 4.1
下通过 2/2。原 Nginx 双跳 TLS 脚本在基线 `dd418c6f` 上退出 0。机器探测单测通过 5/5。
原 Nginx 专项和本轮 HAProxy 专项的独立容器、卷、网络、临时镜像与观测端口均已清理。

候选树的 `cargo fmt --all -- --check`、`cargo check --workspace --all-targets --locked --offline`、
`cargo clippy --workspace --all-targets --locked --offline -- -D warnings`、
`cargo build --locked --offline`、Bash 语法、Python 语法、差异、Markdown 相对链接和
暂存内容的密钥扫描均通过。
本次使用同机合成证书。中间 CA 链转发、跨主机网络和生产证书分发需分别验收。
未等待 CI，未执行在线部署或发布。

### 08.35 HAProxy 中间 CA 链转发验收

Keylo 基线为 `f6babc5a36941d1a7adc1fb5d95154b2f9c2ca30`，Console 为
`b53126410715bda2ee6f3e4d112af3e62a794920`。两仓与远端同步。
八个脚本和测试文件的候选树为 `9161eca5c3549e3aba3627487b69058cdb3d8700`。
Keylo 后端镜像使用基线的 Git 归档，归档 SHA-256 为
`d63e8b455af705bffed0461dbcc0626e0767200c28f6c86066b88ad5fee0c4f4`。
本机 Linux ARM64 镜像标识为
`sha256:fcf2e8801944b447b4879a4b4f1bf923107a7c6cbc3bac08ed9b4896eec34044`。

`PATH=/opt/homebrew/bin:$PATH CARGO_NET_OFFLINE=true bash scripts/t7_machine_haproxy_acceptance.sh f6babc5a36941d1a7adc1fb5d95154b2f9c2ca30`
退出 0。独立 PostgreSQL 17.12 使用回环端口 `51667`，HAProxy 3.2.3 使用 `51668`。
初始化和撤销测试各 1/1 通过，分别用时 1.01 秒和 0.07 秒。

HAProxy 接收包含两级中间 CA 的客户端证书链，清除外部提供的证书头并转发实际链。
Keylo 独立核验后返回 200，响应中的机器、组织、租户和应用标识与测试记录一致。
客户端提交叶证书和下级 CA 证书但缺少上级 CA 时，HAProxy 在 TLS 握手中拒绝连接。
代理省略转发链时，Keylo 返回专属的 403，直属根证书客户端仍返回 200。恢复链转发后，
两级中间 CA 客户端再次返回 200。原有错误上游 CA、错误代理摘要和客户端绑定撤销测试继续通过。

首次运行出现 HAProxy Lua 布尔值转换模式警告。测试配置显式设置
`tune.lua.bool-sample-conversion normal`，最终运行未出现该警告。
HAProxy 配置检查、Rust 格式与全目标检查、严格 Clippy、构建、Bash 和 Python 语法、
差异及暂存内容的密钥扫描均通过。脚本完成隔离资源清理。

本次使用同机合成证书。测试代理关闭会话恢复，并拒绝使用恢复会话的请求。
跨主机网络、其他代理的兼容性和生产证书分发需分别验收。未等待 CI，未执行在线部署或发布。

### 08.36 双进程证书续期批量验收

Keylo 基线为 `e54eac8dcd3087a31b6b2f616c2e50a621a0f154`，Console 为
`b53126410715bda2ee6f3e4d112af3e62a794920`。两仓与远端同步。
三个脚本和测试文件的候选树为 `f256f393dd403755044993e624d9a6315c1c96ab`。
本机使用 ARM64、Rust 1.101.0、OpenSSL 4.1.0 和 Docker PostgreSQL 17.12。

本机使用两个真实 Keylo 续期进程连接同一隔离 PostgreSQL。两个进程使用独立于库属主的受限角色，
该角色的 `rolsuper` 和 `rolbypassrls` 均为 `false`。每轮最多选取两张待续期证书。
测试准备六张已进入续期窗口的合成源证书，使用同一份 CSR 和签发策略。
测试预建一条续期订单，其余订单由工作进程创建。独立 OpenSSL 测试 CA 实际签名。

测试先持有 `scheduler_claims` 表锁，确认两个工作进程均到达领取操作后释放锁。
六条任务均完成。数据库核对每张源证书只有一条任务、领取记录、签发调用记录、新证书和签发审计，
每条任务的领取次数为 1。两个工作进程均完成任务。原证书保持 `issued`，新证书的 ID 和序列号各不相同。
测试 CA 共签名六次。通过 PostgreSQL 锁和两个不同的 `application_name`，测试分别观察两进程
再次执行两轮查询。释放锁后再次核对上述记录和签名次数，结果保持一致。

`PATH=/opt/homebrew/bin:$PATH CARGO_NET_OFFLINE=true bash scripts/t7_renewal_worker_batch_acceptance.sh`
退出 0。独立项目 `keylo-t7-renewal-batch-fa71e45b8964493b` 使用回环端口 `53227`。
专项 1/1 通过，用时 5.41 秒。从工作进程启动至批量完成为 3334 毫秒。
两个进程各完成三条任务。耗时仅代表本机此次运行。

`cargo test --locked --offline --test private_ca_renewal_runtime_acceptance -- --include-ignored --skip renewal_worker_batch --test-threads=1`
在 PostgreSQL 17.12 回环端口 `53116` 上通过 11/11，用时 40.45 秒。
签发服务、客户端、IPC 和续期签发器单测通过 34/34。续期签名与失败事务专项分别通过 5/5 和 2/2。
生命周期负载脚本的本机 30 秒测量完成 296 次 mTLS 请求和 30 次签发、撤销，CRL 核验 30 条。
该次恢复观察耗时 1984.539 毫秒，覆盖 outbox 发布和空闲 TLS 连接关闭。

首次重复扫描观察只匹配到期证书查询。部分进程已进入任务领取查询，测试随后识别两种查询并检查两轮。
候选的 Rust 格式、全目标检查、严格 Clippy、构建、Bash 语法、差异和暂存内容密钥扫描均通过。
测试脚本完成隔离资源清理。未等待 GitHub CI，未执行在线部署或发布。

本机结果仅覆盖同一策略和 CSR 下的六条任务。不同策略、大规模负载、长期运行和生产 CA 的性能仍需分别验收。

### 08.37 双进程续期策略隔离验收

本项使用两个真实 Keylo 续期进程和同一隔离 PostgreSQL。两个进程分别加载各自的续期策略。
两个合成租户使用不同组织、信任域、证书配置、签发者、根证书和 CSR。两个 CSR 的主题相同，
SPIFFE URI 分别属于各自的信任域。测试为两张源证书预建续期订单。工作进程沿用对应订单，
由各自的 OpenSSL 测试 CA 签发新证书。

测试另准备两张已进入续期窗口的源证书。它们使用其中一套策略的签发者和证书配置，
主题未获该策略批准。测试对其中一张预先入队。验收检查两个进程各自领取的任务、
订单、签发调用、新证书和审计记录，并核对源证书所属的租户、组织、信任域、配置与签发者。
未入队的对照证书应保持无任务状态。已入队的对照任务应保持未领取状态，且不得产生签发结果。

Keylo 基线为 `4ea65b08d891954ea46689fd4a06ad64a144d12c`，Console 为
`b53126410715bda2ee6f3e4d112af3e62a794920`。两仓与远端同步。
六个脚本和测试文件的候选树为 `c7aae603cc5d5293c2292ed452541330ec5357e4`。
本机使用 ARM64、Rust 1.101.0、OpenSSL 4.1.0 和 Docker PostgreSQL 17.12。
两个进程使用独立于库属主的受限角色，角色的 `rolsuper` 和 `rolbypassrls` 均为 `false`。

`PATH=/opt/homebrew/bin:$PATH CARGO_NET_OFFLINE=true bash scripts/t7_renewal_worker_batch_acceptance.sh policy`
退出 0。独立项目 `keylo-t7-renewal-batch-8cd5876357c66893` 使用回环端口 `53908`。
专项 1/1 通过，用时 3.28 秒。省略 `policy` 参数仍运行 08.36 的批量专项。
共享测试代码调整后，08.36 批量专项在 PostgreSQL 回环端口 `53784` 上通过 1/1，用时 5.39 秒。

每个进程领取本策略的一条任务。两个测试 CA 各签名一次。数据库中的订单、领取记录、
签发调用和新证书与对应策略范围一致。测试核对签发制品的根证书摘要、叶证书摘要、序列号和 CSR，
并按订单、证书和配置标识核对签发审计。未批准主题的待续期证书未入队，
预先入队的对照任务保持 `queued`，没有领取或签发记录。两轮再次查询后，结果保持一致。

原续期运行时专项通过 11/11，用时 41.35 秒。执行命令为
`cargo test --locked --offline --test private_ca_renewal_runtime_acceptance -- --include-ignored --skip renewal_worker_batch --skip renewal_policy_isolation --test-threads=1`。
PostgreSQL 17.12 使用回环端口 `53751`。候选的 Rust 格式、全目标检查、严格 Clippy、构建、
Bash 语法、差异和暂存内容密钥扫描均通过。隔离资源已清理。未等待 GitHub CI，未部署或发布。

本次使用同机合成租户、CSR 和测试 CA。跨主机签发服务、长期负载和生产 CA 恢复仍需分别验收。

### 08.38 双进程持续续期负载与锁顺序修复

本项使用两个持续运行的真实 Keylo 续期进程和同一隔离 PostgreSQL。两个进程使用受限角色，
共用一套合成续期策略、通过 Unix socket 提供的 CSR 和 OpenSSL 测试 CA。测试分九批加入待续期源证书，
每批四张，相邻批次间隔 15 秒。首次加入至末次加入的计划间隔为 120 秒。

测试采样数据库连接数、两个工作进程的锁等待数、续期任务排队与执行数量，并检查进程仍在运行。
所有任务完成后，测试核对任务、领取记录、续期订单、签发调用、新证书、审计和 CA 签名次数。
测试继续观察两轮查询，再次核对记录，检查原证书状态和重复签发。

批量回归发现一次续期签发调用领取重试。回归测试先锁住对应的证书申请登记记录 `certificate_enrollments`，
再让真实领取事务等待该记录。随后持锁事务尝试锁住签发者记录。修复前 PostgreSQL 报告
`40P01`。领取事务原先可能先锁签发者，再等待登记记录。修复后，领取事务先锁源证书、
原订单、登记记录、配置和信任域，再单独锁住签发者并核对其范围、根摘要、类型和状态。
所有锁和核验仍在同一事务内完成。

Keylo 基线为 `7b400f6949f02202bb02705beb560b9d8e2ea329`，Console 为
`b53126410715bda2ee6f3e4d112af3e62a794920`。两仓与远端同步。
签发锁顺序修复及测试文件的候选树为 `bec6811ba15a41be7c99fc9efde57d7dfede0818`。
本机使用 ARM64、Rust 1.101.0、OpenSSL 4.1.0、Docker 29.10.1、Compose 5.8.1 和 PostgreSQL 17.12。

`PATH=/opt/homebrew/bin:$PATH CARGO_NET_OFFLINE=true bash scripts/t7_renewal_worker_batch_acceptance.sh load`
退出 0。项目 `keylo-t7-renewal-batch-dcf9fb9dce4cba86` 使用回环端口 `55314`。
专项 1/1 通过，用时 124.47 秒。从释放领取锁至全部任务完成为 121506 毫秒。
两个进程各完成 18 条任务。36 张源证书各有一条任务、续期订单、领取记录、签发调用、新证书和签发审计。
每条任务的 `attempts` 和领取记录的 `attempt` 均为 1。
测试 CA 共签名 36 次。第一条续期订单由测试预建，其余 35 条由工作进程创建。
原证书保持 `issued`。两轮再次查询后，记录和签名次数保持一致。

25 次采样中，当前数据库连接数峰值为 6，两个工作进程的锁等待采样峰值为 0。
续期任务排队和执行数量的采样峰值各为 1。采样每 5 秒执行一次，可能遗漏两次采样之间的短时变化。
测试期间的两个工作进程均保持运行。上述数值仅描述本机隔离运行。
跨主机签发、长期运行和生产 CA 的性能目标仍需分别验收。未等待 GitHub CI，未部署或发布。

`PATH=/opt/homebrew/bin:$PATH CARGO_NET_OFFLINE=true bash scripts/t7_renewal_worker_batch_acceptance.sh lock-order`
在修复后通过 1/1，用时 0.86 秒。
修复前，同一测试在 PostgreSQL 回环端口 `55113` 上复现一次 `40P01`。
修复后使用端口 `55193`，签发调用领取返回 `Start`。原批量专项连续三次通过，
用时分别为 5.63、5.35 和 5.49 秒。每次六条任务由两个进程各完成三条。
策略隔离专项通过 1/1。签发调用领取、续期签名、签发失败事务和续期运行时回归分别通过
1/1、5/5、2/2 和 11/11。修复后的续期运行时回归用时 41.19 秒。
Rust 格式、全目标检查、严格 Clippy、构建、Bash 语法、差异和暂存内容密钥扫描通过。
已核对各测试项目标签下的容器、网络和卷均已清理，观测到的回环端口均已关闭。

### 08.39 双仓当前候选本机验证

Keylo 候选为 `19e3e1b105e7642acab8b536ab7d807457a3e1c5`，Console 候选为
`b53126410715bda2ee6f3e4d112af3e62a794920`。两仓主线均与远端同步。
本轮核对当前 PostgreSQL-only 候选的本机测试结果。全量普通测试、显式数据库专项、
Console 模拟浏览器测试和真实服务浏览器测试分别记录。

Keylo 以候选 Git 归档执行
`cargo test --workspace --all-targets --locked --offline --no-fail-fast -j 8 -- --test-threads=1`。
命令退出 0。310 个测试套件中，1252 项通过，0 项失败，354 项忽略。
运行环境为 macOS ARM64、Rust 1.101.0、PostgreSQL 17.12 和 Mailpit 1.21.8。
独立项目 `keylo-workspace-check-d267b8023ce6` 的 PostgreSQL、SMTP 和 Mailpit API
分别使用回环端口 `56177`、`56178`、`56179`。数据库连接和 SMTP、API 响应均已核验。
项目容器、网络和卷已清理，三个端口已关闭。忽略项不计入普通测试通过数。

Keylo 的 `cargo fmt --all -- --check` 和
`cargo clippy --workspace --all-targets --locked --offline -- -D warnings` 通过。
隔离 PostgreSQL 17.12 的安装专项 `keylo_console_installation` 与
`keylo_console_installation_platform` 各通过 1/1，分别用时 6.97 秒和 2.96 秒。
项目 `keylo-install-mfa-b9698845f6d0` 使用回环端口 `59487`。测试覆盖无效或缺失安装输入、
缺少 TOTP 时拒绝安装、MFA 凭据加密保存及登录后的验证。测试资源和端口已核对清理。

`PATH=/opt/homebrew/bin:$PATH CARGO_NET_OFFLINE=true bash scripts/t7_dual_process_acceptance.sh`
在项目 `keylo-t7-dual-bf87a7c18bebb596`、回环端口 `58909` 上退出 0。
双进程共享状态和双实例安装 MFA 两项各通过 1/1，分别用时 6.74 秒和 3.67 秒。
安装请求分别返回 201 和 409，数据库只保存一个管理员。绑定时使用的验证码返回 401，
新的验证码返回 200，并取得平台权限。测试项目资源和端口已核对清理。

续期签发锁顺序专项 `scripts/t7_renewal_worker_batch_acceptance.sh lock-order` 通过 1/1，
用时 0.80 秒，PostgreSQL 17.12 使用回环端口 `55755`。同一脚本的 `batch` 专项通过
1/1，用时 5.66 秒，使用端口 `55767`。六条任务由两个进程各完成三条。
两个项目的容器、网络和卷已清理，端口已关闭。

Console 使用候选提交的干净归档和锁定依赖执行检查。Node 24.22.2、pnpm 12.30.1 下，
`pnpm install --frozen-lockfile --offline --ignore-scripts`、`pnpm check:static` 和 `pnpm build` 通过。
原工作区类型检查出现隐式 `any` 错误，干净归档安装后未复现。原工作区错误的具体原因尚未确定。
干净归档设置 `KEYLO_OPENAPI_FILE` 指向同一 Keylo 候选的 OpenAPI 文件后，单测 636/636、
浏览器组件测试 164/164 通过。未指定该路径时，归档缺少相邻 Keylo 仓库，123 项 OpenAPI 用例被跳过。
干净归档先执行 `pnpm --filter @likanug-console/admin exec vp build --mode keylo-ci-preview`，
再执行 `CI=1 PLAYWRIGHT_CHANNEL=chromium KEYLO_E2E_STATIC_PREVIEW=1 pnpm test:e2e`。
模拟端到端测试 221/221 通过，用时 274 秒。浏览器测试均在后台无头运行。
配对 OpenAPI SHA-256 为 `b9c54345718d117ea93d0ce52e248395b92c8a82ae3ad0deb87eabdb7bd9df05`，
与 Console 固定的文件摘要一致。

真实安装 MFA 专项使用 Console 干净归档和 Keylo 候选的本机构建。独立 PostgreSQL 17
连接真实 Keylo 和 Console 服务，Playwright 1.66.1 在后台无头运行 Chromium。
回环端口 `60179`、`60180` 和 `60181` 分别用于 PostgreSQL、Keylo 和 Console。
`KEYLO_E2E_REAL=1 KEYLO_E2E_MFA_INSTALLATION=1 PLAYWRIGHT_CHANNEL=chromium pnpm --filter @likanug-console/admin exec playwright test -c playwright.keylo.config.ts --project=real --grep 'real installation and MFA login'`
通过 1/1，用时 15.7 秒。安装返回 201，密码登录返回 202，新的 TOTP 验证返回 200，随后进入管理概览。
首次运行因本机 HTTP 配置返回 400。隔离环境显式设置 `ALLOW_INSECURE_INTERNAL_HTTP=true` 后通过。
测试未使用手机或硬件验证器。浏览器未直接断言会话 GET 返回 401。缺少 TOTP 和复用验证码由上述后端专项检查。
迁移和 Compose 清理退出 0。

本轮未验证续期工作进程中断后的接手场景。跨主机部署和生产恢复目标仍需单独验收。

### 08.40 四模式 PostgreSQL 停服与恢复验收

Keylo 基线为 `24f13096de6f6d3ddfc3acc173c5aed2fea9f68a`，Console 为
`b53126410715bda2ee6f3e4d112af3e62a794920`，Console 源码未变。
三个测试文件的暂存树为 `99427848d318350ad87e92eebf8b31b0056bf80b`。
本机使用 macOS ARM64、Rust 1.101.0、Docker Engine 29.10.1 和 Compose 5.8.1。

原模式、就绪和 Standalone PKI 基线测试共 12/12 通过。执行命令为
`cargo test --locked --offline --test mode_route_matrix --test readiness_fault_matrix --test standalone_pki_acceptance -- --include-ignored --test-threads=1`。
独立 PostgreSQL 17.12 使用回环端口 `62373`。项目 `keylo-mode-baseline-232cc654006c`
的容器、网络和卷已清理，端口已关闭。

执行 `DEVELOPER_DIR=/Library/Developer/CommandLineTools PATH=/opt/homebrew/bin:$PATH bash scripts/t7_four_mode_postgres_recovery.sh`，
退出 0，专项 1/1 通过，用时 35.84 秒。项目 `keylo-t7-mode-recovery-fab6c0915666a0b9`
使用 PostgreSQL 17.12 和回环端口 `63739`。四个模式分别使用独立数据库和受限运行角色。
测试先建立真实 Console HTTP 会话，再正常停止和启动该项目的 PostgreSQL 容器。
停止期间各模式 `/readyz` 返回 503，错误码为 `database_not_ready`。`/healthz` 返回 200，
原会话请求返回 503。恢复后 `/readyz` 返回 200，原会话继续有效。
原 Keylo 进程保持运行。测试核对同一 PostgreSQL 容器和集群、原会话记录、CSRF、
模式、受限角色及未变化的迁移账本。运行角色写入迁移账本被拒绝，SQLSTATE 为 `42501`。

按 `standalone-admin`、`standalone-iam`、`saas-platform`、`standalone-pki` 顺序，
Keylo 回环端口为 `63759`、`63803`、`63817`、`63875`。
从发起停止至观察到 503 分别为 3055、3056、3055、3057 毫秒。
从发起启动至观察到 200 均为 236 毫秒。这些数值仅代表本机此次观测。
四个 Keylo 端口和 PostgreSQL 端口均已关闭，项目资源已清理。

最终测试代码在 PostgreSQL 17.12 回环端口 `64158` 上复验模式路由 6/6、就绪 4/4、
Standalone PKI 2/2 和 Console 并发安装 1/1。首次混合调用使用的合成角色与双进程测试要求的
`keylo_t7` 不一致，导致该测试失败。随后执行
`DEVELOPER_DIR=/Library/Developer/CommandLineTools PATH=/opt/homebrew/bin:$PATH CARGO_NET_OFFLINE=true bash scripts/t7_dual_process_acceptance.sh`，
双进程和并发安装分别通过 1/1，用时 6.30 秒和 5.29 秒。去重后共 14 项原有测试通过。
项目 `keylo-t7-dual-1b6c0016acf298a3` 使用端口 `64356`。两个项目的资源和端口已清理。
原有测试断言未修改。上述回归与新增专项 1/1 分别计数。

Rust 格式、工作区全目标检查、严格 Clippy、构建和 Bash 语法检查通过。
本项使用合成账号密码登录。跨主机恢复、生产恢复目标和 MFA 恢复仍需独立验收。
续期工作进程中断后的接手场景仍待验证。未等待 GitHub CI，未部署或发布。

### 08.41 首个管理员双因素登录会话验收

Keylo 基线为 `dcbb9fc74e9cd582c9c0a5a044dbfe38ad687071`，Console 为
`b53126410715bda2ee6f3e4d112af3e62a794920`。本轮测试代码候选树为
`4bf80da56187bfcc5bdac24e48ad99c5990ca5cb`。仅扩展
`tests/keylo_console_installation_cluster.rs`，现有登录和 MFA 策略保持不变。

两个真实 Keylo 实例连接同一隔离 PostgreSQL 17。测试并发安装只创建一个管理员后，
在实例 A 提交正确密码。服务返回 202，未签发管理会话 Cookie。两个实例均对待验证浏览器的
会话请求返回 401，数据库中没有已认证会话。绑定时用过的验证码经实例 B 提交后返回 401。
同一浏览器经实例 B 提交新验证码后获得 200 和 HttpOnly 会话 Cookie。用该 Cookie 分别访问
两个实例均返回 200，用户与首装管理员一致，数据库中只有 1 条会话。

本机使用 macOS ARM64、Rust 1.101.0、Docker Engine 29.10.1、Compose 5.8.1。
执行 `DEVELOPER_DIR=/Library/Developer/CommandLineTools PATH=/opt/homebrew/bin:$PATH CARGO_NET_OFFLINE=true bash scripts/t7_dual_process_acceptance.sh`，
退出 0。双进程共享状态用例 1/1 通过，用时 8.24 秒。安装与 MFA 用例 1/1 通过，
用时 4.73 秒。项目 `keylo-t7-dual-546e430daad58ac6` 使用 PostgreSQL 17.12，
回环端口 `64896`，Keylo 端口 `64975` 和 `64976`。容器、卷和网络已清理，端口已关闭。

原平台安装专项 1/1、浏览器会话 HTTP 专项 6/6 通过。独立 PostgreSQL 17.12 使用
端口 `64692`，项目 `keylo-mfa-session-regression-c6ceb3952502` 已清理。
`cargo fmt --all -- --check`、工作区全目标检查、严格 Clippy、构建和
`cargo test --locked --offline --test keylo_console_api_spec --quiet` 通过，规格检查 105/105。

本项使用合成账号和验证码，通过真实 HTTP 验证服务端会话边界。手机扫码、浏览器界面、
丢失验证器后的恢复和生产部署仍需分别验收。未等待 GitHub CI，未部署或发布。

### 08.42 首个管理员双因素认证的跨集群恢复验收

Keylo 基线为 `8e3de0ab12d4d8a7c84699d81cf8c51048fd99ff`，Console 为
`b53126410715bda2ee6f3e4d112af3e62a794920`。测试实现的暂存树为
`c636ef8a10d3bdee1967f425c82d36af0ebfd598`。本项沿用现有 MFA 策略和备份流程。

本机使用 macOS ARM64、Rust 1.101.0、Docker Engine 29.10.1、Compose 5.8.1。
执行 `DEVELOPER_DIR=/Library/Developer/CommandLineTools PATH=/opt/homebrew/bin:$PATH CARGO_NET_OFFLINE=true bash scripts/t7_cross_cluster_restore_acceptance.sh`，
退出 0。项目 `keylo-t7-restore-51fd59438ae3a232` 的独立 PostgreSQL 17.12 源集群和目标集群
使用回环端口 `49657`、`49659`。`seed`、`after_snapshot`、`verify` 各通过 1/1，
分别用时 3.71、0.10、3.76 秒。机器撤销的写入和恢复检查各通过 1/1，
分别用时 0.42、1.50 秒。

源实例在逻辑备份前完成首个管理员安装和 TOTP 绑定。通过 `pg_dump` 和 `pg_restore`
恢复到目标集群后，核对管理员身份和加密凭据摘要。目标使用原 MFA 解密密钥。
正确密码返回 202，未验证时会话请求返回 401，已认证会话数量为 0。
有效验证码返回 200，随后会话请求返回 200，数据库中只有 1 条该管理员的会话。
管理员 HTTP 端口为 `49671`、`49797`。机器 HTTP 端口为 `49709`、`49711`，
mTLS 端口为 `49710`、`49712`。

另执行 `scripts/t7_private_ca_pitr_acceptance.sh`，退出 0。项目
`keylo-t7-pitr-2503816969511eab` 使用 PostgreSQL 17.12 端口 `49658`、`49660`，
三个阶段各通过 1/1，分别用时 1.20、0.10、1.38 秒。两个项目资源已清理。
Rust 格式、工作区全目标检查、严格 Clippy、构建、Bash 语法和差异检查通过。

本项使用合成认证器和单机独立集群。原认证器可用时的数据库恢复已验证。
丢失手机后的账号恢复、跨主机部署和生产恢复目标仍需分别验收。未等待 GitHub CI。

### 08.43 Keylo v3.0.1 在线部署与发布验收

Keylo 提交 `601d289c389d52c79fbbd14a3ca53e75d5156002` 对应正式标签 `v3.0.1`。
[PR #115](https://github.com/bruceblink/Keylo/pull/115) 合并后，
[main CI](https://github.com/bruceblink/Keylo/actions/runs/52786572973) 的四项任务和
离线接口检查均通过。本机 macOS ARM64 使用 Rust 1.101.0 完成格式检查、严格 Clippy、
构建和 105 项 API 测试。

[Fly 部署验收](https://github.com/bruceblink/Keylo/actions/runs/52789773920) 第一次运行成功。
Fly 应用 `keylo` 在新加坡运行一台机器，源站仅分配公网 IPv6。域名证书有效，
`keylo.likanug.top` 通过 Cloudflare HTTPS 代理访问。镜像索引摘要为
`sha256:5c578d76770702c4c62be7a04b61dbc3ae315f6abb395deb9bd6729e250655b7`，
Linux AMD64 运行清单摘要为
`sha256:0a58400f58e3b1af37c4ce52b0b36cd6db6c3c106a9f230fd722452c68a6f2ab`。

Neon PostgreSQL 17 已完成 152 条迁移。运行角色无法更新迁移账本，用户和会话均为 0。
公网 `/healthz` 返回 200。`/readyz` 返回 503 和 `setup_incomplete`，其中数据库检查为 `ok`。
`/api/v1/bootstrap` 返回 200、`setup_required`，并要求管理员绑定 MFA。
首位管理员须通过安装向导自行绑定验证器。完成后再核对 readiness 和真实双因素登录。

[Release 工作流](https://github.com/bruceblink/Keylo/actions/runs/52791052491) 在部署验收成功后发布
[v3.0.1](https://github.com/bruceblink/Keylo/releases/tag/v3.0.1)，Release ID 为 `504200797`。
发布镜像摘要与 Fly 验收一致。GHCR 版本标签和 Cosign 签名身份已复核。
下载的 6 个 Release 资产中，`SHA256SUMS` 的 5 项校验和及产物清单验证均通过。

下一步准备 Console `1.0.1` 候选，核对配对 OpenAPI 和版本信息。
使用已发布的 Keylo 镜像、隔离 PostgreSQL 和后台无头浏览器验收首装及 MFA 登录。
候选通过后先检查 Cloudflare 同源路由方案。静态页面由 Console 提供，
`/api/v1`、`/v1`、`/.well-known` 和健康检查路径原样转发至 Keylo。
在获准的预览环境核对 TLS、Cookie 和 OIDC 路径后，再验收线上同源入口。
在线真实账号的验证器绑定由管理员完成。
跨主机部署和生产恢复目标仍需独立验收。本项未完成完整 T7，也不启动 K11。

### 08.44 Console 1.0.1 与 Keylo v3.0.1 本机配对验收

Console 候选为 [3880b3c](https://github.com/bruceblink/Keylo-console/commit/3880b3c1cee34045ee36c752a73496d6c8b92689)，
测试时的暂存树为 `fd52f46095812f714ee42bf9140a6df70796ac1e`，差异文件的
SHA-256 为 `d73ae1c3194697d346da092211019659996ba23c6a2b3eb99f57c420e2912580`。
配对 Keylo 为 `601d289c389d52c79fbbd14a3ca53e75d5156002`。OpenAPI `1.16.1` 共
135 个操作，文件 SHA-256 为 `b9c54345718d117ea93d0ce52e248395b92c8a82ae3ad0deb87eabdb7bd9df05`。

使用候选的干净归档，Node 24.22.2 和 pnpm 12.30.1。锁定依赖的离线安装、
`pnpm check:static` 和 `KEYLO_BUILD_LICENSES=1 pnpm build` 通过。
设置 `KEYLO_OPENAPI_FILE` 指向配对规格后，`pnpm test` 通过 636/636，
`pnpm test:browser` 后台无头通过 164/164。5 项 `scripts/ci/test_release_image.py`
测试通过。`release_image.py pack` 和 `package` 验证 73 个静态文件。
使用 `keylo-ci-preview` 构建后，执行
`CI=1 KEYLO_E2E_STATIC_PREVIEW=1 PLAYWRIGHT_CHANNEL=chromium pnpm test:e2e`，
模拟端到端测试通过 221/221，用时约 4.5 分钟。

本机 macOS ARM64 使用隔离 Compose 项目 `keylo-v101-pair-rqbn4ph4`。
Linux AMD64 镜像在本机仿真运行。Keylo 使用正式索引摘要
`sha256:5c578d76770702c4c62be7a04b61dbc3ae315f6abb395deb9bd6729e250655b7`，
Console `1.0.1` 的 Linux AMD64 `release` 镜像 ID 为
`sha256:a095cf1f283a18816a7cfbd2d39acc1d6664d9cfdc720e72c699d07f0e4e1816`。
PostgreSQL 17 全新完成 152 条迁移。安装前用户数为 0。安装后有 1 名管理员、
1 条已验证并启用的 TOTP 凭据和 1 条 Console 浏览器会话。运行角色无法修改迁移账本。

使用 `KEYLO_E2E_REAL=1 KEYLO_E2E_MFA_INSTALLATION=1 PLAYWRIGHT_CHANNEL=chromium`
运行 `pnpm --filter @likanug-console/admin exec playwright test -c playwright.keylo.config.ts --project=real --grep 'real installation and MFA login'`。
修正合成密码的复杂度后，原测试通过 1/1。安装返回 201，密码阶段返回 202，
TOTP 验证返回 200，浏览器进入概览。`/api/v1/bootstrap` 返回 200 和 `ready`。
已核对测试容器、卷、网络、本地标签、回环端口和私有测试文件的清理结果。

Console `1.0.1` 尚无正式标签或 Release。在线只读检查中，`/setup` 和 `/sign-in`
均返回 401 JSON，`/healthz` 和 `/api/v1/bootstrap` 返回 200 JSON。
当前域名尚未提供 Console 页面。Cloudflare 同源预览与线上真实管理员的验证器绑定、
登录仍待验收。跨主机部署和生产恢复目标继续单独评估。

### 08.45 Cloudflare Console 同源只读预览

Console [f134b3a](https://github.com/bruceblink/Keylo-console/commit/f134b3a224c800895ca03c8f5cf8bd07547eb64c)
已推送，源码树为 `482ce64e1909986d48c09c2da99470e616826993`。
预览构建通过 `VITE_KEYLO_CONSOLE_PREVIEW_SOURCE_SHA` 固定完整提交 SHA。
安装页复用现有源码和许可链接。未设置该变量时，链接仍指向版本标签。
干净归档的 `pnpm test:dev-config` 6/6、`pnpm check:static` 和后台无头安装页测试
1/1 通过。带许可清单的预览构建通过，构建产物包含该提交 SHA。

使用 Node 24.22.2、pnpm 12.30.1 和锁定依赖离线安装，设置
`KEYLO_BUILD_LICENSES=1` 和上述 SHA 后执行生产构建。`release_image.py pack` 和
`package` 通过。上传 76 个路径，包括 73 个静态文件和 3 个许可声明文件。
压缩上传包的 SHA-256 为 `ee123563028e600379e2f86afc01d7027a9f12fe40a9778a06e26da8407a9523`。
公开入口的首页、JavaScript 和许可文件与本机产物逐字节摘要一致。

[Cloudflare 预览](https://keylo-console-preview.liukang515.workers.dev)使用 Worker 版本
`35872178-e315-499f-bcb5-de541626418b`。部署 `9b37a195-0a56-4985-9a4c-77e2109cabe6`
将全部预览流量指向该版本。[预览 Worker](../../deploy/cloudflare/console-preview.mjs)仅转发
健康检查、安装状态和 OIDC 发现及公钥请求。Worker 不转发浏览器 Cookie 或授权头，
拒绝写请求和其他 API 路径。[本机测试](../../deploy/cloudflare/console-preview.test.mjs)
使用 `node --test deploy/cloudflare/console-preview.test.mjs`，4/4 通过。

预览 `/setup` 返回 200 HTML。`/healthz` 返回 200，`/readyz` 返回 503 和
`setup_incomplete`，数据库检查为 `ok`。`/api/v1/bootstrap` 返回 200，状态为
`setup_required`，管理员须绑定 MFA。OIDC 发现和 JWKS 返回 200，issuer 仍为
`https://keylo.likanug.top`。首次请求短暂出现 404，边缘配置传播后复查正常。
生产域名仍使用指向 Fly IPv6 的代理 AAAA 记录，区域内 Worker 路由数为 0。

后台无头 Chromium 访问 `/` 和 `/setup` 后显示初始化及环境检查页面。16 个静态资源
响应成功，页面可见的源码与许可链接指向上述 Console 提交。浏览器未出现未捕获错误。
引导接口设置的 `__Host-keylo-session` 为当前主机专用，带有 Secure、HttpOnly 和
SameSite=Strict 属性。未知 API、缺失脚本返回 404，空 POST 请求返回 405。
浏览器未提交安装表单。JWKS 返回 1 把公开验证密钥。

本预览只提供只读检查。正式同源认证、回调和线上管理员验证器绑定仍待验收。
Console `1.0.1` 尚无正式标签或 Release。跨主机部署、生产恢复目标及完整 T7
继续单独评估。

### 08.46 Cloudflare 正式同源路由候选

Console 候选为 [f134b3a](https://github.com/bruceblink/Keylo-console/commit/f134b3a224c800895ca03c8f5cf8bd07547eb64c)。
[该提交的 CI](https://github.com/bruceblink/Keylo-console/actions/runs/52795351725)已通过。
Console 正式版本仍为 `v1.0.0`，`1.0.1` 尚无正式标签。在线 Keylo 为
`v3.0.1`，对应提交和镜像摘要见 08.43。

[正式路由 Worker](../../deploy/cloudflare/console-worker.mjs)向已知页面提供 Console 静态资源。
其他请求按原地址转发至现有 Keylo 源站，保留请求方法、查询、正文和浏览器状态。
转发时禁用缓存和自动重定向，保留源站响应中的 Cookie 与 Location。
源站连接失败时返回 502。缺失的静态资源返回 404。
[Worker 测试](../../deploy/cloudflare/console-worker.test.mjs)5/5、08.45 预览测试 4/4 通过。

本机使用 Miniflare 5.20261217.1 和 workerd 1.20261217.1 运行该 Worker，加载真实
静态资源。使用 Console `f134b3a` 的带许可清单构建和 Keylo `v3.0.1` 的正式 Linux
AMD64 镜像。macOS ARM64 通过 Docker 仿真运行该镜像。测试将原域名的回源请求映射到
本机 Keylo，保留请求方法、正文、Cookie、Origin 和重定向行为。

隔离 PostgreSQL 17 Alpine 完成 152 条迁移。PostgreSQL、Keylo 和 Worker 分别使用
回环端口 `61082`、`61083` 和 `61084`。运行角色无法更新迁移账本。
后台无头 Chromium 执行以下现有安装测试，1/1 通过，用时 18.5 秒。

```bash
KEYLO_E2E_REAL=1 KEYLO_E2E_MFA_INSTALLATION=1 PLAYWRIGHT_CHANNEL=chromium \
  pnpm --filter @likanug-console/admin exec playwright test -c playwright.keylo.config.ts \
  --project=real --grep 'real installation and MFA login'
```

安装和双因素登录后，数据库有 1 名用户、1 条已启用并验证的 TOTP 凭据和 1 条 Console
浏览器会话。`/api/v1/bootstrap` 返回 `ready`，`/readyz` 返回 200，数据库检查为 `ok`。

另一套隔离 PostgreSQL 17 和 Keylo `v3.0.1` 用于普通 OIDC 登录。该环境按测试配置
允许普通账号使用密码登录。其数据库完成 152 条迁移，含 1 名合成用户和 0 条 TOTP
凭据。测试使用相同的 Console 构建与 Worker，未使用上述管理员环境。
JDK 25 下执行 `bash ./gradlew --offline --no-daemon test bootJar` 通过，
Spring Boot 4.1.0 测试应用完成启动和授权码兑换。

```bash
KEYLO_E2E_REAL=1 PLAYWRIGHT_CHANNEL=chromium \
  pnpm --filter @likanug-console/admin exec playwright test -c playwright.keylo.config.ts \
  --project=real --grep 'real (public )?application OIDC integration'
```

两项浏览器测试均通过，用时 20.3 秒。测试覆盖公开和保密客户端的注册、授权拒绝与允许、
回调和登录会话。公开客户端核对 S256、回调 issuer 和 state。保密客户端核对密钥轮换后
旧密钥被拒绝。数据库记录 1 个公开客户端、1 个保密客户端和 3 个已消费的授权码。
两套隔离环境的容器、网络、卷和回环端口均已清理。OIDC 测试的私有文件已清理。

Cloudflare 区域处于活动状态。生产主机仍使用指向 Fly IPv6 的代理 AAAA 记录，
区域内尚无 Worker 路由。独立只读预览仍可访问。生产路由的设计依据
[Cloudflare Routes](https://developers.cloudflare.com/workers/configuration/routing/routes/)
和 [Request](https://developers.cloudflare.com/workers/runtime-apis/request/) 文档。

正式路由启用前，Keylo 的原生 OIDC 浏览器登录须执行管理员双因素认证策略。
策略要求双因素认证时，须在完成验证前拒绝建立认证会话或签发授权码。
普通 OIDC 登录、授权拒绝和回调已在独立环境通过上述测试。
后续先修复并验证 Keylo，再核对补丁版本发布、Console 配对发布和生产路由切换的确认顺序。
线上首位管理员的验证器绑定和真实登录仍须由管理员完成。

### 08.47 OIDC 登录双因素认证与补丁候选

本项统一 Console 和 OIDC 授权页使用的浏览器登录流程。Console 通过
`/api/v1/bootstrap`、`/api/v1/session` 和 `/api/v1/session/verification` 获取登录状态并完成验证。
Keylo 在 `console_browser_sessions.mfa_verified` 保存本次会话的验证结果。新增迁移
`20261230190000` 将已有会话的该字段设为 false。组织切换时保留原会话的验证结果。
Keylo 在授权同意时核对当前账户、会话、验证器状态和管理员策略，并核验 Origin 与绑定的 CSRF 值。
已有会话缺少当前策略要求的验证结果时，授权页提示用户确认后重新登录。

普通账号在现有策略允许时仍可使用原生密码登录入口。该入口的 OIDC 注销仅处理其自身会话。
绑定验证器或要求管理员双因素认证的账号须通过 Console 的验证流程后才能同意授权。

Rust 1.101.0 在 macOS ARM64 上通过工作区全目标检查、构建和严格 Clippy。
完整库测试 500 项通过，5 项忽略，0 项失败。OIDC 浏览器单测 7/7 通过。
隔离 PostgreSQL 17 上的 `browser_session_acceptance` 和
`oidc_browser_mfa_policy_acceptance` 各通过 1/1。后者核对会话验证结果、当前策略、
授权同意和拒绝，以及组织切换后的验证状态。CI 已加入该 PostgreSQL 专项。
工作流语法、Markdown 链接和差异检查通过。

Console 在 Node 24.22.2 和 pnpm 12.30.1 的干净归档中通过静态检查、
公开客户端单测 5/5、公开页面无头浏览器测试 4/4。浏览器以原生表单提交授权决定，
同源请求保留 Origin。转向第三方回调时不发送 Referer。

真实浏览器验收使用 Keylo `c2bc43a`、Console `31b2a48` 的生产静态构建、仓库原版
Nginx 和隔离 PostgreSQL 17。运行前核对 Console 的 955 个运行、测试和配置文件，
内容与该提交一致。管理员 OIDC 双因素流程 1/1 通过，用时 2.3 分钟。
密码阶段返回 202，验证码验证返回 200。验证前没有授权同意页或回调。
授权拒绝和允许均返回 303。Spring 应用验证真实回调和登录会话，授权码兑换返回 200。
数据库完成 153 条迁移，包含 1 名合成用户、1 条已验证的 TOTP 凭据和 1 个已消费授权码。
回调未收到 Referer。使用隔离测试配置执行以下命令。测试凭据由本机环境提供。

```bash
KEYLO_E2E_REAL=1 KEYLO_E2E_OIDC_MFA=1 PLAYWRIGHT_CHANNEL=chromium \
  pnpm --filter @likanug-console/admin exec playwright test -c playwright.keylo.config.ts \
  --project=real oidc-mfa.e2e.ts
```

Vite 开发服务器下的初次验收在回调导航时超时。生产静态部署方式的精确候选复验通过。
测试未访问线上管理员账号。

普通账号使用独立的 PostgreSQL 17 测试库。库中完成 153 条迁移，有 1 名合成用户，
未绑定 TOTP。公开和机密 OIDC 客户端的真实浏览器测试 2/2 通过，
数据库确认 3 个授权码已消费。两套测试的容器、卷和网络均已清理。PostgreSQL、Keylo、
Console 和 Spring 的回环端口已关闭，私有临时目录与合成凭据已删除。

```bash
KEYLO_E2E_REAL=1 PLAYWRIGHT_CHANNEL=chromium \
  pnpm --filter @likanug-console/admin exec playwright test -c playwright.keylo.config.ts \
  --project=real real.e2e.ts --grep 'real (public )?application OIDC integration'
```

Keylo `v3.0.2` 为未打标签的补丁候选。产品 OpenAPI 保持 `1.16.1`，
SHA-256 为 `b9c54345718d117ea93d0ce52e248395b92c8a82ae3ad0deb87eabdb7bd9df05`。
Keylo 候选提交为 [c2bc43a](https://github.com/bruceblink/Keylo/commit/c2bc43acaf8703ddc31741ae3b88b38fb5856b4e)，
Console 配对提交为 [31b2a48](https://github.com/bruceblink/Keylo-console/commit/31b2a48f83a7122324507398c3f18f79771c0572)。
该 Console 提交在 macOS 上通过 `pnpm test` 637/637 和 `pnpm test:browser`
164/164。静态检查、5 项发布脚本测试、工作流和暂存差异检查通过。
生产域名仍指向现有 Keylo。Cloudflare 正式路由启用和在线管理员登录须在配对版本
发布后另行核对。

### 08.48 Keylo 3.0.2 与 Console 1.0.1 发布前部署检查

本项检查 Keylo `v3.0.2` 和 Console `1.0.1` 候选的部署顺序。两者尚未创建正式标签。
Keylo `c2bc43a` 是 08.47 验收的功能提交。`2c75f2c9` 增加主线计划变更触发完整 CI 的检查，
其后主线提交需要各自取得完整 CI 结果。Console [31b2a48](https://github.com/bruceblink/Keylo-console/commit/31b2a48f83a7122324507398c3f18f79771c0572)
的 [CI](https://github.com/bruceblink/Keylo-console/actions/runs/52806499163) 已通过。

线上只读检查确认 Fly 仅有公网 IPv6。Cloudflare 代理的公开入口 `/healthz` 返回 200，
`/readyz` 返回 503 和 `setup_incomplete`，其中数据库检查为 `ok`。
`/api/v1/bootstrap` 返回 `setup_required`，并要求管理员绑定 MFA。
Neon PostgreSQL 17.12 的验收库没有用户。SQLx 账本有 152 条成功记录，逐条版本和
SHA-384 与 Keylo `v3.0.1` 标签一致。账本尚无 `20261230190000`，也没有
`mfa_verified` 字段。运行角色可读账本，不能更新账本，且无超级用户或 RLS 绕过权限。
Fly 配置关闭运行角色的迁移功能。

Keylo `migration_status` 比较迁移版本、摘要和数量。追加迁移后，`v3.0.1` 无法在
153 条账本上重新启动。发布前须保留可恢复的 152 条迁移备份，并在隔离数据库验证
升级和恢复。运行角色保持受限，迁移使用独立身份。当前线上库未执行迁移。

本机严格 Fly 配置检查 `flyctl config validate --strict --config fly.toml` 通过。
`scripts/test_deployment_preflight.py` 和 `scripts/test_candidate_preflight.py` 各通过 5/5，
Cloudflare 路由 Node 测试 9/9 通过。Keylo `4f609995` 的 Linux AMD64 交叉构建产物
输出 `keylo 3.0.2`。静态 ELF SHA-256 为
`a306209b340191247e444d32567f71795ac6228efe68b1597c9e880371ac1094`。
本地镜像 ID 为 `sha256:8fcba156055a49ae8daa49222f19916ff0498237d4ec6f52d1865cb1e0d7325a`。
`verify_package_mode.py` 和完整 `check_production_compose.py` 退出 0，覆盖首装、
管理员 TOTP、密钥与权限、双实例 OAuth 和 PostgreSQL 中断恢复。独占测试资源已清理。
本地镜像与将由 CI 构建并验收的发布镜像分别核对。

Console `31b2a48` 的干净归档使用 Node 24.22.2、pnpm 12.30.1 和配对 OpenAPI。
生产构建、许可清单及 `release_image.py pack`、`package` 均通过。按 Release 工作流
的最小构建上下文，构建 `apps/admin/Dockerfile` 的 Linux ARM64 和 AMD64 `release` 镜像。
两种镜像分别在本机独占后台 Compose 中通过 Nginx 健康、静态页面、SPA、404、
API POST、OIDC GET 路由，以及 HTTPS 转发头和 Referrer-Policy 检查。
镜像版本和提交标签匹配。两份 `docker save` 压缩归档各含一个清单和 17 层，
校验和 2/2 通过。专用容器、卷、网络、镜像标签和临时文件已清理。
正式镜像签名、推送和部署须通过发布流程完成。

本机使用 PostgreSQL 17.12 Linux ARM64 容器和正式 `v3.0.1` Linux AMD64 镜像，
在独占 Compose 项目中建立 152 条迁移的空库。运行角色的 TCP 查询成功。先用
`pg_dump -Fc` 将合成库的逻辑备份写入权限为 `0600` 的临时文件。停止旧运行容器后，
`v3.0.2` 候选使用受限运行角色启动时拒绝未迁移的库，账本保持 152 条。
独立迁移角色执行候选的 `migrate` 后，账本增至 153 条，包含 `20261230190000`。
候选使用原运行角色启动，`/healthz` 返回 200，`/readyz` 返回 503 和
`setup_incomplete`，bootstrap 要求管理员绑定 MFA。

用 `pg_restore --exit-on-error` 将迁移前的备份恢复至另一独立数据库后，
`v3.0.1` 使用测试密钥和受限角色启动，健康检查通过。该测试验证旧版本与旧账本的恢复路径。
独占项目执行 `docker compose down --volumes --remove-orphans` 后清理测试资源。
本机专用备份已删除，候选镜像保留供复验。
线上库的备份和迁移仍待实际执行。

发布顺序按 [Release 规范](../operations/RELEASE_POLICY.md)执行。先核对最终 main 提交的完整 CI，
保留 152 条迁移的恢复点，再用迁移身份执行数据库迁移。核对新账本与运行角色权限后，
运行同一提交的 Fly 部署验收，检查 IPv6、公开健康与安装状态。验收成功后创建标签并发布
Keylo，再按 Console 的独立发布流程验证配对镜像。两个正式产物验收后，先核对获准的
线上同源验收入口及其镜像版本，再由首位管理员自行完成安装、验证器绑定和登录。
该入口须支持写入和 OIDC 回调。08.45 的只读预览仅验证查询路由。
线上认证验收通过后，再核对并启用面向普通用户的正式路由。

### 08.49 发布候选回归与修复

Keylo `c8756b39` 的[完整主线 CI](https://github.com/bruceblink/Keylo/actions/runs/52809180180)
有三项成功，Run Tests 中两项 OIDC 集成测试失败。禁用旧会话的非 JSON 导航测试预期
401，实际返回 303。脱敏测试使用已绑定 TOTP 的用户，其旧单因素会话未满足当前策略，
接口返回 401。修复须保留已有会话的导航有效性检查。脱敏测试须通过 Console 完成实际
双因素登录和同源 CSRF 授权，并继续核对授权码、Cookie、PKCE 和令牌结果。

本机使用 macOS ARM64、Rust 1.101.0、PostgreSQL 17.12 和 Mailpit 1.21.8。
执行 `cargo test --workspace --locked --offline --no-fail-fast -j 8 -- --test-threads=1`，
退出 101，用时 586.0 秒。306 个测试二进制中有 1,250 项通过、2 项失败、356 项默认忽略。
失败项与主线 CI 相同。独占测试服务已清理。

修复后，两个 PostgreSQL 精确用例各通过 1/1。`test_real_authentication_router_redacts_mfa_and_oidc_credentials`
用时 3.77 秒，`test_disabled_user_oidc_browser_session_cannot_start_authorization` 用时 0.74 秒。
独立 PostgreSQL 17 数据库上的 `integration_test` 测试二进制全组通过 113 项，
0 项失败，3 项忽略，用时 148.65 秒。全组测试后，日志测试增加 Cookie 值的脱敏断言，
该用例单独复验 1/1 通过，用时 3.80 秒。`oidc_browser_mfa_policy_acceptance` 和
`browser_session_acceptance` 各通过 1/1，分别用时 4.13 秒和 7.68 秒。
最终补丁的 `cargo fmt`、工作区全目标严格 Clippy 和
`cargo build --locked --offline --bin keylo` 均退出 0。构建产物输出 `keylo 3.0.2`。
专用 PostgreSQL 容器、网络、卷和临时归档已清理。

Console `31b2a48` 的静态构建和无头 Chromium 合约测试使用
`KEYLO_E2E_STATIC_PREVIEW=1 PLAYWRIGHT_CHANNEL=chromium pnpm test:e2e`。
222 项通过，1 项按条件忽略，0 项失败，用时约 4.4 分钟。真实服务 OIDC MFA 测试
已在同一 Console 提交上使用隔离服务单独执行。

先前本机使用 Miniflare 5.20261217.1 和 workerd 1.20261217.1 验证 Worker 路由。
首装和管理员 MFA 测试 1/1 通过，用时 6.5 秒。独立 Spring 管理员 OIDC MFA 测试
1/1 通过，用时约 2.4 分钟。两套 PostgreSQL 测试库均完成 153 条迁移，隔离资源已清理。
这两项测试使用 Keylo `4f609995` 的 `3.0.2` 行为和相同的 Worker 源码。
本节记录修复后的受影响测试和专项结果。新提交仍须取得独立的完整主线 CI 结果。

正式发布和线上迁移仍未执行。按 08.48 的顺序核对最终提交的 CI，保留 152 条迁移的恢复点，
执行迁移并通过同一提交的 Fly 部署验收后发布 Keylo，再完成 Console 配对发布。
两个正式产物验收后，先核对获准的线上同源验收入口，由管理员完成安装、绑定和登录。
线上认证验收通过后，再核对并启用面向普通用户的正式路由。

### 后续评估顺序

- 平台证书续期只读告警已完成初评。现有旧管理 API 有续期告警与恢复测试。
  初评时执行测试二进制的 `--ignored --exact` 用例
  `operations_cases::renewal_alerts_and_recovery_require_human_permissions_and_a_claim`，
  1/1 通过，用时 2.13 秒。初评时 Console 尚无配对产品入口，可独立评估只读告警。
  08.6 续期恢复入口已通过本机验收。
- 08.6 联调查明并修复了续期恢复的双身份审计问题。既有证书撤销问题已由 08.7 修复。
  在预升级备份恢复的 08.5 环境中，Keylo `a21c4062`、Console `c2dc6236` 使用
  PostgreSQL 17.12 和 150 条迁移。SaaS 初始管理员同时具有平台权限和客户组织成员身份。
  SaaS 初始管理员通过 HTTP 登录并验证 TOTP。Keylo 使用受限 PostgreSQL 运行角色。
  管理员使用合法 ETag、幂等键和操作证明向
  `PUT /api/v1/platform/certificates/{certificate_id}/revocation` 提交有权处理的合成证书。
  接口返回 503。PostgreSQL 报错 `audit write requires the verified Tenant context`。
  查询确认证书仍为 `issued`，未写入撤销记录或产品审计。
- 静态比对发现的信任域停用和签发策略激活审计问题已由 08.8 完成本机验收。
- 08.3 公开 OIDC 客户端的真实浏览器流程已通过本机补验。Spring 使用
  `OIDC_CLIENT_AUTH_METHOD=none`，授权允许和拒绝均已验证。
- MFA 与自助恢复暂不扩展。后续先核对现有凭据能力，再确定注册、恢复、撤销和账号锁定的验收范围。
  回退时保留可用的已验证认证方式。
- 08.9 最后一名组织管理员保护和 08.19 组织应用权限委派已完成本机验收。
  08.21 已完成组织应用摘要刷新权限修复的本机验收。
  其他尚未验收的权限治理须先明确具体资源、委派边界、越权拒绝和审计范围。
  失败时保留原权限分配。
- 08.10 已完成续期恢复到测试 CA 签发结果的本机补验。08.11 已完成撤销与 CRL 发布的
  本机补验。08.20 已完成常规续期到测试 CA 签发结果的本机补验。08.22 已修复过期证书恢复准入。
  证书生命周期仍需按现有信任域和
  签发服务范围评估签发、续期、撤销与恢复。
  失败时保留可用证书和失败记录，禁止重新启用已撤销证书。
- 08.12 已完成本机手动主备切换和管理台操作补验。08.13 已补验切换期间的受限运行角色。
  08.14 已修复只读备库的就绪检查。08.15 已完成本机备库重建与连续手动切换补验。
  08.16 已完成本机自动切换和 etcd 多数节点恢复评估。08.17 已完成单机主库控制网络中断评估。
  08.18 已完成单机外部 PostgreSQL `verify-full` 和自动切换评估。
  后续须明确跨主机部署拓扑与恢复目标，
  在目标环境核对受限角色、网络故障处理与生产 RTO/RPO。
  验收使用隔离环境。无法验证时保留为未完成项，不调整生产部署。

## 1. 目标与职责

本文件是双仓唯一的主线开发顺序。每次只推进一个可独立验收的增量。
历史 K、T 和 Console 计划保留当时的范围与证据，不形成并行开发任务。

- Keylo 负责 Rust 服务、身份、授权、业务规则、PostgreSQL 数据、后台任务和审计。
- Console 负责 React 页面、交互、双语文案和浏览器客户端。
- Console 直接调用同源 Rust `/api/v1`。不映射旧 API，不启用旧业务后端。
- Keylo 维护唯一 [OpenAPI](../design/keylo.openapi.json)和
  [产品 API 设计](../design/01-keylo-console-api.md)。Console 按配对提交校验请求、
  响应和权限。[Console 品牌规范](https://github.com/bruceblink/keylo-console/blob/8794ef3e2873efac833ef36a92db7ba4a639fe8f/docs/brand-spec.md)
  定义标志、颜色与界面样式。
- 开箱流程从 `/api/v1/bootstrap` 开始。未安装时使用一次性凭据初始化。
  安装结果未知时重新读取状态，防止重复安装。
- 产品页面按模块、运行模式、当前组织和权限开放。平台管理员、组织管理员、
  普通成员和具名审批人各自按实际权限操作。

## 2. 当前基线

- 2026-12-30 的 P0 补验已完成组织字典任务目录、公告归档审批和审计动作与结果筛选的
  真实浏览器联调；Console 真实测试 PR
  [#22](https://github.com/bruceblink/Keylo-console/pull/22) 已合并，主线
  [`b50b3b53d8c99cb2974e036a6c9650af8d1174cc`](https://github.com/bruceblink/Keylo-console/commit/b50b3b53d8c99cb2974e036a6c9650af8d1174cc)
  的适用 CI 已通过。实际联调范围和运行版本见第 07 阶段 P0 补验说明。
  正式标签、签名和公开离线发行资产仍待独立发布验收。

- 06.5 平台工作负载绑定停用与撤销的 Keylo 实现提交
  [`fac6f29a9cb350f1ade98c185d0ee0f64e0f586c`](https://github.com/bruceblink/Keylo/commit/fac6f29a9cb350f1ade98c185d0ee0f64e0f586c)
  和 Console 配对提交
  [`d1a4bfa4fe514d2352bb6fb09e1f1dd8b6d76153`](https://github.com/bruceblink/keylo-console/commit/d1a4bfa4fe514d2352bb6fb09e1f1dd8b6d76153)
  均已推送。OpenAPI `1.10.0` 共 123 个操作，SHA-256 为
  `c130890b1b527105d51d0ccbd06b8c19d528400db6af12031f326821eb284a1d`。
  06.5 本地专项已完成，第 07 阶段正在进行。验收范围见本文件对应章节。
- 06.5 平台证书签发策略激活的 Keylo 实现提交
  [`93db1d7997ce6412e3a58832e4a916904ab4cf19`](https://github.com/bruceblink/Keylo/commit/93db1d7997ce6412e3a58832e4a916904ab4cf19) 已推送。
  配对 OpenAPI 为 `1.10.0`，共 121 个操作，原始文件 SHA-256 为
  `cc063c4026891bcfbf11ce633267704bbe7638f6c5ccc73a89f38d0fce5134fa`。
  迁移为 `20261229100000_add_console_platform_profile_activation.sql`。
  旧迁移回滚测试修正提交为
  [`935b3bd9a96b9c8d7d5c261e62ef207d3a5fdc84`](https://github.com/bruceblink/Keylo/commit/935b3bd9a96b9c8d7d5c261e62ef207d3a5fdc84)，
  Console 测试键生成修正提交为
  [`22417546bfbe60e24417192b9054b38395ecbe27`](https://github.com/bruceblink/Keylo-console/commit/22417546bfbe60e24417192b9054b38395ecbe27)。
  Console 策略激活实现提交
  [`49dcdd2297b56adbfb585dc55cb65b1bd1aee818`](https://github.com/bruceblink/Keylo-console/commit/49dcdd2297b56adbfb585dc55cb65b1bd1aee818)
  已推送。
- Console CI 优化提交 [`b113c3eff6f0bfdf30b11abf755a4e4434212715`](https://github.com/bruceblink/Keylo-console/commit/b113c3eff6f0bfdf30b11abf755a4e4434212715) 已推送。
  该提交时的运行代码和接口为信任域停用版本，配对 OpenAPI 信息见信任域停用记录。
  PR 的三个任务合并为一个 `check`，复用构建并按路径选择检查。定时任务仅扫描 Git 历史。
  模拟端到端测试使用独立的 4173 端口预览构建产物，不代理 API。日常开发和真实服务测试方式保持不变。
- 06.5 平台信任域停用的 Keylo 实现提交为
  [`e0bc20f2d530a1d55de3164cde9c9d1c782243f7`](https://github.com/bruceblink/Keylo/commit/e0bc20f2d530a1d55de3164cde9c9d1c782243f7)。
  Console 配对提交为
  [`c4f341cde1615b6b3dbe44809f09114778d5cae5`](https://github.com/bruceblink/Keylo-console/commit/c4f341cde1615b6b3dbe44809f09114778d5cae5)。
  两个提交均已推送。配对 OpenAPI 为 `1.10.0`，共 119 个操作，原始文件 SHA-256 为
  `9fab2d58319d95af4a5b4c4a568b81e8373b5c68199f129ee960e4ad3ea221c3`。
- 06.5 平台证书撤销的 Keylo 实现提交为
  [`6a91a83ec4a9a9b13c3065f00d294f8fe0359ead`](https://github.com/bruceblink/Keylo/commit/6a91a83ec4a9a9b13c3065f00d294f8fe0359ead)。
  Console 配对提交为
  [`d0b604da4aa17b145c35f183564d967f04387e78`](https://github.com/bruceblink/Keylo-console/commit/d0b604da4aa17b145c35f183564d967f04387e78)。
  两个提交均已推送。配对 OpenAPI 为 `1.10.0`，共 117 个操作，原始文件 SHA-256 为
  `4008d0d5cc0187bfbb325cfb66a4a673329f4e86db88c5a68a0cce272a65696b`。
- 06.5 平台身份源启停的 Keylo 实现提交为
  [`d9102d8e5794cc2255769ceb430fe242d2a5af95`](https://github.com/bruceblink/Keylo/commit/d9102d8e5794cc2255769ceb430fe242d2a5af95)。
  Console 配对提交为
  [`9fd06d92c0e01e069897511f2d60b1215fcd6d99`](https://github.com/bruceblink/Keylo-console/commit/9fd06d92c0e01e069897511f2d60b1215fcd6d99)。
  两个提交均已推送。配对 OpenAPI 为 `1.10.0`，共 115 个操作，原始文件 SHA-256 为
  `7ebf0ed5af8c5caf10378d2eada6ef29bd7bbd0d49079774a832349137b97b32`。
- 06.5 平台工作负载身份只读目录的 Keylo 实现提交为
  [`338c044e808eeb6c7737250f54167c78de53fc9f`](https://github.com/bruceblink/Keylo/commit/338c044e808eeb6c7737250f54167c78de53fc9f)。
  Console 配对提交为
  [`6658883549d26eabcf31e84fa577c15eebe90d49`](https://github.com/bruceblink/Keylo-console/commit/6658883549d26eabcf31e84fa577c15eebe90d49)。
  两个提交均已推送。配对 OpenAPI 为 `1.10.0`，共 113 个操作，原始文件 SHA-256 为
  `0a419ae1d9a4d23506594bc3c416808be6ee90d08e0f8ddcbc6e81ce35007393`。
- 06.5 平台证书签发策略只读目录的 Keylo 实现提交为
  [`9bd130cfe31dc4c20f0a1a347f103feb1faacfa3`](https://github.com/bruceblink/Keylo/commit/9bd130cfe31dc4c20f0a1a347f103feb1faacfa3)。
  首装权限测试修正提交为
  [`7402d810cff82ac3227ba0611a4fd838ca6d2821`](https://github.com/bruceblink/Keylo/commit/7402d810cff82ac3227ba0611a4fd838ca6d2821)。
  该提交补齐 06.3 的三项删除权限测试预期并注册 CI 测试，未修改运行授权。
  Console 配对提交为
  [`69f65b4a9ecac16e863579c9f93968b6511e8229`](https://github.com/bruceblink/Keylo-console/commit/69f65b4a9ecac16e863579c9f93968b6511e8229)。
  配对 OpenAPI 为 `1.10.0`，共 112 个操作，原始文件 SHA-256 为
  `59096f89d50d09f52cb04884426c8a9f0e4be3c6faef791f5c5dd894c102047f`。
- 06.5 平台信任域只读目录的 Keylo 实现提交为
  [`1323fabd63ab95d1d2d6fdccbf02beaeda16e98e`](https://github.com/bruceblink/Keylo/commit/1323fabd63ab95d1d2d6fdccbf02beaeda16e98e)。
  Console 配对提交为
  [`ba5f380dba49b5f4c461d8215858bcb4b9eae4ee`](https://github.com/bruceblink/Keylo-console/commit/ba5f380dba49b5f4c461d8215858bcb4b9eae4ee)。
  配对 OpenAPI 为 `1.10.0`，共 111 个操作，原始文件 SHA-256 为
  `d8efe274a82bd65666a6dfa67b0e626dbfe2ab26203af14f2a88c3dd7aaa93b5`。
- 06.5 平台证书只读目录的 Keylo 实现提交为
  [`5f52103e316f8b83da7c0d5bff9e5611c1a58256`](https://github.com/bruceblink/Keylo/commit/5f52103e316f8b83da7c0d5bff9e5611c1a58256)。
  Console 配对提交为
  [`df24fbd5e36ff1d376e2abf46ab354589343efb1`](https://github.com/bruceblink/Keylo-console/commit/df24fbd5e36ff1d376e2abf46ab354589343efb1)。
  配对 OpenAPI 为 `1.10.0`，共 110 个操作，原始文件 SHA-256 为
  `6a0366ff96223e372e798e7bffed648cb19f903fc96060dd8de4a13e0a4b0d93`。
- 06.5 平台身份源只读目录的 Keylo 实现提交为
  [`fed927d7265bacc21a4444720c55eecbb57b7b9d`](https://github.com/bruceblink/Keylo/commit/fed927d7265bacc21a4444720c55eecbb57b7b9d)。
  Console 配对提交为
  [`4716c92bcd2647bd827c994461c6b0235e80f2d1`](https://github.com/bruceblink/Keylo-console/commit/4716c92bcd2647bd827c994461c6b0235e80f2d1)。
  配对 OpenAPI 为 `1.10.0`，共 109 个操作，原始文件 SHA-256 为
  `3062ecd3fca3cf47db6629c538f85797b73e6703d3bd6d2bed009c3287549262`。
- 06.4 站内收件记录统计的 Keylo 实现提交为
  [`561b5fe20b31f8f91deefd34764f04d08a2bb5e0`](https://github.com/bruceblink/Keylo/commit/561b5fe20b31f8f91deefd34764f04d08a2bb5e0)。
  Console 配对提交为
  [`d36b4163d618c77f30c31b91ce2216d5fdfa0a08`](https://github.com/bruceblink/Keylo-console/commit/d36b4163d618c77f30c31b91ce2216d5fdfa0a08)。
  配对 OpenAPI 为 `1.10.0`，共 108 个操作，原始文件 SHA-256 为
  `f75c6f68cc7022b5fb8db7dfd5afd9f3a6b524e2b5460449736152510859a3bf`。
- 06.4 审计列表筛选的 Keylo 实现提交为
  [`568354c555855a140ce4d9e25d3621f1c785486d`](https://github.com/bruceblink/Keylo/commit/568354c555855a140ce4d9e25d3621f1c785486d)。
  Console 配对提交为
  [`8ec52e5154c1f51ece0701fe5d1e1853358147d4`](https://github.com/bruceblink/Keylo-console/commit/8ec52e5154c1f51ece0701fe5d1e1853358147d4)。
  配对 OpenAPI 为 `1.10.0`，共 108 个操作，原始文件 SHA-256 为
  `e7112101cf07c4944fff1ddddba5343306da3f63bbfd19a0400a52a831e058a3`。
- 06.3 组织公告归档审批的 Keylo 实现提交为
  [`38d0ee5cd4a7b7fe6aabe466060d2ea179e363a7`](https://github.com/bruceblink/Keylo/commit/38d0ee5cd4a7b7fe6aabe466060d2ea179e363a7)。
  Console 配对提交为
  [`b5c460100cf4a5b9ec4e0543e6c6ba18490e9391`](https://github.com/bruceblink/Keylo-console/commit/b5c460100cf4a5b9ec4e0543e6c6ba18490e9391)。
  配对 OpenAPI 为 `1.10.0`，共 108 个操作。原始文件 SHA-256 为
  `89b1b4414e7e1c984d6e721a767e0721bd6001603ac6e42e412a2c9ab76a99d3`。
- 06.3 组织字典任务目录的 Keylo 实现提交为
  [`0e10eeaebbc60620d59801428cf37e684ef830ce`](https://github.com/bruceblink/Keylo/commit/0e10eeaebbc60620d59801428cf37e684ef830ce)。
  Console 配对提交为
  [`75305272f155199dafa1e6c4ad18bd07f4931dcf`](https://github.com/bruceblink/Keylo-console/commit/75305272f155199dafa1e6c4ad18bd07f4931dcf)。
  配对 OpenAPI 为 `1.10.0`，共 104 个操作。原始文件 SHA-256 为
  `43621ed5392a35f8d838de4e4f85185e5dd66140f70d917dc9a80841beda9e43`。
- 06.3 组织字典导出结果清理的 Keylo 验收提交为
  [`97f05b773f9dde8f1e1d7831a9d68babac0cc52d`](https://github.com/bruceblink/Keylo/commit/97f05b773f9dde8f1e1d7831a9d68babac0cc52d)。
  Console 配对提交为
  [`b523a27ca46e58233cd931222df4ab0ecebce0ac`](https://github.com/bruceblink/Keylo-console/commit/b523a27ca46e58233cd931222df4ab0ecebce0ac)。
  配对 OpenAPI 为 `1.10.0`，共 103 个操作。原始文件 SHA-256 为
  `e7eae345b5eed7f260a85ba0954a85fcbd04c77c29578379240504819d201eb5`。
- 06.3 平台和组织字典删除的 Keylo 验收提交为
  [`ee72f22f1cfb2c0edf688aa8b0b47fdc436b23fa`](https://github.com/bruceblink/Keylo/commit/ee72f22f1cfb2c0edf688aa8b0b47fdc436b23fa)。
  Console 配对提交为
  [`bf26260bb008ff2e14635acd49297da3790bf5c2`](https://github.com/bruceblink/Keylo-console/commit/bf26260bb008ff2e14635acd49297da3790bf5c2)。
  配对 OpenAPI 为 `1.10.0`，共 102 个操作。远端原始文件 SHA-256 为
  `b9f34bd5f9e91e1085c5dae4f4da624351478f4354bd53dbab2ba28741b40c7e`。
- 06.3 组织文件删除的 Keylo 验收提交为
  [`f801baa62e36f9ed8df83fff225b213bbc92e247`](https://github.com/bruceblink/Keylo/commit/f801baa62e36f9ed8df83fff225b213bbc92e247)。
  Console 配对提交为
  [`da5d6cbfdffdb7d64bb0fd7a31e630cb19fffde5`](https://github.com/bruceblink/Keylo-console/commit/da5d6cbfdffdb7d64bb0fd7a31e630cb19fffde5)。
  配对 OpenAPI 为 `1.10.0`，共 100 个操作。原始文件 SHA-256 为
  `88619af6f68b7faf39745f62f51cfc1f9a872bc9941d08eea59785594e2ed87e`。
- 06.3 字典与字典任务筛选的 Keylo 验收提交为
  [889d5790167d237b681cfb394ae0be76c5f3a3e5](https://github.com/bruceblink/Keylo/commit/889d5790167d237b681cfb394ae0be76c5f3a3e5)。
  Console 验收提交为
  [f02fe3043a374a08e6848ba25fe91332b5057740](https://github.com/bruceblink/Keylo-console/commit/f02fe3043a374a08e6848ba25fe91332b5057740)。
  配对 OpenAPI 版本为 `1.10.0`，共 99 个操作。规格提交为
  [6d8340c548262d3d410bcf4c5c83223524758c96](https://github.com/bruceblink/Keylo/commit/6d8340c548262d3d410bcf4c5c83223524758c96)，
  原始文件 SHA-256 为 `9ffa5d723d2b3147a178f891334f3d20d87b296891c50611c780f0c4141eff50`。
  两个验收提交均晚于下列已发布版本。
- 06.2 个人工作区页面标签的 Keylo 提交为
  [`7e0c3cf372a1921d5f7917d3bb11244d8de6efd2`](https://github.com/bruceblink/Keylo/commit/7e0c3cf372a1921d5f7917d3bb11244d8de6efd2)。
  产品 OpenAPI 版本为 `1.10.0`，共 99 个操作，原始文件 SHA-256 为
  `a7780a232dd4044205181794fa92a6d2be362a4969db6e4bf58cf19d5e894f8d`。
  配套 Console 提交为
  [`fb6795c943df91cdcbdc2576bc8eb4f1b839f03d`](https://github.com/bruceblink/Keylo-console/commit/fb6795c943df91cdcbdc2576bc8eb4f1b839f03d)。
  两个提交均晚于下列已发布版本。
- [v3.0.0-rc.3](https://github.com/bruceblink/Keylo/releases/tag/v3.0.0-rc.3) 已于 2026-12-27 公开为预发布版本。精确源码为
  [`7bd18e24774ddca117e894b0ab8ff6fdb1aea9cd`](https://github.com/bruceblink/Keylo/commit/7bd18e24774ddca117e894b0ab8ff6fdb1aea9cd)。
  Git Tag 为未签名附注标签。GHCR linux/amd64 digest 为
  `sha256:bf6db1735b572d11f34196797756f366785ef3db5da9e416b8488c4adb05ea02`。
  v、无 v 和源码 SHA 标签一致，四个附件已核验，Cosign 本机验签通过。
  [PR #107](https://github.com/bruceblink/Keylo/actions/runs/52093355702) 与
  [main](https://github.com/bruceblink/Keylo/actions/runs/52095210215) 四项 CI 均成功。
  [发布运行](https://github.com/bruceblink/Keylo/actions/runs/52097202615)单独记录。该记录形成时的稳定版为 `v2.2.0`，生产部署未执行。
- 消息中心后端提交为
  [`66e77fe0154491b4ad26531148802084aa0b62f9`](https://github.com/bruceblink/Keylo/commit/66e77fe0154491b4ad26531148802084aa0b62f9)。
  产品 OpenAPI 版本为 `1.10.0`，共 97 个操作，原始文件 SHA-256 为
  `5934925aea7133245b36675ef1a5fdbd1766ee00833dbb5d2f871aff6a1a3290`。
  消息中心配对 Console 提交为
  [`703f80d372bcd450efc61de9e0c4b5aebc5838f1`](https://github.com/bruceblink/keylo-console/commit/703f80d372bcd450efc61de9e0c4b5aebc5838f1)。
  独立 [Console v0.1.0-rc.1](https://github.com/bruceblink/Keylo-console/releases/tag/v0.1.0-rc.1)
  于 2026-12-27 发布，最终提交为
  [`47bbd0b1e21578b5812015177e014ae547af0143`](https://github.com/bruceblink/Keylo-console/commit/47bbd0b1e21578b5812015177e014ae547af0143)，
  与 Keylo `v3.0.0-rc.3` 配套。源码和许可入口指向对应版本。
  后台无头模拟页面测试 143/143，真实接口和解压静态包验收通过。
  三个附件回读一致，两个压缩包的 SHA-256 校验通过。未部署。
- 06.1 个人账户资料的配对提交为 Keylo
  [`9ea7cd655104099563caad38b332fff285b8cfc2`](https://github.com/bruceblink/Keylo/commit/9ea7cd655104099563caad38b332fff285b8cfc2)
  和 Console
  [`29e8df39d80a34ac0c0d19be2ccb8862291d0e62`](https://github.com/bruceblink/Keylo-console/commit/29e8df39d80a34ac0c0d19be2ccb8862291d0e62)。
- 06.1 组织部门的配对提交为 Keylo
  [`3a8cbb2403e65d0fcaf23eb8aaf01287fafa714e`](https://github.com/bruceblink/Keylo/commit/3a8cbb2403e65d0fcaf23eb8aaf01287fafa714e)
  和 Console
  [`81c5d69b1246b7d52245251ec1d0c5949171a236`](https://github.com/bruceblink/Keylo-console/commit/81c5d69b1246b7d52245251ec1d0c5949171a236)。
- 06.1 组织自定义角色启停的配对提交为 Keylo
  [`777c80a7dc30b0e8868cd05df772b4c1357b4b75`](https://github.com/bruceblink/Keylo/commit/777c80a7dc30b0e8868cd05df772b4c1357b4b75)
  和 Console
  [`776636f8c8846d57fd9d9ac6d4e9ec464a068dec`](https://github.com/bruceblink/Keylo-console/commit/776636f8c8846d57fd9d9ac6d4e9ec464a068dec)。
- D2 前的 Keylo 基线为
  [`cbc4a3bd9763047da78d8dc4d3d95e91781200a3`](https://github.com/bruceblink/Keylo/commit/cbc4a3bd9763047da78d8dc4d3d95e91781200a3)。
  登录尝试采集由此前的 `673c7275b462ee6eb811790c8d6607e9fa24018a` 验收。
- D2 的 Keylo 提交为
  [`5a8d4cafb42a17e17f6b5c26ee53e36d831f002f`](https://github.com/bruceblink/Keylo/commit/5a8d4cafb42a17e17f6b5c26ee53e36d831f002f)。
  配对 Console 提交为
  [`91944b3fae090d9929a2e0a1889f4a82b3b8ad56`](https://github.com/bruceblink/Keylo-console/commit/91944b3fae090d9929a2e0a1889f4a82b3b8ad56)。
- D3 配对提交为 Keylo
  [`80ce23f47819daf27b608f424727d9ad25e9a825`](https://github.com/bruceblink/Keylo/commit/80ce23f47819daf27b608f424727d9ad25e9a825)
  和 Console
  [`7f4788a0bd73a0dcfb1110f50cfc6314d30620ed`](https://github.com/bruceblink/Keylo-console/commit/7f4788a0bd73a0dcfb1110f50cfc6314d30620ed)。
- D4 配对提交为 Keylo
  [`36c59b797f39cca26eb279b7a023eff2bc2af9fb`](https://github.com/bruceblink/Keylo/commit/36c59b797f39cca26eb279b7a023eff2bc2af9fb)
  和 Console
  [`fe0ade4295c585b4e83c0f0d6c4e0b7a89a4c24a`](https://github.com/bruceblink/Keylo-console/commit/fe0ade4295c585b4e83c0f0d6c4e0b7a89a4c24a)。
- 06.1 组织成员只读详情的 Console 配对提交为
  [`db580d67f852d576881327ecf05725859cf0902a`](https://github.com/bruceblink/Keylo-console/commit/db580d67f852d576881327ecf05725859cf0902a)。
  当时 Keylo 运行时代码和 OpenAPI 固定在 D4 的 `36c59b797f39cca26eb279b7a023eff2bc2af9fb`。
- 06.1 全局账号只读列表和详情的配对提交为 Keylo
  [`4364cbf525f92fb49b67dc82d0ba393f42ecf913`](https://github.com/bruceblink/Keylo/commit/4364cbf525f92fb49b67dc82d0ba393f42ecf913)
  和 Console
  [`b6bd058802b2a01237ed73dfa459ba291274c5a6`](https://github.com/bruceblink/Keylo-console/commit/b6bd058802b2a01237ed73dfa459ba291274c5a6)。
- 06.1 全局账号启停的配对提交为 Keylo
  [`82b7f4c5a9f0d00842623df412e944f69cbf4a4f`](https://github.com/bruceblink/Keylo/commit/82b7f4c5a9f0d00842623df412e944f69cbf4a4f)
  和 Console
  [`31752ffee58f60158de5f62961d35614dfa0acd7`](https://github.com/bruceblink/Keylo-console/commit/31752ffee58f60158de5f62961d35614dfa0acd7)。
- 06.1 组织角色详情和直接关联成员的配对提交为 Keylo
  [`fc69326e1aa1768196da859d18c7fc7577bfca2e`](https://github.com/bruceblink/Keylo/commit/fc69326e1aa1768196da859d18c7fc7577bfca2e)
  和 Console
  [`31e710273cfd632f07fb3fff13eb773ad9c6afbd`](https://github.com/bruceblink/Keylo-console/commit/31e710273cfd632f07fb3fff13eb773ad9c6afbd)。
- 06.1 组织专属角色归属和成员授权的配对提交为 Keylo
  [`3d202db43c6560f332952b44b97de3983a0e0e6c`](https://github.com/bruceblink/Keylo/commit/3d202db43c6560f332952b44b97de3983a0e0e6c)
  和 Console
  [`c693290a9c18c0b1fb3a53f789b3ee4d65bd9462`](https://github.com/bruceblink/Keylo-console/commit/c693290a9c18c0b1fb3a53f789b3ee4d65bd9462)。
- 06.1 组织自定义角色创建的配对提交为 Keylo
  [`da969e2ebe7c0c4facb373cdc0b727aa1f8ab205`](https://github.com/bruceblink/Keylo/commit/da969e2ebe7c0c4facb373cdc0b727aa1f8ab205)
  和 Console
  [`03dfdf6a17d6857f73d1d3458e86e2b0cbe052f8`](https://github.com/bruceblink/Keylo-console/commit/03dfdf6a17d6857f73d1d3458e86e2b0cbe052f8)。
- 06.1 组织自定义角色编辑的配对提交为 Keylo
  [`85ddd858dabf7ee5309d571ea1a214e77fdd123e`](https://github.com/bruceblink/Keylo/commit/85ddd858dabf7ee5309d571ea1a214e77fdd123e)
  和 Console
  [`3ff099276efa03ff9877516bf68d4eeb3eb3f92d`](https://github.com/bruceblink/Keylo-console/commit/3ff099276efa03ff9877516bf68d4eeb3eb3f92d)。
  Keylo 运行时代码提交为 `bf9aeb16b4c06f66f533c61d163b0db3826846e2`。
- Keylo 纯后端增量为
  [`01dabed7c169bc315ec8650659b14df3c3e9182e`](https://github.com/bruceblink/Keylo/commit/01dabed7c169bc315ec8650659b14df3c3e9182e)。
  Console 配对提交为
  [`cc4c58497a3431650934c47099e8c28ca38a6f41`](https://github.com/bruceblink/Keylo-console/commit/cc4c58497a3431650934c47099e8c28ca38a6f41)。
  此增量保留相同 OpenAPI。
- 06.1 个人账户资料配对基线的产品 OpenAPI `info.version` 为 `1.10.0`，规范版本为 `3.1.0`，
  共 94 个操作。该版原始文件 SHA-256 为 `e23b17f0e7e9e5e2bf13f99ed0b817f0363670337438ddf30a3985ff5d4ca872`。
  组织部门配对的 92 个操作的原始文件 SHA-256 为 `ab71c12a4a97c0c53f8ef52ed4c103f6e316893e12aff8ccffbc058bc2be0602`。
  角色启停配对的 87 个操作的原始文件 SHA-256 为 `dc1545fe0b8a7270e31fd21b61076ed96eb47b6227454f494ec080f637df4c32`。
  角色编辑配对的 86 个操作的原始文件 SHA-256 为 `b3ddfb273275890eb66e77e1ea39485a2df0002838c5b6056bf649a0e1eb21ab`。
  角色创建配对原始文件 SHA-256 为 `c4cc4a91ac129036d8bc4c12727d2f99906a5d648f15543f03be4ef2f6d2df14`。
  专属角色归属配对原始文件 SHA-256 为 `239e0580c75a5670eea7e96cfb1e6571cbc3fb3b1350438add8360f563a6ce03`。
  组织角色详情配对原始文件 SHA-256 为 `022cf9adff9338217a32edeb0bd0a8eb8fabb6d4f79b864d3230328eb62d4459`。
  全局账号启停配对原始文件 SHA-256 为 `73e80cfcacc0fd6621ed98830ddf754f0e4f24105e52e395bcb9ca26d7bb6676`。
  全局账号只读配对原始文件 SHA-256 为 `f20d5ad73d63d59827a128da4d85e316b8a6f31b1e5bddbd35240019ea07c59e`。
  D4 配对原始文件 SHA-256 为 `08e61b09bf86e634e85a3bd6ecfadcc487f40f250146ae8c8325c1a80c358b55`。
  D3 配对原始文件 SHA-256 为 `e24dc3565569357aa7619853ae7d8c517566e9cb758621747e914e73be9671f7`。
  后续保持版本号，每次验收后同步双仓提交和原始文件摘要。Console 直接使用 Rust API，不做旧接口映射。
- D2 本机配对使用 OpenAPI `1.10.0`。平台与组织登录统计读取已完成本机验收。
- 安装、会话、组织成员与角色、审计、字典、参数、公告、文件、字典任务及公告审批
  已有各自的本机配对证据。其范围以对应历史记录为准。
- D1 已验证平台和组织审计看板的计数、趋势、管理用户、模块排行及关键动态。
  同会话撤权、恢复和长组织名已有本机真实浏览器证据。
- D2 已验证登录尝试采集、迁移、故障处理、真实登录及统计读取页面。
- D3、D4 和 06.1 组织成员详情、全局账号查询及启停、组织角色详情和直接关联成员
  管理、组织专属角色归属及成员授权、角色创建和编辑已完成对应本机验收。
  Keylo 已移除内置网页。组织自定义角色启停、组织部门和个人账户资料已完成本机验收。
  06.2 已完成消息收件记录、列表、详情、已读和星标的本机配对验收。
  个人工作区页面标签的验收记录见本阶段。后续按计划核对搜索、筛选、分页和详情的剩余范围。

## 3. 线性实施顺序

### 01 至 05：已验收的本机基础

01 完成产品职责、品牌与接口设计。02 完成安装、登录、二次验证、组织选择和退出。
03 完成组织成员、角色、邀请、操作回执和审计。
04 完成平台与组织字典、参数、公告和工作台。
05 完成组织文件、字典 CSV 导入导出和公告发布审批。
这些结论只适用于已记录的配对版本和测试范围。

### D1：审计看板

已完成本机配对范围。看板使用审计记录和统一 UTC 时间窗，支持 7 天、30 天及
13 周。摘要复用分段计数，显示首次峰值，零记录单独显示。
平台与组织分别授权。历史覆盖未知时明确提示，数据表保留键盘访问。
平台同会话撤权和组织撤权分别有真实接口证据。

### D2：登录统计

采集记录已通过本机验收，每次通过入口限流的密码提交最多产生
一条尝试。未知账号不填用户 ID。MFA 成功关联原尝试，敏感操作复验和组织切换
不新增登录。会话确认有效后写入实际组织与租户。写入失败时不交付会话，
并尝试撤销未交付的会话。

平台与组织统计读取 API 和 Console 页面已完成本机配对验收。

1. 固定成功率分母、失败和待验证状态、活跃登录用户去重、粗分设备统计及
   UTC 时间窗。平台接口要求专用 `platform.login_statistics.read` 权限，
   汇总整套 Console 已记录的 `success`、`failed`、`locked`、`unavailable` 终态，
   包含组织成功记录。成功率以四类终态总数为分母。
2. 组织接口要求 `organization.login_statistics.read`，只读取归属当前组织的
   成功记录，禁止跨组织汇总，不提供组织失败率。分母为空时显示无样本。
   有终态且成功数为零时，平台成功率显示 0%。
3. 历史覆盖为 `unknown`，不为迁移前数据补造登录记录。当前没有自动清理策略，
   查询时间窗不代表保留期限。无样本返回 `null`，有终态但成功数为零返回 0%。
4. 授权与查询共享事务快照，撤权在下一次请求生效。聚合语句超时为 3 秒，
   超时返回 503。连接获取和授权检查不在该语句超时内。
5. 本机 `cargo fmt --all -- --check`、`cargo clippy --locked --workspace --all-targets -- -D warnings`
   和 `cargo build --locked` 通过。API 规格 49/49，真实 PostgreSQL 登录统计及
   查询超时测试 2/2。Console 的 `pnpm run check:static`、`pnpm build` 通过，单测 2005 通过、
   77 跳过，Chromium 组件测试 2/2，真实 headed 登录统计测试 2/2。
   已检查 headed 截图。当前未取得独立原生窗口人工观察证据。

### D3：字典任务健康

已完成组织字典导入导出统计。按 `created_at` 选择 UTC 时间窗，统计读取时的当前状态。
成功率分母只含成功和失败。排队、运行和取消单独计数，历史状态不保存。
迁移 `20261227200000` 已验证测试库重复执行及部分执行后恢复。

本机 Rust 格式、全目标严格 Clippy 和构建通过。`cargo test --locked --lib keylo_console::` 56/56，
API 规格 50/50，真实 PostgreSQL 工作台测试 1/1。测试覆盖导出 worker、跨组织拒绝、
锁表超时返回 503 及恢复。仅有统计权限的成员访问任务列表、详情和结果均返回 403。

Console 静态检查和构建通过，保留一条既有警告。本机显式配对 CI 原始文件测试 80/80，
全量单测 2009 通过、77 跳过，Chromium 组件 5/5，模拟请求 E2E 92/92。
真实有界面 Chromium 安装和 D3 各 1/1。D3 验证导出分母 2、成功率 50%、取消 1，
导入成功率 0%，并验证周期切换、撤权和恢复。以上为本机结果，未验证生产或 GitHub CI。

### D4：健康诊断

已完成本机配对验收。组织接口需要 `organization.members.read`，只统计当前组织
可见成员，启用状态沿用成员列表的成员、主体及账号规则。无可见成员时启用率为
`null`。平台接口需要 `platform.audit.read`，数据库和缓存连接检查只反映当前
技术状态。缓存未启用和连接失败分别显示。D4 当时缺少通知触达和回调交付记录，也
未配置目标阈值。06.4 已补齐站内收件写入统计，Webhook 交付仍等待真实数据来源。
页面显示当前可用指标、实际人数和观测时间，保留文字说明。
D4 没有数据库迁移。

本机 `cargo fmt --all -- --check`、`cargo clippy --locked --workspace --all-targets -- -D warnings`
和 `cargo build --locked` 通过。`cargo test --locked --lib -- --test-threads=1`
472 通过、13 忽略，API 规格测试 53/53。Docker PostgreSQL 17.12 和 Redis 8.6.2
的 `keylo_console_workbench` 测试 1/1，覆盖缓存禁用、故障和正常状态，以及授权锁
等待 500 毫秒后返回 503 和恢复。未单独触发 3 秒聚合超时。

Console 静态检查和构建通过，静态检查保留一条既有警告。单测 2017 通过、77 跳过，
明确远端配对规格测试 84/84，Chromium 组件测试 11/11，模拟请求 E2E 94/94。
真实有界面 Chromium 安装、D4 三项及平台原撤权回归通过。组织和平台同会话撤权
与恢复、独立登录权限、320 像素深浅色页面均已验证并检查截图。未验收生产环境或
GitHub CI。本机未安装 Gitleaks。

### 06：管理台产品能力补齐

看板阶段完成后，按以下顺序逐项验收。

1. 用户与组织成员详情、账号状态、角色、部门和个人账户。区分全局账号与组织成员。
   写入检查当前权限、强 ETag、最后管理员保护和跨租户拒绝。
2. 消息与个人工作区。先实现真实收件人记录和已读状态，再开放通知入口。
   补齐标签、搜索、筛选、分页和详情的权限与恢复行为。
3. 字典、参数、文件、任务与审批的剩余管理能力。先核对引用和保留规则，
   再开放删除、清理、任务目录及新审批业务。禁止任意脚本执行。
4. 审计与运维监控。使用真实状态和受限查询。Webhook 只在有明确消费者时独立验收。
5. 身份源、证书、私有 CA 和工作负载身份。先开放只读清单，再逐项接入已验收的
   敏感操作。可选 AI 助手最后验证真实执行、人工确认与审计。

#### 06.1 组织成员只读详情

Console 通过成员名按需调用 `getOrganizationMember`。接口使用当前组织的
`organization.members.read`，仅返回成员 ID、用户 ID、用户名和成员状态。
成员状态不代表全局账号状态。无角色读取权限的成员仍可查看基本详情。首次展开在
React StrictMode 下只发送一次请求。不可见成员返回 404，撤权返回 403 后清除详情，
恢复权限后可重新读取。关闭详情保留列表分页并将焦点送回入口。

`cargo test --locked --test keylo_console_api_spec` 53/53 通过。Docker PostgreSQL 17.12
的 `keylo_console_organization` 中 `organization_reads_acceptance` 1/1 通过。
Console 静态检查和构建通过，保留一条既有警告。配对规格与组织客户端测试 95/95，
单测 2021 通过、77 跳过，Chromium 组件测试 6/6，模拟请求 E2E 99/99。
真实 Chromium 安装、准备、详情和导航历史通过，详情布局在 320 像素和桌面截图复验通过。
本机未安装 Gitleaks，尚未验收生产环境或 GitHub CI。

#### 06.1 全局账号只读列表和详情

平台使用独立的 `platform.accounts.read` 权限，跨组织读取所有用户账号。
列表支持分页、用户名或用户 ID 搜索，以及状态和账号类别筛选。详情按需读取。
仅返回账号 ID、用户名、类别和状态。状态只反映 `users.active`，不表示登录可用性，
也不代表组织成员或主体状态。撤权后清除详情，恢复权限后可重新读取。

Keylo 格式、严格 Clippy 和构建通过。库测试 475 通过、13 忽略，规格测试 56/56，
测试准备单元 6 通过、3 忽略。本机 Docker PostgreSQL 17.12 的 55432 端口使用
`keylo_console_platform_accounts` 和组织读取测试，各 1/1 通过，包含迁移重跑。
新增迁移 `20261227210000_add_console_platform_accounts_read.sql`。

Console 静态检查和构建通过，保留一条既有警告。单测 2029 通过、77 跳过，
真实远端配对 87/87，浏览器组件 9/9。模拟请求端到端测试首轮两项操作回执用例
在前端热更新期间失败，停止编辑后原样全量复跑 102/102。
有界面 Chromium 安装、平台账号撤权与恢复、原平台撤权及 D4 健康测试 4/4 通过。
已核验 1647 和 320 像素布局及详情截图。生产环境和 GitHub CI 尚未验收，
本机未安装 Gitleaks。

新增权限迁移不可改写。回退须协调 Keylo 和 Console 两仓版本，并保留已落库的迁移。

#### 06.1 全局账号启用与停用

写入要求当前有效内部员工同时持有 `platform.accounts.read` 和
`platform.accounts.write`。后端检查强 ETag，保护最后一名平台或组织管理员，拒绝自停用。
需要时完成二次验证，使用原操作 ID 重试。状态变更、审计和回执在同一事务提交。
停用撤销旧会话和验证请求。重新启用后旧会话仍然失效。
回退须协调两仓版本，保留已执行的迁移。回退不会恢复旧会话，也不会自动启用账号。
新增权限迁移为 `20261227220000_add_console_platform_accounts_write.sql`。

Rust 格式、严格 Clippy 和构建通过。库测试 482 通过、13 忽略，规格测试 59/59，
浏览器测试准备的常规测试 6 通过、3 忽略。Docker PostgreSQL 17.12 的 55432
和 Redis 8.6.2 的 56380 用于本机验收。账号状态集成测试 1/1，相关回归 13/13，
覆盖并发、审计失败回滚、TOTP、锁冲突重试、跨租户拒绝和迁移重跑。

Console 静态检查、构建和两项 E2E 入口的严格 TypeScript 检查通过，保留一条既有警告。
单测 2035 通过、77 跳过，远端配对 89/89，组件测试 18/18，模拟请求 E2E 106/106。
修正测试辅助类型后，账号相关 E2E 复验 7/7。真实 Chromium 安装、账号启停和目录撤权恢复
3/3 通过，核验旧会话两次返回 401、新登录正常，以及回执和审计。1647 和 320 像素截图已核验。
生产环境和 GitHub CI 未验收，本机未安装 Gitleaks。

#### 06.1 组织角色详情和直接关联成员

`getOrganizationRole` 使用当前组织的 `organization.roles.read` 读取可见角色。
`listOrganizationRoleMembers` 还要求 `organization.members.read` 和
`organization.members.roles.read`。接口只分页返回当前组织直接绑定该角色的用户成员。
Console 从角色详情进入关联成员列表。链接必须匹配当前组织。撤权后清除受限数据。
成员角色写入复用现有接口，继续检查权限、可委派范围和版本，并记录审计及操作回执。
当时角色定义全局共享，组织只能读取定义。本轮没有新增迁移。回退须协调两仓版本，
成员角色变更仍按现有审计和回执处理。

Rust 格式、严格 Clippy 和构建通过。库测试 484 通过、13 忽略，规格测试 61/61。
本机 Docker PostgreSQL 17.12 的 55432 端口用于组织、变更和账号状态集成测试，4/4 通过。
Console 静态检查、构建和 E2E 严格类型检查通过，保留一条既有警告。降低并发后，
单测 2041 通过、77 跳过。远端配对 91/91，浏览器组件 19/19，模拟请求 E2E 111/111。
有界面 Chromium 安装、角色详情和成员详情 3/3 通过，验证角色移除与恢复、撤权和
键盘焦点。已核验 1647 和 320 像素截图。临时数据库和角色已清理。
本机未安装 Gitleaks。GitHub CI 和生产环境尚未验收。

#### 06.1 组织专属角色归属和成员授权

迁移 `20261227230000` 为角色增加 `owner_organization_id` 和组织角色显示名。
共享角色保持原有归属。组织专属角色不能转移、解除归属或跨组织绑定。
成员角色写入沿用现有接口，检查当前组织、成员角色写权限、版本和审计回执。
可委派的专属角色须包含非空产品权限，且权限均在操作者当前权限范围内。
可委派的专属角色不得包含 `organization.members.roles.write`。不满足条件的角色
只读，成员会话不会从专属角色获得成员角色写权限。当时角色定义和权限仅由
数据库表属主在受控准备时写入。运行角色须在授权事务中设置组织标记和对应租户范围。
回退须协调双仓版本并保留迁移、角色绑定及审计记录。旧版不能假定可安全管理已有专属角色。

Rust 格式、严格 Clippy 和构建通过。库测试 488 通过、13 忽略，规格测试 62/62，
浏览器准备测试 6 通过、3 忽略。Docker PostgreSQL 17.12 的 55432 端口通过受限角色
集成测试 6/6，覆盖迁移重跑、同租户跨组织、跨租户、越权、会话、回放和审计。
Console 静态检查、构建和 E2E 严格类型检查通过，保留一条既有警告。
`pnpm test --maxWorkers=3` 共 2050 通过、77 跳过。远端配对 92/92，组件 21/21，
模拟请求 E2E 111/111。有窗口 Chromium 安装、专属角色授权和撤销、原角色详情及成员详情
4/4 通过。原普通成员会话的参数接口依次返回 403、200、403。已核验 1647 和 320 像素截图。
临时数据库和角色已清理。本机未安装 Gitleaks。GitHub CI 和生产环境尚未验收。

#### 06.1 组织自定义角色创建和可委派权限目录

迁移 `20261228000000` 增加 `organization.roles.create`，默认仅授予内置组织管理员。
创建和读取权限目录同时要求 `organization.roles.read`。目录只返回当前主体持有的
可委派产品权限，排除角色创建和成员角色写权限。创建请求检查名称、权限范围和
组织内名称唯一性。创建后的角色暂不绑定成员，成员授权沿用原流程。

创建要求浏览器来源、防伪令牌和操作 ID。需要二次验证时返回 428，验证后使用原操作 ID
和正文提交证明。角色、权限、审计和回执在同一事务提交。重复请求返回原结果，
名称重复或操作 ID 冲突返回 409。审计读取要求审计和角色读取权限，回执读取要求
角色创建和读取权限。回退须协调两仓版本，保留已执行迁移、角色、绑定和审计记录。
回退前核查旧版对已有专属角色的处理。

Rust 格式、严格 Clippy 和构建通过。库测试 491 通过、13 忽略，规格 64/64，
浏览器准备测试 6 通过、3 忽略。Docker PostgreSQL 17.12 的 55432、Redis 8.6.2 的
56380 和 Mailpit v1.21.8 的 11026/18026 用于本机验收。集成测试 10/10 通过，
覆盖安装、邀请、成员角色、归属约束和迁移重跑、工作台及账号状态。

Console 静态检查、构建和 E2E 严格类型检查通过，保留一条既有警告。
`pnpm test --maxWorkers=3` 共 2068 通过、77 跳过。远端配对 94/94，组件 24/24，
模拟请求 E2E 116/116。修正权限区滚动后，构建、静态检查、组件和创建专项模拟
5/5 已复验。有窗口 Chromium 真实测试 5/5 通过，已核验 1647 和 320 像素下
勾选权限后的布局及截图。普通成员原会话的参数接口依次返回 403、200、403。
临时数据库、账号、Redis 键和服务已清理。未运行生产验收或 GitHub CI，本机未安装 Gitleaks。

#### 06.1 组织自定义角色编辑

迁移 `20261228010000` 增加 `organization.roles.write`，默认仅授予内置组织管理员。
自定义角色不能获得或委派角色写权限。编辑信息返回角色、当前主体可委派的权限目录和
直接关联成员数量。强 `ETag` 覆盖角色定义、可委派目录以及直接成员身份和状态。
即使成员数量不变，成员身份变化也会使版本失效。

读取和写入均核对角色写入、角色读取、成员读取、成员角色读取和写入权限。
原有及新权限均须在主体可委派范围内。内置、共享和其他组织角色返回 404，越权返回 403。
写入要求强 `If-Match`、浏览器来源、防伪令牌和操作 ID。缺少版本返回 428，版本冲突
返回 412，名称或操作 ID 冲突返回 409。需要二次验证时使用原操作 ID、版本和正文重试。
更新不改变成员绑定。角色、权限、`role.replace` 审计和回执在同一事务提交。
审计、工作台和看板将该事件归入成员管理。结果未知时先查询原操作回执。
回退须协调两仓版本，保留迁移、角色、绑定、审计和回执。回退前核对旧版权限处理。

Rust 格式、严格 Clippy 和构建通过。库测试 495 通过、13 忽略，规格 66/66。
浏览器准备测试 6 通过、3 忽略。本机 Docker 数据库集成测试 11/11 通过。
Console 静态检查、构建和 E2E 类型检查通过。单测 2090 通过、77 跳过，配对规格
96/96，模拟请求 E2E 121/121，组件测试 26/26。真实无头浏览器测试 6/6 通过。
已核验 1647 和 320 像素截图中的长用户名和列分隔线。普通成员原会话的参数接口
在授权前、授权后和撤权后依次返回 403、200、403。未运行生产验收或 GitHub CI。

#### 06.1 组织自定义角色启用与停用

迁移 `20261228020000` 为角色增加启停状态。仅当前组织的自定义角色可启停。
`PUT /api/v1/organizations/{organization_id}/roles/{role_id}/status` 使用强 `If-Match`、
操作 ID、防伪令牌和按需二次验证。沿用角色编辑的五项权限检查。状态不变时版本不变。
停用保留已有绑定和权限定义，禁止新增绑定及编辑。有效权限和资源查询排除停用角色。
启用后原绑定重新生效。状态、版本、`role.disable` 或 `role.enable` 审计和回执在同一事务提交。
成员变化或版本过期返回 412，结果未知时先查询原操作回执。

Rust 格式、严格 Clippy 和构建通过。库测试 495 通过、13 忽略，规格 68/68，
浏览器准备测试 6 通过、3 忽略。Docker PostgreSQL 集成测试 12/12，既有授权回归 7/7。
Console 静态检查、构建和 E2E 类型检查通过，静态检查保留一条既有警告。
单测 2106 通过、77 跳过，配对 98/98，组件 56/56，模拟请求 E2E 128/128。
后台无头真实浏览器测试 7/7 通过。普通成员原会话的参数接口依次返回
403、200、403、200、403。已核验 1647 和 320 像素截图，临时库和角色已清理。
本机未安装 Gitleaks。未执行旧模板 4173 测试、压测或生产验收，未监听 GitHub CI。

回退须协调两仓版本并保留迁移、绑定、审计和回执。回退前须核对旧代码不会重新授予
已停用角色的权限，先在隔离库验证。

#### 06.1 组织部门管理

迁移 `20261228030000` 增加部门版本和产品权限，`20261228031000` 增加上级部门索引。
`organization.departments.read` 用于查询，写入还需 `organization.departments.write`。
Console 支持部门列表、筛选、详情、新建、编辑和启停。服务按当前组织隔离数据，
禁止将已停用的部门设为上级，禁止形成层级循环。仍有启用下级的部门不能停用。停用后可重新启用。
强 `ETag` 覆盖部门版本、上级名称和下级数量。写入使用按需二次验证、审计和操作回执。
回退须协调两仓版本，保留部门数据、迁移、审计和回执。

Rust 格式、严格 Clippy 和构建通过。库测试 498 通过、13 忽略，规格 70/70，
浏览器准备测试 6 通过、3 忽略。Docker PostgreSQL 17.12 集成测试 15/15，
既有部门与岗位回归 4/4。
Console 静态检查、构建和 E2E 类型检查通过，静态检查保留一条既有警告。
单测 2111 通过、77 跳过，配对 100/100，组件 64/64，模拟请求 E2E 133/133。
后台无头真实浏览器测试 2/2 通过，覆盖安装与会话、部门流程和普通成员访问返回 403。
已核验 1647 和 320 像素截图。首轮角色编辑测试超时，单独复验 3/3 通过。
修复部门停用误用公告提示后，全量模拟请求测试通过。
本轮临时资源已清理。本机未安装 Gitleaks。未执行旧模板 4173 测试、压测或生产验收，
未监听 GitHub CI。

#### 06.1 个人账户资料

迁移 `20261228040000` 保存个人显示名和单调版本。登录用户名保持不变。
`GET /api/v1/account/profile` 返回本人资料和安全状态。
`PUT /api/v1/account/profile` 修改显示名，提交 `null` 恢复默认。
Console 只展示邮件验证、TOTP 和通行密钥状态。有效会话可读取和修改本人资料，
无需选择组织。写入检查防伪令牌、来源、强版本、操作 ID 和按需二次验证。
写入结果不保存显示名。客户端重新读取资料，结果未知时查询本人操作回执。
`account.profile.replace` 记入平台审计，目标为本人账号。
回退须协调双仓版本，保留迁移、个人设置、审计和回执。

Rust 格式、严格 Clippy 和构建通过。库测试 501 通过、13 忽略，规格 72/72，
浏览器准备测试 6 通过、3 忽略。Docker PostgreSQL 17.12 集成测试 24/24 通过，
覆盖跨账号、独立 IAM 模式回执、二次验证、并发、回滚和注销。
Console 静态检查、构建和 E2E 类型检查通过，静态检查保留一条既有警告。
单测 2117 通过、77 跳过，配对 102/102，组件 70/70，模拟请求 E2E 137/137。
后台无头真实浏览器测试 2/2 通过，覆盖安装、会话、修改显示名、切换组织、
重新登录、其他账号隔离和恢复默认。已核验 1647、320 像素截图及 375 像素窄屏用户名去重。
临时库和账户已清理。本机未安装 Gitleaks。未执行旧模板 4173 测试、压测或生产验收，
未监听 GitHub CI。

#### 06.2 消息中心

平台和组织公告在直接发布或审批执行的同一事务内，为发布时符合条件的有效用户创建收件记录。
组织公告要求有效组织成员关系。面向管理员的公告还要求对应范围的发布权限，权限检查遵循现有
角色继承和角色停用规则。新加入的用户不会收到历史公告，迁移不补造旧记录。

`GET /api/v1/inbox/messages` 支持分页、标题或正文搜索、已读状态、范围和星标筛选。
未读数只统计当前可见消息，不随筛选变化，也不表示公告送达率。未选择组织时只返回平台消息。
选择组织后可返回平台和本组织消息。详情返回纯文本正文，不改变已读状态。

`PUT /api/v1/inbox/messages/{message_id}/state` 更新本人已读和星标状态。写入检查来源、
防伪令牌、强 `If-Match` 和操作 ID。版本冲突返回 412，重复请求使用原操作 ID 查询或重试。
状态、审计和操作回执在同一事务提交。状态无变化时不推进版本。个人状态不计入平台或组织管理活动。

读取和写入均核对当前用户、所选组织、租户、实时权限、公告版本、发布状态和有效时间窗。
时间窗包含开始时刻，不包含结束时刻。撤回、过期或撤权后，消息和对应个人回执不可读。
重新发布生成新版本及独立收件记录。数据库行级安全策略限制本人和当前组织的记录范围。

迁移 `20261228050000` 建立收件记录与唯一约束，`20261228051000` 限制所选组织和租户。
回退须协调两仓版本，保留迁移、收件状态、审计和回执。旧版本连接新数据前应先完成
隔离库兼容性核查。无法安全降级时按已验证的备份恢复，评估恢复点之后的写入损失。

Rust 库测试 504 通过、13 忽略，API 规格 74/74，浏览器测试数据准备测试 6 通过、3 忽略。
Docker PostgreSQL 17.12 集成测试 20/20，迁移恢复专项 1/1 通过。
Console 单测 2123 通过、77 跳过，配对测试 104/104，组件测试 77/77，模拟请求 E2E 142/142。
后台无头真实浏览器测试 2/2 通过，覆盖安装会话和消息收件。已核验 1647 与 320 像素截图。
本机结果不代表生产部署、多实例恢复或 GitHub CI 已完成。

#### 06.2 个人工作区页面标签

本人通过 `GET /api/v1/account/workspace-tabs` 读取页面标签顺序和固定状态，
通过 `PUT /api/v1/account/workspace-tabs` 保存完整列表。概览页始终固定，不写入列表。
列表最多 24 条，只接受产品静态页面路径。拒绝重复路径、查询参数、片段和未知字段。
偏好按账号保存，可在重新登录后恢复。Console 根据当前组织和权限过滤可见页面，
保留暂时不可见页面的偏好。切换组织或权限变化时重新计算可见页面。

写入检查来源、防伪令牌、强 `If-Match` 和操作 ID。版本冲突返回 412，客户端重新读取后由用户核对。
相同值不增加版本。写入、审计和回执在同一事务提交，结果未知时查询原操作回执。
个人页签变更不计入平台管理审计列表、看板统计和活动明细。
迁移 `20261228060000` 增加账号偏好、版本和审计动作约束。
回退须协调两仓版本，保留迁移、偏好、审计和回执。旧版本连接新数据前须在隔离库核对兼容性。

Rust 格式、严格 Clippy 和构建通过。库测试 507 通过、13 忽略，API 规格 76/76。
本机 Docker PostgreSQL 8 个测试目标共 21/21 通过，其中工作区验收 1/1。
隔离数据库和测试角色已清理。

Console 单测 2131 通过、77 跳过，配对规格 106/106，后台无头组件 77/77，
模拟页面测试 146/146。真实安装会话和工作区浏览器测试 2/2 通过。
后台重复页签测试 10/10、源码许可入口测试 5/5 通过。未部署，未监听 GitHub CI。

#### 06.3 字典与字典任务筛选

平台和组织字典列表按 `q`、`enabled`、`is_public` 筛选。搜索匹配字典编码或名称，
去首尾空白后允许 1 至 80 个字符。布尔参数仅接受 `true` 或 `false`。
组织任务列表按 `q`、`kind`、`status` 筛选本人任务。搜索仅匹配字典编码，
去首尾空白后允许 1 至 48 个 ASCII 字母、数字或下划线。任务类型与状态按接口枚举校验。
两类列表均对筛选条件取交集，分页结果与总数使用相同条件。未知、重复和无效参数返回 400。
任务类型还须符合当前权限。无权请求返回 403，跨组织请求返回 404。

Console 直接提交筛选参数，保留筛选和分页状态。修改筛选条件后回到第一页。
页面覆盖空结果、加载失败和重试。权限变化后按当前会话重新读取。
本机 Docker PostgreSQL 17.12 使用隔离库和受限运行角色验证真实 SQL 结果、总数、
组合筛选和组织权限。临时数据库与角色已清理。

Rust 格式、严格 Clippy 和构建通过。库测试 512 通过、13 忽略，API 规格 77/77，
真实测试准备 6 通过、3 忽略，字典数据库测试 4/4。
Console 静态检查、严格 E2E 类型检查和构建通过。单测 535 项通过，
后台无头模拟页面测试 152/152，真实安装会话和字典筛选测试 2/2。
真实测试覆盖平台和组织字典的两页结果、任务组合筛选、空结果和分页重置。
本轮未部署，未监听 GitHub CI。

#### 06.3 组织文件删除

组织文件通过 `DELETE /organizations/{organization_id}/files/{file_id}` 删除。
详情返回绑定组织和文件 ID 的强 `ETag`。删除需要 `organization.files.delete`、
原 `If-Match`、操作 ID、来源和防伪校验，并按要求完成二次验证。
缺少版本返回 428，版本不匹配返回 412。成功返回文件 ID 和 `deleted: true`。
相同操作 ID 和版本重放首次结果。删除后详情和下载返回 404。

导入任务通过同组织文件外键保存引用。排队、处理中、成功、失败和取消的任务
都保留该引用。任一任务引用文件时，删除返回 409 `file_in_use`，不返回任务 ID。
导入提交和删除使用组织写锁，删除同时锁定文件。迁移
`20261228070000_add_console_file_deletion.sql` 为内置组织管理员添加删除权限，
扩展 `file.delete` 审计约束并增加引用查询索引。文件删除、审计和回执在同一
事务提交。审计和回执不保存文件正文。系统没有自动清理文件或任务的策略。

Rust 格式、严格 Clippy 和构建通过。库测试 512 通过、13 忽略，API 规格 77/77，
路由测试 11/11。Docker PostgreSQL 17.12 隔离库的文件验收 1/1 通过。
测试覆盖迁移成功后重复执行两次、引用冲突、导入与删除并发、权限撤销、
二次验证、回执和审计。已清理本轮容器、卷和网络。

Console 静态检查、构建和严格 E2E 类型检查通过。单测 538/538。
配对定向复验 66/66。后台无头组件 144/144，其中文件组件 6/6。模拟页面 E2E 152/152。
真实安装会话与文件删除测试 2/2 通过，覆盖取消删除时不发送请求、来源和防伪校验、
原 `If-Match`、无请求正文、重放、删除后读取、引用冲突后下载及普通成员拒绝。
本轮复用 5173 前端服务，已关闭 2345 后端服务，并清理临时数据库、角色和缓存前缀。
未部署，未监听 GitHub CI，生产环境尚未验收。

回退须协调两仓版本，保留已执行的迁移、审计和回执。删除的文件正文不会随代码
回退恢复。需要恢复时从经授权的备份取回正文，或重新上传并使用新的文件 ID。

#### 06.3 平台和组织字典删除

平台和组织字典通过各自详情路径的 `DELETE` 操作删除。请求分别需要
`platform.dictionaries.delete` 或 `organization.dictionaries.delete` 权限，还须携带原
`If-Match`、操作 ID、来源和防伪令牌，并按要求完成二次验证。
删除不接受正文。缺少版本返回 428，版本变化返回 412。启用中的字典返回 409
`dictionary_enabled`。组织字典有排队或处理中的导入、导出任务时返回 409
`dictionary_in_use`。成功返回 `code` 和 `deleted: true`，相同操作 ID 和版本重放原结果。

后端保存删除时间并增加版本。原定义和字典项保留，编码继续占用。管理和公开读取返回
404，列表及计数排除已删除字典。重新创建相同编码返回 409 `duplicate_code`。
终态任务及其结果保留，已完成的导出仍可按原权限下载。删除、`dictionary.delete` 审计和
回执在同一事务提交。迁移 `20261228080000_add_console_dictionary_deletion.sql` 增加删除时间、
停用状态检查、删除权限和活动任务查询索引。内置平台和组织管理员获得对应权限。
系统不自动清理或恢复字典。恢复须经单独授权的数据库处理，并核查审计和版本。

Rust 格式、严格 Clippy 和构建通过。库测试 512 通过、13 忽略，API 规格 78/78。
Docker PostgreSQL 17.12 隔离库字典测试 5/5 通过，最终版本的删除验收 1/1 通过。
测试覆盖迁移重复执行、排队和处理中的任务冲突、并发提交、相同编码的范围隔离、
审计失败回滚、二次验证、回执重放、历史 CSV 和编码保留。隔离容器、卷和网络已清理。

Console 的 `check:static`、构建和严格 E2E 类型检查通过。静态检查保留一条既有 lint
警告。单测 546/546，后台无头组件 152/152，模拟页面 E2E 152/152。
真实无头定向测试 1/1 通过，安装和会话前置检查通过。测试覆盖两种范围的删除、重放、
权限和终态任务 CSV 下载。复用的 5173 前端服务保留，2345 后端服务已关闭。
临时数据库、角色和缓存前缀已清理。本轮未部署，未监听 GitHub CI，生产环境尚未验收。

回退须协调两仓版本。旧版后端仍会读取保留的已删除记录，不能直接连接含这些记录的数据库。
回退前须停止相关写入，制定兼容处理方案并核查记录、审计和回执。保留已执行的迁移。
代码回退不会自动恢复字典。

#### 06.3 组织字典导出结果清理

本人通过 `DELETE /organizations/{organization_id}/jobs/{job_id}/result` 清理成功导出的
CSV 正文。请求需要 `organization.dictionary_job_results.delete`、
`organization.dictionaries.read` 和 `organization.dictionaries.export`，并通过 `If-Match`
携带详情返回的强 `ETag`，同时提交操作 ID、来源和防伪令牌。需要时完成二次验证。
请求不接受正文。缺少版本返回 428，版本变化返回 412，未成功的导出返回 409。
其他主体、组织或导入任务返回 404。
成功返回任务 `id` 和 UTC `result_deleted_at`。相同操作 ID 和原版本重放首次结果。
使用最新版本再次清理或下载已清理的结果返回 410 `job_result_removed`。

后端在同一事务中清空正文、记录 `job.result.delete` 审计并保存回执。回执读取和重放
重新检查上述权限。任务状态、尝试数、创建和更新时间、导入文件引用及已有审计和回执保留。
列表和详情在清理后返回删除时间。任务健康统计仍按原状态计数。迁移
`20261228090000_add_console_dictionary_job_result_deletion.sql` 增加删除时间、状态检查和
删除权限。内置组织管理员获得该权限。系统没有自动清理期限或批量删除功能。

Rust 格式、严格 Clippy 和构建通过。库测试 512 通过、13 忽略，API 规格 79/79。
Docker PostgreSQL 17.12 隔离库导出、导入和字典回归 9/9 通过。最终清理专项复验 1/1，
覆盖二次验证、并发、审计失败回滚、权限撤销、历史数据和健康统计。

Console 构建、静态检查和严格类型检查通过。单测 548/548，后台无头组件 152/152，
模拟页面 E2E 153/153。真实无头安装和会话前置检查及清理专项通过。测试覆盖清理前 CSV、
取消时不发送删除请求、清理后 410、列表和详情保留、重放及权限。复用的 5173 前端服务保留，
2345 后端服务已关闭。隔离数据库、角色、容器、卷、网络和缓存前缀已清理。

清空正文不会移除备份中已有的副本。结果未知时使用原操作 ID 查询回执或重试。
代码回退不会恢复正文。旧版接口无法正常处理已清空的结果，回退前须停止相关写入并核查
兼容性、审计和回执。保留已执行的迁移。需要恢复正文时须经授权从备份取回并核查状态。
本轮未部署，生产环境尚未验收。

#### 06.3 组织字典任务目录

Console 在字典任务页提供只读目录。Keylo 的
`GET /organizations/{organization_id}/jobs/catalog` 只返回当前选中组织中
本人有权查看的 CSV 导入和导出类型。目录列明当前创建权限和结果保留规则。
任务筛选也按类型查看权限显示选项。创建、下载和清理仍各自检查权限及目标状态。

导出 CSV 无自动清理期限，授权人可在本人成功的导出任务详情中清理正文。
任务记录、审计和回执继续保留。导入没有可下载结果，保留原文件引用及已有删除保护。
本增量没有数据库迁移。

Keylo 格式检查、严格 Clippy 和构建通过。库测试 513 通过、13 忽略，OpenAPI 规格测试 80/80。
在隔离 PostgreSQL 17.12 上运行 `keylo_console_dictionaries`、`keylo_console_export_jobs`
和 `keylo_console_import_jobs` 的数据库验收用例，10/10 通过。目录用例覆盖未登录、
跨组织、无类型权限和同会话撤权。测试后确认临时数据库、角色和容器均已清理。
Console 静态检查和构建通过，
单测 552/552，开发代理 3/3，无头浏览器组件 152/152。字典任务 mock E2E 6/6，
覆盖目录按需读取、重开后权限变化、失败重试、只读类型筛选、分页和导出结果清理。
本轮采用 API 与 Console 分开验收，未运行真实浏览器联调或生产验收。

保留期限调整或自动清理需要先明确适用范围和规则。禁止任意脚本执行。

#### 06.3 组织公告归档审批

组织管理员在 Console 的公告审批流程页选择公告归档，单独保存指定审批人、发布版本或停用流程。
后台按 `organization.approvals.manage` 检查管理权限。申请与执行要求当前组织的公告读取和发布权限。
指定审批人须有公告读取和审批权限，不得审批自己的申请。申请绑定公告强 ETag 和不可变的流程版本。

归档审批适用于草稿或已撤回公告，24 小时内有效。公告已结束仍可归档。归档流程启用时，
以及停用后同一公告版本仍有未结束的归档审批时，直接归档返回 409。批准后由申请人执行，
Keylo 在同一事务中重新核验权限和版本、归档公告、保存审批结果并记录审计与回执。

迁移 `20261229000000_add_console_announcement_archive_approval.sql` 为流程、版本和申请增加
业务类型，并保留既有发布流程的版本、申请及回执。升级时先停止旧版写入，再执行迁移并启动新版。
旧版查询和约束不兼容两种流程，回退前须先在隔离库核对数据兼容。

在 PostgreSQL 17.12 的迁移前结构中预置发布流程、活动版本和待审批申请，再执行本次迁移。
演练确认原申请与流程版本仍关联，且归档流程无法引用发布流程的版本。同一版本号可在两种
流程中独立使用。

Keylo 格式检查、严格 Clippy 和构建通过。库测试 513 通过、13 忽略，OpenAPI 规格测试 80/80。
隔离 PostgreSQL 的公告、
归档审批、发布审批和收件箱接口验收 4/4。覆盖跨组织拒绝、撤权、重复提交、
操作 ID 重放、公告版本冲突及审计记录。测试后临时数据库和角色均为零。
CI 已将归档审批的数据库用例纳入 Console 组织验收。

Console 静态检查和构建通过，单测 557/557，开发代理 3/3。使用本机无头 Chromium
测试静态构建产物，mock E2E 158/158，其中 3 项覆盖归档流程配置、提交、审批与执行，
以及只读用户和执行前撤权。真实前后端浏览器联调及生产验收未执行。

#### 06.4 审计列表的动作与结果筛选

平台和组织审计列表沿用各自权限，按动作代码和记录结果精确筛选。条件可与原有操作 ID、
操作者和时间窗组合。列表和分页总数均只统计当前主体可见的匹配记录。
每条审计列表查询语句限时 3 秒。超时返回 503，Console 保留查询条件供重试。
同会话撤权后停止读取并清除旧结果。本增量没有数据库迁移。

Keylo 格式检查、严格 Clippy 和构建通过。库测试 513 通过、13 忽略，OpenAPI 规格
80/80。隔离 PostgreSQL 17.12 的字典、看板、组织和工作台接口回归共 8/8。
新增验收覆盖筛选后的分页总数、跨组织拒绝、同会话撤权，以及锁表超时返回 503 后恢复。
工作台回归包含现有健康诊断。测试结束后临时数据库、角色和容器均已清理。

Console 静态检查和构建通过，单测 558/558，开发代理 3/3。静态构建产物的无头
Chromium mock E2E 159/159，审计专项覆盖非法动作、筛选重置分页、失败后保留条件重试，
以及撤权后清除旧结果。本轮未执行真实前后端浏览器联调或生产验收。

#### 06.4 站内收件记录统计

公告发布会创建真实的 Console 收件记录。后端在同一发布事务内保存实际写入条数，并按
平台和当前组织分别提供近 7 天的发布次数、收件记录数。健康诊断权限沿用原规则，统计另需
对应范围的公告读取权限。没有已记录发布时计数为零。历史公告未回填，计数不代表已读或外部送达。

迁移 `20261229010000_add_console_inbox_delivery_observations.sql` 只新增聚合表，
不扩展个人收件箱的可见范围。升级时先更新可读取新旧响应的 Console，停止旧版 Keylo 写入，
备份数据库后执行增量迁移并启动新版 Keylo。旧版 Keylo 运行期间产生的发布不会补计。
Keylo 启动时核对迁移账本，旧版无法启动于已升级的数据库。回退前须在隔离环境验证与旧版匹配
的数据库恢复方案，并核对升级后写入的数据、审计和回执如何保全，再决定是否切换。

邀请邮件 `delivery_status` 只记录发送结果，未作为触达指标。Webhook 尚无明确定义的消费者及
交付记录，保留不可用状态，后续有消费者时独立验收。

Keylo 格式检查、严格 Clippy、构建、513 项库测试和 80 项 OpenAPI 规格测试通过。
隔离 PostgreSQL 17.12 的公告、审批、收件箱与工作台接口回归 5/5。收件箱专项复验通过，
核对平台与组织的记录数、窗口外数据排除、撤权、失败回滚和操作重放。CI 纳入收件箱数据库用例。
旧结构的迁移演练确认收件记录的已读和星标状态保持原值，聚合表未回填。测试后清理临时容器、
数据库和运行角色。

Console 静态检查和构建通过，单测 559/559，开发代理 3/3。健康诊断浏览器组件测试 5/5，
静态构建产物的无头 Chromium mock E2E 160/160。新用例覆盖平台和组织范围、无发布记录、
撤权后清除统计及 Webhook 不可用。

本地真实联调使用 PostgreSQL 17.12、受限 Keylo 运行角色、Console 静态构建和同源代理。
先用迁移前 Keylo [`61286f62`](https://github.com/bruceblink/Keylo/commit/61286f623d2d98fc240c4ea6bcaf41118e98f358)
安装、发布并在浏览器将收件标为已读和星标，同一 Console 此时显示统计不可用。停止旧版后备份
并执行迁移 `20261229010000`。新版 Keylo 原地启动，浏览器保留旧收件及其已读和星标状态，统计从零开始。
独立数据库演练确认旧二进制拒绝已升级账本，恢复升级前备份可用旧版运行角色通过 `/readyz`。

新发布的收件记录逐条与数据库对照，平台为 1 次发布、4 条收件，两个组织分别为 2 次、8 条和
1 次、1 条。浏览器切换范围后使用相应计数。访问非当前组织的诊断返回 404，普通成员读取平台
诊断返回 403。受限数据库角色验证同租户不同组织和跨租户隔离。经组织角色接口撤回公告读取权限，
原浏览器会话仍能读取成员诊断，旧统计在刷新后清除，恢复角色后重新显示。用隔离库夹具撤回平台公告
读取权限，也确认原会话只失去收件统计，数据库诊断仍正常。

真实 Console 安装、平台与组织健康回归、新收件统计专项共 4/4，Keylo PostgreSQL 收件箱接口
复验 1/1。可复用的真实 Console 用例位于
[`3e632de3`](https://github.com/bruceblink/Keylo-console/commit/3e632de3a8a306ff54729e5a05dd1c16ccd746ea)。
未使用生产数据或执行生产部署。

#### 06.5 平台身份源只读目录

复核两仓的运行代码、数据库迁移、可访问的 Issues 和 PR 后，尚无可确认的 Webhook 消费者或
交付记录，健康诊断继续显示不可用。

第一项只读目录沿用现有 `identity_sources`。平台按专用 `platform.identity_sources.read` 权限读取
未绑定组织的已配置身份源，按名称或显示名称搜索，按启用状态筛选。列表返回名称、显示名称、
类型、启用状态和记录 ID。配置、声明映射及凭据均不参与查询。启用状态来自保存的记录，目录不执行
身份源连接检测。组织身份源、证书和签发操作各自另行验收。

本增量以全新安装验收。迁移 `20261229020000_add_console_platform_identity_sources_read.sql`
初始化目录权限并授予内置平台管理员。使用空数据库运行新版本完整迁移，由独立受限角色启动 Keylo，
在同源 Console 完成首次安装，再配置合成身份源验证目录功能。

本地 PostgreSQL 17.12 空库核对迁移账本摘要，确认目录权限只绑定内置平台管理员。真实静态 Console
首次安装和目录专项 2/2。浏览器与真实接口核对名称和状态筛选、字面搜索及分页总数，确认组织绑定
身份源不进入平台目录，组织管理员读取返回 403。撤销目录权限后，原会话清除旧列表，平台账号读取
仍可用。恢复权限后身份源列表重新显示。

Keylo 格式、严格 Clippy、513 项库测试和 81 项 OpenAPI 契约测试通过。隔离 PostgreSQL 接口验收
2/2，覆盖身份源目录及平台账号目录回归。Console 静态检查和构建通过，单测 562/562，开发代理
3/3，全量 Chromium mock E2E 162/162。验收使用合成数据和新库。

#### 06.5 平台证书只读目录

平台目录查询 `issued_certificates` 的平台签发元数据。列表展示序列号、主体、信任域、已保存的
生命周期状态及 UTC 有效期，提供按状态筛选和分页。组织范围证书及证书正文不进入列表。
迁移 `20261229030000_add_console_platform_certificates_read.sql` 在新库初始化独立读取权限，
默认授予内置平台管理员。权限从每次请求的当前会话获取。

本地使用空 PostgreSQL 17.12 数据库、Keylo 受限运行角色和 Console 同源代理。验收确认平台证书
的状态筛选、分页、组织证书隔离，以及授权撤销和恢复。真实浏览器首装和证书目录各 1 项通过。
Keylo 格式检查、严格 Clippy、构建和 PostgreSQL 接口验收通过，库测试 513 通过、13 忽略，
OpenAPI 契约 82/82。Console 静态检查、构建、563 项单测和 3 项开发代理检查通过，
全量 Chromium mock E2E 163/163。定向浏览器用例覆盖 320 像素布局、分页重置及撤权后清除列表。

#### 06.5 平台信任域只读目录

私有 CA 的第一项清单使用 `trust_domains` 中平台范围的真实记录。目录只展示 ID、名称与已保存
的生命周期状态，支持状态筛选及分页。要求 `platform.private_ca.trust_domains.read`，全新安装默认授予
内置平台管理员。组织绑定的信任域各自在组织权限边界内管理。

本地 PostgreSQL 17.12 空库执行 `20261229040000_add_console_platform_trust_domains_read.sql`，
用受限运行角色启动 Keylo 并完成 Console 首装。真实浏览器首装和信任域专项各 1 项通过。
验证平台分页、状态筛选、组织范围拒绝，以及原会话撤回目录权限后清除旧列表、证书读取权限
仍可用，恢复目录权限后可重新读取。

Keylo 格式检查和严格 Clippy 通过，库测试 513 通过、13 忽略，OpenAPI 契约 83/83。账号、身份源、证书与信任域
PostgreSQL 接口回归 4/4。Console 静态检查、构建、564 项单测和 3 项开发代理检查通过，
完整 Chromium mock E2E 164/164。

#### 06.5 平台证书签发策略只读目录

目录读取平台范围的 `certificate_profiles` 和对应信任域，展示名称、版本、类型和状态。
列表支持状态筛选与分页，版本以字符串返回，保留超出 JavaScript 安全整数范围的值。
迁移 `20261229050000_add_console_platform_certificate_profiles_read.sql` 在新库向内置平台管理员
授予 `platform.private_ca.profiles.read`。组织记录和签发操作不在本项范围内。

本地 PostgreSQL 17.12 空库完成 137 条迁移。临时迁移角色设置 `keylo.scope=global`，
独立运行角色不是数据库属主，且不具备超级用户权限或绕过行级安全策略的权限。受限角色启动 Keylo 后完成 Console 真实首装，
`/readyz` 通过。真实浏览器首装和目录专项各 1/1 通过。补充同会话验收 1/1 通过，
核对 24 条平台记录的分页、组织记录隔离、超大版本、320 像素布局和撤权清屏。
撤权后目录返回 403，证书读取仍返回 200，恢复权限后列表重新显示。临时库和角色残留为 0。
首装测试修正后的真实 PostgreSQL 测试也已通过。

Keylo 格式、严格 Clippy 和构建通过，库测试 513 通过、13 忽略，OpenAPI 规格测试 84/84，
目录 PostgreSQL 回归 5/5。Console 静态检查和构建通过，保留 1 条既有 lint 警告。
单测 565、开发代理检查 3、无头组件测试 152、完整 Chromium mock E2E 165 项通过。
回退旧 Console 时，旧版本可能无法识别新增权限或页面路径，须先核对配对版本。

#### 06.5 平台工作负载身份只读目录

目录读取平台 `machine_certificate_bindings`。每条绑定显示一行，同一主体的历史绑定仍保留。
状态来自已保存的绑定记录，不表示主体或证书可以通过认证。列表支持状态筛选和分页，
要求 `platform.workload_identities.read`。迁移
`20261229060000_add_console_platform_workload_identities_read.sql` 在新库只向内置平台管理员授予此权限。

工作区路径枚举补齐此前漏列的身份源、证书、信任域和证书签发策略四个路径，并加入工作负载身份路径。
双仓测试比较 OpenAPI、Keylo 允许保存的路径和 Console 页面路径。保存标签不会授予目录读取权限。
回退前须核对旧 Console 能否识别会话权限枚举和已保存的标签路径，并核对双仓配对版本。

本地 PostgreSQL 17.12 空库的 138 条迁移与源文件 SHA-384 匹配。临时迁移角色设置
`keylo.scope=global`。独立运行角色不是数据库属主，且无超级用户或绕过行级安全策略的权限。
真实浏览器首装和目录专项各 1/1 通过，首装后 `/readyz` 返回 200。补充同会话验收 1/1 通过，
核对 22 条平台绑定和 1 条组织绑定、分页、撤权清屏、目录 403、证书签发策略目录 200 和权限恢复。
组织管理员可以保存路径偏好，访问目录仍返回 403。桌面和 320 像素布局检查通过，窄屏显示主体、
状态、信任域、路径和有效期。截图已核对，登录名已遮盖。临时库和角色残留为 0。

Rust 1.100.1 格式、严格 Clippy 和构建通过。库测试 514 通过、13 忽略，OpenAPI 规格测试 85/85，
K4 和模式常规检查 78 项通过，另 5 项隔离 PostgreSQL 检查单独通过。完整 Console PostgreSQL
验收 48/48 通过，命令为 `cargo test --locked --no-fail-fast --test 'keylo_console_*' -- --ignored --test-threads=2`。
维护测试角色仅用 `BYPASSRLS` 准备和核对合成数据，路由使用独立受限角色。
复用本机 Docker PostgreSQL 17.12（55432）和 Mailpit 1.21.8（11026、18026）。
测试库和角色已清理。Console 用远端配对的 OpenAPI 复验静态检查和单测，静态检查保留 1 条既有 lint 警告。
构建、567 项单测、3 项开发代理检查、152 项无头组件测试和 167 项 Chromium mock E2E 均通过。

#### 06.5 平台身份源启停

平台管理员在同时持有身份源读写权限且启用本人 TOTP 后，可以启用或停用平台身份源。
写权限由迁移 `20261229070000_add_console_platform_identity_source_status.sql` 登记，不默认授予。
详情返回公开目录字段和强 `ETag`。操作绑定会话、目标、正文、版本与操作 ID，并保存审计和回执。
停用上游 OIDC 身份源会撤销关联刷新会话并删除未消费授权。重新启用不会恢复旧会话。

Rust 1.100.1 格式、严格 Clippy 和构建通过，库测试 518 通过、13 忽略，OpenAPI 规格测试 87 项通过。
隔离 PostgreSQL 平台、工作台等验收 14 项通过，K3 身份与行级安全验收 8 项通过。
PostgreSQL 17.12 空库的 139 条迁移摘要匹配。真实数据库验证默认只读、显式写权限、撤权与恢复、
回执和审计，以及 OIDC 会话与未完成授权撤销。恢复身份源后旧会话仍失效。
Console 静态检查和构建通过，保留一处既有警告。575 项单测、152 项组件测试、3 项开发代理检查、
172 项模拟请求端到端测试通过。空库首装和本人 TOTP 启停验收通过，共 2 项。验收使用本地合成数据。

#### 06.5 平台证书撤销

平台证书详情返回七个公开目录字段和强 `ETag`。撤销要求证书读写权限及本人 TOTP。
迁移 `20261229080000_add_console_platform_certificate_revocation.sql` 登记写权限，不默认授予。
仅允许撤销 `issued` 证书。原因只保存到撤销记录，不进入日志、审计或回执。
撤销记录、证书状态、原私有 CA 审计、平台审计和回执在同一事务提交。

Rust 格式、严格 Clippy 和构建通过。库测试 522 通过、13 忽略，OpenAPI 规格测试 89 项通过。
隔离 PostgreSQL 平台回归 15 项、旧私有 CA 数据库和 HTTP 测试 5 项、迁移及回退脚本 2 项、
模式和就绪检查 12 项通过。PostgreSQL 17.12 空库的 140 条迁移账本摘要全部匹配。
真实数据库验证默认无写权限、授权和组织范围拒绝、无 TOTP 拒绝、并发版本冲突、审计失败回滚、
撤权与恢复。每次撤销只写一条撤销记录，原因不进入审计和回执。临时数据库和角色已清理。
Console 静态检查和构建通过，585 项单测、152 项组件测试、3 项开发代理检查、179 项模拟请求端到端测试通过。
空库首装和真实 TOTP 撤销验收共 2 项通过，覆盖桌面和 320 像素布局。验收使用本地合成数据。

#### 06.5 平台信任域停用

平台信任域详情返回 ID、名称、状态和强 `ETag`。停用要求同时持有读写权限并启用本人 TOTP。
迁移 `20261229090000_add_console_platform_trust_domain_disable.sql` 登记写权限，不默认授予。
仅允许 `active` 变为 `disabled`。原私有 CA 审计、平台审计和回执与状态在同一事务提交。
停用不撤销现有证书或工作负载绑定。新登记和续期执行检查域状态，CRL 快照与发布调度只处理启用的域。

Rust 格式、严格 Clippy 和构建通过。库测试 526 通过、13 忽略，OpenAPI 规格测试 91 项通过。
PostgreSQL 平台验收 16 项、私有 CA、CRL 和续期测试 30 项、模式与就绪检查 12 项通过。
PostgreSQL 17.12 空库的 141 条迁移账本摘要匹配。验收覆盖前三项的严格对象输入、双审计和回执、
授权、重放、撤权与恢复，以及已停用和已退役信任域的拒绝。停用前旧登记和 CRL 请求成功，
停用后相关请求返回 400 或 404。现有证书和工作负载绑定未级联变更。临时数据库和角色清理后均无残留。
Console 静态检查和构建通过，593 项单测、152 项组件测试、3 项开发代理检查和 185 项模拟请求端到端测试通过。
空库首装和真实 TOTP 停用验收共 2 项通过，覆盖桌面和 320 像素布局。验收使用本地合成数据。

#### 06.5 平台证书签发策略激活

平台策略详情返回七个目录字段、`activation_available` 和强 `ETag`。
该字段表示策略为草稿且父信任域启用。激活要求读写权限和本人 TOTP。
迁移登记写权限，不默认授予。后端锁定策略与父域并复核状态和版本。
激活不签发证书，也不修改其他版本。原私有 CA 审计、平台审计和回执与状态在同一事务提交。

Rust 1.100.1 格式、构建和严格 Clippy 通过。库测试 528 项通过、13 项忽略，OpenAPI 规格测试 93 项通过。
PostgreSQL 平台验收 17 项、私有 CA 和续期测试 30 项通过。K4 常规检查 72 项及另 5 项 PostgreSQL 检查通过。
四种运行模式和就绪检查共 12 项通过。PostgreSQL 17.12 的 142 条迁移摘要一致。
验收覆盖默认无写权限、组织范围拒绝、撤权与恢复、双审计、回执、重放及无签发副作用。
临时数据库和角色已清理。代码回退不会撤销已激活的策略或已保存的审计与回执，
也不会删除已登记的权限。回退前须核对旧版本与现有数据库记录的兼容性。

Console 静态检查和构建通过，601 项单测、4 项开发配置检查、152 项组件测试和 194 项模拟端到端测试通过。
空库首装和真实 TOTP 激活验收共 2 项通过，覆盖桌面、320 像素布局和版本
`9007199254740993`。首次真实激活流程报错，保留全部断言的诊断和原配置复测均通过，初次失败原因未能确定。
验收使用本地合成数据。尚未核对最终 GitHub CI，未发布。

#### 06.5 Console CI 优化与阶段预演

从暂存树导出的干净归档使用 Node 24.22.2 和 pnpm 12.30.1 安装锁定依赖。
本地 `actionlint`、历史扫描、5 组检查选择和 4 个历史提交回放通过。静态检查、593 项单测、
4 项开发代理检查、152 项浏览器组件测试、生产构建和 185 项模拟端到端测试通过。
未发现代理错误。此记录不表示 GitHub CI 已通过。

Keylo 提交 `014cfedc734223bf43a96376f4b396157dcb468b` 的本地预演使用隔离的
Docker PostgreSQL 17.12、Redis 8.6.2 和 Mailpit 1.21.8。
`cargo test --locked --lib --tests -- --test-threads=1` 共 308 组，1263 项通过、369 项忽略。
另跑 K1 测试 17 项和 8 项，均通过。两个 PostgreSQL 集群的备份恢复、双进程和跨语言原生 TLS
本地预演通过。临时服务已清理。这些结果尚不构成最终冻结版本的验收。

#### 06.5 平台工作负载绑定停用与撤销

平台管理员同时持有工作负载绑定读写权限并完成本人 TOTP 后，可停用或撤销
`active` 绑定。迁移 `20261229110000_add_console_platform_workload_status.sql` 登记写权限，
不默认授予。详情返回八个目录字段和强 `ETag`。操作绑定会话、目标、正文、版本和操作 ID。
原因只保存在绑定记录。终态变更与平台审计、回执和撤销事件在同一事务提交。
每个目标只产生一条 `machine_revocation_outbox` 记录。事件由后台异步发布。
其他绑定、主体和已签发证书保持不变。代码回退不会恢复终态绑定。

Keylo 实现提交
[`fac6f29a9cb350f1ade98c185d0ee0f64e0f586c`](https://github.com/bruceblink/Keylo/commit/fac6f29a9cb350f1ade98c185d0ee0f64e0f586c)
和 Console 配对提交
[`d1a4bfa4fe514d2352bb6fb09e1f1dd8b6d76153`](https://github.com/bruceblink/keylo-console/commit/d1a4bfa4fe514d2352bb6fb09e1f1dd8b6d76153)
均已推送。配对 OpenAPI 为 `1.10.0`，共 123 个操作，原始文件 SHA-256 为
`c130890b1b527105d51d0ccbd06b8c19d528400db6af12031f326821eb284a1d`。

PostgreSQL 17.12 空库的 143 条迁移与源文件 SHA-384 匹配。迁移角色使用
`keylo.scope=global`，运行角色独立且无绕过行级安全策略的权限。真实首装和工作负载专项
各 1/1 通过，首装后 `/readyz` 返回 200。后台无头浏览器完成同一账号两次 TOTP 操作，
核对状态和时间、审计与回执、重放、终态拒绝、原因保存范围及唯一事件。
事务回滚未留下事件。组织范围和无权限请求被拒绝，同会话撤回读写权限及恢复通过。
其他绑定、主体和已签发证书未变。桌面和 320 像素确认页截图已核对，登录名已遮盖。
临时库、角色和监听端口已清理。

#### 06.5 验收结论与下一步

06.5 的平台目录和敏感操作已完成本地合成数据验收。各专项证据对应各自记录的构建，
不代表最终发布候选已经冻结。Keylo Rust 工具链升级提交
[`2e877e3d873a042580363ae24a3a261f9bef4813`](https://github.com/bruceblink/Keylo/commit/2e877e3d873a042580363ae24a3a261f9bef4813)
已推送。开发和 CI 使用 Rust 1.101.0，未新增或修改 `rust-version` 声明。静态 ARM64 后端与工具链、
两份 Dockerfile 的 buildx 检查、Rust、Go、Java 原生 TLS 和本地 PostgreSQL 工作台检查通过。

Rust 1.101.0 格式、构建和严格 Clippy 通过。库测试 531 项通过、13 项忽略，
OpenAPI 规格测试 95 项通过。隔离 PostgreSQL 的 53 项 `keylo_console_*` 忽略测试通过。
另 43 项专项检查包含平台 18 项、机器身份 11 项、PostgreSQL 17.12 与 Redis 8.6.2
通知恢复和重发 2 项、四种模式及就绪 12 项。平台专项与前述验收有重合。
OAuth 原生 PostgreSQL 升级、轮换和备份检查 6 项通过。

Console 静态检查和构建通过，609 项单测、4 项开发配置检查、152 项无头组件测试、
199 项模拟请求端到端测试通过。真实写入检查须在目标进入终态并关闭验证后确认结果。

v2.2.0 到 Keylo `fac6f29` 的本地合成升级预演通过，详见第 07 阶段。该历史工程证据不构成用户迁移能力；正式 3.0 必须重新安装。

第 07 阶段正在进行。须固定双仓提交、OpenAPI、迁移及静态资源摘要，再完成独立交付、
四种运行模式、全新安装、独立恢复和故障处理验收。最终本地验收完成后核对对应提交的 GitHub CI，
再按授权执行 Keylo `v3.0.0` 和 Console `v1.0.0` 发布。当前未宣称最终候选已冻结或 CI 已通过，
也未进行生产部署或生产验收。
可选 AI 助手仍缺少已接入的真实执行服务。Webhook 交付等待明确消费者和真实数据。
完整 T7 的跨主机、生产信任服务、硬件和灾备证据仍须单独取得。
当前线性位置为 K10，不启动 K11。

#### Keylo 纯后端与独立 Console 交付

Keylo 删除 `web` 前端、内置静态资源、嵌入式 HTML 和联合打包入口。
Keylo 保留 JSON API 和身份协议服务。Console 独立部署，同源代理将
`/api/v1` 转发给 Keylo。Console 处理 `/oidc/authorize`、`/account/password-reset` 和
`/account/email-verification`，公开地址沿用 `oidc_issuer`。原页面路径不再由
Keylo 提供。旧网页专有功能尚未全部迁移和验收。

Rust 格式、严格 Clippy 和构建通过。库测试 492 通过、13 忽略，规格 66/66。
K4、消费者和模式相关检查 79 项通过，常规 readiness 检查 2 项通过。
隔离 PostgreSQL 验收 30 项通过，覆盖安装状态、页面移除、OIDC 登录及标准
授权码与 PKCE 流程。另有 11 项回归通过，脚本测试 62 项通过。
两份 Dockerfile 的 buildx 检查通过。仅 `Dockerfile` 执行 ARM64 后端镜像实际构建和
根文件系统检查。`Dockerfile-local` 仅执行 buildx 检查。
临时数据库和角色已清理。未部署、发布或检查 GitHub CI。

Console 独立管理台的静态检查、构建和类型检查通过。配对规格测试 96/96，
`pnpm agent:check` 和 `pnpm test:dev-config` 6/6 通过。单测 2097 通过、77 跳过，
模拟请求 E2E 124/124，浏览器组件 49/49。静态检查保留一条既有 lint 警告。
本机未安装 Gitleaks。真实无头浏览器验证
OIDC 登录、同意与拒绝、回调和 PKCE 兑换、邮件验证、密码恢复及旧密码失效。
切换语言和主题保留表单，未发生重复提交。清理仅限本轮临时数据。未进行生产验收。

### 07：双仓独立交付

固定双仓 SHA、OpenAPI 摘要、迁移和 Console 静态资源摘要。分别验证四种运行模式、
独立后端包和独立 Console 部署。核对同源转发、启动、权限、备份恢复及故障处理。
正式 3.0 必须重新安装；旧数据库、旧 Redis 状态及旧部署备份仅用于独立恢复原版本，
不提供 v2.x 或既有候选版向正式 3.0 的原地升级和数据迁移。
发布、签名、生产部署和平台验收须按各自授权执行。

当前在独立版本准备分支准备 Keylo `v3.0.0` 和 Console `v1.0.0`。
接口来源固定为
[`fac6f29a9cb350f1ade98c185d0ee0f64e0f586c`](https://github.com/bruceblink/Keylo/commit/fac6f29a9cb350f1ade98c185d0ee0f64e0f586c)，
配对 OpenAPI 1.10.0 共 123 个操作，SHA-256 为
`c130890b1b527105d51d0ccbd06b8c19d528400db6af12031f326821eb284a1d`。
该提交的 143 个迁移文件树 SHA-256 为
`65ce1fac9efe93b7673b64ba5a7bc6ae98ff26a6532a45aeed2f86510dd7bf37`。
Console 构建对照的网页资源共 69 个文件，文件树 SHA-256 为
`ccf56ad71ee833e8d8473f4a8e137bf076a28e3dd9f42a59b20d1bee0634950f`。
Console 早期版本准备提交
[`d630c4076bcfe24e5cc1f090976f06748132aea4`](https://github.com/bruceblink/keylo-console/commit/d630c4076bcfe24e5cc1f090976f06748132aea4)
已推送并核对远端。两个干净生产构建和额外许可构建的 69 个网页文件逐字节一致，
附带 48 项依赖许可。后续交付改为独立 Console 镜像。
两项文件树摘要均按 UTF-8 相对路径升序，依次计算路径、NUL 和文件 SHA-256 原始字节。
Console 镜像版本准备提交
[`750f9efa6bf457b0e54b8ce0a1bf40bc82a0af03`](https://github.com/bruceblink/keylo-console/commit/750f9efa6bf457b0e54b8ce0a1bf40bc82a0af03)
已推送并核对远端。验收对应的暂存树为
`a51f9510bc0437144638da7be634643edc377e65`。该树的静态检查、5 项选择检查、
5 项开发配置检查、609 项单测、152 项浏览器组件测试、199 项模拟端到端测试、
5 项 Python 检查和 1 项上游验证通过。源码与许可链接的双语交互已验证。
linux/arm64 和 linux/amd64 容器均通过本地真实首装、登录、143 条迁移账本、1 MiB 文件代理、
错误配置拒绝和停机恢复检查。后端停机时 API 分别在 5008 ms 和 5009 ms 返回 504。
同会话恢复和重新登录通过。桌面和 320 像素截图使用合成账号。临时资源已清理。

Keylo 初始版本准备提交为
[`01b69ed8c2f0998e60a46d1095eac36c751a86b9`](https://github.com/bruceblink/Keylo/commit/01b69ed8c2f0998e60a46d1095eac36c751a86b9)。
本机 Rust 1.101.0 格式、严格 Clippy、检查和构建通过。常规测试 1272 项通过，
371 项按默认设置忽略。隔离 PostgreSQL 的 53 项 Console 专项、四种运行模式和五组真实
TOTP 操作及回执通过。客服授权人测试调整提交
[`a714ba536aa446dba10de02317876bbf875794ff`](https://github.com/bruceblink/Keylo/commit/a714ba536aa446dba10de02317876bbf875794ff)
对应的 51 项 K3 检查通过。另有 3 项独立数据库备份、升级和回退检查，以及
7 项证书清单、CRL、信任包、恢复和续期检查通过。PostgreSQL 17.12 主从切换、恢复、
双进程、TLS 代理和 Rust、Go、Java 客户端检查通过。

以下旧版账本预演仅为历史工程验证，不属于正式 3.0 的用户迁移路径。
本地合成数据预演覆盖 v2.2.0 的 45 条迁移和 rc.3 的 127 条迁移升级至 143 条，
并验证旧数据保留和独立库恢复。旧版拒绝已升级账本。v2.2.0 恢复后使用迁移角色
启动旧程序并验证合成账号登录。备份前标记保留，备份后标记不存在。
回退前停止写入并恢复经过验证的数据库、Redis、密钥和配置备份。旧版本连接已迁移库的
兼容性须按实际结果判断。临时资源已清理。

版本准备和本地预演不构成正式发布。Keylo 后端的六个发行资产与 linux/amd64 镜像签名，
以及 Console 的两个 Linux 架构镜像归档、`image-metadata.json` 和 `SHA256SUMS`，
均须在实际发行页核验。Console 可按元数据中的 digest 从 GHCR 拉取，或从公开 GitHub
Release 下载镜像并使用 `docker load -i` 导入。精确提交的 GitHub CI、签名和生产验收
仍须分别核对。Console 镜像工作流保存的 Actions 产物不能代替公开 GitHub Release
附件。正式发布须由获授权的负责人完成四文件交付，从全新目录实际下载并校验，
在无 GHCR 凭据的隔离 Docker 环境按架构导入验证。独立 Console 以非 root 用户运行，
监听 8080 端口，经同源代理访问 Keylo。

发布包检查实现提交
[`c3d59aef63d292b0b82dcb69bbb7800877fbad2d`](https://github.com/bruceblink/Keylo/commit/c3d59aef63d292b0b82dcb69bbb7800877fbad2d)
已推送。本地 69 项和 4 项 Python 检查、`actionlint` 与链接检查通过。
使用历史已验签的 RC3 发布包，实际提取的可执行文件和四个 JSON 资产的
`SHA256SUMS` 检查预演通过。正式版本的发布包仍须在发布时验收。

#### 07 P0：三项真实浏览器补验（2026-12-30）

本次只补齐 06.3 的组织字典任务目录、组织公告归档审批及 06.4 审计动作与结果筛选。
旧章节中的未执行说明保留当时的事实。此次使用独立合成测试环境，不修改产品运行时代码。

- Keylo 运行镜像源码为
  [`235eedcd7234ede9fbf8ca8e5ac190999c1488e6`](https://github.com/bruceblink/Keylo/commit/235eedcd7234ede9fbf8ca8e5ac190999c1488e6)，
  本地 Linux ARM64 镜像 ID 为
  `sha256:62e25311b5f4e256f2cd310f62dda24c36d7de13ea5015232af3b00d7a36b190`。
  Console 运行镜像源码为
  [`750f9efa6bf457b0e54b8ce0a1bf40bc82a0af03`](https://github.com/bruceblink/keylo-console/commit/750f9efa6bf457b0e54b8ce0a1bf40bc82a0af03)，
  本地 Linux ARM64 镜像 ID 为
  `sha256:578fb4166553f3ba6c522cbbb23efafa61198fc2c190e060f1f374fd63ab33bb`。
  这两个镜像的后续主线差异仅为文档或真实服务测试，不是最终正式发布镜像。
- PostgreSQL 17.12 使用独立空库及 TCP。全部 143 条 SQLx 迁移的实际 SHA-384
  与源码文件匹配。运行角色无超级用户、绕过行级安全策略、建库、建角色或继承权限。
  真实浏览器首装和会话测试 1/1，通过后 `/readyz` 返回 200。使用临时本机端口 55433
  替代已占用的 55432；仅隔离测试准备源中固定端口调整，严格目标检查和准备测试各 1/1，
  未提交该临时调整。
- 使用真实同源服务、合成账号及后台无头 Chromium，五项测试最终 5/5（约 1 分钟）。
  字典目录核对管理员两个任务类型、导出结果保留规则、只允许查看导出的成员、撤权清屏和恢复。
  审计核对动作与结果查询参数、分页总数、角色事件可见范围、撤权和恢复。
  公告核对直属审批流程、直接归档拒绝、具名审批人实际 TOTP、撤权后拒绝执行、
  恢复权限后实际归档、操作回执及审计事件。TOTP 登录和敏感操作验证均返回 200。
- Console 使用 Node 24.22.2、pnpm 12.30.1。严格 E2E 类型检查、全量静态检查、格式与差异检查通过。
  首轮审计只授予审计读取权限时角色事件正确不可见，按已有角色读取约束补充正反例。
  归档流程重复测试时相同草稿不再重复保存。未改变产品权限、测试断言或 CI 选择规则。
  专用容器、网络和临时合成凭据已清理。
- Console 测试提交
  [`c2ad0bfd765f693f8ab6a521528093e0de4b6427`](https://github.com/bruceblink/Keylo-console/commit/c2ad0bfd765f693f8ab6a521528093e0de4b6427)
  经 [PR CI](https://github.com/bruceblink/Keylo-console/actions/runs/52646717667) 验收，正常合并至
  [`b50b3b53d8c99cb2974e036a6c9650af8d1174cc`](https://github.com/bruceblink/Keylo-console/commit/b50b3b53d8c99cb2974e036a6c9650af8d1174cc)。
  [主线 CI](https://github.com/bruceblink/Keylo-console/actions/runs/52646912586) 成功。
  真实测试文件按既有 CI 路径规则执行历史扫描和静态检查，实际前后端联调来自上述本机证据，
  不将 CI 中跳过的浏览器步骤认定为通过。

本次 P0 软件范围补验完成。正式发布仍需冻结双仓最终提交，执行对应标签 CI、签名、
六项 Keylo 发行资产和四项 Console 离线发行资产实际下载及摘要核对、隔离镜像导入。
没有创建正式标签、发布版本或部署生产。完整 T7 和其他产品能力保持原阶段安排。

## 4. 核心安全与体验约定

- 复用现有主体、组织、角色和租户数据。每次请求检查当前权限和资源范围。
- 平台权限与组织权限分别判断。跨租户读取和写入须有真实拒绝测试。
- 写入使用操作 ID、回执和审计。版本变更使用强 ETag，冲突后由用户核对。
- 敏感操作按要求进行二次验证。重试保留原操作 ID，结果未知时先查询回执。
- 页面提供加载、空态、拒绝、错误和恢复入口。权限撤销后清除受限内容。
- 保留桌面和窄屏布局、明暗主题、中英文、键盘操作和数据表备选。
- 安装与登录页面保持一致视觉。主题图标直接切换明暗主题。
  校验只显示用户当前需要处理的状态，错误关联对应字段并保留可恢复输入。
- 不以静态演示、模拟响应或编译结果代替真实业务验收。

## 5. 验收与回退

当前按用户指定使用本机 Docker PostgreSQL 17.12 和隔离测试库。
运行角色不得为数据库属主或拥有绕过 RLS 的权限。本机联调使用 Vite 5173
连接 Keylo 2345。真实浏览器与数据库测试使用合成账号，测试后核对临时库和角色清理。

每个增量先固定规格和正反例。Rust 按适用范围执行
`cargo fmt --all -- --check`、`cargo clippy --locked --workspace --all-targets -- -D warnings`、
`cargo build --locked` 及对应真实数据库测试。
Console 使用配对 OpenAPI，执行 `pnpm run check:static`、`pnpm build`、
`pnpm test --maxWorkers=3` 和相关浏览器用例。端到端测试与浏览器组件测试
均使用后台无头浏览器。按需核验桌面与窄屏截图。

记录实际命令、结果、两仓提交、迁移版本和未执行项。两仓在 `main` 上工作。
本地验收通过并推送后，核对对应提交的 GitHub CI。压测、发布日期与平台验收另行授权。

失败时停止该增量的阶段退出，保留已提交的数据、审计和回执。
关闭未验收入口，核查在途任务。已共享迁移不改写，使用更高版本修复。
回退前核对旧版本能否读取新数据，恢复操作须先在隔离库验证。

## 6. 身份与信任证据及发布治理

K0–K10 的核心能力已有历史验收记录。T0–T6 的 TLS、机器身份、私有 CA、
续期、撤销和标准接入已有分项本机证据。完整 T7 仍需同一候选的四模式、
独立环境、跨主机、生产信任服务、硬件和恢复证据。
生产 TLS、HA、灾备与真实部署分别验收。

以下元数据只描述原发布治理边界，与当前 D4 产品开发顺序分开。
该历史记录中的预发布版本包括 `v3.0.0-rc.2` 和 `v3.0.0-rc.3`，当时稳定版为 `v2.2.0`。
当前线性位置是 **K10**。
不启动 K11。消费者迁移和旧入口退役须取得独立授权及真实消费者证据。

## 7. 证据索引

- [T7 产品验收矩阵](../acceptance/07-t7-product-acceptance-matrix.md)记录
  各候选的模式、恢复、浏览器及运行边界。
- [架构规范](../design/KEYLO_PLATFORM_3_ARCHITECTURE.md)和
  [身份与信任架构](../design/KEYLO_IDENTITY_TRUST_ARCHITECTURE.md)定义安全职责。
- [产品 API 设计](../design/01-keylo-console-api.md)和
  [产品域设计](../design/02-keylo-product-domains.md)记录接口及数据归属。
- [API 规格测试](../../tests/keylo_console_api_spec.rs)和
  [会话测试](../../tests/keylo_console_session.rs)保存可执行验收。
  [部署手册](../operations/DEPLOYMENT.md)与
  [发布规范](../operations/RELEASE_POLICY.md)说明运维和发布步骤。
- [Keylo 旧统一计划](https://github.com/bruceblink/Keylo/blob/673c7275b462ee6eb811790c8d6607e9fa24018a/docs/plans/08-keylo-console-integration.md)
  和[产品化附录](https://github.com/bruceblink/Keylo/blob/673c7275b462ee6eb811790c8d6607e9fa24018a/docs/plans/09-keylo-console-productization.md)
  保留当时的实施范围。
- [历史功能清单](https://github.com/bruceblink/Keylo/blob/673c7275b462ee6eb811790c8d6607e9fa24018a/docs/plans/KEYLO_DEVELOPMENT_PLAN.md)、
  [身份与信任计划](https://github.com/bruceblink/Keylo/blob/673c7275b462ee6eb811790c8d6607e9fa24018a/docs/plans/KEYLO_IDENTITY_TRUST_DEVELOPMENT_PLAN.md)、
  [迁移计划](https://github.com/bruceblink/Keylo/blob/673c7275b462ee6eb811790c8d6607e9fa24018a/docs/plans/KEYLO_KEYSTONE_MIGRATION_PLAN.md)
  和[阶段状态](https://github.com/bruceblink/Keylo/blob/673c7275b462ee6eb811790c8d6607e9fa24018a/docs/plans/KEYLO_LINEAR_STAGE_GATE_STATUS.md)
  保留历史判断及当时的验收边界。
- [Console 统一计划](https://github.com/bruceblink/keylo-console/blob/8794ef3e2873efac833ef36a92db7ba4a639fe8f/docs/01-keylo-console-plan.md)、
  [产品设计](https://github.com/bruceblink/keylo-console/blob/8794ef3e2873efac833ef36a92db7ba4a639fe8f/docs/02-keylo-console-product-design.md)、
  [产品对齐](https://github.com/bruceblink/keylo-console/blob/8794ef3e2873efac833ef36a92db7ba4a639fe8f/docs/03-verluma-product-parity.md)
  和[看板计划](https://github.com/bruceblink/keylo-console/blob/8794ef3e2873efac833ef36a92db7ba4a639fe8f/docs/04-keylo-dashboard-plan.md)
  保存配对证据和产品设计细节。
