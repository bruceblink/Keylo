# Keylo 与 Keylo Console 主线开发计划

## 1. 范围与基线

本计划管理双仓的开发顺序和验收范围。历史证据见[固定版本计划](https://github.com/bruceblink/Keylo/blob/3afc0abc7d5d98cd7df5df3ef6792e9e2039d268/docs/plans/01-keylo-development-plan.md)。
其中 08.x 编号只用于查找当时的记录。

当前发布基线为 Keylo `v3.0.3` 和 Console `v1.0.2`。两个版本的发布工作流已成功。
以下旧版本准备与验收记录保留为历史证据。本轮会话安全策略开发从 Keylo `116b23d2` 开始，
工作内容与验收顺序见第 5 节。当前修改尚待双仓配对验收。

- Keylo 已发布 `v3.0.2`，Console 已发布 `v1.0.1`。发布资产按各自标签核验。
- 上一轮准备 Keylo `v3.0.3` 和 Console `v1.0.2`。两仓分别验证发布提交、签名和资产。
  发布前须在精确 main 提交上取得完整 CI 和 Fly 部署验收证据。现有数据库先执行迁移，
  保留管理员、TOTP 和密钥。发布完成状态以远端发行资产核验为准。
- 本轮开始时 Keylo 的 `main` 基线为 `4e792352`，该提交只增加应用接入设计和计划。
  后端运行源码和接口基线为 `6ba29e25`。
  `3afc0abc` 将默认 API 受众改为 `keylo`，`f6b0f5cb` 将许可统一为 `AGPL-3.0-or-later`。
  已发布版本的许可和资产保持原样。
- 本轮 Keylo 提交 `a1f9240c` 和 `83b71a13`。前者修正 5 项企业管理测试，
  使用具名内部平台管理员完成真实 TOTP 登记和恢复码复核，保留客户端 403 和原业务断言。
  后者更新 Cloudflare Worker 路由和固定首页标签拒绝测试。
  Keylo 后端运行源码和 OpenAPI 文件与 `6ba29e25` 相同。
- 本轮开始时 Console 的 `main` 基线为 `2bf6d59`，包含 `c86c799` 的配对版本与镜像元数据修复。
  Console 验收提交 `85da47dc` 包含 `e701b13` 和 `fd9abb17`。
  两项修复分别处理窄屏成员与角色字段区分、Nginx 重复 `nosniff` 导致下载失败。
  双仓本机验收已完成，用户已授权合并至 main。签名发布和上线需另行授权。
- 已发布双仓使用同一份 OpenAPI。版本为 1.21.0，共 105 条路径和 142 项唯一操作。
  固定提交和文件摘要见 Console 的 `.github/keylo-openapi-pair.json`。
  已核对文件与 Keylo 功能基线、本轮起始 main 和 Console 配对固定来源逐字节一致。
  元数据 schema 2 区分 main 配对和发布配对，当前 `release=null`。
- 当前线性位置是 **K10**。不启动 K11。旧消费者迁移与后端旧入口退役须单独授权并取得真实消费者证据。
  Console 已退役页面不提供兼容跳转。登录默认进入 `/dashboard`。
- 3.0 使用 PostgreSQL 保存运行状态，采用全新安装。旧版本备份仅用于独立恢复原版本。

## 2. 3.0.x 与 Console 执行顺序

| 顺序 | 状态 | 工作与验收 |
| --- | --- | --- |
| 1 | 本机开发和验收完成 | Keylo 许可、审计、默认受众及 PostgreSQL 测试修复。证据见第 3 节。 |
| 2 | 本机开发和验收完成 | Console 组织角色、身份源、公共布局与审批收件箱配对。历史专项和实际覆盖范围见第 3 节。 |
| 3 | 本机配对验收完成 | 真实服务、浏览器、独立 Spring OIDC 和本地镜像检查通过。平台与模拟构建边界见第 3 节。 |
| 4 | 需单独授权 | 选择并固定最终双仓版本。核对远端提交、必要 CI、签名、发布资产下载和摘要后，按授权发布。 |
| 5 | 需单独授权 | 在目标环境部署并验证安装、登录、网络、权限、恢复和跨主机故障处理。 |

本机验收完成后已获授权合并 main。发布和部署须分别取得授权并核验对应产物及环境。
最终候选变化后，重跑受影响的检查。

## 3. 本机验收证据

### Keylo

- Rust 1.101.0 在 macOS ARM64 的格式、全目标检查、严格 Clippy 和构建最终通过。
- 执行 `cargo test --workspace --all-targets --locked --offline --no-fail-fast -j 6 -- --test-threads=1`。
  1279 项通过，0 项失败，363 项默认忽略。首次运行的 `SMTP_TEST_API_URL` 缺少
  `/api/v1/messages`。按仓库脚本修正环境后全量复跑通过。
  `keylo_console_api_spec` 113 项和 `default_token_audience` 2 项计入总数。
  首页标签专项 `personal_workspace_tabs_acceptance` 1 项已计入显式专项统计。
- Docker PostgreSQL 17.12 使用受限运行角色。显式执行 `keylo_console_*`，76/76 通过。
  K1 六个套件与 `application_oidc_storage` 共 40/40 通过。
- OAuth 库测试 `provider_metadata_and_exchange_revision` 和
  `encrypted_provider_storage_upgrade_and_no_downgrade` 各 1 项通过。
  原生迁移、轮换和加密备份恢复测试共 4 项通过。
- 在现有隔离网络内使用 Linux ARM64 musl release 和 PostgreSQL 17.12。
  `k3_*` 51 项及 `application_registration`、`last_admin_runtime`、
  `super_admin_bootstrap_concurrency`、`monitoring_audit_api_acceptance` 各 1 项共 55/55 通过。
- 同环境中 `k2_*` 6 项、`machine_certificate_binding_database` 2 项、
  `private_acme_dns_grant_http_acceptance` 和 `private_acme_process_acceptance` 各 1 项共 10/10 通过。
- Linux ARM64 musl release 隔离专项另通过 50/50。包含 K1 18 项、K4 5 项、K5 4 项、
  证书绑定服务令牌 2 项，以及隔离、默认客户端、权益、配额、字典、岗位、CSV、文件、菜单、
  Passkey 和数据库迁移范围共 21 项。
- 按测试名核对默认忽略的 363 项。显式执行的 237 项全部通过，另 126 项未纳入本轮专项统计。
- Cloudflare Worker 独立本地路由测试 5/5 通过。33 条页面路径与 Console 当前路由匹配。
- Mailpit v1.21.8 真实 SMTP 测试覆盖服务重启。发布脚本和许可检查通过。
- 首位管理员的身份源变更通过 4 项真实无头浏览器操作。PostgreSQL 核对系统与平台审计使用同一操作 ID。
- 后端 Dockerfile 标准 ARM64 构建验证通过。原始 AMD64 Dockerfile 在本机 QEMU 中执行
  `rustc --version` 时发生段错误。交叉编译的 AMD64 musl 静态二进制通过版本启动和许可检查。
  正式 AMD64 Dockerfile 构建仍须在原生环境验收。

### Console 与真实配对

以下本机配对验收对应 Console `85da47dc`、Keylo 功能基线 `6ba29e25` 和 Worker `83b71a13`。
这些结果不代替本次发布提交的完整 CI 和目标环境升级验收。

- Console 静态检查、E2E 类型检查、knip、构建和脚本测试通过。691 项单测、
  214 项浏览器组件测试和 Playwright 模拟接口端到端测试 290 项通过。
  独立 OIDC 测试 1 项按环境跳过，另在独立环境执行。
- 真实浏览器经 Docker Nginx 1.31.9 访问 API。回归使用 PostgreSQL 17.12、私有受限运行角色和 157 条迁移。
  Cloudflare Worker 的线上联调尚未执行。
  后台无头 Chromium 使用合成数据。17/17 通过，其中包括 P0 五项、真实 TOTP 审批和撤权恢复。
- 业务覆盖成员权限、组织应用启停、部门、收件箱、文件及 CSV 预检、导入、导出、下载和删除。
- 历史专项分别对应 `1923c6a` 首装 TOTP 创建信任域和签发策略，`c6d2f74` 工作负载新增、停用和撤销，
  `b389c3d` 身份源创建、密钥轮换和启停，`59db6fc` 首装 TOTP 角色编辑。
  `e71d3bb` 验证全局账号撤权及账号启停，2/2 通过。`00ba0f1` 验证 Spring OIDC 授权与拒绝。
  历史结果不替代最终候选复验。
- 首页修复前后分别检查 3 种尺寸和 2 条路由。受控等待 bootstrap 和 session 时，
  新版 12 次检查均未显示登录外框。加载图标与文字偏差小于 3 CSS 像素。
  确认未登录后，401 转到登录并保留合法返回路径。503 留在当前页显示重试。
  登录默认进入 `/dashboard`，刷新会话完成后恢复原受保护路径。
- 重新检查 32 个路由的 96 个状态。中文桌面检查明暗主题，英文窄屏检查深色主题。
  未发现页面水平溢出或脚本异常。截图使用合成响应，真实写入由上述业务测试验证。
- 独立 Spring OIDC 真实测试 1/1 通过。
  验证覆盖管理员同意前 MFA、拒绝和同意。外部第三方真实身份源尚未验证。
- 全新安装后，首位管理员通过 TOTP 创建并编辑组织角色，真实测试 1/1 通过。
  两次刷新角色页均未显示登录外框。PostgreSQL 核实旧权限已移除、新权限保留，
  `role.create` 和 `role.replace` 审计各成功 1 条。
- Console 本地 release 目标镜像分别验证 linux/arm64 和模拟 linux/amd64。
  启动健康、Nginx 配置、深链接、API 与发现代理、单一 `nosniff` 响应头和许可检查通过。

失败时停止该增量的阶段退出。保留原操作 ID、审计和备份，核查未知写入结果。
已共享迁移使用更高版本修复。回退前核对旧程序与数据兼容性，并在隔离库验证恢复。
生产网络、跨主机故障和硬件验收仍需目标环境证据。

## 4. 应用接入与实时授权

[应用接入与实时授权设计及分阶段开发计划](03-application-realtime-authorization.md)
覆盖 A1–A5 登记、组织角色和成员、`aud=service-a` 用户令牌及服务代查。
当前只交付设计。代码、迁移、Console 和服务 A 实现等待用户授权。
实施时按设计第 8 节顺序验收，默认关闭新能力，按单应用启用。
失败时停止新签发与代查，服务 A 拒绝业务请求。

## 5. Console 会话安全策略

本轮完善管理员和普通用户的空闲及绝对时限。策略由具名平台管理员通过现有平台参数权限读取和修改。
修改必须完成 TOTP 复验，保留原操作 ID、强 ETag、审计和回执。通用参数接口不开放安全设置。
会话策略提交使用 OpenAPI 1.22.0，共 107 条路径和 145 项唯一操作。
双仓配对时须固定该文件的提交和摘要，并执行规格与路由清单检查。

| 顺序 | 工作与验收 |
| --- | --- |
| 1 | 增加策略默认值、现有会话迁移及登录时限快照。组织切换保留原期限。 |
| 2 | 增加策略读写和显式活动接口。验证管理员权限、TOTP、版本冲突、幂等和审计。 |
| 3 | Console 显示当前期限、管理策略和退出状态。跨标签页核对登录会话标识。 |
| 4 | 使用隔离 PostgreSQL 和真实路由验证旧会话、新登录、过期、撤销及故障行为。执行双仓格式、构建和受影响测试。 |

策略只影响新登录。回退前停止新版本实例并核对旧程序对数据库变更的兼容性。
保留审计、回执和原有会话期限。已共享迁移使用更高版本修复。
发布、合并和部署须分别取得授权并核验对应产物。

本轮后端提交为 `12da990a`，Console 提交为 `1ac2469`。114 项规格、699 项单元、
214 项组件和 298 项浏览器测试通过。独立 OIDC 测试也通过。

## 6. 数据表精简 P1–P5

从 `12da990a` 开始，在 `feat/console-session-security` 实施[数据表精简方案](../design/05-database-consolidation.md)。
用户已确认无外部调用。迁移保留账号、有效授权、撤权和审计数据。两套 Neon 测试库均从 159 条迁移
升级至 164 条，19 组数据一致，升级后为 109 张表。K2、K3、K4、旧会话退役及两类恢复演练共
21 项通过。本地全新安装后真实 TOTP、OIDC 授权码和 UserInfo 联调通过。生产部署尚未验收。

| 阶段 | 当前候选范围 | 验收重点 |
| --- | --- | --- |
| P1 | 删除旧 `sessions` 和旧数据库接口。 | 未过期旧记录阻止迁移。验证会话及审计的租户范围。 |
| P2 | 删除 `refresh_tokens`，原生刷新统一使用完整会话链。 | 验证无匹配旧令牌及撤销冲突会阻止迁移。验证轮换、重放、停用和密钥轮换。 |
| P3 | 平台角色统一使用 `principal_roles`，删除 `user_roles`。 | 核对主体、角色、安装授权、撤权及最后管理员保护。组织角色保持独立。 |
| P4 | 三类变更历史合并到 `object_change_history`。 | 核对快照、版本、对象类型和资源租户范围。 |
| P5 | 平台与组织字典合并到两张范围表。 | 核对软删除、版本、顺序、唯一约束、复合外键及组织隔离。 |

先执行空库及历史结构升级，再验证迁移重试、失败回滚和受限运行角色。执行
`cargo test --locked --offline --test keylo_legacy_session_retirement -- --ignored`，
并执行 P3–P5 的迁移测试和受影响的权限、审计、字典及刷新集成测试。
完整命令和结果以本轮验收记录为准。旧实例须在迁移前停止。回退前停止写入，核对升级后的撤权和业务变化。
旧程序需与备份中的数据库和配置配对恢复，不能直接连接已删除旧表的数据库。

## 7. 维护入口

- [产品 API 说明](../design/01-keylo-console-api.md)和[OpenAPI](../design/keylo.openapi.json)定义接口。
- [产品领域设计](../design/02-keylo-product-domains.md)说明资源和权限范围。
- [身份与信任架构](../design/KEYLO_IDENTITY_TRUST_ARCHITECTURE.md)和
  [平台架构](../design/KEYLO_PLATFORM_3_ARCHITECTURE.md)说明安全职责。
- [T7 验收矩阵](../acceptance/07-t7-product-acceptance-matrix.md)保留各候选的证据边界。
- [部署手册](../operations/DEPLOYMENT.md)和[发布规范](../operations/RELEASE_POLICY.md)说明运行及发布要求。

## 8. 普通用户自助配置 TOTP

为当前 Console 登录人提供 TOTP 状态、登记、验证启用和停用接口。保留管理员强制 MFA 规则。
当前 [OpenAPI](../design/keylo.openapi.json) 为 1.23.0，共 111 条路径和 149 项唯一操作。
Console 配对时固定该文件的提交和 SHA-256，并执行规格及路由清单检查。
登记请求验证当前密码，使用绑定当前会话的五分钟有效期。验证成功才启用因子。
停用需要当前密码和未使用的验证码。禁止覆盖已启用因子、停用强制 MFA 或造成无法登录。

验收覆盖来源与防伪检查、权限隔离、过期及重放、限流、审计、敏感响应禁止缓存、
现有登录及复验兼容。启用或停用成功后撤销本人 Console 会话并清除 Cookie，要求重新登录。
验证使用独立 PostgreSQL 和真实路由。迁移仅增加短期待绑定字段，不保存明文密钥或验证码。

失败时保留原因子和有效会话，待绑定状态按期限清理。回退前停止新接口调用，核对已启停的因子和会话撤销。
保留密钥与审计，使用经过验证的备份和匹配版本恢复；不得通过恢复旧会话绕过重新登录。

本轮规格测试 115 项通过。两套 Neon 测试库均从 164 条迁移升级至 165 条，19 组数据保持一致。
真实 PostgreSQL 专项 3 项通过，覆盖启停与重新登录、本人权限边界及强制管理员 MFA 禁停。
生产部署仍须按目标环境单独验收。
