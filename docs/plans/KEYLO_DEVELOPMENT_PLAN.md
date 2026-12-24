# Keylo 线性开发主线与功能清单

> 当前执行入口为[开发计划入口](README.md)，阶段位置与验收状态见[线性阶段验收状态](KEYLO_LINEAR_STAGE_GATE_STATUS.md)。本文件的旧路线、时间和“当前”状态均为历史快照，具体以各节日期为准，不作为当前排期。
>
> 新增研发顺序以[身份与信任开发计划](KEYLO_IDENTITY_TRUST_DEVELOPMENT_PLAN.md)（T0–T7）、[总体架构设计规范](../design/KEYLO_PLATFORM_3_ARCHITECTURE.md) 和 [身份与信任架构](../design/KEYLO_IDENTITY_TRUST_ARCHITECTURE.md) 为准。[K0–K11 合并迁移计划](KEYLO_KEYSTONE_MIGRATION_PLAN.md) 保存历史验收和独立迁移边界。本文件保留历史验收、现有能力及未决安全证据，不作为并行功能路线。旧发布候选不自动恢复授权。

> 更新时间：2026-12-13
>
> 最新复核：2026-12-13。阶段 0–23、R13 和 R14 已完成各自约定验收。R15 按维护者调整后的验收范围通过四项 PR CI、三十三组生产 OAuth 回归及三项显式数据库/浏览器专项，已 Rebase 合并；补充账户上下文及跨用途端到端测试明确未执行、不作为本轮退出条件。合并后的独立 main CI 四项均已通过。R16-A 外部凭据与响应模型分离已合并，独立 main CI 四项均通过；R16-B1 停止新上游凭据留存和正常读取已通过本地红绿专项、四项 PR CI 及独立 main CI；Release 治理 PR 已验收合并。R16-B2 只读盘点工具的 PR 及独立 main CI 已通过；合成处置与恢复演练 PR #34 四项 CI 通过并已合并。维护者已解除 v3.0.0-rc.1 发布冻结；PR #36 已 Rebase 合并并通过独立 main CI；PR #37 密钥环与认证加密已通过四项 PR CI、Rebase 合并及独立 main CI；PR #38 安全密钥文件加载已通过四项 PR CI、Rebase 合并及独立 main CI；PR #39 加密持久化及 PR #40 历史凭据事务迁移已通过各自 PR CI、Rebase 合并及独立 main CI。五切片收敛完成，恢复线性研发。传统 OAuth Provider 事务轮换 PR #41 已通过 PR CI、Rebase 合并及独立 main CI；密文跨轮换逻辑备份恢复 PR #44 已通过完整 PR CI、Rebase 合并及独立 main CI。历史凭据处置离线预审 PR #45 已通过 PR CI、Rebase 合并及独立 main CI。当前唯一候选为离线聚合结果核对，不授权真实数据处置。真实数据处置和 R16-C 统一会话仍待后续切片。历史记录以第 13.7.13–13.8 节最新状态为准；已合并不等于已发布。
>
> 本轮代码基线：`eed24ccf94dc210064dbeaf0ddbbcab0de1a391d`。2026-11-07 已获取远端引用并确认无需快进，`main` 与 `origin/main` 一致。原始代码审查基于 `94c4565`；本轮复核见第 12 节。阶段 8–12 已完成实现与本地验收；阶段 13 已完成日志脱敏实现，Rust 依赖测试因当前执行环境没有可用 crates.io 证书链而待环境验证。历史发布线为 `v2.1.2`，不表示当前 HEAD 已发布；本轮不查询或监测 GitHub CI。
>
> 本文原计划将自身作为维护中的开发计划。自 2026-12-21 起已调整为历史功能清单；当前计划入口和文档职责见[开发计划入口](README.md)。主线设计描述产品边界和技术规则，接口、使用、运维和历史发布文档分别承担各自职责；`docs/archive/` 不作为开发依据。

> 当前开发状态截至 2026-12-24，源码基线为 `9898e893c46271b7c85341d64d8d77de9e1ddd7b`。D3-C、T6.2-A、T6.2-B 和 T6.2-C1 已通过本机切片验收。C1 通过 Keylo TLS 和真实 `instant-acme 0.8.6` 完成签发账户撤销，并验证 signer DER 与 CRL snapshot 绑定。C1 只接受省略 `reason` 的请求，不保存或发布 signer DER，也不接入 T5 runtime worker。下一步为 T6.2-C2a。按当前 CSR 公钥允许范围，C2a 要覆盖 RSA 2048–8192 bit 与 RS256/384/512、EC P-256 与 ES256、EC P-384 与 ES384，并验证证书私钥 JWK 与目标证书 SPKI 精确匹配。现有 P-384/ES384 E2E 是一个正例。C2b 随后验收持有全部 identifier 有效授权的其他账户及部分授权拒绝。两项完成前不声明完整 RFC 8555 §7.6 授权覆盖。T5 worker 进程接线、T7 单 SHA 验收和 K11 仍未完成。请以[开发计划入口](README.md)和[线性阶段验收状态](KEYLO_LINEAR_STAGE_GATE_STATUS.md)为当前状态来源。

## 历史 K3 执行记录（2026-12-19）

K0/K1/K2 核心已经完成阶段验收。当前唯一实施阶段是 K3，K4 保持暂停。最近 K3 请求路径和 RLS 补齐切片已完成并分别推送：

- `f3ffb57` 接入 resource create/list 的显式 Tenant/Global context；Rust PostgreSQL 17 `resource_create_and_list_require_matching_tenant_scope` 1/1，现有 `test_organization_authorization_is_live_and_cross_tenant_safe` 1/1。resource update/history/permission 管理路径仍未完成。
- `0f3b227` 接入组织 manager 的 OIDC/service client create/list/get/update/rotate 的 Tenant context 和平台 Global scope；Rust PostgreSQL 17 `oidc_and_service_paths_keep_organization_scope_in_one_tenant` 1/1，`test_organization_oidc_client_is_scoped_and_live` 1/1、`test_external_customer_owner_manages_only_organization_services` 1/1。
- `b154f7f` 已为 14 张 Tenant 表启用并 FORCE RLS；`k3_rls_policy_enforcement` 和 `k3_rls_final_preflight` 各 1/1，最新 preflight status=`enabled`。
- `85ae563`、`6dc55bb`、`aa3a32c`、`2480024` 分别补齐 machine/session、OIDC browser session、legacy identity source 和 security-state audit 的首次 RLS 查询作用域；对应 `k3_machine_session_rls_bootstrap`、`k3_oidc_browser_session_rls_bootstrap`、`k3_identity_source_rls_bootstrap`、`k3_security_state_audit_rls_bootstrap` 均在 fresh PostgreSQL 17、`NOSUPERUSER/NOBYPASSRLS` fixture 中 1/1 通过，覆盖跨 Tenant 拒绝、Tenant/Global 审计、歧义 fail closed 和连接池 scope 清理。
- `4d94c2a` 和 `12f7910` 分别补齐 auth Tenant claim lookup 与 customer-support Tenant lookup；`k3_auth_tenant_claim_rls_scope`、`k3_customer_support_route_rls_scope` 均在 fresh PostgreSQL 17、`NOSUPERUSER/NOBYPASSRLS` fixture 中 1/1 通过，覆盖 JWT `tenant_id`、跨 Tenant/unknown Organization 拒绝、active/disabled Organization 状态和连接池 scope 清理。
- `d0e702b` 和 `04b8647` 分别验证 identity cleanup/audit 与 background RLS scope；`k3_identity_cleanup_audit_rls` 和 `k3_background_rls_scope` 均在 fresh PostgreSQL 17、`NOSUPERUSER/NOBYPASSRLS` fixture 中 1/1 通过，覆盖 Tenant source reconfigure、session revoke、Tenant/Global audit、OIDC unlink cleanup、Global authorization cleanup、detached writer、强制删除失败回滚和连接池 scope 清理。
- `runtime_acl_deployed_schema_review` 已完成本机 disposable Compose 复核：scratch image `keylo-runtime-acl-review:current`（Keylo 3.0.0-rc.1）上的 `scripts/check_production_compose.py` 全矩阵通过；独立 PostgreSQL 17 catalog 核对 migrator/runtime 角色属性、14/14 ENABLE+FORCE RLS、14 policy、62 migrations/latest `20261222140000`、RUNTIME_PRIV、OWNERS、MEMBERSHIPS 以及 runtime 无 scope/Global/Tenant 隔离和 DDL/TRUNCATE/写 migration 拒绝。临时资源已清理；真实生产 ACL、已部署 schema 和外部 RLS 运维日志未核验。

RLS 已启用并完成上述八个首次查询补齐切片。本机 disposable Compose/deployed-schema review 已通过，但真实生产 ACL、已部署 schema 和外部 RLS 运维日志仍未核验。上述结果只记录本切片定向 Rust PostgreSQL 17、HTTP 集成测试和本机部署复核；本批次没有重跑 `scripts/run_tests.sh` 全套测试，不把完整测试套件标记为通过。下一项仍留在 K3，不进入 K4。

## 1. 使用规则

Keylo 的主线目标是让通用 IAM 更容易部署、接入、理解和排障。开发顺序固定为：

1. 已交付能力作为当前基线，不再重复排期。
2. 只实现“下一切片”，完成验证、提交和推送后再决定下一切片。
3. 新增功能必须先明确使用场景、接口约定、数据迁移、权限边界、失败行为、审计和回滚，再进入实现。
4. 需要数据库的集成测试只使用本机 Docker；不可用时标记为未完成，不用 mock 或静态结果代替。
5. 每个可独立验收的功能单独提交并立即推送；Rust 仓库提交前必须通过 `cargo fmt --all -- --check` 和 `cargo clippy --workspace --all-targets -- -D warnings`。

本轮只审查代码并更新、提交和推送本文，不授权修复业务实现、修改部署配置或发布版本。后续实现须由用户确认。文档回滚只撤销本次计划改动，不恢复已撤销的凭据或修改数据库。

状态含义：

- `已完成`：代码、文档和与风险匹配的验证已经交付。
- `下一切片`：当前唯一允许进入实现的功能范围。
- `进行中`：范围已确认，正在实现或补齐验收证据。
- `后续候选`：已有代码或验证缺口，但必须等当前切片完成后再确认实现范围。
- `未排期`：不是当前主线任务；除非出现真实使用信号，否则不得转入实现。
- `待环境验证`：功能边界已经写清，但验证所需的外部环境本次没有执行。

### 1.1 交付与发布边界（2026-12-13）

- 稳定版本为 `v2.2.0`；原 `v3.0.0-rc.1` 准备已解除冻结且未发布。`v3.0.0-rc.2` 已作为 prerelease 发布，annotated Tag、GitHub Release、GHCR digest `sha256:6396a7a5c95893b6369000491ce08ee5260d66ba659abea6312d1f09bdf033cb`、Cosign、SBOM/provenance 和四个 Release 资产均已验收（[Release](https://github.com/bruceblink/Keylo/releases/tag/v3.0.0-rc.2)）。[CHANGELOG](../../CHANGELOG.md) 保留本次版本章节和新的 Unreleased 章节。[候选版本升级说明](../operations/UPGRADE_3_0_0_RC_1.md) 仅为原历史范围。本次全新安装交付范围外不要求生产部署、历史数据迁移或受控切换；如未来需要生产操作，另行授权并参见[生产部署手册](../operations/DEPLOYMENT.md)。
- R16-A 运行时提交 `f1da09d912f9ef9d2ff8be125fa8aa7f1e095a8f` 的 [独立 main CI 48974248381](https://github.com/bruceblink/Keylo/actions/runs/48974248381) 四个 job 已全部成功；其后的 `63abe67f0a1d9e8793b153b99d84a89416ea5cb7` 仅修改本计划。R16-B1 [PR #31](https://github.com/bruceblink/Keylo/pull/31) 已通过四项 PR CI 并 Rebase 合并为 `8f6750b84d13c672be8fd23ea906ec63be1c8a2f`；独立 [main CI 49052892348](https://github.com/bruceblink/Keylo/actions/runs/49052892348) 已通过四项检查。状态变化以实际 CI 与最新阶段记录为准。
- 版本号须根据实际变更和公开 API 兼容性确定；R16-A 移除凭据字段的客户端影响必须在版本冻结前复核。R16-B/R16-C 不因发布治理自动完成或合并。
- 版本准备提交统一同步 Cargo.toml、Cargo.lock、README、CHANGELOG、开发计划和生产部署手册，并通过 PR 及精确版本提交的独立 main CI 后才可创建正式 Tag。只改文档的提交不继承其他 SHA 的发布资格。
- Release 规范及验收证据清单见 [Release 规范](../operations/RELEASE_POLICY.md)，部署与回退见 [生产部署手册](../operations/DEPLOYMENT.md)。发布门禁失败时禁止补发未验收的镜像或移动正式 Tag；保持现有安全和功能 CI。

## 2. 线性路线

| 顺序 | 阶段 | 状态 | 结果 |
| --- | --- | --- | --- |
| 0 | 认证、会话、授权、组织和运行基线 | 已完成 | 形成当前 `v2.1.2` 发布线的可用能力和安全边界。 |
| 1 | 账户自助安全闭环 | 已完成 | 邮箱验证、忘记密码申请、密码重置邮件流程、首次强制改密、会话撤销和真实 SMTP 账户链路已完成并通过本机 Docker 验收。 |
| 2 | 托管账户恢复页面 | 已完成 | 已将邮箱验证和密码恢复 API 接入同源可点击页面，并通过真实后端、Docker 邮件链路和 UI 验收。 |
| 3 | 托管账户恢复 UI 自动化回归 | 已完成 | Playwright/Chromium 回归、Computer Use 可见窗口验收和 CI 检查均已通过；不增加产品 API 或账户功能。 |
| 4 | OIDC 登录页的账户恢复入口 | 已完成 | 代码、单元/HTTP、真实后端 headless 和 Codex 内置浏览器可见交互通过；独立标签不转发授权参数，不改变登录和同意协议。 |
| 5 | 真实后端账户恢复浏览器回归 | 已完成 | 本机独立 Docker、真实 Keylo、Mailpit 和 4 项桌面/移动浏览器测试通过；CI 的 Run Tests 与 Code Coverage 通过。 |
| 6 | OIDC 登录失败后的重试体验 | 已完成 | 只将浏览器 `WrongCredentials` 显示为可重试表单；保留已验证授权参数，不回显密码，不改变认证判定或 API 错误契约。 |
| 7 | 接入样例的 CI 清单对齐 | 已完成 | CI 已触发资源服务样例文件变更，但验证步骤漏掉 Spring resource server；补上 Gradle 测试和 wrapper 配置触发路径，并执行失败关闭回归。 |
| 8 | 强制改密限制覆盖统一授权入口 | 已完成 | 四个统一授权入口复用强制改密检查；新增真实数据库回归确认受限 token 拒绝、重新登录恢复、组织隔离及 service/machine 授权保持。 |
| 9 | 真实依赖测试失败关闭 | 已完成 | 显式配置数据库时，连接、迁移和初始化失败必须导致测试非零退出，不能回退内存路由后报告通过。 |
| 10 | OIDC 登录的限流与账号锁定 | 已完成 | 与已有密码登录入口共用失败计数、账号锁定及来源限流，阻止改用浏览器登录绕过限制。 |
| 11 | MFA 验证的猜码保护 | 已完成 | TOTP、恢复码和 enrollment 确认共享稳定用户 ID 与来源 IP 请求额度，并在解密和 bcrypt 之前限流。 |
| 12 | 改密后撤销旧恢复链接 | 已完成 | 修复已随 `1e5a15f` 进入远端；本轮 Windows MSVC 检查、WSL Docker 全量测试和故障检查通过，补齐真实数据库与 SMTP 验收。 |
| 13 | 认证日志敏感值脱敏 | 已完成 | R12：真实 PostgreSQL Router 日志捕获、MFA 与 OIDC 响应完整性、编码字段及非法 JSON 脱敏回归通过；PR #8 已合并。 |
| 14 | JWT 轮换状态的持久化与恢复 | 已完成 | R5：passive key 绝对到期时间已持久化，重启不会重新激活过期旧 key；真实 PostgreSQL 管理轮换、保留、下线、全量测试和故障探针通过。 |
| 15 | 默认生产 Compose 的启动与回归闭环 | 已完成 | R6、R11：隔离生产 Compose 启动、首启初始化、readiness、全服务重启、MFA/JWT 恢复及 Debian Trixie 静态编译、scratch 运行镜像验证通过；PR #8 已合并。 |
| 16 | MFA 因子启用的并发一致性 | 已完成 | R8：确认写入同时匹配代次与原加密种子；真实 PostgreSQL 受控交错、重置后重登记及恢复码原子提交与回滚回归通过；PR #8 已合并。 |
| 17 | 角色类型变更的组织绑定检查 | 已完成 | R9：角色 update/restore 与授予共用角色行锁；三类绑定、历史恢复和并发写入回归通过 CI，PR #6 已合并。 |
| 18 | 委派成员管理的 OIDC 授权码撤销 | 已完成 | R10：平台与委派成员状态写入共享事务内撤销；组织授权码签发与状态写入使用相容行锁；真实 HTTP 和 PostgreSQL 并发回归、前置专项及完整 CI 通过，PR #7 已合并。 |
| 19 | 工具链与维护文档对齐 | 已完成 | PR #9、#10 已通过完整 CI 并 Rebase 合并；固定 Go 1.27.3、Rust 1.100.1，保留 Debian Trixie/musl/scratch 生产镜像，验证缓存恢复、纯文档过滤与全部既有门禁（实际纯文档事件验证见后续记录）。 |
| 20 | JWT 密钥生命周期持久化一致性补齐 | 已完成 | PR #12、#13、#14 均已通过完整 CI 并 Rebase 合并；单进程七文件提交、失败回滚、未完成事务拒绝启动、人工恢复、跨操作竞争及审计失败语义通过专项验证。 |
| 21 | JWT 密钥来源与管理操作一致性 | 已完成 | PR #15 已通过完整 CI 并 Rebase 合并；显式文件路径不回退，固定密钥来源仍可签发验签，三个管理操作写盘前拒绝。 |
| 22 | Redis 认证限流失败关闭与恢复验证 | 已完成 | PR #16、#18 已通过完整 CI 并 Rebase 合并；真实 Redis 断连恢复、非整数、i64 溢出、大计数与缺失 TTL 恢复专项通过；ACL 拒绝及真实命令超时仍属于未验证边界。 |
| 23 | OAuth state 存储来源一致性与失败关闭 | 已完成 | PR #20 在依赖安全修复后对齐主线，完整 CI 48531746592 和真实 Redis 专项均通过，已 Rebase 合并；有限验收边界见第 13.5 节。 |

阶段 8–12 来自第 11 节的原始审查。阶段 13 来自本轮新增 R12，已完成实现并等待依赖环境验证；阶段 14 已完成，阶段 15 进入实现，不改变已完成阶段编号。阶段 16–18 把原有 R8–R10 明确列入顺序。每项须在前一项结束后复核范围，不同时启动多个产品切片；新增协议和控制台功能仍遵守第 8.2 节的进入条件。

2026-12-09 主线复核：PR #5 已在 [完整 CI 48185987441](https://github.com/bruceblink/Keylo/actions/runs/48185987441) 三个 job 均成功且必要步骤通过后，以 Rebase 合并到 `135868887c1e614a2f87df77ca1063a1706cd19d`，原分支已删除。此轮覆盖 Rust 安全审计、Clippy、单元与集成测试、浏览器回归、生产 Compose 配置与镜像构建；SQLx 0.9.1 与 Rust 1.100 镜像构建兼容性已经验证。阶段 13 的真实 Router 日志捕获、阶段 15 的生产 Compose 启动与重启恢复、阶段 16 的受控 MFA 并发交错仍须分别补齐定向证据，不以普通全量 CI 替代。本轮依据用户继续主线开发的要求，实施阶段 17 的最小缺陷修复，不新增产品功能、API 或数据库迁移；保留历史阶段状态，不提前标记为已完成。

2026-12-09 专项验收优先级调整：PR #6 经 [完整 CI 48192212558](https://github.com/bruceblink/Keylo/actions/runs/48192212558) 通过后，以 Rebase 合并至 `3511373d78319e905a26e8126388f48120cd240e`，原分支已删除。用户要求先关闭阶段 13、15、16 的专项证据缺口，再恢复阶段 18；因此 [PR #7](https://github.com/bruceblink/Keylo/pull/7) 转为 Draft，不再推进其代码。本轮专项修复以当前 main 为基线，分别提交独立变更：

- 阶段 13：`tests/authentication/log_redaction.rs` 通过真实数据库 Router 捕获 HTTP 访问日志，检查 MFA 登记、确认、近期验证、OIDC consent 与 token 交换，以及普通资源 code、请求指标和原始响应。补齐百分号编码字段、非法 JSON 及非法 Location 的安全脱敏；不改变客户端消息。
- 阶段 15：`scripts/check_production_compose.py` 使用独立临时 Compose 项目、生成的测试凭据和预构建生产镜像，检验缺少必需变量时拒绝、非默认宿主端口、首启 setup、真实 PostgreSQL/Redis readiness、全服务停止再启动、MFA 加密种子与恢复码、JWT active/passive keyset 恢复和隔离清理。CI 新增实际运行门禁；Docker 构建排除运行凭据。只修复部署边界，不放松生产检查。
- 阶段 16：`test_mfa_enrollment_generation_interleavings_and_atomic_recovery_codes` 控制两种真实 PostgreSQL 请求交错，并覆盖删除重建导致数字代次复用的边界以及恢复码插入失败回滚。启用条件同时匹配原加密种子和代次，无新迁移或外部 API 变更。
- 镜像构建约束：用户要求使用当前 Debian 稳定版作为构建基线，运行镜像在无特殊运行依赖时采用 `scratch`。Rust 与 Node.js 构建统一为 Trixie，musl 静态链接必须通过 ELF 动态依赖检查；CA 信任根、UTC、前端资源和持久化挂载边界保持。内置 `keylo healthcheck` 替代容器 curl，不改变 readiness 判定；真实镜像进程、生产启动和重启为必需验收项。当前发布目标保持 linux/amd64。
- 专项验收以本轮新 PR 的实际 GitHub Actions 日志为准。未执行 Docker 或 PostgreSQL 的环境不得声称通过；三项均未标记为已完成。只有相应定向测试成功且完整 CI 通过、合并后，才能恢复 Draft PR #7。

2026-12-09 专项缺口最终验收：PR #8 的已审查 head `bfe18b6d593e9a45289c73aba741c621c03c851a` 经 [完整 CI 48206110993](https://github.com/bruceblink/Keylo/actions/runs/48206110993) 的 Security Audit、Run Tests、Code Coverage 全部成功后，以 Rebase 合并至 `7394475e926497d03203b07b0e482f2fee9de2ea`，原分支已删除。以下证据均来自 [Run Tests 实际日志](https://github.com/bruceblink/Keylo/actions/runs/48206110993/job/147970297860)，不是单纯依据 CI 总状态推断：

- 阶段 13：`authentication_log_redaction::test_real_authentication_router_redacts_mfa_and_oidc_credentials` 实际运行并返回 ok。
- 阶段 15：ELF 静态链接检查、scratch 可执行文件、生产模板及缺变量拒绝、实际启动/setup/readiness、全服务重启、MFA seed/恢复码与 JWT keyset 恢复全部通过。当前只确认 CI 实际覆盖的 linux/amd64 镜像，不推断其他架构、外部 TLS/SMTP 或生产部署结果。
- 阶段 16：`database_tests::test_mfa_enrollment_generation_interleavings_and_atomic_recovery_codes` 实际运行并返回 ok；数据库集成测试 31 项通过、0 项失败。
- 阶段 18：原 PR #7 的 [CI 48200622671](https://github.com/bruceblink/Keylo/actions/runs/48200622671) 已通过，但对应旧基线 `3511373d78319e905a26e8126388f48120cd240e`。现保留原有 R10 实现和回归，基于最新 main 重放，协调计划记录，不覆盖已验收的阶段 13、15、16；须以新 head 的 CI 为准。阶段 19 等待阶段 18 完成。

2026-12-09 阶段 18 最终验收：PR #7 的 head `af4e99faa6a7e23aaf3a9301cb7d5f4e56f24f25` 在 [CI 48215386461](https://github.com/bruceblink/Keylo/actions/runs/48215386461) 的 Run Tests、Security Audit、Code Coverage 全部成功，真实 HTTP `test_delegated_membership_changes_permanently_revoke_oidc_codes` 和数据库 `test_organization_oidc_codes_are_revoked_by_lifecycle_changes` 均实际运行通过，前置阶段 13、15、16 回归也通过。PR 已 Rebase 合并至 `c0dc977a6d363d5c65b64f577971398a99a758dc`，原分支已删除。

阶段 19 的首个维护切片按用户要求优化 CI，而不是减少安全或功能验收范围。历史基线 [CI 48206110993](https://github.com/bruceblink/Keylo/actions/runs/48206110993)：总耗时约 30 分 52 秒，Run Tests job 约 20 分 33 秒，Code Coverage job 约 30 分 47 秒，其中 Tarpaulin 安装约 175 秒、重复编译/执行覆盖率测试约 1635 秒。新 CI 设计：

- 四个并行 job：Run Tests（合并功能测试与 Code Coverage）、Production Compose、Security Audit、Integration Examples。Code Coverage 从独立重复执行 job 转为 Run Tests 内必需步骤，生成新 LCOV 报告并检查非空行覆盖率；不新增覆盖率阈值，也不将历史 Tarpaulin 百分比直接与 LLVM 比较。
- Rustfmt、严格 Clippy、全部 Rust 单元/集成测试、真实依赖故障探针、受控/真实 Chromium、生产镜像启停和前置专项、原样例与安全审计全部保留。真实依赖测试继续串行，避免共享数据库 fixture 竞态；故障探针和真实浏览器复用同一次编译产物。移除重复的 Tarpaulin 执行、前端/后端重复构建、宿主机 release 构建和无界 PostgreSQL 等待；真实生产 release 静态镜像仍执行完整验收。
- Rust 编译缓存以工具链、依赖及构建配置隔离，使用 rust-cache 仅复用依赖构建产物；每次清理工作区旧覆盖率数据。Docker BuildKit 缓存、Node/Go/Gradle 依赖缓存各自生效。工具安装使用固定版本的预编译 cargo-audit/cargo-llvm-cov。CI 只取消同一分支或 PR 被后续提交取代的旧运行；保留 main 独立验证和纯文档不触发完整 CI 的规则。
- 新流水线的验收必须核对四个 job 与必要步骤的实际结果，确认阶段 13、15、16、18 的专项测试均运行、正常 Rust 测试数量不低于旧基线 320（既有 1 项故障探针按设计 ignored 并由专用脚本执行）、覆盖率文件有效、缓存恢复和保存日志、完整冷/热缓存耗时。实际收益以新 CI 运行数据为准；此切片尚未验收，不提前关闭整个阶段 19。

2026-12-09 阶段 19 CI 性能切片验收：PR #9 的 head `70f7fb184cb739e180c9eb9adfabcba752b3b495` 在 [CI 48219874432](https://github.com/bruceblink/Keylo/actions/runs/48219874432) 中四个 job 全部通过，无必要步骤失败或跳过，已 Rebase 合并至 `42326766aafbd13c430fb9ed5778c280d740a5aa`，原分支已删除。完整流水线从历史 30 分 52 秒降至 17 分 32 秒，实际减少 13 分 20 秒（43.2%）；正常 Rust 测试 320 项通过、0 项失败、1 项既有专用故障探针按设计 ignored 后由故障脚本单独执行，受控浏览器 7 项和真实服务浏览器 6 项通过。LLVM 行覆盖率 74.30%（22421/30178），保留阶段 13、15、16、18 专项回归。首次 Rust 缓存未命中，Docker 层缓存导出约 205.5 秒；不将该结果宣称为热缓存收益。独立 [主线 CI 48222418951](https://github.com/bruceblink/Keylo/actions/runs/48222418951) 已启动，本轮核查时仍在执行。

阶段 19 工具链切片：以 `42326766aafbd13c430fb9ed5778c280d740a5aa` 为基线，Go RP 模块由 1.25.0 调整为 1.27.3；Sprite 的 Go 1.27.3 已实际通过 `go test -mod=readonly -count=1 ./...`（无独立测试文件）、`go build -mod=readonly` 和 `go mod tidy -diff`，依赖版本及 go.sum 不变。Rust 采用已验证的稳定版 1.100.1 作为本轮固定开发基线；根目录 `rust-toolchain.toml`、CI 和两个 Dockerfile 一致。Docker Registry 返回的 `latest-rust-1.100.1-trixie` 标签与先前 1.100-trixie 标签同一清单摘要，构建增加编译器版本检查；保留 Debian Trixie 构建、musl 静态链接、scratch 运行和原健康检查。README、CONTRIBUTING、Rust/Go 示例及本地样例验证脚本同步当前依赖、LLVM 覆盖率和锁文件规则。当前只有 linux/amd64 已通过生产镜像 CI，不宣称最低 Rust 支持版本或其他架构已验收。本切片不修改业务 API、协议、数据库、发布工作流或任何测试门禁。本段为实施时记录；最终验收见下文。不提前引入第 8.2 节尚未排期的产品功能。

2026-12-09 阶段 19 最终验收：PR #10 的 head `94d792fe27a437c3388ac6e3800f7d3605c03a18`、base `42326766aafbd13c430fb9ed5778c280d740a5aa` 在 [CI 48224155481](https://github.com/bruceblink/Keylo/actions/runs/48224155481) 四个 job 及全部步骤成功后，以 expected head SHA 执行 Rebase 合并至 `0f4493e56c0e53485420ba1413756e9e6e986089`；核对 main 的 tree 与验收 head 一致，原分支已删除。[Run Tests 日志](https://github.com/bruceblink/Keylo/actions/runs/48224155481/job/148031656177)：320 项 Rust 测试通过、0 项失败，1 项既有专用故障探针按设计 ignored 并由独立脚本验证；21 项故障检查通过（另有清理成功记录）；受控浏览器 7 项、真实 Docker 浏览器 6 项通过；LLVM 行覆盖率 74.30%（22421/30178）。真实 PostgreSQL 17.12、阶段 13 日志脱敏、阶段 16 MFA 并发、阶段 18 委派成员授权码撤销定向测试均有 ok 日志。[Production Compose](https://github.com/bruceblink/Keylo/actions/runs/48224155481/job/148031656467) 验证 linux/amd64 scratch 可执行文件、生产配置、启动/readiness、重启及 MFA/JWT 恢复；[Integration Examples](https://github.com/bruceblink/Keylo/actions/runs/48224155481/job/148031656525) 确认 Go 1.27.3、Rust 1.100.1、Gradle 样例；[Security Audit](https://github.com/bruceblink/Keylo/actions/runs/48224155481/job/148031656562) 按原政策通过，仍存在 9 项允许的警告及原有 RUSTSEC-2023-0071 排除项，不等于不存在供应链风险。

CI 实际耗时 13 分 15 秒（历史 30 分 52 秒，减少 17 分 37 秒，约 57.0%）；此前 [PR #9 合并后主线 CI 48222418951](https://github.com/bruceblink/Keylo/actions/runs/48222418951) 13 分 01 秒且全部成功。本轮 Rust 命中 restore-key（并非精确主键命中），Node 缓存命中，Docker 18 层 CACHED、缓存导出约 1.2 秒；不将全部耗时改善归因于缓存。本轮合并后独立 [主线 CI 48230387987](https://github.com/bruceblink/Keylo/actions/runs/48230387987) 已排队，尚无结果。纯文档规则通过 Actionlint 与 22 项本地路径模拟；此时尚未进行独立 GitHub 纯文档事件实测。保持发布工作流与全部质量门禁不变。

阶段 3 源于用户对账户恢复 UI 集成测试的明确要求。Playwright/Chromium 回归、Computer Use 本地可见窗口验收和 CI 检查均已完成。2026-10-03 的 CI run `37089762986`（提交 `1d0b616`）中，Security Audit、Run Tests 和 Code Coverage 全部通过；Run Tests 包含 `Test account recovery UI`，Codecov 上传也成功。Computer Use 检查未提交真实密码变更。浏览器测试中使用受控 API 响应的场景只证明 UI 交互约定，不替代真实 HTTP、PostgreSQL 和 Mailpit 集成测试。2026-10-03 源码核对发现 OIDC 登录页尚未提供恢复入口，因此选择阶段 4；阶段 5 只解决已有功能的验证缺口，不扩展新协议。

阶段 3 验收条件：

1. Chromium 浏览器回归覆盖密码恢复申请的统一成功提示、有效/无效重置 token、邮箱验证成功/失败及无 token 状态。
2. 回归确认敏感 token 从 URL fragment 读取后立即清除、不进入 query string 或浏览器持久化存储，邮箱验证请求只发送一次。
3. 在桌面和 `390x844` 移动视口检查页面可用且无横向溢出；页面控制台无应用错误。
4. `npm ci`、`npm run build` 和浏览器回归通过，CI 对相关前端测试文件执行同一回归。
5. 使用 Computer Use 对本地运行页面完成可见窗口交互验收；真实账户状态或真实密码变更不通过 Computer Use 提交。

## 3. 当前已完成功能清单

| 领域 | 已交付能力 | 当前边界 |
| --- | --- | --- |
| 部署与首启 | SQLx 迁移、Docker Compose 依赖、PostgreSQL/Redis 就绪检查、启动 fail-fast、密文配置、RSA 密钥加载、setup wizard、healthz/readyz、固定基数 metrics。 | 当前以单实例 PostgreSQL/Redis 运行边界为准，不承诺多实例高可用或跨区域恢复。 |
| 标准 OIDC | Discovery、Authorization Code + PKCE、state/nonce、JWKS、UserInfo、consent、浏览器会话、logout、public/confidential client、client secret rotation 与登录页的独立账户恢复入口。 | 仅发布已实现的授权码流程；不包含 Dynamic Client Registration、Device Flow、CIBA、PAR、DPoP 或 Token Exchange；恢复入口不自动继续授权或绕过 consent。 |
| 本地认证 | 用户注册、密码登录、密码复杂度、登录限流、登录锁定、`email_verified` 状态、用户/管理员改密、管理员重置密码、邮箱验证、忘记密码和密码重置。 | `MailProvider` 保持可插拔；当前提供默认禁用模式和 SMTP 适配器，外部邮件服务适配器仍不在主线范围；邮件投递不参与认证授权决策。 |
| MFA 与会话 | TOTP enrollment、近期 MFA、恢复码一次性消费、敏感管理操作 step-up、refresh session 原子轮换、replay 撤销、按主体/客户端/单会话撤销、组织状态联动撤销。 | 人类组织会话只使用当前显式组织上下文；不可把请求头当作组织授权依据。 |
| 密钥与 Token | RS256/JWKS active/passive overlap、access/refresh/service access Token、Token introspection、黑名单、密钥轮换/回滚/下线和审计。 | passive key 只在配置的 overlap 窗口内用于验签，新 Token 只使用 active key。 |
| Principal 与 RBAC | `user`、`service`、`device`、`client` Principal；platform/organization 角色；权限、资源树、单点和批量授权检查；默认拒绝和授权审计。 | 不提供任意策略脚本、composite role 或通用策略表达式引擎。 |
| SaaS 组织 | Organization、user class、membership、组织生命周期、组织角色绑定、组织作用域 OIDC/service client、组织资源过滤、跨组织拒绝、兼容迁移。 | 组织不是 Realm；不做 Realm 复制、计费、套餐、市场或物理分片。 |
| 机器身份 | `service_id + service_secret -> service_access`、`device` Principal、组织绑定 API key、hash-only 存储、轮换、撤销、过期、限流和审计。 | API key 只用于明确声明支持 machine credential 的接口，不进入人类登录或 Bearer Token 流程。 |
| 外部身份 | OAuth provider 登录和账号关联；OIDC upstream Discovery、PKCE、JWKS、UserInfo、JIT、subject 映射、固定组织策略、启停和来源会话撤销。 | `ldap` 目前只有身份源注册元数据，不代表已经支持 LDAP bind、组映射或目录同步。 |
| 管理与运营 | 用户、Principal、客户端、服务、身份源、组织、成员、OIDC client、RBAC、资源、审计、customer-support API；列表接口统一有界分页；审计导出支持稳定游标。 | 当前保持 API-first，不把完整 Admin Console、Account Console、主题系统或管理 CLI 当作默认主线。 |
| 接入与文档 | Node、Go、Rust Axum、Spring OIDC RP 和 Spring resource server 样例；数据库错误响应脱敏；Markdown 相对链接检查接入 CI；自助安全 API 与 SMTP 运维文档。 | 样例构建和本地测试已通过；Keycloak 镜像、TLS、浏览器和跨系统矩阵仍为待环境验证。 |

## 4. 当前基线验证证据

基线证据记录于 2026-09-25，后续切片按日期追加；不同工具、提交和环境的证据不能相互替代：

| 验证 | 结果 |
| --- | --- |
| 本轮 Windows MSVC 基线（2026-11-07，`eed24cc`） | `rustup check` 确认 stable 已是 1.99.1；`rustup run stable rustc -Vv` 为 `x86_64-pc-windows-msvc`。每次 Cargo 操作均在同一 PowerShell 进程初始化 Visual Studio 2026 Build Tools，`cl`、`link` 和 CMake 4.2.3-msvc3 可用。fmt、`cargo check --workspace --all-targets --locked`、带 `--locked` 的严格 workspace Clippy 通过；153 项库测试、12 项无依赖 HTTP 测试、3 项负载测试通过。此结果不代替数据库、SMTP 或容器部署验收。 |
| 本轮前端静态复核与构建（2026-11-07） | 现有依赖下 `npm run build` 通过，使用 Node 24.15 和锁定的 Vite 7.3.6。本轮核对 fragment 清除、无浏览器持久化存储及已有恢复回归，没有确认新的 React 缺陷。前端使用 npm，不引入 pnpm。未执行 `npm ci`、浏览器回归或真实窗口验收；本轮只改计划，UI 变更验收不适用。 |
| 本轮 WSL Docker 全量验证与阶段 12 验收（2026-11-07，`eed24cc`） | `Ubuntu-24.04` 为运行中的 WSL 2，Docker Client/Server 均为 29.1.3；Linux Rust stable 1.99.1，`x86_64-unknown-linux-gnu`。`RUST_LOG=error ./scripts/run_tests.sh` 以 0 退出。独立 `postgres:17-alpine`（`127.0.0.1:55432` → `5432`）与 `axllent/mailpit:v1.21.8`（SMTP `11025` → `1025`，API `18025` → `8025`），容器后缀 `7febbf8db81f0988`；PostgreSQL 连接、Mailpit API 和健康检查通过。fmt、严格 Clippy、153 库、1 customer-support、27 database、91 HTTP、3 load、3 OAuth、12 RBAC、4 SMTP、15 user 共 309 项测试通过，另 1 项专用故障探针按设计 ignored；21 项故障/对照检查通过。`test_password_changes_revoke_pending_reset_tokens` 实际验证三种改密撤销、失败回滚和并发结果；旧会话撤销与 SMTP 投递失败回归也通过。本轮容器、匿名卷、故障数据库与临时凭据均已清理，既有开发服务未改动。该结果不代替 Windows MSVC、生产 Compose 或浏览器验收。 |
| 阶段 15 部署模板复核（2026-11-07） | 使用合成生产变量和临时 secret 文件执行 `docker compose config --format json`，确认 `OIDC_PUBLIC_ISSUER`、`MFA_SECRET_KEY` 映射存在，keys 挂载可写，Keylo `/readyz` healthcheck 存在，缺少必需变量时 Compose 直接失败；CI 已加入部署文件触发路径、Compose 结构检查和 runtime 镜像构建步骤。本机 runtime 镜像构建因执行环境到 crates.io 的证书链校验失败，未启动生产 Compose；未输出配置值。 |
| 阶段 11：MFA 验证猜码保护（2026-10-15） | 新增两个真实 PostgreSQL HTTP 回归通过，覆盖 UID 限额跨 TOTP/enrollment、换 access token 后有效恢复码仍受限，以及可信来源 IP 在不同账户间共享额度；新增额度单元回归验证账号/来源独立上限与窗口过期恢复。现有 MFA 生命周期回归通过。`cargo check --workspace --all-targets --locked`、fmt、workspace Clippy、Markdown 链接和 diff 检查通过。独立 PostgreSQL 17 测试容器及数据已清理；Redis 多实例故障未新增验证，本轮远端 CI 待确认。 |
| 阶段 10：OIDC 登录共享保护（2026-10-15） | 新增回归先因实际 200、预期 429 失败；实现后 9 项新增回归通过。`scripts/run_tests.ps1 -DatabasePort 36132 -SmtpPort 36225 -SmtpApiPort 36825` 完整以 0 退出：152 单元 + 153 集成共 305 项通过（含 91 HTTP，另 1 项默认 ignored 专用故障探针），21 项故障/对照检查通过。使用本机 `postgres:17-alpine`、`axllent/mailpit:v1.21.8`，容器后缀 `e964003522f7`；readiness、fmt、workspace Clippy、actionlint、Markdown 链接和 diff 检查通过。`npm run test:e2e:real` 在 Chromium 153、`1280x720` / `390x844` 真实服务中完成 6 项浏览器回归；前后端构建、PostgreSQL/Mailpit/Keylo readiness 通过。本轮全部容器、匿名卷、临时密钥/凭据及红测数据库均已清理。Redis 多实例和命令故障未新增验证；本轮远端 CI 待确认。 |
| 阶段 9：真实依赖测试失败关闭（2026-10-15） | Bash Docker runner 完整通过，全量 296 项测试通过（152 单元、144 集成；另有 1 项默认 ignored 的专用故障探针），21 项故障/对照检查全部通过。PowerShell 的全量 296 项测试也通过；修复多 Python 路径选择后，单独复测脚本的实际故障调用，21 项检查通过。两套环境均使用本机 `postgres:17-alpine` 和 `axllent/mailpit:v1.21.8`：Bash PostgreSQL/SMTP/API 端口为 `35632/35225/35925`，PowerShell 为 `35532/35125/35825`。两套 runner 的容器后缀分别为 `2d832498bf3e8ee1`、`223a57bee1c8`，依赖均达到 readiness；本轮容器、匿名卷与临时凭据已清理。额外 PowerShell 故障调用使用 `35732` 端口上的独立 PostgreSQL，也已清理。fmt、workspace Clippy、actionlint、Python/Bash/PowerShell 语法和 Markdown 相对链接检查通过。`415d3d5` 的 [run 38698663616](https://github.com/bruceblink/Keylo/actions/runs/38698663616) 已通过 Run Tests（含故障检查）、Security Audit 与 Code Coverage。 |
| CI 安全依赖修复（2026-10-15） | [run 38684723853](https://github.com/bruceblink/Keylo/actions/runs/38684723853) 的 Security Audit 失败；本地复现为 `rustls 0.23.45` 命中 RUSTSEC-2026-0346、0347、0348、0349。仅将锁文件中的 rustls 更新为 `0.23.46`，未新增审计豁免；同一 `cargo audit --ignore RUSTSEC-2023-0071` 以 0 退出，原有 6 条非阻塞警告保留。`fa5bf36` 的 [run 38696219788](https://github.com/bruceblink/Keylo/actions/runs/38696219788) 已确认 Security Audit 与 Run Tests 通过；包含此修复的阶段 9 提交已通过三项 CI，见上一行。 |
| 阶段 8：统一授权强制改密限制（2026-10-15） | 先执行新增回归，原实现因实际 200、预期 403 失败；共享检查接入后新增 3 项全部通过。`tests/authorization/password_change.rs` 由现有 `integration_test` 引入，CI 的 PostgreSQL 测试入口会执行。不可达 `TEST_DATABASE_URL` 的故障注入以 101 退出，不回退内存或跳过。fmt、workspace Clippy、Markdown 相对链接和 diff 检查通过；最终 152 单元、1 customer-support、26 database、82 HTTP、3 load、3 OAuth、12 RBAC、4 SMTP、13 user，共 296 项 Rust 测试通过。本机 Docker 使用独立 PostgreSQL 17（宿主 `32768`）和 Mailpit `v1.21.8`（SMTP `32769`、API `32770`）；首轮 Mailpit 使用随机宿主端口，重启后端口变化导致恢复测试失败，改用固定映射后重跑 SMTP 和尚未执行的 user 套件通过。容器及匿名卷已清理；本切片不改 UI，未执行浏览器回归或确认本次远端 CI。 |
| 代码审查与定向复现（2026-10-15，`94c4565`） | 当前库 `cargo build --lib --locked` 通过。仓库外合成账户 harness 在独立本机 Docker PostgreSQL 17 中确认：受限改密 token 得到 `allowed=true`、普通改密/管理员 reset 后旧恢复链接仍能覆盖密码、组织角色类型变更漏查绑定、成员暂停后恢复使旧 OIDC code 重新可兑换。直接调用真实 OIDC handler 确认已有账号锁不能阻止创建浏览器会话。启动加载器实验确认 1 秒 overlap 到期后旧 token 被拒绝，但重新加载配置又可验签。`docker compose config --format json` 确认生产模板缺少两个必需变量。显式使用不可达 `TEST_DATABASE_URL` 运行迁移测试，错误地得到退出码 0、1 passed；这是测试门禁缺陷的证据，不是数据库验收通过。MFA 猜码保护与 enrollment 竞争仅做静态调用链审查，未运行穷举或并发复现。测试容器及匿名卷已清理；未执行全量测试、外部 SMTP 或远端 CI。 |
| OIDC 登录重试与 Spring Boot 资源服务 CI（2026-10-13） | 提交 `7eb85c0` 的 [GitHub Actions run 38401038528](https://github.com/bruceblink/Keylo/actions/runs/38401038528) 中，`Run Tests`、`Security Audit` 和 `Code Coverage` 全部通过。测试任务包含真实服务 Chromium 回归和 Spring Boot resource server 的 Gradle 测试。该结果关闭阶段 6、7。 |
| OIDC 账户恢复入口代码回归（2026-10-03） | `npm ci`、`npm run build`、原有 Chromium 7 项 UI 交互约定回归、`cargo build --bin keylo`、fmt、workspace Clippy、Markdown 链接和 `git diff --check` 通过。`scripts/run_tests.ps1 -DatabasePort 55432` 使用本机 Docker `postgres:17-alpine`（`127.0.0.1:55432` -> `5432`）与 `axllent/mailpit:v1.21.8`（SMTP `11025` -> `1025`，API `18025` -> `8025`）；readiness、150 单元、1 customer-support、26 database、77 HTTP、3 load、3 OAuth、12 RBAC、4 SMTP 和 13 user 共 289 项全部通过；测试容器、匿名卷和脚本临时密钥目录已清理。 |
| OIDC 账户恢复入口真实后端 headless 检查（2026-10-03） | 独立本机 Docker PostgreSQL 17（`55433`）、Mailpit `v1.21.8`（SMTP `11026`、API `18026`）与真实 Keylo（`127.0.0.1:2346`）readiness 通过。Chromium 在 `1280x720` 和 `390x844` 点击恢复入口，确认同源新标签、`window.opener=null`、无 Referer、原授权 URL/hidden fields/合成用户名不变、无横向溢出/持久化存储/应用错误/外部资源请求；匿名恢复申请经真实 HTTP 返回统一提示，未提交密码修改或真实凭据。后端与 Docker 容器、匿名卷和端口映射已清理；系统策略拒绝递归删除 `C:\Users\likanug\AppData\Local\Temp\keylo-oidc-recovery-ui-9dc0a119da3a`，本轮临时测试密钥、构建副本与辅助脚本待人工清理，不在 Git 中。截图保留在独立临时证据目录。 |
| OIDC 账户恢复入口 Codex 内置浏览器（2026-10-03） | 在可见 Codex In-app Browser 打开真实 Keylo `/v1/oidc/authorize`，点击 `Forgot your password?` 后实际出现独立恢复标签；输入 `.test` 合成标识符并提交真实恢复申请，页面返回统一成功提示，关闭恢复标签后原登录页、原授权 URL 与 8 项 hidden fields 不变。`1280x720` 和 `390x844` 视口检查通过，缺失 token、表单启用/恢复和控制台 error/warn 均正常；截图保存于仓库外。Windows Chrome 首次状态读取因无法可靠判断 URL 而停止，未重试该窗口输入；按用户要求切换内置浏览器后验收通过。未输入真实凭据、未提交密码变更；本次可见交互不证明真实账户邮件投递，SMTP 证据来自独立 Docker Rust 测试。 |
| OIDC 账户恢复入口远端 CI（2026-10-03） | 功能提交 `e789ea3` 已推送到 `main`；run `37104858502` 已完成，Run Tests、Security Audit 和 Code Coverage 全部通过。Run Tests 包含 UI 回归、完整 Rust 集成测试、OIDC relying-party 样例和 release 构建；Code Coverage 完成 tarpaulin 与 Codecov 上传。 |
| 真实服务账户恢复浏览器回归（2026-10-13） | `npm run test:e2e:real` 独立启动本机 Docker `postgres:17-alpine`（本次 loopback 端口 `9061`）、`axllent/mailpit:v1.21.8`（SMTP `9063`、API `9064`）和真实 Keylo（`127.0.0.1:9065`）。就绪检查、前端和后端构建均通过；桌面与移动视口共 4 项浏览器测试通过，覆盖真实 OIDC 恢复入口、授权字段保留、真实 SMTP 邮件链接、邮箱验证、密码重置、token 重放拒绝、新密码登录、旧密码与旧 refresh token 拒绝。`--skip-build -- --grep __force_no_test__` 的受控失败检查返回非零；两次运行都清理本轮容器、匿名卷、Keylo 进程和临时密钥。Computer Use 在 Codex 内置浏览器以 `.test` 合成标识符验证本机恢复申请提示和原登录标签保持；未输入真实账户或提交密码变更。 |
| 真实服务账户恢复浏览器远端 CI（2026-10-13） | 提交 `b7b059e` 的 run `38391938023` 与 `38391937263` 均通过 Run Tests（含真实服务浏览器回归）和 Code Coverage。两次唯一失败项是 Security Audit：锁定的 `quinn-proto 0.11.15` 命中 5 条 RustSec 漏洞。提交 `148b4b8` 将其更新到 `0.11.18`，并满足该版本的 `rand 0.10.1` 依赖；本机 fmt、Clippy 和 289 项 Rust 测试通过。后续 CI run `38395463385` 已全部通过 Security Audit、Run Tests 和 Code Coverage。 |
| OIDC 登录失败重试本机验证（2026-10-13） | `scripts/run_tests.ps1 -DatabasePort 55432` 使用本机 Docker PostgreSQL `17-alpine`（`55432` -> `5432`）和 Mailpit `v1.21.8`（SMTP `11025` -> `1025`，API `18025` -> `8025`）；启动和 readiness 通过，fmt、workspace Clippy 和 293 项 Rust 测试通过，容器、匿名卷与临时密钥目录已清理。`npm run build`、`git diff --check` 和 Markdown 相对链接检查通过。 |
| OIDC 登录失败重试真实服务浏览器测试（2026-10-13） | `npm run test:e2e:real` 启动本机 Docker PostgreSQL `17-alpine`（本次 `8321` -> `5432`）、Mailpit `v1.21.8`（SMTP `8323` -> `1025`，API/UI `8324` -> `8025`）和真实 Keylo（`127.0.0.1:8326`）。前端、后端构建及 readiness 通过；桌面和移动 Chromium 共 6 项测试通过，覆盖真实 OIDC 登录失败、清空密码、保留授权字段、同标签正确重试进入 consent，以及账户恢复和 SMTP 流程；容器、匿名卷和临时密钥目录已清理。 |
| OIDC 登录失败重试 Computer Use 可见窗口检查（2026-10-13） | Codex 内置浏览器连接本机真实 Keylo（`127.0.0.1:3901`）、Docker PostgreSQL `17-alpine`（`3894` -> `5432`）和 Mailpit `v1.21.8`（SMTP `3896` -> `1025`，API/UI `3897` -> `8025`）。只使用合成账户；可见窗口显示统一错误提示、同标签重试页保留用户名且密码为空，正确密码进入 consent。服务进程与带本次 run 标签的 Docker 容器已移除。Shell 自动审批拒绝删除本次 `--serve` 运行的临时目录；临时配置与合成测试密钥仍在本机，未加入 Git。 |
| 托管账户恢复 UI 自动化回归（2026-10-03） | `web` 执行 `npm ci`、`npm run build` 和 `npm run test:e2e`；Chromium 7 项通过，覆盖账户存在性统一提示、密码重置成功/失败、邮箱验证成功/失败/缺失 token、fragment 清理与存储检查、重复提交防护、桌面和 `390x844` 无横向溢出，以及共享 setup 页面回归。API 响应由测试控制，只作为 UI 交互约定验证；页面运行时错误断言为空。Playwright 1.63.0、锁定的 Vite 7.3.6；`npm audit` 为 0 vulnerabilities。 |
| Computer Use 可见窗口检查（2026-10-03） | Codex In-app Browser 在 `1280x720` 可见窗口打开本地 Vite 页面；核对密码恢复表单可输入并启用提交按钮（仅输入 `.test` 合成标识符、未提交），随后打开邮箱验证缺失 fragment 页面并确认稳定提示；浏览器控制台 error/warn 为空。真实密码变更未通过 UI 提交。 |
| UI 自动化 CI 检查（2026-10-03） | `.github/workflows/ci.yml` 已将 Chromium UI 回归接入 Run Tests job，相关 `web/tests/**` 文件纳入触发路径；提交 `1d0b616` 的 run `37089762986` 已完成，Security Audit、Run Tests 和 Code Coverage 全部通过。该证据只对应此提交，不代表后续代码已经通过远端验证。 |
| 本机 Docker 全量验证（2026-09-25） | 使用本机 Docker `postgres:17-alpine`（宿主 `127.0.0.1:55432` -> 容器 `5432`）和 `axllent/mailpit:v1.21.8`（SMTP `127.0.0.1:11025` -> `1025`，API `127.0.0.1:18025` -> `8025`）；PostgreSQL readiness、Mailpit readiness、fmt、workspace Clippy、149 个单元、1 个 customer-support、26 个 database、77 个 HTTP、3 个 load、3 个 OAuth、12 个 RBAC、4 个 SMTP 和 13 个 user 测试全部通过；真实 `AppState::new` 账户邮件流程已验证邮箱验证、密码重置、首次强制改密和失败撤销，Mailpit 重启后再次投递成功，端口不可达和黑洞超时均撤销 token，无效 TLS 配置在投递前拒绝，脚本结束后容器、匿名卷、端口映射和临时密钥目录已清理。 |
| `.\scripts\validate_oidc_rp_examples.ps1` | Node、Go、Rust Axum、Spring Boot OIDC RP 和 Spring resource server 样例通过；该结果不等同于 Keycloak/TLS/浏览器互操作通过。 |
| `.\scripts\check_markdown_links.ps1` | README 和 `docs/` 下相对 Markdown 链接通过；外部 URL、锚点和围栏代码示例不在检查范围内。 |
| `actionlint .github/workflows/ci.yml`、`git diff --check` | 通过。 |
| 托管账户恢复页面 UI 验收 | 使用 computer-use 在可见 Codex In-app Browser 窗口完成真实交互；页面访问本地 Keylo `127.0.0.1:2345`，邮件来自本机 Docker Mailpit，覆盖恢复申请、邮箱验证成功、密码重置有效 token 表单、fragment 清除、无效 token 错误状态，并在 `390x844` 视口检查移动布局。Computer Use 要求最终改密步骤交由用户接管，因此未通过该工具提交新密码；此前 Playwright headless 真实后端流程已完成密码更新和新密码登录验证。 |
| 托管账户恢复文档和全量回归 | API 参考、端到端快速开始、主线验证记录已更新；本机 Docker 全量测试使用 `postgres:17-alpine`（`127.0.0.1:55432`）和 `axllent/mailpit:v1.21.8`（SMTP `11025`、API `18025`），fmt、Clippy、149 单测、1 customer-support、26 database、77 HTTP、3 load、3 OAuth、12 RBAC、4 SMTP、13 user 全部通过，容器和临时密钥已清理。 |
| GitHub Actions `CI/CD Pipeline`（`main` run `35738231390`、`dev` run `35738263636`） | 均在提交 `b987a2a` 上完成；Security Audit、Run Tests 和 Code Coverage 全部通过。 |
| GitHub Actions `Release`（run `35741991437`） | `v2.1.2` 发布成功，生成双语变更说明并发布 GHCR 镜像。 |

## 5. 已完成切片：账户自助安全闭环

### 5.1 目标

让本地账户在不依赖管理员人工操作的情况下完成邮箱验证和密码恢复，同时不泄露账户是否存在、不记录可重放的敏感值，并保持现有 refresh session 和 OIDC 浏览器会话的撤销规则。

### 5.2 功能清单

| 顺序 | 功能 | 实现要求 | 验收结果 |
| --- | --- | --- | --- |
| 1 | 可插拔邮件投递边界 | 已完成：定义最小异步 `MailProvider` 接口、默认禁用 provider、SMTP 适配器、STARTTLS/隐式 TLS、开发测试明文模式、超时、稳定错误分类、加密密码配置和内存测试 provider；邮件内容及配置密钥在 debug 输出中统一脱敏。 | provider 未配置、消息无效、超时、临时失败和永久拒绝均有稳定结果；本机 Docker Mailpit 已验证真实 SMTP 投递；认证核心不依赖具体邮件服务。 |
| 2 | 用户邮箱验证 | 已完成：认证用户请求短时一次性 token；服务端仅保存 SHA-256 摘要，token 绑定当前邮箱；provider 失败会撤销未投递 token；真实 SMTP 流程通过应用默认装配路径发送。 | `POST /v1/user/email-verification/request` 和 `POST /v1/auth/email-verification/confirm` 已覆盖真实 Mailpit 投递、成功、重放、过期、邮箱变更、限流和投递失败；审计不写入原 token。 |
| 3 | 忘记密码申请 | 已完成：按邮箱或用户名申请；响应不区分账户存在性，identifier 和 IP 均受限流保护；只为 active、已验证邮箱且有本地密码的账户投递；真实 SMTP 流程通过应用默认装配路径发送。 | 无账户枚举；每个账户只保留一个有效待消费 token；Mailpit 已验证真实邮件内容和收件人；投递失败会撤销 token。 |
| 4 | 密码重置 | 已完成：校验一次性恢复 token、密码复杂度和账户状态；成功后撤销该用户现有 refresh session 与 OIDC 浏览器会话，并保留首次登录强制改密标记；真实 SMTP 账户流程已验证首次登录和改密闭环。 | 旧密码、旧 refresh token、旧浏览器会话和已消费 token 均不能继续使用；改密后新登录不再携带强制改密标记。 |
| 5 | 接口、文档和回归 | 已完成：同步更新 API 参考、开发计划、匿名响应、错误码语义和 HTTP/数据库回归测试。外部邮件 provider 适配器仍保持在边界之外。 | 客户端能按公开接口完成闭环；数据库故障、邮件故障、token 重放、邮箱变更和并发消费默认拒绝。 |

### 5.3 实施顺序与提交边界

邮件 provider、用户邮箱验证、忘记密码申请和密码重置已完成。真实 `AppState::new` 已验证会按配置装配 SMTP provider，账户接口能从 Mailpit 收到验证和重置邮件，并完成 token 消费、首次强制改密和失败撤销。SMTP 适配器只负责一次投递尝试，密码可通过统一 AES-256-GCM 密文文件加载；投递失败会撤销新建的一次性 token。密码恢复 token 只保存 SHA-256 摘要，绑定当前已验证邮箱，成功消费在同一事务内更新密码、撤销 refresh/OIDC 会话并写入审计。SMTP 生产运维加固已完成；协议和基础设施扩展仍未排期。

这是面向用户的认证功能。若实现涉及 `web/` 页面，提交前必须完成真实窗口验收；真实窗口无法启动时，至少执行 headless 渲染和交互测试，并在验证记录中明确限制。仅修改 API 和服务端时，以真实 HTTP 测试和本机 Docker PostgreSQL 集成测试为准。

## 6. 已完成切片：SMTP 生产运维加固

状态：已完成。该切片只处理已经接入 SMTP 后的运维可见性和恢复验证，不引入 outbox、后台重试或新的邮件服务适配器。

交付结果：固定基数投递指标、启动配置检查、SMTP 失败分类日志、Mailpit 故障恢复回归和
SMTP 运维文档均已完成并通过本机 Docker 全量验证。`/metrics` 暴露
`keylo_mail_deliveries_total`，应用只记录六种固定结果；启动和运行时日志只记录稳定分类
与下一步动作，不包含敏感邮件或 SMTP 原始诊断。详细操作步骤见
[SMTP 账户邮件运维](../operations/SMTP_OPERATIONS.md)。

范围固定为：

1. 为投递成功、超时、临时不可用、永久拒绝和配置禁用增加固定基数指标；指标不得包含收件人、账号标识、token、邮件正文或 SMTP 原始回复。
2. 增加 SMTP 配置启动检查和证书/超时失败的可操作日志分类；日志只保留稳定错误类别和下一步动作。
3. 增加本机 Docker Mailpit 的恢复回归：服务重启后重新投递；SMTP 端口不可达和超时保持失败关闭并撤销 token；TLS 配置错误在启动阶段拒绝且不创建 token。已完成。
4. 更新运维文档和发布前验证记录，说明密文轮换、证书更新、故障恢复和清理步骤。已完成。

验收条件：`cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets -- -D warnings`、本机 Docker PostgreSQL 17 + Mailpit 集成测试、固定基数指标测试、失败分类测试和 Markdown/CI 检查全部通过；不得把 Mailpit 结果描述成真实外部 SMTP 供应商互操作结果。

明确不在本切片内：投递队列、异步 outbox、自动重试、邮件模板系统、邮件供应商管理后台和新的外部邮件 API。

## 7. 已完成切片：托管账户恢复页面

### 7.1 使用场景和边界

用户收到邮箱验证或密码重置邮件后，可以直接打开同源页面完成操作，不需要复制 token 或自行编写 API 请求。页面只消费现有一次性 token API，不新增账户状态、数据库表、邮件队列或外部邮件 provider。

本切片包含：

1. `/account/email-verification` 页面：从 URL fragment 读取 token，立即用 `history.replaceState` 清除 fragment，然后调用现有邮箱验证确认接口。
2. `/account/password-reset` 页面：支持输入 identifier 申请重置；从 URL fragment 读取重置 token、设置新密码并调用现有确认接口。
3. 邮件正文只提供同源可点击链接；token 仅位于 URL fragment，不放入查询参数，不写入服务端访问日志、审计记录或浏览器持久化存储。
4. setup 页面与 account 页面共用前端构建和静态资源处理，但保持 setup 初始化和只读状态行为不变。
5. 页面提供匿名、过期、重放、限流、投递失败和网络错误的稳定提示；申请页面不得泄露账户是否存在。

本切片不包含登录、注册、账户资料、MFA 管理、会话管理、完整 Account Console、邮件模板系统、outbox、自动重试或新的外部邮件 API。

### 7.2 实施顺序和提交边界

1. 先更新本计划并单独提交，确认范围和验收条件。
2. 实现共享前端入口、密码重置申请/确认页面、邮件链接和安全响应头，作为一个可独立验收提交。
3. 实现邮箱验证页面和邮件链接，作为一个可独立验收提交。
4. 更新 API/使用文档和验证记录；每个提交通过对应测试后立即推送当前功能分支。

### 7.3 验收条件

1. `npm ci`、前端构建和页面交互测试通过；优先使用真实浏览器窗口完成桌面和移动宽度验收，无法启动真实窗口时使用 headless 并记录限制。
2. 本机 Docker 使用 `postgres:17-alpine` 与 `axllent/mailpit:v1.21.8`，验证邮件链接、成功消费、过期、重放、邮箱变化、投递失败撤销和容器清理。
3. token 只作为收件人邮件中的一次性链接 fragment 传递；页面不将其写入 query string、日志、审计详情、localStorage 或 sessionStorage。
4. Rust 提交前通过 `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets -- -D warnings` 和完整 `scripts/run_tests.ps1`；相关文档变更通过 Markdown 链接检查和 `git diff --check`。
5. setup、OIDC、现有邮箱验证 API、密码重置 API 和会话撤销行为无回归。

## 8. 下一切片的进入条件

### 8.1 已完成切片：OIDC 登录页的账户恢复入口

状态：代码、自动化验证和 Codex 内置浏览器可见交互均已完成。2026-10-11 复审确认阶段 4 已交付。独立 UI 环境已停止并移除 Docker 资源；系统策略拒绝递归删除的临时目录位于仓库外，不阻塞阶段 5，也不属于 Git 交付内容。

使用场景：标准 OIDC 客户端把用户带到 `/v1/oidc/authorize` 后，切片前忘记密码的用户无法从登录页进入已有恢复流程。该缺口来自源码核对，不假设新的客户、协议或管理控制台需求。

实施范围：

1. 在服务器渲染的登录页增加固定同源 `/account/password-reset` 链接，放在登录表单外；补充页面标题、UTF-8 和移动 viewport 元数据，不重做登录或同意页布局。
2. 使用独立标签和 `rel="noopener noreferrer"`；原登录页保留 `state`、`nonce`、redirect URI 和 PKCE hidden fields，恢复页不得接收这些参数、账号或密码。
3. 不新增 API、配置或迁移；不自动继续授权、不跳过 consent、不新增任意 return URL，不修改认证、限流、审计或一次性 token 的边界。
4. 同步更新 OIDC 接口与账户恢复使用说明；以一个功能切片交付，代码回归使用功能提交 `e789ea3`，可见浏览器和 CI 证据记录使用后续文档提交 `809f5ee` 及本计划更新。

验收条件：

- 单元和真实 HTTP 测试确认链接地址、独立标签、安全属性、客户端名称转义以及完整授权参数保留；没有浏览器 session 时仍显示登录表单。
- 浏览器验证点击入口后打开同源恢复页，`window.opener` 为 `null`，请求无 Referer，原表单和原授权 URL 不变；桌面和 `390x844` 视口可用。
- Computer Use 在真实窗口点击入口并确认恢复表单，返回原标签后仍能看到原登录页；不输入或提交真实认证凭据、不提交密码变更。
- `npm ci`、`npm run build`、现有 7 项 Chromium UI 回归、Rust fmt、workspace Clippy、构建、本机 Docker 全量测试、Markdown 链接和 diff 检查通过。

回滚边界：移除该静态链接、页面元数据及其回归即可回到原登录 UI；账户恢复 API、邮件链接、数据库结构和已有会话均不变。

### 8.2 后续顺序

2026-10-13 阶段 5 已完成。本机 Docker 真实服务回归和受控失败清理检查通过；提交 `b7b059e` 的远端 Run Tests 与 Code Coverage 通过。其 Security Audit 发现旧锁文件中的 `quinn-proto 0.11.15` 漏洞，已在独立提交 `148b4b8` 修复；CI run `38395463385` 的 Security Audit、Run Tests 和 Code Coverage 均已通过。阶段 6 和阶段 7 随后完成；阶段 6、7 的合并验收证据见本计划第 4 节。

阶段 5 的完成判定：

1. 一个入口能够有界启动本机 Docker PostgreSQL 17、Mailpit 和真实 Keylo，等待 readiness，失败时退出非零，并在成功或失败后清理容器、端口映射、匿名卷和临时密钥。
2. 测试使用合成账户和合成 OIDC 客户端，通过真实 HTTP/SMTP 和浏览器完成邮箱验证、密码恢复、重放拒绝和新密码登录；不得输出原始 token、密码、密钥或收件人。
3. 浏览器证据覆盖 OIDC 登录页进入恢复页、独立标签安全属性、原授权参数保持、桌面与 `390x844` 视口、控制台错误和横向溢出；邮件投递证据来自本机 Docker Mailpit，并单独标注其边界。
4. CI 执行该真实链路测试；现有受控 API UI 交互约定测试继续保留并单独命名。Rust fmt、workspace Clippy、相关集成测试、Markdown 链接和 `git diff --check` 全部通过。

阶段 5 的回滚边界：移除测试入口、CI 步骤和测试辅助代码即可回滚；不修改生产认证判断、账户恢复 API、数据库迁移或邮件 provider 接口约定。

阶段 5 不承诺外部 SMTP 供应商、Keycloak/TLS 矩阵或发布结果；这些仍需对应独立环境证据。新产品功能必须同时满足以下条件才可加入本文件：

1. 有明确的真实客户端、组织或运维事件，并说明影响范围。
2. 能用现有 Principal、组织和 RBAC 模型表达，若不能，必须说明新增数据模型或协议的必要性。
3. 明确失败关闭、撤销、审计、限流、迁移、回滚和兼容策略。
4. 能在本机 Docker 和真实 HTTP 测试中复现；面向用户的 UI 还要有 UI 验收证据。
5. 只选择一个扩展方向，完成后再重新评估下一方向。

在满足上述条件前，以下内容保持未排期，不属于当前功能清单：LDAP/AD 登录与同步、SCIM、SAML、WebAuthn/Passkey、Device Flow/CIBA/PAR/DPoP/Token Exchange、完整管理控制台、计费/套餐、通用策略脚本、多实例 HA、outbox/webhook 和跨区域恢复。

### 8.3 已完成切片：OIDC 登录失败后的重试体验

当前 `/v1/oidc/login` 把错误凭据返回为 JSON。浏览器用户不能从该响应继续登录。本切片只调整浏览器错误呈现，不改变用户查找、密码校验、组织成员状态检查或授权判断。

实现与本机验收已完成：Rust 单元/HTTP 集成测试、真实服务 Chromium 桌面/移动回归和 Computer Use 可见窗口检查均通过。提交 `0f15c56` 已包含在 `main`；后续提交 `7eb85c0` 的 GitHub Actions run `38401038528` 中，`Run Tests`、`Security Audit` 和 `Code Coverage` 均通过，故本切片已完成。可见窗口测试的 Docker 容器已清理；系统策略拒绝删除 `--serve` 运行的临时测试目录，目录中的测试密钥仍待本机清理，不在 Git 中。

验收条件：

1. 仅 `WrongCredentials` 返回登录重试页，并使用统一错误提示；表单保留用户名和已验证授权参数，不包含密码值。
2. 错误页不设置 OIDC 浏览器会话 Cookie，不签发授权码；输入正确凭据后，浏览器可从同一表单进入既有 consent 流程。
3. 停用用户、无本地密码的外部身份账户、非活动组织或成员关系继续拒绝登录，且失败时不创建浏览器会话。
4. `PasswordChangeRequired` 和其他错误不转换为重试成功；`/v1/auth/token` 的状态码和 JSON 错误格式保持不变。
5. 真实服务 Chromium 回归覆盖错误后在同一标签重试、授权字段保留、密码清空和错误账户拒绝；在 `1280x720` 与 `390x844` 下检查无横向溢出和控制台错误。使用 Computer Use 在可见窗口检查真实服务登录错误和重试，不提交真实凭据。
6. Rust fmt、workspace Clippy、全量本机 Docker 测试、真实服务浏览器测试、Markdown 链接和 diff 检查通过；CI 执行同一真实服务浏览器回归。

回滚边界：撤销错误重试页、对应测试和本节记录即可回到当前 JSON 错误呈现；不修改认证规则、非浏览器 API、数据库结构、MFA 策略或 token 生命周期。

### 8.4 已完成切片：Spring Boot 资源服务样例 CI 对齐

本地脚本已运行 Spring Boot 资源服务样例，但 CI 只运行 Spring Boot OIDC RP。此切片把资源服务 Gradle 测试加入 `Run Tests`，并让 Gradle wrapper 配置文件变更也触发 CI。样例测试必须验证只有 Keylo 明确允许时才放行，并在 Keylo 无法返回授权结果时拒绝请求。

交付与验收：提交 `7eb85c0` 补齐 push/PR 路径和 Gradle 测试步骤；GitHub Actions run `38401038528` 的 `Run Tests`、`Security Audit`、`Code Coverage` 均通过。本切片已完成。

验收条件：

1. CI 的 push 和 pull request 路径规则都覆盖资源服务 Gradle wrapper 配置文件。
2. `Run Tests` 执行 `examples/spring-boot-resource-server` 的 `gradlew test`，并运行明确允许与 Keylo 不可用时拒绝授权的测试。
3. 本机 `.\examples\spring-boot-resource-server\gradlew.bat test --no-daemon`、`actionlint`、Markdown 链接检查和 `git diff --check` 通过。
4. Rust 检查、Docker 服务集成测试和 UI 验收不适用：本切片只调整 CI 路径与测试调用，不改 Rust 代码、服务协议或用户界面。

回滚边界：移除资源服务 CI 步骤及对应路径触发规则即可回滚；不修改样例运行逻辑、授权结果格式或生产服务行为。

### 8.5 已完成切片：强制改密限制覆盖统一授权入口

状态：实现与本地验证已完成。普通 JWT 中间件和四个统一授权入口使用同一签名 claim 检查；改密后旧受限 token 仍拒绝，重新登录才获得正常授权。第 4 节记录实际执行的验证；阶段 8 提交的远端 Run Tests 和 Code Coverage 已确认通过，安全依赖补丁另见第 4 节。

依据：第 11 节 R1。用户被管理员重置密码后，现有 API 允许其用临时密码获得 `password_change_required=true` 的 access token。相同 token 在 `/protected` 被拒绝，却可以通过统一授权接口得到业务放行结果，违反恢复流程限制。

本切片的接口与权限约定：

1. 在统一授权入口解析人类 access token 时复用现有强制改密限制；在权限查询或授权计算之前返回与普通受保护入口一致的 `403 password_change_required`。
2. 覆盖 `/v1/authorize/check`、`/v1/authorize/batch-check`、`/v1/principals/me/effective-permissions`、`/v1/principals/me/resource-tree`。普通已完成改密的人类 token、service token 和明确支持的 machine credential 继续按既有权限规则判断。
3. 拒绝受限人类 token 后不得转而尝试 service/machine 身份解释；原有改密和必要 MFA 恢复路径的允许列表继续由现有策略负责。
4. 无数据库迁移、配置和新产品 API。拒绝行为遵循现有 HTTP/审计约定，不写入 token、密码或恢复链接。

验收与提交边界：

- 使用独立本机 Docker PostgreSQL 和合成内部员工，赋予实际业务权限，再由管理员重置密码。确认临时密码登录返回受限标记，以上四个入口都拒绝，即使该主体本来拥有目标权限。
- 完成改密并重新登录后四个入口恢复正常授权；普通用户、组织作用域、service 和 machine credential 的允许/拒绝案例保持原规则。
- 此切片新增的真实数据库测试必须对连接/迁移失败直接报错，不使用会静默回退或返回成功的 helper；阶段 9 再统一修复既有测试设施。
- 执行相关真实 HTTP/数据库回归、Rust fmt、workspace Clippy、Markdown 链接和 diff 检查后，以一个独立修复提交交付。只有本轮实际执行的结果才能加入“已完成”。

回滚：撤销统一授权入口的受限 token 检查及对应回归即可恢复原行为；这会重新暴露 R1，不涉及数据恢复或迁移回滚，应在明确接受风险时才执行。

### 8.6 当前切片与后续候选的范围与验收

阶段 9 已完成实现与本地验收。真实数据库测试辅助代码现已要求显式 `TEST_DATABASE_URL`；连接、迁移、测试数据和路由初始化错误直接失败，管理员认证 500 不再提前 return。12 项无数据库 HTTP 测试归入 `tests::dependency_free`，负载测试对缺少字段的 JSON 固定要求 422。SMTP 用例要求显式 Mailpit 参数，CI 提供真实容器 ID 以执行重启回归。

**历史记录，当前已移除：** 早期阶段曾使用 `scripts/check_test_failures.py` 启动实际测试二进制，验证数据库套件缺配置和连接失败、迁移 checksum 错误、管理员测试数据初始化错误及真实认证 500 的非零退出。该 Python 故障探针已经删除，当前 K0/K1 不再调用该入口；现行故障路径由 Rust 单元测试和集成测试直接覆盖，真实数据库场景只在显式 PostgreSQL 集成测试中执行。

阶段 9 未更改产品接口、认证规则或数据库，也未新增审计事件。回滚阶段 9 只需撤销测试、脚本、CI 与文档改动，但会恢复对依赖失败的错误通过判定。阶段 10–14 已完成，阶段 15 已进入实现，后续按阶段 16–19 的顺序复核。

阶段 10 已完成实现与本地验收，具体约定如下：

- 共享密码 API 的 `global:{ip}`、`{ip}:{username}` 限流键及原始用户名锁定键；按全局、账号来源、账号锁定的既有顺序检查。OIDC 授权参数仍先验证，保护检查在用户查询及 bcrypt 之前完成。
- 不存在、停用、无本地密码和错误密码统一累计失败并保留原 HTTP 200 重试页；触发账号锁定的本次仍返回原凭据失败结果，后续请求返回 `429 too_many_requests` / `1011`。来源额度的第一个超限请求直接返回 429。拒绝时不创建浏览器 session 或设置 cookie。
- 正确密码仍须通过强制改密与组织上下文检查；这些拒绝不清失败计数，也不算新的密码错误。只有浏览器 session 及响应 cookie 构造成功后才清理计数，consent 仍是签发 code 的必经步骤。
- 复用现有环境变量和 Redis 状态方法，无数据库迁移、新产品 API 或页面改动。非生产且无 Redis 时仅在同一 AppState 内共享；不扩大对既有 Redis 命令故障行为的承诺。
- API 审计事件名保持原值；OIDC 使用固定 `oidc.login.*` 事件，复用固定基数限流指标，新增审计详情不包含密码、cookie、完整表单或明文来源 IP。回滚只撤销此切片的共享保护调用与回归，但会重新暴露 R2。

阶段 11 已完成实现；三个 MFA 因子验证入口共用以下保护约定：

- `/v1/user/mfa/verify` 与 `/v1/user/mfa/totp/verify` 使用同一个 `mfa:account:{uid}` 桶，以及按可信 IP 计算的 `mfa:source:{ip}` 桶；分别复用 `AUTH_RATE_LIMIT_MAX_REQUESTS`、`AUTH_GLOBAL_RATE_LIMIT_MAX_REQUESTS`，并使用 `AUTH_RATE_LIMIT_WINDOW_SECONDS` 窗口。UID 稳定键让更换 token、TOTP/恢复码切换和 enrollment 状态都共享额度。
- 单一因子提交均计入额度，包括成功验证；超限在加载因子、解密 TOTP seed 或 bcrypt 验证恢复码前返回 429，并增加固定基数的拒绝指标。请求不写入验证码或恢复码审计信息。
- 不新增 MFA 配置、API、数据迁移或锁定状态。已配置 Redis 的实例共享已有 Redis 限流键；非生产且未配置 Redis 时由现有 AppState 内存状态实现单进程额度，生产环境沿用现有限流规则在没有 Redis 时拒绝请求。回滚撤销两个 handler 的额度检查和文档条款，会重新开放无界猜码尝试。

阶段 12 的实现已于 2026-11-01 随 `1e5a15f` 进入远端，2026-11-07 补齐本地验收，状态改为“已完成”。`update_user` 的管理员改密、`reset_user_password` 的管理员 reset、`change_user_password` 的用户改密和恢复 token 消费均在同一事务内撤销待消费 `password_reset_tokens`。四条路径统一先锁用户再锁 token，审计详情只记录撤销数量，不写入 token。真实 PostgreSQL 回归已覆盖三条改密路径、错误当前密码的失败回滚，以及改密与恢复消费并发时不死锁且结果互斥；新申请链接仍可使用。本机 Docker 实际运行在 WSL，不能沿用“Windows 没有 docker 命令，因此环境不可用”的结论。Bash 入口的 309 项测试和 21 项故障检查通过，资源清理完成，证据见第 4 节；未确认本次远端 CI。

| 顺序 | 对应问题 | 最小实现边界 | 必须能失败的验收 | 迁移、审计和回滚 |
| --- | --- | --- | --- | --- |
| 9 | R7：测试误报通过 | 显式 `TEST_DATABASE_URL` 的连接、迁移、初始化错误直接失败；数据库测试不得使用内存 fallback，管理员认证 500 不得直接 return。无依赖测试与依赖测试明确分组。 | 故意不可达数据库、迁移失败和初始化/认证 500 均返回非零；正常 Docker 流程执行真实断言并给出准确数量。 | 只改测试设施和 CI，不改认证规则或数据库；回滚会恢复错误的通过判定。 |
| 10 | R2：OIDC 绕过密码登录保护 | 复用已有来源/IP+账号限流与账号失败锁定，在 bcrypt 前检查，失败更新共享计数，成功按既有规则清理；保持授权参数验证和统一错误提示。 | API 锁定后 OIDC 不能创建 session；OIDC 连续失败也能锁定同一账号；阈值返回 429，窗口恢复；正确重试不绕过组织、首次改密或 consent。 | 优先复用现有状态和 Redis 配置，无迁移；沿用固定基数指标和脱敏审计，回滚只撤销此入口保护。 |
| 11 | R3：MFA 无猜码保护 | TOTP、恢复码和 enrollment verify 在解密/bcrypt 前执行账号与来源限流；更换 access token 不能重置账号额度。 | 连续错误达到阈值后 429，正确因子也不能在限流期绕过；窗口恢复；配置 Redis 时两个 AppState 共享额度，无 Redis 时验证单进程边界。 | 优先复用既有限流配置，无新增 MFA/登录协议；不记录原始验证码，回滚会恢复无限尝试。 |
| 12 | R4：旧恢复链接仍有效 | 自行改密、管理员 reset、管理员 update password 与待消费恢复 token 撤销使用同一事务及一致锁顺序；保留一次性消费和会话撤销。 | 三种改密之后旧链接全部拒绝；与恢复消费并发时结果符合提交顺序、无死锁；新申请链接可用，失败事务不能误撤销。 | 优先使用现存 `revoked_at`，不新增表；记录撤销数量而非 token。已撤销的旧链接不应随代码回滚恢复。 |
| 13 | R12：认证凭据进入访问日志 | 日志中间件按字段和接口语境处理 MFA 请求/响应，隐藏 seed、可导入 URI、恢复码和验证码；解析或省略含授权码的 `Location`，不修改发给客户端的原始消息。 | 合成 MFA enrollment、确认和近期验证通过真实 Router 后，捕获日志中不出现敏感值；OIDC `Location` 中 code 不入日志，客户端仍收到正确重定向；普通资源 JSON `code`、token form 脱敏和请求指标保持。 | 无数据库或协议迁移；不记录真实凭据。仅回滚日志处理会重新暴露 R12。已产生的敏感日志须按访问范围评估隔离、清理和 MFA 凭据更换；只改日志不能撤回泄漏值。 |
| 14 | R5：旧 JWT key 重启复活 | 持久化完整 keyset 的绝对到期时间；先验证新 kid/key 再更新文件和内存，失败保持可恢复的一致状态；覆盖 rotate、retire 和 rollback。 | 1 秒 overlap 到期后，重启前后旧 key 均不在 JWKS，旧签名 token 均拒绝；自定义 overlap 不被默认值覆盖；重复 kid、只读目录及中途写失败不改变有效 signer。 | 如新增 keyset 元数据，须定义旧六文件格式的显式迁移；未知到期时间不得默认重新授予 overlap。保留受保护的可恢复备份，审计不含私钥。 |
| 15 | R6、R11：生产部署与检查缺口 | 对齐 `OIDC_PUBLIC_ISSUER`、稳定的 `MFA_SECRET_KEY` 和配置文档；明确固定只读密钥部署与托管轮换的可写存储方案；将实际部署输入纳入质量 CI，构建并检查生产镜像。 | 合成生产配置启动到 `/readyz` 200；重启后 MFA/keyset 可恢复；缺变量时明确失败。部署文件单独变更能触发对应检查；不能只用 `cargo build --release` 代替镜像与 Compose 验收。 | 不将密钥写入镜像或仓库，不降低生产校验。回滚仅恢复 Compose/CI 改动，保留已使用的 MFA/JWT 密钥和数据库卷；密钥存储切换先备份，质量检查和版本发布继续分开。 |

阶段 15 后先复核以下 P2 候选，再考虑新的产品能力。阶段 16 已开始实现：MFA 待启用记录新增代次，启用写入必须匹配读取时的代次，且已启用因子拒绝迟到的替换写入；真实 PostgreSQL 交错回归和 Rust 依赖环境验证仍待完成。

- 阶段 16 / R8：MFA 因子启用使用版本或种子标识的条件写入；验证 A 后并发替换为 B 必须冲突，已启用的因子不能被迟到的准备请求覆盖。若新增版本字段，需要数据库迁移和旧记录兼容规则。真实 PostgreSQL 测试须控制两种交错，并验证恢复码仍原子写入；不增加新的 MFA 协议。
- 阶段 17 / R9：角色 update/restore 与授予使用相同角色行锁，在同一事务中联合 `user_roles`、`principal_roles` 和 `organization_role_bindings` 检查主体类型；覆盖组织 user/service/device、restore 及并发授予，拒绝后角色和绑定不变。优先复用现有表；回滚会恢复不兼容授权关系的风险。
- 阶段 18 / R10：保留平台路径现有的 code 删除，补齐委派组织管理员路径；两者在成员变为 pending/suspended/removed 的事务中删除待兑换 OIDC code。通过真实 HTTP 证明暂停再恢复后旧 code 仍拒绝，新授权流程可用；不恢复已撤销证明，不新增表或授权协议。
- 阶段 19 / 工具链：以第 2 节的最新阶段状态与验收记录为准。Go 样例固定使用 1.27.3 作为本轮基线；Rust 使用仓库声明的 1.100.1，与 CI 和 Debian Trixie 构建镜像一致。维护时同步工具链版本、必要组件、编译缓存和文档，实际验证接入样例与生产镜像。历史版本差异不自动视为安全漏洞。仅确认有实际验收证据的平台支持，不因服务器项目存在前端而引入桌面打包。

### 8.7 下一维护切片：JWT 密钥生命周期持久化一致性

阶段 20 是阶段 14 / R5 剩余风险的独立补齐，不重新打开已验收的旧 key 过期重启修复。已读 `src/handlers/auth.rs` 的 `auth_rotate_jwt_key`：先逐文件持久化，再调用 `src/models/jwt.rs` 的 `Keys::rotate_at`；后者拒绝与当前 active 相同的 kid，故拒绝可能发生在磁盘写入之后。当前不宣称已复现或修复该缺陷。

先写失败可复现测试，再做最小实现。验收条件：

1. 真实 PostgreSQL 管理 HTTP 测试提交重复 active kid，检查非成功响应、全部持久文件内容不变、当前 signer/JWKS/旧 token 状态及重启后的验证结果不变；验证新合法 kid 仍可轮换。
2. 轮换、回滚、退役共享单进程管理互斥边界；控制交错并检查内存与持久状态一致。提交前验证参数、key pair、当前状态和绝对到期时间，拒绝不触发文件修改。
3. 在隔离临时目录注入只读路径和可确定的中途写入失败，验证旧有效 signer、keyset、权限和到期时间保留；失败后重启能恢复一致状态或明确失败关闭，不能生成混合密钥或恢复已经过期/退役的 key。若无法保证旧格式多文件事务一致性，先明确可恢复提交协议和兼容迁移、崩溃边界，再实现；不以逐个 rename 的原子性冒充整个 keyset 的原子性。
4. 保留现行 rotate/rollback/retire HTTP 语义、配置及旧持久文件兼容性；无新增认证协议、数据库迁移或发布。临时文件和备份保护私钥，日志和审计不得泄露密钥或 token；明确审计失败语义及回滚策略。
5. 验收必须包含真实 HTTP 故障注入、重启、既有绝对到期/退役回归和完整 CI；仅本地模拟不算真实环境通过。只针对单进程既有部署，不承诺多实例共享密钥事务或外部存储。本阶段尚未完整实施或验收，不启动并行研发写入者。

阶段 20 首个实施切片（基线 `6287418abdece8cabc40572666f752e7164397dc`）：重复 active kid 在生成密钥及写盘前返回参数错误；rotate、rollback、retire 共享 Keys 克隆之间的单进程异步管理锁。先扩充已有真实 PostgreSQL 管理 HTTP 回归：拒绝后逐一核对七个文件、JWKS、旧/新 token 以及从持久文件重新构建的 Keys；竞争提交相同新 kid 只能一次成功，再验证持久 keyset 和现有 JWKS 一致。保留正常轮换、回滚及退役测试。源码级重建 Keys 不等同于真实进程重启。当前仅提交实现与测试，待完整 GitHub CI，未取得本轮测试通过或失败的证据。

仍待实施：完整提交前 key pair/到期校验，确定性多文件写入失败与恢复协议，私钥临时文件及备份保护，rotate/rollback/retire 失败恢复、只读目录与真实进程重启回归、三种管理操作交错的专项验证。现有逐文件持久化仍不是 keyset 原子事务；不得据本切片关闭 R5 或宣称崩溃一致性。审计仍在状态提交之后执行，审计失败不代表状态已回滚；后续需明确并测试该边界。

2026-12-09 阶段 20 首个切片验收：PR #12 的 head `ed911d24e37573247a3b234d6c86967f9311b9e8` 在 [CI 48231441771](https://github.com/bruceblink/Keylo/actions/runs/48231441771) 中四个 job 与全部步骤成功。真实 PostgreSQL 管理 HTTP 测试 `test_platform_admin_can_rotate_retain_and_retire_jwt_keys`、阶段 13/16/18 专项、scratch 生产启动和重启回归通过，Rust 正常测试 320 项成功、0 项失败；LLVM 行覆盖率 74.31%。已 Rebase 合并至 `1d326f3d36a955f6b0435624512fab227b1baeac` 并确认原分支删除。该结果只关闭重复 active kid 写盘前拒绝及同一进程管理操作互斥切片，不关闭 R5 全部风险。

阶段 20 第二个切片以该 main 为基线：

- RSA 私钥与公钥必须配对，拒绝复用 live passive kid；在提交前取得内存读写锁、准备完整状态转换并验证到期时间。持久化失败不发布新 signer；退役也在持久文件操作成功后才变更内存。
- `src/jwt_key_storage.rs` 统一管理旧七文件路径。先验证互异的普通文件路径，再建立受保护的同级暂存目录，准备替换数据并同步；提交前创建 `<JWT_KEY_ID_PATH>.keylo-pending` 恢复标记。普通中途失败逆序恢复原始文件及原始缺失状态；恢复失败保留标记和受保护备份。Config 加载和 Keys 构建拒绝未解决的标记；不自动生成或加载混合 keyset。Unix 目录/私钥权限及同步规则详见 [JWT 密钥轮换运维说明](../operations/KEY_ROTATION.md)。
- Sprite Rust 1.100.1 对实际 storage 模块使用仅包含七个 Config 路径字段的独立编译 fixture，真实文件系统 6 项测试全部通过（中途写入、退役、缺失原始文件、路径冲突/标记、只读路径和恢复失败备份）；不将此结果当完整应用验收。
- 本切片另新增真实 PostgreSQL 管理 HTTP 拒绝重复 passive kid、故障路径下 rotate/rollback/retire 不变回归、RSA 校验失败与内存保持回归，以及实际 Keylo 进程拒绝未完成事务标记的测试。完整 Clippy、真实 HTTP/数据库、实际进程及生产 Compose 回归由 GitHub CI 验收，当前尚未运行通过。
- 边界：运行时失败可回滚，异常中断可明确失败关闭，尚不宣称多文件原子性或自动 crash recovery。必须保留实际进程中途崩溃与恢复、跨管理操作交错和审计失败语义专项缺口；不声称不同平台/文件系统的断电一致性已验收。管理模式仍需使用受保护的文件路径，不宣称内联 PEM/kid 覆盖能在重启后反映管理操作。没有新增 API、数据库迁移、产品功能或发布。

2026-12-09 阶段 20 第二个切片最终验收：PR #13 的 head `b14f397697bafb71934ff541675a2cfc8746b156` 在 [CI 48240966914](https://github.com/bruceblink/Keylo/actions/runs/48240966914) 中四个 job 与全部步骤成功。实际文件存储六项、RSA 配对与失败状态、真实 PostgreSQL 管理 HTTP、实际 Keylo 进程拒绝未完成事务以及阶段 13/16/18 专项均通过。正常 Rust 测试 328 项通过、0 项失败、既有专用故障探针按设计 ignored 后由脚本执行；LLVM 行覆盖率 74.71%（22933/30697）；真实生产 Compose 启停及 MFA/JWT 恢复通过。已 Rebase 合并至 `25e53e0f76dee7c6a345c53473b92905572f8194`，原分支已删除。

第三个切片以该 main 为基线，保留现行七文件格式与单进程管理边界：

- Unix 测试 `interrupted_process_preserves_original_keyset_for_manual_recovery` 使用独立测试子进程和生成的 RSA 密钥，通过真实持久化函数完成第一次文件替换后以固定退出码退出，不执行 Rust 析构或回滚。验证真实 marker、原始备份、混合 keyset、未恢复时配置加载拒绝、按已知中断边界恢复原文件和新子进程加载；绝对过期的 passive 不得复活。故障注入仅存在于测试构建。该测试不等于对生产进程发送 SIGKILL 或对所有文件系统进行断电验证。
- 生产 Compose 脚本在隔离服务停止后构造已知中断状态（不是实际生产写入过程中的崩溃），验证 scratch 容器以明确原因拒绝启动且不修改 marker/备份；恢复原文件后实际重启，核对 JWKS、旧签名 token 和新签名 token 的 active kid，同时保留原 MFA 恢复检查。
- 真实 PostgreSQL HTTP 回归增加 rollback 与 retire 竞争同一 passive kid 的合法终态检查，验证磁盘、JWKS 与 token 一致；不宣称穷尽所有调度顺序。测试 `test_jwt_lifecycle_audit_failure_reports_error_after_commit` 通过限定合成 fixture 的数据库约束分别注入 rotate、rollback、retire 审计插入失败，确认 HTTP 500/database_error、实际已提交 keyset、原 token 行为和未写入审计记录。审计失败增加固定、无敏感值的错误日志，不改变已有接口错误语义，不自动重试密钥操作。
- 本轮 Sprite 静态检查包括 Rustfmt、Git 差异检查、Python 编译与参数检查。完整 Rust/Clippy、真实 PostgreSQL、子进程及生产 Compose 测试须由新 CI 实际执行后验收。仍不宣称多文件原子性、自动 crash recovery、审计数据库与文件的原子提交、跨平台断电一致性或多实例协调。阶段 20 不提前关闭。

2026-12-10 阶段 20 最终验收：PR #14 的 head `bddce7f4b042e3dcc002893bc1e795691ade81fe` 在 [CI 48315668242](https://github.com/bruceblink/Keylo/actions/runs/48315668242) 四个 job 与全部必要步骤成功，正常 Rust 测试 330 项成功、0 项失败；1 项既有故障探针按设计 ignored 并由专用脚本运行；LLVM 行覆盖率 74.61%（23021/30855），完整 CI 13 分 09 秒。真实持久化子进程中断及人工恢复、真实 PostgreSQL 生命周期审计写入失败和跨管理操作竞争回归实际通过；生产 Compose 实际进程拒绝合成未完成事务，人工恢复后重启并验证旧 token、新 active kid、MFA 及 JWT keyset。Rebase 合并至 `efca8a441c6b21e062d083cf2df86ad28a460388`，原分支已删除。按阶段 20 已定义的单进程、人工恢复及失败关闭范围完成验收，不宣称自动崩溃恢复、数据库审计与文件原子提交、真实生产写入过程 SIGKILL、跨平台断电一致性或多实例协调。

### 8.6.1 阶段 21：JWT 密钥来源与管理操作一致性

阶段 20 运维文档已明确托管操作必须使用文件来源。复核最新主线 `efca8a441c6b21e062d083cf2df86ad28a460388` 确认 `src/config.rs` 的旧读取函数在显式 active 文件路径缺失或不可读时仍可能读取另一默认文件，内联 PEM、kid 和 passive expiry 则优先于持久文件；三个管理接口未强制执行文件来源约束。因此固定来源配置可能接受写盘操作并在重启时重新加载旧覆盖值。本轮选择该已确认部署风险作为唯一下一切片，不将未排期的新协议或多实例能力纳入。

- 保留现有环境变量与文件名，读取显式路径或默认路径之一，既有空文件或不可读文件拒绝加载，不回退另一密钥文件。缺少 active kid 文件且未设置内联 kid 时仍使用原初始默认值；生产禁止自动生成密钥、开发生成规则保持。
- 在 Config 加载时记录七个非空内联 JWT 覆盖变量是否存在，不记录其值。固定密钥模式保持正常签发验签；rotate、rollback、retire 在锁内、生成密钥及文件修改前返回现有 HTTP 409/conflict。文件托管模式继续使用阶段 20 的持久化与互斥机制。
- 增加显式路径缺失/不可读/空文件、默认路径和内联优先级的单元回归；实际 Config 加载验证固定与文件来源模式。真实 PostgreSQL HTTP 回归验证固定来源仍可签发和访问受保护接口、三类管理操作均拒绝、JWKS 与磁盘不变。原托管轮换、重启、退役、生产 Compose 和前置专项不得削弱。
- 同步 README、.env.example、端到端快速开始与运维说明。由固定转为托管时先备份并保存实际 key pair、kid、有效 passive 和绝对到期时间，移除覆盖变量后重启验证；不因启用管理而任意修改 kid。此处为部署一致性修复，不新增公开 API、依赖、数据库迁移或 CI 门禁。
- 本轮验收条件：实际新增测试、原完整四任务 CI 和生产 Compose 全部通过后才可 Rebase 合并；未获得新 CI 结果前保持进行中。

2026-12-10 阶段 21 最终验收：PR #15 初始 [CI 48443907472](https://github.com/bruceblink/Keylo/actions/runs/48443907472) 因 startup 测试的完整 Config 初始化遗漏新增字段而失败；补齐初始化后，head `0ce19ceed343a816ddfa983e59bb4ef5a1bfffb4` 的 [CI 48464607320](https://github.com/bruceblink/Keylo/actions/runs/48464607320) 四个 job 与全部必要步骤成功。正常 Rust 测试 333 项通过、0 项失败，既有专用故障探针按设计 ignored 并由独立脚本运行；LLVM 行覆盖率 74.74%（23162/30989），完整 CI 11 分 28 秒。新增 `explicit_jwt_path_never_falls_back_to_another_key_file`、`every_inline_jwt_override_disables_managed_file_configuration`、`test_inline_jwt_sources_allow_signing_but_reject_managed_file_changes` 均实际通过，阶段 20 中断恢复、审计失败、生产重启与前置专项回归保持通过。Rebase 合并至 `71c511c613dcace80e7db9b204a6072d56c1ba3f`，原分支已删除。

### 8.6.2 阶段 22：Redis 认证限流失败关闭与恢复验证

第 11、12 节保留 Redis 故障验证缺口。对主线 `71c511c613dcace80e7db9b204a6072d56c1ba3f` 复核发现，`src/state.rs` 的 `allow_auth_request` 和 `allow_auth_request_pair` 虽拒绝生产连接失败，却对已连接 Redis 的 INCR 错误使用 `unwrap_or(1)`，并忽略 EXPIRE 失败。该静态缺陷意味着错误的计数响应可能被解释为尚有额度。本切片仅修复认证限流，不新增协议、数据库迁移、依赖或多实例架构。

- 两类 Redis 限流路径共用计数更新函数；使用原有 INCR/EXPIRE 权限，非事务 pipeline 同批发送并检查两项响应。拒绝错误、超时、缺失确认、非正计数和超过额度的计数；以 i64 比较，避免截断为 u32。每次更新固定桶 key 的 TTL 不改变其限流时间窗口；部分成功不减计数，不宣称 Redis 多命令事务原子性。
- Redis 连接与每个计数命令批次分别设置 3 秒超时。生产无 Redis 或连接失败拒绝，不回退内存；开发保留原连接失败时的本地回退。已经连通但命令更新失败时，两种环境均拒绝。日志使用固定错误描述，不写用户标识或 Redis 错误详情。现有 HTTP 429/too_many_requests 语义保持。
- 单元测试验证合成 Redis 命令错误、超时、EXPIRE 未确认、非正和大计数。隔离生产 Compose 测试只停止本轮 Redis 服务，验证 readiness 503、healthz 仍可用、有效用户和管理认证均拒绝，Redis 恢复后 readiness 与认证恢复且 Keylo 不重启。该真实依赖测试已由 PR #16 的 Production Compose 实际验证。
- 当前执行环境未允许生成 Redis ACL 命令拒绝专项 fixture；本轮不修改 Redis ACL，合成响应测试不能替代真实 Redis 命令拒绝或故障恢复证据。真实 Redis 命令级失败矩阵仍是待验证项。OAuth state、账号锁定计数、Redis 持久化和多实例 HA 不属于本轮关闭范围。
- 验收：保持原四项完整 CI 门禁；核对新增单元回归、生产断连/恢复记录及阶段 20、21 原有专项均执行成功后才允许合并。若真实命令故障缺口仍未取得证据，则保留阶段 22 未完整验收状态。

2026-12-10 阶段 22 首个切片验收：PR #16 的 head `1eb4fce5250b62d0b88d1fb654b9881486155fa9`、base `71c511c613dcace80e7db9b204a6072d56c1ba3f` 在 [CI 48481292320](https://github.com/bruceblink/Keylo/actions/runs/48481292320) 四个 job 与全部必要步骤成功后，使用 expected head SHA 执行 Rebase 合并至 `e304f9878172a3063b2703652691fb4f0782eb2f`；main tree 与验收 head 一致，原分支已删除。[Run Tests](https://github.com/bruceblink/Keylo/actions/runs/48481292320/job/148929269645) 确认严格 Clippy、`redis_rate_counter_requires_confirmed_increment_and_expiry`、阶段 20/21 及前置专项回归通过；正常 Rust 测试 334 项通过、0 项失败，1 项既有专用故障探针按设计 ignored 并由独立脚本运行，21 项故障检查通过（另有清理成功记录）；受控浏览器 7 项、真实服务浏览器 6 项通过；LLVM 行覆盖率 74.72%（23183/31026）。[Production Compose](https://github.com/bruceblink/Keylo/actions/runs/48481292320/job/148929269975) 实际验证 Redis 停止后拒绝密码和管理认证、恢复后无需重启 Keylo 即恢复认证，原有 MFA/JWT 人工恢复与重启回归通过。Integration Examples 与 Security Audit 按原门禁通过；独立 [主线 CI 48489669003](https://github.com/bruceblink/Keylo/actions/runs/48489669003) 在记录时仍在运行。此结果仅验收首个切片；真实 Redis 命令级失败矩阵尚未验收，阶段 22 保持进行中。

下一切片仅使用隔离测试数据补齐真实 Redis 命令错误与恢复验证，不修改 Redis ACL，不接触真实生产数据，不增加多实例能力或扩大至其他认证机制。合成响应及断连实测不能替代真实命令级失败证据。

2026-12-10 阶段 22 首个切片主线复验：[CI 48489669003](https://github.com/bruceblink/Keylo/actions/runs/48489669003) 对已合并的主线提交 `e304f9878172a3063b2703652691fb4f0782eb2f` 已结束且成功，开发计划验收记录随纯文档更新进入最新基线 `8df9d37aa37c04a47a7201015b769fc729adca68`。

阶段 22 第二个切片以该基线继续，复用现有 Production Compose，不增加工作流、服务容器、依赖或产品代码。采用既有 fixture 生成器和仅在本次临时项目生成的 Redis 凭据，保持生成器原有 ACL 不变。只定位由本次合成用户及管理客户端产生的 scoped counter，确认匹配命名空间、主体和来源地址；不操作全局计数或其他部署数据。对实际 Redis 注入非整数和 i64 溢出两种 INCR 错误，以及超过 u32 上限的大计数；Redis 仍在线且 readiness 正常时，用户和管理员 token 请求均必须返回 HTTP 429/too_many_requests。故障数据清理后，正常请求须恢复，且实际计数加一并补齐缺失 TTL。测试覆盖当前及下一时间桶以降低时间边界波动，清理仅限合成 scoped counter 和本轮 Compose 资源。仍保留阶段 22 首个切片的完整断连/恢复及全部原有验收。

Sprite 中实际通过独立临时凭据生成与输入清理检查、Python 语法/参数及 Git 差异检查；当前环境没有 Docker/Redis，未执行生产 Compose 命令级回归。实际 ACL 命令拒绝未实施，不以非整数/溢出场景宣称覆盖所有 Redis 命令错误；EXPIRE 未确认及超时仍保留合成响应测试。阶段 22 的有限命令错误与恢复矩阵须由新 CI 实际验证，不提前关闭阶段，不扩展账号锁定、OAuth state、多实例协调或 HA。

2026-12-10 阶段 22 最终验收：PR #18 的 head `dc29f383d5f9779869d2197bff537119c191c9c1`、base `8df9d37aa37c04a47a7201015b769fc729adca68` 在 [CI 48496387103](https://github.com/bruceblink/Keylo/actions/runs/48496387103) 中四个 job 及全部必要步骤成功；完整 CI 耗时 15 分 37 秒。已使用 expected head SHA 执行 Rebase 合并至 `77b5d772fd92ca8811728cd9cb7f99014f655518`，核对 main 和验收 head 的 Git tree 均为 `2beb717e2c68bb772ad59049532c5475854afc17`，原分支已删除。

- [Production Compose 实际日志](https://github.com/bruceblink/Keylo/actions/runs/48496387103/job/148979587577) 确认 `/v1/auth/token`、`/v1/admin/token` 各通过非整数、i64 溢出、大计数拒绝及计数递增和 TTL 修复回归，输出 `Production Redis command failure and counter recovery matrix passed`。原 Redis 断连后拒绝认证、恢复后无需重启 Keylo 即恢复认证，以及 scratch 镜像、生产启动、JWT 人工恢复和 MFA 重启回归均成功。
- [Run Tests 实际日志](https://github.com/bruceblink/Keylo/actions/runs/48496387103/job/148979587628) 确认 334 项正常 Rust 测试通过、0 项失败，1 项专用故障探针按设计 ignored 后由独立脚本执行；21 项故障检查及清理成功，受控浏览器 7 项、真实服务浏览器 6 项通过，LLVM 行覆盖率 74.72%（23183/31026）；Redis 计数确认、阶段 20/21 与先前日志、MFA、OIDC 专项均通过。Integration Examples 与 Security Audit 按原门禁成功。
- 按本阶段已定义的有限验收矩阵关闭阶段 22：真实 Redis INCR 数据错误、限额和 TTL 修复、断连与恢复已验证；EXPIRE 未确认及超时由合成响应单元测试覆盖。真实 ACL 命令拒绝和实际命令超时未验证；不宣称覆盖所有 Redis 命令故障、账号锁定、OAuth state、Redis 持久化或多实例 HA。保留这些范围边界，不修改 ACL 或 CI 门禁。前述待验收描述为历史实施记录，本段为最终验收依据。

截至阶段 22 最终验收，线性计划中的阶段 0–22 已完成其各自约定的验收范围；当时尚未定义阶段 23。后续先复核已知缺口及真实使用场景，按第 8.2 节选择单一下一切片，不自动新增未排期产品功能。阶段 23 的实际排期见下文。

2026-12-10 阶段 22 主线复验：合并提交 `77b5d772fd92ca8811728cd9cb7f99014f655518` 的 [主线 CI 48500292786](https://github.com/bruceblink/Keylo/actions/runs/48500292786) 已完成并通过，阶段 22 验收归档 PR #19 已合并至 `04dea3c2cca1e57539ecaf7b0f8f07831e7c3bf2`。当前无开放 PR 和 Issue，专项验收任务已暂停。

### 8.6.3 阶段 23：OAuth state 存储来源一致性与失败关闭

以 `04dea3c2cca1e57539ecaf7b0f8f07831e7c3bf2` 为基线复核既有 OAuth 登录与账户关联。确认 `src/state.rs` 原 state 写入在 Redis 连接或命令失败时仍写入本地 map；消费在连接失败时也可能读取 map。配置了 Redis 的同一登录流程因此可能在两个权威来源间切换，登录入口还会在未获得持久存储确认时继续重定向。此为已有生产部署故障语义缺陷，选择为唯一下一切片，不新增身份协议或多实例能力。

- `store_oauth_state` 与 `consume_oauth_state` 按启动配置固定后端：生产环境或已配置 Redis 时必须使用 Redis（包括 URL 无效、连接不可用的情形），失败不访问本地 map。连接和命令合计 3 秒超时。Redis 写入使用原 marker、绝对过期时间及仅不存在时插入，成功确认后才允许登录跳转；消费仍使用 GETDEL，只有原 marker 确认且成功消费时继续处理。
- 没有配置 Redis 的非生产模式保留受同一写锁保护的内存一次性消费，拒绝已过期或重复写入，读取时间在持锁后检查，不延长原始过期时间。保持无效、过期和已消费 state 的 HTTP 400；Redis 操作失败通过既有 OAuth JSON 错误结构返回稳定的 HTTP 503，不打印 state、Redis 错误细节或凭据。账户关联共用相同 state 检查函数。
- 单元测试覆盖过期、重复写入、并发一次性消费、生产缺 Redis、无效 Redis URL 及已配置后端不读取旧本地状态。隔离生产 Compose 复用现有 Redis 停止/恢复流程，新增合成 provider、禁止跟随外部跳转的 HTTP fixture，验证未确认写入不重定向、Redis 停止时回调拒绝、恢复后实际 Redis TTL 与原 marker、一次性 GETDEL、过期和真实 GETDEL 数据类型错误。合成 provider 的 token 地址为本机未使用端口；到达交换失败边界仅证明 state 门禁通过，不证明外部提供商登录成功。仅操作本轮生成的 state fixture，不修改 Redis ACL。
- 验收条件：完整四任务 CI、两个新增 Rust 单元测试、Production Compose 的 OAuth 断连失败关闭、恢复一次性消费/拒绝重放及过期、真实 Redis 命令错误日志实际通过；原 Redis 限流、JWT/MFA 及前置回归保持通过。当前 Sprite Rustfmt、Cargo metadata、Python 语法/参数、本地 HTTP fixture 及 Git 差异检查通过，完整真实依赖验证待 CI。
- 边界：只处理旧 OAuth state 的存储选择、失败语义和过期/消费机制；不宣称覆盖实际 Redis 命令超时或 SET 权限拒绝、外部 OAuth provider/TLS、浏览器会话或提供商绑定、账号锁定计数、OIDC upstream、Redis 持久化的全部崩溃场景及多实例协调。无新增依赖、公开端点、数据库迁移、CI 门禁变更或发布。完整验收前保持阶段 23 进行中。

2026-12-10 阶段 23 首次 CI 复核：[CI 48507072691](https://github.com/bruceblink/Keylo/actions/runs/48507072691) 对 head `67bdccdb6b36ee81cd16607242537a3df6f0ecbc` 执行。Run Tests、Security Audit、Integration Examples 实际通过；新增两个 OAuth state 单元测试通过，Rust 正常测试 336 项通过、0 项失败、1 项既有故障探针按设计 ignored 并由专用脚本执行，LLVM 行覆盖率 74.82%（23332/31184），受控浏览器 7 项、真实服务浏览器 6 项通过。Production Compose 在创建合成 OAuth provider 时返回 HTTP 500，尚未执行新增 state 故障回归。源码复核确认 `src/db/oauth.rs` 的 provider 创建逻辑要求 authorization_url、token_url、user_info_url 均使用 HTTPS，而首轮 fixture 使用 HTTP，违反既有校验规则。本次仅将合成 provider 三个端点及跳转断言改为 HTTPS 未使用的 loopback 端口，保留 redirect_url 和现有服务端 HTTPS 校验，不建立外部连接或宣称通过 TLS 互操作测试；原失败 CI 不能作为合并依据，必须以修复提交的完整新 CI 验收。阶段 23 保持进行中。

## 9. 每个功能的发布前检查

代码或配置变更完成后，至少执行与影响范围匹配的检查；Rust 仓库的提交前检查固定为：

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
```

涉及数据库或集成测试时，先通过 WSL 核验发行版、Docker 状态和服务端口。本机使用 `wsl.exe -d Ubuntu-24.04 -- bash -lc 'cd /mnt/f/project/Keylo && RUST_LOG=error ./scripts/run_tests.sh'` 执行现有 Bash 入口，记录镜像、容器、端口、readiness、测试结果和清理状态；测试只操作本轮独立服务。Linux 结果与 Windows MSVC 结果分别记录，不能相互替代，也不要求其他构建全部转到 WSL。其他具备原生 Docker CLI 的环境仍可使用 `scripts/run_tests.ps1`。涉及 OIDC 样例时运行 `scripts/validate_oidc_rp_examples.ps1`；涉及 CI 或文档时运行 `actionlint`、`scripts/check_markdown_links.ps1` 和 `git diff --check`。

提交标题使用单一 Conventional Commit 前缀（`feat:`、`fix:`、`test:`、`docs:` 或 `chore:`），验证通过后立即推送当前分支。未完成、未验证或验证失败的功能不写入“已完成”清单。

## 10. 文档职责

| 内容 | 唯一入口 |
| --- | --- |
| 线性开发顺序与功能状态 | 本文 |
| 产品定位、能力边界和核心安全规则 | [KEYLO_DEVELOPMENT_BLUEPRINT.md](../design/KEYLO_DEVELOPMENT_BLUEPRINT.md) |
| API 请求、响应和错误语义 | [API_REFERENCE.md](../reference/API_REFERENCE.md) |
| 从零部署和联调步骤 | [END_TO_END_QUICKSTART.md](../guides/END_TO_END_QUICKSTART.md) |
| 密文配置和密钥轮换 | [SECRET_ENCRYPTION.md](../operations/SECRET_ENCRYPTION.md) 与 [KEY_ROTATION.md](../operations/KEY_ROTATION.md) |
| 第三方和资源服务接入 | [THIRD_PARTY_INTEGRATION.md](../integrations/THIRD_PARTY_INTEGRATION.md) 与 [integrations/README.md](../integrations/README.md) |
| Keycloak 可选互操作证据 | [KEYCLOAK_OIDC_MATRIX.md](../compatibility/KEYCLOAK_OIDC_MATRIX.md) |
| 历史发布和旧部署说明 | `docs/archive/`，只用于追溯 |

## 11. 2026-10-15 代码审查记录

审查基线为 `94c4565`，范围包括本地认证、OIDC、恢复、MFA、组织授权、密钥、默认部署及测试失败路径。下表保留原始问题和证据，不应把旧基线的描述当作当前行为。R1/R7/R2/R3 分别由阶段 8/9/10/11 修复；R4 已随 `1e5a15f` 修复并在本轮完成验收；R5/R6/R8/R9 和 R10 的委派路径仍存在，详见第 12 节。P1 表示应优先修复的认证或运行缺陷，P2 表示随后处理的约束或验证缺陷，不把所有未实现的 IAM 功能都视作漏洞。

| 编号 | 优先级 | 触发条件、影响与代码位置 | 原审查证据与当时覆盖缺口 |
| --- | --- | --- | --- |
| R1 | P1（已修复） | 审查基线的 [统一授权 bearer 分支](../../src/routes/authorization.rs#L98) 不检查 `password_change_required`，且由 [public router](../../src/startup.rs#L204) 挂载，未经过普通 JWT 中间件的改密限制。恢复流程 token 因而可以得到业务授权。 | 原实现的隔离数据库和完整 Router 实测确认 `200 allowed=true`。阶段 8 已接入共享检查；[新增严格回归](../../tests/authorization/password_change.rs) 确认四个入口 403、旧 token 持续受限，以及重新登录后的真实权限恢复。 |
| R2 | P1（已修复） | [OIDC login](../../src/handlers/oidc.rs#L816) 直接查用户并验证密码，没有使用 [API 登录](../../src/handlers/auth.rs#L500) 的限流、失败计数和账号锁。持有合法 client/PKCE 参数即可切换入口绕过锁定。 | 使用真实 handler、AppState 和独立数据库：阈值为 1 时三次 OIDC 错误仍未锁定；预置账号锁后，正确密码仍返回 session Cookie。未运行在线穷举。阶段 10 先以新增真实数据库 HTTP 回归复现 API 锁定后 OIDC 仍返回 200；共享保护接入后，新增 9 项回归全部通过，覆盖跨入口计数、锁定/限流恢复、代理头、审计和失败时计数保留。 |
| R3 | P1（已修复） | [MFA verify](../../src/routes/mfa.rs#L132) 和 [enrollment verify](../../src/routes/mfa.rs#L300) 在基线中没有账号或来源额度，持有用户 token 的攻击者可连续尝试第二因子；恢复码失败还会触发多次 bcrypt。 | 两个新增真实 PostgreSQL HTTP 回归验证跨因子/跨 token 的稳定 UID 额度和不同账户共享来源额度；额度单元回归验证窗口恢复。有效恢复码在限流期间也返回 429。未新增 Redis 多实例故障测试。 |
| R4 | P1（已修复） | 原审查基线的[管理员 reset](../../src/db/user.rs#L501)、[自行改密](../../src/db/user.rs#L623) 和管理员 update password 不撤销恢复 token；[恢复消费](../../src/db/password_reset.rs#L181) 不绑定密码版本。旧链接持有人仍可覆盖已经更新的密码。 | 旧基线在隔离 PostgreSQL 中实测：申请链接后自行改密，旧链接仍 Reset 且其新密码可登录；管理员 reset 后同样成立。当时管理员 update 路径仅静态确认。阶段 12 已在同一事务撤销旧链接，2026-11-07 真实数据库回归通过，详见第 4、8.6 节。 |
| R5 | P1（已修复） | passive key 轮换和回滚现在持久化绝对 Unix 到期时间；启动只加载未来到期 key，缺失期限时拒绝恢复；retire 删除期限标记。 | 阶段 14 的真实 PostgreSQL JWT 管理轮换用例、157 库测试、严格 Clippy、全量 workspace 测试和 21 项故障探针通过；多文件写入失败的专门注入仍未单独验证。 |
| R6 | P1 | 已修复模板缺口：生产 Compose 显式要求并传入 `OIDC_PUBLIC_ISSUER`、`MFA_SECRET_KEY`，keys 目录改为持久可写挂载以支持托管 JWT 轮换，并用 `/readyz` 作为 Keylo healthcheck；`.env.example` 和部署文档同步说明。 | 合成生产变量的 Compose 展开、缺变量失败和 healthcheck 结构检查通过；本机 runtime 镜像构建因执行环境到 crates.io 的证书链校验失败，生产启动/readiness/重启仍待环境验证。 |
| R7 | P2（已修复） | [数据库 test helper](../../tests/database_integration_test.rs#L64) 将错误返回给 [测试中的 skip/return](../../tests/database_integration_test.rs#L147)；[HTTP helper](../../tests/integration_test.rs#L163) 在数据库初始化失败后回退内存，部分安全测试在管理员 500 时直接 return。 | 实际执行 `TEST_DATABASE_URL=postgres://postgres@127.0.0.1:1/review cargo test --locked --test database_integration_test test_database_migrations -- --nocapture`，输出数据库不可用却退出 0、报告 1 passed。此结果说明门禁误报。阶段 9 移除了真实套件的跳过与内存 fallback，新增 21 项故障/对照检查验证非零退出和正常断言。 |
| R8 | P2 | [enrollment 读取并校验 seed](../../src/routes/mfa.rs#L265) 与 [按 user_id 启用](../../src/db/mfa.rs#L78) 分离；[无条件 upsert](../../src/db/mfa.rs#L16) 可在中间替换 seed，或覆盖刚启用的凭据。 | 静态交错：verify 读取 A → enroll 写 B → verify 启用 B；另一交错为 enroll 已读 pending → verify 启用 → 迟到 upsert 重置 enabled。未做并发运行复现，现有测试仅顺序操作。 |
| R9 | P2 | [角色类型变更检查](../../src/db/rbac.rs#L73) 遗漏 organization_role_bindings；角色改为 service-only 后，既有组织 user 仍继承权限。update 与 restore 共享该检查。 | 在隔离数据库中真实执行组织 user 绑定、角色 user→service 更新后，权限查询仍为 true。现有兼容性测试只覆盖平台绑定。 |
| R10 | P2 | [组织管理员变更成员状态](../../src/db/organization.rs#L770) 只撤销 refresh session，未像平台路径删除待兑换 OIDC code。暂停后再恢复成员，会使旧授权在其 300 秒寿命内重新可用。 | 独立数据库和真实 token handler 的 HTTP 请求确认：暂停时同一 code 兑换 400，恢复 active 后兑换 200 并返回 access token。客户端本来就持有回调 code 与 PKCE verifier，无需读取数据库；现有撤销测试只覆盖平台路径。 |

审查限制：初次审查未执行全量回归；阶段 8–11 的本地验证见第 4 节。阶段 9 远端三项 CI 已通过，阶段 10、11 远端结果待确认；外部 IdP/TLS 和真实 SMTP 供应商矩阵尚未验证。静态发现需要在对应修复切片中增加能复现交错/故障的回归。本节不构成所有代码路径均无缺陷的保证，也不把合成测试凭据用于真实账户操作。

## 12. 2026-11-07 代码审查与排期依据

### 12.1 范围与证据

本轮基于同步后的 `eed24cc`，复核认证、恢复、MFA、组织授权、JWT 密钥、HTTP 日志、生产 Compose、CI 和前端恢复页面。审查以当前实现、调用链和实际检查为依据；第 11 节运行复现属于旧基线，不能当作本轮重现。本文不是逐文件、穷尽式安全审计，也不证明未审查路径没有缺陷。

本节的 TOTP 种子（seed）用于生成动态验证码；备用验签密钥（passive key）只在轮换重叠期限内验证旧签名，不用于签发新 token。MFA 因子启用包含准备种子和验证码确认两个步骤，不等于近期 MFA 验证。以下保留代码字段和 API 标识符原名。

Windows MSVC、本机 WSL Docker 和前端构建证据分别记录在第 4 节。未读取本机真实凭据、日志或密钥；未使用真实账户，也未修改业务代码、部署模板和 CI。新增问题只做静态确认，尚未为其加入能先失败再通过的回归。

### 12.2 尚未修复的问题

| 问题 | 优先级 | 当前证据、影响与已有保护 | 排期与验收重点 |
| --- | --- | --- | --- |
| R12a：MFA 凭据进入 HTTP 日志 | P1 | 已修复：HTTP JSON 字段脱敏覆盖 TOTP seed、provisioning URI、恢复码和验证码；既有 header/form 脱敏保持。日志中间件只替换日志副本，不修改客户端响应。 | 阶段 13。新增单元回归覆盖合成 enrollment 响应字段；真实 Router 回归待 Rust 依赖环境可用后执行。 |
| R12b：OIDC 重定向授权码进入响应头日志 | P2 | 已修复：`Location` 头仅在日志格式化副本中解析并脱敏 `code` 查询参数，客户端收到的重定向保持原值。 | 阶段 13。新增回归确认日志隐藏 code、保留 state；真实 OIDC Router 回归待 Rust 依赖环境可用后执行。 |
| R5：JWT 备用密钥重启后重新生效，失败写入不一致 | P1 | 已修复重启复活路径：轮换和回滚写入 passive 绝对 Unix 到期时间，启动只加载未来到期的 passive key，缺少到期标记时 fail-closed；retire 同步删除到期标记。当前仍需真实管理 HTTP 故障注入验证多文件写入失败时的一致性。 | 阶段 14。完成真实轮换、重启、重复 kid、只读目录和中途写失败回归后关闭。 |
| R6：默认生产 Compose 缺启动配置，密钥存储不可写 | P1 | [Compose 环境](../../docker-compose.yml#L50) 默认 production，却未映射 `OIDC_PUBLIC_ISSUER` 和 `MFA_SECRET_KEY`；[issuer 校验](../../src/config.rs#L1262) 和 [MFA key 校验](../../src/config.rs#L1047) 要求两者。宿主 `.env` 不会自动注入未映射变量。[只读 keys 卷](../../docker-compose.yml#L72) 可用于固定预置密钥，但不能满足托管轮换、回滚和删除文件。 | 阶段 15。区分固定只读密钥模式与托管轮换模式，以合成生产配置完成镜像启动、readiness、重启和密钥操作；不得通过关闭生产检查让模板通过。 |
| R11：部署文件变更没有质量 CI 保障 | P2 | [push/PR 路径过滤](../../.github/workflows/ci.yml#L3) 未列 Dockerfile 和 Compose 输入。当前 Run Tests 构建 Web 和 Rust，不构建生产镜像或启动默认 Compose；[发布流程](../../.github/workflows/release.yml) 才构建镜像。仅改部署模板可能不触发检查，应用测试通过也不能覆盖 R6。 | 随阶段 15 补齐实际部署输入和对应检查。检查路径规则、镜像构建与合成配置；本轮不查询运行中的 CI。 |
| R8：MFA 确认未绑定种子代次 | P2 | [验证码处理](../../src/routes/mfa.rs#L315) 读取并验证 A 后，[启用写入](../../src/db/mfa.rs#L76) 只按 user_id 和 pending 状态判断，不能识别并发准备请求写入 B；[待启用记录写入](../../src/db/mfa.rs#L13) 还可覆盖刚启用的状态。重复确认和恢复码事务已有保护，但不能消除种子替换交错。 | 阶段 16。用版本或种子标识绑定读取和写入；真实 PostgreSQL 控制两种交错，不能只新增顺序测试。 |
| R9：角色类型检查遗漏组织绑定 | P2 | [兼容性检查](../../src/db/rbac.rs#L73) 仍只查 `user_roles`、`principal_roles`，漏查 `organization_role_bindings`。update/restore 的检查和修改也未共用事务；组织授予虽会锁角色并按当前类型校验，仍可能在检查后插入不兼容绑定。旧基线的运行复现不作为本轮新复现。 | 阶段 17。事务中锁同一角色，再检查三类绑定及 update/restore；并发授予只能形成兼容终态。 |
| R10：委派成员暂停后旧 code 可恢复使用 | P2 | [平台路径](../../src/db/organization.rs#L569) 已撤销 scoped refresh 并删除待兑换 code；[委派组织管理员路径](../../src/db/organization.rs#L770) 仍只撤销 refresh。兑换 SQL 会检查 live membership，所以暂停期间拒绝；恢复 active 后，未到期的旧 code 仍留在表中。并非所有组织成员管理都缺少撤销。 | 阶段 18。委派 HTTP 路径覆盖 pending/suspended/removed 和恢复后的旧 code 永久拒绝；平台路径继续回归。 |

### 12.3 不作为新功能或漏洞排期的观察

- 阶段 8–11 的共享保护和真实依赖失败关闭实现仍在；阶段 12 已有撤销代码和数据库回归，不得继续把 R4 描述成“尚未实现修复”。
- 本轮没有确认新的前端缺陷。React 页面保持 fragment 清理和不持久化 token；构建通过不等于浏览器或真实窗口验收。本轮不重做 UI。
- 历史审查发现 Go 1.25.0、Dockerfile 的 Rust 1.88 及开发文档中的 Rust 1.70+ 与当时目标不一致，列为阶段 19 的维护工作。历史观察不代表当前版本；实际修复与验证见第 2 节的最新阶段记录。
- 外部 IdP/TLS、真实 SMTP 供应商、Redis 故障/多实例、完整生产镜像和本轮浏览器矩阵仍没有新增证据。既有测试通过不能关闭 R5、R6、R8–R12 的缺失回归。

## 13. 2026-12-10 全项目风险审查与后续开发路线

### 13.1 审查基线、实际证据与限制（历史快照；最新结论见 13.5）

- [主线提交](https://github.com/bruceblink/Keylo/commit/04dea3c2cca1e57539ecaf7b0f8f07831e7c3bf2)：`04dea3c2cca1e57539ecaf7b0f8f07831e7c3bf2`。远端唯一开放 PR 为 [#20](https://github.com/bruceblink/Keylo/pull/20)，head `1738c1852c6a9c819638de6830cb4c056e05a2a9`，base 与上述 main 一致。独立只读 checkout 与远端 SHA 一致。PR 改动涉及 OAuth state、OAuth handler、Compose fixture 和三份文档，不包含依赖升级。
- 按全项目风险面梳理源文件、45 个 SQL 迁移、12 个测试文件、React 前端及浏览器测试、样例、生产镜像、CI 和 Release。重点追踪认证、账号锁定、MFA、OAuth/OIDC、JWT/refresh、组织与 RBAC、存储一致性、敏感信息、依赖和部署边界。源码清单不等于每个文件逐行审计；本次是跨模块风险导向静态审查，不是外部渗透测试。未检查实际生产数据、凭据、历史密钥或在线系统。
- 独立 Sprite checkout：Rust 1.100.1，`cargo metadata --locked --no-deps`、`cargo fmt --all -- --check`、四个 Python 源文件 AST 解析、PR 差异 whitespace 检查通过。该环境未发现 Docker、PostgreSQL 客户端或 Redis 服务端；没有重新执行全量 Rust/Clippy、真实数据库、浏览器或 Compose。不能把历史 CI 当本轮新运行。未使用 Codex。
- [修复 head 的 CI 48514779078](https://github.com/bruceblink/Keylo/actions/runs/48514779078)：Run Tests、Production Compose、Integration Examples 成功，Security Audit 失败。检查四个 job 的实际步骤；[测试日志](https://github.com/bruceblink/Keylo/actions/runs/48514779078/job/149041911515) 两项新增 state 单元测试均 ok，正常 Rust 测试 336 项、0 失败、1 项既有 ignored 探针；LLVM 行覆盖率 74.82%（23332/31184），受控 Chromium 7 项、真实服务 Chromium 6 项通过。严格 Clippy、故障探针步骤、样例步骤通过。
- [Production Compose 日志](https://github.com/bruceblink/Keylo/actions/runs/48514779078/job/149041911431) 确认三项定向输出：`Production OAuth state issuance and consumption fail closed during Redis outage`、`Production OAuth state recovers, consumes once, rejects replay and expiry`、`Production OAuth state rejects a real Redis command error`；原 Redis 命令矩阵、MFA/JWT 重启恢复通过。合成 provider 交换失败只证明通过 state 门禁，不代表真实外部认证或 TLS 成功。
- [Security Audit 日志](https://github.com/bruceblink/Keylo/actions/runs/48514779078/job/149041910838) 确认 `lettre 0.11.24` 的 RUSTSEC-2026-0665、RUSTSEC-2026-0666、RUSTSEC-2026-0667、RUSTSEC-2026-0668、RUSTSEC-2026-0669 五项漏洞，日志给出的修复版本均为 >=0.11.26。main 的 Cargo.lock 同样锁定 0.11.24。真实业务可利用性未逐项验证，依赖安全门禁失败本身已足够阻止合并。现有审计排除项和允许警告不等于零供应链风险；不得通过新增 ignore、弱化审计或旧 CI 合并。
- 当前结论：阶段 0–22 各自的历史有限验收保持有效；阶段 23 实现已提交，专项功能有通过证据，但全门禁未通过，PR #20 尚未合并。原失败 CI 48507072691 不作为合并依据。实际 Redis 命令超时、SET 权限拒绝、浏览器会话/provider 绑定、外部 TLS、多实例协调均未验收。第 2 节的历史表格与 PR 内待合并阶段记录不应覆盖此实时判定。

### 13.2 当前安全与正确性风险登记（按修复优先级）

优先级 P0 表示当前合并阻塞，P1 表示认证/凭据边界优先处理，P2 表示可靠性与工程治理候选。以下静态发现必须在各自切片中先补能失败的真实回归；不宣称已经复现攻击或造成实际泄漏。

**R13 / P0：依赖安全门禁失败（已确认 CI）。** 见 13.1，锁文件与审计实际证据一致。升级 lettre 至经审计确认的最小兼容安全版本，保持当前 SMTP/Rustls/Tokio feature 和锁文件范围，完成真实 Mailpit 邮件验证、密码恢复、SMTP 故障及完整 CI。不修改审计政策。

**R14 / P1：Redis 登录锁定的错误语义不一致（静态确认）。** [state.rs](../../src/state.rs) 中 `is_login_locked`、`record_login_failure`、`clear_login_failures`（基线 531–622 行）仍在 Redis 读取失败时回退本地状态，忽略 INCR/EXPIRE/SET/DEL 的部分失败，并有 i64 到 u32 的截断；连接和命令没有与新 state 一致的明确应用级总预算。[auth.rs](../../src/handlers/auth.rs) 490–565 行及管理/OIDC 登录调用这些方法。阶段 22 限流计数和阶段 23 state 的修复不覆盖账号锁定。正常限流仍是独立防护；不能据此声称全部认证绕过。还需核验并发成功清除与失败写入、规范化身份键、过期行为。

**R15 / P1：旧 OAuth state 缺少完整授权事务绑定（静态确认）。** [oauth.rs](../../src/routes/oauth.rs) 277–326、567–591 行的签发/消费接口只传 state 和过期时间；修复 head 仍只保留固定 marker，而非 provider、用途、浏览器事务或账户上下文。登录授权 URL 使用手工拼接并接收任意额外查询参数。需定义保留参数、正确编码、provider/config 版本、登录/关联用途及用户/浏览器事务绑定和一次性语义。既有 HTTPS 规则不得放宽。现有 OIDC upstream 的 nonce、PKCE 和数据库消费机制不等于旧 OAuth 已获得相同保证。

**R16 / P1：旧 OAuth 外部凭据与会话边界不统一（静态确认）。** [OAuth 数据模型](../../src/models/oauth.rs) 49–63、100–108 行含外部 access/refresh token；[OAuth 路由](../../src/routes/oauth.rs) 381–528、543–555、641–671 行使用数据库账户模型作为响应并将上游 refresh token 放入登录响应。[初始迁移](../../migrations/20260405120000_create_schema.sql) 定义外部 token 和 provider secret 的 TEXT 字段，[数据库实现](../../src/db/oauth.rs) 直接绑定这些值；已存在的 provider secret 序列化排除应保留。存储与响应暴露、保留必要性、密钥管理、备份风险必须分别评估，不读取实际值。旧 callback 独立签发固定时长 JWT，而 [统一外部会话签发](../../src/handlers/auth.rs) 309 行起执行 Principal、组织和 refresh session 策略。核验兼容性与外部 token/Keylo token 类型边界，不能简单宣称旧路径等价于现有统一会话。

**R17 / P1：旧 OAuth 出站 HTTP 策略弱于 OIDC upstream（静态确认）。** [OAuth handler](../../src/routes/oauth.rs) 739–790 行使用默认 reqwest 客户端，没有显式拒绝重定向或与 upstream 一致的应用级时间预算；[URL 校验](../../src/db/oauth.rs) 8–13 行仅检查字符串前缀；[OIDC upstream](../../src/handlers/identity.rs) 32–37 行已有显式超时和禁止重定向。OAuth provider 配置属于受保护管理入口，不能把它描述为匿名 SSRF 已复现。需验证解析、可信目的地、协议、重定向、响应大小、错误脱敏及明确的内部部署例外。禁止访问真实外部服务作为日常 CI。

**R18 / P2：旧 OAuth 生命周期、授权与数据一致性（静态候选）。** 首次 callback 分开创建用户、关联外部身份和签发 token；需验证重复/并发登录、唯一约束失败、事务回滚、停用/解除关联、provider 变更。现有用户 OAuth 管理路由与 provider 管理一起由 admin middleware 挂载（[startup.rs](../../src/startup.rs) 349–355 行）；先用真实 HTTP 验证期望角色矩阵，再决定保持管理专用还是拆分 self 路由，不自动扩大权限。日志已有 code/token/secret 脱敏，但现行测试明确保留 state（[http_log.rs](../../src/middleware/http_log.rs) 470–477、575–582 行）；在 R15 威胁模型确定后复核 state、错误返回和日志输出，不改普通业务字段语义。

**R19 / P2：过期数据、资源上界与发布前治理（待复现/设计）。** [db/mod.rs](../../src/db/mod.rs) 有旧 refresh/blacklist 清理函数但源码未见调用；需先区分现代 refresh_session、OIDC transaction、恢复/验证 token、审计数据的实际保留政策、索引和引用关系，不直接删除。现有生产 Compose 和 CI 质量门禁保留；[Release 工作流](../../.github/workflows/release.yml) 支持 tag 与手工发布，后续核验发布提交与安全审计的绑定、镜像产物证据和恢复流程；本次不修改 workflow、不触发发布。任何现有审计警告/排除应逐项确认影响、负责人和退出条件，不静默降低门禁。

### 13.3 其他风险面的现状与验证重点

- 认证与账户恢复：密码/OIDC 共用限流，改密和恢复 token 撤销已有事务、行锁与历史回归。MFA 启用代次及恢复码原子性、日志脱敏已有专项。继续按相应场景回归，不重复实施历史阶段；真实外部 SMTP/TLS、更多跨入口调度和账户锁定失败语义待验证。
- JWT 与 refresh session：密钥来源约束、文件事务 marker、人工恢复与退役已经按阶段 20–21 验收；refresh 轮换源码对 session/token 行锁和重放撤销有保护。继续检查异常退出、组织/客户端/用户生命周期与并发线性化；不将单进程人工恢复描述为分布式原子提交。
- 组织、RBAC、机器凭据、服务 token 与 customer support：入口有分离的 middleware、主体及组织实时状态检查，组织成员变更和 code 撤销已有专项。需建立 endpoint × token type × role × tenant × lifecycle 的否定矩阵，覆盖跨组织、委派、停用、权限变更、审计故障；本轮只梳理主要入口和代表性事务，不声称完成逐 handler 验证。
- 数据库和运维：检查迁移从空库与已支持历史版本升级、约束/锁顺序、备份恢复、保留策略。保持 PostgreSQL、Redis 和 Docker 真实依赖失败非零；不得用内存 fallback 代替。生产镜像继续使用已验收 linux/amd64、Debian Trixie 构建与 scratch 运行边界。
- 前端与接入：恢复页面从 URL fragment 读取后清除，已有受控与真实服务浏览器回归；后续按真实使用场景补齐 OAuth/OIDC 互操作、错误/取消、桌面和移动视口、Go/Rust/Node/Spring 示例及文档契约。未验收的 provider、平台和浏览器不得标称支持。
- 供应链和发布：保持四个质量 job、strict Clippy、正常测试数量基线、非空 LLVM 覆盖、真实故障探针及样例；现有 release 触发和配置不在本轮修改范围。覆盖率不是认证正确性证明。性能基准须有负载、测量环境、样本及复跑命令，不设未经测量的绝对阈值。

### 13.4 线性开发优先顺序（原排期；执行状态以 13.5–13.6 为准）

本轮用户授权的是审查、更新计划与纯文档合并。以下顺序为后续开发规划，不代表开始实现；不新增编号阶段 24，不开新产品切片。阶段 23 保留原约定范围，不追加 unrelated gate 或提前关闭。

1. **紧急维护前置：修复 lettre 安全审计（R13）。** 后续执行时优先以最新 main 为基线，通过独立最小依赖 PR 修复项目主线与完整 CI；核查现有 PR #20 不存在并行写入，随后按新的 main 重新对齐、重新审查 head/base 并完整重跑四个 job。不要在依赖修复中混入 OAuth/RBAC 重构。不修改 Redis ACL、CI 门禁、历史 Tag 或其他定时任务。若最小安全版本不兼容，报告阻塞，不绕过。
2. **完成阶段 23 原范围（进行中、阻塞）。** 只有实际日志显示两项新增 Rust 测试、三项 Production Compose state 回归、既有 Redis/JWT/MFA、严格 Clippy、至少 336 项正常 Rust、LLVM 覆盖、故障探针、浏览器、样例和安全审计全部通过，且对应最新 head/base，才使用 expected_head_sha Rebase 合并；验证 main tree 与验收 head 一致、PR 合并、删除合并分支。若他人已合并，只核验。独立纯文档 PR 记录实际 SHA/CI/job/测试证据并关闭阶段 23；先前明确未验收项保持开放候选。
3. **后续候选 A：Redis 账号锁定的一致性（R14）。** 先冻结错误契约和 Redis 权威来源；将已确认命令错误/超时、过期与写入/清除交错纳入最小切片。实际 Redis 与真实 HTTP 测试验证密码、管理员、OIDC 入口共享保护；错误不被解释为未锁定，计数和清除有明确成功条件，合法用户在恢复后可登录。仅隔离 fixture；ACL 拒绝、真实命令超时若无法安全复现必须明确待验收，不更改生产 ACL。回滚不重置真实锁定记录。
4. **后续候选 B：OAuth 授权事务绑定（R15，关联 R18 日志/权限）。** 先定义 provider、用途、浏览器/账户上下文、配置变更、保留参数及兼容/迁移规则；合法授权成功、不同 provider/用途/浏览器、重放、过期、恶意或重复参数、并发消费、回调错误必须有正负真实 HTTP/隔离 TLS fixture 验收。先消除未绑定状态，不增加 OAuth 新协议。
5. **后续候选 C：OAuth 凭据最小化和统一会话策略（R16、R18）。** 将数据库模型与响应 DTO 分离；先确认是否需要长期保留上游 token，明确加密/删除/迁移及备份恢复，禁止回显无必要凭据。对齐现有 Keylo session、token 类型及 TTL、Principal/组织状态与撤销；首次创建/关联使用清晰原子边界，覆盖并发、冲突、回滚和旧客户端兼容。将凭据最小化与会话改造拆成独立 PR，逐一验收；不恢复已撤销凭据。
6. **后续候选 D：OAuth 出站安全与真实互操作（R17）。** 显式 URL 结构、目的地与重定向策略、有界连接/请求/响应、TLS 验证与脱敏错误。使用隔离可信测试 CA 及合成 IdP，覆盖正常交换、证书错误、重定向拒绝、超时/非成功状态、畸形及过大响应；内部 IdP 例外须经过威胁模型、明确配置和审核。没有真实外部 IdP 证据则不宣称外部互操作完成。
7. **后续候选 E：授权矩阵与生命周期回归。** 按真实端点清单建立 token/角色/租户/生命周期矩阵，先补否定测试；只有真实失败才选择一个最小修复。保留已有阶段的证据并新增可复现回归；不得引入通用策略语言或重构全部授权模块。
8. **后续候选 F：运行维护与发布证据（R19）。** 先测量数据增长、索引/查询计划、备份恢复、连接池/超时与负载上界；明确保留策略及回滚，再做一项实际验证。发布证据绑定和供应链警告复核独立评估，未经授权不改 CI 或发布流程。HA、多实例、跨区域和新协议仍按第 8.2 节真实需求进入条件保持未排期，不把单进程结果外推。

每次只选择一个切片；先核实当前 main、开放 PR、写入者及原验收记录。冻结场景、权限、接口、数据、失败语义、审计、迁移/回滚和测试矩阵；先以真实受控回归证明缺陷，再最小修复。通过全量门禁后按 expected head SHA Rebase 合并，验证 tree、删除原分支，独立文档记录证据。计划维护 PR 仅改变本文，不触发完整质量流水线，不创建功能 Issue、发布或改变运行时。若实际证据不足，明确阻塞，不将静态观察标为已修复。

### 13.5 2026-12-10 R13 与阶段 23 最终验收及下一切片

**R13 已完成。** [PR #22](https://github.com/bruceblink/Keylo/pull/22) 基于 `7752b8ec5a5298d6bf6de9f061c1e425d9899790`，head `a3269a6c2d5d86ff2ecd1c2569e409cbaacb8af2`，在 [CI 48528771066](https://github.com/bruceblink/Keylo/actions/runs/48528771066) 四个 job 及全部必要步骤成功后 Rebase 合并为 `aedf84f0ae51a84ebeb5c45f3d530e796ad63ed4`。远端 tree `ee9e96533f9e8efc3c8d9ac7fa3a04dfc43df18d` 与验收 head 一致，分支已删除。仅升级 lettre 0.11.24→0.11.26 和 email-encoding 0.4.3→0.4.4。实际 Rust 334 项通过、LLVM 行覆盖率 74.72%（23183/31026），Mailpit 投递与重启、邮箱验证、密码恢复、严格 Clippy、Redis/JWT/MFA 与浏览器通过；[Security Audit](https://github.com/bruceblink/Keylo/actions/runs/48528771066/job/149090391435) 未再报告原五项阻塞，仍有十项现行允许警告。不改变安全审计规则。

**阶段 23 已完成。** [PR #20](https://github.com/bruceblink/Keylo/pull/20) 两笔原提交经 range-diff 等价核查，重放到上述 main；新的验收 head `0099301438ea8aceafbf39cb6b67a3bc4a528025`、base `aedf84f0ae51a84ebeb5c45f3d530e796ad63ed4`。[完整 CI 48531746592](https://github.com/bruceblink/Keylo/actions/runs/48531746592) 四个 job 及全部必要步骤成功后，使用 expected_head_sha Rebase 合并为 `1f6db0b3032ff7eca588439bb240b40a4ec8bcb7`。main tree 与验收 head 均为 `e21c41536c577c4a38fb3e7cae295e27fb4442a1`，PR 已合并，远端原分支已删除。

- [Run Tests](https://github.com/bruceblink/Keylo/actions/runs/48531746592/job/149100645856) 实际日志：`local_oauth_state_rejects_expired_and_duplicate_values_and_consumes_once`、`required_oauth_state_backend_never_falls_back_to_process_memory` 均 ok；正常 Rust 336 项通过、0 失败，1 项既有专用故障探针按设计 ignored 后由脚本独立执行；LLVM 行覆盖率 74.82%（23332/31184）；21 项故障探针通过并清理，受控浏览器 7 项、真实服务浏览器 6 项通过，严格 Clippy、JWT/MFA、日志脱敏、组织撤销、真实 SMTP 回归通过。
- [Production Compose](https://github.com/bruceblink/Keylo/actions/runs/48531746592/job/149100645745) 实际日志：`Production OAuth state issuance and consumption fail closed during Redis outage`、`Production OAuth state recovers, consumes once, rejects replay and expiry`、`Production OAuth state rejects a real Redis command error`。原 Redis 断连拒绝认证及命令错误恢复矩阵、JWT 中断人工恢复、MFA 持久化及生产启动通过。合成 provider 交换失败只证明到达交换边界，不是外部认证成功或实际外部 TLS 验收。
- [Security Audit](https://github.com/bruceblink/Keylo/actions/runs/48531746592/job/149100645907) 扫描 406 个依赖并按现行策略通过，10 项允许警告保留治理候选；[Integration Examples](https://github.com/bruceblink/Keylo/actions/runs/48531746592/job/149100645237) 全部必要步骤通过。独立 [main CI 48555875729](https://github.com/bruceblink/Keylo/actions/runs/48555875729) 在归档核查时已排队，不能提前声称通过。
- 本次关闭原约定范围，不宣称实际 Redis 命令超时、SET 权限拒绝、浏览器会话/provider 绑定、外部 TLS、账号锁定、OIDC upstream、全部 Redis 崩溃恢复或多实例协调已验收。失败 CI 48507072691、48514779078 均只作为历史失败证据。

**历史下一切片（已完成 PR 验收）：候选 A / R14 Redis 账号锁定一致性。** 用户要求按最新计划继续；在阶段 23 归档合并后，复核最新 main、独立 main CI 及写入者，再冻结最小实现范围。优先处理已配置 Redis 时锁定查询/失败记录/清除的错误确认及后端固定，明确定义错误返回、时间预算、计数宽度、过期与并发清除语义；真实隔离 Redis 和密码、管理员、OIDC HTTP 回归须先证明问题并验证修复。实际 ACL 拒绝与命令超时无证据则保留未验证，不修改生产 ACL。候选 B–F 保持候选状态，不新建编号阶段 24、不新增产品能力或发布，不变更其他定时任务。执行单一切片和独立 PR，沿用完整四 job 门禁。

### 13.6 2026-12-11 R14 验收切片：Redis 账号锁定一致性（已通过 PR 与独立 main CI，见第 13.7 节）

- 发布基线为 [v2.2.0](https://github.com/bruceblink/Keylo/releases/tag/v2.2.0) / `cf3b1da47c43e1160372e82d2e80ed8ed87ad9e1`。独立 [main CI 48658845341](https://github.com/bruceblink/Keylo/actions/runs/48658845341) 与 [Release 48680084010](https://github.com/bruceblink/Keylo/actions/runs/48680084010) 均已成功；远端只有 main，无开放 PR/Issue。继续第 13.5 节唯一 R14 切片，不新增阶段编号。
- 冻结契约：已配置 Redis 或 production 时不得访问本地锁定状态；连接加操作总预算 3 秒。真实锁定仍为 HTTP 429 / `too_many_requests`；锁定存储错误为 HTTP 503 / `login_lockout_unavailable`，不返回原始 Redis 诊断、主体或凭据。原有独立限流拒绝契约保持不变。合法凭据只有在确认成功清除失败记录且没有更新的活动锁时才可返回 token 或浏览器 cookie；清除与失败写入必须具有明确顺序，不能误删新的活动锁。保留现有 `auth:lock:`、`auth:fail:` 键格式和部署配置；计数按 i64 比较，不截断为 u32；有效失败计数保持有限 TTL，过期锁不能误删并发新锁。不改变已有身份键规范化、授权或会话政策。
- 首个提交只增加隔离 Production Compose 回归（红测试），不修改产品实现、CI、ACL、依赖或发布配置。覆盖密码、管理员、OIDC 登录三个入口的正常计数/清除、有效锁、异常锁值、非整数和溢出计数、宽计数、TTL 恢复、API/OIDC 共享锁与真实过期；独立失败收集和合成键清理确保首个失败不隐藏其他回归。实际 Redis/HTTP 结果须等待同一 head 的 Production Compose 日志，不能把预期失败写成已复现。
- 后续同一 PR 最小实现须传播锁定查询、失败记录及成功清除的错误；同时对共用方法的 service token 调用方保持失败关闭。新增单元与真实受控交错测试覆盖后端选择、清除竞争、服务凭据回归与浏览器会话错误边界；不声称已经验收真实 ACL 拒绝、命令超时或多实例 HA。当前 Sprite 无 Docker，真实集成验收由既有四 job CI 执行；红测试、修复后的绿测试和完整门禁全部确认前不得合并或关闭 R14。回滚不得重置生产锁定状态或修改已发布 Tag。

- **R14 红测试实际结果（PR #25）**：head `a09a68b57e7ee4357d7282f089f2deb0c5dc62af`；[CI 48721249742](https://github.com/bruceblink/Keylo/actions/runs/48721249742) 的 Run Tests、Security Audit、Integration Examples 均成功，[Production Compose 149767921163](https://github.com/bruceblink/Keylo/actions/runs/48721249742/job/149767921163) 在既有启动、重启、Redis、OAuth state 回归全部通过后，新增 22 组锁定回归中 12 组失败、10 组通过。三个登录入口均复现异常锁状态允许成功、非整数和溢出计数未拒绝、宽计数未建立锁；正常锁、计数和清除、TTL 恢复及共享锁过期均通过。
- 修复切片：保留 Redis 键与配置，使用现有生成 ACL 的脚本权限；Lua 在 Redis 内串行执行锁定查询、失败状态迁移和成功清除，拒绝异常锁和非法/溢出计数，比较十进制整数时不经 Lua 浮点数窄化；阈值以下以 SET EX 同时确认写入与 TTL，达到阈值时先写锁后清除计数。成功清除遇到并发新锁返回 429，不发新 token/cookie。独立限流仍保留 429；无法确认锁存储操作为 503（1023 / login_lockout_unavailable）。OIDC 保持数据库插入成功才尝试清除，清除拒绝时不返回 cookie，并尝试撤销本次未签发会话。Redis Lua 不是回滚事务，超时或部分命令失败可能已有写入；不自动清空锁状态。Redis Cluster 跨 slot、真实 ACL 拒绝/命令超时、多实例 HA 与跨 PostgreSQL/Redis 原子事务均不在本轮验收范围。
- 追加覆盖：服务凭据真实 HTTP（相同七组），实际 Redis 三组同脚本交错/并发测试，缺失或无效 Redis 配置、本地锁定及合成 TCP 停滞预算测试、稳定机读错误响应、真实 PostgreSQL OIDC session insert 阻塞期间新锁出现时不返回 cookie 并撤销未签发会话。以上为实现及待验收范围，不代表绿测试通过；R14 保持进行中，候选 B–F 仍冻结。仅在最新 head 的完整门禁通过后合并并独立记录最终证据。
- 本地增量验证：2026-12-11 Sprite 中临时解包 Redis 8.0.5 与运行库，使用仅绑定 loopback 的隔离 Redis 进程及等效生成 ACL；九组真实脚本回归全部通过，覆盖正常计数/TTL/清除、非法锁标记、非法/负数/溢出计数、宽整数阈值、TTL 修复、清除竞争、并发阈值、不续锁、过期及真实 WRONGTYPE。停止临时实例；未修改系统 Redis 服务或生产 ACL。Python 语法/CLI、Cargo 锁定依赖元数据、Rustfmt 与 Git 差异检查通过。该本地脚本实测不替代生产 Compose HTTP、Rust 测试或完整 CI 门禁。

- **生产 ACL 兼容性纠正（此前 Lua 方案不通过）**：[CI 48725886015](https://github.com/bruceblink/Keylo/actions/runs/48725886015) head `5f79d6e5ed44c16eca7c94b9149ca3d6e0094f47` 的 Run Tests、Security Audit、Integration Examples 通过，[Production Compose 149783161456](https://github.com/bruceblink/Keylo/actions/runs/48725886015/job/149783161456) 在首次管理员登录返回 503，未进入 R14 绿测试矩阵。根因是 `generate-deployment` 实际使用 `write_keylo_redis_secret`，其 ACL 不含脚本权限；此前本地使用带脚本权限的手工 ACL，不能作为生产兼容性证据。撤销此前 Lua 方案，不更改实际 ACL、密钥工具或部署配置。
- 修正实现：使用现有 GET、INCR、EXPIRE、SET NX EX、DEL；64 个有界分片互斥锁由同一 AppState 的所有克隆共享，Redis 仍是唯一权威数据源。总预算 3 秒包含等待分片、连接和命令。INCR 与 EXPIRE 必须都确认；若达到阈值但锁创建失败，保留计数，后续正确凭据不能清除已达到阈值的失败计数并获得 token。成功清除只删除失败计数，不删除或覆盖已有 Redis 锁定键；若锁时间戳过期但键仍存在，阈值迁移失败关闭，待自然过期或明确运维修复。单实例正常完成的操作串行化，不承诺超时后延迟执行的命令或多实例跨连接原子性；INCR/EXPIRE 部分失败和其他不确定结果不能视为回滚。HTTP 429/503、OIDC 未签发会话撤销等已冻结契约保留。
- 修正验收矩阵：保留 29 组既有密码/管理员/OIDC/服务 HTTP 与共享锁过期回归；将三组依赖 EVAL 的脚本测试替换为四组真实 HTTP/Redis/PostgreSQL 回归（并发阈值、OIDC 插入阻塞时产生新锁、未完成阈值迁移、异常旧锁过期后恢复），共 33 组；新增实际生产 ACL 拒绝 EVAL 探针。没有降低 CI 门禁。另新增三个 Rust 专项单元测试，检查规范整数、共享有界分片和等待分片的超时预算。
- 本地实测：Sprite Redis 8.0.5 使用仓库真实 `generate-deployment --keep-database-plain` 生成临时 ACL，确认 EVAL/MULTI 被拒绝，GET/INCR/EXPIRE/SET NX EX/DEL 可执行，三组命令与权限验证通过。Cargo 全目标 check、严格 Clippy、Rustfmt、Python 编译及 Git 差异检查通过。八项 login_lockout Rust 专项测试全部通过（首次编译窗口超时后复跑成功）。另临时 Rust 集成探针直接调用本次 AppState 实现，以同一实际生成 ACL 和隔离 Redis 验证八组场景：正常状态、非法锁、非法/溢出计数、缺失 TTL、宽整数、八个并发操作/拒绝误清除、未完成阈值/过期恢复、真实 WRONGTYPE，全部通过。探针与 Redis 实例已清理。本地证据不是生产 Compose 或完整 CI 证据；最新修正提交必须重新完成四项门禁才允许合并。

#### 13.6.1 R14 最终 PR 验收与合并（2026-12-11）

**R14 在本次明确的单实例和真实生产 ACL 范围内已验收并合并。** [PR #25](https://github.com/bruceblink/Keylo/pull/25) 的验收 head `a59d6f5e4d2b2bbf8938d16b41905556c6ab2a9b`、base `cf3b1da47c43e1160372e82d2e80ed8ed87ad9e1`；[CI 48810828614](https://github.com/bruceblink/Keylo/actions/runs/48810828614) 四个 job 与必要步骤全部成功。以 expected_head_sha Rebase 合并后，main 为 `4b16308e652f5604f18a78b1c0e14ce006a06571`；验收 head 与合并后 main 的 tree 均为 `37387e3e3eae89e13d9625d304ca351f6daa953c`，实际 git diff 为空，PR 已关闭且 merged=true，原分支已自动删除，远端仅有 main。

- [Run Tests](https://github.com/bruceblink/Keylo/actions/runs/48810828614/job/150073433505)：Rust 346 项通过、0 失败，1 项既有专用故障探针按设计 ignored 并独立运行；LLVM 行覆盖率 74.91%（23666/31593）；严格 Clippy、故障探针及隔离清理、受控浏览器 7 项和真实服务浏览器 6 项通过。
- [Production Compose](https://github.com/bruceblink/Keylo/actions/runs/48810828614/job/150073432923)：33 组锁定回归全部通过，覆盖四种登录入口、共享锁过期、异常状态、宽整数及 TTL、并发阈值、OIDC 插入阻塞与新锁、未完成阈值迁移、旧锁自然过期。生产生成 ACL 实测拒绝 EVAL；原启动、重启、Redis/JWT/MFA 等必要步骤通过。历史 Lua 方案的失败 CI 仅作为反例，不是有效实现。
- [Security Audit](https://github.com/bruceblink/Keylo/actions/runs/48810828614/job/150073433564)：扫描 406 个依赖，按现行策略通过，保留 10 项允许警告；[Integration Examples](https://github.com/bruceblink/Keylo/actions/runs/48810828614/job/150073433629) 全部成功。
- 合并后独立 [main CI 48814546382](https://github.com/bruceblink/Keylo/actions/runs/48814546382) 已启动，归档时尚未全部结束；不得提前声称通过。R14 不宣称多实例原子性、Redis 延迟命令的回滚、业务命令真实超时或所有 ACL 拒绝场景均已验收。未更改生产 ACL、依赖、CI、发布配置、Tag 或真实锁定数据。版本发布线仍为 v2.2.0，本次 main 未发布。

**唯一后续切片：候选 B / R15 OAuth 授权事务绑定（待进入）。** 先核对独立 main CI 全部通过、最新主线和开放 PR/写入者，再冻结 provider、用途、浏览器/账户上下文、配置版本、保留参数、兼容迁移和失败关闭规则。依据第 13.4 节先完成可复现的红测试，再最小修复；合法授权、错 provider/用途/浏览器、重放、过期、并发消费、恶意/重复参数和回调错误均须按受控真实 HTTP 与隔离 TLS fixture 验收。既有 HTTPS 约束不放宽，不自动扩大权限、增加新协议或混入 R16–R19；候选 C–F 保持冻结，不新建编号阶段 24，不修改其他项目或定时任务。继续使用独立 PR、完整四 job 门禁、expected_head_sha Rebase、合并后 tree 复核和独立文档归档。

### 13.7 2026-12-11 R15 OAuth 授权事务绑定（进行中，首个签发契约回归）

- R14 独立 [main CI 48814546382](https://github.com/bruceblink/Keylo/actions/runs/48814546382) 已全部通过，精确代码提交为 `4b16308e652f5604f18a78b1c0e14ce006a06571`。Rust 正常测试 346 项通过、0 失败；LLVM 行覆盖率 74.91%（23666/31593）；故障探针、受控浏览器 7 项、真实服务浏览器 6 项通过；Production Compose 的 33 组账号锁定回归全部通过，实际生成 ACL 未扩大。R14 已正式关闭约定验收范围。
- R15 基线为归档后的 main `3c7e3344e8cc1689c30f05db4cd2806e6f039587`，进入时远端只有 main，无开放 PR。采用单一独立草稿 PR，先建立真实回归，不提前修改 OAuth 运行时代码。
- 首个签发契约：保留现有合法 OAuth 登录入口，使用结构化 URL 构造及标准编码，保留合法的提供商固定查询参数、正常附加参数以及既有必需参数语义。每次成功签发必须生成独立 state，保持现有 state 键格式及不超过 600 秒的 TTL，后续版本化记录不得接受旧未绑定 marker 为有效事务。拟采用按事务区分的 `__Host-keylo_oauth_tx_<state 的 UUID 无连字符形式>` Cookie，独立随机浏览器事务材料，Secure、HttpOnly、SameSite=Lax、Path=/、不设置 Domain、Max-Age 不超过 600 秒。该设计为本次测试契约选择，并非现有产品能力；生产 HTTPS 约束不放宽。后续需验证实际浏览器回调导航及兼容迁移，不能把 Cookie 签发本身当作绑定完成。
- R15 完整范围仍须明确提供商身份和配置版本、用途、浏览器和认证账户上下文、保留参数及回调错误、一次性消费和兼容迁移。账户关联保持原有管理员及用户身份要求，不扩大权限。真实绑定校验、成功 TLS 授权及负向回归均仍待实施和验收；不能仅凭本切片关闭 R15。Redis 保留现有权威来源、GETDEL 及失败关闭契约，禁止扩大 ACL。
- 首个提交只增加既有 Production Compose 脚本中的四组正常签发契约回归：普通授权及 TTL、已有查询与编码、独立安全事务 Cookie、分离的授权事务。仅使用隔离合成提供商，禁止跟随授权跳转；只清理由测试签发的合成 state。脚本本地语法、CLI、Git 差异检查与受控 HTTP harness 自检通过；完整样例 4 组通过、不完整样例正确识别 3 组失败，测试状态全部清理。该自检只验证测试工具，不是 Keylo 实际数据库或生产 HTTP 回归证据。较广的候选矩阵本轮未落地，待后续补齐。真实基线结果必须读取本次草稿 PR 的 Production Compose 日志后才能确认。
- 上轮隔离 HTTPS 提供商技术验证（独立临时 CA 和 DNS SAN 证书、显式信任测试 CA、真实 reqwest）通过；没有关闭 TLS 校验。其结果仅证明测试环境可行，尚未接入 Keylo handler。完整 R15 仍沿用真实 PostgreSQL/Redis、受控 HTTP/HTTPS 和四项 CI 门禁，未通过不得合并。R16–R19 保持冻结；不修改生产 ACL、CI、依赖或发布版本。

#### 13.7.1 2026-12-12 授权 URL 构造修复（局部完成，事务绑定继续进行）

- [PR #27](https://github.com/bruceblink/Keylo/pull/27) 的红测试 head `b4e0db2fb76bb70c9920cff3e8298a7102945da3`，[CI 48819297693](https://github.com/bruceblink/Keylo/actions/runs/48819297693) 的 [Production Compose 150103448934](https://github.com/bruceblink/Keylo/actions/runs/48819297693/job/150103448934) 实际执行原 R14 33 组回归并通过；R15 四组签发契约中普通跳转及 TTL 通过，其余三组失败（固定查询/编码、缺少独立事务 Cookie、事务分离）。不把该失败流水线作为通过证据。
- 将既有字符串拼接逻辑原样抽为本地测试边界，新增普通固定查询与编码回归，实际 Rust 红测试失败，证明原构造不能保留提供商已有查询。随后替换为结构化 URL 构造：保留 HTTPS 约束，拒绝缺少主机、URL 凭据、fragment；统一严格解析提供商固定查询与请求附加查询，保留正常参数值和标准编码。额外名称限定为非空 ASCII unreserved 字符，按 ASCII 不区分大小写拒绝重名及协议保留字段，拒绝非法百分号编码、非法 UTF-8 和控制字符。固定查询与请求查询不得互相覆盖；校验完成后才创建 state，失败返回稳定 HTTP 400，不输出原始参数。此兼容性收紧是本切片的明确选择，重复字段或非规范名称的既有调用方须调整。提供商管理写入接口、token/userinfo 出站策略和回调逻辑不在本次局部修复内。
- 本地真实 Rust 专项测试 5/5 通过（含上述红转绿）；完整 lib 测试 184/184 通过、0 失败；锁定依赖离线 strict Clippy 全目标检查、Rustfmt、Python 编译、Git 差异检查均通过。生产 HTTP 回归以新 head 的实际 CI 为准，本地单元结果不是真实 Compose 验收。
- 浏览器事务 Cookie 不单独空发：必须与服务器端事务记录、消费校验一起实现，避免将未绑定材料误认为安全保护。R15 的其余两个签发失败用例仍保留；provider/配置版本、用途、浏览器和账户绑定、回调错误、真实 TLS 正负回归及日志脱敏仍待完成。旧 state 存储契约在本次 URL 修复中保持原样；未调整生产 ACL、数据库迁移、CI、依赖或发布。PR 保持草稿，全部 R15 约定范围和最新四项门禁通过前不得合并。

#### 13.7.2 2026-12-12 版本化 OAuth 授权事务与浏览器绑定（实现及本地验收，完整 CI 待复核）

- URL 修复 head `d18a15a5878d5c924d123fbbb4aea14562ac52c9` 的 [CI 48821891084](https://github.com/bruceblink/Keylo/actions/runs/48821891084) 实际日志确认原 R14 回归、普通授权及 TTL、固定查询与 URL 编码通过，剩余两个 Cookie/独立事务用例失败；其他三个 job 通过。R15 继续同一草稿 PR #27。
- 将 state marker 替换为版本 1 授权事务记录，保存 state、提供商 ID/updated_at、用途、有效期和独立浏览器证明的 SHA-256 摘要，不保存原始证明或上游凭据。沿用 Redis 键、SET NX EXAT、GETDEL、3 秒预算和固定权威后端；非 Redis 开发模式仍使用本地一次性消费。旧 marker、未知版本、非法或过期记录不被接受。合法 state 先一次性消费再检查上下文，错误或不匹配的回调可能终止该事务；503 保留浏览器 Cookie，超时结果不解释为回滚。
- 每次签发采用独立 Secure/HttpOnly/SameSite=Lax/__Host- Cookie；绑定验证后才进入上游交换。提供商通过现有管理 API 更新时确保 updated_at 单调递增，包括快速连续更新；回调匹配当前查询得到的配置快照，不承诺跨上游网络请求持有数据库事务或解决外部直接修改数据库的全部竞争问题。返回取消/模糊回调的稳定错误，终态清除该 Cookie。通过独立认证 POST /api/oauth/link/start/{provider} 发起关联，保留原 admin+uid/MFA 边界，关联记录绑定用户、Principal、组织上下文和 token JTI，不接受公开登录事务；既有客户端需迁移到独立开始入口并使用原 access token。旧未完成事务需重启授权，不能宣称混合版本滚动升级已验收。
- OAuth 事务路由不记录查询、头、请求和响应正文；上游交换及用户信息请求错误不回显底层诊断。保留非 OAuth 业务日志规则。新增五项 Rust 单元测试或专项测试，并对原有 state 测试按新记录契约迁移；本地 OAuth 相关测试 12/12 通过，完整 lib 测试 189/189 通过，严格 Clippy 全目标、Rustfmt、Python 语法与差异检查通过。Production Compose 原有四组签发用例保留，新增五组真实 HTTP/Redis 回归，共九组，且适配原 stage 23 的 outage/恢复/过期/错误类型测试以携带正确事务 Cookie 并检查实际版本化记录。隔离端点仍为不可达 HTTPS loopback；到达交换边界不等于成功登录。
- 本轮新增完整账户关联端到端测试的执行操作未通过环境检查，故未落地该测试。真实账户关联正向、真实浏览器 HTTPS 与提供商 TLS 成功交换、更广的上下文负向矩阵、迁移及并发验收尚未完成。本地通过不替代最新 CI；PR 保持草稿，继续独立真实回归。未更改 CI、生产 ACL、依赖、数据库 schema 或发布版本。

#### 13.7.3 2026-12-12 真实 OAuth HTTPS 上游传输回归（本地验收通过，PR CI 待复核）

- [CI 48879593221](https://github.com/bruceblink/Keylo/actions/runs/48879593221) 对绑定实现 head `826b153337bba54a0883ad6490fc83f24267500c` 的四个 job 均成功；[Production Compose 150317336893](https://github.com/bruceblink/Keylo/actions/runs/48879593221/job/150317336893) 原 R14 回归、OAuth Redis outage/恢复/过期/错误类型和新增九组 R15 HTTP/Redis 回归全部通过。[Run Tests 150317336814](https://github.com/bruceblink/Keylo/actions/runs/48879593221/job/150317336814) 正常 Rust 测试 356 项通过、0 失败；LLVM 行覆盖率 75.03%（24158/32197），故障探针、受控浏览器 7 项和真实服务浏览器 6 项通过。此前两组 Cookie 签发缺口已取得真实生产回归证据。
- 抽出私有授权码交换和 userinfo 传输辅助函数，生产调用继续使用原 reqwest 默认客户端。历史版本曾使用 `tests/fixtures/legacy_oauth_https.py`；当前测试改用 `tests/fixtures/legacy_oauth_https.rs` Rust 服务，使用临时独立 CA、localhost DNS SAN 证书、仅 loopback HTTPS 服务及合成事务凭据。测试客户端单独信任该 CA，不修改系统或生产信任链，不关闭 TLS/主机名校验。生成材料随测试临时目录清理，服务进程受测试生命周期和超时约束。仅需要支持 `req -addext` 的 OpenSSL 命令。
- 本地实际执行：默认信任链拒绝独立私有 CA，显式信任该 CA 后仍拒绝不匹配的主机名，正确 CA/主机名下 Keylo 私有传输函数成功交换授权码并读取合成用户资料；上游计数恰为一次 token 交换及一次 userinfo 请求，确认两个 TLS 拒绝未到达应用请求处理。专项测试 1/1 通过，完整库测试 190/190 通过，严格 Clippy 全目标、Rustfmt、Python 编译及 Git 差异检查通过。
- 本切片只验证实际 Keylo 上游传输函数，不等于浏览器 HTTPS 导航、完整公开登录 handler、真实账户关联持久化或外部提供商验收。真实账户关联正向、浏览器 HTTPS、扩大上下文负向/并发矩阵及升级兼容性仍未闭环；PR #27 保持草稿，不因上一 head 全绿而提前合并。新 head 仍须完整四项 CI。未修改生产 TLS 配置、CI、ACL、数据库 schema、依赖和发布版本。

#### 13.7.4 2026-12-12 公开 OAuth 登录回调与 PostgreSQL 持久化（隔离专项通过）

- 上轮 head `838e32f3eac8772b46a71cff96e9368e310c641a` 的 [CI 48884270403](https://github.com/bruceblink/Keylo/actions/runs/48884270403) 四个 job 全部通过；[Run Tests 150333733889](https://github.com/bruceblink/Keylo/actions/runs/48884270403/job/150333733889) Rust 正常测试 357 项通过、0 失败，LLVM 行覆盖率 75.20%（24302/32315），故障探针及真实服务浏览器 6 项通过；[Production Compose 150333734087](https://github.com/bruceblink/Keylo/actions/runs/48884270403/job/150333734087) 九组 R15 OAuth HTTP/Redis 回归通过，真实 TLS 传输专项亦进入正常库测试。
- 公开登录回调复用私有 callback/HTTP client 边界；生产路由始终使用默认 reqwest 信任链，且只在事务验证通过后创建客户端，交换授权码和读取 userinfo 共享同一客户端。仅私有 Rust 测试直接传入临时 CA 的验证客户端，无生产配置开关、无 TLS 校验关闭、无外部服务依赖。重构可复用 HTTPS fixture，支持独立合成用户名和 subject。
- 新增 `legacy_oauth_public_callback_persists_user_and_signs_jwt` 显式 PostgreSQL 依赖测试。通过真实 HTTP 测试路由签发并提交正确的浏览器事务 Cookie，经已验证 TLS 上游获取用户信息，检查实际数据库用户、OAuth account、Principal、JWT 签名和身份角色、Cookie 清除及不缓存响应；再次提交相同事务须被拒绝，上游调用计数仍为一次 exchange 和一次 userinfo。隔离 PostgreSQL 18.3（临时 loopback 进程、独立数据库）实测 1/1 通过，正常库测试 190/190 通过，严格 Clippy 全目标、Rustfmt、Python 编译及差异检查通过。首次精确过滤器名称未匹配，运行数为零；已改用完整名称实际执行 1 项并通过，零测试不计为验收证据。
- 为维持既有无需 PostgreSQL 的库测试入口及本轮 CI 配置冻结，新增 DB 测试标记为显式执行，README 记录完整命令及测试数据库约束；默认 CI 不自动执行该项，不可将后续四项 job 绿灯等同于该专项已运行。测试仅使用指定隔离 TEST_DATABASE_URL 和合成记录；本地实例已停止清理。最终 R15 验收仍须显式复跑该项并完成独立账户关联流程、真实浏览器 HTTPS 导航、更广的上下文负向/并发及升级兼容性验证。当前测试为公开登录的自动账户持久化，非显式账户关联 API 完整验收；Cookie 在 HTTP fixture 中显式传递，未宣称已完成浏览器 HTTPS 导航。PR 保持 Draft；未修改 CI、生产 ACL、数据库 schema、依赖或发布版本。

#### 13.7.5 2026-12-12 独立 OAuth 账户关联与真实数据库持久化（隔离专项通过）

- 上轮 head `03fa28a5ab6750e49001c19cc79376b1b3854ff1` 的 [CI 48908244409](https://github.com/bruceblink/Keylo/actions/runs/48908244409) 四个 job 全部通过；[Run Tests 150416645599](https://github.com/bruceblink/Keylo/actions/runs/48908244409/job/150416645599) 正常 Rust 测试 357 项通过、0 失败，LLVM 行覆盖率 74.79%（24323/32521）；[Production Compose 150416645568](https://github.com/bruceblink/Keylo/actions/runs/48908244409/job/150416645568) 九组 OAuth 专项继续通过。CI 明确显示公开回调数据库专项为 ignored，不能用该 CI 绿灯代替显式验收。
- 账户关联完成处理复用私有上游 HTTP client 边界，与公开登录一致；正式路由始终使用默认 reqwest 信任链，在匹配已认证账户及事务上下文后才创建客户端，授权码交换和 userinfo 使用同一客户端。仅进程内隔离测试传入信任临时 CA 的客户端；没有添加生产配置开关、关闭 TLS 校验或改变现有管理鉴权/MFA 策略。
- 新增 `legacy_oauth_account_link_persists_existing_user` 数据库专项。实际 HTTP 测试路由保留正式密码认证与管理鉴权中间件，使用真实数据库中的合成操作员和普通用户；未认证及普通用户访问被拒绝。关联开始、同账户与同 Cookie 完成、HTTPS 交换与用户资料读取、原用户 OAuth account 持久化及账户列表返回、Cookie 终态清除和不缓存、重复提交拒绝、唯一关联记录与唯一关联审计事件均实测通过。通过上游计数确认恰好一次 exchange 和一次 userinfo，不额外创建用户。测试不宣称已完成真实浏览器 HTTPS 导航、启用 MFA 的端到端场景或所有跨上下文负向回归。
- 使用独立临时 PostgreSQL 18.3 loopback 实例，在本轮修改后的同一源文件树上，账户关联专项 1/1 通过、公开登录回调专项复跑 1/1 通过；普通库测试 190 项通过、0 失败、2 项显式数据库专项 ignored，严格 Clippy 全目标、Rustfmt、Python 编译及 Git 差异检查通过。实例已停止清理。README 记录两个完整显式执行命令。两项数据库测试仍不在默认 CI 中执行，最终 R15 验收须在最终 head 上分别实际运行；不以零测试或 ignored 替代。剩余真实浏览器 HTTPS 导航、扩大跨账户/用途/提供商上下文与并发消费的负向矩阵、旧 marker/升级兼容性验证及最终四项 CI。PR #27 保持 Draft；未修改 CI、生产 ACL、TLS 信任配置、数据库 schema、依赖或发布版本。

#### 13.7.6 2026-12-12 真实 Chromium HTTPS 跨站公开登录导航（历史归档，已移除）

本节记录历史浏览器专项。该 ignored 测试及其 Python/Node 代理依赖已从当前代码移除，当前验收只保留 Rust HTTP/HTTPS 测试和真实 PostgreSQL 专项。

- 上轮 head `a9c62db32044705c7a153390d351de4730c1998b` 的 [CI 48913048074](https://github.com/bruceblink/Keylo/actions/runs/48913048074) 四个 job 全部通过；[Run Tests 150433047283](https://github.com/bruceblink/Keylo/actions/runs/48913048074/job/150433047283) 正常 Rust 测试 357 项通过、0 失败，LLVM 行覆盖率 74.27%（24334/32764）；[Production Compose 150433047099](https://github.com/bruceblink/Keylo/actions/runs/48913048074/job/150433047099) 九组 OAuth HTTP/Redis 回归通过。两个显式数据库专项仍在普通 CI 中 ignored。
- 历史提交曾新增 `legacy_oauth_browser_https_navigation` 和 `web/tests/legacy-oauth-browser.mjs`，扩展隔离 HTTPS fixture，仅监听 loopback，通过 HTTPS 测试代理转发真实 Keylo 公开登录与回调 handler；上游站点和 Keylo 站点分别使用 provider-r15.test 和 keylo-r15.test，不属于同一站点。Chromium 不拦截/模拟响应、不手动注入 Cookie、不忽略证书错误。临时 CA 仅导入独立测试 HOME 下的 NSS 库，首次未信任浏览器访问必须证书失败；测试上游 HTTP 客户端仍显式验证临时 CA。该 ignored 测试及 Node 代理现已移除，当前不作为验收入口。
- 实际 Chromium 153.0.8010.12（Playwright 1.63.0）执行：两次授权页面导航、普通登录与取消授权均通过；浏览器保存 Secure/HttpOnly/SameSite=Lax/host-only Cookie，未向上游站点泄露；真实跨站回调两次自动携带 Cookie，代理核对 Sec-Fetch-Site 为 cross-site；成功和取消的终态均实际清除 Cookie，两次重复回调被拒绝。数据库检查确认登录用户及关联记录持久化；上游计数恰好 1 次 exchange、1 次 userinfo、2 次授权导航、2 次跨站 Cookie 回传。
- 本地临时 PostgreSQL 18.3 实测浏览器专项 1/1 通过；同一源文件树上三项显式数据库测试完整复跑 3/3 通过，普通库测试 190 项通过、0 失败、3 项显式专项 ignored，严格 Clippy 全目标、Rustfmt、Python/Node 语法及 Git 差异检查通过。首次浏览器运行因重复初始化 NSS 库失败，修正为空库复用；随后缺少字体导致点击区域不可用，补齐隔离字体及浏览器动态库后实际点击成功。失败运行不计入验收；无生产信任、系统证书或系统包配置修改。
- README 记录 Linux NSS certutil、Node、Playwright Chromium、正常浏览器动态库及字体前提与完整显式执行命令。该专项为真实浏览器公开 OAuth 登录/取消流程与测试 HTTPS 代理验收，非生产反向代理配置、独立账户关联 UI 浏览器导航、启用 MFA 全流程或外部实际 IdP 验收。当前三项显式数据库/浏览器测试未进入默认 CI；最终 head 必须复跑且真实执行 3 项通过。仍需跨账户/用途/提供商、并发消费、旧 marker/升级兼容性负向矩阵及最终四项 CI；PR #27 保持 Draft。未修改生产运行逻辑、CI、ACL、数据库 schema、依赖锁定版本或发布版本。

#### 13.7.7 2026-12-12 浏览器证明、提供商上下文及并发消费回归（隔离生产模式通过）

本节为历史记录。旧浏览器和 Python/Node 验收入口已从 3.0 fresh install 代码及 CI 移除，当前 K0/K1 只执行现有 Rust HTTP/HTTPS 测试和真实 PostgreSQL 测试。

- 上轮 head `a06f355ab7bd3f50668a148378fbf2bb9dd81bca` 的 [CI 48918056695](https://github.com/bruceblink/Keylo/actions/runs/48918056695) 四个 job 全部通过；[Run Tests 150449948844](https://github.com/bruceblink/Keylo/actions/runs/48918056695/job/150449948844) 正常 Rust 测试 357 项通过、0 失败，LLVM 行覆盖率 73.97%（24353/32924）；[Production Compose 150449948783](https://github.com/bruceblink/Keylo/actions/runs/48918056695/job/150449948783) 九组 R15 OAuth 回归通过。三项显式数据库/浏览器专项仍不在默认 CI 内执行。
- 保留既有九组回归，在 `scripts/check_production_compose.py` 的 OAuth 验收函数内新增四组：独立事务浏览器证明不匹配时拒绝并保留另一独立事务的可用性；同名重复浏览器 Cookie 拒绝；相同浏览器证明不能跨提供商身份使用；四个并发 HTTP 回调只有一个能进入受控交换边界，其他三个返回稳定的无效事务错误，Redis 事务键最终不存在。所有拒绝场景不得返回 token。清理仅针对该隔离测试实际签发的 state 键。
- 使用本轮精确工作树重新编译实际 Keylo 可执行文件（`cargo build --locked --offline --bin keylo`），独立 PostgreSQL 18.3 和 Redis 8.0.5 loopback 服务；仓库 `generate-deployment` 生成的实际生产 ACL 和加密 DB/Redis 配置，Keylo 以 production 模式启动，真实管理 API 创建合成提供商，直接执行上述同一 Compose 验收函数。全部 13 组通过，其中并发组实际观察到 1 个受控交换失败与 3 个无效事务拒绝。临时进程、数据库、状态及凭据均清理。未执行 Docker Compose 镜像完整门禁，本地结果不替代新 head 的 CI；不可将不可达合成上游交换边界视为成功 OAuth 登录。
- 本轮仅扩展测试及记录，未修改运行时代码、生产权限、依赖或 CI 门禁。跨账户/同账户不同 token 及跨用途端到端测试的新增操作未通过执行环境检查，未落地，仍是未完成项；旧 marker/升级兼容性及更广回调参数回归也仍待完成。PR #27 继续保持 Draft，完整剩余范围、最终 head 的三项显式专项与全部 CI 门禁通过前不得合并；不启动 R16 或发布。

#### 13.7.8 2026-12-12 OAuth 授权事务记录版本与升级切换验收（隔离生产模式通过）

- 上轮 head `f95cd2fb2e8dd59c3f578c417e715f2837d0a1ca` 的 [CI 48922676218](https://github.com/bruceblink/Keylo/actions/runs/48922676218) 四个 job 全部通过；[Production Compose 150465438840](https://github.com/bruceblink/Keylo/actions/runs/48922676218/job/150465438840) 十三组 OAuth 回归通过；[Run Tests 150465438444](https://github.com/bruceblink/Keylo/actions/runs/48922676218/job/150465438444) 正常 Rust 测试 357 项通过、0 失败，LLVM 行覆盖率 73.97%（24353/32924）。三个显式数据库/浏览器专项仍不属于默认 CI。
- 扩展原 Compose OAuth 回归函数：在实际签发的隔离 Redis state 键上使用 SET XX EX 120 保持记录存活，分别验证旧字符串 marker、无效 JSON、不受支持的版本、记录与键不匹配、已过期的记录以及超过签发有效期上限的记录均返回稳定 HTTP 400、不得返回 token 并被消费；异常记录之后新签发的版本化事务仍能到达受控交换边界。原十三组全部保留，新增七组。使用前轮已编译且本轮 Rust 文件未修改的实际 Keylo production-mode 二进制、PostgreSQL 18.3、Redis 8.0.5 和仓库生成的生产 ACL/加密配置，执行同一 Compose 验收函数，二十组全部通过。未执行本轮完整 Docker Compose 镜像门禁。
- 只读核对远端 v2.2.0 annotated tag 指向 `cf3b1da47c43e1160372e82d2e80ed8ed87ad9e1`。从该精确发布源码的干净独立工作树，以锁定依赖离线构建旧二进制（SHA-256 `221f68dfe89737fba20fb95eb7cb058f25c3d2fa5cbfeb61cc634aabd1e5b3bd`）；与当前候选二进制在同一独立 PostgreSQL/Redis、加密配置、生产 ACL 和持久测试 RSA 密钥上顺序启动/停止，全程只有一个服务进程。实际旧版签发的 live marker 为字符串 1，切换到候选版后旧事务被拒绝、原子消费且不能重放；新签发事务可到达受控交换边界。隔离回滚读者测试确认旧版拒绝并消费尚未完成的新版记录；再恢复候选版，已消费事务仍拒绝，新事务仍可进入交换边界。没有执行真实部署、推送 Tag 或实际生产回滚，也不将旧读者拒绝新版记录视为允许恢复旧认证安全语义的依据。
- 以上跨版本顺序切换是隔离本地专项，不是默认 CI 的跨版本镜像测试。测试使用从源码构建的两份二进制，不宣称已验证发布容器的完整升级、混合版本滚动部署或生产回滚安全。现行发布源码至候选版无数据库 schema 和依赖版本差异；API 参考明确旧事务须重新发起、停止旧签发及消费进程后再切换、不得转换旧 marker 或清空 Redis、禁止混合版本的验收边界。真实 PostgreSQL/Redis 和进程、合成凭据、状态已随隔离实例清理。
- 本轮三项显式数据库/浏览器专项再次实际执行 3/3 通过，Python/Node 语法、Rustfmt、脚本 CLI 和 Git 差异检查通过。跨账户、不同 token、跨用途端到端以及更广回调参数验收仍未完成；本轮未修改 Rust 运行时代码、生产 ACL、CI 或发布版本，未绕过此前执行环境对新增跨账户测试的阻塞。PR #27 继续保持 Draft，完整剩余验收、最终 head 的三项显式专项与四项 CI 完成前不得合并，不启动 R16。

#### 13.7.9 2026-12-12 OAuth 回调参数契约修复与真实回归（隔离生产模式通过）

- 上轮 head `1817c322fdccce4127336d986c9a260f06a6021c` 的 [CI 48924916320](https://github.com/bruceblink/Keylo/actions/runs/48924916320) 四个 job 全部通过；[Production Compose 150472940243](https://github.com/bruceblink/Keylo/actions/runs/48924916320/job/150472940243) 二十组 OAuth 回归通过；[Run Tests 150472940752](https://github.com/bruceblink/Keylo/actions/runs/48924916320/job/150472940752) 正常 Rust 测试 357 项通过、0 失败，LLVM 行覆盖率 73.96%（24351/32924）。
- 先在未修改的候选运行时上执行新增六组真实 HTTP 回归：空 error 与仅空格 error 两组失败，原二十组及另外四组通过。明确区分结构解析错误和已绑定事务的语义终态：统一原始回调 query 解析，严格表单解码并拒绝空名称、重复解码后名称、非法百分号、非法 UTF-8 和控制字符；字段名称按大小写精确匹配，合法唯一的未知附加字段忽略。结构错误返回稳定 JSON HTTP 400、no-store/no-referrer，不选取或消费 state，不清除 Cookie；结构明确且已匹配绑定的空白 code/error、缺少授权结果及 code/error 同时存在返回稳定参数错误并消费事务。非空取消结果保留原错误契约；非空授权码按原值传递，不做 trim 改写。关联完成接口也拒绝纯空白 code。测试路由复用正式解析逻辑。兼容性收紧不改变正常授权 URL 或生产 TLS/Redis 策略。
- 新增两项 Rust 解析专项和八组真实 HTTP/Redis 回归（保留全部二十组）。重新构建本轮源文件树的实际 Keylo 可执行文件，用隔离 PostgreSQL 18.3、Redis 8.0.5、仓库生成的生产 ACL 及加密配置在 production 模式执行同一 Compose 验收函数，二十八组通过；原两组失败转绿，重复回调字段及非法编码两组额外通过，结构错误不消费状态且正确后续取消能终止事务。该本地实测不是完整 Docker Compose 镜像门禁。
- 本轮普通 Rust 库测试 192 项通过、0 失败、3 项显式专项 ignored；实际显式数据库及 Chromium HTTPS 专项复跑 3/3 通过；严格 Clippy 全目标、Rustfmt、Python/Node 语法和 Git 差异检查通过。未修改依赖、数据库 schema、生产 ACL、CI 或发布版本。
- 跨账户、同账户不同 token 及跨用途端到端测试仍缺少直接验收证据，保留此前执行环境阻塞，不重试被拒绝的操作或用单元测试替代该门禁。R15 尚不能关闭；新 head 完整四项 CI 和剩余端到端专项通过后才可进入最终合并/独立 main 复验及 R16。保持 PR #27 Draft，不执行发布。

#### 13.7.10 2026-12-12 提供商生命周期与未完成事务失效回归（隔离生产模式通过）

- 上轮 head `442a1af7823244a71ebb36f39d3d9e9b49c9e4d7` 的 [CI 48929453005](https://github.com/bruceblink/Keylo/actions/runs/48929453005) 四个 job 均成功。[Production Compose 150487844586](https://github.com/bruceblink/Keylo/actions/runs/48929453005/job/150487844586) 二十八组 OAuth 回归全部通过；[Run Tests 150487844723](https://github.com/bruceblink/Keylo/actions/runs/48929453005/job/150487844723) 正常 Rust 测试 359 项通过、0 失败，LLVM 行覆盖率 73.98%（24397/32977）。
- 本轮同步时发现工作区相对于远端 PR head 有一份未提交的单文件 71 行提供商生命周期测试增量，来源尚未独立确认。未覆盖或丢弃该差异；仅有 PR #27 开放，Sprite 未见活跃 exec 会话。保留原始差异并计算 SHA-256 `f80918cc528d8fc0e05015607a06e1659b892d9ebaf44009fcbbf5c47d506f16`，逐项复核其范围后纳入本次验收。未发现其他文件的增量。
- 两项新增真实 HTTP/Redis 回归：停用提供商后旧事务失效；重新启用不恢复之前签发的事务；删除并同名重建得到不同提供商身份，原事务不再有效。匹配的失效事务被消费，新签发事务仍能正常进入取消终态。测试使用隔离临时提供商，不操作生产数据或真实外部 IdP。保留既有二十八组。
- 本轮实际使用上轮已编译且本轮运行时代码未改变的 Keylo production-mode 二进制，隔离 PostgreSQL 18.3、Redis 8.0.5、仓库生成的生产 ACL 与加密配置，执行同一 Compose OAuth 验收函数；三十组全部通过。Python 语法、脚本 CLI 与 Git 差异检查通过；隔离进程、数据库、状态及凭据已清理。本地结果不是完整 Docker Compose 镜像验收；新提交仍须完整 CI。
- 账户上下文及跨用途端到端验收此前存在执行环境阻塞，仍无直接通过证据。本轮不重复被拒绝的操作，不把提供商生命周期回归或四项 CI 绿灯当作该项通过。PR #27 保持 Draft，R15 尚未闭环；没有修改运行时代码、CI 门禁、数据库 schema、依赖、生产 ACL 或发布版本，不提前进入 R16。

#### 13.7.11 2026-12-12 显式 OAuth 数据库与浏览器专项验收入口（本地实测通过）

- 上轮 head `3e755ad57b83cc1aa2346f7c786705bc145824e4` 的 [CI 48942663965](https://github.com/bruceblink/Keylo/actions/runs/48942663965) 四个 job 均成功。[Production Compose 150531094366](https://github.com/bruceblink/Keylo/actions/runs/48942663965/job/150531094366) 三十组 OAuth 回归通过；[Run Tests 150531094151](https://github.com/bruceblink/Keylo/actions/runs/48942663965/job/150531094151) 正常 Rust 测试 359 项通过、0 失败，LLVM 行覆盖率 73.99%（24399/32977）。本轮开始时远端 PR head 与本地完整工作树一致。
- **历史记录，当前已移除：** 旧版曾使用 `scripts/check_oauth_acceptance.py` 统一执行显式 Rust 数据库/浏览器专项。该 Python 包装器及浏览器专项已从 3.0 fresh install 代码和 CI 移除；当前 Rust 数据库测试自行创建和清理 loopback 隔离数据库，K0/K1 不再调用此入口。
- OAuth 隔离验收入口检查本地连接约束、精确测试结果、运行配置隔离、数据库创建/清理所有权及失败传播。缺少 TEST_DATABASE_URL 的真实 CLI 调用返回退出码 1。实际通过统一入口在独立 PostgreSQL 18.3 上运行三项 Rust/浏览器测试，3/3 通过；最终查询 pg_database 确认无本轮验收数据库残留，外层临时 PostgreSQL 进程及测试目录已清理。
- 保留现有默认无数据库库测试入口，不改变现有四项 CI 工作流或覆盖率计算；新增脚本是独立显式验收入口，不把默认 CI 通过等同于三个专项已执行。README 记录前提、命令、清理边界及脚本自检。未修改 Rust 运行时代码、生产 TLS、ACL、数据库 schema、依赖或发布版本。
- 先前账户上下文、不同 token、跨用途端到端测试的执行环境阻塞仍未解除，不能用本轮验收入口或其自检替代直接证据。R15 继续保持 Draft；待剩余端到端专项及最终 head 的四项 CI 验收完成后再合并，不提前启动 R16。

#### 13.7.12 2026-12-12 OAuth 授权签发失败响应保护与普通输入校验（隔离生产模式通过）

- 上轮 head `c32c93450123b858fd46efd77feb688fad047fb8` 的 [CI 48951409373](https://github.com/bruceblink/Keylo/actions/runs/48951409373) 四个 job 均成功。[Production Compose 150559288847](https://github.com/bruceblink/Keylo/actions/runs/48951409373/job/150559288847) 三十组 OAuth 回归通过；[Run Tests 150559288876](https://github.com/bruceblink/Keylo/actions/runs/48951409373/job/150559288876) 正常 Rust 测试 359 项通过、0 失败，LLVM 行覆盖率 73.99%（24399/32977）。
- 新增三组普通授权请求的真实 HTTP 回归：重复普通 prompt 参数、未完成百分号编码、未知提供商。原候选运行时正确返回预期状态码与稳定错误，且未签发重定向或事务 Cookie，但三组均因缺少 no-store/no-referrer 失败。原有三十组通过。通过私有轻量 `ProtectedOAuthIssuanceError` 将两个授权开始 handler 内部的失败响应统一纳入现有保护头处理逻辑，不改鉴权中间件拒绝、状态码、JSON 错误、权限或消费语义，不为签发失败清除其他事务 Cookie。最初直接使用 Response 作为 Result 错误分支触发严格 Clippy，已改用轻量错误类型，不豁免规则。
- 对最终代码重新编译 Keylo，以实际 production 模式二进制、独立 PostgreSQL 18.3、Redis 8.0.5 和生成的生产 ACL/加密配置执行完整同一 Compose OAuth 验收函数；三十三组全部通过，三组真实失败转绿。未执行完整本地 Docker 镜像门禁，不宣称已验证所有中间件层拒绝响应或账户关联错误路径的真实 HTTP 回归。普通 Rust lib 测试 192 项通过、0 失败、3 项显式专项 ignored；统一验收入口在最终源文件树上真实执行 PostgreSQL/Chromium 三项，3/3 通过，并核实验收数据库已删除。此前脚本自检 8/8 通过；严格 Clippy 全目标、Rustfmt、Python/Node 语法及 Git 差异检查通过。
- API 参考明确授权开始 handler 的失败响应保护及不签发、不清除事务 Cookie 的边界。未修改鉴权策略、生产 TLS、ACL、数据库 schema、依赖、CI 工作流或发布版本。此前跨账户、同账户不同 token、跨用途端到端验收仍因执行环境阻塞无直接证据。本轮不重试已拒绝操作，不以扩大其他回归矩阵替代剩余门禁。PR #27 继续保持 Draft；最终 head 的四项 CI 和剩余端到端验收完成前不合并、不进入 R16。

#### 13.7.13 2026-12-12 R15 验收范围决策与合并归档

**R15 按本次维护者明确调整的验收范围已通过 PR 验收并合并。** 维护者在本轮对话明确表示“这个测试没有必要，给出说明即可，然后继续后续的开发”。此前因执行环境限制尚未执行的跨账户、同账户不同 access token、跨授权用途负向端到端专项，从本阶段强制退出条件调整为已知未覆盖项。本次决定不是通过证据；保留全部既有测试与历史失败/阻塞记录，不重新执行已拒绝操作，也不修改 CI、生产 ACL、TLS 或实际鉴权约束。现有事务上下文单元测试及合法账户关联正向测试属于部分证据，不能代替上述直接集成证据。在后续授权事务绑定、会话策略发生变化时重新评估该覆盖缺口。真实第三方 IdP、启用 MFA 的账户关联浏览器 UI 和生产混合版本滚动部署仍未获得专项验收；不得声称全面认证安全验证。

- [PR #27](https://github.com/bruceblink/Keylo/pull/27) 验收 head `88d1d9440c91d3263bb927e556c53849814109b2`，base `3c7e3344e8cc1689c30f05db4cd2806e6f039587`，tree `8dba62ee8492f737519c6db2d65159ad319260b5`。[CI 48953196154](https://github.com/bruceblink/Keylo/actions/runs/48953196154) 四个 job 均成功；[Run Tests 150565023541](https://github.com/bruceblink/Keylo/actions/runs/48953196154/job/150565023541) 正常 Rust 测试 359 项通过、0 失败，LLVM 行覆盖率 73.98%（24399/32982），故障探针与真实服务浏览器通过；[Production Compose 150565023609](https://github.com/bruceblink/Keylo/actions/runs/48953196154/job/150565023609) 33 组 OAuth 回归通过。
- 2026-12-12 11:10 UTC 对同一冻结 tree 执行统一验收入口：PostgreSQL 18.3 及 Chromium 三个显式专项实际 3/3 通过，验收脚本自检 8/8 通过，数据库清理经 catalog 查询确认；最终完整源文件树一致。未覆盖项不计入通过数量。默认 CI 仍不自动执行三个显式专项。
- 维护者验收范围决策已在 PR 说明追加记录。通过 expected_head_sha Rebase 合并至 main `13ae152b9fa513b03ced61ef11e33c26d34f7496`，远端 main tree 与验收 tree 完全一致，PR 已关闭且 merged=true，原分支已自动删除，远端仅保留 main。[独立 main CI 48968231800](https://github.com/bruceblink/Keylo/actions/runs/48968231800) 已启动，归档时尚未全部完成；不得提前记为通过。未推送 Tag、发布或部署；v2.2.0 Tag 未变。

### 13.8 2026-12-12 R16 OAuth 凭据最小化与统一会话策略（预审）

**唯一下一切片 R16-A：响应模型与外部凭据分离。** 对合并后的精确源码 `13ae152b9fa513b03ced61ef11e33c26d34f7496` 完成只读预审，不读取实际凭据值或生产数据。`src/models/oauth.rs` 中 `UserOAuthAccount` 直接派生 Serialize 并包含上游 access/refresh token；`src/routes/oauth.rs` 的账户列表与账户关联成功响应直接序列化该数据模型。公开 OAuth 登录响应中的 refresh_token 当前来自上游提供商，而 access_token 来自 Keylo 自身签发，两者语义不一致。`src/db/oauth.rs` 仍保存与更新上游 token，且账户查询读出这些字段。上述是实际源码观察，不宣称已完成运行时修复或发生实际泄露。在仓库 web/src、examples 中未找到直接使用旧账户列表/关联凭据字段的消费者；外部调用方兼容性尚未知。

- 第一独立 PR 仅处理对外响应契约：使用显式字段白名单 DTO 返回账户关联元数据，不序列化上游 access_token/refresh_token；评估公开 OAuth 登录 refresh_token 字段的兼容性，优先保留字段形状但以 null 表达暂不提供 Keylo refresh token，绝不将上游 refresh token 当作 Keylo 凭据返回。保留 Keylo access token、现有用户信息、账户标识及正常成功/错误状态码。对有依赖的外部客户端记录行为变更。
- 先使用合成凭据建立 DTO 及真实既有正向登录、账户关联/列表响应回归，再做最小修复；保留原 33 组 Compose、三项显式数据库/浏览器专项、验收脚本自检、四项 CI、严格 Clippy 和 Rustfmt。无需复做本次明确豁免的 R15 专项，不读取生产凭据。对字段是否存在和合法元数据做断言，不打印 token 值。
- 上游凭据存储保留/删除/加密、备份与迁移策略作为 R16-B 独立设计与 PR；统一 Keylo session/refresh TTL、Principal、组织、撤销及创建/关联原子性为后续 R16-C/R18 切片。先核验真实消费者和兼容性，未证明无需持久存储前不批量删除现有凭据；不混入 R17 出站策略、ACL、数据库 schema 或发布版本。R16-A 需独立 main CI 完成后才进入代码提交，保持单一开发 PR；不创建新编号阶段。

#### 13.8.1 2026-12-12 R16-A 外部 OAuth 凭据与响应模型分离（本地验收通过）

- R15 合并后独立 [main CI 48968231800](https://github.com/bruceblink/Keylo/actions/runs/48968231800) 在运行时代码提交 `13ae152b9fa513b03ced61ef11e33c26d34f7496` 上四个 job 均成功：[Run Tests 150612829589](https://github.com/bruceblink/Keylo/actions/runs/48968231800/job/150612829589) 正常 Rust 测试 359 项通过、0 失败，LLVM 行覆盖率 73.98%（24399/32982），故障探针和真实服务浏览器通过；[Production Compose 150612829371](https://github.com/bruceblink/Keylo/actions/runs/48968231800/job/150612829371) 三十三组 OAuth 回归全部通过。纯开发计划 [PR #28](https://github.com/bruceblink/Keylo/pull/28) 已合并为 `67a32a6e16001a5354e997a51ed772d8d7a49562`，tree `c0008c8d4acfe9049bb4f5eecd9c9091e0513062`；相对上述运行时提交仅修改本文件，远端仅 main，未发现其他开放 PR。R16-A 使用此 main 作为独立基线。
- 先扩展原有合法 OAuth 登录和账户关联专项以及合成 HTTPS 提供商的响应：加入 synthetic refresh token，检查登录 refresh_token 必须为 null，关联与列表 data 不含上游凭据字段。旧运行时实测 1 项通过、2 项失败，失败分别为登录返回上游 refresh token、关联返回上游凭据；不输出凭据实际值。真实 Chromium 正向流程仍通过。测试不涉及此前明确豁免的 R15 专项。
- 最小修复：内部 `UserOAuthAccount` 不再派生 Serialize/Deserialize，新增显式白名单 `UserOAuthAccountResponse`，保持九个原有账户元数据字段（包括上游到期元数据），两个账户管理响应仅序列化该 DTO。公开登录仍签发原有 Keylo access token，refresh_token 保留字段形状但固定 null。未实现新的 refresh session；未改数据库凭据持久化、保留期、加密、更新或实际会话签发/撤销。外部依赖被移除字段的调用方需要调整；仓库内 web/src 和 examples 未见直接消费者，仓库外部兼容性未知。
- 最终 Rust 文件树已通过隔离 PostgreSQL 18.3 与实际 Chromium 的统一验收入口，三项均通过，原两个失败转绿；核实验收数据库已删除。补充断言确认合成上游凭据仍持久化，响应缩减不改变存储。普通 lib 测试 192 项通过、0 失败、3 项显式专项 ignored；验收脚本自检 8/8；严格 Clippy 全目标、Rustfmt、Python 编译与差异检查均通过。实际重新构建 production-mode Keylo，以隔离 PostgreSQL 18.3、Redis 8.0.5、生成 ACL/加密配置执行原三十三组 OAuth 回归，全部通过；本地实测不替代完整 Docker 镜像 CI。API 参考更新 R15 已合并状态及 R16-A 候选接口兼容性规则。
- R16-A 代码、原有专项增强及文档进入独立 PR，待该 head 的四项 CI 验收后再合并。R16-B 上游凭据存储/保留策略、R16-C 统一 Keylo session 与 refresh 签发策略均未实现，不提前改变数据库 schema、认证权限、生产 TLS、ACL、依赖、工作流或发布版本。未部署或推送 Tag。

#### 13.8.2 2026-12-12 R16-A 最终 PR 验收与合并

**R16-A 在响应模型与外部凭据分离的约定范围内已验收并合并。** [PR #29](https://github.com/bruceblink/Keylo/pull/29) 验收 head `d3639ddceeeb981e672d239e31a53d78a09b65b0`、base `67a32a6e16001a5354e997a51ed772d8d7a49562`、tree `09edc7854a81824e283a5aeb7c4373d43edef6e6`。[CI 48969585927](https://github.com/bruceblink/Keylo/actions/runs/48969585927) 四个 job 均成功。

- [Run Tests 150617099277](https://github.com/bruceblink/Keylo/actions/runs/48969585927/job/150617099277)：正常 Rust 测试 359 项通过、0 失败，LLVM 行覆盖率 73.89%（24397/33020），严格 Clippy、Rustfmt、故障探针及真实服务浏览器 6 项通过。三项显式数据库/浏览器专项不计入普通 CI 测试通过数量。
- [Production Compose 150617099322](https://github.com/bruceblink/Keylo/actions/runs/48969585927/job/150617099322)：原三十三组 OAuth 回归全部通过；[Security Audit 150617099279](https://github.com/bruceblink/Keylo/actions/runs/48969585927/job/150617099279) 与 [Integration Examples 150617098999](https://github.com/bruceblink/Keylo/actions/runs/48969585927/job/150617098999) 成功。
- 2026-12-12 12:27 UTC 在精确验收文件树上复跑统一专项入口，PostgreSQL 18.3 与 Chromium 三项实际 3/3 通过；验收脚本自检 8/8 通过，Python/Node 语法、Rustfmt、Git 差异检查通过；隔离验收数据库已删除且 catalog 核实无残留，临时依赖链接已移除。最终本地完整文件树与远端 head 一致。
- 使用 expected_head_sha 执行 Rebase 合并，运行时代码 main 为 `f1da09d912f9ef9d2ff8be125fa8aa7f1e095a8f`，tree 与验收 head 完全一致，PR 已关闭且 merged=true，已合并分支自动删除；归档前远端仅有 main。[独立 main CI 48974248381](https://github.com/bruceblink/Keylo/actions/runs/48974248381) 已启动，归档时尚未全部完成；不得将其提前记为通过。未推送 Tag、发布或部署，v2.2.0 Tag 保持不变。
- 已合并行为：账户关联与列表返回明确的账户元数据 DTO，不返回上游 access/refresh token；旧公开 OAuth 登录 refresh_token 固定 null，Keylo 自身 access token、数据库凭据持久化、现有会话签发策略不变。外部客户端字段兼容性未知；R15 维护者明确豁免的补充端到端专项仍为未覆盖项，不扩展结论。

**下一切片 R16-B：上游 OAuth 凭据存储、必要性、保留期限与加密策略。** 先核查独立 main CI 全部通过、唯一主线及开放 PR，再审查仓库中外部凭据实际使用者、兼容性和现有数据处理边界，冻结可验证的最小实现。未确认保留必要性与迁移/备份风险前不批量删除现有记录；R16-C 统一会话与刷新策略、R17 出站策略保持独立。此次只归档验收，不启动 R16-B 实现。

#### 13.8.3 2026-12-13 R16-B1 上游 OAuth 凭据持久化与读取最小化（本地验收通过）

- R16-A 合并后的独立 [main CI 48974248381](https://github.com/bruceblink/Keylo/actions/runs/48974248381) 四项均通过：[Run Tests 150631868643](https://github.com/bruceblink/Keylo/actions/runs/48974248381/job/150631868643) 正常 Rust 测试 359 项通过、0 失败，LLVM 行覆盖率 73.89%（24399/33020）；[Production Compose 150631868668](https://github.com/bruceblink/Keylo/actions/runs/48974248381/job/150631868668) 原三十三组 OAuth 回归通过。归档 PR #30 已合并为 main `63abe67f0a1d9e8793b153b99d84a89416ea5cb7`，tree `dc7aa4dcb31479322838bd96d313e83d7e8dd6ba`，相对于运行时代码提交仅修改本开发计划。远端仅有 main，未发现开放 PR 或活跃 Sprite exec。R16-B1 以该精确 main 为基线。
- 源码使用审查：`src/routes/oauth.rs` 的公开登录和账户关联只需当前上游 access token 调用 userinfo；仓库内未发现后续业务消费者需要持久化的上游 access/refresh token。`src/db/oauth.rs` 原先插入、更新并读取两类凭据；已有 `get_oauth_account_with_provider` 在仓库内无调用者。初始 schema 中这两列及 token_expires_at 均允许 NULL。仅核对源码及合成隔离记录，未读取生产数据库、实际凭据或备份。不把仓库内无调用者外推为所有外部集成均无依赖。
- 最小实现：新账户关联仅写账户身份、关联与登录时间，三列上游凭据及到期信息使用原 schema 的 NULL 默认行为；重复登录通过 `record_oauth_account_login` 仅更新 last_login_at。内部账户模型及相应查询投影不再读取已保存的上游 access/refresh token；上游响应模型不再接收 refresh_token 字段，当前 access token 完成 userinfo 后释放，不承诺内存安全擦除。既有公开响应 DTO 形状保持不变，token_expires_at 对新账户为 null，对历史账户仍为原留存凭据的历史到期元数据，不表示当前 Keylo 会话或可用上游凭据。Keylo 自身 access token 签发及 refresh_token=null 的契约保持不变。内部 Rust 数据访问 API 签名/模型有变化，外部 Rust 调用方需核对兼容性。
- 先扩展三个已有显式专项，通过 PostgreSQL 布尔断言检查新账户不保存三列数据，旧运行时代码实际三项均因持久化凭据而失败。最终实现经统一专项入口实测 3/3 通过：公开首次登录、独立账户关联、真实 Chromium HTTPS 公开登录；在公开登录专项内以独立第二个 HTTPS fixture 复验同一合成账户重复登录，确认历史合成凭据和到期值未被修改、last_login_at 前进、账户数量仍为一。所有断言不输出凭据，独立验收数据库已清理，catalog 确认无残留。
- 普通 Rust lib 测试 192 项通过、0 失败、3 项显式专项 ignored；验收入口自检 8/8；严格 Clippy 全目标、Rustfmt、Python 语法及 Git 差异检查通过。重新构建实际 production-mode Keylo，与独立 PostgreSQL 18.3、Redis 8.0.5、生成的 ACL 和加密配置执行同一 Compose OAuth 验收函数，原三十三组全部通过。本地实测不替代完整 Docker 镜像 CI。
- R16-B1 仅停止新增留存及正常读取；现有数据库 schema、历史行和备份未执行清理、迁移、撤销或加密，provider client secret 仍为独立必需的上游交换配置，不混同于用户上游 token。本次不声称历史凭据已消除，也不声称已完成凭据加密。升级后不得把旧版二进制回滚理解为继续满足停止留存策略。下一步 R16-B2 应明确历史数据盘点（仅聚合计数，不读取值）、外部消费者核实、上游撤销、备份恢复与保留期限、迁移及回滚验收，再确定是否清理历史 token；对必须保留的 provider secret 独立设计密钥管理、加密及轮换。不得直接批量清理真实记录。本次候选 PR 待四项 CI 通过后合并；R16-C 会话策略、R17 出站策略未启动，不改生产 ACL、TLS、依赖、CI、发布版本或 Tag。

#### 13.8.4 2026-12-13 R16-B1 PR 验收、合并及下一切片入口

- [PR #31](https://github.com/bruceblink/Keylo/pull/31) 验收 head `2731a8014d83fa8a333ea4ce863b8caab736bf3c`，base `63abe67f0a1d9e8793b153b99d84a89416ea5cb7`，tree `6e10a53fbe2c2f3210b6b6d7c7ca593cb01344f3`；[CI 49044300603](https://github.com/bruceblink/Keylo/actions/runs/49044300603) 四个 job 及必要步骤均成功。[Run Tests](https://github.com/bruceblink/Keylo/actions/runs/49044300603/job/150857825140) 日志确认 359 项常规 Rust 测试通过、0 失败，LLVM 行覆盖率 73.80%（24399/33060），受控 Chromium 7 项、真实服务 Chromium 6 项通过；[Production Compose](https://github.com/bruceblink/Keylo/actions/runs/49044300603/job/150857825343) 原三十三组 OAuth 回归通过。默认 CI 的三项显式 OAuth 专项与既有专用故障探针 ignored 不计入常规测试数量。
- 本轮在独立 Sprite 临时目录克隆并核实精确 head/tree、Git 差异检查和调用点；本轮 Sprite 没有 PostgreSQL、NSS certutil 等专项前提，三项显式专项以第 13.8.3 节的原有真实测试记录为依据，不宣称本轮再次运行。无未解决审查线程。已写入 [PR 审计说明](https://github.com/bruceblink/Keylo/pull/31#issuecomment-7663874950)。
- 以 expected head SHA 执行 Rebase 合并，远端 main 为 `8f6750b84d13c672be8fd23ea906ec63be1c8a2f`，tree 与 PR 验收 tree 完全一致，原分支已自动删除。[独立 main CI 49052892348](https://github.com/bruceblink/Keylo/actions/runs/49052892348) 已启动，记录时仍未完成。发布治理 PR #32 重新基于该 main，旧 PR CI 不能替代新 head 的验收；不推送 Tag、不发布或部署。

**下一切片 R16-B2：历史上游凭据盘点与保留策略（只读预审，未实现）。** 在新独立 main CI 和发布治理 PR 完成后进入独立业务 PR。

- 已核对实际 schema：`migrations/20260405120000_create_schema.sql` 中 `user_oauth_accounts.access_token`、`refresh_token` 为可空 TEXT，`token_expires_at` 为可空 TIMESTAMP；唯一约束为 provider_id/provider_user_id，账户与用户、provider 外键级联删除。后续索引迁移不改变这些列；R16-B1 正常登录、关联与读取路径不再保留或加载两类 token。
- 拟采用独立离线、只读聚合盘点，不增加在线 API，不查询实际 token、用户名、邮箱、账户标识或 provider secret，不连接生产库。定义单一快照中的总行数、含任一历史 token 的行数、access-only/refresh-only/both/none 四个互斥计数、非空历史 expiry 及其与凭据存在性的交叉计数；空字符串应作为非 NULL 留存单独识别，不能当作不存在；不得用 expiry 推断 refresh token 可用性。先在合成数据中验证计数互斥、覆盖、空表、NULL、空字符串及错误退出，无真实数据输出。
- 后续独立决策：外部消费者与 provider 撤销能力核实、备份与日志留存边界、恢复演练、清理的不可逆影响、旧运行时回滚重新写入风险。只有完成明确风险评估后才能另开清理/迁移切片；不得把只读盘点等同历史数据已删除，也不得自动撤销真实上游授权。provider client secret 加密及密钥轮换独立设计，不混入 R16-B2；R16-C 和 R17 仍待后续。

#### 13.8.5 2026-12-13 R16-B1 独立 CI 与发布治理合并

- [R16-B1 main CI 49052892348](https://github.com/bruceblink/Keylo/actions/runs/49052892348) 四项及必要步骤全部通过。发布治理 [PR #32](https://github.com/bruceblink/Keylo/pull/32) 的验收 head `12eb86dcb20f281e8dd822f38f3caf03fae7738a` 在 [CI 49053060178](https://github.com/bruceblink/Keylo/actions/runs/49053060178) 四项通过，359 常规 Rust 测试、73.80% LLVM 行覆盖率、33 组 OAuth、5 项 Release 门禁测试通过。以 expected head Rebase 至 `fa0c966a47fa05a9401e1950999aec188224a5d9`，tree `ddf749a4b178369d00dd62894173b7d68a3d0265` 与验收一致，原分支删除。[独立发布治理 main CI 49055587810](https://github.com/bruceblink/Keylo/actions/runs/49055587810) 已启动，必须核对成功后才能合并新业务 PR。未发布新版本。

#### 13.8.6 R16-B2 只读盘点候选实现（本地验收通过，远端 CI 待验证）

- **历史记录，当前已移除：** R16-B2 曾实现 `scripts/oauth_credential_inventory.py` 及配套 PostgreSQL 盘点/处置演练。Keylo 3.0 fresh install 不执行历史凭据盘点，不将其作为 K0/K1 核心验收；相关 Python 入口和 CI 调用已移除。
- 上一轮 PGlite 0.6.3 合成原型 6/6 为 SQL 语义证据，不替代原生 PostgreSQL。新增独立 Python 单元测试、真实 PostgreSQL 合成数据库/角色测试，并接入原 Run Tests job（复用既有服务）。详见 [历史 OAuth 上游凭据盘点](../operations/OAUTH_CREDENTIAL_INVENTORY.md)。在精确代码提交 `cc6cc79a04b9e74d9da01425430ea9c755986a89` 上，隔离 Sprite 实际通过 7/7 Python 单元测试、Python 语法和 Actionlint。使用临时分发包 `@embedded-postgres/linux-x64@17.12.0-beta.19` 的 PostgreSQL 17.12 原生服务与 `pgserver==0.1.4` 提供的 psql 16.2 客户端，补齐包内 ICU/libpq SONAME 链接（仅临时目录，不修改系统库）后，6/6 原生 PostgreSQL 组全部通过：空表、精确混合计数与复测、特权角色与列写权限拒绝、RLS 失败关闭、缺少列读取权限及原值保留、缺少列和表。catalog 确认临时数据库与角色均为零；隔离服务停止，临时目录移除。前两次启动失败仅为临时包缺少 SONAME 链接，不计入通过。本地原生测试不是 Docker CI，远端 PR 与独立 main CI 仍需核验。此记录只追加文档，未修改上述验收代码。
- 历史凭据清理/迁移、真实上游撤销、provider secret 加密和保留期限尚未决策。R16-C 与 R17 不提前启动。不改版本或 Tag。

#### 13.8.7 2026-12-13 R16-B2 PR 验收与合并

本节为历史记录。R16-B2 的 Python 盘点与处置测试入口已移除，当前 K0/K1 不执行该历史候选。

- Release 治理 [main CI 49055587810](https://github.com/bruceblink/Keylo/actions/runs/49055587810) 已全部通过。[PR #33](https://github.com/bruceblink/Keylo/pull/33) 精确验收 head `7d3cc262cd03427ba30155336ef708048dbfbaed`，tree `a0fb58aa060890cbcda144f172d4a729338b5739`，[CI 49056281242](https://github.com/bruceblink/Keylo/actions/runs/49056281242) 四项及必要步骤全部成功；[Run Tests](https://github.com/bruceblink/Keylo/actions/runs/49056281242/job/150897021010) 实际执行 7 项盘点单元测试与 6 组原生 PostgreSQL 专项并成功，359 项常规 Rust 测试通过、0 失败、LLVM 行覆盖率 73.80%（24397/33060），真实服务浏览器 6 项通过。无未解决审查线程。
- Rebase 合并至 `6f2f1c8d50af19cb1b6560aac944b4ffecc3f35a`，远端 main tree 与验收 tree 完全一致，原开发分支已删除。[独立 main CI 49062281513](https://github.com/bruceblink/Keylo/actions/runs/49062281513) 已启动，需核实成功才能合并后续候选。未推送 Tag、未发布或部署。

#### 13.8.8 历史凭据处置决策与合成恢复演练（本地验收通过，远端 CI 待验证）

本节为历史记录。历史处置演练的 Python 入口已移除；3.0 fresh install 不执行历史数据盘点、处置或恢复演练。

- 当前仅执行风险收敛：复核真实 SQL 迁移及数据边界，新增测试专用原生 PostgreSQL 演练，使用随机命名数据库与合成记录；真实业务数据库不连接，历史值不读取，不新增生产迁移或可直接清理真实记录的工具。
- 测试覆盖：完整当前 SQL migration 文件链（非 SQLx migration ledger）、显式回滚及注入失败、逻辑置空三列、关联及其他认证表指纹不变、重复处置幂等、原生 pg_dump/pg_restore 恢复原数据至独立库，以及模拟旧版再次留存风险。必须使用实际数据库与备份工具执行并检查所有资源清理；无依赖时失败，不以原型替代。复用现有 PostgreSQL CI 服务，不新增常驻服务。
- 详细决策前提、保留政策、外部消费者、上游撤销、备份/WAL/日志、回滚限制见 [历史 OAuth 上游凭据盘点](../operations/OAUTH_CREDENTIAL_INVENTORY.md)。当前无生产盘点、外部消费者确认、真实上游撤销、保留期限审批或真实数据恢复证据；不能启动生产清理或宣称历史数据处置完成。R16-C 与 R17 仍按计划后续推进。不改版本、Tag 或发布策略。

- 2026-12-13 在精确候选提交 `dbfe23ff984f6c1bc922804abe166cb69d60e873`、tree `69ef670dc6bb549b3a99d9af7f22e00be355307a` 上完成隔离 Sprite 原生验证：PostgreSQL server 17.12，psql/pg_dump/pg_restore 均为 17.12。服务使用临时 `@embedded-postgres/linux-x64@17.12.0-beta.19` 二进制分发包，客户端从 PostgreSQL APT 仓库 trixie-pgdg 的 Packages 元数据取得 postgresql-client-17 与 libpq5，下载文件 SHA-256 与元数据匹配；此处未独立验证 APT 元数据的签名，不把本地工具获取等同正式供应链验收。所有二进制、动态库链接、数据库、凭据、合成备份均位于临时目录，不安装系统软件或接触生产数据。实际执行完整 45 个 SQL 迁移文件，原盘点 7/7 单元测试、6/6 原生 PostgreSQL 专项、新增处置与备份恢复 6/6 组全部通过，Python 编译、Actionlint 与 Git diff 检查通过；catalog 确认临时数据库和角色零残留，临时服务及目录已清理。明确验证事务失败后恢复、置空仅影响三列、关联及相关认证表指纹不变、重复执行零更新、pg_dump/pg_restore 在独立数据库恢复原合成数据、模拟旧版本写入后盘点重新发现留存。此证据仅针对合成数据与 raw SQL 迁移链，不是 SQLx 账本、真实业务备份恢复、上游撤销、实际旧二进制回滚或生产处置验收。远端 CI 与独立 main CI 仍需核验。

#### 13.8.9 2026-12-13 合成处置演练验收及 v3.0.0-rc.1 发布冻结

- R16-B2 独立 [main CI 49062281513](https://github.com/bruceblink/Keylo/actions/runs/49062281513) 已完成四项检查。[PR #34](https://github.com/bruceblink/Keylo/pull/34) 精确验收 head `8cb0e84e854c8872abdb4aab8a2a13c3408bb6b0`、tree `3c21722a173c6ed87f67a57f81372bccd176df22`，[CI 49062570695](https://github.com/bruceblink/Keylo/actions/runs/49062570695) 四项及必要步骤均通过。Run Tests 实际通过 7/7 单元测试、6/6 原生盘点组、6/6 合成处置及备份恢复组、359 项常规 Rust 测试，LLVM 行覆盖率 73.80%（24397/33060）；合成库执行 45 个 SQL 文件，真实服务浏览器 6 项通过。已 Rebase 合并至 `e424e3a3d27f122dea471dc5ab4b76f3b1cdb054`，合并 tree 与验收一致。其独立 [main CI 49063887435](https://github.com/bruceblink/Keylo/actions/runs/49063887435) 在版本准备时尚待核验。
- 发布范围以该合并提交冻结；相对 v2.2.0 共 26 个提交、33 个文件，无迁移文件变化。OAuth 授权事务及响应字段存在不兼容变化，采用 SemVer 主版本递增，先准备 `v3.0.0-rc.1`，不提前准备稳定 v3.0.0。同步 Cargo.toml、Cargo.lock、README、CHANGELOG、开发计划、部署及专用升级说明；私有 web 子包具有独立版本，不更改。此 PR 仅版本与文档准备，不修改业务代码、依赖版本、CI 或 Release 门禁。
- 版本准备 PR 必须等上述独立 main CI 成功，并通过自己的全部 CI 才能 Rebase 合并；合并后必须核验精确版本准备 main SHA 的独立 CI，随后执行 release_gate.py --pre-tag 才允许创建附注 Tag。预发布不覆盖 latest 或稳定 major.minor。GHCR digest、生产 Compose、签名、SBOM/provenance、GitHub Release 仍待实际发布验证。
- Provider 加密原型不属于候选交付；真实历史凭据清理、保留审批、R16-C、R17 同样不纳入冻结范围。在候选版本发布验收前不并行扩展业务切片。后续稳定版本需新的版本准备及验收，明确已知兼容性和未覆盖项。升级/回退按 [专用升级说明](../operations/UPGRADE_3_0_0_RC_1.md)，不对真实数据或生产环境执行操作。

#### 13.8.10 RC1 发布边界与下一切片：传统 OAuth Provider 元数据分离（候选）

- 精确 RC1 版本准备 main ddb1540b74cb62c9069bd904fda5edda5af76f5c 的 [独立 CI 49065114120](https://github.com/bruceblink/Keylo/actions/runs/49065114120) 已全部通过。用户要求继续开发；远端 RC1 Tag/Release 尚未核实，不移动发布基线。下一切片只在独立候选分支开发，直到发布证据及精确候选 CI 完成才考虑合并；不创建或覆盖 Tag、不改稳定版本。
- OAuthProvider 改为 11 字段无凭据模型，普通列表、详情、授权签发、关联查询、创建和更新 RETURNING 不读取 client_secret。单独的 crate-private 非序列化凭据模型只供验证了事务和合法回调结果的授权码交换使用；查询以 provider id + updated_at + active 为条件，配置变化或禁用时拒绝。只约束数据库读取时的版本，不承诺与远端 HTTP 交换的分布式原子性。原公开 HTTP 响应及事务语义保持，Rust 数据模型变动需注明兼容性。
- 管理请求 Debug 与交换凭据 Debug 固定脱敏；Provider CRUD 对外错误不回显数据库细节、URL 或凭据。保留重复名称等原状态码。存储仍为明文，不能称为已完成加密；后续独立密钥环、认证加密、迁移及轮换；OIDC upstream 另行处理。
- 专项候选验收：模型 Debug、真实 API 元数据、创建/更新与无凭据响应、原生 PostgreSQL 版本绑定/轮换/禁用/删除显式测试，既有 OAuth TLS、授权状态、生产 Compose 和全部 CI。无 schema、版本号或依赖改动。实际测试与 CI 结果另行记录，暂不宣称已验收。

#### 13.8.11 独立 Provider 密钥环与认证加密原语（叠加候选）

- PR #36 的精确候选 head ff1b703a1d5d3d3096697ea23fb990e2b7cd93c0、tree c3e6bf78be236f41a04052af6ad968f7381c852c 已通过 [PR CI 49069263393](https://github.com/bruceblink/Keylo/actions/runs/49069263393) 四项作业及显式 PostgreSQL 门禁；360 项常规 Rust 测试、73.77% LLVM 行覆盖率、33 组 OAuth 回归。未合并：RC1 Tag/Release 尚未查询到，保留已验收发布基线。
- 以该候选 head 为父提交，独立实现 src/provider_credentials.rs：严格版本 1 JSON 密钥环、明确活动/历史密钥、AES-256-GCM、12 字节 OS 随机 nonce、规范 Base64URL 信封、四字段长度前缀 AAD 绑定域/不可变 ID/格式/key_id、严格拒绝认证失败与明文回退。配置、密钥、诊断和信封边界见 [Provider 凭据密钥环与认证加密契约](../operations/PROVIDER_CREDENTIAL_KEYRING.md)。
- 此叠加候选只提供原语，不改变运行时、数据库、配置入口、版本或部署。使用现有锁定依赖，不接入任何真实密钥；独立 Python AESGCM 固定向量和九项 Rust 专项通过，严格 Clippy 与 Rustfmt 通过。待 PR #36 合并且独立 main CI 通过后，必须将该切片以独立提交重新基于已验收主线并重新取得 CI，不能把叠加分支结果当作正式 main 验收。
- 下一项独立工作为安全密钥文件加载、权限与启动策略；随后分别实现传统 OAuth 持久化、历史迁移和轮换验收、OIDC upstream 集成。尚不承诺内存零化、生产密钥管理、历史密文迁移、实际数据保护或生产可用性。

#### 13.8.12 Provider 安全密钥文件加载与启动快照（叠加候选）

- 以独立密钥环候选 d14fcd200d0babc1b884a9a90709a3830d66852f 为父提交；PR #36 已通过四项远端 CI，RC1 Tag 与 Release 尚未查询到，不移动冻结 main。
- 新增 Unix 描述符相对安全读取、逐级目录所有权/权限验证、符号链接和硬链接拒绝、普通文件与 0400/0600 模式检查、8192 字节有界读取、可检测的读取期间变化拒绝和固定脱敏错误。新增显式可选 PROVIDER_CREDENTIAL_KEYRING_FILE；正常入口先验证文件再初始化服务，Config 共享快照，不热加载。缺失变量保持原行为，配置无效失败关闭，非 Unix 已配置时拒绝。
- 新增直接 libc 依赖，复用已有锁定版本 0.2.191，无依赖版本升级。生产密钥、文件挂载和恢复策略未实测，不改变数据库存储、Compose、版本或发布。验收包括原生文件测试、进程启动回归及库测试；该叠加候选仍须在前置切片合并并独立 main CI 通过后重新基于正式主线验收。

#### 13.8.13 传统 OAuth Provider 加密持久化（叠加候选）

- 以安全密钥文件候选 6710d9a93161616679270b5f0f25f65c9de9e7ba 为父提交。PR #36 的独立远端 CI 已通过，冻结 RC1 main ddb1540b74cb62c9069bd904fda5edda5af76f5c 的 Tag/Release 仍待核验。
- 新增迁移 20261213160000_add_oauth_provider_credential_storage.sql：历史 client_secret 字段重命名、值及 updated_at 保留，显式 plaintext-v0/aes-256-gcm-v1 格式；策略行在首次成功密文写入事务内单向启用，数据库触发器以实际行锁防止竞争明文写入，拒绝密文降级、ID 修改、策略重置及删除。旧 schema SQL 不兼容，禁止混合版本部署。真实历史数据不修改。
- 正常创建/显式替换按密钥环加密，元数据不变更凭据；交换按持久化格式认证解密并绑定当前 Provider ID/updated_at/active。错误或缺失密钥、损坏密文拒绝；兼容期明确标记的历史明文可读。加密启用后缺失密钥环拒绝数据库支持的启动及写入。配置存在不等于全库密钥正确性验证。详见 [存储与升级契约](../operations/OAUTH_PROVIDER_CREDENTIAL_STORAGE.md)。
- 实际 PostgreSQL 17.12/SQLx 45→46 迁移、策略回滚、并发锁等待与明文拒绝、真实管理 API、新密文、历史关联保持、损坏/错误密钥、旧字段拒绝通过。原生盘点 6/6、合成逻辑处置及真实 pg_dump/pg_restore 6/6、兼容元数据专项、真实 HTTPS 登录/关联/Chromium 三项显式专项通过；测试数据库清理后 catalog 无残留。新增 CI 使用明确命名专项与独立随机库，不借用旧验收。实际生产、旧二进制执行、密文备份跨恢复/轮换及真实历史迁移不在本轮范围。
- 当前候选增加一个 SQL 迁移，无依赖版本升级、无正式发布版本变更。先完成 PR #36 及独立 main CI，再依次重新基于已验收主线提交前置密钥环、文件加载与本切片，分别验收；不得叠加结果冒充主线 CI。

#### 13.8.14 传统 OAuth Provider 历史凭据事务迁移（叠加候选）

- 以加密持久化候选 8b9c49b8f3d77ac35dbd1fc5de0094ac6508941d 为父提交。RC1 main ddb1540b74cb62c9069bd904fda5edda5af76f5c 仍冻结；PR #36 已通过远端四项 CI，Tag/Release 仍待核验。
- 新增独立 oauth-provider-credentials check/apply 维护入口与迁移事务核心。显式目标、严格数据库连接与受保护文件、准确 SQLx 成功账本、只读重复读检查、写入聚合预期与离线备份确认、NOWAIT 表锁、全部旧值及已有密文预验证、逐条认证解密核验、单事务全量转换与回滚、版本推进、策略单向启用、幂等重复执行。不存在自动迁移、隐式配置发现、历史 token 清理或真实生产操作。
- PostgreSQL 17.12 实际二进制维护专项 2/2：混合记录成功、第二条异常且第一条写入已发生后的全量回滚、锁冲突、旧账本/目标/计数不匹配、错误密钥/损坏密文/超长值、禁用及空值、已有密文字节及账号关联保持、重复执行与独立空库启用策略通过。前置加密存储、元数据、真实 HTTPS 登录/关联/Chromium 5 项显式专项，盘点 6/6，合成处置及原生备份恢复 6/6 通过；临时数据库 catalog 零残留。
- 新增精确命名 CI 门禁，复用专用随机数据库执行器；维护连接限制、失败语义、容量和未验收范围见 [历史凭据事务迁移](../operations/OAUTH_PROVIDER_CREDENTIAL_MIGRATION.md)。不新增 SQL 迁移、不升级依赖、不修改正式发布版本；仍须按顺序合并各前置切片并完成独立 main CI，随后本切片独立 PR CI。下一阶段为密钥轮换、加密备份恢复及真实部署边界；本轮未证明真实生产可迁移或旧密钥可退役。

#### 13.8.15 2026-12-13 解除发布冻结与已有候选收敛

- 维护者明确批准解除 RC1 发布冻结并继续收敛合并验收。原发布准备提交 `ddb1540b74cb62c9069bd904fda5edda5af76f5c` 的独立 CI 49065114120 已通过，但 Tag 与 Release 查询均为 404；不创建或移动 Tag，不发布镜像。撤回原未发布的带日期版本标题，将内容保留于 Unreleased，以现有 `validate_version` 拒绝未重新准备的开发快照。包版本暂保持 `3.0.0-rc.1`；下一版本号和冻结范围另行评估，不改已发布历史。
- [PR #36](https://github.com/bruceblink/Keylo/pull/36) 精确 head `ff1b703a1d5d3d3096697ea23fb990e2b7cd93c0`、tree `c3e6bf78be236f41a04052af6ad968f7381c852c`，[PR CI 49069263393](https://github.com/bruceblink/Keylo/actions/runs/49069263393) 四项及必要步骤成功，360 项常规 Rust 测试、73.77% LLVM 行覆盖率、33 组 OAuth 生产回归及显式 Provider 原生门禁成功，无未解决审查线程。已 Rebase 合并为 `2c13828a3de5bdabbf5eacd0f5b2053380f2131d`，tree 完全一致，原分支已删除。独立 [main CI 49089128111](https://github.com/bruceblink/Keylo/actions/runs/49089128111) 待验收。
- 复用密钥环候选分支，以合并后的 main 为父提交，保留已验证的 Rust 实现和测试文件，单独同步本次发布状态。其余候选按密钥环、文件加载、加密持久化、历史迁移顺序逐一重建基于已验收 main 的独立 PR；前一个 main CI 成功且本 PR 四项 CI 成功才合并。合并后核验精确 tree、独立 main CI 并清理已合并分支。不得使用叠加分支通过代替独立验收，不增添新功能切片。

#### 13.8.16 2026-12-13 独立密钥环合并及安全文件候选收敛

- PR #36 的独立 [main CI 49089128111](https://github.com/bruceblink/Keylo/actions/runs/49089128111) 四项作业与全部步骤均通过。PR #37 精确 head `11ac52d917a329aafc9c75d02a68d42f8a5fa8a5`、tree `9d264d42f465af059fea9fa65141803ec7e717a3`，[PR CI 49089478770](https://github.com/bruceblink/Keylo/actions/runs/49089478770) 四项及全部步骤通过；369 项常规 Rust 测试零失败（含 9 项加密专项）、LLVM 行覆盖率 73.99%（24923/33684）、Provider 原生门禁、33 组生产 OAuth 回归、原生盘点和合成备份恢复各 6/6、真实服务浏览器 6/6；Markdown 链接及 Release 门禁单元测试通过。无未解决审查线程。Rebase 合并至 `d63c05a20020ffdd5c44a414968f34bf64cf6d0c`，精确 tree 一致，原分支已删除。独立 [main CI 49090986894](https://github.com/bruceblink/Keylo/actions/runs/49090986894) 待验收。
- 复用安全密钥文件候选 `6710d9a93161616679270b5f0f25f65c9de9e7ba`，以已合并密钥环 main 为父提交，保留原源代码、测试、环境示例及 Cargo 文件字节；只协调文档。原候选 Linux 本地验收为 208 项常规库测试、6 项文件安全专项（包含于库测试）、2 项真实进程启动专项及严格 Clippy。当前 PR 及合并后独立 main CI 须重新取得，不将历史测试替代当前验收。新增直接 Unix 依赖 libc 0.2.191 已在 Cargo.lock 中存在，不升级依赖版本。可选文件配置不启用数据库加密；不修改生产或数据库。
- 原 RC1 解除冻结已进入 main，保留 Unreleased，不恢复未发布版本标题或旧发布命令。继续顺序收敛剩余两个候选，不新增功能分支。后续加密持久化、历史迁移在各自前置独立 main CI 及本 PR CI 通过后合并。

#### 13.8.17 2026-12-13 安全密钥文件合并及加密持久化收敛

- PR #37 独立 [main CI 49090986894](https://github.com/bruceblink/Keylo/actions/runs/49090986894) 四项作业及全部步骤成功。PR #38 精确 head `36ebc9ec12300642254f5ddc805c9693aec10d64`、tree `2f2776a5cf7228fa1ecbab557275f24261d4ab46`，[PR CI 49091308706](https://github.com/bruceblink/Keylo/actions/runs/49091308706) 四项及全部步骤成功；377 项常规 Rust 测试零失败（包括 6 项文件及 2 项启动专项），LLVM 行覆盖率 74.17%（25211/33990），原生 Provider 门禁、盘点和合成恢复各 6/6、真实服务浏览器 6/6、生产 Compose 33 组 OAuth 回归、Markdown 链接及 Release 门禁通过。另在精确 head 上重跑四项显式数据库/浏览器测试，全部通过。无未解决审查线程。已 Rebase 合并至 `8924eb8423e6d2dfee951aad46da5dec2b2ae223`，精确 tree 一致，原分支已删除。独立 [main CI 49092936093](https://github.com/bruceblink/Keylo/actions/runs/49092936093) 待验收。
- 本次复用加密持久化候选 `8b9c49b8f3d77ac35dbd1fc5de0094ac6508941d`，以 PR #38 合并后的 main 为父提交，保留原源码、CI、测试、配置、SQL 迁移，协调 Unreleased、API 和运维文档，撤回 RC1 状态保持不变。原叠加候选真实 PostgreSQL 17.12 已通过 45→46 迁移、并发锁等待、策略防降级与回滚、真实 API、加密交换/浏览器及原生盘点/合成备份恢复；不得代替当前 PR 与独立 main CI。保持历史明文及真实生产数据不变。新增 SQL 迁移导致旧 schema 不兼容，禁止混合部署；尚未完成历史全量迁移、生产恢复、轮换、OIDC upstream，不创建 Tag 或 Release。
- 前置独立 main CI 成功、当前精确 PR CI 四项成功、审查清理及 tree 一致后才能 Rebase 合并；合并后独立 main CI 再验收，继续唯一剩余历史迁移切片。停止扩展功能，复用既有分支。

#### 13.8.18 2026-12-13 加密持久化合并及最后一个历史凭据迁移候选收敛

- PR #38 独立 [main CI 49092936093](https://github.com/bruceblink/Keylo/actions/runs/49092936093) 四项作业及全部步骤成功。PR #39 精确 head `e2da9065cb7c9dfd27190f1bf5f09ff3c6c81073`、tree `22c52d7caf622bee36c029c9bcb68de7a94760b3`，[PR CI 49093343564](https://github.com/bruceblink/Keylo/actions/runs/49093343564) 四项及全部步骤成功；377 项常规 Rust 测试零失败，LLVM 行覆盖率 73.31%（25251/34446），原生 Provider 元数据和加密存储显式门禁各 1/1，原生盘点和合成备份恢复各 6/6，真实服务浏览器 6/6，生产 Compose 33 组 OAuth 回归、Markdown 链接及 Release 门禁通过。另在精确 head 上重跑五项数据库/浏览器显式专项及原生备份恢复，全部成功。无未解决审查线程。已 Rebase 合并至 `e9da867c894dc4578512c1b9846c9c7d781049c0`，精确 tree 一致，原分支已删除。独立 [main CI 49094525661](https://github.com/bruceblink/Keylo/actions/runs/49094525661) 待验收。
- 复用唯一剩余候选 `c9fadf70225098027541e8538e597774d491636b`，以 PR #39 合并后的 main 为父提交。保留原源码、CI、测试和配置，协调 Unreleased 与运维/API 文档。历史 Provider 明文迁移仅通过显式维护命令执行，不在服务启动或 SQLx schema 迁移自动执行；不新增 SQL 文件，仍为 46 个。原候选 PostgreSQL 17.12 实际维护专项 2/2、已存在五项显式数据库/浏览器专项和原生盘点/合成备份恢复均通过，不能代替当前 PR 及独立 main CI。
- 前置独立 main CI 与当前精确 PR CI 全部成功（必须包含历史迁移显式专项）、审查清理及 tree 一致后才 Rebase 合并。合并后独立 main CI、清理最后一个候选分支，再确认五切片收敛完成。此时仍不等同生产升级、真实历史数据处置、密钥轮换或正式发布。保留撤回的 RC1 版本门禁，不创建 Tag/Release，不新增功能分支。

#### 13.8.19 2026-12-13 五切片收敛完成与传统 OAuth Provider 事务轮换

- PR #39 独立 [main CI 49094525661](https://github.com/bruceblink/Keylo/actions/runs/49094525661) 已全部通过。[PR #40](https://github.com/bruceblink/Keylo/pull/40) 精确 head acf091564259861f70810dac2e3ddf002db7b5f4、tree fdd3a9aaba066c14729f65d2238afee94548e8c7，PR CI 49094752628 四项及全部步骤通过；380 项常规 Rust 测试、历史迁移 2/2、加密存储及元数据各 1/1、原生盘点及合成恢复各 6/6、33 组生产 Compose OAuth 回归、真实服务浏览器 6/6。Rebase 合并至 5f82af62c2e33d6273b8a8c29f8287f63c867950，tree 一致，最后开发分支已删除。独立 [main CI 49097113868](https://github.com/bruceblink/Keylo/actions/runs/49097113868) 四项及全部步骤通过，380 项常规 Rust 测试零失败、LLVM 行覆盖率 72.72%（25386/34908，独立专项之前统计），历史迁移 2/2、加密存储、盘点/合成恢复及真实服务浏览器回归通过；核对远端只有 main，无开放 PR。五切片完整验收结束。
- 在该已验收 main 开发唯一事务轮换切片。复用既有维护连接、SQLx 账本、容量、只读事务及 NOWAIT 锁、事务回滚和不确定提交处理。认证密文后才使用 key_id；仅处理已迁移且策略启用的数据库。显式活动 key_id、活动/保留记录数及离线备份确认；仅重加密非活动密钥记录，推进版本、验证每条新密文和最终全量状态，保留原业务关联及已活动记录，幂等零转换。不改变 schema、依赖或发布版本，不生成或删除密钥，不自动执行。
- PostgreSQL 17.12 隔离实际维护命令轮换专项 1/1，前置迁移专项 2/2、其他数据库/浏览器显式专项 5/5、原生盘点 6/6 通过。中途故障确认第一条 UPDATE 已执行再完整回滚，错误/缺失旧密钥、跨 Provider 密文、锁冲突、预期不匹配拒绝，新密钥独立解密及旧活动密文保持。CI 复用原明确命名、随机库执行器，详见 [事务轮换](../operations/OAUTH_PROVIDER_CREDENTIAL_ROTATION.md)。
- 密文跨轮换备份恢复尚未完成，旧密钥退役和生产部署不授权；此前合成处置恢复不替代密文恢复。先完成本切片独立 PR 和 main CI，再建立独立备份恢复专项；不增加并行候选，不恢复 RC1 发布资格。

#### 13.8.20 2026-12-13 CI 收敛、事务轮换合并与密文恢复专项候选

- CI 范围优化 PR #42、Job 调度优化 PR #43 已分别通过完整 PR CI 并 Rebase 合并；PR #43 独立 [main CI 49113316546](https://github.com/bruceblink/Keylo/actions/runs/49113316546) 四项全部通过。保留 main push 的四项完整门禁与独立 Release 工作流。
- PR #41 重新基于 e3ed2c7d9568cf9712a76bf197913d9bbae4b3ff 解决 CI/README 冲突，保留其余 13 个文件原 Blob。[PR CI 49113388056](https://github.com/bruceblink/Keylo/actions/runs/49113388056) 四项及事务轮换专项通过；PR 中 Codecov 上传按既定规则跳过。Rebase 合并至 e08418b3d008ddff2a4f884b6f44c89f1abbd6ae，tree cc2b2e10cbc9def9f934b73dae155f5599abf88e 一致，原分支已清理；独立 [main CI 49114958395](https://github.com/bruceblink/Keylo/actions/runs/49114958395) 四项作业及全部步骤通过。
- 在独立研发工作树准备唯一后续候选：密文跨轮换 PostgreSQL 逻辑备份恢复。复用显式维护 CLI、合成记录、认证解密、随机数据库生命周期，新增轮换前后两个空恢复目标及清理回归。验证旧备份旧密钥依赖、新备份新密钥独立认证、缺失/错误密钥拒绝、目标库重加密幂等及源库不变。Rustfmt、锁定依赖编译、专项严格 Clippy、Python 执行器 15 项单元测试通过；本地 PostgreSQL 18.3 实际历史迁移 2/2、轮换 1/1、密文恢复 1/1 通过，临时数据库遗留 0。恢复库加密策略防降级、删除及 TRUNCATE 拒绝专项通过；执行器覆盖部分创建失败、结果不明确、清理进程不可用及目录残留检查失败。独立远端验收待完成。
- 前置 main CI 已完整成功；本切片提交独立候选，精确 PR CI 及合并后独立 main CI 均通过才标记该专项已验收。不扩展 R16-C，不修改生产数据，不退役密钥，不创建 Tag 或 Release。WAL/PITR、物理备份和实际生产恢复另行验收。

#### 13.8.21 2026-12-13 密文恢复合并与历史凭据处置离线预审候选

- [PR #44](https://github.com/bruceblink/Keylo/pull/44) head c17c93617fef8c96d14b794f7d163160f3539767、tree 06d1e9164e104929a0fb9c226bf787e23eb025ff，[PR CI 49121062095](https://github.com/bruceblink/Keylo/actions/runs/49121062095) 四项均成功，按规则仅跳过 PR Codecov 上传。PostgreSQL 17 实际维护迁移 2/2、轮换 1/1、密文恢复 1/1；生命周期 15/15，LLVM 行覆盖率 72.47%（25448/35116）。Rebase 合并至 d43da975365e137b9ea4abad27fcd112fccbbbe8，tree 一致，旧分支已删除；独立 [main CI 49123976550](https://github.com/bruceblink/Keylo/actions/runs/49123976550) 四项作业及全部步骤通过。
- 唯一后续候选：历史凭据处置离线预审。复核 src/db/oauth.rs 和公开响应仍投影历史 token_expires_at，置空该元数据需确认兼容性。输入仅为聚合盘点与六类证据引用清单；校验格式、计数、原始字节摘要、受影响账户并集。引用齐全仅意味着可以人工核实，不等于审批、实际证据核验或授权。所有报告 execution_authorized=false；无 SQL、生产 API、上游撤销、自动处置、schema 或应用代码变更。
- 复用现有 CI 原生盘点，增加离线 CLI 对真实盘点输出的集成检查。本地 Python 全量回归 52/52、PostgreSQL 18.3 原生盘点/预审 7/7、46 个 SQL 迁移及合成处置/恢复 6/6，临时数据库和角色遗留为 0；前置独立 main CI 已全部成功，提交远端候选。生产保留期限、外部消费者、实际撤销及恢复证据仍需责任方明确审批。不进入 R16-C，不恢复 RC1 冻结，不创建 Tag 或 Release。

#### 13.8.22 2026-12-13 离线预审合并与聚合结果核对候选

- [PR #45](https://github.com/bruceblink/Keylo/pull/45) head aa40310967450dbdcf5556fa07f44a2a0057682f、tree 9fbe7a9e0c271a35bedf567987a947b615df35ec，[PR CI 49125738667](https://github.com/bruceblink/Keylo/actions/runs/49125738667) 四项成功；PostgreSQL 原生盘点/预审 7/7、合成处置/恢复 6/6、历史迁移 2/2、轮换 1/1、密文恢复 1/1，LLVM 行覆盖率 72.46%（25446/35116）。已 Rebase 合并至 5d97273874dca1c05efaa1662299187e85cef1be，tree 一致，分支已删除；独立 [main CI 49127547772](https://github.com/bruceblink/Keylo/actions/runs/49127547772) 四项作业及全部步骤通过。
- 当前唯一后续候选：离线聚合结果核对。校验处置前后聚合计数、证据引用和输入字节摘要，差异与缺失引用均阻塞；所有输出均不授权执行或确认实际处置成功。新增专项 11/11、Python 全量 63/63、Actionlint、语法与差异检查通过。CI 复用现有验收步骤。证据文件内容验证、真实数据处置和新数据库集成测试不在本候选完成范围内。
- 前置独立 main CI 已全部通过；提交独立候选 PR。保留人工审批边界，不修改生产数据、数据库 schema、公开 API、发布版本或 Release 门禁。
