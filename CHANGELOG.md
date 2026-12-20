# Keylo CHANGELOG

本文件记录用户可见变更、安全修复、兼容性与运维影响。Unreleased 记录未纳入已冻结版本的变更；带日期的候选版本章节可以在发布准备时建立，日期为拟定日期，是否发布及实际发布日期以 GitHub Release 和对应 Tag 为准。版本选择、冻结、签名和验收规则见 [Release 规范](docs/operations/RELEASE_POLICY.md)。

## [Unreleased]

暂无 `v3.0.0-rc.2` 之后已冻结的用户可见变更。后续变更须在新的版本准备时移动到带日期章节。

## [3.0.0-rc.2] - 2026-12-21

这是 `v3.0.0-rc.2` 的计划版本准备章节，日期为拟定日期。当前尚未创建 Tag 或 GitHub Release。代码基线 `f56d91b` 的精确 main CI run `50674797146` 四项 job 已成功；镜像、签名、SBOM/provenance、Release 资产实际核验和生产部署仍需按 Release 规范独立验收。本章节或 Cargo 版本不构成已发布状态。

五个既有切片已完成代码收敛及独立 main CI，现恢复线性研发。2026-12-13 维护者明确解除原 `v3.0.0-rc.1` 发布冻结；原准备提交 `ddb1540b74cb62c9069bd904fda5edda5af76f5c` 未创建 Tag 或 GitHub Release。原计划内容已从 Unreleased 移入本计划版本章节；包版本现同步为 `3.0.0-rc.2`，不允许据此创建正式 Tag。

### 🚀 新功能 / Features

- **SaaS application registration / SaaS 应用注册**：平台管理员和组织管理员获得 API-first 的应用注册路径。实现 Tenant/Organization/RLS 隔离、slug 和状态转换校验，并记录不含 secret/token 的脱敏审计。
- **Tenant self-service / 租户自助**：租户成员可以读取成员列表；owner/admin 在完成最近 MFA 后可以更新租户名称。slug、status 和计费字段保持受保护。
- **Entitlements and quota / 权益与配额**：提供 active、disabled、expired 权益生命周期和租户配额控制。配额 consume/release 使用原子资源约束，覆盖并发消耗、超限、不可用和释放不足失败。
- **Scheduler / 调度任务**：提供可重放任务目录、持久化状态、幂等入队、取消和管理 API；PostgreSQL 记录任务领取、到期、fencing、重试和结果，Tokio 运行时提供有界执行、恢复扫描和优雅关闭。
- **Runtime modes / 运行模式**：`KEYLO_MODE` 支持 `standalone-admin`、`standalone-iam` 和 `saas-platform`。`/setup/status` 与 `/v1/platform/mode` 返回 typed module manifest；禁用或无效模式的路由 fail closed，SaaS 模块依赖状态明确返回。

### 🔒 安全 / Security

- **API authorization / API 授权**：完成集中路由登记和逐 operation PDP 接入。162 个 active 路由已登记，113 个 active 路由完成运行时权限检查；BOLA/BFLA、委派与撤权并发、最后管理员保护及 user/service/customer-support/setup/public 边界均有 Rust/HTTP 回归。
- **ABAC policy controls / ABAC 策略控制**：固定策略向量覆盖数据范围、字段读写、脱敏、策略生命周期、权限拒绝审计和可恢复脱敏导出；缺少属性、类型错误和越权请求保持默认拒绝。

### 🧰 维护、文档与测试 / Maintenance, Docs & Tests

- **Migration rehearsal / 迁移演练**：`1386443` 在合成 Keylo 数据上完成 SQLx migration replay、RLS policy、runtime ACL、ledger/checksum 和 PostgreSQL `TEMPLATE` 恢复核对，`release_migration_rehearsal` 1/1 通过。
- **Keystone mapping and conversion dry-run / Keystone 映射与转换演练**：`86b635f` 固定 39 张源表和 385 个字段，输出只读处置分类；`ee6a832` 的 Rust conversion dry-run 以稳定 `ConversionReport` 验证 ID/Tenant 映射、关系派生、人工复核和失败关闭，mapping 4/4、conversion 5/5 通过。
- **Consumer compatibility inventory / 消费者兼容清单**：`748fceb` 登记 6 个已知或未决消费者，记录 contracts、evidence、decision 和 required adapters；Admin Web/ForgeLab 保持 defer，未知生产消费者要求 manual review，不代表真实消费者已经迁移。
- **Local image smoke and offline release gate / 本地镜像与离线发布门禁**：`a42a4e9` 在本机 arm64 scratch 镜像上完成 Compose 启动、readiness、JWT/Redis/PostgreSQL 权限和 OAuth/锁定矩阵，退出码为 0；`27d9d18` 的离线 release gate 测试 5/5 通过，不访问网络、不创建 Tag/Release。
- **Upgrade and rollback rehearsal / 升级与回退演练**：`e59328d` 在合成同集群环境验证升级后的 ledger、核心行、撤销和审计状态恢复，并记录回退产生的数据损失边界；不证明旧二进制兼容、跨集群 WAL/PITR 或生产回退窗口。
- **Runtime candidate and Compose safety / 候选运行与 Compose 安全检查**：`b0c96de`/`fedb8dd` 增加 loopback-only health、readiness、metrics、匿名拒绝和敏感信息检查；`c82fba2`/`7f1c36f` 增加固定失败分类；`f56d91b` 修复 Linux Compose secret 权限和 PostgreSQL runtime role readiness。相关离线测试 5/5、5/5、Compose 结构检查和本机 arm64 smoke 已通过。
- **Release artifact evidence / Release 产物证据**：`b8e938c` 校验 tag/version、源码 SHA、镜像 digest、架构、签名身份、SBOM/provenance/signature 摘要；`6e58034` 将 `keylo-artifact-manifest.json` 与 provenance、SBOM、signature 一起配置为 Release 证据资产。离线 artifact gate 9/9 通过，但未访问 GHCR 或创建 Release。
- **Exact main CI / 精确主线 CI**：`f56d91b` 的 run `50674797146` 中 Run Tests、Production Compose、Security Audit 和 Integration Examples 四项均成功。该证据绑定代码 SHA，不证明 GHCR candidate、远端 SBOM/provenance、Cosign 证书或生产部署。

以上证据覆盖合成数据、fresh PostgreSQL 17、本机 arm64 Compose 和代码基线的远程 CI。它们不证明 GHCR candidate、Release 资产已实际公开、远端 SBOM/provenance/Cosign 证据、生产迁移、真实消费者迁移或生产部署已经完成。

### R16 后续收敛

- [PR #36](https://github.com/bruceblink/Keylo/pull/36) 已验收并 Rebase 合并，独立 main CI 通过：传统 OAuth Provider 元数据与交换凭据分离，保留 11 字段 HTTP 响应。
- [PR #37](https://github.com/bruceblink/Keylo/pull/37) 已 Rebase 合并且独立 main CI 通过：独立密钥环、AES-256-GCM 及固定测试向量。
- [PR #38](https://github.com/bruceblink/Keylo/pull/38) 已 Rebase 合并且独立 main CI 通过：可选 `PROVIDER_CREDENTIAL_KEYRING_FILE`、Unix 受保护文件读取及启动配置快照。
- [PR #39](https://github.com/bruceblink/Keylo/pull/39) 已通过四项 PR CI 并 Rebase 合并：显式凭据格式、AES-256-GCM 新建及替换、单向持久化加密要求，新增不兼容 SQL 迁移。详见 [存储与升级契约](docs/operations/OAUTH_PROVIDER_CREDENTIAL_STORAGE.md)。独立 main CI 已通过，不自动迁移历史明文。
- [PR #40](https://github.com/bruceblink/Keylo/pull/40) 已合并且独立 main CI 通过：显式只读检查及历史凭据事务写入、回滚、幂等、完整账本及目标数据库验证。不自动执行，不处置真实数据。详见 [历史凭据事务迁移](docs/operations/OAUTH_PROVIDER_CREDENTIAL_MIGRATION.md)。
- 本次 [事务轮换候选](docs/operations/OAUTH_PROVIDER_CREDENTIAL_ROTATION.md) 增加已迁移加密库的 rotate-check/rotate-apply、活动密钥与聚合预期、认证重加密、原生回滚及幂等门禁。PR #41 已通过 PR CI、Rebase 合并及独立 main CI；不自动生成或退役密钥，不执行生产操作，跨轮换密文备份恢复另行验收。
- 新增密文跨轮换逻辑备份恢复候选专项：真实维护 CLI、三随机库、轮换前后 pg_dump/pg_restore、缺失或错误密钥拒绝、恢复库独立重加密、零转换、源库隔离、恢复后策略防降级及清理失败回归；本地 PostgreSQL 18.3 专项、Python 15 项生命周期测试及 PR #44 PostgreSQL 17 CI 通过，已 Rebase 合并并通过独立 main CI。

- 新增[历史 OAuth 上游凭据处置离线预审候选](docs/operations/OAUTH_DISPOSITION_PREFLIGHT.md)，核对聚合盘点计数、输入 SHA-256、六类审批证据引用与潜在受影响账户，保留 token_expires_at 兼容性审查；所有结果均不授权执行。加强空凭据交集计数校验，复用现有 PostgreSQL 盘点门禁。PR #45 已通过 PR CI、Rebase 合并及独立 main CI。

- 新增历史凭据处置聚合结果核对候选：原始报告及证据清单、后续报告的摘要绑定，字段级聚合差异、引用缺失阻塞及人工复核边界；不授权执行或声明实际处置成功。

### 原 RC1 计划（历史范围，未发布）

以下记录为原冻结范围，不能作为当前源码的发布或生产部署授权。历史说明见 [v3.0.0-rc.1 升级与验收说明](docs/operations/UPGRADE_3_0_0_RC_1.md)。

#### 安全与修复

- R14：Redis 登录锁定计数、状态更新和清除具有权威性和原子性，保持生产 Redis ACL 兼容性。
- R15：严格构造 OAuth 授权 URL、验证回调参数；版本化一次性授权事务绑定 provider、浏览器证明、授权用途和账户关联上下文，改进授权错误响应与日志保护。
- R16-A：公开 OAuth 登录仅返回 Keylo 自身 access token，refresh_token 字段固定为 null；账户关联与列表只返回账户元数据，不再返回上游 access_token 或 refresh_token。
- R16-B1：停止新上游 token 与 expiry 留存；重复登录仅更新 last_login_at，正常账户查询不读取历史 token。历史数据库列及历史值保持原状。

#### 运维与验证

- R16-B2：新增隔离快照历史凭据只读聚合盘点及原生 PostgreSQL 验收门禁。
- 新增使用完整 45 个 SQL 文件的合成处置、事务回滚、幂等、原生 pg_dump/pg_restore 恢复演练；不提供生产清理 CLI 或自动清理迁移。
- Release 工作流新增精确 main SHA CI 门禁、候选 GHCR digest、生产 Compose 复验、SBOM/provenance、Cosign 签名和 GitHub Release 核验。预发布不更新稳定浮动标签。

#### 不兼容变更

- 旧版未完成的 OAuth state/授权事务必须重新发起。不可混合新旧运行时处理授权签发与回调。
- 浏览器必须保留独立的事务 Cookie。账户关联必须通过 POST /api/oauth/link/start/{provider} 创建独立事务，再以同一浏览器及对应 access token 完成关联。旧公开登录 state 不可用于账户关联。
- 重复或格式非法的授权/回调参数将被拒绝。不得依赖旧版宽松解析。
- 公开 OAuth 登录的 refresh_token 固定为 null，关联和列表不再提供上游凭据。新关联账户的 token_expires_at 为 null，历史值仅为元数据，不能视为当前会话或上游凭据有效性证明。
- 内部公开 Rust 数据访问 API 和模型有变化。外部消费者兼容性尚未验证。

#### 适用范围与已知限制

- 相对 v2.2.0 无新增、删除或修改 SQL 迁移文件。仅支持已验收的 linux/amd64 单实例配置；不宣称混合版本滚动升级、真实第三方 IdP 或实际生产升级/恢复已经验证。
- R15 按维护者调整的范围未执行补充跨账户、同账户不同 token、跨用途端到端专项；明确保留该未覆盖项。
- R16-B1 不清除历史上游凭据；备份、WAL、日志及上游授权不因停止留存而消失。Provider client secret 的数据库加密与密钥管理尚未实现。
- 真实历史数据盘点、保留期限审批、生产处置、实际业务备份恢复和真实上游撤销尚未完成。R16-C 统一会话及 R17 出站策略不在本版本范围。
- 必须等待版本准备提交的四项 PR CI 及精确独立 main CI；发布后的镜像、签名和 GitHub Release 证据另行核验。

## [2.2.0] - 2026-12-11

正式发布：[GitHub Release v2.2.0](https://github.com/bruceblink/Keylo/releases/tag/v2.2.0)。

- 新增托管密码重置、邮箱验证页面及 OIDC 登录恢复入口，改善登录重试。
- 加固 MFA enrollment、JWT 密钥轮换与恢复、组织委派授权、Redis 限流、OAuth state、认证日志脱敏及账户恢复。
- 更新 Rust 安全依赖与 SQLx 0.9，使用 Debian Trixie 构建和 linux/amd64 scratch 运行镜像，生产 Compose 首启与重启回归。
- 升级包含新的 MFA enrollment_version SQLx 迁移；原有迁移历史保留。部署前须备份并演练恢复，见 [升级手册](docs/operations/UPGRADE_2_2_0.md)。
- 历史 [Release 工作流](https://github.com/bruceblink/Keylo/actions/runs/48680084010) 已成功；原 Release 日志与 2026-12-13 GHCR OCI 清单独立 SHA-256 校验一致：`sha256:ba38a7b32b2dd3575e8f9ab0f977088071a6ab29b8499362bc0b7f8b97f84b9b`（linux/amd64）。当时没有 Cosign 签名步骤，Git Tag 为未签名附注标签。不可将历史版本标记为符合新签名门禁。

## [2.1.2] - 2026-09-22

[GitHub Release v2.1.2](https://github.com/bruceblink/Keylo/releases/tag/v2.1.2)（历史详情以 Release 原文为准）。

## 更早版本

参见 [GitHub Releases](https://github.com/bruceblink/Keylo/releases) 与 [历史发布说明](docs/archive/releases/README.md)。

[Unreleased]: https://github.com/bruceblink/Keylo/compare/v2.2.0...main
[3.0.0-rc.2]: https://github.com/bruceblink/Keylo/compare/v2.2.0...main
[2.2.0]: https://github.com/bruceblink/Keylo/compare/v2.1.2...v2.2.0
[2.1.2]: https://github.com/bruceblink/Keylo/releases/tag/v2.1.2
