# Keylo v2.2.0 升级与发布前检查

本文适用于从 `v2.1.2` 升级到 `v2.2.0` 的单实例 PostgreSQL + Redis 生产部署。`v2.2.0` 已于 2026-12-11 [正式发布](https://github.com/bruceblink/Keylo/releases/tag/v2.2.0)。这是特定历史版本的升级说明；该版本历史发布流程未包含 Cosign 签名。新版本适用 [Release 规范](RELEASE_POLICY.md)，实际部署步骤以 [生产部署手册](DEPLOYMENT.md) 为准。

## 发布范围

- 托管账户恢复页面和 OIDC 登录体验改进。
- MFA、JWT、RBAC、Redis 限流及 OAuth state 的安全一致性加固。
- Rust 依赖安全修复、Debian Trixie 构建和 linux/amd64 scratch 运行镜像。
- 原有 44 个 SQLx 迁移文件保持不变；新增 `20261107100000_add_mfa_enrollment_version.sql`，为 MFA 记录添加非空 `enrollment_version BIGINT DEFAULT 0`。

## 升级前

1. 使用已验收的旧版本镜像 digest 和实际部署配置建立回退基线。停止 Keylo 写入；确认没有其他实例或任务继续修改数据库和 JWT 密钥。
2. 创建完整 PostgreSQL 备份，包含 SQLx 迁移账本；保护备份、密钥及数据库凭据。在隔离数据库中实际验证恢复，不要只确认备份文件存在。数据库备份和 JWT/MFA 密钥应属于同一恢复点。
3. 保留原 `MFA_SECRET_KEY`、JWT 密钥及 kid/expiry 文件、现有 Redis 数据和加密凭据。不要重新生成稳定密钥；不要将密钥或备份提交到 Git。
4. 检查生产 Compose 必填 `OIDC_PUBLIC_ISSUER`（应与既有发行者一致）及 `MFA_SECRET_KEY`。容器内部固定监听 2345，`SERVER_PORT` 仅配置宿主机端口。托管 JWT 轮换要求 `JWT_KEYS_DIR` 可写；固定密钥模式不得调用托管轮换操作。
5. 执行 `docker compose config --quiet`，确认环境变量和挂载正确。不要公开完整渲染结果，因为其中可能包含凭据。

## 升级与验证

正式发布后，使用已经核验的 `ghcr.io/bruceblink/keylo:v2.2.0` 镜像 digest（而不是仅使用可变的 `latest`）。保持 PostgreSQL、Redis 和密钥持久卷不变，在隔离环境先演练：

1. 使用新镜像启动单个 Keylo 实例；确认迁移成功、迁移账本完整以及 `/readyz` 返回 HTTP 200。
2. 确认 `keylo --version` 返回 2.2.0。scratch 镜像可直接执行 `docker run --rm IMAGE --version`，其中 IMAGE 为待验收镜像；容器内不依赖 Shell。
3. 验证既有账号登录、MFA、JWT 验签、OIDC、授权与账户恢复；确认旧已使用恢复码仍不可用。检查审计、日志和 Redis 健康状态。
4. 对照 [开发计划](https://github.com/bruceblink/Keylo/blob/673c7275b462ee6eb811790c8d6607e9fa24018a/docs/plans/KEYLO_DEVELOPMENT_PLAN.md) 中的验收边界。Redis 账号锁定的故障一致性、真实外部 OAuth/TLS、provider/浏览器绑定、实际 Redis 命令超时、SET 权限拒绝和多实例协调不是本版本已验证能力。

## 回退与恢复

若迁移或关键回归失败，停止新实例并保留必要诊断。不要让旧二进制直接连接已升级的数据库，也不要手工删除 SQLx 迁移账本。通过演练过的备份恢复流程恢复旧版数据库、对应的密钥及配置，再启动原镜像；评估恢复点之后的写入损失，恢复前不得继续生产写入。

发布前回归 `test_v2_1_2_mfa_database_upgrade_and_snapshot_restore` 使用真实隔离 PostgreSQL、旧迁移前缀、合成 MFA 记录及同集群模板快照验证迁移与恢复后重新升级。该测试不替代实际部署的跨集群逻辑备份恢复、旧版镜像端到端升级、真实数据验证或灾难恢复演练。是否通过以相应提交的实际 CI 日志为准。
