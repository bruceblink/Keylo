# Keylo CHANGELOG

本文件记录用户可见变更、安全修复、兼容性与运维影响。Unreleased 只记录已合并且尚未正式发布的内容；进行中的 PR 不作为已发布功能。历史详情以 GitHub Release 和对应 Tag 为准。版本选择、冻结、签名和验收规则见 [Release 规范](docs/operations/RELEASE_POLICY.md)。

## [Unreleased]

### 安全与修复

- R14：使 Redis 登录锁定计数及状态更新具有权威性和原子性，保留现有生产 Redis ACL 兼容性。
- R15：验证 OAuth 授权 URL 和回调参数，将版本化授权事务绑定到浏览器及 provider 上下文；补充受信 TLS、真实数据库和跨站浏览器回归。
- R16-A：旧公开 OAuth 登录响应仍签发 Keylo access token，refresh_token 字段保留但固定为 null；账户关联与列表仅返回明确的账户元数据，不再返回上游 access_token 或 refresh_token。上游凭据存储和统一 Keylo refresh session 不在 R16-A 范围。

- R16-B1：新关联账户不再保留上游 access/refresh token 或 expiry；重复登录只更新 last_login_at，正常账户查询不读取历史 token。原数据库列及历史值保留，尚未执行迁移、删除、加密或上游撤销。

- R16-B2：新增隔离快照历史 OAuth 上游凭据只读聚合盘点工具及原生 PostgreSQL 门禁，固定 JSON 计数契约，拒绝特权/写权限角色与静默 RLS 过滤；只统计，不清理或撤销历史凭据。

### 兼容性与验收边界

- 依赖旧 OAuth 响应凭据字段的外部客户端须调整；仓库外消费者兼容性尚未验证，冻结版本前必须评估 SemVer 影响。
- R15 的补充跨账户、同账户不同 token、跨用途端到端专项按维护者调整范围未执行；真实第三方 IdP、生产 TLS 部署及混合版本滚动部署不可宣称已验收。
- R16-B1 已合并，未发布；外部 Rust 数据访问 API 及历史 token_expires_at 语义需要兼容性评估。回滚旧版可能重新引入凭据留存。历史凭据盘点、保留与处置是后续切片；不声称历史凭据已消除。发布治理 PR #32 已通过四项 CI 并合并；新正式发布仍须验证版本准备提交的独立 main CI、候选镜像、签名和 GitHub Release。R16-B2 只读盘点工具已通过四项 PR CI 并合并；生产盘点、处置授权、保留期限、实际备份恢复与真实上游撤销仍未完成。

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
[2.2.0]: https://github.com/bruceblink/Keylo/compare/v2.1.2...v2.2.0
[2.1.2]: https://github.com/bruceblink/Keylo/releases/tag/v2.1.2
