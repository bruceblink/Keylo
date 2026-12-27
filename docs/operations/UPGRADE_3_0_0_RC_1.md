# Keylo v3.0.0-rc.1 升级与验收说明

## 1. 适用范围

从稳定 v2.2.0 到 v3.0.0-rc.1 的单实例、linux/amd64 隔离环境验证。目标是验证安全改进和不兼容 API；不是生产升级授权。维护者已解除原候选冻结；本文件仅记录准备提交 `ddb1540b74cb62c9069bd904fda5edda5af76f5c` 的历史范围，未创建 Tag/Release。不得将本说明用于当前 main 的实际升级或发布；新的版本须重新冻结并验收。实际发布状态以 [GitHub Releases](https://github.com/bruceblink/Keylo/releases) 与 Release 证据为准。

本候选相对 v2.2.0 的 45 个 SQL 迁移文件没有变化。该事实不意味着新旧认证语义兼容，也不能替代 SQLx 迁移账本检查与真实业务备份恢复。

## 2. 客户端兼容性检查

- 公开 OAuth 登录：Keylo access token 仍为自身签发；refresh_token 固定为 null，客户端不得使用上游 refresh token 冒充 Keylo refresh token，也不得期待本轮新增统一会话刷新能力。
- 账户关联：先调用 `POST /api/oauth/link/start/{provider}`，保存服务端独立事务 Cookie，再从同一浏览器使用对应 access token 完成关联。旧公开登录 state 不得用于关联。
- OAuth 事务：新旧 state 格式不兼容；保留 Secure、HttpOnly、SameSite=Lax、Path=/ 的 Cookie，确保可信 HTTPS 反向代理不破坏 Cookie 或回调。授权/回调重复字段、非法编码、空白结果等会被严格拒绝。
- 账户列表和关联响应：不再包含上游 access_token、refresh_token；token_expires_at 可为 null，历史非空值仅为元数据。
- 评估调用公开 Rust 数据访问 API 的外部消费者。具体接口见 [API 参考](../reference/API_REFERENCE.md)。

## 3. 发布产物前置验收

根据 [Release 规范](RELEASE_POLICY.md) 获取已发布的精确 Tag、完整源码 SHA、独立 main CI、镜像 digest、签名身份、SBOM/provenance 及 Release 证据。预发布候选不得更新稳定 latest 和 major.minor。新版本签名未验过或 digest 不一致时停止部署。按 [生产部署手册](DEPLOYMENT.md) 使用精确 digest，不使用 candidate、latest 或未核验 Tag。

## 4. 隔离升级步骤

1. 记录 v2.2.0 的实际运行 digest、配置、数据库迁移账本、PostgreSQL/Redis 版本及稳定密钥。创建经授权的隔离备份与恢复点。不要重建 JWT/MFA 密钥或改变 OIDC issuer。
2. 在隔离环境恢复 PostgreSQL、Redis、密钥及配置，确认恢复成功。排空旧版正在处理的 OAuth 流程并停止旧版本签发/回调处理。不允许新旧实例混用，不清空 Redis 或其他状态。
3. 启动已验收的候选镜像 digest，检查 `keylo --version` 对应 3.0.0-rc.1、/healthz、/readyz、数据库迁移账本、Redis 连接和配置。未完成旧版 OAuth 流程必须重新发起。
4. 验证密码登录、Redis 登录锁定、正常 OAuth 登录及取消、浏览器事务绑定、账户关联和列表、MFA、JWT/JWKS、OIDC、授权、SMTP/账户恢复及审计。验证旧 state 拒绝、重复消费拒绝、provider 配置更新后的事务失效、上游凭据不再返回。真实第三方 IdP 与部署代理必须独立测试，不以合成 fixture 代替。
5. 如需盘点历史凭据，只使用 [离线只读盘点说明](OAUTH_CREDENTIAL_INVENTORY.md) 所定义的隔离快照和专用角色。禁止直接连接生产库，不清理历史值。记录版本、镜像、测试证据和未覆盖项。

## 5. 回退与已知风险

失败时停止候选，保存脱敏诊断，按经验证的恢复点还原原配置、数据库、Redis、密钥和旧镜像 digest。需要重新发起 OAuth 事务。评估恢复点后的写入损失。旧版本可能重新留存上游凭据或恢复旧的授权安全语义；回退不能作为修复安全问题的长期措施。

- 本候选尚未实现 Provider client secret 加密或密钥轮换。历史上游用户凭据仍可能保存在数据库、备份、WAL、日志及上游系统。逻辑置空演练不证明生产数据已清理、安全擦除或上游授权已撤销。
- R15 补充跨账户、同账户不同 token、跨用途端到端专项按已记录的维护者决策未执行；真实第三方 IdP、实际旧版二进制回退、混合版本滚动部署和生产业务数据恢复仍未获得完整验收。
- R16-C 统一会话和刷新策略、R17 出站策略、真实历史数据处置不纳入本候选。稳定 v3.0.0 必须另行准备、验收和发布。

完整变更、证据和后续范围见 [CHANGELOG](../../CHANGELOG.md) 与 [开发计划](https://github.com/bruceblink/Keylo/blob/673c7275b462ee6eb811790c8d6607e9fa24018a/docs/plans/KEYLO_DEVELOPMENT_PLAN.md)。
