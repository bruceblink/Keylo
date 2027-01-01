# PostgreSQL 安全状态存储边界

## 范围与职责

安全状态包括认证限流、登录失败和锁定、OAuth 一次性事务。Keylo 使用 PostgreSQL 保存状态。
入口校验业务输入，存储层执行原子操作并返回明确结果。运行实例连接同一数据库时，
必须使用相同的 `SECURITY_STATE_NAMESPACE`，默认值为 `keylo`。修改命名空间会改变状态键，
使实例无法看到原有锁定和额度。配置见[环境变量参考](../reference/ENVIRONMENT_VARIABLES.md)。

## 键与事务

- [键编码](../../src/security_state_key.rs)使用 SHA-256。输入依次为
  `keylo/security-state-key/v1`、NUL、状态族字节、命名空间和逻辑键。
  后两段各以前置四字节无符号大端长度编码。保留原 UTF-8 字节，不裁剪或折叠大小写。
- 限流、锁定和 OAuth 的状态族值分别为 1、2、3。OAuth state 须为规范的小写 UUID v4。
  不记录原始状态键、令牌、浏览器证明或上游凭据。
- [存储实现](../../src/db/security_state.rs)使用数据库时间和短事务。连接获取预算为 1 秒，
  行锁等待为 1 秒，事务内语句执行为 3 秒。各预算不构成整个 HTTP 请求的总时限。
- 限流按既有入口的单项、成对或顺序规则计数。成对操作同时检查两项，顺序操作在首项超限时跳过后项。
  已确认超限的计数仍保存。锁定期限以数据库时间判断，活动锁不因请求或清理而延长或删除。
- 成功登录前在事务中复核主体、凭据和锁定状态。密码计算期间不持有数据库锁。
  OAuth 回调先原子消费合法状态，再核对用途、提供方和浏览器证明。失败后不恢复已消费状态。
- 存储超时、连接失败或提交结果无法确认时返回 `Unavailable`。客户端 I/O 错误不能证明事务已回滚。
  不得自动补偿未知写入或据此签发凭据。普通认证入口区分超限和服务不可用。
  用户内省保留既有 HTTP 200 和 `active=false` 的兼容行为。

## 清理与权限

清理只回收已到期记录，每表每批最多 1000 行，跳过被锁记录。清理滞后不延长有效期。
运行角色不能拥有超级用户、`BYPASSRLS` 或迁移表写权限。迁移角色与运行角色分离。
部署和权限检查见[数据库角色边界](KEYLO_K1_DEPLOYMENT_ROLE_BOUNDARY.md)。
生产角色、网络和恢复须在目标环境单独验收。

## 验证

固定编码向量使用 `cargo test --locked --test k1_security_state_key`。
预算检查见[超时预算](KEYLO_K1_TIMEOUT_BUDGET.md)。限流、锁定、OAuth、并发及故障行为
须使用隔离 PostgreSQL 和受限运行角色执行对应测试。
固定向量见[安全状态测试数据](fixtures/K1_SECURITY_STATE_VECTORS.json)。
旧 Redis 基线和历史测量见[固定版本证据](https://github.com/bruceblink/Keylo/blob/3afc0abc7d5d98cd7df5df3ef6792e9e2039d268/docs/design/KEYLO_K1_SECURITY_STATE_CONTRACT.md)。
