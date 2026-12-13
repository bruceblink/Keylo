# 传统 OAuth Provider 凭据事务轮换（未发布开发候选）

## 1. 适用范围

本切片只处理已经完成明文迁移的传统 OAuth Provider 凭据。它与 JWT 签名密钥轮换、MFA 密钥、数据库密码加密、OIDC upstream 凭据及上游 client secret 自身的撤销/变更相互独立。轮换的是 Keylo 数据库存储加密密钥，不改变上游凭据内容。

前置 [历史凭据事务迁移](OAUTH_PROVIDER_CREDENTIAL_MIGRATION.md) 已随 PR #40 合并且独立 main CI 通过。当前候选不自动启动、不修改密钥文件、不生成或删除密钥，不修改 SQL schema，不执行任何真实生产操作。密文备份跨轮换恢复和真实部署仍待独立验收；本说明中的命令仅用于经授权的隔离环境验证。

## 2. 显式维护命令

复用历史迁移的保护文件、显式数据库地址与连接约束；参见 [维护连接契约](OAUTH_PROVIDER_CREDENTIAL_MIGRATION.md)。使用受保护的密钥环快照，配置新的 active_key_id，并显式保留全部仍需解密的旧 key_id 与原密钥材料。密钥标识不可复用，禁止使用测试密钥。

只读检查：

    keylo oauth-provider-credentials rotate-check --database keylo_fixture

before 和 after 包含 active_key_id、active、retained 三个字段。active 表示使用活动密钥认证通过的数据库记录数；retained 表示使用其他已保留密钥认证通过的记录数。它们不是密钥数量或备份数量。输出还包含 rotated 和 applied，不包含 Provider 标识、密文、明文或密钥材料。

确认目标服务器、数据库、有效密钥环、停止业务运行时及其他写入、已验证数据库与密钥备份之后，依据只读检查实际结果填写全部预期参数。例如隔离测试：

    keylo oauth-provider-credentials rotate-apply \
      --database keylo_fixture \
      --expect-active-key key-new \
      --expect-active 1 \
      --expect-retained 2 \
      --confirm-offline-and-backup

参数顺序固定。确认参数不证明实际停机或备份存在；聚合预期不能证明两次检查之间的记录集合没有同数量变化。不要使用本候选操作生产数据库。

## 3. 事务契约

- 只允许已启用单向加密要求且不存在 plaintext-v0 的数据库，包括所有禁用 Provider。未启用或仍有明文时先执行已验收的历史迁移，不混合两种操作。
- 与历史迁移共享目标数据库、完整 SQLx version/checksum 成功账本、只读重复读、写入 NOWAIT 表锁、row_security=off、search_path、容量及超时规则。最多 1024 个 Provider；密文和 ID 边界保持一致。
- 先认证所有现有密文。密钥标识只能在认证解密成功后用于计数；未知或错误密钥、损坏信封、跨 Provider/域和未知格式均拒绝，不按未验证前缀判定。
- 写入预期必须与锁内实际活动 key_id、活动记录数及保留记录数完全相同。
- 仅转换仍使用其他保留密钥的记录。使用活动密钥和新的 OS 随机 nonce 重新加密原明文，写入后认证解密比对原值并验证新 key_id。推进该 Provider 的 updated_at，使旧授权事务失效。
- 已使用活动密钥的记录不更新；不改变 Provider ID、禁用状态、非凭据元数据、账户关联或用户数据。不降低加密策略。
- 提交前再次认证全部密文，核对总数不变、retained 为零、active 数量准确及策略仍启用。任一失败回滚全部更新。提交或回滚结果不确定时拒绝继续，先核查实际状态；不得盲目重试。
- 重复执行已轮换数据时零转换，保持原密文及版本不变。空库只有在加密策略已经显式启用时才允许检查/轮换。

所有实例必须停止旧密钥快照的写入能力。运行时不热加载密钥；单次数据库事务不能保证跨实例、外部 OAuth 请求或文件替换的分布式原子性。数据库所有者、恶意文件系统、实际生产权限及物理残留不在该 DML 防护承诺内。

## 4. 旧密钥退役与恢复边界

数据库 retained 为零只证明当前检查快照中的所有传统 OAuth Provider 密文能够由活动密钥认证。不能据此退役旧密钥。

必须另行验证轮换前和轮换后的密文备份、WAL 恢复点、恢复环境的密钥集合、真实部署的密钥分发、服务启动和第三方上游流程。轮换前的备份可能仍依赖旧密钥；删除密钥文件不会删除已有备份或其他密钥副本。禁止自动删除、覆盖旧 key_id 对应材料或为恢复而重置加密要求。

本次实际通过的是实时数据库内的合成记录轮换与认证回归。跨轮换的密文 pg_dump/pg_restore 专项未完成；此前历史明文/合成处置恢复测试不能代替此专项。生产启用及旧密钥退役仍禁止提前宣称通过。

## 5. 验收门禁

新增 native_rotation_is_atomic_authenticated_and_idempotent 显式真实二进制测试。既有 scripts/check_oauth_provider_migration.py 先执行两项历史迁移专项，再创建独立随机库执行轮换专项。覆盖未迁移/未启用策略拒绝、只读无修改、活动 key_id/计数不匹配、缺失/错误旧密钥、跨 Provider 密文、NOWAIT 锁冲突、中途故障触发全量回滚、旧记录更新版本、活动记录不变、空值和禁用 Provider、关联保持、新密钥独立认证及重复执行零转换。故障注入采用非事务序列证明第一条 UPDATE 真实执行，不依赖仅观察错误码。

本地原生 PostgreSQL 17.12 专项通过；正式合并还要求精确 PR CI 和独立 main CI。生产远程 TLS、容量上限压力、提交应答丢失故障、实际部署、密文备份恢复与旧密钥退役不是本轮通过项。
