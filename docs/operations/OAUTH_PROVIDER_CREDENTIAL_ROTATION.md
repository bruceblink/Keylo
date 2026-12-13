# 传统 OAuth Provider 凭据事务轮换（未发布开发候选）

## 1. 适用范围

本切片只处理已经完成明文迁移的传统 OAuth Provider 凭据。它与 JWT 签名密钥轮换、MFA 密钥、数据库密码加密、OIDC upstream 凭据及上游 client secret 自身的撤销/变更相互独立。轮换的是 Keylo 数据库存储加密密钥，不改变上游凭据内容。

前置 [历史凭据事务迁移](OAUTH_PROVIDER_CREDENTIAL_MIGRATION.md) 已随 PR #40 合并且独立 main CI 通过。事务轮换 PR #41 已通过独立 [main CI 49114958395](https://github.com/bruceblink/Keylo/actions/runs/49114958395)。当前未发布开发线不自动启动、不修改密钥文件、不生成或删除密钥，不修改 SQL schema，不执行任何真实生产操作。密文备份跨轮换恢复候选专项已通过本地 PostgreSQL 18.3 验收，PR #44 已通过 PostgreSQL 17 完整 PR CI 并合并，独立 main CI 已通过；真实部署仍未验收；本说明中的命令仅用于经授权的隔离环境验证。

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

实时数据库内的合成记录轮换与认证回归已通过。跨轮换的密文 pg_dump/pg_restore 候选专项已通过本地 PostgreSQL 18.3 隔离验收，已通过 PR #44 PostgreSQL 17 远端专项并合并，独立 main CI 已通过；此前历史明文/合成处置恢复测试不能代替此专项。生产启用及旧密钥退役仍禁止提前宣称通过。

## 5. 验收门禁

新增 native_rotation_is_atomic_authenticated_and_idempotent 显式真实二进制测试。既有 scripts/check_oauth_provider_migration.py 先执行两项历史迁移专项，再创建独立随机库执行轮换专项和密文备份恢复专项。覆盖未迁移/未启用策略拒绝、只读无修改、活动 key_id/计数不匹配、缺失/错误旧密钥、跨 Provider 密文、NOWAIT 锁冲突、中途故障触发全量回滚、旧记录更新版本、活动记录不变、空值和禁用 Provider、关联保持、新密钥独立认证及重复执行零转换。故障注入采用非事务序列证明第一条 UPDATE 真实执行，不依赖仅观察错误码。

轮换专项本地 PostgreSQL 17.12、精确 PR CI 和独立 main CI 均已通过。生产远程 TLS、容量上限压力、提交应答丢失故障、实际部署与旧密钥退役不是本轮通过项。密文备份恢复的独立候选验收见第 6 节。

## 6. 密文跨轮换备份恢复专项（开发候选）

仅用于合成数据、独立的 loopback PostgreSQL 测试服务器，不接受已有业务数据库作为恢复目标。通过既有执行器显式运行：

    python3 scripts/check_oauth_provider_migration.py --confirm-disposable-server

执行器为该专项随机创建三个互不相同的空数据库：源、轮换前恢复目标、轮换后恢复目标。仅清理已确认创建成功的数据库，并核对目录中无遗留数据库。创建结果不明确时不假定所有权；某个清理进程失败时仍尝试清理其他已确认的数据库，任何清理或目录核查失败均使验收失败。需要与服务端兼容的 pg_dump、pg_restore 和 psql。缺工具、连接错误、恢复失败或零条测试均不视为通过。

验收契约：

- 使用真实维护 CLI 在源数据库中认证旧密钥密文、执行事务轮换，并生成轮换前后两份 PostgreSQL custom 格式逻辑备份。备份写入权限受限的临时目录，不包含密钥环文件。
- 将两份备份分别以单事务、遇错退出模式恢复到两个独立空库，不使用覆盖、清理或创建归档中原数据库的选项。逐一比较源快照与恢复库的 Provider 密文、元数据、用户关联、策略及 SQLx 迁移账本指纹。
- 轮换前备份需要正确旧密钥；仅新密钥、错误旧密钥均拒绝认证。轮换后备份可仅使用正确新密钥认证；仅旧密钥、错误新密钥均拒绝。禁用 Provider 和空 secret 也必须通过真实认证。恢复后的策略仍须拒绝关闭加密要求、凭据明文降级、删除及 TRUNCATE 策略表；检查 SQLSTATE 23514 且数据库指纹不变。
- 在轮换前恢复库执行认证重加密，验证新密钥独立解密、聚合状态、业务元数据与迁移账本。对两份恢复库再次执行零转换检查，确认不改变原密文和版本；源库保持轮换后快照不变。
- 本专项只覆盖 PostgreSQL 逻辑备份和隔离恢复，不覆盖 WAL/PITR、物理备份、密钥备份介质、生产权限、停机与实际密钥分发。不能据此自动删除旧密钥。

本地 PostgreSQL 18.3 实际验收：历史迁移 2/2、轮换 1/1、密文备份恢复 1/1；临时数据库遗留 0。Rustfmt、锁定依赖编译、专项严格 Clippy 和 Python 生命周期测试 15/15 通过。专项已通过精确 [PR CI 49121062095](https://github.com/bruceblink/Keylo/actions/runs/49121062095)，合入后独立 [main CI 49123976550](https://github.com/bruceblink/Keylo/actions/runs/49123976550) 四项作业及全部步骤通过。本专项完成代码验收，不恢复发布冻结，不授权生产恢复或密钥退役。
