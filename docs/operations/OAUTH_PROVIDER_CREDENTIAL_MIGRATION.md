# 传统 OAuth Provider 历史凭据事务迁移（已合并、未发布）

> **历史归档：当前不可执行。** Keylo 3.0 fresh install 不执行历史凭据迁移。本文保留背景和旧验收记录；其中 Python 入口已移除，当前 K0/K1 验收不引用本文的命令。

## 1. 使用边界

本切片依赖传统 OAuth Provider 元数据分离、独立密钥环、受保护密钥文件加载和加密持久化候选。它只处理 public.oauth_providers 中的 client secret，不处理 user_oauth_accounts 历史上游 token、OIDC upstream identity_sources.config、备份清除或密钥轮换。

[PR #40](https://github.com/bruceblink/Keylo/pull/40) 已合并且独立 main CI 通过，尚未发布。不会在服务启动、HTTP 请求或 SQLx schema 迁移时自动执行。现阶段只允许在专用隔离环境验收；生产命令启用前须完成前置切片的正式 CI、加密备份恢复与轮换验证，并由维护者确认维护窗口及恢复点。

## 2. 显式维护入口

维护子命令独立于普通服务启动。只读取显式进程环境，不加载 .env、不搜索默认秘密文件、不读取 pgpass、不初始化 JWT/日志/Redis/HTTP 服务，不创建或修改 SQLx 迁移账本。

必须提供以下环境变量：

- DATABASE_URL：不含密码，明确 PostgreSQL 主机、端口、用户名和单个数据库名。非本机连接要求查询参数严格为 sslmode=verify-full。仅字面回环 IP 的隔离测试可显式使用 sslmode=disable。禁止其他查询参数、fragment、socket 路径及隐式端点。
- PROVIDER_CREDENTIAL_KEYRING_FILE：独立 Provider 密钥环的受保护绝对文件路径。
- DATABASE_PASSWORD_ENC_FILE：现有 secret:v1:aes-256-gcm 格式的数据库加密密码文件。
- DATABASE_PASSWORD_KEY_FILE：对应数据库密码加密密钥文件，不能以 Provider 密钥环替代。
- 上述三个文件必须满足 [密钥环与文件读取契约](PROVIDER_CREDENTIAL_KEYRING.md) 的文件权限、路径、链接、所有者和 8192 字节容量限制。维护命令不接受内联数据库密码及替代来源；存在 PG 前缀的环境变量时拒绝，以免 SQLx 继承环境路由或 TLS 覆盖。

实际连接使用单连接专用 PgPool，不使用业务连接池。当前只在 Linux 和真实回环 PostgreSQL 17.12 上验证；远程 verify-full 连接、生产数据库 ACL、容器挂载和信任链必须单独验收。

只读检查命令（示例目标为隔离验收数据库）：

    keylo oauth-provider-credentials check --database keylo_fixture

输出 JSON 仅包含 before、after、migrated、applied。before/after 是 legacy、encrypted、encryption_required 三个聚合字段。检查模式不写数据，不启用加密策略，不生成新的密文；会验证全部已有密文及历史明文的格式和容量。

确认已停止业务写入与其他迁移、已验证数据库及密钥备份、已独立核对目标服务器，并按检查结果填写全部预期字段后，隔离测试示例：

    keylo oauth-provider-credentials apply \
      --database keylo_fixture \
      --expect-legacy 3 \
      --expect-encrypted 1 \
      --expect-policy enabled \
      --confirm-offline-and-backup

参数顺序固定。policy 取 enabled 或 disabled。确认参数只是操作员确认，不证明实际停机或备份存在。数据库名称与汇总数核对不能代替端点身份确认，也不能证明两次操作之间的记录集合未发生同数量变化。

## 3. 事务与失败关闭

- 检查模式使用 REPEATABLE READ READ ONLY。写入模式使用 READ COMMITTED READ WRITE。
- 固定 search_path，row_security=off；受 RLS 过滤的低权限访问应报错而不是产生部分计数。
- 两种模式均检查 current_database 与完整成功 SQLx version/checksum 账本。写入模式先锁定账本，再以 SHARE ROW EXCLUSIVE 锁阻止所有 Provider DML（包括新插入），再锁定加密策略表。锁获取使用 NOWAIT，不允许因锁冲突而处理部分记录。
- 检查记录数和容量后才读取凭据。最多支持 1024 个 Provider；明文最大 4096 字节，密文最大 5600 字节，Provider ID 最大 256 字节且不得有控制字符。拒绝非有限 updated_at、未知格式、策略缺失/不一致、超限及错误密钥。
- 先认证已有全部密文并验证全部旧值，再执行第一个更新。按不可变 ID 排序；只转换 plaintext-v0 记录，包括禁用 Provider、空值及类似信封前缀的历史字面值。
- 逐条写入使用活动密钥认证加密，绑定不可变 ID 和 legacy-oauth 域；立即验证 RETURNING 的格式及认证解密内容与原值一致。只改变凭据值、格式及 converted provider 的 updated_at，使旧授权事务失效。已有密文及其版本不更新。
- 事务提交前验证 legacy 为零、总记录数不变、加密计数准确、加密策略已启用。空数据库显式 apply 也会启用持久化加密要求；已完全转换且启用策略时再次执行不改变记录。
- 设置 15 秒 statement timeout、2 秒 lock timeout、30 秒 idle-in-transaction timeout；迁移内部操作预算 90 秒。提交及回滚分别设 15 秒客户端等待上限。任何内部失败都要求回滚；回滚失败或提交响应丢失时明确报告结果不确定，不重试，不推断数据状态，先重新执行只读检查并检查数据库。

数据库锁不是停止业务流量、跨系统事务或对抗数据库所有者的防护。已存在的授权流程及读取操作可能并发，因此仍要求离线维护。数据库日志、旧备份、WAL、物理页面或进程内存不因逻辑迁移自动擦除，本切片不承诺内存零化或安全删除。

## 4. 验收证据

新增明确命名的真实二进制集成测试，使用专用随机 PostgreSQL 库和受保护的合成密钥/加密密码文件。测试覆盖：

- 无确认参数、隐式 dotenv 和 ambient PostgreSQL 路由覆盖拒绝。
- 只读检查不改变数据、目标库/预期计数/失败 SQLx 账本不匹配拒绝、并发 Provider 写锁拒绝。
- 第二条记录注入异常；非事务测试探针证实第一条 UPDATE 确实执行，随后 Provider、策略、账户与用户行的指纹完全恢复。
- 历史超长值、错误密钥及损坏已有密文拒绝，不写任何部分结果。
- 成功迁移后逐条认证解密比对原始合成明文，禁用 Provider 状态与账户关联保持，版本推进，已有密文字节与版本不变。
- 重复执行零转换、指纹不变；独立空库显式启用策略并幂等重跑。

历史验收曾使用 `scripts/check_oauth_provider_migration.py` 管理随机数据库生命周期。该 Python 入口已移除；当前 Rust 数据库测试自行创建和清理隔离数据库。本文中的旧命令不可再执行，且不属于 3.0 fresh install 的 K0/K1 验收范围。

生产迁移、实际运行时停机、远程 TLS、生产角色下的全部权限、密文备份恢复、容量边界 1024 条的压力及提交应答丢失故障注入尚未完成实测。[事务轮换](OAUTH_PROVIDER_CREDENTIAL_ROTATION.md) 已随 PR #41 通过 PR CI、Rebase 合并及独立 main CI；密文跨轮换逻辑备份恢复已通过本地 PostgreSQL 18.3 和 PR #44 PostgreSQL 17 完整 CI 并合并，独立 main CI 已通过。SQLx ledger 验证和 RLS 设置是本模块实现，不能把既有库存 RLS 测试误报为本模块独立角色专项。
