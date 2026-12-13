# 历史 OAuth 上游凭据盘点（R16-B2）

适用于 PostgreSQL 17+ 的隔离备份恢复库，当前仅支持 `public.user_oauth_accounts` 原始普通表。该工具不是在线管理 API，不连接生产数据库，不执行清理、上游撤销、迁移或密钥轮换。R16-B1 已停止新增留存，历史凭据仍可能存在于数据库、备份、WAL 和外部系统。

## 安全前提

- 在隔离环境恢复经授权的快照，确认服务地址、端口、数据库名和快照日期。不要直接连接生产库，也不要把生产库通过本地端口转发给盘点工具；回环地址不能证明数据库身份。
- 由维护者在隔离恢复库准备专用非所有者、非特权登录角色。不得有表或列写权限、角色管理、复制、BYPASSRLS 或超级用户权限；仅授予连接、schema USAGE 及下列三个列级 SELECT 权限。不授予其他凭据表访问权限。工具额外拒绝具有目标表写权限的角色，并关闭静默 RLS 过滤；不替代整个数据库权限审计。
- 需要 Python 3 和 PostgreSQL `psql` 客户端，使用绝对路径的私有 passfile（权限 0600）。禁止把数据库密码写进命令参数、文档、报告或 Git。允许临时 PGPASSWORD，但与 PGPASSFILE 互斥；执行后清除环境变量。
- 运行工具时明确确认快照。工具只接受字面回环地址、明确端口及简单数据库/角色名，不继承 DATABASE_URL、PGSERVICE、PGOPTIONS 等隐式连接配置。

隔离环境中由数据库管理员执行以下授权模板（先创建独立角色并以安全方式设置密码，替换 SNAPSHOT_DB 和 INVENTORY_READER）：

```sql
GRANT CONNECT ON DATABASE SNAPSHOT_DB TO INVENTORY_READER;
GRANT USAGE ON SCHEMA public TO INVENTORY_READER;
GRANT SELECT (access_token, refresh_token, token_expires_at)
  ON public.user_oauth_accounts TO INVENTORY_READER;
```

```bash
unset PGPASSWORD
export PGHOST=127.0.0.1
export PGPORT=55432
export PGDATABASE=keylo_snapshot
export PGUSER=inventory_reader
export PGPASSFILE=/absolute/private/path/pgpass
python3 scripts/oauth_credential_inventory.py --confirm-snapshot
unset PGPASSFILE PGHOST PGPORT PGDATABASE PGUSER
```

## 输出契约

成功仅输出一个 JSON 对象，schema_version 为 1。所有计数为非负整数，使用单一 REPEATABLE READ READ ONLY 事务、单个聚合 SELECT 和固定表名；statement_timeout 15 秒，lock_timeout 3 秒，客户端 30 秒。错误非零退出，无部分报告、连接异常原文、凭据或账户值。

- total_accounts：账户总数；with_any_token：含至少一个非 NULL 凭据的账户数。
- access_only、refresh_only、both_tokens、neither_token：四个互斥且覆盖全部账户的分区。空字符串属于非 NULL 留存。
- empty_access_token、empty_refresh_token、with_any_empty_token：空字符串留存及并集。
- with_expiry、expiry_with_token、expiry_without_token：历史 expiry 非空总数及与凭据是否存在的交叉计数。
- 不返回用户名、邮箱、账户标识、provider secret、token 或具体 expiry。不能由计数或 expiry 推断凭据是否有效、可撤销、未泄露或已安全删除。即使为零，备份、WAL、日志及上游授权仍需单独评估。

## 验收与后续决策

单元测试：`python3 -m unittest discover -s scripts -p test_oauth_credential_inventory.py`。真实 PostgreSQL 测试入口为 `scripts/check_oauth_inventory_postgres.py`，只对专用一次性测试服务执行；明确提供 KEYLO_INVENTORY_FIXTURE_PORT 与 KEYLO_INVENTORY_FIXTURE_PASSWORD 后使用 `--confirm-disposable-server`。该测试创建随机命名数据库与角色、只插入合成记录，清理自己成功创建的资源，不使用现有业务数据库。CI 复用原 PostgreSQL 17 服务，不增加常驻服务。

盘点完成不等于历史数据处置获批。清理前需核实外部消费者、上游撤销能力和范围、备份与日志保留政策、恢复演练以及旧运行时回滚会重新留存凭据的风险。任何生产迁移、批量删除、真实撤销、保留期限和 provider client secret 加密均为后续独立切片。

## 历史数据处置决策与合成恢复演练（后续候选）

本节是决策前的技术演练，不是生产清理手册。默认继续保持 R16-B1 不新增凭据的行为；不得因盘点报告非零或已过期自动删除历史数据。当前未确定生产保留期限，也未核实外部消费者或 provider 撤销接口。

### 决策前必须具备的证据

- 有授权的隔离备份快照盘点报告、快照时间和版本；不把聚合计数当作实际凭据有效性证明。
- 核实仓库外 API/Rust 调用方、报表、ETL、备份和运维脚本是否依赖历史 token 或 expiry；由各责任方确认。仓库内正常路径已停止留存/读取不代表外部零依赖。
- 明确 provider 的撤销能力、撤销范围、业务影响及操作责任人。清空本地列不会使上游 token 失效；不得通过日志、报告或批量查询暴露实际值。
- 确认适用的保留政策及恢复目标，按授权进行实际备份恢复演练。WAL、历史备份、复制节点和日志可能仍保留值；逻辑置空不等于安全擦除，不能推断数据已完全消除。
- 单独审批生产处置范围、维护窗口、写入冻结、实际回滚和验收。恢复旧备份可能重新引入历史值；旧运行时可能重新写入，不得在未控制版本时宣布处置完成。provider client secret、Keylo 会话和 MFA 属于不同的数据类别，不纳入历史上游用户 token 的处置范围。

### 原生数据库合成演练

`scripts/check_oauth_disposition_rehearsal.py` 仅为测试程序，复用 CI 的专用 PostgreSQL 17 服务和原盘点测试的显式端口、密码变量。需要原生 psql、pg_dump、pg_restore；不允许传入现有数据库名，仅创建两个随机命名数据库和一个随机角色。与实际 Keylo SQL 迁移一致地建立空 schema，插入合成用户、账户、provider、Principal、会话及 MFA 记录；不执行应用启动或 SQLx 迁移账本验证。

验证明确回滚、注入事务失败、三列逻辑置空、关联及其他认证表指纹不变、重复处置不产生更新，以及原生逻辑备份在另一新数据库恢复原数据。最后模拟旧版写入并确认盘点能够发现重新留存，明确不是运行真实旧版二进制。备份仅含合成数据，临时目录和文件受限，结果只输出测试组状态，清理测试拥有的资源并检查 catalog 无残留。

这不是实际业务数据的恢复演练，不证明 WAL 安全擦除、真实上游撤销或生产恢复时间；不提供生产清理 CLI、SQLx 新迁移或自动删除规则。后续真实数据处置必须在上述证据齐备及明确审批后单独实施。

## 离线处置预审候选

[历史 OAuth 上游凭据处置离线预审](OAUTH_DISPOSITION_PREFLIGHT.md) 接收原始聚合盘点 JSON 与受控证据引用清单，独立核对计数、输入摘要、潜在受影响账户和缺失引用。即使所有引用形式齐全，仍不授权处置。当前代码仍向 OAuth 账户响应投影历史 token_expires_at；置空过期时间属于兼容性审查范围。此候选不提供生产清理或撤销命令。
