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
