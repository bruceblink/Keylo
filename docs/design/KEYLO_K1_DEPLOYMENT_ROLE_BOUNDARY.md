# K1 部署数据库角色边界

本文记录 K1 阶段的历史设计与验收范围。当前开发源码已使用 PostgreSQL 保存安全状态。现行部署和配置见 [部署手册](../operations/DEPLOYMENT.md)与[环境变量](../reference/ENVIRONMENT_VARIABLES.md)。

状态：已实现隔离部署路径，已完成本机 PostgreSQL 17 Docker Compose 验收。该证据不等同于真实生产实例验收，也不覆盖旧数据卷的角色转换。

## 1. 名称和职责

| 名称 | 类型 | 职责 | 排除项 |
| --- | --- | --- | --- |
| `keylo_migrator` | PostgreSQL 登录角色 | 执行 SQLx 迁移、初始化数据和运行角色授权 | 不作为长期 HTTP 服务身份 |
| `keylo_runtime` | PostgreSQL 登录角色 | 运行 Keylo 业务 SQL | 不执行 DDL、迁移账本写入、`TRUNCATE` 或角色管理 |
| `keylo-migrate` | 一次性 Compose 服务 | 在 `keylo` 启动前调用 `keylo migrate` | 不监听 HTTP，不替代生产服务 |
| `keylo` | 长期 Compose 服务 | 使用 `keylo_runtime` 提供 HTTP 服务 | 不运行迁移 |

## 2. 启动流程

1. 新 PostgreSQL 数据卷由 `docker/postgres-init/01-create-runtime-role.sh` 创建 `keylo_runtime`。该脚本读取部署目录中的运行身份明文密码，仅用于初始角色创建。
2. `keylo-migrate` 读取迁移身份密文和 key，连接 `keylo_migrator`，运行 SQLx 迁移和初始化数据。
3. 迁移完成后，应用使用迁移身份授予运行身份的 schema usage、业务表 DML、序列使用权限，并撤回迁移账本写入、`TRUNCATE`、`REFERENCES`、`TRIGGER` 和默认 DDL 权限。
4. `keylo` 读取运行身份密文和 key，设置 `RUN_DATABASE_MIGRATIONS=false`，只检查迁移账本处于最新状态，然后进入服务启动流程。

`keylo` 依赖 `keylo-migrate` 成功退出。迁移失败时，运行服务不会启动。

## 3. 权限验收

隔离 Compose 检查器执行真实网络密码登录和负向操作：

- 查询角色属性，确认运行身份为 `NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS`。
- 核对 `public` schema usage、业务表 `SELECT/INSERT/UPDATE/DELETE` 和序列 `USAGE/SELECT/UPDATE`。
- 核对运行身份没有 `CREATE`、`TRUNCATE` 和 `_sqlx_migrations` 写权限。
- 使用运行身份实际执行 `CREATE TABLE` 和 `TRUNCATE public.users`，两项都必须失败。

执行入口：

```sh
python3 scripts/check_production_compose.py --image keylo-local:dev
```

该检查器使用临时 Compose 项目、临时卷、PostgreSQL 17 Alpine 和合成密钥。退出时会删除临时项目和卷。

## 4. 现有限制和回滚边界

- PostgreSQL 官方镜像只在新数据目录执行 `/docker-entrypoint-initdb.d`。本源码的全新安装使用独立数据库卷。
- 恢复时使用与备份匹配的角色、配置和版本。生产权限及恢复须在目标环境单独验证。
- 当前运行时通过 PostgreSQL 保存安全状态。角色分离的隔离结果不表示生产部署已验收。
