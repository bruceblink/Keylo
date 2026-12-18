# Keylo 端到端使用手册

本文档给出一条从零开始的完整使用路径，覆盖：

1. 准备配置、数据库、Redis 和 RSA 密钥
2. 启动 Keylo 并确认管理客户端可用
3. 获取管理 Token，管理管理客户端
4. 配置 RBAC：权限、角色、角色权限关系
5. 创建/开通用户并绑定角色
6. 用户登录、自助接口与受保护接口验证
7. 注册服务客户端并申请 `service_access` Token
8. 使用服务 Token 做用户 Token 内省
9. 验证轻量发现配置与第三方接入模板

建议阅读顺序：

- 这份文档负责“怎么一步步用起来”
- [API 参考](../reference/API_REFERENCE.md) 负责完整接口定义
- [多客户端 RBAC 集成](../integrations/MULTI_CLIENT_RBAC_INTEGRATION.md) 负责多客户端权限建模建议
- [密文配置](../operations/SECRET_ENCRYPTION.md) 负责统一密文配置格式和多语言解密说明
- [集成样例目录](../integrations/README.md) 提供 Spring、Node、Go、Rust 接入模板

---

## 1. 环境准备

### 1.1 配置 `.env`

从 `.env.example` 复制：

```bash
cp .env.example .env
```

Windows PowerShell：

```powershell
Copy-Item .env.example .env
```

确保以下关键配置可用（示例）：

```env
# Host development uses the migration role. Compose keylo uses keylo_runtime internally.
DATABASE_URL=postgres://keylo_migrator@localhost:5432/keylo
DATABASE_PASSWORD_ENC_FILE=./.secrets/.database_password.enc
DATABASE_PASSWORD_KEY_FILE=./.secrets/.database_password.key
REDIS_HOST=127.0.0.1
REDIS_PORT=63790
REDIS_USERNAME=keylo
REDIS_PASSWORD_ENC_FILE=./.secrets/.redis_password.enc
REDIS_PASSWORD_KEY_FILE=./.secrets/.redis_password.key
JWT_KEY_ID_PATH=./keys/key-id
JWT_PRIVATE_KEY_PATH=./keys/private.pem
JWT_PUBLIC_KEY_PATH=./keys/public.pem
ALLOW_IN_MEMORY_FALLBACK=false

# 管理客户端 ID。ADMIN_CLIENT_SECRET 可选；未配置时在首次 setup 页面录入。
ADMIN_CLIENT_ID=cli-admin-root
```

### 1.2 生成 RSA 密钥

Keylo 在缺少 RSA 密钥配置时会自动生成并持久化随机 RSA 密钥对。生产环境建议提前生成、挂载并备份固定密钥：

```bash
python -m pip install cryptography
python scripts/secret_tool.py generate-rsa
```

Linux 服务器推荐进一步限制权限：

```bash
chmod 600 keys/private.pem
chmod 644 keys/public.pem
```

### 1.3 启动依赖

```bash
mkdir -p .secrets
python -m pip install cryptography
python scripts/secret_tool.py generate-deployment --keep-database-plain
docker compose up -d postgres redis
```

如果需要自定义数据库密码，先写入 `.secrets/.database_password`，再执行 `generate-deployment --keep-database-plain`。仓库自带的 PostgreSQL 容器首次初始化需要读取 `.secrets/.database_password`，并使用 `.secrets/.database_runtime_password` 创建运行身份。两个文件都要保留到确认数据库卷初始化完成；如果后续不再创建新卷，才可以按备份策略删除明文文件。

Redis 默认不暴露到宿主机，只允许 Keylo 通过 Compose 内部网络访问。启动前需要准备 `.secrets/.redis.acl`、`.secrets/.redis_password.enc` 和 `.secrets/.redis_password.key`。

推荐用工具一次生成 Redis ACL hash、AES key 和 Redis 密码密文，过程中不会写入明文密码文件：

```bash
python scripts/secret_tool.py generate-redis
```

`.secrets/.redis.acl` 存 hash：

```text
user default off
user keylo on #<sha256-password-hex> ~keylo:* +@read +@write +@connection +info
```

`.secrets/.redis_password.enc` 存 AES-GCM 密文密码，`.secrets/.redis_password.key` 存解密 key。Keylo 启动时读取 `REDIS_HOST` / `REDIS_PORT` / `REDIS_USERNAME`，并在内存中解密 Redis 密码后连接 Redis。

如果 Keylo 也在 Compose 中运行，`docker-compose.yml` 会把这两个文件挂载为 Docker secret。 如果你在宿主机上运行 `cargo run`，用本地开发 override 暴露 Redis 到回环地址：

```bash
docker compose -f docker-compose.yml -f docker-compose.dev.yml up -d postgres redis
```

本机 `.env` 使用 `REDIS_HOST=127.0.0.1`、`REDIS_PORT=63790`、`REDIS_PASSWORD_ENC_FILE=./.secrets/.redis_password.enc`、`REDIS_PASSWORD_KEY_FILE=./.secrets/.redis_password.key`。如果要连接测试环境 Redis，只改 `REDIS_HOST` / `REDIS_PORT` 即可，不需要重新生成密文。

### 1.4 启动 Keylo

```bash
cargo run
```

启动后默认地址：`http://127.0.0.1:2345`

如果使用 Docker Compose 从源码运行 Keylo（仅本地开发/验证），先按 [生产部署手册](../operations/DEPLOYMENT.md) 准备 Compose 必需的 OIDC_PUBLIC_ISSUER 和 MFA_SECRET_KEY：

```bash
docker compose up -d --build
docker compose logs -f keylo
```

正式生产部署及升级请使用已验收的 GHCR 镜像 digest，见 [生产部署手册](../operations/DEPLOYMENT.md)，不要删除数据库或 Redis 持久卷。

Keylo 会在启动早期校验数据库 URL、Token 时长等关键配置；缺少 RSA 密钥配置时会自动生成并持久化密钥文件。只有本地临时调试且明确接受数据库能力不可用时，才设置 `ALLOW_IN_MEMORY_FALLBACK=true`；该模式仍会校验基础配置。

### 1.5 启动后检查

至少确认日志中出现：

- `Database migrations completed`
- `Default clients seeded`
- `Database initialized successfully`

使用 Compose 时，先确认 `keylo-migrate` 已成功退出，再确认 `keylo` 使用 `keylo_runtime` 启动。运行服务不执行 SQLx DDL。

如出现：

- `Invalid startup configuration`
  - 检查密钥目录是否可写，或显式配置 `JWT_PRIVATE_KEY_PATH` / `JWT_PUBLIC_KEY_PATH`。
  - 数据库模式下检查 `DATABASE_URL`。
  - 生产环境检查 Redis 密码密文配置。

`/readyz` 返回 `503` 时优先查看 `error_code` 和 `next_action`：它们会说明是数据库未配置、数据库/Redis 未就绪还是首次 setup 未完成；底层连接错误仍只记录在服务日志中。

首次未完成 setup 时，访问 `http://127.0.0.1:2345/setup` 完成初始化。若 `.env` 已配置 `ADMIN_CLIENT_SECRET`，页面可直接使用配置值初始化；若未配置，则需要在页面输入新的 `Admin Client Secret`。密钥只会以哈希形式写入数据库。

### 1.6 读取轻量发现配置

第三方服务建议先读取 Keylo 的轻量发现配置，获取 `issuer`、JWKS、内省和 token 端点：

```bash
curl -s http://127.0.0.1:2345/.well-known/keylo-configuration
```

该接口不是完整 OIDC discovery 文档，而是 Keylo 面向轻量统一鉴权/授权中心的稳定集成契约。下游服务可用其中的 `jwks_uri` 做本地验签，用 `supported_claims` 和 `supported_audiences` 做接入自检。

---

## 2. 获取管理 Token（管理客户端）

> `POST /v1/auth/token` 是用户登录。
> 管理客户端必须使用 `POST /v1/admin/token`。

```bash
curl -s -X POST http://127.0.0.1:2345/v1/admin/token \
  -H "Content-Type: application/json" \
  -d '{
    "client_id":"cli-admin-root",
    "client_secret":"replace-with-strong-admin-secret"
  }'
```

响应会返回：

- `access_token`（管理接口调用使用）
- `refresh_token`（用于 `/v1/auth/refresh`）

后续命令统一使用：

```bash
export ADMIN_TOKEN="<上一步 access_token>"
export ADMIN_REFRESH_TOKEN="<上一步 refresh_token>"
```

PowerShell：

```powershell
$env:ADMIN_TOKEN = "<上一步 access_token>"
$env:ADMIN_REFRESH_TOKEN = "<上一步 refresh_token>"
```

如需刷新管理 Token：

```bash
curl -s -X POST http://127.0.0.1:2345/v1/auth/refresh \
  -H "Content-Type: application/json" \
  -d '{"refresh_token":"'"${ADMIN_REFRESH_TOKEN}"'"}'
```

刷新成功后旧 `ADMIN_REFRESH_TOKEN` 会被原子消费，不能再次使用。请用响应中的新 `refresh_token` 替换本地保存值。

---

## 3. 管理客户端的维护方式

首次 setup 初始化会根据页面提交或 `.env` 配置的 `ADMIN_CLIENT_ID` / `Admin Client Secret` 创建一个管理客户端。

如果需要给其他后台系统单独分配管理客户端，可以继续通过管理接口维护。

### 3.1 创建额外的管理客户端

```bash
curl -s -X POST http://127.0.0.1:2345/v1/admin/clients \
  -H "Authorization: Bearer ${ADMIN_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "client_id":"ops-console",
    "client_secret":"OpsConsole#123",
    "name":"Ops Console",
    "description":"operations admin console",
    "active":true
  }'
```

### 3.2 查询和轮换管理客户端密钥

```bash
curl -s -H "Authorization: Bearer ${ADMIN_TOKEN}" \
  http://127.0.0.1:2345/v1/admin/clients

curl -s -X POST http://127.0.0.1:2345/v1/admin/clients/ops-console/rotate-secret \
  -H "Authorization: Bearer ${ADMIN_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"new_secret":"OpsConsole#456"}'
```

如果省略 `new_secret`，Keylo 会生成新密钥并在响应的 `new_secret` 字段中一次性返回；如果请求体提供了 `new_secret`，响应不会回显明文。

---

## 4. 配置 RBAC：权限、角色、绑定

### 4.1 创建权限

```bash
curl -s -X POST http://127.0.0.1:2345/api/rbac/permissions \
  -H "Authorization: Bearer ${ADMIN_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"name":"ssc.camera.read","description":"读取摄像头"}'

curl -s -X POST http://127.0.0.1:2345/api/rbac/permissions \
  -H "Authorization: Bearer ${ADMIN_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"name":"ssc.camera.write","description":"编辑摄像头"}'

curl -s -X POST http://127.0.0.1:2345/api/rbac/permissions \
  -H "Authorization: Bearer ${ADMIN_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"name":"ssc.user.read","description":"读取用户信息"}'
```

### 4.2 创建角色

```bash
curl -s -X POST http://127.0.0.1:2345/api/rbac/roles \
  -H "Authorization: Bearer ${ADMIN_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"name":"ssc_dispatcher","description":"调度角色"}'

curl -s -X POST http://127.0.0.1:2345/api/rbac/roles \
  -H "Authorization: Bearer ${ADMIN_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"name":"ssc_viewer","description":"只读查看角色"}'
```

### 4.3 给角色绑定权限

先查询权限与角色 ID：

```bash
curl -s -H "Authorization: Bearer ${ADMIN_TOKEN}" \
  http://127.0.0.1:2345/api/rbac/permissions

curl -s -H "Authorization: Bearer ${ADMIN_TOKEN}" \
  http://127.0.0.1:2345/api/rbac/roles
```

然后批量绑定，例如把 `ssc_dispatcher` 绑定读写权限，把 `ssc_viewer` 绑定只读权限：

```bash
curl -s -X POST http://127.0.0.1:2345/api/rbac/roles/<ROLE_ID>/permissions/batch \
  -H "Authorization: Bearer ${ADMIN_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"permission_ids":["<PERM_ID_READ>","<PERM_ID_WRITE>"]}'
```

### 4.4 验证角色权限绑定结果

```bash
curl -s -H "Authorization: Bearer ${ADMIN_TOKEN}" \
  http://127.0.0.1:2345/api/rbac/roles/<ROLE_ID>/permissions
```

---

## 5. 配置用户并分配角色

推荐使用原子开通接口：`/v1/admin/users/provision`

```bash
curl -s -X POST http://127.0.0.1:2345/v1/admin/users/provision \
  -H "Authorization: Bearer ${ADMIN_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "username":"alice",
    "email":"alice@example.com",
    "password":"Alice#12345",
    "role_names":["ssc_dispatcher"]
  }'
```

如果你已经有用户，也可以拆分成“创建用户 + 绑定角色”两步：

```bash
curl -s -X POST http://127.0.0.1:2345/v1/admin/users \
  -H "Authorization: Bearer ${ADMIN_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "username":"bob",
    "email":"bob@example.com",
    "password":"Bob#12345",
    "active":true
  }'

curl -s -X POST http://127.0.0.1:2345/api/rbac/users/<USER_ID>/roles/batch \
  -H "Authorization: Bearer ${ADMIN_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"role_ids":["<ROLE_ID>"]}'
```

查看用户最终权限并集：

```bash
curl -s -H "Authorization: Bearer ${ADMIN_TOKEN}" \
  http://127.0.0.1:2345/v1/admin/users/<USER_ID>/effective-permissions
```

---

## 6. 用户登录与访问

### 6.1 用户登录

```bash
curl -s -X POST http://127.0.0.1:2345/v1/auth/token \
  -H "Content-Type: application/json" \
  -d '{
    "client_id":"alice",
    "client_secret":"Alice#12345"
  }'
```

```bash
export USER_TOKEN="<用户 access_token>"
```

### 6.2 查看当前 claims

```bash
curl -s -H "Authorization: Bearer ${USER_TOKEN}" \
  http://127.0.0.1:2345/v1/auth/me
```

### 6.3 用户自助修改密码

```bash
curl -s -X POST http://127.0.0.1:2345/v1/user/change-password \
  -H "Authorization: Bearer ${USER_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "old_password":"Alice#12345",
    "new_password":"Alice#12345-New"
  }'
```

### 6.4 使用托管账户恢复页面

启用 SMTP 后，邮箱验证和密码恢复邮件会包含同源的一次性链接：

- 邮箱验证：`/account/email-verification#token=...`
- 密码恢复：`/account/password-reset#token=...`

直接打开链接即可完成操作。页面会先清除 URL fragment，再调用现有确认 API；token 不会写入 query string、浏览器持久化存储或审计记录。密码恢复申请也可以直接打开 `/account/password-reset`，输入邮箱或用户名；无论账户是否存在，页面都会显示相同的申请结果。

通过标准 OIDC 客户端登录时，可以点击 Keylo 登录页的 `Forgot your password?`。恢复页在独立标签打开，不接收原授权请求参数；恢复完成后返回原登录标签，使用新密码登录，再确认客户端授权。不要把授权 URL、账号或 token 追加到恢复链接中。

页面需要 `web` 前端构建产物；开发期可以运行：

```powershell
cd web
npm ci
npm run build
```

密码恢复成功后，首次登录 token 可能带有 `password_change_required=true`；按下节的自助改密流程完成首次改密。

开发者可以从 `web` 运行两组独立的浏览器回归：

```powershell
cd web
npm ci
npx playwright install chromium
npm run test:e2e
npm run test:e2e:real
```

`test:e2e` 使用受控 API 响应检查页面交互。`test:e2e:real` 需要本机 Docker、Node.js 和 Rust 工具链；它构建前端及 Keylo，在随机 loopback 端口启动独立 `postgres:17-alpine` 和 `axllent/mailpit:v1.21.8`，通过真实 HTTP、SMTP 和 Chromium 检查邮箱验证、密码恢复、重复使用拒绝、新密码登录和 OIDC 恢复入口。测试只创建合成账户，不读取当前部署的数据或配置。

启动、readiness 和测试均有超时。成功或失败后，入口停止本轮 Keylo 进程、移除本轮容器及匿名卷，并删除临时密钥。失败输出只报告固定阶段；真实链路测试不保存 trace、视频、截图或敏感页面内容。不要为此测试开启含密码或 token 的产物。Mailpit 结果不代表外部 SMTP 服务验证。

需要可见浏览器验收时运行 `npm run test:e2e:real -- --serve`，按输出的本机地址打开页面；完成后按 Ctrl+C 清理。该模式只启动服务，不运行回归，不作为测试通过证据。

### 6.5 访问受保护示例

```bash
curl -s -H "Authorization: Bearer ${USER_TOKEN}" \
  http://127.0.0.1:2345/protected
```

---

## 7. 配置服务客户端（Service-to-Service）

### 7.1 注册服务客户端（管理员）

```bash
curl -s -X POST http://127.0.0.1:2345/v1/admin/services \
  -H "Authorization: Bearer ${ADMIN_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "service_id":"agileboot-admin",
    "service_secret":"AgileBootSvc#123",
    "name":"AgileBoot Admin",
    "description":"agileboot backend service client",
    "allowed_scopes":["read","user.read"],
    "allowed_audiences":["admin-backend"],
    "integration_type":"internal",
    "introspection_allowed":true,
    "token_ttl_seconds":900,
    "owner":"Platform Team",
    "contact":"platform@example.com"
  }'
```

服务注册输入约束：

- `allowed_scopes` 与 `allowed_audiences` 至少包含一个值。
- 列表项会自动 trim、去重并排序。
- 列表项不能包含空白字符；多个 scope 必须写成数组多项，不要写成 `"read write"`。
- `allowed_audiences` 可使用 `*`；`allowed_scopes` 不允许 `*`。
- `token_ttl_seconds` 为空时使用全局 `SERVICE_TOKEN_EXPIRY_SECONDS`。

### 7.2 查询和维护服务客户端

```bash
curl -s -H "Authorization: Bearer ${ADMIN_TOKEN}" \
  http://127.0.0.1:2345/v1/admin/services

curl -s -H "Authorization: Bearer ${ADMIN_TOKEN}" \
  http://127.0.0.1:2345/v1/admin/services/agileboot-admin

curl -s -X POST http://127.0.0.1:2345/v1/admin/services/agileboot-admin/rotate-secret \
  -H "Authorization: Bearer ${ADMIN_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"new_secret":"AgileBootSvc#456"}'
```

服务密钥轮换同样遵循一次性返回规则：只有省略 `new_secret` 且由服务端生成时，响应才包含明文 `new_secret`。

### 7.3 申请服务 Token

```bash
curl -s -X POST http://127.0.0.1:2345/v1/service/token \
  -H "Content-Type: application/json" \
  -d '{
    "service_id":"agileboot-admin",
    "service_secret":"AgileBootSvc#123",
    "audience":"admin-backend",
    "scope":"read"
  }'
```

```bash
export SERVICE_TOKEN="<service_access_token>"
```

### 7.4 使用服务 Token 内省用户 Token

```bash
curl -s -X POST http://127.0.0.1:2345/v1/auth/introspect \
  -H "Authorization: Bearer ${SERVICE_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"token":"'"${USER_TOKEN}"'"}'
```

### 7.5 使用服务 Token 内省其他服务 Token

```bash
curl -s -X POST http://127.0.0.1:2345/v1/service/introspect \
  -H "Authorization: Bearer ${SERVICE_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"token":"'"${SERVICE_TOKEN}"'"}'
```

---

## 8. 完整验收清单

建议至少做以下验证：

1. 管理客户端可以成功调用 `/v1/admin/token`
2. 可以创建权限、角色，并看到角色权限列表
3. 可以通过 `/v1/admin/users/provision` 创建用户并分配角色
4. 普通用户可以通过 `/v1/auth/token` 登录并调用 `/v1/auth/me`
5. 服务客户端可以成功申请 `service_access` token
6. `/v1/auth/introspect` 能使用服务 token 正常内省用户 token
7. 轻量发现接口 `/.well-known/keylo-configuration` 可正常访问
8. JWKS 接口 `/.well-known/jwks.json` 可正常访问
9. 第三方服务可按 [集成样例目录](../integrations/README.md) 完成本地验签接入

---

## 9. 常见问题

1. `wrong_credentials` + 日志 `User not found: cli`
   - 原因：把管理客户端拿去调用了 `/v1/auth/token`。
   - 处理：改用 `/v1/admin/token`。

2. 启动告警 `No active admin client found ...`
   - 检查是否已经完成 `/setup` 初始化。
   - 检查 `clients` 表里目标客户端是否 `active=true` 且 `is_admin_client=true`。

3. migration 校验失败（`previously applied but has been modified`）
   - 不要修改已执行 migration；请恢复原文件或重置数据库后重新迁移。

4. Docker 中日志显示 `Environment: development`
   - 检查 Compose 实际传入的 `ENVIRONMENT`。
   - 检查服务器是否用了另一份 `docker-compose.yml` 或 `.env` 覆盖。

5. `/readyz` 返回 `redis_invalid_config`
   - 检查 `REDIS_URL` 或 `REDIS_PASSWORD_ENC` / `REDIS_PASSWORD_ENC_FILE` 与对应解密 key 是否正确。
   - 修复配置后重启 Keylo，再重新检查 `/readyz`。

6. 容器启动后 `skipping automatic admin client seed`
   - 这是未在环境变量中提供自动 seed 凭据时的预期提示。
   - 首次部署请进入 `/setup` 初始化管理客户端。
