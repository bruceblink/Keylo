# Keylo 部署手册

本手册适用于当前开发源码。当前源码使用 PostgreSQL 保存安全状态，镜像需要从对应源码构建。此变更尚无新版本 Release。已发布的 v3.0.0 保持原有依赖和模板，请使用 [v3.0.0 部署手册](https://github.com/bruceblink/Keylo/blob/v3.0.0/docs/operations/DEPLOYMENT.md)及同一 Tag 的脚本。

## 1. 部署边界

Compose 包含 `postgres`、`keylo-migrate` 和 `keylo`。PostgreSQL 首次初始化创建迁移身份和受限运行身份。迁移服务执行 SQLx 迁移并授予运行身份所需的表和序列权限。Keylo 使用运行身份启动，不执行迁移。

本手册提供源码构建和隔离验收步骤。生产使用前，须完成目标环境的镜像、网络、权限、备份恢复和安全验收。当前源码没有已签名的发布镜像。不要将本地构建结果标记为已发布产物。

## 2. 准备配置

在独立检出目录中核对源码提交、工作树和 Rust 工具链。准备新的数据库卷。旧版本数据库和部署备份只用于独立恢复原版本。

```bash
cp .env.example .env
python3 -m venv .venv
.venv/bin/python -m pip install cryptography
.venv/bin/python scripts/secret_tool.py generate-deployment --keep-database-plain
.venv/bin/python scripts/secret_tool.py generate-rsa
```

仅在全新环境生成密钥。已有环境必须恢复原密钥。保护 `.secrets`、`keys` 和配置文件。内置 PostgreSQL 首次初始化需要 `.secrets/.database_password` 和 `.secrets/.database_runtime_password`。保留并保护这两个文件，直到确认卷已初始化且不再需要重建。数据库密码密文和解密 key 必须与对应角色密码匹配。

在受保护的部署环境中设置 `ENVIRONMENT`、`OIDC_PUBLIC_ISSUER` 和 `MFA_SECRET_KEY`。生产 issuer 使用公开 HTTPS 地址。MFA 密钥保持稳定，并按实现要求提供。通过 `SECURITY_STATE_NAMESPACE` 设置安全状态命名空间，默认值为 `keylo`。连接同一数据库的实例必须使用相同值。

根据 [密文配置](SECRET_ENCRYPTION.md) 和 [JWT 密钥轮换](KEY_ROTATION.md)设置文件权限及备份。生产环境必须限制 PostgreSQL 宿主机端口访问。不要公开渲染后的 Compose 配置或日志。

## 3. 构建和启动

确认配置文件和密钥来源后，执行：

```bash
docker compose config --quiet
docker compose build keylo keylo-migrate
```

首次启动 Keylo 前，先准备下方安装覆盖配置和第 4 节的 Console 覆盖配置。第 4 节的启动命令会先等待 PostgreSQL 健康和迁移服务成功退出。失败时检查脱敏日志、数据库角色和迁移账本。

首次安装完成前，`/readyz` 可返回 `setup_incomplete`。限制安装期间的访问。将一次性安装凭据放在仓库外的受限文件中，通过 Compose 覆盖配置将文件挂载为 secret，并将 `KEYLO_INSTALLATION_CREDENTIAL_FILE` 设置为容器内路径。不要在命令参数或日志中写入凭据。通过同源 Console 的 `/setup` 完成安装。安装后撤下凭据挂载，重建 Keylo，并核验 `/readyz` 返回 200。

首次安装可使用以下覆盖配置。将文件保存为部署目录中的 `compose.install.yml`，通过受保护的环境提供凭据文件的绝对路径。

```yaml
services:
  keylo:
    environment:
      KEYLO_INSTALLATION_CREDENTIAL_FILE: /run/secrets/keylo_installation_credential
    secrets:
      - source: installation_credential
        target: keylo_installation_credential
secrets:
  installation_credential:
    file: ${KEYLO_INSTALLATION_CREDENTIAL_PATH:?Set an absolute path outside the repository}
```

```bash
docker compose -f docker-compose.yml -f compose.install.yml -f compose.console.yml config --quiet
```

第 4 节使用两个覆盖文件一起启动 Keylo 和 Console。启动前不要单独启动不带安装凭据的 Keylo。安装凭据只在首次安装期间挂载。

## 4. Console 和同源代理

Console 独立构建和部署。使用与当前 Keylo OpenAPI 配对并经过验证的 Console 版本。通过同一 HTTPS 来源访问 Console 和 API。将 `/api/v1` 及其子路径转发至 Keylo。按启用的协议转发 OIDC 发现、JWKS、令牌、授权、密码恢复和邮箱验证路径。

可将以下覆盖配置保存为 `compose.console.yml`。将 `KEYLO_CONSOLE_IMAGE` 设置为已核验的配对镜像引用。外层 HTTPS 代理通过回环端口访问 Console。

```yaml
services:
  console:
    image: ${KEYLO_CONSOLE_IMAGE:?Set the verified Console image}
    restart: unless-stopped
    ports:
      - "127.0.0.1:8080:8080"
    environment:
      KEYLO_API_ORIGIN: http://keylo:2345
    networks:
      - keylo_public_network
```

```bash
docker compose -f docker-compose.yml -f compose.install.yml -f compose.console.yml up -d --no-build keylo console
docker compose -f docker-compose.yml -f compose.install.yml -f compose.console.yml ps -a
curl -fsS http://127.0.0.1:2345/healthz
curl -fsS http://127.0.0.1:2345/api/v1/bootstrap
```

确认 PostgreSQL 健康、`keylo-migrate` 已退出且退出码为 0，bootstrap 返回 `setup_required`，再通过 Console 完成安装。安装成功后移除安装覆盖文件，保留 Console 配置并重建 Keylo。

```bash
docker compose -f docker-compose.yml -f compose.console.yml up -d --no-build --force-recreate --no-deps keylo
docker compose -f docker-compose.yml -f compose.console.yml restart console
curl -fsS http://127.0.0.1:2345/readyz
curl -fsS http://127.0.0.1:2345/api/v1/bootstrap
```

确认 readiness 返回 200 且 bootstrap 返回 `ready`。若检查失败，限制访问并检查脱敏日志。

外层代理将页面请求交给 Console，将 `/v1/oidc/authorize`、`/v1/oidc/login`、`/v1/oidc/consent`、`/v1/auth/password-reset/request`、`/v1/auth/password-reset/confirm` 和 `/v1/auth/email-verification/confirm` 转发至 Keylo。按实际使用的协议转发其公开端点。Console 的 API 代理负责将 `/api/v1` 请求转发至 Keylo。

代理须保留方法、路径、查询、请求体、Cookie、`Accept`、`Set-Cookie` 和 `Location`。静态页面回退规则不得接管 API 或协议请求。核验浏览器登录、退出和会话。将 `CORS_ALLOWED_ORIGINS` 和公开 issuer 配置为实际允许的来源。

## 5. 验收与发布产物

- 核对 PostgreSQL 版本、迁移结果、运行角色权限和数据库备份。运行角色不得拥有建表、截断表或绕过行级安全策略的权限。
- 使用默认角色名称时，可通过数据库容器核对角色属性和权限。自定义运行角色时替换查询中的角色名。预期各布尔值均为 false。
- 确认 `/healthz`、`/readyz` 返回 200。验证登录、MFA、JWT/JWKS、OIDC、授权、撤销和审计。验证数据库故障时安全操作拒绝继续。
- 使用隔离数据库执行 [开发测试](../guides/DEVELOPMENT_TESTING.md) 和机器撤销验收。跨主机故障恢复须在目标环境单独验证。
- 发布镜像须按 [Release 规范](RELEASE_POLICY.md)核对源码 SHA、架构、镜像 digest、Cosign 签名身份、SBOM、provenance 和资产校验和。只有验签并完成环境验收的镜像才能用于生产。当前源码构建不提供这些发布证据。

```bash
docker compose exec -T postgres sh -c '
  PGPASSWORD="$(cat /run/secrets/.database_password)" psql -U keylo_migrator -d keylo -X -v ON_ERROR_STOP=1 -c "
    SELECT rolsuper, rolcreatedb, rolcreaterole, rolbypassrls, rolinherit,
      has_schema_privilege(rolname, '\''public'\'', '\''CREATE'\'') AS can_create,
      has_table_privilege(rolname, '\''public.machine_revocation_stream'\'', '\''TRUNCATE'\'') AS can_truncate,
      has_table_privilege(rolname, '\''public._sqlx_migrations'\'', '\''INSERT'\'') AS can_write_migrations
    FROM pg_roles WHERE rolname = '\''keylo_runtime'\'';"
'
```

发布后使用实际 Tag 和发行页记录的镜像 digest 验签。将 `KEYLO_IMAGE` 设置为包含 digest 的镜像引用，将 `RELEASE_TAG` 设置为已核验的发布 Tag。

```bash
cosign verify "$KEYLO_IMAGE" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity "https://github.com/bruceblink/Keylo/.github/workflows/release.yml@refs/tags/$RELEASE_TAG"
```

## 6. 备份和恢复

备份 PostgreSQL 数据、SQLx 迁移账本、JWT/MFA 密钥、数据库凭据及配置。按权限保护备份，在隔离环境验证恢复。保留与恢复点匹配的镜像和 Console 配置。

恢复前停止写入并评估恢复点之后的数据损失。恢复到独立环境，核验迁移账本、角色、登录、撤销记录和各实例的重放状态。旧二进制不得连接不兼容的新库。失败时保留脱敏诊断和原备份，按已验证的恢复点恢复原部署。

禁止在生产环境执行 `docker compose down -v`、删除迁移账本或在没有备份时重新初始化数据库。scratch 容器不提供 Shell，使用宿主机 Docker 和 HTTP 探针排障。
