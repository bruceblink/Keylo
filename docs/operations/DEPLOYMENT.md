# Keylo 生产部署手册

适用范围是单实例 Keylo、PostgreSQL、Redis 和 linux/amd64 scratch 镜像。Keylo `v3.0.0`
配对 Console `v1.0.0`。本文描述部署和升级前检查。版本是否已发布、镜像 digest 和产物
摘要均以实际发行页及验收记录为准。生产部署和历史数据迁移须在目标环境单独验收。

历史稳定版本 [v2.2.0](https://github.com/bruceblink/Keylo/releases/tag/v2.2.0) 已发布。
历史预发布版本 [v3.0.0-rc.2](https://github.com/bruceblink/Keylo/releases/tag/v3.0.0-rc.2) 的已验收镜像 digest 为 `sha256:6396a7a5c95893b6369000491ce08ee5260d66ba659abea6312d1f09bdf033cb`。Tag、GHCR、SBOM、provenance、Cosign、GitHub Release 和本机 Docker 验收均有记录。

[v3.0.0-rc.3](https://github.com/bruceblink/Keylo/releases/tag/v3.0.0-rc.3) 于 2026-12-27 公开为预发布版本。源码为
`7bd18e24774ddca117e894b0ab8ff6fdb1aea9cd`，Git Tag 为未签名附注标签。GHCR linux/amd64
镜像 digest 为 `sha256:bf6db1735b572d11f34196797756f366785ef3db5da9e416b8488c4adb05ea02`。
v、无 v 和源码 SHA 标签一致，四个 Release 附件已核验，Cosign 本机验签通过。生产部署未执行。

原 `v3.0.0-rc.1` 发布准备已解除冻结，且未发布。不要按原准备说明部署或创建 Tag。请参见[原候选版升级说明](UPGRADE_3_0_0_RC_1.md)。该说明只记录历史准备范围。新版本必须满足 [Release 规范](RELEASE_POLICY.md)。

Keylo 镜像只提供 Rust 后端服务和 API。管理台和账户页面由独立的 [Keylo Console](https://github.com/bruceblink/keylo-console) 提供。生产 Compose 使用已验收的镜像 digest，不在目标主机重新构建。

本手册不承诺多实例滚动升级、arm64 或跨区域高可用。部署前请运行[生产部署前检查](DEPLOYMENT_PREFLIGHT.md)。

## 1. 选择发布产物

从实际 [Keylo v3.0.0 发行页](https://github.com/bruceblink/Keylo/releases/tag/v3.0.0)
下载六个资产。发行页未公开、版本或摘要不匹配时停止。以下命令在 Linux amd64
部署准备机执行，使用已核验的对应版本源码中的 `release_artifact_gate.py`。
不要使用 `latest`、候选标签或 main 作为发布证据。

```bash
set -euo pipefail
TAG=v3.0.0
REPO=bruceblink/Keylo
IMAGE=ghcr.io/bruceblink/keylo
gh release view "$TAG" --repo "$REPO" --json tagName,isDraft,isPrerelease,assets |
  jq -e --arg tag "$TAG" '
    .tagName == $tag and (.isDraft | not) and (.isPrerelease | not) and
    ([.assets[].name] | sort) == ([
      "keylo-3.0.0-linux-amd64", "SHA256SUMS", "keylo-artifact-manifest.json",
      "keylo-sbom.json", "keylo-provenance.json", "keylo-signature.json"
    ] | sort)'
SOURCE_SHA=$(gh api "repos/$REPO/commits/$TAG" --jq .sha)
[[ "$SOURCE_SHA" =~ ^[0-9a-f]{40}$ ]]
ASSETS=$(mktemp -d)
gh release download "$TAG" --repo "$REPO" --dir "$ASSETS"
(
  cd "$ASSETS"
  diff -u \
    <(printf '%s\n' keylo-3.0.0-linux-amd64 keylo-artifact-manifest.json \
      keylo-sbom.json keylo-provenance.json keylo-signature.json | sort) \
    <(awk '{print $2}' SHA256SUMS | sort)
  sha256sum --check SHA256SUMS
)
python3 scripts/release_artifact_gate.py verify \
  --manifest "$ASSETS/keylo-artifact-manifest.json" --artifact-directory "$ASSETS"
jq -e --arg tag "$TAG" --arg sha "$SOURCE_SHA" --arg image "$IMAGE" '
  .tag == $tag and .version == "3.0.0" and .source_sha == $sha and
  .image.reference == $image and .image.platform == "linux/amd64" and
  (.image.digest | test("^sha256:[0-9a-f]{64}$"))' "$ASSETS/keylo-artifact-manifest.json"
DIGEST=$(jq -er '.image.digest' "$ASSETS/keylo-artifact-manifest.json")
for alias in "$TAG" 3.0.0 "sha-$SOURCE_SHA"; do
  test "$(docker buildx imagetools inspect --format '{{json .Manifest}}' "$IMAGE:$alias" |
    jq -er '.digest')" = "$DIGEST"
done
export KEYLO_IMAGE="$IMAGE@$DIGEST"
cosign verify \
  --certificate-identity "https://github.com/$REPO/.github/workflows/release.yml@refs/tags/$TAG" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  "$KEYLO_IMAGE" >/dev/null
docker pull --platform linux/amd64 "$KEYLO_IMAGE"
python3 scripts/verify_package_mode.py --image "$KEYLO_IMAGE" \
  --binary-output "$ASSETS/keylo-from-image"
cmp "$ASSETS/keylo-from-image" "$ASSETS/keylo-3.0.0-linux-amd64"
chmod u+x "$ASSETS/keylo-3.0.0-linux-amd64"
test "$("$ASSETS/keylo-3.0.0-linux-amd64" --version)" = "keylo 3.0.0"
```

确认版本输出匹配 Tag。清单中的源码 SHA、镜像 digest、签名身份和四个 JSON 证据须一致。
镜像签名覆盖镜像 digest，裸二进制未单独签名。命令先验证镜像签名并按 digest 拉取镜像，
再检查根文件系统并比较提取的 `app/keylo` 与下载文件。比较通过后才执行下载文件的版本检查。
任何核验失败均停止部署。
保留下载目录和核验结果，按部署记录要求保护证据。

## 2. 准备配置与密钥

获取与 Tag 匹配的 [Compose 模板](../../docker-compose.yml)，保留实际部署目录及既有项目名。首次部署生成并保护稳定 RSA 密钥、PostgreSQL 密码和加密凭据、Redis ACL/加密凭据、MFA_SECRET_KEY。只在全新环境生成；升级时不得重新生成或替换旧密钥。

```bash
cp .env.example .env
python3 -m venv .venv
.venv/bin/python -m pip install cryptography
.venv/bin/python scripts/secret_tool.py generate-deployment --keep-database-plain
.venv/bin/python scripts/secret_tool.py generate-rsa
```

根据 [密文配置](SECRET_ENCRYPTION.md) 与 [JWT 密钥轮换](KEY_ROTATION.md) 设置文件权限和备份。为 Compose 设置 ENVIRONMENT=production、OIDC_PUBLIC_ISSUER（公开 HTTPS issuer）、稳定 MFA_SECRET_KEY、ADMIN_CLIENT_ID、JWT_KEYS_DIR。MFA_SECRET_KEY 的格式以 .env.example 和实现为准。首次 PostgreSQL 启动需要受保护的 `.secrets/.database_password` 和 `.secrets/.database_runtime_password` 文件。前者用于 `keylo_migrator`，后者只用于初始化 `keylo_runtime`；两个文件都必须限制为部署用户可读。保留 Compose 模板声明的所有 secret 来源，直至明确调整部署配置。Redis 不暴露宿主机端口；PostgreSQL 模板映射宿主机端口，生产必须通过防火墙或经验证的本地绑定限制访问。托管 JWT 轮换要求密钥目录可写；固定密钥部署不可调用托管轮换。

## 3. 使用已核验镜像启动

仓库基础 Compose 的 keylo 服务默认从源码构建且镜像名为 keylo-local:dev。生产必须覆盖为确切 digest，并禁止现场构建。保存以下文件为 compose.release.yml（使用 Docker Compose 2.24.4+ 支持的 !reset）：

```yaml
services:
  keylo:
    build: !reset null
    image: ${KEYLO_IMAGE:?Set an approved image digest}
  keylo-migrate:
    build: !reset null
    image: ${KEYLO_IMAGE:?Set an approved image digest}
```

```bash
docker compose -f docker-compose.yml -f compose.release.yml config --quiet
docker compose -f docker-compose.yml -f compose.release.yml up -d --no-build --wait
docker compose -f docker-compose.yml -f compose.release.yml ps
docker compose -f docker-compose.yml -f compose.release.yml logs --tail=100 keylo
```

基础 Compose 的 `keylo` 和 `keylo-migrate` 使用相同的 `backend` 目标。Release 工作流导出候选镜像 rootfs，检查 Rust 可执行文件、运行依赖和前端资源缺失情况。生产覆盖配置移除 `build`，部署已验收的 digest。

需要浏览器页面时，按独立的 [Keylo Console v1.0.0](https://github.com/bruceblink/keylo-console/releases/tag/v1.0.0)
发行记录核验配对版本并部署静态资源。仅将归档内的站点文件作为站点根目录，
不暴露归档外层或其他文件。由同一 HTTPS 来源提供 Console 静态资源，将 `/api/v1` 和
`/api/v1/*` 转发至 Keylo。产品安装通过 `/api/v1/bootstrap` 和 `/api/v1/installation`
完成。将 `/v1/oidc/authorize`、`/v1/oidc/login`、`/v1/oidc/consent`、
`/v1/auth/password-reset/request`、`/v1/auth/password-reset/confirm` 和
`/v1/auth/email-verification/confirm` 转发至 Keylo。按实际对外协议转发 OIDC 发现、
JWKS 和令牌等标准接口。 `/setup`、`/sign-in`、`/oidc/authorize`、
`/account/password-reset` 和 `/account/email-verification` 由 Console 处理。
代理保留请求方法、路径、查询、请求体、Cookie、`Accept`、`Set-Cookie` 和 `Location`。
静态页面回退规则不得接管 API 或协议请求。授权回调和邮件链接使用公开的 Console 来源。
路由配置见 [Console v1.0.0 配对部署指南](https://github.com/bruceblink/keylo-console/blob/d630c4076bcfe24e5cc1f090976f06748132aea4/docs/deployment.md)。

启动顺序由 Compose 固定。`postgres` 首次初始化时创建 `keylo_migrator` 和非管理性的 `keylo_runtime`。`keylo-migrate` 使用 `keylo_migrator` 执行 SQLx 迁移、初始化数据并授予运行身份的当前 DML 权限。`keylo` 设置 `RUN_DATABASE_MIGRATIONS=false`，只用 `keylo_runtime` 检查迁移账本并运行服务。不要单独启动 `keylo`，也不要把运行服务改回迁移身份。

该初始化脚本只在新的 PostgreSQL 数据卷执行。已有数据卷若没有 `keylo_migrator` 和 `keylo_runtime`，升级前必须在备份和维护窗口内完成角色创建、对象所有权核对和授权转换。当前切片没有把旧 `keylo_user` 数据卷自动转换为新角色，不能把已有数据卷的启动结果当作已验证的升级证据。

首次按 setup 向导完成管理员初始化；若 readiness 因首次 setup 未完成导致 wait 失败，先完成 setup 再重新检查。保持数据库和 Redis 持久卷。禁止生产使用 `docker compose down -v`、删除迁移账本或在未备份时重新初始化服务。日志与渲染配置可能包含敏感信息，禁止公开未脱敏内容。scratch 容器无 Shell，排障使用宿主机 Docker 和 HTTP 探针。

## 3.1 PostgreSQL-only 本地预演模板

`docker-compose.postgres-only.yml` 用于 K1.5 的 PostgreSQL-only 隔离预演。模板只启动
`postgres`、`keylo-migrate`、`keylo-seed-admin` 和 `keylo`，不定义 Redis 服务、Redis
网络或 Redis secret。四个服务使用同一个 PostgreSQL 数据库，但使用不同的操作阶段：

- `postgres` 只创建 `keylo_migrator` 和 `keylo_runtime` 数据库角色，并持久化数据库卷。
- `keylo-migrate` 使用 `keylo_migrator` 执行迁移，并把 `DATABASE_RUNTIME_ROLE` 的当前
  DML 权限写入迁移结果。
- `keylo-seed-admin` 在迁移成功后使用 `keylo_migrator` 执行一次 `seed-admin`。它要求显式
  的 `ADMIN_CLIENT_ID` 和 `ADMIN_CLIENT_SECRET`，并且不把 admin secret 传给 runtime。
- `keylo` 只使用 `keylo_runtime`，设置 `RUN_DATABASE_MIGRATIONS=false`，并等待迁移和
  admin seed 服务成功完成后启动。

runtime、migrate 和 seed-admin 都显式设置 `OAUTH_STATE_BACKEND=postgres` 与
`SECURITY_STATE_BACKEND=postgres`。它们分别使用数据库密码密文 secret；PostgreSQL 首次
初始化仍需要同目录中的明文初始化密码文件，因为官方镜像初始化脚本必须读取该文件。
请仅在隔离目录中准备这些文件，不要把凭据加入 Git：

```bash
cp .env.example .env
# 按 SECRET_ENCRYPTION.md 生成 .secrets/.database_password* 和
# .secrets/.database_runtime_password*，并准备 keys/private.pem 与 keys/public.pem。
docker compose --env-file .env -f docker-compose.postgres-only.yml config --quiet
docker compose --env-file .env -f docker-compose.postgres-only.yml up -d --wait
docker compose --env-file .env -f docker-compose.postgres-only.yml ps
```

模板配置检查不等于生产部署验收。启动后的 `/healthz`、`/readyz`、数据库角色权限、迁移
结果、admin login 和 OAuth 流程仍需按本手册第 4 节使用真实环境单独核验。该模板不提供
Redis 状态迁移、回滚或多实例高可用保证。

## 4. 运行验收

- 确认 /healthz、/readyz 返回 HTTP 200，/metrics 可读取，数据库迁移和 Redis 连接正常；setup 已完成。
- 从 PostgreSQL 连接日志或受控只读查询确认 `keylo-migrate` 使用 `keylo_migrator`，`keylo` 使用 `keylo_runtime`。运行身份必须是 `NOSUPERUSER`、`NOCREATEDB`、`NOCREATEROLE`、`NOBYPASSRLS`、`NOINHERIT`，不得拥有 `CREATE TABLE` 或 `TRUNCATE` 权限。
- 验证既有账号、MFA、JWT/JWKS、OIDC issuer 与登录、授权、SMTP/账户恢复（已配置时）及审计日志；检查未授权请求被拒绝。
- 核对 Docker 实际运行的镜像 ID 与已拉取 digest 的本地镜像 ID 一致；记录镜像、Tag、配置基线、备份和检查时间。
- 实际生产验收不可由 CI 替代；不宣称真实第三方 IdP 或多实例未经执行的测试通过。

## 5. 升级与回退

1. 暂停写入，备份 PostgreSQL（含 SQLx 账本）、Redis、JWT/MFA 密钥、凭据与实际配置，在隔离环境完成恢复演练。
2. 阅读目标版本 CHANGELOG、Release 及特定升级说明。v2.1.2 到 v2.2.0 见 [专用升级说明](UPGRADE_2_2_0.md)。原 v2.2.0 到 v3.0.0-rc.1 的 [候选版专用升级说明](UPGRADE_3_0_0_RC_1.md) 仅为未发布的历史准备范围。v2.2.0 的 45 条 SQLx 迁移和 rc.3 的 127 条迁移均须在隔离库核对源文件摘要，再验证目标版本的完整账本、恢复和受限运行角色权限。旧版本可能在启动时强制执行迁移，须核对迁移角色与运行角色的职责。协调 Keylo 与 Console 版本，核对产品 OpenAPI。OIDC 密码登录失败返回 JSON 401，客户端须处理 `wrong_credentials`。先排空旧版 OAuth 流程，不允许混合版本处理授权事务。
3. 停止旧实例，保持项目名、数据卷、密钥及 issuer，使用新 digest 重建 keylo 服务，执行迁移与运行验收。避免混合版本写入。
4. 若失败，停止新版本，保留脱敏诊断，按经过演练的恢复点恢复旧数据库、Redis、密钥和配置，再启动旧 digest。不要直接让旧二进制连接已迁移数据库；评估恢复点后的写入损失。

未发布开发线的传统 OAuth Provider 已具备显式格式及历史迁移；[事务轮换候选](OAUTH_PROVIDER_CREDENTIAL_ROTATION.md) 已合并未发布，仅供隔离验收。密文逻辑备份恢复专项已通过本地 PostgreSQL 18.3 和 PR #44 PostgreSQL 17 完整 CI 并合并，独立 main CI 已通过。未来部署须同时核验密钥环与数据库恢复点。当前记录全部使用新密钥不代表旧备份可用或旧密钥可以退役。生产密文恢复、轮换及实际权限和挂载需另行验收，不能以本候选替代已发布版本。历史上游凭据处置须经独立审批；[离线预审候选](OAUTH_DISPOSITION_PREFLIGHT.md) 仅检查证据引用与聚合影响，不授权执行处置。

## 6. 本地构建镜像

```bash
docker build -t keylo:backend .
python3 scripts/verify_package_mode.py --image keylo:backend
```

默认目标是 `runtime`，与 `backend` 使用相同的运行文件。镜像不包含浏览器资源。`/setup/status` 和 `/setup/initialize` 仍为后端接口。安装页面由 Console 提供。

Rust 1.101.0 构建阶段使用 Debian 13（Trixie）稳定版。`Dockerfile-local` 提供相同的 `backend` 和 `runtime` 目标。Rust 按容器原生架构编译为 musl 静态可执行文件。镜像构建会检查编译器版本和 ELF 动态依赖。当前 Release 工作流和 CI 镜像验收目标均为 linux/amd64。arm64 构建不代表已验收的发布支持。

Buildx 可导出根文件系统 tar 或 Docker 镜像 tar。根文件系统 tar 可用于检查、传输或归档。Docker 镜像 tar 可通过 `docker load` 导入本机镜像库：

```bash
docker buildx build --target backend --output type=tar,dest=keylo-backend-rootfs.tar .
docker buildx build --target backend -t keylo:backend --output type=docker,dest=keylo-backend-image.tar .
```

运行阶段使用 `scratch`，不安装 Shell、OpenSSL、curl 或包管理器。容器内健康检查执行 `/app/keylo healthcheck`，以本机 `/readyz` 返回 HTTP 200 为成功条件。排障使用宿主机的 `docker compose logs keylo`、`docker inspect` 与 HTTP 探针，不依赖进入容器执行 Shell。

JWT 密钥、加密凭据、数据库及日志仍通过原有挂载和服务提供，不写入运行镜像。完整生产 Compose 启动及重启测试由 CI 验收。
