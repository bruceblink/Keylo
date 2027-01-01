<!-- markdownlint-disable MD060 -->

# Keylo API 接口文档（完整）

> 本文依据当前代码路由整理，覆盖认证、用户、RBAC、OAuth、服务间认证与系统健康检查。
> K31-01 工作树候选使用 OpenAPI 1.24.0，共 154 项操作。
> SHA-256 为 `61d30c48cace6de2a14841c3bb5641be06f76d0be78f8425e80562c3def12a51`。
> 3.0.4 基线使用 OpenAPI 1.23.0，共 149 项操作，SHA-256 为
> `6415d7761cbd55f92a2c27c36aa54fed33f215ba09ab20a5cf9d646a517f064d`。
> 已发布版本请使用对应标签的接口文档。部署和验收边界见[主线计划](../plans/01-keylo-development-plan.md)。

> 从初始化到用户/RBAC/服务客户端的完整实操流程，请参考：[端到端快速开始](../guides/END_TO_END_QUICKSTART.md)

> 多客户端统一用户池与权限模型落地步骤请参考：[多客户端 RBAC 集成](../integrations/MULTI_CLIENT_RBAC_INTEGRATION.md)

> 消费者接入边界和客户端会话保存策略见[Keystone 接入说明](../integrations/keystone.md)和[客户端 Token 指南](KEYLO_2_0_CLIENT_GUIDE.md)。

## 1. 鉴权约定

### 1.1 Token 类型

- 用户/管理接口：`Authorization: Bearer <access_token>`
- 服务接口：`Authorization: Bearer <service_access_token>`

### 1.2 受保护接口中间件规则

- 管理接口：`role` 包含 `admin`，`scope` 包含 `admin`，`aud=keylo`，且服务端实时确认 user Principal 仍是 active 的 `internal_employee` 并拥有 platform-scoped `admin`/`super_admin` 角色；active admin client 也会实时复核。旧的或手工构造的 admin JWT 不会绕过该检查。
- 平台组织管理接口：除管理 Token 条件外，人类主体必须实时为 `internal_employee`；client 主体必须仍是 active admin client。人类非 GET 请求继续适用近期 MFA 规则。
- 用户自助接口：`role` 包含 `user`，`scope` 包含 `write`，`aud=keylo`
- 服务内省接口：`role=service`，`scope` 包含 `read`
- 授权中心集成内省：`role=service`，`scope` 包含 `read`，`aud=keylo`

### 1.3 错误码（机读）

常见错误：

- `wrong_credentials`
- `missing_credentials`
- `invalid_token`
- `expired_token`
- `not_found`
- `forbidden`
- `conflict`
- `invalid_request`
- `insufficient_scope`
- `insufficient_role`
- `invalid_audience`
- `token_type_invalid`
- `permission_not_bound`
- `role_not_bound`
- `service_client_not_authorized`
- `too_many_requests`
- `login_lockout_unavailable`（HTTP 503，`code=1023`）

---

账号锁定保护覆盖 `POST /v1/auth/token`、`POST /v1/admin/token`、`POST /v1/oidc/login` 和 `POST /v1/service/token`。配置数据库时，各实例通过 PostgreSQL 共享锁定状态。获取连接、语句执行和锁等待的时间限制分别为 1、3、1 秒。无法确认锁定查询、失败记录或成功清除时，返回 HTTP 503 和 `login_lockout_unavailable`，不签发新的 Token 或浏览器 Cookie。活动锁和独立限流拒绝返回 HTTP 429 和 `too_many_requests`。仅显式启用无数据库回退的非生产环境使用进程内状态。超时不能证明写入没有发生，不要清空真实锁定记录来恢复服务。

## 2. 系统与公开接口

### 2.1 系统状态

| 方法 | 路径 | 鉴权 | 说明 |
|---|---|---|---|
| GET | `/` | 否 | 欢迎页 |
| GET | `/healthz` | 否 | 存活检查 |
| GET | `/readyz` | 否 | 就绪检查 |
| GET | `/metrics` | 否 | Prometheus 运行时指标 |
| GET | `/protected` | 是（access） | 受保护示例接口 |

### 2.2 发现配置与 JWT 公钥

| 方法 | 路径 | 鉴权 | 说明 |
|---|---|---|---|
| GET | `/.well-known/keylo-configuration` | 否 | Keylo 轻量发现配置 |
| GET | `/.well-known/jwks.json` | 否 | JWKS 公钥文档 |

平台管理员密钥管理接口（要求 `keylo` audience、platform `admin`/`super_admin` 权限；写操作遵循部署的近期 MFA 策略）：

| 方法 | 路径 | 作用 |
|---|---|---|
| POST | `/v1/admin/security/jwt-keys/rotate` | 生成并启用新的 active RSA key，保留旧 key 为 passive |
| POST | `/v1/admin/security/jwt-keys/rollback` | 将 live passive key 恢复为 active |
| POST | `/v1/admin/security/jwt-keys/retire` | 提前下线 passive key |

轮换请求体为 `{ "key_id": "keylo-rs256-2", "overlap_seconds": 900 }`，两个字段都可选；回滚和下线请求体为 `{ "key_id": "..." }`。响应会返回 `active_key_id`、`passive_key_ids` 和有效 overlap，不会返回任何私钥。轮换期间 `/.well-known/jwks.json` 同时发布 active 与仍在 overlap 窗口内的 passive 公钥；新 Token 只使用 active `kid`。每次轮换、回滚和下线都会写入对应的 `jwt_signing_key.*` 审计事件。

`/.well-known/keylo-configuration` 用于第三方服务发现 Keylo 的核心接入端点。它不是完整 OIDC discovery 文档，而是 Keylo 面向轻量统一鉴权场景提供的稳定集成契约。

配置中的 `issuer` 仍是 JWT 的 `JWT_ISSUER`；当设置 `OIDC_PUBLIC_ISSUER` 时，JWKS、Token、内省和文档 URL 使用该公开 origin，避免把容器监听地址暴露给接入方。

`/.well-known/openid-configuration` 是标准 OIDC Discovery 地址，当前公布 Authorization Code + PKCE（S256）、query response mode、RS256 JWKS 与 `openid`、`profile`、`email` scope。Discovery 同时声明可返回的 `sub`、`name`、`email`、`email_verified`、`organization_id` claims，客户端应只依赖所请求 scope 可获得的字段。OIDC issuer 由 `OIDC_PUBLIC_ISSUER` 决定；默认使用 HTTPS，不能使用 Keylo 的内部监听地址。完全隔离的内网可设置 `ALLOW_INSECURE_INTERNAL_HTTP=true` 使用 HTTP origin，但必须确保 IdP、Keylo 和浏览器客户端均在受控网络内，且任何 issuer、Discovery、授权端点和回调均不暴露到不受信任网络。

OIDC 公开端点：`GET /v1/oidc/authorize`、`POST /v1/oidc/login`、`POST /v1/oidc/consent`、`POST /v1/oidc/logout`、`POST /v1/oidc/token`、`GET /v1/oidc/userinfo`。授权码有效期为 5 分钟，且只能原子消费一次。`/v1/oidc/login` 使用 `application/x-www-form-urlencoded` 提交用户名、密码及原授权请求参数，成功后创建 `HttpOnly; Secure; SameSite=Lax` 浏览器会话。仅当 OIDC Provider 配置为 `ALLOW_INSECURE_INTERNAL_HTTP=true` 且 issuer 实际为 HTTP 时，Cookie 才去除 `Secure`，并受内网 HTTP 边界限制。登录后或已有会话访问 `/v1/oidc/authorize` 会显示客户端和 scope，必须通过同站点的 `/v1/oidc/consent` 明确确认才会重定向至已登记的 redirect URI 并签发 code；拒绝不会签发 code。`POST /v1/oidc/logout` 撤销该浏览器 OIDC session 并清除 cookie，不影响 API refresh session。UserInfo 只接受 OIDC access token；始终返回 `sub`，仅在被授予 `profile` 或 `email` scope 时返回对应 profile/email claims。

Console 的 OIDC 页面通过 `/api/v1/bootstrap`、`/api/v1/session` 和
`/api/v1/session/verification` 完成登录。请求 `/v1/oidc/authorize` 的 JSON 响应时，
发送 `X-Keylo-Oidc-Console: 1` 并携带同源 Console 会话 Cookie。服务端按当前账号的
双因素策略和会话记录核验登录状态。需要重新验证的有效会话在 `login` 步骤中返回
`console_reauthentication_required: true`。Console 应在用户确认后退出当前会话并重新登录。
可确认授权的 `consent` 步骤返回 `console_csrf_token`。Console 将该值作为表单字段提交至
`/v1/oidc/consent`。服务端核验同源 Origin、Cookie、该会话的 CSRF 值和当前账号状态。
原生 `/v1/oidc/login` 仅允许当前策略允许单独使用密码的账号创建 OIDC 会话。
`/v1/oidc/logout` 仅处理原生 OIDC 会话。Console 会话通过 `DELETE /api/v1/session` 退出。

授权成功重定向会包含 `code`、请求中的 `state` 以及 `iss`。`iss` 始终等于 Discovery 的 issuer，relying party 应在处理回调时校验它，防止多身份提供方场景中的授权响应混淆。

`/v1/oidc/token` 支持标准 `client_secret_basic`：confidential client 可将按表单规则编码后的 `client_id:client_secret` 以 Base64 放入 `Authorization: Basic`，并在表单中省略 `client_id` 与 `client_secret`；同时保留 `client_secret_post` 兼容既有表单客户端。一次请求只能使用其中一种客户端认证方式。public client 继续在表单中提交 `client_id`，不提交 secret。

浏览器导航至有效的 `/v1/oidc/authorize` 请求时，Keylo 将已校验的授权参数放入 URL 片段，跳转至同源 Console 的 `/oidc/authorize` 页面。标准 OIDC relying party 无需解析 Console 专用 JSON。OIDC 响应设置 `Cache-Control: no-store` 和 `Referrer-Policy: no-referrer`。用户确认后才重定向并签发 code。用户拒绝时，Keylo 仅在 redirect URI 已通过精确注册校验后重定向 `error=access_denied`、原始 `state` 和 `iss`，不签发 code。

本地密码 OIDC 登录与 `POST /v1/auth/token` 共用账号失败计数、账号锁定及来源限流，切换入口或 OIDC client 不会获得新额度。保护复用 `AUTH_RATE_LIMIT_WINDOW_SECONDS`、`AUTH_RATE_LIMIT_MAX_REQUESTS`、`AUTH_GLOBAL_RATE_LIMIT_MAX_REQUESTS`、`MAX_FAILED_LOGIN_ATTEMPTS` 与 `LOGIN_LOCKOUT_SECONDS`；来源默认取 TCP peer，只有 `TRUST_PROXY_HEADERS=true` 时才信任代理头。授权参数先校验，限流与锁定在查询账号、验证密码前检查。

账号不存在、停用、无本地密码或密码错误均显示相同的 HTTP 200 重试页，不设置 session cookie。达到失败阈值的本次请求仍显示该页，后续锁定期请求返回 `429`、`code=1011`、`error=too_many_requests`；来源额度的第一个超限请求也直接返回该错误。限制恢复后可重新登录；只有完成强制改密和组织上下文检查并成功创建浏览器会话，才清除失败计数，随后仍须确认 consent。配置数据库时，两入口共享 PostgreSQL 计数。仅显式启用无数据库回退的非生产环境使用进程内计数。限流、锁定及凭据失败使用固定 `oidc.login.*` 审计事件，不记录密码、cookie 或完整登录表单。

登录页提供 `Forgot your password?` 入口，在独立标签打开固定同源 `/account/password-reset`。该链接位于登录表单外，使用 `noopener noreferrer`，不转发账号、密码、redirect URI、`state`、`nonce` 或 PKCE 参数；原标签中的授权表单保持不变。恢复完成后用户返回原登录标签，手动使用新密码登录并确认授权；恢复入口不会自动登录、重定向至客户端或跳过 consent。

`/v1/oidc/token` 失败时使用 OAuth 2.0 错误响应：`invalid_request` 表示 grant 参数不支持，`invalid_client` 表示客户端认证失败（同时返回 `WWW-Authenticate`），`invalid_grant` 表示授权码、redirect URI 或 PKCE verifier 不匹配、失效或已被消费。内部错误统一返回 `server_error`，不泄露数据库或签名细节。

### 2.2 OIDC 客户端注册

> 以下管理接口统一要求：admin access token。

| 方法 | 路径 | 作用 |
| --- | --- | --- |
| GET | `/v1/admin/oidc/clients` | 查询 OIDC relying party 客户端；支持 `limit`/`offset` 分页元数据 |
| POST | `/v1/admin/oidc/clients` | 注册 OIDC 客户端 |
| PUT | `/v1/admin/oidc/clients/{client_id}` | 更新客户端元数据或启用状态 |
| POST | `/v1/admin/oidc/clients/{client_id}/rotate-secret` | 轮换 confidential client secret |

组织 owner/admin 使用 signed active organization context 管理本组织 OIDC client。以下路径不会接受请求体中的 `organization_id`，且所有写操作要求近期 MFA；跨组织路径、非 active membership 和停用组织统一拒绝：

| 方法 | 路径 | 作用 |
| --- | --- | --- |
| GET | `/v1/organizations/{organization_id}/oidc/clients` | 查询当前组织的 OIDC client；支持 `limit`/`offset` 分页元数据 |
| POST | `/v1/organizations/{organization_id}/oidc/clients` | 创建 organization-scoped OIDC client |
| GET | `/v1/organizations/{organization_id}/oidc/clients/{client_id}` | 查询当前组织的指定 client |
| PUT | `/v1/organizations/{organization_id}/oidc/clients/{client_id}` | 更新当前组织 client 元数据或启用状态 |
| POST | `/v1/organizations/{organization_id}/oidc/clients/{client_id}/rotate-secret` | 轮换当前组织 confidential client secret |

平台管理列表仅返回显式 `scope_kind=platform` 的 client；organization client 的 `scope_kind` 和 `organization_id` 在创建时由路径和 live membership 派生，作用域不可迁移。organization client 签发的 ID/access token 与 UserInfo 会带当前 `organization_id`，授权码创建、兑换和 UserInfo 每次都会实时校验组织 active、用户 Principal active 及 membership active。组织停用、归档或成员变为 pending、suspended、removed 时，未兑换的组织授权码会被原子撤销，旧 access token 不能继续通过 UserInfo。

当前仅接受 `authorization_code` grant。`public` 客户端不能登记 secret；`confidential` 客户端必须提供至少 16 个字符的 secret，服务端仅保存 bcrypt hash。redirect URI 必须为 HTTPS；开发期仅允许精确的 `127.0.0.1` 或 `[::1]` 回环地址使用 HTTP。所有回调不得携带 URL 凭据或 fragment，`127.0.0.1.example.com` 等前缀相似域名不视为回环地址。

当前可登记的 OIDC scope 为 `openid`、`profile`、`email`，且必须包含 `openid`、不得重复。Keylo 拒绝尚未实现 claims 或授权语义的自定义 scope。

`POST /v1/admin/oidc/clients/{client_id}/rotate-secret` 请求体为 `{ "new_secret": "至少 16 个字符" }`。仅 active confidential client 可轮换，服务端仅保存新 secret 的 bcrypt hash，响应不会回显 secret。

`PUT /v1/admin/oidc/clients/{client_id}` 将 active 客户端设为 `false`，或修改其 redirect URI、grant type、scope 时，Keylo 会在同一事务中删除该客户端所有未兑换授权码，并记录 `oidc_client.disabled` 或 `oidc_client.reconfigured` 审计事件。重新启用客户端不会恢复旧 code。

示例响应：

```json
{
  "issuer": "keylo",
  "jwks_uri": "http://127.0.0.1:2345/.well-known/jwks.json",
  "introspection_endpoint": "http://127.0.0.1:2345/v1/auth/introspect",
  "service_token_endpoint": "http://127.0.0.1:2345/v1/service/token",
  "service_introspection_endpoint": "http://127.0.0.1:2345/v1/service/introspect",
  "user_token_endpoint": "http://127.0.0.1:2345/v1/auth/token",
  "admin_token_endpoint": "http://127.0.0.1:2345/v1/admin/token",
  "supported_token_types": ["access", "refresh", "service_access"],
  "supported_claims": ["iss", "sub", "aud", "exp", "iat", "jti", "scope", "role", "token_type", "uid", "principal_id", "principal_type", "organization_id"],
  "supported_signing_algorithms": ["RS256"],
  "supported_audiences": ["keylo", "crawler"],
  "documentation_uri": "http://127.0.0.1:2345/docs/integrations/THIRD_PARTY_INTEGRATION.md"
}
```

---

## 3. 认证与令牌接口

### 3.1 获取用户 Token

- **POST** `/v1/auth/token`
- 鉴权：否
- 请求体：

```json
{
  "client_id": "alice",
  "client_secret": "Alice#12345",
  "force": false,
  "organization_id": "org-acme"
}
```

- 响应体：

```json
{
  "access_token": "...",
  "refresh_token": "...",
  "token_type": "Bearer",
  "expires_in": 900
}
```

本地密码账号已启用 TOTP 时，请在请求中增加 `totp_code`，值为当前未使用的六位验证码。
缺失或无效时返回 403 `mfa_required`，不会签发访问或刷新令牌。未启用 TOTP 的账号和机器客户端
保持原请求方式。旧客户端须升级登录表单；恢复码只用于账号换绑，不能作为登录验证码。
同一时间步的验证码只能使用一次。需要后续敏感操作复验时须等待新的验证码。
用户令牌绑定账号凭据版本。TOTP 启用、停用或换绑后，旧版本访问及刷新令牌失效。
原生登录支持指定组织，也支持不指定组织的多租户账号。全局登录审计仅供平台读取，
指定组织的登录审计按该组织所属租户保存。OIDC 浏览器会话仍须绑定唯一租户。

管理员重置密码后的用户首次使用新密码登录时，响应会额外返回 `password_change_required: true`。该 access token 仅能访问 `/v1/auth/me`、`/v1/auth/logout`、`/v1/user/mfa/verify` 和 `/v1/user/change-password`；普通登录不会返回该字段。修改密码成功后，服务端清除该标记并撤销本次登录产生的 refresh session，客户端必须使用新密码重新登录。

`force` 可选，默认 `false`。仅当 `SESSION_POLICY=single_user_session` 或 `SESSION_POLICY=single_principal_session` 且认证成功后，`force=true` 才会撤销同一 Principal 的旧 refresh session 并接管登录。`organization_id` 同样可选；提供时只允许人类密码登录，服务端会实时确认该 Principal 在目标组织有 active membership，随后将相同 scope 写入 access token、refresh token 与 refresh session。省略或传 `null` 保持 platform session；空、未知、已停用或非 active membership 的组织范围均不会签发 Token。

### 3.2 获取管理 Token

- **POST** `/v1/admin/token`
- 鉴权：否（仅受信任管理客户端凭证可通过）
- 请求体使用 `client_id`、`client_secret` 和可选 `force`；不接受 `organization_id`
- 响应体包含 `access_token` 与 `refresh_token`

### 3.3 刷新 Token

- **POST** `/v1/auth/refresh`
- 鉴权：否
- 请求体：

```json
{
  "refresh_token": "..."
}
```

- `POST /v1/auth/refresh` 的 `refresh_token` 来源说明：
  - 通过 `POST /v1/auth/token` 获取
  - 通过 `POST /v1/admin/token` 获取
- 刷新时旧 `refresh_token` 会被 refresh session 原子消费并固定轮换。
- 并发或重复使用同一个 refresh token 只允许一个请求成功。
- 旧 refresh token 重放会撤销所属 refresh session，并写入审计日志。
- organization-scoped refresh token 只会在 session scope、签名 `organization_id`、active organization 与 active membership 全部一致时轮换；成员变为 pending/suspended/removed 或组织变为 disabled/archived 后，该 scope 的旧 session 会被撤销，重新 active 不会恢复旧 token。

### 3.4 当前用户信息

- **GET** `/v1/auth/me`
- 鉴权：是（access）
- 响应字段：`sub`、`uid`、`principal_id`、`principal_type`、`organization_id`、`scope[]`、`role[]`、`aud`、`exp`、`iss`、`jti`
- 字段说明：`uid` 为 `users` 表主键（稳定用户 ID），`principal_id` 为 Keylo 2.0 统一 Principal 主键，`sub` 为主体标识字符串。

### 3.5 退出登录

- **POST** `/v1/auth/logout`
- 鉴权：是（access）
- 作用：将当前 access token 拉黑

### 3.6 通过 Refresh Token 退出登录

- **POST** `/v1/auth/logout-refresh-token`
- 鉴权：否
- 作用：在 access token 已失效或不可用时，通过 refresh token 撤销对应 refresh session。
- 请求体：

```json
{
  "refresh_token": "..."
}
```

撤销后，该 refresh token 不能再用于 `/v1/auth/refresh`。如果 refresh token 属于 refresh session，Keylo 会撤销整个 session。

### 3.7 用户注册

- **POST** `/v1/auth/register`
- 鉴权：否
- 请求体：

```json
{
  "username": "alice",
  "email": "alice@example.com",
  "password": "Alice#12345"
}
```

本地注册用户的 `email_verified` 初始值为 `false`。该字段会在用户管理接口和用户创建响应中返回；管理员修改邮箱后会自动重置为 `false`。只有已验证的上游 OIDC `email_verified: true` 且邮箱与本地邮箱匹配时，Keylo 才会将本地状态提升为 `true`，并记录 `user.email_verified` 审计事件。

### 3.8 用户邮箱验证

已登录的本地用户可为当前邮箱申请验证邮件：

- **POST** `/v1/user/email-verification/request`
- 鉴权：user access token
- 作用：为当前未验证邮箱创建一个短时一次性 token，并通过已配置的 `MailProvider` 投递。
- 成功响应只返回发送状态，不返回邮箱地址或 token：

```json
{
  "success": true,
  "data": {
    "status": "sent",
    "email_verified": false
  }
}
```

已验证账户返回 `status=already_verified`。用户级和 IP 级限流均命中时返回 `429`。邮件 provider 未配置、超时、临时不可用或拒绝投递时返回 `503`，服务端会撤销刚创建的 token。

使用邮件中的 token 完成验证：

- **POST** `/v1/auth/email-verification/confirm`
- 鉴权：否
- 请求体：`{"token":"..."}`

服务端只保存 token 的 SHA-256 摘要，不保存原文；token 绑定签发时的当前邮箱，成功消费后立即失效并将 `email_verified` 设为 `true`。未知、过期、重放、已撤销、停用用户或邮箱已变更的 token 均返回相同的 `400 invalid_email_verification_token`，不暴露账户状态。成功消费写入 `user.email_verified` 审计事件，审计详情不包含 token 原文。

启用托管账户页面时，验证邮件会提供同源 `/account/email-verification#token=...` 链接。页面在提交确认请求前用 `history.replaceState` 清除 fragment；token 不会进入 query string、服务端访问日志、审计详情、`localStorage` 或 `sessionStorage`。页面只调用上述确认接口，限流、一次性消费和错误语义保持不变。

### 3.9 自助密码恢复

申请密码恢复：

- **POST** `/v1/auth/password-reset/request`
- 鉴权：否
- 请求体：`{"identifier":"alice@example.com"}`，也可以提交用户名。

对未知、停用、未验证邮箱、无本地密码的账户，以及邮件 provider 未配置或投递失败的情况，接口都返回相同的成功响应，不暴露账户是否存在。请求同时按 identifier 摘要和客户端 IP 限流；服务端只为 active、已验证邮箱且有本地密码的账户创建 token，并撤销该账户旧的待消费 token。

```json
{
  "success": true,
  "data": {
    "status": "accepted",
    "message": "If the account can be recovered, a password reset message will be sent"
  }
}
```

使用邮件中的 token 设置新密码：

- **POST** `/v1/auth/password-reset/confirm`
- 鉴权：否
- 请求体：`{"token":"...","new_password":"NewPassword#123"}`

服务端只保存 token 的 SHA-256 摘要；token 绑定签发时的已验证邮箱，成功消费后立即失效。成功重置会在同一数据库事务中更新密码、设置 `password_change_required=true`、撤销现有 refresh session 和 OIDC 浏览器会话，并写入不含 token 或密码的 `user.password_reset` 审计事件。未知、过期、重放、已撤销、停用、邮箱变化或未验证邮箱的 token 均返回相同的 `400 invalid_password_reset_token`。

启用托管账户页面时，重置邮件会提供同源 `/account/password-reset#token=...` 链接。页面会立即清除 fragment，再提交新密码；申请页面对已知和未知 identifier 显示相同结果。页面响应设置 `Cache-Control: no-store`、`Referrer-Policy: no-referrer`、同源 CSP、`X-Content-Type-Options: nosniff` 和 `X-Frame-Options: DENY`。

### 3.10 第三方 JIT 迁移注册

- **POST** `/v1/auth/migrations/jit-register`
- 鉴权：否
- 请求体：`provider`、`external_user_id`、`username`、`email`、`password?`、`active?`、`roles?`、`metadata?`

### 3.11 Token 内省（授权中心集成）

- **POST** `/v1/auth/introspect`
- 鉴权：是（service_access + `read` + `aud=keylo`）
- 请求体：

```json
{
  "token": "..."
}
```

---

## 4. 管理接口（Auth 管理）

> 统一要求：admin access token

| 方法 | 路径 | 说明 |
|---|---|---|
| POST | `/v1/admin/blacklist` | 拉黑 token |
| GET | `/v1/admin/blacklisted-tokens` | 查询黑名单 token |
| GET | `/v1/admin/audit-logs` | 查询审计日志（`limit/offset`，返回 `has_more/next_offset`，敏感 detail 脱敏） |
| GET | `/v1/admin/audit-logs/export` | 稳定游标导出审计日志（管理员） |
| POST | `/v1/admin/audit-logs/cleanup` | 清理审计日志（按保留天数） |
| GET | `/v1/admin/clients?limit=&offset=` | 查询管理客户端；响应包含 `pagination.limit`、`offset`、`has_more` 和 `next_offset` |
| POST | `/v1/admin/clients` | 创建管理客户端 |
| PUT | `/v1/admin/clients/{client_id}` | 更新管理客户端 |
| POST | `/v1/admin/clients/{client_id}/rotate-secret` | 轮换管理客户端密钥 |

`GET /v1/admin/audit-logs/export`：

- 仅接受 admin access token；查询参数为 `event_type`（可选精确过滤）、`limit`（默认 100，范围 1-200）和 `cursor`（上一页返回的游标）。
- 返回 `data`、`next_cursor` 和 `dedupe_key: "id"`。每条记录的 `id` 是数据库持久化的稳定事件标识，消费方应以它去重并允许重复投递安全重试。
- 导出按 `created_at DESC, id DESC` 稳定排序；新增日志不会改变已经返回游标之后的页面。无下一页时 `next_cursor` 为 `null`。
- `detail` 会对 `access_token`、`refresh_token`、`client_secret`、`api_key`、`password`、`recovery_code`、`totp_code` 和 `verifier` 字段进行 `[REDACTED]` 处理，并屏蔽形似 JWT 的值；审计日志不得写入密钥或 Token 原文。

`POST /v1/admin/clients/{client_id}/rotate-secret`：

- 请求体可选 `new_secret`。传入时服务端只保存 bcrypt hash，响应不会回显明文。
- 省略 `new_secret` 时服务端会生成新密钥，并在响应的 `new_secret` 字段中一次性返回；调用方必须立即保存。
- 响应包含 `secret_generated`，用于区分是否由服务端生成。

---

## 5. 用户管理接口

> 路径前缀：`/v1/admin/users`，统一要求：admin access token

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/v1/admin/users?limit=&offset=` | 用户分页列表；响应包含 `pagination.limit`、`offset`、`has_more` 和 `next_offset` |
| POST | `/v1/admin/users` | 创建用户 |
| POST | `/v1/admin/users/provision` | 原子创建用户并绑定角色模板 |
| GET | `/v1/admin/users/{user_id}` | 获取用户详情 |
| PUT | `/v1/admin/users/{user_id}` | 更新用户 |
| DELETE | `/v1/admin/users/{user_id}` | 删除用户 |
| GET | `/v1/admin/users/{user_id}/effective-permissions` | 用户最终权限并集 |
| POST | `/v1/admin/users/{user_id}/reset-password` | 重置密码 |
| POST | `/v1/admin/users/{user_id}/verify-email` | 将当前邮箱标记为已验证 |
| POST | `/v1/admin/users/migrations/import` | 同步执行第三方用户导入 |
| POST | `/v1/admin/users/migrations/jobs` | 提交异步导入任务 |
| GET | `/v1/admin/users/migrations/jobs/{job_id}` | 查询异步导入任务状态 |

管理端创建、预配、更新、重置用户密码时，非空密码均需满足统一复杂度策略：至少 8 位，并包含大写字母、小写字母、数字和特殊字符。

管理员通过更新接口将用户设为 `active: false` 时，Keylo 会在同一事务中撤销该用户全部 refresh session 和 OIDC 浏览器会话，并记录包含撤销数量的 `user.disabled` 审计事件。带 Principal 的既有 access token 会在下一次受保护请求时被拒绝，不会继续等待其自然过期；已存在的 OIDC 浏览器 cookie 也不能再进入授权或同意流程。

管理员通过同一更新接口设置 `password` 时，Keylo 会在密码生效前撤销该用户的全部 refresh session 和 OIDC 浏览器会话，并记录 `user.password_updated` 审计事件；旧 refresh token 与浏览器 OIDC cookie 不能继续使用。

`POST /v1/admin/users/{user_id}/reset-password` 成功后会将 `password_change_required` 设为 `true`，撤销该用户现有 refresh session 和 OIDC 浏览器会话；用户首次使用重置后的密码登录时必须调用 `/v1/user/change-password` 完成改密。

管理员完成近期 MFA 后可调用 `POST /v1/admin/users/{user_id}/verify-email` 标记用户当前邮箱为已验证。该操作幂等，不会发送邮件、不修改邮箱地址，并记录 `user.email_verified` 审计事件；管理员后续修改邮箱会自动清除该状态。

当管理操作由已启用 TOTP 的人类用户 Principal 发起时，禁用、删除用户、管理员改密和重置密码必须先完成与当前 access token 绑定的近期 MFA 验证；管理客户端凭据属于机器自动化身份，不适用 TOTP 挑战。

同一规则适用于角色、权限定义的创建/修改/删除/回滚，用户或 Principal 角色的授予和撤销，以及角色权限的单项或批量变更。未完成近期 MFA 验证的人类管理用户会收到 `403` 和 `mfa_required: true`，不会产生部分授权修改。

管理员删除用户时，Keylo 会在删除账户的同一事务中撤销 refresh session、删除该用户的 OIDC 浏览器会话和关联 Principal（及其角色绑定），并写入 `user.deleted` 审计事件。

### 5.1 Provision 请求体

```json
{
  "username": "alice",
  "email": "alice@example.com",
  "password": "Alice#12345",
  "user_class": "external_customer",
  "role_ids": ["role-id-1"],
  "role_names": ["ssc_dispatcher"]
}
```

### 5.2 用户自助接口

| 方法 | 路径 | 鉴权 | 说明 |
|---|---|---|---|
| GET | `/v1/user/profile` | user access token | 读取当前用户的个人资料 |
| PUT | `/v1/user/profile` | user access token | 修改当前用户的 `username` 和 `email` |
| POST | `/v1/user/change-password` | user access token | 修改当前用户密码 |
| POST | `/v1/user/mfa/totp/enroll` | user access token | 创建待确认的 TOTP enrollment |
| POST | `/v1/user/mfa/totp/verify` | user access token | 用验证码确认并启用待确认的 TOTP |
| POST | `/v1/user/mfa/totp/reset` | user access token | 拒绝删除已启用因子，请使用本人换绑流程 |
| POST | `/v1/user/mfa/verify` | user access token | 验证当前 TOTP，创建短时 MFA 凭据 |

`GET /v1/user/profile` 和 `PUT /v1/user/profile` 只使用已验证 access token 中的 `uid` 定位当前用户。响应的 `data` 只包含 `id`、`username`、`email`、`email_verified`、`user_class` 和 `active`。响应不会包含 `password_hash`、角色或权限。

`PUT /v1/user/profile` 的请求体只允许 `username` 和 `email`，并且至少提供一个字段。两个字段都必须是非空字符串；`username` 最多 255 字节，`email` 最多 320 字节并且必须包含一个 `@`。`active`、`roles`、`user_class` 和 `password_hash` 等字段会被拒绝。JSON 结构或字段白名单错误返回 `422`；字段值校验错误返回 `400`；用户名或邮箱冲突返回 `409 profile_conflict`；用户不存在返回 `404`。

修改邮箱会在同一事务中将 `email_verified` 设为 `false`，并撤销该用户尚未消费的邮箱验证 token。客户端应在保存成功后重新申请当前邮箱的验证邮件。

`POST /v1/user/mfa/totp/enroll` 只可由带稳定 `uid` 的用户 token 调用。它会生成新 Base32 seed、加密保存待确认状态，并一次性返回 `manual_entry_key` 和标准 `provisioning_uri`；响应不得写入客户端日志。已经启用 TOTP 的账户不能通过此接口直接覆盖现有凭据。

调用方将 `provisioning_uri` 交给验证器应用扫码或使用 `manual_entry_key` 手动添加后，提交：

```json
{ "code": "123456" }
```

到 `POST /v1/user/mfa/totp/verify`。Keylo 采用 6 位、30 秒、SHA-1 的 RFC 6238 兼容配置，并允许相邻一个时间步来兼容轻微时钟误差。验证成功后才启用凭据、原子生成 10 个恢复码并写入审计日志；恢复码只在该响应的 `recovery_codes` 中返回一次，服务端仅保存 bcrypt hash，客户端不得记录明文。无效或已启用的 enrollment 不会产生部分状态变更。

`POST /v1/user/mfa/verify` 请求体须提交 `totp_code`，不能提交 `recovery_code`。验证成功后，Keylo 将最近 MFA 凭据绑定到当前 access token 的 `jti`，有效期为 10 分钟。TOTP 的同一时间步只能成功一次。该接口为改密和管理敏感操作提供二次认证前置条件，审计记录仅保存验证方式。使用旧恢复码调用的客户端须改用当前验证器。

`POST /v1/user/mfa/verify` 和 `POST /v1/user/mfa/totp/verify` 共用账号及来源 IP 请求额度，在读取待验证凭据、解密 TOTP seed 或比较恢复码 bcrypt hash 前检查。账号额度按稳定 `uid` 计数，切换 access token 或在 TOTP、恢复码、enrollment 之间切换不会重置额度；每次只提交一种因子的请求都会计数，包括成功提交。限额复用 `AUTH_RATE_LIMIT_MAX_REQUESTS`、`AUTH_GLOBAL_RATE_LIMIT_MAX_REQUESTS` 和 `AUTH_RATE_LIMIT_WINDOW_SECONDS`，超限返回 HTTP `429` 与 `too_many_requests`。来源地址遵循 `TRUST_PROXY_HEADERS`；连接同一 PostgreSQL 数据库的服务实例共享额度。仅显式启用无数据库回退的非生产环境使用进程内计数。

已启用 TOTP 的用户调用 `POST /v1/user/change-password` 前必须先调用 `/v1/user/mfa/verify` 并使用同一 access token；缺少或过期的近期 MFA 凭据会返回 `403` 与 `mfa_required=true`，不会修改密码。尚未启用 MFA 的既有用户在管理员强制 MFA 策略上线前保持兼容。

如果 access token 的 `password_change_required` 为 `true`，除 `/v1/auth/me`、`/v1/auth/logout`、`/v1/user/mfa/verify` 和 `/v1/user/change-password` 外的受保护接口都会返回 `403` 与 `error=password_change_required`。`POST /v1/user/change-password` 成功后清除该标记；重置密码用户不能通过 OIDC 浏览器登录绕过首次改密要求。

统一授权入口 `/v1/authorize/check`、`/v1/authorize/batch-check`、`/v1/principals/me/effective-permissions` 和 `/v1/principals/me/resource-tree` 同样拒绝此类 token，错误码为 `1022`；拥有角色或目标权限不会绕过限制。改密成功后必须重新登录，旧 access token 中的受限标记仍然生效。

改密成功后，Keylo 会在同一事务中撤销该用户的 refresh session 和 OIDC 浏览器会话，并写入 `user.password_changed` 审计事件；客户端必须使用新密码重新登录，旧 refresh token 与旧 OIDC 浏览器 cookie 均不能继续使用。

管理员重置密码也遵循同一撤销规则，并写入 `user.password_reset` 审计事件。

`POST /v1/user/mfa/totp/reset` 不再删除验证器。请使用 [Console 本人换绑流程](../design/01-keylo-console-api.md#31-单一-totp-绑定与换绑)。已登录用户须提供密码和当前验证码。丢失手机时可通过匿名换绑入口提供密码和一枚未使用的恢复码。原生客户端可引导用户进入 Console。外部身份源直接签发遇到本地 TOTP 时返回 `mfa_required`，须通过支持交互验证的 Console 或 OIDC 浏览器流程登录。

管理端由已启用 TOTP 的用户 access token 发起的写操作同样要求近期 MFA；范围包括 `POST`、`PUT`、`DELETE`。设置 `MFA_REQUIRE_FOR_ADMINS=true` 后，所有人类管理员必须先 enrollment 再执行写操作。管理员客户端 access token 面向受控自动化，不适用交互式 MFA 校验。管理端查询接口不要求重复验证。

---

## 6. RBAC 接口

> 路径前缀：`/api/rbac`，统一要求：admin access token

### 6.1 角色管理

| 方法 | 路径 |
|---|---|
| GET | `/api/rbac/roles` |
| POST | `/api/rbac/roles` |
| GET | `/api/rbac/roles/{role_id}` |
| PUT | `/api/rbac/roles/{role_id}` |
| DELETE | `/api/rbac/roles/{role_id}` |

`POST /api/rbac/roles` 请求体：

```json
{
  "name": "crawler_service",
  "description": "Crawler service role",
  "assignable_to": "service",
  "system": false
}
```

`assignable_to` 可选，支持 `user`、`service`、`client`、`all`，默认 `all`。它用于限制角色可以绑定到哪类 Principal。当前通过用户角色、Principal 角色接口和 provision 写入的都是 platform scope；organization scope 角色只能通过组织成员关系绑定。`external_customer` 不能绑定 platform/global role，`provision` 若要创建并绑定平台角色必须显式设置 `user_class: "internal_employee"`；省略时默认为 `external_customer`。

### 6.2 权限管理

| 方法 | 路径 |
|---|---|
| GET | `/api/rbac/permissions` |
| POST | `/api/rbac/permissions` |
| GET | `/api/rbac/permissions/{permission_id}` |
| PUT | `/api/rbac/permissions/{permission_id}` |
| DELETE | `/api/rbac/permissions/{permission_id}` |

说明：`GET /api/rbac/permissions` 支持 `prefix` 查询参数，如：`?prefix=ssc.`

权限名 `*:*:*` 保留为超级权限通配符。它必须像普通权限一样显式创建并绑定到角色；绑定后，该 Principal 的 `/v1/authorize/check` 对任意权限 code 返回允许。

### 6.3 用户角色管理

| 方法 | 路径 |
|---|---|
| GET | `/api/rbac/users/{user_id}/roles` |
| POST | `/api/rbac/users/{user_id}/roles` |
| POST | `/api/rbac/users/{user_id}/roles/batch` |
| DELETE | `/api/rbac/users/{user_id}/roles/{role_id}` |

用户角色写入会在同一事务中预检全部角色。外部客户或 organization-scoped 角色会返回 `400 invalid_role_assignment`，批量请求失败时不会留下前半批绑定；历史不符合当前类别规则的绑定在权限查询、资源树和 Token introspection 中默认失败关闭。

### 6.4 角色权限管理

| 方法 | 路径 |
|---|---|
| GET | `/api/rbac/roles/{role_id}/permissions` |
| POST | `/api/rbac/roles/{role_id}/permissions` |
| POST | `/api/rbac/roles/{role_id}/permissions/batch` |
| DELETE | `/api/rbac/roles/{role_id}/permissions/{permission_id}` |

### 6.5 用户权限查询

| 方法 | 路径 |
|---|---|
| GET | `/api/rbac/users/{user_id}/permissions` |
| GET | `/api/rbac/users/{user_id}/check-permission/{permission_name}` |

### 6.6 批量接口请求体

- 用户批量绑定角色：

```json
{
  "role_ids": ["role-id-1", "role-id-2"]
}
```

- 角色批量绑定权限：

```json
{
  "permission_ids": ["perm-id-1", "perm-id-2"]
}
```

---

## 7. Keylo 2.0 Principal、资源树与授权 API

### 7.1 Principal 自助查询

| 方法 | 路径 | 鉴权 | 说明 |
|---|---|---|---|
| GET | `/v1/principals/me/effective-permissions` | access 或 service_access | 当前 Principal 的最终权限 |
| GET | `/v1/principals/me/resource-tree?app=&type=` | access 或 service_access | 当前 Principal 可见资源树 |

`resource-tree` 的 `type` 支持 `menu`、`button`、`api`、`service`、`data_scope`。用户通常消费 `menu/button/data_scope`，服务通常消费 `api/service`。

access token 或 service_access token 带有 `organization_id` 时，这两个端点会实时确认该 Principal 仍是该组织的 active member，随后只解释该组织的 `organization_role_bindings` 和该组织资源；成员被移除、暂停或组织被停用后，旧 token 不会继续获得组织权限。没有组织上下文的 access token 与 service_access 只解释 platform role 和 platform resource。独立 `device` Principal 与 API key 只能直接调用下一节明确声明的授权检查接口，不能调用本节的自助查询接口。

### 7.2 统一授权检查

| 方法 | 路径 | 鉴权 | 说明 |
|---|---|---|---|
| POST | `/v1/authorize/check` | access、service_access 或受限 API key | 单点授权检查 |
| POST | `/v1/authorize/batch-check` | access、service_access 或受限 API key | 批量授权检查 |

按权限 code 检查：

```json
{
  "permission": "keystone:system:user:list"
}
```

按资源解析权限后检查：

```json
{
  "app": "crawler",
  "resource_type": "service",
  "resource_code": "crawler:news:sync"
}
```

每个检查必须二选一：提供非空 `permission`，或同时提供非空 `app`、`resource_type`、`resource_code`。混用两种目标、空权限或不完整资源坐标返回 `invalid_request`，不会被静默降级为拒绝。

授权上下文只来自签名 token 或 MachineCredential 固定的 `organization_id`，不能由请求头、URL 查询参数或请求体覆盖。直接 permission 检查在带 `organization_id` 的 access token 或 API key 下只读取当前组织的 active membership 与 organization role；按资源坐标检查会先解析资源归属，tenant resource 必须属于当前组织，platform resource 只接受 platform role。未知、跨组织、已停用或不可见的资源统一返回普通 deny，不暴露其他组织是否存在。batch-check 对整批请求只解析一次相同的 live context。

机器调用仅在这两个端点通过 `X-API-Key: keylo.<key_id>.<secret>` 传递 API key。服务端只保存 bcrypt hash；它会同时检查 key 的 active/expiry、固定 scope、Principal、组织和 active membership，以及最终 RBAC。`allowed_scopes` 必须包含 `authorization`，`allowed_audiences` 必须包含 `keylo` 或 `*`。`Authorization: Bearer <api-key>`、同时携带 Bearer 和 `X-API-Key`、`api_key`/`x-api-key` URL 参数、错误 scope/audience、未知/撤销/过期 key 一律返回统一未授权结果。API key 不接受任何 `/v1/auth/*` 人类登录或 refresh 流程。

响应：

```json
{
  "success": true,
  "data": {
    "allowed": true,
    "decision": "allow",
    "reason": "permission_granted",
    "principal_id": "service-crawler",
    "matched_permission": "service:crawler:sync"
  }
}
```

未知 Principal、禁用 Principal、未绑定角色、无匹配权限时默认 `allowed=false`。已解析且未绑定权限时返回 `decision="deny"`、`reason="permission_not_bound"`；请求无法解析出权限时返回 `reason="permission_not_resolved"`；允许时固定返回 `decision="allow"`、`reason="permission_granted"`。这些字段是资源服务可稳定消费的决策摘要，授权审计日志记录相同 reason，不包含 token 或主体凭据。

`/v1/authorize/batch-check` 的 `checks` 必须包含 1 到 100 项；空批次和超出上限的批次返回 `invalid_request`，不会执行部分授权检查。

### 7.3 Principal 管理

> 统一要求：admin access token

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/v1/admin/principals?principal_type=&active=&limit=&offset=` | Principal 列表；响应包含 `pagination.limit`、`offset`、`has_more` 和 `next_offset` |
| GET | `/v1/admin/authorization-audit-logs?organization_id=&principal_id=&decision=&permission_name=&resource_id=&limit=&offset=` | 授权决策审计日志；organization_id 为精确组织过滤，`decision` 可筛选 `allow` 或 `deny`；返回 `pagination.limit`、`offset`、`has_more` 和 `next_offset` |
| POST | `/v1/admin/authorization-audit-logs/cleanup` | 清理超过保留期的授权审计日志，体为 `{ "retention_days": 30 }` |
| GET | `/v1/admin/principals/{principal_id}` | Principal 详情 |
| GET | `/v1/admin/principals/{principal_id}/roles` | Principal 角色 |
| POST | `/v1/admin/principals/{principal_id}/roles` | 给 Principal 绑定角色 |
| DELETE | `/v1/admin/principals/{principal_id}/roles/{role_id}` | 撤销 Principal 角色 |
| GET | `/v1/admin/principals/{principal_id}/effective-permissions` | Principal 最终权限 |
| GET | `/v1/admin/principals/{principal_id}/refresh-sessions?include_revoked=false&limit=&offset=` | Principal refresh session 列表；limit 默认 50、最大 200，offset 默认 0，返回 `pagination.limit`、`offset`、`has_more` 和 `next_offset` |
| DELETE | `/v1/admin/principals/{principal_id}/refresh-sessions` | 撤销该 Principal 的所有 refresh session |
| DELETE | `/v1/admin/principals/{principal_id}/refresh-sessions/{session_id}` | 撤销单个 refresh session |
| GET | `/v1/admin/principals/{principal_id}/api-keys?organization_id=&limit=&offset=` | 查询该 machine Principal 在精确 scope 内的 API key 元数据；返回 `has_more/next_offset` |
| POST | `/v1/admin/principals/{principal_id}/api-keys` | 创建 service/device API key；请求体显式提供可选 `organization_id` 和 capabilities |
| POST | `/v1/admin/principals/{principal_id}/api-keys/{key_id}/rotate?organization_id=` | 创建重叠期 replacement key，旧 key 保持 active 直至显式撤销 |
| DELETE | `/v1/admin/principals/{principal_id}/api-keys/{key_id}?organization_id=` | 请求体 `{ "reason": "..." }`，撤销一把 key |
| GET | `/v1/admin/devices?organization_id=&limit=&offset=` | 查询 platform 或一个精确 organization scope 的 device Principal；返回 `has_more/next_offset` |
| POST | `/v1/admin/devices` | 创建 device；可选 `organization_id` 一旦写入不可变 |
| GET | `/v1/admin/devices/{device_id}?organization_id=` | 查询一个精确 scope 的 device |
| PUT | `/v1/admin/devices/{device_id}?organization_id=` | 更新 device display_name 或 active，不可迁移 scope |
| GET | `/v1/admin/refresh-sessions?include_revoked=false&organization_id=&principal_id=&client_id=&login_ip=&limit=&offset=` | 全局 refresh session 列表；organization_id 为精确组织过滤；返回 `pagination.limit`、`offset`、`has_more` 和 `next_offset` |
| DELETE | `/v1/admin/refresh-sessions/{session_id}` | 按 session ID 强制撤销 refresh session |

绑定角色请求体：

```json
{
  "role_id": "role-id"
}
```

对 `user` Principal 的 platform role 写入会与 user-role 关系在同一事务中同步；从任一用户或 Principal 管理接口撤销都会清理两侧绑定。`external_customer` 及 organization-scoped role 均不能使用该平台绑定接口。

更新角色时可提供读取结果中的 `expected_version`。版本不一致返回 `409 role_version_conflict`；省略该字段保持兼容更新。
`change_reason` 可选，提供时会进入角色结构化变更历史；通过 `GET /api/rbac/roles/{role_id}/changes?limit=&offset=` 查询版本、操作者、原因和前后快照。
`POST /api/rbac/roles/{role_id}/changes/{version}/revert` 会恢复该历史变更的 `before_state`，请求必须包含当前 `expected_version` 与非空 `change_reason`；回滚本身会生成一个新版本和新的历史记录。

更新权限同样可提供 `expected_version`，版本不一致返回 `409 permission_version_conflict`。
`change_reason` 可选，提供时会进入权限结构化变更历史；通过 `GET /api/rbac/permissions/{permission_id}/changes?limit=&offset=` 查询版本、操作者、原因和前后快照。
`POST /api/rbac/permissions/{permission_id}/changes/{version}/revert` 会恢复该历史变更的 `before_state`，请求必须包含当前 `expected_version` 与非空 `change_reason`；回滚会产生新的版本和历史记录。

### 7.4 Resource 管理

> 统一要求：admin access token

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/v1/admin/resources?organization_id=&app=&type=&active=&limit=&offset=` | 资源列表；提供 organization_id 时只返回该组织资源，响应包含 `pagination.limit`、`offset`、`has_more` 和 `next_offset` |
| POST | `/v1/admin/resources` | 创建或更新资源 |
| PUT | `/v1/admin/resources/{resource_id}` | 更新资源可变字段；必须提供 `expected_version`，冲突返回 `409` |
| GET | `/v1/admin/resources/{resource_id}/changes?limit=&offset=` | 资源更新版本、操作者、原因及前后快照 |
| POST | `/v1/admin/resources/{resource_id}/changes/{version}/revert` | 恢复该历史变更的 `before_state`；请求必须提供当前 `expected_version` 与非空 `change_reason` |
| GET | `/v1/admin/resources/{resource_id}/permissions` | 查询资源绑定的权限 |
| POST | `/v1/admin/resources/{resource_id}/permissions` | 给资源绑定权限，可选 `change_reason` 写入审计日志 |
| DELETE | `/v1/admin/resources/{resource_id}/permissions/{permission_id}` | 撤销资源权限绑定，请求体可选 `change_reason` 写入审计日志 |

创建资源请求体：

```json
{
  "organization_id": "organization-id-or-null",
  "app": "keystone",
  "resource_type": "menu",
  "code": "system:user",
  "name": "用户管理",
  "parent_id": null,
  "display_order": 10,
  "description": "Keystone user management menu",
  "metadata": {
    "router_name": "SystemUser",
    "path": "/system/user",
    "component": "system/user/index",
    "meta": {
      "title": "用户管理",
      "icon": "user",
      "showLink": true
    }
  },
  "permission_ids": ["permission-id"]
}
```

`organization_id` 省略或为 `null` 时创建 platform resource；提供有效 ID 时创建该组织的 resource。同一 `app/type/code` 可以在不同组织复用，但父子资源必须位于同一 scope。`metadata` 可选，用于保存资源服务自己的展示或路由元数据。Keystone 菜单迁移时可以在这里保存 `router_name`、`path`、`component`、`meta` 等字段，再由 Keystone BFF 或前端映射为原 `RouterDTO`。

资源通过 `resource_permissions` 绑定到权限点。`/v1/principals/me/resource-tree` 只返回当前 Principal 在当前授权 scope 内通过角色权限可见的资源节点，并包含必要祖先节点。若 Principal 在该 scope 拥有 `*:*:*` 权限，则返回指定 `app` 和 `type` 下的全部 active 资源。资源树响应会保留 `metadata`，并返回资源的 `organization_id`。

### 7.5 平台组织与成员状态管理

> 这些是平台管理员接口，不是组织 owner/admin 自服务接口。平台管理员的跨组织操作必须显式携带目标组织 ID；组织资源与组织角色绑定不会被当作 platform 权限。

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/v1/admin/organizations?status=&limit=&offset=` | 分页列出组织，可按状态过滤；响应包含 `pagination.limit`、`offset`、`has_more` 和 `next_offset` |
| POST | `/v1/admin/organizations` | 创建 customer 或 internal 组织 |
| GET | `/v1/admin/organizations/{organization_id}` | 查询一个组织 |
| PUT | `/v1/admin/organizations/{organization_id}/status` | 变更组织生命周期状态 |
| GET | `/v1/admin/organizations/{organization_id}/memberships?status=&limit=&offset=` | 列出组织成员关系，可按成员状态过滤；响应包含 `pagination.limit`、`offset`、`has_more` 和 `next_offset` |
| GET | `/v1/admin/organizations/{organization_id}/memberships/{principal_id}` | 查询一个成员关系 |
| PUT | `/v1/admin/organizations/{organization_id}/memberships/{principal_id}` | 幂等写入成员状态 |

创建组织请求：

```json
{
  "slug": "acme",
  "name": "Acme Corporation",
  "kind": "customer"
}
```

`kind` 只能是 `customer` 或 `internal`，`slug` 全局唯一，且不是认证凭据。组织不会被物理删除。状态写入请求为 `{ "status": "active|disabled|archived" }`，只允许 `active -> disabled/archived`、`disabled -> active/archived`、`archived -> active` 或同状态重试；不允许的转换返回 `400 invalid_request`。从 active 进入 disabled 或 archived 时，系统会在同一事务中撤销该组织的未过期 refresh session。

成员状态写入请求为 `{ "status": "pending|active|suspended|removed", "management_role": "member|admin|owner" }`；`management_role` 可由平台管理员用于显式设置组织初始 owner/admin，省略时保持已有管理角色或默认为 `member`。对同一 `(organization_id, principal_id)` 的重复请求不会创建重复关系。external_customer 不能加入 internal 组织；disabled 或 archived 组织不能创建 pending/active 成员关系。成员变为 pending、suspended 或 removed 时，会原子撤销该成员在本组织的 refresh session，不影响其 platform 或其他组织 session。成功写入正常会产生 `organization.created`、`organization.status_changed` 或 `organization.membership_changed` 审计事件。

### 7.6 组织 owner/admin 自服务成员 API

组织管理员只能操作签名 access token 中的当前 `organization_id`，服务端不会信任 `X-Organization-Id` 或仅凭路径参数授权。先通过以下端点选择组织上下文：

| 方法 | 路径 | 鉴权 | 说明 |
|---|---|---|---|
| POST | `/v1/auth/organization-context` | user access token | 校验 active membership 后重新签发带 `organization_id` 的短期 access token；不创建 refresh session |

除首次接受邀请的 join 请求外，以下接口都要求 token 中的 `organization_id` 与路径一致，并实时确认调用者是该组织 active membership 的 `admin` 或 `owner`。人类写操作沿用近期 MFA 规则；机器 client、普通 member、pending/suspended/removed 成员和跨组织路径统一拒绝。

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/v1/organizations/{organization_id}/memberships?status=&limit=&offset=` | 查询当前组织成员；返回 `pagination.limit`、`offset`、`has_more` 和 `next_offset` |
| POST | `/v1/organizations/{organization_id}/memberships/invitations` | `{ "principal_id": "...", "management_role": "member|admin|owner" }`，创建或重复刷新 pending 邀请 |
| PUT | `/v1/organizations/{organization_id}/memberships/{principal_id}` | 更新成员状态和管理角色；admin 不能授予或修改 owner |
| POST | `/v1/organizations/{organization_id}/memberships/{principal_id}/join` | 仅目标本人接受 pending 邀请；重复 join 幂等 |
| GET | `/v1/organizations/{organization_id}/memberships/{principal_id}/roles` | 查询组织角色绑定 |
| POST | `/v1/organizations/{organization_id}/memberships/{principal_id}/roles` | `{ "role_id": "..." }`，只接受 organization-scoped role |
| DELETE | `/v1/organizations/{organization_id}/memberships/{principal_id}/roles/{role_id}` | 幂等撤销组织角色绑定 |
| GET | `/v1/organizations/{organization_id}/services?limit=&offset=` | 查询当前组织的 service client；limit 默认 50、最大 200，offset 默认 0，返回 `has_more/next_offset` |
| POST | `/v1/organizations/{organization_id}/services` | 创建当前组织的 service client |
| GET | `/v1/organizations/{organization_id}/services/{service_id}` | 查询当前组织的 service client |
| PUT | `/v1/organizations/{organization_id}/services/{service_id}` | 更新当前组织 service 的可变元数据 |
| POST | `/v1/organizations/{organization_id}/services/{service_id}/rotate-secret` | 轮换当前组织 service secret |
| GET | `/v1/organizations/{organization_id}/devices?limit=&offset=` | 查询当前组织的 device Principal；返回 `has_more/next_offset` |
| POST | `/v1/organizations/{organization_id}/devices` | 创建当前组织 device；scope 只从路径和 signed context 派生 |
| GET | `/v1/organizations/{organization_id}/devices/{device_id}` | 查询当前组织 device |
| PUT | `/v1/organizations/{organization_id}/devices/{device_id}` | 更新 device display_name 或 active，不能迁移 scope |
| GET | `/v1/organizations/{organization_id}/principals/{principal_id}/api-keys?limit=&offset=` | 查询当前组织 machine Principal 的安全元数据；返回 `has_more/next_offset` |
| POST | `/v1/organizations/{organization_id}/principals/{principal_id}/api-keys` | 创建当前组织 service/device 的 API key |
| POST | `/v1/organizations/{organization_id}/principals/{principal_id}/api-keys/{key_id}/rotate` | 创建 replacement key，允许短暂重叠 |
| DELETE | `/v1/organizations/{organization_id}/principals/{principal_id}/api-keys/{key_id}` | 请求体 `{ "reason": "..." }`，撤销一把 key |

组织 service 创建请求与平台服务注册使用相同的 `service_id`、`service_secret`、`name`、`allowed_scopes`、`allowed_audiences`、`integration_type`、`token_ttl_seconds`、`owner` 和 `contact` 字段，但不接受 `organization_id` 或 `introspection_allowed`。组织范围只来自路径和签名 access token 的相同 active organization context；创建时会原子写入 service Principal 与 active membership。更新同样不接受 scope 或 introspection 字段，组织 service 永远不能调用内省端点。轮换请求可选 `{ "new_secret": "..." }`；省略时服务器只在该次响应的 `data.new_secret` 返回新值。

device 创建请求是 `{ "device_id": "edge-001", "display_name": "Warehouse edge agent" }`。organization 路由拒绝 body 中的 `organization_id`；创建会原子写入 immutable device scope 和 active organization membership。API key 创建请求是 `{ "allowed_scopes": ["authorization"], "allowed_audiences": ["keylo"], "expires_at": "2026-08-11T08:00:00Z" }`；`expires_at` 可省略，提供时必须是未来 RFC3339 时间。创建和轮换的 `data.api_key` 只在该次响应中出现；列表及审计永远不返回原值或 hash。rotation 请求可以传新的 `expires_at`、`allowed_scopes` 或 `allowed_audiences`，省略字段时沿用旧 key 的能力限制。

`organization_role_bindings` 只在持有相同 signed organization context、且组织与 membership 均为 active 时参与组织作用域的授权决策；它们不会转化为通用 platform 权限。跨组织、停用组织、非 active membership 和平台角色绑定均失败关闭。成功写操作会分别写入 `organization.membership.invited`、`organization.membership.updated`、`organization.membership.joined`、`organization.role_binding.assigned`、`organization.role_binding.revoked`、`organization.service.created`、`organization.service.updated`、`organization.service.secret_rotated`、`machine.device.created`、`machine.device.updated`、`machine.api_key.created`、`machine.api_key.rotated` 或 `machine.api_key.revoked` 审计事件。

### 7.7 受限 Customer Support 访问

Customer Support 不是组织成员关系，也不使用 `organization_role_bindings`。它只允许带有固定 platform `customer_support` 系统角色的 `internal_employee`，在平台管理员明确授予一个活跃 customer 组织、操作集合和人工原因后，临时读取该组织的排障数据。该角色不能拥有通用 RBAC permission，不能作为跨组织通配符。

| 方法 | 路径 | 鉴权 | 说明 |
|---|---|---|---|
| GET | `/v1/admin/customer-support-grants?organization_id=&support_principal_id=&granted_by_principal_id=&include_revoked=&limit=&offset=` | platform admin | 精确筛选临时支持授权，返回 `has_more/next_offset` |
| GET | `/v1/admin/customer-support-audit-logs?organization_id=&actor_principal_id=&grant_id=&operation=&outcome=&limit=&offset=` | platform admin | 精确筛选不可变支持审计轨迹，返回 `has_more/next_offset` |
| POST | `/v1/admin/customer-support-grants` | internal human platform admin | 创建目标组织、操作与到期时间固定的授权 |
| DELETE | `/v1/admin/customer-support-grants/{grant_id}` | internal human platform admin | 请求体 `{ "reason": "..." }`；重复撤销幂等 |
| POST | `/v1/customer-support/context` | 普通、platform-scoped support user access token | 请求体 `{ "grant_id": "..." }`，换取不超过 5 分钟且不超过授权到期时间的 `customer_support_access` token |
| GET | `/v1/customer-support/organizations/{organization_id}` | `customer_support_access` | 需要 `organization.read` |
| GET | `/v1/customer-support/organizations/{organization_id}/memberships?status=&limit=&offset=` | `customer_support_access` | 需要 `membership.read`；返回 `pagination.limit`、`offset`、`has_more` 和 `next_offset` |
| GET | `/v1/customer-support/organizations/{organization_id}/resources?app=&type=&active=&limit=&offset=` | `customer_support_access` | 需要 `resource.read`；返回 `pagination.limit`、`offset`、`has_more` 和 `next_offset` |
| GET | `/v1/customer-support/organizations/{organization_id}/authorization-audit-logs?principal_id=&decision=&permission_name=&resource_id=&limit=&offset=` | `customer_support_access` | 需要 `authorization_audit.read`；返回 `pagination.limit`、`offset`、`has_more` 和 `next_offset` |
| GET | `/v1/customer-support/organizations/{organization_id}/refresh-sessions?include_revoked=false&principal_id=&client_id=&login_ip=&limit=&offset=` | `customer_support_access` | 需要 `refresh_session.read`；返回 `pagination.limit`、`offset`、`has_more` 和 `next_offset` |

创建授权请求：

```json
{
  "support_principal_id": "user-support-1",
  "organization_id": "org-acme",
  "reason": "Investigate the reported invoice synchronization failure",
  "operations": ["organization.read", "membership.read", "resource.read"],
  "expires_at": "2026-08-10T08:00:00Z"
}
```

`reason` 必填且最多 1000 个字符；`operations` 必须非空、去重，并且只能从上述五个 read operation 中选择。`expires_at` 必须是未来 24 小时内的 RFC3339 时间。创建和撤销由 internal human platform admin 执行，并沿用已启用 MFA 的近期验证规则；machine client、external_customer、停用用户或不具备 live platform admin 权限的调用者都会被拒绝。

context 换取会实时确认授权未撤销、未过期，目标仍是 active customer 组织，support Principal 与用户仍 active、属于 `internal_employee` 并仍持有固定角色。支持 token 的 `organization_id`、`customer_support_grant_id` 与 operation scope 都由服务器签发；它不创建 refresh session，不能调用普通 `/v1/auth/*`、平台管理、授权或组织成员管理接口。每次支持读取和 introspection 都会重新检查上述 live 状态，因此授权撤销、角色移除、人员停用或组织停用会立即失效。

授权创建、撤销、context 换取、每次允许读取、拒绝和后端读取失败都会写入 `customer_support_audit_logs`。日志包含 grant、actor Principal、目标组织、operation、授权原因快照、target、allow/deny 结果和稳定 denial reason；审计写入失败时相关支持操作失败关闭。

### 7.8 平台全局配置条目

平台管理员使用以下接口管理不属于任何 Tenant 或 Organization 的配置条目。所有写操作选择显式 Global 数据库范围，并在同一事务中写入 `audit_logs`。接口需要 `platform.config.entries.read`、`platform.config.entries.write` 或 `platform.config.entries.cache.write` 权限；`admin.full` 可以作为现有 break-glass 权限使用。

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/v1/admin/config/entries?key=&name=&enabled=&sensitive=&include_deleted=&limit=&offset=` | 分页查询全局配置条目；默认 `limit=50`，最大 200 |
| POST | `/v1/admin/config/entries` | 创建配置条目 |
| GET | `/v1/admin/config/entries/{key}` | 查询一条未删除的配置条目 |
| PUT | `/v1/admin/config/entries/{key}` | 按 `expected_version` 更新可变字段 |
| POST | `/v1/admin/config/entries/{key}/deactivate` | 停用条目并递增版本 |
| DELETE | `/v1/admin/config/entries/{key}` | 软删除条目并递增版本 |
| POST | `/v1/admin/config/entries/cache/refresh` | 清空当前进程的配置缓存并写入审计 |

创建请求示例：

```json
{
  "key": "login.max_attempts",
  "name": "Login maximum attempts",
  "value": "5",
  "description": "Maximum failed attempts before temporary lockout",
  "enabled": true,
  "mutable": true,
  "sensitive": false,
  "allowed_values": ["3", "5", "10"]
}
```

敏感条目不得提交 `value`，必须提交外部密钥管理器中的引用：

```json
{
  "key": "smtp.password",
  "name": "SMTP password",
  "sensitive": true,
  "secret_ref": "secret/keylo/smtp/password"
}
```

非敏感条目必须有非空 `value`，且不能有 `secret_ref`。当 `allowed_values` 非空时，`value` 必须精确匹配其中一个字符串；敏感条目不能配置 `allowed_values`。响应、列表、审计详情和进程缓存都不会包含敏感 `value`。敏感响应可以包含 `secret_ref`，但该引用不是密钥内容。

更新请求可使用 `expected_version` 进行乐观并发控制。当前版本与该值不一致时返回 HTTP `409`，错误为 `conflict`，且不会写入数据或审计。`mutable=false` 的条目不能通过更新接口修改；停用和软删除仍使用独立生命周期接口。删除后默认列表和详情不返回该条目，使用 `include_deleted=true` 可以查询软删除记录。

### 7.9 公告与用户通知

公告属于 platform-global 数据。平台管理员接口要求 `platform.notices.read`、
`platform.notices.write` 或 `platform.notices.publish` 权限；`admin.full` 可以作为
break-glass 权限使用。公告写入和公告生命周期审计在同一 Global 数据库事务中完成。

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/v1/admin/notices?title=&status=&include_deleted=&limit=&offset=` | 分页查询公告；默认 `limit=50`，最大 200 |
| POST | `/v1/admin/notices` | 创建 `draft` 公告 |
| GET | `/v1/admin/notices/{notice_id}` | 查询一条未软删除公告 |
| PUT | `/v1/admin/notices/{notice_id}` | 更新标题、正文或发布时间；支持 `expected_version` |
| POST | `/v1/admin/notices/{notice_id}/publish` | 发布公告并为当前 active 用户建立通知行 |
| POST | `/v1/admin/notices/{notice_id}/archive` | 归档公告 |
| DELETE | `/v1/admin/notices/{notice_id}` | 软删除公告 |
| GET | `/v1/user/notifications?unread_only=&limit=&offset=` | 读取当前用户自己的已发布公告通知 |
| GET | `/v1/user/notifications/{notice_id}` | 读取当前用户自己的单条通知 |
| POST | `/v1/user/notifications/{notice_id}/read` | 将当前用户自己的通知标记为已读 |

公告创建请求示例：

```json
{
  "title": "Scheduled maintenance",
  "content": "The service will restart during the maintenance window.",
  "publish_at": "2026-12-23T15:00:00Z"
}
```

公告状态只能是 `draft`、`published` 或 `archived`。发布请求可以提交可选的
`publish_at`；省略时使用当前 UTC 时间。版本从 1 开始递增，`expected_version` 不匹配时
返回 HTTP `409`。归档和软删除后的公告不会进入用户通知列表；软删除记录只有在管理员
列表使用 `include_deleted=true` 时可见。列表响应包含 `pagination.limit`、`offset`、
`has_more` 和可选的 `next_offset`；没有记录时返回空的 `data` 数组。

`user_notifications` 以 `(notice_id, user_id)` 为唯一键。发布时使用同一 Global 事务
按 active 用户写入通知行，重复发布不会重复创建行。用户接口从签名 access token 的
`uid` 得到用户 ID，并在 PostgreSQL `SELF` 事务范围内读取或更新该用户的行。跨用户的
通知 ID 返回 `404`；匿名请求和不匹配的 user token 由认证/用户授权中间件拒绝。响应只
包含公告标题、正文、状态、发布时间、读取时间和创建时间，不包含配置值、密钥或其他
敏感数据。

### 7.10 文件导入与导出

文件接口用于平台管理员导入文件和导出已保存文件。文件内容保存到
PostgreSQL `platform_files` 表的 `BYTEA` 字段。这样，现有 PostgreSQL 备份与还原流程会
同时保存文件元数据和文件内容。当前实现是单一数据库存储。多节点部署必须让节点使用同一
PostgreSQL 数据库，不能把本地节点目录当作独立文件存储。

接口需要 `platform.files.read` 或 `platform.files.write` 权限；`admin.full` 可以作为
break-glass 权限使用。所有数据库操作选择显式 Global 范围，`platform_files` 表启用
`ENABLE ROW LEVEL SECURITY` 和 `FORCE ROW LEVEL SECURITY`。缺少
`keylo.scope=global` 的数据库事务不能读取或写入文件。

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/v1/admin/files?file_name=&content_type=&limit=&offset=` | 分页查询 active 文件元数据；不返回文件内容 |
| POST | `/v1/admin/files` | 导入一个文件；请求使用标准 Base64 内容 |
| GET | `/v1/admin/files/{file_id}` | 查询一条 active 文件元数据 |
| GET | `/v1/admin/files/{file_id}/content` | 导出文件原始字节；响应使用保存的 `Content-Type` 和附件文件名 |
| DELETE | `/v1/admin/files/{file_id}` | 软删除文件；删除后不能继续列表、读取或导出 |

导入请求示例：

```json
{
  "file_name": "tenant-export.json",
  "content_type": "application/json",
  "content_base64": "eyJ0ZW5hbnRzIjpbXX0="
}
```

`file_name` 必须是 1 至 255 个字符，不能包含路径分隔符、控制字符或引号。
`content_type` 必须是有效 MIME 类型。`content_base64` 不能带 `data:` URL 前缀，解码后必须
非空且不超过 50 MiB。服务端计算 SHA-256，并在元数据中返回 `id`、`file_name`、
`content_type`、`size_bytes` 和 `sha256`。列表、详情和删除响应不会返回文件字节。

文件创建和软删除会在同一 Global 事务写入 `audit_logs`。审计详情只包含文件 ID、文件名、
大小和 SHA-256，不包含文件内容。导出前服务端会重新检查字节长度和 SHA-256；完整性检查失败
时返回服务器错误，不返回损坏内容。文件内容没有单独的回收站接口；如需恢复，应从已验收的
PostgreSQL 备份或还原点恢复，并按受控运维流程检查删除状态和审计记录。

### 7.11 监控与业务审计

监控和业务审计接口只读。接口要求管理员 access token 和 `admin.audit.read` 权限；
`admin.full` 可以作为 break-glass 权限使用。组织范围 token 只能读取其签名的 active
组织对应 Tenant。平台管理员在 Global 事务中读取所有 Tenant 的审计记录，也可以使用
`organization_id` 作为明确的组织过滤条件。

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/v1/admin/monitoring/audit-logs?event_type=&actor=&organization_id=&from=&until=&limit=&offset=` | 分页查询业务审计事件；`limit` 默认 50，最大 200 |
| GET | `/v1/admin/monitoring/summary` | 返回当前范围最近 24 小时的审计计数和固定基数运行指标 |

`from` 和 `until` 必须是 RFC3339 时间。`from` 不能晚于 `until`。分页响应包含
`pagination.limit`、`offset`、`has_more` 和可选的 `next_offset`。未知组织过滤返回空
结果。组织范围 token 提供不一致的 `organization_id` 时返回 `403`，不会把请求参数
转换成新的 Tenant 权限。

审计详情在响应前脱敏。JSON 对象中的 `access_token`、`refresh_token`、`client_secret`、
`api_key`、`password`、`recovery_code`、`totp_code` 和 `verifier` 字段返回
`[REDACTED]`。文本形式的同名键值也被替换，符合 JWT 形状的长 token 返回
`[REDACTED_TOKEN]`。接口不会返回密钥内容、密码、访问令牌或通知正文的内部副本。

`summary` 的 `runtime_metrics` 只包含无请求标签的固定基数计数；请求路径、用户标识和
审计详情不会进入该对象。公开 `/metrics` 的 Prometheus 文本契约保持不变。审计查询和
监控摘要都在 PostgreSQL 明确选择 Global 或已核验 Tenant 的事务中读取，缺少有效范围时
由 RLS 拒绝读取。

### 7.12 用户菜单

用户菜单接口只返回当前签名用户可以看到的 active `keylo/menu` 资源。接口固定应用和资源类型，
调用方不能通过查询参数把菜单接口转换成任意资源或权限查询。接口需要用户 access token 和
`user.self` 权限；它会重新核验 Principal 以及请求中的 active Organization membership。
菜单数据用于导航显示，不承担授权判断。

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/v1/user/menus` | 返回当前用户的有效菜单树 |

响应的 `data` 是资源树数组。没有有效菜单时返回空数组。停用、删除或缺少有效权限的菜单及其
不可见分支不会出现在响应中。匿名请求返回 `401`；Principal 停用、Organization membership
失效或数据库范围不匹配时拒绝请求。该接口复用既有 effective resource tree 读取逻辑，
不会修改角色、权限或菜单资源。

### 7.13 Passkey 与敏感操作认证

Passkey 接口使用 `webauthn-rs 0.6.3` 完成 WebAuthn 注册和断言验证。服务端保存凭据公钥、
凭据计数器和撤销状态，不保存私钥。注册和认证 ceremony state 只保存在服务端，并通过
`challenge_id` 关联；challenge 默认有效期为 300 秒，消费是一次性的，过期或重放都会拒绝。
凭据和 challenge 使用 PostgreSQL `SELF` RLS 范围，不能读取其他用户的记录。

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/v1/user/passkeys` | 列出当前用户启用的 Passkey 元数据 |
| DELETE | `/v1/user/passkeys/{passkey_id}` | 撤销当前用户的 Passkey；操作需要近期 MFA/Passkey 验证 |
| POST | `/v1/user/passkeys/registration/options` | 创建注册 options 和一次性 `challenge_id` |
| POST | `/v1/user/passkeys/registration/complete` | 提交注册 credential，完成公钥保存 |
| POST | `/v1/user/passkeys/authentication/options` | 创建断言 options 和一次性 `challenge_id` |
| POST | `/v1/user/passkeys/authentication/complete` | 验证断言、更新计数器并写入近期认证证明 |

注册完成请求包含 `challenge_id`、WebAuthn `credential` 和可选的显示名称。认证完成请求包含
`challenge_id` 和断言 credential。服务端会校验 RP ID、origin、签名、用户绑定和凭据计数器；
验证成功后，当前 access token 可以用于需要近期认证的敏感操作。Passkey origin 从配置的 OIDC
issuer 派生，生产要求 HTTPS；内部 HTTP 只有在显式启用内部 HTTP 配置时允许。

Passkey 注册、验证和撤销写入业务审计。匿名请求、其他用户的 `passkey_id`、错误 origin、
过期 challenge、重复 challenge 和已撤销凭据都会拒绝。当前 Rust/PostgreSQL 验收覆盖
迁移重放、SELF RLS、一次性消费、过期和撤销；真实浏览器、硬件认证器、生产 RP ID/origin
和跨设备认证尚未完成验收。

### 7.14 Excel 兼容的用户导入与导出

平台管理员可以使用两个接口交换用户的非敏感表格字段。当前格式是 UTF-8 CSV，Excel
可以直接打开此格式。接口不接受 XLSX 二进制文件，也不导出密码、角色或其他凭据字段。
导入只更新已存在用户；用户创建仍使用现有用户管理接口。

| 方法 | 路径 | 说明 |
|---|---|---|
| POST | `/v1/admin/users/tabular/import` | 导入 Base64 编码的 CSV；支持 `dry_run`，失败时整批回滚 |
| GET | `/v1/admin/users/tabular/export` | 导出 `id,username,email,active` 四列 CSV |

导入请求示例：

```json
{
  "content_base64": "aWQsdXNlcm5hbWUsZW1haWwsYWN0aXZlCg...",
  "dry_run": true
}
```

CSV 首行必须是 `id,username,email,active`。每批最多 10,000 行，内容最多 5 MiB。字段支持
UTF-8 和标准 CSV 引号。公式前缀 `=`, `+`, `-`, `@`、控制字符、重复 ID、无效邮箱和无效
`active` 值都会拒绝。服务端先解析和校验整批，再在一个 Global 数据库事务中更新用户。
`dry_run=true` 会回滚事务并返回校验后的更新数量。唯一约束冲突或未知用户会返回冲突错误，
不会保留同批次的前序更新。导入和导出都会写入不含用户字段值的审计事件。

该接口是 API 级的 Excel 兼容交换能力。完整管理界面、XLSX 专用能力和大批量异步任务仍未
验收。

### 7.15 Refresh Session 与会话策略

Keylo 2.0 使用 refresh session 作为稳定会话索引：

- refresh token 只保存 hash，不保存明文。
- 每次刷新固定轮换 refresh token。
- 旧 refresh token 重放会撤销所属 session。
- 管理员可以按 Principal 或单个 session 撤销 refresh session。
- 管理员可以通过全局 refresh session 列表替代 Keystone 在线用户列表和强制退出功能。列表项包含 `id`、`principal_id`、`client_id`、可选 `organization_id`、`login_ip`、`user_agent`、`issued_at`、`rotated_at`、`expires_at`、`revoked_at`、`revoke_reason`。
- 人类密码登录提供 `organization_id` 时，refresh session 固定属于该组织；只有 session 记录、refresh JWT 与实时 active membership 均保持同一 scope 才能刷新。组织停用/归档或成员变为 pending/suspended/removed 会撤销对应 scoped session，不会撤销 platform 或其他组织 session。

会话策略通过 `SESSION_POLICY` 配置：

| 值 | 说明 |
|---|---|
| `multi_session` | 默认允许多会话 |
| `single_user_session` | 同一用户只允许一个活动 refresh session |
| `single_principal_session` | 同一 Principal 只允许一个活动 refresh session |

单会话策略命中时，第二次登录默认返回 `409 conflict`。认证成功后传入 `force=true` 可显式接管并撤销旧 session。

---

## 8. OAuth 接口

### 8.1 公开 OAuth 登录流程

| 方法 | 路径 | 鉴权 | 说明 |
|---|---|---|---|
| GET | `/v1/auth/oauth/login/{provider}` | 否 | 跳转到 OAuth 提供方 |
| GET | `/v1/auth/oauth/callback/{provider}` | 否 | OAuth 回调并签发系统 token |

OAuth state 现在对应版本化授权事务记录，包含提供商 ID、配置版本、有效期、授权用途和独立浏览器证明的摘要。每次签发使用独立的 `__Host-keylo_oauth_tx_<state 的 UUID 无连字符形式>` Cookie，属性为 Secure、HttpOnly、SameSite=Lax、Path=/，不设置 Domain，有效期不超过 600 秒。配置数据库时，Keylo 使用 PostgreSQL 保存和原子消费事务。获取连接、语句执行和锁等待的时间限制分别为 1、3、1 秒。仅显式启用无数据库回退的非生产环境使用本地存储。回调必须携带原始事务的 Cookie，且提供商身份、当前配置版本和授权用途必须匹配；合法格式的 state 在上下文检查前一次性消费。无效、过期、已消费、旧 marker 或上下文不匹配返回 HTTP 400，`Invalid or expired OAuth state`；存储不可用返回 HTTP 503，`OAuth state storage unavailable`。用户取消授权消费匹配事务并返回 HTTP 400，`OAuth authorization cancelled`。终态响应清除对应事务 Cookie；503 保留 Cookie 供恢复后尝试，不能保证超时的数据库操作未消费状态。回调响应不缓存，禁止 Referrer 传播；OAuth 事务请求和响应的查询、头及正文不进入常规 HTTP 日志。升级后旧版本签发但尚未完成的 OAuth 事务必须重新发起。R15 已按维护者明确调整后的验收范围合并至 main，尚未正式发布。版本切换须先停止或排空旧版本的授权签发及回调处理进程，再启动新版，保持原版本对应的数据库、密钥及配置；不能将旧 marker 转换为新版授权事务，不要为兼容清空已有安全状态。旧 marker、未知记录版本、无效记录及记录有效期异常均按无效事务拒绝。候选版与 v2.2.0 的隔离顺序切换测试已验证不兼容的未完成事务会被拒绝，新版新发起的事务仍可正常进入上游交换边界。旧版本读取新版记录会拒绝该事务，但这不是允许回滚旧认证安全语义的依据。混合版本滚动部署、生产反向代理和完整生产镜像升级/回滚未获验收。

公开 OAuth 回调严格解析原始查询参数，拒绝空名称、重复解码后名称、非法百分号编码、非法 UTF-8 和控制字符。参数名称按大小写精确匹配；合法且唯一的未知扩展字段不参与处理。结构不明确的请求返回 HTTP 400 和稳定 JSON 错误 `Invalid OAuth callback parameters`，不选择或消费 state，也不清除事务 Cookie；响应仍带有 `Cache-Control: no-store` 和 `Referrer-Policy: no-referrer`。对于结构明确且通过事务绑定校验的回调，必须恰有一个非空白的 code 或 error。缺少结果、空白结果、同时提供 code 和 error 均返回上述参数错误，并按终态消费事务及清除对应 Cookie。非空错误表示授权取消，保留 `OAuth authorization cancelled`；非空授权码按原值处理，不因空白检测而改写。账户关联完成接口同样拒绝空白 code。调用方不应重复附加回调字段；这些收紧规则已随 R15 合并，尚未正式发布。

授权跳转地址采用结构化 URL 构造。提供商 authorization_url 必须为包含主机的 HTTPS URL，不允许 URL 凭据或 fragment。允许保留合法固定查询及普通请求附加参数；名称必须由非空 ASCII unreserved 字符组成（字母、数字、连字符、点、下划线、波浪号）。固定查询与附加查询之间及各自内部均不允许重名（ASCII 不区分大小写），也不得提供由服务端控制的 OAuth/OIDC 协议字段。所有参数值按表单规则严格解码并重新编码，拒绝非法百分号编码、非法 UTF-8 和控制字符。校验在创建 state 之前完成；错误返回 HTTP 400，错误消息为 Invalid OAuth authorization URL 或 Invalid OAuth authorization parameters，不返回原始参数值。原来使用重复参数、保留字段或非规范参数名的调用方需要调整。两个授权开始 handler 的内部签发错误响应同样设置 Cache-Control: no-store 与 Referrer-Policy: no-referrer；失败不签发重定向或事务 Cookie，也不清除其他事务 Cookie。此规则不改变鉴权中间件自身的拒绝响应。该契约已在 R15 约定验收范围内通过。

R16-A 的响应格式如下。公开 OAuth 登录响应的 access_token 是 Keylo 自身签发的 access token，refresh_token 保留 JSON 字段但当前固定为 null。该旧登录流程尚未创建 Keylo refresh session，不返回或接受上游提供商的 refresh token 作为 Keylo 刷新凭据。调用方不得依赖该字段返回上游 token。现有用户信息、token_type、expires_in 及 access token 签发行为不变。

### 8.2 OAuth 管理接口（admin）

> 路径前缀：`/api/oauth`

| 方法 | 路径 |
|---|---|
| GET | `/api/oauth/providers` |
| POST | `/api/oauth/providers` |
| GET | `/api/oauth/providers/{provider_id}` |
| PUT | `/api/oauth/providers/{provider_id}` |
| DELETE | `/api/oauth/providers/{provider_id}` |
| GET | `/api/oauth/accounts` |
| POST | `/api/oauth/link/start/{provider}` |
| POST | `/api/oauth/link` |
| DELETE | `/api/oauth/unlink/{provider}` |

账户关联使用独立的 `POST /api/oauth/link/start/{provider}`，仍受现有 admin 权限及人类用户 uid 要求保护，并在启用 MFA 时沿用已有中间件校验。调用成功返回 `data.authorization_url`，同时设置该事务 Cookie。浏览器应在 Keylo HTTPS origin 接收 Cookie，再导航到授权 URL。返回后由已配置的账户关联回调客户端将 provider、code 和 state 提交到 `POST /api/oauth/link`，并携带同一浏览器 Cookie 和开始关联时使用的同一 access token。事务与用户、Principal、组织上下文和 access token JTI 绑定，且有效期不超过该 token 的有效期。公开登录事务不能用于账户关联，关联事务不能用于公开登录。原先直接使用公开登录 state 进行关联的调用方式不再支持。隔离环境中的真实 HTTPS 提供商交换、Chromium 跨站公开登录及账户关联正向流程已经通过专项验收。补充跨账户、不同 access token 和跨用途的负向端到端测试按维护者决定不作为 R15 退出条件，仍属明确未覆盖项。启用 MFA 的账户关联浏览器 UI、真实第三方 IdP 和生产混合版本部署未获专项验收。

R16-A 的响应格式如下。GET /api/oauth/accounts 的 data 数组元素及 POST /api/oauth/link 成功响应的 data 对象均使用独立账户元数据模型，保留 id、user_id、provider_id、provider_user_id、provider_username、provider_email、token_expires_at、linked_at 和 last_login_at，不再包含上游 access_token 或 refresh_token 字段。token_expires_at 为可空的历史上游凭据到期元数据，不表示 Keylo 会话有效期。依赖被移除字段的客户端须调整。仓库外部调用方兼容性尚未验证。

R16-B1 的存储规则如下。公开 OAuth 登录和独立账户关联仅在当前 userinfo 请求中使用提供商 access token，不再持久化新签发的上游 access token 或 refresh token。新账户的 token_expires_at 为 null。历史账户保留原有凭据及其历史到期元数据，重复登录仅更新 last_login_at。正常账户数据库查询不再载入已保存的上游 token。原数据库列仍保留，本次不迁移、删除或加密历史凭据，不改变 provider client secret 的存储策略。外部客户端不得将历史 token_expires_at 当作当前可用凭据或会话有效性的证明。回滚旧运行时可能恢复旧留存行为，须在部署决策中明确此边界。

[PR #36](https://github.com/bruceblink/Keylo/pull/36) 的接口行为如下。传统 OAuth Provider 的创建、更新、列表与详情继续返回原 11 个元数据字段，不包含 client_secret。普通读取、授权签发及取消关联不再选择该列。完成合法授权事务及回调结果校验后才按 provider ID、当前 updated_at 和 active 状态单独读取交换凭据。在读取前发生配置变化则拒绝，不保证读取后与外部 HTTP 请求之间的跨系统原子性。创建/更新/读取错误不返回数据库原始错误或无效 URL。内部公开 Rust OAuthProvider 变为无凭据模型，外部 Rust 调用方需调整。该前置切片不改变存储格式。[PR #39](https://github.com/bruceblink/Keylo/pull/39) 加密持久化已通过四项 PR CI 并 Rebase 合并，在配置有效密钥环时加密新建或显式替换的传统 OAuth Provider 凭据，并保留旧值的明确格式标记。首次成功加密写入后必须保留密钥环。普通管理接口保持 11 字段，不返回密文或格式标识。升级和回退边界见 [传统 OAuth Provider 凭据加密持久化](../operations/OAUTH_PROVIDER_CREDENTIAL_STORAGE.md)。加密持久化及 [显式历史凭据事务迁移](../operations/OAUTH_PROVIDER_CREDENTIAL_MIGRATION.md) 已合并且独立 main CI 通过，不自动迁移历史明文。[事务轮换](../operations/OAUTH_PROVIDER_CREDENTIAL_ROTATION.md) 为离线维护候选，不改变 HTTP API。OIDC upstream 独立处理。

### 8.3 统一身份源注册中心（admin）

身份源注册中心用于统一登记 Keylo 可接入的身份来源元数据，包括本地密码、OAuth2、OIDC upstream 和 LDAP。OIDC upstream 已支持授权码登录回调、ID Token 校验和本地账号解析；现有 `/v1/auth/oauth/*` 登录路径保持兼容。

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/v1/admin/identity-sources?limit=&offset=` | 身份源列表（敏感配置不会回显）；响应包含 `pagination.limit`、`offset`、`has_more` 和 `next_offset` |
| POST | `/v1/admin/identity-sources` | 注册身份源 |
| GET | `/v1/admin/identity-sources/{source_id}` | 身份源详情 |
| PUT | `/v1/admin/identity-sources/{source_id}` | 更新身份源 |
| POST | `/v1/admin/identity-sources/{source_id}/oidc/discover` | 拉取并校验 OIDC Discovery；成功结果按 source 配置版本缓存 |
| GET | `/v1/admin/identity-sources/{source_id}/links` | 查看该 OIDC 身份源关联的本地用户 |
| DELETE | `/v1/admin/identity-sources/{source_id}/links/{user_id}` | 管理员解除指定本地用户的 OIDC 关联 |

`POST /v1/admin/identity-sources` 请求体：

```json
{
  "name": "github",
  "source_type": "oauth2",
  "display_name": "GitHub",
  "description": "GitHub OAuth identity source",
  "config": {
    "provider": "github",
    "issuer": "https://github.com"
  },
  "claim_mapping": {
    "external_id": "id",
    "email": "email"
  },
  "jit_enabled": true,
  "auto_link_enabled": true,
  "allowed_user_class": "external_customer",
  "organization_strategy": "fixed",
  "organization_id": "org-acme",
  "active": true
}
```

字段说明：

- `name`：稳定唯一标识，会被 trim 并转为小写，不能包含空白字符。
- `source_type`：支持 `local_password`、`oauth2`、`oidc_upstream`、`ldap`。
- `display_name`：面向管理界面或集成文档展示的名称。
- `config`：身份源配置对象。Keylo 当前只校验它是 JSON object，具体 schema 由后续接入实现定义；响应会将 key 名含 `secret`、`password` 或等于 `token` 的配置值脱敏，提交后的敏感值不能通过读取接口回显。
- `allowed_user_class`：该来源唯一允许创建或自动关联的用户类别，支持 `external_customer`、`internal_employee`，默认 `external_customer`。上游 claim、邮箱或域名不能覆盖此值。
- `organization_strategy`：组织归属策略，支持 `none`、`fixed`，默认 `none`。`fixed` 必须同时提供 `organization_id`；不支持从 claim 或请求头动态选择组织。
- `organization_id`：`fixed` 策略的唯一组织。external customer 来源只能绑定 active customer 组织，internal employee 来源只能绑定 active internal 组织。

`oidc_upstream` 现要求 `config` 包含 `issuer`、`client_id`、`client_secret`、`redirect_uri` 与可选 `scopes`。issuer 必须为不含 query/fragment 的 HTTPS URL；redirect URI 必须为 HTTPS，开发期允许 `localhost`、`127.0.0.1`、`[::1]` 的 HTTP 回调。完全隔离的内网可在该身份源的 `config` 中显式设置 `allow_insecure_internal_http: true`，允许 issuer、Discovery endpoint 和 callback 使用 HTTP；此设置只能用于受控网络，不得跨越公网、共享办公网或不受控 Wi-Fi，且不得暴露到不受信任网络。scopes 必须唯一且包含 `openid`。登录入口为 `GET /v1/upstream/oidc/{source_name}/login`，回调为 `GET /v1/upstream/oidc/callback`；回调会校验 Discovery、PKCE、state、nonce、ID Token 签名、issuer、audience、`azp` 和 expiry。Discovery 与 JWKS 请求使用 5 秒超时；经过校验的元数据按 source 的 `updated_at` 配置版本缓存最多 5 分钟，source 配置或状态更新会自然失效旧缓存，遇到未知签名 `kid` 时只执行一次 JWKS 强制刷新。多受众 ID Token 必须把 `azp` 设为 Keylo 的 client ID；单受众 token 若带 `azp`，它也必须匹配。Keylo 目前以 `client_secret_basic` 完成 confidential client 的 token 认证；若 Discovery 显式声明的 `token_endpoint_auth_methods_supported` 不包含它，注册和登录都会拒绝，避免进入必然失败的兼容性路径。若 Discovery 提供 `userinfo_endpoint`，Keylo 会用 token response 的 access token 获取资料，并要求 UserInfo 的 `sub` 与已验证 ID Token 完全一致；UserInfo 只补齐 ID Token 缺失的 profile fields，不能覆盖已验证声明。

Keylo 当前只接受 RS256 签名的 ID Token；若 Discovery 显式声明的 `id_token_signing_alg_values_supported` 不包含 RS256，注册和登录都会拒绝，避免将授权码交给无法被当前验证器安全处理的上游身份源。

成功回调返回标准 Keylo `AuthBody`，包含 Bearer access token、可轮换 refresh token 和 `expires_in`。令牌代表已关联的本地用户，沿用本地用户的角色、权限和会话策略；已验证的上游邮箱只会更新本地 `email_verified` 状态，不会自动改写本地邮箱；令牌及上游 ID Token 不会出现在审计详情中。固定组织来源的 JIT 用户会建立 active membership，access/refresh token 与 refresh session 都固定到该组织；组织、用户、Principal 或 membership 失效后，回调与刷新均失败关闭。

上游 `(source, sub)` 到 Keylo 用户的绑定是不可改绑的：并发登录若发现该上游主体已经关联到其他用户，回调会返回冲突，绝不会覆盖既有映射。JIT 创建若在绑定阶段发生该冲突，会清理刚创建的无密码用户。

已关联用户的上游邮箱变化以稳定 `sub` 为准继续登录，但不会自动改写 Keylo 的本地邮箱。Keylo 仅保存最新已观测的上游邮箱与验证状态供后续人工处理，并记录不含邮箱明文的审计事件；只有上游邮箱与本地邮箱匹配时才会提升本地 `email_verified`，管理员可按本地用户更新流程完成邮箱变更。

已登录用户可调用 `GET /v1/user/identity-sources/links` 查看自己的已关联 OIDC upstream 身份源（仅返回来源标识、展示名和关联时间），再通过 `DELETE /v1/user/identity-sources/{source_id}/link` 解除关联。解除操作会撤销仅由该身份源签发的 refresh session 并写入审计日志；若该关联是用户唯一的登录方式，接口返回冲突而不执行解除，避免用户把自己锁在账户之外。
- `claim_mapping`：外部身份字段到 Keylo 标准字段的映射对象。`oidc_upstream` 仅支持 `external_subject`、`email`、`username`、`email_verified` 四个本地字段，值为已签名 ID Token 中的 claim 名；缺省时分别使用 `sub`、`email`、`preferred_username`、`email_verified`。映射到已有账号的邮箱仍需映射后的 `email_verified` 为 `true`，不会因自定义映射降低自动关联的安全要求。
- `jit_enabled`：是否允许在没有映射和同邮箱账号时创建无密码的 Keylo 用户，默认 `false`。创建类别只能来自 `allowed_user_class`。
- `auto_link_enabled`：是否允许把已有同邮箱 Keylo 用户关联到上游身份，默认 `true`。仅上游 ID Token 声明 `email_verified: true`、本地 `user_class` 与来源策略一致且固定组织 membership 已 active 时才会自动关联；否则拒绝自动关联，避免未验证邮箱或来源策略跨越账户边界。
- `active`：是否启用该身份源，默认 `true`。

`PUT /v1/admin/identity-sources/{source_id}` 支持局部更新：`display_name`、`description`、`config`、`claim_mapping`、`jit_enabled`、`auto_link_enabled`、`active`、`allowed_user_class`、`organization_strategy`、`organization_id`。将策略切换为 `none` 会清除组织归属；策略、claim mapping 或 config 变化都属于 trust boundary 变更，会撤销该来源现有 refresh session 和未完成的回调事务。

更新 `config` 时，读取接口返回的 `[REDACTED]` 敏感字段会保留数据库中的原值；只有提交新的非脱敏值才会替换凭据。这样可以安全地读取、编辑非敏感配置后再保存。

关联列表只返回 Keylo `user_id`、用户名、邮箱和关联时间，不返回上游 `sub`、ID Token、access token 或任何身份源凭据。

管理员解除关联会撤销该用户通过此身份源签发的 refresh session，并记录审计；若该关联是用户唯一的登录方式，接口返回冲突而不执行解除。

将一个已启用的 `oidc_upstream` 身份源更新为 `active: false`，或替换其 `config`（例如 issuer、client 或凭据）时，Keylo 会立即撤销该来源的所有未撤销 refresh session，并删除尚未回调的浏览器授权事务，避免旧 trust configuration 下的 state 被继续使用。审计记录管理员、来源 ID、撤销会话数和失效事务数；禁用记录为 `identity_source.disabled`，配置替换记录为 `identity_source.reconfigured`。已经签发的短期 access token 仍按其既有过期时间失效。

---

## 9. 服务间认证接口

### 9.1 公开接口

| 方法 | 路径 | 鉴权 | 说明 |
|---|---|---|---|
| POST | `/v1/service/token` | 否 | 服务凭证换取 `service_access` token |

请求体：

```json
{
  "service_id": "order-svc",
  "service_secret": "secret",
  "audience": "inventory-svc",
  "scope": "read write"
}
```

响应体：

```json
{
  "access_token": "...",
  "token_type": "Bearer",
  "expires_in": 3600,
  "scope": "read write"
}
```

`expires_in` 优先使用服务客户端的 `token_ttl_seconds`；未配置时使用全局 `SERVICE_TOKEN_EXPIRY_SECONDS`。

服务 Token 的组织边界只能从已注册 service client 的持久化记录派生，`/v1/service/token` 不接受 `organization_id`、请求头或 audience/scope 以外的字段来切换组织。organization-scoped client 签发的 JWT 会包含其唯一的 `organization_id`；每次使用时都会实时检查 service client、service Principal、组织和 active membership。组织停用、服务 Principal 停用或 membership 变为 pending/suspended/removed 时，已有 Token 和新的签发请求都会被拒绝。

该入口会在凭证查询前按客户端 IP 和 `service_id` 执行双层限流，窗口和请求数分别复用 `AUTH_RATE_LIMIT_WINDOW_SECONDS`、`AUTH_GLOBAL_RATE_LIMIT_MAX_REQUESTS` 与 `AUTH_RATE_LIMIT_MAX_REQUESTS`。客户端 IP 默认取 TCP peer address；只有 `TRUST_PROXY_HEADERS=true` 时才使用 `X-Forwarded-For` / `X-Real-IP`。连续错误凭证会按 `MAX_FAILED_LOGIN_ATTEMPTS` 和 `LOGIN_LOCKOUT_SECONDS` 锁定对应 service client；锁定期间返回 `429 too_many_requests`，有效凭证成功换取 Token 后清除失败计数。限流、锁定和失败事件会写入审计，审计不包含原始 service secret 或明文 IP，只保留稳定的非敏感 IP 摘要；认证结果和限流拒绝计入固定 metrics。

### 9.2 服务受保护接口

| 方法 | 路径 | 鉴权 |
|---|---|---|
| POST | `/v1/service/introspect` | service_access + `read` |

请求体：

```json
{
  "token": "..."
}
```

`/v1/service/introspect` 与 `/v1/auth/introspect` 只接受 active platform-scoped service client 作为调用方。organization-scoped service Token 不能用内省端点探测 platform 或其他组织 Token 的状态。

### 9.3 服务管理接口（admin）

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/v1/admin/services?organization_id=&scope_kind=&active=&limit=&offset=` | 服务列表；精确过滤 scope，limit 默认 50、最大 200，offset 默认 0，返回 `has_more/next_offset` |
| POST | `/v1/admin/services` | 注册服务 |
| GET | `/v1/admin/services/{service_id}` | 服务详情 |
| PUT | `/v1/admin/services/{service_id}` | 更新服务 |
| POST | `/v1/admin/services/{service_id}/rotate-secret` | 轮换服务密钥 |

`POST /v1/admin/services` 请求体：

```json
{
  "service_id": "order-svc",
  "service_secret": "secret",
  "name": "Order Service",
  "description": "Order domain API",
  "organization_id": "org-acme",
  "allowed_scopes": ["read", "write"],
  "allowed_audiences": ["inventory-svc"],
  "integration_type": "internal",
  "introspection_allowed": true,
  "token_ttl_seconds": 3600,
  "owner": "Platform Team",
  "contact": "platform@example.com"
}
```

字段说明：

- `allowed_scopes`：该服务最多可申请的 scope 集合。
- `allowed_audiences`：该服务最多可访问的目标 audience 集合，`"*"` 表示不限。
- `organization_id`：可选。省略时创建显式 `platform` service client；提供时必须是 active organization，创建结果为显式 `organization` scope，并原子创建该 service Principal 的 active organization membership。
- `integration_type`：可选集成类型，默认 `internal`。建议使用 `internal`、`third_party`、`gateway`、`job` 等稳定枚举值。
- `introspection_allowed`：是否允许 platform-scoped 服务调用 `/v1/auth/introspect` 和 `/v1/service/introspect`，默认 `true`；organization-scoped 服务始终不能调用这些端点。
- `token_ttl_seconds`：该服务 token TTL。为空时使用全局 `SERVICE_TOKEN_EXPIRY_SECONDS`。
- `owner` / `contact`：运维归属信息，用于审计、轮换和事故联系。

输入约束：

- `allowed_scopes` 与 `allowed_audiences` 至少包含一个值。
- 列表项会自动 trim、去重并排序。
- 列表项不能是空字符串，也不能包含空白字符；多个 scope 请用数组多项表达，不要写成 `"read write"`。
- `allowed_audiences` 可使用 `*` 通配；`allowed_scopes` 不允许使用 `*`。
- `token_ttl_seconds` 必须大于 0，且不能超过 `REFRESH_TOKEN_EXPIRY_SECONDS`。

`GET /v1/admin/services/{service_id}` 与列表接口会返回上述服务元数据，以及不可变的 `scope_kind`（`platform` 或 `organization`）和可选 `organization_id`，但不会返回密钥或密钥 hash。`PUT` 不接受也不能变更 scope；需要变更组织边界时必须注册新的 service client 和凭证。customer organization 的 owner/admin 应使用上一节的 `/v1/organizations/{organization_id}/services` 路由管理自己的 organization-scoped service，不能通过平台管理路由获得跨组织能力。

`POST /v1/admin/services/{service_id}/rotate-secret`：

- 请求体可选 `new_secret`。传入时响应不会回显明文。
- 省略 `new_secret` 时服务端生成新密钥，并在响应的 `new_secret` 字段中一次性返回。
- 响应包含 `secret_generated`。

### 9.4 运行时安全约定

- 登录和内省接口按客户端 IP 限流。默认使用 TCP peer IP；只有 `TRUST_PROXY_HEADERS=true` 时才信任 `X-Forwarded-For` / `X-Real-IP`。
- 浏览器跨域请求按 `CORS_ALLOWED_ORIGINS` 白名单校验 Origin；配置值必须是 scheme + host + 可选端口，不应包含路径。
- `/readyz` 默认要求数据库可用；无数据库路由只应在非生产环境显式设置 `ALLOW_IN_MEMORY_FALLBACK=true` 时使用。数据库探测有短超时，失败时仅返回稳定公开错误。不要公开包含连接地址或凭据的日志。

---

## 10. 通用响应格式

### 10.1 业务接口（多数）

成功：

```json
{
  "success": true,
  "data": {}
}
```

失败：

```json
{
  "success": false,
  "error": "...",
  "message": "..."
}
```

### 10.2 认证错误（`AuthError`）

```json
{
  "code": 1012,
  "error": "insufficient_scope",
  "message": "Insufficient scope"
}
```

---

## 11. Claims 参考

Access token 关键字段：

- `sub`：主体标识（Subject）。通常为 `user:<username>`、`client:<client_id>` 或特定主体 ID，用于后端识别请求发起方，不建议作为用户表主键使用。
- `uid`：用户主键 ID（`users.id`）。当 token 代表用户主体时应优先使用 `uid` 进行用户关联与数据查询。
- `principal_id`：Keylo 2.0 统一 Principal ID。用户、服务和客户端都应能映射到该 ID。
- `principal_type`：Principal 类型，当前为 `user`、`service` 或 `client`。
- `iss`：签发方（Issuer）。用于校验 token 来源是否可信，需与服务端配置的发行者一致。
- `aud`：受众（Audience）。标识 token 目标服务（如 `keylo`）；后端应校验是否匹配当前资源服务。
- `token_type`：令牌类型。当前常见为 `access`（访问令牌）、`refresh`（刷新令牌）、`service_access` 或受限的 `customer_support_access`；每个受保护接口只接受其声明的类型。
- `password_change_required`：密码重置后的首次登录标记。为 `true` 时，服务端只允许完成身份查看、退出、MFA 验证和修改密码；缺失或为 `false` 表示正常 token。
- `scope`（数组）：权限点集合。用于接口级授权判断，建议采用能力点命名（如 `ssc.camera.write`）。
- `role`（数组，兼容历史字符串）：角色集合。用于粗粒度角色判断（如 `admin`、`user`）；当前输出为数组，兼容历史单字符串。
- `exp`：过期时间（Unix 时间戳，秒）。当前时间超过该值后 token 无效。
- `iat`：签发时间（Unix 时间戳，秒）。可用于排查时钟漂移、审计与会话时序分析。
- `jti`：令牌唯一 ID（JWT ID）。用于黑名单吊销、幂等追踪与审计定位。

### 11.1 稳定契约与扩展字段

第三方服务应只把以下字段作为稳定契约消费：`iss`、`sub`、`aud`、`exp`、`iat`、`jti`、`scope`、`role`、`token_type`、`uid`、`principal_id`、`principal_type`、`password_change_required`。密码重置后的首次登录 token 带 `password_change_required=true`；完成修改密码后签发的 token 不再带该字段。

Keylo 后续可能在 token 中增加更多字段。第三方服务应忽略未知 claims，避免将未文档化字段作为授权依据。

`customer_support_access` 是 Keylo 内置的受限支持 token，不是第三方通用 access token。它额外包含 `organization_id` 和 `customer_support_grant_id`；只有 Keylo 的 `/v1/customer-support/organizations/*` 路由可以将这些字段用于授权，资源服务不得仅凭这两个字段开放客户数据。

### 11.2 Audience 配置

Keylo 使用 `JWT_AUDIENCES` 配置原生 JWT 解码时可接受的受众，默认值为 `keylo,crawler`。
此配置不改变原生用户令牌的签发受众。将业务服务标识加入白名单不会签发面向该服务的用户令牌。
服务令牌使用服务客户端的 `allowed_audiences` 限制签发目标，接收端须核验自己的受众和令牌类型。

原生登录签发的 API access、refresh 和客户支持令牌使用 `aud=keylo`。默认配置不再接受旧值
`admin-backend`。显式设置 `JWT_AUDIENCES` 的部署须包含 `keylo`。服务客户端和机器凭据的授权范围
不会自动改变，须按实际目标核对并更新。OIDC 令牌仍使用对应的客户端 ID 作为受众。
旧会话的处理见[应用接入设计中的兼容计划](../plans/03-application-realtime-authorization.md)。

## 12. 后端校验建议顺序（推荐）

为保证安全性与可观测性，建议后端按以下顺序做统一校验：

1. 验证 `Authorization` 头存在且格式正确（Bearer）。
2. 验签并校验基础声明：`iss`、`exp`、`iat`。
3. 校验 `token_type=access`（否则返回 `token_type_invalid`）。
4. 校验 `aud` 是否匹配当前资源服务（否则返回 `invalid_audience`）。
5. 按接口策略校验 `scope`（否则返回 `insufficient_scope`）。
6. 按接口策略校验 `role`（否则返回 `insufficient_role`）。
7. 如启用吊销机制，校验 `jti` / token 是否在黑名单。
8. 通过后再进入业务处理。

说明：高敏接口可叠加内省（introspect）作为防御纵深。

## 13. 前端使用建议（非安全边界）

- 前端可使用 `scope` 与 `role` 做导航、按钮、页面块的显示控制。
- 前端隐藏仅用于体验优化，**不作为安全边界**。
- 真正访问控制必须由后端再次校验 token claims。
- 当权限变更后，应引导前端刷新 token，以拿到最新 claims。

## 14. 权限变更生效策略

- 角色/权限变更后，对“新签发 token”立即生效。
- 已签发旧 token 在过期前仍可能保留旧权限。
- 若需立即失效，建议结合黑名单或缩短 access token 生命周期。

<!-- markdownlint-enable MD060 -->
