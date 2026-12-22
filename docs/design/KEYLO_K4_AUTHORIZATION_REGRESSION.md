# K4 授权回归记录

## 术语和命名规则

| 术语 | 英文 | 职责 | 不包含的职责 |
| --- | --- | --- | --- |
| BOLA | Broken Object Level Authorization | 检查主体是否能访问指定组织和对象 | 不替代全部路由策略检查 |
| 组织成员关系 | organization membership | 表示主体在组织中的 active 成员状态 | 不等同于角色或权限 |
| `ordinary_user` | `ordinary_user` | 默认普通用户角色 | 不授予平台管理员权限 |
| 角色权限触发器 | role-permission trigger | 在 `role_permissions` 写入、更新和删除时执行不变性检查 | 不替代角色或组织成员关系检查 |
| 隔离验收库 | isolated acceptance database | 为本次测试新建的 PostgreSQL 17 数据库 | 不代表生产数据库或生产数据 |

本文中的“组织成员关系”固定指 `organization_memberships` 中状态为
`active` 的记录。本文中的“精确组织范围”指先核验主体对目标组织的 active
membership，再设置同一事务的 Tenant context。

## 范围和结论

本记录覆盖以下两个 K4 授权回归切片：

1. 组织资源读取必须先通过目标组织的 active membership 检查。
2. `ordinary_user` 权限触发器必须允许非普通角色的外键级联删除，并继续保护
   `ordinary_user` 的固定权限。

这两个切片已在新建 PostgreSQL 17 隔离验收库中通过定向 Rust 测试。它们不表示
K4 阶段已经完成。当前 K4 状态仍为“实施中”。

## BOLA：精确组织成员关系修复

### 修复内容

`begin_resource_scope_transaction` 在组织资源路径中改为调用
`set_tenant_context_for_organization_if_member`，并传入当前 `principal_id` 和目标
`organization_id`。该 helper 只在组织处于 active 状态且主体具有 active
membership 时返回 Tenant context。

如果主体缺少目标组织的 active membership，资源路径立即返回
`resource_organization_membership_required`。检查发生在
`authorized_resources_for_principal_in_organization` 读取资源和计算通配权限之前，
因此角色或权限记录不能单独绕过组织边界。缺少主体标识时，路径继续返回
`resource_tenant_scope_requires_principal`。

相关实现：

- [`src/db/resource.rs`](../../src/db/resource.rs) 的
  `begin_resource_scope_transaction`。
- [`src/db/tenant.rs`](../../src/db/tenant.rs) 的
  `set_tenant_context_for_organization_if_member`。
- [`tests/k4_authorization_regression.rs`](../../tests/k4_authorization_regression.rs)
  的 `organization_resources_reject_cross_organization_access`。

### 回归断言

测试为主体建立 Organization A 的 active membership 和角色权限，并创建
Organization A、Organization B 的资源。结果必须同时满足：

- 读取 Organization A 的资源成功。
- 主体没有 Organization B 的资源权限。
- 直接请求 Organization B 的资源失败，错误文本精确为
  `resource_organization_membership_required`。

该测试验证一个组织资源路径的 BOLA 负例。它不能代表所有 API 路由和所有对象类型
都已经完成 BOLA/BFLA 验收。

## `ordinary_user` 级联触发器 NULL 安全修复

新增迁移
[`migrations/20261222160000_fix_ordinary_role_permission_cascade.sql`](../../migrations/20261222160000_fix_ordinary_role_permission_cascade.sql)，
用 `CREATE OR REPLACE FUNCTION enforce_ordinary_user_role_permissions()` 替换现有
函数实现。

触发器先按 `COALESCE(NEW.role_id, OLD.role_id)` 查询角色名称：

- `DELETE` 时，如果查询结果为 `NULL` 或角色名称不是 `ordinary_user`，返回 `OLD`。
  这样外键级联删除在父角色已不可见时仍可完成。
- `DELETE` 时，如果角色名称为 `ordinary_user`，继续抛出
  `ordinary_user role permissions are immutable`。
- `INSERT` 或 `UPDATE` 时，如果查询结果为 `NULL` 或角色名称不是
  `ordinary_user`，返回 `NEW`。
- `ordinary_user` 的权限名称白名单保持不变，只允许
  `keylo:menu:dashboard:read`、`keylo:menu:profile:read` 和
  `keylo:menu:sessions:read`。

该迁移只替换函数定义。已有
`trg_ordinary_user_role_permissions` 触发器会继续调用同名函数。

## PostgreSQL 17 定向验收

验收在新建 PostgreSQL 17 隔离数据库中执行。测试通过 `TEST_DATABASE_URL` 连接，
每个测试在启动时运行当前仓库迁移；数据库、测试数据和连接配置不代表生产环境。

| 测试目标 | 测试文件 | 结果 | 覆盖范围 |
| --- | --- | ---: | --- |
| 平台角色继承 runtime | `k4_role_inheritance_runtime` | 1/1 | parent→child 权限传递、用户和 Principal 读取、重复边、周期边、组织角色跨 scope 拒绝、撤销后失效 |
| K4 授权回归 | `k4_authorization_regression` | 3/3 | 普通客户默认拒绝、组织资源 BOLA 负例、并发权限撤销单胜者和实时拒绝 |

可复跑命令如下。`TEST_DATABASE_URL` 必须指向本次新建的 PostgreSQL 17 验收库：

```text
TEST_DATABASE_URL=<fresh PostgreSQL 17 URL> cargo test --locked --test k4_role_inheritance_runtime -- --ignored --nocapture
TEST_DATABASE_URL=<fresh PostgreSQL 17 URL> cargo test --locked --test k4_authorization_regression -- --ignored --nocapture
```

## Rust 工具检查

以下检查通过：

```text
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
```

格式检查和严格 Clippy 只证明当前 Rust 代码覆盖的静态范围。它们不替代 PostgreSQL
隔离验收、生产数据库权限核对、真实外部消费者兼容或完整 K4 阶段验收。

## 剩余 K4 未完成项

当前已通过的 1/1 和 3/3 是定向切片结果。以下工作仍未完成：

- 全量 API 路由分类、稳定 `operation_id`、逐操作权限映射和默认拒绝矩阵。
- 角色继承在所有授权读写路径中的完整接入和跨 scope 运行时证据；当前只覆盖平台角色继承的定向测试。
- 临时授权、职责分离、委派和最后管理员保护。
- BFLA 及更广的 BOLA 矩阵，包括其他资源类型、管理入口、服务入口和跨组织路径。
- 更广的撤权并发、缓存失效和实时授权检查矩阵；当前只覆盖角色权限撤销路径。
- 真实生产运行角色授权、部署 schema、远程 CI、外部消费者兼容和生产运维证据。

因此，本记录的状态是“局部回归通过，K4 实施中”。不得将本记录写成 K4 阶段完成或生产发布证据。

## Admin user migration 写操作矩阵

`POST /v1/admin/users/migrations/import` 和 `POST /v1/admin/users/migrations/jobs` 已从
`admin_user_routes` 拆到 `human_admin_user_migration_routes`。两个写入口同时经过
`admin_authorization` 和 `human_platform_admin_authorization`；用户读取、既有用户
create/provision/update/delete 以及 `GET /v1/admin/users/migrations/jobs/{job_id}`
继续使用各自原有路由组。

| operation | machine token | human 无近期因子 | human 近期 TOTP | 语义和审计检查 |
| --- | --- | --- | --- | --- |
| `admin.user.migrations.import` | 403 | 403 | 200 | 同一 `external_user_id` 的重复导入更新原用户；记录具名用户 actor |
| `admin.user.migrations.jobs.create` | 403 | 403 | 200 | 创建后台任务并查询完成状态；任务导入保留具名用户 actor |
| `admin.user.migrations.jobs.get` | 按既有 admin read 策略 | 按既有 admin read 策略 | 按既有 admin read 策略 | 读取任务状态，不改变写操作边界 |

独立 HTTP 回归 `user_migrations_require_human_recent_factor_and_audit_actor` 已在
Docker PostgreSQL 17 + Mailpit 中通过 1/1，覆盖上述写操作负例、近期因子成功路径、
更新幂等、后台任务状态和 audit actor。该结果只证明本地隔离环境，不表示生产部署或
外部消费者验收。

## Platform organization 写操作矩阵

`POST /v1/admin/organizations`、`PUT /v1/admin/organizations/{organization_id}/status` 和
`PUT /v1/admin/organizations/{organization_id}/memberships/{principal_id}` 已从
`organization_admin_routes` 拆到 `human_admin_organization_mutation_routes`。三个写入口同时
经过 `admin_authorization` 和 `human_platform_admin_authorization`；组织读取和
`/v1/organizations/*` delegated 路由保持原有边界。

| operation | machine token | human 无近期因子 | human 近期 TOTP | 语义和审计检查 |
| --- | --- | --- | --- | --- |
| `platform.organization.create` | 403 | 403 | 200 | 创建组织并记录具名用户 actor |
| `platform.organization.status.update` | 403 | 403 | 200 | disabled/active 生命周期更新并记录具名用户 actor |
| `platform.organization.membership.upsert` | 403 | 403 | 200 | customer 组织成员写入；external customer 写入 internal 组织返回 400 |

独立 HTTP 回归 `organization_mutations_require_human_recent_factor_and_audit_actor` 已在
Docker PostgreSQL 17 + Mailpit 中通过 1/1，覆盖机器拒绝、无近期因子拒绝、近期 TOTP、
组织状态和成员写入、组织类型边界及 audit actor。该结果只证明本地隔离环境，不表示
生产部署或外部消费者验收。

## Platform department/post 写操作矩阵

`POST/PUT/deactivate /v1/admin/organizations/{organization_id}/departments...` 和
`POST/PUT/deactivate /v1/admin/organizations/{organization_id}/posts...` 已从
`department_admin_routes`、`post_admin_routes` 拆到
`human_admin_department_mutation_routes`、`human_admin_post_mutation_routes`。
平台列表读取保持原有 admin middleware；六个写入口同时经过 `admin_authorization` 和
`human_platform_admin_authorization`。组织 delegated department/post 路由保持原边界。

| operation group | machine token | human 无近期因子 | human 近期 TOTP | 语义和审计检查 |
| --- | --- | --- | --- | --- |
| `platform.organization.departments.{create,update,deactivate}` | 403 | 403 | 200 | 生命周期写入、跨组织目标拒绝和具名用户 actor |
| `platform.organization.posts.{create,update,deactivate}` | 403 | 403 | 200 | 生命周期写入、跨组织目标拒绝和具名用户 actor |

独立 HTTP 回归 `department_mutations_require_human_recent_factor_and_audit_actor` 和
`post_mutations_require_human_recent_factor_and_audit_actor` 已在 Docker PostgreSQL 17 +
Mailpit 中通过 1/1，覆盖上述写操作负例、近期因子成功路径、停用语义、跨组织拒绝和
audit actor。该结果只证明本地隔离环境，不表示生产部署或外部消费者验收。

## Platform entitlement/quota 写操作矩阵

`POST/PUT /v1/admin/entitlements`、`POST/PUT /v1/admin/quotas` 已从
`entitlement_admin_routes`、`quota_admin_routes` 拆到
`human_admin_entitlement_mutation_routes`、`human_admin_quota_mutation_routes`。
平台列表和详情读取保持原有 admin middleware；四个写入口同时经过 `admin_authorization`
和 `human_platform_admin_authorization`。`/v1/tenant/entitlements` 与 `/v1/tenant/quotas`
的租户自助服务路由保持原边界。

| operation group | machine token | human 无近期因子 | human 近期 TOTP | 语义和审计检查 |
| --- | --- | --- | --- | --- |
| `platform.entitlements.{create,update}` | 403 | 403 | 200 | 创建、状态更新、无效 Tenant 拒绝和具名用户 actor |
| `platform.quotas.{create,update}` | 403 | 403 | 200 | 创建、限制值/状态更新、无效 Tenant 拒绝和具名用户 actor |

独立 HTTP 回归 `entitlement_mutations_require_human_recent_factor_and_audit_actor` 和
`quota_mutations_require_human_recent_factor_and_audit_actor` 已新增，待主会话在 Docker
PostgreSQL 17 + Mailpit 中验收。该回归只证明本地隔离环境，不表示生产部署或外部消费者验收。

## Platform service client 写操作矩阵

`POST /v1/admin/services` 和 `PUT /v1/admin/services/{service_id}` 已从
`service_admin_routes` 拆到 `human_admin_service_mutation_routes`。服务列表和详情读取保持
原有 admin middleware，service secret rotation 保持 `human_admin_service_routes`。两个 CRUD
写入口同时经过 `admin_authorization` 和 `human_platform_admin_authorization`，注册和更新审计
使用具名 human user actor。

| operation group | machine token | human 无近期因子 | human 近期 TOTP | 语义和审计检查 |
| --- | --- | --- | --- | --- |
| `platform.services.{create,update}` | 403 | 403 | 200 | secret 不出现在响应或读取结果；非法 scope 拒绝；记录具名用户 actor |
| `platform.services.{list,get}` | 按既有 admin read 策略 | 按既有 admin read 策略 | 按既有 admin read 策略 | 读取保持原边界 |

独立 HTTP 回归 `service_client_mutations_require_human_recent_factor_and_audit_actor` 已新增，
待主会话在 Docker PostgreSQL 17 + Mailpit 中验收。该回归只证明本地隔离环境，不表示生产
部署或外部消费者验收。

## Auth admin 高风险写操作矩阵

`POST /v1/admin/blacklist`、`POST /v1/admin/audit-logs/cleanup`、`POST /v1/admin/clients`
和 `PUT /v1/admin/clients/{client_id}` 已从 `admin_router` 拆到
`human_admin_auth_mutation_routes`。四个写入口同时经过 `admin_authorization` 和
`human_platform_admin_authorization`；黑名单、审计日志和管理客户端读取保持原有 admin
read 边界，client secret rotation 保持既有独立 human route。

| operation | machine token | human 无近期因子 | human 近期 TOTP | 语义和审计检查 |
| --- | --- | --- | --- | --- |
| `admin.clients.list` | 按既有 admin read 策略 | 按既有 admin read 策略 | 按既有 admin read 策略 | 读取管理客户端列表，不改变写操作边界 |
| `admin.blacklist.list` | 按既有 admin read 策略 | 按既有 admin read 策略 | 按既有 admin read 策略 | 读取黑名单摘要，不改变写操作边界 |
| `admin.audit_logs.list` | 按既有 admin read 策略 | 按既有 admin read 策略 | 按既有 admin read 策略 | 分页读取审计日志，不改变写操作边界 |
| `admin.audit_logs.export` | 按既有 admin read 策略 | 按既有 admin read 策略 | 按既有 admin read 策略 | 导出脱敏审计日志，不改变写操作边界 |
| `admin.blacklist.write` | 403 | 403 | 200 | 写入黑名单，响应不回显 token，记录具名用户 actor |
| `admin.audit_logs.cleanup` | 403 | 403 | 200 | 保留期清理并记录删除数量和具名用户 actor |
| `admin.clients.create` | 403 | 403 | 200 | 管理客户端创建，secret 不出现在响应，记录具名用户 actor |
| `admin.clients.update` | 403 | 403 | 200 | 客户端更新、停用和 secret 脱敏，记录具名用户 actor |

独立 HTTP 回归 `auth_admin_mutations_require_human_recent_factor_and_audit_actor` 已新增，
待主会话在 Docker PostgreSQL 17 + Mailpit 中验收。该回归只证明本地隔离环境，不表示生产
部署或外部消费者验收。

## Authorization surface operation registry

`authorization_routes` 的四个授权入口已登记稳定 `operation_id`：权限检查、批量检查、
当前主体 effective permissions 和 resource tree。它们保留 `public_operation_pdp_middleware`
作为入口边界，因此 registry 使用 `public`/`client` 组合；handler 随后必须核验 Bearer、
service token 或受限 machine API key，并按当前主体和组织上下文执行授权。该 public registry
标识不表示匿名调用可用，也不替代 handler 的身份核验。

`authorization_routes_have_explicit_handler_auth_boundary` 覆盖四个方法/路径组合，既有
authorization/RBAC HTTP 回归继续提供 BOLA、组织边界和主体权限结果证据。

## MFA protected user operation registry

`self_user_routes` 的四个 MFA POST 路由已登记稳定 `operation_id`，使用 `user.self` 权限和
`user_authorization_middleware`：TOTP enrollment、TOTP verification、TOTP reset 和 recent
MFA verification。MFA handler 继续执行 token-bound proof、速率限制、恢复码消费和失败关闭；
registry 分类不改变这些安全检查。

## ABAC policy operation registry

`policy_admin_routes` 的六个 ABAC policy 管理 POST 路由已登记稳定 `operation_id`，并使用
现有 `abac.policy.*` 权限完成 `admin_permission_for_request` 与 operation PDP 映射：策略
校验、draft 创建、publish、rollback、simulate 和 evaluate 均有独立登记。该切片保持现有
generic admin middleware 以及 handler 内的 `require_policy_permission` 检查；不改变策略
数据、审计或 ABAC 运行语义。

`abac_policy_routes_have_explicit_policy_metadata` 和 RBAC unit mapping 覆盖六个方法/路径
组合。现有 ABAC HTTP 与持久化回归继续提供策略校验、版本生命周期和属性评估证据。

## Resource admin operation registry

`resource_admin_routes` 的八个实际 HTTP 路由已登记稳定 `operation_id`，并接入
`admin_permission_for_request` 的 `admin.resources.read`/`admin.resources.write` 映射：资源
列表、创建、更新、变更列表、版本回退、权限列表、权限分配和权限撤销均有独立登记。
该切片只补齐 operation registry 和逐方法 PDP 映射，保留现有 generic admin middleware、
machine/global scope、组织 scope 和跨组织拒绝语义，不把共用路径强行拆成人类管理员路由。

`resource_admin_routes_have_explicit_policy_metadata` 与 RBAC unit mapping 覆盖全部八个
方法/路径组合；现有 `rbac_integration_test` 继续覆盖 create/update/revert/permission 行为
和跨组织拒绝。该结果是路由分类和本地 Rust 回归证据，不表示完整 resource BOLA/BFLA 矩阵或
生产运行角色验收。

## Identity source operation registry

`identity_admin_routes` 的四个既有管理路由已登记稳定 `operation_id`，并接入
`admin_permission_for_request` 的 identity source read/write 映射：identity source
列表、创建、OIDC discovery 和 links 列表均有独立登记。已有 source get、human source
update 和 human unlink operation 保持原有 route group 与 middleware。

该切片只补齐 operation registry 和逐方法 PDP 映射，不改变 identity source 的组织范围、
generic admin 读取、human update/unlink 或外部 OIDC 运行语义。

## Identity self operation registry

`identity_self_routes` 的两个用户自有上游身份入口已登记为
`user.identity_sources.links.list` 和 `user.identity_sources.unlink`。两个入口使用
`user` access type、`active` organization scope、`client` application scope、`user.self`
required permission 和 `user_authorization_middleware`。处理器继续按当前主体、identity source
和外部 mapping 执行列表、unlink、最后登录保护、session revoke 与审计检查；登记不扩大主体
范围或跨组织访问能力。

`identity_self_routes_have_explicit_user_policy_metadata` 和全量 operation PDP 回归覆盖两个
method/path/handler 组合。

## Machine admin operation registry

`machine_admin_routes` 的六个 platform machine 管理路由已登记稳定
`operation_id`，并接入 `admin_permission_for_request` 的 device 和 API key 权限映射：
device 列表/创建/读取/更新以及 API key 列表/创建均保持现有 platform admin generic
middleware。已有 API key rotate/revoke 的 human route operation 继续使用独立的人类管理员
边界；organization machine routes 不属于本切片。

`machine_admin_routes_have_explicit_platform_policy_metadata` 和 RBAC unit mapping 覆盖
六个 generic machine operation 及两个既有 human API key operation。本切片只补齐 registry
和逐方法 PDP 映射，不改变 machine/global 或组织 scope 行为。

## Organization machine operation registry

`organization_machine_routes` 的八个实际 HTTP operation 已登记稳定
`organization.machine.*` operation id，使用 `user` access type、`active` organization scope、
`client` application scope 和 `user_authorization_middleware`。device 列表/创建/读取/更新以及
organization machine Principal 的 API key 列表/创建/轮换/撤销均保留 signed active organization
context，并由 handler 继续实时核验 owner/admin delegated membership、目标 Principal scope 和
近期 MFA。registry 只描述运行边界，不把 API key secret 写入登记数据，也不改变跨组织或停用组织的
失败关闭语义。

`organization_machine_routes_have_explicit_user_policy_metadata` 覆盖全部八个 method/path/
handler 组合，operation PDP 继续要求 organization id，既有 organization machine HTTP integration
继续覆盖跨组织 device/API key 拒绝、scope 不可迁移、key rotation 和 revoke 行为。

## Organization OIDC client operation registry

`src/routes/oidc.rs` 的 `organization_routes` 当前声明五个 organization-scoped OIDC client
operation：list、create、get、update 和 secret rotate。它们使用稳定的
`organization.oidc.clients.*` operation id、`user` access type、`active` organization scope、
`client` application scope 以及 `organization.oidc.clients.read/write` required permissions。
登记项只描述逐 method 的 PDP 边界；handler 继续使用 signed active organization context，实时核验
owner/admin delegated membership，并对 create、update 和 secret rotate 要求近期 MFA。

`organization_oidc_routes_have_explicit_user_policy_metadata` 覆盖全部五个 method/path/handler
组合。读取和写入都按 path organization 过滤，跨组织、停用组织、非 manager 和 scope 不一致请求
继续由现有 handler 失败关闭；OIDC client scope 不可迁移，rotation 不返回 secret。

## Customer-support context and read operation registry

`customer_support.rs` 的六个实际 customer-support 入口已完成 operation registry 与逐方法 PDP
分类：`customer_support.context.issue` 使用 `user` access type、`client` application scope、
空 organization scope 和 `user_authorization_middleware`，负责把当前 support Principal 的有效
grant 交换为短期 support token；organization、memberships、resources、authorization audit logs
和 refresh sessions 五个读取入口使用 `customer_support.*` operation id、`customer_support`
access type、`support` application scope、`path_resource` organization scope 和
`customer_support_auth_middleware`。读取入口继续按 token grant、目标 organization 和单项 read
operation 实时检查，registry 不授予跨组织访问。

`customer_support_context_and_access_routes_have_explicit_policy_metadata` 覆盖全部六个
method/path/handler 组合、`user.self`/`customer_support.read` 权限描述、PDP access/application/
organization scope 以及专用 middleware。测试还验证普通 user 不能调用 support read route，缺少
path organization 时拒绝；handler 继续记录 allow/deny 审计，并在 grant 撤销、过期、主体停用或
目标 organization 不一致时失败关闭。

## OIDC admin operation registry

`admin_routes` 的四个 generic platform OIDC 管理路由已分别登记 list/create/get/update
operation，并使用 `platform.oidc.clients.read` 或 `platform.oidc.clients.write` 完成
`admin_permission_for_request` 与 operation PDP 映射。已有 human secret rotation operation
继续使用 `human_admin_routes`；generic platform middleware 和 organization OIDC routes
保持不变。

`oidc_admin_routes_have_explicit_platform_policy_metadata` 和 RBAC unit mapping 覆盖四个
CRUD 方法/路径组合。既有 OIDC HTTP 回归继续提供运行行为证据。

## OAuth provider and account operation registry

generic `oauth_admin_routes` 已补齐六个未登记 operation：provider list/create、OAuth account list、
link start、link completion 和 unlink。它们使用 `platform.oauth.providers.read/write` 与
`platform.oauth.accounts.read/write`，并通过 `admin_permission_for_request` 进入 operation
PDP。既有 provider get/update/delete operation 继续使用各自的 generic 或 human admin route
group。

`oauth_admin_routes_have_explicit_policy_metadata` 和 RBAC unit mapping 覆盖 provider 与
account 的方法/路径组合。现有 OAuth integration tests 继续覆盖 provider create/list、账户
关联拒绝、state 单次消费、update 和 delete。

## Service token issue operation registry

`service_public_routes` 的 `POST /v1/service/token` 已登记为
`service.token.issue`。该入口使用 `public` access type、`client` application scope、空
权限和 `public_protocol_handler_check`，因为入口层只负责路由分类；处理器仍必须核验
`service_id`、`service_secret`、速率限制、服务客户端状态和组织上下文。`public`/`client`
登记不表示匿名请求可以签发 token。

`service_token_issue_has_explicit_protocol_policy` 和全量 operation PDP 回归覆盖该 method/path
组合。服务 token introspection 继续使用独立的 service token middleware、scope、audience 和
live service 检查；本切片不改变 token 签发或内省的业务语义。

## OIDC public operation registry

`public_routes` 的七个 OIDC 入口已登记为 `oidc.authorize`、`oidc.login`、
`oidc.consent`、`oidc.logout`、`oidc.token`、`oidc.userinfo` 和 `oidc.discovery`。
这些入口统一使用 `public` access type、`client` application scope、空权限和
`public_protocol_handler_check`。入口分类不替代处理器对 client、PKCE、浏览器会话、Bearer
和 token 的协议校验。

`oidc_public_routes_have_explicit_protocol_policy` 和全量 operation PDP 回归覆盖七个
method/path 组合。本切片不改变 OIDC authorization、login、consent、logout、token、userinfo
或 discovery 的现有处理语义。

## Auth public operation registry

`auth::public_router` 中除既有 `auth.token.issue` 外的十个入口已登记为
`auth.configuration.read`、`auth.jwks.read`、`auth.register`、
`auth.email_verification.confirm`、`auth.password_reset.request`、
`auth.password_reset.confirm`、`auth.jit_register`、`admin.token.issue`、
`auth.refresh` 和 `auth.refresh.logout`。这些入口统一使用 `public` access type、
`client` application scope、空权限和 `public_protocol_handler_check`。

该登记只描述公开入口的 operation/PDP 分类。处理器仍负责 client credentials、JWKS 和
configuration 响应、注册、邮件验证、密码重置、JIT 注册、管理员凭据、refresh session
以及一次性撤销 token 的协议校验；`public`/`client` 不表示匿名请求可以绕过这些校验。
`auth_public_routes_have_explicit_protocol_policy` 和全量 operation PDP 回归覆盖十个新
method/path 组合及既有 `auth.token.issue`。

## Auth protected operation registry

`protected_router` 的三个入口已登记为 `auth.logout`、`auth.me.read` 和
`auth.organization_context.select`。三个入口统一使用 `authenticated` access type、`client`
application scope、空 organization scope、空权限和 `auth_middleware`。外层 middleware 继续
检查 access token、黑名单、主体状态、密码变更状态和注册的 method/path；
`organization-context` handler 继续检查 user Principal、active membership 和签名组织上下文。

`auth_protected_routes_have_explicit_auth_policy` 和全量 operation PDP 回归覆盖这三个
method/path 组合。本切片不改变 logout、me 或 organization-context 的处理语义。

## Identity upstream public operation registry

`identity_public_routes` 的两个上游 OIDC 浏览器入口已登记为
`identity.upstream.login` 和 `identity.upstream.callback`。两个入口使用 `public` access
type、`client` application scope、空权限和 `public_protocol_handler_check`；入口分类不替代
处理器对 active identity source、source name、PKCE state、nonce、callback code/error 和
JIT membership 的检查。

`identity_public_routes_have_explicit_protocol_policy` 和全量 operation PDP 回归覆盖两个
method/path 组合。本切片不改变上游登录、callback state 消费或外部身份映射的现有语义。

## Legacy OAuth public operation registry

`oauth_public_routes` 的两个入口已登记为 `oauth.login` 和 `oauth.callback`，完整路径分别为
`/v1/auth/oauth/login/{provider}` 与 `/v1/auth/oauth/callback/{provider}`。两个入口使用
`public` access type、`client` application scope、空权限和 `public_protocol_handler_check`；
嵌套挂载前缀已经写入完整 path template，入口分类不替代处理器对 provider、state、redirect
和一次性 OAuth transaction 的检查。

`oauth_public_routes_have_explicit_protocol_policy` 和全量 operation PDP 回归覆盖两个
method/path 组合。本切片不改变 legacy OAuth login、callback、state 消费或失败响应语义。

## Platform mode operation registry

`account_routes` 中唯一的 API 入口 `GET /v1/platform/mode` 已登记为
`platform.mode.read`。该入口使用 `public` access type、空 application scope、空组织范围、
空权限和 `public_protocol_handler_check`；同一 mount 下的密码恢复、邮件验证、管理员控制台和
账户中心 HTML 页面不属于 API registry。

`platform_mode_route_has_explicit_protocol_policy`、mode route matrix 和 mode manifest 回归
覆盖该入口的 method/path、模式边界和无凭据响应。本切片不改变 `KEYLO_MODE` 的启动检查或
`SetupModeManifest` 内容。

## Infrastructure public operation registry

`base_public_routes` 的 `GET /metrics` 和 `GET /readyz` 已分别登记为
`public.metrics.read` 与 `public.readiness.read`。两个入口使用 `public` access type、空
application/organization scope、空权限和 `public_protocol_handler_check`；metrics 与 readiness
handler 继续生成指标并执行依赖检查，登记不改变故障响应语义。

`infrastructure_public_routes_have_explicit_protocol_policy`、metrics/readiness 现有回归和
全量 operation PDP 回归覆盖两个 method/path 组合。`/favicon.ico` 和根页面继续作为兼容入口，
不纳入 API operation registry。

## Service、Setup 和公开协议边界

`service_integration_routes` 的 `POST /v1/auth/introspect` 已登记为
`service.auth.introspect`。该入口使用 `service` access type、`service` application scope、空
权限和 `service_integration_middleware`。外层 `service_auth_middleware` 负责服务 token 的
基本存活与 operation boundary，专用 middleware 继续校验 `admin-backend` audience、read
scope、服务状态和 `service_introspection_allowed`。本切片不改变 handler 或已有
`/v1/service/introspect` 的业务语义。

以下边界已在现有运行路径中复核，并补充 setup asset 的配置开关检查：

- service integration 路由要求 service token、`admin-backend` audience、`read` scope、live service 状态和 introspection 开关。
- service introspection 路由要求有效 service token、`read` scope、live service 状态和 introspection 开关。
- setup 页面、状态和初始化路由要求 `ENABLE_SETUP_WIZARD`，初始化完成后再次初始化返回拒绝。
- setup asset 路由在 setup wizard 关闭时返回 404，避免配置关闭后继续暴露 setup 资源。
- public health、JWKS、token 和 OAuth/OIDC 路由继续使用各自的协议校验、state/client binding 和公开输入限制。

setup 的五个实际路由已完成 operation registry/PDP 分类：`setup.page.read`、
`setup.status_page.read`、`setup.asset.read`、`setup.status.read` 和 `setup.initialize`。
这些登记项使用 `setup` access type、`setup` application scope 和
`setup_state_handler_check` runtime policy，required permissions 保持为空。入口继续使用
`setup_operation_pdp_middleware`，处理器负责 `ENABLE_SETUP_WIZARD`、初始化状态、资源路径
和数据库/依赖检查；registry 分类不把 setup 路由转换为普通 human admin 操作。

本节记录的是现有检查和定向负例边界。它不替代真实 service consumer、外部 IdP 或生产 setup 配置验收。
