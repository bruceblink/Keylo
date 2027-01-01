# 应用接入与实时授权设计及分阶段开发计划

## 1. 范围与执行顺序

本设计为服务 A 定义应用权限登记、组织角色管理、用户资源令牌和实时授权流程。
当前仅交付设计。代码、迁移、Console 配对修改和部署均等待用户授权。
按第 8 节顺序推进。每阶段先验收，再开始下一阶段。

| 术语 | 责任与边界 |
| --- | --- |
| 应用（Application） | Keylo 中归属组织和租户的登记项。应用停用后不能签发或使用其资源令牌。 |
| 资源服务（Resource Server） | 服务 A 接收用户请求，核验令牌和接口权限，负责业务记录归属检查。 |
| 资源标识（Resource Indicator） | OAuth 请求中的绝对 URI，标识目标资源。Keylo 将它映射为登记的受众。 |
| 受众（Audience，`aud`） | 令牌的接收方标识。本例为 `service-a`，不表示用户身份。 |
| 授权客户端（OAuth Client） | 通过授权码和 PKCE 获取用户令牌的前端或后端。它与资源服务是不同的登记对象。 |
| 代查服务（Calling Service） | 服务 A 通过机器证书向 Keylo 发起查询。证书识别服务，原用户令牌识别用户。 |
| 实时授权（Live Authorization） | Keylo 按当前成员、角色和授权记录给出结果，不决定业务数据归属。 |
| PKCE（Proof Key for Code Exchange） | 使用 S256 将授权码绑定到兑换方持有的验证值。它不防止已泄露的 Bearer 令牌被重用。 |

## 2. 现状与设计决定

现有 `applications` 记录含组织、租户、状态和可选 API 地址。应用与组织、租户使用复合外键。
`oidc_clients.application_id` 可绑定一个应用，现有限制每个应用至多关联一个客户端。
应用停用会删除未消费的授权码。依据为
[应用迁移](../../migrations/20261225080000_add_applications.sql)和
[客户端绑定迁移](../../migrations/20261230150000_add_application_oidc_clients.sql)。
[主线计划](01-keylo-development-plan.md)记录当前开发顺序和验收范围。
[当时的候选计划 08.3](https://github.com/bruceblink/Keylo/blob/3afc0abc7d5d98cd7df5df3ef6792e9e2039d268/docs/plans/01-keylo-development-plan.md#083-oidc-客户端与首个应用接入)记录客户端接入。
[当时的候选计划 08.19](https://github.com/bruceblink/Keylo/blob/3afc0abc7d5d98cd7df5df3ef6792e9e2039d268/docs/plans/01-keylo-development-plan.md#0819-组织应用权限委派修复)记录产品权限目录与数据库允许名单的一致性修复。

现有 `/v1/authorize/check` 根据当前主体和组织角色查询权限，但按权限名称查询时没有绑定业务应用和受众。
平台 RBAC 写接口与组织角色分配各有边界，不能把平台角色直接分配给客户成员。
Console 的 `PRODUCT_PERMISSIONS` 是产品权限目录，数据库写函数也限制其可委派项。
已有业务资源 API 登记不等于用户资源令牌受众登记。

提交 `3afc0abc` 已将原生 API 令牌默认 `aud` 改为 `keylo`。此调整只涉及默认受众。
原生 `iss` 仍由 JWT 签发配置决定，默认值为 `keylo`。显式业务受众和 OIDC 客户端标识保持独立。
实施时须回归登录、刷新、组织切换及接收端。

现有 OIDC 授权码流程支持 S256，兑换签发 `aud=client_id` 的 OIDC access token 和 ID Token。
当前 `/v1/oidc/token` 仅支持授权码兑换，未提供该流程的刷新令牌。
`/v1/auth/token` 的原生令牌和机器令牌各有自己的验证路径。
机器 mTLS 路由通过独立 listener 接收握手证书，并按证书绑定、应用、组织、租户和能力查询数据库。
新设计复用这些边界，增加专用业务令牌和专用代查入口。

## 3. 登记与组织授权

### 3.1 登记示例

平台登记服务 A。一个服务资源可接入多个组织，每个组织使用自己的应用登记。
本例应用为 `application_id=app-a`，组织为 `org-1`，租户为 `tenant-1`。
资源 URI 示例为 `https://api.example.com/service-a`，受众为 `service-a`。
示例标识仅用于说明。实际 ID 由 Keylo 生成。资源 URI 必须为绝对 URI，不含片段和用户信息。
本阶段只支持一个请求中的一个资源，登记时要求 URI 与受众在签发域内唯一。
URI 按登记值精确匹配，不进行请求时的网络访问或模糊匹配。
服务资源的 URI 与受众由平台控制。组织管理员只能使用已登记的服务资源。
接入记录将服务资源绑定到具体应用、组织和租户。其他组织使用独立接入记录。

| 权限 | 示例接口 | 判断 |
| --- | --- | --- |
| A1 | `GET /records` | 查看列表 |
| A2 | `GET /records/{id}` | 查看详情，并检查记录归属 |
| A3 | `POST /records` | 创建，并检查业务条件 |
| A4 | `PATCH /records/{id}` | 修改，并检查记录归属 |
| A5 | `DELETE /records/{id}` | 删除，并检查记录归属 |

上述映射由服务 A 的后端路由维护。权限代码只在其资源内唯一，不能由浏览器指定。
服务 A 对未知路由、方法或未映射权限默认拒绝。列表查询也须限制组织和允许访问的数据范围。

### 3.2 拟新增管理 API

以下路径和字段为设计约定，当前尚未实现。所有管理写入使用具名人类管理员、
近期多因素认证、版本检查、幂等回执和审计。复用现有组织权限及应用生命周期检查。
组织管理员须具备 `organization.applications.write` 和该应用的明确管理授权。
首次管理授权由具备平台管理权限的管理员通过单独的授权操作授予指定组织成员。
平台权限本身不授予业务访问权。所有写入须核对成员、应用、组织和租户。

首次接入按以下顺序执行。平台管理员先登记服务资源和 A1 至 A5，再为目标应用建立接入记录，
启用首批权限。建立接入和启用首批权限的接口允许具备平台资源授权管理权限的管理员引导，
此时无需尚未存在的组织委派。随后平台管理员向有效组织成员授予该接入的管理范围和可委派权限。
组织管理员取得委派后才能管理角色与成员。组织入口不能创建初始委派或扩大委派范围。
平台管理员的引导操作不自动授予业务访问权。
拟新增平台权限 `platform.application_authorization.manage`。仅具备该权限且通过近期验证的
具名人类管理员可引导接入、授予或撤销委派。此权限不允许访问服务 A 的业务数据。

| 方法与路径 | 请求与结果 |
| --- | --- |
| `POST /v1/admin/service-resources` | 平台管理员登记 `resource_uri`、`audience`、`name`。201 返回服务资源 ID、版本和状态。 |
| `POST /v1/admin/service-resources/{service}/permissions` | 平台管理员登记服务权限代码、名称和说明。代码在服务内唯一。 |
| `POST /v1/organizations/{org}/applications/{app}/authorization/resources` | 传 `service_resource_id`，创建该应用的接入记录。201 返回接入 ID、版本和状态。 |
| `POST /v1/organizations/{org}/applications/{app}/authorization/resources/{resource}/permissions` | 在接入记录下启用已登记的服务权限 `code`。201 返回权限 ID、代码和版本。 |
| `GET /v1/organizations/{org}/applications/{app}/authorization/resources` | 返回资源及其权限，按组织和应用过滤。读取需组织应用读取权限。 |
| `PUT /v1/organizations/{org}/applications/{app}/authorization/resources/{resource}/clients/{client}` | 授予同组织、租户内已绑定应用的 OIDC 客户端使用该接入记录的权利。撤销使用同路径 DELETE。 |
| `PUT /v1/organizations/{org}/applications/{app}/authorization/resources/{resource}/callers/{constraint}` | 绑定该应用的机器证书约束。撤销使用同路径 DELETE。须有该接入的管理授权。 |
| `POST /v1/organizations/{org}/applications/{app}/authorization/roles` | 传 `name` 和资源权限 ID 列表。201 返回应用角色 ID 和版本。 |
| `PUT /v1/organizations/{org}/applications/{app}/authorization/roles/{role}/permissions` | 传权限 ID 列表及版本条件。原子替换角色权限，200 返回新版本。 |
| `PUT /v1/organizations/{org}/applications/{app}/authorization/roles/{role}/members/{principal}` | 为有效组织成员分配角色，200 返回绑定状态。 |
| `DELETE /v1/organizations/{org}/applications/{app}/authorization/roles/{role}/members/{principal}` | 撤销角色绑定，204 表示完成。 |
| `PUT /v1/organizations/{org}/applications/{app}/authorization/delegations/{principal}` | 具备平台授权的具名管理员授予指定成员管理范围和可委派权限 ID。撤销使用同路径 DELETE。 |

管理列表还须提供对应的只读接口，返回资源、角色、成员绑定和委派状态。
拟定统一路径模板中，`{base}` 为 `/v1/organizations/{org}/applications/{app}/authorization`，
`{r}` 为接入 ID。以下路径均为拟新增接口。

| 方法与路径 | 行为 |
| --- | --- |
| `GET /v1/admin/service-resources`、`GET /v1/admin/service-resources/{service}` | 平台查询服务资源及状态。 |
| `GET /v1/admin/service-resources/{service}/permissions` | 查询服务权限目录。 |
| `PATCH /v1/admin/service-resources/{service}`、`PATCH /v1/admin/service-resources/{service}/permissions/{code}` | 使用 `status` 停用或启用，核对版本。已使用的 URI、受众和权限代码不可改名。 |
| `GET {base}/resources`、`GET {base}/resources/{r}` | 查询应用接入和启用权限，按当前成员及授权过滤。 |
| `PATCH {base}/resources/{r}`、`PATCH {base}/resources/{r}/permissions/{permission}` | 使用 `status` 更新接入或权限状态。停用后保留历史引用。 |
| `GET {base}/roles`、`GET {base}/roles/{role}`、`GET {base}/roles/{role}/members` | 查询角色、权限和成员绑定。 |
| `PATCH {base}/roles/{role}` | 使用 `status` 停用或启用角色。停用立即停止授权。 |
| `GET {base}/delegations`、`GET {base}/delegations/{principal}` | 平台或有对应读取权限的成员查询委派范围。 |
| `DELETE {base}/delegations/{principal}` | 仅平台授权管理员撤销委派。替换可委派权限使用前述 PUT 和完整权限列表。 |
| `GET {base}/resources/{r}/clients`、`GET {base}/resources/{r}/callers` | 查询客户端和代查绑定。 |

创建接入使用前述 POST，仅平台授权管理员可执行。首次启用权限由平台授权管理员执行。
后续组织管理者须有该接入的有效委派，每次增加权限均检查当前可委派范围。
所有 DELETE、PATCH 和 PUT 更新均要求 `If-Match`。
首次 PUT 创建绑定或委派时使用 `If-None-Match: *`。已存在对象使用其强 ETag 更新。
绑定路径中的客户端使用登记记录 ID，代查约束使用机器证书应用约束 ID。
撤销绑定使用对应的 DELETE，保留撤销记录并使相关未消费授权码和授权记录失效。
资源、权限与角色停用使用上述版本条件更新接口。停用后保留审计及历史引用。
停用请求体为 `{"status":"disabled"}`，成功返回 200 和新版本。重新启用使用
`{"status":"active"}`。角色成员撤销使用前述 DELETE。客户端及代查绑定撤销分别使用
`DELETE {base}/resources/{r}/clients/{client}` 和 `DELETE {base}/resources/{r}/callers/{constraint}`。
绑定和委派的成功响应返回当前状态与版本，撤销成功返回 204。
所有写入在同一事务保存审计与操作回执。审计或回执写入失败时回滚业务变更。
角色创建请求包含 `resource_id`（接入 ID）、`name` 和 `permission_ids`。
委派请求包含 `permission_ids` 和允许管理的接入 ID 列表。角色成员绑定请求体为空。
读取和写入响应包含对象 `id`、`status` 和 `version`，更新与删除使用强 `If-Match`。
写入使用 `Idempotency-Key`，回执绑定操作者、范围和请求摘要。
注册时同时校验权限 ID 的应用归属。管理者只能授予自己当前可委派的权限，
不能通过修改角色、分配成员或旧接口绕过此限制。撤销委派后，不得继续授予新权限。
已合法授予的业务角色保留，除非管理员明确撤销该角色或其成员绑定。
首次管理授权和扩大委派范围仅允许具备平台资源授权管理权限的具名管理员操作。
服务资源的创建和停用仅允许平台管理员执行。已使用的受众与 URI 保持不可变。
禁止组织管理员自行扩权。停用、撤销和更新接口均使用版本条件。

创建示例

```json
{"resource_uri":"https://api.example.com/service-a","audience":"service-a","name":"服务 A"}
```

平台权限登记示例

```json
{"code":"A1","name":"查看列表","description":"读取服务 A 记录列表"}
```

组织启用请求示例

```json
{"code":"A1"}
```

角色创建示例

```json
{"resource_id":"access-1","name":"记录查看者","permission_ids":["perm-a1","perm-a2"]}
```

201 响应示例

```json
{"id":"role-1","resource_id":"access-1","status":"active","version":1}
```

重复代码或受众返回 409。格式错误返回 400。身份无效返回 401，权限不足或组织不匹配返回 403。
无法读取授权状态返回 503，事务失败不保留部分写入。版本冲突返回 412，客户端重新读取后再决定。
幂等键与请求内容不一致返回 409。审计记录操作者、组织、应用、对象和变更摘要，不记录令牌或凭据。
管理 API 使用与现有 Console 写入一致的版本、回执及事务约定。

### 3.3 成员与权限边界

使用现有组织成员和人类主体。`internal_employee` 可在具有有效成员关系的组织获得角色。
`external_customer` 只可在 `kind=customer` 的有效所属组织获得角色。
验证用户、主体、成员、组织和租户状态。无成员关系时，即使拥有平台角色也不得访问应用。
服务和设备主体不能获得人类应用角色。跨组织切换须先经现有组织上下文检查，再重新申请资源令牌。

复用 Keylo 的组织角色、组织成员和角色绑定。创建带应用范围的组织角色，可组合 A1 至 A5。
角色扩展表保存应用范围，权限关联表保存应用权限。该角色不继承平台或产品通配权限。
使用现有成员角色绑定，不另建用户角色系统。Console 在现有组织角色页面展示应用范围、
权限和成员。应用角色使用专用写接口，避免旧接口绕过委派。
旧角色不自动获得应用权限。新增应用角色时不得转换已有角色或批量赋权。
所有角色和成员绑定写入口，包括旧 API 和数据库写函数，必须拒绝对应用角色的普通写入。
应用角色的创建、编辑、分配和撤销须经专用路径检查当前委派。禁止其携带平台或产品权限。
产品权限目录继续服务现有 Console 功能。应用权限由数据库登记并通过组织应用 API 提供目录。
Console 展示当前应用的动态权限。API 与数据库均校验权限存在、启用、归属及委派范围。
不把动态代码加入 `PRODUCT_PERMISSIONS` 的静态名单，也不放宽现有数据库函数。
现有产品权限若发生变更，仍须同步 Rust 目录、Console 枚举与数据库函数并执行一致性测试。
应用角色写入函数另行检查动态目录和委派，禁止任意文本直接成为权限。

### 3.4 数据模型

以下为拟新增表名。实施时先核对实际主键类型和现有成员唯一键，再编写迁移。

| 表 | 约束与用途 |
| --- | --- |
| `service_resources` | 平台管理的服务 URI、受众、状态和版本。URI、受众在签发域内各自唯一。普通组织无写权限。 |
| `service_resource_permissions` | 平台管理的服务权限目录。服务 ID 与代码唯一。接入权限通过外键引用目录，避免各组织对同一代码赋予不同含义。 |
| `application_resources` | 接入记录含服务资源 ID、应用、组织、租户、状态和版本。唯一键为应用与服务资源。复合外键指向 `applications(id, organization_id, tenant_id)`。 |
| `application_permissions` | 存接入 ID、服务 ID、权限代码和状态。唯一键为接入 ID 与代码。复合外键同时核对服务目录和接入范围。 |
| `application_role_scopes` | 扩展现有组织角色，角色 ID 唯一。复合外键核对角色所属组织、接入记录、应用和租户。 |
| `application_role_permissions` | 角色与权限的复合唯一键。两个复合外键确保角色和权限属于同一接入、应用、组织、租户。 |
| `organization_role_bindings` | 复用现有角色与成员绑定。核对角色范围和有效组织成员。成员停用立即拒绝，删除成员时撤销绑定。 |
| `application_delegations` | 唯一键为接入与成员。外键核对组织成员及接入范围。可委派权限另建关联表，以复合外键限制在该接入内。 |
| `application_resource_callers` | 唯一键为接入与机器证书应用约束。复合外键核对同一应用、组织和租户。只允许明确代查能力与精确受众。 |
| `oidc_client_resource_grants` | 绑定客户端与接入记录，唯一键为二者。复合外键要求同组织、租户。只允许有效应用绑定客户端。 |
| `resource_user_grants` | 存用户同意的资源授权记录，绑定用户、客户端、接入、组织和租户。记录状态和到期时间。令牌携带其 ID，撤销后不可恢复。 |
| `resource_refresh_grants` | 存随机刷新凭据的摘要、令牌族、用户、客户端、资源、组织、租户、到期和消费状态。唯一摘要及单次轮换约束。 |

跨表外键所需的其他复合唯一键须显式建立。
客户端与资源的组织、租户匹配须由复合外键保证，不接受仅应用层检查。
授权码增加可空的接入、应用与租户绑定字段，旧记录保持空值。兑换事务检查这些绑定。
租户所属新表均启用并强制 RLS，沿用 `keylo_rls_scope_allows(tenant_id)`，
查询与写入使用受限运行角色和对应租户上下文。跨组织同租户仍须显式核对组织与应用。
平台 `service_resources` 不含租户字段，使用独立的受控平台访问规则。组织只能读取启用目录。
平台权限目录使用同样的访问规则。接入权限须引用所属服务的目录项。
仅经现有受控全局事务执行必要的身份解析和管理引导。普通查询不得用全局权限跳过隔离。
停用与撤销保留历史记录。数据库函数、API 和 Console 对同一权限目录进行一致性测试。
迁移使用新版本号，检查重复执行及中途失败恢复，不修改已共享迁移。

现有组织成员主键为 `(organization_id, principal_id)`。现有角色绑定主键为
`(organization_id, principal_id, role_id)`，并以成员复合外键和 `roles(id, scope)` 外键约束范围。
组织角色归属字段为 `roles.owner_organization_id`。新增应用角色范围须核对角色的组织归属与
`scope=organization`，并建立可供复合外键引用的唯一键。不得仅引用角色 ID。
为角色增加 `(id, owner_organization_id, scope)` 唯一键，应用角色范围使用非空组织和固定
`organization` 范围的复合外键。旧产品角色和平台角色不能转成应用角色。
接入表须建立 `(id, application_id, organization_id, tenant_id)` 唯一键。
客户端表的主键为 `id`，业务标识 `client_id` 唯一。其现有
`(application_id, organization_id, tenant_id)` 外键指向应用。
新增客户端资源授权须同时通过复合外键核对客户端和接入的
`application_id, organization_id, tenant_id`。为客户端建立
`(id, application_id, organization_id, tenant_id)` 唯一键。
机器证书应用约束同样须核对其应用、组织和租户与接入一致，必要时增加复合唯一键。
委派和成员绑定引用现有成员复合键。成员状态、角色状态和证书状态须在事务内检查。
现有外键保证记录关联，状态检查和 RLS 仍须单独执行。

## 4. 用户资源令牌

### 4.1 授权与兑换

在现有 `/v1/oidc/authorize` 请求中增加 `resource`，并在登录与同意表单保留其原值。
按 [RFC 8707 第 2 节](https://www.rfc-editor.org/rfc/rfc8707#section-2) 处理资源请求。
客户端须明确登记该接入记录。应用、客户端和接入记录均须有效且属于同一组织和租户。
拒绝重复资源参数和未登记 URI。现有精确回调地址、`state`、`nonce`、S256 和同意流程继续适用。
登录后核验用户为有效成员。授权码只存摘要，并绑定客户端、回调、PKCE、用户、组织、
租户和明确的接入记录。通过客户端所属组织和授权记录定位接入，不凭 `aud` 选择组织。
授权码不携带角色权限快照。
现有客户端只绑定一个组织应用。共享服务按组织登记客户端并授予对应接入权限。
授权页面显示目标服务和组织。Console 登录、同意和回跳须完整保留 `resource`。

授权请求示意，实际请求须进行 URL 编码

```text
response_type=code
client_id=client-a
redirect_uri=https://client.example.com/callback
scope=openid
resource=https://api.example.com/service-a
code_challenge=<S256值>
code_challenge_method=S256
state=<随机值>
nonce=<随机值>
```

`/v1/oidc/token` 的授权码兑换继续检查客户端认证、回调和 `code_verifier`。
可选 `resource` 必须与授权码绑定值一致，不能在兑换时增加或替换资源。
在同一事务中检查登记状态、当前成员和资源绑定，并单次消费授权码。
停用应用、客户端或资源时使未消费授权码失效。重新启用不得恢复旧授权码。
兑换结果的 `access_token` 专供服务 A，`id_token` 的受众仍为 `client_id`。
`token_type` 仍为 `Bearer`。响应不得把资源令牌当作 ID Token 或 UserInfo 凭据。

授权码兑换示意。公开客户端传 `client_id`，机密客户端使用登记的认证方式。
表单值须进行 URL 编码，以下尖括号内容须替换为实际值。

```text
POST /v1/oidc/token
Content-Type: application/x-www-form-urlencoded

grant_type=authorization_code&client_id=client-a&code=<授权码>&redirect_uri=https%3A%2F%2Fclient.example.com%2Fcallback&code_verifier=<PKCE验证值>&resource=https%3A%2F%2Fapi.example.com%2Fservice-a
```

成功响应示意。有效期仅为示例，实际值在阶段 0 确认。

```json
{"access_token":"<资源访问令牌>","token_type":"Bearer","expires_in":300,"id_token":"<客户端ID令牌>","scope":"openid"}
```

已验证客户端和回调的授权请求使用未知资源时，返回 OAuth `400 invalid_target`。
兑换时请求未登记的资源或替换已绑定资源也返回 `400 invalid_target`。
授权码过期、已消费、PKCE 或回调绑定不匹配时返回 `400 invalid_grant`。
无效客户端返回 `invalid_client`，认证失败状态遵循客户端认证方式。
授权端只向已核验的回调地址返回协议错误。失败不签发令牌。

授权码兑换示意。公开客户端传 `client_id`，机密客户端使用登记的认证方式。
表单值须进行 URL 编码，以下尖括号内容须替换为实际值。

```text
POST /v1/oidc/token
Content-Type: application/x-www-form-urlencoded

grant_type=authorization_code&client_id=client-a&code=<授权码>&redirect_uri=https%3A%2F%2Fclient.example.com%2Fcallback&code_verifier=<PKCE验证值>&resource=https%3A%2F%2Fapi.example.com%2Fservice-a
```

成功响应示意。有效期仅为示例，实际值在阶段 0 确认。

```json
{"access_token":"<资源访问令牌>","token_type":"Bearer","expires_in":300,"id_token":"<客户端ID令牌>","scope":"openid"}
```

已验证客户端和回调的授权请求使用未知资源时，返回 OAuth `400 invalid_target`。
兑换时请求未登记的资源或替换已绑定资源也返回 `400 invalid_target`。
授权码过期、已消费、PKCE 或回调绑定不匹配时返回 `400 invalid_grant`。
无效客户端返回 `invalid_client`，具体认证失败状态遵循客户端认证方式。
授权端只向已核验的回调地址返回协议错误。失败不签发令牌。

### 4.2 令牌与接收端

新令牌采用独立签发和验证结构，参考
[RFC 9068 第 2、4 节](https://www.rfc-editor.org/rfc/rfc9068)。
JWT 头使用 `typ=at+jwt`，签名算法和密钥来源固定于 Keylo 的可信配置及 JWKS。
`iss` 使用 OIDC 公开签发地址，与原生 JWT 的 `JWT_ISSUER` 配置分开核对。
载荷包含 `iss`、`sub`、`aud`、`exp`、`iat`、`jti`、`client_id`，
以及 Keylo 的 `token_use=resource_access`、`organization_id`、`tenant_id`、应用 ID、接入 ID 和授权记录 ID。
`sub` 使用稳定用户 ID，签发时关联有效人类主体。`aud` 为登记的单一受众 `service-a`。
按需保留 OAuth `scope`，其值仅表示请求范围。A1 至 A5 的实时授权不写为角色快照。
上述 `token_use` 和应用字段是 Keylo 扩展。实施时须核对 RFC 9068 必需声明。

服务 A 固定验证签名、可信 `iss`、精确 `aud`、有效期、`typ`、`token_use` 和组织上下文。
只接受允许的算法和 Keylo 可信密钥，不从令牌提供的任意地址取密钥。
原生访问和刷新令牌、OIDC ID Token、旧 OIDC access token、机器令牌均不能进入此路径。
Keylo 其他原生入口也不接受新资源令牌。OIDC UserInfo 保留原有令牌规则。
用户必须先向客户端登录并获得令牌，服务 A 不接受客户端自行声明的用户 ID。

### 4.3 刷新与停用

为资源令牌新增可选刷新流程，须经客户端明确启用并获得用户同意。
初期未启用刷新时，令牌到期后重新发起授权。旧 OIDC 客户端仍只使用原有授权码行为。
资源刷新令牌为高熵随机值，数据库仅存摘要。每次使用原子轮换，旧值不得再次使用。
检测到旧值重用时撤销整个令牌族并记录审计。客户端须串行刷新。
刷新绑定原客户端、用户、资源、组织和租户，不允许扩大范围或更换受众。
每次刷新重查用户、成员、应用、客户端、资源和资源登记授权。失效返回 `invalid_grant`。
停用上述任一对象或移除客户端接入授权时，撤销相关用户授权记录、刷新授权并使未消费授权码失效。
撤销记录保持终止状态。重新启用后须重新授权，旧令牌不能恢复使用。
已签发 JWT 可能尚未过期，但在线查询须立即拒绝停用对象。
资源令牌有效期建议采用短期配置。具体时长及刷新最长有效期在阶段 0 确认。

授权请求的无效资源按 OAuth 错误 `invalid_target` 处理。客户端身份错误返回 `invalid_client`。
授权码、PKCE、刷新凭据或绑定错误返回 `invalid_grant`。缺失或格式错误返回 `invalid_request`。
未验证回调地址时直接显示错误，不向该地址重定向。数据库不可用时返回服务错误，
不签发令牌、不把未知状态当作成功。授权错误响应不得包含凭据。

## 5. 服务 A 在线代查

### 5.1 处理顺序

1. 服务 A 验证用户 Bearer 令牌，按后端路由和 HTTP 方法取得固定权限代码。
2. 服务 A 通过独立机器 mTLS listener 调用 Keylo，发送原用户令牌和所需权限。
   证书须绑定服务 A 的有效机器主体与应用。握手证书来自 TLS 连接，不信任普通 HTTP 头。
3. Keylo 校验证书、绑定状态、应用、组织、租户和明确的代查能力。
   新能力建议命名为 `application.authorization.check`。不接受 `*` 代替该能力或受众。
   现有机器证书绑定限定一个组织，且证书指纹全局唯一。共享服务须为各组织配置
   独立证书及应用约束。服务 A 根据已验证令牌的组织和应用选择对应凭据。
   不能把单张组织证书直接用于其他组织。跨组织共用证书须另行设计。
4. Keylo 用专用验证器核验原用户令牌，核对其受众、应用、客户端和组织、租户。
   检查用户及主体有效、授权记录未撤销、成员有效、资源和权限启用。
5. Keylo 从当前角色绑定和权限记录计算结果，记录服务主体、用户主体、资源和决定。
6. 服务 A 仅在明确允许后执行接口操作，并检查记录归属及业务条件。

机器证书只证明代查服务身份。用户令牌只证明用户身份和签发边界。
两者均有效且绑定同一应用、组织和租户时才可查询。服务不得为其他应用代查。
现有 `/v1/authorize/check` 和 `/v1/authorize/batch-check` 保持原用途，
不得将资源令牌引入其原生令牌解码路径，也不得通过平台通配权限授予业务访问。

### 5.2 拟新增代查接口

仅在机器 mTLS listener 挂载
`POST /v1/machine/organizations/{org}/applications/{app}/authorization/resources/{resource}/check`。
调用方通过 TLS 握手提供证书。路径中的组织、应用和接入 ID 仅用于限定查询，必须与证书及令牌匹配。
Keylo 从该接入记录读取服务受众，再核对令牌。不能根据受众推断组织。
请求体最大长度、超时、频率限制由阶段 0 定值并测试。禁止记录请求体中的令牌。

```json
{"user_access_token":"<原用户访问令牌>","permission":"A1"}
```

成功核验并允许时返回 200

```json
{"allowed":true,"decision":"allow","permission":"A1","application_id":"app-a","organization_id":"org-1","request_id":"<关联标识>"}
```

有效身份但未获权限时返回 200，`allowed=false`、`decision=deny`。
明确拒绝示意

```json
{"allowed":false,"decision":"deny","permission":"A3","application_id":"app-a","organization_id":"org-1","request_id":"<关联标识>"}
```

明确拒绝示意

```json
{"allowed":false,"decision":"deny","permission":"A3","application_id":"app-a","organization_id":"org-1","request_id":"<关联标识>"}
```

未知权限和停用权限均拒绝，外部响应不暴露其他组织的登记信息。
证书握手失败由 TLS 终止。证书身份无对应能力或应用不匹配返回 403。
用户令牌无效、过期或类型不符返回 401。请求格式错误返回 400，限流返回 429。
数据库或授权依赖不可用返回 503。所有非明确允许结果均不得执行业务操作。
允许决定须先保存审计记录。审计写入失败返回 503，服务 A 拒绝执行。
服务 A 将用户认证失败映射为 401，权限拒绝映射为 403，依赖失败返回 503。
服务 A 不向用户透传 Keylo 的内部诊断。审计失败按既有安全审计要求处理。

每次业务请求均在线查询，不缓存允许结果。撤权事务提交后，同一令牌的下一次查询应拒绝。
已开始执行的操作可能继续完成。高风险写入须由服务 A 在业务事务中再次核对必要条件，
并明确授权结果与业务提交之间不存在跨系统原子保证。
可缓存可信公钥，但须按轮换规则刷新，未知密钥或无法核验时拒绝。
用户侧 Bearer 被窃取后可在有效期内重用。代查 mTLS 不约束用户持有者。
部署须使用 TLS、短有效期、安全存储及日志脱敏。需要持有者证明时另行设计并验收。
[RFC 8705](https://www.rfc-editor.org/rfc/rfc8705) 的证书绑定令牌不能仅靠服务端代查 mTLS 实现。
参考 [RFC 9700](https://www.rfc-editor.org/rfc/rfc9700)、
[RFC 7519](https://www.rfc-editor.org/rfc/rfc7519) 和
[RFC 8725](https://www.rfc-editor.org/rfc/rfc8725) 检查令牌重用与类型混淆。

## 6. 兼容与回退

未传 `resource` 的 OIDC 请求维持原 `aud=client_id`、原回调和 UserInfo 行为。
提交 `3afc0abc` 已将原生登录的默认受众改为 `keylo`。刷新和组织换取的旧受众行为见第 6.1 节。
不得把业务受众加入原生全局 JWT 白名单来代替专用验证。
显式业务受众及机器令牌行为保持原约定。OIDC ID Token 只用于客户端登录。
旧客户端不自动获得资源登记授权。旧 Console 不得编辑新角色，避免丢失动态权限。

新增能力默认关闭。按组织、应用和客户端逐项启用。启用前配对部署支持新接口的
Keylo、Console 和服务 A。关闭时先停止新资源签发及刷新，再停用代查授权。
服务 A 必须拒绝受影响业务请求。保留登记、审计和已撤销令牌族以供检查。
回退旧程序前先确认旧版本不会接受新令牌。新增表与可空字段保留，不执行破坏性降级。
若需恢复服务，修复后按单应用重新启用。禁止放宽受众、绕过在线查询或恢复旧刷新凭据。

### 6.1 原生令牌与旧受众过渡

以下现状依据 [`3afc0abc` 源码](https://github.com/bruceblink/Keylo/commit/3afc0abc7d5d98cd7df5df3ef6792e9e2039d268)。
`iss`、`aud`、`token_type` 分别表示签发方、接收方和令牌用途。
原生 JWT 使用 `JWT_ISSUER`，默认 `keylo`。本次修改仅将默认 API 受众改为 `keylo`。

| 路径 | 当前行为 |
| --- | --- |
| `POST /v1/auth/token` | 用户登录签发 `access` 和 `refresh`，两者 `aud=keylo`。组织上下文由有效成员关系确定。 |
| `POST /v1/admin/token` | 管理客户端用凭据签发 `access` 和 `refresh`，主体为 `client`，`aud=keylo`。该入口不签发人类身份。 |
| `POST /v1/auth/refresh` | 先按原生白名单、签发方和刷新类型验证，再检查会话与成员。轮换的 refresh 保留原 refresh 的受众。新 access 按当前常量签发为 `keylo`。 |
| `POST /v1/auth/organization-context` | 仅接受人类 access，核对主体和有效成员后重新签发。当前实现复制输入令牌的受众，返回 access，不返回 refresh。 |
| `/.well-known/keylo-configuration` | `issuer` 来自 `JWT_ISSUER`，`supported_audiences` 是配置的解码白名单。默认 `keylo,crawler`，不能据此推断每类令牌的签发受众。 |
| 服务客户端与机器凭据 | 服务令牌为 `service_access`，受众按请求与已登记的 `allowed_audiences` 决定。独立 mTLS 入口还绑定证书。历史 `admin-backend` 若存在于这些配置，须逐项核对。 |
| 第三方资源 | 第三方须按实际消费的令牌类型、签发方和目标受众验证。旧 `admin-backend` 可能来自原生令牌或独立服务配置，须分别核对发行端和接收端。 |

默认原生解码不再接受 `admin-backend`。旧 access 和 refresh 默认会失败，用户需重新登录。
若部署已显式配置旧白名单，旧令牌仍可能被接受。旧 refresh 轮换后可能继续带旧受众，
旧 access 换取组织上下文也可能继续带旧受众。不能仅凭一次刷新认定过渡完成。

当前接收方核对如下。原生 JWT 使用 RS256，签发端持有 RSA 私钥，验证端使用对应公钥和可信签发方。
机器 API 密钥通过数据库中的密钥哈希验证，机器 mTLS 使用 TLS 握手证书。

| 接收方 | 当前检查 |
| --- | --- |
| 原生认证与授权 | `src/middleware/auth.rs::auth_middleware` 和 `src/routes/authorization.rs::principal_from_bearer` 使用原生 JWT 解码白名单、签发方和类型。授权路由由 `src/startup.rs` 挂载，另查主体、黑名单及当前权限。 |
| 指定 Keylo 受众的接口 | 管理和用户中间件检查 `keylo` 及角色、范围。MFA 路由通过用户中间件并核对用户 ID。客服入口使用独立的 `customer_support_access`、`keylo` 和有效授权。见 `src/routes/mfa.rs`、`src/routes/customer_support.rs`。 |
| 服务 JWT | `src/routes/authorization.rs` 的服务分支要求 `service_access` 且 `aud=keylo` 或 `*`。授权中心集成中间件先按 `keylo` 解码，再检查 service 和 read。普通服务中间件与内省的受众要求不同。见 `src/middleware/auth.rs`。 |
| 机器 API 密钥 | 授权接口接收 `X-API-Key`，按哈希验证密钥、主体、组织、`authorization` 范围和 `keylo` 受众。现有机器约束允许登记 `*`。`src/models/machine.rs` 定义目标受众。此路径不验证用户 JWT。 |
| 原生签发与刷新 | `src/handlers/auth.rs` 和 `src/handlers/user.rs` 签发 `keylo`。已有会话的刷新原子轮换记录。无会话的旧分支仅通过旧客户端刷新记录迁移，并建立新会话。组织范围刷新缺少会话时拒绝。 |
| Spring 示例 | `examples/spring-boot-resource-server` 使用发行地址发现 RSA 公钥并校验签发方与配置的受众，默认 `keylo`。发现地址须与令牌 `iss` 一致且可访问。原生默认 `iss=keylo` 不能直接作为网络发现地址。示例转发原令牌调用现有授权接口，不能证明业务资源令牌已支持。 |

生产配置缺少 `keylo` 时，当前启动校验只要求白名单非空，仍可能启动成功。
新签发的原生令牌随后会在原生解码处失败。部署验收须检查实际配置并执行登录、刷新和受保护请求，
不得只凭进程启动判定配置正确。

建议先盘点原生客户端、资源服务、服务凭据和机器约束。先更新原生接收端以验证 `keylo`，
再启用新签发。默认要求旧会话重新登录。确需短期兼容时，由运维明确批准旧白名单的范围和截止时间，
核对旧 refresh 的最长有效期并监控使用情况。到期移除旧值，撤销仍需终止的会话，验证旧 access、
refresh 和组织换取均被拒绝。独立服务凭据按其实际目标逐项调整，不能全局替换。
回退前核对两端版本及会话状态，必要时关闭受影响入口并要求重新登录。不得为恢复服务放宽业务受众。

### 6.2 业务受众与 OIDC 兼容

未来服务 A 只接受专用资源访问令牌，精确匹配 `aud=service-a`。
即使签名可信，也须拒绝 `keylo`、`admin-backend`、其他服务受众和通配受众。
Keylo 的原生入口不接受资源令牌。新增受众不加入原生 `JWT_AUDIENCES`。
在线代查分别验证机器身份和原用户资源令牌，并检查当前授权。服务 A 仍负责业务数据归属。

当前 OIDC Discovery 使用公开 OIDC 签发地址，声明授权码和 S256，不声明刷新授权。
现有兑换签发 `aud=client_id` 的 ID Token 和 `token_type=Bearer` 的 OIDC access token。
UserInfo 使用 OIDC 签发地址验证访问令牌，并核对客户端和用户当前状态及 `openid` 范围。
未传 `resource` 时保持现有行为。新增资源请求后，ID Token 仍面向客户端。
资源访问令牌使用独立类型与校验路径，不能调用 UserInfo。Discovery 仅在实现并验收后更新，
不得提前声明资源令牌或刷新支持。机器令牌也不能代替用户令牌。

## 7. 验收矩阵

| 场景 | 预期 |
| --- | --- |
| 成员仅获 A1、A2 | A1、A2 允许，A3、A4、A5 拒绝。分别检查已授权成员的 A3 至 A5 正例。 |
| 角色或权限撤销 | 同一未过期令牌的下一次代查拒绝。记录审计和数据库状态。 |
| 错误受众、客户端或资源 | 授权、兑换、刷新或代查在对应阶段拒绝，不签发错误令牌。 |
| 跨应用、同租户跨组织、跨租户 | 登记、委派、成员绑定和代查均拒绝，数据库无越权写入。 |
| 内部用户与客户成员 | 有效内部成员及所属客户组织成员可授权。客户跨组织和无成员关系均拒绝。 |
| 服务冒充和证书停用 | 错误证书、错误应用、无代查能力、通配能力或撤销证书均失败。 |
| 令牌类型混用 | 原生、ID、旧 OIDC、机器令牌不能当作用户资源令牌。资源令牌不能用于原生或 UserInfo。 |
| 旧入口与通配角色 | 平台角色、旧 RBAC 写入及旧授权入口不能赋予或检查资源权限。 |
| 应用、资源、客户端停用 | 已签发令牌在线拒绝，授权码和刷新凭据失效，重新启用不恢复旧凭据。 |
| 依赖不可用 | Keylo 或数据库故障时拒绝业务并返回 503，无权限缓存回退。 |
| 业务归属 | Keylo 允许后仍拒绝其他组织或不满足业务条件的记录。 |
| 刷新并发与重用 | 单次轮换仅成功一次，重用撤销令牌族，不能更换资源或扩大范围。 |
| 兼容 | 原生登录、刷新、组织切换和既有 OIDC 登录、回调、拒绝及 UserInfo 回归通过。 |

使用真实 PostgreSQL 17+、受限运行角色、双组织及双租户合成数据验证 RLS 和复合外键。
使用真实 mTLS 握手、独立服务 A 和真实授权码流程验收。浏览器测试在后台无头执行。
每阶段记录候选提交、命令、实际结果和未执行项。测试环境缺失时保持未验收状态。

## 8. 分阶段开发计划

| 阶段 | 交付与依赖 | 退出条件与回退 |
| --- | --- | --- |
| 0 基线与约定 | 核对默认受众调整、现有接口、数据库约束和客户端流程。确定令牌时长、刷新策略及错误格式。 | 写兼容测试与接口样例。未确认前不启用新能力。 |
| 1 应用登记 | 依赖阶段 0。新增资源、权限、客户端资源授权及 RLS，配套管理 API 和目录。 | 验证 A1 至 A5、唯一键、复合外键、迁移重跑和跨范围拒绝。关闭开关即可停止新写入。 |
| 2 组织角色与委派 | 依赖阶段 1。新增角色、成员、委派 API 和 Console 配对页面。 | 验证授权与撤销、成员类型、旧入口绕过及目录一致性。关闭新管理入口，保留已有记录。 |
| 3 资源令牌 | 依赖阶段 1、2。扩展授权码绑定、专用 JWT、可选刷新和停用处理。 | 验证 S256、错误资源、重放和旧 OIDC 回归。关闭新签发与刷新，保留旧流程。 |
| 4 在线授权 | 依赖阶段 3。接入独立 mTLS 入口，核验服务与用户，执行实时查询及审计。 | 验证撤权下一次查询、故障拒绝、证书撤销和双重身份边界。关闭代查时服务 A 拒绝业务。 |
| 5 服务 A 验收 | 依赖阶段 4。接入固定路由映射、数据归属检查和真实端到端流程。 | 完成第 7 节矩阵，单应用启用。失败时关闭该应用并保留审计。 |

阶段实施须先编写针对真实实现的回归测试，再修改代码。Rust 阶段运行
`cargo fmt --all -- --check`、`cargo check --workspace --all-targets --locked`、
`cargo clippy --workspace --all-targets --locked -- -D warnings` 和相关测试。
配对 Console 执行仓库规定的静态检查、单测、构建及后台无头浏览器测试。
真实数据库和 mTLS 测试须显式执行并单独记录。未执行的检查不得记为通过。

## 9. 待确认事项

阶段 0 须确认首个服务的真实资源 URI、受众命名、A1 至 A5 的接口映射、
令牌有效期、是否启用刷新及最长有效期。确认服务 A 的证书签发与轮换方式、
独立 listener 网络可达性、管理授权人员和部署顺序。
如需跨组织客户端或持有者绑定令牌，另行设计，不在首版默认启用。
本文不代表代码已实现、已验收或已发布。
