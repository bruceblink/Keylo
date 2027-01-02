# Keylo Console 产品管理 API 说明

## 术语和范围

Keylo 后端负责身份验证、授权、组织数据、审计和操作结果。Keylo Console 管理台负责显示状态并发起操作。前端仓库为 [keylo-console](https://github.com/bruceblink/keylo-console)。组织是成员和角色的隔离边界。主体表示用户或服务身份。业务操作 ID 用于识别一次写入，不授予访问权限。

本设计使用唯一的产品接口前缀 `/api/v1`。当前操作和字段以 [OpenAPI](keylo.openapi.json) 的版本及 `x-implemented-operations` 为准。产品领域见[领域设计](02-keylo-product-domains.md)。接口挂载不代表环境验收通过。各阶段验收见[统一开发计划](../plans/01-keylo-development-plan.md)。

## 成员、角色和业务目录查询

以下列表支持 `page`、`page_size` 和可选的 `q`。页码默认 1，页大小默认 20，最大 100。后端先筛选，再计算总数和分页。无筛选条件时保留原有范围和排序。空页的 `total_pages` 为 0 时表示没有匹配记录，超出末页时保留实际总数。

`q` 先拒绝控制字符，再去除两端空白。结果须为 1 至 100 个 Unicode 字符。后端按指定字段做不区分大小写的字面子串匹配。百分号和下划线按普通字符匹配。重复、未知或无效参数返回 400。筛选不会扩大原有权限或组织范围。

| 列表 | `q` 匹配字段 | 可选 `status` |
| --- | --- | --- |
| `/organizations/{organization_id}/members` | 用户名 | `active`、`disabled` |
| `/organizations/{organization_id}/roles` | 角色显示名。两个内置角色也匹配中英文界面名称。 | `active`、`disabled` |
| `/organizations/{organization_id}/roles/{role_id}/members` | 直接绑定角色的成员用户名 | `active`、`disabled` |
| `/organizations/{organization_id}/files` | 文件名 | 不接受 |
| `/platform/announcements` 和 `/organizations/{organization_id}/announcements` | 公告标题 | `draft`、`published`、`withdrawn`、`archived` |
| `/published-announcements` 和 `/organizations/{organization_id}/published-announcements` | 公告标题 | 不接受 |
| `/platform/parameters` 和 `/organizations/{organization_id}/parameters` | 参数键名 | 不接受 |

状态和查询词同时提供时取交集。成员状态使用列表显示状态。已移除成员不返回。已发布公告仍须满足发布时间、起止时间和受众权限要求。参数目录须包含全部三个预置键，后端核验目录后再筛选。

## 组织字典导入任务

管理员先上传 UTF-8 `text/csv` 组织文件，读取目标字典详情，再通过 `POST /organizations/{organization_id}/jobs/import-preview` 提交 `file_id` 和 `dictionary_code`。预检须携带目标字典的强 `If-Match`、来源和防伪令牌。预检只返回当前和导入后的字典摘要、增删改项数量及共有项顺序是否变化。预检不写入数据。

确认后向 `POST /organizations/{organization_id}/jobs` 提交 `kind` 为 `dictionary_csv_import` 的请求，包含 `dictionary_code`、`file_id` 和 `confirmed: true`。请求须携带目标字典版本、操作 ID 和防伪令牌。需要二次验证时，证明绑定文件、字典、版本、主体及操作 ID。版本变化返回 412，用户须重新读取和预检。相同操作 ID 重试返回首次提交结果。导入任务成功后返回 `applied_version`。

预检和提交需要 `organization.dictionaries.import`、`organization.dictionaries.read`、`organization.dictionaries.write`、`organization.files.read` 和 `organization.files.download`。文件须属于当前组织。查询和取消任务按任务类型检查导出或导入权限，并限制为本人任务。后台执行前重新检查权限、文件和目标版本。无效文件返回 422 `invalid_import_file`，诊断仅包含固定错误信息及可用的记录号。

导入只接受本产品导出的九列 CSV 格式。文本列按导出规则移除一层 `text:` 前缀，并核对规范编码。记录须使用相同字典元数据，项序号从 1 连续递增，值不得重复。空字典仅允许一行元数据，其余五列为空。整份文件校验通过后才可替换目标字典。后台在同一事务中更新字典、记录 `dictionary.import` 审计并完成任务。权限或版本变化、领取到期及审计失败均不得留下部分写入。

## 组织字典导出任务

任务属于提交者和当前组织。查询、取消和下载均检查当前的 `organization.dictionaries.export` 权限。提交、后台执行和下载还检查 `organization.dictionaries.read`。其他主体或组织的任务返回 404。结果保存在任务中，组织文件列表不包含该结果。

| 请求 | 处理与结果 |
| --- | --- |
| `GET /organizations/{organization_id}/jobs/catalog` | 读取当前组织中本人可见的任务类型、创建权限及结果保留规则。 |
| `GET /organizations/{organization_id}/jobs` | 按字典编码、任务类型和状态筛选并分页查询本人任务。所有筛选条件取交集，分页总数按筛选结果计算。 |
| `POST /organizations/{organization_id}/jobs` | 提交 `kind` 和 `dictionary_code`，返回 202 和排队状态。 |
| `GET /organizations/{organization_id}/jobs/{job_id}` | 查询任务的当前状态。 |
| `POST /organizations/{organization_id}/jobs/{job_id}/cancellation` | 使用空 JSON 对象取消排队中的本人任务。 |
| `GET /organizations/{organization_id}/jobs/{job_id}/result` | 下载成功任务的 CSV 附件。 |

目录只返回已注册的字典 CSV 导出与导入类型，并按当前组织会话的对应类型权限筛选。
没有任何类型权限返回 403，组织不可见或未选中返回 404，不接受查询参数。
`can_create` 和导出的 `can_delete_result` 表示当前权限是否齐备。提交或清理时仍检查目标、
状态、版本及二次验证要求。导出的 `manual_cleanup` 表示 CSV 无自动清理期限，手动清理保留
任务历史。导入的 `no_export_result` 表示没有可下载的输出，原始文件引用仍受现有规则保护。

提交须携带组织字典详情返回的强 `If-Match`、`Idempotency-Key`、允许的来源和防伪令牌。缺少版本返回 428。版本变化返回 412，调用方须重新读取并确认。需要二次验证时，验证请求绑定字典、版本、主体和操作 ID。提交重放返回首次提交的结果。查询接口返回最新状态。

任务列表的 `kind` 只接受 `dictionary_csv_export` 或 `dictionary_csv_import`，`status` 只接受 `queued`、`running`、`succeeded`、`failed` 或 `cancelled`。`q` 去除两端空白后，按字典编码做不区分 ASCII 大小写的字面子串匹配，长度为 1 至 48 个 ASCII 字母、数字或下划线。未知、重复或无效参数返回 400。未指定 `kind` 时只返回当前主体有对应权限的任务；指定无权类型返回 403。筛选同时作用于列表内容和分页总数，顺序仍按创建时间和任务 ID 倒序。

取消须携带操作 ID、来源和防伪令牌。取消不接受 `If-Match`。仅排队任务可取消。处理中的任务和终态任务返回 409 `job_not_cancellable`。未成功的任务返回 409 `job_result_unavailable`。提交和取消的审计动作分别为 `job.create` 和 `job.cancel`。审计和回执不包含 CSV 正文。

任务详情返回绑定组织、提交者和当前任务信息的强 `ETag`。本人可通过
`DELETE /organizations/{organization_id}/jobs/{job_id}/result` 删除已成功导出的 CSV 正文。
此操作需要 `organization.dictionary_job_results.delete`、`organization.dictionaries.read`
和 `organization.dictionaries.export`。内置组织管理员默认获得删除权限。接口不接受正文或查询参数。
请求须携带详情返回的 `If-Match`、`Idempotency-Key`、允许的来源和防伪令牌，并按要求完成二次验证。
缺少版本返回 428，版本变化返回 412 `version_conflict`。其他主体、组织或导入任务返回 404。
未成功的导出返回 409 `job_result_unavailable`。删除成功返回任务 `id` 和 UTC
`result_deleted_at`。同一操作 ID 和原版本重放首次结果。使用最新版本再次删除或下载已删除的
结果返回 410 `job_result_removed`。

删除只清空导出正文并记录删除时间。任务状态、尝试数、创建和更新时间、导入文件引用及已有审计和
回执保留。任务列表和详情仅在正文已删除时返回 `result_deleted_at`。后端在同一事务中保存
`job.result.delete` 审计和回执。回执读取与操作重放均重新检查上述权限。任务健康统计仍按原状态计数。
系统没有自动清理期限或批量删除。数据库备份可能仍包含删除前的正文，备份按独立的保留规则处理。

后台任务保存提交时的字典版本。执行前重新检查账号、组织和权限。版本变化时任务失败并返回 `source_changed`。权限撤销时返回 `permission_denied`。处理超时后可重新领取。三次处理机会用尽时返回 `attempts_exhausted`。

CSV 使用 UTF-8、双引号转义和 CRLF 换行。列顺序为 `dictionary_code,dictionary_name,dictionary_enabled,dictionary_public,position,value,label,enabled,is_public`。项从 1 开始编号并保留原顺序。无字典项时输出一行字典元数据。所有文本列都用双引号包裹，内部双引号加倍。文本以 `text:` 开头，或去除前导空白后以 `= + - @ ＝ ＋ － ＠` 之一开头时，导出值前增加一层 `text:`。读取该格式时可去掉一层前缀以恢复原值。数据库中的原值保持不变。该格式用于减少电子表格将文本当成公式的风险。详见 [OWASP CSV Injection](https://community.owasp.org/attacks/CSV_Injection)。

## 组织文件

文件只属于会话当前选中的组织。读取元数据需要 `organization.files.read`，上传需要 `organization.files.write`，下载同时需要 `organization.files.read` 和 `organization.files.download`。内置组织管理员默认获得这些权限。权限撤销后，后端会拒绝后续请求和回执查询。

| 请求 | 处理与结果 |
| --- | --- |
| `GET /organizations/{organization_id}/files` | 按创建时间和 ID 倒序分页返回元数据。 |
| `POST /organizations/{organization_id}/files` | 提交 `name`、`media_type` 和 `content_base64`，成功返回 201 和元数据。 |
| `GET /organizations/{organization_id}/files/{file_id}` | 返回元数据，不返回文件正文。 |
| `DELETE /organizations/{organization_id}/files/{file_id}` | 删除未被任务引用的文件。需要 `organization.files.delete`，不接受请求正文。 |
| `GET /organizations/{organization_id}/files/{file_id}/content` | 返回 `application/octet-stream` 附件。响应禁止缓存和内容类型嗅探。 |

仅接受 UTF-8 文本和 CSV。文件名最多 255 个 Unicode 字符和 255 个 UTF-8 字节。文件名不得含路径分隔符、控制字符或首尾空白。主干不能为空，扩展名 `.txt` 或 `.csv` 须分别匹配 `text/plain` 或 `text/csv`。扩展名不区分大小写。

解码后的正文为 1 至 1048576 字节。文本允许 TAB、CR 和 LF，拒绝其它控制字符。CSV 字段和业务含义在导入时检查。JSON 请求最多 1468000 字节，超限返回 413 `payload_too_large`。请求类型错误返回 415 `unsupported_media_type`。

上传须携带来源、防伪令牌和 `Idempotency-Key`。需要二次验证时返回 428。重试须使用原操作 ID 和正文。相同 ID 用于不同内容或文件名时返回 409 `idempotency_conflict`。后端在同一事务内写入文件、回执和 `file.create` 审计。审计和回执只包含文件标识或元数据，正文不进入审计和回执。结果未知时查询原操作 ID。

文件详情返回强 `ETag`。文件内容不可修改，ETag 绑定组织和文件 ID。删除须携带
原 `If-Match`、`Idempotency-Key`、来源和防伪令牌，并按要求完成二次验证。
缺少版本返回 428 `version_required`，版本不匹配返回 412 `version_conflict`。
任何状态的导入任务引用文件时返回 409 `file_in_use`。后端不返回任务标识。
成功返回文件 ID 和 `deleted: true`。相同操作 ID 和版本重放首次结果。后端在同一
事务内删除文件并保存 `file.delete` 审计和回执。回执查询重新检查删除权限。
删除后详情和下载返回 404。系统不自动清理文件或任务。

## 组织公告发布审批

组织管理员使用 `/organizations/{organization_id}/approval-workflows/announcement-publication` 读取流程。使用其下的 `PUT /draft` 保存指定审批人，使用 `POST /publication` 发布版本，使用 `POST /deactivation` 停用。流程初始未启用，读取返回 revision 0。写入需要 `organization.approvals.manage`、强 ETag、操作 ID 和浏览器来源及防伪校验。按账户设置完成二次验证。

指定审批人须为当前组织的有效成员，并持有 `organization.approvals.review` 和 `organization.announcements.read`。每次发布保存不可变的流程版本。停用后不再接收新申请，已有申请仍使用原版本。

申请人通过 `POST /organizations/{organization_id}/approvals` 提交 `announcement_publish` 和公告 ID。请求携带公告的强 ETag，需有公告读取和发布权限。申请有效期为提交后 24 小时，公告提前结束时以结束时间为准。申请人不能审批本人申请。列表的 `view=requested` 返回本人各状态申请，`view=assigned` 仅返回尚未超时的本人待办。详情向申请人和仍有权限的指定审批人展示提交时的公告快照。

审批人通过 `POST /organizations/{organization_id}/approvals/{approval_id}/decision` 提交 `approve` 或 `reject`。驳回须提供说明。说明去除首尾空白后最多 500 个字符，不允许控制字符。说明仅在授权详情中返回。申请人可以通过 `POST .../withdrawal` 撤回待审批申请，或通过 `POST .../execution` 执行已批准的发布。后两项请求正文为空对象。

各写入使用原操作 ID、强 ETag 和浏览器校验。提交、决定和执行按要求完成二次验证。执行时重新检查申请人权限、公告版本、状态和期限。发布与审批执行结果及审计在同一事务保存。公告变化或过期时保留执行失败原因。审批期限到达后不能执行。启用流程，或同版本公告仍有未过期的待审批或已批准未执行申请时，直接发布返回 409 `approval_required`。

## 组织公告归档审批

归档使用独立流程 `/organizations/{organization_id}/approval-workflows/announcement-archival`，
沿用草稿、发布版本和停用接口，以及 `organization.approvals.manage` 权限。发布流程与
归档流程各自保留强 ETag、指定审批人和版本；停用不影响已经提交的申请。

已有公告读取与发布权限的申请人可对草稿或已撤回公告提交 `announcement_archive`。
归档允许公告已结束，审批本身在提交后 24 小时过期。启用归档流程或该版本有未过期的
归档申请待审批或待执行时，直接归档返回 409 `approval_required`。发布中的公告须先撤回。
指定审批人须仍有公告读取与审批权限，且与申请人不同。查看详情、审批、撤回和执行沿用
原有组织范围、角色和状态检查。执行只允许申请人发起，重新核对当前权限、原公告版本、
状态和审批期限，在同一事务归档公告、写入审计及回执并保存审批结果。

## 入口与安装

1. 部署端通过 `KEYLO_INSTALLATION_CREDENTIAL` 或 `KEYLO_INSTALLATION_CREDENTIAL_FILE` 提供安装凭据。非空环境变量优先。否则读取指定文件。后端去除凭据首尾空白。指定文件不可读或内容为空时，数据库启动检查失败。没有配置凭据时，空库不开放安装。此配置与 `ENABLE_SUPER_ADMIN_BOOTSTRAP=true` 互斥；同时启用时数据库启动检查失败。配置 Console 凭据后，旧 `/setup/initialize` 不再接受初始化；Console 完成安装后，该旧入口也保持关闭。仅向获授权的部署人员交付凭据。不要将凭据写入仓库、日志、命令参数或浏览器持久存储。
2. 管理台调用 `GET /api/v1/bootstrap`。响应包含 `installation`、`mode`、`site_name`、`modules`、`login_methods`、`api_version` 和 `csrf_token`。`modules` 使用当前 `KEYLO_MODE` 的启用模块键，例如 `standalone-admin` 包含 `organization-management`。这些键描述模式声明的能力。实际访问仍需检查权限。`login_methods` 当前声明 `password`。已有用户或已完成旧 setup 时返回 `ready`。空库且配置凭据时返回 `setup_required`。缺少数据库或安装凭据时返回 `unavailable`。数据库查询失败时返回 503。响应包含 `Cache-Control: no-store` 和 `X-Request-ID`。
3. 浏览器通过安全连接保存 `__Host-keylo-session` Cookie。该 Cookie 使用 `Secure`、`HttpOnly`、`SameSite=Strict` 和 `Path=/`，匿名状态有效期为 15 分钟。读取入口时保留有效状态。无有效状态时建立匿名状态。浏览器须允许携带 Cookie。跨站请求会被拒绝，跨源部署还须满足 Cookie 的同站限制。
4. 安装请求须包含 `installation_credential` 和 `administrator`（含 `username`、`password`）。请求须携带匿名 Cookie、一个 `Origin` 和一个 `X-CSRF-Token`。Origin 必须与 `CORS_ALLOWED_ORIGINS` 中的一项完全相同。防伪令牌须与入口状态匹配。后端拒绝重复的 Cookie 或防伪请求头，也拒绝 `Sec-Fetch-Site: cross-site`。已登录状态不能提交安装。组织安装和平台安装的字段见下文。
5. 组织名称和站点名称去除首尾空白后须非空。原值最多 200 个 Unicode 字符，且不得包含控制字符。用户名须非空，不得有首尾空白或控制字符，最多 255 个 UTF-8 字节。密码须为 8 至 72 个 UTF-8 字节，并包含 ASCII 大写字母、小写字母、数字和允许的特殊字符。允许的特殊字符见 OpenAPI 的 `InstallationAdministrator`。
6. 后端核验凭据，在事务中创建账号、角色和审计记录，并按安装类型创建组织。事务提交后关闭安装入口。成功返回 201 和账号、组织标识，不创建登录会话。管理台清除表单中的凭据和密码，再进入登录流程。

错误响应包含 `code`、`message`、`request_id`，字段错误可包含 `issues`。400 `validation_failed` 要求修正输入。403 `permission_denied` 表示来源、Cookie、防伪令牌或安装凭据无效。重新读取入口并检查部署配置。409 `already_installed` 表示安装已完成。重新读取入口。429 `rate_limited` 按 `Retry-After` 等待。503 `unavailable` 表示服务无法处理请求。

超时或结果未知时，先重新读取入口。`ready` 时进入登录。`setup_required` 时核查后再提交。`unavailable` 时停止提交并恢复服务。已写入的数据不得通过重新开放安装入口来覆盖。

平台安装使用 `mode: "platform"`，并提交 `deployment_mode`、`site_name`、
`public_url`、`installation_credential` 和 `administrator`。`deployment_mode` 必须与
运行中的 `KEYLO_MODE` 一致。`saas-platform` 从 `site_name` 建立平台运营方，禁止提交 `organization_name`，不创建客户租户、组织或客户成员。旧版 SaaS 表单须升级，响应为 409 `client_upgrade_required`。
`standalone-admin` 可创建首个组织。`standalone-iam` 和 `standalone-pki` 不接受组织名称。
平台账号属于内部员工，后端只分配内置平台角色。提供组织时，后端另行分配该组织的管理员角色。
非 SaaS 模式的旧请求不含 `mode`，继续创建仅有组织角色的客户账号。平台安装未创建组织时，
响应的 `organization_id` 为 `null`。

平台安装还向已核实的安装用户单独授予以下四项写权限。授权记录绑定用户和权限，
不加入共享角色，也不由角色继承。用户必须是有效的内部员工，并直接持有内置平台管理员角色。

- `platform.identity_sources.write`
- `platform.private_ca.trust_domains.write`
- `platform.private_ca.profiles.write`
- `platform.workload_identities.write`

这些授权不包含证书撤销权限。敏感操作仍要求本人启用 TOTP，并按操作完成二次验证。
读取权限和其他权限仍按现有角色规则检查。

升级已有 3.0.x 安装时，迁移只根据唯一的 `console.installation` 审计、
安装完成记录、有效内部用户与主体关系及直接角色绑定识别安装用户。无法唯一确认时不授权。
历史审计已记录的角色或对应权限撤销会阻止补授。撤销直接平台角色会删除该用户的安装授权。
重新分配角色或重跑迁移不会恢复已撤销的安装授权。单项授权也可单独撤销。

入口返回 `public_url`、`mfa_setup_available` 和 `mfa_setup_required`。公开地址必须是无路径、
查询、片段和凭据的 HTTPS 地址。仅在启用 `ALLOW_INSECURE_INTERNAL_HTTP` 时允许 HTTP。
配置了 `OIDC_PUBLIC_ISSUER` 时，地址须与其一致。未配置时，地址须匹配允许的来源之一。
安装成功后，后端保存站点名称和公开地址。浏览器来源仍须通过独立的来源检查。

可选的 `totp` 包含 `secret` 和 `code`。密钥为 20 个随机字节的无填充大写 Base32 编码，
验证码为认证器生成的 6 位数字。后端先核验验证码，再用 `MFA_SECRET_KEY` 加密密钥。
平台管理员要求多因素认证时必须提供 `totp`。未配置密钥时，入口返回 `unavailable`。
验证码在绑定时已使用，登录时须等待新的验证码。后端不记录密钥、密码或安装凭据。

带 `totp` 的安装请求须在顶层声明 `recovery_codes: true`。未声明时返回
409 `client_upgrade_required`，不会创建账号或消耗安装机会。成功响应包含
`recovery_codes`，共十枚单次恢复码。页面须展示并要求用户确认已离线保存，再进入登录页。
响应禁止缓存。恢复码不可再次读取。响应丢失时先读取入口状态，确认已安装后正常登录，
再按本人复验流程重新生成。未使用 TOTP 的安装保留原响应形状。

## 会话

| 请求 | 处理与结果 |
| --- | --- |
| `GET /bootstrap` | 返回站点名、运行模式、模块、登录方式、API 版本、初始化状态和防伪令牌。响应禁止缓存。已有会话时返回该会话对应的令牌，不覆盖登录状态。未登录时建立受保护的临时浏览器状态。 |
| `POST /installation` | 仅在 `setup_required` 时接受初始化凭据、防伪令牌和管理员账号。组织安装须提供组织名称。平台安装须提供部署模式、站点名称和公开地址，并按模式处理组织。后端在事务中创建账号、角色和所需组织，然后关闭入口。成功返回标识，不建立登录会话。 |
| `POST /session` | 使用临时浏览器状态、防伪令牌和账号密码登录。验证通过返回会话。需要二次验证时返回 202 和绑定本次登录的 `verification_id`，此时没有可用的管理会话。 |
| `POST /session/verification` | 提交 `verification_id` 和验证码。后端核验有效期、使用次数和登录状态，成功后颁发会话 Cookie。失败时不授予会话。 |
| `GET /session` | 返回用户、可选择组织、当前组织、当前权限和防伪令牌。会话无效时返回 401。 |
| `PUT /session/organization` | 核验用户对目标组织的当前访问权。成功返回选中的组织、权限和新防伪令牌。前端清除原组织的页面数据、查询缓存和待提交表单。 |
| `POST /session/step-up` | 提交写入失败响应中的 `verification_id` 和验证码。后端核验主体与原请求绑定，返回短时一次性证明。 |
| `DELETE /session` | 后端撤销当前会话及其复验证明并清除 Cookie。前端清除用户、组织、权限和业务缓存，返回登录页。 |

读取请求可以不带 `Origin`。提供时必须与允许列表中的一项完全相同。写请求必须带一个允许的 `Origin` 和一个匹配 Cookie 状态的 `X-CSRF-Token`。后端拒绝跨站请求。会话 Cookie 使用与入口相同的名称和安全属性。浏览器须保存响应中的新 Cookie，并使用新返回的防伪令牌。

登录、登录验证、会话读取和组织切换返回 `session_id`、`lifetime` 和 `is_platform_admin`。
`session_id` 是非凭据标识，组织切换时保持不变。`lifetime` 包含 `server_time`、
`idle_expires_at` 和 `absolute_expires_at`，单位均为 Unix 秒。
`is_platform_admin` 表示具名平台管理员身份，具体操作仍须检查当前权限。
具名平台管理员和拥有有效组织系统管理员角色的用户使用管理员时限。
组织管理员身份不会授予平台策略读取或修改权限。
`POST /session/activity` 接受空 JSON 对象，返回更新后的 `lifetime` 对象。
管理台只在明确的用户活动时调用此接口。空闲期限不能超过绝对期限。
活动和退出可携带 `X-Session-ID`。标识与 Cookie 对应的登录不一致时返回 409
`session_changed`，退出接口保留新 Cookie。过期会话返回 401。

### 平台会话策略

`GET /platform/session-policy` 需要 `platform.parameters.read` 和具名平台管理员身份。
响应为 `admin_idle_minutes`、`admin_absolute_minutes`、`user_idle_minutes`、
`user_absolute_minutes`、`version` 五个整数字段，并返回强 `ETag`。
默认管理员空闲 15 分钟、绝对 480 分钟。普通用户空闲 30 分钟、绝对 1440 分钟。

`PUT /platform/session-policy` 还需要 `platform.parameters.write`。正文仅包含前四字段。
空闲时间范围为 5–120 分钟，绝对时间范围为 15–1440 分钟。每类账号的空闲时间不得超过绝对时间。
请求须携带读取时的 `If-Match`、`Idempotency-Key` 和浏览器防伪信息。管理员必须先登记 TOTP。
首次提交返回 428 `step_up_required` 和 `verification_id`。通过 `POST /session/step-up` 完成验证后，
使用原正文、原操作 ID、原 ETag 和 `X-Step-Up-Proof` 重试。证明与请求绑定并只能消费一次。
成功返回 200、更新后的策略和 ETag。相同操作的重试返回原结果。操作 ID 用于不同请求返回 409，
版本变化返回 412，回执过期返回 410。权限不足或未登记 TOTP 返回 403，依赖不可用返回 503。
策略、版本、平台审计和操作回执在同一事务保存。通用平台参数接口不提供此策略。
策略仅对新登录生效。已有会话保留登录时的空闲时长和绝对截止时间，组织切换也保留这些期限。

登录提交 `username` 和 `password`。用户名须非空，最多 255 个 UTF-8 字节，不能含首尾空白或控制字符。密码须非空，最多 72 个 UTF-8 字节。登录不要求已有密码符合新建账号的复杂度规则。

单组织用户登录后默认选择该组织。多组织用户须先选择组织。选择时后端重新检查有效成员关系。成功后撤销原会话，返回新会话和防伪令牌。新会话保留原到期时间。失败时原会话仍有效。每次读取受保护资源时，后端检查账号、会话期限和当前组织成员状态。账号或成员关系失效后，原会话不能继续访问。

`SESSION_POLICY` 在浏览器会话范围内单独执行。默认值为 `multi_session`。设置为 `single_user_session` 或 `single_principal_session` 时，新登录撤销该用户的旧浏览器会话及关联证明。强制改密或已启用的 TOTP、Passkey 发生变更时，数据库推进浏览器身份版本。旧会话和关联证明随后失效。

已启用 TOTP 的账号登录时，后端签发有效期 5 分钟的验证请求。每个请求最多允许 5 次失败。登录验证和复验还共用该账号的失败次数限制。达到 `MAX_FAILED_LOGIN_ATTEMPTS` 后返回 429。账号锁定时，`Retry-After` 使用 `LOGIN_LOCKOUT_SECONDS`。验证码为 6 位 ASCII 数字。后端使用 30 秒时间步长，允许前后各 1 步，并记录已核验的步长以防重用。验证成功后请求失效。强制改密的账号不能通过此入口取得会话。

`MFA_REQUIRE_FOR_ADMINS` 默认关闭。启用后，原系统的平台管理员规则要求内部员工类平台管理员使用多因素认证。首装组织管理员可按账号配置使用密码登录。账号需要认证因素但缺少可用的 TOTP 或密钥时，服务返回 503。仅配置 Passkey 的账号不能通过此产品入口降级为密码登录。

敏感操作的服务端先签发绑定请求。请求包含当前会话、主体、组织、操作、目标、内容摘要、版本和幂等键。管理台通过 `POST /session/step-up` 提交 `verification_id` 和验证码。请求有效期 5 分钟，最多允许 5 次失败。成功返回有效期 300 秒的一次性证明。消费证明时服务端重新核验绑定内容，并原子标记证明已使用。原操作变化、证明过期或已消费时必须重新发起验证。角色变更接口根据当前账号的 TOTP 配置要求复验。

登录错误返回 401 `invalid_credentials`。验证接口返回同一代码时，验证码错误。验证请求仍有效且未达到失败次数上限时，可以重新输入验证码。401 `unauthenticated` 表示会话或验证请求失效。会话失效后管理台清除业务数据，重新登录并核验组织权限。来源、权限或强制改密限制返回 403 `permission_denied`。429 `rate_limited` 时按 `Retry-After` 等待。503 `unavailable` 时停止提交并恢复服务。退出结果未知时先读取会话状态。令牌、验证码和密码不得写入日志、URL 或浏览器持久存储。

运行模式说明产品部署能力，模块说明当前启用能力。两者均不授予权限。后端按当前主体、组织成员关系和操作权限检查每次请求。前端隐藏或禁用无权操作只用于改善体验。跨组织资源不可见时返回 404，明确无操作权时返回 403。权限撤销后后端立即拒绝后续请求，前端清除对应数据。

### 本人 TOTP 设置

`GET /account/totp` 返回 `enabled`、`required` 和 `available`。接口只读取当前登录人的状态。
`required` 表示管理员 MFA 策略要求 TOTP，或停用后会因 Passkey 登录限制而无法登录。
`available` 表示服务已配置 TOTP 加密密钥，且账号具有可用的密码登录条件。

`POST /account/totp/enroll` 接受 `{"password":"…"}`。验证当前密码后返回 `enrollment_id`、
`provisioning_uri`、`secret` 和 `expires_at`。期限为五分钟。密钥和 URI 仅在本次响应返回，
不得写入日志或浏览器持久存储。服务只保存密文和登记标识摘要，登记绑定当前会话。
再次登记会替换本会话尚未完成的登记。已启用的因子不能通过此接口覆盖。

`POST /account/totp/verify` 接受 `enrollment_id` 和六位 ASCII `code`。登记过期、跨会话或因子已启用时
返回 409。每次登记最多允许五次失败。`POST /account/totp/disable` 接受 `password` 和 `code`。
管理员强制 MFA 或停用后无法登录的账号不能停用。验证码只能使用一次。

启用请求须在顶层声明 `recovery_codes: true`。缺少该声明或为 false 时，后端在变更前返回
409 `client_upgrade_required`。成功返回 `enabled: true` 和仅展示一次的 `recovery_codes`。
页面须要求用户确认已离线保存，再进入登录页。停用成功返回 `{"enabled":false}`，
启用和停用均撤销本人已有 Console、OIDC 浏览器和
原生刷新会话，作废未消费的 OIDC 授权码及近期 MFA 证明。响应清除 Console Cookie，用户须重新登录。
TOTP 因子变更推进账号凭据版本。原生访问令牌须匹配当前版本，旧令牌随即失效。
所有写请求须带允许的 `Origin` 和匹配的 `X-CSRF-Token`。
输入无效返回 400，会话失效返回 401，密码或验证码错误及禁停返回 403，限流返回 429，
依赖不可用返回 503。响应禁止缓存。审计记录账号和请求标识，不保存密码、密钥、验证码或恢复码。

### 3.1 单一 TOTP 绑定与换绑

以下恢复和换绑接口在 3.0.4 中不可用。客户端应先核对接口能力，不能将缺失的恢复码视为已保存。
`mfa_totp_credentials.user_id` 是主键。每个 Keylo 账号（含首位管理员）同时只允许一套有效密钥，
同一账号在不同组织和租户中共享此限制。TOTP 只能验证密钥，无法区分持有同一密钥副本的设备。

| 接口 | 请求和结果 |
| --- | --- |
| `GET /account/totp/recovery-codes` | 通过本人会话返回 `{remaining}`，范围为 0 至 10。不会返回恢复码。 |
| `GET /account/totp/notifications` | 通过本人会话返回最近 20 条以内的安全事件。每条包含 `type` 和 `created_at`，不包含凭据。 |
| `POST /account/totp/recovery-codes` | 通过本人会话提交 `{password,code}`。核验当前密码和未使用的 TOTP 后，原子替换旧码，返回 `{recovery_codes}`。页面须要求确认离线保存。 |
| `POST /account/totp/rebind` | 通过匿名入口提交 `{username,password,code}` 或 `{username,password,recovery_code}`。只允许其中一种证明。成功返回 `enrollment_id`、`provisioning_uri`、`secret`、`expires_at`。 |
| `POST /account/totp/rebind/confirm` | 提交 `{enrollment_id,code}`，验证新密钥后返回 `{enabled:true,recovery_codes}`。页面须要求确认离线保存，再返回登录。 |

以上路径均以 `/api/v1` 为前缀。换绑使用匿名入口或本人会话 Cookie、允许的 `Origin` 和匹配的
`X-CSRF-Token`。确认请求须使用发起登记时的浏览器状态。已登录请求仅能为本人使用密码和当前验证码。
匿名请求可使用密码和当前验证码或单枚恢复码。换绑不创建普通会话。密码和验证凭据错误返回 403，
且不区分账号是否存在。
输入无效返回 400，状态变化返回 409，登记到期返回 410，限流返回 429，依赖不可用返回 503。
登记期限为五分钟，最多允许五次验证码尝试。页面只在内存保留密钥、登记凭据和恢复码，
离开页面时清除。禁止写入日志、浏览器持久存储或 URL。

换绑须生成全新密钥。待验证密钥不能用于登录。新验证器验证成功后，在同一事务内替换有效密钥，
立即拒绝旧密钥、旧恢复码、旧版本请求和旧会话。旧密钥的所有副本同时失效，不设宽限期，也不回退。
取消、过期或验证失败时保留原有效密钥。并发换绑仅允许一个请求成功。恢复路径的单次恢复码
一经使用即消耗，换绑未完成时也不能再次使用。

验收应覆盖同账号跨组织和租户的绑定限制、旧副本及旧版本请求失效、并发换绑与恢复码重放，
并验证取消、过期和失败均保留原有效密钥。

## 个人资料

`GET /account/profile` 读取当前登录账号的用户名、显示名称、邮箱验证状态、
TOTP 和通行密钥启用状态及创建时间。接口无需选择组织。响应禁止缓存，并返回强
`ETag`。接口不返回邮箱、密码、认证密钥或其他账号信息。

`PUT /account/profile` 只接受必填的 `display_name`。字符串去首尾空白后须有
1 至 100 个 Unicode 标量，且不能包含控制字符。传入 `null` 恢复使用登录用户名。
登录用户名保持不变。会话的 `user.name` 始终为登录用户名。设置显示名称后，
`user.display_name` 才出现。登录、刷新和切换组织均返回当前值。

写入要求允许的浏览器来源、防伪令牌、操作 ID 和详情的强 `If-Match`。
按需使用原请求完成二次验证。版本冲突返回 412，管理台重新读取资料后由用户核对。
成功返回本人 ID 和新 `ETag`。相同值不推进版本。操作回执只保存账号 ID，
不保存显示名称。审计动作 `account.profile.replace` 记录在平台审计中，目标为本人账号。
组织审计和组织看板不返回该动作。结果未知时使用原操作 ID 查询回执。
个人回执仅对当前有效账号开放。

## 个人工作区页面标签

`GET /account/workspace-tabs` 读取当前账号保存的页面标签，无需选择组织。
安装入口为 `/setup`。受保护的默认首页为 `/dashboard`，个人账号页面为 `/setup/account`。
首页始终固定显示，不作为可持久化标签保存。刷新时先读取会话状态，读取完成前不显示登录表单。
列表顺序为标签显示顺序。
每项包含 `path` 和 `pinned`。路径须为已登记的静态产品页面路径。
服务不保存查询参数、详情标识或页面内容。最多保存 24 项，每个路径只出现一次。
读取时过滤未登记的路径，保留有效项的顺序和固定状态。读取不修改数据库。
服务不转换旧路径。客户端写入旧路径或带查询参数的路径时，服务返回 400。

`PUT /account/workspace-tabs` 完整替换列表。请求和成功响应均为
`{"tabs":[{"path":"/inbox","pinned":true}]}` 结构。读取和写入返回强 `ETag`。
写入要求允许的浏览器来源、防伪令牌、强 `If-Match` 和操作 ID。
版本冲突返回 412。客户端重新读取后由用户核对。结果未知时查询原操作回执。
读取返回的 `ETag` 绑定账号、原始记录和版本。客户端可以用该值提交过滤后的列表。
状态、审计和回执在同一事务提交。相同列表不推进版本。个人回执仅对本人开放。
恢复标签时前端按当前组织和权限过滤页面，服务端仍检查每次业务请求的权限。
退出、切换组织或权限变化时，前端清除旧范围的页面状态并重新读取。
个人标签审计保留在内部记录中，不计入平台或组织管理活动。

## 消息中心

平台和组织公告发布时，服务在同一事务中为当时符合受众条件的账号创建收件记录。
审批执行发布也遵循该规则。已有公告不补建历史记录。撤回、归档、过期和受众权限撤销后，
消息不再可读。重新发布创建新一批收件记录，已读和星标状态从初始值开始。
平台消息在切换组织后保留同一状态。组织消息仅在原组织被选中且账号仍有访问权时可见。

`GET /inbox/messages` 返回本人当前可见消息。需启用 `resources` 和
`organization-management` 模块。未选组织时仅返回平台消息，选中组织时同时返回本组织消息。
支持 `page`、`page_size`、`q`、`status`、`scope`、`starred`。搜索按标题和正文进行
不区分大小写的字面子串匹配，去首尾空白后须有 1 至 100 个字符。
`status` 取 `read` 或 `unread`，`scope` 取 `platform` 或 `organization`，
`starred` 取 `true` 或 `false`。未知或重复参数返回 400。
列表按发布时间和收件记录 ID 倒序排列。未读总数按当前可见消息计算，不受筛选条件影响。

`GET /inbox/messages/{message_id}` 返回收件记录和纯文本正文，附带强 `ETag`。
读取不会改变已读状态。不可见的消息返回 404。
`PUT /inbox/messages/{message_id}/state` 提交完整的 `read` 和 `starred` 布尔值，
返回 `id`、`read_at`、`starred` 及强 `ETag`。状态相同时版本不变。
写入检查来源、防伪令牌、操作 ID 和 `If-Match`。版本冲突返回 412，客户端重新读取后由用户确认。
状态变更、`inbox.state.replace` 审计和回执在同一事务提交。结果未知时查询原操作回执。
回执仅对本人当前仍可见的消息开放。平台与组织管理审计列表不展示个人消息状态。

## 平台身份源管理

`GET /platform/identity-sources` 使用当前浏览器会话的 `platform.identity_sources.read` 权限。
接口只在 `standalone-admin` 或 `saas-platform` 模式，且同时启用 `organization-management` 和
`resources` 模块时提供。全新安装只向内置平台管理员默认授予此权限。平台授权沿用有效
内部员工、角色继承和通配规则。组织角色不授予访问权限，撤权从下一次请求生效。

列表仅查询 `identity_sources` 中未绑定组织的记录。每条仅返回 `id`、`name`、`display_name`、
`source_type` 和 `active`。源类型包括 `local_password`、`oauth2`、`oidc_upstream`、`ldap`。
`active` 表示记录的启用状态。目录查询不读取配置、声明映射、连接地址或凭据，也不探测身份源。

结果按 `name`、`id` 排序，返回 `items` 和 `pagination`。可选 `q` 先拒绝控制字符，再去除两端
空白，结果须为 1–128 个字符。名称和显示名称使用不区分大小写的字面子串匹配。
可选 `status` 为 `active` 或 `disabled`，与 `q` 取交集。未知、重复或无效参数返回 400。
鉴权、分页总数和列表使用同一事务快照，查询超时为 3 秒，读取失败返回 503。

### 平台身份源状态

`GET /platform/identity-sources/{source_id}` 需要 `platform.identity_sources.read`。
返回未绑定组织的身份源目录五字段、`connection` 和强 `ETag`。有效的 OIDC 连接包含
`issuer`、`client_id`、`redirect_uri` 和 `credential_configured`。其他类型或连接信息不完整时
`connection` 为 `null`。响应不包含凭据。身份源属于组织或不存在时返回 404。
版本覆盖记录的每次更新；状态改回原值后，旧版本仍不可使用。旧管理接口更新记录也会增加版本。

`POST /platform/identity-sources` 使用 `name`、`display_name`、`issuer`、`client_id`、
`client_secret` 和 `redirect_uri` 创建全局 OIDC 身份源。名称去除首尾空白并转为小写，
首字符为 ASCII 字母或数字，其余允许 `-_.`。显示名称去除首尾空白。地址、客户端标识和
凭据拒绝控制字符。`issuer` 须为不含凭据、查询和片段的 HTTPS 绝对地址。
回调地址须与安装公共地址加 `/v1/upstream/oidc/callback` 完全一致。HTTPS 可用，本地
HTTP 仅允许 `localhost`、`127.0.0.1` 或 `[::1]`。接口不访问上游服务。
创建结果返回 201 和强 `ETag`。新源默认停用，自动关联和自动供应关闭，用户类别为
`external_customer`，组织策略为 `none`。现有显式关联和登录流程仍执行各自的校验。

`PUT /platform/identity-sources/{source_id}` 接受 `display_name` 和可选 `client_secret`。
省略凭据时保留原值。仅 OIDC 源支持轮换凭据。名称、类型、issuer、客户端标识、回调及
身份绑定策略不能通过此接口修改。轮换时将旧格式的 OIDC 凭据转为加密格式，并在同一事务中
撤销该源的刷新会话、删除尚未消费的授权。仅修改显示名称时保留现有会话和授权。
成功返回 200、公开详情和新强 `ETag`。数据库拒绝修改已受管源的身份绑定字段或写入明文凭据。

创建和维护要求当前有效内部员工持有 `platform.identity_sources.read` 和
`platform.identity_sources.write`，并已启用本人 TOTP。请求须包含来源、防伪令牌和
`Idempotency-Key`。维护还须提供 `If-Match`。缺少一次性证明返回 428，验证后使用原正文、
版本和操作 ID 重试。证明与内容绑定。版本变化返回 412，名称重复返回 409。相同操作重放原结果。
请求、审计和回执不保存明文凭据。服务使用 `PROVIDER_CREDENTIAL_KEYRING_FILE` 配置的
密钥环加密凭据，并使用独立用途的 HMAC 绑定请求。缺少密钥环返回 503
`credential_keyring_required`。缺少安装公共地址返回 503 `public_url_required`。
密钥环轮换会使尚未完成的验证和旧操作重放失效。部署时须保留可解密旧凭据的密钥。
管理接口仅保存配置，不新增管理台登录方式。实际 OIDC 登录依赖外部应用的代理转发到
identity 服务的登录与回调路由，并要求上游登记相同回调地址。Console 代理未开放 `/v1/`
时，不能据此认定登录已可用。当前新源仅适用于 `external_customer` 类别的显式关联账号。

`PUT /platform/identity-sources/{source_id}/status` 要求当前有效内部员工同时持有
`platform.identity_sources.read` 和 `platform.identity_sources.write`。迁移登记写权限，
不自动授予角色；平台超级管理员沿用现有权限规则。正文只接受 `{"active":true}` 或
`{"active":false}`，不接受查询参数。请求须包含来源、防伪令牌、`If-Match` 和 `Idempotency-Key`。

此操作要求操作者已启用本人 TOTP。未启用或证明无效返回 403。未提供证明时返回 428
`step_up_required` 和验证请求 ID。完成验证后，使用原操作 ID、版本和正文提交一次性证明。
证明绑定当前会话、操作、目标、内容、版本和操作 ID。版本变化返回 412 `version_conflict`，
状态未变化返回 409 `invalid_transition`。这两种失败保存回执。操作 ID 用于其他请求返回 409
`idempotency_conflict`。查询回执时重新检查当前读写权限。

成功响应只包含目录五字段和新强 `ETag`。停用 `oidc_upstream` 时，在同一事务撤销该源关联的
刷新会话，删除该源尚未消费的授权，并保存原身份源安全审计。启用不会恢复旧会话。
状态、平台审计和回执一并提交；任何写入失败时全部回滚。配置和凭据不进入响应或操作回执。

平台审计动作包括 `identity_source.create`、`identity_source.replace`、
`identity_source.enable` 和 `identity_source.disable`，目标类型为
`identity_source`。工作台仅在当前人持有身份源读取权限时显示其本人操作。平台看板将这些动作归入
`identity_sources`，组织看板和工作台不显示这些动作。

## 平台证书管理

`GET /platform/certificates` 要求 `platform.private_ca.certificates.read`。模式和模块门禁与
平台身份源目录一致。全新安装向内置平台管理员授予读取权限。接口从 `issued_certificates`
读取归属平台信任域的证书元数据，排除组织范围的证书。接口只返回证书 ID、序列号、主体、信任域名称、
已保存的生命周期状态和 UTC 有效期。证书交付、签发、撤销与续期使用各自的既有接口和权限。

按创建时间及 ID 倒序分页。可选 `status` 为 `issued`、`revoked`、`expired` 或 `superseded`。
状态筛选使用库中已保存的状态，有效期单独显示。鉴权、分页总数与列表使用同一事务快照，查询语句限时 3 秒。

### 平台证书续期告警

`GET /platform/certificate-renewal-alerts` 使用平台证书目录的模式、模块和读取权限。
接口仅返回平台证书及平台信任域。默认查询已过期和未来 30 天内到期的证书。
`within_days` 允许 1–365；`severity` 可选 `expired` 或 `expiring`。分页使用 `page` 和
`page_size`。重复、未知或无效参数返回 400。

接口排除尚未生效、已撤销、已替换及存在撤销记录的证书。到期时间不晚于当前 UTC 时间的
证书归为 `expired`。接口按到期时间和证书 ID 升序分页，返回证书 ID、主体、信任域名称、
UTC 到期时间、告警分类及最新续期和恢复任务状态。没有对应任务时状态为空。恢复状态来自
最新续期任务关联的最新恢复任务。任务按创建时间和 ID 倒序选择。鉴权、计数和列表使用同一
事务快照，查询语句限时 3 秒。接口不返回任务 ID、错误码或证书材料。

### 平台证书撤销

`GET /platform/certificates/{certificate_id}` 需要 `platform.private_ca.certificates.read`。
接口返回目录的七个字段和强 `ETag`。组织证书和不存在的证书返回 404。
版本覆盖公开字段和记录更新时间。接口不读取证书正文或撤销原因。

`PUT /platform/certificates/{certificate_id}/revocation` 要求有效内部员工同时持有
`platform.private_ca.certificates.read` 和 `platform.private_ca.certificates.write`。
迁移登记写权限，不默认授予角色。正文只接受 `{"reason":"..."}`。去除两端空白后须为
1–2048 UTF-8 字节，且不得包含空字节。请求须包含来源、防伪令牌、`If-Match` 和 `Idempotency-Key`。

操作者须启用本人 TOTP。未启用或证明无效返回 403。需要验证时返回 428 `step_up_required`。
验证后使用原操作 ID、版本和正文提交一次性证明。证明绑定当前会话、目标、原因、版本和操作 ID。
仅 `issued` 状态可撤销。其他状态返回 409 `invalid_transition`，版本变化返回 412
`version_conflict`。相同请求重放原结果。操作 ID 用于其他请求返回 409 `idempotency_conflict`。
查询回执时重新检查读写权限。

成功返回七个公开字段和新强 `ETag`。撤销原因仅写入不可变的撤销记录，不进入日志、审计或回执。
撤销记录、证书状态、原身份与信任审计、平台审计和回执在同一事务提交，失败时全部回滚。
平台审计和回执记录实际操作人。Console 写入的原身份与信任审计事件
`private_ca.certificate.revoked` 使用全局系统范围，`audit_logs.actor` 和 `tenant_id` 为空。
该事件的 `detail` 保存 `certificate_id`、`revocation_id` 和 `operation_id`。
使用 `operation_id` 可查找记录实际操作人的平台审计。旧管理 API 的审计写入方式保持不变。
撤销记录供现有 CRL 流程读取。CRL 发布由独立流程处理。平台工作台按证书读取权限显示本人操作，
平台看板将 `certificate.revoke` 归入 `certificates`。组织工作台和看板不显示此动作。

### 平台证书续期恢复

`GET /platform/certificates/{certificate_id}/renewal-recovery` 和同路径的 `POST` 都要求
当前有效内部员工持有平台证书读写权限。组织证书和不存在的证书返回 404。
仅对状态为 `issued`、当前时间满足 `not_before <= UTC now < not_after` 且没有撤销记录的证书提供恢复。
状态为 `expired` 或已到期但仍保存为 `issued` 的证书，GET 和新 POST 均返回 409 `invalid_transition`。
到期证书仍可查询历史记录和续期告警。已成功操作的相同请求仍重放原回执。
最新续期任务须失败，原签发记录须与证书、签发者和目标订单匹配。已有等待、执行或成功的恢复时，
接口返回 409 `invalid_transition`。失败或取消后仍符合条件时可以重新提交。

GET 只返回 `certificate_id` 和强 `ETag`。版本覆盖证书记录、最新续期任务、原签发绑定和最新恢复记录。
POST 只接受空 JSON 对象。请求须包含来源、防伪令牌、`If-Match` 和 UUID 格式的
`Idempotency-Key`。操作者须启用本人 TOTP。需要验证时返回 428，证明无效时返回 403。
证明绑定当前会话、证书、版本和操作 ID。状态不允许恢复时返回 409，仍可恢复但版本变化时返回 412。
相同请求重放原回执。结果未知时通过既有操作回执接口查询。
拒绝恢复时保存失败审计和失败回执，不创建恢复任务，不消费证明。

成功返回 202，正文只包含 `certificate_id` 和 `status: queued`。任务入队、任务审计、平台审计、
证明消费和回执在同一事务提交。恢复执行器只查询原签发结果，不发起新签发。
平台工作台按证书读取权限显示本人操作。平台看板将 `certificate.renewal_recover` 归入
`certificates`。组织工作台和看板不显示此动作。

## 平台工作负载身份管理

`GET /platform/workload-identities` 要求 `platform.workload_identities.read`，全新安装只向内置平台管理员授予。
接口仅在 `standalone-admin` 或 `saas-platform` 模式且启用 `organization-management` 和 `resources` 模块时提供。
每次请求核验当前有效内部员工身份及平台权限。组织角色不授予此权限。
目录读取组织和租户 ID 均为空的 `machine_certificate_bindings`，关联稳定主体的类型。每条绑定单独显示，
同一主体的历史绑定仍保留。列表只返回绑定 ID、主体 ID、主体类型、信任域、工作负载路径、已保存状态及 UTC
有效期。接口不返回指纹、URI、组织信息、撤销原因或凭据。状态筛选接受 `active`、`revoked`、`disabled`。
按创建时间和 ID 降序分页。目录不核验主体是否可认证，也不根据有效期改写状态。未知、重复或无效参数返回
400。授权与读取使用同一事务，查询超时返回 503。工作区可以保存该页面标签，保存标签不会授予目录读取权限。

## 平台证书签发策略管理

`GET /platform/certificate-profiles` 要求既有 `platform.private_ca.profiles.read`，全新安装只向内置平台管理员授予。
模式、模块、鉴权、分页与平台信任域目录相同。仅返回平台范围的证书配置及其平台信任域：
`id`、`name`、`trust_domain_id`、`trust_domain`、`version`（十进制字符串）、`profile_type`、`status`。
状态只能为 draft、active、retired、revoked；按名称升序、数值版本降序及 ID 升序分页。不返回签名凭据，
列表不执行创建、激活或签发。列表不推断配置是否可签发，状态只代表数据库记录。

## 平台信任域管理

创建信任域和证书签发策略的接口、权限及冲突处理见[平台信任域与证书签发策略管理](03-platform-ca-creation.md)。

`GET /platform/trust-domains` 要求 `platform.private_ca.trust_domains.read`。模式和模块门禁与
平台证书目录一致。全新安装向内置平台管理员授予此权限，组织角色不会授予访问权限。撤权在下一次请求生效。

目录只读取 `trust_domains` 中组织 ID 与租户 ID 均为空的记录，条目只返回 `id`、`name` 和
`status`。按名称和 ID 升序分页。可选 `status` 为 `active`、`disabled` 或 `retired`，与分页使用同一范围。
查询只接受 `page`、`page_size`、`status`，未知、重复或无效参数返回 400。
鉴权、分页总数与列表使用同一事务快照，查询语句限时 3 秒，超时或读取失败返回 503。

### 平台信任域停用

`GET /platform/trust-domains/{trust_domain_id}` 需要信任域读取权限，返回目录的三个字段和强 `ETag`。
组织范围或不存在的记录返回 404。详情不接受查询参数。

`PUT /platform/trust-domains/{trust_domain_id}/status` 要求当前有效内部员工同时持有
`platform.private_ca.trust_domains.read` 和 `platform.private_ca.trust_domains.write`。
迁移登记写权限，不默认授予。正文仅接受 `{"status":"disabled"}`。请求须包含来源、防伪令牌、
`If-Match` 和 `Idempotency-Key`。操作者须启用本人 TOTP。未启用或证明无效返回 403，
需要验证返回 428 `step_up_required`。验证后使用原操作 ID、版本和正文提交一次性证明。

仅允许 `active` 变为 `disabled`。已停用或已退役返回 409 `invalid_transition`，版本变化返回 412
`version_conflict`。相同操作重放原结果，操作 ID 用于其他请求返回 409 `idempotency_conflict`。
查询回执时重新检查读写权限。原私有 CA 审计 `private_ca.trust_domain.disabled` 的 `detail`
保存信任域 ID。该系统事件的 `actor` 和 `tenant_id` 为空。平台审计保存实际操作者，系统事件
与平台审计使用相同的 ID，回执通过该 ID 关联平台审计。系统审计、平台审计、回执和状态在同一事务提交。
平台工作台按读取权限显示本人操作，平台看板将 `trust_domain.disable` 归入 `trust_domains`。

停用不撤销现有证书或工作负载绑定。新登记和续期执行检查信任域是否启用。续期候选列表仍可能列出
该域证书，执行时拒绝。CRL 快照和发布调度只处理启用的信任域。停用后现有证书仍须按各自的
有效期和撤销状态处理。需要撤销证书时应在停用前安排撤销及 CRL 发布。

### 平台证书签发策略激活

`GET /platform/certificate-profiles/{profile_id}` 需要
`platform.private_ca.profiles.read`。详情返回目录的七个字段、
`activation_available` 和强 `ETag`。该字段仅表示策略为草稿且父信任域启用，不表示用户拥有写权限。
`version` 使用十进制字符串保留 BIGINT 精度。组织策略或不存在的记录返回 404。

`PUT /platform/certificate-profiles/{profile_id}/status` 仅接受 `{"status":"active"}`。
操作者须同时持有 `platform.private_ca.profiles.read` 和 `platform.private_ca.profiles.write`，
并启用本人 TOTP。迁移登记写权限，不默认授予。请求须包含来源、防伪令牌、`If-Match` 和
`Idempotency-Key`。需要验证时返回 428，未启用 TOTP 或证明无效返回 403。
验证后以原操作 ID、正文和版本提交一次性证明。

后端锁定策略及父域，重新检查范围、状态与版本。强 ETag 包含父域状态和版本信息。
策略或父域变化返回 412。刷新后，非草稿策略或未启用的父域返回 409 `invalid_transition`。
重放相同操作返回原结果。查询回执时重新检查读写权限。
原私有 CA 审计 `private_ca.profile.activated` 的 `detail` 为策略 ID。该系统事件的 `actor` 和
`tenant_id` 为空。平台审计保存实际操作者，系统事件与平台审计使用相同的 ID，回执通过该 ID
关联平台审计。系统审计、平台审计、回执和状态在同一事务提交。
工作台按读取权限显示本人操作。平台看板将 `certificate_profile.activate` 归入 `certificate_profiles`。
激活不签发证书，也不修改其他版本。

### 平台工作负载身份绑定创建与查询

`POST /platform/workload-identities` 接受 `certificate_pem` 和 `principal`。
主体必须明确选择 `{"type":"existing","principal_id":"…"}` 或
`{"type":"new_device","display_name":"…"}`。新设备 ID 由服务端生成。
新设备与绑定在同一事务创建，不生成密钥或额外权限。已有主体必须是启用中的平台设备或服务。

证书须为单张当前有效的公共叶证书，最多 32768 个 UTF-8 字节。
后端拒绝私钥、证书链、CA 证书、无效证书和不符合严格 SPIFFE URI SAN 约定的证书。
后端从证书计算 SHA-256，读取有效期、信任域和路径。信任域必须与启用中的平台信任域匹配。
管理员建立绑定。实际 mTLS 认证独立核验证书链的可信性和主体状态。
PEM 和私钥不进入持久化记录、日志、审计、回执或响应。

创建和候选查询均要求 `platform.workload_identities.read`、
`platform.workload_identities.write` 和 `platform.private_ca.trust_domains.read`。
创建须提供来源、防伪令牌和 `Idempotency-Key`，并完成本人 TOTP 验证。
成功返回 201、详情和强 `ETag`。重复绑定返回 409，错误码为
`workload_identity_conflict`。信任域停用返回 409，错误码为 `trust_domain_inactive`。
组织主体和不存在的主体返回 404。相同操作和内容重放原回执。
创建回执仍需上述三项权限，状态变更回执沿用原读写权限。
业务审计、系统审计和回执与绑定在同一事务提交。

`GET /platform/workload-identity-candidates` 返回活动平台主体的
`principal_id`、`principal_type` 和 `display_name`。支持 `page`、`page_size`、`q`。
空候选列表允许选择新建设备。接口不返回组织主体、凭据或密钥。

目录 `GET /platform/workload-identities` 支持 `page`、`page_size`、`status` 和 `q`。
`q` 按绑定 ID、主体 ID、主体名称、信任域和路径进行不区分大小写的字面子串查询。
筛选条件取交集。未知、重复或无效参数返回 400。

### 平台工作负载身份绑定停用与撤销

`GET /platform/workload-identities/{binding_id}` 需要 `platform.workload_identities.read`。
详情返回目录的八个字段和强 `ETag`。组织绑定或不存在的记录返回 404。
同一主体的各个绑定使用独立 ID。响应不包含证书指纹、URI SAN 或原因。

`PUT /platform/workload-identities/{binding_id}/status` 要求同时持有读取和写入权限，
写权限为 `platform.workload_identities.write`。迁移登记写权限，不默认授予。
正文仅接受 `status` 和可选 `reason`。状态只能为 `disabled` 或 `revoked`。
原因若提供，须为字符串，去除首尾空白后非空，最多 2048 个 UTF-8 字节，且不能包含 NUL。
显式 null、重复字段和未知字段均返回 400。

操作者须启用本人 TOTP。请求须包含来源、防伪令牌、`If-Match` 和 `Idempotency-Key`。
需要验证时返回 428，未启用 TOTP 或证明无效返回 403。仅启用中的绑定可以停用或撤销。
版本变化返回 412，终态再次变化返回 409。相同操作重放原结果，查询回执时重新检查读写权限。

原因仅保存到绑定记录，不进入日志、审计、回执或响应。原数据库触发器在状态变化的事务内
写入一条撤销通知记录。平台审计、回执和状态在同一事务提交。后台发布器异步发送通知。
其他绑定不变。工作台显示本人操作，看板将 `workload_identity.disable` 和
`workload_identity.revoke` 归入 `workload_identities`。

## 平台账号查询

| 请求 | 权限和范围 |
| --- | --- |
| `GET /platform/accounts` | 需要 `platform.accounts.read`，跨组织查询所有 `users` 账号。 |
| `GET /platform/accounts/{user_id}` | 使用相同权限读取指定账号。账号不存在返回 404。 |

两个接口只在 `standalone-admin` 或 `saas-platform` 模式，且启用 `organization-management` 和 `resources` 模块时提供。后端每次请求检查当前有效的内部员工身份和平台权限。仅内置平台管理员角色授予此权限，沿用平台角色继承和通配规则。组织角色不会授予平台权限。

响应只包含 `id`、`name`、`user_class` 和 `status`。前两个字段分别来自 `users.id` 和 `users.username`。查询和筛选支持 `internal_employee`、`external_customer` 和 `individual`。个人账号类型只用于读取和筛选，不开放个人注册、托管写入或授予平台权限。状态 `active` 和 `disabled` 只反映 `users.active`，不能用于判断登录是否可用。账号查询独立于组织成员和主体状态。

列表返回 `items` 和 `pagination`，按 `username`、`id` 稳定排序。分页规则与其他列表相同。可选 `q` 先拒绝控制字符，再去除两端空白，结果须为 1–128 个字符。查询按用户名不区分大小写的字面子串或用户 ID 精确匹配。可选 `status`、`user_class` 使用上述枚举，与 `q` 取交集。详情不接受查询参数。未知、重复或无效参数返回 400。

后端在同一事务内检查有效会话、当前权限并读取数据。读取语句超时为 3 秒，超时或数据库读取失败返回 503。撤权在下一次请求生效。连接获取和授权检查不包含在读取语句超时内。

### 平台账号状态

`GET /platform/accounts/{user_id}` 返回强 `ETag`。该版本覆盖账号字段和浏览器认证版本。账号状态变更后，即使恢复原状态，旧版本也不能继续使用。

`PUT /platform/accounts/{user_id}/status` 需要当前有效内部员工同时持有
`platform.accounts.read` 和 `platform.accounts.write`。新写权限仅默认授予内置平台管理员。
组织权限和选中组织不能授予该权限。请求不接受查询参数，正文仅包含
`{"status":"active"}` 或 `{"status":"disabled"}`。

请求须携带来源、防伪令牌、`If-Match` 和 `Idempotency-Key`。需要二次验证时，按
`step_up_required` 完成验证，再用原操作 ID、版本和正文提交证明。成功返回四个账号字段和新强
`ETag`。相同请求重放原结果。结果未知时按原操作 ID 查询回执，查询时仍须持有平台账号读写权限。

自停用返回 409 `self_disable_forbidden`。相同状态返回 409 `invalid_transition`。
停用会使最后一名有效平台管理员或所属组织最后一名可登录管理员失去访问时，分别返回
409 `last_platform_admin` 或 `last_admin`。版本变化返回 412 `version_conflict`，调用方须重新读取并确认。
操作 ID 用于不同请求返回 409 `idempotency_conflict`。

停用在同一事务撤销现有会话和验证请求，重新启用后旧会话仍然失效。状态变更、平台审计和回执一并提交。
审计动作是 `account.enable` 或 `account.disable`，目标类型为 `account`，目标 ID 为用户 ID。
平台工作台仅在当前人持有 `platform.accounts.read` 时显示其本人账号操作。
平台审计看板将这些动作归入 `accounts`，组织看板和工作台不返回平台账号动作。

## 审计列表筛选

平台与组织审计列表均可按 `action` 和 `result` 精确筛选。动作代码由点分隔，
每段以小写字母开头，后续可包含小写字母、数字和下划线，总长度最多 80 个字符。
有效但没有匹配事件的代码返回空页。结果可以是 `success`、`denied` 或 `failed`。
筛选条件取交集，分页总数只统计当前权限可见的匹配事件，按发生时间和事件 ID 倒序。
每条审计列表查询语句限时 3 秒，超时返回 503。权限检查和获取连接不包含在该语句超时中。

## 组织应用 OIDC 客户端

应用最多绑定一个 OIDC 客户端。客户端属于应用所在组织。客户端标识和类型在创建后不可修改。
读取需要 `organization.applications.read` 和 `organization.oidc_clients.read`。写入还需要
`organization.oidc_clients.write`。后端在每次写入和操作回执查询时重新检查这些权限。

| 请求 | 处理与结果 |
| --- | --- |
| `GET /organizations/{organization_id}/applications/{application_id}/oidc-client` | 返回客户端配置和强 `ETag`。未绑定时返回 `client: null` 和应用当前版本。 |
| `POST /organizations/{organization_id}/applications/{application_id}/oidc-client` | 提交 `client_id`、`client_type`、`redirect_uris` 和 `scopes`。成功返回 201。 |
| `PUT /organizations/{organization_id}/applications/{application_id}/oidc-client` | 完整替换 `redirect_uris`、`scopes` 和 `active`。成功返回 200。 |
| `POST /organizations/{organization_id}/applications/{application_id}/oidc-client/rotate-secret` | 使用空 JSON 对象轮换启用的机密客户端凭据。成功返回 200。 |

客户端类型为 `public` 或 `confidential`。回调地址须精确匹配。仅接受 HTTPS 或 HTTP 回环
IP 地址，不接受凭据、片段、查询参数、重复地址或无效主机和端口。最多配置 10 个地址。
权限范围须包含 `openid`，可选 `profile` 和 `email`。授权码流程始终使用 S256 PKCE。

写入须携带读取结果的强 `If-Match`、`Idempotency-Key`、允许的来源和防伪令牌。
版本变化返回 412，客户端状态不允许操作或标识重复返回 409。已登记 TOTP 的用户须按现有流程完成
二次验证。证明绑定组织、应用、操作、正文、版本和操作 ID。后端在同一事务中保存配置、审计和回执。
停用应用后，授权和授权码兑换接口拒绝该应用的请求。未消费的授权码会失效。
已签发的 Token 和 UserInfo 请求仍按现有有效期与校验规则处理。

机密客户端创建或轮换的首次成功响应包含 `client_secret`。响应禁止缓存。数据库仅保存凭据哈希。
普通读取、审计、操作回执和重放响应均不返回凭据。重复提交须使用原操作 ID、正文和版本。
如果响应丢失，先查询原操作回执。确认操作完成后，由管理员明确发起新的轮换。轮换会使旧凭据失效。
公开客户端不生成凭据，使用 PKCE 完成授权码流程。

## 组织应用目录与管理

`GET /organizations/{organization_id}/applications` 仅在启用 `organization-management` 和
`resources` 的模式下提供。目前对应 `standalone-admin` 和 `saas-platform`。
接口使用产品浏览器会话，并检查当前选中组织的 `organization.applications.read` 权限。
迁移仅向内置组织管理员授予此权限。普通成员不自动获得权限。组织不匹配或模式关闭时返回
404，缺少权限时返回 403。权限撤销后，下次请求重新检查。

查询只接受 `page`、`page_size`、`q` 和 `status`。页码默认 1，页大小默认 20，最大 100。
`q` 去首尾空白后须为 1 至 100 个字符，不允许控制字符。名称和 slug 使用不区分大小写的
字面子串匹配。状态只接受 `active`、`disabled` 和 `archived`。重复、未知或无效参数返回 400。
列表按名称和 ID 升序排列，返回 `items` 和 `pagination`。每项只包含 `id`、`name`、
`slug`、`kind` 和 `status`。类型只包含 `web`、`api` 和 `worker`。

后端在同一事务中核验会话和当前权限，并设置组织租户范围。列表与总数使用相同的组织和筛选条件。
每条读取语句限时 3 秒，超时或数据库读取失败返回 503。接口不写入应用数据。

### 组织应用生命周期

| 请求 | 权限和结果 |
| --- | --- |
| `POST /organizations/{organization_id}/applications` | 需要 `organization.applications.read` 和 `organization.applications.write`。创建启用状态的应用，返回 201。 |
| `GET /organizations/{organization_id}/applications/{application_id}` | 需要上述读写权限。返回管理详情和强 `ETag`。 |
| `PUT /organizations/{organization_id}/applications/{application_id}` | 需要上述读写权限。完整替换名称、类型和可选字段，返回 200 和强 `ETag`。 |
| `PUT /organizations/{organization_id}/applications/{application_id}/status` | 需要上述读写权限。启用或停用应用，返回 200 和强 `ETag`。 |
| `GET /operations/{operation_id}` | 查询原操作回执。重新检查当前主体、组织和上述读写权限。 |

创建请求必须提供 `slug`、`name` 和 `kind`。可提供 `description`、`contact_email` 和
`api_base_url`。标识名称在组织内唯一，创建后不可修改。标识名称只允许小写英文字母、
数字和中间的连字符。名称、描述、邮箱和地址去首尾空白后分别限 120、2000、254 和
2048 个 UTF-8 字节。标识名称最多 64 个字节。类型只允许 `web`、`api` 和 `worker`。
地址必须使用 HTTPS 且有主机名，不允许用户名、密码、查询或片段。历史不安全地址在管理详情中返回 null。

更新请求必须提供 `name`、`kind` 和三个可选字段。用 null 清空可选字段，包括历史不安全地址。状态请求只接受
`{"status":"active"}` 或 `{"status":"disabled"}`。停用应用可以编辑。归档应用不允许编辑或启停。
列表继续返回上述只读目录字段。管理详情返回 `id`、`slug`、`name`、`kind`、`description`、
`contact_email`、`api_base_url` 和 `status`。

写请求须携带浏览器来源、防伪令牌和 `Idempotency-Key`。更新和启停还须携带详情返回的单个
强 `If-Match`。缺少版本返回 428，版本过期返回 412。启用 TOTP 且需要二次验证时返回 428，
验证后使用绑定原请求的证明重试。相同操作 ID 和相同输入返回原结果。相同 ID 用于不同输入返回
409。组织不匹配或应用不属于当前组织时返回 404，缺少权限返回 403。应用变更、审计和回执在同一
事务中提交。审计或回执写入失败时事务回滚。结果未知时先查询原操作 ID。

启停修改同一条 `applications` 记录。机器证书申请和相关策略会检查应用是否启用。
停用后，OIDC 授权和授权码兑换拒绝该应用的请求，未消费授权码失效。已签发的 Token、
UserInfo 请求和证书仍按各自现有有效期与校验规则处理。此接口不修改 OIDC 客户端配置。

## 平台权限与字典

`GET /session`、登录成功和组织切换响应都包含 `platform_permissions`。该数组只列出当前用户的平台权限。`permissions` 只列出当前选中组织的权限。用户没有选中组织时，组织权限为空。平台独立身份可以没有组织。组织管理员角色不会授予平台权限。

平台字典和平台审计仅在 `standalone-admin` 或 `saas-platform` 模式且启用 `organization-management` 和 `resources` 模块时提供。内置角色 `keylo-console-platform-admin` 仅适用于内部员工身份。角色存在不表示用户已获得该角色。后端每次请求检查当前平台权限。

| 请求 | 权限和结果 |
| --- | --- |
| `GET /platform/audit-events` | 需要 `platform.audit.read`。只返回平台事件，分页和筛选与组织审计相同。平台事件不含 `organization_id`。 |
| `GET /platform/dictionaries` 和 `GET /platform/dictionaries/{code}` | 需要 `platform.dictionaries.read`。列表可按 code 或名称搜索，并按启用和公开状态筛选；筛选条件取交集，分页总数只统计匹配项。按 `code` 稳定排序。详情返回完整管理数据和强 `ETag`。 |
| `POST /platform/dictionaries` 和 `PUT /platform/dictionaries/{code}` | 需要 `platform.dictionaries.write`。创建返回 201，替换返回 200。两者返回完整管理详情和强 `ETag`。 |
| `DELETE /platform/dictionaries/{code}` | 需要 `platform.dictionaries.delete`。删除已停用的平台字典。 |
| `GET /organizations/{organization_id}/dictionaries` 和 `GET /organizations/{organization_id}/dictionaries/{code}` | 需要 `organization.dictionaries.read`。组织必须是会话当前选中的有效组织。列表和详情格式与平台相同。 |
| `POST /organizations/{organization_id}/dictionaries` 和 `PUT /organizations/{organization_id}/dictionaries/{code}` | 需要 `organization.dictionaries.write`。只修改当前组织的数据。成功响应与平台写入相同。 |
| `DELETE /organizations/{organization_id}/dictionaries/{code}` | 需要 `organization.dictionaries.delete`。删除已停用的当前组织字典。 |
| `GET /public/dictionaries/{code}` | 匿名读取已启用且公开的平台字典。只返回已启用且公开的项。 |
| `GET /organizations/{organization_id}/published-dictionaries/{code}` | 只允许当前选中组织的有效成员读取已启用且公开的字典和项。不要求字典管理权限。 |

管理数据包含 `code`、`name`、`enabled`、`is_public` 和有序 `items`。每项仅包含 `value`、`label`、`enabled` 和 `is_public`。公开响应仅包含 `code`、`name` 和 `items`，每项仅包含 `value` 和 `label`。公开响应保留原项顺序。字典不存在或不可见时返回 404。

平台和组织字典列表接受可选 `q`、`enabled` 和 `is_public`。`q` 去首尾空白后按字典 code 或名称进行不区分大小写的字面子串搜索，长度为 1 至 80 个字符，不允许控制字符。状态参数接受原生布尔值。筛选条件取交集；分页总数和结果使用相同条件。列表按 code 稳定排序。重复、未知或无效参数返回 400。

创建和替换提交完整管理数据，原请求体最多 16 KiB。后端拒绝未知字段。`code` 匹配 `^[a-z][a-z0-9_]{0,47}$`，创建后不可修改。替换时正文 `code` 必须与路径一致。`name` 和 `label` 为 1 至 80 个字符，`value` 为 1 至 64 个字符。三者不得为空，不得含首尾空白或控制字符。最多 100 项，同一字典内的 `value` 必须唯一。

写入须携带 `Origin`、`X-CSRF-Token` 和 `Idempotency-Key`。替换还须通过 `If-Match` 提交原强 `ETag`。创建动作是 `dictionary.create`，替换动作是 `dictionary.replace`。需要二次验证时返回 428。证明绑定当前主体、范围、目标、正文、版本和操作 ID。相同操作 ID、正文和版本重放原结果。操作 ID 用于不同内容时返回 409 `idempotency_conflict`。重复编码返回 409 `duplicate_code`。版本变化返回 412 `version_conflict`，须重新读取并由用户确认。

后端在同一事务内保存字典、操作回执和对应范围的审计。平台和组织审计分别授权。结果未知时使用原操作 ID 查询 `GET /operations/{operation_id}`。查询时后端重新检查当前权限。回执过期或结果仍不明确时，先核查字典和对应审计，不自动生成新操作 ID。

删除不接受正文。请求须携带原 `If-Match`、操作 ID、来源和防伪令牌，并按要求完成二次验证。未提供版本返回 428 `version_required`。版本不匹配返回 412 `version_conflict`。启用中的字典返回 409 `dictionary_enabled`。组织字典仍有排队或处理中的导入、导出任务时返回 409 `dictionary_in_use`。终态任务及其结果保留。

成功返回 `code` 和 `deleted: true`。后端增加字典版本，保存删除时间，并在同一事务保存 `dictionary.delete` 审计和回执。相同操作 ID 和版本重放原结果。删除后管理和公开读取返回 404，列表和计数不包含该字典。数据库保留原定义和项，编码继续占用。重新创建相同编码返回 409 `duplicate_code`。恢复须通过单独授权的数据库处理，并核查审计和版本；产品接口不提供恢复操作。

迁移增加删除时间、停用状态检查、权限和活动任务查询索引。内置平台和组织管理员获得对应删除权限。回退后端版本前须先停止旧版本不支持的删除流程，并处理已有删除记录。旧版本会读取这些记录，不能直接连接含删除记录的数据库。保留迁移、审计和回执，并协调 Console 版本。

## 平台与组织参数

参数仅包括下表中的三个工作台配置。平台保存默认值，并决定组织是否可以覆盖。初始状态均允许组织覆盖。部署密钥和原始安全配置不通过这些接口读取。

| key | 类型和初始值 | 输入限制 |
| --- | --- | --- |
| `workbench.welcome_message` | string，空串 | 0 至 120 个 Unicode 字符。禁止首尾空白和控制字符。空串由界面本地化。 |
| `workbench.announcement_limit` | integer，5 | JSON 整数，范围为 1 至 10。 |
| `workbench.show_activity` | boolean，true | 仅接受 JSON 布尔值。 |

| 请求 | 权限和结果 |
| --- | --- |
| `GET /platform/parameters` 和 `GET /platform/parameters/{key}` | 需要 `platform.parameters.read`。平台的 `value` 等于 `default_value`，`overridden` 为 false。 |
| `PUT /platform/parameters/{key}` | 需要 `platform.parameters.write`。正文包含 `value` 和 `overridable`。 |
| `GET /organizations/{organization_id}/parameters` 和 `GET /organizations/{organization_id}/parameters/{key}` | 需要 `organization.parameters.read`。只返回当前选中组织的数据。 |
| `PUT /organizations/{organization_id}/parameters/{key}` | 需要 `organization.parameters.write`。正文必须包含 `value`。使用 null 清除本组织覆盖并恢复继承。 |

列表按 key 稳定排序，使用 `page` 和 `page_size`。列表项和详情均包含 `key`、`value_type`、`value`、`default_value`、`overridable` 和 `overridden`。值使用对应的原生 JSON 类型。组织的 `default_value` 始终反映当前平台默认值。仅当平台允许覆盖且组织有有效覆盖值时，`overridden` 为 true。

平台禁用组织覆盖时，后端保留组织原值，但不使用该值。重新允许覆盖后，原值恢复生效。禁用期间，组织写入或清除均返回 409 `override_disabled`。未知 key 返回 404。类型、范围或字段无效返回 400。权限不足返回 403。跨组织访问返回 404。

详情和成功写入返回强 `ETag`，覆盖范围、key、平台版本和适用的组织版本。写入使用 `If-Match`、`Idempotency-Key`、来源和防伪令牌。需要二次验证时使用原请求和证明重试。旧版本返回 412，须重新读取并由用户确认。相同操作 ID 和内容及版本重放原结果。结果未知时查询原操作回执。

审计记录的目标类型为 `parameter`，目标标识为 key。平台和组织更新使用 `parameter.replace`。仅组织清除使用 `parameter.reset`。审计不保存参数值。

## 平台与组织公告

公告接口要求启用 `resources` 和 `organization-management`。平台和组织分别检查权限。管理读取需要对应范围的 `announcements.read`。创建和修改草稿还需要 `announcements.write`。状态变化还需要 `announcements.publish`。权限分别使用 `platform.` 或 `organization.` 前缀。组织请求须与会话当前组织一致。

| 请求 | 结果 |
| --- | --- |
| `GET /platform/announcements` 和 `POST /platform/announcements` | 查询管理列表或创建草稿。创建成功返回 201。 |
| `GET /platform/announcements/{announcement_id}` 和 `PUT /platform/announcements/{announcement_id}` | 读取详情或替换草稿。成功返回 200。 |
| `PUT /platform/announcements/{announcement_id}/status` | 提交目标 `status`。成功返回 200。 |
| 组织管理请求 | 将上述路径的 `/platform` 换成 `/organizations/{organization_id}`。 |
| `GET /published-announcements` | 返回当前登录人可见的平台公告。 |
| `GET /organizations/{organization_id}/published-announcements` | 仅允许当前选中组织的有效成员访问。合并该组织和平台对该成员可见的公告。 |

创建和替换须提交 `title`、`body`、`audience`、`starts_at` 和 `ends_at`。标题为 1 至 120 个 Unicode 字符。正文为 1 至 3000 个 Unicode 字符，使用纯文本。标题和正文均不得包含首尾空白或控制字符。正文内部允许 LF 换行。

时间使用 UTC RFC 3339，使用 `Z` 或 `+00:00`，小数秒最多 6 位。开始时间为 null 时立即开始。截止时间为 null 时不设截止时间。两者都有值时，截止必须晚于开始。

`all` 表示平台全部已登录用户或当前组织的有效成员。`managers` 仅表示持有对应范围公告发布权限的用户。读者只看到已发布、已到开始时间且尚未到截止时间的公告。读者响应仅含 `id`、`scope`、`title`、`body`、`published_at`、`starts_at` 和 `ends_at`。

管理列表按更新时间倒序和 ID 稳定排序。读者列表按发布时间倒序和 ID 稳定排序。列表使用 `page` 和 `page_size`，返回 `items` 和 `pagination`。管理详情额外包含受众、状态和更新时间。

草稿可发布或归档。已发布公告可撤回。撤回后可转为草稿或归档。归档后不能再变更。只有草稿可修改内容。撤回保留最近发布时间，转回草稿时清空该时间。已过期公告不能发布。

管理详情和成功写入返回强 `ETag`。更新内容和状态时须提交 `If-Match`。所有写入须携带操作 ID、来源和防伪令牌，并按要求完成二次验证。状态变化无效返回 409 `invalid_transition`。过期发布返回 409 `announcement_expired`。版本变化返回 412，须重新读取并由用户确认。结果未知时按原操作 ID 查询回执。

审计目标类型为 `announcement`，目标标识为公告 ID。动作包括 `announcement.create`、`announcement.replace`、`announcement.publish`、`announcement.withdraw`、`announcement.reopen` 和 `announcement.archive`。审计不保存标题或正文。

## 工作台

`GET /workbench` 返回登录人平台工作台。用户无需组织或平台管理权限。`GET /organizations/{organization_id}/workbench` 返回当前选中组织的工作台。用户须是该组织的有效成员。路径组织不符或不可见时返回 404。两种接口均要求启用 `resources` 和 `organization-management`。

请求须通过会话、来源和限流检查。两个接口均不接受查询参数。未知或重复参数返回 400。后端在一次 REPEATABLE READ 事务内读取当前授权、参数、可见公告、计数和本人活动。任一依赖不可用时，整个请求返回 503。后端不使用上次结果或其它组织的数据补齐响应。

响应包含 `scope`、`welcome_message`、`announcement_limit`、`show_activity`、`counts`、`announcements` 和 `recent_activity`。组织响应还必须包含 `organization_id`。平台响应不得包含该字段。三个工作台参数按当前生效规则返回。欢迎消息为空时由界面本地化。公告列表按数量上限截取当前用户可见的已发布公告。

`counts` 仅返回当前范围内有读取权限的计数。没有权限的字段省略，全部省略时返回空对象。所有计数均为非负整数。

| 字段 | 读取权限和计数范围 |
| --- | --- |
| `members` | 仅组织提供。需要 `organization.members.read`，统计有效成员。 |
| `dictionaries` | 需要对应范围的 `dictionaries.read`，统计管理字典，包含已禁用字典。 |
| `parameters` | 需要对应范围的 `parameters.read`，统计参数目录。 |
| `announcements` | 需要对应范围的 `announcements.read`，统计管理公告，包含草稿和归档。 |

`show_activity` 为 false 时，`recent_activity` 返回空数组。为 true 时，后端返回本人在当前范围内最近最多 5 条管理活动。活动按发生时间倒序和 ID 倒序排列。字典、参数和公告活动分别检查对应资源的读取权限。成员角色变动须有 `organization.members.roles.read`。邀请创建须有 `organization.invitations.create`。邀请接受、安装、他人事件和不可见资源不返回。

活动仅包含 `id`、`action`、`result`、`target_type`、`target_id`、`occurred_at` 和 `operation_id`。结果为 `success` 或 `failed`。时间使用公告接口规定的 UTC 格式。响应不包含请求 ID、角色明细或业务正文。

## 邀请新成员

首个组织包含组织管理员角色和可授予的普通成员角色。管理员使用 `POST /organizations/{organization_id}/invitations` 提交收件人邮箱。请求携带单个允许的 `Origin`、防伪令牌和长度为 16 至 64 的 `Idempotency-Key`。后端去除邮箱首尾空白，将 ASCII 字母转为小写，再检查邮箱格式。邮箱仅接受 ASCII，最多 254 字节。本地部分最多 64 字节，域名至少包含两段。后端核验 `organization.invitations.create`，创建有效期为 24 小时的一次性凭证，并通过部署配置的邮件服务交付。响应包含邀请标识、规范邮箱、到期时间和 `sent` 或 `failed` 交付状态。交付失败时凭证不可用。

启用 TOTP 的账号须先完成 428 响应指定的二次验证。证明绑定当前主体、组织、规范邮箱和操作 ID。重试时使用原操作 ID 和内容。相同内容不重复发送邮件。内容变化返回 409，回执过期返回 410。同组织再次邀请相同规范邮箱时，后端撤销旧邀请。超时后按原操作 ID 查询回执。完成回执包含资源、审计标识和交付状态，不包含邮箱或凭证。

交付失败时显示 `failed`。管理员确认收件人后可发起新邀请，后端使同组织同收件人的旧凭证失效。请求超时时先按原操作 ID 查询。凭证不得出现在查询结果、日志或普通响应中。

使用 `GET /organizations/{organization_id}/invitations` 查询本人发出的邀请。接口要求 `organization.invitations.create`，并限制为当前会话用户和当前选中组织。跨组织或组织未选中返回 404，缺少权限返回 403。响应的 `items` 仅包含 `id`、`recipient`、`status`、`created_at` 和 `expires_at`，分页信息位于 `pagination`。列表按创建时间、ID 降序排列。

`status` 可选值为 `pending`（待发送）、`sent`（已发送）、`accepted`（已接受）、`invalidated`（已失效）、`expired`（已过期）和 `failed`（发送失败）。后端依次检查接受、撤销、发送失败和到期时间，再使用交付状态。已接受和发送失败的历史记录保留原结果。可使用 `q` 按邮箱进行不区分大小写的字面子串搜索，最多 254 个 UTF-8 字节，不得包含控制字符。分页参数为 `page` 和 `page_size`，默认 1 和 20，最大 1000000 和 100。重复、未知或非法参数返回 400。筛选后的总数用于分页。请求日志省略查询字符串和响应正文。

受邀人在匿名浏览器会话中取得防伪令牌，使用 `POST /invitations/accept` 提交凭证、新用户名和密码。请求须携带单个允许的 `Origin`。来源或防伪检查失败时返回 403 `permission_denied`。用户名和密码使用安装时的校验规则。凭证绑定收件人。后端确认交付成功后，为新用户创建账号和主体，将邮箱标记为已验证，并建立普通成员关系。后端只分配普通成员角色，不授予平台权限。已有用户名或邮箱返回 409 `account_exists`，不合并账号。凭证无效、已使用、过期、未交付或已撤销时统一返回 403 `invitation_unavailable`。成功后受邀人自行登录。后端记录邀请创建成功或失败、接受成功的审计事件，不记录邮箱、密码或凭证。匿名请求不能查询操作回执。

## 成员角色变更

组织接口仅在启用 `organization-management` 的模式提供。管理台通过同源 `/api/v1` 读取或提交数据，并读取响应中的 `ETag`。组织路径必须与会话当前选中的组织一致。未选中、跨组织或成员不可见时返回 404。会话无效时返回 401。缺少操作权限时返回 403。每次请求重新检查成员关系和当前权限。

成员列表需要 `organization.members.read`。响应的 `id` 为本组织成员的 `principal_id`，`user_id` 为用户标识，`name` 为用户名。有效成员显示 `active`，暂停或待处理成员显示 `disabled`。已移除成员不返回。成员详情使用 `GET /organizations/{organization_id}/members/{member_id}`，需要同一 `organization.members.read` 权限，路径使用 principal_id。响应严格复用列表的四个字段，不包含角色分配、安全因子、密码或全局账号数据；未知查询参数返回 400，已移除或其他组织的成员返回 404。

角色列表需要 `organization.roles.read`。列表包括内置角色、明确归属当前组织的自定义角色，以及当前组织已分配的历史共享角色。自定义角色在分配前即可读取。其 `name` 使用组织显示名，`owner_organization_id` 返回所属组织标识。内置和历史共享角色省略该字段。后端不会根据成员绑定推断历史角色的归属。组织不能读取或分配其他组织的自定义角色。

`permissions` 按名称列出角色包含的当前产品可执行组织权限。其它权限不显示，含其它权限的角色不可委派。内置组织管理员和普通成员角色沿用现有管理规则。可委派的自定义角色须为非系统用户角色，包含至少一项已知组织权限，且不得包含 `organization.members.roles.write`、`organization.roles.create` 或 `organization.roles.write`。会话不会从自定义角色获得这些权限。主体须具有角色分配写权限并拥有角色的全部权限，才能授予或撤销角色。历史共享角色保持只读。创建自定义角色后，使用成员角色接口分配。

成员角色读取需要 `organization.members.roles.read`。没有角色查看权限时不返回角色标识。`has_protected_roles` 表示存在受保护分配，`protected_roles` 仅列出可见的受保护角色。强 `ETag` 使用带双引号的小写 SHA-256 十六进制值，覆盖组织、成员和完整角色分配状态。成员和角色列表的筛选条件见上文。重复或未知参数返回 400。页码范围为 1 至 1000000，每页范围为 1 至 100。空列表的 `total_pages` 为 0。

`GET /organizations/{organization_id}/roles/{role_id}` 使用
`organization.roles.read` 读取角色详情。响应与角色列表中的单个角色一致，保留可见的只读角色。
接口不接受查询参数。未知权限不返回。不可见、其他组织、平台或机器角色返回 404。

`GET /organizations/{organization_id}/roles/{role_id}/members` 要求同时持有
`organization.roles.read`、`organization.members.read` 和 `organization.members.roles.read`。
接口只返回当前组织直接绑定此角色的用户成员，字段和排序与成员列表一致。已移除成员不返回，
暂停或待处理成员显示 `disabled`。可见角色没有关联成员时返回空页。列表支持
`page`、`page_size`、`q` 和 `status`，重复或未知参数返回 400。两个接口都检查当前会话、选中组织和角色可见范围。
缺少权限返回 403，会话失效返回 401，组织不匹配返回 404，路径含控制字符返回 400。
修改成员角色仍使用成员角色接口，并按当前权限重新核验。

### 创建组织自定义角色

以下两个接口同时要求 `organization.roles.create` 和 `organization.roles.read`。
新权限默认仅授予内置组织管理员。组织自定义角色不能授予或获得角色创建、角色写入和成员角色写权限。

`GET /organizations/{organization_id}/role-permissions` 返回当前组织主体持有的可委派权限。
响应为 `{"permissions":["organization.members.read"]}`，权限按名称排序。接口不接受查询参数。

`POST /organizations/{organization_id}/roles` 创建当前组织的自定义角色。请求示例为
`{"name":"成员查看员","permissions":["organization.members.read"]}`。名称去首尾空白后须为
1 至 80 个字符。控制字符和内置角色的保留名称不允许使用。角色名称在组织内忽略大小写后唯一。
权限集合须非空且无重复。未知、平台和保留权限返回 400。主体未持有请求的可委派权限时返回 403。
成功返回 201 和完整角色信息，包含 `owner_organization_id`。创建不会自动绑定成员。

写入要求浏览器来源、防伪令牌和 `Idempotency-Key`。同一操作 ID 与相同名称及权限集合重放
原结果。权限顺序不影响重放。名称重复返回 409 `role_name_conflict`，操作 ID 用于不同内容返回
409 `idempotency_conflict`。启用 TOTP 时，后端可返回 428。前端完成二次验证后用原操作 ID 和
正文提交 `X-Step-Up-Proof`。角色、权限、审计与回执在同一事务提交。结果未知时使用原操作 ID
查询回执。读取创建回执需要 `organization.roles.create` 和 `organization.roles.read`。
读取创建事件需要 `organization.audit.read` 和 `organization.roles.read`。回执和审计均限定当前组织。

### 编辑组织自定义角色

使用 `GET /organizations/{organization_id}/roles/{role_id}/edit-context` 读取角色、
当前主体可委派的权限目录和直接关联成员数量。响应字段为 `role`、
`delegable_permissions` 和 `direct_member_count`。强 `ETag` 覆盖角色定义、可委派目录
以及直接成员身份和状态。即使成员数量不变，成员身份变化也会使版本失效。

读取编辑信息和更新角色均需 `organization.roles.write`、`organization.roles.read`、
`organization.members.read`、`organization.members.roles.read` 和
`organization.members.roles.write`。角色写权限默认仅授予内置组织管理员。
自定义角色不能获得或委派该权限。内置、共享和其他组织的角色返回 404。
主体须持有原有和新角色的全部可委派权限，否则返回 403。两个接口均不接受查询参数。

使用 `PUT /organizations/{organization_id}/roles/{role_id}` 提交完整的 `name` 和
`permissions`。输入规则与创建角色相同。使用读取时的强 `ETag` 作为 `If-Match`，
并携带浏览器来源、防伪令牌和 `Idempotency-Key`。缺少版本返回 428，版本变化返回 412，
名称重复或操作 ID 用于不同内容返回 409。启用 TOTP 时按要求完成二次验证，再使用原操作 ID、
版本和正文提交证明。成功返回角色和新的强 `ETag`。更新不改变成员绑定。
角色、权限、`role.replace` 审计和回执在同一事务提交。该事件在工作台和看板中归入成员管理。
结果未知时按原操作 ID 查询回执。

成功修改权限集合时，审计在同一事务保存 `role_definition_change`。其 `before` 和
`after` 分别为修改前后的产品权限名称，按名称排序并去重。名称按保存时的值返回，
不随当前权限目录变化。仅改名、权限集合未变、失败、历史记录无明细和幂等重放均不新增权限变更明细。
审计读取须有 `organization.audit.read`。返回角色定义明细还须有
`organization.roles.read`，且目标角色在当前组织内可见。成员角色分配的 `role_change`
仍保存角色 ID，并额外要求 `organization.members.roles.read`。审计不保存请求正文。

### 启用和停用组织自定义角色

产品角色均返回 `status`，取值为 `active` 或 `disabled`。新建角色为 `active`。
使用现有 `GET /organizations/{organization_id}/roles/{role_id}/edit-context` 读取版本。
该接口也返回主体有权管理的已停用角色。启停使用
`PUT /organizations/{organization_id}/roles/{role_id}/status`，正文仅包含
`{"status":"disabled"}` 或 `{"status":"active"}`。成功返回角色和强 `ETag`。

启停需要与角色编辑相同的五项权限、当前角色的全部可委派权限、浏览器来源、防伪令牌、
强 `If-Match` 和唯一操作 ID。启用 TOTP 时按要求完成二次验证。版本变化返回 412，
缺少版本返回 428。相同状态返回 200，角色版本保持不变。内置、共享和其他组织角色返回 404。
已停用角色不能修改名称或权限，编辑接口返回 409 `invalid_transition`。

停用保留直接成员绑定，但这些绑定不再授予权限。主体有权管理的停用角色返回
`grantable=false`、`removable=false` 和 `restriction_reason=role_disabled`。
其他权限限制优先返回。现有绑定按受保护分配保留，不能新增。重新启用后，原绑定恢复生效。
`role.disable` 和 `role.enable` 审计归入成员管理，目标类型为 `role`。
角色变更、审计和回执同事务提交。结果未知时查询原操作回执。

### 组织部门

部门属于一个组织。查询使用
`GET /organizations/{organization_id}/departments`，支持 `page`、`page_size`、
`q`、`status` 和 `parent_id`。省略 `parent_id` 时查询全组织。指定时仅返回直接下级。
`q` 按编码或名称进行不区分大小写的字面子串查询。结果按排序值、编码和 ID 稳定排序。

详情使用 `GET /organizations/{organization_id}/departments/{department_id}`。
列表和详情返回编码、名称、上级 ID、上级名称、排序、状态和直接下级数量。
详情返回强 `ETag`。版本包含上级名称及直接下级数量。

新建使用 `POST /organizations/{organization_id}/departments`。编辑使用详情路径的
`PUT`。两者都要求完整的 `code`、`name`、`parent_id` 和 `sort_order`。
无上级时将 `parent_id` 设为 `null`。编码去首尾空白后为 1 至 64 个字符，
名称为 1 至 128 个字符。两者禁止控制字符。编码在组织内唯一。
状态使用详情路径下的 `PUT /status`，正文为 `{"status":"active"}` 或
`{"status":"disabled"}`。

读取要求 `organization.departments.read`。写入同时要求
`organization.departments.write`。编辑和启停要求详情的强 `If-Match`。
所有写入要求浏览器来源、防伪令牌和唯一操作 ID。启用 TOTP 时按要求完成二次验证。
其他组织和不存在的部门返回 404。重复编码、循环层级、停用上级和停用仍有启用下级的部门
返回 409。停用后不可编辑，启用前须确认上级已启用。相同状态不改变版本。
版本过期返回 412。变更、审计和操作回执在同一事务提交。结果未知时查询原操作回执。
审计动作分别为 `department.create`、`department.replace`、`department.disable` 和
`department.enable`，目标类型为 `department`。

### 管理成员角色分配

1. 前端读取组织成员和角色列表。角色包含 `grantable`、`removable`，可选的 `restriction_reason` 供页面解释限制。可见角色不一定可授予或撤销。
2. 读取成员角色，保存响应中的强 `ETag`。响应的 `role_ids` 仅包含当前主体可管理的已分配角色。可见且受保护的角色放在 `protected_roles`。存在不可见的受保护角色时只返回 `has_protected_roles`，不暴露其标识。
3. 前端生成 URL 安全的业务操作 ID，放入 `Idempotency-Key`。提交 `PUT /organizations/{organization_id}/members/{member_id}/roles`，使用 `If-Match` 携带原 ETag，正文例如 `{"role_ids":["role-member","role-admin"]}`。提交集合只替换可管理的角色。后端保留不可管理角色，拒绝越权授予、撤销和跨组织角色。
4. 后端在事务中重新核验权限、角色范围、完整角色集合版本和最后一名可登录的组织管理员保护。有效管理员须有启用的账号、主体、组织成员关系、管理员角色和密码，且无需强制改密。已启用 TOTP 时须配置可用的 MFA 密钥。未启用 TOTP 时，仅有 Passkey 或按当前配置必须使用多因素认证的内部平台管理员不能计入。角色变更、操作结果和审计记录必须一致提交。成功返回角色与新 ETag。审计记录包含主体、目标、结果、请求 ID 和操作 ID。成功的角色变更记录包含变更前后集合。409 `last_admin` 和 412 `version_conflict` 保存失败回执和失败审计，不修改角色。查询时按当前角色查看权限决定是否返回明细。
5. 如返回 428 且 `code=step_up_required`，前端使用 `verification_id` 完成二次验证，再用原操作 ID、ETag 和正文提交 `X-Step-Up-Proof`。证明绑定主体、组织、成员、目标角色集合、ETag 和操作 ID。后端只允许一次有效使用。提交内容变化时必须重新验证。

同一操作 ID 只能用于同一主体、组织、目标和请求内容。重复提交返回原结果，不重复变更。相同 ID 携带不同内容返回 409。操作 ID 和回执至少保留 24 小时。过期后返回 410，原 ID 不再执行。请求超时或服务返回 503 时，结果可能未知。前端使用原 ID 查询 `GET /operations/{operation_id}`。服务端按当前主体、原组织和当前权限重新检查业务回执访问。个人资料回执仅按当前登录账号核验，无需选择组织、启用组织管理模块或持有平台账号权限。回执为 `processing`、`completed` 或 `failed`。完成回执含资源和审计标识，失败回执含错误。404 表示没有可见回执，不能据此断言写入未执行。仅在服务端保证的幂等保留期内以原 ID 和相同内容重试。410 表示回执已过期，先核查当前角色和审计，禁止自动生成新 ID 重放。结果仍不明确时保留操作 ID 并交由人工核查。

## 通用约定

- JSON 字段使用 snake_case。列表使用 `page`、`page_size`，响应包含 `items` 和 `pagination`。页码从 1 开始，每页 1–100 条，默认 20。后端使用稳定排序。数据变化后分页结果可能变化。
- 时间使用带时区的 RFC 3339。审计查询支持 `operation_id`、`request_id`、`actor_id`、`target_id`、`from` 和 `to`。时间范围包含起点，不包含终点。
- 错误返回 `code`、`message`、`request_id`，字段错误通过 `issues` 返回路径、代码和说明。请求 ID 标识一次 HTTP 请求。操作 ID 标识可重试的业务操作。两者均不作为凭据。
- 400 要求修正输入。401 要求重新登录。403 禁止继续操作。412 表示 ETag 已变化，前端刷新并让用户重新确认。428 缺少版本或需要二次验证。429 按 `Retry-After` 等待。写入结果未知时先查询回执。
- 后端负责权限复验、数据隔离、并发控制、审计和幂等记录。前端负责显示可用操作、确认变更和恢复状态。两个仓库按同一规格验收，发布时记录各自提交和规格版本。


## 组织审计看板统计（D1 第一增量）

`GET /organizations/{organization_id}/dashboard/metrics` 需要 `organization.audit.read`，沿用产品浏览器来源、实时会话、当前组织、模块、事务内权限以及租户/组织 RLS。只允许 `range=7d|30d|13w`（默认 30d），未知或重复参数返回 400。13w 为 91 天。后端按同一数据库事务观测时刻定义本期 `[window_start, observed_at)` 和同长度上期 `[previous_start, window_start)`，按日或周分桶；不读取分页样本。

结果的 `basis=recorded_audit_events`、`coverage=unknown` 说明这是已记录审计事件计数，历史覆盖未经确认。已允许且查询成功时，零表示该范围内实际记录数为零；缺权限返回 403，未选中或不可见范围返回 404，依赖失败返回 503，不替换为零值。计数 `total = success + failed + denied`；`system` 为其中实际审批到期后台事件数，不是额外计数或用户。只返回汇总、UTC 时间和组织身份，不返回操作者、目标、载荷或访问凭据。登录、字典任务健康和成员健康使用各自的接口，工作台接口保持独立。

`GET /platform/dashboard/metrics` 需要 `platform.audit.read`，使用相同的 UTC 时间窗、周期和分桶。仅统计 `console_platform_audit_events`，响应的 `scope` 为 `platform`，不含 `organization_id`。平台审计当前只记录成功和失败，`denied` 和 `system` 为零。授权拒绝次数和后台活动总量无法由这些字段推断。平台读取使用平台会话权限和全局 RLS，不读取组织审计。历史覆盖未知时 `coverage` 保持 `unknown`。

## 登录统计（D2）

| 请求 | 权限和数据范围 |
| --- | --- |
| `GET /platform/dashboard/login-statistics` | 需要 `platform.login_statistics.read`。统计整个 Console 已记录的登录终态，包含已归属组织的成功登录。 |
| `GET /organizations/{organization_id}/dashboard/login-statistics` | 需要 `organization.login_statistics.read`。只统计会话当前选中组织及其租户内已归属该组织的成功登录。未归属组织的失败记录不计入。 |

每次请求使用当前数据库事务的 UTC 观测时刻。只接受 `range=7d|30d|13w`，默认 30d。13w 为 91 天。本期为 `[window_start, observed_at)`，上期为同长度的 `[previous_start, window_start)`。按登录结束时间统计。未知、重复或无效参数返回 400。

平台统计包含 `success`、`failed`、`locked` 和 `unavailable` 四类终态。成功率等于成功次数除以四类终态总数，取值为 0 至 1。待验证和处理中记录不计入。去重用户数和设备数量只统计成功登录。组织响应仅提供成功次数、去重用户数和设备数量，不提供组织失败率。设备按桌面、手机、平板和未知分类。无样本的周期返回 `null`，有终态但无成功登录的平台周期返回成功率 0。

`basis=recorded_console_login_attempts` 表示只统计已保存的 Console 登录尝试。`coverage=unknown` 表示历史覆盖未经确认。迁移前不补造记录。当前没有自动清理登录记录的策略，查询时间窗不代表数据保留期限。账号删除后，记录中的用户 ID 可为空，去重用户数不包含这些记录。接口不返回账号、设备标识或凭据。

后端在同一个 `REPEATABLE READ` 事务内检查有效会话、当前权限并读取统计。组织请求还检查当前选中组织和租户范围。权限不足返回 403，组织不匹配或不可见返回 404。撤权在下一次请求生效，已通过授权的在途请求按原事务快照完成。聚合查询设置 3 秒数据库语句超时，超时或数据库读取失败返回 503，不返回零值。该超时不包含连接获取和授权检查。

## 字典任务健康（D3）

`GET /organizations/{organization_id}/dashboard/dictionary-job-health` 需要 `organization.dictionary_job_statistics.read`。此接口汇总当前组织的字典 CSV 导入和导出任务。现有任务没有平台归属，因此接口不提供平台统计。

接口按 `created_at` 选择 `[window_start, observed_at)` 和 `[previous_start, window_start)` 两个 UTC 时间窗。`range` 支持 `7d`、`30d` 和 `13w`，默认 `30d`。响应统计每项任务在 `observed_at` 时刻的实际状态。之前时间窗的统计也反映读取时的当前状态，任务完成后该值可能改变。系统不保存状态变更历史，`coverage` 固定为 `unknown`。

每个非空周期按 `dictionary_csv_import` 与 `dictionary_csv_export` 分组，分别返回 `total`、`queued`、`running`、`succeeded`、`failed` 和 `cancelled`。`success_rate` 为 `succeeded / (succeeded + failed)`。取消任务不进入分母。分母为零时返回 `null`。失败原因仅按 `source_changed`、`permission_denied`、`attempts_exhausted` 和 `invalid_import_file` 计数。失败原因数量之和等于 `failed`。不返回任务、用户、文件或内容标识。时间窗内完全没有任务时，对应周期返回 `null`。某种任务没有记录时，其分组数量返回零。

接口不提供任务保留期承诺，也不删除现有任务。当前数据库没有自动清理任务的策略。授权检查和聚合读取在同一个 `REPEATABLE READ` 事务内执行。撤权从下一次请求起生效。3 秒数据库语句超时后返回 503，不返回部分结果或零值。连接获取和授权检查不包含在该超时内。

## 健康诊断（D4）

| 请求 | 权限和数据范围 |
| --- | --- |
| `GET /organizations/{organization_id}/dashboard/health` | 需要 `organization.members.read`。只统计当前选中组织内可见且未移除的人类成员。 |
| `GET /platform/dashboard/health` | 需要 `platform.audit.read`。检查当前平台服务的数据库和缓存连接状态，不返回组织成员统计。 |

两个接口均不接受查询参数。未知或重复参数返回 400。响应中的 `observed_at` 使用 UTC RFC 3339。站内收件统计使用固定的近 7 天窗口，成员和依赖为当前状态。

组织响应的 `members.total` 使用成员列表的可见范围。启用状态同时检查成员、主体、账号及账号类别，规则与成员列表一致。`members.active` 为当前启用数量，`activation_rate` 等于启用数量除以可见成员数量，范围为 0 至 1。没有可见成员时返回 `null`。授权和统计在同一个事务内执行。聚合语句超过 3 秒或数据库读取失败时返回 503。撤权在下一次请求生效。

平台响应的 `database` 在数据库检查成功时为 `ready`。数据库不可用时返回 503。`cache` 字段当前固定返回 `disabled`。响应不包含连接地址、凭据或内部错误。

有对应范围的公告读取权限时，`notification_reach` 返回 `basis=inbox_recipient_records`、
`window_start`、`recorded_publications` 和 `recipient_records`。平台只统计平台公告，
组织只统计当前组织公告。无对应公告读取权限时返回 `unavailable`，其余诊断继续可用。
授权、统计和观测时间共享事务快照，聚合超时返回 503。

发布事务以实际写入的站内收件记录数为依据，为每次成功发布保存一条聚合观测。
统计窗口为 UTC `[window_start, observed_at)`，固定 7 天，未补录迁移前的发布。
预约公告按收件记录写入时刻计数，撤回、修改已读状态不会改写已有观测。已记录的发布为零时，
两个计数均为 0。计数不代表读取、独立收件人或外部送达。响应不含收件人或公告标识。

升级至包含 `20261229010000_add_console_inbox_delivery_observations.sql` 的部署时，先更新兼容两种
响应的 Console，停止旧版 Keylo 写入，备份数据库后执行迁移并启动新版 Keylo。旧版 Keylo 的迁移
账本校验会拒绝已升级的数据库。回退前须在隔离环境验证与旧版匹配的数据库恢复方案，并核对升级后
写入的数据、审计和回执如何保全。

邀请邮件的发送状态仅反映发送结果。当前没有 Webhook 交付记录，`webhook_delivery` 返回
`unavailable`。系统未配置健康目标阈值。Console 保留文字说明供键盘和窄屏用户查看。
