# Keylo CHANGELOG

本文件记录用户可见变更、安全修复、兼容性与运维影响。Unreleased 记录未纳入已冻结版本的变更；带日期的候选版本章节可以在发布准备时建立，日期为拟定日期，是否发布及实际发布日期以 GitHub Release 和对应 Tag 为准。版本选择、冻结、签名和验收规则见 [Release 规范](docs/operations/RELEASE_POLICY.md)。

## [Unreleased]

后续变更在下一次版本准备时移入带日期的版本章节。

- SaaS 首次安装只创建运营方和平台管理员，不创建首个客户。旧表单须升级到配对 OpenAPI 1.26.0 的版本。已有账号、成员关系和审计记录不回填。

## [3.1.0-rc.1] - 2027-01-01

Keylo 3.1.0-rc.1

对比范围：`v3.0.4..v3.1.0-rc.1` 发布日期：2027-01-01（UTC，拟定）

本候选包含 K31-01 和 K31-02。发布与生产部署状态以对应发行页和部署验收为准。

### 🚀 新功能 / Features

- 用户可保存一次性离线恢复码，并在丢失验证器时通过密码和恢复码重新绑定 TOTP。
- 本人可复验后绑定或更换邮箱。已通过本人邮件链接验证的地址可用于密码恢复。

### 🔒 安全 / Security

- 邮件恢复不移除 TOTP 或恢复码。密码变更使旧原生访问令牌失效，并撤销旧会话及未消费的授权码。
- 管理员标记和历史邮箱验证状态不授予新的恢复资格。邮箱变更和账号禁用撤销未完成的邮件链接。

### 🧰 维护、文档与测试 / Maintenance, Docs & Tests

- 增加邮箱版本、待验证请求和恢复证据迁移。规范化地址发生碰撞时迁移停止，须先处理账号地址。
- 账户邮件开关默认启用，须配置可用的邮件提供方和 HTTPS 公共地址。Fly 使用 Resend HTTPS API，
  完整投递端点由 `RESEND_API_URL` 配置。生产开放前须单独核验真实投递和配对 Console 流程。
- OpenAPI 为 1.25.0，共 158 项操作。升级和回退边界见[部署手册](docs/operations/DEPLOYMENT.md)。

## [3.0.4] - 2027-01-01

Keylo 3.0.4

对比范围：`v3.0.3..v3.0.4` 发布日期：2027-01-01（UTC，拟定）

本次采用单次版本特例，发布审计流程保持不变。候选尚未发布，实际日期和资产以 Tag 与 GitHub Release 为准。

### 🚀 新功能 / Features

- Console 支持管理员配置会话空闲及绝对时限。用户可为本人登记、验证和停用 TOTP。
- 组织切换保留原登录会话的期限。Console 支持查看会话期限并处理会话退出。

### 🔒 安全 / Security

- 策略修改要求具名平台管理员完成 TOTP 复验，并记录审计和版本冲突。
- TOTP 启停撤销旧会话并要求重新登录。禁止停用强制 MFA 或导致账户无法登录的因子。
- 旧会话与刷新令牌存储退役。迁移发现无法安全接管的有效旧记录时停止。

### 🧰 维护、文档与测试 / Maintenance, Docs & Tests

- 增加默认关闭的临时维护开关。开启后仅放行健康、就绪和安装状态探针，供生产升级验收期间阻止业务请求。
- 精简会话、角色、变更历史及字典存储，移除旧表和旧 Rust 函数。该变更包含不兼容接口。
- 升级须停止旧实例，不能滚动升级。先核验备份和恢复方案，详见[部署手册](docs/operations/DEPLOYMENT.md)。
- 拟配对 Console v1.0.3，源码 `adcc7ef`。配对 OpenAPI 为 1.23.0，共 149 项操作。

## [3.0.3] - 2027-01-01

Keylo 3.0.3

对比范围：`v3.0.2..v3.0.3` 发布日期：2027-01-01（UTC，拟定）

本节用于版本准备。实际发布日期和产物以 Tag 与 GitHub Release 为准。

### 🚀 新功能 / Features

- 平台管理员可创建信任域、证书签发策略和工作负载身份，管理上游 OIDC 身份源及其凭据。
- 组织邀请人可查询本人发出的邀请。平台和组织目录支持在分页前筛选。
- 管理台仪表板提供按权限和组织范围统计的审计信息。

### 🔒 安全 / Security

- 平台敏感创建和身份源变更要求具名管理员完成 TOTP 验证，并记录操作审计。
- 已安装实例执行迁移时跳过默认客户端和管理员播种，保留现有凭据、角色及验证器。
- 首次安装为原始平台管理员授予新增的专用写权限。升级仅向可确认的安装者补授，
  已记录的撤权不会恢复。无法确认身份时不授予权限。
- 原生 Keylo API 令牌的默认受众改为 `keylo`，签发者配置保持不变。
  使用旧受众的客户端须更新配置并重新登录。业务 API 应使用各自的受众。
- 上游 OIDC 身份源凭据使用提供方密钥环加密。管理接口不返回凭据明文。

### 🧰 维护、文档与测试 / Maintenance, Docs & Tests

- Keylo 改用 AGPL-3.0-or-later 许可。发布镜像和资产保留许可与来源证据。
- 修正 Cloudflare Worker 的管理台路由，补充具名管理员、TOTP、迁移和权限边界测试。
- 更新应用接入与实时授权设计。该设计中的业务资源令牌和在线代查尚未实现。
- 本次计划配对 Console v1.0.2。现有数据库须先完成迁移，保留管理员、TOTP 和原密钥。

**Full Changelog:** [v3.0.2...v3.0.3](https://github.com/bruceblink/Keylo/compare/v3.0.2...v3.0.3)

## [3.0.2] - 2026-12-30

Keylo 3.0.2

对比范围：`v3.0.1..v3.0.2` 发布日期：2026-12-30（UTC，拟定）

本节用于版本准备。实际发布日期和产物以 Tag 与 GitHub Release 为准。

### 🚀 新功能 / Features

- Console 的 OIDC 授权页复用管理台登录和验证器流程。用户完成登录后可确认或拒绝应用授权。

### 🔒 安全 / Security

- OIDC 授权确认时核对当前账号的双因素认证要求和服务端会话验证记录。
  缺少所需验证记录的旧会话须重新登录。
- 使用密码登录的原生 OIDC 会话仅适用于允许密码单独登录的账号。

### 🧰 维护、文档与测试 / Maintenance, Docs & Tests

- 增加 PostgreSQL 会话验证记录迁移，已有会话的验证状态默认为未验证。
- 增加 OIDC 双因素策略、同源确认和浏览器回调的回归检查。
- 主线开发计划更新触发完整 CI，满足发布预检对同一提交的检查要求。

**Full Changelog:** [v3.0.1...v3.0.2](https://github.com/bruceblink/Keylo/compare/v3.0.1...v3.0.2)

## [3.0.1] - 2026-12-30

Keylo 3.0.1

对比范围：`v3.0.0..v3.0.1` 发布日期：2026-12-30（UTC，拟定）

本节用于版本准备。实际发布日期和产物以 GitHub Release 为准。

### 🚀 新功能 / Features

- 管理 API 支持组织应用目录、应用启停和 OIDC 客户端管理。组织角色变更支持权限审计。
- 平台管理员可查询证书续期告警，提交符合条件的续期恢复请求并查询操作结果。
- 安装向导支持站点配置和首个管理员的 TOTP 绑定。外部 PostgreSQL 可通过 CLI 执行迁移和初始化。

### 🔒 安全 / Security

- 首次安装使用一次性安装凭据。启用 `MFA_REQUIRE_FOR_ADMINS=true` 后，安装须完成 TOTP 绑定。
  管理员登录须验证密码和新的验证码后才能获得管理会话。
- 机器证书撤销事件和安全状态由 PostgreSQL 持久保存。续期操作核对授权范围、证书状态和审计结果。
- PostgreSQL 就绪检查拒绝只读数据库。证书续期恢复拒绝已过期证书。

### 🧰 维护、文档与测试 / Maintenance, Docs & Tests

- 移除 Redis 运行依赖及相关配置。全新部署使用 PostgreSQL，旧版本数据库和 Redis 状态不支持原地升级或迁移。
  回退须恢复原版本、原数据、密钥和配置。迁移身份与运行身份须分离。
- OpenAPI `1.16.1` 提供 135 个操作。新增权限枚举要求配套使用与规格匹配的 Console 源码
  `b53126410715bda2ee6f3e4d112af3e62a794920`。Console v1.0.0 的严格权限枚举无法解析新增值。
  Console 的新发行版本须单独准备和验收。
- 增加本机 PostgreSQL 主备切换、跨集群恢复、四模式停服恢复和管理员双因素专项验收。
  发布产物仍按发布规范验证镜像签名、SBOM、provenance 和校验和。

**Full Changelog:** [v3.0.0...v3.0.1](https://github.com/bruceblink/Keylo/compare/v3.0.0...v3.0.1)

## [3.0.0] - 2026-12-29

Keylo 3.0.0

对比范围：`v3.0.0-rc.3..v3.0.0` 发布日期：2026-12-29（UTC，拟定）

本节用于版本准备。实际日期和发布状态以 Tag 与 GitHub Release 为准。

### 🚀 新功能 / Features

- 管理台可查询平台身份源、证书、信任域、证书签发策略和工作负载绑定。OpenAPI `1.10.0` 共 123 个操作。
- 支持身份源启停、证书撤销、信任域停用、策略草稿激活和工作负载绑定停用与撤销。
  目录详情返回强 `ETag`。敏感写入使用操作 ID、一次性证明和可查询回执。
- 本人可保存工作区页面标签顺序和固定状态。重新登录后恢复偏好，页面可见性随组织和权限变化。
- 平台和组织字典支持搜索及启用、公开状态筛选。组织字典任务支持搜索、类型和状态筛选。
  任务目录按查看权限列出导入和导出类型，并标明创建权限。
- 停用的字典可以删除。系统保留定义、字典项、编码及历史任务，已完成的导出仍按权限下载。
  有排队或处理中的组织字典任务时禁止删除。
- 组织文件没有任务引用时可以删除。存在引用时保留文件并返回冲突。
- 本人可以清理成功导出的 CSV 正文。任务记录、审计和回执保留。清理后无法再次下载，
  代码回退不会恢复正文。备份中已有的副本须按备份规则处理。
- 组织公告支持单独配置归档审批流程。平台和组织审计列表支持按动作和结果筛选。
- 健康诊断显示近七天的公告发布次数和站内收件记录写入数。历史公告不补计，
  这些数字不表示已读或外部送达率。
- Keylo Console v1.0.0 独立提供管理页面，经同源代理访问 Keylo。Console 以非 root
  用户运行，监听 8080 端口，提供 linux/amd64 和 linux/arm64 镜像。
  Console 发行资产包含两个架构的 Docker 镜像归档、`image-metadata.json` 和
  `SHA256SUMS`。有 GHCR 访问权限时可按元数据中的 digest 拉取。
- 为 linux/amd64 提供从已验证镜像提取的二进制。Release 包含二进制、`SHA256SUMS`
  和四个 JSON 证据文件，共六项资产。

### 🔒 安全 / Security

- 上述平台敏感写入复查读写权限并要求本人 TOTP。证明绑定会话、目标、内容、版本和操作 ID。
  撤权后不能读取原回执。新登记的专用写权限不默认授予。
- 状态、平台审计和回执在同一事务提交。停用上游 OIDC 身份源撤销关联刷新会话并删除未消费授权。
  工作负载绑定变为终态时写入唯一撤销通知，后台异步发布。其他绑定不变。
- 证书撤销原因保存在撤销记录中。工作负载绑定原因保存在绑定记录中。
  两者均不进入本次操作的审计、回执或响应。
- 停用信任域不会级联撤销已有证书或绑定。新登记和续期执行检查域状态。
  CRL 发布只处理启用的域。需要撤销证书时先安排撤销和 CRL 发布。

### 🧰 维护、文档与测试 / Maintenance, Docs & Tests

- Keylo 3.0 是不兼容的全新设计，必须重新安装。禁止在旧版本数据库或 Redis 状态上原地升级，
  不提供旧版数据迁移或旧接口兼容映射。全新空库执行 143 条 SQLx 迁移，其中相对 rc.3 追加
  16 条。隔离库旧版账本预演属于工程验证，不是用户迁移方案。使用迁移身份执行迁移，
  再以受限运行身份启动。
- 配对部署独立 Console v1.0.0，核对同源代理、产品 API、公开 issuer 和密钥配置。
  Console 使用 `KEYLO_API_ORIGIN` 转发至 Keylo，或由外层 HTTPS 代理按部署指南转发。
  保留旧部署的数据库、Redis、密钥、配置及镜像备份，仅用于独立恢复原版本。
  不允许新旧版本混合写入或处理授权事务。客户端须处理 OIDC 密码登录的
  `wrong_credentials` JSON 401。
- Keylo 后端容器发布支持 linux/amd64。生产 Compose 使用已验证的镜像 digest，要求 Docker Compose 2.24.4 或更新版本。
  源码构建使用 Rust 1.101.0。运行环境须配置 PostgreSQL、Redis、稳定密钥和受限数据库角色。
- 回退前停止新版本写入，按已验证的恢复点恢复对应数据、密钥和配置。
  不让旧二进制连接新部署数据库。恢复前保存业务、审计和回执数据，评估恢复点之后的写入损失。
- 发布流程核对六项资产、五个文件的 SHA-256 和镜像签名。Cosign 签名覆盖镜像 digest，
  裸二进制未单独签名。生产部署仍需独立验收；旧版数据迁移不受支持。

**Full Changelog:** [v3.0.0-rc.3...v3.0.0](https://github.com/bruceblink/Keylo/compare/v3.0.0-rc.3...v3.0.0)

## [3.0.0-rc.3] - 2026-12-27

### 🚀 新功能 / Features

- **产品管理 API / Product management APIs**：提供首次安装、浏览器会话、组织选择、成员邀请与角色分配，
  以及平台账号、组织角色和部门管理。组织自定义角色支持创建、编辑、启停和按权限范围委派。
- **业务资源 / Business resources**：提供平台与组织字典、参数、公告及工作台接口，
  支持组织文件、字典 CSV 导入导出任务和公告发布审批。增加登录统计、审计看板和任务健康统计。
- **个人工作区 / Personal workspace**：提供本人资料读取与显示名修改，以及收件列表、详情、已读和星标。
  发布时为符合条件的用户写入收件记录。撤回、过期或撤权后，后续请求不再返回对应消息。
- **身份与信任 / Identity and trust**：增加机器证书绑定、私有 CA、证书清单、续期与恢复、撤销列表和信任包管理。
  私有 ACME 支持持久化订单、DNS 验证、签发结果恢复、证书交付及撤销。
- **独立交付 / Separate delivery**：Keylo 仅交付 Rust 后端 API 和身份协议服务。管理台由独立的
  [Keylo Console](https://github.com/bruceblink/keylo-console) 提供，经同源代理访问 `/api/v1`。
  配套 Console 提交为 [`703f80d372bcd450efc61de9e0c4b5aebc5838f1`](https://github.com/bruceblink/keylo-console/commit/703f80d372bcd450efc61de9e0c4b5aebc5838f1)。产品 OpenAPI 为 `1.10.0`，
  文件 SHA-256 为 `5934925aea7133245b36675ef1a5fdbd1766ee00833dbb5d2f871aff6a1a3290`。

### 🐛 问题修复 / Bug Fixes

- 修复 ACME 续期中断后的签发结果恢复和 EC JWK 坐标前导零处理。优化开发构建中的密码校验，
  修复空数据库连接池启动时 Console 初始化连接准备问题。OIDC 密码登录失败返回 JSON 401，
  错误代码为 `wrong_credentials`。

### 🔒 安全 / Security

- **权限与隔离 / Authorization and isolation**：按当前组织和实时权限限制资源访问。
  角色维护检查可委派权限和受影响成员，保护最后一个有效管理员；全局账号停用撤销会话。
- **写入与审计 / Writes and audit**：使用强 ETag、操作 ID、回执和审计处理并发及重试。
  敏感操作按要求进行二次验证。个人收件状态仅本人可见，不纳入管理活动统计。
- **证书边界 / Certificate boundaries**：限制证书签发、续期及撤销操作的授权范围，
  保存签发和恢复状态，并按已授权标识检查 ACME 撤销请求。

### 🧰 维护、文档与测试 / Maintenance, Docs & Tests

- **迁移与升级 / Migration and upgrade**：相对 rc.2 新增 49 个 SQLx 迁移，保留原迁移历史。
  升级前备份数据库、迁移账本及对应密钥，先在隔离库演练恢复。使用迁移身份执行迁移，
  再以受限运行身份启动。已有数据库若缺少角色或权限，须先核对并完成角色与对象授权转换。
- **回退 / Rollback**：协调 Keylo 与 Console 版本并暂停写入，核对旧版本与新数据的兼容性。
  不删除迁移账本或改写已共享迁移。无法安全降级时，从已验证的备份恢复对应数据库和密钥，
  评估恢复点之后的写入损失。恢复前保存业务数据、审计和操作回执的可用副本。
- **验证边界 / Validation boundaries**：主线计划记录各配对版本的本机 PostgreSQL 与后台无头浏览器验收。
  个人收件不补发历史公告。旧内置网页路径不再由 Keylo 提供，旧接口没有兼容映射。
  本机测试不证明生产迁移、跨集群恢复、多实例滚动升级、生产 TLS 或真实部署已完成。
- **发布检查 / Release checks**：发布要求精确 SHA 的完整 CI、迁移与产物检查。
  镜像架构、签名、SBOM、provenance 和 Release 资产须按发布规范独立核验。

## [3.0.0-rc.2] - 2026-12-21

这是 `v3.0.0-rc.2` 的计划版本准备章节，日期为拟定日期。当前尚未创建 Tag 或 GitHub Release。代码基线 `f56d91b` 的精确 main CI run `50674797146` 四项 job 已成功；镜像、签名、SBOM/provenance、Release 资产实际核验和生产部署仍需按 Release 规范独立验收。本章节或 Cargo 版本不构成已发布状态。

五个既有切片已完成代码收敛及独立 main CI，现恢复线性研发。2026-12-13 维护者明确解除原 `v3.0.0-rc.1` 发布冻结；原准备提交 `ddb1540b74cb62c9069bd904fda5edda5af76f5c` 未创建 Tag 或 GitHub Release。原计划内容已从 Unreleased 移入本计划版本章节；包版本现同步为 `3.0.0-rc.2`，不允许据此创建正式 Tag。

### 🚀 新功能 / Features

- **SaaS application registration / SaaS 应用注册**：平台管理员和组织管理员获得 API-first 的应用注册路径。实现 Tenant/Organization/RLS 隔离、slug 和状态转换校验，并记录不含 secret/token 的脱敏审计。
- **Tenant self-service / 租户自助**：租户成员可以读取成员列表；owner/admin 在完成最近 MFA 后可以更新租户名称。slug、status 和计费字段保持受保护。
- **Entitlements and quota / 权益与配额**：提供 active、disabled、expired 权益生命周期和租户配额控制。配额 consume/release 使用原子资源约束，覆盖并发消耗、超限、不可用和释放不足失败。
- **Scheduler / 调度任务**：提供可重放任务目录、持久化状态、幂等入队、取消和管理 API；PostgreSQL 记录任务领取、到期、fencing、重试和结果，Tokio 运行时提供有界执行、恢复扫描和优雅关闭。
- **Runtime modes / 运行模式**：`KEYLO_MODE` 支持 `standalone-admin`、`standalone-iam` 和 `saas-platform`。`/setup/status` 与 `/v1/platform/mode` 返回 typed module manifest；禁用或无效模式的路由 fail closed，SaaS 模块依赖状态明确返回。

### 🔒 安全 / Security

- **API authorization / API 授权**：完成集中路由登记和逐 operation PDP 接入。162 个 active 路由已登记，113 个 active 路由完成运行时权限检查；BOLA/BFLA、委派与撤权并发、最后管理员保护及 user/service/customer-support/setup/public 边界均有 Rust/HTTP 回归。
- **ABAC policy controls / ABAC 策略控制**：固定策略向量覆盖数据范围、字段读写、脱敏、策略生命周期、权限拒绝审计和可恢复脱敏导出；缺少属性、类型错误和越权请求保持默认拒绝。

### 🧰 维护、文档与测试 / Maintenance, Docs & Tests

- **Migration rehearsal / 迁移演练**：`1386443` 在合成 Keylo 数据上完成 SQLx migration replay、RLS policy、runtime ACL、ledger/checksum 和 PostgreSQL `TEMPLATE` 恢复核对，`release_migration_rehearsal` 1/1 通过。
- **Keystone mapping and conversion dry-run / Keystone 映射与转换演练**：`86b635f` 固定 39 张源表和 385 个字段，输出只读处置分类；`ee6a832` 的 Rust conversion dry-run 以稳定 `ConversionReport` 验证 ID/Tenant 映射、关系派生、人工复核和失败关闭，mapping 4/4、conversion 5/5 通过。
- **Consumer compatibility inventory / 消费者兼容清单**：`748fceb` 登记 6 个已知或未决消费者，记录 contracts、evidence、decision 和 required adapters；Admin Web/ForgeLab 保持 defer，未知生产消费者要求 manual review，不代表真实消费者已经迁移。
- **Local image smoke and offline release gate / 本地镜像与离线发布门禁**：`a42a4e9` 在本机 arm64 scratch 镜像上完成 Compose 启动、readiness、JWT/Redis/PostgreSQL 权限和 OAuth/锁定矩阵，退出码为 0；`27d9d18` 的离线 release gate 测试 5/5 通过，不访问网络、不创建 Tag/Release。
- **Upgrade and rollback rehearsal / 升级与回退演练**：`e59328d` 在合成同集群环境验证升级后的 ledger、核心行、撤销和审计状态恢复，并记录回退产生的数据损失边界；不证明旧二进制兼容、跨集群 WAL/PITR 或生产回退窗口。
- **Runtime candidate and Compose safety / 候选运行与 Compose 安全检查**：`b0c96de`/`fedb8dd` 增加 loopback-only health、readiness、metrics、匿名拒绝和敏感信息检查；`c82fba2`/`7f1c36f` 增加固定失败分类；`f56d91b` 修复 Linux Compose secret 权限和 PostgreSQL runtime role readiness。相关离线测试 5/5、5/5、Compose 结构检查和本机 arm64 smoke 已通过。
- **Release artifact evidence / Release 产物证据**：`b8e938c` 校验 tag/version、源码 SHA、镜像 digest、架构、签名身份、SBOM/provenance/signature 摘要；`6e58034` 将 `keylo-artifact-manifest.json` 与 provenance、SBOM、signature 一起配置为 Release 证据资产。离线 artifact gate 9/9 通过，但未访问 GHCR 或创建 Release。
- **Exact main CI / 精确主线 CI**：`f56d91b` 的 run `50674797146` 中 Run Tests、Production Compose、Security Audit 和 Integration Examples 四项均成功。该证据绑定代码 SHA，不证明 GHCR candidate、远端 SBOM/provenance、Cosign 证书或生产部署。

以上证据覆盖合成数据、fresh PostgreSQL 17、本机 arm64 Compose 和代码基线的远程 CI。它们不证明 GHCR candidate、Release 资产已实际公开、远端 SBOM/provenance/Cosign 证据、生产迁移、真实消费者迁移或生产部署已经完成。

### R16 后续收敛

- [PR #36](https://github.com/bruceblink/Keylo/pull/36) 已验收并 Rebase 合并，独立 main CI 通过：传统 OAuth Provider 元数据与交换凭据分离，保留 11 字段 HTTP 响应。
- [PR #37](https://github.com/bruceblink/Keylo/pull/37) 已 Rebase 合并且独立 main CI 通过：独立密钥环、AES-256-GCM 及固定测试向量。
- [PR #38](https://github.com/bruceblink/Keylo/pull/38) 已 Rebase 合并且独立 main CI 通过：可选 `PROVIDER_CREDENTIAL_KEYRING_FILE`、Unix 受保护文件读取及启动配置快照。
- [PR #39](https://github.com/bruceblink/Keylo/pull/39) 已通过四项 PR CI 并 Rebase 合并：显式凭据格式、AES-256-GCM 新建及替换、单向持久化加密要求，新增不兼容 SQL 迁移。详见 [存储与升级契约](docs/operations/OAUTH_PROVIDER_CREDENTIAL_STORAGE.md)。独立 main CI 已通过，不自动迁移历史明文。
- [PR #40](https://github.com/bruceblink/Keylo/pull/40) 已合并且独立 main CI 通过：显式只读检查及历史凭据事务写入、回滚、幂等、完整账本及目标数据库验证。不自动执行，不处置真实数据。详见 [历史凭据事务迁移](docs/operations/OAUTH_PROVIDER_CREDENTIAL_MIGRATION.md)。
- 本次 [事务轮换候选](docs/operations/OAUTH_PROVIDER_CREDENTIAL_ROTATION.md) 增加已迁移加密库的 rotate-check/rotate-apply、活动密钥与聚合预期、认证重加密、原生回滚及幂等门禁。PR #41 已通过 PR CI、Rebase 合并及独立 main CI；不自动生成或退役密钥，不执行生产操作，跨轮换密文备份恢复另行验收。
- 新增密文跨轮换逻辑备份恢复候选专项：真实维护 CLI、三随机库、轮换前后 pg_dump/pg_restore、缺失或错误密钥拒绝、恢复库独立重加密、零转换、源库隔离、恢复后策略防降级及清理失败回归；本地 PostgreSQL 18.3 专项、Python 15 项生命周期测试及 PR #44 PostgreSQL 17 CI 通过，已 Rebase 合并并通过独立 main CI。

- 新增[历史 OAuth 上游凭据处置离线预审候选](docs/operations/OAUTH_DISPOSITION_PREFLIGHT.md)，核对聚合盘点计数、输入 SHA-256、六类审批证据引用与潜在受影响账户，保留 token_expires_at 兼容性审查；所有结果均不授权执行。加强空凭据交集计数校验，复用现有 PostgreSQL 盘点门禁。PR #45 已通过 PR CI、Rebase 合并及独立 main CI。

- 新增历史凭据处置聚合结果核对候选：原始报告及证据清单、后续报告的摘要绑定，字段级聚合差异、引用缺失阻塞及人工复核边界；不授权执行或声明实际处置成功。

### 原 RC1 计划（历史范围，未发布）

以下记录为原冻结范围，不能作为当前源码的发布或生产部署授权。历史说明见 [v3.0.0-rc.1 升级与验收说明](https://github.com/bruceblink/Keylo/blob/v3.0.0/docs/operations/UPGRADE_3_0_0_RC_1.md)。

#### 安全与修复

- R14：Redis 登录锁定计数、状态更新和清除具有权威性和原子性，保持生产 Redis ACL 兼容性。
- R15：严格构造 OAuth 授权 URL、验证回调参数；版本化一次性授权事务绑定 provider、浏览器证明、授权用途和账户关联上下文，改进授权错误响应与日志保护。
- R16-A：公开 OAuth 登录仅返回 Keylo 自身 access token，refresh_token 字段固定为 null；账户关联与列表只返回账户元数据，不再返回上游 access_token 或 refresh_token。
- R16-B1：停止新上游 token 与 expiry 留存；重复登录仅更新 last_login_at，正常账户查询不读取历史 token。历史数据库列及历史值保持原状。

#### 运维与验证

- R16-B2：新增隔离快照历史凭据只读聚合盘点及原生 PostgreSQL 验收门禁。
- 新增使用完整 45 个 SQL 文件的合成处置、事务回滚、幂等、原生 pg_dump/pg_restore 恢复演练；不提供生产清理 CLI 或自动清理迁移。
- Release 工作流新增精确 main SHA CI 门禁、候选 GHCR digest、生产 Compose 复验、SBOM/provenance、Cosign 签名和 GitHub Release 核验。预发布不更新稳定浮动标签。

#### 不兼容变更

- 旧版未完成的 OAuth state/授权事务必须重新发起。不可混合新旧运行时处理授权签发与回调。
- 浏览器必须保留独立的事务 Cookie。账户关联必须通过 POST /api/oauth/link/start/{provider} 创建独立事务，再以同一浏览器及对应 access token 完成关联。旧公开登录 state 不可用于账户关联。
- 重复或格式非法的授权/回调参数将被拒绝。不得依赖旧版宽松解析。
- 公开 OAuth 登录的 refresh_token 固定为 null，关联和列表不再提供上游凭据。新关联账户的 token_expires_at 为 null，历史值仅为元数据，不能视为当前会话或上游凭据有效性证明。
- 内部公开 Rust 数据访问 API 和模型有变化。外部消费者兼容性尚未验证。

#### 适用范围与已知限制

- 相对 v2.2.0 无新增、删除或修改 SQL 迁移文件。仅支持已验收的 linux/amd64 单实例配置；不宣称混合版本滚动升级、真实第三方 IdP 或实际生产升级/恢复已经验证。
- R15 按维护者调整的范围未执行补充跨账户、同账户不同 token、跨用途端到端专项；明确保留该未覆盖项。
- R16-B1 不清除历史上游凭据；备份、WAL、日志及上游授权不因停止留存而消失。Provider client secret 的数据库加密与密钥管理尚未实现。
- 真实历史数据盘点、保留期限审批、生产处置、实际业务备份恢复和真实上游撤销尚未完成。R16-C 统一会话及 R17 出站策略不在本版本范围。
- 必须等待版本准备提交的四项 PR CI 及精确独立 main CI；发布后的镜像、签名和 GitHub Release 证据另行核验。

## [2.2.0] - 2026-12-11

正式发布：[GitHub Release v2.2.0](https://github.com/bruceblink/Keylo/releases/tag/v2.2.0)。

- 新增托管密码重置、邮箱验证页面及 OIDC 登录恢复入口，改善登录重试。
- 加固 MFA enrollment、JWT 密钥轮换与恢复、组织委派授权、Redis 限流、OAuth state、认证日志脱敏及账户恢复。
- 更新 Rust 安全依赖与 SQLx 0.9，使用 Debian Trixie 构建和 linux/amd64 scratch 运行镜像，生产 Compose 首启与重启回归。
- 升级包含新的 MFA enrollment_version SQLx 迁移；原有迁移历史保留。部署前须备份并演练恢复，见 [升级手册](https://github.com/bruceblink/Keylo/blob/v3.0.0/docs/operations/UPGRADE_2_2_0.md)。
- 历史 [Release 工作流](https://github.com/bruceblink/Keylo/actions/runs/48680084010) 已成功；原 Release 日志与 2026-12-13 GHCR OCI 清单独立 SHA-256 校验一致：`sha256:ba38a7b32b2dd3575e8f9ab0f977088071a6ab29b8499362bc0b7f8b97f84b9b`（linux/amd64）。当时没有 Cosign 签名步骤，Git Tag 为未签名附注标签。不可将历史版本标记为符合新签名门禁。

## [2.1.2] - 2026-09-22

[GitHub Release v2.1.2](https://github.com/bruceblink/Keylo/releases/tag/v2.1.2)（历史详情以 Release 原文为准）。

## 更早版本

参见 [GitHub Releases](https://github.com/bruceblink/Keylo/releases) 与 [历史发布说明](docs/archive/releases/README.md)。

[Unreleased]: https://github.com/bruceblink/Keylo/compare/v3.0.0-rc.3...main
[3.0.0-rc.3]: https://github.com/bruceblink/Keylo/compare/v3.0.0-rc.2...v3.0.0-rc.3
[3.0.0-rc.2]: https://github.com/bruceblink/Keylo/compare/v2.2.0...main
[2.2.0]: https://github.com/bruceblink/Keylo/compare/v2.1.2...v2.2.0
[2.1.2]: https://github.com/bruceblink/Keylo/releases/tag/v2.1.2
