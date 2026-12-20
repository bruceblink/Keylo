# K6 管理控制台当前切片记录

## 范围

本切片在现有 Vite 前端中增加管理员控制台入口。页面使用管理员客户端凭据请求 `/v1/admin/token`，并在当前页面内保存访问令牌。用户点击退出后，页面清除令牌、管理数据和当前视图。

控制台提供以下页面。

- 当前管理员令牌信息和刷新操作
- 用户列表
- 客户端列表
- 应用列表和创建操作。创建使用 `POST /v1/admin/services`，成功后把返回的应用加入当前列表并清除服务密钥输入。
- 角色和权限列表
- 刷新会话列表和撤销操作。撤销使用 `DELETE /v1/admin/refresh-sessions/{id}`，成功后更新当前行状态。
- 身份源列表和启停操作。状态更新使用 `PUT /v1/admin/identity-sources/{id}`，成功后更新当前行。
- 账户中心入口 `/setup/account/`。用户登录后可查看账户资料、关联身份源和授权范围。
- 账户中心支持刷新和重试账户读取、退出、解除身份源关联以及修改密码。
- Setup 页面展示当前运行模式的模块和依赖状态。`dcf463d` 通过 typed `mode_manifest` 渲染共享模块、不可用模块和不可用依赖。
- `722d140` 让 Admin 和 Account 页面共用模式面板，读取 `/v1/platform/mode`，显示当前模式、模块/依赖状态和不可用原因，并处理加载、读取失败和重试。该面板只展示模式边界，不替代后端路由和权限检查。
- `/v1/platform/mode` 返回当前 typed `mode_manifest`。`ThirdPartyUserImport` 任务只在 Standalone Admin 和 SaaS Platform 允许启动，在 Standalone IAM 和无效模式下返回稳定 404。
- `a8788b2` 增加模式依赖的 startup/readiness 检查。静态 manifest 的 `available` 与运行时依赖的 `state/ready` 分开；`/readyz` 返回 `checks.mode_dependencies`，不支持的必需依赖在 router 暴露前 fail closed。
- 用户启用和停用操作。操作使用 `PUT /v1/admin/users/{id}`，并在成功后更新当前行。
- 客户端启用和停用操作。操作使用 `PUT /v1/admin/clients/{id}`，并在成功后更新当前行。
- 角色创建操作。操作使用 `POST /api/rbac/roles`，成功后把返回的角色加入当前列表。
- 权限创建操作。操作使用 `POST /api/rbac/permissions`，成功后把返回的权限加入当前列表。

页面在请求期间显示加载状态。接口返回空列表时显示空状态。读取失败时显示重试按钮。接口返回 403 时显示无权限状态。登录失败和写操作失败时显示接口返回的错误信息。

## 可访问性和响应式行为

- 登录表单使用 `action`、`method`、`name`、`required`、`autocomplete` 和可见标签。
- 辅助按钮声明 `type="button"`。表单提交按钮只在提交期间禁用。
- 动态状态使用 `role="status"` 和 `aria-live`。
- 用户表格和客户端表格使用标准 `table`、`thead`、`tbody`、`th scope="col"` 和可键盘聚焦的横向滚动容器。
- 控件保留可见的 `:focus-visible` 轮廓。触摸设备上的控件保持足够的点击尺寸。

## 验证证据

在 `web/` 目录执行以下命令。

```text
npm ci
npm run build
npm run test:e2e -- tests/admin-console.spec.ts --reporter=line
npm run test:e2e -- --reporter=line
```

结果如下。

- Vite TypeScript 构建通过。
- 提交 `722d140` 的模式感知 Admin/Account 页面共用 `RuntimeModePanel`，读取 `/v1/platform/mode`，展示当前模式、模块和依赖状态、不可用原因，并覆盖加载、读取失败和重试状态。模式专项 Playwright 通过 8/8（Admin 三模式 3 项、账户中心三模式 3 项、Admin 加载 1 项、账户中心失败重试 1 项）。
- Playwright Chromium 管理控制台测试通过 26/26。测试覆盖未登录页面、错误凭据、用户/客户端/应用/角色/权限/会话/身份源数据渲染、退出清理、读取失败重试、用户和客户端状态写操作、角色和权限创建、应用创建、会话撤销、身份源状态更新、会话加载和应用/会话/身份源空状态，以及对应的 403 结果。`aeb4a31` 新增应用、刷新会话和身份源的独立读取失败重试，各 1 次失败后重试成功；应用创建切片为 `af87541`，会话撤销和身份源启停切片为 `cc25394`。
- Playwright Chromium 账户中心专项测试通过 5/5。测试覆盖账户登录表单、账户资料和关联身份源渲染、解除身份源关联、修改密码、账户读取重试和拒绝凭据提示。
- Playwright Chromium 移动视口专项测试通过 2/2。
- Playwright Chromium 前端全量测试使用 `--workers=1 --trace=off` 运行，通过 49/49，包含账户恢复、账户中心、管理控制台、移动视口和模式感知页面测试。默认 trace 模式的本地运行仍可能报告 trace `ENOENT` 运行器产物错误；关闭 trace 后 49/49 是当前前端验收依据，不把该本地产物错误写成应用失败。
- 移动视口检查已覆盖登录页和控制台的 `390x844` 布局，`scrollWidth` 等于 `clientWidth`（390）。该结果是 Playwright 本地视口证据，不等同于真实 Rust 服务和发布环境浏览器验收。
- Codex Computer Use 在可见 Chrome 窗口中打开构建产物和本地 mock API。登录后显示用户列表，点击“停用 alice”后显示“用户已停用”、状态“停用”和“启用 alice”按钮。该检查验证真实窗口的布局和交互，不等同于 Rust 后端或发布环境验收。
- `b73548c` 让 Rust 服务公开提供 `/setup/admin/` 和 `/setup/account/` 的前端 shell；`ec7b032` 修复认证 middleware 与 admin registry 的边界映射；`37564d0` 新增真实 Rust 管理控制台浏览器测试。
- `dcf463d` 让 Setup 页面显示 typed `mode_manifest` 的模块和依赖状态，并用前端测试核对共享模块的“已启用”、scheduler 的“不可用”和 PostgreSQL 的“可用”状态。
- `npm run test:e2e:real` 通过 8/8，覆盖 OIDC recovery、SMTP recovery 和 Admin console 的桌面与 `390x844` 视口。该运行使用隔离的 Rust build、PostgreSQL 17、Mailpit、`healthz`/`readyz` 和清理检查；Admin console 通过真实管理员凭据加载 Rust 服务的管理页面和全部管理标签。readiness 观察为健康 `200`，停止 PostgreSQL 后返回 `503 database_not_ready`，固定宿主端口重启 PostgreSQL 后恢复 `200`。
- `0759846` 将真实 Admin console 浏览器流扩展到应用创建和角色创建。真实 Admin browser 测试在桌面与 `390x844` 项目中通过 2/2，应用和角色写入均收到 Rust 服务成功响应，服务密钥输入在创建后清除。
- 真实浏览器验收前，`cargo metadata` 输出被本地截断导致 runner 无法解析目标目录的问题已通过 `37564d0` 调整输出上限修复。Admin shell 和管理 API 曾出现的 404/403 边界问题已由 `b73548c`、`ec7b032` 修复，并由 8/8 真实 Rust 浏览器结果复核。
- `e37b478` 新增 typed `mode_manifest` 模块和依赖清单。`/setup/status` 现在展示 authentication、authorization、administration、account-center 和 applications 等共享模块；Standalone IAM 对 organization-management、resources 和 customer-support 返回 `unavailable`；SaaS/未实现能力中的 tenant-self-service、scheduler、entitlements、quota 及其 K8/K9 依赖也明确返回 `unavailable`。该清单只描述代码和路由状态，不等同于生产部署完成。
- `350ed28` 在真实 Rust runner 中核对静态前端托管：Rust 二进制返回 shell 和 web 资源，进程树中没有独立 Vite 前端进程。该检查与 `npm run test:e2e:real` 的 8/8 隔离浏览器结果共同构成本地托管验收。
- `c7d3c7f` 增加 `/v1/platform/mode` 和 `ThirdPartyUserImport` 任务目录边界。该任务在 Standalone Admin/SaaS Platform 保持现有入口，在 Standalone IAM/无效模式下于 handler 前返回稳定 404，且不会创建后台任务；K8 持久任务领取、恢复和幂等仍未实现。
- `fadfe4b` 的模式路由矩阵通过 2/2，覆盖三种模式的共享路由认证边界、Standalone IAM 禁用路由和 invalid mode fail closed。
- `ccdd6cb` 的 `readiness_fault_matrix` 非 ignored 分支通过 1/1，覆盖缺少数据库、数据库不可用、SaaS 未实现依赖和 invalid mode；健康 PostgreSQL 17 分支为 ignored 1/1，运行需要设置 `TEST_DATABASE_URL`。

## K6 需求矩阵

下表区分已实现、已有自动化证据和仍未接入的 K6 范围。模拟接口的通过结果不等同于真实 Rust 后端验收。

| K6 要求 | 当前结果 | 证据或缺口 |
| --- | --- | --- |
| 三种运行模式：Standalone Admin、Standalone IAM、SaaS Platform | 部分完成（运行时切片） | `KEYLO_MODE` 配置、三种值的校验、typed `mode_manifest`、Setup 页面模式能力展示、Standalone IAM 路由禁用和 `ThirdPartyUserImport` 任务模式限制已接入，详见 [K6 运行模式声明切片](KEYLO_K6_RUNTIME_MODES.md)。`/setup/status` 和 `/v1/platform/mode` 展示共享模块；模式路由矩阵 2/2 已覆盖共享路由认证边界、Standalone IAM 禁用路由和 invalid mode fail closed；Standalone IAM 的 organization-management、resources、customer-support 以及 K8/K9 的 scheduler、entitlements、quota 能力明确为 `unavailable`。完整三模式管理页面和生产浏览器验收仍未完成。 |
| IAM 管理页面 | 部分完成 | 控制台已有管理员登录、用户、客户端、角色和权限页面；应用创建、刷新会话撤销和身份源启停已接入本地写操作。 |
| 账户中心 | 已完成本地切片 | `/setup/account/` 已接入用户登录、账户资料、关联身份源读取/解除、密码修改、刷新、重试和退出；账户中心专项 Playwright 5/5 通过，移动视口专项包含账户中心并通过。Rust 服务已公开提供账户 shell，但真实账户 API、真实生产凭据和发布环境仍未验收。 |
| 用户写操作 | 已完成本地切片 | 用户启用/停用成功和 403 测试通过，使用 `PUT /v1/admin/users/{id}`。 |
| 客户端写操作 | 已完成本地切片 | 客户端启用/停用成功和 403 测试通过，使用 `PUT /v1/admin/clients/{id}`。 |
| 角色和权限写操作 | 已完成本地切片 | 角色创建和权限创建的成功、403 结果均有测试；角色使用 `POST /api/rbac/roles`，权限使用 `POST /api/rbac/permissions`。 |
| 应用、会话、身份源写操作 | 已完成本地切片 | 应用创建、刷新会话撤销和身份源启停的成功、403 结果均有测试；对应接口为 `POST /v1/admin/services`、`DELETE /v1/admin/refresh-sessions/{id}` 和 `PUT /v1/admin/identity-sources/{id}`。 |
| 加载、空状态、错误、重试 | 已完成本地切片 | 全局读取错误和重试、会话加载、会话/身份源空状态、应用加载/空状态以及账户中心读取重试已有测试；`aeb4a31` 新增应用、刷新会话和身份源的独立读取失败重试，管理控制台专项达到 26/26。 |
| 权限拒绝 | 已完成 mock 矩阵 | 管理数据读取、用户写入、客户端写入、角色写入、权限写入、应用创建、会话撤销和身份源状态更新的 403 测试通过；真实 PDP、真实管理员权限和撤权时效尚未验证。 |
| 路由与任务禁用策略 | 部分完成 | Standalone IAM 的显式路由禁用、`ThirdPartyUserImport` 任务模式限制和模式路由矩阵 2/2 已由 Rust 接入；`/v1/platform/mode` 返回 typed manifest，Standalone IAM/无效模式的导入入口稳定返回 404，Admin/SaaS 保持入口。`a8788b2` 的本地 startup/readiness、`readiness_fault_matrix` 非 ignored 1/1 和健康 PostgreSQL 17 ignored 1/1（需 `TEST_DATABASE_URL`）已记录，真实 runner 还验证健康 200 → 停止后 503 `database_not_ready` → 固定端口重启后 200；K8 持久任务目录、领取/恢复/幂等和完整真实路由权限矩阵仍未实现。 |
| 桌面和移动浏览器 | 已完成本地隔离验收 | `npm run test:e2e:real` 通过 8/8，真实 Admin browser 通过 2/2，覆盖 Rust 服务的 Admin console 桌面和 `390x844` 浏览器；应用创建和角色创建已在真实 Rust 服务中通过，OIDC recovery 和 SMTP recovery 同时通过。真实生产环境、生产凭据和外部 IdP/SMTP 仍未验收。 |
| 无独立 Node 运行时 | 已完成本地隔离验收 | `350ed28` 在真实 Rust runner 中核对 Rust 二进制托管 `web/dist`、返回 shell 和资源，且没有独立 Vite 前端进程。生产镜像、部署编排和生产环境 Node 进程约束仍需独立验收。 |

## 阶段审计结论

当前结果是 K6 的管理控制台和账户中心本地切片，不是 K6 阶段验收。可复核的本地证据为 `npm run build`、管理控制台 Playwright 26/26、账户中心 Playwright 5/5、移动视口专项 2/2、模式路由矩阵 2/2、`readiness_fault_matrix` 非 ignored 1/1 和健康 PostgreSQL 17 ignored 1/1（需 `TEST_DATABASE_URL`）、`--trace=off` 单 worker 前端全量 Playwright 49/49、`npm run test:e2e:real` 真实 Rust 浏览器 8/8、真实 Admin browser 写入 2/2，以及 `c7d3c7f`、`350ed28` 的模式/任务限制和 Rust 静态托管检查。真实 runner 覆盖隔离 Rust build、PostgreSQL 17、Mailpit、healthz/readyz、Admin console 桌面/移动浏览器和清理；readiness 已验证健康 200 → 停止 PostgreSQL 后 503 `database_not_ready` → 固定端口重启后 200 恢复；真实 Admin browser 还覆盖应用和角色写入。默认 trace 模式的本地执行仍受 trace `ENOENT` 运行器产物限制；该限制不影响 `--trace=off` 的 49/49 结果。阶段退出前仍需完成完整三模式管理页面、完整真实路由/权限矩阵、K8 持久任务领取/恢复/幂等，以及真实生产环境中的权限、凭据、镜像和进程边界验收。

## 未完成验收项

模拟 Playwright 和可见窗口检查仍使用本地接口模拟响应；`npm run test:e2e:real` 已在隔离 Rust 服务中通过 8/8，真实 Admin browser 写入 2/2，`c7d3c7f` 已完成 `ThirdPartyUserImport` 的模式禁用和稳定 404 检查，`350ed28` 已完成本地静态托管和无独立 Vite 进程检查，`fadfe4b` 的模式路由矩阵 2/2 和 `ccdd6cb` 的 readiness matrix 与固定端口恢复也已完成本地验收。真实生产后端、完整三模式功能页面、完整真实路由/权限矩阵、K8 持久任务领取/恢复/幂等、真实生产管理员/用户凭据、真实发布镜像、生产浏览器和生产运行时 Node 进程约束仍未完成验收。当前写操作覆盖用户、客户端启用/停用、角色和权限创建、应用创建、会话撤销、身份源启停、账户中心密码修改和身份源解除；独立应用/会话/身份源读取错误断言已经完成。权限拒绝已经由 mock 和部分真实 admin boundary 检查覆盖，但生产权限配置和生产撤权时效仍需独立验收。本记录不表示 K6 阶段完成。
