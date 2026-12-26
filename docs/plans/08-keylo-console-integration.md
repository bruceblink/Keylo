# Keylo 与 Keylo Console 统一开发计划

## 范围和验收

Keylo 后端负责 API、授权、数据和审计。Keylo Console 管理台负责浏览器交互。前端仓库为 [keylo-console](https://github.com/bruceblink/keylo-console)。两仓使用同一份[产品 API 设计](../design/01-keylo-console-api.md)和 [OpenAPI](../design/keylo.openapi.json)。阶段 02 和 03 已完成本机单实例配对验收。各项版本和检查范围见对应记录。

| 阶段 | 范围 | 退出条件 |
| --- | --- | --- |
| 02A Rust 启动检查与安装 | 后端实现 `GET /api/v1/bootstrap` 和 `POST /api/v1/installation`。检查启动条件并关闭重复安装入口。 | 规格、真实隔离数据库、端到端 HTTP 和安全测试通过。验证来源检查、重复提交和结果未知时的恢复。 |
| 02B Rust 登录与会话 | 后端实现登录、验证、组织选择和退出。 | 真实隔离数据库、端到端 HTTP 和安全测试通过。验证会话撤销、过期、来源检查和失败恢复。 |
| 02C Console 直连及联合验收 | 管理台直接使用已实现的 API。固定两仓候选版本，核查浏览器和后端的完整流程。 | 验证安装、会话、页面失败恢复和版本记录。记录实际命令、结果、运行环境和回退版本。失败时停止阶段退出。 |

02A 已在 Keylo 提交 `1d8ab07` 完成本机验收。环境使用 Rust 1.100.1 和 PostgreSQL 19 专用分支中的独立数据库。SQLx 101 至 102 迁移、全新安装、受限身份并发与回滚均已通过。重启后的 `/readyz`、旧向导互斥和限流 429/503 检查均已通过。此记录不覆盖 CI、部署或两仓联合验收。

## 阶段 02 配对验收记录

阶段 02 当时的单实例本机验收于 2026-12-26 通过。环境为 macOS arm64、Rust 1.100.1、Node.js 26.15.1 和 pnpm 12.30.1。配对版本如下。

| 项目 | 版本 |
| --- | --- |
| Keylo | `c1ad9c3af45de927ce986bed9549d4e10aadd423`，包含安装 `1d8ab07`、会话 `d1d493d` 和隔离测试数据准备 `c1ad9c3` |
| Keylo Console | `bcd108c5518aa9f4b1c573c7597a483d0990ccda` |
| OpenAPI | `1.0.0-partial`，16 个操作中已挂载 8 个。文件 SHA-256 为 `73b3198f24ae00053c97a95178db4024d3b903d75b8692248fb3fabe63483e31` |
| 数据库 | 最新迁移 `20261227080000`。空库安装和 101 至 102 至 103 升级均通过 |
| Console 静态包 | `pnpm build` 生成 `apps/admin/dist`，共 20 个文件。目录 SHA-256 为 `a7fa7c927e18ecad2ca4c7c3458d7ee36ca81e3d45e5f32e3da540dc6545b43c` |

目录摘要按相对路径升序生成。每行包含文件 SHA-256 的小写十六进制值、两个空格、相对路径和 LF。对完整 UTF-8 清单计算 SHA-256。

Keylo 执行以下检查并通过。

- `cargo fmt --all -- --check`
- `cargo clippy --workspace --all-targets -- -D warnings`
- `cargo check --locked --workspace --all-targets` 和 `cargo build --locked`
- `cargo test --locked --lib -- --test-threads=1`，427 项通过，13 项忽略
- `cargo test --locked --test keylo_console_api_spec`，13 项通过
- 在 Neon Free 专用测试分支的隔离 PostgreSQL 19 数据库中，通过 SQLx/TCP 运行 `keylo_console_installation` 和 `keylo_console_session` 的忽略测试。两个测试守卫和浏览器测试数据准备也已通过

阶段 02 的 Rust HTTP 测试验证全新安装、冲突、重启、凭据和来源检查、防伪拒绝、会话撤销与过期、限流、二次验证、组织切换和复验证明。当时尚未挂载阶段 03 的业务写入接口。

最终隔离库的只读事务使用受限运行角色核查。库中有 1 条 `console.installation` 审计、1 名合成用户、2 条有效成员关系和 0 项平台角色授权。退出后，`console_browser_sessions`、`console_browser_verifications` 和 `console_step_up_proofs` 均为 0 条。

Console 使用已有的 5173 产品服务。前台 `pnpm dev` 和后台 `pnpm dev up` 默认使用该端口。端口被占用时启动失败。代理按原路径将 `/api/v1` 转发至 `127.0.0.1:2345`。核查 `pnpm run verify --changed --plan` 后，按单实例拆分执行以下检查。

- `agent:check`、`check:static` 和定向 `pnpm run verify --scripts` 通过。旧文件 `admin-components.browser.test.tsx:262` 有 1 条既有警告
- `pnpm test` 通过 1850 项，77 项按条件跳过。开发配置 6 项、OpenAPI 对照 4 项、指定浏览器组件 10 项和模拟 E2E 18 项通过
- 真实 Playwright Chromium 无头测试 2 项通过。5173、Rust 和 PostgreSQL 19 联合验证首次安装、登录、刷新、375 像素账户操作、退出、TOTP、多组织最小权限、切换后刷新与重载，以及退出重定向
- 真实 Chrome 窗口验证中英文、键盘、桌面和 375/390 像素移动宽度，以及初始页和登录页

Console 独立测试提交 `ee228d6d802903288344f12d993dfd17a388279d` 仅补强真实浏览器用例。产品代码配对仍为 Keylo `c1ad9c3` 和 Console `bcd108c`。未登录访问 `/setup/account` 后进入 `/sign-in`，仅保留站内返回地址。密码通过后，页面要求输入验证码。TOTP 验证成功后，页面才返回个人账户。随后进入 `/setup/admin`，完成原组织与退出验证。真实用例仍为 2 项。

本轮未启动 4173 旧参考管理台，未运行其 E2E，也未运行完整的 `verify --changed`。旧 Node 服务仅供显式参考。CI、线上部署和发布尚未验收。本轮未进行压测。

阶段前回退基线为 Keylo `4cdd1f1` 和 Console `47cb227`。该组合不提供新接口。回退前核对迁移和备份，保留已提交的安装数据与审计记录。不要重新开放初始化，也不要将新接口映射到旧服务。

安装超时后先读取入口。若已为 `ready`，进入登录。若仍为 `setup_required`，核查后再提交。若为 `unavailable`，停止提交并恢复服务。安装数据已写入时不重新开放安装入口。回退服务前核查数据库迁移和已提交数据，按部署恢复流程处理。

各阶段按顺序完成。后端提供真实接口和隔离测试，前端提供对应页面与失败恢复。阶段退出需记录两仓提交、规格版本、测试结果和未验证环境。未满足退出条件时保留上一阶段可用版本，停止依赖该能力的页面发布。禁止通过前端模拟数据宣称后端验收通过。

| 阶段 | 交付和退出条件 | 失败处理与回退 |
| --- | --- | --- |
| 01 统一设计和品牌 | 确认产品术语、导航、视觉规范、首批 API 和安全规则。规格检查通过，两仓评审一致。 | 修订设计和示例，暂不启用业务页面。 |
| 02 安装与会话 | 实现初始化、登录、验证、组织选择和退出。验证一次性凭证、会话撤销、来源检查及超时恢复。 | 初始化结果未知时重新读取入口。登录失败时保持未登录。回退至未启用新入口的版本。 |
| 03 组织成员、角色与审计 | 实现邀请、接受邀请、角色读取与变更、回执和审计查询。验证组织隔离、最后管理员保护、复验、重复提交和权限撤销。 | 保留已提交审计，按原操作 ID 查询。角色冲突时刷新并重新确认。暂停写入后修复。 |
| 04 平台配置与业务 | 04A 至 04D 的 Rust 验收及 04E 的本机配对验收已完成。字典、参数、公告和工作台的验证见下方记录。 | 禁用未验收入口，保留已提交数据和审计，按变更记录恢复。 |
| 05 文件任务审批 | 定义文件访问、任务状态和审批流程。验证权限、超时、重试与恢复。 | 暂停新任务，核查在途任务，再恢复服务。 |
| 06 管理台产品化、信任和扩展 | 按[阶段 06 产品化后端实施附录](09-keylo-console-productization.md)依次补齐成熟管理台常用能力，再按模式接入 Keylo 专业信任能力与可选扩展。验证敏感操作授权、审计和模块不可用状态。 | 关闭未验收模块入口，按各模块恢复流程处理在途操作。 |
| 07 联合交付验收 | 固定两仓版本，验证打包启动、浏览器流程、权限和故障恢复。记录运行环境与证据。 | 停止联合发布，恢复经过验收的配对版本。数据变更须先核查恢复方案。 |

此计划独立于[身份与信任开发计划](KEYLO_IDENTITY_TRUST_DEVELOPMENT_PLAN.md)。T7 完整验收、K11 消费者迁移和生产部署仍按各自的验收条件及授权执行。四种运行模式描述能力配置。模块启用和主体授权必须分别检查。

## 阶段 03 执行顺序

先完成 Rust 的独立阶段，再开始 Console。新接口直接使用 `/api/v1`，不增加旧接口映射。各阶段完成验证后单独提交并推送。阶段 03 的本机配对版本和结果见下方记录。

| 阶段 | 范围和验收条件 |
| --- | --- |
| 03A | 实现成员列表、角色列表、成员角色三个只读接口。验证组织隔离、当前权限、分页、受保护分配和强 `ETag`。Console 使用同源 `/api/v1` 读取响应头。 |
| 03B | 实现角色变更、操作回执和组织审计查询。验证最后管理员保护、复验、并发版本、幂等和审计原子写入。 |
| 03C | 实现邀请和接受邀请。验证凭据交付、过期、重用、重复邀请和已有账号处理。 |
| 03D | Console 直接接入上述接口。验证页面权限、组织切换、提交和结果未知时的恢复，并完成浏览器配对验收。 |

03A 起先执行 `cargo test --locked --test keylo_console_api_spec` 和组织读取定向测试，再执行 `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo check --locked --workspace --all-targets` 和 `cargo build --locked`。真实组织隔离与授权须在授权的隔离数据库中验证。未执行的环境检查须单独记录。后续阶段按新增行为补充测试和验收命令。

阶段前回退基线为 Keylo `1680b39` 和 Console `1f82cb6`。失败时停止进入下一阶段，保留已提交数据和审计。回退前核查迁移与数据状态。新接口不转发至旧服务。

规格检查使用 `cargo test --locked --test keylo_console_api_spec`。检查通过只证明规格文件和示例满足本地断言。真实接口、浏览器与联合部署须在对应阶段另外验收。OpenAPI 的 `x-implemented-operations` 列出已挂载操作；该列表不表示验收通过。

03B 的隔离数据库测试使用 `cargo test --locked --test keylo_console_changes organization_changes_acceptance -- --ignored --exact`。测试通过受限运行角色调用产品路由，检查角色版本、最后有效管理员、并发、二次验证、幂等、回执、审计及权限撤销。运行前须由授权环境提供 `TEST_DATABASE_URL`。测试结果须绑定本阶段候选版本记录，数据库验收完成前不得进入 03C。

03C 使用 `cargo test --locked --test keylo_console_invitations organization_invitations_acceptance -- --ignored --exact`。运行前由授权环境提供 `TEST_DATABASE_URL`、`KEYLO_CONSOLE_TEST_SMTP_PORT` 和 `KEYLO_CONSOLE_TEST_MAILPIT_URL`。邮件服务须位于本机回环地址。测试只使用随机生成的 `example.test` 收件人，按收件人核对并删除本次邮件。测试覆盖交付、重放、过期、撤销、账号冲突、并发消费、权限和审计。

## 阶段 03 配对验收记录

阶段 03 本机单实例配对通过。Keylo 提交为 `4007002cd5562cefb1037de3dcd9803461707502`。03A 为 `3e25d1e`，03B 为 `b6a12a5`，03C 为 `c0a8b3d`。提交 `ee08a7e` 补充安装失败诊断。提交 `35c8486` 和 `19ed53d` 处理连接准备。最后的配置变更只调整开发构建中 Blowfish 依赖的编译优化。bcrypt 成本保持原值。

Console 配对提交为 `6b379d8ce4e4bf5cf13d26114e7eb6d41cf729c6`。组织客户端为 `253209a`，页面为 `e806e6c`，主题为 `b4d4c6a`。客户端按 OpenAPI 直接访问同源 `/api/v1`。Keylo 负责组织权限、数据隔离、复验、回执、审计和邀请交付。Console 负责表单、状态显示和恢复操作。

03D 页面覆盖成员与角色、本人权限、邀请和审计。`/` 和 `/sign-in` 可先输入登录信息。启动检查完成后才允许提交。其他需要等待的认证页在表单区域居中显示提示。管理概览、账户和登录页支持一键切换主题。

OpenAPI 版本为 `1.0.0`。16 个操作均已挂载。规格包含 37 个数据结构。解析共享响应引用后完成 76 次示例校验。文件 SHA-256 为 `bbda4299d84fa7547afa0b3082e665c997bcbe71908f7d34422340029559c112`。当前共有 105 个 SQL 迁移文件，最新版本为 `20261227100000`。合成数据从 103 升级至 104 和 105 已通过。104 和 105 各自的重复执行与事务回滚检查均通过。

本机使用 macOS Apple Silicon 和 Rust stable 1.100.1。Keylo `4007002` 的格式、严格 Clippy、检查和构建通过。可按下列命令复核。

- `cargo fmt --all -- --check`
- `cargo clippy --workspace --all-targets -- -D warnings`
- `cargo check --locked --workspace --all-targets` 和 `cargo build --locked`
- `cargo test --locked --lib -- --test-threads=1`，453 项通过，13 项忽略
- `cargo test --locked --test keylo_console_api_spec`，19 项通过。路由检查 66 项通过

本轮使用本机 Docker PostgreSQL。macOS 单实例访问 `localhost:5173`，代理转发到 Rust `127.0.0.1:2345`。数据库使用 `postgres:17-alpine` 17.12，监听 `127.0.0.1:55432`。测试使用非所有者的受限运行角色 `keylo_runtime`。105 个迁移已成功执行。六组 SQLx 限权集成测试均已通过。没有残留的临时数据库和角色。此前 Neon PostgreSQL 19 的结果仅作历史记录。可按下列命令复核，使用 `--ignored --test-threads=1` 执行默认忽略的测试。

- `cargo test --locked --test keylo_console_installation -- --ignored --test-threads=1`
- `cargo test --locked --test keylo_console_session -- --ignored --test-threads=1`
- `cargo test --locked --test keylo_console_organization -- --ignored --test-threads=1`
- `cargo test --locked --test keylo_console_changes -- --ignored --test-threads=1`
- `cargo test --locked --test keylo_console_invitations -- --ignored --test-threads=1`
- `cargo test --locked --test keylo_console_pool_recovery -- --ignored --test-threads=1`

并发安装曾一次返回 201 和 503。预期为 201 和 409。补充脱敏诊断后，保留原断言复跑两次均通过。首次失败原因尚未确定。

邀请测试使用本机 Docker Mailpit 镜像 `axllent/mailpit:v1.21.8`。回环 SMTP 端口为 11026，HTTP 端口为 18026。测试使用合成收件人。测试邮件已清理。

Console 的 `pnpm test --maxWorkers=4` 通过 1897 项，跳过 77 项。管理台的 `pnpm --filter @likanug-console/admin test:browser` 通过 68 项，`pnpm --filter @likanug-console/admin test:e2e:keylo` 通过 63 项模拟场景。`pnpm build` 通过。静态包 `apps/admin/dist` 共 28 个文件，含 13 个脚本。14 个本地引用有效。按相对路径排序的文件 SHA-256 清单摘要为 `af49a06cfc66eb2883ccc98b309f946d797c7c5586af689a8d57bfc08e7624ca`。清单格式沿用阶段 02 的规则。

七条真实浏览器场景在本机通过。Keylo `19ed53d` 已验证首次安装、登录退出、多组织切换和邀请加入。Keylo `4007002` 重新构建后验证正常授权和撤权。最后管理员变更返回 409，未修改角色绑定，未发起复验，保存失败回执和审计。邮件失败处理通过。浏览器丢弃真实邀请响应后，只按原操作 ID 查询回执。Mailpit 已恢复。未完成操作、缺失审计、残余会话、临时数据库和角色均为 0。合成联调库保留。

在 Keylo 根目录可用 `cargo test --locked --test real_keylo_console_browser_fixture -- --test-threads=1` 复核测试数据准备检查。2 项通过，1 项默认忽略。首次安装后，使用 `cargo test --locked --test real_keylo_console_browser_fixture prepare_keylo_console_browser_fixture -- --ignored --exact --test-threads=1` 设置独立测试账号。需要管理员和成员合成身份及独立 TOTP。等待新验证码窗口的时间不计入登录请求耗时。不要记录凭据。

在 Console 的 `apps/admin` 内，使用已提供合成数据、`KEYLO_E2E_REAL=1` 和本机地址的专用环境。按顺序用 `--grep` 选择 `real installation and session`、`real multi-organization verification`、`real organization`、`real grant`、`real revoke`、`real failure`、`real audit`。首次安装后先准备上述测试账号，再运行其余场景。最后两项仅停止专用 Mailpit，结束后务必恢复。

`pnpm exec playwright test --config playwright.keylo.config.ts --project=real --grep 'real organization' --workers=1 --retries=0 --trace=off`

本机同一账号的登录请求 `POST /api/v1/session` 返回 202。单次耗时由 676 毫秒降至 211 至 223 毫秒。该记录不代表压测结果或 P95。

`35c8486` 修复空池连接准备后，浏览器联调曾在邀请返回 201 后整页重载时遇到入口 GET 返回 503。此前受限运行身份的 PostgreSQL 19 测试复现了唯一连接被借用、连接池仍有扩容余量、第二个连接初始化需要 1.1 秒的情况。修复前测试失败。通过来源检查且使用 PostgreSQL 的入口请求在无空闲连接、连接池仍有容量时，使用原有的 5 秒预算准备连接。测试重跑通过。现有证据不能确定该次 503 的唯一原因。

连接池测试覆盖空池、部分占用、满池、关闭连接池、来源拒绝和 429 的实际计数。允许来源的首次入口请求返回 200，第二次请求返回 429。来源被拒绝时不准备连接。满池或关闭时仍返回 503。本轮结果不代表所有 503 都由连接准备引起。

空池准备连接最多等待 5 秒。安全限流事务获取连接的 1 秒限制独立执行。SQLx 0.9.1 使用隐藏的 `return_to_pool` 方法。升级 SQLx 时须重新验证连接归还和冷启动行为。本次结果不保证所有运行环境均可用。

阶段 03D 失败时保留已提交的数据和审计。写入结果未知时按原操作 ID 查询回执。428 要求复验时，使用原操作 ID、正文和版本重试。412 表示版本变化，需重新读取并由用户确认。409 须区分最后管理员保护和操作 ID 冲突。410 表示回执过期，先核查状态和审计，停止自动重试。回退前核对迁移和备份。新接口不转发到旧服务。未发布、未部署，未运行 CI 或压测。模式组合与联合包验收不在本轮范围。

## 阶段 04 执行顺序

阶段 04 先完成 Rust API，再由 Console 直接接入。产品接口统一使用 `/api/v1`，不提供旧接口映射。04A 使用 OpenAPI `1.1.0`。各步先补充规格和正反例，再实现接口。阶段 04 的本机配对结果见 04E。

### 04A 字典和公共权限

本步实现独立平台权限、平台审计、平台和组织字典管理，以及两种公开读取。会话分别返回 `platform_permissions` 和当前组织的 `permissions`。平台身份可以没有组织。组织管理员不自动获得平台权限。写入检查当前权限、完整正文、操作 ID、版本和二次验证，并保存对应范围的审计。

验收须验证平台与组织隔离、模式和模块限制、有效成员公开读取、字典输入边界、公开字段过滤、稳定分页、重复编码、版本冲突、幂等重放和操作回执。使用本机 Docker PostgreSQL 和受限运行角色验证真实 API。执行 `cargo test --locked --test keylo_console_api_spec`、`cargo test --locked --test keylo_console_dictionaries dictionaries_acceptance -- --ignored --exact --test-threads=1`、`cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo check --locked --workspace --all-targets` 和 `cargo build --locked`。验收记录须列出真实数据库测试的命令和结果。

回退时停止新字典写入，保留已提交的字典、回执和审计。回退前核查迁移和备份。结果未知时先查询原操作 ID，版本冲突时重新读取并由用户确认。

04A 已在本机 Docker PostgreSQL 17.12 的受限运行角色下完成 7 组集成测试。Keylo 候选提交为 `7f7b4c7`。测试清理修复为 `dd9675e`。Rust 库测试 456 项、规格测试 24 项、路由检查 66 项和浏览器数据检查 2 项通过。OpenAPI 规格含 27 个操作和 47 个数据结构。解析共享引用后完成 136 次示例检查。该记录仅覆盖 04A 的本机验收。

### 04B 有类型的参数

本步定义平台和组织参数列表、详情与更新接口。参数限于工作台欢迎信息、公告数量上限和活动显示开关。初始值分别为空串、5 和 true。平台决定组织是否可以覆盖。禁用时保留组织值，重新允许后恢复生效。组织使用 null 清除覆盖。部署密钥和平台安全配置不通过这些接口读写。

验收须验证类型和范围校验、禁止覆盖、组织隔离、版本冲突、二次验证、幂等和审计。执行 `cargo test --locked --test keylo_console_api_spec`、参数定向测试、真实数据库测试，以及 04A 的格式、Clippy、检查和构建命令。记录实际命令与结果。

回退时停止参数写入，保留平台默认值和组织覆盖记录。核查依赖该参数的运行状态，再按版本恢复已确认的值。

04B 已在 Keylo `01be0b1` 完成本机验收。使用本机 PostgreSQL 执行 `cargo test --locked --offline --test keylo_console_parameters --test keylo_console_dictionaries --test keylo_console_installation -- --ignored --test-threads=1`，参数、字典和安装测试通过。Rust 库测试 460 项、规格测试 29 项、路由检查 66 项和旧浏览器数据准备检查 2 项通过。OpenAPI 含 33 个操作和 59 个数据结构。解析共享引用后完成 170 次示例检查。

### 04C 公告

本步实现平台和组织公告的管理与读者接口。管理权限分别控制读取、草稿写入和状态变化。读者可见范围由受众、发布状态和有效期决定。组织读者列表合并当前组织和平台的可见公告。

验收须验证状态变更权限、受众隔离、有效期边界、撤回后不可见、归档限制、幂等和审计。UTC 时间最多保留 6 位小数。过期公告不能发布。审计不保存标题和正文。

04C 已在 Keylo `e0dacfe` 完成本机验收。Rust 库测试 462 项通过，13 项忽略。规格测试 33 项和路由检查 66 项通过。OpenAPI 含 45 个操作和 72 个数据结构。解析共享引用后完成 252 次示例检查。

使用 Docker PostgreSQL 17.12 执行 `cargo test --offline --locked --test keylo_console_announcements --test keylo_console_parameters --test keylo_console_dictionaries --test keylo_console_installation -- --ignored --test-threads=1`，四组测试通过。专用测试库和角色清理后残留数为 0。

回退时停止发布，核查当前可见公告和审计。保留草稿及已发生的状态变更。需要停止展示时使用有权执行的撤回操作。

### 04D 工作台

本步实现平台和组织工作台。平台工作台允许已登录用户读取。组织工作台仅允许当前选中组织的有效成员读取。两者均要求启用 `resources` 和 `organization-management`。路径组织不符或不可见时返回 404。

后端在一次 REPEATABLE READ 事务内读取当前授权、参数、可见公告、计数和本人活动。依赖不可用时整体返回 503。工作台按生效参数返回欢迎消息和公告数量上限。欢迎消息为空时由界面本地化。计数仅在具有对应读取权限时返回。

本人活动最多返回 5 条，按时间和 ID 倒序。关闭活动显示时返回空数组。活动须符合当前范围和资源读取权限。成员角色变动和邀请创建分别检查对应权限。邀请接受、安装和他人事件不返回。

验收须验证无组织的平台身份、组织切换、权限撤销、计数省略、活动和公告上限、空数据和依赖失败时的响应。执行 `cargo test --locked --test keylo_console_api_spec`、工作台定向测试、真实数据库测试，以及 04A 的格式、Clippy、检查和构建命令。记录实际命令与结果。

04D 已完成本机 Rust 验收。API 功能提交为 `992f0219253b909890aebf5db899378768d4693b`。被测提交为 `04024d2450db3abb6068e13edc85c828b2d02bfb`。两个提交的运行时代码相同，后者增加浏览器合成账号辅助。

本机使用 macOS arm64、Rust 1.100.1 和 Docker PostgreSQL 17.12。数据库监听 `127.0.0.1:55432`。Mailpit 的 SMTP 和 HTTP 端口分别为 11026 和 18026。OpenAPI 版本为 `1.1.0`，包含 47 个操作和 79 个数据结构。文件 SHA-256 为 `90750db11afaa4a6794a661d1f4e47985390ce27fd5614c6ea8364d161a8dc80`。

以下检查通过。

- `cargo fmt --all -- --check`
- `cargo clippy --workspace --all-targets -- -D warnings`
- `cargo check --locked --workspace --all-targets` 和 `cargo build --locked`
- `cargo test --locked --lib -- --test-threads=1`，463 项通过，13 项忽略
- `cargo test --locked --test keylo_console_api_spec`，37 项通过。路由相关检查 66 项通过
- 浏览器合成账号辅助的守卫检查 2 项和 3 项分别通过

在本机 Docker 服务上执行下列 SQLx 集成测试。10 组测试实际通过。清理后临时数据库和角色的残留数均为 0。

```bash
cargo test --offline --locked --test keylo_console_announcements --test keylo_console_changes --test keylo_console_dictionaries --test keylo_console_installation --test keylo_console_invitations --test keylo_console_organization --test keylo_console_parameters --test keylo_console_pool_recovery --test keylo_console_session --test keylo_console_workbench -- --ignored --test-threads=1
```

此记录仅覆盖 04D 的本机 Rust 验收。04E 的 Console 配对验收、CI 和部署结果须单独记录。

回退时停止启用未验收的工作台入口。保留各业务资源原有权限和数据。依赖失败时不得使用跨组织缓存补齐响应。

### 04E Console 直连与本机验收

Console 按同一份 OpenAPI 直接接入字典、参数、公告和工作台。使用本机 Docker 数据库和真实 Rust 服务。固定两仓候选提交，记录数据库版本、端口、运行角色和浏览器环境。

验收须验证平台和组织页面权限、组织切换、完整表单、二次验证、版本冲突、操作回执和结果未知时的恢复。检查 Docker 服务状态、健康、监听端口和实际数据库连接。Keylo 执行 04A 的命令及各阶段真实数据库测试。Console 执行静态检查、构建、定向测试和真实浏览器测试。下方记录两仓提交、实际结果和未验证环境。

04E 本机配对验收通过。Console 代码提交为 `e47bd65ece1edb9507952d2bcc2fc5fff3df149d`。Keylo 被测提交为 `04024d2450db3abb6068e13edc85c828b2d02bfb`，运行实现为 `992f0219253b909890aebf5db899378768d4693b`。Console 新接入 31 个操作。OpenAPI `1.1.0` 含 47 个操作和 79 个数据结构，SHA-256 为 `90750db11afaa4a6794a661d1f4e47985390ce27fd5614c6ea8364d161a8dc80`。

本机使用 macOS arm64、Rust 1.100.1、Node.js 26.15.1、pnpm 12.30.1、Playwright 1.66.1 和 Chromium 161.0.8219.4。浏览器访问 `localhost:5173`，Console 将请求转发到 `127.0.0.1:2345`。Rust 使用 Docker `postgres:17-alpine` 17.12，监听 `127.0.0.1:55432`。SQLx 通过 TCP 使用非属主且无 `BYPASSRLS` 的运行角色。数据库执行 109 个迁移，最新版本为 `20261227130000`。Mailpit v1.21.8 的 SMTP 和 HTTP 端口分别为 11026 和 18026。

Console 的 `pnpm run check:static`、`pnpm run agent:check` 和 `pnpm build` 通过。1,952 项单测、63 项接口约定 E2E 和 68 项浏览器组件测试通过。Lint 仅报告已有的 `admin-components.browser.test.tsx:262` 一条警告。

静态产物 `apps/admin/dist` 共 38 个文件。按相对 POSIX 路径排序，每行写入文件 SHA-256、两个空格、路径和 LF。对完整清单计算 SHA-256，结果为 `264c6917a8883e2707c4e0c453b6c315d62d466871a2d61f3587036c92272879`。

真实安装与登录 1 项通过。真实浏览器的 platform、organization、member、mfa 四项分别运行并通过。最终合成测试数据覆盖字典、参数、公告、工作台、平台与组织权限、组织切换、`ETag` 冲突 412、写入响应丢失后的回执查询、TOTP、移动端和语言切换。数据准备使用独立数据库和 [浏览器业务测试辅助](../../tests/real_keylo_console_business_fixture.rs)中的 `prepare_keylo_console_business_fixture`。该测试须显式启用。

在 Console 的 `apps/admin` 目录可按以下命令选择四项业务测试。原验收逐项执行。

```bash
KEYLO_E2E_REAL=1 KEYLO_E2E_BASE_URL=http://localhost:5173 PLAYWRIGHT_CHANNEL=chromium pnpm exec playwright test --config playwright.keylo.config.ts --project=real --grep 'real business (platform|organization|member|mfa)' --workers=1 --retries=0 --trace=off --headed --reporter=line
```

[04D Rust 验收记录](#04d-工作台)列出 10 组已通过的 Docker SQLx 集成测试及命令。此次结果覆盖上述配对版本。生产部署、CI 和人工桌面操作尚未验证。本轮未进行压测。

回退时停止联合发布，恢复上一组已验收的配对版本。先核查数据库迁移、在途写入和备份。保留已提交的数据与审计。未通过时不将模拟数据或仅启动成功记为配对验收通过。

## 阶段 05 执行顺序

先完成每一步的 Rust 验收，再进入下一步。组织任务须独立检查当前组织、申请人和业务权限，并隔离任务及结果文件。Console 在 05D 直接接入 `/api/v1`，不映射旧接口。

| 步骤 | 范围与验收条件 |
| --- | --- |
| 05A 组织文件 | 实现上传、列表、详情和下载四个接口。分别使用 `organization.files.read`、`organization.files.write` 和 `organization.files.download`。仅接受不超过 1 MiB 的 UTF-8 `.txt` 和 `.csv`。浏览器写入检查来源与防伪令牌，敏感操作按要求完成二次验证。文件、操作回执与审计在同一事务保存。下载重新检查权限，以附件返回原始字节。CSV 的业务字段由导入层校验。文件保留、清理和个人文件留待后续定义。 |
| 05B 组织任务与导入导出 | 先用组织单字典 CSV 导出验证任务状态、领取、取消、权限、结果文件和失败恢复。再实现导入等后续业务。创建、执行、查询和下载分别核验当前权限。任务处理须防止过期领取者发布结果。 |
| 05C 审批 | 定义审批流程、申请、待办和决定。验证职责分离、版本变化、超时和执行失败。执行前重新检查业务权限与资源状态。 |
| 05D Console 配对 | Console 直接接入文件、任务和审批接口。使用本机 Docker PostgreSQL 和单一 Console 实例完成真实浏览器测试，记录配对提交、结果和未验证项。 |

### 05A 验收与回退

执行以下检查。数据库集成测试须使用隔离的本机 PostgreSQL 和受限运行角色。

```bash
cargo fmt --all -- --check
cargo clippy --offline --locked --workspace --all-targets -- -D warnings
cargo check --offline --locked --workspace --all-targets
cargo build --offline --locked
cargo test --offline --locked --test keylo_console_api_spec
cargo test --offline --locked --test keylo_console_files -- --ignored --test-threads=1
```

05A 的 Rust 本机验收已通过。环境为 macOS arm64、Rust 1.100.1 和 Docker `postgres:17-alpine` 17.12。PostgreSQL 监听 `127.0.0.1:55432`。SQLx 使用非属主、无 `superuser` 和 `BYPASSRLS` 权限的运行角色。Mailpit 的 SMTP 和 HTTP 端口分别为 11026 和 18026。OpenAPI `1.2.0` 含 51 个操作和 85 个数据结构，文件 SHA-256 为 `46b513e2304f5db86fb788452b18c447db5119d48587f28b2973bf4b71f912d0`。

上方格式、检查、严格 Clippy 和 API 规格测试均通过。最终候选的构建通过。`cargo test --offline --locked --lib -- --test-threads=1` 有 466 项通过，13 项忽略。API 规格测试有 39 项通过。文件及公告、操作回执、字典、安装、邀请、组织、参数、连接池恢复、会话和工作台共 11 组 SQLx 集成测试均已显式运行并通过。隔离数据库和角色的残留数为 0。

迁移已在本机数据库完成单独核查。使用 `04024d2` 对应的旧二进制建立 109 个迁移的数据库，再升级至 110 个迁移，最新版本为 `20261227140000`。该迁移的事务回滚和两次重复执行均通过。旧字典、审计和回执均保留，临时数据库与角色已清理。

本次验收覆盖 05A Rust 接口及数据库。生产环境和 05D Console 配对尚未验收。现有 04E 配对实例继续使用 5173 连接 2345。新增权限与页面在 05D 同步后再切换运行实例。

回退时先停止新文件写入，保留已存文件、回执和审计。切换前核查旧运行版本能否读取迁移后的数据库。需要恢复备份时先在独立环境验证数据恢复范围。

### 05B.1 组织字典 CSV 导出

先实现单个组织字典的导出任务。申请人读取字典后，使用该版本的 ETag 提交任务。后台领取排队任务，重新检查申请人、组织和字典权限及版本。成功时保存 CSV 和任务状态。取消仅适用于排队中的任务。处理超时后可重新领取，三次机会用尽时记录失败原因。结果下载须检查当前组织、申请人和权限。

验收覆盖提交重放、版本变化、权限撤销、二次验证、取消与领取竞争、过期处理者和新处理者的结果隔离、下载头和 CSV 内容。结果不出现在组织文件列表。CSV 文本格式见[组织字典导出任务](../design/01-keylo-console-api.md#组织字典导出任务)。

```bash
cargo fmt --all -- --check
cargo clippy --offline --locked --workspace --all-targets -- -D warnings
cargo check --offline --locked --workspace --all-targets
cargo build --offline --locked
cargo test --offline --locked --test keylo_console_api_spec
cargo test --offline --locked --test keylo_console_export_jobs -- --ignored --test-threads=1
```

05B.1 的 Rust 本机验收已通过。环境为 macOS arm64、Rust 1.100.1 和 Docker `postgres:17-alpine` 17.12。PostgreSQL 监听 `127.0.0.1:55432`。Mailpit 的 SMTP 和 HTTP 端口分别为 11026 和 18026。SQLx 使用非属主、`NOSUPERUSER` 和 `NOBYPASSRLS` 的运行角色。OpenAPI `1.3.0` 含 56 个操作和 90 个数据结构，文件 SHA-256 为 `61a17b12038bf62ea55a59ba709496c352277b60986cd105a0cdfc9d104d4a54`。

上方格式、全目标检查、严格 Clippy 和构建均通过。库单测 468 项通过，13 项忽略。API 规格检查 41 项通过。最终候选的导出专项与原有 11 组接口测试，同一轮共 12 组通过。导出专项覆盖后台启停、过期处理者无法发布、两个处理者竞争领取、次数用尽、权限和组织范围、版本变化、二次验证、取消、幂等、CSV 内容及下载响应。

使用 `18b7f92` 对应二进制建立 110 项迁移的数据库，最终候选升级至 111 项，最新版本为 `20261227150000`。新迁移的事务回滚和两次重复执行均通过。旧字典、回执、审计和组织文件均保留。临时数据库与角色的残留数为 0。

现有 04E 配对实例继续使用 5173 连接 2345。05B.2 的 CSV 导入和 05D 的 Console 页面配对尚未完成。CI 和生产环境尚未验收。

回退时先停止新任务提交并等待后台处理结束。保留任务、结果和审计。切换前检查旧运行版本能否读取迁移后的数据库。恢复备份前先在独立环境核查恢复范围。

### 05B.2 组织字典 CSV 导入

管理员上传组织 CSV 文件，读取目标字典后按其强 ETag 预检。预检返回字典摘要、增删改项数量和共有项顺序变化。用户确认后提交任务。提交使用原目标版本、文件 ID 和操作 ID，按要求完成二次验证。后台重新检查权限、文件和版本，并在同一事务更新字典、审计和任务状态。

导入需要字典导入、读取、写入以及文件读取、下载权限。文件只允许来自当前组织。CSV 使用导出格式的九列和可逆文本前缀。错误文件返回固定诊断和可用的记录号。任务领取过期、权限撤销、版本变化或审计失败时不得留下部分业务写入。

验收使用真实导出结果，经组织文件上传、预检、确认、后台处理后逐字段核对原值与顺序。覆盖空字典、非法文件、跨组织访问、版本变化、权限撤销、操作重放和事务失败恢复。执行以下检查

```bash
cargo fmt --all -- --check
cargo clippy --offline --locked --workspace --all-targets -- -D warnings
cargo check --offline --locked --workspace --all-targets
cargo build --offline --locked
cargo test --offline --locked --test keylo_console_api_spec
cargo test --offline --locked --test keylo_console_import_jobs -- --ignored --test-threads=1
```

迁移将内部导出任务表改名为字典任务表，并保留历史导出任务和结果。切换前暂停旧后台实例和任务写入，核查旧二进制对升级后数据库的运行范围。回退前先在隔离库验证恢复方案。当前不执行生产切换。

05B.2 的 Rust 本机验收已通过。环境为 macOS arm64、Rust 1.100.1 和 Docker `postgres:17-alpine` 17.12。PostgreSQL 监听 `127.0.0.1:55432`。SQLx 使用非属主、`NOSUPERUSER` 和 `NOBYPASSRLS` 的运行角色。OpenAPI `1.4.0` 含 57 个操作和 93 个数据结构，文件 SHA-256 为 `af1672e7073552229fd246b0bc6ca0eec82ec84f97a6377afe13370614eea45a`。

上方格式、全目标检查、严格 Clippy 和最终构建均通过。库单测 470 项通过，13 项忽略。API 规格检查 42 项通过。Docker 导入专项 2 项通过。最终 Debug 候选同一轮 Docker 验收共 13 个测试目标，14 项全部通过。隔离数据库和角色的前后计数均为 0。测试覆盖真实导出、文件上传、预检、确认和逐字段回读，包含空字典、任务类型和申请人范围、五项权限逐项撤销、二次验证文件绑定及陈旧版本。审计失败时字典和任务状态一同回滚，重领后成功完成。

使用 `6f81582` 对应二进制建立 111 项迁移的隔离数据库，最终候选升级至 112 项，最新版本为 `20261227160000`。迁移事务回滚和两次重复执行均通过。旧排队及已完成导出任务、已有结果、05A 文件和此前数据均保留。

现有 04E 配对实例继续使用 5173 连接 2345，尚未切换。05C 审批、05D Console 页面配对、CI 和生产环境尚未验收。

### 05C.1 组织公告发布审批

先完成一个组织公告发布流程。组织管理员指定一名有效审批人，保存草稿并发布流程版本。流程默认停用。发布后新增不可变版本，停用后已有申请继续使用原版本。

申请人提交公告的强 ETag 和操作 ID。另一名具备审批权限和公告读取权限的成员处理待办。驳回须填写说明。申请人可撤回待审批申请。审批通过后，申请人执行发布。申请有效期取提交后 24 小时与公告截止时间中的较早者。

启用流程时组织公告直接发布返回 409。停用后，同版本公告仍有未过期的待审批或已批准未执行申请时，直接发布继续返回 409。其它无在途申请的公告可按原流程发布。平台公告保持原规则。

验收需核对流程版本、申请人和审批人分离、跨组织访问、权限撤销、重复决定和幂等重试。待办仅列当前审批人尚未超时的待审批申请。验证撤回、超时、公告版本变化、成功发布及审计失败后的事务回滚和重试。

```bash
cargo fmt --all -- --check
cargo clippy --offline --locked --workspace --all-targets -- -D warnings
cargo check --offline --locked --workspace --all-targets
cargo build --offline --locked
cargo test --offline --locked --test keylo_console_api_spec
cargo test --offline --locked --test keylo_console_approvals -- --ignored --test-threads=1
```

数据库验收使用隔离的本机 Docker PostgreSQL 和受限运行角色。回退前暂停审批写入和超时处理，保留审批、公告、回执和审计。切换前核查旧版本对新迁移的运行范围。05D 再接入 Console 页面并完成配对浏览器验收。

05C.1 的 Rust 本机验收已通过。环境为 macOS arm64、Rust 1.100.1 和 Docker `postgres:17-alpine` 17.12。PostgreSQL 监听 `127.0.0.1:55432`。SQLx 使用非属主、`NOSUPERUSER` 和 `NOBYPASSRLS` 的运行角色。OpenAPI `1.5.0` 含 67 个操作和 103 个数据结构，文件 SHA-256 为 `fb318f8ee506463158afc63f6b7a24b92d95502850218105e8607f960f58c42c`。

上方格式、全目标检查、严格 Clippy 和最终构建均通过。库单测 470 项通过，13 项忽略。API 规格检查 44 项通过。最终候选的审批专项与原有接口测试共 14 组、15 项通过。审批测试覆盖启用和停用、在途申请、职责分离、权限撤销、跨组织访问、并发决定、操作重放、到期和公告版本变化。测试还核对成功发布、超时审计，以及审计失败时事务回滚和重试。隔离数据库和角色的残留数为 0。

本机迁移核查将隔离数据库从 112 项升级至 113 项，最新版本为 `20261227170000`。迁移事务回滚和两次重复执行均通过，已有记录保留。

现有 04E 配对实例继续使用 5173 连接 2345，状态探针返回 200。05D 尚未切换到新增审批接口和页面。此次验收未覆盖 CI、生产环境或 05D 的浏览器配对。

### 2026-12-26：阶段 05D 最新版本有界面浏览器复验

本次复验独立于先前无界面浏览器记录。实际被测 Keylo 提交为 [`8fd2ee418f3b1b395feb1dc4011f6df0e3d109ea`](https://github.com/bruceblink/Keylo/commit/8fd2ee418f3b1b395feb1dc4011f6df0e3d109ea)，Keylo Console 提交为 [`43352fa7f1225579b82b85afe6c9956de5df61e0`](https://github.com/bruceblink/keylo-console/commit/43352fa7f1225579b82b85afe6c9956de5df61e0)。OpenAPI 1.5.0，文件 SHA-256 为 `fb318f8ee506463158afc63f6b7a24b92d95502850218105e8607f960f58c42c`，67 个操作、103 个数据结构。实际解析产品路由注册表与 OpenAPI 的操作 ID、方法和路径，67/67 完全一致。

前端使用 macOS ARM64、Node.js 26.15.1、pnpm 12.30.1、Playwright 1.66.1 和**真实有界面 Chromium 161.0.8219.4**。独立工作副本执行 `pnpm install --frozen-lockfile` 通过。后端在 Linux ARM64 隔离构建容器中使用 Rust 1.100.1 执行 release 构建，通过仓库固定 Cargo.lock，不复用旧目标二进制。实际后端二进制 SHA-256 为 `00b64f72c9086bc0015d90f99e809847fbae092e022ad01aea213a51312fe49a`；业务准备测试二进制 SHA-256 为 `f697805ca85771c83e69ea2a288f104131ea1fffb0ff3a03fe1ae235bed79d7f`。

数据库使用独立 Docker `postgres:17-alpine` 17.12 新实例，随机合成库名遵循 `keylo04_` 加 32 位十六进制规则。PostgreSQL、后端及业务准备程序共享专用 Docker 网络命名空间，数据库只监听该命名空间内的 `127.0.0.1:55432`，原测试地址和库名校验未修改。宿主只映射一个新分配的回环端口供独立 Vite 代理使用；Vite 使用另一新回环端口，通过 `KEYLO_API_ORIGIN` 和 `KEYLO_E2E_BASE_URL` 固定配对地址。没有使用已有宿主服务、数据库或真实账号。

迁移身份按仓库 Compose 的初始化定义使用专用数据库超级用户，仅执行迁移；运行身份不使用该权限。实际 SQLx 连接和迁移记录核对通过，113 项成功，最高版本 `20261227170000`。运行角色为非数据库属主、`NOSUPERUSER`、`NOBYPASSRLS`。安装前使用健康与初始化接口检查，安装完成后真实 readiness 返回成功。全部凭据与多因素种子仅为专用合成数据，在测试进程内提供。

Keylo 构建及业务准备命令如下。业务准备必须在真实浏览器安装成功后执行，不复用失败数据库。

```bash
cargo build --release --locked --bin keylo
cargo test --release --locked --test real_keylo_console_business_fixture --no-run
cargo test --release --locked --test real_keylo_console_business_fixture \
  prepare_keylo_console_business_fixture -- --ignored --exact
```

本次第三条命令由已编译的对应测试二进制直接执行，结果 1 项通过（0.54 秒）。Console 在 `apps/admin` 下使用 `KEYLO_E2E_REAL=1`、`PLAYWRIGHT_CHANNEL=chromium` 和对应合成账号，按顺序运行以下三项，均退出 0，无重试或跳过：

```bash
pnpm exec playwright test -c playwright.keylo.config.ts --project=real \
  --grep 'real installation and session' --headed --workers=1 --retries=0 --trace=off
pnpm exec playwright test -c playwright.keylo.config.ts --project=real \
  --grep 'real business approvals' --headed --workers=1 --retries=0 --trace=off
pnpm exec playwright test -c playwright.keylo.config.ts --project=real \
  --grep 'real business files and jobs' --headed --workers=1 --retries=0 --trace=off
```

- 安装与会话 1/1 通过，测试耗时 1.4 秒；覆盖安装、登录、会话刷新、个人账户、窄屏导航及退出。
- 审批 1/1 通过，测试耗时约 1.1 分钟；覆盖指定审批人、草稿保存、流程发布、直接发布拒绝、提交、真实多因素验证、审批人批准、申请人执行以及流程停用。
- 文件与任务 1/1 通过，测试耗时 10.2 秒；覆盖 CSV 文件上传、字典导入预检、确认、结果核对、导出下载和普通成员访问拒绝。

最终单次配对中三项真实有界面测试全部通过。早期准备尝试分别因容器临时目录不可执行、迁移身份误用、安装前 readiness 尚未完成及组织名称未满足原测试程序的固定前置条件而停止；均未通过修改业务测试或放宽断言处理，失败库全部弃用。本次最终测试结束后专用容器和网络清理核查均为零残留。此次只覆盖上述本机隔离配对范围，不等同完整 Compose 部署、生产、发布、全量 CI 或性能压测，不包括阶段 06 功能实现。
