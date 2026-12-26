# Keylo 与 Keylo Console 统一开发计划

## 范围和验收

Keylo 后端负责 API、授权、数据和审计。Keylo Console 管理台负责浏览器交互。前端仓库为 [keylo-console](https://github.com/bruceblink/keylo-console)。两仓使用同一份[产品 API 设计](../design/01-keylo-console-api.md)和 [OpenAPI](../design/keylo.openapi.json)。当前按 02A、02B、02C 顺序推进阶段 02。各项验收结果须按实际运行证据记录。

| 阶段 | 范围 | 退出条件 |
| --- | --- | --- |
| 02A Rust 启动检查与安装 | 后端实现 `GET /api/v1/bootstrap` 和 `POST /api/v1/installation`。检查启动条件并关闭重复安装入口。 | 规格、真实隔离数据库、端到端 HTTP 和安全测试通过。验证来源检查、重复提交和结果未知时的恢复。 |
| 02B Rust 登录与会话 | 后端实现登录、验证、组织选择和退出。 | 真实隔离数据库、端到端 HTTP 和安全测试通过。验证会话撤销、过期、来源检查和失败恢复。 |
| 02C Console 直连及联合验收 | 管理台直接使用已实现的 API。固定两仓候选版本，核查浏览器和后端的完整流程。 | 验证安装、会话、页面失败恢复和版本记录。记录实际命令、结果、运行环境和回退版本。失败时停止阶段退出。 |

02A 已在 Keylo 提交 `1d8ab07` 完成本机验收。环境使用 Rust 1.100.1 和 PostgreSQL 19 专用分支中的独立数据库。SQLx 101 至 102 迁移、全新安装、受限身份并发与回滚均已通过。重启后的 `/readyz`、旧向导互斥和限流 429/503 检查均已通过。此记录不覆盖 CI、部署或两仓联合验收。

## 阶段 02 配对验收记录

2026-12-26 的单实例本机验收通过。环境为 macOS arm64、Rust 1.100.1、Node.js 26.15.1 和 pnpm 12.30.1。配对版本如下。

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

Rust HTTP 测试验证全新安装、冲突、重启、凭据和来源检查、防伪拒绝、会话撤销与过期、限流、二次验证、组织切换和复验证明。阶段 03 的业务写入接口仍未挂载，尚未验证其触发复验的完整业务流程。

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
| 04 平台配置与业务 | 按产品任务定义配置和业务能力，完成权限、输入校验、变更审计与页面验收。 | 禁用未验收入口，保留已提交数据和审计，按变更记录恢复。 |
| 05 文件任务审批 | 定义文件访问、任务状态和审批流程。验证权限、超时、重试与恢复。 | 暂停新任务，核查在途任务，再恢复服务。 |
| 06 信任和扩展 | 按已启用模块设计信任管理和扩展入口。验证敏感操作授权、审计和模块不可用状态。 | 关闭未验收模块入口，按各模块恢复流程处理在途操作。 |
| 07 联合交付验收 | 固定两仓版本，验证打包启动、浏览器流程、权限和故障恢复。记录运行环境与证据。 | 停止联合发布，恢复经过验收的配对版本。数据变更须先核查恢复方案。 |

此计划独立于[身份与信任开发计划](KEYLO_IDENTITY_TRUST_DEVELOPMENT_PLAN.md)。T7 完整验收、K11 消费者迁移和生产部署仍按各自的验收条件及授权执行。四种运行模式描述能力配置。模块启用和主体授权必须分别检查。

## 阶段 03 执行顺序

先完成 Rust 的独立阶段，再开始 Console。新接口直接使用 `/api/v1`，不增加旧接口映射。各阶段完成验证后单独提交并推送。阶段 03 整体验收须另行记录两仓配对版本。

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

03C 使用 `cargo test --locked --test keylo_console_invitations organization_invitations_acceptance -- --ignored --exact`。运行前由授权环境提供 `TEST_DATABASE_URL`、`KEYLO_CONSOLE_TEST_SMTP_PORT` 和 `KEYLO_CONSOLE_TEST_MAILPIT_URL`。邮件服务须位于本机回环地址。测试只使用随机生成的 `example.test` 收件人，按收件人核对并删除本次邮件。测试覆盖交付、重放、过期、撤销、账号冲突、并发消费、权限和审计。03C 的环境结果由实际运行后另行记录。
