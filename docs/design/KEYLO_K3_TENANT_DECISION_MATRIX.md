# K3 Tenant 基础决策矩阵

## 术语和命名规则

- **Tenant（租户）**：数据隔离和成员范围的安全边界。Tenant 不等同于现有 `organizations` 记录。
- **Organization（组织）**：Tenant 内的组织、部门或岗位容器。现有 `organizations` 表保留该职责。
- **Membership（成员关系）**：Principal 与 Tenant/Organization 的成员关系。现有 `organization_memberships` 只记录组织成员关系。
- **Tenant context（租户上下文）**：一次数据库事务使用的可信租户标识。它由服务端从已验证的会话和成员关系设置，客户端不能直接提供可信值。
- **RLS（Row-Level Security）**：PostgreSQL 行级安全策略。RLS 只提供数据库纵深检查，不替代应用授权。

固定表名、字段名和配置名保留英文。本文记录 K3 决策要求、当前证据和新安装 profile 的第一切片，不授权旧生产数据迁移。

## 当前事实

1. 当前仓库有 `organizations`、`organization_memberships` 和 `organization_role_bindings`。
2. 多个表已经有可选 `organization_id`，包括资源、OIDC client、service client、device scope、machine credential、refresh session、identity source 和客服授权记录。
3. 当前已有 `tenants` 表、`organizations.tenant_id` 基础约束、核心对象、设备/机器凭据/refresh session、browser session、audit 和 customer support Tenant scope，以及 `VerifiedTenantScope::{Tenant,Global}` transaction-local helper；组织管理、资源管理、OIDC/service client 管理、refresh session 管理、JWT tenant claim、legacy browser/session cleanup、recovery token、identity source admin/update/link、principal/admin/audit、user administration、pending onboarding 和 public OIDC callback 的部分请求路径已接入 context，仍没有 RLS policy。
4. 当前 Rust 验收覆盖默认 Tenant、`org-internal` 映射、核心对象与设备/机器凭据/refresh session scope、browser session/audit/customer support scope、跨 Tenant 错配拒绝、refresh rotation、Tenant/Global scope 和 transaction context；`k3_organization_path_context` 1/1 覆盖组织创建/列表、成员绑定、组织角色绑定、跨 Tenant 拒绝和 rollback/cancel/池复用；`k3_resource_path_context` 1/1 覆盖资源 create/list/update/history/revert/permission 和父级范围拒绝，`k3_oidc_service_path_context` 1/1 覆盖 OIDC/service client create/list/get/update/rotate 和跨组织拒绝；现有 `test_organization_authorization_is_live_and_cross_tenant_safe` 1/1、`test_organization_oidc_client_is_scoped_and_live` 1/1 和 `test_external_customer_owner_manages_only_organization_services` 1/1 继续覆盖 HTTP 负例。原有[组织边界测试](../../tests/k3_organization_scope_constraints.rs)继续覆盖孤儿 membership 和跨组织 role binding。
5. 当前证据没有提供真实客户到 Tenant 的映射、平台对象归属、生产角色权限或旧数据迁移清单。

## 当前 K3 预检记录

基于当前 `main` 的 K2 阶段验收结果，K3 预检核对了现有 migration、组织数据库访问和 Rust 组织边界测试。维护者随后批准了新安装 profile 的 K3-D01 和 K3-D02；基础切片已建立 `tenant-default`、`organizations.tenant_id`、核心对象 scope、设备/机器凭据/refresh session scope、browser session/audit/customer support scope 和独立 transaction context helper。`531743b` 将已核验 Tenant context 接入设备、机器凭据和 refresh session 的部分路径，`1b5a0e9` 接入 sessions、browser sessions 和 audit 写入路径，`3b97ceb` 接入 customer support grant、operation 和 audit 写入路径，`5e8a35b` 增加显式 Tenant/Global scope helper 和 2/2 Rust preflight，`b7c0983` 接入 organization 管理、成员列表/写入和组织角色读取/绑定/撤销路径，`f3ffb57` 接入 resource create/list 路径，`5692074` 接入 resource update/get/history/revert/permission 路径，`0f3b227` 接入 OIDC/service client manager 路径，`7c7fc46` 接入 JWT tenant_id claim 与刷新一致性，`6131972` 接入 legacy browser/session cleanup/revoke 路径，`60322e6`/`41e02c5` 接入 recovery token issue/consume/revoke 及 delivery-failure revoke，`d3600b7`/`b291f82` 接入 identity source admin/update/link/unlink，`86fefd7`/`3c090aa` 接入 principal/admin/audit 和 user administration 管理路径，`5a9eb7e` 接入 pending onboarding scope，`d10e29f` 接入 public OIDC callback transaction scope。`join` pending 成员路径已使用独立 onboarding scope；JIT identity mapping、identity cleanup/audit、第三方导入、legacy role 写入、其他 legacy pool 路径和后台任务仍未统一传入 context/global scope，所以 RLS 暂不启用。

## 决策矩阵

| 编号 | 必须确定的事项 | 当前可选方案 | 未确定的影响 | 责任方证据 |
| --- | --- | --- | --- | --- |
| K3-D01 | 旧 `organizations` 到 Tenant 的映射 | **新安装 profile：`org-internal` 归入单一 `tenant-default`；旧生产组织不自动映射**；旧生产按客户清单另行迁移 | 旧生产映射仍需独立批准；新安装不会合并未知旧组织 | 本轮维护者决策；旧生产客户清单仍待 K10 |
| K3-D02 | 默认 Tenant 的稳定标识 | **id=`tenant-default`、slug=`tenant-default`、name=`Default Tenant`、status=`active`** | 影响回滚、JWT context、外部引用和备份恢复 | 本轮维护者决策；仅适用于 3.0 新安装 profile |
| K3-D03 | Tenant 内对象范围 | `organizations`、resources、OIDC/service clients、devices、sessions、audit、客服授权全部携带 `tenant_id`；平台对象单独保留 | 只添加 `organizations.tenant_id` 会留下可跨租户关联的表 | 表级范围清单和迁移顺序 |
| K3-D04 | 平台对象与租户对象 | `roles`、permissions、platform clients、JWT keys 等保持全局；租户对象增加复合唯一键和复合外键 | 误把平台对象放入 Tenant 会破坏平台管理；遗漏租户对象会泄露数据 | 每个表的 ownership 评审 |
| K3-D05 | NULL/平台范围兼容 | NULL 只表示平台范围；租户表禁止 NULL；迁移后用约束阻止混用 | 继续允许 NULL 会让查询忘记范围时返回不完整或跨租户数据 | SQL 约束和查询清单 |
| K3-D06 | JWT 与 session context | 增加已验证的 `tenant_id` context；切换 Tenant 重新检查 Membership 并签发新 context | 只依赖历史 JWT role 不能支持在线撤权和切换 | Token schema、刷新流程和撤权测试 |
| K3-D07 | RLS 表和策略 | 先 expand 字段和索引，再由非 owner、无 `BYPASSRLS` 的运行角色启用并 `FORCE RLS` | 过早启用会阻断现有启动/迁移；遗漏表会留下旁路 | 运行角色 ACL、RLS policy catalog、负例测试 |
| K3-D08 | 事务上下文 | **第一切片：`VerifiedTenantId` + `VerifiedTenantScope::{Tenant,Global}` + `SET LOCAL`；active membership 后才可设置 Tenant；Global 必须显式选择**；缺少 context 拒绝；连接归还前自动清理 | 已接入设备、机器凭据、refresh session、sessions、browser sessions、audit、customer support、organization 管理/成员/组织角色、resource 全部管理、OIDC/service client manager、refresh session 管理、pending onboarding 和 public OIDC callback 的部分路径；JIT identity mapping、identity cleanup/audit、第三方导入、legacy role 写入、其他 legacy pool 请求和后台任务仍未统一接入 | `9bdb81c` helper；`531743b`、`1b5a0e9`、`3b97ceb`、`b7c0983`、`f3ffb57`、`5692074`、`0f3b227`、`8273a62`、`60322e6`、`41e02c5`、`d3600b7`、`b291f82`、`86fefd7`、`3c090aa`、`5a9eb7e`、`d10e29f` path integration；`5e8a35b` Tenant/Global preflight；K3 Rust PostgreSQL 17、database integration 和 HTTP integration 测试 |
| K3-D09 | 后台任务和平台运维 | 任务显式携带 Tenant context；平台任务使用独立 global scope | 隐式使用请求上下文会导致后台任务错租户或无范围执行 | scheduler/job contract 和审计记录 |
| K3-D10 | 迁移与回滚 | expand/dual-read/验证/contract；保留旧列和备份直到验证完成 | 直接 `NOT NULL` 或删除旧语义会使旧版本无法启动 | 迁移脚本、回滚脚本、备份恢复记录 |

## 新安装 profile 决策

维护者已批准 K3-D01 和 K3-D02 的新安装 profile：迁移创建稳定的 `tenant-default`，并将现有新安装 bootstrap 组织 `org-internal` 映射到该 Tenant。该决定不表示旧生产组织已经完成映射，也不允许把未知旧组织自动归入默认 Tenant。旧生产数据仍需 K10 的独立清单、备份和回滚证据。

当前基础切片已增加 `tenants`、`organizations.tenant_id`、三类核心对象、`device_principal_scopes`、`machine_credentials`、`refresh_sessions`、`sessions`、`oidc_browser_sessions`、`audit_logs`、`authorization_audit_logs` 和 customer support 三张表的 `tenant_id` 约束，并保留独立 transaction context helper。`531743b`、`1b5a0e9`、`3b97ceb`、`b7c0983`、`f3ffb57`、`5692074`、`0f3b227`、`7c7fc46`、`8273a62`、`6131972`、`60322e6`、`41e02c5`、`d3600b7`、`b291f82`、`86fefd7`、`3c090aa`、`5a9eb7e` 和 `d10e29f` 将 context 接入这些对象及 organization 管理、成员、组织角色、resource 全部管理操作、OIDC/service client manager、refresh session 管理、JWT tenant claim、recovery token、identity source link、principal/user administration、pending onboarding 和 public OIDC callback 的部分写入/读取，`5e8a35b` 增加显式 Tenant/Global scope。由于 JIT identity mapping、identity cleanup/audit、第三方导入、legacy role 写入、全部 legacy pool 路径和后台任务未统一接入 scope，RLS 暂不启用；这不表示 JWT/session 全流程和所有请求路径已完成。

## 当前结论

K3-D03 和 K3-D04 的新安装对象范围已经按决策矩阵批准，并完成 `organizations`、资源、OIDC/service clients、devices、machine credentials、refresh sessions、browser sessions、audit records 和 customer support records 的字段与范围约束。`b7c0983` 将 organization 管理、成员列表/写入和组织角色读取/绑定/撤销接入已核验 Tenant context；`5692074` 将 resource create/list/update/history/revert/permission 接入 context；`0f3b227` 将 OIDC/service client manager 的 create/list/get/update/rotate 接入 context；`7c7fc46` 和 `6131972` 分别覆盖 JWT tenant claim/refresh 一致性和 legacy browser/session cleanup；`60322e6`/`41e02c5` 覆盖 recovery token；`b291f82` 覆盖 identity source update/list/link/unlink；`3c090aa` 覆盖 principal/user administration；`5a9eb7e` 覆盖 signed principal、pending invitation、active organization/Tenant 的 onboarding context；`d10e29f` 覆盖 public OIDC callback transaction scope。对应 Rust PostgreSQL 17 测试分别为 organization 1/1、resource 1/1、OIDC/service 1/1、JWT/session path 1/1、identity path 2/2、user listing 1/1、onboarding 1/1、callback 1/1；现有 cross-tenant HTTP 测试为 resource 1/1、OIDC 1/1、service 1/1。JIT identity mapping、identity cleanup/audit、第三方导入、legacy role 写入、全部 legacy pool 请求、后台任务和 JWT/session 全流程仍未统一接入 scope，K3-D07 的 RLS 策略尚未实现。

后续切片先接入剩余 legacy pool 请求路径和后台任务的 Tenant/Global scope，再启用 RLS；不把 `organization_id` 直接改名为 `tenant_id`。migration 对未知或错配的旧 Organization 映射明确失败，不自动归入 `tenant-default`。已完成切片只服务 3.0 新安装 profile，不改变旧生产数据的映射结果。

## 需要的下一批证据

1. 责任方提供脱敏的组织、客户、应用和数据归属清单。
2. 维护者继续批准 K3-D03 至 K3-D10 的选项和默认 Tenant 对象范围。
3. 依据批准结果生成表级 `tenant_id` 迁移清单、复合约束清单和回滚步骤。
4. 使用 Rust + PostgreSQL 17 验收：剩余 OIDC/service legacy pool 路径、无孤儿映射、跨租户查询拒绝、RLS 负例、事务 context 缺失拒绝、连接池复用无泄露、后台任务显式范围和回滚恢复。

本文件不表示 RLS 或 K3 已完成。已实现的 Tenant context helper 仅在记录的 Rust/PostgreSQL 17 测试和已接入的对象写入路径范围内有效。
