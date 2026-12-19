# K3 Tenant 基础决策矩阵

## 术语和命名规则

- **Tenant（租户）**：数据隔离和成员范围的安全边界。Tenant 不等同于现有 `organizations` 记录。
- **Organization（组织）**：Tenant 内的组织、部门或岗位容器。现有 `organizations` 表保留该职责。
- **Membership（成员关系）**：Principal 与 Tenant/Organization 的成员关系。现有 `organization_memberships` 只记录组织成员关系。
- **Tenant context（租户上下文）**：一次数据库事务使用的可信租户标识。它由服务端从已验证的会话和成员关系设置，客户端不能直接提供可信值。
- **RLS（Row-Level Security）**：PostgreSQL 行级安全策略。RLS 只提供数据库纵深检查，不替代应用授权。

固定表名、字段名和配置名保留英文。本文只记录 K3 实施前的决策要求和当前证据，不授权生产迁移。

## 当前事实

1. 当前仓库有 `organizations`、`organization_memberships` 和 `organization_role_bindings`。
2. 多个表已经有可选 `organization_id`，包括资源、OIDC client、service client、device scope、refresh session、identity source 和客服授权记录。
3. 当前没有 `tenants` 表、`tenant_id` 字段、RLS policy 或事务租户上下文 helper。
4. 当前 Rust 验收只证明组织外键和组织角色绑定约束：[K3 组织边界测试](../../tests/k3_organization_scope_constraints.rs) 拒绝孤儿 membership 和没有成员关系的跨组织 role binding；有效组织 A 绑定通过。
5. 当前证据没有提供真实客户到 Tenant 的映射、平台对象归属、生产角色权限或旧数据迁移清单。

## 当前 K3 预检记录

基于当前 `main` 的 K2 阶段验收结果，K3 预检再次核对了现有 migration、组织数据库访问和 Rust 组织边界测试。结果仍然是：仓库只具备 Organization 约束证据，没有足够事实选择 K3-D01 至 K3-D07 的方案。当前切片不新增 migration、RLS policy、`tenant_id` 字段或事务租户上下文 helper，也不改变现有授权结果。下一步先取得决策矩阵所列的责任方输入，再生成表级迁移和回滚设计。

## 决策矩阵

| 编号 | 必须确定的事项 | 当前可选方案 | 未确定的影响 | 责任方证据 |
| --- | --- | --- | --- | --- |
| K3-D01 | 旧 `organizations` 到 Tenant 的映射 | 全部放入一个默认 Tenant；按客户组织拆分；按生产客户清单建立多个 Tenant | 错误映射会造成跨客户数据合并或错误隔离 | 生产客户清单、组织所有权和批准的映射表 |
| K3-D02 | 默认 Tenant 的稳定标识 | 固定 UUID/文本 ID、slug、名称和状态 | 影响回滚、JWT context、外部引用和备份恢复 | 维护者批准的 ID 约定 |
| K3-D03 | Tenant 内对象范围 | `organizations`、resources、OIDC/service clients、devices、sessions、audit、客服授权全部携带 `tenant_id`；平台对象单独保留 | 只添加 `organizations.tenant_id` 会留下可跨租户关联的表 | 表级范围清单和迁移顺序 |
| K3-D04 | 平台对象与租户对象 | `roles`、permissions、platform clients、JWT keys 等保持全局；租户对象增加复合唯一键和复合外键 | 误把平台对象放入 Tenant 会破坏平台管理；遗漏租户对象会泄露数据 | 每个表的 ownership 评审 |
| K3-D05 | NULL/平台范围兼容 | NULL 只表示平台范围；租户表禁止 NULL；迁移后用约束阻止混用 | 继续允许 NULL 会让查询忘记范围时返回不完整或跨租户数据 | SQL 约束和查询清单 |
| K3-D06 | JWT 与 session context | 增加已验证的 `tenant_id` context；切换 Tenant 重新检查 Membership 并签发新 context | 只依赖历史 JWT role 不能支持在线撤权和切换 | Token schema、刷新流程和撤权测试 |
| K3-D07 | RLS 表和策略 | 先 expand 字段和索引，再由非 owner、无 `BYPASSRLS` 的运行角色启用并 `FORCE RLS` | 过早启用会阻断现有启动/迁移；遗漏表会留下旁路 | 运行角色 ACL、RLS policy catalog、负例测试 |
| K3-D08 | 事务上下文 | 使用 `SET LOCAL` 或等价事务设置；缺少 context 拒绝；连接归还前自动清理 | 连接池复用可能泄露上一次请求的 Tenant context | Rust helper、连接池复用测试、取消/回滚测试 |
| K3-D09 | 后台任务和平台运维 | 任务显式携带 Tenant context；平台任务使用独立 global scope | 隐式使用请求上下文会导致后台任务错租户或无范围执行 | scheduler/job contract 和审计记录 |
| K3-D10 | 迁移与回滚 | expand/dual-read/验证/contract；保留旧列和备份直到验证完成 | 直接 `NOT NULL` 或删除旧语义会使旧版本无法启动 | 迁移脚本、回滚脚本、备份恢复记录 |

## 当前结论

K3-D01、K3-D02、K3-D03、K3-D04 和 K3-D07 尚无足够事实证据。特别是，当前没有真实客户清单和生产对象归属，不能安全决定旧 Organization 应该合并到默认 Tenant 还是拆分为多个 Tenant。

在这些决定完成前，不新增会改变现有授权结果的 `tenants`/`tenant_id` 迁移，不启用 RLS，不把 `organization_id` 直接改名为 `tenant_id`。可以继续维护现有组织约束，并准备不修改业务行为的 schema-only 预演。

## 需要的下一批证据

1. 责任方提供脱敏的组织、客户、应用和数据归属清单。
2. 维护者批准 K3-D01 至 K3-D10 的选项和默认 Tenant 标识。
3. 依据批准结果生成表级 `tenant_id` 迁移清单、复合约束清单和回滚步骤。
4. 使用 Rust + PostgreSQL 17 验收：无孤儿映射、跨租户查询拒绝、RLS 负例、事务 context 缺失拒绝、连接池复用无泄露、后台任务显式范围和回滚恢复。

本文件不表示 Tenant、RLS 或事务租户上下文已经实现，也不表示 K3 已完成。
