# Keylo 文档导航

这里按文档职责组织当前设计、接口参考、操作指南、集成说明和历史资料。当前代码与设计以“当前主线”区域为准；`archive/` 仅保留历史上下文，不作为新的部署或开发依据。

## 当前主线

当前接口以 [OpenAPI](design/keylo.openapi.json) 为准。双仓配对版本、摘要和验收状态见
[主线开发计划](plans/01-keylo-development-plan.md)。已发布版本使用各自标签中的接口和部署文档。

- [Keylo Console 后端接口设计](design/01-keylo-console-api.md)与[产品 API OpenAPI](design/keylo.openapi.json)记录产品接口定义。实际实现与验收状态见统一开发计划。
- [Keylo 产品领域设计](design/02-keylo-product-domains.md)说明管理任务和权限边界。
- [Keylo 3.1 普通用户、注册与 GitHub 登录](design/08-keylo-31-personal-identity.md)是 K31-F2 增补。
- [Keylo 3.1 账户恢复设计](design/06-keylo-31-account-recovery.md)和[管理员分层设计](design/07-keylo-31-administrator-boundaries.md)说明恢复与管理员隔离计划。
- [数据库表清单](design/04-database-table-inventory.md)按模块列出表、创建迁移和 RLS 状态。
- [Keylo 与 Console 主线开发计划](plans/01-keylo-development-plan.md)记录 3.0.x、Console 的执行顺序和验收边界。
- [应用接入与实时授权设计及分阶段开发计划](plans/03-application-realtime-authorization.md)目前仅完成设计，实施须另行授权。

- [Keylo Platform 3.0 总体架构设计规范](design/KEYLO_PLATFORM_3_ARCHITECTURE.md)
- [Keylo 统一身份、访问与信任架构规范](design/KEYLO_IDENTITY_TRUST_ARCHITECTURE.md)
- [PostgreSQL 安全状态边界](design/KEYLO_K1_STORAGE_BOUNDARY_CONTRACT.md)与
  [数据库角色边界](design/KEYLO_K1_DEPLOYMENT_ROLE_BOUNDARY.md)说明状态、权限和验收要求。
- [T7 产品验收矩阵](acceptance/07-t7-product-acceptance-matrix.md)：保留各候选的真实验收证据和未验证边界。

身份与信任、Keylo Console 和迁移工作的当前顺序见统一开发计划。生产部署与消费者迁移仍需独立验收和授权。

### 安装与账户

产品安装页面由独立 Console 提供。安装接口和管理员授权见[产品 API 设计](design/01-keylo-console-api.md)与[主线计划](plans/01-keylo-development-plan.md)。

### 接口与客户端参考

- [API 参考](reference/API_REFERENCE.md)
- [客户端 Token 与会话指南](reference/KEYLO_2_0_CLIENT_GUIDE.md)

### 使用与运维指南

- [端到端快速开始](guides/END_TO_END_QUICKSTART.md)
- [开发测试指南](guides/DEVELOPMENT_TESTING.md)
- [环境变量参考](reference/ENVIRONMENT_VARIABLES.md)
- [密文配置](operations/SECRET_ENCRYPTION.md)
- [JWT 密钥轮换](operations/KEY_ROTATION.md)
- [生产部署手册](operations/DEPLOYMENT.md)
- [Release 规范](operations/RELEASE_POLICY.md)
- [历史 OAuth 上游凭据盘点](operations/OAUTH_CREDENTIAL_INVENTORY.md)
- [历史 OAuth 上游凭据处置离线预审](operations/OAUTH_DISPOSITION_PREFLIGHT.md)
- [统一版本变更记录](../CHANGELOG.md)

### 集成

- [第三方系统集成边界](integrations/THIRD_PARTY_INTEGRATION.md)
- [多客户端统一用户池与 RBAC](integrations/MULTI_CLIENT_RBAC_INTEGRATION.md)
- [AgileBoot 集成](integrations/AGILEBOOT_INTEGRATION.md)
- [Keystone 迁移方案](integrations/keystone.md)
- [OIDC、Node、Go、Rust、Spring 样例](integrations/README.md)

### 兼容性

- [Keycloak OIDC 可选互操作矩阵](compatibility/KEYCLOAK_OIDC_MATRIX.md)

## 历史资料

- [历史发布说明](archive/releases/README.md)
- [旧版生产部署文档](archive/deployment/README.md)

历史文件保持原内容，避免把旧版本的部署假设误当成当前配置。新的部署步骤请使用[端到端快速开始](guides/END_TO_END_QUICKSTART.md)，配置和接口边界请分别查看运维、参考与设计文档。
