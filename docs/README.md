# Keylo 文档导航

这里按文档职责组织当前设计、接口参考、操作指南、集成说明和历史资料。当前代码与设计以“当前主线”区域为准；`archive/` 仅保留历史上下文，不作为新的部署或开发依据。

## 当前主线

- [Keylo Console 后端接口设计](design/01-keylo-console-api.md)与[产品 API OpenAPI](design/keylo.openapi.json)记录产品接口定义。实际实现与验收状态见统一开发计划。
- [Keylo 产品领域设计](design/02-keylo-product-domains.md)说明管理任务和权限边界。
- [Keylo Console 统一开发计划](plans/08-keylo-console-integration.md)

- [Keylo Platform 3.0 总体架构设计规范](design/KEYLO_PLATFORM_3_ARCHITECTURE.md)
- [Keylo 统一身份、访问与信任架构规范](design/KEYLO_IDENTITY_TRUST_ARCHITECTURE.md)
- [Keylo T0 安全架构与可复现基线](design/KEYLO_T0_BASELINE.md)：源码盘点、威胁模型和 T0 退出条件；不代表新功能已实现。
- [Keylo T0 依赖候选审查矩阵](design/KEYLO_T0_DEPENDENCY_REVIEW.md)：锁定依赖、许可证字段和 TLS/PKI 候选边界；不代表候选已选择。
- [Keylo 统一身份、访问与信任开发计划](plans/KEYLO_IDENTITY_TRUST_DEVELOPMENT_PLAN.md)：T0–T7 研发路线，阶段状态见[线性阶段验收状态](plans/KEYLO_LINEAR_STAGE_GATE_STATUS.md)。
- [Keylo 与 Keystone Phoenix 合并迁移开发计划](plans/KEYLO_KEYSTONE_MIGRATION_PLAN.md)：历史 K0–K11 验收与独立迁移边界。

身份与信任研发进度见[线性阶段验收状态](plans/KEYLO_LINEAR_STAGE_GATE_STATUS.md)。当前 T7 完整验收及生产部署仍待完成，K11 需独立授权。Keylo Console 接入按独立计划推进。既有主线文件保留已实现能力和验收记录，现行部署文档继续适用。

### 设计与开发计划

- [主线设计与能力边界](design/KEYLO_DEVELOPMENT_BLUEPRINT.md)
- [线性开发主线与功能清单](plans/KEYLO_DEVELOPMENT_PLAN.md)
- [安装向导设计](design/SETUP_WIZARD_DESIGN.md)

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
- [v2.2.0 升级与发布前检查](operations/UPGRADE_2_2_0.md)
- [v3.0.0-rc.1 升级与验收说明](operations/UPGRADE_3_0_0_RC_1.md)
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
