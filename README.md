# <img src="web/src/assets/keylo-mark.png" width="48" height="48" alt="Keylo"> Keylo

Keylo 是基于 Rust 的统一身份、访问与信任平台，为应用和服务提供认证、授权、租户管理及安全基础设施。可独立运行，也可搭配 [Keylo Console](https://github.com/bruceblink/keylo-console) 使用。

## 功能特性

- 身份认证：JWT、JWKS、OAuth/OIDC、会话和多因素认证。
- 访问控制：用户、服务与客户端身份，RBAC、ABAC、多租户及 API 级授权。
- 信任管理：TLS/mTLS、工作负载身份、私有 PKI/CA 与外部 ACME 接入。
- 产品服务：组织与成员、字典与参数、公告、文件、后台任务及审批。
- 安全运维：审计、限流、密钥轮换和持久化管理。

以上包含开发主线能力；各版本的可用范围以[发布版本](https://github.com/bruceblink/Keylo/releases)和[项目文档](docs/README.md)为准。

## 技术栈

- 后端：Rust、Axum、Tokio。
- 数据：PostgreSQL、SQLx、Redis。
- 安全：Rustls、jsonwebtoken。
- 部署：Docker、Docker Compose。

## 部署方式

- **容器部署**：使用 GHCR 发布镜像（默认独立后端），也可构建包含内置 Web 页面的镜像。
- **源码运行**：使用仓库固定 Rust 工具链，按[快速开始](docs/guides/END_TO_END_QUICKSTART.md)准备配置及依赖后执行 `cargo run --locked`。

默认服务地址为 `http://127.0.0.1:2345`。生产环境需要 PostgreSQL、Redis 和显式配置的密钥；按[生产部署手册](docs/operations/DEPLOYMENT.md)使用已验收的镜像摘要。

## 文档

[项目文档](docs/README.md) · [统一开发计划](docs/plans/01-keylo-development-plan.md) · [API 参考](docs/reference/API_REFERENCE.md) · [接入示例](docs/integrations/README.md) · [贡献指南](CONTRIBUTING.md)

## 开源协议

[MIT License](LICENSE)。
