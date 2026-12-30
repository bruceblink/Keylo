# Keylo

Keylo 是基于 Rust 的统一身份、访问与信任服务，为应用和服务提供认证、授权、租户管理及安全基础设施。Keylo 通过 HTTP API 和标准协议提供服务。管理台、安装、登录及账户恢复页面由独立的 [Keylo Console](https://github.com/bruceblink/keylo-console) 提供。

## 功能特性

- 身份认证：JWT、JWKS、OAuth/OIDC、会话和多因素认证。
- 访问控制：用户、服务与客户端身份，RBAC、ABAC、多租户及 API 级授权。
- 信任管理：TLS/mTLS、工作负载身份、私有 PKI/CA 与外部 ACME 接入。
- 产品服务：组织与成员、字典与参数、公告、文件、后台任务及审批。
- 安全运维：审计、限流、密钥轮换和持久化管理。

以上包含开发主线能力；各版本的可用范围以[发布版本](https://github.com/bruceblink/Keylo/releases)和[项目文档](docs/README.md)为准。

## 技术栈

- 后端：Rust、Axum、Tokio。
- 数据：PostgreSQL、SQLx。
- 安全：Rustls、jsonwebtoken。
- 部署：Docker、Docker Compose。

## 部署方式

Keylo 3.0 是不兼容的全新设计，必须重新安装。使用独立空 PostgreSQL 数据库及新部署配置；
不要将旧版本数据库直接连接或迁移至 3.0。旧数据和密钥备份仅用于恢复原版本。

- **3.0.0 版本配对**：Keylo 提供 Rust 后端，管理台和账户页面由
  [Keylo Console v1.0.0](https://github.com/bruceblink/keylo-console/releases/tag/v1.0.0) 独立交付。
  配对接口见 [OpenAPI](docs/design/keylo.openapi.json)。
- **发布下载**：[Keylo v3.0.0](https://github.com/bruceblink/Keylo/releases/tag/v3.0.0)、
  [linux/amd64 二进制](https://github.com/bruceblink/Keylo/releases/download/v3.0.0/keylo-3.0.0-linux-amd64)、
  [SHA256SUMS](https://github.com/bruceblink/Keylo/releases/download/v3.0.0/SHA256SUMS)。
  这些链接在对应 Release 发布后可用。按[发布规范](docs/operations/RELEASE_POLICY.md)核验产物。
- **容器部署**：Keylo 后端和 Console 分别使用 GHCR 镜像。Console
  `ghcr.io/bruceblink/keylo-console:1.0.0` 支持 linux/amd64 和 linux/arm64。
  无 GHCR 访问权限时，可从 Console 发行页下载对应架构的 Docker 镜像归档，核对
  `SHA256SUMS` 和 `image-metadata.json` 后使用 `docker load -i` 导入。
  生产部署固定已核验的 digest。Console 通过同源代理连接 Keylo。
  见 [Console 配对部署指南](https://github.com/bruceblink/keylo-console/blob/main/docs/deployment.md)。
- **源码运行**：使用仓库固定 Rust 工具链，按[快速开始](docs/guides/END_TO_END_QUICKSTART.md)准备配置及依赖后执行 `cargo run --locked`。

默认服务地址为 `http://127.0.0.1:2345`。当前源码使用 PostgreSQL 和显式配置的密钥。按[生产部署手册](docs/operations/DEPLOYMENT.md)核对发布版本和对应模板。已发布的 v3.0.0 镜像保持原有依赖。

## 文档

[项目文档](docs/README.md) · [统一开发计划](docs/plans/01-keylo-development-plan.md) · [API 参考](docs/reference/API_REFERENCE.md) · [接入示例](docs/integrations/README.md) · [Release 规范](docs/operations/RELEASE_POLICY.md) · [贡献指南](CONTRIBUTING.md)

## 开源协议

[MIT License](LICENSE)。
