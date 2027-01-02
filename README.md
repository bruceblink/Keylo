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

从 Keylo 2.x 等旧版本进入 3.0 时，须使用独立空 PostgreSQL 数据库及新部署配置。
不要将旧版本数据库直接连接或迁移至 3.0。旧数据和密钥备份仅用于恢复原版本。
已安装的 3.0 系列升级时，按目标发布版本的部署手册核对迁移和恢复条件。

### 本机快速安装

准备 Docker Compose 和配对的 Keylo Console 源码。默认从相邻的
`../keylo-console` 构建 Console，或通过 `KEYLO_CONSOLE_CONTEXT` 指定目录。
在 Keylo 仓库执行

```bash
docker compose -f compose.quick.yml up -d --build
```

打开 `http://localhost:8080/setup`。安装码保存在受限卷中。按
[部署手册](docs/operations/DEPLOYMENT.md#本机快速安装)将安装码复制到仓库外的受限文件。
快速模板默认使用 `saas-platform` 和本机 HTTP，仅用于本机体验及验收。
生产环境请使用高级模板并配置 HTTPS、密钥管理和备份。

已有本地候选镜像时，设置 `KEYLO_IMAGE` 和 `KEYLO_CONSOLE_IMAGE`，然后执行
`docker compose -f compose.quick.yml up -d --no-build`。两个镜像须与当前源码配对。

- 已发布的 [Keylo v3.0.4](https://github.com/bruceblink/Keylo/releases/tag/v3.0.4)
  配对 [Console v1.0.3](https://github.com/bruceblink/Keylo-console/releases/tag/v1.0.3)。
  发布配对 OpenAPI 为 1.23.0，共 149 项操作。升级须停止旧实例，按[部署手册](docs/operations/DEPLOYMENT.md)备份和迁移。
- 当前 Keylo 候选为 **v3.1.0-rc.1**，范围为 K31-01 和 K31-02。候选发布与部署须完成独立验收。
  工作树 [OpenAPI](docs/design/keylo.openapi.json) 为 1.26.0，共 158 项操作。SaaS 零客户安装是候选之后的开发变更，不适用旧安装表单。
  Console 1.1 开发构建须按精确提交和规格摘要配对。启用账户邮件前请阅读[部署手册](docs/operations/DEPLOYMENT.md)。
- 已发布的 [Keylo v3.0.3](https://github.com/bruceblink/Keylo/releases/tag/v3.0.3)
  配对 [Console v1.0.2](https://github.com/bruceblink/keylo-console/releases/tag/v1.0.2)。
  发布配对 OpenAPI 为 1.21.0，共 142 项操作。
  已有 3.0.2 数据库须先按[部署手册](docs/operations/DEPLOYMENT.md)执行迁移，保留管理员和 TOTP。
- 已发布的 [Keylo v3.0.2](https://github.com/bruceblink/Keylo/releases/tag/v3.0.2)
  （`5c36b463`）配对 [Console v1.0.1](https://github.com/bruceblink/keylo-console/releases/tag/v1.0.1)
  （`31b2a48`）。Keylo 的
  [linux/amd64 二进制](https://github.com/bruceblink/Keylo/releases/download/v3.0.2/keylo-3.0.2-linux-amd64)、
  [校验和](https://github.com/bruceblink/Keylo/releases/download/v3.0.2/SHA256SUMS)和签名清单
  位于对应发行页。按[发布规范](docs/operations/RELEASE_POLICY.md)核验镜像签名及来源。
- 当前工作树的 OpenAPI SHA-256 为
  `3926c676b72b6f4bac2433bd8e88a7e070841994504913c6d2f023c1a999fc3a`。
  Console 配对版本见[主线版本说明](https://github.com/bruceblink/keylo-console/blob/main/docs/versions.md)。
  当前源码采用 AGPL，已发布的 v3.0.2 保持 MIT 许可。
- **容器部署**：Keylo 后端和 Console 分别使用 GHCR 镜像。Console
  `ghcr.io/bruceblink/keylo-console:1.0.1` 支持 linux/amd64 和 linux/arm64，配套 Keylo v3.0.2。
  无 GHCR 访问权限时，可从 Console 发行页下载对应架构的 Docker 镜像归档，核对
  `SHA256SUMS` 和 `image-metadata.json` 后使用 `docker load -i` 导入。
  生产部署固定已核验的 digest。Console 通过同源代理连接 Keylo。
  见 [Console 配对部署指南](https://github.com/bruceblink/keylo-console/blob/main/docs/deployment.md)。
- **源码运行**：使用仓库固定 Rust 工具链，按[快速开始](docs/guides/END_TO_END_QUICKSTART.md)准备配置及依赖后执行 `cargo run --locked`。
- **外部 PostgreSQL 和非交互安装**：先运行 `keylo provision-migrate`，
  再通过标准输入向 `keylo init` 提供安装请求，最后以运行身份执行 `keylo serve`。
  部署手册提供仓库外密钥目录、运行身份、浏览器来源和安装请求的完整配置。
  见[外部 PostgreSQL 和非交互安装](docs/operations/DEPLOYMENT.md#外部-postgresql-和非交互安装)。

默认服务地址为 `http://127.0.0.1:2345`。当前源码使用 PostgreSQL 和显式配置的密钥。按[生产部署手册](docs/operations/DEPLOYMENT.md)核对发布版本和对应模板。已发布的 v3.0.0 镜像保持原有依赖。

## 文档

[项目文档](docs/README.md) · [统一开发计划](docs/plans/01-keylo-development-plan.md) · [API 参考](docs/reference/API_REFERENCE.md) · [接入示例](docs/integrations/README.md) · [Release 规范](docs/operations/RELEASE_POLICY.md) · [贡献指南](CONTRIBUTING.md)

## 开源协议

Keylo 采用 GNU Affero General Public License 第 3 版或任何后续版本（`AGPL-3.0-or-later`）。
完整条款见 [LICENSE](LICENSE)。

Copyright (c) 2026 likanug

第三方组件继续适用各自的许可。

分发程序时，请按 AGPL 提供对应源码。修改 Keylo 并允许用户通过网络与其交互时，
还须按 AGPL 第 13 条向这些用户提供显著的对应源码获取方式。可从
[Keylo 源码仓库](https://github.com/bruceblink/Keylo)取得公开源码。部署修改版时，
请提供与实际运行版本一致的源码和构建所需材料。
