# Keylo Release 规范

## 1. 版本与状态

- 采用 SemVer：MAJOR.MINOR.PATCH；公开接口不兼容变更增加 MAJOR，向后兼容功能增加 MINOR，兼容修复增加 PATCH。安全修复中的不兼容行为也必须记录并评估，不自动认定为 PATCH。允许预发布后缀，不使用 Docker tag 不支持的 build metadata。
- 正式 Tag 为 `vX.Y.Z`，预发布为 `vX.Y.Z-rc.N` 等。一个版本对应唯一提交与唯一正式镜像 digest；禁止移动、强推、重建覆盖已有正式 Tag 或镜像。已发布版本不得改写 CHANGELOG 历史。
- 状态严格区分：开发中、已合并、PR CI 通过、版本准备提交 main CI 通过、Fly 部署验收通过、已创建 Tag、已发布、发布后核验通过。最后一个状态必须有实际远端证据。
- 本规范不追溯伪造历史证据。`v2.2.0` 已发布，但历史 Release 未执行 Cosign 签名，Git Tag 未签名。

`v3.0.4` 采用单次版本特例。相对 `v3.0.3`，候选包含会话安全策略、自助 TOTP
和数据库表精简，移除旧 Rust 函数与表。升级须停止旧实例，不能滚动升级。这些变更超出纯补丁范围。
特例不改变后续版本的 SemVer 规则，也不豁免 CI、Fly 部署验收、签名或产物核验。
Keylo v3.0.4 和配对 Console v1.0.3 已正式发布。迁移和恢复步骤见[部署手册](DEPLOYMENT.md)。

## 2. 版本准备（创建 Tag 之前）

1. 冻结范围：确认 main、开放 PR、版本差异、API 兼容性、迁移和部署风险。无并行发布者；不要纳入未验收 PR。
2. 在独立 release preparation PR 中同步 `Cargo.toml`、`Cargo.lock` 中 keylo 包版本、README、[CHANGELOG](../../CHANGELOG.md)、[统一开发计划](../plans/01-keylo-development-plan.md) 和 [部署手册](DEPLOYMENT.md)。将 Unreleased 中本次发布内容移至带日期的版本标题，保留新的 Unreleased；离线 gate 同时检查 Unreleased 和版本章节的双语 Features、Security、Maintenance, Docs & Tests 三个非空章节。版本日期为准备时拟定日期，正式发布日期以 GitHub Release 为准。标注计划发布，不提前声称镜像已存在。
3. 保留四项 CI：Run Tests、Production Compose、Security Audit、Integration Examples，以及与变更相关的显式专项。普通 PR 可按实际合并树差异跳过不适用 Job；Security Audit 执行统一范围判定与按需审计。版本准备、依赖、工具链、CI、Release 等变更必须执行完整四项验收。核对失败、跳过、取消及适用范围；不以旧缓存、祖先 SHA 或 PR head 的结果代替合并后的提交。
4. 合并后独立 main push CI 必须在精确 SHA 上四项全成功。版本文件变更触发完整 CI。主线开发计划受发布预检校验，单独修改该计划也会触发 main push 的完整 CI。其他纯文档变更如产生新提交，须重新冻结并取得该 SHA 的独立 main push CI。可在发布准备提交中包含实际计划更新。不能借用旧结果、制造虚假测试结果或放宽发布要求。
5. 确认目标 Tag、GitHub Release 及版本镜像未被占用，无并行发布任务。检查并记录签名身份、迁移与备份恢复演练、linux/amd64 支持边界。
6. 在 main 的精确提交通过四项 CI 后，手动运行 [Fly 部署验收工作流](../../.github/workflows/fly-deploy.yml)。工作流检查提交和 CI，构建带 SBOM 与 provenance 的候选镜像，按 digest 部署到 `keylo`，核验 Fly 机器、IPv6 和 Cloudflare 公开入口。验收成功后上传候选 digest 与提交信息。检查工作流结果和首次安装状态。发布预检与正式发布均要求同一 SHA 的最新部署运行及其验收 job 成功。
7. 维护者取消尚未发布的冻结时，将原带日期的版本章节撤回至 Unreleased（保留内容及准备提交证据），同步 README、开发计划和部署手册。包版本可暂留，但不得创建旧 Tag；现有版本一致性门禁应拒绝未重新准备的开发快照。已发布章节和 Tag 不得改写。此操作不撤销历史 Git 提交的可达性，不能代替仓库 Tag 创建权限控制。

在已同步的 main 工作树执行（将 VERSION 替换为已冻结的版本）：

```bash
git fetch origin main --tags
test "$(git rev-parse HEAD)" = "$(git rev-parse origin/main)"
VERSION=填写已冻结版本
python3 scripts/release_gate.py --pre-tag "v$VERSION"
```

预检需要 GitHub CLI 已登录且可读取 Actions。预检失败不得创建 Tag。预检成功后，优先使用已配置并可验证的 Git 签名密钥执行 `git tag -s "v$VERSION" -m "Keylo v$VERSION"` 并用 `git verify-tag` 验证。未配置 Git 签名密钥时，记录 Git Tag 未签名状态，仍须使用附注 Tag（`git tag -a`）。镜像签名不可豁免。再次确认远端 main SHA 与冻结 SHA 一致，只推送该 Tag：

```bash
git push origin "refs/tags/v$VERSION"
```

禁止 `git push --tags`、移动已有 Tag、先推 Tag 再等待 CI。本地预检是 Tag 创建门禁；Release 工作流只能在 Tag 已存在后再次拒绝非法发布，不能阻止有权限的维护者直接创建远端 Tag。强制远端 Tag 创建权限需要另行配置仓库 ruleset。

## 3. Release 工作流（Tag 之后）

[独立 Release 工作流](../../.github/workflows/release.yml)：

1. 校验附注 Tag、Cargo.toml/Cargo.lock/CHANGELOG 版本一致、Tag 提交可达 main、精确 SHA 的最新 main push CI 和 Fly 部署验收成功。拒绝已存在的 Release 和不递增的稳定版本。正常发布只允许在目标 Tag 上运行工作流，避免以其他 ref 生成签名。若后续步骤失败，恢复时在同一不可变 Tag 上运行工作流，并可显式提供已验收的 candidate 标签。
2. 从成功的 Fly 验收运行下载证据，核对源码 SHA、候选标签和 GHCR digest。使用部署时的 linux/amd64 镜像。工作流不重新构建该镜像。
3. 从 GHCR 按 digest 拉取已验收镜像。导出 rootfs，检查可执行文件、运行依赖和前端资源缺失情况。
   从已核验的 `app/keylo` 提取 linux/amd64 二进制到新文件，命名为 `keylo-${VERSION}-linux-amd64`。
   检查镜像和提取文件报告的版本是否与 Tag 一致。再使用现有隔离生产 Compose 验收脚本验证
   PostgreSQL、启动、readiness、重启和 OAuth/MFA/JWT 等既有用例。任一检查失败时停止发布。
4. 对镜像 index digest 执行 Cosign keyless 签名与验签。限制 GitHub OIDC issuer 为 `https://token.actions.githubusercontent.com`，证书身份为 `https://github.com/bruceblink/Keylo/.github/workflows/release.yml@refs/tags/<tag>`。不得使用宽泛正则替代身份约束。
5. 校验 amd64 运行 manifest 及 SBOM/provenance 数据存在。使用[发布产物检查](RELEASE_ARTIFACT_GATE.md)生成并核对本地候选产物清单，确认版本、源码 SHA、镜像 digest、架构、签名身份和辅助文件摘要一致。
   从已核验的 Tag 源码读取 `LICENSE`，为二进制、四个 JSON 证据文件和许可文件生成 `SHA256SUMS`，执行 `sha256sum --check SHA256SUMS`。
   检查通过后，按同一 digest 提升正式 v 版本、无 v 版本和完整 SHA 标签，确认远端解析一致。
   已有版本标签不得覆盖。稳定版本继续提升 major.minor 与 latest，预发布不提升浮动稳定标签。
6. 生成 GitHub Release，上传二进制、`SHA256SUMS`、`LICENSE` 和
   `keylo-artifact-manifest.json`、`keylo-sbom.json`、`keylo-provenance.json`、`keylo-signature.json` 四个证据资产。
   记录版本、源码 SHA、对应提交的源码链接、CI run、Fly 验收运行、镜像 digest、签名身份、发布流水线和文件摘要。
   核验 GitHub Release 已公开（非 draft）、标签、预发布状态、七个资产和证据字段。
   将资产下载到新目录，比较发布前后的 `SHA256SUMS`，核对其中六个文件并复查 JSON 产物清单。
   重新核验正式镜像 digest 和签名。镜像签名覆盖镜像 digest，裸二进制未单独签名。
   Git Tag 自身的签名状态与镜像签名是两种证据。

任何一步失败均不得标记已完成。若正式镜像已部分提升但 Release 失败，应从同一次成功验证的 candidate digest 核对并恢复，禁止盲目重跑构建覆盖版本。保留日志和原 Tag，待明确修复方案；候选标签不是发布版本。跨 GHCR 与 GitHub Release 不是原子事务，必须检查部分发布状态。不得回退生产数据库或重新生成 JWT/MFA 密钥以解决发布错误。

## 4. 发布后核验清单

- Tag 指向已验收的完整 main SHA；记录 Git Tag 签名核验状态。
- PR 与独立 main CI 的 run URL、四个 job 结论、专项验收与未覆盖项。
- GHCR 正式 Tag 与 digest、linux/amd64 运行 manifest、版本输出；镜像签名验证通过。
- SBOM/provenance 可读取且对应同一镜像；其存在不等于通过独立内容审计。
- GitHub Release URL、日期、版本、变更记录、七个资产和镜像证据一致。下载的校验和与发布前一致，六个文件摘要均匹配。部署说明指向已验收 digest。`keylo-artifact-manifest.json` 的存在不等于 GHCR、签名链或生产部署已重新验收。历史 Release 保留其原有资产和验收记录。
- 核对 Fly 验收运行、实际机器和公开入口，按 [部署手册](DEPLOYMENT.md) 处理首次管理员安装。部署后的持续健康状态须单独检查。

无容器的未来交付物也必须核对构建产物、校验和与签名；当前 Keylo 有 GHCR 镜像，镜像步骤全部适用。
