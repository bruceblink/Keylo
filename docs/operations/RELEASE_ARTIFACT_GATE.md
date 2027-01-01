# Release 产物元数据门禁

本文定义发布工作流使用的本地候选产物清单。清单用于在发布前核对版本、源码、镜像摘要和签名证据的关联关系。清单不访问网络，也不替代 GHCR、Cosign、GitHub Actions 或 GitHub Release 的实际验收。

## 术语

- **候选产物清单（artifact manifest）**：描述一次候选镜像及其发布辅助文件的固定 JSON 文件。它记录版本、源码提交、镜像摘要、运行架构、签名身份和三个辅助文件的 SHA-256。
- **SBOM（Software Bill of Materials）**：构建产物的软件组件清单。门禁只检查文件是非空 JSON 对象并记录其文件摘要。
- **provenance**：构建来源和过程证明。门禁只检查文件是非空 JSON 对象并记录其文件摘要。
- **签名证明（signature evidence）**：Cosign 验签输出。门禁核对签名输出中的镜像摘要、GitHub Actions OIDC issuer 和 Release workflow identity。

## 清单结构

清单必须使用 `schema_version: 1`，并且只能包含以下字段：

```json
{
  "schema_version": 1,
  "tag": "v3.0.0-rc.2",
  "version": "3.0.0-rc.2",
  "source_sha": "<40 个小写十六进制字符>",
  "image": {
    "reference": "ghcr.io/bruceblink/keylo",
    "digest": "sha256:<64 个小写十六进制字符>",
    "platform": "linux/amd64"
  },
  "signature": {
    "issuer": "https://token.actions.githubusercontent.com",
    "identity": "https://github.com/bruceblink/Keylo/.github/workflows/release.yml@refs/tags/v3.0.0-rc.2",
    "subject_digest": "sha256:<与 image.digest 相同>",
    "artifact_sha256": "<签名文件的 SHA-256>"
  },
  "artifacts": [
    {"name": "keylo-sbom.json", "sha256": "<文件摘要>", "subject_digest": "<镜像摘要>"},
    {"name": "keylo-provenance.json", "sha256": "<文件摘要>", "subject_digest": "<镜像摘要>"},
    {"name": "keylo-signature.json", "sha256": "<文件摘要>", "subject_digest": "<镜像摘要>"}
  ]
}
```

`tag` 必须是 `vMAJOR.MINOR.PATCH` 或带合法预发布后缀的版本。`version` 必须等于去掉 `tag` 的 `v` 前缀后的值。镜像平台固定为 `linux/amd64`，镜像引用必须是小写 GHCR repository 引用。签名 identity 必须指向同一个 tag 的 `.github/workflows/release.yml`，issuer 必须是 GitHub Actions OIDC issuer。

## 本地检查

发布工作流先读取 SBOM、provenance 和 Cosign 验签 JSON，再生成并检查清单：

```bash
python3 scripts/release_artifact_gate.py build \
  --tag v3.0.0-rc.2 \
  --source-sha "$SOURCE_SHA" \
  --image ghcr.io/bruceblink/keylo \
  --image-digest "$IMAGE_DIGEST" \
  --platform linux/amd64 \
  --signature-issuer https://token.actions.githubusercontent.com \
  --signature-identity "https://github.com/bruceblink/Keylo/.github/workflows/release.yml@refs/tags/v3.0.0-rc.2" \
  --sbom "$RUNNER_TEMP/keylo-sbom.json" \
  --provenance "$RUNNER_TEMP/keylo-provenance.json" \
  --signature "$RUNNER_TEMP/keylo-signature.json" \
  --output "$RUNNER_TEMP/keylo-artifact-manifest.json"

python3 scripts/release_artifact_gate.py verify \
  --manifest "$RUNNER_TEMP/keylo-artifact-manifest.json" \
  --artifact-directory "$RUNNER_TEMP"
```

检查失败时不得提升镜像标签或创建 GitHub Release。清单只说明本地文件之间的字段和摘要一致；它不证明镜像已经从 GHCR 拉取成功，不证明签名链在远端有效，也不证明生产部署已经完成。

## GitHub Release 证据资产

Release workflow 会将已生成并再次验证的清单作为 `keylo-artifact-manifest.json` 上传到 GitHub Release。最终 Release 检查要求同时存在以下四个资产：

- `keylo-artifact-manifest.json`
- `keylo-provenance.json`
- `keylo-sbom.json`
- `keylo-signature.json`

新发布的 Release 还包含 `keylo-${VERSION}-linux-amd64`、`SHA256SUMS` 和 `LICENSE`，
资产总数必须为七。许可来自 Tag 对应的源码提交。历史 Release 保留原有资产。
二进制从按 digest 拉取的 linux/amd64 镜像导出的 rootfs 中提取。提取前检查文件为可执行文件，
并检查运行依赖和前端资源。指定 `--binary-output` 时只创建新文件，不覆盖已有路径。
提取失败时不保留成品。发布工作流检查提取文件的版本，并在提升镜像标签前生成和核对校验和。

从 Release 下载后，工作流比较下载的 `SHA256SUMS` 与发布前文件，再执行
`sha256sum --check SHA256SUMS` 核对二进制、四个 JSON 文件和许可文件。工作流还会复查 JSON 产物清单，
核验镜像 digest 和签名。镜像签名覆盖镜像 digest，裸二进制未单独签名。
单独获得校验和与二进制不能证明来源，须结合已验签镜像及提取过程核对。

`keylo-artifact-manifest.json` 是发布证据资产。它证明 workflow 在本地步骤中核对了清单字段和文件摘要。资产存在不等于 GHCR digest 已从远端重新核验，不等于 Cosign 信任链已在发布后重新核验，也不等于生产部署或生产迁移已完成。
