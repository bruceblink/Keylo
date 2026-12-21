# 受控迁移窗口门禁

`scripts/check_migration_window.py` 只校验一次生产迁移窗口的输入，并生成可审查的 JSON 门禁报告。它不连接数据库或生产服务，不读取生产凭据，不启动容器，不执行部署或数据迁移。

## 门禁范围

- 只接受已验收的 `v3.0.0-rc.2` Tag 和完整 GHCR digest。Tag 与 digest 必须匹配。
- 维护窗口必须使用 `Z` 结尾的 UTC 时间，开始时间必须早于结束时间，窗口不能已经过期。
- 备份清单必须包含 PostgreSQL、Redis、secret 和配置四类加密备份。每项必须包含安全标识、SHA-256、大小、创建时间和核验时间。
- 审批记录必须绑定目标、Tag、digest 和备份清单摘要。审批有效期必须覆盖整个维护窗口。
- 默认意图为 `dry-run`。`execute` 只表示审批记录允许执行；本脚本仍只生成报告，`execution_performed` 永远为 `false`。
- 输出只包含安全标识、摘要和状态，不包含原始文件路径、secret 或原始载荷。报告使用独占创建，重复写入会失败。

## 备份清单格式

备份清单只保存已核验的摘要和安全标识。不要写入真实路径、凭据或备份内容：

```json
{
  "schema": 1,
  "backup_set_id": "backup-set-001",
  "created_at": "2026-12-22T08:00:00Z",
  "verified_at": "2026-12-22T10:00:00Z",
  "items": [
    {
      "name": "postgres-main",
      "kind": "postgres",
      "sha256": "<64 lowercase hexadecimal characters>",
      "size_bytes": 123456,
      "created_at": "2026-12-22T08:00:00Z",
      "verified_at": "2026-12-22T09:00:00Z",
      "encrypted": true
    }
  ]
}
```

清单必须另外包含 `redis`、`secrets` 和 `config` 类型。审批记录中的 `backup_manifest_sha256` 是门禁对规范化清单计算的摘要。

## 审批记录格式

审批记录必须使用以下字段。`execute_authorized` 只有在维护者明确批准执行时才可以为 `true`：

```json
{
  "schema": 1,
  "approval_id": "approval-001",
  "approved_by": "release-manager",
  "approved_at": "2026-12-22T11:00:00Z",
  "expires_at": "2026-12-23T05:00:00Z",
  "scope": "keylo-production-migration",
  "target_id": "production-keylo-001",
  "tag": "v3.0.0-rc.2",
  "image": "ghcr.io/bruceblink/keylo@sha256:6396a7a5c95893b6369000491ce08ee5260d66ba659abea6312d1f09bdf033cb",
  "backup_manifest_sha256": "<规范化备份清单的 SHA-256>",
  "intent": "dry-run",
  "execute_authorized": false
}
```

## 执行检查

下面的命令只校验文件并输出门禁报告。时间和摘要必须替换为现场已核验值：

```bash
python3 scripts/check_migration_window.py \
  --tag v3.0.0-rc.2 \
  --image ghcr.io/bruceblink/keylo@sha256:6396a7a5c95893b6369000491ce08ee5260d66ba659abea6312d1f09bdf033cb \
  --target-id production-keylo-001 \
  --window-start 2026-12-23T00:00:00Z \
  --window-end 2026-12-23T04:00:00Z \
  --backup-manifest ./backup-manifest.json \
  --recovery-point recovery-point-001 \
  --rollback-target rollback-target-001 \
  --approval-record ./approval.json \
  --intent dry-run \
  --json ./migration-window-report.json
```

`execute` 意图需要审批记录同时声明 `intent: "execute"` 和 `execute_authorized: true`。即使通过，脚本仍不会执行生产操作；部署和迁移必须由单独的受控工具、现场授权和回滚检查完成。

## 离线测试

```bash
python3 -m unittest scripts.test_migration_window -v
python3 -m py_compile scripts/check_migration_window.py scripts/test_migration_window.py
```

