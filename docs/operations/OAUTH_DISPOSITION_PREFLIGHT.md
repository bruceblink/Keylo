# 历史 OAuth 上游凭据处置离线预审（未发布开发线）

## 适用范围

本候选只检查既有聚合盘点报告及证据引用清单，不连接 PostgreSQL、第三方 Provider、生产 API 或外部系统，不读取原始 token，不执行 SQL，不撤销或删除任何实际凭据。不得把报告、引用齐全或命令成功退出作为处置授权。

现有 [历史 OAuth 上游凭据盘点](OAUTH_CREDENTIAL_INVENTORY.md) 是聚合计数的唯一契约。仓库内 R16-B1 已停止读写上游 token 值；但 src/db/oauth.rs 的账户查询、src/models/oauth.rs 的 UserOAuthAccountResponse 及 src/routes/oauth.rs 的账户查询接口仍保留历史 token_expires_at。逻辑置空 expiry 将改变部分客户端可见数据，必须审查外部兼容性，不得据此修改当前 API 字段或直接清除生产数据。

## 输入与证据引用

只接受两个本地 UTF-8 JSON 普通文件（各不超过 64 KiB）：原始 schema_version=1 盘点 JSON 与 schema_version=1 证据引用清单。不要提交实际盘点、备份、业务标识或审批材料至 Git。

清单只接受以下字段：

- schema_version：整数 1。
- snapshot：id（非敏感的内部快照引用，1–64 个 ASCII 字母、数字、下划线或连字符，首位必须为字母或数字）、captured_at_utc（UTC 秒精度时间 YYYY-MM-DDTHH:MM:SSZ）、code_revision（40 位小写 Git SHA）、inventory_sha256（原始报告文件字节的 64 位小写 SHA-256）。
- evidence_sha256：以下六个固定键，每个值为 null（未提供引用）或对应受控证据文件的 64 位小写 SHA-256：
  - authorized_snapshot：隔离快照授权、时间、版本与身份确认。
  - external_consumers_and_expiry_compatibility：仓库外调用方、报表、ETL、备份及运维脚本确认；包括 token_expires_at 可见行为。
  - upstream_revocation_scope：上游撤销能力、范围、业务影响、责任人。
  - retention_backup_wal_and_logs：适用保留政策、备份、WAL、日志及复制节点边界。
  - restore_rehearsal：针对已授权处置范围的实际恢复演练与恢复目标。
  - scope_window_write_freeze_rollback_and_acceptance_approval：生产处置范围、窗口、写入冻结、回滚及验收的明确审批记录。

工具只检查引用格式与是否缺失，不打开上述六类证据文件，不验证其真实性、内容、签名、审批人、有效期或是否适用于目标快照；这些都必须由人工复核。不要填入虚构摘要作为证据。

## 输出与退出规则

调用：

    python3 scripts/oauth_disposition_preflight.py --inventory inventory.json --evidence evidence.json

成功解析后输出一份 JSON，包含两个输入文件的 SHA-256、代码 revision、受影响账户的聚合计数、状态及缺失引用键。potentially_affected_accounts = with_any_token + expiry_without_token，表示计划置空三列时在该快照中至少一列非 NULL 的账户数；不是当前生产记录数。expiry_metadata_accounts 单独统计可能改变可见过期时间的账户。零记录不等于上游撤销或安全擦除。

- 退出 2：blocked_missing_references，引用不全。
- 退出 0：references_present_manual_review_required，仅表示引用形式齐全，仍需人工复核。
- 退出 1：输入不可用、结构或计数不符、摘要不匹配等，拒绝且无部分报告。

所有有效报告的 execution_authorized 恒为 false。不得将此工具接入自动清理或撤销流水线。实际执行需独立审批、单独实施及验证，且必须保留用户关联、Provider 配置、Keylo 会话和 MFA 的既有安全边界。本候选不改变数据库 schema、应用代码、版本或 Release 门禁。

## 验收

运行 Python unittest 测试，覆盖原有盘点、空凭据交集不可能的计数、摘要绑定、受影响账户并集、未知字段、重复 JSON 键、错误时间/版本、零记录仍阻塞、部分引用及所有引用齐全仍不授权。CI 复用既有原生 PostgreSQL 盘点 Job，新增真实盘点报告至离线 CLI 的字节级集成测试：缺失引用、引用齐全仍不授权、摘要不匹配拒绝、两份输入不变、盘点状态不变。本地 Python 全量回归 52/52、原生 PostgreSQL 18.3 盘点/预审 7/7、合成处置与逻辑备份恢复 6/6，临时数据库及角色遗留为 0。PR #45 已通过完整 PR CI、Rebase 合并及独立 [main CI 49127547772](https://github.com/bruceblink/Keylo/actions/runs/49127547772)。

## 聚合结果核对（未发布开发候选）

结果核对工具复用原始盘点及证据清单校验契约，只接受本地聚合报告。输入为原始盘点 JSON、对应证据引用清单、用于比较的后续盘点 JSON。三份文件均应在经授权的环境中取得。工具不连接数据库，不执行实际数据变更。

调用：

    python3 scripts/oauth_disposition_reconcile.py --before before.json --evidence evidence.json --after after.json

比较范围固定为已记录的三列逻辑置空预期：账户总数保持原值，neither_token 等于原账户总数，其余历史凭据与过期时间聚合计数为零。该模型用于核对预期，不构成处置方案或执行许可。字段级差异报告只包含聚合计数。输出绑定三份输入的原始字节 SHA-256，不返回凭据、账户标识或证据文件内容。

- 退出 0：aggregate_match_manual_review_required，聚合计数符合预期且证据引用齐全；仍需人工核验。
- 退出 2：blocked_aggregate_mismatch 或 blocked_missing_references，聚合计数不符或证据引用不完整。
- 退出 1：无效输入、摘要不匹配或读取失败，无部分结果。

所有结果的 execution_authorized 与 disposition_verified 均为 false。聚合相等不能证明账户身份集合、关联数据、目标快照、执行过程或凭据物理擦除一致；不能证明上游授权已经撤销。后续报告的来源、时间、业务关联和审批材料仍须独立复核。现有合成恢复演练继续作为单独门禁，不宣称已完成新的数据库集成验收。

新增 Python 专项 11/11、全量回归 63/63 本地通过，接入现有 CI 验收步骤，不新增 Job。候选尚未合并。
