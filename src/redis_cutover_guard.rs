use crate::redis_state_migration::MigrationPlanSummary;
use std::fmt;

/// 切换前摘要检查的失败原因。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CutoverGuardError {
    /// 没有候选记录，无法证明扫描覆盖了需要迁移的状态。
    EmptyPlan,
    /// 摘要总数与各分类计数不一致，拒绝使用不完整证据。
    InconsistentSummary { total: u64, classified: u64 },
    /// 仍有 PostgreSQL 目标缺失的 Redis 状态。
    Pending { ready: u64 },
    /// 存在目标行冲突或 Redis TTL/值不符合迁移约束。
    Conflict { conflicts: u64 },
    /// 存在无法安全解析或校验的状态。
    Invalid { invalid: u64 },
}

impl fmt::Display for CutoverGuardError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyPlan => formatter.write_str("redis_state_migration_plan_empty"),
            Self::InconsistentSummary { total, classified } => write!(
                formatter,
                "redis_state_migration_summary_inconsistent: total={total}, classified={classified}"
            ),
            Self::Pending { ready } => {
                write!(formatter, "redis_state_migration_pending: ready={ready}")
            }
            Self::Conflict { conflicts } => {
                write!(
                    formatter,
                    "redis_state_migration_conflict: conflicts={conflicts}"
                )
            }
            Self::Invalid { invalid } => {
                write!(
                    formatter,
                    "redis_state_migration_invalid: invalid={invalid}"
                )
            }
        }
    }
}

impl std::error::Error for CutoverGuardError {}

/// 只根据只读扫描摘要判断是否允许进入显式切换步骤。
///
/// 该函数不连接 Redis/PostgreSQL，也不修改 AppState。空摘要、缺失目标、冲突和
/// 无法校验的值都拒绝通过。调用方仍需在受控流程中执行实际切换和回滚。
pub fn ensure_cutover_ready(summary: &MigrationPlanSummary) -> Result<(), CutoverGuardError> {
    let classified = summary
        .ready
        .saturating_add(summary.already_present)
        .saturating_add(summary.conflicts)
        .saturating_add(summary.invalid);
    if summary.total != classified {
        return Err(CutoverGuardError::InconsistentSummary {
            total: summary.total,
            classified,
        });
    }
    if summary.total == 0 {
        return Err(CutoverGuardError::EmptyPlan);
    }
    if summary.invalid > 0 {
        return Err(CutoverGuardError::Invalid {
            invalid: summary.invalid,
        });
    }
    if summary.conflicts > 0 {
        return Err(CutoverGuardError::Conflict {
            conflicts: summary.conflicts,
        });
    }
    if summary.ready > 0 {
        return Err(CutoverGuardError::Pending {
            ready: summary.ready,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn summary(
        total: u64,
        ready: u64,
        already_present: u64,
        conflicts: u64,
        invalid: u64,
    ) -> MigrationPlanSummary {
        MigrationPlanSummary {
            total,
            ready,
            already_present,
            conflicts,
            invalid,
            ..MigrationPlanSummary::default()
        }
    }

    #[test]
    fn cutover_requires_non_empty_matching_summary() {
        assert_eq!(ensure_cutover_ready(&summary(1, 0, 1, 0, 0)), Ok(()));
        assert_eq!(
            ensure_cutover_ready(&summary(0, 0, 0, 0, 0)),
            Err(CutoverGuardError::EmptyPlan)
        );
    }

    #[test]
    fn cutover_rejects_pending_conflict_invalid_and_inconsistent_counts() {
        assert_eq!(
            ensure_cutover_ready(&summary(1, 1, 0, 0, 0)),
            Err(CutoverGuardError::Pending { ready: 1 })
        );
        assert_eq!(
            ensure_cutover_ready(&summary(1, 0, 0, 1, 0)),
            Err(CutoverGuardError::Conflict { conflicts: 1 })
        );
        assert_eq!(
            ensure_cutover_ready(&summary(1, 0, 0, 0, 1)),
            Err(CutoverGuardError::Invalid { invalid: 1 })
        );
        assert!(matches!(
            ensure_cutover_ready(&summary(2, 0, 1, 0, 0)),
            Err(CutoverGuardError::InconsistentSummary {
                total: 2,
                classified: 1
            })
        ));
    }
}
