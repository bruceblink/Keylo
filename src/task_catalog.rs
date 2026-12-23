use crate::config::KeyloMode;

/// Explicit asynchronous task categories currently exposed by the runtime.
///
/// This catalog is intentionally small. It is the controlled task-type
/// allowlist. Persistent scheduler claim and result paths execute only types
/// registered here before a handler can start them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TaskKind {
    ThirdPartyUserImport,
}

impl TaskKind {
    pub const fn key(self) -> &'static str {
        match self {
            Self::ThirdPartyUserImport => "third-party-user-import",
        }
    }
}

/// Return whether a task may be started in the selected functional mode.
///
/// Standalone IAM has no general data-import task surface. Invalid modes fail
/// closed. Standalone Admin and SaaS Platform retain the existing import API;
/// Persistent task catalog entries are separate from runtime worker admission;
/// this module does not execute tasks or write scheduler claims.
pub const fn task_enabled(mode: &KeyloMode, task: TaskKind) -> bool {
    match task {
        TaskKind::ThirdPartyUserImport => {
            matches!(mode, KeyloMode::StandaloneAdmin | KeyloMode::SaasPlatform)
        }
    }
}

pub fn ensure_task_enabled(mode: &KeyloMode, task: TaskKind) -> Result<(), &'static str> {
    if task_enabled(mode, task) {
        Ok(())
    } else {
        Err("task is disabled in the selected Keylo mode")
    }
}

#[cfg(test)]
mod tests {
    use super::{ensure_task_enabled, task_enabled, TaskKind};
    use crate::config::KeyloMode;

    #[test]
    fn import_task_is_enabled_only_for_admin_and_saas_modes() {
        let task = TaskKind::ThirdPartyUserImport;
        assert!(task_enabled(&KeyloMode::StandaloneAdmin, task));
        assert!(!task_enabled(&KeyloMode::StandaloneIam, task));
        assert!(task_enabled(&KeyloMode::SaasPlatform, task));
        assert!(!task_enabled(&KeyloMode::parse("standalone-pki"), task));
        assert!(!task_enabled(
            &KeyloMode::Invalid("unknown".to_owned()),
            task
        ));
        assert_eq!(task.key(), "third-party-user-import");
    }

    #[test]
    fn disabled_task_returns_a_stable_error() {
        let error = ensure_task_enabled(&KeyloMode::StandaloneIam, TaskKind::ThirdPartyUserImport)
            .unwrap_err();
        assert_eq!(error, "task is disabled in the selected Keylo mode");
    }
}
