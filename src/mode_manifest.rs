use crate::config::KeyloMode;

/// Current state of one functional module in the selected runtime mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModeModuleState {
    Enabled,
    Unavailable,
}

impl ModeModuleState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Enabled => "enabled",
            Self::Unavailable => "unavailable",
        }
    }
}

/// Typed module entry exposed by the setup status manifest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModeModuleStatus {
    pub key: &'static str,
    pub state: ModeModuleState,
    pub reason: &'static str,
}

/// Typed dependency entry exposed by the setup status manifest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModeDependencyStatus {
    pub key: &'static str,
    pub available: bool,
    pub reason: &'static str,
}

/// Complete, deterministic description of the selected functional mode.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyloModeManifest {
    pub mode: String,
    pub modules: Vec<ModeModuleStatus>,
    pub dependencies: Vec<ModeDependencyStatus>,
}

impl KeyloModeManifest {
    pub fn module(&self, key: &str) -> Option<&ModeModuleStatus> {
        self.modules.iter().find(|module| module.key == key)
    }

    pub fn dependency(&self, key: &str) -> Option<&ModeDependencyStatus> {
        self.dependencies
            .iter()
            .find(|dependency| dependency.key == key)
    }
}

impl KeyloMode {
    /// Build the mode manifest without consulting external state.
    ///
    /// The manifest describes compiled and routed capability. It does not claim
    /// production readiness, database health, or a completed SaaS foundation.
    pub fn mode_manifest(&self) -> KeyloModeManifest {
        let invalid_reason = match self {
            Self::Invalid(_) => Some("KEYLO_MODE is invalid; all modules fail closed"),
            _ => None,
        };
        let iam = matches!(self, Self::StandaloneIam);
        let saas = matches!(self, Self::SaasPlatform);
        let invalid = invalid_reason.is_some();

        let mut modules = vec![
            module(
                "authentication",
                !invalid,
                "Authentication routes are available",
            ),
            module(
                "authorization",
                !invalid,
                "RBAC and authorization routes are available",
            ),
            module(
                "administration",
                !invalid,
                "Administration routes are available",
            ),
            module(
                "account-center",
                !invalid,
                "Account center routes are available",
            ),
            module(
                "applications",
                !invalid,
                "Application and service client routes are available",
            ),
        ];

        modules.push(if invalid {
            unavailable("organization-management", invalid_reason.unwrap())
        } else if iam {
            unavailable("organization-management", "Disabled in standalone-iam")
        } else {
            module(
                "organization-management",
                true,
                "Organization management routes are available",
            )
        });
        modules.push(if invalid {
            unavailable("resources", invalid_reason.unwrap())
        } else if iam {
            unavailable("resources", "Disabled in standalone-iam")
        } else {
            module(
                "resources",
                true,
                "Resource management routes are available",
            )
        });
        modules.push(if invalid {
            unavailable("customer-support", invalid_reason.unwrap())
        } else if iam {
            unavailable("customer-support", "Disabled in standalone-iam")
        } else {
            module(
                "customer-support",
                true,
                "Customer support routes are available",
            )
        });
        modules.push(if invalid {
            unavailable("tenant-self-service", invalid_reason.unwrap())
        } else if saas {
            unavailable(
                "tenant-self-service",
                "K9 SaaS tenant self-service is not implemented",
            )
        } else {
            unavailable("tenant-self-service", "Not part of this standalone mode")
        });
        modules.push(unavailable(
            "scheduler",
            invalid_reason.unwrap_or("K8 scheduler catalog is not implemented"),
        ));
        modules.push(unavailable(
            "entitlements",
            invalid_reason.unwrap_or("K9 entitlement engine is not implemented"),
        ));
        modules.push(unavailable(
            "quota",
            invalid_reason.unwrap_or("K9 quota store is not implemented"),
        ));

        let dependencies = if invalid {
            vec![
                dependency("postgresql", false, invalid_reason.unwrap()),
                dependency("scheduler-catalog", false, invalid_reason.unwrap()),
                dependency("entitlement-engine", false, invalid_reason.unwrap()),
                dependency("quota-store", false, invalid_reason.unwrap()),
            ]
        } else {
            vec![
                dependency(
                    "postgresql",
                    true,
                    "PostgreSQL-backed runtime is implemented",
                ),
                dependency(
                    "scheduler-catalog",
                    false,
                    "K8 scheduler catalog is not implemented",
                ),
                dependency(
                    "entitlement-engine",
                    false,
                    "K9 entitlement engine is not implemented",
                ),
                dependency("quota-store", false, "K9 quota store is not implemented"),
            ]
        };

        KeyloModeManifest {
            mode: self.as_str().to_owned(),
            modules,
            dependencies,
        }
    }
}

fn module(key: &'static str, enabled: bool, reason: &'static str) -> ModeModuleStatus {
    if enabled {
        ModeModuleStatus {
            key,
            state: ModeModuleState::Enabled,
            reason,
        }
    } else {
        unavailable(key, reason)
    }
}

fn unavailable(key: &'static str, reason: &'static str) -> ModeModuleStatus {
    ModeModuleStatus {
        key,
        state: ModeModuleState::Unavailable,
        reason,
    }
}

fn dependency(key: &'static str, available: bool, reason: &'static str) -> ModeDependencyStatus {
    ModeDependencyStatus {
        key,
        available,
        reason,
    }
}

#[cfg(test)]
mod tests {
    use super::{KeyloMode, ModeModuleState};

    #[test]
    fn manifests_keep_shared_modules_and_report_missing_k8_k9_dependencies() {
        let manifest = KeyloMode::SaasPlatform.mode_manifest();

        assert_eq!(manifest.mode, "saas-platform");
        assert_eq!(
            manifest.module("authentication").unwrap().state,
            ModeModuleState::Enabled
        );
        assert_eq!(
            manifest.module("tenant-self-service").unwrap().state,
            ModeModuleState::Unavailable
        );
        assert!(!manifest.dependency("scheduler-catalog").unwrap().available);
        assert!(!manifest.dependency("entitlement-engine").unwrap().available);
        assert!(!manifest.dependency("quota-store").unwrap().available);
    }

    #[test]
    fn standalone_iam_manifest_matches_route_boundary() {
        let manifest = KeyloMode::StandaloneIam.mode_manifest();

        assert_eq!(
            manifest.module("organization-management").unwrap().state,
            ModeModuleState::Unavailable
        );
        assert_eq!(
            manifest.module("resources").unwrap().state,
            ModeModuleState::Unavailable
        );
        assert_eq!(
            manifest.module("customer-support").unwrap().state,
            ModeModuleState::Unavailable
        );
        assert_eq!(
            manifest.module("applications").unwrap().state,
            ModeModuleState::Enabled
        );
    }

    #[test]
    fn invalid_mode_manifest_fails_closed() {
        let manifest = KeyloMode::Invalid("unknown".to_owned()).mode_manifest();

        assert!(manifest
            .modules
            .iter()
            .all(|module| module.state == ModeModuleState::Unavailable));
        assert!(manifest
            .dependencies
            .iter()
            .all(|dependency| !dependency.available));
    }
}
