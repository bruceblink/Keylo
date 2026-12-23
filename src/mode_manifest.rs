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

/// Runtime state of one mode dependency during startup/readiness checks.
///
/// `ModeDependencyStatus::available` is static manifest metadata. This enum is
/// deliberately separate so a mode can advertise an unavailable optional
/// capability without making the normal standalone runtime unready.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModeDependencyHealthState {
    Ready,
    Disabled,
    NotConfigured,
    NotReady,
    Unsupported,
    InvalidMode,
}

impl ModeDependencyHealthState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::Disabled => "disabled",
            Self::NotConfigured => "not_configured",
            Self::NotReady => "not_ready",
            Self::Unsupported => "unsupported",
            Self::InvalidMode => "invalid_mode",
        }
    }
}

/// Runtime readiness for one dependency declared by a mode manifest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModeDependencyHealth {
    pub key: &'static str,
    /// Static capability metadata copied from the mode manifest.
    pub available: bool,
    /// Whether this mode must have the dependency before it can be ready.
    pub required: bool,
    pub state: ModeDependencyHealthState,
    pub ready: bool,
    pub reason: &'static str,
}

/// Runtime startup/readiness result for all dependencies declared by a mode.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModeStartupHealth {
    pub mode: String,
    pub dependencies: Vec<ModeDependencyHealth>,
    pub ready: bool,
}

impl ModeStartupHealth {
    pub fn dependency(&self, key: &str) -> Option<&ModeDependencyHealth> {
        self.dependencies
            .iter()
            .find(|dependency| dependency.key == key)
    }

    pub fn blocking_dependency(&self) -> Option<&ModeDependencyHealth> {
        self.dependencies
            .iter()
            .find(|dependency| dependency.required && !dependency.ready)
    }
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
    /// production readiness or database health.
    pub fn mode_manifest(&self) -> KeyloModeManifest {
        let invalid_reason = match self {
            Self::Invalid(_) => Some("KEYLO_MODE is invalid; all modules fail closed"),
            _ => None,
        };
        let iam = matches!(self, Self::StandaloneIam);
        let saas = matches!(self, Self::SaasPlatform);
        let pki = matches!(self, Self::StandalonePki);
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
                !invalid && !pki,
                if pki {
                    "Not part of standalone-pki"
                } else {
                    "Application and service client routes are available"
                },
            ),
        ];

        if pki {
            modules.push(module(
                "private-ca",
                true,
                "Private CA management routes are available",
            ));
        }

        modules.push(if invalid {
            unavailable("organization-management", invalid_reason.unwrap())
        } else if iam {
            unavailable("organization-management", "Disabled in standalone-iam")
        } else if pki {
            unavailable("organization-management", "Disabled in standalone-pki")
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
        } else if pki {
            unavailable("resources", "Disabled in standalone-pki")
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
        } else if pki {
            unavailable("customer-support", "Disabled in standalone-pki")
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
            module(
                "tenant-self-service",
                true,
                "SaaS tenant self-service routes are available",
            )
        } else {
            unavailable("tenant-self-service", "Not part of this standalone mode")
        });
        for (key, reason) in [
            (
                "scheduler",
                "Persistent scheduler routes and runtime are available",
            ),
            ("entitlements", "Tenant entitlement routes are available"),
            ("quota", "Tenant quota routes and store are available"),
        ] {
            modules.push(if invalid {
                unavailable(key, invalid_reason.unwrap())
            } else if saas {
                module(key, true, reason)
            } else {
                unavailable(key, "Not part of this standalone mode")
            });
        }

        let dependencies = if invalid {
            vec![
                dependency("postgresql", false, invalid_reason.unwrap()),
                dependency("scheduler-catalog", false, invalid_reason.unwrap()),
                dependency("entitlement-engine", false, invalid_reason.unwrap()),
                dependency("quota-store", false, invalid_reason.unwrap()),
            ]
        } else if saas {
            vec![
                dependency(
                    "postgresql",
                    true,
                    "PostgreSQL-backed runtime is implemented",
                ),
                dependency(
                    "scheduler-catalog",
                    true,
                    "PostgreSQL-backed scheduler catalog is implemented",
                ),
                dependency(
                    "entitlement-engine",
                    true,
                    "PostgreSQL-backed entitlement records are implemented",
                ),
                dependency(
                    "quota-store",
                    true,
                    "PostgreSQL-backed quota store is implemented",
                ),
            ]
        } else if pki {
            vec![
                dependency(
                    "postgresql",
                    true,
                    "PostgreSQL is required for standalone-pki",
                ),
                dependency(
                    "scheduler-catalog",
                    false,
                    "Not part of standalone-pki first slice",
                ),
                dependency("entitlement-engine", false, "Not part of standalone-pki"),
                dependency("quota-store", false, "Not part of standalone-pki"),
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
                    "Not part of this standalone mode",
                ),
                dependency(
                    "entitlement-engine",
                    false,
                    "Not part of this standalone mode",
                ),
                dependency("quota-store", false, "Not part of this standalone mode"),
            ]
        };

        KeyloModeManifest {
            mode: self.as_str().to_owned(),
            modules,
            dependencies,
        }
    }

    /// Check mode dependencies using only startup state already known by the
    /// caller. The manifest remains static metadata; this method reports
    /// actual configuration and connection state separately.
    pub fn startup_dependency_health(
        &self,
        database_configured: bool,
        database_ready: bool,
        database_disabled: bool,
    ) -> ModeStartupHealth {
        let manifest = self.mode_manifest();
        let invalid = matches!(self, Self::Invalid(_));
        let dependencies = manifest
            .dependencies
            .iter()
            .map(|dependency| {
                let required = self.dependency_required(dependency.key);
                if invalid {
                    return ModeDependencyHealth {
                        key: dependency.key,
                        available: dependency.available,
                        required: true,
                        state: ModeDependencyHealthState::InvalidMode,
                        ready: false,
                        reason: "KEYLO_MODE is invalid; dependency startup is blocked",
                    };
                }

                if dependency.key == "postgresql" {
                    return if database_disabled {
                        ModeDependencyHealth {
                            key: dependency.key,
                            available: dependency.available,
                            required,
                            state: ModeDependencyHealthState::Disabled,
                            ready: !matches!(self, Self::StandalonePki),
                            reason: if matches!(self, Self::StandalonePki) {
                                "standalone-pki requires PostgreSQL and rejects in-memory fallback"
                            } else {
                                "PostgreSQL is disabled by explicit in-memory fallback"
                            },
                        }
                    } else if database_ready {
                        ModeDependencyHealth {
                            key: dependency.key,
                            available: dependency.available,
                            required,
                            state: ModeDependencyHealthState::Ready,
                            ready: true,
                            reason: "PostgreSQL connection is ready",
                        }
                    } else if !database_configured {
                        ModeDependencyHealth {
                            key: dependency.key,
                            available: dependency.available,
                            required,
                            state: ModeDependencyHealthState::NotConfigured,
                            ready: false,
                            reason: "DATABASE_URL is not configured",
                        }
                    } else {
                        ModeDependencyHealth {
                            key: dependency.key,
                            available: dependency.available,
                            required,
                            state: ModeDependencyHealthState::NotReady,
                            ready: false,
                            reason: "PostgreSQL connection is not ready",
                        }
                    };
                }

                if dependency.available {
                    ModeDependencyHealth {
                        key: dependency.key,
                        available: true,
                        required,
                        state: ModeDependencyHealthState::Ready,
                        ready: true,
                        reason: dependency.reason,
                    }
                } else {
                    ModeDependencyHealth {
                        key: dependency.key,
                        available: false,
                        required,
                        state: ModeDependencyHealthState::Unsupported,
                        ready: false,
                        reason: dependency.reason,
                    }
                }
            })
            .collect::<Vec<_>>();
        let ready = dependencies
            .iter()
            .all(|dependency| !dependency.required || dependency.ready);

        ModeStartupHealth {
            mode: self.as_str().to_owned(),
            dependencies,
            ready,
        }
    }

    fn dependency_required(&self, key: &str) -> bool {
        match self {
            Self::StandaloneAdmin | Self::StandaloneIam => key == "postgresql",
            Self::SaasPlatform | Self::StandalonePki => key == "postgresql",
            Self::Invalid(_) => true,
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
    use super::{KeyloMode, ModeDependencyHealthState, ModeModuleState};

    #[test]
    fn saas_manifest_reports_application_modules_and_dependencies() {
        let manifest = KeyloMode::SaasPlatform.mode_manifest();

        assert_eq!(manifest.mode, "saas-platform");
        assert_eq!(
            manifest.module("authentication").unwrap().state,
            ModeModuleState::Enabled
        );
        assert_eq!(
            manifest.module("tenant-self-service").unwrap().state,
            ModeModuleState::Enabled
        );
        for key in ["scheduler", "entitlements", "quota"] {
            assert_eq!(
                manifest.module(key).unwrap().state,
                ModeModuleState::Enabled
            );
        }
        for key in ["scheduler-catalog", "entitlement-engine", "quota-store"] {
            assert!(manifest.dependency(key).unwrap().available);
        }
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
    fn standalone_pki_manifest_requires_postgresql_and_disables_other_modules() {
        let mode = KeyloMode::parse("standalone-pki");
        let manifest = mode.mode_manifest();

        assert_eq!(manifest.mode, "standalone-pki");
        for key in [
            "authentication",
            "authorization",
            "administration",
            "account-center",
            "private-ca",
        ] {
            assert_eq!(
                manifest.module(key).unwrap().state,
                ModeModuleState::Enabled,
                "{key} must be enabled in Standalone PKI"
            );
        }
        for key in [
            "applications",
            "organization-management",
            "resources",
            "customer-support",
            "tenant-self-service",
            "scheduler",
            "entitlements",
            "quota",
        ] {
            assert_eq!(
                manifest.module(key).unwrap().state,
                ModeModuleState::Unavailable,
                "{key} must be unavailable in Standalone PKI"
            );
        }
        assert!(manifest.dependency("postgresql").unwrap().available);
        for key in ["scheduler-catalog", "entitlement-engine", "quota-store"] {
            assert!(!manifest.dependency(key).unwrap().available);
        }

        let missing_database = mode.startup_dependency_health(false, false, false);
        let postgres = missing_database.dependency("postgresql").unwrap();
        assert!(postgres.required);
        assert!(!missing_database.ready);
        assert_eq!(postgres.state, ModeDependencyHealthState::NotConfigured);

        let in_memory = mode.startup_dependency_health(false, false, true);
        let postgres = in_memory.dependency("postgresql").unwrap();
        assert!(postgres.required);
        assert!(!in_memory.ready);
        assert_eq!(postgres.state, ModeDependencyHealthState::Disabled);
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

    #[test]
    fn startup_health_separates_manifest_metadata_for_all_supported_modes() {
        for mode in [
            KeyloMode::StandaloneAdmin,
            KeyloMode::StandaloneIam,
            KeyloMode::SaasPlatform,
        ] {
            let manifest = mode.mode_manifest();
            let health = mode.startup_dependency_health(true, true, false);

            assert_eq!(manifest.mode, health.mode);
            assert!(manifest.dependency("postgresql").unwrap().available);
            assert_eq!(
                health.dependency("postgresql").unwrap().state,
                ModeDependencyHealthState::Ready
            );
            assert_eq!(
                health.dependency("postgresql").unwrap().available,
                manifest.dependency("postgresql").unwrap().available
            );
            let scheduler = health.dependency("scheduler-catalog").unwrap();
            if mode == KeyloMode::SaasPlatform {
                assert_eq!(scheduler.state, ModeDependencyHealthState::Ready);
                assert!(scheduler.ready);
            } else {
                assert_eq!(scheduler.state, ModeDependencyHealthState::Unsupported);
                assert!(!scheduler.ready);
            }
        }
    }

    #[test]
    fn standalone_modes_allow_optional_unimplemented_dependencies() {
        for mode in [KeyloMode::StandaloneAdmin, KeyloMode::StandaloneIam] {
            let health = mode.startup_dependency_health(true, true, false);

            assert!(health.ready);
            for key in ["scheduler-catalog", "entitlement-engine", "quota-store"] {
                let dependency = health.dependency(key).unwrap();
                assert!(!dependency.required);
                assert!(!dependency.ready);
                assert_eq!(dependency.state, ModeDependencyHealthState::Unsupported);
            }
        }
    }

    #[test]
    fn saas_mode_requires_only_postgresql_for_startup() {
        let health = KeyloMode::SaasPlatform.startup_dependency_health(true, true, false);

        assert!(health.ready);
        assert!(health.blocking_dependency().is_none());
        assert!(health.dependency("postgresql").unwrap().required);
        for key in ["scheduler-catalog", "entitlement-engine", "quota-store"] {
            let dependency = health.dependency(key).unwrap();
            assert!(!dependency.required);
            assert!(dependency.ready);
            assert_eq!(dependency.state, ModeDependencyHealthState::Ready);
        }
    }

    #[test]
    fn invalid_mode_dependency_health_fails_closed() {
        let health =
            KeyloMode::Invalid("unknown".to_owned()).startup_dependency_health(true, true, false);

        assert!(!health.ready);
        assert!(health.dependencies.iter().all(|dependency| dependency.state
            == ModeDependencyHealthState::InvalidMode
            && !dependency.ready
            && dependency.required));
    }

    #[test]
    fn postgres_dependency_reports_missing_and_explicit_fallback_states() {
        let missing = KeyloMode::StandaloneAdmin.startup_dependency_health(false, false, false);
        assert_eq!(
            missing.dependency("postgresql").unwrap().state,
            ModeDependencyHealthState::NotConfigured
        );
        assert!(!missing.ready);

        let disabled = KeyloMode::StandaloneAdmin.startup_dependency_health(false, false, true);
        assert_eq!(
            disabled.dependency("postgresql").unwrap().state,
            ModeDependencyHealthState::Disabled
        );
        assert!(disabled.ready);
    }
}
