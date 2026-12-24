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
fn standalone_manifest_distinguishes_compatibility_routes_from_pki() {
    for mode in [KeyloMode::StandaloneAdmin, KeyloMode::StandaloneIam] {
        let manifest = mode.mode_manifest();
        for key in ["tenant-self-service", "scheduler", "entitlements", "quota"] {
            let module = manifest.module(key).unwrap();
            assert_eq!(module.state, ModeModuleState::Unavailable);
            assert!(module.reason.contains("compatibility API"));
        }
        for key in ["scheduler-catalog", "entitlement-engine", "quota-store"] {
            let dependency = manifest.dependency(key).unwrap();
            assert!(!dependency.available);
            assert!(dependency.reason.contains("compatibility API"));
        }
    }
    let pki = KeyloMode::StandalonePki.mode_manifest();
    for key in ["tenant-self-service", "scheduler", "entitlements", "quota"] {
        let module = pki.module(key).unwrap();
        assert_eq!(module.state, ModeModuleState::Unavailable);
        assert!(!module.reason.contains("compatibility API"));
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
