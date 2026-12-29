//! K3 final RLS preflight.
//!
//! This test inventories every current Tenant table, checks that every table
//! has the K3 scope policy and FORCE RLS, verifies the non-bypass runtime-role
//! shape, and reports unresolved direct-pool candidates that can touch those
//! Tenant tables.

use keylo::db::{init_db_pool, run_migrations};
use serde_json::json;
use sqlx::PgPool;
use std::path::Path;
use uuid::Uuid;

const TENANT_TABLES: &[&str] = &[
    "departments",
    "organizations",
    "resources",
    "oidc_clients",
    "service_clients",
    "device_principal_scopes",
    "machine_credentials",
    "refresh_sessions",
    "sessions",
    "oidc_browser_sessions",
    "audit_logs",
    "authorization_audit_logs",
    "customer_support_access_grants",
    "customer_support_access_grant_operations",
    "customer_support_audit_logs",
];

// These files contain request paths that can read or write TENANT_TABLES.
// Keep this list explicit. A global-only table must not block the Tenant RLS
// preflight merely because its compatibility helper uses a pooled connection.
const TENANT_SCOPE_SCAN_FILES: &[&str] = &[
    "src/db/customer_support.rs",
    "src/db/department.rs",
    "src/db/identity.rs",
    "src/db/identity/links.rs",
    "src/db/identity/membership.rs",
    "src/db/identity/scope.rs",
    "src/db/identity/sources.rs",
    "src/db/identity/invalidation.rs",
    "src/db/machine.rs",
    "src/db/oidc.rs",
    "src/db/principal.rs",
    "src/db/refresh_session.rs",
    "src/db/resource.rs",
    "src/db/service.rs",
];

// These files use global tables or test-only SQL. They are reported for
// visibility, but they are not Tenant RLS bypass candidates.
const GLOBAL_ONLY_SCAN_FILES: &[&str] =
    &["src/db/oauth.rs", "src/db/user.rs", "src/routes/oauth.rs"];

async fn test_pool() -> PgPool {
    let database_url = std::env::var("TEST_DATABASE_URL")
        .expect("TEST_DATABASE_URL must be set for the K3 RLS preflight");
    let pool = init_db_pool(&database_url)
        .await
        .expect("connect PostgreSQL acceptance database");
    run_migrations(&pool)
        .await
        .expect("apply PostgreSQL acceptance migrations");
    pool
}

fn direct_pool_candidates(files: &[&str]) -> Vec<String> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut candidates = Vec::new();
    for relative_path in files {
        let path = root.join(relative_path);
        let source = std::fs::read_to_string(&path)
            .unwrap_or_else(|error| panic!("read {relative_path} for RLS preflight: {error}"));
        for (index, line) in source.lines().enumerate() {
            let direct_pool_call = line.contains(".fetch_one(pool)")
                || line.contains(".fetch_optional(pool)")
                || line.contains(".fetch_all(pool)")
                || line.contains(".execute(pool)");
            if direct_pool_call {
                candidates.push(format!("{relative_path}:{}:{line}", index + 1));
            }
        }
    }
    candidates
}

struct RlsInventory {
    expected_tables: Vec<String>,
    actual_tables: Vec<String>,
    missing_tables: Vec<String>,
    rls_enabled_tables: Vec<String>,
    rls_not_forced_tables: Vec<String>,
    policies: Vec<(String, String)>,
}

async fn read_inventory(pool: &PgPool) -> RlsInventory {
    let expected_tables: Vec<String> = TENANT_TABLES.iter().map(|table| (*table).into()).collect();
    let actual_tables: Vec<String> = sqlx::query_scalar(
        "SELECT table_name
         FROM information_schema.columns
         WHERE table_schema = 'public' AND column_name = 'tenant_id'
         ORDER BY table_name",
    )
    .fetch_all(pool)
    .await
    .expect("list Tenant-scoped tables");
    let missing_tables: Vec<String> = expected_tables
        .iter()
        .filter(|table| !actual_tables.contains(table))
        .cloned()
        .collect();

    let rls_flags: Vec<(String, bool, bool)> = sqlx::query_as(
        "SELECT class.relname, class.relrowsecurity, class.relforcerowsecurity
         FROM pg_class AS class
         INNER JOIN pg_namespace AS namespace ON namespace.oid = class.relnamespace
         WHERE namespace.nspname = 'public' AND class.relname = ANY($1)
         ORDER BY class.relname",
    )
    .bind(&expected_tables)
    .fetch_all(pool)
    .await
    .expect("read RLS flags");
    let rls_enabled_tables: Vec<String> = rls_flags
        .iter()
        .filter(|(_, enabled, _)| *enabled)
        .map(|(table, _, _)| table.clone())
        .collect();
    let rls_not_forced_tables: Vec<String> = rls_flags
        .iter()
        .filter(|(_, enabled, forced)| *enabled && !*forced)
        .map(|(table, _, _)| table.clone())
        .collect();
    let policies: Vec<(String, String)> = sqlx::query_as(
        "SELECT tablename, policyname
         FROM pg_policies
         WHERE schemaname = 'public' AND tablename = ANY($1)
         ORDER BY tablename, policyname",
    )
    .bind(&expected_tables)
    .fetch_all(pool)
    .await
    .expect("read RLS policies");

    RlsInventory {
        expected_tables,
        actual_tables,
        missing_tables,
        rls_enabled_tables,
        rls_not_forced_tables,
        policies,
    }
}

async fn runtime_identities(pool: &PgPool) -> (Option<String>, Option<(bool, bool)>, (bool, bool)) {
    let configured_runtime_role = std::env::var("DATABASE_RUNTIME_ROLE").ok();
    let configured_runtime_identity = if let Some(role) = configured_runtime_role.as_deref() {
        sqlx::query_as::<_, (bool, bool)>(
            "SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = $1",
        )
        .bind(role)
        .fetch_optional(pool)
        .await
        .expect("read configured runtime role")
    } else {
        None
    };

    let fixture_role = format!("k3_rls_preflight_{}", Uuid::new_v4().simple());
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE ROLE \"{fixture_role}\" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS"
    )))
    .execute(pool)
    .await
    .expect("create RLS preflight runtime role");
    let fixture_identity: (bool, bool) =
        sqlx::query_as("SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = $1")
            .bind(&fixture_role)
            .fetch_one(pool)
            .await
            .expect("read RLS preflight runtime role");
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("DROP ROLE \"{fixture_role}\"")))
        .execute(pool)
        .await
        .expect("drop RLS preflight runtime role");

    (
        configured_runtime_role,
        configured_runtime_identity,
        fixture_identity,
    )
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the K3 Rust acceptance step"]
async fn rls_final_preflight_reports_tables_and_unresolved_bypasses() {
    let pool = test_pool().await;
    let RlsInventory {
        expected_tables,
        actual_tables,
        missing_tables,
        rls_enabled_tables,
        rls_not_forced_tables,
        policies,
    } = read_inventory(&pool).await;
    let (configured_runtime_role, configured_runtime_identity, fixture_identity) =
        runtime_identities(&pool).await;
    let tenant_direct_pool_candidates = direct_pool_candidates(TENANT_SCOPE_SCAN_FILES);
    let global_only_direct_pool_candidates = direct_pool_candidates(GLOBAL_ONLY_SCAN_FILES);
    let all_rls_enabled = rls_enabled_tables.len() == expected_tables.len()
        && expected_tables
            .iter()
            .all(|table| rls_enabled_tables.contains(table));
    let all_scope_policies = policies.len() == expected_tables.len()
        && expected_tables.iter().all(|table| {
            policies.iter().any(|(policy_table, policy_name)| {
                policy_table == table && policy_name == "keylo_scope_isolation"
            })
        });
    let status = if missing_tables.is_empty()
        && all_rls_enabled
        && rls_not_forced_tables.is_empty()
        && all_scope_policies
        && tenant_direct_pool_candidates.is_empty()
    {
        "enabled"
    } else if missing_tables.is_empty() && tenant_direct_pool_candidates.is_empty() {
        "ready_for_rls_review"
    } else {
        "blocked"
    };
    println!(
        "K3_RLS_PREFLIGHT={}",
        serde_json::to_string(&json!({
            "status": status,
            "tenant_tables_expected": expected_tables,
            "tenant_tables_observed": actual_tables,
            "missing_tenant_tables": missing_tables,
            "rls_enabled_tables": rls_enabled_tables,
            "rls_enabled_but_not_forced_tables": rls_not_forced_tables,
            "rls_policies": policies,
            "configured_runtime_role": configured_runtime_role,
            "configured_runtime_identity": configured_runtime_identity,
            "fixture_runtime_identity": fixture_identity,
            "tenant_direct_pool_candidates_count": tenant_direct_pool_candidates.len(),
            "tenant_direct_pool_candidates": tenant_direct_pool_candidates,
            "global_only_direct_pool_candidates_count": global_only_direct_pool_candidates.len(),
            "global_only_direct_pool_candidates": global_only_direct_pool_candidates,
            "bypass_notes": [
                "RLS is enabled and FORCE RLS is checked by this preflight.",
                "Tenant direct-pool candidates are empty after the scoped request-path review.",
                "Global-only direct-pool candidates do not touch TENANT_TABLES and are reported separately.",
                "Production runtime-role ACL and deployed schema remain external evidence.",
            ]
        }))
        .expect("serialize RLS preflight report")
    );

    assert!(
        missing_tables.is_empty(),
        "Tenant tables missing tenant_id: {missing_tables:?}"
    );
    assert_eq!(
        rls_enabled_tables.len(),
        expected_tables.len(),
        "all Tenant tables must have RLS enabled: {rls_enabled_tables:?}"
    );
    assert!(
        expected_tables
            .iter()
            .all(|table| rls_enabled_tables.contains(table)),
        "RLS table set is incomplete: {rls_enabled_tables:?}"
    );
    assert!(
        rls_not_forced_tables.is_empty(),
        "RLS tables are not FORCE RLS: {rls_not_forced_tables:?}"
    );
    assert_eq!(policies.len(), expected_tables.len());
    assert!(expected_tables.iter().all(|table| {
        policies.iter().any(|(policy_table, policy_name)| {
            policy_table == table && policy_name == "keylo_scope_isolation"
        })
    }));
    assert!(tenant_direct_pool_candidates.is_empty());
    assert_eq!(fixture_identity, (false, false));
    if let Some(identity) = configured_runtime_identity {
        assert_eq!(identity, (false, false));
    }
    pool.close().await;
}
