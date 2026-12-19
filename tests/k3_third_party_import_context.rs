//! K3 third-party import Global-scope acceptance.
//!
//! Platform imports may touch users in any Tenant, but their mapping and batch
//! audit writes must select explicit Global scope. The database trigger below
//! makes an omitted scope fail closed during the acceptance test.

use keylo::db::{
    create_audit_log_in_global_scope, create_user_with_email_verified_as_class, get_mapped_user_id,
    init_db_pool, run_migrations, upsert_external_user_mapping, upsert_organization_membership,
};
use keylo::models::USER_CLASS_EXTERNAL_CUSTOMER;
use sqlx::PgPool;
use uuid::Uuid;

async fn test_pool() -> PgPool {
    let database_url = std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set");
    let pool = init_db_pool(&database_url)
        .await
        .expect("connect PostgreSQL acceptance database");
    run_migrations(&pool)
        .await
        .expect("apply PostgreSQL acceptance migrations");
    pool
}

async fn install_global_import_triggers(pool: &PgPool) {
    sqlx::raw_sql(sqlx::AssertSqlSafe(
        r#"
        CREATE OR REPLACE FUNCTION k3_require_import_global_scope()
        RETURNS trigger
        LANGUAGE plpgsql
        AS $function$
        BEGIN
            IF current_setting('keylo.scope', true) IS DISTINCT FROM 'global' THEN
                RAISE EXCEPTION 'k3_import_global_scope_required';
            END IF;
            RETURN NEW;
        END;
        $function$;
        CREATE TRIGGER k3_import_mapping_global_scope
        BEFORE INSERT OR UPDATE ON external_user_mappings
        FOR EACH ROW EXECUTE FUNCTION k3_require_import_global_scope();
        CREATE TRIGGER k3_import_audit_global_scope
        BEFORE INSERT OR UPDATE OF actor, tenant_id ON audit_logs
        FOR EACH ROW EXECUTE FUNCTION k3_require_import_global_scope();
        "#,
    ))
    .execute(pool)
    .await
    .expect("install third-party import scope triggers");
}

async fn remove_global_import_triggers(pool: &PgPool) {
    sqlx::raw_sql(sqlx::AssertSqlSafe(
        r#"
        DROP TRIGGER IF EXISTS k3_import_mapping_global_scope ON external_user_mappings;
        DROP TRIGGER IF EXISTS k3_import_audit_global_scope ON audit_logs;
        DROP FUNCTION IF EXISTS k3_require_import_global_scope();
        "#,
    ))
    .execute(pool)
    .await
    .expect("remove third-party import scope triggers");
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the K3 Rust acceptance step"]
async fn third_party_import_mapping_and_audit_use_global_scope() {
    let pool = test_pool().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let tenant_id = format!("k3-import-tenant-{suffix}");
    let organization_id = format!("k3-import-org-{suffix}");
    sqlx::query(
        "INSERT INTO tenants (id, slug, name, status) VALUES ($1, $2, 'K3 Import Tenant', 'active')",
    )
    .bind(&tenant_id)
    .bind(&tenant_id)
    .execute(&pool)
    .await
    .expect("create import Tenant");
    sqlx::query(
        "INSERT INTO organizations (id, slug, name, kind, status, tenant_id)
         VALUES ($1, $2, 'K3 Import Organization', 'customer', 'active', $3)",
    )
    .bind(&organization_id)
    .bind(&organization_id)
    .bind(&tenant_id)
    .execute(&pool)
    .await
    .expect("create import organization");
    let username = format!("k3-import-user-{suffix}");
    let user = create_user_with_email_verified_as_class(
        &pool,
        &username,
        &format!("{username}@example.test"),
        None,
        false,
        USER_CLASS_EXTERNAL_CUSTOMER,
    )
    .await
    .expect("create imported user");
    let principal = keylo::db::get_principal_by_ref(&pool, "user", &user.id)
        .await
        .expect("read imported principal")
        .expect("imported principal must exist");
    upsert_organization_membership(&pool, &organization_id, &principal.id, "active", None, None)
        .await
        .expect("attach imported user to Tenant");

    install_global_import_triggers(&pool).await;
    let provider = format!("third_party:k3-{suffix}");
    let external_user_id = format!("external-{suffix}");
    upsert_external_user_mapping(
        &pool,
        &provider,
        &external_user_id,
        &user.id,
        Some(&serde_json::json!({"source": "k3"})),
    )
    .await
    .expect("import mapping must use Global scope");
    assert_eq!(
        get_mapped_user_id(&pool, &provider, &external_user_id)
            .await
            .expect("read import mapping in Global scope")
            .as_deref(),
        Some(user.id.as_str())
    );
    create_audit_log_in_global_scope(
        &pool,
        "migration.third_party.users.import",
        Some("platform-admin"),
        Some("provider=k3"),
    )
    .await
    .expect("import audit must use Global scope");

    let failed = sqlx::query(
        "INSERT INTO external_user_mappings
         (id, provider, external_user_id, user_id)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(&provider)
    .bind(format!("raw-{suffix}"))
    .bind(&user.id)
    .execute(&pool)
    .await
    .expect_err("an unscoped mapping write must fail closed");
    assert!(failed
        .to_string()
        .contains("k3_import_global_scope_required"));

    remove_global_import_triggers(&pool).await;
    sqlx::query("DELETE FROM external_user_mappings WHERE provider = $1")
        .bind(&provider)
        .execute(&pool)
        .await
        .expect("clean import mapping");
    keylo::db::delete_user(&pool, &user.id, None)
        .await
        .expect("clean imported user");
    sqlx::query("DELETE FROM organizations WHERE id = $1")
        .bind(&organization_id)
        .execute(&pool)
        .await
        .expect("clean import organization");
    sqlx::query("DELETE FROM tenants WHERE id = $1")
        .bind(&tenant_id)
        .execute(&pool)
        .await
        .expect("clean import Tenant");
    pool.close().await;
}
