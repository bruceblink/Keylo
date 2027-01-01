//! Verify ownership constraints against a migrated, isolated PostgreSQL database.

#[path = "support/keylo_console_role_creation_schema.rs"]
mod creation_schema;
#[path = "support/keylo_console_database.rs"]
mod database;
#[path = "support/keylo_console_role_edit_schema.rs"]
mod edit_schema;
#[path = "support/rollback_rehearsal.rs"]
#[allow(dead_code)]
mod legacy_database;
#[path = "support/keylo_release_prefix.rs"]
mod prefix;
#[path = "support/keylo_console_role_status_schema.rs"]
mod status_schema;

use anyhow::{ensure, Context, Result};
use sqlx::{PgConnection, PgPool, Postgres};

const MIGRATION: &str =
    include_str!("../migrations/20261227230000_add_console_owned_organization_roles.sql");
const CREATION_MIGRATION: &str =
    include_str!("../migrations/20261228000000_add_console_role_creation.sql");
const EDIT_MIGRATION: &str =
    include_str!("../migrations/20261228010000_add_console_role_editing.sql");
const STATUS_MIGRATION: &str =
    include_str!("../migrations/20261228020000_add_console_role_status.sql");
const DEFINITION_AUDIT_MIGRATION: &str =
    include_str!("../migrations/20261230160000_add_role_definition_audit.sql");
const DELEGATION_MIGRATION: &str =
    include_str!("../migrations/20261230180000_sync_console_delegable_permissions.sql");

async fn execute(connection: &mut PgConnection, sql: &str) -> Result<()> {
    sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
        .execute(connection)
        .await?;
    Ok(())
}

async fn rejected(connection: &mut PgConnection, sql: &str, code: &str) -> Result<()> {
    let error = sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
        .execute(connection)
        .await
        .expect_err("invalid ownership change must fail");
    ensure!(
        error
            .as_database_error()
            .and_then(|error| error.code())
            .as_deref()
            == Some(code),
        "expected SQLSTATE {code}, got {error}"
    );
    Ok(())
}

async fn fixtures(connection: &mut PgConnection) -> Result<()> {
    execute(
        connection,
        "SELECT set_config('keylo.scope', 'global', false);
         INSERT INTO tenants (id, slug, name) VALUES
           ('owned-test-tenant', 'owned-test-tenant', 'Test tenant'),
           ('owned-test-other-tenant', 'owned-test-other-tenant', 'Other tenant');
         INSERT INTO organizations (id, slug, name, kind, tenant_id) VALUES
           ('owned-test-a', 'owned-test-a', 'A', 'customer', 'owned-test-tenant'),
           ('owned-test-b', 'owned-test-b', 'B', 'customer', 'owned-test-tenant'),
           ('owned-test-c', 'owned-test-c', 'C', 'customer', 'owned-test-other-tenant');
         INSERT INTO users (id, username, email) VALUES
           ('owned-test-user', 'owned-test-user', 'owned-test@example.test');
         INSERT INTO principals (id, principal_type, subject, ref_id, display_name) VALUES
           ('owned-test-principal', 'user', 'owned-test-subject', 'owned-test-user', 'Test');
         INSERT INTO organization_memberships (organization_id, principal_id) VALUES
           ('owned-test-a', 'owned-test-principal'),
           ('owned-test-b', 'owned-test-principal'),
           ('owned-test-c', 'owned-test-principal');",
    )
    .await
}

async fn role_constraints(connection: &mut PgConnection) -> Result<()> {
    execute(
        connection,
        "INSERT INTO roles (id, name, assignable_to, system, scope, owner_organization_id, organization_role_name) VALUES
           ('owned-test-role-a', 'owned-test-internal-a', 'user', false, 'organization', 'owned-test-a', 'Editor'),
           ('owned-test-role-b', 'owned-test-internal-b', 'user', false, 'organization', 'owned-test-b', 'Editor'),
           ('owned-test-shared', 'owned-test-shared', 'user', false, 'organization', NULL, NULL);",
    )
    .await?;
    execute(
        connection,
        "INSERT INTO role_permissions (role_id, permission_id)
         SELECT 'owned-test-role-a', id FROM permissions WHERE name = 'organization.members.read';",
    )
    .await?;
    invalid_role_definitions(connection).await?;
    protected_role_changes(connection).await
}

async fn invalid_role_definitions(connection: &mut PgConnection) -> Result<()> {
    for (id, scope, system, assignable, owner, name) in [
        (
            "bad-scope",
            "platform",
            "false",
            "user",
            "'owned-test-a'",
            "'Bad'",
        ),
        (
            "bad-system",
            "organization",
            "true",
            "user",
            "'owned-test-a'",
            "'Bad'",
        ),
        (
            "bad-type",
            "organization",
            "false",
            "all",
            "'owned-test-a'",
            "'Bad'",
        ),
        (
            "bad-no-name",
            "organization",
            "false",
            "user",
            "'owned-test-a'",
            "NULL",
        ),
        (
            "bad-no-owner",
            "organization",
            "false",
            "user",
            "NULL",
            "'Bad'",
        ),
        (
            "bad-empty",
            "organization",
            "false",
            "user",
            "'owned-test-a'",
            "''",
        ),
        (
            "bad-space",
            "organization",
            "false",
            "user",
            "'owned-test-a'",
            "' Bad'",
        ),
        (
            "bad-control",
            "organization",
            "false",
            "user",
            "'owned-test-a'",
            "E'Bad\\nName'",
        ),
        (
            "bad-reserved",
            "organization",
            "false",
            "user",
            "'owned-test-a'",
            "'Organization_Admin'",
        ),
        (
            "bad-label",
            "organization",
            "false",
            "user",
            "'owned-test-a'",
            "'组织管理员'",
        ),
        (
            "bad-id",
            "organization",
            "false",
            "user",
            "'owned-test-a'",
            "'keylo-console-org-member'",
        ),
    ] {
        let sql = format!(
            "INSERT INTO roles (id, name, scope, system, assignable_to, owner_organization_id, organization_role_name)
             VALUES ('{id}', '{id}', '{scope}', {system}, '{assignable}', {owner}, {name})"
        );
        rejected(connection, &sql, "23514").await?;
    }
    Ok(())
}

async fn protected_role_changes(connection: &mut PgConnection) -> Result<()> {
    rejected(
        connection,
        "INSERT INTO roles (id, name, scope, system, assignable_to, owner_organization_id, organization_role_name)
         VALUES ('duplicate', 'duplicate', 'organization', false, 'user', 'owned-test-a', 'editor')",
        "23505",
    )
    .await?;
    for sql in [
        "UPDATE roles SET owner_organization_id = 'owned-test-b' WHERE id = 'owned-test-role-a'",
        "UPDATE roles SET owner_organization_id = NULL, organization_role_name = NULL WHERE id = 'owned-test-role-a'",
        "UPDATE roles SET owner_organization_id = 'owned-test-a', organization_role_name = 'Legacy' WHERE id = 'owned-test-shared'",
        "UPDATE roles SET system = true WHERE id = 'owned-test-role-a'",
        "UPDATE roles SET assignable_to = 'all' WHERE id = 'owned-test-role-a'",
        "UPDATE roles SET organization_role_name = 'Editor ' WHERE id = 'owned-test-role-a'",
        "UPDATE roles SET organization_role_name = repeat('x', 81) WHERE id = 'owned-test-role-a'",
    ] {
        rejected(connection, sql, "23514").await?;
    }
    rejected(
        connection,
        "DELETE FROM organizations WHERE id = 'owned-test-a'",
        "23503",
    )
    .await
}

async fn binding_constraints(connection: &mut PgConnection) -> Result<()> {
    execute(
        connection,
        "INSERT INTO organization_role_bindings (organization_id, principal_id, role_id) VALUES
           ('owned-test-a', 'owned-test-principal', 'owned-test-role-a'),
           ('owned-test-a', 'owned-test-principal', 'owned-test-shared'),
           ('owned-test-b', 'owned-test-principal', 'owned-test-shared');",
    )
    .await?;
    rejected(
        connection,
        "INSERT INTO organization_role_bindings (organization_id, principal_id, role_id)
         VALUES ('owned-test-a', 'owned-test-principal', 'missing-role')",
        "23503",
    )
    .await?;
    for sql in [
        "INSERT INTO organization_role_bindings (organization_id, principal_id, role_id)
         VALUES ('owned-test-b', 'owned-test-principal', 'owned-test-role-a')",
        "INSERT INTO organization_role_bindings (organization_id, principal_id, role_id)
         VALUES ('owned-test-c', 'owned-test-principal', 'owned-test-role-a')",
        "UPDATE organization_role_bindings SET organization_id = 'owned-test-c'
         WHERE organization_id = 'owned-test-a' AND role_id = 'owned-test-role-a'",
        "UPDATE organization_role_bindings SET role_id = 'owned-test-role-b'
         WHERE organization_id = 'owned-test-a' AND role_id = 'owned-test-role-a'",
        "INSERT INTO principal_roles (principal_id, role_id) VALUES ('owned-test-principal', 'owned-test-role-a')",
        "INSERT INTO principal_roles (principal_id, role_id) VALUES ('owned-test-principal', 'owned-test-shared')",
    ] {
        rejected(connection, sql, "23514").await?;
    }
    Ok(())
}

async fn runtime_action(
    runtime: &PgPool,
    scope: &str,
    tenant: &str,
    organization: &str,
    sql: &str,
    allowed: bool,
) -> Result<()> {
    let mut tx = runtime.begin().await?;
    sqlx::query(
        "SELECT set_config('keylo.scope', $1, true),
                set_config('keylo.tenant_id', $2, true),
                set_config('keylo.console_role_organization', $3, true)",
    )
    .bind(scope)
    .bind(tenant)
    .bind(organization)
    .execute(&mut *tx)
    .await?;
    let result = sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
        .execute(&mut *tx)
        .await;
    if allowed {
        result.with_context(|| format!("expected permitted operation: {sql}"))?;
    } else {
        let error = result.expect_err("runtime operation must be rejected");
        ensure!(
            error.as_database_error().and_then(|e| e.code()).as_deref() == Some("23514"),
            "unexpected error for {sql}: {error}"
        );
    }
    tx.rollback().await?;
    Ok(())
}

async fn runtime_binding_constraints(runtime: &PgPool) -> Result<()> {
    let delete = "DELETE FROM organization_role_bindings
        WHERE organization_id = 'owned-test-a' AND role_id = 'owned-test-role-a'";
    for (scope, tenant, organization, allowed) in [
        ("tenant", "owned-test-tenant", "", false),
        ("global", "owned-test-tenant", "owned-test-a", false),
        ("tenant", "owned-test-tenant", "owned-test-b", false),
        ("tenant", "owned-test-other-tenant", "owned-test-a", false),
        ("tenant", "owned-test-tenant", "owned-test-a", true),
    ] {
        runtime_action(runtime, scope, tenant, organization, delete, allowed).await?;
    }
    for (organization, sql, allowed) in [
        ("owned-test-b", "INSERT INTO organization_role_bindings (organization_id, principal_id, role_id) VALUES ('owned-test-b', 'owned-test-principal', 'owned-test-role-b')", true),
        ("owned-test-a", "INSERT INTO organization_role_bindings (organization_id, principal_id, role_id) VALUES ('owned-test-b', 'owned-test-principal', 'owned-test-role-a')", false),
        ("", "UPDATE organization_role_bindings SET role_id = 'owned-test-shared' WHERE organization_id = 'owned-test-a' AND role_id = 'owned-test-role-a'", false),
        ("", "UPDATE organization_role_bindings SET assigned_by = NULL WHERE organization_id = 'owned-test-b' AND role_id = 'owned-test-shared'", true),
    ] {
        runtime_action(runtime, "tenant", "owned-test-tenant", organization, sql, allowed).await?;
    }
    Ok(())
}

async fn runtime_definition_constraints(runtime: &PgPool) -> Result<()> {
    for sql in [
        "UPDATE roles SET organization_role_name = 'Changed' WHERE id = 'owned-test-role-a'",
        "DELETE FROM roles WHERE id = 'owned-test-role-a'",
        "INSERT INTO roles (id, name, assignable_to, system, scope, owner_organization_id, organization_role_name)
         VALUES ('runtime-role', 'runtime-role', 'user', false, 'organization', 'owned-test-a', 'Runtime')",
        "DELETE FROM role_permissions WHERE role_id = 'owned-test-role-a'",
        "INSERT INTO role_permissions (role_id, permission_id)
         SELECT 'owned-test-role-a', id FROM permissions WHERE name = 'organization.members.roles.write'",
    ] {
        runtime_action(runtime, "tenant", "owned-test-tenant", "owned-test-a", sql, false).await?;
    }
    Ok(())
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn owned_organization_role_schema_acceptance() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let mut connection = admin.acquire().await?;
        fixtures(&mut connection).await.context("fixtures")?;
        role_constraints(&mut connection).await.context("roles")?;
        binding_constraints(&mut connection)
            .await
            .context("bindings")?;
        runtime_binding_constraints(&runtime)
            .await
            .context("runtime bindings")?;
        runtime_definition_constraints(&runtime)
            .await
            .context("runtime role definitions")?;
        creation_schema::check(&runtime)
            .await
            .context("runtime role creation")?;
        edit_schema::check(&runtime)
            .await
            .context("runtime role editing")?;
        status_schema::check(&runtime)
            .await
            .context("runtime role status")?;
        // Reapplying after data exists must preserve both owned and shared roles.
        execute(&mut connection, CREATION_MIGRATION)
            .await
            .context("rerun role creation migration")?;
        execute(&mut connection, EDIT_MIGRATION)
            .await
            .context("rerun role editing migration")?;
        execute(&mut connection, STATUS_MIGRATION)
            .await
            .context("rerun role status migration")?;
        execute(&mut connection, DEFINITION_AUDIT_MIGRATION)
            .await
            .context("rerun role definition audit migration")?;
        for _ in 0..2 {
            execute(&mut connection, DELEGATION_MIGRATION)
                .await
                .context("rerun role delegation migration")?;
        }
        let count: i64 = sqlx::query_scalar::<Postgres, _>(
            "SELECT count(*) FROM roles WHERE id IN ('owned-test-role-a', 'owned-test-role-b')
             AND organization_role_name = 'Editor'",
        )
        .fetch_one(&mut *connection)
        .await?;
        ensure!(count == 2, "rerun changed owned roles");
        rejected(
            &mut connection,
            "INSERT INTO organization_role_bindings (organization_id, principal_id, role_id)
             VALUES ('owned-test-c', 'owned-test-principal', 'owned-test-role-a')",
            "23514",
        )
        .await
    })
    .await
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn owned_role_migration_replay_on_legacy_prefix() -> Result<()> {
    let (maintenance, name, _, pool) = legacy_database::fresh_database().await?;
    let result = async {
        prefix::migrate_prefix(&pool, 20270101030000, 157).await?;
        let mut connection = pool.acquire().await?;
        fixtures(&mut connection).await?;
        role_constraints(&mut connection).await?;
        execute(&mut connection, MIGRATION).await?;
        drop(connection);
        keylo::db::run_migrations(&pool).await?;
        let count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM roles WHERE id IN ('owned-test-role-a', 'owned-test-role-b')
            AND organization_role_name = 'Editor'",
        )
        .fetch_one(&pool)
        .await?;
        ensure!(count == 2, "legacy role definitions changed during upgrade");
        Ok::<_, anyhow::Error>(())
    }
    .await;
    pool.close().await;
    let cleanup = legacy_database::drop_database(&maintenance, &name).await;
    cleanup?;
    result
}
