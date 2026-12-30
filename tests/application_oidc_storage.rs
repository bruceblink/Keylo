//! Application client persistence and protocol boundaries under a restricted role.

#[path = "support/keylo_console_database.rs"]
mod database;

use anyhow::{Context, Result};
use keylo::{
    db,
    models::{CreateOidcClientRequest, OidcAuthorizationCode, UpdateOidcClientRequest},
};
use sqlx::{PgPool, Postgres, Transaction};

async fn scoped(pool: &PgPool, organization: &str) -> Result<Transaction<'static, Postgres>> {
    let mut tx = pool.begin().await?;
    db::set_global_scope(&mut tx).await?;
    db::set_public_tenant_context_for_organization(&mut tx, organization).await?;
    Ok(tx)
}

async fn seed_organization(pool: &PgPool, suffix: &str) -> Result<(String, String)> {
    let tenant = format!("oidc-tenant-{suffix}");
    let org = format!("oidc-org-{suffix}");
    let mut tx = pool.begin().await?;
    db::set_global_scope(&mut tx).await?;
    sqlx::query("INSERT INTO tenants (id, slug, name, status) VALUES ($1, $1, $1, 'active')")
        .bind(&tenant)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO organizations (id, slug, name, kind, status, tenant_id)
                 VALUES ($1, $1, $1, 'customer', 'active', $2)",
    )
    .bind(&org)
    .bind(&tenant)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok((tenant, org))
}

async fn seed_application(pool: &PgPool, org: &str, tenant: &str, id: &str) -> Result<()> {
    let mut tx = scoped(pool, org).await?;
    sqlx::query(
        "INSERT INTO applications (id, tenant_id, organization_id, slug, name)
                 VALUES ($1, $2, $3, $1, $1)",
    )
    .bind(id)
    .bind(tenant)
    .bind(org)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

fn registration(client_id: &str) -> CreateOidcClientRequest {
    CreateOidcClientRequest {
        client_id: client_id.into(),
        client_secret: Some("synthetic-test-secret-12345".into()),
        name: "Test client".into(),
        description: None,
        client_type: "confidential".into(),
        redirect_uris: vec!["https://client.example/callback".into()],
        grant_types: None,
        scopes: None,
    }
}

async fn exercise(admin: &PgPool, runtime: &PgPool) -> Result<()> {
    let (tenant, org) = seed_organization(admin, "one").await?;
    let (_, foreign) = seed_organization(admin, "two").await?;
    seed_application(runtime, &org, &tenant, "test-app").await?;
    let mut tx = scoped(runtime, &org).await?;
    let client =
        db::create_application_oidc_client(&mut tx, &org, "test-app", &registration("test-client"))
            .await?;
    assert_eq!(client.console_version, 1);
    tx.commit().await?;
    let mut tx = scoped(runtime, &org).await?;
    sqlx::query("UPDATE oidc_clients SET name = 'Legacy rename' WHERE client_id = 'test-client'")
        .execute(&mut *tx)
        .await?;
    assert_eq!(
        db::get_application_oidc_client(&mut tx, &org, "test-app")
            .await?
            .context("client")?
            .console_version,
        2
    );
    tx.rollback().await?;

    let mut tx = scoped(runtime, &foreign).await?;
    assert!(
        db::get_application_oidc_client(&mut tx, &foreign, "test-app")
            .await?
            .is_none()
    );
    tx.rollback().await?;
    let mut tx = scoped(runtime, &foreign).await?;
    assert!(db::create_application_oidc_client(
        &mut tx,
        &foreign,
        "test-app",
        &registration("foreign-client")
    )
    .await
    .is_err());
    tx.rollback().await?;

    let mut tx = scoped(runtime, &org).await?;
    let update = UpdateOidcClientRequest {
        name: Some("Renamed".into()),
        description: None,
        redirect_uris: None,
        grant_types: None,
        scopes: None,
        active: None,
    };
    let updated = db::update_application_oidc_client(&mut tx, &org, "test-app", 1, &update)
        .await?
        .context("update")?;
    assert_eq!(updated.console_version, 2);
    assert!(
        db::update_application_oidc_client(&mut tx, &org, "test-app", 1, &update)
            .await?
            .is_none()
    );
    tx.rollback().await?;
    let mut tx = scoped(runtime, &org).await?;
    assert_eq!(
        db::get_application_oidc_client(&mut tx, &org, "test-app")
            .await?
            .context("client")?
            .console_version,
        1
    );
    tx.commit().await?;

    let user = db::create_user(admin, "oidc-test-user", "oidc-test@example.test", None).await?;
    let principal = db::get_principal_by_ref(admin, "user", &user.id)
        .await?
        .context("principal")?;
    db::upsert_organization_membership(admin, &org, &principal.id, "active", None, None).await?;
    let grant = OidcAuthorizationCode {
        client_id: client.client_id.clone(),
        organization_id: Some(org.clone()),
        user_id: user.id,
        redirect_uri: client.redirect_uris[0].clone(),
        scopes: vec!["openid".into()],
        nonce: Some("test-nonce".into()),
        code_challenge: "a".repeat(43),
        expires_at: chrono::Utc::now().timestamp() + 300,
    };
    db::create_authorization_code(runtime, "test-before-rotation", &grant).await?;
    let mut tx = scoped(runtime, &org).await?;
    let reconfigure = UpdateOidcClientRequest {
        name: None,
        description: None,
        redirect_uris: Some(vec!["https://client.example/new-callback".into()]),
        grant_types: None,
        scopes: None,
        active: None,
    };
    assert!(
        db::update_application_oidc_client(&mut tx, &org, "test-app", 1, &reconfigure)
            .await?
            .is_some()
    );
    tx.rollback().await?;
    assert!(
        db::get_active_authorization_code(runtime, "test-before-rotation")
            .await?
            .is_some()
    );
    let mut tx = scoped(runtime, &org).await?;
    assert!(db::rotate_application_oidc_secret(
        &mut tx,
        &org,
        "test-app",
        1,
        "new-synthetic-secret-12345"
    )
    .await?
    .is_some());
    tx.commit().await?;
    assert!(
        db::get_active_authorization_code(runtime, "test-before-rotation")
            .await?
            .is_none()
    );

    db::create_authorization_code(runtime, "test-before-disable", &grant).await?;
    let mut tx = scoped(runtime, &org).await?;
    sqlx::query("UPDATE applications SET status = 'disabled' WHERE id = 'test-app'")
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    assert!(!db::oidc_client_context_is_active(runtime, &client.client_id).await?);
    assert!(
        db::create_authorization_code(runtime, "test-while-disabled", &grant)
            .await
            .is_err()
    );
    let mut tx = scoped(runtime, &org).await?;
    sqlx::query("UPDATE applications SET status = 'active' WHERE id = 'test-app'")
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    assert!(db::consume_authorization_code_for_client(
        runtime,
        "test-before-disable",
        &client.client_id,
        Some(&org)
    )
    .await?
    .is_none());
    Ok(())
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn application_oidc_storage_boundaries() -> Result<()> {
    database::with_database(|admin, runtime| async move { exercise(&admin, &runtime).await }).await
}
