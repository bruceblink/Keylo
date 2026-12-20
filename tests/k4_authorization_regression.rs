//! K4 authorization regression acceptance.
//!
//! These checks use the live PostgreSQL authorization queries. They cover
//! default-deny behavior, cross-organization object access, and revocation
//! visibility under concurrent writers.

use anyhow::Result;
use keylo::db::{
    assign_organization_role, assign_permission_to_role, assign_role_to_user,
    authorized_resources_for_principal_in_organization, create_organization,
    create_organization_role, create_permission, create_resource_in_organization_global,
    create_role, create_user_with_email_verified_as_class, current_tenant_scope,
    get_principal_by_ref, init_db_pool, list_organization_memberships_page_as_manager,
    principal_has_organization_permission, principal_has_permission, revoke_permission_from_role,
    revoke_role_from_user, run_migrations, set_global_scope, upsert_organization_membership,
    user_has_permission, CreateResourceParams,
};
use keylo::models::{USER_CLASS_EXTERNAL_CUSTOMER, USER_CLASS_INTERNAL_EMPLOYEE};
use sqlx::PgPool;
use uuid::Uuid;

async fn test_pool() -> PgPool {
    let database_url = std::env::var("TEST_DATABASE_URL")
        .expect("TEST_DATABASE_URL must be set for K4 authorization acceptance");
    let pool = init_db_pool(&database_url)
        .await
        .expect("connect to PostgreSQL acceptance database");
    run_migrations(&pool)
        .await
        .expect("apply PostgreSQL acceptance migrations");
    pool
}

async fn cleanup_fixture(
    pool: &PgPool,
    user_ids: &[&str],
    principal_ids: &[&str],
    organization_ids: &[&str],
    resource_ids: &[&str],
    role_ids: &[&str],
    permission_ids: &[&str],
) -> Result<()> {
    let mut transaction = pool.begin().await?;
    set_global_scope(&mut transaction).await?;

    for resource_id in resource_ids {
        sqlx::query("DELETE FROM resources WHERE id = $1")
            .bind(resource_id)
            .execute(&mut *transaction)
            .await?;
    }
    for principal_id in principal_ids {
        sqlx::query("DELETE FROM organization_role_bindings WHERE principal_id = $1")
            .bind(principal_id)
            .execute(&mut *transaction)
            .await?;
        sqlx::query("DELETE FROM organization_memberships WHERE principal_id = $1")
            .bind(principal_id)
            .execute(&mut *transaction)
            .await?;
        sqlx::query("DELETE FROM principal_roles WHERE principal_id = $1")
            .bind(principal_id)
            .execute(&mut *transaction)
            .await?;
    }
    for user_id in user_ids {
        // user_roles has an ON DELETE CASCADE foreign key. Deleting the user
        // lets PostgreSQL remove both the fixture role and the seeded
        // ordinary_user binding without violating its immutable permissions.
        sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user_id)
            .execute(&mut *transaction)
            .await?;
    }
    for principal_id in principal_ids {
        sqlx::query("DELETE FROM principals WHERE id = $1")
            .bind(principal_id)
            .execute(&mut *transaction)
            .await?;
    }
    for role_id in role_ids {
        sqlx::query(
            "DELETE FROM role_inheritances WHERE parent_role_id = $1 OR child_role_id = $1",
        )
        .bind(role_id)
        .execute(&mut *transaction)
        .await?;
        sqlx::query("DELETE FROM roles WHERE id = $1")
            .bind(role_id)
            .execute(&mut *transaction)
            .await?;
    }
    for permission_id in permission_ids {
        sqlx::query("DELETE FROM permissions WHERE id = $1")
            .bind(permission_id)
            .execute(&mut *transaction)
            .await?;
    }
    for organization_id in organization_ids {
        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(organization_id)
            .execute(&mut *transaction)
            .await?;
    }
    transaction.commit().await?;
    Ok(())
}

async fn get_permission_names(pool: &PgPool, user_id: &str) -> Result<Vec<String>> {
    Ok(keylo::db::get_user_permissions(pool, user_id)
        .await?
        .into_iter()
        .map(|permission| permission.name)
        .collect())
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the K4 Rust acceptance step"]
async fn ordinary_customer_is_default_denied_from_platform_admin_permissions() -> Result<()> {
    let pool = test_pool().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let username = format!("k4-default-deny-{suffix}");
    let user = create_user_with_email_verified_as_class(
        &pool,
        &username,
        &format!("{username}@example.test"),
        Some("K4-default-deny-password-123"),
        true,
        USER_CLASS_EXTERNAL_CUSTOMER,
    )
    .await?;
    let principal = get_principal_by_ref(&pool, "user", &user.id)
        .await?
        .expect("external customer principal must exist");

    assert!(!user_has_permission(&pool, &user.id, "admin.full").await?);
    assert!(!principal_has_permission(&pool, &principal.id, "admin.full").await?);
    assert!(get_permission_names(&pool, &user.id)
        .await?
        .iter()
        .all(|name| name != "admin.full"));

    cleanup_fixture(&pool, &[&user.id], &[&principal.id], &[], &[], &[], &[]).await
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the K4 Rust acceptance step"]
async fn organization_resources_reject_cross_organization_access() -> Result<()> {
    let pool = test_pool().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let user = create_user_with_email_verified_as_class(
        &pool,
        &format!("k4-bola-{suffix}"),
        &format!("k4-bola-{suffix}@example.test"),
        None,
        true,
        USER_CLASS_EXTERNAL_CUSTOMER,
    )
    .await?;
    let principal = get_principal_by_ref(&pool, "user", &user.id)
        .await?
        .expect("BOLA principal must exist");
    let organization_a = create_organization(
        &pool,
        &format!("k4-bola-a-{suffix}"),
        "K4 BOLA organization A",
        "customer",
    )
    .await?;
    let organization_b = create_organization(
        &pool,
        &format!("k4-bola-b-{suffix}"),
        "K4 BOLA organization B",
        "customer",
    )
    .await?;
    let role =
        create_organization_role(&pool, &format!("k4-bola-role-{suffix}"), None, "user").await?;
    let permission = create_permission(
        &pool,
        &format!("k4:bola:read:{suffix}"),
        Some("K4 BOLA resource read"),
    )
    .await?;
    assign_permission_to_role(&pool, &role.id, &permission.id).await?;
    upsert_organization_membership(
        &pool,
        &organization_a.id,
        &principal.id,
        "active",
        None,
        Some("member"),
    )
    .await?;
    assign_organization_role(
        &pool,
        &organization_a.id,
        &principal.id,
        &role.id,
        Some(&principal.id),
    )
    .await?;

    let permission_ids = vec![permission.id.clone()];
    let resource_a = create_resource_in_organization_global(
        &pool,
        &organization_a.id,
        CreateResourceParams {
            app: "k4-bola",
            resource_type: "menu",
            code: &format!("a-{suffix}"),
            name: "K4 BOLA resource A",
            parent_id: None,
            display_order: 1,
            description: None,
            metadata: None,
            permission_ids: &permission_ids,
        },
    )
    .await?;
    let resource_b = create_resource_in_organization_global(
        &pool,
        &organization_b.id,
        CreateResourceParams {
            app: "k4-bola",
            resource_type: "menu",
            code: &format!("b-{suffix}"),
            name: "K4 BOLA resource B",
            parent_id: None,
            display_order: 2,
            description: None,
            metadata: None,
            permission_ids: &permission_ids,
        },
    )
    .await?;

    assert!(
        principal_has_organization_permission(
            &pool,
            &principal.id,
            &organization_a.id,
            &permission.name,
        )
        .await?
    );
    assert!(
        !principal_has_organization_permission(
            &pool,
            &principal.id,
            &organization_b.id,
            &permission.name,
        )
        .await?
    );

    let visible_a = authorized_resources_for_principal_in_organization(
        &pool,
        &principal.id,
        Some(&organization_a.id),
        "k4-bola",
        "menu",
    )
    .await?;
    assert!(visible_a
        .iter()
        .any(|node| node.resource.id == resource_a.id));
    assert!(!visible_a
        .iter()
        .any(|node| node.resource.id == resource_b.id));

    let cross_organization = authorized_resources_for_principal_in_organization(
        &pool,
        &principal.id,
        Some(&organization_b.id),
        "k4-bola",
        "menu",
    )
    .await;
    let cross_organization_error = cross_organization.expect_err(
        "a principal without active organization membership must not read the other organization",
    );
    assert_eq!(
        cross_organization_error.to_string(),
        "resource_organization_membership_required"
    );

    cleanup_fixture(
        &pool,
        &[&user.id],
        &[&principal.id],
        &[&organization_a.id, &organization_b.id],
        &[&resource_a.id, &resource_b.id],
        &[&role.id],
        &[&permission.id],
    )
    .await
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the K4 Rust acceptance step"]
async fn concurrent_permission_revocation_has_one_winner_and_live_checks_deny() -> Result<()> {
    let pool = test_pool().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let user = create_user_with_email_verified_as_class(
        &pool,
        &format!("k4-revoke-{suffix}"),
        &format!("k4-revoke-{suffix}@example.test"),
        None,
        true,
        USER_CLASS_INTERNAL_EMPLOYEE,
    )
    .await?;
    let principal = get_principal_by_ref(&pool, "user", &user.id)
        .await?
        .expect("revocation principal must exist");
    let role = create_role(&pool, &format!("k4-revoke-role-{suffix}"), None).await?;
    let permission = create_permission(
        &pool,
        &format!("k4:revoke:read:{suffix}"),
        Some("K4 revocation read"),
    )
    .await?;
    assign_permission_to_role(&pool, &role.id, &permission.id).await?;
    assign_role_to_user(&pool, &user.id, &role.id).await?;

    assert!(user_has_permission(&pool, &user.id, &permission.name).await?);
    assert!(principal_has_permission(&pool, &principal.id, &permission.name).await?);

    let (first, second) = tokio::join!(
        revoke_permission_from_role(&pool, &role.id, &permission.id),
        revoke_permission_from_role(&pool, &role.id, &permission.id),
    );
    let revoked_count = [first?, second?]
        .into_iter()
        .filter(|revoked| *revoked)
        .count();
    assert_eq!(
        revoked_count, 1,
        "one concurrent revoke must delete the binding"
    );
    assert!(!user_has_permission(&pool, &user.id, &permission.name).await?);
    assert!(!principal_has_permission(&pool, &principal.id, &permission.name).await?);

    assign_permission_to_role(&pool, &role.id, &permission.id).await?;
    assert!(user_has_permission(&pool, &user.id, &permission.name).await?);
    let (first_role_revoke, second_role_revoke) = tokio::join!(
        revoke_role_from_user(&pool, &user.id, &role.id),
        revoke_role_from_user(&pool, &user.id, &role.id),
    );
    let role_revoke_count = [first_role_revoke?, second_role_revoke?]
        .into_iter()
        .filter(|revoked| *revoked)
        .count();
    assert_eq!(role_revoke_count, 1);
    assert!(!user_has_permission(&pool, &user.id, &permission.name).await?);

    cleanup_fixture(
        &pool,
        &[&user.id],
        &[&principal.id],
        &[],
        &[],
        &[&role.id],
        &[&permission.id],
    )
    .await
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the K4 Rust acceptance step"]
async fn delegated_manager_revocation_is_immediate_and_scope_isolated() -> Result<()> {
    let pool = test_pool().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let manager = create_user_with_email_verified_as_class(
        &pool,
        &format!("k4-delegated-manager-{suffix}"),
        &format!("k4-delegated-manager-{suffix}@example.test"),
        Some("K4-delegated-manager-password-123"),
        true,
        USER_CLASS_EXTERNAL_CUSTOMER,
    )
    .await?;
    let target = create_user_with_email_verified_as_class(
        &pool,
        &format!("k4-delegated-target-{suffix}"),
        &format!("k4-delegated-target-{suffix}@example.test"),
        Some("K4-delegated-target-password-123"),
        true,
        USER_CLASS_EXTERNAL_CUSTOMER,
    )
    .await?;
    let manager_principal = get_principal_by_ref(&pool, "user", &manager.id)
        .await?
        .expect("delegated manager principal must exist");
    let target_principal = get_principal_by_ref(&pool, "user", &target.id)
        .await?
        .expect("delegated target principal must exist");
    let organization_a = create_organization(
        &pool,
        &format!("k4-delegated-a-{suffix}"),
        "K4 delegated organization A",
        "customer",
    )
    .await?;
    let organization_b = create_organization(
        &pool,
        &format!("k4-delegated-b-{suffix}"),
        "K4 delegated organization B",
        "customer",
    )
    .await?;
    upsert_organization_membership(
        &pool,
        &organization_a.id,
        &manager_principal.id,
        "active",
        None,
        Some("owner"),
    )
    .await?;
    upsert_organization_membership(
        &pool,
        &organization_a.id,
        &target_principal.id,
        "active",
        None,
        Some("member"),
    )
    .await?;

    let (memberships, _) = list_organization_memberships_page_as_manager(
        &pool,
        &organization_a.id,
        &manager_principal.id,
        None,
        20,
        0,
    )
    .await?;
    assert_eq!(memberships.len(), 2);
    assert!(list_organization_memberships_page_as_manager(
        &pool,
        &organization_b.id,
        &manager_principal.id,
        None,
        20,
        0,
    )
    .await
    .is_err());

    upsert_organization_membership(
        &pool,
        &organization_a.id,
        &manager_principal.id,
        "suspended",
        None,
        Some("owner"),
    )
    .await?;
    let revoked_error = list_organization_memberships_page_as_manager(
        &pool,
        &organization_a.id,
        &manager_principal.id,
        None,
        20,
        0,
    )
    .await
    .expect_err("suspended delegated manager must lose access immediately");
    assert_eq!(
        revoked_error.to_string(),
        "organization_manager_membership_not_active"
    );

    let mut transaction = pool.begin().await?;
    assert!(current_tenant_scope(&mut transaction).await?.is_none());
    transaction.rollback().await?;

    cleanup_fixture(
        &pool,
        &[&manager.id, &target.id],
        &[&manager_principal.id, &target_principal.id],
        &[&organization_a.id, &organization_b.id],
        &[],
        &[],
        &[],
    )
    .await
}
