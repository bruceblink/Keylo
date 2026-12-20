//! K4 runtime role inheritance acceptance.
//!
//! This test uses an isolated PostgreSQL database. A child role inherits the
//! parent's permissions, while organization roles and cyclic edges remain
//! rejected.

use keylo::db::{
    add_platform_role_inheritance, assign_permission_to_role, assign_role_to_user,
    create_organization_role, create_permission, create_role,
    create_user_with_email_verified_as_class, get_user_permissions, init_db_pool,
    principal_has_permission, revoke_platform_role_inheritance, run_migrations,
    user_has_permission,
};
use keylo::models::USER_CLASS_INTERNAL_EMPLOYEE;
use sqlx::PgPool;
use uuid::Uuid;

async fn test_pool() -> PgPool {
    let database_url = std::env::var("TEST_DATABASE_URL")
        .expect("TEST_DATABASE_URL must be set for K4 runtime acceptance");
    let pool = init_db_pool(&database_url)
        .await
        .expect("connect to PostgreSQL acceptance database");
    run_migrations(&pool)
        .await
        .expect("apply PostgreSQL acceptance migrations");
    pool
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database; run in the K4 Rust acceptance step"]
async fn platform_role_inheritance_grants_permissions_and_rejects_cross_scope_edges(
) -> anyhow::Result<()> {
    let pool = test_pool().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let user = create_user_with_email_verified_as_class(
        &pool,
        &format!("k4-inheritance-user-{suffix}"),
        &format!("k4-inheritance-user-{suffix}@example.test"),
        Some("K4-inheritance-password-123"),
        true,
        USER_CLASS_INTERNAL_EMPLOYEE,
    )
    .await?;
    let parent = create_role(&pool, &format!("k4-inheritance-parent-{suffix}"), None).await?;
    let child = create_role(&pool, &format!("k4-inheritance-child-{suffix}"), None).await?;
    let organization_role =
        create_organization_role(&pool, &format!("k4-inheritance-org-{suffix}"), None, "user")
            .await?;
    let permission = create_permission(&pool, &format!("k4:inheritance:{suffix}"), None).await?;

    assign_permission_to_role(&pool, &parent.id, &permission.id).await?;
    assign_role_to_user(&pool, &user.id, &child.id).await?;
    add_platform_role_inheritance(&pool, &parent.id, &child.id).await?;

    assert!(user_has_permission(&pool, &user.id, &permission.name).await?);
    assert!(get_user_permissions(&pool, &user.id)
        .await?
        .iter()
        .any(|value| value.id == permission.id));
    assert!(keylo::db::get_user_roles(&pool, &user.id)
        .await?
        .iter()
        .any(|value| value.id == parent.id));
    let principal = keylo::db::ensure_user_principal(&pool, &user.id)
        .await?
        .expect("user principal exists");
    assert!(principal_has_permission(&pool, &principal.id, &permission.name).await?);
    assert!(keylo::db::get_principal_roles(&pool, &principal.id)
        .await?
        .iter()
        .any(|value| value.id == parent.id));
    assert!(keylo::db::get_principal_permissions_in_verified_scope(
        &pool,
        None,
        None,
        &principal.id,
    )
    .await?
    .iter()
    .any(|value| value.id == permission.id));
    assert_eq!(
        keylo::db::list_platform_role_inheritances(&pool)
            .await?
            .iter()
            .filter(|edge| edge.parent_role_id == parent.id && edge.child_role_id == child.id)
            .count(),
        1
    );

    let duplicate_error = add_platform_role_inheritance(&pool, &parent.id, &child.id)
        .await
        .expect_err("duplicate inheritance must be rejected");
    assert!(duplicate_error
        .to_string()
        .contains("role_inheritance_duplicate"));

    let cycle_error = add_platform_role_inheritance(&pool, &child.id, &parent.id)
        .await
        .expect_err("inheritance cycle must be rejected");
    assert!(cycle_error.to_string().contains("role_inheritance"));
    let scope_error = add_platform_role_inheritance(&pool, &organization_role.id, &child.id)
        .await
        .expect_err("organization role inheritance must be rejected");
    assert!(scope_error.to_string().contains("scope_mismatch"));

    assert!(revoke_platform_role_inheritance(&pool, &parent.id, &child.id).await?);
    assert!(!user_has_permission(&pool, &user.id, &permission.name).await?);

    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(&user.id)
        .execute(&pool)
        .await?;
    sqlx::query("DELETE FROM role_permissions WHERE role_id IN ($1, $2, $3)")
        .bind(&parent.id)
        .bind(&child.id)
        .bind(&organization_role.id)
        .execute(&pool)
        .await?;
    sqlx::query("DELETE FROM roles WHERE id IN ($1, $2, $3)")
        .bind(&parent.id)
        .bind(&child.id)
        .bind(&organization_role.id)
        .execute(&pool)
        .await?;
    sqlx::query("DELETE FROM permissions WHERE id = $1")
        .bind(&permission.id)
        .execute(&pool)
        .await?;
    Ok(())
}
