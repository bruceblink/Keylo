//! K4 runtime acceptance for the last platform administrator guard.
//!
//! The test uses the real PostgreSQL role and user writers. It verifies that
//! role revocation and account deactivation re-read the administrator set in
//! their write transaction and leave the target unchanged on rejection.

use anyhow::Result;
use keylo::db::{
    assign_role_to_user, create_role, create_user_with_email_verified_as_class,
    get_principal_by_ref, get_user_by_id, init_db_pool, revoke_role_from_principal,
    revoke_role_from_user, run_migrations, set_global_scope, set_user_active, update_user,
};
use keylo::models::USER_CLASS_INTERNAL_EMPLOYEE;
use sqlx::PgPool;
use uuid::Uuid;

async fn test_pool() -> PgPool {
    let database_url = std::env::var("TEST_DATABASE_URL")
        .expect("TEST_DATABASE_URL must be set for K4 last-admin acceptance");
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
async fn live_last_platform_admin_guard_protects_role_and_deactivation_writers() -> Result<()> {
    let pool = test_pool().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let user_one = create_user_with_email_verified_as_class(
        &pool,
        &format!("k4-last-admin-one-{suffix}"),
        &format!("k4-last-admin-one-{suffix}@example.test"),
        Some("K4-last-admin-password-123"),
        true,
        USER_CLASS_INTERNAL_EMPLOYEE,
    )
    .await?;
    let user_two = create_user_with_email_verified_as_class(
        &pool,
        &format!("k4-last-admin-two-{suffix}"),
        &format!("k4-last-admin-two-{suffix}@example.test"),
        Some("K4-last-admin-password-123"),
        true,
        USER_CLASS_INTERNAL_EMPLOYEE,
    )
    .await?;
    let ordinary_role = create_role(&pool, &format!("k4-ordinary-role-{suffix}"), None).await?;
    assign_role_to_user(&pool, &user_two.id, &ordinary_role.id).await?;
    assert!(
        revoke_role_from_user(&pool, &user_two.id, &ordinary_role.id)
            .await
            .expect("ordinary role revoke must work when no administrator exists")
    );
    let admin_role = sqlx::query_scalar::<_, String>(
        "SELECT id FROM roles WHERE name = 'admin' AND scope = 'platform' LIMIT 1",
    )
    .fetch_optional(&pool)
    .await?;
    let (admin_role_id, created_role) = match admin_role {
        Some(role_id) => (role_id, false),
        None => (
            create_role(&pool, "admin", Some("K4 runtime admin role"))
                .await?
                .id,
            true,
        ),
    };

    assign_role_to_user(&pool, &user_one.id, &admin_role_id).await?;

    let revoke_error = revoke_role_from_user(&pool, &user_one.id, &admin_role_id)
        .await
        .expect_err("revoking the only active administrator must fail");
    assert_eq!(revoke_error.to_string(), "last_platform_admin");
    assert!(keylo::db::user_is_platform_admin(&pool, &user_one.id).await?);

    assign_role_to_user(&pool, &user_two.id, &admin_role_id).await?;

    // With two active administrators, deactivation of one is allowed.
    assert!(set_user_active(&pool, &user_one.id, false).await?);
    let user_one_after = get_user_by_id(&pool, &user_one.id)
        .await?
        .expect("user one exists");
    assert!(!user_one_after.active);
    assert!(keylo::db::user_is_platform_admin(&pool, &user_two.id).await?);

    let principal_two = get_principal_by_ref(&pool, "user", &user_two.id)
        .await?
        .expect("user two principal exists");
    let principal_revoke_error =
        revoke_role_from_principal(&pool, &principal_two.id, &admin_role_id)
            .await
            .expect_err("principal role revoke must protect the last administrator");
    assert_eq!(principal_revoke_error.to_string(), "last_platform_admin");

    let update_error = update_user(
        &pool,
        &user_two.id,
        None,
        None,
        None,
        Some(false),
        Some("k4-test"),
    )
    .await
    .expect_err("deactivating the last administrator must fail");
    assert_eq!(update_error.to_string(), "last_platform_admin");

    // The rejected transaction must not change the target account or role.
    let user_two_after = get_user_by_id(&pool, &user_two.id)
        .await?
        .expect("user two exists");
    assert!(user_two_after.active);
    assert!(keylo::db::user_is_platform_admin(&pool, &user_two.id).await?);

    let mut cleanup = pool.begin().await?;
    set_global_scope(&mut cleanup).await?;
    for user_id in [&user_one.id, &user_two.id] {
        sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(user_id)
            .execute(&mut *cleanup)
            .await?;
    }
    if created_role {
        sqlx::query("DELETE FROM roles WHERE id = $1")
            .bind(&admin_role_id)
            .execute(&mut *cleanup)
            .await?;
    }
    sqlx::query("DELETE FROM roles WHERE id = $1")
        .bind(&ordinary_role.id)
        .execute(&mut *cleanup)
        .await?;
    cleanup.commit().await?;
    Ok(())
}
