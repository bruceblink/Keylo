//! Independent grant author and separation-of-duties checks for K3 fixtures.

use chrono::{Duration, Utc};
use keylo::{
    db,
    models::{CreateCustomerSupportAccessGrantParams, USER_CLASS_INTERNAL_EMPLOYEE},
};
use sqlx::PgPool;

pub(super) async fn create_grant_author(pool: &PgPool, suffix: &str) -> (String, String) {
    let name = format!("k3-support-grant-author-{suffix}");
    let user = db::create_user(pool, &name, &format!("{name}@example.test"), None)
        .await
        .expect("create grant author");
    db::set_user_class(
        pool,
        &user.id,
        USER_CLASS_INTERNAL_EMPLOYEE,
        Some("K3 grant author"),
    )
    .await
    .expect("classify grant author")
    .expect("grant author must exist");
    let principal = db::get_principal_by_ref(pool, "user", &user.id)
        .await
        .expect("read grant author Principal")
        .expect("grant author Principal must exist");
    (user.id, principal.id)
}

pub(super) async fn assert_self_grant_denied(
    pool: &PgPool,
    support_principal: &str,
    organization: &str,
    operations: &[String],
) {
    let error = db::create_customer_support_access_grant(
        pool,
        CreateCustomerSupportAccessGrantParams {
            support_principal_id: support_principal,
            organization_id: organization,
            reason: "K3 self-grant rejection",
            granted_by_principal_id: support_principal,
            expires_at: (Utc::now() + Duration::hours(1)).naive_utc(),
            operations,
        },
    )
    .await
    .expect_err("support actor cannot grant its own access");
    assert_eq!(
        error.to_string(),
        "customer_support_separation_of_duties_required"
    );
}
