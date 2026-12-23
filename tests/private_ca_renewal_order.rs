//! PostgreSQL acceptance for metadata-only private CA renewal order creation.
//!
//! The ignored test uses a fresh PostgreSQL 17 database. It verifies source
//! certificate revalidation, idempotent insertion and the immutable status of
//! the already issued source order.

use anyhow::Result;
use chrono::Duration;
use keylo::{db, models::RevokeCertificateParams};
use sha2::Digest;
use uuid::Uuid;

#[path = "support/private_ca_renewal.rs"]
mod private_ca_renewal_support;

use private_ca_renewal_support::{drop_database, fixed_time, fresh_database, revalidation_context};

#[tokio::test]
#[ignore = "requires a fresh PostgreSQL 17 database; run in the renewal order acceptance step"]
async fn renewal_order_revalidates_source_and_is_idempotent() -> Result<()> {
    let (maintenance_url, database_name, pool) = fresh_database().await?;
    let result = async {
        db::run_migrations(&pool).await?;
        let as_of = fixed_time("2026-12-25T17:30:00");
        let suffix = Uuid::new_v4().simple().to_string();
        let source = revalidation_context(
            &pool,
            &format!("success-{suffix}"),
            as_of,
            fixed_time("2026-12-25T18:00:00"),
        )
        .await?;
        let request_digest = hex::encode(sha2::Sha256::digest(b"renewal-request"));
        let params = db::CreateRenewalOrderParams {
            source_certificate_id: &source.id,
            request_digest: &request_digest,
            idempotency_key: "renewal-order-idempotency",
            as_of,
        };

        let first = db::create_renewal_order(&pool, params).await?;
        assert_eq!(first.source_certificate_id, source.id);
        assert_eq!(first.order.status, "pending");
        assert_eq!(first.subject, source.subject);
        assert_eq!(
            first.trust_domain,
            format!("renewal-live-success-{suffix}.test")
        );

        let second = db::create_renewal_order(&pool, params).await?;
        assert_eq!(second.order.id, first.order.id);
        let order_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM certificate_orders
             WHERE tenant_id IS NOT DISTINCT FROM $1
               AND organization_id IS NOT DISTINCT FROM $2
               AND idempotency_key = $3",
        )
        .bind(&first.order.tenant_id)
        .bind(&first.order.organization_id)
        .bind(params.idempotency_key)
        .fetch_one(&pool)
        .await?;
        assert_eq!(order_count, 1);

        let changed_digest = hex::encode(sha2::Sha256::digest(b"changed-renewal-request"));
        let mismatch = db::create_renewal_order(
            &pool,
            db::CreateRenewalOrderParams {
                request_digest: &changed_digest,
                ..params
            },
        )
        .await
        .expect_err("changed request digest must fail idempotency");
        assert_eq!(
            mismatch.to_string(),
            "private_ca_renewal_order_idempotency_mismatch"
        );

        let source_status: String =
            sqlx::query_scalar("SELECT status FROM certificate_orders WHERE id = $1")
                .bind(&source.order_id)
                .fetch_one(&pool)
                .await?;
        assert_eq!(source_status, "issued");

        let revoked = revalidation_context(
            &pool,
            &format!("revoked-{suffix}"),
            as_of,
            fixed_time("2026-12-25T18:00:00"),
        )
        .await?;
        db::revoke_certificate(
            &pool,
            RevokeCertificateParams {
                certificate_id: &revoked.id,
                reason: "renewal order acceptance",
            },
        )
        .await?
        .expect("revocation must be recorded");
        let revoked_error = db::create_renewal_order(
            &pool,
            db::CreateRenewalOrderParams {
                source_certificate_id: &revoked.id,
                request_digest: &request_digest,
                idempotency_key: "revoked-renewal-order",
                as_of,
            },
        )
        .await
        .expect_err("revoked source must be rejected");
        assert_eq!(
            revoked_error.to_string(),
            "private_ca_renewal_source_certificate_not_eligible"
        );

        let expired = revalidation_context(
            &pool,
            &format!("expired-{suffix}"),
            as_of,
            as_of - Duration::seconds(1),
        )
        .await?;
        let expired_error = db::create_renewal_order(
            &pool,
            db::CreateRenewalOrderParams {
                source_certificate_id: &expired.id,
                request_digest: &request_digest,
                idempotency_key: "expired-renewal-order",
                as_of,
            },
        )
        .await
        .expect_err("expired source must be rejected");
        assert_eq!(
            expired_error.to_string(),
            "private_ca_renewal_source_certificate_not_eligible"
        );
        Ok::<(), anyhow::Error>(())
    }
    .await;
    pool.close().await;
    drop_database(&maintenance_url, &database_name).await?;
    result
}
