//! PostgreSQL acceptance for immutable renewal signing claims.
use anyhow::Result;
use chrono::Duration;
use keylo::db::{
    self,
    private_ca_renewal_signer_call::{
        claim_renewal_signer_call, RenewalSignerCallClaim, RenewalSignerCallIdentity,
    },
};
use keylo::private_ca_renewal_scheduler::certificate_renewal_idempotency_key;
use uuid::Uuid;

#[path = "support/private_ca_renewal.rs"]
#[allow(dead_code)]
mod support;

#[tokio::test]
#[ignore = "requires a fresh PostgreSQL 17 database; run with TEST_DATABASE_URL"]
async fn renewal_claim_is_scoped_immutable_and_single_use() -> Result<()> {
    let (maintenance, database, pool) = support::fresh_database().await?;
    let result = run_acceptance(&pool).await;
    pool.close().await;
    support::drop_database(&maintenance, &database).await?;
    result
}

async fn run_acceptance(pool: &sqlx::PgPool) -> Result<()> {
    db::run_migrations(pool).await?;
    let now = support::fixed_time("2026-12-25T17:30:00");
    let root = "a".repeat(64);
    let source = support::revalidation_context_with_root(
        pool,
        &Uuid::new_v4().simple().to_string(),
        now,
        now + Duration::hours(1),
        Some(&root),
    )
    .await?;
    let candidate = db::list_certificates_due_for_renewal(pool, now, Duration::hours(2), 10)
        .await?
        .into_iter()
        .find(|item| item.id == source.id)
        .expect("source candidate");
    let key = certificate_renewal_idempotency_key(&candidate);
    let digest = "b".repeat(64);
    let params = db::CreateRenewalOrderParams {
        source_certificate_id: &source.id,
        request_digest: &digest,
        idempotency_key: &key,
        as_of: now,
    };
    let order = db::create_renewal_order(pool, params).await?.order;
    let identity = RenewalSignerCallIdentity {
        order_id: order.id.clone(),
        source_certificate_id: source.id.clone(),
        tenant_id: order.tenant_id.clone(),
        organization_id: order.organization_id.clone(),
        trust_domain_id: order.trust_domain_id.clone(),
        profile_id: order.profile_id.clone(),
        issuer_provider_id: order.issuer_provider_id.clone().expect("issuer"),
        trusted_root_sha256: root,
        request_sha256: digest.clone(),
        policy_sha256: "c".repeat(64),
    };
    check_invalid_bindings(pool, &identity, now).await?;
    check_alternate_order(pool, &identity, params, &key, now).await?;
    check_concurrent_claims(pool, &identity, params, now).await?;
    check_persistence(pool, &identity, now).await?;
    check_tenant_visibility(pool, &identity).await?;
    Ok(())
}

async fn check_tenant_visibility(
    pool: &sqlx::PgPool,
    identity: &RenewalSignerCallIdentity,
) -> Result<()> {
    let mut transaction = pool.begin().await?;
    sqlx::query("SET LOCAL ROLE pg_read_all_data")
        .execute(&mut *transaction)
        .await?;
    sqlx::query(
        "SELECT set_config('keylo.scope', 'tenant', true), set_config('keylo.tenant_id', $1, true)",
    )
    .bind("other-tenant")
    .execute(&mut *transaction)
    .await?;
    let hidden: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM private_ca_renewal_signer_calls WHERE order_id = $1",
    )
    .bind(&identity.order_id)
    .fetch_one(&mut *transaction)
    .await?;
    assert_eq!(hidden, 0);
    sqlx::query("SELECT set_config('keylo.tenant_id', $1, true)")
        .bind(&identity.tenant_id)
        .execute(&mut *transaction)
        .await?;
    let visible: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM private_ca_renewal_signer_calls WHERE order_id = $1",
    )
    .bind(&identity.order_id)
    .fetch_one(&mut *transaction)
    .await?;
    assert_eq!(visible, 1);
    transaction.commit().await?;
    Ok(())
}

async fn check_invalid_bindings(
    pool: &sqlx::PgPool,
    identity: &RenewalSignerCallIdentity,
    now: chrono::NaiveDateTime,
) -> Result<()> {
    for changed in [
        RenewalSignerCallIdentity {
            tenant_id: Some("other".into()),
            ..identity.clone()
        },
        RenewalSignerCallIdentity {
            issuer_provider_id: "other".into(),
            ..identity.clone()
        },
        RenewalSignerCallIdentity {
            request_sha256: "d".repeat(64),
            ..identity.clone()
        },
        RenewalSignerCallIdentity {
            trusted_root_sha256: "d".repeat(64),
            ..identity.clone()
        },
        RenewalSignerCallIdentity {
            source_certificate_id: "other".into(),
            ..identity.clone()
        },
    ] {
        assert!(claim_renewal_signer_call(pool, &changed, now)
            .await
            .is_err());
    }
    Ok(())
}

async fn check_alternate_order(
    pool: &sqlx::PgPool,
    identity: &RenewalSignerCallIdentity,
    params: db::CreateRenewalOrderParams<'_>,
    key: &str,
    now: chrono::NaiveDateTime,
) -> Result<()> {
    let alternate = db::create_renewal_order(
        pool,
        db::CreateRenewalOrderParams {
            idempotency_key: &format!("{key}.0"),
            ..params
        },
    )
    .await?
    .order;
    let changed = RenewalSignerCallIdentity {
        order_id: alternate.id.clone(),
        ..identity.clone()
    };
    assert!(claim_renewal_signer_call(pool, &changed, now)
        .await
        .is_err());
    // Direct DML must also reject the alternate order before any slot exists.
    let error = sqlx::query(
        "INSERT INTO private_ca_renewal_signer_calls
         (order_id, source_certificate_id, tenant_id, organization_id, trust_domain_id,
          profile_id, issuer_provider_id, trusted_root_sha256, request_sha256, policy_sha256)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
    )
    .bind(&alternate.id)
    .bind(&identity.source_certificate_id)
    .bind(&identity.tenant_id)
    .bind(&identity.organization_id)
    .bind(&identity.trust_domain_id)
    .bind(&identity.profile_id)
    .bind(&identity.issuer_provider_id)
    .bind(&identity.trusted_root_sha256)
    .bind(&identity.request_sha256)
    .bind(&identity.policy_sha256)
    .execute(pool)
    .await
    .expect_err("alternate key must fail the binding trigger");
    assert_eq!(
        error
            .as_database_error()
            .and_then(|error| error.code())
            .as_deref(),
        Some("23514")
    );
    Ok(())
}

async fn check_concurrent_claims(
    pool: &sqlx::PgPool,
    identity: &RenewalSignerCallIdentity,
    params: db::CreateRenewalOrderParams<'_>,
    now: chrono::NaiveDateTime,
) -> Result<()> {
    let (first, second, replay) = tokio::join!(
        claim_renewal_signer_call(pool, identity, now),
        claim_renewal_signer_call(pool, identity, now),
        db::create_renewal_order(pool, params),
    );
    assert_eq!(replay?.order.id, identity.order_id);
    let claims = [first?, second?];
    assert_eq!(
        claims
            .iter()
            .filter(|claim| **claim == RenewalSignerCallClaim::Start)
            .count(),
        1
    );
    assert_eq!(
        claims
            .iter()
            .filter(|claim| **claim == RenewalSignerCallClaim::Existing)
            .count(),
        1
    );
    Ok(())
}

async fn check_persistence(
    pool: &sqlx::PgPool,
    identity: &RenewalSignerCallIdentity,
    now: chrono::NaiveDateTime,
) -> Result<()> {
    let separate_pool = sqlx::postgres::PgPoolOptions::new()
        .connect_with((*pool.connect_options()).clone())
        .await?;
    assert_eq!(
        claim_renewal_signer_call(&separate_pool, identity, now).await?,
        RenewalSignerCallClaim::Existing
    );
    separate_pool.close().await;
    let changed = RenewalSignerCallIdentity {
        policy_sha256: "d".repeat(64),
        ..identity.clone()
    };
    assert!(claim_renewal_signer_call(pool, &changed, now)
        .await
        .is_err());
    assert!(sqlx::query(
        "UPDATE private_ca_renewal_signer_calls SET policy_sha256 = $1 WHERE order_id = $2"
    )
    .bind("d".repeat(64))
    .bind(&identity.order_id)
    .execute(pool)
    .await
    .is_err());
    assert!(
        sqlx::query("DELETE FROM private_ca_renewal_signer_calls WHERE order_id = $1")
            .bind(&identity.order_id)
            .execute(pool)
            .await
            .is_err()
    );
    sqlx::raw_sql(sqlx::AssertSqlSafe(include_str!(
        "../migrations/20261227010000_add_renewal_signer_call_identity.sql"
    )))
    .execute(pool)
    .await?;
    assert_eq!(
        claim_renewal_signer_call(pool, identity, now).await?,
        RenewalSignerCallClaim::Existing
    );
    sqlx::query("UPDATE certificate_orders SET status = 'cancelled' WHERE id = $1")
        .bind(&identity.order_id)
        .execute(pool)
        .await?;
    assert!(claim_renewal_signer_call(pool, identity, now)
        .await
        .is_err());
    Ok(())
}
