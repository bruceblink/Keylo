//! PostgreSQL 17 acceptance for private ACME account and nonce state.
//!
//! This slice tests storage and replay handling only. The ACME HTTP route and
//! JWS verification are added in a later independent slice.

#[path = "support/test_database.rs"]
mod test_database;

use anyhow::{ensure, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use jsonwebtoken::jwk::Jwk;
use keylo::{
    db,
    models::{
        CreateTrustDomainParams, PrivateAcmeNonceConsumeResult, RegisterPrivateAcmeAccountParams,
        PRIVATE_ACME_ACCOUNT_STATUS_VALID,
    },
};
use serde_json::json;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;
use std::str::FromStr;
use std::time::Duration;

const ACME_STATE_MIGRATION: &str =
    include_str!("../migrations/20261225200000_add_private_acme_state.sql");

#[tokio::test]
#[ignore = "requires a fresh PostgreSQL 17 database; run with scripts/private_acme_state_acceptance.sh"]
async fn private_acme_state_is_scoped_idempotent_and_single_use() -> Result<()> {
    let prefix = "keylo_private_acme_state";
    let (maintenance_url, database_name, database_url, pool) =
        test_database::fresh_database(prefix).await?;
    let result = check_with_runtime_role(&pool, &database_url).await;
    pool.close().await;
    let cleanup = test_database::drop_database(&maintenance_url, prefix, &database_name).await;
    result?;
    cleanup?;
    Ok(())
}

async fn check_with_runtime_role(admin_pool: &PgPool, database_url: &str) -> Result<()> {
    db::run_migrations(admin_pool).await?;
    let runtime_role = format!(
        "keylo_private_acme_runtime_{}",
        uuid::Uuid::new_v4().simple()
    );
    create_runtime_role(admin_pool, &runtime_role).await?;

    let result = async {
        db::grant_runtime_database_permissions(admin_pool, &runtime_role).await?;
        let options =
            PgConnectOptions::from_str(database_url)?.options([("role", runtime_role.as_str())]);
        let runtime_pool = PgPoolOptions::new()
            .max_connections(4)
            .connect_with(options)
            .await?;
        let role_state = sqlx::query_as::<_, (bool, bool)>(
            "SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user",
        )
        .fetch_one(&runtime_pool)
        .await?;
        ensure!(
            !role_state.0 && !role_state.1,
            "runtime role must not bypass RLS"
        );

        let test_result = check_private_acme_state(admin_pool, &runtime_pool).await;
        runtime_pool.close().await;
        test_result
    }
    .await;
    let cleanup = drop_runtime_role(admin_pool, &runtime_role).await;
    result?;
    cleanup?;
    Ok(())
}

async fn create_runtime_role(pool: &PgPool, role: &str) -> Result<()> {
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE ROLE \"{role}\" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS"
    )))
    .execute(pool)
    .await?;
    Ok(())
}

async fn drop_runtime_role(pool: &PgPool, role: &str) -> Result<()> {
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "DROP OWNED BY \"{role}\"; DROP ROLE IF EXISTS \"{role}\""
    )))
    .execute(pool)
    .await?;
    Ok(())
}

async fn check_private_acme_state(admin_pool: &PgPool, runtime_pool: &PgPool) -> Result<()> {
    db::run_migrations(admin_pool).await?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(ACME_STATE_MIGRATION))
        .execute(admin_pool)
        .await?;

    let suffix = uuid::Uuid::new_v4().simple().to_string();
    let (tenant_id, organization_id) = create_organization(admin_pool, &suffix).await?;
    let platform_domain =
        create_domain(admin_pool, &format!("platform-{suffix}.test"), None).await?;
    let organization_domain = create_domain(
        admin_pool,
        &format!("organization-{suffix}.test"),
        Some(&organization_id),
    )
    .await?;
    let (organization_account_id, organization_thumbprint) = verify_account_registration(
        runtime_pool,
        &platform_domain.id,
        &organization_domain.id,
        &tenant_id,
        &organization_id,
    )
    .await?;
    verify_concurrent_account_registration(runtime_pool, &platform_domain.id).await?;
    verify_nonce_single_use(runtime_pool, &platform_domain.id, &organization_domain.id).await?;
    verify_nonce_expiry_and_cleanup(runtime_pool, &platform_domain.id).await?;
    verify_disabled_domain_is_not_usable(
        admin_pool,
        runtime_pool,
        &organization_domain.id,
        &organization_account_id,
        &organization_thumbprint,
    )
    .await
}

async fn verify_account_registration(
    pool: &PgPool,
    platform_domain_id: &str,
    organization_domain_id: &str,
    tenant_id: &str,
    organization_id: &str,
) -> Result<(String, String)> {
    let public_jwk = test_public_jwk(17)?;
    let first_contact = vec!["mailto:first@example.test".to_owned()];
    let account = db::register_private_acme_account(
        pool,
        RegisterPrivateAcmeAccountParams {
            trust_domain_id: platform_domain_id,
            public_jwk: &public_jwk,
            contacts: &first_contact,
            terms_of_service_agreed: true,
        },
    )
    .await?;
    ensure!(
        account.tenant_id.is_none(),
        "platform account must have no tenant scope"
    );
    ensure!(
        account.organization_id.is_none(),
        "platform account must have no organization scope"
    );
    ensure!(account.trust_domain_id == platform_domain_id);
    ensure!(account.key_thumbprint.len() == 43);
    ensure!(account.status == PRIVATE_ACME_ACCOUNT_STATUS_VALID);
    ensure!(account.terms_of_service_agreed);
    let unscoped_account_count =
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM private_acme_accounts WHERE id = $1")
            .bind(&account.id)
            .fetch_one(pool)
            .await?;
    ensure!(
        unscoped_account_count == 0,
        "runtime role must not read account rows without explicit global scope"
    );
    ensure!(
        account.public_jwk.get("d").is_none(),
        "private JWK fields must not be persisted"
    );
    ensure!(
        account.public_jwk.as_object().is_some_and(|fields| {
            fields
                .keys()
                .all(|key| matches!(key.as_str(), "crv" | "kty" | "x" | "y"))
        }),
        "stored public JWK must contain only the P-256 public key members"
    );

    let repeated_contact = vec!["mailto:ignored@example.test".to_owned()];
    let repeated = db::register_private_acme_account(
        pool,
        RegisterPrivateAcmeAccountParams {
            trust_domain_id: platform_domain_id,
            public_jwk: &public_jwk,
            contacts: &repeated_contact,
            terms_of_service_agreed: false,
        },
    )
    .await?;
    ensure!(
        repeated.id == account.id,
        "same key must recover its account"
    );
    ensure!(
        repeated.contacts == account.contacts,
        "existing account fields must stay unchanged on repeated registration"
    );
    ensure!(
        repeated.terms_of_service_agreed == account.terms_of_service_agreed,
        "repeated registration must retain the original terms status"
    );

    let other_public_jwk = test_public_jwk(31)?;
    let other_account = db::register_private_acme_account(
        pool,
        RegisterPrivateAcmeAccountParams {
            trust_domain_id: platform_domain_id,
            public_jwk: &other_public_jwk,
            contacts: &[],
            terms_of_service_agreed: true,
        },
    )
    .await?;
    ensure!(
        other_account.id != account.id,
        "a different public key must create a different account"
    );

    let same_key_other_domain = db::register_private_acme_account(
        pool,
        RegisterPrivateAcmeAccountParams {
            trust_domain_id: organization_domain_id,
            public_jwk: &public_jwk,
            contacts: &[],
            terms_of_service_agreed: true,
        },
    )
    .await?;
    ensure!(
        same_key_other_domain.id != account.id,
        "the same key must have a separate account in another trust domain"
    );
    ensure!(
        same_key_other_domain.tenant_id.as_deref() == Some(tenant_id)
            && same_key_other_domain.organization_id.as_deref() == Some(organization_id),
        "organization account must retain its private CA scope"
    );
    ensure!(
        db::get_private_acme_account(pool, organization_domain_id, &account.id)
            .await?
            .is_none(),
        "account lookup must not cross trust domains"
    );
    ensure!(
        db::get_private_acme_account_by_thumbprint(
            pool,
            platform_domain_id,
            &account.key_thumbprint,
        )
        .await?
        .is_some_and(|found| found.id == account.id),
        "account lookup by key must be trust-domain scoped"
    );
    Ok((
        same_key_other_domain.id,
        same_key_other_domain.key_thumbprint,
    ))
}

async fn verify_concurrent_account_registration(
    pool: &PgPool,
    trust_domain_id: &str,
) -> Result<()> {
    let race_jwk = test_public_jwk(49)?;
    let first_pool = pool.clone();
    let first_domain_id = trust_domain_id.to_owned();
    let first_jwk = race_jwk.clone();
    let second_pool = pool.clone();
    let second_domain_id = trust_domain_id.to_owned();
    let second_jwk = race_jwk;
    let (first_registration, second_registration) = tokio::join!(
        tokio::spawn(async move {
            db::register_private_acme_account(
                &first_pool,
                RegisterPrivateAcmeAccountParams {
                    trust_domain_id: &first_domain_id,
                    public_jwk: &first_jwk,
                    contacts: &[],
                    terms_of_service_agreed: true,
                },
            )
            .await
        }),
        tokio::spawn(async move {
            db::register_private_acme_account(
                &second_pool,
                RegisterPrivateAcmeAccountParams {
                    trust_domain_id: &second_domain_id,
                    public_jwk: &second_jwk,
                    contacts: &[],
                    terms_of_service_agreed: true,
                },
            )
            .await
        })
    );
    let first_registration = first_registration??;
    let second_registration = second_registration??;
    ensure!(
        first_registration.id == second_registration.id,
        "concurrent registration for one key must return one account"
    );
    Ok(())
}

async fn verify_nonce_single_use(
    pool: &PgPool,
    trust_domain_id: &str,
    other_trust_domain_id: &str,
) -> Result<()> {
    let nonce = db::issue_private_acme_nonce(pool, trust_domain_id, 300).await?;
    ensure!(
        nonce.len() == 22
            && nonce
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'),
        "Replay-Nonce must be unpadded base64url"
    );
    ensure!(
        db::consume_private_acme_nonce(pool, other_trust_domain_id, &nonce).await?
            == PrivateAcmeNonceConsumeResult::NotFound,
        "nonce must not be consumable in a different trust domain"
    );

    let first_pool = pool.clone();
    let first_domain_id = trust_domain_id.to_owned();
    let first_nonce = nonce.clone();
    let second_pool = pool.clone();
    let second_domain_id = trust_domain_id.to_owned();
    let second_nonce = nonce;
    let (first_consumption, second_consumption) = tokio::join!(
        tokio::spawn(async move {
            db::consume_private_acme_nonce(&first_pool, &first_domain_id, &first_nonce).await
        }),
        tokio::spawn(async move {
            db::consume_private_acme_nonce(&second_pool, &second_domain_id, &second_nonce).await
        })
    );
    let outcomes = [first_consumption??, second_consumption??];
    ensure!(
        outcomes
            .iter()
            .filter(|outcome| **outcome == PrivateAcmeNonceConsumeResult::Consumed)
            .count()
            == 1,
        "exactly one concurrent request must consume the nonce"
    );
    ensure!(
        outcomes
            .iter()
            .filter(|outcome| **outcome == PrivateAcmeNonceConsumeResult::AlreadyUsed)
            .count()
            == 1,
        "the competing request must observe an already-used nonce"
    );
    ensure!(
        db::cleanup_expired_private_acme_nonces(pool, 10).await? == 0,
        "cleanup must keep unexpired nonce records"
    );
    Ok(())
}

async fn verify_nonce_expiry_and_cleanup(pool: &PgPool, trust_domain_id: &str) -> Result<()> {
    let expired_nonce = db::issue_private_acme_nonce(pool, trust_domain_id, 1).await?;
    tokio::time::sleep(Duration::from_millis(1100)).await;
    ensure!(
        db::consume_private_acme_nonce(pool, trust_domain_id, &expired_nonce).await?
            == PrivateAcmeNonceConsumeResult::Expired,
        "expired and consumed nonce states must remain distinct"
    );
    ensure!(
        db::cleanup_expired_private_acme_nonces(pool, 10).await? == 1,
        "cleanup must remove expired nonce rows"
    );
    ensure!(
        db::consume_private_acme_nonce(pool, trust_domain_id, &expired_nonce).await?
            == PrivateAcmeNonceConsumeResult::NotFound,
        "a cleaned-up expired nonce must no longer be found"
    );
    Ok(())
}

async fn verify_disabled_domain_is_not_usable(
    admin_pool: &PgPool,
    runtime_pool: &PgPool,
    trust_domain_id: &str,
    account_id: &str,
    key_thumbprint: &str,
) -> Result<()> {
    db::disable_trust_domain(admin_pool, trust_domain_id)
        .await?
        .ok_or_else(|| anyhow::anyhow!("test trust domain must exist"))?;
    ensure!(
        db::get_private_acme_account(runtime_pool, trust_domain_id, account_id)
            .await?
            .is_none(),
        "account lookup must reject a disabled trust domain"
    );
    ensure!(
        db::get_private_acme_account_by_thumbprint(runtime_pool, trust_domain_id, key_thumbprint)
            .await?
            .is_none(),
        "key lookup must reject a disabled trust domain"
    );
    ensure!(
        db::issue_private_acme_nonce(runtime_pool, trust_domain_id, 300)
            .await
            .is_err(),
        "disabled trust domain must not issue Replay-Nonces"
    );
    Ok(())
}

fn test_public_jwk(seed: u8) -> Result<Jwk> {
    let x = URL_SAFE_NO_PAD.encode([seed; 32]);
    let y = URL_SAFE_NO_PAD.encode([seed.wrapping_add(1); 32]);
    serde_json::from_value(json!({
        "kty": "EC",
        "crv": "P-256",
        "alg": "ES256",
        "use": "sig",
        "x": x,
        "y": y,
    }))
    .map_err(Into::into)
}

async fn create_organization(pool: &PgPool, suffix: &str) -> Result<(String, String)> {
    let tenant_id = format!("private-acme-tenant-{suffix}");
    let organization_id = format!("private-acme-organization-{suffix}");
    sqlx::query(
        "INSERT INTO tenants (id, slug, name, status)
         VALUES ($1, $2, $3, 'active')",
    )
    .bind(&tenant_id)
    .bind(format!("{tenant_id}-slug"))
    .bind("Private ACME acceptance tenant")
    .execute(pool)
    .await?;
    sqlx::query(
        "INSERT INTO organizations (id, slug, name, kind, status, tenant_id)
         VALUES ($1, $2, $3, 'customer', 'active', $4)",
    )
    .bind(&organization_id)
    .bind(format!("{organization_id}-slug"))
    .bind("Private ACME acceptance organization")
    .bind(&tenant_id)
    .execute(pool)
    .await?;
    Ok((tenant_id, organization_id))
}

async fn create_domain(
    pool: &PgPool,
    name: &str,
    organization_id: Option<&str>,
) -> Result<keylo::models::TrustDomain> {
    db::create_trust_domain(
        pool,
        CreateTrustDomainParams {
            organization_id,
            name,
        },
    )
    .await
}
