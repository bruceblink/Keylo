use anyhow::{ensure, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use jsonwebtoken::jwk::Jwk;
use keylo::{
    db,
    models::{
        CreateCertificateProfileParams, CreatePrivateAcmeDnsGrantParams, CreateTrustDomainParams,
        RegisterIssuerProviderParams, RegisterPrivateAcmeAccountParams,
    },
};
use serde_json::json;
use sqlx::PgPool;

#[derive(Debug, Clone)]
pub(crate) struct DomainSetup {
    pub(crate) trust_domain_id: String,
    pub(crate) profile_id: String,
    pub(crate) profile_version: i64,
    pub(crate) issuer_provider_id: String,
    pub(crate) account_id: String,
}

pub(crate) async fn verify_runtime_role(pool: &PgPool) -> Result<()> {
    let version: i32 = sqlx::query_scalar("SELECT current_setting('server_version_num')::integer")
        .fetch_one(pool)
        .await?;
    ensure!(
        (170_000..180_000).contains(&version),
        "expected PostgreSQL 17"
    );
    let (is_superuser, bypass_rls): (bool, bool) =
        sqlx::query_as("SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user")
            .fetch_one(pool)
            .await?;
    ensure!(
        !is_superuser && !bypass_rls,
        "runtime role must not bypass RLS"
    );
    Ok(())
}

pub(crate) async fn create_runtime_role(pool: &PgPool, role: &str) -> Result<()> {
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE ROLE \"{role}\" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS"
    )))
    .execute(pool)
    .await?;
    Ok(())
}

pub(crate) async fn drop_runtime_role(pool: &PgPool, role: &str) -> Result<()> {
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "DROP OWNED BY \"{role}\"; DROP ROLE IF EXISTS \"{role}\""
    )))
    .execute(pool)
    .await?;
    Ok(())
}

pub(crate) async fn create_domain_setup(
    admin_pool: &PgPool,
    runtime_pool: &PgPool,
    suffix: &str,
    organization_id: Option<&str>,
    profile_version: i64,
) -> Result<DomainSetup> {
    let domain = db::create_trust_domain(
        admin_pool,
        CreateTrustDomainParams {
            organization_id,
            name: &format!("acme-order-{suffix}-{profile_version}.test"),
        },
    )
    .await?;
    let profile = db::create_certificate_profile(
        admin_pool,
        CreateCertificateProfileParams {
            trust_domain_id: &domain.id,
            name: "acme-server-profile",
            version: profile_version,
            profile_type: "server",
        },
    )
    .await?;
    db::activate_certificate_profile(admin_pool, &profile.id)
        .await?
        .ok_or_else(|| anyhow::anyhow!("server profile should activate"))?;
    let provider = db::register_issuer_provider(
        admin_pool,
        RegisterIssuerProviderParams {
            trust_domain_id: &domain.id,
            name: "acme-synthetic-provider",
            provider_type: "synthetic",
            endpoint: None,
        },
    )
    .await?;
    let account_id = create_account(runtime_pool, &domain.id, profile_version as u8).await?;
    Ok(DomainSetup {
        trust_domain_id: domain.id,
        profile_id: profile.id,
        profile_version,
        issuer_provider_id: provider.id,
        account_id,
    })
}

pub(crate) async fn create_grant(
    pool: &PgPool,
    setup: &DomainSetup,
    account_id: &str,
    dns_name: &str,
    approval_reference: &str,
    expires_at: chrono::NaiveDateTime,
) -> Result<keylo::models::PrivateAcmeDnsGrant> {
    db::create_private_acme_dns_grant(
        pool,
        CreatePrivateAcmeDnsGrantParams {
            trust_domain_id: &setup.trust_domain_id,
            account_id,
            profile_id: &setup.profile_id,
            profile_version: setup.profile_version,
            issuer_provider_id: &setup.issuer_provider_id,
            dns_name,
            approval_reference,
            approved_by: "test-reviewer",
            expires_at,
        },
    )
    .await
}

pub(crate) async fn create_account(
    pool: &PgPool,
    trust_domain_id: &str,
    seed: u8,
) -> Result<String> {
    let public_jwk = test_public_jwk(seed)?;
    Ok(db::register_private_acme_account(
        pool,
        RegisterPrivateAcmeAccountParams {
            trust_domain_id,
            public_jwk: &public_jwk,
            contacts: &[],
            terms_of_service_agreed: true,
        },
    )
    .await?
    .id)
}

pub(crate) async fn create_organization(pool: &PgPool, suffix: &str) -> Result<String> {
    let tenant_id = format!("acme-order-tenant-{suffix}");
    let organization_id = format!("acme-order-organization-{suffix}");
    sqlx::query(
        "INSERT INTO tenants (id, slug, name, status)
         VALUES ($1, $2, $3, 'active')",
    )
    .bind(&tenant_id)
    .bind(format!("{tenant_id}-slug"))
    .bind("ACME order acceptance tenant")
    .execute(pool)
    .await?;
    sqlx::query(
        "INSERT INTO organizations (id, slug, name, kind, status, tenant_id)
         VALUES ($1, $2, $3, 'customer', 'active', $4)",
    )
    .bind(&organization_id)
    .bind(format!("{organization_id}-slug"))
    .bind("ACME order acceptance organization")
    .bind(&tenant_id)
    .execute(pool)
    .await?;
    Ok(organization_id)
}

pub(crate) async fn verify_unscoped_rows_are_hidden(pool: &PgPool) -> Result<()> {
    let grants: i64 = sqlx::query_scalar("SELECT count(*) FROM private_acme_dns_grants")
        .fetch_one(pool)
        .await?;
    let orders: i64 = sqlx::query_scalar("SELECT count(*) FROM private_acme_orders")
        .fetch_one(pool)
        .await?;
    ensure!(
        grants == 0 && orders == 0,
        "RLS must hide ACME rows without scope"
    );
    Ok(())
}

fn test_public_jwk(seed: u8) -> Result<Jwk> {
    let x = URL_SAFE_NO_PAD.encode([seed; 32]);
    let y = URL_SAFE_NO_PAD.encode([seed.wrapping_add(1); 32]);
    Ok(serde_json::from_value(json!({
        "kty": "EC",
        "crv": "P-256",
        "alg": "ES256",
        "use": "sig",
        "x": x,
        "y": y,
    }))?)
}
