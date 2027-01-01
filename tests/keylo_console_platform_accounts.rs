//! Exercise the platform directory against an isolated PostgreSQL database.

#[path = "support/keylo_console_identity_source_status_access.rs"]
mod access;
#[path = "support/keylo_console_business_fixture.rs"]
mod business;
#[path = "support/keylo_console_business_mfa.rs"]
mod business_mfa;
#[path = "support/keylo_console_platform_ca_audit.rs"]
mod ca_audit;
#[path = "support/keylo_console_platform_accounts_cases.rs"]
mod cases;
#[path = "support/keylo_console_config.rs"]
mod config;
#[path = "support/keylo_console_database.rs"]
mod database;
#[path = "support/keylo_console_dual_sign_in.rs"]
mod dual_sign_in;
#[path = "support/keylo_console_org_fixture.rs"]
mod fixture;
#[path = "support/keylo_console_org_http.rs"]
mod http;
#[path = "support/keylo_console_identity_source_dual.rs"]
mod identity_source_dual;
#[path = "support/keylo_console_identity_source_management.rs"]
mod identity_source_management;
#[path = "support/keylo_console_identity_sources.rs"]
mod identity_sources;
#[path = "support/keylo_console_identity_source_status_lifecycle.rs"]
mod lifecycle;
#[path = "support/keylo_console_identity_source_status_oidc.rs"]
mod oidc;
#[path = "support/keylo_console_identity_source_status_support.rs"]
mod support;

use anyhow::{Context, Result};
use axum::Router;
use keylo::{config::Config, keylo_console, state::AppState};
use sqlx::PgPool;
use std::sync::Arc;

fn app(config: Config, pool: &PgPool) -> Result<Router> {
    let state = AppState::new(config, Some(Arc::new(pool.clone())))?;
    Ok(keylo_console::routes().with_state(state))
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn platform_accounts_acceptance() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let fixture = business::BusinessFixture::create(&admin, &runtime)
            .await
            .context("create business actors")?;
        cases::access(&fixture).await.context("directory access")?;
        cases::directory(&fixture)
            .await
            .context("directory data and pagination")?;
        cases::queries(&fixture).await.context("query validation")?;
        cases::permissions(&fixture)
            .await
            .context("permission revocation and restoration")?;
        cases::migration(&admin)
            .await
            .context("partial and repeated migration")
    })
    .await
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn platform_identity_sources_acceptance() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let fixture = business::BusinessFixture::create(&admin, &runtime)
            .await
            .context("create business actors")?;
        identity_sources::check(&fixture, &runtime).await
    })
    .await
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn platform_identity_source_status_acceptance() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let f = business::BusinessFixture::create(&admin, &runtime).await?;
        support::seed(&f).await.context("seed identity sources")?;
        access::check(&f)
            .await
            .context("access and request validation")?;
        lifecycle::check(&f)
            .await
            .context("status, proof and receipts")?;
        oidc::check(&f)
            .await
            .context("OIDC revocation and rollback")?;
        access::migration(&admin).await.context("migration rerun")
    })
    .await
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn platform_identity_source_management_acceptance() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let mut fixture = business::BusinessFixture::create(&admin, &runtime).await?;
        identity_source_management::check(&fixture).await?;
        identity_source_management::without_keyring(&mut fixture, &runtime).await
    })
    .await
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn platform_identity_source_dual_identity_acceptance() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let fixture = business::BusinessFixture::create(&admin, &runtime).await?;
        identity_source_dual::check(&fixture).await
    })
    .await
}

#[path = "support/keylo_console_certificate_revocation.rs"]
mod certificate_revocation;
#[path = "support/keylo_console_certificates.rs"]
mod certificates;

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn platform_certificate_revocation_acceptance() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let f = business::BusinessFixture::create(&admin, &runtime).await?;
        certificate_revocation::check(&f).await
    })
    .await
}

#[cfg(unix)]
#[path = "support/private_ca_crl_publication_ca.rs"]
mod crl_ca;
#[cfg(unix)]
use crl_ca::CaFixture;
#[cfg(unix)]
#[path = "support/private_ca_crl_publication_leaf.rs"]
mod crl_leaf;
#[cfg(unix)]
#[path = "support/private_ca_crl_publication_signer.rs"]
mod crl_signer;
#[cfg(unix)]
#[path = "support/keylo_console_revocation_crl.rs"]
mod revocation_crl;

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires the dedicated PostgreSQL test database and OpenSSL"]
async fn platform_certificate_revocation_crl_acceptance() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let f = business::BusinessFixture::create(&admin, &runtime).await?;
        revocation_crl::check(&f, &runtime).await
    })
    .await
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn platform_certificates_acceptance() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let fixture = business::BusinessFixture::create(&admin, &runtime).await?;
        certificates::check(&fixture).await
    })
    .await
}

#[path = "support/keylo_console_trust_domain_status.rs"]
mod trust_domain_status;
#[path = "support/keylo_console_trust_domains.rs"]
mod trust_domains;

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn platform_trust_domain_status_acceptance() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let f = business::BusinessFixture::create(&admin, &runtime).await?;
        trust_domain_status::check(&f).await
    })
    .await
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn platform_trust_domain_status_dual_identity_acceptance() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let f = business::BusinessFixture::create(&admin, &runtime).await?;
        trust_domain_status::check_dual(&f).await
    })
    .await
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn platform_trust_domains_acceptance() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let fixture = business::BusinessFixture::create(&admin, &runtime).await?;
        trust_domains::check(&fixture, &runtime).await
    })
    .await
}

#[path = "support/keylo_console_ca_creation.rs"]
mod ca_creation;
#[path = "support/keylo_console_certificate_profiles.rs"]
mod certificate_profiles;
#[path = "support/keylo_console_profile_activation.rs"]
mod profile_activation;
#[path = "support/keylo_console_workload_creation.rs"]
mod workload_creation;

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn platform_ca_creation_acceptance() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let f = business::BusinessFixture::create(&admin, &runtime).await?;
        ca_creation::check(&f).await
    })
    .await
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn platform_workload_creation_acceptance() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let f = business::BusinessFixture::create(&admin, &runtime).await?;
        workload_creation::check(&f).await
    })
    .await
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn platform_profile_activation_acceptance() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let f = business::BusinessFixture::create(&admin, &runtime).await?;
        profile_activation::check(&f).await
    })
    .await
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn platform_profile_activation_dual_identity_acceptance() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let f = business::BusinessFixture::create(&admin, &runtime).await?;
        profile_activation::check_dual(&f).await
    })
    .await
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn platform_certificate_profiles_acceptance() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let fixture = business::BusinessFixture::create(&admin, &runtime).await?;
        certificate_profiles::check(&fixture, &runtime).await
    })
    .await
}

#[path = "support/keylo_console_workload_identities.rs"]
mod workload_identities;
#[path = "support/keylo_console_workload_status.rs"]
mod workload_status;

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn platform_workload_status_acceptance() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let f = business::BusinessFixture::create(&admin, &runtime).await?;
        workload_status::check(&f).await
    })
    .await
}

#[tokio::test]
#[ignore = "requires the dedicated PostgreSQL test database in TEST_DATABASE_URL"]
async fn platform_workload_identities_acceptance() -> Result<()> {
    database::with_database(|admin, runtime| async move {
        let fixture = business::BusinessFixture::create(&admin, &runtime).await?;
        workload_identities::check(&fixture, &runtime).await
    })
    .await
}
