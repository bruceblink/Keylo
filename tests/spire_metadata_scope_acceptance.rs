#![cfg(unix)]

//! PostgreSQL trust-bundle scope acceptance for the external SPIRE trust domain.
//!
//! The test stores only trust-bundle metadata. It verifies that platform and
//! organization rows are selected by exact scope and that failed selections do
//! not replace the current runtime snapshot.

use chrono::{Duration, Utc};
use keylo::{
    db::{
        activate_trust_bundle_version, create_trust_bundle_version, init_db_pool, run_migrations,
        select_active_trust_bundle_version,
    },
    models::CreateTrustBundleVersionParams,
    mtls_trust_bundle_database::{publish_active_trust_bundle, TrustBundleDatabaseRuntimeError},
    mtls_trust_bundle_runtime::MachineTrustBundleRuntime,
};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
use uuid::Uuid;

const TRUST_DOMAIN: &str = "keylo.test";
const MIGRATION: &str = include_str!("../migrations/20261225130000_add_trust_bundle_versions.sql");

fn digest(pem: &[u8]) -> String {
    hex::encode(Sha256::digest(pem))
}

struct GeneratedBundles {
    directory: PathBuf,
    platform: Vec<u8>,
    organization_a: Vec<u8>,
    organization_b: Vec<u8>,
}

impl GeneratedBundles {
    fn new() -> Self {
        let directory = std::env::temp_dir().join(format!(
            "keylo-spire-metadata-{}-{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        fs::create_dir(&directory).expect("metadata certificate directory must be created");
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))
            .expect("metadata certificate directory must be private");
        let bundles = ["platform", "organization-a", "organization-b"]
            .map(|name| generate_root_certificate(&directory, name));
        Self {
            directory,
            platform: bundles[0].clone(),
            organization_a: bundles[1].clone(),
            organization_b: bundles[2].clone(),
        }
    }
}

impl Drop for GeneratedBundles {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.directory);
    }
}

fn generate_root_certificate(directory: &Path, label: &str) -> Vec<u8> {
    let key = directory.join(format!("{label}.key.pem"));
    let certificate = directory.join(format!("{label}.crt.pem"));
    let status = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-sha256",
            "-days",
            "2",
            "-subj",
            &format!("/CN=Keylo SPIRE metadata {label}"),
            "-addext",
            "basicConstraints=critical,CA:TRUE,pathlen:0",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
            "-keyout",
            key.to_str().expect("key path must be UTF-8"),
            "-out",
            certificate
                .to_str()
                .expect("certificate path must be UTF-8"),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("OpenSSL must be available for metadata scope acceptance");
    assert!(
        status.success(),
        "OpenSSL root certificate generation failed"
    );
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600))
        .expect("generated private key must be private");
    fs::read(certificate).expect("generated root certificate must be readable")
}

async fn pool() -> PgPool {
    let url = std::env::var("TEST_DATABASE_URL")
        .expect("TEST_DATABASE_URL must point to an isolated PostgreSQL 17 database");
    let pool = init_db_pool(&url).await.expect("connect PostgreSQL 17");
    run_migrations(&pool)
        .await
        .expect("apply repository migrations");
    sqlx::raw_sql(sqlx::AssertSqlSafe(MIGRATION))
        .execute(&pool)
        .await
        .expect("trust-bundle migration must be rerunnable");
    pool
}

async fn create_organization(pool: &PgPool, organization_id: &str, tenant_id: &str) {
    sqlx::query(
        "INSERT INTO tenants (id, slug, name, status)
         VALUES ($1, $2, $3, 'active')",
    )
    .bind(tenant_id)
    .bind(format!("{tenant_id}-slug"))
    .bind(format!("SPIRE metadata tenant {tenant_id}"))
    .execute(pool)
    .await
    .expect("metadata tenant must be created");
    sqlx::query(
        "INSERT INTO organizations (id, slug, name, kind, status, tenant_id)
         VALUES ($1, $2, $3, 'customer', 'active', $4)",
    )
    .bind(organization_id)
    .bind(format!("{organization_id}-slug"))
    .bind(format!("SPIRE metadata organization {organization_id}"))
    .bind(tenant_id)
    .execute(pool)
    .await
    .expect("metadata organization must be created");
}

async fn create_active_bundle(
    pool: &PgPool,
    organization_id: Option<&str>,
    version: i64,
    pem: &[u8],
) -> String {
    let row = create_trust_bundle_version(
        pool,
        CreateTrustBundleVersionParams {
            organization_id,
            trust_domain: TRUST_DOMAIN,
            version,
            bundle_sha256: &digest(pem),
            certificate_count: 1,
            not_before: (Utc::now() - Duration::minutes(1)).naive_utc(),
            not_after: (Utc::now() + Duration::hours(2)).naive_utc(),
        },
    )
    .await
    .expect("trust-bundle metadata must be created");
    activate_trust_bundle_version(pool, &row.id)
        .await
        .expect("trust-bundle row must activate")
        .expect("activated trust-bundle row must remain available")
        .id
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database and OpenSSL"]
async fn spire_trust_domain_metadata_isolated_by_platform_and_organization_scope(
) -> anyhow::Result<()> {
    let pool = pool().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let organization_a = format!("spire-metadata-org-a-{suffix}");
    let organization_b = format!("spire-metadata-org-b-{suffix}");
    let version = (Uuid::new_v4().as_u128() as i64 & i64::MAX).max(1);
    create_organization(&pool, &organization_a, &format!("{organization_a}-tenant")).await;
    create_organization(&pool, &organization_b, &format!("{organization_b}-tenant")).await;
    let bundles = GeneratedBundles::new();
    let platform_pem = &bundles.platform;
    let organization_a_pem = &bundles.organization_a;
    let organization_b_pem = &bundles.organization_b;
    let platform_id = create_active_bundle(&pool, None, version, platform_pem).await;
    let organization_a_id =
        create_active_bundle(&pool, Some(&organization_a), version, organization_a_pem).await;
    let organization_b_id =
        create_active_bundle(&pool, Some(&organization_b), version, organization_b_pem).await;

    let platform_runtime = MachineTrustBundleRuntime::new();
    let platform = publish_active_trust_bundle(
        &pool,
        &platform_runtime,
        None,
        TRUST_DOMAIN,
        version,
        platform_pem,
    )
    .await
    .expect("platform scope must publish");
    assert_eq!(platform.record.id, platform_id);
    assert_eq!(platform.metadata.scope, "platform");
    assert_eq!(platform.metadata.trust_domain, TRUST_DOMAIN);

    let organization_runtime = MachineTrustBundleRuntime::new();
    let organization = publish_active_trust_bundle(
        &pool,
        &organization_runtime,
        Some(&organization_a),
        TRUST_DOMAIN,
        version,
        organization_a_pem,
    )
    .await
    .expect("organization A scope must publish");
    assert_eq!(organization.record.id, organization_a_id);
    assert_eq!(organization.metadata.scope, organization_a);

    let selected_a =
        select_active_trust_bundle_version(&pool, Some(&organization_a), TRUST_DOMAIN, version)
            .await?
            .expect("organization A row must be selectable");
    assert_eq!(selected_a.id, organization_a_id);
    assert_eq!(
        select_active_trust_bundle_version(&pool, Some(&organization_b), TRUST_DOMAIN, version)
            .await?
            .expect("organization B row must be selectable")
            .id,
        organization_b_id
    );

    let snapshot_before_rejection = organization_runtime
        .snapshot()?
        .expect("organization snapshot exists");
    for (scope, domain, version) in [
        (Some(organization_a.as_str()), "other.test", version),
        (Some("unknown-organization"), TRUST_DOMAIN, version),
        (Some(organization_a.as_str()), TRUST_DOMAIN, 99),
    ] {
        assert!(
            select_active_trust_bundle_version(&pool, scope, domain, version)
                .await?
                .is_none(),
            "invalid scope selection must return no row"
        );
        let error = publish_active_trust_bundle(
            &pool,
            &organization_runtime,
            scope,
            domain,
            version,
            organization_a_pem,
        )
        .await
        .expect_err("invalid scope selection must fail closed");
        assert!(
            matches!(error, TrustBundleDatabaseRuntimeError::NotFound { .. }),
            "invalid scope must be classified as not found: {error}"
        );
    }
    assert_eq!(
        organization_runtime
            .snapshot()?
            .expect("snapshot remains")
            .metadata,
        snapshot_before_rejection.metadata
    );
    Ok(())
}
