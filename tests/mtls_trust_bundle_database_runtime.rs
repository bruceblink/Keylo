#![cfg(unix)]

//! PostgreSQL acceptance for explicit trust-bundle selection and publication.
//!
//! The database stores only metadata. Each test supplies the selected PEM
//! bytes and proves that digest, certificate count, scope, status, and validity
//! must match before the in-memory runtime snapshot changes.

use chrono::{Duration, Utc};
use keylo::{
    db::{
        activate_trust_bundle_version, create_trust_bundle_version, init_db_pool,
        retire_trust_bundle_version, revoke_trust_bundle_version, run_migrations,
    },
    models::CreateTrustBundleVersionParams,
    mtls_trust_bundle_database::{publish_active_trust_bundle, TrustBundleDatabaseRuntimeError},
    mtls_trust_bundle_runtime::MachineTrustBundleRuntime,
};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use std::{fs, path::Path, process::Stdio};
use uuid::Uuid;

const MIGRATION: &str = include_str!("../migrations/20261225130000_add_trust_bundle_versions.sql");

async fn acceptance_pool() -> PgPool {
    let database_url = std::env::var("TEST_DATABASE_URL")
        .expect("TEST_DATABASE_URL must be set for trust bundle runtime acceptance");
    let pool = init_db_pool(&database_url)
        .await
        .expect("connect PostgreSQL 17 acceptance database");
    run_migrations(&pool)
        .await
        .expect("apply PostgreSQL acceptance migrations");
    sqlx::raw_sql(sqlx::AssertSqlSafe(MIGRATION))
        .execute(&pool)
        .await
        .expect("trust bundle migration must be rerunnable");
    pool
}

struct Fixture {
    directory: std::path::PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let directory = std::env::temp_dir().join(format!(
            "keylo-trust-db-{}-{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        fs::create_dir(&directory).expect("trust bundle fixture directory must be created");
        Self { directory }
    }

    fn ca(&self, name: &str) -> Vec<u8> {
        let key = self.directory.join(format!("{name}.key.pem"));
        let certificate = self.directory.join(format!("{name}.crt.pem"));
        run_openssl(
            "generate trust bundle CA",
            vec![
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-sha256",
                "-days",
                "4",
                "-subj",
                &format!("/CN=Keylo Trust Bundle {name}"),
                "-addext",
                "basicConstraints=critical,CA:TRUE,pathlen:1",
                "-addext",
                "keyUsage=critical,keyCertSign,cRLSign",
                "-keyout",
                path(&key),
                "-out",
                path(&certificate),
            ],
        );
        fs::read(certificate).expect("trust bundle PEM must be readable")
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.directory);
    }
}

fn path(value: &Path) -> &str {
    value.to_str().expect("fixture path must be UTF-8")
}

fn run_openssl(operation: &str, arguments: Vec<&str>) {
    let status = std::process::Command::new("openssl")
        .args(arguments)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap_or_else(|_| panic!("OpenSSL is required for {operation}"));
    assert!(status.success(), "OpenSSL failed during {operation}");
}

fn digest(pem: &[u8]) -> String {
    hex::encode(Sha256::digest(pem))
}

async fn create_organization(pool: &PgPool, suffix: &str) -> String {
    let tenant = format!("trust-db-tenant-{suffix}");
    sqlx::query(
        "INSERT INTO tenants (id, slug, name, status)
         VALUES ($1, $2, $3, 'active')",
    )
    .bind(&tenant)
    .bind(format!("{tenant}-slug"))
    .bind("Trust runtime tenant")
    .execute(pool)
    .await
    .expect("trust runtime tenant must be created");
    let organization = format!("trust-db-org-{suffix}");
    sqlx::query(
        "INSERT INTO organizations (id, slug, name, kind, status, tenant_id)
         VALUES ($1, $2, $3, 'customer', 'active', $4)",
    )
    .bind(&organization)
    .bind(format!("{organization}-slug"))
    .bind("Trust runtime organization")
    .bind(&tenant)
    .execute(pool)
    .await
    .expect("trust runtime organization must be created");
    organization
}

async fn create_bundle(
    pool: &PgPool,
    organization_id: Option<&str>,
    trust_domain: &str,
    version: i64,
    pem: &[u8],
    certificate_count: i32,
    validity: (chrono::NaiveDateTime, chrono::NaiveDateTime),
) -> String {
    let row = create_trust_bundle_version(
        pool,
        CreateTrustBundleVersionParams {
            organization_id,
            trust_domain,
            version,
            bundle_sha256: &digest(pem),
            certificate_count,
            not_before: validity.0,
            not_after: validity.1,
        },
    )
    .await
    .expect("trust bundle metadata must be created");
    activate_trust_bundle_version(pool, &row.id)
        .await
        .expect("trust bundle activation must succeed")
        .expect("trust bundle row must remain available");
    row.id
}

fn assert_snapshot_version(runtime: &MachineTrustBundleRuntime, version: u64, expected: &str) {
    let snapshot = runtime
        .snapshot()
        .expect("runtime snapshot read must succeed")
        .expect("runtime snapshot must exist");
    assert_eq!(snapshot.metadata.version, version);
    assert_eq!(snapshot.metadata.bundle.sha256, expected);
}

#[tokio::test]
#[ignore = "requires an isolated PostgreSQL 17 database and OpenSSL"]
async fn selects_exact_active_metadata_before_runtime_publication() -> anyhow::Result<()> {
    let pool = acceptance_pool().await;
    let fixture = Fixture::new();
    let pem_a = fixture.ca("platform-a");
    let pem_b = fixture.ca("platform-b");
    let pem_c = fixture.ca("platform-c");
    let pem_d = fixture.ca("platform-d");
    let suffix = Uuid::new_v4().simple().to_string();
    let domain = format!("trust-runtime-{suffix}.test");
    let now = Utc::now().naive_utc();
    let future = now + Duration::hours(2);
    let runtime = MachineTrustBundleRuntime::new();

    create_bundle(
        &pool,
        None,
        &domain,
        1,
        &pem_a,
        1,
        (now - Duration::minutes(1), future),
    )
    .await;
    let first = publish_active_trust_bundle(&pool, &runtime, None, &domain, 1, &pem_a).await?;
    assert_eq!(first.metadata.version, 1);
    assert_snapshot_version(&runtime, 1, &digest(&pem_a));

    let organization = create_organization(&pool, &suffix).await;
    create_bundle(
        &pool,
        Some(&organization),
        &domain,
        1,
        &pem_b,
        1,
        (now - Duration::minutes(1), future),
    )
    .await;
    let organization_runtime = MachineTrustBundleRuntime::new();
    let organization_published = publish_active_trust_bundle(
        &pool,
        &organization_runtime,
        Some(&organization),
        &domain,
        1,
        &pem_b,
    )
    .await?;
    assert_eq!(organization_published.metadata.scope, organization);
    assert_snapshot_version(&organization_runtime, 1, &digest(&pem_b));
    let wrong_scope = publish_active_trust_bundle(
        &pool,
        &runtime,
        Some("missing-organization"),
        &domain,
        1,
        &pem_b,
    )
    .await
    .expect_err("unknown organization must not fall back to platform scope");
    assert!(matches!(
        wrong_scope,
        TrustBundleDatabaseRuntimeError::NotFound { .. }
    ));
    assert_snapshot_version(&runtime, 1, &digest(&pem_a));

    let platform_v2 = create_bundle(
        &pool,
        None,
        &domain,
        2,
        &pem_b,
        1,
        (now - Duration::minutes(1), future),
    )
    .await;
    let digest_mismatch = publish_active_trust_bundle(&pool, &runtime, None, &domain, 2, &pem_a)
        .await
        .expect_err("PEM digest mismatch must fail closed");
    assert!(matches!(
        digest_mismatch,
        TrustBundleDatabaseRuntimeError::InvalidMetadata("bundle_sha256")
    ));
    assert_snapshot_version(&runtime, 1, &digest(&pem_a));
    let second = publish_active_trust_bundle(&pool, &runtime, None, &domain, 2, &pem_b).await?;
    assert_eq!(second.record.id, platform_v2);
    assert_snapshot_version(&runtime, 2, &digest(&pem_b));

    let count_row = create_bundle(
        &pool,
        None,
        &domain,
        3,
        &pem_c,
        2,
        (now - Duration::minutes(1), future),
    )
    .await;
    let count_mismatch = publish_active_trust_bundle(&pool, &runtime, None, &domain, 3, &pem_c)
        .await
        .expect_err("certificate count mismatch must fail closed");
    assert!(matches!(
        count_mismatch,
        TrustBundleDatabaseRuntimeError::InvalidMetadata("certificate_count")
    ));
    assert_snapshot_version(&runtime, 2, &digest(&pem_b));
    revoke_trust_bundle_version(&pool, &count_row, Some("metadata mismatch"))
        .await?
        .expect("active count mismatch row must revoke");
    let revoked = publish_active_trust_bundle(&pool, &runtime, None, &domain, 3, &pem_c)
        .await
        .expect_err("revoked version must not publish");
    assert!(matches!(
        revoked,
        TrustBundleDatabaseRuntimeError::NotFound { .. }
    ));

    let expired = create_trust_bundle_version(
        &pool,
        CreateTrustBundleVersionParams {
            organization_id: None,
            trust_domain: &domain,
            version: 4,
            bundle_sha256: &digest(&pem_d),
            certificate_count: 1,
            not_before: now - Duration::hours(2),
            not_after: now - Duration::hours(1),
        },
    )
    .await?;
    activate_trust_bundle_version(&pool, &expired.id).await?;
    let expired_error = publish_active_trust_bundle(&pool, &runtime, None, &domain, 4, &pem_d)
        .await
        .expect_err("expired version must not publish");
    assert!(matches!(
        expired_error,
        TrustBundleDatabaseRuntimeError::NotFound { .. }
    ));
    assert_snapshot_version(&runtime, 2, &digest(&pem_b));

    retire_trust_bundle_version(&pool, &platform_v2).await?;
    let retired = publish_active_trust_bundle(&pool, &runtime, None, &domain, 2, &pem_b)
        .await
        .expect_err("retired version must not publish");
    assert!(matches!(
        retired,
        TrustBundleDatabaseRuntimeError::NotFound { .. }
    ));
    assert_snapshot_version(&runtime, 2, &digest(&pem_b));
    Ok(())
}
