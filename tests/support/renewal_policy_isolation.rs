//! Verify real renewal workers independently respect their configured policy scopes.

use std::{fs, os::unix::fs::PermissionsExt, time::Duration};

use anyhow::{ensure, Context, Result};
use chrono::{Duration as ChronoDuration, Utc};
use keylo::{
    db::{self, private_ca_renewal_signer_call::RenewalSignerCallIdentity},
    models::{CertificateOrder, IssuedCertificate},
    private_ca_certificate_delivery::verify_certificate_delivery_artifact_for_request_extensions_at,
    private_ca_csr::verify_csr_and_extract_extensions,
    private_ca_renewal_issuer::{RenewalIssuerClient, RenewalIssuerLookup},
    private_ca_renewal_scheduler::enqueue_certificate_renewal_task,
};
use sqlx::PgPool;
use uuid::Uuid;

use super::{
    renewal_issuer_process::TestRenewalCa,
    renewal_policy_isolation_fixture::{seed_control, seed_scope, Scope},
    renewal_worker_batch::{create_runtime_role, observe_rescans, wait_for_batch},
    runtime_fixture::{start_source, TestDirectory},
    start_configured_worker, support,
};

async fn queue_control(pool: &PgPool, source: &str) -> Result<String> {
    let candidate = db::list_certificates_due_for_renewal(
        pool,
        Utc::now().naive_utc(),
        ChronoDuration::hours(2),
        100,
    )
    .await?
    .into_iter()
    .find(|candidate| candidate.id == source)
    .context("control candidate")?;
    Ok(
        enqueue_certificate_renewal_task(pool, &candidate, "scope-test")
            .await?
            .task
            .id,
    )
}

async fn verify_scope(
    pool: &PgPool,
    scope: &Scope,
    ca: &TestRenewalCa,
    worker: &str,
) -> Result<()> {
    let mut tx = pool.begin().await?;
    db::set_global_scope(&mut tx).await?;
    let identity: RenewalSignerCallIdentity = sqlx::query_as(
        "SELECT order_id, source_certificate_id, tenant_id, organization_id, trust_domain_id,
                profile_id, issuer_provider_id, trusted_root_sha256, request_sha256, policy_sha256
         FROM private_ca_renewal_signer_calls WHERE source_certificate_id = $1",
    )
    .bind(&scope.source)
    .fetch_one(&mut *tx)
    .await?;
    ensure!(
        identity == *scope.policy.identity(),
        "signing identity differs from scope"
    );
    let order: CertificateOrder = sqlx::query_as("SELECT * FROM certificate_orders WHERE id = $1")
        .bind(&identity.order_id)
        .fetch_one(&mut *tx)
        .await?;
    let issued: IssuedCertificate =
        sqlx::query_as("SELECT * FROM issued_certificates WHERE order_id = $1")
            .bind(&identity.order_id)
            .fetch_one(&mut *tx)
            .await?;
    ensure!(
        order.tenant_id.as_deref() == Some(&scope.tenant)
            && order.organization_id.as_deref() == Some(&scope.organization)
            && order.trust_domain_id == scope.domain
            && order.profile_id == scope.profile
            && order.issuer_provider_id.as_deref() == Some(&scope.issuer)
            && order.status == "issued"
            && issued.tenant_id == order.tenant_id
            && issued.organization_id == order.organization_id
            && issued.trust_domain_id == order.trust_domain_id
            && issued.profile_id == order.profile_id
            && issued.status == "issued"
            && identity.trusted_root_sha256 == scope.root,
        "issued order or certificate escaped its policy scope"
    );
    let (task_status, worker_id, claim_status, attempts): (String, String, String, i32) =
        sqlx::query_as(
            "SELECT task.status, claim.worker_id, claim.state, claim.attempt
             FROM scheduler_tasks task JOIN scheduler_claims claim ON claim.task_id = task.id
             WHERE task.task_type = 'private-ca-certificate-renewal'
               AND task.input ->> 'certificate_id' = $1",
        )
        .bind(&scope.source)
        .fetch_one(&mut *tx)
        .await?;
    ensure!(
        task_status == "succeeded"
            && worker_id == worker
            && claim_status == "succeeded"
            && attempts == 1,
        "unexpected worker claim"
    );
    let audit_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_logs WHERE event_type = 'private_ca.certificate.issued'
         AND actor = 'private_ca.external_issuer' AND detail = $1",
    )
    .bind(format!(
        "order_id={};certificate_id={};profile_id={}",
        order.id, issued.id, scope.profile
    ))
    .fetch_one(&mut *tx)
    .await?;
    ensure!(audit_count == 1, "unexpected scoped issuance audit");
    tx.commit().await?;

    let uid = unsafe { libc::geteuid() };
    let client = RenewalIssuerClient::new(ca.socket_path(), uid, Duration::from_secs(10));
    let RenewalIssuerLookup::Completed(receipt) = client.query(&scope.policy).await? else {
        anyhow::bail!("missing scoped CA receipt");
    };
    let chain = client.artifact(&scope.policy, &receipt).await?;
    let slices: Vec<&[u8]> = chain.iter().map(Vec::as_slice).collect();
    let (request, extensions) = verify_csr_and_extract_extensions(&scope.csr)?;
    let artifact = verify_certificate_delivery_artifact_for_request_extensions_at(
        &slices,
        &issued.certificate_sha256,
        &request,
        &extensions,
        x509_parser::prelude::ASN1Time::from_timestamp(Utc::now().timestamp())?,
    )?;
    ensure!(
        artifact.metadata().root_sha256() == scope.root
            && artifact.metadata().leaf_sha256() == issued.certificate_sha256
            && receipt.result().certificate_sha256() == issued.certificate_sha256
            && receipt.result().serial_number() == issued.serial_number
            && artifact.leaf_serial_number() == issued.serial_number
            && ca.sign_count()? == 1,
        "scoped CA artifact differs from persisted issuance"
    );
    Ok(())
}

async fn verify_controls(pool: &PgPool, due: &str, queued: &str, task: &str) -> Result<()> {
    let mut tx = pool.begin().await?;
    db::set_global_scope(&mut tx).await?;
    let (due_tasks, queued_status, queued_claims, signing, issued): (i64, String, i64, i64, i64) =
        sqlx::query_as(
            "SELECT
               (SELECT count(*) FROM scheduler_tasks WHERE task_type = 'private-ca-certificate-renewal'
                 AND input ->> 'certificate_id' = $1),
               (SELECT status FROM scheduler_tasks WHERE id = $3),
               (SELECT count(*) FROM scheduler_claims WHERE task_id = $3),
               (SELECT count(*) FROM private_ca_renewal_signer_calls WHERE source_certificate_id IN ($1, $2)),
               (SELECT count(*) FROM issued_certificates WHERE id IN ($1, $2) AND status = 'issued')",
        )
        .bind(due)
        .bind(queued)
        .bind(task)
        .fetch_one(&mut *tx)
        .await?;
    ensure!(
        due_tasks == 0
            && queued_status == "queued"
            && queued_claims == 0
            && signing == 0
            && issued == 2,
        "unconfigured subject was scanned or claimed"
    );
    tx.commit().await?;
    Ok(())
}

async fn run_scopes(pool: &PgPool, database: &str, role: &str, password: &str) -> Result<()> {
    db::run_migrations(pool).await?;
    let ca_a = TestRenewalCa::new()?;
    let ca_b = TestRenewalCa::new()?;
    let a = seed_scope(pool, "scope-a", ca_a.root_sha256()).await?;
    let b = seed_scope(pool, "scope-b", ca_b.root_sha256()).await?;
    let due = seed_control(pool, &a, "unconfigured-due").await?;
    let queued = seed_control(pool, &a, "unconfigured-queued").await?;
    let queued_task = queue_control(pool, &queued).await?;
    create_runtime_role(pool, role, password).await?;
    let mut url = url::Url::parse(database)?;
    url.set_username(role)
        .map_err(|_| anyhow::anyhow!("runtime role"))?;
    url.set_password(Some(password))
        .map_err(|_| anyhow::anyhow!("runtime password"))?;
    let runtime = db::init_db_pool(url.as_str()).await?;
    let restricted: bool = sqlx::query_scalar(
        "SELECT NOT rolsuper AND NOT rolbypassrls AND current_user <> pg_get_userbyid(datdba)
         FROM pg_roles CROSS JOIN pg_database WHERE rolname = current_user AND datname = current_database()",
    )
    .fetch_one(&runtime)
    .await?;
    ensure!(restricted, "runtime role must be restricted and non-owner");
    runtime.close().await;

    let directory_a = TestDirectory::new()?;
    let directory_b = TestDirectory::new()?;
    let policy_a = directory_a.0.join("policy.json");
    let policy_b = directory_b.0.join("policy.json");
    for (path, scope) in [(&policy_a, &a), (&policy_b, &b)] {
        fs::write(path, serde_json::to_vec(&scope.policy_json)?)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    let (_source_a, socket_a) = start_source(&directory_a.0, &a.csr)?;
    let (_source_b, socket_b) = start_source(&directory_b.0, &b.csr)?;
    let _issuer_a = ca_a.start(&a.policy, 0)?;
    let _issuer_b = ca_b.start(&b.policy, 0)?;
    let mut url_a = url.clone();
    url_a
        .query_pairs_mut()
        .append_pair("application_name", "scope-worker-a");
    let mut url_b = url;
    url_b
        .query_pairs_mut()
        .append_pair("application_name", "scope-worker-b");
    let mut gate = pool.begin().await?;
    sqlx::query("LOCK TABLE scheduler_claims IN SHARE MODE")
        .execute(&mut *gate)
        .await?;
    let mut worker_a = start_configured_worker(
        url_a.as_str(),
        &socket_a,
        &ca_a.socket_path(),
        &policy_a,
        "scope-worker-a",
        2,
    )?;
    let mut worker_b = start_configured_worker(
        url_b.as_str(),
        &socket_b,
        &ca_b.socket_path(),
        &policy_b,
        "scope-worker-b",
        2,
    )?;
    super::renewal_worker_batch::wait_for_claim_contenders(pool).await?;
    gate.commit().await?;
    wait_for_batch(pool, &[a.source.clone(), b.source.clone()]).await?;
    verify_scope(pool, &a, &ca_a, "scope-worker-a").await?;
    verify_scope(pool, &b, &ca_b, "scope-worker-b").await?;
    verify_controls(pool, &due, &queued, &queued_task).await?;
    observe_rescans(pool, &["scope-worker-a", "scope-worker-b"]).await?;
    ensure!(
        worker_a.0.try_wait()?.is_none() && worker_b.0.try_wait()?.is_none(),
        "worker exited during rescan"
    );
    verify_scope(pool, &a, &ca_a, "scope-worker-a").await?;
    verify_scope(pool, &b, &ca_b, "scope-worker-b").await?;
    verify_controls(pool, &due, &queued, &queued_task).await?;
    worker_a.stop().await?;
    worker_b.stop().await?;
    println!("T7_RENEWAL_POLICY_ISOLATION scopes=2 issued=2 unconfigured_due=1 unconfigured_queued=1 rescan_rounds=2");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires isolated PostgreSQL 17, OpenSSL and the Keylo binary"]
async fn renewal_workers_respect_distinct_policy_scopes() -> Result<()> {
    let configured = url::Url::parse(&std::env::var("TEST_DATABASE_URL")?)?;
    ensure!(
        configured.scheme() == "postgres"
            && configured.host_str() == Some("127.0.0.1")
            && configured.port().is_some()
            && configured.username() == "keylo_renewal_batch"
            && configured.path() == "/keylo_renewal_batch"
            && configured.query().is_none()
            && configured.fragment().is_none(),
        "policy acceptance requires the isolated loopback test database"
    );
    let (maintenance, database, pool) = support::fresh_database().await?;
    let role = format!("keylo_policy_{}", Uuid::new_v4().simple());
    let password = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let mut url = url::Url::parse(&maintenance)?;
    url.set_path(&format!("/{database}"));
    let result = run_scopes(&pool, url.as_str(), &role, &password).await;
    pool.close().await;
    let drop_database = support::drop_database(&maintenance, &database).await;
    let admin = db::init_db_pool(&maintenance).await?;
    let drop_role = sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "DROP ROLE IF EXISTS \"{role}\""
    )))
    .execute(&admin)
    .await;
    admin.close().await;
    result?;
    drop_database?;
    drop_role?;
    Ok(())
}
