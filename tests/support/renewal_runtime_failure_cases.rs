//! Runtime failures after a renewal order or signing claim exists.

use super::*;

async fn wait_for_failed(
    pool: &sqlx::PgPool,
    source_id: &str,
    expected_reason: Option<&str>,
) -> Result<String> {
    let deadline = Instant::now() + Duration::from_secs(45);
    loop {
        let row: Option<(String, Option<String>, Option<String>)> = sqlx::query_as(
            "SELECT status, error_code, error_message FROM scheduler_tasks WHERE task_type = 'private-ca-certificate-renewal' AND input ->> 'certificate_id' = $1",
        ).bind(source_id).fetch_optional(pool).await?;
        if let Some((status, code, message)) = row {
            if status == "failed" {
                if let Some(reason) = expected_reason {
                    anyhow::ensure!(
                        message
                            .as_deref()
                            .is_some_and(|value| value.contains(reason)),
                        "renewal failed for an unexpected reason"
                    );
                }
                return code.context("failure code");
            }
            anyhow::ensure!(status != "succeeded", "unexpected successful renewal");
        }
        anyhow::ensure!(Instant::now() < deadline, "renewal failure timed out");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

fn worker_for_fixture(
    directory: &TestDirectory,
    maintenance: &str,
    database: &str,
    source: &Path,
    issuer: &Path,
    policy: &serde_json::Value,
) -> Result<WorkerProcess> {
    let policy_file = directory.0.join("policy.json");
    fs::write(&policy_file, serde_json::to_vec(policy)?)?;
    fs::set_permissions(&policy_file, fs::Permissions::from_mode(0o600))?;
    let mut url = url::Url::parse(maintenance)?;
    url.set_path(&format!("/{database}"));
    start_worker(url.as_str(), source, issuer, &policy_file)
}

#[tokio::test]
#[ignore = "requires PostgreSQL 17, OpenSSL and the Keylo binary"]
async fn changed_csr_cannot_reuse_a_renewal_order() -> Result<()> {
    let (maintenance, database, pool) = support::fresh_database().await?;
    let result = async {
        let directory = TestDirectory::new()?;
        let ca = renewal_issuer_process::TestRenewalCa::new()?;
        let csr = generate_csr()?;
        let replacement = generate_csr()?;
        assert_ne!(csr, replacement);
        let fixture = seed_fixture(&pool, &csr, ca.root_sha256()).await?;
        let (_source, socket) = start_source(&directory.0, &csr)?;
        let mut worker = worker_for_fixture(
            &directory,
            &maintenance,
            &database,
            &socket,
            &ca.socket_path(),
            &fixture.policy_json,
        )?;
        wait_for_unavailable_issuer(&pool, &fixture.source_id).await?;
        fs::write(directory.0.join("request.der"), replacement)?;
        let code = wait_for_failed(&pool, &fixture.source_id, None).await?;
        assert_eq!(code, "private_ca_renewal_order_creation_failed");
        let claims: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM private_ca_renewal_signer_calls WHERE source_certificate_id = $1",
        )
        .bind(&fixture.source_id)
        .fetch_one(&pool)
        .await?;
        assert_eq!(claims, 0);
        worker.stop().await?;
        Ok::<(), anyhow::Error>(())
    }
    .await;
    pool.close().await;
    let cleanup = support::drop_database(&maintenance, &database).await;
    result?;
    cleanup
}

#[tokio::test]
#[ignore = "requires PostgreSQL 17, OpenSSL and the Keylo binary"]
async fn source_revoked_during_signing_cannot_commit_renewal() -> Result<()> {
    let (maintenance, database, pool) = support::fresh_database().await?;
    let result = async {
        let directory = TestDirectory::new()?;
        let ca = renewal_issuer_process::TestRenewalCa::new()?;
        let csr = generate_csr()?;
        let fixture = seed_fixture(&pool, &csr, ca.root_sha256()).await?;
        let (_source, socket) = start_source(&directory.0, &csr)?;
        let _issuer = ca.start(&fixture.policy, 3000)?;
        let mut worker = worker_for_fixture(&directory, &maintenance, &database, &socket, &ca.socket_path(), &fixture.policy_json)?;
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let claims: i64 = sqlx::query_scalar("SELECT count(*) FROM private_ca_renewal_signer_calls WHERE source_certificate_id = $1")
                .bind(&fixture.source_id).fetch_one(&pool).await?;
            if claims == 1 { break; }
            anyhow::ensure!(Instant::now() < deadline, "claim was not created");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        db::revoke_certificate(&pool, keylo::models::RevokeCertificateParams {
            certificate_id: &fixture.source_id, reason: "revoked during signing",
        }).await?.context("source revocation")?;
        let code = wait_for_failed(&pool, &fixture.source_id, Some("private_ca_renewal_source_certificate_not_eligible")).await?;
        assert_eq!(code, "private_ca_renewal_issuance_submission_failed");
        let issued: i64 = sqlx::query_scalar("SELECT count(*) FROM issued_certificates WHERE order_id = $1")
            .bind(&fixture.order_id).fetch_one(&pool).await?;
        assert_eq!(issued, 0);
        worker.stop().await?;
        Ok::<(), anyhow::Error>(())
    }.await;
    pool.close().await;
    let cleanup = support::drop_database(&maintenance, &database).await;
    result?;
    cleanup
}

#[tokio::test]
#[ignore = "requires PostgreSQL 17, OpenSSL and the Keylo binary"]
async fn source_expiring_during_signing_cannot_commit_renewal() -> Result<()> {
    let (maintenance, database, pool) = support::fresh_database().await?;
    let result = async {
        let directory = TestDirectory::new()?;
        let ca = renewal_issuer_process::TestRenewalCa::new()?;
        let csr = generate_csr()?;
        let fixture = seed_fixture_with_expiry(&pool, &csr, ca.root_sha256(), ChronoDuration::seconds(10)).await?;
        let (_source, socket) = start_source(&directory.0, &csr)?;
        let _issuer = ca.start(&fixture.policy, 2000)?;
        let mut worker = worker_for_fixture(&directory, &maintenance, &database, &socket, &ca.socket_path(), &fixture.policy_json)?;
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let claims: i64 = sqlx::query_scalar("SELECT count(*) FROM private_ca_renewal_signer_calls WHERE source_certificate_id = $1")
                .bind(&fixture.source_id).fetch_one(&pool).await?;
            if claims == 1 { break; }
            anyhow::ensure!(Instant::now() < deadline, "claim was not created before expiry");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        // Hold the source lock until after expiry. The worker's first SELECT
        // sees a valid source, then its post-lock check must use the DB clock.
        let mut lock = pool.begin().await?;
        sqlx::query("SELECT id FROM issued_certificates WHERE id = $1 FOR UPDATE")
            .bind(&fixture.source_id).execute(&mut *lock).await?;
        let mut observed_wait = false;
        loop {
            let (waiting, expired): (bool, bool) = sqlx::query_as(
                "SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock' AND query LIKE '%FOR UPDATE OF c, o%'),
                 not_after <= clock_timestamp() AT TIME ZONE 'UTC' FROM issued_certificates WHERE id = $1",
            ).bind(&fixture.source_id).fetch_one(&pool).await?;
            if waiting { observed_wait = true; }
            if expired {
                anyhow::ensure!(observed_wait, "worker did not wait for the source lock before expiry");
                break;
            }
            anyhow::ensure!(Instant::now() < deadline, "source expiry wait timed out");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        lock.commit().await?;
        let code = wait_for_failed(&pool, &fixture.source_id, Some("private_ca_renewal_source_certificate_not_eligible")).await?;
        assert_eq!(code, "private_ca_renewal_issuance_submission_failed");
        let expired: bool = sqlx::query_scalar("SELECT not_after <= clock_timestamp() AT TIME ZONE 'UTC' FROM issued_certificates WHERE id = $1")
            .bind(&fixture.source_id).fetch_one(&pool).await?;
        assert!(expired, "the source must expire during the signing delay");
        let issued: i64 = sqlx::query_scalar("SELECT count(*) FROM issued_certificates WHERE order_id = $1")
            .bind(&fixture.order_id).fetch_one(&pool).await?;
        assert_eq!(issued, 0);
        worker.stop().await?;
        Ok::<(), anyhow::Error>(())
    }.await;
    pool.close().await;
    let cleanup = support::drop_database(&maintenance, &database).await;
    result?;
    cleanup
}
