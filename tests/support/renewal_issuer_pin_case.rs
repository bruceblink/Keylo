//! Demonstrate how a same-root issuer mismatch reaches the signing boundary.

use super::*;
use keylo::{
    private_ca_renewal_csr_source::RenewalCsrSourceClient,
    private_ca_renewal_issuer::RenewalIssuerClient,
    private_ca_renewal_runtime::{run_private_ca_renewal_once_with_issuer, RenewalRuntimePolicy},
};
use std::sync::Arc;

#[tokio::test]
#[ignore = "requires PostgreSQL 17 and OpenSSL"]
async fn same_root_wrong_issuing_ca_is_detected_after_signing() -> Result<()> {
    let (maintenance, database, pool) = support::fresh_database().await?;
    let result = async {
        let directory = TestDirectory::new()?;
        let ca = renewal_issuer_process::TestRenewalCa::new()?;
        let ca_directory = ca.socket_path().parent().context("CA directory")?.to_owned();
        let expected_pin = hex::encode(Sha256::digest(fs::read(ca_directory.join("issuer.der"))?));
        let csr = generate_csr()?;
        let fixture = seed_fixture_with_ca_pins(
            &pool,
            &csr,
            ca.root_sha256(),
            ChronoDuration::hours(1),
            Some(&expected_pin),
        )
        .await?;
        replace_test_issuer_under_same_root(&ca_directory)?;
        let actual_pin = hex::encode(Sha256::digest(fs::read(ca_directory.join("issuer.der"))?));
        assert_ne!(expected_pin, actual_pin);

        let (_source, socket) = start_source(&directory.0, &csr)?;
        let _issuer = ca.start(&fixture.policy, 0)?;
        let uid = unsafe { libc::geteuid() };
        let source = Arc::new(RenewalCsrSourceClient::new(socket, uid, Duration::from_secs(10)));
        let issuer = Arc::new(RenewalIssuerClient::new(
            ca.socket_path(),
            uid,
            Duration::from_secs(10),
        ));
        let policies: Arc<Vec<RenewalRuntimePolicy>> =
            Arc::new(serde_json::from_value(fixture.policy_json.clone())?);
        let now = Utc::now().naive_utc();
        let candidate = db::list_certificates_due_for_renewal(&pool, now, ChronoDuration::hours(2), 10)
            .await?
            .into_iter()
            .find(|candidate| candidate.id == fixture.source_id)
            .context("renewal candidate")?;
        enqueue_certificate_renewal_task(&pool, &candidate, "test").await?;
        let worker = SchedulerWorker::new(pool.clone(), "issuer-pin-test", 1, 60)?;
        run_private_ca_renewal_once_with_issuer(&worker, &pool, source, issuer, policies, now).await?;

        // The durable issuer signed with B. The database rejects it against A's pin.
        assert_eq!(ca.sign_count()?, 1, "the wrong issuer already signed");
        let issued: i64 = sqlx::query_scalar("SELECT count(*) FROM issued_certificates WHERE order_id = $1")
            .bind(&fixture.order_id)
            .fetch_one(&pool)
            .await?;
        assert_eq!(issued, 0, "the wrong issuer must not be recorded");
        let error: Option<String> = sqlx::query_scalar(
            "SELECT error_code FROM scheduler_tasks WHERE task_type = 'private-ca-certificate-renewal' AND input ->> 'certificate_id' = $1",
        )
        .bind(&fixture.source_id)
        .fetch_one(&pool)
        .await?;
        assert_eq!(error.as_deref(), Some("private_ca_renewal_issuance_submission_failed"));
        Ok::<(), anyhow::Error>(())
    }
    .await;
    pool.close().await;
    let cleanup = support::drop_database(&maintenance, &database).await;
    result?;
    cleanup
}

fn replace_test_issuer_under_same_root(directory: &Path) -> Result<()> {
    for args in [
        vec![
            "req",
            "-new",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-sha256",
            "-subj",
            "/CN=Other Test Issuer",
            "-keyout",
            "other.key",
            "-out",
            "other.csr",
        ],
        vec![
            "x509",
            "-req",
            "-in",
            "other.csr",
            "-CA",
            "root.pem",
            "-CAkey",
            "root.key",
            "-set_serial",
            "3",
            "-days",
            "6",
            "-sha256",
            "-extfile",
            "issuer.ext",
            "-out",
            "other.pem",
        ],
        vec![
            "x509",
            "-in",
            "other.pem",
            "-outform",
            "DER",
            "-out",
            "other.der",
        ],
    ] {
        let status = Command::new("openssl")
            .current_dir(directory)
            .args(args)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?;
        anyhow::ensure!(status.success(), "test CA command failed");
    }
    for extension in ["key", "pem", "der"] {
        fs::copy(
            directory.join(format!("other.{extension}")),
            directory.join(format!("issuer.{extension}")),
        )?;
    }
    Ok(())
}
