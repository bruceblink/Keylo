use std::sync::Arc;

use anyhow::ensure;
use keylo::{
    config::Config, db::private_ca_renewal_signer_call::RenewalSignerCallClaim,
    private_ca_renewal_csr_source::RenewalCsrSourceClient,
    private_ca_renewal_issuer::RenewalIssuerClient,
    private_ca_renewal_runtime::run_private_ca_renewal_once_with_issuer, startup,
};
use serde_json::Value;
use tokio::net::TcpListener;

use super::*;

struct HttpServer(tokio::task::JoinHandle<()>);

impl Drop for HttpServer {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn start_http(database_url: &str) -> Result<(HttpServer, String, String, String)> {
    let username = format!("renewal-ops-{}", Uuid::new_v4().simple());
    let password = "RenewalOperationsTest#123";
    let config = Config {
        environment: "test".into(),
        database_url: database_url.into(),
        redis_url: None,
        oauth_state_backend: "postgres".into(),
        security_state_backend: "postgres".into(),
        enable_setup_wizard: false,
        enable_super_admin_bootstrap: true,
        super_admin_username: Some(username.clone()),
        super_admin_email: Some(format!("{username}@example.test")),
        super_admin_password: Some(password.into()),
        mfa_require_for_admins: false,
        ..Config::default()
    };
    let app = startup::init_app_router_with_db_and_admin(
        config,
        database_url,
        "renewal-ops-machine",
        "RenewalMachineTest#123",
    )
    .await?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let base = format!("http://{}", listener.local_addr()?);
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let client = reqwest::Client::builder().no_proxy().build()?;
    let token = client
        .post(format!("{base}/v1/auth/token"))
        .json(&json!({"client_id": username, "client_secret": password}))
        .send()
        .await?
        .error_for_status()?
        .json::<Value>()
        .await?["access_token"]
        .as_str()
        .context("human token")?
        .to_owned();
    Ok((HttpServer(server), base, token, username))
}

async fn seed_failed_task(pool: &sqlx::PgPool, fixture: &Fixture) -> Result<String> {
    let now = Utc::now().naive_utc();
    let source = db::list_certificates_due_for_renewal(pool, now, ChronoDuration::hours(2), 10)
        .await?
        .into_iter()
        .find(|c| c.id == fixture.source_id)
        .context("source")?;
    let task = enqueue_certificate_renewal_task(pool, &source, "test")
        .await?
        .task;
    sqlx::query("UPDATE scheduler_tasks SET status = 'failed', error_code = 'private_ca_renewal_issuer_outcome_unknown' WHERE id = $1")
        .bind(&task.id).execute(pool).await?;
    Ok(task.id)
}

async fn seed_expired_certificate(pool: &sqlx::PgPool, fixture: &Fixture) -> Result<String> {
    let identity = fixture.policy.identity();
    let enrollment = db::create_enrollment(
        pool,
        CreateEnrollmentParams {
            trust_domain_id: &identity.trust_domain_id,
            profile_id: &identity.profile_id,
            issuer_provider_id: Some(&identity.issuer_provider_id),
            subject: "CN=Expired",
            idempotency_key: "expired-enrollment",
        },
    )
    .await?;
    let order = db::create_certificate_order(
        pool,
        CreateCertificateOrderParams {
            enrollment_id: &enrollment.id,
            request_digest: &hex::encode(Sha256::digest(b"expired-order")),
            idempotency_key: "expired-order",
        },
    )
    .await?;
    let now = Utc::now().naive_utc();
    let certificate = db::record_issued_certificate(
        pool,
        RecordCertificateParams {
            order_id: &order.id,
            serial_number: "expired-serial",
            certificate_sha256: &hex::encode(Sha256::digest(b"expired-certificate")),
            subject: "CN=Expired",
            not_before: now - ChronoDuration::hours(2),
            not_after: now - ChronoDuration::hours(1),
        },
    )
    .await?;
    Ok(certificate.id)
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL 17 and OpenSSL"]
async fn renewal_alerts_and_recovery_require_human_permissions_and_a_claim() -> Result<()> {
    let (maintenance, database, pool) = support::fresh_database().await?;
    let result = async {
        let ca = renewal_issuer_process::TestRenewalCa::new()?;
        let fixture = seed_fixture(&pool, &generate_csr()?, ca.root_sha256()).await?;
        let task = seed_failed_task(&pool, &fixture).await?;
        let expired = seed_expired_certificate(&pool, &fixture).await?;
        let mut url = url::Url::parse(&maintenance)?;
        url.set_path(&format!("/{database}"));
        let (_server, base, token, _) = start_http(url.as_str()).await?;
        let client = reqwest::Client::builder().no_proxy().build()?;
        let alerts = format!("{base}/v1/admin/private-ca/renewals/alerts");
        let recover = format!("{base}/v1/admin/private-ca/renewals/{task}/recover");
        ensure!(client.get(&alerts).send().await?.status() == 401, "anonymous alert access");
        let machine = client.post(format!("{base}/v1/admin/token"))
            .json(&json!({"client_id":"renewal-ops-machine","client_secret":"RenewalMachineTest#123"}))
            .send().await?.error_for_status()?.json::<Value>().await?["access_token"]
            .as_str().context("machine token")?.to_owned();
        ensure!(client.get(&alerts).bearer_auth(&machine).send().await?.status() == 403, "machine alert access");
        let data: Value = client.get(&alerts).bearer_auth(&token)
            .query(&[("within_seconds", "7200"), ("limit", "1")])
            .send().await?.error_for_status()?.json().await?;
        ensure!(data["data"]["items"][0]["certificate_id"] == expired, "missing expired alert");
        ensure!(data["data"]["items"][0]["severity"] == "expired", "wrong expired severity");
        let cursor = &data["data"]["next_cursor"];
        let after = cursor["not_after"].as_str().context("cursor time")?;
        let after_id = cursor["id"].as_str().context("cursor ID")?;
        let second: Value = client.get(&alerts).bearer_auth(&token)
            .query(&[("within_seconds", "7200"), ("limit", "1"), ("after_not_after", after), ("after_id", after_id)])
            .send().await?.error_for_status()?.json().await?;
        ensure!(second["data"]["items"][0]["certificate_id"] == fixture.source_id, "missing expiring alert");
        ensure!(second["data"]["items"][0]["severity"] == "expiring", "wrong severity");
        ensure!(second["data"]["items"][0]["renewal_task_id"] == task, "missing task");
        ensure!(client.get(&alerts).bearer_auth(&token).query(&[("limit", "0")])
            .send().await?.status() == 400, "invalid limit");
        let body = json!({"request_id": Uuid::new_v4()});
        ensure!(client.post(format!("{base}/v1/admin/scheduler/tasks")).bearer_auth(&token)
            .json(&json!({"task_type": db::private_ca_renewal_operations::RECOVERY_TASK_TYPE,
                "input": {}, "idempotency_key": "bypass"})).send().await?.status() == 400,
            "generic scheduler must reject recovery");
        ensure!(client.post(&recover).bearer_auth(&machine).json(&body).send().await?.status() == 403,
            "machine recovery access");
        ensure!(client.post(&recover).bearer_auth(&token).json(&body).send().await?.status() == 409,
            "recovery without signer claim");
        Ok::<(), anyhow::Error>(())
    }.await;
    pool.close().await;
    let cleanup = support::drop_database(&maintenance, &database).await;
    result?;
    cleanup
}

#[tokio::test]
#[ignore = "requires isolated PostgreSQL 17, OpenSSL and Unix sockets"]
async fn recovery_queries_original_result_without_signing_again() -> Result<()> {
    let (maintenance, database, pool) = support::fresh_database().await?;
    let result = async {
        let directory = TestDirectory::new()?;
        let ca = renewal_issuer_process::TestRenewalCa::new()?;
        let csr = generate_csr()?;
        let fixture = seed_fixture(&pool, &csr, ca.root_sha256()).await?;
        let task = seed_failed_task(&pool, &fixture).await?;
        let now = Utc::now().naive_utc();
        ensure!(
            db::private_ca_renewal_signer_call::claim_renewal_signer_call(
                &pool,
                fixture.policy.identity(),
                now
            )
            .await?
                == RenewalSignerCallClaim::Start,
            "original claim"
        );
        let _source = start_source(&directory.0, &csr)?;
        let _issuer = ca.start(&fixture.policy, 0)?;
        let uid = unsafe { libc::geteuid() };
        let issuer = Arc::new(RenewalIssuerClient::new(
            ca.socket_path(),
            uid,
            Duration::from_secs(10),
        ));
        let source = Arc::new(RenewalCsrSourceClient::new(
            _source.1.clone(),
            uid,
            Duration::from_secs(10),
        ));
        let policies: Arc<Vec<RenewalRuntimePolicy>> =
            Arc::new(serde_json::from_value(fixture.policy_json.clone())?);
        let mut url = url::Url::parse(&maintenance)?;
        url.set_path(&format!("/{database}"));
        let (_server, base, token, _) = start_http(url.as_str()).await?;
        let http = reqwest::Client::builder().no_proxy().build()?;
        let endpoint = format!("{base}/v1/admin/private-ca/renewals/{task}/recover");
        let body = json!({"request_id": Uuid::new_v4()});
        let enqueue = || http.post(&endpoint).bearer_auth(&token).json(&body);
        let first: Value = enqueue().send().await?.error_for_status()?.json().await?;
        let second: Value = enqueue().send().await?.error_for_status()?.json().await?;
        let recovery_id = first["data"]["task"]["id"]
            .as_str()
            .context("recovery id")?
            .to_owned();
        ensure!(
            first["data"]["task"]["id"] == second["data"]["task"]["id"]
                && second["data"]["idempotent"] == true,
            "recovery idempotency"
        );
        ensure!(
            db::claim_next_scheduler_task(&pool, "generic-worker", 60)
                .await?
                .is_none(),
            "generic worker claimed recovery"
        );
        ensure!(
            db::claim_next_scheduler_task_of_type(
                &pool,
                "generic-worker",
                60,
                db::private_ca_renewal_operations::RECOVERY_TASK_TYPE
            )
            .await?
            .is_none(),
            "typed generic worker claimed recovery"
        );
        let wrong_scope = vec!["other".to_owned()];
        ensure!(
            db::claim_next_scheduler_renewal_task(
                &pool,
                "other-worker",
                60,
                &wrong_scope,
                &wrong_scope,
                &wrong_scope
            )
            .await?
            .is_none(),
            "unrelated renewal worker claimed recovery"
        );
        let worker = SchedulerWorker::new(pool.clone(), "recovery-test", 1, 60)?;
        run_private_ca_renewal_once_with_issuer(
            &worker,
            &pool,
            source.clone(),
            issuer.clone(),
            policies.clone(),
            now,
        )
        .await?;
        let count_path = ca
            .socket_path()
            .parent()
            .context("CA directory")?
            .join("sign-count");
        ensure!(!count_path.exists(), "unknown result must not sign");
        db::cancel_persisted_scheduler_task(&pool, &recovery_id, "test").await?;
        // Simulate the original CA having completed after the caller lost its response.
        issuer.issue(&fixture.policy, &csr).await?;
        let next: Value = http
            .post(&endpoint)
            .bearer_auth(&token)
            .json(&json!({"request_id": Uuid::new_v4()}))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        let next_id = next["data"]["task"]["id"]
            .as_str()
            .context("second recovery id")?;
        run_private_ca_renewal_once_with_issuer(
            &worker,
            &pool,
            source.clone(),
            issuer.clone(),
            policies.clone(),
            now,
        )
        .await?;
        let status: String = sqlx::query_scalar("SELECT status FROM scheduler_tasks WHERE id = $1")
            .bind(next_id)
            .fetch_one(&pool)
            .await?;
        ensure!(status == "succeeded", "recovery did not complete: {status}");
        let issued: i64 =
            sqlx::query_scalar("SELECT count(*) FROM issued_certificates WHERE order_id = $1")
                .bind(&fixture.order_id)
                .fetch_one(&pool)
                .await?;
        ensure!(
            issued == 1 && fs::read_to_string(&count_path)?.lines().count() == 1,
            "recovery must preserve single signing"
        );
        db::revoke_certificate(
            &pool,
            keylo::models::RevokeCertificateParams {
                certificate_id: &fixture.source_id,
                reason: "test revocation",
            },
        )
        .await?
        .context("revoke source")?;
        let revoked: Value = http
            .post(&endpoint)
            .bearer_auth(&token)
            .json(&json!({"request_id": Uuid::new_v4()}))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        let revoked_id = revoked["data"]["task"]["id"]
            .as_str()
            .context("revoked recovery")?;
        run_private_ca_renewal_once_with_issuer(&worker, &pool, source, issuer, policies, now)
            .await?;
        let (status, error): (String, Option<String>) =
            sqlx::query_as("SELECT status, error_code FROM scheduler_tasks WHERE id = $1")
                .bind(revoked_id)
                .fetch_one(&pool)
                .await?;
        ensure!(
            status == "failed"
                && error.as_deref() == Some("private_ca_renewal_issuance_submission_failed"),
            "revoked source must be queried but never committed"
        );
        ensure!(
            fs::read_to_string(count_path)?.lines().count() == 1,
            "revoked source must not sign again"
        );
        Ok::<(), anyhow::Error>(())
    }
    .await;
    pool.close().await;
    let cleanup = support::drop_database(&maintenance, &database).await;
    result?;
    cleanup
}
