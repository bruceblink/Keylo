#![cfg(unix)]

//! PostgreSQL 17 and separate-process acceptance for persistent ACME signer calls.

#[path = "support/private_acme_finalize.rs"]
mod finalize_support;
#[path = "support/private_acme_order_state.rs"]
mod order_support;
#[path = "support/private_acme_signer_process.rs"]
mod signer_process;
#[path = "support/test_database.rs"]
mod test_database;

use anyhow::{ensure, Result};
use chrono::{Duration as ChronoDuration, Utc};
use keylo::{
    db,
    models::{CreatePrivateAcmeProtocolOrderParams, PrivateAcmeAuthorizationOutcome},
    private_acme_finalize::{verify_acme_finalize_csr, VerifiedAcmeFinalizeCsr},
    private_acme_signer::AcmeFinalizeSignerResponse,
    private_acme_signer_execution::{execute_acme_finalize_signing, PrivateAcmeSignerCallError},
    private_ca_signer_client::PrivateCaSignerClient,
};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;
use std::{str::FromStr, time::Duration};
use tokio::time::{sleep, Instant};
use uuid::Uuid;

const NORMAL_MODE: &str = "acme";
const CRASH_AFTER_READ_MODE: &str = "acme-crash-after-read";
const DELAY_RESPONSE_MODE: &str = "acme-delay-response";
const CALL_STATE_MIGRATION: &str =
    include_str!("../migrations/20261226010000_add_private_acme_signer_call_state.sql");

#[derive(Clone)]
struct ReadyAdmission {
    order_id: String,
    admission_id: String,
    dns_name: String,
    csr: VerifiedAcmeFinalizeCsr,
}

#[tokio::test]
#[ignore = "requires fresh PostgreSQL 17; run scripts/private_acme_signer_call_state_acceptance.sh"]
async fn acme_signer_call_state_prevents_unsafe_replay() -> Result<()> {
    let prefix = "keylo_private_acme_signer_call_state";
    let (maintenance_url, database_name, database_url, admin_pool) =
        test_database::fresh_database(prefix).await?;
    let result = run_with_runtime_role(&admin_pool, &database_url).await;
    admin_pool.close().await;
    let cleanup = test_database::drop_database(&maintenance_url, prefix, &database_name).await;
    result?;
    cleanup?;
    Ok(())
}

async fn run_with_runtime_role(admin_pool: &PgPool, database_url: &str) -> Result<()> {
    db::run_migrations(admin_pool).await?;
    let role = format!("acme_call_{}", Uuid::new_v4().simple());
    order_support::create_runtime_role(admin_pool, &role).await?;
    let result = async {
        db::grant_runtime_database_permissions(admin_pool, &role).await?;
        let options = PgConnectOptions::from_str(database_url)?.options([("role", role.as_str())]);
        let runtime_pool = PgPoolOptions::new()
            .max_connections(8)
            .connect_with(options)
            .await?;
        order_support::verify_runtime_role(&runtime_pool).await?;
        let result = run_call_state_acceptance(admin_pool, &runtime_pool).await;
        runtime_pool.close().await;
        result
    }
    .await;
    let cleanup = order_support::drop_runtime_role(admin_pool, &role).await;
    result?;
    cleanup?;
    Ok(())
}

async fn run_call_state_acceptance(admin_pool: &PgPool, runtime_pool: &PgPool) -> Result<()> {
    let suffix = Uuid::new_v4().simple().to_string();
    let organization_id = order_support::create_organization(admin_pool, &suffix).await?;
    let setup = order_support::create_domain_setup(
        admin_pool,
        runtime_pool,
        &suffix,
        Some(&organization_id),
        141,
    )
    .await?;
    order_support::verify_unscoped_rows_are_hidden(runtime_pool).await?;

    let retry_case = create_ready_admission(runtime_pool, &setup, &suffix, "retry").await?;
    verify_not_sent_retry_and_completed_replay(admin_pool, runtime_pool, &setup, &retry_case)
        .await?;

    let unknown_case = create_ready_admission(runtime_pool, &setup, &suffix, "unknown").await?;
    verify_sent_failure_is_not_retried(admin_pool, runtime_pool, &setup, &unknown_case).await?;

    let concurrent_case =
        create_ready_admission(runtime_pool, &setup, &suffix, "concurrent").await?;
    verify_only_one_concurrent_claim(admin_pool, runtime_pool, &setup, &concurrent_case).await?;

    let rejected_case = create_ready_admission(runtime_pool, &setup, &suffix, "rejected").await?;
    verify_rejection_is_replayed(admin_pool, runtime_pool, &setup, &rejected_case).await?;

    let commit_case =
        create_ready_admission(runtime_pool, &setup, &suffix, "commit-failure").await?;
    verify_completion_commit_failure_stays_unknown(admin_pool, runtime_pool, &setup, &commit_case)
        .await?;

    verify_invalid_binding_does_not_claim(admin_pool, runtime_pool, &setup, &suffix).await?;
    verify_call_state_rls(runtime_pool).await?;
    verify_migration_replay_preserves_state(admin_pool, &retry_case, runtime_pool, &setup).await?;
    verify_no_issuance_or_audit(admin_pool).await?;
    Ok(())
}

async fn create_ready_admission(
    pool: &PgPool,
    setup: &order_support::DomainSetup,
    suffix: &str,
    label: &str,
) -> Result<ReadyAdmission> {
    let dns_name = format!("{label}-{suffix}.test");
    order_support::create_grant(
        pool,
        setup,
        &setup.account_id,
        &dns_name,
        &format!("approval-acme-call-state-{label}"),
        Utc::now().naive_utc() + ChronoDuration::minutes(20),
    )
    .await?;
    let order = db::create_private_acme_protocol_order(
        pool,
        CreatePrivateAcmeProtocolOrderParams {
            trust_domain_id: &setup.trust_domain_id,
            account_id: &setup.account_id,
            dns_names: std::slice::from_ref(&dns_name),
        },
    )
    .await?;
    let ready = db::record_private_acme_authorization_outcome(
        pool,
        &setup.trust_domain_id,
        &setup.account_id,
        &order.order.id,
        &dns_name,
        PrivateAcmeAuthorizationOutcome::Valid,
    )
    .await?;
    let csr_der = finalize_support::instant_acme_shape_csr(vec![dns_name.clone()])?;
    let csr = verify_acme_finalize_csr(&csr_der)?;
    let admission = db::private_acme_finalize::record_private_acme_finalize_request(
        pool,
        &setup.trust_domain_id,
        &setup.account_id,
        &ready.order.id,
        &csr,
    )
    .await?;
    Ok(ReadyAdmission {
        order_id: ready.order.id,
        admission_id: admission.id,
        dns_name,
        csr,
    })
}

async fn verify_not_sent_retry_and_completed_replay(
    admin_pool: &PgPool,
    pool: &PgPool,
    setup: &order_support::DomainSetup,
    case: &ReadyAdmission,
) -> Result<()> {
    let missing_client = signer_process::missing_socket_client();
    let first = execute_case(pool, setup, case, &missing_client)
        .await
        .expect_err("missing socket must be recorded as a proven no-send result");
    ensure!(matches!(&first, PrivateAcmeSignerCallError::NotSent { .. }));
    ensure!(first.safe_to_retry());
    ensure_call_state(admin_pool, &case.admission_id, "not_sent", 1).await?;

    let response =
        call_with_signer_process(pool, setup, case, NORMAL_MODE, Duration::from_secs(1)).await??;
    ensure!(response.admission_id() == case.admission_id);
    ensure!(response
        .sign_result()
        .is_some_and(|result| result.serial_number().len() == 40));
    ensure_call_state(admin_pool, &case.admission_id, "completed", 2).await?;

    let replay = execute_case(pool, setup, case, &missing_client).await?;
    ensure!(
        replay == response,
        "completed result must come from PostgreSQL"
    );
    ensure_call_state(admin_pool, &case.admission_id, "completed", 2).await?;
    Ok(())
}

async fn verify_sent_failure_is_not_retried(
    admin_pool: &PgPool,
    pool: &PgPool,
    setup: &order_support::DomainSetup,
    case: &ReadyAdmission,
) -> Result<()> {
    let response = call_with_signer_process(
        pool,
        setup,
        case,
        CRASH_AFTER_READ_MODE,
        Duration::from_millis(500),
    )
    .await?;
    let error = response.expect_err("signer exit after request read must be unknown");
    ensure!(error.code() == "private_acme_signer_outcome_unknown");
    ensure!(!error.safe_to_retry());
    ensure_call_state(admin_pool, &case.admission_id, "outcome_unknown", 1).await?;

    let later = execute_case(pool, setup, case, &signer_process::missing_socket_client()).await;
    let later = later.expect_err("persisted unknown result must not contact another socket");
    ensure!(later.code() == "private_acme_signer_outcome_unknown");
    ensure!(!later.safe_to_retry());
    ensure_call_state(admin_pool, &case.admission_id, "outcome_unknown", 1).await?;
    Ok(())
}

async fn verify_only_one_concurrent_claim(
    admin_pool: &PgPool,
    pool: &PgPool,
    setup: &order_support::DomainSetup,
    case: &ReadyAdmission,
) -> Result<()> {
    let config = signer_config(pool, setup, case).await?;
    let mut signer_process = signer_process::start_signer_process(
        &config,
        DELAY_RESPONSE_MODE,
        signer_process::current_uid(),
    )
    .await?;
    let server_client = PrivateCaSignerClient::new_with_peer_uid(
        &signer_process.socket_path,
        Duration::from_millis(500),
        signer_process::current_uid(),
    );
    let first_pool = pool.clone();
    let first_setup = setup.clone();
    let first_case = case.clone();
    let first_client = server_client.clone();
    let first_task = tokio::spawn(async move {
        execute_case(&first_pool, &first_setup, &first_case, &first_client).await
    });
    wait_for_state(admin_pool, &case.admission_id, "in_flight").await?;

    let second = execute_case(pool, setup, case, &signer_process::missing_socket_client()).await;
    let second = second.expect_err("an in-flight admission must not get a second attempt");
    ensure!(!second.safe_to_retry());
    ensure_call_state(admin_pool, &case.admission_id, "in_flight", 1).await?;

    let first = first_task.await?;
    let first = first.expect_err("delayed signer response must remain unknown");
    ensure!(first.code() == "private_acme_signer_outcome_unknown");
    ensure_call_state(admin_pool, &case.admission_id, "outcome_unknown", 1).await?;
    signer_process.stop(true, false).await?;
    Ok(())
}

async fn verify_rejection_is_replayed(
    admin_pool: &PgPool,
    pool: &PgPool,
    setup: &order_support::DomainSetup,
    case: &ReadyAdmission,
) -> Result<()> {
    let policy = db::private_acme_finalize::prepare_private_acme_signer_policy(
        pool,
        &setup.trust_domain_id,
        &setup.account_id,
        &case.order_id,
        &case.csr,
    )
    .await?;
    let mut config: serde_json::Value = serde_json::from_str(&policy.to_config_json()?)?;
    let expected = config
        .get_mut("expected")
        .ok_or_else(|| anyhow::anyhow!("signer policy config is missing expected request"))?;
    let version = expected
        .get("profile_version")
        .and_then(serde_json::Value::as_i64)
        .ok_or_else(|| anyhow::anyhow!("signer policy version is missing"))?;
    expected["profile_version"] = serde_json::json!(version + 1);
    let wrong_config = serde_json::to_string(&config)?;
    let response = call_with_custom_config(
        pool,
        setup,
        case,
        &wrong_config,
        NORMAL_MODE,
        Duration::from_secs(1),
    )
    .await?;
    let response = response?;
    ensure!(response.rejection_code().is_some());
    ensure_call_state(admin_pool, &case.admission_id, "rejected", 1).await?;

    let replay = execute_case(pool, setup, case, &signer_process::missing_socket_client()).await?;
    ensure!(replay == response, "rejection must replay from PostgreSQL");
    ensure_call_state(admin_pool, &case.admission_id, "rejected", 1).await?;
    Ok(())
}

async fn verify_completion_commit_failure_stays_unknown(
    admin_pool: &PgPool,
    pool: &PgPool,
    setup: &order_support::DomainSetup,
    case: &ReadyAdmission,
) -> Result<()> {
    install_completion_failure_trigger(admin_pool).await?;
    let result =
        call_with_signer_process(pool, setup, case, NORMAL_MODE, Duration::from_secs(1)).await;
    let trigger_cleanup = remove_completion_failure_trigger(admin_pool).await;
    let response = result?;
    trigger_cleanup?;
    let error = response.expect_err("deferred completion write failure must be unknown");
    ensure!(error.code() == "private_acme_signer_outcome_unknown");
    ensure!(!error.safe_to_retry());
    ensure_call_state(admin_pool, &case.admission_id, "in_flight", 1).await?;

    let replay = execute_case(pool, setup, case, &signer_process::missing_socket_client()).await;
    let replay = replay.expect_err("uncommitted completion must not be resent");
    ensure!(replay.code() == "private_acme_signer_outcome_unknown");
    ensure!(!replay.safe_to_retry());
    ensure_call_state(admin_pool, &case.admission_id, "in_flight", 1).await?;
    Ok(())
}

async fn verify_invalid_binding_does_not_claim(
    admin_pool: &PgPool,
    pool: &PgPool,
    setup: &order_support::DomainSetup,
    suffix: &str,
) -> Result<()> {
    let case = create_ready_admission(pool, setup, suffix, "wrong-csr").await?;
    let other_account = order_support::create_account(pool, &setup.trust_domain_id, 199).await?;
    let wrong_scope = execute_acme_finalize_signing(
        pool,
        &setup.trust_domain_id,
        &other_account,
        &case.order_id,
        &case.csr,
        &signer_process::missing_socket_client(),
    )
    .await
    .expect_err("wrong account scope must fail before taking a call slot");
    let PrivateAcmeSignerCallError::Admission(scope_error) = &wrong_scope else {
        anyhow::bail!("wrong account scope reached the signer client");
    };
    ensure!(scope_error
        .to_string()
        .contains("private_acme_order_not_found"));
    let rows: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM private_acme_signer_calls WHERE admission_id = $1",
    )
    .bind(&case.admission_id)
    .fetch_one(admin_pool)
    .await?;
    ensure!(rows == 0, "wrong account must not claim a signer call");

    let other_key = finalize_support::p384_key()?;
    let mut params = rcgen::CertificateParams::new(vec![case.dns_name.clone()])?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, &case.dns_name);
    let der = finalize_support::csr_from_params_with_key(params, &other_key)?;
    let wrong_csr = verify_acme_finalize_csr(&der)?;
    let client = signer_process::missing_socket_client();
    let error = execute_acme_finalize_signing(
        pool,
        &setup.trust_domain_id,
        &setup.account_id,
        &case.order_id,
        &wrong_csr,
        &client,
    )
    .await
    .expect_err("different CSR must fail before taking a call state row");
    let PrivateAcmeSignerCallError::Admission(inner) = error else {
        anyhow::bail!("wrong CSR did not fail at admission validation");
    };
    ensure!(inner
        .to_string()
        .contains("private_acme_finalize_request_conflict"));
    let rows: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM private_acme_signer_calls WHERE admission_id = $1",
    )
    .bind(&case.admission_id)
    .fetch_one(admin_pool)
    .await?;
    ensure!(rows == 0, "invalid CSR must not claim a signer call");
    Ok(())
}

async fn verify_call_state_rls(pool: &PgPool) -> Result<()> {
    let visible: i64 = sqlx::query_scalar("SELECT count(*) FROM private_acme_signer_calls")
        .fetch_one(pool)
        .await?;
    ensure!(
        visible == 0,
        "unscoped runtime role must not see signer call rows"
    );
    Ok(())
}

async fn verify_migration_replay_preserves_state(
    admin_pool: &PgPool,
    case: &ReadyAdmission,
    runtime_pool: &PgPool,
    setup: &order_support::DomainSetup,
) -> Result<()> {
    let before = read_call_state(admin_pool, &case.admission_id).await?;
    sqlx::raw_sql(CALL_STATE_MIGRATION)
        .execute(admin_pool)
        .await?;
    let after = read_call_state(admin_pool, &case.admission_id).await?;
    ensure!(
        before == after,
        "reapplying migration must preserve call state"
    );
    let visible: i64 = sqlx::query_scalar("SELECT count(*) FROM private_acme_signer_calls")
        .fetch_one(runtime_pool)
        .await?;
    ensure!(visible == 0);
    let setup_domain: String =
        sqlx::query_scalar("SELECT trust_domain_id FROM private_acme_orders WHERE id = $1")
            .bind(&case.order_id)
            .fetch_one(admin_pool)
            .await?;
    ensure!(setup_domain == setup.trust_domain_id);
    Ok(())
}

async fn verify_no_issuance_or_audit(pool: &PgPool) -> Result<()> {
    let issued: i64 = sqlx::query_scalar("SELECT count(*) FROM issued_certificates")
        .fetch_one(pool)
        .await?;
    let audit: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_logs")
        .fetch_one(pool)
        .await?;
    ensure!(issued == 0 && audit == 0);
    Ok(())
}

async fn call_with_signer_process(
    pool: &PgPool,
    setup: &order_support::DomainSetup,
    case: &ReadyAdmission,
    mode: &str,
    client_timeout: Duration,
) -> Result<Result<AcmeFinalizeSignerResponse, PrivateAcmeSignerCallError>> {
    let config = signer_config(pool, setup, case).await?;
    call_with_custom_config(pool, setup, case, &config, mode, client_timeout).await
}

async fn call_with_custom_config(
    pool: &PgPool,
    setup: &order_support::DomainSetup,
    case: &ReadyAdmission,
    config: &str,
    mode: &str,
    client_timeout: Duration,
) -> Result<Result<AcmeFinalizeSignerResponse, PrivateAcmeSignerCallError>> {
    let mut process =
        signer_process::start_signer_process(config, mode, signer_process::current_uid()).await?;
    let client = PrivateCaSignerClient::new_with_peer_uid(
        &process.socket_path,
        client_timeout,
        signer_process::current_uid(),
    );
    let result = execute_case(pool, setup, case, &client).await;
    process
        .stop(mode == DELAY_RESPONSE_MODE, mode != CRASH_AFTER_READ_MODE)
        .await?;
    Ok(result)
}

async fn execute_case(
    pool: &PgPool,
    setup: &order_support::DomainSetup,
    case: &ReadyAdmission,
    client: &PrivateCaSignerClient,
) -> Result<AcmeFinalizeSignerResponse, PrivateAcmeSignerCallError> {
    execute_acme_finalize_signing(
        pool,
        &setup.trust_domain_id,
        &setup.account_id,
        &case.order_id,
        &case.csr,
        client,
    )
    .await
}

async fn signer_config(
    pool: &PgPool,
    setup: &order_support::DomainSetup,
    case: &ReadyAdmission,
) -> Result<String> {
    Ok(
        db::private_acme_finalize::prepare_private_acme_signer_policy(
            pool,
            &setup.trust_domain_id,
            &setup.account_id,
            &case.order_id,
            &case.csr,
        )
        .await?
        .to_config_json()?,
    )
}

async fn wait_for_state(pool: &PgPool, admission_id: &str, expected: &str) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if read_call_state(pool, admission_id)
            .await
            .is_ok_and(|(state, _)| state == expected)
        {
            return Ok(());
        }
        if Instant::now() >= deadline {
            anyhow::bail!("signer call did not enter {expected} before deadline");
        }
        sleep(Duration::from_millis(10)).await;
    }
}

async fn ensure_call_state(
    pool: &PgPool,
    admission_id: &str,
    expected: &str,
    attempt: i64,
) -> Result<()> {
    let actual = read_call_state(pool, admission_id).await?;
    ensure!(
        actual == (expected.to_owned(), attempt),
        "unexpected signer call state: {actual:?}"
    );
    Ok(())
}

async fn read_call_state(pool: &PgPool, admission_id: &str) -> Result<(String, i64)> {
    Ok(sqlx::query_as(
        "SELECT status, attempt FROM private_acme_signer_calls WHERE admission_id = $1",
    )
    .bind(admission_id)
    .fetch_one(pool)
    .await?)
}

async fn install_completion_failure_trigger(pool: &PgPool) -> Result<()> {
    sqlx::raw_sql(
        "CREATE OR REPLACE FUNCTION private_acme_test_fail_call_completion()
         RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN
             IF NEW.status = 'completed' THEN
                 RAISE EXCEPTION 'test completion commit failure';
             END IF;
             RETURN NEW;
         END;
         $$;
         DROP TRIGGER IF EXISTS private_acme_test_fail_call_completion
             ON private_acme_signer_calls;
         CREATE CONSTRAINT TRIGGER private_acme_test_fail_call_completion
             AFTER INSERT OR UPDATE ON private_acme_signer_calls
             DEFERRABLE INITIALLY DEFERRED
             FOR EACH ROW
             EXECUTE FUNCTION private_acme_test_fail_call_completion();",
    )
    .execute(pool)
    .await?;
    Ok(())
}

async fn remove_completion_failure_trigger(pool: &PgPool) -> Result<()> {
    sqlx::raw_sql(
        "DROP TRIGGER IF EXISTS private_acme_test_fail_call_completion
             ON private_acme_signer_calls;
         DROP FUNCTION IF EXISTS private_acme_test_fail_call_completion();",
    )
    .execute(pool)
    .await?;
    Ok(())
}
