#![cfg(unix)]

//! PostgreSQL 17 and separate-process acceptance for ACME signer metadata.

#[path = "support/private_acme_finalize.rs"]
mod finalize_support;
#[path = "support/private_acme_order_state.rs"]
mod order_support;
#[path = "support/test_database.rs"]
mod test_database;

use anyhow::{ensure, Result};
use chrono::{Duration as ChronoDuration, Utc};
use keylo::{
    db,
    models::{CreatePrivateAcmeProtocolOrderParams, PrivateAcmeAuthorizationOutcome},
    private_acme_finalize::verify_acme_finalize_csr,
    private_acme_signer::{AcmeFinalizeSignerPolicy, AcmeFinalizeSignerResponse},
    private_acme_signer_execution::{execute_acme_finalize_signing, PrivateAcmeSignerCallError},
    private_ca_signer_client::PrivateCaSignerClient,
};
use rcgen::{CertificateParams, DistinguishedName, DnType};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::PgPool;
use std::{
    fs, os::unix::fs::PermissionsExt, path::PathBuf, process::Stdio, str::FromStr, time::Duration,
};
use tokio::{
    process::{Child, Command},
    time::{sleep, timeout, Instant},
};
use uuid::Uuid;

const NORMAL_MODE: &str = "acme";
const CRASH_AFTER_READ_MODE: &str = "acme-crash-after-read";
const DELAY_RESPONSE_MODE: &str = "acme-delay-response";

struct ProcessInvocation<'a> {
    expected_config: &'a str,
    mode: &'a str,
    client_uid: u32,
    timeout: Duration,
}

#[tokio::test]
#[ignore = "requires fresh PostgreSQL 17; run scripts/private_acme_signer_boundary_acceptance.sh"]
async fn acme_signer_boundary_is_bound_to_durable_admission_and_peer() -> Result<()> {
    let prefix = "keylo_private_acme_signer_boundary";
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
    let role = format!("acme_sign_{}", Uuid::new_v4().simple());
    order_support::create_runtime_role(admin_pool, &role).await?;
    let result = async {
        db::grant_runtime_database_permissions(admin_pool, &role).await?;
        let options = PgConnectOptions::from_str(database_url)?.options([("role", role.as_str())]);
        let runtime_pool = PgPoolOptions::new()
            .max_connections(8)
            .connect_with(options)
            .await?;
        order_support::verify_runtime_role(&runtime_pool).await?;
        let result = run_signer_acceptance(admin_pool, &runtime_pool).await;
        runtime_pool.close().await;
        result
    }
    .await;
    let cleanup = order_support::drop_runtime_role(admin_pool, &role).await;
    result?;
    cleanup?;
    Ok(())
}

async fn run_signer_acceptance(admin_pool: &PgPool, runtime_pool: &PgPool) -> Result<()> {
    let suffix = Uuid::new_v4().simple().to_string();
    let organization_id = order_support::create_organization(admin_pool, &suffix).await?;
    let setup = order_support::create_domain_setup(
        admin_pool,
        runtime_pool,
        &suffix,
        Some(&organization_id),
        131,
    )
    .await?;
    order_support::verify_unscoped_rows_are_hidden(runtime_pool).await?;
    let dns_name = format!("signer-{suffix}.test");
    order_support::create_grant(
        runtime_pool,
        &setup,
        &setup.account_id,
        &dns_name,
        "approval-acme-signer-boundary",
        Utc::now().naive_utc() + ChronoDuration::minutes(20),
    )
    .await?;
    let order = db::create_private_acme_protocol_order(
        runtime_pool,
        CreatePrivateAcmeProtocolOrderParams {
            trust_domain_id: &setup.trust_domain_id,
            account_id: &setup.account_id,
            dns_names: std::slice::from_ref(&dns_name),
        },
    )
    .await?;
    let ready = db::record_private_acme_authorization_outcome(
        runtime_pool,
        &setup.trust_domain_id,
        &setup.account_id,
        &order.order.id,
        &dns_name,
        PrivateAcmeAuthorizationOutcome::Valid,
    )
    .await?;
    let csr_der = finalize_support::instant_acme_shape_csr(vec![dns_name.clone()])?;
    let csr = verify_acme_finalize_csr(&csr_der)?;
    let _admission = db::private_acme_finalize::record_private_acme_finalize_request(
        runtime_pool,
        &setup.trust_domain_id,
        &setup.account_id,
        &ready.order.id,
        &csr,
    )
    .await?;
    let policy = db::private_acme_finalize::prepare_private_acme_signer_policy(
        runtime_pool,
        &setup.trust_domain_id,
        &setup.account_id,
        &ready.order.id,
        &csr,
    )
    .await?;
    assert_acme_policy_shape(&policy, &dns_name);
    verify_process_replay(runtime_pool, &setup, &ready.order.id, &csr, &policy).await?;
    verify_process_rejection(runtime_pool, &setup, &ready.order.id, &csr, &policy).await?;
    verify_error_classification(runtime_pool, &setup, &ready.order.id, &csr).await?;
    verify_binding_rejection_before_connect(runtime_pool, &setup, &ready.order.id, &dns_name)
        .await?;
    verify_no_issuance_or_audit(admin_pool).await?;
    Ok(())
}

fn assert_acme_policy_shape(policy: &AcmeFinalizeSignerPolicy, dns_name: &str) {
    assert!(!policy.admission_id().is_empty());
    assert_eq!(policy.subject(), "");
    assert!(policy.dns_san_critical());
    assert_eq!(policy.dns_names(), &[dns_name.to_owned()]);
    assert_eq!(policy.effective_eku(), &["serverauth"]);
    assert_eq!(policy.effective_key_usage(), &["digitalsignature"]);
}

async fn verify_process_replay(
    pool: &PgPool,
    setup: &order_support::DomainSetup,
    order_id: &str,
    csr: &keylo::private_acme_finalize::VerifiedAcmeFinalizeCsr,
    policy: &AcmeFinalizeSignerPolicy,
) -> Result<()> {
    let uid = current_uid();
    let config = policy.to_config_json()?;
    let first = run_signer_process(pool, setup, order_id, csr, &config, NORMAL_MODE, uid).await?;
    let second = run_signer_process(pool, setup, order_id, csr, &config, NORMAL_MODE, uid).await?;
    ensure!(
        first == second,
        "same admission replay must return stable metadata"
    );
    ensure!(first.admission_id() == policy.admission_id());
    ensure!(first.sign_result().is_some());
    Ok(())
}

async fn verify_process_rejection(
    pool: &PgPool,
    setup: &order_support::DomainSetup,
    order_id: &str,
    csr: &keylo::private_acme_finalize::VerifiedAcmeFinalizeCsr,
    policy: &AcmeFinalizeSignerPolicy,
) -> Result<()> {
    let wrong_config = mismatched_profile_config(policy)?;
    let response = run_signer_process(
        pool,
        setup,
        order_id,
        csr,
        &wrong_config,
        NORMAL_MODE,
        current_uid(),
    )
    .await?;
    ensure!(response.sign_result().is_none());
    ensure!(response
        .rejection_code()
        .is_some_and(|code| code == "private_acme_signer_admission_binding_mismatch"));
    Ok(())
}

fn mismatched_profile_config(policy: &AcmeFinalizeSignerPolicy) -> Result<String> {
    let mut value: serde_json::Value = serde_json::from_str(&policy.to_config_json()?)?;
    let expected = value
        .get_mut("expected")
        .ok_or_else(|| anyhow::anyhow!("signer config must contain expected request"))?;
    let profile_version = expected
        .get("profile_version")
        .and_then(serde_json::Value::as_i64)
        .ok_or_else(|| anyhow::anyhow!("test request must include profile version"))?;
    expected["profile_version"] = serde_json::json!(profile_version + 1);
    Ok(serde_json::to_string(&value)?)
}

async fn verify_error_classification(
    pool: &PgPool,
    setup: &order_support::DomainSetup,
    order_id: &str,
    csr: &keylo::private_acme_finalize::VerifiedAcmeFinalizeCsr,
) -> Result<()> {
    let missing_socket = short_socket_path();
    let missing_client = PrivateCaSignerClient::new_with_peer_uid(
        &missing_socket,
        Duration::from_millis(100),
        current_uid(),
    );
    let not_sent = execute_acme_finalize_signing(
        pool,
        &setup.trust_domain_id,
        &setup.account_id,
        order_id,
        csr,
        &missing_client,
    )
    .await
    .expect_err("missing socket must fail before request transmission");
    ensure!(matches!(
        not_sent,
        PrivateAcmeSignerCallError::NotSent { .. }
    ));
    ensure!(not_sent.safe_to_retry());

    let config = db::private_acme_finalize::prepare_private_acme_signer_policy(
        pool,
        &setup.trust_domain_id,
        &setup.account_id,
        order_id,
        csr,
    )
    .await?
    .to_config_json()?;
    let unknown = run_signer_process_result(
        pool,
        setup,
        order_id,
        csr,
        ProcessInvocation {
            expected_config: &config,
            mode: CRASH_AFTER_READ_MODE,
            client_uid: current_uid(),
            timeout: Duration::from_millis(500),
        },
    )
    .await?
    .expect_err("closed signer response must remain outcome-unknown");
    ensure!(matches!(
        unknown,
        PrivateAcmeSignerCallError::OutcomeUnknown { .. }
    ));
    ensure!(!unknown.safe_to_retry());

    let timeout_error = run_signer_process_result(
        pool,
        setup,
        order_id,
        csr,
        ProcessInvocation {
            expected_config: &config,
            mode: DELAY_RESPONSE_MODE,
            client_uid: current_uid(),
            timeout: Duration::from_millis(100),
        },
    )
    .await?
    .expect_err("signer timeout must remain outcome-unknown");
    ensure!(matches!(
        timeout_error,
        PrivateAcmeSignerCallError::OutcomeUnknown { .. }
    ));
    ensure!(!timeout_error.safe_to_retry());
    Ok(())
}

async fn verify_binding_rejection_before_connect(
    pool: &PgPool,
    setup: &order_support::DomainSetup,
    order_id: &str,
    dns_name: &str,
) -> Result<()> {
    let key = finalize_support::p384_key()?;
    let mut params = CertificateParams::new(vec![dns_name.to_owned()])?;
    params.distinguished_name = DistinguishedName::new();
    params.distinguished_name.push(DnType::CommonName, dns_name);
    let der = finalize_support::csr_from_params_with_key(params, &key)?;
    let alternate_csr = verify_acme_finalize_csr(&der)?;
    let client = PrivateCaSignerClient::new_with_peer_uid(
        short_socket_path(),
        Duration::from_millis(100),
        current_uid(),
    );
    let error = execute_acme_finalize_signing(
        pool,
        &setup.trust_domain_id,
        &setup.account_id,
        order_id,
        &alternate_csr,
        &client,
    )
    .await
    .expect_err("different CSR must fail before a signer connection");
    let PrivateAcmeSignerCallError::Admission(inner) = &error else {
        anyhow::bail!("different CSR must fail during durable admission validation");
    };
    ensure!(
        inner
            .to_string()
            .contains("private_acme_finalize_request_conflict"),
        "unexpected durable admission rejection: {inner:#}"
    );
    ensure!(!error.safe_to_retry());
    Ok(())
}

async fn run_signer_process(
    pool: &PgPool,
    setup: &order_support::DomainSetup,
    order_id: &str,
    csr: &keylo::private_acme_finalize::VerifiedAcmeFinalizeCsr,
    expected_config: &str,
    mode: &str,
    uid: u32,
) -> Result<AcmeFinalizeSignerResponse> {
    Ok(run_signer_process_result(
        pool,
        setup,
        order_id,
        csr,
        ProcessInvocation {
            expected_config,
            mode,
            client_uid: uid,
            timeout: Duration::from_secs(1),
        },
    )
    .await??)
}

async fn run_signer_process_result(
    pool: &PgPool,
    setup: &order_support::DomainSetup,
    order_id: &str,
    csr: &keylo::private_acme_finalize::VerifiedAcmeFinalizeCsr,
    invocation: ProcessInvocation<'_>,
) -> Result<Result<AcmeFinalizeSignerResponse, PrivateAcmeSignerCallError>> {
    let directory = short_socket_path();
    fs::create_dir(&directory)?;
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))?;
    let socket = directory.join("s.sock");
    let mut process = Command::new(env!("CARGO_BIN_EXE_private_ca_signer_process"))
        .arg(&socket)
        .arg(invocation.mode)
        .arg(invocation.expected_config)
        .arg(invocation.client_uid.to_string())
        .kill_on_drop(true)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    wait_for_socket(&mut process, &socket).await?;
    let client =
        PrivateCaSignerClient::new_with_peer_uid(socket, invocation.timeout, current_uid());
    let response = execute_acme_finalize_signing(
        pool,
        &setup.trust_domain_id,
        &setup.account_id,
        order_id,
        csr,
        &client,
    )
    .await;
    if invocation.mode == DELAY_RESPONSE_MODE {
        let _ = process.start_kill();
    }
    let _ = timeout(Duration::from_secs(2), process.wait()).await;
    let _ = fs::remove_file(directory.join("s.sock"));
    let _ = fs::remove_dir(&directory);
    Ok(response)
}

fn short_socket_path() -> PathBuf {
    PathBuf::from("/tmp").join(format!(
        "klo-acme-{}",
        &Uuid::new_v4().simple().to_string()[..12]
    ))
}

fn current_uid() -> u32 {
    unsafe { libc::geteuid() }
}

async fn wait_for_socket(process: &mut Child, path: &std::path::Path) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if path.exists() {
            return Ok(());
        }
        if let Some(status) = process.try_wait()? {
            anyhow::bail!("signer process exited before binding socket: {status}");
        }
        if Instant::now() >= deadline {
            anyhow::bail!("signer process socket did not appear before deadline");
        }
        sleep(Duration::from_millis(10)).await;
    }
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
