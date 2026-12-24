use super::{
    finalize_support, order_support,
    recovery_database::{
        install_recovery_commit_failure, install_unknown_commit_failure,
        remove_recovery_commit_failure,
    },
    result_store::TestResultStore,
    signer_process,
};
use anyhow::{ensure, Result};
use chrono::{Duration as ChronoDuration, Utc};
use keylo::{
    db,
    models::{CreatePrivateAcmeProtocolOrderParams, PrivateAcmeAuthorizationOutcome},
    private_acme_finalize::{verify_acme_finalize_csr, VerifiedAcmeFinalizeCsr},
    private_acme_signer::AcmeFinalizeSignerPolicy,
    private_acme_signer_execution::{
        execute_acme_finalize_signing, recover_acme_finalize_signer_result,
        AcmeFinalizeSignerRecoveryResult, PrivateAcmeSignerCallError,
        PrivateAcmeSignerRecoveryError,
    },
    private_ca_signer::SignerBoundaryError,
    private_ca_signer_client::{PrivateCaSignerClient, PrivateCaSignerClientError},
};
use sqlx::PgPool;
use std::time::Duration;

const RECOVERY_MIGRATION: &str =
    include_str!("../../migrations/20261226020000_allow_private_acme_signer_result_recovery.sql");
const PERSIST_COMPLETED: &str = "acme-persist-completed-then-close";
const PERSIST_REJECTED: &str = "acme-persist-rejected-then-close";
const QUERY: &str = "acme-result-query";
const QUERY_DELAY: &str = "acme-result-query-delay";
const QUERY_WRONG_BINDING: &str = "acme-result-query-wrong-binding";
const CRASH_AFTER_READ: &str = "acme-crash-after-read";

#[derive(Clone)]
struct ReadyCase {
    order_id: String,
    admission_id: String,
    dns_name: String,
    csr: VerifiedAcmeFinalizeCsr,
}

struct QueryProcess<'a> {
    mode: &'a str,
    expected_uid: u32,
    timeout: Duration,
    kill: bool,
    expect_success: bool,
}

pub(crate) async fn run_recovery_acceptance(admin: &PgPool, pool: &PgPool) -> Result<()> {
    let suffix = uuid::Uuid::new_v4().simple().to_string();
    let organization = order_support::create_organization(admin, &suffix).await?;
    let setup =
        order_support::create_domain_setup(admin, pool, &suffix, Some(&organization), 151).await?;
    order_support::verify_unscoped_rows_are_hidden(pool).await?;

    let completed = create_case(pool, &setup, &suffix, "completed").await?;
    verify_completed_recovery(admin, pool, &setup, &completed).await?;
    let in_flight = create_case(pool, &setup, &suffix, "in-flight").await?;
    verify_in_flight_recovery(admin, pool, &setup, &in_flight).await?;
    let rejected = create_case(pool, &setup, &suffix, "rejected").await?;
    verify_rejected_recovery(admin, pool, &setup, &rejected).await?;
    let absent = create_case(pool, &setup, &suffix, "absent").await?;
    verify_missing_and_pending(admin, pool, &setup, &absent).await?;
    let invalid = create_case(pool, &setup, &suffix, "invalid-binding").await?;
    verify_binding_and_scope_rejection(admin, pool, &setup, &invalid).await?;
    let concurrent = create_case(pool, &setup, &suffix, "concurrent").await?;
    verify_concurrent_reads(admin, pool, &setup, &concurrent).await?;

    sqlx::raw_sql(RECOVERY_MIGRATION).execute(admin).await?;
    ensure_state(admin, &completed, "completed").await?;
    let visible: i64 = sqlx::query_scalar("SELECT count(*) FROM private_acme_signer_calls")
        .fetch_one(pool)
        .await?;
    ensure!(
        visible == 0,
        "unscoped runtime role must not see signer calls"
    );
    let issued: i64 = sqlx::query_scalar("SELECT count(*) FROM issued_certificates")
        .fetch_one(admin)
        .await?;
    let audit: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_logs")
        .fetch_one(admin)
        .await?;
    ensure!(issued == 0 && audit == 0);
    Ok(())
}

async fn create_case(
    pool: &PgPool,
    setup: &order_support::DomainSetup,
    suffix: &str,
    label: &str,
) -> Result<ReadyCase> {
    let name = format!("{label}-{suffix}.test");
    order_support::create_grant(
        pool,
        setup,
        &setup.account_id,
        &name,
        &format!("approval-result-recovery-{label}"),
        Utc::now().naive_utc() + ChronoDuration::minutes(20),
    )
    .await?;
    let order = db::create_private_acme_protocol_order(
        pool,
        CreatePrivateAcmeProtocolOrderParams {
            trust_domain_id: &setup.trust_domain_id,
            account_id: &setup.account_id,
            dns_names: std::slice::from_ref(&name),
        },
    )
    .await?;
    let ready = db::record_private_acme_authorization_outcome(
        pool,
        &setup.trust_domain_id,
        &setup.account_id,
        &order.order.id,
        &name,
        PrivateAcmeAuthorizationOutcome::Valid,
    )
    .await?;
    let csr = verify_acme_finalize_csr(&finalize_support::instant_acme_shape_csr(vec![
        name.clone()
    ])?)?;
    let admission = db::private_acme_finalize::record_private_acme_finalize_request(
        pool,
        &setup.trust_domain_id,
        &setup.account_id,
        &ready.order.id,
        &csr,
    )
    .await?;
    Ok(ReadyCase {
        order_id: ready.order.id,
        admission_id: admission.id,
        dns_name: name,
        csr,
    })
}

async fn verify_completed_recovery(
    admin: &PgPool,
    pool: &PgPool,
    setup: &order_support::DomainSetup,
    case: &ReadyCase,
) -> Result<()> {
    let store = TestResultStore::new()?;
    let policy = sign_and_lose_response(pool, setup, case, &store, PERSIST_COMPLETED).await?;
    let stored = store.read()?;
    ensure!(stored.status == "completed" && stored.sign_count == 1);

    let wrong_response = query_with_process(
        pool,
        setup,
        case,
        &policy,
        &store,
        QueryProcess {
            mode: QUERY_WRONG_BINDING,
            ..normal_query()
        },
    )
    .await?;
    ensure!(matches!(
        wrong_response,
        Err(PrivateAcmeSignerRecoveryError::Query {
            source: PrivateCaSignerClientError::InvalidResult(SignerBoundaryError::InvalidField(
                "acme_result_query_binding"
            )),
            ..
        })
    ));
    ensure_state(admin, case, "outcome_unknown").await?;

    let wrong_uid = query_with_process(
        pool,
        setup,
        case,
        &policy,
        &store,
        QueryProcess {
            mode: QUERY,
            expected_uid: signer_process::current_uid().wrapping_add(1),
            timeout: Duration::from_secs(1),
            kill: false,
            expect_success: false,
        },
    )
    .await?;
    ensure!(matches!(
        wrong_uid,
        Err(PrivateAcmeSignerRecoveryError::Query { .. })
    ));
    ensure_state(admin, case, "outcome_unknown").await?;

    let timed_out = query_with_process(
        pool,
        setup,
        case,
        &policy,
        &store,
        QueryProcess {
            mode: QUERY_DELAY,
            expected_uid: signer_process::current_uid(),
            timeout: Duration::from_millis(100),
            kill: true,
            expect_success: true,
        },
    )
    .await?;
    ensure!(matches!(
        timed_out,
        Err(PrivateAcmeSignerRecoveryError::Query { .. })
    ));
    ensure_state(admin, case, "outcome_unknown").await?;

    install_recovery_commit_failure(admin).await?;
    let failed = query_with_process(pool, setup, case, &policy, &store, normal_query()).await;
    let cleanup = remove_recovery_commit_failure(admin).await;
    let failed = failed?;
    cleanup?;
    ensure!(matches!(
        failed,
        Err(PrivateAcmeSignerRecoveryError::Persistence { .. })
    ));
    ensure_state(admin, case, "outcome_unknown").await?;

    let recovered =
        query_with_process(pool, setup, case, &policy, &store, normal_query()).await??;
    let AcmeFinalizeSignerRecoveryResult::Recovered(response) = recovered else {
        anyhow::bail!("completed signer result was not recovered");
    };
    ensure!(response.sign_result().is_some());
    ensure_state(admin, case, "completed").await?;
    let replay = recover_case(pool, setup, case, &signer_process::missing_socket_client()).await?;
    ensure!(replay == AcmeFinalizeSignerRecoveryResult::Recovered(response));
    ensure!(
        store.read()?.sign_count == 1,
        "recovery must not sign again"
    );
    Ok(())
}

async fn verify_rejected_recovery(
    admin: &PgPool,
    pool: &PgPool,
    setup: &order_support::DomainSetup,
    case: &ReadyCase,
) -> Result<()> {
    let store = TestResultStore::new()?;
    let policy = sign_and_lose_response(pool, setup, case, &store, PERSIST_REJECTED).await?;
    let recovered =
        query_with_process(pool, setup, case, &policy, &store, normal_query()).await??;
    let AcmeFinalizeSignerRecoveryResult::Recovered(response) = recovered else {
        anyhow::bail!("rejected signer result was not recovered");
    };
    ensure!(response.rejection_code() == Some("private_acme_test_signer_rejected"));
    ensure_state(admin, case, "rejected").await?;
    ensure!(store.read()?.sign_count == 1);
    Ok(())
}

async fn verify_in_flight_recovery(
    admin: &PgPool,
    pool: &PgPool,
    setup: &order_support::DomainSetup,
    case: &ReadyCase,
) -> Result<()> {
    let store = TestResultStore::new()?;
    install_unknown_commit_failure(admin).await?;
    let signing = sign_and_lose_response(pool, setup, case, &store, PERSIST_COMPLETED).await;
    let cleanup = remove_recovery_commit_failure(admin).await;
    let policy = signing?;
    cleanup?;
    ensure_state(admin, case, "in_flight").await?;
    let recovered =
        query_with_process(pool, setup, case, &policy, &store, normal_query()).await??;
    ensure!(matches!(
        recovered,
        AcmeFinalizeSignerRecoveryResult::Recovered(_)
    ));
    ensure_state(admin, case, "completed").await?;
    ensure!(store.read()?.sign_count == 1);
    Ok(())
}

async fn verify_missing_and_pending(
    admin: &PgPool,
    pool: &PgPool,
    setup: &order_support::DomainSetup,
    case: &ReadyCase,
) -> Result<()> {
    let policy = sign_and_lose_without_store(pool, setup, case).await?;
    let store = TestResultStore::new()?;
    let missing = query_with_process(pool, setup, case, &policy, &store, normal_query()).await??;
    ensure!(matches!(
        missing,
        AcmeFinalizeSignerRecoveryResult::NotFound { .. }
    ));
    ensure_state(admin, case, "outcome_unknown").await?;
    store.write_pending(&policy, 1)?;
    let pending = query_with_process(pool, setup, case, &policy, &store, normal_query()).await??;
    ensure!(matches!(
        pending,
        AcmeFinalizeSignerRecoveryResult::Pending { .. }
    ));
    ensure_state(admin, case, "outcome_unknown").await?;
    Ok(())
}

async fn verify_binding_and_scope_rejection(
    admin: &PgPool,
    pool: &PgPool,
    setup: &order_support::DomainSetup,
    case: &ReadyCase,
) -> Result<()> {
    let store = TestResultStore::new()?;
    let policy = sign_and_lose_response(pool, setup, case, &store, PERSIST_COMPLETED).await?;
    let mut record = store.read()?;
    record.policy_sha256 = "ff".repeat(32);
    store.replace(&record)?;
    let bad_binding = query_with_process(
        pool,
        setup,
        case,
        &policy,
        &store,
        QueryProcess {
            expect_success: false,
            ..normal_query()
        },
    )
    .await?;
    ensure!(matches!(
        bad_binding,
        Err(PrivateAcmeSignerRecoveryError::Query { .. })
    ));
    ensure_state(admin, case, "outcome_unknown").await?;

    let other_account = order_support::create_account(pool, &setup.trust_domain_id, 211).await?;
    let wrong_scope = recover_acme_finalize_signer_result(
        pool,
        &setup.trust_domain_id,
        &other_account,
        &case.order_id,
        &case.csr,
        &signer_process::missing_socket_client(),
    )
    .await;
    ensure!(matches!(
        wrong_scope,
        Err(PrivateAcmeSignerRecoveryError::Admission(_))
    ));
    let wrong_csr =
        verify_acme_finalize_csr(&finalize_support::instant_acme_shape_csr(vec![case
            .dns_name
            .clone()])?)?;
    let wrong_csr_result = recover_acme_finalize_signer_result(
        pool,
        &setup.trust_domain_id,
        &setup.account_id,
        &case.order_id,
        &wrong_csr,
        &signer_process::missing_socket_client(),
    )
    .await;
    ensure!(matches!(
        wrong_csr_result,
        Err(PrivateAcmeSignerRecoveryError::Admission(_))
    ));
    ensure_state(admin, case, "outcome_unknown").await?;
    Ok(())
}

async fn verify_concurrent_reads(
    admin: &PgPool,
    pool: &PgPool,
    setup: &order_support::DomainSetup,
    case: &ReadyCase,
) -> Result<()> {
    let store = TestResultStore::new()?;
    let policy = sign_and_lose_response(pool, setup, case, &store, PERSIST_COMPLETED).await?;
    let config = policy.to_config_json()?;
    let uid = signer_process::current_uid();
    let mut first = signer_process::start_signer_process_with_state(
        &config,
        QUERY,
        uid,
        Some((1, store.path())),
    )
    .await?;
    let mut second = signer_process::start_signer_process_with_state(
        &config,
        QUERY,
        uid,
        Some((1, store.path())),
    )
    .await?;
    let first_client =
        PrivateCaSignerClient::new_with_peer_uid(&first.socket_path, Duration::from_secs(1), uid);
    let second_client =
        PrivateCaSignerClient::new_with_peer_uid(&second.socket_path, Duration::from_secs(1), uid);
    let (left, right) = tokio::join!(
        recover_case(pool, setup, case, &first_client),
        recover_case(pool, setup, case, &second_client),
    );
    first.stop(true, true).await?;
    second.stop(true, true).await?;
    let left = left?;
    let right = right?;
    ensure!(
        left == right,
        "concurrent recovery must return the same result"
    );
    ensure!(matches!(
        left,
        AcmeFinalizeSignerRecoveryResult::Recovered(_)
    ));
    ensure_state(admin, case, "completed").await?;
    ensure!(
        store.read()?.sign_count == 1,
        "concurrent reads must not sign again"
    );
    Ok(())
}

async fn sign_and_lose_response(
    pool: &PgPool,
    setup: &order_support::DomainSetup,
    case: &ReadyCase,
    store: &TestResultStore,
    mode: &str,
) -> Result<AcmeFinalizeSignerPolicy> {
    let policy = policy_for(pool, setup, case).await?;
    let config = policy.to_config_json()?;
    let uid = signer_process::current_uid();
    let mut process = signer_process::start_signer_process_with_state(
        &config,
        mode,
        uid,
        Some((1, store.path())),
    )
    .await?;
    let client =
        PrivateCaSignerClient::new_with_peer_uid(&process.socket_path, Duration::from_secs(1), uid);
    let result = execute_acme_finalize_signing(
        pool,
        &setup.trust_domain_id,
        &setup.account_id,
        &case.order_id,
        &case.csr,
        &client,
    )
    .await;
    process.stop(false, false).await?;
    let error = result.expect_err("lost signer response must remain unknown");
    ensure!(error.code() == "private_acme_signer_outcome_unknown" && !error.safe_to_retry());
    Ok(policy)
}

async fn sign_and_lose_without_store(
    pool: &PgPool,
    setup: &order_support::DomainSetup,
    case: &ReadyCase,
) -> Result<AcmeFinalizeSignerPolicy> {
    let policy = policy_for(pool, setup, case).await?;
    let config = policy.to_config_json()?;
    let uid = signer_process::current_uid();
    let mut process = signer_process::start_signer_process(&config, CRASH_AFTER_READ, uid).await?;
    let client =
        PrivateCaSignerClient::new_with_peer_uid(&process.socket_path, Duration::from_secs(1), uid);
    let result = execute_acme_finalize_signing(
        pool,
        &setup.trust_domain_id,
        &setup.account_id,
        &case.order_id,
        &case.csr,
        &client,
    )
    .await;
    process.stop(false, false).await?;
    ensure!(matches!(
        result,
        Err(PrivateAcmeSignerCallError::OutcomeUnknown { .. })
    ));
    Ok(policy)
}

async fn query_with_process(
    pool: &PgPool,
    setup: &order_support::DomainSetup,
    case: &ReadyCase,
    policy: &AcmeFinalizeSignerPolicy,
    store: &TestResultStore,
    spec: QueryProcess<'_>,
) -> Result<Result<AcmeFinalizeSignerRecoveryResult, PrivateAcmeSignerRecoveryError>> {
    let config = policy.to_config_json()?;
    let mut process = signer_process::start_signer_process_with_state(
        &config,
        spec.mode,
        spec.expected_uid,
        Some((1, store.path())),
    )
    .await?;
    let client = PrivateCaSignerClient::new_with_peer_uid(
        &process.socket_path,
        spec.timeout,
        signer_process::current_uid(),
    );
    let result = recover_case(pool, setup, case, &client).await;
    process.stop(spec.kill, spec.expect_success).await?;
    Ok(result)
}

fn normal_query() -> QueryProcess<'static> {
    QueryProcess {
        mode: QUERY,
        expected_uid: signer_process::current_uid(),
        timeout: Duration::from_secs(1),
        kill: false,
        expect_success: true,
    }
}

async fn recover_case(
    pool: &PgPool,
    setup: &order_support::DomainSetup,
    case: &ReadyCase,
    client: &PrivateCaSignerClient,
) -> Result<AcmeFinalizeSignerRecoveryResult, PrivateAcmeSignerRecoveryError> {
    recover_acme_finalize_signer_result(
        pool,
        &setup.trust_domain_id,
        &setup.account_id,
        &case.order_id,
        &case.csr,
        client,
    )
    .await
}

async fn policy_for(
    pool: &PgPool,
    setup: &order_support::DomainSetup,
    case: &ReadyCase,
) -> Result<AcmeFinalizeSignerPolicy> {
    db::private_acme_finalize::prepare_private_acme_signer_policy(
        pool,
        &setup.trust_domain_id,
        &setup.account_id,
        &case.order_id,
        &case.csr,
    )
    .await
}

async fn ensure_state(pool: &PgPool, case: &ReadyCase, status: &str) -> Result<()> {
    let actual: (String, i64) = sqlx::query_as(
        "SELECT status, attempt FROM private_acme_signer_calls WHERE admission_id = $1",
    )
    .bind(&case.admission_id)
    .fetch_one(pool)
    .await?;
    ensure!(
        actual == (status.to_owned(), 1),
        "unexpected signer call state: {actual:?}"
    );
    Ok(())
}
