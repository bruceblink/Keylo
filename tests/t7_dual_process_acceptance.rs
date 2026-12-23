#![cfg(unix)]

//! T7 local acceptance for two real Keylo processes sharing PostgreSQL 17.

#[path = "support/t7_dual_process.rs"]
mod support;

use reqwest::StatusCode;
use serde_json::{json, Value};

struct ScopedFixture {
    organization_a: String,
    domain_a: String,
    domain_b: String,
    profile_id: String,
    provider_id: String,
}

#[tokio::test]
#[ignore = "requires a fresh local PostgreSQL 17 database; run scripts/t7_dual_process_acceptance.sh"]
async fn two_real_keylo_processes_share_authorized_state_and_tenant_boundaries() {
    let mut run = support::start().await;
    assert_modes(&run).await;
    let (human_token, machine_token) = authenticate_across_processes(&run).await;
    let task_id = assert_scheduler_idempotency(&run, &human_token, &machine_token).await;
    let enrollment_id = assert_tenant_scope(&run, &human_token).await;
    assert_restart_preserves_state(&mut run, &human_token, &task_id, &enrollment_id).await;
}

async fn assert_modes(run: &support::RunningAcceptance) {
    for port in [run.first.port, run.second.port] {
        let mode = support::get_json(
            &run.client,
            port,
            "/v1/platform/mode",
            None,
            StatusCode::OK,
            "mode manifest",
        )
        .await;
        assert_eq!(mode["mode"], "standalone-admin");
    }
}

async fn authenticate_across_processes(run: &support::RunningAcceptance) -> (String, String) {
    let human = support::login(&run.client, run.first.port, &run.config.username).await;
    let identity = support::get_json(
        &run.client,
        run.second.port,
        "/v1/auth/me",
        Some(&human),
        StatusCode::OK,
        "cross-process named administrator identity",
    )
    .await;
    assert_eq!(identity["sub"], format!("user:{}", run.config.username));

    let machine = support::post_json(
        &run.client,
        run.second.port,
        "/v1/admin/token",
        None,
        &json!({
            "client_id": support::MACHINE_CLIENT_ID,
            "client_secret": support::MACHINE_CLIENT_SECRET
        }),
        StatusCode::OK,
        "machine administrator token",
    )
    .await;
    let machine = machine["access_token"]
        .as_str()
        .expect("machine token must be returned")
        .to_owned();
    (human, machine)
}

async fn assert_scheduler_idempotency(
    run: &support::RunningAcceptance,
    human: &str,
    machine: &str,
) -> String {
    let idempotency_key = format!("t7-dual-scheduler-{}", run.config.run_id);
    let body = scheduler_payload(&idempotency_key, "t7-dual-process.test");
    let denied = support::post_json(
        &run.client,
        run.second.port,
        "/v1/admin/scheduler/tasks",
        Some(machine),
        &body,
        StatusCode::FORBIDDEN,
        "machine principal scheduler mutation refusal",
    )
    .await;
    assert_eq!(denied["error"], "insufficient_role");

    let first_request = support::post_json(
        &run.client,
        run.first.port,
        "/v1/admin/scheduler/tasks",
        Some(human),
        &body,
        StatusCode::OK,
        "scheduler enqueue on first process",
    );
    let second_request = support::post_json(
        &run.client,
        run.second.port,
        "/v1/admin/scheduler/tasks",
        Some(human),
        &body,
        StatusCode::OK,
        "same scheduler enqueue on second process",
    );
    let (first, second) = tokio::join!(first_request, second_request);
    let task_id = assert_one_task_id(&first, &second, &run.config.username);
    assert_scheduler_conflict(run, human, &idempotency_key).await;
    assert_single_task_and_audit(run, &idempotency_key, &task_id).await;
    task_id
}

fn scheduler_payload(key: &str, provider: &str) -> Value {
    json!({
        "task_type": "third-party-user-import",
        "input": {"provider": provider, "users": []},
        "idempotency_key": key
    })
}

fn assert_one_task_id(first: &Value, second: &Value, username: &str) -> String {
    let first_id = first["data"]["task"]["id"]
        .as_str()
        .expect("first scheduler task id")
        .to_owned();
    assert_eq!(second["data"]["task"]["id"], first_id);
    let mut idempotent = [
        first["data"]["idempotent"]
            .as_bool()
            .expect("boolean result"),
        second["data"]["idempotent"]
            .as_bool()
            .expect("boolean result"),
    ];
    idempotent.sort();
    assert_eq!(idempotent, [false, true]);
    assert_eq!(
        first["data"]["task"]["created_by"],
        format!("user:{username}")
    );
    first_id
}

async fn assert_scheduler_conflict(
    run: &support::RunningAcceptance,
    human: &str,
    idempotency_key: &str,
) {
    let response = support::post_json(
        &run.client,
        run.second.port,
        "/v1/admin/scheduler/tasks",
        Some(human),
        &scheduler_payload(idempotency_key, "different-input.test"),
        StatusCode::CONFLICT,
        "scheduler same-key different-input rejection",
    )
    .await;
    assert_eq!(response["error"], "conflict");
    assert_eq!(response["message"], "scheduler_idempotency_conflict");
}

async fn assert_single_task_and_audit(
    run: &support::RunningAcceptance,
    idempotency_key: &str,
    task_id: &str,
) {
    let task_count: i64 = support::global_scalar(
        &run.pool,
        "SELECT COUNT(*) FROM scheduler_tasks WHERE task_type = 'third-party-user-import' AND idempotency_key = $1",
        idempotency_key,
    )
    .await;
    assert_eq!(task_count, 1, "same-key enqueue must keep one task row");
    let audit_count: i64 = support::global_scalar(
        &run.pool,
        "SELECT COUNT(*) FROM audit_logs WHERE event_type = 'scheduler.task.enqueued' AND detail LIKE $1",
        &format!("%task_id={task_id};%"),
    )
    .await;
    assert_eq!(audit_count, 1, "replay must not duplicate enqueue audit");
}

async fn assert_tenant_scope(run: &support::RunningAcceptance, human: &str) -> String {
    let scope = create_private_ca_scope(run, human).await;
    let enrollment_key = format!("t7-dual-enrollment-{}", run.config.run_id);
    let enrollment = support::post_json(
        &run.client,
        run.first.port,
        "/v1/admin/private-ca/enrollments",
        Some(human),
        &json!({
            "trust_domain_id": scope.domain_a,
            "profile_id": scope.profile_id,
            "issuer_provider_id": scope.provider_id,
            "subject": format!("spiffe://a-{}.test/workload/dual", run.config.run_id),
            "idempotency_key": enrollment_key
        }),
        StatusCode::OK,
        "organization A enrollment",
    )
    .await;
    let enrollment_id = enrollment["id"].as_str().expect("enrollment id").to_owned();
    assert_shared_enrollment(run, human, &scope.organization_a, &enrollment_id).await;
    assert_cross_organization_rejection(run, human, &scope).await;
    enrollment_id
}

async fn create_private_ca_scope(run: &support::RunningAcceptance, human: &str) -> ScopedFixture {
    let (organization_a, organization_b) =
        support::create_organization_rows(&run.pool, &run.config.run_id).await;
    let domain_a = create_domain(run, human, run.first.port, &organization_a, "a").await;
    let domain_b = create_domain(run, human, run.second.port, &organization_b, "b").await;
    let profile = support::post_json(
        &run.client,
        run.first.port,
        "/v1/admin/private-ca/profiles",
        Some(human),
        &json!({
            "trust_domain_id": domain_a,
            "name": format!("t7-machine-{}", run.config.run_id),
            "version": 1,
            "profile_type": "machine"
        }),
        StatusCode::OK,
        "organization A certificate profile",
    )
    .await;
    let profile_id = profile["id"].as_str().expect("profile id").to_owned();
    activate_profile(run, human, &profile_id).await;
    let provider = create_provider(run, human, &domain_a).await;
    ScopedFixture {
        organization_a,
        domain_a,
        domain_b,
        profile_id,
        provider_id: provider,
    }
}

async fn create_domain(
    run: &support::RunningAcceptance,
    human: &str,
    port: u16,
    organization: &str,
    label: &str,
) -> String {
    let domain = support::post_json(
        &run.client,
        port,
        "/v1/admin/private-ca/trust-domains",
        Some(human),
        &json!({
            "organization_id": organization,
            "name": format!("{label}-{}.test", run.config.run_id)
        }),
        StatusCode::OK,
        "organization-scoped trust domain",
    )
    .await;
    domain["id"].as_str().expect("trust domain id").to_owned()
}

async fn activate_profile(run: &support::RunningAcceptance, human: &str, profile_id: &str) {
    let activated = support::post_json(
        &run.client,
        run.second.port,
        &format!("/v1/admin/private-ca/profiles/{profile_id}/activate"),
        Some(human),
        &json!({}),
        StatusCode::OK,
        "activate profile through second process",
    )
    .await;
    assert_eq!(activated["id"], profile_id);
}

async fn create_provider(run: &support::RunningAcceptance, human: &str, domain_id: &str) -> String {
    let provider = support::post_json(
        &run.client,
        run.second.port,
        "/v1/admin/private-ca/issuers",
        Some(human),
        &json!({
            "trust_domain_id": domain_id,
            "name": format!("t7-synthetic-{}", run.config.run_id),
            "provider_type": "synthetic"
        }),
        StatusCode::OK,
        "synthetic issuer provider",
    )
    .await;
    provider["id"]
        .as_str()
        .expect("issuer provider id")
        .to_owned()
}

async fn assert_shared_enrollment(
    run: &support::RunningAcceptance,
    human: &str,
    organization_a: &str,
    enrollment_id: &str,
) {
    let enrollment = support::get_json(
        &run.client,
        run.second.port,
        &format!("/v1/admin/private-ca/enrollments/{enrollment_id}"),
        Some(human),
        StatusCode::OK,
        "read shared enrollment from second process",
    )
    .await;
    assert_eq!(enrollment["id"], enrollment_id);
    assert_eq!(enrollment["organization_id"], organization_a);
}

async fn assert_cross_organization_rejection(
    run: &support::RunningAcceptance,
    human: &str,
    scope: &ScopedFixture,
) {
    let rejected_key = format!("t7-dual-cross-org-{}", run.config.run_id);
    let response = support::post_json(
        &run.client,
        run.second.port,
        "/v1/admin/private-ca/enrollments",
        Some(human),
        &json!({
            "trust_domain_id": scope.domain_b,
            "profile_id": scope.profile_id,
            "issuer_provider_id": scope.provider_id,
            "subject": format!("spiffe://b-{}.test/workload/dual", run.config.run_id),
            "idempotency_key": rejected_key
        }),
        StatusCode::BAD_REQUEST,
        "cross-organization profile/provider scope rejection",
    )
    .await;
    assert_eq!(response["error"], "invalid_request");
    assert_eq!(response["message"], "private_ca_profile_not_active");
    let rejected_count: i64 = support::global_scalar(
        &run.pool,
        "SELECT COUNT(*) FROM certificate_enrollments WHERE idempotency_key = $1",
        &rejected_key,
    )
    .await;
    assert_eq!(rejected_count, 0, "rejected scope request must not persist");
}

async fn assert_restart_preserves_state(
    run: &mut support::RunningAcceptance,
    human: &str,
    task_id: &str,
    enrollment_id: &str,
) {
    run.second.stop();
    assert_enrollment_read(
        run,
        run.first.port,
        human,
        enrollment_id,
        "after second process exit",
    )
    .await;
    let port = run.second.port;
    run.second = support::KeyloProcess::spawn_for_mode(&run.config, port, "standalone-admin");
    run.second.wait_ready(&run.client).await;
    assert_enrollment_read(
        run,
        port,
        human,
        enrollment_id,
        "after second process restart",
    )
    .await;
    let task = support::get_json(
        &run.client,
        port,
        &format!("/v1/admin/scheduler/tasks/{task_id}"),
        Some(human),
        StatusCode::OK,
        "read shared scheduler state after process restart",
    )
    .await;
    assert_eq!(task["data"]["id"], task_id);
}

async fn assert_enrollment_read(
    run: &support::RunningAcceptance,
    port: u16,
    human: &str,
    enrollment_id: &str,
    label: &str,
) {
    let enrollment = support::get_json(
        &run.client,
        port,
        &format!("/v1/admin/private-ca/enrollments/{enrollment_id}"),
        Some(human),
        StatusCode::OK,
        label,
    )
    .await;
    assert_eq!(enrollment["id"], enrollment_id);
}
