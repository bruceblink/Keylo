//! 通过产品路由和受限数据库角色验证常规平台证书续期。

use std::{sync::Arc, time::Duration};

use anyhow::{ensure, Context, Result};
use chrono::{DateTime, Duration as ChronoDuration, NaiveDateTime, Utc};
use keylo::{
    db::{self, private_ca_renewal_signer_call::RenewalSignerCallIdentity},
    models::{
        CreateCertificateOrderParams, CreateCertificateProfileParams, CreateEnrollmentParams,
        CreateTrustDomainParams, IssuedCertificate, RecordCertificateParams,
        RegisterIssuerProviderParams,
    },
    private_ca_chain::verify_certificate_chain,
    private_ca_csr::verify_csr_and_extract_extensions,
    private_ca_policy::{CertificateRequestPolicy, ProfileType},
    private_ca_renewal_csr_source::RenewalCsrSourceClient,
    private_ca_renewal_issuer::{
        renewal_issuer_policy_sha256, RenewalIssuerClient, RenewalIssuerLookup, RenewalIssuerPolicy,
    },
    private_ca_renewal_runtime::{
        enqueue_configured_renewals, run_private_ca_renewal_once_with_issuer, RenewalRuntimePolicy,
    },
    scheduler_runtime::WorkerOutcome,
    scheduler_worker::SchedulerWorker,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::PgPool;

use super::{
    business, http,
    renewal_issuer_process::TestRenewalCa,
    runtime_fixture::{generate_csr, start_source, TestDirectory},
};

const SPIFFE: &str = "spiffe://renewal.test/workload/one";
const WINDOW: i64 = 7200;
const VALIDITY: u64 = 86400;
const ALERTS: &str = "/api/v1/platform/certificate-renewal-alerts?within_days=1";
const CERTIFICATES: &str = "/api/v1/platform/certificates";

struct Fixture {
    source: String,
    subject: String,
    expires: NaiveDateTime,
    original_order: String,
    enrollment: String,
    template: RenewalIssuerPolicy,
    runtime_policy: Vec<RenewalRuntimePolicy>,
}

// 只创建原始证书。续期订单必须由生产 worker 创建。
async fn seed(pool: &PgPool, csr: &[u8], root: &str) -> Result<Fixture> {
    let (request, extensions) = verify_csr_and_extract_extensions(csr)?;
    let domain = db::create_trust_domain(
        pool,
        CreateTrustDomainParams {
            organization_id: None,
            name: "renewal.test",
        },
    )
    .await?;
    let profile = db::create_certificate_profile(
        pool,
        CreateCertificateProfileParams {
            trust_domain_id: &domain.id,
            name: "workload",
            version: 1,
            profile_type: "machine",
        },
    )
    .await?;
    db::activate_certificate_profile(pool, &profile.id)
        .await?
        .context("profile")?;
    let issuer = db::register_issuer_provider_with_ca_pins(
        pool,
        RegisterIssuerProviderParams {
            trust_domain_id: &domain.id,
            name: "test-issuer",
            provider_type: "external",
            endpoint: None,
        },
        Some(root),
        None,
    )
    .await?;
    let enrollment = db::create_enrollment(
        pool,
        CreateEnrollmentParams {
            trust_domain_id: &domain.id,
            profile_id: &profile.id,
            issuer_provider_id: Some(&issuer.id),
            subject: request.subject(),
            idempotency_key: "normal-renewal-enrollment",
        },
    )
    .await?;
    let order = db::create_certificate_order(
        pool,
        CreateCertificateOrderParams {
            enrollment_id: &enrollment.id,
            request_digest: &hex::encode(Sha256::digest(b"original")),
            idempotency_key: "normal-renewal-original",
        },
    )
    .await?;
    let now = Utc::now().naive_utc();
    let source = db::record_issued_certificate(
        pool,
        RecordCertificateParams {
            order_id: &order.id,
            serial_number: "source-serial",
            certificate_sha256: &hex::encode(Sha256::digest(b"source")),
            subject: request.subject(),
            not_before: now - ChronoDuration::hours(1),
            not_after: now + ChronoDuration::hours(1),
        },
    )
    .await?;
    let policy = CertificateRequestPolicy::for_profile(
        "renewal.test",
        &profile.id,
        ProfileType::Machine,
        VALIDITY,
    );
    // 测试 CA 启动配置只读取范围；此占位订单不写入数据库，也不用于查询签发结果。
    let identity = RenewalSignerCallIdentity {
        order_id: "configuration-only".into(),
        source_certificate_id: source.id.clone(),
        tenant_id: None,
        organization_id: None,
        trust_domain_id: domain.id,
        profile_id: profile.id.clone(),
        issuer_provider_id: issuer.id.clone(),
        trusted_root_sha256: root.into(),
        request_sha256: request.request_sha256().into(),
        policy_sha256: renewal_issuer_policy_sha256(&policy, Some(SPIFFE), VALIDITY),
    };
    let template = RenewalIssuerPolicy::new(identity, policy, Some(SPIFFE.into()), VALIDITY)?;
    let runtime_policy = serde_json::from_value(json!([{
        "issuer_provider_id": issuer.id, "profile_id": profile.id, "subject": request.subject(),
        "max_validity_seconds": VALIDITY, "validity_seconds": VALIDITY,
        "expected_spiffe_uri": SPIFFE, "approved_extensions": extensions,
    }]))?;
    Ok(Fixture {
        source: source.id,
        subject: source.subject,
        expires: source.not_after,
        original_order: order.id,
        enrollment: enrollment.id,
        template,
        runtime_policy,
    })
}

async fn alert(
    f: &business::BusinessFixture,
    fixture: &Fixture,
    status: Option<&str>,
) -> Result<()> {
    let reply = f.platform.get(&f.org.router, ALERTS).await?;
    http::expect(&reply, 200, None)?;
    let items = reply.body["items"].as_array().context("missing alerts")?;
    let entry = items
        .iter()
        .find(|item| item["certificate_id"] == fixture.source)
        .context("source alert")?;
    let expiry = entry["not_after"].as_str().context("alert expiry")?;
    let parsed = DateTime::parse_from_rfc3339(expiry)?;
    ensure!(
        parsed.offset().local_minus_utc() == 0 && parsed.naive_utc() == fixture.expires,
        "incorrect alert expiry"
    );
    ensure!(
        entry
            == &json!({
                "certificate_id": fixture.source, "subject": fixture.subject, "trust_domain": "renewal.test",
                "not_after": expiry, "severity": "expiring", "renewal_status": status, "recovery_status": null,
            }),
        "unexpected alert fields or status"
    );
    Ok(())
}

async fn counts(pool: &PgPool, f: &Fixture) -> Result<(i64, i64, i64, i64, i64)> {
    let mut tx = pool.begin().await?;
    db::set_global_scope(&mut tx).await?;
    let counts = sqlx::query_as(
        "SELECT (SELECT count(*) FROM certificate_orders WHERE enrollment_id = $1),
          (SELECT count(*) FROM issued_certificates WHERE order_id IN (SELECT id FROM certificate_orders WHERE enrollment_id = $1)),
          (SELECT count(*) FROM scheduler_tasks WHERE task_type = 'private-ca-certificate-renewal' AND input ->> 'certificate_id' = $2),
          (SELECT count(*) FROM private_ca_renewal_signer_calls WHERE source_certificate_id = $2),
          (SELECT count(*) FROM audit_logs WHERE event_type = 'private_ca.certificate.issued'
            AND detail LIKE '%' || (SELECT id FROM certificate_orders WHERE enrollment_id = $1 AND id <> $3) || '%')",
    ).bind(&f.enrollment).bind(&f.source).bind(&f.original_order).fetch_one(&mut *tx).await?;
    tx.commit().await?;
    Ok(counts)
}

pub(super) async fn exercise(admin: &PgPool, runtime: &PgPool) -> Result<()> {
    let ca = TestRenewalCa::new()?;
    let csr = generate_csr()?;
    let f = seed(admin, &csr, ca.root_sha256()).await?;
    let business = business::BusinessFixture::create(admin, runtime).await?;
    db::assign_permission_to_role(
        admin,
        business::PLATFORM_ADMIN,
        "keylo-console-platform-certificates-read",
    )
    .await?;
    let directory = TestDirectory::new()?;
    let (_source, socket) = start_source(&directory.0, &csr)?;
    let _ca = ca.start(&f.template, 0)?;
    let uid = unsafe { libc::geteuid() };
    let source = Arc::new(RenewalCsrSourceClient::new(
        socket,
        uid,
        Duration::from_secs(10),
    ));
    let issuer = Arc::new(RenewalIssuerClient::new(
        ca.socket_path(),
        uid,
        Duration::from_secs(10),
    ));
    let now = Utc::now().naive_utc();

    alert(&business, &f, None).await?;
    ensure!(
        counts(admin, &f).await? == (1, 1, 0, 0, 0) && ca.sign_count()? == 0,
        "unexpected initial state"
    );
    ensure!(
        enqueue_configured_renewals(
            runtime,
            &f.runtime_policy,
            now,
            WINDOW,
            10,
            "normal-acceptance"
        )
        .await?
            == 1,
        "source not queued"
    );
    alert(&business, &f, Some("queued")).await?;
    ensure!(
        counts(admin, &f).await? == (1, 1, 1, 0, 0),
        "queue created unexpected records"
    );

    let worker = SchedulerWorker::new(runtime.clone(), "console-normal-test", 1, 60)?;
    let report = run_private_ca_renewal_once_with_issuer(
        &worker,
        runtime,
        source.clone(),
        issuer.clone(),
        Arc::new(f.runtime_policy.clone()),
        now,
    )
    .await?
    .context("renewal was not claimed")?;
    ensure!(
        report.outcome == WorkerOutcome::Succeeded && report.persisted && !report.requeued,
        "renewal did not succeed"
    );
    alert(&business, &f, Some("succeeded")).await?;
    verify_issued(admin, &business, &f, &ca, &issuer, &report.task_id, &csr).await?;
    let before = counts(admin, &f).await?;
    ensure!(
        before == (2, 2, 1, 1, 1) && ca.sign_count()? == 1,
        "unexpected completed records"
    );
    ensure!(
        enqueue_configured_renewals(
            runtime,
            &f.runtime_policy,
            now,
            WINDOW,
            10,
            "normal-acceptance"
        )
        .await?
            == 0,
        "source was queued twice"
    );
    ensure!(
        run_private_ca_renewal_once_with_issuer(
            &worker,
            runtime,
            source,
            issuer,
            Arc::new(f.runtime_policy.clone()),
            now,
        )
        .await?
        .is_none(),
        "source was processed twice"
    );
    worker.shutdown(Duration::from_secs(1)).await;
    ensure!(
        counts(admin, &f).await? == before && ca.sign_count()? == 1,
        "repeat changed issuance records"
    );
    Ok(())
}

async fn verify_issued(
    pool: &PgPool,
    business: &business::BusinessFixture,
    f: &Fixture,
    ca: &TestRenewalCa,
    issuer: &RenewalIssuerClient,
    task: &str,
    csr: &[u8],
) -> Result<()> {
    let mut tx = pool.begin().await?;
    db::set_global_scope(&mut tx).await?;
    let identity: RenewalSignerCallIdentity = sqlx::query_as(
        "SELECT order_id, source_certificate_id, tenant_id, organization_id, trust_domain_id,
                profile_id, issuer_provider_id, trusted_root_sha256, request_sha256, policy_sha256
         FROM private_ca_renewal_signer_calls WHERE source_certificate_id = $1",
    )
    .bind(&f.source)
    .fetch_one(&mut *tx)
    .await?;
    let issued: IssuedCertificate =
        sqlx::query_as("SELECT * FROM issued_certificates WHERE order_id = $1")
            .bind(&identity.order_id)
            .fetch_one(&mut *tx)
            .await?;
    let source_status: String =
        sqlx::query_scalar("SELECT status FROM issued_certificates WHERE id = $1")
            .bind(&f.source)
            .fetch_one(&mut *tx)
            .await?;
    let (status, result): (String, Value) =
        sqlx::query_as("SELECT status, result FROM scheduler_tasks WHERE id = $1")
            .bind(task)
            .fetch_one(&mut *tx)
            .await?;
    let audit_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_logs WHERE event_type = 'private_ca.certificate.issued'
         AND actor = 'private_ca.external_issuer' AND detail = $1",
    )
    .bind(format!(
        "order_id={};certificate_id={};profile_id={}",
        issued.order_id, issued.id, issued.profile_id
    ))
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;

    ensure!(
        identity.source_certificate_id == f.source
            && identity.order_id != f.original_order
            && identity.tenant_id.is_none()
            && identity.organization_id.is_none()
            && identity.trust_domain_id == f.template.identity().trust_domain_id
            && identity.profile_id == f.template.identity().profile_id
            && identity.issuer_provider_id == f.template.identity().issuer_provider_id
            && identity.trusted_root_sha256 == ca.root_sha256()
            && identity.request_sha256 == f.template.identity().request_sha256
            && identity.policy_sha256 == f.template.identity().policy_sha256,
        "signer binding mismatch"
    );
    ensure!(
        source_status == "issued"
            && issued.status == "issued"
            && issued.tenant_id.is_none()
            && issued.organization_id.is_none()
            && issued.trust_domain_id == identity.trust_domain_id
            && issued.profile_id == identity.profile_id
            && status == "succeeded"
            && audit_count == 1,
        "issued certificate scope or audit mismatch"
    );
    ensure!(
        result == keylo::private_ca_renewal_worker::build_renewal_issued_result(&issued),
        "task result differs from issued certificate"
    );

    let policy = RenewalIssuerPolicy::new(
        identity,
        f.template.policy().clone(),
        Some(SPIFFE.into()),
        VALIDITY,
    )?;
    let RenewalIssuerLookup::Completed(receipt) = issuer.query(&policy).await? else {
        anyhow::bail!("CA result not retained");
    };
    let chain = issuer.artifact(&policy, &receipt).await?;
    let slices: Vec<&[u8]> = chain.iter().map(Vec::as_slice).collect();
    let verified = verify_certificate_chain(&slices)?;
    let (request, extensions) = verify_csr_and_extract_extensions(csr)?;
    let artifact = keylo::private_ca_certificate_delivery::verify_certificate_delivery_artifact_for_request_extensions_at(
        &slices, &issued.certificate_sha256, &request, &extensions,
        x509_parser::prelude::ASN1Time::from_timestamp(Utc::now().timestamp())?,
    )?;
    ensure!(
        verified.root_sha256() == ca.root_sha256()
            && verified.leaf_sha256() == issued.certificate_sha256
            && receipt.result().certificate_sha256() == issued.certificate_sha256
            && receipt.result().serial_number() == issued.serial_number
            && artifact.leaf_serial_number() == issued.serial_number
            && artifact.leaf_not_before() == issued.not_before
            && artifact.leaf_not_after() == issued.not_after
            && issued.not_before <= Utc::now().naive_utc()
            && issued.not_after > Utc::now().naive_utc()
            && (issued.not_after - issued.not_before).num_seconds() <= VALIDITY as i64,
        "signed artifact differs from persisted certificate"
    );
    verify_http_certificate(business, &issued).await
}

async fn verify_http_certificate(
    f: &business::BusinessFixture,
    cert: &IssuedCertificate,
) -> Result<()> {
    let reply = f
        .platform
        .get(&f.org.router, &format!("{CERTIFICATES}/{}", cert.id))
        .await?;
    http::expect(&reply, 200, None)?;
    let before = reply.body["not_before"]
        .as_str()
        .context("certificate start")?;
    let after = reply.body["not_after"]
        .as_str()
        .context("certificate expiry")?;
    ensure!(
        DateTime::parse_from_rfc3339(before)?.naive_utc() == cert.not_before
            && DateTime::parse_from_rfc3339(after)?.naive_utc() == cert.not_after,
        "HTTP certificate validity mismatch"
    );
    // 精确比较公开字段，防止 CSR、证书正文或内部绑定出现在响应中。
    ensure!(
        reply.body
            == json!({
                "id": cert.id, "serial_number": cert.serial_number, "subject": cert.subject,
                "trust_domain": "renewal.test", "status": "issued", "not_before": before, "not_after": after,
            }),
        "unexpected certificate response fields"
    );
    let page = f
        .platform
        .get(&f.org.router, &format!("{CERTIFICATES}?status=issued"))
        .await?;
    http::expect(&page, 200, None)?;
    let items = page.body["items"]
        .as_array()
        .context("certificate directory")?;
    ensure!(
        items.iter().any(|item| item == &reply.body),
        "certificate missing from directory"
    );
    Ok(())
}
