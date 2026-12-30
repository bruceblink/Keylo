//! Synthetic certificate metadata and scheduler history for one isolated database.

use anyhow::Result;
use chrono::{Duration, NaiveDateTime, Utc};
use keylo::{
    db,
    models::{
        CertificateRenewalCandidate, CreateCertificateOrderParams, CreateCertificateProfileParams,
        CreateEnrollmentParams, CreateTrustDomainParams, IssuedCertificate,
        RecordCertificateParams, RevokeCertificateParams,
    },
    private_ca_renewal_scheduler::build_certificate_renewal_task_input,
};
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;

pub(crate) struct Alert {
    pub certificate: IssuedCertificate,
    pub domain: String,
    pub severity: &'static str,
    pub renewal: Option<&'static str>,
    pub recovery: Option<&'static str>,
}

pub(crate) struct Data {
    pub alerts: Vec<Alert>,
    pub beyond_default: Alert,
    pub last_in_range: Alert,
}

async fn issue(
    pool: &PgPool,
    domain: &str,
    not_before: NaiveDateTime,
    not_after: NaiveDateTime,
) -> Result<IssuedCertificate> {
    let domain_row = db::create_trust_domain(
        pool,
        CreateTrustDomainParams {
            organization_id: None,
            name: domain,
        },
    )
    .await?;
    let profile = db::create_certificate_profile(
        pool,
        CreateCertificateProfileParams {
            trust_domain_id: &domain_row.id,
            name: "renewal-alerts",
            version: 1,
            profile_type: "server",
        },
    )
    .await?;
    db::activate_certificate_profile(pool, &profile.id).await?;
    let serial = Uuid::new_v4().simple().to_string();
    let enrollment = db::create_enrollment(
        pool,
        CreateEnrollmentParams {
            trust_domain_id: &domain_row.id,
            profile_id: &profile.id,
            issuer_provider_id: None,
            subject: domain,
            idempotency_key: &serial,
        },
    )
    .await?;
    let digest = format!("{serial}{serial}");
    let order = db::create_certificate_order(
        pool,
        CreateCertificateOrderParams {
            enrollment_id: &enrollment.id,
            request_digest: &digest,
            idempotency_key: &serial,
        },
    )
    .await?;
    db::record_issued_certificate(
        pool,
        RecordCertificateParams {
            order_id: &order.id,
            serial_number: &serial,
            certificate_sha256: &digest,
            subject: domain,
            not_before,
            not_after,
        },
    )
    .await
}

async fn alert(pool: &PgPool, name: &str, now: NaiveDateTime, days: i64) -> Result<Alert> {
    let domain = format!("{name}.example.test");
    let certificate = issue(
        pool,
        &domain,
        now - Duration::days(60),
        now + Duration::days(days),
    )
    .await?;
    Ok(Alert {
        certificate,
        domain,
        severity: if days < 0 { "expired" } else { "expiring" },
        renewal: None,
        recovery: None,
    })
}

fn renewal_input(c: &IssuedCertificate) -> Value {
    build_certificate_renewal_task_input(&CertificateRenewalCandidate {
        id: c.id.clone(),
        tenant_id: c.tenant_id.clone(),
        organization_id: c.organization_id.clone(),
        order_id: c.order_id.clone(),
        trust_domain_id: c.trust_domain_id.clone(),
        profile_id: c.profile_id.clone(),
        serial_number: c.serial_number.clone(),
        certificate_sha256: c.certificate_sha256.clone(),
        subject: c.subject.clone(),
        not_before: c.not_before,
        not_after: c.not_after,
    })
}

async fn task(
    pool: &PgPool,
    id: &str,
    task_type: &str,
    input: Value,
    status: &str,
    created: NaiveDateTime,
) -> Result<()> {
    sqlx::query(
        "INSERT INTO scheduler_tasks
         (id, task_type, task_version, input, status, error_code, created_at, cancelled_at)
         VALUES ($1, $2, 1, $3, $4, $5, $6, CASE WHEN $4 = 'cancelled' THEN $6 END)",
    )
    .bind(id)
    .bind(task_type)
    .bind(input)
    .bind(status)
    .bind((status == "failed").then_some("synthetic_failure"))
    .bind(created)
    .execute(pool)
    .await?;
    Ok(())
}

async fn history(pool: &PgPool, alerts: &mut [Alert], now: NaiveDateTime) -> Result<()> {
    let statuses = [
        "failed",
        "queued",
        "running",
        "succeeded",
        "cancelled",
        "failed",
    ];
    for (index, (entry, status)) in alerts.iter_mut().zip(statuses).enumerate() {
        let id = format!("renewal-{index}-z");
        task(
            pool,
            &id,
            "private-ca-certificate-renewal",
            renewal_input(&entry.certificate),
            status,
            now,
        )
        .await?;
        entry.renewal = Some(status);
        if index == 0 || index == 5 {
            let recovery = if index == 0 { "succeeded" } else { "running" };
            task(
                pool,
                &format!("recovery-{index}-a"),
                "private-ca-certificate-renewal-recovery",
                json!({"original_task_id": id, "renewal": renewal_input(&entry.certificate)}),
                "failed",
                now,
            )
            .await?;
            task(
                pool,
                &format!("recovery-{index}-z"),
                "private-ca-certificate-renewal-recovery",
                json!({"original_task_id": id, "renewal": renewal_input(&entry.certificate)}),
                recovery,
                now,
            )
            .await?;
            entry.recovery = Some(recovery);
        }
    }
    // Same creation time forces the ID tie-break. The older task's recovery
    // must never be attached to the newer renewal.
    task(
        pool,
        "renewal-1-a",
        "private-ca-certificate-renewal",
        renewal_input(&alerts[1].certificate),
        "failed",
        now,
    )
    .await?;
    task(pool, "recovery-old", "private-ca-certificate-renewal-recovery",
        json!({"original_task_id": "renewal-1-a", "renewal": renewal_input(&alerts[1].certificate)}), "succeeded", now).await?;
    Ok(())
}

pub(crate) async fn create(f: &super::business::BusinessFixture) -> Result<Data> {
    let pool = &f.org.admin;
    let now = Utc::now().naive_utc();
    let mut alerts = Vec::new();
    for (name, days) in [
        ("expired", -1),
        ("tie-a", 2),
        ("tie-b", 2),
        ("week", 7),
        ("later", 8),
        ("month", 29),
        ("no-task", 30),
    ] {
        alerts.push(alert(pool, name, now, days).await?);
    }
    history(pool, &mut alerts, now).await?;
    sqlx::query("UPDATE issued_certificates SET status = 'expired' WHERE id = $1")
        .bind(&alerts[0].certificate.id)
        .execute(pool)
        .await?;
    // Expiry is determined from the validity period even before status is updated.
    alerts.push(alert(pool, "expired-not-updated", now, -2).await?);
    let beyond_default = alert(pool, "beyond", now, 31).await?;
    let last_in_range = alert(pool, "last", now, 365).await?;
    alert(pool, "outside", now, 366).await?;
    issue(
        pool,
        "future.example.test",
        now + Duration::days(1),
        now + Duration::days(3),
    )
    .await?;
    let superseded = alert(pool, "superseded", now, 3).await?;
    sqlx::query("UPDATE issued_certificates SET status = 'superseded' WHERE id = $1")
        .bind(&superseded.certificate.id)
        .execute(pool)
        .await?;
    let revoked = alert(pool, "revoked", now, 3).await?;
    db::revoke_certificate(
        pool,
        RevokeCertificateParams {
            certificate_id: &revoked.certificate.id,
            reason: "Synthetic renewal alert acceptance",
        },
    )
    .await?;
    let listed = alert(pool, "revocation-record", now, 3).await?;
    sqlx::query(
        "INSERT INTO certificate_revocations (id, certificate_id, reason) VALUES ($1, $2, $3)",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(&listed.certificate.id)
    .bind("Synthetic revocation record")
    .execute(pool)
    .await?;
    super::certificates::seed(pool, Some(&f.org.organization), "organization.example.test").await?;
    super::certificates::seed(pool, Some(&f.org.same_tenant), "same-tenant.example.test").await?;
    super::certificates::seed(pool, Some(&f.org.foreign_tenant), "foreign.example.test").await?;
    Ok(Data {
        alerts,
        beyond_default,
        last_in_range,
    })
}
