use super::{business::BusinessFixture, http};
use anyhow::{ensure, Result};
use chrono::{Duration, Utc};
use keylo::{
    db,
    models::{
        CreateCertificateOrderParams, CreateCertificateProfileParams, CreateEnrollmentParams,
        CreateTrustDomainParams, IssuedCertificate, RecordCertificateParams,
        RevokeCertificateParams,
    },
};
use serde_json::json;
use sqlx::PgPool;
use uuid::Uuid;

const PATH: &str = "/api/v1/platform/certificates";
const ROLE: &str = super::business::PLATFORM_ADMIN;
const PERMISSION: &str = "keylo-console-platform-certificates-read";

pub(super) async fn seed(
    pool: &PgPool,
    organization: Option<&str>,
    name: &str,
) -> Result<IssuedCertificate> {
    let domain = db::create_trust_domain(
        pool,
        CreateTrustDomainParams {
            organization_id: organization,
            name,
        },
    )
    .await?;
    let profile = db::create_certificate_profile(
        pool,
        CreateCertificateProfileParams {
            trust_domain_id: &domain.id,
            name: "inventory",
            version: 1,
            profile_type: "server",
        },
    )
    .await?;
    db::activate_certificate_profile(pool, &profile.id).await?;
    let serial = Uuid::new_v4().simple().to_string();
    let digest = format!("{serial}{serial}");
    let enrollment = db::create_enrollment(
        pool,
        CreateEnrollmentParams {
            trust_domain_id: &domain.id,
            profile_id: &profile.id,
            issuer_provider_id: None,
            subject: name,
            idempotency_key: &serial,
        },
    )
    .await?;
    let order = db::create_certificate_order(
        pool,
        CreateCertificateOrderParams {
            enrollment_id: &enrollment.id,
            request_digest: &digest,
            idempotency_key: &serial,
        },
    )
    .await?;
    let now = Utc::now().naive_utc();
    db::record_issued_certificate(
        pool,
        RecordCertificateParams {
            order_id: &order.id,
            serial_number: &serial,
            certificate_sha256: &digest,
            subject: name,
            not_before: now - Duration::hours(1),
            not_after: now + Duration::days(30),
        },
    )
    .await
}

pub(crate) async fn check(f: &BusinessFixture) -> Result<()> {
    let issued = seed(&f.org.admin, None, "global.example.test").await?;
    let revoked = seed(&f.org.admin, None, "revoked.example.test").await?;
    seed(
        &f.org.admin,
        Some(&f.org.organization),
        "organization.example.test",
    )
    .await?;
    db::revoke_certificate(
        &f.org.admin,
        RevokeCertificateParams {
            certificate_id: &revoked.id,
            reason: "directory acceptance fixture",
        },
    )
    .await?;

    http::expect(
        &http::anonymous_get(&f.org.router, PATH).await?,
        401,
        Some("unauthenticated"),
    )?;
    http::expect(
        &f.org.browser.get(&f.org.router, PATH).await?,
        403,
        Some("permission_denied"),
    )?;
    let first = f
        .platform
        .get(&f.org.router, &format!("{PATH}?page_size=1"))
        .await?;
    http::expect(&first, 200, None)?;
    ensure!(first.body["pagination"] == json!({"page":1,"page_size":1,"total":2,"total_pages":2}));
    ensure!(
        first.body["items"][0]
            == json!({
                "id":revoked.id, "serial_number":revoked.serial_number, "subject":"revoked.example.test",
                "trust_domain":"revoked.example.test", "status":"revoked", "not_before":revoked.not_before.and_utc(),
                "not_after":revoked.not_after.and_utc()
            })
    );
    let second = f
        .platform
        .get(&f.org.router, &format!("{PATH}?page=2&page_size=1"))
        .await?;
    http::expect(&second, 200, None)?;
    ensure!(second.body["items"][0]["id"] == issued.id);
    let filtered = f
        .platform
        .get(&f.org.router, &format!("{PATH}?status=issued"))
        .await?;
    http::expect(&filtered, 200, None)?;
    ensure!(
        filtered.body["pagination"]["total"] == 1 && filtered.body["items"][0]["id"] == issued.id
    );
    for query in [
        "status=unknown",
        "status=issued&status=revoked",
        "tenant_id=foreign",
        "page_size=101",
    ] {
        http::expect(
            &f.platform
                .get(&f.org.router, &format!("{PATH}?{query}"))
                .await?,
            400,
            Some("validation_failed"),
        )?;
    }
    ensure!(db::revoke_permission_from_role(&f.org.admin, ROLE, PERMISSION).await?);
    http::expect(
        &f.platform.get(&f.org.router, PATH).await?,
        403,
        Some("permission_denied"),
    )?;
    db::assign_permission_to_role(&f.org.admin, ROLE, PERMISSION).await?;
    http::expect(&f.platform.get(&f.org.router, PATH).await?, 200, None)?;
    Ok(())
}
