//! Invalid ACME certificate revocation metadata must fail database bindings.

use super::*;
use uuid::Uuid;

pub(super) async fn verify_invalid_bindings(
    pool: &PgPool,
    setup: &DomainSetup,
    account_id: &str,
    certificate: &PrivateAcmeCertificateMetadata,
    other_order_id: &str,
) -> Result<()> {
    let binding = Binding::from_certificate(setup, account_id, certificate);
    let mut wrong = binding.clone();
    wrong.order_id = other_order_id.to_owned();
    reject_binding(pool, wrong).await?;
    let mut wrong = binding.clone();
    wrong.trust_domain_id = "wrong-trust-domain".to_owned();
    reject_binding(pool, wrong).await?;
    let mut wrong = binding.clone();
    wrong.account_id = "wrong-account".to_owned();
    reject_binding(pool, wrong).await?;
    let mut wrong = binding.clone();
    wrong.issuer_provider_id = "wrong-provider".to_owned();
    reject_binding(pool, wrong).await?;
    let mut wrong = binding.clone();
    wrong.issuer_root_sha256 = certificate_identity::different_digest(&binding.issuer_root_sha256);
    reject_binding(pool, wrong).await?;
    let mut wrong = binding.clone();
    wrong.certificate_sha256 = certificate_identity::different_digest(&binding.certificate_sha256);
    reject_binding(pool, wrong).await?;
    let mut wrong = binding.clone();
    wrong.serial_number = "wrong-serial".to_owned();
    reject_binding(pool, wrong).await?;
    let mut wrong = binding;
    wrong.tenant_id = None;
    wrong.organization_id = None;
    reject_binding(pool, wrong).await
}

#[derive(Clone)]
struct Binding {
    tenant_id: Option<String>,
    organization_id: Option<String>,
    trust_domain_id: String,
    account_id: String,
    order_id: String,
    admission_id: String,
    issuer_provider_id: String,
    issuer_root_sha256: String,
    certificate_sha256: String,
    serial_number: String,
}

impl Binding {
    fn from_certificate(
        setup: &DomainSetup,
        account_id: &str,
        certificate: &PrivateAcmeCertificateMetadata,
    ) -> Self {
        Self {
            tenant_id: certificate.tenant_id.clone(),
            organization_id: certificate.organization_id.clone(),
            trust_domain_id: setup.trust_domain_id.clone(),
            account_id: account_id.to_owned(),
            order_id: certificate.order_id.clone(),
            admission_id: certificate.admission_id.clone(),
            issuer_provider_id: certificate.issuer_provider_id.clone(),
            issuer_root_sha256: certificate.issuer_root_sha256.clone(),
            certificate_sha256: certificate.certificate_sha256.clone(),
            serial_number: certificate.serial_number.clone(),
        }
    }
}

async fn reject_binding(pool: &PgPool, binding: Binding) -> Result<()> {
    let result = sqlx::query(
        "INSERT INTO private_acme_certificate_revocations
         (id, tenant_id, organization_id, trust_domain_id, account_id, order_id,
          admission_id, issuer_provider_id, issuer_root_sha256, certificate_sha256,
          serial_number, reason)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, 'keyCompromise')",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(binding.tenant_id)
    .bind(binding.organization_id)
    .bind(binding.trust_domain_id)
    .bind(binding.account_id)
    .bind(binding.order_id)
    .bind(binding.admission_id)
    .bind(binding.issuer_provider_id)
    .bind(binding.issuer_root_sha256)
    .bind(binding.certificate_sha256)
    .bind(binding.serial_number)
    .execute(pool)
    .await;
    ensure!(
        result.is_err(),
        "invalid ACME revocation binding was accepted"
    );
    Ok(())
}
