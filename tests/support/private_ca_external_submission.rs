use chrono::NaiveDateTime;
use keylo::{
    models::IssuedCertificate,
    private_ca_external_issuance::{
        submit_external_certificate_issuance_from_der, ExternalCertificateIssuanceError,
        ExternalCertificateIssuanceInput,
    },
    private_ca_policy::CertificateRequestPolicy,
    private_ca_signer::{CertificateSignRequest, CertificateSignResult},
};
use sqlx::PgPool;
use x509_parser::prelude::ASN1Time;

pub struct ComposedIssuance<'a> {
    pub sign_request: &'a CertificateSignRequest,
    pub policy: &'a CertificateRequestPolicy,
    pub csr_der: &'a [u8],
    pub chain: &'a [&'a [u8]],
    pub signed: &'a CertificateSignResult,
    pub not_before: NaiveDateTime,
    pub not_after: NaiveDateTime,
}

pub async fn submit_composed_issuance(
    pool: &PgPool,
    input: &ComposedIssuance<'_>,
) -> Result<IssuedCertificate, ExternalCertificateIssuanceError> {
    let input = ExternalCertificateIssuanceInput {
        sign_request: input.sign_request,
        policy: input.policy,
        expected_spiffe_uri: None,
        csr_der: input.csr_der,
        chain: input.chain,
        signed: input.signed,
        at: ASN1Time::now(),
        not_before: input.not_before,
        not_after: input.not_after,
    };
    submit_external_certificate_issuance_from_der(pool, &input).await
}
