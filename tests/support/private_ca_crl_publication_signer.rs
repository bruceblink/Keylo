//! Prepare signed test CRLs and return them through the protected IPC boundary.

use std::collections::HashMap;

use anyhow::Result;
use keylo::{
    private_ca_crl_artifact::verify_private_ca_crl_artifact_with_issuer,
    private_ca_crl_publication::prepare_issuer_crl_snapshot,
    private_ca_crl_signer::CrlSignerResult,
    private_ca_crl_signer_ipc::{
        CrlSignerIpcError, CrlSignerIpcRequest, CrlSignerIpcResponder, CrlSignerIpcResponse,
    },
};
use sha2::{Digest, Sha256};

use super::CaFixture;

pub(super) struct Responder(pub(super) HashMap<String, CrlSignerIpcResponse>);

impl CrlSignerIpcResponder for Responder {
    fn respond(
        &self,
        request: &CrlSignerIpcRequest,
    ) -> Result<CrlSignerIpcResponse, CrlSignerIpcError> {
        let response = request
            .issuer_provider_id()
            .and_then(|id| self.0.get(id))
            .ok_or(CrlSignerIpcError::Responder("issuer_missing"))?;
        if request.snapshot_sha256() != response.signer_result().snapshot_sha256() {
            return Err(CrlSignerIpcError::Responder("snapshot_mismatch"));
        }
        Ok(response.clone())
    }
}

pub(super) async fn response(
    pool: &sqlx::PgPool,
    ca: &CaFixture,
    domain: &str,
    provider: &str,
    name: &str,
) -> Result<CrlSignerIpcResponse> {
    let snapshot = prepare_issuer_crl_snapshot(pool, domain, provider).await?;
    let crl = ca.crl(name)?;
    let issuer = ca.bytes(&format!("{name}.der"))?;
    let root = ca.bytes("root.der")?;
    let artifact = verify_private_ca_crl_artifact_with_issuer(&crl, &issuer, &snapshot)?;
    let result = CrlSignerResult::new(
        artifact.artifact_sha256(),
        artifact.snapshot_sha256(),
        &hex::encode(Sha256::digest(&issuer)),
        artifact.snapshot_entry_count(),
        artifact.metadata().clone(),
    )?;
    Ok(CrlSignerIpcResponse::new_with_root(
        crl, issuer, root, result,
    )?)
}
