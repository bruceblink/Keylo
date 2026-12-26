//! Apply a validated import and its audit in the worker's fenced transaction.

use super::super::{
    business_write::{self, BusinessEvent, BusinessScope},
    dictionary,
    dictionary_job_claim::{self as claims, JobClaim},
    file_store, import_csv,
    operations::{self, Claim, OperationContext, StoredResponse},
};
use anyhow::{ensure, Result};
use sha2::{Digest, Sha256};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

/// Return false when the caller must roll back an expired claim.
pub(super) async fn import(tx: &mut Transaction<'_, Postgres>, claim: &JobClaim) -> Result<bool> {
    let Some(file_id) = claim.file_id.as_deref() else {
        return super::fail(tx, claim, "invalid_import_file").await;
    };
    let Some((file, content)) = file_store::content(tx, &claim.organization, file_id).await? else {
        return super::fail(tx, claim, "invalid_import_file").await;
    };
    if file.media_type != "text/csv" || file.status != "ready" {
        return super::fail(tx, claim, "invalid_import_file").await;
    }
    let Ok(dictionary) = import_csv::decode(&content, &claim.code) else {
        return super::fail(tx, claim, "invalid_import_file").await;
    };
    let operation = Uuid::new_v4();
    let operation_id = operation.simple().to_string();
    let request_id = operation.to_string();
    let identity = serde_json::to_vec(&(&claim.id, &claim.code, claim.version, file_id))?;
    let fingerprint = hex::encode(Sha256::digest(identity));
    let context = OperationContext {
        operation_id: &operation_id,
        organization_id: Some(&claim.organization),
        actor_id: &claim.actor,
        permission: "organization.dictionaries.import",
        fingerprint: &fingerprint,
    };
    ensure!(
        matches!(operations::claim(tx, &context).await?, Claim::New),
        "could not reserve dictionary import operation"
    );
    let version = dictionary::replace(
        tx,
        BusinessScope::Organization(&claim.organization),
        &dictionary,
    )
    .await?;
    let response = StoredResponse {
        status: 200,
        body: serde_json::json!({
            "job_id": claim.id,
            "dictionary_code": claim.code,
            "applied_version": version
        }),
        etag: None,
    };
    let event = BusinessEvent {
        action: "dictionary.import",
        target_type: "dictionary",
        target_id: &claim.code,
        request_id: &request_id,
    };
    business_write::finish(tx, &context, &event, &response).await?;
    claims::finish(tx, claim, None, None, Some(version)).await
}
