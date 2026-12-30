//! Produce public client views and strong versions without credential material.

use super::application_store::ApplicationDetail;
use crate::models::ApplicationOidcClient;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

pub(super) struct Snapshot {
    pub body: Value,
    pub etag: String,
}

/// The application version also invalidates an unbound or bound client view.
pub(super) fn snapshot(
    org: &str,
    app: &ApplicationDetail,
    client: Option<&ApplicationOidcClient>,
) -> Snapshot {
    let body = json!({"client": client.map(public_client)});
    let version = client.map(|client| client.console_version);
    let bytes = serde_json::to_vec(&(org, app.etag(org), version, &body))
        .expect("public client fields serialize");
    Snapshot {
        body,
        etag: format!("\"{}\"", hex::encode(Sha256::digest(bytes))),
    }
}

fn public_client(client: &ApplicationOidcClient) -> Value {
    json!({
        "id": client.id,
        "client_id": client.client_id,
        "name": client.name,
        "description": client.description,
        "client_type": client.client_type,
        "redirect_uris": client.redirect_uris,
        "grant_types": client.grant_types,
        "scopes": client.scopes,
        "active": client.active,
        "scope_kind": client.scope_kind,
        "organization_id": client.organization_id,
        "application_id": client.application_id
    })
}
