//! Validate a stored CSV against the current organization dictionary.

use super::{
    dictionary::{self, Dictionary, DictionaryScope},
    file_store, import_csv,
    routes::{self, RequestId},
};
use anyhow::Result;
use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use serde::Serialize;
use serde_json::json;
use sqlx::{Postgres, Transaction};
use std::collections::HashMap;

pub(super) enum ImportProblem {
    NotFound,
    VersionConflict,
    InvalidFile(Option<usize>),
}

pub(super) struct ImportSource {
    pub current: Dictionary,
    pub incoming: Dictionary,
    pub version: i64,
}

/// The caller must check dictionary and file permissions in this transaction.
pub(super) async fn load(
    tx: &mut Transaction<'_, Postgres>,
    org: &str,
    code: &str,
    file: &str,
    version: &str,
) -> Result<Result<ImportSource, ImportProblem>> {
    let scope = DictionaryScope::Organization(org);
    let Some(current) = dictionary::load(tx, scope, code).await? else {
        return Ok(Err(ImportProblem::NotFound));
    };
    if dictionary::etag(scope, code, current.version) != version {
        return Ok(Err(ImportProblem::VersionConflict));
    }
    let Some((metadata, bytes)) = file_store::content(tx, org, file).await? else {
        return Ok(Err(ImportProblem::NotFound));
    };
    if metadata.status != "ready" || metadata.media_type != "text/csv" {
        return Ok(Err(ImportProblem::InvalidFile(None)));
    }
    let incoming = match import_csv::decode(&bytes, code) {
        Ok(value) => value,
        Err(error) => return Ok(Err(ImportProblem::InvalidFile(error.record))),
    };
    Ok(Ok(ImportSource {
        version: current.version,
        current: current.into_dictionary(),
        incoming,
    }))
}

#[derive(Serialize)]
struct Summary<'a> {
    name: &'a str,
    enabled: bool,
    is_public: bool,
    item_count: usize,
}

impl<'a> From<&'a Dictionary> for Summary<'a> {
    fn from(dictionary: &'a Dictionary) -> Self {
        Self {
            name: &dictionary.name,
            enabled: dictionary.enabled,
            is_public: dictionary.is_public,
            item_count: dictionary.items.len(),
        }
    }
}

#[derive(Serialize)]
pub(super) struct Preview<'a> {
    file_id: &'a str,
    dictionary_code: &'a str,
    current: Summary<'a>,
    incoming: Summary<'a>,
    added_items: usize,
    removed_items: usize,
    changed_items: usize,
    order_changed: bool,
}

/// Compare item values and the relative order of values present in both versions.
pub(super) fn preview<'a>(source: &'a ImportSource, file: &'a str) -> Preview<'a> {
    let current: HashMap<_, _> = source
        .current
        .items
        .iter()
        .map(|i| (i.value.as_str(), i))
        .collect();
    let incoming: HashMap<_, _> = source
        .incoming
        .items
        .iter()
        .map(|i| (i.value.as_str(), i))
        .collect();
    let changed_items = incoming
        .iter()
        .filter(|(value, item)| {
            current.get(*value).is_some_and(|previous| {
                previous.label != item.label
                    || previous.enabled != item.enabled
                    || previous.is_public != item.is_public
            })
        })
        .count();
    let current_order: Vec<_> = source
        .current
        .items
        .iter()
        .filter(|item| incoming.contains_key(item.value.as_str()))
        .map(|item| item.value.as_str())
        .collect();
    let incoming_order: Vec<_> = source
        .incoming
        .items
        .iter()
        .filter(|item| current.contains_key(item.value.as_str()))
        .map(|item| item.value.as_str())
        .collect();
    Preview {
        file_id: file,
        dictionary_code: &source.current.code,
        current: (&source.current).into(),
        incoming: (&source.incoming).into(),
        added_items: incoming
            .keys()
            .filter(|value| !current.contains_key(*value))
            .count(),
        removed_items: current
            .keys()
            .filter(|value| !incoming.contains_key(*value))
            .count(),
        changed_items,
        order_changed: current_order != incoming_order,
    }
}

pub(super) fn response(id: &RequestId, problem: ImportProblem) -> Response {
    match problem {
        ImportProblem::NotFound => super::organization_routes::not_found(id),
        ImportProblem::VersionConflict => routes::error(
            id,
            StatusCode::PRECONDITION_FAILED,
            "version_conflict",
            "字典已变化，请刷新。",
        ),
        ImportProblem::InvalidFile(record) => {
            let mut path = vec!["file_id".to_owned()];
            if let Some(record) = record {
                path.push(record.to_string());
            }
            (StatusCode::UNPROCESSABLE_ENTITY, Json(json!({
                "code": "invalid_import_file", "message": "请检查字典 CSV 文件。",
                "request_id": id.0,
                "issues": [{"path": path, "code": "invalid_import_file", "message": "CSV 记录无效。"}]
            }))).into_response()
        }
    }
}
