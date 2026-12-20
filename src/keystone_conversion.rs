//! Synthetic, read-only Keystone to Keylo conversion planning.
//!
//! The planner consumes synthetic rows and explicit mappings only. It does not
//! connect to a database, write rows, or expose source values in its report.

use crate::keystone_mapping::{load_manifest, MappingError, MappingTable};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

pub type SourceRow = BTreeMap<String, Value>;

#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
pub struct ConversionInput {
    pub rows: BTreeMap<String, Vec<SourceRow>>,
    #[serde(default)]
    pub tenant_map: BTreeMap<String, String>,
    #[serde(default)]
    pub organization_map: BTreeMap<String, String>,
    #[serde(default)]
    pub id_map: BTreeMap<String, String>,
    #[serde(default)]
    pub target_collisions: BTreeSet<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct ConversionReport {
    pub write_enabled: bool,
    pub rows: Vec<ConversionRow>,
    pub action_counts: BTreeMap<String, usize>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct ConversionRow {
    pub source_table: String,
    pub row_key: String,
    pub disposition: String,
    pub action: String,
    pub target: Option<String>,
    pub reason: String,
    pub conflict_code: Option<String>,
    pub planned_fields: Vec<String>,
    pub planned_field_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConversionError {
    Manifest(String),
    UnknownTable(String),
    InvalidInput(String),
}

impl fmt::Display for ConversionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Manifest(message) => write!(formatter, "conversion manifest error: {message}"),
            Self::UnknownTable(table) => write!(formatter, "unknown source table: {table}"),
            Self::InvalidInput(message) => write!(formatter, "conversion input invalid: {message}"),
        }
    }
}

impl std::error::Error for ConversionError {}

const MANUAL_REVIEW_TABLES: [&str; 5] = [
    "sys_user",
    "sys_dept",
    "sys_user_mfa",
    "sys_api_key",
    "sys_service_subject",
];

const MIGRATABLE_TABLES: [&str; 7] = [
    "sys_config",
    "sys_dict_type",
    "sys_dict_data",
    "sys_notice",
    "sys_permission",
    "sys_post",
    "sys_role",
];

/// Plan a synthetic conversion without opening a database or writing data.
pub fn dry_run(input: &ConversionInput) -> Result<ConversionReport, ConversionError> {
    let manifest = load_manifest().map_err(manifest_error)?;
    let table_index: BTreeMap<&str, &MappingTable> = manifest
        .tables
        .iter()
        .map(|table| (table.source_table.as_str(), table))
        .collect();
    for table in input.rows.keys() {
        if !table_index.contains_key(table.as_str()) {
            return Err(ConversionError::UnknownTable(table.clone()));
        }
    }

    let mut report_rows = Vec::new();
    for (table_name, rows) in &input.rows {
        let table = table_index
            .get(table_name.as_str())
            .expect("table index was validated above");
        let mut indexed = rows
            .iter()
            .enumerate()
            .map(|(index, row)| (row_key(table_name, row, index), row))
            .collect::<Vec<_>>();
        indexed.sort_by(|left, right| left.0.cmp(&right.0));
        let mut seen_targets = BTreeSet::new();
        for (key, row) in indexed {
            report_rows.push(plan_row(table, &key, row, input, &mut seen_targets));
        }
    }

    let mut action_counts = BTreeMap::new();
    for row in &report_rows {
        *action_counts.entry(row.action.clone()).or_insert(0) += 1;
    }
    Ok(ConversionReport {
        write_enabled: false,
        rows: report_rows,
        action_counts,
    })
}

pub fn dry_run_json(input: &ConversionInput) -> Result<String, ConversionError> {
    let report = dry_run(input)?;
    serde_json::to_string(&report).map_err(|error| ConversionError::InvalidInput(error.to_string()))
}

fn plan_row(
    table: &MappingTable,
    row_key: &str,
    row: &SourceRow,
    input: &ConversionInput,
    seen_targets: &mut BTreeSet<String>,
) -> ConversionRow {
    if table.disposition == "reject" {
        return planned_row(
            table,
            row_key,
            "reject",
            "unsupported_source_behavior",
            "Source behavior is rejected; no value is copied.",
            Vec::new(),
        );
    }
    if table.disposition == "archive" {
        return planned_row(
            table,
            row_key,
            "archive",
            "archive_only",
            "Source state is retained as archive material; active credentials are not reused.",
            Vec::new(),
        );
    }
    if MANUAL_REVIEW_TABLES.contains(&table.source_table.as_str())
        || table.disposition == "manual-review"
    {
        return planned_row(
            table,
            row_key,
            "manual_review",
            "manual_review_required",
            "Identity, credential, tenant, or compatibility semantics require manual review; sensitive values are redacted.",
            Vec::new(),
        );
    }
    if requires_tenant(table) && !input.tenant_map.contains_key(row_key) {
        return blocked_row(table, row_key, "missing_tenant_mapping");
    }
    if let Some(reference) = missing_reference(table, row, input) {
        return blocked_row_with_reason(table, row_key, "missing_reference", &reference);
    }
    if table.disposition == "derive" {
        return planned_row(
            table,
            row_key,
            "planned_derive",
            "derived_relation",
            "Relationship IDs resolve through the explicit ID mapping; no source value is copied.",
            planned_fields(table, row),
        );
    }
    if MIGRATABLE_TABLES.contains(&table.source_table.as_str()) {
        return plan_migratable(table, row_key, row, input, seen_targets);
    }
    blocked_row_with_reason(
        table,
        row_key,
        "unsupported_disposition",
        "The manifest does not permit an automatic conversion for this table.",
    )
}

fn plan_migratable(
    table: &MappingTable,
    row_key: &str,
    row: &SourceRow,
    input: &ConversionInput,
    seen_targets: &mut BTreeSet<String>,
) -> ConversionRow {
    let required = required_fields(table.source_table.as_str());
    if let Some(field) = required.iter().find(|field| !has_value(row, field)) {
        return blocked_row_with_reason(
            table,
            row_key,
            "missing_required_field",
            &format!("Required field {field} is missing; no value is copied."),
        );
    }
    let Some(unique_key) = unique_key(table.source_table.as_str(), row) else {
        return blocked_row(table, row_key, "missing_unique_key");
    };
    let target = table.target.clone().unwrap_or_default();
    let collision_key = format!("{target}:{unique_key}");
    if input.target_collisions.contains(&collision_key) || !seen_targets.insert(collision_key) {
        return blocked_row(table, row_key, "duplicate_target");
    }
    planned_row(
        table,
        row_key,
        "planned_migrate",
        "safe_migrate",
        "Required fields, status, tenant mapping, and target uniqueness passed; values remain in the source dry-run input.",
        planned_fields(table, row),
    )
}

fn planned_row(
    table: &MappingTable,
    row_key: &str,
    action: &str,
    conflict_code: &str,
    reason: &str,
    planned_fields: Vec<String>,
) -> ConversionRow {
    ConversionRow {
        source_table: table.source_table.clone(),
        row_key: row_key.to_owned(),
        disposition: table.disposition.clone(),
        action: action.to_owned(),
        target: table.target.clone(),
        reason: reason.to_owned(),
        conflict_code: Some(conflict_code.to_owned()),
        planned_field_count: planned_fields.len(),
        planned_fields,
    }
}

fn blocked_row(table: &MappingTable, row_key: &str, conflict_code: &str) -> ConversionRow {
    blocked_row_with_reason(
        table,
        row_key,
        conflict_code,
        "The row is blocked and no write plan is produced.",
    )
}

fn blocked_row_with_reason(
    table: &MappingTable,
    row_key: &str,
    conflict_code: &str,
    reason: &str,
) -> ConversionRow {
    planned_row(table, row_key, "blocked", conflict_code, reason, Vec::new())
}

fn planned_fields(table: &MappingTable, row: &SourceRow) -> Vec<String> {
    table
        .fields
        .iter()
        .filter(|field| field.disposition == "migrate" && row.contains_key(&field.source_field))
        .filter_map(|field| field.target_field.clone())
        .collect()
}

fn requires_tenant(table: &MappingTable) -> bool {
    table.disposition == "migrate" || table.disposition == "derive"
}

fn missing_reference(
    table: &MappingTable,
    row: &SourceRow,
    input: &ConversionInput,
) -> Option<String> {
    if table.disposition != "derive" {
        return None;
    }
    table.fields.iter().find_map(|field| {
        if !field.source_field.ends_with("_id") {
            return None;
        }
        let value = row.get(&field.source_field).and_then(Value::as_str)?;
        if input.id_map.contains_key(value) {
            None
        } else {
            Some(format!(
                "Reference {} is not present in the explicit ID mapping; the value is redacted.",
                field.source_field
            ))
        }
    })
}

fn has_value(row: &SourceRow, field: &str) -> bool {
    row.get(field)
        .is_some_and(|value| !value.is_null() && !value.as_str().is_some_and(str::is_empty))
}

fn required_fields(table: &str) -> &'static [&'static str] {
    match table {
        "sys_config" => &["config_key", "config_value"],
        "sys_dict_type" => &["dict_name", "dict_type", "status"],
        "sys_dict_data" => &["dict_type", "dict_label", "dict_value", "status"],
        "sys_notice" => &["notice_title", "notice_type", "notice_content", "status"],
        "sys_permission" => &["permission", "resource", "domain", "action", "status"],
        "sys_post" => &["post_name", "status"],
        "sys_role" => &["role_name", "role_key", "status"],
        _ => &[],
    }
}

fn unique_key(table: &str, row: &SourceRow) -> Option<String> {
    let fields: &[&str] = match table {
        "sys_config" => &["config_key"],
        "sys_dict_type" => &["dict_type"],
        "sys_dict_data" => &["dict_type", "dict_value"],
        "sys_notice" => &["notice_title"],
        "sys_permission" => &["permission", "resource", "action"],
        "sys_post" => &["post_name"],
        "sys_role" => &["role_key"],
        _ => return None,
    };
    let values = fields
        .iter()
        .map(|field| row.get(*field).and_then(value_key))
        .collect::<Option<Vec<_>>>()?;
    Some(values.join("|"))
}

fn row_key(table: &str, row: &SourceRow, index: usize) -> String {
    const SAFE_ID_FIELDS: [&str; 12] = [
        "id",
        "config_id",
        "dict_id",
        "dict_code",
        "notice_id",
        "permission_id",
        "post_id",
        "role_id",
        "user_id",
        "dept_id",
        "job_id",
        "session_id",
    ];
    SAFE_ID_FIELDS
        .iter()
        .find_map(|field| {
            row.get(*field)
                .and_then(value_key)
                .map(|value| format!("{table}:{value}"))
        })
        .unwrap_or_else(|| format!("{table}:row-{index:04}"))
}

fn value_key(value: &Value) -> Option<String> {
    match value {
        Value::String(value) if !value.is_empty() => Some(value.clone()),
        Value::Number(value) => Some(value.to_string()),
        Value::Bool(value) => Some(value.to_string()),
        _ => None,
    }
}

fn manifest_error(error: MappingError) -> ConversionError {
    ConversionError::Manifest(error.to_string())
}
