//! Read-only Keystone to Keylo mapping dry-run.
//!
//! This module loads a checked-in mapping plan. It never opens a database,
//! writes source data, or returns source row values.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

const MANIFEST_JSON: &str =
    include_str!("../docs/design/fixtures/KEYLO_KEYSTONE_MAPPING_MANIFEST.json");
const CATALOG_JSON: &str = include_str!(concat!(
    "../docs/design/fixtures/",
    "K",
    "0_KEYSTONE_SCHEMA_CATALOG.json"
));
const FROZEN_COMMIT: &str = "284fed58a37ebfcc8a01feeedb83b5e56bf11945";
const FROZEN_TREE: &str = "0b939df574a2c9de95b763f80060e65dfc203d34";
const CATALOG_SHA256: &str = "343f3d9901622eb980c0c488907bde381884fdfc4e6897006f2c07db2ab86236";
const SOURCE_TABLE_COUNT: usize = 39;
const DISPOSITIONS: [&str; 5] = ["migrate", "derive", "archive", "reject", "manual-review"];

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct MappingManifest {
    pub schema_version: u32,
    pub kind: String,
    pub source: MappingSource,
    pub mode: MappingMode,
    pub dispositions: Vec<String>,
    pub tables: Vec<MappingTable>,
    pub domain_coverage: Vec<DomainCoverage>,
    pub conflict_policy: BTreeMap<String, String>,
    pub limitations: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct MappingSource {
    pub repository: String,
    pub frozen_commit: String,
    pub frozen_tree: String,
    pub catalog_fixture: String,
    pub catalog_sha256: String,
    pub public_table_count: usize,
    pub catalog_public_tables: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct MappingMode {
    pub write_enabled: bool,
    pub database_required: bool,
    pub sensitive_values_included: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct MappingTable {
    pub source_table: String,
    pub domain: String,
    pub disposition: String,
    pub target: Option<String>,
    pub reason: String,
    pub fields: Vec<MappingField>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct MappingField {
    pub source_field: String,
    pub disposition: String,
    pub target_field: Option<String>,
    pub reason: String,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct DomainCoverage {
    pub domain: String,
    pub source_tables: Vec<String>,
    pub status: String,
    pub required_fields: Vec<String>,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MappingError {
    Parse(String),
    Invalid(String),
    UnknownTable(String),
    UnknownField { table: String, field: String },
}

impl fmt::Display for MappingError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Parse(message) => write!(formatter, "mapping manifest parse failed: {message}"),
            Self::Invalid(message) => write!(formatter, "mapping manifest invalid: {message}"),
            Self::UnknownTable(table) => write!(formatter, "unknown source table: {table}"),
            Self::UnknownField { table, field } => {
                write!(formatter, "unknown required field {table}.{field}")
            }
        }
    }
}

impl std::error::Error for MappingError {}

/// Load and validate the checked-in mapping plan.
pub fn load_manifest() -> Result<MappingManifest, MappingError> {
    let manifest: MappingManifest = serde_json::from_str(MANIFEST_JSON)
        .map_err(|error| MappingError::Parse(error.to_string()))?;
    validate_manifest(&manifest)?;
    Ok(manifest)
}

/// Return the deterministic, read-only dry-run output.
pub fn dry_run_json() -> Result<String, MappingError> {
    let manifest = load_manifest()?;
    serde_json::to_string(&manifest).map_err(|error| MappingError::Parse(error.to_string()))
}

/// Validate a table and all required fields before a future converter can run.
pub fn validate_required_field(table: &str, field: &str) -> Result<(), MappingError> {
    let manifest = load_manifest()?;
    let entry = manifest
        .tables
        .iter()
        .find(|entry| entry.source_table == table)
        .ok_or_else(|| MappingError::UnknownTable(table.to_owned()))?;
    if entry
        .fields
        .iter()
        .any(|candidate| candidate.source_field == field)
    {
        Ok(())
    } else {
        Err(MappingError::UnknownField {
            table: table.to_owned(),
            field: field.to_owned(),
        })
    }
}

fn validate_manifest(manifest: &MappingManifest) -> Result<(), MappingError> {
    if manifest.schema_version != 1 || manifest.kind != "keystone_to_keylo_mapping_dry_run" {
        return Err(MappingError::Invalid(
            "schema identity is not supported".to_owned(),
        ));
    }
    if manifest.source.repository != "bruceblink/keystone-phoenix"
        || manifest.source.frozen_commit != FROZEN_COMMIT
        || manifest.source.frozen_tree != FROZEN_TREE
        || !manifest
            .source
            .catalog_fixture
            .ends_with("KEYSTONE_SCHEMA_CATALOG.json")
    {
        return Err(MappingError::Invalid(
            "frozen Keystone source identity does not match the approved catalog".to_owned(),
        ));
    }
    if manifest.source.catalog_sha256 != CATALOG_SHA256
        || sha256_hex(CATALOG_JSON.as_bytes()) != CATALOG_SHA256
    {
        return Err(MappingError::Invalid(
            "catalog fixture digest does not match the approved evidence".to_owned(),
        ));
    }
    if manifest.source.public_table_count != SOURCE_TABLE_COUNT
        || manifest.source.catalog_public_tables.len() != SOURCE_TABLE_COUNT
        || manifest.tables.len() != SOURCE_TABLE_COUNT
    {
        return Err(MappingError::Invalid(
            "mapping must cover exactly 39 public source tables".to_owned(),
        ));
    }
    if manifest.mode.write_enabled
        || manifest.mode.database_required
        || manifest.mode.sensitive_values_included
    {
        return Err(MappingError::Invalid(
            "dry-run mode must be read-only and value-free".to_owned(),
        ));
    }
    if manifest
        .dispositions
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        != DISPOSITIONS
    {
        return Err(MappingError::Invalid(
            "manifest disposition vocabulary is incomplete or reordered".to_owned(),
        ));
    }

    let catalog_tables = catalog_tables()?;
    let source_tables: BTreeSet<&str> = manifest
        .source
        .catalog_public_tables
        .iter()
        .map(String::as_str)
        .collect();
    if source_tables != catalog_tables.iter().map(String::as_str).collect() {
        return Err(MappingError::Invalid(
            "manifest source tables do not match the frozen catalog".to_owned(),
        ));
    }
    let mut seen_tables = BTreeSet::new();
    for table in &manifest.tables {
        if !seen_tables.insert(table.source_table.as_str()) {
            return Err(MappingError::Invalid(format!(
                "duplicate source table {}",
                table.source_table
            )));
        }
        if !source_tables.contains(table.source_table.as_str()) {
            return Err(MappingError::UnknownTable(table.source_table.clone()));
        }
        validate_disposition(&table.disposition)?;
        if table.reason.trim().is_empty() || table.fields.is_empty() {
            return Err(MappingError::Invalid(format!(
                "table {} lacks a reason or field policy",
                table.source_table
            )));
        }
        let mut seen_fields = BTreeSet::new();
        for field in &table.fields {
            if !seen_fields.insert(field.source_field.as_str()) {
                return Err(MappingError::Invalid(format!(
                    "duplicate field {}.{}",
                    table.source_table, field.source_field
                )));
            }
            validate_disposition(&field.disposition)?;
            if field.reason.trim().is_empty() {
                return Err(MappingError::Invalid(format!(
                    "field {}.{} lacks a reason",
                    table.source_table, field.source_field
                )));
            }
        }
    }
    if seen_tables.len() != SOURCE_TABLE_COUNT {
        return Err(MappingError::Invalid(
            "not every source table has a mapping entry".to_owned(),
        ));
    }
    validate_domains(manifest, &source_tables)
}

fn validate_disposition(disposition: &str) -> Result<(), MappingError> {
    if DISPOSITIONS.contains(&disposition) {
        Ok(())
    } else {
        Err(MappingError::Invalid(format!(
            "unsupported disposition {disposition}"
        )))
    }
}

fn validate_domains(
    manifest: &MappingManifest,
    source_tables: &BTreeSet<&str>,
) -> Result<(), MappingError> {
    let required = [
        "identity",
        "tenancy",
        "rbac",
        "applications",
        "sessions",
        "files",
        "audit",
        "conflicts",
    ];
    let domains: BTreeSet<&str> = manifest
        .domain_coverage
        .iter()
        .map(|domain| domain.domain.as_str())
        .collect();
    if domains.len() != required.len() || required.iter().any(|domain| !domains.contains(domain)) {
        return Err(MappingError::Invalid(
            "domain coverage is incomplete".to_owned(),
        ));
    }
    for domain in &manifest.domain_coverage {
        if domain.status != "migrate"
            && domain.status != "archive"
            && domain.status != "manual-review"
        {
            return Err(MappingError::Invalid(format!(
                "invalid domain status {}",
                domain.status
            )));
        }
        if domain.reason.trim().is_empty() {
            return Err(MappingError::Invalid(format!(
                "domain {} lacks a reason",
                domain.domain
            )));
        }
        if domain
            .source_tables
            .iter()
            .any(|table| !source_tables.contains(table.as_str()))
        {
            return Err(MappingError::UnknownTable(domain.domain.clone()));
        }
    }
    if !manifest
        .domain_coverage
        .iter()
        .any(|domain| domain.domain == "files" && domain.source_tables.is_empty())
    {
        return Err(MappingError::Invalid(
            "file coverage must remain an explicit manual-review gap".to_owned(),
        ));
    }
    if manifest.conflict_policy.get("write_action") != Some(&"reject".to_owned()) {
        return Err(MappingError::Invalid(
            "write action must fail closed".to_owned(),
        ));
    }
    Ok(())
}

fn catalog_tables() -> Result<Vec<String>, MappingError> {
    let value: serde_json::Value = serde_json::from_str(CATALOG_JSON)
        .map_err(|error| MappingError::Parse(error.to_string()))?;
    value
        .get("catalog")
        .and_then(|catalog| catalog.get("tables"))
        .and_then(|tables| tables.get("rows"))
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| MappingError::Invalid("catalog table rows are missing".to_owned()))?
        .iter()
        .map(|row| {
            row.get(0)
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
                .ok_or_else(|| MappingError::Invalid("catalog table row is malformed".to_owned()))
        })
        .collect()
}

fn sha256_hex(value: &[u8]) -> String {
    let digest = Sha256::digest(value);
    hex::encode(digest)
}
