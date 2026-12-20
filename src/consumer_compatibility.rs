//! Read-only inventory of external consumer compatibility boundaries.
//!
//! This module validates a checked-in matrix against the tracked consumer
//! manifest. It does not call external repositories, open a network client, or
//! claim that a deferred consumer is compatible.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;

const MATRIX_JSON: &str =
    include_str!("../docs/design/fixtures/KEYLO_CONSUMER_COMPATIBILITY_MATRIX.json");
const EXTERNAL_MANIFEST_JSON: &str =
    include_str!("../docs/design/fixtures/KEYLO_EXTERNAL_CONSUMER_MANIFEST.json");
const KEYLO_REPOSITORY: &str = "bruceblink/Keylo";
const KEYLO_SOURCE_COMMIT: &str = "ee6a832497b8e2eab6a613b30b427ce152bebe04";
const REQUIRED_CONSUMERS: [&str; 6] = [
    "keylo-setup-web",
    "keylo-oidc-samples",
    "keystone-admin-web",
    "keystone-native",
    "forgelab",
    "unknown-production-consumers",
];
const DECISIONS: [&str; 4] = ["continue", "adapter-required", "defer", "manual-review"];

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct CompatibilityMatrix {
    pub schema_version: u32,
    pub kind: String,
    pub entries: Vec<CompatibilityEntry>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct CompatibilityEntry {
    pub consumer: String,
    pub repository: String,
    pub source_commit: String,
    pub contracts: Vec<String>,
    pub evidence_level: String,
    pub decision: String,
    pub required_adapters: Vec<String>,
    pub unverified_boundaries: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompatibilityError {
    Parse(String),
    Invalid(String),
}

impl fmt::Display for CompatibilityError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Parse(message) => {
                write!(formatter, "compatibility matrix parse failed: {message}")
            }
            Self::Invalid(message) => write!(formatter, "compatibility matrix invalid: {message}"),
        }
    }
}

impl std::error::Error for CompatibilityError {}

#[derive(Debug, Deserialize)]
struct ExternalManifest {
    consumers: Vec<ExternalConsumer>,
}

#[derive(Debug, Deserialize)]
struct ExternalConsumer {
    id: String,
    repository: Option<String>,
    source_commit: Option<String>,
}

/// Load and validate the checked-in compatibility matrix.
pub fn load_matrix() -> Result<CompatibilityMatrix, CompatibilityError> {
    let matrix: CompatibilityMatrix = serde_json::from_str(MATRIX_JSON)
        .map_err(|error| CompatibilityError::Parse(error.to_string()))?;
    validate_matrix(&matrix)?;
    Ok(matrix)
}

/// Return deterministic JSON for read-only review tooling.
pub fn dry_run_json() -> Result<String, CompatibilityError> {
    let matrix = load_matrix()?;
    serde_json::to_string(&matrix).map_err(|error| CompatibilityError::Parse(error.to_string()))
}

fn validate_matrix(matrix: &CompatibilityMatrix) -> Result<(), CompatibilityError> {
    if matrix.schema_version != 1 || matrix.kind != "consumer_compatibility_matrix" {
        return Err(CompatibilityError::Invalid(
            "unsupported matrix identity".to_owned(),
        ));
    }
    let external = serde_json::from_str::<ExternalManifest>(EXTERNAL_MANIFEST_JSON)
        .map_err(|error| CompatibilityError::Parse(error.to_string()))?;
    let external_by_id = external
        .consumers
        .iter()
        .map(|consumer| (consumer.id.as_str(), consumer))
        .collect::<std::collections::BTreeMap<_, _>>();
    if external_by_id.len() != external.consumers.len() {
        return Err(CompatibilityError::Invalid(
            "external consumer manifest contains duplicate ids".to_owned(),
        ));
    }
    let mut seen = BTreeSet::new();
    for entry in &matrix.entries {
        if !seen.insert(entry.consumer.as_str()) {
            return Err(CompatibilityError::Invalid(format!(
                "duplicate compatibility entry {}",
                entry.consumer
            )));
        }
        let source = external_by_id.get(entry.consumer.as_str()).ok_or_else(|| {
            CompatibilityError::Invalid(format!("consumer is not tracked: {}", entry.consumer))
        })?;
        validate_entry(entry, source)?;
    }
    let required = REQUIRED_CONSUMERS.into_iter().collect::<BTreeSet<_>>();
    if seen != required || external_by_id.len() != REQUIRED_CONSUMERS.len() {
        return Err(CompatibilityError::Invalid(
            "compatibility matrix must cover exactly the tracked consumers".to_owned(),
        ));
    }
    Ok(())
}

fn validate_entry(
    entry: &CompatibilityEntry,
    source: &ExternalConsumer,
) -> Result<(), CompatibilityError> {
    if entry.contracts.is_empty()
        || entry.contracts.iter().any(|value| value.trim().is_empty())
        || entry.evidence_level.trim().is_empty()
        || entry
            .required_adapters
            .iter()
            .any(|value| value.trim().is_empty())
        || entry.unverified_boundaries.is_empty()
        || entry
            .unverified_boundaries
            .iter()
            .any(|value| value.trim().is_empty())
    {
        return Err(CompatibilityError::Invalid(format!(
            "{} has incomplete contract or boundary evidence",
            entry.consumer
        )));
    }
    if !DECISIONS.contains(&entry.decision.as_str()) {
        return Err(CompatibilityError::Invalid(format!(
            "{} has unsupported decision {}",
            entry.consumer, entry.decision
        )));
    }
    if entry.consumer == "unknown-production-consumers" {
        if entry.repository != "unknown"
            || entry.source_commit != "unknown"
            || entry.decision != "manual-review"
        {
            return Err(CompatibilityError::Invalid(
                "unknown production consumers require manual review and unknown source identity"
                    .to_owned(),
            ));
        }
        return Ok(());
    }
    if entry.repository != source.repository.as_deref().unwrap_or(KEYLO_REPOSITORY) {
        return Err(CompatibilityError::Invalid(format!(
            "{} repository does not match the tracked manifest",
            entry.consumer
        )));
    }
    if source.repository.is_some() && source.source_commit.as_deref() != Some(&entry.source_commit)
    {
        return Err(CompatibilityError::Invalid(format!(
            "{} source commit does not match the tracked manifest",
            entry.consumer
        )));
    }
    if entry.source_commit.len() != 40
        || !entry
            .source_commit
            .chars()
            .all(|character| character.is_ascii_hexdigit())
    {
        return Err(CompatibilityError::Invalid(format!(
            "{} source commit must be a 40-character hexadecimal reference",
            entry.consumer
        )));
    }
    if matches!(entry.consumer.as_str(), "keystone-admin-web" | "forgelab")
        && entry.decision != "defer"
    {
        return Err(CompatibilityError::Invalid(format!(
            "{} must remain deferred until its external integration is approved",
            entry.consumer
        )));
    }
    if source.repository.is_none() && entry.repository != KEYLO_REPOSITORY {
        return Err(CompatibilityError::Invalid(format!(
            "{} must use the Keylo repository identity",
            entry.consumer
        )));
    }
    if source.source_commit.is_none() && entry.source_commit != KEYLO_SOURCE_COMMIT {
        return Err(CompatibilityError::Invalid(format!(
            "{} must use the pinned Keylo source commit",
            entry.consumer
        )));
    }
    Ok(())
}
