//! Read the fixed product catalog and preserve organization versions on reset.

use super::{business_write::BusinessScope, parameter_input::ParameterKey};
use anyhow::Result;
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use sqlx::{FromRow, Postgres, Transaction};

#[derive(FromRow)]
struct PlatformRow {
    value: Value,
    overridable: bool,
    version: i64,
}

pub(super) struct ParameterState {
    pub key: ParameterKey,
    pub default_value: Value,
    pub overridable: bool,
    pub platform_version: i64,
    pub organization_value: Option<Value>,
    pub organization_version: i64,
}

#[derive(Serialize)]
pub(super) struct ParameterView {
    pub key: &'static str,
    pub value_type: &'static str,
    pub value: Value,
    pub default_value: Value,
    pub overridable: bool,
    pub overridden: bool,
}

impl ParameterState {
    pub fn view(&self) -> ParameterView {
        let override_value = self
            .organization_value
            .as_ref()
            .filter(|_| self.overridable);
        ParameterView {
            key: self.key.name(),
            value_type: self.key.value_type(),
            value: override_value.unwrap_or(&self.default_value).clone(),
            default_value: self.default_value.clone(),
            overridable: self.overridable,
            overridden: override_value.is_some(),
        }
    }

    pub fn etag(&self, organization: Option<&str>) -> String {
        let bytes = serde_json::to_vec(&(
            "parameter",
            organization,
            self.key.name(),
            self.platform_version,
            self.organization_version,
        ))
        .expect("parameter identity serializes");
        format!("\"{}\"", hex::encode(Sha256::digest(bytes)))
    }
}

#[derive(Clone, Copy)]
pub(super) enum ParameterLock {
    None,
    Shared,
    Exclusive,
}

/// A shared platform row lock keeps override rules stable until the write commits.
pub(super) async fn load(
    tx: &mut Transaction<'_, Postgres>,
    scope: BusinessScope<'_>,
    key: ParameterKey,
    lock: ParameterLock,
) -> Result<Option<ParameterState>> {
    let sql = match lock {
        ParameterLock::None => "SELECT value, overridable, version FROM console_platform_parameters WHERE key = $1",
        ParameterLock::Shared => "SELECT value, overridable, version FROM console_platform_parameters WHERE key = $1 FOR SHARE",
        ParameterLock::Exclusive => "SELECT value, overridable, version FROM console_platform_parameters WHERE key = $1 FOR UPDATE",
    };
    let Some(row): Option<PlatformRow> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(key.name())
        .fetch_optional(&mut **tx)
        .await?
    else {
        return Ok(None);
    };
    let (organization_value, organization_version) = match scope {
        BusinessScope::Platform => (None, 0),
        BusinessScope::Organization(org) => {
            let row: Option<(Option<Value>, i64)> = sqlx::query_as(
                "SELECT value, version FROM console_organization_parameter_values
                 WHERE organization_id = $1 AND key = $2 AND tenant_id = current_setting('keylo.tenant_id')",
            ).bind(org).bind(key.name()).fetch_optional(&mut **tx).await?;
            row.unwrap_or((None, 0))
        }
    };
    Ok(Some(ParameterState {
        key,
        default_value: row.value,
        overridable: row.overridable,
        platform_version: row.version,
        organization_value,
        organization_version,
    }))
}

#[derive(FromRow)]
struct CatalogRow {
    key: String,
    value: Value,
    overridable: bool,
    platform_version: i64,
    organization_value: Option<Value>,
    organization_version: i64,
}

/// Read the entire fixed catalog in one bounded, ordered query.
pub(super) async fn catalog(
    tx: &mut Transaction<'_, Postgres>,
    scope: BusinessScope<'_>,
) -> Result<Vec<ParameterState>> {
    let rows: Vec<CatalogRow> = match scope {
        BusinessScope::Platform => sqlx::query_as(
            "SELECT key, value, overridable, version AS platform_version,
                    NULL::jsonb AS organization_value, 0::bigint AS organization_version
             FROM console_platform_parameters
             WHERE key IN ('workbench.announcement_limit', 'workbench.show_activity', 'workbench.welcome_message')
             ORDER BY key",
        ).fetch_all(&mut **tx).await?,
        BusinessScope::Organization(org) => sqlx::query_as(
            "SELECT p.key, p.value, p.overridable, p.version AS platform_version,
                    o.value AS organization_value, COALESCE(o.version, 0)::bigint AS organization_version
             FROM console_platform_parameters p
             LEFT JOIN console_organization_parameter_values o ON o.key = p.key
                 AND o.organization_id = $1 AND o.tenant_id = current_setting('keylo.tenant_id')
             WHERE p.key IN ('workbench.announcement_limit', 'workbench.show_activity', 'workbench.welcome_message')
             ORDER BY p.key",
        ).bind(org).fetch_all(&mut **tx).await?,
    };
    anyhow::ensure!(
        rows.len() == ParameterKey::ALL.len(),
        "product parameter catalog is incomplete"
    );
    rows.into_iter()
        .zip(ParameterKey::ALL)
        .map(|(row, key)| {
            anyhow::ensure!(
                row.key == key.name(),
                "product parameter catalog is inconsistent"
            );
            Ok(ParameterState {
                key,
                default_value: row.value,
                overridable: row.overridable,
                platform_version: row.platform_version,
                organization_value: row.organization_value,
                organization_version: row.organization_version,
            })
        })
        .collect()
}

/// Read effective values inside an already authorized organization transaction.
pub(super) async fn effective_values(
    tx: &mut Transaction<'_, Postgres>,
    org: &str,
) -> Result<Vec<ParameterView>> {
    Ok(catalog(tx, BusinessScope::Organization(org))
        .await?
        .iter()
        .map(ParameterState::view)
        .collect())
}

pub(super) async fn update_platform(
    tx: &mut Transaction<'_, Postgres>,
    key: ParameterKey,
    value: &Value,
    overridable: bool,
) -> Result<()> {
    sqlx::query("UPDATE console_platform_parameters SET value = $2, overridable = $3, version = version + 1 WHERE key = $1")
        .bind(key.name()).bind(value).bind(overridable).execute(&mut **tx).await?;
    Ok(())
}

/// A reset stores NULL and increments the version, preventing old ETags from matching.
pub(super) async fn update_organization(
    tx: &mut Transaction<'_, Postgres>,
    org: &str,
    key: ParameterKey,
    value: Option<&Value>,
) -> Result<()> {
    sqlx::query("INSERT INTO console_organization_parameter_values (tenant_id, organization_id, key, value, version)
        VALUES (current_setting('keylo.tenant_id'), $1, $2, $3, 1)
        ON CONFLICT (organization_id, key) DO UPDATE SET value = EXCLUDED.value,
        version = console_organization_parameter_values.version + 1")
        .bind(org).bind(key.name()).bind(value).execute(&mut **tx).await?;
    Ok(())
}

#[cfg(test)]
#[path = "parameter_store_tests.rs"]
mod tests;
