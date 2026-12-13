//! Explicit maintenance operation for legacy OAuth provider credentials.
//! Never called by application startup or an HTTP handler.

use crate::provider_credentials::{
    ProviderCredentialDomain::LegacyOAuth, ProviderKeyring, MAX_ENVELOPE_BYTES,
    MAX_PROVIDER_ID_BYTES, MAX_SECRET_BYTES,
};
use serde::Serialize;
use sqlx::{PgPool, Postgres, Transaction};
use std::{fmt, time::Duration};

const MAX_PROVIDERS: i64 = 1024;
const LEGACY: &str = "plaintext-v0";
const ENCRYPTED: &str = "aes-256-gcm-v1";
const OPERATION_TIMEOUT: Duration = Duration::from_secs(90);

/// Only aggregate, noncredential data may cross the maintenance boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ProviderMigrationSnapshot {
    pub legacy: u64,
    pub encrypted: u64,
    pub encryption_required: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ProviderMigrationReport {
    pub before: ProviderMigrationSnapshot,
    pub after: ProviderMigrationSnapshot,
    pub migrated: u64,
    pub applied: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderMigrationMode {
    Check,
    Apply { expected: ProviderMigrationSnapshot },
}

/// Rotation reports only aggregate counts, never individual IDs or values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProviderRotationSnapshot {
    pub active_key_id: String,
    pub active: u64,
    pub retained: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProviderRotationReport {
    pub before: ProviderRotationSnapshot,
    pub after: ProviderRotationSnapshot,
    pub rotated: u64,
    pub applied: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProviderRotationMode {
    Check,
    Apply { expected: ProviderRotationSnapshot },
}

enum Operation {
    Migration(ProviderMigrationMode),
    Rotation(ProviderRotationMode),
}

impl Operation {
    fn read_only(&self) -> bool {
        matches!(
            self,
            Self::Migration(ProviderMigrationMode::Check)
                | Self::Rotation(ProviderRotationMode::Check)
        )
    }
}

enum OperationReport {
    Migration(ProviderMigrationReport),
    Rotation(ProviderRotationReport),
}

// Do not wrap a driver, parser, or crypto error carrying values or SQL details.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderMigrationError {
    InvalidTarget,
    TargetMismatch,
    DatabaseUnavailable,
    LedgerMismatch,
    BusyOrUnsafeSchema,
    MissingPolicy,
    InconsistentPolicy,
    CapacityExceeded,
    InvalidStoredCredential,
    CredentialAuthenticationFailed,
    SnapshotMismatch,
    RotationRequiresMigratedStore,
    WriteFailed,
    VerificationFailed,
    TimedOut,
    RollbackUnconfirmed,
    CommitUnconfirmed,
}

impl fmt::Display for ProviderMigrationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use ProviderMigrationError::*;
        f.write_str(match self {
            InvalidTarget => "Invalid explicit maintenance database name",
            TargetMismatch => "Connected database does not match maintenance target",
            DatabaseUnavailable => "Provider migration database operation failed",
            LedgerMismatch => "Provider migration requires the exact successful SQLx migration ledger",
            BusyOrUnsafeSchema => "Provider migration locks unavailable; stop other database writers and verify schema",
            MissingPolicy => "Provider credential policy row is missing",
            InconsistentPolicy => "Provider credential policy is inconsistent with stored formats",
            CapacityExceeded => "Provider migration exceeds supported transaction capacity",
            InvalidStoredCredential => "Invalid provider credential storage value or identifier",
            CredentialAuthenticationFailed => "Provider credential authentication failed; verify retained keys",
            SnapshotMismatch => "Provider maintenance aggregate expectation no longer matches",
            RotationRequiresMigratedStore => "Provider rotation requires a fully migrated encrypted store",
            WriteFailed => "Provider credential migration write failed",
            VerificationFailed => "Provider credential migration verification failed",
            TimedOut => "Provider credential migration exceeded its transaction budget",
            RollbackUnconfirmed => "Provider credential migration rollback could not be confirmed; inspect database before retry",
            CommitUnconfirmed => "Provider credential migration commit outcome unknown; run check before retry",
        })
    }
}

impl std::error::Error for ProviderMigrationError {}

type MigrationResult<T> = Result<T, ProviderMigrationError>;

/// Exact database-name guard is an additional safety check, not server
/// identity verification. The operator must separately verify the endpoint.
fn valid_target(value: &str) -> bool {
    !value.is_empty() && value.len() <= 63 && !value.chars().any(char::is_control)
}

async fn verify_ledger(tx: &mut Transaction<'_, Postgres>) -> MigrationResult<()> {
    use ProviderMigrationError::*;
    let expected = sqlx::migrate!("./migrations");
    let rows = sqlx::query_as::<_, (i64, Vec<u8>, bool)>(
        "SELECT version, checksum, success FROM public._sqlx_migrations ORDER BY version",
    )
    .fetch_all(&mut **tx)
    .await
    .map_err(|_| LedgerMismatch)?;
    if rows.len() != expected.iter().count()
        || !rows
            .iter()
            .zip(expected.iter())
            .all(|((version, checksum, success), migration)| {
                *success
                    && *version == migration.version
                    && checksum.as_slice() == migration.checksum.as_ref()
            })
    {
        return Err(LedgerMismatch);
    }
    Ok(())
}

async fn snapshot(
    tx: &mut Transaction<'_, Postgres>,
) -> MigrationResult<ProviderMigrationSnapshot> {
    use ProviderMigrationError::*;
    let required = sqlx::query_scalar::<_, bool>(
        "SELECT encryption_required FROM public.oauth_provider_credential_policy WHERE singleton",
    )
    .fetch_optional(&mut **tx)
    .await
    .map_err(|_| DatabaseUnavailable)?
    .ok_or(MissingPolicy)?;
    // Check bounds in PostgreSQL before allocating credential values in Rust.
    let (total, legacy, encrypted, invalid): (i64, i64, i64, i64) = sqlx::query_as(
        "SELECT count(*),
                count(*) FILTER (WHERE client_secret_format = 'plaintext-v0'),
                count(*) FILTER (WHERE client_secret_format = 'aes-256-gcm-v1'),
                count(*) FILTER (WHERE octet_length(id) = 0 OR octet_length(id) > $1 OR NOT isfinite(updated_at)
                   OR (client_secret_format = 'plaintext-v0' AND octet_length(client_secret_value) > $2)
                   OR (client_secret_format = 'aes-256-gcm-v1' AND octet_length(client_secret_value) > $3))
         FROM public.oauth_providers",
    )
    .bind(MAX_PROVIDER_ID_BYTES as i32)
    .bind(MAX_SECRET_BYTES as i32)
    .bind(MAX_ENVELOPE_BYTES as i32)
    .fetch_one(&mut **tx)
    .await
    .map_err(|_| DatabaseUnavailable)?;
    if !(0..=MAX_PROVIDERS).contains(&total) {
        return Err(CapacityExceeded);
    }
    if invalid != 0 || legacy + encrypted != total {
        return Err(InvalidStoredCredential);
    }
    if encrypted > 0 && !required {
        return Err(InconsistentPolicy);
    }
    Ok(ProviderMigrationSnapshot {
        legacy: legacy as u64,
        encrypted: encrypted as u64,
        encryption_required: required,
    })
}

async fn prepare_transaction(
    tx: &mut Transaction<'_, Postgres>,
    target: &str,
    read_only: bool,
) -> MigrationResult<()> {
    use ProviderMigrationError::*;
    // These settings are transaction-local. Apply does not share this pool
    // with the service in the maintenance CLI. Check is an actual read-only
    // repeatable-read transaction, not an apply followed by rollback.
    let isolation = if read_only {
        "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY"
    } else {
        "SET TRANSACTION ISOLATION LEVEL READ COMMITTED READ WRITE"
    };
    sqlx::query(isolation)
        .execute(&mut **tx)
        .await
        .map_err(|_| DatabaseUnavailable)?;
    sqlx::query("SET LOCAL search_path = pg_catalog, public")
        .execute(&mut **tx)
        .await
        .map_err(|_| DatabaseUnavailable)?;
    // RLS must produce an error rather than an incomplete credential count.
    sqlx::query("SET LOCAL row_security = off")
        .execute(&mut **tx)
        .await
        .map_err(|_| DatabaseUnavailable)?;
    sqlx::query("SET LOCAL statement_timeout = '15s'")
        .execute(&mut **tx)
        .await
        .map_err(|_| DatabaseUnavailable)?;
    sqlx::query("SET LOCAL lock_timeout = '2s'")
        .execute(&mut **tx)
        .await
        .map_err(|_| DatabaseUnavailable)?;
    sqlx::query("SET LOCAL idle_in_transaction_session_timeout = '30s'")
        .execute(&mut **tx)
        .await
        .map_err(|_| DatabaseUnavailable)?;

    let actual: String = sqlx::query_scalar("SELECT current_database()")
        .fetch_one(&mut **tx)
        .await
        .map_err(|_| DatabaseUnavailable)?;
    if actual != target {
        return Err(TargetMismatch);
    }
    if !read_only {
        // Lock the ledger against concurrent migration writes, then prevent
        // all provider DML (including inserts of previously unseen IDs).
        // The order matches provider writes taking the policy lock in their
        // row trigger. NOWAIT avoids an unbounded maintenance lock queue.
        for sql in [
            "LOCK TABLE public._sqlx_migrations IN SHARE MODE NOWAIT",
            "LOCK TABLE public.oauth_providers IN SHARE ROW EXCLUSIVE MODE NOWAIT",
            "LOCK TABLE public.oauth_provider_credential_policy IN SHARE ROW EXCLUSIVE MODE NOWAIT",
        ] {
            sqlx::query(sql)
                .execute(&mut **tx)
                .await
                .map_err(|_| BusyOrUnsafeSchema)?;
        }
    }
    verify_ledger(tx).await?;
    Ok(())
}

async fn verified_rows(
    tx: &mut Transaction<'_, Postgres>,
    keyring: &ProviderKeyring,
    before: &ProviderMigrationSnapshot,
) -> MigrationResult<Vec<(String, String, String)>> {
    use ProviderMigrationError::*;
    // Includes disabled providers. The bounded snapshot is stable under the
    // apply lock or the check transaction's repeatable-read snapshot.
    let rows: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT id, client_secret_format, client_secret_value
         FROM public.oauth_providers ORDER BY id",
    )
    .fetch_all(&mut **tx)
    .await
    .map_err(|_| DatabaseUnavailable)?;
    if rows.len() as u64 != before.legacy + before.encrypted {
        return Err(VerificationFailed);
    }
    // Authenticate all preexisting encrypted records and validate every legacy
    // value before performing the first credential write.
    for (id, format, value) in &rows {
        if id.is_empty() || id.len() > MAX_PROVIDER_ID_BYTES || id.chars().any(char::is_control) {
            return Err(InvalidStoredCredential);
        }
        match format.as_str() {
            LEGACY if value.len() <= MAX_SECRET_BYTES => {}
            ENCRYPTED => {
                keyring
                    .decrypt(LegacyOAuth, id, value)
                    .map_err(|_| CredentialAuthenticationFailed)?;
            }
            _ => return Err(InvalidStoredCredential),
        }
    }
    Ok(rows)
}

async fn run_migration(
    tx: &mut Transaction<'_, Postgres>,
    keyring: &ProviderKeyring,
    mode: ProviderMigrationMode,
) -> MigrationResult<ProviderMigrationReport> {
    use ProviderMigrationError::*;
    let read_only = matches!(mode, ProviderMigrationMode::Check);
    let before = snapshot(tx).await?;
    if let ProviderMigrationMode::Apply { expected } = mode {
        if expected != before {
            return Err(SnapshotMismatch);
        }
    }

    let rows = verified_rows(tx, keyring, &before).await?;
    if read_only {
        return Ok(ProviderMigrationReport {
            before,
            after: before,
            migrated: 0,
            applied: false,
        });
    }

    // Keep a single transaction. Bump each converted provider revision to
    // invalidate existing authorization transactions. Do not touch already
    // encrypted providers, user OAuth associations, or other auth tables.
    let mut migrated = 0u64;
    for (id, format, value) in rows {
        if format != LEGACY {
            continue;
        }
        let envelope = keyring
            .encrypt(LegacyOAuth, &id, &value)
            .map_err(|_| InvalidStoredCredential)?;
        let updated: (String, String) = sqlx::query_as(
            "UPDATE public.oauth_providers SET client_secret_value = $2,
                    client_secret_format = 'aes-256-gcm-v1',
                    updated_at = GREATEST(clock_timestamp() AT TIME ZONE 'UTC', updated_at + INTERVAL '1 microsecond')
             WHERE id = $1 AND client_secret_format = 'plaintext-v0'
             RETURNING client_secret_format, client_secret_value",
        ).bind(&id).bind(envelope).fetch_one(&mut **tx).await.map_err(|_| WriteFailed)?;
        if updated.0 != ENCRYPTED
            || keyring
                .decrypt(LegacyOAuth, &id, &updated.1)
                .map_err(|_| VerificationFailed)?
                .expose()
                != value
        {
            return Err(VerificationFailed);
        }
        migrated += 1;
    }
    // A deliberate apply also seals an empty database against future
    // plaintext writes; repeated apply with an already sealed DB is a no-op.
    if !before.encryption_required {
        sqlx::query(
            "UPDATE public.oauth_provider_credential_policy SET encryption_required = TRUE
             WHERE singleton AND NOT encryption_required",
        )
        .execute(&mut **tx)
        .await
        .map_err(|_| WriteFailed)?;
    }
    let after = snapshot(tx).await?;
    if migrated != before.legacy
        || after.legacy != 0
        || after.encrypted != before.legacy + before.encrypted
        || !after.encryption_required
    {
        return Err(VerificationFailed);
    }
    Ok(ProviderMigrationReport {
        before,
        after,
        migrated,
        applied: true,
    })
}

async fn rotation_snapshot(
    tx: &mut Transaction<'_, Postgres>,
    keyring: &ProviderKeyring,
) -> MigrationResult<(ProviderRotationSnapshot, Vec<(String, String)>)> {
    use ProviderMigrationError::*;
    let state = snapshot(tx).await?;
    if state.legacy != 0 || !state.encryption_required {
        return Err(RotationRequiresMigratedStore);
    }
    let rows = verified_rows(tx, keyring, &state).await?;
    let mut retained = Vec::new();
    let active_key_id = keyring.active_key_id();
    let mut active = 0;
    for (id, _, envelope) in rows {
        let (_, key_id) = keyring
            .decrypt_with_key_id(LegacyOAuth, &id, &envelope)
            .map_err(|_| CredentialAuthenticationFailed)?;
        if key_id == active_key_id {
            active += 1;
        } else {
            retained.push((id, envelope));
        }
    }
    Ok((
        ProviderRotationSnapshot {
            active_key_id: active_key_id.to_owned(),
            active,
            retained: retained.len() as u64,
        },
        retained,
    ))
}

async fn run_rotation(
    tx: &mut Transaction<'_, Postgres>,
    keyring: &ProviderKeyring,
    mode: ProviderRotationMode,
) -> MigrationResult<ProviderRotationReport> {
    use ProviderMigrationError::*;
    let (before, retained) = rotation_snapshot(tx, keyring).await?;
    let ProviderRotationMode::Apply { expected } = mode else {
        return Ok(ProviderRotationReport {
            before: before.clone(),
            after: before,
            rotated: 0,
            applied: false,
        });
    };
    if expected != before {
        return Err(SnapshotMismatch);
    }
    let mut rotated = 0u64;
    for (id, envelope) in retained {
        let (secret, _) = keyring
            .decrypt_with_key_id(LegacyOAuth, &id, &envelope)
            .map_err(|_| CredentialAuthenticationFailed)?;
        let replacement = keyring
            .encrypt(LegacyOAuth, &id, secret.expose())
            .map_err(|_| InvalidStoredCredential)?;
        let (format, value): (String, String) = sqlx::query_as(
            "UPDATE public.oauth_providers SET client_secret_value = $2,
                    updated_at = GREATEST(clock_timestamp() AT TIME ZONE 'UTC', updated_at + INTERVAL '1 microsecond')
             WHERE id = $1 AND client_secret_format = 'aes-256-gcm-v1' AND client_secret_value = $3
             RETURNING client_secret_format, client_secret_value",
        ).bind(&id).bind(replacement).bind(&envelope).fetch_one(&mut **tx).await
            .map_err(|_| WriteFailed)?;
        let (verified, key_id) = keyring
            .decrypt_with_key_id(LegacyOAuth, &id, &value)
            .map_err(|_| VerificationFailed)?;
        if format != ENCRYPTED
            || key_id != keyring.active_key_id()
            || verified.expose() != secret.expose()
        {
            return Err(VerificationFailed);
        }
        rotated += 1;
    }
    // Re-authenticate the complete post-write set, including unchanged rows.
    let (after, remaining) = rotation_snapshot(tx, keyring).await?;
    if rotated != before.retained
        || !remaining.is_empty()
        || after.active != before.active + before.retained
        || after.retained != 0
        || after.active_key_id != before.active_key_id
    {
        return Err(VerificationFailed);
    }
    Ok(ProviderRotationReport {
        before,
        after,
        rotated,
        applied: true,
    })
}

async fn run_locked(
    tx: &mut Transaction<'_, Postgres>,
    keyring: &ProviderKeyring,
    target: &str,
    operation: Operation,
) -> MigrationResult<OperationReport> {
    prepare_transaction(tx, target, operation.read_only()).await?;
    match operation {
        Operation::Migration(mode) => run_migration(tx, keyring, mode)
            .await
            .map(OperationReport::Migration),
        Operation::Rotation(mode) => run_rotation(tx, keyring, mode)
            .await
            .map(OperationReport::Rotation),
    }
}

async fn execute_maintenance(
    pool: &PgPool,
    keyring: &ProviderKeyring,
    target: &str,
    operation: Operation,
) -> MigrationResult<OperationReport> {
    use ProviderMigrationError::*;
    if !valid_target(target) {
        return Err(InvalidTarget);
    }
    let read_only = operation.read_only();
    let mut tx = pool.begin().await.map_err(|_| DatabaseUnavailable)?;
    let result = match tokio::time::timeout(
        OPERATION_TIMEOUT,
        run_locked(&mut tx, keyring, target, operation),
    )
    .await
    {
        Ok(result) => result,
        Err(_) => Err(TimedOut),
    };
    match result {
        Ok(report) if !read_only => {
            tokio::time::timeout(Duration::from_secs(15), tx.commit())
                .await
                .map_err(|_| CommitUnconfirmed)?
                .map_err(|_| CommitUnconfirmed)?;
            Ok(report)
        }
        result => {
            tokio::time::timeout(Duration::from_secs(15), tx.rollback())
                .await
                .map_err(|_| RollbackUnconfirmed)?
                .map_err(|_| RollbackUnconfirmed)?;
            result
        }
    }
}

/// Dedicated maintenance pool, explicit target, protected keyring and
/// aggregate expectation. Never applies schema migrations or partial batches.
pub async fn migrate_oauth_provider_credentials(
    pool: &PgPool,
    keyring: &ProviderKeyring,
    target: &str,
    mode: ProviderMigrationMode,
) -> MigrationResult<ProviderMigrationReport> {
    match execute_maintenance(pool, keyring, target, Operation::Migration(mode)).await? {
        OperationReport::Migration(report) => Ok(report),
        _ => Err(ProviderMigrationError::VerificationFailed),
    }
}

/// Rotate authenticated envelopes to the configured active key in a fully
/// migrated store. Never removes keys or modifies keyring files.
pub async fn rotate_oauth_provider_credentials(
    pool: &PgPool,
    keyring: &ProviderKeyring,
    target: &str,
    mode: ProviderRotationMode,
) -> MigrationResult<ProviderRotationReport> {
    match execute_maintenance(pool, keyring, target, Operation::Rotation(mode)).await? {
        OperationReport::Rotation(report) => Ok(report),
        _ => Err(ProviderMigrationError::VerificationFailed),
    }
}
