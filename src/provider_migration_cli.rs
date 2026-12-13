//! The offline provider migration command uses explicit process environment
//! only. It does not load .env, initialize the service, generate JWT keys,
//! discover default secret paths, or apply schema migrations.

use crate::{
    config::decrypt_database_password,
    db::oauth_provider_migration::{
        migrate_oauth_provider_credentials, rotate_oauth_provider_credentials,
        ProviderMigrationMode, ProviderMigrationSnapshot, ProviderRotationMode,
        ProviderRotationSnapshot,
    },
    provider_keyring_file::{load_provider_keyring, read_protected_file},
};
use sqlx::{
    postgres::{PgConnectOptions, PgPoolOptions, PgSslMode},
    ConnectOptions,
};
use std::{env, ffi::OsString, net::IpAddr, path::Path, time::Duration};

const USAGE: &str = "Usage: keylo oauth-provider-credentials check --database NAME; or apply --database NAME --expect-legacy N --expect-encrypted N --expect-policy enabled|disabled --confirm-offline-and-backup; or rotate-check --database NAME; or rotate-apply --database NAME --expect-active-key ID --expect-active N --expect-retained N --confirm-offline-and-backup";

enum MaintenanceMode {
    Migration(ProviderMigrationMode),
    Rotation(ProviderRotationMode),
}

fn parse_args(
    args: impl IntoIterator<Item = OsString>,
) -> Result<(String, MaintenanceMode), &'static str> {
    let args: Vec<String> = args
        .into_iter()
        .map(|s| s.into_string().map_err(|_| USAGE))
        .collect::<Result<_, _>>()?;
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let (target, mode) = match args.as_slice() {
        ["check", "--database", database] => (
            *database,
            MaintenanceMode::Migration(ProviderMigrationMode::Check),
        ),
        ["apply", "--database", database, "--expect-legacy", legacy, "--expect-encrypted", encrypted, "--expect-policy", policy, "--confirm-offline-and-backup"] =>
        {
            let legacy = legacy.parse::<u64>().map_err(|_| USAGE)?;
            let encrypted = encrypted.parse::<u64>().map_err(|_| USAGE)?;
            if legacy.checked_add(encrypted).is_none_or(|n| n > 1024) {
                return Err(USAGE);
            }
            let encryption_required = match *policy {
                "enabled" => true,
                "disabled" => false,
                _ => return Err(USAGE),
            };
            (
                *database,
                MaintenanceMode::Migration(ProviderMigrationMode::Apply {
                    expected: ProviderMigrationSnapshot {
                        legacy,
                        encrypted,
                        encryption_required,
                    },
                }),
            )
        }
        ["rotate-check", "--database", database] => (
            *database,
            MaintenanceMode::Rotation(ProviderRotationMode::Check),
        ),
        ["rotate-apply", "--database", database, "--expect-active-key", key_id, "--expect-active", active, "--expect-retained", retained, "--confirm-offline-and-backup"] =>
        {
            let active = active.parse::<u64>().map_err(|_| USAGE)?;
            let retained = retained.parse::<u64>().map_err(|_| USAGE)?;
            if active.checked_add(retained).is_none_or(|n| n > 1024)
                || key_id.is_empty()
                || key_id.len() > 32
                || !key_id
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
            {
                return Err(USAGE);
            }
            (
                *database,
                MaintenanceMode::Rotation(ProviderRotationMode::Apply {
                    expected: ProviderRotationSnapshot {
                        active_key_id: (*key_id).to_owned(),
                        active,
                        retained,
                    },
                }),
            )
        }
        _ => return Err(USAGE),
    };
    if target.is_empty() || target.len() > 63 || target.chars().any(char::is_control) {
        return Err(USAGE);
    }
    Ok((target.to_owned(), mode))
}

// No password, endpoint aliases, socket paths or query-level routing overrides
// are accepted. Verify-full is mandatory outside literal loopback test usage.
fn connect_options(
    raw: &str,
    target: &str,
    password: &str,
) -> Result<PgConnectOptions, &'static str> {
    const INVALID: &str = "Maintenance DATABASE_URL must explicitly identify the target and use verify-full TLS (disable only on literal loopback)";
    let parsed = url::Url::parse(raw).map_err(|_| INVALID)?;
    if !matches!(parsed.scheme(), "postgres" | "postgresql")
        || parsed.password().is_some()
        || parsed.fragment().is_some()
    {
        return Err(INVALID);
    }
    let host = parsed.host_str().ok_or(INVALID)?;
    let host = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    if host.is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-:".contains(&b))
    {
        return Err(INVALID);
    }
    let port = parsed.port().filter(|p| *p > 0).ok_or(INVALID)?;
    let user = urlencoding::decode(parsed.username()).map_err(|_| INVALID)?;
    let db = urlencoding::decode(parsed.path().strip_prefix('/').ok_or(INVALID)?)
        .map_err(|_| INVALID)?;
    if user.is_empty()
        || user.chars().any(char::is_control)
        || db != target
        || db.contains('/')
        || password.is_empty()
    {
        return Err(INVALID);
    }
    let ssl = match parsed.query() {
        Some("sslmode=verify-full") => PgSslMode::VerifyFull,
        Some("sslmode=disable") if host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback()) => {
            PgSslMode::Disable
        }
        _ => return Err(INVALID),
    };
    Ok(PgConnectOptions::new_without_pgpass()
        .host(host)
        .port(port)
        .username(&user)
        .database(&db)
        .password(password)
        .ssl_mode(ssl)
        .application_name("keylo-provider-credential-maintenance")
        .disable_statement_logging())
}

fn explicit_file(variable: &str) -> Result<OsString, &'static str> {
    env::var_os(variable)
        .filter(|s| !s.is_empty())
        .ok_or("Explicit protected maintenance credential files are required")
}

fn protected_text(variable: &str) -> Result<String, &'static str> {
    let path = explicit_file(variable)?;
    let bytes = read_protected_file(Path::new(&path))
        .map_err(|_| "Maintenance database password file rejected")?;
    String::from_utf8(bytes).map_err(|_| "Maintenance database password file rejected")
}

/// Returns only stable error strings; no database driver diagnostics or input
/// strings. The command does not retry or guess whether a failed commit applied.
pub async fn run(args: impl IntoIterator<Item = OsString>) -> Result<(), &'static str> {
    let (target, mode) = parse_args(args)?;
    // PgConnectOptions has environment-based defaults. Reject ambient
    // PostgreSQL overrides instead of allowing PGHOSTADDR/PGOPTIONS or a
    // passfile to silently redirect the explicit maintenance endpoint.
    if env::vars_os().any(|(name, _)| name.to_string_lossy().starts_with("PG"))
        || [
            "DATABASE_PASSWORD",
            "DATABASE_PASSWORD_FILE",
            "DATABASE_PASSWORD_ENC",
            "DATABASE_PASSWORD_KEY",
        ]
        .iter()
        .any(|name| env::var_os(name).is_some())
    {
        return Err(
            "Remove ambient PostgreSQL and alternate password configuration before maintenance",
        );
    }
    let raw =
        env::var("DATABASE_URL").map_err(|_| "Explicit maintenance DATABASE_URL is required")?;
    let keyring_path = explicit_file("PROVIDER_CREDENTIAL_KEYRING_FILE")?;
    let keyring = load_provider_keyring(Path::new(&keyring_path))
        .map_err(|_| "Maintenance provider keyring file rejected")?;
    let encrypted = protected_text("DATABASE_PASSWORD_ENC_FILE")?;
    let key = protected_text("DATABASE_PASSWORD_KEY_FILE")?;
    let password = decrypt_database_password(&encrypted, &key)
        .map_err(|_| "Maintenance database password authentication failed")?;
    let options = connect_options(&raw, &target, &password)?;
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(5))
        .connect_with(options)
        .await
        .map_err(|_| "Maintenance database connection failed")?;
    let result = match mode {
        MaintenanceMode::Migration(mode) => {
            migrate_oauth_provider_credentials(&pool, &keyring, &target, mode)
                .await
                .map(|report| serde_json::to_string(&report))
        }
        MaintenanceMode::Rotation(mode) => {
            rotate_oauth_provider_credentials(&pool, &keyring, &target, mode)
                .await
                .map(|report| serde_json::to_string(&report))
        }
    };
    pool.close().await;
    // Error Display is deliberately static, but keep a typed mapping at the
    // executable boundary instead of retaining a formatted SQL error.
    let report=result.map_err(|error| match error {
        crate::db::oauth_provider_migration::ProviderMigrationError::CommitUnconfirmed => "Provider migration commit outcome unknown; run check before retry",
        crate::db::oauth_provider_migration::ProviderMigrationError::RollbackUnconfirmed => "Provider migration rollback unconfirmed; inspect database before retry",
        crate::db::oauth_provider_migration::ProviderMigrationError::SnapshotMismatch => "Provider migration aggregate expectation changed; run check again",
        crate::db::oauth_provider_migration::ProviderMigrationError::BusyOrUnsafeSchema => "Provider migration locks unavailable; verify schema and stop other writers",
        crate::db::oauth_provider_migration::ProviderMigrationError::LedgerMismatch => "Provider migration requires exact successful SQLx ledger",
        crate::db::oauth_provider_migration::ProviderMigrationError::CredentialAuthenticationFailed => "Provider credential authentication failed; verify retained keys",
        crate::db::oauth_provider_migration::ProviderMigrationError::TargetMismatch => "Connected database does not match maintenance target",
        crate::db::oauth_provider_migration::ProviderMigrationError::RotationRequiresMigratedStore => "Provider rotation requires a fully migrated encrypted store",
        _ => "Provider credential migration rejected or rolled back",
    })?;
    println!(
        "{}",
        report.map_err(|_| "Provider maintenance report unavailable; run check")?
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_explicit_check_or_confirmed_apply() {
        let parse = |a: &[&str]| parse_args(a.iter().map(OsString::from));
        assert!(matches!(
            parse(&["check", "--database", "fixture"]).unwrap().1,
            MaintenanceMode::Migration(ProviderMigrationMode::Check)
        ));
        let good = [
            "apply",
            "--database",
            "fixture",
            "--expect-legacy",
            "3",
            "--expect-encrypted",
            "1",
            "--expect-policy",
            "enabled",
            "--confirm-offline-and-backup",
        ];
        assert!(matches!(
            parse(&good).unwrap().1,
            MaintenanceMode::Migration(ProviderMigrationMode::Apply { .. })
        ));
        assert!(parse(&good[..good.len() - 1]).is_err());
        assert!(parse(&["check", "--database", "fixture", "--apply"]).is_err());
        assert!(parse(&["apply", "--database", "fixture"]).is_err());
        let mut overflow = good;
        overflow[4] = "18446744073709551615";
        assert!(parse(&overflow).is_err());
    }

    #[test]
    fn rotation_requires_explicit_key_counts_and_confirmation() {
        let parse = |a: &[&str]| parse_args(a.iter().map(OsString::from));
        assert!(matches!(
            parse(&["rotate-check", "--database", "fixture"]).unwrap().1,
            MaintenanceMode::Rotation(ProviderRotationMode::Check)
        ));
        let good = [
            "rotate-apply",
            "--database",
            "fixture",
            "--expect-active-key",
            "key-new",
            "--expect-active",
            "1",
            "--expect-retained",
            "2",
            "--confirm-offline-and-backup",
        ];
        assert!(matches!(
            parse(&good).unwrap().1,
            MaintenanceMode::Rotation(ProviderRotationMode::Apply { .. })
        ));
        assert!(parse(&good[..good.len() - 1]).is_err());
        let mut bad = good;
        bad[4] = "KEY/NEW";
        assert!(parse(&bad).is_err());
        bad = good;
        bad[6] = "1024";
        assert!(parse(&bad).is_err());
    }

    #[test]
    fn explicit_endpoint_and_tls_are_required() {
        let good = "postgres://fixture@127.0.0.1:5432/fixture?sslmode=disable";
        assert!(connect_options(good, "fixture", "synthetic").is_ok());
        assert!(connect_options(
            "postgres://fixture@db.example.test:5432/fixture?sslmode=verify-full",
            "fixture",
            "synthetic"
        )
        .is_ok());
        assert!(connect_options(
            "postgres://fixture@[::1]:5432/fixture?sslmode=disable",
            "fixture",
            "synthetic"
        )
        .is_ok());
        for raw in [
            "postgres://fixture:synthetic@127.0.0.1:5432/fixture?sslmode=disable",
            "postgres://fixture@127.0.0.1/fixture?sslmode=disable",
            "postgres://fixture@127.0.0.1:5432/fixture",
            "postgres://fixture@db.example.test:5432/fixture?sslmode=disable",
            "postgres://fixture@127.0.0.1:5432/fixture?sslmode=disable&host=other",
            "postgres://fixture@127.0.0.1:5432/other?sslmode=disable",
            "postgres://fixture@127.0.0.1:5432/fixture?sslmode=disable#secret",
        ] {
            assert!(connect_options(raw, "fixture", "synthetic").is_err());
        }
    }
}
