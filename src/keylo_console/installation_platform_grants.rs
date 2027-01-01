//! Grant the installed platform administrator the four resource write permissions.

use anyhow::{ensure, Result};
use sqlx::{Postgres, Transaction};

const PERMISSIONS: [&str; 4] = [
    "platform.identity_sources.write",
    "platform.private_ca.trust_domains.write",
    "platform.private_ca.profiles.write",
    "platform.workload_identities.write",
];

/// The installation audit, completion marker and original role must already exist.
/// A missing catalog entry aborts the installation transaction.
pub(super) async fn create(tx: &mut Transaction<'_, Postgres>, user_id: &str) -> Result<()> {
    let result = sqlx::query(
        "INSERT INTO console_installation_platform_grants (user_id, permission_id)
         SELECT $1, id FROM permissions WHERE name = ANY($2::text[])",
    )
    .bind(user_id)
    .bind(PERMISSIONS.as_slice())
    .execute(&mut **tx)
    .await?;
    ensure!(
        result.rows_affected() == PERMISSIONS.len() as u64,
        "platform permission catalog is incomplete"
    );
    sqlx::query(
        "INSERT INTO system_settings (key, value)
         VALUES ('console.installation.platform_grants_migrated', 'true'::jsonb)
         ON CONFLICT (key) DO NOTHING",
    )
    .execute(&mut **tx)
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{super::super::organization_policy::PLATFORM_PERMISSIONS, PERMISSIONS};
    use std::collections::BTreeSet;

    #[test]
    fn grants_are_distinct_existing_write_permissions() {
        let unique: BTreeSet<_> = PERMISSIONS.into_iter().collect();
        assert_eq!(unique.len(), 4);
        for permission in unique {
            assert!(permission.ends_with(".write"));
            assert!(PLATFORM_PERMISSIONS.contains(&permission));
        }
        assert!(!PERMISSIONS.contains(&"platform.private_ca.certificates.write"));
    }
}
