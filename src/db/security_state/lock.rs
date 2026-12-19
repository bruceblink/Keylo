use super::{
    begin_security_transaction, database_now, lock_metadata_is_legacy, lock_metadata_matches,
    valid_digest, LoginClearDecision, LoginLockDecision, PostgresSecurityStateStore,
};
use crate::security_state_key::{SecurityStateKey, SecurityStateKeyFamily};
use chrono::{DateTime, Utc};

impl<'a> PostgresSecurityStateStore<'a> {
    pub async fn check_login_lock_typed(&self, key: &SecurityStateKey) -> LoginLockDecision {
        if key.family() != SecurityStateKeyFamily::Lock {
            return LoginLockDecision::Unavailable;
        }
        let mut transaction = match begin_security_transaction(self.pool, self.fixed_now).await {
            Ok(transaction) => transaction,
            Err(_) => return LoginLockDecision::Unavailable,
        };
        let row = match sqlx::query_as::<
            _,
            (
                Option<DateTime<Utc>>,
                Option<i16>,
                Option<i16>,
                Option<String>,
                Option<String>,
            ),
        >(
            "SELECT locked_until, key_version, key_family, key_namespace, key_logical_key
             FROM public.security_login_states
             WHERE key_digest = $1",
        )
        .bind(key.digest())
        .fetch_optional(&mut *transaction)
        .await
        {
            Ok(row) => row,
            Err(_) => return LoginLockDecision::Unavailable,
        };
        let Some((locked_until, version, family, namespace, logical_key)) = row else {
            if transaction.commit().await.is_err() {
                return LoginLockDecision::Unavailable;
            }
            return LoginLockDecision::Unlocked;
        };
        if !lock_metadata_matches(
            key,
            version,
            family,
            namespace.as_deref(),
            logical_key.as_deref(),
        ) {
            return LoginLockDecision::Unavailable;
        }
        let now = match database_now(&mut transaction).await {
            Ok(now) => now,
            Err(_) => return LoginLockDecision::Unavailable,
        };
        let decision = if locked_until.is_some_and(|until| until > now) {
            LoginLockDecision::Locked
        } else {
            LoginLockDecision::Unlocked
        };
        if transaction.commit().await.is_err() {
            return LoginLockDecision::Unavailable;
        }
        decision
    }

    /// Reads the authoritative lock marker using PostgreSQL time.
    pub async fn check_login_lock(&self, key_digest: &[u8]) -> LoginLockDecision {
        if !valid_digest(key_digest) {
            return LoginLockDecision::Unavailable;
        }
        let mut transaction = match begin_security_transaction(self.pool, self.fixed_now).await {
            Ok(transaction) => transaction,
            Err(_) => return LoginLockDecision::Unavailable,
        };
        let result = sqlx::query_as::<
            _,
            (
                Option<DateTime<Utc>>,
                Option<i16>,
                Option<i16>,
                Option<String>,
                Option<String>,
            ),
        >(sqlx::AssertSqlSafe(
            "SELECT locked_until, key_version, key_family, key_namespace, key_logical_key
             FROM public.security_login_states
             WHERE key_digest = $1",
        ))
        .bind(key_digest)
        .fetch_optional(&mut *transaction)
        .await;
        let decision = match result {
            Ok(Some((locked_until, version, family, namespace, logical_key)))
                if lock_metadata_is_legacy(
                    version,
                    family,
                    namespace.as_deref(),
                    logical_key.as_deref(),
                ) =>
            {
                let now = match database_now(&mut transaction).await {
                    Ok(now) => now,
                    Err(_) => return LoginLockDecision::Unavailable,
                };
                if locked_until.is_some_and(|until| until > now) {
                    LoginLockDecision::Locked
                } else {
                    LoginLockDecision::Unlocked
                }
            }
            Ok(Some(_)) => return LoginLockDecision::Unavailable,
            Ok(None) => LoginLockDecision::Unlocked,
            Err(_) => LoginLockDecision::Unavailable,
        };
        if transaction.commit().await.is_err() {
            return LoginLockDecision::Unavailable;
        }
        decision
    }

    /// Clears raw failures only after confirming that no active lock exists.
    /// Typed rows are refused so a legacy caller cannot change typed state.
    pub async fn clear_login_failures(&self, key_digest: &[u8]) -> LoginClearDecision {
        if !valid_digest(key_digest) {
            return LoginClearDecision::Unavailable;
        }
        let mut transaction = match begin_security_transaction(self.pool, self.fixed_now).await {
            Ok(transaction) => transaction,
            Err(_) => return LoginClearDecision::Unavailable,
        };
        let now = match database_now(&mut transaction).await {
            Ok(now) => now,
            Err(_) => return LoginClearDecision::Unavailable,
        };
        let row = match sqlx::query_as::<
            _,
            (
                Option<DateTime<Utc>>,
                Option<i16>,
                Option<i16>,
                Option<String>,
                Option<String>,
            ),
        >(
            "SELECT locked_until, key_version, key_family, key_namespace, key_logical_key
             FROM public.security_login_states
             WHERE key_digest = $1
             FOR UPDATE",
        )
        .bind(key_digest)
        .fetch_optional(&mut *transaction)
        .await
        {
            Ok(value) => value,
            Err(_) => return LoginClearDecision::Unavailable,
        };
        let Some((locked_until, version, family, namespace, logical_key)) = row else {
            if transaction.commit().await.is_err() {
                return LoginClearDecision::Unavailable;
            }
            return LoginClearDecision::Cleared;
        };
        if !lock_metadata_is_legacy(
            version,
            family,
            namespace.as_deref(),
            logical_key.as_deref(),
        ) {
            return LoginClearDecision::Unavailable;
        }

        if locked_until.is_some_and(|locked_until| locked_until > now) {
            if transaction.commit().await.is_err() {
                return LoginClearDecision::Unavailable;
            }
            return LoginClearDecision::Locked;
        }

        if sqlx::query(
            "DELETE FROM public.security_login_states
             WHERE key_digest = $1",
        )
        .bind(key_digest)
        .execute(&mut *transaction)
        .await
        .is_err()
        {
            return LoginClearDecision::Unavailable;
        }
        if transaction.commit().await.is_err() {
            return LoginClearDecision::Unavailable;
        }
        LoginClearDecision::Cleared
    }

    /// 校验状态族后清除 typed lock key 的失败记录。
    pub async fn clear_login_failures_typed(&self, key: &SecurityStateKey) -> LoginClearDecision {
        if key.family() != SecurityStateKeyFamily::Lock {
            return LoginClearDecision::Unavailable;
        }
        if !valid_digest(key.digest()) {
            return LoginClearDecision::Unavailable;
        }
        let mut transaction = match begin_security_transaction(self.pool, self.fixed_now).await {
            Ok(transaction) => transaction,
            Err(_) => return LoginClearDecision::Unavailable,
        };
        let now = match database_now(&mut transaction).await {
            Ok(now) => now,
            Err(_) => return LoginClearDecision::Unavailable,
        };
        let row = match sqlx::query_as::<
            _,
            (
                Option<DateTime<Utc>>,
                Option<i16>,
                Option<i16>,
                Option<String>,
                Option<String>,
            ),
        >(
            "SELECT locked_until, key_version, key_family, key_namespace, key_logical_key
             FROM public.security_login_states
             WHERE key_digest = $1
             FOR UPDATE",
        )
        .bind(key.digest())
        .fetch_optional(&mut *transaction)
        .await
        {
            Ok(row) => row,
            Err(_) => return LoginClearDecision::Unavailable,
        };
        let Some((locked_until, version, family, namespace, logical_key)) = row else {
            if transaction.commit().await.is_err() {
                return LoginClearDecision::Unavailable;
            }
            return LoginClearDecision::Cleared;
        };
        if !lock_metadata_matches(
            key,
            version,
            family,
            namespace.as_deref(),
            logical_key.as_deref(),
        ) {
            return LoginClearDecision::Unavailable;
        }
        if locked_until.is_some_and(|until| until > now) {
            if transaction.commit().await.is_err() {
                return LoginClearDecision::Unavailable;
            }
            return LoginClearDecision::Locked;
        }
        if sqlx::query("DELETE FROM public.security_login_states WHERE key_digest = $1")
            .bind(key.digest())
            .execute(&mut *transaction)
            .await
            .is_err()
        {
            return LoginClearDecision::Unavailable;
        }
        if transaction.commit().await.is_err() {
            return LoginClearDecision::Unavailable;
        }
        LoginClearDecision::Cleared
    }
}
