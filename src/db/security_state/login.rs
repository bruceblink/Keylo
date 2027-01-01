use super::{
    begin_security_transaction, database_now, lock_metadata_is_valid, valid_digest,
    LoginFailureDecision, LoginRecheckDecision, PostgresSecurityStateStore, MAX_TTL_SECONDS,
    SECURITY_STATE_NOW_SQL,
};
use crate::security_state_key::{SecurityStateKey, SecurityStateKeyFamily};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use sqlx::{PgPool, Postgres, Transaction};
use std::time::Duration;

impl<'a> PostgresSecurityStateStore<'a> {
    pub async fn record_login_failure(
        &self,
        key_digest: &[u8],
        threshold: i64,
        ttl_seconds: i64,
    ) -> LoginFailureDecision {
        if !valid_digest(key_digest)
            || threshold <= 0
            || ttl_seconds <= 0
            || ttl_seconds > MAX_TTL_SECONDS
        {
            return LoginFailureDecision::Unavailable;
        }

        let transaction = match begin_security_transaction(self.pool, self.fixed_now).await {
            Ok(transaction) => transaction,
            Err(_) => return LoginFailureDecision::Unavailable,
        };
        match record_login_failure_in_transaction(
            transaction,
            key_digest,
            threshold,
            ttl_seconds,
            None,
            self.fixed_now,
        )
        .await
        {
            Ok(Some(decision)) => decision,
            Ok(None) | Err(_) => LoginFailureDecision::Unavailable,
        }
    }

    /// 使用现有锁定转换记录一次 typed 登录失败。
    pub async fn record_login_failure_typed(
        &self,
        key: &SecurityStateKey,
        threshold: i64,
        ttl_seconds: i64,
    ) -> LoginFailureDecision {
        if key.family() != SecurityStateKeyFamily::Lock
            || !valid_digest(key.digest())
            || threshold <= 0
            || ttl_seconds <= 0
            || ttl_seconds > MAX_TTL_SECONDS
        {
            return LoginFailureDecision::Unavailable;
        }
        let transaction = match begin_security_transaction(self.pool, self.fixed_now).await {
            Ok(transaction) => transaction,
            Err(_) => return LoginFailureDecision::Unavailable,
        };
        match record_login_failure_in_transaction(
            transaction,
            key.digest(),
            threshold,
            ttl_seconds,
            Some(key),
            self.fixed_now,
        )
        .await
        {
            Ok(Some(decision)) => decision,
            Ok(None) | Err(_) => LoginFailureDecision::Unavailable,
        }
    }

    /// Recheck a verified human-password snapshot before credential issuance.
    ///
    /// The caller must have verified the exact snapshot outside the transaction
    /// and must supply its existing shared login-state digest. Comparing the
    /// stored hash and account snapshot is a conservative revision check, not a
    /// new monotonic credential version or a token-issuance API.
    /// `failure_threshold` 用于识别达到阈值但缺少活动锁的迁移异常。
    /// Raw rows inserted by this path keep typed metadata NULL.
    pub async fn recheck_verified_user(
        &self,
        snapshot: &crate::models::User,
        key_digest: &[u8],
        failure_threshold: i64,
    ) -> LoginRecheckDecision {
        if !valid_digest(key_digest) || failure_threshold <= 0 {
            return LoginRecheckDecision::Unavailable;
        }
        match tokio::time::timeout(
            Duration::from_secs(3),
            recheck_verified_user_transaction(
                self.pool,
                snapshot,
                key_digest,
                failure_threshold,
                None,
                self.fixed_now,
                AuditScope::Existing,
            ),
        )
        .await
        {
            Ok(Ok(decision)) => decision,
            _ => LoginRecheckDecision::Unavailable,
        }
    }

    /// 使用 typed lock key 复核已验证用户。
    pub async fn recheck_verified_user_typed(
        &self,
        snapshot: &crate::models::User,
        key: &SecurityStateKey,
        failure_threshold: i64,
    ) -> LoginRecheckDecision {
        if key.family() != SecurityStateKeyFamily::Lock || failure_threshold <= 0 {
            return LoginRecheckDecision::Unavailable;
        }
        match tokio::time::timeout(
            Duration::from_secs(3),
            recheck_verified_user_transaction(
                self.pool,
                snapshot,
                key.digest(),
                failure_threshold,
                Some(key),
                self.fixed_now,
                AuditScope::Existing,
            ),
        )
        .await
        {
            Ok(Ok(decision)) => decision,
            _ => LoginRecheckDecision::Unavailable,
        }
    }

    /// 原生无组织上下文登录可将多租户账号的复核事件记录为全局账号事件。
    pub async fn recheck_account_login_typed(
        &self,
        snapshot: &crate::models::User,
        key: &SecurityStateKey,
        failure_threshold: i64,
        organization: Option<&str>,
    ) -> LoginRecheckDecision {
        if key.family() != SecurityStateKeyFamily::Lock || failure_threshold <= 0 {
            return LoginRecheckDecision::Unavailable;
        }
        match tokio::time::timeout(
            Duration::from_secs(3),
            recheck_verified_user_transaction(
                self.pool,
                snapshot,
                key.digest(),
                failure_threshold,
                Some(key),
                self.fixed_now,
                AuditScope::AccountLogin(organization),
            ),
        )
        .await
        {
            Ok(Ok(decision)) => decision,
            _ => LoginRecheckDecision::Unavailable,
        }
    }
}

/// 在持有事务锁前建立登录状态行，供失败计数和凭据复核共用。
async fn materialize_login_state(
    transaction: &mut Transaction<'_, Postgres>,
    key_digest: &[u8],
    typed_key: Option<&SecurityStateKey>,
    fixed_now: Option<DateTime<Utc>>,
) -> Result<(), sqlx::Error> {
    let insert_state = if let Some(key) = typed_key {
        if let Some(now) = fixed_now {
            sqlx::query(
                "INSERT INTO public.security_login_states
                     (key_digest, key_version, key_family, key_namespace, key_logical_key,
                      created_at, updated_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $6)
                 ON CONFLICT (key_digest) DO NOTHING",
            )
            .bind(key_digest)
            .bind(i16::from(key.version()))
            .bind(i16::from(key.family() as u8))
            .bind(key.namespace())
            .bind(key.logical_key())
            .bind(now)
            .execute(&mut **transaction)
            .await
        } else {
            sqlx::query(
                "INSERT INTO public.security_login_states
                     (key_digest, key_version, key_family, key_namespace, key_logical_key)
                 VALUES ($1, $2, $3, $4, $5)
                 ON CONFLICT (key_digest) DO NOTHING",
            )
            .bind(key_digest)
            .bind(i16::from(key.version()))
            .bind(i16::from(key.family() as u8))
            .bind(key.namespace())
            .bind(key.logical_key())
            .execute(&mut **transaction)
            .await
        }
    } else if let Some(now) = fixed_now {
        sqlx::query(
            "INSERT INTO public.security_login_states
                 (key_digest, key_version, key_family, key_namespace, key_logical_key,
                  created_at, updated_at)
             VALUES ($1, NULL, NULL, NULL, NULL, $2, $2)
             ON CONFLICT (key_digest) DO NOTHING",
        )
        .bind(key_digest)
        .bind(now)
        .execute(&mut **transaction)
        .await
    } else {
        sqlx::query(
            "INSERT INTO public.security_login_states
                 (key_digest, key_version, key_family, key_namespace, key_logical_key)
             VALUES ($1, NULL, NULL, NULL, NULL)
             ON CONFLICT (key_digest) DO NOTHING",
        )
        .bind(key_digest)
        .execute(&mut **transaction)
        .await
    };
    insert_state?;
    Ok(())
}

async fn record_login_failure_in_transaction(
    mut transaction: Transaction<'_, Postgres>,
    key_digest: &[u8],
    threshold: i64,
    ttl_seconds: i64,
    typed_key: Option<&SecurityStateKey>,
    fixed_now: Option<DateTime<Utc>>,
) -> Result<Option<LoginFailureDecision>, sqlx::Error> {
    materialize_login_state(&mut transaction, key_digest, typed_key, fixed_now).await?;

    let row = sqlx::query_as::<
        _,
        (
            i64,
            Option<DateTime<Utc>>,
            Option<DateTime<Utc>>,
            Option<i16>,
            Option<i16>,
            Option<String>,
            Option<String>,
        ),
    >(
        "SELECT failed_count, failure_expires_at, locked_until,
                key_version, key_family, key_namespace, key_logical_key
         FROM public.security_login_states
         WHERE key_digest = $1
         FOR UPDATE",
    )
    .bind(key_digest)
    .fetch_one(&mut *transaction)
    .await?;
    if !lock_metadata_is_valid(typed_key, row.3, row.4, row.5.as_deref(), row.6.as_deref()) {
        return Ok(None);
    }

    let now = database_now(&mut transaction).await?;
    if row.2.is_some_and(|locked_until| locked_until > now) {
        transaction.commit().await?;
        return Ok(Some(LoginFailureDecision::Locked));
    }

    let base_count = if row
        .1
        .is_some_and(|failure_expires_at| failure_expires_at <= now)
    {
        0
    } else {
        row.0
    };
    let next_count = base_count.saturating_add(1);
    if next_count >= threshold {
        let Some(locked_until) = now.checked_add_signed(ChronoDuration::seconds(ttl_seconds))
        else {
            return Ok(None);
        };
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE public.security_login_states
             SET failed_count = 0,
                 failure_expires_at = NULL,
                 locked_until = $2,
                 updated_at = {SECURITY_STATE_NOW_SQL}
             WHERE key_digest = $1"
        )))
        .bind(key_digest)
        .bind(locked_until)
        .execute(&mut *transaction)
        .await?;
        transaction.commit().await?;
        Ok(Some(LoginFailureDecision::Locked))
    } else {
        let Some(failure_expires_at) = now.checked_add_signed(ChronoDuration::seconds(ttl_seconds))
        else {
            return Ok(None);
        };
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE public.security_login_states
             SET failed_count = $2,
                 failure_expires_at = $3,
                 locked_until = NULL,
                 updated_at = {SECURITY_STATE_NOW_SQL}
             WHERE key_digest = $1"
        )))
        .bind(key_digest)
        .bind(next_count)
        .bind(failure_expires_at)
        .execute(&mut *transaction)
        .await?;
        transaction.commit().await?;
        Ok(Some(LoginFailureDecision::Recorded { count: next_count }))
    }
}

// Lock the human account before its principal and login-state row. The
// candidate never hashes a password or signs credentials inside this scope.
// Existing session writers and other identity types require separate lock-order
// review before any handler can use this method.
enum AuditScope<'a> {
    Existing,
    AccountLogin(Option<&'a str>),
}

/// 在同一事务中锁定用户与主体，确认密码核验时的账号状态仍然有效。
async fn recheck_login_subject(
    transaction: &mut Transaction<'_, Postgres>,
    snapshot: &crate::models::User,
    verified_hash: &str,
) -> Result<Option<String>, sqlx::Error> {
    let current = sqlx::query_as::<
        _,
        (
            bool,
            Option<String>,
            chrono::NaiveDateTime,
            String,
            String,
            bool,
        ),
    >(
        "SELECT active, password_hash, updated_at, username, user_class, password_change_required
         FROM public.users WHERE id = $1 FOR UPDATE",
    )
    .bind(&snapshot.id)
    .fetch_optional(&mut **transaction)
    .await?;
    let Some((active, password_hash, updated_at, username, user_class, password_change_required)) =
        current
    else {
        return Ok(None);
    };
    if !active
        || password_hash.as_deref() != Some(verified_hash)
        || updated_at != snapshot.updated_at
        || username != snapshot.username
        || user_class != snapshot.user_class
        || password_change_required != snapshot.password_change_required
    {
        return Ok(None);
    }

    let principal = sqlx::query_as::<_, (String, bool)>(
        "SELECT id, active FROM public.principals
         WHERE principal_type = 'user' AND ref_id = $1 FOR UPDATE",
    )
    .bind(&snapshot.id)
    .fetch_optional(&mut **transaction)
    .await?;
    let Some((principal_id, true)) = principal else {
        return Ok(None);
    };

    Ok(Some(principal_id))
}

async fn recheck_verified_user_transaction(
    pool: &PgPool,
    snapshot: &crate::models::User,
    key_digest: &[u8],
    failure_threshold: i64,
    typed_key: Option<&SecurityStateKey>,
    fixed_now: Option<DateTime<Utc>>,
    audit_scope: AuditScope<'_>,
) -> Result<LoginRecheckDecision, sqlx::Error> {
    let Some(verified_hash) = snapshot.password_hash.as_deref() else {
        return Ok(LoginRecheckDecision::StaleCredentialOrSubject);
    };
    if !snapshot.active || verified_hash.is_empty() {
        return Ok(LoginRecheckDecision::StaleCredentialOrSubject);
    }

    let mut transaction = begin_security_transaction(pool, fixed_now).await?;
    let Some(principal_id) =
        recheck_login_subject(&mut transaction, snapshot, verified_hash).await?
    else {
        return Ok(LoginRecheckDecision::StaleCredentialOrSubject);
    };

    // 先建立状态行，防止并发失败在复核完成前插入同一摘要。
    materialize_login_state(&mut transaction, key_digest, typed_key, fixed_now).await?;
    let (failed_count, failure_expires_at, locked_until, version, family, namespace, logical_key) =
        sqlx::query_as::<
            _,
            (
                i64,
                Option<DateTime<Utc>>,
                Option<DateTime<Utc>>,
                Option<i16>,
                Option<i16>,
                Option<String>,
                Option<String>,
            ),
        >(
            "SELECT failed_count, failure_expires_at, locked_until,
                    key_version, key_family, key_namespace, key_logical_key
         FROM public.security_login_states
         WHERE key_digest = $1 FOR UPDATE",
        )
        .bind(key_digest)
        .fetch_one(&mut *transaction)
        .await?;
    if !lock_metadata_is_valid(
        typed_key,
        version,
        family,
        namespace.as_deref(),
        logical_key.as_deref(),
    ) {
        return Ok(LoginRecheckDecision::Unavailable);
    }

    // Sample database wall time after acquiring the row locks.
    let now: DateTime<Utc> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT {SECURITY_STATE_NOW_SQL}"
    )))
    .fetch_one(&mut *transaction)
    .await?;
    let active_lock = locked_until.is_some_and(|until| until > now);
    let current_threshold_failure = failed_count >= failure_threshold
        && failure_expires_at
            .map(|expires_at| expires_at > now)
            .unwrap_or(true);
    // 达到阈值但缺少锁字段属于迁移异常。保守拒绝成功清除，避免迟到凭据放行。
    if active_lock || current_threshold_failure {
        transaction.commit().await?;
        return Ok(LoginRecheckDecision::Locked);
    }

    sqlx::query("DELETE FROM public.security_login_states WHERE key_digest = $1")
        .bind(key_digest)
        .execute(&mut *transaction)
        .await?;
    if record_recheck_audit(&mut transaction, &snapshot.id, &principal_id, audit_scope)
        .await
        .is_err()
    {
        return Ok(LoginRecheckDecision::Unavailable);
    }
    transaction.commit().await?;
    Ok(LoginRecheckDecision::Cleared)
}

/// 按账号或已验证组织选择审计范围，写入同一复核事务。
async fn record_recheck_audit(
    transaction: &mut Transaction<'_, Postgres>,
    user: &str,
    principal: &str,
    audit_scope: AuditScope<'_>,
) -> anyhow::Result<()> {
    let scope = match audit_scope {
        AuditScope::AccountLogin(Some(organization)) => {
            crate::db::set_tenant_context_for_organization(transaction, principal, organization)
                .await
                .map(|_| ())
        }
        AuditScope::AccountLogin(None) => {
            crate::db::set_auth_audit_scope_for_user(transaction, user).await
        }
        AuditScope::Existing => crate::db::set_tenant_context_for_user(transaction, user)
            .await
            .map(|_| ()),
    };
    scope?;
    // This event acknowledges the isolated storage recheck, not a login,
    // a delivered token, a session creation, or a production cutover.
    sqlx::query(
        "INSERT INTO public.audit_logs (id, event_type, actor, detail)
         VALUES ($1, 'auth.login.recheck', $2, NULL)",
    )
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(user)
    .execute(&mut **transaction)
    .await?;
    Ok(())
}
