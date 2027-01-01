use super::{AppState, LoginLockoutError};
use crate::db::{LoginRecheckDecision, PostgresSecurityStateStore};
use crate::models::User;
use crate::security_state_key::SecurityStateKey;
use chrono::Utc;

impl AppState {
    fn security_state_store(&self) -> Result<PostgresSecurityStateStore<'_>, LoginLockoutError> {
        self.db
            .as_deref()
            .map(PostgresSecurityStateStore::new)
            .ok_or(LoginLockoutError::Unavailable)
    }

    fn security_rate_scope(logical_key: &str) -> &'static str {
        if logical_key.starts_with("machine-api-key:") || logical_key.starts_with("machine:") {
            "machine"
        } else if logical_key.starts_with("service-token:") || logical_key.starts_with("service:") {
            "service"
        } else if logical_key.starts_with("principal:")
            || logical_key.starts_with("mfa:account:")
            || logical_key.starts_with("password-reset:identifier:")
            || logical_key.starts_with("email-verification:user:")
        {
            "principal"
        } else {
            "source"
        }
    }

    fn uses_postgres_security(&self) -> bool {
        self.db.is_some()
    }

    pub async fn is_login_locked(&self, principal: &str) -> Result<bool, LoginLockoutError> {
        if self.uses_postgres_security() {
            let key = SecurityStateKey::lock(&self.config.security_state_namespace, principal)
                .map_err(|_| LoginLockoutError::Unavailable)?;
            return match self
                .security_state_store()?
                .check_login_lock_typed(&key)
                .await
            {
                crate::db::LoginLockDecision::Locked => Ok(true),
                crate::db::LoginLockDecision::Unlocked => Ok(false),
                crate::db::LoginLockDecision::Unavailable => Err(LoginLockoutError::Unavailable),
            };
        }
        if !self.local_state_allowed() {
            return Err(LoginLockoutError::Unavailable);
        }

        let mut attempts = self.login_attempts.write().await;
        let now = Utc::now().timestamp();
        attempts.retain(|_, (count, locked_until)| *locked_until > now || *count > 0);
        match attempts.get(principal).copied() {
            Some((_, locked_until)) if locked_until > now => Ok(true),
            Some((_, locked_until)) if locked_until > 0 => {
                attempts.remove(principal);
                Ok(false)
            }
            _ => Ok(false),
        }
    }

    pub async fn record_login_failure(
        &self,
        principal: &str,
        max_failed_attempts: u32,
        lockout_seconds: i64,
    ) -> Result<(), LoginLockoutError> {
        if lockout_seconds <= 0 || max_failed_attempts == 0 {
            return Err(LoginLockoutError::Unavailable);
        }
        if self.uses_postgres_security() {
            let key = SecurityStateKey::lock(&self.config.security_state_namespace, principal)
                .map_err(|_| LoginLockoutError::Unavailable)?;
            return match self
                .security_state_store()?
                .record_login_failure_typed(&key, i64::from(max_failed_attempts), lockout_seconds)
                .await
            {
                crate::db::LoginFailureDecision::Recorded { .. }
                | crate::db::LoginFailureDecision::Locked => Ok(()),
                crate::db::LoginFailureDecision::Unavailable => Err(LoginLockoutError::Unavailable),
            };
        }
        if !self.local_state_allowed() {
            return Err(LoginLockoutError::Unavailable);
        }

        let mut attempts = self.login_attempts.write().await;
        let now = Utc::now().timestamp();
        let locked_until = now
            .checked_add(lockout_seconds)
            .ok_or(LoginLockoutError::Unavailable)?;
        let entry = attempts.entry(principal.to_string()).or_insert((0, 0));
        if entry.1 > now {
            return Ok(());
        }
        if entry.1 > 0 {
            *entry = (0, 0);
        }
        entry.0 = entry.0.saturating_add(1);
        if entry.0 >= max_failed_attempts {
            *entry = (0, locked_until);
        }
        Ok(())
    }

    /// Within a single Keylo instance, a success clears failures only if
    /// no active lock exists during its serialized clear operation.
    pub async fn clear_login_failures(&self, principal: &str) -> Result<(), LoginLockoutError> {
        if self.uses_postgres_security() {
            let key = SecurityStateKey::lock(&self.config.security_state_namespace, principal)
                .map_err(|_| LoginLockoutError::Unavailable)?;
            return match self
                .security_state_store()?
                .clear_login_failures_typed(&key)
                .await
            {
                crate::db::LoginClearDecision::Cleared => Ok(()),
                crate::db::LoginClearDecision::Locked => Err(LoginLockoutError::Locked),
                crate::db::LoginClearDecision::Unavailable => Err(LoginLockoutError::Unavailable),
            };
        }
        if !self.local_state_allowed() {
            return Err(LoginLockoutError::Unavailable);
        }

        let mut attempts = self.login_attempts.write().await;
        if attempts
            .get(principal)
            .is_some_and(|(_, until)| *until > Utc::now().timestamp())
        {
            return Err(LoginLockoutError::Locked);
        }
        attempts.remove(principal);
        Ok(())
    }

    /// 在签发会话或令牌前复核已验证的人类用户凭据。
    ///
    /// PostgreSQL 在短事务中锁定当前用户、主体和登录状态行。本地
    /// 后端保留原有的清理行为，因为它们没有快照比较约定。过期快照或无法
    /// 确认的 PostgreSQL 结果不会在 HTTP 边界转换为凭据授权。
    pub async fn recheck_verified_user(
        &self,
        snapshot: &User,
        principal: &str,
    ) -> LoginRecheckDecision {
        if self.uses_postgres_security() {
            let Ok(key) = SecurityStateKey::lock(&self.config.security_state_namespace, principal)
            else {
                return LoginRecheckDecision::Unavailable;
            };
            let Ok(store) = self.security_state_store() else {
                return LoginRecheckDecision::Unavailable;
            };
            return store
                .recheck_verified_user_typed(
                    snapshot,
                    &key,
                    i64::from(self.config.max_failed_login_attempts),
                )
                .await;
        }

        match self.clear_login_failures(principal).await {
            Ok(()) => LoginRecheckDecision::Cleared,
            Err(LoginLockoutError::Locked) => LoginRecheckDecision::Locked,
            Err(LoginLockoutError::Unavailable) => LoginRecheckDecision::Unavailable,
        }
    }

    /// 原生账号登录使用专用的全局审计规则。通用复核仍拒绝不明确的租户范围。
    pub async fn recheck_account_login(
        &self,
        snapshot: &User,
        principal: &str,
        organization: Option<&str>,
    ) -> LoginRecheckDecision {
        let Ok(key) = SecurityStateKey::lock(&self.config.security_state_namespace, principal)
        else {
            return LoginRecheckDecision::Unavailable;
        };
        let Ok(store) = self.security_state_store() else {
            return LoginRecheckDecision::Unavailable;
        };
        store
            .recheck_account_login_typed(
                snapshot,
                &key,
                i64::from(self.config.max_failed_login_attempts),
                organization,
            )
            .await
    }

    pub async fn allow_auth_request(
        &self,
        principal: &str,
        window_seconds: i64,
        max_requests: u32,
    ) -> bool {
        matches!(
            self.auth_rate_decision(principal, window_seconds, max_requests)
                .await,
            crate::db::RateDecision::Allowed { .. }
        )
    }

    /// Preserve the distinction between an exhausted quota and an unconfirmed
    /// store decision. Each call consumes at most one quota entry.
    pub async fn auth_rate_decision(
        &self,
        principal: &str,
        window_seconds: i64,
        max_requests: u32,
    ) -> crate::db::RateDecision {
        use crate::db::RateDecision;
        if self.uses_postgres_security() {
            let Ok(key) = SecurityStateKey::rate(&self.config.security_state_namespace, principal)
            else {
                return RateDecision::Unavailable;
            };
            let Ok(store) = self.security_state_store() else {
                return RateDecision::Unavailable;
            };
            return store
                .consume_rate_typed(
                    Self::security_rate_scope(principal),
                    &key,
                    window_seconds,
                    i64::from(max_requests),
                )
                .await;
        }

        if !self.local_state_allowed() {
            return crate::db::RateDecision::Unavailable;
        }
        let now = Utc::now().timestamp();
        let threshold = now - window_seconds;
        let mut limits = self.auth_rate_limits.write().await;

        let entries = limits.entry(principal.to_string()).or_default();
        entries.retain(|ts| *ts > threshold);

        if entries.len() as u32 >= max_requests {
            return RateDecision::Exhausted {
                count: entries.len() as i64,
            };
        }

        entries.push(now);
        RateDecision::Allowed {
            count: entries.len() as i64,
        }
    }

    pub async fn allow_auth_request_pair(
        &self,
        principal_a: &str,
        max_requests_a: u32,
        principal_b: &str,
        max_requests_b: u32,
        window_seconds: i64,
    ) -> bool {
        if self.uses_postgres_security() {
            let Ok(key_a) =
                SecurityStateKey::rate(&self.config.security_state_namespace, principal_a)
            else {
                return false;
            };
            let Ok(key_b) =
                SecurityStateKey::rate(&self.config.security_state_namespace, principal_b)
            else {
                return false;
            };
            let Ok(store) = self.security_state_store() else {
                return false;
            };
            return matches!(
                store
                    .consume_rate_pair_typed(
                        Self::security_rate_scope(principal_a),
                        &key_a,
                        i64::from(max_requests_a),
                        Self::security_rate_scope(principal_b),
                        &key_b,
                        i64::from(max_requests_b),
                        window_seconds,
                    )
                    .await,
                crate::db::RatePairDecision::Allowed { .. }
            );
        }

        if !self.local_state_allowed() {
            return false;
        }
        let now = Utc::now().timestamp();
        let threshold = now - window_seconds;
        let mut limits = self.auth_rate_limits.write().await;

        let entries_a = limits.entry(principal_a.to_string()).or_default();
        entries_a.retain(|ts| *ts > threshold);
        let allowed_a = if entries_a.len() as u32 >= max_requests_a {
            false
        } else {
            entries_a.push(now);
            true
        };

        let entries_b = limits.entry(principal_b.to_string()).or_default();
        entries_b.retain(|ts| *ts > threshold);
        let allowed_b = if entries_b.len() as u32 >= max_requests_b {
            false
        } else {
            entries_b.push(now);
            true
        };

        allowed_a && allowed_b
    }
}

#[cfg(test)]
mod login_lockout_tests {
    use super::*;

    fn development_state() -> AppState {
        AppState::default()
    }

    #[tokio::test]
    async fn local_clear_never_erases_a_lock_created_after_credential_check_started() {
        let state = development_state();
        let principal = "synthetic-race";
        assert_eq!(state.is_login_locked(principal).await, Ok(false));
        state.record_login_failure(principal, 1, 300).await.unwrap();
        assert_eq!(
            state.clear_login_failures(principal).await,
            Err(LoginLockoutError::Locked)
        );
        assert_eq!(state.is_login_locked(principal).await, Ok(true));
    }

    #[tokio::test]
    async fn local_lock_expires_and_success_clears_partial_failures() {
        let state = development_state();
        let principal = "synthetic-expiry";
        state.record_login_failure(principal, 2, 300).await.unwrap();
        assert_eq!(state.clear_login_failures(principal).await, Ok(()));
        state.record_login_failure(principal, 2, 300).await.unwrap();
        assert_eq!(state.is_login_locked(principal).await, Ok(false));
        state.record_login_failure(principal, 2, 300).await.unwrap();
        assert_eq!(state.is_login_locked(principal).await, Ok(true));
        state
            .login_attempts
            .write()
            .await
            .insert(principal.into(), (0, Utc::now().timestamp() - 1));
        assert_eq!(state.is_login_locked(principal).await, Ok(false));
        assert_eq!(state.clear_login_failures(principal).await, Ok(()));
    }
}
