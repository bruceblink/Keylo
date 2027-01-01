use crate::config::Config;
use crate::db::PostgresOAuthTransactionStore;
use crate::mail::{provider_from_config, MailDeliveryError, MailMessage, MailProvider};
use crate::models::MigrationBatchJob;
use crate::models::{
    canonical_oauth_state, Keys, OAuthAuthorizationTransaction, OidcUpstreamDiscovery,
    OidcUpstreamJwks,
};
use crate::security_state_key::SecurityStateKey;
use bcrypt::verify;
use chrono::{DateTime, Utc};
use sqlx::PgPool;
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use tokio::sync::{Mutex, RwLock};

#[derive(Clone)]
pub struct AppState {
    /// JWT 签名和验证 key
    pub jwt_keys: Keys,

    /// 客户端 ID -> client_secret 的映射
    pub clients: Arc<HashMap<String, String>>,

    /// 可选：受信任的 JWT audience 白名单
    pub audiences: Arc<Vec<String>>,

    /// 数据库连接池
    pub db: Option<Arc<PgPool>>,

    /// 应用配置
    pub config: Arc<Config>,

    /// Pluggable mail delivery boundary for account self-service workflows.
    ///
    /// The provider is shared by cloned request state and must be thread-safe.
    /// It owns transport behavior only; account handlers retain ownership of
    /// token validity, persistence, rate limits, audit redaction, and rollback
    /// after delivery failure.
    pub mail_provider: Arc<dyn MailProvider>,
    /// Bound outstanding account-security mail tasks across cloned request states.
    pub(crate) account_mail_slots: Arc<tokio::sync::Semaphore>,

    /// Process-local OAuth transactions for explicitly enabled database-free development.
    oauth_states: Arc<RwLock<HashMap<String, OAuthAuthorizationTransaction>>>,

    /// 登录失败记录：client_id/username -> (failed_count, locked_until_unix_ts)
    pub login_attempts: Arc<RwLock<HashMap<String, (u32, i64)>>>,
    /// 认证接口频率限制记录：principal -> timestamps(unix)
    pub auth_rate_limits: Arc<RwLock<HashMap<String, Vec<i64>>>>,

    /// 异步迁移任务状态
    pub migration_jobs: Arc<RwLock<HashMap<String, MigrationBatchJob>>>,

    /// Validated upstream Discovery/JWKS metadata keyed by source id.
    pub oidc_upstream_metadata_cache: Arc<RwLock<HashMap<String, OidcUpstreamMetadataCacheEntry>>>,
    oidc_upstream_metadata_cache_order: Arc<Mutex<VecDeque<String>>>,
    /// Serialize cache misses so one source does not trigger duplicate upstream fills.
    pub(crate) oidc_upstream_metadata_fill_lock: Arc<Mutex<()>>,

    /// Process-local HTTP metrics exposed through the Prometheus text endpoint.
    pub runtime_metrics: Arc<RuntimeMetrics>,
}

/// Cache entry is versioned by the source's updated_at value so trust-boundary changes
/// invalidate metadata without relying on an operator to restart the process.
#[derive(Clone)]
pub struct OidcUpstreamMetadataCacheEntry {
    pub source_updated_at: DateTime<Utc>,
    pub fetched_at: DateTime<Utc>,
    pub discovery: OidcUpstreamDiscovery,
    pub jwks: Option<OidcUpstreamJwks>,
}

mod metrics;
pub use metrics::RuntimeMetrics;

impl Default for AppState {
    fn default() -> Self {
        let config = Config {
            allow_in_memory_fallback: true,
            ..Config::default()
        };
        Self::new(config, None).expect("Default Config must always produce valid JWT keys")
    }
}

/// OAuth state is unavailable when storage cannot confirm an operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OAuthStateStorageError;

/// Distinguish a confirmed active lock from an unavailable authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginLockoutError {
    Locked,
    Unavailable,
}

impl AppState {
    pub fn new(config: Config, db: Option<Arc<PgPool>>) -> Result<Self, anyhow::Error> {
        let mail_provider = provider_from_config(&config).map_err(anyhow::Error::msg)?;
        Self::new_with_mail_provider(config, db, mail_provider)
    }

    /// Build application state with an explicit mail provider for runtime adapters or tests.
    pub fn new_with_mail_provider(
        config: Config,
        db: Option<Arc<PgPool>>,
        mail_provider: Arc<dyn MailProvider>,
    ) -> Result<Self, anyhow::Error> {
        // 默认客户端，可以替换成从配置文件或数据库加载
        let mut clients = HashMap::new();
        clients.insert("web".into(), "web-secret".into());

        let audiences = config.jwt_audiences.clone();
        let jwt_keys = Keys::from_config(&config)
            .map_err(|err| anyhow::anyhow!("Failed to initialize JWT keys: {}", err))?;

        Ok(Self {
            account_mail_slots: Arc::new(tokio::sync::Semaphore::new(16)),
            jwt_keys,
            clients: Arc::new(clients),
            audiences: Arc::new(audiences),
            db,
            config: Arc::new(config),
            mail_provider,
            oauth_states: Arc::new(RwLock::new(HashMap::new())),
            login_attempts: Arc::new(RwLock::new(HashMap::new())),
            auth_rate_limits: Arc::new(RwLock::new(HashMap::new())),
            migration_jobs: Arc::new(RwLock::new(HashMap::new())),
            oidc_upstream_metadata_cache: Arc::new(RwLock::new(HashMap::new())),
            oidc_upstream_metadata_cache_order: Arc::new(Mutex::new(VecDeque::new())),
            oidc_upstream_metadata_fill_lock: Arc::new(Mutex::new(())),
            runtime_metrics: Arc::new(RuntimeMetrics::new()),
        })
    }

    /// Send one account-security message and record only its fixed delivery outcome.
    ///
    /// This is the single application boundary for mail delivery. The provider receives the
    /// message and may retain transport state, while this method preserves the original error
    /// for token rollback and records no message or recipient data in metrics.
    pub async fn deliver_mail(&self, message: MailMessage) -> Result<(), MailDeliveryError> {
        let result = self.mail_provider.send(message).await;
        self.runtime_metrics.observe_mail_delivery(result)
    }

    /// Insert one OIDC metadata entry with version protection and bounded capacity.
    pub(crate) async fn cache_oidc_upstream_metadata(
        &self,
        source_id: String,
        entry: OidcUpstreamMetadataCacheEntry,
    ) {
        let mut cache = self.oidc_upstream_metadata_cache.write().await;
        if cache
            .get(&source_id)
            .is_some_and(|current| current.source_updated_at > entry.source_updated_at)
        {
            return;
        }
        cache.insert(source_id.clone(), entry);

        let mut order = self.oidc_upstream_metadata_cache_order.lock().await;
        order.retain(|key| key != &source_id);
        order.push_back(source_id);
        while cache.len() > self.config.oidc_metadata_cache_capacity {
            let Some(oldest) = order.pop_front() else {
                break;
            };
            cache.remove(&oldest);
        }
    }

    /// 校验 client_id + secret 是否存在
    pub fn validate_client(&self, client_id: &str, client_secret: &str) -> bool {
        self.clients
            .get(client_id)
            .is_some_and(|hash| verify(client_secret, hash).unwrap_or(false))
    }

    /// 获取动态的允许 audience
    pub fn allowed_audiences(&self) -> Vec<&str> {
        self.audiences.iter().map(|s| s.as_str()).collect()
    }

    /// 从数据库重新加载客户端列表
    pub async fn reload_clients_from_db(&mut self) -> Result<(), String> {
        if let Some(db) = &self.db {
            match crate::db::get_all_active_clients(db).await {
                Ok(clients) => {
                    let mut client_map = HashMap::new();
                    for (id, secret) in clients {
                        client_map.insert(id, secret);
                    }
                    self.clients = Arc::new(client_map);
                    Ok(())
                }
                Err(e) => Err(e.to_string()),
            }
        } else {
            Err("Database not initialized".to_string())
        }
    }

    /// Allow process-local state only for explicitly enabled non-production development.
    fn local_state_allowed(&self) -> bool {
        self.db.is_none()
            && self.config.allow_in_memory_fallback
            && self.config.is_local_development()
    }

    /// Store OAuth state in PostgreSQL when a pool is configured.
    pub(crate) async fn store_oauth_transaction(
        &self,
        transaction: OAuthAuthorizationTransaction,
    ) -> Result<(), OAuthStateStorageError> {
        if !transaction.valid_at(&transaction.state, Utc::now().timestamp()) {
            return Err(OAuthStateStorageError);
        }

        if let Some(pool) = &self.db {
            let store = PostgresOAuthTransactionStore::new((**pool).clone());
            // PostgreSQL OAuth 状态必须带有版本化键元数据，避免运行时接受旧的 text-only 行。
            let key =
                SecurityStateKey::oauth(&self.config.security_state_namespace, transaction.state())
                    .map_err(|_| OAuthStateStorageError)?;
            return store
                .store_typed(&key, &transaction)
                .await
                .map_err(|_| OAuthStateStorageError);
        }
        if !self.local_state_allowed() {
            return Err(OAuthStateStorageError);
        }
        let mut states = self.oauth_states.write().await;
        let now = Utc::now().timestamp();
        states.retain(|_, record| record.expires_at > now);
        if !transaction.valid_at(&transaction.state, now) || states.contains_key(&transaction.state)
        {
            return Err(OAuthStateStorageError);
        }
        states.insert(transaction.state.clone(), transaction);
        Ok(())
    }

    pub(crate) async fn consume_oauth_transaction(
        &self,
        state: &str,
    ) -> Result<Option<OAuthAuthorizationTransaction>, OAuthStateStorageError> {
        if canonical_oauth_state(state).is_none() {
            return Ok(None);
        }
        if let Some(pool) = &self.db {
            let store = PostgresOAuthTransactionStore::new((**pool).clone());
            // 消费时重复校验同一 namespace 和 OAuth 状态族，禁止跨命名空间读取。
            let key = SecurityStateKey::oauth(&self.config.security_state_namespace, state)
                .map_err(|_| OAuthStateStorageError)?;
            return store
                .consume_typed(&key)
                .await
                .map_err(|_| OAuthStateStorageError);
        }
        if !self.local_state_allowed() {
            return Err(OAuthStateStorageError);
        }
        let mut states = self.oauth_states.write().await;
        let now = Utc::now().timestamp();
        states.retain(|_, record| record.expires_at > now);
        Ok(states
            .remove(state)
            .filter(|record| record.valid_at(state, now)))
    }
}

mod security;

#[cfg(test)]
mod tests {
    use super::{AppState, OAuthAuthorizationTransaction, OAuthStateStorageError, RuntimeMetrics};
    use crate::config::Config;
    use crate::mail::MailDeliveryError;
    use chrono::Utc;
    use std::sync::Arc;

    fn oidc_cache_entry(
        source_updated_at: chrono::DateTime<Utc>,
    ) -> super::OidcUpstreamMetadataCacheEntry {
        super::OidcUpstreamMetadataCacheEntry {
            source_updated_at,
            fetched_at: Utc::now(),
            discovery: crate::models::OidcUpstreamDiscovery {
                issuer: "https://identity.example.test".to_string(),
                authorization_endpoint: "https://identity.example.test/authorize".to_string(),
                token_endpoint: "https://identity.example.test/token".to_string(),
                jwks_uri: "https://identity.example.test/jwks".to_string(),
                userinfo_endpoint: None,
                response_types_supported: vec!["code".to_string()],
                grant_types_supported: None,
                token_endpoint_auth_methods_supported: None,
                id_token_signing_alg_values_supported: None,
            },
            jwks: None,
        }
    }

    fn oauth_state_fixture(environment: &str) -> AppState {
        AppState::new(
            Config {
                environment: environment.to_owned(),
                allow_in_memory_fallback: true,
                mail_provider: "disabled".to_owned(),
                account_email_enabled: false,
                ..Config::default()
            },
            None,
        )
        .expect("isolated OAuth state fixture must initialize")
    }

    #[tokio::test]
    async fn oidc_metadata_cache_evicts_old_entries_and_rejects_late_versions() {
        let state = AppState::new(
            Config {
                oidc_metadata_cache_capacity: 2,
                ..Config::default()
            },
            None,
        )
        .expect("bounded cache fixture must initialize");
        let base = Utc::now();
        state
            .cache_oidc_upstream_metadata("source-a".to_string(), oidc_cache_entry(base))
            .await;
        state
            .cache_oidc_upstream_metadata(
                "source-b".to_string(),
                oidc_cache_entry(base + chrono::Duration::seconds(1)),
            )
            .await;
        state
            .cache_oidc_upstream_metadata(
                "source-c".to_string(),
                oidc_cache_entry(base + chrono::Duration::seconds(2)),
            )
            .await;

        let cache = state.oidc_upstream_metadata_cache.read().await;
        assert_eq!(cache.len(), 2);
        assert!(!cache.contains_key("source-a"));
        drop(cache);

        state
            .cache_oidc_upstream_metadata(
                "source-b".to_string(),
                oidc_cache_entry(base + chrono::Duration::seconds(3)),
            )
            .await;
        state
            .cache_oidc_upstream_metadata(
                "source-b".to_string(),
                oidc_cache_entry(base + chrono::Duration::seconds(1)),
            )
            .await;
        let cache = state.oidc_upstream_metadata_cache.read().await;
        assert_eq!(
            cache
                .get("source-b")
                .expect("newer source version remains")
                .source_updated_at,
            base + chrono::Duration::seconds(3)
        );
    }

    fn oauth_transaction_fixture(expires_at: i64) -> OAuthAuthorizationTransaction {
        use crate::models::{OAuthProvider, OAuthTransactionPurpose};
        let now = Utc::now().naive_utc();
        let provider = OAuthProvider {
            id: "synthetic-provider".into(),
            name: "synthetic-provider".into(),
            client_id: "synthetic-client".into(),
            authorization_url: "https://idp.example.test/authorize".into(),
            token_url: "https://idp.example.test/token".into(),
            user_info_url: "https://idp.example.test/userinfo".into(),
            scope: "profile".into(),
            redirect_url: "https://keylo.example.test/callback".into(),
            active: true,
            created_at: now,
            updated_at: now,
        };
        OAuthAuthorizationTransaction::new(
            uuid::Uuid::new_v4().to_string(),
            expires_at,
            &provider,
            OAuthTransactionPurpose::Login,
            &"a".repeat(64),
        )
    }

    #[test]
    fn database_free_state_requires_explicit_development_fallback() {
        let config = Config {
            allow_in_memory_fallback: true,
            ..Config::default()
        };
        assert!(AppState::new(config.clone(), None).is_ok());
        let production = Config {
            environment: "production".into(),
            ..config
        };
        let production = AppState::new(production, None).unwrap();
        assert!(!production.local_state_allowed());
        let staging = Config {
            environment: "staging".into(),
            allow_in_memory_fallback: true,
            ..Config::default()
        };
        assert!(!AppState::new(staging, None).unwrap().local_state_allowed());
        assert!(!AppState::new(Config::default(), None)
            .unwrap()
            .local_state_allowed());
    }

    #[tokio::test]
    #[ignore = "requires an isolated PostgreSQL database; run in the K1.3 Rust acceptance step"]
    async fn explicit_postgres_oauth_backend_saves_and_consumes() {
        let database_url =
            std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set");
        let pool = crate::db::init_db_pool(&database_url).await.unwrap();
        crate::db::run_migrations(&pool).await.unwrap();
        let config = Config::default();
        let state = AppState::new(config, Some(Arc::new(pool.clone()))).unwrap();
        let transaction = oauth_transaction_fixture(Utc::now().timestamp() + 300);
        let key = transaction.state.clone();
        state
            .store_oauth_transaction(transaction.clone())
            .await
            .unwrap();
        let consumed = state.consume_oauth_transaction(&key).await.unwrap();
        assert!(consumed.as_ref() == Some(&transaction));
        pool.close().await;
    }

    #[tokio::test]
    async fn local_oauth_state_rejects_expired_and_duplicate_values_and_consumes_once() {
        let state = oauth_state_fixture("development");
        let now = Utc::now().timestamp();
        let expired = oauth_transaction_fixture(now - 1);
        let expired_id = expired.state.clone();
        assert_eq!(
            state.store_oauth_transaction(expired).await,
            Err(OAuthStateStorageError)
        );
        assert!(state
            .consume_oauth_transaction(&expired_id)
            .await
            .unwrap()
            .is_none());

        let record = oauth_transaction_fixture(now + 300);
        let id = record.state.clone();
        state.store_oauth_transaction(record.clone()).await.unwrap();
        let mut duplicate = record.clone();
        duplicate.expires_at = now + 600;
        assert_eq!(
            state.store_oauth_transaction(duplicate).await,
            Err(OAuthStateStorageError)
        );
        assert_eq!(
            state
                .oauth_states
                .read()
                .await
                .get(&id)
                .map(|record| record.expires_at),
            Some(now + 300)
        );
        let (first, second) = tokio::join!(
            state.consume_oauth_transaction(&id),
            state.consume_oauth_transaction(&id)
        );
        let first = first.unwrap();
        let second = second.unwrap();
        assert!(matches!(
            (&first, &second),
            (Some(_), None) | (None, Some(_))
        ));
        assert!(first.or(second).is_some_and(|consumed| consumed == record));
        assert!(state
            .consume_oauth_transaction(&id)
            .await
            .unwrap()
            .is_none());
        let stale = oauth_transaction_fixture(now - 1);
        let stale_id = stale.state.clone();
        state
            .oauth_states
            .write()
            .await
            .insert(stale_id.clone(), stale);
        assert!(state
            .consume_oauth_transaction(&stale_id)
            .await
            .unwrap()
            .is_none());
        assert!(state.oauth_states.read().await.is_empty());
    }

    #[test]
    fn oauth_transaction_records_are_versioned_and_bound_to_their_key() {
        let now = Utc::now().timestamp();
        let record = oauth_transaction_fixture(now + 300);
        let encoded = serde_json::to_value(&record).unwrap();
        assert_eq!(encoded["version"], 1);
        assert_ne!(encoded["browser_digest"], "a".repeat(64));
        let other = uuid::Uuid::new_v4().to_string();
        assert!(record.valid_at(&record.state, now));
        assert!(!record.valid_at(&other, now));
        assert!(!record.valid_at(&record.state, now + 300));
        assert!(serde_json::from_str::<OAuthAuthorizationTransaction>("1").is_err());
        let mut unknown = encoded;
        unknown["version"] = serde_json::json!(2);
        let unknown: OAuthAuthorizationTransaction = serde_json::from_value(unknown).unwrap();
        assert!(!unknown.valid_at(&unknown.state, now));
    }

    #[test]
    fn prometheus_metrics_count_authentication_and_authorization_outcomes() {
        let metrics = RuntimeMetrics::new();
        metrics.request_started();
        metrics.request_finished(200, 3);
        metrics.security_outcome("/v1/auth/token", 200);
        metrics.security_outcome("/v1/service/token", 201);
        metrics.request_started();
        metrics.request_finished(401, 4);
        metrics.security_outcome("/v1/auth/token", 401);
        metrics.security_outcome("/v1/service/token", 401);
        metrics.request_started();
        metrics.request_finished(403, 5);
        metrics.security_outcome("/v1/authorize/check", 403);
        metrics.refresh_replay_observed();
        metrics.rate_limit_rejection_observed();
        metrics.database_readiness_observed(12, true);
        metrics.database_readiness_observed(4, false);
        metrics.observe_mail_delivery(Ok(())).unwrap();
        for error in [
            MailDeliveryError::InvalidMessage,
            MailDeliveryError::NotConfigured,
            MailDeliveryError::Timeout,
            MailDeliveryError::TemporarilyUnavailable,
            MailDeliveryError::Rejected,
        ] {
            assert_eq!(metrics.observe_mail_delivery(Err(error)), Err(error));
        }

        let text = metrics.prometheus_text();

        assert!(text.contains("keylo_authentication_successes_total 2"));
        assert!(text.contains("keylo_authentication_failures_total 2"));
        assert!(text.contains("keylo_authorization_denials_total 1"));
        assert!(text.contains("keylo_refresh_replays_total 1"));
        assert!(text.contains("keylo_rate_limit_rejections_total 1"));
        assert!(text.contains("keylo_database_readiness_duration_milliseconds_count 2"));
        assert!(text.contains("keylo_database_readiness_successes_total 1"));
        assert!(text.contains("keylo_database_readiness_failures_total 1"));
        assert!(text.contains("keylo_mail_deliveries_total{outcome=\"success\"} 1"));
        assert!(text.contains("keylo_mail_deliveries_total{outcome=\"invalid_message\"} 1"));
        assert!(text.contains("keylo_mail_deliveries_total{outcome=\"not_configured\"} 1"));
        assert!(text.contains("keylo_mail_deliveries_total{outcome=\"timeout\"} 1"));
        assert!(text.contains("keylo_mail_deliveries_total{outcome=\"temporarily_unavailable\"} 1"));
        assert!(text.contains("keylo_mail_deliveries_total{outcome=\"rejected\"} 1"));
        assert!(text.contains("keylo_http_requests_in_flight 0"));
        assert!(text.contains("keylo_http_request_duration_milliseconds_bucket{le=\"10\"} 3"));
        assert!(text.contains("keylo_http_request_duration_milliseconds_bucket{le=\"+Inf\"} 3"));
    }
}
