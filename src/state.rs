use crate::config::Config;
use crate::db::{LoginRecheckDecision, PostgresOAuthTransactionStore, PostgresSecurityStateStore};
use crate::mail::{provider_from_config, MailDeliveryError, MailMessage, MailProvider};
use crate::models::MigrationBatchJob;
use crate::models::{
    canonical_oauth_state, Keys, OAuthAuthorizationTransaction, OidcUpstreamDiscovery,
    OidcUpstreamJwks, User,
};
use crate::security_state_key::SecurityStateKey;
use bcrypt::verify;
use chrono::{DateTime, Utc};
use redis::AsyncCommands;
use sqlx::PgPool;
use std::collections::{hash_map::RandomState, HashMap, VecDeque};
use std::hash::BuildHasher;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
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

    /// Local OAuth transaction storage for explicitly non-Redis development.
    oauth_states: Arc<RwLock<HashMap<String, OAuthAuthorizationTransaction>>>,

    oauth_backend: Arc<OAuthStateBackend>,
    security_backend: Arc<SecurityStateBackend>,

    /// 登录失败记录：client_id/username -> (failed_count, locked_until_unix_ts)
    pub login_attempts: Arc<RwLock<HashMap<String, (u32, i64)>>>,
    /// Bounded, process-local serialization of Redis lockout operations.
    /// All cloned request states share the same shards. Redis still owns
    /// the lock/counter data; the guard is not an alternate state store.
    login_lockout_guards: Arc<LoginLockoutGuards>,

    /// 认证接口频率限制记录：principal -> timestamps(unix)
    pub auth_rate_limits: Arc<RwLock<HashMap<String, Vec<i64>>>>,

    /// Redis 客户端（可选）
    pub redis_client: Option<redis::Client>,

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

#[derive(Clone)]
enum OAuthStateBackend {
    Local,
    Redis,
    Postgres(PostgresOAuthTransactionStore),
}

#[derive(Clone)]
enum SecurityStateBackend {
    Local,
    Redis,
    Postgres,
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

/// Small fixed-cardinality HTTP metrics that remain safe to expose without request identifiers.
pub struct RuntimeMetrics {
    requests_total: AtomicU64,
    responses_2xx_total: AtomicU64,
    responses_4xx_total: AtomicU64,
    responses_5xx_total: AtomicU64,
    authentication_successes_total: AtomicU64,
    authentication_failures_total: AtomicU64,
    authorization_denials_total: AtomicU64,
    refresh_replays_total: AtomicU64,
    rate_limit_rejections_total: AtomicU64,
    in_flight: AtomicU64,
    duration_milliseconds_total: AtomicU64,
    duration_milliseconds_count: AtomicU64,
    duration_milliseconds_buckets: [AtomicU64; 5],
    database_readiness_duration_milliseconds_total: AtomicU64,
    database_readiness_duration_milliseconds_count: AtomicU64,
    database_readiness_duration_milliseconds_buckets: [AtomicU64; 5],
    database_readiness_successes_total: AtomicU64,
    database_readiness_failures_total: AtomicU64,
    redis_readiness_duration_milliseconds_total: AtomicU64,
    redis_readiness_duration_milliseconds_count: AtomicU64,
    redis_readiness_duration_milliseconds_buckets: [AtomicU64; 5],
    redis_readiness_successes_total: AtomicU64,
    redis_readiness_failures_total: AtomicU64,
    mail_delivery_successes_total: AtomicU64,
    mail_delivery_invalid_message_total: AtomicU64,
    mail_delivery_not_configured_total: AtomicU64,
    mail_delivery_timeouts_total: AtomicU64,
    mail_delivery_temporarily_unavailable_total: AtomicU64,
    mail_delivery_rejected_total: AtomicU64,
}

impl RuntimeMetrics {
    pub fn new() -> Self {
        Self {
            requests_total: AtomicU64::new(0),
            responses_2xx_total: AtomicU64::new(0),
            responses_4xx_total: AtomicU64::new(0),
            responses_5xx_total: AtomicU64::new(0),
            authentication_successes_total: AtomicU64::new(0),
            authentication_failures_total: AtomicU64::new(0),
            authorization_denials_total: AtomicU64::new(0),
            refresh_replays_total: AtomicU64::new(0),
            rate_limit_rejections_total: AtomicU64::new(0),
            in_flight: AtomicU64::new(0),
            duration_milliseconds_total: AtomicU64::new(0),
            duration_milliseconds_count: AtomicU64::new(0),
            duration_milliseconds_buckets: std::array::from_fn(|_| AtomicU64::new(0)),
            database_readiness_duration_milliseconds_total: AtomicU64::new(0),
            database_readiness_duration_milliseconds_count: AtomicU64::new(0),
            database_readiness_duration_milliseconds_buckets: std::array::from_fn(|_| {
                AtomicU64::new(0)
            }),
            database_readiness_successes_total: AtomicU64::new(0),
            database_readiness_failures_total: AtomicU64::new(0),
            redis_readiness_duration_milliseconds_total: AtomicU64::new(0),
            redis_readiness_duration_milliseconds_count: AtomicU64::new(0),
            redis_readiness_duration_milliseconds_buckets: std::array::from_fn(|_| {
                AtomicU64::new(0)
            }),
            redis_readiness_successes_total: AtomicU64::new(0),
            redis_readiness_failures_total: AtomicU64::new(0),
            mail_delivery_successes_total: AtomicU64::new(0),
            mail_delivery_invalid_message_total: AtomicU64::new(0),
            mail_delivery_not_configured_total: AtomicU64::new(0),
            mail_delivery_timeouts_total: AtomicU64::new(0),
            mail_delivery_temporarily_unavailable_total: AtomicU64::new(0),
            mail_delivery_rejected_total: AtomicU64::new(0),
        }
    }

    /// Start one request and return a snapshot that can later emit only fixed-cardinality metrics.
    pub fn request_started(&self) {
        self.requests_total.fetch_add(1, Ordering::Relaxed);
        self.in_flight.fetch_add(1, Ordering::Relaxed);
    }

    /// Record the completed response while balancing the in-flight request counter.
    pub fn request_finished(&self, status: u16, duration_milliseconds: u64) {
        match status / 100 {
            2 => self.responses_2xx_total.fetch_add(1, Ordering::Relaxed),
            4 => self.responses_4xx_total.fetch_add(1, Ordering::Relaxed),
            5 => self.responses_5xx_total.fetch_add(1, Ordering::Relaxed),
            _ => 0,
        };
        self.duration_milliseconds_total
            .fetch_add(duration_milliseconds, Ordering::Relaxed);
        self.duration_milliseconds_count
            .fetch_add(1, Ordering::Relaxed);
        for (index, upper_bound) in [10, 50, 100, 500, 1_000].iter().enumerate() {
            if duration_milliseconds <= *upper_bound {
                self.duration_milliseconds_buckets[index].fetch_add(1, Ordering::Relaxed);
            }
        }
        self.in_flight.fetch_sub(1, Ordering::Relaxed);
    }

    /// Count only well-known authentication endpoints and generic authorization denials.
    pub fn security_outcome(&self, path: &str, status: u16) {
        if matches!(
            path,
            "/v1/auth/token"
                | "/v1/admin/token"
                | "/v1/service/token"
                | "/v1/oidc/login"
                | "/v1/upstream/oidc/callback"
        ) {
            if (200..300).contains(&status) {
                self.authentication_successes_total
                    .fetch_add(1, Ordering::Relaxed);
            } else if (400..600).contains(&status) {
                self.authentication_failures_total
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
        if status == 403 {
            self.authorization_denials_total
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Record a confirmed refresh-session replay after its atomic consume operation rejects it.
    pub fn refresh_replay_observed(&self) {
        self.refresh_replays_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Record an authentication request rejected by the configured rate limiter.
    pub fn rate_limit_rejection_observed(&self) {
        self.rate_limit_rejections_total
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Records one database readiness result and its duration without host or query labels.
    pub fn database_readiness_observed(&self, duration_milliseconds: u64, succeeded: bool) {
        record_duration(
            duration_milliseconds,
            &self.database_readiness_duration_milliseconds_total,
            &self.database_readiness_duration_milliseconds_count,
            &self.database_readiness_duration_milliseconds_buckets,
        );
        readiness_outcome_observed(
            succeeded,
            &self.database_readiness_successes_total,
            &self.database_readiness_failures_total,
        );
    }

    /// Records one Redis connection-and-ping readiness result without leaking host or key details.
    pub fn redis_readiness_observed(&self, duration_milliseconds: u64, succeeded: bool) {
        record_duration(
            duration_milliseconds,
            &self.redis_readiness_duration_milliseconds_total,
            &self.redis_readiness_duration_milliseconds_count,
            &self.redis_readiness_duration_milliseconds_buckets,
        );
        readiness_outcome_observed(
            succeeded,
            &self.redis_readiness_successes_total,
            &self.redis_readiness_failures_total,
        );
    }

    /// Record one mail attempt using a closed outcome set and return its original result.
    ///
    /// The outcome names are deliberately fixed so Prometheus cardinality cannot grow with
    /// recipient addresses, account identifiers, tokens, message content, or SMTP replies.
    pub fn observe_mail_delivery(
        &self,
        result: Result<(), MailDeliveryError>,
    ) -> Result<(), MailDeliveryError> {
        match result {
            Ok(()) => {
                self.mail_delivery_successes_total
                    .fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
            Err(error) => {
                let counter = match error {
                    MailDeliveryError::InvalidMessage => &self.mail_delivery_invalid_message_total,
                    MailDeliveryError::NotConfigured => &self.mail_delivery_not_configured_total,
                    MailDeliveryError::Timeout => &self.mail_delivery_timeouts_total,
                    MailDeliveryError::TemporarilyUnavailable => {
                        &self.mail_delivery_temporarily_unavailable_total
                    }
                    MailDeliveryError::Rejected => &self.mail_delivery_rejected_total,
                };
                counter.fetch_add(1, Ordering::Relaxed);
                Err(error)
            }
        }
    }

    /// Render Prometheus text exposition without labels that could leak request or identity values.
    pub fn prometheus_text(&self) -> String {
        format!(
            "# TYPE keylo_mail_deliveries_total counter\nkeylo_mail_deliveries_total{{outcome=\"success\"}} {}\nkeylo_mail_deliveries_total{{outcome=\"invalid_message\"}} {}\nkeylo_mail_deliveries_total{{outcome=\"not_configured\"}} {}\nkeylo_mail_deliveries_total{{outcome=\"timeout\"}} {}\nkeylo_mail_deliveries_total{{outcome=\"temporarily_unavailable\"}} {}\nkeylo_mail_deliveries_total{{outcome=\"rejected\"}} {}\n# TYPE keylo_http_requests_total counter\nkeylo_http_requests_total {}\n# TYPE keylo_http_responses_total counter\nkeylo_http_responses_total{{status_class=\"2xx\"}} {}\nkeylo_http_responses_total{{status_class=\"4xx\"}} {}\nkeylo_http_responses_total{{status_class=\"5xx\"}} {}\n# TYPE keylo_authentication_successes_total counter\nkeylo_authentication_successes_total {}\n# TYPE keylo_authentication_failures_total counter\nkeylo_authentication_failures_total {}\n# TYPE keylo_authorization_denials_total counter\nkeylo_authorization_denials_total {}\n# TYPE keylo_refresh_replays_total counter\nkeylo_refresh_replays_total {}\n# TYPE keylo_rate_limit_rejections_total counter\nkeylo_rate_limit_rejections_total {}\n# TYPE keylo_http_requests_in_flight gauge\nkeylo_http_requests_in_flight {}\n# TYPE keylo_http_request_duration_milliseconds histogram\nkeylo_http_request_duration_milliseconds_bucket{{le=\"10\"}} {}\nkeylo_http_request_duration_milliseconds_bucket{{le=\"50\"}} {}\nkeylo_http_request_duration_milliseconds_bucket{{le=\"100\"}} {}\nkeylo_http_request_duration_milliseconds_bucket{{le=\"500\"}} {}\nkeylo_http_request_duration_milliseconds_bucket{{le=\"1000\"}} {}\nkeylo_http_request_duration_milliseconds_bucket{{le=\"+Inf\"}} {}\nkeylo_http_request_duration_milliseconds_sum {}\nkeylo_http_request_duration_milliseconds_count {}\n# TYPE keylo_database_readiness_duration_milliseconds histogram\nkeylo_database_readiness_duration_milliseconds_bucket{{le=\"10\"}} {}\nkeylo_database_readiness_duration_milliseconds_bucket{{le=\"50\"}} {}\nkeylo_database_readiness_duration_milliseconds_bucket{{le=\"100\"}} {}\nkeylo_database_readiness_duration_milliseconds_bucket{{le=\"500\"}} {}\nkeylo_database_readiness_duration_milliseconds_bucket{{le=\"1000\"}} {}\nkeylo_database_readiness_duration_milliseconds_bucket{{le=\"+Inf\"}} {}\nkeylo_database_readiness_duration_milliseconds_sum {}\nkeylo_database_readiness_duration_milliseconds_count {}\n# TYPE keylo_database_readiness_successes_total counter\nkeylo_database_readiness_successes_total {}\n# TYPE keylo_database_readiness_failures_total counter\nkeylo_database_readiness_failures_total {}\n# TYPE keylo_redis_readiness_duration_milliseconds histogram\nkeylo_redis_readiness_duration_milliseconds_bucket{{le=\"10\"}} {}\nkeylo_redis_readiness_duration_milliseconds_bucket{{le=\"50\"}} {}\nkeylo_redis_readiness_duration_milliseconds_bucket{{le=\"100\"}} {}\nkeylo_redis_readiness_duration_milliseconds_bucket{{le=\"500\"}} {}\nkeylo_redis_readiness_duration_milliseconds_bucket{{le=\"1000\"}} {}\nkeylo_redis_readiness_duration_milliseconds_bucket{{le=\"+Inf\"}} {}\nkeylo_redis_readiness_duration_milliseconds_sum {}\nkeylo_redis_readiness_duration_milliseconds_count {}\n# TYPE keylo_redis_readiness_successes_total counter\nkeylo_redis_readiness_successes_total {}\n# TYPE keylo_redis_readiness_failures_total counter\nkeylo_redis_readiness_failures_total {}\n",
            self.mail_delivery_successes_total.load(Ordering::Relaxed),
            self.mail_delivery_invalid_message_total.load(Ordering::Relaxed),
            self.mail_delivery_not_configured_total.load(Ordering::Relaxed),
            self.mail_delivery_timeouts_total.load(Ordering::Relaxed),
            self.mail_delivery_temporarily_unavailable_total
                .load(Ordering::Relaxed),
            self.mail_delivery_rejected_total.load(Ordering::Relaxed),
            self.requests_total.load(Ordering::Relaxed),
            self.responses_2xx_total.load(Ordering::Relaxed),
            self.responses_4xx_total.load(Ordering::Relaxed),
            self.responses_5xx_total.load(Ordering::Relaxed),
            self.authentication_successes_total.load(Ordering::Relaxed),
            self.authentication_failures_total.load(Ordering::Relaxed),
            self.authorization_denials_total.load(Ordering::Relaxed),
            self.refresh_replays_total.load(Ordering::Relaxed),
            self.rate_limit_rejections_total.load(Ordering::Relaxed),
            self.in_flight.load(Ordering::Relaxed),
            self.duration_milliseconds_buckets[0].load(Ordering::Relaxed),
            self.duration_milliseconds_buckets[1].load(Ordering::Relaxed),
            self.duration_milliseconds_buckets[2].load(Ordering::Relaxed),
            self.duration_milliseconds_buckets[3].load(Ordering::Relaxed),
            self.duration_milliseconds_buckets[4].load(Ordering::Relaxed),
            self.duration_milliseconds_count.load(Ordering::Relaxed),
            self.duration_milliseconds_total.load(Ordering::Relaxed),
            self.duration_milliseconds_count.load(Ordering::Relaxed),
            self.database_readiness_duration_milliseconds_buckets[0].load(Ordering::Relaxed),
            self.database_readiness_duration_milliseconds_buckets[1].load(Ordering::Relaxed),
            self.database_readiness_duration_milliseconds_buckets[2].load(Ordering::Relaxed),
            self.database_readiness_duration_milliseconds_buckets[3].load(Ordering::Relaxed),
            self.database_readiness_duration_milliseconds_buckets[4].load(Ordering::Relaxed),
            self.database_readiness_duration_milliseconds_count.load(Ordering::Relaxed),
            self.database_readiness_duration_milliseconds_total.load(Ordering::Relaxed),
            self.database_readiness_duration_milliseconds_count.load(Ordering::Relaxed),
            self.database_readiness_successes_total.load(Ordering::Relaxed),
            self.database_readiness_failures_total.load(Ordering::Relaxed),
            self.redis_readiness_duration_milliseconds_buckets[0].load(Ordering::Relaxed),
            self.redis_readiness_duration_milliseconds_buckets[1].load(Ordering::Relaxed),
            self.redis_readiness_duration_milliseconds_buckets[2].load(Ordering::Relaxed),
            self.redis_readiness_duration_milliseconds_buckets[3].load(Ordering::Relaxed),
            self.redis_readiness_duration_milliseconds_buckets[4].load(Ordering::Relaxed),
            self.redis_readiness_duration_milliseconds_count.load(Ordering::Relaxed),
            self.redis_readiness_duration_milliseconds_total.load(Ordering::Relaxed),
            self.redis_readiness_duration_milliseconds_count.load(Ordering::Relaxed),
            self.redis_readiness_successes_total.load(Ordering::Relaxed),
            self.redis_readiness_failures_total.load(Ordering::Relaxed),
        )
    }
}

/// Updates histogram counters using shared fixed latency buckets.
fn record_duration(
    duration_milliseconds: u64,
    total: &AtomicU64,
    count: &AtomicU64,
    buckets: &[AtomicU64; 5],
) {
    total.fetch_add(duration_milliseconds, Ordering::Relaxed);
    count.fetch_add(1, Ordering::Relaxed);
    for (index, upper_bound) in [10, 50, 100, 500, 1_000].iter().enumerate() {
        if duration_milliseconds <= *upper_bound {
            buckets[index].fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Increments the fixed success or failure counter for one dependency readiness probe.
fn readiness_outcome_observed(succeeded: bool, successes: &AtomicU64, failures: &AtomicU64) {
    if succeeded {
        successes.fetch_add(1, Ordering::Relaxed);
    } else {
        failures.fetch_add(1, Ordering::Relaxed);
    }
}

impl Default for RuntimeMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl Default for AppState {
    fn default() -> Self {
        Self::new(Config::default(), None)
            .expect("Default Config must always produce valid JWT keys")
    }
}

/// OAuth state is unavailable when its selected storage cannot confirm an
/// operation. Never expose a Redis diagnostic or the state value to callers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OAuthStateStorageError;

/// Distinguish a confirmed active lock from an unavailable authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginLockoutError {
    Locked,
    Unavailable,
}

const REDIS_LOGIN_LOCKOUT_TIMEOUT: Duration = Duration::from_secs(3);
const LOGIN_LOCKOUT_SHARDS: usize = 64;

struct LoginLockoutGuards {
    shards: [Mutex<()>; LOGIN_LOCKOUT_SHARDS],
    hash_builder: RandomState,
}

impl LoginLockoutGuards {
    fn new() -> Self {
        Self {
            shards: std::array::from_fn(|_| Mutex::new(())),
            hash_builder: RandomState::new(),
        }
    }

    fn for_principal(&self, principal: &str) -> &Mutex<()> {
        let index = (self.hash_builder.hash_one(principal) % LOGIN_LOCKOUT_SHARDS as u64) as usize;
        &self.shards[index]
    }
}

#[derive(Clone, Copy)]
enum LoginLockoutOperation {
    Check,
    Record { threshold: u32, ttl: i64 },
    Clear { threshold: u32, ttl: i64 },
}

fn invalid_login_lockout_value() -> redis::RedisError {
    redis::RedisError::from((
        redis::ErrorKind::Server(redis::ServerErrorKind::ResponseError),
        "Invalid login lockout value",
    ))
}

fn parse_login_lockout_integer(value: &str) -> redis::RedisResult<i64> {
    // Accept the canonical nonnegative decimal representation used by
    // Redis INCR and released Keylo versions. Do not narrow to u32.
    let parsed = value
        .parse::<i64>()
        .map_err(|_| invalid_login_lockout_value())?;
    if parsed < 0 || parsed.to_string() != value {
        return Err(invalid_login_lockout_value());
    }
    Ok(parsed)
}

async fn redis_login_lock_marker(
    conn: &mut redis::aio::MultiplexedConnection,
    key: &str,
) -> redis::RedisResult<Option<i64>> {
    let raw: Option<String> = conn.get(key).await?;
    raw.as_deref()
        .map(|value| {
            let deadline = parse_login_lockout_integer(value)?;
            if deadline == 0 {
                return Err(invalid_login_lockout_value());
            }
            Ok(deadline)
        })
        .transpose()
}

async fn redis_login_failure_count(
    conn: &mut redis::aio::MultiplexedConnection,
    key: &str,
) -> redis::RedisResult<i64> {
    let raw: Option<String> = conn.get(key).await?;
    raw.as_deref()
        .map(parse_login_lockout_integer)
        .transpose()
        .map(|count| count.unwrap_or(0))
}

async fn redis_retire_login_failures(
    conn: &mut redis::aio::MultiplexedConnection,
    key: &str,
) -> redis::RedisResult<()> {
    match conn.del::<_, u64>(key).await? {
        0 | 1 => Ok(()),
        _ => Err(invalid_login_lockout_value()),
    }
}

/// Publish a lock before retiring its counter. An existing key is never
/// overwritten or deleted, including a stale marker with an inconsistent
/// TTL. This prevents even a late write or clear from erasing a newer lock.
/// A physically expired Redis key permits a fresh lock; an inconsistent
/// stale key blocks this transition until it expires or is repaired.
async fn redis_install_login_lock(
    conn: &mut redis::aio::MultiplexedConnection,
    lock_key: &str,
    fail_key: &str,
    ttl: i64,
) -> redis::RedisResult<()> {
    let expires = Utc::now()
        .timestamp()
        .checked_add(ttl)
        .ok_or_else(invalid_login_lockout_value)?;
    let ack: Option<String> = redis::cmd("SET")
        .arg(lock_key)
        .arg(expires)
        .arg("EX")
        .arg(ttl)
        .arg("NX")
        .query_async(conn)
        .await?;
    match ack.as_deref() {
        Some("OK") => redis_retire_login_failures(conn, fail_key).await,
        None if redis_login_lock_marker(conn, lock_key)
            .await?
            .is_some_and(|until| until > Utc::now().timestamp()) =>
        {
            Ok(())
        }
        _ => Err(invalid_login_lockout_value()),
    }
}

async fn redis_login_lockout_transition(
    conn: &mut redis::aio::MultiplexedConnection,
    lock_key: &str,
    fail_key: &str,
    operation: LoginLockoutOperation,
) -> redis::RedisResult<bool> {
    let marker = redis_login_lock_marker(conn, lock_key).await?;
    if marker.is_some_and(|until| until > Utc::now().timestamp()) {
        return Ok(true);
    }
    match operation {
        LoginLockoutOperation::Check => Ok(false),
        LoginLockoutOperation::Clear { threshold, ttl } => {
            let count = redis_login_failure_count(conn, fail_key).await?;
            if count == i64::MAX {
                return Err(invalid_login_lockout_value());
            }
            if count >= i64::from(threshold) {
                // A previous partial transition may have incremented the
                // counter but failed to install the lock. A subsequent
                // successful credential check must not erase that count.
                redis_install_login_lock(conn, lock_key, fail_key, ttl).await?;
                return Ok(true);
            }
            // A success never deletes the lock key. The second read
            // also rejects a new lock observed during this operation.
            redis_retire_login_failures(conn, fail_key).await?;
            Ok(redis_login_lock_marker(conn, lock_key)
                .await?
                .is_some_and(|until| until > Utc::now().timestamp()))
        }
        LoginLockoutOperation::Record { threshold, ttl } => {
            let count = redis_login_failure_count(conn, fail_key).await?;
            count
                .checked_add(1)
                .ok_or_else(invalid_login_lockout_value)?;
            // Preserve the existing atomic Redis increment. Both replies
            // are required: a partially applied command batch is an error.
            // Repair a missing expiry on the next confirmed increment.
            let (next, expiry_confirmed): (i64, bool) = redis::pipe()
                .cmd("INCR")
                .arg(fail_key)
                .cmd("EXPIRE")
                .arg(fail_key)
                .arg(ttl)
                .query_async(conn)
                .await?;
            if next <= 0 || !expiry_confirmed {
                return Err(invalid_login_lockout_value());
            }
            if next >= i64::from(threshold) {
                redis_install_login_lock(conn, lock_key, fail_key, ttl).await?;
            }
            Ok(false)
        }
    }
}

const REDIS_OAUTH_STATE_TIMEOUT: Duration = Duration::from_secs(3);

// Bound the Redis connection and each command batch. A failed or
// ambiguous counter update must never be interpreted as an allowance.
const REDIS_RATE_LIMIT_TIMEOUT: Duration = Duration::from_secs(3);

fn accepted_redis_rate_count(reply: Option<redis::RedisResult<(i64, bool)>>) -> Option<i64> {
    match reply {
        Some(Ok((count, true))) if count > 0 => Some(count),
        _ => None,
    }
}

async fn redis_auth_rate_count(
    conn: &mut redis::aio::MultiplexedConnection,
    key: &str,
    window_seconds: i64,
) -> Option<i64> {
    // A non-transactional pipeline uses the existing Redis ACL permissions.
    // Both replies are required: an ACL/command error cannot grant quota.
    // Refreshing the TTL cannot extend the rate window because the key
    // contains the fixed time bucket. It also repairs an absent TTL after
    // a previous partial command failure.
    let mut commands = redis::pipe();
    commands
        .cmd("INCR")
        .arg(key)
        .cmd("EXPIRE")
        .arg(key)
        .arg(window_seconds.max(1));
    let reply = tokio::time::timeout(
        REDIS_RATE_LIMIT_TIMEOUT,
        commands.query_async::<(i64, bool)>(conn),
    )
    .await
    .ok();
    let count = accepted_redis_rate_count(reply);
    if count.is_none() {
        tracing::warn!("Redis rate counter update failed; denying request");
    }
    count
}

impl AppState {
    fn redis_key(&self, suffix: &str) -> String {
        format!("{}:{}", self.config.redis_key_prefix, suffix)
    }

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
        let redis_client = config
            .redis_url
            .as_deref()
            .and_then(|url| redis::Client::open(url).ok());
        let jwt_keys = Keys::from_config(&config)
            .map_err(|err| anyhow::anyhow!("Failed to initialize JWT keys: {}", err))?;
        let oauth_backend = match config.oauth_state_backend.as_str() {
            "local" if config.is_production() => {
                anyhow::bail!("OAUTH_STATE_BACKEND=local is not allowed in production")
            }
            "local" => OAuthStateBackend::Local,
            "redis" => {
                if redis_client.is_none() {
                    anyhow::bail!("OAUTH_STATE_BACKEND=redis requires Redis configuration")
                }
                OAuthStateBackend::Redis
            }
            "postgres" => {
                let pool = db.as_ref().ok_or_else(|| {
                    anyhow::anyhow!("OAUTH_STATE_BACKEND=postgres requires a database pool")
                })?;
                OAuthStateBackend::Postgres(PostgresOAuthTransactionStore::new((**pool).clone()))
            }
            "auto" => {
                if config.is_production() || config.redis_url.is_some() {
                    OAuthStateBackend::Redis
                } else {
                    OAuthStateBackend::Local
                }
            }
            _ => anyhow::bail!("invalid OAUTH_STATE_BACKEND"),
        };
        let security_backend = match config.security_state_backend.as_str() {
            "local" if config.is_production() => {
                anyhow::bail!("SECURITY_STATE_BACKEND=local is not allowed in production")
            }
            "local" => SecurityStateBackend::Local,
            "redis" => {
                if redis_client.is_none() {
                    anyhow::bail!("SECURITY_STATE_BACKEND=redis requires Redis configuration")
                }
                SecurityStateBackend::Redis
            }
            "postgres" => {
                if db.is_none() {
                    anyhow::bail!("SECURITY_STATE_BACKEND=postgres requires a database pool")
                }
                SecurityStateBackend::Postgres
            }
            "auto" => {
                if config.is_production() || config.redis_url.is_some() {
                    SecurityStateBackend::Redis
                } else {
                    SecurityStateBackend::Local
                }
            }
            _ => anyhow::bail!("invalid SECURITY_STATE_BACKEND"),
        };

        Ok(Self {
            jwt_keys,
            clients: Arc::new(clients),
            audiences: Arc::new(audiences),
            db,
            config: Arc::new(config),
            mail_provider,
            oauth_states: Arc::new(RwLock::new(HashMap::new())),
            oauth_backend: Arc::new(oauth_backend),
            security_backend: Arc::new(security_backend),
            login_attempts: Arc::new(RwLock::new(HashMap::new())),
            login_lockout_guards: Arc::new(LoginLockoutGuards::new()),
            auth_rate_limits: Arc::new(RwLock::new(HashMap::new())),
            redis_client,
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

    /// Select the OAuth state backend from startup configuration, not from
    /// the outcome of a particular Redis operation.
    pub(crate) async fn store_oauth_transaction(
        &self,
        transaction: OAuthAuthorizationTransaction,
    ) -> Result<(), OAuthStateStorageError> {
        if !transaction.valid_at(&transaction.state, Utc::now().timestamp()) {
            return Err(OAuthStateStorageError);
        }

        if let OAuthStateBackend::Postgres(store) = self.oauth_backend.as_ref() {
            // PostgreSQL OAuth 状态必须带有版本化键元数据，避免运行时接受旧的 text-only 行。
            let key = SecurityStateKey::oauth(&self.config.redis_key_prefix, transaction.state())
                .map_err(|_| OAuthStateStorageError)?;
            return store
                .store_typed(&key, &transaction)
                .await
                .map_err(|_| OAuthStateStorageError);
        }
        if matches!(self.oauth_backend.as_ref(), OAuthStateBackend::Redis) {
            let client = self.redis_client.as_ref().ok_or(OAuthStateStorageError)?;
            let key = self.redis_key(&format!("oauth:state:{}", transaction.state));
            let encoded =
                serde_json::to_string(&transaction).map_err(|_| OAuthStateStorageError)?;
            // Preserve the released key format, ACL and bounded SET NX EXAT
            // contract. The value is now a versioned, bound transaction.
            let result = tokio::time::timeout(REDIS_OAUTH_STATE_TIMEOUT, async {
                let mut conn = client.get_multiplexed_async_connection().await?;
                redis::cmd("SET")
                    .arg(&key)
                    .arg(encoded)
                    .arg("EXAT")
                    .arg(transaction.expires_at)
                    .arg("NX")
                    .query_async::<Option<String>>(&mut conn)
                    .await
            })
            .await;
            return match result {
                Ok(Ok(Some(ack))) if ack == "OK" => Ok(()),
                _ => {
                    tracing::warn!("OAuth transaction storage did not confirm insertion");
                    Err(OAuthStateStorageError)
                }
            };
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
        if let OAuthStateBackend::Postgres(store) = self.oauth_backend.as_ref() {
            // 消费时重复校验同一 namespace 和 OAuth 状态族，禁止跨命名空间读取。
            let key = SecurityStateKey::oauth(&self.config.redis_key_prefix, state)
                .map_err(|_| OAuthStateStorageError)?;
            return store
                .consume_typed(&key)
                .await
                .map_err(|_| OAuthStateStorageError);
        }
        if matches!(self.oauth_backend.as_ref(), OAuthStateBackend::Redis) {
            let client = self.redis_client.as_ref().ok_or(OAuthStateStorageError)?;
            let key = self.redis_key(&format!("oauth:state:{state}"));
            // GETDEL is the sole consumption point. Legacy markers, unknown
            // versions and invalid records cannot authorize a callback.
            let result = tokio::time::timeout(REDIS_OAUTH_STATE_TIMEOUT, async {
                let mut conn = client.get_multiplexed_async_connection().await?;
                conn.get_del::<_, Option<String>>(&key).await
            })
            .await;
            return match result {
                Ok(Ok(value)) => Ok(value
                    .and_then(|value| {
                        serde_json::from_str::<OAuthAuthorizationTransaction>(&value).ok()
                    })
                    .filter(|record| record.valid_at(state, Utc::now().timestamp()))),
                _ => {
                    tracing::warn!("OAuth transaction storage could not confirm consumption");
                    Err(OAuthStateStorageError)
                }
            };
        }

        let mut states = self.oauth_states.write().await;
        let now = Utc::now().timestamp();
        states.retain(|_, record| record.expires_at > now);
        Ok(states
            .remove(state)
            .filter(|record| record.valid_at(state, now)))
    }

    fn login_lockout_requires_redis(&self) -> bool {
        matches!(self.security_backend.as_ref(), SecurityStateBackend::Redis)
    }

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
        matches!(
            self.security_backend.as_ref(),
            SecurityStateBackend::Postgres
        )
    }

    /// One budget includes shard acquisition, connection and commands.
    /// The released Keylo ACL allows GET, INCR, EXPIRE, SET and DEL but
    /// denies EVAL and Redis transactions. Serialize within this service
    /// instance without requiring changes to any existing deployment.
    async fn redis_login_lockout(
        &self,
        principal: &str,
        operation: LoginLockoutOperation,
    ) -> Result<bool, LoginLockoutError> {
        let client = self
            .redis_client
            .as_ref()
            .ok_or(LoginLockoutError::Unavailable)?;
        let lock_key = self.redis_key(&format!("auth:lock:{principal}"));
        let fail_key = self.redis_key(&format!("auth:fail:{principal}"));
        let result = tokio::time::timeout(REDIS_LOGIN_LOCKOUT_TIMEOUT, async {
            let _guard = self
                .login_lockout_guards
                .for_principal(principal)
                .lock()
                .await;
            let mut conn = client.get_multiplexed_async_connection().await?;
            redis_login_lockout_transition(&mut conn, &lock_key, &fail_key, operation).await
        })
        .await;
        match result {
            Ok(Ok(locked)) => Ok(locked),
            _ => {
                tracing::warn!("Login lockout storage did not confirm operation");
                Err(LoginLockoutError::Unavailable)
            }
        }
    }

    pub async fn is_login_locked(&self, principal: &str) -> Result<bool, LoginLockoutError> {
        if self.uses_postgres_security() {
            let key = SecurityStateKey::lock(&self.config.redis_key_prefix, principal)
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
        if self.login_lockout_requires_redis() {
            return self
                .redis_login_lockout(principal, LoginLockoutOperation::Check)
                .await;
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
            let key = SecurityStateKey::lock(&self.config.redis_key_prefix, principal)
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
        if self.login_lockout_requires_redis() {
            self.redis_login_lockout(
                principal,
                LoginLockoutOperation::Record {
                    threshold: max_failed_attempts,
                    ttl: lockout_seconds,
                },
            )
            .await?;
            return Ok(());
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
    /// no active lock exists during its serialized clear operation. Never
    /// delete a Redis lock marker, including after an ambiguous reply.
    pub async fn clear_login_failures(&self, principal: &str) -> Result<(), LoginLockoutError> {
        if self.uses_postgres_security() {
            let key = SecurityStateKey::lock(&self.config.redis_key_prefix, principal)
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
        if self.login_lockout_requires_redis() {
            let threshold = self.config.max_failed_login_attempts;
            let ttl = self.config.login_lockout_seconds;
            if threshold == 0 || ttl <= 0 {
                return Err(LoginLockoutError::Unavailable);
            }
            if self
                .redis_login_lockout(principal, LoginLockoutOperation::Clear { threshold, ttl })
                .await?
            {
                return Err(LoginLockoutError::Locked);
            }
            return Ok(());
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
    /// PostgreSQL 在短事务中锁定当前用户、主体和登录状态行。Redis 与本地
    /// 后端保留原有的清理行为，因为它们没有快照比较约定。过期快照或无法
    /// 确认的 PostgreSQL 结果不会在 HTTP 边界转换为凭据授权。
    pub async fn recheck_verified_user(
        &self,
        snapshot: &User,
        principal: &str,
    ) -> LoginRecheckDecision {
        if self.uses_postgres_security() {
            let Ok(key) = SecurityStateKey::lock(&self.config.redis_key_prefix, principal) else {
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
            let Ok(key) = SecurityStateKey::rate(&self.config.redis_key_prefix, principal) else {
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
        if matches!(self.security_backend.as_ref(), SecurityStateBackend::Redis) {
            let Some(redis_client) = &self.redis_client else {
                return RateDecision::Unavailable;
            };
            if let Ok(Ok(mut conn)) = tokio::time::timeout(
                REDIS_RATE_LIMIT_TIMEOUT,
                redis_client.get_multiplexed_async_connection(),
            )
            .await
            {
                let now = chrono::Utc::now().timestamp();
                let bucket = now / window_seconds.max(1);
                let key = format!("auth:rate:{}:{}", principal, bucket);
                let namespaced_key = self.redis_key(&key);
                return match redis_auth_rate_count(&mut conn, &namespaced_key, window_seconds).await
                {
                    Some(count) if count <= i64::from(max_requests) => {
                        RateDecision::Allowed { count }
                    }
                    Some(count) => RateDecision::Exhausted { count },
                    None => RateDecision::Unavailable,
                };
            }

            // Local development may retain its connection-failure fallback.
            // Never grant quota via a production Redis connection failure.
            if self.config.is_production() {
                tracing::warn!("Redis rate limit connection failed; denying request in production");
                return RateDecision::Unavailable;
            }
        } else if self.config.is_production() {
            tracing::warn!("Rate limiting has no Redis in production; denying request");
            return RateDecision::Unavailable;
        }

        let now = chrono::Utc::now().timestamp();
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
            let Ok(key_a) = SecurityStateKey::rate(&self.config.redis_key_prefix, principal_a)
            else {
                return false;
            };
            let Ok(key_b) = SecurityStateKey::rate(&self.config.redis_key_prefix, principal_b)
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
        if matches!(self.security_backend.as_ref(), SecurityStateBackend::Redis) {
            let Some(redis_client) = &self.redis_client else {
                return false;
            };
            if let Ok(Ok(mut conn)) = tokio::time::timeout(
                REDIS_RATE_LIMIT_TIMEOUT,
                redis_client.get_multiplexed_async_connection(),
            )
            .await
            {
                let now = chrono::Utc::now().timestamp();
                let bucket = now / window_seconds.max(1);
                let key_a = self.redis_key(&format!("auth:rate:{}:{}", principal_a, bucket));
                let key_b = self.redis_key(&format!("auth:rate:{}:{}", principal_b, bucket));

                // Both counters must be acknowledged. If only one succeeds,
                // its consumption remains conservative; never compensate by
                // decrementing a counter whose state may be uncertain.
                let Some(count_a) = redis_auth_rate_count(&mut conn, &key_a, window_seconds).await
                else {
                    return false;
                };
                let Some(count_b) = redis_auth_rate_count(&mut conn, &key_b, window_seconds).await
                else {
                    return false;
                };
                return count_a <= i64::from(max_requests_a)
                    && count_b <= i64::from(max_requests_b);
            }

            if self.config.is_production() {
                tracing::warn!("Redis rate limit connection failed; denying request in production");
                return false;
            }
        } else if self.config.is_production() {
            tracing::warn!("Rate limiting has no Redis in production; denying request");
            return false;
        }

        let now = chrono::Utc::now().timestamp();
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
#[path = "../tests/support/redis_reply_relay.rs"]
mod redis_reply_relay;

#[cfg(test)]
mod tests {
    use super::{
        accepted_redis_rate_count, AppState, OAuthAuthorizationTransaction, OAuthStateStorageError,
        RuntimeMetrics,
    };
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

    fn oauth_state_fixture(environment: &str, redis_url: Option<String>) -> AppState {
        AppState::new(
            Config {
                environment: environment.to_owned(),
                redis_url,
                mail_provider: "disabled".to_owned(),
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
    fn explicit_oauth_backend_selection_rejects_unknown_and_production_local() {
        let local = Config {
            oauth_state_backend: "local".to_string(),
            ..Config::default()
        };
        assert!(AppState::new(local, None).is_ok());

        let unknown = Config {
            oauth_state_backend: "unknown".to_string(),
            ..Config::default()
        };
        assert!(AppState::new(unknown, None).is_err());

        let production_local = Config {
            environment: "production".to_string(),
            oauth_state_backend: "local".to_string(),
            ..Config::default()
        };
        assert!(AppState::new(production_local, None).is_err());
    }

    #[tokio::test]
    #[ignore = "requires an isolated PostgreSQL database; run in the K1.3 Rust acceptance step"]
    async fn explicit_postgres_oauth_backend_saves_and_consumes() {
        let database_url =
            std::env::var("TEST_DATABASE_URL").expect("TEST_DATABASE_URL must be set");
        let pool = crate::db::init_db_pool(&database_url).await.unwrap();
        crate::db::run_migrations(&pool).await.unwrap();
        let config = Config {
            oauth_state_backend: "postgres".to_string(),
            ..Config::default()
        };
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
        let state = oauth_state_fixture("development", None);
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

    #[tokio::test]
    async fn required_oauth_state_backend_never_falls_back_to_process_memory() {
        for (environment, redis_url) in [
            ("production", None),
            ("production", Some("invalid-redis-fixture-url".to_owned())),
            ("development", Some("invalid-redis-fixture-url".to_owned())),
        ] {
            let state = oauth_state_fixture(environment, redis_url);
            assert!(state.redis_client.is_none());
            let expiry = Utc::now().timestamp() + 300;
            let existing = oauth_transaction_fixture(expiry);
            let existing_id = existing.state.clone();
            state
                .oauth_states
                .write()
                .await
                .insert(existing_id.clone(), existing.clone());
            assert_eq!(
                state
                    .store_oauth_transaction(oauth_transaction_fixture(expiry))
                    .await,
                Err(OAuthStateStorageError)
            );
            assert!(matches!(
                state.consume_oauth_transaction(&existing_id).await,
                Err(OAuthStateStorageError)
            ));
            let local = state.oauth_states.read().await;
            assert_eq!(local.len(), 1);
            assert!(local
                .get(&existing_id)
                .is_some_and(|record| record == &existing));
        }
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
    fn redis_rate_counter_requires_confirmed_increment_and_expiry() {
        assert_eq!(accepted_redis_rate_count(Some(Ok((1, true)))), Some(1));
        assert_eq!(accepted_redis_rate_count(Some(Ok((42, true)))), Some(42));
        assert_eq!(accepted_redis_rate_count(Some(Ok((1, false)))), None);
        assert_eq!(accepted_redis_rate_count(Some(Ok((0, true)))), None);
        assert_eq!(accepted_redis_rate_count(Some(Ok((-1, true)))), None);
        // Preserve the signed 64-bit Redis count. Never truncate it to
        // u32, which could turn a large exhausted counter into a low count.
        let large = i64::from(u32::MAX) + 1;
        let count = accepted_redis_rate_count(Some(Ok((large, true)))).unwrap();
        assert!(count > i64::from(u32::MAX));
        let failed = redis::RedisError::from((
            redis::ErrorKind::Server(redis::ServerErrorKind::ResponseError),
            "synthetic command failure",
        ));
        assert_eq!(accepted_redis_rate_count(Some(Err(failed))), None);
        // The timeout branch provides no reply.
        assert_eq!(accepted_redis_rate_count(None), None);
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
        metrics.redis_readiness_observed(3, true);
        metrics.redis_readiness_observed(5, false);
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
        assert!(text.contains("keylo_redis_readiness_duration_milliseconds_count 2"));
        assert!(text.contains("keylo_redis_readiness_successes_total 1"));
        assert!(text.contains("keylo_redis_readiness_failures_total 1"));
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
    #[tokio::test]
    #[ignore = "requires an isolated loopback Redis; run scripts/check_k1_redis_rate_baseline.sh"]
    async fn k1_oauth01_redis_insert_consume_baseline() {
        use serde_json::Value;
        use std::time::Duration;

        let vectors: Value = serde_json::from_str(include_str!(
            "../docs/design/fixtures/K1_SECURITY_STATE_VECTORS.json"
        ))
        .expect("frozen fixture JSON");
        let vector = vectors["cases"]
            .as_array()
            .expect("fixture vectors")
            .iter()
            .find(|v| v["id"] == "OAUTH-01")
            .expect("OAUTH-01 fixture");
        let steps = vector["steps"].as_array().expect("fixture steps");
        assert_eq!(steps.len(), 4);
        assert!(vector["initial"]["records"].as_array().unwrap().is_empty());
        for (step, operation) in steps.iter().zip(["insert", "insert", "consume", "consume"]) {
            assert_eq!(step["record"], "login-A");
            assert_eq!(step["op"], operation);
        }
        assert_eq!(steps[0]["expect"]["outcome"], "Stored");
        assert_eq!(steps[1]["expect"]["outcome"], "Rejected");
        assert_eq!(steps[1]["expect"]["no_overwrite"], true);
        assert_eq!(steps[1]["expect"]["no_redirect"], true);
        assert_eq!(steps[2]["expect"]["outcome"], "Consumed");
        assert_eq!(
            steps[2]["expect"]["original_expires_at"],
            steps[0]["expires_at"]
        );
        assert_eq!(steps[3]["expect"]["outcome"], "InvalidOrMissing");
        assert_eq!(steps[3]["expect"]["http"], 400);
        let start = steps[0]["time"].as_i64().expect("fixture start");
        for (index, step) in steps.iter().enumerate() {
            assert_eq!(step["time"].as_i64(), Some(start + index as i64));
        }
        let original_lifetime = steps[0]["expires_at"].as_i64().expect("original expiry") - start;
        let duplicate_deadline_offset =
            steps[1]["expires_at"].as_i64().expect("duplicate expiry") - start;
        assert_eq!((original_lifetime, duplicate_deadline_offset), (600, 500));

        // Accept only the dedicated runner's loopback port and synthetic
        // random password. Never consult a deployment connection string.
        let port = std::env::var("KEYLO_K1_TEST_REDIS_PORT")
            .expect("isolated Redis port required")
            .parse::<u16>()
            .expect("valid loopback port");
        assert_ne!(port, 0);
        let password = std::env::var("KEYLO_K1_TEST_REDIS_PASSWORD")
            .expect("synthetic Redis password required");
        assert!(password.len() == 48 && password.bytes().all(|b| b.is_ascii_hexdigit()));
        let url = format!("redis://:{password}@127.0.0.1:{port}/");
        let prefix = format!("keylo-k1-oauth01-{}", uuid::Uuid::new_v4());
        let init_state = || {
            AppState::new(
                Config {
                    environment: "production".into(),
                    redis_url: Some(url.clone()),
                    redis_key_prefix: prefix.clone(),
                    oauth_state_backend: "auto".to_string(),
                    mail_provider: "disabled".into(),
                    ..Config::default()
                },
                None,
            )
            .expect("initialize independent isolated OAuth state")
        };
        let a = init_state();
        let b = init_state();
        let client = redis::Client::open(url).expect("loopback Redis URL");
        let mut observer = tokio::time::timeout(
            Duration::from_secs(5),
            client.get_multiplexed_async_connection(),
        )
        .await
        .expect("bounded observer connection")
        .expect("authenticated disposable Redis connection");

        tokio::time::timeout(Duration::from_secs(15), async {
            // Map the fixture's synthetic clock and label to real wall time
            // and a canonical random UUID. Preserve both relative deadlines.
            let anchor = Utc::now().timestamp();
            let original = oauth_transaction_fixture(anchor + original_lifetime);
            let id = original.state.clone();
            let key = format!("{prefix}:oauth:state:{id}");
            let mut duplicate = original.clone();
            duplicate.expires_at = anchor + duplicate_deadline_offset;
            let original_bytes = serde_json::to_string(&original).expect("serialize original");
            assert_ne!(original_bytes, serde_json::to_string(&duplicate).unwrap());

            let initial: (Option<String>, i64) = redis::pipe()
                .cmd("GET").arg(&key)
                .cmd("PTTL").arg(&key)
                .query_async(&mut observer).await.expect("fresh transaction key");
            assert_eq!(initial, (None, -2));
            assert!(original.valid_at(&id, Utc::now().timestamp()));
            assert_eq!(a.store_oauth_transaction(original.clone()).await, Ok(()));
            let inserted: (String, i64, i64) = redis::pipe()
                .cmd("GET").arg(&key)
                .cmd("PEXPIRETIME").arg(&key)
                .cmd("PTTL").arg(&key)
                .query_async(&mut observer).await.expect("observe original Redis transaction");
            assert_eq!(inserted.0, original_bytes);
            assert_eq!(inserted.1, original.expires_at * 1000);
            assert!((1..=original_lifetime * 1000).contains(&inserted.2));

            tokio::time::sleep(Duration::from_secs(1)).await;
            // Positive validity control: this is a valid record with a
            // different deadline, not an invalid record rejected before NX.
            assert!(duplicate.valid_at(&id, Utc::now().timestamp()));
            assert_eq!(b.store_oauth_transaction(duplicate).await, Err(OAuthStateStorageError));
            let after_duplicate: (String, i64, i64) = redis::pipe()
                .cmd("GET").arg(&key)
                .cmd("PEXPIRETIME").arg(&key)
                .cmd("PTTL").arg(&key)
                .query_async(&mut observer).await.expect("observe rejected duplicate");
            assert_eq!((&after_duplicate.0, after_duplicate.1), (&inserted.0, inserted.1));
            assert!((1..=inserted.2).contains(&after_duplicate.2));

            tokio::time::sleep(Duration::from_secs(1)).await;
            let consumed = b.consume_oauth_transaction(&id).await.expect("confirmed consume");
            assert!(consumed.as_ref() == Some(&original));
            let after_consume: (Option<String>, i64) = redis::pipe()
                .cmd("GET").arg(&key)
                .cmd("PTTL").arg(&key)
                .query_async(&mut observer).await.expect("observe consumed Redis key");
            assert_eq!(after_consume, (None, -2));

            tokio::time::sleep(Duration::from_secs(1)).await;
            assert!(a.consume_oauth_transaction(&id).await.expect("confirmed replay check").is_none());
            let after_replay: (Option<String>, i64) = redis::pipe()
                .cmd("GET").arg(&key)
                .cmd("PTTL").arg(&key)
                .query_async(&mut observer).await.expect("observe replay leaves key absent");
            assert_eq!(after_replay, (None, -2));
            assert!(a.oauth_states.read().await.is_empty());
            assert!(b.oauth_states.read().await.is_empty());
            println!(
                "OAUTH-01 baseline inserted=true original_lifetime_secs={original_lifetime} initial_ttl_ms={} valid_duplicate_rejected=true duplicate_expiry_offset_secs={duplicate_deadline_offset} original_bytes_unchanged=true absolute_expiry_unchanged=true consumed_original=true key_absent=true replay_missing=true local_fallback_absent=true",
                inserted.2
            );
        })
        .await
        .expect("bounded OAuth insert, duplicate and consume observation");
    }
    #[tokio::test]
    #[ignore = "requires an isolated loopback Redis; run scripts/check_k1_redis_rate_baseline.sh"]
    async fn k1_oauth02_redis_expiry_boundary_baseline() {
        use serde_json::Value;
        use std::time::Duration;

        let vectors: Value = serde_json::from_str(include_str!(
            "../docs/design/fixtures/K1_SECURITY_STATE_VECTORS.json"
        ))
        .expect("frozen fixture JSON");
        let vector = vectors["cases"]
            .as_array()
            .expect("fixture vectors")
            .iter()
            .find(|v| v["id"] == "OAUTH-02")
            .expect("OAUTH-02 fixture");
        let records = vector["initial"]["records"]
            .as_array()
            .expect("fixture records");
        let steps = vector["steps"].as_array().expect("fixture steps");
        assert_eq!((records.len(), steps.len()), (1, 2));
        assert_eq!(records[0]["id"], "login-A");
        assert_eq!(steps[0]["op"], "consume");
        assert_eq!(steps[0]["record"], records[0]["id"]);
        assert_eq!(steps[0]["expect"]["outcome"], "InvalidOrMissing");
        assert_eq!(steps[0]["expect"]["http"], 400);
        let expiry = records[0]["expires_at"].as_i64().expect("fixture expiry");
        assert_eq!(steps[0]["time"].as_i64(), Some(expiry));
        assert_eq!(steps[1]["op"], "insert");
        assert_eq!(steps[1]["record"], "login-B");
        assert_eq!(steps[1]["time"].as_i64(), Some(expiry));
        assert_eq!(steps[1]["expect"]["outcome"], "Rejected");
        assert_eq!(steps[1]["expect"]["no_redirect"], true);
        let over_limit = steps[1]["expires_at"]
            .as_i64()
            .expect("fixture excessive expiry")
            - expiry;
        let limit = crate::models::OAUTH_TRANSACTION_TTL_SECONDS;
        assert_eq!((expiry, limit, over_limit), (700, 600, 601));

        // Exact frozen timestamps exercise the existing pure validation
        // boundary. Runtime calls below independently observe actual time.
        let fixed_expired = oauth_transaction_fixture(expiry);
        assert!(fixed_expired.valid_at(&fixed_expired.state, expiry - 1));
        assert!(!fixed_expired.valid_at(&fixed_expired.state, expiry));
        let fixed_max = oauth_transaction_fixture(expiry + limit);
        assert!(fixed_max.valid_at(&fixed_max.state, expiry));
        let fixed_over = oauth_transaction_fixture(expiry + over_limit);
        assert!(!fixed_over.valid_at(&fixed_over.state, expiry));

        let port = std::env::var("KEYLO_K1_TEST_REDIS_PORT")
            .expect("isolated Redis port required")
            .parse::<u16>()
            .expect("valid loopback port");
        assert_ne!(port, 0);
        let password = std::env::var("KEYLO_K1_TEST_REDIS_PASSWORD")
            .expect("synthetic Redis password required");
        assert!(password.len() == 48 && password.bytes().all(|b| b.is_ascii_hexdigit()));
        let url = format!("redis://:{password}@127.0.0.1:{port}/");
        let prefix = format!("keylo-k1-oauth02-{}", uuid::Uuid::new_v4());
        let init_state = || {
            AppState::new(
                Config {
                    environment: "production".into(),
                    redis_url: Some(url.clone()),
                    redis_key_prefix: prefix.clone(),
                    oauth_state_backend: "auto".to_string(),
                    mail_provider: "disabled".into(),
                    ..Config::default()
                },
                None,
            )
            .expect("initialize independent isolated OAuth state")
        };
        let a = init_state();
        let b = init_state();
        let client = redis::Client::open(url).expect("loopback Redis URL");
        let mut observer = tokio::time::timeout(
            Duration::from_secs(5),
            client.get_multiplexed_async_connection(),
        )
        .await
        .expect("bounded observer connection")
        .expect("authenticated disposable Redis connection");

        tokio::time::timeout(Duration::from_secs(15), async {
            // Keep a logically expired but otherwise valid record physically
            // present longer than its application deadline. Only the
            // independent fixture writer bypasses SET EXAT to model stale data.
            let expired = oauth_transaction_fixture(Utc::now().timestamp());
            let key = format!("{prefix}:oauth:state:{}", expired.state);
            let encoded = serde_json::to_string(&expired).expect("serialize expired fixture");
            assert!(!expired.valid_at(&expired.state, Utc::now().timestamp()));
            let _: () = redis::cmd("SET")
                .arg(&key).arg(&encoded).arg("EX").arg(30)
                .query_async(&mut observer).await.expect("seed logically expired fixture");
            let seeded: (String, i64) = redis::pipe()
                .cmd("GET").arg(&key)
                .cmd("PTTL").arg(&key)
                .query_async(&mut observer).await.expect("expired record physically present");
            assert_eq!(seeded.0, encoded);
            assert!((1..=30_000).contains(&seeded.1));
            assert!(b.consume_oauth_transaction(&expired.state).await.expect("confirmed expiry rejection").is_none());
            let absent: (Option<String>, i64) = redis::pipe()
                .cmd("GET").arg(&key)
                .cmd("PTTL").arg(&key)
                .query_async(&mut observer).await.expect("check expired record consumed");
            assert_eq!(absent, (None, -2));
            assert!(a.consume_oauth_transaction(&expired.state).await.expect("confirmed replay missing").is_none());

            // Additional positive storage control: use actual store/EXAT
            // with a short valid deadline, then allow Redis TTL to expire
            // without deleting or modifying the key.
            let natural = oauth_transaction_fixture(Utc::now().timestamp() + 3);
            let natural_key = format!("{prefix}:oauth:state:{}", natural.state);
            assert_eq!(a.store_oauth_transaction(natural.clone()).await, Ok(()));
            let physical: (String, i64, i64) = redis::pipe()
                .cmd("GET").arg(&natural_key)
                .cmd("PEXPIRETIME").arg(&natural_key)
                .cmd("PTTL").arg(&natural_key)
                .query_async(&mut observer).await.expect("observe valid short-lived record");
            assert_eq!(physical.0, serde_json::to_string(&natural).unwrap());
            assert_eq!(physical.1, natural.expires_at * 1000);
            assert!((1..=3000).contains(&physical.2));
            let expired_at = loop {
                let ttl: i64 = redis::cmd("PTTL").arg(&natural_key)
                    .query_async(&mut observer).await.expect("observe natural expiry");
                if ttl == -2 {
                    let server_time: (i64, i64) = redis::cmd("TIME")
                        .query_async(&mut observer).await.expect("read actual Redis time");
                    assert!(server_time.0 >= natural.expires_at);
                    break server_time.0;
                }
                assert!(ttl >= 0);
                tokio::time::sleep(Duration::from_millis(50)).await;
            };
            assert!(b.consume_oauth_transaction(&natural.state).await.expect("confirmed natural expiry missing").is_none());

            // Choose an early-in-second wall-clock anchor for the exact
            // 601-second negative call. The existing method validates before
            // its first await; verify the entire rejection stayed in the
            // sampled second, rather than mistaking a 600s case for 601s.
            let mut excessive = oauth_transaction_fixture(0);
            let mut maximum = oauth_transaction_fixture(0);
            let excessive_key = format!("{prefix}:oauth:state:{}", excessive.state);
            let maximum_key = format!("{prefix}:oauth:state:{}", maximum.state);
            let anchor = loop {
                let sample = Utc::now();
                let phase = u64::from(sample.timestamp_subsec_millis());
                if phase < 200 {
                    break sample.timestamp();
                }
                tokio::time::sleep(Duration::from_millis(1010 - phase)).await;
            };
            excessive.expires_at = anchor + over_limit;
            maximum.expires_at = anchor + limit;
            assert!(!excessive.valid_at(&excessive.state, anchor));
            assert!(maximum.valid_at(&maximum.state, anchor));
            assert_eq!(a.store_oauth_transaction(excessive).await, Err(OAuthStateStorageError));
            assert_eq!(Utc::now().timestamp(), anchor, "exact over-limit call crossed sampled second");
            let rejected: (Option<String>, i64) = redis::pipe()
                .cmd("GET").arg(&excessive_key)
                .cmd("PTTL").arg(&excessive_key)
                .query_async(&mut observer).await.expect("observe no over-limit write");
            assert_eq!(rejected, (None, -2));
            assert_eq!(b.store_oauth_transaction(maximum.clone()).await, Ok(()));
            let accepted: (String, i64, i64) = redis::pipe()
                .cmd("GET").arg(&maximum_key)
                .cmd("PEXPIRETIME").arg(&maximum_key)
                .cmd("PTTL").arg(&maximum_key)
                .query_async(&mut observer).await.expect("observe maximum-lifetime control");
            assert_eq!(accepted.0, serde_json::to_string(&maximum).unwrap());
            assert_eq!(accepted.1, maximum.expires_at * 1000);
            assert!((1..=limit * 1000).contains(&accepted.2));
            assert!(a.consume_oauth_transaction(&maximum.state).await.expect("consume valid maximum control").as_ref() == Some(&maximum));
            let final_keys: (i64, i64, i64, i64) = redis::pipe()
                .cmd("PTTL").arg(&key)
                .cmd("PTTL").arg(&natural_key)
                .cmd("PTTL").arg(&excessive_key)
                .cmd("PTTL").arg(&maximum_key)
                .query_async(&mut observer).await.expect("observe all fixture keys absent");
            assert_eq!(final_keys, (-2, -2, -2, -2));
            assert!(a.oauth_states.read().await.is_empty());
            assert!(b.oauth_states.read().await.is_empty());
            println!(
                "OAUTH-02 baseline fixed_expiry_boundary_rejected=true stale_record_present_ttl_ms={} logical_expiry_rejected=true stale_key_consumed=true natural_initial_ttl_ms={} natural_expiry_observed=true natural_server_time_reached={} exact_over_limit_secs={over_limit} over_limit_rejected=true over_limit_key_absent=true maximum_secs={limit} maximum_control_accepted=true maximum_ttl_ms={} all_keys_absent=true local_fallback_absent=true",
                seeded.1, physical.2, expired_at >= natural.expires_at, accepted.2
            );
        })
        .await
        .expect("bounded OAuth expiry and lifetime observation");
    }

    #[tokio::test]
    #[ignore = "requires an isolated loopback Redis; run scripts/check_k1_redis_rate_baseline.sh"]
    async fn k1_oauth03_redis_proof_replay_baseline() {
        use crate::models::{valid_browser_proof, OAuthProvider, OAuthTransactionPurpose};
        use serde_json::Value;
        use std::time::Duration;

        let vectors: Value = serde_json::from_str(include_str!(
            "../docs/design/fixtures/K1_SECURITY_STATE_VECTORS.json"
        ))
        .expect("frozen fixture JSON");
        let vector = vectors["cases"]
            .as_array()
            .expect("fixture vectors")
            .iter()
            .find(|v| v["id"] == "OAUTH-03")
            .expect("OAUTH-03 fixture");
        let records = vector["initial"]["records"]
            .as_array()
            .expect("fixture records");
        let steps = vector["steps"].as_array().expect("fixture steps");
        assert_eq!((records.len(), steps.len()), (1, 2));
        assert_eq!(records[0]["id"], "login-A");
        let first_time = steps[0]["time"].as_i64().expect("first callback time");
        let second_time = steps[1]["time"].as_i64().expect("replay time");
        let expiry = records[0]["expires_at"].as_i64().expect("fixture expiry");
        assert_eq!((first_time, second_time, expiry), (110, 111, 700));
        for step in steps {
            assert_eq!(step["op"], "callback");
            assert_eq!(step["record"], records[0]["id"]);
            assert_eq!(step["expect"]["http"], 400);
            assert_eq!(step["expect"]["credential_issued"], false);
        }
        assert_eq!(steps[0]["browser_proof"], "mismatch");
        assert_eq!(steps[0]["expect"]["store_outcome"], "Consumed");
        assert_eq!(steps[1]["browser_proof"], "match");
        assert_eq!(steps[1]["expect"]["store_outcome"], "InvalidOrMissing");
        let remaining = expiry - first_time;
        let gap = second_time - first_time;

        // Real Redis and synthetic proof values only. Preserve the vector's
        // remaining lifetime and relative gap, not an injected runtime clock.
        let port = std::env::var("KEYLO_K1_TEST_REDIS_PORT")
            .expect("isolated Redis port required")
            .parse::<u16>()
            .expect("valid loopback port");
        assert_ne!(port, 0);
        let password = std::env::var("KEYLO_K1_TEST_REDIS_PASSWORD")
            .expect("synthetic Redis password required");
        assert!(password.len() == 48 && password.bytes().all(|b| b.is_ascii_hexdigit()));
        let url = format!("redis://:{password}@127.0.0.1:{port}/");
        let prefix = format!("keylo-k1-oauth03-{}", uuid::Uuid::new_v4());
        let init_state = || {
            AppState::new(
                Config {
                    environment: "production".into(),
                    redis_url: Some(url.clone()),
                    redis_key_prefix: prefix.clone(),
                    oauth_state_backend: "auto".to_string(),
                    mail_provider: "disabled".into(),
                    ..Config::default()
                },
                None,
            )
            .expect("initialize independent isolated OAuth state")
        };
        let a = init_state();
        let b = init_state();
        let client = redis::Client::open(url).expect("loopback Redis URL");
        let mut observer = tokio::time::timeout(
            Duration::from_secs(5),
            client.get_multiplexed_async_connection(),
        )
        .await
        .expect("bounded observer connection")
        .expect("authenticated disposable Redis connection");

        tokio::time::timeout(Duration::from_secs(15), async {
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
            let purpose = OAuthTransactionPurpose::Login;
            let matching = "a".repeat(64);
            let mismatching = "b".repeat(64);
            assert!(valid_browser_proof(&matching) && valid_browser_proof(&mismatching));
            assert_ne!(matching, mismatching);
            let original = OAuthAuthorizationTransaction::new(
                uuid::Uuid::new_v4().to_string(),
                Utc::now().timestamp() + remaining,
                &provider,
                purpose.clone(),
                &matching,
            );
            // A matching proof is valid for the exact original context;
            // this distinguishes a real proof mismatch from invalid context.
            assert!(original.matches_context(&provider, &purpose, &matching));
            let id = original.state.clone();
            let key = format!("{prefix}:oauth:state:{id}");
            let bytes = serde_json::to_string(&original).expect("serialize original");
            assert!(!bytes.contains(&matching));
            assert_eq!(a.store_oauth_transaction(original.clone()).await, Ok(()));
            let inserted: (String, i64, i64) = redis::pipe()
                .cmd("GET").arg(&key)
                .cmd("PEXPIRETIME").arg(&key)
                .cmd("PTTL").arg(&key)
                .query_async(&mut observer).await.expect("observe initial Redis record");
            assert_eq!(inserted.0, bytes);
            assert_eq!(inserted.1, original.expires_at * 1000);
            assert!((1..=remaining * 1000).contains(&inserted.2));

            // Mirror the actual callback order: consume first, then check
            // context. Observe physical removal before evaluating proof.
            let consumed = b.consume_oauth_transaction(&id).await
                .expect("confirmed first consumption").expect("valid original record");
            assert!(consumed == original);
            let after_consume: (Option<String>, i64) = redis::pipe()
                .cmd("GET").arg(&key)
                .cmd("PTTL").arg(&key)
                .query_async(&mut observer).await.expect("observe consumed key");
            assert_eq!(after_consume, (None, -2));
            assert!(!consumed.matches_context(&provider, &purpose, &mismatching));
            // Deliberately retain the record only for a positive pure context
            // control; it must not be stored again or used to authorize replay.
            assert!(consumed.matches_context(&provider, &purpose, &matching));

            tokio::time::sleep(Duration::from_secs(gap as u64)).await;
            assert!(a.consume_oauth_transaction(&id).await.expect("confirmed replay check").is_none());
            let after_replay: (Option<String>, i64) = redis::pipe()
                .cmd("GET").arg(&key)
                .cmd("PTTL").arg(&key)
                .query_async(&mut observer).await.expect("observe replay leaves key absent");
            assert_eq!(after_replay, (None, -2));
            // Independent valid transaction: the rejection must not poison
            // a separate authorization or the shared store.
            let control = OAuthAuthorizationTransaction::new(
                uuid::Uuid::new_v4().to_string(),
                Utc::now().timestamp() + remaining,
                &provider,
                purpose.clone(),
                &matching,
            );
            let control_id = control.state.clone();
            let control_key = format!("{prefix}:oauth:state:{control_id}");
            assert_eq!(a.store_oauth_transaction(control.clone()).await, Ok(()));
            let control_consumed = b.consume_oauth_transaction(&control_id).await
                .expect("confirmed control consumption").expect("valid independent record");
            assert!(control_consumed == control);
            assert!(control_consumed.matches_context(&provider, &purpose, &matching));
            let final_keys: (i64, i64) = redis::pipe()
                .cmd("PTTL").arg(&key)
                .cmd("PTTL").arg(&control_key)
                .query_async(&mut observer).await.expect("observe both keys absent");
            assert_eq!(final_keys, (-2, -2));
            assert!(a.oauth_states.read().await.is_empty());
            assert!(b.oauth_states.read().await.is_empty());
            println!(
                "OAUTH-03 baseline initial_remaining_secs={remaining} initial_ttl_ms={} consumed_original=true key_absent_before_proof=true valid_mismatch_rejected=true matching_proof_context_control=true replay_gap_secs={gap} replay_missing=true independent_control_accepted=true all_keys_absent=true local_fallback_absent=true",
                inserted.2
            );
        })
        .await
        .expect("bounded OAuth proof mismatch and replay observation");
    }

    #[tokio::test]
    #[ignore = "requires an isolated loopback Redis; run scripts/check_k1_redis_rate_baseline.sh"]
    async fn k1_oauth04_redis_context_replay_baseline() {
        use crate::models::{valid_browser_proof, OAuthProvider, OAuthTransactionPurpose};
        use serde_json::Value;
        use std::time::Duration;

        let vectors: Value = serde_json::from_str(include_str!(
            "../docs/design/fixtures/K1_SECURITY_STATE_VECTORS.json"
        ))
        .expect("frozen fixture JSON");
        let vector = vectors["cases"]
            .as_array()
            .expect("fixture vectors")
            .iter()
            .find(|v| v["id"] == "OAUTH-04")
            .expect("OAUTH-04 fixture");
        let records = vector["initial"]["records"]
            .as_array()
            .expect("fixture records");
        let steps = vector["steps"].as_array().expect("fixture steps");
        assert_eq!((records.len(), steps.len()), (2, 4));
        assert_eq!(records[0]["id"], "login-A");
        assert_eq!(records[1]["id"], "link-A");
        let first_time = steps[0]["time"].as_i64().expect("callback time");
        let replay_time = steps[2]["time"].as_i64().expect("replay time");
        let expiry = records[0]["expires_at"].as_i64().expect("fixture expiry");
        assert_eq!((first_time, replay_time, expiry), (110, 111, 700));
        assert_eq!(records[1]["expires_at"].as_i64(), Some(expiry));
        for i in 0..2 {
            assert_eq!(steps[i]["op"], "callback");
            assert_eq!(steps[i]["record"], records[i]["id"]);
            assert_eq!(steps[i]["time"].as_i64(), Some(first_time));
            assert_eq!(steps[i]["expect"]["store_outcome"], "Consumed");
            assert_eq!(steps[i]["expect"]["http"], 400);
            assert_eq!(steps[i]["expect"]["credential_issued"], false);
            assert_eq!(steps[i + 2]["op"], "consume");
            assert_eq!(steps[i + 2]["record"], records[i]["id"]);
            assert_eq!(steps[i + 2]["time"].as_i64(), Some(replay_time));
            assert_eq!(steps[i + 2]["expect"]["outcome"], "InvalidOrMissing");
            assert_eq!(steps[i + 2]["expect"]["http"], 400);
        }
        assert_eq!(steps[0]["provider_version"], "changed");
        assert_eq!(steps[1]["purpose"], "wrong");
        let remaining = expiry - first_time;
        let gap = replay_time - first_time;

        let port = std::env::var("KEYLO_K1_TEST_REDIS_PORT")
            .expect("isolated Redis port required")
            .parse::<u16>()
            .expect("valid loopback port");
        assert_ne!(port, 0);
        let password = std::env::var("KEYLO_K1_TEST_REDIS_PASSWORD")
            .expect("synthetic Redis password required");
        assert!(password.len() == 48 && password.bytes().all(|b| b.is_ascii_hexdigit()));
        let url = format!("redis://:{password}@127.0.0.1:{port}/");
        let prefix = format!("keylo-k1-oauth04-{}", uuid::Uuid::new_v4());
        let init_state = || {
            AppState::new(
                Config {
                    environment: "production".into(),
                    redis_url: Some(url.clone()),
                    redis_key_prefix: prefix.clone(),
                    oauth_state_backend: "auto".to_string(),
                    mail_provider: "disabled".into(),
                    ..Config::default()
                },
                None,
            )
            .expect("initialize independent isolated OAuth state")
        };
        let a = init_state();
        let b = init_state();
        let client = redis::Client::open(url).expect("loopback Redis URL");
        let mut observer = tokio::time::timeout(
            Duration::from_secs(5),
            client.get_multiplexed_async_connection(),
        )
        .await
        .expect("bounded observer connection")
        .expect("authenticated disposable Redis connection");

        tokio::time::timeout(Duration::from_secs(15), async {
            let now = Utc::now().naive_utc();
            let original_provider = OAuthProvider {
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
            // Change only the revision for the first negative control.
            let mut changed_provider = original_provider.clone();
            changed_provider.updated_at += chrono::Duration::seconds(1);
            let login_purpose = OAuthTransactionPurpose::Login;
            let link_purpose = OAuthTransactionPurpose::Link {
                user_id: "synthetic-link-user".into(),
                principal_id: Some("synthetic-link-principal".into()),
                organization_id: Some("synthetic-link-organization".into()),
                token_id: "synthetic-link-token".into(),
            };
            let login_proof = "a".repeat(64);
            let link_proof = "b".repeat(64);
            assert!(valid_browser_proof(&login_proof) && valid_browser_proof(&link_proof));
            let deadline = Utc::now().timestamp() + remaining;
            let login = OAuthAuthorizationTransaction::new(
                uuid::Uuid::new_v4().to_string(), deadline, &original_provider,
                login_purpose.clone(), &login_proof,
            );
            let link = OAuthAuthorizationTransaction::new(
                uuid::Uuid::new_v4().to_string(), deadline, &original_provider,
                link_purpose.clone(), &link_proof,
            );
            let login_key = format!("{prefix}:oauth:state:{}", login.state);
            let link_key = format!("{prefix}:oauth:state:{}", link.state);
            assert_ne!(login_key, link_key);
            assert!(login.matches_context(&original_provider, &login_purpose, &login_proof));
            assert!(link.matches_context(&original_provider, &link_purpose, &link_proof));
            assert_eq!(a.store_oauth_transaction(login.clone()).await, Ok(()));
            assert_eq!(a.store_oauth_transaction(link.clone()).await, Ok(()));
            let inserted: (String, i64, i64, String, i64, i64) = redis::pipe()
                .cmd("GET").arg(&login_key).cmd("PEXPIRETIME").arg(&login_key).cmd("PTTL").arg(&login_key)
                .cmd("GET").arg(&link_key).cmd("PEXPIRETIME").arg(&link_key).cmd("PTTL").arg(&link_key)
                .query_async(&mut observer).await.expect("observe both initial records");
            assert_eq!(inserted.0, serde_json::to_string(&login).unwrap());
            assert_eq!(inserted.3, serde_json::to_string(&link).unwrap());
            assert_eq!((inserted.1, inserted.4), (deadline * 1000, deadline * 1000));
            assert!((1..=remaining * 1000).contains(&inserted.2));
            assert!((1..=remaining * 1000).contains(&inserted.5));

            // Both valid records are consumed before context checking.
            // First rejection must leave the other record untouched.
            let first = b.consume_oauth_transaction(&login.state).await
                .expect("confirmed login consumption").expect("valid login record");
            assert!(first == login);
            let after_login: (Option<String>, i64, String, i64) = redis::pipe()
                .cmd("GET").arg(&login_key).cmd("PTTL").arg(&login_key)
                .cmd("GET").arg(&link_key).cmd("PEXPIRETIME").arg(&link_key)
                .query_async(&mut observer).await.expect("observe first consumption");
            assert_eq!((after_login.0, after_login.1), (None, -2));
            assert_eq!((after_login.2, after_login.3), (inserted.3, inserted.4));
            assert!(!first.matches_context(&changed_provider, &login_purpose, &login_proof));
            assert!(first.matches_context(&original_provider, &login_purpose, &login_proof));

            let second = b.consume_oauth_transaction(&link.state).await
                .expect("confirmed link consumption").expect("valid link record");
            assert!(second == link);
            let after_link: (Option<String>, i64, Option<String>, i64) = redis::pipe()
                .cmd("GET").arg(&login_key).cmd("PTTL").arg(&login_key)
                .cmd("GET").arg(&link_key).cmd("PTTL").arg(&link_key)
                .query_async(&mut observer).await.expect("observe both consumed records");
            assert_eq!(after_link, (None, -2, None, -2));
            // Only the requested purpose differs; the provider and proof
            // are correct. This is not an invalid-record rejection.
            assert!(!second.matches_context(&original_provider, &login_purpose, &link_proof));
            assert!(second.matches_context(&original_provider, &link_purpose, &link_proof));

            tokio::time::sleep(Duration::from_secs(gap as u64)).await;
            assert!(a.consume_oauth_transaction(&login.state).await.expect("login replay").is_none());
            assert!(a.consume_oauth_transaction(&link.state).await.expect("link replay").is_none());
            let final_keys: (Option<String>, i64, Option<String>, i64) = redis::pipe()
                .cmd("GET").arg(&login_key).cmd("PTTL").arg(&login_key)
                .cmd("GET").arg(&link_key).cmd("PTTL").arg(&link_key)
                .query_async(&mut observer).await.expect("observe both replays leave keys absent");
            assert_eq!(final_keys, (None, -2, None, -2));
            assert!(a.oauth_states.read().await.is_empty());
            assert!(b.oauth_states.read().await.is_empty());
            println!(
                "OAUTH-04 baseline initial_remaining_secs={remaining} login_initial_ttl_ms={} link_initial_ttl_ms={} login_consumed=true login_absent_before_context=true provider_revision_changed_rejected=true link_unchanged_after_login=true link_consumed=true link_absent_before_context=true link_as_login_rejected=true original_context_controls=true replay_gap_secs={gap} both_replays_missing=true all_keys_absent=true local_fallback_absent=true",
                inserted.2, inserted.5
            );
        })
        .await
        .expect("bounded OAuth provider revision and purpose replay observation");
    }

    #[tokio::test]
    #[ignore = "requires an isolated loopback Redis; run scripts/check_k1_redis_rate_baseline.sh"]
    async fn k1_oauth06_redis_concurrent_consume_baseline() {
        use serde_json::Value;
        use std::time::Duration;
        use tokio::sync::Barrier;

        let vectors: Value = serde_json::from_str(include_str!(
            "../docs/design/fixtures/K1_SECURITY_STATE_VECTORS.json"
        ))
        .expect("frozen fixture JSON");
        let vector = vectors["cases"]
            .as_array()
            .expect("fixture vectors")
            .iter()
            .find(|v| v["id"] == "OAUTH-06")
            .expect("OAUTH-06 fixture");
        let records = vector["initial"]["records"]
            .as_array()
            .expect("fixture records");
        let parallel = &vector["parallel"];
        assert_eq!(records.len(), 1);
        assert_eq!(records[0]["id"], "login-A");
        assert_eq!(parallel["record"], records[0]["id"]);
        assert_eq!(parallel["op"], "consume");
        assert_eq!(parallel["instances"], 2);
        assert_eq!(parallel["requests"], 2);
        let expiry = records[0]["expires_at"].as_i64().expect("fixture expiry");
        let time = parallel["time"].as_i64().expect("concurrent consume time");
        assert_eq!((expiry, time), (700, 110));
        let remaining = expiry - time;
        assert_eq!(vector["expect"]["consumed"], 1);
        assert_eq!(vector["expect"]["invalid_or_missing"], 1);

        let port = std::env::var("KEYLO_K1_TEST_REDIS_PORT")
            .expect("isolated Redis port required")
            .parse::<u16>()
            .expect("valid loopback port");
        assert_ne!(port, 0);
        let password = std::env::var("KEYLO_K1_TEST_REDIS_PASSWORD")
            .expect("synthetic Redis password required");
        assert!(password.len() == 48 && password.bytes().all(|b| b.is_ascii_hexdigit()));
        let url = format!("redis://:{password}@127.0.0.1:{port}/");
        let prefix = format!("keylo-k1-oauth06-{}", uuid::Uuid::new_v4());
        let init_state = || {
            AppState::new(
                Config {
                    environment: "production".into(),
                    redis_url: Some(url.clone()),
                    redis_key_prefix: prefix.clone(),
                    oauth_state_backend: "auto".to_string(),
                    mail_provider: "disabled".into(),
                    ..Config::default()
                },
                None,
            )
            .expect("initialize independent isolated OAuth state")
        };
        // Initialize independently, not by cloning the first AppState.
        let a = init_state();
        let b = init_state();
        let client = redis::Client::open(url).expect("loopback Redis URL");
        let mut observer = tokio::time::timeout(
            Duration::from_secs(5),
            client.get_multiplexed_async_connection(),
        )
        .await
        .expect("bounded observer connection")
        .expect("authenticated disposable Redis connection");

        tokio::time::timeout(Duration::from_secs(15), async {
            let original = oauth_transaction_fixture(Utc::now().timestamp() + remaining);
            let id = &original.state;
            let key = format!("{prefix}:oauth:state:{id}");
            let initial: (Option<String>, i64) = redis::pipe()
                .cmd("GET").arg(&key).cmd("PTTL").arg(&key)
                .query_async(&mut observer).await.expect("fresh transaction key");
            assert_eq!(initial, (None, -2));
            assert!(original.valid_at(id, Utc::now().timestamp()));
            assert_eq!(a.store_oauth_transaction(original.clone()).await, Ok(()));
            let inserted: (String, i64, i64) = redis::pipe()
                .cmd("GET").arg(&key).cmd("PEXPIRETIME").arg(&key).cmd("PTTL").arg(&key)
                .query_async(&mut observer).await.expect("observe initial Redis record");
            assert_eq!(inserted.0, serde_json::to_string(&original).unwrap());
            assert_eq!(inserted.1, original.expires_at * 1000);
            assert!((1..=remaining * 1000).contains(&inserted.2));

            // Both futures reach the barrier before either consume starts.
            // Each consume opens its own Redis connection; join both
            // futures under the same deadline, without detached tasks.
            let barrier = Barrier::new(2);
            let (first, second) = tokio::join!(
                async {
                    barrier.wait().await;
                    a.consume_oauth_transaction(id).await
                },
                async {
                    barrier.wait().await;
                    b.consume_oauth_transaction(id).await
                }
            );
            let results = [
                first.expect("first consume must return a confirmed outcome"),
                second.expect("second consume must return a confirmed outcome"),
            ];
            let consumed = results.iter().filter(|r| r.is_some()).count();
            let missing = results.iter().filter(|r| r.is_none()).count();
            assert_eq!((consumed, missing), (1, 1));
            assert!(results.iter().flatten().all(|record| record == &original));
            let after: (Option<String>, i64) = redis::pipe()
                .cmd("GET").arg(&key).cmd("PTTL").arg(&key)
                .query_async(&mut observer).await.expect("observe removal after competition");
            assert_eq!(after, (None, -2));
            assert!(a.oauth_states.read().await.is_empty());
            assert!(b.oauth_states.read().await.is_empty());
            println!(
                "OAUTH-06 baseline initial_remaining_secs={remaining} initial_ttl_ms={} instances=2 requests=2 consumed={consumed} invalid_or_missing={missing} store_errors=0 winner_original=true key_absent=true local_fallback_absent=true",
                inserted.2
            );
        })
        .await
        .expect("bounded two-instance OAuth consumption competition");
    }

    #[tokio::test]
    #[ignore = "requires an isolated loopback Redis; run scripts/check_k1_redis_rate_baseline.sh"]
    async fn k1_oauth07_redis_commit_ack_loss_baseline() {
        use super::redis_reply_relay::{withhold_reply, Exchange};
        use axum::{http::StatusCode, Router};
        use serde_json::{json, Value};
        use std::{net::SocketAddr, time::Duration};
        use tokio::{net::TcpListener, sync::oneshot, task::JoinSet, time::Instant};

        let vectors: Value = serde_json::from_str(include_str!(
            "../docs/design/fixtures/K1_SECURITY_STATE_VECTORS.json"
        ))
        .expect("frozen fixture JSON");
        let vector = vectors["cases"]
            .as_array()
            .expect("fixture vectors")
            .iter()
            .find(|v| v["id"] == "OAUTH-07")
            .expect("OAUTH-07 fixture");
        let records = vector["initial"]["records"]
            .as_array()
            .expect("fixture records");
        let steps = vector["steps"].as_array().expect("fixture steps");
        assert_eq!((records.len(), steps.len()), (1, 2));
        assert_eq!(records[0]["id"], "login-A");
        assert_eq!(steps[0]["record"], "login-B");
        assert_eq!(steps[1]["record"], records[0]["id"]);
        assert_eq!(steps[0]["op"], "insert");
        assert_eq!(steps[1]["op"], "consume");
        for step in steps {
            assert_eq!(step["fault"], "commit_ack_lost");
            assert_eq!(step["expect"]["outcome"], "Unavailable");
            assert_eq!(step["expect"]["http"], 503);
            assert_eq!(step["time"], 110);
        }
        assert_eq!(steps[0]["expect"]["no_redirect"], true);
        assert_eq!(steps[1]["expect"]["credential_issued"], false);
        assert_eq!(
            steps[1]["expect"]["allowed_record_presence"],
            json!([true, false])
        );
        assert_eq!(steps[1]["expect"]["no_reinsert"], true);
        let expiry = records[0]["expires_at"].as_i64().expect("fixture expiry");
        assert_eq!(steps[0]["expires_at"], expiry);
        let remaining = expiry - steps[0]["time"].as_i64().expect("fixture time");
        assert_eq!((expiry, remaining), (700, 590));

        let port = std::env::var("KEYLO_K1_TEST_REDIS_PORT")
            .expect("isolated Redis port required")
            .parse::<u16>()
            .expect("valid loopback port");
        assert_ne!(port, 0);
        let password = std::env::var("KEYLO_K1_TEST_REDIS_PASSWORD")
            .expect("synthetic Redis password required");
        assert!(password.len() == 48 && password.bytes().all(|b| b.is_ascii_hexdigit()));
        let url = |port| format!("redis://:{password}@127.0.0.1:{port}/");
        let prefix = format!("keylo-k1-oauth07-{}", uuid::Uuid::new_v4());
        let state = |port| {
            AppState::new(
                Config {
                    environment: "production".into(),
                    redis_url: Some(url(port)),
                    redis_key_prefix: prefix.clone(),
                    oauth_state_backend: "auto".to_string(),
                    mail_provider: "disabled".into(),
                    ..Config::default()
                },
                None,
            )
            .expect("initialize isolated OAuth state")
        };
        let healthy = state(port);
        let client = redis::Client::open(url(port)).expect("loopback Redis URL");
        let mut observer = tokio::time::timeout(
            Duration::from_secs(5),
            client.get_multiplexed_async_connection(),
        )
        .await
        .expect("bounded observer connection")
        .expect("authenticated disposable Redis");
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind loopback relay");
        let faulted = state(listener.local_addr().expect("relay address").port());
        let backend = SocketAddr::from(([127, 0, 0, 1], port));

        tokio::time::timeout(Duration::from_secs(20), async {
            let deadline = Utc::now().timestamp() + remaining;
            let a = oauth_transaction_fixture(deadline);
            let b = oauth_transaction_fixture(deadline);
            let a_key = format!("{prefix}:oauth:state:{}", a.state);
            let b_key = format!("{prefix}:oauth:state:{}", b.state);
            assert_ne!(a_key, b_key);
            let a_bytes = serde_json::to_string(&a).expect("serialize A");
            let b_bytes = serde_json::to_string(&b).expect("serialize B");
            let initial: (Option<String>, Option<String>) = redis::cmd("MGET")
                .arg(&a_key).arg(&b_key).query_async(&mut observer).await.expect("fresh keys");
            assert_eq!(initial, (None, None));
            assert!(a.valid_at(&a.state, Utc::now().timestamp()));
            assert!(b.valid_at(&b.state, Utc::now().timestamp()));
            assert_eq!(healthy.store_oauth_transaction(a.clone()).await, Ok(()));
            let seeded: (String, i64, i64) = redis::pipe()
                .cmd("GET").arg(&a_key).cmd("PEXPIRETIME").arg(&a_key).cmd("PTTL").arg(&a_key)
                .query_async(&mut observer).await.expect("observe live A");
            assert_eq!(seeded.0, a_bytes);
            assert_eq!(seeded.1, deadline * 1000);
            assert!((1..=remaining * 1000).contains(&seeded.2));

            let (insert_observed_tx, insert_observed_rx) = oneshot::channel();
            let (insert_release_tx, insert_release_rx) = oneshot::channel();
            let (consume_observed_tx, consume_observed_rx) = oneshot::channel();
            let (consume_release_tx, consume_release_rx) = oneshot::channel();
            let (relay_a, relay_b, relay_b_bytes) = (a_key.clone(), b_key.clone(), b_bytes.clone());
            let expiry_arg = deadline.to_string();
            let a_reply = format!("${}\r\n{}\r\n", a_bytes.len(), a_bytes);
            let mut relay = JoinSet::new();
            relay.spawn(async move {
                withhold_reply(
                    &listener, backend,
                    &[Exchange {
                        command: &[b"SET", relay_b.as_bytes(), relay_b_bytes.as_bytes(),
                            b"EXAT", expiry_arg.as_bytes(), b"NX"],
                        reply: b"+OK\r\n",
                    }],
                    insert_observed_tx, insert_release_rx,
                ).await;
                withhold_reply(
                    &listener, backend,
                    &[Exchange {
                        command: &[b"GETDEL", relay_a.as_bytes()],
                        reply: a_reply.as_bytes(),
                    }],
                    consume_observed_tx, consume_release_rx,
                ).await;
            });

            // The actual SET was committed, but its +OK reply cannot reach
            // the adapter. The response error is not a rollback guarantee.
            let start = Instant::now();
            let inserted = tokio::time::timeout(Duration::from_secs(6), faulted.store_oauth_transaction(b.clone()))
                .await.expect("bounded insert failure");
            let insert_elapsed = start.elapsed();
            insert_observed_rx.await.expect("real SET reply withheld");
            assert_eq!(inserted, Err(OAuthStateStorageError));
            assert!(insert_elapsed >= Duration::from_millis(250));
            let after_insert: (String, i64, i64, String, i64) = redis::pipe()
                .cmd("GET").arg(&b_key).cmd("PEXPIRETIME").arg(&b_key).cmd("PTTL").arg(&b_key)
                .cmd("GET").arg(&a_key).cmd("PEXPIRETIME").arg(&a_key)
                .query_async(&mut observer).await.expect("observe committed insert and untouched A");
            assert_eq!((&after_insert.0, after_insert.1), (&b_bytes, deadline * 1000));
            assert!((1..=remaining * 1000).contains(&after_insert.2));
            assert_eq!((&after_insert.3, after_insert.4), (&seeded.0, seeded.1));
            insert_release_tx.send(()).expect("release withheld insert socket");

            // Use the actual HTTP callback on the second failure. A valid
            // state and browser proof reach GETDEL before any provider DB
            // lookup. No real provider, database or credential is required.
            let router = Router::new().nest("/v1/auth/oauth", crate::routes::oauth::oauth_public_routes())
                .with_state(faulted.clone());
            let server = axum_test::TestServer::builder()
                .http_transport().do_not_save_cookies().build(router);
            let path = format!("/v1/auth/oauth/callback/synthetic-provider?state={}&code=fixture-code", a.state);
            let browser = format!("__Host-keylo_oauth_tx_{}={}",
                uuid::Uuid::parse_str(&a.state).unwrap().simple(), "a".repeat(64));
            let start = Instant::now();
            let response = tokio::time::timeout(Duration::from_secs(6), server.get(&path)
                .add_header("Cookie", browser.as_str())).await.expect("bounded callback failure");
            let consume_elapsed = start.elapsed();
            consume_observed_rx.await.expect("real GETDEL reply withheld");
            assert!(consume_elapsed >= Duration::from_millis(250));
            assert_eq!(response.status_code(), StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(response.json::<Value>(), json!({"success":false,"error":"OAuth state storage unavailable"}));
            assert_eq!(response.header("cache-control"), "no-store");
            assert_eq!(response.header("referrer-policy"), "no-referrer");
            assert!(response.maybe_header("set-cookie").is_none());
            assert!(response.maybe_header("location").is_none());
            let after_consume: (Option<String>, i64, String, i64, i64) = redis::pipe()
                .cmd("GET").arg(&a_key).cmd("PTTL").arg(&a_key)
                .cmd("GET").arg(&b_key).cmd("PEXPIRETIME").arg(&b_key).cmd("PTTL").arg(&b_key)
                .query_async(&mut observer).await.expect("observe committed consume and retained B");
            assert_eq!((after_consume.0, after_consume.1), (None, -2));
            assert_eq!((&after_consume.2, after_consume.3), (&after_insert.0, after_insert.1));
            assert!((1..=after_insert.2).contains(&after_consume.4));
            consume_release_tx.send(()).expect("release withheld consume socket");
            relay.join_next().await.expect("relay task").expect("real fault relay completed");
            assert!(relay.is_empty());

            // Explicit retry via the healthy adapter, not a compensating
            // state write. The committed consume cannot be replayed.
            let router = Router::new().nest("/v1/auth/oauth", crate::routes::oauth::oauth_public_routes())
                .with_state(healthy.clone());
            let server = axum_test::TestServer::builder()
                .http_transport().do_not_save_cookies().build(router);
            let replay = server.get(&path).add_header("Cookie", browser.as_str()).await;
            assert_eq!(replay.status_code(), StatusCode::BAD_REQUEST);
            assert_eq!(replay.json::<Value>(), json!({"success":false,"error":"Invalid or expired OAuth state"}));
            assert!(replay.maybe_header("location").is_none());
            assert!(replay.header("set-cookie").to_str().unwrap().contains("Max-Age=0"));
            let final_keys: (Option<String>, i64, String, i64) = redis::pipe()
                .cmd("GET").arg(&a_key).cmd("PTTL").arg(&a_key)
                .cmd("GET").arg(&b_key).cmd("PEXPIRETIME").arg(&b_key)
                .query_async(&mut observer).await.expect("confirm no reinsertion and B unchanged");
            assert_eq!(final_keys, (None, -2, after_insert.0, after_insert.1));
            assert!(healthy.oauth_states.read().await.is_empty());
            assert!(faulted.oauth_states.read().await.is_empty());
            println!(
                "OAUTH-07 baseline initial_remaining_secs={remaining} initial_a_ttl_ms={} set_ack_withheld=true insert_unavailable=true insert_elapsed_ms={} b_committed_ttl_ms={} getdel_reply_withheld=true consume_http=503 consume_elapsed_ms={} no_credentials=true no_redirect=true cookie_retained=true a_absent=true replay_http=400 no_reinsert=true b_unchanged=true local_fallback_absent=true",
                seeded.2, insert_elapsed.as_millis(), after_insert.2, consume_elapsed.as_millis()
            );
        }).await.expect("bounded OAuth commit acknowledgment loss observation");
    }

    #[tokio::test]
    #[ignore = "requires an isolated loopback Redis; run scripts/check_k1_redis_rate_baseline.sh"]
    async fn k1_oauth08_redis_incompatible_record_baseline() {
        use axum::{http::StatusCode, Router};
        use serde_json::{json, Value};
        use std::time::Duration;

        let vectors: Value = serde_json::from_str(include_str!(
            "../docs/design/fixtures/K1_SECURITY_STATE_VECTORS.json"
        ))
        .expect("frozen fixture JSON");
        let vector = vectors["cases"]
            .as_array()
            .expect("fixture vectors")
            .iter()
            .find(|v| v["id"] == "OAUTH-08")
            .expect("OAUTH-08 fixture");
        let records = vector["initial"]["records"]
            .as_array()
            .expect("fixture records");
        let steps = vector["steps"].as_array().expect("fixture steps");
        assert_eq!((records.len(), steps.len()), (2, 2));
        assert_eq!(records[0]["id"], "login-A");
        assert_eq!(records[0]["format"], "legacy_marker");
        assert_eq!(records[1]["id"], "login-B");
        assert_eq!(records[1]["version"], 99);
        for (record, step) in records.iter().zip(steps) {
            assert_eq!(step["record"], record["id"]);
            assert_eq!(step["op"], "consume");
            assert_eq!(step["time"], 110);
            assert_eq!(step["expect"]["outcome"], "InvalidOrMissing");
            assert_eq!(step["expect"]["http"], 400);
            assert_eq!(step["expect"]["credential_issued"], false);
        }
        let expiry = records[1]["expires_at"].as_i64().expect("fixture expiry");
        let remaining = expiry - steps[1]["time"].as_i64().expect("fixture time");
        assert_eq!((expiry, remaining), (700, 590));

        let port = std::env::var("KEYLO_K1_TEST_REDIS_PORT")
            .expect("isolated Redis port required")
            .parse::<u16>()
            .expect("valid loopback port");
        assert_ne!(port, 0);
        let password = std::env::var("KEYLO_K1_TEST_REDIS_PASSWORD")
            .expect("synthetic Redis password required");
        assert!(password.len() == 48 && password.bytes().all(|b| b.is_ascii_hexdigit()));
        let url = format!("redis://:{password}@127.0.0.1:{port}/");
        let prefix = format!("keylo-k1-oauth08-{}", uuid::Uuid::new_v4());
        let state = || {
            AppState::new(
                Config {
                    environment: "production".into(),
                    redis_url: Some(url.clone()),
                    redis_key_prefix: prefix.clone(),
                    oauth_state_backend: "auto".to_string(),
                    mail_provider: "disabled".into(),
                    ..Config::default()
                },
                None,
            )
            .expect("initialize independent isolated OAuth state")
        };
        let a = state();
        let b = state();
        let client = redis::Client::open(url).expect("loopback Redis URL");
        let mut observer = tokio::time::timeout(
            Duration::from_secs(5),
            client.get_multiplexed_async_connection(),
        )
        .await
        .expect("bounded observer connection")
        .expect("authenticated disposable Redis");

        tokio::time::timeout(Duration::from_secs(15), async {
            let deadline = Utc::now().timestamp() + remaining;
            let legacy_state = uuid::Uuid::new_v4().to_string();
            let current = oauth_transaction_fixture(deadline);
            let unknown_state = &current.state;
            let legacy_key = format!("{prefix}:oauth:state:{legacy_state}");
            let unknown_key = format!("{prefix}:oauth:state:{unknown_state}");
            assert_ne!(legacy_key, unknown_key);

            // Reproduce the released pre-R15 marker exactly, and use an
            // otherwise valid current-version record with only the version
            // replaced. The legacy vector does not prescribe an expiry;
            // give its physical key the same positive lifetime for this probe.
            let marker = "1";
            assert!(serde_json::from_str::<OAuthAuthorizationTransaction>(marker).is_err());
            let mut unknown = serde_json::to_value(&current).expect("serialize current record");
            assert_eq!(unknown["version"], 1);
            assert!(current.valid_at(unknown_state, Utc::now().timestamp()));
            unknown["version"] = records[1]["version"].clone();
            let decoded: OAuthAuthorizationTransaction =
                serde_json::from_value(unknown.clone()).expect("unknown version retains record shape");
            assert!(!decoded.valid_at(unknown_state, Utc::now().timestamp()));
            let unknown_bytes = serde_json::to_string(&unknown).expect("serialize unknown version");

            let fresh: (Option<String>, Option<String>) = redis::cmd("MGET")
                .arg(&legacy_key).arg(&unknown_key).query_async(&mut observer).await.expect("fresh keys");
            assert_eq!(fresh, (None, None));
            for (key, value) in [(&legacy_key, marker), (&unknown_key, unknown_bytes.as_str())] {
                let reply: Option<String> = redis::cmd("SET").arg(key).arg(value)
                    .arg("EXAT").arg(deadline).arg("NX")
                    .query_async(&mut observer).await.expect("install test-only incompatible record");
                assert_eq!(reply.as_deref(), Some("OK"));
            }
            let initial: (String, i64, i64, String, i64, i64) = redis::pipe()
                .cmd("GET").arg(&legacy_key).cmd("PEXPIRETIME").arg(&legacy_key).cmd("PTTL").arg(&legacy_key)
                .cmd("GET").arg(&unknown_key).cmd("PEXPIRETIME").arg(&unknown_key).cmd("PTTL").arg(&unknown_key)
                .query_async(&mut observer).await.expect("observe both live incompatible records");
            assert_eq!((initial.0.as_str(), initial.1), (marker, deadline * 1000));
            assert_eq!((&initial.3, initial.4), (&unknown_bytes, deadline * 1000));
            assert!((1..=remaining * 1000).contains(&initial.2));
            assert!((1..=remaining * 1000).contains(&initial.5));

            // Public route consumes before provider lookup. No database
            // or real upstream is needed; only the exact public invalid
            // state response is accepted, not an unrelated DB error.
            let router = |state| Router::new().nest("/v1/auth/oauth", crate::routes::oauth::oauth_public_routes())
                .with_state(state);
            let server_a = axum_test::TestServer::builder()
                .http_transport().do_not_save_cookies().build(router(a.clone()));
            let server_b = axum_test::TestServer::builder()
                .http_transport().do_not_save_cookies().build(router(b.clone()));
            for (index, (id, key)) in [(&legacy_state, &legacy_key), (unknown_state, &unknown_key)]
                .into_iter().enumerate() {
                let path = format!("/v1/auth/oauth/callback/synthetic-provider?state={id}&code=fixture-code");
                let cookie_name = format!("__Host-keylo_oauth_tx_{}", uuid::Uuid::parse_str(id).unwrap().simple());
                let browser = format!("{cookie_name}={}", "a".repeat(64));
                // Both initial and replay go through real HTTP, using
                // independently initialized instances sharing only Redis.
                for server in [&server_a, &server_b] {
                    let response = server.get(&path).add_header("Cookie", browser.as_str()).await;
                    assert_eq!(response.status_code(), StatusCode::BAD_REQUEST);
                    assert_eq!(response.json::<Value>(), json!({"success":false,"error":"Invalid or expired OAuth state"}));
                    assert_eq!(response.header("cache-control"), "no-store");
                    assert_eq!(response.header("referrer-policy"), "no-referrer");
                    assert!(response.maybe_header("location").is_none());
                    let retired = response.header("set-cookie");
                    let retired = retired.to_str().expect("valid retirement cookie");
                    assert!(retired.starts_with(&format!("{cookie_name}=")));
                    assert!(retired.contains("Max-Age=0"));
                    let absent: (Option<String>, i64) = redis::pipe()
                        .cmd("GET").arg(key).cmd("PTTL").arg(key)
                        .query_async(&mut observer).await.expect("observe consumed incompatible key");
                    assert_eq!(absent, (None, -2));
                    if index == 0 {
                        let other: (String, i64, i64) = redis::pipe()
                            .cmd("GET").arg(&unknown_key).cmd("PEXPIRETIME").arg(&unknown_key).cmd("PTTL").arg(&unknown_key)
                            .query_async(&mut observer).await.expect("observe untouched second record");
                        assert_eq!((&other.0, other.1), (&initial.3, initial.4));
                        assert!((1..=initial.5).contains(&other.2));
                    }
                }
            }

            // A distinct, newly created current-version transaction
            // remains usable after both negative cases. This is a positive
            // storage control, not an upstream OAuth login.
            let control = oauth_transaction_fixture(Utc::now().timestamp() + remaining);
            assert_ne!(control.state, legacy_state);
            assert_ne!(&control.state, unknown_state);
            let control_key = format!("{prefix}:oauth:state:{}", control.state);
            assert_eq!(a.store_oauth_transaction(control.clone()).await, Ok(()));
            let observed: (String, i64, i64) = redis::pipe()
                .cmd("GET").arg(&control_key).cmd("PEXPIRETIME").arg(&control_key).cmd("PTTL").arg(&control_key)
                .query_async(&mut observer).await.expect("observe current version control");
            assert_eq!(observed.0, serde_json::to_string(&control).unwrap());
            assert_eq!(observed.1, control.expires_at * 1000);
            assert!((1..=remaining * 1000).contains(&observed.2));
            let consumed = b.consume_oauth_transaction(&control.state).await.expect("confirmed control consume");
            assert!(consumed.as_ref() == Some(&control));
            assert!(a.consume_oauth_transaction(&control.state).await.expect("confirmed control replay").is_none());
            let final_keys: (Option<String>, i64, Option<String>, i64, Option<String>, i64) = redis::pipe()
                .cmd("GET").arg(&legacy_key).cmd("PTTL").arg(&legacy_key)
                .cmd("GET").arg(&unknown_key).cmd("PTTL").arg(&unknown_key)
                .cmd("GET").arg(&control_key).cmd("PTTL").arg(&control_key)
                .query_async(&mut observer).await.expect("confirm all fixture keys absent");
            assert_eq!(final_keys, (None, -2, None, -2, None, -2));
            assert!(a.oauth_states.read().await.is_empty());
            assert!(b.oauth_states.read().await.is_empty());
            println!(
                "OAUTH-08 baseline initial_remaining_secs={remaining} legacy_marker=1 legacy_initial_ttl_ms={} unknown_version=99 unknown_initial_ttl_ms={} legacy_http=400 unknown_http=400 both_exact_errors=true no_credentials=true no_redirect=true cookies_retired=true both_replays_http=400 other_record_unchanged=true current_version_consumed=true control_replay_missing=true all_keys_absent=true local_fallback_absent=true",
                initial.2, initial.5
            );
        }).await.expect("bounded incompatible OAuth record observation");
    }
}

#[cfg(test)]
mod login_lockout_tests {
    use super::*;

    fn development_state() -> AppState {
        AppState::new(Config::default(), None).unwrap()
    }

    #[test]
    fn redis_lockout_values_require_canonical_full_width_integers() {
        for (value, expected) in [
            ("0", 0),
            ("5", 5),
            ("4294967296", 4_294_967_296),
            ("9223372036854775807", i64::MAX),
        ] {
            assert_eq!(parse_login_lockout_integer(value).unwrap(), expected);
        }
        for value in ["", "-1", "+1", "01", " 1", "1.0", "9223372036854775808"] {
            assert!(parse_login_lockout_integer(value).is_err());
        }
    }

    #[test]
    fn cloned_states_share_the_same_bounded_lockout_guard() {
        let state = development_state();
        let cloned = state.clone();
        assert!(Arc::ptr_eq(
            &state.login_lockout_guards,
            &cloned.login_lockout_guards
        ));
        assert!(std::ptr::eq(
            state
                .login_lockout_guards
                .for_principal("synthetic-principal"),
            cloned
                .login_lockout_guards
                .for_principal("synthetic-principal"),
        ));
        assert_eq!(
            state.login_lockout_guards.shards.len(),
            LOGIN_LOCKOUT_SHARDS
        );
    }

    #[tokio::test]
    async fn waiting_for_lockout_guard_observes_the_same_timeout_budget() {
        let state = AppState::new(
            Config {
                environment: "development".to_owned(),
                redis_url: Some("redis://127.0.0.1:1/".to_owned()),
                mail_provider: "disabled".to_owned(),
                ..Config::default()
            },
            None,
        )
        .unwrap();
        let principal = "synthetic-busy";
        let _guard = state
            .login_lockout_guards
            .for_principal(principal)
            .lock()
            .await;
        let started = tokio::time::Instant::now();
        let result = tokio::time::timeout(Duration::from_secs(5), state.is_login_locked(principal))
            .await
            .expect("Guard wait must be inside the operation budget");
        assert_eq!(result, Err(LoginLockoutError::Unavailable));
        assert!(started.elapsed() >= REDIS_LOGIN_LOCKOUT_TIMEOUT);
    }

    #[tokio::test]
    async fn required_redis_lockout_never_falls_back_to_local_state() {
        for (environment, redis_url) in [
            ("production", None),
            ("production", Some("invalid-redis-fixture-url".to_owned())),
            ("development", Some("invalid-redis-fixture-url".to_owned())),
        ] {
            let state = AppState::new(
                Config {
                    environment: environment.to_owned(),
                    redis_url,
                    mail_provider: "disabled".to_owned(),
                    ..Config::default()
                },
                None,
            )
            .unwrap();
            assert!(state.redis_client.is_none());
            let principal = "synthetic-existing";
            let before = (2, Utc::now().timestamp() + 300);
            state
                .login_attempts
                .write()
                .await
                .insert(principal.into(), before);
            assert_eq!(
                state.is_login_locked(principal).await,
                Err(LoginLockoutError::Unavailable)
            );
            assert_eq!(
                state.record_login_failure(principal, 3, 300).await,
                Err(LoginLockoutError::Unavailable)
            );
            assert_eq!(
                state.clear_login_failures(principal).await,
                Err(LoginLockoutError::Unavailable)
            );
            let local = state.login_attempts.read().await;
            assert_eq!(local.len(), 1);
            assert_eq!(local.get(principal), Some(&before));
        }
    }

    #[tokio::test]
    async fn stalled_redis_connection_denies_operations_within_total_budget() {
        // A synthetic loopback listener accepts TCP connections but sends no
        // Redis reply. This exercises the application-level timeout, not a
        // claim that a real Redis command timeout has been reproduced.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let state = AppState::new(
            Config {
                environment: "development".to_owned(),
                redis_url: Some(format!("redis://{}/", listener.local_addr().unwrap())),
                mail_provider: "disabled".to_owned(),
                ..Config::default()
            },
            None,
        )
        .unwrap();
        let principal = "synthetic-timeout";
        let before = (2, 0);
        state
            .login_attempts
            .write()
            .await
            .insert(principal.into(), before);
        let (check, record, clear) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(
                state.is_login_locked(principal),
                state.record_login_failure(principal, 3, 300),
                state.clear_login_failures(principal),
            )
        })
        .await
        .expect("All operations must respect the three-second budget");
        assert_eq!(check, Err(LoginLockoutError::Unavailable));
        assert_eq!(record, Err(LoginLockoutError::Unavailable));
        assert_eq!(clear, Err(LoginLockoutError::Unavailable));
        assert_eq!(
            state.login_attempts.read().await.get(principal),
            Some(&before)
        );
        drop(listener);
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
