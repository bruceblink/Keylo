use crate::mail::MailDeliveryError;
use std::sync::atomic::{AtomicU64, Ordering};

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
            "# TYPE keylo_mail_deliveries_total counter\nkeylo_mail_deliveries_total{{outcome=\"success\"}} {}\nkeylo_mail_deliveries_total{{outcome=\"invalid_message\"}} {}\nkeylo_mail_deliveries_total{{outcome=\"not_configured\"}} {}\nkeylo_mail_deliveries_total{{outcome=\"timeout\"}} {}\nkeylo_mail_deliveries_total{{outcome=\"temporarily_unavailable\"}} {}\nkeylo_mail_deliveries_total{{outcome=\"rejected\"}} {}\n# TYPE keylo_http_requests_total counter\nkeylo_http_requests_total {}\n# TYPE keylo_http_responses_total counter\nkeylo_http_responses_total{{status_class=\"2xx\"}} {}\nkeylo_http_responses_total{{status_class=\"4xx\"}} {}\nkeylo_http_responses_total{{status_class=\"5xx\"}} {}\n# TYPE keylo_authentication_successes_total counter\nkeylo_authentication_successes_total {}\n# TYPE keylo_authentication_failures_total counter\nkeylo_authentication_failures_total {}\n# TYPE keylo_authorization_denials_total counter\nkeylo_authorization_denials_total {}\n# TYPE keylo_refresh_replays_total counter\nkeylo_refresh_replays_total {}\n# TYPE keylo_rate_limit_rejections_total counter\nkeylo_rate_limit_rejections_total {}\n# TYPE keylo_http_requests_in_flight gauge\nkeylo_http_requests_in_flight {}\n# TYPE keylo_http_request_duration_milliseconds histogram\nkeylo_http_request_duration_milliseconds_bucket{{le=\"10\"}} {}\nkeylo_http_request_duration_milliseconds_bucket{{le=\"50\"}} {}\nkeylo_http_request_duration_milliseconds_bucket{{le=\"100\"}} {}\nkeylo_http_request_duration_milliseconds_bucket{{le=\"500\"}} {}\nkeylo_http_request_duration_milliseconds_bucket{{le=\"1000\"}} {}\nkeylo_http_request_duration_milliseconds_bucket{{le=\"+Inf\"}} {}\nkeylo_http_request_duration_milliseconds_sum {}\nkeylo_http_request_duration_milliseconds_count {}\n# TYPE keylo_database_readiness_duration_milliseconds histogram\nkeylo_database_readiness_duration_milliseconds_bucket{{le=\"10\"}} {}\nkeylo_database_readiness_duration_milliseconds_bucket{{le=\"50\"}} {}\nkeylo_database_readiness_duration_milliseconds_bucket{{le=\"100\"}} {}\nkeylo_database_readiness_duration_milliseconds_bucket{{le=\"500\"}} {}\nkeylo_database_readiness_duration_milliseconds_bucket{{le=\"1000\"}} {}\nkeylo_database_readiness_duration_milliseconds_bucket{{le=\"+Inf\"}} {}\nkeylo_database_readiness_duration_milliseconds_sum {}\nkeylo_database_readiness_duration_milliseconds_count {}\n# TYPE keylo_database_readiness_successes_total counter\nkeylo_database_readiness_successes_total {}\n# TYPE keylo_database_readiness_failures_total counter\nkeylo_database_readiness_failures_total {}\n",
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
