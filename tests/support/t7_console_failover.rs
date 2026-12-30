//! Real Console HTTP session and profile receipts across the same PostgreSQL promotion.

use super::support::{endpoint, RunningAcceptance, ADMIN_PASSWORD};
use reqwest::{header, Response, StatusCode};
use serde_json::{json, Value};
use sqlx::PgPool;
use std::time::Duration;
use uuid::Uuid;

const PROFILE: &str = "/api/v1/account/profile";
const ORIGIN: &str = "http://localhost:5173";
const FIRST_NAME: &str = "Before failover";
const SECOND_NAME: &str = "After failover";
const THIRD_NAME: &str = "After second failover";

// Cookies and CSRF values are deliberately excluded from diagnostic output.
struct Browser {
    cookie: String,
    csrf: String,
}

#[derive(PartialEq)]
struct Reply {
    body: Value,
    etag: String,
}

pub struct BeforeFailover {
    browser: Browser,
    user: String,
    operation: String,
    initial_etag: String,
    changed: Reply,
    receipt: Value,
}

pub struct AfterFailover {
    operation: String,
    changed: Reply,
}

impl Browser {
    async fn login(run: &RunningAcceptance) -> Self {
        let bootstrap = run
            .client
            .get(endpoint(run.keylo_port, "/api/v1/bootstrap"))
            .send()
            .await
            .expect("request Console bootstrap");
        let (cookie, body) = cookie_response(bootstrap).await;
        let csrf = token(&body);
        let response = run
            .client
            .post(endpoint(run.keylo_port, "/api/v1/session"))
            .header(header::COOKIE, cookie)
            .header(header::ORIGIN, ORIGIN)
            .header("x-csrf-token", &csrf)
            .json(&json!({"username": run.config.username, "password": ADMIN_PASSWORD}))
            .send()
            .await
            .expect("submit Console password login");
        let (cookie, body) = cookie_response(response).await;
        let rotated = token(&body);
        assert!(rotated != csrf, "Console login must rotate CSRF");
        Self {
            cookie,
            csrf: rotated,
        }
    }

    async fn get(&self, run: &RunningAcceptance, path: &str) -> Response {
        run.client
            .get(endpoint(run.keylo_port, path))
            .header(header::COOKIE, &self.cookie)
            .send()
            .await
            .expect("read Console resource")
    }

    async fn profile(&self, run: &RunningAcceptance) -> Reply {
        profile_response(self.get(run, PROFILE).await).await
    }

    async fn replace(
        &self,
        run: &RunningAcceptance,
        etag: &str,
        operation: &str,
        name: &str,
    ) -> Reply {
        let response = run
            .client
            .put(endpoint(run.keylo_port, PROFILE))
            .header(header::COOKIE, &self.cookie)
            .header(header::ORIGIN, ORIGIN)
            .header("x-csrf-token", &self.csrf)
            .header(header::IF_MATCH, etag)
            .header("idempotency-key", operation)
            .json(&json!({"display_name": name}))
            .send()
            .await
            .expect("replace Console profile");
        profile_response(response).await
    }

    async fn receipt(&self, run: &RunningAcceptance, operation: &str) -> Value {
        let response = self
            .get(run, &format!("/api/v1/operations/{operation}"))
            .await;
        json_response(response).await
    }
}

async fn cookie_response(response: Response) -> (String, Value) {
    let cookie = response
        .headers()
        .get(header::SET_COOKIE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .expect("Console response must set a cookie")
        .to_owned();
    assert!(
        cookie.starts_with("__Host-keylo-session="),
        "unexpected cookie name"
    );
    (cookie, json_response(response).await)
}

fn token(body: &Value) -> String {
    body["csrf_token"]
        .as_str()
        .filter(|value| !value.is_empty())
        .expect("Console response must include CSRF")
        .to_owned()
}

async fn json_response(response: Response) -> Value {
    assert_eq!(response.status(), StatusCode::OK, "Console request failed");
    response.json().await.expect("read Console JSON")
}

async fn profile_response(response: Response) -> Reply {
    let etag = response
        .headers()
        .get(header::ETAG)
        .and_then(|value| value.to_str().ok())
        .expect("profile response must have an ETag")
        .to_owned();
    let bytes = etag.as_bytes();
    assert!(
        bytes.len() == 66
            && bytes[0] == b'"'
            && bytes[65] == b'"'
            && bytes[1..65]
                .iter()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b)),
        "profile must have a strong ETag"
    );
    Reply {
        body: json_response(response).await,
        etag,
    }
}

impl BeforeFailover {
    pub async fn write(run: &RunningAcceptance) -> Self {
        let browser = Browser::login(run).await;
        let original = browser.profile(run).await;
        let user = original.body["user_id"]
            .as_str()
            .expect("profile must identify its account")
            .to_owned();
        let operation = Uuid::new_v4().to_string();
        let changed = browser
            .replace(run, &original.etag, &operation, FIRST_NAME)
            .await;
        assert!(
            changed.body == json!({"user_id": user}),
            "unexpected profile write result"
        );
        assert!(
            changed.etag != original.etag,
            "profile version must advance"
        );
        let receipt = browser.receipt(run, &operation).await;
        assert!(
            receipt["operation_id"] == operation
                && receipt["status"] == "completed"
                && receipt["resource_id"] == user
                && receipt["audit_event_id"].is_string(),
            "profile receipt must identify the completed operation"
        );
        let snapshot = Self {
            browser,
            user,
            operation,
            initial_etag: original.etag,
            changed,
            receipt,
        };
        assert!(
            snapshot
                .storage_matches(
                    &run.pool,
                    &snapshot.operation,
                    FIRST_NAME,
                    &snapshot.changed.etag
                )
                .await,
            "primary must hold the profile, receipt and linked audit"
        );
        snapshot
    }

    // The receipt, audit and profile update commit together; wait for all of them on the standby.
    pub async fn wait_for_replay(&self, standby: &PgPool) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        while tokio::time::Instant::now() < deadline {
            if self
                .storage_matches(standby, &self.operation, FIRST_NAME, &self.changed.etag)
                .await
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("standby did not replay the profile, receipt and audit within 30 seconds");
    }

    pub async fn verify_after_promotion(&self, run: &RunningAcceptance) -> AfterFailover {
        let session = json_response(self.browser.get(run, "/api/v1/session").await).await;
        assert!(
            session["user"]["id"] == self.user && session["csrf_token"] == self.browser.csrf,
            "original Console session must remain valid"
        );
        let current = self.browser.profile(run).await;
        assert!(
            current.body["user_id"] == self.user
                && current.body["display_name"] == FIRST_NAME
                && current.etag == self.changed.etag,
            "promoted profile must match the original write"
        );
        let replay = self
            .browser
            .replace(run, &self.initial_etag, &self.operation, FIRST_NAME)
            .await;
        assert!(
            replay == self.changed,
            "retry must return the original result and ETag"
        );
        assert!(
            self.browser.receipt(run, &self.operation).await == self.receipt,
            "retry must retain the original receipt and audit identity"
        );
        assert!(
            self.storage_matches(&run.pool, &self.operation, FIRST_NAME, &self.changed.etag)
                .await,
            "retry must leave exactly one receipt and audit"
        );
        let next_operation = Uuid::new_v4().to_string();
        let next = self
            .browser
            .replace(run, &current.etag, &next_operation, SECOND_NAME)
            .await;
        assert!(
            next.body == json!({"user_id": self.user}) && next.etag != current.etag,
            "new write must advance the profile version"
        );
        let visible = self.browser.profile(run).await;
        assert!(
            visible.body["display_name"] == SECOND_NAME && visible.etag == next.etag,
            "new profile must be visible after promotion"
        );
        assert!(
            self.storage_matches(&run.pool, &next_operation, SECOND_NAME, &next.etag)
                .await,
            "new write must have one receipt and linked audit"
        );
        assert!(
            self.receipt_matches(&run.pool, &self.operation, &self.changed.etag)
                .await,
            "new write must preserve the original receipt and audit"
        );
        AfterFailover {
            operation: next_operation,
            changed: next,
        }
    }

    /// Verify the first promoted node's Console write reached its new standby.
    pub async fn wait_for_rebuilt_replay(&self, standby: &PgPool, after: &AfterFailover) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        while tokio::time::Instant::now() < deadline {
            if self
                .storage_matches(standby, &after.operation, SECOND_NAME, &after.changed.etag)
                .await
                && self
                    .receipt_matches(standby, &self.operation, &self.changed.etag)
                    .await
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("replacement did not replay the Console profile, receipts and audits");
    }

    pub async fn verify_after_second_promotion(
        &self,
        run: &RunningAcceptance,
        after: &AfterFailover,
    ) {
        let session = json_response(self.browser.get(run, "/api/v1/session").await).await;
        assert!(
            session["user"]["id"] == self.user && session["csrf_token"] == self.browser.csrf,
            "original Console session must survive the second promotion"
        );
        let current = self.browser.profile(run).await;
        assert!(
            current.body["user_id"] == self.user
                && current.body["display_name"] == SECOND_NAME
                && current.etag == after.changed.etag,
            "replacement must retain the first promoted node's profile"
        );
        let replay = self
            .browser
            .replace(run, &self.changed.etag, &after.operation, SECOND_NAME)
            .await;
        assert!(
            replay == after.changed,
            "retry must return the first promotion's result"
        );
        assert!(
            self.storage_matches(
                &run.pool,
                &after.operation,
                SECOND_NAME,
                &after.changed.etag
            )
            .await
                && self
                    .receipt_matches(&run.pool, &self.operation, &self.changed.etag)
                    .await,
            "replay must preserve both receipts and audits"
        );
        let operation = Uuid::new_v4().to_string();
        let next = self
            .browser
            .replace(run, &current.etag, &operation, THIRD_NAME)
            .await;
        assert!(
            next.body == json!({"user_id": self.user}) && next.etag != current.etag,
            "second promotion must allow a new profile write"
        );
        let visible = self.browser.profile(run).await;
        assert!(
            visible.body["display_name"] == THIRD_NAME
                && visible.etag == next.etag
                && self
                    .storage_matches(&run.pool, &operation, THIRD_NAME, &next.etag)
                    .await
                && self
                    .receipt_matches(&run.pool, &after.operation, &after.changed.etag)
                    .await,
            "new write must persist its receipt and audit and preserve the previous receipt"
        );
    }

    async fn storage_matches(
        &self,
        pool: &PgPool,
        operation: &str,
        name: &str,
        etag: &str,
    ) -> bool {
        let mut tx = pool.begin().await.expect("begin profile verification");
        keylo::db::set_global_scope(&mut tx)
            .await
            .expect("set profile verification scope");
        let matches: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM users WHERE id = $1 AND console_display_name = $2)
             AND (SELECT count(*) FROM console_organization_operations WHERE operation_id = $3) = 1
             AND (SELECT count(*) FROM console_platform_audit_events WHERE operation_id = $3) = 1
             AND EXISTS (SELECT 1 FROM console_organization_operations o
                 JOIN console_platform_audit_events a ON a.id = o.audit_event_id
                 WHERE o.operation_id = $3 AND o.actor_id = $1 AND o.status = 'completed'
                   AND o.permission = 'account.profile.write' AND o.response_status = 200
                   AND o.response_body = jsonb_build_object('user_id', $1::text)
                   AND o.response_etag = $4 AND o.resource_id = $1
                   AND a.operation_id = o.operation_id AND a.actor_id = $1
                   AND a.action = 'account.profile.replace' AND a.target_type = 'account'
                   AND a.target_id = $1 AND a.result = 'success')",
        )
        .bind(&self.user)
        .bind(name)
        .bind(operation)
        .bind(etag)
        .fetch_one(&mut *tx)
        .await
        .expect("verify profile, receipt and audit");
        tx.commit().await.expect("finish profile verification");
        matches
    }

    async fn receipt_matches(&self, pool: &PgPool, operation: &str, etag: &str) -> bool {
        // Check the original immutable receipt after the later profile value has changed.
        let mut tx = pool.begin().await.expect("begin receipt verification");
        keylo::db::set_global_scope(&mut tx)
            .await
            .expect("set receipt verification scope");
        let matches = sqlx::query_scalar(
            "SELECT (SELECT count(*) FROM console_organization_operations WHERE operation_id = $1) = 1
              AND (SELECT count(*) FROM console_platform_audit_events WHERE operation_id = $1) = 1
              AND EXISTS (SELECT 1 FROM console_organization_operations o
                JOIN console_platform_audit_events a ON a.id = o.audit_event_id
                WHERE o.operation_id = $1 AND o.actor_id = $2 AND o.status = 'completed'
                  AND o.response_etag = $3 AND a.operation_id = o.operation_id
                  AND a.action = 'account.profile.replace' AND a.target_id = $2)",
        ).bind(operation).bind(&self.user).bind(etag)
            .fetch_one(&mut *tx).await.expect("verify original receipt and audit");
        tx.commit().await.expect("finish receipt verification");
        matches
    }
}
