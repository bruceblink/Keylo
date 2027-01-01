//! 为真实 HTTP 验收创建具名内部管理员，并按令牌标识记录近期 MFA。

use anyhow::{Context, Result};
use axum_test::TestServer;
use keylo::{config::Config, startup};
use serde_json::{json, Value};
use std::time::{SystemTime, UNIX_EPOCH};
use totp_rs::{Algorithm, Secret, TOTP};
use uuid::Uuid;

pub(crate) struct PlatformAdminFixture {
    pub(crate) server: TestServer,
    pub(crate) token: String,
    pub(crate) machine_token: String,
    username: String,
    password: String,
}

/// 引导独立的内部管理员和机器客户端。凭据仅在测试进程内生成和使用。
pub(crate) async fn setup(database_url: &str) -> Result<PlatformAdminFixture> {
    let suffix = Uuid::new_v4().simple().to_string();
    let username = format!("platform-acceptance-{suffix}");
    let password = format!("A!{suffix}a9");
    let machine_id = format!("acceptance-machine-{suffix}");
    let machine_secret = format!("M!{}a9", Uuid::new_v4().simple());
    let config = Config {
        environment: "test".to_owned(),
        database_url: database_url.to_owned(),
        enable_super_admin_bootstrap: true,
        super_admin_username: Some(username.clone()),
        super_admin_email: Some(format!("{username}@example.test")),
        super_admin_password: Some(password.clone()),
        mfa_secret_key: Some(Uuid::new_v4().simple().to_string()),
        mfa_require_for_admins: true,
        ..Config::default()
    };
    let app = startup::init_app_router_with_db_and_admin(
        config,
        database_url,
        &machine_id,
        &machine_secret,
    )
    .await
    .context("initialize platform administrator test router")?;
    let server = TestServer::new(app);
    let token = login(&server, "/v1/auth/token", &username, &password).await?;
    let machine_token = login(&server, "/v1/admin/token", &machine_id, &machine_secret).await?;
    Ok(PlatformAdminFixture {
        server,
        token,
        machine_token,
        username,
        password,
    })
}

async fn login(server: &TestServer, path: &str, id: &str, secret: &str) -> Result<String> {
    let response = server
        .post(path)
        .json(&json!({"client_id": id, "client_secret": secret}))
        .await;
    assert_eq!(response.status_code(), 200, "test login must succeed");
    response.json::<Value>()["access_token"]
        .as_str()
        .map(str::to_owned)
        .context("test login must return an access token")
}

impl PlatformAdminFixture {
    /// 写入口必须拒绝机器和未完成 MFA 的管理员，随后完成真实 MFA。
    pub(crate) async fn prepare_write(&self, path: &str) -> Result<String> {
        let machine = self
            .server
            .post(path)
            .add_header("Authorization", format!("Bearer {}", self.machine_token))
            .json(&json!({}))
            .await;
        assert_eq!(machine.status_code(), 403);
        let unverified = self
            .server
            .post(path)
            .add_header("Authorization", format!("Bearer {}", self.token))
            .json(&json!({}))
            .await;
        assert_eq!(unverified.status_code(), 403);
        assert_eq!(
            unverified.json::<Value>()["error"],
            "mfa_enrollment_required"
        );
        self.verify_recent_mfa().await
    }

    /// 通过真实 TOTP 登录取得新令牌，再验证当前令牌的近期 MFA。
    pub(crate) async fn verify_recent_mfa(&self) -> Result<String> {
        let enrollment = self
            .server
            .post("/v1/user/mfa/totp/enroll")
            .add_header("Authorization", format!("Bearer {}", self.token))
            .await;
        assert_eq!(
            enrollment.status_code(),
            200,
            "TOTP enrollment must succeed"
        );
        let enrollment_body: Value = enrollment.json();
        let seed = enrollment_body["data"]["manual_entry_key"]
            .as_str()
            .context("TOTP seed")?;
        let secret = Secret::Encoded(seed.to_owned())
            .to_bytes()
            .context("TOTP seed encoding")?;
        let totp = TOTP::new(
            Algorithm::SHA1,
            6,
            0,
            30,
            secret,
            None,
            "verification".to_owned(),
        )
        .context("TOTP profile")?;
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        let enabled = self
            .server
            .post("/v1/user/mfa/totp/verify")
            .add_header("Authorization", format!("Bearer {}", self.token))
            .json(&json!({"code": totp.generate(now.saturating_sub(30))}))
            .await;
        assert_eq!(enabled.status_code(), 200, "TOTP verification must succeed");
        let enabled_body: Value = enabled.json();
        assert_eq!(
            enabled_body["data"]["recovery_codes"]
                .as_array()
                .map(Vec::len),
            Some(10)
        );
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        let login = self
            .server
            .post("/v1/auth/token")
            .json(
                &json!({"client_id":self.username, "client_secret":self.password,
                "totp_code":totp.generate(now)}),
            )
            .await;
        assert_eq!(login.status_code(), 200, "TOTP login must succeed");
        let token = login.json::<Value>()["access_token"]
            .as_str()
            .context("TOTP login token")?
            .to_owned();
        let verified = self
            .server
            .post("/v1/user/mfa/verify")
            .add_header("Authorization", format!("Bearer {token}"))
            .json(&json!({"totp_code": totp.generate(now + 30)}))
            .await;
        assert_eq!(
            verified.status_code(),
            200,
            "recent MFA verification must succeed"
        );
        Ok(token)
    }
}
