//! ACME account registration and resumable HTTP-01 certificate renewal.

use std::{
    fs,
    future::Future,
    path::PathBuf,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{ensure, Context, Result};
use instant_acme::{
    Account, AccountBuilder, AccountCredentials, AuthorizationStatus, ChallengeStatus,
    ChallengeType, Identifier, Key, NewOrder, OrderStatus, RetryPolicy,
};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, UnixTime};
use serde::{Deserialize, Serialize};
use tokio::time::timeout;
use url::Url;

use super::{config::Config, store, verify};

mod completion;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AccountFile {
    directory: Url,
    credentials: serde_json::Value,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RegistrationKey {
    directory: Url,
    pkcs8: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OrderFile {
    directory: Url,
    account_id: String,
    names: Vec<String>,
    csr_sha256: String,
    phase: Phase,
    order_url: Option<String>,
    issued_at: Option<i64>,
    /// Time the finalization request was sent, when available.
    #[serde(default)]
    finalizing_at: Option<i64>,
    /// Absent in older completed states until the original chain is checked.
    #[serde(default)]
    not_after: Option<i64>,
    challenges: Vec<ChallengeFile>,
}

#[derive(Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Creating,
    Ordered,
    Finalizing,
    Rejected,
    Complete,
}

#[derive(PartialEq)]
enum Finish {
    Complete,
    Renew,
}

#[derive(Serialize, Deserialize)]
struct ChallengeFile {
    token: String,
    response: String,
}

fn builder(config: &Config) -> Result<AccountBuilder> {
    Ok(match &config.directory_ca_pem {
        Some(path) => Account::builder_with_root(path)?,
        None => Account::builder()?,
    })
}

/// Bound each ACME operation. The durable phase is saved before any operation
/// whose outcome could otherwise cause a duplicate order or finalization.
async fn bounded<T>(future: impl Future<Output = Result<T, instant_acme::Error>>) -> Result<T> {
    timeout(Duration::from_secs(30), future)
        .await
        .context("ACME request timed out; the saved order must be checked")?
        .map_err(Into::into)
}

/// The account key is persisted before registration so a lost response cannot
/// silently create a second account with a different key.
pub(super) async fn register(config: &Config) -> Result<()> {
    if store::read_secret(&config.state_dir, "account.json")?.is_some() {
        let _ = account(config).await?;
        println!("external ACME account already registered");
        return Ok(());
    }
    let key_bytes = match store::read_secret(&config.state_dir, "registration-key.json")? {
        Some(bytes) => {
            let key: RegistrationKey =
                serde_json::from_slice(&bytes).context("invalid ACME registration key")?;
            ensure!(
                key.directory == config.directory_url,
                "ACME registration key belongs to a different directory"
            );
            key.pkcs8
        }
        None => {
            let (_, key) = Key::generate_pkcs8()?;
            let bytes = key.secret_pkcs8_der().to_vec();
            let saved = RegistrationKey {
                directory: config.directory_url.clone(),
                pkcs8: bytes.clone(),
            };
            store::write_atomic(
                &config.state_dir.join("registration-key.json"),
                &serde_json::to_vec(&saved)?,
                0o600,
            )?;
            bytes
        }
    };
    let pkcs8 = PrivatePkcs8KeyDer::from(key_bytes);
    let key = Key::from_pkcs8_der(pkcs8.clone_key())?;
    let (_, credentials) = bounded(builder(config)?.create_from_key(
        (key, PrivateKeyDer::Pkcs8(pkcs8)),
        config.directory_url.to_string(),
    ))
    .await
    .context("ACME account registration failed")?;
    let file = AccountFile {
        directory: config.directory_url.clone(),
        credentials: serde_json::to_value(&credentials)?,
    };
    store::write_atomic(
        &config.state_dir.join("account.json"),
        &serde_json::to_vec(&file)?,
        0o600,
    )?;
    remove_registration_key(config, &credentials)?;
    println!("external ACME account registered");
    Ok(())
}

async fn account(config: &Config) -> Result<Account> {
    let bytes = store::read_secret(&config.state_dir, "account.json")?
        .context("register the external ACME account first")?;
    let credentials = decode_account(config, &bytes)?;
    remove_registration_key(config, &credentials)?;
    bounded(builder(config)?.from_credentials(credentials))
        .await
        .context("cannot restore ACME account")
}

fn decode_account(config: &Config, bytes: &[u8]) -> Result<AccountCredentials> {
    let file: AccountFile =
        serde_json::from_slice(bytes).map_err(|_| anyhow::anyhow!("invalid ACME account state"))?;
    ensure!(
        file.directory == config.directory_url,
        "ACME account belongs to a different directory"
    );
    validate_credentials(&file.credentials, &config.directory_url)?;
    serde_json::from_value(file.credentials)
        .map_err(|_| anyhow::anyhow!("invalid ACME credentials"))
}

fn validate_credentials(credentials: &serde_json::Value, directory: &Url) -> Result<()> {
    ensure!(
        credentials.get("directory").and_then(|v| v.as_str()) == Some(directory.as_str()),
        "ACME credentials belong to a different directory"
    );
    ensure!(
        credentials.get("urls").is_none_or(|v| v.is_null()),
        "legacy ACME endpoint credentials are not accepted"
    );
    Ok(())
}

fn remove_registration_key(config: &Config, credentials: &AccountCredentials) -> Result<()> {
    let Some(bytes) = store::read_secret(&config.state_dir, "registration-key.json")? else {
        return Ok(());
    };
    let key: RegistrationKey = serde_json::from_slice(&bytes)
        .map_err(|_| anyhow::anyhow!("invalid ACME registration key"))?;
    ensure!(
        key.directory == config.directory_url
            && key.pkcs8 == credentials.private_key().secret_pkcs8_der(),
        "ACME registration key does not match the saved credentials"
    );
    store::remove_secret(&config.state_dir, "registration-key.json")
}

/// Run one bounded pass. Pending or unknown outcomes retain the original order.
pub(super) async fn run(config: &Config) -> Result<()> {
    let request = verify::request(config)?;
    let mut state: Option<OrderFile> = store::read_state(&config.state_dir)?;
    if let Some(saved) = state.as_mut() {
        ensure!(
            saved.directory == config.directory_url && saved.names == config.dns_names,
            "saved ACME order belongs to a different configuration"
        );
        ensure!(
            saved.phase == Phase::Complete || saved.csr_sha256 == request.sha256,
            "CSR changed while an ACME order is pending"
        );
        if saved.phase == Phase::Complete {
            validate_completed_order(saved)?;
            if !saved.challenges.is_empty() {
                cleanup_challenges(config, saved)?;
            }
            if saved.csr_sha256 == request.sha256 {
                let expiry = completed_expiry(config, &request, saved).await?;
                let issued_at = saved
                    .issued_at
                    .context("completed ACME order has no issuance time")?;
                ensure!(
                    expiry.saturating_sub(issued_at) > config.renew_before_seconds as i64,
                    "renewal window must be shorter than the issued certificate lifetime"
                );
                let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as i64;
                if expiry > now.saturating_add(config.renew_before_seconds as i64) {
                    if !config.chain_pem.exists() {
                        // Recover only a chain that is still outside the renewal window.
                        let account = account(config).await?;
                        ensure!(
                            finish(config, &account, &request, saved).await? == Finish::Complete,
                            "completed ACME order unexpectedly requires renewal"
                        );
                        return Ok(());
                    }
                    let pem =
                        String::from_utf8(store::read_bounded(&config.chain_pem, 1024 * 1024)?)?;
                    ensure!(
                        verify::chain(config, &request, &pem)? == expiry,
                        "public chain does not match the completed ACME order expiry"
                    );
                    println!("external ACME certificate is outside the renewal window");
                    return Ok(());
                }
            }
        }
    }
    let account = account(config).await?;
    if let Some(saved) = &state {
        ensure!(
            saved.account_id == account.id(),
            "saved ACME order belongs to a different account"
        );
    }
    if state.as_ref().is_none_or(|s| s.phase == Phase::Complete) {
        state = Some(create_order(config, &account, &request).await?);
    }
    let state = state.as_mut().context("missing ACME order state")?;
    ensure!(
        state.phase != Phase::Creating,
        "ACME order creation outcome is unknown; review the CA account before clearing state"
    );
    if finish(config, &account, &request, state).await? == Finish::Renew {
        if !state.challenges.is_empty() {
            cleanup_challenges(config, state)?;
        }
        let mut renewed = create_order(config, &account, &request).await?;
        ensure!(
            finish(config, &account, &request, &mut renewed).await? == Finish::Complete,
            "newly issued ACME certificate already requires renewal"
        );
    }
    Ok(())
}

fn validate_completed_order(state: &OrderFile) -> Result<()> {
    let issued_at = state
        .issued_at
        .context("completed ACME order has no issuance time")?;
    ensure!(
        issued_at > 0
            && !state.account_id.is_empty()
            && state.csr_sha256.len() == 64
            && state.csr_sha256.bytes().all(|b| b.is_ascii_hexdigit())
            && state.not_after.is_none_or(|expiry| expiry > issued_at),
        "completed ACME order has invalid certificate metadata"
    );
    validate_order_url(
        state
            .order_url
            .as_deref()
            .context("completed ACME order has no URL")?,
    )
}

/// Older completed states lack an expiry. Query the original order and verify
/// its chain at the recorded issuance time before saving the expiry. No public
/// output is written during this migration, even when the old chain expired.
async fn completed_expiry(
    config: &Config,
    request: &verify::Request,
    state: &mut OrderFile,
) -> Result<i64> {
    if let Some(expiry) = state.not_after {
        return Ok(expiry);
    }
    let issued_at = u64::try_from(
        state
            .issued_at
            .context("completed ACME order has no issuance time")?,
    )?;
    let account = account(config).await?;
    ensure!(
        state.account_id == account.id(),
        "saved ACME order belongs to a different account"
    );
    let url = state
        .order_url
        .clone()
        .context("completed ACME order has no URL")?;
    validate_order_url(&url)?;
    let mut order = bounded(account.order(url)).await?;
    ensure!(
        order.state().status == OrderStatus::Valid,
        "completed ACME order is not valid"
    );
    let pem = bounded(order.certificate())
        .await?
        .context("completed ACME order has no certificate")?;
    let expiry = verify::chain_at(
        config,
        request,
        &pem,
        UnixTime::since_unix_epoch(Duration::from_secs(issued_at)),
    )?;
    ensure!(
        expiry > issued_at as i64,
        "completed ACME order has invalid expiry"
    );
    state.not_after = Some(expiry);
    store::save_state(&config.state_dir, state)?;
    Ok(expiry)
}

async fn create_order(
    config: &Config,
    account: &Account,
    request: &verify::Request,
) -> Result<OrderFile> {
    let mut state = OrderFile {
        directory: config.directory_url.clone(),
        account_id: account.id().to_owned(),
        names: config.dns_names.clone(),
        csr_sha256: request.sha256.clone(),
        phase: Phase::Creating,
        order_url: None,
        issued_at: None,
        finalizing_at: None,
        not_after: None,
        challenges: Vec::new(),
    };
    store::save_state(&config.state_dir, &state)?;
    let ids: Vec<_> = config
        .dns_names
        .iter()
        .cloned()
        .map(Identifier::Dns)
        .collect();
    let order = bounded(account.new_order(&NewOrder::new(&ids)))
        .await
        .context("ACME order creation outcome may be unknown; review the CA account")?;
    validate_order_url(order.url())?;
    state.order_url = Some(order.url().to_owned());
    state.phase = Phase::Ordered;
    store::save_state(&config.state_dir, &state)?;
    Ok(state)
}

fn validate_order_url(value: &str) -> Result<()> {
    let url = Url::parse(value)?;
    ensure!(
        url.scheme() == "https"
            && url.host_str().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none(),
        "ACME order URL must use HTTPS without credentials or fragment"
    );
    Ok(())
}

async fn finish(
    config: &Config,
    account: &Account,
    request: &verify::Request,
    state: &mut OrderFile,
) -> Result<Finish> {
    // Only a finalization saved before this invocation can be recovered
    // into a replacement order.
    let recovering = state.phase == Phase::Finalizing;
    ensure!(
        state.account_id == account.id(),
        "saved ACME order belongs to a different account"
    );
    let url = state
        .order_url
        .clone()
        .context("ACME order URL is missing")?;
    validate_order_url(&url)?;
    let mut order = bounded(account.order(url))
        .await
        .context("cannot retrieve the existing ACME order")?;
    if state.phase == Phase::Rejected {
        ensure!(
            order.state().status == OrderStatus::Valid,
            "rejected ACME order is not valid; inspect the CA account"
        );
    }
    match order.state().status {
        OrderStatus::Pending if state.phase == Phase::Ordered => {
            let mut authorizations = order.authorizations();
            let mut names = Vec::new();
            while let Some(auth) = timeout(Duration::from_secs(30), authorizations.next())
                .await
                .context("ACME authorization request timed out")?
            {
                let mut auth = auth?;
                let name = auth.identifier().to_string();
                ensure!(
                    config.dns_names.contains(&name) && !names.contains(&name),
                    "unexpected ACME authorization"
                );
                names.push(name);
                match auth.status {
                    AuthorizationStatus::Valid => continue,
                    AuthorizationStatus::Pending => {}
                    _ => anyhow::bail!("ACME authorization is not usable"),
                }
                let mut challenge = auth
                    .challenge(ChallengeType::Http01)
                    .context("CA did not offer HTTP-01")?;
                let token = challenge.token.clone();
                let response = challenge.key_authorization().as_str().to_owned();
                validate_token(&token)?;
                if !state.challenges.iter().any(|c| c.token == token) {
                    state.challenges.push(ChallengeFile {
                        token: token.clone(),
                        response: response.clone(),
                    });
                    store::save_state(&config.state_dir, state)?;
                }
                publish_challenge(config, &token, &response)?;
                if challenge.status == ChallengeStatus::Pending {
                    bounded(challenge.set_ready()).await?;
                }
            }
            names.sort();
            ensure!(
                names == config.dns_names,
                "ACME authorization names do not match the request"
            );
            ensure!(
                timeout(
                    Duration::from_secs(95),
                    order.poll_ready(&RetryPolicy::new().timeout(Duration::from_secs(90)))
                )
                .await
                .context("ACME order readiness timed out")??
                    == OrderStatus::Ready,
                "ACME order did not become ready"
            );
        }
        OrderStatus::Ready | OrderStatus::Processing | OrderStatus::Valid => {}
        _ => anyhow::bail!("existing ACME order is not usable; inspect the CA account"),
    }
    if order.state().status == OrderStatus::Ready {
        ensure!(
            state.phase == Phase::Ordered,
            "ACME finalization outcome is unknown; inspect the existing order"
        );
        state.phase = Phase::Finalizing;
        state.finalizing_at = Some(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as i64);
        store::save_state(&config.state_dir, state)?;
        bounded(order.finalize_csr(&request.der))
            .await
            .context("ACME finalization outcome may be unknown")?;
    }
    let pem = timeout(
        Duration::from_secs(95),
        order.poll_certificate(&RetryPolicy::new().timeout(Duration::from_secs(90))),
    )
    .await
    .context("ACME certificate retrieval timed out")?
    .context("cannot retrieve certificate for the existing ACME order")?;
    ensure!(
        order.state().status == OrderStatus::Valid,
        "ACME order is not valid"
    );
    completion::accept_certificate(config, request, state, &pem, recovering)
}

fn cleanup_challenges(config: &Config, state: &mut OrderFile) -> Result<()> {
    for challenge in &state.challenges {
        remove_challenge(config, challenge)?;
    }
    state.challenges.clear();
    store::save_state(&config.state_dir, state)
}

fn validate_token(token: &str) -> Result<()> {
    ensure!(
        (16..=256).contains(&token.len())
            && token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
        "invalid HTTP-01 token"
    );
    Ok(())
}

fn challenge_path(config: &Config, token: &str) -> Result<PathBuf> {
    validate_token(token)?;
    let directory = config.webroot.join(".well-known/acme-challenge");
    ensure!(
        fs::symlink_metadata(&config.webroot)?.is_dir()
            && fs::symlink_metadata(config.webroot.join(".well-known"))?.is_dir()
            && fs::symlink_metadata(&directory)?.is_dir(),
        "HTTP-01 webroot directories must exist and not be symlinks"
    );
    Ok(directory.join(token))
}

fn publish_challenge(config: &Config, token: &str, response: &str) -> Result<()> {
    let path = challenge_path(config, token)?;
    store::publish_challenge(&path, response.as_bytes())
}

fn remove_challenge(config: &Config, challenge: &ChallengeFile) -> Result<()> {
    let path = challenge_path(config, &challenge.token)?;
    if path.try_exists()? {
        ensure!(
            store::read_bounded(&path, 1024)? == challenge.response.as_bytes(),
            "HTTP-01 token file changed"
        );
        fs::remove_file(path)?;
    }
    Ok(())
}
