use super::super::order_support;
use super::{fetch_nonce, post_jws, signed_order_request, StagedClient};
use crate::dns_support::LocalDnsService;
use anyhow::{ensure, Context, Result};
use chrono::{Duration as ChronoDuration, Utc};
use instant_acme::{Account, ChallengeType, Identifier, NewOrder};
use jsonwebtoken::EncodingKey;
use keylo::{
    db,
    models::{CreatePrivateAcmeProtocolOrderParams, PRIVATE_ACME_ORDER_STATUS_INVALID},
};
use reqwest::StatusCode;
use serde_json::{json, Value};
use sqlx::PgPool;
use std::time::Duration;

pub(super) async fn verify_rejected_names(
    client: &StagedClient<'_>,
    good_name: &str,
    suffix: &str,
) -> Result<()> {
    let unknown_name = format!("unapproved-{suffix}.test");
    let unknown_nonce = fetch_nonce(client.client, client.new_nonce_url).await?;
    let unknown = signed_order_request(
        client.encoding_key,
        client.account.id(),
        &unknown_nonce,
        client.new_order_url,
        &unknown_name,
    )?;
    let unknown_response = post_jws(client.client, client.new_order_url, unknown).await?;
    ensure!(unknown_response.status() == StatusCode::BAD_REQUEST);
    let unknown_problem: Value = unknown_response.json().await?;
    ensure!(unknown_problem["type"] == "urn:ietf:params:acme:error:rejectedIdentifier");

    let (wrong_key, wrong_der) = instant_acme::Key::generate_pkcs8()?;
    let wrong_der_bytes = wrong_der.secret_pkcs8_der().to_vec();
    let wrong_encoding_key = EncodingKey::from_ec_der(&wrong_der_bytes);
    let (wrong_account, _) = Account::builder_with_root(client.test_root)?
        .create_from_key(
            (
                wrong_key,
                rustls::pki_types::PrivateKeyDer::Pkcs8(wrong_der),
            ),
            client.directory_url.to_owned(),
        )
        .await?;
    let wrong_nonce = fetch_nonce(client.client, client.new_nonce_url).await?;
    let wrong_request = signed_order_request(
        &wrong_encoding_key,
        wrong_account.id(),
        &wrong_nonce,
        client.new_order_url,
        good_name,
    )?;
    let wrong_response = post_jws(client.client, client.new_order_url, wrong_request).await?;
    ensure!(wrong_response.status() == StatusCode::BAD_REQUEST);
    let wrong_problem: Value = wrong_response.json().await?;
    ensure!(wrong_problem["type"] == "urn:ietf:params:acme:error:rejectedIdentifier");
    Ok(())
}

pub(super) async fn verify_wrong_proof(
    runtime_pool: &PgPool,
    setup: &order_support::DomainSetup,
    account: &Account,
    dns: &LocalDnsService,
    suffix: &str,
) -> Result<()> {
    let name = format!("wrong-proof-{suffix}.test");
    let account_id = account_id(account)?;
    order_support::create_grant(
        runtime_pool,
        setup,
        &account_id,
        &name,
        "approval-staged-wrong-proof",
        Utc::now().naive_utc() + ChronoDuration::minutes(10),
    )
    .await?;
    let mut order = create_client_order(account, &name).await?;
    {
        let mut authorizations = order.authorizations();
        let mut authorization = authorizations
            .next()
            .await
            .context("wrong-proof order has no authorization")??;
        let mut challenge = authorization
            .challenge(ChallengeType::Dns01)
            .context("wrong-proof authorization omitted DNS-01")?;
        dns.add_txt_segments(&format!("_acme-challenge.{name}."), &[b"wrong-proof"])
            .await?;
        ensure!(challenge.set_ready().await.is_err());
    }
    let stored = read_order(runtime_pool, setup, &account_id, &order).await?;
    ensure!(stored.order.status == PRIVATE_ACME_ORDER_STATUS_INVALID);
    ensure!(stored.names[0].authorization_status == "invalid");
    Ok(())
}

pub(super) async fn verify_cname_is_not_followed(
    runtime_pool: &PgPool,
    setup: &order_support::DomainSetup,
    account: &Account,
    dns: &LocalDnsService,
    suffix: &str,
) -> Result<()> {
    let name = format!("cname-proof-{suffix}.test");
    let account_id = account_id(account)?;
    order_support::create_grant(
        runtime_pool,
        setup,
        &account_id,
        &name,
        "approval-staged-cname-proof",
        Utc::now().naive_utc() + ChronoDuration::minutes(10),
    )
    .await?;
    let mut order = create_client_order(account, &name).await?;
    {
        let mut authorizations = order.authorizations();
        let mut authorization = authorizations
            .next()
            .await
            .context("CNAME order has no authorization")??;
        let mut challenge = authorization
            .challenge(ChallengeType::Dns01)
            .context("CNAME authorization omitted DNS-01")?;
        let target = format!("cname-target-{suffix}.test.");
        let proof = challenge.key_authorization().dns_value();
        dns.add_cname(&format!("_acme-challenge.{name}."), &target)
            .await?;
        dns.add_txt_segments(&target, &[proof.as_bytes()]).await?;
        ensure!(challenge.set_ready().await.is_err());
    }
    let stored = read_order(runtime_pool, setup, &account_id, &order).await?;
    ensure!(stored.order.status == PRIVATE_ACME_ORDER_STATUS_INVALID);
    Ok(())
}

pub(super) async fn verify_expired_proof(
    runtime_pool: &PgPool,
    setup: &order_support::DomainSetup,
    account: &Account,
    dns: &LocalDnsService,
    suffix: &str,
) -> Result<()> {
    let name = format!("expired-proof-{suffix}.test");
    let account_id = account_id(account)?;
    order_support::create_grant(
        runtime_pool,
        setup,
        &account_id,
        &name,
        "approval-staged-expired-proof",
        Utc::now().naive_utc() + ChronoDuration::seconds(4),
    )
    .await?;
    let mut order = create_client_order(account, &name).await?;
    let proof = challenge_proof(&mut order).await?;
    dns.add_txt_segments(&format!("_acme-challenge.{name}."), &[proof.as_bytes()])
        .await?;
    tokio::time::sleep(Duration::from_millis(4_100)).await;
    let expired = set_challenge_ready(&mut order).await;
    ensure!(expired.is_err());
    let stored = read_order(runtime_pool, setup, &account_id, &order).await?;
    ensure!(stored.names[0].authorization_status == "expired");
    Ok(())
}

pub(super) async fn verify_partial_order_retry(
    runtime_pool: &PgPool,
    setup: &order_support::DomainSetup,
    client: &StagedClient<'_>,
    suffix: &str,
) -> Result<()> {
    let names = vec![
        format!("retry-one-{suffix}.test"),
        format!("retry-two-{suffix}.test"),
    ];
    let account_id = account_id(client.account)?;
    for (index, name) in names.iter().enumerate() {
        order_support::create_grant(
            runtime_pool,
            setup,
            &account_id,
            name,
            if index == 0 {
                "approval-staged-retry-one"
            } else {
                "approval-staged-retry-two"
            },
            Utc::now().naive_utc() + ChronoDuration::minutes(10),
        )
        .await?;
    }
    let snapshot = db::create_private_acme_protocol_order(
        runtime_pool,
        CreatePrivateAcmeProtocolOrderParams {
            trust_domain_id: &setup.trust_domain_id,
            account_id: &account_id,
            dns_names: &names,
        },
    )
    .await?;
    let first = db::create_private_acme_dns_challenge(
        runtime_pool,
        &setup.trust_domain_id,
        &account_id,
        &snapshot.order.id,
        &names[0],
    )
    .await?;
    let nonce = fetch_nonce(client.client, client.new_nonce_url).await?;
    let request = signed_order_names_request(
        client.encoding_key,
        client.account.id(),
        &nonce,
        client.new_order_url,
        &names,
    )?;
    let response = post_jws(client.client, client.new_order_url, request).await?;
    ensure!(response.status() == StatusCode::CREATED);
    let location = response
        .headers()
        .get(reqwest::header::LOCATION)
        .context("retry newOrder response Location missing")?
        .to_str()?;
    ensure!(location.rsplit('/').next() == Some(snapshot.order.id.as_str()));
    let mut transaction = runtime_pool.begin().await?;
    db::set_global_scope(&mut transaction).await?;
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM private_acme_dns_challenges
         WHERE order_id = $1 AND account_id = $2 AND trust_domain_id = $3",
    )
    .bind(&snapshot.order.id)
    .bind(&account_id)
    .bind(&setup.trust_domain_id)
    .fetch_one(&mut *transaction)
    .await?;
    transaction.commit().await?;
    ensure!(count == 2);
    let first_retry = db::get_private_acme_dns_challenge_for_order_name(
        runtime_pool,
        &setup.trust_domain_id,
        &account_id,
        &snapshot.order.id,
        &names[0],
    )
    .await?
    .context("pre-existing pending challenge disappeared")?;
    ensure!(first_retry.id == first.id);
    let identifiers = names
        .iter()
        .cloned()
        .map(Identifier::Dns)
        .collect::<Vec<_>>();
    let client_order = client
        .account
        .new_order(&NewOrder::new(&identifiers))
        .await?;
    ensure!(client_order.url() == location);
    Ok(())
}

async fn create_client_order(account: &Account, name: &str) -> Result<instant_acme::Order> {
    let identifiers = [Identifier::Dns(name.to_owned())];
    Ok(account.new_order(&NewOrder::new(&identifiers)).await?)
}

async fn challenge_proof(order: &mut instant_acme::Order) -> Result<String> {
    let mut authorizations = order.authorizations();
    let mut authorization = authorizations
        .next()
        .await
        .context("order has no authorization")??;
    let challenge = authorization
        .challenge(ChallengeType::Dns01)
        .context("authorization omitted DNS-01")?;
    Ok(challenge.key_authorization().dns_value())
}

async fn set_challenge_ready(order: &mut instant_acme::Order) -> Result<()> {
    let mut authorizations = order.authorizations();
    let mut authorization = authorizations
        .next()
        .await
        .context("order authorization disappeared")??;
    let mut challenge = authorization
        .challenge(ChallengeType::Dns01)
        .context("authorization omitted DNS-01")?;
    challenge.set_ready().await?;
    Ok(())
}

async fn read_order(
    pool: &PgPool,
    setup: &order_support::DomainSetup,
    account_id: &str,
    order: &instant_acme::Order,
) -> Result<keylo::models::PrivateAcmeOrderSnapshot> {
    let order_id = order.url().rsplit('/').next().context("order id missing")?;
    db::get_private_acme_order(pool, &setup.trust_domain_id, account_id, order_id)
        .await?
        .context("ACME order disappeared")
}

fn account_id(account: &Account) -> Result<String> {
    Ok(account
        .id()
        .rsplit('/')
        .next()
        .context("account id missing")?
        .to_owned())
}

fn signed_order_names_request(
    key: &EncodingKey,
    kid: &str,
    nonce: &str,
    url: &str,
    names: &[String],
) -> Result<Vec<u8>> {
    let identifiers = names
        .iter()
        .map(|dns_name| json!({"type": "dns", "value": dns_name}))
        .collect::<Vec<_>>();
    let payload = json!({"identifiers": identifiers});
    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256);
    header.kid = Some(kid.to_owned());
    header.nonce = Some(nonce.to_owned());
    header.url = Some(url.to_owned());
    Ok(serde_json::to_vec(&jsonwebtoken::jws::encode(
        &header,
        Some(&payload),
        key,
    )?)?)
}
