//! A real Rust ACME client talks to the isolated, official Pebble test CA.
//!
//! The ignored tests require `scripts/acme_client_interop_acceptance.sh` to
//! start Pebble and pebble-challtestsrv. They exercise only the client side of
//! ACME interoperability; they do not implement or certify a Keylo ACME server.

#[path = "support/acme_client_interop.rs"]
mod support;

use anyhow::{ensure, Context, Result};
use instant_acme::{
    Account, AuthorizationStatus, ChallengeType, Error as AcmeError, Identifier, NewAccount,
    NewOrder, OrderStatus, RetryPolicy,
};
use rustls::{
    client::{verify_server_cert_signed_by_trust_anchor, verify_server_name},
    crypto::CryptoProvider,
    pki_types::{pem::PemObject, CertificateDer, ServerName, UnixTime},
    server::ParsedCertificate,
    RootCertStore,
};
use serde::Serialize;
use std::error::Error as StdError;
use x509_parser::prelude::{FromDer, GeneralName, X509Certificate};

use support::{PebbleInteropConfig, ACME_TEST_IDENTIFIER};

#[test]
fn acme_interop_endpoints_are_restricted_to_local_test_services() {
    assert!(support::validate_directory_url("https://localhost:14000/dir").is_ok());
    assert!(
        support::validate_directory_url("https://acme-v02.api.letsencrypt.org/directory").is_err()
    );
    assert!(support::validate_directory_url("http://localhost:14000/dir").is_err());
    assert!(support::validate_challenge_api_url("http://127.0.0.1:8055").is_ok());
    assert!(support::validate_challenge_api_url("http://example.test:8055").is_err());
}

#[tokio::test]
#[ignore = "requires the isolated Pebble Compose project"]
async fn instant_acme_registers_an_account_and_issues_over_http_01() -> Result<()> {
    let config = PebbleInteropConfig::from_environment()?;
    tokio::time::timeout(
        std::time::Duration::from_secs(90),
        issue_over_http_01(&config),
    )
    .await
    .context("ACME account, HTTP-01, and certificate flow exceeded the 90-second deadline")??;
    Ok(())
}

async fn issue_over_http_01(config: &PebbleInteropConfig) -> Result<()> {
    let account = create_account(config).await?;
    ensure!(
        !account.id().is_empty(),
        "Pebble did not return an account URL"
    );

    let identifiers = [Identifier::Dns(ACME_TEST_IDENTIFIER.to_owned())];
    let mut order = account.new_order(&NewOrder::new(&identifiers)).await?;
    ensure!(
        order.state().status == OrderStatus::Pending,
        "new Pebble order was not pending"
    );

    let mut provisioned_tokens = Vec::new();
    let mut authorizations = order.authorizations();
    while let Some(result) = authorizations.next().await {
        let mut authorization = result?;
        match authorization.status {
            AuthorizationStatus::Pending => {}
            AuthorizationStatus::Valid => continue,
            status => anyhow::bail!("unexpected authorization state: {status:?}"),
        }

        let mut challenge = authorization
            .challenge(ChallengeType::Http01)
            .context("Pebble did not offer HTTP-01")?;
        provision_http_01(
            config,
            &challenge.token,
            challenge.key_authorization().as_str(),
        )
        .await?;
        provisioned_tokens.push(challenge.token.clone());
        challenge.set_ready().await?;
    }

    let status = order.poll_ready(&RetryPolicy::default()).await?;
    ensure!(
        status == OrderStatus::Ready,
        "HTTP-01 order did not become ready"
    );

    // Keep the separately generated leaf key only in memory; this client
    // interoperability slice never writes private key material.
    let client_leaf_private_key = order.finalize().await?;
    drop(client_leaf_private_key);

    let certificate_chain = order
        .poll_certificate(&RetryPolicy::default())
        .await
        .context("Pebble did not return the finalized certificate")?;
    let names = issued_dns_names(&certificate_chain)?;
    ensure!(
        names == [ACME_TEST_IDENTIFIER],
        "issued certificate SAN did not match the requested test identifier"
    );
    verify_issued_chain(config, &certificate_chain)?;

    for token in provisioned_tokens {
        remove_http_01(config, &token).await?;
    }
    Ok(())
}

#[tokio::test]
#[ignore = "requires the isolated Pebble Compose project"]
async fn instant_acme_rejects_pebble_without_its_test_root() -> Result<()> {
    let config = PebbleInteropConfig::from_environment()?;
    tokio::time::timeout(
        std::time::Duration::from_secs(15),
        reject_wrong_test_root(&config),
    )
    .await
    .context("wrong-root TLS rejection exceeded the 15-second deadline")??;
    Ok(())
}

async fn reject_wrong_test_root(config: &PebbleInteropConfig) -> Result<()> {
    let new_account = NewAccount {
        contact: &[],
        terms_of_service_agreed: true,
        only_return_existing: false,
    };
    // The issuer root is a valid but different test CA. It must not validate
    // Pebble's ACME HTTPS server certificate.
    let result = Account::builder_with_root(&config.issuer_root_path)?
        .create(&new_account, config.directory_url.to_string(), None)
        .await;
    let error = match result {
        Err(error) => error,
        Ok((account, _credentials)) => {
            drop(account);
            anyhow::bail!("the unrelated issuer root trusted Pebble's HTTPS endpoint")
        }
    };
    ensure!(
        is_tls_certificate_rejection(&error),
        "ACME account request failed for a reason other than TLS certificate validation"
    );
    Ok(())
}

fn is_tls_certificate_rejection(error: &AcmeError) -> bool {
    let mut chain = String::new();
    let mut source = Some(error as &dyn StdError);
    while let Some(current) = source {
        chain.push_str(&current.to_string().to_ascii_lowercase());
        chain.push('\n');
        source = current.source();
    }
    chain.contains("unknownissuer")
        || chain.contains("unknown issuer")
        || chain.contains("invalid peer certificate")
        || chain.contains("certificate verify")
}

async fn create_account(config: &PebbleInteropConfig) -> Result<Account> {
    let new_account = NewAccount {
        contact: &[],
        terms_of_service_agreed: true,
        only_return_existing: false,
    };
    let (account, _credentials) = Account::builder_with_root(&config.root_ca_path)?
        .create(&new_account, config.directory_url.to_string(), None)
        .await
        .context("Pebble account registration failed")?;
    Ok(account)
}

async fn provision_http_01(config: &PebbleInteropConfig, token: &str, content: &str) -> Result<()> {
    #[derive(Serialize)]
    struct Request<'a> {
        token: &'a str,
        content: &'a str,
    }

    let response = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(5))
        .build()?
        .post(config.challenge_api_url.join("add-http01")?)
        .json(&Request { token, content })
        .send()
        .await
        .context("Pebble challenge service did not accept HTTP-01 setup")?;
    ensure!(
        response.status().is_success(),
        "Pebble challenge service returned an error status"
    );
    Ok(())
}

async fn remove_http_01(config: &PebbleInteropConfig, token: &str) -> Result<()> {
    #[derive(Serialize)]
    struct Request<'a> {
        token: &'a str,
    }

    let response = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(5))
        .build()?
        .post(config.challenge_api_url.join("del-http01")?)
        .json(&Request { token })
        .send()
        .await
        .context("Pebble challenge service did not accept HTTP-01 cleanup")?;
    ensure!(
        response.status().is_success(),
        "Pebble challenge cleanup returned an error status"
    );
    Ok(())
}

fn issued_dns_names(certificate_chain: &str) -> Result<Vec<String>> {
    let certificates = CertificateDer::pem_slice_iter(certificate_chain.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .context("Pebble returned a malformed certificate chain")?;
    ensure!(
        certificates.len() >= 2,
        "Pebble certificate chain is incomplete"
    );
    let (_, leaf) = X509Certificate::from_der(certificates[0].as_ref())
        .context("Pebble leaf certificate is malformed")?;
    let subject_alt_name = leaf
        .subject_alternative_name()
        .context("Pebble leaf SAN extension is malformed")?
        .context("Pebble leaf has no SAN extension")?;
    let names = subject_alt_name
        .value
        .general_names
        .iter()
        .filter_map(|name| match name {
            GeneralName::DNSName(value) => Some((*value).to_owned()),
            _ => None,
        })
        .collect();
    Ok(names)
}

fn verify_issued_chain(config: &PebbleInteropConfig, certificate_chain: &str) -> Result<()> {
    let chain = CertificateDer::pem_slice_iter(certificate_chain.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .context("Pebble returned a malformed certificate chain")?;
    ensure!(chain.len() >= 2, "Pebble certificate chain is incomplete");
    let issuer_root = CertificateDer::from_pem_file(&config.issuer_root_path)
        .context("Pebble issuer root is malformed")?;
    let mut roots = RootCertStore::empty();
    roots
        .add(issuer_root)
        .context("Pebble issuer root is invalid")?;
    let leaf =
        ParsedCertificate::try_from(&chain[0]).context("Pebble leaf certificate is malformed")?;
    let provider = CryptoProvider::get_default()
        .context("Rustls did not select the configured ring provider")?;
    verify_server_cert_signed_by_trust_anchor(
        &leaf,
        &roots,
        &chain[1..],
        UnixTime::now(),
        provider.signature_verification_algorithms.all,
    )
    .context("Pebble-issued certificate chain failed Rustls path validation")?;
    let server_name = ServerName::try_from(ACME_TEST_IDENTIFIER.to_owned())
        .context("ACME test identifier is not a valid TLS server name")?;
    verify_server_name(&leaf, &server_name)
        .context("Pebble leaf certificate did not match the requested DNS name")?;
    Ok(())
}
