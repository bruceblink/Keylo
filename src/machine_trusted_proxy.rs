//! RFC 9440 client certificate forwarding on a dedicated, mutually authenticated listener.
//!
//! The proxy's TLS certificate is pinned before any forwarded header is read.
//! The forwarded chain is independently verified for client authentication. Each
//! request receives its own connection lifetime because a proxy may multiplex
//! different clients on one upstream TLS connection.

use std::{
    env,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
};

use anyhow::{ensure, Result};
use axum::{
    body::Body,
    extract::{ConnectInfo, State},
    http::{header, HeaderMap, HeaderValue, Request, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    Router,
};
use base64::{
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
    Engine,
};
use rustls::{
    pki_types::{CertificateDer, UnixTime},
    server::danger::ClientCertVerifier,
    server::WebPkiClientVerifier,
    ServerConfig,
};
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::{
    machine_connection_runtime::MachineConnectionRuntime,
    machine_mtls::MachineMtlsConnectionInfo,
    machine_mtls_listener::MachineMtlsRemoteAddr,
    mtls::{MtlsConfig, MtlsSettings},
    mtls_trust_bundle::load_pem_bundle_file,
};

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_CERT_BYTES: usize = 16 * 1024;
const MAX_CHAIN_CERTS: usize = 8;

/// Configuration for the separate proxy-to-origin TLS listener.
#[derive(Clone)]
pub struct TrustedMachineProxyConfig {
    address: SocketAddr,
    server: Arc<ServerConfig>,
    proxy_sha256: String,
    client_verifier: Arc<dyn ClientCertVerifier>,
}

impl TrustedMachineProxyConfig {
    /// Load explicitly enabled proxy settings. Disabled mode reads no key files.
    pub fn from_env() -> Result<Option<Self>> {
        match env::var("KEYLO_MACHINE_PROXY_ENABLED").ok().as_deref() {
            None | Some("false" | "0") => return Ok(None),
            Some("true" | "1") => {}
            _ => anyhow::bail!("KEYLO_MACHINE_PROXY_ENABLED must be true or false"),
        }
        let address: SocketAddr = required("KEYLO_MACHINE_PROXY_ADDR")?.parse()?;
        Ok(Some(Self::from_files(
            address,
            &required_path("KEYLO_MACHINE_PROXY_CERT_PATH")?,
            &required_path("KEYLO_MACHINE_PROXY_KEY_PATH")?,
            &required_path("KEYLO_MACHINE_PROXY_CA_PATH")?,
            &required_path("KEYLO_MACHINE_PROXY_CLIENT_CA_PATH")?,
            &required("KEYLO_MACHINE_PROXY_CERT_SHA256")?,
        )?))
    }

    /// Build both independent trust boundaries from explicitly supplied files.
    pub fn from_files(
        address: SocketAddr,
        certificate: &Path,
        key: &Path,
        proxy_ca: &Path,
        client_ca: &Path,
        proxy_sha256: &str,
    ) -> Result<Self> {
        let server =
            MtlsConfig::from_settings(MtlsSettings::enabled(certificate, key, proxy_ca, address))?
                .server_config()
                .ok_or_else(|| anyhow::anyhow!("proxy TLS configuration missing"))?;
        ensure!(
            proxy_sha256.len() == 64
                && proxy_sha256
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "invalid proxy certificate SHA-256"
        );
        let (roots, _) = load_pem_bundle_file(client_ca, None, None)?;
        let client_verifier = WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::new(rustls::crypto::ring::default_provider()),
        )
        .build()?;
        Ok(Self {
            address,
            server,
            proxy_sha256: proxy_sha256.to_owned(),
            client_verifier,
        })
    }

    pub fn listen_addr(&self) -> SocketAddr {
        self.address
    }
    pub fn server_config(&self) -> Arc<ServerConfig> {
        self.server.clone()
    }

    /// Wrap only the machine router served by the proxy's dedicated listener.
    pub fn wrap(
        self,
        machine_router: Router,
        runtime: MachineConnectionRuntime,
        database: Arc<sqlx::PgPool>,
    ) -> Router {
        let state = ProxyState {
            config: self,
            runtime,
            database,
        };
        machine_router.layer(middleware::from_fn_with_state(
            state,
            verify_forwarded_client,
        ))
    }
}

#[derive(Clone)]
struct ProxyState {
    config: TrustedMachineProxyConfig,
    runtime: MachineConnectionRuntime,
    database: Arc<sqlx::PgPool>,
}

async fn verify_forwarded_client(
    State(state): State<ProxyState>,
    mut request: Request<Body>,
    next: Next,
) -> Response {
    let proxy = request
        .extensions()
        .get::<ConnectInfo<MachineMtlsRemoteAddr>>()
        .and_then(|remote| remote.0.connection_info())
        .cloned();
    let result = match proxy {
        Some(proxy) => match authenticate_proxy(&state, &proxy).await {
            Ok(()) => verified_remote(&state, &proxy, request.headers()),
            Err(status) => Err(status),
        },
        None => Err(StatusCode::UNAUTHORIZED),
    };
    let mut response = match result {
        Ok(remote) => {
            request.headers_mut().remove("client-cert");
            request.headers_mut().remove("client-cert-chain");
            request.extensions_mut().insert(ConnectInfo(remote.clone()));
            let response = next.run(request).await;
            // Keep the request's connection handle alive through the handler.
            drop(remote);
            response
        }
        Err(status) => (status, "machine_proxy_certificate_rejected").into_response(),
    };
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

async fn authenticate_proxy(
    state: &ProxyState,
    proxy: &MachineMtlsConnectionInfo,
) -> Result<(), StatusCode> {
    if proxy.leaf_certificate_sha256() != state.config.proxy_sha256 {
        return Err(StatusCode::FORBIDDEN);
    }
    let binding = crate::db::lookup_active_machine_certificate_binding(
        &state.database,
        proxy.leaf_certificate_sha256(),
    )
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
    .ok_or(StatusCode::FORBIDDEN)?;
    let exact = crate::db::lookup_active_machine_certificate_binding_for_candidate(
        &state.database,
        proxy.leaf_certificate_sha256(),
        proxy.candidate(),
        binding.organization_id.as_deref(),
    )
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
    .ok_or(StatusCode::FORBIDDEN)?;
    if exact.id != binding.id {
        return Err(StatusCode::FORBIDDEN);
    }
    Ok(())
}

fn verified_remote(
    state: &ProxyState,
    proxy: &MachineMtlsConnectionInfo,
    headers: &HeaderMap,
) -> Result<MachineMtlsRemoteAddr, StatusCode> {
    let (leaf, chain) = forwarded_certificates(headers)?;
    verify_chain_order(&leaf, &chain)?;
    let leaf_der = CertificateDer::from(leaf.as_slice());
    let intermediates: Vec<_> = chain
        .iter()
        .map(|der| CertificateDer::from(der.as_slice()))
        .collect();
    let verified = state
        .config
        .client_verifier
        .verify_client_cert(&leaf_der, &intermediates, UnixTime::now())
        .map_err(|_| StatusCode::FORBIDDEN)?;
    let info = MachineMtlsConnectionInfo::from_verified_forwarded(
        &leaf,
        chain.len() + 1,
        proxy.leaf_certificate_sha256(),
        proxy.remote_addr(),
        verified,
    )
    .map_err(|_| StatusCode::FORBIDDEN)?;
    Ok(MachineMtlsRemoteAddr::accepted(
        proxy.remote_addr(),
        info,
        Some(state.runtime.clone()),
    ))
}

fn forwarded_certificates(headers: &HeaderMap) -> Result<(Vec<u8>, Vec<Vec<u8>>), StatusCode> {
    let leaves: Vec<_> = headers.get_all("client-cert").iter().collect();
    if leaves.len() != 1 {
        return Err(StatusCode::BAD_REQUEST);
    }
    let leaf = parse_byte_sequence(leaves[0].to_str().map_err(|_| StatusCode::BAD_REQUEST)?)?;
    let mut size = leaves[0].as_bytes().len();
    let mut chain = Vec::new();
    for value in headers.get_all("client-cert-chain") {
        size = size
            .checked_add(value.as_bytes().len())
            .ok_or(StatusCode::PAYLOAD_TOO_LARGE)?;
        if size > MAX_HEADER_BYTES {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
        for item in value
            .to_str()
            .map_err(|_| StatusCode::BAD_REQUEST)?
            .split(',')
        {
            if chain.len() >= MAX_CHAIN_CERTS {
                return Err(StatusCode::BAD_REQUEST);
            }
            let der = parse_byte_sequence(item)?;
            if der == leaf || chain.contains(&der) {
                return Err(StatusCode::BAD_REQUEST);
            }
            chain.push(der);
        }
    }
    if size > MAX_HEADER_BYTES {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    Ok((leaf, chain))
}

fn verify_chain_order(leaf: &[u8], chain: &[Vec<u8>]) -> Result<(), StatusCode> {
    let mut previous = leaf;
    for issuer in chain {
        let (rest, child) =
            X509Certificate::from_der(previous).map_err(|_| StatusCode::BAD_REQUEST)?;
        let (issuer_rest, issuer_cert) =
            X509Certificate::from_der(issuer).map_err(|_| StatusCode::BAD_REQUEST)?;
        if !rest.is_empty()
            || !issuer_rest.is_empty()
            || child.issuer() != issuer_cert.subject()
            || child
                .verify_signature(Some(issuer_cert.public_key()))
                .is_err()
        {
            return Err(StatusCode::BAD_REQUEST);
        }
        previous = issuer;
    }
    Ok(())
}

// RFC 9440 uses Structured Fields byte sequences. Parameters, inner lists and
// non-base64 characters are rejected at this authentication boundary.
fn parse_byte_sequence(value: &str) -> Result<Vec<u8>, StatusCode> {
    let encoded = value
        .trim_matches([' ', '\t'])
        .strip_prefix(':')
        .and_then(|value| value.strip_suffix(':'))
        .ok_or(StatusCode::BAD_REQUEST)?;
    if encoded.is_empty() || encoded.len() > MAX_CERT_BYTES.div_ceil(3) * 4 {
        return Err(StatusCode::BAD_REQUEST);
    }
    let decoded = if encoded.contains('=') {
        STANDARD.decode(encoded)
    } else {
        STANDARD_NO_PAD.decode(encoded)
    }
    .map_err(|_| StatusCode::BAD_REQUEST)?;
    if decoded.is_empty() || decoded.len() > MAX_CERT_BYTES {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(decoded)
}

fn required(name: &str) -> Result<String> {
    let value = env::var(name).map_err(|_| anyhow::anyhow!("{name} is required"))?;
    ensure!(!value.trim().is_empty(), "{name} is required");
    Ok(value)
}

fn required_path(name: &str) -> Result<PathBuf> {
    let path = PathBuf::from(required(name)?);
    ensure!(path.is_absolute(), "{name} must be an absolute path");
    Ok(path)
}
