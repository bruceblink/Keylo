//! Machine mTLS connection evidence assembled from a verified TLS session.
//!
//! This module combines transport verification with one strict SPIFFE URI SAN
//! candidate. It does not select a tenant, query a database, or grant an
//! operation. A future machine listener can pass the returned value to the
//! machine identity resolver before invoking a business handler.

use crate::{
    mtls::{VerifiedPeerContext, VerifiedPeerContextError},
    mtls_identity::{parse_leaf_uri_san, SpiffeUriSanCandidate, UriSanCandidateError},
};
use rustls::ServerConnection;
use std::{fmt, net::SocketAddr};
use tokio::net::TcpStream;
use tokio_rustls::server::TlsStream;

/// Transport and certificate identity evidence for one accepted machine
/// connection. The URI SAN candidate is parsed from the same leaf certificate
/// whose digest is recorded by [`VerifiedPeerContext`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MachineMtlsConnectionInfo {
    peer_context: VerifiedPeerContext,
    candidate: SpiffeUriSanCandidate,
}

impl MachineMtlsConnectionInfo {
    /// Build request evidence after the proxy boundary verifies the client chain.
    pub(crate) fn from_verified_forwarded(
        leaf: &[u8],
        chain_len: usize,
        proxy_sha256: &str,
        remote_addr: SocketAddr,
        verified: rustls::server::danger::ClientCertVerified,
    ) -> Result<Self, MachineMtlsConnectionError> {
        let candidate =
            parse_leaf_uri_san(leaf).map_err(MachineMtlsConnectionError::InvalidUriSan)?;
        let peer_context = VerifiedPeerContext::from_verified_forwarded(
            leaf,
            chain_len,
            proxy_sha256,
            remote_addr,
            verified,
        );
        Ok(Self {
            peer_context,
            candidate,
        })
    }
    /// Build machine connection evidence from a completed mTLS server stream.
    pub fn from_stream(
        stream: &TlsStream<TcpStream>,
        remote_addr: SocketAddr,
    ) -> Result<Self, MachineMtlsConnectionError> {
        let (_, connection) = stream.get_ref();
        Self::from_server_connection(connection, remote_addr)
    }

    /// Build machine connection evidence from a completed rustls server
    /// connection. Rustls has already verified the chain and client EKU before
    /// this function is called; a missing or malformed URI SAN still fails the
    /// machine boundary closed.
    pub fn from_server_connection(
        connection: &ServerConnection,
        remote_addr: SocketAddr,
    ) -> Result<Self, MachineMtlsConnectionError> {
        let peer_context = VerifiedPeerContext::from_server_connection(connection, remote_addr)
            .map_err(MachineMtlsConnectionError::Transport)?;
        let leaf = connection
            .peer_certificates()
            .and_then(|certificates| certificates.first())
            .ok_or(MachineMtlsConnectionError::NoPeerCertificate)?;
        let candidate =
            parse_leaf_uri_san(leaf.as_ref()).map_err(MachineMtlsConnectionError::InvalidUriSan)?;

        Ok(Self {
            peer_context,
            candidate,
        })
    }

    /// Return verified transport evidence for the accepted peer.
    pub fn peer_context(&self) -> &VerifiedPeerContext {
        &self.peer_context
    }

    /// Return the strict SPIFFE URI SAN candidate extracted from the leaf.
    pub fn candidate(&self) -> &SpiffeUriSanCandidate {
        &self.candidate
    }

    /// Return the socket address observed by the mTLS listener.
    pub fn remote_addr(&self) -> SocketAddr {
        self.peer_context.remote_addr()
    }

    /// Return the lowercase SHA-256 digest of the verified leaf certificate.
    pub fn leaf_certificate_sha256(&self) -> &str {
        self.peer_context.leaf_certificate_sha256()
    }
}

/// Errors returned when machine mTLS evidence cannot be assembled.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MachineMtlsConnectionError {
    /// The TLS handshake did not produce verified transport evidence.
    Transport(VerifiedPeerContextError),
    /// The completed connection did not expose a leaf certificate.
    NoPeerCertificate,
    /// The leaf certificate did not provide exactly one strict SPIFFE URI SAN.
    InvalidUriSan(UriSanCandidateError),
}

impl fmt::Display for MachineMtlsConnectionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transport(error) => write!(formatter, "machine mTLS transport evidence: {error}"),
            Self::NoPeerCertificate => {
                formatter.write_str("machine mTLS peer certificate is unavailable")
            }
            Self::InvalidUriSan(error) => {
                write!(formatter, "machine mTLS URI SAN candidate: {error}")
            }
        }
    }
}

impl std::error::Error for MachineMtlsConnectionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Transport(error) => Some(error),
            Self::InvalidUriSan(error) => Some(error),
            Self::NoPeerCertificate => None,
        }
    }
}
