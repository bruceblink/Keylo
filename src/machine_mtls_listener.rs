//! Independent machine mTLS listener and request context boundary.
//!
//! The listener performs the TLS handshake and strict SPIFFE URI SAN parsing
//! before Axum receives a request. It carries the resulting connection
//! evidence in the listener address so `ConnectInfo` can inject it into a
//! machine-only router. No request header is read and no business permission
//! is granted by this module.

use crate::{
    machine_connection_runtime::MachineConnectionRuntime,
    machine_mtls::{MachineMtlsConnectionError, MachineMtlsConnectionInfo},
};
use axum::{
    body::Body,
    extract::{connect_info::Connected, ConnectInfo},
    http::{Request, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    serve::{IncomingStream, Listener},
};
use rustls::ServerConfig;
use std::{
    fmt, io,
    net::SocketAddr,
    sync::{Arc, RwLock},
};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

#[path = "machine_revocable_tls.rs"]
mod revocable_tls;
pub use revocable_tls::RevocableMachineTlsStream;
use uuid::Uuid;

/// Owns one transport connection ID until Axum drops all address clones.
///
/// The guard does not grant access. It only removes the connection handle from
/// the runtime map after the accepted transport is fully gone.
struct ConnectionLifetime {
    runtime: MachineConnectionRuntime,
    connection_id: String,
}

impl fmt::Debug for ConnectionLifetime {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ConnectionLifetime")
            .field("connection_id", &self.connection_id)
            .finish_non_exhaustive()
    }
}

impl Drop for ConnectionLifetime {
    fn drop(&mut self) {
        self.runtime.unregister_transport(&self.connection_id);
        if let Err(error) = self.runtime.close(&self.connection_id) {
            tracing::debug!(
                connection_id = %self.connection_id,
                %error,
                "machine connection cleanup completed without a runtime handle"
            );
        }
    }
}

/// Connection metadata supplied to Axum's `ConnectInfo` extractor.
///
/// The local listener address has no peer evidence. Accepted connections carry
/// the evidence produced by the completed mTLS handshake and URI SAN parser.
#[derive(Clone)]
pub struct MachineMtlsRemoteAddr {
    socket_addr: SocketAddr,
    connection_id: Option<String>,
    connection_info: Option<MachineMtlsConnectionInfo>,
    _lifetime: Option<Arc<ConnectionLifetime>>,
}

impl fmt::Debug for MachineMtlsRemoteAddr {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MachineMtlsRemoteAddr")
            .field("socket_addr", &self.socket_addr)
            .field("connection_id", &self.connection_id)
            .field("connection_info", &self.connection_info.is_some())
            .field("lifetime", &self._lifetime.is_some())
            .finish()
    }
}

impl MachineMtlsRemoteAddr {
    pub(crate) fn accepted(
        socket_addr: SocketAddr,
        connection_info: MachineMtlsConnectionInfo,
        runtime: Option<MachineConnectionRuntime>,
    ) -> Self {
        let connection_id = Uuid::new_v4().to_string();
        let lifetime = runtime.map(|runtime| {
            Arc::new(ConnectionLifetime {
                runtime,
                connection_id: connection_id.clone(),
            })
        });
        Self {
            socket_addr,
            connection_id: Some(connection_id),
            connection_info: Some(connection_info),
            _lifetime: lifetime,
        }
    }

    fn local(socket_addr: SocketAddr) -> Self {
        Self {
            socket_addr,
            connection_id: None,
            connection_info: None,
            _lifetime: None,
        }
    }

    /// Return the observed remote socket address.
    pub fn socket_addr(&self) -> SocketAddr {
        self.socket_addr
    }

    /// Return the stable ID assigned to one accepted transport connection.
    pub fn connection_id(&self) -> Option<&str> {
        self.connection_id.as_deref()
    }

    /// Return verified machine connection evidence when this is an accepted
    /// peer address. The local listener address has no peer evidence.
    pub fn connection_info(&self) -> Option<&MachineMtlsConnectionInfo> {
        self.connection_info.as_ref()
    }
}

/// A listener that accepts only client certificates with a strict machine
/// identity candidate. It is independent from the public TLS listener.
pub struct MachineMtlsListener {
    listener: TcpListener,
    acceptor: Arc<RwLock<TlsAcceptor>>,
    runtime: Option<MachineConnectionRuntime>,
}

/// Cloneable handle for replacing the TLS configuration used by future
/// machine listener handshakes.
///
/// The handle shares only the listener acceptor state. It does not own the
/// TCP listener, accept connections, close established streams, or grant
/// machine authorization. This lets a lifecycle task prepare a replacement
/// configuration without taking ownership of the Axum listener.
#[derive(Clone)]
pub struct MachineMtlsListenerConfigHandle {
    acceptor: Arc<RwLock<TlsAcceptor>>,
}

impl fmt::Debug for MachineMtlsListenerConfigHandle {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MachineMtlsListenerConfigHandle")
            .finish_non_exhaustive()
    }
}

impl MachineMtlsListenerConfigHandle {
    /// Replace the configuration used by future TLS handshakes.
    pub fn replace_server_config(
        &self,
        server_config: Arc<ServerConfig>,
    ) -> Result<(), MachineMtlsListenerError> {
        let mut acceptor = self
            .acceptor
            .write()
            .map_err(|_| MachineMtlsListenerError::AcceptorStateUnavailable)?;
        *acceptor = TlsAcceptor::from(server_config);
        tracing::info!("machine mTLS server configuration replaced for new connections");
        Ok(())
    }
}

impl fmt::Debug for MachineMtlsListener {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MachineMtlsListener")
            .field("local_addr", &self.listener.local_addr())
            .finish_non_exhaustive()
    }
}

impl MachineMtlsListener {
    /// Wrap a bound TCP listener with a validated mTLS server configuration.
    pub fn new(listener: TcpListener, server_config: Arc<ServerConfig>) -> Self {
        Self {
            listener,
            acceptor: Arc::new(RwLock::new(TlsAcceptor::from(server_config))),
            runtime: None,
        }
    }

    /// Wrap a listener with a runtime whose connection handles are released
    /// after all accepted-address clones are dropped.
    pub fn new_with_runtime(
        listener: TcpListener,
        server_config: Arc<ServerConfig>,
        runtime: MachineConnectionRuntime,
    ) -> Self {
        Self {
            listener,
            acceptor: Arc::new(RwLock::new(TlsAcceptor::from(server_config))),
            runtime: Some(runtime),
        }
    }

    /// Bind an independent machine mTLS listener.
    pub async fn bind(addr: SocketAddr, server_config: Arc<ServerConfig>) -> io::Result<Self> {
        Ok(Self::new(TcpListener::bind(addr).await?, server_config))
    }

    /// Bind an independent machine listener with connection-handle cleanup.
    pub async fn bind_with_runtime(
        addr: SocketAddr,
        server_config: Arc<ServerConfig>,
        runtime: MachineConnectionRuntime,
    ) -> io::Result<Self> {
        Ok(Self::new_with_runtime(
            TcpListener::bind(addr).await?,
            server_config,
            runtime,
        ))
    }

    /// Return a cloneable handle for future configuration replacement.
    pub fn config_handle(&self) -> MachineMtlsListenerConfigHandle {
        MachineMtlsListenerConfigHandle {
            acceptor: Arc::clone(&self.acceptor),
        }
    }

    /// Replace the server configuration used for future TLS handshakes.
    ///
    /// The operation is explicit. It does not read files, query the database,
    /// start a watcher, or close connections that already completed a
    /// handshake. A caller must validate and construct the `ServerConfig`
    /// before invoking this method.
    pub fn replace_server_config(
        &self,
        server_config: Arc<ServerConfig>,
    ) -> Result<(), MachineMtlsListenerError> {
        self.config_handle().replace_server_config(server_config)
    }

    /// Return the underlying TCP listener address.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }
}

impl Listener for MachineMtlsListener {
    type Io = RevocableMachineTlsStream;
    type Addr = MachineMtlsRemoteAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            let (stream, remote_addr) = match self.listener.accept().await {
                Ok(connection) => connection,
                Err(error) => {
                    tracing::error!(%error, "machine mTLS listener failed to accept TCP connection");
                    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                    continue;
                }
            };

            let acceptor = match self.acceptor.read() {
                Ok(acceptor) => acceptor.clone(),
                Err(_) => {
                    tracing::error!("machine mTLS acceptor state is unavailable");
                    continue;
                }
            };
            let stream = match acceptor.accept(stream).await {
                Ok(stream) => stream,
                Err(error) => {
                    tracing::warn!(
                        peer = %remote_addr,
                        %error,
                        "machine mTLS handshake rejected"
                    );
                    continue;
                }
            };

            match MachineMtlsConnectionInfo::from_stream(&stream, remote_addr) {
                Ok(connection_info) => {
                    let fingerprint = connection_info.leaf_certificate_sha256().to_owned();
                    let remote = MachineMtlsRemoteAddr::accepted(
                        remote_addr,
                        connection_info,
                        self.runtime.clone(),
                    );
                    let token = match &self.runtime {
                        Some(runtime) => match runtime.register_transport(
                            remote
                                .connection_id()
                                .expect("accepted connection has an ID"),
                            &fingerprint,
                        ) {
                            Ok(token) => token,
                            Err(error) => {
                                tracing::warn!(%error, "machine TLS transport rejected");
                                continue;
                            }
                        },
                        None => CancellationToken::new(),
                    };
                    return (RevocableMachineTlsStream::new(stream, token), remote);
                }
                Err(error) => {
                    log_connection_rejection(remote_addr, &error);
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.listener.local_addr().map(MachineMtlsRemoteAddr::local)
    }
}

/// Errors returned when a listener cannot replace its in-memory TLS acceptor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MachineMtlsListenerError {
    AcceptorStateUnavailable,
}

impl fmt::Display for MachineMtlsListenerError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AcceptorStateUnavailable => {
                formatter.write_str("machine_mtls_acceptor_state_unavailable")
            }
        }
    }
}

impl std::error::Error for MachineMtlsListenerError {}

impl Connected<IncomingStream<'_, MachineMtlsListener>> for MachineMtlsRemoteAddr {
    fn connect_info(stream: IncomingStream<'_, MachineMtlsListener>) -> Self {
        stream.remote_addr().clone()
    }
}

/// Inject verified machine connection evidence into the request extensions.
/// Requests without an accepted machine listener address fail closed.
pub async fn machine_connection_info_middleware(
    mut request: Request<Body>,
    next: Next,
) -> Response {
    let connection_info = request
        .extensions()
        .get::<ConnectInfo<MachineMtlsRemoteAddr>>()
        .and_then(|connect_info| connect_info.0.connection_info())
        .cloned();

    match connection_info {
        Some(connection_info) => {
            request.extensions_mut().insert(connection_info);
            next.run(request).await
        }
        None => (
            StatusCode::UNAUTHORIZED,
            axum::Json(serde_json::json!({
                "success": false,
                "error": "machine_mtls_connection_required"
            })),
        )
            .into_response(),
    }
}

fn log_connection_rejection(remote_addr: SocketAddr, error: &MachineMtlsConnectionError) {
    tracing::warn!(
        peer = %remote_addr,
        error = %error,
        "machine mTLS connection identity rejected"
    );
}
