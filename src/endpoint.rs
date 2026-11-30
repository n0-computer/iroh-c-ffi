use std::ffi::c_void;
use std::ops::Deref;
use std::time::Duration;

use anyhow::Context;
use iroh::address_lookup::{DnsAddressLookup, PkarrPublisher};
use iroh::endpoint::{presets, ConnectionError, VarInt};
use iroh_mdns_address_lookup::MdnsAddressLookup;
use safer_ffi::{prelude::*, slice, vec};
use tokio::sync::RwLock;
use tracing::{debug, warn};

use crate::addr::{EndpointAddr, SocketAddrV4, SocketAddrV6};
use crate::key::{secret_key_generate, SecretKey};
use crate::stream::{RecvStream, SendStream};

use crate::util::{tokio_executor, TOKIO_EXECUTOR};

const CLOSE_CODE: VarInt = VarInt::from_u32(0);

/// Configuration options for the Endpoint.
#[derive_ReprC]
#[repr(C)]
pub struct EndpointConfig {
    pub relay_mode: RelayMode,
    pub discovery_cfg: DiscoveryConfig,
    pub alpn_protocols: vec::Vec<vec::Vec<u8>>,
    pub secret_key: repr_c::Box<SecretKey>,
}

/// The options to configure relay.
#[derive_ReprC]
#[repr(u8)]
#[derive(Debug, Copy, Clone)]
pub enum RelayMode {
    /// Relay mode is entirely disabled
    Disabled,
    /// Default relay map is used.
    Default,
}

impl From<RelayMode> for iroh::endpoint::RelayMode {
    fn from(value: RelayMode) -> Self {
        match value {
            RelayMode::Disabled => iroh::endpoint::RelayMode::Disabled,
            RelayMode::Default => iroh::endpoint::RelayMode::Default,
        }
    }
}

/// Configuration for Discovery
#[derive_ReprC]
#[repr(u8)]
#[derive(Debug, Copy, Clone)]
pub enum DiscoveryConfig {
    /// Use no discovery mechanism. The default.
    None,
    /// DNS Discovery service.
    ///
    /// Allows for global endpoint discovery. Requires access to the internet to work properly.
    DNS,
    /// Mdns Discovery service.
    ///
    /// Allows for local endpoint discovery. Discovers other iroh endpoints in your local network
    /// If your local network does not have multicast abilities, creating a local swarm discovery service will log an error, but fail silently.
    Mdns,
    /// Use both DNS and Mdns Discovery
    /// If your local network does not have multicast abilities, creating a local swarm discovery service will log an error, but fail silently.
    All,
}

/// Frees the iroh endpoint config.
#[ffi_export]
pub fn endpoint_config_free(config: EndpointConfig) {
    drop(config);
}

/// Generate a default endpoint configuration.
///
/// Must be freed using `endpoint_config_free`.
#[ffi_export]
pub fn endpoint_config_default() -> EndpointConfig {
    EndpointConfig {
        relay_mode: RelayMode::Default,
        discovery_cfg: DiscoveryConfig::None,
        alpn_protocols: vec::Vec::EMPTY,
        secret_key: secret_key_generate(),
    }
}

/// Add the given ALPN to the list of accepted ALPNs.
#[ffi_export]
pub fn endpoint_config_add_alpn(config: &mut EndpointConfig, alpn: slice::slice_ref<'_, u8>) {
    config.alpn_protocols.with_rust_mut(|alpns| {
        alpns.push(alpn.to_vec().into());
    });
}

/// Sets the given secret key to use.
#[ffi_export]
pub fn endpoint_config_add_secret_key(
    config: &mut EndpointConfig,
    secret_key: repr_c::Box<SecretKey>,
) {
    config.secret_key = secret_key;
}

/// Generate a default endpoint.
///
/// Must be freed using `endpoint_free`.
#[ffi_export]
pub fn endpoint_default() -> repr_c::Box<Endpoint> {
    Box::new(Endpoint { ep: None.into() }).into()
}

/// Frees the iroh endpoint.
#[ffi_export(executor=tokio_executor)]
pub async fn endpoint_free(ep: repr_c::Box<Endpoint>) {
    ffi_await!(async move {
        let _ = ep.ep.write().await.take();
    })
}

/// Let the endpoint know that the underlying network conditions might have changed.
///
/// This really only needs to be called on android,
/// Ref https://developer.android.com/training/monitoring-device-state/connectivity-status-type
#[ffi_export(executor=tokio_executor)]
pub async fn endpoint_network_change(ep: &repr_c::Box<Endpoint>) {
    ffi_await!(async move {
        ep.ep
            .read()
            .await
            .as_ref()
            .expect("endpoint not initialized")
            .network_change()
            .await;
    })
}

/// An endpoint that leverages a quic endpoint, backed by a iroh socket.
#[derive_ReprC]
#[repr(opaque)]
pub struct Endpoint {
    ep: RwLock<Option<iroh::endpoint::Endpoint>>,
}

#[derive(Debug)]
enum AcceptError {
    ConnectionClosed(anyhow::Error),
    IncomingError(anyhow::Error),
    ALPNError(iroh::endpoint::AlpnError),
    ConnectionError(anyhow::Error),
}

#[allow(clippy::from_over_into)]
impl Into<EndpointResult> for AcceptError {
    fn into(self) -> EndpointResult {
        match self {
            AcceptError::ConnectionClosed(_)
            | AcceptError::ALPNError(_)
            | AcceptError::ConnectionError(_) => EndpointResult::AcceptFailed,
            AcceptError::IncomingError(_) => EndpointResult::IncomingError,
        }
    }
}

impl std::fmt::Display for AcceptError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AcceptError::ConnectionClosed(err)
            | AcceptError::IncomingError(err)
            | AcceptError::ConnectionError(err) => {
                write!(f, "{err:?}")
            }
            AcceptError::ALPNError(err) => {
                write!(f, "{err:?}")
            }
        }
    }
}

/// Result of dealing with a iroh endpoint.
#[derive_ReprC]
#[repr(u8)]
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum EndpointResult {
    /// Everything is ok
    Ok = 0,
    /// Failed to bind.
    BindError,
    /// Failed to accept a connection.
    AcceptFailed,
    /// Failed to accept a uni directional stream,
    AcceptUniFailed,
    /// Failed to accept a bi directional stream,
    AcceptBiFailed,
    /// Failed to connect and establish a uni directional stream.
    ConnectUniError,
    /// Failed to connect and establish a bi directional stream.
    ConnectBiError,
    /// Failed to connect.
    ConnectError,
    /// Unable to retrive endpoint addr.
    AddrError,
    /// Error while sending data.
    SendError,
    /// Error while reading data.
    ReadError,
    /// Timeout elapsed.
    Timeout,
    /// Error while closing.
    CloseError,
    /// Failed to accept an incoming connection.
    ///
    /// This occurs before the handshake is even attempted.
    ///
    /// Likely not caused by the application or remote. The QUIC connection listens on a normal UDP socket and any reachable network endpoint can send datagrams to it, solicited or not.
    ///
    /// It is common to simply log this error and move on.
    IncomingError,
    /// Unable to find connection for the given `EndpointId`
    ConnectionTypeError,
}

/// Attempts to bind the endpoint to the provided IPv4 and IPv6 address.
///
/// If the selected port is already in use, a random port will be used.
///
/// Blocks the current thread.
#[ffi_export(executor=tokio_executor)]
pub async fn endpoint_bind(
    config: &EndpointConfig,
    ipv4_addr: Option<repr_c::Box<SocketAddrV4>>,
    ipv6_addr: Option<repr_c::Box<SocketAddrV6>>,
    out: &repr_c::Box<Endpoint>,
) -> EndpointResult {
    let mut alpn_protocols = Vec::with_capacity(config.alpn_protocols.len());
    for protocol in config.alpn_protocols.iter() {
        alpn_protocols.push(protocol.to_vec());
    }

    debug!(
        "binding with alpns: {:?}",
        alpn_protocols
            .iter()
            .map(|v| std::str::from_utf8(v.as_ref()))
            .collect::<Vec<_>>()
    );

    ffi_await!(async move {
        let mut builder = iroh::Endpoint::builder(presets::N0)
            .relay_mode(config.relay_mode.into())
            .alpns(alpn_protocols)
            .secret_key(config.secret_key.deref().into());

        // Add address lookup services based on config
        builder = add_address_lookup(builder, config.discovery_cfg);

        if let Some(ref addr) = ipv4_addr {
            let addr: &SocketAddrV4 = addr;
            match builder.bind_addr(std::net::SocketAddr::V4(addr.into())) {
                Ok(b) => builder = b,
                Err(err) => {
                    warn!("invalid ipv4 bind addr: {:?}", err);
                    return EndpointResult::BindError;
                }
            }
        }

        if let Some(ref addr) = ipv6_addr {
            let addr: &SocketAddrV6 = addr;
            match builder.bind_addr(std::net::SocketAddr::V6(addr.into())) {
                Ok(b) => builder = b,
                Err(err) => {
                    warn!("invalid ipv6 bind addr: {:?}", err);
                    return EndpointResult::BindError;
                }
            }
        }

        let build_result = builder.bind().await;

        match build_result {
            Ok(ep) => {
                out.ep.write().await.replace(ep);
                EndpointResult::Ok
            }
            Err(err) => {
                warn!("failed to bind {:?}", err);
                EndpointResult::BindError
            }
        }
    })
}

fn add_address_lookup(
    mut builder: iroh::endpoint::Builder,
    discovery_config: DiscoveryConfig,
) -> iroh::endpoint::Builder {
    match discovery_config {
        DiscoveryConfig::None => {}
        DiscoveryConfig::DNS => {
            builder = builder
                .address_lookup(DnsAddressLookup::n0_dns())
                .address_lookup(PkarrPublisher::n0_dns());
        }
        DiscoveryConfig::Mdns => {
            builder = builder.address_lookup(MdnsAddressLookup::builder());
        }
        DiscoveryConfig::All => {
            builder = builder
                .address_lookup(DnsAddressLookup::n0_dns())
                .address_lookup(PkarrPublisher::n0_dns())
                .address_lookup(MdnsAddressLookup::builder());
        }
    };
    builder
}

/// Accepts a uni directional stream on this connection.
///
/// Blocks the current thread.
#[ffi_export(executor=tokio_executor)]
pub async fn connection_accept_uni(
    conn: &repr_c::Box<Connection>,
    out: &mut repr_c::Box<RecvStream>,
) -> EndpointResult {
    ffi_await!(async move {
        let res = conn
            .connection
            .read()
            .await
            .as_ref()
            .expect("connection not initialized")
            .accept_uni()
            .await
            .context("accept_uni");

        match res {
            Ok(recv_stream) => {
                out.stream.replace(recv_stream);
                EndpointResult::Ok
            }
            Err(err) => {
                warn!("accept uni failed: {:?}", err);
                EndpointResult::AcceptUniFailed
            }
        }
    })
}

/// Accept a bi directional stream on this endpoint.
///
/// Blocks the current thread.
#[ffi_export(executor=tokio_executor)]
pub async fn connection_accept_bi(
    conn: &repr_c::Box<Connection>,
    send: &mut repr_c::Box<SendStream>,
    recv: &mut repr_c::Box<RecvStream>,
) -> EndpointResult {
    ffi_await!(async move {
        let res = conn
            .connection
            .read()
            .await
            .as_ref()
            .expect("connection not initialized")
            .accept_bi()
            .await
            .context("accept_uni");

        match res {
            Ok((send_stream, recv_stream)) => {
                send.stream.replace(send_stream);
                recv.stream.replace(recv_stream);
                EndpointResult::Ok
            }
            Err(err) => {
                warn!("accept bi failed: {:?}", err);
                EndpointResult::AcceptBiFailed
            }
        }
    })
}

/// An established connection.
#[derive_ReprC]
#[repr(opaque)]
#[derive(Debug, Default)]
pub struct Connection {
    connection: RwLock<Option<iroh::endpoint::Connection>>,
}

/// Result must be freed using `connection_free`.
#[ffi_export]
pub fn connection_default() -> repr_c::Box<Connection> {
    Box::<Connection>::default().into()
}

/// Frees the connection.
#[ffi_export(executor=tokio_executor)]
pub async fn connection_free(conn: repr_c::Box<Connection>) {
    ffi_await!(async move {
        let _ = conn.connection.write().await.take();
    })
}

/// Estimated roundtrip time for the current connection's selected path in milli seconds.
/// Returns 0 if no path is selected.
#[ffi_export(executor=tokio_executor)]
pub async fn connection_rtt(conn: &repr_c::Box<Connection>) -> u64 {
    ffi_await!(async move {
        let c = conn.connection.read().await;
        let c = c.as_ref().expect("connection not initialized");
        let paths = c.paths();
        paths
            .into_iter()
            .find(|p| p.is_selected())
            .map(|p| p.rtt().as_millis() as u64)
            .unwrap_or(0)
    })
}

/// Returns the `EndpointId` (public key) of the remote endpoint of this connection,
/// as authenticated during the QUIC handshake.
///
/// Result must be freed using `public_key_free`.
#[ffi_export(executor=tokio_executor)]
pub async fn connection_remote_id(conn: &repr_c::Box<Connection>) -> crate::key::PublicKey {
    ffi_await!(async move {
        let c = conn.connection.read().await;
        let c = c.as_ref().expect("connection not initialized");
        c.remote_id().into()
    })
}

/// Returns the ratio of lost packets to sent packets on the selected path.
/// Returns 0.0 if no path is selected or no packets have been sent.
#[ffi_export(executor=tokio_executor)]
pub async fn connection_packet_loss(conn: &repr_c::Box<Connection>) -> f64 {
    ffi_await!(async move {
        let c = conn.connection.read().await;
        let c = c.as_ref().expect("connection not initialized");
        let paths = c.paths();
        let path_info = paths.into_iter().find(|p| p.is_selected());

        match path_info.map(|p| p.stats()) {
            Some(stats) => {
                let sent = stats.udp_tx.datagrams;
                if sent == 0 {
                    0.0
                } else {
                    stats.lost_packets as f64 / sent as f64
                }
            }
            None => 0.0,
        }
    })
}

/// Send a single datgram (unreliably).
///
/// Data must not be larger than the available `max_datagram` size.
#[ffi_export(executor=tokio_executor)]
pub async fn connection_write_datagram(
    connection: &repr_c::Box<Connection>,
    data: slice::slice_ref<'_, u8>,
) -> EndpointResult {
    // TODO: is there a way to avoid this allocation?
    let data = bytes::Bytes::copy_from_slice(data.as_ref());
    ffi_await!(async move {
        let res = connection
            .connection
            .read()
            .await
            .as_ref()
            .expect("connection not initialized")
            .send_datagram(data);

        match res {
            Ok(()) => EndpointResult::Ok,
            Err(err) => {
                warn!("send datagram failed: {:?}", err);
                EndpointResult::SendError
            }
        }
    })
}

/// Reads a datgram.
///
/// Data must not be larger than the available `max_datagram` size.
///
/// Blocks the current thread until a datagram is received.
#[ffi_export(executor=tokio_executor)]
pub async fn connection_read_datagram(
    connection: &repr_c::Box<Connection>,
    data: &mut vec::Vec<u8>,
) -> EndpointResult {
    ffi_await!(async move {
        let res = connection
            .connection
            .read()
            .await
            .as_ref()
            .expect("connection not initialized")
            .read_datagram()
            .await;
        match res {
            Ok(bytes) => {
                data.with_rust_mut(|v| {
                    v.resize(bytes.len(), 0u8);
                    v.copy_from_slice(&bytes);
                });
                EndpointResult::Ok
            }
            Err(err) => {
                warn!("read failed: {:?}", err);
                EndpointResult::ReadError
            }
        }
    })
}

/// Reads a datgram, with timeout.
///
/// Will block at most `timeout` milliseconds.
///
/// Data received will not be larger than the available `max_datagram` size.
///
/// Blocks the current thread until a datagram is received or the timeout is expired.
#[ffi_export(executor=tokio_executor)]
pub async fn connection_read_datagram_timeout(
    connection: &repr_c::Box<Connection>,
    data: &mut vec::Vec<u8>,
    timeout_ms: u64,
) -> EndpointResult {
    let timeout = Duration::from_millis(timeout_ms);
    ffi_await!(async move {
        let res = tokio::time::timeout(timeout, async move {
            connection
                .connection
                .read()
                .await
                .as_ref()
                .expect("connection not initialized")
                .read_datagram()
                .await
        })
        .await;

        match res {
            Ok(Ok(bytes)) => {
                data.with_rust_mut(|v| {
                    v.resize(bytes.len(), 0u8);
                    v.copy_from_slice(&bytes);
                });
                EndpointResult::Ok
            }
            Ok(Err(err)) => {
                warn!("read failed: {:?}", err);
                EndpointResult::ReadError
            }
            Err(_err) => {
                warn!("read failed timeout");
                EndpointResult::Timeout
            }
        }
    })
}

/// Returns the maximum datagram size. `0` if it is not supported.
#[ffi_export(executor=tokio_executor)]
pub async fn connection_max_datagram_size(connection: &repr_c::Box<Connection>) -> usize {
    ffi_await!(async move {
        connection
            .connection
            .read()
            .await
            .as_ref()
            .expect("connection not initialized")
            .max_datagram_size()
            .unwrap_or(0)
    })
}

/// Accept a new connection on this endpoint.
///
/// Blocks the current thread until a connection is established.
///
/// An [`EndpointResult::IncomingError`] occurring here is likely not caused by the application or remote. The QUIC connection listens on a normal UDP socket and any reachable network endpoint can send datagrams to it, solicited or not.
/// It is not considered fatal and is common to simply log and ignore.
#[ffi_export(executor=tokio_executor)]
pub async fn endpoint_accept(
    ep: &repr_c::Box<Endpoint>,
    expected_alpn: slice::slice_ref<'_, u8>,
    out: &repr_c::Box<Connection>,
) -> EndpointResult {
    ffi_await!(async move {
        let res = async {
            let (alpn, connection) = accept_conn(ep).await?;
            if alpn != expected_alpn.as_slice() {
                return Err(AcceptError::ConnectionError(anyhow::anyhow!(
                    "ALPN mismatch: expected {:?}, got {:?}",
                    expected_alpn.as_slice(),
                    alpn
                )));
            }
            out.connection.write().await.replace(connection);
            Ok(())
        }
        .await;

        match res {
            Ok(()) => EndpointResult::Ok,
            Err(err) => {
                warn!(
                    "accept failed: {:?}: {err}",
                    std::str::from_utf8(expected_alpn.as_ref()),
                );
                err.into()
            }
        }
    })
}

async fn accept_conn(
    ep: &repr_c::Box<Endpoint>,
) -> Result<(Vec<u8>, iroh::endpoint::Connection), AcceptError> {
    let mut conn = ep
        .ep
        .read()
        .await
        .as_ref()
        .expect("endpoint not initalized")
        .accept()
        .await
        .ok_or(AcceptError::ConnectionClosed(anyhow::anyhow!(
            "connection closed"
        )))?
        .accept()
        .map_err(|e| AcceptError::IncomingError(e.into()))?;
    let alpn = conn.alpn().await.map_err(AcceptError::ALPNError)?;
    let connection = conn
        .await
        .map_err(|e| AcceptError::ConnectionError(e.into()))?;
    Ok((alpn, connection))
}

/// Accept a new connection on this endpoint.
///
/// Does not prespecify the ALPN, and but rather returns it.
///
/// Blocks the current thread until a connection is established.
///
/// An [`EndpointResult::IncomingError`] occurring here is likely not caused by the application or remote. The QUIC connection listens on a normal UDP socket and any reachable network endpoint can send datagrams to it, solicited or not.
/// It is not considered fatal and is common to simply log and ignore.
#[ffi_export(executor=tokio_executor)]
pub async fn endpoint_accept_any(
    ep: &repr_c::Box<Endpoint>,
    alpn_out: &mut vec::Vec<u8>,
    out: &repr_c::Box<Connection>,
) -> EndpointResult {
    ffi_await!(async move {
        let res: Result<(), AcceptError> = async {
            let (alpn, connection) = accept_conn(ep).await?;
            alpn_out.with_rust_mut(|v| {
                *v = alpn;
            });
            out.connection.write().await.replace(connection);
            Ok(())
        }
        .await;

        match res {
            Ok(()) => EndpointResult::Ok,
            Err(err) => {
                warn!("accept failed {err}");
                err.into()
            }
        }
    })
}

/// Accept a new connection on this endpoint.
///
/// Does not prespecify the ALPN, and but rather returns it.
///
/// Does not block, the provided callback will be called the next time a new connection is accepted or
/// when an error occurs.
/// `ctx` is passed along to the callback, to allow passing context, it must be thread safe as the callback is
/// called from another thread.
///
/// An [`EndpointResult::IncomingError`] occurring here is likely not caused by the application or remote. The QUIC connection listens on a normal UDP socket and any reachable network endpoint can send datagrams to it, solicited or not.
/// It is not considered fatal and is common to simply log and ignore.
#[ffi_export]
pub fn endpoint_accept_any_cb(
    ep: repr_c::Box<Endpoint>,
    ctx: *const c_void,
    cb: unsafe extern "C" fn(
        ctx: *const c_void,
        err: EndpointResult,
        alpn: vec::Vec<u8>,
        conn: repr_c::Box<Connection>,
    ),
) {
    // hack around the fact that `*const c_void` is not Send
    struct CtxPtr(*const c_void);
    unsafe impl Send for CtxPtr {}
    let ctx_ptr = CtxPtr(ctx);

    TOKIO_EXECUTOR.spawn(async move {
        // make the compiler happy
        let _ = &ctx_ptr;

        match accept_conn(&ep).await {
            Ok((alpn, connection)) => {
                let alpn = alpn.into();
                let conn = Box::new(Connection {
                    connection: Some(connection).into(),
                })
                .into();
                unsafe {
                    cb(ctx_ptr.0, EndpointResult::Ok, alpn, conn);
                }
            }
            Err(err) => unsafe {
                warn!("accept failed: {err}");
                cb(
                    ctx_ptr.0,
                    err.into(),
                    vec::Vec::EMPTY,
                    Box::<Connection>::default().into(),
                );
            },
        }
    });
}

#[derive_ReprC]
#[repr(u8)]
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum ConnectionType {
    /// Direct UDP connection
    Direct = 0,
    /// Relay connection over relay
    Relay,
    /// Both a UDP and a relay connection are used.
    ///
    /// This is the case if we do have a UDP address, but are missing a recent confirmation that
    /// the address works.
    Mixed,
    /// We have no verified connection to this PublicKey
    None,
}

// NOTE: endpoint_conn_type_cb was removed in iroh 0.96 as the Endpoint::conn_type method
// was removed. The ConnectionType enum is kept for backwards compatibility but the
// callback function is no longer available.

/// Establish a uni directional connection.
///
/// Blocks the current thread until the connection is established.
#[ffi_export(executor=tokio_executor)]
pub async fn connection_open_uni(
    conn: &repr_c::Box<Connection>,
    out: &mut repr_c::Box<SendStream>,
) -> EndpointResult {
    ffi_await!(async move {
        let res = conn
            .connection
            .read()
            .await
            .as_ref()
            .expect("connection not initialized")
            .open_uni()
            .await;

        match res {
            Ok(stream) => {
                out.stream.replace(stream);
                EndpointResult::Ok
            }
            Err(err) => {
                warn!("open uni failed: {:?}", err);
                EndpointResult::ConnectUniError
            }
        }
    })
}

/// Establish a bi directional connection.
///
/// Blocks the current thread until the connection is established.
#[ffi_export(executor=tokio_executor)]
pub async fn connection_open_bi(
    conn: &repr_c::Box<Connection>,
    send: &mut repr_c::Box<SendStream>,
    recv: &mut repr_c::Box<RecvStream>,
) -> EndpointResult {
    ffi_await!(async move {
        let res = conn
            .connection
            .read()
            .await
            .as_ref()
            .expect("connection not initialized")
            .open_bi()
            .await;

        match res {
            Ok((send_stream, recv_stream)) => {
                send.stream.replace(send_stream);
                recv.stream.replace(recv_stream);
                EndpointResult::Ok
            }
            Err(err) => {
                warn!("connect bi failed: {:?}", err);
                EndpointResult::ConnectBiError
            }
        }
    })
}

/// Close a connection
///
/// Consumes the connection, no need to free it afterwards.
#[ffi_export(executor=tokio_executor)]
pub async fn connection_close(conn: repr_c::Box<Connection>) {
    ffi_await!(async move {
        conn.connection
            .read()
            .await
            .as_ref()
            .expect("connection not initialized")
            .close(CLOSE_CODE, b"finished")
    })
}

/// Wait for the connection to be closed.
///
/// Blocks the current thread.
///
/// Consumes the connection, no need to free it afterwards.
#[ffi_export(executor=tokio_executor)]
pub async fn connection_closed(conn: repr_c::Box<Connection>) -> EndpointResult {
    ffi_await!(async move {
        let res = conn
            .connection
            .read()
            .await
            .as_ref()
            .expect("connection not initialized")
            .closed()
            .await;
        match res {
            ConnectionError::LocallyClosed | ConnectionError::ApplicationClosed(_) => {
                EndpointResult::Ok
            }
            _ => {
                dbg!(res);
                EndpointResult::CloseError
            }
        }
    })
}

/// Connects to the given endpoint.
///
/// Blocks until the connection is established.
#[ffi_export(executor=tokio_executor)]
pub async fn endpoint_connect(
    ep: &repr_c::Box<Endpoint>,
    alpn: slice::slice_ref<'_, u8>,
    endpoint_addr: EndpointAddr,
    out: &repr_c::Box<Connection>,
) -> EndpointResult {
    ffi_await!(async move {
        let conn = ep
            .ep
            .read()
            .await
            .as_ref()
            .expect("endpoint not initialized")
            .connect(endpoint_addr, alpn.as_ref())
            .await;

        match conn {
            Ok(connection) => {
                out.connection.write().await.replace(connection);
                EndpointResult::Ok
            }
            Err(err) => {
                warn!("connect failed: {:?}", err);
                EndpointResult::ConnectError
            }
        }
    })
}

/// Closes the endpoint.
///
/// It blocks all incoming connections and then waits for all current connections
/// to close gracefully, before shutting down the endpoint.
///
/// Consumes the endpoint, no need to free it afterwards.
#[ffi_export(executor=tokio_executor)]
pub async fn endpoint_close(ep: repr_c::Box<Endpoint>) {
    ffi_await!(async move {
        ep.ep
            .write()
            .await
            .take()
            .expect("endpoint not initialized")
            .close()
            .await
    })
}

/// Get the endpoint dialing information of this iroh endpoint.
#[ffi_export(executor=tokio_executor)]
pub async fn endpoint_addr(ep: &repr_c::Box<Endpoint>, out: &mut EndpointAddr) -> EndpointResult {
    ffi_await!(async move {
        let addr = ep
            .ep
            .read()
            .await
            .as_ref()
            .expect("endpoint not initialized")
            .addr();
        let res = anyhow::Ok(addr);

        match res {
            Ok(addr) => {
                *out = addr.into();
                EndpointResult::Ok
            }
            Err(err) => {
                warn!("failed to retrieve addr: {:?}", err);
                EndpointResult::AddrError
            }
        }
    })
}

/// Returns once the endpoint is online.
///
/// We are considered online if we have a home relay and at least one
/// direct address.
///
/// Will block at most `timeout` milliseconds.
#[ffi_export(executor=tokio_executor)]
pub async fn endpoint_online(ep: &repr_c::Box<Endpoint>, timeout_ms: u64) -> EndpointResult {
    let timeout = Duration::from_millis(timeout_ms);
    ffi_await!(async move {
        let res = tokio::time::timeout(timeout, async move {
            ep.ep
                .read()
                .await
                .as_ref()
                .expect("endpoint not initialized")
                .online()
                .await;
        })
        .await;

        match res {
            Ok(()) => EndpointResult::Ok,
            Err(_err) => {
                warn!("online failed timeout");
                EndpointResult::Timeout
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use crate::{
        addr::endpoint_addr_default,
        stream::{
            recv_stream_default, recv_stream_read, send_stream_default, send_stream_finish,
            send_stream_write,
        },
        util::rust_buffer_alloc,
    };
    use std::sync::{Arc, Mutex};

    use super::*;

    #[test]
    fn test_config() {
        let mut config = endpoint_config_default();
        let alpn0: vec::Vec<u8> = b"/hello/world/1234".to_vec().into();
        let alpn1: vec::Vec<u8> = b"/ha/coo/12".to_vec().into();

        endpoint_config_add_alpn(&mut config, alpn0.as_ref());
        assert_eq!(config.alpn_protocols[0].as_ref(), alpn0.as_ref());
        assert_eq!(config.alpn_protocols[0].as_ref().len(), 17);

        endpoint_config_add_alpn(&mut config, alpn1.as_ref());
        assert_eq!(config.alpn_protocols[1].as_ref(), alpn1.as_ref());
        assert_eq!(config.alpn_protocols[1].as_ref().len(), 10);
    }

    #[test]
    fn stream_uni_a_b() {
        let alpn: vec::Vec<u8> = b"/cool/alpn/1".to_vec().into();
        // create config
        let mut config_server = endpoint_config_default();
        endpoint_config_add_alpn(&mut config_server, alpn.as_ref());

        let mut config_client = endpoint_config_default();
        endpoint_config_add_alpn(&mut config_client, alpn.as_ref());

        let (s, r) = std::sync::mpsc::channel();

        // setup server
        let alpn_s = alpn.clone();
        let server_thread = std::thread::spawn(move || {
            // create iroh endpoint and bind
            let ep = endpoint_default();
            let bind_res = endpoint_bind(&config_server, None, None, &ep);
            assert_eq!(bind_res, EndpointResult::Ok);

            let mut addr = endpoint_addr_default();
            let res = endpoint_addr(&ep, &mut addr);
            assert_eq!(res, EndpointResult::Ok);

            s.send(addr).unwrap();

            // accept connection
            println!("[s] endpoint accept");
            let conn = connection_default();
            let accept_res = endpoint_accept(&ep, alpn_s.as_ref(), &conn);
            assert_eq!(accept_res, EndpointResult::Ok);

            println!("[s] connection accept uni");
            let mut recv_stream = recv_stream_default();
            let accept_res = connection_accept_uni(&conn, &mut recv_stream);
            println!("[s] connection_accept_uni accept_res: {accept_res:?}");
            assert_eq!(accept_res, EndpointResult::Ok);

            println!("[s] reading");

            let mut recv_buffer = vec![0u8; 1024];
            let read_res = recv_stream_read(&mut recv_stream, (&mut recv_buffer[..]).into());
            assert!(read_res > 0);
            assert_eq!(
                std::str::from_utf8(&recv_buffer[..read_res as usize]).unwrap(),
                "hello world"
            );
            println!("[s] closing connection");
            connection_close(conn);
            endpoint_close(ep);
        });

        // setup client
        let client_thread = std::thread::spawn(move || {
            // create iroh endpoint and bind
            let ep = endpoint_default();
            let bind_res = endpoint_bind(&config_client, None, None, &ep);
            assert_eq!(bind_res, EndpointResult::Ok);

            // wait for addr from server
            let addr = r.recv().unwrap();

            println!("[c] dialing");
            // connect to server
            let conn = connection_default();
            let connect_res = endpoint_connect(&ep, alpn.as_ref(), addr, &conn);
            assert_eq!(connect_res, EndpointResult::Ok);

            println!("[c] connection open uni");
            let mut send_stream = send_stream_default();
            let open_res = connection_open_uni(&conn, &mut send_stream);
            assert_eq!(open_res, EndpointResult::Ok);

            println!("[c] sending");
            let send_res = send_stream_write(&mut send_stream, b"hello world"[..].into());
            assert_eq!(send_res, EndpointResult::Ok);

            println!("[c] waiting for recv to close the connection");

            let closed_res = connection_closed(conn);
            println!("[c] closed");
            assert_eq!(closed_res, EndpointResult::Ok);
            endpoint_close(ep);
        });

        server_thread.join().unwrap();
        client_thread.join().unwrap();
    }

    #[test]
    fn stream_uni_b_a() {
        let alpn: vec::Vec<u8> = b"/cool/alpn/1".to_vec().into();
        // create config
        let mut config_server = endpoint_config_default();
        endpoint_config_add_alpn(&mut config_server, alpn.as_ref());

        let mut config_client = endpoint_config_default();
        endpoint_config_add_alpn(&mut config_client, alpn.as_ref());

        let (s, r) = std::sync::mpsc::channel();

        // setup server
        let alpn_s = alpn.clone();
        let server_thread = std::thread::spawn(move || {
            // create iroh endpoint and bind
            let ep = endpoint_default();
            let bind_res = endpoint_bind(&config_server, None, None, &ep);
            assert_eq!(bind_res, EndpointResult::Ok);

            let mut addr = endpoint_addr_default();
            let res = endpoint_addr(&ep, &mut addr);
            assert_eq!(res, EndpointResult::Ok);

            s.send(addr).unwrap();

            // accept connection
            println!("[s] accepting conn");
            let conn = connection_default();
            let accept_res = endpoint_accept(&ep, alpn_s.as_ref(), &conn);
            println!("[s] accept_res: {accept_res:?}");
            assert_eq!(accept_res, EndpointResult::Ok);

            println!("[s] opening uni");
            let mut send_stream = send_stream_default();
            let accept_res = connection_open_uni(&conn, &mut send_stream);
            assert_eq!(accept_res, EndpointResult::Ok);

            println!("[s] sending");

            let send_res = send_stream_write(&mut send_stream, b"hello world"[..].into());
            assert_eq!(send_res, EndpointResult::Ok);

            println!("[s] waiting for recv side to close the connection");
            let closed_res = connection_closed(conn);
            assert_eq!(closed_res, EndpointResult::Ok);
            println!("[s] closed");
            endpoint_close(ep);
        });

        // setup client
        let client_thread = std::thread::spawn(move || {
            // create iroh endpoint and bind
            let ep = endpoint_default();
            let bind_res = endpoint_bind(&config_client, None, None, &ep);
            assert_eq!(bind_res, EndpointResult::Ok);

            // wait for addr from server
            let addr = r.recv().unwrap();

            println!("[c] dialing");
            // connect to server
            let conn = connection_default();
            let connect_res = endpoint_connect(&ep, alpn.as_ref(), addr, &conn);
            assert_eq!(connect_res, EndpointResult::Ok);

            println!("[c] accepting uni");
            let mut recv_stream = recv_stream_default();
            let open_res = connection_accept_uni(&conn, &mut recv_stream);
            assert_eq!(open_res, EndpointResult::Ok);

            println!("[c] reading");
            let mut recv_buffer = vec![0u8; 1024];
            let read_res = recv_stream_read(&mut recv_stream, (&mut recv_buffer[..]).into());
            assert!(read_res > 0);
            assert_eq!(
                std::str::from_utf8(&recv_buffer[..read_res as usize]).unwrap(),
                "hello world"
            );
            println!("[c] closing connection");
            connection_close(conn);
            endpoint_close(ep);
        });

        server_thread.join().unwrap();
        client_thread.join().unwrap();
    }

    #[test]
    fn datagram() {
        let alpn: vec::Vec<u8> = b"/cool/alpn/1".to_vec().into();
        // create config
        let mut config_server = endpoint_config_default();
        endpoint_config_add_alpn(&mut config_server, alpn.as_ref());

        let mut config_client = endpoint_config_default();
        endpoint_config_add_alpn(&mut config_client, alpn.as_ref());

        let (s, r) = std::sync::mpsc::channel();
        let (server_s, server_r) = std::sync::mpsc::channel();

        // setup server
        let alpn_s = alpn.clone();
        let server_thread = std::thread::spawn(move || {
            // create iroh endpoint and bind
            let ep = endpoint_default();
            let bind_res = endpoint_bind(&config_server, None, None, &ep);
            assert_eq!(bind_res, EndpointResult::Ok);

            let mut addr = endpoint_addr_default();
            let res = endpoint_addr(&ep, &mut addr);
            assert_eq!(res, EndpointResult::Ok);

            s.send(addr).unwrap();

            // accept connection
            println!("[s] accepting conn");
            let conn = connection_default();
            let accept_res = endpoint_accept(&ep, alpn_s.as_ref(), &conn);
            assert_eq!(accept_res, EndpointResult::Ok);

            println!("[s] reading");

            let mut recv_buffer = rust_buffer_alloc(1024);
            let read_res = connection_read_datagram(&conn, &mut recv_buffer);
            assert_eq!(read_res, EndpointResult::Ok);
            assert_eq!(std::str::from_utf8(&recv_buffer).unwrap(), "hello world");
            server_s.send(()).unwrap();
        });

        // setup client
        let client_thread = std::thread::spawn(move || {
            // create iroh endpoint and bind
            let ep = endpoint_default();
            let bind_res = endpoint_bind(&config_client, None, None, &ep);
            assert_eq!(bind_res, EndpointResult::Ok);

            // wait for addr from server
            let addr = r.recv().unwrap();

            println!("[c] dialing");
            // connect to server
            let conn = connection_default();
            let connect_res = endpoint_connect(&ep, alpn.as_ref(), addr, &conn);
            assert_eq!(connect_res, EndpointResult::Ok);

            println!("[c] sending");
            let max_datagram = connection_max_datagram_size(&conn);
            assert!(max_datagram > 0);
            dbg!(max_datagram);
            let send_res = connection_write_datagram(&conn, b"hello world"[..].into());
            assert_eq!(send_res, EndpointResult::Ok);

            // wait for the server to have received
            server_r.recv().unwrap();
        });

        server_thread.join().unwrap();
        client_thread.join().unwrap();
    }

    #[test]
    fn stream_bi() {
        let alpn: vec::Vec<u8> = b"/cool/alpn/1".to_vec().into();
        // create config
        let mut config_server = endpoint_config_default();
        endpoint_config_add_alpn(&mut config_server, alpn.as_ref());

        let mut config_client = endpoint_config_default();
        endpoint_config_add_alpn(&mut config_client, alpn.as_ref());

        let (s, r) = std::sync::mpsc::channel();
        let (client_s, client_r) = std::sync::mpsc::channel();

        // setup server
        let alpn_s = alpn.clone();
        let server_thread = std::thread::spawn(move || {
            // create iroh endpoint and bind
            let ep = endpoint_default();
            let bind_res = endpoint_bind(&config_server, None, None, &ep);
            assert_eq!(bind_res, EndpointResult::Ok);

            let mut addr = endpoint_addr_default();
            let res = endpoint_addr(&ep, &mut addr);
            assert_eq!(res, EndpointResult::Ok);

            s.send(addr).unwrap();

            // accept connection
            println!("[s] accepting conn");
            let conn = connection_default();
            let res = endpoint_accept(&ep, alpn_s.as_ref(), &conn);
            assert_eq!(res, EndpointResult::Ok);

            let mut send_stream = send_stream_default();
            let mut recv_stream = recv_stream_default();
            let accept_res = connection_accept_bi(&conn, &mut send_stream, &mut recv_stream);
            assert_eq!(accept_res, EndpointResult::Ok);

            println!("[s] reading");

            let mut recv_buffer = vec![0u8; 1024];
            let read_res = recv_stream_read(&mut recv_stream, (&mut recv_buffer[..]).into());
            assert!(read_res > 0);
            assert_eq!(
                std::str::from_utf8(&recv_buffer[..read_res as usize]).unwrap(),
                "hello world"
            );

            println!("[s] sending");
            let send_res = send_stream_write(&mut send_stream, b"hello client"[..].into());
            assert_eq!(send_res, EndpointResult::Ok);

            let res = send_stream_finish(send_stream);
            assert_eq!(res, EndpointResult::Ok);
            client_r.recv().unwrap();
        });

        // setup client
        let client_thread = std::thread::spawn(move || {
            // create iroh endpoint and bind
            let ep = endpoint_default();
            let bind_res = endpoint_bind(&config_client, None, None, &ep);
            assert_eq!(bind_res, EndpointResult::Ok);

            // wait for addr from server
            let addr = r.recv().unwrap();

            println!("[c] dialing");
            // connect to server
            let conn = connection_default();
            let connect_res = endpoint_connect(&ep, alpn.as_ref(), addr, &conn);
            assert_eq!(connect_res, EndpointResult::Ok);

            let mut send_stream = send_stream_default();
            let mut recv_stream = recv_stream_default();
            let open_res = connection_open_bi(&conn, &mut send_stream, &mut recv_stream);
            assert_eq!(open_res, EndpointResult::Ok);

            println!("[c] sending");
            let send_res = send_stream_write(&mut send_stream, b"hello world"[..].into());
            assert_eq!(send_res, EndpointResult::Ok);

            println!("[c] reading");

            let mut recv_buffer = vec![0u8; 1024];
            let read_res = recv_stream_read(&mut recv_stream, (&mut recv_buffer[..]).into());
            assert!(read_res > 0);
            assert_eq!(
                std::str::from_utf8(&recv_buffer[..read_res as usize]).unwrap(),
                "hello client"
            );

            let finish_res = send_stream_finish(send_stream);
            assert_eq!(finish_res, EndpointResult::Ok);
            client_s.send(()).unwrap();
        });

        server_thread.join().unwrap();
        client_thread.join().unwrap();
    }

    #[test]
    fn test_two_connections() {
        let alpn1: vec::Vec<u8> = b"/cool/alpn/1".to_vec().into();
        let alpn2: vec::Vec<u8> = b"/cool/alpn/2".to_vec().into();

        // create config
        let mut config_server = endpoint_config_default();
        endpoint_config_add_alpn(&mut config_server, alpn1.as_ref());
        endpoint_config_add_alpn(&mut config_server, alpn2.as_ref());

        let mut config_client = endpoint_config_default();
        endpoint_config_add_alpn(&mut config_client, alpn1.as_ref());
        endpoint_config_add_alpn(&mut config_client, alpn2.as_ref());

        let (s, r) = std::sync::mpsc::channel();
        let (client1_s, client1_r) = std::sync::mpsc::channel();
        let (client2_s, client2_r) = std::sync::mpsc::channel();

        // setup server
        let alpn1_s = alpn1.clone();
        let alpn2_s = alpn2.clone();
        let server_thread = std::thread::spawn(move || {
            // create iroh endpoint and bind
            let ep = endpoint_default();
            let bind_res = endpoint_bind(&config_server, None, None, &ep);
            assert_eq!(bind_res, EndpointResult::Ok);

            let mut addr = endpoint_addr_default();
            let res = endpoint_addr(&ep, &mut addr);
            assert_eq!(res, EndpointResult::Ok);

            s.send(addr).unwrap();

            let mut handles = Vec::new();
            let ep = Arc::new(ep);
            let clients = Arc::new(Mutex::new(vec![client1_r, client2_r]));
            for i in 0..2 {
                let ep = ep.clone();
                let alpn1_s = alpn1_s.clone();
                let alpn2_s = alpn2_s.clone();

                let clients = clients.clone();
                handles.push(std::thread::spawn(move || {
                    // accept connection
                    println!("[s][{i}] accepting conn");
                    let conn = connection_default();
                    let mut alpn = vec::Vec::EMPTY;
                    let res = endpoint_accept_any(&ep, &mut alpn, &conn);
                    assert_eq!(res, EndpointResult::Ok);

                    let (j, client_r) = if alpn.as_ref() == alpn1_s.as_ref() {
                        (0, clients.lock().unwrap().remove(0))
                    } else if alpn.as_ref() == alpn2_s.as_ref() {
                        (1, clients.lock().unwrap().pop().unwrap())
                    } else {
                        panic!("unexpectd alpn: {alpn:?}");
                    };

                    let mut send_stream = send_stream_default();
                    let mut recv_stream = recv_stream_default();
                    let accept_res =
                        connection_accept_bi(&conn, &mut send_stream, &mut recv_stream);
                    assert_eq!(accept_res, EndpointResult::Ok);

                    println!("[s][{j}] reading");

                    let mut recv_buffer = vec![0u8; 1024];
                    let read_res =
                        recv_stream_read(&mut recv_stream, (&mut recv_buffer[..]).into());
                    assert!(read_res > 0);
                    assert_eq!(
                        std::str::from_utf8(&recv_buffer[..read_res as usize]).unwrap(),
                        &format!("hello world {j}"),
                    );

                    println!("[s][{j}] sending");
                    let send_res = send_stream_write(
                        &mut send_stream,
                        format!("hello client {j}").as_bytes().into(),
                    );
                    assert_eq!(send_res, EndpointResult::Ok);

                    let res = send_stream_finish(send_stream);
                    assert_eq!(res, EndpointResult::Ok);
                    client_r.recv().unwrap();
                }));
            }

            for handle in handles {
                handle.join().unwrap();
            }
        });

        // setup client
        let client_thread = std::thread::spawn(move || {
            // create iroh endpoint and bind
            let ep = endpoint_default();
            let bind_res = endpoint_bind(&config_client, None, None, &ep);
            assert_eq!(bind_res, EndpointResult::Ok);

            // wait for addr from server
            let addr = r.recv().unwrap();

            let mut handles = Vec::new();
            let ep = Arc::new(ep);
            let clients = [client1_s, client2_s];

            for (i, client_s) in clients.into_iter().enumerate() {
                let ep = ep.clone();
                let alpn1 = alpn1.clone();
                let alpn2 = alpn2.clone();
                let addr = addr.clone();

                handles.push(std::thread::spawn(move || {
                    // wait for a moment to make sure the server is ready
                    std::thread::sleep(std::time::Duration::from_millis(100));

                    println!("[c][{i}] dialing");
                    // connect to server
                    let conn = connection_default();
                    let alpn = if i == 0 { alpn1 } else { alpn2 };
                    let connect_res = endpoint_connect(&ep, alpn.as_ref(), addr, &conn);
                    assert_eq!(connect_res, EndpointResult::Ok);

                    let mut send_stream = send_stream_default();
                    let mut recv_stream = recv_stream_default();
                    let open_res = connection_open_bi(&conn, &mut send_stream, &mut recv_stream);
                    assert_eq!(open_res, EndpointResult::Ok);

                    println!("[c][{i}] sending");
                    let send_res = send_stream_write(
                        &mut send_stream,
                        format!("hello world {i}").as_bytes().into(),
                    );
                    assert_eq!(send_res, EndpointResult::Ok);

                    println!("[c][{i}] reading");

                    let mut recv_buffer = vec![0u8; 1024];
                    let read_res =
                        recv_stream_read(&mut recv_stream, (&mut recv_buffer[..]).into());
                    assert!(read_res > 0);
                    assert_eq!(
                        std::str::from_utf8(&recv_buffer[..read_res as usize]).unwrap(),
                        &format!("hello client {i}")
                    );

                    let finish_res = send_stream_finish(send_stream);
                    assert_eq!(finish_res, EndpointResult::Ok);
                    client_s.send(()).unwrap();
                }));
            }

            for handle in handles {
                handle.join().unwrap();
            }
        });

        server_thread.join().unwrap();
        client_thread.join().unwrap();
    }

    #[test]
    fn remote_id_matches_dialing_client() {
        let alpn: vec::Vec<u8> = b"/cool/alpn/1".to_vec().into();
        // create config
        let mut config_server = endpoint_config_default();
        endpoint_config_add_alpn(&mut config_server, alpn.as_ref());

        let mut config_client = endpoint_config_default();
        endpoint_config_add_alpn(&mut config_client, alpn.as_ref());

        // The identity the client presents during the handshake.
        let client_id = crate::key::secret_key_public(&config_client.secret_key);

        let (s, r) = std::sync::mpsc::channel();

        // setup server
        let alpn_s = alpn.clone();
        let server_thread = std::thread::spawn(move || {
            // create iroh endpoint and bind
            let ep = endpoint_default();
            let bind_res = endpoint_bind(&config_server, None, None, &ep);
            assert_eq!(bind_res, EndpointResult::Ok);

            let mut addr = endpoint_addr_default();
            let res = endpoint_addr(&ep, &mut addr);
            assert_eq!(res, EndpointResult::Ok);

            s.send(addr).unwrap();

            // accept connection
            println!("[s] accepting conn");
            let conn = connection_default();
            let accept_res = endpoint_accept(&ep, alpn_s.as_ref(), &conn);
            assert_eq!(accept_res, EndpointResult::Ok);

            // The accepted connection reports the dialing client's key.
            assert_eq!(connection_remote_id(&conn), client_id);

            println!("[s] closing connection");
            connection_close(conn);
            endpoint_close(ep);
        });

        // setup client
        let client_thread = std::thread::spawn(move || {
            // create iroh endpoint and bind
            let ep = endpoint_default();
            let bind_res = endpoint_bind(&config_client, None, None, &ep);
            assert_eq!(bind_res, EndpointResult::Ok);

            // wait for addr from server
            let addr = r.recv().unwrap();
            let server_id = addr.id.clone();

            println!("[c] dialing");
            // connect to server
            let conn = connection_default();
            let connect_res = endpoint_connect(&ep, alpn.as_ref(), addr, &conn);
            assert_eq!(connect_res, EndpointResult::Ok);

            // The dialed connection reports the server's key.
            assert_eq!(connection_remote_id(&conn), server_id);

            let closed_res = connection_closed(conn);
            assert_eq!(closed_res, EndpointResult::Ok);
            endpoint_close(ep);
        });

        // Join whichever side finishes first: a panic on either side then fails the test
        // immediately, instead of leaving the other side blocked in accept or closed.
        let mut threads = vec![server_thread, client_thread];
        while !threads.is_empty() {
            match threads.iter().position(|t| t.is_finished()) {
                Some(i) => threads.swap_remove(i).join().unwrap(),
                None => std::thread::sleep(Duration::from_millis(10)),
            }
        }
    }

    // NOTE: test_conn_type_cb was removed in iroh 0.96 as the Endpoint::conn_type method
    // was removed.
}
