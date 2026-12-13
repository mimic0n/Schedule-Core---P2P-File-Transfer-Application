//! Iroh QUIC endpoint lifecycle, transport tuning, mDNS LAN discovery, and path
//! inspection (SPEC §6.1–§6.4).

use std::net::IpAddr;
use std::time::Duration;

use iroh::address_lookup::UserData;
use iroh::endpoint::{
    Connection, ConnectionError, IdleTimeout, QuicTransportConfig, VarInt, presets,
};
use iroh::{Endpoint, EndpointAddr, EndpointId, RelayMode, RelayUrl, SecretKey, TransportAddr};
use iroh_mdns_address_lookup::MdnsAddressLookup;
use shared::ids::PeerId;
use shared::limits::{ALPN, QUIC_IDLE_TIMEOUT_SECS, QUIC_KEEP_ALIVE_SECS};
use shared::ui_types::PeerStatus;
use shared::wire::CloseCode;

use crate::error::NetError;
use crate::identity::LocalIdentity;

/// Per-stream QUIC receive window (2 MiB) — high LAN throughput without excessive bufferbloat.
pub const STREAM_RECEIVE_WINDOW_BYTES: u32 = 2 * 1024 * 1024;

/// Per-connection QUIC receive window (8 MiB).
pub const CONNECTION_RECEIVE_WINDOW_BYTES: u32 = 8 * 1024 * 1024;

/// Per-connection QUIC send window (4 MiB) — bounds queued bulk File data so Control frames
/// maintain low latency (SPEC §1.3, §6.4).
pub const CONNECTION_SEND_WINDOW_BYTES: u64 = 4 * 1024 * 1024;

/// Configuration for binding a [`P2pEndpoint`].
#[derive(Debug, Clone)]
pub struct EndpointConfig {
    /// Enable LAN mDNS discovery via `iroh-mdns-address-lookup`.
    pub mdns_enabled: bool,
    /// Relay server configuration (`Default`, `Disabled` for local tests, or `Custom`).
    pub relay_mode: RelayMode,
    /// Use `presets::N0` (DNS/Pkarr global address lookup + default relays) vs `presets::Minimal`
    /// (offline/loopback-only with no external network requests).
    pub use_n0_preset: bool,
}

impl EndpointConfig {
    /// Production configuration: N0 preset (global DNS/Pkarr + relays) with configurable mDNS
    /// and optional custom relay URL.
    pub fn production(
        mdns_enabled: bool,
        custom_relay_url: Option<&str>,
    ) -> Result<Self, NetError> {
        let relay_mode = match custom_relay_url {
            Some(raw) if !raw.trim().is_empty() => {
                let url: RelayUrl = raw.trim().parse().map_err(|e| {
                    NetError::EndpointBind(format!("invalid custom relay URL: {e}"))
                })?;
                RelayMode::custom([url])
            }
            _ => RelayMode::Default,
        };
        Ok(Self {
            mdns_enabled,
            relay_mode,
            use_n0_preset: true,
        })
    }

    /// Isolated local loopback configuration for deterministic integration tests
    /// (no Internet, no external relays, no LAN mDNS broadcasts).
    #[must_use]
    pub fn local_test() -> Self {
        Self {
            mdns_enabled: false,
            relay_mode: RelayMode::Disabled,
            use_n0_preset: false,
        }
    }
}

/// Wrapper around `iroh::Endpoint` with optional mDNS discovery handle.
#[derive(Clone)]
pub struct P2pEndpoint {
    endpoint: Endpoint,
    mdns: Option<MdnsAddressLookup>,
    has_discovery: bool,
}

impl std::fmt::Debug for P2pEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("P2pEndpoint")
            .field(
                "peer_id_short",
                &shared::ids::short_peer_id(&self.peer_id()),
            )
            .field("mdns_enabled", &self.mdns.is_some())
            .finish()
    }
}

impl P2pEndpoint {
    /// Binds an `iroh::Endpoint` using the persisted Ed25519 [`LocalIdentity`].
    pub async fn bind(identity: &LocalIdentity, config: EndpointConfig) -> Result<Self, NetError> {
        let seed = identity.secret_seed_bytes();
        let secret_key = SecretKey::from_bytes(&seed);

        let transport_config = build_transport_config()?;

        let builder = if config.use_n0_preset {
            Endpoint::builder(presets::N0)
        } else {
            Endpoint::builder(presets::Minimal)
        };

        let endpoint = builder
            .secret_key(secret_key)
            .alpns(vec![ALPN.to_vec()])
            .relay_mode(config.relay_mode)
            .transport_config(transport_config)
            .bind()
            .await
            .map_err(|e| NetError::EndpointBind(e.to_string()))?;

        let mdns = if config.mdns_enabled {
            let lookup = MdnsAddressLookup::builder()
                .build(endpoint.id())
                .map_err(|e| NetError::Mdns(e.to_string()))?;
            endpoint
                .address_lookup()
                .map_err(|e| NetError::Mdns(e.to_string()))?
                .add(lookup.clone());
            Some(lookup)
        } else {
            None
        };

        Ok(Self {
            endpoint,
            mdns,
            has_discovery: config.use_n0_preset || config.mdns_enabled,
        })
    }

    /// Returns `true` if global (DNS/Pkarr) or LAN (mDNS) address discovery is enabled,
    /// meaning peers can be dialed by `EndpointId` alone without a cached socket address.
    #[must_use]
    pub fn has_discovery(&self) -> bool {
        self.has_discovery
    }

    /// Updates the optional `UserData` advertised via mDNS/address lookup (e.g. `rp2p:<name>`).
    /// Truncates safely on a UTF-8 char boundary if needed so `UserData::try_from` never fails.
    pub fn set_user_data(&self, raw: Option<&str>) {
        let user_data = raw.and_then(|s| {
            let mut end = s.len().min(64);
            while end > 0 && !s.is_char_boundary(end) {
                end -= 1;
            }
            UserData::try_from(s[..end].to_owned()).ok()
        });
        self.endpoint.set_user_data_for_address_lookup(user_data);
    }

    /// Returns a reference to the underlying `iroh::Endpoint`.
    #[must_use]
    pub fn inner(&self) -> &Endpoint {
        &self.endpoint
    }

    /// Returns the optional `MdnsAddressLookup` handle if mDNS is enabled.
    #[must_use]
    pub fn mdns(&self) -> Option<&MdnsAddressLookup> {
        self.mdns.as_ref()
    }

    /// Returns the local 32-byte [`PeerId`].
    #[must_use]
    pub fn peer_id(&self) -> PeerId {
        endpoint_id_to_peer_id(self.endpoint.id())
    }

    /// Returns the current [`EndpointAddr`] (EndpointId + bound direct IPs + home relay if any).
    #[must_use]
    pub fn addr(&self) -> EndpointAddr {
        self.endpoint.addr()
    }

    /// Connects to a remote peer using the single shared ALPN (`/rustp2p/1`).
    pub async fn connect(&self, addr: impl Into<EndpointAddr>) -> Result<Connection, NetError> {
        self.endpoint
            .connect(addr, ALPN)
            .await
            .map_err(|e| NetError::Connect(e.to_string()))
    }

    /// Gracefully closes the underlying QUIC endpoint.
    pub async fn close(&self) {
        self.endpoint.close().await;
    }
}

/// Builds the tuned QUIC transport configuration (SPEC §6.3, §6.4).
pub fn build_transport_config() -> Result<QuicTransportConfig, NetError> {
    let idle_timeout = IdleTimeout::try_from(Duration::from_secs(QUIC_IDLE_TIMEOUT_SECS))
        .map_err(|e| NetError::EndpointBind(format!("invalid idle timeout: {e}")))?;

    let cfg = QuicTransportConfig::builder()
        .keep_alive_interval(Duration::from_secs(QUIC_KEEP_ALIVE_SECS))
        .max_idle_timeout(Some(idle_timeout))
        .stream_receive_window(VarInt::from_u32(STREAM_RECEIVE_WINDOW_BYTES))
        .receive_window(VarInt::from_u32(CONNECTION_RECEIVE_WINDOW_BYTES))
        .send_window(CONNECTION_SEND_WINDOW_BYTES)
        .build();
    Ok(cfg)
}

/// Converts a 32-byte [`PeerId`] into an `iroh::EndpointId`.
pub fn peer_id_to_endpoint_id(peer_id: &PeerId) -> Result<EndpointId, NetError> {
    EndpointId::from_bytes(peer_id).map_err(|e| NetError::Connect(format!("invalid peer id: {e}")))
}

/// Converts an `iroh::EndpointId` into our 32-byte [`PeerId`].
#[must_use]
pub fn endpoint_id_to_peer_id(id: EndpointId) -> PeerId {
    *id.as_bytes()
}

/// Closes a QUIC connection with a typed application [`CloseCode`].
pub fn close_connection(conn: &Connection, code: CloseCode) {
    conn.close(VarInt::from_u32(code as u32), code.reason_bytes());
}

/// Extracts a known [`CloseCode`] from a QUIC [`ConnectionError`] if it was an
/// application-level close.
#[must_use]
pub fn extract_close_code(err: &ConnectionError) -> Option<CloseCode> {
    match err {
        ConnectionError::ApplicationClosed(app) => CloseCode::from_u64(app.error_code.into_inner()),
        _ => None,
    }
}

/// Determines the current UI-facing [`PeerStatus`] (`Lan` / `Direct` / `Relay`) from
/// an active iroh [`Connection`]'s selected path (SPEC §6.2, §12.1).
#[must_use]
pub fn connection_peer_status(conn: &Connection) -> PeerStatus {
    let paths = conn.paths();
    let selected = paths
        .iter()
        .find(|p| p.is_selected())
        .or_else(|| paths.iter().next());

    match selected {
        Some(path) if path.is_relay() => PeerStatus::Relay,
        Some(path) => match path.remote_addr() {
            TransportAddr::Ip(sock) if is_lan_ip(sock.ip()) => PeerStatus::Lan,
            TransportAddr::Ip(_) => PeerStatus::Direct,
            TransportAddr::Relay(_) => PeerStatus::Relay,
            _ => PeerStatus::Direct,
        },
        None => PeerStatus::Direct,
    }
}

/// Returns `true` if `ip` is a loopback, link-local, RFC1918 private IPv4, or ULA IPv6 address.
#[must_use]
pub fn is_lan_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unicast_link_local()
                || v6.is_unique_local()
                || v6
                    .to_ipv4_mapped()
                    .is_some_and(|v4| v4.is_loopback() || v4.is_private() || v4.is_link_local())
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;

    #[test]
    fn transport_config_builds_cleanly() {
        let _cfg = build_transport_config().expect("transport config");
    }

    #[test]
    fn lan_ip_classification() {
        assert!(is_lan_ip(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert!(is_lan_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))));
        assert!(is_lan_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))));
        assert!(!is_lan_ip(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
        assert!(is_lan_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)));
    }
}
