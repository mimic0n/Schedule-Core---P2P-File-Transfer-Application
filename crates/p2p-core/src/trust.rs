//! Pairing ticket encoding/decoding, QR SVG generation, and Safety Number helpers
//! (SPEC §9.2, §9.3).

use std::fmt;
use std::net::SocketAddr;

use data_encoding::BASE32_NOPAD;
use iroh::{EndpointAddr, EndpointId, RelayUrl, TransportAddr};
use qrcode::QrCode;
use qrcode::render::svg;
use serde::{Deserialize, Serialize};
use shared::ids::{PeerId, TicketId, short_peer_id, to_hex};
use shared::limits::MAX_TICKET_BYTES;
use shared::safety::compute_safety_number;
use shared::ui_types::SafetyNumberInfo;

use crate::error::TrustError;

/// ASCII prefix identifying a v1 RustP2P pairing ticket string.
pub const TICKET_PREFIX: &str = "rp2p1";

const TICKET_FORMAT_VERSION: u8 = 1;
const MAX_RELAY_URLS_IN_TICKET: usize = 4;
const MAX_RELAY_URL_LEN: usize = 256;
const MAX_DIRECT_ADDRS_IN_TICKET: usize = 16;

/// Decoded one-time pairing ticket containing the remote peer's `EndpointId`,
/// optional relay URLs and direct socket addresses, plus the single-use `ticket_id`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingTicket {
    pub version: u8,
    pub ticket_id: TicketId,
    pub peer_id: PeerId,
    pub relay_urls: Vec<String>,
    pub direct_addrs: Vec<SocketAddr>,
}

impl fmt::Debug for PairingTicket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PairingTicket")
            .field("version", &self.version)
            .field("ticket_id_short", &to_hex(&self.ticket_id[..4]))
            .field("peer_id_short", &short_peer_id(&self.peer_id))
            .field("relay_count", &self.relay_urls.len())
            .field("direct_addr_count", &self.direct_addrs.len())
            .finish()
    }
}

impl PairingTicket {
    /// Builds a [`PairingTicket`] from the local `iroh::EndpointAddr`.
    ///
    /// By default (`include_direct_addrs == false`, per `DECISIONS.md` §2.2),
    /// direct IP socket addresses are stripped to avoid leaking local/public IPs.
    #[must_use]
    pub fn from_endpoint_addr(
        addr: &EndpointAddr,
        ticket_id: TicketId,
        include_direct_addrs: bool,
    ) -> Self {
        let mut relay_urls = Vec::new();
        let mut direct_addrs = Vec::new();

        for transport in &addr.addrs {
            match transport {
                TransportAddr::Relay(url) => {
                    if relay_urls.len() < MAX_RELAY_URLS_IN_TICKET {
                        let s = url.to_string();
                        if s.len() <= MAX_RELAY_URL_LEN {
                            relay_urls.push(s);
                        }
                    }
                }
                TransportAddr::Ip(sock)
                    if include_direct_addrs && direct_addrs.len() < MAX_DIRECT_ADDRS_IN_TICKET =>
                {
                    direct_addrs.push(*sock);
                }
                _ => {}
            }
        }

        Self {
            version: TICKET_FORMAT_VERSION,
            ticket_id,
            peer_id: *addr.id.as_bytes(),
            relay_urls,
            direct_addrs,
        }
    }

    /// Encodes the ticket into a compact, case-insensitive Base32 string prefixed with `rp2p1`.
    pub fn encode(&self) -> Result<String, TrustError> {
        self.validate()?;
        let bytes = postcard::to_allocvec(self)
            .map_err(|e| TrustError::InvalidTicket(format!("encode failed: {e}")))?;
        let encoded = format!(
            "{TICKET_PREFIX}{}",
            BASE32_NOPAD.encode(&bytes).to_lowercase()
        );
        if encoded.len() > MAX_TICKET_BYTES {
            return Err(TrustError::InvalidTicket(format!(
                "encoded ticket exceeds {MAX_TICKET_BYTES} bytes"
            )));
        }
        Ok(encoded)
    }

    /// Decodes and validates an untrusted pairing ticket string.
    pub fn decode(raw: &str) -> Result<Self, TrustError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.len() > MAX_TICKET_BYTES {
            return Err(TrustError::InvalidTicket(format!(
                "ticket length {} out of bounds (1..={MAX_TICKET_BYTES})",
                trimmed.len()
            )));
        }

        let lower = trimmed.to_ascii_lowercase();
        let body = lower
            .strip_prefix(TICKET_PREFIX)
            .ok_or_else(|| TrustError::InvalidTicket("missing rp2p1 ticket prefix".to_owned()))?;
        let upper = body.to_ascii_uppercase();
        let bytes = BASE32_NOPAD
            .decode(upper.as_bytes())
            .map_err(|e| TrustError::InvalidTicket(format!("invalid base32: {e}")))?;
        let ticket: Self = postcard::from_bytes(&bytes)
            .map_err(|e| TrustError::InvalidTicket(format!("invalid ticket payload: {e}")))?;
        ticket.validate()?;
        Ok(ticket)
    }

    /// Validates all fields of the decoded ticket against hard limits and cryptographic key format.
    pub fn validate(&self) -> Result<(), TrustError> {
        if self.version != TICKET_FORMAT_VERSION {
            return Err(TrustError::InvalidTicket(format!(
                "unsupported ticket version {}",
                self.version
            )));
        }
        EndpointId::from_bytes(&self.peer_id)
            .map_err(|e| TrustError::InvalidTicket(format!("invalid EndpointId: {e}")))?;

        if self.relay_urls.len() > MAX_RELAY_URLS_IN_TICKET {
            return Err(TrustError::InvalidTicket("too many relay URLs".to_owned()));
        }
        for url_str in &self.relay_urls {
            if url_str.len() > MAX_RELAY_URL_LEN {
                return Err(TrustError::InvalidTicket("relay URL too long".to_owned()));
            }
            url_str
                .parse::<RelayUrl>()
                .map_err(|e| TrustError::InvalidTicket(format!("invalid relay URL: {e}")))?;
        }
        if self.direct_addrs.len() > MAX_DIRECT_ADDRS_IN_TICKET {
            return Err(TrustError::InvalidTicket(
                "too many direct addresses".to_owned(),
            ));
        }
        Ok(())
    }

    /// Converts this ticket into an `iroh::EndpointAddr` suitable for dialing.
    pub fn to_endpoint_addr(&self) -> Result<EndpointAddr, TrustError> {
        self.validate()?;
        let id = EndpointId::from_bytes(&self.peer_id)
            .map_err(|e| TrustError::InvalidTicket(format!("invalid EndpointId: {e}")))?;
        let mut addr = EndpointAddr::new(id);
        for url_str in &self.relay_urls {
            let url: RelayUrl = url_str
                .parse()
                .map_err(|e| TrustError::InvalidTicket(format!("invalid relay URL: {e}")))?;
            addr = addr.with_relay_url(url);
        }
        for &sock in &self.direct_addrs {
            addr = addr.with_ip_addr(sock);
        }
        Ok(addr)
    }
}

/// Renders an arbitrary UTF-8 string into a self-contained SVG QR code (SPEC §3, §9.2, §9.3).
pub fn render_qr_svg(data: &str) -> Result<String, TrustError> {
    let code = QrCode::new(data.as_bytes()).map_err(|e| TrustError::QrCode(e.to_string()))?;
    let svg_str = code
        .render::<svg::Color<'_>>()
        .min_dimensions(200, 200)
        .dark_color(svg::Color("#000000"))
        .light_color(svg::Color("#ffffff"))
        .build();
    Ok(svg_str)
}

/// Computes the symmetric Safety Number and its backend-rendered QR SVG for a contact pair
/// (SPEC §9.3).
pub fn build_safety_number_info(
    local_peer: &PeerId,
    remote_peer: &PeerId,
) -> Result<SafetyNumberInfo, TrustError> {
    let sn = compute_safety_number(local_peer, remote_peer);
    let qr_payload = sn.qr_payload();
    let qr_svg = render_qr_svg(&qr_payload)?;
    Ok(SafetyNumberInfo {
        formatted: sn.formatted(),
        qr_payload,
        qr_svg,
    })
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use iroh::SecretKey;

    use super::*;

    #[test]
    fn pairing_ticket_round_trip_and_direct_addr_privacy() {
        let sk = SecretKey::from_bytes(&[0x11; 32]);
        let id = sk.public();
        let relay: RelayUrl = "https://relay.example.com".parse().expect("valid relay");
        let sock = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)), 4567);

        let full_addr = EndpointAddr::new(id)
            .with_relay_url(relay.clone())
            .with_ip_addr(sock);

        // Default (include_direct_addrs = false) strips direct IP addresses
        let safe_ticket = PairingTicket::from_endpoint_addr(&full_addr, [0xAA; 16], false);
        assert!(safe_ticket.direct_addrs.is_empty());
        assert_eq!(safe_ticket.relay_urls.len(), 1);

        let encoded = safe_ticket.encode().expect("encode");
        assert!(encoded.starts_with(TICKET_PREFIX));
        let decoded = PairingTicket::decode(&encoded).expect("decode");
        assert_eq!(decoded, safe_ticket);

        // Case-insensitive decoding
        let decoded_upper = PairingTicket::decode(&encoded.to_uppercase()).expect("decode upper");
        assert_eq!(decoded_upper, safe_ticket);

        // With direct addrs enabled
        let lan_ticket = PairingTicket::from_endpoint_addr(&full_addr, [0xBB; 16], true);
        assert_eq!(lan_ticket.direct_addrs, vec![sock]);
        let rebuilt = lan_ticket.to_endpoint_addr().expect("to_endpoint_addr");
        assert_eq!(rebuilt.id, id);
        assert!(rebuilt.addrs.contains(&TransportAddr::Ip(sock)));
        assert!(rebuilt.addrs.contains(&TransportAddr::Relay(relay)));
    }

    #[test]
    fn pairing_ticket_rejects_oversized_and_malformed_input() {
        assert!(PairingTicket::decode("").is_err());
        assert!(PairingTicket::decode("not-a-ticket").is_err());
        assert!(PairingTicket::decode(&"a".repeat(MAX_TICKET_BYTES + 1)).is_err());
        assert!(PairingTicket::decode("rp2p1!!!invalid!!!").is_err());
    }

    #[test]
    fn safety_number_info_is_symmetric_and_renders_svg() {
        let a = [0x10; 32];
        let b = [0x20; 32];
        let info_ab = build_safety_number_info(&a, &b).expect("sn ab");
        let info_ba = build_safety_number_info(&b, &a).expect("sn ba");
        assert_eq!(info_ab.formatted, info_ba.formatted);
        assert_eq!(info_ab.qr_payload, info_ba.qr_payload);
        assert!(info_ab.qr_svg.contains("<svg"));
    }
}
