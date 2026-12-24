use thiserror::Error;

/// Unified error type for the whole Helios project.
#[derive(Debug, Error)]
pub enum HeliosError {
    #[error("configuration error: {0}")]
    Config(String),

    #[error("firewall error: {0}")]
    Firewall(String),

    #[error("update error: {0}")]
    Update(String),

    #[error("invalid state transition: {0}")]
    State(String),

    #[error(transparent)]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, HeliosError>;

/// The keys of `network.toml` an error may name. A test fails when a field of
/// the configuration is missing here.
pub(crate) const CONFIGURATION_KEYS: &[&str] = &[
    // `NetworkConfig`, aliases included.
    "wan_iface",
    "wan_ifaces",
    "lan_ifaces",
    "allow_ssh_from",
    "admin_ifaces",
    "admin_iface_extra",
    "allow_dhcp_on_wan",
    "allow_client_internet",
    "client_dns",
    "allow_tunnel_icmp",
    "allow_gateway_egress",
    "allow_ssh_over_tunnel",
    "iperf_port",
    "admin_iface",
    "split_tunnel_cidrs",
    "nordvpn_meshnet",
    "local_services",
    "wg_iface",
    "wg_private_key",
    "wg_address",
    "wg_address_v6",
    "wg_listen_port",
    "key_negotiation_port",
    "peers",
    "static_peer_addrs",
    "escrow_public_key",
    // `WgPeer`.
    "name",
    "public_key",
    "address",
    "address_v6",
    "admin",
    "preshared_key",
    "key_negotiation_certificate_sha256",
    "key_negotiation_pq_certificate_sha256",
    "minimum_key_negotiation_mode",
    "persistent_keepalive_secs",
    // `NordvpnMeshnetConfig`.
    "iface",
    "fwmark",
    "peer_cidrs",
    "traffic_routing_peer_cidrs",
    "local_network_peer_cidrs",
    "inbound_tcp_ports",
    "inbound_udp_ports",
    "allow_icmp",
    // `LocalService`, and the key its refusal of a widened rule names.
    "host",
    "peer",
    "port",
    "protocol",
];

/// Describes why `raw` was refused without quoting any secret of it.
///
/// The `Display` of a `toml` error prints the offending line, and its message
/// may carry the offending value. A file holding secrets would put them in the
/// journal and on the terminal. What is kept: the position, the key assigned on
/// that line if it is one of [`CONFIGURATION_KEYS`], and the message in two cases where it cannot name a secret: a
/// missing or duplicated field of the program, and a refused tunnel IPv6
/// address whose value is only hexadecimal digits and `:./%`, with a `:` or a
/// `.`, which no key or PSK encoding has.
pub fn toml_error_without_content(raw: &str, error: &toml::de::Error) -> String {
    let start = error.span().map(|span| span.start);
    let before = start.and_then(|start| raw.get(..start));
    let line_start = before.map(|text| text.rfind('\n').map_or(0, |at| at.saturating_add(1)));
    let assignment = line_start
        .and_then(|at| raw.get(at..))
        .and_then(|rest| rest.lines().next())
        .and_then(|text| text.split_once('='));
    // Only a known key is named: what stands left of a `=` may be a secret
    // wrapped onto its own line, or the content of a multi-line string.
    let key = assignment
        .map(|(key, _)| key.trim())
        .filter(|key| CONFIGURATION_KEYS.contains(key));
    let address_refusal = matches!(key, Some("address_v6" | "wg_address_v6"))
        && assignment
            .and_then(|(_, value)| value.trim().strip_prefix('"'))
            .and_then(|value| value.split('"').next())
            .is_some_and(|value| {
                value.contains([':', '.'])
                    && value
                        .chars()
                        .all(|c| c.is_ascii_hexdigit() || ":./%".contains(c))
            });
    let message = error.message();
    let kept = if address_refusal
        || message.starts_with("missing field `")
        || message.starts_with("duplicate field `")
    {
        format!(": {message}")
    } else {
        String::new()
    };
    let (Some(before), Some(line_start)) = (before, line_start) else {
        return format!("TOML parse error{kept}");
    };
    let line = before.matches('\n').count().saturating_add(1);
    let column = before
        .get(line_start..)
        .map_or(0, |text| text.chars().count())
        .saturating_add(1);
    let key = key.map(|key| format!(" (key `{key}`)")).unwrap_or_default();
    format!("TOML parse error at line {line}, column {column}{key}{kept}")
}
