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
    "enrolment_port",
    "enrolment_door",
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
    "admission_id",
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

/// Longest free name an error repeats. A 32-byte key or PSK takes 44 base64
/// characters or 64 hexadecimal ones, and never fits.
const MAX_QUOTED_NAME: usize = 32;

/// `IFNAMSIZ` minus its terminating zero.
const MAX_QUOTED_IFACE: usize = 15;

fn plain(value: &str, max: usize) -> bool {
    (1..=max).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

/// `name` if an error may repeat it: short, made of `[A-Za-z0-9._-]`, and not
/// a full-length run of hexadecimal digits, which reads as key material.
pub fn quotable_name(name: &str) -> Option<&str> {
    let hexadecimal =
        name.len() >= MAX_QUOTED_NAME && name.bytes().all(|byte| byte.is_ascii_hexdigit());
    (plain(name, MAX_QUOTED_NAME) && !hexadecimal).then_some(name)
}

/// What an error says of a refused value: its length, never its content.
pub fn value_length(value: &str) -> String {
    format!("a value of {} characters", value.chars().count())
}

/// Designates `list[index]`, with the entry's name when it is quotable.
pub fn entry_label(list: &str, index: usize, name: &str) -> String {
    match quotable_name(name) {
        Some(name) => format!("{list}[{index}] ({name})"),
        None => format!("{list}[{index}]"),
    }
}

/// An interface name as an error shows it: repeated only if it has the shape
/// of one.
pub(crate) fn shown_iface(value: &str) -> String {
    if plain(value, MAX_QUOTED_IFACE) {
        value.to_string()
    } else {
        value_length(value)
    }
}

/// An `address/length` as an error shows it: repeated only if it is one.
pub(crate) fn shown_cidr(value: &str) -> String {
    let is_cidr = value.split_once('/').is_some_and(|(address, length)| {
        address
            .parse::<std::net::IpAddr>()
            .ok()
            .zip(length.parse::<u8>().ok())
            .is_some_and(|(address, length)| length <= if address.is_ipv4() { 32 } else { 128 })
    });
    if is_cidr {
        value.to_string()
    } else {
        value_length(value)
    }
}
