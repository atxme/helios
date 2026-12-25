//! The drop of the peers the gateway cuts.
//!
//! Rendered ahead of every opening, `established,related` included: a flow
//! already open must stop too. Drops only, scoped by interface and by the
//! peer's tunnel address, which `AllowedIPs` ties to its key on `wg_iface`.
//! The WireGuard and negotiation ports of the WAN are not on that interface.

use aether::FirewallPolicy;
use ipnetwork::IpNetwork;

use super::ChainKind::{Forward, Input, Output};
use super::{Counter, Match, Rule, Verdict};

pub(super) fn blocked_peers(rules: &mut Vec<Rule>, policy: &FirewallPolicy) {
    if policy.wg_iface.is_empty() {
        return;
    }
    let tunnel = &policy.wg_iface;
    for address in &policy.blocked_peers {
        let peer = IpNetwork::from(*address);
        let from = || vec![Match::InIface(tunnel.clone()), Match::SourceNet(peer)];
        let to = || vec![Match::OutIface(tunnel.clone()), Match::DestNet(peer)];
        for (chain, matches) in [
            (Input, from()),
            (Forward, from()),
            (Forward, to()),
            (Output, to()),
        ] {
            rules.push(
                Rule::new(chain, matches, Verdict::Drop)
                    .with_counter(Counter::Anonymous)
                    .with_note("peer cut: its PSK is past its ceiling"),
            );
        }
    }
}
