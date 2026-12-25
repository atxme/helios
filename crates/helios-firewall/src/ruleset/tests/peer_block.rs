//! The drop of a peer whose PSK is past its ceiling.

use super::super::*;
use super::support::{every_state, policy, render};
use aether::PolicyMode;
use std::net::IpAddr;

const BLOCKED: [&str; 2] = ["100.64.1.2", "fd00:4845:4c49::2"];

fn busy_policy(mode: PolicyMode) -> FirewallPolicy {
    let mut policy = policy();
    policy.mode = mode;
    policy.allow_client_internet = true;
    policy.allow_tunnel_icmp = true;
    policy.allow_ssh_over_tunnel = true;
    policy.iperf_port = Some(5201);
    policy.admin_port = Some(8443);
    policy.admin_iface = Some("helios0".into());
    policy
}

fn blocking(mut policy: FirewallPolicy) -> FirewallPolicy {
    policy.blocked_peers = BLOCKED
        .iter()
        .map(|address| address.parse::<IpAddr>().expect("test address"))
        .collect();
    policy
}

fn is_block(rule: &Rule) -> bool {
    rule.verdict == Verdict::Drop
        && rule
            .note
            .as_deref()
            .is_some_and(|note| note.contains("ceiling"))
}

#[test]
fn a_blocked_peer_is_dropped_both_ways_before_any_opening() {
    for mode in [PolicyMode::FailClosed, PolicyMode::FailOpen] {
        for state in every_state() {
            let rs = render(&blocking(busy_policy(mode)), state);
            for (kind, directions) in [
                (ChainKind::Input, vec![("iifname", "saddr")]),
                (
                    ChainKind::Forward,
                    vec![("iifname", "saddr"), ("oifname", "daddr")],
                ),
                (ChainKind::Output, vec![("oifname", "daddr")]),
            ] {
                let rules: Vec<&Rule> = rs.chain(kind).collect();
                let first_accept = rules
                    .iter()
                    .position(|rule| rule.verdict == Verdict::Accept)
                    .expect("every chain accepts something");
                let early: Vec<String> = rules[..first_accept]
                    .iter()
                    .filter(|rule| is_block(rule))
                    .map(|rule| rule.to_string())
                    .collect();
                for address in BLOCKED {
                    for (interface, side) in &directions {
                        assert!(
                            early.iter().any(|rule| rule.contains(interface)
                                && rule.contains("helios0")
                                && rule.contains(side)
                                && rule.contains(address)),
                            "{state:?} {kind:?} {side} {address}: {early:?}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn blocking_adds_drops_and_nothing_else() {
    for mode in [PolicyMode::FailClosed, PolicyMode::FailOpen] {
        for state in every_state() {
            let open = render(&busy_policy(mode), state);
            let blocked = render(&blocking(busy_policy(mode)), state);
            let added = blocked.rules.iter().filter(|rule| is_block(rule)).count();
            assert_eq!(added, 4 * BLOCKED.len(), "{state:?}");
            let rest: Vec<String> = blocked
                .rules
                .iter()
                .filter(|rule| !is_block(rule))
                .map(|rule| format!("{:?} {rule}", rule.chain))
                .collect();
            let before: Vec<String> = open
                .rules
                .iter()
                .map(|rule| format!("{:?} {rule}", rule.chain))
                .collect();
            assert_eq!(rest, before, "{state:?}: the block changes no other rule");
            assert_eq!(blocked.default_verdict, open.default_verdict);
            assert_eq!(blocked.mss_clamp, open.mss_clamp);
            assert_eq!(blocked.masquerade_out, open.masquerade_out);
        }
    }
}
