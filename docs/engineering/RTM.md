# RTM — Matrice de traçabilité des exigences

Statut : non normatif, voir [README §1](README.md#1-statut). Relevé fait sur le
commit `7a271dad` (Helios 6.8.21, Orion 7.8.15).

## 1. Lire ce tableau

- **Conception** renvoie au [SAD](SAD.md) ou au [SDD](SDD.md) ; **Code** au fichier
  principal, pas à tous les fichiers concernés.
- **Tests** : un à cinq tests du dépôt, choisis pour leur objet. « sans objet » :
  l'exigence ne se vérifie pas par un test automatisé.
- **Couverture** : ce qu'on sait du rapport entre les tests et le critère
  d'acceptation.

| Couverture | Sens |
| --- | --- |
| relue | le corps des tests a été lu et couvre le critère |
| partielle | le corps a été lu ; une partie du critère n'est pas couverte (§6) |
| non relue | rapprochement fait sur le nom, ou lecture incomplète |
| aucune | aucun test trouvé (§5) |
| — | pas de méthode `T` |

| Verdict | Sens |
| --- | --- |
| vérifiée | tests relus et passés, aucune autre méthode demandée |
| à jouer sur cible | reste un essai sur matériel, et l'inspection si elle est demandée |
| à inspecter | reste une inspection ou une analyse à consigner |
| à relire | tests passés, mais leur corps reste à comparer au critère |
| partielle | tests passés, critère couvert en partie |
| non vérifiée | aucun test |
| **non conforme** | un [écart](ECARTS.md) ouvert contredit l'exigence |

Un verdict « à relire » peut aussi demander un essai sur cible : voir la colonne
« Vérif. » du SRS.

## 2. Bilan

| Verdict | Exigences |
| --- | --- |
| vérifiée | 4 |
| à jouer sur cible | 10 |
| à inspecter | 10 |
| à relire | 288 |
| partielle | 12 |
| non vérifiée | 18 |
| non conforme | 15 |
| **total** | **357** |

Les tests cités sont passés à la campagne du 24 décembre 2026
([VTR §3](VTR.md#3-campagne-du-24-décembre-2026)). Un nom de test peut mentir
(ECA-14) : c'est pourquoi un test vert ne suffit pas à un verdict « vérifiée ».
Aucune ligne ne s'appuie sur la preuve formelle à ce jour.

## 3. Du système au logiciel

Le [SyRS §4](SyRS.md#4-exigences-système) donne, pour chaque exigence système, les
exigences logicielles qui la portent et celles qui y contribuent. Chaque exigence
logicielle a exactement un parent principal. Les essais de bout en bout sont au
[VTP §5](VTP.md#5-vérification-des-exigences-système).

## 4. Du logiciel aux tests

### TUN — Cycle de vie du tunnel et de la gateway

| Exigence | Conception | Code | Tests | Couverture | Verdict |
| --- | --- | --- | --- | --- | --- |
| SRS-TUN-001 | SEQ-01 | [`heliosd/src/daemon.rs`](../../crates/heliosd/src/daemon.rs) | `a_real_start_engages_the_kill_switch_before_the_tpm_unseal`<br>`startup_firewall_refusal_prevents_wireguard_bring_up` | non relue | à relire |
| SRS-TUN-002 | ETA-01 | [`aether/src/state.rs`](../../crates/aether/src/state.rs) | `nominal_lifecycle`<br>`captive_portal_lifecycle` | non relue | à relire |
| SRS-TUN-003 | ETA-01 MEC-01 | [`aether/src/state.rs`](../../crates/aether/src/state.rs)<br>[`helios-firewall/src/ruleset.rs`](../../crates/helios-firewall/src/ruleset.rs) | `only_up_allows_traffic`<br>`up_allows_lan_forward`<br>`down_blocks_lan_forward` | non relue | à relire |
| SRS-TUN-004 | ETA-01 | [`heliosd/src/orchestrator/observation.rs`](../../crates/heliosd/src/orchestrator/observation.rs) | `handshake_freshness_covers_absent_recent_stale_and_future_timestamps` | non relue | à relire |
| SRS-TUN-005 | SEQ-01 | [`heliosd/src/orchestrator/mod.rs`](../../crates/heliosd/src/orchestrator/mod.rs) | sans objet | — | à inspecter |
| SRS-TUN-006 | SEQ-01 | [`heliosd/src/orchestrator/startup.rs`](../../crates/heliosd/src/orchestrator/startup.rs) | `a_startup_that_fails_before_the_policy_is_known_blocks_all_transit` | partielle | partielle |
| SRS-TUN-007 | SEQ-02 | [`heliosd/src/orchestrator/mod.rs`](../../crates/heliosd/src/orchestrator/mod.rs) | `shutdown_applies_the_down_posture_before_removing_wireguard_even_on_errors` | relue | à jouer sur cible |
| SRS-TUN-008 | SEQ-01 | [`heliosd/src/process_guards.rs`](../../crates/heliosd/src/process_guards.rs) | `the_instance_lock_refuses_a_second_process_and_dies_with_the_first`<br>`the_lock_is_named_after_the_network_namespace` | non relue | à relire |
| SRS-TUN-009 | MEC-02 | [`heliosd/src/main.rs`](../../crates/heliosd/src/main.rs)<br>[`heliosd/src/orchestrator/data_plane.rs`](../../crates/heliosd/src/orchestrator/data_plane.rs) | `a_real_start_with_an_unreadable_config_still_reaches_for_the_kill_switch` | partielle | partielle |
| SRS-TUN-010 | SEQ-10 | [`aether/src/config.rs`](../../crates/aether/src/config.rs) | `a_reloaded_config_keeps_the_secrets_the_file_never_held`<br>`network_watcher_keeps_runtime_secrets_and_refuses_invalid_changes` | non relue | à relire |
| SRS-TUN-011 | SEQ-10 | [`heliosd/src/orchestrator/reload.rs`](../../crates/heliosd/src/orchestrator/reload.rs) | `a_reload_the_firewall_refuses_keeps_the_running_configuration`<br>`a_split_tunnel_list_the_backend_refuses_keeps_the_running_policy` | non relue | à relire |
| SRS-TUN-012 | SEQ-01 | [`heliosd/src/daemon.rs`](../../crates/heliosd/src/daemon.rs) | `a_policy_that_does_not_compile_refuses_the_start`<br>`dev_start_refuses_an_uncompilable_policy_before_opening_services` | non relue | à relire |
| SRS-TUN-013 | SEQ-10 | [`heliosd/src/orchestrator/reload.rs`](../../crates/heliosd/src/orchestrator/reload.rs) | `a_tunnel_prefix_change_is_refused_until_restart`<br>`a_config_reload_cannot_change_the_tunnel_prefix` | non relue | à relire |
| SRS-TUN-014 | SEQ-01 | [`aether/src/mtu.rs`](../../crates/aether/src/mtu.rs)<br>[`heliosd/src/orchestrator/probes.rs`](../../crates/heliosd/src/orchestrator/probes.rs) | `dry_run_mtu_probe_uses_the_default_transport_and_requests_the_matching_clamp`<br>`a_full_segment_fills_the_tunnel_exactly` | non relue | à relire |
| SRS-TUN-015 | MEC-12 | [`heliosd/src/orchestrator/observation.rs`](../../crates/heliosd/src/orchestrator/observation.rs) | `a_speaking_peer_stays_fresh_across_a_forward_step` | non relue | **non conforme** (ECA-32) |
| SRS-TUN-016 | ETA-01 | [`aether/src/state.rs`](../../crates/aether/src/state.rs) | `invalid_transition_is_rejected`<br>`nominal_lifecycle`<br>`captive_portal_lifecycle` | non relue | à relire |
| SRS-TUN-017 | ETA-01 | [`heliosd/src/orchestrator/observation.rs`](../../crates/heliosd/src/orchestrator/observation.rs) | `handshake_expiry_returns_to_connecting` | partielle | partielle |
| SRS-TUN-018 | SEQ-01 | [`heliosd/src/orchestrator/startup.rs`](../../crates/heliosd/src/orchestrator/startup.rs) | `a_failed_startup_removes_the_inherited_interface_behind_the_kill_switch` | non relue | à relire |
| SRS-TUN-019 | SEQ-10 | [`heliosd/src/orchestrator/reload.rs`](../../crates/heliosd/src/orchestrator/reload.rs) | `a_reload_the_firewall_refuses_keeps_the_running_configuration` | non relue | à relire |
| SRS-TUN-020 | SEQ-01 | [`aether/src/mtu.rs`](../../crates/aether/src/mtu.rs)<br>[`heliosd/src/orchestrator/probes.rs`](../../crates/heliosd/src/orchestrator/probes.rs) | `a_full_segment_fills_the_tunnel_exactly`<br>`dry_run_mtu_probe_uses_the_default_transport_and_requests_the_matching_clamp` | non relue | à relire |
| SRS-TUN-021 | MEC-12 | [`heliosd/src/orchestrator/observation.rs`](../../crates/heliosd/src/orchestrator/observation.rs) | `a_suspend_makes_the_handshake_stale`<br>`an_unreadable_boot_clock_is_stale` | non relue | à relire |
| SRS-TUN-022 | SEQ-01 | [`heliosd/src/daemon.rs`](../../crates/heliosd/src/daemon.rs) | `a_policy_that_does_not_compile_refuses_the_start` | non relue | à relire |

### FW — Pare-feu

| Exigence | Conception | Code | Tests | Couverture | Verdict |
| --- | --- | --- | --- | --- | --- |
| SRS-FW-001 | MEC-01 | [`helios-firewall/src/ruleset.rs`](../../crates/helios-firewall/src/ruleset.rs) | `fail_closed_default_is_always_drop`<br>`golden_tunnel_down_fail_closed` | non relue | à relire |
| SRS-FW-002 | MEC-01 | [`helios-firewall/src/netlink/transaction.rs`](../../crates/helios-firewall/src/netlink/transaction.rs) | `a_complete_ruleset_translates_before_any_netlink_side_effect` | non relue | à relire |
| SRS-FW-003 | MEC-01 | [`helios-firewall/src/ruleset.rs`](../../crates/helios-firewall/src/ruleset.rs) | `invalid_conntrack_is_dropped_before_every_opening` | non relue | à relire |
| SRS-FW-004 | CTX-02 | [`helios-firewall/src/ruleset/administration.rs`](../../crates/helios-firewall/src/ruleset/administration.rs) | `admin_api_restricted_to_tunnel_interface` | non relue | à relire |
| SRS-FW-005 | CTX-02 | [`helios-firewall/src/ruleset/administration.rs`](../../crates/helios-firewall/src/ruleset/administration.rs) | `admin_ifaces_open_ssh_in_every_state_scoped_to_their_interface` | non relue | à relire |
| SRS-FW-006 | MEC-01 | [`aether/src/config.rs`](../../crates/aether/src/config.rs) | `admin_ifaces_refuse_the_tunnel_and_the_wan` | non relue | à relire |
| SRS-FW-007 | MEC-01 | [`helios-firewall/src/ruleset/gateway_wan.rs`](../../crates/helios-firewall/src/ruleset/gateway_wan.rs) | `client_internet_egress_is_closed_by_default` | non relue | à relire |
| SRS-FW-008 | MEC-01 | [`helios-firewall/src/ruleset/client_ipv6_egress.rs`](../../crates/helios-firewall/src/ruleset/client_ipv6_egress.rs) | `prerouting_rejects_the_ipv6_routed_to_a_wan_in_every_state` | non relue | à relire |
| SRS-FW-009 | MEC-01 | [`helios-firewall/src/ruleset/client_ipv6_egress.rs`](../../crates/helios-firewall/src/ruleset/client_ipv6_egress.rs) | `no_relay_accepts_ipv6`<br>`tunnel_client_forwarding_to_a_wan_accepts_ipv4_and_rejects_ipv6_in_every_state` | non relue | à relire |
| SRS-FW-010 | MEC-01 | [`helios-firewall/src/ruleset/link_ipv6.rs`](../../crates/helios-firewall/src/ruleset/link_ipv6.rs) | `neighbor_discovery_and_mld_hold_on_every_wan_and_lan_in_every_state` | non relue | à relire |
| SRS-FW-011 | ETA-01 MEC-01 | [`helios-firewall/src/ruleset/kill_switch.rs`](../../crates/helios-firewall/src/ruleset/kill_switch.rs) | `captive_portal_relays_one_opening_per_lan_and_wan` | non relue | à relire |
| SRS-FW-012 | MEC-01 | [`helios-firewall/src/ruleset/kill_switch.rs`](../../crates/helios-firewall/src/ruleset/kill_switch.rs) | `split_tunnel_renders_one_bypass_per_lan_and_cidr`<br>`no_split_tunnel_bypass_matches_a_packet_entering_by_a_wan` | non relue | à relire |
| SRS-FW-013 | MEC-01 | [`helios-firewall/src/ruleset.rs`](../../crates/helios-firewall/src/ruleset.rs) | `every_wan_rule_is_emitted_for_every_uplink` | non relue | à relire |
| SRS-FW-014 | CTX-02 | [`helios-firewall/src/ruleset/transport.rs`](../../crates/helios-firewall/src/ruleset/transport.rs) | `listen_port_is_open_inbound`<br>`public_udp_listeners_can_answer_on_every_uplink` | non relue | à relire |
| SRS-FW-015 | MEC-01 | [`helios-firewall/src/ruleset/local_service.rs`](../../crates/helios-firewall/src/ruleset/local_service.rs) | `a_service_adds_one_outbound_rule_and_nothing_else` | non relue | à relire |
| SRS-FW-016 | CTX-02 | [`helios-firewall/src/ruleset/astra_channel.rs`](../../crates/helios-firewall/src/ruleset/astra_channel.rs) | `astra_channel_is_open_only_on_its_fixed_bridge_tuple` | non relue | à relire |
| SRS-FW-017 | MEC-02 | [`helios-firewall/src/netlink/maintenance.rs`](../../crates/helios-firewall/src/netlink/maintenance.rs)<br>[`heliosd/src/main.rs`](../../crates/heliosd/src/main.rs) | `firewall_maintenance_is_explicit_persistent_and_verified_on_target` | non relue | à relire |
| SRS-FW-018 | MEC-01 | [`helios-firewall/src/ruleset.rs`](../../crates/helios-firewall/src/ruleset.rs) | `invalid_networks_never_enter_the_structured_ir`<br>`the_public_parser_names_the_refused_entry` | non relue | à relire |
| SRS-FW-019 | MEC-01 | [`helios-firewall/src/ruleset/meshnet.rs`](../../crates/helios-firewall/src/ruleset/meshnet.rs) | `meshnet_routing_mirrors_per_peer_routing_and_local_network_permissions`<br>`an_ipv6_routing_peer_is_denied_local_ipv6_networks_before_any_accept` | non relue | à relire |
| SRS-FW-020 | MEC-13 | [`helios-firewall/src/ruleset/link_ipv6.rs`](../../crates/helios-firewall/src/ruleset/link_ipv6.rs) | `a_neighbor_solicitation_match_emits_the_exact_expression_sequence`<br>`neighbor_discovery_and_mld_hold_on_every_wan_and_lan_in_every_state` | non relue | à relire |
| SRS-FW-021 | MEC-01 | [`helios-firewall/src/netlink/transaction.rs`](../../crates/helios-firewall/src/netlink/transaction.rs) | `a_complete_ruleset_translates_before_any_netlink_side_effect` | non relue | à relire |
| SRS-FW-022 | MEC-01 | [`aether/src/config.rs`](../../crates/aether/src/config.rs) | `allow_ssh_from_refuses_an_address_inside_the_tunnel` | non relue | à relire |
| SRS-FW-023 | MEC-01 | [`helios-firewall/src/ruleset/gateway_wan.rs`](../../crates/helios-firewall/src/ruleset/gateway_wan.rs) | `client_internet_egress_follows_tunnel_state_exactly`<br>`the_masquerade_is_ipv4_only_whenever_present` | non relue | à relire |
| SRS-FW-024 | MEC-01 | [`helios-firewall/src/ruleset/link_ipv6.rs`](../../crates/helios-firewall/src/ruleset/link_ipv6.rs) | `router_discovery_exists_on_wans_only` | non relue | à relire |
| SRS-FW-025 | MEC-01 | [`helios-firewall/src/ruleset/link_ipv6.rs`](../../crates/helios-firewall/src/ruleset/link_ipv6.rs) | `redirects_are_never_accepted` | non relue | à relire |
| SRS-FW-026 | ETA-01 MEC-01 | [`helios-firewall/src/ruleset/kill_switch.rs`](../../crates/helios-firewall/src/ruleset/kill_switch.rs) | `no_captive_portal_forward_is_reachable_from_the_tunnel_or_a_wan` | relue | vérifiée |
| SRS-FW-027 | CTX-02 | [`helios-firewall/src/ruleset/transport.rs`](../../crates/helios-firewall/src/ruleset/transport.rs) | `key_negotiation_port_is_open_on_the_tunnel_interface`<br>`public_udp_listeners_can_answer_on_every_uplink` | non relue | à relire |
| SRS-FW-028 | MEC-02 | [`helios-firewall/src/netlink/maintenance.rs`](../../crates/helios-firewall/src/netlink/maintenance.rs)<br>[`heliosd/src/main.rs`](../../crates/heliosd/src/main.rs) | `readiness_marker_reports_real_dry_run_and_maintenance_modes` | non relue | à relire |

### NET — Adressage et DNS des clients

| Exigence | Conception | Code | Tests | Couverture | Verdict |
| --- | --- | --- | --- | --- | --- |
| SRS-NET-001 | MEC-06 | [`helios-provisioning/src/ipam.rs`](../../crates/helios-provisioning/src/ipam.rs) | `admission_assigns_a_32_vip_within_the_cgnat`<br>`vip_within_the_cgnat_range` | non relue | à relire |
| SRS-NET-002 | MEC-06 | [`helios-provisioning/src/admission.rs`](../../crates/helios-provisioning/src/admission.rs) | `provisioning_announces_the_vip_admission_chose_after_a_collision`<br>`a_declared_peer_holds_its_address_while_disconnected` | non relue | à relire |
| SRS-NET-003 | MEC-06 | [`helios-provisioning/src/ipam.rs`](../../crates/helios-provisioning/src/ipam.rs) | `the_gateways_vip_is_never_assigned`<br>`never_a_reserved_host`<br>`admission_avoids_an_address_held_in_the_live_table` | non relue | à relire |
| SRS-NET-004 | MEC-06 | [`helios-provisioning/src/ipam.rs`](../../crates/helios-provisioning/src/ipam.rs) | `ipv4_probing_stops_at_the_bound`<br>`ipv6_probing_stops_at_the_bound` | non relue | à relire |
| SRS-NET-005 | MEC-06 | [`helios-provisioning/src/admission.rs`](../../crates/helios-provisioning/src/admission.rs) | `readmission_is_idempotent`<br>`readmission_after_the_gateway_gained_a_prefix_adds_only_the_ipv6_vip` | non relue | à relire |
| SRS-NET-006 | MEC-06 | [`aether/src/config.rs`](../../crates/aether/src/config.rs) | `admission_without_ipv6_writes_the_same_file_as_before`<br>`a_production_file_without_ipv6_is_rewritten_byte_for_byte` | non relue | à relire |
| SRS-NET-007 | MEC-06 | [`aether/src/net.rs`](../../crates/aether/src/net.rs) | `a_refused_tunnel_prefix_fails_the_read_naming_the_key`<br>`link_local_and_loopback_are_not_ula` | non relue | à relire |
| SRS-NET-008 | MEC-06 | [`heliosd/src/commands/ipv6_prefix.rs`](../../crates/heliosd/src/commands/ipv6_prefix.rs) | `generates_valid_prefix_and_persists_it_to_network_config`<br>`existing_prefix_does_not_draw_or_rewrite_config` | non relue | à relire |
| SRS-NET-009 | MEC-06 | [`aether/src/config.rs`](../../crates/aether/src/config.rs) | `a_peer_address_v6_that_is_not_a_host_fails_the_read`<br>`a_duplicate_peer_address_v6_is_refused_whatever_its_spelling` | non relue | à relire |
| SRS-NET-010 | MEC-05 | [`helios-api/src/auth.rs`](../../crates/helios-api/src/auth.rs) | `a_native_ipv6_source_resolves_to_nobody` | non relue | à relire |
| SRS-NET-011 | SEQ-01 | [`heliosd/src/orchestrator/startup.rs`](../../crates/heliosd/src/orchestrator/startup.rs) | `a_kernel_refusing_the_ipv6_address_leaves_an_ipv4_only_gateway` | non relue | à relire |
| SRS-NET-012 | MEC-10 | [`aether/src/client_dns.rs`](../../crates/aether/src/client_dns.rs) | `proposal_follows_config_and_internet_flag`<br>`client_dns_serves_the_default_to_a_peer` | non relue | à relire |
| SRS-NET-013 | MEC-10 | [`aether/src/client_dns.rs`](../../crates/aether/src/client_dns.rs) | `validate_refuses_duplicates_and_more_than_three`<br>`client_dns_refuses_private_and_ipv6_entries` | non relue | à relire |
| SRS-NET-014 | MEC-06 | [`heliosd/src/orchestrator/data_plane.rs`](../../crates/heliosd/src/orchestrator/data_plane.rs) | `a_gateway_without_a_prefix_projects_exactly_the_ipv4_data_plane`<br>`an_unavailable_prefix_is_neither_on_the_interface_nor_in_allowed_ips` | non relue | à relire |
| SRS-NET-015 | DON-06 | [`aether/src/config.rs`](../../crates/aether/src/config.rs) | `a_production_file_without_ipv6_is_rewritten_byte_for_byte` | non relue | à relire |
| SRS-NET-016 | MEC-06 | [`helios-provisioning/src/session.rs`](../../crates/helios-provisioning/src/session.rs) | `provisioning_returns_the_declared_vip_not_a_derived_one` | non relue | à relire |
| SRS-NET-017 | MEC-06 | [`aether/src/config.rs`](../../crates/aether/src/config.rs) | `a_peer_address_v6_must_fit_the_tunnel_prefix`<br>`a_duplicate_peer_address_v6_is_refused_whatever_its_spelling`<br>`a_peer_address_v6_that_is_not_a_host_fails_the_read`<br>`a_peer_address_v6_without_a_tunnel_prefix_is_refused` | non relue | à relire |
| SRS-NET-018 | SEQ-01 | [`heliosd/src/orchestrator/startup.rs`](../../crates/heliosd/src/orchestrator/startup.rs) | `status_exposes_an_unavailable_ipv6_with_its_reason`<br>`a_tunnel_too_narrow_for_ipv6_starts_ipv4_only_and_says_so` | non relue | à relire |
| SRS-NET-019 | MEC-10 | [`aether/src/client_dns.rs`](../../crates/aether/src/client_dns.rs) | `client_dns_is_empty_without_client_internet` | non relue | à relire |
| SRS-NET-020 | MEC-06 | [`helios-provisioning/src/session.rs`](../../crates/helios-provisioning/src/session.rs) | `an_admitted_peer_without_a_readable_address_is_refused` | non relue | à relire |

### NEG — Protocole de négociation de clé

| Exigence | Conception | Code | Tests | Couverture | Verdict |
| --- | --- | --- | --- | --- | --- |
| SRS-NEG-001 | SEQ-03 | [`aether/src/pq.rs`](../../crates/aether/src/pq.rs)<br>[`orion-core/src/key_negotiation.rs`](../../crates/orion-core/src/key_negotiation.rs) | `the_gateway_and_orion_derive_the_same_psk`<br>`an_ml_kem_profile_without_its_negotiated_psk_never_reaches_the_data_plane` | non relue | à relire |
| SRS-NEG-002 | SEQ-03 MEC-08 | [`aether-key-negotiation/src/endpoint.rs`](../../crates/aether-key-negotiation/src/endpoint.rs) | `an_unconfigured_client_ca_is_refused_by_mtls` | non relue | à relire |
| SRS-NEG-003 | MEC-04 | [`aether/src/key_negotiation/messages.rs`](../../crates/aether/src/key_negotiation/messages.rs) | `certificate_request_and_response_signed_bytes_match_the_specification`<br>`a_certificate_signed_outside_its_context_is_refused` | non relue | à relire |
| SRS-NEG-004 | SEQ-03 | [`aether-key-negotiation/src/server.rs`](../../crates/aether-key-negotiation/src/server.rs) | `the_gateway_refuses_a_request_replayed_on_another_connection`<br>`substituting_the_challenge_breaks_pq_authentication` | non relue | à relire |
| SRS-NEG-005 | SEQ-03 | [`heliosd/src/key_negotiation/protocol.rs`](../../crates/heliosd/src/key_negotiation/protocol.rs) | `a_request_naming_another_gateway_is_refused`<br>`retargeting_a_request_to_another_gateway_breaks_its_signature` | non relue | à relire |
| SRS-NEG-006 | SEQ-03 | [`heliosd/src/key_negotiation/protocol.rs`](../../crates/heliosd/src/key_negotiation/protocol.rs) | `certificate_mismatch_never_reaches_the_data_plane` | non relue | à relire |
| SRS-NEG-007 | SEQ-03 | [`aether/src/key_negotiation/messages.rs`](../../crates/aether/src/key_negotiation/messages.rs) | `classic_mode_is_refused_at_decoding`<br>`each_mode_rejects_material_from_another_mode` | non relue | à relire |
| SRS-NEG-008 | SEQ-03 | [`aether/src/key_negotiation/messages.rs`](../../crates/aether/src/key_negotiation/messages.rs) | `response_refuses_mode_downgrade_transaction_and_challenge_replay` | non relue | à relire |
| SRS-NEG-009 | MEC-04 | [`aether/src/key_negotiation/mod.rs`](../../crates/aether/src/key_negotiation/mod.rs) | `the_derived_psk_matches_the_specified_hkdf_info`<br>`the_challenge_and_the_timestamp_are_bound_into_the_derived_psk`<br>`the_server_name_is_bound_into_the_derived_psk` | non relue | à relire |
| SRS-NEG-010 | SEQ-03 | [`aether/src/key_negotiation/mod.rs`](../../crates/aether/src/key_negotiation/mod.rs) | `static_mode_rejects_another_psk_commitment` | non relue | à relire |
| SRS-NEG-011 | SEQ-03 | [`aether/src/key_negotiation/messages.rs`](../../crates/aether/src/key_negotiation/messages.rs) | `a_request_outside_the_clock_window_is_refused` | relue | vérifiée |
| SRS-NEG-012 | MEC-04 | [`aether-key-negotiation/src/framing.rs`](../../crates/aether-key-negotiation/src/framing.rs) | `the_worst_case_frame_fits_the_bound` | partielle | partielle |
| SRS-NEG-013 | MEC-09 | [`aether-key-negotiation/src/error.rs`](../../crates/aether-key-negotiation/src/error.rs) | `a_prepare_refusal_is_delivered_before_the_connection_closes` | partielle | partielle |
| SRS-NEG-014 | MEC-08 | [`aether-key-negotiation/src/server.rs`](../../crates/aether-key-negotiation/src/server.rs) | sans objet | — | à jouer sur cible |
| SRS-NEG-015 | MEC-08 | [`aether-key-negotiation/src/rate_limit.rs`](../../crates/aether-key-negotiation/src/rate_limit.rs) | `a_single_source_cannot_buy_unlimited_handshakes`<br>`an_ipv6_attacker_cannot_walk_out_of_its_own_budget` | non relue | à relire |
| SRS-NEG-016 | MEC-08 | [`aether-key-negotiation/src/server.rs`](../../crates/aether-key-negotiation/src/server.rs) | `the_absolute_lifetime_covers_every_phase_it_must_contain`<br>`a_phase_is_clamped_to_what_is_left_of_the_connection` | non relue | à relire |
| SRS-NEG-017 | SEQ-03 | [`aether/src/random.rs`](../../crates/aether/src/random.rs) | `a_provider_that_refuses_yields_no_bytes` | non relue | à relire |
| SRS-NEG-018 | SEQ-03 | [`aether/src/pq.rs`](../../crates/aether/src/pq.rs) | `malformed_public_key_is_rejected`<br>`malformed_ciphertext_is_rejected` | non relue | à relire |
| SRS-NEG-019 | SEQ-03 | [`orion-core/src/backend/negotiation.rs`](../../crates/orion-core/src/backend/negotiation.rs) | `transient_identity_failures_use_the_bounded_negotiation_retries`<br>`certificate_signature_failure_is_terminal` | non relue | à relire |
| SRS-NEG-020 | SEQ-03 MEC-08 | [`aether-key-negotiation/src/server.rs`](../../crates/aether-key-negotiation/src/server.rs)<br>[`aether-key-negotiation/src/endpoint.rs`](../../crates/aether-key-negotiation/src/endpoint.rs) | `a_mismatched_confirmation_is_refused_then_the_connection_is_closed`<br>`the_legacy_quic_release_message_is_refused_as_a_protocol_error` | non relue | à relire |
| SRS-NEG-021 | SEQ-03 | [`aether-key-negotiation/src/server.rs`](../../crates/aether-key-negotiation/src/server.rs) | `a_wrong_challenge_is_refused_then_the_connection_is_closed`<br>`the_gateway_refuses_a_request_replayed_on_another_connection` | non relue | à relire |
| SRS-NEG-022 | SEQ-03 | [`aether/src/key_negotiation/messages.rs`](../../crates/aether/src/key_negotiation/messages.rs) | `a_confirmation_timeout_outside_the_local_range_is_refused` | non relue | à relire |
| SRS-NEG-023 | SEQ-03 | [`aether/src/key_negotiation/messages.rs`](../../crates/aether/src/key_negotiation/messages.rs) | **aucun** | aucune | non vérifiée |
| SRS-NEG-024 | SEQ-03 | [`aether-key-negotiation/src/server.rs`](../../crates/aether-key-negotiation/src/server.rs) | `a_gateway_announcing_another_identity_is_refused_before_signing` | non relue | à relire |
| SRS-NEG-025 | SEQ-03 MEC-09 | [`aether-key-negotiation/src/server.rs`](../../crates/aether-key-negotiation/src/server.rs) | `a_malformed_request_after_the_challenge_is_refused_as_rejected`<br>`another_peers_wireguard_key_is_refused_like_any_other_request`<br>`a_failed_challenge_draw_is_answered_as_rejected`<br>`an_internal_error_from_preparation_stays_internal` | non relue | à relire |
| SRS-NEG-026 | SEQ-03 | [`heliosd/src/key_negotiation/protocol.rs`](../../crates/heliosd/src/key_negotiation/protocol.rs) | `certificate_mismatch_never_reaches_the_data_plane`<br>`a_mode_below_the_peer_floor_is_refused` | non relue | à relire |
| SRS-NEG-027 | SEQ-03 | [`aether-key-negotiation/src/server.rs`](../../crates/aether-key-negotiation/src/server.rs) | **aucun** | aucune | non vérifiée |
| SRS-NEG-028 | MEC-04 | [`aether-key-negotiation/src/framing.rs`](../../crates/aether-key-negotiation/src/framing.rs) | `unknown_fields_are_rejected` | non relue | à relire |
| SRS-NEG-029 | MEC-04 | [`aether-key-negotiation/src/framing.rs`](../../crates/aether-key-negotiation/src/framing.rs) | `a_request_with_a_non_canonical_key_is_refused` | non relue | à relire |
| SRS-NEG-030 | MEC-08 | [`aether-key-negotiation/src/rate_limit.rs`](../../crates/aether-key-negotiation/src/rate_limit.rs) | **aucun** | aucune | non vérifiée |
| SRS-NEG-031 | MEC-08 | [`aether-key-negotiation/src/rate_limit.rs`](../../crates/aether-key-negotiation/src/rate_limit.rs) | **aucun** | aucune | non vérifiée |
| SRS-NEG-032 | SEQ-03 | [`orion-core/src/backend/negotiation.rs`](../../crates/orion-core/src/backend/negotiation.rs) | `the_repair_gives_up_after_its_budget_instead_of_looping` | non relue | à relire |
| SRS-NEG-033 | SEQ-03 MEC-08 | [`aether-key-negotiation/src/server.rs`](../../crates/aether-key-negotiation/src/server.rs)<br>[`aether-key-negotiation/src/endpoint.rs`](../../crates/aether-key-negotiation/src/endpoint.rs) | `a_mismatched_confirmation_is_refused_then_the_connection_is_closed`<br>`a_confirmation_before_the_request_is_refused_as_rejected`<br>`a_second_challenge_request_is_refused_as_rejected` | non relue | à relire |
| SRS-NEG-034 | SEQ-03 | [`aether/src/key_negotiation/messages.rs`](../../crates/aether/src/key_negotiation/messages.rs) | `an_announced_psk_lifetime_must_match_the_mode` | non relue | à relire |
| SRS-NEG-035 | SEQ-03 | [`aether/src/key_negotiation/messages.rs`](../../crates/aether/src/key_negotiation/messages.rs) | `a_tls_leaf_of_another_pair_is_refused` | non relue | à relire |
| SRS-NEG-036 | SEQ-03 | [`aether/src/key_negotiation/mod.rs`](../../crates/aether/src/key_negotiation/mod.rs) | `the_static_psk_commitment_differs_across_transactions` | non relue | à relire |
| SRS-NEG-037 | SEQ-03 MEC-08 | [`aether-key-negotiation/src/endpoint.rs`](../../crates/aether-key-negotiation/src/endpoint.rs) | **aucun** | aucune | non vérifiée |

### PSK — Cycle de vie du slot PSK

| Exigence | Conception | Code | Tests | Couverture | Verdict |
| --- | --- | --- | --- | --- | --- |
| SRS-PSK-001 | SEQ-03 ETA-02 | [`heliosd/src/key_negotiation/transaction.rs`](../../crates/heliosd/src/key_negotiation/transaction.rs) | `cancelled_prepare_after_backend_write_can_be_rolled_back` | non relue | à relire |
| SRS-PSK-002 | SEQ-03 | [`heliosd/src/key_negotiation/transaction.rs`](../../crates/heliosd/src/key_negotiation/transaction.rs) | `a_confirmation_without_a_fresh_handshake_is_refused`<br>`a_handshake_with_the_previous_psk_before_the_pose_is_not_proof`<br>`same_or_older_handshake_cannot_confirm_but_a_newer_one_can` | non relue | à relire |
| SRS-PSK-003 | SEQ-03 | [`orion-core/src/backend/negotiation.rs`](../../crates/orion-core/src/backend/negotiation.rs) | `only_a_handshake_later_than_the_reference_confirms_negotiation`<br>`a_recent_handshake_from_before_the_pose_does_not_confirm` | non relue | à relire |
| SRS-PSK-004 | SEQ-03 ETA-02 | [`aether-key-negotiation/src/transaction.rs`](../../crates/aether-key-negotiation/src/transaction.rs) | `unconfirmed_transaction_restores_the_previous_slot`<br>`a_destroyed_connection_still_rolls_its_candidate_back`<br>`aborting_inside_confirm_keeps_the_rollback_guard_armed` | non relue | à relire |
| SRS-PSK-005 | SEQ-03 ETA-02 | [`aether-key-negotiation/src/transaction.rs`](../../crates/aether-key-negotiation/src/transaction.rs) | `a_disarmed_guard_never_undoes_a_signed_commit`<br>`a_lost_commit_delivery_finishes_the_handler_without_rollback` | non relue | à relire |
| SRS-PSK-006 | SEQ-03 | [`heliosd/src/key_negotiation/transaction.rs`](../../crates/heliosd/src/key_negotiation/transaction.rs) | `a_client_certificate_that_expires_while_preparing_does_not_commit`<br>`a_client_whose_pinned_identity_changes_while_preparing_does_not_commit` | non relue | à relire |
| SRS-PSK-007 | SEQ-03 DON-14 | [`heliosd/src/key_negotiation/transaction.rs`](../../crates/heliosd/src/key_negotiation/transaction.rs) | `committed_modes_only_raise_the_persistent_floor` | partielle | partielle |
| SRS-PSK-008 | ETA-02 | [`heliosd/src/key_negotiation/transaction.rs`](../../crates/heliosd/src/key_negotiation/transaction.rs) | `a_mode_below_the_peer_floor_is_refused`<br>`protection_floor_is_monotone` | partielle | partielle |
| SRS-PSK-009 | ETA-02 | [`heliosd/src/key_negotiation/transaction.rs`](../../crates/heliosd/src/key_negotiation/transaction.rs) | `a_stale_actor_cannot_clear_a_slot_that_moved_on`<br>`a_rollback_naming_another_generation_is_a_no_op`<br>`random_sequences_keep_the_slot_invariants` | non relue | à relire |
| SRS-PSK-010 | ETA-02 | [`heliosd/src/key_negotiation/transaction.rs`](../../crates/heliosd/src/key_negotiation/transaction.rs) | `a_removed_peer_is_not_committed`<br>`a_rollback_after_removal_restores_nothing` | non relue | **non conforme** (ECA-24) |
| SRS-PSK-011 | ETA-02 | [`heliosd/src/key_negotiation/transaction.rs`](../../crates/heliosd/src/key_negotiation/transaction.rs) | `a_rolled_back_candidate_rests_the_peer` | non relue | à relire |
| SRS-PSK-012 | DON-05 | [`aether/src/config.rs`](../../crates/aether/src/config.rs) | `real_persistence_contains_neither_private_key_nor_psk`<br>`production_save_excludes_runtime_secrets_and_development_keeps_only_identity` | non relue | à relire |
| SRS-PSK-013 | SEQ-05 | [`heliosd/src/key_negotiation/server.rs`](../../crates/heliosd/src/key_negotiation/server.rs) | `the_lifetime_counts_from_the_pose_and_through_a_suspension` | partielle | partielle |
| SRS-PSK-014 | SEQ-05 | [`heliosd/src/key_negotiation/server.rs`](../../crates/heliosd/src/key_negotiation/server.rs) | `the_lifetime_counts_from_the_pose_and_through_a_suspension` | partielle | partielle |
| SRS-PSK-015 | SEQ-05 | [`heliosd/src/key_negotiation/server.rs`](../../crates/heliosd/src/key_negotiation/server.rs) | `a_slot_without_a_handshake_since_its_commit_is_reclaimed`<br>`a_candidate_being_prepared_is_not_reclaimable` | non relue | à relire |
| SRS-PSK-016 | SEQ-04 | [`orion-core/src/backend/renewal.rs`](../../crates/orion-core/src/backend/renewal.rs) | `the_lifetime_triggers_at_nineteen_hours_twelve`<br>`the_volume_triggers_at_eighty_gib`<br>`nothing_is_due_before_eighty_percent` | non relue | à relire |
| SRS-PSK-017 | SEQ-04 | [`orion-core/src/backend/slot_renewal.rs`](../../crates/orion-core/src/backend/slot_renewal.rs) | `a_wide_tunnel_still_renews_inside` | non relue | à relire |
| SRS-PSK-018 | SEQ-04 | [`orion-core/src/backend/slot_renewal.rs`](../../crates/orion-core/src/backend/slot_renewal.rs) | `a_renewal_without_a_handshake_puts_the_previous_psk_back` | non relue | à relire |
| SRS-PSK-019 | SEQ-04 | [`heliosd/src/key_negotiation/origin.rs`](../../crates/heliosd/src/key_negotiation/origin.rs) | `an_in_tunnel_negotiation_renews_a_committed_slot`<br>`an_in_tunnel_negotiation_cannot_post_a_first_psk`<br>`a_vip_belonging_to_another_peer_is_not_admitted` | non relue | à relire |
| SRS-PSK-020 | SEQ-05 | [`helios-api/src/key_negotiation.rs`](../../crates/helios-api/src/key_negotiation.rs) | **aucun** | aucune | non vérifiée |
| SRS-PSK-021 | SEQ-05 | [`orion-core/src/key_negotiation.rs`](../../crates/orion-core/src/key_negotiation.rs) | `a_release_whose_identity_load_hangs_gives_up_after_two_seconds` | non relue | à relire |
| SRS-PSK-022 | SEQ-11 | [`orion-core/src/backend/negotiation.rs`](../../crates/orion-core/src/backend/negotiation.rs) | `a_stale_handshake_on_a_negotiated_tunnel_renegotiates_by_itself` | non relue | à relire |
| SRS-PSK-023 | ETA-02 | [`heliosd/src/key_negotiation/transaction.rs`](../../crates/heliosd/src/key_negotiation/transaction.rs) | `prepare_at_max_minus_one_refuses_before_reserving_or_writing`<br>`revocation_at_max_keeps_a_terminal_slot_and_clears_reservation` | non relue | à relire |
| SRS-PSK-024 | ETA-02 MEC-11 | [`heliosd/src/key_negotiation/transaction.rs`](../../crates/heliosd/src/key_negotiation/transaction.rs) | `random_sequences_keep_the_slot_invariants`<br>`a_refused_replay_cannot_roll_back_the_reservation_it_replayed` | non relue | à relire |
| SRS-PSK-025 | ETA-02 MEC-11 | [`heliosd/src/key_negotiation/transaction.rs`](../../crates/heliosd/src/key_negotiation/transaction.rs) | `rolling_back_renewal_restores_the_committed_ml_kem_psk_and_owner` | partielle | partielle |
| SRS-PSK-026 | MEC-12 | [`heliosd/src/key_negotiation/transaction.rs`](../../crates/heliosd/src/key_negotiation/transaction.rs) | `a_handshake_with_the_previous_psk_before_the_pose_is_not_proof` | non relue | à relire |
| SRS-PSK-027 | MEC-12 | [`orion-core/src/backend/negotiation.rs`](../../crates/orion-core/src/backend/negotiation.rs) | `an_unknown_reference_fails_the_proof`<br>`the_wait_refuses_an_unknown_reference_whatever_the_handshake`<br>`a_prior_handshake_on_an_up_interface_does_not_prove_the_pose` | non relue | à relire |
| SRS-PSK-028 | MEC-11 | [`heliosd/src/key_negotiation/transaction.rs`](../../crates/heliosd/src/key_negotiation/transaction.rs) | `a_candidate_being_prepared_is_not_reclaimable` | non relue | à relire |
| SRS-PSK-029 | MEC-11 | [`heliosd/src/key_negotiation/transaction.rs`](../../crates/heliosd/src/key_negotiation/transaction.rs) | `a_rollback_restoring_an_expired_psk_clears_it_at_once`<br>`a_rollback_restoring_a_silent_peers_psk_reclaims_it_at_once` | non relue | à relire |
| SRS-PSK-030 | MEC-11 | [`heliosd/src/key_negotiation/transaction.rs`](../../crates/heliosd/src/key_negotiation/transaction.rs) | `a_failed_clear_leaves_the_slot_owned_rather_than_orphaned` | non relue | à relire |
| SRS-PSK-031 | MEC-11 | [`heliosd/src/key_negotiation/transaction.rs`](../../crates/heliosd/src/key_negotiation/transaction.rs) | `failed_restore_keeps_preparing_ownership_and_can_be_retried`<br>`a_fail_closed_peer_is_committed_by_its_owners_proven_confirm` | non relue | à relire |
| SRS-PSK-032 | MEC-12 | [`heliosd/src/key_negotiation/transaction.rs`](../../crates/heliosd/src/key_negotiation/transaction.rs) | `a_backward_wall_clock_jump_does_not_reclaim`<br>`a_forward_wall_clock_jump_does_not_reclaim_a_peer_that_still_speaks`<br>`a_peer_gone_across_a_forward_wall_clock_jump_is_reclaimed_after_the_threshold` | non relue | à relire |
| SRS-PSK-033 | MEC-12 | [`heliosd/src/key_negotiation/transaction.rs`](../../crates/heliosd/src/key_negotiation/transaction.rs) | `silence_is_counted_from_the_handshake_read_at_the_commit`<br>`a_handshake_older_than_the_slot_does_not_reclaim_it` | non relue | à relire |
| SRS-PSK-034 | SEQ-04 | [`orion-core/src/backend/negotiation.rs`](../../crates/orion-core/src/backend/negotiation.rs) | `a_re_registered_peer_commits_on_its_own_handshake`<br>`a_re_registration_records_a_never_reference` | non relue | à relire |
| SRS-PSK-035 | SEQ-04 | [`orion-core/src/backend/slot_renewal.rs`](../../crates/orion-core/src/backend/slot_renewal.rs) | `a_renewal_cancelled_before_its_proof_puts_the_previous_psk_back` | non relue | à relire |
| SRS-PSK-036 | SEQ-04 | [`orion-core/src/backend/renewal.rs`](../../crates/orion-core/src/backend/renewal.rs) | `retries_back_off_up_to_fifteen_minutes`<br>`a_failed_renewal_schedules_the_next_attempt` | non relue | à relire |
| SRS-PSK-037 | DON-05 | [`heliosd/src/key_negotiation/transaction.rs`](../../crates/heliosd/src/key_negotiation/transaction.rs) | sans objet | — | à jouer sur cible |
| SRS-PSK-038 | SEQ-05 | [`orion-core/src/backend/controller.rs`](../../crates/orion-core/src/backend/controller.rs) | `connecting_another_profile_releases_the_previous_receipt_first`<br>`reconnecting_a_profile_turned_classic_releases_its_receipt_first`<br>`disconnecting_during_a_profile_switch_still_releases_the_previous_receipt` | non relue | à relire |
| SRS-PSK-039 | ETA-02 | [`heliosd/src/key_negotiation/transaction.rs`](../../crates/heliosd/src/key_negotiation/transaction.rs) | `configured_static_release_and_clear_are_noops_even_at_generation_limit`<br>`a_committed_static_psk_is_configuration_not_an_owned_slot` | non relue | à relire |
| SRS-PSK-040 | SEQ-04 | [`orion-core/src/backend/controller.rs`](../../crates/orion-core/src/backend/controller.rs) | `nothing_is_renewed_before_the_threshold_or_without_a_tunnel` | non relue | à relire |
| SRS-PSK-041 | MEC-16 | [`heliosd/src/key_negotiation/transaction.rs`](../../crates/heliosd/src/key_negotiation/transaction.rs) | `a_raised_floor_edits_only_that_peer_in_the_file`<br>`a_peer_absent_from_the_file_does_not_commit`<br>`a_floor_that_cannot_be_persisted_refuses_the_commit` | non relue | à relire |
| SRS-PSK-042 | MEC-11 | [`heliosd/src/orchestrator/data_plane.rs`](../../crates/heliosd/src/orchestrator/data_plane.rs) | `a_refused_restore_leaves_the_previous_psk_for_later_writes`<br>`a_refused_restore_overrides_a_publication_carrying_the_candidate` | non relue | à relire |
| SRS-PSK-043 | SEQ-03 ETA-02 | [`heliosd/src/key_negotiation/transaction.rs`](../../crates/heliosd/src/key_negotiation/transaction.rs) | `cancelled_prepare_after_backend_write_can_be_rolled_back` | non relue | à relire |
| SRS-PSK-044 | ETA-02 | [`heliosd/src/key_negotiation/transaction.rs`](../../crates/heliosd/src/key_negotiation/transaction.rs) | `a_readmitted_peer_negotiates_from_an_empty_slot` | non relue | à relire |
| SRS-PSK-045 | SEQ-05 | [`heliosd/src/key_negotiation/server.rs`](../../crates/heliosd/src/key_negotiation/server.rs) | `a_committed_psk_is_reclaimed_at_its_byte_ceiling` | non relue | à relire |
| SRS-PSK-046 | SEQ-04 | [`orion-core/src/backend/renewal.rs`](../../crates/orion-core/src/backend/renewal.rs) | `an_in_tunnel_negotiation_renews_a_committed_slot` | non relue | à relire |
| SRS-PSK-047 | SEQ-04 | [`orion-core/src/backend/slot_renewal.rs`](../../crates/orion-core/src/backend/slot_renewal.rs) | `a_narrow_tunnel_renews_through_the_public_port`<br>`a_renewal_route_is_refused_rather_than_guessed` | non relue | à relire |
| SRS-PSK-048 | SEQ-04 | [`orion-core/src/backend/slot_renewal.rs`](../../crates/orion-core/src/backend/slot_renewal.rs) | `a_failed_confirmation_after_the_proof_keeps_the_renewed_psk` | non relue | à relire |
| SRS-PSK-049 | SEQ-05 | [`helios-api/src/key_negotiation.rs`](../../crates/helios-api/src/key_negotiation.rs) | `a_release_after_commit_clears_the_same_transaction`<br>`a_release_naming_the_displaced_psk_cannot_wipe_the_candidate`<br>`a_release_arriving_during_preparation_touches_nothing` | non relue | à relire |
| SRS-PSK-050 | SEQ-11 | [`orion-core/src/backend/negotiation.rs`](../../crates/orion-core/src/backend/negotiation.rs) | `the_repair_gives_up_after_its_budget_instead_of_looping` | non relue | à relire |
| SRS-PSK-051 | MEC-12 | [`heliosd/src/key_negotiation/transaction.rs`](../../crates/heliosd/src/key_negotiation/transaction.rs) | `an_unreadable_data_plane_after_the_pose_rolls_the_candidate_back` | non relue | à relire |
| SRS-PSK-052 | MEC-11 | [`heliosd/src/key_negotiation/transaction.rs`](../../crates/heliosd/src/key_negotiation/transaction.rs) | `failed_reclamation_write_keeps_the_slot_and_retries_on_the_next_poll` | non relue | à relire |
| SRS-PSK-053 | SEQ-04 | [`orion-core/src/backend/renewal.rs`](../../crates/orion-core/src/backend/renewal.rs) | `at_one_hundred_percent_the_psk_is_erased_and_renewals_stop` | non relue | **non conforme** (ECA-31) |
| SRS-PSK-054 | SEQ-05 | [`orion-core/src/backend/controller.rs`](../../crates/orion-core/src/backend/controller.rs) | `disconnecting_during_a_profile_switch_still_releases_the_previous_receipt` | non relue | à relire |
| SRS-PSK-055 | SEQ-04 | [`orion-core/src/backend/controller.rs`](../../crates/orion-core/src/backend/controller.rs) | `a_manual_renewal_requested_while_one_runs_is_refused_aloud` | non relue | à relire |

### ADM — Admission et enrôlement

| Exigence | Conception | Code | Tests | Couverture | Verdict |
| --- | --- | --- | --- | --- | --- |
| SRS-ADM-001 | SEQ-06 | [`helios-provisioning/src/admission.rs`](../../crates/helios-provisioning/src/admission.rs) | `admission_binds_both_canonical_certificate_fingerprints` | non relue | à relire |
| SRS-ADM-002 | SEQ-06 | [`helios-provisioning/src/admission.rs`](../../crates/helios-provisioning/src/admission.rs) | `a_certificate_already_admitted_for_another_key_is_refused` | non relue | à relire |
| SRS-ADM-003 | SEQ-06 | [`helios-provisioning/src/admission.rs`](../../crates/helios-provisioning/src/admission.rs) | `an_admission_below_the_ml_kem_floor_is_refused`<br>`admission_floor_defaults_to_the_strongest_available_identity` | non relue | à relire |
| SRS-ADM-004 | SEQ-06 | [`helios-provisioning/src/admission.rs`](../../crates/helios-provisioning/src/admission.rs) | `admission_poses_the_gateway_keep_alive` | non relue | à relire |
| SRS-ADM-005 | SEQ-10 | [`aether/src/config.rs`](../../crates/aether/src/config.rs) | `admission_preserves_the_psk_of_other_peers`<br>`get_network_is_redacted_in_the_real_router` | non relue | à relire |
| SRS-ADM-006 | SEQ-10 | [`heliosd/src/orchestrator/reload.rs`](../../crates/heliosd/src/orchestrator/reload.rs) | `revocation_removes_the_named_peer`<br>`the_sweep_revokes_a_committed_slot_and_its_static_baseline`<br>`revocation_removes_the_peer_and_refuses_an_unknown_one`<br>`periodic_reclaimer_revokes_a_peer_removed_from_admission` | non relue | **non conforme** (ECA-24, ECA-29) |
| SRS-ADM-007 | SEQ-06 | [`orion-core/src/enrollment.rs`](../../crates/orion-core/src/enrollment.rs) | `the_request_file_carries_no_private_material` | non relue | à relire |
| SRS-ADM-008 | SEQ-06 | [`aether/src/key_negotiation/enrollment.rs`](../../crates/aether/src/key_negotiation/enrollment.rs) | `an_invitation_signs_and_verifies_under_its_ca` | non relue | à relire |
| SRS-ADM-009 | SEQ-06 | [`astra-operator/src/enrollment.rs`](../../crates/astra-operator/src/enrollment.rs) | `accept_consumes_before_issuing` | non relue | à relire |
| SRS-ADM-010 | SEQ-06 | [`orion-core/src/enrollment.rs`](../../crates/orion-core/src/enrollment.rs) | `a_wrong_confirmation_generates_nothing` | non relue | à relire |
| SRS-ADM-011 | SEQ-06 | [`aether/src/key_negotiation/enrollment.rs`](../../crates/aether/src/key_negotiation/enrollment.rs) | `a_prepared_request_verifies_and_proves_its_keys`<br>`a_proof_from_a_key_that_is_not_the_requested_one_is_refused` | non relue | à relire |
| SRS-ADM-012 | SEQ-06 | [`orion-core/src/enrollment.rs`](../../crates/orion-core/src/enrollment.rs) | `a_document_under_an_unpinned_ca_is_refused` | non relue | à relire |
| SRS-ADM-013 | SEQ-06 | [`astra-operator/src/enrollment.rs`](../../crates/astra-operator/src/enrollment.rs) | `a_key_already_enrolled_needs_allow_readmission` | non relue | à relire |
| SRS-ADM-014 | SEQ-10 | [`heliosd/src/orchestrator/mod.rs`](../../crates/heliosd/src/orchestrator/mod.rs) | `an_identity_change_removes_the_peer_then_puts_it_back_without_a_psk`<br>`an_identity_change_empties_the_slot_of_the_peer` | non relue | à relire |
| SRS-ADM-015 | MEC-11 | [`heliosd/src/orchestrator/data_plane.rs`](../../crates/heliosd/src/orchestrator/data_plane.rs) | `a_candidate_of_a_retired_admission_is_refused`<br>`a_reservation_after_a_retiring_publication_is_refused` | non relue | à relire |
| SRS-ADM-016 | SEQ-10 | [`heliosd/src/orchestrator/mod.rs`](../../crates/heliosd/src/orchestrator/mod.rs) | `a_stale_publication_does_not_restore_a_retired_psk`<br>`a_stale_publication_keeps_the_psk_of_the_current_admission` | non relue | à relire |
| SRS-ADM-017 | MEC-17 | [`heliosd/src/orchestrator/mod.rs`](../../crates/heliosd/src/orchestrator/mod.rs) | `a_publication_built_before_a_commit_does_not_undo_it`<br>`a_publication_built_before_a_release_does_not_repose_the_released_psk`<br>`a_publication_built_during_preparing_does_not_repose_the_candidate` | non relue | à relire |
| SRS-ADM-018 | MEC-17 | [`heliosd/src/orchestrator/mod.rs`](../../crates/heliosd/src/orchestrator/mod.rs) | `a_publication_built_before_a_floor_was_raised_does_not_lower_it`<br>`a_publication_built_before_a_floor_raise_does_not_lower_it_on_disk` | non relue | à relire |
| SRS-ADM-019 | MEC-17 | [`helios-api/src/routes/network.rs`](../../crates/helios-api/src/routes/network.rs) | `a_replaced_static_psk_supplied_again_is_not_applied`<br>`a_static_psk_older_than_the_last_supplied_is_refused` | non relue | à relire |
| SRS-ADM-020 | MEC-17 | [`heliosd/src/static_psk.rs`](../../crates/heliosd/src/static_psk.rs) | `a_modified_pin_purges_the_sealed_psk`<br>`a_removal_by_any_entry_never_gives_the_old_psk_back` | non relue | **non conforme** (ECA-25) |
| SRS-ADM-021 | MEC-16 | [`heliosd/src/commands/peer.rs`](../../crates/heliosd/src/commands/peer.rs)<br>[`helios-api/src/routes/peers.rs`](../../crates/helios-api/src/routes/peers.rs) | `a_revocation_is_applied_past_a_kept_file_lock`<br>`peer_remove_revokes_past_a_kept_file_lock_and_says_so`<br>`peer_remove_takes_the_peer_out_of_a_file_refused_for_another_reason` | non relue | à relire |
| SRS-ADM-022 | SEQ-06 | [`helios-provisioning/src/admission.rs`](../../crates/helios-provisioning/src/admission.rs) | `an_admission_without_a_pq_identity_is_refused` | non relue | à relire |
| SRS-ADM-023 | SEQ-06 | [`helios-provisioning/src/admission.rs`](../../crates/helios-provisioning/src/admission.rs) | `the_same_public_key_is_refused` | non relue | à relire |
| SRS-ADM-024 | SEQ-06 | [`helios-provisioning/src/admission.rs`](../../crates/helios-provisioning/src/admission.rs) | **aucun** | aucune | non vérifiée |
| SRS-ADM-025 | SEQ-06 | [`orion-core/src/enrollment.rs`](../../crates/orion-core/src/enrollment.rs) | `the_request_file_carries_no_private_material`<br>`a_v5_profile_carrying_a_private_key_or_an_identity_is_refused` | non relue | à relire |
| SRS-ADM-026 | SEQ-06 | [`aether/src/key_negotiation/enrollment.rs`](../../crates/aether/src/key_negotiation/enrollment.rs) | `a_v5_document_naming_another_gateway_key_is_refused_before_sealing`<br>`a_v5_document_naming_another_gateway_leaf_is_refused_before_sealing` | non relue | à relire |
| SRS-ADM-027 | SEQ-06 | [`aether/src/key_negotiation/enrollment.rs`](../../crates/aether/src/key_negotiation/enrollment.rs) | `an_invitation_window_above_24_hours_is_refused` | non relue | à relire |
| SRS-ADM-028 | SEQ-06 | [`aether/src/key_negotiation/enrollment.rs`](../../crates/aether/src/key_negotiation/enrollment.rs) | `an_issued_invitation_is_consumed_once` | non relue | à relire |
| SRS-ADM-029 | SEQ-06 | [`aether/src/key_negotiation/enrollment.rs`](../../crates/aether/src/key_negotiation/enrollment.rs) | `a_request_naming_another_invitation_fingerprint_is_refused` | non relue | à relire |
| SRS-ADM-030 | SEQ-06 | [`orion-core/src/enrollment.rs`](../../crates/orion-core/src/enrollment.rs) | `leaves_that_do_not_certify_the_local_keys_are_refused` | non relue | à relire |
| SRS-ADM-031 | MEC-17 | [`heliosd/src/static_psk.rs`](../../crates/heliosd/src/static_psk.rs) | `a_failed_purge_is_reported_and_retried_after_the_readmission`<br>`a_purge_of_a_locked_table_is_reported_and_retried` | non relue | à relire |
| SRS-ADM-032 | MEC-16 | [`heliosd/src/commands/peer.rs`](../../crates/heliosd/src/commands/peer.rs)<br>[`helios-api/src/routes/peers.rs`](../../crates/helios-api/src/routes/peers.rs) | `peer_remove_revokes_past_a_kept_file_lock_and_says_so`<br>`a_revocation_carries_the_gateways_warning` | non relue | à relire |
| SRS-ADM-033 | MEC-17 | [`helios-api/src/routes/network.rs`](../../crates/helios-api/src/routes/network.rs) | `a_config_reload_with_a_psk_held_before_is_refused` | non relue | à relire |
| SRS-ADM-034 | SEQ-10 | [`heliosd/src/orchestrator/reload.rs`](../../crates/heliosd/src/orchestrator/reload.rs) | `cut_happens_without_astra`<br>`cut_happens_inside_the_margin`<br>`a_failing_resume_says_the_workstation_is_cut` | non relue | à relire |

### PKI — Certificats, Astra et autorité opérateur

| Exigence | Conception | Code | Tests | Couverture | Verdict |
| --- | --- | --- | --- | --- | --- |
| SRS-PKI-001 | DON-09 PRO-03 | [`astra-operator/src/vault.rs`](../../crates/astra-operator/src/vault.rs) | sans objet | — | à inspecter |
| SRS-PKI-002 | DON-09 | [`astra-operator/src/vault.rs`](../../crates/astra-operator/src/vault.rs) | `each_slot_opens_the_vault_alone` | non relue | à relire |
| SRS-PKI-003 | MEC-07 | [`astra/src/issuer.rs`](../../crates/astra/src/issuer.rs) | `a_delegation_covers_only_the_next_generation_of_an_ordinary_renewal`<br>`the_issuer_refuses_a_skipped_generation_and_an_undelegable_reason`<br>`a_delegation_is_bound_to_one_gateway_one_domain_and_one_window` | non relue | à relire |
| SRS-PKI-004 | MEC-07 | [`aether/src/certificates/approval/mod.rs`](../../crates/aether/src/certificates/approval/mod.rs) | `a_delegation_carrying_another_policy_is_refused_under_a_valid_ca_pq_signature` | non relue | à relire |
| SRS-PKI-005 | SEQ-07 | [`orion-core/src/certificate_renewal.rs`](../../crates/orion-core/src/certificate_renewal.rs) | `the_phase_follows_the_eighty_ninety_ninety_five_ladder`<br>`the_renewal_instant_is_eighty_percent_of_the_validity`<br>`a_due_operation_is_authorized_automatically_for_its_exact_request` | non relue | à relire |
| SRS-PKI-006 | ETA-03 | [`aether/src/certificates/state/mod.rs`](../../crates/aether/src/certificates/state/mod.rs) | `a_state_in_overlap_refuses_a_pair_split_across_generations`<br>`a_generation_refuses_a_mixed_tls_and_pq_pair` | non relue | à relire |
| SRS-PKI-007 | ETA-03 | [`aether/src/certificates/state/mod.rs`](../../crates/aether/src/certificates/state/mod.rs) | `a_peer_never_holds_three_generations_at_once` | non relue | à relire |
| SRS-PKI-008 | ETA-03 DON-14 | [`aether/src/certificates/state/mod.rs`](../../crates/aether/src/certificates/state/mod.rs) | `a_rotation_request_asks_for_exactly_the_next_generation`<br>`a_transition_epoch_is_exactly_the_decision_epoch_plus_one` | non relue | à relire |
| SRS-PKI-009 | ETA-03 | [`aether/src/certificates/state/mod.rs`](../../crates/aether/src/certificates/state/mod.rs) | `a_promoted_generation_never_comes_back_when_the_clock_moves_backwards` | non relue | à relire |
| SRS-PKI-010 | SEQ-07 | [`heliosd/src/key_negotiation/protocol.rs`](../../crates/heliosd/src/key_negotiation/protocol.rs) | `an_expired_active_leaf_cannot_prove_continuity`<br>`trust_bootstrap_rejects_not_yet_valid_and_expired_ca_leaves` | non relue | à relire |
| SRS-PKI-011 | SEQ-07 | [`astra/src/recovery.rs`](../../crates/astra/src/recovery.rs) | `holding_the_expired_leaf_without_its_private_key_proves_nothing`<br>`only_an_active_credential_revives_an_expired_identity` | non relue | à relire |
| SRS-PKI-012 | ETA-03 | [`aether/src/certificates/state/mod.rs`](../../crates/aether/src/certificates/state/mod.rs) | `an_uncommitted_candidate_is_purged_at_its_lease`<br>`a_staging_lease_never_outlives_activation_or_twenty_four_hours` | non relue | à relire |
| SRS-PKI-013 | ETA-03 | [`aether/src/certificates/client/mod.rs`](../../crates/aether/src/certificates/client/mod.rs) | `a_commit_needs_both_the_active_and_the_candidate_signature` | non relue | à relire |
| SRS-PKI-014 | SEQ-08 | [`aether/src/certificates/authority.rs`](../../crates/aether/src/certificates/authority.rs) | `a_ca_transition_needs_both_the_continuity_and_the_possession_signature` | non relue | à relire |
| SRS-PKI-015 | ETA-04 | [`aether/src/certificates/gateway.rs`](../../crates/aether/src/certificates/gateway.rs) | `an_abort_is_accepted_only_before_publication_and_before_activation` | non relue | à relire |
| SRS-PKI-016 | ETA-04 | [`aether/src/certificates/state/mod.rs`](../../crates/aether/src/certificates/state/mod.rs) | `retirement_accepts_from_activation_until_not_after` | non relue | à relire |
| SRS-PKI-017 | ETA-03 ETA-04 | [`aether/src/certificates/revocation.rs`](../../crates/aether/src/certificates/revocation.rs) | `revoked_first_generation_cannot_use_admission_pins` | relue | vérifiée |
| SRS-PKI-018 | SEQ-08 | [`astra-operator/src/gestures.rs`](../../crates/astra-operator/src/gestures.rs) | `authority_and_bootstrap_scopes_require_two_credentials`<br>`bootstrap_requires_two_distinct_credentials`<br>`readmission_invitations_need_two_distinct_credentials` | non relue | à relire |
| SRS-PKI-019 | SEQ-08 | [`astra/src/door/mod.rs`](../../crates/astra/src/door/mod.rs) | `the_window_is_one_to_three_hundred_seconds` | non relue | à relire |
| SRS-PKI-020 | SEQ-08 | [`astra/src/service.rs`](../../crates/astra/src/service.rs) | `public_route_methods_and_unimplemented_campaign_are_explicit` | non relue | à relire |
| SRS-PKI-021 | CTX-02 | [`astra-channel/src/lib.rs`](../../crates/astra-channel/src/lib.rs) | `both_ends_refuse_tls12_resumption_and_early_data`<br>`each_veth_reconnection_derives_its_own_session_keys`<br>`an_unpinned_identity_is_refused` | non relue | à relire |
| SRS-PKI-022 | SEQ-07 | [`orion-core/src/certificate_renewal.rs`](../../crates/orion-core/src/certificate_renewal.rs) | `session_posts_a_signed_request_and_polls_pending_grant_on_the_tunnel_routes`<br>`a_transport_is_chosen_explicitly_and_never_defaulted` | non relue | à relire |
| SRS-PKI-023 | CTX-02 | [`astra/src/service.rs`](../../crates/astra/src/service.rs) | `status_query_consumes_challenge_and_keeps_bad_proof_and_unknown_peer_coarse` | non relue | à relire |
| SRS-PKI-024 | DON-08 | [`astra/src/audit.rs`](../../crates/astra/src/audit.rs) | `loading_a_forked_chain_is_refused` | non relue | à relire |
| SRS-PKI-025 | MEC-07 | [`aether/src/key_negotiation/mod.rs`](../../crates/aether/src/key_negotiation/mod.rs) | `issuance_refuses_a_certificate_lasting_more_than_825_days`<br>`the_issuer_refuses_a_pq_leaf_longer_than_825_days_under_a_wider_ceiling`<br>`accept_refuses_leaves_longer_than_825_days_without_consuming` | non relue | à relire |
| SRS-PKI-026 | SEQ-08 | [`heliosd/src/key_negotiation/identity.rs`](../../crates/heliosd/src/key_negotiation/identity.rs) | `trust_bootstrap_accepts_only_the_ca_pq_issued_leaf`<br>`trust_bootstrap_rejects_a_ca_signed_leaf_for_a_different_gateway_key` | non relue | à relire |
| SRS-PKI-027 | CTX-03 | [`orion-core/src/certificate_renewal.rs`](../../crates/orion-core/src/certificate_renewal.rs) | **aucun** | aucune | non vérifiée |
| SRS-PKI-028 | MEC-14 | [`helios-provisioning/src/certificates.rs`](../../crates/helios-provisioning/src/certificates.rs) | `activated_next_generation_is_accepted_despite_old_pins`<br>`revoked_first_generation_cannot_use_admission_pins`<br>`admission_pins_work_without_a_registry_or_without_a_record` | non relue | **non conforme** (ECA-26) |
| SRS-PKI-029 | MEC-14 | [`heliosd/src/daemon.rs`](../../crates/heliosd/src/daemon.rs) | `only_a_missing_path_loads_as_no_registry` | non relue | à relire |
| SRS-PKI-030 | ETA-04 | [`astra/src/door/write.rs`](../../crates/astra/src/door/write.rs) | `a_publication_is_marked_before_the_relay`<br>`a_publication_whose_save_fails_is_not_relayed` | non relue | à relire |
| SRS-PKI-031 | ETA-04 | [`heliosd/src/key_negotiation/identity.rs`](../../crates/heliosd/src/key_negotiation/identity.rs) | `a_restart_selects_only_a_published_candidate_inside_the_overlap`<br>`startup_refuses_an_unpublished_candidate_at_activation_before_unsealing` | non relue | à relire |
| SRS-PKI-032 | MEC-14 | [`aether/src/certificates/window.rs`](../../crates/aether/src/certificates/window.rs) | `a_replayed_commit_is_idempotent_only_for_its_own_signed_document`<br>`a_replayed_revocation_epoch_is_a_conflict_and_an_older_one_a_rollback` | non relue | à relire |
| SRS-PKI-033 | MEC-14 | [`astra/src/registry.rs`](../../crates/astra/src/registry.rs) | `three_successive_ca_pq_transitions_never_hold_three_anchors`<br>`a_ca_rotation_keeps_both_anchors_until_the_end_of_its_overlap` | non relue | à relire |
| SRS-PKI-034 | MEC-15 | [`orion-core/src/trust_update.rs`](../../crates/orion-core/src/trust_update.rs) | `a_transaction_that_fails_leaves_the_live_state_untouched` | non relue | à relire |
| SRS-PKI-035 | MEC-14 | [`aether/src/certificates/revocation.rs`](../../crates/aether/src/certificates/revocation.rs) | `a_full_tombstone_list_refuses_rather_than_forgetting_a_revocation`<br>`an_expired_tombstone_makes_room_for_a_new_revocation` | non relue | à relire |
| SRS-PKI-036 | ETA-03 | [`helios-provisioning/src/certificates.rs`](../../crates/helios-provisioning/src/certificates.rs) | `a_commit_arriving_at_the_lease_deadline_is_refused` | non relue | à relire |
| SRS-PKI-037 | ETA-04 | [`heliosd/src/gateway_rotation.rs`](../../crates/heliosd/src/gateway_rotation.rs) | `a_rollback_is_refused_outside_an_overlap`<br>`a_gateway_rollback_is_persisted_and_dies_with_the_overlap_it_lives_in` | non relue | à relire |
| SRS-PKI-038 | SEQ-07 | [`orion-core/src/certificate_renewal.rs`](../../crates/orion-core/src/certificate_renewal.rs) | `a_verified_grant_persists_candidate_before_commit_and_commits_state_after_confirmation` | non relue | à relire |
| SRS-PKI-039 | SEQ-08 | [`aether/src/certificates/capability.rs`](../../crates/aether/src/certificates/capability.rs) | `a_token_confers_nothing_on_another_scope_manifest_vault_or_operation`<br>`a_window_longer_than_five_minutes_is_never_minted` | non relue | à relire |
| SRS-PKI-040 | MEC-09 | [`astra/src/service.rs`](../../crates/astra/src/service.rs) | `unknown_and_expired_operations_have_the_same_coarse_refusal_without_mutation`<br>`status_query_consumes_challenge_and_keeps_bad_proof_and_unknown_peer_coarse` | non relue | à relire |
| SRS-PKI-041 | DON-09 | [`astra-operator/src/vault.rs`](../../crates/astra-operator/src/vault.rs) | `each_slot_opens_the_vault_alone`<br>`one_slot_is_not_a_bootstrapped_authority`<br>`removing_a_slot_never_leaves_the_authority_alone` | non relue | à relire |
| SRS-PKI-042 | ETA-04 | [`aether/src/certificates/gateway.rs`](../../crates/aether/src/certificates/gateway.rs) | `an_aborted_epoch_is_never_reused` | non relue | à relire |
| SRS-PKI-043 | ETA-03 ETA-04 | [`aether/src/certificates/revocation.rs`](../../crates/aether/src/certificates/revocation.rs) | `revocation_dominates_staging_commit_and_promotion`<br>`revoked_first_generation_cannot_use_admission_pins` | relue | vérifiée |
| SRS-PKI-044 | ETA-03 ETA-04 | [`aether/src/certificates/revocation.rs`](../../crates/aether/src/certificates/revocation.rs) | `a_revocation_takes_effect_at_its_own_instant`<br>`a_future_revocation_is_held_and_applied_at_its_own_instant`<br>`a_revocation_with_a_retyped_expiry_or_future_effect_is_refused_atomically` | non relue | **non conforme** (ECA-35) |
| SRS-PKI-045 | SEQ-08 | [`astra/src/door/mod.rs`](../../crates/astra/src/door/mod.rs) | `an_opening_needs_its_text` | non relue | à relire |
| SRS-PKI-046 | SEQ-08 | [`astra/src/door/mod.rs`](../../crates/astra/src/door/mod.rs) | `public_route_methods_and_unimplemented_campaign_are_explicit` | non relue | à relire |
| SRS-PKI-047 | DON-08 | [`astra/src/audit.rs`](../../crates/astra/src/audit.rs) | `a_truncated_chain_is_only_caught_by_the_recorded_head`<br>`a_witness_absent_from_the_chain_is_a_fork` | non relue | à relire |
| SRS-PKI-048 | MEC-07 | [`aether/src/key_negotiation/mod.rs`](../../crates/aether/src/key_negotiation/mod.rs) | **aucun** | aucune | **non conforme** (ECA-04) |
| SRS-PKI-049 | SEQ-07 | [`heliosd/src/key_negotiation/protocol.rs`](../../crates/heliosd/src/key_negotiation/protocol.rs) | `an_expired_active_leaf_cannot_prove_continuity` | non relue | à relire |
| SRS-PKI-050 | MEC-15 | [`orion-core/src/trust_update.rs`](../../crates/orion-core/src/trust_update.rs) | `a_transaction_built_for_another_local_state_is_refused_at_once` | non relue | à relire |
| SRS-PKI-051 | MEC-14 | [`aether/src/certificates/revocation.rs`](../../crates/aether/src/certificates/revocation.rs) | `a_full_tombstone_list_refuses_rather_than_forgetting_a_revocation`<br>`an_expired_tombstone_makes_room_for_a_new_revocation` | non relue | à relire |
| SRS-PKI-052 | ETA-04 | [`heliosd/src/gateway_rotation.rs`](../../crates/heliosd/src/gateway_rotation.rs) | `service_rollback_reads_the_overlap_without_lowering_any_counter` | non relue | à relire |
| SRS-PKI-053 | SEQ-07 | [`orion-core/src/certificate_renewal.rs`](../../crates/orion-core/src/certificate_renewal.rs) | `a_verified_grant_persists_candidate_before_commit_and_commits_state_after_confirmation` | non relue | à relire |

### SEC — Secrets au repos et en mémoire

| Exigence | Conception | Code | Tests | Couverture | Verdict |
| --- | --- | --- | --- | --- | --- |
| SRS-SEC-001 | DON-13 MEC-03 | [`aether-vault/src/lib.rs`](../../crates/aether-vault/src/lib.rs) | `no_psk_reaches_the_file_in_the_clear`<br>`raising_a_floor_writes_no_plaintext_file` | non relue | à relire |
| SRS-SEC-002 | MEC-03 | [`aether-vault/src/lib.rs`](../../crates/aether-vault/src/lib.rs) | `flipping_any_byte_is_refused`<br>`every_truncation_is_refused_without_panicking`<br>`a_blob_of_another_object_is_refused` | non relue | à relire |
| SRS-SEC-003 | MEC-03 | [`aether-vault/src/lib.rs`](../../crates/aether-vault/src/lib.rs) | `a_sparse_file_over_the_bound_is_refused_without_reading_it` | non relue | à relire |
| SRS-SEC-004 | DON-13 | [`orion-core/src/protected_root.rs`](../../crates/orion-core/src/protected_root.rs) | `only_hardware_non_exportable_keys_at_the_rsa_floor_are_accepted` | non relue | à relire |
| SRS-SEC-005 | DON-10 | [`orion-core/src/identity_store.rs`](../../crates/orion-core/src/identity_store.rs) | `sealing_fails_loudly_where_no_protected_store_exists` | non relue | à relire |
| SRS-SEC-006 | DON-13 | [`orion-core/src/vault/nomad.rs`](../../crates/orion-core/src/vault/nomad.rs) | `a_nomad_manifest_needs_both_the_root_and_the_passphrase` | non relue | à relire |
| SRS-SEC-007 | DON-14 | [`aether/src/private_file.rs`](../../crates/aether/src/private_file.rs) | `atomic_write_replaces_complete_content_without_leaving_a_temporary_file` | non relue | à relire |
| SRS-SEC-008 | MEC-09 | [`aether/src/secret.rs`](../../crates/aether/src/secret.rs) | `debug_reveals_neither_the_value_nor_its_length`<br>`the_debug_of_a_running_configuration_reveals_no_secret`<br>`a_command_debug_reveals_neither_the_gateway_key_nor_a_psk` | non relue | **non conforme** (ECA-30) |
| SRS-SEC-009 | DON-05 | [`aether/src/locked.rs`](../../crates/aether/src/locked.rs) | `a_shorter_value_wipes_the_previous_tail` | non relue | **non conforme** (ECA-31) |
| SRS-SEC-010 | DON-06 | [`aether/src/config.rs`](../../crates/aether/src/config.rs) | `production_save_excludes_runtime_secrets_and_development_keeps_only_identity` | non relue | à relire |
| SRS-SEC-011 | PRO-01 | [`deploy/systemd/heliosd.service`](../../deploy/systemd/heliosd.service) | sans objet | — | à jouer sur cible |
| SRS-SEC-012 | DON-08 MEC-07 | [`astra/src/door/issuer.rs`](../../crates/astra/src/door/issuer.rs) | sans objet | — | **non conforme** (ECA-09) |
| SRS-SEC-013 | CTX-02 | [`heliosd/src/astra_channel.rs`](../../crates/heliosd/src/astra_channel.rs) | `stored_channel_debug_redacts_private_keys_without_changing_json` | non relue | à relire |
| SRS-SEC-014 | MEC-16 | [`aether/src/file_lock.rs`](../../crates/aether/src/file_lock.rs) | `peer_add_waits_for_the_writer_that_holds_the_file`<br>`concurrent_removals_do_not_lose_each_other` | non relue | **non conforme** (ECA-33) |
| SRS-SEC-015 | MEC-17 | [`heliosd/src/static_psk.rs`](../../crates/heliosd/src/static_psk.rs) | `an_unread_table_leaves_no_peer_posed_without_a_psk`<br>`an_adoption_of_a_locked_table_still_fills_every_peer` | non relue | à relire |
| SRS-SEC-016 | MEC-17 | [`heliosd/src/static_psk.rs`](../../crates/heliosd/src/static_psk.rs)<br>[`heliosd/src/gateway_key.rs`](../../crates/heliosd/src/gateway_key.rs) | `a_rotation_stopped_halfway_is_settled_at_the_next_start`<br>`a_refused_identity_seal_leaves_the_table_under_the_old_identity` | non relue | à relire |
| SRS-SEC-017 | MEC-17 | [`aether/src/config.rs`](../../crates/aether/src/config.rs) | `a_redacted_save_keeps_the_psk_the_file_still_holds` | non relue | à relire |
| SRS-SEC-018 | MEC-09 | [`aether/src/config.rs`](../../crates/aether/src/config.rs) | `a_parse_error_gives_its_position_and_never_quotes_the_file`<br>`a_parse_error_never_carries_a_misplaced_secret` | non relue | à relire |
| SRS-SEC-019 | DON-13 | [`orion-core/src/protected_root.rs`](../../crates/orion-core/src/protected_root.rs) | `the_posture_separates_a_missing_tpm_from_a_waived_one` | non relue | à relire |
| SRS-SEC-020 | DON-14 | [`aether/src/private_file.rs`](../../crates/aether/src/private_file.rs) | `a_configuration_is_born_unreadable_by_others`<br>`a_rewrite_does_not_widen_the_mode` | non relue | à relire |
| SRS-SEC-021 | CTX-02 | [`heliosd/src/astra_channel.rs`](../../crates/heliosd/src/astra_channel.rs) | **aucun** | aucune | non vérifiée |
| SRS-SEC-022 | MEC-16 | [`aether/src/file_lock.rs`](../../crates/aether/src/file_lock.rs) | `a_held_lock_is_refused_after_the_bound_and_free_once_released`<br>`a_floor_raise_is_refused_while_another_writer_keeps_the_file` | non relue | à relire |

### TPM — Démarrage mesuré et récupération

| Exigence | Conception | Code | Tests | Couverture | Verdict |
| --- | --- | --- | --- | --- | --- |
| SRS-TPM-001 | ETA-05 | [`helios-tpm/src/boot_controller.rs`](../../crates/helios-tpm/src/boot_controller.rs) | `provisioning_then_nominal_unseal` | non relue | à relire |
| SRS-TPM-002 | ETA-05 | [`helios-tpm/src/boot_controller.rs`](../../crates/helios-tpm/src/boot_controller.rs) | `changed_pcrs_without_ticket_are_rejected` | non relue | à relire |
| SRS-TPM-003 | ETA-05 | [`helios-tpm/src/reseal_ticket.rs`](../../crates/helios-tpm/src/reseal_ticket.rs) | `missing_ml_dsa_signature_is_rejected`<br>`invalid_ed25519_signature_is_rejected` | non relue | à relire |
| SRS-TPM-004 | ETA-05 DON-12 | [`helios-tpm/src/anti_rollback.rs`](../../crates/helios-tpm/src/anti_rollback.rs) | `consume_accepts_only_the_current_value`<br>`the_counter_is_consumed_before_the_new_secret_is_sealed`<br>`replayed_ticket_is_rejected` | non relue | à relire |
| SRS-TPM-005 | ETA-05 | [`helios-tpm/src/boot_controller.rs`](../../crates/helios-tpm/src/boot_controller.rs) | `a_counter_that_cannot_be_created_refuses_the_ticket_but_boot_continues_nominally` | non relue | à relire |
| SRS-TPM-006 | ETA-05 | [`helios-tpm/src/update_window.rs`](../../crates/helios-tpm/src/update_window.rs) | `only_a_nominal_unseal_may_arm_a_window` | non relue | à relire |
| SRS-TPM-007 | PRO-06 | [`helios-tpm/src/boot_controller.rs`](../../crates/helios-tpm/src/boot_controller.rs) | `expiry_revokes_the_nv_payload_without_unsealing_it`<br>`a_nominal_unseal_revokes_a_window_left_armed` | non relue | à relire |
| SRS-TPM-008 | ETA-05 DON-14 | [`helios-tpm/src/boot_controller.rs`](../../crates/helios-tpm/src/boot_controller.rs) | `a_window_carries_the_same_secret_across_a_pcr_change` | non relue | à relire |
| SRS-TPM-009 | ETA-05 | [`helios-tpm/src/boot_controller.rs`](../../crates/helios-tpm/src/boot_controller.rs) | `a_post_reseal_revocation_failure_never_falls_through_to_a_ticket`<br>`a_window_read_connection_failure_preserves_the_ticket_and_identity` | non relue | à relire |
| SRS-TPM-010 | DON-02 | [`helios-escrow/src/lib.rs`](../../crates/helios-escrow/src/lib.rs) | `the_escrow_is_written_and_only_the_operator_can_open_it` | non relue | à relire |
| SRS-TPM-011 | ETA-05 | [`helios-tpm/src/reseal_ticket.rs`](../../crates/helios-tpm/src/reseal_ticket.rs) | `old_v1_format_refused_without_fallback`<br>`a_v2_reseal_signature_does_not_verify_as_v3` | non relue | à relire |
| SRS-TPM-012 | ETA-05 | [`helios-tpm/src/reseal_ticket.rs`](../../crates/helios-tpm/src/reseal_ticket.rs) | `a_ticket_for_another_sealed_blob_is_refused` | non relue | à relire |
| SRS-TPM-013 | ETA-05 DON-12 | [`helios-tpm/src/anti_rollback.rs`](../../crates/helios-tpm/src/anti_rollback.rs) | `the_counter_is_consumed_before_the_new_secret_is_sealed`<br>`replayed_ticket_is_rejected` | non relue | à relire |
| SRS-TPM-014 | ETA-05 | [`helios-tpm/src/boot_controller.rs`](../../crates/helios-tpm/src/boot_controller.rs) | `a_counter_that_cannot_be_created_refuses_the_ticket_but_boot_continues_nominally` | non relue | à relire |
| SRS-TPM-015 | ETA-05 | [`helios-tpm/src/update_window.rs`](../../crates/helios-tpm/src/update_window.rs) | `a_spent_window_stays_spent_even_if_the_marker_is_restored` | non relue | à relire |
| SRS-TPM-016 | ETA-05 | [`helios-tpm/src/update_window.rs`](../../crates/helios-tpm/src/update_window.rs) | `a_firmware_change_closes_the_window` | non relue | à relire |
| SRS-TPM-017 | ETA-05 | [`helios-tpm/src/boot_controller.rs`](../../crates/helios-tpm/src/boot_controller.rs) | `a_post_reseal_revocation_failure_never_falls_through_to_a_ticket`<br>`a_window_read_connection_failure_preserves_the_ticket_and_identity` | non relue | à relire |
| SRS-TPM-018 | ETA-05 | [`helios-tpm/src/boot_controller.rs`](../../crates/helios-tpm/src/boot_controller.rs) | `missing_blob_in_field_is_rejected` | non relue | à relire |

### UPD — Livraison et mises à jour

| Exigence | Conception | Code | Tests | Couverture | Verdict |
| --- | --- | --- | --- | --- | --- |
| SRS-UPD-001 | MEC-04 | [`aether/src/sig.rs`](../../crates/aether/src/sig.rs) | `both_valid_signatures_are_required`<br>`a_known_but_invalid_signature_is_a_rejection` | non relue | à relire |
| SRS-UPD-002 | MEC-04 | [`aether/src/sig.rs`](../../crates/aether/src/sig.rs) | `domain_and_format_version_are_part_of_the_signature`<br>`unknown_epoch_and_epoch_rewriting_are_rejected` | non relue | à relire |
| SRS-UPD-003 | MEC-04 | [`aether/build.rs`](../../crates/aether/build.rs) | sans objet | — | à inspecter |
| SRS-UPD-004 | SEQ-09 | [`helios-update/src/lib.rs`](../../crates/helios-update/src/lib.rs) | `strict_anti_rollback`<br>`an_already_confirmed_sequence_is_rejected` | non relue | à relire |
| SRS-UPD-005 | SEQ-09 | [`helios-update/src/bundle.rs`](../../crates/helios-update/src/bundle.rs) | `an_altered_file_is_rejected`<br>`an_extra_file_is_rejected`<br>`a_missing_file_is_rejected`<br>`a_symbolic_link_is_rejected`<br>`a_file_without_a_known_destination_rejects_the_whole_bundle` | non relue | à relire |
| SRS-UPD-006 | PRO-02 SEQ-09 | [`tools/helios-installer/src/main.rs`](../../tools/helios-installer/src/main.rs) | `install_pending_refuses_an_unstaged_release_before_consuming_the_request` | non relue | à relire |
| SRS-UPD-007 | SEQ-09 | [`tools/helios-installer/src/main.rs`](../../tools/helios-installer/src/main.rs) | `current_link_switches_and_reverts_atomically` | non relue | à relire |
| SRS-UPD-008 | SEQ-09 | [`helios-update/src/lib.rs`](../../crates/helios-update/src/lib.rs) | `staging_bounds_and_verifies_every_byte` | partielle | partielle |
| SRS-UPD-009 | SEQ-09 | [`helios-update/src/bundle.rs`](../../crates/helios-update/src/bundle.rs) | `an_existing_configuration_is_never_overwritten` | non relue | à relire |
| SRS-UPD-010 | SEQ-09 | [`helios-update/src/lib.rs`](../../crates/helios-update/src/lib.rs) | `a_bundle_from_another_channel_is_rejected` | non relue | à relire |
| SRS-UPD-011 | CTX-02 | [`tools/helios-publisher/src/main.rs`](../../tools/helios-publisher/src/main.rs) | sans objet | — | à inspecter |
| SRS-UPD-012 | CMP-22 | [`tools/xtask/src/verify.rs`](../../tools/xtask/src/verify.rs) | `identical_lists_have_no_difference`<br>`differences_are_named`<br>`unsigned_bundle_is_refused_before_building` | non relue | à relire |
| SRS-UPD-013 | SEQ-09 | [`helios-update/src/lib.rs`](../../crates/helios-update/src/lib.rs) | **aucun** | aucune | non vérifiée |
| SRS-UPD-014 | CMP-22 | [`tools/xtask/src/main.rs`](../../tools/xtask/src/main.rs) | `signed_msi_preflight_requires_the_authenticode_certificate` | non relue | à relire |
| SRS-UPD-015 | PRO-02 SEQ-09 | [`tools/helios-installer/src/main.rs`](../../tools/helios-installer/src/main.rs) | sans objet | — | à inspecter |
| SRS-UPD-016 | SEQ-09 | [`tools/helios-installer/src/main.rs`](../../tools/helios-installer/src/main.rs) | `install_pending_restores_the_old_release_when_the_new_service_cannot_restart`<br>`current_link_switches_and_reverts_atomically` | non relue | à relire |
| SRS-UPD-017 | SEQ-09 | [`helios-update/src/lib.rs`](../../crates/helios-update/src/lib.rs) | **aucun** | aucune | non vérifiée |
| SRS-UPD-018 | CTX-02 | [`tools/helios-publisher/src/main.rs`](../../tools/helios-publisher/src/main.rs) | sans objet | — | à inspecter |
| SRS-UPD-019 | SEQ-09 | [`helios-update/src/lib.rs`](../../crates/helios-update/src/lib.rs) | **aucun** | aucune | non vérifiée |
| SRS-UPD-020 | CMP-22 | [`tools/xtask/src/main.rs`](../../tools/xtask/src/main.rs) | `signed_msi_preflight_requires_the_timestamp_url` | non relue | à relire |

### API — Administration et autorisation

| Exigence | Conception | Code | Tests | Couverture | Verdict |
| --- | --- | --- | --- | --- | --- |
| SRS-API-001 | MEC-05 | [`aether/src/config.rs`](../../crates/aether/src/config.rs) | `the_api_listens_on_the_tunnel_address` | non relue | à relire |
| SRS-API-002 | MEC-05 | [`helios-api/src/auth.rs`](../../crates/helios-api/src/auth.rs) | `spoofed_proxy_headers_cannot_authorize_an_admin_mutation`<br>`ties_the_vip_to_the_wireguard_key` | non relue | à relire |
| SRS-API-003 | MEC-05 | [`helios-api/src/auth.rs`](../../crates/helios-api/src/auth.rs) | `an_ambiguous_vip_resolves_to_nobody`<br>`unknown_peer_and_real_loopback_are_refused` | non relue | à relire |
| SRS-API-004 | CTX-02 | [`helios-api/src/lib.rs`](../../crates/helios-api/src/lib.rs) | `every_state_read_requires_an_admin_peer`<br>`every_admin_mutation_requires_an_admin_peer_a_known_source_and_a_matching_origin` | non relue | à relire |
| SRS-API-005 | CTX-02 | [`helios-api/src/lib.rs`](../../crates/helios-api/src/lib.rs) | `client_dns_is_refused_to_an_unknown_source`<br>`orion_cannot_relay_astra_stage_authorizations` | non relue | à relire |
| SRS-API-006 | CTX-02 | [`helios-api/src/lib.rs`](../../crates/helios-api/src/lib.rs) | `mutations_refuse_form_posts_and_posts_without_json_type` | partielle | partielle |
| SRS-API-007 | CTX-02 | [`helios-api/src/auth.rs`](../../crates/helios-api/src/auth.rs) | `browser_origins_require_the_exact_host_and_port`<br>`cross_origin_json_mutation_is_refused_without_cors` | non relue | à relire |
| SRS-API-008 | CTX-02 | [`helios-api/src/local.rs`](../../crates/helios-api/src/local.rs) | `the_local_socket_admits_by_kernel_credentials_only`<br>`root_and_admin_group_members_only` | non relue | à relire |
| SRS-API-009 | SEQ-10 | [`helios-api/src/lib.rs`](../../crates/helios-api/src/lib.rs) | `a_config_reload_with_an_invalid_firewall_address_is_refused` | non relue | **non conforme** (ECA-30) |
| SRS-API-010 | SEQ-06 | [`helios-api/src/provision.rs`](../../crates/helios-api/src/provision.rs) | `a_peer_negotiating_with_v5_is_refused_and_nothing_is_installed` | non relue | à relire |
| SRS-API-011 | CTX-02 | [`helios-api/src/lib.rs`](../../crates/helios-api/src/lib.rs) | `vault_copy_route_refuses_a_non_admin_and_an_oversized_body`<br>`operator_results_use_the_operator_body_bound`<br>`renewal_request_rejects_oversized_and_malformed_bodies_before_relaying`<br>`an_oversized_open_is_refused_before_the_relay`<br>`speedtest_upload_accepts_a_bounded_binary_body_only_for_a_peer` | non relue | à relire |
| SRS-API-012 | MEC-05 | [`aether/src/config.rs`](../../crates/aether/src/config.rs) | `falls_back_to_loopback_without_a_gateway`<br>`an_unconfigured_gateway_keeps_real_service_addresses_on_loopback` | non relue | à relire |

### ORI — Client Orion

| Exigence | Conception | Code | Tests | Couverture | Verdict |
| --- | --- | --- | --- | --- | --- |
| SRS-ORI-001 | SEQ-11 | [`orion-core/src/backend/controller.rs`](../../crates/orion-core/src/backend/controller.rs) | `only_explicit_disconnection_unmounts`<br>`adapter_stays_mounted_after_failure`<br>`failed_handshake_keeps_the_adapter_until_explicit_disconnect` | non relue | **non conforme** (ECA-36) |
| SRS-ORI-002 | SEQ-11 | [`orion-core/src/config.rs`](../../crates/orion-core/src/config.rs) | `the_default_full_tunnel_captures_both_families` | relue | à jouer sur cible |
| SRS-ORI-003 | SEQ-11 | [`orion-core/src/backend/wireguard.rs`](../../crates/orion-core/src/backend/wireguard.rs) | `a_route_the_kernel_refused_is_a_gap`<br>`a_missing_address_reaches_the_screen_as_a_warning_naming_it` | non relue | à relire |
| SRS-ORI-004 | MEC-02 | [`orion-core/src/backend/mod.rs`](../../crates/orion-core/src/backend/mod.rs) | **aucun** | aucune | non vérifiée |
| SRS-ORI-005 | PRO-04 PRO-07 | [`apps/orion/src-tauri/src/engine_launch.rs`](../../apps/orion/src-tauri/src/engine_launch.rs) | sans objet | — | à jouer sur cible |
| SRS-ORI-006 | PRO-07 | [`orion-engine/src/pipe.rs`](../../crates/orion-engine/src/pipe.rs) | `another_pid_is_refused`<br>`another_image_is_refused`<br>`a_reused_pid_is_refused` | non relue | à relire |
| SRS-ORI-007 | PRO-05 | [`orion-engine/src/view.rs`](../../crates/orion-engine/src/view.rs) | `profile_view_redacts_secret_values_but_preserves_presence_and_public_identity`<br>`get_config_through_the_client_redacts_the_private_key`<br>`no_frame_carries_a_passphrase` | non relue | à relire |
| SRS-ORI-008 | CMP-17 | [`orion-core/src/config.rs`](../../crates/orion-core/src/config.rs) | `a_classic_profile_carrying_a_negotiation_block_is_refused`<br>`a_declared_kind_that_contradicts_the_document_is_refused` | non relue | à relire |
| SRS-ORI-009 | CMP-17 | [`orion-core/src/config.rs`](../../crates/orion-core/src/config.rs) | `a_helios_profile_that_lost_its_block_is_refused_not_downgraded` | non relue | à relire |
| SRS-ORI-010 | CMP-17 | [`orion-core/src/profile_import.rs`](../../crates/orion-core/src/profile_import.rs) | `refuses_unknown_json_or_unexpected_field`<br>`refuses_multiple_peers`<br>`all_faulty_fields_are_reported_in_one_pass` | non relue | à relire |
| SRS-ORI-011 | MEC-10 | [`orion-core/src/dns.rs`](../../crates/orion-core/src/dns.rs) | `a_helios_profile_takes_the_gateway_proposal`<br>`a_profile_dns_is_custom_for_helios_and_profile_for_classic` | non relue | à relire |
| SRS-ORI-012 | MEC-10 | [`orion-core/src/dns.rs`](../../crates/orion-core/src/dns.rs) | `an_empty_gateway_proposal_declines`<br>`an_empty_proposal_clears_even_a_custom_choice` | non relue | à relire |
| SRS-ORI-013 | MEC-06 | [`orion-core/src/backend/controller.rs`](../../crates/orion-core/src/backend/controller.rs) | `a_profile_with_another_address_is_reported_stale`<br>`a_profile_with_another_ipv6_address_is_reported_stale` | non relue | à relire |
| SRS-ORI-014 | SEQ-11 | [`orion-engine/src/service/nomad.rs`](../../crates/orion-engine/src/service/nomad.rs) | `each_event_closes_a_nomad_tunnel_and_locks`<br>`translate_maps_each_notification` | non relue | à relire |
| SRS-ORI-015 | CMP-19 | [`apps/orion/src-tauri/src/headless.rs`](../../apps/orion/src-tauri/src/headless.rs) | sans objet | — | à inspecter |
| SRS-ORI-016 | CMP-19 | [`apps/orion/src-tauri/src/operator/mod.rs`](../../apps/orion/src-tauri/src/operator/mod.rs) | sans objet | — | à inspecter |
| SRS-ORI-017 | PRO-04 PRO-07 | [`apps/orion/src-tauri/src/engine_launch.rs`](../../apps/orion/src-tauri/src/engine_launch.rs) | sans objet | — | à jouer sur cible |
| SRS-ORI-018 | CMP-17 | [`orion-core/src/config.rs`](../../crates/orion-core/src/config.rs) | `saving_a_profile_never_lowers_the_key_negotiation_floor` | non relue | à relire |
| SRS-ORI-019 | CMP-17 | [`orion-core/src/profile_import.rs`](../../crates/orion-core/src/profile_import.rs) | **aucun** | aucune | non vérifiée |
| SRS-ORI-020 | MEC-10 | [`orion-core/src/dns.rs`](../../crates/orion-core/src/dns.rs) | `a_dns_failure_does_not_fail_up` | non relue | à relire |
| SRS-ORI-021 | MEC-10 | [`orion-core/src/dns.rs`](../../crates/orion-core/src/dns.rs) | `an_empty_gateway_proposal_declines` | non relue | à relire |
| SRS-ORI-022 | SEQ-11 | [`orion-engine/src/service/nomad.rs`](../../crates/orion-engine/src/service/nomad.rs) | `each_event_closes_a_nomad_tunnel_and_locks` | relue | à jouer sur cible |

### OPS — Exploitation et observabilité

| Exigence | Conception | Code | Tests | Couverture | Verdict |
| --- | --- | --- | --- | --- | --- |
| SRS-OPS-001 | MEC-09 | [`heliosd/src/key_negotiation/server.rs`](../../crates/heliosd/src/key_negotiation/server.rs) | **aucun** | aucune | non vérifiée |
| SRS-OPS-002 | SEQ-01 | [`heliosd/src/orchestrator/mod.rs`](../../crates/heliosd/src/orchestrator/mod.rs) | `readiness_marker_reports_real_dry_run_and_maintenance_modes`<br>`status_exposes_an_unavailable_ipv6_with_its_reason` | non relue | **non conforme** (ECA-33) |
| SRS-OPS-003 | CMP-12 | [`helios-api/src/routes/peers.rs`](../../crates/helios-api/src/routes/peers.rs) | `status_exposes_useful_data_without_the_psk` | non relue | à relire |
| SRS-OPS-004 | PRO-01 | [`deploy/systemd/heliosd.service`](../../deploy/systemd/heliosd.service) | sans objet | — | à jouer sur cible |
| SRS-OPS-005 | PRO-03 | [`deploy/astra/compose.yaml`](../../deploy/astra/compose.yaml) | sans objet | — | à jouer sur cible |
| SRS-OPS-006 | PRO-01 | [`deploy/systemd/helios-log-prune.service`](../../deploy/systemd/helios-log-prune.service) | sans objet | — | à inspecter |
| SRS-OPS-007 | CMP-12 | [`helios-api/src/speedtest.rs`](../../crates/helios-api/src/speedtest.rs) | `speedtest_upload_accepts_a_bounded_binary_body_only_for_a_peer`<br>`udp_rejects_unknown_sources_even_for_ping_and_hello` | non relue | à relire |
| SRS-OPS-008 | SEQ-08 | [`heliosd/src/key_negotiation/identity.rs`](../../crates/heliosd/src/key_negotiation/identity.rs) | `an_expired_rollback_says_a_restart_is_due_rather_than_going_quiet` | non relue | à relire |
| SRS-OPS-009 | MEC-09 | [`heliosd/src/key_negotiation/server.rs`](../../crates/heliosd/src/key_negotiation/server.rs) | **aucun** | aucune | non vérifiée |
| SRS-OPS-010 | MEC-09 | [`heliosd/src/key_negotiation/server.rs`](../../crates/heliosd/src/key_negotiation/server.rs) | `the_journal_line_names_the_byte_ceiling_and_the_silence`<br>`reclaim_reasons_are_typed` | non relue | à relire |
| SRS-OPS-011 | PRO-01 | [`deploy/systemd/helios-log-prune.service`](../../deploy/systemd/helios-log-prune.service) | sans objet | — | à inspecter |
| SRS-OPS-012 | CMP-12 | [`helios-api/src/speedtest.rs`](../../crates/helios-api/src/speedtest.rs) | **aucun** | aucune | non vérifiée |
| SRS-OPS-013 | CMP-12 | [`helios-api/src/speedtest.rs`](../../crates/helios-api/src/speedtest.rs) | **aucun** | aucune | non vérifiée |
| SRS-OPS-014 | CMP-12 | [`helios-api/src/speedtest.rs`](../../crates/helios-api/src/speedtest.rs) | `unstarted_udp_reservations_are_bounded_and_do_not_accept_finish` | non relue | à relire |

## 5. Exigences sans test repéré

| Exigence | Titre | Test à écrire |
| --- | --- | --- |
| SRS-ADM-024 | Keepalive nul | charger un pair négocié avec un keepalive nul ; le code le refuse |
| SRS-NEG-023 | Certificat visé | présenter un autre certificat valide de la même gateway |
| SRS-NEG-027 | Défi périmé | confirmer après PAR-11 |
| SRS-NEG-030 | Quota par identité | neuf négociations d'une identité depuis plusieurs sources |
| SRS-NEG-031 | Plafond de connexions | ouvrir une connexion de plus que PAR-14 |
| SRS-NEG-037 | Ni reprise ni données anticipées | tenter une reprise de session et des données anticipées ; le code les désactive |
| SRS-OPS-001 | Refus expliqué | lire la ligne de journal d'un refus |
| SRS-OPS-009 | Plancher journalisé | lire la ligne de journal d'un commit |
| SRS-OPS-012 | Durée d'un test | demander un test plus long que PAR-50 à la gateway |
| SRS-OPS-013 | Flux TCP bornés | ouvrir un flux TCP de plus que PAR-51 |
| SRS-ORI-004 | Pas de repli simulé | démarrer un Orion livré sans backend réel |
| SRS-ORI-019 | Validation avant enregistrement | importer, puis fermer l'aperçu sans valider |
| SRS-PKI-027 | Tunnel sans Astra | un tunnel monté avec Astra arrêtée |
| SRS-PKI-048 | Durée à la vérification | présenter un certificat signé de plus de 825 jours ; aujourd'hui accepté |
| SRS-PSK-020 | Libération dans le tunnel | envoyer une libération sur le port public |
| SRS-SEC-021 | Canal d'Astra sans pouvoir | présenter un objet non signé sur le canal privé |
| SRS-UPD-013 | Taille du binaire | annoncer puis envoyer un binaire plus gros que PAR-33 |
| SRS-UPD-017 | Bonne architecture | présenter un binaire d'une autre architecture ; le code le refuse |
| SRS-UPD-019 | Taille d'un fragment | envoyer un fragment plus gros que PAR-34 ; le code le refuse |

## 6. Couverture partielle

| Exigence | Titre | Non couvert |
| --- | --- | --- |
| SRS-API-006 | JSON obligatoire | une seule route est essayée |
| SRS-NEG-012 | Taille d'un message | une trame trop grande n'est pas présentée |
| SRS-NEG-013 | Erreurs publiques | un seul des trois codes est observé |
| SRS-PSK-007 | Plancher durable | la synchronisation sur disque avant la signature n'est pas observée |
| SRS-PSK-008 | Plancher monotone | ni l'API ni le rechargement à chaud ne sont essayés |
| SRS-PSK-013 | Fin de vie par l'âge | le délai de détection n'est pas mesuré |
| SRS-PSK-014 | Horloge manipulée | le recul d'horloge n'est pas essayé |
| SRS-PSK-025 | Ancien PSK détruit | la destruction de l'ancien PSK n'est pas observée |
| SRS-TUN-006 | Démarrage en échec | une seule étape de démarrage est mise en échec : la configuration illisible |
| SRS-TUN-009 | Pas de repli simulé | l'absence de backend n'est pas provoquée ; seul un démarrage réel avec configuration illisible l'est |
| SRS-TUN-017 | Retour à l'attente | la transition est testée, pas le délai entre l'expiration et la transition |
| SRS-UPD-008 | Confirmation nommée | une confirmation absente n'est pas essayée |

## 7. Invariants verrouillés de la stratégie de test

Les quatorze invariants de [TESTING](../testing/TESTING.md) sont tous repris :

| Invariant | Exigence | Invariant | Exigence |
| --- | --- | --- | --- |
| 1 | SRS-TUN-003 | 8 | SRS-API-006 |
| 2 | SRS-TUN-001, SRS-TUN-007 | 9 | SRS-UPD-001, SRS-UPD-002 |
| 3 | SRS-TUN-009 | 10 | SRS-UPD-003 |
| 4 | SRS-FW-002 | 11 | SRS-TPM-011 |
| 5 | SRS-ORI-001 | 12 | SRS-API-002, SRS-API-004 |
| 6 | SRS-ORI-004 | 13 | SRS-UPD-004 |
| 7 | SRS-SEC-008 | 14 | SRS-UPD-016 |
