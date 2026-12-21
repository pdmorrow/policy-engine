# Copyright (c) Peter Morrow

"""
MAC address matching tests for policy-engine.

The policy-engine supports 7-tuple rules: src_ip/prefix, dst_ip/prefix,
sport, dport, protocol, src_mac, dst_mac.  MAC fields use a sidecar map
(mac_rules / tc_mac_rules) so the l4_rule struct stays at 96 bytes.

Tests cover:
  Rule management
  - MAC rule is accepted and appears in the rule list with correct MACs
  - All-zeros MAC is rejected (use None/omit for wildcard)
  - Invalid MAC format is rejected

  Ingress (XDP) traffic matching
  - DROP rule matching client's src MAC drops inbound traffic
  - DROP rule on wrong src MAC does not drop traffic
  - DROP rule matching server's dst MAC drops inbound traffic

  Egress (TC) traffic matching
  - DROP rule matching server's src MAC drops outbound traffic
  - DROP rule on wrong src MAC does not drop outbound traffic
  - DROP rule matching client's dst MAC drops outbound traffic

  Combined src+dst MAC matching
  - Rule requires both src and dst MAC to match — only fires when both match

  Fallthrough
  - A more specific rule whose MAC doesn't match doesn't shadow a broader rule

  Verdict cache
  - Frames from another MAC on the same 5-tuple don't reuse a verdict cached
    for the first MAC (fall-through PASS, allow-listed MAC PASS, egress)
  - Nor do they reuse an SNI verdict a MAC rule took part in: they are decided
    for their own MAC, and dropped if SNI rules apply (ingress, egress)
"""

import logging
import time

from netsim.testkit.nping_utils import send_tcp_syn
from policy_engine_client.engine.cli.client import AddRuleOptions, PolicyAction

logger = logging.getLogger(__name__)


class TestMacRuleManagement:
    """Tests that MAC rules are accepted, listed, and validated correctly."""

    def test_add_rule_with_src_mac_succeeds(
        self,
        policy_client,
        attached_ingress,
        clean_ingress_rules,
        client_mac,
    ):
        """Adding an ingress rule with src_mac should succeed."""
        options = AddRuleOptions(
            interface=attached_ingress,
            actions=[("drop", 0)],
            src_mac=client_mac,
        )
        result = policy_client.add_rule(options, direction="ingress")
        assert result.success, f"Rule with src_mac should succeed: {result.message}"

    def test_add_rule_with_dst_mac_succeeds(
        self,
        policy_client,
        attached_ingress,
        clean_ingress_rules,
        server_mac,
    ):
        """Adding an ingress rule with dst_mac should succeed."""
        options = AddRuleOptions(
            interface=attached_ingress,
            actions=[("drop", 0)],
            dst_mac=server_mac,
        )
        result = policy_client.add_rule(options, direction="ingress")
        assert result.success, f"Rule with dst_mac should succeed: {result.message}"

    def test_add_rule_with_both_macs_succeeds(
        self,
        policy_client,
        attached_ingress,
        clean_ingress_rules,
        client_mac,
        server_mac,
    ):
        """Adding a rule with both src_mac and dst_mac should succeed."""
        options = AddRuleOptions(
            interface=attached_ingress,
            actions=[("log", 0)],
            src_mac=client_mac,
            dst_mac=server_mac,
        )
        result = policy_client.add_rule(options, direction="ingress")
        assert result.success, f"Rule with src+dst MAC should succeed: {result.message}"

    def test_mac_rule_appears_in_list(
        self,
        policy_client,
        attached_ingress,
        clean_ingress_rules,
        client_mac,
        server_mac,
    ):
        """A MAC rule should appear in the rule list with correct MAC fields."""
        rule_id = 98001
        options = AddRuleOptions(
            interface=attached_ingress,
            actions=[("log", 0)],
            rule_id=rule_id,
            src_mac=client_mac,
            dst_mac=server_mac,
        )
        result = policy_client.add_rule(options, direction="ingress")
        assert result.success, f"Failed to add MAC rule: {result.message}"

        rules = policy_client.list_rules(direction="ingress")
        mac_rule = next((r for r in rules if r.rule_id == rule_id), None)
        assert mac_rule is not None, f"Rule {rule_id} not found in list"
        assert mac_rule.src_mac == client_mac, (
            f"src_mac mismatch: expected {client_mac!r}, got {mac_rule.src_mac!r}"
        )
        assert mac_rule.dst_mac == server_mac, (
            f"dst_mac mismatch: expected {server_mac!r}, got {mac_rule.dst_mac!r}"
        )

    def test_rule_without_mac_has_no_mac_fields(
        self,
        policy_client,
        attached_ingress,
        clean_ingress_rules,
    ):
        """A rule without MAC fields should have null src_mac and dst_mac."""
        rule_id = 98002
        options = AddRuleOptions(
            interface=attached_ingress,
            protocol="tcp",
            dport=80,
            actions=[("log", 0)],
            rule_id=rule_id,
        )
        result = policy_client.add_rule(options, direction="ingress")
        assert result.success, f"Failed to add plain rule: {result.message}"

        rules = policy_client.list_rules(direction="ingress")
        plain_rule = next((r for r in rules if r.rule_id == rule_id), None)
        assert plain_rule is not None, f"Rule {rule_id} not found in list"
        assert plain_rule.src_mac is None, (
            f"Plain rule should have no src_mac, got {plain_rule.src_mac!r}"
        )
        assert plain_rule.dst_mac is None, (
            f"Plain rule should have no dst_mac, got {plain_rule.dst_mac!r}"
        )


class TestIngressMacMatching:
    """Tests that ingress (XDP) MAC DROP rules block only matching traffic."""

    def test_ingress_drop_matching_src_mac_blocks_traffic(
        self,
        nodes,
        policy_client,
        attached_ingress,
        clean_ingress_rules,
        server_interface,
        client_ip_v4,
        client_network_v4,
        client_mac,
        nmap_installed,
    ):
        """Ingress DROP rule with client's src_mac should drop inbound traffic."""
        client = nodes["client"]

        rule_id = 98010
        options = AddRuleOptions(
            interface=attached_ingress,
            src=client_network_v4,
            actions=[("drop", 0)],
            rule_id=rule_id,
            src_mac=client_mac,
        )
        result = policy_client.add_rule(options, direction="ingress")
        assert result.success, f"Failed to add MAC DROP rule: {result.message}"

        policy_client.clear_rule_stats(rule_id=rule_id, direction="ingress")
        initial_stats = policy_client.get_stats(
            server_interface.if_name, direction="ingress"
        )
        initial_drops = initial_stats.global_stats.policy_drops

        packets_to_send = 5
        send_tcp_syn(
            client,
            client_ip_v4.__class__(str(server_interface.get_ip_address())),
            dest_port=9999,
            count=packets_to_send,
        )

        time.sleep(0.5)

        final_stats = policy_client.get_stats(
            server_interface.if_name, direction="ingress"
        )
        drops_delta = final_stats.global_stats.policy_drops - initial_drops

        logger.info(
            f"Ingress src_mac DROP: sent={packets_to_send}, policy_drops={drops_delta}"
        )
        assert drops_delta >= packets_to_send, (
            f"Expected at least {packets_to_send} drops for matching src_mac rule, "
            f"got {drops_delta}"
        )

    def test_ingress_drop_wrong_src_mac_passes_traffic(
        self,
        nodes,
        policy_client,
        attached_ingress,
        clean_ingress_rules,
        server_interface,
        client_ip_v4,
        client_network_v4,
        nmap_installed,
    ):
        """Ingress DROP rule with a fabricated (wrong) src_mac should not drop traffic."""
        client = nodes["client"]
        wrong_mac = "de:ad:be:ef:00:01"

        rule_id = 98011
        options = AddRuleOptions(
            interface=attached_ingress,
            src=client_network_v4,
            actions=[("drop", 0)],
            rule_id=rule_id,
            src_mac=wrong_mac,
        )
        result = policy_client.add_rule(options, direction="ingress")
        assert result.success, f"Failed to add wrong-MAC DROP rule: {result.message}"

        policy_client.clear_rule_stats(rule_id=rule_id, direction="ingress")
        initial_stats = policy_client.get_stats(
            server_interface.if_name, direction="ingress"
        )
        initial_drops = initial_stats.global_stats.policy_drops

        packets_to_send = 5
        send_tcp_syn(
            client,
            client_ip_v4.__class__(str(server_interface.get_ip_address())),
            dest_port=9999,
            count=packets_to_send,
        )

        time.sleep(0.5)

        final_stats = policy_client.get_stats(
            server_interface.if_name, direction="ingress"
        )
        drops_delta = final_stats.global_stats.policy_drops - initial_drops

        logger.info(
            f"Ingress wrong src_mac: sent={packets_to_send}, policy_drops={drops_delta}"
        )
        assert drops_delta == 0, (
            f"Expected 0 drops for wrong src_mac, got {drops_delta}"
        )

    def test_ingress_drop_matching_dst_mac_blocks_traffic(
        self,
        nodes,
        policy_client,
        attached_ingress,
        clean_ingress_rules,
        server_interface,
        client_ip_v4,
        client_network_v4,
        server_mac,
        nmap_installed,
    ):
        """Ingress DROP rule matching the server's dst_mac should drop inbound traffic."""
        client = nodes["client"]

        rule_id = 98012
        options = AddRuleOptions(
            interface=attached_ingress,
            src=client_network_v4,
            actions=[("drop", 0)],
            rule_id=rule_id,
            dst_mac=server_mac,
        )
        result = policy_client.add_rule(options, direction="ingress")
        assert result.success, f"Failed to add dst_mac DROP rule: {result.message}"

        policy_client.clear_rule_stats(rule_id=rule_id, direction="ingress")
        initial_stats = policy_client.get_stats(
            server_interface.if_name, direction="ingress"
        )
        initial_drops = initial_stats.global_stats.policy_drops

        packets_to_send = 5
        send_tcp_syn(
            client,
            client_ip_v4.__class__(str(server_interface.get_ip_address())),
            dest_port=9999,
            count=packets_to_send,
        )

        time.sleep(0.5)

        final_stats = policy_client.get_stats(
            server_interface.if_name, direction="ingress"
        )
        drops_delta = final_stats.global_stats.policy_drops - initial_drops

        logger.info(
            f"Ingress dst_mac DROP: sent={packets_to_send}, policy_drops={drops_delta}"
        )
        assert drops_delta >= packets_to_send, (
            f"Expected at least {packets_to_send} drops for matching dst_mac rule, "
            f"got {drops_delta}"
        )


class TestEgressMacMatching:
    """Tests that egress (TC) MAC DROP rules block only matching traffic."""

    def test_egress_drop_matching_src_mac_blocks_traffic(
        self,
        nodes,
        policy_client,
        attached_egress,
        clean_egress_rules,
        server_interface,
        client_ip_v4,
        server_network_v4,
        server_mac,
        nmap_installed_server,
    ):
        """Egress DROP rule with server's src_mac should drop outbound traffic."""
        server = nodes["server"]

        rule_id = 98020
        options = AddRuleOptions(
            interface=attached_egress,
            src=server_network_v4,
            actions=[("drop", 0)],
            rule_id=rule_id,
            src_mac=server_mac,
        )
        result = policy_client.add_rule(options, direction="egress")
        assert result.success, (
            f"Failed to add egress src_mac DROP rule: {result.message}"
        )

        policy_client.clear_rule_stats(rule_id=rule_id, direction="egress")
        initial_stats = policy_client.get_stats(
            server_interface.if_name, direction="egress"
        )
        initial_drops = initial_stats.global_stats.policy_drops

        packets_to_send = 5
        send_tcp_syn(
            server,
            client_ip_v4,
            dest_port=9999,
            count=packets_to_send,
            interface=server_interface.if_name,
        )

        time.sleep(0.5)

        final_stats = policy_client.get_stats(
            server_interface.if_name, direction="egress"
        )
        drops_delta = final_stats.global_stats.policy_drops - initial_drops

        logger.info(
            f"Egress src_mac DROP: sent={packets_to_send}, policy_drops={drops_delta}"
        )
        assert drops_delta >= packets_to_send, (
            f"Expected at least {packets_to_send} drops for matching egress src_mac rule, "
            f"got {drops_delta}"
        )

    def test_egress_drop_wrong_src_mac_passes_traffic(
        self,
        nodes,
        policy_client,
        attached_egress,
        clean_egress_rules,
        server_interface,
        client_ip_v4,
        server_network_v4,
        nmap_installed_server,
    ):
        """Egress DROP rule with a fabricated (wrong) src_mac should not drop traffic."""
        server = nodes["server"]
        wrong_mac = "de:ad:be:ef:00:02"

        rule_id = 98021
        options = AddRuleOptions(
            interface=attached_egress,
            src=server_network_v4,
            actions=[("drop", 0)],
            rule_id=rule_id,
            src_mac=wrong_mac,
        )
        result = policy_client.add_rule(options, direction="egress")
        assert result.success, f"Failed to add wrong egress MAC rule: {result.message}"

        policy_client.clear_rule_stats(rule_id=rule_id, direction="egress")
        initial_stats = policy_client.get_stats(
            server_interface.if_name, direction="egress"
        )
        initial_drops = initial_stats.global_stats.policy_drops

        packets_to_send = 5
        send_tcp_syn(
            server,
            client_ip_v4,
            dest_port=9999,
            count=packets_to_send,
            interface=server_interface.if_name,
        )

        time.sleep(0.5)

        final_stats = policy_client.get_stats(
            server_interface.if_name, direction="egress"
        )
        drops_delta = final_stats.global_stats.policy_drops - initial_drops

        logger.info(
            f"Egress wrong src_mac: sent={packets_to_send}, policy_drops={drops_delta}"
        )
        assert drops_delta == 0, (
            f"Expected 0 drops for wrong egress src_mac, got {drops_delta}"
        )

    def test_egress_drop_matching_dst_mac_blocks_traffic(
        self,
        nodes,
        policy_client,
        attached_egress,
        clean_egress_rules,
        server_interface,
        client_ip_v4,
        server_network_v4,
        client_mac,
        nmap_installed_server,
    ):
        """Egress DROP rule with client's dst_mac should drop outbound traffic."""
        server = nodes["server"]

        rule_id = 98022
        options = AddRuleOptions(
            interface=attached_egress,
            src=server_network_v4,
            actions=[("drop", 0)],
            rule_id=rule_id,
            dst_mac=client_mac,
        )
        result = policy_client.add_rule(options, direction="egress")
        assert result.success, (
            f"Failed to add egress dst_mac DROP rule: {result.message}"
        )

        policy_client.clear_rule_stats(rule_id=rule_id, direction="egress")
        initial_stats = policy_client.get_stats(
            server_interface.if_name, direction="egress"
        )
        initial_drops = initial_stats.global_stats.policy_drops

        packets_to_send = 5
        send_tcp_syn(
            server,
            client_ip_v4,
            dest_port=9999,
            count=packets_to_send,
            interface=server_interface.if_name,
        )

        time.sleep(0.5)

        final_stats = policy_client.get_stats(
            server_interface.if_name, direction="egress"
        )
        drops_delta = final_stats.global_stats.policy_drops - initial_drops

        logger.info(
            f"Egress dst_mac DROP: sent={packets_to_send}, policy_drops={drops_delta}"
        )
        assert drops_delta >= packets_to_send, (
            f"Expected at least {packets_to_send} drops for matching egress dst_mac rule, "
            f"got {drops_delta}"
        )


class TestCombinedMacMatching:
    """Tests rules that combine both src_mac and dst_mac constraints."""

    def test_ingress_src_and_dst_mac_both_match_drops(
        self,
        nodes,
        policy_client,
        attached_ingress,
        clean_ingress_rules,
        server_interface,
        client_ip_v4,
        client_network_v4,
        client_mac,
        server_mac,
        nmap_installed,
    ):
        """Ingress rule with correct src+dst MAC should drop matching traffic."""
        client = nodes["client"]

        rule_id = 98030
        options = AddRuleOptions(
            interface=attached_ingress,
            src=client_network_v4,
            actions=[("drop", 0)],
            rule_id=rule_id,
            src_mac=client_mac,
            dst_mac=server_mac,
        )
        result = policy_client.add_rule(options, direction="ingress")
        assert result.success, f"Failed to add combined MAC rule: {result.message}"

        policy_client.clear_rule_stats(rule_id=rule_id, direction="ingress")
        initial_stats = policy_client.get_stats(
            server_interface.if_name, direction="ingress"
        )
        initial_drops = initial_stats.global_stats.policy_drops

        packets_to_send = 5
        send_tcp_syn(
            client,
            client_ip_v4.__class__(str(server_interface.get_ip_address())),
            dest_port=9999,
            count=packets_to_send,
        )

        time.sleep(0.5)

        final_stats = policy_client.get_stats(
            server_interface.if_name, direction="ingress"
        )
        drops_delta = final_stats.global_stats.policy_drops - initial_drops

        logger.info(
            f"Ingress src+dst MAC DROP: sent={packets_to_send}, "
            f"policy_drops={drops_delta}"
        )
        assert drops_delta >= packets_to_send, (
            f"Expected at least {packets_to_send} drops for matching src+dst MAC rule, "
            f"got {drops_delta}"
        )

    def test_ingress_src_and_dst_mac_wrong_dst_passes(
        self,
        nodes,
        policy_client,
        attached_ingress,
        clean_ingress_rules,
        server_interface,
        client_ip_v4,
        client_network_v4,
        client_mac,
        nmap_installed,
    ):
        """Ingress rule with correct src_mac but wrong dst_mac should NOT drop traffic.

        Both MACs must match when a rule specifies both.  If the dst_mac is
        wrong (not the actual server MAC), the rule should not fire.
        """
        client = nodes["client"]
        wrong_dst_mac = "de:ad:be:ef:00:03"

        rule_id = 98031
        options = AddRuleOptions(
            interface=attached_ingress,
            src=client_network_v4,
            actions=[("drop", 0)],
            rule_id=rule_id,
            src_mac=client_mac,
            dst_mac=wrong_dst_mac,
        )
        result = policy_client.add_rule(options, direction="ingress")
        assert result.success, f"Failed to add combined MAC rule: {result.message}"

        policy_client.clear_rule_stats(rule_id=rule_id, direction="ingress")
        initial_stats = policy_client.get_stats(
            server_interface.if_name, direction="ingress"
        )
        initial_drops = initial_stats.global_stats.policy_drops

        packets_to_send = 5
        send_tcp_syn(
            client,
            client_ip_v4.__class__(str(server_interface.get_ip_address())),
            dest_port=9999,
            count=packets_to_send,
        )

        time.sleep(0.5)

        final_stats = policy_client.get_stats(
            server_interface.if_name, direction="ingress"
        )
        drops_delta = final_stats.global_stats.policy_drops - initial_drops

        logger.info(
            f"Ingress correct src_mac + wrong dst_mac: sent={packets_to_send}, "
            f"policy_drops={drops_delta}"
        )
        assert drops_delta == 0, (
            f"Expected 0 drops when dst_mac does not match, got {drops_delta}. "
            f"Both src_mac AND dst_mac must match when both are set."
        )


class TestMacRuleStats:
    """Tests that MAC rules accumulate per-rule statistics correctly."""

    def test_mac_rule_accumulates_stats(
        self,
        nodes,
        policy_client,
        attached_ingress,
        clean_ingress_rules,
        server_interface,
        client_ip_v4,
        client_network_v4,
        client_mac,
        nmap_installed,
    ):
        """A matching MAC rule should accumulate per-rule packet statistics."""
        client = nodes["client"]

        rule_id = 98040
        options = AddRuleOptions(
            interface=attached_ingress,
            src=client_network_v4,
            actions=[("log", 0)],
            rule_id=rule_id,
            src_mac=client_mac,
        )
        result = policy_client.add_rule(options, direction="ingress")
        assert result.success, f"Failed to add MAC LOG rule: {result.message}"

        policy_client.clear_rule_stats(rule_id=rule_id, direction="ingress")

        packets_to_send = 5
        send_tcp_syn(
            client,
            client_ip_v4.__class__(str(server_interface.get_ip_address())),
            dest_port=9999,
            count=packets_to_send,
        )

        time.sleep(0.5)

        stats = policy_client.get_rule_stats(rule_id=rule_id, direction="ingress")
        assert stats.rules, f"No stats entry for rule {rule_id}"
        rule_stats = stats.rules[0].stats
        assert rule_stats is not None, f"Stats object is None for rule {rule_id}"

        logger.info(
            f"MAC LOG rule stats: packets={rule_stats.packets} "
            f"(expected {packets_to_send})"
        )
        assert rule_stats.packets >= packets_to_send, (
            f"Expected at least {packets_to_send} packets in rule stats, "
            f"got {rule_stats.packets}"
        )

    def test_non_matching_mac_rule_has_zero_stats(
        self,
        nodes,
        policy_client,
        attached_ingress,
        clean_ingress_rules,
        server_interface,
        client_ip_v4,
        client_network_v4,
        nmap_installed,
    ):
        """A MAC LOG rule that doesn't match should have zero packet stats."""
        client = nodes["client"]
        wrong_mac = "de:ad:be:ef:00:04"

        rule_id = 98041
        options = AddRuleOptions(
            interface=attached_ingress,
            src=client_network_v4,
            actions=[("log", 0)],
            rule_id=rule_id,
            src_mac=wrong_mac,
        )
        result = policy_client.add_rule(options, direction="ingress")
        assert result.success, (
            f"Failed to add non-matching MAC LOG rule: {result.message}"
        )

        policy_client.clear_rule_stats(rule_id=rule_id, direction="ingress")

        packets_to_send = 5
        send_tcp_syn(
            client,
            client_ip_v4.__class__(str(server_interface.get_ip_address())),
            dest_port=9999,
            count=packets_to_send,
        )

        time.sleep(0.5)

        stats = policy_client.get_rule_stats(rule_id=rule_id, direction="ingress")
        packet_count = (
            stats.rules[0].stats.packets if stats.rules and stats.rules[0].stats else 0
        )

        logger.info(
            f"Non-matching MAC LOG rule stats: packets={packet_count} (expected 0)"
        )
        assert packet_count == 0, (
            f"Expected 0 packets for non-matching MAC rule, got {packet_count}"
        )


class TestMacMismatchFallsThrough:
    """A rule whose MAC criteria don't match must not shadow broader rules.

    The datapath picks the most specific (src, dst) prefix entry with a
    matching rule.  It used to stop at the first entry whose rules matched on
    proto/ports alone, then reject them on MAC and PASS the packet (and cache
    the PASS), skipping broader prefixes and the default action entirely.
    """

    def test_ingress_wrong_mac_specific_rule_does_not_shadow_broader_drop(
        self,
        nodes,
        policy_client,
        attached_ingress,
        clean_ingress_rules,
        server_interface,
        client_ip_v4,
        client_network_v4,
        nmap_installed,
    ):
        """Client /32 PASS rule on a wrong src_mac; client subnet DROP rule.

        The /32 rule doesn't apply (MAC mismatch), so the subnet DROP must.
        """
        client = nodes["client"]
        assert not client_network_v4.endswith("/32"), "need a subnet wider than /32"

        specific = AddRuleOptions(
            interface=attached_ingress,
            src=f"{client_ip_v4}/32",
            actions=[("pass", 0)],
            rule_id=98060,
            src_mac="de:ad:be:ef:00:06",
        )
        result = policy_client.add_rule(specific, direction="ingress")
        assert result.success, f"Failed to add /32 wrong-MAC rule: {result.message}"
        broader = AddRuleOptions(
            interface=attached_ingress,
            src=client_network_v4,
            actions=[("drop", 0)],
            rule_id=98061,
        )
        result = policy_client.add_rule(broader, direction="ingress")
        assert result.success, f"Failed to add subnet DROP rule: {result.message}"

        initial_drops = policy_client.get_stats(
            server_interface.if_name, direction="ingress"
        ).global_stats.policy_drops

        packets_to_send = 5
        send_tcp_syn(
            client,
            client_ip_v4.__class__(str(server_interface.get_ip_address())),
            dest_port=9999,
            count=packets_to_send,
        )
        time.sleep(0.5)

        drops_delta = (
            policy_client.get_stats(
                server_interface.if_name, direction="ingress"
            ).global_stats.policy_drops
            - initial_drops
        )
        logger.info(
            f"Ingress MAC fallthrough: sent={packets_to_send}, policy_drops={drops_delta}"
        )
        assert drops_delta >= packets_to_send, (
            f"Expected the subnet DROP rule to apply to all {packets_to_send} "
            f"packets once the /32 rule's MAC didn't match, got {drops_delta} drops"
        )

    def test_egress_wrong_mac_specific_rule_does_not_shadow_broader_drop(
        self,
        nodes,
        policy_client,
        attached_egress,
        clean_egress_rules,
        server_interface,
        server_ip_v4,
        server_network_v4,
        client_ip_v4,
        nmap_installed_server,
    ):
        """Egress mirror: server /32 PASS rule on a wrong src_mac; subnet DROP."""
        server = nodes["server"]
        assert not server_network_v4.endswith("/32"), "need a subnet wider than /32"

        specific = AddRuleOptions(
            interface=attached_egress,
            src=f"{server_ip_v4}/32",
            actions=[("pass", 0)],
            rule_id=98062,
            src_mac="de:ad:be:ef:00:07",
        )
        result = policy_client.add_rule(specific, direction="egress")
        assert result.success, f"Failed to add /32 wrong-MAC rule: {result.message}"
        broader = AddRuleOptions(
            interface=attached_egress,
            src=server_network_v4,
            actions=[("drop", 0)],
            rule_id=98063,
        )
        result = policy_client.add_rule(broader, direction="egress")
        assert result.success, f"Failed to add subnet DROP rule: {result.message}"

        initial_drops = policy_client.get_stats(
            server_interface.if_name, direction="egress"
        ).global_stats.policy_drops

        packets_to_send = 5
        send_tcp_syn(
            server,
            client_ip_v4,
            dest_port=9999,
            count=packets_to_send,
            interface=server_interface.if_name,
        )
        time.sleep(0.5)

        drops_delta = (
            policy_client.get_stats(
                server_interface.if_name, direction="egress"
            ).global_stats.policy_drops
            - initial_drops
        )
        logger.info(
            f"Egress MAC fallthrough: sent={packets_to_send}, policy_drops={drops_delta}"
        )
        assert drops_delta >= packets_to_send, (
            f"Expected the subnet DROP rule to apply to all {packets_to_send} "
            f"packets once the /32 rule's MAC didn't match, got {drops_delta} drops"
        )


# Sends COUNT UDP/IPv4 frames from an AF_PACKET socket, so the source MAC is
# whatever the test asks for, not the interface's.  Fixed ports keep every
# frame, whichever MAC it carries, on one 5-tuple.
_FRAME_SENDER = """
import errno, socket, struct, time

IFACE, SRC_MAC, DST_MAC = {iface!r}, {src_mac!r}, {dst_mac!r}
SRC, DST, SPORT, DPORT, COUNT = {src!r}, {dst!r}, {sport}, {dport}, {count}

def csum(b):
    s = sum(struct.unpack('!%dH' % (len(b) // 2), b))
    s = (s >> 16) + (s & 0xffff)
    return ~(s + (s >> 16)) & 0xffff

mac = lambda m: bytes.fromhex(m.replace(':', ''))
payload = b'verdict-cache' * 4
udp = struct.pack('!HHHH', SPORT, DPORT, 8 + len(payload), 0) + payload
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
s.bind((IFACE, 0))
for i in range(COUNT):
    ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(udp), 0x6000 + i, 0, 64,
                     17, 0, socket.inet_aton(SRC), socket.inet_aton(DST))
    ip = ip[:10] + struct.pack('!H', csum(ip)) + ip[12:]
    try:
        s.send(mac(DST_MAC) + mac(SRC_MAC) + b'\\x08\\x00' + ip + udp)
    except OSError as e:
        # A TC egress drop reaches a packet socket as ENOBUFS: the frame was
        # sent, and policy dropped it, which is what the test counts.
        if e.errno != errno.ENOBUFS:
            raise
    time.sleep(0.05)
s.close()
"""

_SPOOF_MAC = "de:ad:be:ef:00:08"
_FLOW_SPORT = 41808
_FLOW_DPORT = 9808
_FRAMES = 3


def _send_frames(sender, iface, src_mac, dst_mac, src, dst) -> None:
    script = _FRAME_SENDER.format(
        iface=iface,
        src_mac=src_mac,
        dst_mac=dst_mac,
        src=str(src),
        dst=str(dst),
        sport=_FLOW_SPORT,
        dport=_FLOW_DPORT,
        count=_FRAMES,
    )
    sender.ssh_command_with_stdin("sudo python3 -", stdin_data=script, timeout=15)


# Counts UDP datagrams that reach DPORT on the receiver for SECS seconds and
# writes the count to OUT.  Started in the background before the frames are
# sent, so the test can tell what got through the datapath without relying on
# interface-wide drop counters (under a default DROP those also count whatever
# unrelated traffic the interface sees).
_RECEIVER = """
import socket, time
DPORT, SECS, OUT = {dport}, {secs}, {out!r}
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('', DPORT))
n, end = 0, time.monotonic() + SECS
while (left := end - time.monotonic()) > 0:
    s.settimeout(left)
    try:
        s.recv(2048)
        n += 1
    except socket.timeout:
        break
open(OUT, 'w').write(str(n))
"""
_RECEIVER_OUT = "/tmp/pe_verdict_cache_rx"
_RECEIVER_SECS = 4


def _received_for(receiver, send) -> int:
    """Datagrams that reached _FLOW_DPORT on receiver while send() ran."""
    script = _RECEIVER.format(dport=_FLOW_DPORT, secs=_RECEIVER_SECS, out=_RECEIVER_OUT)
    receiver.ssh_command(f"rm -f {_RECEIVER_OUT}")
    receiver.ssh_command(
        f"cat > /tmp/pe_verdict_cache_rx.py <<'PYEOF'\n{script}\nPYEOF\n"
        f"nohup python3 /tmp/pe_verdict_cache_rx.py </dev/null >/dev/null 2>&1 &"
    )
    time.sleep(0.5)
    send()
    time.sleep(_RECEIVER_SECS)
    out = receiver.ssh_command(f"cat {_RECEIVER_OUT} 2>/dev/null || echo -1").strip()
    return int(out)


def _drops_for(policy_client, if_name, direction, send) -> int:
    before = policy_client.get_stats(if_name, direction=direction).global_stats
    send()
    time.sleep(0.5)
    after = policy_client.get_stats(if_name, direction=direction).global_stats
    return after.policy_drops - before.policy_drops


class TestMacVerdictCache:
    """A cached flow verdict must not outlive the MAC it was decided for.

    The verdict cache is keyed on 5-tuple + ifindex, not MAC.  It used to cache
    whatever the first packet of a flow got, so a frame with a different
    source MAC on the same 5-tuple reused that verdict and never met the rule
    that was written for its MAC.  Verdicts a MAC rule took part in are no
    longer cached.
    """

    def test_ingress_spoofed_mac_does_not_ride_fallthrough_pass(
        self,
        nodes,
        policy_client,
        attached_ingress,
        clean_ingress_rules,
        server_interface,
        client_interface,
        client_ip_v4,
        server_ip_v4,
        client_network_v4,
        client_mac,
        server_mac,
    ):
        """DROP rule for a spoofed src MAC; default PASS.

        The real MAC's frames fall through to PASS.  The spoofed MAC's frames
        on the same 5-tuple must still be dropped.
        """
        client = nodes["client"]
        result = policy_client.add_rule(
            AddRuleOptions(
                interface=attached_ingress,
                src=client_network_v4,
                protocol="udp",
                dport=_FLOW_DPORT,
                actions=[("drop", 0)],
                rule_id=98070,
                src_mac=_SPOOF_MAC,
            ),
            direction="ingress",
        )
        assert result.success, f"Failed to add MAC DROP rule: {result.message}"

        def send(src_mac):
            return lambda: _send_frames(
                client,
                client_interface.if_name,
                src_mac,
                server_mac,
                client_ip_v4,
                server_ip_v4,
            )

        real = _drops_for(
            policy_client, server_interface.if_name, "ingress", send(client_mac)
        )
        assert real == 0, f"real-MAC frames should pass, got {real} drops"

        spoofed = _drops_for(
            policy_client, server_interface.if_name, "ingress", send(_SPOOF_MAC)
        )
        logger.info(f"Ingress spoofed MAC after real-MAC PASS: drops={spoofed}")
        assert spoofed >= _FRAMES, (
            f"spoofed-MAC frames on the real MAC's 5-tuple got {spoofed}/{_FRAMES} "
            f"drops: they reused the PASS cached for the real MAC"
        )

    def test_ingress_spoofed_mac_does_not_ride_allowlisted_mac_pass(
        self,
        nodes,
        policy_client,
        attached_ingress,
        clean_ingress_rules,
        server_interface,
        client_interface,
        client_ip_v4,
        server_ip_v4,
        client_network_v4,
        client_mac,
        server_mac,
    ):
        """PASS rule for the client's real MAC; default DROP.

        The real MAC's frames match and pass.  The spoofed MAC's frames on the
        same 5-tuple don't match, so the default DROP must apply.
        """
        client = nodes["client"]
        result = policy_client.add_rule(
            AddRuleOptions(
                interface=attached_ingress,
                src=client_network_v4,
                protocol="udp",
                dport=_FLOW_DPORT,
                actions=[("pass", 0)],
                rule_id=98071,
                src_mac=client_mac,
            ),
            direction="ingress",
        )
        assert result.success, f"Failed to add MAC PASS rule: {result.message}"
        policy_client.set_default_action(
            PolicyAction.DROP, direction="ingress", interface=server_interface.if_name
        )

        def send(src_mac):
            return lambda: _send_frames(
                client,
                client_interface.if_name,
                src_mac,
                server_mac,
                client_ip_v4,
                server_ip_v4,
            )

        server = nodes["server"]
        real = _received_for(server, send(client_mac))
        assert real == _FRAMES, (
            f"allow-listed MAC's frames should all arrive, got {real}/{_FRAMES}"
        )

        spoofed = _received_for(server, send(_SPOOF_MAC))
        logger.info(f"Ingress spoofed MAC after allow-listed PASS: received={spoofed}")
        assert spoofed == 0, (
            f"{spoofed}/{_FRAMES} spoofed-MAC frames on the allow-listed MAC's "
            f"5-tuple got through: they reused its cached PASS"
        )

    def test_egress_spoofed_mac_does_not_ride_fallthrough_pass(
        self,
        nodes,
        policy_client,
        attached_egress,
        clean_egress_rules,
        server_interface,
        server_ip_v4,
        server_network_v4,
        client_ip_v4,
        client_mac,
        server_mac,
    ):
        """Egress mirror: DROP rule for a spoofed src MAC; default PASS."""
        server = nodes["server"]
        result = policy_client.add_rule(
            AddRuleOptions(
                interface=attached_egress,
                src=server_network_v4,
                protocol="udp",
                dport=_FLOW_DPORT,
                actions=[("drop", 0)],
                rule_id=98072,
                src_mac=_SPOOF_MAC,
            ),
            direction="egress",
        )
        assert result.success, f"Failed to add MAC DROP rule: {result.message}"

        def send(src_mac):
            return lambda: _send_frames(
                server,
                server_interface.if_name,
                src_mac,
                client_mac,
                server_ip_v4,
                client_ip_v4,
            )

        real = _drops_for(
            policy_client, server_interface.if_name, "egress", send(server_mac)
        )
        assert real == 0, f"real-MAC frames should pass, got {real} drops"

        spoofed = _drops_for(
            policy_client, server_interface.if_name, "egress", send(_SPOOF_MAC)
        )
        logger.info(f"Egress spoofed MAC after real-MAC PASS: drops={spoofed}")
        assert spoofed >= _FRAMES, (
            f"spoofed-MAC frames on the real MAC's 5-tuple got {spoofed}/{_FRAMES} "
            f"drops: they reused the PASS cached for the real MAC"
        )


# Sends TCP/IPv4 frames from an AF_PACKET socket (like _FRAME_SENDER), all on
# one 5-tuple.  With CH set, the first frame carries a TLS ClientHello with
# SNI: the XDP/TC SNI parser reads any segment's payload, so no handshake is
# needed.  The rest carry plain data, like the segments that follow a real
# ClientHello and can only get the flow's verdict from the cache.
_TCP_FRAME_SENDER = """
import errno, socket, struct, time

IFACE, SRC_MAC, DST_MAC = {iface!r}, {src_mac!r}, {dst_mac!r}
SRC, DST, SPORT, DPORT, COUNT = {src!r}, {dst!r}, {sport}, {dport}, {count}
CH = {ch!r}

def csum(b):
    if len(b) % 2:
        b += b'\\x00'
    s = sum(struct.unpack('!%dH' % (len(b) // 2), b))
    s = (s >> 16) + (s & 0xffff)
    return ~(s + (s >> 16)) & 0xffff

def client_hello(name):
    n = name.encode()
    sni = struct.pack('!HBH', len(n) + 3, 0, len(n)) + n
    ext = struct.pack('!HH', 0, len(sni)) + sni
    body = (b'\\x03\\x03' + b'\\x11' * 32 + b'\\x00' + struct.pack('!HH', 2, 0x1301)
            + b'\\x01\\x00' + struct.pack('!H', len(ext)) + ext)
    hs = b'\\x01' + len(body).to_bytes(3, 'big') + body
    return b'\\x16\\x03\\x01' + struct.pack('!H', len(hs)) + hs

mac = lambda m: bytes.fromhex(m.replace(':', ''))
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
s.bind((IFACE, 0))
for i in range(COUNT):
    payload = client_hello(CH) if (CH and i == 0) else b'tls-data' * 8
    tcp = struct.pack('!HHIIBBHHH', SPORT, DPORT, 1000 + 64 * i, 1, 5 << 4,
                      0x18, 65535, 0, 0) + payload
    pseudo = struct.pack('!4s4sBBH', socket.inet_aton(SRC), socket.inet_aton(DST),
                         0, 6, len(tcp))
    tcp = tcp[:16] + struct.pack('!H', csum(pseudo + tcp)) + tcp[18:]
    ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(tcp), 0x7000 + i, 0, 64,
                     6, 0, socket.inet_aton(SRC), socket.inet_aton(DST))
    ip = ip[:10] + struct.pack('!H', csum(ip)) + ip[12:]
    try:
        s.send(mac(DST_MAC) + mac(SRC_MAC) + b'\\x08\\x00' + ip + tcp)
    except OSError as e:
        if e.errno != errno.ENOBUFS:  # a TC egress drop; see _FRAME_SENDER
            raise
    time.sleep(0.05)
s.close()
"""

_SNI_DPORT = 9443
_SNI_SPORT = 41809
_SNI_ALLOWED = "allowed.mac-sni.example"
# A third MAC, on no frame: a rule for it makes the flow's verdict MAC-bound
# without matching either sender.
_OTHER_MAC = "de:ad:be:ef:00:09"


def _send_tcp_frames(sender, iface, src_mac, dst_mac, src, dst, ch=None) -> None:
    script = _TCP_FRAME_SENDER.format(
        iface=iface,
        src_mac=src_mac,
        dst_mac=dst_mac,
        src=str(src),
        dst=str(dst),
        sport=_SNI_SPORT,
        dport=_SNI_DPORT,
        count=_FRAMES,
        ch=ch,
    )
    sender.ssh_command_with_stdin("sudo python3 -", stdin_data=script, timeout=15)


class TestMacSniVerdictCache:
    """An SNI verdict a MAC rule took part in must not apply to other MACs.

    Unlike a plain policy verdict, an SNI verdict has to be cached even when a
    MAC rule decided it: only the ClientHello carries the SNI, and the flow's
    later segments can get its verdict nowhere else.  It used to be cached for
    the 5-tuple alone, so frames from another MAC on that 5-tuple rode it.  It
    is now bound to the MACs it was decided for; frames from other MACs are
    decided for their own MACs, and dropped when SNI rules apply to them (their
    SNI cannot be known).
    """

    def _add(self, policy_client, direction, **kw):
        result = policy_client.add_rule(
            AddRuleOptions(protocol="tcp", dport=_SNI_DPORT, **kw), direction=direction
        )
        assert result.success, f"add_rule failed: {result.message}"

    def test_ingress_spoofed_mac_does_not_ride_mac_sni_allowlist(
        self,
        nodes,
        policy_client,
        attached_ingress,
        clean_ingress_rules,
        server_interface,
        client_interface,
        client_ip_v4,
        server_ip_v4,
        client_network_v4,
        client_mac,
        server_mac,
    ):
        """PASS sni=allowed for the client's MAC only, on the client's /32, in
        front of a DROP for its subnet (scoped to the test port, so other
        traffic on the interface can't show up in the drop count).

        The client's ClientHello matches and the flow's PASS is cached.  A
        spoofed MAC's segments on that 5-tuple fall through to the subnet
        DROP; they must not ride the client's cached PASS.
        """
        client = nodes["client"]
        self._add(
            policy_client,
            "ingress",
            interface=attached_ingress,
            src=f"{client_ip_v4}/32",
            actions=[("pass", 0)],
            sni=_SNI_ALLOWED,
            src_mac=client_mac,
            rule_id=98080,
        )
        self._add(
            policy_client,
            "ingress",
            interface=attached_ingress,
            src=client_network_v4,
            actions=[("drop", 0)],
            rule_id=98084,
        )

        def send(src_mac, ch=None):
            return lambda: _send_tcp_frames(
                client,
                client_interface.if_name,
                src_mac,
                server_mac,
                client_ip_v4,
                server_ip_v4,
                ch,
            )

        real = _drops_for(
            policy_client,
            server_interface.if_name,
            "ingress",
            send(client_mac, _SNI_ALLOWED),
        )
        assert real == 0, f"allow-listed MAC's flow should pass, got {real} drops"

        spoofed = _drops_for(
            policy_client, server_interface.if_name, "ingress", send(_SPOOF_MAC)
        )
        logger.info(f"Ingress spoofed MAC after MAC+SNI PASS: drops={spoofed}")
        assert spoofed >= _FRAMES, (
            f"spoofed-MAC segments on the allow-listed flow got {spoofed}/{_FRAMES} "
            f"drops: they rode the SNI PASS cached for the allow-listed MAC"
        )

    def test_ingress_mac_bound_sni_verdict_fails_closed_for_other_mac(
        self,
        nodes,
        policy_client,
        attached_ingress,
        clean_ingress_rules,
        server_interface,
        client_interface,
        client_ip_v4,
        server_ip_v4,
        client_network_v4,
        client_mac,
        server_mac,
    ):
        """PASS sni=allowed (any MAC) plus a DROP rule for a third MAC.

        The DROP rule makes the client's SNI PASS MAC-bound.  The client's own
        later segments must keep riding it (the tag matches).  A spoofed MAC's
        segments carry no ClientHello, yet the SNI rule applies to them, so
        they are dropped rather than given a PASS their SNI was never checked
        for.
        """
        client = nodes["client"]
        self._add(
            policy_client,
            "ingress",
            interface=attached_ingress,
            src=client_network_v4,
            actions=[("pass", 0)],
            sni=_SNI_ALLOWED,
            rule_id=98081,
        )
        self._add(
            policy_client,
            "ingress",
            interface=attached_ingress,
            src=client_network_v4,
            actions=[("drop", 0)],
            src_mac=_OTHER_MAC,
            rule_id=98082,
        )

        def send(src_mac, ch=None):
            return lambda: _send_tcp_frames(
                client,
                client_interface.if_name,
                src_mac,
                server_mac,
                client_ip_v4,
                server_ip_v4,
                ch,
            )

        iface = server_interface.if_name
        real = _drops_for(
            policy_client, iface, "ingress", send(client_mac, _SNI_ALLOWED)
        )
        assert real == 0, f"client's SNI-allowed flow should pass, got {real} drops"
        again = _drops_for(policy_client, iface, "ingress", send(client_mac))
        assert again == 0, (
            f"client's later segments got {again} drops: its own MAC-bound "
            f"verdict did not match it"
        )

        spoofed = _drops_for(policy_client, iface, "ingress", send(_SPOOF_MAC))
        logger.info(f"Ingress spoofed MAC on MAC-bound SNI flow: drops={spoofed}")
        assert spoofed >= _FRAMES, (
            f"spoofed-MAC segments got {spoofed}/{_FRAMES} drops: they rode the "
            f"client's SNI PASS"
        )

        # The spoofed frames must not have replaced the client's verdict.
        after = _drops_for(policy_client, iface, "ingress", send(client_mac))
        assert after == 0, f"client's flow got {after} drops after the spoofed frames"

    def test_egress_spoofed_mac_does_not_ride_mac_sni_allowlist(
        self,
        nodes,
        policy_client,
        attached_egress,
        clean_egress_rules,
        server_interface,
        server_ip_v4,
        server_network_v4,
        client_ip_v4,
        client_mac,
        server_mac,
    ):
        """Egress mirror of the MAC+SNI allow-list test."""
        assert not server_network_v4.endswith("/32"), "need a subnet wider than /32"
        server = nodes["server"]
        self._add(
            policy_client,
            "egress",
            interface=attached_egress,
            src=f"{server_ip_v4}/32",
            actions=[("pass", 0)],
            sni=_SNI_ALLOWED,
            src_mac=server_mac,
            rule_id=98083,
        )
        self._add(
            policy_client,
            "egress",
            interface=attached_egress,
            src=server_network_v4,
            actions=[("drop", 0)],
            rule_id=98085,
        )
        iface = server_interface.if_name

        def send(src_mac, ch=None):
            return lambda: _send_tcp_frames(
                server,
                iface,
                src_mac,
                client_mac,
                server_ip_v4,
                client_ip_v4,
                ch,
            )

        real = _drops_for(
            policy_client, iface, "egress", send(server_mac, _SNI_ALLOWED)
        )
        assert real == 0, f"allow-listed MAC's flow should pass, got {real} drops"

        spoofed = _drops_for(policy_client, iface, "egress", send(_SPOOF_MAC))
        logger.info(f"Egress spoofed MAC after MAC+SNI PASS: drops={spoofed}")
        assert spoofed >= _FRAMES, (
            f"spoofed-MAC segments on the allow-listed flow got {spoofed}/{_FRAMES} "
            f"drops: they rode the SNI PASS cached for the allow-listed MAC"
        )
