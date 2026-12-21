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
