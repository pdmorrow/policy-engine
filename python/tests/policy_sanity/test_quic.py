# Copyright (c) Peter Morrow

"""
QUIC rule management tests for policy-engine.

Tests:
- QUIC rule creation succeeds with UDP or 'any' protocol
- QUIC rule creation is rejected with TCP/ICMP protocols
- Listed rules include quic_version field
- Plain UDP rules without QUIC filter have no quic_version
- A QUIC-version DROP rule still applies to a flow whose first datagram was
  not QUIC (the verdict cache must not keep that datagram's PASS)
- A QUIC 'any' rule doesn't match SSDP or binary data whose first byte looks like
  a QUIC short or long header, but still covers short headers on UDP/443 and
  on flows whose long header it has seen
"""

import logging
import time

from policy_engine_client.engine.cli.client import AddRuleOptions

logger = logging.getLogger(__name__)


class TestQuicRuleValidation:
    """Tests that QUIC rules are accepted/rejected based on protocol."""

    def test_add_quic_rule_udp_succeeds(
        self,
        policy_client,
        attached_ingress,
        clean_ingress_rules,
    ):
        """Adding a QUIC rule with UDP protocol should succeed."""
        options = AddRuleOptions(
            interface=attached_ingress,
            protocol="udp",
            dport=443,
            actions=[("drop", 0)],
            quic_version="v1",
        )
        result = policy_client.add_rule(options, direction="ingress")
        assert result.success, f"UDP rule with QUIC v1 should succeed: {result.message}"

    def test_add_quic_rule_any_protocol_succeeds(
        self,
        policy_client,
        attached_ingress,
        clean_ingress_rules,
    ):
        """Adding a QUIC rule with 'any' protocol should succeed."""
        options = AddRuleOptions(
            interface=attached_ingress,
            protocol="any",
            dport=443,
            actions=[("drop", 0)],
            quic_version="any",
        )
        result = policy_client.add_rule(options, direction="ingress")
        assert result.success, (
            f"any-protocol rule with QUIC 'any' should succeed: {result.message}"
        )

    def test_add_quic_rule_tcp_fails(
        self,
        policy_client,
        attached_ingress,
        clean_ingress_rules,
    ):
        """Adding a QUIC rule with TCP protocol should be rejected."""
        options = AddRuleOptions(
            interface=attached_ingress,
            protocol="tcp",
            dport=443,
            actions=[("drop", 0)],
            quic_version="v1",
        )
        result = policy_client.add_rule(options, direction="ingress")
        assert not result.success, "TCP rule with QUIC version should be rejected"

    def test_add_quic_rule_v2_egress_succeeds(
        self,
        policy_client,
        attached_egress,
        clean_egress_rules,
    ):
        """Adding a QUIC v2 rule on egress should succeed."""
        options = AddRuleOptions(
            interface=attached_egress,
            protocol="udp",
            dport=443,
            actions=[("drop", 0)],
            quic_version="v2",
        )
        result = policy_client.add_rule(options, direction="egress")
        assert result.success, f"Egress QUIC v2 rule should succeed: {result.message}"

    def test_add_quic_v2_udp_ingress_succeeds(
        self,
        policy_client,
        attached_ingress,
        clean_ingress_rules,
    ):
        """Adding a QUIC v2 rule on ingress with UDP should succeed."""
        options = AddRuleOptions(
            interface=attached_ingress,
            protocol="udp",
            dport=443,
            actions=[("log", 0), ("pass", 1)],
            quic_version="v2",
        )
        result = policy_client.add_rule(options, direction="ingress")
        assert result.success, (
            f"Ingress QUIC v2 UDP rule should succeed: {result.message}"
        )


class TestQuicRuleOutput:
    """Tests that QUIC rules are returned correctly in list output."""

    def test_list_rules_includes_quic_version(
        self,
        policy_client,
        attached_ingress,
        clean_ingress_rules,
    ):
        """Listed rules should include the quic_version field."""
        options = AddRuleOptions(
            interface=attached_ingress,
            protocol="udp",
            dport=443,
            actions=[("log", 0)],
            quic_version="v1",
        )
        result = policy_client.add_rule(options, direction="ingress")
        assert result.success, f"Failed to add QUIC rule: {result.message}"

        rules = policy_client.list_rules(direction="ingress")
        quic_rules = [r for r in rules if r.quic_version is not None]
        assert len(quic_rules) == 1, f"Expected 1 QUIC rule, got {len(quic_rules)}"
        assert quic_rules[0].quic_version == "v1", (
            f"Expected quic_version='v1', got '{quic_rules[0].quic_version}'"
        )

    def test_list_rules_no_quic_version_for_plain_rule(
        self,
        policy_client,
        attached_ingress,
        clean_ingress_rules,
    ):
        """Plain UDP rules without QUIC filter should have no quic_version."""
        options = AddRuleOptions(
            interface=attached_ingress,
            protocol="udp",
            dport=53,
            actions=[("pass", 0)],
        )
        result = policy_client.add_rule(options, direction="ingress")
        assert result.success, f"Failed to add plain UDP rule: {result.message}"

        rules = policy_client.list_rules(direction="ingress")
        assert all(r.quic_version is None for r in rules), (
            "Plain UDP rule should have no quic_version"
        )

    def test_quic_any_version_round_trips(
        self,
        policy_client,
        attached_ingress,
        clean_ingress_rules,
    ):
        """A QUIC 'any' rule should be stored and returned as 'any'."""
        options = AddRuleOptions(
            interface=attached_ingress,
            protocol="udp",
            dport=443,
            actions=[("pass", 0)],
            quic_version="any",
        )
        result = policy_client.add_rule(options, direction="ingress")
        assert result.success, f"Failed to add QUIC 'any' rule: {result.message}"

        rules = policy_client.list_rules(direction="ingress")
        quic_rules = [r for r in rules if r.quic_version is not None]
        assert len(quic_rules) == 1
        assert quic_rules[0].quic_version == "any"

    def test_multiple_quic_rules_different_versions(
        self,
        policy_client,
        attached_ingress,
        clean_ingress_rules,
    ):
        """Multiple QUIC rules with different versions should all be stored correctly."""
        for version in ("v1", "v2"):
            options = AddRuleOptions(
                interface=attached_ingress,
                protocol="udp",
                dport=443,
                actions=[("log", 0)],
                quic_version=version,
            )
            result = policy_client.add_rule(options, direction="ingress")
            assert result.success, (
                f"Failed to add QUIC {version} rule: {result.message}"
            )

        rules = policy_client.list_rules(direction="ingress")
        versions = {r.quic_version for r in rules if r.quic_version is not None}
        assert versions == {"v1", "v2"}, f"Expected {{v1, v2}}, got {versions}"


# Sends COUNT UDP datagrams from one fixed source port, so they share a
# 5-tuple.  KIND selects the payload: "plain" starts with 0x00 (not QUIC);
# "initial" is a QUIC v1 long header (0xc0 + version 0x00000001), which is all
# the datapath's QUIC detection reads; "short" is a QUIC short header; "ssdp" is
# an SSDP search, whose leading 'M' (0x4d) has the same top bits as "short";
# "binary" has a long header's top bits but no known version after them.
_UDP_SENDER = """
import socket, time

DST, SPORT, DPORT, KIND, COUNT = {dst!r}, {sport}, {dport}, {kind!r}, {count}
if KIND == 'initial':
    payload = bytes([0xc0, 0, 0, 0, 1]) + bytes(1195)
elif KIND == 'short':
    payload = bytes([0x40]) + bytes(63)
elif KIND == 'ssdp':
    payload = b'M-SEARCH * HTTP/1.1\\r\\nMAN: "ssdp:discover"\\r\\n\\r\\n'
elif KIND == 'binary':
    payload = bytes([0xe7, 0x93, 0x1c, 0x5b, 0xa8]) * 12
else:
    payload = bytes(64)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('', SPORT))
for _ in range(COUNT):
    s.sendto(payload, (DST, DPORT))
    time.sleep(0.05)
s.close()
"""

_QUIC_SPORT = 41443
_QUIC_DPORT = 443
_SSDP_DPORT = 1900
_DATAGRAMS = 3


def _quic_drops(
    policy_client, if_name, direction, sender, dst, kind, dport=_QUIC_DPORT
) -> int:
    before = policy_client.get_stats(if_name, direction=direction).global_stats
    script = _UDP_SENDER.format(
        dst=str(dst), sport=_QUIC_SPORT, dport=dport, kind=kind, count=_DATAGRAMS
    )
    sender.ssh_command_with_stdin("python3 -", stdin_data=script, timeout=15)
    time.sleep(0.5)
    after = policy_client.get_stats(if_name, direction=direction).global_stats
    return after.policy_drops - before.policy_drops


class TestQuicVerdictCache:
    """A QUIC-version rule the first datagram fails must not be cached past.

    The verdict cache is keyed on the 5-tuple, not the QUIC header.  A non-QUIC
    datagram used to cache PASS for the flow, and QUIC Initials sent on the
    same 5-tuple afterwards rode it past a QUIC-version DROP rule.
    """

    def test_ingress_quic_drop_applies_after_plain_udp(
        self,
        nodes,
        policy_client,
        attached_ingress,
        clean_ingress_rules,
        server_interface,
        server_ip_v4,
    ):
        """udp/443 QUIC v1 DROP rule; default PASS; plain UDP, then Initials."""
        result = policy_client.add_rule(
            AddRuleOptions(
                interface=attached_ingress,
                protocol="udp",
                dport=_QUIC_DPORT,
                actions=[("drop", 0)],
                rule_id=98080,
                quic_version="v1",
            ),
            direction="ingress",
        )
        assert result.success, f"Failed to add QUIC DROP rule: {result.message}"

        args = (
            policy_client,
            server_interface.if_name,
            "ingress",
            nodes["client"],
            server_ip_v4,
        )
        plain = _quic_drops(*args, "plain")
        assert plain == 0, f"non-QUIC datagrams should pass, got {plain} drops"
        initial = _quic_drops(*args, "initial")
        logger.info(f"Ingress QUIC v1 Initials after plain UDP: drops={initial}")
        assert initial >= _DATAGRAMS, (
            f"QUIC v1 Initials got {initial}/{_DATAGRAMS} drops: they reused the "
            f"PASS cached for the flow's non-QUIC datagrams"
        )

    def test_egress_quic_drop_applies_after_plain_udp(
        self,
        nodes,
        policy_client,
        attached_egress,
        clean_egress_rules,
        server_interface,
        client_ip_v4,
    ):
        """Egress mirror: the server sends plain UDP, then Initials."""
        result = policy_client.add_rule(
            AddRuleOptions(
                interface=attached_egress,
                protocol="udp",
                dport=_QUIC_DPORT,
                actions=[("drop", 0)],
                rule_id=98081,
                quic_version="v1",
            ),
            direction="egress",
        )
        assert result.success, f"Failed to add QUIC DROP rule: {result.message}"

        args = (
            policy_client,
            server_interface.if_name,
            "egress",
            nodes["server"],
            client_ip_v4,
        )
        plain = _quic_drops(*args, "plain")
        assert plain == 0, f"non-QUIC datagrams should pass, got {plain} drops"
        initial = _quic_drops(*args, "initial")
        logger.info(f"Egress QUIC v1 Initials after plain UDP: drops={initial}")
        assert initial >= _DATAGRAMS, (
            f"QUIC v1 Initials got {initial}/{_DATAGRAMS} drops: they reused the "
            f"PASS cached for the flow's non-QUIC datagrams"
        )


class TestQuicShortHeader:
    """What a QUIC 'any' DROP rule does with QUIC-like packets of no known version.

    Without a version, one bit tells QUIC from other UDP.  Every ASCII letter and
    half of random first bytes have it set, so SSDP and binary data used to be
    dropped as QUIC.
    """

    def _check(self, policy_client, interface, if_name, direction, sender, dst):
        for rule_id, dport in ((98082, _SSDP_DPORT), (98083, _QUIC_DPORT)):
            result = policy_client.add_rule(
                AddRuleOptions(
                    interface=interface,
                    protocol="udp",
                    dport=dport,
                    actions=[("drop", 0)],
                    rule_id=rule_id,
                    quic_version="any",
                ),
                direction=direction,
            )
            assert result.success, f"Failed to add QUIC DROP rule: {result.message}"

        args = (policy_client, if_name, direction, sender, dst)

        ssdp = _quic_drops(*args, "ssdp", dport=_SSDP_DPORT)
        assert ssdp == 0, f"SSDP is not QUIC and should pass, got {ssdp} drops"

        binary = _quic_drops(*args, "binary", dport=_SSDP_DPORT)
        assert binary == 0, (
            f"binary data with no QUIC version should pass, got {binary} drops"
        )

        # Same 5-tuple: the non-QUIC datagrams' PASS must not stick to the flow, and
        # the Initials' DROP must, as nothing else marks "short" as QUIC here.
        initial = _quic_drops(*args, "initial", dport=_SSDP_DPORT)
        assert initial >= _DATAGRAMS, (
            f"Initials off port 443 got {initial}/{_DATAGRAMS} drops"
        )
        short = _quic_drops(*args, "short", dport=_SSDP_DPORT)
        assert short >= _DATAGRAMS, (
            f"short headers after Initials got {short}/{_DATAGRAMS} drops"
        )

        # No Initial seen on this flow: port 443 alone identifies it.
        short_443 = _quic_drops(*args, "short")
        assert short_443 >= _DATAGRAMS, (
            f"short headers on UDP/443 got {short_443}/{_DATAGRAMS} drops"
        )

    def test_ingress_quic_any_drop_ignores_other_udp(
        self,
        nodes,
        policy_client,
        attached_ingress,
        clean_ingress_rules,
        server_interface,
        server_ip_v4,
    ):
        """The client sends to the server's XDP ingress."""
        self._check(
            policy_client,
            attached_ingress,
            server_interface.if_name,
            "ingress",
            nodes["client"],
            server_ip_v4,
        )

    def test_egress_quic_any_drop_ignores_other_udp(
        self,
        nodes,
        policy_client,
        attached_egress,
        clean_egress_rules,
        server_interface,
        client_ip_v4,
    ):
        """Egress mirror: the server sends through its TC egress program."""
        self._check(
            policy_client,
            attached_egress,
            server_interface.if_name,
            "egress",
            nodes["server"],
            client_ip_v4,
        )
