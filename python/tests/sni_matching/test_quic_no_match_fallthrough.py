# Copyright (c) Peter Morrow

"""
How a QUIC flow is decided once userspace has decrypted its Initial and
extracted the SNI (``tc_quic_initial_inspect`` → userspace consumer).

The data plane hands userspace the flow's SNI rule candidates (already
narrowed by interface, prefixes, ports, QUIC version and MAC, in priority
order) plus the verdict that applies when none of them matches.  Userspace
must decide the flow exactly as the in-kernel TCP SNI path does (see
``test_no_match_fallthrough.py``):

* an SNI matching no candidate falls through to broader rules and then the
  interface default action — it used to be cached as PASS, so an allow-list
  ("PASS sni=allowed" in front of a DROP) let every other SNI through;
* only SNI rules that apply to the flow are candidates — userspace used to
  match against every UDP SNI rule in the direction, whatever its ports or
  prefixes;
* candidates are tried in priority order, not rule-id order.

Oracle: the cached verdict for the flow's pinned source port.
"""

import logging

from policy_engine_client.engine.cli.client import AddRuleOptions, PolicyAction
from tests.sni_matching.helpers import wait_for_verdict_entry

logger = logging.getLogger(__name__)

_DPORT = 443
_ALLOWED = "allowed.quic.example"


def _add(policy_client, iface, rule_id, src, actions, sni=None, dport=_DPORT):
    r = policy_client.add_rule(
        AddRuleOptions(
            interface=iface,
            src=src,
            protocol="udp",
            dport=dport,
            actions=actions,
            sni=sni,
            rule_id=rule_id,
        ),
        direction="egress",
    )
    assert r.success, f"add rule {rule_id} failed: {r.message}"


def _verdict_for(policy_client, quic_sender, client_ip_v4, sni, src_port) -> str:
    quic_sender(str(client_ip_v4), _DPORT, sni, version="v1", src_port=src_port)
    entry = wait_for_verdict_entry(policy_client, src_port, direction="egress")
    assert entry is not None, (
        f"no verdict cached for the QUIC flow from src_port={src_port} "
        f"(sni={sni}); userspace inspection did not complete"
    )
    logger.info(f"sni={sni} src_port={src_port}: verdict {entry.action}")
    return entry.action


class TestQuicSniNoMatchFallsThrough:
    def _install_allow_list(
        self, policy_client, iface, server_ip_v4, server_network_v4
    ):
        """server /32 → PASS sni=allowed; server subnet → DROP (no SNI)."""
        assert not server_network_v4.endswith("/32"), "need a subnet wider than /32"
        _add(
            policy_client,
            iface,
            960_100,
            f"{server_ip_v4}/32",
            [("pass", 0)],
            sni=_ALLOWED,
        )
        _add(policy_client, iface, 960_101, server_network_v4, [("drop", 0)])

    def test_non_matching_sni_gets_broader_drop(
        self,
        policy_client,
        attached_egress,
        clean_egress_rules,
        quic_sender,
        client_ip_v4,
        server_ip_v4,
        server_network_v4,
    ):
        self._install_allow_list(
            policy_client, attached_egress, server_ip_v4, server_network_v4
        )
        action = _verdict_for(
            policy_client, quic_sender, client_ip_v4, "blocked.quic.example", 50601
        )
        assert action == "DROP", (
            "QUIC ClientHello matching no SNI rule must fall through to the "
            f"subnet DROP rule; cached verdict was {action}"
        )

    def test_matching_sni_still_passes(
        self,
        policy_client,
        attached_egress,
        clean_egress_rules,
        quic_sender,
        client_ip_v4,
        server_ip_v4,
        server_network_v4,
    ):
        """Control: the allowed SNI is decided by its /32 PASS rule."""
        self._install_allow_list(
            policy_client, attached_egress, server_ip_v4, server_network_v4
        )
        action = _verdict_for(policy_client, quic_sender, client_ip_v4, _ALLOWED, 50602)
        assert action == "PASS", f"allowed SNI got verdict {action}, want PASS"

    def test_non_matching_sni_gets_default_drop(
        self,
        policy_client,
        attached_egress,
        clean_egress_rules,
        quic_sender,
        client_ip_v4,
        server_network_v4,
    ):
        """No broader rule: the interface default action (DROP) decides."""
        _add(
            policy_client,
            attached_egress,
            960_110,
            server_network_v4,
            [("pass", 0)],
            sni=_ALLOWED,
        )
        r = policy_client.set_default_action(
            PolicyAction.DROP, direction="egress", interface=attached_egress
        )
        assert r.success, f"set_default_action failed: {r.message}"

        action = _verdict_for(
            policy_client, quic_sender, client_ip_v4, "other.quic.example", 50603
        )
        assert action == "DROP", (
            "QUIC SNI matching no rule must get the egress default DROP; "
            f"cached verdict was {action}"
        )


class TestQuicSniCandidates:
    def test_sni_rule_for_other_port_does_not_apply(
        self,
        policy_client,
        attached_egress,
        clean_egress_rules,
        quic_sender,
        client_ip_v4,
        server_network_v4,
    ):
        """A DROP sni=X rule on udp/8443 must not decide a udp/443 flow for X.

        The udp/443 PASS sni=decoy rule makes the flow SNI-inspected; the
        8443 rule shares its SNI but not its port, so it is no candidate.
        """
        sni = "target.quic.example"
        _add(
            policy_client,
            attached_egress,
            960_200,
            server_network_v4,
            [("pass", 0)],
            sni="decoy.quic.example",
        )
        _add(
            policy_client,
            attached_egress,
            960_201,
            server_network_v4,
            [("drop", 0)],
            sni=sni,
            dport=8443,
        )
        action = _verdict_for(policy_client, quic_sender, client_ip_v4, sni, 50604)
        assert action == "PASS", (
            "an SNI rule for another port was applied to the flow; cached "
            f"verdict was {action}"
        )

    def test_candidates_tried_in_priority_order(
        self,
        policy_client,
        attached_egress,
        clean_egress_rules,
        quic_sender,
        client_ip_v4,
        server_network_v4,
    ):
        """Two SNI rules in one entry both match: the first-placed one wins.

        Rules in a dst entry are evaluated in insertion order.  The PASS rule
        is added first but has the higher rule id; ordering by rule id would
        pick the DROP rule instead.
        """
        _add(
            policy_client,
            attached_egress,
            960_390,
            server_network_v4,
            [("pass", 0)],
            sni="*.order.quic.example",
        )
        _add(
            policy_client,
            attached_egress,
            960_310,
            server_network_v4,
            [("drop", 0)],
            sni="a.order.quic.example",
        )
        action = _verdict_for(
            policy_client, quic_sender, client_ip_v4, "a.order.quic.example", 50605
        )
        assert action == "PASS", (
            "the higher-priority (first-placed) SNI rule should decide the "
            f"flow; cached verdict was {action}"
        )
