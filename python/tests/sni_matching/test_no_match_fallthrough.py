# Copyright (c) Peter Morrow

"""
What a TLS flow gets when none of its SNI rules match (TCP path, in-kernel
``tc_sni_inspect``).

SNI rules that don't match simply don't apply, so the flow must get what the
rest of the policy says: broader prefixes, then the interface default action.
The datapath used to PASS (and cache PASS for) any ClientHello that matched no
SNI rule, so an allow-list — "PASS sni=allowed" in front of a broader DROP —
let every other SNI through.

Topology of the rules used here (egress, tcp/443, server as source):

* server /32        → PASS, sni=allowed.example   (SNI-gated, most specific)
* server subnet     → DROP                        (no SNI, broader)

Oracle: ``policy_drops`` on the egress interface (TCP SNI tests can't read
the verdict action; see ``test_actions.py``).
"""

import logging
import time

import pytest

from policy_engine_client.engine.cli.client import AddRuleOptions
from tests.sni_matching.helpers import policy_drops

logger = logging.getLogger(__name__)

_DPORT = 443
_ALLOWED = "allowed.example"


def _install_allow_list(
    policy_client, attached_egress, server_ip_v4, server_network_v4
):
    assert not server_network_v4.endswith("/32"), "need a subnet wider than /32"
    r = policy_client.add_rule(
        AddRuleOptions(
            interface=attached_egress,
            src=f"{server_ip_v4}/32",
            protocol="tcp",
            dport=_DPORT,
            actions=[("pass", 0)],
            sni=_ALLOWED,
            rule_id=910_100,
        ),
        direction="egress",
    )
    assert r.success, f"add SNI allow rule failed: {r.message}"
    r = policy_client.add_rule(
        AddRuleOptions(
            interface=attached_egress,
            src=server_network_v4,
            protocol="tcp",
            dport=_DPORT,
            actions=[("drop", 0)],
            rule_id=910_101,
        ),
        direction="egress",
    )
    assert r.success, f"add subnet DROP rule failed: {r.message}"


@pytest.mark.usefixtures("tcp_sni_listener")
class TestTcpSniNoMatchFallsThrough:
    def test_non_matching_sni_gets_broader_drop(
        self,
        policy_client,
        attached_egress,
        clean_egress_rules,
        tls_sender,
        client_ip_v4,
        server_ip_v4,
        server_network_v4,
    ):
        """A ClientHello for another SNI must fall through to the subnet DROP."""
        _install_allow_list(
            policy_client, attached_egress, server_ip_v4, server_network_v4
        )

        before = policy_drops(policy_client, attached_egress)
        tls_sender(client_ip_v4, _DPORT, "blocked.example")
        time.sleep(0.5)
        delta = policy_drops(policy_client, attached_egress) - before

        logger.info(f"non-matching SNI: policy_drops delta={delta}")
        assert delta >= 1, (
            "ClientHello matching no SNI rule was not dropped by the broader "
            f"subnet DROP rule (policy_drops delta={delta})"
        )

    def test_matching_sni_still_passes(
        self,
        policy_client,
        attached_egress,
        clean_egress_rules,
        tls_sender,
        client_ip_v4,
        server_ip_v4,
        server_network_v4,
    ):
        """Control: the allowed SNI is passed by its /32 rule, never dropped."""
        _install_allow_list(
            policy_client, attached_egress, server_ip_v4, server_network_v4
        )

        before = policy_drops(policy_client, attached_egress)
        tls_sender(client_ip_v4, _DPORT, _ALLOWED)
        time.sleep(0.5)
        delta = policy_drops(policy_client, attached_egress) - before

        logger.info(f"matching SNI: policy_drops delta={delta}")
        assert delta == 0, (
            f"allowed SNI was dropped (policy_drops delta={delta}); the SNI "
            "PASS rule should decide the flow"
        )
