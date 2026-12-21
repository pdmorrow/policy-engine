# Copyright (c) Peter Morrow

"""
SNI rules still apply when IPv6 extension headers push the TCP header deep
into the packet.

The parser walks an IPv6 extension header chain of up to IPV6_MAX_HDR_CHAIN
bytes, but the in-kernel SNI inspector used to give up on any packet whose
L4 header sat more than 512 bytes in: it reported "no ClientHello", the flow
got the no-SNI verdict, and a padding Destination Options header was enough
to walk past an SNI DROP rule.  The inspector's bound is now MAX_L4_OFF, the
deepest offset the parser can return.

The sender sets a 1024-byte Destination Options header on its socket
(IPV6_DSTOPTS), so every segment, the ClientHello included, carries its TCP
header at offset 14 + 40 + 1024 = 1078.  QUIC is not covered: a 1200-byte
Initial behind that header exceeds the 1500-byte MTU and is fragmented, and
userspace cannot decrypt a fragment.

Oracle: ``policy_drops`` on the egress interface.
"""

import logging
import time

import pytest

from policy_engine_client.engine.cli.client import AddRuleOptions
from tests.sni_matching.helpers import policy_drops

logger = logging.getLogger(__name__)

_DPORT = 443
_BLOCKED = "blocked.example"
_DSTOPTS_LEN = 1024


@pytest.fixture
def sni_drop_rule_v6(policy_client, attached_egress, clean_egress_rules, server_ip_v6):
    r = policy_client.add_rule(
        AddRuleOptions(
            interface=attached_egress,
            src=f"{server_ip_v6}/128",
            protocol="tcp",
            dport=_DPORT,
            actions=[("drop", 0)],
            sni=_BLOCKED,
            rule_id=913_100,
        ),
        direction="egress",
    )
    assert r.success, f"add SNI DROP rule failed: {r.message}"
    return attached_egress


def _drops(policy_client, iface, tls_sender, client_ip_v6, sni, dstopts) -> int:
    before = policy_drops(policy_client, iface)
    tls_sender(str(client_ip_v6), _DPORT, sni, dstopts=dstopts)
    time.sleep(0.5)
    delta = policy_drops(policy_client, iface) - before
    logger.info(f"sni={sni} dstopts={dstopts}: policy_drops delta={delta}")
    return delta


@pytest.mark.usefixtures("tcp_sni_listener")
class TestSniDeepL4Offset:
    @pytest.mark.parametrize("dstopts", [0, _DSTOPTS_LEN], ids=["plain", "dstopts"])
    def test_blocked_sni_is_dropped(
        self, policy_client, sni_drop_rule_v6, tls_sender, client_ip_v6, dstopts
    ):
        """The SNI DROP rule fires with and without the extension header."""
        delta = _drops(
            policy_client, sni_drop_rule_v6, tls_sender, client_ip_v6, _BLOCKED, dstopts
        )
        assert delta >= 1, (
            f"ClientHello for {_BLOCKED} with a {dstopts}-byte Destination "
            f"Options header was not dropped (policy_drops delta={delta})"
        )

    def test_other_sni_passes(
        self, policy_client, sni_drop_rule_v6, tls_sender, client_ip_v6
    ):
        """Control: another SNI behind the same header is not dropped."""
        delta = _drops(
            policy_client,
            sni_drop_rule_v6,
            tls_sender,
            client_ip_v6,
            "other.example",
            _DSTOPTS_LEN,
        )
        assert delta == 0, f"non-matching SNI was dropped (policy_drops delta={delta})"
