# Copyright (c) Peter Morrow

"""
TCP segments that carry payload but no provable SNI must settle the flow as
"no SNI rule matched", on both inspectors (TC egress and XDP ingress).

The inspectors used to settle a flow only once they parsed a ClientHello
that had an SNI extension. Anything else (a ClientHello with no SNI, one split
so the SNI is in a later segment, or a payload that isn't TLS at all) was
passed uncached, and so was every later segment. Under an SNI allow-list,
"PASS sni=allowed" in front of a broader DROP, a client got through just by
not naming a site.

Rules (tcp/443, keyed on the sender's address):

* sender /32      → PASS, sni=allowed.example   (SNI-gated, most specific)
* sender subnet   → DROP                        (no SNI, broader)

Oracle: ``policy_drops`` in the direction under test.
"""

import logging
import time
from dataclasses import dataclass
from typing import Callable

import pytest

from policy_engine_client.engine.cli.client import AddRuleOptions
from tests.sni_matching.helpers import policy_drops

logger = logging.getLogger(__name__)

_DPORT = 443
_ALLOWED = "allowed.example"
# Record header (5) + handshake header (4) + 7 bytes of the random: the SNI
# extension is in the second segment.
_SPLIT_BEFORE_SNI = 16


@dataclass
class _Dir:
    direction: str
    iface: str
    send: Callable
    target_ip: str


@pytest.fixture(params=["egress", "ingress"])
def path(request, server_ip_v4, client_ip_v4, server_network_v4, client_network_v4):
    """Install the allow-list for one direction and return how to drive it."""
    direction = request.param
    if direction == "egress":
        request.getfixturevalue("tcp_sni_listener")
        iface = request.getfixturevalue("attached_egress")
        request.getfixturevalue("clean_egress_rules")
        send = request.getfixturevalue("tls_sender")
        sender_ip, sender_net, target_ip = server_ip_v4, server_network_v4, client_ip_v4
    else:
        request.getfixturevalue("tcp_sni_listener_ingress")
        iface = request.getfixturevalue("attached_ingress")
        request.getfixturevalue("clean_ingress_rules")
        send = request.getfixturevalue("tls_sender_ingress")
        sender_ip, sender_net, target_ip = client_ip_v4, client_network_v4, server_ip_v4
    assert not str(sender_net).endswith("/32"), "need a subnet wider than /32"

    policy_client = request.getfixturevalue("policy_client")
    for opts in (
        AddRuleOptions(
            interface=iface,
            src=f"{sender_ip}/32",
            protocol="tcp",
            dport=_DPORT,
            actions=[("pass", 0)],
            sni=_ALLOWED,
            rule_id=916_100,
        ),
        AddRuleOptions(
            interface=iface,
            src=str(sender_net),
            protocol="tcp",
            dport=_DPORT,
            actions=[("drop", 0)],
            rule_id=916_101,
        ),
    ):
        r = policy_client.add_rule(opts, direction=direction)
        assert r.success, f"add_rule {opts.rule_id} failed: {r.message}"
    return _Dir(direction, iface, send, str(target_ip))


def _drops_from(policy_client, path: _Dir, **send_kwargs) -> int:
    before = policy_drops(policy_client, path.iface, path.direction)
    sni = send_kwargs.pop("sni", "blocked.example")
    path.send(path.target_ip, _DPORT, sni, **send_kwargs)
    time.sleep(0.5)
    delta = policy_drops(policy_client, path.iface, path.direction) - before
    logger.info(f"{path.direction} {send_kwargs}: policy_drops delta={delta}")
    return delta


class TestPayloadWithoutSniFallsThrough:
    def test_clienthello_without_sni_is_dropped(self, policy_client, path):
        delta = _drops_from(policy_client, path, no_sni=True)
        assert delta >= 1, (
            f"[{path.direction}] ClientHello with no SNI extension got past the "
            f"SNI allow-list (policy_drops delta={delta})"
        )

    def test_split_clienthello_is_dropped(self, policy_client, path):
        delta = _drops_from(policy_client, path, split=_SPLIT_BEFORE_SNI)
        assert delta >= 1, (
            f"[{path.direction}] ClientHello whose SNI is in its second segment "
            f"got past the SNI allow-list (policy_drops delta={delta})"
        )

    def test_non_tls_payload_is_dropped(self, policy_client, path):
        delta = _drops_from(policy_client, path, raw="GET / HTTP/1.0\r\n\r\n")
        assert delta >= 1, (
            f"[{path.direction}] non-TLS payload got past the SNI allow-list "
            f"(policy_drops delta={delta})"
        )

    def test_one_byte_payload_is_dropped(self, policy_client, path):
        """A 1-byte segment fits in a padded minimum-size frame: XDP must
        read the IP length, not the frame length, to see the payload."""
        delta = _drops_from(policy_client, path, raw="x")
        assert delta >= 1, (
            f"[{path.direction}] 1-byte payload got past the SNI allow-list "
            f"(policy_drops delta={delta})"
        )

    def test_allowed_sni_still_passes(self, policy_client, path):
        """Control: the handshake (no payload) and the allowed ClientHello
        are never dropped."""
        delta = _drops_from(policy_client, path, sni=_ALLOWED)
        assert delta == 0, (
            f"[{path.direction}] allowed SNI was dropped (policy_drops delta={delta})"
        )
