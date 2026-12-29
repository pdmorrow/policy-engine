# Copyright (c) Peter Morrow

"""
A new connection that reuses an earlier one's addresses and ports is judged by
its own SNI.

SNI verdicts are cached by 5-tuple, but the site name belongs to the
connection.  A client that opens a connection to an allowed site and then one to
a blocked site from the same source port must not get the second through on the
first one's verdict, nor the other way round.  The datapath tells a new
connection by its SYN (TCP) or by its Destination Connection ID (QUIC); see
``fv_new_connection`` in policy_common.h.
"""

import logging
import time
from dataclasses import dataclass
from typing import Callable

import pytest

from policy_engine_client.engine.cli.client import AddRuleOptions
from tests.sni_matching.helpers import find_verdict_by_src_port, policy_drops

logger = logging.getLogger(__name__)

_DPORT = 443
_ALLOWED = "allowed.example"
_BLOCKED = "blocked.example"
_VERDICT_BUDGET_S = 5.0


@dataclass
class _Path:
    direction: str
    iface: str
    transport: str
    send: Callable  # (sni, src_port, **kwargs)
    client: object

    def action(self, src_port: int):
        """The live cached verdict for `src_port`, or None."""
        entry = find_verdict_by_src_port(self.client, src_port, self.direction)
        return entry.action if entry is not None and not entry.expired else None

    def wait_action(self, src_port: int, want: str):
        """The cached verdict once it is `want`, else what it was at the end."""
        deadline = time.monotonic() + _VERDICT_BUDGET_S
        while (got := self.action(src_port)) != want and time.monotonic() < deadline:
            time.sleep(0.1)
        return got

    def drops(self) -> int:
        return policy_drops(self.client, self.iface, self.direction)


@pytest.fixture(params=["tcp", "quic-v1", "quic-v2"])
def transport(request):
    return request.param


@pytest.fixture(params=["v4", "v6"])
def family(request):
    return request.param


@pytest.fixture(params=["egress", "ingress"])
def path(request, transport, family, policy_client):
    """Block one site in one direction; everything else passes."""
    direction = request.param
    suffix = "" if direction == "egress" else "_ingress"
    if transport == "tcp":
        request.getfixturevalue(f"tcp_sni_listener{suffix}")
        sender = request.getfixturevalue(f"tls_sender{suffix}")
        extra = {"abort": True}
    else:
        sender = request.getfixturevalue(f"quic_sender{suffix}")
        extra = {"version": transport.removeprefix("quic-")}
    target = "client" if direction == "egress" else "server"
    target_ip = str(request.getfixturevalue(f"{target}_ip_{family}"))
    iface = request.getfixturevalue(f"attached_{direction}")
    request.getfixturevalue(f"clean_{direction}_rules")

    r = policy_client.add_rule(
        AddRuleOptions(
            interface=iface,
            dst=f"{target_ip}/{32 if family == 'v4' else 128}",
            protocol="tcp" if transport == "tcp" else "udp",
            dport=_DPORT,
            actions=[("drop", 0)],
            sni=_BLOCKED,
            rule_id=917_100,
        ),
        direction=direction,
    )
    assert r.success, f"add_rule failed: {r.message}"

    def send(sni: str, src_port: int, **kwargs) -> None:
        sender(target_ip, _DPORT, sni, src_port=src_port, **extra, **kwargs)

    return _Path(direction, iface, transport, send, policy_client)


class TestSourcePortReuse:
    def test_each_connection_gets_its_own_verdict(self, path):
        src_port = 50701
        for i, (sni, want) in enumerate(
            [
                (_ALLOWED, "PASS"),
                (_BLOCKED, "DROP"),
                (_ALLOWED, "PASS"),
                (_BLOCKED, "DROP"),
            ]
        ):
            path.send(sni, src_port)
            got = path.wait_action(src_port, want)
            logger.info(f"{path.direction} {path.transport} #{i} {sni}: {got}")
            assert got == want, f"connection {i} to {sni}: verdict {got}, not {want}"

    def test_later_packets_keep_the_verdict(self, path):
        """Re-checking new connections must not reopen a blocked one."""
        src_port = 50702
        if path.transport == "tcp":
            # The first segment is dropped, and so is everything after it.
            path.send(_BLOCKED, src_port, repeat=3)
            assert path.wait_action(src_port, "DROP") == "DROP"
            return
        path.send(_BLOCKED, src_port)
        assert path.wait_action(src_port, "DROP") == "DROP"
        # Same as a client's Initials once the server has answered: another
        # connection ID, and nothing in it that can be decrypted.
        path.send(_BLOCKED, src_port, other_dcid=True)
        time.sleep(1)
        assert path.action(src_port) == "DROP"
