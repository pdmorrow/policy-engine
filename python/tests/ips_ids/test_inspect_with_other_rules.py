# Copyright (c) Peter Morrow

"""
Traffic that an INSPECT rule sends to Suricata must still obey the other rules
that match it.

The INSPECT action caches a short PASS verdict, so that a flow isn't sent to
Suricata again on every packet.  That verdict must not let the flow past a rule
that blocks it.
"""

import base64
import logging

import pytest

from policy_engine_client.engine.cli.client import AddRuleOptions

logger = logging.getLogger(__name__)

_PORT = 4433
_ALLOWED = "allowed.example"
_BLOCKED = "blocked.example"

# Answers any connection's first bytes, so the probe can tell whether its
# ClientHello arrived.
_ECHO_SERVER = f"""
import socket, threading
s = socket.create_server(("", {_PORT}), backlog=64)
def serve(c):
    try:
        if c.recv(4096):
            c.sendall(b"got it")
    except OSError:
        pass
    c.close()
while True:
    threading.Thread(target=serve, args=(s.accept()[0],), daemon=True).start()
"""

# Usage: <server ip> <sni>.  Opens 5 connections and prints for how many the
# server got the ClientHello.
_TLS_PROBE = f"""
import socket, ssl, sys
host, sni = sys.argv[1:]
out = ssl.MemoryBIO()
try:
    ssl.create_default_context().wrap_bio(
        ssl.MemoryBIO(), out, server_hostname=sni).do_handshake()
except ssl.SSLWantReadError:
    pass
hello, answered = out.read(), 0
for _ in range(5):
    try:
        with socket.create_connection((host, {_PORT}), timeout=1.5) as s:
            s.sendall(hello)
            answered += s.recv(16) == b"got it"
    except OSError:
        pass
print(answered)
"""


def _run_python(node, code: str, args: str = "") -> str:
    encoded = base64.b64encode(code.encode()).decode()
    return node.ssh_command(
        f"echo {encoded} | base64 -d > /tmp/probe.py && python3 /tmp/probe.py {args}",
        timeout=30,
    )


@pytest.fixture(scope="module")
def echo_server(nodes):
    encoded = base64.b64encode(_ECHO_SERVER.encode()).decode()
    nodes["server"].ssh_command(
        f"echo {encoded} | base64 -d > /tmp/echo.py; "
        "sudo systemd-run --unit=tls-echo python3 /tmp/echo.py"
    )
    yield
    nodes["server"].ssh_command("sudo systemctl stop tls-echo || true")


def _answered(nodes, server_ip, sni: str) -> int:
    n = int(_run_python(nodes["client"], _TLS_PROBE, f"{server_ip} {sni}"))
    logger.info(f"{sni}: {n} of 5 connections answered")
    return n


@pytest.mark.parametrize("sni_rule", [True, False], ids=["sni-drop", "plain-drop"])
def test_drop_rule_applies_to_inspected_traffic(
    nodes,
    policy_client,
    attached_ingress,
    clean_ingress_rules,
    ips_mode_enabled,
    echo_server,
    server_ip_v4,
    client_network_v4,
    sni_rule,
):
    def add(rule_id, **kwargs):
        r = policy_client.add_rule(
            AddRuleOptions(
                interface=attached_ingress,
                src=client_network_v4,
                protocol="tcp",
                rule_id=rule_id,
                **kwargs,
            ),
            direction="ingress",
        )
        assert r.success, f"add_rule failed: {r.message}"

    add(940_100, actions=[("inspect", 0), ("pass", 1)])
    redirects = policy_client.get_stats(
        attached_ingress, direction="ingress"
    ).global_stats.inspect_redirects
    assert _answered(nodes, server_ip_v4, _BLOCKED) == 5, "nothing blocks it yet"
    after = policy_client.get_stats(
        attached_ingress, direction="ingress"
    ).global_stats.inspect_redirects
    assert after > redirects, "the INSPECT rule did not match"

    add(
        940_101,
        dport=_PORT,
        actions=[("drop", 0)],
        **({"sni": _BLOCKED} if sni_rule else {}),
    )
    assert _answered(nodes, server_ip_v4, _BLOCKED) == 0
    if sni_rule:
        assert _answered(nodes, server_ip_v4, _ALLOWED) == 5
