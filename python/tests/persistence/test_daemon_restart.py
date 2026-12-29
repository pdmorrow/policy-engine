# Copyright (c) Peter Morrow

"""
Enforcement across daemon restarts (without a reboot).

With stop behavior "preserve-state", or after a crash, the BPF programs stay
attached while the daemon is down.  The next start fills its own programs with
the saved rules before they replace the old ones, so there must be no moment
at which blocked traffic gets through.  Afterwards the new programs must be the
ones that decide: rule changes have to take effect.
"""

import logging
import time

import pytest

from netsim.testkit.nping_utils import send_ping
from policy_engine_client.engine.cli.client import (
    AddRuleOptions,
    PolicyAction,
    WeeklyWindow,
)
from tests.persistence.conftest import _wait_for_policy_engine_http

logger = logging.getLogger(__name__)

_BLOCKED_SNI = "blocked.example.com"
_TLS_PORT = 4433

# Answers any connection's first bytes, so the probe can tell whether its
# ClientHello arrived.
_ECHO_SERVER = f"""
import socket, threading
s = socket.create_server(("", {_TLS_PORT}), backlog=512)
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

# Usage: <server ip> <sni> <seconds>.  Prints "<attempts> <answered>".
_TLS_PROBE = f"""
import socket, ssl, sys, threading, time
host, sni, end = sys.argv[1], sys.argv[2], time.monotonic() + float(sys.argv[3])
ctx = ssl.create_default_context()
out = ssl.MemoryBIO()
try:
    ctx.wrap_bio(ssl.MemoryBIO(), out, server_hostname=sni).do_handshake()
except ssl.SSLWantReadError:
    pass
hello, results = out.read(), []
def probe():
    try:
        with socket.create_connection((host, {_TLS_PORT}), timeout=2) as c:
            c.settimeout(0.5)
            c.sendall(hello)
            results.append(bool(c.recv(16)))
    except OSError:
        results.append(False)
threads = []
while time.monotonic() < end:
    threads.append(threading.Thread(target=probe)); threads[-1].start()
    time.sleep(0.02)
for t in threads:
    t.join()
print(len(results), sum(results))
"""


def _write_script(node, path: str, text: str) -> None:
    node.ssh_command(f"cat > {path} <<'PYEOF'\n{text}\nPYEOF")


def _pings_answered(client, server_ip) -> bool:
    return send_ping(client, str(server_ip), count=3, timeout=5).success


def _start_flood(client, server_ip, seconds: int) -> None:
    """Ping 50 times a second in the background."""
    client.ssh_command(
        f"nohup sudo ping -i 0.02 -c {seconds * 50} -W 1 {server_ip} "
        "> /tmp/flood.log 2>&1 &"
    )


def _flood_received(client, seconds: int) -> int:
    out = client.ssh_command(
        "while pgrep -x ping >/dev/null; do sleep 0.2; done; "
        "grep 'packets transmitted' /tmp/flood.log",
        timeout=seconds + 30,
    )
    logger.info(f"flood: {out}")
    sent, received = (int(p.split()[0]) for p in out.split(",")[:2])
    assert sent == seconds * 50, out
    return received


def _wait_until_down(server, timeout: int = 15) -> None:
    server.ssh_command(
        f"for i in $(seq {timeout * 5}); do "
        "pgrep -x policy-engine >/dev/null || exit 0; sleep 0.2; done; exit 1",
        timeout=timeout + 10,
    )


@pytest.fixture
def engine(
    nodes,
    graphql_policy_client,
    server_interface,
    server_ip_v4,
    configure_node_interfaces,
    nmap_installed,
):
    """Both directions attached, no rules, stop behavior preserve-state."""
    client = graphql_policy_client
    iface = server_interface.if_name
    for direction in ("ingress", "egress"):
        attach = getattr(client, f"attach_{direction}")(iface)
        assert attach.success, attach.message
        client.flush_rules(direction=direction, interface=iface)
        client.set_default_action(
            PolicyAction.PASS, direction=direction, interface=iface
        )
    result = client.configure_stop_behavior("preserve-state")
    assert result.success, result.message
    # Without this, a broken test network would look like blocked traffic.
    assert _pings_answered(nodes["client"], server_ip_v4)
    yield client
    nodes["server"].ssh_command("sudo systemctl start policy-engine", timeout=30)
    _wait_for_policy_engine_http(nodes["server"])
    for direction in ("ingress", "egress"):
        client.flush_rules(direction=direction, interface=iface)
        getattr(client, f"detach_{direction}")(iface)
    client.configure_stop_behavior("clear-state")


def _add(client, iface, direction, rule_id, **match) -> None:
    result = client.add_rule(
        AddRuleOptions(
            interface=iface,
            actions=[(PolicyAction.DROP, 0)],
            rule_id=rule_id,
            **match,
        ),
        direction=direction,
    )
    assert result.success, result.message


def _rule_ids(client, direction) -> set:
    return {r.rule_id for r in client.list_rules(direction=direction)}


@pytest.mark.parametrize("direction", ["ingress", "egress"])
@pytest.mark.parametrize("how", ["restart", "crash"])
def test_rules_stay_enforced_and_can_be_changed(
    nodes,
    engine,
    server_interface,
    server_ip_v4,
    client_ip_v4,
    direction,
    how,
):
    server, client = nodes["server"], nodes["client"]
    iface = server_interface.if_name
    # The client's address is the source of incoming and the destination of
    # outgoing packets.
    match = {
        "src" if direction == "ingress" else "dst": f"{client_ip_v4}/32",
        "protocol": "icmp",
    }
    _add(engine, iface, direction, 501, **match)
    assert not _pings_answered(client, server_ip_v4)

    seconds = 15
    _start_flood(client, server_ip_v4, seconds)
    time.sleep(1)
    if how == "restart":
        server.ssh_command("sudo systemctl restart policy-engine", timeout=30)
    else:
        # systemd starts it again after RestartSec=5
        server.ssh_command("sudo pkill -9 -x policy-engine", timeout=10)
        time.sleep(1)
    _wait_for_policy_engine_http(server)
    assert _flood_received(client, seconds) == 0, (
        "blocked traffic got through during the restart"
    )

    # The rule is known, and changing it takes effect.
    assert _rule_ids(engine, direction) == {501}
    result = engine.delete_rule(iface, 501, direction=direction)
    assert result.success, result.message
    assert _pings_answered(client, server_ip_v4), "deleted rule still enforced"
    _add(engine, iface, direction, 502, **match)
    assert not _pings_answered(client, server_ip_v4), "new rule not enforced"


def test_only_one_filter_after_repeated_restarts(nodes, engine, server_interface):
    server = nodes["server"]
    iface = server_interface.if_name
    for _ in range(3):
        server.ssh_command("sudo systemctl restart policy-engine", timeout=30)
        _wait_for_policy_engine_http(server)
    out = server.ssh_command(f"sudo tc filter show dev {iface} egress")
    assert out.count("direct-action") == 1, out


def test_rules_enforced_while_stopped(
    nodes, engine, server_interface, server_ip_v4, client_ip_v4
):
    server, client = nodes["server"], nodes["client"]
    _add(
        engine,
        server_interface.if_name,
        "ingress",
        503,
        src=f"{client_ip_v4}/32",
        protocol="icmp",
    )
    server.ssh_command("sudo systemctl stop policy-engine", timeout=30)
    _wait_until_down(server)
    assert not _pings_answered(client, server_ip_v4)


def test_detach_after_restart_stops_enforcement(
    nodes, engine, server_interface, server_ip_v4, client_ip_v4
):
    server, client = nodes["server"], nodes["client"]
    iface = server_interface.if_name
    _add(engine, iface, "ingress", 504, src=f"{client_ip_v4}/32", protocol="icmp")
    server.ssh_command("sudo systemctl restart policy-engine", timeout=30)
    _wait_for_policy_engine_http(server)
    assert not _pings_answered(client, server_ip_v4)
    result = engine.detach_ingress(iface)
    assert result.success, result.message
    assert _pings_answered(client, server_ip_v4)


def test_sni_rule_enforced_during_restart(
    nodes, engine, server_interface, server_ip_v4
):
    """
    SNI rules work through a tail call, which the kernel cuts off if nothing
    keeps the old program array open while the new daemon starts.
    """
    server, client = nodes["server"], nodes["client"]
    _write_script(server, "/tmp/echo_server.py", _ECHO_SERVER)
    _write_script(client, "/tmp/tls_probe.py", _TLS_PROBE)
    server.ssh_command("nohup python3 /tmp/echo_server.py > /tmp/echo.log 2>&1 &")

    def probe(sni: str, seconds: int) -> tuple:
        out = client.ssh_command(
            f"python3 /tmp/tls_probe.py {server_ip_v4} {sni} {seconds}",
            timeout=seconds + 30,
        )
        attempts, answered = map(int, out.split())
        logger.info(f"{sni}: {answered} of {attempts} answered")
        return attempts, answered

    try:
        time.sleep(1)
        _add(
            engine,
            server_interface.if_name,
            "ingress",
            505,
            protocol="tcp",
            dport=_TLS_PORT,
            sni=_BLOCKED_SNI,
        )
        attempts, answered = probe("allowed.example.com", 2)
        assert answered == attempts > 0

        server.ssh_command(
            "nohup sh -c 'sleep 2; sudo systemctl restart policy-engine' "
            "> /dev/null 2>&1 &"
        )
        attempts, answered = probe(_BLOCKED_SNI, 12)
        assert attempts > 100
        # A ClientHello can span two segments.  If the new program sees only the
        # second one, it can't tell the SNI, and the rest of the policy decides.
        # That can happen to a connection opened in the few ms around the swap;
        # an actual gap in enforcement lets through far more.
        assert answered <= 2, f"{answered} of {attempts} blocked ClientHellos passed"

        _wait_for_policy_engine_http(server)
        attempts, answered = probe("allowed.example.com", 2)
        assert answered == attempts > 0
    finally:
        server.ssh_command("pkill -f '[e]cho_server.py' || true")


def test_scheduled_rule_outside_its_window_survives_restart(
    nodes, engine, server_interface, client_ip_v4
):
    """Not in the BPF maps at the time, so only the state file knows it."""
    server = nodes["server"]
    now = int(server.ssh_command("date -u +%w"))
    day = (now + 3) % 7
    result = engine.add_rule(
        AddRuleOptions(
            interface=server_interface.if_name,
            src=f"{client_ip_v4}/32",
            protocol="icmp",
            actions=[(PolicyAction.DROP, 0)],
            rule_id=506,
            schedule_windows=[WeeklyWindow(day, 3, 0, day, 4, 0)],
            schedule_tz="UTC",
        ),
        direction="ingress",
    )
    assert result.success, result.message
    server.ssh_command("sudo systemctl restart policy-engine", timeout=30)
    _wait_for_policy_engine_http(server)
    managed = {r.rule_id: r for r in engine.managed_rules(direction="ingress")}
    assert 506 in managed, f"scheduled rule lost in the restart: {managed}"
    assert managed[506].rule_state == "inactive"


def _add_ttl_rule(client, iface, client_ip, rule_id: int, seconds: int) -> None:
    _add(
        client,
        iface,
        "ingress",
        rule_id,
        src=f"{client_ip}/32",
        protocol="icmp",
        expires_after_secs=seconds,
    )


def test_ttl_rule_keeps_its_end(
    nodes, engine, server_interface, server_ip_v4, client_ip_v4
):
    """The time that has passed before the restart counts."""
    server, client = nodes["server"], nodes["client"]
    start = time.monotonic()
    _add_ttl_rule(engine, server_interface.if_name, client_ip_v4, 507, 40)

    def end():
        rules = {r.rule_id: r for r in engine.managed_rules(direction="ingress")}
        return rules[507].expires_at_ms if 507 in rules else None

    before = end()
    assert before is not None
    time.sleep(15)
    server.ssh_command("sudo systemctl restart policy-engine", timeout=30)
    _wait_for_policy_engine_http(server)
    assert end() == before
    assert not _pings_answered(client, server_ip_v4)
    assert time.monotonic() - start < 38, "too slow to tell"
    # With its full time starting over, it would last until 55 s or later.
    time.sleep(max(0, start + 45 - time.monotonic()))
    assert end() is None
    assert _pings_answered(client, server_ip_v4)


def test_ttl_rule_that_ends_while_stopped(
    nodes, engine, server_interface, server_ip_v4, client_ip_v4
):
    server, client = nodes["server"], nodes["client"]
    _add_ttl_rule(engine, server_interface.if_name, client_ip_v4, 508, 5)
    server.ssh_command("sudo systemctl stop policy-engine", timeout=30)
    _wait_until_down(server)
    time.sleep(6)
    server.ssh_command("sudo systemctl start policy-engine", timeout=30)
    _wait_for_policy_engine_http(server)
    assert _rule_ids(engine, "ingress") == set()
    assert not engine.managed_rules(direction="ingress")
    assert _pings_answered(client, server_ip_v4)
