# Copyright (c) Peter Morrow

"""
Rules without a source and destination address.

They apply to IPv4 and IPv6, are listed once, and are removed as a whole.  The
exception is ICMP: `icmp` is IPv4 only, so that dropping it doesn't break IPv6,
which needs ICMPv6 to find its neighbours.
"""

import pytest

from policy_engine_client.engine.cli.client import AddRuleOptions

_PORT = 5005


@pytest.fixture(scope="module")
def listener(nodes, policy_engine_service):
    """A TCP server for both IP versions on the server node."""
    server = nodes["server"]
    server.ssh_command(
        "cat > /tmp/listener.py <<'PYEOF'\n"
        "import socket\n"
        f"s = socket.create_server(('::', {_PORT}), family=socket.AF_INET6,\n"
        "                         dualstack_ipv6=True)\n"
        "while True:\n"
        "    s.accept()[0].close()\n"
        "PYEOF\n"
        "nohup python3 /tmp/listener.py > /tmp/listener.log 2>&1 &"
    )
    yield
    server.ssh_command("pkill -f '[l]istener.py' || true")


@pytest.fixture
def connects(nodes, listener, server_ip_v4, server_ip_v6):
    """Returns which IP versions the client can connect to the server with."""

    def check() -> set:
        out = nodes["client"].ssh_command(
            "python3 - <<'PYEOF'\n"
            "import socket\n"
            f"for v, ip in ((4, '{server_ip_v4}'), (6, '{server_ip_v6}')):\n"
            "    for attempt in range(2):\n"
            "        try:\n"
            f"            socket.create_connection((ip, {_PORT}), timeout=2).close()\n"
            "        except OSError:\n"
            "            continue\n"
            "        print(v)\n"
            "        break\n"
            "PYEOF",
            timeout=30,
        )
        return {int(v) for v in out.split()}

    return check


def _drop(iface, rule_id, protocol="tcp", **match) -> AddRuleOptions:
    return AddRuleOptions(
        interface=iface,
        protocol=protocol,
        actions=[("drop", 0)],
        rule_id=rule_id,
        **match,
    )


def _add(client, options, direction="ingress") -> None:
    result = client.add_rule(options, direction=direction)
    assert result.success, result.message


@pytest.mark.parametrize("direction", ["ingress", "egress"])
def test_drops_ipv4_and_ipv6_and_is_one_rule(
    request, policy_client, connects, direction
):
    iface = request.getfixturevalue(f"attached_{direction}")
    request.getfixturevalue(f"clean_{direction}_rules")
    assert connects() == {4, 6}

    port = "dport" if direction == "ingress" else "sport"
    _add(policy_client, _drop(iface, 701, **{port: _PORT}), direction)
    assert connects() == set()

    rules = policy_client.list_rules(direction=direction)
    assert [(r.rule_id, r.src_prefix, r.dst_prefix) for r in rules] == [
        (701, "any", "any")
    ]

    result = policy_client.delete_rule(iface, 701, direction=direction)
    assert result.success, result.message
    assert policy_client.list_rules(direction=direction) == []
    assert connects() == {4, 6}


def test_flush_removes_both(
    policy_client, attached_ingress, clean_ingress_rules, connects
):
    _add(policy_client, _drop(attached_ingress, 702, dport=_PORT))
    assert connects() == set()
    result = policy_client.flush_rules(direction="ingress", interface=attached_ingress)
    assert result.success, result.message
    assert connects() == {4, 6}


@pytest.mark.parametrize("src,left", [("0.0.0.0/0", 6), ("::/0", 4)])
def test_all_of_one_version_stays_that_version(
    policy_client, attached_ingress, clean_ingress_rules, connects, src, left
):
    _add(policy_client, _drop(attached_ingress, 703, src=src, dport=_PORT))
    assert connects() == {left}


def test_exists_next_to_the_same_rule_for_ipv6(
    policy_client, attached_ingress, clean_ingress_rules, connects
):
    """Deleting one of the pair leaves the other working."""
    _add(policy_client, _drop(attached_ingress, 704, dport=_PORT))
    _add(policy_client, _drop(attached_ingress, 705, src="::/0", dport=_PORT))
    assert policy_client.delete_rule(attached_ingress, 704).success
    assert connects() == {4}
    again = policy_client.add_rule(
        _drop(attached_ingress, 706, src="::/0", dport=_PORT), direction="ingress"
    )
    assert not again.success
    assert "identical match criteria" in again.message


def test_dropping_icmp_leaves_ipv6_working(
    nodes, policy_client, attached_ingress, clean_ingress_rules, connects
):
    _add(policy_client, _drop(attached_ingress, 707, protocol="icmp"))
    # Make both sides look each other up again
    for node in ("client", "server"):
        nodes[node].ssh_command("sudo ip -6 neigh flush all")
    assert connects() == {4, 6}
