# Copyright (c) Peter Morrow

"""
A managed node whose policy-engine requires an API token.

POLICY_ENGINE_API_TOKEN is given to policy-engine and policy-node-agent on
node2 through one EnvironmentFile, as docs/authentication.md describes. The
agent has to present it on every path it uses to reach the engine:

  - GraphQL     a rule created on the controller is installed on the node
  - /metrics    the rule's drops show up in the controller's stats
  - /ws/events  the rule's log events show up in the controller's event store

Afterwards the node goes back to running without a token.
"""

import logging
import secrets
import time
from datetime import datetime, timedelta, timezone
from typing import Callable

import pytest

from netsim.testkit.systemd_utils import restart_service
from tests.multi_node.helpers import (
    data_iface,
    delete_controller_rules,
    get_data_ip,
    send_icmp,
    wait_for_node_ready,
)

logger = logging.getLogger(__name__)

_NODE = "node2"
_PEER = "node1"
_SERVICES = ("policy-engine", "policy-node-agent")
_ENV_FILE = "/etc/policy-engine/api-token.env"
_GRAPHQL_URL = "http://127.0.0.1:8080/graphql"
_TIMEOUT = 45


def _drop_in(service: str) -> str:
    return f"/etc/systemd/system/{service}.service.d/api-token.conf"


def _restart(node) -> None:
    node.ssh_command("sudo systemctl daemon-reload", timeout=15)
    for service in _SERVICES:
        status = restart_service(node, service)
        assert status.is_healthy, f"{service} failed to start: {status.status_text}"


def _wait_until(predicate: Callable[[], bool], what: str) -> None:
    deadline = time.monotonic() + _TIMEOUT
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(1)
    pytest.fail(f"Timed out after {_TIMEOUT}s waiting for {what}")


def _http_status(node, auth: str = "") -> str:
    return node.ssh_command(
        f"curl -s -o /dev/null -w '%{{http_code}}' --max-time 3 {auth} "
        "-H 'Content-Type: application/json' "
        f'-d \'{{"query":"{{ __typename }}"}}\' {_GRAPHQL_URL} || true',
        timeout=15,
    ).strip()


@pytest.fixture(scope="module")
def engine_token(nodes, controller_client, enrolled_nodes):
    """Require an API token on node2, for the engine and the agent alike."""
    node = nodes[_NODE]
    token = secrets.token_hex(32)
    try:
        node.ssh_command_with_stdin(
            f"sudo install -D -m 600 /dev/stdin {_ENV_FILE}",
            f"POLICY_ENGINE_API_TOKEN={token}\n",
            timeout=10,
        )
        for service in _SERVICES:
            node.ssh_command_with_stdin(
                f"sudo install -D -m 644 /dev/stdin {_drop_in(service)}",
                f"[Service]\nEnvironmentFile={_ENV_FILE}\n",
                timeout=10,
            )
        _restart(node)
        auth = f"-H 'Authorization: Bearer {token}'"
        _wait_until(lambda: _http_status(node, auth) == "200", "the engine to start")
        yield token
    finally:
        files = " ".join([_ENV_FILE, *map(_drop_in, _SERVICES)])
        node.ssh_command(f"sudo rm -f {files}", timeout=10)
        _restart(node)
        wait_for_node_ready(controller_client, enrolled_nodes[_NODE], timeout=_TIMEOUT)


def test_engine_refuses_requests_without_the_token(nodes, engine_token):
    """Guards the tests below: they'd pass trivially on an open engine."""
    assert _http_status(nodes[_NODE]) == "401"


def test_policy_client_token(nodes, engine_token):
    """policy-client takes the token from --token or the environment."""
    node = nodes[_NODE]
    env = f"POLICY_ENGINE_API_TOKEN={engine_token}"
    for command, expected in [
        ("policy-client status", "failed"),
        (f"policy-client --token {engine_token} status", "ok"),
        (f"{env} policy-client status", "ok"),
    ]:
        out = node.ssh_command(
            f"{command} >/dev/null 2>&1 && echo ok || echo failed", timeout=15
        )
        assert out.strip() == expected, command.replace(engine_token, "<token>")


def test_agent_manages_engine_with_the_token(
    nodes, controller_client, enrolled_nodes, engine_token
):
    """Rules reach the engine; metrics and events come back from it."""
    node, peer = nodes[_NODE], nodes[_PEER]
    node_id = enrolled_nodes[_NODE]
    iface = data_iface(node)
    node_ip, peer_ip = get_data_ip(node), get_data_ip(peer)

    # The controller may still list the connection from before the restart.
    _wait_until(
        lambda: "Sent AgentHello"
        in node.ssh_command(
            "sudo journalctl -u policy-node-agent --no-pager -o cat "
            "_SYSTEMD_INVOCATION_ID=$(systemctl show -P InvocationID policy-node-agent)",
            timeout=15,
        ),
        "the agent to reconnect",
    )
    wait_for_node_ready(controller_client, node_id, timeout=_TIMEOUT)

    since = (datetime.now(timezone.utc) - timedelta(seconds=2)).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )
    result = controller_client.attach_program(
        node_id=node_id, interface_name=iface, direction="ingress"
    )
    assert result.success, f"attach_program failed: {result.message}"
    try:
        wait_for_node_ready(controller_client, node_id, timeout=_TIMEOUT)
        controller_client.create_rule(
            node_id=node_id,
            interface_name=iface,
            direction="ingress",
            protocol="icmp",
            actions_json='[{"action":"log","priority":0},{"action":"drop","priority":1}]',
        )

        def dropped() -> bool:
            ping = send_icmp(peer, node_ip, data_iface(peer), count=3)
            return ping["sent"] > 0 and ping["received"] == 0

        _wait_until(dropped, "the controller's rule to drop traffic on the node")

        def drops_reported() -> bool:
            stats = controller_client.node_interface_stats(node_id, iface, "ingress")
            return stats is not None and stats.policy_drops > 0

        _wait_until(drops_reported, "the drops to reach the controller's stats")

        _wait_until(
            lambda: any(
                e.src_ip == peer_ip and e.dst_ip == node_ip
                for e in controller_client.events(node_id=node_id, since_iso=since)
            ),
            "the log events to reach the controller",
        )
    finally:
        delete_controller_rules(controller_client, node_id, iface, "ingress")
        wait_for_node_ready(controller_client, node_id, timeout=_TIMEOUT)
        controller_client.detach_program(
            node_id=node_id, interface_name=iface, direction="ingress"
        )
