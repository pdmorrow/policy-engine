# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 Peter Morrow <pdmorrow@gmail.com>

"""
Two nodes can have a rule with the same ID.

An ID set through a node's API is only checked on that node.  The controller must
keep the rules of two nodes apart, or it would take one node's rule for the
other's, and delete the first from its node at the next reconnect.
"""

import time

import pytest

from netsim.testkit.systemd_utils import restart_service
from policy_engine_client.engine.cli.client import AddRuleOptions, PolicyAction
from policy_engine_client.engine.graphql.client import GraphQLPolicyClient

from tests.multi_node.helpers import data_iface, wait_for_node_ready

_RULE_ID = 990_100
_TIMEOUT_SECS = 45


def _wait_until(predicate, what: str) -> None:
    deadline = time.monotonic() + _TIMEOUT_SECS
    while not predicate():
        if time.monotonic() > deadline:
            pytest.fail(f"Timed out waiting for {what}")
        time.sleep(1)


def test_two_nodes_with_the_same_rule_id(nodes, controller_client, enrolled_nodes):
    names = ["node1", "node2"]
    ids = {name: enrolled_nodes[name] for name in names}
    ifaces = {name: data_iface(nodes[name]) for name in names}
    engines = {name: GraphQLPolicyClient(nodes[name]) for name in names}

    def in_controller(name: str) -> bool:
        rules = controller_client.list_rules_for_node(ids[name])
        return str(_RULE_ID) in {str(r["id"]) for r in rules}

    def in_engine(name: str) -> bool:
        rules = engines[name].list_rules(direction="ingress")
        return _RULE_ID in {r.rule_id for r in rules}

    try:
        for i, name in enumerate(names):
            wait_for_node_ready(controller_client, ids[name])
            result = controller_client.attach_program(
                node_id=ids[name], interface_name=ifaces[name], direction="ingress"
            )
            assert result.success, result.message
            result = engines[name].add_rule(
                AddRuleOptions(
                    interface=ifaces[name],
                    src=f"10.99.{i}.0/24",
                    actions=[(PolicyAction.DROP, 0)],
                    rule_id=_RULE_ID,
                )
            )
            assert result.success, result.message
            _wait_until(lambda: in_controller(name), f"the rule of {name}")
        assert in_controller("node1"), "node2's rule replaced node1's"

        # On connect, the controller sends a node all the rules it should have
        restart_service(nodes["node1"], "policy-node-agent")
        time.sleep(5)
        wait_for_node_ready(controller_client, ids["node1"])
        time.sleep(10)
        for name in names:
            assert in_engine(name) and in_controller(name), name

        result = controller_client.delete_rule(str(_RULE_ID))
        assert not result.success
        assert "nodeId" in result.message
        result = controller_client.delete_rule(str(_RULE_ID), node_id=ids["node1"])
        assert result.success, result.message
        assert not in_engine("node1") and not in_controller("node1")
        assert in_engine("node2") and in_controller("node2")
    finally:
        for name in names:
            wait_for_node_ready(controller_client, ids[name])
            engines[name].delete_rule(ifaces[name], _RULE_ID, direction="ingress")
            controller_client.detach_program(
                node_id=ids[name], interface_name=ifaces[name], direction="ingress"
            )
