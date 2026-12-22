# Copyright (c) Peter Morrow

"""
IPv6 extension headers do not hide the ports from policy.

The parser used to handle only a Fragment header directly after the IPv6
header.  Any other extension header (Hop-by-Hop, Destination Options, or a
Fragment header after one of those) left the flow key's protocol as the
extension header and its ports 0, so a UDP/TCP port rule never matched and
the packet fell through to the default action.  The parser now walks the
chain to the upper-layer header, and drops a chain it cannot finish
(more than IPV6_MAX_EXT_HDRS headers) as malformed.

Oracle: the receiving kernel's ``Udp6NoPorts`` counter (/proc/net/snmp6).
Nothing listens on the target ports, so every datagram the stack delivers
counts once; SSH traffic never touches it.  A control send to a port with no
rule proves the receiver accepts each crafted packet, so a zero delta under
the DROP rule means policy dropped it, not that the packet was bogus.
"""

import logging
import time

import pytest
from netsim.testkit.node import Node
from policy_engine_client.engine.cli.client import AddRuleOptions

logger = logging.getLogger(__name__)

_DATAGRAMS = 3
_DROP_PORT = 5555
_OPEN_PORT = 5556

# Sends COUNT UDP datagrams over raw IPv6 (IPPROTO_RAW implies the IPv6
# header is included).  KIND selects the extension header chain:
#   hbh:      Hop-by-Hop (PadN) + UDP
#   hbh_dst:  Hop-by-Hop + Destination Options + UDP
#   hbh_frag: Hop-by-Hop + Fragment + UDP, as two fragments; the first holds
#             the UDP header + 8 payload bytes, the second 8 more
#   deep:     9 Destination Options headers + UDP (one past the parser's cap)
_SENDER = """
import socket, struct, time

SRC, DST, KIND, DPORT, COUNT, BASE_ID = {src!r}, {dst!r}, {kind!r}, {dport}, {count}, {base_id}
HOPOPTS, DSTOPTS, FRAGMENT, UDP = 0, 60, 44, 17
src = socket.inet_pton(socket.AF_INET6, SRC)
dst = socket.inet_pton(socket.AF_INET6, DST)

def csum(data):
    if len(data) % 2:
        data += b'\\0'
    s = sum(struct.unpack('!%dH' % (len(data) // 2), data))
    while s >> 16:
        s = (s & 0xffff) + (s >> 16)
    return ~s & 0xffff

def udp(sport, payload):
    length = 8 + len(payload)
    pseudo = src + dst + struct.pack('!IxxxB', length, UDP)
    hdr = struct.pack('!HHHH', sport, DPORT, length, 0)
    c = csum(pseudo + hdr + payload) or 0xffff
    return struct.pack('!HHHH', sport, DPORT, length, c) + payload

def opts(nexthdr):
    # 8-byte options header: Next Header, Hdr Ext Len 0, PadN with 4 zeros.
    return struct.pack('!BBBB4x', nexthdr, 0, 1, 4)

def frag(nexthdr, offset, more, ident):
    return struct.pack('!BxHI', nexthdr, (offset << 3) | more, ident)

def ip6(nexthdr, payload):
    return struct.pack('!IHBB', 6 << 28, len(payload), nexthdr, 64) + src + dst + payload

s = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_RAW)
for i in range(COUNT):
    sport = 40000 + i
    if KIND == 'hbh':
        pkts = [ip6(HOPOPTS, opts(UDP) + udp(sport, b'x' * 8))]
    elif KIND == 'hbh_dst':
        pkts = [ip6(HOPOPTS, opts(DSTOPTS) + opts(UDP) + udp(sport, b'x' * 8))]
    elif KIND == 'hbh_frag':
        dgram = udp(sport, b'x' * 16)
        ident = BASE_ID + i
        pkts = [ip6(HOPOPTS, opts(FRAGMENT) + frag(UDP, 0, 1, ident) + dgram[:16]),
                ip6(HOPOPTS, opts(FRAGMENT) + frag(UDP, 2, 0, ident) + dgram[16:])]
    else:
        chain = b''.join(opts(DSTOPTS) for _ in range(8)) + opts(UDP)
        pkts = [ip6(DSTOPTS, chain + udp(sport, b'x' * 8))]
    for p in pkts:
        s.sendto(p, (DST, 0))
        time.sleep(0.01)
s.close()
"""


def _udp6_no_ports(node: Node) -> int:
    for line in node.ssh_command("cat /proc/net/snmp6").splitlines():
        name, _, value = line.partition(" ")
        if name == "Udp6NoPorts":
            return int(value.strip())
    raise AssertionError("Udp6NoPorts missing from /proc/net/snmp6")


def _delivered(
    sender: Node, receiver: Node, src, dst, kind: str, dport: int, base_id: int
) -> int:
    """Send _DATAGRAMS of KIND; return how many the receiver's stack delivered."""
    before = _udp6_no_ports(receiver)
    script = _SENDER.format(
        src=str(src),
        dst=str(dst),
        kind=kind,
        dport=dport,
        count=_DATAGRAMS,
        base_id=base_id,
    )
    sender.ssh_command_with_stdin("sudo python3 -", stdin_data=script, timeout=15)
    time.sleep(0.5)
    delta = _udp6_no_ports(receiver) - before
    logger.info(f"{kind} {src} -> {dst} port {dport}: Udp6NoPorts delta={delta}")
    return delta


def _check_port_rule(
    policy_client, iface, direction, sender, receiver, src, dst, kind, base_id
):
    """A UDP port DROP rule must apply through the KIND extension chain."""
    ok = _delivered(sender, receiver, src, dst, kind, _OPEN_PORT, base_id)
    assert ok >= _DATAGRAMS, (
        f"control: {kind} datagrams to unruled port {_OPEN_PORT} were not "
        f"delivered (Udp6NoPorts delta={ok}); the crafted packets are bad"
    )

    drops_before = policy_client.get_stats(
        iface, direction=direction
    ).global_stats.policy_drops
    passed = _delivered(sender, receiver, src, dst, kind, _DROP_PORT, base_id + 0x100)
    drops = (
        policy_client.get_stats(iface, direction=direction).global_stats.policy_drops
        - drops_before
    )
    assert passed == 0, (
        f"{kind}: {passed} datagram(s) to port {_DROP_PORT} got past the UDP "
        f"port DROP rule; the extension headers hid the ports"
    )
    assert drops >= _DATAGRAMS, (
        f"{kind}: expected the DROP rule to count >= {_DATAGRAMS} "
        f"policy_drops, got {drops}"
    )


_KINDS = [("hbh", 0x6100), ("hbh_dst", 0x6200), ("hbh_frag", 0x6300)]


class TestIpv6ExtensionHeaders:
    @pytest.mark.parametrize("kind,base_id", _KINDS)
    def test_ingress_port_rule_through_ext_headers(
        self,
        kind,
        base_id,
        nodes,
        policy_client,
        attached_ingress,
        clean_ingress_rules,
        client_network_v6,
        client_ip_v6,
        server_ip_v6,
    ):
        """XDP applies a UDP port rule behind IPv6 extension headers."""
        result = policy_client.add_rule(
            AddRuleOptions(
                interface=attached_ingress,
                src=client_network_v6,
                dst="::/0",
                protocol="udp",
                dport=_DROP_PORT,
                actions=[("drop", 0)],
            ),
            direction="ingress",
        )
        assert result.success, f"Failed to add ingress UDP drop rule: {result.message}"
        _check_port_rule(
            policy_client,
            attached_ingress,
            "ingress",
            nodes["client"],
            nodes["server"],
            client_ip_v6,
            server_ip_v6,
            kind,
            base_id,
        )

    @pytest.mark.parametrize("kind,base_id", _KINDS)
    def test_egress_port_rule_through_ext_headers(
        self,
        kind,
        base_id,
        nodes,
        policy_client,
        attached_egress,
        clean_egress_rules,
        server_network_v6,
        client_ip_v6,
        server_ip_v6,
    ):
        """TC applies a UDP port rule behind IPv6 extension headers."""
        result = policy_client.add_rule(
            AddRuleOptions(
                interface=attached_egress,
                src=server_network_v6,
                dst="::/0",
                protocol="udp",
                dport=_DROP_PORT,
                actions=[("drop", 0)],
            ),
            direction="egress",
        )
        assert result.success, f"Failed to add egress UDP drop rule: {result.message}"
        _check_port_rule(
            policy_client,
            attached_egress,
            "egress",
            nodes["server"],
            nodes["client"],
            server_ip_v6,
            client_ip_v6,
            kind,
            base_id + 0x1000,
        )

    def test_ingress_overlong_chain_dropped(
        self,
        nodes,
        policy_client,
        server_interface,
        attached_ingress,
        clean_ingress_rules,
        client_ip_v6,
        server_ip_v6,
    ):
        """A chain longer than the parser walks is dropped as malformed."""
        iface = server_interface.if_name
        before = policy_client.get_stats(
            iface, direction="ingress"
        ).global_stats.parse_errors
        passed = _delivered(
            nodes["client"],
            nodes["server"],
            client_ip_v6,
            server_ip_v6,
            "deep",
            _OPEN_PORT,
            0x6400,
        )
        parse_errors = (
            policy_client.get_stats(
                iface, direction="ingress"
            ).global_stats.parse_errors
            - before
        )
        assert passed == 0, (
            f"{passed} datagram(s) with 9 extension headers were passed: the "
            f"parser never reached their ports"
        )
        assert parse_errors >= _DATAGRAMS, (
            f"expected the overlong chains to count as parse_errors "
            f"(delta={parse_errors})"
        )
