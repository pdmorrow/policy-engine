# Copyright (c) Peter Morrow

"""
Malformed IPv4 is dropped before policy (RFC 1858 "tiny fragment").

A first fragment too short to hold its TCP header used to fail parsing and be
passed before any rule ran.  The rest of the datagram arrives as non-first
fragments, which carry no ports, so port rules never saw the flow at all, yet
the receiver reassembled it.  Malformed IPv4/IPv6 is now dropped on both
ingress (XDP) and egress (TC), whatever the default action.

Oracle: the receiving kernel's ``Ip: ReasmOKs`` counter (/proc/net/snmp).
If the tiny first fragment is dropped, the datagram can never be reassembled.
A control datagram, fragmented legitimately (whole UDP header in the first
fragment), must still reassemble through the same attached program.
"""

import logging
import time

from netsim.testkit.node import Node

logger = logging.getLogger(__name__)

_DATAGRAMS = 3

# Sends _DATAGRAMS two-fragment IPv4 datagrams with raw IP_HDRINCL sockets
# (the kernel fills tot_len and the IP checksum).  KIND selects:
#   tiny: TCP, first fragment holds only 8 of the 20 TCP header bytes
#         (ports + seq); the rest of the header follows at offset 1 (8 bytes).
#   ok:   UDP, first fragment holds the whole 8-byte UDP header + 8 bytes of
#         payload; 8 more payload bytes follow at offset 2 (16 bytes).
_SENDER = """
import socket, struct, time

SRC, DST, KIND, COUNT, BASE_ID = {src!r}, {dst!r}, {kind!r}, {count}, {base_id}
IP_MF = 0x2000

def ip_hdr(ident, frag, proto, payload_len):
    return struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + payload_len, ident, frag,
                       64, proto, 0, socket.inet_aton(SRC), socket.inet_aton(DST))

s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
s.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
for i in range(COUNT):
    ident = BASE_ID + i
    if KIND == 'tiny':
        tcp = struct.pack('!HHIIBBHHH', 40000 + i, 22, 1, 0, 5 << 4, 0x02,
                          65535, 0, 0)
        frags = [(IP_MF | 0, 6, tcp[:8]), (1, 6, tcp[8:])]
    else:
        data = b'x' * 16
        udp = struct.pack('!HHHH', 40000 + i, 9, 8 + len(data), 0) + data
        frags = [(IP_MF | 0, 17, udp[:16]), (2, 17, udp[16:])]
    for frag, proto, chunk in frags:
        s.sendto(ip_hdr(ident, frag, proto, len(chunk)) + chunk, (DST, 0))
        time.sleep(0.01)
s.close()
"""


def _reasm_oks(node: Node) -> int:
    lines = [
        ln.split()
        for ln in node.ssh_command("cat /proc/net/snmp").splitlines()
        if ln.startswith("Ip:")
    ]
    names, values = lines[0], lines[1]
    return int(values[names.index("ReasmOKs")])


def _send(sender: Node, src, dst, kind: str, base_id: int) -> None:
    script = _SENDER.format(
        src=str(src), dst=str(dst), kind=kind, count=_DATAGRAMS, base_id=base_id
    )
    sender.ssh_command_with_stdin("sudo python3 -", stdin_data=script, timeout=15)


def _reassembled(sender, receiver, src, dst, kind: str, base_id: int) -> int:
    before = _reasm_oks(receiver)
    _send(sender, src, dst, kind, base_id)
    time.sleep(0.5)
    delta = _reasm_oks(receiver) - before
    logger.info(f"{kind} fragments {src} -> {dst}: ReasmOKs delta={delta}")
    return delta


class TestTinyFragmentsDropped:
    def test_ingress_tiny_first_fragment_dropped(
        self,
        nodes,
        policy_client,
        attached_ingress,
        clean_ingress_rules,
        server_interface,
        client_ip_v4,
        server_ip_v4,
    ):
        """XDP drops a TCP first fragment shorter than the TCP header."""
        client, server = nodes["client"], nodes["server"]
        stats_before = policy_client.get_stats(
            server_interface.if_name, direction="ingress"
        ).global_stats.parse_errors

        ok = _reassembled(client, server, client_ip_v4, server_ip_v4, "ok", 0x5100)
        assert ok >= _DATAGRAMS, (
            f"control: legitimately fragmented UDP did not reassemble on the "
            f"server (ReasmOKs delta={ok})"
        )

        tiny = _reassembled(client, server, client_ip_v4, server_ip_v4, "tiny", 0x5200)
        assert tiny == 0, (
            f"tiny TCP first fragments were passed: the server reassembled "
            f"{tiny} datagram(s) whose ports policy never saw"
        )

        parse_errors = (
            policy_client.get_stats(
                server_interface.if_name, direction="ingress"
            ).global_stats.parse_errors
            - stats_before
        )
        assert parse_errors >= _DATAGRAMS, (
            f"expected the tiny fragments to count as parse_errors "
            f"(delta={parse_errors})"
        )

    def test_egress_tiny_first_fragment_dropped(
        self,
        nodes,
        policy_client,
        attached_egress,
        clean_egress_rules,
        client_ip_v4,
        server_ip_v4,
    ):
        """TC drops a locally sent TCP first fragment shorter than the TCP header."""
        client, server = nodes["client"], nodes["server"]

        ok = _reassembled(server, client, server_ip_v4, client_ip_v4, "ok", 0x5300)
        assert ok >= _DATAGRAMS, (
            f"control: legitimately fragmented UDP did not reassemble on the "
            f"client (ReasmOKs delta={ok})"
        )

        tiny = _reassembled(server, client, server_ip_v4, client_ip_v4, "tiny", 0x5400)
        assert tiny == 0, (
            f"tiny TCP first fragments left the server and the client "
            f"reassembled {tiny} datagram(s)"
        )
