#!/usr/bin/env python3
# Copyright (c) Peter Morrow

"""
Send a single TLS ClientHello with a chosen SNI over a real TCP connection.

Deployed onto the netsim client node so the SNI matching e2e tests can
exercise the policy-engine in-kernel TC/XDP ClientHello parser
(`match_sni_in_packet`) with realistic on-the-wire bytes.

Construction uses scapy's TLS layer rather than openssl s_client so we
control every byte of the handshake — version, extension order, padding
size — and have no certificate-validation or session-resumption noise.

The kernel handles the TCP three-way handshake; we just push one TLS
record containing the ClientHello and close the connection.  The server
side is unmanaged (typically nothing listens on 443), so RST/timeout on
close is expected and ignored.

Usage:
    tls_sni_send.py <server_ip> <server_port> <sni> [--pad-to N] [--dstopts N]
                    [--no-sni] [--split N] [--raw TEXT] [--repeat N] [--abort]

`--pad-to N` adds a TLS Padding extension so the assembled record reaches
at least N bytes.  Used to drive ClientHellos past `SNI_PULL_MAX` so the
test exercises `bpf_skb_pull_data` on the TC egress path.

`--dstopts N` (IPv6 only, needs CAP_NET_RAW) puts an N-byte Destination
Options header on every segment of the connection, pushing the TCP header N
bytes deeper into the packet.

`--no-sni` leaves the server_name extension out of the ClientHello.

`--split N` sends the record as two TCP segments, the first N bytes and then
the rest (TCP_NODELAY plus a pause in between keeps the kernel from merging
them).  A small N puts the SNI in the second segment.

`--raw TEXT` sends TEXT instead of a ClientHello (the `sni` argument is then
ignored): a flow whose first payload isn't TLS.

`--repeat N` sends the payload N times on the one connection, as separate TCP
segments.

`--abort` ends the connection with a RST instead of a FIN, which leaves no
TIME_WAIT socket behind: the same source port can be used again at once.

Exits 0 on send success, 1 on any failure.
"""

import argparse
import ipaddress
import socket
import struct
import sys
import time

try:
    # scapy's TLS layer must be imported under its full path; the top-level
    # scapy package does not autoload it.
    from scapy.layers.tls.record import TLS
    from scapy.layers.tls.handshake import TLSClientHello
    from scapy.layers.tls.extensions import (
        TLS_Ext_ServerName,
        ServerName,
        TLS_Ext_SupportedVersion_CH,
        TLS_Ext_SupportedGroups,
        TLS_Ext_SignatureAlgorithms,
    )
except ImportError as e:
    print(f"missing scapy.layers.tls: {e}", file=sys.stderr)
    sys.exit(1)


# Standard TLS 1.3 cipher suites — value choice is irrelevant to the SNI
# parser but real clients always include them, and keeping a non-empty
# cipher list avoids tripping any future stricter validation in the parser.
_TLS13_CIPHERS = [0x1301, 0x1302, 0x1303]

# TLS 1.3 / 1.2 supported_versions.  Putting 1.3 first matches modern client
# behaviour.
_SUPPORTED_VERSIONS = [0x0304, 0x0303]

# A minimal supported_groups list (x25519, secp256r1).
_SUPPORTED_GROUPS = [0x001D, 0x0017]

# ecdsa_secp256r1_sha256, rsa_pss_rsae_sha256, rsa_pkcs1_sha256.
_SIG_ALGS = [0x0403, 0x0804, 0x0401]


def _build_clienthello(sni: str, pad_to: int, with_sni: bool = True) -> bytes:
    """Assemble a TLS ClientHello record carrying `sni`, optionally padded."""
    extensions = (
        [
            TLS_Ext_ServerName(servernames=[ServerName(servername=sni.encode())]),
        ]
        if with_sni
        else []
    )
    extensions += [
        TLS_Ext_SupportedVersion_CH(versions=_SUPPORTED_VERSIONS),
        TLS_Ext_SupportedGroups(groups=_SUPPORTED_GROUPS),
        TLS_Ext_SignatureAlgorithms(sig_algs=_SIG_ALGS),
    ]

    ch = TLSClientHello(ciphers=_TLS13_CIPHERS, ext=extensions)
    record = TLS(msg=[ch])
    wire = bytes(record)

    if pad_to > len(wire):
        # Rebuild with a TLS_Ext_Padding sized so the total record reaches
        # `pad_to`.  The padding extension adds 4 bytes of TLV overhead plus
        # the payload itself, so subtract that from the gap.
        from scapy.layers.tls.extensions import TLS_Ext_Padding

        gap = pad_to - len(wire)
        pad_payload = max(gap - 4, 0)
        extensions.append(TLS_Ext_Padding(padding=b"\x00" * pad_payload))
        ch = TLSClientHello(ciphers=_TLS13_CIPHERS, ext=extensions)
        record = TLS(msg=[ch])
        wire = bytes(record)

    return wire


# Experimental option type (RFC 4727); its top bits 00 tell receivers to skip
# it.  Used to fill the header instead of PadN because Linux drops a packet
# with more than 7 consecutive bytes of padding.
_OPT_EXPERIMENTAL = 0x1E


def _dstopts_header(length: int) -> bytes:
    """An IPv6 Destination Options header of `length` bytes.

    The Next Header byte is left 0: the kernel fills it in.
    """
    if length % 8 or not 8 <= length <= 2048:
        raise ValueError(f"dstopts length {length} not a multiple of 8 in 8..2048")
    body = b""
    remaining = length - 2
    while remaining > 7:
        data_len = min(255, remaining - 2)
        body += bytes([_OPT_EXPERIMENTAL, data_len]) + b"\x00" * data_len
        remaining -= data_len + 2
    if remaining == 1:
        body += b"\x00"  # Pad1
    elif remaining:
        body += bytes([1, remaining - 2]) + b"\x00" * (remaining - 2)  # PadN
    return bytes([0, length // 8 - 1]) + body


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("server_ip")
    parser.add_argument("server_port", type=int)
    parser.add_argument("sni")
    parser.add_argument(
        "--pad-to",
        type=int,
        default=0,
        help="Pad the ClientHello so the wire record is at least N bytes.",
    )
    parser.add_argument(
        "--src-port",
        type=int,
        default=0,
        help="Bind the source port (0 = ephemeral). Used to drive distinct "
        "5-tuples for verdict-cache tests.",
    )
    parser.add_argument(
        "--dstopts",
        type=int,
        default=0,
        help="IPv6 only: add an N-byte Destination Options header to every "
        "segment (needs CAP_NET_RAW).",
    )
    parser.add_argument(
        "--no-sni",
        action="store_true",
        help="Leave the server_name extension out of the ClientHello.",
    )
    parser.add_argument(
        "--split",
        type=int,
        default=0,
        help="Send the first N bytes and the rest as separate TCP segments.",
    )
    parser.add_argument(
        "--raw",
        default=None,
        help="Send this text instead of a ClientHello.",
    )
    parser.add_argument(
        "--repeat",
        type=int,
        default=1,
        help="Send the payload N times on the same connection.",
    )
    parser.add_argument(
        "--abort",
        action="store_true",
        help="Close with a RST, so the source port can be reused at once.",
    )
    args = parser.parse_args()
    v6 = ipaddress.ip_address(args.server_ip).version == 6
    if args.dstopts and not v6:
        print("--dstopts needs an IPv6 server_ip", file=sys.stderr)
        return 1

    try:
        if args.raw is not None:
            wire = args.raw.encode()
        else:
            wire = _build_clienthello(args.sni, args.pad_to, not args.no_sni)
    except Exception as e:
        print(f"clienthello build failed: {e}", file=sys.stderr)
        return 1

    sock = socket.socket(socket.AF_INET6 if v6 else socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(5.0)
    try:
        if args.dstopts:
            sock.setsockopt(
                socket.IPPROTO_IPV6,
                socket.IPV6_DSTOPTS,
                _dstopts_header(args.dstopts),
            )
        if args.src_port:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("", args.src_port))
        try:
            sock.connect((args.server_ip, args.server_port))
        except (ConnectionRefusedError, OSError) as e:
            # No listener is the common case — what we care about is that the
            # SYN/SYN-ACK round-trip happened and the TC/XDP parser saw the
            # ClientHello.  ECONNREFUSED means no SYN-ACK, so the CH never
            # left the kernel; report that distinctly.
            print(f"tcp connect failed: {e}", file=sys.stderr)
            return 1

        if 0 < args.split < len(wire):
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            sock.sendall(wire[: args.split])
            time.sleep(0.3)
            sock.sendall(wire[args.split :])
        else:
            if args.repeat > 1:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            for i in range(args.repeat):
                if i:
                    time.sleep(0.2)
                sock.sendall(wire)
        if args.abort:
            time.sleep(0.2)  # let the payload go out first
            sock.setsockopt(
                socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0)
            )
        print(
            f"sent {len(wire)} bytes to {args.server_ip}:{args.server_port} sni={args.sni}"
        )
    finally:
        if not args.abort:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        sock.close()

    return 0


if __name__ == "__main__":
    sys.exit(main())
