# Rule Matching

This is the single reference for how policy-engine matches packets against
rules — from the match dimensions an operator configures, down through the
XDP/TC data plane, the two-level LPM trie, the action loop, and the
protocol-specific matchers (MAC, TLS SNI, QUIC) and rule lifecycle (TTL and
schedules).

For the high-level system picture (binaries, fleet controller, packaging) see
[ARCHITECTURE.md](ARCHITECTURE.md). For FIB forwarding of passed packets see
[xdp-forward-mode.md](xdp-forward-mode.md).

## Contents

- [Match dimensions](#match-dimensions)
- [The data plane](#the-data-plane)
  - [XDP and TC programs](#xdp-and-tc-programs)
  - [Tail-call slots](#tail-call-slots)
  - [Packet processing pipeline](#packet-processing-pipeline)
  - [Two-level LPM architecture](#two-level-lpm-architecture)
  - [BPF map constants](#bpf-map-constants)
- [Actions and the action loop](#actions-and-the-action-loop)
- [MAC matching](#mac-matching)
- [SNI matching](#sni-matching)
- [Rule IDs](#rule-ids)
- [Timed rules](#timed-rules)

---

## Match dimensions

Each rule matches on any combination of the following. Omitting a field makes
it a wildcard. Together the IP 5-tuple plus the two MAC fields give full
**7-tuple matching**, with SNI and QUIC version as further optional
constraints.

| Field | Type | Wildcard | Notes |
|-------|------|----------|-------|
| `src` | Source IPv4/IPv6 CIDR prefix (LPM) | omit or `any` | Level-1 LPM key; see [Any address](#any-address) |
| `dst` | Destination IPv4/IPv6 CIDR prefix (LPM) | omit or `any` | Level-2 LPM key; see [Any address](#any-address) |
| `sport` | Source port | `0` or omit | |
| `dport` | Destination port | `0` or omit | |
| `protocol` | `tcp` / `udp` / `icmp` / `icmpv6` / `any` | `any` | |
| `sni` | TLS Server Name Indication | omit | exact or `*.suffix`; see [SNI matching](#sni-matching) |
| `quic_version` | QUIC version filter (`v1`, `v2`, or specific value) | omit | UDP only |
| `srcMac` | 6-byte source MAC address | omit | exact; see [MAC matching](#mac-matching) |
| `dstMac` | 6-byte destination MAC address | omit | exact; see [MAC matching](#mac-matching) |

All fields compose orthogonally — e.g. a rule may constrain source prefix,
destination port, SNI, and source MAC simultaneously, and **all** specified
fields must match for the rule to fire.

### Any address

A rule with neither `src` nor `dst` applies to **IPv4 and IPv6**. Rule lists show both
as `any`. Three cases are narrower:

- **One address given:** the other one is any address of the same IP version.
- **`0.0.0.0/0` or `::/0`:** IPv4 only or IPv6 only.
- **Protocol `icmp` or `icmpv6`:** IPv4 only or IPv6 only. A rule that drops `icmp`
  therefore doesn't break IPv6, which needs ICMPv6 to find its neighbours. A rule that
  drops protocol `any` for any address does block that too.

Such a rule is stored once in the IPv4 maps and once in the IPv6 maps, under the same rule
ID and with shared counters. It can exist next to an otherwise identical rule for
`0.0.0.0/0` or `::/0`.

Earlier builds applied a rule without addresses to IPv4 only. Such saved rules, including
`pass` rules, cover IPv6 as well once the engine is upgraded.

---

## The data plane

### XDP and TC programs

Two programs run in the kernel fast path:

- **XDP (ingress):** `xdp_policy_main` — attached to the interface receive path
  via the XDP hook. Processes packets before the kernel networking stack.
  Returns `XDP_PASS`, `XDP_DROP`, or `XDP_REDIRECT`.
- **TC egress:** `tc_policy_main` — attached to the TC (Traffic Control)
  subsystem on the transmit side. Returns `TC_ACT_OK` (pass) or `TC_ACT_SHOT`
  (drop).

Both use a **tail-call dispatcher** to offload optional processing (SNI
inspection, QUIC mirroring, FIB forwarding) to separate programs, keeping each
program within the BPF verifier's 1M processed-instruction limit by giving the
offloaded logic its own independent instruction budget.

Source: `src/bpf/xdp_policy.bpf.c`, `src/bpf/tc_policy.bpf.c`, shared types in
`src/bpf/include/policy_common.h`.

### Tail-call slots

| Direction | Slot | Program | Purpose |
|-----------|------|---------|---------|
| XDP | 0 | `xdp_sni_inspect` | TLS SNI matching (TCP) |
| XDP | 1 | `xdp_fib_dispatch` | Line-rate FIB forwarding (see [xdp-forward-mode.md](xdp-forward-mode.md)) |
| XDP | 3 | `xdp_quic_initial_inspect` | Mirror QUIC client Initials to userspace |
| TC | 0 | `tc_sni_inspect` | TLS SNI matching (egress, TCP) |
| TC | 2 | `tc_quic_initial_inspect` | Mirror QUIC client Initials to userspace |

### Packet processing pipeline

```
Packet arrives
    │
    ▼
Parse L2 (Ethernet, VLAN)
    │ Not IPv4/IPv6 → PASS (outside IP policy)
    ▼
Parse L3 (IPv4 / IPv6) → update per-L3 stats
    │
    ▼
Parse L4 (TCP / UDP / ICMP / QUIC detection)
    │ Malformed IPv4/IPv6 → DROP, count parse_errors (see below)
    │ Non-first fragment → no ports; matched on IPs/protocol only
    ▼
Check flow_verdict_cache (per-flow fast-path: plain L4, SNI, Suricata IPS/IDS)
    │ Cache hit → apply cached verdict (PASS or DROP), bump rule_stats, return
    │ Cache miss ↓
    ▼
Two-level LPM lookup:
    Level 1: src_lpm_v4/v6  → src_group_id
    Level 2: src_groups_v4/v6[group_id] → dst LPM → L4 rules
    (Ancestor walk: up to 8 levels per trie for prefix fallback)
    │
    ▼
For each matching L4 rule (priority order):
    ├── PASS    → update stats, continue to next rule
    ├── DROP    → update stats, stop, return XDP_DROP / TC_ACT_SHOT
    ├── LOG     → update stats, rate-limit check, emit ring buffer event
    └── INSPECT → write to flows_to_inspect, seed PASS in verdict cache
    │
    ▼
SNI / QUIC matching (tail call if rule carries an SNI pattern)
    │
    ▼
Default action (per-interface, configured)
    │
    ▼
FIB forwarding (tail call if enabled on the ingress interface)
    │
    ▼
Return XDP_PASS / XDP_DROP / XDP_REDIRECT  (or TC_ACT_OK / TC_ACT_SHOT)
```

**Malformed IP is dropped before policy.** An IPv4/IPv6 packet whose L3 or L4
header is truncated or invalid (IHL < 5, `tot_len` shorter than the header, a
TCP/UDP/ICMP header cut short) is dropped on ingress and egress, whatever the
interface default action, and counted in `parse_errors`. The stack would
discard most of these anyway; the case that matters is a first fragment too
short to hold its TCP/UDP header (RFC 1858 "tiny fragment"). Passing it would
let the datagram reach reassembly without its ports ever being checked, since
the remaining fragments carry no ports. On egress, where skbs can be
non-linear, TC first pulls the headers into the linear area and re-parses, so
only genuinely malformed packets are dropped. IPv4 `tot_len` 0 (BIG TCP GSO
on egress) is not treated as malformed.

**IPv6 extension headers are walked to the upper-layer header.** Hop-by-Hop,
Routing, Fragment, Destination Options and AH headers are skipped (the set the
kernel itself skips), so the flow key carries the real protocol and ports
whatever headers precede them. ESP and No Next Header end the chain and match
as protocol 50 / 59 with no ports. A chain that the walk cannot finish is
malformed and dropped: one longer than 8 headers or 2048 bytes (IPv6 header
included), one truncated, or one running past `payload_len`, which includes a
first fragment that doesn't carry the whole chain (RFC 8200 §4.5). As with
IPv4 `tot_len`, `payload_len` bounds the L4 size checks; `payload_len` 0
(jumbogram, IPv6 BIG TCP) falls back to the packet bounds.

### Two-level LPM architecture

IP matching uses a two-level Longest Prefix Match trie to support independent
source and destination prefixes without the exponential blowup of a combined
trie.

```
src_lpm_v4  (LPM_TRIE)
  key: src_ip / prefixlen
  value: { src_prefixlen, src_group_id }
      │
      └─→ src_groups_v4 (HASH_OF_MAPS)
            key: src_group_id
            value: inner map (dst_lpm_v4_inner, LPM_TRIE)
                      key: dst_ip / prefixlen
                      value: { dst_prefixlen, count, rules[MAX_L4_RULES] }
                                              │
                                              └─→ l4_rule[] {
                                                    sport, dport, protocol
                                                    sni_match_type, rule_id
                                                    priority, actions[]
                                                  }
```

Both levels use ancestor walking (up to `MAX_LPM_ANCESTORS = 6`), so a packet
from `10.1.2.3` will match rules for `10.1.2.0/24`, `10.1.0.0/16`,
`10.0.0.0/8`, and `0.0.0.0/0` in order of specificity.

The walk visits at most six nested prefixes per level: the source prefixes on
one interface, and the destination prefixes within one source prefix. A packet
covered by more would never reach the broadest of them, so adding a rule that
would nest a seventh prefix (anywhere in the chain, not only at the bottom) is
refused with a `Source prefix …` or `Destination prefix … would be nested 7
deep (max 6)` error. Sibling prefixes don't count against each other; only
prefixes that contain one another do.
Scheduled rules outside their window count too, although they hold no map
entries until the window opens, so a rule is never accepted that would later
stop a scheduled one from activating.

The walk stops at the most specific (source, destination) entry holding a rule
that matches on everything decidable there — protocol, ports, QUIC version and
MAC. An entry whose rules match only on protocol/ports but fail a MAC or QUIC
version criterion is skipped, so the packet continues to broader prefixes and,
failing those, the default action. SNI is decided later by the inspector, so a
rule with an `sni` criterion counts as a match for this purpose; see
[When no SNI rule matches](#when-no-sni-rule-matches).

The `l4_rule` struct is kept at **96 bytes**. MAC fields live in a separate
sidecar map (see [MAC matching](#mac-matching)) rather than inline, to avoid
exceeding the BPF branch-range limit (±32 767 instructions) in the
aggressively-unrolled rule scan loops.

### BPF map constants

| Constant | Value | Description |
|----------|-------|-------------|
| `MAX_SRC_GROUPS` | 4096 | Level-1 source prefix groups |
| `MAX_DST_ENTRIES_PER_GROUP` | 512 | Destination prefixes per source group |
| `MAX_L4_RULES` | 8 | L4 rules per destination prefix |
| `MAX_LPM_ANCESTORS` | 6 | Ancestor walk depth (nested prefixes per level; deeper rules are refused) |
| `MAX_ACTIONS_PER_RULE` | 4 | Actions per rule |
| `MAX_FLOW_VERDICTS` | 65536 | Verdict cache entries (per direction) |
| `MAX_FLOWS_TO_INSPECT` | 65536 | Flows queued for Suricata |
| `MAX_SNI_LEN` | 128 | TLS SNI pattern bytes |
| `SNI_PULL_MAX` | 4096 | `bpf_skb_pull_data` ceiling for TC SNI inspect |

---

## Actions and the action loop

| Action | Value | Effect | Terminal? |
|--------|-------|--------|-----------|
| `PASS` | 0 | Allow packet, continue to next action / rule | no |
| `DROP` | 1 | Drop packet silently; selected as the final verdict | **yes** |
| `LOG` | 2 | Emit a ring-buffer `PolicyEvent`, allow packet. Optional `param`: rate-limit interval in nanoseconds since the last LOG for that rule (0 = unlimited) | no |
| `INSPECT` | 3 | Mirror packet to Suricata for deep inspection. Requires the IPS package. | no |

A matched rule carries up to `MAX_ACTIONS_PER_RULE = 4` actions, walked in
priority order. The loop semantics are **`LOG → DROP → PASS`**: `LOG` and
`PASS` continue, `DROP` is terminal and stops evaluation. After the loop, the
final action (PASS by default, DROP if any DROP fired) is what gets applied and
cached.

### Verdict cache

The cache is the per-flow fast path for **every** verdict source, not just the
heavy matchers. After the first packet of a flow resolves its verdict, the
action is written to `flow_verdict_cache` (XDP) / `tc_flow_verdict_cache` (TC),
keyed by the captured 5-tuple:

```
key       = FlowVerdictKey from the captured 5-tuple
action    = final action (PASS / DROP)
rule_id   = matched rule (0 for the default-action path / SNI / IPS)
expires   = now + TTL
direction = Ingress (XDP) or Egress (TC)
```

Three classes of writer populate it:

1. **Plain policy (L3 prefix + L4 port)** — `xdp_policy_write_verdict` /
   `tc_policy_write_verdict` seed the PASS/DROP from the two-level LPM walk (and
   the per-interface default action) so that the **O(ancestors²) trie walk runs
   at most once per flow**. This is the common case and the reason the cache
   exists in non-IPS builds. Only *cacheable* flows are seeded — a rule carrying
   a `LOG`, `INSPECT`, or `TAIL_CALL` action clears `CACHE_POLICY` in
   `process_rule_actions` so those flows keep re-evaluating every packet
   (per-packet logging, IPS mirroring). SNI rules go through the tail-call path
   and are seeded there.

   Neither is a verdict seeded when it depends on per-packet state that the
   5-tuple key doesn't carry (`rule_per_packet`), whether the rule was in the
   entry the walk selected or in a more specific one it fell through:
   - **MAC criteria, matched or not.** Frames from different MACs can share
     a 5-tuple (a host spoofing another's IP is what MAC rules are for), so a
     cached verdict would hand one MAC's decision to all of them. Flows that
     meet a MAC rule re-walk the trie on every packet.
   - **A QUIC version the packet fails.** Otherwise a non-QUIC (or short-header)
     datagram would cache PASS, and the flow's later Initials would ride it
     past the rule. A version that *matches* is cached: short-header packets
     carry no version and get the rule's verdict only through the cache.
2. **SNI inspectors** — `xdp_sni_inspect` / `tc_sni_inspect` (TCP) and
   `process_quic_sample` (UDP/QUIC) after the ClientHello is matched.
3. **Suricata IPS** — the EVE consumer writes DROP verdicts; the `INSPECT`
   action seeds a short PASS so the flow isn't re-mirrored on every packet.
   That PASS is only written once every rule has let the packet pass, and not
   while an SNI rule still waits for the ClientHello or when a MAC rule is
   involved: it takes the flow past all rules.

On a hit the dataplane bumps the per-verdict `packets`/`bytes`, the global
`verdict_pass`/`verdict_drop` and `policy_pass`/`policy_drops` counters, and —
when `rule_id != 0` — `rule_stats[rule_id]` and the global `policy_matches`
counter. So per-rule and per-action counters stay accurate per packet even
though rule evaluation is skipped; a cached hit counts identically to a fresh
LPM match. (`rule_id == 0` — the default-action path, or SNI/IPS verdicts —
does not bump `rule_stats`/`policy_matches`, since no policy rule matched.)

TTLs:

| State | TTL | Set by |
|-------|-----|--------|
| Plain policy verdict (PASS / DROP, incl. default action) | **never** (0) | `POLICY_VERDICT_EXPIRES_NS` |
| SNI flow verdict (PASS / DROP, both transports) | 10 min | `SNI_VERDICT_TTL_NS` / `QUIC_VERDICT_TTL_NS` |
| Suricata INSPECT initial PASS verdict | 30 s | `INSPECT_PASS_VERDICT_TTL_NS` |
| Suricata flow entry in `flows_to_inspect` | 5 min | `INSPECT_CLONE_TTL_NS` |

Plain policy verdicts **never expire on time**: a PASS/DROP is a deterministic
function of the 5-tuple and the current rule set, which is flushed from the cache
the moment it changes (see below), and capacity is bounded by LRU eviction — so
there is no time-based reason to drop them. SNI/QUIC verdicts *do* expire (10
min), which reclaims the entries of finished connections. IPS/IDS verdicts keep
short TTLs so Suricata re-inspects periodically.

**SNI verdicts belong to one connection.** They are keyed by the 5-tuple but
decided by the SNI hostname, which is **not** part of the key: a reused 5-tuple
(ephemeral-port reuse to a CDN / SAN-shared IP) can carry a different hostname on
the next connection. SNI and QUIC verdicts are therefore marked `FV_FLAG_SNI`, and
the first packet of a new connection is a cache miss (`fv_new_connection`):

- **TCP:** a SYN without ACK. It also expires the cached verdict, so the
  connection is handled as on a fresh flow until its ClientHello arrives.
- **QUIC:** an Initial whose Destination Connection ID differs from the one the
  verdict was decided for (`conn_tag`, the DCID's first 8 bytes). The cached
  verdict stays in place until userspace has decrypted the new ClientHello and
  replaces it. The Initials a client sends *after* the server has answered carry
  the server's ID and are inspected too; they can't be decrypted (the keys come
  from the client's first DCID), so they change nothing.

Suricata's DROP verdicts are not marked: they keep blocking the 5-tuple until
they expire, whatever connections are opened on it.

The cache maps are **`LRU_HASH`** (not plain `HASH`). With every flow seeded and
plain policy verdicts never expiring, a plain hash would fill to
`MAX_FLOW_VERDICTS` and reject new inserts; LRU instead evicts the
least-recently-used entry under pressure (dead flows, which aren't being hit, go
first). Eviction is always safe — an evicted flow simply pays one more LPM walk
on its next packet, and the walk is the authoritative fallback.

BPF maps don't auto-expire on time, so the dataplane still treats an expired hit
as a miss and re-evaluates, and the stale entry persists until userspace deletes
it. `FlowVerdictManager` (`flow_verdict_manager.rs`) is the evictor: a background
sweep started in `http.rs` removes expired entries from both directions every
30 s, using `CLOCK_MONOTONIC` to match the `bpf_ktime_get_ns()` `expires_ns`.
It runs in **every build**.

**Invalidation on rule change.** Because non-IPS verdicts are long-lived, any
rule mutation must flush them or a stale verdict would outlive the rule set that
produced it. `PolicyService::invalidate_flow_verdicts` (→ `clear_flow_verdicts`)
is called after every BPF-map policy change — `add_rule`, `add_rules_batch`,
`delete_rule`, and the TTL/schedule transitions in `handle_timer_expiry` — for
the affected direction. (It sweeps the whole per-direction cache; a per-rule-set
generation counter checked in BPF would avoid the sweep if bulk runtime edits
over a hot cache ever become a bottleneck.)

#### Inspecting the cache

The cache contents are visible end-to-end:

```bash
# Single host — count, then the individual entries (soonest-expiring first)
policy-client inspect verdicts --direction ingress
policy-client inspect verdicts --direction ingress --list --limit 1000

# Fleet — read a node's live cache through the controller
policy-controller-client verdicts <node-id> --direction ingress --limit 1000
```

The GraphQL surface is `flowVerdictList(direction, limit)` on the engine and
`nodeFlowVerdicts(nodeId, direction, limit)` on the controller. Because the
cache is live BPF state (not part of the periodic Prometheus snapshot), the
controller query issues an on-demand `FlowVerdictQuery` to the node's agent and
waits for the reply — so it errors if the node is offline. Both the policy-engine
web UI (Inspect panel) and the policy-controller web UI (per-node **Verdict
Cache** tab) render the same data. Results are capped at `limit` (default 1000).

### Per-rule stats

On every match, both directions bump `rule_stats` / `tc_rule_stats` (a plain
HASH, not per-CPU): `packets += 1`, `bytes += pkt_len`, `last_seen_ns = now`.
This keeps `policy-client show rule-stats` accurate for every transport. TCP
does this in BPF (`tc_update_rule_stats`); the QUIC userspace path does it via
`BpfOperations::bump_rule_stats`.

---

## MAC matching

MAC fields are an optional Layer 2 extension to the IP 5-tuple. Both are
always optional; omitting a field matches any MAC (wildcard). If both are set,
**both must match**.

### Format

Colon-separated lowercase hexadecimal octets: `aa:bb:cc:dd:ee:ff`.

All-zeros (`00:00:00:00:00:00`) is **not** a valid filter value — it means
wildcard in the BPF representation. Pass the field as `null` / omit it instead.

### Direction

MAC matching works on both ingress (XDP) and egress (TC):

- **Ingress:** `srcMac` is the sender's MAC; `dstMac` is the receiving
  interface's MAC.
- **Egress:** `srcMac` is the sending interface's MAC; `dstMac` is the
  next-hop (peer NIC on the same L2 segment).

### Implementation

MAC fields live in a **sidecar BPF hash map** (`mac_rules` for ingress,
`tc_mac_rules` for egress), keyed by `rule_id`, consulted *after* the L4 match
identifies the rule. This keeps the main `l4_rule` struct at 96 bytes and
avoids exceeding the BPF branch-range limit in the unrolled rule loops.

The check runs in a dedicated `__noinline` subprogram (`check_mac_rule_xdp` /
`check_mac_rule_tc`), so each call from the rule scan loop is a single BPF call
instruction rather than inline code. Rules without MAC fields
(`mac_match_flags == 0`) incur only a single predicted-not-taken branch —
effectively zero overhead at XDP line rates.

`eth->h_source` and `eth->h_dest` are at Ethernet frame offset 0 regardless of
VLAN tags, so MAC matching is correct for both tagged and untagged frames.

### Limitations

- **Exact match only** — OUI/prefix matching (e.g. `aa:bb:cc:xx:xx:xx/24`) is
  not supported. The sidecar map value reserves bytes for a future
  prefix-length field.
- **IP LPM required** — a pure L2 MAC rule still needs an IP LPM entry to be
  reached. Leave out `src` and `dst` when MAC is the only criterion; the rule
  then covers IPv4 and IPv6.

### Configuration

```bash
# Drop all inbound traffic from a specific MAC
policy-client rule add --direction ingress \
    --action drop:0 \
    --src-mac aa:bb:cc:dd:ee:ff

# Drop outbound traffic to a specific destination MAC
policy-client rule add --direction egress \
    --action drop:0 \
    --dst-mac 11:22:33:44:55:66

# Combine src and dst — both must match
policy-client rule add --direction ingress \
    --src 10.0.0.0/8 --action drop:0 \
    --src-mac aa:bb:cc:dd:ee:ff \
    --dst-mac 11:22:33:44:55:66
```

```graphql
mutation {
  addRule(input: {
    direction: INGRESS
    protocol: "any"
    actions: [{ action: DROP, priority: 0 }]
    srcMac: "aa:bb:cc:dd:ee:ff"
  }) { success message }
}
```

MAC fields appear (null when unset) in both the `rules` and `managedRules`
query responses as `srcMac` / `dstMac`.

---

## SNI matching

Rules with an `sni` criterion match TLS Server Name Indication on both
transports:

- **TCP TLS** — parsed in-kernel by `xdp_sni_inspect` / `tc_sni_inspect`,
  walking the ClientHello directly out of the skb / `xdp_md` buffer.
- **UDP QUIC** — Initial packets are AEAD-protected, so BPF ships every client
  Initial to userspace, which derives the per-Initial keys, decrypts,
  reassembles CRYPTO fragments, and extracts the SNI.

Both paths converge on the same `sni_rules` / `tc_sni_rules` map (patterns are
configured once), the same `LOG → DROP → PASS` action loop, the same
`flow_verdict_cache` fast-path short-circuit, and the same `rule_stats`
counters (see [Actions and the action loop](#actions-and-the-action-loop)).

```
                    ┌─────────────────────────────────────────────┐
                    │              BPF (XDP / TC)                 │
  client → server ──┤   main → rule lookup → has sni? ───┐         │
                    │                                     ▼         │
                    │   TCP: bpf_tail_call(SNI_SLOT)                │
                    │   UDP: bpf_tail_call(QUIC_SLOT)               │
                    │                                     │         │
                    │   ┌─────────────────────────────────┘         │
                    │   ▼                                           │
                    │   TCP:                  UDP/QUIC:             │
                    │   tc_sni_inspect        tc_quic_initial_inspect
                    │   bpf_skb_pull_data     header-only checks    │
                    │   parse TLS CH inline   ringbuf-emit Initial  │
                    │   match SNI            (every Initial in burst)
                    │   walk actions[]                              │
                    │   write verdict cache                         │
                    │   bump rule_stats                             │
                    │   LOG → events ringbuf                        │
                    └──────────────────────┬────────────────────────┘
                                           │ (UDP path only)
                                           ▼
                    ┌─────────────────────────────────────────────┐
                    │            userspace (policy-engine)         │
                    │   quic_inspect_events ringbuf consumer →    │
                    │     derive Initial keys (HKDF + AES-128-GCM) │
                    │     decrypt; append CRYPTO chunks to         │
                    │     ReassemblyTable[(5-tuple, DCID)]         │
                    │     parse ClientHello, extract server_name   │
                    │     match against sni_rules mirror           │
                    │     walk actions[] (DROP terminal)           │
                    │     update_flow_verdict (60 s)               │
                    │     bump_rule_stats                          │
                    │     LOG → broadcast(PolicyEvent)             │
                    └─────────────────────────────────────────────┘
```

### `evt->verdict` is a `PolicyAction` enum

The event struct's `verdict` field is decoded in userspace as
`PolicyAction { Pass=0, Drop=1, Log=2 }` — **not** as a TC/XDP return code. All
four event-emission sites translate `final_verdict`
(`TC_ACT_OK`/`TC_ACT_SHOT`, `XDP_PASS`/`XDP_DROP`) to `ACTION_PASS` /
`ACTION_DROP` before storing, because the numeric values collide
(`TC_ACT_SHOT = 2` would render as `LOG`, `XDP_PASS = 2` likewise).

### TCP path

`xdp_sni_inspect` (XDP ingress) and `tc_sni_inspect` (TC egress) are dispatcher
tail-call targets (XDP slot 0, TC slot 0). The main program queues every rule
whose `sni_match_type != SNI_MATCH_NONE` into `pkt_scratch.sni_pending[]`, then
tail-calls the inspector once. The inspector parses the ClientHello once and
checks each pending rule's SNI pattern in turn.

#### When no SNI rule matches

SNI rules that don't match the ClientHello don't apply. An SNI rule matches
only when the segment's ClientHello names a matching server, so the flow is
decided as "no SNI rule matched" by its first TCP segment that carries payload
and doesn't prove a matching SNI. That includes a ClientHello naming another
site, a ClientHello with no SNI extension, a ClientHello split across segments
so the SNI isn't in the segment the inspector sees (common on XDP ingress,
which sees single frames, with ~2 KB post-quantum ClientHellos), and a first
payload that isn't TLS at all. In that case:

- if a non-SNI rule in the same entry matched (and didn't drop), the flow
  passes;
- otherwise the flow gets what the rest of the policy says — the most specific
  broader entry with a matching non-SNI rule (DROP if any such rule there
  drops), else the interface default action. This is what makes an SNI
  allow-list work: `PASS sni=allowed.example` in front of a broader `DROP`
  (or default DROP) drops every other SNI. Only PASS/DROP is taken from that
  fallback rule; its LOG / INSPECT actions don't fire for the flow.

The verdict is cached (`SNI_VERDICT_TTL_NS`). Segments with no TCP payload
before that (SYN, ACK, …) are passed without caching, since the SNI isn't known
yet. Under an SNI allow-list, a client whose first data segment is lost and
then arrives out of order, or whose SNI lands in a later segment, is dropped.
Failing open there would let any client past the allow-list by not naming a
site.

QUIC flows are decided the same way, by the userspace inspector: the BPF
Initial inspector computes this no-match verdict and ships it with the flow's
queued SNI rules (see [UDP/QUIC path](#udpquic-path)). A QUIC ClientHello with
no SNI extension gets the no-match verdict too.

#### `match_sni_in_packet`

In-kernel walk of the TLS handshake (`include/policy_common.h`):

```
TCP header           — read doff via direct byte access, advance off
TLS Record           — content_type==0x16 (Handshake), advance 5
Handshake header     — msg_type==0x01 (ClientHello), advance 4
ClientHello fixed    — legacy_version[2] + random[32]
session_id           — sid_len[1] + sid[0..32]
cipher_suites        — csl[2] + suites[csl]
compression_methods  — cml[1] + methods[cml]
extensions           — total[2], then walk up to MAX_TLS_EXTENSIONS items
                      looking for type 0x0000 (server_name, RFC 6066 §3)
```

Verifier discipline that's non-obvious from the source:

- All packet offsets are kept as scalars, repeatedly bounds-checked against
  `0x3000` so the verifier narrows the tnum at each step.
- Each iteration of the extension scan **rebuilds** the packet pointer from a
  freshly-narrowed scalar (`safe_off &= 0x3fff` with an asm barrier to force a
  real `AND`), because adding a runtime variable to a `pkt_ptr` always resets
  the verifier's range tracking to 0.
- `bpf_skb_load_bytes` is not used here — the parser reads directly from
  `data..data_end` for performance.

#### `bpf_skb_pull_data` for TSO/GSO

On TC egress, the kernel hands BPF a single super-skb for whatever the TCP
stack queued for TSO segmentation. The linear region typically holds only
L2/L3/L4 headers (~50–60 bytes); the rest sits in paged fragments inaccessible
via direct packet access.

Modern TLS 1.3 ClientHellos are large — a Brave→Google CH runs ~2 KB because
the post-quantum `X25519MLKEM768` `key_share` extension alone is ~1.3 KB.
`server_name` lands in the second segment of any naive parse, beyond the linear
region. `tc_sni_inspect` therefore calls `bpf_skb_pull_data(ctx, min(ctx->len,
SNI_PULL_MAX))` (`SNI_PULL_MAX = 4096`) before reading `ctx->data` /
`ctx->data_end`, then re-reads the pointers since pull may have moved them. XDP
doesn't need this — it operates on raw frame buffers below the TCP stack, with
no GSO super packets.

#### LOG emission

`tc_emit_event` reserves a `policy_event` on the `tc_events` ringbuf with
`action=ACTION_LOG`, `verdict=<final action>`, rule_id, captured flow, SNI bytes
(up to `MAX_SNI_LEN`). Userspace forwards this to WebSocket subscribers via the
broadcast channel.

### UDP/QUIC path

#### Why userspace

The QUIC ClientHello is encrypted under the Initial-packet AEAD before it
leaves the client. BPF can't recover the plaintext (no AES primitives). Initial
keys, however, derive deterministically from the Destination Connection ID and
a per-version salt (RFC 9001 §5.2 for v1, RFC 9369 §3.3 for v2), so any on-path
observer can derive them — no secret to learn. The work is just too heavy for
BPF.

#### BPF side: header check + ringbuf

`xdp_quic_initial_inspect` and `tc_quic_initial_inspect` are dispatcher
tail-call targets (XDP slot 3, TC slot 2). The main program tail-calls them
when a UDP packet matches a rule whose `sni_match_type` is non-zero.

| Step | Action | Failure mode |
|------|--------|--------------|
| 1 | Bound `l4_off ≤ 512` so the verifier sees a constrained packet offset | pass packet, no event |
| 2 | Confirm ≥ 7 bytes of QUIC header available | pass |
| 3 | `(first & 0xC0) == 0xC0` — long header + fixed bit | pass |
| 4 | Version is `0x00000001` (v1) or `0x6b3343cf` (v2) | pass |
| 5 | Long-header type matches Initial (v1: `0b00`, v2: `0b01`) | pass |
| 6 | `1 ≤ dcid_len ≤ 20` | pass |
| 7 | Compute the no-match verdict (`*_sni_no_match_action`, as on the TCP path) | — |
| 8 | Reserve a `quic_inspect_event` on the ringbuf, fill 5-tuple + version + first ≤ 1280 B of payload + the queued SNI rules (`sni_pending[]`, with actions) + the no-match verdict, submit | drop the inspection; userspace picks up the next Initial in the burst |

The BPF program **does not seed a verdict**. Modern Firefox/Chrome spread the
ClientHello across multiple Initials with deliberately gappy, out-of-order
CRYPTO frames, so userspace must see every Initial in the burst to reassemble.
Seeding even a short PASS would short-circuit packets 2..N at the main entry and
starve the reassembler. Until userspace writes the verdict, the L4 path keeps
tail-calling — bounded by handshake length (well under 100 packets per flow).

Two non-obvious verifier workarounds in the source:

1. **`bpf_xdp_load_bytes` size argument**: the compiler folds `cl > 0 && cl <=
   MAX` into a single subtract-and-compare that doesn't narrow the original
   register and keeps an unbarriered copy alive across `__asm__ "+r"` separation
   barriers. Round-trip the length through a `volatile` stack slot and keep the
   two bounds compares as separate `if`s.
2. **DCID copy**: per-iteration packet reads of `evt->dcid[i] = q[6+i]` trip
   bounds checking because the verifier can't propagate `(q + 6 + dcid_len <=
   data_end)` to each `i` inside the loop. Drop the DCID from the event struct;
   userspace pulls it from `payload[6..6+dcid_len]`.

#### Userspace decrypt

`src/server/quic_initial.rs` implements key derivation, header protection
removal, and AEAD decrypt.

**Key derivation (RFC 9001 §5.2 / RFC 9369 §3.3):**

```
initial_secret        = HKDF-Extract(salt=version_salt, ikm=DCID)
client_initial_secret = HKDF-Expand-Label(initial_secret, "client in", "", 32)
key  = HKDF-Expand-Label(client_initial_secret, "quic key" | "quicv2 key", "", 16)
iv   = HKDF-Expand-Label(client_initial_secret, "quic iv"  | "quicv2 iv",  "", 12)
hp   = HKDF-Expand-Label(client_initial_secret, "quic hp"  | "quicv2 hp",  "", 16)
```

Version salts:

- v1: `0x38762cf7f55934b34d179ae6a4c80cadccbb7f0a`
- v2: `0x0dede3def700a6db819381be6e269dcbf9bd2ed9`

Tested against RFC 9001 §A.1 (DCID = `0x8394c8f03e515708`).

**Header protection removal:**

```
sample = packet[pn_offset + 4 .. pn_offset + 4 + 16]
mask   = AES-128-ECB(hp_key, sample)               # single block
hdr[0] ^= mask[0] & 0x0f                           # long header: low 4 bits
pn_len = (hdr[0] & 0x03) + 1                       # 1..4 bytes
for i in 0..pn_len: pn_bytes[i] = packet[pn_offset + i] ^ mask[1 + i]
```

For the first Initial we assume `largest_pn = 0`, so the truncated packet
number on the wire is the full packet number.

**AEAD decrypt:**

```
nonce      = iv XOR (left-zero-padded pn)
aad        = unprotected_header (header up to and including pn bytes)
ciphertext = packet[pn_offset + pn_len .. pn_offset + length]
plaintext  = AES-128-GCM-decrypt(key, nonce, aad, ciphertext)
```

Tested against RFC 9001 §A.2: confirms the output starts with a `CRYPTO` frame
(`0x06`) and the reassembled stream begins with TLS Handshake byte `0x01`
(ClientHello).

#### Frame walk

Only frame types legal in an Initial are accepted; anything else rejects the
Initial as malformed:

- `PADDING` (`0x00`)
- `PING` (`0x01`)
- `ACK` (`0x02`) / `ACK_ECN` (`0x03`)
- `CRYPTO` (`0x06`)
- `CONNECTION_CLOSE` (`0x1c` / `0x1d`)

CRYPTO frame data is **not** assumed to start at offset 0 or to be contiguous
within a single Initial. Every `(offset, bytes)` chunk is appended to the
reassembly entry.

#### Cross-packet reassembly

`ReassemblyTable` (in `quic_initial.rs`) is a `HashMap` keyed by `(5-tuple,
DCID)`, owned by the per-direction consumer task. For each Initial:

1. Decrypt and extract its CRYPTO chunks (no chunk is discarded).
2. Append to the entry; touch `last_seen`.
3. Re-walk chunks in offset order to produce the largest contiguous prefix from
   offset 0 and classify:
   - `Sni(name)` — full CH, `server_name` found. Entry removed; verdict written.
   - `NoSni` — full CH, no `server_name`. Entry removed; the event's no-match verdict written.
   - `Partial { have, need }` — TLS handshake header parsed; awaiting body. Entry retained.
   - `NeedMore { contiguous }` — < 4 bytes contiguous from 0; can't even read the handshake length. Entry retained.
   - `NotClientHello` — contiguous prefix exists but first byte isn't `0x01`. Entry removed; no verdict (L4 path keeps handling the flow normally).

Bounds: ≤ 4 KiB of CRYPTO bytes per flow, ≤ 4096 concurrent flows (oldest
evicted when full), 5-second per-flow idle timeout swept every 2 seconds by the
consumer task.

The ClientHello body length is read from the standard TLS handshake header
(`msg_type(1) + length(3)`), so we know exactly when "enough" has arrived
rather than re-attempting parse on every chunk.

#### ClientHello parsing and rule matching

A minimal hand-rolled walk (shared between the UDP and TCP-userspace paths):
`legacy_version → random → session_id → cipher_suites → compression_methods →
extensions`, then a linear scan for the `server_name` extension (type `0x0000`,
RFC 6066 §3). Only the first `host_name` entry is returned. No external TLS
parser dependency.

`match_sni_rules` tries only the SNI rules the data plane queued for the flow
(`quic_inspect_event.cands[]`) — already narrowed by interface, prefixes,
ports, QUIC version and MAC — in their priority order, looks up each one's
`SniRuleEntry`, and returns the first match's action list (as carried in the
event). The caller runs the standard action loop. If none matches, the flow gets
the event's no-match verdict (`fallback_action`; see
[When no SNI rule matches](#when-no-sni-rule-matches)). The pattern map is the
same `sni_rules` (XDP) / `tc_sni_rules` (TC) map the TCP path uses, so userspace
and the BPF inspector see exactly the same patterns.

### Limitations

- **Retry / 0-RTT / Handshake / Short-header QUIC packets** — not inspected.
  Only client Initials are decrypted.
- **Server-sent QUIC Initials** — keys derive from the `server_initial_secret`;
  we only handle the client path.
- **Unknown QUIC versions** — the BPF pre-check filters out anything that isn't
  v1 or v2 before the ringbuf event is emitted.
- **Pre-existing sessions** — if a client has a live TCP TLS or QUIC connection
  from before the rule was installed, there are no further ClientHellos to
  inspect; the rule doesn't retroactively apply until the client opens a new
  connection.
- **First QUIC Initial leaks per flow** — the BPF Initial inspector mirrors the
  Initial to userspace and returns `TC_ACT_OK` / `XDP_PASS`. Userspace decrypts
  and writes the DROP verdict *after* the packet has left the NIC, so the first
  Initial of every new QUIC flow reaches the server. Subsequent packets hit the
  verdict cache and drop, so the handshake can't complete — blocking still works
  in practice, but the server observes the connection attempt and the client's
  ClientHello. Doing this in BPF would require AES in BPF (unavailable) or a
  speculative-drop-then-rewind primitive (doesn't exist); the leak is intrinsic
  to the userspace-decrypt design.
- **HTTP/2 connection coalescing across SAN-shared siblings** — when a server's
  certificate covers multiple hostnames (e.g. `*.bing.com`, `*.bing.net`,
  `*.live.com` on one cert), browsers reuse an existing TLS connection for any
  covered hostname without opening a new one. If a live connection to a sibling
  SNI exists, requests to the rule-targeted SNI ride that connection and never
  produce a ClientHello. Symptom: rule stats stay flat while the page loads.
  Mitigation requires rules covering the full SAN set, or an L3/ASN block for
  the property's edge — SNI matching is per-hostname, not per-site.
- **HTTP/3 ↔ TCP fallback** — browsers race QUIC and TCP. Blocking only one
  transport often doesn't block the site, because the browser silently falls
  back within a few hundred ms. To actually block, install both a UDP/443 and a
  TCP/443 rule with the same SNI pattern.
- **ECH (Encrypted Client Hello)** — the outer SNI is a public cover name; the
  real SNI is encrypted under a separate handshake. We see only the outer name
  on both transports.
- **TLS spanning more than `SNI_PULL_MAX` (4 KiB) bytes** — pathological CH
  sizes get truncated in `tc_sni_inspect`. The parser's internal bound is
  `0x3000` (12 KiB); raising `SNI_PULL_MAX` to match would handle it at the cost
  of a slightly bigger `bpf_skb_pull_data` call on every SNI-rule packet.

### Configuration

```bash
# Drop QUIC traffic to evil.example via the Initial-SNI path
policy-client rule add \
    --direction ingress \
    --protocol udp --dport 443 \
    --sni evil.example.com \
    --action drop:0

# Drop TCP TLS traffic to the same name (HTTP/3 fallback story)
policy-client rule add \
    --direction ingress \
    --protocol tcp --dport 443 \
    --sni evil.example.com \
    --action drop:0

# Wildcard, log first then drop
policy-client rule add \
    --direction egress \
    --protocol udp --dport 443 \
    --sni '*.example.com' \
    --action log:1000000000 --action drop:0
```

Validation gates ICMP and `any` (no SNI semantics). UDP and TCP both succeed;
the BPF tail call chosen by the dispatcher decides which inspector runs.

### Testing

- **Unit (Rust)** — `src/server/quic_initial.rs` and
  `src/server/tests/quic_initial_inspect_tests.rs`. Covers RFC 9001 §A.1 (key
  derivation) and §A.2 (full Initial decrypt) reference vectors, a synthetic
  ClientHello with/without SNI, exact and wildcard rule matching, end-to-end
  verdict write via the mock BPF adaptor, multi-action (`LOG + DROP`) handling,
  and cross-packet CRYPTO reassembly against two real captured Firefox→YouTube
  Initial packets (committed as hex fixtures). The synthetic single-Initial path
  alone is not enough to catch reassembly regressions; the real-pcap fixture is.
- **End-to-end (netsim)** — `python/tests/sni_matching/`, covering both the TCP
  path (scapy ClientHellos, `tls_sni_send.py`) and the UDP path (QUIC v1/v2
  Initials via aioquic, `quic_sni_send.py`). Bring up a two-node
  topology, install SNI policy rules on the server, fire real ClientHellos from
  the client, and assert that the rule packet counter advances and a verdict
  appears in `flow_verdict_cache`.

---

## Rule IDs

Each rule on a node has its own ID, whatever its direction. The engine and the
fleet controller pick random IDs from 1 to 2^53 - 1. That range is large enough
that rules on different nodes don't end up with the same ID in practice, and small
enough that browsers show the IDs exactly. (JavaScript rounds larger numbers.
Rules added by older versions keep their longer IDs, which event views in the
browser may round.)

`policy-client` has no option to set an ID. The API has one, `id` in
`AddRuleInput`, for the fleet controller, which has to know a rule by the same ID as
the node. An ID that is already in use on the node is rejected, unless `replace` is
set: the new rule then takes the old one's place, also if its addresses or its
direction differ. If the new rule can't be installed, the old one stays.

IDs set through the API can still be the same on two nodes. The controller keeps
such rules apart by node, so use the node and the rule ID together in queries,
dashboards and alerts.

## Timed rules

Policy rules can carry a lifecycle constraint — either a **TTL** (auto-remove
after N seconds) or a **weekly schedule** (active only during recurring time
windows). Rules with either constraint are called *managed rules* and are
tracked separately from permanent rules in the rule registry. TTL and schedule
are mutually exclusive.

Each rule has its own timer, so removals and window transitions happen when they
are due. `addRules` treats these rules the same way as `addRule`.
Replacing a managed rule (see [Rule IDs](#rule-ids)) also replaces its TTL or
schedule.

### TTL rules

A TTL rule is automatically removed from the BPF maps once its deadline passes.
TTL rules are always `active` from the moment they are added until they expire
or are manually deleted.

```bash
policy-client rule add --direction ingress \
    --src 198.51.100.1/32 --action drop:0 \
    --expires-after-secs 3600
```

```graphql
mutation {
  addRule(input: {
    direction: INGRESS
    src: "198.51.100.1/32"
    protocol: "any"
    actions: [{ action: DROP, priority: 0 }]
    expiresAfterSecs: 3600
  }) { success message }
}
```

`expiresAfterSecs` must be a positive integer; zero is rejected.

### Scheduled rules

A scheduled rule is installed into (or removed from) the BPF maps according to a
set of weekly recurring time windows:

- **Inside** a window, the rule state is `active` and present in the BPF maps.
- **Outside** all windows, the rule state is `inactive` and absent from the BPF
  maps but remains registered (reinstalled at the next window start).

Windows are specified in local time using an IANA timezone name (default `UTC`).

#### Window format

Each window is a half-open interval `[start, end)` of day-of-week + time:

| Field | Values |
|-------|--------|
| `dayOfWeek` | 0 = Sunday … 6 = Saturday |
| `hour` | 0–23 |
| `minute` | 0–59 |

A window where `end` ≤ `start` (in week-minutes) wraps across the
Saturday/Sunday boundary (e.g. Saturday 23:00 → Sunday 01:00). Multiple windows
are OR-ed: the rule is active if the current time falls within *any* of them.

On the CLI, a window is `DAY:HH:MM-DAY:HH:MM`; multiple `--schedule-window`
flags are OR-ed together.

```bash
# Block 10.0.0.0/8 on weekdays 09:00–17:00 Eastern Time
policy-client rule add --direction ingress \
    --src 10.0.0.0/8 --action drop:0 \
    --schedule-window 1:09:00-5:17:00 \
    --schedule-tz "America/Toronto"

# Wrap-around window: Saturday 23:00 through Sunday 01:00 UTC
policy-client rule add --direction ingress \
    --action drop:0 \
    --schedule-window 6:23:00-0:01:00
```

```graphql
mutation {
  addRule(input: {
    direction: INGRESS
    src: "10.0.0.0/8"
    protocol: "any"
    actions: [{ action: DROP, priority: 0 }]
    schedule: {
      windows: [
        {
          start: { dayOfWeek: 1, hour: 9, minute: 0 }
          end:   { dayOfWeek: 1, hour: 17, minute: 0 }
        }
      ]
      timezone: "America/Toronto"
    }
  }) { success message }
}
```

### Querying and deleting managed rules

Permanent rules (no lifecycle constraint) are returned by the `rules` query.
Managed rules are returned by the separate `managedRules` query, which includes
lifecycle metadata (`ruleState`, `expiresAtMs`, `schedule`).

```bash
policy-client rule managed-rules --direction ingress
policy-client rule delete --interface eth0 --direction ingress --id <ID>   # removes from registry + BPF maps immediately
```

```graphql
query {
  managedRules(direction: INGRESS) {
    ruleId srcPrefix dstPrefix sport dport protocol
    actions { action priority param }
    ruleState        # "active" or "inactive"
    expiresAtMs      # ms since epoch (TTL rules only, null otherwise)
    schedule {       # schedule rules only, null otherwise
      timezone
      windows { start { dayOfWeek hour minute } end { dayOfWeek hour minute } }
    }
  }
}
```

### Rule lifecycle event stream

Every state change to a managed (or permanent) rule is broadcast as a JSON
event over a WebSocket endpoint:

```
GET /ws/rule-events
```

Upgrade with a standard `Upgrade: websocket` handshake. The server sends a
heartbeat ping every 15 seconds and a `Close(1001 Away)` frame on shutdown.
Behind TLS the endpoint is `wss://`.

Each message is a JSON object:

```json
{
  "event_type":   "activated",
  "rule_id":      9001,
  "direction":    "INGRESS",
  "timestamp_ms": 1712345678000,
  "reason":       "schedule_window_start"
}
```

| Field | Type | Description |
|-------|------|-------------|
| `event_type` | string | `"activated"` \| `"deactivated"` \| `"deleted"` \| `"expired"` |
| `rule_id` | integer | The rule ID |
| `direction` | string | `"INGRESS"` or `"EGRESS"` |
| `timestamp_ms` | integer | Unix timestamp in milliseconds |
| `reason` | string \| absent | Human-readable cause (below) |

| Reason | Trigger |
|--------|---------|
| `ttl_expired` | TTL deadline passed; rule removed by scheduler |
| `schedule_window_start` | Entered a schedule window; rule installed in BPF maps |
| `schedule_window_end` | Left all schedule windows; rule removed from BPF maps |
| _(absent)_ | Permanent rule activated or rule deleted by API call |

Behaviour: all connected clients receive every event (fan-out); no replay (only
events after a client connects); lag protection (a client more than 256 events
behind silently skips missed events, logged server-side); the web UI reconnects
with exponential backoff (1 s → 30 s).

### Persistence

Managed rules survive restarts and reboots. The end time of a TTL rule is saved
with it, so time that passes while the server is not running counts: a rule whose
end has passed is dropped at the next start. (The end time is not known for rules
saved by versions that didn't store it; their full time starts once more.)
```
