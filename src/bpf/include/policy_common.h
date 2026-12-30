/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Common definitions shared between XDP/TC BPF programs and userspace
 */

#ifndef __POLICY_COMMON_H__
#define __POLICY_COMMON_H__

#include "vmlinux_subset.h"

/* Maximum number of policy rules */
#define MAX_POLICY_RULES 65536

/* Maximum TLS SNI pattern length */
#define MAX_SNI_LEN 128

/* SNI match types */
#define SNI_MATCH_NONE 0   /* No SNI matching */
#define SNI_MATCH_EXACT 1  /* Exact domain match */
#define SNI_MATCH_SUFFIX 2 /* Suffix wildcard match (*.example.com) */

/* Maximum number of tail call programs in the dispatcher */
#define MAX_DISPATCHER_PROGS 4

/* Well-known dispatcher tail call slots (same slot number for XDP and TC) */
#define XDP_DISPATCHER_SNI_SLOT 0        /* TLS SNI inspection program (XDP) */
#define XDP_DISPATCHER_FIB_SLOT 1        /* FIB forwarding program (XDP ingress only) */
#define XDP_DISPATCHER_FLOW_CACHE_SLOT 2 /* Flow cache update program (XDP) */
#define XDP_DISPATCHER_QUIC_SLOT 3       /* QUIC Initial packet detector (XDP) */
#define TC_DISPATCHER_SNI_SLOT 0         /* TLS SNI inspection program (TC) */
#define TC_DISPATCHER_FLOW_CACHE_SLOT 1  /* Flow cache update program (TC) */
#define TC_DISPATCHER_QUIC_SLOT 2        /* QUIC Initial packet detector (TC) */

/* Maximum number of TLS extensions to scan when searching for SNI */
#define MAX_TLS_EXTENSIONS 24

/* Upper bound (bytes) for bpf_skb_pull_data() in tc_sni_inspect.  Sized to
 * fit a realistic post-quantum TLS 1.3 ClientHello (X25519MLKEM768 key share
 * ~1.3 KB + ECH + PSK puts modern CHs at ~2-3 KB) with headroom.  The SNI
 * parser already bounds extension walks at 0x3000. */
#define SNI_PULL_MAX 4096

/* Policy flags */
#define POLICY_FLAG_INSPECT (1 << 1)

/* Flow key flags (stored in flow_key.flags) */
#define FLOW_FLAG_FRAGMENT (1 << 0) /* Packet is a non-first IP fragment */
#define FLOW_FLAG_QUIC (1 << 1)     /* UDP payload looks like QUIC */
#define FLOW_FLAG_QUIC_V1 (1 << 2)  /* QUIC version 1 (RFC 9000) */
#define FLOW_FLAG_QUIC_V2 (1 << 3)  /* QUIC version 2 (RFC 9369) */

/* QUIC version filter constants (stored in l4_rule.quic_version) */
#define QUIC_VERSION_ANY 0xFFFFFFFFU /* Match any QUIC version */
#define QUIC_VERSION_V1 0x00000001U  /* RFC 9000 QUIC v1 */
#define QUIC_VERSION_V2 0x6b3343cfU  /* RFC 9369 QUIC v2 */

/* The UDP port on which packets are taken for QUIC without a version we know:
 * short headers and other versions' long headers (see parse_quic_flags) */
#define QUIC_PORT 443

/*
 * Negative return values from parse_packet / tc_parse_packet and the
 * parse_ipv4 / parse_ipv6 helpers they call.
 *
 * PARSE_NOT_IP:        not IPv4/IPv6 (or the L2 header itself is truncated,
 *                      so no IP header can follow).  Outside IP policy:
 *                      callers pass it.
 * PARSE_NONFIRST_FRAG: a non-first IP fragment.  The flow key holds valid
 *                      src/dst addresses and protocol but sport/dport are 0
 *                      (no L4 header in non-first fragments); callers count
 *                      it and apply IP/protocol-only policy matching.
 * PARSE_MALFORMED:     IPv4/IPv6 whose L3 or L4 header is truncated or
 *                      invalid.  Callers drop it before policy: the stack
 *                      would discard most such packets anyway, and a first
 *                      fragment too short for its TCP/UDP header (RFC 1858
 *                      "tiny fragment") would otherwise reach reassembly
 *                      without its ports ever having been checked.
 */
#define PARSE_NOT_IP (-1)
#define PARSE_NONFIRST_FRAG (-2)
#define PARSE_MALFORMED (-3)

/*
 * Most IPv6 extension headers ipv6_walk_ext_hdrs walks before giving up on
 * reaching the upper-layer header (the packet is then PARSE_MALFORMED).
 * RFC 8200 §4.1 allows each header once (Destination Options twice), so a
 * well-formed chain is at most 6 headers; 8 leaves slack without letting a
 * chain of padding headers hide the ports.
 */
#define IPV6_MAX_EXT_HDRS 8

/*
 * Most bytes of IPv6 header + extension header chain the walk accepts; a
 * longer chain is PARSE_MALFORMED.  Generous for real traffic (an SRv6 Routing
 * header with 64 segments is 1032 bytes), and TC_PARSE_PULL_LEN is sized from
 * it so egress can always linearize a chain it would accept.
 */
#define IPV6_MAX_HDR_CHAIN 2048

/* Packed ipv6_walk_ext_hdrs() result; see there. */
_Static_assert(IPV6_MAX_HDR_CHAIN <= 0xfff, "IP6_WALK_OFF_MASK too narrow");
#define IP6_WALK_OFF_MASK 0xfff /* holds IPV6_MAX_HDR_CHAIN */
#define IP6_WALK_PROTO_SHIFT 16
#define IP6_WALK_FRAG (1 << 24)     /* A Fragment header was seen */
#define IP6_WALK_NONFIRST (1 << 25) /* ... with a non-zero offset */
/* Largest L3 offset the walk accepts: Ethernet + two VLAN tags is 22. */
#define IP6_WALK_MAX_L3_OFF 64

/*
 * Largest L4 header offset the parser returns: an IPv6 header at
 * IP6_WALK_MAX_L3_OFF with an IPV6_MAX_HDR_CHAIN-byte extension header chain
 * (IPv4 tops out at 22 + 60).  The SNI and QUIC inspectors bound l4_off by it
 * for the verifier, so it must cover every offset the parser can produce: a
 * smaller bound let padding extension headers push the L4 header out of the
 * inspectors' reach, where the flow skipped SNI rules entirely.
 */
#define MAX_L4_OFF (IP6_WALK_MAX_L3_OFF + IPV6_MAX_HDR_CHAIN)
/* match_sni_in_packet's ClientHello walk caps its offsets at 0x3000; leave
 * room past MAX_L4_OFF for the TCP header and ClientHello prefix. */
_Static_assert(MAX_L4_OFF + 0x400 <= 0x3000, "MAX_L4_OFF too close to 0x3000");

/* Flow verdict cache.
 * Generic "decide once per flow, fast-path the rest" primitive.  Used by the
 * Suricata IPS path (cached DROP verdicts from EVE alerts), the QUIC SNI
 * inspector (cached verdicts after decrypting the Initial ClientHello), and
 * the in-kernel TCP SNI inspector (tc_sni_inspect / xdp_sni_inspect) after
 * walking the rule's action list.
 * Always compiled in so non-Suricata builds can still cache verdicts.
 *
 * Sized per address family (see flow_verdict_key_v4 / _v6).  The v4 capacity is
 * unchanged from the old shared map, so a v4-dominant host caches the same
 * number of flows out of a map that is now 9.4 MB instead of 11.0 MB (144 vs
 * 168 B/entry) — and v6 entries no longer dilute the buckets that v4 lookups
 * walk.  The v6 map is smaller and stays cold on hosts with no v6 traffic, so
 * it costs address space rather than cache.
 *
 * Keep in sync with MAX_FLOW_VERDICTS_V4 / _V6 in src/types.rs. */
#define MAX_FLOW_VERDICTS_V4 65536
#define MAX_FLOW_VERDICTS_V6 16384

/* Verdict cache expiry, split by what the verdict actually depends on.
 *
 * Plain policy verdicts (the two-level LPM result — L3 src/dst prefix + L4
 * port/proto match — and the per-interface default action; written by
 * xdp_policy_write_verdict / tc_policy_write_verdict) NEVER expire on time.
 * Such a verdict is a pure function of the 5-tuple and the current rule set, so
 * it stays valid for the life of that rule set; rule edits flush the cache
 * (PolicyService::invalidate_flow_verdicts → clear_flow_verdicts), and the
 * LRU_HASH maps evict the least-recently-used entry under capacity pressure (an
 * evicted flow just pays one more LPM walk).  0 = never; check_flow_verdict_cache
 * treats expires_ns == 0 as non-expiring.
 *
 * SNI/QUIC verdicts are keyed by the 5-tuple but the decision depends on the
 * SNI hostname, which is NOT part of the key: a reused 5-tuple (client
 * ephemeral-port reuse to a CDN / SAN-shared IP) can carry a different hostname
 * on a later connection.  They are marked FV_FLAG_SNI, and the first packet of
 * a new connection does not use them (see fv_new_connection).  They also expire
 * on time (10 min), which reclaims the entries of finished connections.  Kept
 * in sync with QUIC_VERDICT_TTL_NS in src/server/event_stream.rs.
 *
 * IPS/IDS verdicts use the short INSPECT_PASS_VERDICT_TTL_NS so Suricata
 * re-inspects periodically. */
#define POLICY_VERDICT_EXPIRES_NS 0ULL     /* never expires */
#define SNI_VERDICT_TTL_NS 600000000000ULL /* 10 min */

#ifdef SURICATA_IPS
/* Inspect mode */
#define INSPECT_MODE_DISABLED 0
#define INSPECT_MODE_IPS 1
#define INSPECT_MODE_IDS \
  2 /* IDS: clone to Suricata, alert-only, no DROP verdicts */

/* TTL for the temporary PASS verdict written by the INSPECT action.
 * When a packet is redirected to Suricata, a PASS verdict with this TTL is
 * cached so that subsequent packets on the same flow pass through without
 * being redirected on every arrival.  When the TTL expires, one packet per
 * flow is re-redirected to Suricata for a fresh inspection cycle.
 * If Suricata fires a DROP alert, the EveConsumer overwrites the PASS verdict
 * with a DROP verdict.  30 seconds is a reasonable default. */
#define INSPECT_PASS_VERDICT_TTL_NS 30000000000ULL

/* TTL for flows_to_inspect entries.
 * How long TC ingress keeps cloning a flow to Suricata after an INSPECT rule
 * match in XDP.  5 minutes is long enough to cover any typical TCP session and
 * gives Suricata time to reassemble and inspect the full application stream. */
#define INSPECT_CLONE_TTL_NS 300000000000ULL

/* Maximum number of flows tracked for TC ingress cloning */
#define MAX_FLOWS_TO_INSPECT 65536
#endif /* SURICATA_IPS */

/* Maximum interfaces we track.  Sizes the per-interface stats/config maps;
 * global_stats alone costs sizeof(struct global_stats) × MAX_INTERFACES per
 * CPU, so keep this close to the real interface count.  Must be a power of
 * two (the datapath indexes with `ifindex % MAX_INTERFACES`, which the
 * compiler reduces to a mask).  Keep in sync with MAX_INTERFACES in
 * src/types.rs. */
#define MAX_INTERFACES 16

/* Maximum actions per rule */
#define MAX_ACTIONS_PER_RULE 4

/* Two-level LPM architecture (src prefix → dst prefix → L4 rules) */
#define MAX_SRC_GROUPS 4096           /* Max distinct source prefix groups */
#define MAX_DST_ENTRIES_PER_GROUP 512 /* Max entries per inner dst LPM trie */
#define MAX_L4_RULES 8                /* Max L4 rules per dst prefix entry */
#define MAX_LPM_ANCESTORS 6           /* Max ancestor walk depth per level */

/* Protocol identifiers (matches IPPROTO_*) */
#define PROTO_ANY 0
#define PROTO_ICMP 1
#define PROTO_TCP 6
#define PROTO_UDP 17
#define PROTO_GRE 47
#define PROTO_ESP 50
#define PROTO_ICMPV6 58
#define PROTO_SCTP 132

/* Address family */
#define AF_INET 2
#define AF_INET6 10

/* Policy actions */
enum policy_action {
  ACTION_PASS = 0,      /* Allow packet through */
  ACTION_DROP = 1,      /* Drop packet silently */
  ACTION_LOG = 2,       /* Log and pass */
  ACTION_TAIL_CALL = 3, /* Invoke tail call for further processing */
#ifdef SURICATA_IPS
  ACTION_INSPECT = 4, /* Mirror to Suricata for deep inspection */
#endif
};

/*
 * LPM (Longest Prefix Match) key for IPv4 addresses
 * Used with BPF_MAP_TYPE_LPM_TRIE
 * The prefixlen field must come first, followed by the data.
 */
struct lpm_key_v4 {
  __u32 prefixlen; /* Prefix length in bits (0-32 for IPv4) */
  __u32 addr;      /* IPv4 address in network byte order */
} __attribute__((packed));

/*
 * LPM key for IPv6 addresses
 */
struct lpm_key_v6 {
  __u32 prefixlen; /* Prefix length in bits (0-128 for IPv6) */
  __u32 addr[4];   /* IPv6 address (128 bits) in network byte order */
} __attribute__((packed));

/*
 * 5-tuple flow key for policy matching (kept for exact match fallback)
 * Supports both IPv4 and IPv6
 */
struct flow_key {
  union {
    __u32 saddr4;
    __u32 saddr6[4];
  };
  union {
    __u32 daddr4;
    __u32 daddr6[4];
  };
  __u16 sport;
  __u16 dport;
  __u8 protocol;
  __u8 af;     /* Address family: AF_INET or AF_INET6 */
  __u16 flags; /* FLOW_FLAG_* bitmask */
};
_Static_assert(sizeof(struct flow_key) == 40, "flow_key layout changed");
_Static_assert(__builtin_offsetof(struct flow_key, sport) == 32, "flow_key");
_Static_assert(__builtin_offsetof(struct flow_key, dport) == 34, "flow_key");
_Static_assert(__builtin_offsetof(struct flow_key, protocol) == 36, "flow_key");
_Static_assert(__builtin_offsetof(struct flow_key, af) == 37, "flow_key");
_Static_assert(__builtin_offsetof(struct flow_key, flags) == 38, "flow_key");

/*
 * Action entry for a rule (embedded in policy_value)
 */
struct rule_action {
  __u32 action;  /* The action to take */
  __u8 priority; /* Priority (lower = higher priority) */
  __u8 _pad1;
  __u16 _pad2;
  __u64 param; /* Action parameter (e.g., rate-limit interval ns for LOG; 0 =
                  disabled) */
} __attribute__((packed));

/*
 * SNI rule entry stored in the sni_rules map (keyed by rule_id).
 * Looked up by xdp_sni_inspect to retrieve the actual pattern to match
 * against the TLS ClientHello SNI extension.
 */
struct sni_rule_entry {
  __u8 sni_match_type; /* SNI_MATCH_EXACT or SNI_MATCH_SUFFIX */
  __u8 sni_len;        /* Byte length of sni_pattern */
  __u8 _pad[2];
  char sni_pattern[MAX_SNI_LEN]; /* Lowercase domain pattern, null-terminated */
} __attribute__((packed));

/*
 * One pending SNI rule entry in the per-packet scratch space.
 * The main program fills an array of these when multiple L4-matching SNI rules
 * exist; xdp_sni_inspect / tc_sni_inspect processes them one at a time,
 * tail-calling itself (slot 0) on each mismatch until the list is exhausted.
 */
struct sni_pending_entry {
  __u64 rule_id;    /* Key for sni_rules / tc_sni_rules map lookup */
  __u8 num_actions; /* Valid entries in actions[] */
  __u8 _pad[7];
  /* Full action list, copied from the matching l4_rule.  The SNI inspect tail
   * call iterates all of these on an SNI match so multi-action rules
   * (e.g. LOG then DROP) behave identically to non-SNI rules. */
  struct rule_action actions[MAX_ACTIONS_PER_RULE];
}; /* 16 + 4*16 = 80 bytes */

/*
 * Flow verdict keys (used in flow_verdict_cache_v4/v6 and the tc_ mirrors).
 * Generic 5-tuple keyed cache, scoped per-interface by ifindex.  Written by any
 * verdict source (plain policy fast path, Suricata EVE consumer, QUIC SNI
 * inspector, future inspectors); checked by XDP/TC at packet entry for cached
 * PASS/DROP decisions.
 *
 * ifindex disambiguates the same 5-tuple ingressing on different interfaces:
 * policy is per-interface (src_lpm_key carries ifindex), so without it two
 * interfaces with different policies would share one cached verdict.  The XDP
 * and TC verdict caches are distinct maps, so each scopes by its own natural
 * ifindex — XDP uses ctx->ingress_ifindex, TC uses ctx->ifindex (egress).
 *
 * Split by address family rather than carrying a 16-byte address union sized
 * for IPv6.  A v4 flow left 24 of the union's 32 address bytes zero, and the
 * kernel hashed and memcmp'd them on every packet: the cache is on the hot path
 * for *every* flow, so its element size sets how much of it stays resident in
 * L2/L3.  Per-family keys cut the v4 element from 152 B to 120 B (168 -> 136 B
 * per entry including the bucket share), a 19% reduction in the map's cache
 * footprint, and shrink the per-packet key compare from 44 B to 20 B.
 *
 * `af` is not a key field: the map a key lives in already determines it.
 */
struct flow_verdict_key_v4 {
  __u32 saddr;
  __u32 daddr;
  __u16 sport;
  __u16 dport;
  __u8 protocol;
  __u8 _pad[3];
  __u32 ifindex;
}; /* 20 bytes */
_Static_assert(sizeof(struct flow_verdict_key_v4) == 20, "v4 key layout");
_Static_assert(__builtin_offsetof(struct flow_verdict_key_v4, ifindex) == 16,
               "v4 key layout");

struct flow_verdict_key_v6 {
  __u32 saddr[4];
  __u32 daddr[4];
  __u16 sport;
  __u16 dport;
  __u8 protocol;
  __u8 _pad[3];
  __u32 ifindex;
}; /* 44 bytes */
_Static_assert(sizeof(struct flow_verdict_key_v6) == 44, "v6 key layout");
_Static_assert(__builtin_offsetof(struct flow_verdict_key_v6, ifindex) == 40,
               "v6 key layout");

/*
 * Flows-to-inspect key (used in the flows_to_inspect hash map).
 * Plain 5-tuple — deliberately NOT scoped by ifindex, unlike flow_verdict_key.
 * flows_to_inspect is shared (pinned) between the XDP and TC skeletons and
 * carries cross-direction correlation the verdict cache does not: XDP ingress
 * writes the ingress 5-tuple, TC egress writes the reversed (ingress-direction)
 * tuple, and TC egress cannot know the ingress ifindex.  Keeping it ifindex-less
 * preserves that correlation.  Layout mirrors the pre-ifindex flow_verdict_key.
 */
struct flow_inspect_key {
  union {
    __u32 saddr4;
    __u32 saddr6[4];
  };
  union {
    __u32 daddr4;
    __u32 daddr6[4];
  };
  __u16 sport;
  __u16 dport;
  __u8 protocol;
  __u8 af;
  __u16 _pad;
} __attribute__((packed));

/*
 * Build a verdict-cache key from a parsed flow_key.  One builder per address
 * family; the caller has already branched on flow->af to pick the map, so these
 * do not re-check it.  Shared by the XDP and TC verdict accessors
 * (xdp_verdict_lookup/update, tc_verdict_lookup/update) so both directions stay
 * in sync on field layout.
 */
static __always_inline void
flow_verdict_key_v4_from_flow(struct flow_verdict_key_v4 *k,
                              const struct flow_key *flow, __u32 ifindex) {
  k->saddr = flow->saddr4;
  k->daddr = flow->daddr4;
  k->sport = flow->sport;
  k->dport = flow->dport;
  k->protocol = flow->protocol;
  k->ifindex = ifindex;
}

static __always_inline void
flow_verdict_key_v6_from_flow(struct flow_verdict_key_v6 *k,
                              const struct flow_key *flow, __u32 ifindex) {
  __builtin_memcpy(k->saddr, flow->saddr6, 16);
  __builtin_memcpy(k->daddr, flow->daddr6, 16);
  k->sport = flow->sport;
  k->dport = flow->dport;
  k->protocol = flow->protocol;
  k->ifindex = ifindex;
}

/*
 * Build a flows_to_inspect key from a parsed flow_key (forward 5-tuple).
 * Shared by the XDP INSPECT writer and the TC ingress clone lookup.
 */
static __always_inline void
flow_inspect_key_from_flow(struct flow_inspect_key *k,
                           const struct flow_key *flow) {
  if (flow->af == AF_INET) {
    k->saddr4 = flow->saddr4;
    k->daddr4 = flow->daddr4;
  } else {
    __builtin_memcpy(k->saddr6, flow->saddr6, 16);
    __builtin_memcpy(k->daddr6, flow->daddr6, 16);
  }
  k->sport = flow->sport;
  k->dport = flow->dport;
  k->protocol = flow->protocol;
  k->af = flow->af;
}

/*
 * Build a flows_to_inspect key with the 5-tuple reversed (src<->dst swapped).
 * TC egress sees the client->server direction but flows_to_inspect is keyed by
 * the ingress (server->client) direction, so the tuple must be flipped to match
 * what XDP ingress wrote.  See the SURICATA_IPS callers in tc_policy.bpf.c.
 */
static __always_inline void
flow_inspect_key_from_flow_reversed(struct flow_inspect_key *k,
                                    const struct flow_key *flow) {
  if (flow->af == AF_INET) {
    k->saddr4 = flow->daddr4;
    k->daddr4 = flow->saddr4;
  } else {
    __builtin_memcpy(k->saddr6, flow->daddr6, 16);
    __builtin_memcpy(k->daddr6, flow->saddr6, 16);
  }
  k->sport = flow->dport;
  k->dport = flow->sport;
  k->protocol = flow->protocol;
  k->af = flow->af;
}

/*
 * Flow verdict value: cached decision with expiry and traffic counters.
 * packets/bytes are incremented atomically by XDP/TC on every verdict hit.
 *
 * 56 bytes, and deliberately not shrunk further.  With the 20-byte v4 key the
 * LRU element comes to exactly 128 B (48 B htab_elem header + 24 B 8-aligned
 * key + 56 B value).  LRU hashes are always preallocated as one contiguous,
 * page-aligned array at element stride, so a 128-byte element means every entry
 * is 64-byte aligned: the header and key land in the first cache line and the
 * value falls entirely within the second.  A verdict lookup therefore touches
 * exactly two cache lines, where the old 44-byte-key / 152-byte-element layout
 * straddled three or four at an offset that varied per entry.  Trimming the
 * value to 48 B would save 8 B/entry but break that alignment (120-byte stride)
 * and cost more in lines touched than it saves in bytes resident.
 *
 * timestamp_ns is not read by the datapath, but it is not dead: userspace uses
 * (timestamp_ns, rule_id) as the entry's identity to detect in-place
 * replacement, where the counters restart from zero (see Baseline::matches in
 * server/verdict_harvest.rs).  Without it, a rule-change flush followed by a
 * re-seed under the same rule_id would look like a live entry whose counters
 * went backwards, and the rule's traffic would be silently undercounted.
 *
 * rule_id stays 64-bit: generated rule IDs are random 53-bit numbers
 * (random_rule_id in server/policy_service.rs), and older versions used
 * nanosecond timestamps, so they do not fit in 32 bits and narrowing would
 * misattribute harvested counters to the wrong rule.
 */
struct flow_verdict {
  __u16 action;       /* ACTION_PASS or ACTION_DROP */
  __u16 flags;        /* FV_FLAG_* */
  __u32 mac_tag;      /* 0, or the flow_mac_tag() of the L2 addresses an SNI/QUIC
                         verdict was decided for — see flow_mac_tag */
  union {
    __u64 timestamp_ns; /* When the verdict was set; part of the entry identity
                           userspace uses to detect in-place replacement */
    __u64 conn_tag;     /* FV_FLAG_SNI: the QUIC connection it was decided for,
                           0 for TCP — see fv_new_connection */
  };
  __u64 expires_ns;   /* Auto-expire timestamp (0 = never) */
  __u64 packets;      /* Packets matched by this verdict */
  __u64 bytes;        /* Bytes matched by this verdict */
  __u64 last_seen_ns; /* bpf_ktime_get_ns() at the most recent cache hit
                         (plain store — the entry is per-flow, so packet
                         ordering races only ever skew this by one packet) */
  __u64 rule_id;      /* Rule that produced this verdict (0 = none / default /
                         SNI / IPS).  The dataplane does NOT touch
                         rule_stats[rule_id] on cache hits; userspace
                         periodically harvests packets/bytes/last_seen_ns
                         deltas from this entry into rule_stats (see
                         verdict_harvest.rs) so the per-packet fast path
                         avoids a HASH lookup and two shared atomic adds. */
}; /* 56 bytes */
_Static_assert(sizeof(struct flow_verdict) == 56, "flow_verdict layout");

/* flow_verdict.flags.  Keep in sync with FV_FLAG_SNI in src/types.rs. */
#define FV_FLAG_SNI (1 << 0) /* Decided by a connection's SNI (TLS or QUIC) */

/*
 * Does this packet start a new connection on a 5-tuple whose cached verdict was
 * decided by the SNI of an earlier one (FV_FLAG_SNI)?  If so that verdict must
 * not be used: the new connection may name another site.
 *
 * TCP: a SYN.  It comes before the ClientHello, so the caller also expires the
 * verdict; the segments in between are then handled as on a fresh flow.  A
 * stray SYN on a live connection makes it lose its verdict, and its later
 * segments get the no-match one.
 *
 * QUIC: an Initial whose Destination Connection ID isn't the one the verdict was
 * decided for (conn_tag: the DCID's first 8 bytes).  Clients pick a random DCID
 * of at least 8 bytes per connection and retransmit with the same one.  Once the
 * server has answered, the client's Initials carry the server's ID and also end
 * up here; userspace can't decrypt those, so the verdict must stay in place for
 * the rest of that connection, and is only replaced once the SNI of a new one is
 * known.  A shorter DCID is never compared, and one of length 0 can't be
 * inspected at all, so it keeps the verdict.
 */
static __always_inline int fv_new_connection(const void *data,
                                             const void *data_end,
                                             __u32 l4_off, __u32 protocol,
                                             __u64 conn_tag) {
  /* The barrier makes the check below and the pointer use the same register;
   * otherwise clang compares a copy and the verifier loses the bound. */
  __u64 off = l4_off;
  __asm__ volatile("" : "+r"(off));
  if (off == 0 || off > MAX_L4_OFF) /* 0: non-first fragment */
    return 0;
  const __u8 *h = (const __u8 *)data + off;
  if (protocol == PROTO_TCP) {
    if ((const void *)(h + 14) > data_end)
      return 0;
    return (h[13] & 0x12) == 0x02; /* SYN without ACK */
  }
  if (protocol != PROTO_UDP)
    return 0;

  h += 8; /* UDP header */
  if ((const void *)(h + 14) > data_end)
    return 0;
  if ((h[0] & 0xC0) != 0xC0) /* long header, fixed bit */
    return 0;
  __u32 version = ((__u32)h[1] << 24) | ((__u32)h[2] << 16) |
                  ((__u32)h[3] << 8) | h[4];
  __u8 long_type = (h[0] >> 4) & 0x03;
  if (!(version == QUIC_VERSION_V1 && long_type == 0) &&
      !(version == QUIC_VERSION_V2 && long_type == 1))
    return 0; /* not an Initial */
  if (h[5] < 8)
    return h[5] != 0;
  __u64 tag;
  __builtin_memcpy(&tag, h + 6, sizeof(tag));
  return tag != conn_tag;
}

/*
 * MAC binding for SNI / QUIC verdicts.
 *
 * Plain policy verdicts that depend on a MAC rule are never cached
 * (rule_per_packet), but an SNI verdict has to be: only the ClientHello
 * carries the SNI, so later packets of the flow can get its verdict nowhere
 * else.  If a MAC rule took part in deciding it (as a candidate, or in the
 * no-match fallback walk), the verdict holds only for the L2 addresses it was
 * decided for, so it records a tag of them in mac_tag.  A cache hit from other
 * MACs is a miss (FV_MAC_MISMATCH): the packet is re-walked for its own MACs
 * without touching the entry, and if SNI rules apply to it, it is dropped,
 * since its SNI cannot be known without the ClientHello.
 *
 * The tag is a 32-bit keyed hash, not the addresses: the value has 4 spare
 * bytes, and growing it past 56 B breaks the 128-byte element stride above for
 * every entry.  The key is a random per-host secret (lazily drawn by the
 * datapath, in a pinned map so tags survive daemon restarts along with the
 * cache), so a spoofer cannot pick a colliding MAC; a blind guess matches with
 * probability 2^-32 per frame.  0 means "not MAC-bound".
 */
#define FV_MAC_MISMATCH (-2)

/* The tag key: the map's only element (a __u64, for the 64-bit cmpxchg the
 * BPF target supports), drawn on first use; never 0 once drawn. */
static __always_inline __u32 mac_tag_secret_get(void *secret_map) {
  __u32 zero = 0;
  __u64 *s = bpf_map_lookup_elem(secret_map, &zero);
  if (!s)
    return 0;
  if (*s == 0)
    __sync_val_compare_and_swap(s, 0, (__u64)bpf_get_prandom_u32() | 1);
  return (__u32)*s;
}

#define MAC_TAG_ROL32(x, k) (((x) << (k)) | ((x) >> (32 - (k))))

/* Keyed tag of a frame's src+dst MAC, never 0 (jhash_3words mixing). */
static __always_inline __u32 flow_mac_tag(void *secret_map, const __u8 *src,
                                          const __u8 *dst) {
  __u32 a, b, c;
  __builtin_memcpy(&a, src, 4);
  __builtin_memcpy(&b, src + 4, 2);
  __builtin_memcpy((__u8 *)&b + 2, dst, 2);
  __builtin_memcpy(&c, dst + 2, 4);
  __u32 iv = 0xdeadbeef + 12 + mac_tag_secret_get(secret_map);
  a += iv;
  b += iv;
  c += iv;
  /* __jhash_final */
  c ^= b;
  c -= MAC_TAG_ROL32(b, 14);
  a ^= c;
  a -= MAC_TAG_ROL32(c, 11);
  b ^= a;
  b -= MAC_TAG_ROL32(a, 25);
  c ^= b;
  c -= MAC_TAG_ROL32(b, 16);
  a ^= c;
  a -= MAC_TAG_ROL32(c, 4);
  b ^= a;
  b -= MAC_TAG_ROL32(a, 14);
  c ^= b;
  c -= MAC_TAG_ROL32(b, 24);
  return c ? c : 1;
}

#ifdef SURICATA_IPS
/*
 * Inspect configuration (written by userspace, read by BPF)
 */
struct inspect_config {
  __u32 mode;           /* INSPECT_MODE_* */
  __u32 mirror_ifindex; /* ifindex of pe-inspect0 veth */
  __u32 _pad[2];
} __attribute__((packed));
#endif /* SURICATA_IPS */

/*
 * FIB forwarding configuration (written by userspace, read by XDP BPF).
 * Stored in a BPF_MAP_TYPE_ARRAY (key=0, max_entries=1).
 * When enabled, the XDP program attempts bpf_fib_lookup() for non-dropped
 * IP packets and redirects them directly to the next-hop interface, bypassing
 * the kernel routing stack.
 */
#define FIB_FORWARD_DISABLED 0
#define FIB_FORWARD_ENABLED 1

/*
 * Unicast Reverse Path Forwarding (uRPF) mode.  Stored alongside the FIB
 * forwarding mode in the same per-interface config entry (keyed by ingress
 * ifindex) so a single map lookup covers both XDP ingress features.  uRPF is
 * ingress-only (XDP); it is never applied on the TC egress path.
 *
 *   URPF_DISABLED — no reverse-path check.
 *   URPF_LOOSE    — drop only if NO route to the source exists via any
 *                   interface (blocks fully unroutable / bogon sources).
 *   URPF_STRICT   — drop unless the best route back to the source exits via
 *                   the interface the packet arrived on (blocks asymmetric
 *                   spoofing; may drop legitimate asymmetrically-routed flows).
 */
#define URPF_DISABLED 0
#define URPF_LOOSE 1
#define URPF_STRICT 2

/*
 * Per-interface Suricata inspection enable (SURICATA_IPS builds).  Stored in
 * the same per-interface config entry as FIB forwarding and uRPF.  Inspection
 * requires BOTH the node-global inspect_config mode (IPS/IDS) and this
 * per-interface flag: the flag gates *flow marking* (XDP ACTION_INSPECT and
 * the TC egress ACTION_INSPECT arms).  Mirroring of already-marked flows
 * (tc_policy_ingress / tc_clone_inspected_flow) deliberately follows the
 * flow, not the interface, so a flow marked on an enabled interface is
 * captured bidirectionally even when its reverse path uses another interface.
 */
#define INSPECT_IF_DISABLED 0
#define INSPECT_IF_ENABLED 1

struct fib_config {
  __u32 mode;            /* FIB_FORWARD_DISABLED or FIB_FORWARD_ENABLED */
  __u32 urpf_mode;       /* URPF_DISABLED / URPF_LOOSE / URPF_STRICT */
  __u32 inspect_enabled; /* INSPECT_IF_DISABLED / INSPECT_IF_ENABLED */
  __u32 ifindex;         /* raw ifindex that owns this ARRAY slot; see
                            fib_config_lookup */
} __attribute__((packed));

/*
 * Per-interface config lookup for the ARRAY-based fib_config_map.
 *
 * fib_config_map is an ARRAY (JIT-inlined lookup, no jhash + bucket walk on
 * the per-packet FIB path) indexed by `ifindex % MAX_INTERFACES`.  The
 * entry's ifindex field records the raw interface index that last wrote the
 * slot: if two live ifindexes alias the same slot, the loser reads a
 * mismatched ifindex and gets NULL, so the config fails safe (treated as
 * absent / feature disabled) instead of applying another interface's
 * settings.  Zero-initialised slots (ifindex 0 is never a real interface)
 * also return NULL, preserving the old absent-HASH-entry semantics.
 *
 * map is the caller's fib_config_map handle (XDP-owned; the TC skeleton
 * shares it via pin reuse).
 */
static __always_inline const struct fib_config *
fib_config_lookup(void *map, __u32 ifindex) {
  __u32 slot = ifindex % MAX_INTERFACES;
  const struct fib_config *cfg = bpf_map_lookup_elem(map, &slot);
  if (!cfg || cfg->ifindex != ifindex)
    return NULL;
  return cfg;
}

/*
 * Per-interface default action (default_action / tc_default_action HASH
 * maps), keyed by the raw ifindex.  Deliberately not the fib_config
 * `ifindex % MAX_INTERFACES` ARRAY scheme: there two interfaces sharing a
 * slot overwrite each other, which for a security default silently turns
 * the loser's DROP into PASS.  A hash costs one non-inlined lookup, paid only
 * on the no-rule-match path (whose verdict is then cached per flow).  A full
 * map fails the userspace update instead of evicting a sibling.  Keep in
 * sync with MAX_DEFAULT_ACTION_IFACES in src/types.rs.
 */
#define MAX_DEFAULT_ACTION_IFACES 256

struct default_action_entry {
  __u32 action;  /* ACTION_PASS / ACTION_DROP */
  __u32 ifindex; /* the key, repeated; checked as a cheap sanity guard */
} __attribute__((packed));

static __always_inline __u32 default_action_lookup(void *map, __u32 ifindex) {
  const struct default_action_entry *da = bpf_map_lookup_elem(map, &ifindex);
  if (!da || da->ifindex != ifindex)
    return ACTION_PASS;
  return da->action;
}

/*
 * Flow cache for IPFIX export (independent of Suricata IPS).
 * flow_cache_config is written by userspace to enable/disable per-flow
 * accounting. flow_cache_entry accumulates per-flow stats updated on
 * every packet processed by the XDP/TC programs.
 */
#define FLOW_CACHE_DISABLED 0
#define FLOW_CACHE_ENABLED 1

struct flow_cache_config {
  __u32 enabled; /* FLOW_CACHE_DISABLED or FLOW_CACHE_ENABLED */
  __u32 _pad[3];
} __attribute__((packed));

struct flow_cache_entry {
  __u64 first_seen_ns; /* bpf_ktime_get_ns() at first packet (CLOCK_MONOTONIC) */
  __u64 last_seen_ns;  /* bpf_ktime_get_ns() at most recent packet */
  __u64 packets;
  __u64 bytes;
  __u64 rule_id; /* matched rule id; 0 if no rule matched */
  __u32 action;  /* ACTION_PASS / ACTION_DROP / ACTION_INSPECT */
  __u32 _pad;
}; /* naturally aligned — no packing needed; 48 bytes */

/*
 * Per-rule statistics
 */
struct rule_stats {
  __u64 packets;
  __u64 bytes;
  __u64 last_seen_ns; /* Timestamp of last matching packet */
  __u64 last_log_ns;  /* Timestamp of last LOG event (for rate limiting) */
};

/* Maximum number of ethertype counters to track */
#define MAX_ETHERTYPE_COUNTERS 16

/* Well-known ethertypes (in host byte order for comparison after ntohs) */
#define ETHERTYPE_IPV4 0x0800
#define ETHERTYPE_ARP 0x0806
#define ETHERTYPE_8021Q 0x8100
#define ETHERTYPE_IPV6 0x86DD
#define ETHERTYPE_LLDP 0x88CC
#define ETHERTYPE_MPLS 0x8847
#define ETHERTYPE_MPLS_MC 0x8848
#define ETHERTYPE_8021AD 0x88A8
#define ETHERTYPE_SLOW 0x8809 /* LACP, etc */

/*
 * Ethertype statistics entry
 */
struct ethertype_stats {
  __u16 ethertype; /* Ethertype value */
  __u16 _pad;
  __u64 packets; /* Packet count */
} __attribute__((packed));

/*
 * Non-IP sender statistics — tracks per-source-MAC packet counts for every
 * non-IP ethertype (ARP, LLDP, unknown L2 protos, etc.).
 * Key: (ifindex, src_mac, ethertype) — one bucket per sender/ethertype pair.
 * Value: packet count.
 *
 * Map type is LRU_HASH so oldest entries are evicted automatically.
 * Max entries: 1024 (covers ~64 unique MACs × 16 ethertypes).
 */
struct nonip_sender_key {
  __u32 ifindex;
  __u8 mac[6];     /* Source MAC address */
  __u16 ethertype; /* Ethertype (host byte order, already converted by get_ethertype) */
};

struct nonip_sender_stats {
  __u64 packets;
};

/*
 * Per-protocol packet/byte counters (used standalone for the per-IP-protocol
 * maps and embedded as the l3[]/quic[] arrays in struct global_stats)
 */
struct proto_stats {
  __u64 packets;
  __u64 bytes;
} __attribute__((packed));

/*
 * Bucket counts for the stats arrays embedded in struct global_stats.
 * Keep in sync with L3_BUCKETS / QUIC_SLOTS in src/types.rs.
 */
#define L3_PROTO_BUCKETS 5 /* 0=IPv4, 1=IPv6, 2=ARP, 3=MPLS, 4=Other */
#define QUIC_STATS_SLOTS 4 /* 0=unused, 1=v1, 2=v2, 3=other QUIC */

/* Per-IP-protocol counter slots.  A dedicated slot per tracked protocol plus
 * a catch-all; ip_proto_to_slot() maps the packet's protocol number to a
 * slot.  Was one slot per protocol number (256 × 16 B = 4 KB of the 4.9 KB
 * global_stats value, ~83% of the per-interface-per-CPU stats memory, almost
 * all of it forever zero).  Keep the slot→protocol mapping in sync with
 * IP_PROTO_SLOT_PROTOS in src/types.rs. */
#define IP_PROTO_SLOTS 8
#define IP_PROTO_SLOT_OTHER 0
#define IP_PROTO_SLOT_ICMP 1
#define IP_PROTO_SLOT_TCP 2
#define IP_PROTO_SLOT_UDP 3
#define IP_PROTO_SLOT_GRE 4
#define IP_PROTO_SLOT_ESP 5
#define IP_PROTO_SLOT_ICMPV6 6
#define IP_PROTO_SLOT_SCTP 7

/*
 * Global statistics per interface.
 *
 * The l3[]/quic[] arrays used to live in standalone PERCPU_ARRAY maps
 * (per_l3_stats, quic_stats and their tc_ mirrors).  They are embedded here so
 * the datapath updates them through the global_stats pointer it already holds
 * instead of paying one map lookup each per packet.  This also scopes them
 * per-interface; userspace sums across interfaces to reproduce the old global
 * view.
 */
struct global_stats {
  __u64 rx_packets;
  __u64 rx_bytes;
  __u64 tx_packets;
  __u64 tx_bytes;
  __u64 policy_matches;
  __u64 policy_drops;
  __u64 policy_pass;
  __u64 policy_redirects;
  __u64 parse_errors;
  __u64 tail_calls;
  __u64 bum_packets;                         /* Broadcast/Unknown-unicast/Multicast (non-IP) */
  __u64 non_ip_unicast;                      /* Non-IP unicast (e.g., ARP replies) */
  __u64 inspect_redirects;                   /* Packets mirrored to Suricata via INSPECT action */
  __u64 fragments;                           /* Non-first IP fragments (no L4 header available) */
  __u64 verdict_pass_packets;                /* Flow verdict cache: packets that hit a PASS
                                                verdict */
  __u64 verdict_pass_bytes;                  /* Flow verdict cache: bytes that hit a PASS verdict
                                              */
  __u64 verdict_drop_packets;                /* Flow verdict cache: packets that hit a DROP
                                                verdict */
  __u64 verdict_drop_bytes;                  /* Flow verdict cache: bytes that hit a DROP verdict
                                              */
  __u64 fib_forwarded_packets;               /* Packets forwarded via XDP FIB redirect */
  __u64 fib_forwarded_bytes;                 /* Bytes forwarded via XDP FIB redirect */
  __u64 fib_fallback_packets;                /* FIB lookup attempted but fell back to XDP_PASS */
  __u64 urpf_drop_packets;                   /* Packets dropped by the uRPF reverse-path check */
  __u64 urpf_drop_bytes;                     /* Bytes dropped by the uRPF reverse-path check */
  struct proto_stats l3[L3_PROTO_BUCKETS];   /* per-L3-protocol counters */
  struct proto_stats quic[QUIC_STATS_SLOTS]; /* per-QUIC-version (XDP only) */
  struct proto_stats proto[IP_PROTO_SLOTS];  /* per-IP-protocol counters,
                                                indexed by IP_PROTO_SLOT_* */
} __attribute__((packed));

/*
 * Update the per-L3-protocol counters embedded in global_stats, bucketed by
 * ethertype (0=IPv4, 1=IPv6, 2=ARP, 3=MPLS, 4=Other).  Shared by the XDP
 * ingress and TC egress programs; stats is the pre-looked-up per-CPU
 * global_stats slot for the packet's interface.
 */
static __always_inline void update_l3_proto_stats(struct global_stats *stats,
                                                  __u16 eth_proto,
                                                  __u32 pkt_len) {
  if (!stats)
    return;
  __u32 bucket = 4;
  if (eth_proto == ETHERTYPE_IPV4)
    bucket = 0;
  else if (eth_proto == ETHERTYPE_IPV6)
    bucket = 1;
  else if (eth_proto == ETHERTYPE_ARP)
    bucket = 2;
  else if (eth_proto == ETHERTYPE_MPLS || eth_proto == ETHERTYPE_MPLS_MC)
    bucket = 3;
  stats->l3[bucket].packets++;
  stats->l3[bucket].bytes += pkt_len;
}

/*
 * Update the per-QUIC-version counters embedded in global_stats
 * (slots: 1=v1 RFC 9000, 2=v2 RFC 9369, 3=other QUIC; slot 0 unused).
 * XDP ingress only; the TC egress program does not classify QUIC.
 */
static __always_inline void update_quic_stats(struct global_stats *stats,
                                              __u16 flags, __u32 pkt_len) {
  if (!stats)
    return;
  __u32 slot;
  if (flags & FLOW_FLAG_QUIC_V1)
    slot = 1;
  else if (flags & FLOW_FLAG_QUIC_V2)
    slot = 2;
  else
    slot = 3;
  stats->quic[slot].packets++;
  stats->quic[slot].bytes += pkt_len;
}

/*
 * Map an IP protocol number to its IP_PROTO_SLOT_* counter slot.
 * TCP/UDP first — they dominate real traffic, so the common case is one or
 * two well-predicted compares.  Every arm returns a constant, so the verifier
 * sees the proto[] index bounded by IP_PROTO_SLOTS.
 */
static __always_inline __u32 ip_proto_to_slot(__u8 protocol) {
  switch (protocol) {
  case PROTO_TCP:
    return IP_PROTO_SLOT_TCP;
  case PROTO_UDP:
    return IP_PROTO_SLOT_UDP;
  case PROTO_ICMP:
    return IP_PROTO_SLOT_ICMP;
  case PROTO_ICMPV6:
    return IP_PROTO_SLOT_ICMPV6;
  case PROTO_GRE:
    return IP_PROTO_SLOT_GRE;
  case PROTO_ESP:
    return IP_PROTO_SLOT_ESP;
  case PROTO_SCTP:
    return IP_PROTO_SLOT_SCTP;
  default:
    return IP_PROTO_SLOT_OTHER;
  }
}

/*
 * Update the per-IP-protocol counters embedded in global_stats, bucketed by
 * ip_proto_to_slot().  Shared by the XDP ingress and TC egress programs.
 */
static __always_inline void update_l4_proto_stats(struct global_stats *stats,
                                                  __u8 protocol,
                                                  __u32 pkt_len) {
  if (!stats)
    return;
  __u32 slot = ip_proto_to_slot(protocol);
  stats->proto[slot].packets++;
  stats->proto[slot].bytes += pkt_len;
}

/*
 * Interface state tracking
 */
struct iface_state {
  __u32 ifindex;
  __u32 xdp_attached; /* 1 if XDP program attached */
  __u32 tc_attached;  /* 1 if TC program attached */
  __u32 xdp_mode;     /* XDP attach mode: native, generic, offload */
  char ifname[16];    /* Interface name */
} __attribute__((packed));

/*
 * Event structure for ringbuf notifications
 */
struct policy_event {
  __u64 timestamp_ns;
  __u64 rule_id;
  __u32 action;
  __u32 ifindex;
  struct flow_key flow;
  __u32 pkt_len;
  __u32 verdict;
  __u8 sni[MAX_SNI_LEN]; /* SNI value if rule matched with SNI inspection */
  __u8 sni_len;          /* Length of SNI string (0 if no SNI) */
  __u8 _sni_pad[7];      /* Alignment padding */
} __attribute__((packed));

/*
 * QUIC Initial inspector output.
 *
 * Emitted by xdp_quic_initial_inspect / tc_quic_initial_inspect when a packet
 * passes the cheap long-header / version / Initial-type pre-checks.  The BPF
 * side does NOT decrypt — it forwards the 5-tuple, version, DCID, and a
 * bounded copy of the raw UDP payload to userspace, which performs the
 * Initial-key derivation and ClientHello SNI extraction off the fast path.
 *
 * QUIC_INSPECT_PAYLOAD_MAX is sized to the minimum RFC 9000 Initial datagram
 * (1200 bytes plus headroom for QUIC header) — sufficient for any ClientHello
 * that fits in a single Initial, and keeps ringbuf / per-CPU memory bounded.
 *
 * The event also carries the policy decision inputs, so userspace decides the
 * flow exactly as the in-kernel TCP SNI path would:
 *   - cands[0..cand_count): the SNI rules that apply to this flow (interface,
 *     prefixes, ports, QUIC version and MAC already checked), in the dst
 *     entry's priority order — the flow's sni_pending[] queue.  The first
 *     whose pattern matches the SNI decides; its actions are copied here so
 *     userspace needs no rule-table scan.
 *   - fallback_action / fallback_rule_id: PASS or DROP for when none of them
 *     matches (or the ClientHello has no SNI) — see *_sni_no_match_action.
 *   - mac_tag: non-zero when a MAC rule took part in either, so the verdict
 *     must be bound to this frame's MACs (see flow_mac_tag).
 */
#define QUIC_INSPECT_PAYLOAD_MAX 1280
#define QUIC_INSPECT_MAX_DCID_LEN 20 /* RFC 9000: max DCID length */

struct quic_inspect_event {
  __u64 timestamp_ns;
  __u32 ifindex;
  __u32 version;        /* QUIC version */
  struct flow_key flow; /* 5-tuple (UDP) */
  __u32 pkt_len;        /* Full packet length on wire */
  __u16 payload_off;    /* Offset of UDP payload (QUIC header start) */
  __u16 payload_len;    /* Bytes captured in payload[] */
  __u8 dcid_len;        /* 1..QUIC_INSPECT_MAX_DCID_LEN */
  __u8 cand_count;      /* Valid entries in cands[] (1..MAX_L4_RULES) */
  __u8 _pad[2];
  __u32 fallback_action; /* ACTION_PASS / ACTION_DROP on no SNI match */
  __u8 dcid[QUIC_INSPECT_MAX_DCID_LEN];
  __u8 payload[QUIC_INSPECT_PAYLOAD_MAX];
  __u64 fallback_rule_id; /* Rule deciding fallback_action (0 = default) */
  struct sni_pending_entry cands[MAX_L4_RULES];
  __u32 mac_tag; /* flow_verdict.mac_tag for the verdict userspace writes */
} __attribute__((packed));

/* XDP attach modes */
#define XDP_MODE_UNSPEC 0
#define XDP_MODE_NATIVE 1
#define XDP_MODE_GENERIC 2
#define XDP_MODE_OFFLOAD 3

/*
 * Helper macros for flow key manipulation
 */
#define FLOW_KEY_INIT_V4(key, sip, dip, sp, dp, proto) \
  do {                                                 \
    __builtin_memset(&(key), 0, sizeof(key));          \
    (key).saddr4 = (sip);                              \
    (key).daddr4 = (dip);                              \
    (key).sport = (sp);                                \
    (key).dport = (dp);                                \
    (key).protocol = (proto);                          \
    (key).af = AF_INET;                                \
  } while (0)

#define FLOW_KEY_INIT_V6(key, sip, dip, sp, dp, proto) \
  do {                                                 \
    __builtin_memset(&(key), 0, sizeof(key));          \
    __builtin_memcpy((key).saddr6, (sip), 16);         \
    __builtin_memcpy((key).daddr6, (dip), 16);         \
    (key).sport = (sp);                                \
    (key).dport = (dp);                                \
    (key).protocol = (proto);                          \
    (key).af = AF_INET6;                               \
  } while (0)

/*
 * Non-zero if the TCP segment at l4_off carries payload.  l3_end is the
 * offset from data at which the L3 datagram ends; 0 means unknown (BIG TCP /
 * jumbogram length 0), counted as payload.  An unreadable TCP header also
 * counts as payload: the answer settles a flow's SNI verdict, so doubt must
 * not leave the flow undecided (see *_sni_exhausted_action).
 */
static __always_inline int tcp_has_payload(const void *data,
                                           const void *data_end, __u32 l4_off,
                                           __u32 l3_end) {
  if (l3_end == 0 || l4_off > MAX_L4_OFF)
    return 1;
  const __u8 *tcp = (const __u8 *)data + l4_off;
  if ((const void *)(tcp + 13) > data_end)
    return 1;
  __u32 tcp_end = l4_off + ((tcp[12] >> 4) & 0xf) * 4;
  return l3_end > tcp_end;
}

/*
 * Parse the TLS ClientHello in the TCP payload and match its SNI extension
 * against the given rule.
 *
 * Return values:
 *   1  — SNI found and matches the rule pattern (apply rule action)
 *   0  — packet is not a TLS ClientHello, has no SNI extension, or the packet
 *         is truncated before the SNI can be read: the SNI is not proven, so
 *         the rule does not match.  If the segment carries payload, the
 *         flow's SNI is settled as "no match" (a ClientHello split across
 *         segments included) — see *_sni_exhausted_action
 *  -1  — SNI extension found but the hostname does not match the rule pattern
 *         (a different site, callers should skip this rule)
 *
 * Uses a forward packet-pointer walk with an asm barrier (cur4 approach) for
 * the extension scan so the BPF verifier can track the readable-range (r)
 * field through all MAX_TLS_EXTENSIONS iterations without var_off growing too
 * wide.  The SNI match is performed in-place while sni_hdr is still a clean,
 * id-tracked packet pointer—avoiding the pointer-subtraction path that would
 * produce an unconstrained scalar offset and cause the verifier to reject
 * subsequent packet accesses.
 */
static __always_inline int
match_sni_in_packet(void *data, const void *data_end, __u16 l4_off,
                    const struct sni_rule_entry *rule) {
  /* Bound l4_off before using it as a variable packet offset.  Without this
   * the BPF verifier tracks var_off as the full __u16 range [0, 65535] and
   * fails to propagate packet-pointer range updates across sibling registers
   * after bounds checks.  The parser never produces more than MAX_L4_OFF, so
   * this never rejects a parsed packet. */
  if (l4_off > MAX_L4_OFF)
    return 0;
  __u32 off = l4_off;

  /* TCP header: read the doff bitfield via direct byte access to avoid the
   * struct tcphdr * pointer arithmetic that confuses the BPF verifier. */
  __u8 *tcp_start = (__u8 *)data + off;
  if ((void *)(tcp_start + 20) > data_end)
    return 0;
  __u8 doff_byte = tcp_start[12];
  __u32 tcp_hdr_len = ((doff_byte >> 4) & 0xf) * 4;
  if (tcp_hdr_len < 20 || tcp_hdr_len > 60)
    return 0;
  off += tcp_hdr_len;

  /* TLS Record header (5 bytes): content_type | version[2] | length[2] */
  if ((void *)((__u8 *)data + off + 5) > data_end)
    return 0;
  if (*((__u8 *)data + off) != 0x16) /* not a TLS Handshake record */
    return 0;
  off += 5;

  /* TLS Handshake header (4 bytes): type | length[3] */
  if ((void *)((__u8 *)data + off + 4) > data_end)
    return 0;
  if (*((__u8 *)data + off) != 0x01) /* not ClientHello */
    return 0;
  off += 4;

  /* ClientHello fixed prefix: legacy_version[2] + random[32] = 34 bytes */
  off += 34;

  /* session_id_length[1] + session_id[0..32] */
  if (off > 0x3000)
    return 0;
  if ((void *)((__u8 *)data + off + 1) > data_end)
    return 0;
  __u8 sil = *((__u8 *)data + off);
  if (sil > 32)
    return 0;
  off += 1 + sil;
  if (off > 0x3000)
    return 0;

  /* cipher_suites_length[2] + cipher_suites */
  if ((void *)((__u8 *)data + off + 2) > data_end)
    return 0;
  __u16 csl = ((__u16)(*((__u8 *)data + off)) << 8) | *((__u8 *)data + off + 1);
  if (csl < 2 || csl > 512)
    return 0;
  off += 2 + csl;
  if (off > 0x3000)
    return 0;

  /* compression_methods_length[1] + compression_methods */
  if ((void *)((__u8 *)data + off + 1) > data_end)
    return 0;
  __u8 cml = *((__u8 *)data + off);
  off += 1 + cml;
  if (off > 0x3000)
    return 0;

  /* extensions_length[2] */
  if ((void *)((__u8 *)data + off + 2) > data_end)
    return 0;
  __u16 ext_total =
      ((__u16)(*((__u8 *)data + off)) << 8) | *((__u8 *)data + off + 1);
  if (ext_total == 0)
    return 0;
  off += 2;

  __u32 ext_end = off + ext_total;
  if (ext_end > 0x4000)
    ext_end = 0x4000;

  /* Extension scan: integer accumulator + per-iteration packet pointer rebuild.
   *
   * Maintaining cur as a packet pointer accumulator (cur = cur4 + ext_len)
   * fails because:
   *   (a) adding a runtime variable to a pkt_ptr always resets r to 0, and
   *   (b) pkt_ptr vs pkt_ptr comparisons do not narrow the tnum (var_off),
   *       so var_off grows unboundedly across iterations.
   *
   * Instead, cur_off is kept as a scalar integer.  Scalar comparisons against
   * the constant 0x3000 DO narrow the tnum to (0x0;0x3fff) in the fall-through
   * path.  At each iteration we rebuild cur4 = data + cur_off + 4 from the
   * freshly-narrowed integer; this gives cur4 a bounded var_off so that the
   * verifier can propagate r after the bounds check.
   *
   * The asm barrier on cur4 forces the compiler to use the post-bounds-check
   * cur4 register for cur4[-N] accesses, not a pre-check alias.  After
   * cur4 <= data_end the shared id between cur4 and (cur4-4) gives r(cur4-4)=4,
   * making cur4[-4...-1] readable.  cur4[2..4] become readable after the
   * sni_hdr check (cur4+5 <= data_end => r(cur4) >= 5).
   */
  __u32 cur_off = off; /* scalar; var_off already narrowed by prior guards */
  const __u8 *elim = (__u8 *)data + ext_end;

#pragma clang loop unroll(full)
  for (int i = 0; i < MAX_TLS_EXTENSIONS; i++) {
    /* Scalar comparisons narrow cur_off tnum to (0x0;0x3fff) in fall-through */
    if (cur_off + 4 > ext_end || cur_off > 0x3000)
      break;

    /* Rebuild packet pointer fresh from the tnum-narrowed integer.
     *
     * The compiler proves cur_off <= 0x3000 from the guard above and
     * eliminates any direct "& 0x3fff" as a no-op.  We must defeat that
     * optimisation so that a real AND instruction is emitted: the BPF
     * verifier narrows tnum only when it sees the AND opcode, not from
     * C-level range analysis.  The asm barrier makes the compiler treat
     * safe_off as having an unknown value, after which "&= 0x3fff" is
     * kept and the verifier sees tnum=(0x0;0x3fff). */
    __u32 safe_off = cur_off;
    __asm__ volatile("" : "+r"(safe_off));
    safe_off &= 0x3fff;
    __u8 *cur4 = (__u8 *)data + safe_off + 4;
    if ((void *)cur4 > data_end || cur4 > elim)
      break;
    __asm__("" : "+r"(cur4));

    __u16 ext_type = ((__u16)cur4[-4] << 8) | cur4[-3];
    __u16 ext_len = ((__u16)cur4[-2] << 8) | cur4[-1];

    if (ext_type == 0x0000) {
      /* SNI extension layout:
       *   list_len[2] | name_type[1] | name_len[2] | hostname[name_len]
       * cur4 points 4 bytes past the extension header start, so:
       *   cur4[2] = name_type, cur4[3..4] = name_len
       *   sni_hdr = cur4 + 5 = start of hostname bytes */
      __u8 *sni_hdr = cur4 + 5;
      /* sni_hdr bounds check also proves cur4[2..4] are readable (r(cur4)=5) */
      if ((void *)sni_hdr > data_end || sni_hdr > elim)
        break;
      if (cur4[2] != 0x00) /* name_type must be host_name (0) */
        break;
      __u16 hn_len = ((__u16)cur4[3] << 8) | cur4[4];
      if (hn_len == 0 || hn_len >= MAX_SNI_LEN)
        break;

      if (rule->sni_match_type == SNI_MATCH_EXACT) {
        /* Length mismatch → definitively a different hostname → -1 */
        if (hn_len != (__u32)rule->sni_len)
          return -1;
        /* Per-byte bounds check, mirroring the SUFFIX branch.  An earlier
         * version hoisted one bulk `sni_hdr + MAX_SNI_LEN <= data_end` check
         * here for verifier efficiency, but that required 128 bytes of
         * accessible data past the hostname even when hn_len was much
         * smaller — making short synthetic ClientHellos (and any real CH
         * whose payload ends shortly after the SNI extension) fail to
         * match.  Each iteration's bounds check (b+1 <= data_end) extends
         * r(sni_hdr) by 1, so subsequent iterations stay safe. */
#pragma unroll
        for (int j = 0; j < MAX_SNI_LEN; j++) {
          if ((__u32)j < hn_len) {
            __u8 *b = sni_hdr + j;
            if ((void *)(b + 1) > data_end)
              return 0;
            if ((char)(*b) != rule->sni_pattern[j])
              return -1;
          }
        }
        return 1;

      } else if (rule->sni_match_type == SNI_MATCH_SUFFIX) {
        /* hn must end with ".<pattern>": dot at position dot_pos = hn_len -
         * sni_len - 1, followed by sni_len bytes matching rule->sni_pattern. */
        __u32 sni_len = (__u32)rule->sni_len;
        /* Invalid rule config or hostname too short → no match → -1 */
        if (sni_len == 0 || sni_len >= MAX_SNI_LEN)
          return -1;
        if (hn_len <= sni_len + 1)
          return -1;
        __u32 dot_pos = hn_len - sni_len - 1;
        /* Explicit bound so the verifier sees umax(dot_pos) = MAX_SNI_LEN-1,
         * giving r(sni_hdr + dot_pos) = MAX_SNI_LEN - (MAX_SNI_LEN-1) = 1. */
        if (dot_pos >= MAX_SNI_LEN)
          return -1;
        /* Adding a runtime variable to a packet pointer always resets r to 0
         * in the BPF verifier, regardless of bounds.  Establish r >= 1 for
         * dot_ptr with an explicit bounds check before the first access. */
        __u8 *dot_ptr = sni_hdr + dot_pos;
        /* Packet truncated before we can read the dot → treat as parse error */
        if ((void *)(dot_ptr + 1) > data_end)
          return 0;
        /* No dot at expected position → different hostname structure → -1 */
        if ((char)dot_ptr[0] != '.')
          return -1;
        /* Suffix comparison loop.  dot_ptr starts with r=1.  Each iteration's
         * bounds check (b+1 <= data_end) extends r(dot_ptr) by 1, so the next
         * iteration's b = dot_ptr + 1 + j also passes its bounds check. */
#pragma unroll
        for (int j = 0; j < MAX_SNI_LEN; j++) {
          if ((__u32)j < sni_len) {
            __u8 *b = dot_ptr + 1 + j;
            /* Packet truncated during suffix read → parse error */
            if ((void *)(b + 1) > data_end)
              return 0;
            /* Byte mismatch → different suffix → -1 */
            if ((char)(*b) != rule->sni_pattern[j])
              return -1;
          }
        }
        return 1;
      }
      break;
    }

    if (ext_len > 0x3000)
      break;
    cur_off += 4 + ext_len;
    if (cur_off > ext_end || cur_off > 0x3000)
      break;
  }
  return 0;
}

/*
 * Source LPM trie key (two-level LPM), scoped per-interface.
 *
 * The LPM trie descends bit-by-bit from the MSB of the bytes following
 * `prefixlen`. Because `ifindex` sits before `addr` in memory, the trie first
 * exact-matches the 32-bit ifindex, then longest-prefix-matches on the address.
 *
 * `prefixlen` encoding: 32 (exact ifindex) + address prefix bits. So for v4
 * the valid range is 32..64; for v6 it is 32..160. Ancestor walks decrement
 * by 1 bit as today, but MUST NOT go below 32 — ifindex must always be exact.
 */
struct src_lpm_key_v4 {
  __u32 prefixlen; /* 32..64: 32 ifindex bits + 0..32 addr bits */
  __u32 ifindex;   /* host-order interface index (exact match) */
  __u32 addr;      /* IPv4 address in network byte order */
} __attribute__((packed));

struct src_lpm_key_v6 {
  __u32 prefixlen; /* 32..160: 32 ifindex bits + 0..128 addr bits */
  __u32 ifindex;   /* host-order interface index (exact match) */
  __u32 addr[4];   /* IPv6 address (128 bits) in network byte order */
} __attribute__((packed));

/*
 * Source LPM trie value (two-level LPM).
 * src_prefixlen records the stored prefix length so the BPF ancestor walk can
 * construct the next query: next_prefixlen = src_prefixlen - 1.
 *
 * src_prefixlen is stored WITHOUT the 32-bit ifindex offset — it is the
 * original address prefix length (0..32 for v4, 0..128 for v6).
 */
struct src_lpm_value {
  __u32 src_prefixlen; /* stored address prefix length (no ifindex offset) */
  __u32 src_group_id;  /* key into src_groups_v4/v6 HASH_OF_MAPS */
} __attribute__((packed));

/* MAC match flag bits for l4_rule.mac_match_flags */
#define MAC_MATCH_SRC (1 << 0) /* check source MAC against mac_rules sidecar map */
#define MAC_MATCH_DST (1 << 1) /* check dest MAC against mac_rules sidecar map */

/*
 * MAC rule entry stored in the mac_rules / tc_mac_rules map (keyed by rule_id).
 * Looked up when l4_rule.mac_match_flags != 0 to retrieve the MAC addresses
 * to match against the packet's Ethernet header.
 */
struct mac_rule_entry {
  __u8 src_mac[6]; /* Source MAC to match (all-zeros = any) */
  __u8 dst_mac[6]; /* Dest MAC to match (all-zeros = any) */
} __attribute__((packed));

/*
 * The packet's L2 addresses, copied to the stack so they can be handed to
 * the (global) per-rule lookup predicate in one pointer argument.  Stack only;
 * not a map value.
 */
struct pkt_macs {
  __u8 src[6];
  __u8 dst[6];
};

/*
 * L4 match rule — terminal entry at the bottom of the two-level LPM lookup.
 * Contains match criteria (protocol, ports) and the ordered policy actions.
 * sni_match_type != SNI_MATCH_NONE triggers the SNI tail call path.
 * mac_match_flags != 0 triggers a sidecar mac_rules map lookup for L2 matching.
 *
 * Layout (96 bytes, packed):
 *   offset  0: sport, dport, protocol, sni_match_type, num_actions,
 *              mac_match_flags
 *   offset  8: rule_id
 *   offset 16: flags, tail_call_idx, quic_version, _pad2
 *   offset 32: actions[MAX_ACTIONS_PER_RULE]
 */
struct l4_rule {
  __u16 sport;                                      /* Source port (0 = any) */
  __u16 dport;                                      /* Destination port (0 = any) */
  __u8 protocol;                                    /* IP protocol (0 = any) */
  __u8 sni_match_type;                              /* SNI_MATCH_NONE / EXACT / SUFFIX */
  __u8 num_actions;                                 /* Number of valid entries in actions[] */
  __u8 mac_match_flags;                             /* MAC_MATCH_SRC | MAC_MATCH_DST; 0 = no L2 filter */
  __u64 rule_id;                                    /* Unique rule identifier */
  __u32 flags;                                      /* Policy flags (e.g. POLICY_FLAG_INSPECT) */
  __u32 tail_call_idx;                              /* Tail call program index */
  __u32 quic_version;                               /* QUIC version filter (0=off, QUIC_VERSION_* constants) */
  __u32 _pad2;                                      /* Reserved */
  struct rule_action actions[MAX_ACTIONS_PER_RULE]; /* offset 32 */
} __attribute__((packed));

/*
 * Destination LPM trie value (two-level LPM).
 * dst_prefixlen records the stored prefix length for the ancestor walk.
 * rules[] is sorted by priority ascending (lower priority number = first
 * match).
 */
struct dst_lpm_value {
  __u32 dst_prefixlen; /* stored prefix length of this entry */
  __u8 count;          /* number of valid rules (0..MAX_L4_RULES) */
  __u8 _pad[3];
  struct l4_rule rules[MAX_L4_RULES];
} __attribute__((packed));

/*
 * L4 match helper: returns 1 if the packet's L4 fields match the rule.
 * Protocol 0 and port 0 are wildcards ("any").
 */
static __always_inline int match_l4(const struct flow_key *pkt,
                                    const struct l4_rule *rule) {
  if (rule->protocol != 0 && rule->protocol != pkt->protocol)
    return 0;
  if (rule->sport != 0 && rule->sport != pkt->sport)
    return 0;
  if (rule->dport != 0 && rule->dport != pkt->dport)
    return 0;
  return 1;
}

/*
 * MAC match helper: returns 1 if the packet's L2 addresses satisfy the MAC
 * criteria stored in a mac_rule_entry sidecar map entry.
 *
 * mac_match_flags: MAC_MATCH_SRC | MAC_MATCH_DST bits from the l4_rule.
 * me:              pointer to the mac_rule_entry looked up by rule_id.
 *
 * An all-zeros MAC with the corresponding flag set is a wildcard that matches
 * any address.  Callers guard with `rule->mac_match_flags != 0` before
 * doing the sidecar map lookup, so the common no-MAC case has zero overhead.
 *
 * Marked __always_inline so it is inlined into the check_mac_rule_xdp /
 * check_mac_rule_tc subprograms, where the pointer types are known.
 */
static __always_inline int match_mac(const __u8 *pkt_src, const __u8 *pkt_dst,
                                     __u8 mac_match_flags,
                                     const struct mac_rule_entry *me) {
  if (mac_match_flags & MAC_MATCH_SRC) {
    __u8 is_any = (me->src_mac[0] | me->src_mac[1] | me->src_mac[2] |
                   me->src_mac[3] | me->src_mac[4] | me->src_mac[5]) == 0;
    if (!is_any &&
        (me->src_mac[0] != pkt_src[0] || me->src_mac[1] != pkt_src[1] ||
         me->src_mac[2] != pkt_src[2] || me->src_mac[3] != pkt_src[3] ||
         me->src_mac[4] != pkt_src[4] || me->src_mac[5] != pkt_src[5]))
      return 0;
  }
  if (mac_match_flags & MAC_MATCH_DST) {
    __u8 is_any = (me->dst_mac[0] | me->dst_mac[1] | me->dst_mac[2] |
                   me->dst_mac[3] | me->dst_mac[4] | me->dst_mac[5]) == 0;
    if (!is_any &&
        (me->dst_mac[0] != pkt_dst[0] || me->dst_mac[1] != pkt_dst[1] ||
         me->dst_mac[2] != pkt_dst[2] || me->dst_mac[3] != pkt_dst[3] ||
         me->dst_mac[4] != pkt_dst[4] || me->dst_mac[5] != pkt_dst[5]))
      return 0;
  }
  return 1;
}

/*
 * Try to detect QUIC and set FLOW_FLAG_QUIC / FLOW_FLAG_QUIC_V1/V2 in *flags.
 * udp_payload_off: byte offset of the first UDP payload byte from data start.
 * sport / dport: UDP ports, host byte order.
 *
 * A long header with a version we know (v1, v2) is recognised on any port: with
 * the version field, 34 bits have to agree.  Anything else has nothing to go on
 * but the fixed bit, which half of random payloads and every ASCII letter have
 * set (SSDP's "M-SEARCH" and "NOTIFY", SIP), so short headers and long headers
 * with other versions only count on QUIC_PORT, at either end.
 *
 * QUIC v1/v2 on another port still gets a cacheable rule's verdict for its
 * short headers, from the cache entry seeded by the flow's long headers.
 *
 * Reads 5 bytes: 1 (first-byte header) + 4 (version field in Long Header).
 * Kept __always_inline so it is inlined into its caller's noinline frame and
 * avoids an extra BPF-to-BPF call on the UDP path.
 */
static __always_inline void parse_quic_flags(void *data, const void *data_end,
                                             __u32 udp_payload_off, __u16 sport,
                                             __u16 dport, __u16 *flags) {
  __u8 *p = (__u8 *)data + udp_payload_off;
  if ((void *)(p + 5) > data_end)
    return;

  __u8 first = p[0];

  /* Fixed bit: set in every QUIC v1/v2 packet but Version Negotiation */
  if (!(first & 0x40))
    return;

  /* Bit 7: long header, with a version field */
  if (first & 0x80) {
    __u32 version =
        ((__u32)p[1] << 24) | ((__u32)p[2] << 16) | ((__u32)p[3] << 8) | p[4];
    if (version == QUIC_VERSION_V1) {
      *flags |= FLOW_FLAG_QUIC | FLOW_FLAG_QUIC_V1;
      return;
    }
    if (version == QUIC_VERSION_V2) {
      *flags |= FLOW_FLAG_QUIC | FLOW_FLAG_QUIC_V2;
      return;
    }
  }

  /* Short header, or a version we don't know */
  if (sport == QUIC_PORT || dport == QUIC_PORT)
    *flags |= FLOW_FLAG_QUIC;
}

/*
 * Check whether the packet's QUIC version satisfies the rule's quic_version
 * filter.  Returns 1 if the rule matches, 0 if it does not.
 *
 * rule->quic_version == 0            → no QUIC filter (always matches)
 * rule->quic_version == QUIC_VERSION_ANY → packet must be QUIC (any version)
 * rule->quic_version == QUIC_VERSION_V1  → packet must be QUIC v1
 * rule->quic_version == QUIC_VERSION_V2  → packet must be QUIC v2
 */
static __always_inline int match_quic_version(__u16 pkt_flags,
                                              __u32 rule_quic_version) {
  if (rule_quic_version == 0)
    return 1; /* no QUIC filter — always matches */
  if (!(pkt_flags & FLOW_FLAG_QUIC))
    return 0; /* rule wants QUIC but packet is not QUIC */
  if (rule_quic_version == QUIC_VERSION_V1 && !(pkt_flags & FLOW_FLAG_QUIC_V1))
    return 0;
  if (rule_quic_version == QUIC_VERSION_V2 && !(pkt_flags & FLOW_FLAG_QUIC_V2))
    return 0;
  return 1;
}

/*
 * Result bits of the *_lookup_rule_matches predicates.
 *
 * RULE_MATCHES:   the rule applies to this packet.
 * RULE_PER_PACKET: whether it applies was decided by something the verdict
 *                 cache key (5-tuple + ifindex) does not carry, so a verdict
 *                 the rule took part in must not be cached for the flow.
 */
#define RULE_MATCHES 1
#define RULE_PER_PACKET 2
/* RULE_MAC_BOUND: the rule's MAC criteria were checked against the packet
 * (implies RULE_PER_PACKET), so a verdict it took part in can only be cached
 * bound to the packet's MACs (see flow_mac_tag). */
#define RULE_MAC_BOUND 4

/*
 * Does this rule's say in the verdict depend on per-packet state outside the
 * verdict cache key?  l4_ok / quic_ok are match_l4 / match_quic_version for
 * the packet.  A rule that fails match_l4 is decided by the 5-tuple alone, so
 * it never does.  Past that:
 *
 *   - MAC criteria, matched or not: L2 addresses can differ per packet on one
 *     5-tuple (the case MAC rules exist for is a host spoofing another's IP),
 *     so a cached verdict would apply one MAC's decision to every MAC.
 *   - a QUIC version the packet fails: a non-QUIC datagram (or a short-header
 *     one, which carries no version) on the flow would cache a verdict the
 *     rule took no part in, and a later Initial would ride it past the rule.
 *     A QUIC version that *matches* is cacheable, and has to be: short-header
 *     packets can only get the rule's verdict from the cache seeded by the
 *     flow's long-header packets.
 */
static __always_inline int rule_per_packet(int l4_ok, int quic_ok,
                                           __u8 mac_match_flags) {
  return l4_ok && (mac_match_flags || !quic_ok);
}

/*
 * End of an IPv6 packet's L3 payload, as an offset from its IPv6 header.
 * payload_len bounds the header chain and L4 size checks, as tot_len does for
 * IPv4 (Ethernet padding can make data_end overshoot the packet).
 * payload_len 0 is a jumbogram or an IPv6 BIG TCP GSO packet: fall back to
 * data_end alone.  At most 40 + 65535, so offsets stay verifier-bounded.
 */
static __always_inline __u32 ipv6_l3_end(const struct ipv6hdr *ip6h) {
  __u32 pl_len = bpf_ntohs(ip6h->payload_len);
  return (__u32)sizeof(*ip6h) + (pl_len ? pl_len : 0xffff);
}

static __always_inline int ipv6_is_ext_hdr(__u8 nexthdr) {
  return nexthdr == IPPROTO_HOPOPTS || nexthdr == IPPROTO_ROUTING ||
         nexthdr == IPPROTO_FRAGMENT || nexthdr == IPPROTO_DSTOPTS ||
         nexthdr == IPPROTO_AH;
}

/*
 * Walk an IPv6 packet's extension header chain to its upper-layer header.
 *
 * The set walked is the one the kernel skips (ipv6_ext_hdr): Hop-by-Hop,
 * Routing, Fragment, Destination Options and AH.  Stopping at the first one
 * would leave the flow key's protocol as the extension header and its ports
 * 0, so port rules would never see the flow.  ESP and No Next Header end the
 * chain: what follows is opaque, and they match as protocol 50 / 59 with no
 * ports.
 *
 * Returns PARSE_MALFORMED for a truncated chain, one that runs past
 * payload_len (a first fragment must carry the whole chain, RFC 8200 §4.5),
 * or one longer than IPV6_MAX_EXT_HDRS headers / IPV6_MAX_HDR_CHAIN bytes:
 * the upper-layer header was never reached, so fail closed.  Otherwise a
 * non-negative packed result: the upper-layer header's offset from the IPv6
 * header (IP6_WALK_OFF_MASK), its protocol (<< IP6_WALK_PROTO_SHIFT), and
 * IP6_WALK_FRAG / IP6_WALK_NONFIRST.  For a non-first fragment the protocol
 * is the fragment header's Next Header and the offset is meaningless.
 *
 * Called only from the global *_ipv6_ext_walk functions.  The verifier checks
 * a global function once, on its own, and sees its return value as an
 * unknown scalar.  Walked inline in the parser, each loop exit returned a
 * different offset range, and the rest of every calling program was
 * re-verified once per exit (~4k insns per header, per call site).  Packed
 * into the return value rather than written through a pointer because older
 * verifiers don't invalidate caller stack a global function writes to.
 */
static __always_inline int ipv6_walk_ext_hdrs(void *data, const void *data_end,
                                              __u32 l3_off) {
  if (l3_off > IP6_WALK_MAX_L3_OFF)
    return PARSE_MALFORMED;
  struct ipv6hdr *ip6h = (void *)((__u8 *)data + l3_off);
  if ((void *)(ip6h + 1) > data_end)
    return PARSE_MALFORMED;

  __u32 l3_end = ipv6_l3_end(ip6h);
  __u32 hdr_off = sizeof(*ip6h);
  __u8 nexthdr = ip6h->nexthdr;
  int flags = 0;

  for (int i = 0; i < IPV6_MAX_EXT_HDRS; i++) {
    if (!ipv6_is_ext_hdr(nexthdr))
      break;

    /* Every extension header is at least 8 bytes (AH: 12) and opens with
     * Next Header and a length byte; the fragment header is a fixed 8. */
    __u8 *ext = (__u8 *)ip6h + hdr_off;
    if ((void *)(ext + 8) > data_end)
      return PARSE_MALFORMED;

    __u32 ext_len;
    if (nexthdr == IPPROTO_FRAGMENT) {
      struct ipv6_frag_hdr *fraghdr = (void *)ext;
      /* The presence of the header means the datagram is fragmented: mark
       * every fragment so every event shows the 'F' flag. */
      flags |= IP6_WALK_FRAG;
      /* Fragment offset in bits 15:3; non-zero → not the first fragment.
       * No upper-layer header follows: match on protocol alone. */
      if (bpf_ntohs(fraghdr->frag_off) >> 3)
        return ((int)fraghdr->nexthdr << IP6_WALK_PROTO_SHIFT) | flags |
               IP6_WALK_NONFIRST;
      ext_len = sizeof(struct ipv6_frag_hdr);
    } else if (nexthdr == IPPROTO_AH) {
      ext_len = ((__u32)ext[1] + 2) * 4; /* RFC 4302: 4-octet units - 2 */
    } else {
      ext_len = ((__u32)ext[1] + 1) * 8; /* RFC 8200: 8-octet units - 1 */
    }

    nexthdr = ext[0];
    hdr_off += ext_len;
    if (hdr_off > l3_end || hdr_off > IPV6_MAX_HDR_CHAIN)
      return PARSE_MALFORMED;
  }

  if (ipv6_is_ext_hdr(nexthdr))
    return PARSE_MALFORMED;
  return (int)hdr_off | ((int)nexthdr << IP6_WALK_PROTO_SHIFT) | flags;
}

/*
 * Parse IPv4 / IPv6 L3 and L4 headers and populate the flow key.
 *
 * data / data_end : packet bounds (void * for BPF-to-BPF call compatibility).
 * l3_off          : scalar byte offset of the L3 header from the packet start —
 *                   used to compute L4 offsets without pkt() pointer
 *                   subtraction.
 * ip6_walk        : (IPv6) the result of ipv6_walk_ext_hdrs() on this packet,
 *                   via the program's global *_ipv6_ext_walk.
 * key             : flow key to populate; caller must zero it beforehand.
 *
 * Returns the byte offset of the L4 header on success, PARSE_NONFIRST_FRAG
 * for non-first fragments, or PARSE_MALFORMED for a truncated or invalid
 * L3/L4 header.  The caller dispatches on EtherType (PARSE_NOT_IP otherwise).
 *
 * __noinline keeps callers (parse_packet, tc_parse_packet) within the LLVM
 * BPF branch-offset limit.
 */
static __noinline int parse_ipv4(void *data, const void *data_end, int l3_off,
                                 struct flow_key *key) {
  void *l3_hdr = (__u8 *)data + l3_off;
  struct iphdr *iph = l3_hdr;
  if ((void *)(iph + 1) > data_end)
    return PARSE_MALFORMED;

  key->af = AF_INET;
  key->saddr4 = iph->saddr;
  key->daddr4 = iph->daddr;
  key->protocol = iph->protocol;

  __u32 iph_len = iph->ihl * 4;
  if (iph_len < sizeof(*iph))
    return PARSE_MALFORMED;

  /* Use tot_len (not data_end) for L4 size checks: Ethernet pads frames to
   * a 60-byte minimum, so data_end can be larger than the actual IP payload,
   * making truncated L4 headers appear in-bounds when they are not.
   *
   * tot_len 0 is an IPv4 BIG TCP GSO packet on egress (its >64K length
   * lives only in skb->len): fall back to the data_end checks below.  The
   * stack discards a tot_len-0 packet on receive, so it can't smuggle a
   * tiny fragment past the L4 size checks into reassembly. */
  __u32 ip_tot_len = bpf_ntohs(iph->tot_len);
  __u32 l4_len = 0xffff;
  if (ip_tot_len != 0) {
    if (ip_tot_len < iph_len)
      return PARSE_MALFORMED;
    l4_len = ip_tot_len - iph_len;
  }

  void *l4_hdr = (__u8 *)iph + iph_len;
  /* Pure scalar arithmetic — avoids pkt() pointer subtraction that the BPF
   * verifier rejects when zero-extended via <<= 32. */
  int l4_off = l3_off + (__s32)iph_len;

  /* IPv4 fragment detection.
   * Non-zero IP_OFFSET means a non-first fragment (no L4 header).
   * IP_MF set with offset==0 means the first fragment (L4 header present). */
  __u16 frag_info = bpf_ntohs(iph->frag_off);
  if (frag_info & IP_OFFSET) {
    key->flags |= FLOW_FLAG_FRAGMENT;
    return PARSE_NONFIRST_FRAG;
  }
  if (frag_info & IP_MF)
    key->flags |= FLOW_FLAG_FRAGMENT;

  if (key->protocol == IPPROTO_TCP) {
    if (l4_len < sizeof(struct tcphdr))
      return PARSE_MALFORMED;
    struct tcphdr *tcph = l4_hdr;
    if ((void *)(tcph + 1) > data_end)
      return PARSE_MALFORMED;
    key->sport = bpf_ntohs(tcph->source);
    key->dport = bpf_ntohs(tcph->dest);
  } else if (key->protocol == IPPROTO_UDP) {
    if (l4_len < sizeof(struct udphdr))
      return PARSE_MALFORMED;
    struct udphdr *udph = l4_hdr;
    if ((void *)(udph + 1) > data_end)
      return PARSE_MALFORMED;
    key->sport = bpf_ntohs(udph->source);
    key->dport = bpf_ntohs(udph->dest);
    /* QUIC detection: read first bytes of UDP payload.
     * Temporary variable avoids taking address of packed struct member. */
    __u16 f = key->flags;
    __u32 pay_off = (__u32)l4_off + (__u32)sizeof(struct udphdr);
    parse_quic_flags(data, data_end, pay_off, key->sport, key->dport, &f);
    key->flags = f;
  } else if (key->protocol == IPPROTO_ICMP) {
    if (l4_len < sizeof(struct icmphdr))
      return PARSE_MALFORMED;
    struct icmphdr *icmph = l4_hdr;
    if ((void *)(icmph + 1) > data_end)
      return PARSE_MALFORMED;
    /* Use ICMP type/code as pseudo-ports for rule matching. */
    key->sport = (__u16)icmph->type;
    key->dport = (__u16)icmph->code;
  }
  /* Other protocols: ports remain 0 */
  return l4_off;
}

static __noinline int parse_ipv6(void *data, const void *data_end, int l3_off,
                                 int ip6_walk, struct flow_key *key) {
  void *l3_hdr = (__u8 *)data + l3_off;
  struct ipv6hdr *ip6h = l3_hdr;
  if ((void *)(ip6h + 1) > data_end)
    return PARSE_MALFORMED;

  key->af = AF_INET6;
  __builtin_memcpy(key->saddr6, &ip6h->saddr, 16);
  __builtin_memcpy(key->daddr6, &ip6h->daddr, 16);
  /* The extension header chain was walked by the caller's global
   * *_ipv6_ext_walk (see ipv6_walk_ext_hdrs): unpack its result. */
  if (ip6_walk < 0)
    return PARSE_MALFORMED;
  key->protocol = (__u8)(ip6_walk >> IP6_WALK_PROTO_SHIFT);
  if (ip6_walk & IP6_WALK_FRAG)
    key->flags |= FLOW_FLAG_FRAGMENT;
  if (ip6_walk & IP6_WALK_NONFIRST)
    return PARSE_NONFIRST_FRAG;

  /* The walker guarantees 40 <= hdr_off <= min(IPV6_MAX_HDR_CHAIN, l3_end);
   * the checks give the verifier the bounds (the global function's return
   * value is an unknown scalar).  The mask bounds hdr_off where it is
   * extracted: clang may form the l4_hdr pointer before the compares, and a
   * pointer with a 16-bit variable offset gets no range from the data_end
   * checks on older verifiers (6.12 seen). */
  __u32 hdr_off = (__u32)ip6_walk & IP6_WALK_OFF_MASK;
  if (hdr_off > IPV6_MAX_HDR_CHAIN)
    return PARSE_MALFORMED;
  __u32 l3_end = ipv6_l3_end(ip6h);
  if (hdr_off > l3_end)
    return PARSE_MALFORMED;

  void *l4_hdr = (__u8 *)ip6h + hdr_off;
  int l4_off = l3_off + (__s32)hdr_off;
  __u32 l4_len = l3_end - hdr_off;

  if (key->protocol == IPPROTO_TCP) {
    if (l4_len < sizeof(struct tcphdr))
      return PARSE_MALFORMED;
    struct tcphdr *tcph = l4_hdr;
    if ((void *)(tcph + 1) > data_end)
      return PARSE_MALFORMED;
    key->sport = bpf_ntohs(tcph->source);
    key->dport = bpf_ntohs(tcph->dest);
  } else if (key->protocol == IPPROTO_UDP) {
    if (l4_len < sizeof(struct udphdr))
      return PARSE_MALFORMED;
    struct udphdr *udph = l4_hdr;
    if ((void *)(udph + 1) > data_end)
      return PARSE_MALFORMED;
    key->sport = bpf_ntohs(udph->source);
    key->dport = bpf_ntohs(udph->dest);
    __u16 f = key->flags;
    __u32 pay_off = (__u32)l4_off + (__u32)sizeof(struct udphdr);
    parse_quic_flags(data, data_end, pay_off, key->sport, key->dport, &f);
    key->flags = f;
  } else if (key->protocol == IPPROTO_ICMPV6) {
    if (l4_len < sizeof(struct icmp6hdr))
      return PARSE_MALFORMED;
    struct icmp6hdr *icmp6h = l4_hdr;
    if ((void *)(icmp6h + 1) > data_end)
      return PARSE_MALFORMED;
    key->sport = (__u16)icmp6h->icmp6_type;
    key->dport = (__u16)icmp6h->icmp6_code;
  }
  return l4_off;
}

/*
 * Update action statistics for a matched rule or verdict-cache hit.
 * Accepts a pre-looked-up global_stats pointer to avoid redundant map lookups.
 * Always call from a single location per code path to avoid double-counting.
 */
static __always_inline void update_action_stats(struct global_stats *stats,
                                                __u32 action) {
  if (!stats)
    return;

  switch (action) {
  case ACTION_PASS:
  case ACTION_LOG:
    stats->policy_pass++;
    break;
  case ACTION_DROP:
    stats->policy_drops++;
    break;
#ifdef SURICATA_IPS
  case ACTION_INSPECT:
    stats->policy_pass++;
    stats->inspect_redirects++;
    break;
#endif
  }
}

#endif /* __POLICY_COMMON_H__ */
