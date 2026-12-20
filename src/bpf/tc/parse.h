/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 Peter Morrow <pdmorrow@gmail.com> */

#pragma once

/*
 * Egress mirror of xdp_ipv6_ext_walk: global so the verifier checks the IPv6
 * extension header walk once (see ipv6_walk_ext_hdrs).
 */
__noinline int tc_ipv6_ext_walk(struct __sk_buff *ctx, __u32 l3_off) {
  if (!ctx)
    return PARSE_MALFORMED;
  return ipv6_walk_ext_hdrs((void *)(long)ctx->data,
                            (void *)(long)ctx->data_end, l3_off);
}

/*
 * Parse packet and extract 5-tuple flow key.
 * Handles Ethernet framing (including single VLAN tag) then delegates L3/L4
 * parsing to the shared parse_ipv4() / parse_ipv6() helpers in policy_common.h.
 * Returns L4 header byte offset on success, or one of PARSE_NOT_IP /
 * PARSE_NONFIRST_FRAG / PARSE_MALFORMED (see policy_common.h).  A truncated
 * Ethernet or VLAN header is PARSE_NOT_IP: no IP header can follow it.
 */
static __always_inline int tc_parse_packet(const struct __sk_buff *ctx,
                                           struct flow_key *key) {
  void *data = (void *)(long)ctx->data;
  const void *data_end = (void *)(long)ctx->data_end;

  __builtin_memset(key, 0, sizeof(*key));

  struct ethhdr *eth = data;
  if ((void *)(eth + 1) > data_end)
    return PARSE_NOT_IP;

  __u16 eth_proto = bpf_ntohs(eth->h_proto);
  /* Track L3 offset as a plain scalar — pointer subtraction of pkt() registers
   * triggers <<= 32 which the BPF verifier rejects. */
  int l3_off = (__s32)sizeof(struct ethhdr); /* 14 */

  /* Handle VLAN tag */
  if (eth_proto == ETH_P_8021Q) {
    struct {
      __be16 tci;
      __be16 inner_proto;
    } *vlan = (void *)((__u8 *)data + l3_off);

    if ((void *)(vlan + 1) > data_end)
      return PARSE_NOT_IP;

    eth_proto = bpf_ntohs(vlan->inner_proto);
    l3_off += (__s32)sizeof(*vlan); /* 18 */
  }

  if (eth_proto == ETH_P_IP)
    return parse_ipv4(data, data_end, l3_off, key);
  if (eth_proto == ETH_P_IPV6) {
    int ip6_walk = tc_ipv6_ext_walk((struct __sk_buff *)ctx, (__u32)l3_off);
    return parse_ipv6(data, data_end, l3_off, ip6_walk, key);
  }
  return PARSE_NOT_IP;
}
