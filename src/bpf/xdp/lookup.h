/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 Peter Morrow <pdmorrow@gmail.com> */

#pragma once

/*
 * Does `rule` match the packet on every criterion that can be decided here:
 * L4 proto/ports, QUIC version and (via the MAC sidecar) L2 addresses?  SNI
 * is the one criterion left to the inspection tail call, so an SNI rule that
 * passes these counts as a candidate — unless skip_sni is set, which asks
 * "what applies if every SNI rule fails" (see *_sni_fallback below).
 *
 * The lookup must use this full predicate, not match_l4 alone: it returns the
 * first (most specific) dst entry with a matching rule, and the caller treats
 * that entry as authoritative.  Stopping at an entry whose rules match only
 * proto/ports would leave the caller with no applicable rule, so the packet
 * would PASS (and be cached as PASS) instead of falling through to broader
 * prefixes and the interface default action.
 *
 * A *global* function on purpose: the verifier checks it once, on its own,
 * instead of at each of the hundreds of fully unrolled call sites in the
 * nested ancestor walks below.  Inlining these branches there exceeds the
 * verifier's 8192 pending-jump limit.  Global-function pointer arguments may
 * be NULL as far as the verifier knows, hence the check; the MACs travel as
 * one struct because a bare __u8 * argument only grants 1 byte of access.
 * The MAC sidecar lookup is skipped for (the usual) rules without MAC
 * criteria.
 *
 * Returns RULE_MATCHES, RULE_PER_PACKET (see rule_per_packet) and/or
 * RULE_MAC_BOUND.
 */
__noinline int xdp_lookup_rule_matches(const struct flow_key *key,
                                       const struct l4_rule *rule,
                                       const struct pkt_macs *macs,
                                       __u32 skip_sni) {
  if (!key || !rule || !macs)
    return 0;
  if (skip_sni && rule->sni_match_type != SNI_MATCH_NONE)
    return 0;
  if (!match_l4(key, rule))
    return 0;
  int quic_ok = match_quic_version(key->flags, rule->quic_version);
  int ret = rule_per_packet(1, quic_ok, rule->mac_match_flags) ? RULE_PER_PACKET : 0;
  if (quic_ok && rule->mac_match_flags)
    ret |= RULE_MAC_BOUND;
  if (quic_ok && (!rule->mac_match_flags ||
                  check_mac_rule_xdp(macs->src, macs->dst, rule->mac_match_flags, rule->rule_id)))
    ret |= RULE_MATCHES;
  return ret;
}

/*
 * Two-level LPM policy lookup (new architecture).
 *
 * Performs two nested ancestor walks:
 *   1. Source prefix walk: src_lpm_v4/v6 → src_group_id
 *   2. Destination prefix walk: src_groups_v4/v6[group_id] → dst_lpm_value
 *   3. Linear rule scan within the matched dst entry (lookup_rule_matches)
 *
 * Returns a pointer to the first dst_lpm_value whose rules[] contains at least
 * one rule matching on L4, QUIC version and MAC (SNI rules are candidates), or
 * NULL if none match — the caller then applies the interface default action.
 * The caller scans all rules[] entries (not just the first) to collect non-SNI
 * rules for immediate execution and SNI rules for the chained tail-call path.
 *
 * *per_packet gets RULE_PER_PACKET if any rule the walk checked depends on
 * per-packet state (rule_per_packet), plus RULE_MAC_BOUND if that included a
 * MAC check, e.g. a more specific entry it fell through because a
 * rule there failed on MAC or QUIC version.  The result, the default action
 * included, must then not be cached.  The walk stops at the returned entry's
 * first matching rule, so the caller checks the rest of that entry itself.
 */
static __always_inline struct dst_lpm_value *
lookup_policy_v2(const struct flow_key *key, __u32 ifindex,
                 const struct pkt_macs *macs, __u32 skip_sni,
                 __u8 *per_packet) {
  int pp = 0;
  if (key->af == AF_INET) {
    __u32 src_qplen = 32;

    for (int s = 0; s < MAX_LPM_ANCESTORS; s++) {
      struct src_lpm_key_v4 sk = {
          .prefixlen = 32 + src_qplen, .ifindex = ifindex, .addr = key->saddr4};
      const struct src_lpm_value *sv = bpf_map_lookup_elem(&src_lpm_v4, &sk);
      if (!sv)
        break;

      /* Save fields before subsequent map ops may clobber the pointer. */
      __u32 sv_prefixlen = sv->src_prefixlen;
      __u32 gid = sv->src_group_id;

      void *inner = bpf_map_lookup_elem(&src_groups_v4, &gid);
      if (inner) {
        __u32 dst_qplen = 32;

        for (int d = 0; d < MAX_LPM_ANCESTORS; d++) {
          struct lpm_key_v4 dk = {.prefixlen = dst_qplen, .addr = key->daddr4};
          struct dst_lpm_value *dv = bpf_map_lookup_elem(inner, &dk);
          if (!dv)
            break;

          __u32 dv_prefixlen = dv->dst_prefixlen;
          __u8 cnt = dv->count;
          if (cnt > MAX_L4_RULES)
            cnt = MAX_L4_RULES;

          /* Check whether any rule in this dst entry matches L4 criteria.
           * Return the whole dst_lpm_value; the caller scans all rules[]. */
          __u8 any_match = 0;
          for (int r = 0; r < MAX_L4_RULES; r++) {
            if (!any_match && (__u8)r < cnt) {
              int m = xdp_lookup_rule_matches(key, &dv->rules[r], macs, skip_sni);
              any_match = m & RULE_MATCHES;
              pp |= m;
            }
          }
          if (any_match) {
            *per_packet = pp & (RULE_PER_PACKET | RULE_MAC_BOUND);
            return dv;
          }

          if (dv_prefixlen == 0)
            break;
          dst_qplen = dv_prefixlen - 1;
        }
      }

      if (sv_prefixlen == 0)
        break;
      src_qplen = sv_prefixlen - 1;
    }

  } else if (key->af == AF_INET6) {
    __u32 src_qplen = 128;

    for (int s = 0; s < MAX_LPM_ANCESTORS; s++) {
      struct src_lpm_key_v6 sk = {.prefixlen = 32 + src_qplen,
                                  .ifindex = ifindex};
      __builtin_memcpy(sk.addr, key->saddr6, 16);
      const struct src_lpm_value *sv = bpf_map_lookup_elem(&src_lpm_v6, &sk);
      if (!sv)
        break;

      __u32 sv_prefixlen = sv->src_prefixlen;
      __u32 gid = sv->src_group_id;

      void *inner = bpf_map_lookup_elem(&src_groups_v6, &gid);
      if (inner) {
        __u32 dst_qplen = 128;

        for (int d = 0; d < MAX_LPM_ANCESTORS; d++) {
          struct lpm_key_v6 dk = {.prefixlen = dst_qplen};
          __builtin_memcpy(dk.addr, key->daddr6, 16);
          struct dst_lpm_value *dv = bpf_map_lookup_elem(inner, &dk);
          if (!dv)
            break;

          __u32 dv_prefixlen = dv->dst_prefixlen;
          __u8 cnt = dv->count;
          if (cnt > MAX_L4_RULES)
            cnt = MAX_L4_RULES;

          __u8 any_match = 0;
          for (int r = 0; r < MAX_L4_RULES; r++) {
            if (!any_match && (__u8)r < cnt) {
              int m = xdp_lookup_rule_matches(key, &dv->rules[r], macs, skip_sni);
              any_match = m & RULE_MATCHES;
              pp |= m;
            }
          }
          if (any_match) {
            *per_packet = pp & (RULE_PER_PACKET | RULE_MAC_BOUND);
            return dv;
          }

          if (dv_prefixlen == 0)
            break;
          dst_qplen = dv_prefixlen - 1;
        }
      }

      if (sv_prefixlen == 0)
        break;
      src_qplen = sv_prefixlen - 1;
    }
  }

  *per_packet = pp & (RULE_PER_PACKET | RULE_MAC_BOUND);
  return NULL;
}

/* Does the rule's action list contain a DROP?  Mirrors how the rule-action
 * processors decide the verdict: DROP is terminal and PASS never overrides
 * it, so any DROP within num_actions makes the rule drop. */
static __always_inline int xdp_rule_drops(const struct l4_rule *rule) {
  __u8 n = rule->num_actions;
  if (n > MAX_ACTIONS_PER_RULE)
    n = MAX_ACTIONS_PER_RULE;
  int drops = 0;
#pragma unroll
  for (__u8 i = 0; i < MAX_ACTIONS_PER_RULE; i++)
    if (i < n && rule->actions[i].action == ACTION_DROP)
      drops = 1;
  return drops;
}

/*
 * The PASS/DROP verdict for a flow once a ClientHello has been parsed and
 * every SNI rule queued for it has failed to match.  Those rules don't apply,
 * so the flow gets whatever the policy says with them excluded: the most
 * specific entry with a matching non-SNI rule (DROP if any such rule there
 * drops, else PASS), or the interface default action if there is none.
 * *rule_id_out is the deciding rule (0 for the default action).  *mac_bound_out
 * is set if a MAC rule took part in the decision (RULE_MAC_BOUND), so a cached
 * verdict must be bound to the frame's MACs (see flow_mac_tag).
 *
 * Called from the SNI inspection tail call, once per flow (the result is
 * cached).  Only PASS/DROP are derived: LOG / INSPECT / TAIL_CALL actions on
 * the fallback rule do not fire for the flow.
 *
 * Global so the verifier checks its (inlined) LPM walk once, separately from
 * the SNI program; see xdp_lookup_rule_matches for the argument rules.
 */
__noinline __u32 xdp_sni_fallback(const struct flow_key *key, __u32 ifindex,
                                  const struct pkt_macs *macs,
                                  __u64 *rule_id_out,
                                  __u8 *mac_bound_out) {
  if (!key || !macs || !rule_id_out || !mac_bound_out)
    return ACTION_PASS;
  *rule_id_out = 0;

  __u8 per_packet = 0;
  struct dst_lpm_value *dv = lookup_policy_v2(key, ifindex, macs, 1, &per_packet);
  *mac_bound_out = (per_packet & RULE_MAC_BOUND) != 0;
  if (!dv)
    return default_action_lookup(&default_action, ifindex) == ACTION_DROP
               ? ACTION_DROP
               : ACTION_PASS;

  __u8 cnt = dv->count;
  if (cnt > MAX_L4_RULES)
    cnt = MAX_L4_RULES;
  __u32 action = ACTION_PASS;
  __u64 rule_id = 0;
  for (int r = 0; r < MAX_L4_RULES; r++) {
    int m = 0;
    if (action != ACTION_DROP && (__u8)r < cnt)
      m = xdp_lookup_rule_matches(key, &dv->rules[r], macs, 1);
    if (m & RULE_MAC_BOUND)
      *mac_bound_out = 1;
    if (m & RULE_MATCHES) {
      if (!rule_id)
        rule_id = dv->rules[r].rule_id;
      if (xdp_rule_drops(&dv->rules[r])) {
        action = ACTION_DROP;
        rule_id = dv->rules[r].rule_id;
      }
    }
  }
  *rule_id_out = rule_id;
  return action;
}
