# Policy Engine — Restart & Stop Behavior

This document describes what happens to the policy-engine server process and the BPF data plane
when the daemon is stopped, crashes, or restarts, and how the stop behavior setting controls
cleanup on shutdown.

---

## Key principle: enforcement is decoupled from the daemon

The XDP and TC eBPF programs live in the kernel, not in the userspace daemon. Once a program is
attached to an interface it continues executing — matching and enforcing rules — regardless of
whether the policy-engine daemon process is running.

What happens to enforcement when the daemon stops depends on the configured stop behavior:

- **`clear-state` (default):** the daemon detaches all programs and removes pinned maps on a clean
  shutdown. Enforcement stops until the daemon restarts and restores state from `state.json`.
- **`preserve-state`:** no cleanup runs on shutdown. Programs remain attached and enforcement
  continues uninterrupted while the daemon is not running.
- **Crash (`kill -9`):** the graceful shutdown path never runs, so programs always remain attached
  regardless of the configured mode.

When the daemon starts and finds programs from a previous run still attached, they keep enforcing
their rules until the new programs, already filled with the saved rules, replace them.

---

## Stop behavior modes

The daemon supports two configurable stop behavior modes, controlled via the GraphQL API and
persisted in `state.json`:

| Mode | On shutdown | Use case |
|------|-------------|----------|
| `clear-state` **(default)** | Detaches all XDP/TC programs and removes all pinned maps | Clean slate; next start always restores from `state.json` |
| `preserve-state` | Leaves programs attached and maps in the kernel | Rules stay enforced across daemon restarts and upgrades |

The mode is set via the local GraphQL mutation (on the engine directly) or pushed from the
controller and can be changed at runtime without restarting:

```graphql
mutation {
  configureStopBehavior(input: { stopBehavior: "preserve-state" }) {
    success
  }
}
```

The controller also exposes this per-node via the `setNodeStopBehavior` GraphQL mutation and the
node detail page in the controller web UI. When the controller sets the behavior it is
immediately pushed to the agent (if connected) via a `DeltaConfigPush` and persisted in the
controller database. The agent applies it to the local engine; it is also included in full-restore
pushes sent when a node reconnects.

### `clear-state` (default)

After the actix-web HTTP server has fully shut down, `perform_stop_cleanup()` is called, which
invokes `BpfManager::cleanup_pinned_state()`:

1. Detaches XDP programs from every interface listed in the metadata files.
2. Destroys TC clsact qdiscs on every interface listed in the metadata files.
3. Removes all pin files under `/sys/fs/bpf/policy_engine/`.
4. Removes runtime metadata files under `/var/run/policy_engine/`.

`state.json` is **not** removed. On next start the daemon calls `restore_from_store()` to
re-apply rules and re-attach interfaces from disk, exactly as it does on every other start.

### `preserve-state`

No BPF teardown occurs on shutdown. Programs remain attached and maps remain in the kernel. Use
this when rules must stay enforced across daemon restarts and upgrades.

Some features need the daemon itself and pause while it is not running: Suricata inspection, QUIC
SNI matching, TTL and schedule changes, and event logging.

---

## What happens when the daemon stops

### BPF programs (XDP / TC)

With `preserve-state`, programs are **not detached** on shutdown. The `BpfManager::Drop`
implementation only emits a debug log line:

```rust
// src/server/bpf_manager.rs
impl Drop for BpfManager {
    fn drop(&mut self) {
        if self.xdp_skel.is_some() || self.tc_skel.is_some() {
            debug!("BpfManager dropped, pinned BPF programs remain attached");
        }
    }
}
```

With `clear-state`, cleanup runs before `Drop` is reached (initiated by `http.rs` after the
server finishes), so by the time `Drop` fires all programs are already detached.

Signal handling (`SIGTERM` / `SIGINT`) triggers a graceful actix-web shutdown which then runs the
stop cleanup path before the process exits.

### BPF maps

With `preserve-state`: all maps remain pinned to `/sys/fs/bpf/policy_engine/` and survive the
daemon exiting. Rule data, default actions, and flow verdict caches stay in the kernel unchanged.

With `clear-state`: all pin files are removed as part of `cleanup_pinned_state()`.

### Net effect

| What happened | Stop behavior | XDP program | TC program | Rule data | Traffic enforced? |
|---|---|---|---|---|---|
| `systemctl stop` | `preserve-state` | Still attached | Still attached | Still in kernel | **Yes** |
| `systemctl stop` | `clear-state` | **Detached** | **Detached** | **Removed** | No |
| `kill -9` (crash) | either | Still attached | Still attached | Still in kernel | **Yes** |

Note: a crash (`kill -9`) bypasses the graceful shutdown path entirely, so cleanup never runs
regardless of the configured mode.

---

## What happens on daemon restart

Every start works the same way, whether after a restart, an upgrade, a crash or a reboot:

1. **Load.** The daemon removes the previous run's pins and loads its own programs with new, empty
   maps. Programs that are still attached are not touched: they and their maps stay in the kernel
   and keep enforcing the rules they have.
2. **Fill.** `restore_from_store()` puts the default actions, rules, uRPF, XDP forwarding and IPFIX
   settings from `state.json` into the new maps. A rule with a TTL keeps its end time, and is dropped
   if that has passed.
3. **Swap.** It then attaches the new programs. XDP programs are replaced in one step. For TC, the
   new program is added and the old one removed, so there is always one in place.
4. **Clean up.** `finish_takeover()` detaches old programs from interfaces that were not attached
   again, as far as the metadata files name them, and releases the old maps.

With `preserve-state`, or after a crash, rules therefore stay enforced the whole time, also when an
upgrade changes the BPF programs. With `clear-state`, and after a reboot, nothing is attached until
step 3, so traffic is not filtered until then.

What does not carry over:

- Counters (rule, interface and EtherType statistics) start from zero.
- Cached flow verdicts and IPFIX flow records are dropped. Each flow is checked again against the
  rules.
- SNI rules need the start of a TLS connection. For a connection that is already open, or being
  opened in the few milliseconds around the swap, the new programs can't tell the SNI, so the other
  rules and the default action decide. A connection to a blocked name can slip through that way, and
  an open connection that only an SNI rule allows is cut off.

---

## Explicit detach (stopping enforcement)

Programs can also be detached explicitly while the daemon is running:

```
policy-client detach ingress --interface eth0   # removes XDP program
policy-client detach egress  --interface eth0   # removes TC clsact qdisc
```

These call `bpf_xdp_detach()` and `bpf_tc_hook_destroy()` respectively and remove the
corresponding metadata files.

---

## Controller integration

The controller stores the desired stop behavior per node in the `nodes.stop_behavior` column
(SQLite). When a node connects the behavior is included in the full-restore `DeltaConfigPush`. It
can also be changed at runtime via the `setNodeStopBehavior` mutation which drives the
`SetStopBehavior` pending op — this pushes a minimal `DeltaConfigPush` (containing only the
`stop_behavior` field) to the connected agent immediately, and commits the value to the database
once the agent confirms. The controller web UI exposes this as a two-button toggle on the node
detail page.

The agent reads the `stop_behavior` field from each incoming `DeltaConfigPush` and, if non-empty,
calls `configure_stop_behavior` on the local engine's GraphQL API. The current value is also
included in `StateSnapshot` messages sent from agent to controller so the controller can
display it.

---

## Filesystem paths summary

| Path | Contents | Survives reboot? |
|------|----------|:---:|
| `/sys/fs/bpf/policy_engine/` | Pinned programs, maps, link objects | No (tmpfs) |
| `/sys/fs/bpf/policy_engine/groups_v{4,6}_{in,eg}/` | Inner destination LPM tries | No (tmpfs) |
| `/var/run/policy_engine/` | Attachment metadata | No (tmpfs) |
| `/var/run/policy_engine/xdp_mode_<ifname>` | XDP mode for interface | No |
| `/var/run/policy_engine/tc_egress_<ifname>` | TC attachment record | No |
| `/var/lib/policy-engine/state.json` | Persisted rules, attachments and settings (incl. stop behavior, uRPF, XDP forwarding, IPFIX) | **Yes** |

---

## Scenario reference

"Enforced" means between the event and the end of the next start.

| Scenario | Stop behavior | Old programs | Rules enforced meanwhile? |
|---|---|---|:---:|
| `systemctl stop`, then start | `clear-state` | Detached | No |
| `systemctl restart` or upgrade | `clear-state` | Detached | No |
| `systemctl stop`, then start | `preserve-state` | Attached until replaced | **Yes** |
| `systemctl restart` or upgrade | `preserve-state` | Attached until replaced | **Yes** |
| `kill -9` or crash | either | Attached until replaced | **Yes** |
| System reboot | either | Gone | No |
| `detach` command | — | Explicitly detached | No |
