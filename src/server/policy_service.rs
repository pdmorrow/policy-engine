// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Peter Morrow <pdmorrow@gmail.com>

//! Policy service - core business logic for policy management
//!
//! This module contains the core business logic separated from the GraphQL layer.
//! It accepts a BpfOperations trait object for testability.

use anyhow::{anyhow, Context, Result};
use chrono::{DateTime, Utc};
use libc::{IPPROTO_ICMP, IPPROTO_ICMPV6};
use log::{debug, info, warn};
use std::collections::{BTreeMap, HashSet};
use std::time::Instant;
use tokio::sync::broadcast;

// ── Timer queue command ───────────────────────────────────────────────────────

/// Commands sent to the background rule timer task.
pub enum QueueCmd {
    /// Schedule a timer to fire at `at` for the given rule.
    Insert {
        rule_id: u64,
        at: tokio::time::Instant,
    },
    /// Cancel any pending timer for the given rule.
    Remove { rule_id: u64 },
}

use crate::server::ip_forwarding::ForwardingControl;
use crate::shared_types::InterfaceAttachment;
use crate::traits::BpfOperations;
use crate::types::{StopBehavior, *};

use super::rule_events::RuleLifecycleEvent;
use super::rule_registry::{
    is_in_schedule, ManagedRule, RuleLifecycleKind, RuleRegistry, RuleSchedule, RuleState,
    WeeklyTimePoint, WeeklyWindow,
};
use super::state_store::{PersistedInterfaceFeatures, StateStore};

// ── Clock abstraction (for testability) ──────────────────────────────────────

/// Abstraction over the system clock, injectable for unit tests.
pub trait ClockSource: Send + Sync {
    fn now_utc(&self) -> DateTime<Utc>;
}

/// Real-clock implementation.
pub struct SystemClock;

impl ClockSource for SystemClock {
    fn now_utc(&self) -> DateTime<Utc> {
        Utc::now()
    }
}

/// Test-clock implementation: always returns a fixed timestamp.
#[cfg(test)]
pub struct MockClock {
    pub now: DateTime<Utc>,
}

#[cfg(test)]
impl ClockSource for MockClock {
    fn now_utc(&self) -> DateTime<Utc> {
        self.now
    }
}

/// Type alias for the pair of LPM rule lists returned by `list_rules()`
type LpmRuleLists = (
    Vec<(SrcLpmKeyV4, LpmKeyV4, L4Rule)>,
    Vec<(SrcLpmKeyV6, LpmKeyV6, L4Rule)>,
);

/// Result of an operation
#[derive(Debug, Clone)]
pub struct OperationResult {
    pub success: bool,
    pub message: String,
}

impl OperationResult {
    pub fn success(message: impl Into<String>) -> Self {
        Self {
            success: true,
            message: message.into(),
        }
    }

    pub fn failure(message: impl Into<String>) -> Self {
        Self {
            success: false,
            message: message.into(),
        }
    }
}

/// Server status information
#[derive(Debug, Clone)]
pub struct ServerStatus {
    pub running: bool,
    pub version: String,
    pub uptime_secs: u64,
    /// Whether any program is attached to any interface
    pub program_attached: bool,
}

/// Statistics for a specific rule
#[derive(Debug, Clone)]
pub struct RuleStatsOutput {
    pub packets: u64,
    pub bytes: u64,
    pub last_seen_ns: u64,
}

// ── Schedule input types ─────────────────────────────────────────────────────

/// A single point-in-time within a week (service-layer mirror of
/// [`rule_registry::WeeklyTimePoint`], decoupled from GraphQL types).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct WeeklyTimePointParams {
    pub day_of_week: u8,
    pub hour: u8,
    pub minute: u8,
}

/// A half-open window `[start, end)` within a repeating week.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct WeeklyWindowParams {
    pub start: WeeklyTimePointParams,
    pub end: WeeklyTimePointParams,
}

/// A set of weekly windows plus an IANA timezone name.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct RuleScheduleParams {
    pub windows: Vec<WeeklyWindowParams>,
    pub timezone: String,
}

impl RuleScheduleParams {
    /// Convert to the registry's [`RuleSchedule`] type.
    pub fn to_rule_schedule(&self) -> RuleSchedule {
        RuleSchedule {
            windows: self
                .windows
                .iter()
                .map(|w| WeeklyWindow {
                    start: WeeklyTimePoint {
                        day_of_week: w.start.day_of_week,
                        hour: w.start.hour,
                        minute: w.start.minute,
                    },
                    end: WeeklyTimePoint {
                        day_of_week: w.end.day_of_week,
                        hour: w.end.hour,
                        minute: w.end.minute,
                    },
                })
                .collect(),
            timezone: self.timezone.clone(),
        }
    }
}

/// Input for adding a rule
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct AddRuleParams {
    pub direction: Direction,
    /// Interface index the rule is scoped to. Callers resolve interface name → ifindex before calling.
    #[serde(default)]
    pub ifindex: u32,
    pub id: Option<u64>,
    pub src: Option<String>,
    pub dst: Option<String>,
    pub sport: u16,
    pub dport: u16,
    pub protocol: String,
    pub actions: Vec<(PolicyAction, u8, ActionParams)>, // (action, priority, params)
    /// TLS SNI pattern to match (e.g., "example.com" or "*.example.com")
    pub sni: Option<String>,
    /// QUIC version filter (0=off, QUIC_VERSION_* constants)
    pub quic_version: u32,
    /// Source MAC address filter. `None` = no filtering. All-zeros is rejected (use `None`).
    pub src_mac: Option<[u8; 6]>,
    /// Destination MAC address filter. `None` = no filtering. All-zeros is rejected (use `None`).
    pub dst_mac: Option<[u8; 6]>,
    /// Auto-remove rule after this many seconds (mutually exclusive with `schedule`).
    pub expires_after_secs: Option<u32>,
    /// Weekly schedule windows controlling when the rule is active (mutually exclusive
    /// with `expires_after_secs`).
    pub schedule: Option<RuleScheduleParams>,
}

/// Input for deleting a rule
#[derive(Debug, Clone)]
pub struct DeleteRuleParams {
    pub direction: Direction,
    /// ID of the rule to delete.  Rules are deleted by ID only; the interface
    /// the rule is scoped to is rediscovered from the stored src_key.
    pub id: u64,
}

/// Result for a single rule in a batch operation
#[derive(Debug, Clone)]
pub struct RuleBatchResult {
    pub index: usize,
    pub rule_id: Option<u64>,
    pub success: bool,
    pub error: Option<String>,
}

/// Policy service - manages policy rules using a BPF backend
pub struct PolicyService {
    bpf_ops: Box<dyn BpfOperations>,
    state_store: Box<dyn StateStore>,
    start_time: Instant,
    /// Whether the XDP (ingress) skeleton has been loaded successfully.
    xdp_loaded: bool,
    /// Whether the TC (egress) skeleton has been loaded successfully.
    tc_loaded: bool,
    /// Cached attachment state to avoid expensive get_attached_interfaces() on every add_rule()
    has_attachments: bool,
    /// Current flow export / IPFIX configuration
    #[cfg(feature = "ipfix")]
    flow_export_config: FlowExportConfig,
    /// In-memory registry of rules with TTL or schedule constraints.
    rule_registry: RuleRegistry,
    /// Broadcast channel for rule lifecycle events; `None` in tests that don't need it.
    rule_event_tx: Option<broadcast::Sender<RuleLifecycleEvent>>,
    /// Injected clock source (real clock in production, mock in tests).
    clock: Box<dyn ClockSource>,
    /// What to do with BPF state when the daemon stops.
    stop_behavior: StopBehavior,
    /// Sender half of the timer background task command channel.
    /// `None` in tests that don't need timers.
    pub(crate) timer_tx: Option<tokio::sync::mpsc::UnboundedSender<QueueCmd>>,
    /// Enables kernel IP forwarding before uRPF / FIB-forward are turned on
    /// (both rely on the forwarding-gated `bpf_fib_lookup`). Mockable; defaults
    /// to a no-op in test builds so unit tests never write the host's sysctls.
    forwarding: Box<dyn ForwardingControl>,
}

/// Default IP-forwarding control: the real sysctl writer in production, a no-op
/// in unit-test builds so no test can write the host's forwarding sysctls.
/// Reject policy operations targeting the engine's own inspect veth pair.
fn ensure_not_internal(interface: &str) -> Result<()> {
    if crate::types::is_internal_interface(interface) {
        anyhow::bail!(
            "Interface {} is reserved for internal use by the policy engine",
            interface
        );
    }
    Ok(())
}

fn default_forwarding_control() -> Box<dyn ForwardingControl> {
    #[cfg(test)]
    return Box::new(crate::server::ip_forwarding::NoopForwardingControl);
    #[cfg(not(test))]
    return Box::new(crate::server::ip_forwarding::DefaultForwardingControl);
}

/// The candidate rule's match data that lives *outside* the `L4Rule` struct:
/// the already-normalized SNI pattern (lowercased, `*.` stripped for suffix
/// matches) and the raw MAC filters. Used by the duplicate-detection helpers to
/// compare against installed rules' SNI / MAC sidecar entries.
struct CandidateMatch<'a> {
    sni: Option<&'a str>,
    src_mac: Option<[u8; 6]>,
    dst_mac: Option<[u8; 6]>,
}

/// The largest generated rule ID.  Rule IDs are 64 bits wide, but are sent to
/// browsers as JSON numbers, which JavaScript rounds above this.
const MAX_GENERATED_RULE_ID: u64 = (1 << 53) - 1;

/// A random rule ID.  Rules of different nodes are shown side by side, and nodes
/// can't ask each other which IDs are free, so IDs are picked from a range large
/// enough that two nodes never pick the same one in practice.
fn random_rule_id() -> Result<u64> {
    loop {
        let mut bytes = [0u8; 8];
        getrandom::getrandom(&mut bytes)
            .map_err(|e| anyhow!("Failed to generate a rule ID: {}", e))?;
        // 0 means "no rule" to the data plane.
        match u64::from_ne_bytes(bytes) & MAX_GENERATED_RULE_ID {
            0 => continue,
            id => return Ok(id),
        }
    }
}

/// Where a rule being installed comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleOrigin {
    /// A request.  All or nothing: any problem rejects the rule, as does an ID
    /// that is already in use.
    New,
    /// Like `New`, but a rule with the same ID is replaced.
    Replace,
    /// The saved state, or a schedule window that opened.  The rule has been
    /// accepted before, so as much of it as possible is installed.  In
    /// particular, a rule for any address saved by a version that installed it
    /// for IPv4 only may not fit next to the IPv6 rules already there, and must
    /// then keep working for IPv4.
    Saved,
}

/// The LPM keys of a rule, in the maps of its address family.
#[derive(Debug, Clone, Copy)]
enum RuleKeys {
    V4(SrcLpmKeyV4, LpmKeyV4),
    V6(SrcLpmKeyV6, LpmKeyV6),
}

impl RuleKeys {
    fn new(ifindex: u32, m: &RuleMatch) -> Result<Self> {
        use ipnetwork::IpNetwork::{V4, V6};
        match (&m.src_net, &m.dst_net) {
            (V4(s), V4(d)) => Ok(Self::V4(
                SrcLpmKeyV4::new(ifindex, s.network(), s.prefix()),
                LpmKeyV4::new(d.network(), d.prefix()),
            )),
            (V6(s), V6(d)) => Ok(Self::V6(
                SrcLpmKeyV6::new(ifindex, s.network(), s.prefix()),
                LpmKeyV6::new(d.network(), d.prefix()),
            )),
            _ => Err(anyhow!(
                "Source and destination must be the same IP version"
            )),
        }
    }

    /// Whether both are the keys of the same map entry.
    fn same_entry(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::V4(s1, d1), Self::V4(s2, d2)) => {
                s1.as_bytes() == s2.as_bytes() && d1.as_bytes() == d2.as_bytes()
            }
            (Self::V6(s1, d1), Self::V6(s2, d2)) => {
                s1.as_bytes() == s2.as_bytes() && d1.as_bytes() == d2.as_bytes()
            }
            _ => false,
        }
    }

    fn family(&self) -> &'static str {
        match self {
            Self::V4(..) => "IPv4",
            Self::V6(..) => "IPv6",
        }
    }
}

impl PolicyService {
    /// Create a new policy service with the given BPF operations implementation.
    ///
    /// Uses an `InMemoryStateStore` — intended for tests only.  Production code
    /// should call [`PolicyService::new_with_state`] and supply a `FileStateStore`.
    #[cfg(test)]
    pub fn new(bpf_ops: Box<dyn BpfOperations>) -> Self {
        use super::state_store::InMemoryStateStore;
        Self::new_with_state(bpf_ops, Box::new(InMemoryStateStore::new()), false, false)
    }

    /// Create a policy service with a known initial load state and storage backend.
    ///
    /// Use this when the BPF manager was already auto-loaded at startup (pins
    /// survived a server restart), so stats queries work immediately without
    /// waiting for the user to trigger an attach.
    pub fn new_with_state(
        bpf_ops: Box<dyn BpfOperations>,
        state_store: Box<dyn StateStore>,
        xdp_loaded: bool,
        tc_loaded: bool,
    ) -> Self {
        let stop_behavior = state_store.load_stop_behavior().unwrap_or_default();
        #[cfg(feature = "ipfix")]
        let flow_export_config = state_store
            .load_flow_export()
            .ok()
            .flatten()
            .unwrap_or_default();
        Self {
            bpf_ops,
            state_store,
            start_time: Instant::now(),
            xdp_loaded,
            tc_loaded,
            has_attachments: false,
            #[cfg(feature = "ipfix")]
            flow_export_config,
            rule_registry: RuleRegistry::new(),
            rule_event_tx: None,
            clock: Box::new(SystemClock),
            stop_behavior,
            timer_tx: None,
            forwarding: default_forwarding_control(),
        }
    }

    /// Borrow the underlying state store (test-only, for asserting persistence).
    #[cfg(test)]
    pub(crate) fn state_store_for_test(&self) -> &dyn StateStore {
        self.state_store.as_ref()
    }

    /// Restore default actions, rules, interface settings, flow export and
    /// attachments from the state store.
    ///
    /// Called once at startup, when this run's BPF maps are empty.  Attaching
    /// comes last: a previous run's programs may still be attached (stop
    /// behavior `preserve-state`, or a crash), and attaching replaces them in
    /// one step, so the new programs must already have their full policy.
    ///
    /// Errors from individual restore operations are logged as warnings and
    /// skipped rather than aborting the whole restore, so a stale entry for a
    /// removed interface does not block loading of valid rules.
    pub fn restore_from_store(&mut self) -> Result<()> {
        let result = self.restore_saved_state();
        // Also after an error: programs on interfaces that are no longer
        // managed must not stay attached.
        self.bpf_ops.finish_takeover();
        result
    }

    fn restore_saved_state(&mut self) -> Result<()> {
        let attachments = self
            .state_store
            .load_attachments()
            .context("restore: failed to load attachments")?;
        let default_actions = self
            .state_store
            .load_default_actions()
            .context("restore: failed to load default actions")?;
        let rules = self
            .state_store
            .load_rules()
            .context("restore: failed to load rules")?;
        let interface_features = self
            .state_store
            .load_interface_features()
            .context("restore: failed to load interface features")?;

        // 1. Per-interface default actions.
        for entry in default_actions {
            let ifindex = match crate::server::graphql::resolve_ifindex(&entry.interface) {
                Ok(i) => i,
                Err(_) => {
                    warn!(
                        "restore: interface '{}' not found; skipping default action",
                        entry.interface
                    );
                    continue;
                }
            };
            if let Err(e) =
                self.set_default_action(entry.action, entry.direction, ifindex, &entry.interface)
            {
                warn!(
                    "restore: failed to set {}/{} default action to {:?}: {:#}",
                    entry.interface, entry.direction, entry.action, e
                );
            }
        }

        // 2. Rules.
        let rule_count = rules.len();
        let mut restored = 0usize;
        for persisted in rules {
            if persisted
                .expires_at
                .is_some_and(|at| at <= self.clock.now_utc())
            {
                info!(
                    "restore: rule {} expired while the daemon was not running",
                    persisted.id
                );
                if let Err(e) = self.state_store.delete_rule(persisted.id) {
                    warn!(
                        "state_store: failed to remove rule {}: {:#}",
                        persisted.id, e
                    );
                }
                continue;
            }
            // Ensure the ID is set so add_rule_inner reuses it.
            let mut params = persisted.params;
            params.id = Some(persisted.id);
            match self.add_rule_unattached(params, RuleOrigin::Saved, persisted.expires_at) {
                Ok(_) => restored += 1,
                Err(e) => warn!(
                    "restore: failed to restore rule {}: {:#} — skipping",
                    persisted.id, e
                ),
            }
        }

        // 3. XDP forwarding and uRPF.
        for features in interface_features {
            if let Err(e) = self.restore_interface_features(&features) {
                warn!(
                    "restore: failed to restore forwarding and uRPF settings of {}: {:#} — skipping",
                    features.interface, e
                );
            }
        }

        // 4. Flow export: the configuration is loaded already, but the new
        // programs only record flows once told to.
        #[cfg(feature = "ipfix")]
        if self.flow_export_config.enabled {
            if let Err(e) = self.set_flow_cache_enabled(true) {
                warn!("restore: failed to enable flow export: {:#}", e);
            }
        }

        // 5. Attachments: from here on the restored policy is enforced.
        for attachment in attachments {
            let result = match attachment.direction {
                Direction::Ingress => {
                    let mode = attachment.mode.unwrap_or(XdpMode::Generic);
                    self.attach_ingress(&attachment.interface, mode)
                }
                Direction::Egress => self.attach_tc(&attachment.interface),
            };
            if let Err(e) = result {
                warn!(
                    "restore: failed to re-attach {} on {}: {:#} — skipping",
                    attachment.direction, attachment.interface, e
                );
            }
        }
        info!(
            "restore_from_store: restored {}/{} rules",
            restored, rule_count
        );
        Ok(())
    }

    /// Attach a rule lifecycle event broadcast sender.
    ///
    /// Called once at startup in `http.rs` after the broadcast channel has been
    /// created.  `PolicyService` will emit events on this channel whenever a
    /// managed rule changes state.
    pub fn with_rule_event_sender(mut self, tx: broadcast::Sender<RuleLifecycleEvent>) -> Self {
        self.rule_event_tx = Some(tx);
        self
    }

    /// Wire up the background timer task command sender.
    pub fn with_timer_sender(mut self, tx: tokio::sync::mpsc::UnboundedSender<QueueCmd>) -> Self {
        self.timer_tx = Some(tx);
        self
    }

    /// Fire-and-forget: ask the background timer task to schedule a wakeup for
    /// `rule_id` at `at`.  The channel is unbounded: a restore can queue any number
    /// of timers before the task starts, and a rule without one never ends.
    fn send_timer_insert(&self, rule_id: u64, at: tokio::time::Instant) {
        if let Some(ref tx) = self.timer_tx {
            if let Err(e) = tx.send(QueueCmd::Insert { rule_id, at }) {
                warn!(
                    "timer_tx: failed to send Insert for rule {}: {}",
                    rule_id, e
                );
            }
        }
    }

    /// Fire-and-forget: ask the background timer task to cancel the timer for
    /// `rule_id`.
    fn send_timer_remove(&self, rule_id: u64) {
        if let Some(ref tx) = self.timer_tx {
            if let Err(e) = tx.send(QueueCmd::Remove { rule_id }) {
                warn!(
                    "timer_tx: failed to send Remove for rule {}: {}",
                    rule_id, e
                );
            }
        }
    }

    /// Replace the clock source (for testing).
    #[cfg(test)]
    pub fn with_clock(mut self, clock: Box<dyn ClockSource>) -> Self {
        self.clock = clock;
        self
    }

    /// Replace the IP-forwarding control (for testing).
    #[cfg(test)]
    pub fn with_forwarding(mut self, forwarding: Box<dyn ForwardingControl>) -> Self {
        self.forwarding = forwarding;
        self
    }

    pub fn get_stop_behavior(&self) -> StopBehavior {
        self.stop_behavior
    }

    pub fn set_stop_behavior(&mut self, behavior: StopBehavior) -> anyhow::Result<()> {
        self.state_store.save_stop_behavior(behavior)?;
        self.stop_behavior = behavior;
        info!("Stop behavior set to: {}", behavior);
        Ok(())
    }

    /// Called at daemon shutdown. If stop_behavior is ClearState, detaches all
    /// BPF programs and removes pinned maps so no enforcement runs while the
    /// daemon is down.
    pub fn perform_stop_cleanup(&mut self) {
        match self.stop_behavior {
            StopBehavior::ClearState => {
                info!("Stop behavior is clear-state: detaching BPF programs and removing pins");
                self.bpf_ops.clear_bpf_state();
            }
            StopBehavior::PreserveState => {
                debug!("Stop behavior is preserve-state: leaving BPF programs attached");
            }
        }
    }

    /// Get server status
    pub fn get_status(&self) -> ServerStatus {
        let interfaces = self.bpf_ops.get_attached_interfaces();
        ServerStatus {
            running: true,
            // Include the build fingerprint (git sha + build time, from
            // build.rs) so a running instance can be matched to its source.
            version: format!("{} ({})", env!("CARGO_PKG_VERSION"), env!("PE_BUILD_INFO")),
            uptime_secs: self.start_time.elapsed().as_secs(),
            program_attached: !interfaces.is_empty(),
        }
    }

    /// Whether the XDP (ingress) skeleton has been loaded.
    pub fn is_xdp_loaded(&self) -> bool {
        self.xdp_loaded
    }

    /// Whether the TC (egress) skeleton has been loaded.
    pub fn is_tc_loaded(&self) -> bool {
        self.tc_loaded
    }

    /// Whether both BPF skeletons have been loaded.
    pub fn is_programs_loaded(&self) -> bool {
        self.xdp_loaded && self.tc_loaded
    }

    /// Whether the skeleton for the given direction has been loaded.
    pub fn is_direction_loaded(&self, direction: Direction) -> bool {
        match direction {
            Direction::Ingress => self.xdp_loaded,
            Direction::Egress => self.tc_loaded,
        }
    }

    /// Ensure the XDP (ingress) skeleton is loaded.
    ///
    /// `load_programs()` always loads both XDP and TC atomically, so on
    /// success both flags are set.  Callers that only need ingress can use
    /// this instead of `ensure_programs_loaded()` so that a TC load failure
    /// does not block purely ingress operations on retry.
    fn ensure_xdp_loaded(&mut self) -> Result<()> {
        if !self.xdp_loaded {
            self.bpf_ops.load_programs()?;
            self.xdp_loaded = true;
            self.tc_loaded = true;
        }
        Ok(())
    }

    /// Ensure the TC (egress) skeleton is loaded.
    fn ensure_tc_loaded(&mut self) -> Result<()> {
        if !self.tc_loaded {
            self.bpf_ops.load_programs()?;
            self.xdp_loaded = true;
            self.tc_loaded = true;
        }
        Ok(())
    }

    /// Ensure both BPF skeletons are loaded.
    pub fn ensure_programs_loaded(&mut self) -> Result<()> {
        self.ensure_xdp_loaded()?;
        self.ensure_tc_loaded()
    }

    /// Ensure the skeleton for the given direction is loaded.
    fn ensure_direction_loaded(&mut self, direction: Direction) -> Result<()> {
        match direction {
            Direction::Ingress => self.ensure_xdp_loaded(),
            Direction::Egress => self.ensure_tc_loaded(),
        }
    }

    /// Get all attached interfaces
    pub fn get_interfaces(&self) -> Vec<InterfaceAttachment> {
        self.bpf_ops.get_attached_interfaces()
    }

    /// Attach ingress program to an interface with automatic mode selection
    pub fn attach_ingress_auto(&mut self, interface: &str) -> Result<OperationResult> {
        ensure_not_internal(interface)?;
        self.ensure_xdp_loaded()?;

        let modes_to_try = [
            (XdpMode::Offload, "offload"),
            (XdpMode::Native, "native"),
            (XdpMode::Generic, "generic"),
        ];

        let mut last_error = String::new();
        for (mode, mode_name) in modes_to_try {
            match self.bpf_ops.attach_ingress(interface, mode) {
                Ok(()) => {
                    self.has_attachments = true;
                    if let Err(e) =
                        self.state_store
                            .save_attachment(interface, Direction::Ingress, Some(mode))
                    {
                        warn!(
                            "state_store: failed to persist ingress attachment for {}: {:#}",
                            interface, e
                        );
                    }
                    info!(
                        "Attached ingress to {} in {} mode (auto-selected)",
                        interface, mode_name
                    );
                    return Ok(OperationResult::success(format!(
                        "Attached ingress program to {} in {} mode (auto-selected)",
                        interface, mode_name
                    )));
                }
                Err(e) => {
                    debug!(
                        "Failed to attach ingress in {} mode: {}, trying next...",
                        mode_name, e
                    );
                    last_error = e.to_string();
                }
            }
        }

        Err(anyhow!(
            "Failed to attach ingress in any mode. Last error: {}",
            last_error
        ))
    }

    /// Attach ingress program to an interface with specific mode
    pub fn attach_ingress(&mut self, interface: &str, mode: XdpMode) -> Result<OperationResult> {
        ensure_not_internal(interface)?;
        self.ensure_xdp_loaded()?;

        self.bpf_ops
            .attach_ingress(interface, mode)
            .context("Failed to attach ingress")?;

        self.has_attachments = true;

        if let Err(e) = self
            .state_store
            .save_attachment(interface, Direction::Ingress, Some(mode))
        {
            warn!(
                "state_store: failed to persist ingress attachment for {}: {:#}",
                interface, e
            );
        }

        let mode_name = match mode {
            XdpMode::Unspec => "unspec",
            XdpMode::Native => "native",
            XdpMode::Generic => "generic",
            XdpMode::Offload => "offload",
        };

        info!("Attached ingress to {} in {:?} mode", interface, mode);

        Ok(OperationResult::success(format!(
            "Attached ingress program to {} in {} mode",
            interface, mode_name
        )))
    }

    /// Clear interface stats and per-rule stats for all rules scoped to this interface+direction.
    /// Failures are non-fatal — logged as warnings so a stat-clear hiccup cannot abort a detach.
    fn clear_stats_on_detach(&mut self, ifindex: u32, direction: Direction) {
        if let Err(e) = self.bpf_ops.clear_interface_stats(ifindex, direction) {
            warn!(
                "Failed to clear {} interface stats for ifindex {}: {:#}",
                direction, ifindex, e
            );
        }
        let v4_rules = self
            .bpf_ops
            .list_policy_rules_v4(direction)
            .unwrap_or_default();
        let v6_rules = self
            .bpf_ops
            .list_policy_rules_v6(direction)
            .unwrap_or_default();
        for (src_key, _, rule) in v4_rules {
            if src_key.ifindex == ifindex {
                let rule_id = rule.rule_id;
                if let Err(e) = self.bpf_ops.clear_rule_stats(rule_id, direction) {
                    warn!("Failed to clear rule {} stats: {:#}", rule_id, e);
                }
            }
        }
        for (src_key, _, rule) in v6_rules {
            if src_key.ifindex == ifindex {
                let rule_id = rule.rule_id;
                if let Err(e) = self.bpf_ops.clear_rule_stats(rule_id, direction) {
                    warn!("Failed to clear rule {} stats: {:#}", rule_id, e);
                }
            }
        }
    }

    /// Detach ingress program from an interface
    pub fn detach_ingress(&mut self, interface: &str) -> Result<OperationResult> {
        // Snapshot attached interfaces before detach to obtain ifindex and compute has_attachments.
        let attached = self.bpf_ops.get_attached_interfaces();
        let ifindex = attached
            .iter()
            .find(|a| a.interface == interface && a.direction == "ingress")
            .map(|a| a.ifindex as u32);

        self.bpf_ops
            .detach_ingress(interface)
            .context("Failed to detach ingress")?;

        // Compute whether any attachments remain without a second syscall.
        self.has_attachments = attached
            .iter()
            .any(|a| !(a.interface == interface && a.direction == "ingress"));

        if let Err(e) = self
            .state_store
            .delete_attachment(interface, Direction::Ingress)
        {
            warn!(
                "state_store: failed to remove ingress attachment for {}: {:#}",
                interface, e
            );
        }

        if let Some(ifindex) = ifindex {
            self.clear_stats_on_detach(ifindex, Direction::Ingress);
        }

        info!("Detached ingress from {}", interface);

        Ok(OperationResult::success(format!(
            "Detached ingress program from {}",
            interface
        )))
    }

    /// Attach egress program to an interface
    pub fn attach_tc(&mut self, interface: &str) -> Result<OperationResult> {
        ensure_not_internal(interface)?;
        self.ensure_tc_loaded()?;

        self.bpf_ops
            .attach_tc(interface)
            .context("Failed to attach egress")?;

        self.has_attachments = true;

        if let Err(e) = self
            .state_store
            .save_attachment(interface, Direction::Egress, None)
        {
            warn!(
                "state_store: failed to persist egress attachment for {}: {:#}",
                interface, e
            );
        }

        info!("Attached egress to {}", interface);

        Ok(OperationResult::success(format!(
            "Attached egress program to {}",
            interface
        )))
    }

    /// Detach egress program from an interface
    pub fn detach_tc(&mut self, interface: &str) -> Result<OperationResult> {
        // Snapshot attached interfaces before detach to obtain ifindex and compute has_attachments.
        let attached = self.bpf_ops.get_attached_interfaces();
        let ifindex = attached
            .iter()
            .find(|a| a.interface == interface && a.direction == "egress")
            .map(|a| a.ifindex as u32);

        self.bpf_ops
            .detach_tc(interface)
            .context("Failed to detach egress")?;

        // Compute whether any attachments remain without a second syscall.
        self.has_attachments = attached
            .iter()
            .any(|a| !(a.interface == interface && a.direction == "egress"));

        if let Err(e) = self
            .state_store
            .delete_attachment(interface, Direction::Egress)
        {
            warn!(
                "state_store: failed to remove egress attachment for {}: {:#}",
                interface, e
            );
        }

        if let Some(ifindex) = ifindex {
            self.clear_stats_on_detach(ifindex, Direction::Egress);
        }

        info!("Detached egress from {}", interface);

        Ok(OperationResult::success(format!(
            "Detached egress program from {}",
            interface
        )))
    }

    /// Detach all programs (both ingress and egress)
    pub fn detach_all(&mut self) -> Result<OperationResult> {
        let interfaces = self.bpf_ops.get_attached_interfaces();
        let mut count = 0;

        for iface in &interfaces {
            let ifindex = iface.ifindex as u32;
            match iface.direction.as_str() {
                "egress" => {
                    if self.bpf_ops.detach_tc(&iface.interface).is_ok() {
                        count += 1;
                        self.clear_stats_on_detach(ifindex, Direction::Egress);
                        if let Err(e) = self
                            .state_store
                            .delete_attachment(&iface.interface, Direction::Egress)
                        {
                            warn!(
                                "state_store: failed to remove egress attachment for {}: {:#}",
                                iface.interface, e
                            );
                        }
                    }
                }
                _ => {
                    if self.bpf_ops.detach_ingress(&iface.interface).is_ok() {
                        count += 1;
                        self.clear_stats_on_detach(ifindex, Direction::Ingress);
                        if let Err(e) = self
                            .state_store
                            .delete_attachment(&iface.interface, Direction::Ingress)
                        {
                            warn!(
                                "state_store: failed to remove ingress attachment for {}: {:#}",
                                iface.interface, e
                            );
                        }
                    }
                }
            }
        }

        // Refresh cache — check if external attachments remain
        self.has_attachments = !self.bpf_ops.get_attached_interfaces().is_empty();

        info!("Detached {} program(s)", count);

        Ok(OperationResult::success(format!(
            "Detached {} program(s)",
            count
        )))
    }

    /// Get global statistics for an interface
    pub fn get_global_stats(&mut self, ifindex: u32, direction: Direction) -> Result<GlobalStats> {
        self.ensure_direction_loaded(direction)?;
        self.bpf_ops.get_global_stats(ifindex, direction)
    }

    /// Get per-protocol packet/byte stats (256 entries, summed across CPUs)
    pub fn get_proto_stats(
        &mut self,
        direction: Direction,
    ) -> Result<Vec<crate::types::ProtoStats>> {
        self.ensure_direction_loaded(direction)?;
        self.bpf_ops.get_proto_stats(direction)
    }

    /// Get L3 protocol stats (4 buckets: IPv4/IPv6/ARP/Other)
    pub fn get_l3_stats(&mut self, direction: Direction) -> Result<Vec<crate::types::ProtoStats>> {
        self.ensure_direction_loaded(direction)?;
        self.bpf_ops.get_l3_stats(direction)
    }

    /// Get per-QUIC-version stats (ingress only; egress returns empty vec)
    pub fn get_quic_stats(&mut self, direction: Direction) -> Result<Vec<(String, u64, u64)>> {
        if direction == Direction::Ingress {
            self.ensure_direction_loaded(direction)?;
        }
        self.bpf_ops.get_quic_stats(direction)
    }

    /// Get ethertype statistics for an interface
    pub fn get_ethertype_stats(
        &mut self,
        ifindex: u32,
        direction: Direction,
    ) -> Result<Vec<EthertypeStats>> {
        if direction == Direction::Egress {
            return Ok(vec![]);
        }
        self.ensure_xdp_loaded()?;
        self.bpf_ops.get_ethertype_stats(ifindex, direction)
    }

    /// Get non-IP sender statistics for an interface (ingress only).
    pub fn get_nonip_senders(&mut self, ifindex: u32) -> Result<Vec<NonIpSenderEntry>> {
        self.ensure_xdp_loaded()?;
        self.bpf_ops.get_nonip_senders(ifindex)
    }

    /// Get statistics for a specific rule
    pub fn get_rule_stats(
        &mut self,
        rule_id: u64,
        direction: Direction,
    ) -> Result<Option<RuleStatsOutput>> {
        self.ensure_direction_loaded(direction)?;

        let stats = self.bpf_ops.get_rule_stats(rule_id, direction)?;
        Ok(stats.map(|s| RuleStatsOutput {
            packets: s.packets,
            bytes: s.bytes,
            last_seen_ns: s.last_seen_ns,
        }))
    }

    /// List all policy rules (IPv4 and IPv6)
    pub fn list_rules(&mut self, direction: Direction) -> Result<LpmRuleLists> {
        self.ensure_direction_loaded(direction)?;

        let v4_rules = self.bpf_ops.list_policy_rules_v4(direction)?;
        let v6_rules = self.bpf_ops.list_policy_rules_v6(direction)?;

        Ok((v4_rules, v6_rules))
    }

    /// Check if a program is attached for the specific direction requested.
    ///
    /// Always queries the system so that attachments made (or removed) in previous
    /// server sessions are correctly detected.
    fn check_attachments(&mut self, direction: Direction) -> Result<()> {
        let dir_name = match direction {
            Direction::Ingress => "ingress",
            Direction::Egress => "egress",
        };

        let interfaces = self.bpf_ops.get_attached_interfaces();
        self.has_attachments = !interfaces.is_empty();

        let has_direction = interfaces.iter().any(|a| a.direction == dir_name);
        if !has_direction {
            let mutation = match direction {
                Direction::Ingress => "attachIngress",
                Direction::Egress => "attachEgress",
            };
            return Err(anyhow!(
                "No {} programs attached. Use {} first.",
                dir_name,
                mutation
            ));
        }
        Ok(())
    }

    /// Add a policy rule.  Fails if its ID is already in use.
    pub fn add_rule(&mut self, params: AddRuleParams) -> Result<OperationResult> {
        self.check_attachments(params.direction)?;
        self.add_rule_unattached(params, RuleOrigin::New, None)
    }

    /// Add a policy rule in place of the one with the same ID, if there is one.
    /// If adding it fails, the old rule stays.
    pub fn replace_rule(&mut self, params: AddRuleParams) -> Result<OperationResult> {
        self.check_attachments(params.direction)?;
        self.add_rule_unattached(params, RuleOrigin::Replace, None)
    }

    /// [`Self::add_rule`] without requiring an attached program, for restoring
    /// rules before the programs are attached.  `expires_at` is the end of a
    /// saved TTL rule; without it, the rule's full time starts now.
    fn add_rule_unattached(
        &mut self,
        params: AddRuleParams,
        origin: RuleOrigin,
        expires_at: Option<DateTime<Utc>>,
    ) -> Result<OperationResult> {
        let direction = params.direction;
        let num_actions = params.actions.len();
        let rule_id = self.add_rule_with_lifecycle(params, origin, expires_at)?;

        // The rule is now live in the BPF maps; drop any cached policy verdicts
        // for this direction so existing flows re-evaluate against the new rule.
        self.invalidate_flow_verdicts(direction);

        Ok(OperationResult::success(format!(
            "Added rule {} with {} action(s)",
            rule_id, num_actions
        )))
    }

    /// Add a rule and, if it has a TTL or a schedule, register it and set its
    /// timer.  Returns its ID.  The caller must flush the cached flow verdicts.
    fn add_rule_with_lifecycle(
        &mut self,
        params: AddRuleParams,
        origin: RuleOrigin,
        expires_at: Option<DateTime<Utc>>,
    ) -> Result<u64> {
        // Validate lifecycle params up-front.
        if params.expires_after_secs.is_some() && params.schedule.is_some() {
            return Err(anyhow!(
                "expires_after_secs and schedule are mutually exclusive"
            ));
        }

        self.ensure_direction_loaded(params.direction)?;

        let direction = params.direction;
        let lifecycle = self.build_lifecycle(&params, expires_at);
        let expires_at = match &lifecycle {
            Some(RuleLifecycleKind::Ttl { expires_at }) => Some(*expires_at),
            _ => None,
        };

        let same_id = match params.id {
            Some(id) if origin != RuleOrigin::Saved => {
                self.rule_direction(id)?.map(|direction| (id, direction))
            }
            _ => None,
        };
        let replaced = match same_id {
            Some((id, _)) if origin == RuleOrigin::New => {
                return Err(anyhow!("Rule ID {} is already in use on this node", id));
            }
            Some((id, direction)) => Some((direction, self.installed_entries(id, direction)?)),
            None => None,
        };

        let rule_id = self.add_rule_inner(params.clone(), origin, expires_at)?;
        if let Some((old_direction, old)) = replaced {
            self.drop_replaced_rule(rule_id, old_direction, &old, &params);
        }
        // Keep the id add_rule_inner assigned: the scheduler re-adds these
        // params on each window open, and must install under the same id that
        // the registry (and deactivation) knows the rule by.
        let mut params = params;
        params.id = Some(rule_id);

        // Register the rule if it has a lifecycle constraint.
        if let Some(lk) = lifecycle {
            let now_utc = self.clock.now_utc();
            let initially_in_window = match &lk {
                RuleLifecycleKind::Ttl { .. } => true,
                RuleLifecycleKind::Scheduled { schedule } => is_in_schedule(schedule, now_utc),
            };

            let initial_state = if initially_in_window {
                RuleState::Active
            } else {
                // Rule was installed by add_rule_inner above but the window is
                // currently closed — remove it from BPF maps immediately.
                if let Err(e) = self.delete_rule_by_id(rule_id, direction) {
                    warn!(
                        "add_rule: failed to remove out-of-window rule {}: {}",
                        rule_id, e
                    );
                }
                RuleState::Inactive
            };

            let event_type = if initial_state == RuleState::Active {
                "activated"
            } else {
                "added"
            };

            // Compute the timer instant for the background timer task.
            let timer_at: Option<tokio::time::Instant> = match &lk {
                RuleLifecycleKind::Ttl { expires_at } => {
                    // Never longer than the rule's full time: a machine without
                    // a battery-backed clock can boot with one that is far
                    // behind.
                    let full = u64::from(params.expires_after_secs.unwrap_or_default());
                    let dur = (*expires_at - now_utc)
                        .to_std()
                        .unwrap_or_default()
                        .min(std::time::Duration::from_secs(full));
                    Some(tokio::time::Instant::now() + dur)
                }
                RuleLifecycleKind::Scheduled { schedule } => {
                    use super::rule_registry::next_schedule_transition;
                    next_schedule_transition(schedule, now_utc).map(|t| {
                        let dur = (t - now_utc).to_std().unwrap_or_default();
                        tokio::time::Instant::now() + dur
                    })
                }
            };

            self.rule_registry.register(ManagedRule {
                rule_id,
                params,
                direction,
                lifecycle: lk,
                state: initial_state,
            });

            if let Some(at) = timer_at {
                self.send_timer_insert(rule_id, at);
            }

            self.emit_rule_event(event_type, rule_id, direction, None);
        } else {
            // Permanent rule: always immediately active.
            self.emit_rule_event("activated", rule_id, direction, None);
        }

        Ok(rule_id)
    }

    /// The direction of the rule with this ID, or `None` if the ID is free.
    ///
    /// All rules are saved, including those that are not in the maps: scheduled
    /// rules outside their window, and rules that could not be restored.
    fn rule_direction(&self, rule_id: u64) -> Result<Option<Direction>> {
        match self.rule_registry.get(rule_id) {
            Some(managed) => Ok(Some(managed.direction)),
            None => self.state_store.rule_direction(rule_id),
        }
    }

    /// The entries of a rule in the BPF maps, both copies of a rule for any
    /// address included.
    fn installed_entries(&self, rule_id: u64, direction: Direction) -> Result<LpmRuleLists> {
        let mut v4 = self.bpf_ops.list_policy_rules_v4(direction)?;
        let mut v6 = self.bpf_ops.list_policy_rules_v6(direction)?;
        v4.retain(|(_, _, rule)| rule.rule_id == rule_id);
        v6.retain(|(_, _, rule)| rule.rule_id == rule_id);
        Ok((v4, v6))
    }

    /// Drop what is left of a rule now that `new` has been added under its ID:
    /// its timer, which would remove the new rule too, and its map entries `old`,
    /// which would stay without it.
    fn drop_replaced_rule(
        &mut self,
        rule_id: u64,
        direction: Direction,
        old: &LpmRuleLists,
        new: &AddRuleParams,
    ) {
        if self.rule_registry.remove(rule_id).is_some() {
            self.send_timer_remove(rule_id);
        }
        if direction != new.direction {
            if let Err(e) = self.delete_rule_copies(rule_id, old, direction) {
                warn!("Failed to remove replaced rule {}: {:#}", rule_id, e);
            }
            self.invalidate_flow_verdicts(direction);
            return;
        }

        let new_keys: Vec<RuleKeys> = parse_rule_match(new)
            .unwrap_or_default()
            .iter()
            .filter_map(|m| RuleKeys::new(new.ifindex, m).ok())
            .collect();
        let old_v4 = old.0.iter().map(|(s, d, r)| (RuleKeys::V4(*s, *d), r));
        let old_v6 = old.1.iter().map(|(s, d, r)| (RuleKeys::V6(*s, *d), r));
        let (mut had_sni, mut had_mac) = (false, false);
        for (keys, rule) in old_v4.chain(old_v6) {
            had_sni |= rule.sni_match_type != SNI_MATCH_NONE;
            had_mac |= rule.mac_match_flags != 0;
            // Under the same keys, the new rule has overwritten the old one.
            if new_keys.iter().any(|k| k.same_entry(&keys)) {
                continue;
            }
            if let Err(e) = self.remove_rule_copy(&keys, rule_id, direction) {
                warn!("Failed to remove replaced rule {}: {:#}", rule_id, e);
            }
        }
        if had_sni && new.sni.is_none() {
            let _ = self.bpf_ops.delete_sni_rule(rule_id, direction);
        }
        if had_mac && new.src_mac.is_none() && new.dst_mac.is_none() {
            let _ = self.bpf_ops.delete_mac_rule(rule_id, direction);
        }
    }

    /// Build a [`RuleLifecycleKind`] from the optional TTL / schedule fields of
    /// `params`.  Returns `None` for permanent rules.  `expires_at`: see
    /// [`Self::add_rule_unattached`].
    fn build_lifecycle(
        &self,
        params: &AddRuleParams,
        expires_at: Option<DateTime<Utc>>,
    ) -> Option<RuleLifecycleKind> {
        if let Some(secs) = params.expires_after_secs {
            let expires_at = expires_at.unwrap_or_else(|| {
                self.clock.now_utc() + chrono::Duration::seconds(i64::from(secs))
            });
            Some(RuleLifecycleKind::Ttl { expires_at })
        } else {
            params
                .schedule
                .as_ref()
                .map(|sched| RuleLifecycleKind::Scheduled {
                    schedule: sched.to_rule_schedule(),
                })
        }
    }

    /// Remove a rule from the BPF maps by ID, both copies of a rule for any
    /// address included.  Returns whether it was installed.  Does NOT touch the
    /// registry or the saved copy: a scheduled rule outside its window must
    /// still exist after a restart.
    fn delete_rule_by_id(&mut self, rule_id: u64, direction: Direction) -> Result<bool> {
        let entries = self.installed_entries(rule_id, direction)?;
        self.delete_rule_copies(rule_id, &entries, direction)
    }

    /// Remove a rule given its entries in the BPF maps, see
    /// [`Self::delete_rule_by_id`].
    fn delete_rule_copies(
        &mut self,
        rule_id: u64,
        (v4, v6): &LpmRuleLists,
        direction: Direction,
    ) -> Result<bool> {
        for (src_key, dst_key, _) in v4 {
            self.bpf_ops
                .delete_policy_rule_v4(src_key, dst_key, rule_id, direction)?;
        }
        for (src_key, dst_key, _) in v6 {
            self.bpf_ops
                .delete_policy_rule_v6(src_key, dst_key, rule_id, direction)?;
        }
        let v4_rule = v4.first().map(|(_, _, rule)| rule);
        let Some(rule) = v4_rule.or(v6.first().map(|(_, _, rule)| rule)) else {
            return Ok(false);
        };
        if rule.sni_match_type != SNI_MATCH_NONE {
            let _ = self.bpf_ops.delete_sni_rule(rule_id, direction);
        }
        if rule.mac_match_flags != 0 {
            let _ = self.bpf_ops.delete_mac_rule(rule_id, direction);
        }
        if let Err(e) = self.bpf_ops.clear_rule_stats(rule_id, direction) {
            warn!("Failed to clear rule {} stats on delete: {:#}", rule_id, e);
        }
        Ok(true)
    }

    /// Drop every other trace of a deleted rule: the saved copy, so that it does
    /// not reappear after a restart, its registry entry, and its timer.  Returns
    /// whether it was registered.
    fn forget_rule(&mut self, rule_id: u64) -> bool {
        if let Err(e) = self.state_store.delete_rule(rule_id) {
            warn!("state_store: failed to remove rule {}: {:#}", rule_id, e);
        }
        let registered = self.rule_registry.remove(rule_id).is_some();
        self.send_timer_remove(rule_id);
        registered
    }

    /// Emit a rule lifecycle event on the broadcast channel (no-op if no sender
    /// has been wired up, which is the case in tests that don't need events).
    fn emit_rule_event(
        &self,
        event_type: &str,
        rule_id: u64,
        direction: Direction,
        reason: Option<String>,
    ) {
        if let Some(ref tx) = self.rule_event_tx {
            let dir_str = match direction {
                Direction::Ingress => "INGRESS",
                Direction::Egress => "EGRESS",
            };
            let ev = RuleLifecycleEvent::new(event_type, rule_id, dir_str, reason);
            let _ = tx.send(ev);
        }
    }

    /// Handle a timer expiry fired by the background timer task.
    ///
    /// - **TTL rule**: removes the rule from the registry; if it was `Active`,
    ///   also removes it from the BPF maps.  Emits an `"expired"` event.
    ///   Returns `None` (no reschedule needed).
    ///
    /// - **Scheduled rule**: performs the appropriate state transition
    ///   (Active → deactivate, Inactive → activate) then computes the next
    ///   schedule transition and returns `Some(Instant)` so the background
    ///   task can re-insert the rule into the queue.
    ///
    /// - **Unknown rule_id** (already deleted): returns `None` silently.
    pub fn handle_timer_expiry(&mut self, rule_id: u64) -> Option<tokio::time::Instant> {
        match self.rule_registry.get(rule_id)?.lifecycle.clone() {
            RuleLifecycleKind::Ttl { .. } => {
                // Remove from registry.
                if let Some(managed) = self.rule_registry.remove(rule_id) {
                    let direction = managed.direction;
                    if managed.state == RuleState::Active {
                        if let Err(e) = self.delete_rule_by_id(rule_id, direction) {
                            warn!(
                                "handle_timer_expiry: failed to remove expired rule {}: {}",
                                rule_id, e
                            );
                        }
                        self.invalidate_flow_verdicts(direction);
                    }
                    if let Err(e) = self.state_store.delete_rule(rule_id) {
                        warn!("state_store: failed to remove rule {}: {:#}", rule_id, e);
                    }
                    self.emit_rule_event(
                        "expired",
                        rule_id,
                        direction,
                        Some("ttl_expired".to_string()),
                    );
                }
                None
            }
            RuleLifecycleKind::Scheduled { schedule } => {
                let managed = self.rule_registry.get(rule_id).unwrap();
                let current_state = managed.state.clone();
                let direction = managed.direction;
                let params = managed.params.clone();

                let now_utc = self.clock.now_utc();

                match current_state {
                    RuleState::Active => {
                        // Window just closed — deactivate.
                        match self.delete_rule_by_id(rule_id, direction) {
                            Ok(_) => {
                                if let Some(m) = self.rule_registry.get_mut(rule_id) {
                                    m.state = RuleState::Inactive;
                                }
                                self.invalidate_flow_verdicts(direction);
                                self.emit_rule_event(
                                    "deactivated",
                                    rule_id,
                                    direction,
                                    Some("schedule_window_end".to_string()),
                                );
                            }
                            Err(e) => {
                                warn!(
                                    "handle_timer_expiry: failed to deactivate rule {}: {}",
                                    rule_id, e
                                );
                            }
                        }
                    }
                    RuleState::Inactive => {
                        // Window just opened — activate.
                        match self.add_rule_inner(params, RuleOrigin::Saved, None) {
                            Ok(_) => {
                                if let Some(m) = self.rule_registry.get_mut(rule_id) {
                                    m.state = RuleState::Active;
                                }
                                self.invalidate_flow_verdicts(direction);
                                self.emit_rule_event(
                                    "activated",
                                    rule_id,
                                    direction,
                                    Some("schedule_window_start".to_string()),
                                );
                            }
                            Err(e) => {
                                warn!(
                                    "handle_timer_expiry: failed to activate rule {}: {}",
                                    rule_id, e
                                );
                            }
                        }
                    }
                }

                // Compute next transition and return the instant for rescheduling.
                use super::rule_registry::next_schedule_transition;
                next_schedule_transition(&schedule, now_utc).map(|t| {
                    let dur = (t - now_utc).to_std().unwrap_or_default();
                    tokio::time::Instant::now() + dur
                })
            }
        }
    }

    /// Return a snapshot of all rules currently tracked by the registry.
    pub fn list_managed_rules(&self) -> Vec<&ManagedRule> {
        self.rule_registry.list().collect()
    }

    /// Add multiple policy rules in a batch, checking attachments and programs once.
    ///
    /// All rules in a batch must share the same direction.  Each comes with its
    /// origin, [`RuleOrigin::New`] or [`RuleOrigin::Replace`].
    pub fn add_rules_batch(
        &mut self,
        rules: Vec<(AddRuleParams, RuleOrigin)>,
        direction: Direction,
    ) -> Vec<RuleBatchResult> {
        let mut results = Vec::with_capacity(rules.len());

        // Check attachments once for the entire batch
        if let Err(e) = self.check_attachments(direction) {
            for (i, (params, _)) in rules.iter().enumerate() {
                results.push(RuleBatchResult {
                    index: i,
                    rule_id: params.id,
                    success: false,
                    error: Some(e.to_string()),
                });
            }
            return results;
        }

        // Ensure the direction-appropriate skeleton is loaded once for the entire batch
        if let Err(e) = self.ensure_direction_loaded(direction) {
            for (i, (params, _)) in rules.iter().enumerate() {
                results.push(RuleBatchResult {
                    index: i,
                    rule_id: params.id,
                    success: false,
                    error: Some(e.to_string()),
                });
            }
            return results;
        }

        for (i, (params, origin)) in rules.into_iter().enumerate() {
            match self.add_rule_with_lifecycle(params, origin, None) {
                Ok(rule_id) => {
                    results.push(RuleBatchResult {
                        index: i,
                        rule_id: Some(rule_id),
                        success: true,
                        error: None,
                    });
                }
                Err(e) => {
                    results.push(RuleBatchResult {
                        index: i,
                        rule_id: None,
                        success: false,
                        error: Some(format!("{}", e)),
                    });
                }
            }
        }

        // Flush the verdict cache once for the whole batch (rather than per rule
        // in the loop above) so existing flows re-evaluate against the new
        // rules without paying the sweep cost on every inserted rule.
        if results.iter().any(|r| r.success) {
            self.invalidate_flow_verdicts(direction);
        }

        results
    }

    /// Inner add_rule logic — skips attachment and program checks (caller must ensure).
    /// `expires_at` is only saved with the rule.
    fn add_rule_inner(
        &mut self,
        params: AddRuleParams,
        origin: RuleOrigin,
        expires_at: Option<DateTime<Utc>>,
    ) -> Result<u64> {
        // Validate actions
        if params.actions.is_empty() {
            return Err(anyhow!("At least one action must be specified"));
        }

        // Validate MAC filters: all-zeros MAC with flag set is confusing (use None instead)
        if params.src_mac == Some([0u8; 6]) {
            return Err(anyhow!(
                "src_mac all-zeros is a wildcard — omit the field instead of passing 00:00:00:00:00:00"
            ));
        }
        if params.dst_mac == Some([0u8; 6]) {
            return Err(anyhow!(
                "dst_mac all-zeros is a wildcard — omit the field instead of passing 00:00:00:00:00:00"
            ));
        }

        let rule_id = match params.id {
            Some(0) if origin != RuleOrigin::Saved => {
                return Err(anyhow!("Rule ID 0 is reserved"));
            }
            Some(id) => id,
            None => loop {
                let id = random_rule_id()?;
                if self.rule_direction(id)?.is_none() {
                    break id;
                }
            },
        };

        // One entry per address family the rule applies to.
        let matches = parse_rule_match(&params)?;
        let sni_config = matches[0].sni.clone();
        let protocol = Protocol::new(matches[0].protocol);

        // SNI matching applies to either TCP (TLS handshake, parsed in-kernel
        // by the SNI tail call) or UDP (QUIC Initial, decrypted in userspace by
        // the QUIC inspector).  Anything else has no SNI semantics.
        if sni_config.is_some()
            && *protocol != libc::IPPROTO_TCP as u8
            && *protocol != libc::IPPROTO_UDP as u8
        {
            return Err(anyhow!(
                "SNI matching requires TCP or UDP protocol (got {})",
                protocol
            ));
        }

        // QUIC version filter only makes sense for UDP or any protocol
        if params.quic_version != 0 && *protocol != libc::IPPROTO_UDP as u8 && *protocol != 0 {
            return Err(anyhow!(
                "QUIC version filter requires UDP protocol or 'any' (got {})",
                protocol
            ));
        }

        // Check for duplicate action types
        {
            let mut seen = std::collections::HashSet::new();
            for (action, _, _) in &params.actions {
                if !seen.insert(*action as u32) {
                    return Err(anyhow!("Duplicate action type: {:?}", action));
                }
            }
        }

        // Sort actions by priority
        let mut sorted_actions = params.actions.clone();
        sorted_actions.sort_by_key(|(_, p, _)| *p);

        let lpm_actions: Vec<(PolicyAction, u8, ActionParams)> = sorted_actions
            .iter()
            .map(|(a, p, params)| (*a, *p, *params))
            .collect();

        // Candidate sidecar data (SNI pattern + MAC filters) for duplicate detection.
        let candidate = CandidateMatch {
            sni: sni_config.as_ref().map(|(_, p)| p.as_str()),
            src_mac: params.src_mac,
            dst_mac: params.dst_mac,
        };

        let mut copies = Vec::with_capacity(matches.len());
        for m in &matches {
            let mut rule = L4Rule {
                sport: params.sport,
                dport: params.dport,
                protocol: m.protocol,
                sni_match_type: sni_config.as_ref().map_or(SNI_MATCH_NONE, |(mt, _)| *mt),
                rule_id,
                quic_version: params.quic_version,
                ..L4Rule::default()
            };
            rule.set_actions(&lpm_actions);
            rule.set_mac_filter(params.src_mac, params.dst_mac);
            copies.push((RuleKeys::new(params.ifindex, m)?, rule));
        }

        let installed: LpmRuleLists = (
            self.bpf_ops.list_policy_rules_v4(params.direction)?,
            self.bpf_ops.list_policy_rules_v6(params.direction)?,
        );

        // Saved rules passed this check when they were added.
        if origin != RuleOrigin::Saved {
            // Scheduled rules outside their window are not in the maps, so the
            // installed-rule check below can't see them; compare against their
            // registered params instead, or the pair would clash on activation.
            if let Some(existing_id) = self.find_duplicate_inactive_rule(&params, rule_id) {
                return Err(anyhow!(
                    "A rule with identical match criteria already exists (rule {}, scheduled, currently inactive) on this interface/direction",
                    existing_id
                ));
            }
            if let Some(existing_id) =
                self.find_duplicate_rule(&installed, &copies, &candidate, params.direction)
            {
                return Err(anyhow!(
                    "A rule with identical match criteria already exists (rule {}) on this interface/direction",
                    existing_id
                ));
            }
        }

        let mut done: Vec<RuleKeys> = Vec::with_capacity(copies.len());
        let mut failure = None;
        for (keys, rule) in &copies {
            let result = self
                .check_nesting(&installed, keys, rule_id, params.direction)
                .and_then(|_| self.install_rule_copy(keys, rule, params.direction));
            match result {
                Ok(()) => done.push(*keys),
                Err(e) => {
                    failure = Some((keys.family(), e));
                    if origin != RuleOrigin::Saved {
                        break;
                    }
                }
            }
        }
        if let Some((family, e)) = failure {
            if origin != RuleOrigin::Saved || done.is_empty() {
                // Adding a rule again under its ID must not remove it.
                let was_installed = installed.0.iter().any(|(_, _, r)| r.rule_id == rule_id)
                    || installed.1.iter().any(|(_, _, r)| r.rule_id == rule_id);
                for keys in done.iter().filter(|_| !was_installed) {
                    if let Err(e) = self.remove_rule_copy(keys, rule_id, params.direction) {
                        warn!("Failed to undo adding rule {}: {:#}", rule_id, e);
                    }
                }
                return Err(if copies.len() > 1 {
                    e.context(format!("The rule could not be installed for {}", family))
                } else {
                    e
                });
            }
            warn!(
                "Rule {} applies to any address but could not be installed for {}: {:#}",
                rule_id, family, e
            );
        }

        // Write SNI pattern to the dedicated sni_rules map.
        // Must happen after the LPM rule is written so the sni_match_type flag
        // in the LPM entry and the pattern in sni_rules are always in sync.
        if let Some((match_type, ref pattern)) = sni_config {
            let sni_entry = crate::types::SniRuleEntry::new(match_type, pattern);
            self.bpf_ops
                .add_sni_rule(rule_id, &sni_entry, params.direction)
                .context("Failed to add SNI rule")?;
        }

        // Write MAC addresses to the dedicated mac_rules sidecar map when
        // mac_match_flags is set in the LPM rule. Must happen after the LPM
        // write so the flag and the sidecar entry are always in sync.
        if params.src_mac.is_some() || params.dst_mac.is_some() {
            let mac_entry = crate::types::MacRuleEntry {
                src_mac: params.src_mac.unwrap_or([0u8; 6]),
                dst_mac: params.dst_mac.unwrap_or([0u8; 6]),
            };
            self.bpf_ops
                .add_mac_rule(rule_id, &mac_entry, params.direction)
                .context("Failed to add MAC rule")?;
        }

        debug!(
            "Added rule {} with {} action(s)",
            rule_id,
            params.actions.len()
        );

        // Persist with the assigned ID so restore reproduces the same rule_id.
        let mut persisted_params = params.clone();
        persisted_params.id = Some(rule_id);
        if let Err(e) = self
            .state_store
            .save_rule(rule_id, &persisted_params, expires_at)
        {
            warn!("state_store: failed to persist rule {}: {:#}", rule_id, e);
        }

        Ok(rule_id)
    }

    /// Compare the match-relevant fields of a candidate rule against an
    /// already-installed `existing` L4 rule (ports, protocol, QUIC version, and
    /// the SNI / MAC sidecar entries). The L3 keys (ifindex + src/dst prefixes)
    /// are compared by the callers. Returns `true` when both rules would match
    /// identical traffic — i.e. they are duplicates.
    ///
    /// `new` carries the candidate's SNI pattern and MAC filters; sidecar entries
    /// for the existing rule are read back via `lookup_sni_rule` / `lookup_mac_rule`.
    fn l4_match_equal(
        &self,
        new_rule: &L4Rule,
        new: &CandidateMatch,
        existing: &L4Rule,
        direction: Direction,
    ) -> bool {
        if new_rule.sport != existing.sport
            || new_rule.dport != existing.dport
            || new_rule.protocol != existing.protocol
            || new_rule.quic_version != existing.quic_version
            || new_rule.sni_match_type != existing.sni_match_type
            || new_rule.mac_match_flags != existing.mac_match_flags
        {
            return false;
        }

        // Same SNI match *kind* — compare the actual patterns from the sidecar map.
        if existing.sni_match_type != SNI_MATCH_NONE {
            let existing_entry = match self.bpf_ops.lookup_sni_rule(existing.rule_id, direction) {
                Ok(Some(e)) => e,
                _ => return false,
            };
            let new_entry = SniRuleEntry::new(existing.sni_match_type, new.sni.unwrap_or(""));
            if new_entry.as_bytes() != existing_entry.as_bytes() {
                return false;
            }
        }

        // Same MAC match flags — compare the actual addresses from the sidecar map.
        if existing.mac_match_flags != 0 {
            let existing_mac = match self.bpf_ops.lookup_mac_rule(existing.rule_id, direction) {
                Ok(Some(m)) => m,
                _ => return false,
            };
            if new.src_mac.unwrap_or([0u8; 6]) != existing_mac.src_mac
                || new.dst_mac.unwrap_or([0u8; 6]) != existing_mac.dst_mac
            {
                return false;
            }
        }

        true
    }

    /// The rule_id of an inactive registered rule (a scheduled rule outside
    /// its window) in the same interface and direction whose match criteria
    /// are identical to `params`, skipping `rule_id` itself.
    fn find_duplicate_inactive_rule(&self, params: &AddRuleParams, rule_id: u64) -> Option<u64> {
        let new = parse_rule_match(params).ok()?;
        self.rule_registry
            .list()
            .filter(|m| {
                m.direction == params.direction
                    && m.state == RuleState::Inactive
                    && m.rule_id != rule_id
                    && m.params.ifindex == params.ifindex
                    && m.params.sport == params.sport
                    && m.params.dport == params.dport
                    && m.params.quic_version == params.quic_version
                    && m.params.src_mac == params.src_mac
                    && m.params.dst_mac == params.dst_mac
                    && parse_rule_match(&m.params).ok().as_ref() == Some(&new)
            })
            .map(|m| m.rule_id)
            .next()
    }

    /// Keys of the registered rules in `direction` that are not currently in
    /// the maps (scheduled rules outside their window), except `exclude_id`.
    fn inactive_rule_params(
        &self,
        direction: Direction,
        exclude_id: u64,
    ) -> impl Iterator<Item = (ipnetwork::IpNetwork, ipnetwork::IpNetwork, u32)> + '_ {
        self.rule_registry
            .list()
            .filter(move |m| {
                m.direction == direction
                    && m.state == RuleState::Inactive
                    && m.rule_id != exclude_id
            })
            .flat_map(|m| {
                let ifindex = m.params.ifindex;
                parse_rule_nets(&m.params)
                    .unwrap_or_default()
                    .into_iter()
                    .map(move |(s, d)| (s, d, ifindex))
            })
    }

    /// IPv4 keys of [`Self::inactive_rule_params`].
    fn inactive_rule_keys_v4(
        &self,
        direction: Direction,
        exclude_id: u64,
    ) -> Vec<(SrcLpmKeyV4, LpmKeyV4)> {
        self.inactive_rule_params(direction, exclude_id)
            .filter_map(|(s, d, ifindex)| match (s, d) {
                (ipnetwork::IpNetwork::V4(s), ipnetwork::IpNetwork::V4(d)) => Some((
                    SrcLpmKeyV4::new(ifindex, s.network(), s.prefix()),
                    LpmKeyV4::new(d.network(), d.prefix()),
                )),
                _ => None,
            })
            .collect()
    }

    /// IPv6 keys of [`Self::inactive_rule_params`].
    fn inactive_rule_keys_v6(
        &self,
        direction: Direction,
        exclude_id: u64,
    ) -> Vec<(SrcLpmKeyV6, LpmKeyV6)> {
        self.inactive_rule_params(direction, exclude_id)
            .filter_map(|(s, d, ifindex)| match (s, d) {
                (ipnetwork::IpNetwork::V6(s), ipnetwork::IpNetwork::V6(d)) => Some((
                    SrcLpmKeyV6::new(ifindex, s.network(), s.prefix()),
                    LpmKeyV6::new(d.network(), d.prefix()),
                )),
                _ => None,
            })
            .collect()
    }

    /// Return the rule_id of an already-installed rule whose full match criteria
    /// (interface, src/dst prefix, ports, protocol, SNI, QUIC, MAC) are identical
    /// to the candidate's, or `None` if there is none.  Rules with the same
    /// `rule_id` as the candidate are skipped so that re-adding a rule never
    /// collides with itself.
    ///
    /// Identical includes the address families: a rule for any address and one
    /// for `0.0.0.0/0` or `::/0` can exist side by side.
    fn find_duplicate_rule(
        &self,
        (v4, v6): &LpmRuleLists,
        copies: &[(RuleKeys, L4Rule)],
        new: &CandidateMatch,
        direction: Direction,
    ) -> Option<u64> {
        let any_ids = any_address_rule_ids(v4, v6);
        let (keys, rule) = copies.first()?;
        // The copies of a rule for any address are the same in both families, so
        // comparing one of them is enough.
        let is_duplicate = |existing: &L4Rule| {
            existing.rule_id != rule.rule_id
                && any_ids.contains(&{ existing.rule_id }) == (copies.len() > 1)
                && self.l4_match_equal(rule, new, existing, direction)
        };
        match keys {
            RuleKeys::V4(src, dst) => v4
                .iter()
                .find(|(e_src, e_dst, e_rule)| {
                    e_src.as_bytes() == src.as_bytes()
                        && e_dst.as_bytes() == dst.as_bytes()
                        && is_duplicate(e_rule)
                })
                .map(|(_, _, r)| r.rule_id),
            RuleKeys::V6(src, dst) => v6
                .iter()
                .find(|(e_src, e_dst, e_rule)| {
                    e_src.as_bytes() == src.as_bytes()
                        && e_dst.as_bytes() == dst.as_bytes()
                        && is_duplicate(e_rule)
                })
                .map(|(_, _, r)| r.rule_id),
        }
    }

    /// Check that the data plane's lookup still reaches every rule after adding
    /// one with these keys.
    fn check_nesting(
        &self,
        (v4, v6): &LpmRuleLists,
        keys: &RuleKeys,
        rule_id: u64,
        direction: Direction,
    ) -> Result<()> {
        // Inactive scheduled rules hold no map entries but will be installed
        // when their window opens, so their prefixes count.
        match keys {
            RuleKeys::V4(src, dst) => check_lpm_nesting_v4(
                v4.iter()
                    .map(|(s, d, _)| (*s, *d))
                    .chain(self.inactive_rule_keys_v4(direction, rule_id)),
                src,
                dst,
            ),
            RuleKeys::V6(src, dst) => check_lpm_nesting_v6(
                v6.iter()
                    .map(|(s, d, _)| (*s, *d))
                    .chain(self.inactive_rule_keys_v6(direction, rule_id)),
                src,
                dst,
            ),
        }
    }

    fn install_rule_copy(
        &mut self,
        keys: &RuleKeys,
        rule: &L4Rule,
        direction: Direction,
    ) -> Result<()> {
        match keys {
            RuleKeys::V4(src, dst) => self.bpf_ops.add_policy_rule_v4(src, dst, rule, direction),
            RuleKeys::V6(src, dst) => self.bpf_ops.add_policy_rule_v6(src, dst, rule, direction),
        }
        .context("Failed to add rule")
    }

    fn remove_rule_copy(
        &mut self,
        keys: &RuleKeys,
        rule_id: u64,
        direction: Direction,
    ) -> Result<()> {
        match keys {
            RuleKeys::V4(src, dst) => self
                .bpf_ops
                .delete_policy_rule_v4(src, dst, rule_id, direction),
            RuleKeys::V6(src, dst) => self
                .bpf_ops
                .delete_policy_rule_v6(src, dst, rule_id, direction),
        }
    }

    /// Delete a policy rule by ID.
    pub fn delete_rule(&mut self, params: DeleteRuleParams) -> Result<OperationResult> {
        let direction = params.direction;
        let rule_id = params.id;
        self.ensure_direction_loaded(direction)?;

        let installed = self.delete_rule_by_id(rule_id, direction)?;
        // Not every rule is installed, see `rule_direction`.
        if !installed && self.rule_direction(rule_id)? != Some(direction) {
            return Err(anyhow!("Rule {} not found", rule_id));
        }
        self.forget_rule(rule_id);
        if installed {
            self.invalidate_flow_verdicts(direction);
        }
        self.emit_rule_event("deleted", rule_id, direction, None);
        Ok(OperationResult::success(format!(
            "Deleted rule {}",
            rule_id
        )))
    }

    /// Flush all rules scoped to a single interface+direction.
    pub fn flush_rules(&mut self, ifindex: u32, direction: Direction) -> Result<OperationResult> {
        self.ensure_direction_loaded(direction)?;

        // By ID, as a rule for any address is in both lists.
        let mut rules: BTreeMap<u64, LpmRuleLists> = BTreeMap::new();
        for entry in self.bpf_ops.list_policy_rules_v4(direction)? {
            if entry.0.ifindex == ifindex {
                rules.entry(entry.2.rule_id).or_default().0.push(entry);
            }
        }
        for entry in self.bpf_ops.list_policy_rules_v6(direction)? {
            if entry.0.ifindex == ifindex {
                rules.entry(entry.2.rule_id).or_default().1.push(entry);
            }
        }
        // Scheduled rules outside their window are not installed.
        for managed in self.rule_registry.list() {
            if managed.direction == direction && managed.params.ifindex == ifindex {
                rules.entry(managed.rule_id).or_default();
            }
        }

        let count = rules.len();
        for (rule_id, copies) in rules {
            if let Err(e) = self.delete_rule_copies(rule_id, &copies, direction) {
                warn!("Failed to remove rule {} on flush: {:#}", rule_id, e);
            }
            self.forget_rule(rule_id);
            self.emit_rule_event("deleted", rule_id, direction, Some("flush".into()));
        }

        // Policy maps changed — drop cached (never-expiring) policy verdicts for
        // this direction so flushed flows re-evaluate against the new map state.
        if count > 0 {
            self.invalidate_flow_verdicts(direction);
        }

        info!(
            "Flushed {} {} rules on ifindex {}",
            count, direction, ifindex
        );

        Ok(OperationResult::success(format!(
            "Flushed {} {} rules",
            count, direction
        )))
    }

    /// Set default action for unmatched packets
    pub fn set_default_action(
        &mut self,
        action: PolicyAction,
        direction: Direction,
        ifindex: u32,
        iface_name: &str,
    ) -> Result<OperationResult> {
        self.ensure_direction_loaded(direction)?;

        self.bpf_ops
            .set_default_action(action, direction, ifindex)?;

        // The plain policy fast path seeds a flow verdict for the default-action
        // path too (rule_id 0; never time-expires). Changing the default action
        // must therefore flush the verdict cache, exactly like a rule mutation —
        // otherwise flows that hit the old default keep their cached verdict
        // (e.g. a default DROP→PASS reset would leave stale DROP verdicts).
        self.invalidate_flow_verdicts(direction);

        if let Err(e) = self
            .state_store
            .save_default_action(iface_name, direction, action)
        {
            warn!(
                "state_store: failed to persist default action for {}/{}: {:#}",
                iface_name, direction, e
            );
        }

        info!(
            "Set {}/{} default action to {:?}",
            iface_name, direction, action
        );

        Ok(OperationResult::success(format!(
            "{}/{} default action set to {:?}",
            iface_name, direction, action
        )))
    }

    /// Return the persisted default action for an interface+direction, or `None` if never set.
    pub fn get_default_action(
        &self,
        direction: Direction,
        iface_name: &str,
    ) -> Option<PolicyAction> {
        self.state_store
            .load_default_actions()
            .ok()?
            .into_iter()
            .find(|d| d.interface == iface_name && d.direction == direction)
            .map(|d| d.action)
    }

    /// Clear global statistics for an interface
    pub fn clear_global_stats(
        &mut self,
        ifindex: u32,
        direction: Direction,
    ) -> Result<OperationResult> {
        self.ensure_direction_loaded(direction)?;
        self.bpf_ops.clear_global_stats(ifindex, direction)?;
        Ok(OperationResult::success(format!(
            "Cleared {} global stats for ifindex {}",
            direction, ifindex
        )))
    }

    /// Clear statistics for a specific rule
    pub fn clear_rule_stats(
        &mut self,
        rule_id: u64,
        direction: Direction,
    ) -> Result<OperationResult> {
        self.ensure_direction_loaded(direction)?;
        self.bpf_ops.clear_rule_stats(rule_id, direction)?;
        Ok(OperationResult::success(format!(
            "Cleared {} stats for rule {}",
            direction, rule_id
        )))
    }

    /// Clear statistics for all rules
    pub fn clear_all_rule_stats(&mut self, direction: Direction) -> Result<OperationResult> {
        self.ensure_direction_loaded(direction)?;
        self.bpf_ops.clear_all_rule_stats(direction)?;
        Ok(OperationResult::success(format!(
            "Cleared all {} rule stats",
            direction
        )))
    }

    /// Clear ethertype statistics for an interface
    pub fn clear_ethertype_stats(
        &mut self,
        ifindex: u32,
        direction: Direction,
    ) -> Result<OperationResult> {
        if direction == Direction::Egress {
            return Ok(OperationResult::success(format!(
                "No ethertype stats for egress on ifindex {}",
                ifindex
            )));
        }
        self.ensure_xdp_loaded()?;
        self.bpf_ops.clear_ethertype_stats(ifindex, direction)?;
        Ok(OperationResult::success(format!(
            "Cleared {} ethertype stats for ifindex {}",
            direction, ifindex
        )))
    }

    /// Clear all statistics for an interface (global + ethertype)
    pub fn clear_interface_stats(
        &mut self,
        ifindex: u32,
        direction: Direction,
    ) -> Result<OperationResult> {
        self.ensure_direction_loaded(direction)?;
        self.bpf_ops.clear_interface_stats(ifindex, direction)?;
        Ok(OperationResult::success(format!(
            "Cleared all {} stats for ifindex {}",
            direction, ifindex
        )))
    }

    /// Clear all statistics
    pub fn clear_all_stats(&mut self) -> Result<OperationResult> {
        self.ensure_programs_loaded()?;
        self.bpf_ops.clear_all_stats()?;
        Ok(OperationResult::success("Cleared all statistics"))
    }

    /// Configure inspect mode — sets BPF inspect_config for both directions
    #[cfg(feature = "suricata")]
    pub fn configure_inspect(
        &mut self,
        mode: InspectMode,
        mirror_ifindex: u32,
    ) -> Result<OperationResult> {
        self.ensure_programs_loaded()?;
        let config = InspectConfig {
            mode: mode as u32,
            mirror_ifindex,
            _pad: [0; 2],
        };
        self.bpf_ops
            .set_inspect_config(&config, Direction::Ingress)?;
        self.bpf_ops
            .set_inspect_config(&config, Direction::Egress)?;

        // Persist so the inspect mode survives daemon restart and reboot.
        // Which interfaces actually get inspected is a separate per-interface
        // flag (see set_inspect_interface); the mode alone inspects nothing.
        let persisted = match mode {
            InspectMode::Ips => Some("ips".to_string()),
            InspectMode::Ids => Some("ids".to_string()),
            InspectMode::Disabled => None,
        };
        if let Err(e) = self.state_store.save_inspect_mode(persisted) {
            log::warn!("Failed to persist inspect mode: {:#}", e);
        }

        Ok(OperationResult::success(format!(
            "Inspect mode set to {}",
            mode
        )))
    }

    /// Disable inspect mode.  Per-interface inspect flags are deliberately
    /// kept (in BPF and on disk) so a later re-enable restores the same
    /// interface set; with the mode disabled they have no effect.
    #[cfg(feature = "suricata")]
    pub fn disable_inspect(&mut self) -> Result<OperationResult> {
        self.ensure_programs_loaded()?;
        let config = InspectConfig::default(); // mode=0 (disabled)
        self.bpf_ops
            .set_inspect_config(&config, Direction::Ingress)?;
        self.bpf_ops
            .set_inspect_config(&config, Direction::Egress)?;

        if let Err(e) = self.state_store.save_inspect_mode(None) {
            log::warn!("Failed to persist inspect mode: {:#}", e);
        }

        Ok(OperationResult::success("Inspect mode disabled"))
    }

    /// Get inspect config for a direction
    #[cfg(feature = "suricata")]
    pub fn get_inspect_config(&self, direction: Direction) -> Result<InspectConfig> {
        self.bpf_ops.get_inspect_config(direction)
    }

    /// Enable or disable Suricata inspection on a single interface.  The flag
    /// lives in the per-interface config entry shared with FIB forwarding and
    /// uRPF; it gates INSPECT flow marking (XDP and TC egress) for packets on
    /// this interface.  Inspection additionally requires an active node-global
    /// inspect mode (configure_inspect).
    #[cfg(feature = "suricata")]
    pub fn set_inspect_interface(
        &mut self,
        interface: &str,
        enabled: bool,
    ) -> Result<OperationResult> {
        self.ensure_programs_loaded()?;

        // The TC programs carry both the ingress clone hook and the egress
        // mirror for inspected flows; make sure they are attached on this
        // interface, silently ignoring "already attached".
        if enabled {
            if let Err(e) = self.bpf_ops.attach_tc(interface) {
                let msg = e.to_string();
                if !msg.contains("already attached") {
                    log::warn!("Failed to attach TC to {} for INSPECT: {}", interface, e);
                }
            }
        }

        let mut config = self.bpf_ops.get_fib_config(interface)?;
        config.inspect_enabled = if enabled {
            INSPECT_IF_ENABLED
        } else {
            INSPECT_IF_DISABLED
        };
        self.bpf_ops.set_fib_config(interface, &config)?;

        if let Err(e) = self.state_store.save_inspect_interface(interface, enabled) {
            log::warn!("Failed to persist inspect interface flag: {:#}", e);
        }

        Ok(OperationResult::success(format!(
            "Inspection {} on {}",
            if enabled { "enabled" } else { "disabled" },
            interface
        )))
    }

    /// Current per-interface inspection flag for a single interface.
    #[cfg(feature = "suricata")]
    pub fn get_inspect_interface(&self, interface: &str) -> Result<bool> {
        let config = self.bpf_ops.get_fib_config(interface)?;
        Ok(config.inspect_enabled == INSPECT_IF_ENABLED)
    }

    /// List all interfaces with per-interface inspection enabled.
    #[cfg(feature = "suricata")]
    pub fn list_inspect_interfaces(&self) -> Result<Vec<String>> {
        let entries = self.bpf_ops.list_fib_configs()?;
        Ok(entries
            .into_iter()
            .filter(|(_, cfg)| cfg.inspect_enabled == INSPECT_IF_ENABLED)
            .map(|(name, _)| name)
            .collect())
    }

    /// Persisted inspect state (mode string + enabled interfaces) as loaded
    /// from the state store — used by the startup restore path, which must
    /// re-run the full enable orchestration (veth, Suricata, BPF config).
    #[cfg(feature = "suricata")]
    pub fn persisted_inspect_state(&self) -> (Option<String>, Vec<String>) {
        self.state_store
            .load_inspect_state()
            .unwrap_or((None, Vec::new()))
    }

    /// Enable or disable XDP FIB forwarding for a single ingress interface.
    /// The per-interface config entry is shared with uRPF, so the current uRPF
    /// mode is read first and preserved.
    pub fn set_fib_forwarding(
        &mut self,
        interface: &str,
        enabled: bool,
    ) -> Result<OperationResult> {
        self.ensure_programs_loaded()?;
        // FIB-redirect uses bpf_fib_lookup, which only returns a route when the
        // kernel is forwarding; enable it first so the feature actually works.
        if enabled {
            self.forwarding
                .enable_ip_forwarding(interface)
                .context("enabling IP forwarding for FIB forwarding")?;
        }
        let mut config = self.bpf_ops.get_fib_config(interface)?;
        config.mode = if enabled {
            FIB_FORWARD_ENABLED
        } else {
            FIB_FORWARD_DISABLED
        };
        self.bpf_ops.set_fib_config(interface, &config)?;
        if let Err(e) = self.state_store.save_fib_forwarding(interface, enabled) {
            warn!(
                "state_store: failed to persist FIB forwarding for {}: {:#}",
                interface, e
            );
        }
        let state = if enabled { "enabled" } else { "disabled" };
        Ok(OperationResult::success(format!(
            "FIB forwarding {} on {}",
            state, interface
        )))
    }

    /// Set the uRPF (unicast Reverse Path Forwarding) mode for a single ingress
    /// interface.  `mode` is one of URPF_DISABLED / URPF_LOOSE / URPF_STRICT.
    ///
    /// uRPF is an ingress-only (XDP) feature: it is rejected on interfaces that
    /// do not have an XDP program attached, since enabling it there (e.g. on a
    /// TC egress-only interface) could never take effect.  The per-interface
    /// config entry is shared with FIB forwarding, so the current FIB mode is
    /// read first and preserved.
    pub fn set_urpf(&mut self, interface: &str, mode: u32) -> Result<OperationResult> {
        self.ensure_programs_loaded()?;

        // Reject egress / non-XDP interfaces: uRPF is never supported there.
        // XDP attachments are reported with direction "ingress"; TC egress
        // attachments are "egress" and must never carry a uRPF config.
        if mode != URPF_DISABLED {
            let xdp_attached = self
                .bpf_ops
                .get_attached_interfaces()
                .iter()
                .any(|a| a.interface == interface && a.direction == "ingress");
            if !xdp_attached {
                return Ok(OperationResult::failure(format!(
                    "uRPF can only be enabled on an interface with XDP attached \
                     (ingress); '{}' has no XDP program. uRPF is never supported on egress.",
                    interface
                )));
            }

            // The uRPF reverse-path check uses bpf_fib_lookup, which only
            // returns a route when the kernel is forwarding on the interface;
            // without this uRPF would silently fail open. (A future per-iface
            // source-prefix LPM trie would remove this dependency.)
            self.forwarding
                .enable_ip_forwarding(interface)
                .context("enabling IP forwarding for uRPF")?;
        }

        let mut config = self.bpf_ops.get_fib_config(interface)?;
        config.urpf_mode = mode;
        self.bpf_ops.set_fib_config(interface, &config)?;
        if let Err(e) = self.state_store.save_urpf(interface, mode) {
            warn!(
                "state_store: failed to persist uRPF mode for {}: {:#}",
                interface, e
            );
        }
        let desc = match mode {
            URPF_LOOSE => "loose",
            URPF_STRICT => "strict",
            _ => "disabled",
        };
        Ok(OperationResult::success(format!(
            "uRPF {} on {}",
            desc, interface
        )))
    }

    /// Put the saved forwarding and uRPF settings of an interface into this
    /// run's empty maps.  Unlike [`Self::set_urpf`], this doesn't need an
    /// attached XDP program: at startup, attaching comes last.
    fn restore_interface_features(&mut self, saved: &PersistedInterfaceFeatures) -> Result<()> {
        self.ensure_programs_loaded()?;
        // Not set any more after a reboot; see set_fib_forwarding and set_urpf.
        self.forwarding
            .enable_ip_forwarding(&saved.interface)
            .context("enabling IP forwarding")?;
        let mut config = self.bpf_ops.get_fib_config(&saved.interface)?;
        config.mode = if saved.fib_forwarding {
            FIB_FORWARD_ENABLED
        } else {
            FIB_FORWARD_DISABLED
        };
        config.urpf_mode = saved.urpf_mode;
        self.bpf_ops.set_fib_config(&saved.interface, &config)
    }

    /// Get the current uRPF mode for a single interface
    /// (URPF_DISABLED / URPF_LOOSE / URPF_STRICT).
    pub fn get_urpf(&self, interface: &str) -> Result<u32> {
        let config = self.bpf_ops.get_fib_config(interface)?;
        Ok(config.urpf_mode)
    }

    /// List all interfaces with uRPF enabled, as (interface, mode) pairs.
    /// Interfaces with uRPF disabled are omitted.
    pub fn list_urpf(&self) -> Result<Vec<(String, u32)>> {
        let entries = self.bpf_ops.list_fib_configs()?;
        Ok(entries
            .into_iter()
            .filter(|(_, cfg)| cfg.urpf_mode != URPF_DISABLED)
            .map(|(name, cfg)| (name, cfg.urpf_mode))
            .collect())
    }

    /// Get current FIB forwarding state for a single interface (true = enabled).
    pub fn get_fib_forwarding(&self, interface: &str) -> Result<bool> {
        let config = self.bpf_ops.get_fib_config(interface)?;
        Ok(config.mode == FIB_FORWARD_ENABLED)
    }

    /// List all interfaces with their FIB forwarding state.
    /// Only entries present in the BPF map are returned.
    pub fn list_fib_forwarding(&self) -> Result<Vec<(String, bool)>> {
        let entries = self.bpf_ops.list_fib_configs()?;
        Ok(entries
            .into_iter()
            .map(|(name, cfg)| (name, cfg.mode == FIB_FORWARD_ENABLED))
            .collect())
    }

    /// Configure IPFIX flow export.  Updates the BPF flow cache enable bit and
    /// persists the configuration to disk so it survives daemon restarts.
    #[cfg(feature = "ipfix")]
    pub fn configure_flow_export(&mut self, config: FlowExportConfig) -> Result<OperationResult> {
        self.set_flow_cache_enabled(config.enabled)?;
        let state = if config.enabled {
            "enabled"
        } else {
            "disabled"
        };
        if let Err(e) = self.state_store.save_flow_export(&config) {
            warn!("state_store: failed to persist flow export: {:#}", e);
        }
        self.flow_export_config = config;
        Ok(OperationResult::success(format!("Flow export {}", state)))
    }

    /// Tell the BPF programs whether to record flows for the exporter.
    #[cfg(feature = "ipfix")]
    fn set_flow_cache_enabled(&mut self, enabled: bool) -> Result<()> {
        self.ensure_programs_loaded()?;
        let config = FlowCacheConfig {
            enabled: if enabled {
                FLOW_CACHE_ENABLED
            } else {
                FLOW_CACHE_DISABLED
            },
            ..Default::default()
        };
        self.bpf_ops.set_flow_cache_config(&config)
    }

    /// Get the current flow export configuration.
    #[cfg(feature = "ipfix")]
    pub fn get_flow_export_config(&self) -> &FlowExportConfig {
        &self.flow_export_config
    }

    /// Return a mutable reference to the underlying BpfOperations.
    /// Used by the background IPFIX export task and the QUIC Initial
    /// inspector (which needs to read sni_rules / list policy rules and
    /// write flow verdicts from an async task).
    pub fn bpf_ops_mut(&mut self) -> &mut dyn BpfOperations {
        self.bpf_ops.as_mut()
    }

    /// Count of active entries across both flow cache maps.
    #[cfg(feature = "ipfix")]
    pub fn get_active_flow_count(&self) -> u64 {
        let ingress = self
            .bpf_ops
            .list_flow_cache_entries(Direction::Ingress)
            .map(|v| v.len() as u64)
            .unwrap_or(0);
        let egress = self
            .bpf_ops
            .list_flow_cache_entries(Direction::Egress)
            .map(|v| v.len() as u64)
            .unwrap_or(0);
        ingress + egress
    }

    /// Look up an SNI rule entry by rule ID for display purposes
    pub fn get_sni_rule(
        &self,
        rule_id: u64,
        direction: Direction,
    ) -> Option<crate::types::SniRuleEntry> {
        if !self.is_programs_loaded() {
            return None;
        }
        self.bpf_ops
            .lookup_sni_rule(rule_id, direction)
            .ok()
            .flatten()
    }

    pub fn get_mac_rule(
        &self,
        rule_id: u64,
        direction: Direction,
    ) -> Option<crate::types::MacRuleEntry> {
        if !self.is_programs_loaded() {
            return None;
        }
        self.bpf_ops
            .lookup_mac_rule(rule_id, direction)
            .ok()
            .flatten()
    }

    /// Get flow verdict count
    pub fn get_flow_verdict_count(&self, direction: Direction) -> Result<u64> {
        self.bpf_ops.get_flow_verdict_count(direction)
    }

    /// Flush the BPF flow-verdict cache for `direction` after a policy change.
    ///
    /// The plain policy fast path caches PASS/DROP verdicts that never expire on
    /// time (POLICY_VERDICT_EXPIRES_NS), so a stale entry would otherwise outlive
    /// the rule set that produced it.  Every rule mutation that touches the BPF maps
    /// (`add_rule`, `add_rules_batch`, `delete_rule`, schedule/TTL transitions in
    /// `handle_timer_expiry`) calls this *after* the map write so packets
    /// re-evaluate against the new policy.  Best-effort: a failure is logged, not
    /// propagated, since the rule change itself already succeeded.
    ///
    /// Note: this iterates and deletes the whole per-direction cache (up to
    /// MAX_FLOW_VERDICTS entries).  Fine for interactive single edits; a
    /// per-rule-set generation counter checked in BPF would avoid the sweep if
    /// bulk runtime edits over a hot cache ever become a bottleneck.
    fn invalidate_flow_verdicts(&mut self, direction: Direction) {
        if let Err(e) = self.clear_flow_verdicts(direction) {
            warn!(
                "failed to flush flow-verdict cache for {:?} after policy change: {:#}",
                direction, e
            );
        }
    }

    /// Clear all flow verdicts for a direction
    pub fn clear_flow_verdicts(&mut self, direction: Direction) -> Result<OperationResult> {
        self.ensure_direction_loaded(direction)?;
        let verdicts = self.bpf_ops.list_flow_verdicts(direction)?;
        let count = verdicts.len();
        for (key, _) in verdicts {
            self.bpf_ops.delete_flow_verdict(&key, direction).ok();
        }
        Ok(OperationResult::success(format!(
            "Cleared {} flow verdicts",
            count
        )))
    }

    /// Update a flow verdict (used by IPS enforcement and QUIC SNI inspector)
    pub fn update_flow_verdict(
        &mut self,
        key: &FlowVerdictKey,
        verdict: &FlowVerdict,
        direction: Direction,
    ) -> Result<()> {
        self.bpf_ops.update_flow_verdict(key, verdict, direction)
    }

    /// Delete a flow verdict
    pub fn delete_flow_verdict(
        &mut self,
        key: &FlowVerdictKey,
        direction: Direction,
    ) -> Result<()> {
        self.bpf_ops.delete_flow_verdict(key, direction)
    }

    /// List flow verdicts (for cleanup)
    pub fn list_flow_verdicts(
        &self,
        direction: Direction,
    ) -> Result<Vec<(FlowVerdictKey, FlowVerdict)>> {
        self.bpf_ops.list_flow_verdicts(direction)
    }

    /// Register a tail call program at a dispatcher slot
    pub fn register_tail_call(
        &mut self,
        slot: u32,
        program: &str,
        direction: Direction,
    ) -> Result<OperationResult> {
        self.ensure_direction_loaded(direction)?;

        self.bpf_ops.register_tail_call(slot, program, direction)?;

        info!("Registered {} at {} slot {}", program, direction, slot);

        Ok(OperationResult::success(format!(
            "Registered {} at {} slot {}",
            program, direction, slot
        )))
    }
}

/// Shown for, and accepted as, the source and destination of a rule that applies
/// to every address, IPv4 and IPv6.
pub const ANY_ADDRESS: &str = "any";

/// An address filter as given: `None` if it was omitted or is `any`.
fn given_address(address: &Option<String>) -> Option<&str> {
    address
        .as_deref()
        .map(str::trim)
        .filter(|a| !a.eq_ignore_ascii_case(ANY_ADDRESS))
}

/// Source and destination networks of a rule, one pair per address family it
/// applies to.
///
/// A rule with neither address applies to IPv4 and IPv6, except that ICMP is
/// IPv4 only and ICMPv6 is IPv6 only: a rule that drops `icmp` must not cut off
/// IPv6, which can't work without ICMPv6 neighbour discovery.  With one address
/// given, the other is any address of the same family.
fn parse_rule_nets(
    params: &AddRuleParams,
) -> Result<Vec<(ipnetwork::IpNetwork, ipnetwork::IpNetwork)>> {
    let any_v4: ipnetwork::IpNetwork = "0.0.0.0/0".parse().expect("valid network");
    let any_v6: ipnetwork::IpNetwork = "::/0".parse().expect("valid network");
    let any_like = |n: &ipnetwork::IpNetwork| if n.is_ipv6() { any_v6 } else { any_v4 };
    let parse = |address: Option<&str>, what: &str| {
        address
            .map(|a| {
                a.parse::<ipnetwork::IpNetwork>()
                    .map_err(|e| anyhow!("Invalid {} CIDR: {}", what, e))
            })
            .transpose()
    };

    let src = parse(given_address(&params.src), "source")?;
    let dst = parse(given_address(&params.dst), "destination")?;
    Ok(match (src, dst) {
        (Some(s), Some(d)) => vec![(s, d)],
        (Some(s), None) => vec![(s, any_like(&s))],
        (None, Some(d)) => vec![(any_like(&d), d)],
        (None, None) => {
            let protocol: Protocol = params.protocol.as_str().try_into()?;
            match *protocol as u32 {
                p if p == IPPROTO_ICMP as u32 => vec![(any_v4, any_v4)],
                p if p == IPPROTO_ICMPV6 as u32 => vec![(any_v6, any_v6)],
                _ => vec![(any_v4, any_v4), (any_v6, any_v6)],
            }
        }
    })
}

/// The source and destination to show for a rule: [`ANY_ADDRESS`] for a rule
/// that applies to every IPv4 and IPv6 address, else prefixes.
pub fn rule_addresses(params: &AddRuleParams) -> (String, String) {
    match parse_rule_nets(params).as_deref() {
        Ok([(src, dst)]) => (src.to_string(), dst.to_string()),
        _ => (ANY_ADDRESS.to_string(), ANY_ADDRESS.to_string()),
    }
}

/// Whether an installed rule is the IPv4 or IPv6 copy of a rule for any address,
/// going by the prefix lengths of its keys.
fn is_any_prefix(src_prefixlen: u32, dst_prefixlen: u32) -> bool {
    src_prefixlen == 0 && dst_prefixlen == 0
}

/// IDs of the rules that are installed for every IPv4 and every IPv6 address.
pub fn any_address_rule_ids(
    v4: &[(SrcLpmKeyV4, LpmKeyV4, L4Rule)],
    v6: &[(SrcLpmKeyV6, LpmKeyV6, L4Rule)],
) -> HashSet<u64> {
    let v4_ids: HashSet<u64> = v4
        .iter()
        .filter(|(s, d, _)| is_any_prefix(s.addr_prefixlen() as u32, d.prefixlen))
        .map(|(_, _, r)| r.rule_id)
        .collect();
    v6.iter()
        .filter(|(s, d, _)| is_any_prefix(s.addr_prefixlen() as u32, d.prefixlen))
        .map(|(_, _, r)| r.rule_id)
        .filter(|id| v4_ids.contains(id))
        .collect()
}

/// A rule's network/protocol/SNI match criteria, normalized the way
/// `add_rule` installs them, so two rules' criteria compare with `==`.
#[derive(Debug, PartialEq, Eq)]
struct RuleMatch {
    /// Networks with host bits cleared.
    src_net: ipnetwork::IpNetwork,
    dst_net: ipnetwork::IpNetwork,
    /// IP protocol number, ICMP already turned into ICMPv6 for IPv6 rules.
    protocol: u8,
    /// SNI match type and lowercased pattern (suffix without the `*.`).
    sni: Option<(u8, String)>,
}

/// Parse and validate the match criteria of `params`, one entry per address
/// family the rule applies to.
fn parse_rule_match(params: &AddRuleParams) -> Result<Vec<RuleMatch>> {
    let protocol: Protocol = params.protocol.as_str().try_into()?;
    let nets = parse_rule_nets(params)?;
    if nets.iter().any(|(src, dst)| src.is_ipv6() != dst.is_ipv6()) {
        return Err(anyhow!(
            "Source and destination must be the same IP version"
        ));
    }
    let normalize = |n: ipnetwork::IpNetwork| {
        ipnetwork::IpNetwork::new(n.network(), n.prefix()).expect("prefix already valid")
    };

    // Validate and parse SNI pattern
    let sni = if let Some(ref sni_pattern) = params.sni {
        let pattern = sni_pattern.trim().to_lowercase();
        if pattern.is_empty() {
            None
        } else if let Some(suffix) = pattern.strip_prefix("*.") {
            if suffix.is_empty() {
                return Err(anyhow!("SNI wildcard pattern requires a domain after '*.'"));
            }
            if suffix.len() >= crate::types::MAX_SNI_LEN {
                return Err(anyhow!(
                    "SNI pattern too long (max {} characters)",
                    crate::types::MAX_SNI_LEN - 1
                ));
            }
            Some((crate::types::SNI_MATCH_SUFFIX, suffix.to_string()))
        } else {
            if pattern.len() >= crate::types::MAX_SNI_LEN {
                return Err(anyhow!(
                    "SNI pattern too long (max {} characters)",
                    crate::types::MAX_SNI_LEN - 1
                ));
            }
            Some((crate::types::SNI_MATCH_EXACT, pattern))
        }
    } else {
        None
    };

    Ok(nets
        .into_iter()
        .map(|(src_net, dst_net)| RuleMatch {
            src_net: normalize(src_net),
            dst_net: normalize(dst_net),
            // Auto-convert ICMP to ICMPv6 for IPv6 rules
            protocol: if src_net.is_ipv6() && *protocol == IPPROTO_ICMP as u8 {
                IPPROTO_ICMPV6 as u8
            } else {
                *protocol
            },
            sni: sni.clone(),
        })
        .collect())
}

// -----------------------------------------------------------------------------
// LPM nesting depth
// -----------------------------------------------------------------------------
//
// The data plane (xdp/tc lookup_policy_v2) walks each LPM level, src trie and
// then the dst trie of each src group it visits, at most MAX_LPM_ANCESTORS
// times: each step looks up the next shorter stored prefix covering the
// address.  A packet covered by more nested prefixes than that never reaches
// the broadest ones, so e.g. a 0.0.0.0/0 DROP under seven more specific
// entries is silently skipped and the packet gets the default action.  Such
// rules are refused here instead.

/// `addr` truncated to its first `plen` bits, zero-padded to 16 bytes, as a
/// hashable prefix identity.
fn masked_prefix(addr: &[u8], plen: u32) -> ([u8; 16], u32) {
    let mut out = [0u8; 16];
    let full = ((plen / 8) as usize).min(addr.len());
    out[..full].copy_from_slice(&addr[..full]);
    let rem = plen % 8;
    if rem != 0 && full < addr.len() {
        out[full] = addr[full] & (0xffu8 << (8 - rem));
    }
    (out, plen)
}

/// Deepest chain of nested prefixes running through `new` once it is added
/// to `existing` (which may hold duplicates): over every stored prefix at or
/// below `new`, the most stored prefixes covering it, which is how many steps
/// the data-plane walk needs to get from it up to the broadest.
fn lpm_nesting_depth<'a>(
    existing: impl Iterator<Item = (&'a [u8], u32)>,
    new: (&'a [u8], u32),
) -> usize {
    let set: std::collections::HashSet<([u8; 16], u32)> = existing
        .chain(std::iter::once(new))
        .map(|(a, l)| masked_prefix(a, l))
        .collect();
    let (new_addr, new_plen) = masked_prefix(new.0, new.1);
    set.iter()
        .filter(|(d, dlen)| *dlen >= new_plen && masked_prefix(d, new_plen).0 == new_addr)
        .map(|(d, dlen)| {
            (0..=*dlen)
                .filter(|l| set.contains(&masked_prefix(d, *l)))
                .count()
        })
        .max()
        .unwrap_or(1)
}

/// Refuse a rule whose src prefix (among the src prefixes on its interface)
/// or dst prefix (among the dst prefixes of its src group) would nest deeper
/// than the data-plane ancestor walk reaches.
fn check_lpm_nesting(level: &str, prefix: impl std::fmt::Display, depth: usize) -> Result<()> {
    if depth > MAX_LPM_ANCESTORS {
        return Err(anyhow!(
            "{} prefix {} would be nested {} deep (max {}): the data plane only walks {} \
             nested prefixes, so the broadest ones would never be matched",
            level,
            prefix,
            depth,
            MAX_LPM_ANCESTORS,
            MAX_LPM_ANCESTORS
        ));
    }
    Ok(())
}

fn check_lpm_nesting_v4(
    existing: impl Iterator<Item = (SrcLpmKeyV4, LpmKeyV4)>,
    src_key: &SrcLpmKeyV4,
    dst_key: &LpmKeyV4,
) -> Result<()> {
    let installed: Vec<_> = existing.collect();
    let (ifindex, src_plen) = (src_key.ifindex, src_key.prefixlen);
    let src_depth = lpm_nesting_depth(
        installed
            .iter()
            .filter(|(s, _)| s.ifindex == ifindex)
            .map(|(s, _)| (&s.addr[..], s.addr_prefixlen() as u32)),
        (&src_key.addr[..], src_key.addr_prefixlen() as u32),
    );
    check_lpm_nesting("Source", format!("{:?}", src_key), src_depth)?;
    let dst_depth = lpm_nesting_depth(
        installed
            .iter()
            .filter(|(s, _)| {
                s.ifindex == ifindex && s.prefixlen == src_plen && s.addr == src_key.addr
            })
            .map(|(_, d)| (&d.addr[..], d.prefixlen)),
        (&dst_key.addr[..], dst_key.prefixlen),
    );
    check_lpm_nesting("Destination", format!("{:?}", dst_key), dst_depth)
}

fn check_lpm_nesting_v6(
    existing: impl Iterator<Item = (SrcLpmKeyV6, LpmKeyV6)>,
    src_key: &SrcLpmKeyV6,
    dst_key: &LpmKeyV6,
) -> Result<()> {
    let installed: Vec<_> = existing.collect();
    let (ifindex, src_plen) = (src_key.ifindex, src_key.prefixlen);
    let src_depth = lpm_nesting_depth(
        installed
            .iter()
            .filter(|(s, _)| s.ifindex == ifindex)
            .map(|(s, _)| (&s.addr[..], s.addr_prefixlen() as u32)),
        (&src_key.addr[..], src_key.addr_prefixlen() as u32),
    );
    check_lpm_nesting("Source", format!("{:?}", src_key), src_depth)?;
    let dst_depth = lpm_nesting_depth(
        installed
            .iter()
            .filter(|(s, _)| {
                s.ifindex == ifindex && s.prefixlen == src_plen && s.addr == src_key.addr
            })
            .map(|(_, d)| (&d.addr[..], d.prefixlen)),
        (&dst_key.addr[..], dst_key.prefixlen),
    );
    check_lpm_nesting("Destination", format!("{:?}", dst_key), dst_depth)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::traits::MockBpfOperations;
    use std::net::Ipv4Addr;

    /// Helper to create a MockBpfOperations with common expectations
    fn create_mock_with_loaded_programs() -> MockBpfOperations {
        let mut mock = MockBpfOperations::new();
        mock.expect_load_programs().returning(|| Ok(()));
        // Default: inspect mode disabled (for attach_ingress auto-mirror check)
        #[cfg(feature = "suricata")]
        mock.expect_get_inspect_config()
            .returning(|_| Ok(InspectConfig::default()));
        // Rule mutations now flush the flow-verdict cache (invalidate_flow_verdicts
        // → clear_flow_verdicts). Default to an empty cache so the sweep is a
        // no-op; tests that assert on cache contents set their own expectations.
        mock.expect_list_flow_verdicts().returning(|_| Ok(vec![]));
        mock.expect_delete_flow_verdict().returning(|_, _| Ok(()));
        mock
    }

    fn ingress_attachment(iface: &str) -> InterfaceAttachment {
        InterfaceAttachment {
            interface: iface.to_string(),
            ifindex: 1,
            mode: "xdp".to_string(),
            direction: "ingress".to_string(),
        }
    }

    // ── IP-forwarding enablement (uRPF / FIB-forward depend on it) ──────────

    #[test]
    fn set_urpf_enable_turns_on_ip_forwarding() {
        use crate::server::ip_forwarding::MockForwardingControl;
        let mut mock = create_mock_with_loaded_programs();
        mock.expect_get_attached_interfaces()
            .returning(|| vec![ingress_attachment("eth0")]);
        mock.expect_get_fib_config()
            .returning(|_| Ok(FibConfig::default()));
        mock.expect_set_fib_config().returning(|_, _| Ok(()));

        let mut fwd = MockForwardingControl::new();
        fwd.expect_enable_ip_forwarding()
            .withf(|iface| iface == "eth0")
            .times(1)
            .returning(|_| Ok(()));

        let mut service = PolicyService::new(Box::new(mock)).with_forwarding(Box::new(fwd));
        let r = service.set_urpf("eth0", URPF_LOOSE).unwrap();
        assert!(r.success, "set_urpf should succeed: {}", r.message);
    }

    #[test]
    fn set_urpf_off_does_not_touch_ip_forwarding() {
        use crate::server::ip_forwarding::MockForwardingControl;
        let mut mock = create_mock_with_loaded_programs();
        mock.expect_get_fib_config()
            .returning(|_| Ok(FibConfig::default()));
        mock.expect_set_fib_config().returning(|_, _| Ok(()));

        let mut fwd = MockForwardingControl::new();
        // Disabling uRPF must not enable forwarding.
        fwd.expect_enable_ip_forwarding().times(0);

        let mut service = PolicyService::new(Box::new(mock)).with_forwarding(Box::new(fwd));
        let r = service.set_urpf("eth0", URPF_DISABLED).unwrap();
        assert!(r.success);
    }

    #[test]
    fn set_fib_forwarding_enable_turns_on_ip_forwarding() {
        use crate::server::ip_forwarding::MockForwardingControl;
        let mut mock = create_mock_with_loaded_programs();
        mock.expect_get_fib_config()
            .returning(|_| Ok(FibConfig::default()));
        mock.expect_set_fib_config().returning(|_, _| Ok(()));

        let mut fwd = MockForwardingControl::new();
        fwd.expect_enable_ip_forwarding()
            .withf(|iface| iface == "eth0")
            .times(1)
            .returning(|_| Ok(()));

        let mut service = PolicyService::new(Box::new(mock)).with_forwarding(Box::new(fwd));
        let r = service.set_fib_forwarding("eth0", true).unwrap();
        assert!(r.success);
    }

    #[test]
    fn set_fib_forwarding_disable_does_not_touch_ip_forwarding() {
        use crate::server::ip_forwarding::MockForwardingControl;
        let mut mock = create_mock_with_loaded_programs();
        mock.expect_get_fib_config()
            .returning(|_| Ok(FibConfig::default()));
        mock.expect_set_fib_config().returning(|_, _| Ok(()));

        let mut fwd = MockForwardingControl::new();
        fwd.expect_enable_ip_forwarding().times(0);

        let mut service = PolicyService::new(Box::new(mock)).with_forwarding(Box::new(fwd));
        let r = service.set_fib_forwarding("eth0", false).unwrap();
        assert!(r.success);
    }

    // ── Interface settings and flow export across restarts ──────────────────

    /// Settings made through one service must be put in place by the next one,
    /// forwarding sysctls included: a reboot resets those.
    #[test]
    fn fib_forwarding_and_urpf_are_restored() {
        use crate::server::ip_forwarding::MockForwardingControl;
        use crate::server::state_store::InMemoryStateStore;
        use std::collections::HashMap;
        use std::sync::{Arc, Mutex};

        let configs = Arc::new(Mutex::new(HashMap::<String, FibConfig>::new()));
        let mock_with = |configs: &Arc<Mutex<HashMap<String, FibConfig>>>| {
            let mut mock = create_mock_with_loaded_programs();
            mock.expect_get_attached_interfaces()
                .returning(|| vec![ingress_attachment("eth0"), ingress_attachment("eth1")]);
            let c = configs.clone();
            mock.expect_get_fib_config()
                .returning(move |i| Ok(c.lock().unwrap().get(i).copied().unwrap_or_default()));
            let c = configs.clone();
            mock.expect_set_fib_config().returning(move |i, cfg| {
                c.lock().unwrap().insert(i.to_string(), *cfg);
                Ok(())
            });
            mock.expect_finish_takeover().return_const(());
            mock
        };
        let mut service = PolicyService::new(Box::new(mock_with(&configs)));
        service.set_urpf("eth0", URPF_STRICT).unwrap();
        service.set_fib_forwarding("eth0", true).unwrap();
        service.set_urpf("eth1", URPF_LOOSE).unwrap();
        service.set_urpf("eth1", URPF_DISABLED).unwrap();
        let saved = service
            .state_store_for_test()
            .load_interface_features()
            .unwrap();

        let store = InMemoryStateStore::new();
        for f in saved {
            store
                .save_fib_forwarding(&f.interface, f.fib_forwarding)
                .unwrap();
            store.save_urpf(&f.interface, f.urpf_mode).unwrap();
        }
        let configs = Arc::new(Mutex::new(HashMap::new()));
        let mut fwd = MockForwardingControl::new();
        fwd.expect_enable_ip_forwarding()
            .withf(|iface| iface == "eth0")
            .times(1)
            .returning(|_| Ok(()));
        let mut service = PolicyService::new_with_state(
            Box::new(mock_with(&configs)),
            Box::new(store),
            true,
            true,
        )
        .with_forwarding(Box::new(fwd));
        service.restore_from_store().unwrap();
        let configs = configs.lock().unwrap();
        assert_eq!(configs.len(), 1, "eth1 has nothing enabled");
        let (mode, urpf) = (configs["eth0"].mode, configs["eth0"].urpf_mode);
        assert_eq!((mode, urpf), (FIB_FORWARD_ENABLED, URPF_STRICT));
    }

    /// Knowing the configuration is not enough: the programs only record flows
    /// once the flow cache is enabled in this run's maps.
    #[test]
    #[cfg(feature = "ipfix")]
    fn flow_export_is_restored() {
        use crate::server::state_store::InMemoryStateStore;
        for enabled in [true, false] {
            let store = InMemoryStateStore::new();
            store
                .save_flow_export(&FlowExportConfig {
                    enabled,
                    collector_host: "192.0.2.1".to_string(),
                    ..Default::default()
                })
                .unwrap();
            let mut mock = create_mock_with_loaded_programs();
            mock.expect_set_flow_cache_config()
                .withf(|c| c.enabled == FLOW_CACHE_ENABLED)
                .times(usize::from(enabled))
                .returning(|_| Ok(()));
            mock.expect_finish_takeover().return_const(());
            let mut service =
                PolicyService::new_with_state(Box::new(mock), Box::new(store), true, true);
            service.restore_from_store().unwrap();
            let config = service.get_flow_export_config();
            assert_eq!(config.enabled, enabled);
            assert_eq!(config.collector_host, "192.0.2.1");
        }
    }

    // ── Per-interface Suricata inspection ────────────────────────────────────

    #[test]
    #[cfg(feature = "suricata")]
    fn set_inspect_interface_enable_sets_flag_attaches_tc_and_persists() {
        let mut mock = create_mock_with_loaded_programs();
        mock.expect_attach_tc()
            .withf(|iface| iface == "eth0")
            .times(1)
            .returning(|_| Ok(()));
        mock.expect_get_fib_config()
            .returning(|_| Ok(FibConfig::default()));
        mock.expect_set_fib_config()
            .withf(|iface, cfg| iface == "eth0" && cfg.inspect_enabled == INSPECT_IF_ENABLED)
            .times(1)
            .returning(|_, _| Ok(()));

        let mut service = PolicyService::new(Box::new(mock));
        let r = service.set_inspect_interface("eth0", true).unwrap();
        assert!(r.success, "{}", r.message);

        let (_, interfaces) = service.persisted_inspect_state();
        assert_eq!(interfaces, vec!["eth0".to_string()]);
    }

    #[test]
    #[cfg(feature = "suricata")]
    fn set_inspect_interface_disable_clears_flag_without_tc_attach() {
        let mut mock = create_mock_with_loaded_programs();
        // Disable must never attach TC.
        mock.expect_attach_tc().times(0);
        mock.expect_get_fib_config().returning(|_| {
            Ok(FibConfig {
                inspect_enabled: INSPECT_IF_ENABLED,
                ..Default::default()
            })
        });
        mock.expect_set_fib_config()
            .withf(|iface, cfg| iface == "eth0" && cfg.inspect_enabled == INSPECT_IF_DISABLED)
            .times(1)
            .returning(|_, _| Ok(()));

        let mut service = PolicyService::new(Box::new(mock));
        let r = service.set_inspect_interface("eth0", false).unwrap();
        assert!(r.success);
        let (_, interfaces) = service.persisted_inspect_state();
        assert!(interfaces.is_empty());
    }

    #[test]
    #[cfg(feature = "suricata")]
    fn set_inspect_interface_preserves_fib_and_urpf_fields() {
        let mut mock = create_mock_with_loaded_programs();
        mock.expect_attach_tc().returning(|_| Ok(()));
        mock.expect_get_fib_config().returning(|_| {
            Ok(FibConfig {
                mode: FIB_FORWARD_ENABLED,
                urpf_mode: URPF_STRICT,
                ..Default::default()
            })
        });
        mock.expect_set_fib_config()
            .withf(|_, cfg| {
                cfg.mode == FIB_FORWARD_ENABLED
                    && cfg.urpf_mode == URPF_STRICT
                    && cfg.inspect_enabled == INSPECT_IF_ENABLED
            })
            .times(1)
            .returning(|_, _| Ok(()));

        let mut service = PolicyService::new(Box::new(mock));
        assert!(service.set_inspect_interface("eth0", true).unwrap().success);
    }

    #[test]
    #[cfg(feature = "suricata")]
    fn configure_inspect_persists_mode_and_disable_keeps_interfaces() {
        let mut mock = create_mock_with_loaded_programs();
        mock.expect_set_inspect_config().returning(|_, _| Ok(()));
        mock.expect_attach_tc().returning(|_| Ok(()));
        mock.expect_get_fib_config()
            .returning(|_| Ok(FibConfig::default()));
        mock.expect_set_fib_config().returning(|_, _| Ok(()));

        let mut service = PolicyService::new(Box::new(mock));
        service.set_inspect_interface("eth0", true).unwrap();
        service.configure_inspect(InspectMode::Ips, 42).unwrap();
        assert_eq!(
            service.persisted_inspect_state(),
            (Some("ips".to_string()), vec!["eth0".to_string()])
        );

        // Disabling the mode keeps the interface set so a later re-enable
        // restores the same interfaces.
        service.disable_inspect().unwrap();
        assert_eq!(
            service.persisted_inspect_state(),
            (None, vec!["eth0".to_string()])
        );
    }

    #[test]
    #[cfg(feature = "suricata")]
    fn list_inspect_interfaces_filters_disabled_entries() {
        let mut mock = create_mock_with_loaded_programs();
        mock.expect_list_fib_configs().returning(|| {
            Ok(vec![
                (
                    "eth0".to_string(),
                    FibConfig {
                        inspect_enabled: INSPECT_IF_ENABLED,
                        ..Default::default()
                    },
                ),
                // fib-only entry must be filtered out.
                (
                    "eth1".to_string(),
                    FibConfig {
                        mode: FIB_FORWARD_ENABLED,
                        ..Default::default()
                    },
                ),
            ])
        });

        let service = PolicyService::new(Box::new(mock));
        assert_eq!(
            service.list_inspect_interfaces().unwrap(),
            vec!["eth0".to_string()]
        );
    }

    /// Helper to create a default L4Rule for testing
    fn create_test_lpm_entry(rule_id: u64, action: PolicyAction) -> L4Rule {
        let mut rule = L4Rule {
            rule_id,
            flags: 0,
            num_actions: 1,
            ..L4Rule::default()
        };
        rule.actions[0].action = action as u32;
        rule.actions[0].priority = 0;
        rule
    }

    /// Helper to create an InterfaceAttachment with direction
    fn iface_attachment(
        name: &str,
        ifindex: i32,
        mode: &str,
        direction: &str,
    ) -> InterfaceAttachment {
        InterfaceAttachment {
            interface: name.to_string(),
            ifindex,
            mode: mode.to_string(),
            direction: direction.to_string(),
        }
    }

    /// Register `params` (which must carry an id) as a scheduled rule outside
    /// its window: in the registry, but not in the BPF maps.
    fn register_inactive_scheduled(service: &mut PolicyService, mut params: AddRuleParams) {
        let schedule = RuleScheduleParams {
            windows: vec![WeeklyWindowParams {
                start: WeeklyTimePointParams {
                    day_of_week: 1,
                    hour: 9,
                    minute: 0,
                },
                end: WeeklyTimePointParams {
                    day_of_week: 1,
                    hour: 17,
                    minute: 0,
                },
            }],
            timezone: "UTC".to_string(),
        };
        params.schedule = Some(schedule.clone());
        service.rule_registry.register(ManagedRule {
            rule_id: params.id.expect("rule id"),
            direction: params.direction,
            params,
            lifecycle: RuleLifecycleKind::Scheduled {
                schedule: schedule.to_rule_schedule(),
            },
            state: RuleState::Inactive,
        });
    }

    mod status {
        use super::*;

        #[test]
        fn test_get_status_returns_server_info() {
            let mut mock = MockBpfOperations::new();
            mock.expect_get_attached_interfaces().returning(Vec::new);
            let service = PolicyService::new(Box::new(mock));

            let status = service.get_status();

            assert!(status.running);
            assert!(!status.version.is_empty());
            assert!(!status.program_attached);
        }

        #[test]
        fn test_get_status_with_attached_program() {
            let mut mock = MockBpfOperations::new();
            mock.expect_get_attached_interfaces()
                .returning(|| vec![iface_attachment("eth0", 2, "native", "ingress")]);
            let service = PolicyService::new(Box::new(mock));

            let status = service.get_status();

            assert!(status.running);
            assert!(status.program_attached);
        }
    }

    mod ingress_attachment {
        use super::*;

        #[test]
        fn test_attach_ingress_native_mode() {
            let mut mock = create_mock_with_loaded_programs();

            mock.expect_attach_ingress()
                .times(1)
                .withf(|ifname, mode| ifname == "eth0" && matches!(mode, XdpMode::Native))
                .returning(|_, _| Ok(()));

            let mut service = PolicyService::new(Box::new(mock));
            let result = service.attach_ingress("eth0", XdpMode::Native);

            assert!(result.is_ok());
            let op_result = result.unwrap();
            assert!(op_result.success);
            assert!(op_result.message.contains("eth0"));
            assert!(op_result.message.contains("native"));
        }

        /// A previous run's programs may still be attached and enforcing at
        /// startup.  Attaching replaces them, so it must come after the rules
        /// and default actions are in the new maps, or traffic would pass
        /// unfiltered in between.  The same goes for uRPF.
        #[test]
        fn restore_attaches_only_after_the_policy_is_in_the_maps() {
            use crate::server::state_store::{InMemoryStateStore, StateStore};

            let mut seq = mockall::Sequence::new();
            let mut mock = create_mock_with_loaded_programs();
            mock.expect_list_policy_rules_v4().returning(|_| Ok(vec![]));
            mock.expect_list_policy_rules_v6().returning(|_| Ok(vec![]));
            mock.expect_get_attached_interfaces().returning(Vec::new);
            mock.expect_set_default_action()
                .times(1)
                .in_sequence(&mut seq)
                .returning(|_, _, _| Ok(()));
            mock.expect_add_policy_rule_v4()
                .times(1)
                .in_sequence(&mut seq)
                .returning(|_, _, _, _| Ok(()));
            mock.expect_get_fib_config()
                .returning(|_| Ok(FibConfig::default()));
            mock.expect_set_fib_config()
                .times(1)
                .in_sequence(&mut seq)
                .returning(|_, _| Ok(()));
            mock.expect_attach_ingress()
                .times(1)
                .in_sequence(&mut seq)
                .returning(|_, _| Ok(()));
            mock.expect_finish_takeover()
                .times(1)
                .in_sequence(&mut seq)
                .return_const(());

            let store = InMemoryStateStore::new();
            store
                .save_attachment("lo", Direction::Ingress, Some(XdpMode::Generic))
                .unwrap();
            store
                .save_default_action("lo", Direction::Ingress, PolicyAction::Drop)
                .unwrap();
            store
                .save_rule(
                    7,
                    &AddRuleParams {
                        direction: Direction::Ingress,
                        ifindex: 1,
                        id: Some(7),
                        src: Some("10.0.0.0/8".to_string()),
                        dst: None,
                        sport: 0,
                        dport: 443,
                        protocol: "tcp".to_string(),
                        actions: vec![(PolicyAction::Drop, 0, ActionParams::None)],
                        sni: None,
                        quic_version: 0,
                        src_mac: None,
                        dst_mac: None,
                        expires_after_secs: None,
                        schedule: None,
                    },
                    None,
                )
                .unwrap();
            store.save_urpf("lo", URPF_STRICT).unwrap();

            let mut service =
                PolicyService::new_with_state(Box::new(mock), Box::new(store), false, false);
            service.restore_from_store().unwrap();
        }

        #[test]
        fn test_attach_ingress_auto_tries_modes_in_order() {
            let mut mock = create_mock_with_loaded_programs();

            mock.expect_attach_ingress()
                .times(1)
                .withf(|_, mode| matches!(mode, XdpMode::Offload))
                .returning(|_, _| Err(anyhow::anyhow!("Hardware offload not supported")));

            mock.expect_attach_ingress()
                .times(1)
                .withf(|_, mode| matches!(mode, XdpMode::Native))
                .returning(|_, _| Err(anyhow::anyhow!("Native not supported")));

            mock.expect_attach_ingress()
                .times(1)
                .withf(|_, mode| matches!(mode, XdpMode::Generic))
                .returning(|_, _| Ok(()));

            let mut service = PolicyService::new(Box::new(mock));
            let result = service.attach_ingress_auto("eth0");

            assert!(result.is_ok());
            let op_result = result.unwrap();
            assert!(op_result.success);
            assert!(op_result.message.contains("generic"));
            assert!(op_result.message.contains("auto-selected"));
        }

        #[test]
        fn test_attach_ingress_auto_fails_when_all_modes_fail() {
            let mut mock = create_mock_with_loaded_programs();

            mock.expect_attach_ingress()
                .times(3)
                .returning(|_, _| Err(anyhow::anyhow!("Attachment failed")));

            let mut service = PolicyService::new(Box::new(mock));
            let result = service.attach_ingress_auto("eth0");

            assert!(result.is_err());
            assert!(result.unwrap_err().to_string().contains("any mode"));
        }

        #[test]
        fn test_detach_ingress() {
            let mut mock = MockBpfOperations::new();

            mock.expect_get_attached_interfaces()
                .times(1)
                .returning(|| vec![iface_attachment("eth0", 2, "native", "ingress")]);

            mock.expect_detach_ingress()
                .times(1)
                .withf(|ifname| ifname == "eth0")
                .returning(|_| Ok(()));

            mock.expect_clear_interface_stats()
                .times(1)
                .withf(|&ifindex, dir| ifindex == 2 && *dir == Direction::Ingress)
                .returning(|_, _| Ok(()));

            mock.expect_list_policy_rules_v4()
                .times(1)
                .withf(|dir| *dir == Direction::Ingress)
                .returning(|_| Ok(vec![]));

            mock.expect_list_policy_rules_v6()
                .times(1)
                .withf(|dir| *dir == Direction::Ingress)
                .returning(|_| Ok(vec![]));

            let mut service = PolicyService::new(Box::new(mock));
            let result = service.detach_ingress("eth0");

            assert!(result.is_ok());
            let op_result = result.unwrap();
            assert!(op_result.success);
            assert!(op_result.message.contains("eth0"));
        }

        #[test]
        fn test_detach_ingress_clears_rule_stats_for_interface() {
            let mut mock = MockBpfOperations::new();

            mock.expect_get_attached_interfaces()
                .times(1)
                .returning(|| vec![iface_attachment("eth0", 2, "native", "ingress")]);

            mock.expect_detach_ingress().times(1).returning(|_| Ok(()));

            mock.expect_clear_interface_stats()
                .times(1)
                .returning(|_, _| Ok(()));

            // Return two rules: one for ifindex 2 (eth0), one for ifindex 3 (other iface)
            mock.expect_list_policy_rules_v4().times(1).returning(|_| {
                let src_eth0 = SrcLpmKeyV4 {
                    prefixlen: 32,
                    ifindex: 2,
                    addr: [0u8; 4],
                };
                let src_other = SrcLpmKeyV4 {
                    prefixlen: 32,
                    ifindex: 3,
                    addr: [0u8; 4],
                };
                let dst_key = LpmKeyV4 {
                    prefixlen: 0,
                    addr: [0u8; 4],
                };
                let rule_eth0 = create_test_lpm_entry(100, PolicyAction::Pass);
                let rule_other = create_test_lpm_entry(200, PolicyAction::Drop);
                Ok(vec![
                    (src_eth0, dst_key, rule_eth0),
                    (src_other, dst_key, rule_other),
                ])
            });

            mock.expect_list_policy_rules_v6().times(1).returning(|_| {
                let src_eth0 = SrcLpmKeyV6 {
                    prefixlen: 32,
                    ifindex: 2,
                    addr: [0u8; 16],
                };
                let dst_key = LpmKeyV6 {
                    prefixlen: 0,
                    addr: [0u8; 16],
                };
                let rule_eth0 = create_test_lpm_entry(300, PolicyAction::Pass);
                Ok(vec![(src_eth0, dst_key, rule_eth0)])
            });

            // Only rules for ifindex 2 (eth0) should have their stats cleared.
            // Rule 100 (v4, ifindex 2) and rule 300 (v6, ifindex 2) get cleared.
            // Rule 200 (v4, ifindex 3) must NOT be cleared.
            mock.expect_clear_rule_stats()
                .times(2)
                .withf(|&rule_id, dir| {
                    (rule_id == 100 || rule_id == 300) && *dir == Direction::Ingress
                })
                .returning(|_, _| Ok(()));

            let mut service = PolicyService::new(Box::new(mock));
            let result = service.detach_ingress("eth0");

            assert!(result.is_ok());
        }

        #[test]
        fn test_detach_ingress_skips_stat_clear_when_not_tracked() {
            let mut mock = MockBpfOperations::new();

            // Interface is not in the attachment list — no ifindex found.
            mock.expect_get_attached_interfaces()
                .times(1)
                .returning(Vec::new);

            mock.expect_detach_ingress().times(1).returning(|_| Ok(()));

            // No stat-clearing calls expected.

            let mut service = PolicyService::new(Box::new(mock));
            let result = service.detach_ingress("eth0");

            assert!(result.is_ok());
        }

        #[test]
        fn test_get_interfaces() {
            let mut mock = MockBpfOperations::new();

            mock.expect_get_attached_interfaces()
                .times(1)
                .returning(|| vec![iface_attachment("eth0", 2, "native", "ingress")]);

            let service = PolicyService::new(Box::new(mock));
            let interfaces = service.get_interfaces();

            assert_eq!(interfaces.len(), 1);
            assert_eq!(interfaces[0].interface, "eth0");
        }
    }

    mod egress_attachment {
        use super::*;

        #[test]
        fn test_attach_tc() {
            let mut mock = create_mock_with_loaded_programs();

            mock.expect_attach_tc()
                .times(1)
                .withf(|ifname| ifname == "eth0")
                .returning(|_| Ok(()));

            let mut service = PolicyService::new(Box::new(mock));
            let result = service.attach_tc("eth0");

            assert!(result.is_ok());
            let op_result = result.unwrap();
            assert!(op_result.success);
            assert!(op_result.message.contains("eth0"));
            assert!(op_result.message.contains("egress"));
        }

        #[test]
        fn test_attach_tc_failure_propagates() {
            let mut mock = create_mock_with_loaded_programs();

            mock.expect_attach_tc()
                .times(1)
                .returning(|_| Err(anyhow::anyhow!("TC attach failed")));

            let mut service = PolicyService::new(Box::new(mock));
            let result = service.attach_tc("eth0");

            assert!(result.is_err());
            assert!(result.unwrap_err().to_string().contains("attach egress"));
        }

        #[test]
        fn test_detach_tc() {
            let mut mock = MockBpfOperations::new();

            mock.expect_get_attached_interfaces()
                .times(1)
                .returning(|| vec![iface_attachment("eth0", 2, "tc", "egress")]);

            mock.expect_detach_tc()
                .times(1)
                .withf(|ifname| ifname == "eth0")
                .returning(|_| Ok(()));

            mock.expect_clear_interface_stats()
                .times(1)
                .withf(|&ifindex, dir| ifindex == 2 && *dir == Direction::Egress)
                .returning(|_, _| Ok(()));

            mock.expect_list_policy_rules_v4()
                .times(1)
                .withf(|dir| *dir == Direction::Egress)
                .returning(|_| Ok(vec![]));

            mock.expect_list_policy_rules_v6()
                .times(1)
                .withf(|dir| *dir == Direction::Egress)
                .returning(|_| Ok(vec![]));

            let mut service = PolicyService::new(Box::new(mock));
            let result = service.detach_tc("eth0");

            assert!(result.is_ok());
            let op_result = result.unwrap();
            assert!(op_result.success);
            assert!(op_result.message.contains("eth0"));
            assert!(op_result.message.contains("egress"));
        }

        #[test]
        fn test_detach_tc_clears_rule_stats_for_interface() {
            let mut mock = MockBpfOperations::new();

            mock.expect_get_attached_interfaces()
                .times(1)
                .returning(|| vec![iface_attachment("eth0", 2, "tc", "egress")]);

            mock.expect_detach_tc().times(1).returning(|_| Ok(()));

            mock.expect_clear_interface_stats()
                .times(1)
                .returning(|_, _| Ok(()));

            mock.expect_list_policy_rules_v4().times(1).returning(|_| {
                let src = SrcLpmKeyV4 {
                    prefixlen: 32,
                    ifindex: 2,
                    addr: [0u8; 4],
                };
                let dst = LpmKeyV4 {
                    prefixlen: 0,
                    addr: [0u8; 4],
                };
                Ok(vec![(
                    src,
                    dst,
                    create_test_lpm_entry(500, PolicyAction::Drop),
                )])
            });

            mock.expect_list_policy_rules_v6()
                .times(1)
                .returning(|_| Ok(vec![]));

            mock.expect_clear_rule_stats()
                .times(1)
                .withf(|&rule_id, dir| rule_id == 500 && *dir == Direction::Egress)
                .returning(|_, _| Ok(()));

            let mut service = PolicyService::new(Box::new(mock));
            let result = service.detach_tc("eth0");

            assert!(result.is_ok());
        }

        #[test]
        fn test_detach_tc_skips_stat_clear_when_not_tracked() {
            let mut mock = MockBpfOperations::new();

            mock.expect_get_attached_interfaces()
                .times(1)
                .returning(Vec::new);

            mock.expect_detach_tc().times(1).returning(|_| Ok(()));

            let mut service = PolicyService::new(Box::new(mock));
            let result = service.detach_tc("eth0");

            assert!(result.is_ok());
        }

        #[test]
        fn test_detach_all_with_mixed_directions() {
            let mut mock = MockBpfOperations::new();

            let mut call_count = 0;
            mock.expect_get_attached_interfaces()
                .times(2)
                .returning(move || {
                    call_count += 1;
                    if call_count == 1 {
                        vec![
                            iface_attachment("eth0", 2, "native", "ingress"),
                            iface_attachment("eth0", 2, "tc", "egress"),
                            iface_attachment("eth1", 3, "generic", "ingress"),
                        ]
                    } else {
                        vec![]
                    }
                });

            mock.expect_detach_ingress().times(2).returning(|_| Ok(()));
            mock.expect_detach_tc().times(1).returning(|_| Ok(()));

            // clear_stats_on_detach called once per successfully detached interface (3 total)
            mock.expect_clear_interface_stats()
                .times(3)
                .returning(|_, _| Ok(()));
            mock.expect_list_policy_rules_v4()
                .times(3)
                .returning(|_| Ok(vec![]));
            mock.expect_list_policy_rules_v6()
                .times(3)
                .returning(|_| Ok(vec![]));

            let mut service = PolicyService::new(Box::new(mock));
            let result = service.detach_all();

            assert!(result.is_ok());
            let op_result = result.unwrap();
            assert!(op_result.success);
            assert!(op_result.message.contains("3"));
        }
    }

    mod rule_management {
        use super::*;

        #[test]
        fn test_add_rule_ipv4_ingress() {
            let mut mock = create_mock_with_loaded_programs();

            mock.expect_get_attached_interfaces()
                .times(1)
                .returning(|| vec![iface_attachment("eth0", 2, "native", "ingress")]);

            mock.expect_add_policy_rule_v4()
                .times(1)
                .withf(|src_key, _dst_key, rule, dir| {
                    let prefixlen = src_key.addr_prefixlen();
                    prefixlen == 24 && rule.num_actions == 1 && *dir == Direction::Ingress
                })
                .returning(|_, _, _, _| Ok(()));

            mock.expect_list_policy_rules_v4().returning(|_| Ok(vec![]));
            mock.expect_list_policy_rules_v6().returning(|_| Ok(vec![]));

            let mut service = PolicyService::new(Box::new(mock));

            let params = AddRuleParams {
                ifindex: 0,
                direction: Direction::Ingress,
                id: Some(12345),
                src: Some("192.168.1.0/24".to_string()),
                dst: Some("10.0.0.0/8".to_string()),
                sport: 0,
                dport: 80,
                protocol: "tcp".to_string(),
                actions: vec![(PolicyAction::Drop, 0, ActionParams::None)],
                sni: None,
                quic_version: 0,
                src_mac: None,
                dst_mac: None,
                expires_after_secs: None,
                schedule: None,
            };

            let result = service.add_rule(params);

            assert!(result.is_ok());
            let op_result = result.unwrap();
            assert!(op_result.success);
            assert!(op_result.message.contains("12345"));
        }

        #[test]
        fn test_add_rule_ipv4_egress() {
            let mut mock = create_mock_with_loaded_programs();

            mock.expect_get_attached_interfaces()
                .times(1)
                .returning(|| vec![iface_attachment("eth0", 2, "tc", "egress")]);

            mock.expect_add_policy_rule_v4()
                .times(1)
                .withf(|_src_key, _dst_key, _rule, dir| *dir == Direction::Egress)
                .returning(|_, _, _, _| Ok(()));

            mock.expect_list_policy_rules_v4().returning(|_| Ok(vec![]));
            mock.expect_list_policy_rules_v6().returning(|_| Ok(vec![]));

            let mut service = PolicyService::new(Box::new(mock));

            let params = AddRuleParams {
                ifindex: 0,
                direction: Direction::Egress,
                id: Some(12345),
                src: Some("192.168.1.0/24".to_string()),
                dst: None,
                sport: 0,
                dport: 80,
                protocol: "tcp".to_string(),
                actions: vec![(PolicyAction::Drop, 0, ActionParams::None)],
                sni: None,
                quic_version: 0,
                src_mac: None,
                dst_mac: None,
                expires_after_secs: None,
                schedule: None,
            };

            let result = service.add_rule(params);

            assert!(result.is_ok());
        }

        #[test]
        fn test_add_rule_fails_without_attached_interface() {
            let mut mock = create_mock_with_loaded_programs();

            mock.expect_get_attached_interfaces()
                .times(1)
                .returning(Vec::new);

            let mut service = PolicyService::new(Box::new(mock));

            let params = AddRuleParams {
                ifindex: 0,
                direction: Direction::Ingress,
                id: Some(12345),
                src: Some("192.168.1.0/24".to_string()),
                dst: None,
                sport: 0,
                dport: 0,
                protocol: "any".to_string(),
                actions: vec![(PolicyAction::Drop, 0, ActionParams::None)],
                sni: None,
                quic_version: 0,
                src_mac: None,
                dst_mac: None,
                expires_after_secs: None,
                schedule: None,
            };

            let result = service.add_rule(params);

            assert!(result.is_err());
            assert!(result
                .unwrap_err()
                .to_string()
                .contains("No ingress programs attached"));
        }

        #[test]
        fn test_add_egress_rule_fails_without_attached_interface() {
            let mut mock = create_mock_with_loaded_programs();

            mock.expect_get_attached_interfaces()
                .times(1)
                .returning(Vec::new);

            let mut service = PolicyService::new(Box::new(mock));

            let params = AddRuleParams {
                ifindex: 0,
                direction: Direction::Egress,
                id: Some(12345),
                src: Some("192.168.1.0/24".to_string()),
                dst: None,
                sport: 0,
                dport: 0,
                protocol: "any".to_string(),
                actions: vec![(PolicyAction::Drop, 0, ActionParams::None)],
                sni: None,
                quic_version: 0,
                src_mac: None,
                dst_mac: None,
                expires_after_secs: None,
                schedule: None,
            };

            let result = service.add_rule(params);

            assert!(result.is_err());
            assert!(result
                .unwrap_err()
                .to_string()
                .contains("No egress programs attached"));
        }

        #[test]
        fn test_add_rule_fails_without_actions() {
            let mut mock = create_mock_with_loaded_programs();

            mock.expect_get_attached_interfaces()
                .times(1)
                .returning(|| vec![iface_attachment("eth0", 2, "native", "ingress")]);

            let mut service = PolicyService::new(Box::new(mock));

            let params = AddRuleParams {
                ifindex: 0,
                direction: Direction::Ingress,
                id: Some(12345),
                src: Some("192.168.1.0/24".to_string()),
                dst: None,
                sport: 0,
                dport: 0,
                protocol: "any".to_string(),
                actions: vec![],
                sni: None,
                quic_version: 0,
                src_mac: None,
                dst_mac: None,
                expires_after_secs: None,
                schedule: None,
            };

            let result = service.add_rule(params);

            assert!(result.is_err());
            assert!(result
                .unwrap_err()
                .to_string()
                .contains("At least one action"));
        }

        #[cfg(feature = "suricata")]
        #[test]
        fn test_add_rule_inspect_on_egress_accepted() {
            let mut mock = create_mock_with_loaded_programs();

            mock.expect_get_attached_interfaces()
                .times(1)
                .returning(|| vec![iface_attachment("eth0", 2, "native", "egress")]);

            mock.expect_add_policy_rule_v4()
                .times(1)
                .withf(|_, _, rule, dir| rule.num_actions == 1 && *dir == Direction::Egress)
                .returning(|_, _, _, _| Ok(()));

            mock.expect_list_policy_rules_v4().returning(|_| Ok(vec![]));
            mock.expect_list_policy_rules_v6().returning(|_| Ok(vec![]));

            let mut service = PolicyService::new(Box::new(mock));

            let params = AddRuleParams {
                ifindex: 0,
                direction: Direction::Egress,
                id: Some(12345),
                src: Some("10.0.0.0/8".to_string()),
                dst: None,
                sport: 0,
                dport: 0,
                protocol: "any".to_string(),
                actions: vec![(PolicyAction::Inspect, 0, ActionParams::None)],
                sni: None,
                quic_version: 0,
                src_mac: None,
                dst_mac: None,
                expires_after_secs: None,
                schedule: None,
            };

            let result = service.add_rule(params);

            assert!(result.is_ok(), "egress INSPECT should be accepted now");
        }

        #[test]
        fn test_add_rule_with_multiple_actions() {
            let mut mock = create_mock_with_loaded_programs();

            mock.expect_get_attached_interfaces()
                .times(1)
                .returning(|| vec![iface_attachment("eth0", 2, "native", "ingress")]);

            mock.expect_add_policy_rule_v4()
                .times(1)
                .withf(|_, _, rule, _| rule.num_actions == 2)
                .returning(|_, _, _, _| Ok(()));

            mock.expect_list_policy_rules_v4().returning(|_| Ok(vec![]));
            mock.expect_list_policy_rules_v6().returning(|_| Ok(vec![]));

            let mut service = PolicyService::new(Box::new(mock));

            let params = AddRuleParams {
                ifindex: 0,
                direction: Direction::Ingress,
                id: Some(54321),
                src: Some("192.168.1.100/32".to_string()),
                dst: None,
                sport: 0,
                dport: 0,
                protocol: "any".to_string(),
                actions: vec![
                    (PolicyAction::Log, 0, ActionParams::None),
                    (PolicyAction::Drop, 1, ActionParams::None),
                ],
                sni: None,
                quic_version: 0,
                src_mac: None,
                dst_mac: None,
                expires_after_secs: None,
                schedule: None,
            };

            let result = service.add_rule(params);

            assert!(result.is_ok());
        }

        #[test]
        fn test_add_rule_sni_with_udp_accepted() {
            // UDP + SNI is the QUIC Initial inspection path (Phase 3): the
            // BPF tail call hands the packet to the userspace QUIC inspector
            // which derives Initial keys and extracts the SNI from the
            // ClientHello.  Installing a UDP rule with SNI must succeed and
            // populate the sni_rules sidecar map exactly like the TCP path.
            let mut mock = create_mock_with_loaded_programs();

            mock.expect_get_attached_interfaces()
                .times(1)
                .returning(|| vec![iface_attachment("eth0", 2, "native", "ingress")]);

            mock.expect_add_policy_rule_v4()
                .times(1)
                .withf(|_, _, rule, _| {
                    rule.sni_match_type == crate::types::SNI_MATCH_EXACT
                        && rule.protocol == libc::IPPROTO_UDP as u8
                })
                .returning(|_, _, _, _| Ok(()));

            mock.expect_list_policy_rules_v4().returning(|_| Ok(vec![]));
            mock.expect_list_policy_rules_v6().returning(|_| Ok(vec![]));

            mock.expect_add_sni_rule()
                .times(1)
                .withf(|_, sni_entry, _direction| {
                    sni_entry.sni_match_type == crate::types::SNI_MATCH_EXACT
                        && sni_entry.sni_len > 0
                })
                .returning(|_, _, _| Ok(()));

            let mut service = PolicyService::new(Box::new(mock));

            let params = AddRuleParams {
                ifindex: 0,
                direction: Direction::Ingress,
                id: Some(12345),
                src: Some("192.168.1.0/24".to_string()),
                dst: None,
                sport: 0,
                dport: 443,
                protocol: "udp".to_string(),
                actions: vec![(PolicyAction::Drop, 0, ActionParams::None)],
                sni: Some("example.com".to_string()),
                quic_version: 0,
                src_mac: None,
                dst_mac: None,
                expires_after_secs: None,
                schedule: None,
            };

            let result = service.add_rule(params);
            assert!(
                result.is_ok(),
                "UDP + SNI should be accepted: {:?}",
                result.err()
            );
        }

        #[test]
        fn test_add_rule_sni_with_icmp_rejected() {
            let mut mock = create_mock_with_loaded_programs();

            mock.expect_get_attached_interfaces()
                .times(1)
                .returning(|| vec![iface_attachment("eth0", 2, "native", "ingress")]);

            let mut service = PolicyService::new(Box::new(mock));

            let params = AddRuleParams {
                ifindex: 0,
                direction: Direction::Ingress,
                id: Some(12345),
                src: Some("192.168.1.0/24".to_string()),
                dst: None,
                sport: 0,
                dport: 0,
                protocol: "icmp".to_string(),
                actions: vec![(PolicyAction::Drop, 0, ActionParams::None)],
                sni: Some("*.example.com".to_string()),
                quic_version: 0,
                src_mac: None,
                dst_mac: None,
                expires_after_secs: None,
                schedule: None,
            };

            let result = service.add_rule(params);

            assert!(result.is_err());
            assert!(result
                .unwrap_err()
                .to_string()
                .contains("SNI matching requires TCP or UDP protocol"));
        }

        #[test]
        fn test_add_rule_sni_with_any_protocol_rejected() {
            let mut mock = create_mock_with_loaded_programs();

            mock.expect_get_attached_interfaces()
                .times(1)
                .returning(|| vec![iface_attachment("eth0", 2, "native", "ingress")]);

            let mut service = PolicyService::new(Box::new(mock));

            let params = AddRuleParams {
                ifindex: 0,
                direction: Direction::Ingress,
                id: Some(12345),
                src: Some("192.168.1.0/24".to_string()),
                dst: None,
                sport: 0,
                dport: 443,
                protocol: "any".to_string(),
                actions: vec![(PolicyAction::Drop, 0, ActionParams::None)],
                sni: Some("example.com".to_string()),
                quic_version: 0,
                src_mac: None,
                dst_mac: None,
                expires_after_secs: None,
                schedule: None,
            };

            let result = service.add_rule(params);

            assert!(result.is_err());
            assert!(result
                .unwrap_err()
                .to_string()
                .contains("SNI matching requires TCP or UDP protocol"));
        }

        #[test]
        fn test_add_rule_sni_with_tcp_accepted() {
            let mut mock = create_mock_with_loaded_programs();

            mock.expect_get_attached_interfaces()
                .times(1)
                .returning(|| vec![iface_attachment("eth0", 2, "native", "ingress")]);

            mock.expect_add_policy_rule_v4()
                .times(1)
                .withf(|_, _, rule, _| rule.sni_match_type == crate::types::SNI_MATCH_EXACT)
                .returning(|_, _, _, _| Ok(()));

            mock.expect_list_policy_rules_v4().returning(|_| Ok(vec![]));
            mock.expect_list_policy_rules_v6().returning(|_| Ok(vec![]));

            mock.expect_add_sni_rule()
                .times(1)
                .withf(|_, sni_entry, _direction| {
                    sni_entry.sni_match_type == crate::types::SNI_MATCH_EXACT
                        && sni_entry.sni_len > 0
                })
                .returning(|_, _, _| Ok(()));

            let mut service = PolicyService::new(Box::new(mock));

            let params = AddRuleParams {
                ifindex: 0,
                direction: Direction::Ingress,
                id: Some(12345),
                src: Some("192.168.1.0/24".to_string()),
                dst: None,
                sport: 0,
                dport: 443,
                protocol: "tcp".to_string(),
                actions: vec![(PolicyAction::Drop, 0, ActionParams::None)],
                sni: Some("example.com".to_string()),
                quic_version: 0,
                src_mac: None,
                dst_mac: None,
                expires_after_secs: None,
                schedule: None,
            };

            let result = service.add_rule(params);

            assert!(result.is_ok());
        }

        #[test]
        fn test_add_rule_sni_with_egress_accepted() {
            let mut mock = create_mock_with_loaded_programs();

            mock.expect_get_attached_interfaces()
                .times(1)
                .returning(|| vec![iface_attachment("eth0", 2, "native", "egress")]);

            mock.expect_add_policy_rule_v4()
                .times(1)
                .withf(|_, _, rule, _| rule.sni_match_type == crate::types::SNI_MATCH_EXACT)
                .returning(|_, _, _, _| Ok(()));

            mock.expect_list_policy_rules_v4().returning(|_| Ok(vec![]));
            mock.expect_list_policy_rules_v6().returning(|_| Ok(vec![]));

            mock.expect_add_sni_rule()
                .times(1)
                .withf(|_, sni_entry, direction| {
                    sni_entry.sni_match_type == crate::types::SNI_MATCH_EXACT
                        && sni_entry.sni_len > 0
                        && *direction == Direction::Egress
                })
                .returning(|_, _, _| Ok(()));

            let mut service = PolicyService::new(Box::new(mock));

            let params = AddRuleParams {
                ifindex: 0,
                direction: Direction::Egress,
                id: Some(99999),
                src: Some("192.168.1.0/24".to_string()),
                dst: None,
                sport: 0,
                dport: 443,
                protocol: "tcp".to_string(),
                actions: vec![(PolicyAction::Drop, 0, ActionParams::None)],
                sni: Some("example.com".to_string()),
                quic_version: 0,
                src_mac: None,
                dst_mac: None,
                expires_after_secs: None,
                schedule: None,
            };

            let result = service.add_rule(params);
            assert!(result.is_ok());
        }

        #[test]
        fn test_delete_rule_by_id_ingress() {
            let mut mock = create_mock_with_loaded_programs();

            let key = SrcLpmKeyV4::new(0, "192.168.1.0".parse::<Ipv4Addr>().unwrap(), 24);
            let entry = create_test_lpm_entry(12345, PolicyAction::Drop);

            mock.expect_list_policy_rules_v4()
                .times(1)
                .return_once(move |_| Ok(vec![(key, LpmKeyV4::any(), entry)]));

            mock.expect_list_policy_rules_v6().returning(|_| Ok(vec![]));
            mock.expect_delete_policy_rule_v4()
                .times(1)
                .returning(|_, _, _, _| Ok(()));

            mock.expect_clear_rule_stats()
                .times(1)
                .withf(|&rule_id, dir| rule_id == 12345 && *dir == Direction::Ingress)
                .returning(|_, _| Ok(()));

            let mut service = PolicyService::new(Box::new(mock));

            let params = DeleteRuleParams {
                direction: Direction::Ingress,
                id: 12345,
            };

            let result = service.delete_rule(params);

            assert!(result.is_ok());
            let op_result = result.unwrap();
            assert!(op_result.success);
            assert!(op_result.message.contains("12345"));
        }

        #[test]
        fn test_delete_rule_by_id_removes_persisted_state() {
            use crate::server::state_store::InMemoryStateStore;

            let mut mock = create_mock_with_loaded_programs();

            let key = SrcLpmKeyV4::new(0, "192.168.1.0".parse::<Ipv4Addr>().unwrap(), 24);
            let entry = create_test_lpm_entry(12345, PolicyAction::Drop);

            mock.expect_list_policy_rules_v4()
                .times(1)
                .return_once(move |_| Ok(vec![(key, LpmKeyV4::any(), entry)]));
            mock.expect_list_policy_rules_v6().returning(|_| Ok(vec![]));
            mock.expect_delete_policy_rule_v4()
                .times(1)
                .returning(|_, _, _, _| Ok(()));
            mock.expect_clear_rule_stats()
                .times(1)
                .returning(|_, _| Ok(()));

            // Seed the persisted state with the rule we are about to delete.
            let store = InMemoryStateStore::new();
            let params = AddRuleParams {
                ifindex: 0,
                direction: Direction::Ingress,
                id: Some(12345),
                src: Some("192.168.1.0/24".to_string()),
                dst: Some("10.0.0.0/8".to_string()),
                sport: 0,
                dport: 80,
                protocol: "tcp".to_string(),
                actions: vec![(PolicyAction::Drop, 0, ActionParams::None)],
                sni: None,
                quic_version: 0,
                src_mac: None,
                dst_mac: None,
                expires_after_secs: None,
                schedule: None,
            };
            store.save_rule(12345, &params, None).unwrap();
            assert_eq!(store.load_rules().unwrap().len(), 1);

            let mut service =
                PolicyService::new_with_state(Box::new(mock), Box::new(store), false, false);

            let result = service.delete_rule(DeleteRuleParams {
                direction: Direction::Ingress,
                id: 12345,
            });
            assert!(result.is_ok());

            // The persisted copy must be removed so the rule does not reappear
            // after a daemon restart (regression: delete_rule used to skip this).
            assert!(service
                .state_store_for_test()
                .load_rules()
                .unwrap()
                .is_empty());
        }

        #[test]
        fn test_delete_rule_by_id_egress() {
            let mut mock = create_mock_with_loaded_programs();

            let key = SrcLpmKeyV4::new(0, "10.0.0.0".parse::<Ipv4Addr>().unwrap(), 8);
            let entry = create_test_lpm_entry(67890, PolicyAction::Drop);

            mock.expect_list_policy_rules_v4()
                .times(1)
                .withf(|dir| *dir == Direction::Egress)
                .return_once(move |_| Ok(vec![(key, LpmKeyV4::any(), entry)]));

            mock.expect_list_policy_rules_v6().returning(|_| Ok(vec![]));
            mock.expect_delete_policy_rule_v4()
                .times(1)
                .withf(|_, _, _, dir| *dir == Direction::Egress)
                .returning(|_, _, _, _| Ok(()));

            mock.expect_clear_rule_stats()
                .times(1)
                .withf(|&rule_id, dir| rule_id == 67890 && *dir == Direction::Egress)
                .returning(|_, _| Ok(()));

            let mut service = PolicyService::new(Box::new(mock));

            let params = DeleteRuleParams {
                direction: Direction::Egress,
                id: 67890,
            };

            let result = service.delete_rule(params);

            assert!(result.is_ok());
        }

        #[test]
        fn test_delete_rule_by_id_not_found() {
            let mut mock = create_mock_with_loaded_programs();

            mock.expect_list_policy_rules_v4()
                .times(1)
                .returning(|_| Ok(vec![]));

            mock.expect_list_policy_rules_v6()
                .times(1)
                .returning(|_| Ok(vec![]));

            let mut service = PolicyService::new(Box::new(mock));

            let params = DeleteRuleParams {
                direction: Direction::Ingress,
                id: 99999,
            };

            let result = service.delete_rule(params);

            assert!(result.is_err());
            assert!(result.unwrap_err().to_string().contains("not found"));
        }

        #[test]
        fn test_list_rules_ingress() {
            let mut mock = create_mock_with_loaded_programs();

            let key = SrcLpmKeyV4::new(0, "172.16.0.0".parse::<Ipv4Addr>().unwrap(), 12);
            let entry = create_test_lpm_entry(99999, PolicyAction::Pass);

            mock.expect_list_policy_rules_v4()
                .times(1)
                .withf(|dir| *dir == Direction::Ingress)
                .return_once(move |_| Ok(vec![(key, LpmKeyV4::any(), entry)]));

            mock.expect_list_policy_rules_v6()
                .times(1)
                .withf(|dir| *dir == Direction::Ingress)
                .returning(|_| Ok(vec![]));

            let mut service = PolicyService::new(Box::new(mock));
            let (v4_rules, v6_rules) = service.list_rules(Direction::Ingress).unwrap();

            assert_eq!(v4_rules.len(), 1);
            assert_eq!(v6_rules.len(), 0);
            let prefixlen = v4_rules[0].0.addr_prefixlen();
            assert_eq!(prefixlen, 12); // src prefix
        }

        #[test]
        fn test_list_rules_egress() {
            let mut mock = create_mock_with_loaded_programs();

            mock.expect_list_policy_rules_v4()
                .times(1)
                .withf(|dir| *dir == Direction::Egress)
                .returning(|_| Ok(vec![]));

            mock.expect_list_policy_rules_v6()
                .times(1)
                .withf(|dir| *dir == Direction::Egress)
                .returning(|_| Ok(vec![]));

            let mut service = PolicyService::new(Box::new(mock));
            let (v4, v6) = service.list_rules(Direction::Egress).unwrap();

            assert_eq!(v4.len(), 0);
            assert_eq!(v6.len(), 0);
        }

        #[test]
        fn test_flush_rules_ingress() {
            let mut mock = create_mock_with_loaded_programs();

            // ifindex 5 → in scope; ifindex 9 → out of scope, must be left alone.
            let key1 = SrcLpmKeyV4::new(5, "192.168.1.0".parse::<Ipv4Addr>().unwrap(), 24);
            let entry1 = create_test_lpm_entry(111, PolicyAction::Drop);
            let key2 = SrcLpmKeyV4::new(5, "10.0.0.0".parse::<Ipv4Addr>().unwrap(), 8);
            let entry2 = create_test_lpm_entry(222, PolicyAction::Pass);
            let key_other = SrcLpmKeyV4::new(9, "172.16.0.0".parse::<Ipv4Addr>().unwrap(), 12);
            let entry_other = create_test_lpm_entry(333, PolicyAction::Pass);

            mock.expect_list_policy_rules_v4()
                .times(1)
                .return_once(move |_| {
                    Ok(vec![
                        (key1, LpmKeyV4::any(), entry1),
                        (key2, LpmKeyV4::any(), entry2),
                        (key_other, LpmKeyV4::any(), entry_other),
                    ])
                });

            mock.expect_list_policy_rules_v6()
                .times(1)
                .returning(|_| Ok(vec![]));

            mock.expect_delete_policy_rule_v4()
                .times(2)
                .withf(|_, _, &rule_id, _| rule_id == 111 || rule_id == 222)
                .returning(|_, _, _, _| Ok(()));

            mock.expect_clear_rule_stats()
                .times(2)
                .withf(|&rule_id, dir| {
                    (rule_id == 111 || rule_id == 222) && *dir == Direction::Ingress
                })
                .returning(|_, _| Ok(()));

            let mut service = PolicyService::new(Box::new(mock));
            let result = service.flush_rules(5, Direction::Ingress);

            assert!(result.is_ok());
            let op_result = result.unwrap();
            assert!(op_result.success);
            assert!(op_result.message.contains("2"));
            assert!(op_result.message.contains("ingress"));
        }
    }

    mod statistics {
        use super::*;

        #[test]
        fn test_get_rule_stats_existing_rule_ingress() {
            let mut mock = create_mock_with_loaded_programs();

            mock.expect_get_rule_stats()
                .times(1)
                .withf(|&rule_id, dir| rule_id == 12345 && *dir == Direction::Ingress)
                .returning(|_, _| {
                    Ok(Some(RuleStats {
                        packets: 1000,
                        bytes: 64000,
                        last_seen_ns: 123456789,
                        last_log_ns: 0,
                    }))
                });

            let mut service = PolicyService::new(Box::new(mock));
            let stats = service.get_rule_stats(12345, Direction::Ingress).unwrap();

            assert!(stats.is_some());
            let stats = stats.unwrap();
            assert_eq!(stats.packets, 1000);
            assert_eq!(stats.bytes, 64000);
            assert_eq!(stats.last_seen_ns, 123456789);
        }

        #[test]
        fn test_get_rule_stats_egress() {
            let mut mock = create_mock_with_loaded_programs();

            mock.expect_get_rule_stats()
                .times(1)
                .withf(|&rule_id, dir| rule_id == 12345 && *dir == Direction::Egress)
                .returning(|_, _| {
                    Ok(Some(RuleStats {
                        packets: 500,
                        bytes: 32000,
                        last_seen_ns: 0,
                        last_log_ns: 0,
                    }))
                });

            let mut service = PolicyService::new(Box::new(mock));
            let stats = service.get_rule_stats(12345, Direction::Egress).unwrap();

            assert!(stats.is_some());
            assert_eq!(stats.unwrap().packets, 500);
        }

        #[test]
        fn test_get_rule_stats_nonexistent() {
            let mut mock = create_mock_with_loaded_programs();

            mock.expect_get_rule_stats()
                .times(1)
                .returning(|_, _| Ok(None));

            let mut service = PolicyService::new(Box::new(mock));
            let stats = service.get_rule_stats(99999, Direction::Ingress).unwrap();

            assert!(stats.is_none());
        }

        #[test]
        fn test_get_global_stats_ingress() {
            let mut mock = create_mock_with_loaded_programs();

            mock.expect_get_global_stats()
                .times(1)
                .withf(|&ifindex, dir| ifindex == 2 && *dir == Direction::Ingress)
                .returning(|_, _| {
                    Ok(GlobalStats {
                        rx_packets: 50000,
                        rx_bytes: 3200000,
                        tx_packets: 0,
                        tx_bytes: 0,
                        policy_matches: 100,
                        policy_drops: 25,
                        policy_pass: 75,
                        policy_redirects: 0,
                        parse_errors: 5,
                        tail_calls: 10,
                        bum_packets: 1000,
                        non_ip_unicast: 500,
                        inspect_redirects: 0,
                        fragments: 0,
                        verdict_pass_packets: 0,
                        verdict_pass_bytes: 0,
                        verdict_drop_packets: 0,
                        verdict_drop_bytes: 0,
                        fib_forwarded_packets: 0,
                        fib_forwarded_bytes: 0,
                        fib_fallback_packets: 0,
                        urpf_drop_packets: 0,
                        urpf_drop_bytes: 0,
                        ..Default::default()
                    })
                });

            let mut service = PolicyService::new(Box::new(mock));
            let stats = service.get_global_stats(2, Direction::Ingress).unwrap();

            assert_eq!(stats.rx_packets, 50000);
            assert_eq!(stats.policy_drops, 25);
        }

        #[test]
        fn test_get_global_stats_egress() {
            let mut mock = create_mock_with_loaded_programs();

            mock.expect_get_global_stats()
                .times(1)
                .withf(|&ifindex, dir| ifindex == 2 && *dir == Direction::Egress)
                .returning(|_, _| {
                    Ok(GlobalStats {
                        tx_packets: 30000,
                        tx_bytes: 2000000,
                        ..Default::default()
                    })
                });

            let mut service = PolicyService::new(Box::new(mock));
            let stats = service.get_global_stats(2, Direction::Egress).unwrap();

            assert_eq!(stats.tx_packets, 30000);
        }

        #[test]
        fn test_get_ethertype_stats() {
            let mut mock = create_mock_with_loaded_programs();

            mock.expect_get_ethertype_stats()
                .times(1)
                .returning(|_, _| {
                    Ok(vec![
                        EthertypeStats {
                            ethertype: 0x0806,
                            packets: 500,
                        },
                        EthertypeStats {
                            ethertype: 0x88CC,
                            packets: 100,
                        },
                    ])
                });

            let mut service = PolicyService::new(Box::new(mock));
            let stats = service.get_ethertype_stats(2, Direction::Ingress).unwrap();

            assert_eq!(stats.len(), 2);
            assert_eq!(stats[0].ethertype, 0x0806);
        }
    }

    mod configuration {
        use super::*;

        #[test]
        fn test_set_default_action_pass_ingress() {
            let mut mock = create_mock_with_loaded_programs();

            mock.expect_set_default_action()
                .times(1)
                .withf(|action, dir, _ifindex| {
                    matches!(action, PolicyAction::Pass) && *dir == Direction::Ingress
                })
                .returning(|_, _, _| Ok(()));

            let mut service = PolicyService::new(Box::new(mock));
            let result =
                service.set_default_action(PolicyAction::Pass, Direction::Ingress, 1, "lo");

            assert!(result.is_ok());
            let op_result = result.unwrap();
            assert!(op_result.success);
            assert!(op_result.message.contains("Pass"));
        }

        #[test]
        fn test_set_default_action_drop_egress() {
            let mut mock = create_mock_with_loaded_programs();

            mock.expect_set_default_action()
                .times(1)
                .withf(|action, dir, _ifindex| {
                    matches!(action, PolicyAction::Drop) && *dir == Direction::Egress
                })
                .returning(|_, _, _| Ok(()));

            let mut service = PolicyService::new(Box::new(mock));
            let result = service.set_default_action(PolicyAction::Drop, Direction::Egress, 1, "lo");

            assert!(result.is_ok());
        }

        #[test]
        fn set_default_action_flushes_verdict_cache() {
            // Changing the default action seeds/changes the default-path verdict
            // (rule_id 0, never time-expires), so the cache MUST be flushed —
            // otherwise a DROP→PASS reset leaves stale DROP verdicts in place.
            // Build the mock by hand so we can assert the flush actually happens.
            let mut mock = MockBpfOperations::new();
            mock.expect_load_programs().returning(|| Ok(()));
            #[cfg(feature = "suricata")]
            mock.expect_get_inspect_config()
                .returning(|_| Ok(InspectConfig::default()));
            mock.expect_set_default_action()
                .times(1)
                .returning(|_, _, _| Ok(()));
            // The flush: list then delete each verdict for the direction.
            mock.expect_list_flow_verdicts()
                .times(1)
                .withf(|dir| *dir == Direction::Ingress)
                .returning(|_| Ok(vec![]));
            mock.expect_delete_flow_verdict().returning(|_, _| Ok(()));

            let mut service = PolicyService::new(Box::new(mock));
            let result =
                service.set_default_action(PolicyAction::Pass, Direction::Ingress, 1, "lo");
            assert!(result.is_ok());
        }

        #[test]
        fn test_register_tail_call_content_inspect_ingress() {
            let mut mock = create_mock_with_loaded_programs();

            mock.expect_register_tail_call()
                .times(1)
                .withf(|&slot, prog_name, dir| {
                    slot == 0 && prog_name == "content_inspect" && *dir == Direction::Ingress
                })
                .returning(|_, _, _| Ok(()));

            let mut service = PolicyService::new(Box::new(mock));
            let result = service.register_tail_call(0, "content_inspect", Direction::Ingress);

            assert!(result.is_ok());
            let op_result = result.unwrap();
            assert!(op_result.success);
            assert!(op_result.message.contains("content_inspect"));
        }

        #[test]
        fn test_register_tail_call_invalid_slot() {
            let mut mock = create_mock_with_loaded_programs();

            mock.expect_register_tail_call()
                .times(1)
                .returning(|_, _, _| Err(anyhow::anyhow!("Slot 1 exceeds maximum")));

            let mut service = PolicyService::new(Box::new(mock));
            let result = service.register_tail_call(1, "content_inspect", Direction::Ingress);

            assert!(result.is_err());
        }
    }

    mod ipv6_rules {
        use super::*;
        use std::net::Ipv6Addr;

        #[test]
        fn test_add_ipv6_rule() {
            let mut mock = create_mock_with_loaded_programs();

            mock.expect_get_attached_interfaces()
                .times(1)
                .returning(|| vec![iface_attachment("eth0", 2, "native", "ingress")]);

            mock.expect_add_policy_rule_v6()
                .times(1)
                .returning(|_, _, _, _| Ok(()));

            mock.expect_list_policy_rules_v4().returning(|_| Ok(vec![]));
            mock.expect_list_policy_rules_v6().returning(|_| Ok(vec![]));

            let mut service = PolicyService::new(Box::new(mock));

            let params = AddRuleParams {
                ifindex: 0,
                direction: Direction::Ingress,
                id: Some(77777),
                src: Some("2001:db8::/32".to_string()),
                dst: Some("2001:db8:1::/48".to_string()),
                sport: 0,
                dport: 443,
                protocol: "tcp".to_string(),
                actions: vec![(PolicyAction::Pass, 0, ActionParams::None)],
                sni: None,
                quic_version: 0,
                src_mac: None,
                dst_mac: None,
                expires_after_secs: None,
                schedule: None,
            };

            let result = service.add_rule(params);

            assert!(result.is_ok());
        }

        #[test]
        fn test_add_ipv6_rule_auto_converts_icmp_to_icmpv6() {
            use libc::IPPROTO_ICMPV6;

            let mut mock = create_mock_with_loaded_programs();

            mock.expect_get_attached_interfaces()
                .times(1)
                .returning(|| vec![iface_attachment("eth0", 2, "native", "ingress")]);

            mock.expect_add_policy_rule_v6()
                .times(1)
                .withf(move |_, _, rule, _| rule.protocol == IPPROTO_ICMPV6 as u8)
                .returning(|_, _, _, _| Ok(()));

            mock.expect_list_policy_rules_v4().returning(|_| Ok(vec![]));
            mock.expect_list_policy_rules_v6().returning(|_| Ok(vec![]));

            let mut service = PolicyService::new(Box::new(mock));

            let params = AddRuleParams {
                ifindex: 0,
                direction: Direction::Ingress,
                id: Some(88888),
                src: Some("2001:db8::/32".to_string()),
                dst: Some("::/0".to_string()),
                sport: 0,
                dport: 0,
                protocol: "icmp".to_string(),
                actions: vec![(PolicyAction::Drop, 0, ActionParams::None)],
                sni: None,
                quic_version: 0,
                src_mac: None,
                dst_mac: None,
                expires_after_secs: None,
                schedule: None,
            };

            let result = service.add_rule(params);

            assert!(result.is_ok());
        }

        #[test]
        fn test_delete_ipv6_rule_by_id() {
            let mut mock = create_mock_with_loaded_programs();

            mock.expect_list_policy_rules_v4()
                .times(1)
                .returning(|_| Ok(vec![]));

            let key = SrcLpmKeyV6::new(0, "2001:db8::".parse::<Ipv6Addr>().unwrap(), 32);
            let entry = create_test_lpm_entry(77777, PolicyAction::Drop);

            mock.expect_list_policy_rules_v6()
                .times(1)
                .return_once(move |_| Ok(vec![(key, LpmKeyV6::any(), entry)]));

            mock.expect_delete_policy_rule_v6()
                .times(1)
                .returning(|_, _, _, _| Ok(()));

            mock.expect_clear_rule_stats()
                .times(1)
                .withf(|&rule_id, dir| rule_id == 77777 && *dir == Direction::Ingress)
                .returning(|_, _| Ok(()));

            let mut service = PolicyService::new(Box::new(mock));

            let params = DeleteRuleParams {
                direction: Direction::Ingress,
                id: 77777,
            };

            let result = service.delete_rule(params);

            assert!(result.is_ok());
        }

        #[test]
        fn test_mixed_ip_version_fails() {
            let mut mock = create_mock_with_loaded_programs();

            mock.expect_get_attached_interfaces()
                .times(1)
                .returning(|| vec![iface_attachment("eth0", 2, "native", "ingress")]);

            let mut service = PolicyService::new(Box::new(mock));

            let params = AddRuleParams {
                ifindex: 0,
                direction: Direction::Ingress,
                id: Some(88888),
                src: Some("192.168.1.0/24".to_string()),
                dst: Some("2001:db8::/32".to_string()),
                sport: 0,
                dport: 0,
                protocol: "any".to_string(),
                actions: vec![(PolicyAction::Drop, 0, ActionParams::None)],
                sni: None,
                quic_version: 0,
                src_mac: None,
                dst_mac: None,
                expires_after_secs: None,
                schedule: None,
            };

            let result = service.add_rule(params);

            assert!(result.is_err());
            assert!(result.unwrap_err().to_string().contains("same IP version"));
        }
    }

    mod error_handling {
        use super::*;

        #[test]
        fn test_add_rule_bpf_error_propagates() {
            let mut mock = create_mock_with_loaded_programs();

            mock.expect_get_attached_interfaces()
                .times(1)
                .returning(|| vec![iface_attachment("eth0", 2, "native", "ingress")]);

            mock.expect_add_policy_rule_v4()
                .times(1)
                .returning(|_, _, _, _| Err(anyhow::anyhow!("BPF map full")));

            mock.expect_list_policy_rules_v4().returning(|_| Ok(vec![]));
            mock.expect_list_policy_rules_v6().returning(|_| Ok(vec![]));

            let mut service = PolicyService::new(Box::new(mock));

            let params = AddRuleParams {
                ifindex: 0,
                direction: Direction::Ingress,
                id: Some(12345),
                src: Some("192.168.1.0/24".to_string()),
                dst: None,
                sport: 0,
                dport: 0,
                protocol: "any".to_string(),
                actions: vec![(PolicyAction::Drop, 0, ActionParams::None)],
                sni: None,
                quic_version: 0,
                src_mac: None,
                dst_mac: None,
                expires_after_secs: None,
                schedule: None,
            };

            let result = service.add_rule(params);

            assert!(result.is_err());
            let err_msg = result.unwrap_err().to_string();
            assert!(
                err_msg.contains("BPF map full") || err_msg.contains("Failed to add rule"),
                "Expected error about BPF map or add rule, got: {}",
                err_msg
            );
        }

        // ── duplicate match-criteria rejection ───────────────────────────────

        /// Build params for a baseline IPv4 TCP rule used by the duplicate tests.
        fn dup_test_params(id: u64) -> AddRuleParams {
            AddRuleParams {
                ifindex: 0,
                direction: Direction::Ingress,
                id: Some(id),
                src: Some("192.168.1.0/24".to_string()),
                dst: Some("10.0.0.0/8".to_string()),
                sport: 0,
                dport: 80,
                protocol: "tcp".to_string(),
                actions: vec![(PolicyAction::Drop, 0, ActionParams::None)],
                sni: None,
                quic_version: 0,
                src_mac: None,
                dst_mac: None,
                expires_after_secs: None,
                schedule: None,
            }
        }

        /// An installed IPv4 rule whose keys match `dup_test_params`.
        fn dup_existing_v4(rule: L4Rule) -> (SrcLpmKeyV4, LpmKeyV4, L4Rule) {
            let src = SrcLpmKeyV4::new(0, "192.168.1.0".parse::<Ipv4Addr>().unwrap(), 24);
            let dst = LpmKeyV4::new("10.0.0.0".parse::<Ipv4Addr>().unwrap(), 8);
            (src, dst, rule)
        }

        /// Mock for the inactive-duplicate tests: nothing installed; expects
        /// `installs` rule installs.
        fn dup_inactive_mock(installs: usize) -> PolicyService {
            let mut mock = create_mock_with_loaded_programs();
            mock.expect_get_attached_interfaces()
                .returning(|| vec![iface_attachment("eth0", 2, "native", "ingress")]);
            mock.expect_list_policy_rules_v4().returning(|_| Ok(vec![]));
            mock.expect_list_policy_rules_v6().returning(|_| Ok(vec![]));
            mock.expect_add_policy_rule_v4()
                .times(installs)
                .returning(|_, _, _, _| Ok(()));
            mock.expect_add_mac_rule().returning(|_, _, _| Ok(()));
            PolicyService::new(Box::new(mock))
        }

        #[test]
        fn test_add_duplicate_of_inactive_scheduled_rule_rejected() {
            let mut service = dup_inactive_mock(0);
            register_inactive_scheduled(&mut service, dup_test_params(111));

            // Host bits and SNI case differ only cosmetically: still identical.
            let mut a = dup_test_params(111);
            a.sni = Some("*.Example.com".into());
            let mut service2 = dup_inactive_mock(0);
            register_inactive_scheduled(&mut service2, a);

            let msg = service
                .add_rule(dup_test_params(222))
                .unwrap_err()
                .to_string();
            assert!(
                msg.contains("identical match criteria") && msg.contains("111"),
                "expected duplicate error, got: {msg}"
            );

            let mut b = dup_test_params(222);
            b.src = Some("192.168.1.77/24".into());
            b.sni = Some("*.example.com".into());
            let msg = service2.add_rule(b).unwrap_err().to_string();
            assert!(msg.contains("111"), "expected duplicate error, got: {msg}");
        }

        #[test]
        fn test_add_rule_differing_from_inactive_scheduled_rule_accepted() {
            let mut service = dup_inactive_mock(3);
            register_inactive_scheduled(&mut service, dup_test_params(111));

            let mut p = dup_test_params(222);
            p.dport = 443;
            service.add_rule(p).unwrap();

            let mut p = dup_test_params(223);
            p.ifindex = 3;
            service.add_rule(p).unwrap();

            let mut p = dup_test_params(224);
            p.src_mac = Some([2, 0, 0, 0, 0, 1]);
            service.add_rule(p).unwrap();
        }

        #[test]
        fn test_scheduled_rule_activation_not_its_own_duplicate() {
            // The scheduler re-adds an inactive rule with its own id when its
            // window opens; it must not collide with its registry entry.
            let mut service = dup_inactive_mock(1);
            register_inactive_scheduled(&mut service, dup_test_params(111));
            service
                .add_rule_inner(dup_test_params(111), RuleOrigin::New, None)
                .unwrap();
        }

        #[test]
        fn test_add_duplicate_rule_rejected() {
            let mut mock = create_mock_with_loaded_programs();
            mock.expect_get_attached_interfaces()
                .returning(|| vec![iface_attachment("eth0", 2, "native", "ingress")]);

            let existing = dup_existing_v4(L4Rule {
                dport: 80,
                protocol: libc::IPPROTO_TCP as u8,
                rule_id: 111,
                num_actions: 1,
                ..L4Rule::default()
            });
            mock.expect_list_policy_rules_v4()
                .returning(move |_| Ok(vec![existing]));
            mock.expect_list_policy_rules_v6().returning(|_| Ok(vec![]));
            // The duplicate must never be installed.
            mock.expect_add_policy_rule_v4().times(0);

            let mut service = PolicyService::new(Box::new(mock));
            let result = service.add_rule(dup_test_params(222));

            assert!(result.is_err());
            let msg = result.unwrap_err().to_string();
            assert!(
                msg.contains("identical match criteria"),
                "expected duplicate error, got: {msg}"
            );
            assert!(
                msg.contains("111"),
                "should name existing rule id, got: {msg}"
            );
        }

        #[test]
        fn test_add_rule_different_port_allowed() {
            let mut mock = create_mock_with_loaded_programs();
            mock.expect_get_attached_interfaces()
                .returning(|| vec![iface_attachment("eth0", 2, "native", "ingress")]);

            // Existing rule matches everything except the destination port.
            let existing = dup_existing_v4(L4Rule {
                dport: 80,
                protocol: libc::IPPROTO_TCP as u8,
                rule_id: 111,
                num_actions: 1,
                ..L4Rule::default()
            });
            mock.expect_list_policy_rules_v4()
                .returning(move |_| Ok(vec![existing]));
            mock.expect_list_policy_rules_v6().returning(|_| Ok(vec![]));
            mock.expect_add_policy_rule_v4()
                .times(1)
                .returning(|_, _, _, _| Ok(()));

            let mut service = PolicyService::new(Box::new(mock));
            let mut params = dup_test_params(222);
            params.dport = 443; // different port → not a duplicate
            assert!(service.add_rule(params).is_ok());
        }

        #[test]
        fn test_add_rule_same_l4_different_sni_allowed() {
            let mut mock = create_mock_with_loaded_programs();
            mock.expect_get_attached_interfaces()
                .returning(|| vec![iface_attachment("eth0", 2, "native", "ingress")]);

            let existing = dup_existing_v4(L4Rule {
                dport: 443,
                protocol: libc::IPPROTO_TCP as u8,
                sni_match_type: crate::types::SNI_MATCH_EXACT,
                rule_id: 111,
                num_actions: 1,
                ..L4Rule::default()
            });
            mock.expect_list_policy_rules_v4()
                .returning(move |_| Ok(vec![existing]));
            mock.expect_list_policy_rules_v6().returning(|_| Ok(vec![]));
            // Existing rule's SNI pattern differs from the new one.
            mock.expect_lookup_sni_rule().returning(|_, _| {
                Ok(Some(SniRuleEntry::new(
                    crate::types::SNI_MATCH_EXACT,
                    "example.com",
                )))
            });
            mock.expect_add_policy_rule_v4()
                .times(1)
                .returning(|_, _, _, _| Ok(()));
            mock.expect_add_sni_rule()
                .times(1)
                .returning(|_, _, _| Ok(()));

            let mut service = PolicyService::new(Box::new(mock));
            let mut params = dup_test_params(222);
            params.dport = 443;
            params.sni = Some("other.com".to_string());
            assert!(service.add_rule(params).is_ok());
        }

        #[test]
        fn test_add_rule_same_sni_pattern_rejected() {
            let mut mock = create_mock_with_loaded_programs();
            mock.expect_get_attached_interfaces()
                .returning(|| vec![iface_attachment("eth0", 2, "native", "ingress")]);

            let existing = dup_existing_v4(L4Rule {
                dport: 443,
                protocol: libc::IPPROTO_TCP as u8,
                sni_match_type: crate::types::SNI_MATCH_EXACT,
                rule_id: 111,
                num_actions: 1,
                ..L4Rule::default()
            });
            mock.expect_list_policy_rules_v4()
                .returning(move |_| Ok(vec![existing]));
            mock.expect_list_policy_rules_v6().returning(|_| Ok(vec![]));
            mock.expect_lookup_sni_rule().returning(|_, _| {
                Ok(Some(SniRuleEntry::new(
                    crate::types::SNI_MATCH_EXACT,
                    "example.com",
                )))
            });
            mock.expect_add_policy_rule_v4().times(0);

            let mut service = PolicyService::new(Box::new(mock));
            let mut params = dup_test_params(222);
            params.dport = 443;
            params.sni = Some("example.com".to_string()); // identical SNI → duplicate
            let result = service.add_rule(params);
            assert!(result.is_err());
            assert!(result
                .unwrap_err()
                .to_string()
                .contains("identical match criteria"));
        }

        #[test]
        fn test_add_rule_same_l4_different_mac_allowed() {
            let mut mock = create_mock_with_loaded_programs();
            mock.expect_get_attached_interfaces()
                .returning(|| vec![iface_attachment("eth0", 2, "native", "ingress")]);

            let existing = dup_existing_v4(L4Rule {
                dport: 80,
                protocol: libc::IPPROTO_TCP as u8,
                mac_match_flags: crate::types::MAC_MATCH_SRC,
                rule_id: 111,
                num_actions: 1,
                ..L4Rule::default()
            });
            mock.expect_list_policy_rules_v4()
                .returning(move |_| Ok(vec![existing]));
            mock.expect_list_policy_rules_v6().returning(|_| Ok(vec![]));
            mock.expect_lookup_mac_rule().returning(|_, _| {
                Ok(Some(MacRuleEntry {
                    src_mac: [0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA],
                    dst_mac: [0u8; 6],
                }))
            });
            mock.expect_add_policy_rule_v4()
                .times(1)
                .returning(|_, _, _, _| Ok(()));
            mock.expect_add_mac_rule()
                .times(1)
                .returning(|_, _, _| Ok(()));

            let mut service = PolicyService::new(Box::new(mock));
            let mut params = dup_test_params(222);
            // Same L4 tuple, but a different source MAC → not a duplicate.
            params.src_mac = Some([0xBB, 0xBB, 0xBB, 0xBB, 0xBB, 0xBB]);
            assert!(service.add_rule(params).is_ok());
        }

        #[test]
        fn test_add_rule_same_id_not_self_duplicate() {
            // Restore / scheduler re-activation re-adds a rule with the same id;
            // the existing entry with that id must not count as a duplicate.
            let mut mock = create_mock_with_loaded_programs();
            mock.expect_get_attached_interfaces()
                .returning(|| vec![iface_attachment("eth0", 2, "native", "ingress")]);

            let existing = dup_existing_v4(L4Rule {
                dport: 80,
                protocol: libc::IPPROTO_TCP as u8,
                rule_id: 222,
                num_actions: 1,
                ..L4Rule::default()
            });
            mock.expect_list_policy_rules_v4()
                .returning(move |_| Ok(vec![existing]));
            mock.expect_list_policy_rules_v6().returning(|_| Ok(vec![]));
            mock.expect_add_policy_rule_v4()
                .times(1)
                .returning(|_, _, _, _| Ok(()));

            let mut service = PolicyService::new(Box::new(mock));
            // Same id (222) as the installed rule → allowed.
            assert!(service.add_rule(dup_test_params(222)).is_ok());
        }

        #[test]
        fn test_attach_ingress_failure_propagates() {
            let mut mock = create_mock_with_loaded_programs();

            mock.expect_attach_ingress()
                .times(1)
                .returning(|_, _| Err(anyhow::anyhow!("Interface not found")));

            let mut service = PolicyService::new(Box::new(mock));
            let result = service.attach_ingress("nonexistent", XdpMode::Native);

            assert!(result.is_err());
            assert!(result.unwrap_err().to_string().contains("attach"));
        }

        #[test]
        fn test_invalid_protocol() {
            let mut mock = create_mock_with_loaded_programs();

            mock.expect_get_attached_interfaces()
                .times(1)
                .returning(|| vec![iface_attachment("eth0", 2, "native", "ingress")]);

            let mut service = PolicyService::new(Box::new(mock));

            let params = AddRuleParams {
                ifindex: 0,
                direction: Direction::Ingress,
                id: Some(12345),
                src: Some("192.168.1.0/24".to_string()),
                dst: None,
                sport: 0,
                dport: 0,
                protocol: "invalid_proto".to_string(),
                actions: vec![(PolicyAction::Drop, 0, ActionParams::None)],
                sni: None,
                quic_version: 0,
                src_mac: None,
                dst_mac: None,
                expires_after_secs: None,
                schedule: None,
            };

            let result = service.add_rule(params);

            assert!(result.is_err());
            assert!(result.unwrap_err().to_string().contains("Unknown protocol"));
        }

        #[test]
        fn test_invalid_cidr() {
            let mut mock = create_mock_with_loaded_programs();

            mock.expect_get_attached_interfaces()
                .times(1)
                .returning(|| vec![iface_attachment("eth0", 2, "native", "ingress")]);

            let mut service = PolicyService::new(Box::new(mock));

            let params = AddRuleParams {
                ifindex: 0,
                direction: Direction::Ingress,
                id: Some(12345),
                src: Some("not-a-cidr".to_string()),
                dst: None,
                sport: 0,
                dport: 0,
                protocol: "any".to_string(),
                actions: vec![(PolicyAction::Drop, 0, ActionParams::None)],
                sni: None,
                quic_version: 0,
                src_mac: None,
                dst_mac: None,
                expires_after_secs: None,
                schedule: None,
            };

            let result = service.add_rule(params);

            assert!(result.is_err());
            assert!(result
                .unwrap_err()
                .to_string()
                .contains("Invalid source CIDR"));
        }
    }

    mod lpm_nesting {
        use super::*;
        use std::net::Ipv6Addr;

        #[test]
        fn rust_constant_matches_bpf_header() {
            let header = include_str!("../bpf/include/policy_common.h");
            let line = header
                .lines()
                .find(|l| l.starts_with("#define MAX_LPM_ANCESTORS "))
                .expect("MAX_LPM_ANCESTORS in policy_common.h");
            let value: usize = line.split_whitespace().nth(2).unwrap().parse().unwrap();
            assert_eq!(value, MAX_LPM_ANCESTORS);
        }

        fn v4(s: &str) -> ([u8; 4], u32) {
            let n: ipnetwork::Ipv4Network = s.parse().unwrap();
            (n.network().octets(), n.prefix() as u32)
        }

        fn depth_v4(existing: &[&str], new: &str) -> usize {
            let ex: Vec<_> = existing.iter().map(|s| v4(s)).collect();
            let n = v4(new);
            lpm_nesting_depth(ex.iter().map(|(a, l)| (&a[..], *l)), (&n.0[..], n.1))
        }

        #[test]
        fn depth_counts_ancestors_and_descendants() {
            assert_eq!(depth_v4(&[], "10.0.0.0/8"), 1);
            // Ancestors of the new prefix.
            assert_eq!(depth_v4(&["0.0.0.0/0", "10.0.0.0/8"], "10.1.0.0/16"), 3);
            // Descendants: the deepest chain below the new prefix counts.
            assert_eq!(
                depth_v4(&["10.1.2.0/24", "10.1.2.3/32", "10.9.0.0/16"], "10.0.0.0/8"),
                3
            );
            // Inserted in the middle of a chain.
            assert_eq!(depth_v4(&["0.0.0.0/0", "10.1.2.3/32"], "10.1.0.0/16"), 3);
            // Siblings and unrelated prefixes don't stack.
            assert_eq!(
                depth_v4(
                    &["10.1.0.0/16", "10.2.0.0/16", "192.168.0.0/16"],
                    "10.3.0.0/16"
                ),
                1
            );
            // Duplicates (several rules on one prefix) count once.
            assert_eq!(
                depth_v4(&["0.0.0.0/0", "0.0.0.0/0", "10.0.0.0/8"], "10.0.0.0/8"),
                2
            );
            // Non-byte-aligned prefixes.
            assert_eq!(depth_v4(&["10.0.0.0/9"], "10.128.0.0/9"), 1);
            assert_eq!(depth_v4(&["10.0.0.0/9", "10.0.0.0/7"], "10.64.0.0/10"), 3);
        }

        #[test]
        fn depth_v6() {
            let p = |s: &str| {
                let n: ipnetwork::Ipv6Network = s.parse().unwrap();
                (n.network().octets(), n.prefix() as u32)
            };
            let ex = [p("::/0"), p("2001:db8::/32"), p("2001:db8:1::/48")];
            let n = p("2001:db8:1:2::/64");
            assert_eq!(
                lpm_nesting_depth(ex.iter().map(|(a, l)| (&a[..], *l)), (&n.0[..], n.1)),
                4
            );
        }

        /// Seven nested src prefixes around 10.1.2.3 on ifindex 2: /0 /8 /16 /20 /24 /28 /32.
        const NESTED: [&str; 7] = [
            "0.0.0.0/0",
            "10.0.0.0/8",
            "10.1.0.0/16",
            "10.1.0.0/20",
            "10.1.2.0/24",
            "10.1.2.0/28",
            "10.1.2.3/32",
        ];

        fn installed_src_v4(
            prefixes: &[&str],
            ifindex: u32,
        ) -> Vec<(SrcLpmKeyV4, LpmKeyV4, L4Rule)> {
            prefixes
                .iter()
                .enumerate()
                .map(|(i, s)| {
                    let (a, l) = v4(s);
                    (
                        SrcLpmKeyV4::new(ifindex, Ipv4Addr::from(a), l as u8),
                        LpmKeyV4::any(),
                        L4Rule {
                            rule_id: 100 + i as u64,
                            num_actions: 1,
                            ..L4Rule::default()
                        },
                    )
                })
                .collect()
        }

        fn params(ifindex: u32, src: &str, dst: &str) -> AddRuleParams {
            AddRuleParams {
                ifindex,
                direction: Direction::Ingress,
                id: Some(999),
                src: Some(src.to_string()),
                dst: Some(dst.to_string()),
                sport: 0,
                dport: 0,
                protocol: "any".to_string(),
                actions: vec![(PolicyAction::Drop, 0, ActionParams::None)],
                sni: None,
                quic_version: 0,
                src_mac: None,
                dst_mac: None,
                expires_after_secs: None,
                schedule: None,
            }
        }

        fn service_with(
            installed: Vec<(SrcLpmKeyV4, LpmKeyV4, L4Rule)>,
            expect_add: usize,
        ) -> PolicyService {
            let mut mock = create_mock_with_loaded_programs();
            mock.expect_get_attached_interfaces()
                .returning(|| vec![iface_attachment("eth0", 2, "native", "ingress")]);
            mock.expect_list_policy_rules_v4()
                .returning(move |_| Ok(installed.clone()));
            mock.expect_list_policy_rules_v6().returning(|_| Ok(vec![]));
            mock.expect_add_policy_rule_v4()
                .times(expect_add)
                .returning(|_, _, _, _| Ok(()));
            PolicyService::new(Box::new(mock))
        }

        #[test]
        fn src_nesting_beyond_walk_depth_rejected() {
            // Six installed (/0 .. /28); adding the /32 makes seven, so a
            // packet from 10.1.2.3 would never reach the /0.
            let mut service = service_with(installed_src_v4(&NESTED[..6], 2), 0);
            let err = service
                .add_rule(params(2, NESTED[6], "0.0.0.0/0"))
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("Source prefix") && err.contains("max 6"),
                "{err}"
            );
        }

        #[test]
        fn src_nesting_rejected_when_inserted_mid_chain() {
            let installed: Vec<&str> = NESTED
                .iter()
                .copied()
                .filter(|s| *s != "10.1.0.0/20")
                .collect();
            let mut service = service_with(installed_src_v4(&installed, 2), 0);
            assert!(service
                .add_rule(params(2, "10.1.0.0/20", "0.0.0.0/0"))
                .is_err());
        }

        #[test]
        fn src_nesting_at_walk_depth_accepted() {
            let mut service = service_with(installed_src_v4(&NESTED[..5], 2), 1);
            service.add_rule(params(2, NESTED[5], "0.0.0.0/0")).unwrap();
        }

        #[test]
        fn inactive_scheduled_rule_counts_towards_nesting() {
            // Five installed (/0 .. /24) plus a scheduled /28 that is outside
            // its window (no map entries).  Installing the /32 now would leave
            // the /28 unable to activate later, so it is refused.
            let mut service = service_with(installed_src_v4(&NESTED[..5], 2), 0);
            let mut sched = params(2, NESTED[5], "0.0.0.0/0");
            sched.id = Some(555);
            register_inactive_scheduled(&mut service, sched);

            let err = service
                .add_rule(params(2, NESTED[6], "0.0.0.0/0"))
                .unwrap_err()
                .to_string();
            assert!(err.contains("Source prefix"), "{err}");
        }

        #[test]
        fn src_nesting_is_per_interface() {
            // The same six prefixes on another interface don't count.
            let mut service = service_with(installed_src_v4(&NESTED[..6], 3), 1);
            service.add_rule(params(2, NESTED[6], "0.0.0.0/0")).unwrap();
        }

        #[test]
        fn dst_nesting_beyond_walk_depth_rejected() {
            // Six nested dst prefixes under one src group.
            let src = SrcLpmKeyV4::new(2, Ipv4Addr::new(192, 168, 0, 0), 16);
            let installed: Vec<_> = NESTED[..6]
                .iter()
                .enumerate()
                .map(|(i, s)| {
                    let (a, l) = v4(s);
                    (
                        src,
                        LpmKeyV4::new(Ipv4Addr::from(a), l as u8),
                        L4Rule {
                            rule_id: 100 + i as u64,
                            num_actions: 1,
                            ..L4Rule::default()
                        },
                    )
                })
                .collect();
            let mut service = service_with(installed.clone(), 0);
            let err = service
                .add_rule(params(2, "192.168.0.0/16", NESTED[6]))
                .unwrap_err()
                .to_string();
            assert!(err.contains("Destination prefix"), "{err}");

            // Under a different src group the same dst is only one deep.
            let mut service = service_with(installed, 1);
            service
                .add_rule(params(2, "192.168.1.0/24", NESTED[6]))
                .unwrap();
        }

        #[test]
        fn src_nesting_beyond_walk_depth_rejected_v6() {
            let mut mock = create_mock_with_loaded_programs();
            mock.expect_get_attached_interfaces()
                .returning(|| vec![iface_attachment("eth0", 2, "native", "ingress")]);
            mock.expect_list_policy_rules_v4().returning(|_| Ok(vec![]));
            let base: Ipv6Addr = "2001:db8:1:2:3:4:5:6".parse().unwrap();
            let installed: Vec<_> = [0u8, 16, 32, 48, 64, 96]
                .iter()
                .map(|l| {
                    let n = ipnetwork::Ipv6Network::new(base, *l).unwrap();
                    (
                        SrcLpmKeyV6::new(2, n.network(), *l),
                        LpmKeyV6::any(),
                        L4Rule {
                            rule_id: 100 + *l as u64,
                            num_actions: 1,
                            ..L4Rule::default()
                        },
                    )
                })
                .collect();
            mock.expect_list_policy_rules_v6()
                .returning(move |_| Ok(installed.clone()));
            mock.expect_add_policy_rule_v6().times(0);
            let mut service = PolicyService::new(Box::new(mock));
            let err = service
                .add_rule(params(2, "2001:db8:1:2:3:4:5:6/128", "::/0"))
                .unwrap_err()
                .to_string();
            assert!(err.contains("Source prefix"), "{err}");
        }
    }

    mod clear_stats {
        use super::*;

        #[test]
        fn test_clear_global_stats_ingress() {
            let mut mock = create_mock_with_loaded_programs();

            mock.expect_clear_global_stats()
                .times(1)
                .withf(|&ifindex, dir| ifindex == 2 && *dir == Direction::Ingress)
                .returning(|_, _| Ok(()));

            let mut service = PolicyService::new(Box::new(mock));
            let result = service.clear_global_stats(2, Direction::Ingress);

            assert!(result.is_ok());
        }

        #[test]
        fn test_clear_rule_stats_egress() {
            let mut mock = create_mock_with_loaded_programs();

            mock.expect_clear_rule_stats()
                .times(1)
                .withf(|&rule_id, dir| rule_id == 123 && *dir == Direction::Egress)
                .returning(|_, _| Ok(()));

            let mut service = PolicyService::new(Box::new(mock));
            let result = service.clear_rule_stats(123, Direction::Egress);

            assert!(result.is_ok());
        }

        #[test]
        fn test_clear_all_rule_stats() {
            let mut mock = create_mock_with_loaded_programs();

            mock.expect_clear_all_rule_stats()
                .times(1)
                .withf(|dir| *dir == Direction::Ingress)
                .returning(|_| Ok(()));

            let mut service = PolicyService::new(Box::new(mock));
            let result = service.clear_all_rule_stats(Direction::Ingress);

            assert!(result.is_ok());
        }

        #[test]
        fn test_clear_ethertype_stats() {
            let mut mock = create_mock_with_loaded_programs();

            mock.expect_clear_ethertype_stats()
                .times(1)
                .returning(|_, _| Ok(()));

            let mut service = PolicyService::new(Box::new(mock));
            let result = service.clear_ethertype_stats(2, Direction::Ingress);

            assert!(result.is_ok());
        }

        #[test]
        fn test_clear_interface_stats() {
            let mut mock = create_mock_with_loaded_programs();

            mock.expect_clear_interface_stats()
                .times(1)
                .returning(|_, _| Ok(()));

            let mut service = PolicyService::new(Box::new(mock));
            let result = service.clear_interface_stats(2, Direction::Egress);

            assert!(result.is_ok());
        }

        #[test]
        fn test_clear_all_stats() {
            let mut mock = create_mock_with_loaded_programs();

            mock.expect_clear_all_stats().times(1).returning(|| Ok(()));

            let mut service = PolicyService::new(Box::new(mock));
            let result = service.clear_all_stats();

            assert!(result.is_ok());
        }
    }

    mod protocol_parsing {
        use super::*;
        use libc::{IPPROTO_ICMP, IPPROTO_ICMPV6, IPPROTO_TCP, IPPROTO_UDP};

        #[test]
        fn test_parse_protocol_names() {
            assert_eq!(*TryInto::<Protocol>::try_into("any").unwrap(), 0);
            assert_eq!(
                *TryInto::<Protocol>::try_into("icmp").unwrap(),
                IPPROTO_ICMP as u8
            );
            assert_eq!(
                *TryInto::<Protocol>::try_into("tcp").unwrap(),
                IPPROTO_TCP as u8
            );
            assert_eq!(
                *TryInto::<Protocol>::try_into("udp").unwrap(),
                IPPROTO_UDP as u8
            );
            assert_eq!(
                *TryInto::<Protocol>::try_into("icmpv6").unwrap(),
                IPPROTO_ICMPV6 as u8
            );
        }

        #[test]
        fn test_parse_protocol_case_insensitive() {
            assert_eq!(
                *TryInto::<Protocol>::try_into("TCP").unwrap(),
                IPPROTO_TCP as u8
            );
            assert_eq!(
                *TryInto::<Protocol>::try_into("Tcp").unwrap(),
                IPPROTO_TCP as u8
            );
            assert_eq!(
                *TryInto::<Protocol>::try_into("UDP").unwrap(),
                IPPROTO_UDP as u8
            );
        }

        #[test]
        fn test_parse_protocol_numeric() {
            assert_eq!(
                *TryInto::<Protocol>::try_into("6").unwrap(),
                IPPROTO_TCP as u8
            );
            assert_eq!(
                *TryInto::<Protocol>::try_into("17").unwrap(),
                IPPROTO_UDP as u8
            );
            assert_eq!(*TryInto::<Protocol>::try_into("132").unwrap(), 132); // SCTP
        }
    }

    // ── Scheduler tests ──────────────────────────────────────────────────────

    mod scheduler {
        use super::*;
        use chrono::TimeZone;

        /// Build a minimal `AddRuleParams` for ingress PASS any/any.
        fn pass_rule_params() -> AddRuleParams {
            AddRuleParams {
                ifindex: 0,
                direction: Direction::Ingress,
                id: None,
                src: Some("10.0.0.0/8".to_string()),
                dst: None,
                sport: 0,
                dport: 0,
                protocol: "any".to_string(),
                actions: vec![(PolicyAction::Pass, 0, ActionParams::None)],
                sni: None,
                quic_version: 0,
                src_mac: None,
                dst_mac: None,
                expires_after_secs: Some(60),
                schedule: None,
            }
        }

        /// Create a mock that accepts an `add_policy_rule_v4` call (rule install).
        fn mock_for_add() -> MockBpfOperations {
            let mut mock = MockBpfOperations::new();
            mock.expect_load_programs().returning(|| Ok(()));
            #[cfg(feature = "suricata")]
            mock.expect_get_inspect_config()
                .returning(|_| Ok(InspectConfig::default()));
            mock.expect_get_attached_interfaces()
                .returning(|| vec![iface_attachment("eth0", 2, "native", "ingress")]);
            mock.expect_add_policy_rule_v4()
                .returning(|_, _, _, _| Ok(()));
            mock.expect_flush_sni_rules().returning(|_| Ok(()));
            mock.expect_flush_mac_rules().returning(|_| Ok(()));
            // Duplicate-match check lists existing rules before each install.
            mock.expect_list_policy_rules_v4().returning(|_| Ok(vec![]));
            mock.expect_list_policy_rules_v6().returning(|_| Ok(vec![]));
            expect_verdict_flush(&mut mock);
            mock
        }

        /// Rule mutations flush the flow-verdict cache (invalidate_flow_verdicts).
        /// Add no-op expectations (empty cache) so inline mocks tolerate the sweep.
        fn expect_verdict_flush(mock: &mut MockBpfOperations) {
            mock.expect_list_flow_verdicts().returning(|_| Ok(vec![]));
            mock.expect_delete_flow_verdict().returning(|_, _| Ok(()));
        }

        /// Helper: build a schedule window for "Mon 09:00–Mon 17:00 UTC".
        fn mon_9_to_17() -> RuleScheduleParams {
            RuleScheduleParams {
                windows: vec![WeeklyWindowParams {
                    start: WeeklyTimePointParams {
                        day_of_week: 1,
                        hour: 9,
                        minute: 0,
                    },
                    end: WeeklyTimePointParams {
                        day_of_week: 1,
                        hour: 17,
                        minute: 0,
                    },
                }],
                timezone: "UTC".to_string(),
            }
        }

        // ── TTL rules across a restart ──────────────────────────────────────

        /// Restore a 60-second rule that ends at `expires_at`, at `now`.
        /// Returns the service and the time its timer was set to.
        fn restore_ttl_rule(
            expires_at: Option<DateTime<Utc>>,
            now: DateTime<Utc>,
        ) -> (PolicyService, Option<std::time::Duration>) {
            let store = crate::server::state_store::InMemoryStateStore::new();
            store.save_rule(5, &pass_rule_params(), expires_at).unwrap();
            let mut mock = mock_for_add();
            mock.expect_finish_takeover().return_const(());
            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
            let mut service =
                PolicyService::new_with_state(Box::new(mock), Box::new(store), true, true)
                    .with_clock(Box::new(MockClock { now }))
                    .with_timer_sender(tx);
            let start = tokio::time::Instant::now();
            service.restore_from_store().unwrap();
            let timer = match rx.try_recv() {
                Ok(QueueCmd::Insert { rule_id: 5, at }) => Some(at - start),
                _ => None,
            };
            (service, timer)
        }

        fn saved_end(service: &PolicyService) -> Vec<Option<DateTime<Utc>>> {
            let rules = service.state_store_for_test().load_rules().unwrap();
            rules.iter().map(|r| r.expires_at).collect()
        }

        fn assert_about(timer: Option<std::time::Duration>, secs: u64) {
            let t = timer.expect("no timer set").as_secs_f64();
            assert!((t - secs as f64).abs() < 5.0, "timer after {t}s");
        }

        #[test]
        fn test_restored_ttl_rule_keeps_its_end() {
            let now = Utc.with_ymd_and_hms(2024, 1, 8, 12, 0, 0).unwrap();
            let end = now + chrono::Duration::seconds(20);
            let (service, timer) = restore_ttl_rule(Some(end), now);
            assert_about(timer, 20);
            assert_eq!(saved_end(&service), vec![Some(end)]);
            assert!(matches!(
                service.list_managed_rules()[0].lifecycle,
                RuleLifecycleKind::Ttl { expires_at } if expires_at == end
            ));
        }

        #[test]
        fn test_ttl_rule_that_ended_while_stopped_is_dropped() {
            let now = Utc.with_ymd_and_hms(2024, 1, 8, 12, 0, 0).unwrap();
            let (service, timer) = restore_ttl_rule(Some(now), now);
            assert!(timer.is_none());
            assert!(service.list_managed_rules().is_empty());
            assert!(saved_end(&service).is_empty());
        }

        /// Saved by a version that didn't save the end: starts over once.
        #[test]
        fn test_restored_ttl_rule_without_end_gets_one() {
            let now = Utc.with_ymd_and_hms(2024, 1, 8, 12, 0, 0).unwrap();
            let (service, timer) = restore_ttl_rule(None, now);
            assert_about(timer, 60);
            let end = now + chrono::Duration::seconds(60);
            assert_eq!(saved_end(&service), vec![Some(end)]);
        }

        /// The clock can be years behind until it is synchronised.  The saved
        /// end stays right for the next restart.
        #[test]
        fn test_restored_ttl_rule_with_a_clock_far_behind() {
            let end = Utc.with_ymd_and_hms(2024, 1, 8, 12, 0, 20).unwrap();
            let now = Utc.with_ymd_and_hms(2000, 1, 1, 0, 0, 0).unwrap();
            let (service, timer) = restore_ttl_rule(Some(end), now);
            assert_about(timer, 60);
            assert_eq!(saved_end(&service), vec![Some(end)]);
        }

        #[test]
        fn test_new_ttl_rule_saves_its_end() {
            let now = Utc.with_ymd_and_hms(2024, 1, 8, 12, 0, 0).unwrap();
            let mut service = PolicyService::new(Box::new(mock_for_add()))
                .with_clock(Box::new(MockClock { now }));
            service.add_rule(pass_rule_params()).unwrap();
            let end = now + chrono::Duration::seconds(60);
            assert_eq!(saved_end(&service), vec![Some(end)]);
        }

        // ── add_rules_batch ──────────────────────────────────────────────────

        #[test]
        fn test_batch_registers_ttl_and_scheduled_rules() {
            // Monday 08:00, an hour before the window opens
            let now = Utc.with_ymd_and_hms(2024, 1, 8, 8, 0, 0).unwrap();
            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
            let mut service = PolicyService::new(Box::new(mock_for_add()))
                .with_clock(Box::new(MockClock { now }))
                .with_timer_sender(tx);
            let start = tokio::time::Instant::now();

            let rule = |id, ttl, schedule| AddRuleParams {
                id: Some(id),
                dport: id as u16,
                expires_after_secs: ttl,
                schedule,
                ..pass_rule_params()
            };
            let new = |rule| (rule, RuleOrigin::New);
            let results = service.add_rules_batch(
                vec![
                    new(rule(1, Some(60), None)),
                    new(rule(2, Some(60), Some(mon_9_to_17()))),
                    new(rule(3, None, Some(mon_9_to_17()))),
                    new(rule(4, None, None)),
                ],
                Direction::Ingress,
            );
            let ids: Vec<_> = results.iter().map(|r| r.rule_id).collect();
            assert_eq!(ids, vec![Some(1), None, Some(3), Some(4)]);
            let error = results[1].error.as_deref().unwrap();
            assert!(error.contains("mutually exclusive"), "{error}");

            let end = now + chrono::Duration::seconds(60);
            let mut managed = service.list_managed_rules();
            managed.sort_by_key(|r| r.rule_id);
            assert_eq!(managed.len(), 2);
            assert_eq!(managed[0].state, RuleState::Active);
            assert!(matches!(
                managed[0].lifecycle,
                RuleLifecycleKind::Ttl { expires_at } if expires_at == end
            ));
            assert_eq!(managed[1].rule_id, 3);
            assert_eq!(managed[1].state, RuleState::Inactive);

            let mut timers = Vec::new();
            while let Ok(QueueCmd::Insert { rule_id, at }) = rx.try_recv() {
                timers.push((rule_id, at - start));
            }
            assert_eq!(timers.len(), 2);
            assert_eq!((timers[0].0, timers[1].0), (1, 3));
            assert_about(Some(timers[0].1), 60);
            assert_about(Some(timers[1].1), 3600);

            let mut saved = service.state_store_for_test().load_rules().unwrap();
            saved.sort_by_key(|r| r.id);
            let ends: Vec<_> = saved.iter().map(|r| (r.id, r.expires_at)).collect();
            assert_eq!(ends, vec![(1, Some(end)), (3, None), (4, None)]);
        }

        // ── rule IDs ─────────────────────────────────────────────────────────

        type MapEntry = (Direction, SrcLpmKeyV4, LpmKeyV4, L4Rule);

        /// The IPv4 rule map, kept by the mock, and the sidecar entries removed.
        #[derive(Default)]
        struct Maps {
            rules: Vec<MapEntry>,
            full: bool,
            sni_deleted: usize,
            mac_deleted: usize,
        }

        impl Maps {
            fn sources(&self) -> Vec<(Direction, [u8; 4])> {
                self.rules.iter().map(|(d, s, _, _)| (*d, s.addr)).collect()
            }
        }

        type SharedMaps = std::sync::Arc<std::sync::Mutex<Maps>>;

        /// A service with programs attached in both directions, at Monday 08:00,
        /// an hour before the window of `mon_9_to_17` opens.
        fn service_with_maps() -> (
            PolicyService,
            SharedMaps,
            tokio::sync::mpsc::UnboundedReceiver<QueueCmd>,
        ) {
            let now = Utc.with_ymd_and_hms(2024, 1, 8, 8, 0, 0).unwrap();
            let maps = SharedMaps::default();
            let mut mock = create_mock_with_loaded_programs();
            mock.expect_get_attached_interfaces().returning(|| {
                vec![
                    iface_attachment("eth0", 2, "native", "ingress"),
                    iface_attachment("eth0", 2, "tc", "egress"),
                ]
            });
            let m = maps.clone();
            mock.expect_list_policy_rules_v4().returning(move |dir| {
                let m = m.lock().unwrap();
                let rules = m.rules.iter().filter(|(d, ..)| *d == dir);
                Ok(rules.map(|(_, s, d, r)| (*s, *d, *r)).collect())
            });
            mock.expect_list_policy_rules_v6().returning(|_| Ok(vec![]));
            let m = maps.clone();
            mock.expect_add_policy_rule_v4()
                .returning(move |src, dst, rule, dir| {
                    let mut m = m.lock().unwrap();
                    if m.full {
                        anyhow::bail!("map full");
                    }
                    m.rules.retain(|(d, s, _, r)| {
                        !(*d == dir && s.as_bytes() == src.as_bytes() && r.rule_id == rule.rule_id)
                    });
                    m.rules.push((dir, *src, *dst, *rule));
                    Ok(())
                });
            let m = maps.clone();
            mock.expect_delete_policy_rule_v4()
                .returning(move |src, _, id, dir| {
                    m.lock().unwrap().rules.retain(|(d, s, _, r)| {
                        !(*d == dir && s.as_bytes() == src.as_bytes() && r.rule_id == id)
                    });
                    Ok(())
                });
            mock.expect_clear_rule_stats().returning(|_, _| Ok(()));
            mock.expect_add_sni_rule().returning(|_, _, _| Ok(()));
            mock.expect_add_mac_rule().returning(|_, _, _| Ok(()));
            let m = maps.clone();
            mock.expect_delete_sni_rule().returning(move |_, _| {
                m.lock().unwrap().sni_deleted += 1;
                Ok(())
            });
            let m = maps.clone();
            mock.expect_delete_mac_rule().returning(move |_, _| {
                m.lock().unwrap().mac_deleted += 1;
                Ok(())
            });
            let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
            let service = PolicyService::new(Box::new(mock))
                .with_clock(Box::new(MockClock { now }))
                .with_timer_sender(tx);
            (service, maps, rx)
        }

        /// Add `old`, then `new` in its place, under the same ID.  Returns the
        /// service, the time its timer is set to in the end, and the rule map.
        fn replace_rule(
            old: AddRuleParams,
            new: AddRuleParams,
        ) -> (PolicyService, Option<std::time::Duration>, SharedMaps) {
            let (mut service, maps, mut rx) = service_with_maps();
            let start = tokio::time::Instant::now();
            let id = Some(1);
            service.add_rule(AddRuleParams { id, ..old }).unwrap();
            service.replace_rule(AddRuleParams { id, ..new }).unwrap();
            let mut timer = None;
            while let Ok(cmd) = rx.try_recv() {
                timer = match cmd {
                    QueueCmd::Insert { at, .. } => Some(at - start),
                    QueueCmd::Remove { .. } => None,
                };
            }
            (service, timer, maps)
        }

        fn sources(maps: &SharedMaps) -> Vec<(Direction, [u8; 4])> {
            maps.lock().unwrap().sources()
        }

        const IN: Direction = Direction::Ingress;
        const OUT: Direction = Direction::Egress;

        fn rule_from(src: &str, expires_after_secs: Option<u32>) -> AddRuleParams {
            AddRuleParams {
                src: Some(src.to_string()),
                expires_after_secs,
                ..pass_rule_params()
            }
        }

        fn egress(rule: AddRuleParams) -> AddRuleParams {
            AddRuleParams {
                direction: Direction::Egress,
                ..rule
            }
        }

        fn scheduled(rule: AddRuleParams) -> AddRuleParams {
            AddRuleParams {
                schedule: Some(mon_9_to_17()),
                ..rule
            }
        }

        #[test]
        fn generated_ids_fit_a_javascript_number() {
            let ids: HashSet<u64> = (0..1000).map(|_| random_rule_id().unwrap()).collect();
            assert_eq!(ids.len(), 1000);
            assert!(ids.iter().all(|id| (1..1 << 53).contains(id)));
            // Spread over the whole range, unlike timestamps
            assert!(ids.iter().any(|id| *id > 1 << 52));
            assert!(ids.iter().any(|id| *id < 1 << 52));
        }

        #[test]
        fn id_in_use_is_rejected() {
            for old in [
                rule_from("192.0.2.1/32", None),
                rule_from("192.0.2.1/32", Some(60)),
                // Not installed now
                scheduled(rule_from("192.0.2.1/32", None)),
            ] {
                for new in [
                    rule_from("192.0.2.1/32", None),
                    rule_from("192.0.2.2/32", None),
                    egress(rule_from("192.0.2.2/32", None)),
                ] {
                    let (mut service, maps, _rx) = service_with_maps();
                    let id = Some(1);
                    let old = old.clone();
                    service.add_rule(AddRuleParams { id, ..old }).unwrap();
                    let before = sources(&maps);
                    let new = AddRuleParams { id, ..new };
                    let e = service.add_rule(new.clone()).unwrap_err().to_string();
                    assert_eq!(e, "Rule ID 1 is already in use on this node");
                    let batch = vec![(new.clone(), RuleOrigin::New)];
                    let result = service.add_rules_batch(batch, new.direction);
                    assert_eq!(result[0].error.as_deref(), Some(e.as_str()));
                    assert_eq!(sources(&maps), before);
                    let saved = service.state_store_for_test().load_rules().unwrap();
                    assert_eq!(saved.len(), 1);
                    assert_eq!(saved[0].params.src.as_deref(), Some("192.0.2.1/32"));
                }
            }
        }

        #[test]
        fn id_is_free_again_once_the_rule_is_deleted() {
            let (mut service, _maps, _rx) = service_with_maps();
            for rule in [
                rule_from("192.0.2.1/32", None),
                scheduled(rule_from("192.0.2.1/32", None)),
                egress(rule_from("192.0.2.1/32", Some(60))),
            ] {
                let direction = rule.direction;
                let id = Some(1);
                service.add_rule(AddRuleParams { id, ..rule }).unwrap();
                service
                    .delete_rule(DeleteRuleParams { direction, id: 1 })
                    .unwrap();
            }
        }

        #[test]
        fn id_zero_is_rejected() {
            let (mut service, _maps, _rx) = service_with_maps();
            let mut rule = rule_from("192.0.2.1/32", None);
            rule.id = Some(0);
            assert!(service.add_rule(rule.clone()).is_err());
            assert!(service.replace_rule(rule).is_err());
        }

        /// Deleting an ID in the wrong direction must not touch the rule, whose
        /// timer and saved copy are found by ID alone.
        #[test]
        fn delete_in_the_other_direction_keeps_the_rule() {
            let (mut service, maps, _rx) = service_with_maps();
            let id = Some(1);
            let ttl = rule_from("192.0.2.1/32", Some(60));
            service.add_rule(AddRuleParams { id, ..ttl }).unwrap();
            let e = service
                .delete_rule(DeleteRuleParams {
                    direction: OUT,
                    id: 1,
                })
                .unwrap_err();
            assert!(e.to_string().contains("not found"), "{e}");
            assert_eq!(service.list_managed_rules().len(), 1);
            assert_eq!(sources(&maps), vec![(IN, [192, 0, 2, 1])]);
            assert_eq!(saved_end(&service).len(), 1);
        }

        /// Its ID is in use, so there has to be a way to free it.
        #[test]
        fn saved_rule_that_is_not_installed_can_be_deleted() {
            let (mut service, _maps, _rx) = service_with_maps();
            let rule = rule_from("192.0.2.1/32", None);
            let store = service.state_store_for_test();
            store.save_rule(1, &rule, None).unwrap();
            let params = AddRuleParams {
                id: Some(1),
                ..rule
            };
            assert!(service.add_rule(params.clone()).is_err());
            service
                .delete_rule(DeleteRuleParams {
                    direction: IN,
                    id: 1,
                })
                .unwrap();
            service.add_rule(params).unwrap();
        }

        #[test]
        fn test_ttl_rule_made_permanent() {
            let (mut service, timer, maps) = replace_rule(
                rule_from("192.0.2.1/32", Some(60)),
                rule_from("192.0.2.1/32", None),
            );
            assert!(timer.is_none());
            assert!(service.list_managed_rules().is_empty());
            assert_eq!(sources(&maps), vec![(IN, [192, 0, 2, 1])]);
            // Even if the timer has fired already
            assert!(service.handle_timer_expiry(1).is_none());
            assert_eq!(saved_end(&service), vec![None]);
        }

        /// The old rule must not stay next to the new one.
        #[test]
        fn test_rule_replaced_by_one_for_another_address() {
            for old_ttl in [None, Some(60)] {
                for new_ttl in [None, Some(600)] {
                    let (service, timer, maps) = replace_rule(
                        rule_from("192.0.2.1/32", old_ttl),
                        rule_from("192.0.2.2/32", new_ttl),
                    );
                    match new_ttl {
                        None => assert!(timer.is_none()),
                        Some(_) => assert_about(timer, 600),
                    }
                    let managed = service.list_managed_rules().len();
                    assert_eq!(managed, usize::from(new_ttl.is_some()));
                    assert_eq!(sources(&maps), vec![(IN, [192, 0, 2, 2])]);
                }
            }
        }

        #[test]
        fn test_rule_replaced_by_one_in_the_other_direction() {
            for old_ttl in [None, Some(60)] {
                let (service, timer, maps) = replace_rule(
                    rule_from("192.0.2.1/32", old_ttl),
                    egress(rule_from("192.0.2.1/32", None)),
                );
                assert!(timer.is_none());
                assert!(service.list_managed_rules().is_empty());
                assert_eq!(sources(&maps), vec![(OUT, [192, 0, 2, 1])]);
                let saved = service.state_store_for_test().load_rules().unwrap();
                assert_eq!(saved.len(), 1);
                assert_eq!(saved[0].params.direction, OUT);
            }
        }

        #[test]
        fn test_replaced_rule_leaves_no_sni_or_mac_entry() {
            let mut old = rule_from("192.0.2.1/32", None);
            old.protocol = "tcp".to_string();
            old.sni = Some("example.com".to_string());
            old.src_mac = Some([2, 0, 0, 0, 0, 1]);
            let (_, _, maps) = replace_rule(old.clone(), rule_from("192.0.2.1/32", None));
            let removed = |m: &SharedMaps| {
                let m = m.lock().unwrap();
                (m.sni_deleted, m.mac_deleted)
            };
            assert_eq!(removed(&maps), (1, 1));
            // The new rule's own entries stay
            let (_, _, maps) = replace_rule(old.clone(), old);
            assert_eq!(removed(&maps), (0, 0));
        }

        #[test]
        fn test_failed_replacement_keeps_the_old_rule() {
            let (mut service, maps, _rx) = service_with_maps();
            let id = Some(1);
            let old = rule_from("192.0.2.1/32", Some(60));
            service.add_rule(AddRuleParams { id, ..old }).unwrap();
            maps.lock().unwrap().full = true;
            let new = egress(rule_from("192.0.2.2/32", None));
            assert!(service.replace_rule(AddRuleParams { id, ..new }).is_err());
            assert_eq!(sources(&maps), vec![(IN, [192, 0, 2, 1])]);
            assert_eq!(service.list_managed_rules().len(), 1);
            assert_eq!(saved_end(&service).len(), 1);
        }

        #[test]
        fn test_inactive_scheduled_rule_made_permanent() {
            let (service, timer, maps) = replace_rule(
                scheduled(rule_from("192.0.2.1/32", None)),
                rule_from("192.0.2.2/32", None),
            );
            assert!(timer.is_none());
            assert!(service.list_managed_rules().is_empty());
            assert_eq!(sources(&maps), vec![(IN, [192, 0, 2, 2])]);
        }

        // ── add_rule with TTL ────────────────────────────────────────────────

        #[test]
        fn test_add_rule_with_ttl_registers_in_registry() {
            let mock = mock_for_add();
            let now = Utc.with_ymd_and_hms(2024, 1, 8, 12, 0, 0).unwrap();

            let mut service =
                PolicyService::new(Box::new(mock)).with_clock(Box::new(MockClock { now }));

            let params = pass_rule_params(); // expires_after_secs = Some(60)
            let result = service.add_rule(params);
            assert!(result.is_ok(), "{:?}", result);

            let managed = service.list_managed_rules();
            assert_eq!(managed.len(), 1);
            assert_eq!(managed[0].state, RuleState::Active);
            matches!(managed[0].lifecycle, RuleLifecycleKind::Ttl { .. });
        }

        #[test]
        fn test_add_rule_without_lifecycle_not_in_registry() {
            let mock = mock_for_add();
            let now = Utc.with_ymd_and_hms(2024, 1, 8, 12, 0, 0).unwrap();

            let mut service =
                PolicyService::new(Box::new(mock)).with_clock(Box::new(MockClock { now }));

            let mut params = pass_rule_params();
            params.expires_after_secs = None; // permanent rule
            let result = service.add_rule(params);
            assert!(result.is_ok());

            assert!(service.list_managed_rules().is_empty());
        }

        #[test]
        fn test_add_rule_both_ttl_and_schedule_returns_error() {
            let mock = mock_for_add();
            let now = Utc.with_ymd_and_hms(2024, 1, 8, 12, 0, 0).unwrap();

            let mut service =
                PolicyService::new(Box::new(mock)).with_clock(Box::new(MockClock { now }));

            let mut params = pass_rule_params();
            params.schedule = Some(mon_9_to_17()); // also set schedule → conflict
            let result = service.add_rule(params);
            assert!(result.is_err());
            let msg = result.unwrap_err().to_string();
            assert!(
                msg.contains("mutually exclusive"),
                "unexpected error: {}",
                msg
            );
        }

        // ── add_rule with schedule: currently in window ──────────────────────

        #[test]
        fn test_add_scheduled_rule_active_when_in_window() {
            let mock = mock_for_add();
            // Mon 12:00 UTC — inside Mon 09:00–17:00
            let now = Utc.with_ymd_and_hms(2024, 1, 8, 12, 0, 0).unwrap();

            let mut service =
                PolicyService::new(Box::new(mock)).with_clock(Box::new(MockClock { now }));

            let mut params = pass_rule_params();
            params.expires_after_secs = None;
            params.schedule = Some(mon_9_to_17());
            let result = service.add_rule(params);
            assert!(result.is_ok(), "{:?}", result);

            let managed = service.list_managed_rules();
            assert_eq!(managed.len(), 1);
            assert_eq!(managed[0].state, RuleState::Active);
        }

        #[test]
        fn test_add_scheduled_rule_inactive_when_outside_window() {
            // We need mock to also handle the delete that happens after add
            let mut mock = mock_for_add();
            let rule_id_holder: std::sync::Arc<std::sync::Mutex<u64>> =
                std::sync::Arc::new(std::sync::Mutex::new(0));
            let holder_clone = rule_id_holder.clone();

            // The delete path: list_policy_rules_v4 → delete_policy_rule_v4
            mock.expect_list_policy_rules_v4().returning(move |_dir| {
                let rid = *holder_clone.lock().unwrap();
                if rid == 0 {
                    return Ok(vec![]);
                }
                let src_key = SrcLpmKeyV4 {
                    prefixlen: 32,
                    ifindex: 0,
                    addr: [0u8; 4],
                };
                let dst_key = LpmKeyV4 {
                    prefixlen: 0,
                    addr: [0u8; 4],
                };
                let rule = create_test_lpm_entry(rid, PolicyAction::Pass);
                Ok(vec![(src_key, dst_key, rule)])
            });
            mock.expect_list_policy_rules_v6().returning(|_| Ok(vec![]));
            mock.expect_delete_policy_rule_v4()
                .returning(|_, _, _, _| Ok(()));

            // Capture the rule_id from add_policy_rule_v4 call
            let holder2 = rule_id_holder.clone();
            // We need to override add_policy_rule_v4 to capture the rule_id.
            // MockBpfOperations already set up expect_add_policy_rule_v4 in mock_for_add,
            // but we need to re-mock. Use a fresh mock instead.
            let mut mock2 = MockBpfOperations::new();
            mock2.expect_load_programs().returning(|| Ok(()));
            #[cfg(feature = "suricata")]
            mock2
                .expect_get_inspect_config()
                .returning(|_| Ok(InspectConfig::default()));
            mock2
                .expect_get_attached_interfaces()
                .returning(|| vec![iface_attachment("eth0", 2, "native", "ingress")]);
            mock2
                .expect_add_policy_rule_v4()
                .returning(move |_, _, rule, _| {
                    *holder2.lock().unwrap() = rule.rule_id;
                    Ok(())
                });
            mock2.expect_flush_sni_rules().returning(|_| Ok(()));
            mock2.expect_flush_mac_rules().returning(|_| Ok(()));
            mock2.expect_list_policy_rules_v4().returning(move |_dir| {
                let rid = *rule_id_holder.lock().unwrap();
                if rid == 0 {
                    return Ok(vec![]);
                }
                let src_key = SrcLpmKeyV4 {
                    prefixlen: 32,
                    ifindex: 0,
                    addr: [0u8; 4],
                };
                let dst_key = LpmKeyV4 {
                    prefixlen: 0,
                    addr: [0u8; 4],
                };
                let rule = create_test_lpm_entry(rid, PolicyAction::Pass);
                Ok(vec![(src_key, dst_key, rule)])
            });
            mock2
                .expect_list_policy_rules_v6()
                .returning(|_| Ok(vec![]));
            mock2
                .expect_delete_policy_rule_v4()
                .returning(|_, _, _, _| Ok(()));
            mock2.expect_clear_rule_stats().returning(|_, _| Ok(()));
            expect_verdict_flush(&mut mock2);

            // Mon 08:00 UTC — outside Mon 09:00–17:00
            let now = Utc.with_ymd_and_hms(2024, 1, 8, 8, 0, 0).unwrap();

            let mut service =
                PolicyService::new(Box::new(mock2)).with_clock(Box::new(MockClock { now }));

            let mut params = pass_rule_params();
            params.expires_after_secs = None;
            params.schedule = Some(mon_9_to_17());
            let result = service.add_rule(params);
            assert!(result.is_ok(), "{:?}", result);

            let managed = service.list_managed_rules();
            assert_eq!(managed.len(), 1);
            assert_eq!(
                managed[0].state,
                RuleState::Inactive,
                "rule should be Inactive when added outside window"
            );
        }

        // ── handle_timer_expiry: TTL expiry ──────────────────────────────────

        #[test]
        fn test_handle_timer_expiry_ttl_removes_rule() {
            let rule_id_cell: std::sync::Arc<std::sync::Mutex<u64>> =
                std::sync::Arc::new(std::sync::Mutex::new(0));
            let cap = rule_id_cell.clone();

            let mut mock = MockBpfOperations::new();
            mock.expect_load_programs().returning(|| Ok(()));
            #[cfg(feature = "suricata")]
            mock.expect_get_inspect_config()
                .returning(|_| Ok(InspectConfig::default()));
            mock.expect_get_attached_interfaces()
                .returning(|| vec![iface_attachment("eth0", 2, "native", "ingress")]);
            mock.expect_add_policy_rule_v4()
                .returning(move |_, _, rule, _| {
                    *cap.lock().unwrap() = rule.rule_id;
                    Ok(())
                });
            mock.expect_flush_sni_rules().returning(|_| Ok(()));
            mock.expect_flush_mac_rules().returning(|_| Ok(()));

            let rcel = rule_id_cell.clone();
            mock.expect_list_policy_rules_v4().returning(move |_| {
                let rid = *rcel.lock().unwrap();
                if rid == 0 {
                    return Ok(vec![]);
                }
                let src = SrcLpmKeyV4 {
                    prefixlen: 32,
                    ifindex: 0,
                    addr: [0u8; 4],
                };
                let dst = LpmKeyV4 {
                    prefixlen: 0,
                    addr: [0u8; 4],
                };
                Ok(vec![(
                    src,
                    dst,
                    create_test_lpm_entry(rid, PolicyAction::Pass),
                )])
            });
            mock.expect_list_policy_rules_v6().returning(|_| Ok(vec![]));
            mock.expect_delete_policy_rule_v4()
                .times(1)
                .returning(|_, _, _, _| Ok(()));
            mock.expect_clear_rule_stats()
                .times(1)
                .returning(|_, _| Ok(()));
            expect_verdict_flush(&mut mock);

            let now = Utc.with_ymd_and_hms(2024, 1, 8, 12, 0, 0).unwrap();
            let (tx, mut rx) = tokio::sync::broadcast::channel(16);
            let mut service = PolicyService::new(Box::new(mock))
                .with_clock(Box::new(MockClock { now }))
                .with_rule_event_sender(tx);

            service.add_rule(pass_rule_params()).unwrap();
            let rule_id = service.list_managed_rules()[0].rule_id;
            assert_eq!(service.list_managed_rules().len(), 1);
            // consume "activated" event
            let _ = rx.try_recv();

            // Simulate the timer firing
            let result = service.handle_timer_expiry(rule_id);

            assert!(
                result.is_none(),
                "TTL rule should return None (no reschedule)"
            );
            assert!(
                service.list_managed_rules().is_empty(),
                "expired rule should be removed from registry"
            );

            let ev = rx.try_recv().expect("should have an expired event");
            assert_eq!(ev.event_type, "expired");
            assert_eq!(ev.rule_id, rule_id);
        }

        #[test]
        fn test_handle_timer_expiry_missing_rule_is_noop() {
            let mock = MockBpfOperations::new();
            let mut service = PolicyService::new(Box::new(mock));

            // Calling with a non-existent rule_id must not panic and return None.
            let result = service.handle_timer_expiry(999999);
            assert!(result.is_none());
        }

        // ── handle_timer_expiry: schedule window transitions ─────────────────

        #[test]
        fn test_handle_timer_expiry_scheduled_activates_rule() {
            let mut mock = MockBpfOperations::new();
            mock.expect_load_programs().returning(|| Ok(()));
            #[cfg(feature = "suricata")]
            mock.expect_get_inspect_config()
                .returning(|_| Ok(InspectConfig::default()));
            mock.expect_get_attached_interfaces()
                .returning(|| vec![iface_attachment("eth0", 2, "native", "ingress")]);
            // Called once during add (immediately removed as out-of-window),
            // and once when handle_timer_expiry activates the rule.
            mock.expect_add_policy_rule_v4()
                .times(2)
                .returning(|_, _, _, _| Ok(()));
            mock.expect_flush_sni_rules().returning(|_| Ok(()));
            mock.expect_flush_mac_rules().returning(|_| Ok(()));
            // Out-of-window deactivation during add:
            mock.expect_list_policy_rules_v4().returning(|_| Ok(vec![]));
            mock.expect_list_policy_rules_v6().returning(|_| Ok(vec![]));
            expect_verdict_flush(&mut mock);

            // Mon 08:00 UTC — outside Mon 09:00–17:00, so rule starts Inactive.
            let now = Utc.with_ymd_and_hms(2024, 1, 8, 8, 0, 0).unwrap();
            let mut service =
                PolicyService::new(Box::new(mock)).with_clock(Box::new(MockClock { now }));

            let mut params = pass_rule_params();
            params.expires_after_secs = None;
            params.schedule = Some(mon_9_to_17());
            service.add_rule(params).unwrap();
            let rule_id = service.list_managed_rules()[0].rule_id;
            assert_eq!(service.list_managed_rules()[0].state, RuleState::Inactive);

            // Simulate the timer firing at Mon 09:00 — window is now open.
            let at_open = Utc.with_ymd_and_hms(2024, 1, 8, 9, 0, 0).unwrap();
            service.clock = Box::new(MockClock { now: at_open });
            let next = service.handle_timer_expiry(rule_id);

            assert_eq!(
                service.list_managed_rules()[0].state,
                RuleState::Active,
                "rule should become Active when timer fires at window open"
            );
            // Should return Some(next_instant) for the window-close at 17:00.
            assert!(
                next.is_some(),
                "should schedule next transition (17:00 close)"
            );
        }

        #[test]
        fn test_scheduled_rule_without_id_activates_under_registry_id() {
            // An id-less scheduled rule gets its id at add time; activation must
            // re-install it under that same id, or deactivation (which deletes
            // by the registry id) would leave it installed.
            let ids = std::sync::Arc::new(std::sync::Mutex::new(Vec::<u64>::new()));
            let cap = ids.clone();
            let mut mock = MockBpfOperations::new();
            mock.expect_load_programs().returning(|| Ok(()));
            #[cfg(feature = "suricata")]
            mock.expect_get_inspect_config()
                .returning(|_| Ok(InspectConfig::default()));
            mock.expect_get_attached_interfaces()
                .returning(|| vec![iface_attachment("eth0", 2, "native", "ingress")]);
            mock.expect_add_policy_rule_v4()
                .times(2)
                .returning(move |_, _, rule, _| {
                    cap.lock().unwrap().push(rule.rule_id);
                    Ok(())
                });
            mock.expect_flush_sni_rules().returning(|_| Ok(()));
            mock.expect_flush_mac_rules().returning(|_| Ok(()));
            mock.expect_list_policy_rules_v4().returning(|_| Ok(vec![]));
            mock.expect_list_policy_rules_v6().returning(|_| Ok(vec![]));
            expect_verdict_flush(&mut mock);

            let now = Utc.with_ymd_and_hms(2024, 1, 8, 8, 0, 0).unwrap();
            let mut service =
                PolicyService::new(Box::new(mock)).with_clock(Box::new(MockClock { now }));
            let mut params = pass_rule_params();
            params.expires_after_secs = None;
            params.schedule = Some(mon_9_to_17());
            assert!(params.id.is_none());
            service.add_rule(params).unwrap();
            let rule_id = service.list_managed_rules()[0].rule_id;

            service.clock = Box::new(MockClock {
                now: Utc.with_ymd_and_hms(2024, 1, 8, 9, 0, 0).unwrap(),
            });
            service.handle_timer_expiry(rule_id);

            assert_eq!(service.list_managed_rules()[0].state, RuleState::Active);
            assert_eq!(*ids.lock().unwrap(), vec![rule_id, rule_id]);
        }

        // ── delete_rule cleans up registry ────────────────────────────────────

        #[test]
        fn test_delete_managed_rule_removes_from_registry() {
            let rule_id_cell: std::sync::Arc<std::sync::Mutex<u64>> =
                std::sync::Arc::new(std::sync::Mutex::new(0));
            let cap = rule_id_cell.clone();

            let mut mock = MockBpfOperations::new();
            mock.expect_load_programs().returning(|| Ok(()));
            #[cfg(feature = "suricata")]
            mock.expect_get_inspect_config()
                .returning(|_| Ok(InspectConfig::default()));
            mock.expect_get_attached_interfaces()
                .returning(|| vec![iface_attachment("eth0", 2, "native", "ingress")]);
            mock.expect_add_policy_rule_v4()
                .returning(move |_, _, rule, _| {
                    *cap.lock().unwrap() = rule.rule_id;
                    Ok(())
                });
            mock.expect_flush_sni_rules().returning(|_| Ok(()));
            mock.expect_flush_mac_rules().returning(|_| Ok(()));

            let rid_ref = rule_id_cell.clone();
            mock.expect_list_policy_rules_v4().returning(move |_| {
                let rid = *rid_ref.lock().unwrap();
                if rid == 0 {
                    return Ok(vec![]);
                }
                let src = SrcLpmKeyV4 {
                    prefixlen: 32,
                    ifindex: 0,
                    addr: [0u8; 4],
                };
                let dst = LpmKeyV4 {
                    prefixlen: 0,
                    addr: [0u8; 4],
                };
                Ok(vec![(
                    src,
                    dst,
                    create_test_lpm_entry(rid, PolicyAction::Pass),
                )])
            });
            mock.expect_list_policy_rules_v6().returning(|_| Ok(vec![]));
            mock.expect_delete_policy_rule_v4()
                .times(1)
                .returning(|_, _, _, _| Ok(()));
            mock.expect_clear_rule_stats().returning(|_, _| Ok(()));
            expect_verdict_flush(&mut mock);

            let now = Utc.with_ymd_and_hms(2024, 1, 8, 12, 0, 0).unwrap();
            let mut service =
                PolicyService::new(Box::new(mock)).with_clock(Box::new(MockClock { now }));

            service.add_rule(pass_rule_params()).unwrap();
            let rule_id = service.list_managed_rules()[0].rule_id;
            assert_eq!(service.list_managed_rules().len(), 1);

            let del_result = service.delete_rule(DeleteRuleParams {
                direction: Direction::Ingress,
                id: rule_id,
            });
            assert!(del_result.is_ok());
            assert!(
                service.list_managed_rules().is_empty(),
                "managed rule should be removed on delete"
            );
        }

        // ── lifecycle event emission ─────────────────────────────────────────

        #[test]
        fn test_add_ttl_rule_emits_activated_event() {
            let mock = mock_for_add();
            let now = Utc.with_ymd_and_hms(2024, 1, 8, 12, 0, 0).unwrap();

            let (tx, mut rx) = tokio::sync::broadcast::channel(16);

            let mut service = PolicyService::new(Box::new(mock))
                .with_clock(Box::new(MockClock { now }))
                .with_rule_event_sender(tx);

            service.add_rule(pass_rule_params()).unwrap();

            let ev = rx.try_recv().expect("should have an event");
            assert_eq!(ev.event_type, "activated");
            assert_eq!(ev.direction, "INGRESS");
        }

        #[test]
        fn test_delete_rule_emits_deleted_event() {
            let rule_id_cell: std::sync::Arc<std::sync::Mutex<u64>> =
                std::sync::Arc::new(std::sync::Mutex::new(0));
            let cap = rule_id_cell.clone();

            let mut mock = MockBpfOperations::new();
            mock.expect_load_programs().returning(|| Ok(()));
            #[cfg(feature = "suricata")]
            mock.expect_get_inspect_config()
                .returning(|_| Ok(InspectConfig::default()));
            mock.expect_get_attached_interfaces()
                .returning(|| vec![iface_attachment("eth0", 2, "native", "ingress")]);
            mock.expect_add_policy_rule_v4()
                .returning(move |_, _, rule, _| {
                    *cap.lock().unwrap() = rule.rule_id;
                    Ok(())
                });
            mock.expect_flush_sni_rules().returning(|_| Ok(()));
            mock.expect_flush_mac_rules().returning(|_| Ok(()));

            let rid_ref = rule_id_cell.clone();
            mock.expect_list_policy_rules_v4().returning(move |_| {
                let rid = *rid_ref.lock().unwrap();
                if rid == 0 {
                    return Ok(vec![]);
                }
                let src = SrcLpmKeyV4 {
                    prefixlen: 32,
                    ifindex: 0,
                    addr: [0u8; 4],
                };
                let dst = LpmKeyV4 {
                    prefixlen: 0,
                    addr: [0u8; 4],
                };
                Ok(vec![(
                    src,
                    dst,
                    create_test_lpm_entry(rid, PolicyAction::Pass),
                )])
            });
            mock.expect_list_policy_rules_v6().returning(|_| Ok(vec![]));
            mock.expect_delete_policy_rule_v4()
                .returning(|_, _, _, _| Ok(()));
            mock.expect_clear_rule_stats().returning(|_, _| Ok(()));
            expect_verdict_flush(&mut mock);

            let now = Utc.with_ymd_and_hms(2024, 1, 8, 12, 0, 0).unwrap();
            let (tx, mut rx) = tokio::sync::broadcast::channel(16);

            let mut service = PolicyService::new(Box::new(mock))
                .with_clock(Box::new(MockClock { now }))
                .with_rule_event_sender(tx);

            service.add_rule(pass_rule_params()).unwrap();
            let _ = rx.try_recv(); // consume "activated" event

            let rule_id = service.list_managed_rules()[0].rule_id;
            service
                .delete_rule(DeleteRuleParams {
                    direction: Direction::Ingress,
                    id: rule_id,
                })
                .unwrap();

            let ev = rx.try_recv().expect("should have a deleted event");
            assert_eq!(ev.event_type, "deleted");
            assert_eq!(ev.rule_id, rule_id);
        }
    }

    // ── Internal (inspect veth) interfaces are rejected by attach ops ────────

    mod internal_interface_guard {
        use super::*;

        #[test]
        fn attach_ops_reject_inspect_veth() {
            // No expectations set: the guard must fire before any BPF call,
            // otherwise mockall panics on the unexpected call.
            let mock = MockBpfOperations::new();
            let mut service = PolicyService::new(Box::new(mock));

            for iface in ["pe-inspect0", "pe-inspect1"] {
                assert!(service.attach_ingress(iface, XdpMode::Native).is_err());
                assert!(service.attach_ingress_auto(iface).is_err());
                assert!(service.attach_tc(iface).is_err());
            }
        }

        #[test]
        fn is_internal_interface_matches_only_veth_pair() {
            use crate::types::is_internal_interface;
            assert!(is_internal_interface("pe-inspect0"));
            assert!(is_internal_interface("pe-inspect1"));
            assert!(!is_internal_interface("eth0"));
            assert!(!is_internal_interface("pe-inspect"));
            assert!(!is_internal_interface("lo"));
        }
    }

    // ── Rules for any address: installed for IPv4 and IPv6 ──────────────────

    mod any_address {
        use super::*;
        use crate::server::state_store::{InMemoryStateStore, StateStore};
        use std::sync::{Arc, Mutex};

        /// The rule maps, kept by the mock.
        #[derive(Default)]
        struct Maps {
            v4: Vec<(SrcLpmKeyV4, LpmKeyV4, L4Rule)>,
            v6: Vec<(SrcLpmKeyV6, LpmKeyV6, L4Rule)>,
            /// Fail to add IPv6 rules, as when a map entry is full.
            v6_full: bool,
            stats_cleared: Vec<u64>,
        }

        impl Maps {
            fn ids(&self) -> (Vec<u64>, Vec<u64>) {
                (
                    self.v4.iter().map(|(_, _, r)| r.rule_id).collect(),
                    self.v6.iter().map(|(_, _, r)| r.rule_id).collect(),
                )
            }
        }

        fn service_with(store: InMemoryStateStore) -> (PolicyService, Arc<Mutex<Maps>>) {
            let maps = Arc::new(Mutex::new(Maps::default()));
            let mut mock = create_mock_with_loaded_programs();
            mock.expect_get_attached_interfaces()
                .returning(|| vec![ingress_attachment("eth0")]);
            mock.expect_finish_takeover().return_const(());
            let m = maps.clone();
            mock.expect_list_policy_rules_v4()
                .returning(move |_| Ok(m.lock().unwrap().v4.clone()));
            let m = maps.clone();
            mock.expect_list_policy_rules_v6()
                .returning(move |_| Ok(m.lock().unwrap().v6.clone()));
            let m = maps.clone();
            mock.expect_add_policy_rule_v4()
                .returning(move |s, d, r, _| {
                    m.lock().unwrap().v4.push((*s, *d, *r));
                    Ok(())
                });
            let m = maps.clone();
            mock.expect_add_policy_rule_v6()
                .returning(move |s, d, r, _| {
                    let mut m = m.lock().unwrap();
                    if m.v6_full {
                        anyhow::bail!("Too many L4 rules for dst prefix");
                    }
                    m.v6.push((*s, *d, *r));
                    Ok(())
                });
            let m = maps.clone();
            mock.expect_delete_policy_rule_v4()
                .returning(move |_, _, id, _| {
                    m.lock().unwrap().v4.retain(|(_, _, r)| r.rule_id != id);
                    Ok(())
                });
            let m = maps.clone();
            mock.expect_delete_policy_rule_v6()
                .returning(move |_, _, id, _| {
                    m.lock().unwrap().v6.retain(|(_, _, r)| r.rule_id != id);
                    Ok(())
                });
            let m = maps.clone();
            mock.expect_clear_rule_stats().returning(move |id, _| {
                m.lock().unwrap().stats_cleared.push(id);
                Ok(())
            });
            let service =
                PolicyService::new_with_state(Box::new(mock), Box::new(store), true, true);
            (service, maps)
        }

        fn service() -> (PolicyService, Arc<Mutex<Maps>>) {
            service_with(InMemoryStateStore::new())
        }

        fn rule(id: u64, address: Option<&str>, protocol: &str) -> AddRuleParams {
            AddRuleParams {
                direction: Direction::Ingress,
                ifindex: 1,
                id: Some(id),
                src: address.map(str::to_string),
                dst: None,
                sport: 0,
                dport: 0,
                protocol: protocol.to_string(),
                actions: vec![(PolicyAction::Drop, 0, ActionParams::None)],
                sni: None,
                quic_version: 0,
                src_mac: None,
                dst_mac: None,
                expires_after_secs: None,
                schedule: None,
            }
        }

        fn delete(service: &mut PolicyService, id: u64) -> Result<OperationResult> {
            service.delete_rule(DeleteRuleParams {
                direction: Direction::Ingress,
                id,
            })
        }

        #[test]
        fn installed_for_both_families() {
            for address in [None, Some("any"), Some("ANY")] {
                let (mut service, maps) = service();
                service.add_rule(rule(1, address, "tcp")).unwrap();
                let m = maps.lock().unwrap();
                assert_eq!(m.ids(), (vec![1], vec![1]), "{:?}", address);
                assert_eq!(m.v4[0].0.addr_prefixlen(), 0);
                assert_eq!(m.v6[0].0.addr_prefixlen(), 0);
                assert_eq!(any_address_rule_ids(&m.v4, &m.v6), HashSet::from([1]));
            }
        }

        #[test]
        fn one_address_or_an_icmp_protocol_decides_the_family() {
            for (address, protocol, expected) in [
                (Some("0.0.0.0/0"), "tcp", (vec![1], vec![])),
                (Some("::/0"), "tcp", (vec![], vec![1])),
                (Some("2001:db8::/32"), "tcp", (vec![], vec![1])),
                (None, "icmp", (vec![1], vec![])),
                (None, "icmpv6", (vec![], vec![1])),
            ] {
                let (mut service, maps) = service();
                service.add_rule(rule(1, address, protocol)).unwrap();
                let m = maps.lock().unwrap();
                assert_eq!(m.ids(), expected, "{:?} {}", address, protocol);
                assert!(any_address_rule_ids(&m.v4, &m.v6).is_empty());
            }
        }

        #[test]
        fn delete_removes_both_copies_and_reports_once() {
            let (mut service, maps) = service();
            let (tx, mut rx) = broadcast::channel(8);
            service.add_rule(rule(1, None, "tcp")).unwrap();
            service = service.with_rule_event_sender(tx);
            delete(&mut service, 1).unwrap();
            assert_eq!(maps.lock().unwrap().ids(), (vec![], vec![]));
            assert_eq!(maps.lock().unwrap().stats_cleared, vec![1]);
            assert_eq!(rx.try_recv().unwrap().event_type, "deleted");
            assert!(rx.try_recv().is_err(), "deleted event sent twice");
            assert!(service
                .state_store_for_test()
                .load_rules()
                .unwrap()
                .is_empty());
            assert!(delete(&mut service, 1).is_err());
        }

        #[test]
        fn flush_counts_a_rule_once() {
            let (mut service, maps) = service();
            service.add_rule(rule(1, None, "tcp")).unwrap();
            service.add_rule(rule(2, Some("::/0"), "udp")).unwrap();
            let result = service.flush_rules(1, Direction::Ingress).unwrap();
            assert!(result.message.contains("Flushed 2 "), "{}", result.message);
            assert_eq!(maps.lock().unwrap().ids(), (vec![], vec![]));
        }

        /// The way to cover IPv6 before was a second rule for `::/0`.  Nodes
        /// that have such a pair must keep both, whichever comes first.
        #[test]
        fn coexists_with_the_same_rule_for_one_family() {
            for family in ["0.0.0.0/0", "::/0"] {
                for order in [[None, Some(family)], [Some(family), None]] {
                    let (mut service, _) = service();
                    service.add_rule(rule(1, order[0], "tcp")).unwrap();
                    service.add_rule(rule(2, order[1], "tcp")).unwrap();
                    for address in [None, Some(family)] {
                        let e = service.add_rule(rule(3, address, "tcp")).unwrap_err();
                        assert!(e.to_string().contains("identical match criteria"), "{e}");
                    }
                }
            }
        }

        #[test]
        fn new_rule_is_rejected_whole_if_one_family_fails() {
            let (mut service, maps) = service();
            maps.lock().unwrap().v6_full = true;
            let e = service.add_rule(rule(1, None, "tcp")).unwrap_err();
            assert!(format!("{e:#}").contains("IPv6"), "{e:#}");
            assert_eq!(maps.lock().unwrap().ids(), (vec![], vec![]));
            assert!(service
                .state_store_for_test()
                .load_rules()
                .unwrap()
                .is_empty());
        }

        /// Saved by a version that installed it for IPv4 only: IPv4 protection
        /// must not be lost because the IPv6 copy doesn't fit.
        #[test]
        fn saved_rule_is_kept_for_the_family_that_works() {
            let store = InMemoryStateStore::new();
            store.save_rule(1, &rule(1, None, "tcp"), None).unwrap();
            let (mut service, maps) = service_with(store);
            maps.lock().unwrap().v6_full = true;
            service.restore_from_store().unwrap();
            assert_eq!(maps.lock().unwrap().ids(), (vec![1], vec![]));
            assert_eq!(
                service.state_store_for_test().load_rules().unwrap().len(),
                1
            );
        }

        #[test]
        fn shown_addresses() {
            let show = |address, protocol| rule_addresses(&rule(1, address, protocol));
            let pair = |s: &str, d: &str| (s.to_string(), d.to_string());
            assert_eq!(show(None, "tcp"), pair("any", "any"));
            assert_eq!(show(None, "icmp"), pair("0.0.0.0/0", "0.0.0.0/0"));
            assert_eq!(
                show(Some("2001:db8::/32"), "tcp"),
                pair("2001:db8::/32", "::/0")
            );
        }
    }

    /// A scheduled rule outside its window is not in the maps, but must stay
    /// saved, or a restart would lose it.
    #[test]
    fn deactivated_scheduled_rule_stays_saved() {
        let mut mock = create_mock_with_loaded_programs();
        mock.expect_get_attached_interfaces()
            .returning(|| vec![ingress_attachment("eth0")]);
        mock.expect_add_policy_rule_v4()
            .returning(|_, _, _, _| Ok(()));
        let key = SrcLpmKeyV4::new(1, Ipv4Addr::new(10, 0, 0, 0), 8);
        let installed = L4Rule {
            rule_id: 9,
            ..L4Rule::default()
        };
        mock.expect_list_policy_rules_v4()
            .returning(move |_| Ok(vec![(key, LpmKeyV4::any(), installed)]));
        mock.expect_list_policy_rules_v6().returning(|_| Ok(vec![]));
        mock.expect_delete_policy_rule_v4()
            .times(1)
            .returning(|_, _, _, _| Ok(()));
        mock.expect_clear_rule_stats().returning(|_, _| Ok(()));

        let point = |minute| WeeklyTimePointParams {
            day_of_week: 0,
            hour: 3,
            minute,
        };
        // A Monday, outside the Sunday window
        let now = DateTime::parse_from_rfc3339("2026-12-28T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let mut service =
            PolicyService::new(Box::new(mock)).with_clock(Box::new(MockClock { now }));
        service
            .add_rule(AddRuleParams {
                direction: Direction::Ingress,
                ifindex: 1,
                id: Some(9),
                src: Some("10.0.0.0/8".to_string()),
                dst: None,
                sport: 0,
                dport: 0,
                protocol: "any".to_string(),
                actions: vec![(PolicyAction::Drop, 0, ActionParams::None)],
                sni: None,
                quic_version: 0,
                src_mac: None,
                dst_mac: None,
                expires_after_secs: None,
                schedule: Some(RuleScheduleParams {
                    windows: vec![WeeklyWindowParams {
                        start: point(0),
                        end: point(30),
                    }],
                    timezone: "UTC".to_string(),
                }),
            })
            .unwrap();
        assert_eq!(service.list_managed_rules()[0].state, RuleState::Inactive);
        let saved = service.state_store_for_test().load_rules().unwrap();
        assert_eq!(saved.iter().map(|r| r.id).collect::<Vec<_>>(), vec![9]);
    }
}
