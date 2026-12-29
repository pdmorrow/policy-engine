// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Peter Morrow <pdmorrow@gmail.com>

pub mod change_detector;
pub mod config;
pub mod config_applier;
pub mod controller_client;
pub mod enrollment;
pub mod event_forwarder;
pub mod identity;
pub mod local_engine;
pub mod metrics;
pub mod metrics_forwarder;
pub mod network_info;
pub mod pending_change;
pub mod rule_lifecycle_forwarder;
pub mod suricata_alert_forwarder;
pub mod system_info;

/// The address filter that adds a rule like one the engine lists with this
/// source or destination.  The engine lists `any` for a rule that was added
/// without addresses.
pub(crate) fn rule_address(listed: &str) -> Option<String> {
    (listed != "any").then(|| listed.to_string())
}

#[cfg(test)]
mod tests {
    use super::rule_address;

    #[test]
    fn rule_address_maps_any_back_to_omitted() {
        assert_eq!(rule_address("any"), None);
        // IPv4 only, which is not the same as omitted
        assert_eq!(rule_address("0.0.0.0/0").as_deref(), Some("0.0.0.0/0"));
        assert_eq!(rule_address("10.0.0.0/8").as_deref(), Some("10.0.0.0/8"));
    }
}
