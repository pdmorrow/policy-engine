// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Peter Morrow <pdmorrow@gmail.com>

//! Pending timers of rules with a TTL or a schedule.

use std::collections::{BTreeSet, HashMap};
use std::time::Duration;

use tokio::time::{sleep_until, Instant};

/// Longest single sleep.  tokio's timers only cover about 2.2 years, and a TTL
/// can be far longer.
const MAX_SLEEP: Duration = Duration::from_secs(24 * 60 * 60);

/// At most one timer per rule, any time ahead.
///
/// `tokio_util::time::DelayQueue` does not fit: it panics if a timer is more
/// than about 2.2 years after the last one that fired.
#[derive(Default)]
pub struct RuleTimers {
    queue: BTreeSet<(Instant, u64)>,
    by_rule: HashMap<u64, Instant>,
}

impl RuleTimers {
    /// Set the timer of `rule_id`, replacing the one it may have.
    pub fn set(&mut self, rule_id: u64, at: Instant) {
        self.remove(rule_id);
        self.queue.insert((at, rule_id));
        self.by_rule.insert(rule_id, at);
    }

    /// Cancel the timer of `rule_id`, if it has one.
    pub fn remove(&mut self, rule_id: u64) {
        if let Some(at) = self.by_rule.remove(&rule_id) {
            self.queue.remove(&(at, rule_id));
        }
    }

    /// Wait for the next timer to fire, remove it and return its rule.  Never
    /// returns while there are no timers.  Cancelling this loses nothing.
    pub async fn next(&mut self) -> u64 {
        loop {
            let Some(&(at, rule_id)) = self.queue.first() else {
                return std::future::pending().await;
            };
            let now = Instant::now();
            if at <= now {
                self.remove(rule_id);
                return rule_id;
            }
            sleep_until(at.min(now + MAX_SLEEP)).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: Duration = Duration::from_secs(24 * 60 * 60);

    /// Wait for the next timer; returns its rule and the time it took.
    async fn next(timers: &mut RuleTimers) -> (u64, Duration) {
        let start = Instant::now();
        let rule_id = timers.next().await;
        (rule_id, start.elapsed())
    }

    fn assert_about(actual: Duration, expected: Duration) {
        assert!(
            actual >= expected && actual - expected < Duration::from_secs(1),
            "fired after {actual:?}, not {expected:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn fire_in_order_of_time() {
        let mut timers = RuleTimers::default();
        let now = Instant::now();
        timers.set(1, now + Duration::from_secs(30));
        timers.set(2, now + Duration::from_secs(10));
        timers.set(3, now + Duration::from_secs(10));
        timers.set(4, now);
        let mut order = Vec::new();
        for _ in 0..4 {
            order.push(timers.next().await);
        }
        assert_eq!(order, vec![4, 2, 3, 1]);
        assert_about(now.elapsed(), Duration::from_secs(30));
    }

    #[tokio::test(start_paused = true)]
    async fn longer_than_tokio_timers() {
        let mut timers = RuleTimers::default();
        let now = Instant::now();
        // The longest TTL there is
        timers.set(1, now + Duration::from_secs(u32::MAX.into()));
        timers.set(2, now + 1000 * DAY);
        timers.set(3, now + Duration::from_secs(5));

        let (rule_id, took) = next(&mut timers).await;
        assert_eq!(rule_id, 3);
        assert_about(took, Duration::from_secs(5));
        let (rule_id, _) = next(&mut timers).await;
        assert_eq!(rule_id, 2);
        assert_about(now.elapsed(), 1000 * DAY);
        let (rule_id, _) = next(&mut timers).await;
        assert_eq!(rule_id, 1);
        assert_about(now.elapsed(), Duration::from_secs(u32::MAX.into()));
    }

    #[tokio::test(start_paused = true)]
    async fn after_years_without_timers() {
        let mut timers = RuleTimers::default();
        tokio::time::advance(1000 * DAY).await;
        timers.set(1, Instant::now() + Duration::from_secs(5));
        let (rule_id, took) = next(&mut timers).await;
        assert_eq!(rule_id, 1);
        assert_about(took, Duration::from_secs(5));
    }

    #[tokio::test(start_paused = true)]
    async fn replaced_and_removed_timers_do_not_fire() {
        let mut timers = RuleTimers::default();
        let now = Instant::now();
        timers.set(1, now + Duration::from_secs(5));
        timers.set(1, now + Duration::from_secs(60));
        timers.set(2, now + Duration::from_secs(10));
        timers.remove(2);
        timers.remove(3);
        let (rule_id, took) = next(&mut timers).await;
        assert_eq!(rule_id, 1);
        assert_about(took, Duration::from_secs(60));
        let none = tokio::time::timeout(DAY, timers.next()).await;
        assert!(none.is_err(), "fired again: {none:?}");
    }
}
