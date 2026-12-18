//! Bidara poller: pengganti `poller.php` + Spine.
//!
//! Tahap 3: engine nyata di [`engine`] (SNMP v1/v2c batched per device,
//! padanan native script/script-server, writer hypertable, statistik
//! siklus). Trait `DataInput` di bawah adalah base plugin data-input.
//!
//! Legacy reference (verified on the old host): poller interval 60 s,
//! `poller_type=1` (Spine), 50 concurrent processes, 60 threads,
//! 11,141 poller items across 359 hosts
//! (9,959 SNMP / 157 script / 1,025 script-server).

use bidara_core::{DsType, RawSample};
use serde::{Deserialize, Serialize};
use std::time::Duration;

/// How a poller item is collected (Cacti `poller_item.action`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PollAction {
    /// 0 — SNMP get.
    Snmp,
    /// 1 — external script command.
    Script,
    /// 2 — script server (persistent PHP/Perl process in Cacti;
    /// in Bidara a supervised worker pool).
    ScriptServer,
}

impl PollAction {
    #[must_use]
    pub fn from_cacti_action(action: i64) -> Option<Self> {
        match action {
            0 => Some(Self::Snmp),
            1 => Some(Self::Script),
            2 => Some(Self::ScriptServer),
            _ => None,
        }
    }
}

/// One unit of polling work (Cacti `poller_item` row).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PollItem {
    pub series_id: i64,
    pub device_id: i64,
    pub hostname: String,
    pub action: PollAction,
    pub ds_type: DsType,
    /// OID for SNMP, command template for script inputs.
    pub arg1: String,
    pub arg2: String,
    pub arg3: String,
}

/// Result of one poll attempt. Errors are values, not panics: a dead
/// device must never take the poller cycle down.
#[derive(Debug, Clone, PartialEq)]
pub enum PollOutcome {
    Sample(RawSample),
    /// Device/input did not answer; store a gap (NULL), like RRDtool
    /// unknown, so graphs show a break instead of a fake zero.
    Unknown {
        reason: String,
    },
}

/// A data input implementation (SNMP, script, plugin-provided).
/// Implementations must be `Send + Sync` so the scheduler can fan out
/// with bounded concurrency (legacy: 50 processes x 60 threads;
/// Bidara: one async semaphore, default 50 in flight per device class).
pub trait DataInput: Send + Sync {
    fn action(&self) -> PollAction;
    /// Poll one item. Implementations apply their own timeout
    /// (legacy SNMP: 500 ms, 3 retries).
    fn poll<'a>(
        &'a self,
        item: &'a PollItem,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = PollOutcome> + Send + 'a>>;
}

/// Scheduler configuration (mirrors Cacti settings, all editable in UI).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PollerConfig {
    pub interval_secs: u64,
    pub concurrency: usize,
    pub snmp_timeout_ms: u64,
    pub snmp_retries: u8,
}

impl Default for PollerConfig {
    fn default() -> Self {
        // Nilai terverifikasi dari settings Cacti lama.
        Self {
            interval_secs: 60,
            concurrency: 50,
            snmp_timeout_ms: 500,
            snmp_retries: 3,
        }
    }
}

impl PollerConfig {
    #[must_use]
    pub fn interval(&self) -> Duration {
        Duration::from_secs(self.interval_secs.max(1))
    }

    /// Expected samples per day at this interval for `items` poller items
    /// (sizing input for TimescaleDB).
    #[must_use]
    pub fn samples_per_day(&self, items: u64) -> u64 {
        items.saturating_mul(86_400 / self.interval_secs.max(1))
    }
}

pub mod engine;
pub mod snmp;

pub use engine::{run_cycle, run_engine, CycleStats, EngineConfig};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_action_mapping() {
        assert_eq!(PollAction::from_cacti_action(0), Some(PollAction::Snmp));
        assert_eq!(PollAction::from_cacti_action(1), Some(PollAction::Script));
        assert_eq!(
            PollAction::from_cacti_action(2),
            Some(PollAction::ScriptServer)
        );
        assert_eq!(PollAction::from_cacti_action(9), None);
    }

    #[test]
    fn volume_estimate_matches_legacy() {
        // 11.141 item, interval 60 dtk -> 16.043.040 sampel/hari.
        let cfg = PollerConfig::default();
        assert_eq!(cfg.samples_per_day(11_141), 16_043_040);
    }
}
