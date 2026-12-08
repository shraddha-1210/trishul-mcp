//! Core overhead (§3.0 latency budget: core time only, excluding worker and upstream time).

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

const KEEP: usize = 2000;

#[derive(Default)]
pub struct Metrics {
    pub requests: AtomicU64,
    pub tool_calls: AtomicU64,
    pub blocked: AtomicU64,
    overhead_ms: Mutex<VecDeque<f64>>,
}

impl Metrics {
    pub fn record_overhead(&self, ms: f64) {
        let mut q = self.overhead_ms.lock().unwrap_or_else(|p| p.into_inner());
        if q.len() == KEEP {
            q.pop_front();
        }
        q.push_back(ms.max(0.0));
    }

    /// (n, p50, p95, p99) over the last KEEP tool calls.
    pub fn overhead(&self) -> (usize, f64, f64, f64) {
        let q = self.overhead_ms.lock().unwrap_or_else(|p| p.into_inner());
        let mut v: Vec<f64> = q.iter().copied().collect();
        if v.is_empty() {
            return (0, 0.0, 0.0, 0.0);
        }
        v.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        let pick = |p: f64| v[((p * (v.len() - 1) as f64).round() as usize).min(v.len() - 1)];
        (v.len(), pick(0.50), pick(0.95), pick(0.99))
    }

    pub fn inc(c: &AtomicU64) {
        c.fetch_add(1, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percentiles_over_a_bounded_window() {
        let m = Metrics::default();
        assert_eq!(m.overhead().0, 0);
        for i in 1..=100 {
            m.record_overhead(i as f64);
        }
        let (n, p50, p95, p99) = m.overhead();
        assert_eq!(n, 100);
        assert!((p50 - 50.0).abs() <= 1.0 && (p95 - 95.0).abs() <= 1.0 && (p99 - 99.0).abs() <= 1.0);
        for _ in 0..KEEP {
            m.record_overhead(1.0);
        }
        assert_eq!(m.overhead().0, KEEP);   // bounded: old samples dropped
        assert_eq!(m.overhead().3, 1.0);
    }
}
