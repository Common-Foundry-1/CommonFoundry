//! Startup calibration for a single, already selected pool GPU.

use std::fmt;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use cmfd_node::pool::PoolError;
use cmfd_node::production_v4_pool::{
    PRODUCTION_V4_POOL_SEARCH_MAX_BATCH_SIZE, ProductionV4PersistentPoolSearcher,
};

// Cover small cards, multiples of three for wide tiles, and power-of-two
// batches for other kernels. Stop growing once batches are slow to return.
const CANDIDATES: &[u32] = &[1, 3, 6, 9, 12, 16, 21, 24, 33, 48, 63, 64];
const BATCH_LIMIT: Duration = Duration::from_millis(1500);
const FIRST_PASS_LIMIT: Duration = Duration::from_secs(8);
const NEAR_PEAK: f64 = 0.98;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BatchSize {
    Auto,
    Fixed(u32),
}

impl fmt::Display for BatchSize {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Auto => write!(f, "auto"),
            Self::Fixed(n) => write!(f, "{n}"),
        }
    }
}

impl FromStr for BatchSize {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value.eq_ignore_ascii_case("auto") {
            return Ok(Self::Auto);
        }
        value
            .parse::<u32>()
            .ok()
            .filter(|n| (1..=PRODUCTION_V4_POOL_SEARCH_MAX_BATCH_SIZE).contains(n))
            .map(Self::Fixed)
            .ok_or_else(|| format!("expected auto or a batch size in 1..={PRODUCTION_V4_POOL_SEARCH_MAX_BATCH_SIZE}"))
    }
}

impl BatchSize {
    pub fn initial(self) -> u32 {
        match self {
            Self::Auto => CANDIDATES[0],
            Self::Fixed(n) => n,
        }
    }

    /// Run once per worker, before connecting. Leave explicit sizes alone.
    pub fn configure(
        self,
        searcher: &mut ProductionV4PersistentPoolSearcher,
        stop: &AtomicBool,
        gpu: &str,
    ) -> Result<Option<u32>> {
        if let Self::Fixed(n) = self {
            searcher.warm_up_search()?;
            return Ok(Some(n));
        }
        let started = Instant::now();
        eprintln!("GPU {gpu} scanning search batch sizes before connecting");
        let selected = scan(stop, |n| {
            let elapsed = searcher.measure_search_batch(n)?;
            eprintln!(
                "GPU {gpu} batch {n:2}   {:.2} FW/s   {:.0} ms",
                rate(n, elapsed),
                elapsed.as_secs_f64() * 1000.0,
            );
            Ok(elapsed)
        })?;
        let Some((n, speed)) = selected else {
            return Ok(None);
        };
        searcher.prepare_search_batch(n)?;
        eprintln!(
            "GPU {gpu} selected batch {n} at {speed:.2} FW/s after {:.2} s",
            started.elapsed().as_secs_f64(),
        );
        Ok(Some(n))
    }
}

fn rate(n: u32, elapsed: Duration) -> f64 {
    f64::from(n) / elapsed.max(Duration::from_nanos(1)).as_secs_f64()
}

fn scan(
    stop: &AtomicBool,
    mut measure: impl FnMut(u32) -> Result<Duration, PoolError>,
) -> Result<Option<(u32, f64)>> {
    let mut candidates = Vec::new();
    let mut measured = Duration::ZERO;
    for &n in CANDIDATES {
        if stop.load(Ordering::Acquire) {
            return Ok(None);
        }
        let elapsed = match measure(n) {
            Ok(elapsed) => elapsed,
            Err(PoolError::ProductionV4Replay(error)) if !candidates.is_empty() => {
                // A worker can exit on allocation failure and restart on the
                // next command. Never treat a wrong answer as a capacity limit.
                eprintln!("Stopping batch scan at {n} after a failed probe ({error:#})");
                break;
            }
            Err(error) => return Err(error).with_context(|| format!("probing GPU batch {n}")),
        };
        candidates.push((n, rate(n, elapsed)));
        measured += elapsed;
        if elapsed >= BATCH_LIMIT || measured >= FIRST_PASS_LIMIT {
            break;
        }
    }

    // Keep the fastest probe. When several sizes are close, recheck two
    // short alternatives so one noisy sample can't crowd out the next
    // shortest competitive batch. Fill spare slots by first-pass speed.
    candidates.sort_by(|a, b| b.1.total_cmp(&a.1));
    let cutoff = candidates[0].1 * NEAR_PEAK;
    let near = candidates.partition_point(|&(_, speed)| speed >= cutoff);
    candidates[1..near].sort_by_key(|&(n, _)| n);
    candidates.truncate(3);
    let mut finalists: Vec<_> = candidates
        .into_iter()
        .map(|(n, speed)| (n, [speed, 0.0, 0.0]))
        .collect();
    // Sample in opposite orders to limit bias from changing boost clocks.
    for round in 1..=2 {
        finalists.reverse();
        for (n, samples) in &mut finalists {
            if stop.load(Ordering::Acquire) {
                return Ok(None);
            }
            samples[round] = rate(
                *n,
                measure(*n).with_context(|| format!("rechecking GPU batch {n}"))?,
            );
        }
    }
    if stop.load(Ordering::Acquire) {
        return Ok(None);
    }
    for (_, samples) in &mut finalists {
        samples.sort_by(f64::total_cmp);
    }
    let peak = finalists
        .iter()
        .map(|(_, samples)| samples[1])
        .fold(0.0, f64::max);
    Ok(finalists
        .into_iter()
        .map(|(n, samples)| (n, samples[1]))
        .filter(|&(_, speed)| speed >= NEAR_PEAK * peak)
        .min_by_key(|&(n, _)| n))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chooses_shortest_near_peak_and_rejects_an_isolated_spike() {
        let mut calls = [0; 65];
        let (size, speed) = scan(&AtomicBool::new(false), |n| {
            calls[n as usize] += 1;
            let fw = match n {
                9 => 99.0,
                21 => 100.0,
                33 if calls[33] == 1 => 101.0,
                _ => 80.0,
            };
            Ok(Duration::from_secs_f64(f64::from(n) / fw))
        })
        .unwrap()
        .unwrap();
        assert_eq!(size, 9);
        assert!((speed - 99.0).abs() < 0.001);
        assert_eq!((calls[9], calls[21], calls[33]), (3, 3, 3));
        assert_eq!(calls[64], 1);
    }

    #[test]
    fn rechecks_two_short_sizes_when_the_fastest_batches_are_long() {
        let mut calls = [0; 65];
        let (size, _) = scan(&AtomicBool::new(false), |n| {
            calls[n as usize] += 1;
            let fw = match n {
                6 if calls[6] == 1 => 99.0,
                9 => 99.5,
                24 => 99.9,
                33 => 100.0,
                _ => 80.0,
            };
            Ok(Duration::from_secs_f64(f64::from(n) / fw))
        })
        .unwrap()
        .unwrap();
        assert_eq!(size, 9);
        assert_eq!((calls[6], calls[9], calls[33]), (3, 3, 3));
        assert_eq!(calls[24], 1);
    }

    #[test]
    fn each_device_uses_its_own_measurements() {
        for fastest in [3, 9, 24, 33, 64] {
            let winner = scan(&AtomicBool::new(false), |n| {
                let micros = if n == fastest { 8_000 } else { 10_000 };
                Ok(Duration::from_micros(u64::from(n) * micros))
            })
            .unwrap()
            .unwrap();
            assert_eq!(winner.0, fastest);
        }
    }

    #[test]
    fn failed_probe_limits_growth_and_only_valid_sizes_can_win() {
        let mut calls = Vec::new();
        let winner = scan(&AtomicBool::new(false), |n| {
            calls.push(n);
            if n >= 12 {
                return Err(PoolError::ProductionV4Replay("insufficient memory".into()));
            }
            Ok(Duration::from_millis(50))
        })
        .unwrap()
        .unwrap();
        assert_eq!(winner.0, 9);
        assert_eq!(calls.iter().max(), Some(&12));
        assert_eq!(calls.iter().filter(|&&n| n == 12).count(), 1);
        assert!(
            scan(&AtomicBool::new(false), |_| Err(
                PoolError::ProductionV4Replay("no GPU".into())
            ))
            .is_err()
        );
    }

    #[test]
    fn a_wrong_answer_stops_the_scan_even_after_successful_probes() {
        let failure = scan(&AtomicBool::new(false), |n| {
            if n == 9 {
                return Err(PoolError::ProductionV4SearchMismatch(n));
            }
            Ok(Duration::from_millis(50))
        })
        .unwrap_err();
        assert!(matches!(
            failure.downcast_ref::<PoolError>(),
            Some(PoolError::ProductionV4SearchMismatch(9))
        ));
    }

    #[test]
    fn slow_card_stops_growing_and_interrupts_do_not_choose_a_size() {
        let stop = AtomicBool::new(false);
        let mut largest = 0;
        let winner = scan(&stop, |n| {
            largest = largest.max(n);
            Ok(Duration::from_millis(500 * u64::from(n)))
        })
        .unwrap()
        .unwrap();
        assert_eq!(largest, 3);
        assert_eq!(winner.0, 1);
        let cancelled = scan(&stop, |n| {
            assert_eq!(n, 1);
            stop.store(true, Ordering::Release);
            Ok(Duration::from_millis(10))
        })
        .unwrap();
        assert!(cancelled.is_none());
        assert!(
            scan(&stop, |_| panic!("already cancelled"))
                .unwrap()
                .is_none()
        );
    }
}
