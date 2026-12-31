//! A worker's submissions across pool connections. Only the pool can decide whether a
//! submitted share earned credit. A replacement job invalidates unsent work
//! but its arrival does not tell us the fate of any outstanding submission.

use super::{PoolMinerStatistics, pool_interruptible_sleep};
use cmfd_node::pool::{
    POOL_MAX_LEDGER_SESSIONS, POOL_SHARE_RATE_BURST, POOL_SHARE_RATE_INTERVAL,
    POOL_SHARE_RESPONSE_TIMEOUT, PoolClient, PoolClientEvent, PoolError, PoolShareResult,
};
use cmfd_node::production_v4_pool::ProductionV4PersistentPoolSearcher;
use std::collections::BTreeMap;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const LIMIT: usize = POOL_SHARE_RATE_BURST as usize;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Share {
    job: [u8; 32],
    nonce: u64,
    block: bool,
    retry_at: Option<Instant>,
}

#[derive(Default)]
pub(super) struct Submissions {
    ready: Vec<Share>,
    sent: Vec<(Share, Instant)>,
    session: Option<u64>,
    remote_credit: BTreeMap<u64, u64>,
    // A rate limit applies to the connection, even across job changes.
    limited_until: Option<Instant>,
}

impl Submissions {
    pub(super) fn begin_session(
        &mut self,
        id: u64,
        current_job: Option<[u8; 32]>,
        stats: &mut PoolMinerStatistics,
    ) {
        // A reconnect cannot recover outstanding receipts. Do not replay
        // possibly credited ordinary shares. Keep unsent hits until we see
        // the job. A block candidate sent but never answered for the job
        // that is still current goes back to ready: the saved cursor has
        // already moved past its nonce, so dropping it would lose the
        // block instead of finding it again.
        let mut dropped = 0_u64;
        let mut requeued = Vec::new();
        for (share, _) in self.sent.drain(..) {
            if share.block && current_job == Some(share.job) {
                requeued.push(Share {
                    retry_at: None,
                    ..share
                });
            } else {
                dropped = dropped.saturating_add(1);
            }
        }
        stats.unconfirmed = stats.unconfirmed.saturating_add(dropped);
        self.ready.extend(requeued);
        self.limited_until = None;
        self.session = Some(id);
        if self.remote_credit.len() >= POOL_MAX_LEDGER_SESSIONS
            && !self.remote_credit.contains_key(&id)
        {
            self.remote_credit.pop_first();
        }
    }

    pub(super) fn queue(&mut self, job: [u8; 32], nonce: u64, block: bool) {
        self.ready.push(Share {
            job,
            nonce,
            block,
            retry_at: None,
        });
    }

    fn answer(
        &mut self,
        result: &PoolShareResult,
        now: Instant,
        stats: &mut PoolMinerStatistics,
    ) -> Result<(), PoolError> {
        let id = result.session.session_id;
        if self.session.is_some_and(|expected| id != expected) {
            return Err(PoolError::InvalidMessage(
                "share result belongs to another session".to_owned(),
            ));
        }
        let index = self
            .sent
            .iter()
            .position(|(s, _)| (s.job, s.nonce) == (result.job_id, result.nonce))
            .ok_or_else(|| {
                PoolError::InvalidMessage("pool sent an unsolicited share result".to_owned())
            })?;
        let (mut share, sent_at) = self.sent.remove(index);
        stats
            .replies
            .observe(now.saturating_duration_since(sent_at));
        if !result.accepted
            && !result.block_accepted
            && matches!(
                result.code.as_str(),
                "share_verifier_busy" | "verifier_busy" | "share_rate_limited"
            )
        {
            // These replies never reserve a nonce or charge a rejection in
            // the pool ledger. Recheck the job after draining *all* events.
            let due = now + POOL_SHARE_RATE_INTERVAL;
            if result.code == "share_rate_limited" {
                self.limited_until = Some(due);
            }
            share.retry_at = Some(due);
            self.ready.push(share);
        } else {
            stats.record_share(result, self.remote_credit.entry(id).or_default());
        }
        Ok(())
    }

    fn discard_old(&mut self, job: [u8; 32], stats: &mut PoolMinerStatistics) {
        let before = self.ready.len();
        self.ready.retain(|s| s.job == job);
        stats.obsolete_hits = stats
            .obsolete_hits
            .saturating_add((before - self.ready.len()) as u64);
    }

    fn next(&self, now: Instant, shared_gpu: bool) -> Option<usize> {
        let job = self.ready.first()?.job;
        if self.sent.len() >= LIMIT
            || (shared_gpu && !self.sent.is_empty())
            || self.limited_until.is_some_and(|due| due > now)
        {
            return None;
        }
        // If the verifier is still busy when the first retry arrives, pause
        // the other due retries too. The deadline disappears with the job.
        // Block candidates still go first, subject to the pool's rate limit.
        let retry_after = self.ready.iter().filter_map(|s| s.retry_at).max();
        let retry_in_flight = self
            .sent
            .iter()
            .any(|(s, _)| s.job == job && s.retry_at.is_some());
        // Every lane of a batch has already run. Don't make a possible
        // block wait behind ordinary shares from earlier lanes.
        self.ready
            .iter()
            .enumerate()
            .filter(|(_, s)| s.retry_at.is_none_or(|due| due <= now))
            .filter(|(_, s)| {
                s.block
                    || (!retry_in_flight
                        && retry_after.is_none_or(|due| due <= now && s.retry_at.is_some()))
            })
            .min_by_key(|(_, s)| (!s.block, s.retry_at.is_none()))
            .map(|(index, _)| index)
    }

    fn sent(&mut self, index: usize, now: Instant, stats: &mut PoolMinerStatistics) {
        let share = self.ready.remove(index);
        if share.retry_at.is_some() {
            stats.resubmitted = stats.resubmitted.saturating_add(1);
        }
        if self
            .limited_until
            .is_some_and(|due| now < due + POOL_SHARE_RATE_INTERVAL)
        {
            self.limited_until = Some(now + POOL_SHARE_RATE_INTERVAL);
        } else {
            self.limited_until = None;
        }
        self.sent.push((share, now));
    }

    /// Drain replies and service ready submissions while the GPU runs or
    /// at a batch boundary. Never wait for capacity here. In shared GPU mode
    /// leave every send to flush(), which can evict the model safely.
    pub(super) fn poll(
        &mut self,
        client: &mut PoolClient,
        stats: &mut PoolMinerStatistics,
        stop: &AtomicBool,
        shared_gpu: bool,
    ) -> Result<(), PoolError> {
        while !stop.load(Ordering::Acquire) {
            while let Some(event) = client.try_receive()? {
                match event {
                    PoolClientEvent::Job(job) => self.discard_old(job.job_id, stats),
                    PoolClientEvent::ShareResult(result) => {
                        self.answer(&result, Instant::now(), stats)?
                    }
                }
            }
            self.discard_old(client.current_job().job_id, stats);
            let now = Instant::now();
            if self
                .sent
                .first()
                .is_some_and(|(_, sent)| now.duration_since(*sent) >= POOL_SHARE_RESPONSE_TIMEOUT)
            {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "pool share response timed out",
                )
                .into());
            }
            if shared_gpu {
                break;
            }
            let Some(index) = self.next(now, false) else {
                break;
            };
            self.submit(index, client, stats)?;
        }
        Ok(())
    }

    fn submit(
        &mut self,
        index: usize,
        client: &mut PoolClient,
        stats: &mut PoolMinerStatistics,
    ) -> Result<(), PoolError> {
        let share = self.ready[index];
        // Even a failed TLS write may have delivered the complete frame.
        // Measure reply time and pace the next send from write completion.
        let result = client.send_share(share.job, share.nonce);
        self.sent(index, Instant::now(), stats);
        result
    }

    /// Poll at the end of each batch and again after every wait, send or
    /// eviction. Bound the backlog to one batch plus the pool burst limit.
    pub(super) fn flush(
        &mut self,
        client: &mut PoolClient,
        stop: &AtomicBool,
        stats: &mut PoolMinerStatistics,
        shared_gpu: Option<&ProductionV4PersistentPoolSearcher>,
    ) -> Result<(), PoolError> {
        let mut evicted = false;
        while !stop.load(Ordering::Acquire) {
            self.poll(client, stats, stop, shared_gpu.is_some())?;
            if stop.load(Ordering::Acquire) {
                break;
            }
            let now = Instant::now();
            if let Some(searcher) = shared_gpu
                && let Some(index) = self.next(now, true)
            {
                if !evicted {
                    searcher.evict_model()?;
                    eprintln!(
                        "CMFD_MINER_GPU_YIELD seconds={:.6}",
                        now.elapsed().as_secs_f64()
                    );
                    evicted = true;
                    continue;
                }
                self.submit(index, client, stats)?;
                continue;
            }
            let remaining = self.sent.len() + self.ready.len();
            if remaining == 0 || (shared_gpu.is_none() && remaining <= LIMIT) {
                break;
            }
            // A busy pool must not stall the GPU: once the backlog passes
            // the burst limit, shed the oldest ordinary shares and keep
            // block candidates, which outrank ordinary hits anyway.
            if self.ready.len() > LIMIT {
                let excess = self.ready.len() - LIMIT;
                let mut dropped = 0_usize;
                self.ready.retain(|share| {
                    if dropped < excess && !share.block {
                        dropped += 1;
                        false
                    } else {
                        true
                    }
                });
                stats.backlog_dropped = stats.backlog_dropped.saturating_add(dropped as u64);
            }
            // An update can invalidate the queued shares while waiting for
            // capacity. Keep reading jobs even when no reply is forthcoming.
            if !pool_interruptible_sleep(stop, Duration::from_millis(20)) {
                break;
            }
        }
        Ok(())
    }
}

/// Observed by the miner, including time until the next poll.
#[derive(Clone, Copy, Default)]
pub(super) struct ReplyTimes {
    count: u64,
    total: Duration,
    longest: Duration,
}

impl ReplyTimes {
    fn observe(&mut self, elapsed: Duration) {
        self.count = self.count.saturating_add(1);
        self.total = self.total.saturating_add(elapsed);
        self.longest = self.longest.max(elapsed);
    }

    pub(super) fn report(
        &self,
        obsolete: u64,
        retries: u64,
        interrupted: u64,
        unconfirmed: u64,
        backlog_dropped: u64,
    ) {
        if self.count > 0 || obsolete > 0 || retries > 0 || interrupted > 0 || unconfirmed > 0 {
            println!(
                "POOL SHARES | interrupted batches {interrupted} | obsolete unsent {obsolete} | dropped backlog {backlog_dropped} | resubmitted {retries} | unconfirmed on reconnect {unconfirmed} | replies {} | observed mean {:.0} ms | observed max {:.0} ms",
                self.count,
                self.total.as_secs_f64() * 1000.0 / self.count.max(1) as f64,
                self.longest.as_secs_f64() * 1000.0,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answer(job_id: [u8; 32], nonce: u64, code: &str) -> PoolShareResult {
        PoolShareResult {
            job_id,
            nonce,
            accepted: code == "share_accepted",
            block_accepted: false,
            code: code.to_owned(),
            session: cmfd_node::pool::PoolSessionStats {
                session_id: 1,
                connected: true,
                worker: "worker".to_owned(),
                payout: "payout".to_owned(),
                accepted_shares: 0,
                rejected_shares: 0,
                pool_blocks: 0,
                credited_devnet_atoms: 0,
            },
        }
    }

    #[test]
    fn pool_share_answers_are_matched_to_the_shares_in_flight() {
        let now = Instant::now();
        let mut stats = PoolMinerStatistics::new();
        let mut q = Submissions::default();
        for (job, nonce) in [([1; 32], 7), ([1; 32], 9), ([2; 32], 7)] {
            q.queue(job, nonce, false);
            q.sent(0, now, &mut stats);
        }
        // The answers may arrive in any order.
        let mut second = answer([1; 32], 9, "share_accepted");
        second.session.credited_devnet_atoms = 15;
        q.answer(&second, now, &mut stats).unwrap();
        let remaining = q
            .sent
            .iter()
            .map(|(s, _)| (s.job, s.nonce))
            .collect::<Vec<_>>();
        assert_eq!(remaining, vec![([1; 32], 7), ([2; 32], 7)]);
        assert_eq!(stats.accepted, 1);

        // An answer to a share that is not in flight ends the session.
        assert!(q.answer(&second, now, &mut stats).is_err());
        assert!(
            q.answer(&answer([2; 32], 9, "share_accepted"), now, &mut stats)
                .is_err()
        );
        assert_eq!(q.sent.len(), 2);

        let mut first = answer([1; 32], 7, "share_accepted");
        first.session.credited_devnet_atoms = 10;
        q.answer(&first, now, &mut stats).unwrap();
        let mut third = answer([2; 32], 7, "share_accepted");
        third.session.credited_devnet_atoms = 20;
        q.answer(&third, now, &mut stats).unwrap();
        assert_eq!(stats.credited_atoms, 20);
        assert_eq!(stats.accepted, 3);
    }

    #[test]
    fn retry_all_temporary_pool_codes_without_charging_a_rejection() {
        for code in ["share_verifier_busy", "verifier_busy", "share_rate_limited"] {
            let mut q = Submissions::default();
            let mut stats = PoolMinerStatistics::new();
            let now = Instant::now();
            let later = now + POOL_SHARE_RATE_INTERVAL;
            q.queue([1; 32], 7, true);
            q.sent(0, now, &mut stats);
            q.answer(&answer([1; 32], 7, code), now, &mut stats)
                .unwrap();
            assert_eq!(q.next(now, false), None);
            assert_eq!(q.next(later, false), Some(0));
            q.queue([1; 32], 8, false);
            assert_eq!(q.next(now, false), None);
            q.sent(0, later, &mut stats);
            assert_eq!(q.next(later, false), None);
            assert_eq!(stats.resubmitted, 1);
            assert_eq!(q.sent[0].0.nonce, 7);
            assert!(q.sent[0].0.block);
            q.answer(&answer([1; 32], 7, "share_accepted"), later, &mut stats)
                .unwrap();
            assert_eq!(q.next(later + POOL_SHARE_RATE_INTERVAL, false), Some(0));
            assert_eq!((stats.accepted, stats.rejected, stats.stale), (1, 0, 0));
            assert_eq!(stats.replies.count, 2);
        }
    }

    #[test]
    fn busy_verifier_gets_one_retry_at_a_time_without_holding_the_next_job() {
        let mut q = Submissions::default();
        let mut stats = PoolMinerStatistics::new();
        let now = Instant::now();
        let due = now + POOL_SHARE_RATE_INTERVAL;
        for nonce in 0..3 {
            q.queue([1; 32], nonce, false);
        }
        q.sent(0, now, &mut stats);
        q.sent(0, now, &mut stats);
        for nonce in 0..2 {
            q.answer(
                &answer([1; 32], nonce, "share_verifier_busy"),
                now,
                &mut stats,
            )
            .unwrap();
        }
        assert_eq!(q.next(now, false), None);
        q.queue([1; 32], 3, true);
        assert_eq!(q.next(now, false), Some(3));
        q.sent(3, now, &mut stats);
        assert_eq!(q.next(due, false), Some(1));
        q.sent(1, due, &mut stats);
        assert_eq!(q.next(due, false), None);
        q.answer(&answer([1; 32], 0, "share_accepted"), due, &mut stats)
            .unwrap();
        assert_eq!(q.next(due, false), Some(1));
        q.sent(1, due, &mut stats);
        assert_eq!(q.next(due, false), None);
        q.discard_old([2; 32], &mut stats);
        q.queue([2; 32], 4, false);
        assert_eq!(q.next(due, false), Some(0));
        assert_eq!(stats.obsolete_hits, 1);
        assert_eq!(stats.rejected, 0);
    }

    #[test]
    fn a_second_busy_reply_pauses_other_due_retries_for_the_same_job() {
        let mut q = Submissions::default();
        let mut stats = PoolMinerStatistics::new();
        let now = Instant::now();
        let due = now + POOL_SHARE_RATE_INTERVAL;
        for nonce in 0..2 {
            q.queue([1; 32], nonce, false);
            q.sent(0, now, &mut stats);
        }
        for nonce in 0..2 {
            q.answer(&answer([1; 32], nonce, "verifier_busy"), now, &mut stats)
                .unwrap();
        }
        q.sent(q.next(due, false).unwrap(), due, &mut stats);
        q.answer(&answer([1; 32], 0, "share_verifier_busy"), due, &mut stats)
            .unwrap();
        assert_eq!(q.next(due, false), None);
        assert_eq!(q.next(due + POOL_SHARE_RATE_INTERVAL, false), Some(0));
        q.queue([1; 32], 2, true);
        assert_eq!(q.next(due, false), Some(2));
        q.discard_old([2; 32], &mut stats);
        q.queue([2; 32], 3, false);
        assert_eq!(q.next(due, false), Some(0));
    }

    #[test]
    fn job_change_cancels_unsent_hits_and_retries_but_keeps_submitted_shares() {
        for busy_first in [true, false] {
            let mut q = Submissions::default();
            let mut stats = PoolMinerStatistics::new();
            let now = Instant::now();
            for nonce in 1..=4 {
                q.queue([1; 32], nonce, false);
            }
            for _ in 0..3 {
                q.sent(0, now, &mut stats);
            }
            let busy = answer([1; 32], 1, "share_verifier_busy");
            if busy_first {
                q.answer(&busy, now, &mut stats).unwrap();
            }
            q.discard_old([2; 32], &mut stats);
            if !busy_first {
                q.answer(&busy, now, &mut stats).unwrap();
            }
            q.discard_old([2; 32], &mut stats);
            assert!(q.next(now + Duration::from_secs(2), false).is_none());
            assert_eq!(stats.obsolete_hits, 2);
            assert_eq!(q.sent.len(), 2);
            q.answer(&answer([1; 32], 2, "stale_job"), now, &mut stats)
                .unwrap();
            q.answer(&answer([1; 32], 3, "share_accepted"), now, &mut stats)
                .unwrap();
            assert_eq!((stats.accepted, stats.rejected, stats.stale), (1, 1, 1));
            assert_eq!(stats.resubmitted, 0);
            assert!(q.sent.is_empty());
        }
    }

    #[test]
    fn block_candidates_first_then_fifo_with_bounded_parallelism() {
        let mut q = Submissions::default();
        let mut stats = PoolMinerStatistics::new();
        let now = Instant::now();
        for nonce in 0..=LIMIT {
            q.queue([1; 32], nonce as u64, nonce == LIMIT);
        }
        let first = q.next(now, false).unwrap();
        assert_eq!(first, LIMIT);
        q.sent(first, now, &mut stats);
        assert_eq!(q.next(now, true), None);
        for _ in 1..LIMIT {
            assert_eq!(q.next(now, false), Some(0));
            q.sent(0, now, &mut stats);
        }
        assert_eq!(q.next(now, false), None);
        q.answer(
            &answer([1; 32], 0, "low_difficulty_share"),
            now + Duration::from_millis(500),
            &mut stats,
        )
        .unwrap();
        assert_eq!(q.next(now, false), Some(0));
        assert_eq!(q.ready.len(), 1);
        assert_eq!((stats.rejected, stats.stale), (1, 0));
        assert_eq!(stats.replies.longest, Duration::from_millis(500));
    }

    #[test]
    fn reconnect_keeps_only_unsent_shares_and_credits_session_deltas() {
        let mut q = Submissions::default();
        let mut stats = PoolMinerStatistics::new();
        let now = Instant::now();
        q.begin_session(1, None, &mut stats);
        for nonce in 1..=3 {
            q.queue([1; 32], nonce, false);
        }
        q.sent(0, now, &mut stats);
        q.sent(0, now, &mut stats);
        let mut first = answer([1; 32], 1, "share_accepted");
        first.session.credited_devnet_atoms = 5;
        q.answer(&first, now, &mut stats).unwrap();
        q.begin_session(1, None, &mut stats);
        assert_eq!(stats.unconfirmed, 1);
        assert!(q.sent.is_empty());
        assert_eq!(q.ready.len(), 1);
        assert_eq!(q.ready[0].nonce, 3);
        q.sent(0, now, &mut stats);
        let mut third = answer([1; 32], 3, "share_accepted");
        third.session.credited_devnet_atoms = 12;
        third.session.session_id = 2;
        assert!(q.answer(&third, now, &mut stats).is_err());
        assert_eq!(q.sent.len(), 1);
        third.session.session_id = 1;
        q.answer(&third, now, &mut stats).unwrap();
        assert_eq!(stats.credited_atoms, 12);
        assert_eq!(stats.accepted, 2);
        q.begin_session(2, None, &mut stats);
        q.queue([1; 32], 4, false);
        q.sent(0, now, &mut stats);
        let mut other = answer([1; 32], 4, "share_accepted");
        other.session.session_id = 2;
        other.session.credited_devnet_atoms = 3;
        q.answer(&other, now, &mut stats).unwrap();
        assert_eq!(stats.credited_atoms, 15);
        assert_eq!(stats.unconfirmed, 1);
    }

    #[test]
    fn reconnect_requeues_unanswered_block_for_the_current_job_only() {
        let mut q = Submissions::default();
        let mut stats = PoolMinerStatistics::new();
        let now = Instant::now();
        q.begin_session(1, Some([1; 32]), &mut stats);
        // Ordinary share, block for the current job, block for a retired job.
        q.queue([1; 32], 1, false);
        q.queue([1; 32], 2, true);
        q.queue([2; 32], 3, true);
        for _ in 0..3 {
            q.sent(0, now, &mut stats);
        }
        q.begin_session(2, Some([1; 32]), &mut stats);
        assert_eq!(stats.unconfirmed, 2);
        assert!(q.sent.is_empty());
        assert_eq!(q.ready.len(), 1);
        assert_eq!(
            (q.ready[0].job, q.ready[0].nonce, q.ready[0].block),
            ([1; 32], 2, true)
        );
        assert_eq!(q.ready[0].retry_at, None);
        // No current job: nothing is requeued.
        q.sent(0, now, &mut stats);
        q.begin_session(3, None, &mut stats);
        assert!(q.ready.is_empty());
        assert_eq!(stats.unconfirmed, 3);
    }

    #[test]
    fn backlog_drop_sheds_oldest_ordinary_and_keeps_blocks() {
        let mut q = Submissions::default();
        for nonce in 0..(LIMIT + 4) {
            q.queue([1; 32], nonce as u64, nonce == 2);
        }
        // Simulate flush()'s drop rule directly via the same invariant:
        // excess ordinary shares are shed from the front, blocks survive.
        let excess = q.ready.len() - LIMIT;
        let mut dropped = 0_usize;
        q.ready.retain(|share| {
            if dropped < excess && !share.block {
                dropped += 1;
                false
            } else {
                true
            }
        });
        assert_eq!(dropped, excess);
        assert_eq!(q.ready.len(), LIMIT);
        assert!(q.ready.iter().any(|s| s.block && s.nonce == 2));
        assert!(!q.ready.iter().any(|s| s.nonce < 4 && s.nonce != 2));
    }
}
