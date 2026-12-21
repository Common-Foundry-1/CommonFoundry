//! The session owns the socket. A separate thread runs exactly one search
//! at a time, so TLS writes and GPU checkpoints never wait on each other.

use cmfd_consensus::BlockChallenge;
use cmfd_node::pool::{PoolError, PoolJob, PoolWorkSearchResult};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender};
use std::thread;
use std::time::{Duration, Instant};

const POLL_INTERVAL: Duration = Duration::from_millis(10);

/// A pool may reuse a session and its initial nonce after a disconnect.
/// Keep a few recent headers, including across a reissued job or a short
/// reorg. Never advance a cursor on an interrupted partial GPU batch.
#[derive(Default)]
pub(super) struct Cursors(VecDeque<(BlockChallenge, u64)>);

impl Cursors {
    pub(super) fn next(&self, job: &PoolJob, origin: impl FnOnce() -> u64) -> u64 {
        self.0
            .iter()
            .find(|(header, _)| header == &job.challenge)
            .map_or_else(origin, |(_, nonce)| *nonce)
    }

    pub(super) fn record(&mut self, job: &PoolJob, next_nonce: u64) {
        if let Some(index) = self
            .0
            .iter()
            .position(|(header, _)| header == &job.challenge)
        {
            self.0.remove(index);
        } else if self.0.len() == 8 {
            self.0.pop_back();
        }
        self.0.push_front((job.challenge, next_nonce));
    }
}

pub(super) struct SearchThread<'a> {
    cancel: &'a AtomicBool,
    commands: SyncSender<(PoolJob, u64)>,
    results: Receiver<(Result<PoolWorkSearchResult, PoolError>, Duration)>,
}

pub(super) fn with_worker(
    mut search: impl FnMut(&PoolJob, u64, &AtomicBool) -> Result<PoolWorkSearchResult, PoolError> + Send,
    session: impl FnOnce(&SearchThread<'_>) -> Result<(), PoolError>,
) -> Result<(), PoolError> {
    let cancel = AtomicBool::new(false);
    thread::scope(|scope| {
        let (commands, requests) = mpsc::sync_channel(1);
        let (replies, results) = mpsc::sync_channel(1);
        let cancel = &cancel;
        thread::Builder::new()
            .name("cmfd-pool-search".to_owned())
            .spawn_scoped(scope, move || {
                while let Ok((job, nonce)) = requests.recv() {
                    let started = Instant::now();
                    let result = search(&job, nonce, cancel);
                    if replies.send((result, started.elapsed())).is_err() {
                        break;
                    }
                }
            })?;
        let worker = SearchThread {
            cancel,
            commands,
            results,
        };
        let result = session(&worker);
        // On a network error, finish the cancellation exchange before the
        // next session reuses the persistent replay process.
        cancel.store(true, Ordering::Release);
        result
    })
}

impl SearchThread<'_> {
    pub(super) fn search(
        &self,
        job: &PoolJob,
        start_nonce: u64,
        mut current: impl FnMut() -> Result<bool, PoolError>,
    ) -> Result<(PoolWorkSearchResult, Duration), PoolError> {
        let failed = || PoolError::ProductionV4Replay("GPU search thread exited".to_owned());
        self.cancel.store(false, Ordering::Release);
        self.commands
            .send((job.clone(), start_nonce))
            .map_err(|_| failed())?;
        loop {
            match self.results.recv_timeout(POLL_INTERVAL) {
                Ok((result, elapsed)) => return Ok((result?, elapsed)),
                Err(RecvTimeoutError::Disconnected) => return Err(failed()),
                Err(RecvTimeoutError::Timeout) => {
                    if !current()? {
                        self.cancel.store(true, Ordering::Release);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn job() -> PoolJob {
        PoolJob {
            job_id: [1; 32],
            challenge: BlockChallenge {
                network_id: [2; 32],
                previous_block: [3; 32],
                transaction_root: [4; 32],
                height: 5,
                timestamp: 6,
                target: [0; 32],
            },
            share_target: [255; 32],
        }
    }

    #[test]
    fn reconnect_and_reissue_resume_the_same_header() {
        let mut first = job();
        let mut cursors = Cursors::default();
        assert_eq!(cursors.next(&first, || 17), 17);
        cursors.record(&first, 26);
        assert_eq!(cursors.next(&first, || 17), 26);
        let mut other = first.clone();
        other.challenge.timestamp += 1;
        assert_eq!(cursors.next(&other, || 100), 100);
        cursors.record(&other, 109);
        first.job_id = [9; 32];
        first.share_target = [128; 32];
        assert_eq!(cursors.next(&first, || 55), 26);
        cursors.record(&first, 35);
        assert_eq!(cursors.next(&first, || 55), 35);
        assert_eq!(cursors.next(&other, || 55), 109);
        assert_eq!(cursors.0.len(), 2);
    }

    fn await_cancellation(cancel: &AtomicBool) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !cancel.load(Ordering::Acquire) {
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(1));
        }
    }

    #[test]
    fn search_cancellation_does_not_leak_into_next_request() {
        with_worker(
            |_, nonce, cancel| {
                if nonce == 17 {
                    await_cancellation(cancel);
                    Ok(PoolWorkSearchResult::Cancelled {
                        attempts_completed: 0,
                        next_nonce: nonce,
                    })
                } else {
                    assert!(!cancel.load(Ordering::Acquire));
                    Ok(PoolWorkSearchResult::Exhausted {
                        attempts_completed: 9,
                        next_nonce: nonce + 9,
                    })
                }
            },
            |worker| {
                let cancelled = worker.search(&job(), 17, || Ok(false))?.0;
                assert_eq!(
                    cancelled,
                    PoolWorkSearchResult::Cancelled {
                        attempts_completed: 0,
                        next_nonce: 17
                    }
                );
                let completed = worker.search(&job(), 40, || Ok(true))?.0;
                assert_eq!(
                    completed,
                    PoolWorkSearchResult::Exhausted {
                        attempts_completed: 9,
                        next_nonce: 49
                    }
                );
                Ok(())
            },
        )
        .unwrap();
    }

    #[test]
    fn network_errors_cancel_and_join_in_progress_search() {
        let stopped = AtomicBool::new(false);
        let result = with_worker(
            |_, _, cancel| {
                await_cancellation(cancel);
                stopped.store(true, Ordering::Release);
                Ok(PoolWorkSearchResult::Cancelled {
                    attempts_completed: 0,
                    next_nonce: 17,
                })
            },
            |worker| {
                worker.search(&job(), 17, || Err(PoolError::ConnectionClosed))?;
                panic!("the socket failure should reach the reconnect loop")
            },
        );
        assert!(matches!(result, Err(PoolError::ConnectionClosed)));
        assert!(stopped.load(Ordering::Acquire));
    }

    #[test]
    fn a_slow_socket_cannot_hold_up_a_gpu_checkpoint() {
        let (tx, rx) = mpsc::sync_channel(1);
        let (release, gate) = mpsc::sync_channel(1);
        with_worker(
            move |_, nonce, cancel| {
                gate.recv_timeout(Duration::from_secs(5)).unwrap();
                assert!(!cancel.load(Ordering::Acquire));
                tx.send(()).unwrap();
                Ok(PoolWorkSearchResult::Exhausted {
                    attempts_completed: 1,
                    next_nonce: nonce + 1,
                })
            },
            |worker| {
                let mut blocked = false;
                worker.search(&job(), 17, || {
                    if !blocked {
                        release.send(()).unwrap();
                        // The worker must keep running even while the socket
                        // thread is blocked here, otherwise this times out.
                        rx.recv_timeout(Duration::from_secs(5)).unwrap();
                        blocked = true;
                    }
                    Ok(true)
                })?;
                assert!(blocked);
                Ok(())
            },
        )
        .unwrap();
    }
}
