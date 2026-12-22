//! The program a block-lock signer runs beside its own node. Once a second
//! it reads the node's status over the local interface and, when the rules
//! here allow, signs a vote for the node's tip, writes it to its record and
//! hands it to the node.
//!
//! A signer casts one vote per height, ever. It votes only for a tip that
//! arrived as one new block after its node was seen level with the other
//! signers' nodes, and only while the node is level; and it waits before it
//! votes for a tip that does not build on its own last vote.

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use k256::schnorr::SigningKey;
use serde::Deserialize;
use thiserror::Error;

use crate::block_lock::{LOCK_VOTE_BYTES, LOCK_VOTE_SEND_SECS, LOCK_WINDOW_SECS, LockVote};
use crate::exchange_tx_tool::{ExchangeTxError, create_key_file, destination_of, read_key_file};
use crate::locked_file::LockedFile;

/// How often the node's status is read.
const POLL: Duration = Duration::from_secs(1);
/// A vote the node has not taken this long after it was signed is never
/// handed over again.
const SEND_WINDOW_SECS: u64 = LOCK_VOTE_SEND_SECS;
/// The node must have heard another signer's node this recently.
const SIGNER_NODE_FRESH_SECS: u64 = 30;
/// The wait before a vote for a tip that does not build on the signer's last
/// vote, unless a longer one is given. It is also the shortest allowed: a
/// shorter wait could end before another signer's vote has arrived.
pub const DEFAULT_WAIT_SECS: u64 = 30;
/// The longest such wait: a vote held longer could be signed too late to
/// count together with the other signers'.
pub const MAX_WAIT_SECS: u64 = LOCK_WINDOW_SECS / 2 - 25;
/// A signer that lost its record stays silent until the chain has grown
/// this many blocks.
const LOST_RECORD_BLOCKS: u64 = 10;
const HTTP_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_REPLY_BYTES: u64 = 4 * 1024 * 1024;

const KEY_FILE: &str = "lock-signer.key";
const RECORD_FILE: &str = "lock-signer.record";
/// Held locked by the one signer program that runs on a directory.
const LOCK_FILE: &str = "lock-signer.lock";

#[cfg(test)]
#[path = "lock_signer_tests.rs"]
mod tests;

#[derive(Debug, Error)]
pub enum SignerError {
    #[error("{0}")]
    Config(String),
    #[error(transparent)]
    Key(#[from] ExchangeTxError),
    #[error("vote record `{path}`: {problem}")]
    Record { path: PathBuf, problem: String },
    #[error("the node has block locks off")]
    LocksOff,
    #[error("this signer's key is not one of the node's lock signers")]
    NotASigner,
}

/// Why a signer is not voting at the moment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Waiting {
    NodeUnreachable,
    LockedBlockAhead,
    BlockBeingChecked,
    NoSignerNode,
    SignerNodeAhead,
    TipNotLive,
    OutsideHeights,
    AlreadyVoted,
    HoldingForLastVote,
    LostRecord,
}

impl std::fmt::Display for Waiting {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::NodeUnreachable => "the node's status could not be read",
            Self::LockedBlockAhead => "the node is moving to a locked block",
            Self::BlockBeingChecked => "the node is checking a block",
            Self::NoSignerNode => "no other signer's node was heard in the last 30 seconds",
            Self::SignerNodeAhead => "another signer's node stated more work than this one has",
            Self::TipNotLive => "waiting for the next block to arrive",
            Self::OutsideHeights => "the tip is outside the heights where blocks are locked",
            Self::AlreadyVoted => "already voted at this height or above it",
            Self::HoldingForLastVote => "the tip does not build on this signer's last vote",
            Self::LostRecord => "silent after a lost record",
        })
    }
}

/// What a signer reads from its node at one poll.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeView {
    pub network_id: [u8; 32],
    pub rules_id: [u8; 32],
    pub start_height: u64,
    pub end_height: u64,
    /// The height of the tip.
    pub height: u64,
    /// The newest active blocks, the tip first.
    pub recent: Vec<[u8; 32]>,
    /// The height of the locked block the node stands on.
    pub floor_height: Option<u64>,
    /// Why the node is not level with the other signers' nodes, when it is
    /// not.
    pub not_level: Option<Waiting>,
    /// The greatest height of a vote by this signer that the node holds.
    pub own_highest_vote: Option<u64>,
}

#[derive(Deserialize)]
struct StatusDocument {
    network_id: String,
    accepted_height: u64,
    cumulative_work: String,
    proof_verification_active: usize,
    proof_verification_queued: usize,
    proof_verification_remote_admission: ChecksDocument,
    proof_verification_reconstruction_admission: ChecksDocument,
    block_locks: Option<LocksDocument>,
    peers: Vec<PeerDocument>,
}

#[derive(Deserialize)]
struct ChecksDocument {
    active: usize,
    queued: usize,
}

#[derive(Deserialize)]
struct LocksDocument {
    rules_id: String,
    start_height: u64,
    end_height: u64,
    signers: Vec<SignerDocument>,
    floor: Option<PlaceDocument>,
    target: Option<PlaceDocument>,
    recent_blocks: Vec<String>,
}

#[derive(Deserialize)]
struct SignerDocument {
    key: String,
    highest_vote_height: Option<u64>,
}

#[derive(Deserialize)]
struct PlaceDocument {
    height: u64,
}

#[derive(Deserialize)]
struct PeerDocument {
    address: String,
    direction: String,
    remote_cumulative_work: Option<String>,
    remote_cumulative_work_at: Option<u64>,
    remote_work_on_refused_branch: bool,
}

fn hex32(text: &str) -> Option<[u8; 32]> {
    let mut bytes = [0_u8; 32];
    hex::decode_to_slice(text, &mut bytes).ok()?;
    Some(bytes)
}

/// Reads a node's status document as the signer `signer` sees it at unix
/// time `now`. `signer_nodes` are the addresses this node dials the other
/// signers' nodes at. `Ok(None)` when the document cannot be read as one.
pub fn node_view(
    status: &[u8],
    signer: &[u8; 32],
    signer_nodes: &[SocketAddr],
    now: u64,
) -> Result<Option<NodeView>, SignerError> {
    let Ok(status) = serde_json::from_slice::<StatusDocument>(status) else {
        return Ok(None);
    };
    let Some(locks) = status.block_locks else {
        return Err(SignerError::LocksOff);
    };
    let own = hex::encode(signer);
    let Some(own) = locks.signers.iter().find(|entry| entry.key == own) else {
        return Err(SignerError::NotASigner);
    };
    let recent: Option<Vec<[u8; 32]>> = locks.recent_blocks.iter().map(|id| hex32(id)).collect();
    let (Some(network_id), Some(rules_id), Some(recent)) = (
        hex32(&status.network_id),
        hex32(&locks.rules_id),
        recent.filter(|recent| !recent.is_empty()),
    ) else {
        return Ok(None);
    };

    // What each other signer's node last stated of its own chain, in a
    // session this node opened to it: a session opened to this node shows
    // only the address it came from, which other nodes may share. Work a
    // node stated for a tip on a branch this node refuses is left out: that
    // branch cannot become this node's chain, and a better lock on it would
    // show as a locked block ahead.
    let stated = status.peers.iter().filter_map(|peer| {
        let theirs = peer.direction == "outbound"
            && !peer.remote_work_on_refused_branch
            && signer_nodes
                .iter()
                .any(|node| node.to_string() == peer.address);
        let work = peer.remote_cumulative_work.as_ref().filter(|_| theirs)?;
        Some((work, peer.remote_cumulative_work_at?))
    });
    let stated: Vec<(&String, u64)> = stated.collect();
    // A time ahead of the clock says nothing about how long ago it was.
    let heard = stated
        .iter()
        .any(|(_, at)| *at <= now && now - *at <= SIGNER_NODE_FRESH_SECS);
    // Work is fixed-width hex, so the texts order as the numbers do. What a
    // node stated last holds, however long ago, until this node has as much.
    let ahead = stated
        .iter()
        .any(|(work, _)| **work > status.cumulative_work);
    let checking = status.proof_verification_active
        + status.proof_verification_queued
        + status.proof_verification_remote_admission.active
        + status.proof_verification_remote_admission.queued
        + status.proof_verification_reconstruction_admission.active
        + status.proof_verification_reconstruction_admission.queued;
    let not_level = if locks.target.is_some() {
        Some(Waiting::LockedBlockAhead)
    } else if !heard {
        Some(Waiting::NoSignerNode)
    } else if checking > 0 {
        Some(Waiting::BlockBeingChecked)
    } else if ahead {
        Some(Waiting::SignerNodeAhead)
    } else {
        None
    };
    Ok(Some(NodeView {
        network_id,
        rules_id,
        start_height: locks.start_height,
        end_height: locks.end_height,
        height: status.accepted_height,
        recent,
        floor_height: locks.floor.map(|floor| floor.height),
        not_level,
        own_highest_vote: own.highest_vote_height,
    }))
}

/// What a signer does after a poll.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// Vote for the tip.
    Vote {
        height: u64,
        block: [u8; 32],
    },
    /// The silence after a lost record is over: never vote at this height
    /// or below it.
    Floor(u64),
    Wait(Waiting),
}

/// The silence after a lost record.
#[derive(Debug, Default)]
struct Recovery {
    /// The height at which the node was first seen level.
    level_at: Option<u64>,
    /// The greatest height of a vote of its own the node has shown.
    own_highest_vote: Option<u64>,
}

/// A signer's decisions. It reads nothing and writes nothing itself.
#[derive(Debug)]
pub struct Signer {
    wait: Duration,
    /// The greatest height this signer may not vote at any more.
    voted_up_to: Option<u64>,
    /// The height and block of its last vote.
    last_vote: Option<(u64, [u8; 32])>,
    recovery: Option<Recovery>,
    /// The tip at the last poll, and whether the node was seen level at it
    /// with no poll since that read nothing, showed a locked block ahead or
    /// showed no other signer's node heard.
    seen: Option<([u8; 32], bool)>,
    /// The tip, when it arrived as the one new block after a tip the node
    /// was seen level at, while this signer was running.
    live_tip: Option<[u8; 32]>,
    /// Since when, without a break, the tip has not built on the last vote.
    off_last_vote_since: Option<Instant>,
}

impl Signer {
    pub fn new(wait: Duration, record: &Record) -> Self {
        Self {
            wait,
            voted_up_to: record.voted_up_to,
            last_vote: record.last_vote,
            recovery: record.recovering.then(Recovery::default),
            seen: None,
            live_tip: None,
            off_last_vote_since: None,
        }
    }

    /// Decides what to do after a poll at `now` that read `view`, or read
    /// nothing.
    pub fn step(&mut self, view: Option<&NodeView>, now: Instant) -> Step {
        let Some(view) = view else {
            // Nothing is known of this moment: the node counts as not level,
            // and the wait on the last vote starts over.
            if let Some((_, level)) = &mut self.seen {
                *level = false;
            }
            self.off_last_vote_since = None;
            return Step::Wait(Waiting::NodeUnreachable);
        };
        let tip = view.recent[0];
        let level = view.not_level.is_none();
        let was_level = match self.seen {
            Some((seen, was_level)) if seen == tip => was_level,
            // A new tip is live when it is the one block after a tip the
            // node was seen level at. A tip the node jumped or switched to
            // is not.
            Some((seen, was_level)) => {
                self.live_tip = (was_level && view.recent.get(1) == Some(&seen)).then_some(tip);
                false
            }
            None => {
                self.live_tip = None;
                false
            }
        };
        // Once seen level at a tip, the node stays so for the next block's
        // sake while it checks a block or hears of more work: that is how
        // the next block arrives. A locked block ahead undoes it: the tip
        // that follows is reached by a lock. So does hearing no other
        // signer's node: a block that arrives then, they may not have seen.
        let undone = matches!(
            view.not_level,
            Some(Waiting::LockedBlockAhead | Waiting::NoSignerNode)
        );
        self.seen = Some((tip, level || (was_level && !undone)));

        let builds_on_last_vote = self.last_vote.is_none_or(|(height, block)| {
            view.height
                .checked_sub(height)
                .and_then(|depth| usize::try_from(depth).ok())
                .and_then(|depth| view.recent.get(depth))
                == Some(&block)
        });
        let floor_covers_last_vote = self
            .last_vote
            .is_some_and(|(height, _)| view.floor_height.is_some_and(|floor| floor >= height));
        if builds_on_last_vote || floor_covers_last_vote {
            self.off_last_vote_since = None;
        } else {
            self.off_last_vote_since.get_or_insert(now);
        }

        if let Some(recovery) = &mut self.recovery {
            recovery.own_highest_vote = recovery.own_highest_vote.max(view.own_highest_vote);
            if level && recovery.level_at.is_none() {
                recovery.level_at = Some(view.height);
            }
            let past = recovery
                .level_at
                .map(|level_at| level_at.max(recovery.own_highest_vote.unwrap_or(0)));
            return match past {
                Some(past) if view.height >= past.saturating_add(LOST_RECORD_BLOCKS) => {
                    Step::Floor(view.height)
                }
                _ => Step::Wait(Waiting::LostRecord),
            };
        }

        if let Some(reason) = view.not_level {
            return Step::Wait(reason);
        }
        if self.live_tip != Some(tip) {
            return Step::Wait(Waiting::TipNotLive);
        }
        if view.height < view.start_height || view.height >= view.end_height {
            return Step::Wait(Waiting::OutsideHeights);
        }
        // The node's own count of this key's votes is a second witness: it
        // stops a second copy of this program and a record put back from an
        // old copy.
        let voted = self.voted_up_to.max(view.own_highest_vote);
        if voted.is_some_and(|voted| view.height <= voted) {
            return Step::Wait(Waiting::AlreadyVoted);
        }
        if self
            .off_last_vote_since
            .is_some_and(|since| now.saturating_duration_since(since) < self.wait)
        {
            return Step::Wait(Waiting::HoldingForLastVote);
        }
        Step::Vote {
            height: view.height,
            block: tip,
        }
    }

    /// Notes a vote that is in the record.
    pub fn voted(&mut self, height: u64, block: [u8; 32]) {
        self.voted_up_to = Some(height);
        self.last_vote = Some((height, block));
        self.off_last_vote_since = None;
    }

    /// Notes that the record says the silence after a lost record is over.
    pub fn recovered(&mut self, height: u64) {
        self.voted_up_to = Some(height);
        self.recovery = None;
    }
}

/// A signer's record of its own votes: a text file it only ever adds lines
/// to, each written to the disk before the vote leaves the program.
///
/// The first line is `key` and the signer's public key. Then `vote` and a
/// vote in hex for each vote cast, at rising heights. A record that replaces
/// a lost one has `recovering` as its second line and, once the silence is
/// over, `floor` and the height it may not vote at or below.
#[derive(Debug)]
pub struct Record {
    path: PathBuf,
    file: File,
    voted_up_to: Option<u64>,
    last_vote: Option<(u64, [u8; 32])>,
    recovering: bool,
}

impl Record {
    fn problem(path: &Path, problem: impl ToString) -> SignerError {
        SignerError::Record {
            path: path.to_path_buf(),
            problem: problem.to_string(),
        }
    }

    /// Starts a record for `signer`. `lost` when it replaces a lost one.
    /// Never replaces a file.
    pub fn create(path: &Path, signer: &[u8; 32], lost: bool) -> Result<Self, SignerError> {
        let mut file = OpenOptions::new()
            .append(true)
            .create_new(true)
            .open(path)
            .map_err(|error| Self::problem(path, error))?;
        let mut head = format!("key {}\n", hex::encode(signer));
        if lost {
            head.push_str("recovering\n");
        }
        file.write_all(head.as_bytes())
            .and_then(|()| file.sync_all())
            .map_err(|error| Self::problem(path, error))?;
        Ok(Self {
            path: path.to_path_buf(),
            file,
            voted_up_to: None,
            last_vote: None,
            recovering: lost,
        })
    }

    /// Opens the record of `signer`. Every line must be whole and in order;
    /// a record that is not is a lost record.
    pub fn open(path: &Path, signer: &[u8; 32]) -> Result<Self, SignerError> {
        let problem = |problem: &str| Self::problem(path, problem);
        let mut file = OpenOptions::new()
            .read(true)
            .append(true)
            .open(path)
            .map_err(|error| Self::problem(path, error))?;
        let mut text = String::new();
        file.read_to_string(&mut text)
            .map_err(|error| Self::problem(path, error))?;
        let Some(text) = text.strip_suffix('\n') else {
            return Err(problem("the last line is not whole"));
        };
        let mut lines = text.split('\n');
        if lines.next() != Some(&format!("key {}", hex::encode(signer))) {
            return Err(problem("it is not this key's record"));
        }
        let mut record = Self {
            path: path.to_path_buf(),
            file,
            voted_up_to: None,
            last_vote: None,
            recovering: false,
        };
        for (number, line) in lines.enumerate() {
            let rises = |height: u64| record.voted_up_to.is_none_or(|voted| height > voted);
            match line.split_once(' ') {
                None if line == "recovering" && number == 0 => record.recovering = true,
                Some(("floor", height)) => {
                    let height = height.parse().ok().filter(|height| rises(*height));
                    let Some(height) = height.filter(|_| record.recovering) else {
                        return Err(problem("a floor line is out of place"));
                    };
                    record.voted_up_to = Some(height);
                    record.recovering = false;
                }
                Some(("vote", vote)) => {
                    let mut bytes = [0_u8; LOCK_VOTE_BYTES];
                    let vote = hex::decode_to_slice(vote, &mut bytes)
                        .ok()
                        .and_then(|()| LockVote::decode(&bytes).ok())
                        .filter(|vote| vote.signer == *signer && rises(vote.height));
                    let Some(vote) = vote.filter(|_| !record.recovering) else {
                        return Err(problem("a vote line is out of place"));
                    };
                    record.voted_up_to = Some(vote.height);
                    record.last_vote = Some((vote.height, vote.block_id));
                }
                _ => return Err(problem("a line is not understood")),
            }
        }
        Ok(record)
    }

    fn add(&mut self, line: String) -> Result<(), SignerError> {
        self.file
            .write_all(line.as_bytes())
            .and_then(|()| self.file.sync_all())
            .map_err(|error| Self::problem(&self.path, error))
    }

    /// Writes `vote` to the disk. Only then may it be handed to the node.
    pub fn vote(&mut self, vote: &LockVote) -> Result<(), SignerError> {
        self.add(format!("vote {}\n", hex::encode(vote.encode())))?;
        self.voted_up_to = Some(vote.height);
        self.last_vote = Some((vote.height, vote.block_id));
        Ok(())
    }

    /// Writes that the silence after a lost record is over at `height`.
    pub fn floor(&mut self, height: u64) -> Result<(), SignerError> {
        self.add(format!("floor {height}\n"))?;
        self.voted_up_to = Some(height);
        self.recovering = false;
        Ok(())
    }
}

/// One request to the node's local interface: the status code and the body.
fn http(rpc: SocketAddr, post: Option<&[u8]>) -> std::io::Result<(u16, Vec<u8>)> {
    let mut stream = TcpStream::connect_timeout(&rpc, HTTP_TIMEOUT)?;
    stream.set_read_timeout(Some(HTTP_TIMEOUT))?;
    stream.set_write_timeout(Some(HTTP_TIMEOUT))?;
    let head = match post {
        Some(body) => format!(
            "POST /v1/lock-votes HTTP/1.1\r\nHost: {rpc}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        ),
        None => format!("GET /v1/status HTTP/1.1\r\nHost: {rpc}\r\nConnection: close\r\n\r\n"),
    };
    stream.write_all(head.as_bytes())?;
    stream.write_all(post.unwrap_or_default())?;
    let mut reply = Vec::new();
    stream.take(MAX_REPLY_BYTES).read_to_end(&mut reply)?;
    let malformed = || std::io::Error::new(std::io::ErrorKind::InvalidData, "malformed reply");
    let split = reply
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or_else(malformed)?;
    let status = std::str::from_utf8(&reply[..split])
        .ok()
        .and_then(|head| head.split(' ').nth(1))
        .and_then(|status| status.parse().ok())
        .ok_or_else(malformed)?;
    Ok((status, reply.split_off(split + 4)))
}

fn unix_now() -> u64 {
    crate::unix_time_seconds().unwrap_or(0)
}

/// How a signer is set up to run.
#[derive(Debug, Clone)]
pub struct SignerConfig {
    /// The directory [`create_signer`] made.
    pub directory: PathBuf,
    /// The local interface of the signer's own node.
    pub rpc: SocketAddr,
    /// The addresses that node dials the other signers' nodes at.
    pub signer_nodes: Vec<SocketAddr>,
    pub wait_secs: u64,
    /// The record is lost: start a new one and stay silent first.
    pub lost_record: bool,
}

/// Creates a signer's key and its empty record in the new directory
/// `directory`, and returns the public key.
pub fn create_signer(directory: &Path) -> Result<[u8; 32], SignerError> {
    std::fs::create_dir(directory).map_err(|error| {
        SignerError::Config(format!(
            "could not create the new directory `{}`: {error}",
            directory.display()
        ))
    })?;
    let signer = create_key_file(&directory.join(KEY_FILE))?;
    Record::create(&directory.join(RECORD_FILE), &signer, false)?;
    Ok(signer)
}

/// What one poll of a running signer came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Polled {
    /// A vote was written to the record; `taken` when the node then took
    /// it in time.
    Voted {
        height: u64,
        block: [u8; 32],
        taken: bool,
    },
    Recovered(u64),
    Waiting(Waiting),
}

/// A signer beside its node.
pub struct RunningSigner {
    config: SignerConfig,
    key: SigningKey,
    public: [u8; 32],
    record: Record,
    signer: Signer,
    /// Locked for as long as this signer runs: two programs on one record
    /// would each vote without seeing the other's votes.
    _directory_lock: LockedFile,
}

impl RunningSigner {
    pub fn open(config: SignerConfig) -> Result<Self, SignerError> {
        if !config.rpc.ip().is_loopback() {
            return Err(SignerError::Config(
                "a signer talks to the node on its own machine only".to_owned(),
            ));
        }
        if config.signer_nodes.is_empty() {
            return Err(SignerError::Config(
                "give the address of at least one other signer's node".to_owned(),
            ));
        }
        if !(DEFAULT_WAIT_SECS..=MAX_WAIT_SECS).contains(&config.wait_secs) {
            return Err(SignerError::Config(format!(
                "the wait must be from {DEFAULT_WAIT_SECS} to {MAX_WAIT_SECS} seconds"
            )));
        }
        let lock_path = config.directory.join(LOCK_FILE);
        let directory_lock = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)
            .and_then(LockedFile::try_lock)
            .map_err(|error| {
                SignerError::Config(format!(
                    "could not lock `{}` (is a signer already running on this directory?): {error}",
                    lock_path.display()
                ))
            })?;
        let key = read_key_file(&config.directory.join(KEY_FILE))?;
        let public = destination_of(&key);
        let record = config.directory.join(RECORD_FILE);
        let record = if config.lost_record {
            Record::create(&record, &public, true)?
        } else {
            Record::open(&record, &public)?
        };
        let signer = Signer::new(Duration::from_secs(config.wait_secs), &record);
        Ok(Self {
            config,
            key,
            public,
            record,
            signer,
            _directory_lock: directory_lock,
        })
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.public
    }

    /// Reads the node once and votes if the rules allow.
    pub fn poll(&mut self) -> Result<Polled, SignerError> {
        let view = match http(self.config.rpc, None) {
            Ok((200, status)) => {
                node_view(&status, &self.public, &self.config.signer_nodes, unix_now())?
            }
            _ => None,
        };
        match self.signer.step(view.as_ref(), Instant::now()) {
            Step::Vote { height, block } => {
                let view = view.expect("a vote follows a status that was read");
                let time = unix_now();
                let vote = LockVote::sign(
                    &self.key,
                    &view.network_id,
                    &view.rules_id,
                    height,
                    block,
                    time,
                );
                self.record.vote(&vote)?;
                self.signer.voted(height, block);
                let taken = hand_over(self.config.rpc, &vote);
                Ok(Polled::Voted {
                    height,
                    block,
                    taken,
                })
            }
            Step::Floor(height) => {
                self.record.floor(height)?;
                self.signer.recovered(height);
                Ok(Polled::Recovered(height))
            }
            Step::Wait(reason) => Ok(Polled::Waiting(reason)),
        }
    }
}

/// Hands a recorded vote to the node, again while the node does not answer
/// that it has it and the vote is young enough. The same bytes every time.
fn hand_over(rpc: SocketAddr, vote: &LockVote) -> bool {
    let body = vote.encode();
    // Counted on a clock that cannot be set back. The node refuses a vote
    // that reaches it later than this by its own clock.
    let Some(left) = vote
        .time
        .saturating_add(SEND_WINDOW_SECS)
        .checked_sub(unix_now())
    else {
        return false;
    };
    let give_up = Instant::now() + Duration::from_secs(left.min(SEND_WINDOW_SECS));
    while Instant::now() <= give_up {
        if let Ok((200, reply)) = http(rpc, Some(&body)) {
            // A node that answers 200 holds the vote unless it refused it.
            return serde_json::from_slice::<serde_json::Value>(&reply)
                .is_ok_and(|reply| reply["refused"] == 0);
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    false
}

/// Runs a signer until `stop` is set, printing what it does.
pub fn run_signer(config: SignerConfig, stop: &AtomicBool) -> Result<(), SignerError> {
    let mut signer = RunningSigner::open(config)?;
    println!(
        "lock signer {} is running",
        hex::encode(signer.public_key())
    );
    let mut said = None;
    while !stop.load(Ordering::Acquire) {
        let started = Instant::now();
        let polled = signer.poll()?;
        match polled {
            Polled::Voted {
                height,
                block,
                taken,
            } => println!(
                "voted for block {} at height {height}{}",
                hex::encode(block),
                if taken {
                    ""
                } else {
                    "; the node did not take the vote in time, and it is not sent again"
                }
            ),
            Polled::Recovered(height) => {
                println!("the silence after the lost record is over at height {height}");
            }
            Polled::Waiting(reason) if said != Some(reason) => println!("not voting: {reason}"),
            Polled::Waiting(_) => {}
        }
        said = match polled {
            Polled::Waiting(reason) => Some(reason),
            _ => None,
        };
        while started.elapsed() < POLL && !stop.load(Ordering::Acquire) {
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    Ok(())
}
