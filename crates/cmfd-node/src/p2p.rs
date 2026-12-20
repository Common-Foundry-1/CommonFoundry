//! Minimal bounded peer runtime for Devnet-0.
//!
//! The transport handshake binds network and consensus parameters, but it does
//! not authenticate peer identity or encrypt traffic. This module therefore
//! defaults to loopback/private addresses; public peers require an explicit
//! unsafe Devnet opt-in enforced by `peer`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, TryLockError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[cfg(test)]
#[path = "p2p_catch_up_tests.rs"]
mod catch_up_tests;
#[cfg(test)]
#[path = "p2p_lock_tests.rs"]
mod lock_tests;
#[cfg(all(test, feature = "production-v4", any(windows, target_os = "linux")))]
#[path = "real_peer_catchup_tests.rs"]
mod real_peer_catchup_tests;
#[cfg(test)]
#[path = "p2p_work_rule_tests.rs"]
mod work_rule_tests;

use cmfd_consensus::{
    Block, ChainError, MAX_TRANSACTION_BYTES, Transaction, WireError, decode_block,
    max_block_bytes_for_network,
};
use thiserror::Error;

#[cfg(feature = "production-v3")]
use crate::ProductionV3MiningPeerIdentity;
use crate::block_lock::{LockPlace, LockVote};
use crate::peer::{
    BlockSubmissionResult, BlockSubmissionStatus, MAX_GOSSIP_PEERS, PeerAddressPolicy,
    PeerConnection, PeerError, PeerHello, PeerLimits, PeerMessage, PeerSession,
    SUBMIT_BLOCK_RESPONSE_BUDGET, StaticPeerConfig, corroboration_locator, header_inventory_marker,
    nonce_marks_lock_votes, validate_peer_address,
};
use crate::work_gate::{
    BlockSender, CatchUpFollow, FetchedFrom, PROBE_BUDGET, PROBE_CONNECT, PROBE_MIN_ATTEMPT,
    PROBE_READ, WalletCatchUp, WorkBlame,
};
use crate::{
    BlockPreverifier, Node, NodeError, PeerDirection, RemoteProofPeerId, RemoteProofRequest,
    submit_shared_peer_block_from, unix_time_seconds,
};

/// Absolute item-count cap for one block synchronization request. The active
/// byte-size cap is derived from the network's maximum block frame below.
pub const MAX_BLOCKS_PER_SYNC: usize = crate::peer::MAX_BLOCKS_PER_SESSION as usize;
/// A single poll downloads only a small prefix of an advertised mempool.
/// Accepted candidates become locally known, allowing later polls to proceed
/// farther through an honest peer's inventory.
pub const MAX_TRANSACTIONS_PER_SYNC: usize = 64;
// Leave room in the shared session budget for a full transaction batch plus
// peer frames, inventories, requests, and the handshake. This keeps the V4
// 16 MiB block frame inside the existing 32 MiB anti-abuse boundary without
// reducing the legacy network's 16-block batch.
const SYNC_CONTROL_RESERVE_BYTES: u64 = 1024 * 1024;
const LISTENER_POLL_INTERVAL: Duration = Duration::from_millis(10);
const PEER_DISCONNECT_POLL_INTERVAL: Duration = Duration::from_millis(25);
const PEER_CACHE_FILE: &str = "peers-v1.txt";
const PEER_CACHE_MAGIC: &str = "CMFD_PEERS_V1";
const MAX_DISCOVERED_PEERS: usize = 64;
const MAX_PEER_CACHE_BYTES: u64 = 16 * 1024;
const MAX_DYNAMIC_TARGETS_PER_ROUND: usize = 2;
const MAX_CATCHUP_EXTRA_SESSIONS_PER_PEER: usize = 3;
/// The peer that delivered blocks fastest when a catch-up round starts may
/// serve this many extra sessions, so a node far behind spends most of its
/// time downloading from its best connection instead of waiting on slow ones.
const MAX_CATCHUP_EXTRA_SESSIONS_FASTEST_PEER: usize = 12;
const MAX_CATCHUP_EXTRA_SESSIONS_PER_ROUND: usize = 16;
// This limits starts after the normal fair peer pass, not an in-flight proof.
// Every started session retains its existing byte/message/deadline bounds.
const CATCHUP_EXTRA_SESSION_START_BUDGET: Duration = Duration::from_secs(30);
/// Extra sessions may start for up to this multiple of the ordinary pass's
/// duration (between the base budget above and the maximum below). Every peer
/// still gets its ordinary turn each round; the extra time follows the pass.
const CATCHUP_EXTRA_TIME_PER_ORDINARY_PASS: u32 = 3;
const CATCHUP_EXTRA_SESSION_MAX_START_BUDGET: Duration = Duration::from_secs(5 * 60);
/// A block download stops requesting new blocks after this long, once it has
/// at least one, keeps what arrived and ends the session normally. A slow or
/// distant peer then costs a bounded slice of a round instead of up to the
/// five-minute session limit, and the catch-up extras go to faster peers.
const SYNC_SESSION_FETCH_BUDGET: Duration = Duration::from_secs(30);
const MAX_UNVERIFIED_PEER_FAILURES: u8 = 3;
const MAX_DISCOVERED_PEERS_PER_IP: usize = 8;
// Keep source-tracking memory fixed, prevent one address from consuming the
// default 16-peer listener, and leave ample reconnect headroom for several
// honest nodes behind one NAT. Bans are deliberately temporary so operator
// mistakes and rolling-upgrade incompatibilities recover without intervention.
const MAX_PEER_REPUTATIONS: usize = 1_024;
const MAX_INBOUND_CONNECTIONS_PER_IP: usize = 8;
const MAX_INBOUND_ATTEMPTS_PER_WINDOW: u16 = 64;
const INBOUND_ATTEMPT_WINDOW: Duration = Duration::from_secs(10);
const PEER_BAN_DURATION: Duration = Duration::from_secs(5 * 60);
const PEER_BAN_SCORE: u16 = 100;
const COMPRESSED_PEER_STRIKES: u8 = 1;
// Long enough to stop hammering an older peer with a frame it closes on,
// short enough that a peer that merely reset once is back on compressed
// frames within the next few poll rounds.
const COMPRESSED_PEER_COOLDOWN: Duration = Duration::from_secs(10 * 60);
const CLEAN_SESSION_CREDIT: u16 = 10;
const TRANSIENT_FAILURE_PENALTY: u16 = 5;
const UNKNOWN_REQUEST_PENALTY: u16 = 10;
const INVALID_BLOCK_PENALTY: u16 = 25;
// A sender that withdraws a block while its work is being checked used a
// work-check run and got no verdict. Smaller than a rejection, since a
// dropped connection can be honest, but enough that repeating it is banned.
const WITHDRAWN_WORK_CHECK_PENALTY: u16 = 20;
const INVALID_TRANSACTION_PENALTY: u16 = 25;
const PROTOCOL_VIOLATION_PENALTY: u16 = 50;
const RESOURCE_ABUSE_PENALTY: u16 = PEER_BAN_SCORE;
const DYNAMIC_PEER_RETRY_INTERVAL: Duration = Duration::from_secs(10);
// A newly active tip is pushed to peers immediately instead of waiting for the
// serial poll round to reach each of them. Bounded in targets and concurrency,
// and skipped while the chain is far behind (catch-up blocks are not news).
const TIP_ANNOUNCE_CHECK_INTERVAL: Duration = Duration::from_millis(200);
const MAX_TIP_ANNOUNCE_TARGETS: usize = 16;
// Bounded header re-requests per session while walking an already-stored prefix.
const MAX_KNOWN_PREFIX_HEADER_ROUNDS: usize = 64;
const MAX_TIP_ANNOUNCE_IN_FLIGHT: usize = 8;
const MAX_TIP_ANNOUNCE_REPEATS: usize = 3;

/// Configured static peers (relays, the seed, the pool node) are announced
/// first and never wait behind the in-flight cap, so a slow dynamic peer that
/// is still receiving the previous block cannot delay the relay fan-out.
/// Dynamic peers share the remaining bounded slots.
fn tip_announce_slot_available(static_peer: bool, in_flight: usize) -> bool {
    static_peer || in_flight < MAX_TIP_ANNOUNCE_IN_FLIGHT
}
// A peer that keeps answering Busy for the same offered block (for example a
// slow node stuck on another branch) is not re-offered that block every round:
// each re-offer occupies its single verifier and starves its own sync.
const RELAY_BUSY_REPEATS_BEFORE_BACKOFF: u32 = 3;
const RELAY_BUSY_BACKOFF_BASE: Duration = Duration::from_secs(30);
const RELAY_BUSY_BACKOFF_MAX: Duration = Duration::from_secs(10 * 60);
const TIP_ANNOUNCE_MAX_MEDIAN_AGE_SECONDS: u64 = 30 * 60;
const MAX_DYNAMIC_PEER_BACKOFF: Duration = Duration::from_secs(5 * 60);
const DISCOVERY_REFRESH_INTERVAL: Duration = Duration::from_secs(30);
const DISCOVERY_UNSUPPORTED_RETRY_INTERVAL: Duration = Duration::from_secs(5 * 60);
// The receiver owns a 120-second response budget. The server stops admission
// at 110 seconds and reserves five seconds for local response serialization,
// leaving a final five seconds for transport/scheduling at the client.
const SUBMIT_BLOCK_SERVER_RESPONSE_MARGIN: Duration = Duration::from_secs(5);
const SUBMIT_BLOCK_ACCEPTANCE_MARGIN: Duration = Duration::from_secs(5);
const SUBMIT_BLOCK_SERVER_RESPONSE_BUDGET: Duration = Duration::from_secs(
    SUBMIT_BLOCK_RESPONSE_BUDGET.as_secs() - SUBMIT_BLOCK_SERVER_RESPONSE_MARGIN.as_secs(),
);
const SUBMIT_BLOCK_ACCEPTANCE_BUDGET: Duration = Duration::from_secs(
    SUBMIT_BLOCK_SERVER_RESPONSE_BUDGET.as_secs() - SUBMIT_BLOCK_ACCEPTANCE_MARGIN.as_secs(),
);
static NEXT_REMOTE_PROOF_PEER_ID: AtomicU64 = AtomicU64::new(1);

/// Blocks one sync session may move. Block frames are counted per session by
/// `PeerLimits::max_blocks_per_session`, not against the byte budget, so the
/// control budget only has to hold the handshake, inventories and mempool
/// exchange; the transaction reserve keeps that true for the smallest allowed
/// `max_bytes_per_peer`.
fn block_sync_batch_limit(network_id: [u8; 32], limits: PeerLimits) -> usize {
    let transaction_reserve =
        (MAX_TRANSACTIONS_PER_SYNC as u64).saturating_mul(MAX_TRANSACTION_BYTES as u64);
    if limits.max_bytes_per_peer <= transaction_reserve.saturating_add(SYNC_CONTROL_RESERVE_BYTES) {
        return 0;
    }
    debug_assert!(max_block_bytes_for_network(network_id) > 0);
    usize::try_from(limits.max_blocks_per_session)
        .unwrap_or(usize::MAX)
        .min(MAX_BLOCKS_PER_SYNC)
}

#[derive(Debug, Error)]
pub enum P2pError {
    #[error(transparent)]
    Peer(#[from] PeerError),
    #[error(transparent)]
    Node(#[from] NodeError),
    #[error(transparent)]
    Wire(#[from] WireError),
    #[error("peer runtime node mutex is poisoned")]
    PoisonedNode,
    #[error("SubmitBlock deadline overflowed the monotonic clock")]
    SubmitBlockDeadlineOverflow,
    #[error("peer runtime stop mutex is poisoned")]
    PoisonedStop,
    #[error("peer runtime active-socket registry is poisoned")]
    PoisonedActiveSockets,
    #[error("peer discovery registry is poisoned")]
    PoisonedPeerDiscovery,
    #[error("peer reputation registry is poisoned")]
    PoisonedPeerReputation,
    #[error("peer {0} is temporarily banned")]
    PeerTemporarilyBanned(IpAddr),
    #[error("peer service is stopping")]
    ServiceStopping,
    #[error("unexpected peer message: expected {expected}, received {actual}")]
    UnexpectedMessage {
        expected: &'static str,
        actual: &'static str,
    },
    #[error("peer returned block {actual:?} for requested identifier {requested:?}")]
    WrongBlock {
        requested: [u8; 32],
        actual: [u8; 32],
    },
    #[error("peer returned transaction {actual:?} for requested identifier {requested:?}")]
    WrongTransaction {
        requested: [u8; 32],
        actual: [u8; 32],
    },
    #[error("peer returned a block-submission result for {actual:?}, expected {submitted:?}")]
    WrongBlockSubmission {
        submitted: [u8; 32],
        actual: [u8; 32],
    },
    #[error("peer rejected submitted block {0:?}")]
    RejectedBlockSubmission([u8; 32]),
    #[error(
        "peer deferred submitted block {0:?} (retryable: verifier busy, stale tip, missing parent, or fork reconstruction)"
    )]
    BusyBlockSubmission([u8; 32]),
    #[error("peer inventory is not parent-ordered at block {block_id:?}")]
    NonContiguousInventory { block_id: [u8; 32] },
    #[error("peer offered block {}, which this node knows is invalid", hex::encode(.0))]
    KnownInvalidInventory([u8; 32]),
    #[error("peer offered block {}, on a branch below this node's locked block", hex::encode(.0))]
    BelowLockFloorInventory([u8; 32]),
    #[error("peer requested an unknown or body-less block {0:?}")]
    UnknownRequestedBlock([u8; 32]),
    #[error("peer requested block {} whose proof this pruned node no longer stores", hex::encode(.0))]
    PrunedRequestedBlock([u8; 32]),
    #[error("peer requested an unknown mempool transaction {0:?}")]
    UnknownRequestedTransaction([u8; 32]),
    #[error("peer returned a mining template that does not extend its advertised tip")]
    UnexpectedMiningTemplate,
    #[error("peer returned a mining template with the wrong miner payout destination")]
    UnexpectedMiningPayout,
    #[error("peer asked for mining templates on one connection faster than this node answers them")]
    MiningTemplateRateLimited,
    #[error("peer polling interval must be nonzero")]
    ZeroPollInterval,
    #[error("peer service thread panicked")]
    ThreadPanicked,
    #[error("process-local peer admission identity space is exhausted")]
    PeerAdmissionIdentityExhausted,
    #[error("peer listener I/O failed: {0}")]
    ListenerIo(#[source] io::Error),
}

impl P2pError {
    /// Returns true only for loss of transport or an exhausted transport
    /// deadline. Framing, handshake, message-shape, and identifier failures are
    /// protocol violations and deliberately remain distinguishable.
    pub fn is_transport_disconnect(&self) -> bool {
        matches!(
            self,
            Self::Peer(
                PeerError::ConnectionClosed
                    | PeerError::TotalTimeout
                    | PeerError::IdleTimeout
                    | PeerError::SubmitBlockResponseTimeout
                    | PeerError::BlockValidationWaitTimeout
                    | PeerError::Io(_)
            )
        )
    }

    pub fn is_cancelled(&self) -> bool {
        matches!(self, Self::Peer(PeerError::Cancelled))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyncReport {
    pub remote_hello: PeerHello,
    pub inventory_items: usize,
    pub requested_blocks: usize,
    pub accepted_blocks: usize,
    pub already_known: usize,
    pub transaction_inventory_items: usize,
    pub requested_transactions: usize,
    pub accepted_transactions: usize,
    pub already_known_transactions: usize,
    pub rejected_transactions: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelayReport {
    pub remote_hello: PeerHello,
    pub offered_blocks: usize,
    pub accepted_blocks: usize,
    pub already_known: usize,
    pub offered_transactions: usize,
    pub peer_height: u64,
    pub peer_tip: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MiningTemplateResponse {
    pub remote_hello: PeerHello,
    pub template: crate::peer::MiningTemplate,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PeerDiscoveryReport {
    pub remote_hello: PeerHello,
    pub addresses: Vec<SocketAddr>,
}

#[derive(Debug, Clone, Copy)]
struct DiscoveredPeer {
    verified: bool,
    failures: u8,
    next_sync: Instant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum PeerReputationKey {
    V4([u8; 4]),
    V6([u8; 8]),
}

impl PeerReputationKey {
    /// The address that stands for every address of this key: an IPv4
    /// address, or the IPv6 /64 prefix with the rest zeroed.
    fn address(self) -> IpAddr {
        match self {
            Self::V4(octets) => IpAddr::from(octets),
            Self::V6(prefix) => {
                let mut octets = [0_u8; 16];
                octets[..8].copy_from_slice(&prefix);
                IpAddr::from(octets)
            }
        }
    }

    fn from_ip(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(ip) => Self::V4(ip.octets()),
            IpAddr::V6(ip) => {
                if let Some(ip) = ip.to_ipv4_mapped() {
                    Self::V4(ip.octets())
                } else {
                    let octets = ip.octets();
                    Self::V6(octets[..8].try_into().expect("fixed IPv6 /64 prefix"))
                }
            }
        }
    }
}

#[derive(Debug)]
struct PeerReputationEntry {
    score: u16,
    banned_until: Option<Instant>,
    active_connections: usize,
    attempt_window_started: Instant,
    connection_attempts: u16,
    last_updated: Instant,
    /// The peer sent us a version-5 frame, so it accepts compressed blocks.
    /// Consecutive version-5 sessions that died in transport before any
    /// reply, the signature of a version-4 peer rejecting our hello.
    compressed_strikes: u8,
    compressed_cooldown_until: Option<Instant>,
}

impl PeerReputationEntry {
    fn new(now: Instant) -> Self {
        Self {
            score: 0,
            banned_until: None,
            active_connections: 0,
            attempt_window_started: now,
            connection_attempts: 0,
            last_updated: now,
            compressed_strikes: 0,
            compressed_cooldown_until: None,
        }
    }

    fn refresh(&mut self, now: Instant) {
        if self.banned_until.is_some_and(|until| until <= now) {
            self.score = 0;
            self.banned_until = None;
            self.attempt_window_started = now;
            self.connection_attempts = 0;
        }
        if now.saturating_duration_since(self.attempt_window_started) >= INBOUND_ATTEMPT_WINDOW {
            self.attempt_window_started = now;
            self.connection_attempts = 0;
        }
        self.last_updated = now;
    }
}

#[derive(Debug, Default)]
struct PeerSecurityState {
    reputations: BTreeMap<PeerReputationKey, PeerReputationEntry>,
    /// Operator-configured peers; assumed to accept compressed blocks until
    /// they prove otherwise.
    static_peers: BTreeSet<PeerReputationKey>,
    /// The network's compiled bootstrap peers (seed and relays).
    bootstrap_peers: BTreeSet<PeerReputationKey>,
    /// Addresses whose last submitted block failed its proof or work check,
    /// and when they may submit again. Keyed by address, so a reconnect does
    /// not end it.
    proof_cooldowns: BTreeMap<PeerReputationKey, Instant>,
    /// Addresses whose served block failed its proof or work check, and when
    /// this node syncs from them again. Apart from `proof_cooldowns`, so
    /// their own submissions keep the shorter cooldown.
    sync_holdoffs: BTreeMap<PeerReputationKey, Instant>,
}

/// Addresses held in proof cooldown (and, apart, held off as sync targets)
/// at once; when full, the one whose cooldown ends first is dropped.
const MAX_PROOF_COOLDOWN_ADDRESSES: usize = 4_096;

/// Records that `key` is held off until `until`, in a map bounded by
/// [`MAX_PROOF_COOLDOWN_ADDRESSES`].
fn hold_off_until(
    map: &mut BTreeMap<PeerReputationKey, Instant>,
    key: PeerReputationKey,
    now: Instant,
    until: Instant,
) {
    map.retain(|_, until| *until > now);
    if map.len() >= MAX_PROOF_COOLDOWN_ADDRESSES
        && !map.contains_key(&key)
        && let Some(first) = map
            .iter()
            .min_by_key(|(_, until)| **until)
            .map(|(key, _)| *key)
    {
        map.remove(&first);
    }
    map.insert(key, until);
}
/// How long a peer whose served block failed its proof or work check is not
/// synced from again (operator-configured and bootstrap peers excepted). Each
/// such block costs this node a full work check, and a block whose work was
/// never done is cheap to make, so one address gets one check per period.
/// A peer whose block one engine refused is held off as long, which covers
/// the window its one-engine refusals are counted over.
const OUTBOUND_WORK_REFUSAL_COOLDOWN: Duration = Duration::from_secs(10 * 60);
const _: () = assert!(
    OUTBOUND_WORK_REFUSAL_COOLDOWN.as_secs() >= crate::work_gate::LONE_REFUSAL_WINDOW.as_secs()
);

#[derive(Debug, Default)]
struct PeerSecurity {
    state: Mutex<PeerSecurityState>,
}

/// A noted block that two independent engines found does not match costs its
/// peer what a confirmed refusal at admission would have: a peer that sent
/// it is charged (nothing if it is operator-configured or bootstrap) and its
/// submissions held off for the proof cooldown; a peer a sync session
/// fetched it from is not charged, since a peer that has not upgraded may
/// follow such a block honestly, but is not synced from for a while (unless
/// it is operator-configured or bootstrap).
impl WorkBlame for PeerSecurity {
    fn blame(&self, sender: BlockSender) {
        let address = sender.address;
        let now = Instant::now();
        let result = self.is_trusted_peer(address).and_then(|trusted| {
            if sender.fetched {
                if !trusted {
                    self.start_sync_holdoff_at(address, now)?;
                }
            } else {
                let penalty = if trusted { 0 } else { INVALID_BLOCK_PENALTY };
                self.record_failure_at(address, penalty, now, "noted block failed its work check")?;
                self.start_proof_cooldown_at(address, now)?;
            }
            Ok(())
        });
        if let Err(error) = result {
            tracing::warn!(%error, peer = %address, "failed to hold off the peer of a block that failed its work check");
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PeerAdmissionRejection {
    Banned,
    PerIpLimit,
    RateLimit,
    Capacity,
}

enum PeerAdmission {
    Accepted(PeerAdmissionGuard),
    Rejected(PeerAdmissionRejection),
}

struct PeerAdmissionGuard {
    security: Arc<PeerSecurity>,
    key: PeerReputationKey,
}

impl Drop for PeerAdmissionGuard {
    fn drop(&mut self) {
        self.security.release(self.key);
    }
}

impl PeerSecurity {
    fn reserve_inbound(self: &Arc<Self>, ip: IpAddr) -> Result<PeerAdmission, P2pError> {
        self.reserve_inbound_at(ip, Instant::now())
    }

    fn reserve_inbound_at(
        self: &Arc<Self>,
        ip: IpAddr,
        now: Instant,
    ) -> Result<PeerAdmission, P2pError> {
        let key = PeerReputationKey::from_ip(ip);
        let mut state = self
            .state
            .lock()
            .map_err(|_| P2pError::PoisonedPeerReputation)?;
        let Some(entry) = peer_reputation_entry(&mut state, key, now) else {
            return Ok(PeerAdmission::Rejected(PeerAdmissionRejection::Capacity));
        };
        entry.refresh(now);
        if entry.banned_until.is_some_and(|until| until > now) {
            return Ok(PeerAdmission::Rejected(PeerAdmissionRejection::Banned));
        }
        if entry.connection_attempts >= MAX_INBOUND_ATTEMPTS_PER_WINDOW {
            entry.score = PEER_BAN_SCORE;
            entry.banned_until = Some(now + PEER_BAN_DURATION);
            tracing::warn!(peer = %ip, "temporarily banned peer after excessive connection churn");
            return Ok(PeerAdmission::Rejected(PeerAdmissionRejection::RateLimit));
        }
        entry.connection_attempts = entry.connection_attempts.saturating_add(1);
        if entry.active_connections >= MAX_INBOUND_CONNECTIONS_PER_IP {
            return Ok(PeerAdmission::Rejected(PeerAdmissionRejection::PerIpLimit));
        }
        entry.active_connections = entry.active_connections.saturating_add(1);
        Ok(PeerAdmission::Accepted(PeerAdmissionGuard {
            security: Arc::clone(self),
            key,
        }))
    }

    fn record_success(&self, ip: IpAddr) -> Result<(), P2pError> {
        let now = Instant::now();
        let key = PeerReputationKey::from_ip(ip);
        let mut state = self
            .state
            .lock()
            .map_err(|_| P2pError::PoisonedPeerReputation)?;
        let Some(entry) = state.reputations.get_mut(&key) else {
            return Ok(());
        };
        entry.refresh(now);
        if entry.banned_until.is_none() {
            entry.score = entry.score.saturating_sub(CLEAN_SESSION_CREDIT);
        }
        Ok(())
    }

    /// Whether `ip` is in proof cooldown: its last submitted block failed its
    /// proof or work check less than the cooldown ago.
    fn in_proof_cooldown(&self, ip: IpAddr) -> Result<bool, P2pError> {
        self.in_proof_cooldown_at(ip, Instant::now())
    }

    fn in_proof_cooldown_at(&self, ip: IpAddr, now: Instant) -> Result<bool, P2pError> {
        let key = PeerReputationKey::from_ip(ip);
        let mut state = self
            .state
            .lock()
            .map_err(|_| P2pError::PoisonedPeerReputation)?;
        match state.proof_cooldowns.get(&key) {
            Some(until) if *until > now => Ok(true),
            Some(_) => {
                state.proof_cooldowns.remove(&key);
                Ok(false)
            }
            None => Ok(false),
        }
    }

    /// Starts `ip`'s proof cooldown after a submitted block failed its proof
    /// or work check.
    fn start_proof_cooldown(&self, ip: IpAddr) -> Result<(), P2pError> {
        self.start_proof_cooldown_at(ip, Instant::now())
    }

    fn start_proof_cooldown_at(&self, ip: IpAddr, now: Instant) -> Result<(), P2pError> {
        let key = PeerReputationKey::from_ip(ip);
        let mut state = self
            .state
            .lock()
            .map_err(|_| P2pError::PoisonedPeerReputation)?;
        hold_off_until(
            &mut state.proof_cooldowns,
            key,
            now,
            now + crate::INVALID_REMOTE_PROOF_COOLDOWN,
        );
        Ok(())
    }

    /// Whether this node is holding off syncing from `ip`: a block it served
    /// failed its proof or work check less than
    /// [`OUTBOUND_WORK_REFUSAL_COOLDOWN`] ago.
    fn in_sync_holdoff_at(&self, ip: IpAddr, now: Instant) -> Result<bool, P2pError> {
        let key = PeerReputationKey::from_ip(ip);
        let mut state = self
            .state
            .lock()
            .map_err(|_| P2pError::PoisonedPeerReputation)?;
        match state.sync_holdoffs.get(&key) {
            Some(until) if *until > now => Ok(true),
            Some(_) => {
                state.sync_holdoffs.remove(&key);
                Ok(false)
            }
            None => Ok(false),
        }
    }

    /// Holds `ip` off as a sync target for [`OUTBOUND_WORK_REFUSAL_COOLDOWN`]
    /// after a block fetched from it failed its proof or work check.
    fn start_sync_holdoff_at(&self, ip: IpAddr, now: Instant) -> Result<(), P2pError> {
        let key = PeerReputationKey::from_ip(ip);
        let mut state = self
            .state
            .lock()
            .map_err(|_| P2pError::PoisonedPeerReputation)?;
        hold_off_until(
            &mut state.sync_holdoffs,
            key,
            now,
            now + OUTBOUND_WORK_REFUSAL_COOLDOWN,
        );
        Ok(())
    }

    /// Whether `ip` is one of the operator-configured peers or the network's
    /// compiled bootstrap peers.
    fn is_trusted_peer(&self, ip: IpAddr) -> Result<bool, P2pError> {
        let state = self
            .state
            .lock()
            .map_err(|_| P2pError::PoisonedPeerReputation)?;
        let key = PeerReputationKey::from_ip(ip);
        Ok(state.static_peers.contains(&key) || state.bootstrap_peers.contains(&key))
    }

    fn register_bootstrap_peers(&self, peers: &[SocketAddr]) -> Result<(), P2pError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| P2pError::PoisonedPeerReputation)?;
        state.bootstrap_peers.extend(
            peers
                .iter()
                .map(|peer| PeerReputationKey::from_ip(peer.ip())),
        );
        Ok(())
    }

    fn register_static_peers(&self, peers: &[SocketAddr]) -> Result<(), P2pError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| P2pError::PoisonedPeerReputation)?;
        state.static_peers.extend(
            peers
                .iter()
                .map(|peer| PeerReputationKey::from_ip(peer.ip())),
        );
        Ok(())
    }

    /// Whether to open a session to this peer with version-5 (compressed block)
    /// frames: it is a configured static peer whose last version-5 session did
    /// not die in the handshake. Nothing is learned per address, because one
    /// address may front several nodes (NAT); a session that is greeted with
    /// version 5 answers in version 5 on its own (see `PeerSession`).
    fn compresses_blocks(&self, ip: IpAddr) -> Result<bool, P2pError> {
        let now = Instant::now();
        let key = PeerReputationKey::from_ip(ip);
        let state = self
            .state
            .lock()
            .map_err(|_| P2pError::PoisonedPeerReputation)?;
        let entry = state.reputations.get(&key);
        if entry.is_some_and(|entry| {
            entry
                .compressed_cooldown_until
                .is_some_and(|until| until > now)
        }) {
            return Ok(false);
        }
        Ok(state.static_peers.contains(&key))
    }

    /// Outcome of a session we opened with version 5. A version-4 peer closes
    /// the connection on our hello and counts it as a protocol violation, so a
    /// single such closure pauses compression toward that peer for an hour,
    /// before a second violation would get us banned there; a completed
    /// session resets the count.
    fn record_compressed_session(
        &self,
        ip: IpAddr,
        result: Result<(), &P2pError>,
    ) -> Result<(), P2pError> {
        let now = Instant::now();
        let key = PeerReputationKey::from_ip(ip);
        let mut state = self
            .state
            .lock()
            .map_err(|_| P2pError::PoisonedPeerReputation)?;
        let Some(entry) = peer_reputation_entry(&mut state, key, now) else {
            return Ok(());
        };
        let rejected = match result {
            Ok(()) => {
                entry.compressed_strikes = 0;
                return Ok(());
            }
            Err(P2pError::Peer(PeerError::ConnectionClosed)) => true,
            // A reset or abort after our hello is the older peer closing on it. A
            // refused or unreachable connection says nothing about its version,
            // so an outage of a static peer does not cost an hour uncompressed.
            Err(P2pError::Peer(PeerError::Io(error))) => matches!(
                error.kind(),
                io::ErrorKind::ConnectionReset
                    | io::ErrorKind::ConnectionAborted
                    | io::ErrorKind::BrokenPipe
                    | io::ErrorKind::UnexpectedEof
            ),
            Err(_) => false,
        };
        if rejected {
            entry.compressed_strikes = entry.compressed_strikes.saturating_add(1);
            if entry.compressed_strikes >= COMPRESSED_PEER_STRIKES {
                entry.compressed_strikes = 0;
                entry.compressed_cooldown_until = Some(now + COMPRESSED_PEER_COOLDOWN);
                tracing::warn!(peer = %ip, cooldown_secs = COMPRESSED_PEER_COOLDOWN.as_secs(), "compressed session ended early; opening version-4 sessions to this peer for a while");
            }
        }
        Ok(())
    }

    fn record_failure(
        &self,
        ip: IpAddr,
        penalty: u16,
        reason: &'static str,
    ) -> Result<bool, P2pError> {
        self.record_failure_at(ip, penalty, Instant::now(), reason)
    }

    fn record_failure_at(
        &self,
        ip: IpAddr,
        penalty: u16,
        now: Instant,
        reason: &'static str,
    ) -> Result<bool, P2pError> {
        if penalty == 0 {
            return Ok(false);
        }
        let key = PeerReputationKey::from_ip(ip);
        let mut state = self
            .state
            .lock()
            .map_err(|_| P2pError::PoisonedPeerReputation)?;
        let Some(entry) = peer_reputation_entry(&mut state, key, now) else {
            return Ok(false);
        };
        entry.refresh(now);
        if entry.banned_until.is_some_and(|until| until > now) {
            return Ok(true);
        }
        entry.score = entry.score.saturating_add(penalty).min(PEER_BAN_SCORE);
        let banned = entry.score >= PEER_BAN_SCORE;
        if banned {
            entry.banned_until = Some(now + PEER_BAN_DURATION);
            tracing::warn!(peer = %ip, score = entry.score, %reason, "temporarily banned misbehaving peer");
        } else {
            tracing::debug!(peer = %ip, score = entry.score, %reason, "recorded peer misbehavior");
        }
        Ok(banned)
    }

    fn is_banned(&self, ip: IpAddr) -> Result<bool, P2pError> {
        self.is_banned_at(ip, Instant::now())
    }

    fn is_banned_at(&self, ip: IpAddr, now: Instant) -> Result<bool, P2pError> {
        let key = PeerReputationKey::from_ip(ip);
        let mut state = self
            .state
            .lock()
            .map_err(|_| P2pError::PoisonedPeerReputation)?;
        let Some(entry) = state.reputations.get_mut(&key) else {
            return Ok(false);
        };
        entry.refresh(now);
        Ok(entry.banned_until.is_some_and(|until| until > now))
    }

    fn release(&self, key: PeerReputationKey) {
        if let Ok(mut state) = self.state.lock()
            && let Some(entry) = state.reputations.get_mut(&key)
        {
            entry.active_connections = entry.active_connections.saturating_sub(1);
            entry.last_updated = Instant::now();
        }
    }
}

fn peer_reputation_entry(
    state: &mut PeerSecurityState,
    key: PeerReputationKey,
    now: Instant,
) -> Option<&mut PeerReputationEntry> {
    if !state.reputations.contains_key(&key) && state.reputations.len() >= MAX_PEER_REPUTATIONS {
        let eviction = state
            .reputations
            .iter()
            .filter(|(_, entry)| {
                entry.active_connections == 0 && entry.banned_until.is_none_or(|until| until <= now)
            })
            .min_by_key(|(_, entry)| entry.last_updated)
            .map(|(key, _)| *key);
        if let Some(eviction) = eviction {
            state.reputations.remove(&eviction);
        }
    }
    if !state.reputations.contains_key(&key) && state.reputations.len() >= MAX_PEER_REPUTATIONS {
        return None;
    }
    Some(
        state
            .reputations
            .entry(key)
            .or_insert_with(|| PeerReputationEntry::new(now)),
    )
}

#[derive(Debug, Default)]
struct PeerDiscoveryState {
    peers: BTreeMap<SocketAddr, DiscoveredPeer>,
    next_discovery: HashMap<SocketAddr, Instant>,
}

/// Bounded process-local discovery state backed by a small cache of peers that
/// this node has successfully handshaken with. Advertised and gossiped
/// addresses remain unverified candidates until an outbound sync succeeds.
#[derive(Debug)]
pub struct PeerDiscovery {
    cache_path: PathBuf,
    network_id: [u8; 32],
    consensus_fingerprint: [u8; 32],
    listen_address: SocketAddr,
    address_policy: PeerAddressPolicy,
    security: Arc<PeerSecurity>,
    state: Mutex<PeerDiscoveryState>,
}

/// A wildcard listener also owns its same-family loopback address. TCP
/// relays can make every remote peer appear to arrive from that address.
fn is_self_listener_address(address: SocketAddr, listen_address: SocketAddr) -> bool {
    if address == listen_address {
        return true;
    }
    if address.port() != listen_address.port() {
        return false;
    }
    match (listen_address.ip(), address.ip()) {
        (IpAddr::V4(listen), IpAddr::V4(candidate)) => {
            listen.is_unspecified() && candidate.is_loopback()
        }
        (IpAddr::V6(listen), IpAddr::V6(candidate)) => {
            listen.is_unspecified() && candidate.is_loopback()
        }
        _ => false,
    }
}

impl PeerDiscovery {
    pub fn open(
        data_dir: &Path,
        local_hello: PeerHello,
        listen_address: SocketAddr,
        address_policy: PeerAddressPolicy,
    ) -> Self {
        let cache_path = data_dir.join(PEER_CACHE_FILE);
        let mut state = PeerDiscoveryState::default();
        match load_peer_cache(
            &cache_path,
            local_hello.network_id,
            local_hello.consensus_fingerprint,
            listen_address,
            address_policy,
        ) {
            Ok(addresses) => {
                let now = Instant::now();
                for address in addresses {
                    state.peers.insert(
                        address,
                        DiscoveredPeer {
                            verified: true,
                            failures: 0,
                            next_sync: now,
                        },
                    );
                }
            }
            Err(error) => {
                tracing::warn!(path = %cache_path.display(), %error, "ignoring invalid peer cache");
            }
        }
        Self {
            cache_path,
            network_id: local_hello.network_id,
            consensus_fingerprint: local_hello.consensus_fingerprint,
            listen_address,
            address_policy,
            security: Arc::new(PeerSecurity::default()),
            state: Mutex::new(state),
        }
    }

    fn add_candidate(&self, address: SocketAddr) -> Result<(), P2pError> {
        validate_peer_address(address, self.address_policy)?;
        if is_self_listener_address(address, self.listen_address) {
            return Ok(());
        }
        let mut state = self
            .state
            .lock()
            .map_err(|_| P2pError::PoisonedPeerDiscovery)?;
        if state.peers.contains_key(&address)
            || state.peers.len() >= MAX_DISCOVERED_PEERS
            || state
                .peers
                .keys()
                .filter(|known| known.ip() == address.ip())
                .count()
                >= MAX_DISCOVERED_PEERS_PER_IP
        {
            return Ok(());
        }
        state.peers.insert(
            address,
            DiscoveredPeer {
                verified: false,
                failures: 0,
                next_sync: Instant::now(),
            },
        );
        Ok(())
    }

    fn add_candidates(&self, addresses: &[SocketAddr]) -> Result<(), P2pError> {
        for address in addresses {
            self.add_candidate(*address)?;
        }
        Ok(())
    }

    fn poll_targets(&self, limit: usize) -> Result<Vec<SocketAddr>, P2pError> {
        self.poll_targets_at(Instant::now(), limit)
    }

    /// Due dynamic peers, least recently scheduled first. Address order would
    /// hand every round to the same lowest addresses once a round outlasts
    /// `DYNAMIC_PEER_RETRY_INTERVAL`, so a relay with a high address would
    /// never be polled while lower ones keep answering.
    fn poll_targets_at(&self, now: Instant, limit: usize) -> Result<Vec<SocketAddr>, P2pError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| P2pError::PoisonedPeerDiscovery)?;
        let mut due: Vec<_> = state
            .peers
            .iter()
            .filter_map(|(address, peer)| {
                (peer.next_sync <= now).then_some((peer.next_sync, *address))
            })
            .collect();
        due.sort();
        let targets: Vec<_> = due
            .into_iter()
            .take(limit)
            .map(|(_, address)| address)
            .collect();
        for address in &targets {
            if let Some(peer) = state.peers.get_mut(address) {
                peer.next_sync = now + DYNAMIC_PEER_RETRY_INTERVAL;
            }
        }
        Ok(targets)
    }

    fn mark_verified(&self, address: SocketAddr) -> Result<(), P2pError> {
        validate_peer_address(address, self.address_policy)?;
        if is_self_listener_address(address, self.listen_address) {
            return Ok(());
        }
        let verified_addresses = {
            let mut state = self
                .state
                .lock()
                .map_err(|_| P2pError::PoisonedPeerDiscovery)?;
            let was_verified = state.peers.get(&address).is_some_and(|peer| peer.verified);
            if !state.peers.contains_key(&address) && state.peers.len() >= MAX_DISCOVERED_PEERS {
                let Some(unverified) = state
                    .peers
                    .iter()
                    .find_map(|(address, peer)| (!peer.verified).then_some(*address))
                else {
                    return Ok(());
                };
                state.peers.remove(&unverified);
                state.next_discovery.remove(&unverified);
            }
            state.peers.insert(
                address,
                DiscoveredPeer {
                    verified: true,
                    failures: 0,
                    next_sync: Instant::now() + DYNAMIC_PEER_RETRY_INTERVAL,
                },
            );
            if was_verified {
                return Ok(());
            }
            state
                .peers
                .iter()
                .filter_map(|(address, peer)| peer.verified.then_some(*address))
                .collect::<Vec<_>>()
        };
        if let Err(error) = write_peer_cache(
            &self.cache_path,
            self.network_id,
            self.consensus_fingerprint,
            &verified_addresses,
        ) {
            tracing::warn!(path = %self.cache_path.display(), %error, "failed to persist peer cache");
        }
        Ok(())
    }

    fn mark_failed(&self, address: SocketAddr) -> Result<(), P2pError> {
        let now = Instant::now();
        let mut state = self
            .state
            .lock()
            .map_err(|_| P2pError::PoisonedPeerDiscovery)?;
        let remove = match state.peers.get_mut(&address) {
            Some(peer) => {
                peer.failures = peer.failures.saturating_add(1);
                let remove = !peer.verified && peer.failures >= MAX_UNVERIFIED_PEER_FAILURES;
                if !remove {
                    let multiplier = 1_u32 << u32::from(peer.failures.min(5));
                    peer.next_sync = now
                        + DYNAMIC_PEER_RETRY_INTERVAL
                            .saturating_mul(multiplier)
                            .min(MAX_DYNAMIC_PEER_BACKOFF);
                }
                remove
            }
            None => return Ok(()),
        };
        if remove {
            state.peers.remove(&address);
            state.next_discovery.remove(&address);
        }
        Ok(())
    }

    /// Verified peers without a recent failure, for immediate new-tip relay.
    fn announce_targets(&self, limit: usize) -> Result<Vec<SocketAddr>, P2pError> {
        let state = self
            .state
            .lock()
            .map_err(|_| P2pError::PoisonedPeerDiscovery)?;
        Ok(state
            .peers
            .iter()
            .filter_map(|(address, peer)| (peer.verified && peer.failures == 0).then_some(*address))
            .take(limit)
            .collect())
    }

    fn gossip_addresses(&self, exclude: SocketAddr) -> Result<Vec<SocketAddr>, P2pError> {
        let state = self
            .state
            .lock()
            .map_err(|_| P2pError::PoisonedPeerDiscovery)?;
        Ok(state
            .peers
            .iter()
            .filter_map(|(address, peer)| {
                (peer.verified && *address != exclude).then_some(*address)
            })
            .take(MAX_GOSSIP_PEERS)
            .collect())
    }

    fn discovery_due(&self, address: SocketAddr) -> Result<bool, P2pError> {
        let now = Instant::now();
        let mut state = self
            .state
            .lock()
            .map_err(|_| P2pError::PoisonedPeerDiscovery)?;
        if state
            .next_discovery
            .get(&address)
            .is_some_and(|deadline| *deadline > now)
        {
            return Ok(false);
        }
        state
            .next_discovery
            .insert(address, now + DISCOVERY_REFRESH_INTERVAL);
        Ok(true)
    }

    fn defer_discovery(&self, address: SocketAddr) -> Result<(), P2pError> {
        self.state
            .lock()
            .map_err(|_| P2pError::PoisonedPeerDiscovery)?
            .next_discovery
            .insert(
                address,
                Instant::now() + DISCOVERY_UNSUPPORTED_RETRY_INTERVAL,
            );
        Ok(())
    }
}

fn load_peer_cache(
    path: &Path,
    network_id: [u8; 32],
    consensus_fingerprint: [u8; 32],
    listen_address: SocketAddr,
    address_policy: PeerAddressPolicy,
) -> Result<Vec<SocketAddr>, io::Error> {
    let metadata = match fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    if metadata.len() > MAX_PEER_CACHE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "peer cache exceeds its byte limit",
        ));
    }
    let contents = fs::read_to_string(path)?;
    let mut lines = contents.lines();
    let expected_network_id = hex::encode(network_id);
    let expected_consensus_fingerprint = hex::encode(consensus_fingerprint);
    if lines.next() != Some(PEER_CACHE_MAGIC)
        || lines.next() != Some(expected_network_id.as_str())
        || lines.next() != Some(expected_consensus_fingerprint.as_str())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "peer cache identity does not match this network",
        ));
    }
    let mut addresses = Vec::new();
    for line in lines {
        let address: SocketAddr = line.parse().map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "peer cache address is invalid")
        })?;
        validate_peer_address(address, address_policy)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        if !is_self_listener_address(address, listen_address) && !addresses.contains(&address) {
            addresses.push(address);
        }
        if addresses.len() >= MAX_DISCOVERED_PEERS {
            break;
        }
    }
    Ok(addresses)
}

fn write_peer_cache(
    path: &Path,
    network_id: [u8; 32],
    consensus_fingerprint: [u8; 32],
    addresses: &[SocketAddr],
) -> Result<(), io::Error> {
    let mut file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(path)?;
    writeln!(file, "{PEER_CACHE_MAGIC}")?;
    writeln!(file, "{}", hex::encode(network_id))?;
    writeln!(file, "{}", hex::encode(consensus_fingerprint))?;
    for address in addresses.iter().take(MAX_DISCOVERED_PEERS) {
        writeln!(file, "{address}")?;
    }
    file.sync_all()
}

impl SyncReport {
    pub fn up_to_date(&self) -> bool {
        self.inventory_items == 0
            && self
                .transaction_inventory_items
                .saturating_sub(self.already_known_transactions)
                <= self.requested_transactions
    }
}

fn discover_peers_from_peer_once_with_policy(
    shared: Arc<Mutex<Node>>,
    address: SocketAddr,
    limits: PeerLimits,
    address_policy: PeerAddressPolicy,
    discovery: &Arc<PeerDiscovery>,
    nonce_override: Option<[u8; 32]>,
    active_sockets: Option<&Arc<ActiveSocketRegistry>>,
) -> Result<PeerDiscoveryReport, P2pError> {
    let hello = with_nonce(lock_node(&shared)?.peer_hello(), nonce_override);
    let session = PeerSession::new(hello, limits)?;
    let mut connection = PeerConnection::connect_with_policy(address, session, address_policy)?;
    if let Some(registry) = active_sockets {
        connection.set_cancellation(Arc::clone(&registry.stopping));
    }
    let _active_socket = match active_sockets {
        Some(registry) => Some(registry.register(connection.try_clone_stream()?)?),
        None => None,
    };
    connection.send_hello()?;
    let remote_hello = expect_hello(connection.receive()?)?;
    connection.send(PeerMessage::GetPeers {
        listen_port: discovery.listen_address.port(),
    })?;
    let addresses = expect_peers(connection.receive()?)?;
    discovery.add_candidates(&addresses)?;
    Ok(PeerDiscoveryReport {
        remote_hello,
        addresses,
    })
}

/// Fetches one complete immutable mining template without downloading or
/// maintaining the remote node's chain. The node chooses all block contents;
/// the caller only searches the returned challenge.
pub fn request_mining_template_once_with_policy(
    address: SocketAddr,
    payout: [u8; 32],
    limits: PeerLimits,
    address_policy: PeerAddressPolicy,
) -> Result<MiningTemplateResponse, P2pError> {
    request_mining_template_once_with_hello_and_policy(
        address,
        payout,
        thin_miner_hello()?,
        limits,
        address_policy,
    )
}

/// ProductionV3 template request whose handshake identity can only be issued
/// by an already authenticated mining-work factory.
#[cfg(feature = "production-v3")]
pub fn request_production_v3_mining_template_once_with_policy(
    address: SocketAddr,
    payout: [u8; 32],
    identity: ProductionV3MiningPeerIdentity,
    limits: PeerLimits,
    address_policy: PeerAddressPolicy,
) -> Result<MiningTemplateResponse, P2pError> {
    request_mining_template_once_with_hello_and_policy(
        address,
        payout,
        identity.peer_hello(),
        limits,
        address_policy,
    )
}

fn request_mining_template_once_with_hello_and_policy(
    address: SocketAddr,
    payout: [u8; 32],
    hello: PeerHello,
    limits: PeerLimits,
    address_policy: PeerAddressPolicy,
) -> Result<MiningTemplateResponse, P2pError> {
    let session = PeerSession::new(hello, limits)?;
    let mut connection = PeerConnection::connect_with_policy(address, session, address_policy)?;
    connection.send_hello()?;
    let remote_hello = expect_hello(connection.receive()?)?;
    connection.send(PeerMessage::GetMiningTemplate { payout })?;
    let template = expect_mining_template(connection.receive()?)?;
    if template.challenge.previous_block != remote_hello.tip
        || template.challenge.height != remote_hello.height.saturating_add(1)
    {
        return Err(P2pError::UnexpectedMiningTemplate);
    }
    if !matches!(
        template.coinbase.outputs.first(),
        Some(cmfd_consensus::TxOutput {
            lock: cmfd_consensus::OutputLock::Key(destination),
            ..
        }) if *destination == payout
    ) {
        return Err(P2pError::UnexpectedMiningPayout);
    }
    Ok(MiningTemplateResponse {
        remote_hello,
        template,
    })
}

/// Submits a complete node-selected template with its mined proof. Consensus
/// validation and durable acceptance remain exclusively on the receiving node.
pub fn submit_mined_block_once_with_policy(
    address: SocketAddr,
    block: Block,
    limits: PeerLimits,
    address_policy: PeerAddressPolicy,
) -> Result<BlockSubmissionResult, P2pError> {
    submit_mined_block_once_with_policy_deadline(
        address,
        block,
        thin_miner_hello()?,
        limits,
        address_policy,
        None,
        None,
    )
}

/// ProductionV3 exact-block submission using the identity issued by the
/// authenticated mining-work factory.
#[cfg(feature = "production-v3")]
pub fn submit_production_v3_mined_block_once_with_policy(
    address: SocketAddr,
    block: Block,
    identity: ProductionV3MiningPeerIdentity,
    limits: PeerLimits,
    address_policy: PeerAddressPolicy,
) -> Result<BlockSubmissionResult, P2pError> {
    submit_mined_block_once_with_policy_deadline(
        address,
        block,
        identity.peer_hello(),
        limits,
        address_policy,
        None,
        None,
    )
}

/// Same exact-block submission with an additional caller-owned absolute
/// deadline. This is used by bounded Busy/reconnect retry so connect,
/// handshake, request, and response cannot overrun the retained candidate's
/// total retry budget.
pub fn submit_mined_block_once_with_policy_before(
    address: SocketAddr,
    block: Block,
    limits: PeerLimits,
    address_policy: PeerAddressPolicy,
    deadline: Instant,
) -> Result<BlockSubmissionResult, P2pError> {
    submit_mined_block_once_with_policy_deadline(
        address,
        block,
        thin_miner_hello()?,
        limits,
        address_policy,
        Some(deadline),
        None,
    )
}

/// Same exact-block submission as [`submit_mined_block_once_with_policy_before`],
/// with cancellation threaded through connect, handshake, request write, and
/// response read. Each connect attempt and every established-socket I/O wait
/// polls cancellation at a short bounded interval.
pub fn submit_mined_block_once_with_policy_before_cancellable(
    address: SocketAddr,
    block: Block,
    limits: PeerLimits,
    address_policy: PeerAddressPolicy,
    deadline: Instant,
    cancellation: Arc<AtomicBool>,
) -> Result<BlockSubmissionResult, P2pError> {
    submit_mined_block_once_with_policy_deadline(
        address,
        block,
        thin_miner_hello()?,
        limits,
        address_policy,
        Some(deadline),
        Some(cancellation),
    )
}

/// ProductionV3 exact-block submission with a caller-owned deadline and
/// cancellation, retaining the factory-authenticated peer identity across
/// reconnect attempts.
#[cfg(feature = "production-v3")]
pub fn submit_production_v3_mined_block_once_with_policy_before_cancellable(
    address: SocketAddr,
    block: Block,
    identity: ProductionV3MiningPeerIdentity,
    limits: PeerLimits,
    address_policy: PeerAddressPolicy,
    deadline: Instant,
    cancellation: Arc<AtomicBool>,
) -> Result<BlockSubmissionResult, P2pError> {
    submit_mined_block_once_with_policy_deadline(
        address,
        block,
        identity.peer_hello(),
        limits,
        address_policy,
        Some(deadline),
        Some(cancellation),
    )
}

fn submit_mined_block_once_with_policy_deadline(
    address: SocketAddr,
    block: Block,
    local_hello: PeerHello,
    limits: PeerLimits,
    address_policy: PeerAddressPolicy,
    deadline: Option<Instant>,
    cancellation: Option<Arc<AtomicBool>>,
) -> Result<BlockSubmissionResult, P2pError> {
    let submitted = block.block_id();
    let session = PeerSession::new(local_hello, limits)?;
    let mut connection = match (deadline, cancellation) {
        (Some(deadline), Some(cancellation)) => {
            PeerConnection::connect_with_policy_before_cancellable(
                address,
                session,
                address_policy,
                deadline,
                cancellation,
            )?
        }
        (Some(deadline), None) => {
            PeerConnection::connect_with_policy_before(address, session, address_policy, deadline)?
        }
        (None, None) => PeerConnection::connect_with_policy(address, session, address_policy)?,
        (None, Some(_)) => unreachable!("cancellable submission always has a deadline"),
    };
    connection.send_hello()?;
    expect_hello(connection.receive()?)?;
    connection.send(PeerMessage::SubmitBlock(block))?;
    let result = expect_block_submission_result(connection.receive_submit_block_response()?)?;
    if result.block_id != submitted {
        return Err(P2pError::WrongBlockSubmission {
            submitted,
            actual: result.block_id,
        });
    }
    Ok(result)
}

fn thin_miner_hello() -> Result<PeerHello, P2pError> {
    let params = crate::thin_miner_network_params()?;
    Ok(PeerHello {
        network_id: params.network_id,
        consensus_fingerprint: crate::peer::scheduled_peer_fingerprint(
            params.network_id,
            params.fingerprint().map_err(NodeError::from)?,
            0,
        ),
        node_nonce: crate::peer::process_node_nonce(),
        tip: params.genesis_hash,
        height: 0,
        cumulative_work: crate::peer::ChainWork::ZERO,
    })
}

/// Performs one bounded pull from a configured peer.
///
/// The remote height and work are informational hints. Every returned block is
/// matched to the requested identifier, checked for parent order, and submitted
/// through the node's fork-aware consensus path. Acceptance time always comes
/// from this process immediately before submission. After block synchronization,
/// unknown advertised transactions are identifier-checked and submitted through
/// the node's normal mempool policy path.
pub fn sync_from_peer_once(
    shared: Arc<Mutex<Node>>,
    address: SocketAddr,
    limits: PeerLimits,
) -> Result<SyncReport, P2pError> {
    sync_from_peer_once_inner(shared, address, limits, None)
}

/// Performs one bounded pull using the explicitly selected address policy.
///
/// Public Devnet peers remain rejected unless the caller has deliberately
/// selected [`PeerAddressPolicy::AllowPublic`].
pub fn sync_from_peer_once_with_policy(
    shared: Arc<Mutex<Node>>,
    address: SocketAddr,
    limits: PeerLimits,
    address_policy: PeerAddressPolicy,
) -> Result<SyncReport, P2pError> {
    sync_from_peer_once_inner_with_policy(
        shared,
        address,
        limits,
        address_policy,
        None,
        None,
        false,
    )
}

fn sync_from_peer_once_inner(
    shared: Arc<Mutex<Node>>,
    address: SocketAddr,
    limits: PeerLimits,
    nonce_override: Option<[u8; 32]>,
) -> Result<SyncReport, P2pError> {
    sync_from_peer_once_inner_with_policy(
        shared,
        address,
        limits,
        PeerAddressPolicy::PrivateOnly,
        nonce_override,
        None,
        false,
    )
}

/// One sync session with the peer at `address`, which is `trusted` if it is
/// operator-configured or a bootstrap peer: the blocks fetched from it then
/// wait for the work lane as priority (see [`FetchedFrom`]).
#[tracing::instrument(skip_all, fields(peer = %address, direction = "outbound"))]
fn sync_from_peer_once_inner_with_policy(
    shared: Arc<Mutex<Node>>,
    address: SocketAddr,
    limits: PeerLimits,
    address_policy: PeerAddressPolicy,
    nonce_override: Option<[u8; 32]>,
    active_sockets: Option<&Arc<ActiveSocketRegistry>>,
    trusted: bool,
) -> Result<SyncReport, P2pError> {
    let observation_address = observed_address(PeerDirection::Outbound, address);
    record_peer_started(
        &shared,
        PeerDirection::Outbound,
        observation_address.clone(),
    );
    let result = perform_sync_from_peer_once_inner_with_policy(
        Arc::clone(&shared),
        address,
        limits,
        address_policy,
        nonce_override,
        active_sockets,
        SYNC_SESSION_FETCH_BUDGET,
        trusted,
    );
    if let Ok(report) = &result {
        record_peer_succeeded(
            &shared,
            PeerDirection::Outbound,
            observation_address.clone(),
            report.remote_hello,
        );
    }
    if let Err(error) = &result {
        tracing::warn!(%error, "outbound sync from peer failed");
    }
    record_peer_ended(
        &shared,
        PeerDirection::Outbound,
        observation_address,
        result.is_err(),
    );
    result
}

/// A block this session asked for and already holds is worth more than the
/// verifier queue's patience. Instead of ending the session on a busy verifier
/// (and downloading the same block again later), re-offer it a bounded number
/// of times. Local shutdown, the per-attempt acceptance deadline and every
/// other error still end the session as before.
const MAX_FETCHED_BLOCK_SUBMIT_ATTEMPTS: usize = 3;
const FETCHED_BLOCK_QUEUE_FULL_PAUSE: Duration = Duration::from_millis(250);

/// Submits a block a sync session fetched `from` a peer.
fn submit_fetched_block(
    shared: &Arc<Mutex<Node>>,
    block: Block,
    proof_peer: RemoteProofPeerId,
    from: FetchedFrom,
    active_sockets: Option<&Arc<ActiveSocketRegistry>>,
) -> Result<bool, P2pError> {
    let stopping = active_sockets.map(|registry| Arc::clone(&registry.stopping));
    submit_fetched_block_with(block, stopping, |block, accepted_at, request| {
        submit_shared_peer_block_from(
            shared,
            block,
            accepted_at,
            proof_peer,
            request,
            from.trusted,
            Some(from.block_sender()),
        )
    })
}

fn submit_fetched_block_with(
    block: Block,
    stopping: Option<Arc<AtomicBool>>,
    mut submit: impl FnMut(Block, u64, RemoteProofRequest) -> Result<u64, NodeError>,
) -> Result<bool, P2pError> {
    for attempt in 1..=MAX_FETCHED_BLOCK_SUBMIT_ATTEMPTS {
        let accepted_at = unix_time_seconds()?;
        let acceptance_deadline =
            checked_submit_deadline(Instant::now(), SUBMIT_BLOCK_ACCEPTANCE_BUDGET)?;
        let request = RemoteProofRequest::new(acceptance_deadline);
        // We requested and received this complete, bounded block. Its source
        // may close an idle connection while we verify it or reconstruct a
        // fork. That must not discard local progress and repeat the same work
        // forever. Local shutdown and the fixed admission deadline still win.
        let monitor = PeerSubmissionMonitor::local_validation(stopping.clone(), request.clone())?;
        let result = submit(block.clone(), accepted_at, request);
        drop(monitor);
        let last_attempt = attempt == MAX_FETCHED_BLOCK_SUBMIT_ATTEMPTS
            || stopping
                .as_ref()
                .is_some_and(|flag| flag.load(Ordering::Acquire));
        match result {
            Ok(_) => return Ok(true),
            Err(NodeError::DuplicateBlock(_)) => return Ok(false),
            Err(
                error @ (NodeError::ProofVerificationQueueTimeout
                | NodeError::ProofVerificationQueueFull),
            ) if !last_attempt => {
                tracing::debug!(%error, attempt, "verifier busy; keeping the fetched block for another attempt");
                if matches!(error, NodeError::ProofVerificationQueueFull) {
                    thread::sleep(FETCHED_BLOCK_QUEUE_FULL_PAUSE);
                }
            }
            Err(error) => return Err(error.into()),
        }
    }
    unreachable!("the final attempt returns")
}

/// Blocks one sync session holds between fetching and ordered submission so
/// their proofs can be checked concurrently, and the node-wide cap on such
/// buffered blocks across every session (about 240 MB of full mainnet blocks).
/// A session that cannot reserve a slot simply submits one block at a time.
const FETCHED_BLOCK_PREFETCH_WINDOW: usize = crate::MAX_PARALLEL_FETCHED_PROOF_VERIFICATIONS;
const MAX_PREFETCHED_BLOCKS_NODE_WIDE: usize = 20;

/// Blocks buffered before a window is submitted: [`FETCHED_BLOCK_PREFETCH_WINDOW`],
/// or, from a trusted peer when more than one sync work job may run (see
/// [`crate::work_gate::sync_work_jobs`]), four per job, at most a session's
/// blocks.
fn fetched_block_prefetch_window(trusted: bool) -> usize {
    match crate::work_gate::sync_work_jobs() {
        _ if !trusted => FETCHED_BLOCK_PREFETCH_WINDOW,
        0 | 1 => FETCHED_BLOCK_PREFETCH_WINDOW,
        jobs => jobs
            .saturating_mul(4)
            .clamp(FETCHED_BLOCK_PREFETCH_WINDOW, MAX_BLOCKS_PER_SYNC),
    }
}

/// Node-wide reservations for the blocks a session buffers beyond the one it
/// is about to submit; released when the window is submitted or the session
/// ends for any reason. The counter belongs to the node's `BlockPreverifier`,
/// so every session of one node shares it and nodes stay independent.
struct PrefetchSlots {
    counter: Arc<AtomicUsize>,
    held: usize,
}

impl PrefetchSlots {
    fn new(counter: Arc<AtomicUsize>) -> Self {
        Self { counter, held: 0 }
    }

    fn reserve(&mut self) -> bool {
        let mut current = self.counter.load(Ordering::Acquire);
        loop {
            if current >= MAX_PREFETCHED_BLOCKS_NODE_WIDE {
                return false;
            }
            match self.counter.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    self.held += 1;
                    return true;
                }
                Err(actual) => current = actual,
            }
        }
    }

    fn release_all(&mut self) {
        self.counter.fetch_sub(self.held, Ordering::AcqRel);
        self.held = 0;
    }
}

impl Drop for PrefetchSlots {
    fn drop(&mut self) {
        self.release_all();
    }
}

/// Submits a window of fetched, contiguous blocks in order after their proofs
/// were pre-warmed concurrently, advancing the peer cursor and the session
/// counters exactly as one-at-a-time submission did. Each block's work is
/// computed just before its own submission (see [`prewarm_fetched_work`]).
#[allow(clippy::too_many_arguments)]
fn submit_fetched_window(
    shared: &Arc<Mutex<Node>>,
    preverifier: &BlockPreverifier,
    pending: &mut Vec<Block>,
    slots: &mut PrefetchSlots,
    proof_peer: RemoteProofPeerId,
    from: FetchedFrom,
    active_sockets: Option<&Arc<ActiveSocketRegistry>>,
    observation_address: &str,
    remote_tip: [u8; 32],
    sync_cursor: &mut Option<[u8; 32]>,
    accepted_blocks: &mut usize,
    already_known: &mut usize,
) -> Result<(), P2pError> {
    if pending.is_empty() {
        return Ok(());
    }
    // A window that leaves the chain below the locked block is refused
    // before any of its proofs or work is checked.
    let below_lock_floor = {
        let node = lock_node(shared)?;
        pending
            .iter()
            .any(|block| node.lock_floor_preflight(block).is_err())
    };
    if !below_lock_floor {
        // A peer with no one-engine refusals left has its blocks deferred
        // before their proofs are checked; checking them all here first
        // would waste it.
        if !lock_node(shared)?.lone_refusals_exhausted(from) {
            crate::prewarm_fetched_proofs(preverifier, pending);
        }
        prewarm_window_work(shared, preverifier, pending, from, active_sockets)?;
    }
    for block in pending.drain(..) {
        let block_id = block.block_id();
        prewarm_fetched_work(shared, preverifier, &block, from, active_sockets)?;
        let accepted = match submit_fetched_block(shared, block, proof_peer, from, active_sockets) {
            Err(P2pError::Node(NodeError::BelowLockFloor(refused))) => {
                // Not downloaded again, and the peer's height is no sign
                // that this node is behind.
                let mut node = lock_node(shared)?;
                node.note_block_below_lock_floor(refused);
                node.record_peer_below_lock_floor(
                    PeerDirection::Outbound,
                    observation_address.to_owned(),
                    remote_tip,
                    observation_time(),
                );
                return Err(NodeError::BelowLockFloor(refused).into());
            }
            accepted => accepted?,
        };
        if lock_node(shared)?.advance_peer_sync_cursor(observation_address, *sync_cursor, block_id)
        {
            *sync_cursor = Some(block_id);
        }
        if accepted {
            *accepted_blocks += 1;
        } else {
            *already_known += 1;
        }
    }
    slots.release_all();
    Ok(())
}

/// Computes the work of a window fetched from a trusted peer concurrently
/// into the memo when the node allows more than one sync work job (see
/// [`Node::window_work_prewarm`]), so each ordered submission then finds its
/// answer. Only the blocks up to the first whose proof does not pass are
/// considered; the rest are left to their submission as usual.
fn prewarm_window_work(
    shared: &Arc<Mutex<Node>>,
    preverifier: &BlockPreverifier,
    pending: &[Block],
    from: FetchedFrom,
    active_sockets: Option<&Arc<ActiveSocketRegistry>>,
) -> Result<(), P2pError> {
    if !from.trusted || pending.len() < 2 || crate::work_gate::sync_work_jobs() < 2 {
        return Ok(());
    }
    let proven = pending
        .iter()
        .take_while(|block| preverifier.prewarm_fetched_proof(block).is_ok())
        .count();
    if proven < 2 {
        return Ok(());
    }
    let accepted_at = unix_time_seconds()?;
    let Some(prewarm) =
        lock_node(shared)?.window_work_prewarm(&pending[..proven], accepted_at, from)
    else {
        return Ok(());
    };
    let stopping = active_sockets.map(|registry| Arc::clone(&registry.stopping));
    let stopped = || {
        stopping
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::Acquire))
    };
    if stopped() {
        return Ok(());
    }
    let request = RemoteProofRequest::new(checked_submit_deadline(
        Instant::now(),
        WORK_PREWARM_LANE_PATIENCE,
    )?);
    let monitor = PeerSubmissionMonitor::local_validation(stopping.clone(), request.clone())?;
    prewarm.run(request, &stopped);
    drop(monitor);
    Ok(())
}

/// How long a sync prewarm waits for the work lane: in practice no limit, as
/// the wait ends on local shutdown; the bound only keeps the deadline finite.
const WORK_PREWARM_LANE_PATIENCE: Duration = Duration::from_secs(24 * 60 * 60);

/// Computes a fetched block's work into the memo just before its ordered
/// submission, so the block is admitted however slow this node's engine is
/// and however long it waits for the work lane. Nothing runs unless the
/// block first passes every check its admission makes before its work is
/// checked: those under the node lock (its parent is indexed by now) and its
/// proof. Otherwise, and when the lane cannot take another waiter, the
/// submission deals with the block as usual. The wait and the compute end
/// only on local shutdown. Only this node-initiated path keeps a result
/// computed for a block before its admission.
fn prewarm_fetched_work(
    shared: &Arc<Mutex<Node>>,
    preverifier: &BlockPreverifier,
    block: &Block,
    from: FetchedFrom,
    active_sockets: Option<&Arc<ActiveSocketRegistry>>,
) -> Result<(), P2pError> {
    let accepted_at = unix_time_seconds()?;
    let Some(prewarm) = lock_node(shared)?.work_prewarm(block, accepted_at, from) else {
        return Ok(());
    };
    // A cached result for a window the session checked concurrently; the
    // proof of a lone block is checked here, and its submission reuses it.
    if preverifier.prewarm_fetched_proof(block).is_err() {
        return Ok(());
    }
    let stopping = active_sockets.map(|registry| Arc::clone(&registry.stopping));
    let stopped = || {
        stopping
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::Acquire))
    };
    if stopped() {
        return Ok(());
    }
    let request = RemoteProofRequest::new(checked_submit_deadline(
        Instant::now(),
        WORK_PREWARM_LANE_PATIENCE,
    )?);
    let monitor = PeerSubmissionMonitor::local_validation(stopping.clone(), request.clone())?;
    prewarm.run(request, &stopped);
    drop(monitor);
    Ok(())
}

/// Peers advertise using their own bounded session budget. A larger offer is
/// not resource abuse: accept the protocol-sized offer, but download only the
/// prefix that fits our unchanged local session budget.
fn expect_sync_inventory(message: PeerMessage) -> Result<Vec<[u8; 32]>, P2pError> {
    let inventory = expect_inventory(message)?;
    if inventory.len() > MAX_BLOCKS_PER_SYNC {
        return Err(PeerError::CountLimit {
            field: "sync inventory",
            actual: inventory.len(),
            max: MAX_BLOCKS_PER_SYNC,
        }
        .into());
    }
    Ok(inventory)
}

/// What a sync session of a desktop wallet catching up read under its first
/// node lock.
struct CatchUpSession {
    catch_up: Arc<WalletCatchUp>,
    /// The wallet's active-chain locator, tip first, which corroborating
    /// sources are asked with.
    tip_locator: Vec<[u8; 32]>,
    /// Corroboration may be asked for (see
    /// [`Node::wallet_corroboration_due`]).
    corroboration_due: bool,
}

/// A sync session of a desktop wallet catching up with one of its sources.
/// When it ends, however it ends, the source's session summary is logged.
struct SourceSession {
    catch_up: Arc<WalletCatchUp>,
    source: u8,
    reported: u64,
    /// The source that corroborated this session's blocks, and the height
    /// it reported.
    voucher: Option<(u8, u64)>,
}

impl Drop for SourceSession {
    fn drop(&mut self) {
        self.catch_up
            .log_session_summary(self.source, self.reported, self.voucher, Instant::now());
    }
}

/// The catch-up part of a sync session with the peer at `address`, which
/// reported `reported` to this wallet at `local` (`hello` is the session's
/// own). A session with a source records the height it reported, and if it
/// is at least the catch-up depth ahead and corroboration is due, asks the
/// sources in other groups which blocks follow this wallet's tip: its blocks
/// at least the depth below that height may then be admitted without an
/// engine run. A session with any other peer downloads no blocks while
/// sources in two groups show this wallet far behind and keep delivering.
/// Returns the session's catch-up, the source session, and whether to skip
/// the block download.
#[allow(clippy::too_many_arguments)]
fn follow_catch_up_session(
    shared: &Arc<Mutex<Node>>,
    session: &CatchUpSession,
    address: SocketAddr,
    local: u64,
    reported: u64,
    hello: PeerHello,
    limits: PeerLimits,
    address_policy: PeerAddressPolicy,
) -> Result<(Option<CatchUpFollow>, Option<SourceSession>, bool), P2pError> {
    let catch_up = &session.catch_up;
    let now = Instant::now();
    let Some(source) = catch_up.source_index(address) else {
        return Ok((None, None, catch_up.sources_ahead(local, now)));
    };
    catch_up.note_view(source, reported, &[], now);
    let mut source_session = SourceSession {
        catch_up: Arc::clone(catch_up),
        source,
        reported,
        voucher: None,
    };
    let depth = catch_up.depth();
    if !session.corroboration_due || reported < local.saturating_add(depth) {
        return Ok((None, Some(source_session), false));
    }
    source_session.voucher = probe_catch_up_inventory(
        shared,
        catch_up,
        source,
        hello,
        &session.tip_locator,
        limits,
        address_policy,
    )?;
    let follow = CatchUpFollow {
        below: reported - depth,
        source,
    };
    Ok((Some(follow), Some(source_session), false))
}

/// Asks the sources in groups other than `source`'s, in turn, which blocks
/// follow this wallet's tip (`locator`, tip first), until one lists a block
/// not stored here, none is left, or [`PROBE_BUDGET`] has passed since the
/// start. Each source answers one headers request on a connection of its
/// own, opened with `hello`. No blocks or mempool are fetched, and no
/// reputation, discovery state or penalty is recorded either way; a source
/// that fails before it answers is not asked again for a while. Returns the
/// source that listed such a block, with the height it reported.
fn probe_catch_up_inventory(
    shared: &Arc<Mutex<Node>>,
    catch_up: &WalletCatchUp,
    source: u8,
    hello: PeerHello,
    locator: &[[u8; 32]],
    limits: PeerLimits,
    address_policy: PeerAddressPolicy,
) -> Result<Option<(u8, u64)>, P2pError> {
    let started = Instant::now();
    let deadline = checked_submit_deadline(started, PROBE_BUDGET)?;
    let mut voucher = None;
    for candidate in catch_up.probe_candidates(source, started) {
        let Some(remaining) = deadline
            .checked_duration_since(Instant::now())
            .filter(|remaining| *remaining >= PROBE_MIN_ATTEMPT)
        else {
            break;
        };
        let Some(candidate_address) = catch_up.source_addr(candidate) else {
            continue;
        };
        catch_up.note_probe_attempt();
        let attempt_limits = PeerLimits {
            connect_timeout: PROBE_CONNECT.min(remaining),
            idle_timeout: PROBE_READ.min(remaining),
            total_timeout: remaining,
            ..limits
        };
        let answer = probe_catch_up_source(
            candidate_address,
            hello,
            locator,
            attempt_limits,
            address_policy,
            deadline,
        );
        let (reported, block_ids) = match answer {
            Ok(answer) => answer,
            Err(error) => {
                tracing::debug!(peer = %candidate_address, %error, "a catch-up source did not answer");
                catch_up.note_probe_failed(candidate, Instant::now());
                continue;
            }
        };
        let lists_new = {
            let node = lock_node(shared)?;
            block_ids
                .iter()
                .any(|block_id| !node.contains_block(*block_id))
        };
        let now = Instant::now();
        catch_up.note_view(candidate, reported, &block_ids, now);
        if lists_new {
            catch_up.note_probe_hit(now);
            voucher = Some((candidate, reported));
            break;
        }
        // Pruned below this wallet's tip, or behind it.
        catch_up.note_probe_miss();
    }
    catch_up.note_probe_elapsed(started.elapsed());
    Ok(voucher)
}

/// One corroborating connection: the source's reported height and the ids
/// it lists after `locator`, all before `deadline`.
fn probe_catch_up_source(
    address: SocketAddr,
    hello: PeerHello,
    locator: &[[u8; 32]],
    limits: PeerLimits,
    address_policy: PeerAddressPolicy,
    deadline: Instant,
) -> Result<(u64, Vec<[u8; 32]>), P2pError> {
    let session = PeerSession::new(hello, limits)?;
    let mut connection =
        PeerConnection::connect_with_policy_before(address, session, address_policy, deadline)?;
    connection.send_hello()?;
    let remote_hello = expect_hello(connection.receive()?)?;
    connection.send(PeerMessage::GetHeaders {
        locator: corroboration_locator(locator),
        stop: remote_hello.tip,
    })?;
    let block_ids = expect_sync_inventory(connection.receive()?)?;
    Ok((remote_hello.height, block_ids))
}

#[allow(clippy::too_many_arguments)]
fn perform_sync_from_peer_once_inner_with_policy(
    shared: Arc<Mutex<Node>>,
    address: SocketAddr,
    limits: PeerLimits,
    address_policy: PeerAddressPolicy,
    nonce_override: Option<[u8; 32]>,
    active_sockets: Option<&Arc<ActiveSocketRegistry>>,
    fetch_budget: Duration,
    trusted: bool,
) -> Result<SyncReport, P2pError> {
    let observation_address = observed_address(PeerDirection::Outbound, address);
    let (hello, locator, mut sync_cursor, catch_up) = {
        let node = lock_node(&shared)?;
        let hello = node.peer_hello();
        let (locator, cursor) = node.peer_sync_locator(&observation_address, MAX_BLOCKS_PER_SYNC);
        // A desktop wallet catching up asks other sources which blocks
        // follow its own tip.
        let catch_up = node.wallet_catch_up().map(|catch_up| CatchUpSession {
            catch_up,
            tip_locator: node.block_locator(MAX_BLOCKS_PER_SYNC),
            corroboration_due: node.wallet_corroboration_due(),
        });
        (hello, locator, cursor, catch_up)
    };
    let block_batch_limit = block_sync_batch_limit(hello.network_id, limits);
    let local_work = hello.cumulative_work;
    let local_height = hello.height;
    let hello = with_nonce(hello, nonce_override);

    let session = PeerSession::new(hello, limits)?;
    let mut connection = PeerConnection::connect_with_policy(address, session, address_policy)?;
    if let Some(registry) = active_sockets {
        connection.set_cancellation(Arc::clone(&registry.stopping));
    }
    let _active_socket = match active_sockets {
        Some(registry) => Some(registry.register(connection.try_clone_stream()?)?),
        None => None,
    };
    connection.send_hello()?;
    let remote_hello = expect_hello(connection.receive()?)?;
    record_peer_hello_work(
        &shared,
        PeerDirection::Outbound,
        observation_address.clone(),
        &remote_hello,
    );
    let proof_peer = next_remote_proof_peer_id()?;
    let (catch_up_follow, source_session, skip_blocks) = match &catch_up {
        Some(session) => follow_catch_up_session(
            &shared,
            session,
            address,
            local_height,
            remote_hello.height,
            hello,
            limits,
            address_policy,
        )?,
        None => (None, None, false),
    };
    // Lock votes first: they can change which chain the blocks are for.
    if nonce_marks_lock_votes(&remote_hello.node_nonce) {
        exchange_lock_votes(&shared, &mut connection)?;
    }
    let from = FetchedFrom {
        sender: PeerReputationKey::from_ip(address.ip()).address(),
        trusted,
        // A locked block still to be reached may lie on a branch with less
        // work, however deep it leaves this node's chain.
        heavier: remote_hello.cumulative_work > local_work
            || lock_node(&shared)?.lock_target_pending(),
        catch_up: catch_up_follow,
    };

    let mut inventory = if skip_blocks {
        // Sources in two groups show this wallet far behind and keep
        // delivering: only the mempool is exchanged with this peer.
        Vec::new()
    } else {
        connection.send(PeerMessage::GetHeaders {
            locator,
            stop: remote_hello.tip,
        })?;
        expect_sync_inventory(connection.receive()?)?
    };
    let mut inventory_items = inventory.len();
    let mut header_rounds = 1;

    let mut requested_blocks = 0;
    let mut accepted_blocks = 0;
    let mut already_known = 0;
    let mut previous_inventory_id = None;
    let preverifier = lock_node(&shared)?.block_preverifier();
    let mut pending: Vec<Block> = Vec::new();
    let mut slots = PrefetchSlots::new(preverifier.prefetched_block_slots());
    let fetch_started = Instant::now();

    loop {
        let mut reached_unknown = false;
        // Already-stored blocks cost no download budget: walking a known prefix
        // one id per session made a deep, already-partly-stored branch unreachable.
        for requested in inventory.iter() {
            let known = {
                let node = lock_node(&shared)?;
                node.contains_block(*requested)
            };
            if known {
                if lock_node(&shared)?.advance_peer_sync_cursor(
                    &observation_address,
                    sync_cursor,
                    *requested,
                ) {
                    sync_cursor = Some(*requested);
                }
                already_known += 1;
                previous_inventory_id = Some(*requested);
                continue;
            }
            reached_unknown = true;
            if lock_node(&shared)?.known_invalid_block(requested) {
                // The peer's chain builds on a block this node rejected: do
                // not download it again (a copy would be refused at once).
                // Keep what was already delivered.
                submit_fetched_window(
                    &shared,
                    &preverifier,
                    &mut pending,
                    &mut slots,
                    proof_peer,
                    from,
                    active_sockets,
                    &observation_address,
                    remote_hello.tip,
                    &mut sync_cursor,
                    &mut accepted_blocks,
                    &mut already_known,
                )?;
                let mut node = lock_node(&shared)?;
                if node.marks_peer_on_invalid_chain(requested) {
                    node.record_peer_on_invalid_chain(
                        PeerDirection::Outbound,
                        observation_address.clone(),
                        remote_hello.height,
                        remote_hello.tip,
                        observation_time(),
                    );
                }
                return Err(P2pError::KnownInvalidInventory(*requested));
            }
            if lock_node(&shared)?.refused_below_lock_floor(requested) {
                // The peer's chain leaves this node's below its locked
                // block: the block is not downloaded again. Keep what was
                // already delivered.
                submit_fetched_window(
                    &shared,
                    &preverifier,
                    &mut pending,
                    &mut slots,
                    proof_peer,
                    from,
                    active_sockets,
                    &observation_address,
                    remote_hello.tip,
                    &mut sync_cursor,
                    &mut accepted_blocks,
                    &mut already_known,
                )?;
                lock_node(&shared)?.record_peer_below_lock_floor(
                    PeerDirection::Outbound,
                    observation_address.clone(),
                    remote_hello.tip,
                    observation_time(),
                );
                return Err(P2pError::BelowLockFloorInventory(*requested));
            }
            if requested_blocks >= block_batch_limit
                || (requested_blocks > 0 && fetch_started.elapsed() >= fetch_budget)
            {
                break;
            }
            // A peer with no one-engine refusals left would have this block
            // deferred: it is not downloaded. Keep what was delivered.
            let next_height = match pending.last() {
                Some(block) => Some(block.challenge.height.saturating_add(1)),
                None => previous_inventory_id.and_then(|previous| {
                    lock_node(&shared)
                        .ok()?
                        .index
                        .blocks
                        .get(&previous)
                        .map(|entry| entry.height().saturating_add(1))
                }),
            };
            if lock_node(&shared)?.sync_fetch_deferred(from, requested, next_height) {
                submit_fetched_window(
                    &shared,
                    &preverifier,
                    &mut pending,
                    &mut slots,
                    proof_peer,
                    from,
                    active_sockets,
                    &observation_address,
                    remote_hello.tip,
                    &mut sync_cursor,
                    &mut accepted_blocks,
                    &mut already_known,
                )?;
                return Err(P2pError::Node(NodeError::WorkCheckDeferred));
            }
            // Buffer a small window of fetched blocks so their proofs can be
            // checked concurrently; hold only what the node-wide cap allows.
            if !pending.is_empty()
                && (pending.len() >= fetched_block_prefetch_window(from.trusted)
                    || !slots.reserve())
            {
                submit_fetched_window(
                    &shared,
                    &preverifier,
                    &mut pending,
                    &mut slots,
                    proof_peer,
                    from,
                    active_sockets,
                    &observation_address,
                    remote_hello.tip,
                    &mut sync_cursor,
                    &mut accepted_blocks,
                    &mut already_known,
                )?;
            }

            let fetched = connection
                .send(PeerMessage::GetBlock {
                    block_id: *requested,
                })
                .map_err(P2pError::from)
                .and_then(|()| connection.receive().map_err(P2pError::from))
                .and_then(expect_block);
            let block = match fetched {
                Ok(block) => block,
                Err(error) => {
                    // A peer that ends the session at its own, smaller allowance
                    // must not cost us the blocks it already delivered.
                    submit_fetched_window(
                        &shared,
                        &preverifier,
                        &mut pending,
                        &mut slots,
                        proof_peer,
                        from,
                        active_sockets,
                        &observation_address,
                        remote_hello.tip,
                        &mut sync_cursor,
                        &mut accepted_blocks,
                        &mut already_known,
                    )?;
                    return Err(error);
                }
            };
            requested_blocks += 1;

            let actual = block.block_id();
            let parent_is_ordered = if let Some(previous) = previous_inventory_id {
                block.challenge.previous_block == previous
            } else {
                let node = lock_node(&shared)?;
                node.contains_block(block.challenge.previous_block)
            };
            if actual != *requested || !parent_is_ordered {
                // Blocks fetched before the bad one were checked by id and
                // ancestry; keep them, then report the peer fault as before.
                submit_fetched_window(
                    &shared,
                    &preverifier,
                    &mut pending,
                    &mut slots,
                    proof_peer,
                    from,
                    active_sockets,
                    &observation_address,
                    remote_hello.tip,
                    &mut sync_cursor,
                    &mut accepted_blocks,
                    &mut already_known,
                )?;
                if actual != *requested {
                    return Err(P2pError::WrongBlock {
                        requested: *requested,
                        actual,
                    });
                }
                return Err(P2pError::NonContiguousInventory {
                    block_id: *requested,
                });
            }

            pending.push(block);
            previous_inventory_id = Some(*requested);
        }
        submit_fetched_window(
            &shared,
            &preverifier,
            &mut pending,
            &mut slots,
            proof_peer,
            from,
            active_sockets,
            &observation_address,
            remote_hello.tip,
            &mut sync_cursor,
            &mut accepted_blocks,
            &mut already_known,
        )?;
        // Peers offer only what fits their own budget (one id for pre-1.0.6
        // nodes). When the whole offer is already stored, ask again from the
        // advanced cursor in the same session instead of ending it.
        if reached_unknown
            || inventory.is_empty()
            || header_rounds >= MAX_KNOWN_PREFIX_HEADER_ROUNDS
        {
            break;
        }
        let locator = lock_node(&shared)?
            .peer_sync_locator(&observation_address, MAX_BLOCKS_PER_SYNC)
            .0;
        connection.send(PeerMessage::GetHeaders {
            locator,
            stop: remote_hello.tip,
        })?;
        inventory = expect_sync_inventory(connection.receive()?)?;
        inventory_items += inventory.len();
        header_rounds += 1;
    }
    if let Some(source_session) = &source_session
        && accepted_blocks > 0
    {
        source_session.catch_up.note_source_progress(Instant::now());
    }

    connection.send(PeerMessage::GetMempool)?;
    let transaction_inventory = expect_transaction_inventory(connection.receive()?)?;
    let known_transactions: HashSet<_> = {
        let node = lock_node(&shared)?;
        node.mempool_entries().map(|entry| entry.txid).collect()
    };
    let already_known_transactions = transaction_inventory
        .iter()
        .filter(|txid| known_transactions.contains(*txid))
        .count();
    let mut requested_transactions = 0;
    let mut accepted_transactions = 0;
    let mut rejected_transactions = 0;

    for requested in transaction_inventory
        .iter()
        .filter(|txid| !known_transactions.contains(*txid))
        .take(MAX_TRANSACTIONS_PER_SYNC)
    {
        connection.send(PeerMessage::GetTransaction { txid: *requested })?;
        let transaction = expect_transaction(connection.receive()?)?;
        requested_transactions += 1;

        let actual = transaction.txid();
        if actual != *requested {
            return Err(P2pError::WrongTransaction {
                requested: *requested,
                actual,
            });
        }

        // Admission is the node's normal atomic policy/consensus path. An
        // invalid peer candidate is isolated to the mempool and must not stop
        // later static peers or mutate chain state.
        let admission = {
            let mut node = lock_node(&shared)?;
            node.submit_transaction(transaction)
        };
        if admission.is_ok() {
            accepted_transactions += 1;
        } else {
            rejected_transactions += 1;
        }
    }

    Ok(SyncReport {
        remote_hello,
        inventory_items,
        requested_blocks,
        accepted_blocks,
        already_known,
        transaction_inventory_items: transaction_inventory.len(),
        requested_transactions,
        accepted_transactions,
        already_known_transactions,
        rejected_transactions,
    })
}

/// Offers a byte-budgeted prefix of locally active blocks that follows the
/// peer's advertised tip. Each block is acknowledged only after the peer has
/// passed it through its normal durable consensus path. A later poll continues
/// from the peer's new tip, so temporary disconnects recover in bounded steps.
pub fn relay_blocks_to_peer_once_with_policy(
    shared: Arc<Mutex<Node>>,
    address: SocketAddr,
    limits: PeerLimits,
    address_policy: PeerAddressPolicy,
) -> Result<RelayReport, P2pError> {
    relay_blocks_to_peer_once_inner_with_policy(shared, address, limits, address_policy, None, None)
}

#[tracing::instrument(skip_all, fields(peer = %address, direction = "outbound"))]
fn relay_blocks_to_peer_once_inner_with_policy(
    shared: Arc<Mutex<Node>>,
    address: SocketAddr,
    limits: PeerLimits,
    address_policy: PeerAddressPolicy,
    nonce_override: Option<[u8; 32]>,
    active_sockets: Option<&Arc<ActiveSocketRegistry>>,
) -> Result<RelayReport, P2pError> {
    let observation_address = observed_address(PeerDirection::Outbound, address);
    record_peer_started(
        &shared,
        PeerDirection::Outbound,
        observation_address.clone(),
    );
    let result = perform_relay_blocks_to_peer_once_inner_with_policy(
        Arc::clone(&shared),
        address,
        limits,
        address_policy,
        nonce_override,
        active_sockets,
    );
    if let Ok(report) = &result {
        record_peer_succeeded(
            &shared,
            PeerDirection::Outbound,
            observation_address.clone(),
            report.remote_hello,
        );
    }
    if let Err(error) = &result {
        tracing::warn!(%error, "outbound relay to peer failed");
    }
    record_peer_ended(
        &shared,
        PeerDirection::Outbound,
        observation_address,
        result.is_err(),
    );
    result
}

fn perform_relay_blocks_to_peer_once_inner_with_policy(
    shared: Arc<Mutex<Node>>,
    address: SocketAddr,
    limits: PeerLimits,
    address_policy: PeerAddressPolicy,
    nonce_override: Option<[u8; 32]>,
    active_sockets: Option<&Arc<ActiveSocketRegistry>>,
) -> Result<RelayReport, P2pError> {
    let hello = with_nonce(
        {
            let node = lock_node(&shared)?;
            node.peer_hello()
        },
        nonce_override,
    );
    let network_id = hello.network_id;
    let block_batch_limit = block_sync_batch_limit(network_id, limits);
    let session = PeerSession::new(hello, limits)?;
    let mut connection = PeerConnection::connect_with_policy(address, session, address_policy)?;
    if let Some(registry) = active_sockets {
        connection.set_cancellation(Arc::clone(&registry.stopping));
    }
    let _active_socket = match active_sockets {
        Some(registry) => Some(registry.register(connection.try_clone_stream()?)?),
        None => None,
    };
    connection.send_hello()?;
    let remote_hello = expect_hello(connection.receive()?)?;

    let observation_address = observed_address(PeerDirection::Outbound, address);
    record_peer_hello_work(
        &shared,
        PeerDirection::Outbound,
        observation_address.clone(),
        &remote_hello,
    );
    // Lock votes first, as in a sync session. A relay session is also how a
    // vote this node has just kept reaches its configured peers at once.
    if nonce_marks_lock_votes(&remote_hello.node_nonce) {
        exchange_lock_votes(&shared, &mut connection)?;
    }
    let (block_ids, mut relay_cursor) = {
        let node = lock_node(&shared)?;
        node.peer_relay_inventory(&observation_address, remote_hello.tip, block_batch_limit)
    };
    let mut accepted_blocks = 0;
    let mut already_known = 0;
    let mut peer_height = remote_hello.height;
    let mut peer_tip = remote_hello.tip;

    for block_id in &block_ids {
        let canonical = crate::canonical_read::read_shared(&shared, *block_id)?
            .ok_or(P2pError::UnknownRequestedBlock(*block_id))?;
        let block = decode_block(&canonical, network_id)?;
        let actual = block.block_id();
        if actual != *block_id {
            return Err(P2pError::WrongBlock {
                requested: *block_id,
                actual,
            });
        }

        connection.send(PeerMessage::SubmitBlock(block))?;
        let result = expect_block_submission_result(connection.receive_submit_block_response()?)?;
        if result.block_id != *block_id {
            return Err(P2pError::WrongBlockSubmission {
                submitted: *block_id,
                actual: result.block_id,
            });
        }
        peer_height = result.peer_height;
        peer_tip = result.peer_tip;
        match result.status {
            BlockSubmissionStatus::Accepted => accepted_blocks += 1,
            BlockSubmissionStatus::AlreadyKnown => already_known += 1,
            BlockSubmissionStatus::Rejected => {
                lock_node(&shared)?.set_peer_relay_cursor(&observation_address, relay_cursor, None);
                return Err(P2pError::RejectedBlockSubmission(*block_id));
            }
            BlockSubmissionStatus::Busy => {
                return Err(P2pError::BusyBlockSubmission(*block_id));
            }
        }
        if lock_node(&shared)?.set_peer_relay_cursor(
            &observation_address,
            relay_cursor,
            Some(*block_id),
        ) {
            relay_cursor = Some(*block_id);
        }
    }

    // Static peers are normally outbound-only from wallets behind NAT. Ask
    // what the peer already knows, then advertise a bounded prefix of our
    // remaining mempool through the same canonical transaction frame used by
    // pull synchronization. The receiver still applies its ordinary atomic
    // mempool policy; this path never bypasses validation.
    connection.send(PeerMessage::GetMempool)?;
    let remote_transactions: HashSet<_> = expect_transaction_inventory(connection.receive()?)?
        .into_iter()
        .collect();
    let transactions = {
        let node = lock_node(&shared)?;
        node.mempool_entries()
            .filter(|entry| !remote_transactions.contains(&entry.txid))
            .take(MAX_TRANSACTIONS_PER_SYNC)
            .map(|entry| (entry.txid, entry.transaction.clone()))
            .collect::<Vec<_>>()
    };
    for (txid, transaction) in &transactions {
        let actual = transaction.txid();
        if actual != *txid {
            return Err(P2pError::WrongTransaction {
                requested: *txid,
                actual,
            });
        }
        connection.send(PeerMessage::Transaction(transaction.clone()))?;
    }

    Ok(RelayReport {
        remote_hello,
        offered_blocks: block_ids.len(),
        accepted_blocks,
        already_known,
        offered_transactions: transactions.len(),
        peer_height,
        peer_tip,
    })
}

/// Serves one already-accepted inbound connection until the peer closes it or
/// violates the bounded protocol.
pub fn respond_to_peer(
    shared: Arc<Mutex<Node>>,
    stream: TcpStream,
    limits: PeerLimits,
) -> Result<(), P2pError> {
    respond_to_peer_inner(shared, stream, limits, None)
}

fn respond_to_peer_inner(
    shared: Arc<Mutex<Node>>,
    stream: TcpStream,
    limits: PeerLimits,
    nonce_override: Option<[u8; 32]>,
) -> Result<(), P2pError> {
    respond_to_peer_inner_with_policy(
        shared,
        stream,
        limits,
        PeerAddressPolicy::PrivateOnly,
        nonce_override,
        None,
        None,
    )
}

fn respond_to_peer_inner_with_policy(
    shared: Arc<Mutex<Node>>,
    stream: TcpStream,
    limits: PeerLimits,
    address_policy: PeerAddressPolicy,
    nonce_override: Option<[u8; 32]>,
    cancellation: Option<Arc<AtomicBool>>,
    discovery: Option<Arc<PeerDiscovery>>,
) -> Result<(), P2pError> {
    let security = discovery.as_ref().map_or_else(
        || Arc::new(PeerSecurity::default()),
        |discovery| Arc::clone(&discovery.security),
    );
    respond_to_peer_inner_with_options(
        shared,
        stream,
        limits,
        InboundPeerOptions {
            address_policy,
            nonce_override,
            cancellation,
            discovery,
            security,
        },
    )
}

#[derive(Clone)]
struct InboundPeerOptions {
    address_policy: PeerAddressPolicy,
    nonce_override: Option<[u8; 32]>,
    cancellation: Option<Arc<AtomicBool>>,
    discovery: Option<Arc<PeerDiscovery>>,
    security: Arc<PeerSecurity>,
}

fn respond_to_peer_inner_with_options(
    shared: Arc<Mutex<Node>>,
    stream: TcpStream,
    limits: PeerLimits,
    options: InboundPeerOptions,
) -> Result<(), P2pError> {
    let remote_address = stream.peer_addr().map_err(P2pError::ListenerIo)?;
    let span =
        tracing::info_span!("respond_to_peer", peer = %remote_address, direction = "inbound");
    let _entered = span.enter();
    let observation_address = observed_address(PeerDirection::Inbound, remote_address);
    record_peer_started(&shared, PeerDirection::Inbound, observation_address.clone());
    let security = Arc::clone(&options.security);
    let mut handshake_complete = false;
    let result = perform_respond_to_peer_inner_with_policy(
        Arc::clone(&shared),
        stream,
        limits,
        remote_address,
        observation_address.clone(),
        options,
        &mut handshake_complete,
    );
    match &result {
        Ok(()) => {
            if let Err(error) = security.record_success(remote_address.ip()) {
                tracing::warn!(%error, "failed to update peer reputation after successful session");
            }
        }
        Err(error) => {
            let (penalty, reason) = inbound_reputation_penalty(error, handshake_complete);
            if let Err(reputation_error) =
                security.record_failure(remote_address.ip(), penalty, reason)
            {
                tracing::warn!(%reputation_error, "failed to update peer reputation after failed session");
            }
        }
    }
    if let Err(error) = &result {
        tracing::warn!(%error, "inbound peer session ended with error");
    }
    record_peer_ended(
        &shared,
        PeerDirection::Inbound,
        observation_address,
        result.is_err(),
    );
    result
}

fn perform_respond_to_peer_inner_with_policy(
    shared: Arc<Mutex<Node>>,
    stream: TcpStream,
    limits: PeerLimits,
    remote_address: SocketAddr,
    observation_address: String,
    options: InboundPeerOptions,
    handshake_complete: &mut bool,
) -> Result<(), P2pError> {
    let hello = {
        let node = lock_node(&shared)?;
        with_nonce(node.peer_hello(), options.nonce_override)
    };
    let network_id = hello.network_id;
    let block_batch_limit = block_sync_batch_limit(network_id, limits);
    let limits = compressed_limits(&options.security, remote_address, limits);
    let session = PeerSession::new(hello, limits)?;
    let mut connection =
        PeerConnection::from_stream_with_policy(stream, session, options.address_policy)?;
    if let Some(cancellation) = options.cancellation {
        connection.set_cancellation(cancellation);
    }
    connection.send_hello()?;
    let remote_hello = expect_hello(connection.receive()?)?;
    *handshake_complete = true;
    let proof_peer = next_remote_proof_peer_id()?;
    let proof_cooldowns = uses_remote_proof_cooldowns(&*lock_node(&shared)?);
    let trusted_peer = options.security.is_trusted_peer(remote_address.ip())?;
    record_peer_hello_work(
        &shared,
        PeerDirection::Inbound,
        observation_address.clone(),
        &remote_hello,
    );
    record_peer_succeeded(
        &shared,
        PeerDirection::Inbound,
        observation_address.clone(),
        remote_hello,
    );

    let mut block_was_served = false;
    let mut template_requests = MiningTemplateRequests::default();
    let mut lock_vote_messages = 0_u32;
    loop {
        // Refresh sessions when the active chain crosses H in either direction.
        // An old binary then rejects the new greeting; an upgraded peer can
        // reconnect and continue historical synchronization under both rules.
        if lock_node(&shared)?.peer_hello().consensus_fingerprint != hello.consensus_fingerprint {
            return Err(PeerError::ConnectionClosed.into());
        }
        let received = if block_was_served {
            connection.receive_after_served_block()
        } else {
            connection.receive()
        };
        block_was_served = false;
        let message = match received {
            Ok(message) => message,
            Err(PeerError::ConnectionClosed) => return Ok(()),
            Err(error) => return Err(error.into()),
        };
        match message {
            PeerMessage::GetHeaders { locator, stop } => {
                let block_ids = {
                    let node = lock_node(&shared)?;
                    if locator.first() == Some(&header_inventory_marker()) {
                        node.header_inventory_after(&locator[1..], stop, block_batch_limit)
                    } else {
                        node.inventory_after(&locator, stop, block_batch_limit)
                    }
                };
                connection.send(PeerMessage::Inventory { block_ids })?;
            }
            PeerMessage::GetBlock { block_id } => {
                let canonical = match crate::canonical_read::read_shared(&shared, block_id) {
                    Err(NodeError::BlockProofPruned(id)) => {
                        // Not the requester's fault: close without a penalty.
                        return Err(P2pError::PrunedRequestedBlock(id));
                    }
                    result => result?,
                }
                .ok_or(P2pError::UnknownRequestedBlock(block_id))?;
                let block = decode_block(&canonical, network_id)?;
                if block.block_id() != block_id {
                    return Err(P2pError::WrongBlock {
                        requested: block_id,
                        actual: block.block_id(),
                    });
                }
                connection.send(PeerMessage::Block(block))?;
                block_was_served = true;
            }
            PeerMessage::GetMempool => {
                let txids = {
                    let node = lock_node(&shared)?;
                    node.mempool_entries().map(|entry| entry.txid).collect()
                };
                connection.send(PeerMessage::TransactionInventory { txids })?;
            }
            PeerMessage::GetTransaction { txid } => {
                let transaction = {
                    let node = lock_node(&shared)?;
                    node.mempool_entries()
                        .find(|entry| entry.txid == txid)
                        .map(|entry| entry.transaction.clone())
                }
                .ok_or(P2pError::UnknownRequestedTransaction(txid))?;
                if transaction.txid() != txid {
                    return Err(P2pError::WrongTransaction {
                        requested: txid,
                        actual: transaction.txid(),
                    });
                }
                connection.send(PeerMessage::Transaction(transaction))?;
            }
            PeerMessage::Transaction(transaction) => {
                let txid = transaction.txid();
                let admission = {
                    let mut node = lock_node(&shared)?;
                    node.submit_transaction(transaction)
                };
                match admission {
                    Ok(_) | Err(NodeError::DuplicateMempoolTransaction(_)) => {}
                    Err(
                        NodeError::MempoolTransactionLimit
                        | NodeError::MempoolByteLimit
                        | NodeError::MempoolCloseLimit,
                    ) => {}
                    Err(error) if error.client_error().status < 500 => {
                        let peer_fault = transaction_rejection_is_peer_fault(&error);
                        tracing::debug!(
                            txid = %hex::encode(txid),
                            %error,
                            peer_fault,
                            "rejected relayed transaction"
                        );
                        if peer_fault
                            && options.security.record_failure(
                                remote_address.ip(),
                                INVALID_TRANSACTION_PENALTY,
                                "intrinsically invalid transaction",
                            )?
                        {
                            return Err(P2pError::PeerTemporarilyBanned(remote_address.ip()));
                        }
                    }
                    Err(error) => return Err(error.into()),
                }
            }
            PeerMessage::GetMiningTemplate { payout } => {
                // The miner asks once per connection. More than a few requests
                // a second on one connection end it before the node lock is
                // taken; the peer's reputation is not charged. A local miner
                // and a trusted peer are not limited.
                if !mining_template_request_allowed(
                    trusted_peer,
                    remote_address.ip(),
                    &mut template_requests,
                    Instant::now(),
                ) {
                    return Err(P2pError::MiningTemplateRateLimited);
                }
                let template = {
                    let node = lock_node(&shared)?;
                    node.build_template(payout, unix_time_seconds()?)?
                };
                connection.send(PeerMessage::MiningTemplate(crate::peer::MiningTemplate {
                    challenge: template.challenge,
                    coinbase: template.coinbase,
                    transactions: template.transactions,
                }))?;
            }
            PeerMessage::SubmitBlock(block) => {
                let started = Instant::now();
                let block_id = block.block_id();
                let block_height = block.challenge.height;
                let accepted_at = unix_time_seconds()?;
                let acceptance_deadline =
                    checked_submit_deadline(started, SUBMIT_BLOCK_ACCEPTANCE_BUDGET)?;
                let response_deadline =
                    checked_submit_deadline(started, SUBMIT_BLOCK_SERVER_RESPONSE_BUDGET)?;
                let request = RemoteProofRequest::new(acceptance_deadline);
                let monitor = PeerSubmissionMonitor::start(&connection, request.clone())?;
                let peer_ip = remote_address.ip();
                let mut penalty = 0;
                let result = if proof_cooldowns && options.security.in_proof_cooldown(peer_ip)? {
                    // A block this node already has is still answered as
                    // known, so the sender does not back off for it.
                    if lock_node(&shared)?.contains_block(block_id) {
                        Err(NodeError::DuplicateBlock(block_id))
                    } else {
                        Err(NodeError::ProofVerificationQueueFull)
                    }
                } else {
                    // A local miner submits over loopback.
                    submit_shared_peer_block_from(
                        &shared,
                        block,
                        accepted_at,
                        proof_peer,
                        request,
                        trusted_peer || peer_ip.to_canonical().is_loopback(),
                        Some(BlockSender {
                            address: PeerReputationKey::from_ip(peer_ip).address(),
                            fetched: false,
                            trusted: trusted_peer || peer_ip.to_canonical().is_loopback(),
                        }),
                    )
                };
                if proof_cooldowns
                    && let Err(error) = &result
                    && starts_proof_cooldown(error)
                {
                    options.security.start_proof_cooldown(peer_ip)?;
                }
                // A peer whose own tip this node knows is invalid is not ahead
                // of it. A block it only relays does not say that of its tip.
                if block_id == remote_hello.tip
                    && match &result {
                        Err(NodeError::InvalidAncestor(_)) => true,
                        Err(
                            NodeError::CachedInvalidBlock(_)
                            | NodeError::WorkRecomputationMismatch(_),
                        ) => lock_node(&shared)?.marks_peer_on_invalid_chain(&block_id),
                        _ => false,
                    }
                {
                    lock_node(&shared)?.record_peer_on_invalid_chain(
                        PeerDirection::Inbound,
                        observation_address.clone(),
                        remote_hello.height,
                        remote_hello.tip,
                        observation_time(),
                    );
                }
                let status = match result {
                    Ok(_) => BlockSubmissionStatus::Accepted,
                    Err(NodeError::DuplicateBlock(_)) => BlockSubmissionStatus::AlreadyKnown,
                    Err(error @ NodeError::BelowLockFloor(_)) => {
                        // A peer that has not upgraded may follow this
                        // branch honestly: it is not charged, and its height
                        // is no sign that this node is behind.
                        tracing::info!(
                            block_id = %hex::encode(block_id),
                            height = block_height,
                            %error,
                            "ignored submitted block below the locked block"
                        );
                        lock_node(&shared)?.record_peer_below_lock_floor(
                            PeerDirection::Inbound,
                            observation_address.clone(),
                            remote_hello.tip,
                            observation_time(),
                        );
                        BlockSubmissionStatus::Rejected
                    }
                    Err(error @ NodeError::BelowPrunePoint(_)) => {
                        // A valid block on a fork deeper than this pruned
                        // node can follow; the sender did nothing wrong.
                        tracing::info!(
                            block_id = %hex::encode(block_id),
                            height = block_height,
                            %error,
                            "ignored submitted block below the prune point"
                        );
                        BlockSubmissionStatus::Rejected
                    }
                    Err(error @ NodeError::WorkCheckDeferred) => {
                        // It ran nothing, so an address can send these as
                        // fast as it likes: not worth a warning each.
                        penalty = deferred_block_penalty(&error, trusted_peer);
                        tracing::debug!(
                            block_id = %hex::encode(block_id),
                            height = block_height,
                            reason = error.client_error().code,
                            "deferred submitted block"
                        );
                        BlockSubmissionStatus::Busy
                    }
                    Err(error) if is_retryable_block_admission(&error) => {
                        penalty = deferred_block_penalty(&error, trusted_peer);
                        // The wire status cannot carry a reason, and peers
                        // report every retryable cause with the same deferred status.
                        tracing::warn!(
                            block_id = %hex::encode(block_id),
                            height = block_height,
                            reason = error.client_error().code,
                            %error,
                            elapsed_ms = started.elapsed().as_millis() as u64,
                            "deferred submitted block"
                        );
                        BlockSubmissionStatus::Busy
                    }
                    Err(error) if error.client_error().status < 500 => {
                        tracing::warn!(
                            block_id = %hex::encode(block_id),
                            height = block_height,
                            reason = error.client_error().code,
                            %error,
                            elapsed_ms = started.elapsed().as_millis() as u64,
                            "rejected submitted block"
                        );
                        penalty = submitted_block_penalty(&error, trusted_peer);
                        BlockSubmissionStatus::Rejected
                    }
                    Err(error) => return Err(error.into()),
                };
                drop(monitor);
                let sent = send_block_submission_result_before(
                    &shared,
                    &mut connection,
                    block_id,
                    status,
                    response_deadline,
                );
                penalize_submission_then(&options.security, peer_ip, penalty, sent)?;
            }
            PeerMessage::GetPeers { listen_port } => {
                let Some(discovery) = options.discovery.as_ref() else {
                    return Err(P2pError::UnexpectedMessage {
                        expected: "GetHeaders, GetBlock, GetMempool, GetTransaction, Transaction, GetMiningTemplate, or SubmitBlock",
                        actual: "GetPeers",
                    });
                };
                let advertised = SocketAddr::new(remote_address.ip(), listen_port);
                discovery.add_candidate(advertised)?;
                let addresses = discovery.gossip_addresses(advertised)?;
                connection.send(PeerMessage::Peers { addresses })?;
            }
            PeerMessage::GetLockVotes { best: peer_best } => {
                lock_vote_message_allowed(&mut lock_vote_messages, "GetLockVotes")?;
                // A node with locks off answers with nothing.
                let (best, votes) = {
                    let node = lock_node(&shared)?;
                    (node.best_lock(), node.lock_votes_for_peer(peer_best))
                };
                connection.send(PeerMessage::LockVotes { best, votes })?;
            }
            PeerMessage::LockVotes { votes, .. } => {
                lock_vote_message_allowed(&mut lock_vote_messages, "LockVotes")?;
                take_lock_votes(&shared, &votes)?;
            }
            other => {
                return Err(P2pError::UnexpectedMessage {
                    expected: "GetHeaders, GetBlock, GetMempool, GetTransaction, Transaction, GetMiningTemplate, SubmitBlock, or GetPeers",
                    actual: message_name(&other),
                });
            }
        }
    }
}

fn is_retryable_block_admission(error: &NodeError) -> bool {
    error.client_error().retryable
}

/// Whether a peer whose submitted block fails its proof or work check is held
/// off for a cooldown: on production networks, and wherever a work rule is
/// applied.
fn uses_remote_proof_cooldowns(node: &Node) -> bool {
    matches!(
        node.profile.proof,
        crate::ProofProfile::ProductionV3
            | crate::ProofProfile::ProductionV4
            | crate::ProofProfile::ProductionV4Direct
    ) || node.work_gate.is_some()
}

/// Whether a submitted block's outcome holds its sender's address off for a
/// cooldown: its proof failed, two independent engines agree its work does
/// not match, or its sender withdrew it while its work was being checked.
fn starts_proof_cooldown(error: &NodeError) -> bool {
    crate::is_remote_peer_proof_failure(error) || matches!(error, NodeError::WorkCheckWithdrawn)
}

/// The reputation cost of a submitted block that was deferred: nothing, unless
/// its sender withdrew it while its work was being checked. Operator-configured
/// and bootstrap peers are not charged for that either.
fn deferred_block_penalty(error: &NodeError, trusted_peer: bool) -> u16 {
    match error {
        NodeError::WorkCheckWithdrawn if !trusted_peer => WITHDRAWN_WORK_CHECK_PENALTY,
        _ => 0,
    }
}

/// Records the penalty for a submitted block's verdict, then returns whether
/// its reply was sent: a peer that closes its connection before the reply is
/// penalized all the same.
fn penalize_submission_then(
    security: &PeerSecurity,
    ip: IpAddr,
    penalty: u16,
    sent: Result<(), P2pError>,
) -> Result<(), P2pError> {
    if security.record_failure(ip, penalty, "rejected or withdrawn block")? {
        return Err(P2pError::PeerTemporarilyBanned(ip));
    }
    sent
}

/// The reputation cost of a submitted block that was rejected. A block on a
/// fork deeper than this pruned node can follow, a block at or below the
/// release checkpoint that is off its pinned chain (an old orphan an honest
/// peer may still hold), and a block whose work only one of this node's
/// engines found does not match (that engine may be the one at fault) cost
/// nothing; so do work-rule rejections from operator-configured and bootstrap
/// peers, which may still run an earlier release.
fn submitted_block_penalty(error: &NodeError, trusted_peer: bool) -> u16 {
    match error {
        NodeError::BelowPrunePoint(_) | NodeError::WorkMismatchUnconfirmed(_) => 0,
        NodeError::WorkCheckpointConflict {
            height,
            checkpoint_height,
            ..
        } if height <= checkpoint_height => 0,
        NodeError::WorkRecomputationMismatch(_)
        | NodeError::WorkCheckpointConflict { .. }
        | NodeError::InvalidAncestor(_)
        | NodeError::CachedInvalidBlock(_)
            if trusted_peer =>
        {
            0
        }
        _ => INVALID_BLOCK_PENALTY,
    }
}

/// Blame a relaying peer only for invalidity intrinsic to the transaction.
/// Missing/immature inputs, conflicts, fees, custody policy and aggregate
/// mempool limits can differ between honest nodes, especially during catch-up.
/// Unknown errors stay nonpunitive; malformed wire frames are handled separately.
fn transaction_rejection_is_peer_fault(error: &NodeError) -> bool {
    matches!(
        error,
        NodeError::Chain(
            ChainError::WrongNetwork
                | ChainError::UnsupportedTransactionVersion
                | ChainError::NoInputs
                | ChainError::NoOutputs
                | ChainError::ZeroValueOutput
                | ChainError::MalformedSignature
                | ChainError::InvalidSignature
                | ChainError::TransactionInputLimit
                | ChainError::TransactionOutputLimit
                | ChainError::SignatureLength
        ) | NodeError::Wire(
            WireError::WrongNetworkId { .. }
                | WireError::SizeLimit { .. }
                | WireError::CountLimit { .. }
                | WireError::SignatureLength { .. }
                | WireError::LengthOverflow
        )
    )
}

fn inbound_reputation_penalty(error: &P2pError, handshake_complete: bool) -> (u16, &'static str) {
    match error {
        P2pError::Peer(
            PeerError::PayloadTooLarge { .. }
            | PeerError::CountLimit { .. }
            | PeerError::PeerBudgetExceeded,
        ) => (RESOURCE_ABUSE_PENALTY, "peer resource limit violation"),
        // A peer with a larger valid session budget may relay more
        // protocol-sized blocks than ours accepts. Closing the session already
        // bounds the cost, and the next session resumes after the accepted
        // prefix. Oversized frames and message floods remain abuse above.
        P2pError::Peer(PeerError::Cancelled | PeerError::PeerByteBudgetReached)
        | P2pError::PeerTemporarilyBanned(_) => (0, "no peer fault"),
        P2pError::Peer(
            PeerError::ConnectionClosed
            | PeerError::TotalTimeout
            | PeerError::IdleTimeout
            | PeerError::SubmitBlockResponseTimeout
            | PeerError::BlockValidationWaitTimeout
            | PeerError::Io(_),
        ) => {
            // Stock clients send their hello immediately after connecting, but
            // may pause between later requests while their node validates a
            // block or waits for its node lock. Such slowness is bounded by
            // the session timeouts and per-IP limits, not evidence of abuse.
            if handshake_complete {
                (0, "no peer fault")
            } else {
                (TRANSIENT_FAILURE_PENALTY, "inbound transport churn")
            }
        }
        P2pError::Peer(_) | P2pError::UnexpectedMessage { .. } => {
            (PROTOCOL_VIOLATION_PENALTY, "peer protocol violation")
        }
        P2pError::UnknownRequestedBlock(_) | P2pError::UnknownRequestedTransaction(_) => {
            (UNKNOWN_REQUEST_PENALTY, "peer requested unknown data")
        }
        _ => (0, "no peer fault"),
    }
}

fn outbound_reputation_penalty(error: &P2pError) -> (u16, &'static str) {
    match error {
        P2pError::Peer(
            PeerError::PayloadTooLarge { .. }
            | PeerError::CountLimit { .. }
            | PeerError::PeerBudgetExceeded
            | PeerError::PeerByteBudgetReached,
        ) => (RESOURCE_ABUSE_PENALTY, "remote resource limit violation"),
        P2pError::Peer(
            PeerError::ConnectionClosed
            | PeerError::TotalTimeout
            | PeerError::IdleTimeout
            | PeerError::SubmitBlockResponseTimeout
            | PeerError::BlockValidationWaitTimeout
            | PeerError::Cancelled
            | PeerError::Io(_),
        )
        | P2pError::RejectedBlockSubmission(_)
        | P2pError::BusyBlockSubmission(_) => (0, "no remote peer fault"),
        // A peer that has not upgraded may still follow a branch this node
        // rejects; it is not at fault for offering it.
        P2pError::KnownInvalidInventory(_) => (0, "peer follows a known-invalid branch"),
        P2pError::BelowLockFloorInventory(_) | P2pError::Node(NodeError::BelowLockFloor(_)) => {
            (0, "peer follows a branch below the locked block")
        }
        P2pError::Peer(_)
        | P2pError::UnexpectedMessage { .. }
        | P2pError::WrongBlock { .. }
        | P2pError::WrongTransaction { .. }
        | P2pError::WrongBlockSubmission { .. }
        | P2pError::NonContiguousInventory { .. }
        | P2pError::UnexpectedMiningTemplate
        | P2pError::UnexpectedMiningPayout => {
            (PROTOCOL_VIOLATION_PENALTY, "remote peer protocol violation")
        }
        _ => (0, "no remote peer fault"),
    }
}

/// Lock-vote messages taken on one connection; a sync session sends two.
/// Votes that fail their check cost a peer nothing, so their number is
/// bounded instead.
const MAX_LOCK_VOTE_MESSAGES_PER_CONNECTION: u32 = 4;

/// Counts a lock-vote message on a connection; an error once it is over
/// the limit.
fn lock_vote_message_allowed(taken: &mut u32, actual: &'static str) -> Result<(), P2pError> {
    *taken += 1;
    if *taken > MAX_LOCK_VOTE_MESSAGES_PER_CONNECTION {
        return Err(P2pError::UnexpectedMessage {
            expected: "no more lock-vote messages on this connection",
            actual,
        });
    }
    Ok(())
}

/// Hands a peer's lock votes to the node. Votes that fail their check are
/// not held against the peer: a node under another signer list sends them
/// honestly. Nor is this node's own trouble following a lock.
fn take_lock_votes(shared: &Arc<Mutex<Node>>, votes: &[LockVote]) -> Result<(), P2pError> {
    match lock_node(shared)?.submit_lock_votes(votes) {
        Ok(_) | Err(NodeError::BlockLocksOff) => {}
        Err(error) => tracing::warn!(%error, "a lock from a peer could not be followed yet"),
    }
    Ok(())
}

/// Trades lock votes with a peer that exchanges them: takes those this
/// node can still use, then sends those the peer can. Nothing is sent while
/// this node's locks are off.
fn exchange_lock_votes(
    shared: &Arc<Mutex<Node>>,
    connection: &mut PeerConnection,
) -> Result<(), P2pError> {
    let best = {
        let node = lock_node(shared)?;
        if !node.block_locks_on() {
            return Ok(());
        }
        node.best_lock()
    };
    connection.send(PeerMessage::GetLockVotes { best })?;
    let (peer_best, votes) = expect_lock_votes(connection.receive()?)?;
    take_lock_votes(shared, &votes)?;
    let (best, votes) = {
        let node = lock_node(shared)?;
        (node.best_lock(), node.lock_votes_for_peer(peer_best))
    };
    if !votes.is_empty() {
        connection.send(PeerMessage::LockVotes { best, votes })?;
    }
    Ok(())
}

/// Mining-template requests answered on one connection within one second.
const MINING_TEMPLATE_REQUESTS_PER_SECOND: u32 = 2;

/// Counts one connection's mining-template requests in one-second windows.
#[derive(Debug, Default)]
struct MiningTemplateRequests {
    window_started: Option<Instant>,
    in_window: u32,
}

impl MiningTemplateRequests {
    /// Records a request at `now`; false when it is over the limit.
    fn allow(&mut self, now: Instant) -> bool {
        match self.window_started {
            Some(started) if now.saturating_duration_since(started) < Duration::from_secs(1) => {
                self.in_window = self.in_window.saturating_add(1);
                self.in_window <= MINING_TEMPLATE_REQUESTS_PER_SECOND
            }
            _ => {
                self.window_started = Some(now);
                self.in_window = 1;
                true
            }
        }
    }
}

/// Whether a mining-template request on this connection is answered. A
/// trusted peer and a miner on this machine are not limited.
fn mining_template_request_allowed(
    trusted_peer: bool,
    remote: IpAddr,
    requests: &mut MiningTemplateRequests,
    now: Instant,
) -> bool {
    trusted_peer || remote.to_canonical().is_loopback() || requests.allow(now)
}

fn checked_submit_deadline(start: Instant, budget: Duration) -> Result<Instant, P2pError> {
    start
        .checked_add(budget)
        .ok_or(P2pError::SubmitBlockDeadlineOverflow)
}

fn send_block_submission_result_before(
    shared: &Arc<Mutex<Node>>,
    connection: &mut PeerConnection,
    block_id: [u8; 32],
    status: BlockSubmissionStatus,
    deadline: Instant,
) -> Result<(), P2pError> {
    let peer = lock_node_before(shared, deadline)?.peer_hello();
    connection.send_before(
        PeerMessage::BlockSubmissionResult(BlockSubmissionResult {
            block_id,
            status,
            peer_height: peer.height,
            peer_tip: peer.tip,
        }),
        deadline,
    )?;
    Ok(())
}

/// Watches the otherwise idle inbound half of a request/response session while
/// block admission is waiting. Any EOF, socket error, or pipelined input ends
/// the current submission: honest peers wait for `BlockSubmissionResult`, and
/// treating unexpected input as cancellation prevents unread bytes from
/// masking a FIN behind them.
struct PeerSubmissionMonitor {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl PeerSubmissionMonitor {
    fn local_validation(
        cancellation: Option<Arc<AtomicBool>>,
        request: RemoteProofRequest,
    ) -> Result<Self, P2pError> {
        let stop = Arc::new(AtomicBool::new(false));
        let thread = if let Some(cancellation) = cancellation {
            let watcher_stop = Arc::clone(&stop);
            Some(
                thread::Builder::new()
                    .name("cmfd-pull-validation-monitor".to_owned())
                    .spawn(move || {
                        while !watcher_stop.load(Ordering::Acquire) {
                            if cancellation.load(Ordering::Acquire) {
                                request.stop();
                                break;
                            }
                            if Instant::now() >= request.deadline() {
                                request.expire();
                                break;
                            }
                            thread::sleep(PEER_DISCONNECT_POLL_INTERVAL);
                        }
                    })
                    .map_err(P2pError::ListenerIo)?,
            )
        } else {
            None
        };
        Ok(Self { stop, thread })
    }

    fn start(connection: &PeerConnection, request: RemoteProofRequest) -> Result<Self, P2pError> {
        let stream = connection.try_clone_stream()?;
        stream
            .set_read_timeout(Some(PEER_DISCONNECT_POLL_INTERVAL))
            .map_err(P2pError::ListenerIo)?;
        let stop = Arc::new(AtomicBool::new(false));
        let watcher_request = request.clone();
        let watcher_stop = Arc::clone(&stop);
        let thread = thread::Builder::new()
            .name("cmfd-peer-submit-monitor".to_owned())
            .spawn(move || {
                let mut byte = [0_u8; 1];
                while !watcher_stop.load(Ordering::Acquire) {
                    if Instant::now() >= watcher_request.deadline() {
                        watcher_request.expire();
                        break;
                    }
                    match stream.peek(&mut byte) {
                        Ok(_) => {
                            watcher_request.cancel();
                            break;
                        }
                        Err(error)
                            if matches!(
                                error.kind(),
                                io::ErrorKind::WouldBlock
                                    | io::ErrorKind::TimedOut
                                    | io::ErrorKind::Interrupted
                            ) => {}
                        Err(_) => {
                            watcher_request.cancel();
                            break;
                        }
                    }
                }
            })
            .map_err(P2pError::ListenerIo)?;
        Ok(Self {
            stop,
            thread: Some(thread),
        })
    }
}

impl Drop for PeerSubmissionMonitor {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn next_remote_proof_peer_id() -> Result<RemoteProofPeerId, P2pError> {
    let value = NEXT_REMOTE_PROOF_PEER_ID
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
            current.checked_add(1)
        })
        .map_err(|_| P2pError::PeerAdmissionIdentityExhausted)?;
    RemoteProofPeerId::new(value).ok_or(P2pError::PeerAdmissionIdentityExhausted)
}

fn observed_address(direction: PeerDirection, address: SocketAddr) -> String {
    match direction {
        PeerDirection::Inbound => address.ip().to_string(),
        PeerDirection::Outbound => address.to_string(),
    }
}

fn observation_time() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn record_peer_started(shared: &Arc<Mutex<Node>>, direction: PeerDirection, address: String) {
    if let Ok(mut node) = shared.lock() {
        node.record_peer_started(direction, address, observation_time());
    }
}

fn record_peer_succeeded(
    shared: &Arc<Mutex<Node>>,
    direction: PeerDirection,
    address: String,
    remote_hello: PeerHello,
) {
    if let Ok(mut node) = shared.lock() {
        node.record_peer_succeeded(
            direction,
            address,
            remote_hello.height,
            remote_hello.tip,
            observation_time(),
        );
    }
}

/// Notes the work a peer's hello stated for its tip, as soon as it is heard:
/// what the peer said then is no longer news when the session ends.
fn record_peer_hello_work(
    shared: &Arc<Mutex<Node>>,
    direction: PeerDirection,
    address: String,
    remote_hello: &PeerHello,
) {
    if let Ok(mut node) = shared.lock() {
        node.record_peer_work(
            direction,
            address,
            remote_hello.cumulative_work,
            remote_hello.tip,
            observation_time(),
        );
    }
}

fn record_peer_ended(
    shared: &Arc<Mutex<Node>>,
    direction: PeerDirection,
    address: String,
    failed: bool,
) {
    if let Ok(mut node) = shared.lock() {
        node.record_peer_ended(direction, address, failed, observation_time());
    }
}

/// A stoppable inbound listener. Malformed peer sessions are isolated to their
/// connection; listener failures remain visible through `stop`.
pub struct InboundPeerHandle {
    stop: Arc<AtomicBool>,
    active_sockets: Arc<ActiveSocketRegistry>,
    security: Arc<PeerSecurity>,
    local_address: SocketAddr,
    thread: Option<JoinHandle<Result<(), P2pError>>>,
}

impl InboundPeerHandle {
    pub fn local_address(&self) -> SocketAddr {
        self.local_address
    }

    pub fn is_finished(&self) -> bool {
        self.thread.as_ref().is_some_and(JoinHandle::is_finished)
    }

    pub fn peer_is_temporarily_banned(&self, ip: IpAddr) -> Result<bool, P2pError> {
        self.security.is_banned(ip)
    }

    pub fn stop(mut self) -> Result<(), P2pError> {
        self.stop.store(true, Ordering::Release);
        let socket_result = self.active_sockets.stop();
        let join_result = join_service_thread(self.thread.take());
        socket_result?;
        join_result
    }
}

impl Drop for InboundPeerHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = self.active_sockets.stop();
    }
}

pub fn spawn_inbound_listener(
    shared: Arc<Mutex<Node>>,
    listener: TcpListener,
    limits: PeerLimits,
) -> Result<InboundPeerHandle, P2pError> {
    spawn_inbound_listener_inner(shared, listener, limits, None)
}

pub fn spawn_inbound_listener_with_policy(
    shared: Arc<Mutex<Node>>,
    listener: TcpListener,
    limits: PeerLimits,
    address_policy: PeerAddressPolicy,
) -> Result<InboundPeerHandle, P2pError> {
    spawn_inbound_listener_inner_with_policy(shared, listener, limits, address_policy, None, None)
}

pub fn spawn_inbound_listener_with_discovery(
    shared: Arc<Mutex<Node>>,
    listener: TcpListener,
    limits: PeerLimits,
    address_policy: PeerAddressPolicy,
    discovery: Arc<PeerDiscovery>,
) -> Result<InboundPeerHandle, P2pError> {
    spawn_inbound_listener_inner_with_policy(
        shared,
        listener,
        limits,
        address_policy,
        None,
        Some(discovery),
    )
}

fn spawn_inbound_listener_inner(
    shared: Arc<Mutex<Node>>,
    listener: TcpListener,
    limits: PeerLimits,
    nonce_override: Option<[u8; 32]>,
) -> Result<InboundPeerHandle, P2pError> {
    spawn_inbound_listener_inner_with_policy(
        shared,
        listener,
        limits,
        PeerAddressPolicy::PrivateOnly,
        nonce_override,
        None,
    )
}

fn spawn_inbound_listener_inner_with_policy(
    shared: Arc<Mutex<Node>>,
    listener: TcpListener,
    limits: PeerLimits,
    address_policy: PeerAddressPolicy,
    nonce_override: Option<[u8; 32]>,
    discovery: Option<Arc<PeerDiscovery>>,
) -> Result<InboundPeerHandle, P2pError> {
    limits.validate()?;
    let local_address = listener.local_addr().map_err(P2pError::ListenerIo)?;
    StaticPeerConfig {
        listen_address: local_address,
        peers: Vec::new(),
        limits,
        address_policy,
    }
    .validate()?;
    listener
        .set_nonblocking(true)
        .map_err(P2pError::ListenerIo)?;

    let stop = Arc::new(AtomicBool::new(false));
    let active_sockets = Arc::new(ActiveSocketRegistry::default());
    let security = discovery.as_ref().map_or_else(
        || Arc::new(PeerSecurity::default()),
        |discovery| Arc::clone(&discovery.security),
    );
    register_peer_security(&shared, &security)?;
    let thread_stop = Arc::clone(&stop);
    let thread_active_sockets = Arc::clone(&active_sockets);
    let options = InboundPeerOptions {
        address_policy,
        nonce_override,
        cancellation: Some(Arc::clone(&thread_stop)),
        discovery,
        security: Arc::clone(&security),
    };
    let thread = thread::Builder::new()
        .name("cmfd-peer-listener".to_owned())
        .spawn(move || {
            listener_loop(
                shared,
                || listener.accept(),
                limits,
                thread_stop,
                thread_active_sockets,
                options,
            )
        })
        .map_err(P2pError::ListenerIo)?;
    Ok(InboundPeerHandle {
        stop,
        active_sockets,
        security,
        local_address,
        thread: Some(thread),
    })
}

fn listener_loop(
    shared: Arc<Mutex<Node>>,
    mut accept: impl FnMut() -> io::Result<(TcpStream, SocketAddr)>,
    limits: PeerLimits,
    stop: Arc<AtomicBool>,
    active_sockets: Arc<ActiveSocketRegistry>,
    options: InboundPeerOptions,
) -> Result<(), P2pError> {
    let active = Arc::new(AtomicUsize::new(0));
    let mut workers: Vec<JoinHandle<()>> = Vec::new();

    while !stop.load(Ordering::Acquire) {
        match accept() {
            Ok((stream, remote_address)) => {
                // Accepted sockets can inherit the listener's nonblocking mode
                // on some platforms. PeerConnection supplies its own bounded
                // blocking read/write deadlines.
                if stream.set_nonblocking(false).is_err() {
                    let _ = stream.shutdown(Shutdown::Both);
                    continue;
                }
                reap_workers(&mut workers);
                let admission = match options.security.reserve_inbound(remote_address.ip())? {
                    PeerAdmission::Accepted(guard) => guard,
                    PeerAdmission::Rejected(reason) => {
                        tracing::debug!(peer = %remote_address, ?reason, "rejected inbound peer admission");
                        let _ = stream.shutdown(Shutdown::Both);
                        continue;
                    }
                };
                if !reserve_connection(&active, limits.max_peers) {
                    tracing::debug!(peer = %remote_address, "rejected inbound peer: connection capacity reached");
                    let _ = stream.shutdown(Shutdown::Both);
                    continue;
                }
                let shutdown_stream = match stream.try_clone() {
                    Ok(stream) => stream,
                    Err(_) => {
                        active.fetch_sub(1, Ordering::AcqRel);
                        let _ = stream.shutdown(Shutdown::Both);
                        continue;
                    }
                };
                let socket_guard = match active_sockets.register(shutdown_stream) {
                    Ok(guard) => guard,
                    Err(P2pError::ServiceStopping) => {
                        active.fetch_sub(1, Ordering::AcqRel);
                        let _ = stream.shutdown(Shutdown::Both);
                        continue;
                    }
                    Err(error) => {
                        active.fetch_sub(1, Ordering::AcqRel);
                        let _ = stream.shutdown(Shutdown::Both);
                        return Err(error);
                    }
                };
                let worker_node = Arc::clone(&shared);
                let worker_active = Arc::clone(&active);
                let worker_stop = Arc::clone(&stop);
                let worker_options = options.clone();
                workers.push(thread::spawn(move || {
                    let _admission = admission;
                    let _guard = ActiveConnectionGuard {
                        active: worker_active,
                        _socket: socket_guard,
                    };
                    if worker_stop.load(Ordering::Acquire) {
                        let _ = stream.shutdown(Shutdown::Both);
                        return;
                    }
                    // A malformed or incompatible peer closes only its own
                    // connection; it must not stop the listener. The error is
                    // already logged via tracing inside
                    // respond_to_peer_inner_with_policy.
                    let _ = respond_to_peer_inner_with_options(
                        worker_node,
                        stream,
                        limits,
                        worker_options,
                    );
                }));
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(LISTENER_POLL_INTERVAL);
            }
            Err(error) => thread::sleep(crate::accept_retry_pause(&error)),
        }
    }

    for worker in workers {
        let _ = worker.join();
    }
    Ok(())
}

fn reserve_connection(active: &AtomicUsize, max: usize) -> bool {
    let mut current = active.load(Ordering::Acquire);
    loop {
        if current >= max {
            return false;
        }
        match active.compare_exchange_weak(
            current,
            current + 1,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => return true,
            Err(actual) => current = actual,
        }
    }
}

struct ActiveConnectionGuard {
    active: Arc<AtomicUsize>,
    _socket: ActiveSocketGuard,
}

impl Drop for ActiveConnectionGuard {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::AcqRel);
    }
}

#[derive(Default)]
struct ActiveSocketRegistry {
    stopping: Arc<AtomicBool>,
    next_id: AtomicU64,
    sockets: Mutex<HashMap<u64, TcpStream>>,
}

impl ActiveSocketRegistry {
    fn register(self: &Arc<Self>, stream: TcpStream) -> Result<ActiveSocketGuard, P2pError> {
        let mut sockets = self
            .sockets
            .lock()
            .map_err(|_| P2pError::PoisonedActiveSockets)?;
        if self.stopping.load(Ordering::Acquire) {
            let _ = stream.shutdown(Shutdown::Both);
            return Err(P2pError::ServiceStopping);
        }
        let id = self.next_id.fetch_add(1, Ordering::AcqRel);
        sockets.insert(id, stream);
        Ok(ActiveSocketGuard {
            registry: Arc::clone(self),
            id,
        })
    }

    fn stop(&self) -> Result<(), P2pError> {
        self.stopping.store(true, Ordering::Release);
        let sockets = self
            .sockets
            .lock()
            .map_err(|_| P2pError::PoisonedActiveSockets)?;
        for stream in sockets.values() {
            let _ = stream.shutdown(Shutdown::Both);
        }
        Ok(())
    }
}

struct ActiveSocketGuard {
    registry: Arc<ActiveSocketRegistry>,
    id: u64,
}

impl Drop for ActiveSocketGuard {
    fn drop(&mut self) {
        if let Ok(mut sockets) = self.registry.sockets.lock() {
            sockets.remove(&self.id);
        }
    }
}

fn reap_workers(workers: &mut Vec<JoinHandle<()>>) {
    let mut index = 0;
    while index < workers.len() {
        if workers[index].is_finished() {
            let worker = workers.swap_remove(index);
            let _ = worker.join();
        } else {
            index += 1;
        }
    }
}

/// Stoppable, bounded round-robin static-peer synchronization. Each interval
/// pulls from every configured peer and then offers locally active blocks that
/// follow that peer's tip. Failures never suppress later peers or later rounds.
pub struct StaticPeerPollHandle {
    stop: Arc<(Mutex<bool>, Condvar)>,
    active_sockets: Arc<ActiveSocketRegistry>,
    thread: Option<JoinHandle<()>>,
    announcer: Option<JoinHandle<()>>,
}

struct PeerPollOptions {
    nonce_override: Option<[u8; 32]>,
    discovery: Option<Arc<PeerDiscovery>>,
    security: Arc<PeerSecurity>,
    relay_backoff: Arc<RelayBackoff>,
}

#[derive(Debug, Clone, Copy)]
struct RelayBackoffEntry {
    block_id: [u8; 32],
    repeats: u32,
    until: Option<Instant>,
}

/// Outbound relay back-off for peers that repeatedly defer the same block.
/// Pulling from such a peer is unaffected; only re-offering is delayed.
#[derive(Debug, Default)]
struct RelayBackoff {
    entries: Mutex<HashMap<SocketAddr, RelayBackoffEntry>>,
}

impl RelayBackoff {
    fn allows(&self, peer: SocketAddr, now: Instant) -> bool {
        self.entries.lock().map_or(true, |entries| {
            entries
                .get(&peer)
                .and_then(|entry| entry.until)
                .is_none_or(|until| until <= now)
        })
    }

    fn record(&self, peer: SocketAddr, result: &Result<RelayReport, P2pError>, now: Instant) {
        let Ok(mut entries) = self.entries.lock() else {
            return;
        };
        match result {
            Ok(_) => {
                entries.remove(&peer);
            }
            Err(P2pError::BusyBlockSubmission(block_id)) => {
                let entry = entries.entry(peer).or_insert(RelayBackoffEntry {
                    block_id: *block_id,
                    repeats: 0,
                    until: None,
                });
                if entry.block_id != *block_id {
                    *entry = RelayBackoffEntry {
                        block_id: *block_id,
                        repeats: 0,
                        until: None,
                    };
                }
                entry.repeats = entry.repeats.saturating_add(1);
                if entry.repeats >= RELAY_BUSY_REPEATS_BEFORE_BACKOFF {
                    let doublings = (entry.repeats - RELAY_BUSY_REPEATS_BEFORE_BACKOFF).min(5);
                    let backoff = RELAY_BUSY_BACKOFF_BASE
                        .saturating_mul(1 << doublings)
                        .min(RELAY_BUSY_BACKOFF_MAX);
                    entry.until = now.checked_add(backoff);
                }
            }
            Err(_) => {}
        }
        if entries.len() > MAX_DISCOVERED_PEERS * 4 {
            entries.retain(|_, entry| entry.until.is_some_and(|until| until > now));
        }
    }
}

impl StaticPeerPollHandle {
    pub fn is_finished(&self) -> bool {
        self.thread.as_ref().is_some_and(JoinHandle::is_finished)
    }

    pub fn stop(mut self) -> Result<(), P2pError> {
        let signal_result = signal_poll_stop(&self.stop);
        let socket_result = self.active_sockets.stop();
        let join_result = self
            .thread
            .take()
            .ok_or(P2pError::ThreadPanicked)?
            .join()
            .map_err(|_| P2pError::ThreadPanicked);
        let announcer_result = match self.announcer.take() {
            Some(announcer) => announcer.join().map_err(|_| P2pError::ThreadPanicked),
            None => Ok(()),
        };
        signal_result?;
        socket_result?;
        join_result?;
        announcer_result
    }
}

impl Drop for StaticPeerPollHandle {
    fn drop(&mut self) {
        if let Ok(mut stopped) = self.stop.0.lock() {
            *stopped = true;
            self.stop.1.notify_all();
        }
        let _ = self.active_sockets.stop();
    }
}

pub fn spawn_static_peer_polling(
    shared: Arc<Mutex<Node>>,
    config: StaticPeerConfig,
    poll_interval: Duration,
) -> Result<StaticPeerPollHandle, P2pError> {
    spawn_static_peer_polling_inner(shared, config, poll_interval, None)
}

pub fn spawn_peer_polling_with_discovery(
    shared: Arc<Mutex<Node>>,
    config: StaticPeerConfig,
    poll_interval: Duration,
    discovery: Arc<PeerDiscovery>,
) -> Result<StaticPeerPollHandle, P2pError> {
    spawn_peer_polling_inner(shared, config, poll_interval, None, Some(discovery))
}

fn spawn_static_peer_polling_inner(
    shared: Arc<Mutex<Node>>,
    config: StaticPeerConfig,
    poll_interval: Duration,
    nonce_override: Option<[u8; 32]>,
) -> Result<StaticPeerPollHandle, P2pError> {
    spawn_peer_polling_inner(shared, config, poll_interval, nonce_override, None)
}

fn spawn_peer_polling_inner(
    shared: Arc<Mutex<Node>>,
    config: StaticPeerConfig,
    poll_interval: Duration,
    nonce_override: Option<[u8; 32]>,
    discovery: Option<Arc<PeerDiscovery>>,
) -> Result<StaticPeerPollHandle, P2pError> {
    config.validate()?;
    if poll_interval.is_zero() {
        return Err(P2pError::ZeroPollInterval);
    }
    let security = discovery.as_ref().map_or_else(
        || Arc::new(PeerSecurity::default()),
        |discovery| Arc::clone(&discovery.security),
    );
    security.register_static_peers(&config.peers)?;
    register_peer_security(&shared, &security)?;
    let stop = Arc::new((Mutex::new(false), Condvar::new()));
    let active_sockets = Arc::new(ActiveSocketRegistry::default());
    let thread_stop = Arc::clone(&stop);
    let thread_active_sockets = Arc::clone(&active_sockets);
    let relay_backoff = Arc::new(RelayBackoff::default());
    let announcer = TipAnnouncer {
        shared: Arc::clone(&shared),
        config: config.clone(),
        stop: Arc::clone(&stop),
        active_sockets: Arc::clone(&active_sockets),
        nonce_override,
        discovery: discovery.clone(),
        security: Arc::clone(&security),
        relay_backoff: Arc::clone(&relay_backoff),
        in_flight: Arc::new(Mutex::new(HashSet::new())),
    };
    let announcer = thread::Builder::new()
        .name("cmfd-tip-announce".to_owned())
        .spawn(move || tip_announce_loop(announcer))
        .map_err(P2pError::ListenerIo)?;
    let options = PeerPollOptions {
        nonce_override,
        discovery,
        security,
        relay_backoff,
    };
    let thread = thread::Builder::new()
        .name("cmfd-static-peer-poll".to_owned())
        .spawn(move || {
            static_peer_poll_loop(
                shared,
                config,
                poll_interval,
                thread_stop,
                thread_active_sockets,
                options,
            )
        })
        .map_err(P2pError::ListenerIo);
    let thread = match thread {
        Ok(thread) => thread,
        Err(error) => {
            let _ = signal_poll_stop(&stop);
            let _ = announcer.join();
            return Err(error);
        }
    };
    Ok(StaticPeerPollHandle {
        stop,
        active_sockets,
        thread: Some(thread),
        announcer: Some(announcer),
    })
}

#[derive(Clone)]
struct TipAnnouncer {
    shared: Arc<Mutex<Node>>,
    config: StaticPeerConfig,
    stop: Arc<(Mutex<bool>, Condvar)>,
    active_sockets: Arc<ActiveSocketRegistry>,
    nonce_override: Option<[u8; 32]>,
    discovery: Option<Arc<PeerDiscovery>>,
    security: Arc<PeerSecurity>,
    relay_backoff: Arc<RelayBackoff>,
    in_flight: Arc<Mutex<HashSet<SocketAddr>>>,
}

impl TipAnnouncer {
    /// The active tip, whether it is recent enough to be news worth pushing,
    /// and the count of lock votes newly kept; `None` when the node lock is
    /// busy.
    fn observe_tip(&self) -> Option<([u8; 32], bool, u64)> {
        let node = self.shared.try_lock().ok()?;
        let fresh = unix_time_seconds().is_ok_and(|now| {
            now.saturating_sub(node.state.median_time_past()) <= TIP_ANNOUNCE_MAX_MEDIAN_AGE_SECONDS
        });
        Some((node.state.tip(), fresh, node.lock_votes_kept()))
    }

    fn targets(&self) -> Vec<SocketAddr> {
        let mut targets = self.config.peers.clone();
        if let Some(discovery) = self.discovery.as_ref() {
            match discovery.announce_targets(MAX_TIP_ANNOUNCE_TARGETS) {
                Ok(dynamic) => {
                    for address in dynamic {
                        if !targets.contains(&address) {
                            targets.push(address);
                        }
                    }
                }
                Err(error) => tracing::warn!(%error, "tip announce target selection failed"),
            }
        }
        targets.retain(|peer| matches!(self.security.is_banned(peer.ip()), Ok(false)));
        targets
    }

    fn claim(&self, peer: SocketAddr) -> bool {
        self.in_flight
            .lock()
            .is_ok_and(|mut in_flight| in_flight.insert(peer))
    }

    fn release(&self, peer: SocketAddr) {
        if let Ok(mut in_flight) = self.in_flight.lock() {
            in_flight.remove(&peer);
        }
    }

    /// Relays through the ordinary bounded relay path, so every limit, cursor
    /// and validation rule is unchanged. Repeats only if the tip moved, or a
    /// lock vote was newly kept, while the previous relay was in flight.
    fn announce(&self, peer: SocketAddr) {
        for _ in 0..MAX_TIP_ANNOUNCE_REPEATS {
            if poll_stopped(&self.stop) || !matches!(self.security.is_banned(peer.ip()), Ok(false))
            {
                break;
            }
            if !self.relay_backoff.allows(peer, Instant::now()) {
                break;
            }
            let news = |node: &Node| (node.state.tip(), node.lock_votes_kept());
            let Ok(started) = lock_node(&self.shared).map(|node| news(&node)) else {
                break;
            };
            let limits = compressed_limits(&self.security, peer, self.config.limits);
            let result = relay_blocks_to_peer_once_inner_with_policy(
                Arc::clone(&self.shared),
                peer,
                limits,
                self.config.address_policy,
                self.nonce_override,
                Some(&self.active_sockets),
            );
            record_compressed_outcome(&self.security, peer, limits, &result);
            self.relay_backoff.record(peer, &result, Instant::now());
            if let Err(error) = &result {
                let (penalty, reason) = outbound_reputation_penalty(error);
                if let Err(reputation_error) =
                    self.security.record_failure(peer.ip(), penalty, reason)
                {
                    tracing::warn!(%reputation_error, %peer, "failed to update outbound peer reputation");
                }
                break;
            }
            if lock_node(&self.shared).map_or(true, |node| news(&node) == started) {
                break;
            }
        }
        self.release(peer);
    }
}

fn tip_announce_loop(announcer: TipAnnouncer) {
    let mut announced: Option<[u8; 32]> = None;
    let mut announced_votes: Option<u64> = None;
    let mut workers = Vec::new();
    loop {
        {
            let (mutex, wake) = &*announcer.stop;
            let Ok(stopped) = mutex.lock() else {
                break;
            };
            match wake.wait_timeout_while(stopped, TIP_ANNOUNCE_CHECK_INTERVAL, |value| !*value) {
                Ok((stopped, _)) if !*stopped => {}
                _ => break,
            }
        }
        reap_workers(&mut workers);
        let Some((tip, fresh, votes_kept)) = announcer.observe_tip() else {
            continue;
        };
        // The tip present at startup is not news; ordinary polling covers it.
        let new_tip = announced
            .replace(tip)
            .is_some_and(|previous| previous != tip)
            && fresh;
        // A lock vote this node newly kept goes to its configured peers at
        // once: for a signer's node the other signers' nodes are among them.
        // Other peers get it at their next ordinary exchange.
        let new_votes = announced_votes
            .replace(votes_kept)
            .is_some_and(|previous| previous != votes_kept);
        if !(new_tip || new_votes) {
            continue;
        }
        for peer in announcer.targets() {
            let static_peer = announcer.config.peers.contains(&peer);
            if !(new_tip || static_peer) {
                // Targets are ordered static peers first.
                break;
            }
            if !tip_announce_slot_available(static_peer, workers.len()) {
                // Targets are ordered static peers first, so nothing behind
                // this dynamic peer is entitled to a slot either.
                break;
            }
            if !announcer.claim(peer) {
                continue;
            }
            let worker = announcer.clone();
            match thread::Builder::new()
                .name("cmfd-tip-announce-peer".to_owned())
                .spawn(move || worker.announce(peer))
            {
                Ok(handle) => workers.push(handle),
                Err(error) => {
                    announcer.release(peer);
                    tracing::warn!(%error, %peer, "failed to start tip announcement");
                }
            }
        }
    }
    for worker in workers {
        let _ = worker.join();
    }
}

#[derive(Clone, Copy)]
struct CatchupCandidate {
    address: SocketAddr,
    remote_hello: PeerHello,
    remaining_sessions: usize,
    /// Blocks accepted per second in this peer's most recent session.
    rate: f64,
}

struct CatchupRound {
    pending: VecDeque<CatchupCandidate>,
    started_at: Instant,
    start_budget: Duration,
    reserved_sessions: usize,
}

/// Blocks accepted per second by one sync session; zero for a failed one.
fn sync_session_rate(result: &Result<SyncReport, P2pError>, elapsed: Duration) -> f64 {
    result.as_ref().map_or(0.0, |report| {
        report.accepted_blocks as f64 / elapsed.as_secs_f64().max(0.001)
    })
}

fn catchup_start_budget(ordinary_pass: Duration) -> Duration {
    ordinary_pass
        .saturating_mul(CATCHUP_EXTRA_TIME_PER_ORDINARY_PASS)
        .clamp(
            CATCHUP_EXTRA_SESSION_START_BUDGET,
            CATCHUP_EXTRA_SESSION_MAX_START_BUDGET,
        )
}

fn fastest_catchup_index(pending: &VecDeque<CatchupCandidate>) -> Option<usize> {
    let mut best: Option<(usize, f64)> = None;
    for (index, candidate) in pending.iter().enumerate() {
        if best.is_none_or(|(_, rate)| candidate.rate > rate) {
            best = Some((index, candidate.rate));
        }
    }
    best.map(|(index, _)| index)
}

impl CatchupRound {
    #[cfg(test)]
    fn new(pending: VecDeque<CatchupCandidate>, started_at: Instant) -> Self {
        Self::with_start_budget(pending, started_at, CATCHUP_EXTRA_SESSION_START_BUDGET)
    }

    /// The fastest candidate (a strictly positive rate; the earliest on a tie)
    /// receives the larger session allowance.
    fn with_start_budget(
        mut pending: VecDeque<CatchupCandidate>,
        started_at: Instant,
        start_budget: Duration,
    ) -> Self {
        if let Some(fastest) = fastest_catchup_index(&pending)
            && pending[fastest].rate > 0.0
        {
            pending[fastest].remaining_sessions = MAX_CATCHUP_EXTRA_SESSIONS_FASTEST_PEER;
        }
        Self {
            pending,
            started_at,
            start_budget,
            reserved_sessions: 0,
        }
    }

    fn start_budget_expired(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.started_at) >= self.start_budget
    }

    fn next(&mut self, now: Instant, stopped: bool) -> Option<CatchupCandidate> {
        if stopped
            || self.reserved_sessions >= MAX_CATCHUP_EXTRA_SESSIONS_PER_ROUND
            || self.start_budget_expired(now)
        {
            return None;
        }
        // The fastest remaining peer goes next; equal rates keep the fair
        // round-robin order.
        let candidate = self.pending.remove(fastest_catchup_index(&self.pending)?)?;
        // A candidate that became banned or up to date may leave this slot
        // unused. It must never increase the round's total allowance.
        self.reserved_sessions += 1;
        Some(candidate)
    }

    fn complete(&mut self, mut candidate: CatchupCandidate, continuation: Option<PeerHello>) {
        candidate.remaining_sessions = candidate.remaining_sessions.saturating_sub(1);
        if let Some(remote_hello) = continuation
            && candidate.remaining_sessions > 0
        {
            candidate.remote_hello = remote_hello;
            self.pending.push_back(candidate);
        }
    }
}

fn peer_sync_progress_cursor(shared: &Arc<Mutex<Node>>, address: SocketAddr) -> Option<[u8; 32]> {
    let node = lock_node(shared).ok()?;
    node.peer_sync_locator(
        &observed_address(PeerDirection::Outbound, address),
        MAX_BLOCKS_PER_SYNC,
    )
    .1
}

fn validated_sync_cursor_advanced(
    node: &Node,
    before: Option<[u8; 32]>,
    after: Option<[u8; 32]>,
) -> bool {
    let Some(after) = after.filter(|id| *id != node.index.genesis) else {
        return false;
    };
    let Some(after_entry) = node.index.blocks.get(&after) else {
        return false;
    };
    let Some(before) = before else {
        return true;
    };
    let before_height = if before == node.index.genesis {
        0
    } else if let Some(entry) = node.index.blocks.get(&before) {
        entry.height()
    } else {
        return false;
    };
    after_entry.height() > before_height
        && node.index.ancestor_at_height(after, before_height).ok() == Some(before)
}

fn catchup_remote_after_result(
    result: &Result<SyncReport, P2pError>,
    cursor_advanced: bool,
    local: PeerHello,
) -> Option<PeerHello> {
    // An error after a durable block is still an error. It receives normal
    // accounting and waits for the next ordinary pass, never an extra retry.
    let report = result.as_ref().ok()?;
    let progressed = report.accepted_blocks > 0 || (report.already_known > 0 && cursor_advanced);
    (progressed
        && report.remote_hello.tip != local.tip
        && report.remote_hello.cumulative_work > local.cumulative_work)
        .then_some(report.remote_hello)
}

fn catchup_remote_after_sync(
    shared: &Arc<Mutex<Node>>,
    address: SocketAddr,
    cursor_before: Option<[u8; 32]>,
    result: &Result<SyncReport, P2pError>,
) -> Option<PeerHello> {
    result.as_ref().ok()?;
    let node = lock_node(shared).ok()?;
    let cursor_after = node
        .peer_sync_locator(
            &observed_address(PeerDirection::Outbound, address),
            MAX_BLOCKS_PER_SYNC,
        )
        .1;
    catchup_remote_after_result(
        result,
        validated_sync_cursor_advanced(&node, cursor_before, cursor_after),
        node.peer_hello(),
    )
}

/// Session limits for `peer`, sending compressed block frames only when the
/// peer is known to accept them.
fn compressed_limits(security: &PeerSecurity, peer: SocketAddr, limits: PeerLimits) -> PeerLimits {
    let mut limits = limits;
    limits.compress_blocks = security
        .compresses_blocks(peer.ip())
        .unwrap_or_else(|error| {
            tracing::warn!(%error, %peer, "failed to consult peer compression capability");
            false
        });
    limits
}

fn record_compressed_outcome<T>(
    security: &PeerSecurity,
    peer: SocketAddr,
    limits: PeerLimits,
    result: &Result<T, P2pError>,
) {
    if !limits.compress_blocks {
        return;
    }
    if let Err(error) = security.record_compressed_session(peer.ip(), result.as_ref().map(|_| ())) {
        tracing::warn!(%error, %peer, "failed to record compressed-session outcome");
    }
}

/// Whether blocks fetched from `peer` come from an operator-configured or
/// bootstrap peer.
fn trusted_sync_peer(security: &PeerSecurity, peer: SocketAddr) -> bool {
    security.is_trusted_peer(peer.ip()).unwrap_or_else(|error| {
        tracing::warn!(%error, %peer, "failed to consult whether a sync peer is trusted");
        false
    })
}

/// Whether the poll skips `peer` this round: a block it served failed its
/// proof or work check recently, and it is not an operator-configured or
/// bootstrap peer.
fn outbound_sync_held_off(security: &PeerSecurity, peer: SocketAddr) -> bool {
    !trusted_sync_peer(security, peer)
        && security
            .in_sync_holdoff_at(peer.ip(), Instant::now())
            .unwrap_or_else(|error| {
                tracing::warn!(%error, %peer, "failed to consult the sync cooldown of a peer");
                false
            })
}

/// Registers the network's bootstrap peers with `security`, and `security`
/// with the node, for the peers of noted blocks the background check finds
/// wrong (see [`WorkBlame`]).
fn register_peer_security(
    shared: &Arc<Mutex<Node>>,
    security: &Arc<PeerSecurity>,
) -> Result<(), P2pError> {
    let mut node = lock_node(shared)?;
    security.register_bootstrap_peers(&node.profile.bootstrap_peers())?;
    let sink: std::sync::Weak<dyn WorkBlame> = Arc::<PeerSecurity>::downgrade(security);
    node.register_work_blame(sink);
    Ok(())
}

/// After a sync session from `peer`: if a block it served failed its proof,
/// or two independent engines agree its work does not match, or one engine
/// alone refused it, or its block was deferred because this node refused
/// others from it that way, holds the peer off as a sync target for a while
/// (for a one-engine refusal, until it leaves the window it is counted over),
/// unless it is an operator-configured or bootstrap peer. Its reputation is
/// not charged: a peer that has not upgraded may follow such a block
/// honestly.
fn hold_off_outbound_peer_after(
    security: &PeerSecurity,
    peer: SocketAddr,
    result: &Result<SyncReport, P2pError>,
) {
    let Err(P2pError::Node(error)) = result else {
        return;
    };
    let refused_on_one_engine = matches!(
        error,
        NodeError::WorkMismatchUnconfirmed(_) | NodeError::WorkCheckDeferred
    );
    // A downloaded block refused below the locked block was not checked at
    // all, so a peer could serve any number of them.
    let refused_below_lock = matches!(error, NodeError::BelowLockFloor(_));
    if !(starts_proof_cooldown(error) || refused_on_one_engine || refused_below_lock)
        || trusted_sync_peer(security, peer)
    {
        return;
    }
    tracing::info!(%peer, %error, cooldown_secs = OUTBOUND_WORK_REFUSAL_COOLDOWN.as_secs(), "not syncing from this peer for a while");
    if let Err(error) = security.start_sync_holdoff_at(peer.ip(), Instant::now()) {
        tracing::warn!(%error, %peer, "failed to start the sync cooldown of a peer");
    }
}

fn record_poll_sync_result(
    options: &PeerPollOptions,
    peer: SocketAddr,
    result: &Result<SyncReport, P2pError>,
) -> bool {
    let banned = result.as_ref().err().is_some_and(|error| {
        let (penalty, reason) = outbound_reputation_penalty(error);
        options
            .security
            .record_failure(peer.ip(), penalty, reason)
            .unwrap_or_else(|error| {
                tracing::warn!(%error, %peer, "failed to update outbound peer reputation");
                false
            })
    });
    if let Some(discovery) = options.discovery.as_ref() {
        let update = match result {
            Ok(_) => discovery.mark_verified(peer),
            // A peer that has not upgraded may follow a branch this node
            // rejects; like the reputation penalty, discovery does not count
            // that against it, so the peer keeps its schedule and its place
            // in the table, and a verified one keeps receiving new tips. Nor
            // does it count a block refused on one engine's check, or one
            // deferred because this node recently refused others from the
            // peer that way.
            Err(
                P2pError::KnownInvalidInventory(_)
                | P2pError::BelowLockFloorInventory(_)
                | P2pError::Node(
                    NodeError::WorkMismatchUnconfirmed(_)
                    | NodeError::WorkCheckDeferred
                    | NodeError::BelowLockFloor(_),
                ),
            ) => Ok(()),
            Err(_) => discovery.mark_failed(peer),
        };
        if let Err(error) = update {
            tracing::warn!(%error, %peer, "failed to update peer discovery state");
        }
    }
    banned
}

fn static_peer_poll_loop(
    shared: Arc<Mutex<Node>>,
    config: StaticPeerConfig,
    poll_interval: Duration,
    stop: Arc<(Mutex<bool>, Condvar)>,
    active_sockets: Arc<ActiveSocketRegistry>,
    options: PeerPollOptions,
) {
    loop {
        if poll_stopped(&stop) {
            return;
        }
        let mut targets = config.peers.clone();
        if let Some(discovery) = options.discovery.as_ref() {
            match discovery.poll_targets(MAX_DYNAMIC_TARGETS_PER_ROUND) {
                Ok(dynamic) => {
                    for address in dynamic {
                        if !targets.contains(&address) {
                            targets.push(address);
                        }
                    }
                }
                Err(error) => tracing::warn!(%error, "peer discovery target selection failed"),
            }
        }
        let mut catchup_candidates = VecDeque::new();
        let ordinary_pass_started = Instant::now();
        for peer in targets {
            if poll_stopped(&stop) {
                return;
            }
            match options.security.is_banned(peer.ip()) {
                Ok(true) => {
                    tracing::debug!(%peer, "skipping temporarily banned outbound peer");
                    continue;
                }
                Ok(false) => {}
                Err(error) => {
                    tracing::warn!(%error, %peer, "failed to consult outbound peer reputation");
                    continue;
                }
            }
            if outbound_sync_held_off(&options.security, peer) {
                tracing::debug!(%peer, "skipping a peer whose served block failed its check");
                continue;
            }
            // Errors are already logged via tracing inside these calls;
            // a failure with one peer must not stop later peers or rounds.
            let cursor_before = peer_sync_progress_cursor(&shared, peer);
            let limits = compressed_limits(&options.security, peer, config.limits);
            let session_started = Instant::now();
            let sync_result = sync_from_peer_once_inner_with_policy(
                Arc::clone(&shared),
                peer,
                limits,
                config.address_policy,
                options.nonce_override,
                Some(&active_sockets),
                trusted_sync_peer(&options.security, peer),
            );
            let sync_rate = sync_session_rate(&sync_result, session_started.elapsed());
            record_compressed_outcome(&options.security, peer, limits, &sync_result);
            hold_off_outbound_peer_after(&options.security, peer, &sync_result);
            let mut round_succeeded = sync_result.is_ok();
            let sync_banned = record_poll_sync_result(&options, peer, &sync_result);
            if sync_banned {
                continue;
            }
            if poll_stopped(&stop) {
                return;
            }
            let relay_result = if options.relay_backoff.allows(peer, Instant::now()) {
                let limits = compressed_limits(&options.security, peer, config.limits);
                let result = relay_blocks_to_peer_once_inner_with_policy(
                    Arc::clone(&shared),
                    peer,
                    limits,
                    config.address_policy,
                    options.nonce_override,
                    Some(&active_sockets),
                );
                record_compressed_outcome(&options.security, peer, limits, &result);
                options.relay_backoff.record(peer, &result, Instant::now());
                Some(result)
            } else {
                None
            };
            round_succeeded &= relay_result.as_ref().is_none_or(Result::is_ok);
            let relay_banned = relay_result
                .as_ref()
                .and_then(|result| result.as_ref().err())
                .is_some_and(|error| {
                let (penalty, reason) = outbound_reputation_penalty(error);
                options
                    .security
                    .record_failure(peer.ip(), penalty, reason)
                    .unwrap_or_else(|reputation_error| {
                        tracing::warn!(%reputation_error, %peer, "failed to update outbound peer reputation");
                        false
                    })
            });
            if relay_banned {
                continue;
            }
            if round_succeeded && let Err(error) = options.security.record_success(peer.ip()) {
                tracing::warn!(%error, %peer, "failed to update outbound peer reputation after successful round");
            }
            if let Some(discovery) = options.discovery.as_ref()
                && sync_result.is_ok()
            {
                match discovery.discovery_due(peer) {
                    Ok(true) => {
                        if let Err(error) = discover_peers_from_peer_once_with_policy(
                            Arc::clone(&shared),
                            peer,
                            config.limits,
                            config.address_policy,
                            discovery,
                            options.nonce_override,
                            Some(&active_sockets),
                        ) {
                            let _ = discovery.defer_discovery(peer);
                            tracing::debug!(%error, peer = %peer, "peer discovery extension unavailable");
                        }
                    }
                    Ok(false) => {}
                    Err(error) => {
                        tracing::warn!(%error, peer = %peer, "failed to schedule peer discovery")
                    }
                }
            }
            // A non-banning reverse-relay failure must not suppress useful
            // downloads. Keep combined success only for reputation credit.
            if let Some(remote_hello) =
                catchup_remote_after_sync(&shared, peer, cursor_before, &sync_result)
            {
                catchup_candidates.push_back(CatchupCandidate {
                    address: peer,
                    remote_hello,
                    remaining_sessions: MAX_CATCHUP_EXTRA_SESSIONS_PER_PEER,
                    rate: sync_rate,
                });
            }
        }

        // Every selected peer has received its ordinary turn. Only useful,
        // successful pulls get bounded extra sessions, fastest peer first.
        let mut catchup = CatchupRound::with_start_budget(
            catchup_candidates,
            Instant::now(),
            catchup_start_budget(ordinary_pass_started.elapsed()),
        );
        while let Some(mut candidate) = catchup.next(Instant::now(), poll_stopped(&stop)) {
            let peer = candidate.address;
            match options.security.is_banned(peer.ip()) {
                Ok(false) => {}
                Ok(true) => continue,
                Err(error) => {
                    tracing::warn!(%error, %peer, "failed to consult catch-up peer reputation");
                    continue;
                }
            }
            let still_ahead = lock_node(&shared).is_ok_and(|node| {
                candidate.remote_hello.tip != node.peer_hello().tip
                    && candidate.remote_hello.cumulative_work > node.cumulative_work()
            });
            if !still_ahead || poll_stopped(&stop) {
                continue;
            }
            let cursor_before = peer_sync_progress_cursor(&shared, peer);
            if poll_stopped(&stop) || catchup.start_budget_expired(Instant::now()) {
                break;
            }
            let limits = compressed_limits(&options.security, peer, config.limits);
            let session_started = Instant::now();
            let result = sync_from_peer_once_inner_with_policy(
                Arc::clone(&shared),
                peer,
                limits,
                config.address_policy,
                options.nonce_override,
                Some(&active_sockets),
                trusted_sync_peer(&options.security, peer),
            );
            candidate.rate = sync_session_rate(&result, session_started.elapsed());
            record_compressed_outcome(&options.security, peer, limits, &result);
            let banned = record_poll_sync_result(&options, peer, &result);
            let continuation = if banned {
                None
            } else {
                catchup_remote_after_sync(&shared, peer, cursor_before, &result)
            };
            catchup.complete(candidate, continuation);
        }

        let (mutex, wake) = &*stop;
        let stopped = match mutex.lock() {
            Ok(stopped) => stopped,
            Err(_) => return,
        };
        if *stopped {
            return;
        }
        match wake.wait_timeout_while(stopped, poll_interval, |value| !*value) {
            Ok(_) => {}
            Err(_) => return,
        }
    }
}

fn poll_stopped(stop: &Arc<(Mutex<bool>, Condvar)>) -> bool {
    stop.0.lock().map_or(true, |stopped| *stopped)
}

fn signal_poll_stop(stop: &Arc<(Mutex<bool>, Condvar)>) -> Result<(), P2pError> {
    let mut stopped = stop.0.lock().map_err(|_| P2pError::PoisonedStop)?;
    *stopped = true;
    stop.1.notify_all();
    Ok(())
}

fn lock_node(shared: &Arc<Mutex<Node>>) -> Result<MutexGuard<'_, Node>, P2pError> {
    shared.lock().map_err(|_| P2pError::PoisonedNode)
}

fn lock_node_before<'a>(
    shared: &'a Arc<Mutex<Node>>,
    deadline: Instant,
) -> Result<MutexGuard<'a, Node>, P2pError> {
    loop {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .filter(|remaining| !remaining.is_zero())
            .ok_or(PeerError::SubmitBlockResponseTimeout)?;
        match shared.try_lock() {
            Ok(node) => {
                if Instant::now() >= deadline {
                    drop(node);
                    return Err(PeerError::SubmitBlockResponseTimeout.into());
                }
                return Ok(node);
            }
            Err(TryLockError::WouldBlock) => {
                thread::sleep(remaining.min(LISTENER_POLL_INTERVAL));
            }
            Err(TryLockError::Poisoned(_)) => return Err(P2pError::PoisonedNode),
        }
    }
}

fn with_nonce(mut hello: PeerHello, nonce_override: Option<[u8; 32]>) -> PeerHello {
    if let Some(nonce) = nonce_override {
        hello.node_nonce = nonce;
    }
    hello
}

fn expect_hello(message: PeerMessage) -> Result<PeerHello, P2pError> {
    match message {
        PeerMessage::Hello(hello) => Ok(hello),
        other => Err(P2pError::UnexpectedMessage {
            expected: "Hello",
            actual: message_name(&other),
        }),
    }
}

fn expect_lock_votes(message: PeerMessage) -> Result<(Option<LockPlace>, Vec<LockVote>), P2pError> {
    match message {
        PeerMessage::LockVotes { best, votes } => Ok((best, votes)),
        other => Err(P2pError::UnexpectedMessage {
            expected: "LockVotes",
            actual: message_name(&other),
        }),
    }
}

fn expect_inventory(message: PeerMessage) -> Result<Vec<[u8; 32]>, P2pError> {
    match message {
        PeerMessage::Inventory { block_ids } => Ok(block_ids),
        other => Err(P2pError::UnexpectedMessage {
            expected: "Inventory",
            actual: message_name(&other),
        }),
    }
}

fn expect_block(message: PeerMessage) -> Result<Block, P2pError> {
    match message {
        PeerMessage::Block(block) => Ok(block),
        other => Err(P2pError::UnexpectedMessage {
            expected: "Block",
            actual: message_name(&other),
        }),
    }
}

fn expect_transaction_inventory(message: PeerMessage) -> Result<Vec<[u8; 32]>, P2pError> {
    match message {
        PeerMessage::TransactionInventory { txids } => Ok(txids),
        other => Err(P2pError::UnexpectedMessage {
            expected: "TransactionInventory",
            actual: message_name(&other),
        }),
    }
}

fn expect_transaction(message: PeerMessage) -> Result<Transaction, P2pError> {
    match message {
        PeerMessage::Transaction(transaction) => Ok(transaction),
        other => Err(P2pError::UnexpectedMessage {
            expected: "Transaction",
            actual: message_name(&other),
        }),
    }
}

fn expect_block_submission_result(message: PeerMessage) -> Result<BlockSubmissionResult, P2pError> {
    match message {
        PeerMessage::BlockSubmissionResult(result) => Ok(result),
        other => Err(P2pError::UnexpectedMessage {
            expected: "BlockSubmissionResult",
            actual: message_name(&other),
        }),
    }
}

fn expect_mining_template(message: PeerMessage) -> Result<crate::peer::MiningTemplate, P2pError> {
    match message {
        PeerMessage::MiningTemplate(template) => Ok(template),
        other => Err(P2pError::UnexpectedMessage {
            expected: "MiningTemplate",
            actual: message_name(&other),
        }),
    }
}

fn expect_peers(message: PeerMessage) -> Result<Vec<SocketAddr>, P2pError> {
    match message {
        PeerMessage::Peers { addresses } => Ok(addresses),
        other => Err(P2pError::UnexpectedMessage {
            expected: "Peers",
            actual: message_name(&other),
        }),
    }
}

fn message_name(message: &PeerMessage) -> &'static str {
    match message {
        PeerMessage::Hello(_) => "Hello",
        PeerMessage::GetHeaders { .. } => "GetHeaders",
        PeerMessage::Inventory { .. } => "Inventory",
        PeerMessage::GetBlock { .. } => "GetBlock",
        PeerMessage::Block(_) => "Block",
        PeerMessage::SubmitBlock(_) => "SubmitBlock",
        PeerMessage::BlockSubmissionResult(_) => "BlockSubmissionResult",
        PeerMessage::GetMempool => "GetMempool",
        PeerMessage::TransactionInventory { .. } => "TransactionInventory",
        PeerMessage::GetTransaction { .. } => "GetTransaction",
        PeerMessage::Transaction(_) => "Transaction",
        PeerMessage::GetMiningTemplate { .. } => "GetMiningTemplate",
        PeerMessage::MiningTemplate(_) => "MiningTemplate",
        PeerMessage::GetPeers { .. } => "GetPeers",
        PeerMessage::Peers { .. } => "Peers",
        PeerMessage::GetLockVotes { .. } => "GetLockVotes",
        PeerMessage::LockVotes { .. } => "LockVotes",
    }
}

fn join_service_thread(thread: Option<JoinHandle<Result<(), P2pError>>>) -> Result<(), P2pError> {
    let thread = thread.ok_or(P2pError::ThreadPanicked)?;
    thread.join().map_err(|_| P2pError::ThreadPanicked)?
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::{Read, Write};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    #[cfg(feature = "production-v3-testnet")]
    use cmfd_consensus::{BlockChallenge, Coinbase, merkle_root};
    use cmfd_consensus::{
        ConsensusPowVerifier, InputWitness, OutPoint, OutputLock, TRANSACTION_VERSION, TxInput,
        TxOutput, v2_test_reference,
    };
    use cmfd_proof_worker::VerifierWorkerError;
    use k256::schnorr::SigningKey;

    use crate::peer::{
        PEER_FRAME_HEADER_BYTES, PeerFrame, WriteDeadlineBarrier, encode_peer_frame,
        process_node_nonce,
    };
    use crate::{DEFAULT_MINING_ATTEMPTS, default_miner_destination, insecure_dev_destination};

    use super::*;

    static NEXT_TEST_DIR: AtomicU64 = AtomicU64::new(0);
    const SOURCE_NONCE: [u8; 32] = [0x51; 32];
    const TARGET_NONCE: [u8; 32] = [0x52; 32];

    fn test_dir(name: &str) -> PathBuf {
        let id = NEXT_TEST_DIR.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!("cmfd-p2p-{name}-{}-{id}", std::process::id()))
    }

    #[test]
    fn mining_template_requests_are_limited_per_connection_second() {
        let start = Instant::now();
        let at = |millis| start + Duration::from_millis(millis);
        let mut requests = MiningTemplateRequests::default();
        assert!(requests.allow(at(0)));
        assert!(requests.allow(at(10)));
        assert!(!requests.allow(at(20)));
        assert!(!requests.allow(at(999)));
        // The next second starts a new count.
        assert!(requests.allow(at(1_000)));
        assert!(requests.allow(at(1_500)));
        assert!(!requests.allow(at(1_999)));
        // A miner that asks every two seconds is never refused.
        let mut requests = MiningTemplateRequests::default();
        for request in 0..100 {
            assert!(requests.allow(at(request * 2_000)));
        }
    }

    #[test]
    fn mining_template_limit_spares_local_and_trusted_miners_and_charges_no_reputation() {
        let now = Instant::now();
        let remote = IpAddr::from([203, 0, 113, 7]);
        let mut requests = MiningTemplateRequests::default();
        assert!(mining_template_request_allowed(
            false,
            remote,
            &mut requests,
            now
        ));
        assert!(mining_template_request_allowed(
            false,
            remote,
            &mut requests,
            now
        ));
        assert!(!mining_template_request_allowed(
            false,
            remote,
            &mut requests,
            now
        ));

        let local_v4 = IpAddr::from([127, 0, 0, 1]);
        let local_v6 = IpAddr::from(std::net::Ipv6Addr::LOCALHOST);
        let mapped_local = IpAddr::from(std::net::Ipv4Addr::LOCALHOST.to_ipv6_mapped());
        for (trusted, address) in [
            (false, local_v4),
            (false, local_v6),
            (false, mapped_local),
            (true, remote),
        ] {
            let mut requests = MiningTemplateRequests::default();
            for _ in 0..10 {
                assert!(mining_template_request_allowed(
                    trusted,
                    address,
                    &mut requests,
                    now
                ));
            }
        }

        // Ending the connection is the whole cost: the address keeps its
        // reputation, so a miner that reconnects is served again.
        for handshake_complete in [false, true] {
            assert_eq!(
                inbound_reputation_penalty(
                    &P2pError::MiningTemplateRateLimited,
                    handshake_complete
                )
                .0,
                0
            );
        }
    }

    fn clean_test_dir(path: &Path) {
        if path.exists() {
            fs::remove_dir_all(path).expect("remove isolated P2P test directory");
        }
    }

    #[test]
    fn work_rule_rejections_cost_static_peers_and_old_orphans_nothing() {
        let id = [1; 32];
        let conflict = |height| NodeError::WorkCheckpointConflict {
            block_id: id,
            height,
            checkpoint_height: 5,
        };
        assert_eq!(submitted_block_penalty(&conflict(5), false), 0);
        assert_eq!(
            submitted_block_penalty(&conflict(6), false),
            INVALID_BLOCK_PENALTY
        );
        assert_eq!(
            submitted_block_penalty(&NodeError::WorkRecomputationMismatch(id), false),
            INVALID_BLOCK_PENALTY
        );
        assert_eq!(
            submitted_block_penalty(&NodeError::InvalidAncestor(id), false),
            INVALID_BLOCK_PENALTY
        );
        assert_eq!(
            submitted_block_penalty(&NodeError::WorkMismatchUnconfirmed(id), false),
            0,
            "one engine's mismatch costs nothing"
        );
        for error in [
            NodeError::WorkRecomputationMismatch(id),
            NodeError::WorkMismatchUnconfirmed(id),
            conflict(6),
            NodeError::InvalidAncestor(id),
            NodeError::CachedInvalidBlock(id),
        ] {
            assert_eq!(submitted_block_penalty(&error, true), 0, "{error}");
        }
        assert_eq!(
            submitted_block_penalty(&NodeError::Chain(ChainError::WrongNetwork), true),
            INVALID_BLOCK_PENALTY,
            "other rejections from static peers still count"
        );
        assert_eq!(
            submitted_block_penalty(&NodeError::BelowPrunePoint(id), false),
            0
        );
    }

    #[test]
    fn a_withdrawn_work_check_holds_the_sender_off_and_costs_reputation() {
        let id = [1; 32];
        assert!(starts_proof_cooldown(&NodeError::WorkCheckWithdrawn));
        assert!(starts_proof_cooldown(
            &NodeError::WorkRecomputationMismatch(id)
        ));
        for error in [
            NodeError::WorkMismatchUnconfirmed(id),
            NodeError::ProofVerificationQueueTimeout,
            NodeError::WorkCheckUnavailable,
            NodeError::WorkCheckPending,
            NodeError::WorkCheckDeferred,
        ] {
            assert!(!starts_proof_cooldown(&error), "{error}");
        }
        assert!(
            NodeError::WorkCheckWithdrawn.client_error().retryable,
            "answered as busy"
        );
        assert_eq!(
            deferred_block_penalty(&NodeError::WorkCheckWithdrawn, false),
            WITHDRAWN_WORK_CHECK_PENALTY
        );
        assert_eq!(
            deferred_block_penalty(&NodeError::WorkCheckWithdrawn, true),
            0
        );
        for error in [
            NodeError::ProofVerificationQueueTimeout,
            NodeError::ProofVerificationQueueFull,
            NodeError::WorkCheckUnavailable,
            NodeError::WorkCheckPending,
            NodeError::WorkCheckDeferred,
            NodeError::WorkRuleHalted,
        ] {
            assert_eq!(deferred_block_penalty(&error, false), 0, "{error}");
        }
        assert!(is_retryable_block_admission(&NodeError::WorkCheckDeferred));
    }

    #[test]
    fn a_sender_that_keeps_withdrawing_its_block_is_banned() {
        let security = PeerSecurity::default();
        let ip: IpAddr = "198.51.100.9".parse().unwrap();
        let penalty = deferred_block_penalty(&NodeError::WorkCheckWithdrawn, false);
        let withdrawals = PEER_BAN_SCORE.div_ceil(penalty);
        for attempt in 1..withdrawals {
            let unsent = Err(P2pError::Peer(PeerError::ConnectionClosed));
            assert!(
                matches!(
                    penalize_submission_then(&security, ip, penalty, unsent),
                    Err(P2pError::Peer(PeerError::ConnectionClosed))
                ),
                "withdrawal {attempt} is charged but not yet banned"
            );
        }
        let unsent = Err(P2pError::Peer(PeerError::ConnectionClosed));
        assert!(matches!(
            penalize_submission_then(&security, ip, penalty, unsent),
            Err(P2pError::PeerTemporarilyBanned(banned)) if banned == ip
        ));
        assert!(security.is_banned(ip).unwrap());
        assert!(withdrawals <= 5);
    }

    #[test]
    fn a_rejected_submission_is_penalized_even_when_its_reply_cannot_be_sent() {
        let security = PeerSecurity::default();
        let ip: IpAddr = "198.51.100.4".parse().unwrap();
        let unsent = Err(P2pError::Peer(PeerError::ConnectionClosed));
        assert!(matches!(
            penalize_submission_then(&security, ip, INVALID_BLOCK_PENALTY, unsent),
            Err(P2pError::Peer(PeerError::ConnectionClosed))
        ));
        let score = |security: &PeerSecurity| {
            security
                .state
                .lock()
                .unwrap()
                .reputations
                .get(&PeerReputationKey::from_ip(ip))
                .map_or(0, |entry| entry.score)
        };
        assert_eq!(score(&security), INVALID_BLOCK_PENALTY);
        penalize_submission_then(&security, ip, 0, Ok(())).unwrap();
        assert_eq!(score(&security), INVALID_BLOCK_PENALTY);
    }

    #[test]
    fn a_noted_blocks_peer_is_treated_as_a_confirmed_refusal_would_treat_it() {
        let security = PeerSecurity::default();
        let static_peer: SocketAddr = "198.51.100.7:29444".parse().unwrap();
        security.register_static_peers(&[static_peer]).unwrap();
        let score = |ip: IpAddr| {
            security
                .state
                .lock()
                .unwrap()
                .reputations
                .get(&PeerReputationKey::from_ip(ip))
                .map_or(0, |entry| entry.score)
        };
        let now = Instant::now();
        let blame = |address: IpAddr, fetched: bool| {
            security.blame(BlockSender {
                address,
                fetched,
                trusted: false,
            });
        };

        // A peer that sent it: charged and its submissions held off, but
        // still synced from.
        let sent: IpAddr = "203.0.113.7".parse().unwrap();
        blame(sent, false);
        assert_eq!(score(sent), INVALID_BLOCK_PENALTY);
        assert!(security.in_proof_cooldown(sent).unwrap());
        assert!(!security.in_sync_holdoff_at(sent, now).unwrap());
        // An operator-configured one is not charged, but is held off.
        blame(static_peer.ip(), false);
        assert_eq!(score(static_peer.ip()), 0);
        assert!(security.in_proof_cooldown(static_peer.ip()).unwrap());

        // A peer a sync session fetched it from: not charged, not synced from
        // for a while; its own submissions are not held off.
        let served: IpAddr = "203.0.113.8".parse().unwrap();
        blame(served, true);
        assert_eq!(score(served), 0);
        assert!(security.in_sync_holdoff_at(served, now).unwrap());
        assert!(!security.in_proof_cooldown(served).unwrap());
        // An operator-configured one is still synced from.
        blame(static_peer.ip(), true);
        assert!(!security.in_sync_holdoff_at(static_peer.ip(), now).unwrap());
        assert_eq!(score(static_peer.ip()), 0);
    }

    #[test]
    fn the_proof_cooldown_follows_the_address_and_is_bounded() {
        let security = PeerSecurity::default();
        let now = Instant::now();
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        let other: IpAddr = "203.0.113.8".parse().unwrap();
        assert!(!security.in_proof_cooldown_at(ip, now).unwrap());
        security.start_proof_cooldown_at(ip, now).unwrap();
        // A new session from the same address is still held off.
        assert!(
            security
                .in_proof_cooldown_at(ip, now + Duration::from_secs(29))
                .unwrap()
        );
        assert!(!security.in_proof_cooldown_at(other, now).unwrap());
        assert!(
            !security
                .in_proof_cooldown_at(ip, now + crate::INVALID_REMOTE_PROOF_COOLDOWN)
                .unwrap()
        );
        for index in 0..MAX_PROOF_COOLDOWN_ADDRESSES as u32 + 10 {
            let address = IpAddr::V4(std::net::Ipv4Addr::from(0x0a00_0000 + index));
            security.start_proof_cooldown_at(address, now).unwrap();
        }
        let state = security.state.lock().unwrap();
        assert_eq!(state.proof_cooldowns.len(), MAX_PROOF_COOLDOWN_ADDRESSES);
    }

    #[test]
    fn static_peers_bypass_the_tip_announce_in_flight_cap() {
        assert!(tip_announce_slot_available(false, 0));
        assert!(tip_announce_slot_available(
            false,
            MAX_TIP_ANNOUNCE_IN_FLIGHT - 1
        ));
        assert!(!tip_announce_slot_available(
            false,
            MAX_TIP_ANNOUNCE_IN_FLIGHT
        ));
        assert!(tip_announce_slot_available(
            true,
            MAX_TIP_ANNOUNCE_IN_FLIGHT
        ));
        assert!(tip_announce_slot_available(
            true,
            MAX_TIP_ANNOUNCE_IN_FLIGHT * 4
        ));
    }

    fn open_shared(path: &Path) -> Arc<Mutex<Node>> {
        clean_test_dir(path);
        Arc::new(Mutex::new(
            Node::open_with_profile(path, crate::DEVNET_PROFILE).expect("open isolated node"),
        ))
    }

    fn test_thin_miner_hello() -> PeerHello {
        let (params, _) =
            crate::network_params_and_verifier_for_profile(crate::DEVNET_PROFILE, None, None)
                .unwrap();
        PeerHello {
            network_id: params.network_id,
            consensus_fingerprint: params.fingerprint().unwrap(),
            node_nonce: process_node_nonce(),
            tip: params.genesis_hash,
            height: 0,
            cumulative_work: crate::peer::ChainWork::ZERO,
        }
    }

    fn test_request_mining_template_once_with_policy(
        address: SocketAddr,
        payout: [u8; 32],
        limits: PeerLimits,
        address_policy: PeerAddressPolicy,
    ) -> Result<MiningTemplateResponse, P2pError> {
        request_mining_template_once_with_hello_and_policy(
            address,
            payout,
            test_thin_miner_hello(),
            limits,
            address_policy,
        )
    }

    fn test_submit_mined_block_once_with_policy(
        address: SocketAddr,
        block: Block,
        limits: PeerLimits,
        address_policy: PeerAddressPolicy,
    ) -> Result<BlockSubmissionResult, P2pError> {
        submit_mined_block_once_with_policy_deadline(
            address,
            block,
            test_thin_miner_hello(),
            limits,
            address_policy,
            None,
            None,
        )
    }

    fn test_submit_mined_block_once_with_policy_before_cancellable(
        address: SocketAddr,
        block: Block,
        limits: PeerLimits,
        address_policy: PeerAddressPolicy,
        deadline: Instant,
        cancellation: Arc<AtomicBool>,
    ) -> Result<BlockSubmissionResult, P2pError> {
        submit_mined_block_once_with_policy_deadline(
            address,
            block,
            test_thin_miner_hello(),
            limits,
            address_policy,
            Some(deadline),
            Some(cancellation),
        )
    }

    fn test_limits() -> PeerLimits {
        PeerLimits {
            connect_timeout: Duration::from_secs(1),
            idle_timeout: Duration::from_secs(1),
            total_timeout: Duration::from_secs(5),
            max_peers: 4,
            max_messages_per_peer: 256,
            max_bytes_per_peer: 32 * 1024 * 1024,
            max_blocks_per_session: crate::peer::MAX_BLOCKS_PER_SESSION,
            compress_blocks: false,
        }
    }

    #[test]
    fn compressed_block_capability_is_static_only_and_backs_off_after_one_rejection() {
        let security = PeerSecurity::default();
        let stranger: IpAddr = "203.0.113.9".parse().unwrap();
        let static_peer: SocketAddr = "198.51.100.7:29444".parse().unwrap();
        assert!(!security.compresses_blocks(stranger).unwrap());
        security.register_static_peers(&[static_peer]).unwrap();
        assert!(security.compresses_blocks(static_peer.ip()).unwrap());
        // A completed session keeps compression on.
        security
            .record_compressed_session(static_peer.ip(), Ok(()))
            .unwrap();
        assert!(security.compresses_blocks(static_peer.ip()).unwrap());
        // One handshake death (an older peer closing on our version-5 hello)
        // pauses compression toward that peer before it can ban us.
        let closed = P2pError::Peer(PeerError::ConnectionClosed);
        security
            .record_compressed_session(static_peer.ip(), Err(&closed))
            .unwrap();
        assert!(!security.compresses_blocks(static_peer.ip()).unwrap());
        // Non-transport errors and an unreachable peer never count as a rejection;
        // a reset after the hello does.
        let other: SocketAddr = "203.0.113.10:29444".parse().unwrap();
        security.register_static_peers(&[other]).unwrap();
        let refused = P2pError::Peer(PeerError::Io(io::Error::from(
            io::ErrorKind::ConnectionRefused,
        )));
        for error in [
            &P2pError::UnknownRequestedBlock([1; 32]),
            &refused,
            &refused,
        ] {
            security
                .record_compressed_session(other.ip(), Err(error))
                .unwrap();
        }
        assert!(security.compresses_blocks(other.ip()).unwrap());
        let reset = P2pError::Peer(PeerError::Io(io::Error::from(
            io::ErrorKind::ConnectionReset,
        )));
        security
            .record_compressed_session(other.ip(), Err(&reset))
            .unwrap();
        assert!(!security.compresses_blocks(other.ip()).unwrap());
    }

    fn test_catchup_candidate(index: u8) -> CatchupCandidate {
        let mut remote_hello = test_thin_miner_hello();
        remote_hello.tip = [index; 32];
        remote_hello.cumulative_work.0[63] = 100;
        CatchupCandidate {
            address: SocketAddr::from(([127, 0, 0, 1], 29000 + u16::from(index))),
            remote_hello,
            remaining_sessions: MAX_CATCHUP_EXTRA_SESSIONS_PER_PEER,
            rate: 0.0,
        }
    }

    fn test_catchup_candidate_with_rate(index: u8, rate: f64) -> CatchupCandidate {
        CatchupCandidate {
            rate,
            ..test_catchup_candidate(index)
        }
    }

    fn test_catchup_report(remote_hello: PeerHello) -> SyncReport {
        SyncReport {
            remote_hello,
            inventory_items: 0,
            requested_blocks: 0,
            accepted_blocks: 0,
            already_known: 0,
            transaction_inventory_items: 0,
            requested_transactions: 0,
            accepted_transactions: 0,
            already_known_transactions: 0,
            rejected_transactions: 0,
        }
    }

    #[test]
    fn catchup_round_is_round_robin_and_globally_bounded() {
        let now = Instant::now();
        // Equal (unmeasured) rates: fair round-robin, nobody gets the larger
        // allowance, and the global cap still stops eligible work.
        let peers: Vec<_> = (1..=6).map(test_catchup_candidate).collect();
        let mut round = CatchupRound::new(peers.iter().copied().collect(), now);
        let mut order = Vec::new();
        for _ in 0..MAX_CATCHUP_EXTRA_SESSIONS_PER_ROUND {
            let peer = round.next(now, false).unwrap();
            order.push(peer.address);
            round.complete(peer, Some(peer.remote_hello));
        }
        assert_eq!(
            order,
            peers
                .iter()
                .cycle()
                .take(MAX_CATCHUP_EXTRA_SESSIONS_PER_ROUND)
                .map(|p| p.address)
                .collect::<Vec<_>>()
        );
        assert!(round.next(now, false).is_none());
        assert!(
            !round.pending.is_empty(),
            "global cap must stop otherwise eligible work"
        );
    }

    #[test]
    fn catchup_round_caps_each_peer_and_does_not_requeue_failed_progress() {
        let now = Instant::now();
        let candidate = test_catchup_candidate(1);
        let mut round = CatchupRound::new([candidate].into(), now);
        for _ in 0..MAX_CATCHUP_EXTRA_SESSIONS_PER_PEER {
            let peer = round.next(now, false).unwrap();
            round.complete(peer, Some(peer.remote_hello));
        }
        assert!(round.next(now, false).is_none());
        let mut round = CatchupRound::new([candidate, test_catchup_candidate(2)].into(), now);
        let failed = round.next(now, false).unwrap();
        round.complete(failed, None);
        let other = round.next(now, false).unwrap();
        assert_ne!(other.address, failed.address);
        round.complete(other, None);
        assert!(round.next(now, false).is_none());
    }

    #[test]
    fn catchup_round_gives_the_fastest_peer_the_larger_allowance_and_the_first_turn() {
        let now = Instant::now();
        let slow = test_catchup_candidate_with_rate(1, 0.1);
        let fast = test_catchup_candidate_with_rate(2, 0.5);
        let medium = test_catchup_candidate_with_rate(3, 0.2);
        let mut round = CatchupRound::new([slow, fast, medium].into(), now);
        let mut order = Vec::new();
        while let Some(peer) = round.next(now, false) {
            order.push(peer.address);
            round.complete(peer, Some(peer.remote_hello));
        }
        let fast_turns = MAX_CATCHUP_EXTRA_SESSIONS_FASTEST_PEER;
        assert_eq!(order.len(), MAX_CATCHUP_EXTRA_SESSIONS_PER_ROUND);
        assert!(
            order[..fast_turns]
                .iter()
                .all(|address| *address == fast.address)
        );
        // The others follow by rate and keep the ordinary per-peer cap.
        assert_eq!(order[fast_turns], medium.address);
        assert_eq!(
            order
                .iter()
                .filter(|address| **address == medium.address)
                .count(),
            MAX_CATCHUP_EXTRA_SESSIONS_PER_PEER
        );

        // A peer that slows down loses its turn to a faster one.
        let mut round = CatchupRound::new([fast, medium].into(), now);
        let mut first = round.next(now, false).unwrap();
        assert_eq!(first.address, fast.address);
        first.rate = 0.01;
        round.complete(first, Some(first.remote_hello));
        assert_eq!(round.next(now, false).unwrap().address, medium.address);
    }

    #[test]
    fn catchup_start_budget_follows_the_ordinary_pass_within_bounds() {
        assert_eq!(
            catchup_start_budget(Duration::from_secs(1)),
            CATCHUP_EXTRA_SESSION_START_BUDGET
        );
        assert_eq!(
            catchup_start_budget(Duration::from_secs(40)),
            Duration::from_secs(120)
        );
        assert_eq!(
            catchup_start_budget(Duration::from_secs(600)),
            CATCHUP_EXTRA_SESSION_MAX_START_BUDGET
        );
        let now = Instant::now();
        let round = CatchupRound::with_start_budget(
            [test_catchup_candidate(1)].into(),
            now,
            Duration::from_secs(120),
        );
        assert!(!round.start_budget_expired(now + Duration::from_secs(119)));
        assert!(round.start_budget_expired(now + Duration::from_secs(120)));
    }

    #[test]
    fn catchup_round_stops_new_sessions_at_time_budget_or_shutdown() {
        let now = Instant::now();
        let mut expired = CatchupRound::new([test_catchup_candidate(1)].into(), now);
        assert!(
            expired
                .next(now + CATCHUP_EXTRA_SESSION_START_BUDGET, false)
                .is_none()
        );
        assert_eq!(expired.reserved_sessions, 0);
        let mut stopped = CatchupRound::new([test_catchup_candidate(1)].into(), now);
        assert!(stopped.next(now, true).is_none());
        assert_eq!(stopped.reserved_sessions, 0);
        let mut live = CatchupRound::new([test_catchup_candidate(1)].into(), now);
        assert!(
            live.next(
                now + CATCHUP_EXTRA_SESSION_START_BUDGET - Duration::from_millis(1),
                false
            )
            .is_some()
        );
    }

    #[test]
    fn catchup_requires_valid_progress_not_claimed_work_or_height() {
        let remote = test_catchup_candidate(1).remote_hello;
        let mut local = test_thin_miner_hello();
        local.cumulative_work.0[63] = 10;
        local.height = 775;
        let mut report = test_catchup_report(remote);
        report.remote_hello.height = 751;
        report.remote_hello.cumulative_work.0 = [0xff; 64];
        assert!(catchup_remote_after_result(&Ok(report), true, local).is_none());
        report.inventory_items = 1;
        report.already_known = 1;
        assert!(catchup_remote_after_result(&Ok(report), false, local).is_none());
        assert!(catchup_remote_after_result(&Ok(report), true, local).is_some());
        report.already_known = 0;
        report.requested_blocks = 1;
        report.accepted_blocks = 1;
        assert!(
            catchup_remote_after_result(&Ok(report), false, local).is_some(),
            "a shorter but higher-work branch must remain eligible"
        );
        report.remote_hello.cumulative_work = local.cumulative_work;
        assert!(catchup_remote_after_result(&Ok(report), true, local).is_none());
        report.remote_hello.cumulative_work.0 = [0xff; 64];
        report.remote_hello.tip = local.tip;
        assert!(catchup_remote_after_result(&Ok(report), true, local).is_none());
        for error in [
            P2pError::Peer(PeerError::CountLimit {
                field: "sync inventory",
                actual: 17,
                max: 16,
            }),
            P2pError::Peer(PeerError::ConnectionClosed),
            P2pError::Peer(PeerError::Cancelled),
        ] {
            assert!(
                catchup_remote_after_result(&Err(error), true, local).is_none(),
                "errors, including after durable progress, never authorize an extra retry"
            );
        }
    }

    #[test]
    fn catchup_known_cursor_must_advance_along_validated_ancestry() {
        let path = test_dir("catchup-cursor-ancestry");
        let node = open_shared(&path);
        let now = unix_time_seconds().unwrap();
        mine(&node, 3, now);
        {
            let mut node = node.lock().unwrap();
            let genesis = node.index.genesis;
            let first = node.active_block_id_at_height(1).unwrap();
            let second = node.active_block_id_at_height(2).unwrap();
            let side = crate::tests::mined_child(&node, genesis, now + 10, 0x71);
            let side_id = side.block_id();
            node.submit_block(side, now + 10).unwrap();
            let child = crate::tests::mined_child(&node, side_id, now + 11, 0x72);
            let child_id = child.block_id();
            node.submit_block(child, now + 11).unwrap();
            assert!(validated_sync_cursor_advanced(&node, None, Some(first)));
            assert!(validated_sync_cursor_advanced(
                &node,
                Some(first),
                Some(second)
            ));
            assert!(!validated_sync_cursor_advanced(
                &node,
                Some(second),
                Some(first)
            ));
            assert!(!validated_sync_cursor_advanced(
                &node,
                Some(first),
                Some(first)
            ));
            assert!(!validated_sync_cursor_advanced(
                &node,
                Some(first),
                Some(child_id)
            ));
            assert!(!validated_sync_cursor_advanced(
                &node,
                None,
                Some([0xab; 32])
            ));
            assert!(!validated_sync_cursor_advanced(&node, None, Some(genesis)));
        }
        drop(node);
        clean_test_dir(&path);
    }

    #[test]
    fn block_sync_batch_limit_follows_the_session_block_allowance_not_the_frame_size() {
        let limits = test_limits();
        let legacy_network_id = crate::DEVNET_PROFILE.network_id;
        let v4_network_id = cmfd_consensus::PRODUCTION_V4_TESTNET_NETWORK_ID;

        // Full 12 MB ProductionV4 blocks used to fit the 32 MiB byte budget
        // once per session; block frames are counted separately now, so every
        // network gets the same per-session allowance.
        assert_eq!(
            block_sync_batch_limit(legacy_network_id, limits),
            MAX_BLOCKS_PER_SYNC
        );
        assert_eq!(
            block_sync_batch_limit(v4_network_id, limits),
            MAX_BLOCKS_PER_SYNC
        );
        let v4_block_budget = limits
            .max_bytes_per_peer
            .saturating_sub((MAX_TRANSACTIONS_PER_SYNC * MAX_TRANSACTION_BYTES) as u64)
            .saturating_sub(SYNC_CONTROL_RESERVE_BYTES);
        let v4_maximum_block_bytes = max_block_bytes_for_network(v4_network_id) as u64;
        assert!(v4_maximum_block_bytes.saturating_mul(2) > v4_block_budget);

        // The allowance is the knob, capped by the protocol offer limit.
        for (allowance, expected) in [
            (1, 1),
            (2, 2),
            (crate::peer::MAX_BLOCKS_PER_SESSION, MAX_BLOCKS_PER_SYNC),
        ] {
            let limits = PeerLimits {
                max_blocks_per_session: allowance,
                ..test_limits()
            };
            assert_eq!(block_sync_batch_limit(v4_network_id, limits), expected);
        }
        // A control budget that cannot even hold the transaction reserve
        // leaves no room to sync blocks.
        let starved = PeerLimits {
            max_bytes_per_peer: (MAX_TRANSACTIONS_PER_SYNC * MAX_TRANSACTION_BYTES) as u64,
            ..test_limits()
        };
        assert_eq!(block_sync_batch_limit(v4_network_id, starved), 0);
    }

    #[test]
    fn peer_reputation_bans_protocol_violations_and_recovers() {
        let security = Arc::new(PeerSecurity::default());
        let ip = "127.0.0.1".parse().unwrap();
        let started = Instant::now();

        for offset in 0..2 {
            security
                .record_failure_at(
                    ip,
                    PROTOCOL_VIOLATION_PENALTY,
                    started + Duration::from_millis(offset),
                    "test protocol violation",
                )
                .unwrap();
        }
        assert!(security.is_banned_at(ip, started).unwrap());
        assert!(matches!(
            security.reserve_inbound_at(ip, started).unwrap(),
            PeerAdmission::Rejected(PeerAdmissionRejection::Banned)
        ));

        let recovered_at = started + PEER_BAN_DURATION + Duration::from_millis(1);
        let guard = match security.reserve_inbound_at(ip, recovered_at).unwrap() {
            PeerAdmission::Accepted(guard) => guard,
            PeerAdmission::Rejected(reason) => panic!("recovered peer was rejected: {reason:?}"),
        };
        assert!(!security.is_banned_at(ip, recovered_at).unwrap());
        drop(guard);
    }

    #[test]
    fn peer_reputation_reserves_only_a_fair_per_ip_share() {
        let security = Arc::new(PeerSecurity::default());
        let ip = "127.0.0.1".parse().unwrap();
        let now = Instant::now();
        let mut guards = Vec::new();

        for _ in 0..MAX_INBOUND_CONNECTIONS_PER_IP {
            match security.reserve_inbound_at(ip, now).unwrap() {
                PeerAdmission::Accepted(guard) => guards.push(guard),
                PeerAdmission::Rejected(reason) => {
                    panic!("connection inside per-IP allowance was rejected: {reason:?}")
                }
            }
        }
        assert!(matches!(
            security.reserve_inbound_at(ip, now).unwrap(),
            PeerAdmission::Rejected(PeerAdmissionRejection::PerIpLimit)
        ));

        drop(guards.pop());
        assert!(matches!(
            security.reserve_inbound_at(ip, now).unwrap(),
            PeerAdmission::Accepted(_)
        ));
    }

    #[test]
    fn peer_reputation_rate_limits_reconnect_churn() {
        let security = Arc::new(PeerSecurity::default());
        let ip = "127.0.0.1".parse().unwrap();
        let now = Instant::now();

        for _ in 0..MAX_INBOUND_ATTEMPTS_PER_WINDOW {
            let guard = match security.reserve_inbound_at(ip, now).unwrap() {
                PeerAdmission::Accepted(guard) => guard,
                PeerAdmission::Rejected(reason) => {
                    panic!("connection inside rate allowance was rejected: {reason:?}")
                }
            };
            drop(guard);
        }
        assert!(matches!(
            security.reserve_inbound_at(ip, now).unwrap(),
            PeerAdmission::Rejected(PeerAdmissionRejection::RateLimit)
        ));
        assert!(security.is_banned_at(ip, now).unwrap());
    }

    #[test]
    fn peer_reputation_groups_ipv6_addresses_by_prefix() {
        let first = PeerReputationKey::from_ip("2001:db8:1234:5678::1".parse().unwrap());
        let second = PeerReputationKey::from_ip("2001:db8:1234:5678::ffff".parse().unwrap());
        let other = PeerReputationKey::from_ip("2001:db8:1234:5679::1".parse().unwrap());
        let ipv4 = PeerReputationKey::from_ip("192.0.2.1".parse().unwrap());
        let ipv4_mapped = PeerReputationKey::from_ip("::ffff:192.0.2.1".parse().unwrap());

        assert_eq!(first, second);
        assert_ne!(first, other);
        assert_eq!(ipv4, ipv4_mapped);
    }

    #[test]
    fn peer_reputation_does_not_ban_outbound_transport_outages() {
        let transport = P2pError::Peer(PeerError::ConnectionClosed);
        let malformed = P2pError::Peer(PeerError::InvalidMagic);
        let oversized = P2pError::Peer(PeerError::PayloadTooLarge { actual: 2, max: 1 });

        assert_eq!(outbound_reputation_penalty(&transport).0, 0);
        assert_eq!(
            inbound_reputation_penalty(&transport, false).0,
            TRANSIENT_FAILURE_PENALTY
        );
        assert_eq!(inbound_reputation_penalty(&transport, true).0, 0);
        assert_eq!(
            outbound_reputation_penalty(&malformed).0,
            PROTOCOL_VIOLATION_PENALTY
        );
        assert_eq!(
            outbound_reputation_penalty(&oversized).0,
            RESOURCE_ABUSE_PENALTY
        );
    }

    #[test]
    fn peer_discovery_polls_due_peers_least_recently_scheduled_first() {
        let path = test_dir("discovery-rotation");
        let node = open_shared(&path);
        let hello = node.lock().unwrap().peer_hello();
        let listen_address: SocketAddr = "127.0.0.1:22444".parse().unwrap();
        let low: SocketAddr = "127.0.0.1:22445".parse().unwrap();
        let high: SocketAddr = "127.0.0.1:22446".parse().unwrap();
        let discovery =
            PeerDiscovery::open(&path, hello, listen_address, PeerAddressPolicy::PrivateOnly);
        discovery.add_candidate(low).unwrap();
        discovery.add_candidate(high).unwrap();

        // Both fresh candidates are due; polling reschedules both to the same
        // retry instant, so the next single pick falls back to address order.
        let start = Instant::now() + DYNAMIC_PEER_RETRY_INTERVAL;
        assert_eq!(
            discovery.poll_targets_at(start, 2).unwrap(),
            vec![low, high]
        );
        let first_round = start + DYNAMIC_PEER_RETRY_INTERVAL;
        assert_eq!(
            discovery.poll_targets_at(first_round, 1).unwrap(),
            vec![low]
        );
        // A round later both are due again. The peer polled longest ago goes
        // first even though its address sorts after the other, and the pair
        // keeps alternating instead of the low address winning every round.
        let second_round = first_round + DYNAMIC_PEER_RETRY_INTERVAL;
        assert_eq!(
            discovery.poll_targets_at(second_round, 1).unwrap(),
            vec![high]
        );
        assert_eq!(
            discovery.poll_targets_at(second_round, 1).unwrap(),
            vec![low]
        );
        assert!(
            discovery
                .poll_targets_at(second_round, 1)
                .unwrap()
                .is_empty()
        );
        drop(discovery);
        drop(node);
        clean_test_dir(&path);
    }

    #[test]
    fn peer_discovery_persists_only_successfully_verified_addresses() {
        let path = test_dir("discovery-cache");
        let node = open_shared(&path);
        let hello = node.lock().unwrap().peer_hello();
        let listen_address: SocketAddr = "127.0.0.1:22444".parse().unwrap();
        let candidate: SocketAddr = "127.0.0.1:22445".parse().unwrap();

        let discovery =
            PeerDiscovery::open(&path, hello, listen_address, PeerAddressPolicy::PrivateOnly);
        discovery.add_candidate(candidate).unwrap();
        for port in 22500..22516 {
            discovery
                .add_candidate(SocketAddr::new(candidate.ip(), port))
                .unwrap();
        }
        assert_eq!(
            discovery.state.lock().unwrap().peers.len(),
            MAX_DISCOVERED_PEERS_PER_IP
        );
        let rejected_candidate = SocketAddr::new(candidate.ip(), 22500);
        for _ in 0..MAX_UNVERIFIED_PEER_FAILURES {
            discovery.mark_failed(rejected_candidate).unwrap();
        }
        assert!(
            !discovery
                .state
                .lock()
                .unwrap()
                .peers
                .contains_key(&rejected_candidate)
        );
        assert!(
            discovery
                .gossip_addresses(listen_address)
                .unwrap()
                .is_empty()
        );
        drop(discovery);

        let discovery =
            PeerDiscovery::open(&path, hello, listen_address, PeerAddressPolicy::PrivateOnly);
        assert!(
            discovery
                .gossip_addresses(listen_address)
                .unwrap()
                .is_empty()
        );
        discovery.mark_verified(candidate).unwrap();
        drop(discovery);

        let discovery =
            PeerDiscovery::open(&path, hello, listen_address, PeerAddressPolicy::PrivateOnly);
        assert_eq!(
            discovery.gossip_addresses(listen_address).unwrap(),
            vec![candidate]
        );

        drop(discovery);
        let mut wrong_network = hello;
        wrong_network.network_id[0] ^= 1;
        let discovery = PeerDiscovery::open(
            &path,
            wrong_network,
            listen_address,
            PeerAddressPolicy::PrivateOnly,
        );
        assert!(
            discovery
                .gossip_addresses(listen_address)
                .unwrap()
                .is_empty()
        );
        drop(discovery);
        drop(node);
        clean_test_dir(&path);
    }

    #[test]
    fn wildcard_listener_does_not_discover_itself_through_a_loopback_relay() {
        let path = test_dir("discovery-wildcard-loopback");
        let node = open_shared(&path);
        let hello = node.lock().unwrap().peer_hello();
        let listener: SocketAddr = "0.0.0.0:23444".parse().unwrap();
        let own_address: SocketAddr = "127.0.0.1:23444".parse().unwrap();
        let other_address: SocketAddr = "127.0.0.1:24444".parse().unwrap();
        let discovery = PeerDiscovery::open(&path, hello, listener, PeerAddressPolicy::PrivateOnly);

        discovery.add_candidate(own_address).unwrap();
        discovery.add_candidate(other_address).unwrap();
        {
            let state = discovery.state.lock().unwrap();
            assert!(!state.peers.contains_key(&own_address));
            assert!(state.peers.contains_key(&other_address));
        }
        assert!(is_self_listener_address(
            "[::1]:23444".parse().unwrap(),
            "[::]:23444".parse().unwrap(),
        ));
        drop(discovery);

        write_peer_cache(
            &path.join(PEER_CACHE_FILE),
            hello.network_id,
            hello.consensus_fingerprint,
            &[own_address, other_address],
        )
        .unwrap();
        let discovery = PeerDiscovery::open(&path, hello, listener, PeerAddressPolicy::PrivateOnly);
        {
            let state = discovery.state.lock().unwrap();
            assert!(!state.peers.contains_key(&own_address));
            assert!(state.peers.contains_key(&other_address));
        }
        drop(discovery);
        drop(node);
        clean_test_dir(&path);
    }

    #[test]
    fn known_invalid_inventory_and_deferred_blocks_do_not_back_off_or_drop_a_discovered_peer() {
        let path = test_dir("discovery-known-invalid");
        let node = open_shared(&path);
        let hello = node.lock().unwrap().peer_hello();
        let listen_address: SocketAddr = "127.0.0.1:22446".parse().unwrap();
        let unverified: SocketAddr = "127.0.0.1:22447".parse().unwrap();
        let verified: SocketAddr = "127.0.0.1:22448".parse().unwrap();
        let discovery = Arc::new(PeerDiscovery::open(
            &path,
            hello,
            listen_address,
            PeerAddressPolicy::PrivateOnly,
        ));
        discovery.add_candidate(unverified).unwrap();
        discovery.mark_verified(verified).unwrap();
        let options = PeerPollOptions {
            nonce_override: None,
            discovery: Some(Arc::clone(&discovery)),
            security: Arc::new(PeerSecurity::default()),
            relay_backoff: Arc::new(RelayBackoff::default()),
        };
        let known_invalid: Result<SyncReport, P2pError> =
            Err(P2pError::KnownInvalidInventory([7; 32]));
        let deferred: Result<SyncReport, P2pError> =
            Err(P2pError::Node(NodeError::WorkCheckDeferred));
        let refused: Result<SyncReport, P2pError> =
            Err(P2pError::Node(NodeError::WorkMismatchUnconfirmed([8; 32])));
        let failures = |address: &SocketAddr| {
            discovery
                .state
                .lock()
                .unwrap()
                .peers
                .get(address)
                .map(|peer| peer.failures)
        };

        for _ in 0..=MAX_UNVERIFIED_PEER_FAILURES {
            assert!(!record_poll_sync_result(
                &options,
                unverified,
                &known_invalid
            ));
            assert!(!record_poll_sync_result(&options, verified, &known_invalid));
            assert!(!record_poll_sync_result(&options, unverified, &deferred));
            assert!(!record_poll_sync_result(&options, verified, &deferred));
            assert!(!record_poll_sync_result(&options, unverified, &refused));
            assert!(!record_poll_sync_result(&options, verified, &refused));
        }
        assert_eq!(failures(&unverified), Some(0));
        assert_eq!(failures(&verified), Some(0));
        assert_eq!(discovery.announce_targets(8).unwrap(), vec![verified]);

        // Any other failure still counts, and still drops a never-verified
        // peer at the limit.
        let other: Result<SyncReport, P2pError> = Err(P2pError::PoisonedPeerDiscovery);
        record_poll_sync_result(&options, verified, &other);
        assert_eq!(failures(&verified), Some(1));
        assert!(discovery.announce_targets(8).unwrap().is_empty());
        for _ in 0..MAX_UNVERIFIED_PEER_FAILURES {
            record_poll_sync_result(&options, unverified, &other);
        }
        assert_eq!(failures(&unverified), None);

        drop(discovery);
        drop(node);
        clean_test_dir(&path);
    }

    #[test]
    fn peer_discovery_gossips_an_address_only_after_connect_back_verification() {
        const CLIENT_NONCE: [u8; 32] = [0x53; 32];
        let seed_path = test_dir("discovery-seed");
        let advertised_path = test_dir("discovery-advertised");
        let client_path = test_dir("discovery-client");
        let seed = open_shared(&seed_path);
        let advertised = open_shared(&advertised_path);
        let client = open_shared(&client_path);

        let seed_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let seed_address = seed_listener.local_addr().unwrap();
        let seed_discovery = Arc::new(PeerDiscovery::open(
            &seed_path,
            seed.lock().unwrap().peer_hello(),
            seed_address,
            PeerAddressPolicy::PrivateOnly,
        ));
        let seed_handle = spawn_inbound_listener_inner_with_policy(
            Arc::clone(&seed),
            seed_listener,
            test_limits(),
            PeerAddressPolicy::PrivateOnly,
            Some(SOURCE_NONCE),
            Some(Arc::clone(&seed_discovery)),
        )
        .unwrap();

        let (advertised_handle, advertised_address) =
            start_listener(Arc::clone(&advertised), TARGET_NONCE);
        let advertised_discovery = Arc::new(PeerDiscovery::open(
            &advertised_path,
            advertised.lock().unwrap().peer_hello(),
            advertised_address,
            PeerAddressPolicy::PrivateOnly,
        ));

        let first = discover_peers_from_peer_once_with_policy(
            Arc::clone(&advertised),
            seed_address,
            test_limits(),
            PeerAddressPolicy::PrivateOnly,
            &advertised_discovery,
            Some(TARGET_NONCE),
            None,
        )
        .unwrap();
        assert!(first.addresses.is_empty());
        assert!(
            seed_discovery
                .gossip_addresses(seed_address)
                .unwrap()
                .is_empty()
        );

        let seed_poller = spawn_peer_polling_inner(
            Arc::clone(&seed),
            StaticPeerConfig {
                listen_address: seed_address,
                peers: Vec::new(),
                limits: test_limits(),
                address_policy: PeerAddressPolicy::PrivateOnly,
            },
            Duration::from_millis(10),
            Some(SOURCE_NONCE),
            Some(Arc::clone(&seed_discovery)),
        )
        .unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline
            && seed_discovery
                .gossip_addresses(seed_address)
                .unwrap()
                .is_empty()
        {
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(
            seed_discovery.gossip_addresses(seed_address).unwrap(),
            vec![advertised_address]
        );

        let client_discovery = Arc::new(PeerDiscovery::open(
            &client_path,
            client.lock().unwrap().peer_hello(),
            "127.0.0.1:22446".parse().unwrap(),
            PeerAddressPolicy::PrivateOnly,
        ));
        let second = discover_peers_from_peer_once_with_policy(
            Arc::clone(&client),
            seed_address,
            test_limits(),
            PeerAddressPolicy::PrivateOnly,
            &client_discovery,
            Some(CLIENT_NONCE),
            None,
        )
        .unwrap();
        assert_eq!(second.addresses, vec![advertised_address]);
        assert_eq!(
            client_discovery
                .poll_targets(MAX_DYNAMIC_TARGETS_PER_ROUND)
                .unwrap(),
            vec![advertised_address]
        );

        seed_poller.stop().unwrap();
        seed_handle.stop().unwrap();
        advertised_handle.stop().unwrap();
        drop(client_discovery);
        drop(advertised_discovery);
        drop(seed_discovery);
        drop(client);
        drop(advertised);
        drop(seed);
        clean_test_dir(&client_path);
        clean_test_dir(&advertised_path);
        clean_test_dir(&seed_path);
    }

    fn submission_test_block(label: &str) -> Block {
        let path = test_dir(label);
        let node = open_shared(&path);
        let block = node
            .lock()
            .unwrap()
            .mine_once(
                default_miner_destination(),
                unix_time_seconds().unwrap(),
                DEFAULT_MINING_ATTEMPTS,
            )
            .unwrap();
        drop(node);
        clean_test_dir(&path);
        block
    }

    fn mine(node: &Arc<Mutex<Node>>, count: usize, start_time: u64) {
        let mut node = node.lock().unwrap();
        for offset in 0..count {
            node.mine_once(
                default_miner_destination(),
                start_time + offset as u64,
                DEFAULT_MINING_ATTEMPTS,
            )
            .expect("mine test block");
        }
    }

    fn start_listener(node: Arc<Mutex<Node>>, nonce: [u8; 32]) -> (InboundPeerHandle, SocketAddr) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let handle =
            spawn_inbound_listener_inner(node, listener, test_limits(), Some(nonce)).unwrap();
        (handle, address)
    }

    fn tips_match(left: &Arc<Mutex<Node>>, right: &Arc<Mutex<Node>>) -> bool {
        left.lock().unwrap().peer_hello().tip == right.lock().unwrap().peer_hello().tip
    }

    fn spend_community_output(node: &Node, block: &Block, fee: u64) -> Transaction {
        let owner = SigningKey::from_slice(&[0x12; 32]).unwrap();
        let previous_output = &block.coinbase.outputs[2];
        let mut transaction = Transaction {
            network_id: node.peer_hello().network_id,
            version: TRANSACTION_VERSION,
            inputs: vec![TxInput {
                previous: OutPoint {
                    txid: block.coinbase_outpoint_id(),
                    index: 2,
                },
                witness: InputWitness::Key {
                    public_key: [0; 32],
                    signature: Vec::new(),
                },
            }],
            outputs: vec![TxOutput {
                value: previous_output.value.checked_sub(fee).unwrap(),
                lock: OutputLock::Key(insecure_dev_destination(0x71)),
                spendable_height: node.status().unwrap().next_height,
            }],
        };
        transaction.sign_all(&[&owner]).unwrap();
        transaction
    }

    fn invalid_transaction(network_id: [u8; 32], discriminator: u32) -> Transaction {
        Transaction {
            network_id,
            version: TRANSACTION_VERSION,
            inputs: vec![TxInput {
                previous: OutPoint {
                    txid: [0xa5; 32],
                    index: discriminator,
                },
                witness: InputWitness::Key {
                    public_key: [0x23; 32],
                    signature: vec![0x34; 64],
                },
            }],
            outputs: vec![TxOutput {
                value: 1,
                lock: OutputLock::Key(insecure_dev_destination(0x72)),
                spendable_height: 1,
            }],
        }
    }

    fn accept_test_peer(listener: TcpListener, hello: PeerHello) -> PeerConnection {
        let (stream, _) = listener.accept().unwrap();
        let session = PeerSession::new(hello, test_limits()).unwrap();
        let mut connection = PeerConnection::from_stream(stream, session).unwrap();
        connection.send_hello().unwrap();
        assert!(matches!(
            connection.receive().unwrap(),
            PeerMessage::Hello(_)
        ));
        connection
    }

    fn connected_peer_pair() -> (PeerConnection, PeerConnection) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client_stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server_stream, _) = listener.accept().unwrap();
        let client_hello = with_nonce(test_thin_miner_hello(), Some([0x61; 32]));
        let server_hello = with_nonce(test_thin_miner_hello(), Some([0x62; 32]));
        let mut client = PeerConnection::from_stream(
            client_stream,
            PeerSession::new(client_hello, test_limits()).unwrap(),
        )
        .unwrap();
        let mut server = PeerConnection::from_stream(
            server_stream,
            PeerSession::new(server_hello, test_limits()).unwrap(),
        )
        .unwrap();
        client.send_hello().unwrap();
        server.send_hello().unwrap();
        assert!(matches!(client.receive().unwrap(), PeerMessage::Hello(_)));
        assert!(matches!(server.receive().unwrap(), PeerMessage::Hello(_)));
        (client, server)
    }

    #[test]
    fn submit_response_deadline_bounds_peer_hello_lock_without_writing() {
        let path = test_dir("submit-response-lock-deadline");
        let shared = open_shared(&path);
        let (client, server) = connected_peer_pair();
        let mut raw_client = client.try_clone_stream().unwrap();
        raw_client
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let guard = shared.lock().unwrap();
        let deadline = checked_submit_deadline(Instant::now(), Duration::from_millis(50)).unwrap();
        let response_node = Arc::clone(&shared);
        let worker = thread::spawn(move || {
            let mut server = server;
            send_block_submission_result_before(
                &response_node,
                &mut server,
                [0x71; 32],
                BlockSubmissionStatus::Busy,
                deadline,
            )
        });
        assert!(matches!(
            worker.join().unwrap(),
            Err(P2pError::Peer(PeerError::SubmitBlockResponseTimeout))
        ));
        drop(guard);
        let mut byte = [0_u8; 1];
        assert_eq!(raw_client.read(&mut byte).unwrap(), 0);
        drop(client);
        drop(shared);
        clean_test_dir(&path);
    }

    #[test]
    fn submit_response_deadline_rechecks_after_slow_writer_pause() {
        let (client, mut server) = connected_peer_pair();
        let mut raw_client = client.try_clone_stream().unwrap();
        raw_client
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let barrier = Arc::new(WriteDeadlineBarrier::new());
        server.set_write_deadline_barrier(Arc::clone(&barrier));
        let deadline = checked_submit_deadline(Instant::now(), Duration::from_millis(50)).unwrap();
        let worker = thread::spawn(move || {
            server.send_before(
                PeerMessage::BlockSubmissionResult(BlockSubmissionResult {
                    block_id: [0x72; 32],
                    status: BlockSubmissionStatus::Busy,
                    peer_height: 0,
                    peer_tip: [0x73; 32],
                }),
                deadline,
            )
        });
        barrier.entered.wait();
        while Instant::now() < deadline {
            thread::yield_now();
        }
        barrier.release.wait();
        assert!(matches!(
            worker.join().unwrap(),
            Err(PeerError::SubmitBlockResponseTimeout)
        ));
        let mut byte = [0_u8; 1];
        assert_eq!(raw_client.read(&mut byte).unwrap(), 0);
        drop(client);
    }

    #[test]
    fn submit_deadline_overflow_is_a_controlled_error() {
        assert!(matches!(
            checked_submit_deadline(Instant::now(), Duration::MAX),
            Err(P2pError::SubmitBlockDeadlineOverflow)
        ));
    }

    #[test]
    fn restarted_source_serves_locator_backed_blocks_and_equal_tip_is_a_noop() {
        let source_path = test_dir("initial-source");
        let target_path = test_dir("initial-target");
        let source = open_shared(&source_path);
        let target = open_shared(&target_path);
        let now = unix_time_seconds().unwrap();
        mine(&source, 3, now);
        drop(source);
        let source = Arc::new(Mutex::new(
            Node::open_with_profile(&source_path, crate::DEVNET_PROFILE)
                .expect("reopen locator-backed source node"),
        ));
        let (listener, address) = start_listener(Arc::clone(&source), SOURCE_NONCE);

        let first = sync_from_peer_once_inner(
            Arc::clone(&target),
            address,
            test_limits(),
            Some(TARGET_NONCE),
        )
        .unwrap();
        assert_eq!(first.inventory_items, 3);
        assert_eq!(first.requested_blocks, 3);
        assert_eq!(first.accepted_blocks, 3);
        assert!(tips_match(&source, &target));

        let second = sync_from_peer_once_inner(
            Arc::clone(&target),
            address,
            test_limits(),
            Some(TARGET_NONCE),
        )
        .unwrap();
        assert!(second.up_to_date());
        assert_eq!(second.requested_blocks, 0);
        assert_eq!(second.accepted_blocks, 0);

        let target_status = target.lock().unwrap().status().unwrap();
        assert_eq!(target_status.peers.len(), 1);
        let outbound = &target_status.peers[0];
        assert_eq!(outbound.address, address.to_string());
        assert_eq!(outbound.direction, PeerDirection::Outbound);
        assert_eq!(outbound.state, crate::PeerState::Reachable);
        assert_eq!(outbound.successful_sessions, 2);
        assert_eq!(outbound.failed_sessions, 0);
        assert_eq!(outbound.active_connections, 0);
        assert_eq!(outbound.remote_height, Some(3));
        assert_eq!(outbound.remote_tip, Some(target_status.tip.clone()));

        let inbound = (0..100).find_map(|_| {
            let peer = source
                .lock()
                .unwrap()
                .status()
                .unwrap()
                .peers
                .into_iter()
                .find(|peer| {
                    peer.direction == PeerDirection::Inbound
                        && peer.successful_sessions == 2
                        && peer.active_connections == 0
                });
            if peer.is_none() {
                thread::sleep(Duration::from_millis(10));
            }
            peer
        });
        let inbound = inbound.expect("inbound peer observation");
        assert_eq!(inbound.address, address.ip().to_string());
        assert_eq!(inbound.state, crate::PeerState::Reachable);
        assert_eq!(inbound.remote_height, Some(3));
        assert_eq!(inbound.remote_tip, Some(target_status.tip));

        listener.stop().unwrap();
        drop(source);
        drop(target);
        clean_test_dir(&source_path);
        clean_test_dir(&target_path);
    }

    #[test]
    fn one_sync_call_obeys_the_block_batch_bound() {
        let source_path = test_dir("batch-source");
        let target_path = test_dir("batch-target");
        let source = open_shared(&source_path);
        let target = open_shared(&target_path);
        let now = unix_time_seconds().unwrap();
        mine(&source, MAX_BLOCKS_PER_SYNC + 1, now);
        let (listener, address) = start_listener(Arc::clone(&source), SOURCE_NONCE);

        let first = sync_from_peer_once_inner(
            Arc::clone(&target),
            address,
            test_limits(),
            Some(TARGET_NONCE),
        )
        .unwrap();
        assert_eq!(first.inventory_items, MAX_BLOCKS_PER_SYNC);
        assert_eq!(first.accepted_blocks, MAX_BLOCKS_PER_SYNC);
        assert!(!tips_match(&source, &target));

        let second = sync_from_peer_once_inner(
            Arc::clone(&target),
            address,
            test_limits(),
            Some(TARGET_NONCE),
        )
        .unwrap();
        assert_eq!(second.inventory_items, 1);
        assert_eq!(second.accepted_blocks, 1);
        assert!(tips_match(&source, &target));

        listener.stop().unwrap();
        drop(source);
        drop(target);
        clean_test_dir(&source_path);
        clean_test_dir(&target_path);
    }

    #[test]
    fn known_side_branch_prefix_does_not_consume_the_download_budget() {
        let source_path = test_dir("known-prefix-source");
        let target_path = test_dir("known-prefix-target");
        let source = open_shared(&source_path);
        let target = open_shared(&target_path);
        let now = unix_time_seconds().unwrap();
        let source_blocks: Vec<Block> = (0..5)
            .map(|offset| {
                source
                    .lock()
                    .unwrap()
                    .mine_once(
                        default_miner_destination(),
                        now + offset,
                        DEFAULT_MINING_ATTEMPTS,
                    )
                    .unwrap()
            })
            .collect();
        {
            let mut node = target.lock().unwrap();
            for offset in 0..6 {
                node.mine_once(
                    insecure_dev_destination(0x75),
                    now + 1 + offset,
                    DEFAULT_MINING_ATTEMPTS,
                )
                .unwrap();
            }
        }
        // The target already stores the first three source blocks as a side
        // branch beneath its own longer chain.
        for block in &source_blocks[..3] {
            crate::submit_shared_block(&target, block.clone(), now + 10).unwrap();
        }
        let active_tip = target.lock().unwrap().peer_hello().tip;
        assert!(
            !target
                .lock()
                .unwrap()
                .contains_block(source_blocks[3].block_id())
        );

        let receiver_limits = PeerLimits {
            max_blocks_per_session: 1,
            ..test_limits()
        };
        assert_eq!(
            block_sync_batch_limit(crate::DEVNET_PROFILE.network_id, receiver_limits),
            1
        );
        // Like pre-1.0.6 mainnet nodes, the source offers one id per request.
        let socket = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = socket.local_addr().unwrap();
        let listener = spawn_inbound_listener_inner(
            Arc::clone(&source),
            socket,
            receiver_limits,
            Some(SOURCE_NONCE),
        )
        .unwrap();
        let report = sync_from_peer_once_inner_with_policy(
            Arc::clone(&target),
            address,
            receiver_limits,
            PeerAddressPolicy::PrivateOnly,
            Some(TARGET_NONCE),
            None,
            false,
        )
        .unwrap();

        // One session walks the whole known prefix and still downloads the
        // first unknown block of the branch.
        assert_eq!(report.already_known, 3);
        assert_eq!(report.accepted_blocks, 1);
        assert!(
            target
                .lock()
                .unwrap()
                .contains_block(source_blocks[3].block_id())
        );
        assert_eq!(target.lock().unwrap().peer_hello().tip, active_tip);

        listener.stop().unwrap();
        drop(source);
        drop(target);
        clean_test_dir(&source_path);
        clean_test_dir(&target_path);
    }

    #[test]
    fn larger_valid_inventory_respects_receiver_budget_without_banning_peer() {
        let source_path = test_dir("heterogeneous-budget-source");
        let target_path = test_dir("heterogeneous-budget-target");
        let limited_path = test_dir("heterogeneous-budget-direct");
        let source = open_shared(&source_path);
        let target = open_shared(&target_path);
        let limited = open_shared(&limited_path);
        mine(&source, 3, unix_time_seconds().unwrap());
        let receiver_limits = PeerLimits {
            max_blocks_per_session: 1,
            ..test_limits()
        };
        // A 1.0.6 server offers its whole default allowance to a pre-1.0.6
        // client that can only take one block per session.
        let sender_limits = test_limits();
        assert_eq!(
            block_sync_batch_limit(crate::DEVNET_PROFILE.network_id, receiver_limits),
            1
        );
        assert_eq!(
            block_sync_batch_limit(crate::DEVNET_PROFILE.network_id, sender_limits),
            MAX_BLOCKS_PER_SYNC
        );
        let socket = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = socket.local_addr().unwrap();
        let source_discovery = Arc::new(PeerDiscovery::open(
            &source_path,
            source.lock().unwrap().peer_hello(),
            address,
            PeerAddressPolicy::PrivateOnly,
        ));
        let listener = spawn_inbound_listener_inner_with_policy(
            Arc::clone(&source),
            socket,
            sender_limits,
            PeerAddressPolicy::PrivateOnly,
            Some(SOURCE_NONCE),
            Some(source_discovery),
        )
        .unwrap();
        let target_address = "127.0.0.1:28447".parse().unwrap();
        let discovery = Arc::new(PeerDiscovery::open(
            &target_path,
            target.lock().unwrap().peer_hello(),
            target_address,
            PeerAddressPolicy::PrivateOnly,
        ));
        let poller = spawn_peer_polling_inner(
            Arc::clone(&target),
            StaticPeerConfig {
                listen_address: target_address,
                peers: vec![address],
                limits: receiver_limits,
                address_policy: PeerAddressPolicy::PrivateOnly,
            },
            Duration::from_secs(30),
            Some(TARGET_NONCE),
            Some(Arc::clone(&discovery)),
        )
        .unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        while target.lock().unwrap().peer_hello().height == 0
            && !discovery.security.is_banned(address.ip()).unwrap()
            && Instant::now() < deadline
        {
            thread::sleep(Duration::from_millis(5));
        }
        let banned = discovery.security.is_banned(address.ip()).unwrap();
        let height = target.lock().unwrap().peer_hello().height;
        poller.stop().unwrap();
        assert!(
            !banned,
            "a valid two-block offer must not become a resource-abuse peer ban"
        );
        assert!(
            height > 0,
            "a receiver with a smaller local budget must still make progress"
        );

        // Exercise one direct session separately, so later catch-up scheduling
        // cannot hide an accidental increase in the per-session download cap.
        let report = sync_from_peer_once_inner(
            Arc::clone(&limited),
            address,
            receiver_limits,
            Some(TARGET_NONCE),
        )
        .unwrap();
        assert_eq!(report.inventory_items, 3);
        assert_eq!(report.requested_blocks, 1);
        assert_eq!(report.accepted_blocks, 1);
        assert_eq!(limited.lock().unwrap().peer_hello().height, 1);
        listener.stop().unwrap();
        drop(source);
        drop(target);
        drop(limited);
        clean_test_dir(&source_path);
        clean_test_dir(&target_path);
        clean_test_dir(&limited_path);
    }

    #[test]
    fn new_client_keeps_progressing_against_a_server_that_serves_fewer_blocks_per_session() {
        let source_path = test_dir("old-server-source");
        let target_path = test_dir("old-server-target");
        let source = open_shared(&source_path);
        let target = open_shared(&target_path);
        mine(&source, 5, unix_time_seconds().unwrap());
        // The server behaves like a pre-1.0.6 node whose session budget
        // ends after two blocks; the client runs the default allowance.
        let server_limits = PeerLimits {
            max_blocks_per_session: 2,
            ..test_limits()
        };
        let socket = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = socket.local_addr().unwrap();
        let listener = spawn_inbound_listener_inner(
            Arc::clone(&source),
            socket,
            server_limits,
            Some(SOURCE_NONCE),
        )
        .unwrap();
        let mut sessions = 0;
        while !tips_match(&source, &target) {
            sessions += 1;
            assert!(
                sessions <= 5,
                "each session must deliver what the server allows"
            );
            let before = target.lock().unwrap().peer_hello().height;
            // The server ends the session at its own allowance; whatever it
            // did deliver stays accepted and the next session continues.
            let _ = sync_from_peer_once_inner(
                Arc::clone(&target),
                address,
                test_limits(),
                Some(TARGET_NONCE),
            );
            assert!(target.lock().unwrap().peer_hello().height > before);
        }
        assert!(sessions <= 3);
        listener.stop().unwrap();
        drop(source);
        drop(target);
        clean_test_dir(&source_path);
        clean_test_dir(&target_path);
    }

    #[test]
    fn a_sync_session_stops_requesting_at_its_fetch_budget_and_keeps_what_arrived() {
        let source_path = test_dir("fetch-budget-source");
        let target_path = test_dir("fetch-budget-target");
        let source = open_shared(&source_path);
        let target = open_shared(&target_path);
        mine(&source, 6, unix_time_seconds().unwrap());
        let socket = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = socket.local_addr().unwrap();
        let listener = spawn_inbound_listener_inner(
            Arc::clone(&source),
            socket,
            test_limits(),
            Some(SOURCE_NONCE),
        )
        .unwrap();
        // An exhausted budget stops after the first block, and the session is
        // still a success that keeps the block it downloaded.
        let report = perform_sync_from_peer_once_inner_with_policy(
            Arc::clone(&target),
            address,
            test_limits(),
            PeerAddressPolicy::PrivateOnly,
            Some(TARGET_NONCE),
            None,
            Duration::ZERO,
            false,
        )
        .unwrap();
        assert_eq!(report.inventory_items, 6);
        assert_eq!(report.requested_blocks, 1);
        assert_eq!(report.accepted_blocks, 1);
        assert_eq!(target.lock().unwrap().peer_hello().height, 1);
        // The next ordinary session continues from the advanced cursor.
        let report = sync_from_peer_once_inner(
            Arc::clone(&target),
            address,
            test_limits(),
            Some(TARGET_NONCE),
        )
        .unwrap();
        assert_eq!(report.accepted_blocks, 5);
        assert!(tips_match(&source, &target));
        listener.stop().unwrap();
        drop(source);
        drop(target);
        clean_test_dir(&source_path);
        clean_test_dir(&target_path);
    }

    #[test]
    fn fetched_blocks_are_verified_once_through_the_prefetch_lane() {
        let source_path = test_dir("prefetch-source");
        let target_path = test_dir("prefetch-target");
        let source = open_shared(&source_path);
        let target = open_shared(&target_path);
        mine(&source, 6, unix_time_seconds().unwrap());
        let socket = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = socket.local_addr().unwrap();
        let listener = spawn_inbound_listener_inner(
            Arc::clone(&source),
            socket,
            test_limits(),
            Some(SOURCE_NONCE),
        )
        .unwrap();
        let preverifier = target.lock().unwrap().block_preverifier();
        let dispatches_before = preverifier.worker_dispatches.load(Ordering::Relaxed);
        let prefetched_before = preverifier.prefetched_blocks.load(Ordering::Relaxed);
        let report = sync_from_peer_once_inner(
            Arc::clone(&target),
            address,
            test_limits(),
            Some(TARGET_NONCE),
        )
        .unwrap();
        assert_eq!(report.inventory_items, 6);
        assert_eq!(report.requested_blocks, 6);
        assert_eq!(report.accepted_blocks, 6);
        assert!(tips_match(&source, &target));
        // Every block is verified exactly once: a pre-warmed proof is reused by
        // the ordered submission instead of being checked a second time.
        assert_eq!(
            preverifier.worker_dispatches.load(Ordering::Relaxed) - dispatches_before,
            6
        );
        let parallel = thread::available_parallelism().map_or(1, usize::from) >= 3;
        assert_eq!(
            preverifier.prefetched_blocks.load(Ordering::Relaxed) - prefetched_before,
            if parallel { 6 } else { 0 }
        );
        assert_eq!(
            preverifier.prefetched_block_slots().load(Ordering::Relaxed),
            0
        );
        listener.stop().unwrap();
        drop(source);
        drop(target);
        clean_test_dir(&source_path);
        clean_test_dir(&target_path);
    }

    #[test]
    fn fetched_blocks_outlive_a_busy_verifier_but_not_other_errors() {
        let path = test_dir("fetched-retry");
        let node = open_shared(&path);
        let block = node
            .lock()
            .unwrap()
            .mine_once(
                default_miner_destination(),
                unix_time_seconds().unwrap(),
                DEFAULT_MINING_ATTEMPTS,
            )
            .unwrap();
        let script = |outcomes: Vec<Result<u64, NodeError>>| {
            let mut outcomes = outcomes.into_iter();
            let calls = Arc::new(AtomicUsize::new(0));
            let counter = Arc::clone(&calls);
            let submit = move |_block: Block, _accepted_at: u64, _request: RemoteProofRequest| {
                counter.fetch_add(1, Ordering::Relaxed);
                outcomes.next().expect("scripted outcome")
            };
            (calls, submit)
        };

        // Two busy answers, then acceptance: the block is kept and accepted.
        let (calls, submit) = script(vec![
            Err(NodeError::ProofVerificationQueueTimeout),
            Err(NodeError::ProofVerificationQueueFull),
            Ok(1),
        ]);
        assert!(submit_fetched_block_with(block.clone(), None, submit).unwrap());
        assert_eq!(calls.load(Ordering::Relaxed), 3);

        // A verifier that stays busy still ends the session, bounded.
        let (calls, submit) = script(vec![
            Err(NodeError::ProofVerificationQueueTimeout),
            Err(NodeError::ProofVerificationQueueTimeout),
            Err(NodeError::ProofVerificationQueueTimeout),
        ]);
        assert!(matches!(
            submit_fetched_block_with(block.clone(), None, submit),
            Err(P2pError::Node(NodeError::ProofVerificationQueueTimeout))
        ));
        assert_eq!(
            calls.load(Ordering::Relaxed),
            MAX_FETCHED_BLOCK_SUBMIT_ATTEMPTS
        );

        // Duplicates and every other error behave exactly as before: no retry.
        let (calls, submit) = script(vec![Err(NodeError::DuplicateBlock(block.block_id()))]);
        assert!(!submit_fetched_block_with(block.clone(), None, submit).unwrap());
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        let (calls, submit) = script(vec![Err(NodeError::StaleBlockAdmission)]);
        assert!(submit_fetched_block_with(block.clone(), None, submit).is_err());
        assert_eq!(calls.load(Ordering::Relaxed), 1);

        // Local shutdown stops the retries at once.
        let stopping = Arc::new(AtomicBool::new(true));
        let (calls, submit) = script(vec![Err(NodeError::ProofVerificationQueueTimeout), Ok(1)]);
        assert!(submit_fetched_block_with(block, Some(stopping), submit).is_err());
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        drop(node);
        clean_test_dir(&path);
    }

    #[test]
    fn sync_inventory_above_protocol_offer_limit_remains_resource_abuse() {
        let path = test_dir("oversized-sync-offer");
        let target = open_shared(&path);
        let mut hello = target.lock().unwrap().peer_hello();
        hello.node_nonce = SOURCE_NONCE;
        let socket = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = socket.local_addr().unwrap();
        let server = thread::spawn(move || {
            let mut connection = accept_test_peer(socket, hello);
            assert!(matches!(
                connection.receive().unwrap(),
                PeerMessage::GetHeaders { .. }
            ));
            let block_ids = (1..=MAX_BLOCKS_PER_SYNC + 1)
                .map(|value| [value as u8; 32])
                .collect();
            connection
                .send(PeerMessage::Inventory { block_ids })
                .unwrap();
            assert!(matches!(
                connection.receive(),
                Err(PeerError::ConnectionClosed)
            ));
        });
        let limits = PeerLimits {
            max_blocks_per_session: 1,
            ..test_limits()
        };
        let error =
            sync_from_peer_once_inner(Arc::clone(&target), address, limits, Some(TARGET_NONCE))
                .unwrap_err();
        assert!(matches!(
            error,
            P2pError::Peer(PeerError::CountLimit {
                field: "sync inventory",
                actual: 17,
                max: MAX_BLOCKS_PER_SYNC,
            })
        ));
        let (penalty, reason) = outbound_reputation_penalty(&error);
        assert_eq!(penalty, RESOURCE_ABUSE_PENALTY);
        let security = PeerSecurity::default();
        assert!(
            security
                .record_failure(address.ip(), penalty, reason)
                .unwrap()
        );
        assert!(security.is_banned(address.ip()).unwrap());
        assert_eq!(target.lock().unwrap().peer_hello().height, 0);
        server.join().unwrap();
        drop(target);
        clean_test_dir(&path);
    }

    fn wait_for_failed_inbound_sessions(node: &Arc<Mutex<Node>>, failed: u64) {
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let recorded = node
                .lock()
                .unwrap()
                .status()
                .unwrap()
                .peers
                .iter()
                .filter(|peer| peer.direction == PeerDirection::Inbound)
                .map(|peer| peer.failed_sessions)
                .sum::<u64>();
            if recorded >= failed || Instant::now() >= deadline {
                assert!(
                    recorded >= failed,
                    "inbound session outcome was not recorded"
                );
                return;
            }
            thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn larger_valid_relay_respects_receiver_budget_without_banning_peer() {
        let source_path = test_dir("heterogeneous-relay-source");
        let target_path = test_dir("heterogeneous-relay-target");
        let source = open_shared(&source_path);
        let target = open_shared(&target_path);
        let start_time = unix_time_seconds().unwrap();
        let blocks = (0..3)
            .map(|offset| {
                source
                    .lock()
                    .unwrap()
                    .mine_once(
                        default_miner_destination(),
                        start_time + offset,
                        DEFAULT_MINING_ATTEMPTS,
                    )
                    .unwrap()
            })
            .collect::<Vec<_>>();
        let network_id = source.lock().unwrap().peer_hello().network_id;
        // The receiver admits one block frame per session, never a second one.
        let receiver_limits = PeerLimits {
            max_blocks_per_session: 1,
            ..test_limits()
        };
        let sender_limits = test_limits();
        assert!(block_sync_batch_limit(network_id, sender_limits) >= blocks.len());

        let socket = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = socket.local_addr().unwrap();
        let listener = spawn_inbound_listener_inner(
            Arc::clone(&target),
            socket,
            receiver_limits,
            Some(TARGET_NONCE),
        )
        .unwrap();

        // The sender offers its whole valid, protocol-sized batch. The
        // receiver accepts what fits its own budget and closes the session at
        // the next block frame instead of treating the peer as an abuser.
        for (session, expected_height) in [1_u64, 2, 3].into_iter().enumerate() {
            let result = relay_blocks_to_peer_once_inner_with_policy(
                Arc::clone(&source),
                address,
                sender_limits,
                PeerAddressPolicy::PrivateOnly,
                Some(SOURCE_NONCE),
                None,
            );
            if expected_height < blocks.len() as u64 {
                assert!(
                    result.is_err(),
                    "the receiver must close the over-budget session"
                );
                wait_for_failed_inbound_sessions(&target, session as u64 + 1);
            } else {
                assert_eq!(result.unwrap().accepted_blocks, 1);
            }
            assert!(
                !listener.peer_is_temporarily_banned(address.ip()).unwrap(),
                "a valid block stream above the receiver budget must not ban the sender"
            );
            assert_eq!(
                target.lock().unwrap().peer_hello().height,
                expected_height,
                "each relay session must still deliver the block that fits"
            );
        }
        assert!(tips_match(&source, &target));

        listener.stop().unwrap();
        drop(source);
        drop(target);
        clean_test_dir(&source_path);
        clean_test_dir(&target_path);
    }

    #[test]
    fn listener_keeps_serving_after_accept_fails() {
        let source_path = test_dir("accept-failure-source");
        let target_path = test_dir("accept-failure-target");
        let source = open_shared(&source_path);
        let target = open_shared(&target_path);
        source
            .lock()
            .unwrap()
            .mine_once(
                default_miner_destination(),
                unix_time_seconds().unwrap(),
                DEFAULT_MINING_ATTEMPTS,
            )
            .unwrap();

        let socket = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = socket.local_addr().unwrap();
        socket.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let security = Arc::new(PeerSecurity::default());
        register_peer_security(&target, &security).unwrap();
        let options = InboundPeerOptions {
            address_policy: PeerAddressPolicy::PrivateOnly,
            nonce_override: Some(TARGET_NONCE),
            cancellation: Some(Arc::clone(&stop)),
            discovery: None,
            security,
        };
        // The first accepts fail: once the way a connection dropped before it
        // is taken does, once with a failure of another kind.
        let mut failures = [
            io::ErrorKind::ConnectionAborted,
            io::ErrorKind::PermissionDenied,
        ]
        .into_iter();
        let accept = move || match failures.next() {
            Some(kind) => Err(io::Error::from(kind)),
            None => socket.accept(),
        };
        let listener = {
            let target = Arc::clone(&target);
            let stop = Arc::clone(&stop);
            thread::spawn(move || {
                listener_loop(
                    target,
                    accept,
                    test_limits(),
                    stop,
                    Arc::new(ActiveSocketRegistry::default()),
                    options,
                )
            })
        };

        let relayed = relay_blocks_to_peer_once_inner_with_policy(
            Arc::clone(&source),
            address,
            test_limits(),
            PeerAddressPolicy::PrivateOnly,
            Some(SOURCE_NONCE),
            None,
        )
        .expect("the listener must still take the next connection");
        assert_eq!(relayed.accepted_blocks, 1);
        assert_eq!(target.lock().unwrap().peer_hello().height, 1);

        stop.store(true, Ordering::Release);
        listener.join().unwrap().unwrap();
        drop(source);
        drop(target);
        clean_test_dir(&source_path);
        clean_test_dir(&target_path);
    }

    #[test]
    fn inbound_message_floods_and_oversized_frames_remain_resource_abuse() {
        for error in [
            PeerError::PeerBudgetExceeded,
            PeerError::PayloadTooLarge { actual: 2, max: 1 },
            PeerError::CountLimit {
                field: "test",
                actual: 2,
                max: 1,
            },
        ] {
            assert_eq!(
                inbound_reputation_penalty(&P2pError::Peer(error), true).0,
                RESOURCE_ABUSE_PENALTY
            );
        }
    }

    #[test]
    fn slow_inbound_peer_after_handshake_is_not_banned_for_transport_churn() {
        let path = test_dir("slow-handshaken-peer");
        let shared = open_shared(&path);
        let security = Arc::new(PeerSecurity::default());
        let loopback: IpAddr = "127.0.0.1".parse().unwrap();
        // Earlier transient failures leave the address one penalty short of a ban.
        assert!(
            !security
                .record_failure(
                    loopback,
                    PEER_BAN_SCORE - TRANSIENT_FAILURE_PENALTY,
                    "earlier transport churn",
                )
                .unwrap()
        );
        let client_hello = with_nonce(shared.lock().unwrap().peer_hello(), Some(SOURCE_NONCE));

        // A handshaken peer that pauses past the idle timeout, as a stock
        // client does while its node validates, ends the session unpenalized.
        // A connection that never sends its hello is still churn.
        for (sends_hello, banned_after) in [(true, false), (false, true)] {
            let socket = TcpListener::bind("127.0.0.1:0").unwrap();
            let address = socket.local_addr().unwrap();
            let client = thread::spawn(move || {
                let mut stream = Some(TcpStream::connect(address).unwrap());
                let mut connection = None;
                if sends_hello {
                    let mut handshaken = PeerConnection::from_stream(
                        stream.take().unwrap(),
                        PeerSession::new(client_hello, test_limits()).unwrap(),
                    )
                    .unwrap();
                    handshaken.send_hello().unwrap();
                    assert!(matches!(
                        handshaken.receive().unwrap(),
                        PeerMessage::Hello(_)
                    ));
                    connection = Some(handshaken);
                }
                thread::sleep(test_limits().idle_timeout + Duration::from_millis(500));
                drop((stream, connection));
            });
            let (stream, _) = socket.accept().unwrap();
            let error = respond_to_peer_inner_with_options(
                Arc::clone(&shared),
                stream,
                test_limits(),
                InboundPeerOptions {
                    address_policy: PeerAddressPolicy::PrivateOnly,
                    nonce_override: Some(TARGET_NONCE),
                    cancellation: None,
                    discovery: None,
                    security: Arc::clone(&security),
                },
            )
            .unwrap_err();
            assert!(matches!(error, P2pError::Peer(PeerError::IdleTimeout)));
            assert_eq!(security.is_banned(loopback).unwrap(), banned_after);
            client.join().unwrap();
        }
        drop(shared);
        clean_test_dir(&path);
    }

    #[test]
    fn single_block_batches_continue_a_competing_branch_across_sessions() {
        check_single_block_fork_continuation(false, false);
    }

    #[test]
    fn single_block_sync_crosses_a_known_active_prefix_after_sparse_locator() {
        let source_path = test_dir("sparse-active-prefix-source");
        let target_path = test_dir("sparse-active-prefix-target");
        let source = open_shared(&source_path);
        let target = open_shared(&target_path);
        let now = unix_time_seconds().unwrap();
        for offset in 0..16 {
            let block = source
                .lock()
                .unwrap()
                .mine_once(
                    default_miner_destination(),
                    now + offset,
                    DEFAULT_MINING_ATTEMPTS,
                )
                .unwrap();
            target
                .lock()
                .unwrap()
                .submit_block(block, now + offset)
                .unwrap();
        }
        mine(&target, 13, now + 100);
        mine(&source, 14, now + 16);
        let (common_tip, first_known, expected_progress) = {
            let node = source.lock().unwrap();
            (
                node.active_block_id_at_height(16).unwrap(),
                node.active_block_id_at_height(14).unwrap(),
                (14..=30)
                    .map(|height| node.active_block_id_at_height(height).unwrap())
                    .collect::<Vec<_>>(),
            )
        };
        let locator = target.lock().unwrap().block_locator(MAX_BLOCKS_PER_SYNC);
        assert!(!locator.contains(&common_tip));
        assert_eq!(
            source.lock().unwrap().inventory_after(&locator, [0; 32], 1),
            vec![first_known],
            "the sparse locator must initially return a known active block before the fork"
        );
        let limits = PeerLimits {
            max_blocks_per_session: 1,
            ..test_limits()
        };
        assert_eq!(
            block_sync_batch_limit(crate::DEVNET_PROFILE.network_id, limits),
            1
        );
        let socket = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = socket.local_addr().unwrap();
        let listener =
            spawn_inbound_listener_inner(Arc::clone(&source), socket, limits, Some(SOURCE_NONCE))
                .unwrap();
        let observation = observed_address(PeerDirection::Outbound, address);
        // The first session walks the three known active blocks and downloads
        // the first fork block; every later session downloads one block.
        for (session, expected_cursor) in expected_progress.into_iter().skip(3).enumerate() {
            let report =
                sync_from_peer_once_inner(Arc::clone(&target), address, limits, Some(TARGET_NONCE))
                    .unwrap();
            let cursor = target
                .lock()
                .unwrap()
                .peer_sync_locator(&observation, MAX_BLOCKS_PER_SYNC)
                .1;
            assert_eq!(report.inventory_items, if session == 0 { 4 } else { 1 });
            assert_eq!(
                cursor,
                Some(expected_cursor),
                "session {session} repeated a known active prefix: requested={}, accepted={}, already_known={}",
                report.requested_blocks,
                report.accepted_blocks,
                report.already_known
            );
            assert_eq!(report.already_known, if session == 0 { 3 } else { 0 });
            assert_eq!(report.accepted_blocks, 1);
        }
        assert!(tips_match(&source, &target));
        assert_eq!(target.lock().unwrap().peer_hello().height, 30);
        listener.stop().unwrap();
        drop(source);
        drop(target);
        clean_test_dir(&source_path);
        clean_test_dir(&target_path);
    }

    #[test]
    fn single_block_fork_continuation_recovers_after_receiver_restart() {
        check_single_block_fork_continuation(true, false);
    }

    #[test]
    fn single_block_fork_continuation_survives_a_changing_remote_tip() {
        check_single_block_fork_continuation(false, true);
    }

    #[test]
    fn repeated_competing_forks_reuse_state_while_both_tips_move() {
        fn mine_active(node: &Arc<Mutex<Node>>, timestamp: u64, payout: u8) -> Block {
            let block = {
                let node = node.lock().unwrap();
                let template = node
                    .build_template(insecure_dev_destination(payout), timestamp)
                    .unwrap();
                let proof = node
                    .verifier
                    .mine(&template.challenge, 0, DEFAULT_MINING_ATTEMPTS)
                    .unwrap();
                Block {
                    version: cmfd_consensus::BLOCK_VERSION,
                    challenge: template.challenge,
                    proof,
                    coinbase: template.coinbase,
                    transactions: template.transactions,
                }
            };
            // Accepted at the wall clock, as the blocks fetched below are: a
            // competing block is then never late.
            crate::submit_shared_block(node, block.clone(), unix_time_seconds().unwrap()).unwrap();
            block
        }

        let source_path = test_dir("repeated-fork-state-source");
        let target_path = test_dir("repeated-fork-state-target");
        let source = open_shared(&source_path);
        let target = open_shared(&target_path);
        let start = unix_time_seconds().unwrap().saturating_sub(600);
        for offset in 0..16 {
            let block = mine_active(&source, start + offset, 0x81);
            target
                .lock()
                .unwrap()
                .submit_block(block, start + offset)
                .unwrap();
        }
        // Exercise production branch admission with cheap deterministic V2
        // proofs; this is a state-reuse regression, not a V4 speed benchmark.
        target.lock().unwrap().profile.proof = crate::ProofProfile::ProductionV4;
        let replayed = Arc::clone(&target.lock().unwrap().block_preverifier.replay_state_blocks);
        let limits = PeerLimits {
            max_blocks_per_session: 1,
            ..test_limits()
        };
        assert_eq!(
            block_sync_batch_limit(crate::DEVNET_PROFILE.network_id, limits),
            1
        );
        let socket = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = socket.local_addr().unwrap();
        let listener =
            spawn_inbound_listener_inner(Arc::clone(&source), socket, limits, Some(SOURCE_NONCE))
                .unwrap();

        for round in 0..3 {
            assert!(tips_match(&source, &target));
            let round_replays = replayed.load(Ordering::Relaxed);
            let timestamp = start + 100 + round * 100;
            let transaction = {
                let mut node = source.lock().unwrap();
                let tip = node.peer_hello().tip;
                let funding = decode_block(
                    &node.canonical_block(tip).unwrap().unwrap(),
                    node.peer_hello().network_id,
                )
                .unwrap();
                spend_community_output(&node, &funding, 10)
            };
            let source_output = OutPoint {
                txid: transaction.txid(),
                index: 0,
            };
            let mut competing_transaction = transaction.clone();
            competing_transaction.outputs[0].lock = OutputLock::Key(insecure_dev_destination(0x92));
            competing_transaction
                .sign_all(&[&SigningKey::from_slice(&[0x12; 32]).unwrap()])
                .unwrap();
            let target_output = OutPoint {
                txid: competing_transaction.txid(),
                index: 0,
            };
            source
                .lock()
                .unwrap()
                .submit_transaction(transaction)
                .unwrap();
            target
                .lock()
                .unwrap()
                .submit_transaction(competing_transaction)
                .unwrap();
            for offset in 1..=3 {
                mine_active(&source, timestamp + offset, 0x81);
            }
            mine_active(&target, timestamp + 21, 0x91);
            let mut local_tip = mine_active(&target, timestamp + 22, 0x91).block_id();
            let mut warmed_replays = None;

            for session in 0..5 {
                let report = sync_from_peer_once_inner(
                    Arc::clone(&target),
                    address,
                    limits,
                    Some(TARGET_NONCE),
                )
                .unwrap();
                assert_eq!(report.inventory_items, 1);
                assert_eq!(report.requested_blocks, 1);
                assert_eq!(report.accepted_blocks, 1);
                assert_eq!(report.already_known, 0);
                let completed_replays = replayed.load(Ordering::Relaxed);
                if let Some(warmed) = warmed_replays {
                    assert_eq!(
                        completed_replays, warmed,
                        "round {round} session {session} replayed ancestors instead of reusing the validated side tip"
                    );
                } else {
                    assert!(
                        completed_replays - round_replays
                            <= crate::ACTIVE_BRANCH_CHECKPOINT_INTERVAL,
                        "round {round} lost its recent active anchor before the next fork"
                    );
                    warmed_replays = Some(completed_replays);
                }
                if session < 3 {
                    let node = target.lock().unwrap();
                    assert_eq!(
                        node.peer_hello().tip,
                        local_tip,
                        "equal or lower work must not switch branches"
                    );
                    assert!(node.state.utxos().get(&target_output).is_some());
                    assert!(node.state.utxos().get(&source_output).is_none());
                }
                if session == 0 {
                    // Change both tips while the target retains a validated
                    // side branch. A new local revision must not lose it.
                    local_tip = mine_active(&target, timestamp + 23, 0x91).block_id();
                    mine_active(&source, timestamp + 4, 0x81);
                } else if session == 1 {
                    mine_active(&source, timestamp + 5, 0x81);
                }
            }
            assert!(tips_match(&source, &target));
            let source_node = source.lock().unwrap();
            let target_node = target.lock().unwrap();
            assert_eq!(source_node.cumulative_work(), target_node.cumulative_work());
            assert_eq!(
                source_node.state.encode_local_snapshot().unwrap(),
                target_node.state.encode_local_snapshot().unwrap(),
                "round {round} must converge on the exact transaction and chain state"
            );
            assert!(target_node.state.utxos().get(&source_output).is_some());
            assert!(target_node.state.utxos().get(&target_output).is_none());
        }
        listener.stop().unwrap();
        drop(source);
        drop(target);
        clean_test_dir(&source_path);
        clean_test_dir(&target_path);
    }

    fn check_single_block_fork_continuation(restart: bool, grow: bool) {
        let source_path = test_dir("single-fork-source");
        let target_path = test_dir("single-fork-target");
        let source = open_shared(&source_path);
        let mut target = open_shared(&target_path);
        let now = unix_time_seconds().unwrap();
        mine(&source, 4, now);
        mine(&target, 2, now + 20);
        let limits = PeerLimits {
            max_blocks_per_session: 1,
            ..test_limits()
        };
        assert_eq!(
            block_sync_batch_limit(crate::DEVNET_PROFILE.network_id, limits),
            1
        );
        let socket = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = socket.local_addr().unwrap();
        let listener =
            spawn_inbound_listener_inner(Arc::clone(&source), socket, limits, Some(SOURCE_NONCE))
                .unwrap();
        let total_blocks = 4 + usize::from(grow);
        let mut fetched = 0;
        let mut session = 0;
        while fetched < total_blocks {
            let report =
                sync_from_peer_once_inner(Arc::clone(&target), address, limits, Some(TARGET_NONCE))
                    .unwrap();
            assert_eq!(report.inventory_items, 1);
            assert_eq!(
                report.accepted_blocks, 1,
                "session {session} repeated a known side-chain prefix instead of continuing"
            );
            fetched += 1;
            if session == 0 {
                if grow {
                    mine(&source, 1, now + 4);
                }
                if restart {
                    drop(target);
                    target = Arc::new(Mutex::new(
                        Node::open_with_profile(&target_path, crate::DEVNET_PROFILE).unwrap(),
                    ));
                    let recovered = sync_from_peer_once_inner(
                        Arc::clone(&target),
                        address,
                        limits,
                        Some(TARGET_NONCE),
                    )
                    .unwrap();
                    // The restarted receiver walks the stored block and
                    // continues with the next one in the same session.
                    assert_eq!(recovered.already_known, 1);
                    assert_eq!(recovered.accepted_blocks, 1);
                    fetched += 1;
                }
            }
            session += 1;
        }
        assert!(tips_match(&source, &target));
        listener.stop().unwrap();
        drop(source);
        drop(target);
        clean_test_dir(&source_path);
        clean_test_dir(&target_path);
    }

    #[test]
    fn a_late_heavier_branch_is_fetched_while_held_off_and_followed_past_its_extra_work() {
        let source_path = test_dir("late-branch-source");
        let target_path = test_dir("late-branch-target");
        let source = open_shared(&source_path);
        let mut target = open_shared(&target_path);
        let now = unix_time_seconds().unwrap();
        // The target accepted its own block ten minutes ago. The source's
        // branch is fetched now, so it is about ten minutes late.
        mine(&target, 1, now - 600);
        mine(&source, 2, now);
        let local_tip = target.lock().unwrap().peer_hello().tip;
        // The fetched blocks take production branch admission, on cheap
        // deterministic V2 proofs.
        target.lock().unwrap().profile.proof = crate::ProofProfile::ProductionV4;
        let (listener, address) = start_listener(Arc::clone(&source), SOURCE_NONCE);

        let mut source_blocks = 2_u64;
        let mut new_blocks = 2;
        let mut held_off_with_more_work = 0;
        let mut restarted = false;
        loop {
            let report = sync_from_peer_once_inner(
                Arc::clone(&target),
                address,
                test_limits(),
                Some(TARGET_NONCE),
            )
            .unwrap();
            // A held-off branch is still fetched as it grows, and only its
            // new blocks.
            assert_eq!(report.accepted_blocks, new_blocks);
            let source_tip = source.lock().unwrap().peer_hello().tip;
            let passed = {
                let node = target.lock().unwrap();
                let local = &node.index.blocks[&local_tip];
                let first = node.index.ancestor_at_height(source_tip, 1).unwrap();
                let lateness = node.index.blocks[&first].accepted_at() - local.accepted_at();
                assert!(lateness >= 600);
                let extra_blocks = crate::late_branch::late_branch_extra_blocks(lateness);
                let required = local.cumulative_work
                    + cmfd_consensus::block_work(local.locator.target).unwrap()
                        * primitive_types::U512::from(extra_blocks);
                let branch_work = node.index.blocks[&source_tip].cumulative_work;
                assert!(branch_work > local.cumulative_work);
                branch_work > required
            };
            assert_eq!(tips_match(&source, &target), passed);
            if passed {
                break;
            }
            assert_eq!(target.lock().unwrap().peer_hello().tip, local_tip);
            held_off_with_more_work += 1;
            if held_off_with_more_work == 2 {
                // A restart while the branch is held off keeps the tip.
                drop(target);
                target = Arc::new(Mutex::new(
                    Node::open_with_profile(&target_path, crate::DEVNET_PROFILE).unwrap(),
                ));
                assert_eq!(target.lock().unwrap().peer_hello().tip, local_tip);
                target.lock().unwrap().profile.proof = crate::ProofProfile::ProductionV4;
                restarted = true;
            }
            assert!(source_blocks < 40, "the branch never passed its extra work");
            mine(&source, 1, now + source_blocks);
            source_blocks += 1;
            new_blocks = 1;
        }
        assert!(restarted);
        // After the restart the branch's state was rebuilt from its blocks.
        assert!(
            target
                .lock()
                .unwrap()
                .block_preverifier
                .replay_state_blocks
                .load(Ordering::Relaxed)
                > 0
        );
        assert_eq!(
            source.lock().unwrap().cumulative_work(),
            target.lock().unwrap().cumulative_work()
        );

        listener.stop().unwrap();
        drop(source);
        drop(target);
        clean_test_dir(&source_path);
        clean_test_dir(&target_path);
    }

    #[test]
    fn longer_fork_converges_without_trusting_advertised_work() {
        let source_path = test_dir("fork-source");
        let target_path = test_dir("fork-target");
        let source = open_shared(&source_path);
        let target = open_shared(&target_path);
        let now = unix_time_seconds().unwrap();
        mine(&source, 2, now);
        mine(&target, 1, now + 20);
        assert!(!tips_match(&source, &target));
        let (listener, address) = start_listener(Arc::clone(&source), SOURCE_NONCE);

        let report = sync_from_peer_once_inner(
            Arc::clone(&target),
            address,
            test_limits(),
            Some(TARGET_NONCE),
        )
        .unwrap();
        assert_eq!(report.accepted_blocks, 2);
        assert!(tips_match(&source, &target));
        assert_eq!(
            source.lock().unwrap().cumulative_work(),
            target.lock().unwrap().cumulative_work()
        );

        listener.stop().unwrap();
        drop(source);
        drop(target);
        clean_test_dir(&source_path);
        clean_test_dir(&target_path);
    }

    #[test]
    fn single_block_push_batches_continue_a_competing_branch() {
        let source_path = test_dir("single-push-source");
        let target_path = test_dir("single-push-target");
        let source = open_shared(&source_path);
        let target = open_shared(&target_path);
        let now = unix_time_seconds().unwrap();
        mine(&source, 4, now);
        mine(&target, 2, now + 20);
        let target_branch = {
            let mut node = target.lock().unwrap();
            let genesis = node.block_locator(1);
            node.inventory_after(&genesis, [0; 32], 2)
                .into_iter()
                .map(|id| {
                    decode_block(
                        &node.canonical_block(id).unwrap().unwrap(),
                        crate::DEVNET_PROFILE.network_id,
                    )
                    .unwrap()
                })
                .collect::<Vec<_>>()
        };
        for block in target_branch {
            source
                .lock()
                .unwrap()
                .submit_block(block, now + 30)
                .unwrap();
        }
        let limits = PeerLimits {
            max_blocks_per_session: 1,
            ..test_limits()
        };
        let socket = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = socket.local_addr().unwrap();
        let listener =
            spawn_inbound_listener_inner(Arc::clone(&target), socket, limits, Some(TARGET_NONCE))
                .unwrap();
        for session in 0..4 {
            let report = relay_blocks_to_peer_once_inner_with_policy(
                Arc::clone(&source),
                address,
                limits,
                PeerAddressPolicy::PrivateOnly,
                Some(SOURCE_NONCE),
                None,
            )
            .unwrap();
            assert_eq!(report.offered_blocks, 1);
            assert_eq!(
                report.accepted_blocks, 1,
                "push session {session} repeated an acknowledged prefix"
            );
        }
        assert!(tips_match(&source, &target));
        listener.stop().unwrap();
        drop(source);
        drop(target);
        clean_test_dir(&source_path);
        clean_test_dir(&target_path);
    }

    #[test]
    fn block_then_transaction_pull_propagates_between_two_nodes() {
        let source_path = test_dir("transaction-source");
        let target_path = test_dir("transaction-target");
        let source = open_shared(&source_path);
        let target = open_shared(&target_path);
        let funding = source
            .lock()
            .unwrap()
            .mine_once(
                default_miner_destination(),
                unix_time_seconds().unwrap(),
                DEFAULT_MINING_ATTEMPTS,
            )
            .unwrap();
        let transaction = {
            let node = source.lock().unwrap();
            spend_community_output(&node, &funding, 10)
        };
        let txid = transaction.txid();
        source
            .lock()
            .unwrap()
            .submit_transaction(transaction)
            .unwrap();
        let (listener, address) = start_listener(Arc::clone(&source), SOURCE_NONCE);

        let report = sync_from_peer_once_inner(
            Arc::clone(&target),
            address,
            test_limits(),
            Some(TARGET_NONCE),
        )
        .unwrap();
        assert_eq!(report.accepted_blocks, 1);
        assert_eq!(report.transaction_inventory_items, 1);
        assert_eq!(report.requested_transactions, 1);
        assert_eq!(report.accepted_transactions, 1);
        assert_eq!(report.rejected_transactions, 0);
        assert!(tips_match(&source, &target));
        let target_txids: Vec<_> = target
            .lock()
            .unwrap()
            .mempool_entries()
            .map(|entry| entry.txid)
            .collect();
        assert_eq!(target_txids, vec![txid]);

        let second = sync_from_peer_once_inner(
            Arc::clone(&target),
            address,
            test_limits(),
            Some(TARGET_NONCE),
        )
        .unwrap();
        assert!(second.up_to_date());
        assert_eq!(second.transaction_inventory_items, 1);
        assert_eq!(second.already_known_transactions, 1);
        assert_eq!(second.requested_transactions, 0);

        listener.stop().unwrap();
        drop(source);
        drop(target);
        clean_test_dir(&source_path);
        clean_test_dir(&target_path);
    }

    #[test]
    fn outbound_relay_propagates_wallet_transaction_to_static_peer() {
        let wallet_path = test_dir("transaction-relay-wallet");
        let seed_path = test_dir("transaction-relay-seed");
        let wallet = open_shared(&wallet_path);
        let seed = open_shared(&seed_path);
        let funding = wallet
            .lock()
            .unwrap()
            .mine_once(
                default_miner_destination(),
                unix_time_seconds().unwrap(),
                DEFAULT_MINING_ATTEMPTS,
            )
            .unwrap();
        let transaction = {
            let node = wallet.lock().unwrap();
            spend_community_output(&node, &funding, 10)
        };
        let txid = transaction.txid();
        wallet
            .lock()
            .unwrap()
            .submit_transaction(transaction)
            .unwrap();
        let (listener, address) = start_listener(Arc::clone(&seed), TARGET_NONCE);

        let report = relay_blocks_to_peer_once_inner_with_policy(
            Arc::clone(&wallet),
            address,
            test_limits(),
            PeerAddressPolicy::PrivateOnly,
            Some(SOURCE_NONCE),
            None,
        )
        .unwrap();
        assert_eq!(report.offered_blocks, 1);
        assert_eq!(report.offered_transactions, 1);

        let deadline = Instant::now() + Duration::from_secs(2);
        while seed.lock().unwrap().mempool_entries().len() != 1 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        let seed_txids: Vec<_> = seed
            .lock()
            .unwrap()
            .mempool_entries()
            .map(|entry| entry.txid)
            .collect();
        assert_eq!(seed_txids, vec![txid]);

        let second = relay_blocks_to_peer_once_inner_with_policy(
            Arc::clone(&wallet),
            address,
            test_limits(),
            PeerAddressPolicy::PrivateOnly,
            Some(SOURCE_NONCE),
            None,
        )
        .unwrap();
        assert_eq!(second.offered_blocks, 0);
        assert_eq!(second.offered_transactions, 0);

        listener.stop().unwrap();
        drop(wallet);
        drop(seed);
        clean_test_dir(&wallet_path);
        clean_test_dir(&seed_path);
    }

    #[test]
    fn transaction_peer_fault_classification_excludes_local_state_and_policy() {
        let outpoint = OutPoint {
            txid: [0x31; 32],
            index: 0,
        };
        let nonpunitive = [
            NodeError::DuplicateMempoolTransaction([0x32; 32]),
            NodeError::MempoolUnconfirmedInput(outpoint),
            NodeError::MempoolInputConflict(outpoint),
            NodeError::ExchangeWithdrawalInputReserved(outpoint),
            NodeError::ExchangeWithdrawalReservationMismatch(outpoint),
            NodeError::ExchangeCustodyV3WalletExclusive,
            NodeError::MempoolTransactionLimit,
            NodeError::MempoolByteLimit,
            NodeError::MempoolCloseLimit,
            NodeError::MempoolFeeTooLow {
                required: 2,
                actual: 1,
            },
            NodeError::Chain(ChainError::MissingInput),
            NodeError::Chain(ChainError::ImmatureInput(100)),
            NodeError::Chain(ChainError::DuplicateInput),
            NodeError::Chain(ChainError::WrongOwner),
            NodeError::Chain(ChainError::WrongWitness),
            NodeError::Chain(ChainError::CreatesValue),
            NodeError::Chain(ChainError::FeeTooLow {
                required: 2,
                actual: 1,
            }),
            NodeError::Chain(ChainError::AmountOverflow),
            NodeError::Chain(ChainError::ChannelCloseShape),
            NodeError::Chain(ChainError::BlockTransactionLimit),
            NodeError::Chain(ChainError::BlockAggregateLimit),
            NodeError::Chain(ChainError::BlockSignatureLimit),
        ];
        for error in nonpunitive {
            assert!(!transaction_rejection_is_peer_fault(&error), "{error}");
        }
        let intrinsic = [
            NodeError::Chain(ChainError::WrongNetwork),
            NodeError::Chain(ChainError::UnsupportedTransactionVersion),
            NodeError::Chain(ChainError::NoInputs),
            NodeError::Chain(ChainError::NoOutputs),
            NodeError::Chain(ChainError::ZeroValueOutput),
            NodeError::Chain(ChainError::MalformedSignature),
            NodeError::Chain(ChainError::InvalidSignature),
            NodeError::Chain(ChainError::TransactionInputLimit),
            NodeError::Chain(ChainError::TransactionOutputLimit),
            NodeError::Chain(ChainError::SignatureLength),
            NodeError::Wire(WireError::SignatureLength { actual: 63 }),
        ];
        for error in intrinsic {
            assert!(transaction_rejection_is_peer_fault(&error), "{error}");
        }
        let malformed_frame =
            P2pError::Peer(PeerError::ConsensusWire(WireError::SignatureLength {
                actual: 63,
            }));
        assert_eq!(
            inbound_reputation_penalty(&malformed_frame, true).0,
            PROTOCOL_VIOLATION_PENALTY
        );
    }

    #[test]
    fn relayed_invalid_signatures_still_ban_the_peer() {
        let path = test_dir("invalid-signature-relay");
        let target = open_shared(&path);
        let invalid = {
            let mut node = target.lock().unwrap();
            let funding = node
                .mine_once(
                    default_miner_destination(),
                    unix_time_seconds().unwrap(),
                    DEFAULT_MINING_ATTEMPTS,
                )
                .unwrap();
            let mut transaction = spend_community_output(&node, &funding, 10);
            transaction.outputs[0].value -= 1;
            assert!(matches!(
                node.submit_transaction(transaction.clone()),
                Err(NodeError::Chain(ChainError::InvalidSignature))
            ));
            transaction
        };
        let initial_tip = target.lock().unwrap().peer_hello().tip;
        let (listener, address) = start_listener(Arc::clone(&target), TARGET_NONCE);
        let hello = with_nonce(target.lock().unwrap().peer_hello(), Some(SOURCE_NONCE));
        let session = PeerSession::new(hello, test_limits()).unwrap();
        let mut client = PeerConnection::connect(address, session).unwrap();
        client.send_hello().unwrap();
        assert!(matches!(client.receive().unwrap(), PeerMessage::Hello(_)));
        for index in 0..4 {
            client
                .send(PeerMessage::Transaction(invalid.clone()))
                .unwrap();
            client.send(PeerMessage::GetMempool).unwrap();
            let response = client.receive();
            if index < 3 {
                assert_eq!(
                    response.unwrap(),
                    PeerMessage::TransactionInventory { txids: Vec::new() }
                );
            } else {
                assert!(response.is_err());
            }
        }
        assert!(listener.peer_is_temporarily_banned(address.ip()).unwrap());
        assert_eq!(target.lock().unwrap().mempool_entries().len(), 0);
        assert_eq!(target.lock().unwrap().peer_hello().tip, initial_tip);
        drop(client);
        listener.stop().unwrap();
        drop(target);
        clean_test_dir(&path);
    }

    #[test]
    fn ahead_peer_transactions_do_not_ban_a_catching_up_receiver() {
        let source_path = test_dir("ahead-transaction-source");
        let target_path = test_dir("ahead-transaction-target");
        let source = open_shared(&source_path);
        let target = open_shared(&target_path);
        let transactions = {
            let mut node = source.lock().unwrap();
            let now = unix_time_seconds().unwrap();
            let funding: Vec<_> = (0..4)
                .map(|offset| {
                    node.mine_once(
                        default_miner_destination(),
                        now + offset,
                        DEFAULT_MINING_ATTEMPTS,
                    )
                    .unwrap()
                })
                .collect();
            funding
                .iter()
                .map(|block| {
                    let transaction = spend_community_output(&node, block, 10);
                    node.submit_transaction(transaction.clone()).unwrap();
                    transaction
                })
                .collect::<Vec<_>>()
        };
        let socket = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = socket.local_addr().unwrap();
        let discovery = Arc::new(PeerDiscovery::open(
            &target_path,
            target.lock().unwrap().peer_hello(),
            address,
            PeerAddressPolicy::PrivateOnly,
        ));
        let listener = spawn_inbound_listener_inner_with_policy(
            Arc::clone(&target),
            socket,
            test_limits(),
            PeerAddressPolicy::PrivateOnly,
            Some(TARGET_NONCE),
            Some(Arc::clone(&discovery)),
        )
        .unwrap();
        let hello = with_nonce(source.lock().unwrap().peer_hello(), Some(SOURCE_NONCE));
        let session = PeerSession::new(hello, test_limits()).unwrap();
        let mut client = PeerConnection::connect(address, session).unwrap();
        client.send_hello().unwrap();
        assert!(matches!(client.receive().unwrap(), PeerMessage::Hello(_)));

        for transaction in transactions {
            client.send(PeerMessage::Transaction(transaction)).unwrap();
            client.send(PeerMessage::GetMempool).unwrap();
            let response = client.receive();
            assert!(
                !listener.peer_is_temporarily_banned(address.ip()).unwrap(),
                "an honest ahead peer must not be banned for inputs absent from the local chain"
            );
            assert_eq!(
                response.unwrap(),
                PeerMessage::TransactionInventory { txids: Vec::new() }
            );
        }
        assert_eq!(target.lock().unwrap().mempool_entries().len(), 0);
        assert_eq!(target.lock().unwrap().peer_hello().height, 0);
        drop(client);

        let (source_listener, source_address) = start_listener(Arc::clone(&source), SOURCE_NONCE);
        let poller = spawn_peer_polling_inner(
            Arc::clone(&target),
            StaticPeerConfig {
                listen_address: address,
                peers: vec![source_address],
                limits: test_limits(),
                address_policy: PeerAddressPolicy::PrivateOnly,
            },
            Duration::from_millis(10),
            Some(TARGET_NONCE),
            Some(discovery),
        )
        .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while !tips_match(&source, &target) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        assert!(
            tips_match(&source, &target),
            "block synchronization must remain available"
        );
        assert!(!listener.peer_is_temporarily_banned(address.ip()).unwrap());
        poller.stop().unwrap();
        source_listener.stop().unwrap();
        listener.stop().unwrap();
        drop(source);
        drop(target);
        clean_test_dir(&source_path);
        clean_test_dir(&target_path);
    }

    #[test]
    fn invalid_relayed_transaction_is_not_admitted() {
        let target_path = test_dir("invalid-relayed-transaction");
        let target = open_shared(&target_path);
        let (listener, address) = start_listener(Arc::clone(&target), TARGET_NONCE);
        let mut hello = target.lock().unwrap().peer_hello();
        hello.node_nonce = SOURCE_NONCE;
        let invalid = invalid_transaction(hello.network_id, 0);
        let session = PeerSession::new(hello, test_limits()).unwrap();
        let mut client = PeerConnection::connect(address, session).unwrap();
        client.send_hello().unwrap();
        assert!(matches!(client.receive().unwrap(), PeerMessage::Hello(_)));

        client.send(PeerMessage::Transaction(invalid)).unwrap();
        client.send(PeerMessage::GetMempool).unwrap();
        assert_eq!(
            client.receive().unwrap(),
            PeerMessage::TransactionInventory { txids: Vec::new() }
        );
        assert_eq!(target.lock().unwrap().mempool_entries().len(), 0);

        drop(client);
        listener.stop().unwrap();
        drop(target);
        clean_test_dir(&target_path);
    }

    #[test]
    fn invalid_transaction_is_rejected_without_changing_chain_or_stopping_sync() {
        let target_path = test_dir("invalid-transaction");
        let target = open_shared(&target_path);
        let (listener, address) = {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            (listener, address)
        };
        let mut server_hello = target.lock().unwrap().peer_hello();
        server_hello.node_nonce = SOURCE_NONCE;
        let invalid = invalid_transaction(server_hello.network_id, 0);
        let txid = invalid.txid();
        let server = thread::spawn(move || {
            let mut connection = accept_test_peer(listener, server_hello);
            assert!(matches!(
                connection.receive().unwrap(),
                PeerMessage::GetHeaders { .. }
            ));
            connection
                .send(PeerMessage::Inventory {
                    block_ids: Vec::new(),
                })
                .unwrap();
            assert_eq!(connection.receive().unwrap(), PeerMessage::GetMempool);
            connection
                .send(PeerMessage::TransactionInventory { txids: vec![txid] })
                .unwrap();
            assert_eq!(
                connection.receive().unwrap(),
                PeerMessage::GetTransaction { txid }
            );
            connection.send(PeerMessage::Transaction(invalid)).unwrap();
        });
        let before = target.lock().unwrap().peer_hello();

        let report = sync_from_peer_once_inner(
            Arc::clone(&target),
            address,
            test_limits(),
            Some(TARGET_NONCE),
        )
        .unwrap();
        assert_eq!(report.requested_transactions, 1);
        assert_eq!(report.accepted_transactions, 0);
        assert_eq!(report.rejected_transactions, 1);
        let node = target.lock().unwrap();
        assert_eq!(node.peer_hello().tip, before.tip);
        assert_eq!(node.peer_hello().height, before.height);
        assert_eq!(node.mempool_entries().len(), 0);
        drop(node);

        server.join().unwrap();
        drop(target);
        clean_test_dir(&target_path);
    }

    #[test]
    fn mismatched_transaction_body_is_a_peer_error_and_is_not_admitted() {
        let target_path = test_dir("mismatched-transaction");
        let target = open_shared(&target_path);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let mut server_hello = target.lock().unwrap().peer_hello();
        server_hello.node_nonce = SOURCE_NONCE;
        let transaction = invalid_transaction(server_hello.network_id, 1);
        let actual = transaction.txid();
        let requested = [0x7c; 32];
        assert_ne!(requested, actual);
        let server = thread::spawn(move || {
            let mut connection = accept_test_peer(listener, server_hello);
            assert!(matches!(
                connection.receive().unwrap(),
                PeerMessage::GetHeaders { .. }
            ));
            connection
                .send(PeerMessage::Inventory {
                    block_ids: Vec::new(),
                })
                .unwrap();
            assert_eq!(connection.receive().unwrap(), PeerMessage::GetMempool);
            connection
                .send(PeerMessage::TransactionInventory {
                    txids: vec![requested],
                })
                .unwrap();
            assert_eq!(
                connection.receive().unwrap(),
                PeerMessage::GetTransaction { txid: requested }
            );
            connection
                .send(PeerMessage::Transaction(transaction))
                .unwrap();
        });
        let before = target.lock().unwrap().peer_hello();

        let error = sync_from_peer_once_inner(
            Arc::clone(&target),
            address,
            test_limits(),
            Some(TARGET_NONCE),
        )
        .unwrap_err();
        assert!(matches!(
            error,
            P2pError::WrongTransaction {
                requested: returned_requested,
                actual: returned_actual,
            } if returned_requested == requested && returned_actual == actual
        ));
        let node = target.lock().unwrap();
        assert_eq!(node.peer_hello().tip, before.tip);
        assert_eq!(node.peer_hello().height, before.height);
        assert_eq!(node.mempool_entries().len(), 0);
        drop(node);

        server.join().unwrap();
        drop(target);
        clean_test_dir(&target_path);
    }

    #[test]
    fn one_sync_call_requests_at_most_the_transaction_batch_bound() {
        let target_path = test_dir("transaction-bound");
        let target = open_shared(&target_path);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let mut server_hello = target.lock().unwrap().peer_hello();
        server_hello.node_nonce = SOURCE_NONCE;
        let transactions: Vec<_> = (0..=MAX_TRANSACTIONS_PER_SYNC as u32)
            .map(|index| invalid_transaction(server_hello.network_id, index))
            .collect();
        let txids: Vec<_> = transactions.iter().map(Transaction::txid).collect();
        let expected_requested = txids[..MAX_TRANSACTIONS_PER_SYNC].to_vec();
        let server = thread::spawn(move || {
            let mut connection = accept_test_peer(listener, server_hello);
            assert!(matches!(
                connection.receive().unwrap(),
                PeerMessage::GetHeaders { .. }
            ));
            connection
                .send(PeerMessage::Inventory {
                    block_ids: Vec::new(),
                })
                .unwrap();
            assert_eq!(connection.receive().unwrap(), PeerMessage::GetMempool);
            connection
                .send(PeerMessage::TransactionInventory { txids })
                .unwrap();

            let mut requested = Vec::new();
            for transaction in transactions.into_iter().take(MAX_TRANSACTIONS_PER_SYNC) {
                let txid = transaction.txid();
                assert_eq!(
                    connection.receive().unwrap(),
                    PeerMessage::GetTransaction { txid }
                );
                requested.push(txid);
                connection
                    .send(PeerMessage::Transaction(transaction))
                    .unwrap();
            }
            requested
        });

        let report = sync_from_peer_once_inner(
            Arc::clone(&target),
            address,
            test_limits(),
            Some(TARGET_NONCE),
        )
        .unwrap();
        assert_eq!(
            report.transaction_inventory_items,
            MAX_TRANSACTIONS_PER_SYNC + 1
        );
        assert_eq!(report.requested_transactions, MAX_TRANSACTIONS_PER_SYNC);
        assert_eq!(report.accepted_transactions, 0);
        assert_eq!(report.rejected_transactions, MAX_TRANSACTIONS_PER_SYNC);
        assert!(!report.up_to_date());
        assert_eq!(server.join().unwrap(), expected_requested);
        assert_eq!(target.lock().unwrap().mempool_entries().len(), 0);

        drop(target);
        clean_test_dir(&target_path);
    }

    #[test]
    fn wrong_fingerprint_hello_is_rejected() {
        let target_path = test_dir("wrong-fingerprint");
        let target = open_shared(&target_path);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let target_for_server = Arc::clone(&target);
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut inbound_header = [0_u8; PEER_FRAME_HEADER_BYTES];
            stream.read_exact(&mut inbound_header).unwrap();
            let inbound_len =
                u32::from_le_bytes(inbound_header[16..20].try_into().unwrap()) as usize;
            let mut inbound_payload = vec![0_u8; inbound_len];
            stream.read_exact(&mut inbound_payload).unwrap();
            let mut hello = target_for_server.lock().unwrap().peer_hello();
            hello.consensus_fingerprint[0] ^= 1;
            hello.node_nonce = SOURCE_NONCE;
            let frame = encode_peer_frame(&PeerFrame {
                sequence: 0,
                message: PeerMessage::Hello(hello),
            })
            .unwrap();
            stream.write_all(&frame).unwrap();
        });

        let error = sync_from_peer_once_inner(
            Arc::clone(&target),
            address,
            test_limits(),
            Some(TARGET_NONCE),
        )
        .unwrap_err();
        assert!(
            matches!(&error, P2pError::Peer(PeerError::WrongConsensusFingerprint)),
            "{error:?}"
        );
        server.join().unwrap();
        drop(target);
        clean_test_dir(&target_path);
    }

    #[test]
    fn unknown_get_block_closes_the_connection() {
        let source_path = test_dir("unknown-block");
        let source = open_shared(&source_path);
        let (listener, address) = start_listener(Arc::clone(&source), SOURCE_NONCE);
        let mut hello = source.lock().unwrap().peer_hello();
        hello.node_nonce = TARGET_NONCE;
        let session = PeerSession::new(hello, test_limits()).unwrap();
        let mut client = PeerConnection::connect(address, session).unwrap();
        client.send_hello().unwrap();
        assert!(matches!(client.receive().unwrap(), PeerMessage::Hello(_)));
        client
            .send(PeerMessage::GetBlock {
                block_id: [0xa5; 32],
            })
            .unwrap();
        assert!(client.receive().is_err());

        drop(client);
        listener.stop().unwrap();
        drop(source);
        clean_test_dir(&source_path);
    }

    #[test]
    fn unknown_get_transaction_closes_only_that_connection() {
        let source_path = test_dir("unknown-transaction");
        let source = open_shared(&source_path);
        let (listener, address) = start_listener(Arc::clone(&source), SOURCE_NONCE);
        let mut hello = source.lock().unwrap().peer_hello();
        hello.node_nonce = TARGET_NONCE;
        let session = PeerSession::new(hello, test_limits()).unwrap();
        let mut client = PeerConnection::connect(address, session).unwrap();
        client.send_hello().unwrap();
        assert!(matches!(client.receive().unwrap(), PeerMessage::Hello(_)));
        client
            .send(PeerMessage::GetTransaction { txid: [0xa6; 32] })
            .unwrap();
        assert!(client.receive().is_err());

        drop(client);

        // The listener remains healthy after isolating the failed session.
        let mut retry_hello = source.lock().unwrap().peer_hello();
        retry_hello.node_nonce = [0x53; 32];
        let retry_session = PeerSession::new(retry_hello, test_limits()).unwrap();
        let mut retry = PeerConnection::connect(address, retry_session).unwrap();
        retry.send_hello().unwrap();
        assert!(matches!(retry.receive().unwrap(), PeerMessage::Hello(_)));
        retry.send(PeerMessage::GetMempool).unwrap();
        assert_eq!(
            retry.receive().unwrap(),
            PeerMessage::TransactionInventory { txids: Vec::new() }
        );

        drop(retry);
        listener.stop().unwrap();
        drop(source);
        clean_test_dir(&source_path);
    }

    #[test]
    fn submitted_blocks_are_acknowledged_rejected_and_deduplicated() {
        let source_path = test_dir("submit-source");
        let target_path = test_dir("submit-target");
        let source = open_shared(&source_path);
        let target = open_shared(&target_path);
        let block = source
            .lock()
            .unwrap()
            .mine_once(
                default_miner_destination(),
                unix_time_seconds().unwrap(),
                DEFAULT_MINING_ATTEMPTS,
            )
            .unwrap();
        let mut invalid = block.clone();
        invalid.challenge.timestamp = invalid.challenge.timestamp.saturating_add(1);
        let invalid_id = invalid.block_id();
        let block_id = block.block_id();
        let (listener, address) = start_listener(Arc::clone(&target), TARGET_NONCE);

        let mut hello = source.lock().unwrap().peer_hello();
        hello.node_nonce = SOURCE_NONCE;
        let session = PeerSession::new(hello, test_limits()).unwrap();
        let mut client = PeerConnection::connect(address, session).unwrap();
        client.send_hello().unwrap();
        assert!(matches!(client.receive().unwrap(), PeerMessage::Hello(_)));

        client.send(PeerMessage::SubmitBlock(invalid)).unwrap();
        assert!(matches!(
            client.receive().unwrap(),
            PeerMessage::BlockSubmissionResult(BlockSubmissionResult {
                block_id: returned,
                status: BlockSubmissionStatus::Rejected,
                peer_height: 0,
                ..
            }) if returned == invalid_id
        ));
        assert_eq!(target.lock().unwrap().peer_hello().height, 0);

        client
            .send(PeerMessage::SubmitBlock(block.clone()))
            .unwrap();
        assert!(matches!(
            client.receive().unwrap(),
            PeerMessage::BlockSubmissionResult(BlockSubmissionResult {
                block_id: returned,
                status: BlockSubmissionStatus::Accepted,
                peer_height: 1,
                peer_tip,
            }) if returned == block_id && peer_tip == block_id
        ));
        client.send(PeerMessage::SubmitBlock(block)).unwrap();
        assert!(matches!(
            client.receive().unwrap(),
            PeerMessage::BlockSubmissionResult(BlockSubmissionResult {
                block_id: returned,
                status: BlockSubmissionStatus::AlreadyKnown,
                peer_height: 1,
                peer_tip,
            }) if returned == block_id && peer_tip == block_id
        ));

        drop(client);
        listener.stop().unwrap();
        drop(source);
        drop(target);
        clean_test_dir(&source_path);
        clean_test_dir(&target_path);
    }

    #[test]
    fn submit_cancellation_interrupts_handshake_and_closes_the_socket() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let (handshake_waiting, waiting_rx) = mpsc::channel();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut header = [0_u8; PEER_FRAME_HEADER_BYTES];
            stream.read_exact(&mut header).unwrap();
            let payload_len = u32::from_le_bytes(header[16..20].try_into().unwrap()) as usize;
            let mut payload = vec![0_u8; payload_len];
            stream.read_exact(&mut payload).unwrap();
            handshake_waiting.send(()).unwrap();
            let mut byte = [0_u8; 1];
            assert_eq!(stream.read(&mut byte).unwrap(), 0);
        });
        let cancellation = Arc::new(AtomicBool::new(false));
        let worker_cancel = Arc::clone(&cancellation);
        let block = submission_test_block("cancel-handshake-block");
        let worker = thread::spawn(move || {
            test_submit_mined_block_once_with_policy_before_cancellable(
                address,
                block,
                test_limits(),
                PeerAddressPolicy::PrivateOnly,
                Instant::now().checked_add(Duration::from_secs(5)).unwrap(),
                worker_cancel,
            )
        });

        waiting_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        let stopped_at = Instant::now();
        cancellation.store(true, Ordering::Release);
        let error = worker.join().unwrap().unwrap_err();
        assert!(error.is_cancelled());
        assert!(stopped_at.elapsed() < Duration::from_secs(1));
        server.join().unwrap();
    }

    #[test]
    fn submit_cancellation_interrupts_response_wait_and_closes_the_socket() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let (response_waiting, waiting_rx) = mpsc::channel();
        let server = thread::spawn(move || {
            let hello = with_nonce(test_thin_miner_hello(), Some(TARGET_NONCE));
            let mut connection = accept_test_peer(listener, hello);
            assert!(matches!(
                connection.receive().unwrap(),
                PeerMessage::SubmitBlock(_)
            ));
            response_waiting.send(()).unwrap();
            assert!(matches!(
                connection.receive(),
                Err(PeerError::ConnectionClosed)
            ));
        });
        let cancellation = Arc::new(AtomicBool::new(false));
        let worker_cancel = Arc::clone(&cancellation);
        let block = submission_test_block("cancel-response-block");
        let worker = thread::spawn(move || {
            test_submit_mined_block_once_with_policy_before_cancellable(
                address,
                block,
                test_limits(),
                PeerAddressPolicy::PrivateOnly,
                Instant::now().checked_add(Duration::from_secs(5)).unwrap(),
                worker_cancel,
            )
        });

        waiting_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        let stopped_at = Instant::now();
        cancellation.store(true, Ordering::Release);
        let error = worker.join().unwrap().unwrap_err();
        assert!(error.is_cancelled());
        assert!(stopped_at.elapsed() < Duration::from_secs(1));
        server.join().unwrap();
    }

    #[test]
    fn submission_wrong_id_is_a_protocol_violation_not_a_disconnect() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let hello = with_nonce(test_thin_miner_hello(), Some(TARGET_NONCE));
            let mut connection = accept_test_peer(listener, hello);
            let PeerMessage::SubmitBlock(block) = connection.receive().unwrap() else {
                panic!("expected submitted block")
            };
            let mut wrong_id = block.block_id();
            wrong_id[0] ^= 1;
            connection
                .send(PeerMessage::BlockSubmissionResult(BlockSubmissionResult {
                    block_id: wrong_id,
                    status: BlockSubmissionStatus::Accepted,
                    peer_height: block.challenge.height,
                    peer_tip: wrong_id,
                }))
                .unwrap();
        });
        let cancellation = Arc::new(AtomicBool::new(false));
        let error = test_submit_mined_block_once_with_policy_before_cancellable(
            address,
            submission_test_block("wrong-id-block"),
            test_limits(),
            PeerAddressPolicy::PrivateOnly,
            Instant::now().checked_add(Duration::from_secs(5)).unwrap(),
            cancellation,
        )
        .unwrap_err();
        assert!(matches!(error, P2pError::WrongBlockSubmission { .. }));
        assert!(!error.is_transport_disconnect());
        server.join().unwrap();
    }

    #[test]
    fn malformed_submission_response_is_not_reported_as_a_disconnect() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let hello = with_nonce(test_thin_miner_hello(), Some(TARGET_NONCE));
            let mut connection = accept_test_peer(listener, hello);
            assert!(matches!(
                connection.receive().unwrap(),
                PeerMessage::SubmitBlock(_)
            ));
            let mut raw = connection.try_clone_stream().unwrap();
            let mut header = [0_u8; PEER_FRAME_HEADER_BYTES];
            header[..4].copy_from_slice(b"BAD!");
            raw.write_all(&header).unwrap();
        });
        let error = test_submit_mined_block_once_with_policy_before_cancellable(
            address,
            submission_test_block("malformed-response-block"),
            test_limits(),
            PeerAddressPolicy::PrivateOnly,
            Instant::now().checked_add(Duration::from_secs(5)).unwrap(),
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap_err();
        assert!(matches!(error, P2pError::Peer(PeerError::InvalidMagic)));
        assert!(!error.is_transport_disconnect());
        server.join().unwrap();
    }

    #[test]
    fn closed_submission_response_is_reported_as_a_disconnect() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let hello = with_nonce(test_thin_miner_hello(), Some(TARGET_NONCE));
            let mut connection = accept_test_peer(listener, hello);
            assert!(matches!(
                connection.receive().unwrap(),
                PeerMessage::SubmitBlock(_)
            ));
        });
        let error = test_submit_mined_block_once_with_policy_before_cancellable(
            address,
            submission_test_block("closed-response-block"),
            test_limits(),
            PeerAddressPolicy::PrivateOnly,
            Instant::now().checked_add(Duration::from_secs(5)).unwrap(),
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap_err();
        assert!(matches!(error, P2pError::Peer(PeerError::ConnectionClosed)));
        assert!(error.is_transport_disconnect());
        server.join().unwrap();
    }

    #[test]
    fn downloaded_block_wait_keeps_the_total_session_deadline() {
        let source_path = test_dir("download-wait-bounded-source");
        let source = open_shared(&source_path);
        let block = source
            .lock()
            .unwrap()
            .mine_once(
                default_miner_destination(),
                unix_time_seconds().unwrap(),
                DEFAULT_MINING_ATTEMPTS,
            )
            .unwrap();
        let mut limits = test_limits();
        limits.idle_timeout = Duration::from_millis(100);
        limits.total_timeout = Duration::from_millis(650);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let handle =
            spawn_inbound_listener_inner(Arc::clone(&source), listener, limits, Some(SOURCE_NONCE))
                .unwrap();
        let mut hello = source.lock().unwrap().peer_hello();
        hello.node_nonce = TARGET_NONCE;
        let session = PeerSession::new(hello, test_limits()).unwrap();
        let mut client = PeerConnection::connect(address, session).unwrap();
        client.send_hello().unwrap();
        assert!(matches!(client.receive().unwrap(), PeerMessage::Hello(_)));
        client
            .send(PeerMessage::GetBlock {
                block_id: block.block_id(),
            })
            .unwrap();
        assert!(matches!(client.receive().unwrap(), PeerMessage::Block(_)));
        let mut socket = client.try_clone_stream().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let started = Instant::now();
        assert_eq!(socket.read(&mut [0u8; 1]).unwrap(), 0);
        assert!(started.elapsed() < Duration::from_secs(2));
        drop(socket);
        drop(client);
        handle.stop().unwrap();
        drop(source);
        clean_test_dir(&source_path);
    }

    #[test]
    fn downloaded_block_validation_outlives_ordinary_peer_idle_timeout() {
        let source_path = test_dir("slow-download-source");
        let target_path = test_dir("slow-download-target");
        let source = open_shared(&source_path);
        let target = open_shared(&target_path);
        mine(&source, 1, unix_time_seconds().unwrap());
        target
            .lock()
            .unwrap()
            .block_preverifier
            .set_proof_dispatch_delay(Some(Duration::from_millis(400)));
        let mut limits = test_limits();
        limits.idle_timeout = Duration::from_millis(100);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let handle =
            spawn_inbound_listener_inner(Arc::clone(&source), listener, limits, Some(SOURCE_NONCE))
                .unwrap();
        let report =
            sync_from_peer_once_inner(Arc::clone(&target), address, limits, Some(TARGET_NONCE))
                .unwrap();
        assert_eq!(report.accepted_blocks, 1);
        assert!(tips_match(&source, &target));
        handle.stop().unwrap();
        drop(source);
        drop(target);
        clean_test_dir(&source_path);
        clean_test_dir(&target_path);
    }

    #[test]
    fn downloaded_block_validation_stops_on_local_shutdown() {
        let source_path = test_dir("stop-download-source");
        let target_path = test_dir("stop-download-target");
        let source = open_shared(&source_path);
        let target = open_shared(&target_path);
        let block = source
            .lock()
            .unwrap()
            .mine_once(
                default_miner_destination(),
                unix_time_seconds().unwrap(),
                DEFAULT_MINING_ATTEMPTS,
            )
            .unwrap();
        let block_id = block.block_id();
        target
            .lock()
            .unwrap()
            .block_preverifier
            .set_proof_dispatch_delay(Some(Duration::from_millis(500)));
        let mut hello = source.lock().unwrap().peer_hello();
        hello.node_nonce = SOURCE_NONCE;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let observer = Arc::clone(&target);
        let registry = Arc::new(ActiveSocketRegistry::default());
        let stopper = Arc::clone(&registry);
        let server = thread::spawn(move || {
            let mut connection = accept_test_peer(listener, hello);
            assert!(matches!(
                connection.receive().unwrap(),
                PeerMessage::GetHeaders { .. }
            ));
            connection
                .send(PeerMessage::Inventory {
                    block_ids: vec![block_id],
                })
                .unwrap();
            assert!(matches!(
                connection.receive().unwrap(),
                PeerMessage::GetBlock { .. }
            ));
            connection.send(PeerMessage::Block(block)).unwrap();
            let deadline = Instant::now() + Duration::from_secs(2);
            while observer
                .lock()
                .unwrap()
                .block_preverifier
                .worker_dispatches
                .load(Ordering::Acquire)
                == 0
            {
                assert!(Instant::now() < deadline);
                thread::yield_now();
            }
            stopper.stop().unwrap();
        });
        let result = sync_from_peer_once_inner_with_policy(
            Arc::clone(&target),
            address,
            test_limits(),
            PeerAddressPolicy::PrivateOnly,
            Some(TARGET_NONCE),
            Some(&registry),
            false,
        );
        server.join().unwrap();
        assert!(result.is_err());
        assert!(!target.lock().unwrap().contains_block(block_id));
        assert_eq!(target.lock().unwrap().peer_hello().height, 0);
        drop(source);
        drop(target);
        clean_test_dir(&source_path);
        clean_test_dir(&target_path);
    }

    #[test]
    fn downloaded_block_survives_source_disconnect_during_validation() {
        let source_path = test_dir("download-disconnect-source");
        let target_path = test_dir("download-disconnect-target");
        let source = open_shared(&source_path);
        let target = open_shared(&target_path);
        let block = source
            .lock()
            .unwrap()
            .mine_once(
                default_miner_destination(),
                unix_time_seconds().unwrap(),
                DEFAULT_MINING_ATTEMPTS,
            )
            .unwrap();
        let block_id = block.block_id();
        target
            .lock()
            .unwrap()
            .block_preverifier
            .set_proof_dispatch_delay(Some(Duration::from_millis(500)));
        let mut hello = source.lock().unwrap().peer_hello();
        hello.node_nonce = SOURCE_NONCE;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let observer = Arc::clone(&target);
        let server = thread::spawn(move || {
            let mut connection = accept_test_peer(listener, hello);
            assert!(matches!(
                connection.receive().unwrap(),
                PeerMessage::GetHeaders { .. }
            ));
            connection
                .send(PeerMessage::Inventory {
                    block_ids: vec![block_id],
                })
                .unwrap();
            assert!(
                matches!(connection.receive().unwrap(), PeerMessage::GetBlock { block_id: id } if id == block_id)
            );
            connection.send(PeerMessage::Block(block)).unwrap();
            let deadline = Instant::now() + Duration::from_secs(2);
            while observer
                .lock()
                .unwrap()
                .block_preverifier
                .worker_dispatches
                .load(Ordering::Acquire)
                == 0
            {
                assert!(
                    Instant::now() < deadline,
                    "download never reached proof validation"
                );
                thread::yield_now();
            }
            // Models the source's ordinary idle timeout after delivering the
            // complete requested block, while local validation is still busy.
            drop(connection);
        });
        let _transport_result = sync_from_peer_once_inner(
            Arc::clone(&target),
            address,
            test_limits(),
            Some(TARGET_NONCE),
        );
        server.join().unwrap();
        assert!(
            target.lock().unwrap().contains_block(block_id),
            "a complete solicited block was discarded when its source closed the connection"
        );
        drop(source);
        drop(target);
        clean_test_dir(&source_path);
        clean_test_dir(&target_path);
    }

    #[test]
    fn honest_submit_longer_than_idle_timeout_is_accepted_within_submit_budget() {
        let source_path = test_dir("delayed-submit-source");
        let target_path = test_dir("delayed-submit-target");
        let source = open_shared(&source_path);
        let target = open_shared(&target_path);
        let block = source
            .lock()
            .unwrap()
            .mine_once(
                default_miner_destination(),
                unix_time_seconds().unwrap(),
                DEFAULT_MINING_ATTEMPTS,
            )
            .unwrap();
        target
            .lock()
            .unwrap()
            .block_preverifier
            .set_proof_dispatch_delay(Some(Duration::from_millis(10_250)));

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let handle = spawn_inbound_listener_inner(
            Arc::clone(&target),
            listener,
            PeerLimits::default(),
            Some(TARGET_NONCE),
        )
        .unwrap();
        let started = Instant::now();
        let result = test_submit_mined_block_once_with_policy(
            address,
            block,
            PeerLimits::default(),
            PeerAddressPolicy::PrivateOnly,
        )
        .unwrap();

        assert_eq!(result.status, BlockSubmissionStatus::Accepted);
        assert!(
            started.elapsed() > PeerLimits::default().idle_timeout,
            "test did not cross the ordinary 10-second idle timeout"
        );
        assert!(started.elapsed() < SUBMIT_BLOCK_RESPONSE_BUDGET);
        assert_eq!(target.lock().unwrap().peer_hello().height, 1);

        handle.stop().unwrap();
        drop(source);
        drop(target);
        clean_test_dir(&source_path);
        clean_test_dir(&target_path);
    }

    #[test]
    fn disconnect_during_proof_prevents_durable_acceptance() {
        let source_path = test_dir("disconnect-submit-source");
        let target_path = test_dir("disconnect-submit-target");
        let source = open_shared(&source_path);
        let target = open_shared(&target_path);
        let block = source
            .lock()
            .unwrap()
            .mine_once(
                default_miner_destination(),
                unix_time_seconds().unwrap(),
                DEFAULT_MINING_ATTEMPTS,
            )
            .unwrap();
        let block_id = block.block_id();
        target
            .lock()
            .unwrap()
            .block_preverifier
            .set_proof_dispatch_delay(Some(Duration::from_millis(500)));

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let handle = spawn_inbound_listener_inner(
            Arc::clone(&target),
            listener,
            PeerLimits::default(),
            Some(TARGET_NONCE),
        )
        .unwrap();
        let mut hello = source.lock().unwrap().peer_hello();
        hello.node_nonce = SOURCE_NONCE;
        let session = PeerSession::new(hello, PeerLimits::default()).unwrap();
        let mut client = PeerConnection::connect(address, session).unwrap();
        client.send_hello().unwrap();
        assert!(matches!(client.receive().unwrap(), PeerMessage::Hello(_)));
        client.send(PeerMessage::SubmitBlock(block)).unwrap();

        let dispatch_deadline = Instant::now() + Duration::from_secs(2);
        while target
            .lock()
            .unwrap()
            .block_preverifier
            .worker_dispatches
            .load(Ordering::Acquire)
            == 0
            && Instant::now() < dispatch_deadline
        {
            thread::yield_now();
        }
        assert_eq!(
            target
                .lock()
                .unwrap()
                .block_preverifier
                .worker_dispatches
                .load(Ordering::Acquire),
            1
        );
        drop(client);

        let cancellation_deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let (height, active) = {
                let node = target.lock().unwrap();
                (
                    node.peer_hello().height,
                    node.block_preverifier.queue.counts().unwrap().0,
                )
            };
            if active == 0 {
                assert_eq!(height, 0);
                break;
            }
            assert!(
                Instant::now() < cancellation_deadline,
                "disconnected submission did not leave proof admission"
            );
            thread::yield_now();
        }
        let node = target.lock().unwrap();
        assert_eq!(node.peer_hello().height, 0);
        assert!(!node.contains_block(block_id));
        drop(node);

        handle.stop().unwrap();
        drop(source);
        drop(target);
        clean_test_dir(&source_path);
        clean_test_dir(&target_path);
    }

    #[test]
    fn submit_block_maps_capacity_and_worker_recovery_to_busy_only() {
        for error in [
            NodeError::ProofVerificationQueueFull,
            NodeError::ProofVerificationQueueTimeout,
            NodeError::ProofVerifierWorker(VerifierWorkerError::Restarting),
            NodeError::ProofVerifierWorker(VerifierWorkerError::Unavailable),
            NodeError::ProofVerifierWorker(VerifierWorkerError::RequestDeadlineExpired),
        ] {
            assert!(is_retryable_block_admission(&error));
        }

        let invalid = NodeError::ProofVerifierWorker(VerifierWorkerError::ProofRejected(
            "invalid proof".to_owned(),
        ));
        assert!(!is_retryable_block_admission(&invalid));
        assert!(invalid.client_error().status < 500);
    }

    #[test]
    fn eight_submit_close_sessions_cannot_pin_remote_proof_admission() {
        let path = test_dir("submit-close-proof-admission");
        let node = open_shared(&path);
        let hello = node.lock().unwrap().peer_hello();
        let remote = Arc::new(crate::RemoteProofAdmissionQueue::new(
            crate::MAX_REMOTE_PROOF_ADMISSIONS,
            Duration::from_secs(2),
            Duration::from_secs(60),
        ));
        let mut clients = Vec::new();
        let mut connections = Vec::new();
        let mut monitors = Vec::new();
        let mut waiters = Vec::new();

        for value in 1..=crate::MAX_REMOTE_PROOF_ADMISSIONS as u64 {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            let (server, _) = listener.accept().unwrap();
            let session = PeerSession::new(hello, test_limits()).unwrap();
            let connection = PeerConnection::from_stream(server, session).unwrap();
            let acceptance_deadline =
                checked_submit_deadline(Instant::now(), SUBMIT_BLOCK_ACCEPTANCE_BUDGET).unwrap();
            let request = crate::RemoteProofRequest::new(acceptance_deadline);
            let monitor = PeerSubmissionMonitor::start(&connection, request.clone()).unwrap();
            let waiter_remote = Arc::clone(&remote);
            waiters.push(thread::spawn(move || {
                let permit = waiter_remote
                    .acquire_cancellable(RemoteProofPeerId::new(value).unwrap(), request.clone())?;
                let deadline = Instant::now() + Duration::from_secs(2);
                while !request.is_cancelled() && Instant::now() < deadline {
                    thread::yield_now();
                }
                drop(permit);
                Err::<(), NodeError>(NodeError::ProofVerificationQueueTimeout)
            }));
            clients.push(client);
            connections.push(connection);
            monitors.push(monitor);

            let expected = value as usize;
            let deadline = Instant::now() + Duration::from_secs(2);
            while {
                let telemetry = remote.telemetry().unwrap();
                telemetry.active + telemetry.queued != expected && Instant::now() < deadline
            } {
                thread::yield_now();
            }
            let telemetry = remote.telemetry().unwrap();
            assert_eq!(telemetry.active + telemetry.queued, expected);
        }

        drop(clients);
        for waiter in waiters {
            assert!(matches!(
                waiter.join().unwrap(),
                Err(NodeError::ProofVerificationQueueTimeout)
            ));
        }
        let telemetry = remote.telemetry().unwrap();
        assert_eq!(telemetry.active, 0);
        assert_eq!(telemetry.queued, 0);
        assert_eq!(telemetry.proof_failures, 0);
        drop(
            remote
                .acquire(RemoteProofPeerId::new(100).unwrap())
                .unwrap(),
        );

        drop(monitors);
        drop(connections);
        drop(node);
        clean_test_dir(&path);
    }

    #[test]
    fn thin_miner_fetches_a_template_and_submits_without_a_local_chain() {
        let node_path = test_dir("thin-mining-node");
        let node = open_shared(&node_path);
        let payout = insecure_dev_destination(0x7a);
        let (listener, address) = start_listener(Arc::clone(&node), TARGET_NONCE);

        let response = test_request_mining_template_once_with_policy(
            address,
            payout,
            test_limits(),
            PeerAddressPolicy::PrivateOnly,
        )
        .unwrap();
        assert_eq!(response.remote_hello.height, 0);
        assert_eq!(response.template.challenge.height, 1);
        assert_eq!(
            response.template.challenge.previous_block,
            response.remote_hello.tip
        );
        assert!(response.template.coinbase.outputs.iter().any(
            |output| matches!(output.lock, OutputLock::Key(destination) if destination == payout)
        ));

        let verifier = ConsensusPowVerifier::v2_reference(v2_test_reference().unwrap());
        let proof = verifier
            .mine(&response.template.challenge, 0, DEFAULT_MINING_ATTEMPTS)
            .unwrap();
        let block = response.template.into_block(proof);
        let block_id = block.block_id();
        let result = test_submit_mined_block_once_with_policy(
            address,
            block,
            test_limits(),
            PeerAddressPolicy::PrivateOnly,
        )
        .unwrap();

        assert_eq!(result.status, BlockSubmissionStatus::Accepted);
        assert_eq!(result.block_id, block_id);
        assert_eq!(result.peer_height, 1);
        assert_eq!(node.lock().unwrap().peer_hello().tip, block_id);

        listener.stop().unwrap();
        drop(node);
        clean_test_dir(&node_path);
    }

    #[cfg(feature = "production-v3-testnet")]
    fn production_v3_test_peer_identity() -> ProductionV3MiningPeerIdentity {
        ProductionV3MiningPeerIdentity::for_test(
            crate::PRODUCTION_V3_TESTNET_PROFILE.network_id,
            [0x93; 32],
            crate::PRODUCTION_V3_TESTNET_PROFILE.virtual_genesis_hash,
        )
    }

    #[cfg(feature = "production-v3-testnet")]
    #[test]
    fn production_v3_template_request_sends_the_factory_issued_testnet_hello() {
        let identity = production_v3_test_peer_identity();
        let expected = identity.peer_hello();
        assert_eq!(
            expected.network_id,
            crate::PRODUCTION_V3_TESTNET_PROFILE.network_id
        );
        assert_eq!(
            expected.tip,
            crate::PRODUCTION_V3_TESTNET_PROFILE.virtual_genesis_hash
        );
        assert_eq!(expected.height, 0);
        assert_eq!(expected.cumulative_work, crate::peer::ChainWork::ZERO);

        let payout = insecure_dev_destination(0x79);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut server_hello = expected;
            server_hello.node_nonce = TARGET_NONCE;
            let session = PeerSession::new(server_hello, test_limits()).unwrap();
            let mut connection = PeerConnection::from_stream(stream, session).unwrap();
            connection.send_hello().unwrap();
            let PeerMessage::Hello(received) = connection.receive().unwrap() else {
                panic!("expected ProductionV3 thin-miner hello")
            };
            assert_eq!(
                connection.receive().unwrap(),
                PeerMessage::GetMiningTemplate { payout }
            );
            received
        });

        let error = request_production_v3_mining_template_once_with_policy(
            address,
            payout,
            identity,
            test_limits(),
            PeerAddressPolicy::PrivateOnly,
        )
        .unwrap_err();
        assert!(error.is_transport_disconnect());
        assert_eq!(server.join().unwrap(), expected);
    }

    #[cfg(feature = "production-v3-testnet")]
    #[test]
    fn production_v3_block_submission_sends_the_factory_issued_testnet_hello() {
        let identity = production_v3_test_peer_identity();
        let expected = identity.peer_hello();
        let payout = insecure_dev_destination(0x78);
        let coinbase = Coinbase {
            height: 1,
            outputs: vec![TxOutput {
                value: 1,
                lock: OutputLock::Key(payout),
                spendable_height: 1,
            }],
        };
        let block = Block {
            version: cmfd_consensus::BLOCK_VERSION,
            challenge: BlockChallenge {
                network_id: expected.network_id,
                previous_block: expected.tip,
                transaction_root: merkle_root(&[coinbase.commitment(expected.network_id)]),
                height: 1,
                timestamp: crate::PRODUCTION_V3_TESTNET_PROFILE
                    .virtual_genesis_timestamp
                    .saturating_add(1),
                target: crate::PRODUCTION_V3_TESTNET_PROFILE.pow_limit,
            },
            proof: submission_test_block("production-v3-hello-proof").proof,
            coinbase,
            transactions: Vec::new(),
        };
        let block_id = block.block_id();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut server_hello = expected;
            server_hello.node_nonce = TARGET_NONCE;
            let session = PeerSession::new(server_hello, test_limits()).unwrap();
            let mut connection = PeerConnection::from_stream(stream, session).unwrap();
            connection.send_hello().unwrap();
            let PeerMessage::Hello(received) = connection.receive().unwrap() else {
                panic!("expected ProductionV3 thin-miner hello")
            };
            let PeerMessage::SubmitBlock(submitted) = connection.receive().unwrap() else {
                panic!("expected ProductionV3 block submission")
            };
            assert_eq!(submitted.block_id(), block_id);
            connection
                .send(PeerMessage::BlockSubmissionResult(BlockSubmissionResult {
                    block_id,
                    status: BlockSubmissionStatus::Rejected,
                    peer_height: 0,
                    peer_tip: expected.tip,
                }))
                .unwrap();
            received
        });

        let result = submit_production_v3_mined_block_once_with_policy(
            address,
            block,
            identity,
            test_limits(),
            PeerAddressPolicy::PrivateOnly,
        )
        .unwrap();
        assert_eq!(result.status, BlockSubmissionStatus::Rejected);
        assert_eq!(server.join().unwrap(), expected);
    }

    #[test]
    fn thin_miner_stale_template_cannot_advance_the_active_tip() {
        let node_path = test_dir("thin-mining-stale-template");
        let node = open_shared(&node_path);
        let payout = insecure_dev_destination(0x7b);
        let (listener, address) = start_listener(Arc::clone(&node), TARGET_NONCE);

        let stale = test_request_mining_template_once_with_policy(
            address,
            payout,
            test_limits(),
            PeerAddressPolicy::PrivateOnly,
        )
        .unwrap()
        .template;
        mine(&node, 1, unix_time_seconds().unwrap());
        let current = node.lock().unwrap().peer_hello();

        let verifier = ConsensusPowVerifier::v2_reference(v2_test_reference().unwrap());
        let proof = verifier
            .mine(&stale.challenge, 0, DEFAULT_MINING_ATTEMPTS)
            .unwrap();
        let result = test_submit_mined_block_once_with_policy(
            address,
            stale.into_block(proof),
            test_limits(),
            PeerAddressPolicy::PrivateOnly,
        )
        .unwrap();

        assert_eq!(result.status, BlockSubmissionStatus::Accepted);
        assert_ne!(result.block_id, result.peer_tip);
        assert_eq!(result.peer_height, current.height);
        assert_eq!(result.peer_tip, current.tip);
        assert_eq!(node.lock().unwrap().peer_hello(), current);

        listener.stop().unwrap();
        drop(node);
        clean_test_dir(&node_path);
    }

    #[test]
    fn one_sided_static_peer_configuration_relays_mined_blocks_outbound() {
        let miner_path = test_dir("outbound-miner");
        let wallet_path = test_dir("outbound-wallet");
        let miner = open_shared(&miner_path);
        let wallet = open_shared(&wallet_path);
        mine(
            &miner,
            MAX_BLOCKS_PER_SYNC + 1,
            unix_time_seconds().unwrap(),
        );
        let (listener, address) = start_listener(Arc::clone(&wallet), TARGET_NONCE);
        let poller = spawn_static_peer_polling_inner(
            Arc::clone(&miner),
            StaticPeerConfig {
                listen_address: "127.0.0.1:28444".parse().unwrap(),
                peers: vec![address],
                limits: test_limits(),
                address_policy: PeerAddressPolicy::PrivateOnly,
            },
            Duration::from_millis(20),
            Some(SOURCE_NONCE),
        )
        .unwrap();

        let deadline = Instant::now() + Duration::from_secs(5);
        while !tips_match(&miner, &wallet) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        assert!(tips_match(&miner, &wallet));
        assert_eq!(
            wallet.lock().unwrap().peer_hello().height,
            (MAX_BLOCKS_PER_SYNC + 1) as u64
        );

        poller.stop().unwrap();
        listener.stop().unwrap();
        drop(miner);
        drop(wallet);
        clean_test_dir(&miner_path);
        clean_test_dir(&wallet_path);
    }

    #[test]
    fn relay_backs_off_only_after_repeated_busy_for_the_same_block() {
        let backoff = RelayBackoff::default();
        let peer: SocketAddr = "127.0.0.1:29444".parse().unwrap();
        let now = Instant::now();
        let busy = |id: u8| Err(P2pError::BusyBlockSubmission([id; 32]));
        backoff.record(peer, &busy(1), now);
        backoff.record(peer, &busy(1), now);
        assert!(
            backoff.allows(peer, now),
            "two deferrals are ordinary contention"
        );
        // A different block restarts the count.
        backoff.record(peer, &busy(2), now);
        backoff.record(peer, &busy(2), now);
        assert!(backoff.allows(peer, now));
        backoff.record(peer, &busy(2), now);
        assert!(!backoff.allows(peer, now));
        assert!(!backoff.allows(peer, now + Duration::from_secs(29)));
        assert!(backoff.allows(peer, now + RELAY_BUSY_BACKOFF_BASE));
        // Further deferrals double the wait, up to the cap.
        backoff.record(peer, &busy(2), now);
        assert!(!backoff.allows(peer, now + Duration::from_secs(59)));
        for _ in 0..20 {
            backoff.record(peer, &busy(2), now);
        }
        assert!(!backoff.allows(peer, now + Duration::from_secs(9 * 60)));
        assert!(backoff.allows(peer, now + RELAY_BUSY_BACKOFF_MAX));
        // Other failures do not change it; any successful relay clears it.
        backoff.record(peer, &Err(P2pError::ThreadPanicked), now);
        assert!(!backoff.allows(peer, now));
        let other: SocketAddr = "127.0.0.2:29444".parse().unwrap();
        assert!(backoff.allows(other, now));
        let hello = PeerHello {
            network_id: [0; 32],
            consensus_fingerprint: [0; 32],
            node_nonce: [1; 32],
            tip: [0; 32],
            height: 0,
            cumulative_work: crate::peer::ChainWork([0; 64]),
        };
        backoff.record(
            peer,
            &Ok(RelayReport {
                remote_hello: hello,
                offered_blocks: 0,
                accepted_blocks: 0,
                already_known: 0,
                offered_transactions: 0,
                peer_height: 0,
                peer_tip: [0; 32],
            }),
            now,
        );
        assert!(backoff.allows(peer, now));
    }

    #[test]
    fn new_local_tip_is_announced_without_waiting_for_the_next_poll() {
        let miner_path = test_dir("announce-miner");
        let wallet_path = test_dir("announce-wallet");
        let miner = open_shared(&miner_path);
        let wallet = open_shared(&wallet_path);
        mine(&miner, 1, unix_time_seconds().unwrap());
        let (listener, address) = start_listener(Arc::clone(&wallet), TARGET_NONCE);
        let poller = spawn_static_peer_polling_inner(
            Arc::clone(&miner),
            StaticPeerConfig {
                listen_address: "127.0.0.1:28444".parse().unwrap(),
                peers: vec![address],
                limits: test_limits(),
                address_policy: PeerAddressPolicy::PrivateOnly,
            },
            Duration::from_secs(60),
            Some(SOURCE_NONCE),
        )
        .unwrap();

        // The first ordinary round relays the initial block; the next ordinary
        // round is a full minute away.
        let deadline = Instant::now() + Duration::from_secs(5);
        while !tips_match(&miner, &wallet) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        assert!(tips_match(&miner, &wallet));
        thread::sleep(Duration::from_millis(300));

        // A newly found block must reach the peer promptly, not after the poll.
        mine(&miner, 1, unix_time_seconds().unwrap());
        let deadline = Instant::now() + Duration::from_secs(5);
        while !tips_match(&miner, &wallet) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        assert!(tips_match(&miner, &wallet));
        assert_eq!(wallet.lock().unwrap().peer_hello().height, 2);

        poller.stop().unwrap();
        listener.stop().unwrap();
        drop(miner);
        drop(wallet);
        clean_test_dir(&miner_path);
        clean_test_dir(&wallet_path);
    }

    #[test]
    fn one_sided_relay_crosses_an_equal_work_fork_after_local_extension() {
        let miner_path = test_dir("fork-relay-miner");
        let wallet_path = test_dir("fork-relay-wallet");
        let miner = open_shared(&miner_path);
        let wallet = open_shared(&wallet_path);
        let now = unix_time_seconds().unwrap();
        let miner_first = miner
            .lock()
            .unwrap()
            .mine_once(default_miner_destination(), now, DEFAULT_MINING_ATTEMPTS)
            .unwrap();
        let wallet_first = wallet
            .lock()
            .unwrap()
            .mine_once(
                insecure_dev_destination(0x75),
                now.saturating_add(1),
                DEFAULT_MINING_ATTEMPTS,
            )
            .unwrap();
        assert_ne!(miner_first.block_id(), wallet_first.block_id());

        let (listener, address) = start_listener(Arc::clone(&wallet), TARGET_NONCE);
        let poller = spawn_static_peer_polling_inner(
            Arc::clone(&miner),
            StaticPeerConfig {
                listen_address: "127.0.0.1:28445".parse().unwrap(),
                peers: vec![address],
                limits: test_limits(),
                address_policy: PeerAddressPolicy::PrivateOnly,
            },
            Duration::from_millis(20),
            Some(SOURCE_NONCE),
        )
        .unwrap();

        let first_deadline = Instant::now() + Duration::from_secs(5);
        while !wallet
            .lock()
            .unwrap()
            .contains_block(miner_first.block_id())
            && Instant::now() < first_deadline
        {
            thread::sleep(Duration::from_millis(10));
        }
        assert!(
            wallet
                .lock()
                .unwrap()
                .contains_block(miner_first.block_id())
        );
        assert!(!tips_match(&miner, &wallet));

        miner
            .lock()
            .unwrap()
            .mine_once(
                default_miner_destination(),
                now.saturating_add(2),
                DEFAULT_MINING_ATTEMPTS,
            )
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while !tips_match(&miner, &wallet) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        assert!(tips_match(&miner, &wallet));
        assert_eq!(wallet.lock().unwrap().peer_hello().height, 2);

        poller.stop().unwrap();
        listener.stop().unwrap();
        drop(miner);
        drop(wallet);
        clean_test_dir(&miner_path);
        clean_test_dir(&wallet_path);
    }

    #[test]
    fn successful_pull_continues_after_nonbanning_reverse_relay_failure() {
        fn serve(
            source: &Arc<Mutex<Node>>,
            stream: TcpStream,
            limits: PeerLimits,
            pulls: &AtomicUsize,
            relay_failures: &AtomicUsize,
        ) -> Result<(), PeerError> {
            stream.set_nonblocking(false).unwrap();
            let hello = with_nonce(source.lock().unwrap().peer_hello(), Some(SOURCE_NONCE));
            let mut connection =
                PeerConnection::from_stream(stream, PeerSession::new(hello, limits)?)?;
            connection.send_hello()?;
            assert!(matches!(connection.receive()?, PeerMessage::Hello(_)));
            match connection.receive()? {
                PeerMessage::GetMempool => {
                    // An outbound relay begins here when the source is ahead.
                    // Close without a reply; its pull service still works.
                    relay_failures.fetch_add(1, Ordering::Release);
                    Ok(())
                }
                PeerMessage::GetHeaders { locator, stop } => {
                    pulls.fetch_add(1, Ordering::Release);
                    let block_ids = source.lock().unwrap().inventory_after(&locator, stop, 1);
                    connection.send(PeerMessage::Inventory { block_ids })?;
                    loop {
                        match connection.receive()? {
                            PeerMessage::GetBlock { block_id } => {
                                let canonical = source
                                    .lock()
                                    .unwrap()
                                    .canonical_block(block_id)
                                    .unwrap()
                                    .unwrap();
                                let block = decode_block(&canonical, hello.network_id).unwrap();
                                connection.send(PeerMessage::Block(block))?;
                            }
                            PeerMessage::GetMempool => {
                                connection.send(PeerMessage::TransactionInventory {
                                    txids: Vec::new(),
                                })?;
                                return Ok(());
                            }
                            _ => panic!("unexpected pull request"),
                        }
                    }
                }
                _ => panic!("unexpected first request"),
            }
        }

        let source_path = test_dir("relay-failure-catchup-source");
        let target_path = test_dir("relay-failure-catchup-target");
        let source = open_shared(&source_path);
        let target = open_shared(&target_path);
        // Too old for the tip announcer, as in the stalled-peer test below:
        // an announcer relay to the source would be a second relay failure.
        mine(
            &source,
            6,
            unix_time_seconds().unwrap() - 2 * TIP_ANNOUNCE_MAX_MEDIAN_AGE_SECONDS,
        );
        let limits = PeerLimits {
            max_blocks_per_session: 1,
            ..test_limits()
        };
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let server_stop = Arc::new(AtomicBool::new(false));
        let pulls = Arc::new(AtomicUsize::new(0));
        let relay_failures = Arc::new(AtomicUsize::new(0));
        let worker_stop = Arc::clone(&server_stop);
        let worker_pulls = Arc::clone(&pulls);
        let worker_failures = Arc::clone(&relay_failures);
        let worker_source = Arc::clone(&source);
        let worker = thread::spawn(move || {
            while !worker_stop.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let result = serve(
                            &worker_source,
                            stream,
                            limits,
                            &worker_pulls,
                            &worker_failures,
                        );
                        assert!(
                            result.is_ok() || matches!(result, Err(PeerError::ConnectionClosed))
                        );
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(1));
                    }
                    Err(error) => panic!("fixture accept failed: {error}"),
                }
            }
        });
        let poller = spawn_static_peer_polling_inner(
            Arc::clone(&target),
            StaticPeerConfig {
                listen_address: "127.0.0.1:28448".parse().unwrap(),
                peers: vec![address],
                limits,
                address_policy: PeerAddressPolicy::PrivateOnly,
            },
            Duration::from_secs(30),
            Some(TARGET_NONCE),
        )
        .unwrap();
        // One ordinary pull, then extra sessions from the round's fastest (and
        // only) peer until all six one-block sessions have caught it up.
        let expected_pulls = 6.min(1 + MAX_CATCHUP_EXTRA_SESSIONS_FASTEST_PEER);
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let ready = target
                .lock()
                .unwrap()
                .peer_observations()
                .iter()
                .any(|peer| {
                    peer.direction == PeerDirection::Outbound
                        && peer.address == address.to_string()
                        && peer.successful_sessions == expected_pulls as u64
                        && peer.active_connections == 0
                });
            if ready || Instant::now() >= deadline {
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        poller.stop().unwrap();
        server_stop.store(true, Ordering::Release);
        worker.join().unwrap();
        assert_eq!(
            pulls.load(Ordering::Acquire),
            expected_pulls,
            "working downloads must continue despite the failed reverse relay"
        );
        assert_eq!(relay_failures.load(Ordering::Acquire), 1);
        let node = target.lock().unwrap();
        assert_eq!(node.peer_hello().height, expected_pulls as u64);
        let peer = node
            .peer_observations()
            .into_iter()
            .find(|peer| {
                peer.direction == PeerDirection::Outbound && peer.address == address.to_string()
            })
            .unwrap();
        assert_eq!(
            peer.failed_sessions, 1,
            "the relay error must remain an error"
        );
        assert_eq!(peer.successful_sessions, expected_pulls as u64);
        drop(node);
        drop(source);
        drop(target);
        clean_test_dir(&source_path);
        clean_test_dir(&target_path);
    }

    #[test]
    fn one_block_catchup_continues_before_revisiting_a_stalled_peer() {
        let source_path = test_dir("catchup-burst-source");
        let target_path = test_dir("catchup-burst-target");
        let source = open_shared(&source_path);
        let target = open_shared(&target_path);
        // Catch-up blocks, not news: with a median time past older than the
        // announcer's window, the tip announcer never relays them, so every
        // connection to the stalled peer below comes from the polling round.
        // This relies on the announcer's freshness rule; if it ever relays
        // old tips, the stalled peer's count below goes up again.
        mine(
            &source,
            6,
            unix_time_seconds().unwrap() - 2 * TIP_ANNOUNCE_MAX_MEDIAN_AGE_SECONDS,
        );
        let limits = PeerLimits {
            max_blocks_per_session: 1,
            ..test_limits()
        };
        assert_eq!(
            block_sync_batch_limit(crate::DEVNET_PROFILE.network_id, limits),
            1
        );
        let source_socket = TcpListener::bind("127.0.0.1:0").unwrap();
        let source_address = source_socket.local_addr().unwrap();
        let source_listener = spawn_inbound_listener_inner(
            Arc::clone(&source),
            source_socket,
            limits,
            Some(SOURCE_NONCE),
        )
        .unwrap();
        let stalled_socket = TcpListener::bind("127.0.0.1:0").unwrap();
        let stalled_address = stalled_socket.local_addr().unwrap();
        stalled_socket.set_nonblocking(true).unwrap();
        let stalled_stop = Arc::new(AtomicBool::new(false));
        let stalled_connections = Arc::new(AtomicUsize::new(0));
        let worker_stop = Arc::clone(&stalled_stop);
        let worker_connections = Arc::clone(&stalled_connections);
        let stalled_worker = thread::spawn(move || {
            let mut sockets = Vec::new();
            loop {
                // Read the flag before accepting, so connections queued before
                // the stop are still counted.
                let stopping = worker_stop.load(Ordering::Acquire);
                match stalled_socket.accept() {
                    Ok((stream, _)) => {
                        sockets.push(stream);
                        worker_connections.fetch_add(1, Ordering::Release);
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        if stopping {
                            break;
                        }
                        thread::sleep(Duration::from_millis(1));
                    }
                    Err(error) => panic!("stalled fixture accept failed: {error}"),
                }
            }
        });
        let poller = spawn_static_peer_polling_inner(
            Arc::clone(&target),
            StaticPeerConfig {
                listen_address: "127.0.0.1:28446".parse().unwrap(),
                peers: vec![stalled_address, source_address],
                limits,
                address_policy: PeerAddressPolicy::PrivateOnly,
            },
            // Make the round boundary explicit: only bounded continuations,
            // not another periodic pass, can deliver the remaining blocks.
            Duration::from_secs(10 * 60),
            Some(TARGET_NONCE),
        )
        .unwrap();
        // The ordinary pull plus the fastest peer's extra sessions deliver
        // every block in this one round. The deadline ends long before the
        // next round could start, so only continuations can reach this height.
        // The tighter bound is the product's own: continuations must start
        // within catchup_start_budget() of the ordinary pass (30 s here), so
        // a runner too slow for that ends the round short of this height.
        let expected_height = 6.min(1 + MAX_CATCHUP_EXTRA_SESSIONS_FASTEST_PEER) as u64;
        let started = Instant::now();
        let deadline = started + Duration::from_secs(120);
        while target.lock().unwrap().peer_hello().height < expected_height
            && Instant::now() < deadline
        {
            thread::sleep(Duration::from_millis(5));
        }
        let elapsed = started.elapsed();
        let height = target.lock().unwrap().peer_hello().height;
        poller.stop().unwrap();
        stalled_stop.store(true, Ordering::Release);
        stalled_worker.join().unwrap();
        let stalled_attempts = stalled_connections.load(Ordering::Acquire);
        source_listener.stop().unwrap();
        let sessions = target
            .lock()
            .unwrap()
            .peer_observations()
            .into_iter()
            .filter(|peer| peer.direction == PeerDirection::Outbound)
            .map(|peer| (peer.address, peer.successful_sessions, peer.failed_sessions))
            .collect::<Vec<_>>();
        assert_eq!(
            height, expected_height,
            "one-block catch-up unnecessarily waited for another full polling round \
             (after {elapsed:?}; outbound address, successful and failed sessions: {sessions:?})"
        );
        assert_eq!(
            stalled_attempts, 2,
            "failed pull and relay must not join the continuation queue"
        );
        assert_eq!(
            target.lock().unwrap().peer_hello().tip,
            source
                .lock()
                .unwrap()
                .active_block_id_at_height(expected_height)
                .unwrap()
        );
        drop(source);
        drop(target);
        clean_test_dir(&source_path);
        clean_test_dir(&target_path);
    }

    #[test]
    fn static_polling_syncs_and_stops_cleanly() {
        let source_path = test_dir("poll-source");
        let target_path = test_dir("poll-target");
        let source = open_shared(&source_path);
        let target = open_shared(&target_path);
        mine(&source, 2, unix_time_seconds().unwrap());
        let (listener, address) = start_listener(Arc::clone(&source), SOURCE_NONCE);
        let poller = spawn_static_peer_polling_inner(
            Arc::clone(&target),
            StaticPeerConfig {
                listen_address: "127.0.0.1:28443".parse().unwrap(),
                peers: vec![address],
                limits: test_limits(),
                address_policy: PeerAddressPolicy::PrivateOnly,
            },
            Duration::from_millis(20),
            Some(TARGET_NONCE),
        )
        .unwrap();

        let deadline = Instant::now() + Duration::from_secs(5);
        while !tips_match(&source, &target) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        assert!(tips_match(&source, &target));
        poller.stop().unwrap();
        listener.stop().unwrap();

        drop(source);
        drop(target);
        clean_test_dir(&source_path);
        clean_test_dir(&target_path);
    }

    #[test]
    fn responder_does_not_accept_a_peer_timestamp_field() {
        // The protocol has no acceptance-time field. This locks the frame shape
        // to a local timestamp by proving a normal GetBlock frame contains only
        // its identifier and header.
        let encoded = encode_peer_frame(&PeerFrame {
            sequence: 1,
            message: PeerMessage::GetBlock { block_id: [9; 32] },
        })
        .unwrap();
        assert_eq!(encoded.len(), PEER_FRAME_HEADER_BYTES + 32);
        assert_ne!(process_node_nonce(), [0; 32]);
    }

    #[test]
    fn listener_rejects_more_than_the_configured_concurrency() {
        let node_path = test_dir("connection-bound");
        let node = open_shared(&node_path);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let mut limits = test_limits();
        limits.max_peers = 1;
        let service =
            spawn_inbound_listener_inner(Arc::clone(&node), listener, limits, Some(SOURCE_NONCE))
                .unwrap();

        let first = TcpStream::connect(address).unwrap();
        thread::sleep(Duration::from_millis(30));
        let mut second = TcpStream::connect(address).unwrap();
        second
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let mut byte = [0_u8; 1];
        assert!(matches!(second.read(&mut byte), Ok(0) | Err(_)));

        drop(first);
        drop(second);
        service.stop().unwrap();
        drop(node);
        clean_test_dir(&node_path);
    }

    #[test]
    fn listener_temporarily_bans_repeated_malformed_handshakes() {
        let node_path = test_dir("malformed-handshake-ban");
        let node = open_shared(&node_path);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let service = spawn_inbound_listener_inner(
            Arc::clone(&node),
            listener,
            test_limits(),
            Some(SOURCE_NONCE),
        )
        .unwrap();

        for _ in 0..2 {
            let mut stream = TcpStream::connect(address).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(1)))
                .unwrap();
            let mut hello_header = [0_u8; PEER_FRAME_HEADER_BYTES];
            stream.read_exact(&mut hello_header).unwrap();
            let hello_bytes = u32::from_le_bytes(hello_header[16..20].try_into().unwrap()) as usize;
            let mut hello_payload = vec![0_u8; hello_bytes];
            stream.read_exact(&mut hello_payload).unwrap();

            let mut invalid_header = [0_u8; PEER_FRAME_HEADER_BYTES];
            invalid_header[..4].copy_from_slice(b"BAD!");
            stream.write_all(&invalid_header).unwrap();
            drop(stream);

            let deadline = Instant::now() + Duration::from_secs(2);
            while !service.active_sockets.sockets.lock().unwrap().is_empty()
                && Instant::now() < deadline
            {
                thread::sleep(Duration::from_millis(10));
            }
        }

        assert!(
            service
                .peer_is_temporarily_banned("127.0.0.1".parse().unwrap())
                .unwrap()
        );
        let mut rejected = TcpStream::connect(address).unwrap();
        rejected
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let mut byte = [0_u8; 1];
        assert!(matches!(rejected.read(&mut byte), Ok(0) | Err(_)));

        drop(rejected);
        service.stop().unwrap();
        drop(node);
        clean_test_dir(&node_path);
    }

    #[test]
    fn listener_stop_interrupts_a_stalled_peer_session() {
        let node_path = test_dir("stalled-inbound-stop");
        let node = open_shared(&node_path);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let mut limits = test_limits();
        limits.idle_timeout = Duration::from_secs(30);
        limits.total_timeout = Duration::from_secs(60);
        let service =
            spawn_inbound_listener_inner(Arc::clone(&node), listener, limits, Some(SOURCE_NONCE))
                .unwrap();

        let stream = TcpStream::connect(address).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while service.active_sockets.sockets.lock().unwrap().is_empty() && Instant::now() < deadline
        {
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(service.active_sockets.sockets.lock().unwrap().len(), 1);

        let started = Instant::now();
        service.stop().unwrap();
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "listener stop waited for the normal peer idle deadline"
        );
        drop(stream);
        TcpListener::bind(address).unwrap();
        drop(node);
        clean_test_dir(&node_path);
    }

    #[test]
    fn static_poller_stop_interrupts_a_stalled_outbound_session() {
        let node_path = test_dir("stalled-outbound-stop");
        let node = open_shared(&node_path);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let (accepted_sender, accepted_receiver) = mpsc::sync_channel(1);
        let (release_sender, release_receiver) = mpsc::sync_channel(1);
        let stalled_peer = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            accepted_sender.send(()).unwrap();
            release_receiver.recv().unwrap();
            drop(stream);
        });
        let mut limits = test_limits();
        limits.idle_timeout = Duration::from_secs(30);
        limits.total_timeout = Duration::from_secs(60);
        let poller = spawn_static_peer_polling_inner(
            Arc::clone(&node),
            StaticPeerConfig {
                listen_address: "127.0.0.1:28446".parse().unwrap(),
                peers: vec![address],
                limits,
                address_policy: PeerAddressPolicy::PrivateOnly,
            },
            Duration::from_secs(30),
            Some(TARGET_NONCE),
        )
        .unwrap();

        accepted_receiver
            .recv_timeout(Duration::from_secs(2))
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while poller.active_sockets.sockets.lock().unwrap().is_empty() && Instant::now() < deadline
        {
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(poller.active_sockets.sockets.lock().unwrap().len(), 1);

        let started = Instant::now();
        poller.stop().unwrap();
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "static-poller stop waited for the normal peer idle deadline"
        );
        release_sender.send(()).unwrap();
        stalled_peer.join().unwrap();
        drop(node);
        clean_test_dir(&node_path);
    }
}
