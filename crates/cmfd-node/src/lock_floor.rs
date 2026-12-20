//! The node side of block locks.
//!
//! A node stores the best lock it knows and the votes that may make a better
//! one. The lock whose block is on its active chain is its floor: fork choice
//! never leaves the chain at or below that block. A better lock whose block
//! is not on the active chain is its target: the node moves to the stored
//! chain that holds that block, whatever its work, and until then hands out
//! no mining work.

use super::*;
use block_lock::{
    BlockLock, DoubleVote, LOCK_VOTE_BYTES, LOCK_WINDOW_SECS, LockBook, LockPlace, LockRules,
    LockRulesError, LockVote,
};

pub use block_lock::VotesAdded;

const LOCK_STORE_FILE: &str = "block-locks.bin";
const LOCK_STORE_MAGIC: [u8; 8] = *b"CMFDLOCK";
const LOCK_STORE_VERSION: u32 = 1;
const LOCK_STORE_DOMAIN: &str = "CMFD/BLOCK-LOCK/STORE/V1";
/// Entries one list of a lock store may hold; above what a node keeps with
/// the most signers there can be.
const MAX_STORED_ENTRIES: usize = 8192;
/// Blocks refused below the floor that are remembered, so that sync does
/// not download them again; the oldest is forgotten first.
const MAX_REFUSED_BELOW_FLOOR: usize = 64;

/// Active blocks, from the tip down, that the status lists by id.
const STATUS_RECENT_BLOCKS: usize = 16;

/// Mainnet's lock rules as a release states them: its signers' keys, how
/// many of them lock a block, the first height at which a block can be
/// locked and the height from which none is.
pub(super) struct MainnetLocks {
    pub(super) signers: [[u8; 32]; 3],
    pub(super) threshold: usize,
    pub(super) start_height: u64,
    pub(super) end_height: u64,
}

/// What this release states for mainnet.
pub(super) const MAINNET_LOCKS: Option<MainnetLocks> = Some(MainnetLocks {
    signers: [
        [
            0x70, 0x7a, 0x2c, 0x30, 0x4d, 0x4f, 0x20, 0xd6, 0xe2, 0x1d, 0x3f, 0xee, 0xff, 0xa9,
            0x75, 0xf6, 0x60, 0x94, 0x3a, 0x27, 0xac, 0x33, 0x9d, 0x79, 0xaa, 0x24, 0xf5, 0x70,
            0x0a, 0xc0, 0xa7, 0xbd,
        ],
        [
            0x7b, 0xd5, 0xf1, 0x8f, 0xd7, 0xf5, 0xd7, 0xaf, 0xc8, 0x95, 0x71, 0xcb, 0x4f, 0x46,
            0x4f, 0x60, 0xeb, 0xee, 0x86, 0x48, 0x14, 0x12, 0x23, 0xd9, 0xd1, 0x04, 0xf6, 0x7a,
            0x6b, 0xeb, 0xbc, 0x63,
        ],
        [
            0x60, 0xea, 0x44, 0x30, 0x8e, 0xd8, 0x57, 0xe1, 0x52, 0x8c, 0xf3, 0xf2, 0x83, 0x91,
            0xf1, 0x4c, 0xe5, 0xae, 0x98, 0xad, 0x21, 0xac, 0x1a, 0x9a, 0xb7, 0x0e, 0xc6, 0x56,
            0x6f, 0xb9, 0x8e, 0x16,
        ],
    ],
    threshold: 2,
    start_height: 120_734,
    end_height: 383_534,
});

/// Lock rules for a test network, set once by the program that opens the
/// node; mainnet's come only with its release.
static TRIAL_RULES: std::sync::OnceLock<LockRules> = std::sync::OnceLock::new();

/// Turns block locks on, under `rules`, in every node this process opens on
/// a network other than mainnet. The first call decides.
pub fn set_trial_block_locks(rules: LockRules) {
    let _ = TRIAL_RULES.set(rules);
}

/// The rules a node on a network of `kind` takes up: on mainnet what its
/// release states and never the trial rules, elsewhere the trial rules.
pub(super) fn rules_for(
    kind: NetworkProfileKind,
    mainnet: Option<&MainnetLocks>,
    trial: Option<&LockRules>,
) -> Result<Option<LockRules>, LockRulesError> {
    if kind != NetworkProfileKind::Mainnet {
        return Ok(trial.cloned());
    }
    mainnet
        .map(|locks| {
            LockRules::new(
                locks.signers.to_vec(),
                locks.threshold,
                locks.start_height,
                locks.end_height,
                LOCK_WINDOW_SECS,
            )
        })
        .transpose()
}

/// A locked block in the status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LockedBlockStatus {
    pub height: u64,
    pub block_id: String,
}

impl LockedBlockStatus {
    fn of((height, block_id): LockPlace) -> Self {
        Self {
            height,
            block_id: hex::encode(block_id),
        }
    }
}

/// A lock signer in the status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LockSignerStatus {
    pub key: String,
    /// The greatest height of a vote by this signer that the node holds.
    pub highest_vote_height: Option<u64>,
    /// Proven to have voted twice at one height.
    pub double_voted: bool,
}

/// What the status says about block locks, on a node that has them on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BlockLocksStatus {
    /// The id every vote is signed over: the signers and how many are
    /// needed. The heights and the time window are not part of it.
    pub rules_id: String,
    pub threshold: usize,
    pub start_height: u64,
    pub end_height: u64,
    pub window_secs: u64,
    pub signers: Vec<LockSignerStatus>,
    /// The locked block the active chain stands on.
    pub floor: Option<LockedBlockStatus>,
    /// A locked block still to be reached. Until it is, the node hands out
    /// no mining work.
    pub target: Option<LockedBlockStatus>,
    /// The ids of the newest active blocks, the tip first.
    pub recent_blocks: Vec<String>,
}

/// A node's block locks.
pub(super) struct NodeLocks {
    rules: LockRules,
    book: LockBook,
    /// The lock the active chain stands on.
    floor: Option<BlockLock>,
    /// Blocks a peer served that were refused below the floor.
    refused: VecDeque<[u8; 32]>,
    /// Counts the times a vote was newly kept, so that the node's static
    /// peers can be offered it at once.
    votes_kept: u64,
}

impl NodeLocks {
    /// The best lock known, while the active chain does not stand on it.
    fn target(&self) -> Option<&BlockLock> {
        let best = self.book.best()?;
        (self.floor.as_ref().map(BlockLock::place) != Some(best.place())).then_some(best)
    }
}

/// The active tip when the lock store was last written, the records the
/// block log held then and the digest of the last of them. Records appended
/// later were decided with the stored floor, so deciding them again from
/// this tip gives the chain the node was on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct LockAnchor {
    pub(super) tip: [u8; 32],
    pub(super) records: u64,
    pub(super) last_record_digest: [u8; 32],
}

/// What fork choice needs from the lock store when a node starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct LockStart {
    pub(super) floor: LockPlace,
    pub(super) anchor: LockAnchor,
}

struct StoredLocks {
    rules_id: [u8; 32],
    floor: Vec<LockVote>,
    best: Vec<LockVote>,
    waiting: Vec<LockVote>,
    double_votes: Vec<DoubleVote>,
    void: Vec<LockPlace>,
    anchor: LockAnchor,
}

fn store_digest(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key(LOCK_STORE_DOMAIN);
    hasher.update(bytes);
    *hasher.finalize().as_bytes()
}

fn put_votes<'a>(bytes: &mut Vec<u8>, votes: impl Iterator<Item = &'a LockVote>) {
    let votes: Vec<&LockVote> = votes.collect();
    bytes.extend_from_slice(&(votes.len() as u32).to_le_bytes());
    for vote in votes {
        bytes.extend_from_slice(&vote.encode());
    }
}

fn encode_store(network_id: &[u8; 32], locks: &NodeLocks, anchor: &LockAnchor) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&LOCK_STORE_MAGIC);
    bytes.extend_from_slice(&LOCK_STORE_VERSION.to_le_bytes());
    bytes.extend_from_slice(network_id);
    bytes.extend_from_slice(locks.rules.id());
    put_votes(&mut bytes, locks.floor.iter().flat_map(|lock| &lock.votes));
    let best = locks.book.best().into_iter().flat_map(|lock| &lock.votes);
    put_votes(&mut bytes, best);
    put_votes(&mut bytes, locks.book.waiting());
    let proofs: Vec<&DoubleVote> = locks.book.double_votes().collect();
    bytes.extend_from_slice(&(proofs.len() as u32).to_le_bytes());
    for proof in proofs {
        bytes.extend_from_slice(&proof.first.encode());
        bytes.extend_from_slice(&proof.second.encode());
    }
    bytes.extend_from_slice(&(locks.book.void().len() as u32).to_le_bytes());
    for (height, block_id) in locks.book.void() {
        bytes.extend_from_slice(&height.to_le_bytes());
        bytes.extend_from_slice(block_id);
    }
    bytes.extend_from_slice(&anchor.tip);
    bytes.extend_from_slice(&anchor.records.to_le_bytes());
    bytes.extend_from_slice(&anchor.last_record_digest);
    let digest = store_digest(&bytes);
    bytes.extend_from_slice(&digest);
    bytes
}

/// Reads fixed-size fields off the front of a lock store.
struct StoreReader<'a>(&'a [u8]);

impl<'a> StoreReader<'a> {
    fn take(&mut self, length: usize) -> Option<&'a [u8]> {
        let (taken, rest) = self.0.split_at_checked(length)?;
        self.0 = rest;
        Some(taken)
    }

    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }

    fn u64(&mut self) -> Option<u64> {
        self.array().map(u64::from_le_bytes)
    }

    fn count(&mut self) -> Option<usize> {
        let count = u32::from_le_bytes(self.array()?) as usize;
        (count <= MAX_STORED_ENTRIES).then_some(count)
    }

    fn vote(&mut self) -> Option<LockVote> {
        LockVote::decode(self.take(LOCK_VOTE_BYTES)?).ok()
    }

    fn votes(&mut self) -> Option<Vec<LockVote>> {
        (0..self.count()?).map(|_| self.vote()).collect()
    }
}

fn decode_store(bytes: &[u8], network_id: &[u8; 32]) -> Option<StoredLocks> {
    let (payload, digest) = bytes.split_at_checked(bytes.len().checked_sub(32)?)?;
    if store_digest(payload) != digest {
        return None;
    }
    let mut reader = StoreReader(payload);
    if reader.array::<8>()? != LOCK_STORE_MAGIC
        || u32::from_le_bytes(reader.array()?) != LOCK_STORE_VERSION
        || reader.array::<32>()? != *network_id
    {
        return None;
    }
    let rules_id = reader.array()?;
    let floor = reader.votes()?;
    let best = reader.votes()?;
    let waiting = reader.votes()?;
    let double_votes = (0..reader.count()?)
        .map(|_| {
            Some(DoubleVote {
                first: reader.vote()?,
                second: reader.vote()?,
            })
        })
        .collect::<Option<Vec<_>>>()?;
    let void = (0..reader.count()?)
        .map(|_| Some((reader.u64()?, reader.array()?)))
        .collect::<Option<Vec<_>>>()?;
    let anchor = LockAnchor {
        tip: reader.array()?,
        records: reader.u64()?,
        last_record_digest: reader.array()?,
    };
    reader.0.is_empty().then_some(StoredLocks {
        rules_id,
        floor,
        best,
        waiting,
        double_votes,
        void,
        anchor,
    })
}

fn read_store(data_dir: &Path, network_id: &[u8; 32]) -> Option<StoredLocks> {
    let path = data_dir.join(LOCK_STORE_FILE);
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return None,
        Err(error) => {
            tracing::warn!(path = %path.display(), %error, "the block lock store could not be read");
            return None;
        }
    };
    let stored = decode_store(&bytes, network_id);
    if stored.is_none() {
        tracing::warn!(
            path = %path.display(),
            "the block lock store is damaged or for another network; peers send the locks again"
        );
    }
    stored
}

/// The floor and anchor a node stored, for choosing its chain at startup.
/// The votes are not checked here: the file has the trust of the startup
/// snapshot beside it. The floor holds nothing until locks are turned on
/// and its votes pass their check again.
pub(super) fn read_lock_start(data_dir: &Path, network_id: &[u8; 32]) -> Option<LockStart> {
    let stored = read_store(data_dir, network_id)?;
    Some(LockStart {
        floor: stored.floor.first()?.place(),
        anchor: stored.anchor,
    })
}

fn write_store(data_dir: &Path, bytes: &[u8]) -> Result<(), NodeError> {
    let path = data_dir.join(LOCK_STORE_FILE);
    let temporary = path.with_extension("tmp");
    let mut file = File::create(&temporary)
        .map_err(|source| io_error("create block lock store", &temporary, source))?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|source| io_error("write block lock store", &temporary, source))?;
    drop(file);
    fs::rename(&temporary, &path)
        .map_err(|source| io_error("install block lock store", &path, source))?;
    sync_parent_directory(&path)
}

impl Node {
    fn is_production_profile(&self) -> bool {
        matches!(
            self.profile.proof,
            ProofProfile::ProductionV3
                | ProofProfile::ProductionV4
                | ProofProfile::ProductionV4Direct
        )
    }

    /// Turns block locks on under `rules` and takes up what this node stored
    /// about them, each vote checked again.
    pub fn enable_block_locks(&mut self, rules: LockRules) -> Result<(), NodeError> {
        let network_id = self.params.network_id;
        let stored =
            read_store(&self.data_dir, &network_id).filter(|stored| stored.rules_id == *rules.id());
        let mut locks = NodeLocks {
            rules,
            book: LockBook::default(),
            floor: None,
            refused: VecDeque::new(),
            votes_kept: 0,
        };
        if let Some(stored) = stored {
            locks.book = LockBook::restore(
                &locks.rules,
                &network_id,
                &stored.best,
                &stored.waiting,
                &stored.double_votes,
                &stored.void,
            );
            // A lock is the floor only while its block is on the active
            // chain; otherwise it is at most the target again.
            locks.floor = locks
                .rules
                .check_lock(&network_id, &stored.floor)
                .filter(|floor| {
                    !locks.book.void().contains(&floor.place())
                        && self.index.active_position(floor.block_id)
                            == usize::try_from(floor.height).ok()
                });
            let floor_votes = locks.floor.iter().flat_map(|floor| floor.votes.clone());
            let floor_votes: Vec<LockVote> = floor_votes.collect();
            locks.book.add(&locks.rules, &network_id, &floor_votes);
        }
        tracing::info!(
            rules = %hex::encode(locks.rules.id()),
            signers = locks.rules.signers().len(),
            threshold = locks.rules.threshold(),
            start_height = locks.rules.start_height(),
            end_height = locks.rules.end_height(),
            "block locks are on"
        );
        self.index.lock_floor = locks.floor.as_ref().map(BlockLock::place);
        self.locks = Some(locks);
        // The node opens also when its best lock cannot be followed yet.
        self.follow_lock_after_commit();
        Ok(())
    }

    /// Changes whenever a lock vote is newly kept; 0 while locks are off.
    pub(crate) fn lock_votes_kept(&self) -> u64 {
        self.locks.as_ref().map_or(0, |locks| locks.votes_kept)
    }

    /// The locked block the active chain stands on.
    pub fn lock_floor(&self) -> Option<LockPlace> {
        self.index.lock_floor
    }

    /// The best lock this node knows, on its chain or not.
    pub fn best_lock(&self) -> Option<LockPlace> {
        self.locks.as_ref()?.book.best().map(BlockLock::place)
    }

    /// The locked block this node is moving to and does not stand on yet.
    pub fn lock_target(&self) -> Option<LockPlace> {
        self.locks.as_ref()?.target().map(BlockLock::place)
    }

    /// Whether block locks are on.
    pub fn block_locks_on(&self) -> bool {
        self.locks.is_some()
    }

    /// Turns block locks on under the rules this node's network has, if any.
    pub(super) fn enable_network_block_locks(&mut self) -> Result<(), NodeError> {
        let rules = rules_for(self.profile.kind, MAINNET_LOCKS.as_ref(), TRIAL_RULES.get())
            .expect("a release's lock rules pass its own tests");
        match rules {
            Some(rules) => self.enable_block_locks(rules),
            None => Ok(()),
        }
    }

    /// Block locks as the status reports them; `None` while they are off.
    pub fn block_locks_status(&self) -> Option<BlockLocksStatus> {
        let locks = self.locks.as_ref()?;
        let signers = locks.rules.signers().iter().map(|signer| LockSignerStatus {
            key: hex::encode(signer),
            highest_vote_height: locks
                .book
                .votes()
                .filter(|vote| vote.signer == *signer)
                .map(|vote| vote.height)
                .max(),
            double_voted: locks
                .book
                .double_votes()
                .any(|proof| proof.first.signer == *signer),
        });
        Some(BlockLocksStatus {
            rules_id: hex::encode(locks.rules.id()),
            threshold: locks.rules.threshold(),
            start_height: locks.rules.start_height(),
            end_height: locks.rules.end_height(),
            window_secs: locks.rules.window_secs(),
            signers: signers.collect(),
            floor: self.index.lock_floor.map(LockedBlockStatus::of),
            target: locks
                .target()
                .map(|target| LockedBlockStatus::of(target.place())),
            recent_blocks: self
                .index
                .active_chain
                .iter()
                .rev()
                .take(STATUS_RECENT_BLOCKS)
                .map(hex::encode)
                .collect(),
        })
    }

    /// Notes the work a peer's hello claimed for its tip `tip`. A lock
    /// signer reads it to see whether another signer's node is ahead of its
    /// own.
    pub(crate) fn record_peer_work(
        &mut self,
        direction: PeerDirection,
        address: String,
        work: peer::ChainWork,
        tip: [u8; 32],
        now: u64,
    ) {
        if let Some(record) = self.peer_observation_mut(direction, address, now) {
            record.remote_work = Some((work, now, tip));
        }
    }

    /// The votes worth sending to a peer whose best lock is at `peer_best`,
    /// the best lock's first: at most one peer message of them.
    pub fn lock_votes_for_peer(&self, peer_best: Option<LockPlace>) -> Vec<LockVote> {
        let mut votes = self
            .locks
            .as_ref()
            .map_or_else(Vec::new, |locks| locks.book.votes_for_peer(peer_best));
        votes.truncate(peer::MAX_LOCK_VOTES_PER_MESSAGE);
        votes
    }

    /// Signers proven to have voted twice at one height.
    pub fn lock_double_voters(&self) -> Vec<[u8; 32]> {
        self.locks.as_ref().map_or_else(Vec::new, |locks| {
            locks
                .book
                .double_votes()
                .map(|proof| proof.first.signer)
                .collect()
        })
    }

    /// Takes lock votes from a peer or from this node's own signer, and
    /// follows a better lock they make.
    pub fn submit_lock_votes(&mut self, votes: &[LockVote]) -> Result<VotesAdded, NodeError> {
        let network_id = self.params.network_id;
        let Some(locks) = self.locks.as_mut() else {
            return Err(NodeError::BlockLocksOff);
        };
        let added = locks.book.add(&locks.rules, &network_id, votes);
        for proof in &added.double_votes {
            tracing::warn!(
                signer = %hex::encode(proof.first.signer),
                height = proof.first.height,
                first = %hex::encode(proof.first.block_id),
                second = %hex::encode(proof.second.block_id),
                "a lock signer voted twice at one height"
            );
        }
        if added.kept > 0 || !added.double_votes.is_empty() {
            self.persist_locks();
        }
        if added.kept > 0
            && let Some(locks) = self.locks.as_mut()
        {
            locks.votes_kept = locks.votes_kept.wrapping_add(1);
        }
        if added.new_best.is_some() {
            // The votes are kept whether or not their lock can be followed
            // yet.
            self.follow_lock_after_commit();
        }
        Ok(added)
    }

    /// Refuses a block on a branch that leaves the chain below the floor,
    /// before any of its proof or work is checked. A block no higher than a
    /// locked block still to be reached is let through: that block and its
    /// ancestors lie on such a branch.
    pub(crate) fn lock_floor_preflight(&self, block: &Block) -> Result<(), NodeError> {
        let Some((floor_height, floor_block)) = self.index.lock_floor else {
            return Ok(());
        };
        if self.index.contains(block.block_id()) {
            // Reported as a duplicate by the checks that follow.
            return Ok(());
        }
        let parent = block.challenge.previous_block;
        let parent_height = if parent == self.index.genesis {
            0
        } else if let Some(entry) = self.index.blocks.get(&parent) {
            entry.height()
        } else {
            // Refused as an unknown parent by the checks that follow.
            return Ok(());
        };
        let holds_floor = parent_height >= floor_height
            && self.index.ancestor_at_height(parent, floor_height).ok() == Some(floor_block);
        let may_reach_target = self
            .locks
            .as_ref()
            .and_then(NodeLocks::target)
            .is_some_and(|target| parent_height < target.height);
        if holds_floor || may_reach_target {
            Ok(())
        } else {
            Err(NodeError::BelowLockFloor(block.block_id()))
        }
    }

    /// Remembers that `block_id`, served by a peer, was refused below the
    /// floor, until a locked block off the active chain is to be reached.
    pub(crate) fn note_block_below_lock_floor(&mut self, block_id: [u8; 32]) {
        let Some(locks) = self.locks.as_mut() else {
            return;
        };
        if !locks.refused.contains(&block_id) {
            if locks.refused.len() == MAX_REFUSED_BELOW_FLOOR {
                locks.refused.pop_front();
            }
            locks.refused.push_back(block_id);
        }
    }

    /// Whether `block_id` was refused below the floor and would be again.
    pub(crate) fn refused_below_lock_floor(&self, block_id: &[u8; 32]) -> bool {
        self.locks
            .as_ref()
            .is_some_and(|locks| locks.refused.contains(block_id))
    }

    /// Notes that a peer is on a branch this node refuses below its locked
    /// block, until it advertises a tip on a chain that holds that block. As
    /// for a tip on an invalid chain, its height is not a sign that this
    /// node is behind. A peer that has not upgraded may follow such a branch
    /// honestly, so no alarm is counted. `tip` is the tip the peer stated in
    /// the session of the refusal: work it states for another tip later may
    /// be for a chain this node can follow.
    pub(crate) fn record_peer_below_lock_floor(
        &mut self,
        direction: PeerDirection,
        address: String,
        tip: [u8; 32],
        now: u64,
    ) {
        let Some(record) = self.peer_observation_mut(direction, address, now) else {
            return;
        };
        record.last_seen = now;
        record.below_lock_floor = Some(tip);
    }

    /// Whether `block_id` is on the active chain or on a stored chain that
    /// holds the floor; true while there is no floor.
    pub(super) fn stands_on_lock_floor(&self, block_id: [u8; 32]) -> bool {
        let Some((height, floor_block)) = self.index.lock_floor else {
            return true;
        };
        self.index.active_position(block_id).is_some()
            || self.index.ancestor_at_height(block_id, height).ok() == Some(floor_block)
    }

    /// Whether mining work is withheld because a locked block is still to be
    /// reached.
    pub fn lock_target_pending(&self) -> bool {
        self.locks
            .as_ref()
            .is_some_and(|locks| locks.target().is_some())
    }

    /// The height above which pruning must keep full blocks for the sake of
    /// locks, if any: everything while a locked block is still to be reached,
    /// otherwise the locked block and all above it, or all from the first
    /// lock height until there is a first lock. A lock may name any stored
    /// branch that leaves the chain above that height.
    pub(super) fn lock_prune_limit(&self, tip_height: u64) -> Option<u64> {
        let locks = self.locks.as_ref()?;
        if locks.target().is_some() {
            return Some(0);
        }
        match &locks.floor {
            Some(floor) => Some(floor.height.saturating_sub(1)),
            None => (tip_height >= locks.rules.start_height())
                .then(|| locks.rules.start_height().saturating_sub(1)),
        }
    }

    /// Follows the best lock where what came before is already durable (a
    /// stored block, kept votes, an opened node), so a failure is logged and
    /// tried again at the next block or vote.
    pub(super) fn follow_lock_after_commit(&mut self) {
        if self.lock_target_pending()
            && let Err(error) = self.follow_lock()
        {
            tracing::warn!(%error, "a locked block could not be followed yet");
        }
    }

    /// Moves toward the best lock known. If its block is on the active chain
    /// the floor rises to it. If it is stored on a side branch the node
    /// switches to the stored chain that holds it, whatever its work. If it
    /// is not stored it stays the target.
    pub(super) fn follow_lock(&mut self) -> Result<(), NodeError> {
        let network_id = self.params.network_id;
        loop {
            let Some(target) = self.locks.as_ref().and_then(NodeLocks::target).cloned() else {
                return Ok(());
            };
            let on_chain =
                self.index.active_position(target.block_id) == usize::try_from(target.height).ok();
            if !on_chain && let Some(locks) = self.locks.as_mut() {
                // The chain is to leave the floor: a block refused below it
                // may be part of the chain the node moves to.
                locks.refused.clear();
            }
            let stored_height = self
                .index
                .blocks
                .get(&target.block_id)
                .map(|entry| entry.height());
            // A lock is void when its block has another height than it
            // names, or can never be stored because the release checkpoint
            // pins another block at that height.
            let void = match stored_height {
                Some(height) => height != target.height,
                None if self.conflicts_with_work_checkpoint(target.height, target.block_id) => true,
                None => return Ok(()),
            };
            if void {
                tracing::warn!(
                    block = %hex::encode(target.block_id),
                    voted_height = target.height,
                    stored_height,
                    "a lock names a block that is not at its height on this network's chain; it is void"
                );
                if let Some(locks) = self.locks.as_mut() {
                    let floor = locks.floor.clone();
                    locks.book.void_best(&locks.rules, &network_id, floor);
                }
                self.persist_locks();
                continue;
            }
            if !on_chain {
                let tip = self.lock_branch_tip(target.place())?;
                self.switch_active_chain(tip)?;
                tracing::info!(
                    block = %hex::encode(target.block_id),
                    height = target.height,
                    tip = %hex::encode(tip),
                    "switched to the chain of a locked block"
                );
            }
            self.index.lock_floor = Some(target.place());
            if let Some(locks) = self.locks.as_mut() {
                locks.floor = Some(target);
            }
            self.persist_locks();
            let _ = self.persist_startup_snapshot();
        }
    }

    /// The tip today's rules choose among the stored chains that hold the
    /// block at `seed`: its descendants decided again in the order they were
    /// stored, starting from that block.
    fn lock_branch_tip(&mut self, seed: LockPlace) -> Result<[u8; 32], NodeError> {
        let seed_ordinal = self
            .index
            .blocks
            .get(&seed.1)
            .ok_or(NodeError::UnknownParent(seed.1))?
            .locator
            .ordinal;
        // A descendant is stored after its ancestor and is higher.
        let mut records: Vec<(u64, [u8; 32])> = self
            .index
            .blocks
            .values()
            .filter(|entry| entry.locator.ordinal > seed_ordinal && entry.height() > seed.0)
            .map(|entry| (entry.locator.ordinal, entry.block_id()))
            .collect();
        records.sort_unstable();
        let active_chain = std::mem::take(&mut self.index.active_chain);
        let active_work = self.index.active_work;
        let lock_floor = self.index.lock_floor.replace(seed);
        let chosen = late_branch::select_active_chain(
            &mut self.index,
            seed.1,
            records.into_iter().map(|(_, block_id)| block_id),
        )
        .map(|()| self.index.active_chain.last().copied().unwrap_or(seed.1));
        self.index.active_chain = active_chain;
        self.index.active_work = active_work;
        self.index.lock_floor = lock_floor;
        chosen
    }

    /// The chain state after stored block `tip`.
    fn state_at_stored_block(&mut self, tip: [u8; 32]) -> Result<ChainState, NodeError> {
        let log_path = self.data_dir.join(BLOCK_LOG_FILE);
        if !self.is_production_profile() {
            return rebuild_state_to(
                &self.log,
                &log_path,
                &self.index,
                self.params,
                &self.verifier,
                tip,
                None,
            );
        }
        // As a branch block's parent state is rebuilt: from the nearest kept
        // state, a bounded slice of stored blocks at a time.
        let mut checkpoint = self.take_branch_checkpoint(tip)?;
        loop {
            let plan = self.index.branch_state_plan(
                tip,
                checkpoint.take(),
                &self.log,
                &log_path,
                self.params.network_id,
                true,
            );
            let plan = self.latch_authenticated_storage_failure(plan)?;
            let reaches_target = plan.reaches_target;
            let (state, path) = complete_branch_state_plan(
                self.params,
                &self.verifier,
                &self.block_preverifier,
                plan,
            )?;
            if reaches_target {
                return Ok(state);
            }
            checkpoint = Some(BranchStateCheckpoint {
                context: self.branch_state_context(),
                block_id: state.tip(),
                state: Box::new(state),
                path,
            });
        }
    }

    /// Makes stored block `tip` the active tip, as a block that wins fork
    /// choice does, without a new block: the replaced blocks' payments go
    /// back to the mempool and the fast-start state is saved.
    fn switch_active_chain(&mut self, tip: [u8; 32]) -> Result<(), NodeError> {
        if self.storage_faulted {
            return Err(NodeError::StorageFaulted);
        }
        let work = self
            .index
            .work_at(tip)
            .ok_or(NodeError::UnknownParent(tip))?;
        let mut chain = vec![self.index.genesis];
        chain.extend(self.index.path_to(tip)?);
        let state = self.state_at_stored_block(tip)?;
        if state.tip() != tip {
            return Err(NodeError::CorruptLog(
                "the state rebuilt for a locked chain ends at another block".to_owned(),
            ));
        }
        let replaced_state = std::mem::replace(&mut self.state, state);
        let replaced_chain = std::mem::replace(&mut self.index.active_chain, chain);
        self.index.active_work = work;
        self.chain_revision = self.chain_revision.saturating_add(1);
        self.explorer_outputs =
            explorer_address_index::AddressOutputIndex::from_utxos(self.state.utxos());
        self.revalidate_mempool(&HashSet::new());
        self.return_replaced_transactions(&replaced_chain);
        let context = self.branch_state_context();
        self.remember_branch_checkpoint(BranchStateCheckpoint {
            context,
            block_id: replaced_state.tip(),
            state: Box::new(replaced_state),
            path: replaced_chain,
        });
        self.remember_active_branch_checkpoint(true);
        self.save_prune_candidate(false);
        Ok(())
    }

    /// Writes the lock store. A failure is logged: peers send the locks
    /// again, and the node keeps what it holds in memory.
    pub(super) fn persist_locks(&self) {
        self.persist_locks_at(self.state.tip());
    }

    /// Writes the lock store with `tip` as the active tip.
    pub(super) fn persist_locks_at(&self, tip: [u8; 32]) {
        let Some(locks) = self.locks.as_ref() else {
            return;
        };
        let anchor = LockAnchor {
            tip,
            records: self.record_count,
            last_record_digest: self.last_record_digest,
        };
        let bytes = encode_store(&self.params.network_id, locks, &anchor);
        if let Err(error) = write_store(&self.data_dir, &bytes) {
            tracing::warn!(%error, "the block lock store could not be written");
        }
    }
}
