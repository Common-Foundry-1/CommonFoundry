//! Block locks: votes from a fixed set of signers that pin a block.
//!
//! A signer votes for at most one block at each height and puts its clock
//! time in the vote. A block that holds valid votes from `threshold`
//! different signers, signed within the vote window of each other, is locked,
//! and with it every block below it. Any two locks are ordered: the one at
//! the greater height is better, and at one height the one with the smaller
//! block identifier. A node follows the best lock it knows, so nodes that
//! hold the same votes hold the same lock whatever order the votes came in.
//!
//! This module checks votes, counts them and keeps the best lock. It reads no
//! chain state.

use std::collections::BTreeMap;

use k256::schnorr::{
    Signature, SigningKey, VerifyingKey,
    signature::{Signer, Verifier},
};
use thiserror::Error;

const LOCK_VOTE_DOMAIN: &str = "CMFD/BLOCK-LOCK/VOTE/V1";
const LOCK_RULES_DOMAIN: &str = "CMFD/BLOCK-LOCK/RULES/V1";

/// Seconds within which the votes of one lock must have been signed.
pub const LOCK_WINDOW_SECS: u64 = 120;
/// Seconds after its time within which a signer may hand a vote to its own
/// node. Votes from peers have no such limit.
pub const LOCK_VOTE_SEND_SECS: u64 = 5;
/// Signers a rule set may name: what a node's lock store has room for.
pub const MAX_LOCK_SIGNERS: usize = 16;
/// Votes with a bad signature checked in one batch. The rest of such a batch
/// is refused unchecked, so a peer cannot buy signature checks with noise.
const MAX_BAD_SIGNATURES_PER_BATCH: usize = 8;
/// Bytes of an encoded vote: height, block, time, signer, signature.
pub const LOCK_VOTE_BYTES: usize = 8 + 32 + 8 + 32 + 64;
/// Votes kept from one signer at one height, the first that arrive. The
/// second proves a double vote; more would let one signer fill memory.
const MAX_VOTES_PER_SIGNER_PER_HEIGHT: usize = 2;
/// Votes kept from one signer that are not part of the best lock. A signer
/// casts one a block, so this covers some hours without a lock.
pub const MAX_WAITING_VOTES_PER_SIGNER: usize = 256;
/// Locks remembered as void.
const MAX_VOID_LOCKS: usize = 64;

/// A height and the block there.
pub type LockPlace = (u64, [u8; 32]);

/// Whether a lock at `place` is better than one at `than`: the greater
/// height, then the smaller block identifier, compared from its first byte.
pub fn lock_is_better(place: LockPlace, than: Option<LockPlace>) -> bool {
    than.is_none_or(|than| place.0 > than.0 || (place.0 == than.0 && place.1 < than.1))
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum LockRulesError {
    #[error("a lock signer key is not a valid Schnorr public key")]
    SignerKey,
    #[error("a lock signer key is listed twice")]
    DuplicateSigner,
    #[error("more than {MAX_LOCK_SIGNERS} lock signers")]
    TooManySigners,
    #[error("{threshold} of {signers} signers cannot lock a block")]
    Threshold { threshold: usize, signers: usize },
    #[error("lock end height {end} is not above start height {start}")]
    Heights { start: u64, end: u64 },
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum LockVoteError {
    #[error("vote is not from a lock signer")]
    UnknownSigner,
    #[error("vote height is outside the heights where locks are in force")]
    Height,
    #[error("malformed vote")]
    Malformed,
    #[error("vote signature is invalid")]
    InvalidSignature,
}

/// One signer's vote for the block at a height.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LockVote {
    pub height: u64,
    pub block_id: [u8; 32],
    /// The signer's clock when it signed, in Unix seconds.
    pub time: u64,
    /// The signer's Schnorr public key.
    pub signer: [u8; 32],
    pub signature: [u8; 64],
}

fn vote_digest(
    network_id: &[u8; 32],
    rules_id: &[u8; 32],
    height: u64,
    block_id: &[u8; 32],
    time: u64,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key(LOCK_VOTE_DOMAIN);
    hasher.update(network_id);
    hasher.update(rules_id);
    hasher.update(&height.to_le_bytes());
    hasher.update(block_id);
    hasher.update(&time.to_le_bytes());
    *hasher.finalize().as_bytes()
}

impl LockVote {
    /// Signs a vote. A signer must never sign two votes at one height.
    pub fn sign(
        key: &SigningKey,
        network_id: &[u8; 32],
        rules_id: &[u8; 32],
        height: u64,
        block_id: [u8; 32],
        time: u64,
    ) -> Self {
        let signature: Signature =
            key.sign(&vote_digest(network_id, rules_id, height, &block_id, time));
        Self {
            height,
            block_id,
            time,
            signer: key.verifying_key().to_bytes().into(),
            signature: signature.to_bytes(),
        }
    }

    pub fn place(&self) -> LockPlace {
        (self.height, self.block_id)
    }

    /// Whether a signer may still hand this vote to its own node at unix
    /// time `now`: the two share a clock, so its time is within
    /// [`LOCK_VOTE_SEND_SECS`] of it either way.
    pub fn may_be_handed_over_at(&self, now: u64) -> bool {
        now.abs_diff(self.time) <= LOCK_VOTE_SEND_SECS
    }

    /// Whether both carry the same signed statement. The signature bytes are
    /// left out: one statement can be signed more than once.
    pub fn same_as(&self, other: &Self) -> bool {
        self.signer == other.signer
            && self.height == other.height
            && self.block_id == other.block_id
            && self.time == other.time
    }

    pub fn encode(&self) -> [u8; LOCK_VOTE_BYTES] {
        let mut bytes = [0_u8; LOCK_VOTE_BYTES];
        bytes[..8].copy_from_slice(&self.height.to_le_bytes());
        bytes[8..40].copy_from_slice(&self.block_id);
        bytes[40..48].copy_from_slice(&self.time.to_le_bytes());
        bytes[48..80].copy_from_slice(&self.signer);
        bytes[80..].copy_from_slice(&self.signature);
        bytes
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, LockVoteError> {
        let bytes: &[u8; LOCK_VOTE_BYTES] =
            bytes.try_into().map_err(|_| LockVoteError::Malformed)?;
        let number = |from: usize| {
            let mut number = [0_u8; 8];
            number.copy_from_slice(&bytes[from..from + 8]);
            u64::from_le_bytes(number)
        };
        let mut vote = Self {
            height: number(0),
            block_id: [0; 32],
            time: number(40),
            signer: [0; 32],
            signature: [0; 64],
        };
        vote.block_id.copy_from_slice(&bytes[8..40]);
        vote.signer.copy_from_slice(&bytes[48..80]);
        vote.signature.copy_from_slice(&bytes[80..]);
        Ok(vote)
    }
}

/// Whose votes count, how many lock a block, how close in time they must be
/// and at which heights.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockRules {
    signers: Vec<[u8; 32]>,
    threshold: usize,
    start_height: u64,
    end_height: u64,
    window_secs: u64,
    id: [u8; 32],
}

impl LockRules {
    /// `threshold` different signers lock a block when their votes were
    /// signed at most `window_secs` apart, at heights from `start_height` up
    /// to, not including, `end_height`.
    pub fn new(
        mut signers: Vec<[u8; 32]>,
        threshold: usize,
        start_height: u64,
        end_height: u64,
        window_secs: u64,
    ) -> Result<Self, LockRulesError> {
        if signers.len() > MAX_LOCK_SIGNERS {
            return Err(LockRulesError::TooManySigners);
        }
        signers.sort_unstable();
        for (place, signer) in signers.iter().enumerate() {
            VerifyingKey::from_slice(signer).map_err(|_| LockRulesError::SignerKey)?;
            if signers[..place].contains(signer) {
                return Err(LockRulesError::DuplicateSigner);
            }
        }
        // More than half, so two blocks at one height can both be locked
        // only if some signer voted for both.
        if threshold > signers.len() || threshold * 2 <= signers.len() {
            return Err(LockRulesError::Threshold {
                threshold,
                signers: signers.len(),
            });
        }
        if end_height <= start_height {
            return Err(LockRulesError::Heights {
                start: start_height,
                end: end_height,
            });
        }
        let mut hasher = blake3::Hasher::new_derive_key(LOCK_RULES_DOMAIN);
        hasher.update(&(threshold as u64).to_le_bytes());
        hasher.update(&(signers.len() as u64).to_le_bytes());
        for signer in &signers {
            hasher.update(signer);
        }
        Ok(Self {
            signers,
            threshold,
            start_height,
            end_height,
            window_secs,
            id: *hasher.finalize().as_bytes(),
        })
    }

    pub fn signers(&self) -> &[[u8; 32]] {
        &self.signers
    }

    pub fn threshold(&self) -> usize {
        self.threshold
    }

    pub fn start_height(&self) -> u64 {
        self.start_height
    }

    pub fn end_height(&self) -> u64 {
        self.end_height
    }

    pub fn window_secs(&self) -> u64 {
        self.window_secs
    }

    /// Names the signer list and the threshold. Every vote signs it, so a
    /// vote cast under one signer list never counts under another.
    pub fn id(&self) -> &[u8; 32] {
        &self.id
    }

    /// Checks, without touching the signature, that `vote` is from a listed
    /// signer and for a height where locks are in force.
    fn check_vote_scope(&self, vote: &LockVote) -> Result<(), LockVoteError> {
        if !self.signers.contains(&vote.signer) {
            return Err(LockVoteError::UnknownSigner);
        }
        if vote.height < self.start_height || vote.height >= self.end_height {
            return Err(LockVoteError::Height);
        }
        Ok(())
    }

    /// Checks that `vote` is from a listed signer, for a height where locks
    /// are in force, and signed by that signer.
    pub fn check_vote(&self, network_id: &[u8; 32], vote: &LockVote) -> Result<(), LockVoteError> {
        self.check_vote_scope(vote)?;
        let key =
            VerifyingKey::from_slice(&vote.signer).map_err(|_| LockVoteError::UnknownSigner)?;
        let signature =
            Signature::try_from(vote.signature.as_slice()).map_err(|_| LockVoteError::Malformed)?;
        key.verify(
            &vote_digest(network_id, &self.id, vote.height, &vote.block_id, vote.time),
            &signature,
        )
        .map_err(|_| LockVoteError::InvalidSignature)
    }

    /// Picks, from checked votes for one block at one height, `threshold`
    /// votes by different signers signed within the window of each other:
    /// the earliest such group.
    fn lock_among(&self, votes: &[LockVote]) -> Option<Vec<LockVote>> {
        let mut by_time: Vec<&LockVote> = votes.iter().collect();
        by_time.sort_by_key(|vote| (vote.time, vote.signer));
        for (place, first) in by_time.iter().enumerate() {
            let mut chosen: Vec<LockVote> = Vec::new();
            for vote in &by_time[place..] {
                if vote.time - first.time > self.window_secs {
                    break;
                }
                if chosen.iter().all(|kept| kept.signer != vote.signer) {
                    chosen.push(**vote);
                }
                if chosen.len() == self.threshold {
                    chosen.sort_by_key(|vote| vote.signer);
                    return Some(chosen);
                }
            }
        }
        None
    }

    /// Checks that `votes` lock one block: every vote valid, all for one
    /// block at one height, and enough of them close enough in time.
    pub fn check_lock(&self, network_id: &[u8; 32], votes: &[LockVote]) -> Option<BlockLock> {
        let place = votes.first()?.place();
        if votes
            .iter()
            .any(|vote| vote.place() != place || self.check_vote(network_id, vote).is_err())
        {
            return None;
        }
        Some(BlockLock {
            height: place.0,
            block_id: place.1,
            votes: self.lock_among(votes)?,
        })
    }
}

/// A block and the votes that lock it, one from each of `threshold` signers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockLock {
    pub height: u64,
    pub block_id: [u8; 32],
    pub votes: Vec<LockVote>,
}

impl BlockLock {
    pub fn place(&self) -> LockPlace {
        (self.height, self.block_id)
    }
}

/// Two different votes by one signer at one height.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DoubleVote {
    pub first: LockVote,
    pub second: LockVote,
}

/// What a set of votes changed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VotesAdded {
    /// Votes that were not held before and are now.
    pub kept: usize,
    /// Votes that failed their check.
    pub refused: usize,
    /// Signatures that were checked.
    pub checked: usize,
    /// The best lock, when these votes made a better one than before.
    pub new_best: Option<BlockLock>,
    /// Proof that a signer voted twice at one height, the first time such
    /// proof is seen for that signer.
    pub double_votes: Vec<DoubleVote>,
}

/// The best lock known, the votes that may still make a better one, proof of
/// double votes and the locks found void.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct LockBook {
    best: Option<BlockLock>,
    /// Votes at or above the best lock's height that are not part of it.
    waiting: BTreeMap<u64, Vec<LockVote>>,
    double_votes: BTreeMap<[u8; 32], DoubleVote>,
    void: Vec<LockPlace>,
}

impl LockBook {
    pub fn best(&self) -> Option<&BlockLock> {
        self.best.as_ref()
    }

    pub fn double_votes(&self) -> impl Iterator<Item = &DoubleVote> {
        self.double_votes.values()
    }

    pub fn void(&self) -> &[LockPlace] {
        &self.void
    }

    /// The votes held that are not part of the best lock, by height.
    pub fn waiting(&self) -> impl Iterator<Item = &LockVote> {
        self.waiting.values().flatten()
    }

    /// Every vote held: the best lock's first, then the rest by height.
    pub fn votes(&self) -> impl Iterator<Item = &LockVote> {
        self.best
            .iter()
            .flat_map(|lock| lock.votes.iter())
            .chain(self.waiting())
    }

    /// The votes worth sending to a peer whose best lock is at `peer_best`:
    /// this book's best lock when it is the better one, and the waiting
    /// votes at or above the peer's lock.
    pub fn votes_for_peer(&self, peer_best: Option<LockPlace>) -> Vec<LockVote> {
        let mut votes = Vec::new();
        if let Some(best) = &self.best
            && lock_is_better(best.place(), peer_best)
        {
            votes.extend(&best.votes);
        }
        let from = peer_best.map_or(0, |place| place.0);
        votes.extend(self.waiting.range(from..).flat_map(|(_, votes)| votes));
        votes
    }

    /// Checks votes and keeps those that can still matter.
    ///
    /// Every kept vote counts, a double voter's included, so the locks a node
    /// knows depend on the votes it holds and not on the order they came in.
    /// Votes that together make a better lock are taken whatever else their
    /// signers have sent.
    ///
    /// A signature is checked only for a vote that could change something.
    /// One for a void lock or already held is passed over first; so is one
    /// that can neither make a better lock than the best nor prove a double
    /// vote, and one its signer has no room for, unless the votes for its
    /// block could make a lock together. Sending such votes again, or one
    /// of them many times, costs the node next to nothing.
    pub fn add(
        &mut self,
        rules: &LockRules,
        network_id: &[u8; 32],
        votes: &[LockVote],
    ) -> VotesAdded {
        let mut added = VotesAdded::default();
        let mut fresh: Vec<LockVote> = Vec::new();
        // Votes their signers have no room for.
        let mut spare: Vec<LockVote> = Vec::new();
        let best_place = self.best.as_ref().map(BlockLock::place);
        let mut bad_signatures = 0;
        for vote in votes {
            if rules.check_vote_scope(vote).is_err() {
                added.refused += 1;
                continue;
            }
            let known = self.votes().chain(&fresh).chain(&spare);
            if self.void.contains(&vote.place()) || known.into_iter().any(|held| held.same_as(vote))
            {
                continue;
            }
            let better = lock_is_better(vote.place(), best_place);
            let proves = self.would_prove_double_vote(vote);
            if !(better || proves) {
                // Cannot matter.
            } else if !(proves || self.has_room_for(vote)) {
                spare.push(*vote);
            } else if bad_signatures == MAX_BAD_SIGNATURES_PER_BATCH {
                added.refused += 1;
            } else {
                added.checked += 1;
                if rules.check_vote(network_id, vote).is_ok() {
                    fresh.push(*vote);
                } else {
                    added.refused += 1;
                    bad_signatures += 1;
                }
            }
        }

        // Full buffers must not hide a lock: the spare votes for a block are
        // checked where enough signers have voted for it to lock it, the
        // best block first, until one is locked. One forged vote ends the
        // work on its block.
        let mut places: Vec<LockPlace> = spare.iter().map(LockVote::place).collect();
        places.sort_unstable_by(|one, other| other.0.cmp(&one.0).then(one.1.cmp(&other.1)));
        places.dedup();
        for place in places {
            if bad_signatures == MAX_BAD_SIGNATURES_PER_BATCH {
                break;
            }
            let mut for_block: Vec<LockVote> = fresh
                .iter()
                .chain(self.waiting.get(&place.0).into_iter().flatten())
                .filter(|vote| vote.place() == place)
                .copied()
                .collect();
            let checked = for_block.len();
            let unchecked: Vec<&LockVote> =
                spare.iter().filter(|vote| vote.place() == place).collect();
            let mut signers: Vec<[u8; 32]> = for_block
                .iter()
                .chain(unchecked.iter().copied())
                .map(|vote| vote.signer)
                .collect();
            signers.sort_unstable();
            signers.dedup();
            if signers.len() < rules.threshold {
                continue;
            }
            for vote in unchecked {
                added.checked += 1;
                if rules.check_vote(network_id, vote).is_err() {
                    added.refused += 1;
                    bad_signatures += 1;
                    break;
                }
                for_block.push(*vote);
            }
            if rules.lock_among(&for_block).is_some() {
                fresh.extend(&for_block[checked..]);
                break;
            }
        }

        for (place, vote) in fresh.iter().enumerate() {
            if self.double_votes.contains_key(&vote.signer) {
                continue;
            }
            let other = self
                .votes()
                .chain(&fresh[..place])
                .find(|held| held.signer == vote.signer && held.height == vote.height)
                .copied();
            if let Some(first) = other {
                let proof = DoubleVote {
                    first,
                    second: *vote,
                };
                self.double_votes.insert(vote.signer, proof);
                added.double_votes.push(proof);
            }
        }

        // Locks first: buffers that are full must not hide one.
        let mut places: Vec<LockPlace> = fresh.iter().map(LockVote::place).collect();
        places.sort_unstable();
        places.dedup();
        let mut found: Option<BlockLock> = None;
        for place in places {
            let than = found.as_ref().or(self.best.as_ref()).map(BlockLock::place);
            if !lock_is_better(place, than) {
                continue;
            }
            let for_block: Vec<LockVote> = fresh
                .iter()
                .chain(self.waiting.get(&place.0).into_iter().flatten())
                .filter(|vote| vote.place() == place)
                .copied()
                .collect();
            if let Some(votes) = rules.lock_among(&for_block) {
                found = Some(BlockLock {
                    height: place.0,
                    block_id: place.1,
                    votes,
                });
            }
        }
        if let Some(lock) = found {
            added.kept += fresh
                .iter()
                .filter(|vote| lock.votes.iter().any(|held| held.same_as(vote)))
                .count();
            self.install(lock.clone());
            added.new_best = Some(lock);
        }

        for vote in fresh {
            added.kept += usize::from(self.keep_waiting(vote));
        }
        added
    }

    /// Keeps a checked vote that is not part of the best lock, if it can
    /// still make a better one and its signer has room.
    fn keep_waiting(&mut self, vote: LockVote) -> bool {
        if self.votes().any(|held| held.same_as(&vote)) {
            return false;
        }
        // A vote below the best lock, or at its height for a block that is
        // not ahead of it in the order, cannot make a better lock.
        if !lock_is_better(vote.place(), self.best.as_ref().map(BlockLock::place)) {
            return false;
        }
        if !self.has_room_for(&vote) {
            return false;
        }
        // Keep the signer's highest votes: a lock at a greater height is the
        // better one.
        if let Some(lowest) = self.full_from(&vote.signer)
            && let Some(votes) = self.waiting.get_mut(&lowest)
        {
            if let Some(place) = votes.iter().position(|held| held.signer == vote.signer) {
                votes.remove(place);
            }
            if votes.is_empty() {
                self.waiting.remove(&lowest);
            }
        }
        self.waiting.entry(vote.height).or_default().push(vote);
        true
    }

    /// The lowest height at which a vote of `signer` waits, when the signer
    /// has no room for another.
    fn full_from(&self, signer: &[u8; 32]) -> Option<u64> {
        let mut waiting = self.waiting().filter(|held| held.signer == *signer);
        let lowest = waiting.next()?.height;
        (waiting.count() + 1 >= MAX_WAITING_VOTES_PER_SIGNER).then_some(lowest)
    }

    /// Whether `vote`, with a vote held, would be the first proof that its
    /// signer voted twice at one height.
    fn would_prove_double_vote(&self, vote: &LockVote) -> bool {
        !self.double_votes.contains_key(&vote.signer)
            && self
                .votes()
                .any(|held| held.signer == vote.signer && held.height == vote.height)
    }

    /// Whether a vote that could make a better lock would be kept: its
    /// signer has not filled the height, and has room or a lower vote to
    /// give up for it.
    fn has_room_for(&self, vote: &LockVote) -> bool {
        let at_height = self
            .votes()
            .filter(|held| held.signer == vote.signer && held.height == vote.height)
            .count();
        at_height < MAX_VOTES_PER_SIGNER_PER_HEIGHT
            && self
                .full_from(&vote.signer)
                .is_none_or(|lowest| lowest < vote.height)
    }

    /// Makes `lock` the best lock and drops the votes that can no longer
    /// make a better one.
    fn install(&mut self, lock: BlockLock) {
        // The old best lock's votes stay only if they are at the new lock's
        // height: they are for another block there.
        if let Some(old) = self.best.take()
            && old.height == lock.height
        {
            self.waiting
                .entry(old.height)
                .or_default()
                .extend(old.votes);
        }
        self.waiting.retain(|height, _| *height >= lock.height);
        if let Some(votes) = self.waiting.get_mut(&lock.height) {
            votes.retain(|held| held.block_id != lock.block_id);
            if votes.is_empty() {
                self.waiting.remove(&lock.height);
            }
        }
        self.best = Some(lock);
    }

    /// Drops the best lock as void and goes back to `fallback`, the last lock
    /// its holder stands on. Votes for a void lock are ignored from then on.
    /// Returns what the votes still held make of it.
    pub fn void_best(
        &mut self,
        rules: &LockRules,
        network_id: &[u8; 32],
        fallback: Option<BlockLock>,
    ) -> VotesAdded {
        if let Some(void) = self.best.take() {
            if self.void.len() == MAX_VOID_LOCKS {
                self.void.remove(0);
            }
            self.void.push(void.place());
        }
        let waiting: Vec<LockVote> = self.waiting().copied().collect();
        self.waiting.clear();
        self.best = fallback;
        self.add(rules, network_id, &waiting)
    }

    /// Restores what a node stored: the best lock it knew, the votes it
    /// held, the proofs and the void locks. Everything is checked again, so
    /// a changed file adds nothing a peer could not have sent.
    pub fn restore(
        rules: &LockRules,
        network_id: &[u8; 32],
        best: &[LockVote],
        waiting: &[LockVote],
        double_votes: &[DoubleVote],
        void: &[LockPlace],
    ) -> Self {
        let mut book = Self {
            void: void.iter().take(MAX_VOID_LOCKS).copied().collect(),
            ..Self::default()
        };
        book.add(rules, network_id, best);
        book.add(rules, network_id, waiting);
        book.double_votes.clear();
        for proof in double_votes {
            let (first, second) = (&proof.first, &proof.second);
            if first.signer == second.signer
                && first.height == second.height
                && !first.same_as(second)
                && rules.check_vote(network_id, first).is_ok()
                && rules.check_vote(network_id, second).is_ok()
            {
                book.double_votes.entry(first.signer).or_insert(*proof);
            }
        }
        book
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NETWORK: [u8; 32] = [0x11; 32];
    const START: u64 = 100;
    const END: u64 = 400_000;
    const WINDOW: u64 = 120;
    /// The time on test votes unless a test sets another.
    const NOON: u64 = 1_800_000_000;

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_slice(&[seed; 32]).unwrap()
    }

    fn public(seed: u8) -> [u8; 32] {
        key(seed).verifying_key().to_bytes().into()
    }

    /// Three signers (seeds 1 to 3), two needed.
    fn rules() -> LockRules {
        LockRules::new((1..=3).map(public).collect(), 2, START, END, WINDOW).unwrap()
    }

    fn vote_at(seed: u8, height: u64, block: u8, time: u64) -> LockVote {
        LockVote::sign(
            &key(seed),
            &NETWORK,
            rules().id(),
            height,
            [block; 32],
            time,
        )
    }

    fn vote(seed: u8, height: u64, block: u8) -> LockVote {
        vote_at(seed, height, block, NOON)
    }

    fn add(book: &mut LockBook, vote: LockVote) -> VotesAdded {
        book.add(&rules(), &NETWORK, &[vote])
    }

    fn best(book: &LockBook) -> Option<(u64, u8)> {
        book.best().map(|lock| (lock.height, lock.block_id[0]))
    }

    #[test]
    fn a_vote_is_bound_to_everything_it_signs() {
        let rules = rules();
        let good = vote(1, 107, 0xa1);
        assert_eq!(rules.check_vote(&NETWORK, &good), Ok(()));

        let invalid = Err(LockVoteError::InvalidSignature);
        assert_eq!(rules.check_vote(&[0x12; 32], &good), invalid);
        for changed in [
            LockVote {
                height: 108,
                ..good
            },
            LockVote {
                block_id: [0xa2; 32],
                ..good
            },
            LockVote {
                time: NOON + 1,
                ..good
            },
            // Another signer's name on the vote.
            LockVote {
                signer: public(2),
                ..good
            },
        ] {
            assert_eq!(rules.check_vote(&NETWORK, &changed), invalid);
        }
        // A valid signature from a key that is not a signer.
        assert_eq!(
            rules.check_vote(&NETWORK, &vote(9, 107, 0xa1)),
            Err(LockVoteError::UnknownSigner)
        );
    }

    #[test]
    fn a_vote_counts_only_under_the_signer_list_it_was_cast_for() {
        // The same three signers, but all three needed.
        let all_three =
            LockRules::new((1..=3).map(public).collect(), 3, START, END, WINDOW).unwrap();
        assert_ne!(all_three.id(), rules().id());
        assert_eq!(
            all_three.check_vote(&NETWORK, &vote(1, 107, 0xa1)),
            Err(LockVoteError::InvalidSignature)
        );
        // The order the signers are listed in changes nothing.
        let reversed =
            LockRules::new((1..=3).rev().map(public).collect(), 2, START, END, WINDOW).unwrap();
        assert_eq!(reversed.id(), rules().id());
    }

    #[test]
    fn a_vote_outside_the_start_and_end_heights_is_refused() {
        let rules = rules();
        assert_eq!(
            rules.check_vote(&NETWORK, &vote(1, START - 1, 0xa1)),
            Err(LockVoteError::Height)
        );
        assert_eq!(rules.check_vote(&NETWORK, &vote(1, START, 0xa1)), Ok(()));
        assert_eq!(rules.check_vote(&NETWORK, &vote(1, END - 1, 0xa1)), Ok(()));
        assert_eq!(
            rules.check_vote(&NETWORK, &vote(1, END, 0xa1)),
            Err(LockVoteError::Height)
        );
    }

    #[test]
    fn a_vote_may_be_handed_over_for_five_seconds() {
        let vote = vote_at(1, 107, 0xa1, NOON);
        for (now, may) in [
            (NOON, true),
            (NOON + 5, true),
            (NOON + 6, false),
            // A vote dated ahead of the clock was not signed beside it.
            (NOON - 5, true),
            (NOON - 6, false),
        ] {
            assert_eq!(vote.may_be_handed_over_at(now), may, "{now}");
        }
    }

    #[test]
    fn a_vote_survives_encoding() {
        let vote = vote_at(2, 123_456, 0xb7, NOON + 77);
        assert_eq!(LockVote::decode(&vote.encode()), Ok(vote));
        assert_eq!(
            LockVote::decode(&vote.encode()[1..]),
            Err(LockVoteError::Malformed)
        );
    }

    #[test]
    fn rules_need_more_than_half_of_distinct_valid_signers() {
        let signers: Vec<_> = (1..=3).map(public).collect();
        let new = |signers: &Vec<[u8; 32]>, threshold, start| {
            LockRules::new(signers.clone(), threshold, start, END, WINDOW)
        };
        assert!(new(&signers, 2, START).is_ok());
        assert!(new(&signers, 3, START).is_ok());
        for threshold in [1, 4] {
            assert_eq!(
                new(&signers, threshold, START),
                Err(LockRulesError::Threshold {
                    threshold,
                    signers: 3
                })
            );
        }
        assert_eq!(
            new(&vec![public(1), public(1), public(2)], 2, START),
            Err(LockRulesError::DuplicateSigner)
        );
        let many = |count: u8| (1..=count).map(public).collect::<Vec<_>>();
        assert!(new(&many(16), 9, START).is_ok());
        assert_eq!(
            new(&many(17), 9, START),
            Err(LockRulesError::TooManySigners)
        );
        assert_eq!(
            new(&signers, 2, END),
            Err(LockRulesError::Heights {
                start: END,
                end: END
            })
        );
    }

    #[test]
    fn two_signers_lock_a_block_and_one_does_not() {
        let mut book = LockBook::default();
        let first = add(&mut book, vote(1, 107, 0xa1));
        assert_eq!(first.kept, 1);
        assert_eq!(first.new_best, None);
        assert_eq!(best(&book), None);

        // The same vote again changes nothing.
        assert_eq!(add(&mut book, vote(1, 107, 0xa1)), VotesAdded::default());

        let second = add(&mut book, vote(3, 107, 0xa1));
        let lock = second.new_best.unwrap();
        assert_eq!(lock.place(), (107, [0xa1; 32]));
        assert_eq!(lock.votes.len(), 2);
        assert_eq!(second.kept, 1);
        assert_eq!(best(&book), Some((107, 0xa1)));

        // The third signer's vote for the locked block adds nothing.
        assert_eq!(add(&mut book, vote(2, 107, 0xa1)), VotesAdded::default());
    }

    #[test]
    fn a_vote_that_fails_its_check_is_counted_and_not_kept() {
        let mut book = LockBook::default();
        let bad = LockVote {
            height: 108,
            ..vote(1, 107, 0xa1)
        };
        let added = book.add(&rules(), &NETWORK, &[bad, vote(2, 107, 0xa1)]);
        assert_eq!((added.refused, added.kept), (1, 1));
        assert_eq!(book.votes().count(), 1);
    }

    fn forged(seed: u8, height: u64, block: u8) -> LockVote {
        let mut vote = vote(seed, height, block);
        vote.signature[0] ^= 1;
        vote
    }

    #[test]
    fn a_batch_is_cut_short_after_eight_bad_signatures() {
        // Seven bad signatures: the good vote after them is still checked.
        let mut batch: Vec<LockVote> = (0..7).map(|block| forged(1, 107, block)).collect();
        batch.push(vote(2, 107, 0xa1));
        let mut book = LockBook::default();
        let added = book.add(&rules(), &NETWORK, &batch);
        assert_eq!((added.refused, added.kept), (7, 1));

        // Eight: nothing after them is, good or not.
        let mut batch: Vec<LockVote> = (0..8).map(|block| forged(1, 107, block)).collect();
        batch.extend([vote(2, 107, 0xa1), forged(3, 107, 0xa1)]);
        let mut book = LockBook::default();
        let added = book.add(&rules(), &NETWORK, &batch);
        assert_eq!((added.refused, added.kept), (10, 0));
        assert_eq!(book.votes().count(), 0);
        // The good vote is taken when it comes without them.
        assert_eq!(add(&mut book, vote(2, 107, 0xa1)).kept, 1);
    }

    #[test]
    fn a_vote_that_cannot_matter_costs_no_signature_check() {
        let rules = rules();
        let mut book = LockBook::default();
        book.add(&rules, &NETWORK, &[vote(1, 105, 0xf1), vote(2, 105, 0xf1)]);
        book.add(&rules, &NETWORK, &[vote(1, 107, 0x10), vote(3, 107, 0x10)]);
        add(&mut book, vote(2, 109, 0xd1));
        book.void_best(&rules, &NETWORK, None);
        book.add(&rules, &NETWORK, &[vote(1, 108, 0xa1), vote(3, 108, 0xa1)]);
        assert_eq!(best(&book), Some((108, 0xa1)));

        // Far more than eight bad signatures, none of them looked at: below
        // the best lock, for a void lock, or a statement that is held (in
        // the best lock, and waiting).
        let mut batch: Vec<LockVote> = (0..40).map(|block| forged(1, 107, block)).collect();
        batch.extend((0..40).map(|_| forged(1, 108, 0xa1)));
        batch.extend((0..40).map(|_| forged(2, 109, 0xd1)));
        // The good vote after them is taken.
        batch.push(vote(3, 110, 0xe1));
        let added = book.add(&rules, &NETWORK, &batch);
        assert_eq!((added.checked, added.refused, added.kept), (1, 0, 1));

        // A void lock's place, while no lock is the best one.
        let mut book = LockBook::default();
        book.add(&rules, &NETWORK, &[vote(1, 107, 0x10), vote(3, 107, 0x10)]);
        book.void_best(&rules, &NETWORK, None);
        let mut batch: Vec<LockVote> = (0..40).map(|_| forged(2, 107, 0x10)).collect();
        batch.push(vote(3, 110, 0xe1));
        let added = book.add(&rules, &NETWORK, &batch);
        assert_eq!((added.checked, added.refused, added.kept), (1, 0, 1));
    }

    #[test]
    fn a_vote_at_the_best_locks_height_is_checked_only_where_it_proves_a_double_vote() {
        let rules = rules();
        let mut book = LockBook::default();
        book.add(&rules, &NETWORK, &[vote(1, 108, 0xa1), vote(3, 108, 0xa1)]);
        // For the locked block or one behind it in the order, from a signer
        // with no vote there: none is looked at.
        let mut batch: Vec<LockVote> = (0..40).map(|_| forged(2, 108, 0xa1)).collect();
        batch.extend((0..40).map(|block| forged(2, 108, 0xb0 + block)));
        let added = book.add(&rules, &NETWORK, &batch);
        assert_eq!((added.checked, added.refused, added.kept), (0, 0, 0));

        // From a signer of the lock it would be a double vote: a forged one
        // is refused, a real one is the proof and is not kept.
        assert_eq!(add(&mut book, forged(1, 108, 0xb1)).refused, 1);
        assert_eq!(book.double_votes().count(), 0);
        let added = add(&mut book, vote(1, 108, 0xb1));
        assert_eq!((added.checked, added.refused, added.kept), (1, 0, 0));
        assert_eq!(added.double_votes.len(), 1);
        assert_eq!(book.votes().count(), 2);
        // One proof is enough: no more of that signer's are looked at.
        let batch: Vec<LockVote> = (0..40).map(|block| forged(1, 108, 0xc0 + block)).collect();
        let added = book.add(&rules, &NETWORK, &batch);
        assert_eq!((added.checked, added.refused, added.kept), (0, 0, 0));
        assert_eq!(best(&book), Some((108, 0xa1)));
    }

    /// A book in which signers 1 and 2 have no room left: each waits at 256
    /// heights from `START + 10` up, for blocks of its own.
    fn full_book() -> LockBook {
        let mut book = LockBook::default();
        for signer in [1, 2] {
            for height in 0..MAX_WAITING_VOTES_PER_SIGNER as u64 {
                add(&mut book, vote(signer, START + 10 + height, signer));
            }
        }
        book
    }

    #[test]
    fn a_vote_its_signer_has_no_room_for_is_checked_only_where_it_could_lock() {
        let rules = rules();
        let mut book = full_book();
        // Signer 3 has voted twice at one height.
        add(&mut book, vote(3, START + 5, 0x01));
        add(&mut book, vote(3, START + 5, 0x02));
        let held = book.votes().count();

        // Votes below all a full signer holds, and a third at a height its
        // signer filled: no other signer has voted for those blocks, so
        // none is looked at.
        let mut batch: Vec<LockVote> = (0..40).map(|block| forged(1, START, block)).collect();
        batch.extend((0..40).map(|block| forged(3, START + 5, 0x10 + block)));
        let added = book.add(&rules, &NETWORK, &batch);
        assert_eq!((added.checked, added.refused, added.kept), (0, 0, 0));

        // With a vote of another signer for the same block they are looked
        // at: a forged one is refused, and the good one with it is not kept.
        let batch = [vote(1, START, 0xc1), forged(2, START, 0xc1)];
        let added = book.add(&rules, &NETWORK, &batch);
        assert_eq!((added.checked, added.refused, added.kept), (2, 1, 0));
        assert_eq!((best(&book), book.votes().count()), (None, held));
        // A thousand copies of the good one cost no more than one.
        let mut batch = vec![vote(1, START, 0xc1); 1_000];
        batch.push(forged(2, START, 0xc1));
        let added = book.add(&rules, &NETWORK, &batch);
        assert_eq!((added.checked, added.refused, added.kept), (2, 1, 0));
        // One forged vote ends the work on its block.
        let batch = [forged(2, START, 0xc1), vote(1, START, 0xc1)];
        let added = book.add(&rules, &NETWORK, &batch);
        assert_eq!((added.checked, added.refused, added.kept), (1, 1, 0));

        // The best block first, until one is locked: the lower block's
        // votes, one of them forged, are never looked at.
        let batch = [
            vote(1, START, 0xc1),
            forged(2, START, 0xc1),
            vote(1, START + 1, 0xc2),
            vote(2, START + 1, 0xc2),
        ];
        let added = book.add(&rules, &NETWORK, &batch);
        assert_eq!((added.checked, added.refused, added.kept), (2, 0, 2));
        assert_eq!(best(&book), Some((START + 1, 0xc2)));
    }

    #[test]
    fn a_vote_there_is_no_room_for_is_still_checked_where_it_proves_a_double_vote() {
        let mut book = full_book();
        // Signer 1's lowest waiting vote is at this height, for another block.
        let added = add(&mut book, vote(1, START + 10, 0x77));
        assert_eq!((added.checked, added.refused, added.kept), (1, 0, 0));
        assert_eq!(added.double_votes.len(), 1);
        // One proof is enough: a further vote there is not looked at.
        let added = add(&mut book, forged(1, START + 10, 0x78));
        assert_eq!((added.checked, added.refused, added.kept), (0, 0, 0));
    }

    #[test]
    fn spare_votes_are_cut_short_after_eight_bad_signatures_too() {
        let rules = rules();
        // Nine blocks, each with a good vote and a forged one; then a whole
        // lock for a block behind them all.
        let mut batch: Vec<LockVote> = Vec::new();
        for block in 1..=9 {
            batch.extend([vote(1, START + 1, block), forged(2, START + 1, block)]);
        }
        batch.extend([vote(1, START, 0xc1), vote(2, START, 0xc1)]);
        let mut book = full_book();
        let added = book.add(&rules, &NETWORK, &batch);
        assert_eq!((added.checked, added.refused, added.kept), (16, 8, 0));
        assert_eq!(best(&book), None);
        // The lock is taken when it comes without them.
        let added = book.add(&rules, &NETWORK, &batch[18..]);
        assert_eq!(added.kept, 2);
        assert_eq!(best(&book), Some((START, 0xc1)));

        // Seven bad signatures among the checked votes leave one more check:
        // the lock behind seven such blocks is still found.
        let mut book = full_book();
        let added = book.add(&rules, &NETWORK, &batch[4..]);
        assert_eq!((added.checked, added.refused, added.kept), (16, 7, 2));
        assert_eq!(best(&book), Some((START, 0xc1)));
    }

    #[test]
    fn votes_for_different_blocks_do_not_add_up() {
        let mut book = LockBook::default();
        add(&mut book, vote(1, 107, 0xa1));
        add(&mut book, vote(2, 107, 0xa2));
        add(&mut book, vote(3, 107, 0xa3));
        assert_eq!(best(&book), None);
        // Nor do votes for one block at different heights.
        add(&mut book, vote(2, 108, 0xa1));
        assert_eq!(best(&book), None);
    }

    #[test]
    fn votes_signed_too_far_apart_do_not_lock() {
        let mut book = LockBook::default();
        add(&mut book, vote_at(1, 107, 0xa1, NOON));
        add(&mut book, vote_at(2, 107, 0xa1, NOON + WINDOW + 1));
        assert_eq!(best(&book), None);
        // A third vote inside the window of the second one locks with it.
        let added = add(&mut book, vote_at(3, 107, 0xa1, NOON + 2 * WINDOW + 1));
        let lock = added.new_best.unwrap();
        let mut signers: Vec<_> = lock.votes.iter().map(|vote| vote.signer).collect();
        signers.sort_unstable();
        let mut expected = vec![public(2), public(3)];
        expected.sort_unstable();
        assert_eq!(signers, expected);

        // Exactly the window apart still locks, in either order.
        let mut edge = LockBook::default();
        add(&mut edge, vote_at(2, 108, 0xb1, NOON + WINDOW));
        let added = add(&mut edge, vote_at(1, 108, 0xb1, NOON));
        assert!(added.new_best.is_some());
    }

    #[test]
    fn a_lock_at_a_greater_height_is_the_better_one() {
        let mut book = LockBook::default();
        add(&mut book, vote(1, 107, 0xa1));
        add(&mut book, vote(2, 107, 0xa1));
        add(&mut book, vote(1, 108, 0xb1));
        assert!(add(&mut book, vote(3, 108, 0xb1)).new_best.is_some());
        assert_eq!(best(&book), Some((108, 0xb1)));

        // A lock completed later at a lower height changes nothing, and its
        // votes are not kept.
        add(&mut book, vote(1, 105, 0xc1));
        assert_eq!(add(&mut book, vote(2, 105, 0xc1)), VotesAdded::default());
        assert_eq!(best(&book), Some((108, 0xb1)));
        assert_eq!(book.votes().count(), 2);
    }

    #[test]
    fn two_locks_at_one_height_end_the_same_in_either_order() {
        // Signer 3 votes for both blocks; signer 1 and signer 2 disagree.
        let low = [vote(1, 107, 0x10), vote(3, 107, 0x10)];
        let high = [vote(2, 107, 0x90), vote(3, 107, 0x90)];

        for order in [[low, high], [high, low]] {
            let mut book = LockBook::default();
            let mut proofs = Vec::new();
            for vote in order.into_iter().flatten() {
                proofs.extend(add(&mut book, vote).double_votes);
            }
            assert_eq!(best(&book), Some((107, 0x10)));
            assert_eq!(proofs.len(), 1);
            assert_eq!(proofs[0].first.signer, public(3));
            assert_eq!(proofs[0].second.signer, public(3));
            assert_ne!(proofs[0].first.block_id, proofs[0].second.block_id);
            assert_eq!(book.double_votes().count(), 1);
        }
    }

    #[test]
    fn one_block_voted_twice_with_two_times_is_a_double_vote() {
        let mut book = LockBook::default();
        add(&mut book, vote_at(3, 107, 0xa1, NOON));
        let added = add(&mut book, vote_at(3, 107, 0xa1, NOON + 500));
        assert_eq!(added.double_votes.len(), 1);
        assert_eq!(added.kept, 1);
        // Either of its votes can pair with another signer's.
        let added = add(&mut book, vote_at(1, 107, 0xa1, NOON + 450));
        assert!(added.new_best.is_some());
    }

    #[test]
    fn one_statement_signed_twice_is_one_vote() {
        let first = vote(3, 107, 0xa1);
        // The signer hashes its message once more before signing; a second
        // signature over the same statement uses other auxiliary bytes.
        let digest = vote_digest(&NETWORK, rules().id(), 107, &[0xa1; 32], NOON);
        let prehash = <sha2::Sha256 as sha2::Digest>::digest(digest);
        let again = LockVote {
            signature: key(3).sign_raw(&prehash, &[7; 32]).unwrap().to_bytes(),
            ..first
        };
        assert_ne!(first.signature, again.signature);
        assert_eq!(rules().check_vote(&NETWORK, &again), Ok(()));

        let mut book = LockBook::default();
        add(&mut book, first);
        assert_eq!(add(&mut book, again), VotesAdded::default());
        assert_eq!(book.double_votes().count(), 0);
        assert_eq!(book.votes().count(), 1);
    }

    #[test]
    fn a_double_voter_cannot_fill_a_height() {
        let mut book = LockBook::default();
        assert_eq!(add(&mut book, vote(3, 107, 0x01)).kept, 1);
        assert_eq!(add(&mut book, vote(3, 107, 0x02)).kept, 1);
        assert_eq!(add(&mut book, vote(3, 107, 0x03)).kept, 0);
        // A third vote that completes a lock is still kept.
        add(&mut book, vote(1, 107, 0x04));
        assert!(add(&mut book, vote(3, 107, 0x04)).new_best.is_some());
        assert_eq!(best(&book), Some((107, 0x04)));
    }

    #[test]
    fn a_signer_keeps_only_its_highest_waiting_votes() {
        let mut book = LockBook::default();
        let count = MAX_WAITING_VOTES_PER_SIGNER as u64;
        for height in 0..count {
            assert_eq!(add(&mut book, vote(1, START + 1 + height, 0xa1)).kept, 1);
        }
        // One more pushes out the lowest.
        assert_eq!(add(&mut book, vote(1, START + 1 + count, 0xa1)).kept, 1);
        assert_eq!(book.votes().count(), MAX_WAITING_VOTES_PER_SIGNER);
        assert!(book.votes().all(|held| held.height > START + 1));
        // A vote below all of them is not kept.
        assert_eq!(add(&mut book, vote(1, START, 0xb1)).kept, 0);
    }

    #[test]
    fn a_lock_arriving_whole_is_taken_when_its_signers_buffers_are_full() {
        let mut book = LockBook::default();
        for signer in [1, 2] {
            for height in 0..MAX_WAITING_VOTES_PER_SIGNER as u64 {
                // Different blocks, so none of these lock.
                add(&mut book, vote(signer, START + 10 + height, signer));
            }
        }
        // One at a time neither vote of a lower lock is kept.
        assert_eq!(add(&mut book, vote(1, START, 0xc1)).kept, 0);
        assert_eq!(add(&mut book, vote(2, START, 0xc1)).kept, 0);
        assert_eq!(best(&book), None);
        // Together they are.
        let added = book.add(
            &rules(),
            &NETWORK,
            &[vote(1, START, 0xc1), vote(2, START, 0xc1)],
        );
        assert_eq!(added.kept, 2);
        assert_eq!(best(&book), Some((START, 0xc1)));
    }

    #[test]
    fn a_void_lock_gives_way_to_the_fallback_and_stays_void() {
        let rules = rules();
        let mut book = LockBook::default();
        let floor = book
            .add(&rules, &NETWORK, &[vote(1, 105, 0xf1), vote(2, 105, 0xf1)])
            .new_best;
        assert!(floor.is_some());
        let void = [vote(1, 107, 0x10), vote(3, 107, 0x10)];
        // A second lock at the void one's height, and a lone higher vote.
        let other = [vote(2, 107, 0x90), vote(3, 107, 0x90)];
        book.add(&rules, &NETWORK, &other);
        book.add(&rules, &NETWORK, &void);
        add(&mut book, vote(2, 109, 0xd1));
        assert_eq!(best(&book), Some((107, 0x10)));

        let after = book.void_best(&rules, &NETWORK, floor.clone());
        // The other lock at that height is found again among the held votes.
        assert_eq!(
            after.new_best.map(|lock| lock.place()),
            Some((107, [0x90; 32]))
        );
        assert_eq!(book.void(), &[(107, [0x10; 32])]);
        assert!(book.votes().any(|held| held.height == 109));
        // Its votes are ignored from now on.
        assert_eq!(book.add(&rules, &NETWORK, &void), VotesAdded::default());
        assert_eq!(best(&book), Some((107, 0x90)));

        // With nothing better held, the fallback is the best lock again.
        let mut plain = LockBook::default();
        plain.add(&rules, &NETWORK, &void);
        plain.void_best(&rules, &NETWORK, floor);
        assert_eq!(best(&plain), Some((105, 0xf1)));
    }

    #[test]
    fn a_peer_is_sent_what_it_can_still_use() {
        let mut book = LockBook::default();
        book.add(
            &rules(),
            &NETWORK,
            &[vote(1, 107, 0xa1), vote(2, 107, 0xa1)],
        );
        add(&mut book, vote(1, 108, 0xb1));
        add(&mut book, vote(1, 110, 0xc1));

        assert_eq!(book.votes_for_peer(None).len(), 4);
        // A peer on the same lock needs only the waiting votes.
        assert_eq!(book.votes_for_peer(Some((107, [0xa1; 32]))).len(), 2);
        // A peer with a worse lock at that height gets the lock too.
        assert_eq!(book.votes_for_peer(Some((107, [0xa2; 32]))).len(), 4);
        // A peer with a higher lock gets only what is at or above it.
        assert_eq!(book.votes_for_peer(Some((109, [0x01; 32]))).len(), 1);
    }

    #[test]
    fn a_stored_book_is_restored_and_checked_again() {
        let rules = rules();
        let mut book = LockBook::default();
        book.add(&rules, &NETWORK, &[vote(1, 107, 0xa1), vote(2, 107, 0xa1)]);
        add(&mut book, vote(3, 108, 0x01));
        add(&mut book, vote(3, 108, 0x02));
        add(&mut book, vote(1, 109, 0xb1));
        let void = [(120, [0x77; 32])];

        let best_votes = book.best().unwrap().votes.clone();
        let waiting: Vec<LockVote> = book.waiting().copied().collect();
        let proofs: Vec<DoubleVote> = book.double_votes().copied().collect();
        assert_eq!(proofs.len(), 1);

        let restored = LockBook::restore(&rules, &NETWORK, &best_votes, &waiting, &proofs, &void);
        assert_eq!(best(&restored), Some((107, 0xa1)));
        assert_eq!(restored.votes().count(), book.votes().count());
        assert_eq!(restored.double_votes().count(), 1);
        assert_eq!(restored.void(), &void);

        // A stored vote or proof that fails its check is left out.
        let forged = LockVote {
            height: 111,
            ..vote(1, 110, 0xe1)
        };
        let false_proof = DoubleVote {
            first: vote(2, 107, 0xa1),
            second: forged,
        };
        let restored = LockBook::restore(
            &rules,
            &NETWORK,
            &[forged, vote(2, 111, 0xe1)],
            &[forged],
            &[false_proof],
            &[],
        );
        assert_eq!(best(&restored), None);
        assert_eq!(restored.votes().count(), 1);
        assert_eq!(restored.double_votes().count(), 0);
    }

    #[test]
    fn check_lock_accepts_only_a_real_lock() {
        let rules = rules();
        let lock = rules
            .check_lock(&NETWORK, &[vote(1, 107, 0xa1), vote(2, 107, 0xa1)])
            .unwrap();
        assert_eq!(lock.place(), (107, [0xa1; 32]));
        // One signer twice, two blocks, votes too far apart, no votes.
        let twice = [vote(1, 107, 0xa1), vote_at(1, 107, 0xa1, NOON + 1)];
        assert_eq!(rules.check_lock(&NETWORK, &twice), None);
        let mixed = [vote(1, 107, 0xa1), vote(2, 107, 0xa2)];
        assert_eq!(rules.check_lock(&NETWORK, &mixed), None);
        let apart = [vote(1, 107, 0xa1), vote_at(2, 107, 0xa1, NOON + WINDOW + 1)];
        assert_eq!(rules.check_lock(&NETWORK, &apart), None);
        assert_eq!(rules.check_lock(&NETWORK, &[]), None);
    }
}
