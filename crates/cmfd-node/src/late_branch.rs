//! Fork choice for a block that does not extend the active tip.
//!
//! The active chain changes only when a block is committed. A branch replaces
//! it when it holds strictly more work. A branch whose blocks reached this
//! node late must hold extra work on top of that: for every height where the
//! active chain already had a block, the branch block's lateness is its
//! acceptance time minus the active block's, and the largest lateness sets how
//! many blocks of extra work the branch needs.
//!
//! The decision reads only block-log record facts (parent, height, target and
//! acceptance time) and the active chain at the time of the decision. Deciding
//! the records again in log order therefore makes the same choices.
//!
//! This is local node policy. It changes no block validity rule.

use primitive_types::U512;

use cmfd_consensus::{TARGET_SPACING_SECONDS, block_work};

use super::{BlockIndex, ChainError, NodeError};

/// A branch block may reach this node this long after the active block at its
/// height without cost: one block interval.
pub(super) const LATE_BRANCH_GRACE_SECONDS: u64 = TARGET_SPACING_SECONDS;
/// Each further started block interval of lateness costs one more block of
/// work.
pub(super) const LATE_BRANCH_STEP_SECONDS: u64 = TARGET_SPACING_SECONDS;
/// The most blocks of extra work a late branch must hold, so a node that was
/// cut off or stopped still joins the rest of the network.
pub(super) const LATE_BRANCH_MAX_EXTRA_BLOCKS: u64 = 30;
/// Lateness at which the extra work stops growing.
const LATE_BRANCH_FULL_SECONDS: u64 =
    LATE_BRANCH_GRACE_SECONDS + LATE_BRANCH_STEP_SECONDS * LATE_BRANCH_MAX_EXTRA_BLOCKS;

/// Blocks of extra work a branch needs for its largest lateness.
pub(super) fn late_branch_extra_blocks(lateness_seconds: u64) -> u64 {
    lateness_seconds
        .saturating_sub(LATE_BRANCH_GRACE_SECONDS)
        .div_ceil(LATE_BRANCH_STEP_SECONDS)
        .min(LATE_BRANCH_MAX_EXTRA_BLOCKS)
}

/// The facts of a block whose effect on the active chain is being decided.
/// The block need not be in the index yet; its parent must be.
#[derive(Debug, Clone, Copy)]
pub(super) struct BranchCandidate {
    pub parent: [u8; 32],
    pub height: u64,
    pub accepted_at: u64,
    pub cumulative_work: U512,
}

/// How a block that does not extend the active tip compares with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct BranchDecision {
    /// The branch becomes the active chain.
    pub activates: bool,
    /// Largest lateness of a branch block against the active block at its
    /// height, in seconds. Zero when the branch does not hold more work.
    pub lateness_seconds: u64,
    /// Blocks of extra work required for that lateness.
    pub extra_blocks: u64,
}

fn corrupt(message: &str) -> NodeError {
    NodeError::CorruptLog(message.to_owned())
}

fn active_at(index: &BlockIndex, height: u64) -> Option<[u8; 32]> {
    index
        .active_chain
        .get(usize::try_from(height).ok()?)
        .copied()
}

/// Height of the newest active block that `block` descends from. `block` is
/// in the index or is genesis.
fn fork_height(index: &BlockIndex, block: [u8; 32], block_height: u64) -> Result<u64, NodeError> {
    let active_height = u64::try_from(index.active_chain.len().saturating_sub(1))
        .map_err(|_| corrupt("active chain height does not fit u64"))?;
    // On the active chain up to `low`; the first height where the two chains
    // differ lies in (`low`, `high`].
    let mut low = 0_u64;
    let mut high = block_height.min(active_height);
    if active_at(index, high) == Some(index.ancestor_at_height(block, high)?) {
        return Ok(high);
    }
    while high - low > 1 {
        let middle = low + (high - low) / 2;
        if active_at(index, middle) == Some(index.ancestor_at_height(block, middle)?) {
            low = middle;
        } else {
            high = middle;
        }
    }
    Ok(low)
}

/// Decides a block that does not extend the active tip.
pub(super) fn decide_branch(
    index: &BlockIndex,
    candidate: BranchCandidate,
) -> Result<BranchDecision, NodeError> {
    let stays = BranchDecision {
        activates: false,
        lateness_seconds: 0,
        extra_blocks: 0,
    };
    if candidate.cumulative_work <= index.active_work {
        return Ok(stays);
    }
    let parent_height = candidate
        .height
        .checked_sub(1)
        .ok_or_else(|| corrupt("a branch block has no parent height"))?;
    let fork = fork_height(index, candidate.parent, parent_height)?;
    // A locked block and every block below it stay: no branch that leaves
    // the chain below it becomes active, whatever its work.
    if index.lock_floor.is_some_and(|(height, _)| fork < height) {
        return Ok(stays);
    }
    let Some(active_child) = active_at(index, fork.saturating_add(1)) else {
        // The branch grows from the active tip itself: nothing competes.
        return Ok(BranchDecision {
            activates: true,
            ..stays
        });
    };
    let active_height = u64::try_from(index.active_chain.len().saturating_sub(1))
        .map_err(|_| corrupt("active chain height does not fit u64"))?;

    // Walk the branch down from its newest block that has an active block at
    // the same height, to the block above the fork point.
    let mut lateness_seconds = 0_u64;
    let (mut height, mut accepted_at, mut parent) = if candidate.height <= active_height {
        (candidate.height, candidate.accepted_at, candidate.parent)
    } else {
        let block = index.ancestor_at_height(candidate.parent, active_height)?;
        let entry = index
            .blocks
            .get(&block)
            .ok_or_else(|| corrupt("a branch block is absent from the fork index"))?;
        (entry.height(), entry.accepted_at(), entry.parent())
    };
    while height > fork {
        let active = active_at(index, height)
            .and_then(|block| index.blocks.get(&block))
            .ok_or_else(|| corrupt("an active block is absent from the fork index"))?;
        lateness_seconds = lateness_seconds.max(accepted_at.saturating_sub(active.accepted_at()));
        if lateness_seconds >= LATE_BRANCH_FULL_SECONDS || height == fork + 1 {
            break;
        }
        let entry = index
            .blocks
            .get(&parent)
            .ok_or_else(|| corrupt("a branch block is absent from the fork index"))?;
        height = entry.height();
        accepted_at = entry.accepted_at();
        parent = entry.parent();
    }

    let extra_blocks = late_branch_extra_blocks(lateness_seconds);
    let unit = index
        .blocks
        .get(&active_child)
        .ok_or_else(|| corrupt("an active block is absent from the fork index"))?
        .locator
        .target;
    let unit = block_work(unit).map_err(ChainError::from)?;
    // Work beyond 512 bits cannot be held by any branch.
    let required = unit
        .checked_mul(U512::from(extra_blocks))
        .and_then(|extra| index.active_work.checked_add(extra));
    Ok(BranchDecision {
        activates: required.is_some_and(|required| candidate.cumulative_work > required),
        lateness_seconds,
        extra_blocks,
    })
}

/// Chooses the active chain of a complete index by deciding its records in
/// log order, starting with `seed` active. `records` are block identifiers in
/// log order; `seed` and records at or below it are skipped by the caller.
pub(super) fn select_active_chain(
    index: &mut BlockIndex,
    seed: [u8; 32],
    records: impl IntoIterator<Item = [u8; 32]>,
) -> Result<(), NodeError> {
    let mut active_chain = vec![index.genesis];
    active_chain.extend(index.path_to(seed)?);
    index.active_chain = active_chain;
    index.active_work = index
        .work_at(seed)
        .ok_or_else(|| corrupt("fork choice starts at an absent block"))?;
    for block_id in records {
        let entry = index
            .blocks
            .get(&block_id)
            .cloned()
            .ok_or_else(|| corrupt("fork choice reached an absent record"))?;
        let tip = *index
            .active_chain
            .last()
            .ok_or_else(|| corrupt("the active chain is empty"))?;
        if entry.parent() == tip {
            if entry.cumulative_work <= index.active_work {
                return Err(corrupt("active extension did not increase cumulative work"));
            }
            index.active_chain.push(block_id);
            index.active_work = entry.cumulative_work;
            continue;
        }
        let decision = decide_branch(
            index,
            BranchCandidate {
                parent: entry.parent(),
                height: entry.height(),
                accepted_at: entry.accepted_at(),
                cumulative_work: entry.cumulative_work,
            },
        )?;
        if decision.activates {
            let fork = fork_height(index, block_id, entry.height())?;
            let keep = usize::try_from(fork)
                .ok()
                .and_then(|fork| fork.checked_add(1))
                .ok_or_else(|| corrupt("fork height does not fit this platform"))?;
            let mut branch = Vec::new();
            let mut cursor = block_id;
            while index
                .blocks
                .get(&cursor)
                .is_some_and(|entry| entry.height() > fork)
            {
                branch.push(cursor);
                cursor = index.blocks[&cursor].parent();
            }
            index.active_chain.truncate(keep);
            index.active_chain.extend(branch.into_iter().rev());
            index.active_work = entry.cumulative_work;
        }
    }
    Ok(())
}
