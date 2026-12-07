//! Fork choice for late branches: the running node, a start from the startup
//! snapshot and a full replay of the block log hold the same active chain.

use std::path::Path;

use cmfd_consensus::{TARGET_SPACING_SECONDS, block_work};

use super::*;
use crate::late_branch::{
    BranchCandidate, LATE_BRANCH_GRACE_SECONDS, LATE_BRANCH_MAX_EXTRA_BLOCKS,
    LATE_BRANCH_STEP_SECONDS, decide_branch, late_branch_extra_blocks,
};
use crate::tests::{clean_test_dir, mined_child, test_dir};

/// Block time at `height` on every branch, so every branch has the same
/// target at the same height.
fn block_time(height: u64) -> u64 {
    DEVNET_GENESIS_TIMESTAMP + height * 60
}

fn height_of(node: &Node, block: [u8; 32]) -> u64 {
    node.index
        .blocks
        .get(&block)
        .map_or(0, |entry| entry.height())
}

/// Mines a child of `parent` and submits it as accepted at `accepted_at`.
fn add(node: &mut Node, parent: [u8; 32], miner_seed: u8, accepted_at: u64) -> [u8; 32] {
    let height = height_of(node, parent) + 1;
    let block = mined_child(node, parent, block_time(height), miner_seed);
    let block_id = block.block_id();
    node.submit_block(block, accepted_at).unwrap();
    block_id
}

/// Extends the branch ending at `tip` one block at a time, each accepted at
/// `accepted_at`, while its work stays within `required`; the active chain
/// must not change. Returns the blocks added and the first block whose work
/// passes `required`, not yet submitted.
fn grow_within(
    node: &mut Node,
    mut tip: [u8; 32],
    miner_seed: u8,
    accepted_at: u64,
    required: U512,
) -> (Vec<[u8; 32]>, Block) {
    let active = node.index.active_chain.clone();
    let mut added = Vec::new();
    loop {
        let height = height_of(node, tip) + 1;
        let block = mined_child(
            node,
            tip,
            block_time(height),
            miner_seed + added.len() as u8,
        );
        let work = node.index.work_at(tip).unwrap() + block_work(block.challenge.target).unwrap();
        if work > required {
            return (added, block);
        }
        tip = block.block_id();
        node.submit_block(block, accepted_at).unwrap();
        assert_eq!(node.index.active_chain, active);
        added.push(tip);
        assert!(
            added.len() < 40,
            "the branch never passed the required work"
        );
    }
}

fn block_unit(node: &Node, block: [u8; 32]) -> U512 {
    block_work(node.index.blocks[&block].locator.target).unwrap()
}

fn chain_of(genesis: [u8; 32], blocks: &[[u8; 32]]) -> Vec<[u8; 32]> {
    let mut chain = vec![genesis];
    chain.extend_from_slice(blocks);
    chain
}

/// Opens the store from its startup snapshot and then by a full replay of
/// the block log. Both must hold `chain`.
fn assert_restarts_hold(path: &Path, chain: &[[u8; 32]], work: U512) {
    for expected_snapshot in [true, false] {
        let node = Node::open(path).unwrap();
        assert_eq!(node.startup_snapshot_used, expected_snapshot);
        assert_eq!(node.index.active_chain, chain);
        assert_eq!(node.state.tip(), *chain.last().unwrap());
        assert_eq!(node.index.active_work, work);
        drop(node);
        if expected_snapshot {
            startup_snapshot::invalidate_fixture_snapshots(path);
        }
    }
}

#[test]
fn extra_blocks_grow_with_lateness_up_to_the_cap() {
    for (lateness, extra) in [
        (0, 0),
        (59, 0),
        (60, 0),
        (61, 1),
        (120, 1),
        (121, 2),
        (180, 2),
        (201, 3),
        (528, 8),
        (1_800, 29),
        (1_801, 30),
        (1_860, 30),
        (1_861, 30),
        (86_400, 30),
        (u64::MAX, 30),
    ] {
        assert_eq!(late_branch_extra_blocks(lateness), extra, "{lateness}");
    }
    assert_eq!(LATE_BRANCH_GRACE_SECONDS, TARGET_SPACING_SECONDS);
    assert_eq!(LATE_BRANCH_STEP_SECONDS, TARGET_SPACING_SECONDS);
    assert_eq!(LATE_BRANCH_MAX_EXTRA_BLOCKS, 30);
}

#[test]
fn a_late_branch_is_held_off_until_it_passes_the_extra_work() {
    let path = test_dir("late-branch-extra-work");
    clean_test_dir(&path);
    let mut node = Node::open(&path).unwrap();
    let genesis = node.params.genesis_hash;
    let a1 = add(&mut node, genesis, 0x21, block_time(1));
    let a2 = add(&mut node, a1, 0x22, block_time(2));
    let active = vec![genesis, a1, a2];
    let active_work = node.index.active_work;

    // The whole branch arrives 1,000 seconds after the active block at its
    // first height: sixteen blocks of extra work.
    let late = block_time(1) + 1_000;
    let required = active_work + block_unit(&node, a1) * U512::from(16_u64);
    let (branch, next) = grow_within(&mut node, genesis, 0x31, late, required);
    assert!(node.index.blocks[branch.last().unwrap()].cumulative_work > active_work);
    assert_eq!(node.state.tip(), a2);
    drop(node);

    // The branch holds more work than the active chain and stays inactive
    // however the node starts.
    assert_restarts_hold(&path, &active, active_work);

    // The block that passes the extra work makes the branch active.
    let mut node = Node::open(&path).unwrap();
    assert_eq!(node.state.tip(), a2);
    let mut reorganized = chain_of(genesis, &branch);
    reorganized.push(next.block_id());
    node.submit_block(next, late).unwrap();
    assert_eq!(node.index.active_chain, reorganized);
    assert_eq!(node.state.tip(), *reorganized.last().unwrap());
    let work = node.index.active_work;
    assert!(work > required);
    drop(node);
    assert_restarts_hold(&path, &reorganized, work);
    clean_test_dir(&path);
}

#[test]
fn a_branch_within_the_grace_period_takes_over_with_any_more_work() {
    for delay in [0, LATE_BRANCH_GRACE_SECONDS] {
        let path = test_dir("late-branch-grace");
        clean_test_dir(&path);
        let mut node = Node::open(&path).unwrap();
        let genesis = node.params.genesis_hash;
        let a1 = add(&mut node, genesis, 0x21, block_time(1));
        let a2 = add(&mut node, a1, 0x22, block_time(2));
        let active_work = node.index.active_work;

        // Each branch block arrives `delay` seconds after the active block
        // at its height. Equal work keeps the tip; the next block takes it.
        let b1 = add(&mut node, genesis, 0x31, block_time(1) + delay);
        let b2 = add(&mut node, b1, 0x32, block_time(2) + delay);
        assert_eq!(node.index.blocks[&b2].cumulative_work, active_work);
        assert_eq!(node.state.tip(), a2);
        let b3 = add(&mut node, b2, 0x33, block_time(2) + delay);
        let chain = vec![genesis, b1, b2, b3];
        assert_eq!(node.index.active_chain, chain, "{delay}");
        let work = node.index.active_work;
        drop(node);
        assert_restarts_hold(&path, &chain, work);
        clean_test_dir(&path);
    }
}

#[test]
fn each_started_minute_past_the_grace_period_costs_one_block_of_work() {
    let path = test_dir("late-branch-steps");
    clean_test_dir(&path);
    let mut node = Node::open(&path).unwrap();
    let genesis = node.params.genesis_hash;
    let a1 = add(&mut node, genesis, 0x21, block_time(1));
    add(&mut node, a1, 0x22, block_time(2));
    let active_work = node.index.active_work;
    let unit = block_unit(&node, a1);

    for (number, (delay, extra_blocks)) in [
        (0_u64, 0_u64),
        (59, 0),
        (60, 0),
        (61, 1),
        (120, 1),
        (121, 2),
        (528, 8),
        (1_860, 30),
        (1_861, 30),
    ]
    .into_iter()
    .enumerate()
    {
        // A side block at height 1 that arrived `delay` seconds after the
        // active one, and its child arriving as late at height 2.
        let side = add(
            &mut node,
            genesis,
            0x31 + number as u8,
            block_time(1) + delay,
        );
        let required = active_work + unit * U512::from(extra_blocks);
        for (work, activates) in [
            (active_work, false),
            (required, false),
            (required + U512::one(), true),
        ] {
            let decision = decide_branch(
                &node.index,
                BranchCandidate {
                    parent: side,
                    height: 2,
                    accepted_at: block_time(2) + delay,
                    cumulative_work: work,
                },
            )
            .unwrap();
            assert_eq!(decision.activates, activates, "{delay}");
            if work > active_work {
                assert_eq!(decision.lateness_seconds, delay);
                assert_eq!(decision.extra_blocks, extra_blocks, "{delay}");
            }
        }
    }
    drop(node);
    clean_test_dir(&path);
}

#[test]
fn a_branch_shown_on_time_and_then_held_back_is_late() {
    let path = test_dir("late-branch-held-back");
    clean_test_dir(&path);
    let mut node = Node::open(&path).unwrap();
    let genesis = node.params.genesis_hash;
    let a1 = add(&mut node, genesis, 0x21, block_time(1));
    // The first branch block arrives on time and the rest is held back.
    let b1 = add(&mut node, genesis, 0x31, block_time(1) + 5);
    let a2 = add(&mut node, a1, 0x22, block_time(2));
    let a3 = add(&mut node, a2, 0x23, block_time(3));
    let a4 = add(&mut node, a3, 0x24, block_time(4));
    let active = vec![genesis, a1, a2, a3, a4];
    let active_work = node.index.active_work;

    // Released 1,500 seconds after the active block at height 4, the branch
    // block at height 2 is 1,620 seconds late: 26 blocks of extra work.
    let released = block_time(4) + 1_500;
    let required = active_work + block_unit(&node, a1) * U512::from(26_u64);
    let (held_back, next) = grow_within(&mut node, b1, 0x32, released, required);
    let mut branch = vec![b1];
    branch.extend(held_back);
    assert!(branch.len() > 4);
    assert!(node.index.blocks[branch.last().unwrap()].cumulative_work > active_work);
    let decision = decide_branch(
        &node.index,
        BranchCandidate {
            parent: *branch.last().unwrap(),
            height: next.challenge.height,
            accepted_at: released,
            cumulative_work: required,
        },
    )
    .unwrap();
    assert!(!decision.activates);
    assert_eq!(decision.lateness_seconds, 1_620);
    assert_eq!(decision.extra_blocks, 26);
    drop(node);
    assert_restarts_hold(&path, &active, active_work);

    let mut node = Node::open(&path).unwrap();
    branch.push(next.block_id());
    node.submit_block(next, released).unwrap();
    assert_eq!(node.index.active_chain, chain_of(genesis, &branch));
    let work = node.index.active_work;
    drop(node);
    assert_restarts_hold(&path, &chain_of(genesis, &branch), work);
    clean_test_dir(&path);
}

#[test]
fn the_extra_work_stops_at_the_cap_and_an_extension_is_never_late() {
    let path = test_dir("late-branch-cap");
    clean_test_dir(&path);
    let mut node = Node::open(&path).unwrap();
    let genesis = node.params.genesis_hash;
    let a1 = add(&mut node, genesis, 0x21, block_time(1));
    // A block on the active tip is accepted whenever it arrives.
    let a2 = add(&mut node, a1, 0x22, block_time(2) + 500_000);
    assert_eq!(node.index.active_chain, vec![genesis, a1, a2]);
    let active_work = node.index.active_work;
    let unit = block_unit(&node, a1);

    // A branch that arrives a day later needs the capped extra work and no
    // more.
    let late = block_time(1) + 86_400;
    let b1 = add(&mut node, genesis, 0x31, late);
    let cap = unit * U512::from(LATE_BRANCH_MAX_EXTRA_BLOCKS);
    for (work, activates) in [
        (active_work, false),
        (active_work + U512::one(), false),
        (active_work + cap, false),
        (active_work + cap + U512::one(), true),
    ] {
        let decision = decide_branch(
            &node.index,
            BranchCandidate {
                parent: b1,
                height: 2,
                accepted_at: late,
                cumulative_work: work,
            },
        )
        .unwrap();
        assert_eq!(decision.activates, activates);
        if work > active_work {
            assert_eq!(decision.extra_blocks, LATE_BRANCH_MAX_EXTRA_BLOCKS);
            assert_eq!(decision.lateness_seconds, 86_400);
        }
    }
    drop(node);
    clean_test_dir(&path);
}

/// Deterministic choices for the fork-tree tests.
struct Choices(u64);

impl Choices {
    fn below(&mut self, bound: u64) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) % bound
    }
}

/// Grows a fork tree block by block. Each block takes a recent block or any
/// earlier block as its parent and is accepted `delays` seconds after the one
/// before it. Returns the active chain and its work.
fn grow_fork_tree(node: &mut Node, seed: u64, blocks: u8, delays: &[u64]) -> (Vec<[u8; 32]>, U512) {
    let mut choices = Choices(seed);
    let mut known = vec![node.params.genesis_hash];
    let mut clock = block_time(0);
    for number in 0..blocks {
        let parent = if choices.below(3) == 0 {
            known[choices.below(known.len() as u64) as usize]
        } else {
            let recent = known.len().min(3) as u64;
            known[known.len() - 1 - choices.below(recent) as usize]
        };
        clock += delays[choices.below(delays.len() as u64) as usize];
        known.push(add(node, parent, 0x40 + number, clock));
        assert_eq!(node.state.tip(), *node.index.active_chain.last().unwrap());
    }
    (node.index.active_chain.clone(), node.index.active_work)
}

#[test]
fn without_lateness_the_first_block_with_the_most_work_is_the_tip() {
    for seed in 0..6 {
        let path = test_dir("late-branch-tree-prompt");
        clean_test_dir(&path);
        let mut node = Node::open(&path).unwrap();
        let (chain, work) = grow_fork_tree(&mut node, seed, 12, &[0, 0, 5, 20]);
        let heaviest_first = node
            .index
            .blocks
            .values()
            .max_by(|left, right| {
                left.cumulative_work
                    .cmp(&right.cumulative_work)
                    .then_with(|| right.locator.ordinal.cmp(&left.locator.ordinal))
            })
            .unwrap();
        assert_eq!(node.state.tip(), heaviest_first.block_id(), "{seed}");
        assert_eq!(work, heaviest_first.cumulative_work, "{seed}");
        drop(node);
        assert_restarts_hold(&path, &chain, work);
        clean_test_dir(&path);
    }
}

#[test]
fn restarts_hold_the_chain_the_running_node_chose_among_late_branches() {
    let mut held_off = 0;
    for seed in 0..8 {
        let path = test_dir("late-branch-tree-late");
        clean_test_dir(&path);
        let mut node = Node::open(&path).unwrap();
        let (chain, work) = grow_fork_tree(&mut node, seed, 14, &[0, 10, 70, 150, 400]);
        if node
            .index
            .blocks
            .values()
            .any(|entry| entry.cumulative_work > work)
        {
            held_off += 1;
        }
        drop(node);
        assert_restarts_hold(&path, &chain, work);
        clean_test_dir(&path);
    }
    assert!(held_off > 0, "no tree held a late branch off");
}
