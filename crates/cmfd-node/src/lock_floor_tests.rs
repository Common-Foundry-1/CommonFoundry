//! Block locks in a node: the floor, the move to a locked chain, and the
//! same chain after a start from the startup snapshot and from the block log.

use std::path::Path;

use k256::schnorr::SigningKey;

use super::*;
use crate::block_lock::{LockPlace, LockRules, LockRulesError, LockVote};
use crate::tests::{
    clean_test_dir, mined_child, mined_child_with_transactions, spend_coinbase_output, test_dir,
};

const WINDOW: u64 = 120;
/// The time on test votes.
pub(crate) const NOON: u64 = 1_800_000_000;

/// Block time at `height` on every branch, so every branch has the same
/// target at the same height.
pub(crate) fn block_time(height: u64) -> u64 {
    DEVNET_GENESIS_TIMESTAMP + height * 60
}

fn height_of(node: &Node, block: [u8; 32]) -> u64 {
    node.index
        .blocks
        .get(&block)
        .map_or(0, |entry| entry.height())
}

/// Mines a child of `parent` without submitting it.
pub(crate) fn mine(node: &Node, parent: [u8; 32], miner_seed: u8) -> Block {
    mined_child(
        node,
        parent,
        block_time(height_of(node, parent) + 1),
        miner_seed,
    )
}

/// Submits `block` as arriving on time.
fn submit(node: &mut Node, block: Block) -> Result<u64, NodeError> {
    let accepted_at = block_time(block.challenge.height);
    node.submit_block(block, accepted_at)
}

/// Mines a child of `parent` and submits it on time.
pub(crate) fn add(node: &mut Node, parent: [u8; 32], miner_seed: u8) -> [u8; 32] {
    let block = mine(node, parent, miner_seed);
    let block_id = block.block_id();
    submit(node, block).unwrap();
    block_id
}

pub(crate) fn key(seed: u8) -> SigningKey {
    SigningKey::from_slice(&[seed; 32]).unwrap()
}

fn public(seed: u8) -> [u8; 32] {
    key(seed).verifying_key().to_bytes().into()
}

/// Signers 1 to 3, two needed, from height 1.
pub(crate) fn rules() -> LockRules {
    LockRules::new((1..=3).map(public).collect(), 2, 1, 1_000_000, WINDOW).unwrap()
}

pub(crate) fn votes(node: &Node, signers: [u8; 2], height: u64, block: [u8; 32]) -> Vec<LockVote> {
    signers
        .iter()
        .map(|seed| {
            LockVote::sign(
                &key(*seed),
                &node.params.network_id,
                rules().id(),
                height,
                block,
                NOON,
            )
        })
        .collect()
}

/// Has two signers vote for stored block `block` at its height.
fn lock(node: &mut Node, signers: [u8; 2], block: [u8; 32]) {
    let votes = votes(node, signers, height_of(node, block), block);
    node.submit_lock_votes(&votes).unwrap();
}

pub(crate) fn open(path: &Path) -> Node {
    let mut node = Node::open(path).unwrap();
    node.enable_block_locks(rules()).unwrap();
    node
}

fn chain_of(node: &Node, blocks: &[[u8; 32]]) -> Vec<[u8; 32]> {
    let mut chain = vec![node.params.genesis_hash];
    chain.extend_from_slice(blocks);
    chain
}

fn assert_on(node: &Node, chain: &[[u8; 32]]) {
    let tip = *chain.last().unwrap();
    assert_eq!(node.index.active_chain, chain);
    assert_eq!(node.state.tip(), tip);
    assert_eq!(node.index.active_work, node.index.work_at(tip).unwrap());
}

/// Opens the store from its startup snapshot and then by a full replay of
/// the block log. Both must hold `chain` before locks are turned on, and
/// stand on `floor` once they are.
fn assert_restarts_hold(path: &Path, chain: &[[u8; 32]], floor: Option<LockPlace>) {
    for expected_snapshot in [true, false] {
        let mut node = Node::open(path).unwrap();
        assert_eq!(node.startup_snapshot_used, expected_snapshot);
        assert_on(&node, chain);
        node.enable_block_locks(rules()).unwrap();
        assert_on(&node, chain);
        assert_eq!(node.lock_floor(), floor);
        assert_eq!(node.lock_target(), None);
        drop(node);
        if expected_snapshot {
            startup_snapshot::invalidate_fixture_snapshots(path);
        }
    }
}

#[test]
fn a_locked_block_stays_whatever_work_a_branch_below_it_has() {
    let path = test_dir("lock-floor-holds");
    clean_test_dir(&path);
    let mut node = open(&path);
    let genesis = node.params.genesis_hash;
    let a1 = add(&mut node, genesis, 0x11);
    let a2 = add(&mut node, a1, 0x12);
    let a3 = add(&mut node, a2, 0x13);
    // A branch stored before the lock, leaving the chain at height 1.
    let b2 = add(&mut node, a1, 0x21);
    let b3 = add(&mut node, b2, 0x22);
    assert_on(&node, &chain_of(&node, &[a1, a2, a3]));

    lock(&mut node, [1, 2], a2);
    assert_eq!(node.lock_floor(), Some((2, a2)));
    assert_eq!(node.best_lock(), Some((2, a2)));
    assert_eq!(node.lock_target(), None);

    // The branch's next block would give it the most work. It is refused
    // and not stored.
    let b4 = mine(&node, b3, 0x23);
    let b4_id = b4.block_id();
    assert!(matches!(
        submit(&mut node, b4),
        Err(NodeError::BelowLockFloor(refused)) if refused == b4_id
    ));
    assert!(!node.index.contains(b4_id));
    assert_on(&node, &chain_of(&node, &[a1, a2, a3]));

    // A branch that leaves the chain at the locked block is decided as
    // before the lock.
    let c3 = add(&mut node, a2, 0x31);
    assert_on(&node, &chain_of(&node, &[a1, a2, a3]));
    let c4 = add(&mut node, c3, 0x32);
    let chain = chain_of(&node, &[a1, a2, c3, c4]);
    assert_on(&node, &chain);
    assert_eq!(node.lock_floor(), Some((2, a2)));
    drop(node);
    assert_restarts_hold(&path, &chain, Some((2, a2)));
    clean_test_dir(&path);
}

#[test]
fn a_block_below_the_floor_is_refused_before_its_work_is_checked() {
    use crate::work_gate::test_support::install;
    use crate::work_gate::tests::{cpu, shared};

    let path = test_dir("lock-floor-before-work");
    clean_test_dir(&path);
    let mut node = open(&path);
    let genesis = node.params.genesis_hash;
    let a1 = add(&mut node, genesis, 0x11);
    let a2 = add(&mut node, a1, 0x12);
    lock(&mut node, [1, 2], a2);
    // A block from a peer that leaves the chain below the locked block. Its
    // work is honest and it is near enough to the tip to be checked at once.
    let b1 = mine(&node, genesis, 0x21);
    let b1_id = b1.block_id();
    let engine = cpu();
    engine.answer(&b1, true);
    install(&mut node, None, Some(engine.clone()), None);
    let node = shared(node);

    assert!(matches!(
        submit_shared_block(&node, b1, block_time(1)),
        Err(NodeError::BelowLockFloor(refused)) if refused == b1_id
    ));
    assert_eq!(engine.block_calls(), 0);
    drop(node);
    clean_test_dir(&path);
}

#[test]
fn a_lock_on_a_lighter_stored_branch_moves_the_node_and_its_payments() {
    let path = test_dir("lock-switch");
    clean_test_dir(&path);
    let mut node = open(&path);
    let genesis = node.params.genesis_hash;
    let c1 = mine(&node, genesis, 0x70);
    submit(&mut node, c1.clone()).unwrap();
    let c2 = mine(&node, c1.block_id(), 0x71);
    submit(&mut node, c2.clone()).unwrap();
    let (c1_id, c2_id) = (c1.block_id(), c2.block_id());

    // The chain two signers saw first: a payment confirmed in its block 3.
    let paid_here = spend_coinbase_output(&node, &c1, 2, 0x12, 0x72, 10);
    let a3 =
        mined_child_with_transactions(&node, c2_id, block_time(3), 0x13, vec![paid_here.clone()]);
    let a3_id = a3.block_id();
    submit(&mut node, a3).unwrap();
    let a4 = add(&mut node, a3_id, 0x14);

    // A longer branch released afterwards, with a payment of its own.
    let paid_there = spend_coinbase_output(&node, &c2, 2, 0x12, 0x73, 10);
    let b3 =
        mined_child_with_transactions(&node, c2_id, block_time(3), 0x23, vec![paid_there.clone()]);
    let b3_id = b3.block_id();
    submit(&mut node, b3).unwrap();
    let b4 = add(&mut node, b3_id, 0x24);
    let b5 = add(&mut node, b4, 0x25);
    assert_on(&node, &chain_of(&node, &[c1_id, c2_id, b3_id, b4, b5]));
    assert!(node.mempool.contains_key(&paid_here.txid()));
    let revision = node.chain_revision;

    // The signers' votes for the block they saw arrive now.
    lock(&mut node, [1, 3], a4);
    let chain = chain_of(&node, &[c1_id, c2_id, a3_id, a4]);
    assert_on(&node, &chain);
    assert_eq!(node.lock_floor(), Some((4, a4)));
    assert_eq!(node.lock_target(), None);
    assert!(node.chain_revision > revision);
    // The payment the locked chain confirms left the mempool; the one the
    // replaced branch confirmed is back in it.
    assert!(!node.mempool.contains_key(&paid_here.txid()));
    assert!(node.mempool.contains_key(&paid_there.txid()));
    assert_eq!(node.mempool.len(), 1);
    // Mining goes on from the locked chain and confirms it.
    let next = node
        .mine_once(
            insecure_dev_destination(0x76),
            block_time(5),
            DEFAULT_MINING_ATTEMPTS,
        )
        .unwrap();
    assert_eq!(next.challenge.previous_block, a4);
    assert_eq!(next.transactions, vec![paid_there]);
    let chain = [chain, vec![next.block_id()]].concat();
    assert_on(&node, &chain);

    // The longer branch cannot come back, however much it grows.
    let b6 = mine(&node, b5, 0x26);
    assert!(matches!(
        submit(&mut node, b6),
        Err(NodeError::BelowLockFloor(_))
    ));
    assert_on(&node, &chain);
    drop(node);
    assert_restarts_hold(&path, &chain, Some((4, a4)));

    // A lock store that no longer matches the block log still puts the node
    // on the locked block's chain: every stored record is decided again
    // from the locked block, and the heavier branch below it stays out.
    let mut node = open(&path);
    node.record_count += 7;
    node.persist_locks();
    drop(node);
    startup_snapshot::invalidate_fixture_snapshots(&path);
    let node = Node::open(&path).unwrap();
    assert!(!node.startup_snapshot_used);
    assert_on(&node, &chain);
    drop(node);
    clean_test_dir(&path);
}

#[test]
fn votes_that_arrive_before_their_block_hold_mining_until_it_is_reached() {
    let path = test_dir("lock-target");
    clean_test_dir(&path);
    let mut node = open(&path);
    let genesis = node.params.genesis_hash;
    let first = mine(&node, genesis, 0x11);
    submit(&mut node, first.clone()).unwrap();
    let second = mine(&node, first.block_id(), 0x12);
    submit(&mut node, second.clone()).unwrap();
    let (a1, a2) = (first.block_id(), second.block_id());
    let miner = insecure_dev_destination(0x55);

    // A block that will extend the tip.
    let a3 = mine(&node, a2, 0x13);
    let a3_id = a3.block_id();
    let early = votes(&node, [1, 2], 3, a3_id);
    assert!(node.submit_lock_votes(&early).unwrap().new_best.is_some());
    assert_eq!(node.lock_target(), Some((3, a3_id)));
    assert_eq!(node.lock_floor(), None);
    assert!(matches!(
        node.build_template(miner, block_time(3)),
        Err(NodeError::LockTargetPending)
    ));
    submit(&mut node, a3).unwrap();
    assert_eq!(node.lock_floor(), Some((3, a3_id)));
    assert_eq!(node.lock_target(), None);
    assert!(node.build_template(miner, block_time(4)).is_ok());

    // A block on a branch that leaves the chain below the floor. Alone it
    // is refused; once a lock names it, it is taken and followed.
    let b3 = mine(&node, a2, 0x23);
    let b4 = mine_apart(&[first, second, b3.clone()], 0x24);
    let (b3_id, b4_id) = (b3.block_id(), b4.block_id());
    assert!(matches!(
        submit(&mut node, b3.clone()),
        Err(NodeError::BelowLockFloor(_))
    ));
    // Sync notes such a block, so as not to download it again.
    node.note_block_below_lock_floor(b3_id);
    assert!(node.refused_below_lock_floor(&b3_id));
    let named = votes(&node, [2, 3], 4, b4_id);
    node.submit_lock_votes(&named).unwrap();
    assert_eq!(node.lock_target(), Some((4, b4_id)));
    assert_eq!(node.lock_floor(), Some((3, a3_id)));
    // The chain is to leave the floor now, and the block may be on the way.
    assert!(!node.refused_below_lock_floor(&b3_id));
    // Another branch below the floor is let in up to the height of the
    // block to be reached, where it may still lead to it, and no further.
    let c3 = add(&mut node, a2, 0x33);
    let c4 = add(&mut node, c3, 0x34);
    let c5 = mine(&node, c4, 0x35);
    assert!(matches!(
        submit(&mut node, c5),
        Err(NodeError::BelowLockFloor(_))
    ));
    assert_on(&node, &chain_of(&node, &[a1, a2, a3_id]));
    submit(&mut node, b3).unwrap();
    // Its parent alone does not move the node.
    assert_on(&node, &chain_of(&node, &[a1, a2, a3_id]));
    assert!(node.lock_target().is_some());
    submit(&mut node, b4).unwrap();
    let chain = chain_of(&node, &[a1, a2, b3_id, b4_id]);
    assert_on(&node, &chain);
    assert_eq!(node.lock_floor(), Some((4, b4_id)));
    assert_eq!(node.lock_target(), None);
    drop(node);
    assert_restarts_hold(&path, &chain, Some((4, b4_id)));
    clean_test_dir(&path);
}

/// Mines a child of the last of `chain` on a scratch node that stores
/// `chain`, for a block whose parent the node under test does not store.
fn mine_apart(chain: &[Block], miner_seed: u8) -> Block {
    let path = test_dir(&format!("lock-scratch-{miner_seed:02x}"));
    clean_test_dir(&path);
    let mut scratch = Node::open(&path).unwrap();
    for block in chain {
        submit(&mut scratch, block.clone()).unwrap();
    }
    let child = mine(&scratch, chain.last().unwrap().block_id(), miner_seed);
    drop(scratch);
    clean_test_dir(&path);
    child
}

#[test]
fn a_target_and_an_unfinished_move_survive_a_restart() {
    let path = test_dir("lock-restart-target");
    clean_test_dir(&path);
    let mut node = open(&path);
    let genesis = node.params.genesis_hash;
    let a1 = add(&mut node, genesis, 0x11);
    let a2 = add(&mut node, a1, 0x12);
    lock(&mut node, [1, 2], a1);
    let b2 = mine(&node, a1, 0x22);
    let b2_id = b2.block_id();
    // A lock at height 2 on a block this node has not seen: whichever of
    // the two blocks there it names, it is better than the floor at 1.
    let named = votes(&node, [1, 3], 2, b2_id);
    node.submit_lock_votes(&named).unwrap();
    assert_eq!(node.lock_target(), Some((2, b2_id)));
    drop(node);

    // After a restart the node still stands on its floor and aims for the
    // target.
    let mut node = open(&path);
    assert_on(&node, &chain_of(&node, &[a1, a2]));
    assert_eq!(node.lock_floor(), Some((1, a1)));
    assert_eq!(node.lock_target(), Some((2, b2_id)));

    // The block arrives, but the node stops before it has moved.
    let locks = node.locks.take();
    submit(&mut node, b2).unwrap();
    assert_on(&node, &chain_of(&node, &[a1, a2]));
    node.locks = locks;
    drop(node);

    let node = open(&path);
    let chain = chain_of(&node, &[a1, b2_id]);
    assert_on(&node, &chain);
    assert_eq!(node.lock_floor(), Some((2, b2_id)));
    drop(node);
    assert_restarts_hold(&path, &chain, Some((2, b2_id)));
    clean_test_dir(&path);
}

#[test]
fn a_better_lock_moves_the_node_off_its_floor() {
    let path = test_dir("lock-better");
    clean_test_dir(&path);
    let mut node = open(&path);
    let genesis = node.params.genesis_hash;
    let a1 = add(&mut node, genesis, 0x11);
    let a2 = add(&mut node, a1, 0x12);
    let b2 = add(&mut node, a1, 0x22);
    let b3 = add(&mut node, b2, 0x23);
    let a3 = add(&mut node, a2, 0x13);
    // Two blocks at height 2. The lock on the one with the smaller
    // identifier is the better one, whichever comes first.
    let (low, high) = if a2 < b2 { (a2, b2) } else { (b2, a2) };
    lock(&mut node, [1, 2], high);
    assert_eq!(node.lock_floor(), Some((2, high)));
    assert_eq!(node.index.active_chain[2], high);
    lock(&mut node, [2, 3], low);
    assert_eq!(node.lock_floor(), Some((2, low)));
    assert_eq!(node.index.active_chain[2], low);
    assert_eq!(node.lock_double_voters(), vec![public(2)]);
    // The worse lock's votes change nothing when they come again.
    lock(&mut node, [1, 2], high);
    assert_eq!(node.lock_floor(), Some((2, low)));

    // A lock at a greater height is better still, on either branch.
    let (above_high, above_low) = if high == a2 { (a3, b3) } else { (b3, a3) };
    lock(&mut node, [1, 3], above_high);
    let chain = chain_of(&node, &[a1, high, above_high]);
    assert_on(&node, &chain);
    assert_eq!(node.lock_floor(), Some((3, above_high)));
    // A lock at that height for a block with a greater identifier is not.
    if above_low > above_high {
        lock(&mut node, [2, 3], above_low);
        assert_on(&node, &chain);
    }
    let floor = node.lock_floor();
    let chain = node.index.active_chain.clone();
    drop(node);
    assert_restarts_hold(&path, &chain, floor);
    clean_test_dir(&path);
}

#[test]
fn a_lock_that_names_another_height_than_its_block_has_is_void() {
    let path = test_dir("lock-void");
    clean_test_dir(&path);
    let mut node = open(&path);
    let genesis = node.params.genesis_hash;
    let a1 = add(&mut node, genesis, 0x11);
    let a2 = add(&mut node, a1, 0x12);
    let a3 = add(&mut node, a2, 0x13);
    lock(&mut node, [1, 2], a1);

    let wrong = votes(&node, [1, 2], 5, a3);
    node.submit_lock_votes(&wrong).unwrap();
    assert_eq!(node.best_lock(), Some((1, a1)));
    assert_eq!(node.lock_floor(), Some((1, a1)));
    assert_eq!(node.lock_target(), None);
    assert!(
        node.build_template(insecure_dev_destination(0x55), block_time(4))
            .is_ok()
    );
    // It stays void when its votes come again, also after a restart.
    assert_eq!(node.submit_lock_votes(&wrong).unwrap().kept, 0);
    drop(node);
    let mut node = open(&path);
    assert_eq!(node.submit_lock_votes(&wrong).unwrap().kept, 0);
    assert_eq!(node.best_lock(), Some((1, a1)));
    drop(node);
    clean_test_dir(&path);
}

#[test]
fn a_node_without_locks_refuses_votes_and_decides_by_work() {
    let path = test_dir("lock-off");
    clean_test_dir(&path);
    let mut node = Node::open(&path).unwrap();
    let genesis = node.params.genesis_hash;
    let a1 = add(&mut node, genesis, 0x11);
    let votes = votes(&node, [1, 2], 1, a1);
    assert!(matches!(
        node.submit_lock_votes(&votes),
        Err(NodeError::BlockLocksOff)
    ));
    assert_eq!(node.lock_floor(), None);
    drop(node);
    clean_test_dir(&path);
}

#[test]
fn a_production_node_moves_to_a_locked_branch_from_its_kept_states() {
    let path = test_dir("lock-switch-production");
    clean_test_dir(&path);
    let mut node = open(&path);
    let genesis = node.params.genesis_hash;
    let mut parent = genesis;
    let mut trunk = Vec::new();
    for height in 1..=20_u8 {
        parent = add(&mut node, parent, height);
        trunk.push(parent);
    }
    // A branch of eleven blocks from height 6, more than one slice of
    // stored blocks, and the trunk has more work.
    let mut branch = trunk[..6].to_vec();
    for step in 0..11_u8 {
        let next = add(&mut node, *branch.last().unwrap(), 0x40 + step);
        branch.push(next);
    }
    assert_on(&node, &chain_of(&node, &trunk));

    node.profile.proof = ProofProfile::ProductionV4;
    let named = *branch.last().unwrap();
    lock(&mut node, [1, 2], named);
    let chain = chain_of(&node, &branch);
    assert_on(&node, &chain);
    assert_eq!(node.lock_floor(), Some((17, named)));
    drop(node);
    clean_test_dir(&path);
}

#[test]
fn a_stored_floor_holds_nothing_until_locks_are_turned_on() {
    let path = test_dir("lock-store-off");
    clean_test_dir(&path);
    let mut node = open(&path);
    let genesis = node.params.genesis_hash;
    let a1 = add(&mut node, genesis, 0x11);
    let a2 = add(&mut node, a1, 0x12);
    let a3 = add(&mut node, a2, 0x13);
    let b2 = add(&mut node, a1, 0x22);
    let b3 = add(&mut node, b2, 0x23);
    lock(&mut node, [1, 2], a2);
    drop(node);

    // Opened without locks, the node starts on the chain it was on and
    // then decides by work alone.
    let mut node = Node::open(&path).unwrap();
    assert_on(&node, &chain_of(&node, &[a1, a2, a3]));
    assert_eq!(node.lock_floor(), None);
    let b4 = add(&mut node, b3, 0x24);
    assert_on(&node, &chain_of(&node, &[a1, b2, b3, b4]));
    drop(node);

    // With locks on again the stored lock is the best one known, and the
    // node moves back to its block.
    let node = open(&path);
    assert_on(&node, &chain_of(&node, &[a1, a2, a3]));
    assert_eq!(node.lock_floor(), Some((2, a2)));
    drop(node);
    clean_test_dir(&path);
}

#[test]
fn a_full_replay_starts_from_the_tip_the_lock_store_names() {
    let path = test_dir("lock-anchor");
    clean_test_dir(&path);
    let mut node = open(&path);
    let genesis = node.params.genesis_hash;
    let a1 = add(&mut node, genesis, 0x11);
    let x2 = add(&mut node, a1, 0x12);
    let y2 = add(&mut node, a1, 0x22);
    lock(&mut node, [1, 2], a1);
    assert_on(&node, &chain_of(&node, &[a1, x2]));
    // The other block at height 2 stands for a tip the node reached by a
    // choice that deciding its records from the locked block does not
    // repeat. The store names it; the log has not changed since.
    node.persist_locks_at(y2);
    drop(node);
    startup_snapshot::invalidate_fixture_snapshots(&path);
    let node = Node::open(&path).unwrap();
    assert!(!node.startup_snapshot_used);
    assert_on(&node, &chain_of(&node, &[a1, y2]));
    drop(node);
    clean_test_dir(&path);
}

/// What other parts of the node show of its chain.
fn views(node: &mut Node, txid: [u8; 32]) -> impl PartialEq + std::fmt::Debug + use<> {
    let status = node.status().unwrap();
    (
        (status.tip, status.cumulative_work, status.accepted_height),
        (
            status.next_height,
            status.expected_target,
            status.utxo_count,
        ),
        node.peer_hello(),
        node.explorer_transaction(&hex::encode(txid)).unwrap(),
    )
}

#[test]
fn a_node_moved_by_a_lock_shows_what_a_restarted_one_does() {
    let path = test_dir("lock-views");
    clean_test_dir(&path);
    let mut node = open(&path);
    let genesis = node.params.genesis_hash;
    let c1 = mine(&node, genesis, 0x70);
    submit(&mut node, c1.clone()).unwrap();
    let c1_id = c1.block_id();
    let paid = spend_coinbase_output(&node, &c1, 2, 0x12, 0x72, 10);
    let a2 = mined_child_with_transactions(&node, c1_id, block_time(2), 0x12, vec![paid.clone()]);
    let a2_id = a2.block_id();
    submit(&mut node, a2).unwrap();
    let b2 = add(&mut node, c1_id, 0x22);
    let b3 = add(&mut node, b2, 0x23);
    assert_on(&node, &chain_of(&node, &[c1_id, b2, b3]));
    let replaced = views(&mut node, paid.txid());

    lock(&mut node, [1, 2], a2_id);
    let chain = chain_of(&node, &[c1_id, a2_id]);
    assert_on(&node, &chain);
    let moved = views(&mut node, paid.txid());
    assert_ne!(moved, replaced);
    assert_eq!(
        node.explorer_outputs,
        explorer_address_index::AddressOutputIndex::from_utxos(node.state.utxos())
    );
    let found = node
        .explorer_transaction(&hex::encode(paid.txid()))
        .unwrap()
        .unwrap();
    assert_eq!(found.block_id, Some(hex::encode(a2_id)));
    assert_eq!(found.block_height, Some(2));
    drop(node);

    for expected_snapshot in [true, false] {
        let mut node = open(&path);
        assert_eq!(node.startup_snapshot_used, expected_snapshot);
        assert_on(&node, &chain);
        assert_eq!(views(&mut node, paid.txid()), moved);
        drop(node);
        if expected_snapshot {
            startup_snapshot::invalidate_fixture_snapshots(&path);
        }
    }
    clean_test_dir(&path);
}

#[test]
fn a_lock_the_release_checkpoint_rules_out_is_void() {
    let path = test_dir("lock-void-checkpoint");
    clean_test_dir(&path);
    let mut node = open(&path);
    let genesis = node.params.genesis_hash;
    let a1 = add(&mut node, genesis, 0x11);
    let a2 = add(&mut node, a1, 0x12);
    let rule = cmfd_consensus::ForgeMatrixV4WorkRule::with_pinned_heights(2, a2, []).unwrap();
    node.install_work_rule_for_test(Some(rule));

    // A block at the checkpoint height that is not the pinned one can never
    // be stored, so a lock on it would hold mining for good.
    let ruled_out = votes(&node, [1, 2], 2, [0x77; 32]);
    assert!(
        node.submit_lock_votes(&ruled_out)
            .unwrap()
            .new_best
            .is_some()
    );
    assert_eq!(node.best_lock(), None);
    assert_eq!(node.lock_target(), None);
    assert_eq!(node.submit_lock_votes(&ruled_out).unwrap().kept, 0);
    // A lock on a block above it that is not known yet waits for its block.
    let unknown = votes(&node, [1, 3], 3, [0x78; 32]);
    node.submit_lock_votes(&unknown).unwrap();
    assert_eq!(node.lock_target(), Some((3, [0x78; 32])));
    drop(node);
    clean_test_dir(&path);
}

#[test]
fn pruning_keeps_full_blocks_from_the_locked_block_up() {
    let path = test_dir("lock-prune");
    clean_test_dir(&path);
    pruning::REHEARSAL_INTERVAL.with(|interval| interval.set(Some(16)));
    let mut node = open(&path);
    node.prune_keep_blocks = Some(100);
    let miner = insecure_dev_destination(0x55);
    let mine_to = |node: &mut Node, height: u64| {
        while node.state.next_height() <= height {
            let now = block_time(node.state.next_height());
            node.mine_once(miner, now, DEFAULT_MINING_ATTEMPTS).unwrap();
        }
    };
    mine_to(&mut node, 140);
    // Locks are in force and there is none yet: a first lock may still name
    // any stored branch, so nothing is pruned.
    assert!(node.prune_block_log().unwrap().is_none());

    // The keep window alone would prune up to height 40. Blocks from the
    // locked block up stay whole.
    let locked = node.active_block_id_at_height(30).unwrap();
    lock(&mut node, [1, 2], locked);
    node.prune_block_log().unwrap().unwrap();
    assert_eq!(node.prune_height(), Some(16));
    assert!(!node.block_is_pruned(locked));
    mine_to(&mut node, 200);
    assert!(node.prune_block_log().unwrap().is_none());

    // A locked block still to be reached holds pruning altogether.
    let locked = node.active_block_id_at_height(90).unwrap();
    lock(&mut node, [1, 2], locked);
    let tip = node.state.tip();
    let next = mine(&node, tip, 0x56);
    let next_id = next.block_id();
    let ahead = votes(&node, [1, 3], 201, next_id);
    node.submit_lock_votes(&ahead).unwrap();
    assert_eq!(node.lock_target(), Some((201, next_id)));
    assert!(node.prune_block_log().unwrap().is_none());
    submit(&mut node, next).unwrap();
    assert_eq!(node.lock_floor(), Some((201, next_id)));
    node.prune_block_log().unwrap().unwrap();
    assert_eq!(node.prune_height(), Some(96));

    // The pruned log starts the node on the same chain, either way.
    let chain = node.index.active_chain.clone();
    drop(node);
    assert_restarts_hold(&path, &chain, Some((201, next_id)));
    pruning::REHEARSAL_INTERVAL.with(|interval| interval.set(None));
    clean_test_dir(&path);
}

#[test]
fn a_lock_store_that_is_damaged_or_not_this_nodes_is_left_unused() {
    let path = test_dir("lock-store-foreign");
    clean_test_dir(&path);
    let mut node = open(&path);
    let network = node.params.network_id;
    let genesis = node.params.genesis_hash;
    let a1 = add(&mut node, genesis, 0x11);
    lock(&mut node, [1, 2], a1);
    drop(node);
    assert!(lock_floor::read_lock_start(&path, &network).is_some());
    assert!(lock_floor::read_lock_start(&path, &[0x99; 32]).is_none());

    // Under another signer rule its votes were never checked.
    let all_three = LockRules::new((1..=3).map(public).collect(), 3, 1, 1_000_000, WINDOW);
    let mut node = Node::open(&path).unwrap();
    node.enable_block_locks(all_three.unwrap()).unwrap();
    assert_eq!(node.best_lock(), None);
    assert_eq!(node.lock_floor(), None);
    drop(node);
    let node = open(&path);
    assert_eq!(node.lock_floor(), Some((1, a1)));
    drop(node);

    let file = path.join("block-locks.bin");
    let mut bytes = fs::read(&file).unwrap();
    let place = bytes.len() - 40;
    bytes[place] ^= 1;
    fs::write(&file, bytes).unwrap();
    assert!(lock_floor::read_lock_start(&path, &network).is_none());
    let node = open(&path);
    assert_eq!(node.best_lock(), None);
    drop(node);
    clean_test_dir(&path);
}

#[test]
fn a_node_takes_up_what_its_release_states_on_mainnet_and_the_trial_rules_elsewhere() {
    use NetworkProfileKind::{Devnet, Mainnet};
    let trial = rules();
    let release = lock_floor::MainnetLocks {
        signers: [public(4), public(5), public(6)],
        threshold: 2,
        start_height: 70_000,
        end_height: 90_000,
    };
    let stated = LockRules::new((4..=6).map(public).collect(), 2, 70_000, 90_000, WINDOW).unwrap();

    // Elsewhere: the trial rules, and never what a release states for
    // mainnet.
    assert_eq!(
        lock_floor::rules_for(Devnet, Some(&release), Some(&trial)),
        Ok(Some(trial.clone()))
    );
    assert_eq!(
        lock_floor::rules_for(Devnet, Some(&release), None),
        Ok(None)
    );
    // Mainnet: what its release states, and never the trial rules.
    assert_eq!(
        lock_floor::rules_for(Mainnet, Some(&release), Some(&trial)),
        Ok(Some(stated))
    );
    assert_eq!(lock_floor::rules_for(Mainnet, None, Some(&trial)), Ok(None));
    // Rules that cannot lock a block are an error, not locks left off.
    let unsound = lock_floor::MainnetLocks {
        threshold: 1,
        ..release
    };
    assert_eq!(
        lock_floor::rules_for(Mainnet, Some(&unsound), None),
        Err(LockRulesError::Threshold {
            threshold: 1,
            signers: 3
        })
    );
}

#[test]
fn what_this_release_states_for_mainnet_can_be_taken_up() {
    // Whatever a release states: a node on mainnet opens with it.
    assert!(
        lock_floor::rules_for(
            NetworkProfileKind::Mainnet,
            lock_floor::MAINNET_LOCKS.as_ref(),
            None
        )
        .is_ok()
    );
}

#[test]
fn this_release_states_the_agreed_lock_rules_for_mainnet() {
    // Each signer's public key, as that signer sent it.
    const SIGNERS: [&str; 3] = [
        "707a2c304d4f20d6e21d3feeffa975f660943a27ac339d79aa24f5700ac0a7bd",
        "7bd5f18fd7f5d7afc89571cb4f464f60ebee8648141223d9d104f67a6bebbc63",
        "60ea44308ed857e1528cf3f28391f14ce5ae98ad21ac1a9ab70ec6566fb98e16",
    ];
    let stated = lock_floor::MAINNET_LOCKS
        .as_ref()
        .expect("this release states mainnet's lock rules");
    assert_eq!(stated.signers.map(hex::encode), SIGNERS);
    assert_eq!(stated.threshold, 2);
    assert_eq!(stated.start_height, 120_734);
    assert_eq!(stated.end_height, 383_534);
    // A node on mainnet takes up exactly these, whatever trial rules are set.
    let taken = lock_floor::rules_for(NetworkProfileKind::Mainnet, Some(stated), Some(&rules()))
        .unwrap()
        .expect("mainnet has lock rules");
    let mut signers = SIGNERS.map(String::from);
    signers.sort_unstable();
    assert_eq!(
        taken.signers().iter().map(hex::encode).collect::<Vec<_>>(),
        signers
    );
    assert_eq!(taken.threshold(), 2);
    assert_eq!(taken.start_height(), 120_734);
    assert_eq!(taken.end_height(), 383_534);
    assert_eq!(taken.window_secs(), 120);
}

#[test]
fn a_peer_is_sent_at_most_one_message_of_votes() {
    let path = test_dir("lock-votes-one-message");
    clean_test_dir(&path);
    let mut node = Node::open(&path).unwrap();
    // Five signers, each waiting at 256 heights for a block of its own: more
    // votes than one peer message holds.
    let rules = LockRules::new((1..=5).map(public).collect(), 3, 1, 1_000_000, WINDOW).unwrap();
    node.enable_block_locks(rules.clone()).unwrap();
    let network_id = node.params.network_id;
    let waiting: Vec<LockVote> = (1..=5u8)
        .flat_map(|signer| {
            let rules = &rules;
            (1..=256u64).map(move |height| {
                LockVote::sign(
                    &key(signer),
                    &network_id,
                    rules.id(),
                    height,
                    [signer; 32],
                    NOON,
                )
            })
        })
        .collect();
    assert!(waiting.len() > peer::MAX_LOCK_VOTES_PER_MESSAGE);
    assert_eq!(
        node.submit_lock_votes(&waiting).unwrap().kept,
        waiting.len()
    );
    assert_eq!(
        node.lock_votes_for_peer(None).len(),
        peer::MAX_LOCK_VOTES_PER_MESSAGE
    );
    drop(node);
    clean_test_dir(&path);
}

#[test]
fn a_lock_that_cannot_be_followed_yet_stops_neither_votes_nor_startup() {
    let path = test_dir("lock-follow-later");
    clean_test_dir(&path);
    let mut node = open(&path);
    let genesis = node.params.genesis_hash;
    let a1 = add(&mut node, genesis, 0x11);
    let a2 = add(&mut node, a1, 0x12);
    let b1 = add(&mut node, genesis, 0x21);
    assert_on(&node, &chain_of(&node, &[a1, a2]));

    // The move to the locked block fails. The votes are kept all the same,
    // and counted as news for the node's peers.
    node.storage_faulted = true;
    let named = votes(&node, [1, 2], 1, b1);
    let before = node.lock_votes_kept();
    let added = node.submit_lock_votes(&named).unwrap();
    assert_eq!(added.kept, 2);
    assert_ne!(node.lock_votes_kept(), before);
    assert_eq!(node.lock_target(), Some((1, b1)));
    assert_on(&node, &chain_of(&node, &[a1, a2]));
    // Votes that are held already are no news.
    let before = node.lock_votes_kept();
    assert_eq!(node.submit_lock_votes(&named).unwrap().kept, 0);
    assert_eq!(node.lock_votes_kept(), before);
    drop(node);

    // A node that holds such a lock when it starts still opens.
    let mut node = Node::open(&path).unwrap();
    assert_eq!(node.lock_votes_kept(), 0);
    node.storage_faulted = true;
    node.enable_block_locks(rules()).unwrap();
    assert_eq!(node.lock_target(), Some((1, b1)));
    assert_on(&node, &chain_of(&node, &[a1, a2]));
    // It moves once it can, at its next block or vote.
    node.storage_faulted = false;
    let last = votes(&node, [3, 3], 1, b1);
    node.submit_lock_votes(&last[..1]).unwrap();
    assert_eq!(node.lock_target(), Some((1, b1)), "a vote that is no news");
    node.follow_lock_after_commit();
    let chain = chain_of(&node, &[b1]);
    assert_on(&node, &chain);
    assert_eq!(node.lock_floor(), Some((1, b1)));
    drop(node);
    assert_restarts_hold(&path, &chain, Some((1, b1)));
    clean_test_dir(&path);
}
