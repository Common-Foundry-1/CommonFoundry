//! The lock signer: what it reads from a node's status, when it votes, what
//! its record keeps, and a run of two signers beside one node.

use std::net::TcpListener;
use std::sync::{Arc, Mutex};

use super::*;
use crate::block_lock::LockRules;
use crate::lock_floor_tests::{add, key, open, rules, votes};
use crate::tests::{clean_test_dir, test_dir};
use crate::{Node, PeerDirection, peer::ChainWork, spawn_rpc_server_with_listener};

const SIGNER_NODE: &str = "127.0.0.1:9001";
const NOW: u64 = 1_800_000_000;

fn signer_nodes() -> Vec<SocketAddr> {
    vec![SIGNER_NODE.parse().unwrap()]
}

fn status(node: &Node) -> Vec<u8> {
    serde_json::to_vec(&node.status().unwrap()).unwrap()
}

/// Notes that `node` heard the peer at `address` at `now`, and that the
/// peer stated `work`.
fn reach(node: &mut Node, direction: PeerDirection, address: &str, work: ChainWork, now: u64) {
    let tip = node.peer_hello();
    node.record_peer_work(direction, address.to_owned(), work, tip.tip, now);
    node.record_peer_succeeded(direction, address.to_owned(), tip.height, tip.tip, now);
}

fn own_work(node: &Node) -> ChainWork {
    node.peer_hello().cumulative_work
}

#[test]
fn a_node_is_level_only_with_a_signer_node_it_just_heard_and_none_that_stated_more_work() {
    let path = test_dir("lock-signer-view");
    clean_test_dir(&path);
    let mut node = open(&path);
    let genesis = node.params.genesis_hash;
    let a1 = add(&mut node, genesis, 0x11);
    let a2 = add(&mut node, a1, 0x12);
    let signer = destination_of(&key(1));
    let view = |node: &Node, now: u64| {
        node_view(&status(node), &signer, &signer_nodes(), now)
            .unwrap()
            .unwrap()
    };

    // Nobody heard yet.
    assert_eq!(view(&node, NOW).not_level, Some(Waiting::NoSignerNode));

    // Another signer's node, heard now, with the same work.
    let work = own_work(&node);
    reach(&mut node, PeerDirection::Outbound, SIGNER_NODE, work, NOW);
    let level = view(&node, NOW);
    assert_eq!(
        level,
        NodeView {
            network_id: node.params.network_id,
            rules_id: *rules().id(),
            start_height: 1,
            end_height: 1_000_000,
            height: 2,
            recent: vec![a2, a1, genesis],
            floor_height: None,
            not_level: None,
            own_highest_vote: None,
        }
    );
    // Heard thirty seconds ago still counts; thirty-one does not. Nor does
    // a time ahead of the clock, which says nothing of how long ago it was.
    assert_eq!(view(&node, NOW + 30).not_level, None);
    assert_eq!(view(&node, NOW + 31).not_level, Some(Waiting::NoSignerNode));
    assert_eq!(view(&node, NOW - 1).not_level, Some(Waiting::NoSignerNode));

    // A peer that is no signer's node does not count, whatever work it
    // states: one dialed at another port, and one that dialed in, though
    // from the signer's node's own address, which other nodes may share.
    let more = ChainWork([0xff; 64]);
    reach(
        &mut node,
        PeerDirection::Outbound,
        "127.0.0.1:9002",
        more,
        NOW,
    );
    reach(&mut node, PeerDirection::Inbound, "127.0.0.1", more, NOW);
    // Nor would one that dialed in, were it noted under that node's port.
    reach(&mut node, PeerDirection::Inbound, SIGNER_NODE, more, NOW);
    assert_eq!(view(&node, NOW).not_level, None);
    // Nor is one that dialed in a signer's node heard.
    reach(
        &mut node,
        PeerDirection::Inbound,
        "127.0.0.1",
        work,
        NOW + 40,
    );
    assert_eq!(view(&node, NOW + 40).not_level, Some(Waiting::NoSignerNode));

    // The signer's node behind is fine; ahead is not.
    reach(
        &mut node,
        PeerDirection::Outbound,
        SIGNER_NODE,
        ChainWork::ZERO,
        NOW,
    );
    assert_eq!(view(&node, NOW).not_level, None);
    reach(&mut node, PeerDirection::Outbound, SIGNER_NODE, more, NOW);
    assert_eq!(view(&node, NOW).not_level, Some(Waiting::SignerNodeAhead));
    // What it stated last holds however long ago that was, while another
    // signer's node is heard.
    let other = "127.0.0.1:9003";
    let both: Vec<SocketAddr> = vec![SIGNER_NODE.parse().unwrap(), other.parse().unwrap()];
    let view_of_both = |node: &Node, now: u64| {
        node_view(&status(node), &signer, &both, now)
            .unwrap()
            .unwrap()
            .not_level
    };
    reach(&mut node, PeerDirection::Outbound, other, work, NOW + 3_600);
    assert_eq!(
        view_of_both(&node, NOW + 3_600),
        Some(Waiting::SignerNodeAhead)
    );
    // With none heard, that comes first.
    assert_eq!(
        view(&node, NOW + 3_600).not_level,
        Some(Waiting::NoSignerNode)
    );

    // Work a signer's node stated for a tip on a branch this node refuses
    // below its locked block is left out: that node is not ahead, and it is
    // not heard.
    let (on_branch, elsewhere) = ([0x44; 32], [0x55; 32]);
    let states = |node: &mut Node, tip: [u8; 32]| {
        let peer = SIGNER_NODE.to_owned();
        node.record_peer_work(PeerDirection::Outbound, peer, more, tip, NOW);
    };
    states(&mut node, on_branch);
    node.record_peer_below_lock_floor(
        PeerDirection::Outbound,
        SIGNER_NODE.to_owned(),
        on_branch,
        NOW,
    );
    assert_eq!(view_of_both(&node, NOW + 3_600), None);
    assert_eq!(view(&node, NOW).not_level, Some(Waiting::NoSignerNode));
    // Work it states for another tip counts at once: that tip may be on a
    // chain this node can follow. Back at the refused tip it is left out
    // again.
    states(&mut node, elsewhere);
    assert_eq!(view(&node, NOW).not_level, Some(Waiting::SignerNodeAhead));
    states(&mut node, on_branch);
    assert_eq!(view(&node, NOW).not_level, Some(Waiting::NoSignerNode));
    // Until it shows a tip on this node's chain.
    reach(
        &mut node,
        PeerDirection::Outbound,
        SIGNER_NODE,
        more,
        NOW + 3_600,
    );
    states(&mut node, on_branch);
    assert_eq!(view(&node, NOW).not_level, Some(Waiting::SignerNodeAhead));
    reach(&mut node, PeerDirection::Outbound, SIGNER_NODE, work, NOW);
    assert_eq!(view(&node, NOW).not_level, None);

    // A block being checked anywhere in the node: not level. With no
    // signer's node heard, that comes first.
    for count in [
        "/proof_verification_active",
        "/proof_verification_queued",
        "/proof_verification_remote_admission/active",
        "/proof_verification_remote_admission/queued",
        "/proof_verification_reconstruction_admission/active",
        "/proof_verification_reconstruction_admission/queued",
    ] {
        let mut document: serde_json::Value = serde_json::from_slice(&status(&node)).unwrap();
        *document.pointer_mut(count).unwrap() = 1.into();
        let busy = serde_json::to_vec(&document).unwrap();
        let busy_at = |now: u64| {
            node_view(&busy, &signer, &signer_nodes(), now)
                .unwrap()
                .unwrap()
                .not_level
        };
        assert_eq!(busy_at(NOW), Some(Waiting::BlockBeingChecked));
        assert_eq!(busy_at(NOW + 31), Some(Waiting::NoSignerNode));
    }

    // A lock on the tip is the floor; the signer's own vote is seen.
    let cast = votes(&node, [1, 2], 2, a2);
    node.submit_lock_votes(&cast).unwrap();
    let locked = view(&node, NOW);
    assert_eq!(locked.floor_height, Some(2));
    assert_eq!(locked.own_highest_vote, Some(2));
    assert_eq!(locked.not_level, None);

    // A locked block this node does not hold: it is moving, not level.
    let cast = votes(&node, [2, 3], 3, [0x77; 32]);
    node.submit_lock_votes(&cast).unwrap();
    assert_eq!(view(&node, NOW).not_level, Some(Waiting::LockedBlockAhead));

    // A key that is no signer, a node without locks, and no document.
    let stranger = destination_of(&key(9));
    assert!(matches!(
        node_view(&status(&node), &stranger, &signer_nodes(), NOW),
        Err(SignerError::NotASigner)
    ));
    assert!(matches!(
        node_view(b"{", &signer, &signer_nodes(), NOW),
        Ok(None)
    ));
    drop(node);
    clean_test_dir(&path);
    let node = Node::open(&path).unwrap();
    assert!(matches!(
        node_view(&status(&node), &signer, &signer_nodes(), NOW),
        Err(SignerError::LocksOff)
    ));
    drop(node);
    clean_test_dir(&path);
}

/// Block ids for a chain: `block(n)` is at height `n`.
fn block(height: u64) -> [u8; 32] {
    let mut id = [0xb0; 32];
    id[..8].copy_from_slice(&height.to_le_bytes());
    id
}

/// A level node whose tip is `block(height)` on the chain of `block`s.
fn at(height: u64) -> NodeView {
    NodeView {
        network_id: [1; 32],
        rules_id: [2; 32],
        start_height: 1,
        end_height: 1_000,
        height,
        recent: (0..=height.min(15))
            .map(|back| block(height - back))
            .collect(),
        floor_height: None,
        not_level: None,
        own_highest_vote: None,
    }
}

/// The same with another block at the tip, a sibling of `block(height)`.
fn at_sibling(height: u64) -> NodeView {
    let mut view = at(height);
    view.recent[0] = [0xee; 32];
    view
}

fn fresh(wait_secs: u64) -> Signer {
    Signer {
        wait: Duration::from_secs(wait_secs),
        voted_up_to: None,
        last_vote: None,
        recovery: None,
        seen: None,
        live_tip: None,
        off_last_vote_since: None,
    }
}

fn vote_for(view: &NodeView) -> Step {
    Step::Vote {
        height: view.height,
        block: view.recent[0],
    }
}

/// Carries out a vote step the way the running signer does.
fn cast(signer: &mut Signer, step: Step) {
    let Step::Vote { height, block } = step else {
        panic!("expected a vote, got {step:?}");
    };
    signer.voted(height, block);
}

#[test]
fn a_signer_votes_once_for_a_block_that_arrives_while_its_node_is_level() {
    let mut signer = fresh(30);
    let start = Instant::now();
    // The tip that was there when it started is never voted for.
    assert_eq!(
        signer.step(Some(&at(5)), start),
        Step::Wait(Waiting::TipNotLive)
    );
    assert_eq!(
        signer.step(Some(&at(5)), start),
        Step::Wait(Waiting::TipNotLive)
    );
    // The next block is.
    let step = signer.step(Some(&at(6)), start);
    assert_eq!(step, vote_for(&at(6)));
    cast(&mut signer, step);
    // Once.
    assert_eq!(
        signer.step(Some(&at(6)), start),
        Step::Wait(Waiting::AlreadyVoted)
    );
    let step = signer.step(Some(&at(7)), start);
    assert_eq!(step, vote_for(&at(7)));
    cast(&mut signer, step);

    // Never at a height it voted at, also for another block there.
    let mut signer = fresh(0);
    signer.voted_up_to = Some(7);
    signer.step(Some(&at(6)), start);
    assert_eq!(
        signer.step(Some(&at(7)), start),
        Step::Wait(Waiting::AlreadyVoted)
    );
    assert_eq!(signer.step(Some(&at(8)), start), vote_for(&at(8)));
}

#[test]
fn a_signer_does_not_vote_for_a_tip_its_node_jumped_or_switched_to() {
    let start = Instant::now();
    // Two blocks at once: the node was behind.
    let mut signer = fresh(30);
    signer.step(Some(&at(5)), start);
    assert_eq!(
        signer.step(Some(&at(7)), start),
        Step::Wait(Waiting::TipNotLive)
    );
    // The block after that arrives alone and is voted for.
    assert_eq!(signer.step(Some(&at(8)), start), vote_for(&at(8)));

    // Another block at the same height replaces the tip.
    let mut signer = fresh(30);
    signer.step(Some(&at(5)), start);
    assert_eq!(
        signer.step(Some(&at_sibling(5)), start),
        Step::Wait(Waiting::TipNotLive)
    );

    // The node was never seen level at the tip before: the next tip is not
    // live.
    for reason in [
        Waiting::SignerNodeAhead,
        Waiting::NoSignerNode,
        Waiting::LockedBlockAhead,
        Waiting::BlockBeingChecked,
    ] {
        let mut signer = fresh(30);
        let mut behind = at(5);
        behind.not_level = Some(reason);
        assert_eq!(
            signer.step(Some(&at(4)), start),
            Step::Wait(Waiting::TipNotLive)
        );
        assert_eq!(signer.step(Some(&behind), start), Step::Wait(reason));
        assert_eq!(
            signer.step(Some(&at(6)), start),
            Step::Wait(Waiting::TipNotLive)
        );
        assert_eq!(signer.step(Some(&at(7)), start), vote_for(&at(7)));
    }

    // A poll that read nothing counts as not level.
    let mut signer = fresh(30);
    signer.step(Some(&at(5)), start);
    assert_eq!(
        signer.step(None, start),
        Step::Wait(Waiting::NodeUnreachable)
    );
    assert_eq!(
        signer.step(Some(&at(6)), start),
        Step::Wait(Waiting::TipNotLive)
    );
}

#[test]
fn the_next_block_is_live_though_its_arrival_shows_first() {
    let start = Instant::now();
    let reading = |height: u64, reason: Waiting| {
        let mut view = at(height);
        view.not_level = Some(reason);
        view
    };
    // The node was seen level at the tip. Then, before the next block is
    // the tip, polls show it being checked, or another signer's node that
    // already has it.
    for reason in [Waiting::BlockBeingChecked, Waiting::SignerNodeAhead] {
        let mut signer = fresh(30);
        signer.step(Some(&at(5)), start);
        assert_eq!(
            signer.step(Some(&reading(5, reason)), start),
            Step::Wait(reason)
        );
        assert_eq!(
            signer.step(Some(&reading(5, reason)), start),
            Step::Wait(reason)
        );
        assert_eq!(signer.step(Some(&at(6)), start), vote_for(&at(6)));
    }

    // A locked block ahead is different: the tip that follows is reached by
    // a lock. So is a while with no other signer's node heard: a block that
    // arrives then, they may not have seen. Even when the node is level
    // again at the tip that follows.
    for reason in [Waiting::LockedBlockAhead, Waiting::NoSignerNode] {
        let mut signer = fresh(30);
        signer.step(Some(&at(5)), start);
        assert_eq!(
            signer.step(Some(&reading(5, reason)), start),
            Step::Wait(reason)
        );
        assert_eq!(
            signer.step(Some(&at(6)), start),
            Step::Wait(Waiting::TipNotLive)
        );
        // The block after that one is live again.
        assert_eq!(signer.step(Some(&at(7)), start), vote_for(&at(7)));
    }

    // A hidden branch with more work comes out as the next block arrives:
    // another signer's node states more work. The block is live but is not
    // voted for while that holds, and the branch the node then moves to is
    // not live.
    let mut signer = fresh(30);
    signer.step(Some(&at(5)), start);
    let ahead = Step::Wait(Waiting::SignerNodeAhead);
    assert_eq!(
        signer.step(Some(&reading(6, Waiting::SignerNodeAhead)), start),
        ahead
    );
    assert_eq!(
        signer.step(Some(&reading(6, Waiting::SignerNodeAhead)), start),
        ahead
    );
    assert_eq!(
        signer.step(Some(&branch(5, 7)), start),
        Step::Wait(Waiting::TipNotLive)
    );
}

#[test]
fn a_signer_never_votes_at_or_below_a_vote_of_its_own_that_its_node_holds() {
    let start = Instant::now();
    // Its record knows of no vote; its node holds one at height 8.
    let held = |height: u64| {
        let mut view = at(height);
        view.own_highest_vote = Some(8);
        view
    };
    let mut signer = fresh(30);
    signer.step(Some(&held(6)), start);
    assert_eq!(
        signer.step(Some(&held(7)), start),
        Step::Wait(Waiting::AlreadyVoted)
    );
    assert_eq!(
        signer.step(Some(&held(8)), start),
        Step::Wait(Waiting::AlreadyVoted)
    );
    assert_eq!(signer.step(Some(&held(9)), start), vote_for(&held(9)));
}

#[test]
fn a_live_tip_is_voted_for_as_soon_as_the_node_is_level_again() {
    let start = Instant::now();
    let mut signer = fresh(30);
    signer.step(Some(&at(5)), start);
    // The block arrives, and at that moment another signer's node is ahead.
    let mut ahead = at(6);
    ahead.not_level = Some(Waiting::SignerNodeAhead);
    assert_eq!(
        signer.step(Some(&ahead), start),
        Step::Wait(Waiting::SignerNodeAhead)
    );
    assert_eq!(signer.step(Some(&at(6)), start), vote_for(&at(6)));
}

#[test]
fn a_signer_votes_only_at_the_heights_where_blocks_are_locked() {
    let start = Instant::now();
    let narrow = |height: u64| {
        let mut view = at(height);
        view.start_height = 6;
        view.end_height = 8;
        view
    };
    let mut signer = fresh(30);
    signer.step(Some(&narrow(4)), start);
    assert_eq!(
        signer.step(Some(&narrow(5)), start),
        Step::Wait(Waiting::OutsideHeights)
    );
    assert_eq!(signer.step(Some(&narrow(6)), start), vote_for(&narrow(6)));
    assert_eq!(signer.step(Some(&narrow(7)), start), vote_for(&narrow(7)));
    assert_eq!(
        signer.step(Some(&narrow(8)), start),
        Step::Wait(Waiting::OutsideHeights)
    );
}

/// A chain that leaves the chain of `block`s after height `fork`: the tip at
/// `height` and its ancestors down to `fork + 1` are other blocks.
fn branch(fork: u64, height: u64) -> NodeView {
    let mut view = at(height);
    for back in 0..(height - fork) {
        view.recent[back as usize] = [0xc0 + (height - back) as u8; 32];
    }
    view
}

#[test]
fn a_signer_waits_before_it_votes_for_a_tip_that_does_not_build_on_its_last_vote() {
    let start = Instant::now();
    let after = |secs: u64| start + Duration::from_secs(secs);
    let voted_at_6 = || {
        let mut signer = fresh(30);
        signer.step(Some(&at(5)), start);
        let step = signer.step(Some(&at(6)), start);
        cast(&mut signer, step);
        signer
    };

    // Building on the last vote: no wait.
    let mut signer = voted_at_6();
    assert_eq!(signer.step(Some(&at(7)), start), vote_for(&at(7)));

    // The node moves to a branch that leaves below the vote.
    let mut signer = voted_at_6();
    assert_eq!(
        signer.step(Some(&branch(5, 7)), after(1)),
        Step::Wait(Waiting::TipNotLive)
    );
    // Its next block is live, and held.
    let hold = Step::Wait(Waiting::HoldingForLastVote);
    assert_eq!(signer.step(Some(&branch(5, 8)), after(2)), hold);
    assert_eq!(signer.step(Some(&branch(5, 8)), after(30)), hold);
    // Thirty seconds after the tip first left the vote's chain.
    assert_eq!(
        signer.step(Some(&branch(5, 8)), after(31)),
        vote_for(&branch(5, 8))
    );

    // A break starts the wait over: the node back on the vote's chain.
    let mut signer = voted_at_6();
    signer.step(Some(&branch(5, 7)), after(1));
    signer.step(Some(&at(7)), after(20));
    signer.step(Some(&branch(5, 7)), after(21));
    assert_eq!(signer.step(Some(&branch(5, 8)), after(32)), hold);
    assert_eq!(signer.step(Some(&branch(5, 8)), after(50)), hold);
    assert_eq!(
        signer.step(Some(&branch(5, 8)), after(51)),
        vote_for(&branch(5, 8))
    );

    // So does a poll that read nothing.
    let mut signer = voted_at_6();
    signer.step(Some(&branch(5, 7)), after(1));
    signer.step(None, after(20));
    signer.step(Some(&branch(5, 7)), after(21));
    assert_eq!(signer.step(Some(&branch(5, 8)), after(50)), hold);
    assert_eq!(
        signer.step(Some(&branch(5, 8)), after(51)),
        vote_for(&branch(5, 8))
    );

    // A locked block at or above the vote's height overrules the vote: no
    // wait. One below it does not.
    for (floor, expected) in [(5, hold), (6, vote_for(&branch(5, 8)))] {
        let mut signer = voted_at_6();
        let floored = |height: u64| {
            let mut view = branch(5, height);
            view.floor_height = Some(floor);
            view
        };
        signer.step(Some(&floored(7)), after(1));
        assert_eq!(signer.step(Some(&floored(8)), after(2)), expected);
    }

    // A last vote too far back to see is treated as not built on.
    let mut signer = fresh(30);
    signer.last_vote = Some((6, block(6)));
    signer.voted_up_to = Some(6);
    signer.step(Some(&at(40)), after(1));
    assert_eq!(signer.step(Some(&at(41)), after(2)), hold);
    assert_eq!(signer.step(Some(&at(41)), after(31)), vote_for(&at(41)));
}

#[test]
fn a_signer_that_lost_its_record_is_silent_for_ten_blocks() {
    let start = Instant::now();
    let silent = Step::Wait(Waiting::LostRecord);
    let lost = || {
        let mut signer = fresh(30);
        signer.recovery = Some(Recovery::default());
        signer
    };

    // Ten blocks past the height where the node first was level.
    let mut signer = lost();
    let mut behind = at(20);
    behind.not_level = Some(Waiting::SignerNodeAhead);
    assert_eq!(signer.step(Some(&behind), start), silent);
    let mut behind = at(40);
    behind.not_level = Some(Waiting::SignerNodeAhead);
    assert_eq!(signer.step(Some(&behind), start), silent);
    assert_eq!(signer.step(Some(&at(50)), start), silent);
    assert_eq!(signer.step(Some(&at(59)), start), silent);
    assert_eq!(signer.step(Some(&at(60)), start), Step::Floor(60));
    signer.recovered(60);
    assert_eq!(
        signer.step(Some(&at(60)), start),
        Step::Wait(Waiting::AlreadyVoted)
    );
    assert_eq!(signer.step(Some(&at(61)), start), vote_for(&at(61)));

    // And past the highest vote of its own that the node holds, whenever
    // the node shows it.
    let mut signer = lost();
    assert_eq!(signer.step(Some(&at(50)), start), silent);
    let mut holds = at(59);
    holds.own_highest_vote = Some(55);
    assert_eq!(signer.step(Some(&holds), start), silent);
    assert_eq!(signer.step(Some(&at(60)), start), silent);
    assert_eq!(signer.step(Some(&at(64)), start), silent);
    assert_eq!(signer.step(Some(&at(65)), start), Step::Floor(65));
}

fn vote_at(seed: u8, height: u64) -> LockVote {
    LockVote::sign(&key(seed), &[1; 32], &[2; 32], height, block(height), NOW)
}

#[test]
fn the_record_keeps_every_vote_and_refuses_what_it_cannot_trust() {
    let directory = test_dir("lock-signer-record");
    clean_test_dir(&directory);
    std::fs::create_dir(&directory).unwrap();
    let path = directory.join("record");
    let signer = destination_of(&key(1));

    let mut record = Record::create(&path, &signer, false).unwrap();
    assert!(
        Record::create(&path, &signer, false).is_err(),
        "never replaced"
    );
    record.vote(&vote_at(1, 4)).unwrap();
    record.vote(&vote_at(1, 9)).unwrap();
    drop(record);
    let record = Record::open(&path, &signer).unwrap();
    assert_eq!(record.voted_up_to, Some(9));
    assert_eq!(record.last_vote, Some((9, block(9))));
    assert!(!record.recovering);
    let signer_state = Signer::new(Duration::from_secs(30), &record);
    assert_eq!(signer_state.voted_up_to, Some(9));
    assert_eq!(signer_state.last_vote, Some((9, block(9))));
    assert!(signer_state.recovery.is_none());
    drop(record);
    let good = std::fs::read_to_string(&path).unwrap();

    // Another key's record, also one that holds no vote yet.
    assert!(Record::open(&path, &destination_of(&key(2))).is_err());
    let empty = directory.join("empty");
    drop(Record::create(&empty, &destination_of(&key(2)), false).unwrap());
    assert!(Record::open(&empty, &signer).is_err());
    // A last line that is not whole, a vote out of order, a vote by another
    // key, a line that is not understood, and no file.
    let vote_line = |vote: LockVote| format!("vote {}\n", hex::encode(vote.encode()));
    for damaged in [
        good.trim_end().to_owned(),
        good[..good.len() - 10].to_owned(),
        format!("{good}{}", vote_line(vote_at(1, 9))),
        format!("{good}{}", vote_line(vote_at(1, 3))),
        format!("{good}{}", vote_line(vote_at(2, 12))),
        format!("{good}floor 12\n"),
        format!("{good}recovering\n"),
        format!("{good}\n"),
        String::new(),
    ] {
        std::fs::write(&path, &damaged).unwrap();
        assert!(Record::open(&path, &signer).is_err(), "{damaged:?}");
    }
    std::fs::remove_file(&path).unwrap();
    assert!(Record::open(&path, &signer).is_err());

    // A record that replaces a lost one stays silent across restarts until
    // its floor is written.
    let record = Record::create(&path, &signer, true).unwrap();
    assert!(record.recovering);
    drop(record);
    let mut record = Record::open(&path, &signer).unwrap();
    assert!(record.recovering);
    assert!(Signer::new(Duration::ZERO, &record).recovery.is_some());
    record.floor(70).unwrap();
    record.vote(&vote_at(1, 71)).unwrap();
    drop(record);
    let record = Record::open(&path, &signer).unwrap();
    assert!(!record.recovering);
    assert_eq!(record.voted_up_to, Some(71));
    // A vote at or below the floor is out of place.
    let text = std::fs::read_to_string(&path).unwrap();
    let floored = text.replace(&vote_line(vote_at(1, 71)), &vote_line(vote_at(1, 70)));
    assert_ne!(floored, text);
    drop(record);
    std::fs::write(&path, floored).unwrap();
    assert!(Record::open(&path, &signer).is_err());
    clean_test_dir(&directory);
}

fn serve(node: Node) -> (Arc<Mutex<Node>>, SocketAddr, crate::RpcServerHandle) {
    let shared = Arc::new(Mutex::new(node));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = listener.local_addr().unwrap();
    let server = spawn_rpc_server_with_listener(Arc::clone(&shared), listener).unwrap();
    (shared, endpoint, server)
}

fn config(directory: &Path, rpc: SocketAddr) -> SignerConfig {
    SignerConfig {
        directory: directory.to_path_buf(),
        rpc,
        signer_nodes: signer_nodes(),
        wait_secs: DEFAULT_WAIT_SECS,
        lost_record: false,
    }
}

/// Has the node just have reached another signer's node that is not ahead.
fn level(node: &Mutex<Node>) {
    let mut node = node.lock().unwrap();
    reach(
        &mut node,
        PeerDirection::Outbound,
        SIGNER_NODE,
        ChainWork::ZERO,
        unix_now(),
    );
}

fn grow(node: &Mutex<Node>, miner_seed: u8) -> [u8; 32] {
    let mut node = node.lock().unwrap();
    let tip = node.state.tip();
    add(&mut node, tip, miner_seed)
}

#[test]
fn two_signers_beside_a_node_lock_its_new_block_and_keep_to_their_records() {
    let root = test_dir("lock-signer-run");
    clean_test_dir(&root);
    std::fs::create_dir(&root).unwrap();
    let directories = [root.join("first"), root.join("second")];
    let first = create_signer(&directories[0]).unwrap();
    let second = create_signer(&directories[1]).unwrap();
    assert!(create_signer(&directories[0]).is_err(), "never replaced");
    let signers = vec![first, second, destination_of(&key(3))];
    let rules = LockRules::new(signers, 2, 1, 1_000_000, LOCK_WINDOW_SECS).unwrap();

    let mut node = Node::open(root.join("node")).unwrap();
    node.enable_block_locks(rules).unwrap();
    let genesis = node.params.genesis_hash;
    add(&mut node, genesis, 0x11);
    let (node, rpc, server) = serve(node);
    let floor = |node: &Mutex<Node>| node.lock().unwrap().lock_floor();

    // Set up wrong: not this machine's node, no other signer, too long a wait.
    let mut far = config(&directories[0], rpc);
    far.rpc = "192.0.2.1:1".parse().unwrap();
    assert!(matches!(
        RunningSigner::open(far),
        Err(SignerError::Config(_))
    ));
    let mut alone = config(&directories[0], rpc);
    alone.signer_nodes.clear();
    assert!(matches!(
        RunningSigner::open(alone),
        Err(SignerError::Config(_))
    ));
    let mut slow = config(&directories[0], rpc);
    slow.wait_secs = MAX_WAIT_SECS + 1;
    assert!(matches!(
        RunningSigner::open(slow),
        Err(SignerError::Config(_))
    ));
    let mut hasty = config(&directories[0], rpc);
    hasty.wait_secs = DEFAULT_WAIT_SECS - 1;
    assert!(matches!(
        RunningSigner::open(hasty),
        Err(SignerError::Config(_))
    ));

    let mut one = RunningSigner::open(config(&directories[0], rpc)).unwrap();
    let mut two = RunningSigner::open(config(&directories[1], rpc)).unwrap();
    assert_eq!(one.public_key(), first);
    // A second signer program on a directory does not start.
    assert!(matches!(
        RunningSigner::open(config(&directories[0], rpc)),
        Err(SignerError::Config(_))
    ));
    // No other signer's node reached, then the tip that was already there.
    assert_eq!(one.poll().unwrap(), Polled::Waiting(Waiting::NoSignerNode));
    level(&node);
    assert_eq!(one.poll().unwrap(), Polled::Waiting(Waiting::TipNotLive));
    assert_eq!(two.poll().unwrap(), Polled::Waiting(Waiting::TipNotLive));

    // A new block: the first vote does not lock it, the second does.
    let a2 = grow(&node, 0x12);
    level(&node);
    let voted = Polled::Voted {
        height: 2,
        block: a2,
        taken: true,
    };
    assert_eq!(one.poll().unwrap(), voted);
    assert_eq!(floor(&node), None);
    assert_eq!(two.poll().unwrap(), voted);
    assert_eq!(floor(&node), Some((2, a2)));
    assert_eq!(one.poll().unwrap(), Polled::Waiting(Waiting::AlreadyVoted));

    // After a restart a signer keeps its record and waits for a new block.
    drop(one);
    let mut one = RunningSigner::open(config(&directories[0], rpc)).unwrap();
    level(&node);
    assert_eq!(one.poll().unwrap(), Polled::Waiting(Waiting::TipNotLive));
    let a3 = grow(&node, 0x13);
    level(&node);
    assert_eq!(
        one.poll().unwrap(),
        Polled::Voted {
            height: 3,
            block: a3,
            taken: true,
        }
    );
    let record = std::fs::read_to_string(directories[0].join(RECORD_FILE)).unwrap();
    assert_eq!(record.lines().count(), 3, "{record}");

    // The second signer loses its record. It starts a new one only when
    // told to, and only where none is.
    drop(two);
    let mut lost = config(&directories[1], rpc);
    lost.lost_record = true;
    assert!(RunningSigner::open(lost.clone()).is_err());
    std::fs::remove_file(directories[1].join(RECORD_FILE)).unwrap();
    assert!(RunningSigner::open(config(&directories[1], rpc)).is_err());
    let mut two = RunningSigner::open(lost).unwrap();
    // Silent until ten blocks past the height where its node first was
    // level (3), which is above its own vote that the node holds (2).
    let silent = Polled::Waiting(Waiting::LostRecord);
    level(&node);
    assert_eq!(two.poll().unwrap(), silent);
    for seed in 0..9 {
        grow(&node, 0x20 + seed);
        level(&node);
        assert_eq!(two.poll().unwrap(), silent);
    }
    // Also across a restart, which starts the count over.
    drop(two);
    let mut two = RunningSigner::open(config(&directories[1], rpc)).unwrap();
    grow(&node, 0x30);
    level(&node);
    assert_eq!(two.poll().unwrap(), silent);
    for seed in 0..9 {
        grow(&node, 0x40 + seed);
        level(&node);
        assert_eq!(two.poll().unwrap(), silent);
    }
    let tip = grow(&node, 0x50);
    level(&node);
    assert_eq!(two.poll().unwrap(), Polled::Recovered(23));
    assert_eq!(two.poll().unwrap(), Polled::Waiting(Waiting::AlreadyVoted));
    let next = grow(&node, 0x51);
    assert_ne!(next, tip);
    level(&node);
    assert_eq!(
        two.poll().unwrap(),
        Polled::Voted {
            height: 24,
            block: next,
            taken: true,
        }
    );

    // A signer whose key the node does not list stops with an error.
    let stranger = root.join("stranger");
    create_signer(&stranger).unwrap();
    let mut stranger = RunningSigner::open(config(&stranger, rpc)).unwrap();
    assert!(matches!(stranger.poll(), Err(SignerError::NotASigner)));

    server.stop().unwrap();
    // With the node gone a signer waits.
    assert_eq!(
        one.poll().unwrap(),
        Polled::Waiting(Waiting::NodeUnreachable)
    );
    drop((one, two, stranger, node));
    clean_test_dir(&root);
}

#[test]
fn a_vote_is_handed_over_only_while_it_is_young() {
    let path = test_dir("lock-signer-send");
    clean_test_dir(&path);
    let mut node = open(&path);
    let genesis = node.params.genesis_hash;
    let a1 = add(&mut node, genesis, 0x11);
    let network_id = node.params.network_id;
    let (node, rpc, server) = serve(node);
    let held = |node: &Mutex<Node>| {
        let status = node.lock().unwrap().block_locks_status().unwrap();
        let votes = status.signers.iter().filter_map(|s| s.highest_vote_height);
        votes.count()
    };
    let signed =
        |seed: u8, time: u64| LockVote::sign(&key(seed), &network_id, rules().id(), 1, a1, time);

    // Signed just now: taken.
    assert!(hand_over(rpc, &signed(1, unix_now())));
    assert_eq!(held(&node), 1);
    // Older than the send window: never sent.
    assert!(!hand_over(
        rpc,
        &signed(2, unix_now() - SEND_WINDOW_SECS - 1)
    ));
    assert_eq!(held(&node), 1);
    // A vote the node refuses is not reported as taken.
    let mut forged = signed(3, unix_now());
    forged.signature[0] ^= 1;
    assert!(!hand_over(rpc, &forged));
    assert_eq!(held(&node), 1);

    // A node that does not answer: tried while the vote is young, then
    // given up for good.
    server.stop().unwrap();
    let started = Instant::now();
    assert!(!hand_over(rpc, &signed(2, unix_now())));
    assert!(started.elapsed() >= Duration::from_secs(SEND_WINDOW_SECS));
    assert!(started.elapsed() < Duration::from_secs(SEND_WINDOW_SECS + 10));
    drop(node);
    clean_test_dir(&path);
}
