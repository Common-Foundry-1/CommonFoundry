//! Lock votes between peers, and peers on a branch a lock refuses.

use k256::schnorr::SigningKey;

use super::*;
use crate::block_lock::LockRules;
use crate::peer::{ChainWork, mark_nonce_for_lock_votes};
use crate::tests::clean_test_dir;
use crate::work_gate::test_support::install;
use crate::work_gate::tests::{cpu, devnet, mine, shared};

const SOURCE_NONCE: [u8; 32] = [0x71; 32];
const TARGET_NONCE: [u8; 32] = [0x72; 32];
/// The time on test votes.
const NOON: u64 = 1_800_000_000;

fn limits() -> PeerLimits {
    PeerLimits {
        connect_timeout: Duration::from_secs(1),
        idle_timeout: Duration::from_secs(2),
        total_timeout: Duration::from_secs(10),
        ..PeerLimits::default()
    }
}

fn key(seed: u8) -> SigningKey {
    SigningKey::from_slice(&[seed; 32]).unwrap()
}

/// Signers 1 to 3, two needed, from height 1.
fn rules() -> LockRules {
    let signers = (1..=3).map(|seed| key(seed).verifying_key().to_bytes().into());
    LockRules::new(signers.collect(), 2, 1, 1_000_000, 120).unwrap()
}

fn vote(node: &Node, signer: u8, block: &Block) -> LockVote {
    LockVote::sign(
        &key(signer),
        &node.params.network_id,
        rules().id(),
        block.challenge.height,
        block.block_id(),
        NOON,
    )
}

/// Signers 1 and 2 vote for `block`.
fn lock(node: &Node, block: &Block) -> Vec<LockVote> {
    vec![vote(node, 1, block), vote(node, 2, block)]
}

fn place(block: &Block) -> LockPlace {
    (block.challenge.height, block.block_id())
}

/// A hello nonce of a node that trades lock votes, or of a release that
/// does not.
fn nonce(nonce: [u8; 32], trades_votes: bool) -> Option<[u8; 32]> {
    Some(if trades_votes {
        mark_nonce_for_lock_votes(nonce)
    } else {
        nonce
    })
}

/// Serves `source` on loopback and runs one sync session from `target`.
/// `source_trades_votes` is what the source's hello says of it.
fn sync_once(
    source: &Arc<Mutex<Node>>,
    target: &Arc<Mutex<Node>>,
    source_trades_votes: bool,
) -> (Result<SyncReport, P2pError>, SocketAddr) {
    let socket = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = socket.local_addr().unwrap();
    let listener = spawn_inbound_listener_inner(
        Arc::clone(source),
        socket,
        limits(),
        nonce(SOURCE_NONCE, source_trades_votes),
    )
    .unwrap();
    let result = sync_from_peer_once_inner_with_policy(
        Arc::clone(target),
        address,
        limits(),
        PeerAddressPolicy::PrivateOnly,
        nonce(TARGET_NONCE, true),
        None,
        false,
    );
    listener.stop().unwrap();
    (result, address)
}

/// A source and a target that both store `blocks` mined now.
fn pair(label: &str, blocks: u64) -> (Vec<Block>, [std::path::PathBuf; 2], [Node; 2]) {
    let now = unix_time_seconds().unwrap();
    let (source_path, mut source) = devnet(&format!("{label}-source"));
    let chain = mine(&mut source, blocks, now);
    let (path, mut node) = devnet(&format!("{label}-target"));
    for (offset, block) in chain.iter().enumerate() {
        node.submit_block(block.clone(), now + offset as u64)
            .unwrap();
    }
    (chain, [source_path, path], [source, node])
}

#[test]
fn two_nodes_trade_lock_votes_in_one_session() {
    let (chain, paths, [mut source, mut node]) = pair("lock-votes-trade", 3);
    source.enable_block_locks(rules()).unwrap();
    node.enable_block_locks(rules()).unwrap();
    // The source holds a lock on block 2, the target one vote for block 3.
    source.submit_lock_votes(&lock(&source, &chain[1])).unwrap();
    let waiting = vote(&node, 3, &chain[2]);
    node.submit_lock_votes(&[waiting]).unwrap();
    assert_eq!(node.best_lock(), None);
    let (source, node) = (shared(source), shared(node));

    sync_once(&source, &node, true).0.unwrap();

    assert_eq!(node.lock().unwrap().lock_floor(), Some(place(&chain[1])));
    {
        let mut source = source.lock().unwrap();
        assert!(source.lock_votes_for_peer(None).contains(&waiting));
        // With one more vote the source has the lock the target's vote is in.
        let second = vote(&source, 1, &chain[2]);
        source.submit_lock_votes(&[second]).unwrap();
        assert_eq!(source.lock_floor(), Some(place(&chain[2])));
    }
    drop((source, node));
    paths.iter().for_each(|path| clean_test_dir(path));
}

#[test]
fn a_peer_whose_hello_has_no_mark_is_sent_no_lock_message() {
    let (chain, paths, [mut source, mut node]) = pair("lock-votes-unmarked", 3);
    source.enable_block_locks(rules()).unwrap();
    node.enable_block_locks(rules()).unwrap();
    source.submit_lock_votes(&lock(&source, &chain[1])).unwrap();
    let waiting = vote(&node, 3, &chain[2]);
    node.submit_lock_votes(&[waiting]).unwrap();
    // One more block at the source: the session still syncs blocks.
    let next = mine(&mut source, 1, unix_time_seconds().unwrap() + 10).remove(0);
    let (source, node) = (shared(source), shared(node));

    // The source would answer, so a lock here would show it was asked.
    let report = sync_once(&source, &node, false).0.unwrap();

    assert_eq!(report.accepted_blocks, 1);
    assert_eq!(node.lock().unwrap().state.tip(), next.block_id());
    assert_eq!(node.lock().unwrap().best_lock(), None);
    assert!(
        !source
            .lock()
            .unwrap()
            .lock_votes_for_peer(None)
            .contains(&waiting)
    );
    drop((source, node));
    paths.iter().for_each(|path| clean_test_dir(path));
}

#[test]
fn a_node_with_locks_off_answers_with_nothing_and_asks_for_nothing() {
    let (chain, paths, [mut source, mut node]) = pair("lock-votes-off", 3);
    node.enable_block_locks(rules()).unwrap();
    node.submit_lock_votes(&lock(&node, &chain[1])).unwrap();
    let next = mine(&mut source, 1, unix_time_seconds().unwrap() + 10).remove(0);
    let (source, node) = (shared(source), shared(node));

    // Asked by a node with locks on: the session goes on to its blocks.
    let report = sync_once(&source, &node, true).0.unwrap();
    assert_eq!(report.accepted_blocks, 1);
    assert_eq!(node.lock().unwrap().state.tip(), next.block_id());
    assert_eq!(node.lock().unwrap().lock_floor(), Some(place(&chain[1])));
    assert!(!source.lock().unwrap().block_locks_on());

    // The other way round it asks for nothing and is sent nothing.
    sync_once(&node, &source, true).0.unwrap();
    assert_eq!(source.lock().unwrap().best_lock(), None);
    drop((source, node));
    paths.iter().for_each(|path| clean_test_dir(path));
}

#[test]
fn a_branch_stored_before_its_lock_was_known_is_refused_where_it_grows() {
    let now = unix_time_seconds().unwrap();
    let (main_path, mut main_source) = devnet("lock-stored-branch-main");
    let main = mine(&mut main_source, 3, now);
    // Heights 2 to 6 off block 1, on a node of a release without locks that
    // stores the other chain too.
    let (source_path, mut source) = devnet("lock-stored-branch-source");
    source.submit_block(main[0].clone(), now).unwrap();
    let branch = mine(&mut source, 5, now + 500);
    for block in &main[1..] {
        source.submit_block(block.clone(), now + 600).unwrap();
    }
    // This node took the branch in first, as the chain with the most work,
    // and moved to the locked chain when it heard the votes.
    let (path, mut node) = devnet("lock-stored-branch-target");
    node.submit_block(main[0].clone(), now).unwrap();
    for (offset, block) in branch.iter().enumerate() {
        node.submit_block(block.clone(), now + 500 + offset as u64)
            .unwrap();
    }
    for block in &main[1..] {
        node.submit_block(block.clone(), now + 600).unwrap();
    }
    assert_eq!(node.state.tip(), branch[4].block_id());
    node.enable_block_locks(rules()).unwrap();
    node.submit_lock_votes(&lock(&node, &main[2])).unwrap();
    assert_eq!(node.state.tip(), main[2].block_id());
    let (source, node) = (shared(source), shared(node));

    // The peer's tip is a block this node stores: nothing is refused.
    let (known, quiet) = sync_once(&source, &node, false);
    assert!(known.is_ok(), "{known:?}");
    assert!(!dialed(&node, quiet).unwrap().on_invalid_chain);

    // The branch grows by a block, and that block is refused.
    let next = mine(&mut source.lock().unwrap(), 1, now + 700).remove(0);
    let (grown, address) = sync_once(&source, &node, false);
    assert!(
        matches!(&grown, Err(P2pError::Node(NodeError::BelowLockFloor(id))) if *id == next.block_id()),
        "{grown:?}"
    );
    let marked = dialed(&node, address).unwrap();
    assert!(marked.on_invalid_chain && marked.remote_work_on_refused_branch);
    assert_eq!(node.lock().unwrap().state.tip(), main[2].block_id());

    drop((source, node, main_source));
    for path in [main_path, source_path, path] {
        clean_test_dir(&path);
    }
}

#[test]
fn a_node_with_locks_off_sends_no_lock_message_to_a_peer_that_trades_votes() {
    let (path, node) = devnet("lock-votes-off-silent");
    let hello = PeerHello {
        node_nonce: mark_nonce_for_lock_votes(SOURCE_NONCE),
        ..node.peer_hello()
    };
    let node = shared(node);
    let socket = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = socket.local_addr().unwrap();
    // A peer whose hello says it trades lock votes. It notes what it is sent
    // first in each of two sessions and answers nothing.
    let peer = thread::spawn(move || {
        let mut first = Vec::new();
        for _ in 0..2 {
            let (stream, _) = socket.accept().unwrap();
            let session = PeerSession::new(hello, limits()).unwrap();
            let mut connection = PeerConnection::from_stream(stream, session).unwrap();
            connection.send_hello().unwrap();
            assert!(matches!(
                connection.receive().unwrap(),
                PeerMessage::Hello(_)
            ));
            first.push(connection.receive().ok());
        }
        first
    });

    let sync = sync_from_peer_once_inner_with_policy(
        Arc::clone(&node),
        address,
        limits(),
        PeerAddressPolicy::PrivateOnly,
        nonce(TARGET_NONCE, true),
        None,
        false,
    );
    let relay = relay_blocks_to_peer_once_inner_with_policy(
        Arc::clone(&node),
        address,
        limits(),
        PeerAddressPolicy::PrivateOnly,
        nonce(TARGET_NONCE, true),
        None,
    );
    let first = peer.join().unwrap();
    // Each session goes straight to what a release without locks sends.
    assert!(
        matches!(first[0], Some(PeerMessage::GetHeaders { .. })),
        "{first:?} {sync:?}"
    );
    assert!(
        matches!(first[1], Some(PeerMessage::GetMempool)),
        "{first:?} {relay:?}"
    );
    drop(node);
    clean_test_dir(&path);
}

#[test]
fn a_peer_on_a_branch_below_the_locked_block_is_not_charged_downloaded_from_again_or_taken_as_ahead()
 {
    let now = unix_time_seconds().unwrap();
    let (main_path, mut main_source) = devnet("lock-refused-main");
    let main = mine(&mut main_source, 3, now);
    // Heights 2 to 6 off block 1, with more work than the locked chain. Its
    // node runs a release without locks and stores the locked chain too.
    let (source_path, mut source) = devnet("lock-refused-source");
    source.submit_block(main[0].clone(), now).unwrap();
    let branch = mine(&mut source, 5, now + 500);
    for block in &main[1..] {
        source.submit_block(block.clone(), now + 600).unwrap();
    }
    assert_eq!(source.state.tip(), branch[4].block_id());
    let (path, mut node) = devnet("lock-refused-target");
    for (offset, block) in main.iter().enumerate() {
        node.submit_block(block.clone(), now + offset as u64)
            .unwrap();
    }
    node.enable_block_locks(rules()).unwrap();
    node.submit_lock_votes(&lock(&node, &main[1])).unwrap();
    let refused = branch[0].block_id();
    // Under the release work rule, with an engine that would compute the
    // branch's work if it were asked to.
    let engine = cpu();
    for block in &branch {
        engine.answer(block, true);
    }
    install(&mut node, None, Some(engine.clone()), None);
    let (source, node) = (shared(source), shared(node));
    let preverifier = node.lock().unwrap().block_preverifier();
    let proofs_checked = || {
        (
            preverifier.prefetched_blocks.load(Ordering::Relaxed),
            preverifier.worker_dispatches.load(Ordering::Relaxed),
        )
    };
    let proofs_checked_before = proofs_checked();

    // The first block of the branch is downloaded once and refused.
    let (first, address) = sync_once(&source, &node, false);
    assert!(
        matches!(&first, Err(P2pError::Node(NodeError::BelowLockFloor(id))) if *id == refused),
        "{first:?}"
    );
    assert_eq!(
        outbound_reputation_penalty(first.as_ref().unwrap_err()).0,
        0
    );
    assert_eq!(
        engine.block_calls(),
        0,
        "no work of a refused window is computed"
    );
    assert_eq!(
        proofs_checked(),
        proofs_checked_before,
        "nor is any of its proofs checked"
    );
    // Nothing of it was checked, so its peer is not asked again for a while.
    let security = PeerSecurity::default();
    hold_off_outbound_peer_after(&security, address, &first);
    assert!(
        security
            .in_sync_holdoff_at(address.ip(), Instant::now())
            .unwrap()
    );

    // After that it is not downloaded again, and nothing is held against
    // the peer.
    let (second, again) = sync_once(&source, &node, false);
    assert!(
        matches!(&second, Err(P2pError::BelowLockFloorInventory(id)) if *id == refused),
        "{second:?}"
    );
    // That session marks its peer as the first did.
    let marked = dialed(&node, again).unwrap();
    assert!(marked.on_invalid_chain && marked.remote_work_on_refused_branch);
    assert_eq!(
        outbound_reputation_penalty(second.as_ref().unwrap_err()).0,
        0
    );
    let security = PeerSecurity::default();
    hold_off_outbound_peer_after(&security, address, &second);
    assert!(
        !security
            .in_sync_holdoff_at(address.ip(), Instant::now())
            .unwrap()
    );

    // The peer's greater height is no sign that this node is behind, and
    // the work it stated is for a tip on the refused branch.
    let observation = observed_address(PeerDirection::Outbound, address);
    let listed_as_refused = |node: &Node, direction: PeerDirection, address: &str| {
        let status = node.status().unwrap();
        let peer = status
            .peers
            .iter()
            .find(|peer| peer.direction == direction && peer.address == address)
            .unwrap();
        (peer.on_invalid_chain, peer.remote_work_on_refused_branch)
    };
    {
        let mut node = node.lock().unwrap();
        assert_eq!(node.state.tip(), main[2].block_id());
        assert!(!node.contains_block(refused));
        assert_eq!(
            listed_as_refused(&node, PeerDirection::Outbound, &observation),
            (true, true)
        );
        assert_eq!(node.invalid_chain_peer_events(), 0, "not an alarm");
        // It stays so while the peer advertises tips this node does not hold.
        node.record_peer_succeeded(
            PeerDirection::Outbound,
            observation.clone(),
            6,
            branch[4].block_id(),
            observation_time(),
        );
        assert_eq!(
            listed_as_refused(&node, PeerDirection::Outbound, &observation),
            (true, true)
        );
        // Work it then states for another tip is not put down to that
        // branch, though this node does not hold that tip either.
        let work = ChainWork([0xff; 64]);
        let states = |node: &mut Node, tip: [u8; 32]| {
            let now = observation_time();
            node.record_peer_work(PeerDirection::Outbound, observation.clone(), work, tip, now);
        };
        states(&mut node, [0x99; 32]);
        assert_eq!(
            listed_as_refused(&node, PeerDirection::Outbound, &observation),
            (true, false)
        );
        states(&mut node, branch[4].block_id());
        assert_eq!(
            listed_as_refused(&node, PeerDirection::Outbound, &observation),
            (true, true)
        );
        // A peer back on the locked chain counts again.
        node.record_peer_succeeded(
            PeerDirection::Outbound,
            observation.clone(),
            3,
            main[2].block_id(),
            observation_time(),
        );
        assert_eq!(
            listed_as_refused(&node, PeerDirection::Outbound, &observation),
            (false, false)
        );
    }

    // The same peer pushing its branch is refused without a charge too.
    let socket = TcpListener::bind("127.0.0.1:0").unwrap();
    let listening = socket.local_addr().unwrap();
    let listener = spawn_inbound_listener_inner(
        Arc::clone(&node),
        socket,
        limits(),
        nonce(TARGET_NONCE, true),
    )
    .unwrap();
    let relayed = relay_blocks_to_peer_once_inner_with_policy(
        Arc::clone(&source),
        listening,
        limits(),
        PeerAddressPolicy::PrivateOnly,
        nonce(SOURCE_NONCE, false),
        None,
    );
    let security = Arc::clone(&listener.security);
    listener.stop().unwrap();
    assert!(
        matches!(&relayed, Err(P2pError::RejectedBlockSubmission(id)) if *id == refused),
        "{relayed:?}"
    );
    let sender = IpAddr::from([127, 0, 0, 1]);
    assert!(!security.is_banned(sender).unwrap());
    assert!(!security.in_proof_cooldown(sender).unwrap());
    assert!(
        security
            .state
            .lock()
            .unwrap()
            .reputations
            .get(&PeerReputationKey::from_ip(sender))
            .is_none_or(|entry| entry.score == 0)
    );
    assert_eq!(
        listed_as_refused(
            &node.lock().unwrap(),
            PeerDirection::Inbound,
            &sender.to_string()
        ),
        (true, true)
    );
    assert_eq!(node.lock().unwrap().state.tip(), main[2].block_id());
    assert_eq!(engine.block_calls(), 0);

    drop((source, node, main_source));
    clean_test_dir(&path);
    clean_test_dir(&source_path);
    clean_test_dir(&main_path);
}

#[test]
fn a_node_reaches_a_locked_block_on_a_lighter_branch_over_several_sessions() {
    let now = unix_time_seconds().unwrap();
    let (main_path, mut main_source) = devnet("lock-reach-main");
    let main = mine(&mut main_source, 30, now);
    // Heights 3 to 22 off block 2: less work than the node's chain, and its
    // block at height 20 is more than one session's blocks above the fork.
    let (source_path, mut source) = devnet("lock-reach-source");
    for block in &main[..2] {
        source.submit_block(block.clone(), now).unwrap();
    }
    let branch = mine(&mut source, 20, now + 500);
    let locked = &branch[17];
    assert_eq!(locked.challenge.height, 20);
    assert!(branch.len() - 2 > MAX_BLOCKS_PER_SYNC);
    source.enable_block_locks(rules()).unwrap();
    source.submit_lock_votes(&lock(&source, locked)).unwrap();

    let (path, mut node) = devnet("lock-reach-target");
    for (offset, block) in main.iter().enumerate() {
        node.submit_block(block.clone(), now + offset as u64)
            .unwrap();
    }
    assert!(node.cumulative_work() > source.cumulative_work());
    node.enable_block_locks(rules()).unwrap();
    // Under the release work rule, where a block this far below the tip is
    // not computed for a peer with less work.
    let engine = cpu();
    for block in &branch {
        engine.answer(block, true);
    }
    install(&mut node, None, Some(engine.clone()), None);
    let (source, node) = (shared(source), shared(node));

    let mut sessions = 0;
    while node.lock().unwrap().lock_floor() != Some(place(locked)) {
        assert!(sessions < 4, "the locked block was not reached");
        let report = sync_once(&source, &node, true).0.unwrap();
        sessions += 1;
        if sessions == 1 {
            // The votes came first; the block they lock is still to come.
            assert!(report.accepted_blocks > 0);
            let node = node.lock().unwrap();
            assert_eq!(node.lock_target(), Some(place(locked)));
            assert_eq!(node.state.tip(), main[29].block_id());
        }
    }
    assert!(sessions >= 2);
    let node_guard = node.lock().unwrap();
    assert_eq!(node_guard.lock_target(), None);
    assert_eq!(node_guard.state.tip(), branch[19].block_id());
    drop(node_guard);
    drop((source, node, main_source));
    clean_test_dir(&path);
    clean_test_dir(&source_path);
    clean_test_dir(&main_path);
}

#[test]
fn lock_vote_messages_on_one_connection_are_bounded() {
    let mut taken = 0;
    for _ in 0..MAX_LOCK_VOTE_MESSAGES_PER_CONNECTION {
        lock_vote_message_allowed(&mut taken, "LockVotes").unwrap();
    }
    let error = lock_vote_message_allowed(&mut taken, "LockVotes").unwrap_err();
    assert_eq!(
        inbound_reputation_penalty(&error, true).0,
        PROTOCOL_VIOLATION_PENALTY
    );
}

/// Serves `target` on loopback and runs one relay session from `source`.
/// `target_trades_votes` is what the target's hello says of it.
fn relay_once(
    source: &Arc<Mutex<Node>>,
    target: &Arc<Mutex<Node>>,
    target_trades_votes: bool,
) -> Result<RelayReport, P2pError> {
    let socket = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = socket.local_addr().unwrap();
    let listener = spawn_inbound_listener_inner(
        Arc::clone(target),
        socket,
        limits(),
        nonce(TARGET_NONCE, target_trades_votes),
    )
    .unwrap();
    let result = relay_blocks_to_peer_once_inner_with_policy(
        Arc::clone(source),
        address,
        limits(),
        PeerAddressPolicy::PrivateOnly,
        nonce(SOURCE_NONCE, true),
        None,
    );
    listener.stop().unwrap();
    result
}

#[test]
fn a_relay_session_trades_lock_votes_before_its_blocks() {
    for trades_votes in [true, false] {
        let (_, paths, [mut source, mut node]) = pair("lock-votes-relay", 3);
        source.enable_block_locks(rules()).unwrap();
        node.enable_block_locks(rules()).unwrap();
        // One more block at the source. Each side holds one vote for it.
        let next = mine(&mut source, 1, unix_time_seconds().unwrap() + 10).remove(0);
        source
            .submit_lock_votes(&[vote(&source, 1, &next)])
            .unwrap();
        node.submit_lock_votes(&[vote(&node, 2, &next)]).unwrap();
        let (source, node) = (shared(source), shared(node));

        let report = relay_once(&source, &node, trades_votes).unwrap();

        // The block is relayed either way.
        assert_eq!(report.accepted_blocks, 1);
        assert_eq!(node.lock().unwrap().state.tip(), next.block_id());
        // The votes are traded with a peer that trades them, and it is
        // sent no lock message otherwise.
        let floor = trades_votes.then(|| place(&next));
        assert_eq!(source.lock().unwrap().lock_floor(), floor);
        assert_eq!(node.lock().unwrap().lock_floor(), floor);
        drop((source, node));
        paths.iter().for_each(|path| clean_test_dir(path));
    }
}

fn wait_until(what: &str, mut reached: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !reached() {
        assert!(Instant::now() < deadline, "{what}");
        thread::sleep(Duration::from_millis(10));
    }
}

/// What `node` has noted of the peer it dials at `address`.
fn dialed(node: &Arc<Mutex<Node>>, address: SocketAddr) -> Option<crate::PeerObservation> {
    let peers = node.lock().unwrap().status().unwrap().peers;
    let address = address.to_string();
    peers
        .into_iter()
        .find(|peer| peer.direction == PeerDirection::Outbound && peer.address == address)
}

fn poll(
    node: &Arc<Mutex<Node>>,
    peers: Vec<SocketAddr>,
    limits: PeerLimits,
    listen_port: u16,
) -> StaticPeerPollHandle {
    spawn_static_peer_polling_inner(
        Arc::clone(node),
        StaticPeerConfig {
            listen_address: SocketAddr::from(([127, 0, 0, 1], listen_port)),
            peers,
            limits,
            address_policy: PeerAddressPolicy::PrivateOnly,
        },
        // The next ordinary round is a full minute away.
        Duration::from_secs(60),
        nonce(SOURCE_NONCE, true),
    )
    .unwrap()
}

#[test]
fn a_vote_a_node_keeps_reaches_its_configured_peers_without_waiting_for_the_next_poll() {
    let (chain, paths, [mut source, mut node]) = pair("lock-votes-push", 3);
    source.enable_block_locks(rules()).unwrap();
    node.enable_block_locks(rules()).unwrap();
    let first = vote(&source, 1, &chain[2]);
    let second = vote(&source, 2, &chain[2]);
    let (source, node) = (shared(source), shared(node));
    let socket = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = socket.local_addr().unwrap();
    let listener = spawn_inbound_listener_inner(
        Arc::clone(&node),
        socket,
        limits(),
        nonce(TARGET_NONCE, true),
    )
    .unwrap();
    let poller = poll(&source, vec![address], limits(), 28446);
    // The first ordinary round: a sync session, then a relay session.
    wait_until("the first round", || {
        dialed(&source, address).is_some_and(|peer| peer.successful_sessions == 2)
    });
    // What the node holds when it starts is no news; let that be noted.
    thread::sleep(Duration::from_secs(1));
    // The peer noted what this node stated of its work when it dialed in.
    let work = hex::encode(source.lock().unwrap().cumulative_work().0);
    let peers = node.lock().unwrap().status().unwrap().peers;
    let inbound = peers
        .iter()
        .find(|peer| peer.direction == PeerDirection::Inbound)
        .unwrap();
    assert_eq!(inbound.remote_cumulative_work, Some(work));
    assert!(inbound.remote_cumulative_work_at.is_some());

    // A vote kept without a lock is pushed.
    source.lock().unwrap().submit_lock_votes(&[first]).unwrap();
    wait_until("the first vote at the peer", || {
        node.lock()
            .unwrap()
            .lock_votes_for_peer(None)
            .contains(&first)
    });
    assert_eq!(node.lock().unwrap().lock_floor(), None);
    // So is the vote that makes the lock.
    source.lock().unwrap().submit_lock_votes(&[second]).unwrap();
    wait_until("the lock at the peer", || {
        node.lock().unwrap().lock_floor() == Some(place(&chain[2]))
    });
    // Once the sessions that pushed them are over, votes that were held
    // already are no news: nothing more is sent.
    let sessions = || dialed(&source, address).unwrap().successful_sessions;
    let mut settled = sessions();
    wait_until("the pushes' end", || {
        thread::sleep(Duration::from_millis(700));
        std::mem::replace(&mut settled, sessions()) == settled
    });
    assert!(settled >= 4, "{settled}");
    let again = source
        .lock()
        .unwrap()
        .submit_lock_votes(&[first, second])
        .unwrap();
    assert_eq!(again.kept, 0);
    thread::sleep(Duration::from_millis(700));
    assert_eq!(sessions(), settled);

    poller.stop().unwrap();
    listener.stop().unwrap();
    drop((source, node));
    paths.iter().for_each(|path| clean_test_dir(path));
}

#[test]
fn a_vote_is_pushed_to_configured_peers_only_and_a_block_to_the_other_peers_too() {
    let (chain, paths, [mut source, mut node]) = pair("lock-votes-push-configured", 3);
    // A third node with the same blocks: a peer the source found, not one it
    // was given.
    let now = unix_time_seconds().unwrap();
    let (found_path, mut found) = devnet("lock-votes-push-configured-found");
    for (offset, block) in chain.iter().enumerate() {
        found
            .submit_block(block.clone(), now + offset as u64)
            .unwrap();
    }
    for node in [&mut source, &mut node, &mut found] {
        node.enable_block_locks(rules()).unwrap();
    }
    let first = vote(&source, 1, &chain[2]);
    let hello = source.peer_hello();
    let (source, node, found) = (shared(source), shared(node), shared(found));
    let serve = |node: &Arc<Mutex<Node>>, served_nonce: [u8; 32]| {
        let socket = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = socket.local_addr().unwrap();
        let listener = spawn_inbound_listener_inner(
            Arc::clone(node),
            socket,
            limits(),
            nonce(served_nonce, true),
        )
        .unwrap();
        (listener, address)
    };
    let (listener, address) = serve(&node, TARGET_NONCE);
    let (found_listener, found_address) = serve(&found, [0x73; 32]);
    let listen_address = SocketAddr::from(([127, 0, 0, 1], 28448));
    let discovery = Arc::new(PeerDiscovery::open(
        &paths[0],
        hello,
        listen_address,
        PeerAddressPolicy::PrivateOnly,
    ));
    discovery.mark_verified(found_address).unwrap();
    let poller = spawn_peer_polling_inner(
        Arc::clone(&source),
        StaticPeerConfig {
            listen_address,
            peers: vec![address],
            limits: limits(),
            address_policy: PeerAddressPolicy::PrivateOnly,
        },
        // The next ordinary round is a full minute away.
        Duration::from_secs(60),
        nonce(SOURCE_NONCE, true),
        Some(discovery),
    )
    .unwrap();
    let sessions =
        |peer: SocketAddr| dialed(&source, peer).map_or(0, |peer| peer.successful_sessions);
    // The first ordinary round: the configured peer. The other is not due.
    wait_until("the first round", || sessions(address) == 2);
    // What the node holds when it starts is no news; let that be noted.
    thread::sleep(Duration::from_secs(1));

    // A vote goes to the configured peer at once, and not to the other.
    source.lock().unwrap().submit_lock_votes(&[first]).unwrap();
    wait_until("the vote at the configured peer", || {
        node.lock()
            .unwrap()
            .lock_votes_for_peer(None)
            .contains(&first)
    });
    thread::sleep(Duration::from_millis(700));
    assert_eq!(sessions(found_address), 0);
    assert!(
        !found
            .lock()
            .unwrap()
            .lock_votes_for_peer(None)
            .contains(&first)
    );

    // A block goes to both.
    let next = mine(&mut source.lock().unwrap(), 1, now + 10).remove(0);
    wait_until("the block at both peers", || {
        [&node, &found]
            .iter()
            .all(|peer| peer.lock().unwrap().state.tip() == next.block_id())
    });

    poller.stop().unwrap();
    listener.stop().unwrap();
    found_listener.stop().unwrap();
    drop((source, node, found));
    paths.iter().for_each(|path| clean_test_dir(path));
    clean_test_dir(&found_path);
}

#[test]
fn a_vote_kept_while_a_peer_is_being_told_is_sent_to_it_right_after() {
    let (path, mut source) = devnet("lock-votes-push-again");
    let chain = mine(&mut source, 3, unix_time_seconds().unwrap());
    source.enable_block_locks(rules()).unwrap();
    let first = vote(&source, 1, &chain[2]);
    let second = vote(&source, 2, &chain[1]);
    source.submit_lock_votes(&[first]).unwrap();
    let hello = PeerHello {
        node_nonce: mark_nonce_for_lock_votes(TARGET_NONCE),
        ..source.peer_hello()
    };
    let source = shared(source);
    let socket = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = socket.local_addr().unwrap();
    socket.set_nonblocking(true).unwrap();
    let (reached, at_last_request) = std::sync::mpsc::channel();
    let (go_on, told_to_go_on) = std::sync::mpsc::channel::<()>();
    // A peer at the same tip that trades lock votes and notes the votes each
    // session sends it. It holds its first session open at the session's
    // last request until told to go on, and stops when no further session
    // comes within a second.
    let peer = thread::spawn(move || {
        let mut sent: Vec<Vec<LockVote>> = Vec::new();
        let mut deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            let Ok((stream, _)) = socket.accept() else {
                thread::sleep(Duration::from_millis(10));
                continue;
            };
            stream.set_nonblocking(false).unwrap();
            let session = PeerSession::new(hello, limits()).unwrap();
            let mut connection = PeerConnection::from_stream(stream, session).unwrap();
            connection.send_hello().unwrap();
            assert!(matches!(
                connection.receive().unwrap(),
                PeerMessage::Hello(_)
            ));
            assert!(matches!(
                connection.receive().unwrap(),
                PeerMessage::GetLockVotes { .. }
            ));
            let nothing = PeerMessage::LockVotes {
                best: None,
                votes: Vec::new(),
            };
            connection.send(nothing).unwrap();
            let PeerMessage::LockVotes { votes, .. } = connection.receive().unwrap() else {
                panic!("the session sent no votes");
            };
            assert_eq!(connection.receive().unwrap(), PeerMessage::GetMempool);
            if sent.is_empty() {
                reached.send(()).unwrap();
                told_to_go_on.recv().unwrap();
            }
            sent.push(votes);
            let none = PeerMessage::TransactionInventory { txids: Vec::new() };
            connection.send(none).unwrap();
            while connection.receive().is_ok() {}
            deadline = Instant::now() + Duration::from_secs(1);
        }
        sent
    });

    let announcer = TipAnnouncer {
        shared: Arc::clone(&source),
        config: StaticPeerConfig {
            listen_address: SocketAddr::from(([127, 0, 0, 1], 28449)),
            peers: vec![address],
            limits: limits(),
            address_policy: PeerAddressPolicy::PrivateOnly,
        },
        stop: Arc::new((Mutex::new(false), Condvar::new())),
        active_sockets: Arc::new(ActiveSocketRegistry::default()),
        nonce_override: nonce(SOURCE_NONCE, true),
        discovery: None,
        security: Arc::new(PeerSecurity::default()),
        relay_backoff: Arc::new(RelayBackoff::default()),
        in_flight: Arc::new(Mutex::new(HashSet::new())),
    };
    let telling = thread::spawn(move || announcer.announce(address));
    at_last_request
        .recv_timeout(Duration::from_secs(5))
        .unwrap();
    // The session has sent its votes; this one comes too late for it.
    source.lock().unwrap().submit_lock_votes(&[second]).unwrap();
    go_on.send(()).unwrap();
    telling.join().unwrap();
    let sent = peer.join().unwrap();
    assert_eq!(sent.len(), 2, "{sent:?}");
    assert_eq!(sent[0], vec![first]);
    assert!(sent[1].contains(&second), "{sent:?}");
    drop(source);
    clean_test_dir(&path);
}

#[test]
fn what_a_peer_states_of_its_work_is_noted_at_its_hello_whatever_becomes_of_the_session() {
    let (path, node) = devnet("lock-hello-work");
    let stated = [ChainWork([0x5a; 64]), ChainWork([0x6b; 64])];
    let hello = PeerHello {
        node_nonce: SOURCE_NONCE,
        ..node.peer_hello()
    };
    let node = shared(node);
    let socket = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = socket.local_addr().unwrap();
    // A peer that says hello, each time with other work, and then nothing.
    let mute = thread::spawn(move || {
        for cumulative_work in stated {
            let (stream, _) = socket.accept().unwrap();
            let hello = PeerHello {
                cumulative_work,
                ..hello
            };
            let session = PeerSession::new(hello, limits()).unwrap();
            let mut connection = PeerConnection::from_stream(stream, session).unwrap();
            connection.send_hello().unwrap();
            assert!(matches!(
                connection.receive().unwrap(),
                PeerMessage::Hello(_)
            ));
            // Holds the line until the other side gives up.
            while connection.receive().is_ok() {}
        }
    });

    let before = unix_time_seconds().unwrap();
    let sync = sync_from_peer_once_inner_with_policy(
        Arc::clone(&node),
        address,
        limits(),
        PeerAddressPolicy::PrivateOnly,
        nonce(TARGET_NONCE, true),
        None,
        false,
    );
    assert!(sync.is_err(), "{sync:?}");
    let noted = dialed(&node, address).unwrap();
    assert_eq!(noted.remote_cumulative_work, Some(hex::encode(stated[0].0)));
    let at = noted.remote_cumulative_work_at.unwrap();
    // At the hello, not when the session ended an idle timeout later.
    assert!((before..=before + 1).contains(&at), "{before} {at}");
    assert_eq!((noted.last_success, noted.failed_sessions), (None, 1));

    // A relay session notes it the same way.
    let _ = relay_blocks_to_peer_once_inner_with_policy(
        Arc::clone(&node),
        address,
        limits(),
        PeerAddressPolicy::PrivateOnly,
        nonce(TARGET_NONCE, true),
        None,
    );
    let noted = dialed(&node, address).unwrap();
    assert_eq!(noted.remote_cumulative_work, Some(hex::encode(stated[1].0)));
    mute.join().unwrap();
    drop(node);
    clean_test_dir(&path);
}

#[test]
fn a_peer_that_never_answers_does_not_hold_up_what_another_states_at_a_new_block() {
    let (_, paths, [source, node]) = pair("lock-dark-peer", 2);
    let (source, node) = (shared(source), shared(node));
    // A peer that takes the connection and never says a word.
    let dark = TcpListener::bind("127.0.0.1:0").unwrap();
    let socket = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = socket.local_addr().unwrap();
    let listener = spawn_inbound_listener_inner(
        Arc::clone(&node),
        socket,
        limits(),
        nonce(TARGET_NONCE, true),
    )
    .unwrap();
    // The ordinary round asks the dark peer first, and waits on it for
    // longer than this test runs.
    let slow = PeerLimits {
        idle_timeout: Duration::from_secs(8),
        total_timeout: Duration::from_secs(20),
        ..limits()
    };
    let poller = poll(
        &source,
        vec![dark.local_addr().unwrap(), address],
        slow,
        28447,
    );
    thread::sleep(Duration::from_millis(600));
    assert!(
        dialed(&source, address).is_none(),
        "the round is past the dark peer"
    );

    let mined_at = unix_time_seconds().unwrap();
    let next = mine(&mut source.lock().unwrap(), 1, mined_at + 10).remove(0);
    // The other peer has the block, and this node what it stated, at once.
    wait_until("the block at the peer", || {
        node.lock().unwrap().state.tip() == next.block_id()
    });
    wait_until("the relay session's end", || {
        dialed(&source, address).is_some_and(|peer| peer.successful_sessions == 1)
    });
    let noted = dialed(&source, address).unwrap();
    assert!(noted.remote_cumulative_work_at.unwrap() >= mined_at);
    assert!(noted.remote_cumulative_work.is_some());

    poller.stop().unwrap();
    listener.stop().unwrap();
    drop((source, node, dark));
    paths.iter().for_each(|path| clean_test_dir(path));
}
