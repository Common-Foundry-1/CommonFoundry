//! Block locks over the node's HTTP interface: the local route a signer hands
//! its votes to, what the status says about locks, and the template route of
//! a node that is waiting for a locked block.

use std::io::{Read, Write};

use serde_json::{Value, json};

use super::*;
use crate::block_lock::LockVote;
use crate::lock_floor_tests::{NOON, add, block_time, key, mine, open, rules};
use crate::tests::{clean_test_dir, test_dir};

const OCTETS: &str = "application/octet-stream";

struct Reply {
    status: u16,
    body: Value,
}

fn exchange(endpoint: SocketAddr, head: &str, body: &[u8]) -> Reply {
    for _ in 0..20 {
        let mut stream = TcpStream::connect(endpoint).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        stream.write_all(head.as_bytes()).unwrap();
        // A request refused by its head may be reset while its body is sent,
        // or after its reply and before the reply is read here: ask again.
        let _ = stream.write_all(body);
        let mut response = String::new();
        if let Err(error) = stream.read_to_string(&mut response) {
            assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset);
        }
        let Some((head, body)) = response.split_once("\r\n\r\n") else {
            continue;
        };
        let Ok(body) = serde_json::from_str(body) else {
            continue;
        };
        return Reply {
            status: head.split(' ').nth(1).unwrap().parse().unwrap(),
            body,
        };
    }
    panic!("no whole reply to `{}`", head.lines().next().unwrap());
}

fn get(endpoint: SocketAddr, target: &str) -> Reply {
    let head = format!("GET {target} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    exchange(endpoint, &head, &[])
}

fn post_votes(endpoint: SocketAddr, host: &str, content_type: &str, body: &[u8]) -> Reply {
    let head = format!(
        "POST /v1/lock-votes HTTP/1.1\r\nHost: {host}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    exchange(endpoint, &head, body)
}

/// Hands `votes` in as a local signer does.
fn hand_in(endpoint: SocketAddr, votes: &[LockVote]) -> Reply {
    let body: Vec<u8> = votes.iter().flat_map(LockVote::encode).collect();
    post_votes(endpoint, "localhost", OCTETS, &body)
}

/// Votes by two signers for `block`, signed `ago` seconds ago by this
/// machine's clock (ahead of it when negative).
fn votes_signed(
    node: &Node,
    signers: [u8; 2],
    height: u64,
    block: [u8; 32],
    ago: i64,
) -> Vec<LockVote> {
    let time = unix_time_seconds()
        .unwrap()
        .checked_add_signed(-ago)
        .unwrap();
    let network_id = node.params.network_id;
    let sign =
        |seed: &u8| LockVote::sign(&key(*seed), &network_id, rules().id(), height, block, time);
    signers.iter().map(sign).collect()
}

/// The same, signed just now, as a running signer's are when handed in.
fn votes(node: &Node, signers: [u8; 2], height: u64, block: [u8; 32]) -> Vec<LockVote> {
    votes_signed(node, signers, height, block, 0)
}

fn serve(node: Node) -> (Arc<Mutex<Node>>, SocketAddr, RpcServerHandle) {
    let shared = Arc::new(Mutex::new(node));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = listener.local_addr().unwrap();
    let server = spawn_rpc_server_with_listener(Arc::clone(&shared), listener).unwrap();
    (shared, endpoint, server)
}

fn keys(value: &Value) -> Vec<&str> {
    let mut keys: Vec<&str> = value
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    keys
}

fn place(height: u64, block: [u8; 32]) -> Value {
    json!({ "height": height, "block_id": hex::encode(block) })
}

#[test]
fn the_vote_route_takes_votes_and_the_status_reports_block_locks() {
    let path = test_dir("lock-rpc-votes");
    clean_test_dir(&path);
    let mut node = open(&path);
    let genesis = node.params.genesis_hash;
    let a1 = add(&mut node, genesis, 0x11);
    let a2 = add(&mut node, a1, 0x12);
    let cast = votes(&node, [1, 2], 2, a2);
    let mut forged = cast[1];
    forged.signature[0] ^= 1;
    let peer = "127.0.0.1:9".to_owned();
    node.record_peer_started(PeerDirection::Outbound, peer.clone(), NOON);
    node.record_peer_work(
        PeerDirection::Outbound,
        peer,
        peer::ChainWork([7; 64]),
        [9; 32],
        NOON,
    );
    let (shared, endpoint, server) = serve(node);

    let first = hand_in(endpoint, &cast[..1]);
    assert_eq!(first.status, 200, "{}", first.body);
    assert_eq!(first.body["kept"], 1);
    assert_eq!(first.body["refused"], 0);
    assert_eq!(first.body["double_votes"], 0);
    assert_eq!(first.body["block_locks"]["floor"], Value::Null);

    // A vote that fails its check is counted, not kept.
    let refused = hand_in(endpoint, &[forged]);
    assert_eq!(refused.status, 200, "{}", refused.body);
    assert_eq!(refused.body["kept"], 0);
    assert_eq!(refused.body["refused"], 1);
    assert_eq!(refused.body["block_locks"]["floor"], Value::Null);

    // The second signer's vote locks the block.
    let second = hand_in(endpoint, &cast[1..]);
    assert_eq!(second.status, 200, "{}", second.body);
    assert_eq!(second.body["kept"], 1);
    assert_eq!(second.body["block_locks"]["floor"], place(2, a2));

    let status = get(endpoint, "/v1/status").body;
    let locks = &status["block_locks"];
    assert_eq!(locks, &second.body["block_locks"]);
    assert_eq!(
        keys(locks),
        [
            "end_height",
            "floor",
            "recent_blocks",
            "rules_id",
            "signers",
            "start_height",
            "target",
            "threshold",
            "window_secs",
        ]
    );
    assert_eq!(locks["rules_id"], hex::encode(rules().id()));
    assert_eq!(locks["threshold"], 2);
    assert_eq!(locks["start_height"], 1);
    assert_eq!(locks["end_height"], 1_000_000);
    assert_eq!(locks["window_secs"], 120);
    assert_eq!(locks["target"], Value::Null);
    assert_eq!(
        locks["recent_blocks"],
        json!([hex::encode(a2), hex::encode(a1), hex::encode(genesis)])
    );
    let signers = locks["signers"].as_array().unwrap();
    assert_eq!(signers.len(), 3);
    let voters: Vec<String> = cast.iter().map(|vote| hex::encode(vote.signer)).collect();
    for signer in signers {
        assert_eq!(keys(signer), ["double_voted", "highest_vote_height", "key"]);
        assert_eq!(signer["double_voted"], false);
        let voted = voters.iter().any(|voter| signer["key"] == voter.as_str());
        let expected = if voted { json!(2) } else { Value::Null };
        assert_eq!(signer["highest_vote_height"], expected);
    }
    assert_eq!(
        signers
            .iter()
            .filter(|s| s["highest_vote_height"] == 2)
            .count(),
        2
    );

    // What a signer reads about another signer's node.
    let peers = status["peers"].as_array().unwrap();
    assert_eq!(peers.len(), 1);
    assert_eq!(peers[0]["address"], "127.0.0.1:9");
    assert_eq!(peers[0]["direction"], "outbound");
    assert_eq!(peers[0]["remote_cumulative_work"], "07".repeat(64));
    assert_eq!(peers[0]["remote_cumulative_work_at"], NOON);
    assert_eq!(peers[0]["remote_work_on_refused_branch"], false);
    for key in ["last_success", "remote_tip", "remote_height"] {
        assert!(peers[0].get(key).is_some(), "{key}");
    }

    server.stop().unwrap();
    drop(shared);
    clean_test_dir(&path);
}

#[test]
fn the_vote_route_is_local_only_and_takes_only_whole_votes() {
    let path = test_dir("lock-rpc-refusals");
    clean_test_dir(&path);
    let mut node = open(&path);
    let genesis = node.params.genesis_hash;
    let a1 = add(&mut node, genesis, 0x11);
    let vote = votes(&node, [1, 2], 1, a1)[0].encode();
    let late = votes_signed(&node, [1, 2], 1, a1, 60);
    let early = votes_signed(&node, [1, 2], 1, a1, -60);
    let (shared, endpoint, server) = serve(node);

    assert!(is_local_only_rpc_target("/v1/lock-votes"));
    let foreign = post_votes(endpoint, "evil.example", OCTETS, &vote);
    assert_eq!(foreign.status, 403, "{}", foreign.body);
    let typed = post_votes(endpoint, "localhost", "application/json", &vote);
    assert_eq!(typed.status, 415, "{}", typed.body);
    let empty = post_votes(endpoint, "localhost", OCTETS, &[]);
    assert_eq!(empty.status, 400, "{}", empty.body);
    let cut = post_votes(endpoint, "localhost", OCTETS, &vote[..vote.len() - 1]);
    assert_eq!(cut.status, 400, "{}", cut.body);
    let many = post_votes(
        endpoint,
        "localhost",
        OCTETS,
        &vote.repeat(MAX_RPC_LOCK_VOTES),
    );
    assert_eq!(many.status, 200, "{}", many.body);
    assert_eq!(many.body["kept"], 1);
    let too_many = post_votes(
        endpoint,
        "localhost",
        OCTETS,
        &vote.repeat(MAX_RPC_LOCK_VOTES + 1),
    );
    assert_eq!(too_many.status, 400, "{}", too_many.body);
    // A vote is taken only within the seconds a signer has to hand it over.
    for stale in [late, early] {
        let refused = hand_in(endpoint, &stale[1..]);
        assert_eq!(refused.status, 409, "{}", refused.body);
    }
    let held = get(endpoint, "/v1/status").body["block_locks"]["signers"].clone();
    let held = held.as_array().unwrap().iter();
    assert_eq!(
        held.filter(|signer| signer["highest_vote_height"] == 1)
            .count(),
        1
    );

    server.stop().unwrap();
    drop(shared);
    clean_test_dir(&path);

    // A node without block locks has no such route to hand votes to.
    let path = test_dir("lock-rpc-off");
    clean_test_dir(&path);
    let (shared, endpoint, server) = serve(Node::open(&path).unwrap());
    let off = post_votes(endpoint, "localhost", OCTETS, &vote);
    assert_eq!(off.status, 404, "{}", off.body);
    assert_eq!(get(endpoint, "/v1/status").body["block_locks"], Value::Null);
    server.stop().unwrap();
    drop(shared);
    clean_test_dir(&path);
}

#[test]
fn a_node_waiting_for_a_locked_block_serves_no_template_until_it_has_it() {
    let path = test_dir("lock-rpc-template");
    clean_test_dir(&path);
    let mut node = open(&path);
    let genesis = node.params.genesis_hash;
    let a1 = add(&mut node, genesis, 0x11);
    // A block at the same height that this node does not hold yet.
    let b1 = mine(&node, genesis, 0x21);
    let cast = votes(&node, [1, 2], 1, b1.block_id());
    let (shared, endpoint, server) = serve(node);
    let template = format!(
        "/v1/template?miner={}",
        hex::encode(default_miner_destination())
    );
    assert_eq!(get(endpoint, &template).status, 200);

    let locked = hand_in(endpoint, &cast);
    assert_eq!(locked.status, 200, "{}", locked.body);
    assert_eq!(locked.body["block_locks"]["floor"], Value::Null);
    assert_eq!(
        locked.body["block_locks"]["target"],
        place(1, b1.block_id())
    );
    let waiting = get(endpoint, &template);
    assert_eq!(waiting.status, 503, "{}", waiting.body);
    let status = get(endpoint, "/v1/status").body;
    assert_eq!(status["tip"], hex::encode(a1));
    assert_eq!(status["block_locks"]["target"], place(1, b1.block_id()));

    let b1_id = b1.block_id();
    submit_shared_block(&shared, b1, block_time(1)).unwrap();
    let status = get(endpoint, "/v1/status").body;
    assert_eq!(status["tip"], hex::encode(b1_id));
    assert_eq!(status["block_locks"]["floor"], place(1, b1_id));
    assert_eq!(status["block_locks"]["target"], Value::Null);
    assert_eq!(get(endpoint, &template).status, 200);

    server.stop().unwrap();
    drop(shared);
    clean_test_dir(&path);
}

fn post(endpoint: SocketAddr, target: &str, body: &[u8]) -> Reply {
    let head = format!(
        "POST {target} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    exchange(endpoint, &head, body)
}

/// A pool's node holds the pool wallet. The interface it opens for a signer
/// answers what a signer asks and no other route.
#[test]
fn the_signer_interface_takes_votes_and_answers_no_other_route() {
    let path = test_dir("lock-rpc-signer-interface");
    clean_test_dir(&path);
    let mut node = open(&path);
    let genesis = node.params.genesis_hash;
    let a1 = add(&mut node, genesis, 0x11);
    let a2 = add(&mut node, a1, 0x12);
    let cast = votes(&node, [1, 2], 2, a2);
    let wallet_before = node.wallet_snapshot().unwrap();
    let miner = hex::encode(default_miner_destination());
    let shared = Arc::new(Mutex::new(node));
    let loopback = "127.0.0.1:0".parse().unwrap();
    let server = spawn_signer_rpc_server(Arc::clone(&shared), loopback).unwrap();
    let endpoint = server.local_addr();

    // What a signer asks.
    assert_eq!(get(endpoint, "/health").status, 200);
    let status = get(endpoint, "/v1/status");
    assert_eq!(status.status, 200, "{}", status.body);
    assert_eq!(status.body["tip"], hex::encode(a2));
    assert_eq!(status.body["block_locks"]["floor"], Value::Null);
    let handed = hand_in(endpoint, &cast);
    assert_eq!(handed.status, 200, "{}", handed.body);
    assert_eq!(handed.body["kept"], 2);
    assert_eq!(handed.body["block_locks"]["floor"], place(2, a2));
    // The vote route is as local-only here as on a node's own interface.
    let body: Vec<u8> = cast.iter().flat_map(LockVote::encode).collect();
    assert_eq!(
        post_votes(endpoint, "example.com", OCTETS, &body).status,
        403
    );

    // Every other route of a node's local interface.
    let closed = "this interface answers only /health, /v1/status and /v1/lock-votes";
    let template = format!("/v1/template?miner={miner}");
    for target in [
        "/v1/wallet",
        "/v1/mempool",
        "/v1/explorer",
        "/v1/explorer/block/1",
        "/v1/status?",
        "/",
        template.as_str(),
    ] {
        let reply = get(endpoint, target);
        assert_eq!(reply.status, 404, "{target}");
        assert_eq!(reply.body["error"], closed, "{target}");
    }
    let send = json!({ "recipient": miner, "amount": "1", "fee": "0.00000001" }).to_string();
    let mine = format!("/v1/mine?miner={miner}&attempts=1");
    for (target, body) in [
        ("/v1/wallet/send", send.as_bytes()),
        ("/v1/wallet/consolidate", b"{}".as_slice()),
        ("/v1/transaction", b"00".as_slice()),
        ("/v1/block", b"00".as_slice()),
        (mine.as_str(), b"".as_slice()),
    ] {
        let reply = post(endpoint, target, body);
        assert_eq!(reply.status, 404, "{target}");
        assert_eq!(reply.body["error"], closed, "{target}");
    }
    {
        let mut node = shared.lock().unwrap();
        assert_eq!(node.state.tip(), a2);
        assert_eq!(
            serde_json::to_value(node.wallet_snapshot().unwrap()).unwrap(),
            serde_json::to_value(wallet_before).unwrap()
        );
    }

    server.stop().unwrap();
    // Like a node's own interface, it binds loopback only.
    assert!(matches!(
        spawn_signer_rpc_server(Arc::clone(&shared), "0.0.0.0:0".parse().unwrap()),
        Err(NodeError::NonLoopbackRpc(_))
    ));
    drop(shared);
    clean_test_dir(&path);
}
