// Automatic payouts from a wallet of many small coins: a balance too large for
// one transaction, a balance the wallet cannot fund, a full block and a long
// queue must not hold up the other payouts or stop the pool.

const LARGE_PAYOUT_FEE: u64 = 1_000;
const LARGE_PAYOUT_MINIMUM: u64 = 100;

fn elsewhere_key() -> SigningKey {
    SigningKey::from_slice(&[0x5a; 32]).unwrap()
}

fn mine_elsewhere(node: &mut Node) {
    let miner = PoolPayoutSigner::new(elsewhere_key()).payout();
    let timestamp = crate::DEVNET_GENESIS_TIMESTAMP + node.state.next_height() * 60;
    node.mine_once(miner, timestamp, 10_000).unwrap();
}

/// A signed payment of one mature coin of the other wallet.
fn payment_from_elsewhere(node: &Node, recipient: [u8; 32]) -> Transaction {
    let sender = PoolPayoutSigner::new(elsewhere_key()).payout();
    let (previous, value) = node
        .state
        .utxos()
        .iter()
        .find(|(_, output)| {
            output.lock == OutputLock::Key(sender)
                && output.spendable_height <= node.state.next_height()
        })
        .map(|(outpoint, output)| (*outpoint, output.value))
        .unwrap();
    let mut payment = Transaction {
        network_id: node.params.network_id,
        version: TRANSACTION_VERSION,
        inputs: vec![TxInput {
            previous,
            witness: InputWitness::Key {
                public_key: sender,
                signature: Vec::new(),
            },
        }],
        outputs: vec![TxOutput {
            value: value - 1_000,
            lock: OutputLock::Key(recipient),
            spendable_height: 0,
        }],
    };
    payment.sign_all(&[&elsewhere_key()]).unwrap();
    payment
}

/// How many outputs of exactly `atoms` the chain holds for `payout`.
fn received_by(node: &Mutex<Node>, payout: [u8; 32], atoms: u64) -> usize {
    node.lock()
        .unwrap()
        .state
        .utxos()
        .iter()
        .filter(|(_, output)| output.lock == OutputLock::Key(payout) && output.value == atoms)
        .count()
}

/// A node whose wallet holds only `fan_outs` times 128 confirmed coins of the
/// returned value.
fn node_with_small_coins(root: &TestRoot, fan_outs: usize) -> (PathBuf, Node, u64) {
    let data = root.path().join("node");
    let mut node = Node::open_with_profile(&data, crate::DEVNET_PROFILE).unwrap();
    let owner = node.wallet_destination();
    for _ in 0..fan_outs {
        let timestamp = crate::DEVNET_GENESIS_TIMESTAMP + node.state.next_height() * 60;
        node.mine_once(owner, timestamp, 10_000).unwrap();
    }
    for _ in 0..COINBASE_MATURITY {
        mine_elsewhere(&mut node);
    }
    let rewards: Vec<_> = node
        .state
        .utxos()
        .iter()
        .filter(|(_, output)| output.lock == OutputLock::Key(owner))
        .map(|(outpoint, output)| (*outpoint, output.value))
        .collect();
    assert_eq!(rewards.len(), fan_outs);
    let coin = rewards.iter().map(|(_, value)| *value).min().unwrap() / 128 - 1_000;
    for (previous, _) in rewards {
        let mut fan_out = Transaction {
            network_id: node.params.network_id,
            version: TRANSACTION_VERSION,
            inputs: vec![TxInput {
                previous,
                witness: InputWitness::Key {
                    public_key: owner,
                    signature: Vec::new(),
                },
            }],
            outputs: vec![
                TxOutput {
                    value: coin,
                    lock: OutputLock::Key(owner),
                    spendable_height: 0,
                };
                128
            ],
        };
        fan_out.sign_all(&[&node.wallet_signing_key]).unwrap();
        node.submit_transaction(fan_out).unwrap();
    }
    mine_elsewhere(&mut node);
    assert!(node.mempool.is_empty());
    (data, node, coin)
}

/// `count` payout identities in the order the ledger keeps them.
fn payouts_in_key_order(count: u8) -> Vec<[u8; 32]> {
    let mut payouts: Vec<_> = (1..=count)
        .map(|seed| PoolPayoutSigner::new(SigningKey::from_slice(&[seed; 32]).unwrap()).payout())
        .collect();
    payouts.sort_unstable();
    payouts
}

/// Credits `dues` before the pool starts; the session number is the index.
fn credit_before_start(node: &Node, dues: &[([u8; 32], u64)]) {
    let ledger = protection_ledger(node);
    for (index, (payout, atoms)) in dues.iter().enumerate() {
        let session = index as u64 + 1;
        register_session(&ledger, session, format!("worker{session}"), *payout).unwrap();
        credit_accepted_share(&ledger, session, *atoms).unwrap();
    }
}

fn large_payout_config(root: &TestRoot, data: &Path, node: &Mutex<Node>) -> PoolServerConfig {
    let owner = node.lock().unwrap().wallet_destination();
    let (cert, key, _) = certificate(root);
    let mut config = PoolServerConfig::devnet(
        "127.0.0.1:0".parse().unwrap(),
        fs::read(cert).unwrap(),
        fs::read(key).unwrap(),
        owner,
    );
    config.ledger_directory = Some(data.join("pool-ledger"));
    config.payout_policy = Some(PoolPayoutPolicy {
        minimum_payout_atoms: LARGE_PAYOUT_MINIMUM,
        fee_atoms: LARGE_PAYOUT_FEE,
    });
    config
}

/// The payouts the offline status command announces for the next run.
fn dry_run(node: &mut Node) -> Vec<payout_protection::PlannedPayoutView> {
    inspect_pool_payout_protection_with_limit(
        node,
        LARGE_PAYOUT_FEE,
        DEFAULT_POOL_LEDGER_MAX_BYTES,
        LARGE_PAYOUT_MINIMUM,
        DEFAULT_POOL_BONUS_RATE_BPS,
    )
    .unwrap()
    .planned_payouts
}

/// The payments in the ledger to `payout`: amount and transaction, by amount.
fn payments_to(server: &PoolServerHandle, payout: [u8; 32]) -> Vec<(u64, Transaction)> {
    let ledger = server.shared.ledger.state.lock().unwrap();
    let mut payments: Vec<_> = ledger
        .payout_transactions
        .values()
        .filter(|record| record.payout == payout)
        .map(|record| (record.amount_atoms, record.transaction.clone()))
        .collect();
    payments.sort_by_key(|(amount, _)| *amount);
    payments
}

fn amounts_to(server: &PoolServerHandle, payout: [u8; 32]) -> Vec<u64> {
    payments_to(server, payout)
        .into_iter()
        .map(|(amount, _)| amount)
        .collect()
}

/// Every coin the mempool spends is an output of a block, so no payment waits
/// for another, and no two payments want the same coin.
fn assert_payments_spend_confirmed_coins(node: &Node) {
    let mut spent = HashSet::new();
    for entry in node.mempool.values() {
        for input in &entry.transaction.inputs {
            assert!(node.state.utxos().get(&input.previous).is_some());
            assert!(spent.insert(input.previous));
        }
    }
}

#[test]
fn a_balance_too_large_for_one_payment_is_paid_in_parts_and_holds_up_nobody() {
    let root = TestRoot::new("large-payout-parts");
    let (data, mut node, coin) = node_with_small_coins(&root, 3);
    // The large balance comes first in the ledger's order.
    let [large, small, last] = payouts_in_key_order(3)[..] else {
        unreachable!()
    };
    let due = 300 * coin;
    credit_before_start(&node, &[(large, due), (small, coin / 2), (last, coin / 3)]);
    let planned = dry_run(&mut node);
    let node = Arc::new(Mutex::new(node));
    let config = large_payout_config(&root, &data, &node);
    let server = spawn_pool_server(Arc::clone(&node), config.clone()).unwrap();

    // The first run: everyone is paid, the large balance as much as 128 coins
    // carry after the fee.
    let part = 128 * coin - LARGE_PAYOUT_FEE;
    let first = payments_to(&server, large);
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].0, part);
    assert_eq!(first[0].1.inputs.len(), 128);
    assert_eq!(first[0].1.outputs.len(), 1);
    assert_eq!(amounts_to(&server, small), vec![coin / 2]);
    assert_eq!(amounts_to(&server, last), vec![coin / 3]);
    assert_payments_spend_confirmed_coins(&node.lock().unwrap());
    // The offline status announced exactly that run, in its order.
    let announced: Vec<_> = planned
        .iter()
        .map(|view| {
            let next = view.next_payment_atoms.clone().unwrap();
            (view.payout.clone(), next.parse::<u64>().unwrap())
        })
        .collect();
    assert_eq!(
        announced,
        vec![
            (hex::encode(last), coin / 3),
            (hex::encode(small), coin / 2),
            (hex::encode(large), part),
        ]
    );
    assert_eq!(planned[2].amount_atoms, due.to_string());
    let problem = planned[2].funding_problem.as_deref().unwrap();
    assert!(problem.contains("more than 128 inputs"), "{problem}");
    assert_eq!(planned[1].funding_problem, None);

    // A restart of the pool and its node, which forgets the mempool, keeps
    // the first part, sends it again unchanged and goes on with the rest.
    server.stop().unwrap();
    drop(Arc::into_inner(node).unwrap());
    let node = Node::open_with_profile(&data, crate::DEVNET_PROFILE).unwrap();
    let node = Arc::new(Mutex::new(node));
    let server = spawn_pool_server(Arc::clone(&node), config).unwrap();
    let parts = payments_to(&server, large);
    assert_eq!(amounts_to(&server, large), vec![part, part]);
    assert!(parts.iter().any(|(_, sent)| *sent == first[0].1));
    for (_, sent) in &parts {
        assert!(node.lock().unwrap().mempool.contains_key(&sent.txid()));
    }
    assert_payments_spend_confirmed_coins(&node.lock().unwrap());

    for _ in 0..3 {
        mine_elsewhere(&mut node.lock().unwrap());
        reconcile_pool_payouts(&server.shared, true).unwrap();
        assert_payments_spend_confirmed_coins(&node.lock().unwrap());
    }
    assert_eq!(amounts_to(&server, large), vec![due - 2 * part, part, part]);
    assert_eq!(amounts_to(&server, small), vec![coin / 2]);
    assert_eq!(amounts_to(&server, last), vec![coin / 3]);
    let paid = server.ledger_snapshot().unwrap();
    assert!(
        paid.payout_transactions
            .iter()
            .all(|payment| payment.state == "confirmed")
    );
    for account in &paid.payouts {
        assert_eq!(account.credited_devnet_atoms, account.reserved_payout_atoms);
        assert_eq!(
            account.credited_devnet_atoms,
            account.confirmed_payout_atoms
        );
    }
    // The chain agrees: the recipient received the whole balance once.
    assert_eq!(received_by(&node, large, part), 2);
    assert_eq!(received_by(&node, large, due - 2 * part), 1);
    server.stop().unwrap();
}

#[test]
fn the_rest_of_a_large_balance_is_never_left_below_the_minimum() {
    let root = TestRoot::new("large-payout-rest");
    let (data, node, coin) = node_with_small_coins(&root, 2);
    let recipient = payouts_in_key_order(1)[0];
    let most = 128 * coin - LARGE_PAYOUT_FEE;
    let due = most + 1;
    credit_before_start(&node, &[(recipient, due)]);
    let node = Arc::new(Mutex::new(node));
    let config = large_payout_config(&root, &data, &node);
    let server = spawn_pool_server(Arc::clone(&node), config).unwrap();
    let first = due - LARGE_PAYOUT_MINIMUM;
    assert_eq!(amounts_to(&server, recipient), vec![first]);
    mine_elsewhere(&mut node.lock().unwrap());
    reconcile_pool_payouts(&server.shared, true).unwrap();
    assert_eq!(
        amounts_to(&server, recipient),
        vec![LARGE_PAYOUT_MINIMUM, first]
    );
    server.stop().unwrap();
}

fn copy_folder(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_folder(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), target).unwrap();
        }
    }
}

#[test]
fn a_replaced_block_that_held_a_part_changes_nothing_about_the_total() {
    let root = TestRoot::new("large-payout-replaced-block");
    let (data, node, coin) = node_with_small_coins(&root, 3);
    drop(node);
    let other = root.path().join("other");
    copy_folder(&data, &other);
    let node = Node::open_with_profile(&data, crate::DEVNET_PROFILE).unwrap();
    let mut other = Node::open_with_profile(&other, crate::DEVNET_PROFILE).unwrap();
    let recipient = payouts_in_key_order(1)[0];
    let due = 200 * coin;
    let part = 128 * coin - LARGE_PAYOUT_FEE;
    credit_before_start(&node, &[(recipient, due)]);
    let node = Arc::new(Mutex::new(node));
    let config = large_payout_config(&root, &data, &node);
    let server = spawn_pool_server(Arc::clone(&node), config).unwrap();
    mine_elsewhere(&mut node.lock().unwrap());
    reconcile_pool_payouts(&server.shared, true).unwrap();
    assert_eq!(received_by(&node, recipient, part), 1);

    // Two blocks without transactions replace the one with the first part.
    let miner = PoolPayoutSigner::new(elsewhere_key()).payout();
    for _ in 0..2 {
        let timestamp = crate::DEVNET_GENESIS_TIMESTAMP + other.state.next_height() * 60 + 1;
        let block = other.mine_once(miner, timestamp, 10_000).unwrap();
        node.lock().unwrap().submit_block(block, timestamp).unwrap();
    }
    assert_eq!(node.lock().unwrap().state.tip(), other.state.tip());
    assert_eq!(received_by(&node, recipient, part), 0);
    for _ in 0..3 {
        reconcile_pool_payouts(&server.shared, true).unwrap();
        mine_elsewhere(&mut node.lock().unwrap());
    }
    assert_eq!(amounts_to(&server, recipient), vec![due - part, part]);
    assert_eq!(received_by(&node, recipient, part), 1);
    assert_eq!(received_by(&node, recipient, due - part), 1);
    server.stop().unwrap();
}

#[test]
fn a_balance_the_wallet_cannot_cover_is_paid_what_the_wallet_holds() {
    let root = TestRoot::new("large-payout-short");
    let (data, mut node, coin) = node_with_small_coins(&root, 1);
    let [large, small] = payouts_in_key_order(2)[..] else {
        unreachable!()
    };
    // More than the whole wallet holds.
    credit_before_start(&node, &[(large, 200 * coin), (small, coin / 2)]);
    let part = 127 * coin - LARGE_PAYOUT_FEE;
    let planned = dry_run(&mut node);
    assert_eq!(planned[0].payout, hex::encode(small));
    assert_eq!(planned[0].funding_problem, None);
    assert_eq!(planned[1].payout, hex::encode(large));
    assert_eq!(planned[1].next_payment_atoms, Some(part.to_string()));
    let problem = planned[1].funding_problem.as_deref().unwrap();
    assert!(problem.contains("insufficient funds"), "{problem}");
    let node = Arc::new(Mutex::new(node));
    let config = large_payout_config(&root, &data, &node);
    let server = spawn_pool_server(Arc::clone(&node), config).unwrap();
    assert_eq!(amounts_to(&server, small), vec![coin / 2]);
    assert_eq!(amounts_to(&server, large), vec![part]);

    // The wallet earns a block; once that is spendable the rest is paid.
    {
        let mut node = node.lock().unwrap();
        mine_one(&mut node);
        for _ in 0..COINBASE_MATURITY {
            mine_elsewhere(&mut node);
        }
    }
    reconcile_pool_payouts(&server.shared, true).unwrap();
    assert_eq!(amounts_to(&server, large), vec![200 * coin - part, part]);
    server.stop().unwrap();
}

#[test]
fn balances_the_wallet_cannot_fund_take_no_place_in_the_run() {
    let root = TestRoot::new("large-payout-unfunded");
    let (data, node, coin) = node_with_small_coins(&root, 1);
    let payouts = payouts_in_key_order(POOL_MAX_PAYOUTS_PER_TIP as u8 + 2);
    let (small, large) = payouts.split_last().unwrap();
    // The fee makes a part of these balances not worth its payment.
    let fee_atoms = 2 * coin;
    let mut dues: Vec<_> = large.iter().map(|payout| (*payout, 200 * coin)).collect();
    dues.push((*small, coin / 2));
    credit_before_start(&node, &dues);
    let node = Arc::new(Mutex::new(node));
    let mut config = large_payout_config(&root, &data, &node);
    config.payout_policy = Some(PoolPayoutPolicy {
        minimum_payout_atoms: LARGE_PAYOUT_MINIMUM,
        fee_atoms,
    });
    let server = spawn_pool_server(Arc::clone(&node), config).unwrap();
    assert_eq!(amounts_to(&server, *small), vec![coin / 2]);
    // Now every large balance has waited longer than the small one.
    credit_accepted_share(&server.shared.ledger, dues.len() as u64, coin / 3).unwrap();
    mine_elsewhere(&mut node.lock().unwrap());
    reconcile_pool_payouts(&server.shared, true).unwrap();
    assert_eq!(amounts_to(&server, *small), vec![coin / 3, coin / 2]);
    for payout in large {
        assert!(amounts_to(&server, *payout).is_empty());
    }
    server.stop().unwrap();
}

#[test]
fn unconfirmed_payouts_leave_room_for_others_and_survive_a_restart() {
    let root = TestRoot::new("large-payout-room");
    let count = POOL_MAX_PAYOUTS_PER_TIP as u8 + 1;
    let (data, node, coin) = node_with_small_coins(&root, usize::from(count));
    let payouts = payouts_in_key_order(count);
    // Each balance takes 128 coins; one block has room for 16 such payments.
    let due = 128 * coin - LARGE_PAYOUT_FEE;
    let dues: Vec<_> = payouts.iter().map(|payout| (*payout, due)).collect();
    credit_before_start(&node, &dues);
    let node = Arc::new(Mutex::new(node));
    let config = large_payout_config(&root, &data, &node);
    let server = spawn_pool_server(Arc::clone(&node), config.clone()).unwrap();
    // No block takes the payments for a while.
    for _ in 0..3 {
        reconcile_pool_payouts(&server.shared, true).unwrap();
    }
    assert_eq!(node.lock().unwrap().mempool.len(), 8);
    // Somebody else can still send.
    {
        let mut node = node.lock().unwrap();
        let payment = payment_from_elsewhere(&node, payouts[0]);
        let txid = node.submit_transaction(payment).unwrap().txid;
        assert!(node.mempool.contains_key(&txid));
    }
    server.stop().unwrap();
    drop(Arc::into_inner(node).unwrap());
    let mut node = Node::open_with_profile(&data, crate::DEVNET_PROFILE).unwrap();
    // The status says why the others wait.
    let planned = dry_run(&mut node);
    assert_eq!(planned.len(), 9);
    for view in &planned {
        assert_eq!(view.next_payment_atoms.as_deref(), Some("0"));
    }
    let problem = planned[0].funding_problem.as_deref().unwrap();
    assert!(problem.contains("waits for room"), "{problem}");
    let node = Arc::new(Mutex::new(node));
    let server = spawn_pool_server(Arc::clone(&node), config).unwrap();
    assert_eq!(node.lock().unwrap().mempool.len(), 8);
    for _ in 0..3 {
        mine_elsewhere(&mut node.lock().unwrap());
        reconcile_pool_payouts(&server.shared, true).unwrap();
        assert_payments_spend_confirmed_coins(&node.lock().unwrap());
    }
    for payout in payouts {
        assert_eq!(amounts_to(&server, payout), vec![due]);
        assert_eq!(received_by(&node, payout, due), 1);
    }
    server.stop().unwrap();
}

#[test]
fn a_large_payout_that_waits_for_room_lets_small_ones_pass() {
    let root = TestRoot::new("large-payout-waits");
    let (data, node, coin) = node_with_small_coins(&root, 9);
    let payouts = payouts_in_key_order(9);
    let (small, large) = payouts.split_first().unwrap();
    let due = 128 * coin - LARGE_PAYOUT_FEE;
    // The small payout and seven large ones leave room for 127 coins.
    let mut dues = vec![(*small, coin / 2)];
    dues.extend(large.iter().map(|payout| (*payout, due)));
    credit_before_start(&node, &dues);
    let node = Arc::new(Mutex::new(node));
    let config = large_payout_config(&root, &data, &node);
    let server = spawn_pool_server(Arc::clone(&node), config).unwrap();
    let unpaid: Vec<_> = large
        .iter()
        .filter(|payout| amounts_to(&server, **payout).is_empty())
        .collect();
    assert_eq!(unpaid.len(), 1);
    // The large one is first in line now, and the small one still gets paid.
    credit_accepted_share(&server.shared.ledger, 1, coin / 3).unwrap();
    reconcile_pool_payouts(&server.shared, true).unwrap();
    assert_eq!(amounts_to(&server, *small), vec![coin / 3, coin / 2]);
    assert!(amounts_to(&server, *unpaid[0]).is_empty());
    mine_elsewhere(&mut node.lock().unwrap());
    reconcile_pool_payouts(&server.shared, true).unwrap();
    assert_eq!(amounts_to(&server, *unpaid[0]), vec![due]);
    server.stop().unwrap();
}

/// Fills the next block with payments that are not the pool's.
fn fill_next_block(node: &mut Node) {
    for _ in 0..16 {
        node.consolidate_dev_wallet(1_000, 128).unwrap();
    }
    assert_eq!(node.next_block_input_room(), 0);
}

#[test]
fn a_full_mempool_delays_payouts_but_stops_neither_the_run_nor_the_pool() {
    let root = TestRoot::new("large-payout-full-mempool");
    let (data, node, coin) = node_with_small_coins(&root, 17);
    let payouts = payouts_in_key_order(2);
    credit_before_start(&node, &[(payouts[0], coin / 2)]);
    let node = Arc::new(Mutex::new(node));
    let config = large_payout_config(&root, &data, &node);
    let server = spawn_pool_server(Arc::clone(&node), config.clone()).unwrap();
    let signed = payments_to(&server, payouts[0]).remove(0).1;
    server.stop().unwrap();
    drop(Arc::into_inner(node).unwrap());

    // The restarted node has forgotten the payment, and others fill the block
    // before the pool sends it again.
    let mut node = Node::open_with_profile(&data, crate::DEVNET_PROFILE).unwrap();
    let spent = signed.inputs[0].previous;
    node.set_exchange_withdrawal_reservations(HashMap::from([(spent, [1; 32])]));
    fill_next_block(&mut node);
    node.set_exchange_withdrawal_reservations(HashMap::new());
    let node = Arc::new(Mutex::new(node));
    let server = spawn_pool_server(Arc::clone(&node), config).unwrap();
    register_session(&server.shared.ledger, 2, "worker2".to_owned(), payouts[1]).unwrap();
    credit_accepted_share(&server.shared.ledger, 2, coin / 2).unwrap();
    for _ in 0..3 {
        reconcile_pool_payouts(&server.shared, true).unwrap();
    }
    // The signed payment waits, and no other is signed meanwhile.
    assert_eq!(node.lock().unwrap().mempool.len(), 16);
    assert!(amounts_to(&server, payouts[1]).is_empty());
    for _ in 0..2 {
        mine_elsewhere(&mut node.lock().unwrap());
        reconcile_pool_payouts(&server.shared, true).unwrap();
    }
    assert_eq!(payments_to(&server, payouts[0]).remove(0).1, signed);
    for payout in payouts {
        assert_eq!(amounts_to(&server, payout), vec![coin / 2]);
        assert_eq!(received_by(&node, payout, coin / 2), 1);
    }
    server.stop().unwrap();
}

#[test]
fn a_balance_waiting_for_unchecked_coins_is_paid_from_the_checked_ones() {
    use crate::work_gate::test_support::{ScriptedEngine, install};

    let root = TestRoot::new("large-payout-unchecked");
    let (data, mut node, coin) = node_with_small_coins(&root, 1);
    let [large, small] = payouts_in_key_order(2)[..] else {
        unreachable!()
    };
    credit_before_start(&node, &[(large, 200 * coin), (small, coin / 2)]);
    // The balance needs a coin another wallet sent, and the newest block,
    // which holds it, waits for its check.
    let checked = node.state.next_height() - 1;
    let incoming = payment_from_elsewhere(&node, node.wallet_destination());
    node.submit_transaction(incoming).unwrap();
    mine_elsewhere(&mut node);
    let checkpoint = node.index.active_chain[usize::try_from(checked).unwrap()];
    let rule =
        cmfd_consensus::ForgeMatrixV4WorkRule::with_pinned_heights(checked, checkpoint, [])
            .unwrap();
    install(
        &mut node,
        Some(rule),
        Some(ScriptedEngine::new(crate::honest_work::WorkEngineKind::Cpu)),
        None,
    );
    assert_eq!(node.work_validated_height(), Some(checked));
    let planned = dry_run(&mut node);
    let problem = planned[1].funding_problem.as_deref().unwrap();
    assert!(problem.contains("still being verified"), "{problem}");

    let node = Arc::new(Mutex::new(node));
    let config = large_payout_config(&root, &data, &node);
    let server = spawn_pool_server(Arc::clone(&node), config).unwrap();
    assert_eq!(amounts_to(&server, small), vec![coin / 2]);
    assert_eq!(
        amounts_to(&server, large),
        vec![127 * coin - LARGE_PAYOUT_FEE]
    );
    server.stop().unwrap();
}

#[test]
fn more_miners_than_one_run_pays_all_get_their_turn() {
    let root = TestRoot::new("large-payout-many");
    let (data, node, _) = node_with_small_coins(&root, 1);
    let payouts = payouts_in_key_order(40);
    assert!(payouts.len() > 2 * POOL_MAX_PAYOUTS_PER_TIP);
    let dues: Vec<_> = payouts.iter().map(|payout| (*payout, 500)).collect();
    credit_before_start(&node, &dues);
    let node = Arc::new(Mutex::new(node));
    let config = large_payout_config(&root, &data, &node);
    let server = spawn_pool_server(Arc::clone(&node), config).unwrap();
    assert_eq!(node.lock().unwrap().mempool.len(), POOL_MAX_PAYOUTS_PER_TIP);
    // One miner earns a little more and leaves; the others earn again before
    // every run, as on a busy pool.
    credit_accepted_share(&server.shared.ledger, 1, LARGE_PAYOUT_MINIMUM).unwrap();
    for _ in 0..3 {
        for session in 2..=payouts.len() as u64 {
            credit_accepted_share(&server.shared.ledger, session, 500).unwrap();
        }
        mine_elsewhere(&mut node.lock().unwrap());
        reconcile_pool_payouts(&server.shared, true).unwrap();
    }
    assert_eq!(
        amounts_to(&server, payouts[0]).iter().sum::<u64>(),
        500 + LARGE_PAYOUT_MINIMUM
    );
    for payout in &payouts {
        assert!(!amounts_to(&server, *payout).is_empty());
    }
    server.stop().unwrap();
}
