// Automatic payouts from a wallet of many small coins: a balance too large for
// one transaction, and a balance the wallet cannot fund, must not hold up the
// payouts behind them.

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
    // The offline status announced exactly that run, largest balance first.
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
            (hex::encode(large), part),
            (hex::encode(small), coin / 2),
            (hex::encode(last), coin / 3),
        ]
    );
    assert_eq!(planned[0].amount_atoms, due.to_string());
    let problem = planned[0].funding_problem.as_deref().unwrap();
    assert!(problem.contains("more than the 128 coins"), "{problem}");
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
    let received: u64 = node
        .lock()
        .unwrap()
        .state
        .utxos()
        .iter()
        .filter(|(_, output)| output.lock == OutputLock::Key(large))
        .map(|(_, output)| output.value)
        .sum();
    assert_eq!(received, due);
    server.stop().unwrap();
}

#[test]
fn the_rest_of_a_large_balance_waits_until_it_reaches_the_minimum() {
    let root = TestRoot::new("large-payout-rest");
    let (data, node, coin) = node_with_small_coins(&root, 2);
    let recipient = payouts_in_key_order(1)[0];
    let part = 128 * coin - LARGE_PAYOUT_FEE;
    credit_before_start(&node, &[(recipient, part + LARGE_PAYOUT_MINIMUM - 1)]);
    let node = Arc::new(Mutex::new(node));
    let config = large_payout_config(&root, &data, &node);
    let server = spawn_pool_server(Arc::clone(&node), config).unwrap();
    for _ in 0..2 {
        mine_elsewhere(&mut node.lock().unwrap());
        reconcile_pool_payouts(&server.shared, true).unwrap();
        assert_eq!(amounts_to(&server, recipient), vec![part]);
    }
    credit_accepted_share(&server.shared.ledger, 1, 1).unwrap();
    reconcile_pool_payouts(&server.shared, true).unwrap();
    assert_eq!(
        amounts_to(&server, recipient),
        vec![LARGE_PAYOUT_MINIMUM, part]
    );
    server.stop().unwrap();
}

#[test]
fn a_balance_the_wallet_cannot_fund_does_not_stop_the_others() {
    let root = TestRoot::new("large-payout-unfunded");
    let (data, mut node, coin) = node_with_small_coins(&root, 1);
    let [large, small] = payouts_in_key_order(2)[..] else {
        unreachable!()
    };
    // More than the whole wallet holds.
    credit_before_start(&node, &[(large, 200 * coin), (small, coin / 2)]);
    let planned = dry_run(&mut node);
    assert_eq!(planned[0].payout, hex::encode(large));
    assert_eq!(planned[0].next_payment_atoms.as_deref(), Some("0"));
    let problem = planned[0].funding_problem.as_deref().unwrap();
    assert!(problem.contains("insufficient funds"), "{problem}");
    assert_eq!(planned[1].payout, hex::encode(small));
    assert_eq!(
        planned[1].next_payment_atoms.as_ref(),
        Some(&planned[1].amount_atoms)
    );
    assert_eq!(planned[1].funding_problem, None);
    let node = Arc::new(Mutex::new(node));
    let config = large_payout_config(&root, &data, &node);
    let server = spawn_pool_server(Arc::clone(&node), config).unwrap();
    assert!(amounts_to(&server, large).is_empty());
    assert_eq!(amounts_to(&server, small), vec![coin / 2]);

    // The wallet earns a block; once that is spendable the balance is paid.
    let owner = {
        let mut node = node.lock().unwrap();
        let owner = node.wallet_destination();
        mine_one(&mut node);
        for _ in 0..COINBASE_MATURITY {
            mine_elsewhere(&mut node);
        }
        owner
    };
    assert_ne!(owner, large);
    reconcile_pool_payouts(&server.shared, true).unwrap();
    assert_eq!(amounts_to(&server, large), vec![200 * coin]);
    server.stop().unwrap();
}

#[test]
fn a_balance_waiting_for_unchecked_coins_does_not_stop_the_others() {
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
    let mut incoming = Transaction {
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
            lock: OutputLock::Key(node.wallet_destination()),
            spendable_height: 0,
        }],
    };
    incoming.sign_all(&[&elsewhere_key()]).unwrap();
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
    let problem = planned[0].funding_problem.as_deref().unwrap();
    assert!(problem.contains("still being verified"), "{problem}");

    let node = Arc::new(Mutex::new(node));
    let config = large_payout_config(&root, &data, &node);
    let server = spawn_pool_server(Arc::clone(&node), config).unwrap();
    assert!(amounts_to(&server, large).is_empty());
    assert_eq!(amounts_to(&server, small), vec![coin / 2]);
    server.stop().unwrap();
}

#[test]
fn more_miners_than_one_run_pays_are_all_paid_within_two_blocks() {
    let root = TestRoot::new("large-payout-many");
    let (data, node, _) = node_with_small_coins(&root, 1);
    let payouts = payouts_in_key_order(20);
    assert!(payouts.len() > POOL_MAX_PAYOUTS_PER_TIP);
    let dues: Vec<_> = payouts.iter().map(|payout| (*payout, 500)).collect();
    credit_before_start(&node, &dues);
    let node = Arc::new(Mutex::new(node));
    let config = large_payout_config(&root, &data, &node);
    let server = spawn_pool_server(Arc::clone(&node), config).unwrap();
    assert_eq!(node.lock().unwrap().mempool.len(), POOL_MAX_PAYOUTS_PER_TIP);
    // Every miner earns again before the next run, as on a busy pool.
    for session in 1..=payouts.len() as u64 {
        credit_accepted_share(&server.shared.ledger, session, 500).unwrap();
    }
    mine_elsewhere(&mut node.lock().unwrap());
    reconcile_pool_payouts(&server.shared, true).unwrap();
    for payout in payouts {
        assert!(!amounts_to(&server, payout).is_empty());
    }
    server.stop().unwrap();
}
