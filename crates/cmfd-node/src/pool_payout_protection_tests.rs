// Accounting/transport tests use the tiny reference proof, not a GPU/mainnet
// proof qualification. All nodes, keys and ledgers are isolated test fixtures.

use cmfd_consensus::{InputWitness, OutPoint, TRANSACTION_VERSION, TxInput, TxOutput};

#[test]
fn payout_guard_missing_or_torn_state_never_falls_back() {
    for failure in [
        "missing-snapshot",
        "missing-guard",
        "torn-guard",
        "foreign-guard",
        "older-guard",
    ] {
        let root = TestRoot::new(failure);
        let directory = root.path().join("ledger");
        let ledger = DurableLedger::open(Some(directory.clone()), [1; 32], [2; 32]).unwrap();
        register_session(&ledger, 1, "worker".into(), test_payout_signer().payout()).unwrap();
        let older_guard = fs::read(directory.join(POOL_LEDGER_GUARD_FILE)).unwrap();
        credit_accepted_share(&ledger, 1, 7).unwrap();
        ledger.write_final_snapshot().unwrap();
        let slot = ledger.state.lock().unwrap().generation & 1;
        drop(ledger);
        let guard = directory.join(POOL_LEDGER_GUARD_FILE);
        match failure {
            "missing-snapshot" => {
                fs::remove_file(directory.join(format!("{POOL_LEDGER_FILE_PREFIX}.{slot}.json")))
                    .unwrap()
            }
            "missing-guard" => fs::remove_file(guard).unwrap(),
            "torn-guard" => fs::write(guard, b"{\"generation\":").unwrap(),
            "older-guard" => fs::write(guard, older_guard).unwrap(),
            "foreign-guard" => {
                let mut value: serde_json::Value =
                    serde_json::from_slice(&fs::read(&guard).unwrap()).unwrap();
                value["network_id"] = serde_json::json!([3; 32].to_vec());
                fs::write(guard, serde_json::to_vec(&value).unwrap()).unwrap();
            }
            _ => unreachable!(),
        }
        assert!(
            matches!(
                DurableLedger::open(Some(directory), [1; 32], [2; 32]),
                Err(PoolError::LedgerCorrupt(_))
            ),
            "{failure}"
        );
    }
}

#[test]
fn payout_guard_failed_write_poisoning_and_exclusive_lock_are_enforced() {
    let root = TestRoot::new("payout-guard-write-failure");
    let directory = root.path().join("ledger");
    let ledger = DurableLedger::open(Some(directory.clone()), [1; 32], [2; 32]).unwrap();
    assert!(matches!(
        DurableLedger::open(Some(directory.clone()), [1; 32], [2; 32]),
        Err(PoolError::LedgerInUse)
    ));
    register_session(&ledger, 1, "worker".into(), test_payout_signer().payout()).unwrap();
    let next_slot = (ledger.state.lock().unwrap().generation + 1) & 1;
    let target = directory.join(format!("{POOL_LEDGER_FILE_PREFIX}.{next_slot}.json"));
    fs::remove_file(&target).unwrap();
    fs::create_dir(&target).unwrap(); // Force snapshot replacement failure after the guard write.
    assert!(
        register_session(&ledger, 2, "second".into(), test_payout_signer().payout()).is_err()
    );
    assert!(matches!(
        credit_accepted_share(&ledger, 1, 7),
        Err(PoolError::LedgerFaulted)
    ));
    assert!(matches!(
        snapshot_ledger(&ledger),
        Err(PoolError::LedgerFaulted)
    ));
    drop(ledger);
    assert!(matches!(
        DurableLedger::open(Some(directory), [1; 32], [2; 32]),
        Err(PoolError::LedgerCorrupt(_))
    ));
}

#[test]
fn pool_payout_operator_preflight_never_creates_a_missing_directory() {
    let root = TestRoot::new("payout-preflight");
    let missing = root.path().join("typo-node");
    assert!(require_existing_pool_ledger(&missing).is_err());
    assert!(!missing.exists());
}

#[test]
fn automatic_payouts_require_persistent_accounting() {
    let (root, server, node, _) = server("payout-durability-required");
    server.stop().unwrap();
    let destination = node.lock().unwrap().wallet_destination();
    let mut config = PoolServerConfig::devnet(
        "127.0.0.1:0".parse().unwrap(),
        fs::read(root.path().join("pool.crt.der")).unwrap(),
        fs::read(root.path().join("pool.key.der")).unwrap(),
        destination,
    );
    config.payout_policy = Some(PoolPayoutPolicy {
        minimum_payout_atoms: 100,
        fee_atoms: 1,
    });
    assert!(matches!(
        spawn_pool_server(node, config),
        Err(PoolError::PayoutLedgerRequired)
    ));
}

fn protection_ledger(node: &Node) -> DurableLedger {
    DurableLedger::open(
        Some(node.data_dir.join("pool-ledger")),
        node.params.network_id,
        node.fingerprint,
    )
    .unwrap()
}

fn protection_request(report: &PoolPayoutProtectionReport) -> PoolPayoutReconciliationRequest {
    PoolPayoutReconciliationRequest {
        expected_tip: decode_hex_32(&report.chain_tip).unwrap(),
        expected_ledger_generation: report.ledger_generation,
        fee_atoms: 1,
        operator_note: "Reconciled fixture funding without altering miner credits".into(),
        release_spent_payments: Vec::new(),
    }
}

#[test]
fn payout_reorg_hold_restart_restore_manual_resume_and_second_paid_reorg() {
    let root = TestRoot::new("payout-deep-reorg-lifecycle");
    let data = root.path().join("node");
    let mut node = Node::open_with_profile(&data, crate::DEVNET_PROFILE).unwrap();
    let owner = node.wallet_destination();
    let recipient = test_payout_signer().payout();
    let now = unix_time_seconds().unwrap();
    let mut original = Vec::new();
    for offset in 0..COINBASE_MATURITY {
        original.push(node.mine_once(owner, now + offset, 10_000).unwrap());
    }
    let block = &original[0];
    let reward = block
        .coinbase
        .outputs
        .iter()
        .filter(|o| o.lock == OutputLock::Key(owner))
        .map(|o| o.value)
        .sum();
    let ledger = protection_ledger(&node);
    register_session(&ledger, 1, "affected".into(), recipient).unwrap();
    reserve_pending_pool_block(
        &ledger,
        1,
        PoolBlockCredit {
            block_id: block.block_id(),
            parent: block.challenge.previous_block,
            height: block.challenge.height,
            miner_reward_atoms: reward,
            share_target: [0xff; 32],
            block_target: block.challenge.target,
        },
        0,
        Some(PoolPplnsPolicy {
            operator_fee_bps: 300,
            window_shares: 1,
        }),
    )
    .unwrap();
    finalize_pending_pool_block(
        &ledger,
        block.block_id(),
        PoolBlockState::Canonical,
        COINBASE_MATURITY,
        0,
    )
    .unwrap();
    let earned = snapshot_ledger(&ledger).unwrap().credited_devnet_atoms;
    assert!(earned > 100);
    drop(ledger);

    let mut fork =
        Node::open_with_profile(root.path().join("fork"), crate::DEVNET_PROFILE).unwrap();
    let alternate_owner =
        PoolPayoutSigner::new(SigningKey::from_slice(&[0x71; 32]).unwrap()).payout();
    for offset in 0..COINBASE_MATURITY + 2 {
        let block = fork
            .mine_once(alternate_owner, now + offset, 10_000)
            .unwrap();
        node.submit_block(block, now + offset).unwrap();
    }
    let held = inspect_pool_payout_protection(&mut node, 1).unwrap();
    assert!(held.protection.all_payouts_paused);
    assert_eq!(held.protection.unresolved_incidents.len(), 2);
    assert_eq!(held.outstanding_credit_atoms, earned.to_string());
    assert_eq!(held.funding_shortfall_atoms, (earned + 1).to_string());
    assert!(reconcile_pool_payout_protection(&mut node, protection_request(&held)).is_err());
    drop(node);
    let mut node = Node::open_with_profile(&data, crate::DEVNET_PROFILE).unwrap();
    let restarted = inspect_pool_payout_protection(&mut node, 1).unwrap();
    assert_eq!(restarted.ledger_generation, held.ledger_generation);
    assert_eq!(restarted.protection, held.protection);

    // Restore the original branch. Recovery of its backing is not operator
    // approval: neither the holds nor the original earned credit may disappear.
    let mut restoration =
        Node::open_with_profile(root.path().join("restoration"), crate::DEVNET_PROFILE).unwrap();
    for block in original {
        restoration.submit_block(block, now + 200).unwrap();
    }
    for offset in COINBASE_MATURITY..COINBASE_MATURITY + 4 {
        let block = restoration.mine_once(owner, now + offset, 10_000).unwrap();
        node.submit_block(block, now + offset).unwrap();
    }
    let restored = inspect_pool_payout_protection(&mut node, 1).unwrap();
    assert!(restored.protection.requires_reconciliation);
    assert_eq!(restored.funding_shortfall_atoms, "0");
    let mut stale = protection_request(&restored);
    stale.expected_ledger_generation -= 1;
    assert!(reconcile_pool_payout_protection(&mut node, stale).is_err());
    let mut stale = protection_request(&restored);
    stale.expected_tip = [0; 32];
    assert!(reconcile_pool_payout_protection(&mut node, stale).is_err());
    let mut bad_note = protection_request(&restored);
    bad_note.operator_note = "bad\nnote".into();
    assert!(reconcile_pool_payout_protection(&mut node, bad_note).is_err());
    let resumed =
        reconcile_pool_payout_protection(&mut node, protection_request(&restored)).unwrap();
    assert!(!resumed.protection.requires_reconciliation);
    assert_eq!(resumed.protection.resolved_incidents, 2);
    assert_eq!(resumed.outstanding_credit_atoms, earned.to_string());
    assert!(
        node.mempool.is_empty(),
        "operator command must not send a payment"
    );

    let node = Arc::new(Mutex::new(node));
    let (cert, key, _) = certificate(&root);
    let mut config = PoolServerConfig::devnet(
        "127.0.0.1:0".parse().unwrap(),
        fs::read(cert).unwrap(),
        fs::read(key).unwrap(),
        owner,
    );
    config.ledger_directory = Some(data.join("pool-ledger"));
    config.payout_policy = Some(PoolPayoutPolicy {
        minimum_payout_atoms: 100,
        fee_atoms: 1,
    });
    let server = spawn_pool_server(Arc::clone(&node), config.clone()).unwrap();
    let paid = server.ledger_snapshot().unwrap();
    assert_eq!(paid.payout_transactions.len(), 1);
    assert_eq!(paid.payout_transactions[0].amount_atoms, earned);
    node.lock()
        .unwrap()
        .mine_once(owner, now + COINBASE_MATURITY + 4, 10_000)
        .unwrap();
    assert_eq!(
        server.ledger_snapshot().unwrap().payout_transactions[0].state,
        "confirmed"
    );
    server.stop().unwrap();
    let server = spawn_pool_server(Arc::clone(&node), config).unwrap();
    assert_eq!(
        server.ledger_snapshot().unwrap().payout_transactions.len(),
        1
    );

    // Reorg again after an actual payment. Keep its exact signature/reservation,
    // create a fresh incident, and refuse funded resume while inputs are invalid.
    for offset in COINBASE_MATURITY + 2..COINBASE_MATURITY + 7 {
        let block = fork
            .mine_once(alternate_owner, now + offset, 10_000)
            .unwrap();
        node.lock()
            .unwrap()
            .submit_block(block, now + offset)
            .unwrap();
    }
    for _ in 0..3 {
        reconcile_pool_payouts(&server.shared, true).unwrap();
    }
    let second_loss = server.ledger_snapshot().unwrap();
    assert_eq!(second_loss.payout_transactions.len(), 1);
    assert_eq!(
        second_loss.payout_transactions[0].txid,
        paid.payout_transactions[0].txid
    );
    assert_eq!(second_loss.payout_transactions[0].state, "prepared");
    assert_eq!(second_loss.payouts[0].reserved_payout_atoms, earned);
    assert_eq!(second_loss.payouts[0].credited_devnet_atoms, earned);
    assert!(second_loss.payouts[0].payout_on_hold);
    assert_eq!(second_loss.payout_protection.resolved_incidents, 2);
    assert_eq!(
        second_loss
            .payout_protection
            .unresolved_incidents
            .iter()
            .filter(|i| i.reason == "reward_backing_lost")
            .count(),
        1
    );
    server.stop().unwrap();
    let mut node = node.lock().unwrap();
    let blocked = inspect_pool_payout_protection(&mut node, 1).unwrap();
    assert_eq!(blocked.blocking_signed_transactions.len(), 1);
    assert!(reconcile_pool_payout_protection(&mut node, protection_request(&blocked)).is_err());
}

#[test]
fn payout_hold_is_scoped_and_wallet_planner_keeps_signed_inputs_reserved() {
    let root = TestRoot::new("payout-input-reservations");
    let mut node =
        Node::open_with_profile(root.path().join("node"), crate::DEVNET_PROFILE).unwrap();
    let owner = node.wallet_destination();
    let now = unix_time_seconds().unwrap();
    for offset in 0..COINBASE_MATURITY + 2 {
        node.mine_once(owner, now + offset, 10_000).unwrap();
    }
    let recipient = test_payout_signer().payout();
    let other = PoolPayoutSigner::new(SigningKey::from_slice(&[0x75; 32]).unwrap()).payout();
    let ledger = protection_ledger(&node);
    register_session(&ledger, 1, "affected".into(), recipient).unwrap();
    register_session(&ledger, 2, "unaffected".into(), other).unwrap();
    credit_accepted_share(&ledger, 1, 120).unwrap();
    credit_accepted_share(&ledger, 2, 130).unwrap();
    let (signed, _) = node.prepare_dev_wallet_payment(recipient, 120, 1).unwrap();
    let txid = signed.txid();
    ledger
        .transaction(|state| {
            state.payout_transactions.insert(
                txid,
                PayoutTransactionRecord {
                    payout: recipient,
                    amount_atoms: 120,
                    fee_atoms: 1,
                    transaction: signed.clone(),
                    state: PoolPayoutTransactionState::Prepared,
                    confirmations: 0,
                    created_at: None,
                    confirmed_at: None,
                    absent_through: None,
                    spent_input: None,
                },
            );
            Ok(())
        })
        .unwrap();
    payout_protection::missing_funding(&ledger, &node, txid).unwrap();
    let policy = PoolPayoutPolicy {
        minimum_payout_atoms: 100,
        fee_atoms: 1,
    };
    assert_eq!(
        payout_candidates(&ledger.state.lock().unwrap(), policy.minimum_payout_atoms).unwrap(),
        vec![(other, 130)]
    );
    let reserved = signed.inputs.iter().map(|i| i.previous).collect();
    let unrelated = node
        .plan_pool_wallet_payment(other, 130, 1, &reserved)
        .unwrap()
        .transaction;
    assert!(unrelated.inputs.iter().all(|input| {
        !signed
            .inputs
            .iter()
            .any(|pending| pending.previous == input.previous)
    }));
    drop(ledger);
    let report = inspect_pool_payout_protection(&mut node, 1).unwrap();
    assert_eq!(report.outstanding_credit_atoms, "250");
    assert_eq!(report.fee_reserve_atoms, "2");
    assert_eq!(
        report.protection.affected_payouts,
        vec![hex::encode(recipient)]
    );
    assert!(!report.protection.all_payouts_paused);
    assert!(report.blocking_signed_transactions.is_empty());
    // The dry run lists only the unheld, unreserved credit the next automatic
    // run would pay, at the configured minimum.
    assert_eq!(report.planned_payout_minimum_atoms.as_deref(), Some("100"));
    assert_eq!(report.planned_payouts.len(), 1);
    assert_eq!(report.planned_payouts[0].payout, hex::encode(other));
    assert_eq!(report.planned_payouts[0].amount_atoms, "130");
    assert_eq!(report.planned_payout_atoms, "130");
    assert_eq!(report.planned_payout_fees_atoms, "1");
    // Funds committed to another custody flow do not back pool liabilities.
    let unavailable = node
        .state
        .utxos()
        .iter()
        .filter(|(_, output)| {
            output.lock == OutputLock::Key(owner)
                && output.spendable_height <= node.state.next_height()
        })
        .map(|(outpoint, _)| (*outpoint, [0x55; 32]))
        .collect();
    node.set_exchange_withdrawal_reservations(unavailable);
    let underfunded = inspect_pool_payout_protection(&mut node, 1).unwrap();
    assert_eq!(underfunded.mature_wallet_assets_atoms, "0");
    assert_eq!(underfunded.funding_shortfall_atoms, "252");
    assert!(underfunded.protection.all_payouts_paused);
    assert!(reconcile_pool_payout_protection(&mut node, protection_request(&underfunded)).is_err());
    node.set_exchange_withdrawal_reservations(HashMap::new());

    // A manual transaction conflict is not permission to erase a signed pool
    // transaction. Its inputs also must not be counted as available coverage.
    let (manual, _) = node.prepare_dev_wallet_payment(other, 131, 1).unwrap();
    assert_eq!(manual.inputs[0].previous, signed.inputs[0].previous);
    node.submit_transaction(manual.clone()).unwrap();
    let conflict = inspect_pool_payout_protection(&mut node, 1).unwrap();
    assert_eq!(
        conflict.blocking_signed_transactions,
        vec![hex::encode(txid)]
    );
    assert!(
        conflict.mature_wallet_assets_atoms.parse::<u64>().unwrap()
            < report.mature_wallet_assets_atoms.parse::<u64>().unwrap()
    );
    assert!(reconcile_pool_payout_protection(&mut node, protection_request(&conflict)).is_err());
    // Simulate unconfirmed transaction eviction on this disposable node only.
    node.mempool.clear();
    node.mempool_bytes = 0;
    let report = inspect_pool_payout_protection(&mut node, 1).unwrap();
    // Valid old signatures can be resumed; the command itself does not send them.
    let resumed = reconcile_pool_payout_protection(&mut node, protection_request(&report)).unwrap();
    assert!(!resumed.protection.requires_reconciliation);
    assert!(node.mempool.is_empty());
    // Reconciliation reports no dry run: it has no payout minimum.
    assert!(resumed.planned_payout_minimum_atoms.is_none());
    assert!(resumed.planned_payouts.is_empty());
}

#[test]
fn distributed_reward_losing_maturity_holds_without_revoking_credit() {
    let root = TestRoot::new("payout-maturity-regression");
    let node = Node::open_with_profile(root.path().join("node"), crate::DEVNET_PROFILE).unwrap();
    let ledger = protection_ledger(&node);
    let payout = test_payout_signer().payout();
    register_session(&ledger, 1, "worker".into(), payout).unwrap();
    let block_id = [0x45; 32];
    reserve_pending_pool_block(
        &ledger,
        1,
        PoolBlockCredit {
            block_id,
            parent: [0x46; 32],
            height: 1,
            miner_reward_atoms: 100,
            share_target: [0xff; 32],
            block_target: [0x3f; 32],
        },
        0,
        Some(PoolPplnsPolicy {
            operator_fee_bps: 300,
            window_shares: 1,
        }),
    )
    .unwrap();
    finalize_pending_pool_block(
        &ledger,
        block_id,
        PoolBlockState::Canonical,
        COINBASE_MATURITY,
        0,
    )
    .unwrap();
    ledger
        .transaction(|state| {
            state.blocks.get_mut(&block_id).unwrap().confirmations = COINBASE_MATURITY - 1;
            payout_protection::observe_backing(state, &node, block_id)
        })
        .unwrap();
    let held = snapshot_ledger(&ledger).unwrap();
    assert_eq!(held.credited_devnet_atoms, 97);
    assert_eq!(held.payouts[0].held_payout_atoms, 97);
    assert!(held.payouts[0].payout_on_hold);
    assert!(!held.payout_protection.all_payouts_paused);
    ledger
        .transaction(|state| {
            state.blocks.get_mut(&block_id).unwrap().confirmations = COINBASE_MATURITY;
            payout_protection::observe_backing(state, &node, block_id)
        })
        .unwrap();
    assert!(snapshot_ledger(&ledger).unwrap().payouts[0].payout_on_hold);
    drop(ledger);
    let restarted = protection_ledger(&node);
    let held = snapshot_ledger(&restarted).unwrap();
    assert_eq!(held.credited_devnet_atoms, 97);
    assert_eq!(held.payout_protection.unresolved_incidents.len(), 1);
}

#[test]
fn legacy_abandoned_signatures_are_held_and_never_automatically_replaced() {
    let root = TestRoot::new("payout-legacy-abandoned");
    let mut node =
        Node::open_with_profile(root.path().join("node"), crate::DEVNET_PROFILE).unwrap();
    let owner = node.wallet_destination();
    let now = unix_time_seconds().unwrap();
    for offset in 0..COINBASE_MATURITY {
        node.mine_once(owner, now + offset, 10_000).unwrap();
    }
    let recipient = test_payout_signer().payout();
    let ledger = protection_ledger(&node);
    register_session(&ledger, 1, "legacy".into(), recipient).unwrap();
    credit_accepted_share(&ledger, 1, 120).unwrap();
    let (transaction, _) = node.prepare_dev_wallet_payment(recipient, 120, 1).unwrap();
    ledger
        .transaction(|state| {
            state.payout_transactions.insert(
                transaction.txid(),
                PayoutTransactionRecord {
                    payout: recipient,
                    amount_atoms: 120,
                    fee_atoms: 1,
                    transaction,
                    state: PoolPayoutTransactionState::Abandoned,
                    confirmations: 0,
                    created_at: None,
                    confirmed_at: None,
                    absent_through: None,
                    spent_input: None,
                },
            );
            Ok(())
        })
        .unwrap();
    drop(ledger);
    let report = inspect_pool_payout_protection(&mut node, 1).unwrap();
    assert!(report.legacy_abandoned_transactions_require_review);
    assert!(report.protection.requires_reconciliation);
    assert!(reconcile_pool_payout_protection(&mut node, protection_request(&report)).is_err());
    let ledger = protection_ledger(&node);
    assert!(
        payout_candidates(&ledger.state.lock().unwrap(), 100)
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        snapshot_ledger(&ledger).unwrap().payouts[0].held_payout_atoms,
        120
    );
}

#[test]
fn payout_hold_lifts_itself_once_the_payout_is_confirmed_deep_enough() {
    let root = TestRoot::new("payout-hold-auto-clear");
    let mut node =
        Node::open_with_profile(root.path().join("node"), crate::DEVNET_PROFILE).unwrap();
    let owner = node.wallet_destination();
    let now = unix_time_seconds().unwrap();
    for offset in 0..COINBASE_MATURITY + 2 {
        node.mine_once(owner, now + offset, 10_000).unwrap();
    }
    let recipient = test_payout_signer().payout();
    let ledger = protection_ledger(&node);
    register_session(&ledger, 1, "affected".into(), recipient).unwrap();
    credit_accepted_share(&ledger, 1, 120).unwrap();
    let (signed, _) = node.prepare_dev_wallet_payment(recipient, 120, 1).unwrap();
    let txid = signed.txid();
    let set_payment = |state: PoolPayoutTransactionState, confirmations: u64| {
        ledger
            .transaction(|ledger| {
                ledger.payout_transactions.insert(
                    txid,
                    PayoutTransactionRecord {
                        payout: recipient,
                        amount_atoms: 120,
                        fee_atoms: 1,
                        transaction: signed.clone(),
                        state,
                        confirmations,
                        created_at: None,
                        confirmed_at: None,
                        absent_through: None,
                        spent_input: None,
                    },
                );
                Ok(())
            })
            .unwrap();
    };
    set_payment(PoolPayoutTransactionState::Prepared, 0);
    payout_protection::missing_funding(&ledger, &node, txid).unwrap();
    let held = |ledger: &DurableLedger| {
        let state = ledger.state.lock().unwrap();
        payout_protection::snapshot(&state)
            .affected_payouts
            .contains(&hex::encode(recipient))
    };
    assert!(held(&ledger));

    // Confirmed, but not yet COINBASE_MATURITY deep: the hold stays.
    set_payment(PoolPayoutTransactionState::Confirmed, COINBASE_MATURITY - 1);
    payout_protection::auto_resolve(&ledger, &node, 1).unwrap();
    assert!(held(&ledger));

    // Deep enough: the hold lifts with an automatic receipt that passes the
    // same validation as an operator's reconcile.
    set_payment(PoolPayoutTransactionState::Confirmed, COINBASE_MATURITY);
    payout_protection::auto_resolve(&ledger, &node, 1).unwrap();
    assert!(!held(&ledger));
    let snapshot = {
        let state = ledger.state.lock().unwrap();
        validate_ledger(&state).unwrap();
        payout_protection::snapshot(&state)
    };
    assert!(!snapshot.requires_reconciliation);
    assert_eq!(snapshot.resolved_incidents, 1);
    // Nothing left to do on the next pass.
    let generation = ledger.state.lock().unwrap().generation;
    payout_protection::auto_resolve(&ledger, &node, 1).unwrap();
    assert_eq!(ledger.state.lock().unwrap().generation, generation);
}

/// Real signatures on separate outputs, optionally locked for a few more
/// blocks. Plenty of unrelated mature coins remain to cover the pool credits.
fn pending_protection_payments(
    node: &mut Node,
    count: usize,
    delay: u64,
) -> (DurableLedger, Vec<Transaction>, u64) {
    let owner = node.wallet_destination();
    let mine = |node: &mut Node| {
        node.mine_once(
            owner,
            crate::DEVNET_GENESIS_TIMESTAMP + node.state.next_height() * 60,
            10_000,
        )
        .unwrap();
    };
    for _ in 0..COINBASE_MATURITY + 12 {
        mine(node);
    }
    let spendable_height = node.state.next_height() + delay;
    let (mut funding, _) = node
        .prepare_dev_wallet_payment(owner, count as u64 * 121, 1)
        .unwrap();
    let change = funding.outputs.split_off(1);
    funding.outputs = (0..count)
        .map(|_| TxOutput {
            value: 121,
            lock: OutputLock::Key(owner),
            spendable_height,
        })
        .collect();
    funding.outputs.extend(change);
    funding
        .sign_all(&vec![&node.wallet_signing_key; funding.inputs.len()])
        .unwrap();
    node.submit_transaction(funding.clone()).unwrap();
    mine(node);
    let ledger = protection_ledger(node);
    let mut payments = Vec::new();
    for index in 0..count {
        let payout = PoolPayoutSigner::new(
            SigningKey::from_bytes((&[0x80 + index as u8; 32]).into()).unwrap(),
        )
        .payout();
        register_session(
            &ledger,
            index as u64 + 1,
            format!("pending-{index}"),
            payout,
        )
        .unwrap();
        credit_accepted_share(&ledger, index as u64 + 1, 120).unwrap();
        let mut transaction = Transaction {
            network_id: node.params.network_id,
            version: TRANSACTION_VERSION,
            inputs: vec![TxInput {
                previous: OutPoint {
                    txid: funding.txid(),
                    index: index as u32,
                },
                witness: InputWitness::Key {
                    public_key: owner,
                    signature: Vec::new(),
                },
            }],
            outputs: vec![TxOutput {
                value: 120,
                lock: OutputLock::Key(payout),
                spendable_height: 0,
            }],
        };
        transaction.sign_all(&[&node.wallet_signing_key]).unwrap();
        ledger
            .transaction(|state| {
                state.payout_transactions.insert(
                    transaction.txid(),
                    PayoutTransactionRecord {
                        payout,
                        amount_atoms: 120,
                        fee_atoms: 1,
                        transaction: transaction.clone(),
                        state: PoolPayoutTransactionState::Prepared,
                        confirmations: 0,
                        created_at: Some(PayoutTransactionLocation {
                            height: node.state.next_height() - 1,
                            block_id: node.state.tip(),
                        }),
                        confirmed_at: None,
                        absent_through: None,
                        spent_input: None,
                    },
                );
                Ok(())
            })
            .unwrap();
        payments.push(transaction);
    }
    (ledger, payments, spendable_height)
}

#[test]
fn payout_validation_retry_recovers_nine_unchanged_payments_after_restart() {
    let root = TestRoot::new("payout-validation-retry-batch");
    let data = root.path().join("node");
    let mut node = Node::open_with_profile(&data, crate::DEVNET_PROFILE).unwrap();
    let (ledger, payments, spendable_height) = pending_protection_payments(&mut node, 9, 3);
    for payment in &payments {
        assert!(matches!(
            node.state
                .validate_transactions_for_next_block(std::slice::from_ref(payment)),
            Err(cmfd_consensus::ChainError::ImmatureInput(_))
        ));
    }
    payout_protection::refresh_payment_states(&ledger, &mut node).unwrap();
    let snapshot = snapshot_ledger(&ledger).unwrap();
    assert!(snapshot.payout_protection.unresolved_incidents.is_empty());
    assert_eq!(snapshot.payout_transactions.len(), 9);
    assert!(
        snapshot
            .payouts
            .iter()
            .all(|p| p.reserved_payout_atoms == 120)
    );

    // Simulate upgrading a ledger with the old sweep's false-positive holds.
    for payment in &payments {
        payout_protection::missing_funding(&ledger, &node, payment.txid()).unwrap();
    }
    payout_protection::auto_resolve(&ledger, &node, 1).unwrap();
    assert_eq!(
        snapshot_ledger(&ledger)
            .unwrap()
            .payout_protection
            .unresolved_incidents
            .len(),
        9
    );
    drop(ledger);
    drop(node);
    let mut node = Node::open_with_profile(&data, crate::DEVNET_PROFILE).unwrap();
    let report = inspect_pool_payout_protection(&mut node, 1).unwrap();
    assert_eq!(report.reserved_payout_inputs.len(), 9);
    for payment in &payments {
        let reservation = report
            .reserved_payout_inputs
            .iter()
            .find(|r| r.payout_txid == hex::encode(payment.txid()))
            .unwrap();
        assert_eq!(
            reservation.input_txid,
            hex::encode(payment.inputs[0].previous.txid)
        );
        assert_eq!(reservation.input_index, payment.inputs[0].previous.index);
    }
    assert_eq!(report.protection.unresolved_incidents.len(), 9);
    let owner = node.wallet_destination();
    let node = Arc::new(Mutex::new(node));
    let (cert, key, _) = certificate(&root);
    let mut config = PoolServerConfig::devnet(
        "127.0.0.1:0".parse().unwrap(),
        fs::read(cert).unwrap(),
        fs::read(key).unwrap(),
        owner,
    );
    config.ledger_directory = Some(data.join("pool-ledger"));
    config.payout_policy = Some(PoolPayoutPolicy {
        minimum_payout_atoms: 100,
        fee_atoms: 1,
    });
    let server = spawn_pool_server(Arc::clone(&node), config.clone()).unwrap();
    assert!(node.lock().unwrap().mempool.is_empty());
    {
        let mut node = node.lock().unwrap();
        while node.state.next_height() < spendable_height {
            let timestamp = crate::DEVNET_GENESIS_TIMESTAMP + node.state.next_height() * 60;
            node.mine_once(owner, timestamp, 10_000).unwrap();
        }
    }
    reconcile_pool_payouts(&server.shared, false).unwrap();
    let resumed = server.ledger_snapshot().unwrap();
    assert!(!resumed.payout_protection.requires_reconciliation);
    assert_eq!(resumed.payout_protection.resolved_incidents, 9);
    assert_eq!(resumed.payout_transactions.len(), 9);
    assert!(
        resumed
            .payout_transactions
            .iter()
            .all(|p| p.state == "broadcast")
    );
    {
        let mut node = node.lock().unwrap();
        for payment in &payments {
            assert_eq!(&node.mempool[&payment.txid()].transaction, payment);
        }
        let timestamp = crate::DEVNET_GENESIS_TIMESTAMP + node.state.next_height() * 60;
        node.mine_once(owner, timestamp, 10_000).unwrap();
    }
    reconcile_pool_payouts(&server.shared, false).unwrap();
    let confirmed = server.ledger_snapshot().unwrap();
    assert_eq!(confirmed.payout_transactions.len(), 9);
    assert!(
        confirmed
            .payouts
            .iter()
            .all(|p| p.confirmed_payout_atoms == 120)
    );
    server.stop().unwrap();
    let server = spawn_pool_server(Arc::clone(&node), config).unwrap();
    assert_eq!(
        server.ledger_snapshot().unwrap().payout_transactions.len(),
        9
    );
    assert!(node.lock().unwrap().mempool.is_empty());
    server.stop().unwrap();
    let mut node = node.lock().unwrap();
    assert!(
        inspect_pool_payout_protection(&mut node, 1)
            .unwrap()
            .reserved_payout_inputs
            .is_empty()
    );
    let ledger = protection_ledger(&node);
    let state = ledger.state.lock().unwrap();
    validate_ledger(&state).unwrap();
    let protection = serde_json::to_value(&state.payout_protection).unwrap();
    for incident in protection["incidents"].as_array().unwrap() {
        let receipt = &incident["resolution"];
        assert!(
            receipt["operator_note"]
                .as_str()
                .unwrap()
                .contains("unchanged signed payout validates again")
        );
        assert!(
            receipt["mature_assets"].as_u64().unwrap()
                >= receipt["required_assets"].as_u64().unwrap()
        );
    }
}

#[test]
fn payout_validation_recovery_checks_coverage_and_signature_conflicts() {
    for guard in [
        "own-mempool",
        "mempool",
        "exchange",
        "duplicate",
        "legacy",
        "spent",
        "shortfall",
    ] {
        let root = TestRoot::new(&format!("payout-retry-{guard}"));
        let mut node =
            Node::open_with_profile(root.path().join("node"), crate::DEVNET_PROFILE).unwrap();
        let (ledger, payments, _) = pending_protection_payments(&mut node, 1, 0);
        let payment = &payments[0];
        let txid = payment.txid();
        let mut conflict = payment.clone();
        conflict.outputs[0].value -= 1;
        conflict.sign_all(&[&node.wallet_signing_key]).unwrap();
        match guard {
            "own-mempool" => {
                node.submit_transaction(payment.clone()).unwrap();
            }
            "mempool" | "spent" => {
                node.submit_transaction(conflict).unwrap();
                if guard == "spent" {
                    let timestamp = crate::DEVNET_GENESIS_TIMESTAMP + node.state.next_height() * 60;
                    node.mine_once(node.wallet_destination(), timestamp, 10_000)
                        .unwrap();
                }
            }
            "exchange" => node.set_exchange_withdrawal_reservations(
                [(payment.inputs[0].previous, [0x55; 32])]
                    .into_iter()
                    .collect(),
            ),
            "duplicate" | "legacy" => {
                credit_accepted_share(&ledger, 1, 120).unwrap();
                ledger
                    .transaction(|state| {
                        let mut duplicate = state.payout_transactions[&txid].clone();
                        duplicate.amount_atoms = 119;
                        duplicate.fee_atoms = 2;
                        duplicate.transaction = conflict.clone();
                        if guard == "legacy" {
                            duplicate.state = PoolPayoutTransactionState::Abandoned;
                        }
                        state.payout_transactions.insert(conflict.txid(), duplicate);
                        Ok(())
                    })
                    .unwrap();
            }
            "shortfall" => {
                credit_accepted_share(&ledger, 1, u64::MAX / 2).unwrap();
            }
            _ => unreachable!(),
        }
        payout_protection::refresh_payment_states(&ledger, &mut node).unwrap();
        if guard == "spent" {
            assert_eq!(
                snapshot_ledger(&ledger)
                    .unwrap()
                    .payout_protection
                    .unresolved_incidents
                    .len(),
                1
            );
        } else if guard == "legacy" {
            assert_eq!(
                snapshot_ledger(&ledger)
                    .unwrap()
                    .payout_protection
                    .unresolved_incidents
                    .len(),
                1
            );
            payout_protection::missing_funding(&ledger, &node, txid).unwrap();
        } else {
            assert!(
                snapshot_ledger(&ledger)
                    .unwrap()
                    .payout_protection
                    .unresolved_incidents
                    .is_empty()
            );
            payout_protection::missing_funding(&ledger, &node, txid).unwrap();
        }
        payout_protection::check_funding(&ledger, &node, 1).unwrap();
        payout_protection::auto_resolve(&ledger, &node, 1).unwrap();
        let snapshot = snapshot_ledger(&ledger).unwrap();
        if guard == "own-mempool" {
            assert!(!snapshot.payout_protection.requires_reconciliation);
            assert_eq!(snapshot.payout_protection.resolved_incidents, 1);
            assert_eq!(&node.mempool[&txid].transaction, payment);
            assert_eq!(snapshot.payouts[0].reserved_payout_atoms, 120);
            assert_eq!(snapshot.payout_transactions[0].state, "broadcast");
            continue;
        }
        assert!(
            snapshot.payout_protection.requires_reconciliation,
            "{guard}"
        );
        assert_eq!(snapshot.payout_protection.resolved_incidents, 0, "{guard}");
        assert!(snapshot.payouts[0].payout_on_hold, "{guard}");
        assert_eq!(
            ledger.state.lock().unwrap().payout_transactions[&txid].transaction,
            *payment
        );
        assert!(snapshot.payouts[0].reserved_payout_atoms >= 120, "{guard}");
    }
}

#[test]
fn offline_status_distributes_a_block_maturing_at_the_configured_bonus_rate() {
    let root = TestRoot::new("payout-status-bonus");
    let mut node =
        Node::open_with_profile(root.path().join("node"), crate::DEVNET_PROFILE).unwrap();
    let owner = node.wallet_destination();
    let recipient = test_payout_signer().payout();
    let now = unix_time_seconds().unwrap();
    let mut blocks = Vec::new();
    for offset in 0..COINBASE_MATURITY {
        blocks.push(node.mine_once(owner, now + offset, 10_000).unwrap());
    }
    let block = &blocks[0];
    let reward: u64 = block
        .coinbase
        .outputs
        .iter()
        .filter(|o| o.lock == OutputLock::Key(owner))
        .map(|o| o.value)
        .sum();
    let ledger = protection_ledger(&node);
    register_session(&ledger, 1, "bonus".into(), recipient).unwrap();
    reserve_pending_pool_block(
        &ledger,
        1,
        PoolBlockCredit {
            block_id: block.block_id(),
            parent: block.challenge.previous_block,
            height: block.challenge.height,
            miner_reward_atoms: reward,
            share_target: [0xff; 32],
            block_target: block.challenge.target,
        },
        0,
        Some(PoolPplnsPolicy {
            operator_fee_bps: 300,
            window_shares: 1,
        }),
    )
    .unwrap();
    // The pool stopped one confirmation short of maturity with a funded reserve.
    finalize_pending_pool_block(
        &ledger,
        block.block_id(),
        PoolBlockState::Canonical,
        COINBASE_MATURITY - 1,
        0,
    )
    .unwrap();
    let reserve = 100_000_000_000;
    ledger
        .transaction(|ledger| {
            ledger.bonus_funded_atoms = reserve;
            ledger.bonus_reserve_atoms = reserve;
            ledger.bonus_funding.insert(
                [0x71; 32],
                BonusFundingRecord {
                    height: 1,
                    amount_atoms: reserve,
                },
            );
            Ok(())
        })
        .unwrap();
    drop(ledger);

    assert!(matches!(
        inspect_pool_payout_protection_with_limit(
            &mut node,
            1,
            DEFAULT_POOL_LEDGER_MAX_BYTES,
            DEFAULT_POOL_MINIMUM_PAYOUT_ATOMS,
            MAX_POOL_BONUS_RATE_BPS + 1,
        ),
        Err(PoolError::InvalidBonusRate)
    ));
    // The status command matures the block at the service's rate, once.
    let report = inspect_pool_payout_protection_with_limit(
        &mut node,
        1,
        DEFAULT_POOL_LEDGER_MAX_BYTES,
        DEFAULT_POOL_MINIMUM_PAYOUT_ATOMS,
        1_000,
    )
    .unwrap();
    let distributable = reward - operator_fee_atoms(reward, 300);
    let bonus = distributable / 10;
    assert!(bonus > 0);
    assert_eq!(
        report.outstanding_credit_atoms,
        (distributable + bonus).to_string()
    );
    let snapshot = snapshot_ledger(&protection_ledger(&node)).unwrap();
    assert!(snapshot.blocks[0].pplns_distributed);
    assert_eq!(snapshot.blocks[0].bonus_rate_bps, Some(1_000));
    assert_eq!(snapshot.blocks[0].bonus_atoms, Some(bonus));
    assert_eq!(snapshot.bonus_credited_atoms, bonus);
    assert_eq!(snapshot.bonus_reserve_atoms, reserve - bonus);
    assert_eq!(snapshot.payouts[0].bonus_atoms, bonus);
}

#[test]
fn payout_transaction_locations_round_trip_and_stay_absent_from_legacy_bytes() {
    #[derive(Serialize)]
    struct PreviousPayoutTransactionRecord<'a> {
        payout: [u8; 32],
        amount_atoms: u64,
        fee_atoms: u64,
        transaction: &'a Transaction,
        state: PoolPayoutTransactionState,
        confirmations: u64,
    }
    #[derive(Serialize)]
    struct PreviousStoredPayoutTransactionRecordV1<'a> {
        txid: [u8; 32],
        record: PreviousPayoutTransactionRecord<'a>,
    }

    let payout = test_payout_signer().payout();
    let transaction = Transaction {
        network_id: [0x7e; 32],
        version: 1,
        inputs: Vec::new(),
        outputs: vec![cmfd_consensus::TxOutput {
            value: 120,
            lock: OutputLock::Key(payout),
            spendable_height: 0,
        }],
    };
    let txid = transaction.txid();
    let located = PayoutTransactionRecord {
        payout,
        amount_atoms: 120,
        fee_atoms: 1,
        transaction: transaction.clone(),
        state: PoolPayoutTransactionState::Confirmed,
        confirmations: 3,
        created_at: Some(PayoutTransactionLocation {
            height: 41,
            block_id: [0x41; 32],
        }),
        confirmed_at: Some(PayoutTransactionLocation {
            height: 42,
            block_id: [0x42; 32],
        }),
        absent_through: Some(PayoutTransactionLocation {
            height: 40,
            block_id: [0x40; 32],
        }),
        spent_input: None,
    };
    let restored: PayoutTransactionRecord =
        serde_json::from_slice(&serde_json::to_vec(&located).unwrap()).unwrap();
    assert_eq!(restored.created_at, located.created_at);
    assert_eq!(restored.confirmed_at, located.confirmed_at);
    assert_eq!(restored.absent_through, located.absent_through);
    assert_eq!(restored.confirmations, 3);

    // A record written before these fields existed loads with none of them.
    let previous = PreviousPayoutTransactionRecord {
        payout,
        amount_atoms: 120,
        fee_atoms: 1,
        transaction: &transaction,
        state: PoolPayoutTransactionState::Broadcast,
        confirmations: 0,
    };
    let legacy: PayoutTransactionRecord =
        serde_json::from_slice(&serde_json::to_vec(&previous).unwrap()).unwrap();
    assert_eq!(legacy.state, PoolPayoutTransactionState::Broadcast);
    assert_eq!(legacy.created_at, None);
    assert_eq!(legacy.confirmed_at, None);
    assert_eq!(legacy.absent_through, None);
    // And a record that has none of them serializes exactly as before, on its
    // own and inside the stored ledger payload.
    assert_eq!(
        serde_json::to_vec(&legacy).unwrap(),
        serde_json::to_vec(&previous).unwrap()
    );
    let ledger = DurableLedger::open(None, [0x7e; 32], [0x7f; 32]).unwrap();
    register_session(&ledger, 1, "worker".to_owned(), payout).unwrap();
    credit_accepted_share(&ledger, 1, 120).unwrap();
    ledger
        .transaction(|state| {
            state.payout_transactions.insert(txid, legacy.clone());
            Ok(())
        })
        .unwrap();
    let payload = serde_json::to_string(&ledger_payload(&ledger.state.lock().unwrap())).unwrap();
    let stored = serde_json::to_string(&PreviousStoredPayoutTransactionRecordV1 {
        txid,
        record: previous,
    })
    .unwrap();
    assert!(payload.contains(&stored), "{payload}");
    assert!(!payload.contains("created_at"));
    assert!(!payload.contains("confirmed_at"));
    assert!(!payload.contains("absent_through"));
    assert!(!payload.contains("spent_input"));
}

#[test]
fn unmined_payouts_are_absent_through_the_tip_and_looked_up_above_it_next() {
    let root = TestRoot::new("payout-absent-marks");
    let mut node =
        Node::open_with_profile(root.path().join("node"), crate::DEVNET_PROFILE).unwrap();
    let owner = node.wallet_destination();
    let now = unix_time_seconds().unwrap();
    for offset in 0..COINBASE_MATURITY + 2 {
        node.mine_once(owner, now + offset, 10_000).unwrap();
    }
    let recipient = test_payout_signer().payout();
    let ledger = protection_ledger(&node);
    register_session(&ledger, 1, "unmined".into(), recipient).unwrap();
    credit_accepted_share(&ledger, 1, 250).unwrap();
    let tip = |node: &Node| PayoutTransactionLocation {
        height: node.state.next_height() - 1,
        block_id: node.state.tip(),
    };
    let at = |node: &Node, height: u64| PayoutTransactionLocation {
        height,
        block_id: node.active_block_id_at_height(height).unwrap(),
    };
    let insert = |transaction: Transaction,
                  amount_atoms: u64,
                  created_at: Option<PayoutTransactionLocation>| {
        let txid = transaction.txid();
        ledger
            .transaction(|state| {
                state.payout_transactions.insert(
                    txid,
                    PayoutTransactionRecord {
                        payout: recipient,
                        amount_atoms,
                        fee_atoms: 1,
                        transaction,
                        state: PoolPayoutTransactionState::Prepared,
                        confirmations: 0,
                        created_at,
                        confirmed_at: None,
                        absent_through: None,
                        spent_input: None,
                    },
                );
                Ok(())
            })
            .unwrap();
        txid
    };
    let record = |txid: [u8; 32]| ledger.state.lock().unwrap().payout_transactions[&txid].clone();

    // A payment signed two blocks ago and never sent: the lookup reads only
    // the two blocks above the tip it was created at, then records the tip
    // it was absent through.
    let first_tip = tip(&node);
    let (signed, _) = node.prepare_dev_wallet_payment(recipient, 120, 1).unwrap();
    let bounded = insert(signed, 120, Some(at(&node, first_tip.height - 2)));
    payout_protection::refresh_payment_states(&ledger, &mut node).unwrap();
    let unmined = record(bounded);
    assert_eq!(unmined.state, PoolPayoutTransactionState::Prepared);
    assert_eq!(unmined.confirmed_at, None);
    assert_eq!(unmined.absent_through, Some(first_tip));
    assert_eq!(node.transaction_lookup_blocks_read(), 2);

    // A record from before creation tips were kept costs one sweep of the
    // whole chain; the bounded record is not looked up again at this tip.
    let (signed, _) = node.prepare_dev_wallet_payment(recipient, 130, 1).unwrap();
    let legacy = insert(signed, 130, None);
    payout_protection::refresh_payment_states(&ledger, &mut node).unwrap();
    assert_eq!(record(legacy).absent_through, Some(first_tip));
    assert_eq!(record(bounded).absent_through, Some(first_tip));
    assert_eq!(node.transaction_lookup_blocks_read(), 2 + first_tip.height);

    // Nothing changed: no lookup, no ledger write.
    let generation = ledger.state.lock().unwrap().generation;
    payout_protection::refresh_payment_states(&ledger, &mut node).unwrap();
    assert_eq!(ledger.state.lock().unwrap().generation, generation);
    assert_eq!(node.transaction_lookup_blocks_read(), 2 + first_tip.height);

    // Two more blocks without the payments: both lookups start above the tip
    // they were absent through, so only those two blocks are read.
    for offset in 0..2 {
        node.mine_once(owner, now + COINBASE_MATURITY + 2 + offset, 10_000)
            .unwrap();
    }
    let second_tip = tip(&node);
    assert_eq!(second_tip.height, first_tip.height + 2);
    payout_protection::refresh_payment_states(&ledger, &mut node).unwrap();
    assert_eq!(record(bounded).absent_through, Some(second_tip));
    assert_eq!(record(legacy).absent_through, Some(second_tip));
    assert_eq!(record(bounded).state, PoolPayoutTransactionState::Prepared);
    assert_eq!(node.transaction_lookup_blocks_read(), 4 + first_tip.height);
    let state = ledger.state.lock().unwrap();
    validate_ledger(&state).unwrap();
    assert!(state.payout_protection.is_empty());
}

#[test]
fn reorganized_lookup_bounds_fall_back_to_the_fork_point() {
    let root = TestRoot::new("payout-fork-point-bounds");
    let mut node =
        Node::open_with_profile(root.path().join("node"), crate::DEVNET_PROFILE).unwrap();
    let mut fork =
        Node::open_with_profile(root.path().join("fork"), crate::DEVNET_PROFILE).unwrap();
    let owner = node.wallet_destination();
    let now = unix_time_seconds().unwrap();
    // The fork has every block but the tip.
    let tip_height = COINBASE_MATURITY + 2;
    for height in 1..=tip_height {
        let block = node.mine_once(owner, now + height, 10_000).unwrap();
        if height < tip_height {
            fork.submit_block(block, now + height).unwrap();
        }
    }
    let recipient = test_payout_signer().payout();
    let ledger = protection_ledger(&node);
    register_session(&ledger, 1, "forked".into(), recipient).unwrap();
    credit_accepted_share(&ledger, 1, 250).unwrap();
    let tip = |node: &Node| PayoutTransactionLocation {
        height: node.state.next_height() - 1,
        block_id: node.state.tip(),
    };
    let insert = |transaction: Transaction,
                  amount_atoms: u64,
                  state: PoolPayoutTransactionState,
                  confirmations: u64,
                  confirmed_at: Option<PayoutTransactionLocation>| {
        let txid = transaction.txid();
        ledger
            .transaction(|ledger| {
                ledger.payout_transactions.insert(
                    txid,
                    PayoutTransactionRecord {
                        payout: recipient,
                        amount_atoms,
                        fee_atoms: 1,
                        transaction,
                        state,
                        confirmations,
                        created_at: None,
                        confirmed_at,
                        absent_through: None,
                        spent_input: None,
                    },
                );
                Ok(())
            })
            .unwrap();
        txid
    };
    let record = |txid: [u8; 32]| ledger.state.lock().unwrap().payout_transactions[&txid].clone();

    // Records from before locations were kept: one never found, so its first
    // refresh sweeps the whole chain, and one recorded as confirmed in the
    // tip block, which is verified without a read.
    let old_tip = tip(&node);
    let (signed, _) = node.prepare_dev_wallet_payment(recipient, 120, 1).unwrap();
    let absent = insert(signed, 120, PoolPayoutTransactionState::Prepared, 0, None);
    let (signed, _) = node.prepare_dev_wallet_payment(recipient, 130, 1).unwrap();
    let confirmed = insert(
        signed,
        130,
        PoolPayoutTransactionState::Confirmed,
        1,
        Some(old_tip),
    );
    payout_protection::refresh_payment_states(&ledger, &mut node).unwrap();
    assert_eq!(record(absent).absent_through, Some(old_tip));
    assert_eq!(
        record(confirmed).state,
        PoolPayoutTransactionState::Confirmed
    );
    assert_eq!(node.transaction_lookup_blocks_read(), tip_height);

    // Two blocks from the fork replace the tip block: both kept positions
    // leave the active chain, which still agrees with the old one below it.
    for offset in 1..=2 {
        let block = fork
            .mine_once(owner, now + tip_height + offset, 10_000)
            .unwrap();
        node.submit_block(block, now + tip_height + offset).unwrap();
    }
    let new_tip = tip(&node);
    assert_eq!(new_tip.height, tip_height + 1);
    assert_ne!(
        node.active_block_id_at_height(tip_height),
        Some(old_tip.block_id)
    );

    // Only the two blocks above the fork point are read, for both records:
    // neither falls back to a sweep.
    payout_protection::refresh_payment_states(&ledger, &mut node).unwrap();
    assert_eq!(node.transaction_lookup_blocks_read(), tip_height + 2);
    let still_absent = record(absent);
    assert_eq!(still_absent.state, PoolPayoutTransactionState::Prepared);
    assert_eq!(still_absent.absent_through, Some(new_tip));
    let lost = record(confirmed);
    assert_eq!(lost.state, PoolPayoutTransactionState::Prepared);
    assert_eq!(lost.confirmations, 0);
    assert_eq!(lost.absent_through, Some(new_tip));
    assert_eq!(lost.confirmed_at, Some(old_tip));
    let state = ledger.state.lock().unwrap();
    validate_ledger(&state).unwrap();
    assert!(state.payout_protection.is_empty());
}

/// A pool with one prepared signed payment of 120 to `recipient` whose
/// reserved input a same-key wallet consolidation spent, mined one block deep.
struct SpentPaymentFixture {
    node: Node,
    data: PathBuf,
    owner: [u8; 32],
    recipient: [u8; 32],
    signed: Transaction,
    consolidation: Transaction,
}

impl SpentPaymentFixture {
    fn new(root: &TestRoot) -> Self {
        let data = root.path().join("node");
        let node = Node::open_with_profile(&data, crate::DEVNET_PROFILE).unwrap();
        let owner = node.wallet_destination();
        let mut fixture = Self {
            node,
            data,
            owner,
            recipient: test_payout_signer().payout(),
            signed: Transaction {
                network_id: [0; 32],
                version: TRANSACTION_VERSION,
                inputs: Vec::new(),
                outputs: Vec::new(),
            },
            consolidation: Transaction {
                network_id: [0; 32],
                version: TRANSACTION_VERSION,
                inputs: Vec::new(),
                outputs: Vec::new(),
            },
        };
        fixture.mine(COINBASE_MATURITY + 2);
        let (signed, _) = fixture
            .node
            .prepare_dev_wallet_payment(fixture.recipient, 120, 1)
            .unwrap();
        fixture.journal(fixture.recipient, 120, signed.clone(), 1);
        // The consolidation spends the payment's reserved input and confirms:
        // the signature can no longer confirm on this chain.
        let (consolidation, _) = fixture
            .node
            .prepare_dev_wallet_payment(owner, 131, 1)
            .unwrap();
        assert_eq!(consolidation.inputs[0].previous, signed.inputs[0].previous);
        fixture
            .node
            .submit_transaction(consolidation.clone())
            .unwrap();
        fixture.mine(1);
        fixture.signed = signed;
        fixture.consolidation = consolidation;
        fixture
    }

    /// Mines at the target spacing, so difficulty stays put however many
    /// blocks a test needs.
    fn mine(&mut self, blocks: u64) {
        for _ in 0..blocks {
            let timestamp = crate::DEVNET_GENESIS_TIMESTAMP + self.node.state.next_height() * 60;
            self.node.mine_once(self.owner, timestamp, 10_000).unwrap();
        }
    }

    /// Credits `payout` and journals `transaction` as its prepared payment.
    fn journal(&self, payout: [u8; 32], amount: u64, transaction: Transaction, session: u64) {
        let ledger = protection_ledger(&self.node);
        register_session(&ledger, session, format!("worker{session}"), payout).unwrap();
        credit_accepted_share(&ledger, session, amount).unwrap();
        ledger
            .transaction(|state| {
                state.payout_transactions.insert(
                    transaction.txid(),
                    PayoutTransactionRecord {
                        payout,
                        amount_atoms: amount,
                        fee_atoms: 1,
                        transaction: transaction.clone(),
                        state: PoolPayoutTransactionState::Prepared,
                        confirmations: 0,
                        created_at: Some(PayoutTransactionLocation {
                            height: self.node.state.next_height() - 1,
                            block_id: self.node.state.tip(),
                        }),
                        confirmed_at: None,
                        absent_through: None,
                        spent_input: None,
                    },
                );
                Ok(())
            })
            .unwrap();
    }
}

#[test]
fn signed_payout_with_an_input_spent_on_chain_is_released_only_at_settlement_depth() {
    let root = TestRoot::new("payout-spent-input-release");
    let mut fixture = SpentPaymentFixture::new(&root);
    let (recipient, owner) = (fixture.recipient, fixture.owner);
    let signed = fixture.signed.clone();
    let consolidation = fixture.consolidation.clone();
    let txid = signed.txid();
    let shallow = inspect_pool_payout_protection(&mut fixture.node, 1).unwrap();
    assert_eq!(shallow.protection.unresolved_incidents.len(), 1);
    assert_eq!(
        shallow.protection.unresolved_incidents[0].reason,
        "missing_payout_funding"
    );
    assert_eq!(shallow.protection.affected_payouts, vec![hex::encode(recipient)]);
    assert_eq!(shallow.blocking_signed_transactions, vec![hex::encode(txid)]);
    assert_eq!(shallow.spent_payout_inputs.len(), 1);
    let spent = &shallow.spent_payout_inputs[0];
    assert_eq!(spent.payout_txid, hex::encode(txid));
    assert_eq!(spent.input_txid, hex::encode(signed.inputs[0].previous.txid));
    assert_eq!(spent.input_index, signed.inputs[0].previous.index);
    assert_eq!(spent.spender_txid, hex::encode(consolidation.txid()));
    assert_eq!(spent.spent_height, fixture.node.state.next_height() - 1);
    assert_eq!(spent.confirmations, 1);
    assert!(!spent.releasable);

    // Without naming it the refusal points at the release; a shallow spend
    // is refused even when named.
    let refused = reconcile_pool_payout_protection(&mut fixture.node, protection_request(&shallow))
        .err()
        .unwrap()
        .to_string();
    assert!(refused.contains("--release-spent-payment"), "{refused}");
    let mut release = protection_request(&shallow);
    release.release_spent_payments = vec![txid];
    assert!(reconcile_pool_payout_protection(&mut fixture.node, release).is_err());

    // One block short of the archive depth is still refused.
    fixture.mine(POOL_LEDGER_RETIRE_CONFIRMATIONS - 2);
    let almost = inspect_pool_payout_protection(&mut fixture.node, 1).unwrap();
    assert_eq!(
        almost.spent_payout_inputs[0].confirmations,
        POOL_LEDGER_RETIRE_CONFIRMATIONS - 1
    );
    assert!(!almost.spent_payout_inputs[0].releasable);
    let mut release = protection_request(&almost);
    release.release_spent_payments = vec![txid];
    assert!(reconcile_pool_payout_protection(&mut fixture.node, release).is_err());

    fixture.mine(1);
    let mut node = fixture.node;
    let deep = inspect_pool_payout_protection(&mut node, 1).unwrap();
    assert_eq!(
        deep.spent_payout_inputs[0].confirmations,
        POOL_LEDGER_RETIRE_CONFIRMATIONS
    );
    assert!(deep.spent_payout_inputs[0].releasable);
    assert!(reconcile_pool_payout_protection(&mut node, protection_request(&deep)).is_err());
    let mut wrong = protection_request(&deep);
    wrong.release_spent_payments = vec![txid, [0x5a; 32]];
    assert!(reconcile_pool_payout_protection(&mut node, wrong).is_err());
    let mut stale = protection_request(&deep);
    stale.release_spent_payments = vec![txid];
    stale.expected_ledger_generation -= 1;
    assert!(reconcile_pool_payout_protection(&mut node, stale).is_err());

    let mut release = protection_request(&deep);
    release.release_spent_payments = vec![txid];
    let released = reconcile_pool_payout_protection(&mut node, release).unwrap();
    assert!(!released.protection.requires_reconciliation);
    assert!(released.protection.affected_payouts.is_empty());
    assert!(released.blocking_signed_transactions.is_empty());
    assert!(released.spent_payout_inputs.is_empty());
    assert!(
        released.reserved_payout_inputs.is_empty(),
        "a spent signature reserves no inputs"
    );
    assert_eq!(released.outstanding_credit_atoms, "120");
    assert!(node.mempool.is_empty(), "operator command must not send a payment");
    {
        let ledger = protection_ledger(&node);
        let state = ledger.state.lock().unwrap();
        validate_ledger(&state).unwrap();
        let record = &state.payout_transactions[&txid];
        assert_eq!(record.state, PoolPayoutTransactionState::InputsSpent);
        let proof = record.spent_input.unwrap();
        assert_eq!(proof.input, signed.inputs[0].previous);
        assert_eq!(proof.spender_txid, consolidation.txid());
        assert_eq!(proof.confirmations, POOL_LEDGER_RETIRE_CONFIRMATIONS);
        assert_eq!(payout_available_atoms(&state, recipient).unwrap(), 120);
        let mut forged = state.clone();
        forged.payout_transactions.get_mut(&txid).unwrap().spent_input = None;
        assert!(validate_ledger(&forged).is_err());
        let mut forged = state.clone();
        forged
            .payout_transactions
            .get_mut(&txid)
            .unwrap()
            .spent_input
            .as_mut()
            .unwrap()
            .confirmations = POOL_LEDGER_RETIRE_CONFIRMATIONS - 1;
        assert!(validate_ledger(&forged).is_err());
    }

    // The release survives a restart and later refreshes; the next run pays
    // the credit once, with a new signature on unspent inputs.
    drop(node);
    let mut node = Node::open_with_profile(&fixture.data, crate::DEVNET_PROFILE).unwrap();
    let restarted = inspect_pool_payout_protection(&mut node, 1).unwrap();
    assert!(!restarted.protection.requires_reconciliation);
    let node = Arc::new(Mutex::new(node));
    let (cert, key, _) = certificate(&root);
    let mut config = PoolServerConfig::devnet(
        "127.0.0.1:0".parse().unwrap(),
        fs::read(cert).unwrap(),
        fs::read(key).unwrap(),
        owner,
    );
    config.ledger_directory = Some(fixture.data.join("pool-ledger"));
    config.payout_policy = Some(PoolPayoutPolicy {
        minimum_payout_atoms: 100,
        fee_atoms: 1,
    });
    let server = spawn_pool_server(Arc::clone(&node), config).unwrap();
    for _ in 0..3 {
        reconcile_pool_payouts(&server.shared, true).unwrap();
    }
    let paid = server.ledger_snapshot().unwrap();
    assert_eq!(paid.payout_transactions.len(), 2);
    let old = paid
        .payout_transactions
        .iter()
        .find(|p| p.txid == hex::encode(txid))
        .unwrap();
    assert_eq!(old.state, "inputs_spent");
    let new = paid
        .payout_transactions
        .iter()
        .find(|p| p.txid != hex::encode(txid))
        .unwrap();
    assert_eq!(new.state, "broadcast");
    assert_eq!(new.amount_atoms, 120);
    assert_eq!(paid.payouts[0].reserved_payout_atoms, 120);
    assert!(!paid.payouts[0].payout_on_hold);
    assert_eq!(node.lock().unwrap().mempool.len(), 1);
    server.stop().unwrap();

    // Should the block holding the spend ever leave the active chain, the
    // released signature may be valid again: the recipient is held, and the
    // hold lifts by itself once the spend is back on the active chain.
    let mut node = node.lock().unwrap();
    let ledger = protection_ledger(&node);
    let recorded = snapshot_ledger(&ledger).unwrap();
    let proof = ledger.state.lock().unwrap().payout_transactions[&txid]
        .spent_input
        .unwrap();
    ledger
        .transaction(|state| {
            let spent = state
                .payout_transactions
                .get_mut(&txid)
                .unwrap()
                .spent_input
                .as_mut()
                .unwrap();
            spent.spent_at.block_id = [0x6b; 32];
            Ok(())
        })
        .unwrap();
    payout_protection::refresh_payment_states(&ledger, &mut node).unwrap();
    let reorganized = snapshot_ledger(&ledger).unwrap();
    assert_eq!(reorganized.payout_protection.unresolved_incidents.len(), 1);
    assert_eq!(
        reorganized.payout_protection.unresolved_incidents[0].reason,
        "released_spend_reorganized"
    );
    assert!(reorganized.payouts[0].payout_on_hold);
    payout_protection::auto_resolve(&ledger, &node, 1).unwrap();
    assert!(snapshot_ledger(&ledger).unwrap().payout_protection.requires_reconciliation);
    ledger
        .transaction(|state| {
            state
                .payout_transactions
                .get_mut(&txid)
                .unwrap()
                .spent_input = Some(proof);
            Ok(())
        })
        .unwrap();
    payout_protection::auto_resolve(&ledger, &node, 1).unwrap();
    let restored = snapshot_ledger(&ledger).unwrap();
    assert!(!restored.payout_protection.requires_reconciliation);
    assert!(!restored.payouts[0].payout_on_hold);
    assert_eq!(
        restored.payout_transactions.len(),
        recorded.payout_transactions.len()
    );
    validate_ledger(&ledger.state.lock().unwrap()).unwrap();
}

#[test]
fn release_refuses_unproven_blockers_and_leaves_the_ledger_unchanged() {
    let root = TestRoot::new("payout-spent-input-refusals");
    let mut fixture = SpentPaymentFixture::new(&root);
    let txid = fixture.signed.txid();
    // A second payment whose input's funding is not on the active chain, as
    // after a reorganization dropped it: its input is absent, but nothing
    // spent it, so it could return. No proof, no release.
    let other = PoolPayoutSigner::new(SigningKey::from_slice(&[0x75; 32]).unwrap()).payout();
    let mut unfunded = fixture.signed.clone();
    unfunded.inputs[0].previous = OutPoint {
        txid: [0x77; 32],
        index: 0,
    };
    unfunded.outputs[0].lock = OutputLock::Key(other);
    unfunded.outputs.truncate(1);
    fixture.journal(other, 120, unfunded.clone(), 2);
    fixture.mine(POOL_LEDGER_RETIRE_CONFIRMATIONS - 1);
    let mut node = fixture.node;
    let report = inspect_pool_payout_protection(&mut node, 1).unwrap();
    let mut blocking = report.blocking_signed_transactions.clone();
    blocking.sort();
    let mut expected = vec![hex::encode(txid), hex::encode(unfunded.txid())];
    expected.sort();
    assert_eq!(blocking, expected);
    assert_eq!(report.spent_payout_inputs.len(), 1);
    assert_eq!(report.spent_payout_inputs[0].payout_txid, hex::encode(txid));
    assert!(report.spent_payout_inputs[0].releasable);
    assert_eq!(report.protection.unresolved_incidents.len(), 2);

    let mut releasable_only = protection_request(&report);
    releasable_only.release_spent_payments = vec![txid];
    let refused = reconcile_pool_payout_protection(&mut node, releasable_only)
        .err()
        .unwrap()
        .to_string();
    assert!(refused.contains(&hex::encode(unfunded.txid())), "{refused}");
    let mut both = protection_request(&report);
    both.release_spent_payments = vec![txid, unfunded.txid()];
    let refused = reconcile_pool_payout_protection(&mut node, both)
        .err()
        .unwrap()
        .to_string();
    assert!(refused.contains(&hex::encode(unfunded.txid())), "{refused}");

    let after = inspect_pool_payout_protection(&mut node, 1).unwrap();
    assert_eq!(after.ledger_generation, report.ledger_generation);
    assert_eq!(after.protection, report.protection);
    let ledger = protection_ledger(&node);
    let state = ledger.state.lock().unwrap();
    assert!(
        state
            .payout_transactions
            .values()
            .all(|record| record.state == PoolPayoutTransactionState::Prepared
                && record.spent_input.is_none())
    );
}

/// A node whose pool ledger holds a run of prepared payments to `recipient`:
/// the first validates, and each of the `children` after it spends the change
/// of the one before. None is in the mempool, as after the blocks that held
/// them were replaced, and the recipient is held for each child's absent
/// input.
fn chained_prepared_payments(
    root: &TestRoot,
    recipient: [u8; 32],
    children: usize,
) -> (PathBuf, Node, Vec<Transaction>) {
    let data = root.path().join("node");
    let mut node = Node::open_with_profile(&data, crate::DEVNET_PROFILE).unwrap();
    let owner = node.wallet_destination();
    for _ in 0..COINBASE_MATURITY + 2 {
        let timestamp = crate::DEVNET_GENESIS_TIMESTAMP + node.state.next_height() * 60;
        node.mine_once(owner, timestamp, 10_000).unwrap();
    }
    let (first, mut change) = node.prepare_dev_wallet_payment(recipient, 120, 1).unwrap();
    assert_eq!(first.outputs[1].lock, OutputLock::Key(owner));
    let mut payments = vec![first];
    for _ in 0..children {
        change -= 121;
        let mut child = Transaction {
            network_id: node.params.network_id,
            version: TRANSACTION_VERSION,
            inputs: vec![TxInput {
                previous: OutPoint {
                    txid: payments.last().unwrap().txid(),
                    index: 1,
                },
                witness: InputWitness::Key {
                    public_key: owner,
                    signature: Vec::new(),
                },
            }],
            outputs: vec![
                TxOutput {
                    value: 120,
                    lock: OutputLock::Key(recipient),
                    spendable_height: 0,
                },
                TxOutput {
                    value: change,
                    lock: OutputLock::Key(owner),
                    spendable_height: 0,
                },
            ],
        };
        child.sign_all(&[&node.wallet_signing_key]).unwrap();
        payments.push(child);
    }
    let ledger = protection_ledger(&node);
    for (index, transaction) in payments.iter().enumerate() {
        let session = index as u64 + 1;
        register_session(&ledger, session, format!("worker{session}"), recipient).unwrap();
        credit_accepted_share(&ledger, session, 120).unwrap();
        ledger
            .transaction(|state| {
                state.payout_transactions.insert(
                    transaction.txid(),
                    PayoutTransactionRecord {
                        payout: recipient,
                        amount_atoms: 120,
                        fee_atoms: 1,
                        transaction: transaction.clone(),
                        state: PoolPayoutTransactionState::Prepared,
                        confirmations: 0,
                        created_at: Some(PayoutTransactionLocation {
                            height: node.state.next_height() - 1,
                            block_id: node.state.tip(),
                        }),
                        confirmed_at: None,
                        absent_through: None,
                        spent_input: None,
                    },
                );
                Ok(())
            })
            .unwrap();
    }
    for child in &payments[1..] {
        payout_protection::missing_funding(&ledger, &node, child.txid()).unwrap();
    }
    drop(ledger);
    (data, node, payments)
}

fn chained_payments_pool(
    root: &TestRoot,
    data: &Path,
    node: Node,
) -> (Arc<Mutex<Node>>, PoolServerHandle) {
    let owner = node.wallet_destination();
    let node = Arc::new(Mutex::new(node));
    let (cert, key, _) = certificate(root);
    let mut config = PoolServerConfig::devnet(
        "127.0.0.1:0".parse().unwrap(),
        fs::read(cert).unwrap(),
        fs::read(key).unwrap(),
        owner,
    );
    config.ledger_directory = Some(data.join("pool-ledger"));
    config.payout_policy = Some(PoolPayoutPolicy {
        minimum_payout_atoms: 100,
        fee_atoms: 1,
    });
    let server = spawn_pool_server(Arc::clone(&node), config).unwrap();
    (node, server)
}

fn mine_one(node: &mut Node) {
    let owner = node.wallet_destination();
    let timestamp = crate::DEVNET_GENESIS_TIMESTAMP + node.state.next_height() * 60;
    node.mine_once(owner, timestamp, 10_000).unwrap();
}

#[test]
fn signed_payout_waiting_for_an_unsent_payout_to_the_same_address_is_sent_after_it() {
    let root = TestRoot::new("payout-chained-recovery");
    let recipient = test_payout_signer().payout();
    let (data, mut node, payments) = chained_prepared_payments(&root, recipient, 1);
    let (parent, child) = (&payments[0], &payments[1]);
    let owner = node.wallet_destination();

    // The child's input is not on the chain, but nothing is lost: the parent
    // validates. The old hold on the recipient is still recorded.
    let report = inspect_pool_payout_protection(&mut node, 1).unwrap();
    assert!(report.blocking_signed_transactions.is_empty());
    assert!(report.spent_payout_inputs.is_empty());
    assert_eq!(report.protection.unresolved_incidents.len(), 1);
    assert_eq!(
        report.protection.affected_payouts,
        vec![hex::encode(recipient)]
    );
    assert_eq!(report.reserved_payout_inputs.len(), 2);

    // While every payout is paused nothing is sent, the parent included.
    let unavailable = node
        .state
        .utxos()
        .iter()
        .filter(|(_, output)| output.lock == OutputLock::Key(owner))
        .map(|(outpoint, _)| (*outpoint, [0x55; 32]))
        .collect();
    node.set_exchange_withdrawal_reservations(unavailable);
    let (node, server) = chained_payments_pool(&root, &data, node);
    reconcile_pool_payouts(&server.shared, true).unwrap();
    let paused = server.ledger_snapshot().unwrap();
    assert!(paused.payout_protection.all_payouts_paused);
    assert!(node.lock().unwrap().mempool.is_empty());
    node.lock()
        .unwrap()
        .set_exchange_withdrawal_reservations(HashMap::new());

    // The hold lifts by itself and the parent is sent with its exact bytes.
    // The child waits for it: no new hold, however many times the pool looks.
    for _ in 0..4 {
        reconcile_pool_payouts(&server.shared, true).unwrap();
        let waiting = server.ledger_snapshot().unwrap();
        assert!(!waiting.payout_protection.requires_reconciliation);
        assert_eq!(waiting.payout_protection.resolved_incidents, 2);
        assert_eq!(waiting.payout_transactions.len(), 2);
        let node = node.lock().unwrap();
        assert_eq!(node.mempool.len(), 1);
        assert_eq!(&node.mempool[&parent.txid()].transaction, parent);
    }

    // Once the parent is in a block the child is sent, also unchanged.
    mine_one(&mut node.lock().unwrap());
    reconcile_pool_payouts(&server.shared, true).unwrap();
    {
        let node = node.lock().unwrap();
        assert_eq!(node.mempool.len(), 1);
        assert_eq!(&node.mempool[&child.txid()].transaction, child);
    }
    mine_one(&mut node.lock().unwrap());
    reconcile_pool_payouts(&server.shared, true).unwrap();
    let paid = server.ledger_snapshot().unwrap();
    assert_eq!(paid.payout_transactions.len(), 2);
    assert!(
        paid.payout_transactions
            .iter()
            .all(|p| p.state == "confirmed")
    );
    assert_eq!(paid.payouts.len(), 1);
    assert_eq!(paid.payouts[0].confirmed_payout_atoms, 240);
    assert_eq!(paid.payouts[0].credited_devnet_atoms, 240);
    assert!(!paid.payouts[0].payout_on_hold);
    assert_eq!(paid.payout_protection.resolved_incidents, 2);
    assert!(node.lock().unwrap().mempool.is_empty());
    server.stop().unwrap();

    let node = node.lock().unwrap();
    let ledger = protection_ledger(&node);
    let state = ledger.state.lock().unwrap();
    validate_ledger(&state).unwrap();
    let protection = serde_json::to_value(&state.payout_protection).unwrap();
    assert!(
        protection["incidents"]
            .as_array()
            .unwrap()
            .iter()
            .any(|incident| {
                incident["resolution"]["operator_note"]
                    .as_str()
                    .unwrap()
                    .contains("waits only for unconfirmed payouts of this ledger")
            })
    );
}

#[test]
fn a_run_of_signed_payouts_each_waiting_for_the_one_before_is_sent_one_block_apart() {
    let root = TestRoot::new("payout-chained-run");
    let recipient = test_payout_signer().payout();
    let (data, mut node, payments) = chained_prepared_payments(&root, recipient, 5);
    let report = inspect_pool_payout_protection(&mut node, 1).unwrap();
    assert!(report.blocking_signed_transactions.is_empty());
    assert_eq!(report.protection.unresolved_incidents.len(), 5);

    let (node, server) = chained_payments_pool(&root, &data, node);
    for payment in &payments {
        // Twice per block: looking again sends nothing more and holds nothing.
        for _ in 0..2 {
            reconcile_pool_payouts(&server.shared, true).unwrap();
            let snapshot = server.ledger_snapshot().unwrap();
            assert!(!snapshot.payout_protection.requires_reconciliation);
            assert_eq!(snapshot.payout_protection.resolved_incidents, 5);
            assert_eq!(snapshot.payout_transactions.len(), 6);
            let node = node.lock().unwrap();
            assert_eq!(node.mempool.len(), 1);
            assert_eq!(&node.mempool[&payment.txid()].transaction, payment);
        }
        mine_one(&mut node.lock().unwrap());
    }
    reconcile_pool_payouts(&server.shared, true).unwrap();
    let paid = server.ledger_snapshot().unwrap();
    assert_eq!(paid.payout_transactions.len(), 6);
    assert!(
        paid.payout_transactions
            .iter()
            .all(|p| p.state == "confirmed")
    );
    assert_eq!(paid.payouts.len(), 1);
    assert_eq!(paid.payouts[0].confirmed_payout_atoms, 720);
    assert_eq!(paid.payouts[0].credited_devnet_atoms, 720);
    assert_eq!(paid.payout_protection.resolved_incidents, 5);
    assert!(node.lock().unwrap().mempool.is_empty());
    server.stop().unwrap();
}

#[test]
fn signed_payout_stays_held_while_the_payout_it_waits_for_cannot_confirm() {
    let root = TestRoot::new("payout-chained-dead-parent");
    let recipient = test_payout_signer().payout();
    let (data, mut node, payments) = chained_prepared_payments(&root, recipient, 2);
    let owner = node.wallet_destination();
    let mut all: Vec<_> = payments.iter().map(|p| hex::encode(p.txid())).collect();
    all.sort();

    // Another transaction in the mempool wants the first payment's input: it
    // may never confirm, so the inputs of the payments behind it are missing
    // after all.
    let (other, _) = node.prepare_dev_wallet_payment(owner, 131, 1).unwrap();
    assert_eq!(other.inputs[0].previous, payments[0].inputs[0].previous);
    node.submit_transaction(other).unwrap();
    let contested = inspect_pool_payout_protection(&mut node, 1).unwrap();
    assert_eq!(contested.blocking_signed_transactions, all);
    assert!(contested.spent_payout_inputs.is_empty());

    // That transaction confirms: the first payment's input is spent on the
    // chain.
    mine_one(&mut node);
    let spent = inspect_pool_payout_protection(&mut node, 1).unwrap();
    assert_eq!(spent.blocking_signed_transactions, all);
    assert_eq!(spent.spent_payout_inputs.len(), 1);
    assert_eq!(
        spent.spent_payout_inputs[0].payout_txid,
        hex::encode(payments[0].txid())
    );
    assert_eq!(spent.protection.unresolved_incidents.len(), 3);

    // No signature is sent or replaced, and the holds stay as they are.
    let (node, server) = chained_payments_pool(&root, &data, node);
    for _ in 0..4 {
        reconcile_pool_payouts(&server.shared, true).unwrap();
        let held = server.ledger_snapshot().unwrap();
        assert_eq!(held.payout_protection.unresolved_incidents.len(), 3);
        assert_eq!(held.payout_protection.resolved_incidents, 0);
        assert_eq!(held.payout_transactions.len(), 3);
        assert!(
            held.payout_transactions
                .iter()
                .all(|p| p.state == "prepared")
        );
        assert!(held.payouts[0].payout_on_hold);
        assert_eq!(held.payouts[0].reserved_payout_atoms, 360);
        assert!(node.lock().unwrap().mempool.is_empty());
        mine_one(&mut node.lock().unwrap());
    }
    server.stop().unwrap();
}

#[test]
fn signed_payout_funded_by_a_confirmed_payout_whose_change_was_spent_is_still_released() {
    let root = TestRoot::new("payout-chained-spent-change");
    let recipient = test_payout_signer().payout();
    let (_, mut node, payments) = chained_prepared_payments(&root, recipient, 1);
    let owner = node.wallet_destination();
    let (parent, child) = (&payments[0], &payments[1]);

    // The parent confirms, and another transaction then spends its change:
    // the child can no longer confirm on this chain.
    node.submit_transaction(parent.clone()).unwrap();
    mine_one(&mut node);
    let mut spender = Transaction {
        network_id: node.params.network_id,
        version: TRANSACTION_VERSION,
        inputs: child.inputs.clone(),
        outputs: vec![TxOutput {
            value: parent.outputs[1].value - 1,
            lock: OutputLock::Key(owner),
            spendable_height: 0,
        }],
    };
    spender.sign_all(&[&node.wallet_signing_key]).unwrap();
    node.submit_transaction(spender.clone()).unwrap();
    mine_one(&mut node);

    let shallow = inspect_pool_payout_protection(&mut node, 1).unwrap();
    assert_eq!(
        shallow.blocking_signed_transactions,
        vec![hex::encode(child.txid())]
    );
    assert_eq!(shallow.protection.unresolved_incidents.len(), 1);
    assert_eq!(shallow.spent_payout_inputs.len(), 1);
    let spent = &shallow.spent_payout_inputs[0];
    assert_eq!(spent.payout_txid, hex::encode(child.txid()));
    assert_eq!(spent.input_txid, hex::encode(parent.txid()));
    assert_eq!(spent.input_index, 1);
    assert_eq!(spent.spender_txid, hex::encode(spender.txid()));
    assert_eq!(spent.confirmations, 1);
    assert!(!spent.releasable);

    for _ in 0..POOL_LEDGER_RETIRE_CONFIRMATIONS - 1 {
        mine_one(&mut node);
    }
    let deep = inspect_pool_payout_protection(&mut node, 1).unwrap();
    assert!(deep.spent_payout_inputs[0].releasable);
    let mut release = protection_request(&deep);
    release.release_spent_payments = vec![child.txid()];
    let released = reconcile_pool_payout_protection(&mut node, release).unwrap();
    assert!(!released.protection.requires_reconciliation);
    assert!(released.blocking_signed_transactions.is_empty());
    assert!(released.spent_payout_inputs.is_empty());
    assert!(node.mempool.is_empty());
    let ledger = protection_ledger(&node);
    let state = ledger.state.lock().unwrap();
    validate_ledger(&state).unwrap();
    assert_eq!(
        state.payout_transactions[&child.txid()].state,
        PoolPayoutTransactionState::InputsSpent
    );
    assert_eq!(
        state.payout_transactions[&parent.txid()].state,
        PoolPayoutTransactionState::Confirmed
    );
}
