// Shares appended after a snapshot: a crash at any point, a changed file and
// files of different moments either reload exactly or are refused.

const SHARES_FILE: &str = "pool-ledger-shares-v1.jsonl";

fn share_policy() -> PoolPplnsPolicy {
    PoolPplnsPolicy {
        operator_fee_bps: 300,
        window_shares: 4,
    }
}

fn open_share_ledger(directory: &Path) -> Result<DurableLedger, PoolError> {
    DurableLedger::open(Some(directory.to_path_buf()), [0x41; 32], [0x42; 32])
}

/// Two miners, registered with full snapshots.
fn share_ledger(directory: &Path) -> DurableLedger {
    let ledger = open_share_ledger(directory).unwrap();
    for session_id in 1..=2 {
        register_session(
            &ledger,
            session_id,
            format!("miner-{session_id}"),
            test_payout_signer().payout(),
        )
        .unwrap();
    }
    ledger
}

fn accept_share(ledger: &DurableLedger, session_id: u64) {
    record_accepted_share(ledger, session_id, 0, Some(share_policy()), [0xff; 32]).unwrap();
}

/// Everything the ledger stores, as it is after a restart.
fn ledger_contents(ledger: &DurableLedger) -> (u64, String) {
    let mut state = ledger.state.lock().unwrap().clone();
    for session in state.sessions.values_mut() {
        session.connected = false;
    }
    (
        state.generation,
        serde_json::to_string(&ledger_payload(&state)).unwrap(),
    )
}

/// The ledger files as a crash would leave them now.
fn ledger_files(directory: &Path) -> BTreeMap<String, Vec<u8>> {
    fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap())
        .filter(|entry| entry.file_name() != "pool-ledger.lock")
        .map(|entry| {
            (
                entry.file_name().into_string().unwrap(),
                fs::read(entry.path()).unwrap(),
            )
        })
        .collect()
}

fn open_ledger_files(
    directory: &Path,
    files: &BTreeMap<String, Vec<u8>>,
) -> Result<DurableLedger, PoolError> {
    let _ = fs::remove_dir_all(directory);
    fs::create_dir_all(directory).unwrap();
    for (name, bytes) in files {
        fs::write(directory.join(name), bytes).unwrap();
    }
    open_share_ledger(directory)
}

#[test]
fn shares_are_appended_and_reload_exactly_once() {
    let root = TestRoot::new("share-journal-reload");
    let directory = root.path().join("ledger");
    let ledger = share_ledger(&directory);
    let before = ledger_files(&directory);
    accept_share(&ledger, 1);
    accept_share(&ledger, 2);
    credit_accepted_share(&ledger, 1, 7).unwrap();
    credit_rejected_share(&ledger, 2, true).unwrap();
    let stats = credit_rejected_share(&ledger, 2, false).unwrap();
    assert_eq!((stats.accepted_shares, stats.rejected_shares), (1, 2));
    // Nothing but the new file changed.
    let mut after = ledger_files(&directory);
    assert!(after.remove(SHARES_FILE).is_some());
    assert!(after == before);

    let expected = ledger_contents(&ledger);
    drop(ledger);
    for _ in 0..3 {
        let reopened = open_share_ledger(&directory).unwrap();
        assert_eq!(ledger_contents(&reopened), expected);
    }
}

#[test]
fn a_crash_at_any_byte_of_a_write_keeps_every_confirmed_share() {
    let root = TestRoot::new("share-journal-cut");
    let directory = root.path().join("ledger");
    let ledger = share_ledger(&directory);
    // Length of the file once each share was confirmed, and the ledger then.
    let mut confirmed = vec![(0, ledger_contents(&ledger))];
    for session_id in [1, 2, 1] {
        accept_share(&ledger, session_id);
        let length = ledger_files(&directory)[SHARES_FILE].len();
        confirmed.push((length, ledger_contents(&ledger)));
    }
    let files = ledger_files(&directory);
    let copy = root.path().join("copy");
    for length in 0..=files[SHARES_FILE].len() {
        let mut cut = files.clone();
        cut.get_mut(SHARES_FILE).unwrap().truncate(length);
        let reopened = open_ledger_files(&copy, &cut).unwrap();
        let (_, expected) = confirmed
            .iter()
            .rev()
            .find(|(confirmed_length, _)| *confirmed_length <= length)
            .unwrap();
        assert!(ledger_contents(&reopened) == *expected, "cut at {length}");
        // The pool goes on from there.
        if length % 97 == 0 {
            accept_share(&reopened, 2);
            let expected = ledger_contents(&reopened);
            drop(reopened);
            assert!(ledger_contents(&open_share_ledger(&copy).unwrap()) == expected);
        }
    }
}

#[test]
fn a_crash_around_a_snapshot_neither_loses_nor_repeats_shares() {
    let root = TestRoot::new("share-journal-snapshot-crash");
    let directory = root.path().join("ledger");
    let ledger = share_ledger(&directory);
    accept_share(&ledger, 1);
    accept_share(&ledger, 2);
    let before = (ledger_files(&directory), ledger_contents(&ledger));
    register_session(&ledger, 3, "late".into(), test_payout_signer().payout()).unwrap();
    let after = (ledger_files(&directory), ledger_contents(&ledger));
    assert_eq!(before.0[SHARES_FILE], after.0[SHARES_FILE]);
    let copy = root.path().join("copy");

    // Before the guard: the old snapshot and its shares.
    let mut files = before.0.clone();
    files.insert("pool-ledger-v2.tmp-00".into(), b"{\"format".to_vec());
    assert!(ledger_contents(&open_ledger_files(&copy, &files).unwrap()) == before.1);
    // Between the guard and the snapshot: refused, as without saved shares.
    let mut files = before.0.clone();
    files.insert(
        POOL_LEDGER_GUARD_FILE.into(),
        after.0[POOL_LEDGER_GUARD_FILE].clone(),
    );
    assert!(matches!(
        open_ledger_files(&copy, &files),
        Err(PoolError::LedgerCorrupt(_))
    ));
    // After the snapshot: it has the shares; the old file adds nothing.
    assert!(ledger_contents(&open_ledger_files(&copy, &after.0).unwrap()) == after.1);

    // The next share replaces the file. A crash can leave it empty or cut.
    accept_share(&ledger, 3);
    let next = (ledger_files(&directory), ledger_contents(&ledger));
    for length in 0..=next.0[SHARES_FILE].len() {
        let mut files = next.0.clone();
        files.get_mut(SHARES_FILE).unwrap().truncate(length);
        let expected = if length == next.0[SHARES_FILE].len() {
            &next.1
        } else {
            &after.1
        };
        assert!(
            ledger_contents(&open_ledger_files(&copy, &files).unwrap()) == *expected,
            "cut at {length}"
        );
    }
}

#[test]
fn a_changed_or_foreign_shares_file_is_refused() {
    let root = TestRoot::new("share-journal-changed");
    let directory = root.path().join("ledger");
    let ledger = share_ledger(&directory);
    accept_share(&ledger, 1);
    accept_share(&ledger, 2);
    accept_share(&ledger, 1);
    let files = ledger_files(&directory);
    let expected = ledger_contents(&ledger);
    let saved = files[SHARES_FILE].clone();
    let copy = root.path().join("copy");
    let with_shares = |bytes: Vec<u8>| {
        let mut files = files.clone();
        files.insert(SHARES_FILE.into(), bytes);
        files
    };
    // Any changed byte but the last line end is noticed.
    for index in 0..saved.len() - 1 {
        for flip in [0x01, 0x10] {
            let mut changed = saved.clone();
            changed[index] ^= flip;
            if let Ok(reopened) = open_ledger_files(&copy, &with_shares(changed)) {
                assert!(
                    ledger_contents(&reopened) == expected,
                    "byte {index} changed the ledger"
                );
            }
        }
    }
    let lines = saved
        .split_inclusive(|byte| *byte == b'\n')
        .collect::<Vec<_>>();
    assert_eq!(lines.len(), 4);
    for order in [
        vec![0, 2, 3],
        vec![0, 2, 1, 3],
        vec![0, 1, 1, 2, 3],
        vec![1, 2, 3],
    ] {
        let bytes = order
            .iter()
            .flat_map(|line| lines[*line].to_vec())
            .collect();
        assert!(
            open_ledger_files(&copy, &with_shares(bytes)).is_err(),
            "{order:?}"
        );
    }
    // Shares of another ledger at the same generation: the whole file, and a
    // line of it behind the right first line.
    let other = root.path().join("other");
    let foreign = open_share_ledger(&other).unwrap();
    for session_id in 1..=2 {
        register_session(
            &foreign,
            session_id,
            format!("other-{session_id}"),
            test_payout_signer().payout(),
        )
        .unwrap();
    }
    for session_id in [1, 2, 1] {
        accept_share(&foreign, session_id);
    }
    assert_eq!(ledger_contents(&foreign).0, expected.0);
    let bytes = ledger_files(&other)[SHARES_FILE].clone();
    assert!(open_ledger_files(&copy, &with_shares(bytes.clone())).is_err());
    let line = bytes.split_inclusive(|byte| *byte == b'\n').nth(1).unwrap();
    assert!(open_ledger_files(&copy, &with_shares([lines[0], line].concat())).is_err());
    // Shares whose ledger is gone.
    let alone = BTreeMap::from([(SHARES_FILE.to_owned(), saved)]);
    assert!(open_ledger_files(&copy, &alone).is_err());
}

#[test]
fn shares_left_by_a_crash_are_refused_after_an_older_pool_wrote_a_little() {
    let root = TestRoot::new("share-journal-older");
    let directory = root.path().join("ledger");
    let ledger = share_ledger(&directory);
    for _ in 0..5 {
        accept_share(&ledger, 1);
    }
    let mut files = ledger_files(&directory);
    drop(ledger);
    // An older version does not know the file: it opens the snapshot alone.
    let shares = files.remove(SHARES_FILE).unwrap();
    let copy = root.path().join("copy");
    let older = open_ledger_files(&copy, &files).unwrap();
    register_session(&older, 3, "older".into(), test_payout_signer().payout()).unwrap();
    drop(older);
    fs::write(copy.join(SHARES_FILE), shares).unwrap();
    assert!(matches!(
        open_share_ledger(&copy),
        Err(PoolError::LedgerCorrupt(message)) if message.contains("older pool version")
    ));
}

#[test]
fn everything_but_shares_writes_a_full_snapshot() {
    let root = TestRoot::new("share-journal-snapshots");
    let directory = root.path().join("ledger");
    let ledger = share_ledger(&directory);
    let guard = || {
        serde_json::from_slice::<LedgerGuard>(
            &fs::read(directory.join(POOL_LEDGER_GUARD_FILE)).unwrap(),
        )
        .unwrap()
        .generation
    };
    let generation = || ledger.state.lock().unwrap().generation;
    accept_share(&ledger, 1);
    assert_eq!(guard() + 1, generation());
    let block = PoolBlockCredit {
        block_id: [0x61; 32],
        parent: [0x62; 32],
        height: 1,
        miner_reward_atoms: 1_000,
        share_target: [0xff; 32],
        block_target: [0x3f; 32],
    };
    reserve_pending_pool_block(&ledger, 1, block, 1, Some(share_policy())).unwrap();
    assert_eq!(guard(), generation());
    accept_share(&ledger, 1);
    assert_eq!(guard() + 1, generation());
    finalize_pending_pool_block(&ledger, block.block_id, PoolBlockState::Canonical, 1, 0).unwrap();
    assert_eq!(guard(), generation());

    // So do shares once enough of them, or enough time, went by.
    let journal = &ledger.store.as_ref().unwrap().journal;
    accept_share(&ledger, 1);
    journal
        .lock()
        .unwrap()
        .pretend_appended(share_journal::POOL_SHARE_JOURNAL_MAX_SHARES - 1);
    accept_share(&ledger, 1);
    assert_eq!(guard() + 2, generation());
    accept_share(&ledger, 1);
    assert_eq!(guard(), generation());
    accept_share(&ledger, 1);
    journal
        .lock()
        .unwrap()
        .pretend_older_by(share_journal::POOL_SHARE_JOURNAL_MAX_AGE / 2);
    accept_share(&ledger, 1);
    assert_eq!(guard() + 2, generation());
    journal
        .lock()
        .unwrap()
        .pretend_older_by(share_journal::POOL_SHARE_JOURNAL_MAX_AGE / 2);
    accept_share(&ledger, 1);
    assert_eq!(guard(), generation());

    // And a stop, which leaves nothing for the offline tools to miss.
    accept_share(&ledger, 2);
    let store = ledger.store.as_ref().unwrap();
    assert!(store.require_no_saved_shares().is_err());
    let expected = ledger_contents(&ledger);
    ledger.write_final_snapshot().unwrap();
    store.require_no_saved_shares().unwrap();
    assert_eq!(guard(), generation());
    drop(ledger);
    assert_eq!(
        ledger_contents(&open_share_ledger(&directory).unwrap()),
        expected
    );
}

#[test]
fn a_share_that_cannot_be_saved_is_refused_and_stops_the_ledger() {
    let root = TestRoot::new("share-journal-append-failure");
    let directory = root.path().join("ledger");
    let ledger = share_ledger(&directory);
    let expected = ledger_contents(&ledger);
    fs::create_dir(directory.join(SHARES_FILE)).unwrap();
    assert!(
        record_accepted_share(&ledger, 1, 0, Some(share_policy()), [0xff; 32]).is_err()
    );
    assert!(matches!(
        credit_rejected_share(&ledger, 2, false),
        Err(PoolError::LedgerFaulted)
    ));
    assert_eq!(ledger_contents(&ledger), expected);
}

#[test]
fn a_full_disk_while_opening_after_a_crash_does_not_lock_the_ledger() {
    let root = TestRoot::new("share-journal-full-disk");
    let directory = root.path().join("ledger");
    let ledger = share_ledger(&directory);
    accept_share(&ledger, 1);
    accept_share(&ledger, 2);
    let expected = ledger_contents(&ledger);
    drop(ledger);
    let files = ledger_files(&directory);
    SNAPSHOT_WRITE_FAILS.set(true);
    let refused = open_share_ledger(&directory);
    SNAPSHOT_WRITE_FAILS.set(false);
    assert!(matches!(refused, Err(PoolError::Io(_))));
    drop(refused);
    assert!(ledger_files(&directory) == files);
    assert_eq!(
        ledger_contents(&open_share_ledger(&directory).unwrap()),
        expected
    );
}

#[test]
fn a_saved_share_keeps_the_time_it_was_credited() {
    let root = TestRoot::new("share-journal-time");
    let directory = root.path().join("ledger");
    let ledger = share_ledger(&directory);
    let at_unix_seconds = 1_700_000_000;
    ledger
        .record_share(ShareRecord::Accepted {
            session_id: 1,
            atoms: 7,
            share_target: None,
            at_unix_seconds,
        })
        .unwrap();
    drop(ledger);
    let reopened = open_share_ledger(&directory).unwrap();
    let state = reopened.state.lock().unwrap();
    assert_eq!(
        state.earning_events.back().unwrap().credited_at_unix_seconds,
        at_unix_seconds
    );
}

#[test]
fn a_ledger_with_saved_shares_is_not_rebound() {
    let root = TestRoot::new("share-journal-rebind");
    let directory = root.path().join("ledger");
    let output = root.path().join("output");
    let ledger = share_ledger(&directory);
    let generation = ledger_contents(&ledger).0;
    accept_share(&ledger, 1);
    drop(ledger);
    let rebind = |generation| {
        rebind_pool_ledger_fingerprint(
            &directory,
            &output,
            [0x41; 32],
            [0x42; 32],
            [0x43; 32],
            generation,
            DEFAULT_POOL_LEDGER_MAX_BYTES,
        )
    };
    assert!(matches!(
        rebind(generation),
        Err(PoolError::Reconciliation(message)) if message.contains("did not stop cleanly")
    ));
    assert!(!output.exists());
    // Starting and stopping the pool once is enough.
    drop(open_share_ledger(&directory).unwrap());
    rebind(generation + 1).unwrap();
}

#[test]
fn a_snapshot_file_is_unchanged_by_serializing_it_once() {
    let root = TestRoot::new("share-journal-snapshot-bytes");
    let ledger = share_ledger(&root.path().join("ledger"));
    accept_share(&ledger, 1);
    let state = ledger.state.lock().unwrap().clone();
    let store = ledger.store.as_ref().unwrap();
    let (bytes, payload_blake3) = store.snapshot_bytes(&state).unwrap();
    let payload = ledger_payload(&state);
    assert_eq!(
        payload_blake3,
        ledger_payload_checksum(
            state.generation,
            store.network_id,
            store.consensus_fingerprint,
            &payload
        )
        .unwrap()
    );
    let expected = serde_json::to_vec(&StoredLedgerV1 {
        format_version: POOL_LEDGER_FORMAT_VERSION,
        generation: state.generation,
        network_id: store.network_id,
        consensus_fingerprint: store.consensus_fingerprint,
        payload,
        payload_blake3,
    })
    .unwrap();
    assert!(bytes == expected);
}

/// A ledger that crashes again and again against one kept only in memory.
#[test]
fn random_updates_with_crashes_match_a_ledger_that_never_stopped() {
    let root = TestRoot::new("share-journal-random");
    let directory = root.path().join("ledger");
    let control = DurableLedger::open(None, [0x41; 32], [0x42; 32]).unwrap();
    control.state.lock().unwrap().guard_version = 1;
    let mut ledger = open_share_ledger(&directory).unwrap();
    let payouts = [0x11_u8, 0x22, 0x33].map(|key| -> [u8; 32] {
        k256::schnorr::SigningKey::from_slice(&[key; 32])
            .unwrap()
            .verifying_key()
            .to_bytes()
            .into()
    });
    let mut seed = 0x2027_0101_u64;
    let mut random = |below: u64| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed % below
    };
    let (mut sessions, mut blocks, mut crashes) = (0_u64, 0_u8, 0);
    for step in 0..600 {
        let action = if sessions == 0 { 0 } else { random(40) };
        let session_id = random(sessions.max(1)) + 1;
        let miner = session_id % 3;
        if action == 0 {
            sessions += 1;
        } else if action == 1 {
            blocks += 1;
        }
        for target in [&control, &ledger] {
            match action {
                0 => {
                    register_session(
                        target,
                        sessions,
                        format!("rig-{sessions}"),
                        payouts[sessions as usize % 3],
                    )
                    .unwrap();
                }
                1 => {
                    let block = PoolBlockCredit {
                        block_id: [blocks; 32],
                        parent: [0x62; 32],
                        height: u64::from(blocks),
                        miner_reward_atoms: 1_000 + miner,
                        share_target: [0xff; 32],
                        block_target: [0x3f; 32],
                    };
                    reserve_pending_pool_block(target, session_id, block, 1, Some(share_policy()))
                        .unwrap();
                }
                2..=9 => {
                    credit_rejected_share(target, session_id, action % 2 == 0).unwrap();
                }
                _ => accept_share(target, session_id),
            }
        }
        if random(12) == 0 {
            crashes += 1;
            if random(4) == 0 {
                ledger.write_final_snapshot().unwrap();
            }
            drop(ledger);
            ledger = open_share_ledger(&directory).unwrap();
        }
        assert!(
            ledger_contents(&ledger) == ledger_contents(&control),
            "step {step}"
        );
    }
    assert!(sessions > 5 && blocks > 5 && crashes > 30);
}
