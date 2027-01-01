//! Rebuildable transaction locations and public address queries. The durable
//! authenticated block log and current chain state remain authoritative.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use cmfd_consensus::{OutPoint, OutputLock, Transaction, coinbase_outpoint_id};
use serde_json::{Value, json};

use crate::{BLOCK_LOG_FILE, BlockRecordLocator, Node, NodeError, ProofProfile};

const MAX_LOOKUP_TRANSACTIONS: usize = 5_000_000;
/// A block arriving between locating a transaction and rechecking its one
/// block read is retried here instead of being returned to the client.
const LOOKUP_ATTEMPTS: usize = 3;
pub(crate) const MAX_UTXO_PAGE: usize = 1_000;

#[derive(Debug, thiserror::Error)]
pub(crate) enum QueryError {
    #[error("active chain changed during the query; retry the read")]
    ChainChanged,
    #[error("transaction lookup index capacity reached")]
    Capacity,
    #[error("available outputs changed; restart UTXO pagination")]
    UtxoSnapshotChanged,
    #[error("UTXO cursor outpoint is not in this snapshot")]
    InvalidUtxoCursor,
    #[error(transparent)]
    Node(#[from] NodeError),
}

/// Coinbase identifiers of the active chain, derived from block identities
/// alone. Regular transactions are located through the node's full-history
/// transaction index, so a lookup never reads more than the one block that
/// holds the transaction.
#[derive(Default)]
pub(crate) struct TransactionLookupIndex {
    instance: Option<u64>,
    chain: Vec<[u8; 32]>,
    coinbase_blocks: HashMap<[u8; 32], [u8; 32]>,
}

struct ReadPlan {
    instance: u64,
    revision: u64,
    chain: Vec<[u8; 32]>,
    /// The highest height the exchange RPC serves (see
    /// [`Node::exchange_served_cap`]); blocks above it are not reported.
    served: u64,
    log: crate::LogReadHandle,
    path: PathBuf,
    network: [u8; 32],
    require_v2: bool,
    blocks: Vec<([u8; 32], BlockRecordLocator)>,
}

pub(crate) enum TransactionBody {
    Regular(Transaction),
    Coinbase(Box<crate::StoredBlock>),
}

pub(crate) struct TransactionRead {
    pub body: TransactionBody,
    pub block_id: Option<[u8; 32]>,
    pub height: Option<u64>,
    pub timestamp: Option<u64>,
    pub confirmations: i64,
    pub tip: [u8; 32],
    pub tip_height: u64,
    /// The transaction is in an active block above the served height: mined,
    /// but its block's work is not yet re-executed here, so it is reported
    /// with no block and no confirmations.
    pub pending_check: bool,
}

impl ReadPlan {
    fn capture(
        node: &Node,
        blocks: Vec<([u8; 32], BlockRecordLocator)>,
    ) -> Result<Self, NodeError> {
        if node.storage_faulted {
            return Err(NodeError::StorageFaulted);
        }
        Ok(Self {
            instance: node.instance_id,
            revision: node.chain_revision,
            chain: node.index.active_chain.clone(),
            served: node.exchange_served_cap(),
            log: node.clone_log_for_read().map_err(NodeError::RpcIo)?,
            path: node.data_dir.join(BLOCK_LOG_FILE),
            network: node.params.network_id,
            require_v2: matches!(node.profile.proof, ProofProfile::ProductionV3),
            blocks,
        })
    }

    fn read(
        &self,
        id: [u8; 32],
        locator: &BlockRecordLocator,
    ) -> Result<crate::StoredBlock, NodeError> {
        let (_, block) = crate::read_located_record(
            &self.log,
            &self.path,
            locator,
            self.network,
            self.require_v2,
        )?;
        if block.block_id() != id {
            return Err(NodeError::CorruptLog(
                "transaction lookup block identity mismatch".into(),
            ));
        }
        Ok(block)
    }

    fn recheck(&self, shared: &Arc<Mutex<Node>>) -> Result<(), QueryError> {
        let node = shared.lock().map_err(|_| NodeError::SharedNodePoisoned)?;
        if node.storage_faulted {
            return Err(NodeError::StorageFaulted.into());
        }
        if node.instance_id != self.instance
            || node.chain_revision != self.revision
            || node.index.active_chain != self.chain
        {
            return Err(QueryError::ChainChanged);
        }
        Ok(())
    }

    fn read_checked(
        &self,
        shared: &Arc<Mutex<Node>>,
        id: [u8; 32],
        locator: &BlockRecordLocator,
    ) -> Result<crate::StoredBlock, QueryError> {
        match self.read(id, locator) {
            Ok(block) => Ok(block),
            Err(error) => {
                // Bind off-lock storage failures to the node instance that
                // authorized the retained-file read, just as getblock does.
                if crate::is_authenticated_storage_failure(&error) {
                    let mut node = shared.lock().map_err(|_| NodeError::SharedNodePoisoned)?;
                    if node.instance_id == self.instance {
                        node.storage_faulted = true;
                    }
                }
                Err(error.into())
            }
        }
    }
}

impl TransactionLookupIndex {
    /// Follows the active chain under the node lock. Only block identities are
    /// hashed, so the cost is proportional to the blocks that changed.
    fn synchronize(&mut self, node: &Node) -> Result<(), QueryError> {
        if self.instance != Some(node.instance_id) {
            *self = Self {
                instance: Some(node.instance_id),
                ..Self::default()
            };
        }
        let active = &node.index.active_chain;
        let common = self
            .chain
            .iter()
            .zip(active)
            .take_while(|(left, right)| left == right)
            .count();
        // Position zero is virtual genesis, which has no coinbase.
        for id in self.chain.iter().skip(common.max(1)) {
            self.coinbase_blocks
                .remove(&coinbase_outpoint_id(node.params.network_id, *id));
        }
        if active.len().saturating_sub(1) > MAX_LOOKUP_TRANSACTIONS {
            *self = Self::default();
            return Err(QueryError::Capacity);
        }
        for id in active.iter().skip(common.max(1)) {
            self.coinbase_blocks
                .insert(coinbase_outpoint_id(node.params.network_id, *id), *id);
        }
        self.chain.truncate(common);
        self.chain.extend_from_slice(&active[common..]);
        Ok(())
    }

    pub(crate) fn lookup(
        &mut self,
        shared: &Arc<Mutex<Node>>,
        txid: [u8; 32],
        block_hint: Option<[u8; 32]>,
    ) -> Result<Option<TransactionRead>, QueryError> {
        for _ in 1..LOOKUP_ATTEMPTS {
            match self.lookup_once(shared, txid, block_hint) {
                Err(QueryError::ChainChanged) => {}
                result => return result,
            }
        }
        self.lookup_once(shared, txid, block_hint)
    }

    fn lookup_once(
        &mut self,
        shared: &Arc<Mutex<Node>>,
        txid: [u8; 32],
        block_hint: Option<[u8; 32]>,
    ) -> Result<Option<TransactionRead>, QueryError> {
        let plan = {
            let node = shared.lock().map_err(|_| NodeError::SharedNodePoisoned)?;
            if node.storage_faulted {
                return Err(NodeError::StorageFaulted.into());
            }
            let id = match block_hint {
                Some(id) => id,
                None => {
                    if let Some(entry) = node.mempool.get(&txid) {
                        let served = node.exchange_served_cap();
                        return Ok(Some(TransactionRead {
                            body: TransactionBody::Regular(entry.transaction.clone()),
                            block_id: None,
                            height: None,
                            timestamp: None,
                            confirmations: 0,
                            tip: node
                                .active_block_id_at_height(served)
                                .ok_or(QueryError::ChainChanged)?,
                            tip_height: served,
                            pending_check: false,
                        }));
                    }
                    match node.index.transactions.active_location(&txid, &node.index) {
                        Some(location) => location.block_id,
                        None => {
                            self.synchronize(&node)?;
                            let Some(id) = self.coinbase_blocks.get(&txid).copied() else {
                                return Ok(None);
                            };
                            id
                        }
                    }
                }
            };
            let Some(indexed) = node.index.blocks.get(&id) else {
                return Ok(None);
            };
            ReadPlan::capture(&node, vec![(id, indexed.locator)])?
        };
        let (id, locator) = plan.blocks[0];
        let block = plan.read_checked(shared, id, &locator)?;
        plan.recheck(shared)?;
        // A transaction in an active block above the served height is
        // reported without its block: that block's work is not yet
        // re-executed here.
        let served = usize::try_from(plan.served).map_err(|_| QueryError::ChainChanged)?;
        let (confirmations, pending_check) =
            match plan.chain.iter().position(|candidate| *candidate == id) {
                Some(position) if position > served => (0, true),
                Some(position) => (
                    i64::try_from(served + 1 - position).unwrap_or(i64::MAX),
                    false,
                ),
                None => (-1, false),
            };
        let height = block.challenge.height;
        let timestamp = block.challenge.timestamp;
        let body = if block.coinbase_outpoint_id() == txid {
            TransactionBody::Coinbase(Box::new(block))
        } else {
            let Some(transaction) = block.transactions.into_iter().find(|tx| tx.txid() == txid)
            else {
                return Ok(None);
            };
            TransactionBody::Regular(transaction)
        };
        Ok(Some(TransactionRead {
            body,
            block_id: (!pending_check).then_some(id),
            height: (!pending_check).then_some(height),
            timestamp: (!pending_check).then_some(timestamp),
            confirmations,
            tip: *plan.chain.get(served).ok_or(QueryError::ChainChanged)?,
            tip_height: plan.served,
            pending_check,
        }))
    }
}

fn pending_spends(node: &Node) -> HashSet<OutPoint> {
    node.mempool
        .values()
        .flat_map(|entry| entry.transaction.inputs.iter().map(|input| input.previous))
        .collect()
}

pub(crate) struct UtxoCursor {
    pub snapshot: [u8; 32],
    pub after: OutPoint,
}

/// Lists only confirmed outputs that can fund a transaction at the next
/// height. Reading never reserves inputs or changes the wallet/mempool.
pub(crate) fn address_utxos(
    node: &Node,
    destination: [u8; 32],
    limit: usize,
    cursor: Option<UtxoCursor>,
) -> Result<Value, QueryError> {
    if node.storage_faulted {
        return Err(NodeError::StorageFaulted.into());
    }
    let next_height = node.state.next_height();
    let pending = pending_spends(node);
    let mut available = Vec::new();
    if let Some(outputs) = node.sparse_address_outputs(destination) {
        available = outputs;
    } else {
        for (point, output) in node.state.utxos().iter() {
            if output.lock == OutputLock::Key(destination) {
                available.push((point, output));
            }
        }
    }
    available.retain(|(outpoint, output)| {
        output.spendable_height <= next_height
            && !pending.contains(outpoint)
            && !node.exchange_withdrawal_reservations.contains_key(outpoint)
    });
    available.sort_unstable_by_key(|(outpoint, _)| (outpoint.txid, outpoint.index));

    // Bind pagination to both chain state and the outputs still available
    // locally. A new pending spend or reservation invalidates old cursors.
    let mut digest = blake3::Hasher::new_derive_key("CMFD/EXCHANGE/ADDRESS_UTXOS/V1");
    digest.update(&node.params.network_id);
    digest.update(&destination);
    digest.update(&node.state.tip());
    digest.update(&next_height.to_le_bytes());
    let mut available_atoms = 0u128;
    for (outpoint, output) in &available {
        digest.update(&outpoint.txid);
        digest.update(&outpoint.index.to_le_bytes());
        digest.update(&output.value.to_le_bytes());
        digest.update(&output.spendable_height.to_le_bytes());
        available_atoms += u128::from(output.value);
    }
    let snapshot = *digest.finalize().as_bytes();
    let start = match cursor {
        None => 0,
        Some(cursor) => {
            if cursor.snapshot != snapshot {
                return Err(QueryError::UtxoSnapshotChanged);
            }
            available
                .binary_search_by_key(&(cursor.after.txid, cursor.after.index), |(outpoint, _)| {
                    (outpoint.txid, outpoint.index)
                })
                .map_err(|_| QueryError::InvalidUtxoCursor)?
                + 1
        }
    };
    let end = start
        .saturating_add(limit.min(MAX_UTXO_PAGE))
        .min(available.len());
    let has_more = end < available.len();
    let next_cursor = if has_more && end > start {
        let (outpoint, _) = available[end - 1];
        Some(
            json!({"snapshot":hex::encode(snapshot), "txid":hex::encode(outpoint.txid), "vout":outpoint.index}),
        )
    } else {
        None
    };
    let destination_hex = hex::encode(destination);
    let utxos: Vec<_> = available[start..end]
        .iter()
        .map(|(outpoint, output)| {
            json!({
                "txid": hex::encode(outpoint.txid),
                "vout": outpoint.index,
                "value_atoms": output.value.to_string(),
                "spendable_height": output.spendable_height,
                "lock_type": "key",
                "destination_hex": destination_hex,
            })
        })
        .collect();
    Ok(json!({
        "destination_hex": destination_hex,
        "network_id": hex::encode(node.params.network_id),
        "bestblock": hex::encode(node.state.tip()),
        "height": next_height.saturating_sub(1),
        "snapshot": hex::encode(snapshot),
        "available_atoms": available_atoms.to_string(),
        "total_utxos": available.len(),
        "returned_utxos": utxos.len(),
        "utxos": utxos,
        "has_more": has_more,
        "next_cursor": next_cursor,
        "mempool_scope": "this_node_only",
    }))
}

pub(crate) fn address_balance(node: &Node, destination: [u8; 32]) -> Result<Value, NodeError> {
    if node.storage_faulted {
        return Err(NodeError::StorageFaulted);
    }
    let next_height = node.state.next_height();
    let pending_spends = pending_spends(node);
    let mut confirmed = 0u128;
    let mut spendable = 0u128;
    let mut available = 0u128;
    let mut pending_outgoing = 0u128;
    let mut count = 0usize;
    let mut add = |outpoint: &OutPoint, output: &cmfd_consensus::TxOutput| {
        count += 1;
        confirmed += u128::from(output.value);
        let pending = pending_spends.contains(outpoint);
        if pending {
            pending_outgoing += u128::from(output.value);
        }
        if next_height >= output.spendable_height {
            spendable += u128::from(output.value);
            if !pending && !node.exchange_withdrawal_reservations.contains_key(outpoint) {
                available += u128::from(output.value);
            }
        }
    };
    if let Some(outputs) = node.sparse_address_outputs(destination) {
        for (outpoint, output) in outputs {
            add(outpoint, output);
        }
    } else {
        for (outpoint, output) in node.state.utxos().iter() {
            if output.lock != OutputLock::Key(destination) {
                continue;
            }
            add(outpoint, output);
        }
    }

    let pending_incoming: u128 = node
        .mempool
        .values()
        .flat_map(|entry| &entry.transaction.outputs)
        .filter(|output| output.lock == OutputLock::Key(destination))
        .map(|output| u128::from(output.value))
        .sum();
    let delta = if pending_incoming >= pending_outgoing {
        (pending_incoming - pending_outgoing).to_string()
    } else {
        format!("-{}", pending_outgoing - pending_incoming)
    };
    Ok(json!({
        "destination_hex": hex::encode(destination),
        "network_id": hex::encode(node.params.network_id),
        "bestblock": hex::encode(node.state.tip()),
        "height": next_height.saturating_sub(1),
        "balance_atoms": confirmed.to_string(),
        "confirmed_atoms": confirmed.to_string(),
        "spendable_atoms": spendable.to_string(),
        "immature_atoms": (confirmed - spendable).to_string(),
        "available_atoms": available.to_string(),
        "pending_incoming_atoms": pending_incoming.to_string(),
        "pending_outgoing_atoms": pending_outgoing.to_string(),
        "unconfirmed_delta_atoms": delta,
        "utxo_count": count,
        "mempool_scope": "this_node_only",
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lock_floor_tests::{add, block_time, open, votes};
    use crate::tests::{
        clean_test_dir, mined_child, mined_child_with_transactions, spend_coinbase_output, test_dir,
    };
    use crate::{
        DEFAULT_MINING_ATTEMPTS, DEVNET_GENESIS_TIMESTAMP, DEVNET_PROFILE,
        default_miner_destination,
    };
    use cmfd_consensus::wire::decode_block;

    /// The same derivation `mined_child` uses for test destinations.
    fn dev_destination(secret_byte: u8) -> [u8; 32] {
        let signing = k256::schnorr::SigningKey::from_slice(&[secret_byte; 32]).unwrap();
        signing.verifying_key().to_bytes().into()
    }

    #[test]
    fn sparse_and_dense_address_queries_agree_with_live_outputs() {
        let path = test_dir("indexed-address-reads");
        let mut node = Node::open_with_profile(&path, DEVNET_PROFILE).unwrap();
        let wallet = node.wallet_destination();
        let other = [42; 32];
        for height in 1..=60 {
            let destination = if height == 1 { wallet } else { other };
            node.mine_once(
                destination,
                DEVNET_GENESIS_TIMESTAMP + height * 60,
                DEFAULT_MINING_ATTEMPTS,
            )
            .unwrap();
        }
        assert_eq!(node.sparse_address_outputs(wallet).unwrap().len(), 1);
        assert!(node.sparse_address_outputs(other).is_none());
        for key in [wallet, other, [0; 32]] {
            let outputs: Vec<_> = node
                .state
                .utxos()
                .iter()
                .filter(|(_, output)| output.lock == OutputLock::Key(key))
                .collect();
            let total: u64 = outputs.iter().map(|(_, output)| output.value).sum();
            let available = outputs
                .iter()
                .filter(|(_, output)| output.spendable_height <= node.state.next_height())
                .count();
            let balance = address_balance(&node, key).unwrap();
            assert_eq!(balance["utxo_count"], outputs.len());
            assert_eq!(balance["confirmed_atoms"], total.to_string());
            assert_eq!(
                address_utxos(&node, key, 10, None).unwrap()["total_utxos"],
                available
            );
        }
        let expected = node.wallet_snapshot().unwrap();
        let before = address_balance(&node, wallet).unwrap();
        let point = *node.explorer_outputs.outputs(&other).next().unwrap();
        node.explorer_outputs
            .insert_qualification_output(wallet, point);
        assert!(node.sparse_address_outputs(wallet).is_none());
        assert_eq!(address_balance(&node, wallet).unwrap(), before);
        assert_eq!(node.wallet_snapshot().unwrap(), expected);
        drop(node);
        clean_test_dir(&path);
    }

    /// Every answer the index can produce must equal the full coin-set scan,
    /// even after the events that rotate or retire the index: a reorg, a
    /// lock-floor switch onto a stored side branch, and a prune rewrite. A
    /// missing index entry would silently drop that coin from these answers;
    /// these checks compare the index against the authoritative UTXO set.
    /// The 288-block operator floor is checked by `configure_pruning`, so the
    /// prune pass sets the field directly like the pruning tests do and uses
    /// the reduced test retention cadence.
    #[test]
    fn address_index_matches_the_coin_set_after_reorg_lock_and_prune() {
        let path = test_dir("indexed-address-parity");
        clean_test_dir(&path);
        crate::pruning::REHEARSAL_INTERVAL.with(|interval| interval.set(Some(1)));
        let mut node = Node::open_with_profile(&path, DEVNET_PROFILE).unwrap();
        node.prune_keep_blocks = Some(10);

        // One funded wallet coin plus one other-key coin, both indexed.
        let wallet = node.wallet_destination();
        let other = dev_destination(0x41);
        node.mine_once(wallet, block_time(1), DEFAULT_MINING_ATTEMPTS)
            .unwrap();
        node.mine_once(other, block_time(2), DEFAULT_MINING_ATTEMPTS)
            .unwrap();
        for height in 3..=12 {
            node.mine_once(
                default_miner_destination(),
                block_time(height),
                DEFAULT_MINING_ATTEMPTS,
            )
            .unwrap();
        }
        parity(&mut node, &[wallet, other]);

        // A side branch replaces two blocks below the tip with blocks that
        // carry a payment of their own, so the replacement changes what each
        // branch confirms while neither of the two indexed coins moves. The
        // tip rotates and the index keeps both coins. The payment spends the
        // wallet's block-1 coin; mining the maturity window first keeps it
        // spendable at the replacement heights.
        for height in 13..=(12 + cmfd_consensus::COINBASE_MATURITY as u64) {
            node.mine_once(
                default_miner_destination(),
                block_time(height),
                DEFAULT_MINING_ATTEMPTS,
            )
            .unwrap();
        }
        parity(&mut node, &[wallet, other]);
        let funding_block = node.active_block_id_at_height(1).unwrap();
        let stored_funding = node.canonical_block(funding_block).unwrap().unwrap();
        let funding = decode_block(&stored_funding, node.params.network_id).unwrap();
        let side_payment = spend_coinbase_output(&node, &funding, 2, 0x12, 0x81, 10);
        let fork_height = node.state.next_height() - 2;
        let side = mined_child_with_transactions(
            &node,
            node.active_block_id_at_height(fork_height).unwrap(),
            block_time(fork_height + 1),
            0x74,
            vec![side_payment],
        );
        node.submit_block(side.clone(), block_time(fork_height + 1))
            .unwrap();
        let heavier = mined_child(&node, side.block_id(), block_time(fork_height + 2), 0x75);
        node.submit_block(heavier.clone(), block_time(fork_height + 2))
            .unwrap();
        assert_eq!(node.state.tip(), heavier.block_id());
        parity(&mut node, &[wallet, other]);
        drop(node);
        clean_test_dir(&path);

        // A lock-floor switch onto a stored side branch: two signers lock a
        // block below the tip and the node moves onto that branch. The wallet
        // and other coins stay put, so the index keeps answering identically.
        let lock_path = test_dir("indexed-address-parity-lock");
        clean_test_dir(&lock_path);
        let mut locked = open(&lock_path);
        locked.prune_keep_blocks = Some(10);
        let lock_wallet = locked.wallet_destination();
        let lock_other = dev_destination(0x41);
        locked
            .mine_once(lock_wallet, block_time(1), DEFAULT_MINING_ATTEMPTS)
            .unwrap();
        locked
            .mine_once(lock_other, block_time(2), DEFAULT_MINING_ATTEMPTS)
            .unwrap();
        for height in 3..=12 {
            locked
                .mine_once(
                    default_miner_destination(),
                    block_time(height),
                    DEFAULT_MINING_ATTEMPTS,
                )
                .unwrap();
        }
        parity(&mut locked, &[lock_wallet, lock_other]);
        let lock_fork = locked.state.next_height() - 2;
        let locked_child = mined_child(
            &locked,
            locked.active_block_id_at_height(lock_fork).unwrap(),
            block_time(lock_fork + 1),
            0x76,
        );
        locked
            .submit_block(locked_child.clone(), block_time(lock_fork + 1))
            .unwrap();
        let locked_tip = add(&mut locked, locked_child.block_id(), 0x77);
        let votes = votes(&locked, [1, 3], lock_fork + 1, locked_child.block_id());
        locked.submit_lock_votes(&votes).unwrap();
        assert_eq!(
            locked.lock_floor(),
            Some((lock_fork + 1, locked_child.block_id()))
        );
        assert_eq!(locked.state.tip(), locked_tip);
        parity(&mut locked, &[lock_wallet, lock_other]);
        drop(locked);
        clean_test_dir(&lock_path);

        // The pruned node keeps the same coin set while its proofs below the
        // keep window are rewritten, and restarts from the saved anchor with
        // the same answers. The candidate the mining loop saves at height 128
        // is the anchor the rewrite uses.
        let path2 = test_dir("indexed-address-parity-pruned");
        clean_test_dir(&path2);
        let mut pruned = Node::open_with_profile(&path2, DEVNET_PROFILE).unwrap();
        pruned.prune_keep_blocks = Some(10);
        let miner = pruned.wallet_destination();
        pruned
            .mine_once(miner, block_time(1), DEFAULT_MINING_ATTEMPTS)
            .unwrap();
        for _ in 0..cmfd_consensus::COINBASE_MATURITY {
            pruned
                .mine_once(
                    miner,
                    block_time(pruned.state.next_height()),
                    DEFAULT_MINING_ATTEMPTS,
                )
                .unwrap();
        }
        while pruned.state.next_height() - 1 < 140 {
            pruned
                .mine_once(
                    miner,
                    block_time(pruned.state.next_height()),
                    DEFAULT_MINING_ATTEMPTS,
                )
                .unwrap();
        }
        parity(&mut pruned, &[miner]);
        assert!(crate::pruning::list_candidates(&path2).contains(&128));
        let report = pruned.prune_block_log().unwrap().unwrap();
        assert_eq!(pruned.prune_height(), Some(report.anchor_height));
        let utxos_after_prune = pruned.state.utxos().len();
        drop(pruned);
        let mut reopened = Node::open_with_profile(&path2, DEVNET_PROFILE).unwrap();
        parity(&mut reopened, &[miner]);
        assert_eq!(reopened.state.utxos().len(), utxos_after_prune);
        drop(reopened);
        crate::pruning::REHEARSAL_INTERVAL.with(|interval| interval.set(None));
        clean_test_dir(&path2);
        clean_test_dir(&path);
        clean_test_dir(&lock_path);
    }

    /// Compares every indexed-address answer against a full coin-set scan.
    /// Indexed answers must match the full coin-set scan after every one
    /// of 128 tip changes, not just at the end of a run.
    #[test]
    fn address_index_tracks_the_coin_set_across_128_tip_changes() {
        let path = test_dir("indexed-address-tip-changes");
        clean_test_dir(&path);
        let mut node = Node::open_with_profile(&path, DEVNET_PROFILE).unwrap();
        let wallet = node.wallet_destination();
        let other = dev_destination(0x41);
        let empty = [0; 32];
        for height in 1..=128_u64 {
            let destination = match height % 3 {
                0 => wallet,
                1 => other,
                _ => default_miner_destination(),
            };
            node.mine_once(destination, block_time(height), DEFAULT_MINING_ATTEMPTS)
                .unwrap();
            parity(&mut node, &[wallet, other, empty]);
        }
        drop(node);
        clean_test_dir(&path);
    }

    fn parity(node: &mut Node, addresses: &[[u8; 32]]) {
        for &address in addresses {
            let outputs: Vec<_> = node
                .state
                .utxos()
                .iter()
                .filter(|(_, output)| output.lock == OutputLock::Key(address))
                .collect();
            let total: u64 = outputs.iter().map(|(_, output)| output.value).sum();
            let available: u64 = outputs
                .iter()
                .filter(|(_, output)| output.spendable_height <= node.state.next_height())
                .map(|(_, output)| output.value)
                .sum();
            let available_count = outputs
                .iter()
                .filter(|(_, output)| output.spendable_height <= node.state.next_height())
                .count();
            let balance = address_balance(node, address).unwrap();
            assert_eq!(balance["utxo_count"], outputs.len());
            assert_eq!(balance["confirmed_atoms"], total.to_string());
            assert_eq!(balance["spendable_atoms"], available.to_string());
            assert_eq!(
                address_utxos(node, address, 10, None).unwrap()["total_utxos"],
                available_count
            );
        }
        let snapshot = node.wallet_snapshot().unwrap();
        let wallet_outputs: Vec<_> = node
            .state
            .utxos()
            .iter()
            .filter(|(_, output)| output.lock == OutputLock::Key(node.wallet_destination()))
            .filter(|(_, output)| output.spendable_height <= node.state.next_height())
            .collect();
        assert_eq!(snapshot.spendable_utxo_count, wallet_outputs.len());
    }
}
