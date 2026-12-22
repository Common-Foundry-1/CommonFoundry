//! Pool-owned payout holds. No client message can clear these holds or change
//! credits. Operator reconciliation runs offline under the node/ledger locks.

use super::*;

const MAX_INCIDENTS: usize = 4096;

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ProtectionState {
    incidents: Vec<Incident>,
}

impl ProtectionState {
    pub(super) fn is_empty(&self) -> bool {
        self.incidents.is_empty()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Reason {
    RewardBackingLost,
    MissingPayoutFunding,
    FundingShortfall,
    LegacyPaymentUncertain,
    /// The block holding the spend that released a payment left the active
    /// chain: the released signature may be valid again.
    ReleasedSpendReorganized,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Incident {
    id: u64,
    reason: Reason,
    block_id: Option<[u8; 32]>,
    payout_txid: Option<[u8; 32]>,
    tip: [u8; 32],
    height: u64,
    detected_at: u64,
    resolution: Option<Resolution>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Resolution {
    tip: [u8; 32],
    height: u64,
    at: u64,
    prior_generation: u64,
    mature_assets: u64,
    required_assets: u64,
    operator_note: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PoolPayoutProtectionSnapshot {
    pub requires_reconciliation: bool,
    pub all_payouts_paused: bool,
    pub affected_payouts: Vec<String>,
    pub unresolved_incidents: Vec<PoolPayoutIncidentView>,
    pub resolved_incidents: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PoolPayoutIncidentView {
    pub id: u64,
    pub reason: String,
    pub block_id: Option<String>,
    pub payout_txid: Option<String>,
    pub detected_tip: String,
    pub detected_height: u64,
}

#[derive(Debug, Serialize)]
pub struct PoolPayoutProtectionReport {
    pub schema: &'static str,
    pub network_id: String,
    pub chain_tip: String,
    pub height: u64,
    pub ledger_generation: u64,
    pub protection: PoolPayoutProtectionSnapshot,
    pub mature_wallet_assets_atoms: String,
    pub outstanding_credit_atoms: String,
    pub fee_reserve_atoms: String,
    pub funding_shortfall_atoms: String,
    pub automatic_payout_fee_atoms: String,
    pub blocking_signed_transactions: Vec<String>,
    /// Inputs excluded by the pool's wallet planner, including held and legacy
    /// abandoned signatures. Snapshot only; a separate wallet must coordinate
    /// with the pool before selecting inputs.
    pub reserved_payout_inputs: Vec<PoolPayoutInputReservation>,
    /// For each blocking signed payment, the inputs another active-chain
    /// transaction has spent, with the spender and its depth. A payment with
    /// a `releasable` entry can be released by `pool-payout-reconcile
    /// --release-spent-payment`. A blocking payment with no entry has no such
    /// proof (its inputs are unspent, or their funding left the chain).
    pub spent_payout_inputs: Vec<PoolPayoutSpentInput>,
    pub legacy_abandoned_transactions_require_review: bool,
    /// Dry run of the automatic payouts at this minimum: every payout that is
    /// due, in the order the pool makes them, without signing or sending
    /// anything. Absent when no minimum was given.
    pub planned_payout_minimum_atoms: Option<String>,
    pub planned_payouts: Vec<PlannedPayoutView>,
    pub planned_payout_atoms: String,
    pub planned_payout_fees_atoms: String,
}

#[derive(Debug, Serialize)]
pub struct PoolPayoutInputReservation {
    pub payout_txid: String,
    pub input_txid: String,
    pub input_index: u32,
}

#[derive(Debug, Serialize)]
pub struct PoolPayoutSpentInput {
    pub payout_txid: String,
    pub input_txid: String,
    pub input_index: u32,
    pub spender_txid: String,
    pub spent_height: u64,
    pub spent_block: String,
    pub confirmations: u64,
    /// At least `POOL_LEDGER_RETIRE_CONFIRMATIONS` (600) confirmations: the
    /// depth at which the pool archives settled records as beyond any
    /// reorganization.
    pub releasable: bool,
}

#[derive(Debug, Serialize)]
pub struct PlannedPayoutView {
    pub payout: String,
    /// The whole balance that is due.
    pub amount_atoms: String,
    /// What the next run pays of it: less than the balance when that takes
    /// more coins than one transaction may spend, and "0" when the wallet
    /// cannot fund a payment. Absent for a payout the next run does not reach.
    pub next_payment_atoms: Option<String>,
    /// Why the next run cannot pay the whole balance.
    pub funding_problem: Option<String>,
}

pub struct PoolPayoutReconciliationRequest {
    pub expected_tip: [u8; 32],
    pub expected_ledger_generation: u64,
    pub fee_atoms: u64,
    pub operator_note: String,
    /// Signed payments to release: each must be blocking, with an input
    /// spent by another transaction at least `POOL_LEDGER_RETIRE_CONFIRMATIONS`
    /// deep on the active chain. Every blocking payment must be named.
    pub release_spent_payments: Vec<[u8; 32]>,
}

#[derive(Default)]
pub(super) struct Holds {
    pub all: bool,
    affected: HashSet<[u8; 32]>,
}

impl Holds {
    pub(super) fn blocks(&self, payout: [u8; 32]) -> bool {
        self.all || self.affected.contains(&payout)
    }
}

/// Whether any incident, resolved or not, still refers to this block. Such
/// blocks stay in the live ledger because `validate` checks the reference.
pub(super) fn references_block(ledger: &Ledger, block_id: [u8; 32]) -> bool {
    ledger
        .payout_protection
        .incidents
        .iter()
        .any(|incident| incident.block_id == Some(block_id))
}

pub(super) fn references_payout_transaction(ledger: &Ledger, txid: [u8; 32]) -> bool {
    ledger
        .payout_protection
        .incidents
        .iter()
        .any(|incident| incident.payout_txid == Some(txid))
}

pub(super) fn holds(ledger: &Ledger) -> Holds {
    let mut result = Holds::default();
    for incident in ledger
        .payout_protection
        .incidents
        .iter()
        .filter(|i| i.resolution.is_none())
    {
        match incident.reason {
            Reason::FundingShortfall => result.all = true,
            Reason::RewardBackingLost => {
                if let Some(block) = incident
                    .block_id
                    .and_then(|id| ledger.pplns_blocks.get(&id))
                {
                    result
                        .affected
                        .extend(block.allocations.iter().map(|a| a.payout));
                }
            }
            Reason::MissingPayoutFunding
            | Reason::LegacyPaymentUncertain
            | Reason::ReleasedSpendReorganized => {
                if let Some(record) = incident
                    .payout_txid
                    .and_then(|id| ledger.payout_transactions.get(&id))
                {
                    result.affected.insert(record.payout);
                }
            }
        }
    }
    result
}

pub(super) fn snapshot(ledger: &Ledger) -> PoolPayoutProtectionSnapshot {
    let held = holds(ledger);
    let mut affected: Vec<_> = held.affected.into_iter().map(hex::encode).collect();
    affected.sort();
    let unresolved: Vec<_> = ledger
        .payout_protection
        .incidents
        .iter()
        .filter(|i| i.resolution.is_none())
        .map(|incident| PoolPayoutIncidentView {
            id: incident.id,
            reason: match incident.reason {
                Reason::RewardBackingLost => "reward_backing_lost",
                Reason::MissingPayoutFunding => "missing_payout_funding",
                Reason::FundingShortfall => "funding_shortfall",
                Reason::LegacyPaymentUncertain => "legacy_payment_uncertain",
                Reason::ReleasedSpendReorganized => "released_spend_reorganized",
            }
            .into(),
            block_id: incident.block_id.map(hex::encode),
            payout_txid: incident.payout_txid.map(hex::encode),
            detected_tip: hex::encode(incident.tip),
            detected_height: incident.height,
        })
        .collect();
    PoolPayoutProtectionSnapshot {
        requires_reconciliation: !unresolved.is_empty(),
        all_payouts_paused: held.all,
        affected_payouts: affected,
        resolved_incidents: ledger.payout_protection.incidents.len() - unresolved.len(),
        unresolved_incidents: unresolved,
    }
}

fn add_incident(
    ledger: &mut Ledger,
    node: &Node,
    reason: Reason,
    block_id: Option<[u8; 32]>,
    payout_txid: Option<[u8; 32]>,
) -> Result<(), PoolError> {
    if ledger.payout_protection.incidents.iter().any(|i| {
        i.resolution.is_none()
            && i.reason == reason
            && i.block_id == block_id
            && i.payout_txid == payout_txid
    }) {
        return Ok(());
    }
    if ledger.payout_protection.incidents.len() >= MAX_INCIDENTS {
        return Err(PoolError::LedgerCapacity);
    }
    let id = ledger.payout_protection.incidents.len() as u64 + 1;
    ledger.payout_protection.incidents.push(Incident {
        id,
        reason,
        block_id,
        payout_txid,
        tip: node.state.tip(),
        height: node.state.next_height().saturating_sub(1),
        detected_at: unix_time_seconds()?,
        resolution: None,
    });
    Ok(())
}

pub(super) fn backing_changed(
    ledger: &Ledger,
    block_id: [u8; 32],
    state: PoolBlockState,
    confirmations: u64,
) -> bool {
    let Some(record) = ledger.pplns_blocks.get(&block_id).filter(|r| r.distributed) else {
        return false;
    };
    let mature = state == PoolBlockState::Canonical && confirmations >= COINBASE_MATURITY;
    (!mature && record.last_backing_mature != Some(false))
        || (mature && record.last_backing_mature == Some(false))
}

pub(super) fn observe_backing(
    ledger: &mut Ledger,
    node: &Node,
    block_id: [u8; 32],
) -> Result<(), PoolError> {
    let Some(record) = ledger.pplns_blocks.get(&block_id).filter(|r| r.distributed) else {
        return Ok(());
    };
    let block = &ledger.blocks[&block_id];
    let mature =
        block.state == PoolBlockState::Canonical && block.confirmations >= COINBASE_MATURITY;
    let previous = record.last_backing_mature;
    if !mature && previous != Some(false) {
        add_incident(
            ledger,
            node,
            Reason::RewardBackingLost,
            Some(block_id),
            None,
        )?;
    }
    if !mature || previous.is_some() {
        ledger
            .pplns_blocks
            .get_mut(&block_id)
            .unwrap()
            .last_backing_mature = Some(mature);
    }
    Ok(())
}

pub(super) fn missing_funding(
    ledger: &DurableLedger,
    node: &Node,
    txid: [u8; 32],
) -> Result<(), PoolError> {
    ledger.transaction(|state| {
        add_incident(state, node, Reason::MissingPayoutFunding, None, Some(txid))
    })
}

struct Coverage {
    assets: u64,
    outstanding: u64,
    fees: u64,
    required: u64,
}

fn coverage(node: &Node, ledger: &Ledger, fee_atoms: u64) -> Result<Coverage, PoolError> {
    let mut unavailable = node
        .exchange_withdrawal_reservations
        .keys()
        .copied()
        .collect::<HashSet<_>>();
    // Do not count coins reserved by unrelated/manual mempool transactions.
    // Tracked pool payments remain liabilities until confirmation, so their
    // still-unspent inputs count as assets and their fees are reserved below.
    for (txid, entry) in &node.mempool {
        if !ledger.payout_transactions.contains_key(txid) {
            unavailable.extend(entry.transaction.inputs.iter().map(|i| i.previous));
        }
    }
    let owner = node.wallet_destination();
    let assets = node
        .state
        .utxos()
        .iter()
        .filter(|(outpoint, output)| {
            output.lock == OutputLock::Key(owner)
                && output.spendable_height <= node.state.next_height()
                && !unavailable.contains(outpoint)
        })
        .try_fold(0u64, |sum, (_, output)| {
            checked_ledger_add(sum, output.value, "pool mature assets")
        })?;
    let totals = payout_transaction_totals(ledger)?;
    let mut outstanding = 0u64;
    let mut fees = 0u64;
    for (payout, record) in &ledger.payouts {
        let (reserved, confirmed) = totals.get(payout).copied().unwrap_or_default();
        outstanding = checked_ledger_add(
            outstanding,
            record
                .credited_devnet_atoms
                .checked_sub(confirmed)
                .ok_or_else(|| {
                    PoolError::LedgerCorrupt("confirmed payments exceed credits".into())
                })?,
            "pool outstanding credit",
        )?;
        if record.credited_devnet_atoms > reserved {
            fees = checked_ledger_add(fees, fee_atoms, "pool payout fee reserve")?;
        }
    }
    for record in ledger.payout_transactions.values() {
        if matches!(
            record.state,
            PoolPayoutTransactionState::Prepared | PoolPayoutTransactionState::Broadcast
        ) {
            fees = checked_ledger_add(fees, record.fee_atoms, "pending pool fees")?;
        }
    }
    let required = checked_ledger_add(outstanding, fees, "required pool funding")?;
    Ok(Coverage {
        assets,
        outstanding,
        fees,
        required,
    })
}

/// Lifts holds the chain has since contradicted, without an operator: a
/// reward block that is canonical and mature again, a payout confirmed
/// `COINBASE_MATURITY` deep, an unchanged pending payout that validates again
/// without input conflicts, a funding shortfall once mature funds cover
/// every outstanding credit again, or a released payment whose spend is back
/// on the active chain. Like a manual reconcile it first requires
/// full coverage, and it records the same receipt with an automatic note.
/// Legacy-payment incidents always wait for an operator.
pub(super) fn auto_resolve(
    ledger: &DurableLedger,
    node: &Node,
    fee_atoms: u64,
) -> Result<(), PoolError> {
    let has_candidates = ledger
        .state
        .lock()
        .map_err(|_| PoolError::SharedStatePoisoned)?
        .payout_protection
        .incidents
        .iter()
        .any(|i| i.resolution.is_none() && i.reason != Reason::LegacyPaymentUncertain);
    if !has_candidates {
        return Ok(());
    }
    ledger.transaction(|state| {
        let funds = coverage(node, state, fee_atoms)?;
        if funds.assets < funds.required {
            return Ok(());
        }
        let blocked: HashSet<_> = blocking_signed_transactions(node, state).into_iter().collect();
        let cleared = state
            .payout_protection
            .incidents
            .iter()
            .filter(|incident| incident.resolution.is_none())
            .filter_map(|incident| {
                let note = match incident.reason {
                    Reason::RewardBackingLost => {
                        let block = state.blocks.get(&incident.block_id?)?;
                        (block.state == PoolBlockState::Canonical
                            && block.confirmations >= COINBASE_MATURITY)
                            .then(|| {
                                format!(
                                    "automatic: reward block canonical again with {} confirmations",
                                    block.confirmations
                                )
                            })?
                    }
                    Reason::MissingPayoutFunding => {
                        let txid = incident.payout_txid?;
                        let record = state.payout_transactions.get(&txid)?;
                        if record.state == PoolPayoutTransactionState::Confirmed
                            && record.confirmations >= COINBASE_MATURITY
                        {
                            format!(
                                "automatic: payout confirmed with {} confirmations",
                                record.confirmations
                            )
                        } else if matches!(
                            record.state,
                            PoolPayoutTransactionState::Prepared | PoolPayoutTransactionState::Broadcast
                        ) && !blocked.contains(&txid)
                        {
                            if node
                                .state
                                .validate_transactions_for_next_block(std::slice::from_ref(
                                    &record.transaction,
                                ))
                                .is_ok()
                            {
                                "automatic: unchanged signed payout validates again without input conflicts".into()
                            } else {
                                "automatic: unchanged signed payout waits only for unconfirmed payouts of this ledger".into()
                            }
                        } else {
                            return None;
                        }
                    }
                    Reason::FundingShortfall => {
                        "automatic: mature funds cover every outstanding credit again".to_owned()
                    }
                    Reason::ReleasedSpendReorganized => {
                        let spent = state
                            .payout_transactions
                            .get(&incident.payout_txid?)?
                            .spent_input?;
                        on_active_chain(node, spent.spent_at)
                            .then(|| "automatic: the released payment's spend is on the active chain again".to_owned())?
                    }
                    Reason::LegacyPaymentUncertain => return None,
                };
                Some((incident.id, note))
            })
            .collect::<Vec<_>>();
        if cleared.is_empty() {
            return Ok(());
        }
        let receipt = Resolution {
            tip: node.state.tip(),
            height: node.state.next_height().saturating_sub(1),
            at: unix_time_seconds()?,
            prior_generation: state.generation,
            mature_assets: funds.assets,
            required_assets: funds.required,
            operator_note: String::new(),
        };
        for (id, note) in cleared {
            if let Some(incident) = state
                .payout_protection
                .incidents
                .iter_mut()
                .find(|incident| incident.id == id)
            {
                tracing::info!(incident = id, reason = ?incident.reason, %note, "pool payout hold lifted");
                incident.resolution = Some(Resolution {
                    operator_note: note,
                    ..receipt.clone()
                });
            }
        }
        Ok(())
    })
}

pub(super) fn check_funding(
    ledger: &DurableLedger,
    node: &Node,
    fee_atoms: u64,
) -> Result<(), PoolError> {
    let must_hold = {
        let state = ledger
            .state
            .lock()
            .map_err(|_| PoolError::SharedStatePoisoned)?;
        if state.payout_protection.is_empty()
            || state
                .payout_protection
                .incidents
                .iter()
                .any(|i| i.reason == Reason::FundingShortfall && i.resolution.is_none())
        {
            return Ok(());
        }
        let funds = coverage(node, &state, fee_atoms)?;
        funds.assets < funds.required
    };
    if must_hold {
        ledger
            .transaction(|state| add_incident(state, node, Reason::FundingShortfall, None, None))?;
    }
    Ok(())
}

/// What `refresh_payment_states` found for one payment: its state and the
/// chain positions that bound its next lookup.
struct PaymentRefresh {
    state: PoolPayoutTransactionState,
    confirmations: u64,
    confirmed_at: Option<PayoutTransactionLocation>,
    absent_through: Option<PayoutTransactionLocation>,
}

/// Whether `location` is still on the active chain, by block identifier.
fn on_active_chain(node: &Node, location: PayoutTransactionLocation) -> bool {
    node.active_block_id_at_height(location.height) == Some(location.block_id)
}

/// The lowest height a lookup has to read, given a block at or below which
/// the transaction was not on the chain the location was recorded on: the
/// height above the block while it is active, and otherwise above the fork
/// point below it, since the active chain holds the same blocks up to there.
/// Zero, no bound, without a location or for a block the node no longer
/// holds.
fn lookup_floor(node: &Node, location: Option<PayoutTransactionLocation>) -> u64 {
    location
        .and_then(|at| node.active_ancestor_height(at.block_id))
        .map_or(0, |height| height.saturating_add(1))
}

/// Refreshes every payment's chain state. A payment whose `confirmed_at`
/// block is still active is confirmed without reading a block; the rest are
/// looked up once, each above the tip it was created at or last absent
/// through (or above the fork point below either, once a reorganization has
/// replaced it), and the result is kept in the ledger so the next refresh, or
/// a restart, reads only blocks added since. A record from before these
/// fields existed costs one unbounded sweep, after which it is bounded.
pub(super) fn refresh_payment_states(
    ledger: &DurableLedger,
    node: &mut Node,
) -> Result<(), PoolError> {
    let records: Vec<_> = ledger
        .state
        .lock()
        .map_err(|_| PoolError::SharedStatePoisoned)?
        .payout_transactions
        .iter()
        // A released payment is final at the depth the pool settles
        // confirmed payments; it is never looked up again.
        .filter(|(_, r)| r.state != PoolPayoutTransactionState::InputsSpent)
        .map(|(id, r)| (*id, r.clone()))
        .collect();
    let next_height = node.state.next_height();
    let mut located = HashMap::new();
    let mut requests = HashMap::new();
    for (id, record) in &records {
        if let Some(location) = record.confirmed_at.filter(|at| on_active_chain(node, *at)) {
            located.insert(*id, (next_height.saturating_sub(location.height), location));
            continue;
        }
        // The transaction was not on the chain through the tip it was
        // created at or last absent through, nor below the block it was
        // found in, so each bounds the lookup.
        let floor_height = lookup_floor(node, record.created_at)
            .max(lookup_floor(node, record.absent_through))
            .max(lookup_floor(node, record.confirmed_at));
        requests.insert(
            *id,
            TransactionLookup {
                floor_height,
                hint: record.confirmed_at.map(TransactionLocation::from),
            },
        );
    }
    let scanned_tip = if requests.is_empty() {
        None
    } else {
        let outcome = node.active_transaction_lookups(&requests)?;
        for (id, result) in outcome.found {
            located.insert(id, (result.confirmations, result.location.into()));
        }
        Some(PayoutTransactionLocation::from(outcome.scanned_tip))
    };
    let updates: Vec<_> = records
        .into_iter()
        .filter_map(|(id, record)| {
            let refresh = if let Some((confirmations, location)) = located.get(&id) {
                PaymentRefresh {
                    state: PoolPayoutTransactionState::Confirmed,
                    confirmations: *confirmations,
                    confirmed_at: Some(*location),
                    absent_through: None,
                }
            } else {
                let state = if node.mempool_contains_transaction(id) {
                    PoolPayoutTransactionState::Broadcast
                } else if record.state == PoolPayoutTransactionState::Abandoned {
                    PoolPayoutTransactionState::Abandoned
                } else {
                    PoolPayoutTransactionState::Prepared
                };
                PaymentRefresh {
                    state,
                    confirmations: 0,
                    confirmed_at: record.confirmed_at,
                    absent_through: scanned_tip,
                }
            };
            (refresh.state != record.state
                || refresh.confirmations != record.confirmations
                || refresh.confirmed_at != record.confirmed_at
                || refresh.absent_through != record.absent_through)
                .then_some((id, refresh))
        })
        .collect();
    let hazards = {
        let state = ledger
            .state
            .lock()
            .map_err(|_| PoolError::SharedStatePoisoned)?;
        let input_counts = reserved_input_counts(&state);
        let mut waiting = HashSet::new();
        state
            .payout_transactions
            .iter()
            .filter_map(|(id, record)| {
                let status = updates
                    .iter()
                    .find(|(updated, _)| updated == id)
                    .map_or(record.state, |(_, refresh)| refresh.state);
                let reason = if status == PoolPayoutTransactionState::Abandoned {
                    Reason::LegacyPaymentUncertain
                } else if status == PoolPayoutTransactionState::InputsSpent {
                    // Checked by block identifier only: no block is read.
                    if record
                        .spent_input
                        .is_none_or(|spent| on_active_chain(node, spent.spent_at))
                    {
                        return None;
                    }
                    Reason::ReleasedSpendReorganized
                } else if matches!(
                    status,
                    PoolPayoutTransactionState::Prepared | PoolPayoutTransactionState::Broadcast
                ) {
                    let Err(error) = node.state.validate_transactions_for_next_block(
                        std::slice::from_ref(&record.transaction),
                    ) else {
                        return None;
                    };
                    // An input another signed payment of this ledger creates
                    // is not missing while that payment can still confirm.
                    if waits_for_funding_payments(node, &state, &input_counts, *id, &mut waiting) {
                        return None;
                    }
                    // Validation also rejects immature inputs and malformed
                    // transactions. That does not prove funding disappeared.
                    // Retain the exact signature and credit reservation and
                    // retry; only absent chain inputs warrant this incident.
                    let missing: Vec<_> = record
                        .transaction
                        .inputs
                        .iter()
                        .filter(|input| node.state.utxos().get(&input.previous).is_none())
                        .map(|input| {
                            format!("{}:{}", hex::encode(input.previous.txid), input.previous.index)
                        })
                        .collect();
                    if record.absent_through != scanned_tip || record.state != status {
                        tracing::warn!(
                            txid = %hex::encode(id), tip = %hex::encode(node.state.tip()),
                            next_height, error = %error, missing_inputs = ?missing,
                            "pool payout validation failed; signed transaction and reservation retained"
                        );
                    }
                    if missing.is_empty() {
                        return None;
                    }
                    Reason::MissingPayoutFunding
                } else {
                    return None;
                };
                (!state.payout_protection.incidents.iter().any(|incident| {
                    incident.reason == reason
                        && incident.payout_txid == Some(*id)
                        && incident.resolution.is_none()
                }))
                .then_some((*id, reason))
            })
            .collect::<Vec<_>>()
    };
    if !updates.is_empty() || !hazards.is_empty() {
        ledger.transaction(|state| {
            state.observed_chain_height = state
                .observed_chain_height
                .max(node.state.next_height().saturating_sub(1));
            for (id, refresh) in updates {
                let record = state.payout_transactions.get_mut(&id).unwrap();
                record.state = refresh.state;
                record.confirmations = refresh.confirmations;
                record.confirmed_at = refresh.confirmed_at;
                record.absent_through = refresh.absent_through;
            }
            for (id, reason) in hazards {
                add_incident(state, node, reason, None, Some(id))?;
            }
            Ok(())
        })?;
    }
    Ok(())
}

/// How many signatures of this ledger reserve each input.
fn reserved_input_counts(ledger: &Ledger) -> HashMap<OutPoint, usize> {
    let mut input_counts = HashMap::new();
    // Legacy abandoned records still carry live signatures and reserve inputs
    // in the wallet planner. They must also block a conflicting retry.
    for record in ledger
        .payout_transactions
        .values()
        .filter(|r| r.state.reserves_inputs())
    {
        for input in &record.transaction.inputs {
            *input_counts.entry(input.previous).or_insert(0usize) += 1;
        }
    }
    input_counts
}

/// Whether another signature of this ledger, an exchange withdrawal or a
/// mempool transaction competes for one of the payment's inputs.
fn input_conflict(
    node: &Node,
    input_counts: &HashMap<OutPoint, usize>,
    id: &[u8; 32],
    record: &PayoutTransactionRecord,
) -> bool {
    record.transaction.inputs.iter().any(|input| {
        input_counts
            .get(&input.previous)
            .is_some_and(|count| *count > 1)
            || node
                .exchange_withdrawal_reservations
                .contains_key(&input.previous)
    }) || node.mempool.iter().any(|(other_id, entry)| {
        other_id != id
            && entry.transaction.inputs.iter().any(|input| {
                record
                    .transaction
                    .inputs
                    .iter()
                    .any(|pending| pending.previous == input.previous)
            })
    })
}

/// The payments of this ledger that create the inputs of `txid` that are
/// absent from the chain, and theirs, each after the payments it spends.
/// `None` when an absent input is not an output of a payment this ledger
/// still expects to confirm.
fn funding_payments(node: &Node, ledger: &Ledger, txid: [u8; 32]) -> Option<Vec<[u8; 32]>> {
    let mut funding = Vec::new();
    let mut listed = HashSet::new();
    // Depth first without recursion: a payment and its next input to look at.
    let mut pending = vec![(txid, 0)];
    while let Some((id, next)) = pending.pop() {
        let inputs = &ledger.payout_transactions.get(&id)?.transaction.inputs;
        let absent = inputs.iter().enumerate().skip(next).find(|(_, input)| {
            node.state.utxos().get(&input.previous).is_none()
                && !listed.contains(&input.previous.txid)
        });
        let Some((index, input)) = absent else {
            if id != txid {
                listed.insert(id);
                funding.push(id);
            }
            continue;
        };
        let parent = input.previous.txid;
        // The recorded state can be one refresh behind the chain, so a
        // payment recorded as confirmed may have left it. One that is still
        // confirmed has spent its own inputs and fails the validation below.
        if !ledger
            .payout_transactions
            .get(&parent)
            .is_some_and(|source| source.state.reserves_credit())
        {
            return None;
        }
        pending.push((id, index + 1));
        pending.push((parent, 0));
    }
    Some(funding)
}

/// Whether a signed payment that does not validate alone validates in a block
/// behind the unconfirmed payments of this ledger that create its absent
/// inputs, none of which has a contested input. Its funding is not missing:
/// those payments can still confirm, and it is sent once they have.
/// `waiting` carries the payments already found to wait from one call to the
/// next within one pass over the ledger.
fn waits_for_funding_payments(
    node: &Node,
    ledger: &Ledger,
    input_counts: &HashMap<OutPoint, usize>,
    txid: [u8; 32],
    waiting: &mut HashSet<[u8; 32]>,
) -> bool {
    if waiting.contains(&txid) {
        return true;
    }
    let Some(mut funding) = funding_payments(node, ledger, txid) else {
        return false;
    };
    if funding.is_empty()
        || funding
            .iter()
            .any(|id| input_conflict(node, input_counts, id, &ledger.payout_transactions[id]))
    {
        return false;
    }
    funding.push(txid);
    let package: Vec<_> = funding
        .iter()
        .map(|id| ledger.payout_transactions[id].transaction.clone())
        .collect();
    if node
        .state
        .validate_transactions_for_next_block(&package)
        .is_err()
    {
        return false;
    }
    // Every payment of a block that validates also validates behind the
    // payments before it.
    waiting.extend(funding);
    true
}

/// [`waits_for_funding_payments`] for a payment the mempool refused because
/// an input is not on the chain yet.
pub(super) fn waits_for_funding(
    ledger: &DurableLedger,
    node: &Node,
    txid: [u8; 32],
) -> Result<bool, PoolError> {
    let state = ledger
        .state
        .lock()
        .map_err(|_| PoolError::SharedStatePoisoned)?;
    Ok(waits_for_funding_payments(
        node,
        &state,
        &reserved_input_counts(&state),
        txid,
        &mut HashSet::new(),
    ))
}

fn blocking_signed_transactions(node: &Node, ledger: &Ledger) -> Vec<[u8; 32]> {
    let input_counts = reserved_input_counts(ledger);
    let mut waiting = HashSet::new();
    ledger
        .payout_transactions
        .iter()
        .filter_map(|(id, record)| {
            if !matches!(
                record.state,
                PoolPayoutTransactionState::Prepared | PoolPayoutTransactionState::Broadcast
            ) {
                return None;
            }
            let invalid = node
                .state
                .validate_transactions_for_next_block(std::slice::from_ref(&record.transaction))
                .is_err()
                && !waits_for_funding_payments(node, ledger, &input_counts, *id, &mut waiting);
            (invalid || input_conflict(node, &input_counts, id, record)).then_some(*id)
        })
        .collect()
}

/// The missing inputs of each blocking signed payment that another
/// active-chain transaction spent, each looked up above the tip its payment
/// was created at: the input was unspent there, as the wallet selected it.
fn spent_inputs(
    node: &mut Node,
    ledger: &Ledger,
) -> Result<Vec<([u8; 32], PayoutSpentInput)>, PoolError> {
    let mut floors = HashMap::<OutPoint, u64>::new();
    let mut missing = Vec::new();
    for txid in blocking_signed_transactions(node, ledger) {
        let record = &ledger.payout_transactions[&txid];
        let floor = lookup_floor(node, record.created_at);
        for input in &record.transaction.inputs {
            if node.state.utxos().get(&input.previous).is_none() {
                let entry = floors.entry(input.previous).or_insert(floor);
                *entry = (*entry).min(floor);
                missing.push((txid, input.previous));
            }
        }
    }
    if floors.is_empty() {
        return Ok(Vec::new());
    }
    let spends = node.active_input_spends(&floors)?;
    Ok(missing
        .into_iter()
        .filter_map(|(txid, input)| {
            let (spender_txid, found) = spends.get(&input)?;
            Some((
                txid,
                PayoutSpentInput {
                    input,
                    spender_txid: *spender_txid,
                    spent_at: found.location.into(),
                    confirmations: found.confirmations,
                },
            ))
        })
        .collect())
}

/// Whether `spent` proves the payment `txid` can no longer confirm without a
/// reorganization deeper than the pool treats as possible when it archives
/// settled records.
fn releasable(ledger: &Ledger, txid: [u8; 32], spent: &PayoutSpentInput) -> bool {
    spent.spender_txid != txid
        && spent.confirmations >= POOL_LEDGER_RETIRE_CONFIRMATIONS
        && ledger
            .payout_transactions
            .get(&txid)
            .is_some_and(|record| record.state == PoolPayoutTransactionState::Prepared)
}

/// What the next automatic run would pay of each of the first `planned`
/// payouts, and why it cannot pay a balance whole. Plans the payments one
/// after the other as the run does, each without the coins of those before it.
fn plan_next_run(
    node: &Node,
    ledger: &Ledger,
    fee_atoms: u64,
    minimum_payout_atoms: Option<u64>,
    planned: &[([u8; 32], u64)],
) -> Vec<(Option<u64>, Option<String>)> {
    let Some(minimum_payout_atoms) = minimum_payout_atoms else {
        return Vec::new();
    };
    let policy = PoolPayoutPolicy {
        minimum_payout_atoms,
        fee_atoms,
    };
    let mut reserved = super::reserved_payout_inputs(ledger);
    planned
        .iter()
        .take(super::POOL_MAX_PAYOUTS_PER_TIP)
        .map(|(payout, due)| {
            let plan =
                |amount| node.plan_pool_wallet_payment(*payout, amount, fee_atoms, &reserved);
            match super::fund_payout(*due, policy, plan) {
                Ok((amount, plan)) => {
                    let coins = plan.transaction.inputs.len();
                    reserved.extend(plan.transaction.inputs.iter().map(|input| input.previous));
                    let problem = (amount < *due).then(|| {
                        format!("the balance needs more than the {coins} coins one payment may spend; the rest follows in later payments")
                    });
                    (Some(amount), problem)
                }
                Err(error) => (Some(0), Some(error.to_string())),
            }
        })
        .collect()
}

fn report(
    node: &mut Node,
    ledger: &DurableLedger,
    fee_atoms: u64,
    minimum_payout_atoms: Option<u64>,
) -> Result<PoolPayoutProtectionReport, PoolError> {
    let state = ledger
        .state
        .lock()
        .map_err(|_| PoolError::SharedStatePoisoned)?;
    let spent = spent_inputs(node, &state)?;
    let funds = coverage(node, &state, fee_atoms)?;
    let planned = match minimum_payout_atoms {
        Some(minimum) => super::payout_candidates(&state, minimum)?,
        None => Vec::new(),
    };
    let mut funding = plan_next_run(node, &state, fee_atoms, minimum_payout_atoms, &planned);
    funding.resize(planned.len(), (None, None));
    let planned_atoms = planned.iter().try_fold(0_u64, |total, (_, amount)| {
        checked_ledger_add(total, *amount, "planned payouts")
    })?;
    let planned_fees = (planned.len() as u64)
        .checked_mul(fee_atoms)
        .ok_or_else(|| PoolError::LedgerCorrupt("planned payout fees overflow".into()))?;
    Ok(PoolPayoutProtectionReport {
        planned_payout_minimum_atoms: minimum_payout_atoms.map(|value| value.to_string()),
        planned_payouts: planned
            .iter()
            .zip(funding)
            .map(|((payout, amount), (next, problem))| PlannedPayoutView {
                payout: hex::encode(payout),
                amount_atoms: amount.to_string(),
                next_payment_atoms: next.map(|atoms| atoms.to_string()),
                funding_problem: problem,
            })
            .collect(),
        planned_payout_atoms: planned_atoms.to_string(),
        planned_payout_fees_atoms: planned_fees.to_string(),
        schema: "CommonFoundry/PoolPayoutProtection/v1",
        network_id: hex::encode(node.params.network_id),
        chain_tip: hex::encode(node.state.tip()),
        height: node.state.next_height().saturating_sub(1),
        ledger_generation: state.generation,
        protection: snapshot(&state),
        mature_wallet_assets_atoms: funds.assets.to_string(),
        outstanding_credit_atoms: funds.outstanding.to_string(),
        fee_reserve_atoms: funds.fees.to_string(),
        funding_shortfall_atoms: funds.required.saturating_sub(funds.assets).to_string(),
        automatic_payout_fee_atoms: fee_atoms.to_string(),
        blocking_signed_transactions: blocking_signed_transactions(node, &state)
            .into_iter()
            .map(hex::encode)
            .collect(),
        reserved_payout_inputs: state
            .payout_transactions
            .iter()
            .filter(|(_, record)| record.state.reserves_inputs())
            .flat_map(|(txid, record)| {
                record
                    .transaction
                    .inputs
                    .iter()
                    .map(move |input| PoolPayoutInputReservation {
                        payout_txid: hex::encode(txid),
                        input_txid: hex::encode(input.previous.txid),
                        input_index: input.previous.index,
                    })
            })
            .collect(),
        spent_payout_inputs: spent
            .iter()
            .map(|(txid, spent)| PoolPayoutSpentInput {
                payout_txid: hex::encode(txid),
                input_txid: hex::encode(spent.input.txid),
                input_index: spent.input.index,
                spender_txid: hex::encode(spent.spender_txid),
                spent_height: spent.spent_at.height,
                spent_block: hex::encode(spent.spent_at.block_id),
                confirmations: spent.confirmations,
                releasable: releasable(&state, *txid, spent),
            })
            .collect(),
        legacy_abandoned_transactions_require_review: state
            .payout_transactions
            .values()
            .any(|r| r.state == PoolPayoutTransactionState::Abandoned),
    })
}

/// Preflight before opening a node, so a mistyped maintenance path cannot
/// initialize a new wallet and empty accounting ledger.
pub fn require_existing_pool_ledger(data_dir: &Path) -> Result<(), PoolError> {
    let directory = data_dir.join("pool-ledger");
    if !(0..=1).any(|slot| {
        directory
            .join(format!("{POOL_LEDGER_FILE_PREFIX}.{slot}.json"))
            .is_file()
            || directory
                .join(format!("{LEGACY_POOL_LEDGER_FILE_PREFIX}.{slot}.json"))
                .is_file()
    }) {
        return Err(PoolError::Reconciliation(
            "existing pool ledger not found".into(),
        ));
    }
    Ok(())
}

fn open_operator_ledger(
    node: &Node,
    fee_atoms: u64,
    ledger_max_bytes: usize,
) -> Result<DurableLedger, PoolError> {
    if fee_atoms == 0
        || fee_atoms < cmfd_consensus::economics::minimum_transaction_fee(node.params.network_id)
    {
        return Err(PoolError::InvalidPayoutPolicy);
    }
    super::validate_ledger_size_limit(ledger_max_bytes)?;
    require_existing_pool_ledger(&node.data_dir)?;
    DurableLedger::open_with_limit(
        Some(node.data_dir.join("pool-ledger")),
        node.params.network_id,
        node.fingerprint,
        ledger_max_bytes,
    )
}

/// Offline operator inspection: records discovered holds/status changes, but
/// never signs, submits, replaces or rebroadcasts a payment.
pub fn inspect_pool_payout_protection(
    node: &mut Node,
    fee_atoms: u64,
) -> Result<PoolPayoutProtectionReport, PoolError> {
    inspect_pool_payout_protection_with_limit(
        node,
        fee_atoms,
        DEFAULT_POOL_LEDGER_MAX_BYTES,
        DEFAULT_POOL_MINIMUM_PAYOUT_ATOMS,
        DEFAULT_POOL_BONUS_RATE_BPS,
    )
}

/// `inspect_pool_payout_protection` for a pool run with `--pool-ledger-max-bytes`,
/// `--pool-minimum-payout-atoms` and `--pool-bonus-rate-bps`; the minimum selects
/// the dry-run payouts. A pool block that reaches maturity here is distributed
/// at `bonus_rate_bps`, once, so pass the service's rate or the block earns no
/// bonus.
pub fn inspect_pool_payout_protection_with_limit(
    node: &mut Node,
    fee_atoms: u64,
    ledger_max_bytes: usize,
    minimum_payout_atoms: u64,
    bonus_rate_bps: u16,
) -> Result<PoolPayoutProtectionReport, PoolError> {
    if bonus_rate_bps > MAX_POOL_BONUS_RATE_BPS {
        return Err(PoolError::InvalidBonusRate);
    }
    let ledger = open_operator_ledger(node, fee_atoms, ledger_max_bytes)?;
    reconcile_pool_blocks_for_node(&ledger, node, true, bonus_rate_bps)?;
    refresh_payment_states(&ledger, node)?;
    check_funding(&ledger, node, fee_atoms)?;
    report(node, &ledger, fee_atoms, Some(minimum_payout_atoms))
}

/// Resolve the currently reported holds only when all credits/fees are backed
/// and existing signed payments remain valid. This never creates replacement
/// payments or erases credit/reservation history.
pub fn reconcile_pool_payout_protection(
    node: &mut Node,
    request: PoolPayoutReconciliationRequest,
) -> Result<PoolPayoutProtectionReport, PoolError> {
    reconcile_pool_payout_protection_with_limit(
        node,
        request,
        DEFAULT_POOL_LEDGER_MAX_BYTES,
        DEFAULT_POOL_BONUS_RATE_BPS,
    )
}

/// `reconcile_pool_payout_protection` for a pool run with `--pool-ledger-max-bytes`
/// and `--pool-bonus-rate-bps`; a pool block that reaches maturity here is
/// distributed at `bonus_rate_bps`, once.
pub fn reconcile_pool_payout_protection_with_limit(
    node: &mut Node,
    request: PoolPayoutReconciliationRequest,
    ledger_max_bytes: usize,
    bonus_rate_bps: u16,
) -> Result<PoolPayoutProtectionReport, PoolError> {
    if bonus_rate_bps > MAX_POOL_BONUS_RATE_BPS {
        return Err(PoolError::InvalidBonusRate);
    }
    if request.operator_note.trim().is_empty()
        || request.operator_note.len() > 256
        || request.operator_note.chars().any(char::is_control)
    {
        return Err(PoolError::Reconciliation(
            "supply a nonempty operator note of at most 256 bytes, without control characters"
                .into(),
        ));
    }
    let ledger = open_operator_ledger(node, request.fee_atoms, ledger_max_bytes)?;
    if node.state.tip() != request.expected_tip
        || ledger
            .state
            .lock()
            .map_err(|_| PoolError::SharedStatePoisoned)?
            .generation
            != request.expected_ledger_generation
    {
        return Err(PoolError::Reconciliation(
            "chain tip or ledger generation changed; inspect again".into(),
        ));
    }
    reconcile_pool_blocks_for_node(&ledger, node, true, bonus_rate_bps)?;
    refresh_payment_states(&ledger, node)?;
    check_funding(&ledger, node, request.fee_atoms)?;
    let before = report(node, &ledger, request.fee_atoms, None)?;
    if before.ledger_generation != request.expected_ledger_generation {
        return Err(PoolError::Reconciliation(
            "new accounting changes were detected; inspect again".into(),
        ));
    }
    if !before.protection.requires_reconciliation {
        return Err(PoolError::Reconciliation(
            "no unresolved payout holds".into(),
        ));
    }
    if before.legacy_abandoned_transactions_require_review {
        return Err(PoolError::Reconciliation("legacy abandoned signed payments require manual review; reservations were not released".into()));
    }
    let blocking: HashSet<[u8; 32]> = before
        .blocking_signed_transactions
        .iter()
        .map(|txid| decode_hex_32(txid))
        .collect::<Result<_, _>>()?;
    let named: HashSet<[u8; 32]> = request.release_spent_payments.iter().copied().collect();
    let mut releases = HashMap::new();
    for spent in before
        .spent_payout_inputs
        .iter()
        .filter(|spent| spent.releasable)
    {
        let txid = decode_hex_32(&spent.payout_txid)?;
        if named.contains(&txid) {
            releases.entry(txid).or_insert(PayoutSpentInput {
                input: OutPoint {
                    txid: decode_hex_32(&spent.input_txid)?,
                    index: spent.input_index,
                },
                spender_txid: decode_hex_32(&spent.spender_txid)?,
                spent_at: PayoutTransactionLocation {
                    height: spent.spent_height,
                    block_id: decode_hex_32(&spent.spent_block)?,
                },
                confirmations: spent.confirmations,
            });
        }
    }
    if let Some(txid) = named.iter().find(|txid| !releases.contains_key(*txid)) {
        return Err(PoolError::Reconciliation(format!(
            "signed payment {} is not a blocking payment with an input spent by another transaction at least {POOL_LEDGER_RETIRE_CONFIRMATIONS} blocks deep; reservations were not released",
            hex::encode(txid)
        )));
    }
    if let Some(txid) = blocking.iter().find(|txid| !named.contains(*txid)) {
        return Err(PoolError::Reconciliation(format!(
            "signed payment {} still blocks payouts; release it with --release-spent-payment only if spent_payout_inputs marks it releasable, otherwise it requires manual review; reservations were not released",
            hex::encode(txid)
        )));
    }
    ledger.transaction(|state| {
        for (txid, spent) in &releases {
            let record = state
                .payout_transactions
                .get_mut(txid)
                .ok_or_else(|| PoolError::LedgerCorrupt("released payment is missing".into()))?;
            record.state = PoolPayoutTransactionState::InputsSpent;
            record.spent_input = Some(*spent);
        }
        let funds = coverage(node, state, request.fee_atoms)?;
        if funds.assets < funds.required {
            return Err(PoolError::Reconciliation(
                "mature wallet funds do not cover all outstanding credits and fees".into(),
            ));
        }
        let resolution = Resolution {
            tip: node.state.tip(),
            height: node.state.next_height().saturating_sub(1),
            at: unix_time_seconds()?,
            prior_generation: state.generation,
            mature_assets: funds.assets,
            required_assets: funds.required,
            operator_note: request.operator_note,
        };
        for incident in &mut state.payout_protection.incidents {
            if incident.resolution.is_none() {
                incident.resolution = Some(resolution.clone());
            }
        }
        Ok(())
    })?;
    for (txid, spent) in &releases {
        tracing::info!(
            txid = %hex::encode(txid),
            input = %format!("{}:{}", hex::encode(spent.input.txid), spent.input.index),
            spender = %hex::encode(spent.spender_txid),
            spent_height = spent.spent_at.height,
            confirmations = spent.confirmations,
            "pool payout released: an input was spent on the active chain; its credit is available again"
        );
    }
    report(node, &ledger, request.fee_atoms, None)
}

pub(super) fn validate(ledger: &Ledger) -> Result<(), PoolError> {
    if ledger.payout_protection.incidents.len() > MAX_INCIDENTS {
        return Err(PoolError::LedgerCapacity);
    }
    let mut unresolved = HashSet::new();
    for (index, incident) in ledger.payout_protection.incidents.iter().enumerate() {
        let valid_reference = match incident.reason {
            Reason::RewardBackingLost => {
                incident.payout_txid.is_none()
                    && incident.block_id.is_some_and(|id| {
                        ledger.pplns_blocks.get(&id).is_some_and(|r| r.distributed)
                    })
            }
            Reason::MissingPayoutFunding
            | Reason::LegacyPaymentUncertain
            | Reason::ReleasedSpendReorganized => {
                incident.block_id.is_none()
                    && incident
                        .payout_txid
                        .is_some_and(|id| ledger.payout_transactions.contains_key(&id))
            }
            Reason::FundingShortfall => {
                incident.block_id.is_none() && incident.payout_txid.is_none()
            }
        };
        if incident.id != index as u64 + 1
            || !valid_reference
            || incident.tip == [0; 32]
            || incident.detected_at == 0
            || (incident.resolution.is_none()
                && !unresolved.insert((
                    incident.reason as u8,
                    incident.block_id,
                    incident.payout_txid,
                )))
        {
            return Err(PoolError::LedgerCorrupt(
                "invalid payout protection incident".into(),
            ));
        }
        if let Some(resolution) = &incident.resolution
            && (resolution.tip == [0; 32]
                || resolution.prior_generation >= ledger.generation
                || resolution.mature_assets < resolution.required_assets
                || resolution.operator_note.trim().is_empty()
                || resolution.operator_note.len() > 256
                || resolution.operator_note.chars().any(char::is_control))
        {
            return Err(PoolError::LedgerCorrupt(
                "invalid payout reconciliation receipt".into(),
            ));
        }
    }
    for (id, record) in &ledger.pplns_blocks {
        if record.last_backing_mature.is_some()
            && (!record.distributed
                || !ledger.payout_protection.incidents.iter().any(|incident| {
                    incident.reason == Reason::RewardBackingLost && incident.block_id == Some(*id)
                }))
        {
            return Err(PoolError::LedgerCorrupt(
                "payout backing observation lacks a distributed reward incident".into(),
            ));
        }
    }
    Ok(())
}
