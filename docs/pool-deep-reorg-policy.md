# Pool deep-reorganization policy

Owner decision, September 22, 2026: **pause affected automatic payouts and
reconcile the shortfall**. Do not silently recover losses from future miners'
earnings.

Implementation status: implemented in the shared node/pool source, with isolated
reference-chain tests on Windows and Linux. **Not deployed to the live RC pool.**
This is internal accounting validation, not a final signed-mainnet-package or
ProductionV4 GPU qualification.

Required behavior:

1. Detect when a reward already credited/distributed to PPLNS participants loses
   its canonical, mature backing, including after restart.
2. Persist the incident and identify the affected recipients and accounting.
3. Stop new affected automatic payments and retries without releasing reservations
   in a way that permits duplicate payments. Already-broadcast transactions cannot
   be recalled from other nodes; their actual chain/mempool state must still be
   reconciled and reported accurately.
4. Preserve earned-credit history. Do not automatically debit unrelated miners or
   apply a hidden future-earnings levy.
5. Provide a controlled operator reconciliation path, backed by a fresh chain tip,
   exact ledger state and funding checks. Restart must not clear a hold by itself.
6. Test orphaning after maturity, after credit distribution and after payment,
   chain restoration, duplicate/repeated reorg events, restart persistence and
   races with payment preparation/submission.

This decision does not change the currently running RC pool's fee, ledger or
wallet. It does not approve an actual ledger adjustment or money movement.

## Implemented behavior

- A distributed PPLNS reward that becomes orphaned, unknown, or falls below
  coinbase maturity creates a durable incident for its frozen recipients.
- A hold lifts itself once the chain contradicts it: a reward block that is
  canonical and mature again, a payout confirmed `COINBASE_MATURITY` deep, an
  unchanged prepared/broadcast payout that validates again without conflicting
  pool signatures, mempool spends or exchange withdrawal reservations, or a
  funding shortfall once mature funds cover every outstanding credit. The
  pool first requires full funding coverage, exactly as a manual reconcile
  does, and records the same receipt with an "automatic:" note. Legacy
  abandoned-payment incidents still wait for an operator.
- A next-block validation error creates `missing_payout_funding` only when an
  input is absent from the current chain UTXO set. An immature input or another
  validation rejection with all inputs present retains the exact signed payment
  and its credit reservation for retry. The sweep logs the validation error,
  transaction ID, chain tip, next height and any absent outpoints on each new
  chain observation. Missing inputs can return after a reorganization; their
  absence never authorizes discarding or replacing a signature.
- A signed payment whose absent input is an output of another unconfirmed
  signed payment of the same ledger is waiting, not missing its funding, as
  long as the whole run back to the chain validates as one block and no other
  signature, mempool transaction or exchange withdrawal reservation wants an
  input of the payments it waits for. A waiting payment does not block, raises
  no `missing_payout_funding` incident and is not logged as a validation
  failure; an incident already recorded for it resolves by itself. The pool
  sends the first payment of the run unchanged, and each later one unchanged
  once the one before it is in a block. This is the state a replaced block
  leaves behind when a payout had spent the change of an earlier payout in
  that block. If a payment of the run can no longer confirm, the payments
  behind it block and are held as before.
- Reconciliation, incidents and automatic payouts wait while the node is below
  the chain height the ledger last reconciled against, as after a restart on a
  node that is still catching up. Fewer confirmations from a node that is
  merely behind are not treated as a reorganization; the pool logs the two
  heights and resumes once the node reaches the ledger's height.
- A pool block the node no longer holds is `unknown` while the chain could
  still change at its height. Once it is at or below the prune point, or six
  coinbase maturities deep, it is treated as orphaned and retires to the
  archive like any other orphan, so blocks lost with a dropped branch do not
  stay unknown forever.
- Holds stop new payments and automatic retries to those recipients. Chain and
  mempool observations still update; already-broadcast payments cannot be recalled.
- Signed payments retain their exact bytes and credit reservations if their
  inputs disappear. Held inputs are excluded from other automatic payments.
  Legacy `abandoned` signatures are held for explicit manual review, not reused
  as permission to issue a replacement. The one exception is a signed payment
  whose input another transaction spent on the active chain at least 600
  blocks deep (six coinbase maturities, the depth at which the pool archives
  settled records): an operator can release it (step 5). If the block holding
  that spend ever leaves the active chain, the recipient is held again
  (`released_spend_reorganized`) until the spend is back on the active chain.
- During incident handling, coverage includes **all** outstanding miner credits,
  pending payment fees and one configured fee per remaining unreserved account.
  Only mature, pool-owned chain UTXOs count. Inputs committed to unrelated
  mempool transactions or exchange withdrawal reservations do not count.
  Insufficient shared funding creates a pool-wide automatic payout hold.
- Unaffected recipients can continue when the pool is fully backed. A hold
  clears only when the chain contradicts it (above) or through a manual
  reconcile; a restart alone never clears one. No credit is debited, no future
  miner levy is applied, and no fee setting is changed.
- The public dashboard shows holds, unreserved held credit and reserved pending
  payments. It does not expose operator notes or offer a resume button.

## Offline operator workflow

1. Stop the pool and all node/wallet processes using its data directory. Retain
   a complete, consistent backup first. Do not enable a second instance against
   a copied old ledger; node and ledger locks prevent same-directory concurrent use.
2. Use the **same executable, network, model/verifier flags, wallet-passphrase
   file and payout fee** as the pool service. Replace its `pool-serve` subcommand
   with `pool-payout-status`; do not retain pool-serve-only flags. These commands
   are offline and do not connect peers, sign, submit or rebroadcast payments.
3. Inspect the reported network, chain tip, ledger generation, affected recipients,
   shortfall and `blocking_signed_transactions`. A local node may be behind its
   peers: synchronize normally before stopping for final inspection, and check
   the expected network tip independently. `planned_payouts` is a dry run of
   the automatic payouts at `--pool-minimum-payout-atoms` (pass the service's
   value): each recipient and balance due that is not on hold, in the order the
   pool pays them (the one paid longest ago first, then the smallest), with the
   totals in `planned_payout_atoms` and `planned_payout_fees_atoms` (one fee for
   each balance). `next_payment_atoms` is what the next run pays of each
   balance: a part when the whole needs more than the 128 coins one transaction
   may spend or more than the wallet can spend now, "0" when it has to wait,
   absent when the run does not reach it. `funding_problem` gives the reason.
   Each part burns its own payout fee. A run makes at most 16 payments, and no
   new one while the pool's unconfirmed payments would then spend more than
   1,024 coins, half of what one block may verify. Nothing is signed or sent.
   `reserved_payout_inputs` lists `payout_txid`, `input_txid` and `input_index`
   for each input the pool planner excludes, including held and legacy abandoned
   signatures. `spent_payout_inputs` lists, for each blocking signed payment,
   every input another active-chain transaction spent: `spender_txid`,
   `spent_height`, `spent_block`, `confirmations` and `releasable` (at least
   600 confirmations). A spend that is still shallow may yet be reorganized
   away; one that is deep is permanent for the pool's purposes. Finding the
   spender reads the blocks above the tip each payment was created at, so this
   report can take longer while a payment blocks. A blocking
   payment with no entry has no such proof (its inputs are unspent but
   conflicted, or their funding transaction left the chain) and stays held. A separate wallet sharing the key must exclude those outpoints
   and coordinate with the stopped pool: this offline snapshot does not lock
   inputs in another process or remain current after the pool resumes.
4. Reconcile funding and signed-payment history. A separate, explicitly authorized
   operator top-up may be needed. This command does **not** fund the wallet or
   authorize an external transfer. Sync any newly confirmed funding, stop, and
   inspect again.
5. Only after review, pass the exact inspected tip/generation to reconciliation.
   It refuses stale state, insufficient funding, invalid/conflicting signed
   payments and unresolved legacy abandoned payments. It records an operator note
   locally, resolves the existing incidents and sends nothing. A blocking
   payment marked `releasable` is accepted only when named with
   `--release-spent-payment <payout_txid>` (repeat per payment; every blocking
   payment must be named, and every named one must be releasable). It moves to
   state `inputs_spent`, keeps its signature and the spend that proves it can
   no longer confirm, reserves neither credit nor inputs, and is never looked
   up again. The recipient's credit is unchanged; the next automatic run pays
   it with a new signature.
6. Restart the usual pool service. It checks backing again before settlement;
   a subsequent reorg/shortfall creates a fresh hold.

Command skeletons (replace angle-bracket placeholders; include the service's
normal global model/verifier/wallet options before the subcommand):

```text
cmfd-node --data-dir <existing-pool-data> <runtime-options> pool-payout-status --pool-payout-fee-atoms <configured-fee-atoms> --pool-minimum-payout-atoms <configured-minimum-atoms> --pool-bonus-rate-bps <configured-bonus-rate-bps>

cmfd-node --data-dir <existing-pool-data> <runtime-options> pool-payout-reconcile --pool-payout-fee-atoms <configured-fee-atoms> --pool-bonus-rate-bps <configured-bonus-rate-bps> --expected-tip <64-hex-inspected-tip> --expected-ledger-generation <inspected-generation> --note "Reviewed funding and outstanding signed payments" --acknowledge-reconciliation

cmfd-node --data-dir <existing-pool-data> <runtime-options> pool-payout-reconcile --pool-payout-fee-atoms <configured-fee-atoms> --pool-bonus-rate-bps <configured-bonus-rate-bps> --expected-tip <64-hex-inspected-tip> --expected-ledger-generation <inspected-generation> --note "Released payments whose inputs were spent on chain" --acknowledge-reconciliation --release-spent-payment <64-hex-payout-txid> --release-spent-payment <64-hex-payout-txid>
```

Omit `--pool-bonus-rate-bps` on a pool without a bonus reserve. With one, pass
the service's rate: both commands distribute any pool block that reached
maturity while the pool was stopped, once, and a block distributed at rate
zero never receives its bonus later.

On Windows invoke the verified `cmfd-node.exe` using PowerShell's `&` when the
path is quoted. Amounts in the report are decimal **atomic-unit strings**, not
floating-point CMFD. The tool requires an existing `pool-ledger` below the
selected node data directory; a typo does not create a new wallet/empty ledger.
A pool started with `--pool-ledger-max-bytes` needs the same value on both
commands, or they refuse the oversized snapshot exactly as `pool-serve` would.
To inspect a copy of a running pool's ledger, copy
`pool-ledger-shares-v1.jsonl` first if it exists, then the two snapshot files,
then the payout guard file, or stop the pool first: a guard copied before a
newer snapshot is refused as older than or conflicting with that snapshot, and
so are shares copied after it.
Library integrations with custom ledger locations must retain that layout or
provide an equally locked operator workflow.

## Storage and recovery boundaries

Protected ledgers include `pool-ledger-payout-guard-v1.json`. The guard records a
write-ahead generation and snapshot checksum, is synchronized before snapshot
replacement, and requires an exact matching snapshot at restart. A missing/torn
latest snapshot or guard stops settlement instead of falling back to old payout
state. A persistence failure also stops further in-process accounting/payouts.
Accepted and rejected shares are appended to `pool-ledger-shares-v1.jsonl`, and
each is confirmed to its miner only once it is on disk. Blocks, payouts, holds
and sessions always write a full snapshot, and so do shares after about a
minute, after 4,096 of them, and when the pool stops. Opening the ledger applies
the shares saved after the latest snapshot. A last line cut off by a crash is
ignored, because no miner was told of its shares. A changed line, or one missing
from the middle, stops the pool from opening. A missing or shortened file cannot
be noticed and loses the shares it held, so always keep and copy it with the
snapshots.

If an older version runs on the ledger after a crash, the saved shares are lost.
The pool then refuses to open if that version wrote fewer updates than there are
saved shares; otherwise it ignores the old file without a message. To open it
after such a refusal, back up the whole directory, then move
`pool-ledger-shares-v1.jsonl` out of it. That gives up those shares.
Old valid snapshots are migrated on open without changing credit amounts.

Keep the entire stopped `pool-ledger` directory, including the guard and the
saved shares, together.
**Never delete the guard, mix snapshot generations, downgrade to an older pool
binary, or blindly restore an older ledger to bypass a hold.** Older binaries
do not enforce this protection, and after a crash they miss the saved shares, up
to about a minute of them. The guard detects interrupted/local partial
rollback, not malicious replacement of the entire directory with a coherent old
backup. Any backup restore must be reconciled against subsequent signed and
on-chain payment history before automatic settlement is enabled.

There is intentionally no force-clear, credit-forgiveness or automatic
shortfall-recovery command. If an old signed payment is invalid on the current
branch, adding money alone does not make it safe to discard: its original
inputs might return on another reorg. Only `--release-spent-payment` discards
one, and only on proof that another transaction spent an input at least 600
blocks deep on the active chain. A ledger with a released payment cannot be
opened by an older pool binary. Incidents are bounded at 4096; exceeding
that bound fails closed instead of dropping audit history.

## Evidence and remaining rollout work

Tests cover credited reward loss, funded/unfunded holds, actual paid-reward
reorgs, restart persistence, restored backing requiring explicit resume, repeated
reorgs without duplicate credit/payment, exact transaction retry, stale operator
requests, held input exclusion, legacy abandoned signatures, signed payments
waiting for earlier unconfirmed payouts of the ledger, balances paid in parts
from a wallet of small coins, payouts the wallet cannot fund, a full mempool,
more payouts than one run or one block takes, exclusive ledger
locking and corrupt/missing/torn persistence. Dashboard tests cover both scoped
and global holds, old API compatibility, and a fresh snapshot clearing the banner.

Still required before relying on this in service: package these changes, rehearse
the commands with the packaged ProductionV4 runtime and disposable wallets,
retain a consistent stopped backup, and perform an explicitly authorized pool
upgrade. Do not treat the source tests as evidence of a live rollout.
