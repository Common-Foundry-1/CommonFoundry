# ProductionV4 test-pool operator guide

The Common Foundry ProductionV4 pool package runs a certificate-pinned Devnet pool,
a full P2P node, persistent CUDA replay and proof workers, durable PPLNS and
payout accounting, a read-only public-statistics dashboard, and a separate
loopback-only operator console. Windows and native Linux packages use the same
protocol and ledger rules.

This is Devnet software. Credits and payouts have no monetary value.

## Host requirements

- One NVIDIA GPU supported by the ProductionV4 CUDA workers. The current
  qualification host uses an RTX 5090; operators should treat other GPUs as
  test configurations and report results.
- 64 GB system RAM recommended.
- At least 90 GB of free disk space for the authenticated 61 GB input set,
  resumable download parts, the chain, and scratch files.
- A stable broadband connection and a public numeric IPv4 or IPv6 address.
- TCP 19445 forwarded to the pool host for miners. TCP 19444 is the P2P port.
- Windows: Windows 11, WSL2, Ubuntu 22.04, and NVIDIA GPU support working inside
  WSL. The supplied Windows node starts the Linux CUDA workers through WSL.
- Linux: x86-64 Linux, Python 3, curl, an NVIDIA driver, and the CUDA 12 runtime.

The first start downloads the same signed-off ProductionV4 input manifest used
by the official miner. Downloads are resumable, use the Common Foundry download
service with the GitHub binary release as fallback, and are checked against
pinned byte lengths and SHA-256 hashes before the pool starts.

## Windows

1. Extract the ZIP to a local NTFS drive with at least 90 GB free.
2. Confirm `wsl -d Ubuntu-22.04 --exec nvidia-smi` works in a terminal.
3. Double-click `START-POOL.bat`.
4. Enter the public numeric IP miners will use and this computer's private LAN
   IP when prompted.
5. Allow inbound TCP 19444 and 19445 in Windows Firewall and forward those ports
   in the router when the host is behind NAT.

The console prints the exact `cmfd+tls://...` miner URL after generating the
pool certificate. Share that complete URL, including its certificate pin. Never
share `pool-tls/pool-key.der`.

Power users can pass named options through the launcher:

```powershell
.\START-POOL.bat -PublicNumericAddress 203.0.113.20 -PrivateBindAddress 192.168.1.20
```

The default operator fee is 3% (`300` basis points). To change it for blocks
found after the next start, pass `-OperatorFeeBps`; for example, 1.5% is:

```powershell
.\START-POOL.bat -OperatorFeeBps 150
```

`-PplnsWindowShares 0` is the default and automatically selects a rolling
window equal to one expected block of share work. An operator may instead set
an explicit window from 1 through 65,536 shares. Both values are saved after a
successful start and reused by restart and autostart controls.

The package includes local operator controls. They authenticate the saved
process identity before acting and request a graceful ledger-preserving stop;
they never force-kill a process:

```text
POOL-STATUS.bat
STOP-POOL.bat
RESTART-POOL.bat
INSTALL-POOL-AUTOSTART.bat
REMOVE-POOL-AUTOSTART.bat
```

Autostart is installed for the current Windows user and opens the pool console
visibly after that user signs in. Saved settings are reused, so no address
prompt is shown after the first successful start. Pass
`-DataDirectory D:\path\to\pool-data` to any control when using a custom data
directory.

Double-click `OPEN-OPERATOR-DASHBOARD.bat` to open the local operator console at
<http://127.0.0.1:19448>. Keep its small console window open while using the web
controls. The page can start, gracefully stop, or restart the pool, view the
latest log, and update the operator fee and PPLNS window used after the next
start. Guarded stop and restart controls require an explicit confirmation.

## Native Linux

Extract the archive on a Linux filesystem and run:

```bash
chmod +x START-POOL.sh PREPARE-V4-INPUTS.sh cmfd-node cmfd-v4-replay real_bank0_relations
./START-POOL.sh 203.0.113.20 192.168.1.20
```

The first argument is the public numeric IP and the second is the host's private
LAN IP. Omitting either value prompts for it. The optional third argument is a
custom pool data directory.

Use `CMFD_POOL_PEER=IP:19444` and `CMFD_POOL_ALLOW_PUBLIC_PEERS=1` to configure a
static public P2P peer. Other operator overrides are listed near the top of
`START-POOL.sh`.

Set `CMFD_POOL_OPERATOR_FEE_BPS` to change the 300-basis-point default and
`CMFD_POOL_PPLNS_WINDOW_SHARES` to change the window. Zero keeps the automatic
one-expected-block window. These settings apply to blocks found after the pool
starts; every discovered block permanently records the fee and window that
were active when it was found.

Linux controls use the same graceful authenticated request path:

```bash
./POOL-STATUS.sh
./STOP-POOL.sh
./RESTART-POOL.sh
```

To install or remove a current-user systemd service:

```bash
./INSTALL-POOL-SERVICE.sh
./REMOVE-POOL-SERVICE.sh
```

The service starts immediately and is enabled for future user sessions. An
administrator can run `loginctl enable-linger USERNAME` when the pool must
start at boot before that user logs in. Use `systemctl --user status
commonfoundry-production-v4-pool` and `journalctl --user -u
commonfoundry-production-v4-pool` for service diagnostics.

Run `./OPEN-OPERATOR-DASHBOARD.sh` to open the same local operator console on
Linux. Press Ctrl+C in its terminal to close only the operator console; the
pool process continues running.

## Dashboard and miner connections

The dashboard is available on the pool host at <http://127.0.0.1:19446>. It
shows pool health, chain height, workers, accepted and rejected shares, PPLNS
window size, per-block reward and fee accounting, matured operator fees,
credit, and payout status. The dashboard is deliberately loopback-only. Publish
it through an authenticated reverse proxy or tunnel if remote viewing is
needed.

Proof time matters: a chain-winning share is only worth a block if its proof
is written before another block arrives. With the encoded banks preloaded (the
default), the proof worker keeps three page-locked trace buffers, about 1.6 GiB
of locked RAM, and copies each block's traces through them instead of building
fresh pageable buffers; on an RTX 4090 that cut the time from the proof
request to a written proof from about 11.2 s to 9.4 s.
`CMFD_V4_PROOF_PINNED_TRACES=0` turns it off. `CMFD_V4_PROOF_RESIDENT_BANKS=1`
(`proof_resident_banks` in `pool.json`) also keeps the 6.4 GiB of encoded banks
on the GPU between proofs, for about 8.9 s in total; it needs that much more
VRAM, so use it on 24 GB and larger cards. The worker logs
`trace_load_and_commit_seconds` and `online_seconds` for every proof; their sum
is the proof time.

The proof worker runs on the pool process's default CUDA device unless
`--production-v4-pool-proof-gpu` names a GPU (`proof_gpu` in `pool.json`). A
proof needs about 7 GiB of free VRAM while a replay worker keeps about 6.5 GiB
resident, so on 16 GB cards the proof GPU must not also run a replay worker;
the pool logs a warning when it does. A proof-worker failure on a chain-winning
share is retried once after the worker restarts. While a share is proved, its
replay worker is free for other shares and for block work checks, and no
replay worker lock is held while the proof worker is taken. On a single-GPU
pool (and always under WSL) the proof therefore runs beside that GPU's share
replays; the extra GPU load during a proof has not been measured yet.

With `--work-engine auto` (the default) the node re-executes each new block's
work on an idle replay worker and falls back to the CPU engine. It uses a
replay worker for this only while the worker runs the release's
`cmfd-v4-replay` file: the file's SHA-256 is checked at startup and again each
time a replay worker starts. Any other replay worker still serves shares; the
pool then prints a warning and checks blocks on the CPU engine only. The
startup report's `work_checks_use_replay_workers` and the node status's
`work_rule.engines` (`cpu+gpu` or `cpu`) show which applies. Mainnet packaging
refuses a replay worker whose SHA-256 differs from the one compiled into the
node. For a block the pool finds, the replay worker that replayed it also
replays one known answer before it is released (waiting at most 2 s; a
worker that takes longer is restarted), so the node can use the pool's own
result without borrowing that worker again. A worker that gets that known
answer wrong is retired until its known answers pass again, and the block is
checked on another worker or on the CPU. The pool's CPU engine reads the
model bank from disk for each block it checks; `--work-bank resident` holds
the bank in memory instead (about 6 GiB more), if the proof worker can spare
it.

Run the release's `cmfd-v4-replay` for shares and block checks alike: one
`--production-v4-pool-replay-worker` path serves both, and the release check
applies to that file. With any other replay worker, shares still work, but
every block is checked on the CPU. On the first start the pool then hands out
no work for hours while it checks the stored blocks, and afterwards each new
block waits one CPU check (about 6 to 36 s, depending on the CPU and the bank
mode) before the pool moves its template to it, so the pool mines on the old
tip meanwhile and loses some of the blocks it finds. If a pool has to check on
the CPU, `--work-bank resident` (with at least 8 GiB of free RAM) and more
`--work-threads` shorten each check.

On the first start after an upgrade, `pool-serve` checks every block it stored
since the release checkpoint before it opens the miner port: minutes with the
release replay worker, hours on the CPU. Its progress is in
`<data-dir>/logs/cmfd-node.log.<date>` ("checking stored blocks"). Do not
restart it to hurry it; progress is kept, but every start loads the model bank
and repeats the known answers. A pool unit should carry
`RestartPreventExitStatus=3 4`: status 3 means block admission has halted and
waits for an operator (the log names the block and the next step), and status
4 means the start was refused for a reason a restart does not change (a stored
chain that conflicts with the release checkpoint or needs a resync, a
work-status store that cannot be opened, or a release file that is not the
pinned one). In both cases fix what the log names, then reset the unit's
failed state and start it.

New blocks reach a pool fastest over direct links. Give `pool-serve` static
peers (`--peer`) to the other pools' P2P listeners and to the relays
`13.140.66.6:29444`, `209.145.48.36:29444` and `107.214.187.2:29444` (public addresses also need
`--allow-public-peers`), instead of depending on the seed alone. The packaged
Linux service takes the relays from `mainnet_relays` in `pool.json`.

`work_checks_use_replay_workers` and `work_rule.engines` say which engines are
installed, not whether they are healthy. Before a pool takes miners, also
check that the startup `work_rule` line shows `"qualified": true` and
`"gpu_qualified": true` (the CPU and GPU known answers ran and passed).
`pool-serve` has no status endpoint, so watch its log afterwards: a replay
worker retired later (a wrong known answer, or a restart from a file that no
longer matches the release build) writes an error line `work engine worker
retired` with target `work_rule`. On a single-GPU pool, a block whose work does
not match can then no longer be confirmed by a second engine until the worker
is back. A `cmfd-node run` node reports the same in `/v1/status` as
`work_rule.independent_engines` and `work_rule.alarms.engine_failures`.

`pool-serve` accepts 256 simultaneous miner connections by default and at most
64 from one source address. Change them with `--pool-max-connections` (1 to
4096) and `--pool-max-connections-per-source` (1 to 256); the service
launcher reads the same values from `max_connections` and
`max_connections_per_source` in `pool.json`. The official miner opens one
connection per GPU (one `cmfd-miner pool` process per card), so with it the
total is a GPU count and the per-source limit caps the GPUs behind one
public address; a miner that drives a whole rig from one process uses one
connection per rig. The dashboard shows the configured capacity next to the
active connection count.

The operator console is separately available at <http://127.0.0.1:19448> after
running the supplied operator-dashboard launcher. It binds exclusively to
`127.0.0.1`, validates the browser host and origin, and requires an in-memory
same-origin request token for every mutation. It does not emit CORS permissions
and must not be reverse proxied or exposed to the internet. Settings writes are
atomic, preserve all other saved pool configuration, and only change future
blocks after a restart. Stop and restart always use the pool's authenticated,
ledger-preserving graceful-shutdown request; they never force-kill the pool.

Miners connect with the exact URL printed at startup. The protocol uses TLS 1.3
with an exact certificate SHA-256 pin. The standalone miner identifies its
payout with the wallet receive address configured in `START-POOL-MINING.bat`;
the wallet miner may additionally authenticate that address with its signing
key. It is a Common Foundry protocol, not Bitcoin Stratum.

ProductionV4 Devnet defaults to a seven-leading-zero-bit share target, one bit
easier than the current block target. The wallet searches server-issued jobs
with its persistent batched CUDA worker, while the pool independently performs
the authenticated GPU replay before accepting or crediting every submitted
nonce. Client results are never trusted.

## PPLNS rewards and operator fee

Every accepted share records its exact work from the server-controlled share
target. When the pool finds a block, the winning share is added in discovery
order and the last N shares are frozen for that block. The default automatic N
is the ceiling of block work divided by share work, equivalent to one expected
block of shares; mixed-difficulty windows remain fair because allocation is
weighted by exact work rather than raw share count.

The pool waits for the coinbase maturity of 100 confirmations before crediting
the block. At maturity it deducts the fee frozen with that block—3% by default—
and distributes every remaining atom across the frozen window. Integer rounding
uses deterministic largest remainders, so the operator fee plus all miner
allocations always equals the block's actual miner reward. Orphaned blocks do
not create rewards, and the durable journal prevents a restart from applying a
mature block twice.

The operator fee remains in the pool wallet as operator revenue. It is separate
from `PayoutFeeAtoms` / `CMFD_POOL_PAYOUT_FEE_ATOMS`, which is the network fee
burned by each miner payout transaction.

## Share difficulty per connection

By default every connection mines at the one share difficulty of
`--share-leading-zero-bits`. `--pool-vardiff-share-seconds S` lets the pool
set each connection's share difficulty itself, so that a connection has about
one share accepted every `S` seconds. `S` is `5` to `300`, and `30` is
recommended; `0`, the default, is off. The Linux mainnet service launcher
reads the value from the optional `vardiff_share_seconds` in `pool.json`. The
setting is meant for ProductionV4 pools with a real minimum share target; do
not combine it with `--share-leading-zero-bits 0` (`share_leading_zero_bits`
`0`).

With the setting, `--share-leading-zero-bits` is the minimum share
difficulty. A connection starts at the minimum. A worker that reconnects
under the same worker name and payout address within the share interval `S`
continues at the difficulty it had; after a longer absence, or a pool
restart, it starts at the minimum again. A connection whose shares come
faster than the aim gets a share target with 2, 4, 8, ... times the work of
the minimum, and one whose shares come slower is moved back toward the
minimum. There is a limit: a connection is never raised to a share target
worth more than 1/32 of a block's work. A connection's share target changes
only with a new block, never inside one, so a worker that returns after a
longer absence during the block it was raised in keeps that target until
the block ends. An accepted share is credited with the work of the target
it had to meet, so the same work earns the same at every difficulty.

A connection is raised only after sixteen accepted shares in a row from its
own nonce range, which is the range every released miner searches, starting
at the job's nonce origin. A raised connection may submit only nonces within
2^32 of that origin. Other nonces are answered `nonce_out_of_range`, and a
connection answered that way is at the minimum again with the next block
and needs sixteen shares in a row again before it is raised.
In rare cases (about 2 in 10^10 per raised connection per block) the search
position of a connection at the minimum difficulty falls inside another
connection's range, and its shares are answered `nonce_out_of_range` until
the next block.

While the share checker is full, each connection that was answered
`verifier_busy`, and has its sixteen shares in a row, is raised one level
per block, up to the limit. After the
checker has caught up, such a connection comes down again by up to two
levels per 16 x `S`: at 30 s that is every 8 minutes, so about 16 minutes
from four levels above the minimum.

- Keep the automatic PPLNS window (`--pool-pplns-window-shares 0`,
  `pplns_window_shares` `0`). With the setting, the automatic window of a
  block is no longer a share count worked out from one share target: it is
  the finder's share and the newest shares before it whose work adds up to
  one block of work. A window set to a fixed share count stays that many
  shares, whatever their work.
- Share checking must still keep up with shares at the minimum difficulty.
  A connection starts at the minimum, and again after a pool restart or an
  absence longer than the share interval, and is moved only with a later
  block. So after a pool restart, or when many miners connect at once, shares
  arrive at the minimum-difficulty rate.
- Share counts no longer compare workers, because a share at a higher
  difficulty stands for more work. The dashboard shows the pool's share
  difficulty as the minimum and, for each connected worker, the work of one
  share at its current difficulty (the highest among its connections). The
  round effort counts each share by its work.

To turn the setting off, set the flag to `0`, or remove
`vardiff_share_seconds` from `pool.json`, and restart the pool; every
connection is then back at the one share difficulty. The ledger format is the
same with and without the setting. Before going back to a release without the
setting (1.0.24 or earlier), first run with it off until the pool has
accepted about one block of work in shares, which is the expected share count
the dashboard shows with the round effort, so that the PPLNS window of the
next block holds only shares of the one difficulty. Also remove
`vardiff_share_seconds` from `pool.json` before starting the earlier
launcher, which refuses a file with a key it does not know.

## Bonus reserve

A sponsor (for example the Common Foundry stewardship fund) can fund a mining
bonus on a community pool. The bonus is pool-local accounting: it changes no
consensus rule and no wire message. The operator starts `pool-serve` with
`--pool-bonus-rate-bps N` (1 to 10000) and `--pool-bonus-sponsor KEY`, the
sponsor's x-only key as 64 hex characters or a `cmfd1...` address; both are
required together, and the sponsor must
differ from the pool's own block-reward destination. The service launcher reads
the same values from `bonus_rate_bps` and `bonus_sponsor` in `pool.json`.

The sponsor funds the reserve by sending CMFD from that key to the pool's
wallet key, the `block_reward_destination` printed at startup. A transaction
counts once it has at least six confirmations, when it has an input signed by
the sponsor key, no input signed by the pool wallet key, and outputs locked to
the pool wallet key that are spendable at their block's height (a time-locked
output never funds the reserve); the sum of those outputs is added to the
reserve. Each funding transaction is registered once by its txid, so
rescanning the same heights never double-counts, and the ledger keeps at most
4096 funding transactions: a transfer beyond that is logged and skipped, so
fund in a few large transfers. The pool looks for sponsor transfers 64 heights
per tick and records how far it has scanned in the ledger. When the bonus is
first enabled the scan starts at the current tip, so fund the reserve after
that start, or pass `--pool-bonus-scan-from-height H` (`bonus_scan_from_height`
in `pool.json`) with the funding block's height; that flag only applies while
the ledger has no scan mark yet. Once a mark exists the flag is ignored and
the pool logs a warning at startup when the mark is already at or above it; a
transfer below the mark is never registered. Enabling the bonus writes bonus
fields into the pool ledger, which from then on loads only with this release
or later; keep that in mind before rolling `pool-serve` back.

At maturity each miner's net PPLNS allocation (after the operator fee) earns
`floor(allocation × rate / 10000)` extra atoms from the reserve. No operator
fee is taken from the bonus. When the reserve is smaller than the total bonus
the block would earn, the remaining reserve is split across the allocations in
proportion to their bonus with deterministic largest remainders, so the sum
paid is exactly the reserve, and later blocks earn no bonus until the sponsor
tops it up. Bonus credit is ordinary credit: it adds to the miner's balance,
counts in the 24-hour earnings, and is paid by the normal payout transactions.

The reserve stays in the pool wallet, so payout protection counts those coins
as ordinary wallet assets; it does not treat the unspent reserve as a
liability. If a registered funding transaction is reorganized away, the
reserve is not reversed (a transaction mined again under the same txid is not
registered twice): the wallet simply holds fewer coins than
`bonus_reserve_atoms` says, and the loss surfaces only through the ordinary
payout funding checks, once outstanding credits exceed the mature wallet
funds, and only after payout protection has been armed by an earlier incident.
After a deep reorganization compare the reserve with the wallet balance and
ask the sponsor to fund again.

Pass the same `--pool-bonus-rate-bps` to `pool-payout-status` and
`pool-payout-reconcile`. Those offline commands distribute any pool block that
reached maturity while the pool was stopped, once; without the rate such a
block earns no bonus, and a distribution is never repeated.

The dashboard shows the bonus next to the operator fee (`bonus_rate_bps`,
`bonus_sponsor`, `bonus_reserve_atoms`, `bonus_funded_atoms` and
`bonus_credited_atoms` on the pool snapshot) with a Bonus column in the block
table (`bonus_atoms` per block). The ledger snapshot printed by
`pool-payout-status` carries the lifetime `bonus_funded_atoms`,
`bonus_credited_atoms`, the current `bonus_reserve_atoms`, the
`bonus_scanned_height`, the registered `bonus_funding` transactions and
`bonus_atoms` per payout key.

## Persistence and backups

Stop the pool before backing up `pool-data` and `pool-tls`. The TLS private key
and node wallet key are operator secrets. Restoring both directories preserves
the advertised certificate pin, pool identity, chain, credits, and payout
journal. The large `inputs` directory can be downloaded and verified again.

A payout reserved in the journal remains reserved during a temporary mempool
input conflict. Reconciliation retries that exact signed transaction after the
conflict clears; it must not release the credit and generate a replacement merely
because another unconfirmed transaction is using the same input.

The ledger keeps, for each payout, the chain tip it was created at and either
where it was found (block height and identifier) or the tip it was last
absent through, so creating a payout or restarting the pool no longer sweeps
the chain: a confirmed payout whose block is still on the active chain is
verified without reading a block, and an unconfirmed one is looked for only
in the blocks added since the last check. A reorganization does not reopen
the chain either: a kept position whose block was replaced still bounds the
lookup at the fork point, so only the blocks of the new branch are read. A
pool upgraded from an older build should expect one sweep for each payout
recorded before this build that is still unconfirmed at its first check, or
whose block is replaced before that check; it runs during the startup
reconciliation, or on the reconcile thread afterwards when the node was still
catching up with the ledger at startup. After it, those records are bounded
too.

Reconciliation after a chain tip change (pool block states, bonus funding,
payout states and new payouts) runs on its own `cmfd-pool-reconcile` thread.
The listener and share threads only note the new tip and hand out the new
job, so miner connections and share results are never blocked by a block
read or a ledger write.

The shared source now persists payout holds when an already-distributed PPLNS
reward loses mature canonical backing. Earned credits and signed-payment
reservations are preserved; affected new payments/retries pause, and a shared
funding shortfall pauses all automatic payouts. Restart or restored backing does
not clear a hold. Offline `pool-payout-status` and `pool-payout-reconcile` commands
provide exact-tip/generation and funding-checked operator recovery without
sending payments; the status report also lists the next automatic payout run
as a dry run. See [the operator procedure and storage restrictions](pool-deep-reorg-policy.md).
This source change still requires packaging/rehearsal and an authorized upgrade;
it has not changed the running RC pool.

Each start writes a timestamped log under `pool-data/logs`; the status command
prints the active log path. A clean shutdown preserves the ledger. On the next
start, authenticated inputs and saved operator settings are reused, and the
persistent workers are prepared again before miner connections open. If a host
loses power, stale process state is discarded only after its saved process ID
and start identity are shown not to be running.
