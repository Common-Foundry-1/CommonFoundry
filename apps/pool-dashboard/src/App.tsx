import {
  Activity,
  Blocks,
  Check,
  ChevronDown,
  CircleAlert,
  CircleCheck,
  Copy,
  Cpu,
  ExternalLink,
  Gauge,
  Gift,
  Percent,
  Pickaxe,
  RefreshCw,
  ShieldCheck,
  Users,
  WalletCards,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { fetchPoolDashboard } from "./api";
import { addressErrorSentence, decode, hrpForNetwork } from "./lib/addressCodec";
import mark from "./assets/common-foundry-mark-display.png";
import type { DashboardDocument, PoolWorker } from "./types";

type WorkerSort =
  | "worker"
  | "reported_work_rate_fw_per_second"
  | "reported_average_work_rate_fw_per_second"
  | "accepted_shares"
  | "stale_shares"
  | "rejected_shares"
  | "low_difficulty_shares"
  | "pool_blocks"
  | "earned_atoms_last_24h"
  | "estimated_24h_earnings_atoms";
type Platform = "windows" | "linux";

const REFRESH_FALLBACK_SECONDS = 10;

/** A payout address in either form as hex, or why it cannot be read. */
function readPayoutAddress(hrp: string, text: string): { hex: string } | { error: string } {
  try {
    return { hex: decode(hrp, /^[0-9a-fA-F]{64}$/.test(text) ? text.toLowerCase() : text).hex };
  } catch (error) {
    return { error: addressErrorSentence(error) };
  }
}
const ATOMS_PER_CMFD = 100_000_000;
const COINBASE_MATURITY = 100;

function formatCount(value: number) {
  return new Intl.NumberFormat("en-US").format(value);
}

function formatAtoms(value: number) {
  const amount = value / ATOMS_PER_CMFD;
  return `${new Intl.NumberFormat("en-US", {
    minimumFractionDigits: amount < 1 && value > 0 ? 4 : 2,
    maximumFractionDigits: 8,
  }).format(amount)} CMFD`;
}

function formatWorkRate(value: number) {
  if (value <= 0) return "—";
  return `${new Intl.NumberFormat("en-US", { maximumFractionDigits: 2 }).format(value)} FW/s`;
}

function shortHex(value: string, lead = 10, tail = 8) {
  if (value.length <= lead + tail + 1) return value;
  return `${value.slice(0, lead)}…${value.slice(-tail)}`;
}

function leadingZeroBits(targetHex: string) {
  let bits = 0;
  for (const digit of targetHex) {
    const nibble = Number.parseInt(digit, 16);
    if (Number.isNaN(nibble)) return bits;
    if (nibble === 0) {
      bits += 4;
      continue;
    }
    return bits + Math.clz32(nibble) - 28;
  }
  return bits;
}

function humanState(value: string) {
  return value.replaceAll("_", " ").replace(/\b\w/g, (letter) => letter.toUpperCase());
}

function useClipboard() {
  const [copied, setCopied] = useState("");

  const copy = useCallback(async (label: string, value: string) => {
    await navigator.clipboard.writeText(value);
    setCopied(label);
    window.setTimeout(() => setCopied(""), 1600);
  }, []);

  return { copied, copy };
}

function CopyButton({
  label,
  value,
  copied,
  onCopy,
}: {
  label: string;
  value: string;
  copied: string;
  onCopy: (label: string, value: string) => Promise<void>;
}) {
  const done = copied === label;
  return (
    <button
      className="icon-button"
      type="button"
      aria-label={`Copy ${label}`}
      title={`Copy ${label}`}
      onClick={() => void onCopy(label, value)}
    >
      {done ? <Check size={16} aria-hidden="true" /> : <Copy size={16} aria-hidden="true" />}
    </button>
  );
}

function EmptyTable({ children }: { children: string }) {
  return (
    <div className="empty-table">
      <Activity size={19} aria-hidden="true" />
      <span>{children}</span>
    </div>
  );
}

function AppSkeleton() {
  return (
    <main className="dashboard-main" aria-busy="true" aria-label="Loading pool status">
      <div className="skeleton skeleton-kicker" />
      <div className="skeleton skeleton-title" />
      <div className="skeleton skeleton-subtitle" />
      <div className="skeleton skeleton-stats" />
      <div className="content-grid">
        <div className="skeleton skeleton-table" />
        <div className="skeleton skeleton-panel" />
      </div>
    </main>
  );
}

export function App() {
  const [document, setDocument] = useState<DashboardDocument | null>(null);
  const [error, setError] = useState("");
  const [refreshing, setRefreshing] = useState(false);
  const [workerSort, setWorkerSort] = useState<WorkerSort>("accepted_shares");
  const [sortAscending, setSortAscending] = useState(false);
  const [platform, setPlatform] = useState<Platform>("windows");
  const [workerName, setWorkerName] = useState("rig-01");
  const [payoutAddress, setPayoutAddress] = useState("");
  const { copied, copy } = useClipboard();

  const latestRequest = useRef(0);
  // The newest request whose answer was used. Only older answers are dropped:
  // on a slow pool every answer arrives after the next request has started.
  const lastAnswered = useRef(0);
  const load = useCallback(async (signal?: AbortSignal) => {
    const request = ++latestRequest.current;
    setRefreshing(true);
    try {
      const next = await fetchPoolDashboard(signal);
      if (signal?.aborted || request < lastAnswered.current) return;
      lastAnswered.current = request;
      setDocument(next);
      setError("");
    } catch (loadError) {
      if (signal?.aborted || request < lastAnswered.current) return;
      if (loadError instanceof DOMException && loadError.name === "AbortError") return;
      lastAnswered.current = request;
      setError(loadError instanceof Error ? loadError.message : "Pool status is unavailable");
    } finally {
      if (request === latestRequest.current) setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    void load(controller.signal);
    return () => controller.abort();
  }, [load]);

  // Only the timer follows the snapshot's interval: the first snapshot sets
  // it, and that must not fetch again at once.
  useEffect(() => {
    const controller = new AbortController();
    const seconds = document?.refresh_interval_seconds ?? REFRESH_FALLBACK_SECONDS;
    const timer = window.setInterval(() => void load(controller.signal), seconds * 1000);
    return () => {
      controller.abort();
      window.clearInterval(timer);
    };
  }, [document?.refresh_interval_seconds, load]);

  const workers = useMemo(() => {
    if (!document) return [];
    const sorted = [...document.pool.workers];
    sorted.sort((left, right) => {
      let comparison = 0;
      if (workerSort === "worker") comparison = left.worker.localeCompare(right.worker);
      else comparison = (left[workerSort] ?? -1) - (right[workerSort] ?? -1);
      return sortAscending ? comparison : -comparison;
    });
    return sorted;
  }, [document, sortAscending, workerSort]);

  const selectSort = (key: WorkerSort) => {
    if (workerSort === key) setSortAscending((value) => !value);
    else {
      setWorkerSort(key);
      setSortAscending(key === "worker");
    }
  };

  if (!document && !error) {
    return (
      <div className="app-shell">
        <Header connected={false} refreshing={refreshing} onRefresh={() => void load()} />
        <AppSkeleton />
      </div>
    );
  }

  if (!document) {
    return (
      <div className="app-shell">
        <Header connected={false} refreshing={refreshing} onRefresh={() => void load()} />
        <main className="dashboard-main">
          <section className="load-error" role="alert">
            <CircleAlert size={24} aria-hidden="true" />
            <div>
              <h1>Pool status is temporarily unavailable</h1>
              <p>{error}</p>
            </div>
            <button className="primary-button" type="button" onClick={() => void load()}>
              <RefreshCw size={16} aria-hidden="true" /> Retry
            </button>
          </section>
        </main>
      </div>
    );
  }

  const pool = document.pool;
  const walletPackage = pool.network_short_name === "Mainnet"
    ? "Mainnet runtime package (wallet + node)"
    : `${pool.network_short_name} wallet package`;
  const ledger = pool.ledger;
  const protection = ledger.payout_protection;
  const payoutsHeld = protection?.requires_reconciliation === true;
  const heldRecipients = new Set(protection?.affected_payouts ?? []);
  const heldAccounts = ledger.payouts.filter((payout) => payout.payout_on_hold);
  const settlementStatus = payoutsHeld
    ? protection?.all_payouts_paused ? "all automatic payouts held" : "affected automatic payouts held"
    : pool.automatic_testnet_payouts ? "automatic settlement on" : "settlement paused";
  // The backend computes totals before it caps the public lists. Older
  // snapshots with every account still include per-account settled amounts.
  const confirmedPayouts = pool.confirmed_payout_atoms ?? (ledger.payouts.length < 256
    ? ledger.payouts.reduce((sum, payout) => sum + payout.confirmed_payout_atoms, 0)
    : null);
  const bonusRateBps = typeof pool.bonus_rate_bps === "number" && pool.bonus_rate_bps > 0 ? pool.bonus_rate_bps : null;
  const showBonus = bonusRateBps !== null || ledger.blocks.some((block) => (block.bonus_atoms ?? 0) > 0);
  const pin = document.certificate_sha256;
  const addressPrefix = hrpForNetwork(pool.network_short_name);
  const payout = payoutAddress ? readPayoutAddress(addressPrefix, payoutAddress) : null;
  const connectConfig = [
    `Pool URL: ${document.public_pool_url}`,
    `Certificate pin: ${pin}`,
    `Worker: ${workerName.trim() || "rig-01"}`,
    `Payout address: ${payout && "hex" in payout ? payout.hex : "PASTE_YOUR_64_CHARACTER_WALLET_ADDRESS"}`,
  ].join("\n");

  return (
    <div className="app-shell">
      <Header connected refreshing={refreshing} onRefresh={() => void load()} />
      <main className="dashboard-main">
        {error && (
          <div className="stale-banner" role="status">
            <CircleAlert size={16} aria-hidden="true" /> Live refresh failed. Showing the most recent
            pool snapshot.
          </div>
        )}

        {payoutsHeld ? (
          <section className="payout-hold-banner" role="alert" aria-label="Payout protection">
            <CircleAlert size={22} aria-hidden="true" />
            <div>
              <h2>{protection?.all_payouts_paused ? "Automatic payouts paused" : "Affected payouts on hold"}</h2>
              <p>Reward backing needs operator reconciliation. Earned credits are preserved; held payments will not be created or retried automatically. Transactions already broadcast may still confirm.</p>
              <a href="#payouts">View payout status</a>
            </div>
          </section>
        ) : null}

        <section className="hero" aria-labelledby="pool-title">
          <div>
            <p className="eyebrow">Common Foundry · {pool.network_short_name}</p>
            <h1 id="pool-title">ForgeMatrix Pool</h1>
            <p className="hero-copy">
              ProductionV4 mining with authenticated shares, PPLNS accounting, and clear payout tracking.
            </p>
          </div>
          <div className="hero-status">
            <span className="live-badge">
              <span className="live-dot" /> Live
            </span>
            <span>Height {formatCount(pool.accepted_height)}</span>
            <span title={pool.current_job_id}>Job {shortHex(pool.current_job_id, 8, 6)}</span>
            <span title={`Share target ${pool.share_target} · every worker mines at this fixed difficulty`}>Share difficulty {leadingZeroBits(pool.share_target)} bits</span>
          </div>
        </section>

        <section className="endpoint-strip" aria-label="Pool connection endpoint">
          <div className="endpoint-label">
            <ShieldCheck size={18} aria-hidden="true" /> TLS-pinned pool endpoint
          </div>
          <code>{document.public_pool_url}</code>
          <CopyButton
            label="pool URL"
            value={document.public_pool_url}
            copied={copied}
            onCopy={copy}
          />
        </section>

        <section className="stat-rail" aria-label="Pool totals">
          <Stat icon={<Users />} label="Active workers" value={formatCount(pool.active_connections)} detail={`of ${formatCount(pool.connection_capacity)} connections`} />
          <Stat icon={<Gauge />} label="Pool work rate" value={formatWorkRate(pool.reported_work_rate_fw_per_second)} detail={`${formatWorkRate(pool.reported_average_work_rate_fw_per_second)} average · miner reported`} />
          <Stat icon={<CircleCheck />} label="Accepted shares" value={formatCount(ledger.accepted_shares)} detail="durably accounted" />
          <Stat icon={<CircleAlert />} label="Stale shares" value={formatCount(ledger.stale_shares)} detail="included in rejected shares" tone={ledger.stale_shares > 0 ? "warn" : undefined} />
          <Stat icon={<CircleAlert />} label="Rejected shares" value={formatCount(ledger.rejected_shares)} detail="visible to operators" tone={ledger.rejected_shares > 0 ? "warn" : undefined} />
          <Stat icon={<WalletCards />} label="Earned · 24h" value={formatAtoms(pool.credited_atoms_last_24h)} detail="actual PPLNS credit" />
          <Stat icon={<Pickaxe />} label="Estimated · 24h" value={pool.estimated_24h_credited_atoms === null ? "Collecting data" : formatAtoms(pool.estimated_24h_credited_atoms)} detail={pool.estimated_24h_credited_atoms === null ? `${formatCount(pool.earnings_observation_seconds)}s observed · 15m minimum` : "paced from observed earnings and average work rate"} />
          <Stat icon={<Blocks />} label="Pool blocks" value={formatCount(ledger.canonical_pool_blocks)} detail={`${formatCount(ledger.orphaned_pool_blocks)} orphaned`} />
          <Stat icon={<Pickaxe />} label="Round effort" value={pool.expected_shares_per_block ? `${Math.round(((pool.round_accepted_shares ?? 0) / pool.expected_shares_per_block) * 100)}%` : "N/A"} detail={`${formatCount(pool.round_accepted_shares ?? 0)} of ${formatCount(pool.expected_shares_per_block ?? 0)} expected shares since the last pool block`} />
          <Stat
            icon={<Percent />}
            label="Operator fee"
            value={pool.operator_fee_bps === null ? "N/A" : `${(pool.operator_fee_bps / 100).toFixed(2)}%`}
            detail={`${formatAtoms(ledger.operator_fee_atoms)} from matured blocks`}
          />
          {bonusRateBps !== null ? (
            <Stat
              icon={<Gift />}
              label="Mining bonus"
              value={`+${(bonusRateBps / 100).toFixed(2)}%`}
              detail={`${formatAtoms(pool.bonus_reserve_atoms ?? 0)} reserve of ${formatAtoms(pool.bonus_funded_atoms ?? 0)} funded · ${formatAtoms(pool.bonus_credited_atoms ?? 0)} credited · sponsor ${pool.bonus_sponsor ? shortHex(pool.bonus_sponsor, 8, 6) : "—"}`}
            />
          ) : null}
          <Stat icon={<WalletCards />} label="Confirmed payouts" value={confirmedPayouts === null ? "Unavailable" : formatAtoms(confirmedPayouts)} detail={settlementStatus} tone={payoutsHeld ? "warn" : undefined} />
        </section>

        <div className="content-grid">
          <section className="data-section" id="workers" aria-labelledby="workers-title">
            <SectionHeading
              eyebrow="Live participation"
              title="Workers"
              detail={`${formatCount(pool.active_share_verifications)} verifying · ${formatCount(pool.queued_share_verifications)} queued`}
            />
            {workers.length === 0 ? (
              <EmptyTable>No workers have connected yet. Use the connection panel to start one.</EmptyTable>
            ) : (
              <div className="table-scroll">
                <table>
                  <thead>
                    <tr>
                      <SortableHead label="Worker" sortKey="worker" active={workerSort} ascending={sortAscending} onSort={selectSort} />
                      <th>Status</th>
                      <SortableHead label="Work rate" sortKey="reported_work_rate_fw_per_second" active={workerSort} ascending={sortAscending} onSort={selectSort} numeric />
                      <SortableHead label="Average" sortKey="reported_average_work_rate_fw_per_second" active={workerSort} ascending={sortAscending} onSort={selectSort} numeric />
                      <SortableHead label="Accepted" sortKey="accepted_shares" active={workerSort} ascending={sortAscending} onSort={selectSort} numeric />
                      <SortableHead label="Stale" sortKey="stale_shares" active={workerSort} ascending={sortAscending} onSort={selectSort} numeric />
                      <SortableHead label="Rejected" sortKey="rejected_shares" active={workerSort} ascending={sortAscending} onSort={selectSort} numeric />
                      <SortableHead label="Low diff" sortKey="low_difficulty_shares" active={workerSort} ascending={sortAscending} onSort={selectSort} numeric />
                      <SortableHead label="Blocks" sortKey="pool_blocks" active={workerSort} ascending={sortAscending} onSort={selectSort} numeric />
                      <SortableHead label="Earned · 24h" sortKey="earned_atoms_last_24h" active={workerSort} ascending={sortAscending} onSort={selectSort} numeric />
                      <SortableHead label="Estimated · 24h" sortKey="estimated_24h_earnings_atoms" active={workerSort} ascending={sortAscending} onSort={selectSort} numeric />
                      <th className="numeric">Credit</th>
                    </tr>
                  </thead>
                  <tbody>
                    {workers.map((worker) => (
                      <WorkerRow key={`${worker.payout}:${worker.worker}`} worker={worker} />
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          <aside className="connect-panel" id="connect" aria-labelledby="connect-title">
            <p className="eyebrow">Start mining</p>
            <h2 id="connect-title">Connect a worker</h2>
            <div className="platform-tabs" role="tablist" aria-label="Miner platform">
              {(["windows", "linux"] as Platform[]).map((value) => (
                <button
                  key={value}
                  type="button"
                  role="tab"
                  aria-selected={platform === value}
                  className={platform === value ? "is-active" : ""}
                  onClick={() => setPlatform(value)}
                >
                  {value === "windows" ? "Windows" : "Linux"}
                </button>
              ))}
            </div>
            <ol className="connect-steps">
              <li>Launch {platform === "windows" ? "START-WALLET.bat" : "./start-wallet.sh"} from the {walletPackage}.</li>
              <li>Open Mining, choose Pool mode, and paste the pool URL below.</li>
              <li>Enter a unique worker name; the wallet supplies its authenticated receive address.</li>
            </ol>
            <label>
              Pool endpoint
              <span className="copy-field">
                <code>{shortHex(document.public_pool_url, 28, 12)}</code>
                <CopyButton label="pool URL" value={document.public_pool_url} copied={copied} onCopy={copy} />
              </span>
            </label>
            <label>
              Certificate pin
              <span className="copy-field">
                <code>{shortHex(pin, 16, 12)}</code>
                <CopyButton label="certificate pin" value={pin} copied={copied} onCopy={copy} />
              </span>
            </label>
            <label>
              Worker name
              <input value={workerName} maxLength={64} onChange={(event) => setWorkerName(event.target.value)} />
            </label>
            <label>
              Payout address
              <input
                value={payoutAddress}
                maxLength={90}
                spellCheck={false}
                placeholder={`Hex or ${addressPrefix}1… wallet receive address`}
                aria-invalid={payout !== null && "error" in payout}
                aria-describedby={payout ? "payout-address-status" : undefined}
                onChange={(event) => setPayoutAddress(event.target.value.trim())}
              />
            </label>
            {payout && (
              <p id="payout-address-status" className={"error" in payout ? "connect-field-error" : "connect-note"}>
                {"error" in payout ? payout.error : `Copied as the hex key ${shortHex(payout.hex, 10, 8)}.`}
              </p>
            )}
            <button className="primary-button full-width" type="button" onClick={() => void copy("connection config", connectConfig)}>
              {copied === "connection config" ? <Check size={17} aria-hidden="true" /> : <Copy size={17} aria-hidden="true" />}
              {copied === "connection config" ? "Configuration copied" : "Copy connection details"}
            </button>
            <p className="connect-note">
              The miner verifies this exact TLS certificate pin before sending authenticated shares.
            </p>
          </aside>
        </div>

        <section className="data-section lower-section" id="blocks" aria-labelledby="blocks-title">
          <SectionHeading
            eyebrow="Canonical chain"
            title="Pool blocks"
            detail={`PPLNS window ${formatCount(pool.effective_pplns_window_shares ?? ledger.pplns_window_shares)} shares · Tip ${shortHex(pool.tip)}`}
          />
          {ledger.blocks.length === 0 ? (
            <EmptyTable>The pool has not found a block yet.</EmptyTable>
          ) : (
            <div className="table-scroll">
              <table>
                <thead><tr><th>Height</th><th>Block</th><th>State</th><th className="numeric">Confirmations</th><th className="numeric">Miner reward</th><th className="numeric">Operator fee</th><th className="numeric">PPLNS distribution</th>{showBonus ? <th className="numeric">Bonus</th> : null}</tr></thead>
                <tbody>
                  {ledger.blocks.map((block) => (
                    <tr key={block.block_id}>
                      <td className="strong-cell">{formatCount(block.height)}</td>
                      <td><code title={block.block_id}>{shortHex(block.block_id)}</code></td>
                      <td><span className={`state-badge state-${block.state}`}>{humanState(block.state)}</span></td>
                      <td className="numeric">{formatCount(block.confirmations)}</td>
                      <td className="numeric">{block.miner_reward_atoms === null ? "—" : formatAtoms(block.miner_reward_atoms)}</td>
                      <td className="numeric">
                        {block.operator_fee_atoms === null
                          ? "—"
                          : `${formatAtoms(block.operator_fee_atoms)} (${((block.operator_fee_bps ?? 0) / 100).toFixed(2)}%)`}
                      </td>
                      <td className="numeric strong-cell">
                        {block.pplns_distributed
                          ? formatAtoms(block.distributable_atoms ?? 0)
                          : block.state === "canonical"
                            ? `Maturing ${Math.min(block.confirmations, COINBASE_MATURITY)}/${COINBASE_MATURITY}`
                            : "—"}
                      </td>
                      {showBonus ? (
                        <td className="numeric">{block.bonus_atoms == null ? "—" : formatAtoms(block.bonus_atoms)}</td>
                      ) : null}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>

        <section className="data-section lower-section" id="payouts" aria-labelledby="payouts-title">
          <SectionHeading
            eyebrow="On-chain settlement"
            title="Payouts"
            detail={payoutsHeld ? "Operator reconciliation required" : pool.automatic_testnet_payouts ? `Minimum ${formatAtoms(pool.minimum_payout_atoms ?? 0)}` : "Currently paused"}
          />
          {heldAccounts.length > 0 ? (
            <div className="table-scroll">
              <table aria-label="Held payout accounts">
                <thead><tr><th>Recipient on hold</th><th className="numeric">Held unreserved credit</th><th className="numeric">Reserved payments</th>{showBonus ? <th className="numeric">Bonus</th> : null}</tr></thead>
                <tbody>{heldAccounts.map((payout) => (
                  <tr key={payout.payout}>
                    <td><code title={payout.payout}>{shortHex(payout.payout)}</code></td>
                    <td className="numeric">{formatAtoms(payout.held_payout_atoms ?? 0)}</td>
                    <td className="numeric">{formatAtoms(payout.reserved_payout_atoms - payout.confirmed_payout_atoms)}</td>
                    {showBonus ? <td className="numeric">{formatAtoms(payout.bonus_atoms ?? 0)}</td> : null}
                  </tr>
                ))}</tbody>
              </table>
            </div>
          ) : null}
          {ledger.payout_transactions.length === 0 ? (
            <EmptyTable>No payout transactions have been broadcast yet.</EmptyTable>
          ) : (
            <div className="table-scroll">
              <table>
                <thead><tr><th>Transaction</th><th>Recipient</th><th className="numeric">Amount</th><th>State</th><th className="numeric">Confirmations</th></tr></thead>
                <tbody>
                  {ledger.payout_transactions.map((payout) => (
                    <tr key={payout.txid}>
                      <td><code title={payout.txid}>{shortHex(payout.txid)}</code></td>
                      <td><code title={payout.payout}>{shortHex(payout.payout)}</code></td>
                      <td className="numeric strong-cell">{formatAtoms(payout.amount_atoms)}</td>
                      <td><span className={`state-badge state-${payout.state}`}>{humanState(payout.state)}</span>{payout.state === "prepared" && (protection?.all_payouts_paused || heldRecipients.has(payout.payout)) ? <span className="state-badge state-held">On hold</span> : null}</td>
                      <td className="numeric">{formatCount(payout.confirmations)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>

        <footer>
          <span>{pool.network_name}</span>
          <span>Proof profile {pool.proof_profile}</span>
          <span>Updated {new Date(pool.generated_at_unix_seconds * 1000).toLocaleTimeString()}</span>
          <a href="https://commonfoundry.ai" target="_blank" rel="noreferrer">
            commonfoundry.ai <ExternalLink size={13} aria-hidden="true" />
          </a>
        </footer>
      </main>
    </div>
  );
}

function Header({ connected, refreshing, onRefresh }: { connected: boolean; refreshing: boolean; onRefresh: () => void }) {
  return (
    <header className="topbar">
      <a className="brand" href="#pool-title" aria-label="Common Foundry pool overview">
        <img src={mark} alt="" />
        <span><strong>Common Foundry</strong><small>Pool</small></span>
      </a>
      <nav aria-label="Pool navigation">
        <a href="#pool-title">Overview</a>
        <a href="#workers">Workers</a>
        <a href="#blocks">Blocks</a>
        <a href="#payouts">Payouts</a>
        <a href="#connect">Connect</a>
      </nav>
      <div className="topbar-actions">
        <span className={`connection-pill ${connected ? "connected" : ""}`}>
          <span /> {connected ? "Pool online" : "Connecting"}
        </span>
        <button className="refresh-button" type="button" aria-label="Refresh pool status" onClick={onRefresh} disabled={refreshing}>
          <RefreshCw size={16} className={refreshing ? "is-spinning" : ""} aria-hidden="true" />
          <span>Refresh</span>
        </button>
      </div>
    </header>
  );
}

function Stat({ icon, label, value, detail, tone }: { icon: React.ReactElement; label: string; value: string; detail: string; tone?: "warn" }) {
  return (
    <div className={`stat${tone ? ` stat-${tone}` : ""}`}>
      <div className="stat-icon">{icon}</div>
      <div><span>{label}</span><strong>{value}</strong><small>{detail}</small></div>
    </div>
  );
}

function SectionHeading({ eyebrow, title, detail }: { eyebrow: string; title: string; detail: string }) {
  return (
    <div className="section-heading">
      <div><p className="eyebrow">{eyebrow}</p><h2>{title}</h2></div>
      <span>{detail}</span>
    </div>
  );
}

function SortableHead({ label, sortKey, active, ascending, onSort, numeric = false }: { label: string; sortKey: WorkerSort; active: WorkerSort; ascending: boolean; onSort: (key: WorkerSort) => void; numeric?: boolean }) {
  const selected = active === sortKey;
  return (
    <th className={numeric ? "numeric" : undefined} aria-sort={selected ? (ascending ? "ascending" : "descending") : "none"}>
      <button type="button" onClick={() => onSort(sortKey)}>
        {label}<ChevronDown size={13} className={selected && ascending ? "sort-up" : ""} aria-hidden="true" />
      </button>
    </th>
  );
}

function WorkerRow({ worker }: { worker: PoolWorker }) {
  return (
    <tr>
      <td><span className="worker-name"><Cpu size={15} aria-hidden="true" />{worker.worker}</span><code title={worker.payout}>{shortHex(worker.payout, 8, 6)}</code></td>
      <td><span className={`worker-status ${worker.connected ? "online" : ""}`}><span />{worker.connected ? "Online" : "Offline"}</span></td>
      <td className="numeric strong-cell" title="Current miner-reported Forge Work rate">{formatWorkRate(worker.reported_work_rate_fw_per_second)}</td>
      <td className="numeric" title="Average miner-reported Forge Work rate">{formatWorkRate(worker.reported_average_work_rate_fw_per_second)}</td>
      <td className="numeric strong-cell">{formatCount(worker.accepted_shares)}</td>
      <td className="numeric">{formatCount(worker.stale_shares)}</td>
      <td className="numeric" title={`${formatCount(worker.stale_shares)} stale · ${formatCount(worker.low_difficulty_shares)} low difficulty · ${formatCount(worker.duplicate_shares)} duplicate · ${formatCount(worker.invalid_proof_shares)} invalid proof (reasons counted since pool start)`}>{formatCount(worker.rejected_shares)}</td>
      <td className="numeric" title="Shares below the pool share target since pool start">{formatCount(worker.low_difficulty_shares)}</td>
      <td className="numeric">{formatCount(worker.pool_blocks)}</td>
      <td className="numeric strong-cell">{formatAtoms(worker.earned_atoms_last_24h)}</td>
      <td className="numeric">{worker.estimated_24h_earnings_atoms === null ? "Collecting" : formatAtoms(worker.estimated_24h_earnings_atoms)}</td>
      <td className="numeric strong-cell">{formatAtoms(worker.credited_devnet_atoms)}</td>
    </tr>
  );
}
