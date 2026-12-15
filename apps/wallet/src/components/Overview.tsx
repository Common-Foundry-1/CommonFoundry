import {
  ArrowDownToLine,
  ArrowRight,
  ArrowUpFromLine,
  CheckCircle2,
  Database,
  RefreshCw,
  WalletCards,
} from "lucide-react";
import { useAmountMask } from "../hooks/useUiSettings";
import { formatBalanceAtoms as formatBalance, formatBytes, shortenHash, sumAtoms } from "../lib/amount";
import type { NodeStatus, WalletHistoryEntry, WalletSnapshot } from "../types";
import { TransactionList } from "./TransactionList";

interface OverviewProps {
  wallet: WalletSnapshot | null;
  status: NodeStatus | null;
  refreshing: boolean;
  onSend: () => void;
  onReceive: () => void;
  onViewTransactions: () => void;
  onViewNetwork: () => void;
  onRefresh: () => void;
  onSelectTransaction?: (entry: WalletHistoryEntry) => void;
}

export function Overview({
  wallet,
  status,
  refreshing,
  onSend,
  onReceive,
  onViewTransactions,
  onViewNetwork,
  onRefresh,
  onSelectTransaction,
}: OverviewProps) {
  const mask = useAmountMask();
  const formatBalanceAtoms = (value: string | bigint) => mask(formatBalance(value));
  const balances = wallet?.balances;
  const verifying = BigInt(balances?.verifying_atoms ?? "0");
  // A catching-up wallet reports its available height; its Verifying coins wait for the newest blocks.
  const catchingUp = wallet?.available_height !== null && wallet?.available_height !== undefined;
  const total = balances
    ? sumAtoms(balances.spendable_atoms, balances.pending_atoms, balances.immature_atoms) + verifying
    : 0n;

  return (
    <div className="overview-grid">
      <section className="balance-card">
        <div className="card-eyebrow">
          <WalletCards aria-hidden="true" size={17} />
          Wallet balance
        </div>
        <div className="total-balance">
          <span>Total balance</span>
          <strong>{wallet ? formatBalanceAtoms(total) : "—"}</strong>
          <em>CMFD</em>
        </div>
        <div className={`balance-breakdown${verifying > 0n ? " has-verifying" : ""}`}>
          <div>
            <span>Available</span>
            <strong>{balances ? formatBalanceAtoms(balances.spendable_atoms) : "—"}</strong>
          </div>
          <div>
            <span>Pending</span>
            <strong>{balances ? formatBalanceAtoms(balances.pending_atoms) : "—"}</strong>
          </div>
          <div>
            <span>Immature</span>
            <strong>{balances ? formatBalanceAtoms(balances.immature_atoms) : "—"}</strong>
          </div>
          {verifying > 0n ? (
            <div title={catchingUp
              ? "Coins in recent blocks. They can be sent once the newest blocks are checked."
              : "Coins in blocks the wallet has not checked yet. They can be sent once those blocks are checked."}>
              <span>Verifying</span>
              <strong>{formatBalanceAtoms(verifying)}</strong>
            </div>
          ) : null}
        </div>
        <div className="balance-actions">
          <button className="button-primary" type="button" onClick={onSend} disabled={!wallet}>
            <ArrowUpFromLine aria-hidden="true" size={18} />
            Send
          </button>
          <button className="button-secondary" type="button" onClick={onReceive} disabled={!wallet}>
            <ArrowDownToLine aria-hidden="true" size={18} />
            Receive
          </button>
        </div>
      </section>

      <aside className="node-rail">
        <div className="node-rail-heading">
          <div>
            <span className="health-dot" />
            <strong>Node connected</strong>
          </div>
          <button className="icon-button" type="button" onClick={onRefresh} aria-label="Refresh wallet data">
            <RefreshCw aria-hidden="true" size={16} className={refreshing ? "spin" : ""} />
          </button>
        </div>
        <p>Local node responding</p>
        <div className="node-stat-list">
          <div>
            <span>Block height</span>
            <strong>{status?.accepted_height ?? "—"}</strong>
          </div>
          <div>
            <span>Mempool</span>
            <strong>{status ? `${status.mempool_transactions} tx` : "—"}</strong>
          </div>
          <div>
            <span>Storage</span>
            <strong className={status?.storage_healthy ? "healthy" : ""}>
              {status ? (status.storage_healthy ? "Healthy" : "Faulted") : "—"}
            </strong>
          </div>
          <div>
            <span>UTXO set</span>
            <strong>{status?.utxo_count.toLocaleString() ?? "—"}</strong>
          </div>
        </div>
        <div className="node-tip">
          <Database aria-hidden="true" size={16} />
          <span>{status ? `${formatBytes(status.mempool_bytes)} in mempool` : "Waiting for node"}</span>
        </div>
        <button className="text-button" type="button" onClick={onViewNetwork}>
          View node <ArrowRight aria-hidden="true" size={15} />
        </button>
      </aside>

      <section className="activity-card">
        <div className="section-heading">
          <div>
            <span>Wallet ledger</span>
            <h2>Recent transactions</h2>
          </div>
          <button className="text-button" type="button" onClick={onViewTransactions}>
            View all <ArrowRight aria-hidden="true" size={15} />
          </button>
        </div>
        <TransactionList entries={wallet?.history ?? []} compact onSelect={onSelectTransaction} />
      </section>

      <section className="wallet-health-card">
        <div className="wallet-health-icon">
          <CheckCircle2 aria-hidden="true" size={22} />
        </div>
        <div>
          <span>Wallet hygiene</span>
          <strong>{wallet ? `${wallet.spendable_utxo_count} spendable output${wallet.spendable_utxo_count === 1 ? "" : "s"}` : "Waiting for wallet"}</strong>
          <p>Consolidate mature mining outputs from the Transactions page.</p>
        </div>
      </section>
    </div>
  );
}
