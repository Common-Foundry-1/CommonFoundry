import { ArrowDownLeft, ArrowRightLeft, ArrowUpRight, ExternalLink, Hammer, Hourglass, Wrench } from "lucide-react";
import { useExplorerLink } from "../hooks/useExplorerLink";
import { useAmountMask } from "../hooks/useUiSettings";
import { useWalletExtras } from "../hooks/useWalletExtras";
import { formatAtoms, formatTimestamp, shortenHash } from "../lib/amount";
import type { WalletHistoryEntry } from "../types";

interface TransactionListProps {
  entries: WalletHistoryEntry[];
  compact?: boolean;
  /** Opens a transaction's details; without it a row opens the block explorer. */
  onSelect?: (entry: WalletHistoryEntry) => void;
}

export function isWalletMaintenance(entry: WalletHistoryEntry) {
  return entry.kind === "sent"
    && entry.counterparty === null
    && BigInt(entry.net_amount_atoms) === -BigInt(entry.fee_burned_atoms);
}

export function transactionLabel(entry: WalletHistoryEntry) {
  if (isWalletMaintenance(entry)) return "Wallet maintenance";

  switch (entry.kind) {
    case "mined":
      return "Mined reward";
    case "sent":
      return "Sent CMFD";
    case "received":
      return "Received CMFD";
    case "consolidated":
      return "Consolidated outputs";
  }
}

export function TransactionIcon({ entry }: { entry: WalletHistoryEntry }) {
  if (isWalletMaintenance(entry)) return <Wrench aria-hidden="true" size={18} />;
  if (entry.status === "immature" || entry.status === "verifying") {
    return <Hourglass aria-hidden="true" size={18} />;
  }
  if (entry.kind === "mined") return <Hammer aria-hidden="true" size={18} />;
  if (entry.kind === "sent") return <ArrowUpRight aria-hidden="true" size={18} />;
  if (entry.kind === "received") return <ArrowDownLeft aria-hidden="true" size={18} />;
  return <ArrowRightLeft aria-hidden="true" size={18} />;
}

export function transactionStatusText(entry: WalletHistoryEntry): string {
  return entry.status === "pending"
    ? "Pending"
    : entry.status === "immature"
      ? `${entry.confirmations}/100 confirmations`
      : entry.status === "verifying"
        ? `${entry.confirmations} confirmation${entry.confirmations === 1 ? "" : "s"} · block check pending`
        : `${entry.confirmations} confirmation${entry.confirmations === 1 ? "" : "s"}`;
}

export function TransactionList({ entries, compact = false, onSelect }: TransactionListProps) {
  const explorer = useExplorerLink();
  const mask = useAmountMask();
  const extras = useWalletExtras();
  const select = (entry: WalletHistoryEntry) => (onSelect ? onSelect(entry) : explorer.open(entry.txid));
  const visible = compact ? entries.slice(0, 5) : entries;
  if (visible.length === 0) {
    return (
      <div className="empty-state">
        <ActivityMark />
        <strong>No wallet activity yet</strong>
        <p>Mined rewards and wallet payments will appear here.</p>
      </div>
    );
  }

  return (
    <div className="transaction-list">
      {explorer.error ? <p className="form-error transaction-open-error" role="alert">{explorer.error}</p> : null}
      {visible.map((entry) => {
        const value = BigInt(entry.net_amount_atoms);
        const maintenance = isWalletMaintenance(entry);
        const note = extras.notes[entry.txid];
        const contact = extras.contactFor(entry.counterparty);
        return (
          <article
            className="transaction-row"
            key={`${entry.txid}-${entry.kind}-${entry.height ?? "pending"}`}
            role="button"
            tabIndex={0}
            title={onSelect ? "Show transaction details" : "View on the block explorer"}
            onClick={() => select(entry)}
            onKeyDown={(event) => {
              if (event.key !== "Enter" && event.key !== " ") return;
              event.preventDefault();
              select(entry);
            }}
          >
            <span
              className={`transaction-icon ${maintenance ? "kind-consolidated kind-maintenance" : `kind-${entry.kind}`}`}
              data-transaction-kind={maintenance ? "maintenance" : entry.kind}
            >
              <TransactionIcon entry={entry} />
            </span>
            <div className="transaction-main">
              <div className="transaction-title-line">
                <strong>{transactionLabel(entry)}</strong>
                <span className={`transaction-status status-${entry.status}`}>
                  {transactionStatusText(entry)}
                </span>
              </div>
              {note || contact ? (
                <span className="transaction-note">
                  {contact ? <span className="transaction-contact">{entry.kind === "received" ? "From" : "To"} {contact.name}</span> : null}
                  {contact && note ? " · " : null}
                  {note ?? null}
                </span>
              ) : null}
              <span className="transaction-meta">
                {formatTimestamp(entry.timestamp)} · {shortenHash(entry.txid, 7, 7)}
                {onSelect ? null : <ExternalLink aria-hidden="true" size={10} />}
              </span>
            </div>
            <div className="transaction-value">
              <strong className={value < 0n ? "is-negative" : "is-positive"}>
                {mask(formatAtoms(value, true))} CMFD
              </strong>
              {BigInt(entry.fee_burned_atoms) > 0n ? (
                <span>{mask(formatAtoms(entry.fee_burned_atoms))} burned</span>
              ) : (
                <span>{entry.kind === "mined" ? "Block reward" : "No fee"}</span>
              )}
            </div>
          </article>
        );
      })}
    </div>
  );
}

function ActivityMark() {
  return (
    <svg className="empty-state-mark" viewBox="0 0 48 48" aria-hidden="true">
      <path d="M12 16h24M12 24h16M12 32h10" />
    </svg>
  );
}
