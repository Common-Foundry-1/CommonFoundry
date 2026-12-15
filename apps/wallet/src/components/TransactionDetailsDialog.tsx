import { BookUser, ExternalLink, X } from "lucide-react";
import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";

import { useExplorerLink } from "../hooks/useExplorerLink";
import { useModalFocus } from "../hooks/useModalFocus";
import { useAmountMask } from "../hooks/useUiSettings";
import { CONTACT_NAME_MAX, NOTE_MAX, useWalletExtras } from "../hooks/useWalletExtras";
import { encode } from "../lib/addressCodec";
import { formatAtoms, formatTimestamp } from "../lib/amount";
import { walletAddressHrp } from "../lib/walletAddress";
import type { WalletHistoryEntry } from "../types";
import { CopyButton } from "./CopyButton";
import { TransactionIcon, isWalletMaintenance, transactionLabel, transactionStatusText } from "./TransactionList";

interface TransactionDetailsDialogProps {
  entry: WalletHistoryEntry | null;
  network: string | undefined;
  onClose: () => void;
}

export function displayAddress(network: string | undefined, hex: string): string {
  try {
    return encode(walletAddressHrp(network), hex);
  } catch {
    return hex;
  }
}

export function TransactionDetailsDialog({ entry, network, onClose }: TransactionDetailsDialogProps) {
  const dialogRef = useRef<HTMLDivElement>(null);
  const explorer = useExplorerLink();
  const extras = useWalletExtras();
  const mask = useAmountMask();
  const open = entry !== null;
  const [note, setNote] = useState("");
  const [noteState, setNoteState] = useState<string | null>(null);
  const [contactName, setContactName] = useState("");
  const [contactError, setContactError] = useState<string | null>(null);
  const [addingContact, setAddingContact] = useState(false);
  const txid = entry?.txid ?? null;
  const savedNote = txid ? extras.notes[txid] ?? "" : "";

  useEffect(() => {
    setNote(savedNote);
    setNoteState(null);
    setAddingContact(false);
    setContactName("");
    setContactError(null);
    // Reset only when another transaction opens, not when its note is saved.
  }, [txid]);

  const close = useCallback(() => onClose(), [onClose]);
  useModalFocus(open, dialogRef, close);
  if (!entry) return null;

  const value = BigInt(entry.net_amount_atoms);
  const fee = BigInt(entry.fee_burned_atoms);
  const contact = extras.contactFor(entry.counterparty);
  const counterparty = entry.counterparty ? displayAddress(network, entry.counterparty) : null;
  const maintenance = isWalletMaintenance(entry);

  const saveNote = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const failed = extras.setNote(entry.txid, note);
    setNoteState(failed ?? (note.trim() ? "Note saved on this computer." : "Note removed."));
  };

  const saveContact = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!entry.counterparty) return;
    const failed = extras.saveContact(contactName, entry.counterparty);
    setContactError(failed);
    if (!failed) setAddingContact(false);
  };

  return (
    <div className="dialog-backdrop">
      <div
        ref={dialogRef}
        className="dialog-panel dialog-panel-details"
        role="dialog"
        aria-modal="true"
        aria-labelledby="transaction-details-title"
        tabIndex={-1}
      >
        <div className="dialog-header">
          <div className="dialog-heading">
            <p className="dialog-eyebrow">Transaction details</p>
            <h2 className="dialog-title" id="transaction-details-title">{transactionLabel(entry)}</h2>
          </div>
          <button className="button-icon" type="button" onClick={onClose} aria-label="Close transaction details">
            <X aria-hidden="true" size={18} />
          </button>
        </div>

        <div className="details-amount">
          <span className={`transaction-icon ${maintenance ? "kind-consolidated kind-maintenance" : `kind-${entry.kind}`}`}>
            <TransactionIcon entry={entry} />
          </span>
          <div>
            <strong className={value < 0n ? "is-negative" : "is-positive"}>{mask(formatAtoms(value, true))} CMFD</strong>
            <span className={`transaction-status status-${entry.status}`}>{transactionStatusText(entry)}</span>
          </div>
        </div>

        <dl className="details-list">
          <div>
            <dt>Date</dt>
            <dd>{formatTimestamp(entry.timestamp)}</dd>
          </div>
          <div>
            <dt>Block</dt>
            <dd>{entry.height === null ? "Not in a block yet" : entry.height.toLocaleString("en-US")}</dd>
          </div>
          <div>
            <dt>Fee burned</dt>
            <dd>{fee > 0n ? `${mask(formatAtoms(fee))} CMFD` : entry.kind === "mined" ? "None (block reward)" : "None"}</dd>
          </div>
          {counterparty ? (
            <div className="details-block">
              <dt>{entry.kind === "received" ? "From" : "To"}{contact ? ` · ${contact.name}` : ""}</dt>
              <dd className="details-copy-line">
                <code>{counterparty}</code>
                <CopyButton text={counterparty} what="address" />
              </dd>
            </div>
          ) : null}
          <div className="details-block">
            <dt>Transaction ID</dt>
            <dd className="details-copy-line">
              <code>{entry.txid}</code>
              <CopyButton text={entry.txid} what="transaction ID" />
            </dd>
          </div>
        </dl>

        {entry.counterparty && !contact ? (
          addingContact ? (
            <form className="details-inline-form" onSubmit={saveContact} noValidate>
              <label className="form-label" htmlFor="details-contact-name">Name for this address</label>
              <div className="inline-form-row">
                <input
                  className="form-input"
                  id="details-contact-name"
                  value={contactName}
                  maxLength={CONTACT_NAME_MAX}
                  onChange={(event) => { setContactName(event.target.value); setContactError(null); }}
                  autoComplete="off"
                  autoFocus
                />
                <button className="button-primary compact" type="submit">Save</button>
                <button className="button-secondary compact" type="button" onClick={() => setAddingContact(false)}>Cancel</button>
              </div>
              {contactError ? <p className="form-error" role="alert">{contactError}</p> : null}
            </form>
          ) : (
            <button className="text-button details-add-contact" type="button" onClick={() => setAddingContact(true)}>
              <BookUser aria-hidden="true" size={15} /> Save address to address book
            </button>
          )
        ) : null}

        <form className="details-inline-form" onSubmit={saveNote} noValidate>
          <label className="form-label" htmlFor="details-note">Private note</label>
          <div className="inline-form-row">
            <input
              className="form-input"
              id="details-note"
              value={note}
              maxLength={NOTE_MAX}
              placeholder="Only kept on this computer"
              onChange={(event) => { setNote(event.target.value); setNoteState(null); }}
              autoComplete="off"
            />
            <button className="button-secondary compact" type="submit" disabled={note.trim() === savedNote}>Save note</button>
          </div>
          <p className="form-help" aria-live="polite">{noteState ?? ""}</p>
        </form>

        {explorer.error ? <p className="form-error" role="alert">{explorer.error}</p> : null}
        <div className="dialog-actions">
          <button className="button-secondary" type="button" onClick={() => explorer.open(entry.txid)}>
            <ExternalLink aria-hidden="true" size={16} /> View on block explorer
          </button>
          <button className="button-primary" type="button" onClick={onClose}>Done</button>
        </div>
      </div>
    </div>
  );
}
