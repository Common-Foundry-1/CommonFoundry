import { BookUser } from "lucide-react";
import { useEffect, useRef, useState, type FormEvent } from "react";

import { sendWalletTransaction } from "../api/nodeClient";
import { useAmountMask } from "../hooks/useUiSettings";
import { CONTACT_NAME_MAX, NOTE_MAX, useWalletExtras } from "../hooks/useWalletExtras";
import { addressErrorSentence, decode, type DecodedAddress } from "../lib/addressCodec";
import { formatAtoms, parseCmfd, shortenHash } from "../lib/amount";
import { DEFAULT_TRANSACTION_FEE, MIN_TRANSACTION_FEE_ATOMS, MINIMUM_FEE_MESSAGE } from "../lib/fees";
import { parsePaymentLink } from "../lib/paymentRequest";
import { walletAddressHrp } from "../lib/walletAddress";
import type { WalletSendResult, WalletSnapshot } from "../types";
import { recentRecipients } from "./AddressBookView";
import { displayAddress } from "./TransactionDetailsDialog";

interface SendDialogProps {
  open: boolean;
  wallet: WalletSnapshot | null;
  onClose: () => void;
  onCompleted: (message: string) => void;
  onRefresh: () => Promise<void> | void;
  /** Fills the recipient when the dialog opens (an address book entry). */
  initialRecipient?: string | null;
}

interface SendErrors {
  recipient?: string;
  amount?: string;
  fee?: string;
  form?: string;
}

type SendPhase = "edit" | "review" | "complete";

const DEFAULT_FEE = DEFAULT_TRANSACTION_FEE;

/** The recipient in either address form, or why it cannot be read. */
function readRecipient(hrp: string, text: string): DecodedAddress | string {
  try {
    // Send always took hex in either case; keep that.
    return decode(hrp, /^[0-9a-fA-F]{64}$/.test(text) ? text.toLowerCase() : text);
  } catch (error) {
    return addressErrorSentence(error);
  }
}

function getErrorMessage(error: unknown): string {
  return error instanceof Error ? error.message : "The transaction could not be submitted.";
}

/** Coins in blocks the wallet has not checked yet; zero if unknown. */
function walletVerifyingAtoms(wallet: WalletSnapshot | null): bigint {
  try {
    return BigInt(wallet?.balances.verifying_atoms ?? "0");
  } catch {
    return 0n;
  }
}

function walletSpendableAtoms(wallet: WalletSnapshot | null): bigint | null {
  if (!wallet) return null;
  try {
    return BigInt(wallet.balances.spendable_atoms);
  } catch {
    return null;
  }
}

export function SendDialog({
  open,
  wallet,
  onClose,
  onCompleted,
  onRefresh,
  initialRecipient = null,
}: SendDialogProps) {
  const dialogRef = useRef<HTMLDivElement>(null);
  const extras = useWalletExtras();
  const mask = useAmountMask();
  const [phase, setPhase] = useState<SendPhase>("edit");
  const [recipient, setRecipient] = useState("");
  const [amount, setAmount] = useState("");
  const [fee, setFee] = useState(DEFAULT_FEE);
  const [note, setNote] = useState("");
  const [fromLink, setFromLink] = useState<string | null>(null);
  const [pickerOpen, setPickerOpen] = useState(false);
  const [pickerQuery, setPickerQuery] = useState("");
  const [contactName, setContactName] = useState("");
  const [contactState, setContactState] = useState<{ saved?: string; error?: string }>({});
  const [errors, setErrors] = useState<SendErrors>({});
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<WalletSendResult | null>(null);
  const submittingRef = useRef(false);
  // What the last payment link filled in. A different recipient clears
  // those values unless they have been edited since.
  const linkFill = useRef<{ amount: string; note: string } | null>(null);

  useEffect(() => {
    if (!open || submittingRef.current) return;
    setPhase("edit");
    setRecipient(initialRecipient ? displayAddress(wallet?.network, initialRecipient) : "");
    setAmount("");
    setFee(DEFAULT_FEE);
    setNote("");
    setFromLink(null);
    linkFill.current = null;
    setPickerOpen(false);
    setPickerQuery("");
    setContactName("");
    setContactState({});
    setErrors({});
    setBusy(false);
    setResult(null);
    // The wallet's network is read once, when the dialog opens.
  }, [open, initialRecipient]);

  useEffect(() => {
    if (!open) return;
    const previousFocus = document.activeElement instanceof HTMLElement
      ? document.activeElement
      : null;
    const frame = requestAnimationFrame(() => dialogRef.current?.focus());
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
        if (!submittingRef.current) onClose();
        return;
      }
      if (event.key === "Tab" && dialogRef.current) {
        const controls = Array.from(
          dialogRef.current.querySelectorAll<HTMLElement>(
            "button:not([disabled]), input:not([disabled]), [href], [tabindex]:not([tabindex='-1'])",
          ),
        );
        const first = controls[0];
        const last = controls.at(-1);
        if (!first || !last) return;
        if (event.shiftKey && (document.activeElement === first || document.activeElement === dialogRef.current)) {
          event.preventDefault();
          last.focus();
        } else if (!event.shiftKey && document.activeElement === last) {
          event.preventDefault();
          first.focus();
        }
      }
    };
    document.addEventListener("keydown", onKeyDown);
    return () => {
      cancelAnimationFrame(frame);
      document.removeEventListener("keydown", onKeyDown);
      previousFocus?.focus();
    };
  }, [open, onClose]);

  if (!open) return null;

  const amountAtoms = parseCmfd(amount);
  const feeAtoms = parseCmfd(fee);
  const totalAtoms = amountAtoms !== null && feeAtoms !== null
    ? amountAtoms + feeAtoms
    : null;
  const spendableAtoms = walletSpendableAtoms(wallet);
  const addressHrp = walletAddressHrp(wallet?.network);
  const recipientText = recipient.trim();
  const recipientAddress = readRecipient(addressHrp, recipientText);
  const recipientContact = typeof recipientAddress === "string" ? undefined : extras.contactFor(recipientAddress.hex);
  const pickerNeedle = pickerQuery.trim().toLowerCase();
  const pickerContacts = extras.contacts.filter((contact) => !pickerNeedle
    || contact.name.toLowerCase().includes(pickerNeedle)
    || displayAddress(wallet?.network, contact.address).includes(pickerNeedle));
  const pickerRecent = pickerNeedle ? [] : recentRecipients(wallet, (key) => extras.contactFor(key) !== undefined, 5);

  const forgetLinkFill = () => {
    const filled = linkFill.current;
    linkFill.current = null;
    if (!filled) return;
    setAmount((current) => (current === filled.amount ? "" : current));
    setNote((current) => (current === filled.note ? "" : current));
  };

  /** Takes a pasted payment link apart; a plain address stays as typed. */
  const changeRecipient = (text: string) => {
    const link = parsePaymentLink(text);
    if (link === null) {
      setRecipient(text);
      setFromLink(null);
      forgetLinkFill();
      setErrors((current) => ({ ...current, recipient: undefined, form: undefined }));
      return;
    }
    if ("error" in link) {
      setRecipient(text);
      setFromLink(null);
      forgetLinkFill();
      setErrors((current) => ({ ...current, recipient: link.error, form: undefined }));
      return;
    }
    setRecipient(link.address);
    const linkAmount = link.amount ?? "";
    setAmount(linkAmount);
    const payerText = [link.label, link.message].filter(Boolean).join(" · ").slice(0, NOTE_MAX);
    setNote(payerText);
    linkFill.current = { amount: linkAmount, note: payerText };
    setFromLink(link.label ? `Filled in from a payment link from ${link.label}.` : "Filled in from a payment link.");
    setErrors({});
  };

  const pickRecipient = (hex: string) => {
    setRecipient(displayAddress(wallet?.network, hex));
    setFromLink(null);
    forgetLinkFill();
    setPickerOpen(false);
    setPickerQuery("");
    setErrors((current) => ({ ...current, recipient: undefined, form: undefined }));
  };
  const closeIfIdle = () => {
    if (!submittingRef.current) onClose();
  };

  const validate = (): boolean => {
    const nextErrors: SendErrors = {};
    const parsedAmount = parseCmfd(amount);
    const parsedFee = parseCmfd(fee);
    const available = walletSpendableAtoms(wallet);

    if (!wallet || available === null) {
      nextErrors.form = "Wallet data is unavailable. Reconnect to the node and try again.";
    }
    if (typeof recipientAddress === "string") {
      nextErrors.recipient = recipientAddress;
    }
    if (parsedAmount === null || parsedAmount <= 0n) {
      nextErrors.amount = "Enter an amount greater than zero with no more than 8 decimals.";
    }
    if (parsedFee === null || parsedFee < MIN_TRANSACTION_FEE_ATOMS) {
      nextErrors.fee = MINIMUM_FEE_MESSAGE;
    }
    if (
      available !== null
      && parsedAmount !== null
      && parsedFee !== null
      && parsedAmount + parsedFee > available
    ) {
      const verifying = walletVerifyingAtoms(wallet);
      // A catching-up wallet reports its available height; its Verifying coins wait for the newest blocks.
      const catchingUp = wallet?.available_height !== null && wallet?.available_height !== undefined;
      nextErrors.form = verifying > 0n && parsedAmount + parsedFee <= available + verifying
        ? catchingUp
          ? `The amount and burned fee exceed the spendable balance. ${formatAtoms(verifying)} CMFD is Verifying. These coins can be sent once the newest blocks are checked.`
          : `The amount and burned fee exceed the spendable balance. ${formatAtoms(verifying)} CMFD is still being verified and can be sent once the blocks that hold it are checked.`
        : "The amount and burned fee exceed the spendable balance.";
    }

    setErrors(nextErrors);
    return Object.keys(nextErrors).length === 0;
  };

  const reviewTransaction = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!validate()) return;
    setErrors({});
    setPhase("review");
  };

  const submitTransaction = async () => {
    if (submittingRef.current) return;
    if (!validate() || typeof recipientAddress === "string") {
      setPhase("edit");
      return;
    }

    submittingRef.current = true;
    setBusy(true);
    setErrors({});
    try {
      const submitted = await sendWalletTransaction({
        recipient: recipientAddress.hex,
        amount: amount.trim(),
        fee: fee.trim(),
      });
      setResult(submitted);
      setPhase("complete");
      if (note.trim()) extras.setNote(submitted.txid, note);
      onCompleted(
        `Sent ${formatAtoms(submitted.amount_atoms)} CMFD; ${formatAtoms(submitted.fee_burned_atoms)} CMFD burned.`,
      );
      await Promise.resolve(onRefresh()).catch(() => undefined);
    } catch (error) {
      setErrors({ form: getErrorMessage(error) });
    } finally {
      submittingRef.current = false;
      setBusy(false);
    }
  };

  const title = phase === "edit"
    ? "Send CMFD"
    : phase === "review"
      ? "Review transaction"
      : "Transaction submitted";

  return (
    <div className="dialog-backdrop">
      <div
        ref={dialogRef}
        className="dialog-panel dialog-panel-send"
        role="dialog"
        aria-modal="true"
        aria-labelledby="send-dialog-title"
        aria-describedby="send-dialog-description"
        aria-busy={busy}
        tabIndex={-1}
      >
        <div className="dialog-header">
          <div className="dialog-heading">
            <p className="dialog-eyebrow">{wallet?.network ?? "Network"} wallet</p>
            <h2 className="dialog-title" id="send-dialog-title">{title}</h2>
          </div>
          <button className="button-icon" type="button" onClick={closeIfIdle} aria-label="Close send dialog" disabled={busy}>
            <span aria-hidden="true">×</span>
          </button>
        </div>

        {phase === "edit" && (
          <form className="form-stack" onSubmit={reviewTransaction} noValidate>
            <p className="dialog-description" id="send-dialog-description">
              Create a signed transaction using this node's compiled-network wallet.
            </p>

            <div className="form-field">
              <div className="form-label-row">
                <label className="form-label" htmlFor="send-recipient">Recipient</label>
                <button
                  className="text-button"
                  type="button"
                  onClick={() => setPickerOpen((current) => !current)}
                  aria-expanded={pickerOpen}
                  aria-controls="send-address-picker"
                >
                  <BookUser aria-hidden="true" size={14} /> Address book
                </button>
              </div>
              <input
                className="form-input form-input-mono"
                id="send-recipient"
                value={recipient}
                onChange={(event) => changeRecipient(event.target.value)}
                aria-invalid={Boolean(errors.recipient)}
                aria-describedby={errors.recipient ? "send-recipient-error" : "send-recipient-help"}
                placeholder={`${addressHrp}1… address, hex key or cmfd: payment link`}
                autoComplete="off"
                spellCheck={false}
              />
              {pickerOpen ? (
                <div className="address-picker" id="send-address-picker">
                  {extras.contacts.length > 5 ? (
                    <input
                      className="form-input compact"
                      type="search"
                      value={pickerQuery}
                      onChange={(event) => setPickerQuery(event.target.value)}
                      placeholder="Search saved addresses"
                      aria-label="Search saved addresses"
                    />
                  ) : null}
                  {pickerContacts.length === 0 && pickerRecent.length === 0 ? (
                    <p className="form-help">
                      {extras.contacts.length === 0 ? "No saved addresses yet. Save them from the Address book page or after a payment." : "No saved address matches."}
                    </p>
                  ) : null}
                  {pickerContacts.length > 0 ? (
                    <ul aria-label="Saved addresses">
                      {pickerContacts.map((contact) => (
                        <li key={contact.address}>
                          <button type="button" onClick={() => pickRecipient(contact.address)}>
                            <strong>{contact.name}</strong>
                            <code>{shortenHash(displayAddress(wallet?.network, contact.address), 12, 8)}</code>
                          </button>
                        </li>
                      ))}
                    </ul>
                  ) : null}
                  {pickerRecent.length > 0 ? (
                    <>
                      <p className="address-picker-heading">Recently paid</p>
                      <ul aria-label="Recently paid addresses">
                        {pickerRecent.map((key) => (
                          <li key={key}>
                            <button type="button" onClick={() => pickRecipient(key)}>
                              <code>{shortenHash(displayAddress(wallet?.network, key), 14, 10)}</code>
                            </button>
                          </li>
                        ))}
                      </ul>
                    </>
                  ) : null}
                </div>
              ) : null}
              {errors.recipient ? (
                <p className="form-error" id="send-recipient-error">{errors.recipient}</p>
              ) : recipientContact || fromLink ? (
                <p className="form-help recipient-match" id="send-recipient-help">
                  {[recipientContact ? `Saved as ${recipientContact.name}.` : null, fromLink].filter(Boolean).join(" ")}
                </p>
              ) : null}
            </div>

            <div className="form-field">
              <label className="form-label" htmlFor="send-amount">Amount</label>
              <div className="form-input-group">
                <input
                  className="form-input form-input-amount"
                  id="send-amount"
                  value={amount}
                  onChange={(event) => {
                    setAmount(event.target.value);
                    setErrors((current) => ({ ...current, amount: undefined, form: undefined }));
                  }}
                  aria-invalid={Boolean(errors.amount)}
                  aria-describedby={errors.amount ? "send-amount-error" : "send-available"}
                  placeholder="0.00000000"
                  inputMode="decimal"
                  autoComplete="off"
                />
                <span className="form-input-suffix">CMFD</span>
              </div>
              {errors.amount ? (
                <p className="form-error" id="send-amount-error">{errors.amount}</p>
              ) : (
                <p className="form-help" id="send-available">
                  Available: {spendableAtoms === null ? "Unavailable" : `${mask(formatAtoms(spendableAtoms))} CMFD`}
                </p>
              )}
            </div>

            <div className="form-field">
              <label className="form-label" htmlFor="send-fee">Fee to burn</label>
              <div className="form-input-group">
                <input
                  className="form-input form-input-amount"
                  id="send-fee"
                  value={fee}
                  onChange={(event) => {
                    setFee(event.target.value);
                    setErrors((current) => ({ ...current, fee: undefined, form: undefined }));
                  }}
                  aria-invalid={Boolean(errors.fee)}
                  aria-describedby={errors.fee ? "send-fee-error" : "send-fee-help"}
                  inputMode="decimal"
                  autoComplete="off"
                />
                <span className="form-input-suffix">CMFD</span>
              </div>
              {errors.fee ? (
                <p className="form-error" id="send-fee-error">{errors.fee}</p>
              ) : (
                <p className="form-help" id="send-fee-help">Minimum 0.1 CMFD. Transaction fees are permanently burned.</p>
              )}
            </div>

            <div className="form-field">
              <label className="form-label" htmlFor="send-note">Private note <span className="form-label-optional">optional</span></label>
              <input
                className="form-input"
                id="send-note"
                value={note}
                maxLength={NOTE_MAX}
                onChange={(event) => setNote(event.target.value)}
                aria-describedby="send-note-help"
                autoComplete="off"
              />
              <p className="form-help" id="send-note-help">Only kept on this computer, next to the transaction. It is not sent.</p>
            </div>

            <div className="review-summary" aria-label="Transaction preview">
              <div className="review-row">
                <span className="review-label">Recipient receives</span>
                <strong className="review-value">
                  {amountAtoms !== null && amountAtoms > 0n ? formatAtoms(amountAtoms) : "0.00000000"} CMFD
                </strong>
              </div>
              <div className="review-row">
                <span className="review-label">Fee burned</span>
                <strong className="review-value">
                  {feeAtoms !== null && feeAtoms > 0n ? formatAtoms(feeAtoms) : "0.00000000"} CMFD
                </strong>
              </div>
              <div className="review-row review-row-total">
                <span className="review-label">Total</span>
                <strong className="review-value">
                  {totalAtoms !== null && totalAtoms > 0n ? formatAtoms(totalAtoms) : "0.00000000"} CMFD
                </strong>
              </div>
            </div>

            {errors.form && <p className="form-error form-error-summary" role="alert">{errors.form}</p>}
            {wallet?.insecure_demo_wallet ? (
              <p className="security-inline" role="alert">{wallet.warning}</p>
            ) : wallet ? (
              <p className="form-help wallet-message" role="note">{wallet.warning}</p>
            ) : null}

            <div className="dialog-actions">
              <button className="button-secondary" type="button" onClick={onClose}>Cancel</button>
              <button className="button-primary" type="submit" disabled={!wallet}>Review transaction</button>
            </div>
          </form>
        )}

        {phase === "review" && (
          <div className="review-stack">
            <p className="dialog-description" id="send-dialog-description">
              Verify every detail. The fee is destroyed when the transaction is mined.
            </p>
            <div className="review-summary">
              {recipientContact ? (
                <div className="review-row">
                  <span className="review-label">Saved as</span>
                  <strong className="review-value">{recipientContact.name}</strong>
                </div>
              ) : null}
              <div className="review-row review-row-block">
                <span className="review-label">Recipient</span>
                <output className="review-value review-value-address" aria-label="Full recipient public key">
                  {typeof recipientAddress === "string" ? recipientText : recipientAddress.hex}
                </output>
              </div>
              {typeof recipientAddress !== "string" && recipientAddress.format === "bech32m" && (
                <div className="review-row review-row-block">
                  <span className="review-label">Entered as checksummed address</span>
                  <output className="review-value review-value-address" aria-label="Checksummed recipient address">
                    {recipientText.toLowerCase()}
                  </output>
                </div>
              )}
              <div className="review-row">
                <span className="review-label">Recipient receives</span>
                <strong className="review-value">{formatAtoms(amountAtoms ?? 0n)} CMFD</strong>
              </div>
              <div className="review-row">
                <span className="review-label">Fee burned</span>
                <strong className="review-value">{formatAtoms(feeAtoms ?? 0n)} CMFD</strong>
              </div>
              <div className="review-row review-row-total">
                <span className="review-label">Total</span>
                <strong className="review-value">{formatAtoms(totalAtoms ?? 0n)} CMFD</strong>
              </div>
              {note.trim() ? (
                <div className="review-row review-row-block">
                  <span className="review-label">Private note</span>
                  <span className="review-value">{note.trim()}</span>
                </div>
              ) : null}
            </div>
            {errors.form && <p className="form-error form-error-summary" role="alert">{errors.form}</p>}
            {wallet?.insecure_demo_wallet ? (
              <p className="security-inline" role="alert">{wallet.warning}</p>
            ) : wallet ? (
              <p className="form-help wallet-message" role="note">{wallet.warning}</p>
            ) : null}
            <p className="form-help" role="note">
              {wallet?.network ?? "Network"} transaction · Verify the recipient and amount before sending.
            </p>
            <div className="dialog-actions">
              <button
                className="button-secondary"
                type="button"
                onClick={() => {
                  setErrors({});
                  setPhase("edit");
                }}
                disabled={busy}
              >
                Back
              </button>
              <button className="button-primary" type="button" onClick={submitTransaction} disabled={busy}>
                {busy ? "Submitting…" : "Send transaction"}
              </button>
            </div>
          </div>
        )}

        {phase === "complete" && result && (
          <div className="review-stack">
            <p className="dialog-description" id="send-dialog-description">
              The node accepted this transaction into its local mempool.
            </p>
            <div className="review-summary">
              <div className="review-row review-row-block">
                <span className="review-label">Transaction ID</span>
                <strong className="review-value review-value-hash" title={result.txid}>
                  {shortenHash(result.txid, 12, 12)}
                </strong>
              </div>
              <div className="review-row">
                <span className="review-label">Amount sent</span>
                <strong className="review-value">{formatAtoms(result.amount_atoms)} CMFD</strong>
              </div>
              <div className="review-row">
                <span className="review-label">Fee burned</span>
                <strong className="review-value">{formatAtoms(result.fee_burned_atoms)} CMFD</strong>
              </div>
              <div className="review-row">
                <span className="review-label">Change</span>
                <strong className="review-value">{formatAtoms(result.change_atoms)} CMFD</strong>
              </div>
            </div>
            <p className="form-help" role="note">Pending confirmation: this transaction is not final until mined.</p>
            {typeof recipientAddress !== "string" && !recipientContact && recipientAddress.hex !== wallet?.destination ? (
              <form
                className="details-inline-form"
                onSubmit={(event) => {
                  event.preventDefault();
                  const failed = extras.saveContact(contactName, recipientAddress.hex);
                  setContactState(failed ? { error: failed } : { saved: contactName.trim() });
                }}
                noValidate
              >
                <label className="form-label" htmlFor="send-save-contact">Save this address as</label>
                <div className="inline-form-row">
                  <input
                    className="form-input"
                    id="send-save-contact"
                    value={contactName}
                    maxLength={CONTACT_NAME_MAX}
                    onChange={(event) => { setContactName(event.target.value); setContactState({}); }}
                    placeholder="Name"
                    autoComplete="off"
                  />
                  <button className="button-secondary compact" type="submit">Save</button>
                </div>
                {contactState.error ? <p className="form-error" role="alert">{contactState.error}</p> : null}
              </form>
            ) : recipientContact ? (
              <p className="form-help" role="status">{contactState.saved ? `Saved to the address book as ${recipientContact.name}.` : `Paid ${recipientContact.name}.`}</p>
            ) : null}
            <div className="dialog-actions dialog-actions-single">
              <button className="button-primary" type="button" onClick={onClose}>Done</button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
