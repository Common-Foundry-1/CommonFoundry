import { useEffect, useRef, useState } from "react";
import { QRCodeSVG } from "qrcode.react";

import { encode } from "../lib/addressCodec";
import { parseCmfd } from "../lib/amount";
import { buildPaymentLink, PAYMENT_TEXT_MAX } from "../lib/paymentRequest";
import { walletAddressHrp } from "../lib/walletAddress";
import type { WalletSnapshot } from "../types";

interface ReceiveDialogProps {
  open: boolean;
  wallet: Pick<WalletSnapshot, "destination" | "network" | "insecure_demo_wallet" | "warning"> | null;
  onClose: () => void;
}

type CopyTarget = "hex" | "checksummed" | "link";

function checksummedAddress(hrp: string, hex: string): string | null {
  try {
    return hex ? encode(hrp, hex) : null;
  } catch {
    return null;
  }
}

export function ReceiveDialog({ open, wallet, onClose }: ReceiveDialogProps) {
  const dialogRef = useRef<HTMLDivElement>(null);
  const [copyState, setCopyState] = useState<"idle" | "copying" | "copied" | "error">("idle");
  const [copyTarget, setCopyTarget] = useState<CopyTarget>("hex");
  const [requesting, setRequesting] = useState(false);
  const [requestAmount, setRequestAmount] = useState("");
  const [requestMessage, setRequestMessage] = useState("");

  useEffect(() => {
    if (!open) return;
    setCopyState("idle");
    setRequesting(false);
    setRequestAmount("");
    setRequestMessage("");
  }, [open]);

  useEffect(() => {
    if (!open) return;
    const previousFocus = document.activeElement instanceof HTMLElement
      ? document.activeElement
      : null;
    const frame = requestAnimationFrame(() => dialogRef.current?.focus());
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
        onClose();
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

  const address = wallet?.destination ?? "";
  const addressHrp = walletAddressHrp(wallet?.network);
  const checksummed = checksummedAddress(addressHrp, address);
  const amountText = requestAmount.trim();
  const amountAtoms = amountText ? parseCmfd(amountText) : null;
  const amountInvalid = amountText !== "" && (amountAtoms === null || amountAtoms <= 0n);
  const hasRequest = requesting && !amountInvalid && ((amountAtoms !== null && amountAtoms > 0n) || requestMessage.trim() !== "");
  const paymentLink = hasRequest
    ? buildPaymentLink(checksummed ?? address, { amount: amountText, message: requestMessage })
    : null;
  const qrValue = paymentLink ?? address;

  const copyAddress = async (target: CopyTarget) => {
    const text = target === "hex" ? address : target === "link" ? paymentLink : checksummed;
    if (!text) return;
    setCopyTarget(target);
    setCopyState("copying");
    try {
      await navigator.clipboard.writeText(text);
      setCopyState("copied");
    } catch {
      setCopyState("error");
    }
  };

  const copyLabel = (target: CopyTarget, idle: string, copied: string) => copyTarget !== target
    ? idle
    : copyState === "copying"
      ? "Copying…"
      : copyState === "copied"
        ? copied
        : idle;

  return (
    <div className="dialog-backdrop">
      <div
        ref={dialogRef}
        className="dialog-panel dialog-panel-receive"
        role="dialog"
        aria-modal="true"
        aria-labelledby="receive-dialog-title"
        aria-describedby="receive-dialog-description"
        tabIndex={-1}
      >
        <div className="dialog-header">
          <div className="dialog-heading">
            <p className="dialog-eyebrow">{wallet?.network ?? "Network"} wallet</p>
            <h2 className="dialog-title" id="receive-dialog-title">Receive CMFD</h2>
          </div>
          <button className="button-icon" type="button" onClick={onClose} aria-label="Close receive dialog">
            <span aria-hidden="true">×</span>
          </button>
        </div>

        <p className="dialog-description" id="receive-dialog-description">
          Mine or receive CMFD at this compiled-network x-only public key.
        </p>

        {address ? (
          <>
            <div className="dialog-qr" aria-label={paymentLink ? "QR code for the payment request" : "QR code for the wallet address"}>
              {requesting && amountInvalid ? <span>Correct the amount to show the QR code.</span>
                : <QRCodeSVG value={qrValue} size={216} level="M" marginSize={2} />}
            </div>
            {requesting ? (
              <div className="payment-request" role="group" aria-label="Payment request">
                <div className="payment-request-fields">
                  <div className="form-field">
                    <label className="form-label" htmlFor="request-amount">Amount <span className="form-label-optional">optional</span></label>
                    <div className="form-input-group">
                      <input
                        className="form-input form-input-amount"
                        id="request-amount"
                        value={requestAmount}
                        onChange={(event) => setRequestAmount(event.target.value)}
                        aria-invalid={amountInvalid}
                        aria-describedby={amountInvalid ? "request-amount-error" : undefined}
                        placeholder="0.00000000"
                        inputMode="decimal"
                        autoComplete="off"
                      />
                      <span className="form-input-suffix">CMFD</span>
                    </div>
                    {amountInvalid ? <p className="form-error" id="request-amount-error">Enter an amount greater than zero with no more than 8 decimals.</p> : null}
                  </div>
                  <div className="form-field">
                    <label className="form-label" htmlFor="request-message">Message for the payer <span className="form-label-optional">optional</span></label>
                    <input
                      className="form-input"
                      id="request-message"
                      value={requestMessage}
                      maxLength={PAYMENT_TEXT_MAX}
                      onChange={(event) => setRequestMessage(event.target.value)}
                      autoComplete="off"
                    />
                  </div>
                </div>
                {paymentLink ? (
                  <>
                    <output className="dialog-address payment-link" aria-label="Payment link">{paymentLink}</output>
                    <button
                      className="button-secondary button-copy"
                      type="button"
                      onClick={() => void copyAddress("link")}
                      disabled={copyState === "copying"}
                    >
                      {copyLabel("link", "Copy payment link", "Payment link copied")}
                    </button>
                    <p className="form-help dialog-address-note">
                      The QR code now holds this link. The Common Foundry desktop wallet fills in the amount and message when the link is pasted into Send.
                    </p>
                  </>
                ) : (
                  <p className="form-help dialog-address-note">Enter an amount or a message to put them in the QR code.</p>
                )}
                <button className="text-button" type="button" onClick={() => { setRequesting(false); setRequestAmount(""); setRequestMessage(""); }}>
                  Show the plain address QR code
                </button>
              </div>
            ) : (
              <button className="text-button request-toggle" type="button" onClick={() => setRequesting(true)}>
                Request a specific amount
              </button>
            )}
            <p className="dialog-address-label">Your {wallet?.network ?? "network"} address</p>
            <output className="dialog-address" aria-label="Wallet address">{address}</output>
            <button
              className="button-secondary button-copy"
              type="button"
              onClick={() => void copyAddress("hex")}
              disabled={copyState === "copying"}
            >
              {copyLabel("hex", "Copy address", "Address copied")}
            </button>
            {checksummed ? (
              <>
                <p className="dialog-address-label dialog-address-label-secondary">Checksummed address · detects typos</p>
                <output className="dialog-address" aria-label="Checksummed wallet address">{checksummed}</output>
                <button
                  className="button-secondary button-copy"
                  type="button"
                  onClick={() => void copyAddress("checksummed")}
                  disabled={copyState === "copying"}
                >
                  {copyLabel("checksummed", "Copy checksummed address", "Checksummed address copied")}
                </button>
                <p className="form-help dialog-address-note">
                  The same key as the address above. Give the hex address to services that do not accept {addressHrp}1… addresses yet.
                </p>
              </>
            ) : null}
            <p className="form-status" aria-live="polite">
              {copyState === "error" ? "Clipboard access failed. Select and copy the address manually." : ""}
            </p>
          </>
        ) : (
          <p className="form-error form-error-summary" role="alert">
            The wallet address is unavailable. Reconnect to the local node and try again.
          </p>
        )}

        {wallet?.insecure_demo_wallet ? (
          <div className="security-panel" role="alert">
            <strong className="security-title">{wallet.network} wallet</strong>
            <span className="security-copy">{wallet.warning}</span>
          </div>
        ) : wallet ? (
          <div className="wallet-context" role="note">
            <strong>{wallet.network} wallet</strong>
            <span>{wallet.warning}</span>
          </div>
        ) : null}

        <div className="dialog-actions dialog-actions-single">
          <button className="button-primary" type="button" onClick={onClose}>Done</button>
        </div>
      </div>
    </div>
  );
}
