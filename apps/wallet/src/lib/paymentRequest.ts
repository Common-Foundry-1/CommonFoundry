// Payment links: "cmfd:<address>?amount=1.5&label=Name&message=Text".
//
// The shape follows Bitcoin's BIP 21. The address is either text form the
// wallet accepts (checksummed or hex); the amount is in CMFD with at most 8
// decimals. A parameter named "req-…" is one the payer must understand, so a
// link carrying one this wallet does not know is refused, as BIP 21 asks.

import { formatAtoms, parseCmfd } from "./amount";

export const PAYMENT_LINK_SCHEME = "cmfd";
export const PAYMENT_TEXT_MAX = 120;
const LINK_MAX = 1_024;

export interface PaymentRequest {
  address: string;
  /** Normalized CMFD amount ("1.50000000"), when the link names one. */
  amount?: string;
  label?: string;
  message?: string;
}

export interface PaymentLinkError {
  error: string;
}

/** Whether the text is meant as a payment link, valid or not. */
export function looksLikePaymentLink(text: string): boolean {
  return text.trim().toLowerCase().startsWith(`${PAYMENT_LINK_SCHEME}:`);
}

function plainAmount(atoms: bigint): string {
  return formatAtoms(atoms).replace(/,/g, "");
}

/** The link a payer can scan or paste. Empty fields are left out. */
export function buildPaymentLink(address: string, request: Omit<PaymentRequest, "address"> = {}): string {
  const params: string[] = [];
  const amount = request.amount === undefined ? null : parseCmfd(request.amount);
  if (amount !== null && amount > 0n) params.push(`amount=${plainAmount(amount)}`);
  const label = request.label?.trim();
  if (label) params.push(`label=${encodeURIComponent(label)}`);
  const message = request.message?.trim();
  if (message) params.push(`message=${encodeURIComponent(message)}`);
  return `${PAYMENT_LINK_SCHEME}:${address}${params.length ? `?${params.join("&")}` : ""}`;
}

function decodeText(value: string): string | null {
  try {
    return decodeURIComponent(value.replace(/\+/g, " "));
  } catch {
    return null;
  }
}

/**
 * Reads a payment link. Returns null when the text is not a payment link at
 * all, so the caller can treat it as a plain address. The address is returned
 * as written; the caller checks it for the wallet's network.
 */
export function parsePaymentLink(text: string): PaymentRequest | PaymentLinkError | null {
  const trimmed = text.trim();
  if (!looksLikePaymentLink(trimmed)) return null;
  // A full-length label or message can use nine URL characters per UTF-16
  // code unit. Keep the decoded limit as well as a finite encoded limit.
  if (trimmed.length > LINK_MAX + 2 * PAYMENT_TEXT_MAX * 8
    || (trimmed.length > LINK_MAX && (decodeText(trimmed)?.length ?? Infinity) > LINK_MAX)) {
    return { error: "This payment link is too long." };
  }

  const body = trimmed.slice(PAYMENT_LINK_SCHEME.length + 1).replace(/^\/\//, "");
  const query = body.indexOf("?");
  const address = (query === -1 ? body : body.slice(0, query)).trim();
  if (!address) return { error: "This payment link has no address." };

  const request: PaymentRequest = { address };
  const seen = new Set<string>();
  const params = query === -1 ? [] : body.slice(query + 1).split("&").filter(Boolean);
  for (const param of params) {
    const equals = param.indexOf("=");
    const name = (equals === -1 ? param : param.slice(0, equals)).toLowerCase();
    const raw = equals === -1 ? "" : param.slice(equals + 1);
    if (seen.has(name)) return { error: `This payment link names "${name}" twice.` };
    seen.add(name);
    const value = decodeText(raw);
    if (value === null) return { error: "This payment link is not written correctly." };

    if (name === "amount") {
      const atoms = parseCmfd(value);
      if (atoms === null || atoms <= 0n) {
        return { error: "The amount in this payment link is not a CMFD amount with at most 8 decimals." };
      }
      request.amount = plainAmount(atoms);
    } else if (name === "label" || name === "message") {
      const clean = value.replace(/[\u0000-\u001f\u007f]/g, " ").trim().slice(0, PAYMENT_TEXT_MAX);
      if (clean) request[name] = clean;
    } else if (name.startsWith("req-")) {
      return { error: "This payment link asks for something this wallet cannot do. Ask for a new link." };
    }
    // Other optional parameters are ignored.
  }
  return request;
}
