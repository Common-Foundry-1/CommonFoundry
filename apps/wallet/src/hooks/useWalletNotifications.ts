import { useEffect, useRef } from "react";

import { formatAtoms, shortenHash } from "../lib/amount";
import type { NodeStatus, WalletHistoryEntry, WalletSnapshot } from "../types";
import type { UiSettings } from "./useUiSettings";
import type { Contact } from "./useWalletExtras";

export interface WalletNotice {
  title: string;
  body: string;
}

type Seen = Map<string, WalletHistoryEntry["status"]>;

const keyOf = (entry: WalletHistoryEntry) => `${entry.txid}:${entry.kind}`;

/**
 * What changed between two looks at the wallet history, as notices: payments
 * that arrived, own payments that were mined, and mined rewards that became
 * spendable. History seen before the first look announces nothing.
 */
export function walletNotices(
  previous: Seen,
  history: WalletHistoryEntry[],
  settings: Pick<UiSettings, "hideBalances" | "notifyReceived" | "notifySent" | "notifyMatured">,
  contactFor: (address: string | null) => Contact | undefined,
): WalletNotice[] {
  const amount = (atoms: bigint, signed = true) => (settings.hideBalances ? "" : `${formatAtoms(atoms, signed)} CMFD`);
  const who = (address: string | null) => (address ? contactFor(address)?.name ?? shortenHash(address, 8, 6) : null);
  const received: WalletHistoryEntry[] = [];
  const sent: WalletHistoryEntry[] = [];
  const matured: WalletHistoryEntry[] = [];

  for (const entry of history) {
    const before = previous.get(keyOf(entry));
    if (entry.kind === "received" && before === undefined) received.push(entry);
    if (entry.kind === "sent" && before === "pending" && entry.status !== "pending" && entry.counterparty) sent.push(entry);
    if (entry.kind === "mined" && before === "immature" && entry.status === "confirmed") matured.push(entry);
  }

  const notices: WalletNotice[] = [];
  const total = (entries: WalletHistoryEntry[]) => entries.reduce((sum, entry) => sum + BigInt(entry.net_amount_atoms), 0n);
  if (settings.notifyReceived && received.length === 1) {
    const [entry] = received;
    const from = who(entry.counterparty);
    notices.push({
      title: `Received ${amount(BigInt(entry.net_amount_atoms), false) || "CMFD"}`,
      body: `${from ? `From ${from}. ` : ""}${entry.status === "pending" ? "Waiting to be mined." : "In a block."}`,
    });
  } else if (settings.notifyReceived && received.length > 1) {
    notices.push({ title: `Received ${received.length} payments`, body: amount(total(received), false) || "Open the wallet to see them." });
  }
  if (settings.notifySent && sent.length === 1) {
    const [entry] = sent;
    notices.push({
      title: "Payment mined",
      body: `${amount(-BigInt(entry.net_amount_atoms) - BigInt(entry.fee_burned_atoms), false) || "Your payment"} to ${who(entry.counterparty)} is in a block.`,
    });
  } else if (settings.notifySent && sent.length > 1) {
    notices.push({ title: `${sent.length} payments mined`, body: "Your payments are in blocks." });
  }
  if (settings.notifyMatured && matured.length > 0) {
    notices.push({
      title: matured.length === 1 ? "Mined reward is spendable" : `${matured.length} mined rewards are spendable`,
      body: amount(total(matured), false) || "They can be sent now.",
    });
  }
  return notices;
}

/** Blocks still to download before new history counts as news; one or two arrive in normal running. */
const BEHIND_BLOCKS = 2;

/**
 * Whether the node is still downloading older blocks. History that fills in
 * then is old news, so it is remembered without a notice. Checking blocks
 * already here adds no history, and a new block being checked is not behind.
 */
export function nodeIsBehind(status: NodeStatus | null): boolean {
  if (!status) return true;
  const catchUp = status.work_rule?.wallet_catch_up;
  if (catchUp) {
    const left = catchUp.download_blocks_left
      ?? (catchUp.state === "catching_up" && catchUp.reason !== "source_tip_unknown" ? catchUp.blocks_left : null);
    if (typeof left === "number") return left > BEHIND_BLOCKS;
  }
  // No download target from the node: go by what connected peers report.
  return status.peers.some((peer) => peer.active_connections > 0
    && peer.remote_height !== null && peer.remote_height > status.accepted_height + BEHIND_BLOCKS);
}

/** Shows a notice for each change in the wallet history while the wallet runs. */
export function useWalletNotifications(
  wallet: WalletSnapshot | null,
  behind: boolean,
  settings: UiSettings,
  contactFor: (address: string | null) => Contact | undefined,
  deliver: (notice: WalletNotice) => void,
) {
  const seen = useRef<{
    destination: string; entries: Seen; height: number; scanStart?: number; scanning?: boolean; behind?: boolean;
  } | null>(null);
  const latest = useRef({ behind, settings, contactFor, deliver });
  latest.current = { behind, settings, contactFor, deliver };

  useEffect(() => {
    if (!wallet) return;
    const entries: Seen = new Map(wallet.history.map((entry) => [keyOf(entry), entry.status]));
    const previous = seen.current;
    const activeScanStart = previous?.destination === wallet.destination ? previous.scanStart : undefined;
    // Until the first poll after blocks stop downloading, follow the height:
    // scans restarted during catch-up only fill in history that is old news.
    const caughtUp = !latest.current.behind && previous?.behind === false;
    const scanStart = !wallet.history_scanning ? undefined
      : caughtUp ? activeScanStart ?? wallet.accepted_height
        : wallet.accepted_height;
    seen.current = {
      destination: wallet.destination, entries, height: wallet.accepted_height, scanStart,
      scanning: wallet.history_scanning, behind: latest.current.behind,
    };
    // The first look, another wallet, or blocks still coming in: remember what is there and say nothing.
    if (!previous || previous.destination !== wallet.destination || latest.current.behind) return;
    const { settings: current, contactFor: lookup, deliver: show } = latest.current;
    // The node can remain synced while the wallet fills in its history.
    // Keep the start height through the finishing poll so payments that
    // arrived while a long scan was running can still be announced.
    const baseline = activeScanStart ?? scanStart;
    const history = wallet.history.filter((entry) => {
      if (entry.kind !== "received" || entry.height === null) return true;
      if (baseline !== undefined) return entry.height > baseline;
      // A node without the optional scan field only reports its height.
      return previous.scanning !== undefined || entry.height >= previous.height;
    });
    for (const notice of walletNotices(previous.entries, history, current, lookup)) show(notice);
  }, [wallet]);
}
