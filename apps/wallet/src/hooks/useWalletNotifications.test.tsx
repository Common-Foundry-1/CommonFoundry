import { renderHook } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

import type { NodeStatus, WalletHistoryEntry, WalletSnapshot } from "../types";
import { DEFAULT_UI_SETTINGS } from "./useUiSettings";
import { nodeIsBehind, useWalletNotifications, walletNotices } from "./useWalletNotifications";

const payer = "ab".repeat(32);

function entry(overrides: Partial<WalletHistoryEntry>): WalletHistoryEntry {
  return {
    kind: "received",
    txid: "01".repeat(32),
    height: null,
    timestamp: null,
    confirmations: 0,
    status: "pending",
    net_amount_atoms: "250000000",
    fee_burned_atoms: "0",
    counterparty: payer,
    ...overrides,
  };
}

const none = () => undefined;

describe("wallet notices", () => {
  it("announces a new payment, naming a saved payer", () => {
    const notices = walletNotices(new Map(), [entry({})], DEFAULT_UI_SETTINGS, () => ({ name: "Pool", address: payer, created_at: 0 }));
    expect(notices).toEqual([{ title: "Received 2.50000000 CMFD", body: "From Pool. Waiting to be mined." }]);
  });

  it("leaves amounts out while balances are hidden, and groups several payments", () => {
    const hidden = { ...DEFAULT_UI_SETTINGS, hideBalances: true };
    expect(walletNotices(new Map(), [entry({})], hidden, none)[0].title).toBe("Received CMFD");
    const two = walletNotices(new Map(), [entry({}), entry({ txid: "02".repeat(32) })], hidden, none);
    expect(two).toEqual([{ title: "Received 2 payments", body: "Open the wallet to see them." }]);
  });

  it("announces an own payment once it is mined, and mined rewards once they mature", () => {
    const sent = entry({ kind: "sent", txid: "03".repeat(32), net_amount_atoms: "-110000000", fee_burned_atoms: "10000000" });
    const mined = entry({ kind: "mined", txid: "04".repeat(32), status: "immature", counterparty: null, net_amount_atoms: "5000000000" });
    const before = new Map([[`${sent.txid}:sent`, "pending" as const], [`${mined.txid}:mined`, "immature" as const]]);
    const notices = walletNotices(before, [
      { ...sent, status: "confirmed", confirmations: 1 },
      { ...mined, status: "confirmed", confirmations: 100 },
    ], DEFAULT_UI_SETTINGS, none);
    expect(notices).toEqual([
      { title: "Payment mined", body: "1.00000000 CMFD to abababab…ababab is in a block." },
      { title: "Mined reward is spendable", body: "50.00000000 CMFD" },
    ]);
  });

  it("stays quiet for switched-off kinds and wallet maintenance", () => {
    const off = { ...DEFAULT_UI_SETTINGS, notifyReceived: false };
    expect(walletNotices(new Map(), [entry({})], off, none)).toEqual([]);
    const maintenance = entry({ kind: "sent", counterparty: null, net_amount_atoms: "-10000000", fee_burned_atoms: "10000000" });
    expect(walletNotices(new Map([[`${maintenance.txid}:sent`, "pending" as const]]), [{ ...maintenance, status: "confirmed" }], DEFAULT_UI_SETTINGS, none)).toEqual([]);
  });

  it("says nothing about history that was there at the first look", () => {
    const deliver = vi.fn();
    const base = { destination: "1d".repeat(32), history: [entry({ status: "confirmed" })] } as WalletSnapshot;
    const hook = renderHook(({ wallet }) => useWalletNotifications(wallet, false, DEFAULT_UI_SETTINGS, none, deliver), {
      initialProps: { wallet: base },
    });
    expect(deliver).not.toHaveBeenCalled();
    hook.rerender({ wallet: { ...base, history: [entry({ txid: "09".repeat(32) }), ...base.history] } });
    expect(deliver).toHaveBeenCalledTimes(1);
    // Another wallet starts over.
    hook.rerender({ wallet: { ...base, destination: "2e".repeat(32), history: [entry({ txid: "0a".repeat(32) })] } });
    expect(deliver).toHaveBeenCalledTimes(1);
  });

  it("remembers old history that fills in while the node catches up, without a notice", () => {
    const deliver = vi.fn();
    const base = { destination: "1d".repeat(32), history: [entry({ status: "confirmed" })] } as WalletSnapshot;
    const old = entry({ txid: "0b".repeat(32), status: "confirmed", confirmations: 3 });
    const hook = renderHook(({ wallet, behind }) => useWalletNotifications(wallet, behind, DEFAULT_UI_SETTINGS, none, deliver), {
      initialProps: { wallet: base, behind: true },
    });
    hook.rerender({ wallet: { ...base, history: [old, ...base.history] }, behind: true });
    expect(deliver).not.toHaveBeenCalled();
    // Caught up: the old payment stays quiet, a new one is announced.
    hook.rerender({ wallet: { ...base, history: [old, ...base.history] }, behind: false });
    expect(deliver).not.toHaveBeenCalled();
    hook.rerender({ wallet: { ...base, history: [entry({ txid: "0c".repeat(32) }), old, ...base.history] }, behind: false });
    expect(deliver).toHaveBeenCalledTimes(1);
  });

  it("counts the node as behind while it downloads or checks blocks, or a peer is ahead", () => {
    const peer = { active_connections: 1, remote_height: 100 } as NodeStatus["peers"][number];
    const status = { accepted_height: 100, peers: [peer], work_rule: null } as unknown as NodeStatus;
    const catchUp = (state: string, left: number | null) => ({
      ...status,
      work_rule: { wallet_catch_up: { state, download_blocks_left: left } },
    }) as unknown as NodeStatus;
    expect(nodeIsBehind(null)).toBe(true);
    expect(nodeIsBehind(status)).toBe(false);
    expect(nodeIsBehind({ ...status, peers: [{ ...peer, remote_height: 101 }] })).toBe(false);
    expect(nodeIsBehind({ ...status, peers: [{ ...peer, remote_height: 140 }] })).toBe(true);
    expect(nodeIsBehind({ ...status, peers: [{ ...peer, remote_height: 140, active_connections: 0 }] })).toBe(false);
    expect(nodeIsBehind(catchUp("catching_up", null))).toBe(true);
    expect(nodeIsBehind(catchUp("caught_up", 12))).toBe(true);
    expect(nodeIsBehind(catchUp("caught_up", 0))).toBe(false);
    expect(nodeIsBehind(catchUp("single_source", null))).toBe(false);
  });
});
