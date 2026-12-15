import { act, renderHook } from "@testing-library/react";
import type { ReactNode } from "react";
import { afterEach, describe, expect, it } from "vitest";

import { WalletExtrasProvider, useWalletExtras } from "./useWalletExtras";

const network = "11".repeat(32);
const destination = "1d".repeat(32);
const alice = "ab".repeat(32);
const bob = "cd".repeat(32);
const txid = "ef".repeat(32);

function wrapper(networkId: string | null = network, wallet: string | null = destination) {
  return ({ children }: { children: ReactNode }) => (
    <WalletExtrasProvider networkId={networkId} destination={wallet}>{children}</WalletExtrasProvider>
  );
}

afterEach(() => window.localStorage.clear());

describe("address book and notes", () => {
  it("saves, renames, finds and removes contacts, sorted by name, and keeps them per network", () => {
    const hook = renderHook(() => useWalletExtras(), { wrapper: wrapper() });
    expect(hook.result.current.ready).toBe(true);

    act(() => { expect(hook.result.current.saveContact("  Zed  pool ", alice.toUpperCase())).toBeNull(); });
    act(() => { expect(hook.result.current.saveContact("Bob", bob)).toBeNull(); });
    expect(hook.result.current.contacts.map((contact) => contact.name)).toEqual(["Bob", "Zed pool"]);
    expect(hook.result.current.contactFor(alice)?.name).toBe("Zed pool");

    act(() => { expect(hook.result.current.saveContact("Alice", alice)).toBeNull(); });
    expect(hook.result.current.contacts.map((contact) => contact.name)).toEqual(["Alice", "Bob"]);

    act(() => hook.result.current.removeContact(bob));
    expect(hook.result.current.contacts.map((contact) => contact.name)).toEqual(["Alice"]);

    // Survives a restart; another network has its own book.
    expect(renderHook(() => useWalletExtras(), { wrapper: wrapper() }).result.current.contacts).toHaveLength(1);
    expect(renderHook(() => useWalletExtras(), { wrapper: wrapper("22".repeat(32)) }).result.current.contacts).toHaveLength(0);
  });

  it("refuses names and addresses it cannot keep", () => {
    const hook = renderHook(() => useWalletExtras(), { wrapper: wrapper() });
    expect(hook.result.current.saveContact("   ", alice)).toBe("Enter a name.");
    expect(hook.result.current.saveContact("x".repeat(61), alice)).toBe("Use at most 60 characters.");
    expect(hook.result.current.saveContact("Alice", "cmfd1notakey")).toBe("That is not a wallet address.");
  });

  it("keeps a note per transaction and removes an emptied one", () => {
    const hook = renderHook(() => useWalletExtras(), { wrapper: wrapper() });
    act(() => { expect(hook.result.current.setNote(txid, "Rent for rig 4")).toBeNull(); });
    expect(hook.result.current.notes[txid]).toBe("Rent for rig 4");
    expect(hook.result.current.setNote(txid, "y".repeat(201))).toBe("Use at most 200 characters.");
    act(() => { hook.result.current.setNote(txid, "  "); });
    expect(hook.result.current.notes).toEqual({});
  });

  it("saves nothing until the network and wallet are known", () => {
    const hook = renderHook(() => useWalletExtras(), { wrapper: wrapper(null, null) });
    expect(hook.result.current.ready).toBe(false);
    expect(hook.result.current.saveContact("Alice", alice)).not.toBeNull();
    expect(window.localStorage.length).toBe(0);
  });

  it("exports and imports a file, merging without overwriting notes", () => {
    const source = renderHook(() => useWalletExtras(), { wrapper: wrapper() });
    act(() => { source.result.current.saveContact("Alice", alice); });
    act(() => { source.result.current.setNote(txid, "First note"); });
    const exported = source.result.current.exportText();
    expect(JSON.parse(exported)).toMatchObject({ format: "cmfd-wallet-extras", version: 1, network_id: network });

    window.localStorage.clear();
    const target = renderHook(() => useWalletExtras(), { wrapper: wrapper() });
    act(() => { target.result.current.saveContact("Bob", bob); });
    act(() => { target.result.current.setNote(txid, "Kept note"); });
    let summary;
    act(() => { summary = target.result.current.importText(exported); });
    expect(summary).toEqual({ contactsAdded: 1, contactsRenamed: 0, notesAdded: 0 });
    expect(target.result.current.contacts.map((contact) => contact.name)).toEqual(["Alice", "Bob"]);
    expect(target.result.current.notes[txid]).toBe("Kept note");

    act(() => { summary = target.result.current.importText(exported); });
    expect(summary).toEqual({ contactsAdded: 0, contactsRenamed: 0, notesAdded: 0 });
  });

  it("refuses files from another network or of another kind", () => {
    const hook = renderHook(() => useWalletExtras(), { wrapper: wrapper() });
    const other = JSON.stringify({ format: "cmfd-wallet-extras", version: 1, network_id: "22".repeat(32), contacts: [], notes: {} });
    expect(() => hook.result.current.importText(other)).toThrow("exported on another network");
    expect(() => hook.result.current.importText("not json")).toThrow("not an address book export");
    expect(() => hook.result.current.importText(JSON.stringify({ format: "other" }))).toThrow("not an address book export");
  });
});
