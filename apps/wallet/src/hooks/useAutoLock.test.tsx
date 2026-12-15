import { act, renderHook } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { WalletCustodyStatus } from "../types";
import { useAutoLock } from "./useAutoLock";

const api = vi.hoisted(() => ({ lock: vi.fn(), mining: vi.fn() }));
vi.mock("../api/nodeClient", () => ({ lockWallet: api.lock }));
vi.mock("../api/miningClient", () => ({ getMiningStatus: api.mining }));

const unlocked = {
  network: "CommonFoundry Mainnet",
  storage: "encrypted",
  unlocked: true,
  requires_migration: false,
  can_restore: true,
  data_directory: "C:/wallet",
  destination: null,
} as WalletCustodyStatus;
const locked = { ...unlocked, unlocked: false };

async function advance(ms: number) {
  await act(async () => { await vi.advanceTimersByTimeAsync(ms); });
}

describe("lock when idle", () => {
  beforeEach(() => {
    vi.useFakeTimers();
    api.lock.mockReset().mockResolvedValue(locked);
    api.mining.mockReset().mockResolvedValue({ lifecycle: "stopped" });
  });
  afterEach(() => vi.useRealTimers());

  it("locks after the idle time, and activity starts the wait over", async () => {
    const onLocked = vi.fn();
    renderHook(() => useAutoLock(5, unlocked, onLocked));
    await advance(4 * 60_000);
    window.dispatchEvent(new KeyboardEvent("keydown"));
    await advance(4 * 60_000);
    expect(api.lock).not.toHaveBeenCalled();
    await advance(70_000);
    expect(api.lock).toHaveBeenCalledTimes(1);
    expect(onLocked).toHaveBeenCalledWith(locked);
  });

  it("waits while mining runs, and when the miner cannot be asked", async () => {
    api.mining.mockResolvedValue({ lifecycle: "running" });
    renderHook(() => useAutoLock(5, unlocked, vi.fn()));
    await advance(6 * 60_000);
    expect(api.mining).toHaveBeenCalled();
    expect(api.lock).not.toHaveBeenCalled();

    api.mining.mockRejectedValue(new Error("busy"));
    await advance(6 * 60_000);
    expect(api.lock).not.toHaveBeenCalled();
  });

  it("does nothing when off, locked or not encrypted", async () => {
    renderHook(() => useAutoLock(0, unlocked, vi.fn()));
    renderHook(() => useAutoLock(5, locked, vi.fn()));
    renderHook(() => useAutoLock(5, { ...unlocked, storage: "plaintext" }, vi.fn()));
    await advance(30 * 60_000);
    expect(api.lock).not.toHaveBeenCalled();
  });
});
