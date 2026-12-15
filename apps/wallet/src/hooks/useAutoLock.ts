import { useEffect, useRef } from "react";

import { getMiningStatus } from "../api/miningClient";
import { lockWallet } from "../api/nodeClient";
import type { WalletCustodyStatus } from "../types";

const CHECK_EVERY_MS = 15_000;
const ACTIVITY_EVENTS = ["pointerdown", "pointermove", "keydown", "wheel", "touchstart"] as const;

/** Mining keeps the wallet open: locking stops the node, and with it mining. */
async function miningKeepsWalletOpen(): Promise<boolean> {
  try {
    const status = await getMiningStatus();
    return status.lifecycle !== "stopped" && status.lifecycle !== "error";
  } catch {
    // Unknown is treated as running, so the wallet never stops a miner.
    return true;
  }
}

/**
 * Locks an unlocked, encrypted wallet after `minutes` without keyboard or
 * pointer use in its window. Locking stops the embedded node, so it waits
 * while mining runs. `minutes` 0 turns this off.
 */
export function useAutoLock(
  minutes: number,
  custody: WalletCustodyStatus | null,
  onLocked: (status: WalletCustodyStatus) => void,
) {
  const lastActivity = useRef(Date.now());
  const locking = useRef(false);
  const onLockedRef = useRef(onLocked);
  onLockedRef.current = onLocked;
  const armed = minutes > 0 && custody?.unlocked === true && custody.storage === "encrypted";

  useEffect(() => {
    if (!armed) return;
    lastActivity.current = Date.now();
    const touch = () => { lastActivity.current = Date.now(); };
    for (const name of ACTIVITY_EVENTS) window.addEventListener(name, touch, { passive: true });

    const timer = window.setInterval(() => {
      if (locking.current || Date.now() - lastActivity.current < minutes * 60_000) return;
      locking.current = true;
      void (async () => {
        try {
          if (await miningKeepsWalletOpen()) {
            lastActivity.current = Date.now();
            return;
          }
          // Activity while mining was checked cancels the lock.
          if (Date.now() - lastActivity.current < minutes * 60_000) return;
          onLockedRef.current(await lockWallet());
        } catch {
          // The node may be busy (starting, updating); try again after the next idle period.
          lastActivity.current = Date.now();
        } finally {
          locking.current = false;
        }
      })();
    }, CHECK_EVERY_MS);

    return () => {
      window.clearInterval(timer);
      for (const name of ACTIVITY_EVENTS) window.removeEventListener(name, touch);
    };
  }, [armed, minutes]);
}
