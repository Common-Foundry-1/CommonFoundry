import { invoke } from "@tauri-apps/api/core";

import { usesEmbeddedNode } from "./nodeClient";

/** Desktop helpers of the installed wallet: system notifications and the address book file. */

function message(cause: unknown, fallback: string): string {
  if (cause instanceof Error) return cause.message;
  if (cause && typeof cause === "object" && "message" in cause && typeof cause.message === "string") return cause.message;
  return fallback;
}

/** Shows a system notification; false when this wallet cannot (the browser build). */
export async function showSystemNotification(title: string, body: string): Promise<boolean> {
  if (!usesEmbeddedNode) return false;
  try {
    await invoke("show_wallet_notification", { title, body });
    return true;
  } catch {
    return false;
  }
}

/** Asks where to save the address book export and writes it. Null when cancelled. */
export async function saveWalletExtrasFile(contents: string): Promise<string | null> {
  if (usesEmbeddedNode) {
    try {
      return await invoke<string | null>("export_wallet_extras", { contents });
    } catch (cause) {
      throw new Error(message(cause, "The address book could not be saved."));
    }
  }
  const url = URL.createObjectURL(new Blob([contents], { type: "application/json" }));
  const link = document.createElement("a");
  link.href = url;
  link.download = "cmfd-address-book.json";
  link.click();
  URL.revokeObjectURL(url);
  return link.download;
}

/** Asks for an address book export and reads it. Null when cancelled. */
export async function openWalletExtrasFile(): Promise<string | null> {
  if (usesEmbeddedNode) {
    try {
      return await invoke<string | null>("import_wallet_extras");
    } catch (cause) {
      throw new Error(message(cause, "The address book file could not be read."));
    }
  }
  return new Promise((resolve, reject) => {
    const input = document.createElement("input");
    input.type = "file";
    input.accept = "application/json,.json";
    input.onchange = () => {
      const file = input.files?.[0];
      if (!file) { resolve(null); return; }
      if (file.size > 1_048_576) { reject(new Error("That file is too large to be an address book export.")); return; }
      file.text().then(resolve, () => reject(new Error("The address book file could not be read.")));
    };
    input.click();
  });
}
