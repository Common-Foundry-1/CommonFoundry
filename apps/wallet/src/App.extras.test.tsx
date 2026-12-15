import { cleanup, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "./App";

const status = {
  network: "CommonFoundry Profile Test",
  network_short_name: "Devnet-0",
  network_notice: "Testing network · No monetary value",
  network_purpose: "Community testing",
  network_id: "11".repeat(32),
  consensus_fingerprint: "22".repeat(32),
  proof_profile: "DevnetV2",
  proof_of_work: "ForgeMatrix-v2 tiny full-recompute reference",
  rpc_port: 18443,
  p2p_port: 18444,
  pool_port: 18445,
  node_data_dir_identity: "commonfoundry-devnet0",
  wallet_data_dir_identity: "devnet-0",
  miner_data_dir_identity: "commonfoundry-miner-devnet0",
  bounded_reference_mining: true,
  tip: "33".repeat(32),
  cumulative_work: "0".repeat(127) + "1",
  accepted_height: 128,
  next_height: 129,
  expected_target: "00ffffff" + "ff".repeat(28),
  utxo_count: 384,
  mempool_transactions: 0,
  mempool_bytes: 0,
  storage_healthy: true,
  public_peer_mode: false,
  peers: [],
};

const minedTxid = "44".repeat(32);
const wallet = {
  network: "CommonFoundry Profile Test",
  devnet_only: true,
  insecure_demo_wallet: true,
  warning: "Shared insecure Devnet wallet key. Never use for real value.",
  destination: "1d16453b3ab3132acb0a5bc16cc49690d819a585267a15cd5a064e2a0ad40599",
  accepted_height: 128,
  next_height: 129,
  balances: { spendable_atoms: "12500000123", immature_atoms: "5000000000", pending_atoms: "0" },
  spendable_utxo_count: 12,
  immature_utxo_count: 4,
  reserved_utxo_count: 0,
  mempool: { transactions: 0, bytes: 0 },
  history_limit: 100,
  history: [{
    kind: "mined",
    txid: minedTxid,
    height: 128,
    timestamp: 1_775_000_000,
    confirmations: 1,
    status: "immature",
    net_amount_atoms: "5000000000",
    fee_burned_atoms: "0",
    counterparty: null,
  }],
};

function json(value: unknown) {
  return Promise.resolve(new Response(JSON.stringify(value), { status: 200, headers: { "Content-Type": "application/json" } }));
}

describe("wallet comfort features", () => {
  beforeEach(() => {
    vi.stubGlobal("fetch", vi.fn((input: RequestInfo | URL) => {
      const url = input.toString();
      if (url.endsWith("/v1/status")) return json(status);
      if (url.endsWith("/v1/wallet")) return json(wallet);
      if (url.endsWith("/v1/mempool")) return json({ transactions: 0, bytes: 0, entries: [] });
      return json({});
    }));
  });

  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
    window.localStorage.clear();
    delete document.documentElement.dataset.theme;
  });

  it("hides and shows balances from the top bar, and remembers the choice", async () => {
    const user = userEvent.setup();
    render(<App />);
    expect(await screen.findByText("175.00")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Hide balances" }));
    expect(screen.queryByText("175.00")).not.toBeInTheDocument();
    expect(screen.getAllByText("••••••").length).toBeGreaterThan(0);
    expect(screen.getByText("•••••• CMFD")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Show balances" })).toHaveAttribute("aria-pressed", "true");
    expect(JSON.parse(window.localStorage.getItem("cmfd:ui-settings:v1") ?? "{}")).toMatchObject({ hideBalances: true });

    await user.click(screen.getByRole("button", { name: "Show balances" }));
    expect(screen.getByText("175.00")).toBeInTheDocument();
  });

  it("opens transaction details from a row instead of leaving the wallet", async () => {
    const user = userEvent.setup();
    render(<App />);
    await user.click(await screen.findByRole("button", { name: /Mined reward/ }));
    const dialog = screen.getByRole("dialog", { name: "Mined reward" });
    expect(dialog).toHaveTextContent(minedTxid);
    expect(dialog).toHaveTextContent("None (block reward)");
    await user.click(within(dialog).getByRole("button", { name: "Done" }));
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  });

  it("reaches the address book and settings, and switches the theme", async () => {
    const user = userEvent.setup();
    render(<App />);
    await screen.findByText("175.00");

    await user.click(screen.getByRole("button", { name: "Address book" }));
    expect(screen.getByRole("heading", { name: "Address book", level: 1 })).toBeInTheDocument();
    expect(screen.getByText("No saved addresses yet")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Settings" }));
    expect(screen.getByRole("heading", { name: "Settings", level: 1 })).toBeInTheDocument();
    await user.click(screen.getByRole("radio", { name: /Dark/ }));
    expect(document.documentElement.dataset.theme).toBe("dark");
    await user.click(screen.getByRole("radio", { name: /Light/ }));
    expect(document.documentElement.dataset.theme).toBe("light");
    // This browser build cannot lock: the setting says so instead of offering it.
    expect(screen.getByRole("combobox", { name: /Lock the wallet after/ })).toBeDisabled();
    expect(screen.getByText("Available in the installed wallet only.")).toBeInTheDocument();
  });
});
