import { act, cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "./App";
import { MAINNET_HRP, TEST_NETWORK_HRP, encode } from "./lib/addressCodec";
import type { DashboardDocument } from "./types";

const fixture: DashboardDocument = {
  public_pool_url: `cmfd+tls://173.249.35.251:19445?pin=${"ab".repeat(32)}`,
  certificate_sha256: "ab".repeat(32),
  refresh_interval_seconds: 60,
  pool: {
    generated_at_unix_seconds: 1_788_000_000,
    network_name: "ProductionV4 Testnet-1",
    network_short_name: "RCNet-1",
    network_notice: "Test network",
    proof_profile: "production-v4",
    accepted_height: 212,
    tip: "12".repeat(32),
    current_job_id: "34".repeat(32),
    share_target: `01${"ff".repeat(31)}`,
    active_connections: 2,
    connection_capacity: 64,
    max_connections_per_source: 4,
    active_share_verifications: 1,
    queued_share_verifications: 0,
    share_verification_capacity: 2,
    share_verification_queue_capacity: 8,
    automatic_testnet_payouts: true,
    minimum_payout_atoms: 100_000_000,
    payout_fee_atoms: 1_000,
    operator_fee_bps: 300,
    configured_pplns_window_shares: 0,
    effective_pplns_window_shares: 128,
    reported_work_rate_fw_per_second: 3.25,
    reported_average_work_rate_fw_per_second: 3.1,
    credited_atoms_last_24h: 130_000_000,
    estimated_24h_credited_atoms: 260_000_000,
    earnings_observation_seconds: 43_200,
    workers: [
      {
        worker: "rig-02",
        payout: "56".repeat(32),
        connected: true,
        accepted_shares: 4,
        rejected_shares: 0,
        stale_shares: 0,
        pool_blocks: 0,
        credited_devnet_atoms: 40_000_000,
        reported_work_rate_fw_per_second: 1.25,
        reported_average_work_rate_fw_per_second: 1.2,
        telemetry_age_seconds: 3,
        earned_atoms_last_24h: 40_000_000,
        estimated_24h_earnings_atoms: 100_000_000,
        low_difficulty_shares: 0,
        duplicate_shares: 0,
        invalid_proof_shares: 0,
      },
      {
        worker: "rig-01",
        payout: "78".repeat(32),
        connected: true,
        accepted_shares: 9,
        rejected_shares: 1,
        stale_shares: 1,
        pool_blocks: 1,
        credited_devnet_atoms: 90_000_000,
        reported_work_rate_fw_per_second: 2,
        reported_average_work_rate_fw_per_second: 1.9,
        telemetry_age_seconds: 2,
        earned_atoms_last_24h: 90_000_000,
        estimated_24h_earnings_atoms: 160_000_000,
        low_difficulty_shares: 0,
        duplicate_shares: 0,
        invalid_proof_shares: 0,
      },
    ],
    ledger: {
      accounting_semantics: "durable accepted shares",
      persistence: "durable",
      accepted_shares: 13,
      rejected_shares: 1,
      stale_shares: 1,
      pool_blocks: 1,
      credited_devnet_atoms: 130_000_000,
      operator_fee_atoms: 0,
      pplns_window_shares: 128,
      pplns_pending_blocks: 1,
      pplns_distributed_blocks: 0,
      canonical_pool_blocks: 1,
      orphaned_pool_blocks: 0,
      sessions: [],
      payouts: [],
      blocks: [
        {
          block_id: "90".repeat(32),
          parent: "80".repeat(32),
          height: 211,
          payout: "78".repeat(32),
          state: "canonical",
          confirmations: 2,
          miner_reward_atoms: 134_020_618,
          operator_fee_bps: 300,
          operator_fee_atoms: 4_020_618,
          distributable_atoms: 130_000_000,
          pplns_window_shares: 128,
          pplns_distributed: false,
        },
      ],
      payout_transactions: [],
    },
  },
};

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("pool dashboard", () => {
  it.each([false, true])("shows scoped or global holds and clears them on a fresh snapshot (global=%s)", async (global) => {
    const held = structuredClone(fixture);
    const recipient = "78".repeat(32);
    held.pool.ledger.payout_protection = { requires_reconciliation: true, all_payouts_paused: global, affected_payouts: [recipient], unresolved_incidents: [], resolved_incidents: 0 };
    held.pool.ledger.payouts = [{ payout: recipient, accepted_shares: 1, rejected_shares: 0, stale_shares: 0, pool_blocks: 1, credited_devnet_atoms: 200_000_000, reserved_payout_atoms: 100_000_000, confirmed_payout_atoms: 0, available_payout_atoms: 0, payout_on_hold: true, held_payout_atoms: 100_000_000 }];
    held.pool.ledger.payout_transactions = [{ txid: "99".repeat(32), payout: recipient, amount_atoms: 100_000_000, fee_atoms: 1_000, state: "prepared", confirmations: 0 }];
    const fetchSnapshot = vi.fn()
      .mockResolvedValueOnce(new Response(JSON.stringify(held), { status: 200 }))
      .mockImplementation(() => Promise.resolve(new Response(JSON.stringify(fixture), { status: 200 })));
    vi.stubGlobal("fetch", fetchSnapshot);
    const user = userEvent.setup();
    render(<App />);
    expect(await screen.findByRole("alert", { name: "Payout protection" })).toHaveTextContent(global ? "Automatic payouts paused" : "Affected payouts on hold");
    // The first snapshot's refresh interval does not fetch again at once.
    expect(fetchSnapshot).toHaveBeenCalledTimes(1);
    expect(screen.queryByText("automatic settlement on")).not.toBeInTheDocument();
    expect(screen.getByRole("table", { name: "Held payout accounts" })).toHaveTextContent("Held unreserved credit");
    expect(screen.getByText("Prepared")).toBeVisible();
    expect(screen.getByText("On hold")).toBeVisible();
    expect(screen.queryByRole("button", { name: /resume|reconcile|clear hold/i })).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /refresh/i }));
    await waitFor(() => expect(screen.queryByRole("alert", { name: "Payout protection" })).not.toBeInTheDocument());
    expect(screen.getByText("automatic settlement on")).toBeVisible();
  });

  it("renders live pool totals and worker data", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        new Response(JSON.stringify(fixture), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        }),
      ),
    );

    render(<App />);

    expect(await screen.findByRole("heading", { name: "ForgeMatrix Pool" })).toBeVisible();
    expect(screen.getByText("13")).toBeVisible();
    expect(screen.getByText("rig-01")).toBeVisible();
    expect(screen.getByText("rig-02")).toBeVisible();
    expect(screen.getByText("Height 212")).toBeVisible();
    expect(screen.getByText("Share difficulty 7 bits")).toBeVisible();
    expect(screen.getByRole("columnheader", { name: /Low diff/ })).toBeVisible();
    expect(screen.getByText("3.00%")).toBeVisible();
    expect(screen.getByText("Maturing 2/100")).toBeVisible();
  });

  it("sorts the worker table by name", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(new Response(JSON.stringify(fixture), { status: 200 })),
    );
    const user = userEvent.setup();
    render(<App />);
    await screen.findByText("rig-01");

    await user.click(screen.getByRole("button", { name: "Worker" }));

    const workersSection = screen.getByRole("heading", { name: "Workers" }).closest("section");
    expect(workersSection).not.toBeNull();
    const rows = within(workersSection!).getAllByRole("row");
    expect(rows[1]).toHaveTextContent("rig-01");
    expect(rows[2]).toHaveTextContent("rig-02");
  });

  it.each([
    ["Mainnet", "Mainnet runtime package (wallet + node)"],
    ["RCNet-1", "RCNet-1 wallet package"],
    ["Devnet-0", "Devnet-0 wallet package"],
  ])("directs Windows and Linux workers to the %s wallet package", async (network, packageName) => {
    const snapshot = structuredClone(fixture);
    snapshot.pool.network_short_name = network;
    snapshot.pool.network_name = `Common Foundry ${network}`;
    vi.stubGlobal(
      "fetch",
      vi.fn().mockImplementation(() => Promise.resolve(new Response(JSON.stringify(snapshot), { status: 200 }))),
    );
    const user = userEvent.setup();
    const { container } = render(<App />);
    await screen.findByRole("heading", { name: "ForgeMatrix Pool" });

    expect(container.querySelector(".connect-steps")).toHaveTextContent("START-WALLET.bat");
    expect(container.querySelector(".connect-steps")).toHaveTextContent(`from the ${packageName}.`);
    expect(screen.queryByText(/miner package/)).not.toBeInTheDocument();
    expect(screen.queryByText(/automatic Devnet payouts/)).not.toBeInTheDocument();
    if (network === "Mainnet") {
      expect(screen.queryByText(/RCNet-1 wallet package/)).not.toBeInTheDocument();
    }

    await user.click(screen.getByRole("tab", { name: "Linux" }));
    expect(container.querySelector(".connect-steps")).toHaveTextContent("./start-wallet.sh");
    expect(container.querySelector(".connect-steps")).toHaveTextContent(`from the ${packageName}.`);
    expect(container.querySelector(".connect-steps")).not.toHaveTextContent("START-WALLET.bat");

    await user.click(screen.getByRole("tab", { name: "Windows" }));
    expect(container.querySelector(".connect-steps")).toHaveTextContent("START-WALLET.bat");
    expect(container.querySelector(".connect-steps")).not.toHaveTextContent("./start-wallet.sh");
    expect(screen.getByRole("link", { name: "commonfoundry.ai" })).toHaveAttribute("href", "https://commonfoundry.ai");
    expect(screen.queryByRole("link", { name: "commonfoundry.org" })).not.toBeInTheDocument();
  });

  it("updates package instructions with a refreshed network snapshot", async () => {
    const mainnet = structuredClone(fixture);
    mainnet.pool.network_short_name = "Mainnet";
    mainnet.pool.network_name = "Common Foundry Mainnet";
    vi.stubGlobal("fetch", vi.fn()
      .mockResolvedValueOnce(new Response(JSON.stringify(fixture), { status: 200 }))
      .mockImplementation(() => Promise.resolve(new Response(JSON.stringify(mainnet), { status: 200 }))));
    const user = userEvent.setup();
    render(<App />);
    expect(await screen.findByText(/RCNet-1 wallet package/)).toBeVisible();
    await user.click(screen.getByRole("tab", { name: "Linux" }));
    await user.click(screen.getByRole("button", { name: /refresh/i }));
    expect(await screen.findByText(/Mainnet runtime package/)).toHaveTextContent("./start-wallet.sh");
    expect(screen.queryByText(/RCNet-1 wallet package/)).not.toBeInTheDocument();
  });

  it("shows the sponsor bonus and per-block bonus only when a bonus is configured", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response(JSON.stringify(fixture), { status: 200 })));
    render(<App />);
    await screen.findByRole("heading", { name: "ForgeMatrix Pool" });
    expect(screen.queryByText("Mining bonus")).not.toBeInTheDocument();
    expect(screen.queryByRole("columnheader", { name: "Bonus" })).not.toBeInTheDocument();
    cleanup();

    const sponsored = structuredClone(fixture);
    sponsored.pool.bonus_rate_bps = 1000;
    sponsored.pool.bonus_sponsor = "cd".repeat(32);
    sponsored.pool.bonus_reserve_atoms = 700_000_000;
    sponsored.pool.bonus_funded_atoms = 1_000_000_000;
    sponsored.pool.bonus_credited_atoms = 300_000_000;
    sponsored.pool.ledger.blocks.push({
      ...fixture.pool.ledger.blocks[0],
      block_id: "91".repeat(32),
      height: 110,
      confirmations: 103,
      pplns_distributed: true,
      bonus_rate_bps: 1000,
      bonus_atoms: 130_000_000,
    });
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response(JSON.stringify(sponsored), { status: 200 })));
    render(<App />);
    await screen.findByRole("heading", { name: "ForgeMatrix Pool" });
    expect(screen.getByText("Mining bonus")).toBeVisible();
    expect(screen.getByText("+10.00%")).toBeVisible();
    expect(screen.getByText(/7\.00 CMFD reserve of 10\.00 CMFD funded · 3\.00 CMFD credited · sponsor cdcdcdcd…cdcdcd/)).toBeVisible();
    expect(screen.getByRole("columnheader", { name: "Bonus" })).toBeVisible();
    const blocksSection = screen.getByRole("heading", { name: "Pool blocks" }).closest("section");
    const rows = within(blocksSection!).getAllByRole("row");
    expect(rows[1]).toHaveTextContent("Maturing 2/100—");
    expect(rows[2]).toHaveTextContent("1.30 CMFD");
  });

  it("does not promise automatic payouts while settlement is disabled", async () => {
    const paused = structuredClone(fixture);
    paused.pool.automatic_testnet_payouts = false;
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response(JSON.stringify(paused), { status: 200 })));
    render(<App />);
    expect(await screen.findByText("settlement paused")).toBeVisible();
    expect(screen.getByText(/clear payout tracking/)).toBeVisible();
    expect(screen.queryByText(/automatic Devnet payouts|automatic settlement on/)).not.toBeInTheDocument();
  });

  const payoutKey = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

  async function copyConfigWithPayout(payout: string, network = fixture.pool.network_short_name) {
    const snapshot = structuredClone(fixture);
    snapshot.pool.network_short_name = network;
    vi.stubGlobal("fetch", vi.fn().mockImplementation(() => Promise.resolve(new Response(JSON.stringify(snapshot), { status: 200 }))));
    const user = userEvent.setup();
    render(<App />);
    await screen.findByRole("heading", { name: "ForgeMatrix Pool" });
    await user.type(screen.getByLabelText("Payout address"), payout);
    await user.click(screen.getByRole("button", { name: "Copy connection details" }));
    return navigator.clipboard.readText();
  }

  it.each([
    ["RCNet-1", encode(TEST_NETWORK_HRP, payoutKey)],
    ["RCNet-1", encode(TEST_NETWORK_HRP, payoutKey).toUpperCase()],
    ["RCNet-1", payoutKey],
    ["RCNet-1", payoutKey.toUpperCase()],
    ["Mainnet", encode(MAINNET_HRP, payoutKey)],
  ])("copies a %s payout address %s as its hex key", async (network, payout) => {
    const config = await copyConfigWithPayout(payout, network);
    expect(config).toContain(`Payout address: ${payoutKey}`);
    expect(screen.getByLabelText("Payout address")).toHaveAttribute("aria-invalid", "false");
    expect(screen.getByText(/Copied as the hex key 79be667ef9/)).toBeInTheDocument();
  });

  it.each([
    ["Mainnet", encode(TEST_NETWORK_HRP, payoutKey), "Address is for another network: expected cmfd1..., found tcmfd1..."],
    ["RCNet-1", encode(TEST_NETWORK_HRP, payoutKey).slice(0, -1) + "q", "Address checksum does not match: the address is mistyped or incomplete."],
  ])("explains a bad %s payout address and leaves it out of the config", async (network, payout, message) => {
    const config = await copyConfigWithPayout(payout, network);
    expect(screen.getByText(message)).toHaveAttribute("id", "payout-address-status");
    expect(screen.getByLabelText("Payout address")).toHaveAttribute("aria-invalid", "true");
    expect(config).toContain("Payout address: PASTE_YOUR_64_CHARACTER_WALLET_ADDRESS");
  });

  it("offers a retry when the pool API is unavailable", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response("offline", { status: 503 })));
    render(<App />);

    await waitFor(() => {
      expect(screen.getByRole("heading", { name: "Pool status is temporarily unavailable" })).toBeVisible();
    });
    expect(screen.getByRole("button", { name: /retry/i })).toBeEnabled();
  });
});

it("Confirmed payouts must not fall just because a payment was queued", async () => {
  const account = "78".repeat(32);
  const prev = structuredClone(fixture);
  const ledger = prev.pool.ledger;
  ledger.credited_devnet_atoms = 101_00000000;
  ledger.payouts = [
    {
      payout: account,
      accepted_shares: 10,
      rejected_shares: 0,
      stale_shares: 0,
      pool_blocks: 1,
      credited_devnet_atoms: 101_00000000,
      reserved_payout_atoms: 100_00000000,
      confirmed_payout_atoms: 100_00000000,
      available_payout_atoms: 1_00000000,
    },
  ];
  ledger.payout_transactions = Array.from({ length: 100 }, (_, i) => ({
    txid: (i + 1).toString(16).padStart(64, "0"),
    payout: account,
    fee_atoms: 10000000,
    amount_atoms: 100000000,
    confirmations: i + 1,
    state: "confirmed",
  }));
  const newer = structuredClone(prev);
  newer.pool.generated_at_unix_seconds++;
  newer.pool.ledger.payouts[0].reserved_payout_atoms = 101_00000000;
  newer.pool.ledger.payouts[0].available_payout_atoms = 0;
  // The node sends at most 100 payments, unconfirmed first.
  newer.pool.ledger.payout_transactions.pop();
  newer.pool.ledger.payout_transactions.unshift({
    txid: "ff".repeat(32),
    payout: account,
    fee_atoms: 10000000,
    amount_atoms: 100000000,
    confirmations: 0,
    state: "prepared",
  });
  const get = vi
    .fn()
    .mockResolvedValueOnce(new Response(JSON.stringify(prev)))
    .mockResolvedValueOnce(new Response(JSON.stringify(newer)));
  vi.stubGlobal("fetch", get);
  render(<App />);
  const field = () => screen.getByText("Confirmed payouts").parentElement!.querySelector("strong")!.textContent;
  await screen.findByText("Confirmed payouts");
  const before = field();
  await userEvent.setup().click(screen.getByRole("button", { name: /refresh/i }));
  await screen.findByText("Prepared");
  const after = field();
  expect(before).toBe("100.00 CMFD");
  expect(after).toEqual(before);
});

it("a delayed poll must not overwrite the newer operator hold", async () => {
  let poll: () => void = () => {
    throw new Error("missing poll");
  };
  const original = window.setInterval.bind(window);
  vi.spyOn(window, "setInterval").mockImplementation((handler, delay) => {
    if (typeof handler === "function" && delay === 60000) {
      poll = () => handler();
      return -1;
    }
    return original(handler, delay);
  });
  const newer = structuredClone(fixture);
  newer.pool.generated_at_unix_seconds += 60;
  newer.pool.ledger.payout_protection = {
    requires_reconciliation: true,
    all_payouts_paused: true,
    affected_payouts: [],
    unresolved_incidents: [],
    resolved_incidents: 0,
  };
  let resolve!: (r: Response) => void;
  const slow = new Promise<Response>((r) => {
    resolve = r;
  });
  const get = vi
    .fn()
    .mockResolvedValueOnce(new Response(JSON.stringify(fixture)))
    .mockReturnValueOnce(slow)
    .mockResolvedValueOnce(new Response(JSON.stringify(newer)));
  vi.stubGlobal("fetch", get);
  render(<App />);
  await screen.findByText("Confirmed payouts");
  // The timer follows the snapshot after the page is drawn.
  await waitFor(() => expect(window.setInterval).toHaveBeenCalledWith(expect.any(Function), 60000));
  await act(async () => {
    poll();
  });
  await act(async () => {
    poll();
  });
  expect(await screen.findByRole("alert", { name: "Payout protection" })).toBeVisible();
  await act(async () => {
    resolve(new Response(JSON.stringify(fixture)));
  });
  const held = !!screen.queryByRole("alert", { name: "Payout protection" });
  expect(held).toEqual(true);
});

it("shows an answer that arrives after the next poll has started", async () => {
  let poll: () => void = () => {
    throw new Error("missing poll");
  };
  const original = window.setInterval.bind(window);
  vi.spyOn(window, "setInterval").mockImplementation((handler, delay) => {
    if (typeof handler === "function" && delay === 60000) {
      poll = () => handler();
      return -1;
    }
    return original(handler, delay);
  });
  const newer = structuredClone(fixture);
  newer.pool.ledger.payout_protection = {
    requires_reconciliation: true,
    all_payouts_paused: true,
    affected_payouts: [],
    unresolved_incidents: [],
    resolved_incidents: 0,
  };
  let resolve!: (r: Response) => void;
  const slow = new Promise<Response>((r) => {
    resolve = r;
  });
  const get = vi
    .fn()
    .mockResolvedValueOnce(new Response(JSON.stringify(fixture)))
    .mockReturnValueOnce(slow)
    .mockReturnValue(new Promise<Response>(() => {}));
  vi.stubGlobal("fetch", get);
  render(<App />);
  await screen.findByText("Confirmed payouts");
  // The timer follows the snapshot after the page is drawn.
  await waitFor(() => expect(window.setInterval).toHaveBeenCalledWith(expect.any(Function), 60000));
  await act(async () => {
    poll();
  });
  await act(async () => {
    poll();
  });
  await act(async () => {
    resolve(new Response(JSON.stringify(newer)));
  });
  expect(await screen.findByRole("alert", { name: "Payout protection" })).toBeVisible();
});

it("uses the global confirmed payout total when accounts and transactions are truncated", async () => {
  const doc = structuredClone(fixture);
  doc.pool.confirmed_payout_atoms = 300_00000000;
  doc.pool.ledger.payouts = Array.from({ length: 256 }, (_, i) => ({
    payout: (i + 1).toString(16).padStart(64, "0"),
    accepted_shares: 10,
    rejected_shares: 0,
    stale_shares: 0,
    pool_blocks: 1,
    credited_devnet_atoms: 1_00000000,
    reserved_payout_atoms: 1_00000000,
    confirmed_payout_atoms: 1_00000000,
    available_payout_atoms: 0,
  }));
  doc.pool.ledger.credited_devnet_atoms = 300_00000000;
  doc.pool.ledger.payout_transactions = [];
  vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response(JSON.stringify(doc))));
  render(<App />);
  const label = await screen.findByText("Confirmed payouts");
  expect(label.parentElement!.querySelector("strong")!.textContent).toBe("300.00 CMFD");
});
