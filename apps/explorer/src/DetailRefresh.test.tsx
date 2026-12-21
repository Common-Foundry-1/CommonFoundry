import { act, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import App from "./App";
import { ExplorerRequestError, loadExplorer, loadBlock, loadTransaction } from "./api";
import { demoBlock, demoSnapshot } from "./demoData";
vi.mock("./api", async (original) => ({
  ...(await original<typeof import("./api")>()),
  MAINNET_MODE: false,
  loadExplorer: vi.fn(),
  loadBlock: vi.fn(),
  loadTransaction: vi.fn(),
}));
let poll: () => void;
beforeEach(() => {
  vi.mocked(loadExplorer).mockReset().mockResolvedValue({ data: demoSnapshot, preview: false });
  vi.mocked(loadTransaction).mockReset();
  vi.mocked(loadBlock).mockReset();
  const original = window.setInterval.bind(window);
  vi.spyOn(window, "setInterval").mockImplementation((handler, delay) => {
    if (delay === 30_000 && typeof handler === "function") {
      poll = () => handler();
      return -1;
    }
    return original(handler, delay);
  });
  vi.spyOn(window, "scrollTo").mockImplementation(() => {});
});
afterEach(() => vi.restoreAllMocks());
test("a successful same-height tip replacement must not leave an orphan labelled canonical", async () => {
  const block = demoSnapshot.latest_blocks[0];
  const other = "34".repeat(32);
  vi.mocked(loadBlock)
    .mockResolvedValueOnce(demoBlock(block))
    .mockResolvedValue(demoBlock({ ...block, block_id: other }));
  vi.mocked(loadExplorer)
    .mockResolvedValueOnce({ data: demoSnapshot, preview: false })
    .mockResolvedValue({
      data: {
        ...demoSnapshot,
        tip: other,
        latest_blocks: [{ ...block, block_id: other }, ...demoSnapshot.latest_blocks.slice(1)],
        recent_transactions: [],
      },
      preview: false,
    });
  window.history.replaceState(null, "", "/block/160");
  render(<App />);
  await screen.findByText("Canonical block");
  expect(screen.getByText(block.block_id)).toBeInTheDocument();
  await act(async () => {
    poll();
  });
  expect(loadExplorer).toHaveBeenCalledTimes(2);
  const stale = !!screen.queryByText(block.block_id) && !!screen.queryByText("Canonical block");
  expect(stale).toBe(false);
  expect(screen.getAllByText(other).length).toBeGreaterThan(0);
});
test("an open pending transaction must reflect a new block containing that transaction", async () => {
  const tx = demoSnapshot.recent_transactions[2];
  const id = "54".repeat(32);
  const included = {
    ...tx,
    block_id: id,
    block_height: 161,
    timestamp: demoSnapshot.latest_blocks[0].timestamp + 60,
    status: "confirmed" as const,
  };
  vi.mocked(loadTransaction).mockResolvedValueOnce(tx).mockResolvedValue(included);
  vi.mocked(loadExplorer)
    .mockResolvedValueOnce({ data: demoSnapshot, preview: false })
    .mockResolvedValue({
      data: {
        ...demoSnapshot,
        tip: id,
        accepted_height: 161,
        recent_transactions: [included],
        mempool_transactions: 0,
        latest_blocks: [
          { ...demoSnapshot.latest_blocks[0], height: 161, block_id: id, previous_block: demoSnapshot.tip },
          ...demoSnapshot.latest_blocks,
        ],
      },
      preview: false,
    });
  window.history.replaceState(null, "", "/tx/" + tx.txid);
  render(<App />);
  await screen.findByText("Awaiting block");
  await act(async () => {
    poll();
  });
  expect(loadExplorer).toHaveBeenCalledTimes(2);
  const stale = !!screen.queryByText("Awaiting block");
  expect(stale).toBe(false);
});
test("at an unchanged tip work validation reaching the same block must clear Verifying", async () => {
  const block = demoSnapshot.latest_blocks[0];
  const data = { ...demoSnapshot, validated_height: 159 };
  vi.mocked(loadBlock)
    .mockResolvedValueOnce({ ...demoBlock(block), validated_height: 159 })
    .mockResolvedValue({ ...demoBlock(block), validated_height: 160 });
  vi.mocked(loadExplorer)
    .mockResolvedValueOnce({ data, preview: false })
    .mockResolvedValue({ data: { ...data, validated_height: 160 }, preview: false });
  window.history.replaceState(null, "", "/block/160");
  render(<App />);
  await screen.findByText("Verifying");
  await act(async () => {
    poll();
  });
  expect(loadExplorer).toHaveBeenCalledTimes(2);
  const stale = !!screen.queryByText("Verifying");
  expect(stale).toBe(false);
});

test("a slow block refresh cannot navigate back after leaving the detail page", async () => {
  const block = demoSnapshot.latest_blocks[0];
  const other = "34".repeat(32);
  let resolve!: (value: ReturnType<typeof demoBlock>) => void;
  const pending = new Promise<ReturnType<typeof demoBlock>>((done) => {
    resolve = done;
  });
  vi.mocked(loadBlock).mockResolvedValueOnce(demoBlock(block)).mockReturnValueOnce(pending);
  vi.mocked(loadExplorer)
    .mockResolvedValueOnce({ data: demoSnapshot, preview: false })
    .mockResolvedValue({ data: { ...demoSnapshot, tip: other }, preview: false });
  window.history.replaceState(null, "", "/block/160");
  render(<App />);
  await screen.findByText("Canonical block");
  await act(async () => {
    poll();
  });
  expect(loadBlock).toHaveBeenCalledTimes(2);
  await act(async () => {
    screen.getByText("Explorer overview", { selector: ".back-button" }).click();
  });
  await act(async () => {
    resolve(demoBlock({ ...block, block_id: other }));
  });
  expect(window.location.pathname).toBe("/");
  expect(screen.getByRole("heading", { name: "Latest blocks" })).toBeInTheDocument();
  expect(screen.queryByText("Canonical block")).toBeNull();
});

test("a failed background reload keeps the open page and a missing detail leaves it", async () => {
  const block = demoSnapshot.latest_blocks[0];
  vi.mocked(loadBlock)
    .mockResolvedValueOnce(demoBlock(block))
    .mockRejectedValueOnce(new ExplorerRequestError("Explorer request failed (502)", 502))
    .mockRejectedValueOnce(new ExplorerRequestError("Block not found", 404));
  vi.mocked(loadExplorer)
    .mockResolvedValueOnce({ data: demoSnapshot, preview: false })
    .mockResolvedValueOnce({ data: { ...demoSnapshot, tip: "34".repeat(32) }, preview: false })
    .mockResolvedValue({ data: { ...demoSnapshot, tip: "35".repeat(32) }, preview: false });
  window.history.replaceState(null, "", "/block/160");
  render(<App />);
  await screen.findByText("Canonical block");
  await act(async () => {
    poll();
  });
  expect(loadBlock).toHaveBeenCalledTimes(2);
  expect(window.location.pathname).toBe("/block/160");
  expect(screen.getByText("Canonical block")).toBeInTheDocument();
  await act(async () => {
    poll();
  });
  expect(loadBlock).toHaveBeenCalledTimes(3);
  expect(window.location.pathname).toBe("/");
});

test("mempool changes do not reload a confirmed transaction", async () => {
  const tx = { ...demoSnapshot.recent_transactions[0], status: "confirmed" as const };
  vi.mocked(loadTransaction).mockResolvedValue(tx);
  vi.mocked(loadExplorer)
    .mockResolvedValueOnce({ data: demoSnapshot, preview: false })
    .mockResolvedValue({
      data: { ...demoSnapshot, mempool_transactions: demoSnapshot.mempool_transactions + 1 },
      preview: false,
    });
  window.history.replaceState(null, "", "/tx/" + tx.txid);
  render(<App />);
  await screen.findByText(tx.txid);
  await act(async () => {
    poll();
  });
  expect(loadExplorer).toHaveBeenCalledTimes(2);
  expect(loadTransaction).toHaveBeenCalledTimes(1);
});

test("a same-tip refresh does not drop a block reload still in flight", async () => {
  const block = demoSnapshot.latest_blocks[0];
  const other = "34".repeat(32);
  let resolve!: (value: ReturnType<typeof demoBlock>) => void;
  const pending = new Promise<ReturnType<typeof demoBlock>>((done) => {
    resolve = done;
  });
  vi.mocked(loadBlock).mockResolvedValueOnce(demoBlock(block)).mockReturnValueOnce(pending);
  vi.mocked(loadExplorer)
    .mockResolvedValueOnce({ data: demoSnapshot, preview: false })
    // A fresh object on every poll, as the network returns.
    .mockImplementation(async () => ({
      data: {
        ...demoSnapshot,
        tip: other,
        latest_blocks: [{ ...block, block_id: other }, ...demoSnapshot.latest_blocks.slice(1)],
      },
      preview: false,
    }));
  window.history.replaceState(null, "", "/block/160");
  render(<App />);
  await screen.findByText("Canonical block");
  await act(async () => {
    poll();
  });
  await act(async () => {
    poll();
  });
  expect(loadExplorer).toHaveBeenCalledTimes(3);
  expect(loadBlock).toHaveBeenCalledTimes(2);
  await act(async () => {
    resolve(demoBlock({ ...block, block_id: other }));
  });
  expect(screen.queryByText(block.block_id)).toBeNull();
  expect(screen.getAllByText(other).length).toBeGreaterThan(0);
});
