import { cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import type { ReactNode } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { UiSettingsProvider } from "../hooks/useUiSettings";
import { WalletExtrasProvider } from "../hooks/useWalletExtras";
import { encode } from "../lib/addressCodec";
import type { WalletHistoryEntry, WalletSnapshot } from "../types";
import { AddressBookView } from "./AddressBookView";
import { ReceiveDialog } from "./ReceiveDialog";
import { SendDialog } from "./SendDialog";
import { TransactionDetailsDialog } from "./TransactionDetailsDialog";

const api = vi.hoisted(() => ({ send: vi.fn(), explorer: vi.fn() }));
vi.mock("../api/nodeClient", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../api/nodeClient")>()),
  sendWalletTransaction: api.send,
  openTransactionInExplorer: api.explorer,
}));

const network = "11".repeat(32);
const destination = "1d16453b3ab3132acb0a5bc16cc49690d819a585267a15cd5a064e2a0ad40599";
const payee = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
const payeeAddress = encode("cmfd", payee);
const txid = "ab".repeat(32);

const sent: WalletHistoryEntry = {
  kind: "sent",
  txid,
  height: 40,
  timestamp: 1_775_000_000,
  confirmations: 3,
  status: "confirmed",
  net_amount_atoms: "-110000000",
  fee_burned_atoms: "10000000",
  counterparty: payee,
};

const wallet: WalletSnapshot = {
  network: "CommonFoundry Mainnet",
  devnet_only: false,
  insecure_demo_wallet: false,
  warning: "Mainnet wallet.",
  destination,
  accepted_height: 42,
  next_height: 43,
  balances: { spendable_atoms: "1000000000", immature_atoms: "0", pending_atoms: "0" },
  spendable_utxo_count: 1,
  immature_utxo_count: 0,
  reserved_utxo_count: 0,
  mempool: { transactions: 0, bytes: 0 },
  history_limit: 100,
  history: [sent],
};

function Providers({ children }: { children: ReactNode }) {
  return (
    <UiSettingsProvider>
      <WalletExtrasProvider networkId={network} destination={destination}>{children}</WalletExtrasProvider>
    </UiSettingsProvider>
  );
}

function renderWith(ui: ReactNode) {
  return render(ui, { wrapper: Providers });
}

function saveContact(name: string, address: string) {
  window.localStorage.setItem(`cmfd:address-book:v1:${network}`, JSON.stringify([{ name, address, created_at: 1 }]));
}

/** userEvent installs its own clipboard; replace it after setup to watch writes. */
function setup() {
  const user = userEvent.setup();
  const writeText = vi.fn().mockResolvedValue(undefined);
  Object.defineProperty(navigator, "clipboard", { configurable: true, value: { writeText } });
  return { user, writeText };
}

beforeEach(() => {
  api.send.mockReset();
  api.explorer.mockReset().mockResolvedValue(undefined);
});

afterEach(() => {
  cleanup();
  window.localStorage.clear();
});

describe("transaction details", () => {
  it("shows the full transaction, saves a private note and the payee", async () => {
    const { user, writeText } = setup();
    renderWith(<TransactionDetailsDialog entry={sent} network={wallet.network} onClose={() => {}} />);
    const dialog = screen.getByRole("dialog", { name: "Sent CMFD" });
    expect(dialog).toHaveTextContent(txid);
    expect(dialog).toHaveTextContent(payeeAddress);
    expect(dialog).toHaveTextContent("−1.10000000 CMFD");
    expect(dialog).toHaveTextContent("0.10000000 CMFD");

    await user.click(within(dialog).getByRole("button", { name: "Copy transaction ID" }));
    expect(writeText).toHaveBeenCalledWith(txid);

    await user.type(within(dialog).getByRole("textbox", { name: "Private note" }), "Rig rental");
    await user.click(within(dialog).getByRole("button", { name: "Save note" }));
    expect(dialog).toHaveTextContent("Note saved on this computer.");
    expect(JSON.parse(window.localStorage.getItem(`cmfd:tx-notes:v1:${network}:${destination}`) ?? "{}")).toEqual({ [txid]: "Rig rental" });

    await user.click(within(dialog).getByRole("button", { name: /Save address to address book/ }));
    await user.type(within(dialog).getByRole("textbox", { name: "Name for this address" }), "Host Ann");
    await user.click(within(dialog).getByRole("button", { name: "Save" }));
    expect(within(dialog).getByText("To · Host Ann")).toBeInTheDocument();

    await user.click(within(dialog).getByRole("button", { name: /View on block explorer/ }));
    expect(api.explorer).toHaveBeenCalledWith(txid);
  });
});

describe("send with the address book and payment links", () => {
  it("fills amount and note from a pasted payment link and keeps the note with the transaction", async () => {
    const { user, writeText } = setup();
    api.send.mockResolvedValue({
      network: wallet.network, devnet_only: false, insecure_demo_wallet: false, warning: "",
      txid: "cd".repeat(32), amount_atoms: "250000000", fee_burned_atoms: "10000000", change_atoms: "740000000",
      mempool_transactions: 1, mempool_bytes: 300,
    });
    renderWith(<SendDialog open wallet={wallet} onClose={() => {}} onCompleted={() => {}} onRefresh={() => {}} />);
    await waitFor(() => expect(screen.getByRole("dialog")).toHaveFocus());

    const recipient = screen.getByRole("textbox", { name: "Recipient" });
    await user.click(recipient);
    await user.paste(`cmfd:${payeeAddress}?amount=2.5&label=Ann&message=Rig%204`);
    expect(recipient).toHaveValue(payeeAddress);
    expect(screen.getByRole("textbox", { name: "Amount" })).toHaveValue("2.50000000");
    expect(screen.getByRole("textbox", { name: /Private note/ })).toHaveValue("Ann · Rig 4");
    expect(screen.getByText("Filled in from a payment link from Ann.")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Review transaction" }));
    expect(screen.getByRole("dialog")).toHaveTextContent("Ann · Rig 4");
    await user.click(screen.getByRole("button", { name: "Send transaction" }));
    expect(await screen.findByText("Transaction submitted")).toBeInTheDocument();
    expect(api.send).toHaveBeenCalledWith({ recipient: payee, amount: "2.50000000", fee: "0.10000000" });
    expect(JSON.parse(window.localStorage.getItem(`cmfd:tx-notes:v1:${network}:${destination}`) ?? "{}")).toEqual({ ["cd".repeat(32)]: "Ann · Rig 4" });

    // An unsaved payee can be saved right away.
    await user.type(screen.getByRole("textbox", { name: "Save this address as" }), "Ann");
    await user.click(screen.getByRole("button", { name: "Save" }));
    expect(await screen.findByText("Saved to the address book as Ann.")).toBeInTheDocument();
  });

  it("refuses a payment link it cannot honor", async () => {
    const { user, writeText } = setup();
    renderWith(<SendDialog open wallet={wallet} onClose={() => {}} onCompleted={() => {}} onRefresh={() => {}} />);
    await waitFor(() => expect(screen.getByRole("dialog")).toHaveFocus());
    await user.click(screen.getByRole("textbox", { name: "Recipient" }));
    await user.paste(`cmfd:${payeeAddress}?req-expires=5`);
    expect(screen.getByText(/asks for something this wallet cannot do/)).toBeInTheDocument();
  });

  it("picks a saved address by name and shows who it is", async () => {
    const { user, writeText } = setup();
    saveContact("Pool payout", payee);
    renderWith(<SendDialog open wallet={wallet} onClose={() => {}} onCompleted={() => {}} onRefresh={() => {}} />);
    await waitFor(() => expect(screen.getByRole("dialog")).toHaveFocus());
    await user.click(screen.getByRole("button", { name: "Address book" }));
    await user.click(screen.getByRole("button", { name: /Pool payout/ }));
    expect(screen.getByRole("textbox", { name: "Recipient" })).toHaveValue(payeeAddress);
    expect(screen.getByText("Saved as Pool payout.")).toBeInTheDocument();
  });

  it("opens filled in for an address book entry", () => {
    renderWith(<SendDialog open wallet={wallet} onClose={() => {}} onCompleted={() => {}} onRefresh={() => {}} initialRecipient={payee} />);
    expect(screen.getByRole("textbox", { name: "Recipient" })).toHaveValue(payeeAddress);
  });
});

describe("payment requests", () => {
  it("puts the amount and message in the QR code and the copyable link", async () => {
    const { user, writeText } = setup();
    renderWith(<ReceiveDialog open wallet={wallet} onClose={() => {}} />);
    expect(screen.getByLabelText("QR code for the wallet address")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Request a specific amount" }));
    await user.type(screen.getByRole("textbox", { name: /Amount/ }), "12.5");
    await user.type(screen.getByRole("textbox", { name: /Message for the payer/ }), "Invoice 7");
    const link = `cmfd:${encode("cmfd", destination)}?amount=12.50000000&message=Invoice%207`;
    expect(screen.getByLabelText("Payment link")).toHaveTextContent(link);
    expect(screen.getByLabelText("QR code for the payment request")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Copy payment link" }));
    expect(writeText).toHaveBeenCalledWith(link);

    await user.clear(screen.getByRole("textbox", { name: /Amount/ }));
    await user.type(screen.getByRole("textbox", { name: /Amount/ }), "1.123456789");
    expect(screen.getByText("Enter an amount greater than zero with no more than 8 decimals.")).toBeInTheDocument();
  });
});

describe("address book page", () => {
  it("adds a checked address, refuses bad ones, and deletes after confirming", async () => {
    const { user, writeText } = setup();
    const onSend = vi.fn();
    renderWith(<AddressBookView wallet={wallet} onSend={onSend} />);
    expect(screen.getByText("No saved addresses yet")).toBeInTheDocument();
    // The recent payee is offered.
    expect(screen.getByRole("list", { name: "Recently paid addresses" })).toBeInTheDocument();

    await user.type(screen.getByRole("textbox", { name: "Name" }), "Me");
    await user.type(screen.getByRole("textbox", { name: "Address" }), destination);
    await user.click(screen.getByRole("button", { name: "Save address" }));
    expect(screen.getByText("That is this wallet's own address.")).toBeInTheDocument();

    await user.clear(screen.getByRole("textbox", { name: "Address" }));
    await user.type(screen.getByRole("textbox", { name: "Address" }), `${payeeAddress.slice(0, -1)}${payeeAddress.endsWith("q") ? "p" : "q"}`);
    await user.click(screen.getByRole("button", { name: "Save address" }));
    expect(screen.getByRole("alert")).toHaveTextContent(/checksum|mistyped/i);

    await user.clear(screen.getByRole("textbox", { name: "Name" }));
    await user.type(screen.getByRole("textbox", { name: "Name" }), "Ann");
    await user.clear(screen.getByRole("textbox", { name: "Address" }));
    await user.type(screen.getByRole("textbox", { name: "Address" }), payeeAddress);
    await user.click(screen.getByRole("button", { name: "Save address" }));
    const list = screen.getByRole("list", { name: "Saved addresses" });
    expect(within(list).getByText("Ann")).toBeInTheDocument();
    expect(screen.queryByRole("list", { name: "Recently paid addresses" })).not.toBeInTheDocument();

    await user.click(within(list).getByRole("button", { name: /Send/ }));
    expect(onSend).toHaveBeenCalledWith(payee);

    await user.click(within(list).getByRole("button", { name: "Delete Ann" }));
    await user.click(within(list).getByRole("button", { name: "Keep" }));
    expect(within(list).getByText("Ann")).toBeInTheDocument();
    await user.click(within(list).getByRole("button", { name: "Delete Ann" }));
    await user.click(within(list).getByRole("button", { name: "Delete" }));
    expect(screen.getByText("No saved addresses yet")).toBeInTheDocument();
  });
});
