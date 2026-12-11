import type { ExplorerAddress, ExplorerAddressActivity, ExplorerBlock, ExplorerBlockDetail, ExplorerSnapshot, ExplorerTransaction, ExplorerTransactionDetail, NodeMap, NodePlace, RichList, RichListEntry } from "./types";
import { ADDRESS_PAGE_SIZE, isAddressCursor } from "../shared/address";

const HASH = /^[0-9a-f]{64}$/i;
const ATOMS = /^(0|[1-9][0-9]{0,19})$/;
const record = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);
const natural = (value: unknown): value is number => typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
const hash = (value: unknown): value is string => typeof value === "string" && HASH.test(value);
const atoms = (value: unknown): value is string => typeof value === "string" && ATOMS.test(value);
const nullableHash = (value: unknown) => value === null || hash(value);
const nullableNatural = (value: unknown) => value === null || natural(value);
/** A validated height is optional (older nodes), null without the rule, and never above `height`. */
const validatedHeight = (value: unknown, height: number) =>
  value === undefined || value === null || (natural(value) && value <= height);

/** Whether `height` is above the validated height, so its block is still being checked. */
export function isAboveValidated(height: number | null, validated: number | null | undefined): boolean {
  return height !== null && typeof validated === "number" && height > validated;
}

export function isExplorerTransaction(value: unknown): value is ExplorerTransaction {
  return record(value) && hash(value.txid) && nullableHash(value.block_id)
    && nullableNatural(value.block_height) && nullableNatural(value.timestamp)
    && natural(value.inputs) && natural(value.outputs) && natural(value.encoded_bytes)
    && atoms(value.output_atoms) && (value.fee_burned_atoms === null || atoms(value.fee_burned_atoms))
    && (value.status === "confirmed" || value.status === "mempool");
}

/** The transaction route adds the validated height; with no tip in that answer it has no upper bound here. */
export function isExplorerTransactionDetail(value: unknown): value is ExplorerTransactionDetail {
  return isExplorerTransaction(value) && validatedHeight((value as Record<string, unknown>).validated_height, Number.MAX_SAFE_INTEGER);
}

export function isExplorerBlock(value: unknown): value is ExplorerBlock {
  return record(value)
    && ["block_id", "previous_block", "transaction_root", "target", "work_digest"].every((key) => hash(value[key]))
    && ["height", "timestamp", "transactions", "encoded_bytes", "confirmations"].every((key) => natural(value[key]))
    && atoms(value.coinbase_atoms) && atoms(value.nonce);
}

export function isExplorerBlockDetail(value: unknown): value is ExplorerBlockDetail {
  if (!record(value) || !natural(value.coinbase_outputs) || !Array.isArray(value.transactions_detail)) return false;
  const transactions = value.transactions_detail;
  const validated = value.validated_height;
  return isExplorerBlock(value) && transactions.length === value.transactions
    && validatedHeight(validated, value.height + value.confirmations - 1)
    && transactions.every(isExplorerTransaction);
}

export function isExplorerSnapshot(value: unknown): value is ExplorerSnapshot {
  if (!record(value)) return false;
  return ["network", "network_short_name", "proof_profile", "proof_of_work", "cumulative_work"]
    .every((key) => typeof value[key] === "string" && value[key].length > 0 && value[key].length <= 256)
    && ["network_id", "consensus_fingerprint", "tip", "expected_target"].every((key) => hash(value[key]))
    && ["accepted_height", "utxo_count", "mempool_transactions", "mempool_bytes", "connected_peers"].every((key) => natural(value[key]))
    && validatedHeight(value.validated_height, value.accepted_height as number)
    && (value.total_supply_atoms === undefined || totalAtoms(value.total_supply_atoms))
    && Array.isArray(value.latest_blocks) && value.latest_blocks.length <= 12 && value.latest_blocks.every(isExplorerBlock)
    && Array.isArray(value.recent_transactions) && value.recent_transactions.length <= 24 && value.recent_transactions.every(isExplorerTransaction);
}

const totalAtoms = (value: unknown): value is string => typeof value === "string"
  && /^(0|[1-9][0-9]{0,38})$/.test(value) && BigInt(value) <= (1n << 128n) - 1n;

function isAddressActivity(value: unknown): value is ExplorerAddressActivity {
  return record(value) && hash(value.txid) && hash(value.block_id)
    && natural(value.block_height) && value.block_height > 0 && natural(value.timestamp)
    && natural(value.confirmations) && value.confirmations > 0
    && typeof value.kind === "string" && ["coinbase", "received", "sent", "self"].includes(value.kind)
    && totalAtoms(value.received_atoms) && natural(value.received_outputs) && natural(value.spent_inputs)
    && (value.received_outputs > 0 || value.spent_inputs > 0);
}

export function isExplorerAddress(value: unknown): value is ExplorerAddress {
  if (!record(value) || !hash(value.address) || !hash(value.tip) || !natural(value.accepted_height)
      || !validatedHeight(value.validated_height, value.accepted_height)
      || value.balance_scope !== "key_outputs" || value.includes_mempool !== false
      || !totalAtoms(value.confirmed_atoms) || !totalAtoms(value.spendable_atoms) || !totalAtoms(value.immature_atoms)
      || !natural(value.utxo_count) || value.page_limit !== ADDRESS_PAGE_SIZE || typeof value.has_more !== "boolean"
      || !Array.isArray(value.history) || value.history.length > ADDRESS_PAGE_SIZE || !value.history.every(isAddressActivity)) return false;
  if (BigInt(value.confirmed_atoms) !== BigInt(value.spendable_atoms) + BigInt(value.immature_atoms)) return false;
  const entries = value.history;
  const height = value.accepted_height;
  if (entries.some((entry, index) => entry.block_height > height || entry.confirmations !== height - entry.block_height + 1
      || (index > 0 && entry.block_height > entries[index - 1].block_height))) return false;
  if (new Set(entries.map((entry) => `${entry.block_id}:${entry.txid}`)).size !== entries.length) return false;
  if (!value.has_more) return value.next_cursor === null;
  if (entries.length !== ADDRESS_PAGE_SIZE || !isAddressCursor(value.next_cursor)) return false;
  const [tip, lastHeight, position] = value.next_cursor.split(".");
  const last = entries[entries.length - 1];
  return tip.toLowerCase() === value.tip.toLowerCase() && BigInt(lastHeight) === BigInt(last.block_height)
    && ((position === "0") === (last.kind === "coinbase"));
}

export function isRichList(value: unknown): value is RichList {
  if (!record(value) || !natural(value.height) || !hash(value.block_hash) || !natural(value.generated_at)
      || !totalAtoms(value.total_supply_atoms) || !natural(value.addresses_with_balance)
      || !Array.isArray(value.top) || value.top.length > 1000) return false;
  return value.top.every((entry, index) => record(entry) && entry.rank === index + 1 && hash(entry.address)
    && (entry.label === null || (typeof entry.label === "string" && entry.label.length <= 64))
    && totalAtoms(entry.balance_atoms) && natural(entry.outputs) && entry.outputs > 0
    && (index === 0 || BigInt(entry.balance_atoms) <= BigInt((value.top as RichListEntry[])[index - 1].balance_atoms)));
}

export function isNodeMap(value: unknown): value is NodeMap {
  const name = (field: unknown) => typeof field === "string" && field.length <= 80;
  const within = (field: unknown, limit: number) => typeof field === "number" && Math.abs(field) <= limit;
  if (!record(value) || !natural(value.generated_at) || !natural(value.window_seconds) || !name(value.observer) || !natural(value.height)
      || !natural(value.nodes) || !natural(value.listening) || !natural(value.at_tip) || !natural(value.countries) || !natural(value.unlocated)
      || !Array.isArray(value.places) || value.places.length > 2000) return false;
  if (!value.places.every((place) => record(place) && typeof place.country === "string" && /^[A-Z]{2}$/.test(place.country)
    && name(place.region) && name(place.city) && within(place.lat, 90) && within(place.lon, 180)
    && natural(place.nodes) && place.nodes > 0 && natural(place.listening) && place.listening <= place.nodes
    && natural(place.at_tip) && place.at_tip <= place.nodes && Array.isArray(place.labels) && place.labels.length <= place.nodes
    && place.labels.every(name))) return false;
  const total = (field: "nodes" | "listening" | "at_tip") => (value.places as NodePlace[]).reduce((sum, place) => sum + place[field], 0);
  return value.nodes === total("nodes") && value.listening === total("listening") && value.at_tip === total("at_tip");
}
