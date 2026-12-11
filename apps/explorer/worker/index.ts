import { MAINNET_NETWORK_ID, NETWORK_HEADER } from "../shared/network";
import { isAddressApiPath } from "../shared/address";

const SNAPSHOT_PATH = "/v1/explorer";
const SUPPLY_PATH = "/api/supply";
const SUPPLY_TOTAL_PATH = "/api/supply/total";
const SUPPLY_CIRCULATING_PATH = "/api/supply/circulating";
const PRICE_PATH = "/api/price";
const MINING_PATH = "/api/mining";
const PRICE_FEED_URL = "https://tidoex.com/api/v2/markets?market_id=CMFD_USDT";
const RICHLIST_PATH = "/api/richlist";
// Published by the rich-list job beside the hosted exchange RPC; checked against the node's
// own output-set total before every publication (schema CMFD_RICHLIST_V1).
const RICHLIST_URL = "https://sg-rpc.commonfoundry.ai/stats/richlist.json";
const RICHLIST_MAX_ENTRIES = 1000;
const NODES_PATH = "/api/nodes";
// Published by the node-map job beside the hosted exchange RPC: places and counts, never an
// address (schema CMFD_NODES_V1).
const NODES_URL = "https://sg-rpc.commonfoundry.ai/stats/nodes.json";
const NODES_MAX_PLACES = 2000;
const NODES_MAX_AGE_SECONDS = 15 * 60;
const DOTTED_QUAD = /[0-9]{1,3}(?:\.[0-9]{1,3}){3}/;
const ATOMS_PER_CMFD = 100_000_000n;
const ATOMS_PATTERN = /^(0|[1-9][0-9]{0,30})$/;
const BLOCK_PATH = /^\/v1\/explorer\/block\/(?:[0-9]+|[0-9a-fA-F]{64})$/;
const TRANSACTION_PATH = /^\/v1\/explorer\/transaction\/[0-9a-fA-F]{64}$/;

export function isExplorerApiPath(pathname: string): boolean {
  return pathname === SNAPSHOT_PATH || BLOCK_PATH.test(pathname) || TRANSACTION_PATH.test(pathname) || isAddressApiPath(pathname);
}

// Cloudflare Web Analytics loads from static.cloudflareinsights.com and reports to cloudflareinsights.com.
function contentSecurityPolicy(nonce?: string): string {
  const scripts = ["'self'", ...(nonce ? [`'nonce-${nonce}'`] : []), "https://static.cloudflareinsights.com"].join(" ");
  return `default-src 'self'; connect-src 'self' https://cloudflareinsights.com; font-src 'self' data:; img-src 'self' data:; object-src 'none'; script-src ${scripts}; style-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`;
}

// /assets/* bypasses the Worker (see run_worker_first), so public/_headers repeats these.
export const SECURITY_HEADERS: Record<string, string> = {
  "Content-Security-Policy": contentSecurityPolicy(),
  "Permissions-Policy": "camera=(), geolocation=(), microphone=()",
  "Referrer-Policy": "strict-origin-when-cross-origin",
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
};

function withSecurityHeaders(response: Response): Response {
  const headers = new Headers(response.headers);
  for (const [name, value] of Object.entries(SECURITY_HEADERS)) headers.set(name, value);
  if (headers.get("Content-Type")?.startsWith("text/html")) {
    // Cloudflare copies this per-request nonce onto the bot-detection and analytics scripts it injects.
    headers.set("Content-Security-Policy", contentSecurityPolicy(crypto.randomUUID().replace(/-/g, "")));
    headers.set("Cache-Control", "no-store");
  }

  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

async function proxyExplorerRequest(request: Request, env: Env): Promise<Response> {
  const requestUrl = new URL(request.url);
  if (request.method !== "GET") {
    return Response.json({ error: "method_not_allowed" }, { status: 405, headers: { Allow: "GET" } });
  }
  if (requestUrl.search || !isExplorerApiPath(requestUrl.pathname)) {
    return Response.json({ error: "not_found" }, { status: 404 });
  }

  const mainnet = env.EXPLORER_NETWORK === "mainnet";
  if ((env.EXPLORER_NETWORK !== "rc" && !mainnet)
      || (mainnet && env.EXPLORER_EXPECTED_NETWORK_ID !== MAINNET_NETWORK_ID)) {
    return Response.json({ error: "explorer_configuration_invalid" }, {
      status: 503, headers: { "Cache-Control": "no-store" },
    });
  }
  try {
    const origin = new URL(env.EXPLORER_ORIGIN);
    const localHttp = origin.protocol === "http:"
      && ["127.0.0.1", "localhost", "[::1]"].includes(origin.hostname);
    if ((!localHttp && origin.protocol !== "https:") || origin.username || origin.password
        || origin.pathname !== "/" || origin.search || origin.hash) {
      return Response.json({ error: "explorer_configuration_invalid" }, {
        status: 503, headers: { "Cache-Control": "no-store" },
      });
    }
    const upstreamUrl = new URL(requestUrl.pathname, origin);
    const upstream = await fetch(upstreamUrl, {
      headers: { Accept: "application/json" },
      method: "GET",
      redirect: "manual",
      signal: AbortSignal.timeout(10_000),
    });
    if (upstream.status >= 300 && upstream.status < 400) {
      await upstream.body?.cancel();
      return Response.json(
        { error: "explorer_origin_redirect_rejected" },
        { status: 502, headers: { "Cache-Control": "no-store" } },
      );
    }
    if (mainnet && upstream.headers.get(NETWORK_HEADER) !== MAINNET_NETWORK_ID) {
      await upstream.body?.cancel();
      return Response.json({ error: "explorer_network_identity_rejected" }, {
        status: 503, headers: { "Cache-Control": "no-store" },
      });
    }
    if (upstream.headers.get("Content-Type")?.split(";", 1)[0].trim().toLowerCase() !== "application/json") {
      await upstream.body?.cancel();
      return Response.json({ error: "explorer_origin_invalid_response" }, {
        status: 502, headers: { "Cache-Control": "no-store" },
      });
    }
    const headers = new Headers();
    headers.set("Cache-Control", "no-store");
    headers.set("Content-Type", upstream.headers.get("Content-Type") ?? "application/json");
    const networkId = upstream.headers.get(NETWORK_HEADER);
    if (networkId) headers.set(NETWORK_HEADER, networkId);
    return new Response(upstream.body, {
      status: upstream.status,
      statusText: upstream.statusText,
      headers,
    });
  } catch (error) {
    console.error(JSON.stringify({
      error: error instanceof Error ? error.name : "UnknownError",
      message: "explorer_origin_unavailable",
      path: requestUrl.pathname,
    }));
    return Response.json(
      { error: "explorer_origin_unavailable" },
      { status: 503, headers: { "Cache-Control": "no-store" } },
    );
  }
}

/** Atoms as a CMFD decimal with exactly eight places. */
export function formatCmfd(atoms: string): string {
  const value = BigInt(atoms);
  return `${value / ATOMS_PER_CMFD}.${(value % ATOMS_PER_CMFD).toString().padStart(8, "0")}`;
}

// Mainnet monetary policy; tests pin these to packaging/mainnet/MAINNET-PLAN.json.
const INITIAL_SUBSIDY_ATOMS = 50_000_000_000n;
const TAIL_HEIGHT = 2_628_001n;
const TAIL_SUBSIDY_ATOMS = 500_000_000n;

/** Sum of floor((a * i + b) / m) for i in [0, n), exact (the standard floor-sum reduction). */
function floorSum(n: bigint, m: bigint, a: bigint, b: bigint): bigint {
  let total = 0n;
  for (;;) {
    if (a >= m) {
      total += (n * (n - 1n) / 2n) * (a / m);
      a %= m;
    }
    if (b >= m) {
      total += n * (b / m);
      b %= m;
    }
    const yMax = a * n + b;
    if (yMax < m) return total;
    [n, b, m, a] = [yMax / m, yMax % m, a, m];
  }
}

/**
 * Atoms the consensus emission schedule has created in blocks 1..height.
 * Block h pays floor(initial * (E - h + 1) / E) for h <= E, then the tail.
 */
export function mintedAtoms(height: bigint): bigint {
  const emissionBlocks = TAIL_HEIGHT - 1n;
  const declining = height < emissionBlocks ? height : emissionBlocks;
  const decliningSum = floorSum(declining, emissionBlocks, INITIAL_SUBSIDY_ATOMS,
    INITIAL_SUBSIDY_ATOMS * (emissionBlocks - declining + 1n));
  return decliningSum + (height > emissionBlocks ? (height - emissionBlocks) * TAIL_SUBSIDY_ATOMS : 0n);
}

// Consensus TARGET_SPACING_SECONDS and the fund shares of each pre-tail block; tests pin these to the plan too.
const TARGET_SPACING_SECONDS = 60;
const STEWARD_PERCENT = 25n;
const COMMUNITY_PERCENT = 5n;

/** The subsidy block `height` creates and the part its miner receives, as in consensus `allocation`. */
export function blockReward(height: bigint): { subsidy: bigint; miner: bigint } {
  if (height >= TAIL_HEIGHT) return { subsidy: TAIL_SUBSIDY_ATOMS, miner: TAIL_SUBSIDY_ATOMS };
  const emissionBlocks = TAIL_HEIGHT - 1n;
  const subsidy = INITIAL_SUBSIDY_ATOMS * (emissionBlocks - (height - 1n)) / emissionBlocks;
  return { subsidy, miner: subsidy - subsidy * STEWARD_PERCENT / 100n - subsidy * COMMUNITY_PERCENT / 100n };
}

// Mainnet reward destinations (25% and 5% of every block); tests pin these to packaging/mainnet/MAINNET-PLAN.json.
export const FUND_ADDRESSES = [
  { label: "steward", address: "5321229f3d3e3fccb900f95c7baee2b27a929afe70f95a0bde0394dba79c9684" },
  { label: "community", address: "fbe36f76cad922c1c911d8cecc2eed21c853d10fb99e450fc14ac7e54bf59a3f" },
] as const;

async function explorerView(path: string, request: Request, env: Env): Promise<Record<string, unknown> | Response> {
  const upstream = await proxyExplorerRequest(new Request(new URL(path, request.url)), env);
  if (!upstream.ok) return upstream;
  const body: unknown = await upstream.json().catch(() => null);
  return typeof body === "object" && body !== null ? body as Record<string, unknown> : {};
}

/**
 * Public supply endpoints for exchanges and listing sites, read from the
 * node's checked explorer snapshot: `/api/supply` (JSON),
 * `/api/supply/total` and `/api/supply/circulating` (plain numbers).
 * Circulating supply is the total minus what the steward and community fund
 * addresses hold, read at the same tip as the snapshot. Coinbases claim
 * exactly the scheduled subsidy and every transaction fee is destroyed, so
 * the fees burned so far are the minted total minus the current supply.
 */
async function supplyResponse(request: Request, env: Env, pathname: string): Promise<Response> {
  if (request.method !== "GET") {
    return Response.json({ error: "method_not_allowed" }, { status: 405, headers: { Allow: "GET" } });
  }
  const unavailable = () => Response.json({ error: "supply_unavailable" }, { status: 503, headers: { "Cache-Control": "no-store" } });
  for (let attempt = 1; ; attempt += 1) {
    const fields = await explorerView(SNAPSHOT_PATH, request, env);
    if (fields instanceof Response) return fields;
    const atoms = fields.total_supply_atoms;
    if (typeof atoms !== "string" || !ATOMS_PATTERN.test(atoms)
        || !Number.isSafeInteger(fields.accepted_height) || typeof fields.tip !== "string" || !/^[0-9a-f]{64}$/.test(fields.tip)) {
      return unavailable();
    }
    // The funds are paid in every block, so a first history page would read 20 full blocks.
    // A cursor at their first payment (block 1's coinbase) leaves the page empty, and its
    // tip makes the node answer at the snapshot's tip or reject the cursor as stale.
    const views = pathname === SUPPLY_TOTAL_PATH ? [] : await Promise.all(FUND_ADDRESSES.map((fund) =>
      explorerView(`/v1/explorer/address/${fund.address}/${fields.tip}.1.0`, request, env)));
    const failed = views.find((view) => view instanceof Response);
    if (failed?.status === 409) {
      if (attempt < 3) continue;
      return unavailable();
    }
    if (failed) return failed;
    const funds = views as Record<string, unknown>[];
    if (funds.some((fund) => fund.tip !== fields.tip
        || typeof fund.confirmed_atoms !== "string" || !ATOMS_PATTERN.test(fund.confirmed_atoms))) {
      return unavailable();
    }
    const fundAtoms = funds.map((fund) => fund.confirmed_atoms as string);
    const circulating = (BigInt(atoms) - fundAtoms.reduce((sum, value) => sum + BigInt(value), 0n)).toString();
    const headers = { "Cache-Control": "public, max-age=30", "Access-Control-Allow-Origin": "*" };
    if (pathname === SUPPLY_TOTAL_PATH || pathname === SUPPLY_CIRCULATING_PATH) {
      const value = pathname === SUPPLY_TOTAL_PATH ? atoms : circulating;
      return new Response(formatCmfd(value), { headers: { ...headers, "Content-Type": "text/plain; charset=utf-8" } });
    }
    const burned = mintedAtoms(BigInt(fields.accepted_height as number)) - BigInt(atoms);
    return Response.json({
      network: env.EXPLORER_NETWORK,
      height: fields.accepted_height,
      tip: fields.tip,
      total_supply: formatCmfd(atoms),
      total_supply_atoms: atoms,
      circulating_supply: formatCmfd(circulating),
      circulating_supply_atoms: circulating,
      excluded_from_circulating: FUND_ADDRESSES.map((fund, index) => ({
        label: fund.label,
        address: fund.address,
        balance: formatCmfd(fundAtoms[index]),
        balance_atoms: fundAtoms[index],
      })),
      max_supply: null,
      burned_fees: burned >= 0n ? formatCmfd(burned.toString()) : null,
      burned_fees_atoms: burned >= 0n ? burned.toString() : null,
      definition: "Total supply is the value of every unspent output: all CMFD minted so far minus burned fees. Circulating supply is the total supply minus the current balances of the steward and community fund addresses, which receive 25% and 5% of every block reward; both are listed in excluded_from_circulating. Emission ends in a permanent tail, so there is no maximum supply. Burned fees are every transaction fee destroyed so far: the CMFD the emission schedule has minted minus the total supply.",
    }, { headers });
  }
}

/**
 * Mining figures for calculators and listing sites, from the node's checked
 * explorer snapshot: the next block's difficulty and reward, and the network
 * rate that difficulty implies.
 */
async function miningResponse(request: Request, env: Env): Promise<Response> {
  if (request.method !== "GET") {
    return Response.json({ error: "method_not_allowed" }, { status: 405, headers: { Allow: "GET" } });
  }
  if (env.EXPLORER_NETWORK !== "mainnet") return Response.json({ error: "not_found" }, { status: 404 });
  const fields = await explorerView(SNAPSHOT_PATH, request, env);
  if (fields instanceof Response) return fields;
  const { accepted_height: height, tip, expected_target: target } = fields;
  if (!Number.isSafeInteger(height) || (height as number) < 0 || typeof tip !== "string" || !/^[0-9a-f]{64}$/.test(tip)
      || typeof target !== "string" || !/^[0-9a-f]{64}$/.test(target) || /^0+$/.test(target)) {
    return Response.json({ error: "mining_unavailable" }, { status: 503, headers: { "Cache-Control": "no-store" } });
  }
  const latest: Record<string, unknown> = (Array.isArray(fields.latest_blocks) ? fields.latest_blocks[0] : null) ?? {};
  // Consensus `block_work`: the nonce evaluations a block at this target takes on average.
  const difficulty = Number((1n << 256n) / (BigInt(`0x${target}`) + 1n));
  const nextHeight = (height as number) + 1;
  const reward = blockReward(BigInt(nextHeight));
  return Response.json({
    network: env.EXPLORER_NETWORK,
    height,
    tip,
    last_block_time: latest.height === height && Number.isSafeInteger(latest.timestamp) ? latest.timestamp : null,
    algorithm: typeof fields.proof_of_work === "string" ? fields.proof_of_work : null,
    target,
    difficulty,
    network_hashrate: difficulty / TARGET_SPACING_SECONDS,
    hashrate_unit: "FW/s",
    block_time_seconds: TARGET_SPACING_SECONDS,
    next_block_height: nextHeight,
    block_reward: formatCmfd(reward.subsidy.toString()),
    block_reward_atoms: reward.subsidy.toString(),
    miner_reward: formatCmfd(reward.miner.toString()),
    miner_reward_atoms: reward.miner.toString(),
    definition: "All figures are for the next block. One Forge Work (FW) is one complete nonce evaluation. Difficulty is the number of FW a block takes on average at the next block's target: floor(2^256 / (target + 1)). Network hashrate is that difficulty divided by the 60-second target block time, in FW per second; it is the rate the current difficulty implies, not a measurement of recent blocks. Block reward is the whole subsidy the block creates. Miner reward is the part paid to the block's miner: the steward and community funds receive 25% and 5% of each block until the tail emission begins. Transaction fees are burned and add nothing to either figure.",
  }, { headers: { "Cache-Control": "public, max-age=30", "Access-Control-Allow-Origin": "*" } });
}

/** The last CMFD/USDT trade on TidoEx, the only market so far. */
async function priceResponse(request: Request, env: Env): Promise<Response> {
  if (request.method !== "GET") {
    return Response.json({ error: "method_not_allowed" }, { status: 405, headers: { Allow: "GET" } });
  }
  if (env.EXPLORER_NETWORK !== "mainnet") return Response.json({ error: "not_found" }, { status: 404 });
  const unavailable = () => Response.json({ error: "price_unavailable" }, { status: 503, headers: { "Cache-Control": "no-store" } });
  try {
    const upstream = await fetch(PRICE_FEED_URL, {
      headers: { Accept: "application/json" },
      redirect: "manual",
      signal: AbortSignal.timeout(10_000),
      cf: { cacheTtl: 60, cacheEverything: true },
    });
    if (!upstream.ok) {
      await upstream.body?.cancel();
      return unavailable();
    }
    const markets: unknown = await upstream.json();
    const market = Array.isArray(markets)
      ? markets.find((entry): entry is Record<string, unknown> =>
        typeof entry === "object" && entry !== null && (entry as Record<string, unknown>).market_id === "CMFD_USDT")
      : undefined;
    const price = market?.last_price;
    if (typeof price !== "string" || !/^(0|[1-9][0-9]{0,15})(\.[0-9]{1,18})?$/.test(price) || !(Number(price) > 0)) {
      return unavailable();
    }
    return Response.json({ market: "CMFD_USDT", exchange: "TidoEx", last_price: price, quote_currency: "USDT" }, {
      headers: { "Cache-Control": "public, max-age=60", "Access-Control-Allow-Origin": "*" },
    });
  } catch {
    return unavailable();
  }
}

type RichListEntry = { rank: number; address: string; balance_atoms: string; outputs: number };

/** The published rich list, or null when it is malformed or was not checked against the node. */
export function parseRichList(value: unknown): {
  height: number; block_hash: string; generated_at: number; total_supply_atoms: string;
  addresses_with_balance: number; top: RichListEntry[];
} | null {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return null;
  const list = value as Record<string, unknown>;
  const count = (field: unknown) => Number.isSafeInteger(field) && (field as number) >= 0;
  if (list.schema !== "CMFD_RICHLIST_V1" || list.verified_against_node !== true || !count(list.height)
      || typeof list.block_hash !== "string" || !/^[0-9a-f]{64}$/.test(list.block_hash) || !count(list.generated_at)
      || typeof list.total_supply_atoms !== "string" || !ATOMS_PATTERN.test(list.total_supply_atoms)
      || !count(list.addresses_with_balance) || !Array.isArray(list.top) || list.top.length > RICHLIST_MAX_ENTRIES) {
    return null;
  }
  const top: RichListEntry[] = [];
  for (const [index, item] of list.top.entries()) {
    if (typeof item !== "object" || item === null) return null;
    const entry = item as Record<string, unknown>;
    if (entry.rank !== index + 1 || typeof entry.address !== "string" || !/^[0-9a-f]{64}$/.test(entry.address)
        || typeof entry.balance_atoms !== "string" || !ATOMS_PATTERN.test(entry.balance_atoms)
        || !Number.isSafeInteger(entry.outputs) || (entry.outputs as number) < 1) {
      return null;
    }
    top.push({ rank: entry.rank, address: entry.address, balance_atoms: entry.balance_atoms, outputs: entry.outputs as number });
  }
  return {
    height: list.height as number, block_hash: list.block_hash, generated_at: list.generated_at as number,
    total_supply_atoms: list.total_supply_atoms, addresses_with_balance: list.addresses_with_balance as number, top,
  };
}

/** The largest balances on mainnet, labelling the steward and community funds. */
async function richListResponse(request: Request, env: Env): Promise<Response> {
  if (request.method !== "GET") {
    return Response.json({ error: "method_not_allowed" }, { status: 405, headers: { Allow: "GET" } });
  }
  if (env.EXPLORER_NETWORK !== "mainnet") return Response.json({ error: "not_found" }, { status: 404 });
  if (env.EXPLORER_EXPECTED_NETWORK_ID !== MAINNET_NETWORK_ID) {
    return Response.json({ error: "explorer_configuration_invalid" }, { status: 503, headers: { "Cache-Control": "no-store" } });
  }
  const unavailable = () => Response.json({ error: "richlist_unavailable" }, {
    status: 503, headers: { "Cache-Control": "no-store", [NETWORK_HEADER]: MAINNET_NETWORK_ID },
  });
  try {
    const upstream = await fetch(RICHLIST_URL, {
      headers: { Accept: "application/json" },
      redirect: "manual",
      signal: AbortSignal.timeout(10_000),
      cf: { cacheTtl: 60, cacheEverything: true },
    });
    if (!upstream.ok) {
      await upstream.body?.cancel();
      return unavailable();
    }
    const list = parseRichList(await upstream.json());
    if (!list) return unavailable();
    const labels = new Map<string, string>(FUND_ADDRESSES.map((fund) => [fund.address, `${fund.label} fund`]));
    return Response.json({
      network: env.EXPLORER_NETWORK,
      height: list.height,
      block_hash: list.block_hash,
      generated_at: list.generated_at,
      total_supply: formatCmfd(list.total_supply_atoms),
      total_supply_atoms: list.total_supply_atoms,
      addresses_with_balance: list.addresses_with_balance,
      top: list.top.map((entry) => ({
        ...entry,
        label: labels.get(entry.address) ?? null,
        balance: formatCmfd(entry.balance_atoms),
      })),
      definition: "Balances are the value of each address's unspent outputs at the stated block, including coinbase rewards that are not spendable yet. Outputs locked to inference channels have no address and are not listed. The list is rebuilt from every block and published only when its outputs match the node's own output-set count and total.",
    }, {
      headers: { "Cache-Control": "public, max-age=60", "Access-Control-Allow-Origin": "*", [NETWORK_HEADER]: MAINNET_NETWORK_ID },
    });
  } catch {
    return unavailable();
  }
}

type NodePlace = {
  country: string; region: string; city: string; lat: number; lon: number;
  nodes: number; listening: number; at_tip: number; labels: string[];
};

/** The published node map, or null when it is malformed. Only the fields named here are kept. */
export function parseNodes(value: unknown): {
  generated_at: number; window_seconds: number; observer: string; height: number; unlocated: number; places: NodePlace[];
} | null {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return null;
  const feed = value as Record<string, unknown>;
  const count = (field: unknown): field is number => Number.isSafeInteger(field) && (field as number) >= 0;
  const text = (field: unknown): field is string => typeof field === "string" && field.length <= 80 && !DOTTED_QUAD.test(field);
  const within = (field: unknown, limit: number): field is number => typeof field === "number" && Math.abs(field) <= limit;
  if (feed.schema !== "CMFD_NODES_V1" || !count(feed.generated_at) || !count(feed.window_seconds) || feed.window_seconds < 1
      || !text(feed.observer) || !feed.observer || !count(feed.height) || !count(feed.unlocated)
      || !Array.isArray(feed.places) || feed.places.length > NODES_MAX_PLACES) {
    return null;
  }
  const places: NodePlace[] = [];
  for (const item of feed.places) {
    if (typeof item !== "object" || item === null) return null;
    const place = item as Record<string, unknown>;
    if (typeof place.country !== "string" || !/^[A-Z]{2}$/.test(place.country) || !text(place.region) || !text(place.city)
        || !within(place.lat, 90) || !within(place.lon, 180) || !count(place.nodes) || place.nodes < 1
        || !count(place.listening) || place.listening > place.nodes || !count(place.at_tip) || place.at_tip > place.nodes
        || !Array.isArray(place.labels) || place.labels.length > place.nodes || !place.labels.every((label) => text(label) && label)) {
      return null;
    }
    places.push({
      country: place.country, region: place.region, city: place.city, lat: place.lat, lon: place.lon,
      nodes: place.nodes, listening: place.listening, at_tip: place.at_tip, labels: place.labels as string[],
    });
  }
  return {
    generated_at: feed.generated_at, window_seconds: feed.window_seconds, observer: feed.observer,
    height: feed.height, unlocated: feed.unlocated, places,
  };
}

/** Where mainnet nodes are, by place: counts only, rebuilt from the checked feed. */
async function nodesResponse(request: Request, env: Env): Promise<Response> {
  if (request.method !== "GET") {
    return Response.json({ error: "method_not_allowed" }, { status: 405, headers: { Allow: "GET" } });
  }
  if (env.EXPLORER_NETWORK !== "mainnet") return Response.json({ error: "not_found" }, { status: 404 });
  if (env.EXPLORER_EXPECTED_NETWORK_ID !== MAINNET_NETWORK_ID) {
    return Response.json({ error: "explorer_configuration_invalid" }, { status: 503, headers: { "Cache-Control": "no-store" } });
  }
  const unavailable = () => Response.json({ error: "nodes_unavailable" }, {
    status: 503, headers: { "Cache-Control": "no-store", [NETWORK_HEADER]: MAINNET_NETWORK_ID },
  });
  try {
    const upstream = await fetch(NODES_URL, {
      headers: { Accept: "application/json" },
      redirect: "manual",
      signal: AbortSignal.timeout(10_000),
      cf: { cacheTtl: 60, cacheEverything: true },
    });
    if (!upstream.ok) {
      await upstream.body?.cancel();
      return unavailable();
    }
    const feed = parseNodes(await upstream.json());
    if (!feed || Date.now() / 1000 - feed.generated_at > NODES_MAX_AGE_SECONDS) return unavailable();
    const total = (field: "nodes" | "listening" | "at_tip") => feed.places.reduce((sum, place) => sum + place[field], 0);
    const hours = Math.round(feed.window_seconds / 3600);
    return Response.json({
      network: env.EXPLORER_NETWORK,
      generated_at: feed.generated_at,
      window_seconds: feed.window_seconds,
      observer: feed.observer,
      height: feed.height,
      nodes: total("nodes"),
      listening: total("listening"),
      at_tip: total("at_tip"),
      countries: new Set(feed.places.map((place) => place.country)).size,
      unlocated: feed.unlocated,
      places: feed.places,
      definition: `Nodes are the distinct addresses that completed a session with the ${feed.observer} in the last ${hours} hours, placed by city from an IP location database. Listening nodes are those the ${feed.observer} reached at their own port. A node is at the tip when its last session, within the past five minutes, showed it within five blocks of the ${feed.observer}. One node keeps a short peer list and nodes that share an address count once, so the counts are a minimum. No address is published.`,
      location_source: "IP Geolocation by DB-IP (https://db-ip.com)",
    }, {
      headers: { "Cache-Control": "public, max-age=60", "Access-Control-Allow-Origin": "*", [NETWORK_HEADER]: MAINNET_NETWORK_ID },
    });
  } catch {
    return unavailable();
  }
}

// Always fetch the full page: a 304 would pair a cached page with a fresh nonce.
function fetchAsset(request: Request, env: Env): Promise<Response> {
  const headers = new Headers(request.headers);
  headers.delete("If-None-Match");
  headers.delete("If-Modified-Since");
  return env.ASSETS.fetch(new Request(request, { headers }));
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    const response = url.pathname.startsWith("/v1/")
      ? await proxyExplorerRequest(request, env)
      : url.pathname === SUPPLY_PATH || url.pathname === SUPPLY_TOTAL_PATH || url.pathname === SUPPLY_CIRCULATING_PATH
        ? await supplyResponse(request, env, url.pathname)
        : url.pathname === PRICE_PATH
          ? await priceResponse(request, env)
          : url.pathname === MINING_PATH
            ? await miningResponse(request, env)
            : url.pathname === RICHLIST_PATH
              ? await richListResponse(request, env)
              : url.pathname === NODES_PATH
                ? await nodesResponse(request, env)
                : await fetchAsset(request, env);
    return withSecurityHeaders(response);
  },
} satisfies ExportedHandler<Env>;
