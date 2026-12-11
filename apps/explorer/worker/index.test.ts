// @vitest-environment node
import { readFileSync } from "node:fs";
import { afterEach, describe, expect, it, vi } from "vitest";
import worker, { blockReward, formatCmfd, FUND_ADDRESSES, isExplorerApiPath, mintedAtoms, parseNodes, parseRichList, SECURITY_HEADERS } from "./index";
import { MAINNET_NETWORK_ID, NETWORK_HEADER } from "../shared/network";

function environment(overrides: Partial<Env> = {}): Env {
  return {
    ASSETS: { fetch: async () => new Response("static explorer"), connect: () => { throw new Error("unused asset connect"); } },
    EXPLORER_ORIGIN: "https://mainnet-explorer-origin.commonfoundry.ai",
    EXPLORER_NETWORK: "mainnet",
    EXPLORER_EXPECTED_NETWORK_ID: MAINNET_NETWORK_ID,
    ...overrides,
  };
}

afterEach(() => vi.unstubAllGlobals());

/** An origin answering the snapshot, and each fund address at the snapshot's tip. */
function origin(snapshot: Record<string, unknown>, fundAtoms = "0") {
  return vi.fn().mockImplementation(async (url: URL) => Response.json(
    String(url).includes("/v1/explorer/address/") ? { tip: snapshot.tip, confirmed_atoms: fundAtoms } : snapshot,
    { headers: { [NETWORK_HEADER]: MAINNET_NETWORK_ID } },
  ));
}

describe("explorer edge API allowlist", () => {
  it("keeps the prepared origin rule anchored to only public explorer paths", () => {
    const yaml = readFileSync(new URL("../origin-ingress.example.yml", import.meta.url), "utf8");
    const expression = /^\s+path: '(.*)'$/m.exec(yaml)?.[1];
    if (!expression) throw new Error("Origin example must contain a quoted path expression");
    const originPath = new RegExp(expression);
    for (const path of ["/v1/explorer", "/v1/explorer/block/42", `/v1/explorer/transaction/${"ab".repeat(32)}`, `/v1/explorer/address/${"a1".repeat(32)}`, `/v1/explorer/address/${"a1".repeat(32)}/${"d1".repeat(32)}.81.1`]) {
      expect(originPath.test(path)).toBe(true);
    }
    for (const path of ["/v1/wallet", "/v1/status", "/prefix/v1/explorer", "/v1/explorer/extra", `/v1/explorer/address/${"a1".repeat(32)}/extra/private`, `/v1/explorer/transaction/${"ab".repeat(32)}.json`]) {
      expect(originPath.test(path)).toBe(false);
    }
    expect(yaml).toContain("hostname: mainnet-explorer-origin.commonfoundry.ai");
    expect(yaml).toContain("service: http://127.0.0.1:29443");
    expect(yaml.trimEnd().endsWith("- service: http_status:404")).toBe(true);
  });

  it("allows only the bounded read-only explorer routes", () => {
    expect(isExplorerApiPath("/v1/explorer")).toBe(true);
    expect(isExplorerApiPath("/v1/explorer/block/42")).toBe(true);
    expect(isExplorerApiPath(`/v1/explorer/block/${"ab".repeat(32)}`)).toBe(true);
    expect(isExplorerApiPath(`/v1/explorer/transaction/${"01".repeat(32)}`)).toBe(true);
    expect(isExplorerApiPath(`/v1/explorer/address/${"a1".repeat(32)}`)).toBe(true);
    expect(isExplorerApiPath(`/v1/explorer/address/${"a1".repeat(32)}/${"d1".repeat(32)}.81.1`)).toBe(true);
  });

  it("does not expose general node RPC routes", () => {
    expect(isExplorerApiPath("/v1/status")).toBe(false);
    expect(isExplorerApiPath("/v1/explorer/block/latest/extra")).toBe(false);
    expect(isExplorerApiPath("/v1/explorer/transaction/not-a-transaction")).toBe(false);
  });
});

describe("mainnet explorer identity gate", () => {
  it("pins configuration to the approved plan and gives the public domain only to mainnet", () => {
    const plan = JSON.parse(readFileSync(new URL("../../../packaging/mainnet/MAINNET-PLAN.json", import.meta.url), "utf8"));
    const config = JSON.parse(readFileSync(new URL("../wrangler.jsonc", import.meta.url), "utf8"));
    expect(MAINNET_NETWORK_ID).toBe(plan.network_id);
    expect(config.env.mainnet.vars.EXPLORER_EXPECTED_NETWORK_ID).toBe(MAINNET_NETWORK_ID);
    expect(config.env.mainnet.routes).toEqual([{ pattern: "explorer.commonfoundry.ai", custom_domain: true }]);
    expect(config.env.mainnet.workers_dev).toBe(false);
    expect(config.env.mainnet.preview_urls).toBe(false);
    // A plain (Devnet) deploy must never move the public domain off mainnet.
    expect(config.routes).toBeUndefined();
  });

  it("serves hashed assets without the Worker, with the same static security headers", () => {
    const config = JSON.parse(readFileSync(new URL("../wrangler.jsonc", import.meta.url), "utf8"));
    expect(config.assets.run_worker_first).toEqual(["/*", "!/assets/*"]);
    expect(config.env.mainnet.assets.run_worker_first).toEqual(["/*", "!/assets/*"]);
    const rules = readFileSync(new URL("../public/_headers", import.meta.url), "utf8").split(/\r?\n/);
    expect(rules[0]).toBe("/*");
    const declared = Object.fromEntries(rules.slice(1).filter(Boolean).map((line) => {
      const separator = line.indexOf(":");
      return [line.slice(0, separator).trim(), line.slice(separator + 1).trim()];
    }));
    expect(declared).toEqual(SECURITY_HEADERS);
  });

  it.each(["bad", `${"ab".repeat(32)}.0.0`, `${"ab".repeat(32)}.01.0`, `${"ab".repeat(32)}.1.1025`, `${"ab".repeat(32)}.18446744073709551616.0`, `${"ab".repeat(32)}.1.0/extra`])(
    "rejects invalid address cursor %s without forwarding", async (cursor) => {
      const upstream = vi.fn(); vi.stubGlobal("fetch", upstream);
      const path = `/v1/explorer/address/${"a1".repeat(32)}/${cursor}`;
      expect(isExplorerApiPath(path)).toBe(false);
      expect((await worker.fetch(new Request("https://explorer.test" + path), environment())).status).toBe(404);
      expect(upstream).not.toHaveBeenCalled();
    },
  );

  it.each(["/v1/explorer", "/v1/explorer/block/42", `/v1/explorer/transaction/${"ab".repeat(32)}`, `/v1/explorer/address/${"a1".repeat(32)}`, `/v1/explorer/address/${"a1".repeat(32)}/${"d1".repeat(32)}.81.1`])(
    "streams only correctly identified responses for %s", async (path) => {
      const upstream = vi.fn().mockResolvedValue(new Response('{"ok":true}', {
        headers: { "Content-Type": "application/json", [NETWORK_HEADER]: MAINNET_NETWORK_ID },
      }));
      vi.stubGlobal("fetch", upstream);
      const response = await worker.fetch(new Request("https://explorer.test" + path, {
        headers: { Authorization: "must-not-forward", Cookie: "must-not-forward" },
      }), environment());
      expect(response.status).toBe(200);
      expect(response.headers.get(NETWORK_HEADER)).toBe(MAINNET_NETWORK_ID);
      expect(response.headers.get("Cache-Control")).toBe("no-store");
      expect(response.headers.get("X-Content-Type-Options")).toBe("nosniff");
      expect(await response.json()).toEqual({ ok: true });
      const [url, options] = upstream.mock.calls[0];
      expect(String(url)).toBe("https://mainnet-explorer-origin.commonfoundry.ai" + path);
      expect(options.headers).toEqual({ Accept: "application/json" });
      expect(options.redirect).toBe("manual");
      expect(options.signal).toBeInstanceOf(AbortSignal);
    },
  );

  it.each([null, "63".repeat(32), MAINNET_NETWORK_ID + "," + MAINNET_NETWORK_ID])(
    "rejects absent, RC, or ambiguous identity %s before forwarding the body", async (pin) => {
      const cancelled = vi.fn();
      const body = new ReadableStream({ cancel: cancelled });
      const headers = new Headers({ "Content-Type": "application/json" });
      if (pin !== null) headers.set(NETWORK_HEADER, pin);
      vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response(body, { headers })));
      const response = await worker.fetch(new Request("https://explorer.test/v1/explorer"), environment());
      expect(response.status).toBe(503);
      expect(await response.json()).toEqual({ error: "explorer_network_identity_rejected" });
      expect(cancelled).toHaveBeenCalledOnce();
    },
  );

  it("checks identity on not-found responses too", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(Response.json({ error: "not found" }, { status: 404 })));
    const response = await worker.fetch(new Request("https://explorer.test/v1/explorer/block/42"), environment());
    expect(response.status).toBe(503);
  });

  it("streams authenticated stale-cursor errors but rejects unidentified ones", async () => {
    const data = { error: "Restart pagination", code: "explorer_cursor_stale", retryable: true };
    const upstream = vi.fn().mockResolvedValueOnce(Response.json(data, { status: 409, headers: { [NETWORK_HEADER]: MAINNET_NETWORK_ID } }))
      .mockResolvedValueOnce(Response.json(data, { status: 409 }));
    vi.stubGlobal("fetch", upstream);
    const request = new Request(`https://explorer.test/v1/explorer/address/${"a1".repeat(32)}/${"d1".repeat(32)}.81.1`);
    const response = await worker.fetch(request, environment());
    expect(response.status).toBe(409);
    expect(await response.json()).toEqual(data);
    expect((await worker.fetch(request, environment())).status).toBe(503);
  });

  it.each(["", "63".repeat(32)])("refuses a missing or incorrect configured mainnet pin", async (pin) => {
    const upstream = vi.fn(); vi.stubGlobal("fetch", upstream);
    const response = await worker.fetch(new Request("https://explorer.test/v1/explorer"), environment({ EXPLORER_EXPECTED_NETWORK_ID: pin }));
    expect(response.status).toBe(503);
    expect(upstream).not.toHaveBeenCalled();
  });

  it.each(["http://example.test", "https://user:secret@example.test", "https://example.test/private", "https://example.test/?key=secret"])(
    "refuses unsafe origin configuration", async (origin) => {
      const upstream = vi.fn(); vi.stubGlobal("fetch", upstream);
      const response = await worker.fetch(new Request("https://explorer.test/v1/explorer"), environment({ EXPLORER_ORIGIN: origin }));
      expect(response.status).toBe(503);
      expect(upstream).not.toHaveBeenCalled();
    },
  );

  it.each(["/v1/wallet", "/v1/status", "/v1/explorer?limit=all"])("never forwards disallowed route %s", async (path) => {
    const upstream = vi.fn(); vi.stubGlobal("fetch", upstream);
    const response = await worker.fetch(new Request("https://explorer.test" + path), environment());
    expect(response.status).toBe(404);
    expect(upstream).not.toHaveBeenCalled();
  });

  it("rejects writes and redirects, and preserves RC compatibility", async () => {
    const upstream = vi.fn(); vi.stubGlobal("fetch", upstream);
    expect((await worker.fetch(new Request("https://explorer.test/v1/explorer", { method: "POST" }), environment())).status).toBe(405);
    expect(upstream).not.toHaveBeenCalled();
    upstream.mockResolvedValue(new Response(null, { status: 302, headers: { Location: "https://other.test" } }));
    expect((await worker.fetch(new Request("https://explorer.test/v1/explorer"), environment())).status).toBe(502);
    upstream.mockResolvedValue(Response.json({ network: "RCNet-1" }));
    const response = await worker.fetch(new Request("https://explorer.test/v1/explorer"), environment({ EXPLORER_NETWORK: "rc", EXPLORER_EXPECTED_NETWORK_ID: "" }));
    expect(await response.json()).toEqual({ network: "RCNet-1" });
  });

  it("gives each page a fresh script nonce and never revalidates it", async () => {
    const seen: Request[] = [];
    const page = () => new Response("<!doctype html>", { headers: { "Content-Type": "text/html", ETag: '"page"' } });
    const env = environment({ ASSETS: { fetch: async (request: Request) => { seen.push(request); return page(); }, connect: () => { throw new Error("unused"); } } as unknown as Fetcher });
    const request = () => new Request("https://explorer.test/block/42", { headers: { "If-None-Match": '"page"', "If-Modified-Since": "Sat, 03 Oct 2026 00:00:00 GMT" } });
    const [first, second] = [await worker.fetch(request(), env), await worker.fetch(request(), env)];
    const nonce = (response: Response) => response.headers.get("Content-Security-Policy")?.match(/script-src 'self' 'nonce-([0-9a-f]{32})' https:\/\/static\.cloudflareinsights\.com;/)?.[1];
    expect(nonce(first)).toBeDefined();
    expect(nonce(second)).toBeDefined();
    expect(nonce(first)).not.toBe(nonce(second));
    expect(first.headers.get("Cache-Control")).toBe("no-store");
    expect(seen.every((sent) => !sent.headers.has("If-None-Match") && !sent.headers.has("If-Modified-Since"))).toBe(true);
  });

  it("serves the total supply from the checked snapshot", async () => {
    const snapshot = { accepted_height: 4721, tip: "ab".repeat(32), total_supply_atoms: "236059876543210" };
    const upstream = vi.fn().mockImplementation(async () => Response.json(snapshot, {
      headers: { [NETWORK_HEADER]: MAINNET_NETWORK_ID },
    }));
    vi.stubGlobal("fetch", upstream);
    const total = await worker.fetch(new Request("https://explorer.test/api/supply/total"), environment());
    expect(total.status).toBe(200);
    expect(total.headers.get("Content-Type")).toBe("text/plain; charset=utf-8");
    expect(total.headers.get("Access-Control-Allow-Origin")).toBe("*");
    expect(await total.text()).toBe("2360598.76543210");
    // The total needs only the snapshot.
    expect(upstream.mock.calls.map(([url]) => String(url))).toEqual(["https://mainnet-explorer-origin.commonfoundry.ai/v1/explorer"]);
    expect(formatCmfd("5")).toBe("0.00000005");
  });

  it("pins the fund addresses to the plan's reward destinations", () => {
    const plan = JSON.parse(readFileSync(new URL("../../../packaging/mainnet/MAINNET-PLAN.json", import.meta.url), "utf8"));
    const destinations = plan.payload.rules.reward_destinations;
    expect(FUND_ADDRESSES).toEqual([
      { label: "steward", address: destinations.steward_xonly_public_key },
      { label: "community", address: destinations.community_xonly_public_key },
    ]);
  });

  it("leaves the steward and community fund balances out of the circulating supply", async () => {
    const tip = "ab".repeat(32);
    const balances: Record<string, string> = { [FUND_ADDRESSES[0].address]: "50000000000000", [FUND_ADDRESSES[1].address]: "9876543210" };
    const upstream = vi.fn().mockImplementation(async (url: URL) => {
      const address = /\/v1\/explorer\/address\/([0-9a-f]{64})\//.exec(String(url))?.[1];
      const body = address
        ? { address, tip, accepted_height: 4721, confirmed_atoms: balances[address] }
        : { accepted_height: 4721, tip, total_supply_atoms: "236059876543210" };
      return Response.json(body, { headers: { [NETWORK_HEADER]: MAINNET_NETWORK_ID } });
    });
    vi.stubGlobal("fetch", upstream);
    const circulating = await worker.fetch(new Request("https://explorer.test/api/supply/circulating"), environment());
    expect(circulating.headers.get("Content-Type")).toBe("text/plain; charset=utf-8");
    expect(await circulating.text()).toBe("1860500.00000000");
    const json = await worker.fetch(new Request("https://explorer.test/api/supply"), environment());
    expect(await json.json()).toMatchObject({
      network: "mainnet", height: 4721, total_supply: "2360598.76543210", total_supply_atoms: "236059876543210",
      circulating_supply: "1860500.00000000", circulating_supply_atoms: "186050000000000", max_supply: null,
      excluded_from_circulating: [
        { label: "steward", address: FUND_ADDRESSES[0].address, balance: "500000.00000000", balance_atoms: "50000000000000" },
        { label: "community", address: FUND_ADDRESSES[1].address, balance: "98.76543210", balance_atoms: "9876543210" },
      ],
    });
    expect(upstream.mock.calls.slice(0, 3).map(([url]) => String(url))).toEqual([
      "https://mainnet-explorer-origin.commonfoundry.ai/v1/explorer",
      // Cursors at block 1's coinbase: no history page, so the node reads no blocks.
      `https://mainnet-explorer-origin.commonfoundry.ai/v1/explorer/address/${FUND_ADDRESSES[0].address}/${tip}.1.0`,
      `https://mainnet-explorer-origin.commonfoundry.ai/v1/explorer/address/${FUND_ADDRESSES[1].address}/${tip}.1.0`,
    ]);
  });

  it("restarts from the snapshot when a block lands before the fund reads", async () => {
    const stale = { code: "explorer_cursor_stale", error: "the chain tip changed", retryable: true };
    const tips = ["ab".repeat(32), "cd".repeat(32)];
    let round = 0;
    const upstream = vi.fn().mockImplementation(async (url: URL) => {
      const headers = { [NETWORK_HEADER]: MAINNET_NETWORK_ID };
      if (String(url).endsWith("/v1/explorer")) {
        round += 1;
        return Response.json({ accepted_height: 4720 + round, tip: tips[round - 1], total_supply_atoms: "300" }, { headers });
      }
      // The first snapshot's tip is already stale when the fund views arrive.
      return round === 1 ? Response.json(stale, { status: 409, headers }) : Response.json({ tip: tips[1], confirmed_atoms: "100" }, { headers });
    });
    vi.stubGlobal("fetch", upstream);
    const circulating = await worker.fetch(new Request("https://explorer.test/api/supply/circulating"), environment());
    expect(await circulating.text()).toBe("0.00000100");
    expect(upstream).toHaveBeenCalledTimes(6);
    expect(String(upstream.mock.calls[5][0])).toBe(`https://mainnet-explorer-origin.commonfoundry.ai/v1/explorer/address/${FUND_ADDRESSES[1].address}/${tips[1]}.1.0`);
    // A tip that keeps moving, or a fund view at another tip, is not published.
    vi.stubGlobal("fetch", vi.fn().mockImplementation(async (url: URL) => String(url).endsWith("/v1/explorer")
      ? Response.json({ accepted_height: 4721, tip: tips[0], total_supply_atoms: "300" }, { headers: { [NETWORK_HEADER]: MAINNET_NETWORK_ID } })
      : Response.json(stale, { status: 409, headers: { [NETWORK_HEADER]: MAINNET_NETWORK_ID } })));
    const moving = await worker.fetch(new Request("https://explorer.test/api/supply"), environment());
    expect(moving.status).toBe(503);
    expect(await moving.json()).toEqual({ error: "supply_unavailable" });
    vi.stubGlobal("fetch", vi.fn().mockImplementation(async (url: URL) => Response.json(
      String(url).endsWith("/v1/explorer")
        ? { accepted_height: 4721, tip: tips[0], total_supply_atoms: "300" }
        : { tip: tips[1], confirmed_atoms: "100" },
      { headers: { [NETWORK_HEADER]: MAINNET_NETWORK_ID } },
    )));
    expect((await worker.fetch(new Request("https://explorer.test/api/supply"), environment())).status).toBe(503);
  });

  it("serves the last TidoEx CMFD/USDT trade", async () => {
    const markets = [{ market_id: "BTC_USDT", last_price: "82160.04" }, { market_id: "CMFD_USDT", last_price: "0.010524", base_volume: "102718.658" }];
    const upstream = vi.fn().mockImplementation(async () => Response.json(markets));
    vi.stubGlobal("fetch", upstream);
    const response = await worker.fetch(new Request("https://explorer.test/api/price"), environment());
    expect(response.status).toBe(200);
    expect(response.headers.get("Access-Control-Allow-Origin")).toBe("*");
    expect(response.headers.get("Cache-Control")).toBe("public, max-age=60");
    expect(await response.json()).toEqual({ market: "CMFD_USDT", exchange: "TidoEx", last_price: "0.010524", quote_currency: "USDT" });
    const [url, options] = upstream.mock.calls[0];
    expect(String(url)).toBe("https://tidoex.com/api/v2/markets?market_id=CMFD_USDT");
    expect(options.redirect).toBe("manual");
  });

  it.each([
    ["no CMFD market", () => Response.json([{ market_id: "BTC_USDT", last_price: "82160.04" }])],
    ["a zero price", () => Response.json([{ market_id: "CMFD_USDT", last_price: "0" }])],
    ["a non-decimal price", () => Response.json([{ market_id: "CMFD_USDT", last_price: "1e-2" }])],
    ["an error status", () => new Response("down", { status: 502 })],
    ["a non-JSON body", () => new Response("<html>")],
  ])("reports no price for %s", async (_, reply) => {
    vi.stubGlobal("fetch", vi.fn().mockImplementation(async () => reply()));
    const response = await worker.fetch(new Request("https://explorer.test/api/price"), environment());
    expect(response.status).toBe(503);
    expect(await response.json()).toEqual({ error: "price_unavailable" });
  });

  it("serves no market price off mainnet", async () => {
    const upstream = vi.fn(); vi.stubGlobal("fetch", upstream);
    expect((await worker.fetch(new Request("https://explorer.test/api/price"), environment({ EXPLORER_NETWORK: "rc" }))).status).toBe(404);
    expect((await worker.fetch(new Request("https://explorer.test/api/price", { method: "POST" }), environment())).status).toBe(405);
    expect(upstream).not.toHaveBeenCalled();
  });

  it("counts the fees burned as the scheduled mint minus the supply", async () => {
    const snapshot = { accepted_height: 5081, tip: "cd".repeat(32), total_supply_atoms: "253628466998978" };
    vi.stubGlobal("fetch", origin(snapshot));
    const json = await worker.fetch(new Request("https://explorer.test/api/supply"), environment());
    expect(await json.json()).toMatchObject({ height: 5081, burned_fees: "1759.90000000", burned_fees_atoms: "175990000000" });
    // A supply above the scheduled mint is inconsistent; report no burn rather than a negative one.
    vi.stubGlobal("fetch", origin({ ...snapshot, total_supply_atoms: "253804456998979" }));
    const inconsistent = await worker.fetch(new Request("https://explorer.test/api/supply"), environment());
    expect(await inconsistent.json()).toMatchObject({ total_supply_atoms: "253804456998979", burned_fees: null, burned_fees_atoms: null });
  });

  it("sums the plan's emission schedule exactly at every height", () => {
    const plan = JSON.parse(readFileSync(new URL("../../../packaging/mainnet/MAINNET-PLAN.json", import.meta.url), "utf8"));
    const policy = plan.payload.rules.monetary_policy;
    const initial = BigInt(policy.initial_subsidy_atoms);
    const tailHeight = BigInt(policy.tail_height);
    const emissionBlocks = tailHeight - 1n;
    const checkpoints = new Set([1n, 2n, 3n, 4880n, 5081n, 1_000_003n, emissionBlocks - 1n, emissionBlocks, tailHeight, tailHeight + 9n]);
    expect(mintedAtoms(0n)).toBe(0n);
    let minted = 0n;
    for (let height = 1n; height <= tailHeight + 9n; height += 1n) {
      minted += height >= tailHeight ? BigInt(policy.tail_subsidy_atoms) : initial * (emissionBlocks - (height - 1n)) / emissionBlocks;
      if (checkpoints.has(height)) expect(mintedAtoms(height)).toBe(minted);
    }
    expect(mintedAtoms(4880n)).toBe(243_773_501_519_624n);
    expect(mintedAtoms(5081n)).toBe(253_804_456_998_978n);
  });

  it("refuses supply from an unidentified or older node", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(Response.json({ accepted_height: 1, tip: "ab".repeat(32) }, {
      headers: { [NETWORK_HEADER]: MAINNET_NETWORK_ID },
    })));
    const missing = await worker.fetch(new Request("https://explorer.test/api/supply/total"), environment());
    expect(missing.status).toBe(503);
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(Response.json({ total_supply_atoms: "1" })));
    expect((await worker.fetch(new Request("https://explorer.test/api/supply"), environment())).status).toBe(503);
    expect((await worker.fetch(new Request("https://explorer.test/api/supply", { method: "POST" }), environment())).status).toBe(405);
  });

  it("does not proxy static routes to the node", async () => {
    const upstream = vi.fn(); vi.stubGlobal("fetch", upstream);
    const response = await worker.fetch(new Request("https://explorer.test/"), environment());
    expect(await response.text()).toBe("static explorer");
    expect(upstream).not.toHaveBeenCalled();
  });
});

describe("rich list", () => {
  const other = "ab".repeat(32);
  const list = (overrides: Record<string, unknown> = {}) => ({
    schema: "CMFD_RICHLIST_V1", height: 14800, block_hash: "cd".repeat(32), generated_at: 1791900000,
    total_supply_atoms: "737100000000000", unspent_outputs: 70300, addresses_with_balance: 4321, unkeyed_atoms: "0",
    verified_against_node: true,
    top: [
      { rank: 1, address: FUND_ADDRESSES[0].address, balance_atoms: "150000000000000", outputs: 14800 },
      { rank: 2, address: other, balance_atoms: "900000000", outputs: 3 },
    ],
    ...overrides,
  });

  it("serves the checked list with the fund labels", async () => {
    const upstream = vi.fn().mockImplementation(async () => Response.json(list()));
    vi.stubGlobal("fetch", upstream);
    const response = await worker.fetch(new Request("https://explorer.test/api/richlist"), environment());
    expect(response.status).toBe(200);
    expect(response.headers.get(NETWORK_HEADER)).toBe(MAINNET_NETWORK_ID);
    expect(response.headers.get("Cache-Control")).toBe("public, max-age=60");
    const body = await response.json() as { top: Record<string, unknown>[]; height: number; total_supply: string };
    expect(body.height).toBe(14800);
    expect(body.total_supply).toBe("7371000.00000000");
    expect(body.top[0]).toEqual({ rank: 1, address: FUND_ADDRESSES[0].address, balance_atoms: "150000000000000", outputs: 14800,
      label: "steward fund", balance: "1500000.00000000" });
    expect(body.top[1].label).toBeNull();
    const [url, options] = upstream.mock.calls[0];
    expect(String(url)).toBe("https://sg-rpc.commonfoundry.ai/stats/richlist.json");
    expect(options.redirect).toBe("manual");
  });

  it("refuses lists that were not checked against the node or are malformed", () => {
    expect(parseRichList(list())).not.toBeNull();
    expect(parseRichList(list({ verified_against_node: false }))).toBeNull();
    expect(parseRichList(list({ schema: "CMFD_RICHLIST_V2" }))).toBeNull();
    expect(parseRichList(list({ top: [{ rank: 2, address: other, balance_atoms: "1", outputs: 1 }] }))).toBeNull();
    expect(parseRichList(list({ top: [{ rank: 1, address: other.toUpperCase(), balance_atoms: "1", outputs: 1 }] }))).toBeNull();
    expect(parseRichList(list({ top: [{ rank: 1, address: other, balance_atoms: "01", outputs: 1 }] }))).toBeNull();
    expect(parseRichList(list({ top: [{ rank: 1, address: other, balance_atoms: "1", outputs: 0 }] }))).toBeNull();
    expect(parseRichList(list({ total_supply_atoms: 5 }))).toBeNull();
    expect(parseRichList([])).toBeNull();
  });

  it("answers 503 for a bad or missing list, and only on mainnet", async () => {
    vi.stubGlobal("fetch", vi.fn().mockImplementation(async () => Response.json(list({ verified_against_node: false }))));
    const unchecked = await worker.fetch(new Request("https://explorer.test/api/richlist"), environment());
    expect(unchecked.status).toBe(503);
    expect(unchecked.headers.get(NETWORK_HEADER)).toBe(MAINNET_NETWORK_ID);
    expect(await unchecked.json()).toEqual({ error: "richlist_unavailable" });
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response("not found", { status: 404 })));
    expect((await worker.fetch(new Request("https://explorer.test/api/richlist"), environment())).status).toBe(503);
    const upstream = vi.fn(); vi.stubGlobal("fetch", upstream);
    const rc = await worker.fetch(new Request("https://explorer.test/api/richlist"), environment({ EXPLORER_NETWORK: "rc", EXPLORER_EXPECTED_NETWORK_ID: "" }));
    expect(rc.status).toBe(404);
    expect((await worker.fetch(new Request("https://explorer.test/api/richlist", { method: "POST" }), environment())).status).toBe(405);
    expect(upstream).not.toHaveBeenCalled();
  });
});

describe("node map", () => {
  const place = (overrides: Record<string, unknown> = {}) => ({
    country: "DE", region: "Bavaria", city: "Munich", lat: 48.1, lon: 11.6, nodes: 3, listening: 1, at_tip: 2, labels: ["Seed"], ...overrides,
  });
  const feed = (overrides: Record<string, unknown> = {}) => ({
    schema: "CMFD_NODES_V1", generated_at: Math.floor(Date.now() / 1000) - 120, window_seconds: 86400, observer: "Singapore relay",
    height: 94328, unlocated: 1,
    places: [place(), place({ country: "SG", region: "", city: "Singapore", lat: 1.35, lon: 103.82, nodes: 1, listening: 1, at_tip: 1, labels: [] })],
    ...overrides,
  });

  it("serves places and counts, and nothing the feed did not promise", async () => {
    const upstream = vi.fn().mockImplementation(async () => Response.json(feed({
      nodes: 99, address: "203.0.113.7", places: [place({ ip: "203.0.113.7", address: "203.0.113.7:29444" })],
    })));
    vi.stubGlobal("fetch", upstream);
    const response = await worker.fetch(new Request("https://explorer.test/api/nodes"), environment());
    expect(response.status).toBe(200);
    expect(response.headers.get(NETWORK_HEADER)).toBe(MAINNET_NETWORK_ID);
    expect(response.headers.get("Cache-Control")).toBe("public, max-age=60");
    const text = await response.text();
    expect(text).not.toContain("203.0.113.7");
    const body = JSON.parse(text) as Record<string, unknown>;
    expect(body).toMatchObject({ network: "mainnet", observer: "Singapore relay", height: 94328, window_seconds: 86400,
      nodes: 3, listening: 1, at_tip: 2, countries: 1, unlocated: 1, places: [place()] });
    expect(body.location_source).toContain("DB-IP");
    const [url, options] = upstream.mock.calls[0];
    expect(String(url)).toBe("https://sg-rpc.commonfoundry.ai/stats/nodes.json");
    expect(options.redirect).toBe("manual");
  });

  it("adds the totals up from the places", async () => {
    vi.stubGlobal("fetch", vi.fn().mockImplementation(async () => Response.json(feed())));
    const body = await (await worker.fetch(new Request("https://explorer.test/api/nodes"), environment())).json() as Record<string, unknown>;
    expect(body).toMatchObject({ nodes: 4, listening: 2, at_tip: 3, countries: 2 });
  });

  it("refuses malformed feeds and any text that holds an address", () => {
    expect(parseNodes(feed())).not.toBeNull();
    expect(parseNodes(feed({ places: [] }))).not.toBeNull();
    expect(parseNodes(feed({ schema: "CMFD_NODES_V2" }))).toBeNull();
    expect(parseNodes(feed({ observer: "" }))).toBeNull();
    expect(parseNodes(feed({ observer: "relay at 203.0.113.7" }))).toBeNull();
    expect(parseNodes(feed({ window_seconds: 0 }))).toBeNull();
    expect(parseNodes(feed({ height: "94328" }))).toBeNull();
    expect(parseNodes(feed({ places: Array.from({ length: 2001 }, () => place()) }))).toBeNull();
    for (const bad of [{ country: "de" }, { country: "DEU" }, { city: "203.0.113.7" }, { region: "x".repeat(81) }, { lat: 90.5 }, { lon: -181 },
      { lat: "48.1" }, { lat: Number.NaN }, { nodes: 0 }, { nodes: 1.5 }, { listening: 4 }, { at_tip: 4 }, { labels: "Seed" },
      { labels: [""] }, { labels: ["203.0.113.7"] }, { labels: ["a", "b", "c", "d"] }]) {
      expect(parseNodes(feed({ places: [place(bad)] }))).toBeNull();
    }
    expect(parseNodes(feed({ places: [null] }))).toBeNull();
    expect(parseNodes([])).toBeNull();
  });

  it("answers 503 for a stale, bad or missing feed, and only on mainnet", async () => {
    vi.stubGlobal("fetch", vi.fn().mockImplementation(async () => Response.json(feed({ generated_at: Math.floor(Date.now() / 1000) - 16 * 60 }))));
    const stale = await worker.fetch(new Request("https://explorer.test/api/nodes"), environment());
    expect(stale.status).toBe(503);
    expect(stale.headers.get(NETWORK_HEADER)).toBe(MAINNET_NETWORK_ID);
    expect(await stale.json()).toEqual({ error: "nodes_unavailable" });
    vi.stubGlobal("fetch", vi.fn().mockImplementation(async () => Response.json(feed({ schema: "other" }))));
    expect((await worker.fetch(new Request("https://explorer.test/api/nodes"), environment())).status).toBe(503);
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response("not found", { status: 404 })));
    expect((await worker.fetch(new Request("https://explorer.test/api/nodes"), environment())).status).toBe(503);
    const upstream = vi.fn(); vi.stubGlobal("fetch", upstream);
    const rc = await worker.fetch(new Request("https://explorer.test/api/nodes"), environment({ EXPLORER_NETWORK: "rc", EXPLORER_EXPECTED_NETWORK_ID: "" }));
    expect(rc.status).toBe(404);
    expect((await worker.fetch(new Request("https://explorer.test/api/nodes", { method: "POST" }), environment())).status).toBe(405);
    expect(upstream).not.toHaveBeenCalled();
  });
});

describe("mining figures", () => {
  const snapshot = {
    accepted_height: 85674,
    tip: "0d7af03de7fbf503efc7730f7d4db4d466b9a70355d30b563c2af680023be3c6",
    expected_target: "0000d3d7e4e90443a789b08fad20f8378e66b294c0f5a5fa961f209eb5af78a8",
    proof_of_work: "ForgeMatrix-v4 transparent BaseFold",
    latest_blocks: [{ height: 85674, timestamp: 1796188754 }, { height: 85673, timestamp: 1796188731 }],
  };

  it("serves the next block's difficulty, implied network rate and reward", async () => {
    const upstream = origin(snapshot); vi.stubGlobal("fetch", upstream);
    const response = await worker.fetch(new Request("https://explorer.test/api/mining"), environment());
    expect(response.status).toBe(200);
    expect(response.headers.get("Access-Control-Allow-Origin")).toBe("*");
    expect(response.headers.get("Cache-Control")).toBe("public, max-age=30");
    const { definition, ...figures } = await response.json() as Record<string, unknown>;
    expect(figures).toEqual({
      network: "mainnet",
      height: 85674,
      tip: snapshot.tip,
      last_block_time: 1796188754,
      algorithm: "ForgeMatrix-v4 transparent BaseFold",
      target: snapshot.expected_target,
      difficulty: 79196,
      network_hashrate: 79196 / 60,
      hashrate_unit: "FW/s",
      block_time_seconds: 60,
      next_block_height: 85675,
      block_reward: "483.69977168",
      block_reward_atoms: "48369977168",
      miner_reward: "338.58984018",
      miner_reward_atoms: "33858984018",
    });
    expect(definition).toContain("floor(2^256 / (target + 1))");
    // Only the snapshot is read.
    expect(upstream.mock.calls.map(([url]) => String(url))).toEqual(["https://mainnet-explorer-origin.commonfoundry.ai/v1/explorer"]);
  });

  it("follows the plan's emission schedule and fund shares", () => {
    const plan = JSON.parse(readFileSync(new URL("../../../packaging/mainnet/MAINNET-PLAN.json", import.meta.url), "utf8"));
    const policy = plan.payload.rules.monetary_policy;
    expect(plan.payload.rules.consensus.target_spacing_seconds).toBe(60);
    const tailHeight = BigInt(policy.tail_height);
    const emissionBlocks = tailHeight - 1n;
    for (const height of [1n, 2n, 85_674n, 1_000_003n, emissionBlocks, tailHeight, tailHeight + 9n]) {
      const tail = height >= tailHeight;
      const subsidy = tail ? BigInt(policy.tail_subsidy_atoms)
        : BigInt(policy.initial_subsidy_atoms) * (emissionBlocks - (height - 1n)) / emissionBlocks;
      const funds = tail ? 0n
        : subsidy * BigInt(policy.steward_percent) / 100n + subsidy * BigInt(policy.community_percent) / 100n;
      expect(blockReward(height)).toEqual({ subsidy, miner: subsidy - funds });
    }
    // Mainnet block 85,674 created exactly this coinbase.
    expect(blockReward(85_674n)).toEqual({ subsidy: 48_369_996_194n, miner: 33_858_997_337n });
    expect(blockReward(emissionBlocks)).toEqual({ subsidy: 19_025n, miner: 13_318n });
    expect(blockReward(tailHeight)).toEqual({ subsidy: 500_000_000n, miner: 500_000_000n });
  });

  it("leaves out the last block time when the newest block is not the tip", async () => {
    vi.stubGlobal("fetch", origin({ ...snapshot, latest_blocks: [{ height: 85673, timestamp: 1796188731 }] }));
    const response = await worker.fetch(new Request("https://explorer.test/api/mining"), environment());
    expect((await response.json() as Record<string, unknown>).last_block_time).toBeNull();
  });

  it("answers 503 without a usable target, and only on mainnet", async () => {
    for (const expected_target of [undefined, "0".repeat(64), "zz".repeat(32), "abcd"]) {
      vi.stubGlobal("fetch", origin({ ...snapshot, expected_target }));
      const response = await worker.fetch(new Request("https://explorer.test/api/mining"), environment());
      expect(response.status).toBe(503);
      expect(await response.json()).toEqual({ error: "mining_unavailable" });
    }
    const upstream = vi.fn(); vi.stubGlobal("fetch", upstream);
    const rc = await worker.fetch(new Request("https://explorer.test/api/mining"), environment({ EXPLORER_NETWORK: "rc" }));
    expect(rc.status).toBe(404);
    expect((await worker.fetch(new Request("https://explorer.test/api/mining", { method: "POST" }), environment())).status).toBe(405);
    expect(upstream).not.toHaveBeenCalled();
  });
});
