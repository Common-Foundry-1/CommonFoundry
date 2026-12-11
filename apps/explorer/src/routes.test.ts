import { expect, test } from "vitest";
import { parseRoute, viewPath } from "./routes";
import { addressFixture, fixtureAddress } from "./test/addressFixture";

test("parses the pages the explorer serves from a path", () => {
  expect(parseRoute("/")).toEqual({ kind: "overview" });
  expect(parseRoute("")).toEqual({ kind: "overview" });
  expect(parseRoute(`/address/${fixtureAddress.toUpperCase()}`)).toEqual({ kind: "address", address: fixtureAddress });
  expect(parseRoute(`/address/${fixtureAddress}/`)).toEqual({ kind: "address", address: fixtureAddress });
  expect(parseRoute("/block/42")).toEqual({ kind: "block", query: "42" });
  expect(parseRoute(`/block/${fixtureAddress}`)).toEqual({ kind: "block", query: fixtureAddress });
  expect(parseRoute(`/tx/${fixtureAddress}`)).toEqual({ kind: "transaction", txid: fixtureAddress });
  expect(parseRoute(`/transaction/${fixtureAddress}`)).toEqual({ kind: "transaction", txid: fixtureAddress });
  expect(parseRoute("/richlist")).toEqual({ kind: "richlist" });
  expect(parseRoute("/richlist/")).toEqual({ kind: "richlist" });
  expect(parseRoute("/nodes")).toEqual({ kind: "nodes" });
});

test("rejects paths that name nothing", () => {
  for (const path of ["/address", "/address/abc", `/address/${fixtureAddress}/extra`, "/wallet/" + fixtureAddress,
    "/block/18446744073709551616", "/block/-1", "/block/1e3", "/tx/42", "/address/%E0%A4%A", "/nope", "/richlist/1", "/RichList", "/nodes/1"]) {
    expect(parseRoute(path), path).toBeNull();
  }
});

test("view paths round-trip through the parser", () => {
  const address = addressFixture({ address: fixtureAddress.toUpperCase() });
  expect(viewPath({ kind: "overview" })).toBe("/");
  expect(parseRoute(viewPath({ kind: "richlist", richlist: { height: 1, block_hash: "ab".repeat(32), generated_at: 1, total_supply_atoms: "1", addresses_with_balance: 1, top: [] } }))).toEqual({ kind: "richlist" });
  expect(parseRoute(viewPath({ kind: "nodes", nodes: { generated_at: 1, window_seconds: 86400, observer: "relay", height: 1, nodes: 0, listening: 0, at_tip: 0, countries: 0, unlocated: 0, places: [] } }))).toEqual({ kind: "nodes" });
  expect(parseRoute(viewPath({ kind: "address", address }))).toEqual({ kind: "address", address: fixtureAddress });
});
