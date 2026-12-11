import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, test, vi } from "vitest";
import { dotSize, NodeMap, placeName } from "./NodeMap";
import { project } from "./worldOutline";
import { isNodeMap } from "../validation";
import type { NodeMap as NodeMapData } from "../types";

const map: NodeMapData = {
  generated_at: Math.floor(Date.now() / 1000) - 120, window_seconds: 86400, observer: "Singapore relay", height: 94328,
  nodes: 5, listening: 2, at_tip: 3, countries: 3, unlocated: 1,
  places: [
    { country: "DE", region: "Bavaria", city: "Munich", lat: 48.1, lon: 11.6, nodes: 3, listening: 1, at_tip: 2, labels: ["Seed"] },
    { country: "SG", region: "", city: "Singapore", lat: 1.35, lon: 103.82, nodes: 1, listening: 1, at_tip: 1, labels: [] },
    { country: "US", region: "Wisconsin", city: "", lat: 44, lon: -90, nodes: 1, listening: 0, at_tip: 0, labels: [] },
  ],
};

test("puts places where the Natural Earth projection does", () => {
  // Reference positions from d3-geo's geoNaturalEarth1 on the same 960 x 480 canvas.
  for (const [lon, lat, x, y] of [[103.82, 1.35, 739.53, 236.1], [-90.2, 38.63, 270.76, 127.86], [11.6, 48.1, 505.69, 100.73]]) {
    const [px, py] = project(lon, lat);
    expect(px).toBeCloseTo(x, 1);
    expect(py).toBeCloseTo(y, 1);
  }
});

test("names a place and sizes its dot by area", () => {
  expect(map.places.map(placeName)).toEqual(["Munich, Bavaria, Germany", "Singapore", "Wisconsin, United States"]);
  expect(dotSize(4)).toBe(2 * dotSize(1));
  expect(dotSize(10_000)).toBe(44);
});

test("accepts a node map only when its totals match its places", () => {
  expect(isNodeMap(map)).toBe(true);
  expect(isNodeMap({ ...map, nodes: 6 })).toBe(false);
  expect(isNodeMap({ ...map, places: [{ ...map.places[0], country: "de" }, ...map.places.slice(1)] })).toBe(false);
  expect(isNodeMap({ ...map, places: [{ ...map.places[0], lat: 91 }, ...map.places.slice(1)] })).toBe(false);
  expect(isNodeMap({ ...map, listening: 5, places: [{ ...map.places[0], listening: 4 }, ...map.places.slice(1)] })).toBe(false);
});

test("shows the counts, the places and the map, and points a place out", async () => {
  Element.prototype.scrollIntoView = vi.fn();
  const { container } = render(<NodeMap map={map} onBack={vi.fn()} />);
  expect(screen.getByRole("heading", { name: "Node map" })).toBeInTheDocument();
  expect(screen.getByText("5 nodes in 3 countries, seen by the Singapore relay in the last 24 hours")).toBeInTheDocument();
  expect(screen.getByText("Block #94,328 · updated 2m ago")).toBeInTheDocument();
  expect(screen.getByText("1 more node could not be placed")).toBeInTheDocument();
  expect(screen.getByText("Seed")).toBeInTheDocument();
  expect(screen.getByRole("link", { name: "IP Geolocation by DB-IP" })).toHaveAttribute("href", "https://db-ip.com");
  expect(screen.getAllByRole("row").map((row) => row.textContent)).toEqual(
    ["PlaceNodesListeningAt tip", "MunichSeedBavaria, Germany312", "Singapore111", "WisconsinUnited States100"]);

  await screen.findByRole("img", { name: /3 places where nodes were seen/ });
  expect(container.querySelectorAll(".node-marker")).toHaveLength(3);
  expect(container.querySelectorAll(".node-marker-ring")).toHaveLength(1);
  expect(container.querySelector(".node-tooltip")).toBeNull();

  await userEvent.click(screen.getByRole("button", { name: "Show Munich, Bavaria, Germany on the map" }));
  expect(container.querySelector(".node-tooltip")).toHaveTextContent("Munich, Bavaria, Germany3 nodes · 1 listening · 2 at the tipSeed");
  expect(container.querySelectorAll(".node-marker.is-active")).toHaveLength(1);
  expect(container.querySelector("tr.is-selected")).toHaveTextContent("Munich");

  await userEvent.click(screen.getByRole("button", { name: "Zoom in" }));
  expect(screen.getByRole("button", { name: "Zoom out" })).toBeEnabled();
  await userEvent.click(screen.getByRole("button", { name: "Show the whole world" }));
  expect(screen.getByRole("button", { name: "Zoom out" })).toBeDisabled();
});
