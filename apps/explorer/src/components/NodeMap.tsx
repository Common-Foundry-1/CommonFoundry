import { ArrowLeft, Minus, Plus, RotateCcw } from "lucide-react";
import { useEffect, useRef, useState, type CSSProperties, type PointerEvent } from "react";
import { formatAge } from "../format";
import type { NodeMap as NodeMapData, NodePlace } from "../types";

type Outline = typeof import("./worldOutline");
type View = { k: number; x: number; y: number };

const MAX_ZOOM = 12;
const countryName = new Intl.DisplayNames(["en"], { type: "region" });
const plural = (count: number, one: string, many = `${one}s`) => `${count.toLocaleString()} ${count === 1 ? one : many}`;

/** City, region and country, without the empty or repeated ones: a place published without a city starts at its region. */
function placeParts(place: NodePlace): string[] {
  const country = countryName.of(place.country) ?? place.country;
  return [place.city, place.region, country].filter((part, index, parts) => part && parts.indexOf(part) === index);
}

/** "Munich, Bavaria, Germany". */
export const placeName = (place: NodePlace) => placeParts(place).join(", ");

const placeKey = (place: NodePlace) => `${place.country}/${place.region}/${place.city}/${place.lat}/${place.lon}`;

/** On-screen diameter of a place's dot in pixels: its area follows the node count. */
export const dotSize = (nodes: number) => Math.min(44, 9 * Math.sqrt(nodes));

function WorldMap({ outline, places, selected, onSelect }: {
  outline: Outline; places: NodePlace[]; selected: number | null; onSelect: (index: number | null) => void;
}) {
  const { WIDTH, HEIGHT, project } = outline;
  const [view, setView] = useState<View>({ k: 1, x: 0, y: 0 });
  const [hovered, setHovered] = useState<number | null>(null);
  const svg = useRef<SVGSVGElement>(null);
  const drag = useRef<{ x: number; y: number; view: View } | null>(null);
  const moved = useRef(false);

  const clamp = ({ k, x, y }: View): View => ({
    k, x: Math.min(0, Math.max(WIDTH * (1 - k), x)), y: Math.min(0, Math.max(HEIGHT * (1 - k), y)),
  });
  const zoomAt = (current: View, factor: number, cx: number, cy: number): View => {
    const k = Math.min(MAX_ZOOM, Math.max(1, current.k * factor));
    return clamp({ k, x: cx - (cx - current.x) * (k / current.k), y: cy - (cy - current.y) * (k / current.k) });
  };
  const onScreen = (index: number, current: View) => {
    const [x, y] = project(places[index].lon, places[index].lat);
    return [x * current.k + current.x, y * current.k + current.y];
  };
  const visible = ([x, y]: number[]) => x >= 0 && x <= WIDTH && y >= 0 && y <= HEIGHT;

  // The buttons zoom around the chosen place, or the middle of the view when nothing is chosen.
  const zoomBy = (factor: number) => setView((current) => {
    const focus = selected === null ? null : onScreen(selected, current);
    const [cx, cy] = focus && visible(focus) ? focus : [WIDTH / 2, HEIGHT / 2];
    return zoomAt(current, factor, cx, cy);
  });

  // A place chosen from the table may be outside a zoomed view: bring it to the middle.
  useEffect(() => {
    if (selected === null) return;
    setView((current) => {
      if (visible(onScreen(selected, current))) return current;
      const [x, y] = project(places[selected].lon, places[selected].lat);
      return clamp({ k: current.k, x: WIDTH / 2 - x * current.k, y: HEIGHT / 2 - y * current.k });
    });
  }, [selected]);

  // Plain scrolling moves the page; Ctrl or ⌘ with the wheel (a trackpad pinch) zooms the map.
  useEffect(() => {
    const element = svg.current;
    if (!element) return;
    const onWheel = (event: WheelEvent) => {
      if (!event.ctrlKey && !event.metaKey) return;
      event.preventDefault();
      const box = element.getBoundingClientRect();
      const cx = ((event.clientX - box.left) / box.width) * WIDTH, cy = ((event.clientY - box.top) / box.height) * HEIGHT;
      setView((current) => zoomAt(current, Math.exp(-event.deltaY * 0.01), cx, cy));
    };
    element.addEventListener("wheel", onWheel, { passive: false });
    return () => element.removeEventListener("wheel", onWheel);
  }, []);

  const startDrag = (event: PointerEvent<SVGSVGElement>) => {
    moved.current = false;
    if (event.button === 0) drag.current = { x: event.clientX, y: event.clientY, view };
  };
  const moveDrag = (event: PointerEvent<SVGSVGElement>) => {
    const start = drag.current;
    if (!start) return;
    const scale = WIDTH / event.currentTarget.getBoundingClientRect().width;
    const dx = (event.clientX - start.x) * scale, dy = (event.clientY - start.y) * scale;
    if (Math.abs(dx) + Math.abs(dy) > 4 * scale) moved.current = true;
    if (moved.current) setView(clamp({ k: start.view.k, x: start.view.x + dx, y: start.view.y + dy }));
  };
  const endDrag = () => { drag.current = null; };
  const choose = (index: number | null) => { if (!moved.current) onSelect(index === selected ? null : index); };

  const shown = hovered ?? selected;
  const tip = shown === null ? null : onScreen(shown, view);
  const place = shown === null ? null : places[shown];

  return <div className="node-map">
    <svg ref={svg} className={view.k > 1 ? "is-zoomed" : undefined} viewBox={`0 0 ${WIDTH} ${HEIGHT}`} role="img"
      aria-label={`World map with ${plural(places.length, "place")} where nodes were seen. The table below lists them.`}
      onPointerDown={startDrag} onPointerMove={moveDrag} onPointerUp={endDrag} onPointerLeave={endDrag} onPointerCancel={endDrag}
      onClick={() => choose(null)}>
      <g transform={`translate(${view.x} ${view.y}) scale(${view.k})`}>
        <path className="node-map-sphere" d={outline.SPHERE} />
        <path className="node-map-graticule" d={outline.GRATICULE} />
        <path className="node-map-land" d={outline.LAND} />
        <path className="node-map-borders" d={outline.BORDERS} />
        {places.map((item, index) => {
          const [x, y] = project(item.lon, item.lat);
          const dot = `M${x.toFixed(2)} ${y.toFixed(2)}h.01`;
          const size = dotSize(item.nodes);
          const ringed = item.labels.length > 0;
          return <g key={placeKey(item)} className={`node-marker${index === shown ? " is-active" : ""}`}
            onPointerEnter={() => setHovered(index)} onPointerLeave={() => setHovered(null)}
            onClick={(event) => { event.stopPropagation(); choose(index); }}>
            {ringed && <path className="node-marker-ring" d={dot} strokeWidth={size + 10} />}
            <path className="node-marker-gap" d={dot} strokeWidth={size + (ringed ? 6 : 4)} />
            <path className="node-marker-dot" d={dot} strokeWidth={size} />
            <path className="node-marker-hit" d={dot} strokeWidth={size + 16} />
          </g>;
        })}
      </g>
    </svg>
    <div className="node-map-zoom">
      <button type="button" onClick={() => zoomBy(1.6)} disabled={view.k >= MAX_ZOOM} aria-label="Zoom in"><Plus size={16} /></button>
      <button type="button" onClick={() => zoomBy(1 / 1.6)} disabled={view.k <= 1} aria-label="Zoom out"><Minus size={16} /></button>
      <button type="button" onClick={() => setView({ k: 1, x: 0, y: 0 })} disabled={view.k <= 1} aria-label="Show the whole world"><RotateCcw size={15} /></button>
    </div>
    {place && tip && visible(tip) && <div
      className={`node-tooltip${tip[0] < WIDTH * 0.35 ? " at-left" : tip[0] > WIDTH * 0.65 ? " at-right" : ""}${tip[1] < HEIGHT * 0.3 ? " below" : ""}`}
      style={{ left: `${(tip[0] / WIDTH) * 100}%`, top: `${(tip[1] / HEIGHT) * 100}%`, "--lift": `${dotSize(place.nodes) / 2 + 10}px` } as CSSProperties}>
      <strong>{placeName(place)}</strong>
      <span>{plural(place.nodes, "node")} · {place.listening.toLocaleString()} listening · {place.at_tip.toLocaleString()} at the tip</span>
      {place.labels.length > 0 && <em>{place.labels.join(" · ")}</em>}
    </div>}
  </div>;
}

export function NodeMap({ map, onBack }: { map: NodeMapData; onBack: () => void }) {
  const [outline, setOutline] = useState<Outline | null>(null);
  const [selected, setSelected] = useState<number | null>(null);
  const section = useRef<HTMLElement>(null);
  // The coastlines are a large file that only this page needs.
  useEffect(() => { void import("./worldOutline").then((loaded) => setOutline(loaded)); }, []);

  const hours = Math.round(map.window_seconds / 3600);
  const showOnMap = (index: number) => { setSelected(index); section.current?.scrollIntoView({ behavior: "smooth", block: "nearest" }); };

  return <main className="detail-main">
    <button className="back-button" type="button" onClick={onBack}><ArrowLeft size={15} /> Explorer overview</button>
    <section className="detail-hero"><div><p className="eyebrow">Mainnet network</p><h1>Node map</h1><p>{plural(map.nodes, "node")} in {plural(map.countries, "country", "countries")}, seen by the {map.observer} in the last {hours} hours</p></div></section>
    <dl className="node-stats">
      <div><dt>Nodes seen</dt><dd>{map.nodes.toLocaleString()}</dd></div>
      <div><dt>Listening</dt><dd>{map.listening.toLocaleString()}</dd></div>
      <div><dt>At the chain tip</dt><dd>{map.at_tip.toLocaleString()}</dd></div>
      <div><dt>Countries</dt><dd>{map.countries.toLocaleString()}</dd></div>
    </dl>
    <section ref={section} className="data-section node-map-section" aria-label="Where nodes are">
      <div className="section-heading"><div><p className="eyebrow">Last {hours} hours</p><h2>Where nodes are</h2></div><span>Block #{map.height.toLocaleString()} · updated {formatAge(map.generated_at)}</span></div>
      {outline
        ? <WorldMap outline={outline} places={map.places} selected={selected} onSelect={setSelected} />
        : <p className="node-map-loading" role="status">Loading the map…</p>}
      <p className="node-map-legend">
        <span><i className="node-key" />A place with nodes; a larger dot means more</span>
        <span><i className="node-key ringed" />Includes a node run by the project</span>
        <span className="node-map-hint">Zoom with the buttons or Ctrl + scroll; drag to move</span>
      </p>
    </section>
    <section className="data-section node-table-section" aria-label="Nodes by place">
      <div className="section-heading"><div><p className="eyebrow">{plural(map.places.length, "place")}</p><h2>Nodes by place</h2></div>{map.unlocated > 0 && <span>{plural(map.unlocated, "more node")} could not be placed</span>}</div>
      <div className="richlist-scroll"><table className="richlist-table node-table">
        <thead><tr><th scope="col">Place</th><th scope="col">Nodes</th><th scope="col">Listening</th><th scope="col">At tip</th></tr></thead>
        <tbody>{map.places.map((place, index) => {
          const [first, ...rest] = placeParts(place);
          return <tr key={placeKey(place)} className={index === selected ? "is-selected" : undefined}>
            <td><button type="button" className="node-place-link" onClick={() => showOnMap(index)} aria-label={`Show ${placeName(place)} on the map`}>{first}</button>{place.labels.map((label) => <span key={label} className="richlist-label">{label}</span>)}{rest.length > 0 && <small>{rest.join(", ")}</small>}</td>
            <td><strong>{place.nodes.toLocaleString()}</strong></td>
            <td>{place.listening.toLocaleString()}</td>
            <td>{place.at_tip.toLocaleString()}</td>
          </tr>;
        })}</tbody>
      </table></div>
    </section>
    <p className="address-scope">A node is counted when it completed a session with the {map.observer} in the last {hours} hours. Listening nodes are those the {map.observer} reached at their own port; the rest connected to it. A node is at the tip when its latest session, in the past five minutes, showed it within five blocks of the {map.observer}. One node keeps a short peer list, and nodes that share an address count once, so the real numbers are higher. Places are estimates from an IP location database and can be wrong. No address is published. <a href="https://db-ip.com" target="_blank" rel="noopener noreferrer">IP Geolocation by DB-IP</a>.</p>
  </main>;
}
