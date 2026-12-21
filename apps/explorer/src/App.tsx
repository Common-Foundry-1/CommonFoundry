import { useCallback, useEffect, useRef, useState } from "react";
import { AlertTriangle, LoaderCircle } from "lucide-react";
import { ExplorerRequestError, loadAddress, loadBlock, loadExplorer, loadNodeMap, loadRichList, loadTransaction, MAINNET_MODE } from "./api";
import { ADDRESS_HASH, CHECKSUMMED_ADDRESS } from "../shared/address";
import { addressErrorSentence, decode, hrpForNetwork } from "./lib/addressCodec";
import { demoBlock } from "./demoData";
import { parseRoute, viewPath, type ExplorerRoute } from "./routes";
import type { ExplorerBlock, ExplorerSearchKind, ExplorerSnapshot, ExplorerTransaction, ExplorerView } from "./types";
import { AddressDetail } from "./components/AddressDetail";
import { BlockDetail, TransactionDetail } from "./components/DetailViews";
import { Header } from "./components/Header";
import { NodeMap } from "./components/NodeMap";
import { Overview } from "./components/Overview";
import { RichList } from "./components/RichList";

type NavigationOptions = { replace?: boolean; path?: string };

export default function App() {
  const [snapshot, setSnapshot] = useState<ExplorerSnapshot | null>(null);
  const [preview, setPreview] = useState(false);
  const [view, setView] = useState<ExplorerView>({ kind: "overview" });
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  // A deep link such as /address/<hash> shows the lookup state instead of flashing the overview.
  const [navigating, setNavigating] = useState(() => {
    const route = parseRoute(window.location.pathname);
    return route !== null && route.kind !== "overview";
  });
  const refreshVersion = useRef(0);
  const refreshInFlight = useRef(false);
  const navigationVersion = useRef(0);
  const networkId = useRef<string | null>(null);
  const routedInitialPath = useRef(false);
  const locatedPath = useRef(window.location.pathname);

  /** Moves the address bar to `path` without reloading; `replace` rewrites the current history entry. */
  const syncLocation = useCallback((path: string, replace: boolean) => {
    // The URL is left alone until its deep link has been opened, so a retry after an outage still lands on it.
    if (!routedInitialPath.current) return;
    locatedPath.current = path;
    if (window.location.pathname === path) {
      if (window.location.hash) window.history.replaceState(null, "", path);
      return;
    }
    if (replace) window.history.replaceState(null, "", path);
    else window.history.pushState(null, "", path);
  }, []);

  const showOverview = useCallback(() => {
    navigationVersion.current += 1; setNavigating(false); setView({ kind: "overview" });
    syncLocation("/", true);
  }, [syncLocation]);

  const refresh = useCallback(async (force = false) => {
    if (refreshInFlight.current && !force) return;
    refreshInFlight.current = true;
    const version = ++refreshVersion.current;
    try {
      const loaded = await loadExplorer();
      if (version !== refreshVersion.current) return;
      if (loaded.preview || (networkId.current && networkId.current !== loaded.data.network_id)) showOverview();
      networkId.current = loaded.data.network_id;
      setSnapshot(loaded.data); setPreview(loaded.preview); setError(null);
    } catch (reason) {
      if (version !== refreshVersion.current) return;
      showOverview(); setSnapshot(null); setPreview(false);
      setError(reason instanceof Error ? reason.message : "The explorer node is unavailable.");
    } finally {
      if (version === refreshVersion.current) { refreshInFlight.current = false; setLoading(false); }
    }
  }, [showOverview]);

  useEffect(() => {
    void refresh();
    // Every API poll is a billed Worker invocation; skip hidden tabs and catch up when shown.
    const refreshIfVisible = () => { if (!document.hidden) void refresh(); };
    const timer = window.setInterval(refreshIfVisible, 30_000);
    document.addEventListener("visibilitychange", refreshIfVisible);
    return () => {
      window.clearInterval(timer); document.removeEventListener("visibilitychange", refreshIfVisible);
      refreshVersion.current += 1; navigationVersion.current += 1; refreshInFlight.current = false;
    };
  }, [refresh]);

  const navigate = async (load: () => Promise<ExplorerView>, options: NavigationOptions = {}) => {
    const version = ++navigationVersion.current;
    setError(null); setNavigating(true);
    try {
      const next = await load();
      if (version !== navigationVersion.current) return;
      setView(next); syncLocation(options.path ?? viewPath(next), options.replace ?? false);
      window.scrollTo({ top: 0, behavior: "smooth" });
    } catch (reason) {
      if (version !== navigationVersion.current) return;
      setView({ kind: "overview" }); syncLocation("/", true);
      setError(reason instanceof Error ? reason.message : "The requested chain data is unavailable.");
    } finally {
      if (version === navigationVersion.current) setNavigating(false);
    }
  };

  const openBlock = (block: ExplorerBlock | string, options: NavigationOptions = {}) => navigate(async () => ({
    kind: "block", block: preview && typeof block !== "string" ? demoBlock(block) : await loadBlock(typeof block === "string" ? block : block.block_id, preview),
  }), { ...options, path: typeof block === "string" && /^\d+$/.test(block) ? `/block/${block}` : options.path });
  // A transaction opened from a list keeps the validated height that list was read with.
  const openTransaction = (transaction: ExplorerTransaction | string, validated?: number | null, options: NavigationOptions = {}) => navigate(async () => ({
    kind: "transaction", transaction: typeof transaction === "string" ? await loadTransaction(transaction, preview) : { ...transaction, validated_height: validated },
  }), options);
  const openAddress = (address: string, options: NavigationOptions = {}) => navigate(async () => ({
    kind: "address", address: await loadAddress(address, null, preview),
  }), options);
  const openRichList = (options: NavigationOptions = {}) => navigate(async () => ({
    kind: "richlist", richlist: await loadRichList(preview),
  }), options);
  const openNodes = (options: NavigationOptions = {}) => navigate(async () => ({
    kind: "nodes", nodes: await loadNodeMap(preview),
  }), options);

  const openRoute = (route: ExplorerRoute, replace: boolean) => {
    switch (route.kind) {
      case "overview": navigationVersion.current += 1; setNavigating(false); setError(null); setView({ kind: "overview" }); syncLocation("/", replace); return;
      case "block": void openBlock(route.query, { replace }); return;
      case "transaction": void openTransaction(route.txid, undefined, { replace }); return;
      case "address": void openAddress(route.address, { replace }); return;
      case "richlist": void openRichList({ replace }); return;
      case "nodes": void openNodes({ replace }); return;
    }
  };
  const openRouteRef = useRef(openRoute);
  openRouteRef.current = openRoute;

  // Open the page named by the URL once live data is available, e.g. a shared /address/<hash> link.
  useEffect(() => {
    if (!snapshot || routedInitialPath.current) return;
    routedInitialPath.current = true;
    const route = parseRoute(window.location.pathname);
    if (route) openRoute(route, true);
    else { setNavigating(false); syncLocation("/", true); }
  }, [snapshot]);

  // Refresh the open chain detail only when its context changes. A height
  // route follows that height, while an ID route must keep the original ID.
  const lastSnapshot = useRef<ExplorerSnapshot | null>(null);
  const detailRefresh = useRef(0);
  const openView = useRef(view);
  openView.current = view;
  useEffect(() => {
    const previous = lastSnapshot.current;
    lastSnapshot.current = snapshot;
    if (!snapshot || !previous || preview || navigating || previous.network_id !== snapshot.network_id) return;
    const route = parseRoute(window.location.pathname);
    if (!route || (route.kind !== "block" && route.kind !== "transaction")) return;
    // Mempool changes matter only to a transaction that is still pending.
    const open = openView.current;
    const pending = open.kind === "transaction" && open.transaction.status === "mempool";
    if (previous.tip === snapshot.tip && previous.validated_height === snapshot.validated_height
      && (!pending || previous.mempool_transactions === snapshot.mempool_transactions)) return;

    // The newest request wins. A later snapshot that needs no reload leaves
    // the request in flight running instead of cancelling it.
    const request = ++detailRefresh.current;
    const version = navigationVersion.current;
    const current = () => request === detailRefresh.current && version === navigationVersion.current;
    const update = async () => {
      try {
        const next: ExplorerView = route.kind === "block"
          ? { kind: "block", block: await loadBlock(route.query, false) }
          : { kind: "transaction", transaction: await loadTransaction(route.txid, false) };
        if (current()) setView(next);
      } catch (reason) {
        // Only a detail that no longer exists leaves the page. On an outage
        // or timeout, keep the view and try again on the next change.
        if (!current() || !(reason instanceof ExplorerRequestError && reason.status === 404)) return;
        showOverview();
        setError(reason.message || "This chain detail is no longer available.");
      }
    };
    void update();
  }, [snapshot, showOverview]);

  // Browser back/forward: reopen the page for the restored path; hash-only changes keep the current page.
  useEffect(() => {
    const onPopState = () => {
      // Hash-only changes, such as the overview section links, keep the current page.
      if (!routedInitialPath.current || window.location.pathname === locatedPath.current) return;
      const route = parseRoute(window.location.pathname);
      if (route) openRouteRef.current(route, true);
      else { navigationVersion.current += 1; setNavigating(false); setView({ kind: "overview" }); syncLocation("/", true); }
    };
    window.addEventListener("popstate", onPopState);
    return () => window.removeEventListener("popstate", onPopState);
  }, []);

  const addressPrefix = hrpForNetwork(snapshot?.network_short_name ?? "");

  const search = async (query: string, kind: ExplorerSearchKind) => {
    if (kind === "address" || CHECKSUMMED_ADDRESS.test(query)) {
      let address: string;
      try {
        // Address search always took hex in either case; keep that.
        address = decode(addressPrefix, ADDRESS_HASH.test(query) ? query.toLowerCase() : query).hex;
      } catch (reason) {
        showOverview();
        setError(addressErrorSentence(reason));
        return;
      }
      await openAddress(address);
      return;
    }
    if (kind === "chain" && /^\d{1,20}$/.test(query) && BigInt(query) <= 18_446_744_073_709_551_615n) {
      await openBlock(query); return;
    }
    if (kind === "chain" && ADDRESS_HASH.test(query)) {
      const normalized = query.toLowerCase();
      await navigate(async () => {
        try { return { kind: "block", block: await loadBlock(normalized, preview) }; }
        catch (reason) {
          if (!preview && (!(reason instanceof ExplorerRequestError) || reason.status !== 404)) throw reason;
          return { kind: "transaction", transaction: await loadTransaction(normalized, preview) };
        }
      });
      return;
    }
    showOverview();
    setError("Enter a block height or a 64-character block/transaction hash. Choose Address to look up a wallet.");
  };

  const home = () => {
    navigationVersion.current += 1; setNavigating(false); setView({ kind: "overview" }); setError(null);
    syncLocation("/", false);
    window.scrollTo({ top: 0, behavior: "smooth" });
  };

  if (loading) return <div className="load-state"><LoaderCircle className="spin" /><span>Opening the chain…</span></div>;
  if (!snapshot) return <div className="load-state error"><AlertTriangle /><strong>{MAINNET_MODE ? "Mainnet explorer awaiting connection" : "Explorer unavailable"}</strong><span>{error}</span><button type="button" onClick={() => void refresh(true)}>Retry</button></div>;

  return <div className="app-shell">
    <Header network={snapshot.network_short_name} connected={!preview} onHome={home} onRichList={() => void openRichList()} onNodes={() => void openNodes()} onSearch={(query, kind) => void search(query, kind)} />
    {error && <div className="error-banner" role="alert"><AlertTriangle size={15} />{error}<button type="button" onClick={() => setError(null)}>Dismiss</button></div>}
    {navigating ? <main className="detail-loading" role="status"><LoaderCircle className="spin" /> Looking up chain data…</main> : <>
      {view.kind === "overview" && <Overview snapshot={snapshot} preview={preview} onBlock={(block) => void openBlock(block)} onTransaction={(tx) => void openTransaction(tx, snapshot.validated_height)} />}
      {view.kind === "block" && <BlockDetail block={view.block} onBack={home} onTransaction={(tx) => void openTransaction(tx, view.block.validated_height)} />}
      {view.kind === "transaction" && <TransactionDetail transaction={view.transaction} onBack={home} />}
      {view.kind === "address" && <AddressDetail initial={view.address} addressPrefix={addressPrefix} liveTip={snapshot.tip} onBack={home} onBlock={(id) => void openBlock(id)} onTransaction={(id) => void openTransaction(id)} />}
      {view.kind === "richlist" && <RichList list={view.richlist} onBack={home} onAddress={(address) => void openAddress(address)} />}
      {view.kind === "nodes" && <NodeMap map={view.nodes} onBack={home} />}
    </>}
    <footer><span>Common Foundry Explorer</span><code>{snapshot.network_id.slice(0, 16)}…</code><span>Built for independently verifiable compute.</span></footer>
  </div>;
}
