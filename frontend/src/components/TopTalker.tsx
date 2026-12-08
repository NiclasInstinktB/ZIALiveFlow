import { Fragment, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Trans, useTranslation } from "react-i18next";
import type { TFunction } from "i18next";
import { api, ApiError } from "../api";
import { fmtBytes, fmtDur, fmtLogTime, fmtPct, fmtRate, numFmt } from "./toptalkFormat";
import { useAuth } from "../auth";
import { CHILD_LIMIT, MGMT_DEFAULT, ManagementView, type MgmtSettings } from "./TopTalkerManagement";
import type { TalkNode, TalkNodeResult } from "../types";
import type { TalkDetail, TalkDimension, TalkFeed, TalkMode, TalkQuery, TalkResult, TalkRow, TalkSort, TalkState } from "../types";

// Top Talker: who talks how much. server only sums things up (no logs kept in RAM) and
// pushes the result of the current query every 2.5 s. drilling down = new query with one
// more condition, the path sits on top as breadcrumbs

// labels are translation keys now, the actual text comes from the locale files
const DIM_KEY: Record<TalkDimension, string> = {
  src_ip: "toptalk.dim.src_ip",
  user: "toptalk.dim.user",
  location: "toptalk.dim.location",
  dest: "toptalk.dim.dest",
  domain: "toptalk.dim.destDomain",
  app: "toptalk.dim.app",
};
// "domain" has no button of its own anymore, thats the toggle next to "Destination"
const DIMS: TalkDimension[] = ["src_ip", "user", "location", "dest", "app"];
// where a click on a row takes you. source -> destination and the other way round,
// for a domain it's the single hosts below it
const NEXT: Record<TalkDimension, TalkDimension> = {
  src_ip: "dest",
  user: "dest",
  location: "src_ip",
  dest: "src_ip",
  domain: "dest",
  app: "src_ip",
};
const STOP_KEY: Record<string, string> = {
  idle: "toptalk.admin.stopIdle",
  user: "toptalk.admin.stopUser",
  error: "toptalk.admin.stopError",
};
const DEFAULT_QUERY: TalkQuery = { group: "src_ip", where: [], feeds: ["web", "fw"], blocked: true, sort: "total" };
const SID_KEY = "toptalk.sid";
const ALL_SOURCES = "0.0.0.0/0";
const SUMMARIZE_KEY = "toptalk.summarize";
const VIEW_KEY = "toptalk.view";
const MGMT_KEY = "toptalk.mgmt";
type View = "admin" | "mgmt";

function sameWhere(a: [TalkDimension, string][], b: [TalkDimension, string][]): boolean {
  return a.length === b.length && a.every(([d, v], i) => b[i][0] === d && b[i][1] === v);
}
const EXPAND_KEY = "toptalk.expand";
// what an expanded row can show, depending on what the table is grouped by.
// first one is the default, the pick is remembered per grouping. "dest" turns into
// "domain" when summarize is on, except inside a domain itself (there it's its hosts)
const EXPAND: Record<TalkDimension, TalkDimension[]> = {
  src_ip: ["dest", "app"],
  user: ["dest", "src_ip"],
  location: ["src_ip", "dest"],
  dest: ["src_ip", "user"],
  domain: ["dest", "src_ip"],
  app: ["src_ip", "dest"],
};
const PLURAL_KEY: Record<TalkDimension, string> = {
  src_ip: "toptalk.dimPlural.src_ip",
  user: "toptalk.dimPlural.user",
  location: "toptalk.dimPlural.location",
  dest: "toptalk.dimPlural.dest",
  domain: "toptalk.dimPlural.domain",
  app: "toptalk.dimPlural.app",
};

function expandLabel(t: TFunction, g: TalkDimension, rowGroup: TalkDimension): string {
  return g === "dest" && rowGroup === "domain" ? t("toptalk.dimPlural.hosts") : t(PLURAL_KEY[g]);
}
const ACTIVE_EVERY_MS = 30_000;


function tabSid(): string {
  const fresh = () =>
    (typeof crypto !== "undefined" && "randomUUID" in crypto
      ? crypto.randomUUID()
      : Math.random().toString(36).slice(2) + Date.now().toString(36)
    ).replace(/[^A-Za-z0-9-]/g, "");
  try {
    let sid = sessionStorage.getItem(SID_KEY);
    if (!sid) {
      sid = fresh();
      sessionStorage.setItem(SID_KEY, sid);
    }
    return sid;
  } catch {
    return fresh(); // private window or similar, then no reload grace. oh well
  }
}

function Sparkline({ points }: { points: { down: number; up: number }[] }) {
  const { t } = useTranslation();
  if (points.length < 2) return <div className="tt-spark-empty muted small">{t("toptalk.admin.sparkEmpty")}</div>;
  const W = 600;
  const H = 70;
  const max = Math.max(1, ...points.map((p) => Math.max(p.down, p.up)));
  const x = (i: number) => (i / (points.length - 1)) * W;
  const y = (v: number) => H - (v / max) * (H - 4) - 2;
  const line = (k: "down" | "up") => points.map((p, i) => `${x(i).toFixed(1)},${y(p[k]).toFixed(1)}`).join(" ");
  return (
    <svg className="tt-spark" viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="none" aria-label={t("toptalk.admin.sparkAria")}>
      <polygon className="tt-spark-area" points={`0,${H} ${line("down")} ${W},${H}`} />
      <polyline className="tt-spark-down" points={line("down")} />
      <polyline className="tt-spark-up" points={line("up")} />
    </svg>
  );
}

function RowDetail({
  value,
  rowGroup,
  options,
  group,
  detail,
  onGroup,
  onAll,
  onRow,
}: {
  value: string;
  rowGroup: TalkDimension;
  options: TalkDimension[];
  group: TalkDimension;
  detail: TalkDetail | null;
  onGroup: (g: TalkDimension) => void;
  onAll: (g: TalkDimension) => void;
  onRow: (g: TalkDimension, key: string) => void;
}) {
  const { t, i18n } = useTranslation();
  const lang = i18n.language;
  const nf = numFmt(lang);
  const scope = detail ? detail.scope.down + detail.scope.up : 0;
  const noun = expandLabel(t, group, rowGroup);
  // dont show an answer for a different split (switching is still in flight)
  const shown = detail && detail.group === group ? detail : null;
  const logs = (n: number) => t("toptalk.metric.logsValue", { count: n, n: nf.format(n) });
  return (
    <div className="tt-detail" onClick={(e) => e.stopPropagation()}>
      <div className="tt-detail-head">
        <span className="tt-detail-switch">
          {options.map((g) => (
            <button key={g} className={`ghost small ${g === group ? "active" : ""}`} onClick={() => onGroup(g)}>
              {expandLabel(t, g, rowGroup)}
            </button>
          ))}
          <span className="small muted">
            {t("toptalk.admin.detailTop", { limit: shown?.limit ?? 10, noun })} <b>{value || t("toptalk.admin.empty")}</b>
            {shown && (
              <>
                {" "}
                · {t("toptalk.admin.detailTotal", { value: nf.format(shown.groups) })}
              </>
            )}
          </span>
        </span>
        <button className="ghost small" onClick={() => onAll(group)}>
          {t("toptalk.admin.allOf", { noun })} ›
        </button>
      </div>
      {!shown ? (
        <div className="small muted">{t("toptalk.admin.loading")}</div>
      ) : shown.rows.length === 0 ? (
        <div className="small muted">{t("toptalk.admin.nothingCounted")}</div>
      ) : (
        <table className="tt-detail-table">
          <tbody>
            {shown.rows.map((r, i) => {
              const sum = r.down + r.up;
              const share = scope ? (sum / scope) * 100 : 0;
              return (
                <tr key={r.key} onClick={() => onRow(group, r.key)} title={t("toptalk.admin.drillTitle")}>
                  <td className="num muted">{i + 1}</td>
                  <td className="mono">{r.key || <span className="muted">{t("toptalk.admin.empty")}</span>}</td>
                  <td className="num">{logs(r.logs)}</td>
                  <td className="num">↓ {fmtBytes(r.down, lang)}</td>
                  <td className="num">↑ {fmtBytes(r.up, lang)}</td>
                  <td className="num">
                    <b>{fmtBytes(sum, lang)}</b>
                  </td>
                  <td className="tt-share-col">
                    <div className="tt-share">
                      <span style={{ width: `${Math.min(100, share)}%` }} />
                    </div>
                    <span className="small muted">{fmtPct(share, lang)}</span>
                  </td>
                </tr>
              );
            })}
            {shown.more && (
              <tr className="tt-rest">
                <td />
                <td className="muted">
                  {t("toptalk.admin.more", {
                    count: shown.groups - shown.rows.length,
                    value: nf.format(shown.groups - shown.rows.length),
                  })}
                </td>
                <td className="num muted">{logs(shown.more.logs)}</td>
                <td className="num muted">↓ {fmtBytes(shown.more.down, lang)}</td>
                <td className="num muted">↑ {fmtBytes(shown.more.up, lang)}</td>
                <td className="num muted">{fmtBytes(shown.more.down + shown.more.up, lang)}</td>
                <td />
              </tr>
            )}
            {shown.small && (
              <tr className="tt-rest">
                <td />
                <td className="muted">{t("toptalk.admin.smallTraffic")}</td>
                <td className="num muted">{logs(shown.small.logs)}</td>
                <td className="num muted">↓ {fmtBytes(shown.small.down, lang)}</td>
                <td className="num muted">↑ {fmtBytes(shown.small.up, lang)}</td>
                <td className="num muted">{fmtBytes(shown.small.down + shown.small.up, lang)}</td>
                <td />
              </tr>
            )}
          </tbody>
        </table>
      )}
    </div>
  );
}

function RestRow({ label, title, row, scopeBytes }: { label: string; title: string; row: TalkRow; scopeBytes: number }) {
  const { i18n } = useTranslation();
  const lang = i18n.language;
  const nf = numFmt(lang);
  const sum = row.down + row.up;
  const pct = scopeBytes ? (sum / scopeBytes) * 100 : 0;
  return (
    <tr className="tt-rest" title={title}>
      <td />
      <td className="muted">{label}</td>
      <td className="num muted">{nf.format(row.logs)}</td>
      <td className="num muted">{fmtBytes(row.down, lang)}</td>
      <td className="num muted">{fmtBytes(row.up, lang)}</td>
      <td className="num muted">{fmtBytes(sum, lang)}</td>
      <td className="tt-share-col small muted">
        {fmtPct(scopeBytes ? pct : 0, lang, 1)}
      </td>
      <td className="num muted">{fmtBytes(row.web, lang)}</td>
      <td className="num muted">{fmtBytes(row.fw, lang)}</td>
    </tr>
  );
}

export function TopTalker() {
  const { t, i18n } = useTranslation();
  const { me } = useAuth();
  const lang = i18n.language;
  const nf = numFmt(lang);
  const [connected, setConnected] = useState(false);
  const [denied, setDenied] = useState(false);
  const [state, setState] = useState<TalkState | null>(null);
  const [result, setResult] = useState<TalkResult | null>(null);
  const [error, setError] = useState("");
  const [mode, setMode] = useState<TalkMode>("src_ip");
  // prefilled with everything, so a single click on start is enough
  const [input, setInput] = useState(ALL_SOURCES);
  const [query, setQuery] = useState<TalkQuery>(DEFAULT_QUERY);
  // admin view (table, expand rows) or management view (charts). both share the session,
  // each has its own query. remembered in the browser
  const [view, setViewState] = useState<View>(() => {
    try {
      return localStorage.getItem(VIEW_KEY) === "mgmt" ? "mgmt" : "admin";
    } catch {
      return "admin";
    }
  });
  const viewRef = useRef<View>(view);
  const [mgmt, setMgmtState] = useState<MgmtSettings>(() => {
    try {
      return { ...MGMT_DEFAULT, ...JSON.parse(localStorage.getItem(MGMT_KEY) || "{}") };
    } catch {
      return MGMT_DEFAULT;
    }
  });
  const mgmtRef = useRef<MgmtSettings>(mgmt);
  // last result per view so switching shows something right away instead of blank
  const resultsRef = useRef<Record<View, TalkResult | null>>({ admin: null, mgmt: null });
  // expanded nodes in the management view + their split. lives up here so they
  // survive a trip to the admin view
  const [mgmtNodes, setMgmtNodes] = useState<TalkNode[]>([]);
  const mgmtNodesRef = useRef<TalkNode[]>([]);
  const [nodeData, setNodeData] = useState<Record<string, TalkNodeResult>>({});
  const displayRowsRef = useRef<number | null>(null);
  // known from the very first state msg, before the first query goes out
  const obfuscatedRef = useRef(false);
  // merge destinations into *.domain.tld, browser remembers it
  const [summarize, setSummarize] = useState<boolean>(() => {
    try {
      return localStorage.getItem(SUMMARIZE_KEY) === "1";
    } catch {
      return false;
    }
  });
  const summarizeRef = useRef(summarize);
  // the expanded row and its top 10
  const [expanded, setExpanded] = useState<string | null>(null);
  const [detail, setDetail] = useState<TalkDetail | null>(null);
  const expandedRef = useRef<string | null>(null);
  // per grouping: what an expanded row showed last time (persisted)
  const [expandChoice, setExpandChoice] = useState<Partial<Record<TalkDimension, TalkDimension>>>(() => {
    try {
      const raw = JSON.parse(localStorage.getItem(EXPAND_KEY) || "{}");
      return raw && typeof raw === "object" ? raw : {};
    } catch {
      return {};
    }
  });
  const detailGroupRef = useRef<TalkDimension | null>(null);

  const wsRef = useRef<WebSocket | null>(null);
  const closingRef = useRef(false);
  const reconnectRef = useRef<number | null>(null);
  const queryRef = useRef<TalkQuery>(DEFAULT_QUERY);
  const firstStateRef = useRef(true);
  const lastActiveRef = useRef(0);
  // the ws handler is created once, so it reads the current t via a ref
  const tRef = useRef(t);
  tRef.current = t;

  const send = useCallback((msg: object) => {
    const ws = wsRef.current;
    if (ws && ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify(msg));
  }, []);

  // the management view query: top level only (no drill down), feeds and blocked same
  // as the admin view, top N and metric from its own settings
  const mgmtQueryOf = useCallback((m: MgmtSettings, base: TalkQuery): TalkQuery => {
    const isDest = m.group === "dest" || m.group === "domain";
    // never ask for users without cleartext, even if the browser still remembers it
    const group = m.group === "user" && obfuscatedRef.current ? "src_ip" : m.group;
    return {
      group: isDest ? (summarizeRef.current ? "domain" : "dest") : group,
      where: [],
      feeds: base.feeds,
      blocked: base.blocked,
      sort: m.metric,
      limit: m.top,
    };
  }, []);

  const sendNodes = useCallback(
    (list: TalkNode[]) => {
      const ws = wsRef.current;
      if (!ws || ws.readyState !== WebSocket.OPEN) return;
      ws.send(
        JSON.stringify({
          type: "expand",
          limit: CHILD_LIMIT,
          nodes:
            viewRef.current === "mgmt"
              ? list.map((n) => ({ id: n.id, where: n.path, group: n.group, ...(n.limit ? { limit: n.limit } : {}) }))
              : [],
        })
      );
    },
    []
  );

  const activeQuery = useCallback(
    (): TalkQuery => (viewRef.current === "mgmt" ? mgmtQueryOf(mgmtRef.current, queryRef.current) : queryRef.current),
    [mgmtQueryOf]
  );

  const connect = useCallback(() => {
    const proto = location.protocol === "https:" ? "wss" : "ws";
    const ws = new WebSocket(`${proto}://${location.host}/api/toptalk/ws`);
    wsRef.current = ws;
    firstStateRef.current = true;
    ws.onopen = () => {
      setConnected(true);
      setDenied(false);
      ws.send(JSON.stringify({ type: "hello", sid: tabSid() }));
    };
    ws.onclose = (ev) => {
      setConnected(false);
      wsRef.current = null;
      if (closingRef.current) return;
      // same trick as the live flow: 1008 can mean "logged out" or "permission gone",
      // so ask over HTTP. a 401 there triggers the global logout anyway
      api
        .getPrefs()
        .then(() => {
          if (closingRef.current) return;
          if (ev.code === 1008) {
            setDenied(true);
            return;
          }
          reconnectRef.current = window.setTimeout(connect, 2000);
        })
        .catch((e) => {
          if (closingRef.current || (e instanceof ApiError && e.status === 401)) return;
          reconnectRef.current = window.setTimeout(connect, 2000);
        });
    };
    ws.onmessage = (ev) => {
      let msg: { type: string } & Record<string, unknown>;
      try {
        msg = JSON.parse(ev.data);
      } catch {
        return;
      }
      if (msg.type === "state") {
        const st = msg as unknown as TalkState;
        obfuscatedRef.current = !!st.obfuscated;
        setState(st);
        try {
          // server may have handed out a new sid (duplicated tab), keep that one
          if (st.sid) sessionStorage.setItem(SID_KEY, st.sid);
        } catch {
          /* dont care */
        }
        if (firstStateRef.current) {
          firstStateRef.current = false;
          if (st.has_data && st.source) {
            // reload: put source and drill down back like before. a query with its own
            // top N was the management one, that doesnt belong in the admin view
            setMode(st.source.mode);
            setInput(st.source.values.join(", "));
            if (st.query && st.query.limit == null) {
              queryRef.current = st.query;
              setQuery(st.query);
            }
          }
          ws.send(JSON.stringify({ type: "query", ...activeQuery() }));
          if (viewRef.current === "mgmt" && mgmtNodesRef.current.length) sendNodes(mgmtNodesRef.current);
        }
        displayRowsRef.current = st.limits?.display_rows ?? null;
        if (!st.has_data) {
          resultsRef.current = { admin: null, mgmt: null };
          setResult(null);
        }
      } else if (msg.type === "result") {
        // which view is this for? right after switching one more tick of the other view
        // can arrive and it must not clobber the one on screen
        const r = msg as unknown as TalkResult;
        const fits = (q: TalkQuery, limit: number | null) =>
          r.group === q.group && r.sort === q.sort && sameWhere(r.where, q.where) && (limit == null || r.limit === limit);
        const adminQ = queryRef.current;
        const mgmtQ = mgmtQueryOf(mgmtRef.current, queryRef.current);
        if (fits(adminQ, displayRowsRef.current)) resultsRef.current.admin = r;
        if (fits(mgmtQ, mgmtQ.limit ?? null)) resultsRef.current.mgmt = r;
        const mine = resultsRef.current[viewRef.current];
        if (mine === r) setResult(r);
      } else if (msg.type === "expanded") {
        const list = (msg.nodes as TalkNodeResult[] | undefined) ?? [];
        setNodeData(Object.fromEntries(list.map((n) => [n.id, n])));
      } else if (msg.type === "detail") {
        const d = msg as unknown as TalkDetail;
        // ignore answers for a row thats already collapsed again
        if (d.value === expandedRef.current && d.group === detailGroupRef.current) setDetail(d);
      } else if (msg.type === "error") {
        setError(String(msg.message ?? tRef.current("toptalk.admin.errorFallback")));
      }
    };
  }, [activeQuery, mgmtQueryOf, sendNodes]);

  useEffect(() => {
    closingRef.current = false;
    connect();
    return () => {
      closingRef.current = true;
      if (reconnectRef.current) window.clearTimeout(reconnectRef.current);
      wsRef.current?.close();
    };
  }, [connect]);

  // sign of life: on click/key/scroll and as long as the tab is visible. a background tab
  // stays quiet, then the server stops after toptalk_idle_minutes
  useEffect(() => {
    const ping = () => {
      const now = Date.now();
      if (now - lastActiveRef.current < ACTIVE_EVERY_MS) return;
      lastActiveRef.current = now;
      send({ type: "active" });
    };
    const onVisible = () => {
      if (document.visibilityState === "visible") ping();
    };
    window.addEventListener("pointerdown", ping);
    window.addEventListener("keydown", ping);
    window.addEventListener("wheel", ping, { passive: true });
    document.addEventListener("visibilitychange", onVisible);
    const iv = window.setInterval(onVisible, ACTIVE_EVERY_MS);
    return () => {
      window.removeEventListener("pointerdown", ping);
      window.removeEventListener("keydown", ping);
      window.removeEventListener("wheel", ping);
      document.removeEventListener("visibilitychange", onVisible);
      window.clearInterval(iv);
    };
  }, [send]);

  const obfuscated = state?.obfuscated ?? false;
  const dims = DIMS.filter((d) => !(obfuscated && d === "user"));

  // without the cleartext permission there are no users anywhere: no grouping, no filter,
  // no open node. also kicks in when the browser remembered "by user" from another account
  // or the permission vanishes mid session
  useEffect(() => {
    if (!obfuscated) return;
    let resend = false;
    const q = queryRef.current;
    if (q.group === "user" || q.where.some(([d]) => d === "user")) {
      const nq: TalkQuery = { ...DEFAULT_QUERY, feeds: q.feeds, blocked: q.blocked };
      queryRef.current = nq;
      setQuery(nq);
      resend = true;
    }
    if (mgmtRef.current.group === "user") {
      const nm: MgmtSettings = { ...mgmtRef.current, group: "src_ip" };
      mgmtRef.current = nm;
      setMgmtState(nm);
      resend = true;
    }
    const kept = mgmtNodesRef.current.filter((n) => n.group !== "user" && !n.path.some(([d]) => d === "user"));
    if (kept.length !== mgmtNodesRef.current.length) setNodes(kept);
    if (resend) {
      setError("");
      send({ type: "query", ...activeQuery() });
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [obfuscated]);

  function applyQuery(next: TalkQuery) {
    queryRef.current = next;
    setQuery(next);
    setError("");
    expandedRef.current = null;
    setExpanded(null);
    setDetail(null);
    // feeds/blocked from here count for the management view too, so always send the active one
    send({ type: "query", ...activeQuery() });
  }

  function setView(v: View) {
    if (v === viewRef.current) return;
    viewRef.current = v;
    setViewState(v);
    try {
      localStorage.setItem(VIEW_KEY, v);
    } catch {
      /* dont care */
    }
    expandedRef.current = null;
    setExpanded(null);
    setDetail(null);
    // show the last result of this view immediately, the fresh one follows right after
    const cached = resultsRef.current[v];
    if (cached) setResult(cached);
    send({ type: "query", ...activeQuery() });
    // admin view doesnt need the open nodes on the server, they come back when we switch back
    sendNodes(mgmtNodesRef.current);
  }

  function setNodes(list: TalkNode[]) {
    mgmtNodesRef.current = list;
    setMgmtNodes(list);
    if (!list.length) setNodeData({});
    sendNodes(list);
  }

  function setMgmt(next: MgmtSettings) {
    const prev = mgmtRef.current;
    mgmtRef.current = next;
    setMgmtState(next);
    try {
      localStorage.setItem(MGMT_KEY, JSON.stringify(next));
    } catch {
      /* dont care */
    }
    // chart type and min amount are done in the browser, no new query for those
    if (prev.group !== next.group || prev.metric !== next.metric || prev.top !== next.top) {
      send({ type: "query", ...activeQuery() });
    }
    // other grouping or metric: the open nodes dont fit anymore
    if (prev.group !== next.group || prev.metric !== next.metric) setNodes([]);
  }

  // possible splits of an expanded row: nothing thats already pinned, no user without
  // cleartext permission, and "destinations" merged or not depending on the toggle
  function expandOptions(rowGroup: TalkDimension): TalkDimension[] {
    const used = new Set<TalkDimension>([...query.where.map(([d]) => d), rowGroup]);
    const destTaken = used.has("dest") || (used.has("domain") && rowGroup !== "domain");
    const opts = EXPAND[rowGroup]
      .map((g): TalkDimension => (g === "dest" && rowGroup !== "domain" && summarize && !destTaken ? "domain" : g))
      .filter((g) => !(obfuscated && g === "user") && !used.has(g) && !(g === "dest" && destTaken));
    return opts.length ? opts : DIMS.filter((d) => !used.has(d) && !(obfuscated && d === "user")).slice(0, 1);
  }

  function currentDetailGroup(rowGroup: TalkDimension): TalkDimension {
    const opts = expandOptions(rowGroup);
    const chosen = expandChoice[rowGroup];
    // we store "dest", but depending on the toggle the domain flavour is meant too
    const match = opts.find((g) => g === chosen || (chosen === "dest" && g === "domain"));
    return match ?? opts[0];
  }

  function toggleExpand(key: string) {
    const next = expandedRef.current === key ? null : key;
    const g = currentDetailGroup(query.group);
    expandedRef.current = next;
    detailGroupRef.current = g;
    setExpanded(next);
    setDetail(null);
    send({ type: "detail", value: next, group: g });
  }

  function setDetailGroup(g: TalkDimension) {
    detailGroupRef.current = g;
    setDetail(null);
    const choice = { ...expandChoice, [query.group]: g === "domain" ? "dest" : g };
    setExpandChoice(choice);
    try {
      localStorage.setItem(EXPAND_KEY, JSON.stringify(choice));
    } catch {
      /* dont care */
    }
    if (expandedRef.current) send({ type: "detail", value: expandedRef.current, group: g });
  }

  function setSummarized(on: boolean) {
    summarizeRef.current = on;
    setSummarize(on);
    try {
      localStorage.setItem(SUMMARIZE_KEY, on ? "1" : "0");
    } catch {
      /* fine, then only for this visit */
    }
  }

  // "destination" single or merged depending on the toggle, unless a domain is already
  // pinned (then you want to see exactly its hosts)
  function destGroup(where: [TalkDimension, string][]): TalkDimension {
    return summarize && !where.some(([d]) => d === "domain" || d === "dest") ? "domain" : "dest";
  }

  function start() {
    setError("");
    send({ type: "start", mode, values: [input] });
  }

  // jump one level deeper: pin everything in "where" and group by whatever makes the
  // most sense next (source -> destinations, destination -> sources)
  function drillTo(where: [TalkDimension, string][], from: TalkDimension) {
    const used = new Set(where.map(([d]) => d));
    let next = NEXT[from];
    if (next === "dest") next = destGroup(where);
    // dont group by something thats already pinned (domain -> dest is ok tho)
    if (used.has(next) || (obfuscated && next === "user")) next = dims.find((d) => !used.has(d)) ?? query.group;
    applyQuery({ ...query, where, group: next });
  }

  function crumb(depth: number) {
    const where = query.where.slice(0, depth);
    const group = depth < query.where.length ? query.where[depth][0] : query.group;
    applyQuery({ ...query, where, group });
  }

  function toggleFeed(f: TalkFeed) {
    const feeds = query.feeds.includes(f) ? query.feeds.filter((x) => x !== f) : [...query.feeds, f];
    applyQuery({ ...query, feeds });
  }

  function sortBy(sort: TalkSort) {
    applyQuery({ ...query, sort });
  }

  function exportCsv() {
    if (!result) return;
    const esc = (v: string | number) => {
      const s = String(v);
      return /[",;\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
    };
    // first column header in the UI language, the rest are machine names on purpose
    const head = [t(DIM_KEY[result.group]), "logs", "download_bytes", "upload_bytes", "total_bytes", "web_bytes", "fw_bytes"];
    const lines = [head.join(";")];
    for (const r of result.rows) lines.push([r.key, r.logs, r.down, r.up, r.down + r.up, r.web, r.fw].map(esc).join(";"));
    const blob = new Blob([lines.join("\n")], { type: "text/csv;charset=utf-8" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `toptalker-${result.group}-${new Date().toISOString().slice(0, 19).replace(/[:T]/g, "-")}.csv`;
    a.click();
    URL.revokeObjectURL(a.href);
  }

  // history by log time. the newest slices are still incomplete because NSS delivers late,
  // so no "right now" number anymore, it'd always be too low
  const series = result?.series ?? [];
  const step = result?.series_seconds ?? 10;
  const peak = useMemo(() => series.reduce((m, p) => Math.max(m, p.down + p.up), 0), [series]);

  const running = state?.running ?? false;
  const hasData = state?.has_data ?? false;
  const cov = result?.coverage;
  const scope = result?.scope;
  const scopeBytes = scope ? scope.down + scope.up : 0;
  const allBytes = result ? result.totals.down + result.totals.up : 0;
  const smallBytes = result?.small ? result.small.down + result.small.up : 0;
  const smallPct = scopeBytes ? (smallBytes / scopeBytes) * 100 : 0;
  const sortMark = (s: TalkSort) => (query.sort === s ? " ▾" : "");
  // newest log per enabled feed, plus how far it is behind the server clock
  const newest = (["web", "fw"] as const)
    .filter((f) => query.feeds.includes(f) && result?.newest?.[f])
    .map((f) => ({ feed: f, t: result!.newest![f]!, lag: Math.max(0, (result!.server_now ?? Date.now() / 1000) - result!.newest![f]!) }));

  if (denied) {
    return <div className="error-box">{t("toptalk.admin.denied")}</div>;
  }

  return (
    <div className="tt">
      <div className="tt-views" role="tablist">
        <button role="tab" className={`tab ${view === "admin" ? "active" : ""}`} onClick={() => setView("admin")}>
          {t("toptalk.admin.tabAdmin")}
        </button>
        <button role="tab" className={`tab ${view === "mgmt" ? "active" : ""}`} onClick={() => setView("mgmt")}>
          {t("toptalk.admin.tabMgmt")}
        </button>
      </div>
      <div className="panel toolbar tt-source">
        <div className="tt-source-input">
          <select
            value={mode}
            onChange={(e) => {
              const m = e.target.value as TalkMode;
              setMode(m);
              // /0 is nonsense for location, and going back to source ip prefill it again
              if (m === "location" && input.trim() === ALL_SOURCES) setInput("");
              if (m === "src_ip" && !input.trim()) setInput(ALL_SOURCES);
            }}
            disabled={running}
          >
            <option value="src_ip">{t("toptalk.dim.src_ip")}</option>
            <option value="location">{t("toptalk.dim.location")}</option>
          </select>
          <input
            value={input}
            onChange={(e) => setInput(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && input.trim() && start()}
            placeholder={mode === "src_ip" ? t("toptalk.admin.placeholderIp") : t("toptalk.admin.placeholderLocation")}
            disabled={running}
          />
          {!running && (
            <button className="primary" onClick={start} disabled={!connected || !input.trim()}>
              {hasData ? t("toptalk.admin.restart") : t("toptalk.admin.start")}
            </button>
          )}
          {running && (
            <button onClick={() => send({ type: "halt" })} title={t("toptalk.admin.haltTitle")}>
              {t("toptalk.admin.halt")}
            </button>
          )}
          {hasData && (
            <button className="ghost" onClick={() => send({ type: "discard" })} title={t("toptalk.admin.discardTitle")}>
              {t("toptalk.admin.discard")}
            </button>
          )}
        </div>
        <div className="feed-toggle" title={t("toptalk.admin.feedsTitle")}>
          {(["web", "fw"] as TalkFeed[]).map((f) => (
            <button key={f} className={`feed-btn t-${f} ${query.feeds.includes(f) ? "on" : ""}`} onClick={() => toggleFeed(f)}>
              {f}
            </button>
          ))}
        </div>
        <label className="tt-check">
          <input type="checkbox" checked={query.blocked} onChange={(e) => applyQuery({ ...query, blocked: e.target.checked })} />
          {t("toptalk.admin.countBlocked")}
        </label>
      </div>

      {error && <div className="error-box">{error}</div>}

      <div className="statusline muted">
        <span className={`live-dot ${connected && running ? "on" : "off"}`} />
        {!connected && <span>{t("toptalk.admin.reconnecting")}</span>}
        {connected && running && state?.source && (
          <span>
            {t("toptalk.admin.collectingFor")} <b>{state.source.values.join(", ")}</b>
          </span>
        )}
        {connected && !running && hasData && (
          <span className="warn-text">{t(STOP_KEY[state?.stopped_reason ?? ""] ?? "toptalk.admin.stopped")}</span>
        )}
        {connected && hasData && newest.length > 0 && (
          <>
            <span>·</span>
            <span title={t("toptalk.admin.lastLogsTitle")}>
              {t("toptalk.admin.lastLogs")}{" "}
              {newest.map((n, i) => (
                <Fragment key={n.feed}>
                  {i > 0 && ", "}
                  {n.feed === "web" ? "Web" : "FW"} <b>{fmtLogTime(n.t, i18n.language)}</b> {t("toptalk.admin.lag", { lag: fmtDur(n.lag) })}
                </Fragment>
              ))}
            </span>
          </>
        )}
        {connected && !hasData && <span>{t("toptalk.admin.ready")}</span>}
        {cov && (
          <>
            <span>·</span>
            <span title={t("toptalk.admin.coverageTitle")}>
              <Trans
                i18nKey="toptalk.admin.coverage"
                values={{ dur: fmtDur(cov.seconds), window: nf.format(Math.round(cov.window_seconds / 60)) }}
                components={{ b: <b /> }}
              />
            </span>
            <span>·</span>
            <span>{t("toptalk.admin.logsCounted", { count: cov.seen, value: nf.format(cov.seen) })}</span>
            <span>·</span>
            <span
              title={t("toptalk.admin.slotsTitle", {
                count: cov.slots,
                value: nf.format(cov.slots),
                minutes: nf.format(cov.bucket_seconds / 60),
              })}
            >
              {t("toptalk.admin.topOf", {
                limit: result?.limit ?? state?.limits.display_rows,
                total: nf.format(result?.groups ?? 0),
              })}
              {smallBytes > 0 && <> · {t("toptalk.admin.smallShare", { pct: fmtPct(smallPct, lang) })}</>}
            </span>
          </>
        )}
        {state && (
          <>
            <span>·</span>
            <span title={t("toptalk.admin.sessionsTitle")}>
              {t("toptalk.admin.sessions", { running: state.limits.running_sessions, max: state.limits.max_sessions })}
            </span>
          </>
        )}
      </div>
      {result?.overload && (
        <div className="note-box obf-hint small">
          <Trans
            i18nKey="toptalk.admin.overload"
            values={{
              feed: result.overload.feed === "fw" ? "FW" : "Web",
              dur: fmtDur(result.overload.stall_seconds),
              window: nf.format(Math.round(result.overload.window_seconds / 60)),
            }}
            components={{ b: <b /> }}
          />
        </div>
      )}
      {result?.fw_skipped && query.feeds.includes("fw") && (
        <div className="note-box tt-hint small">
          {t("toptalk.admin.fwSkipped", {
            services: result.fw_skip.join(", "),
            bytes: fmtBytes(result.fw_skipped.down + result.fw_skipped.up, lang),
            count: result.fw_skipped.logs,
            value: nf.format(result.fw_skipped.logs),
          })}
        </div>
      )}
      {cov && cov.aggregated_logs > 0 && query.feeds.includes("fw") && (
        <div className="note-box obf-hint small">
          {t("toptalk.admin.aggregated", { count: cov.aggregated_logs, value: nf.format(cov.aggregated_logs) })}
        </div>
      )}

      {result && (
        <div className="tt-top">
          <div className="panel tt-kpis" title={t("toptalk.admin.kpiTitle")}>
            <div className="tt-kpis-head muted small">
              <Trans i18nKey="toptalk.admin.kpiHead" components={{ b: <b /> }} />
              {view === "admin" && query.where.length ? t("toptalk.admin.kpiSelection") : ""}
            </div>
            <div>
              <span className="muted small">{t("toptalk.metric.down")}</span>
              <b>{fmtBytes(result.scope.down, lang)}</b>
            </div>
            <div>
              <span className="muted small">{t("toptalk.metric.up")}</span>
              <b>{fmtBytes(result.scope.up, lang)}</b>
            </div>
            <div>
              <span className="muted small">{t("toptalk.metric.total")}</span>
              <b>{fmtBytes(scopeBytes, lang)}</b>
            </div>
            <div title={t("toptalk.admin.avgTitle")}>
              <span className="muted small">{t("toptalk.admin.avg")}</span>
              <b>{cov && cov.seconds > 0 ? fmtRate(allBytes, cov.seconds, lang) : "—"}</b>
            </div>
            <div title={t("toptalk.admin.peakTitle")}>
              <span className="muted small">{t("toptalk.admin.peak", { step })}</span>
              <b>{peak ? fmtRate(peak, step, lang) : "—"}</b>
            </div>
          </div>
          <div className="panel tt-chart">
            <div className="tt-chart-legend small muted">
              <span className="tt-swatch down" /> {t("toptalk.metric.down")} <span className="tt-swatch up" />{" "}
              {t("toptalk.metric.up")}
              <span className="tt-chart-note">{t("toptalk.admin.chartNote", { step })}</span>
            </div>
            <Sparkline points={series} />
          </div>
        </div>
      )}

      {view === "mgmt" && hasData && (
        <ManagementView
          result={result}
          settings={mgmt}
          onChange={setMgmt}
          summarize={summarize}
          onSummarize={(on) => {
            setSummarized(on);
            send({ type: "query", ...activeQuery() });
            setNodes([]);
          }}
          dims={dims}
          obfuscated={obfuscated}
          nodes={mgmtNodes}
          nodeData={nodeData}
          onNodes={setNodes}
          meta={{
            source: state?.source ? state.source.values.join(", ") : "",
            seconds: result?.coverage.seconds ?? 0,
            feeds: query.feeds.map((f) => f.toUpperCase()).join(", ") || t("toptalk.admin.feedsNone"),
            blocked: query.blocked,
            // same name as in the header, the export footer shows it
            appName: me?.app_name?.trim() || undefined,
          }}
        />
      )}

      {view === "admin" && result && (
        <div className="panel tt-table-panel">
          <div className="tt-table-head">
            <div className="tt-crumbs">
              <button className="ghost small" onClick={() => crumb(0)} disabled={!query.where.length}>
                {t("toptalk.admin.crumbAll")}
              </button>
              {query.where.map(([d, v], i) => (
                <span key={i}>
                  <span className="muted"> › </span>
                  <button className="ghost small" onClick={() => crumb(i + 1)} disabled={i === query.where.length - 1}>
                    {t(DIM_KEY[d])}: <b>{v || t("toptalk.admin.empty")}</b>
                  </button>
                </span>
              ))}
            </div>
            <div className="tt-groupby">
              <span className="muted small">{t("toptalk.admin.groupBy")}</span>
              {dims.map((d) => {
                const isDest = d === "dest";
                const active = isDest ? query.group === "dest" || query.group === "domain" : query.group === d;
                return (
                  <button
                    key={d}
                    className={`ghost small ${active ? "active" : ""}`}
                    onClick={() => applyQuery({ ...query, group: isDest ? destGroup(query.where) : d })}
                    disabled={query.where.some(([w]) => w === d)}
                  >
                    {t(DIM_KEY[d])}
                  </button>
                );
              })}
              {(query.group === "dest" || query.group === "domain") &&
                !query.where.some(([w]) => w === "domain" || w === "dest") && (
                  <button
                    className={`ghost small tt-summarize ${query.group === "domain" ? "active" : ""}`}
                    title={t("toptalk.admin.summarizeTitle")}
                    onClick={() => {
                      const on = query.group !== "domain";
                      setSummarized(on);
                      applyQuery({ ...query, group: on ? "domain" : "dest" });
                    }}
                  >
                    {t("toptalk.admin.summarize")}
                  </button>
                )}
              <button className="ghost small" onClick={exportCsv} disabled={!result.rows.length}>
                {t("toptalk.admin.csv")}
              </button>
            </div>
          </div>
          {result.rows.length === 0 ? (
            <div className="muted center tt-empty">{running ? t("toptalk.admin.nothingYet") : t("toptalk.admin.noData")}</div>
          ) : (
            <table className="user-table tt-table">
              <thead>
                <tr>
                  <th className="num">#</th>
                  <th>{t(DIM_KEY[result.group])}</th>
                  <th className="num sortable" onClick={() => sortBy("logs")}>
                    {t("toptalk.metric.logs")}
                    {sortMark("logs")}
                  </th>
                  <th className="num sortable" onClick={() => sortBy("down")}>
                    {t("toptalk.metric.down")}
                    {sortMark("down")}
                  </th>
                  <th className="num sortable" onClick={() => sortBy("up")}>
                    {t("toptalk.metric.up")}
                    {sortMark("up")}
                  </th>
                  <th className="num sortable" onClick={() => sortBy("total")}>
                    {t("toptalk.metric.total")}
                    {sortMark("total")}
                  </th>
                  <th className="tt-share-col">{t("toptalk.admin.colShare")}</th>
                  <th className="num">{t("toptalk.admin.colWeb")}</th>
                  <th className="num">{t("toptalk.admin.colFw")}</th>
                </tr>
              </thead>
              <tbody>
                {result.rows.map((r, i) => {
                  const sum = r.down + r.up;
                  const share = scopeBytes ? (sum / scopeBytes) * 100 : 0;
                  return (
                    <Fragment key={r.key}>
                      <tr
                        className={`tt-row ${expanded === r.key ? "open" : ""}`}
                        onClick={() => toggleExpand(r.key)}
                        title={t("toptalk.admin.expandTitle")}
                      >
                        <td className="num muted">{i + 1}</td>
                        <td className="mono tt-key">
                          <span className="tt-caret">{expanded === r.key ? "▾" : "▸"}</span>
                          {r.key || <span className="muted">{t("toptalk.admin.empty")}</span>}
                        </td>
                        <td className="num">{nf.format(r.logs)}</td>
                        <td className="num">{fmtBytes(r.down, lang)}</td>
                        <td className="num">{fmtBytes(r.up, lang)}</td>
                        <td className="num">
                          <b>{fmtBytes(sum, lang)}</b>
                        </td>
                        <td className="tt-share-col">
                          <div className="tt-share">
                            <span style={{ width: `${Math.min(100, share)}%` }} />
                          </div>
                          <span className="small muted">{fmtPct(share, lang)}</span>
                        </td>
                        <td className="num muted">{fmtBytes(r.web, lang)}</td>
                        <td className="num muted">{fmtBytes(r.fw, lang)}</td>
                      </tr>
                      {expanded === r.key && (
                        <tr className="tt-detail-row">
                          <td />
                          <td colSpan={8}>
                            <RowDetail
                              value={r.key}
                              rowGroup={result.group}
                              options={expandOptions(result.group)}
                              group={detailGroupRef.current ?? currentDetailGroup(result.group)}
                              detail={detail}
                              onGroup={setDetailGroup}
                              onAll={(g) =>
                                applyQuery({ ...query, where: [...query.where, [result.group, r.key]], group: g })
                              }
                              onRow={(g, key) => drillTo([...query.where, [result.group, r.key], [g, key]], g)}
                            />
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  );
                })}
                {result.more && (
                  <RestRow
                    label={t("toptalk.admin.more", {
                      count: result.groups - result.rows.length,
                      value: nf.format(result.groups - result.rows.length),
                    })}
                    title={t("toptalk.admin.moreTitle")}
                    row={result.more}
                    scopeBytes={scopeBytes}
                  />
                )}
                {result.small && (
                  <RestRow
                    label={t("toptalk.admin.smallLabel")}
                    title={t("toptalk.admin.smallTitle")}
                    row={result.small}
                    scopeBytes={scopeBytes}
                  />
                )}
              </tbody>
            </table>
          )}
        </div>
      )}

      {!result && connected && !hasData && (
        <div className="panel muted tt-intro">
          <p>
            <Trans
              i18nKey="toptalk.admin.intro1"
              values={{ rows: nf.format(state?.limits.display_rows ?? 100) }}
              components={{ b: <b /> }}
            />
          </p>
          <p>
            {t("toptalk.admin.intro2", {
              grace: state?.limits.grace_seconds ?? 60,
              idle: state?.limits.idle_minutes ?? 15,
            })}
          </p>
        </div>
      )}
    </div>
  );
}
