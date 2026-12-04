import {
  forwardRef,
  Fragment,
  useImperativeHandle,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type CSSProperties,
  type MouseEvent as RMouseEvent,
  type ReactNode,
  type RefObject,
} from "react";
import { Trans, useTranslation } from "react-i18next";
import type { TFunction } from "i18next";
import type { TalkDimension, TalkNode, TalkNodeResult, TalkResult, TalkSort } from "../types";
import { fmtBytes, fmtNum, fmtPct } from "./toptalkFormat";
import { exportChart, type ExportMeta } from "./toptalkExport";
import { getTheme } from "../theme";
import {
  arcPath,
  buildTree,
  CHILD_LIMIT,
  CHILD_OPTIONS,
  colorOf,
  DARK,
  LIGHT,
  flatRings,
  flatten,
  isHatched,
  layoutArcs,
  MAX_LEVELS,
  MAX_SLICES,
  nodeId,
  type TreeItem,
} from "./toptalkTree";

// management view: same sums as the admin view, but as a chart plus a table.
// clicking a slice or a bar expands it: in pie mode a new card shows up next to the main
// chart, in bar mode sub bars slide out. several at once, several levels deep.
// chart type and the minimum are computed in the browser, no new query for those

export type ChartKind = "bar" | "pie" | "ring";
export type MinUnit = "KB" | "MB" | "GB";

export interface MgmtSettings {
  group: TalkDimension; // "dest" also means "domain" depending on the merge toggle
  metric: TalkSort;
  top: number;
  minValue: number; // 0 = off
  minUnit: MinUnit;
  chart: ChartKind;
}

export const MGMT_DEFAULT: MgmtSettings = { group: "src_ip", metric: "total", top: 8, minValue: 0, minUnit: "MB", chart: "bar" };
export const TOP_CHOICES = [5, 8, 10, 12, 15, 20, 30, 50];
export { CHILD_LIMIT };

// t() only exists inside components, so module level we just keep the keys around
export const GROUP_KEY: Record<TalkDimension, string> = {
  src_ip: "toptalk.dim.src_ip",
  user: "toptalk.dim.user",
  location: "toptalk.dim.location",
  dest: "toptalk.dim.dest",
  domain: "toptalk.dim.domain",
  app: "toptalk.dim.app",
};
export const METRIC_KEY: Record<TalkSort, string> = {
  total: "toptalk.metric.total",
  down: "toptalk.metric.down",
  up: "toptalk.metric.up",
  logs: "toptalk.metric.logs",
};
const PLURAL_KEY: Record<TalkDimension, string> = {
  src_ip: "toptalk.dimPlural.src_ip",
  user: "toptalk.dimPlural.user",
  location: "toptalk.dimPlural.location",
  dest: "toptalk.dimPlural.dest",
  domain: "toptalk.dimPlural.domain",
  app: "toptalk.dimPlural.app",
};
const CENTER_KEY: Record<TalkSort, string> = {
  total: "toptalk.mgmt.center.total",
  down: "toptalk.mgmt.center.down",
  up: "toptalk.mgmt.center.up",
  logs: "toptalk.mgmt.center.logs",
};
const CHART_KEY: Record<ChartKind, string> = {
  bar: "toptalk.mgmt.chart.bar",
  pie: "toptalk.mgmt.chart.pie",
  ring: "toptalk.mgmt.chart.ring",
};
const UNIT_BYTES: Record<MinUnit, number> = { KB: 1024, MB: 1024 ** 2, GB: 1024 ** 3 };

// what an expanded node can be split by, first one is the default
const EXPAND_ORDER: Record<TalkDimension, TalkDimension[]> = {
  src_ip: ["dest", "app", "location", "user"],
  user: ["dest", "src_ip", "app", "location"],
  location: ["src_ip", "dest", "user", "app"],
  dest: ["src_ip", "user", "location", "app"],
  domain: ["dest", "src_ip", "user", "location", "app"],
  app: ["src_ip", "dest", "user", "location"],
};

export function nodeOptions(path: [TalkDimension, string][], summarize: boolean, obfuscated: boolean): TalkDimension[] {
  const last = path[path.length - 1][0];
  const used = new Set(path.map(([d]) => d));
  const destTaken = used.has("dest") || (used.has("domain") && last !== "domain");
  return EXPAND_ORDER[last]
    .map((g): TalkDimension => (g === "dest" && last !== "domain" && summarize && !destTaken ? "domain" : g))
    .filter((g) => !used.has(g) && !(obfuscated && g === "user") && !((g === "dest" || g === "domain") && destTaken));
}

// inside a domain the "destinations" are really just the hosts under it, so call them that
export function optionLabel(g: TalkDimension, last: TalkDimension, t: TFunction): string {
  if (g === "dest") return last === "domain" ? t("toptalk.dimPlural.hosts") : t("toptalk.dimPlural.dest");
  return t(PLURAL_KEY[g]);
}

export function fmtMetric(v: number, m: TalkSort, t: TFunction, locale?: string): string {
  return m === "logs" ? t("toptalk.metric.logsValue", { count: v, n: fmtNum(v, locale) }) : fmtBytes(v, locale);
}

// tooltip lives in its own layer. it used to hang off the whole view's state and every
// single mouse move re-rendered chart AND table. that was the damn stutter
interface TipData {
  x: number;
  y: number;
  item: TreeItem;
}
export interface TipHandle {
  show: (e: RMouseEvent, it: TreeItem) => void;
  hide: () => void;
}

const TipLayer = forwardRef<TipHandle, { boxRef: RefObject<HTMLDivElement | null>; total: number; metric: TalkSort; bar: boolean }>(
  function TipLayer({ boxRef, total, metric, bar }, ref) {
    const { t, i18n } = useTranslation();
    const loc = i18n.language;
    const [tip, setTip] = useState<TipData | null>(null);
    useImperativeHandle(ref, () => ({
      show(e, it) {
        const box = boxRef.current;
        if (!box) return;
        const r = box.getBoundingClientRect();
        setTip({ x: e.clientX - r.left, y: e.clientY - r.top, item: it });
      },
      hide() {
        setTip(null);
      },
    }));
    if (!tip) return null;
    const it = tip.item;
    return (
      <div className="ttm-tip" style={{ left: tip.x + 14, top: tip.y + 12 }}>
        <div className="ttm-tip-title">
          <span className="ttm-swatch" style={swatchStyle(it, bar)} /> {it.label}
        </div>
        <div>
          <b>{fmtMetric(it.value, metric, t, loc)}</b>
          <span className="muted">
            {" · "}
            {t("toptalk.mgmt.tipOfTotal", { pct: fmtPct(total ? (it.value / total) * 100 : 0, loc, 1) })}
          </span>
        </div>
        {it.parentLabel && (
          <div className="muted">
            {t("toptalk.mgmt.tipOfParent", {
              pct: fmtPct(it.parentValue ? (it.value / it.parentValue) * 100 : 0, loc, 1),
              parent: it.parentLabel,
            })}
          </div>
        )}
        {!it.other && it.depth < MAX_LEVELS && (
          <div className="muted small">{it.node ? t("toptalk.mgmt.clickCollapse") : t("toptalk.mgmt.clickExpand")}</div>
        )}
      </div>
    );
  }
);

// palette that fits the colour scheme: dark or light step, each checked against its own background
function ui() {
  return getTheme() === "light" ? LIGHT : DARK;
}

function hatchId(color: string): string {
  return `ttm-hatch-${color.replace("#", "")}`;
}

function fillOf(item: TreeItem, bar: boolean): string {
  const c = colorOf(ui(), item, bar);
  return isHatched(item, bar) ? `url(#${hatchId(c)})` : c;
}

function swatchStyle(item: TreeItem, bar: boolean): CSSProperties {
  const c = colorOf(ui(), item, bar);
  return isHatched(item, bar)
    ? { background: `repeating-linear-gradient(45deg, ${c} 0 3px, ${ui().hatchInk} 3px 5px)` }
    : { background: c };
}

// one flat pie or ring: the main chart and every expanded card. expanded slices pop out a
// bit and carry a number, the card next to it carries the same one. that way you can
// actually tell what belongs to what
function PieChart({
  items,
  ring,
  center,
  centerLabel,
  metric,
  onToggle,
  tip,
  markers,
  hl,
  onHover,
}: {
  items: TreeItem[];
  ring: boolean;
  center: number;
  centerLabel: string;
  metric: TalkSort;
  onToggle: (it: TreeItem) => void;
  tip: RefObject<TipHandle | null>;
  markers: Map<string, number>;
  hl: string | null;
  onHover: (id: string | null) => void;
}) {
  const { t, i18n } = useTranslation();
  const arcs = layoutArcs(items, flatRings(ring));
  // only dim the chart that actually contains the highlighted slice
  const hasHl = !!hl && arcs.some((a) => a.item.id === hl);
  const hatched = new Set(arcs.filter((a) => isHatched(a.item, false)).map((a) => colorOf(ui(), a.item, false)));
  return (
    <svg className="ttm-pie" viewBox="-114 -114 228 228" role="img" aria-label={t("toptalk.mgmt.pieAria")}>
      <defs>
        {[...hatched].map((c) => (
          <pattern key={c} id={hatchId(c)} patternUnits="userSpaceOnUse" width="5" height="5" patternTransform="rotate(45)">
            <rect width="5" height="5" fill={c} />
            <line x1="0" y1="0" x2="0" y2="5" stroke={ui().hatchInk} strokeWidth="2.2" />
          </pattern>
        ))}
      </defs>
      {arcs.map((a) => {
        const d = arcPath(a.r0, a.r1, a.a0, a.a1);
        if (!d) return null;
        const clickable = !a.item.other && a.item.depth < MAX_LEVELS;
        const open = !!a.item.node;
        const mid = (a.a0 + a.a1) / 2;
        const push = open && a.a1 - a.a0 < Math.PI * 1.9 ? 6 : 0;
        const cls = ["ttm-arc", clickable && "clickable", open && "open", hl && hl === a.item.id && "hl", hasHl && hl !== a.item.id && "dim"]
          .filter(Boolean)
          .join(" ");
        return (
          <path
            key={a.item.id}
            d={d}
            fill={fillOf(a.item, false)}
            fillRule="evenodd"
            transform={push ? `translate(${(Math.cos(mid) * push).toFixed(2)} ${(Math.sin(mid) * push).toFixed(2)})` : undefined}
            className={cls}
            onClick={clickable ? () => onToggle(a.item) : undefined}
            onMouseEnter={() => open && onHover(a.item.id)}
            onMouseMove={(e) => tip.current?.show(e, a.item)}
            onMouseLeave={() => {
              tip.current?.hide();
              if (open) onHover(null);
            }}
          />
        );
      })}
      {ring && (
        <>
          <text x="0" y="0" className="ttm-ring-value" textAnchor="middle">
            {fmtMetric(center, metric, t, i18n.language)}
          </text>
          <text x="0" y="17" className="ttm-ring-label" textAnchor="middle">
            {centerLabel}
          </text>
        </>
      )}
      {arcs.map((a) => {
        const n = markers.get(a.item.id);
        if (!n) return null;
        const mid = (a.a0 + a.a1) / 2;
        const r = a.r1 + 4; // just outside the slice, there's always room there
        return (
          <g key={`m${a.item.id}`} className="ttm-marker" transform={`translate(${(Math.cos(mid) * r).toFixed(2)} ${(Math.sin(mid) * r).toFixed(2)})`}>
            <circle r="9" />
            <text y="3.6" textAnchor="middle">
              {n}
            </text>
          </g>
        );
      })}
    </svg>
  );
}

// grows and shrinks smoothly with its content so the table below gets pushed down
// instead of jumping around like crazy
function AutoHeight({ children }: { children: ReactNode }) {
  const inner = useRef<HTMLDivElement | null>(null);
  const [h, setH] = useState<number | undefined>(undefined);
  useLayoutEffect(() => {
    const el = inner.current;
    if (!el) return;
    setH(el.offsetHeight);
    if (typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(() => setH(el.offsetHeight));
    ro.observe(el);
    return () => ro.disconnect();
  }, []);
  return (
    <div className="ttm-autoh" style={{ height: h }}>
      <div ref={inner}>{children}</div>
    </div>
  );
}

function Legend({
  items,
  base,
  metric,
  onToggle,
  tip,
  markers,
  hl,
  onHover,
}: {
  items: TreeItem[];
  base: number;
  metric: TalkSort;
  onToggle: (it: TreeItem) => void;
  tip: RefObject<TipHandle | null>;
  markers: Map<string, number>;
  hl: string | null;
  onHover: (id: string | null) => void;
}) {
  const { t, i18n } = useTranslation();
  const loc = i18n.language;
  return (
    <ul className="ttm-legend">
      {items.map((c) => {
        const clickable = !c.other && c.depth < MAX_LEVELS;
        const share = base ? (c.value / base) * 100 : 0;
        const n = markers.get(c.id);
        const cls = [clickable && "clickable", c.node && "open", c.other && "other", hl === c.id && "hl"].filter(Boolean).join(" ");
        return (
          <li
            key={c.id}
            className={cls}
            onClick={clickable ? () => onToggle(c) : undefined}
            onMouseEnter={() => c.node && onHover(c.id)}
            onMouseMove={(e) => tip.current?.show(e, c)}
            onMouseLeave={() => {
              tip.current?.hide();
              if (c.node) onHover(null);
            }}
          >
            <span className="ttm-swatch" style={swatchStyle(c, false)} />
            <span className={`ttm-legend-label ${c.other ? "" : "mono"}`}>
              {n ? <span className="ttm-badge">{n}</span> : clickable ? <span className="tt-caret">▸</span> : null}
              {c.label}
            </span>
            <span className="ttm-legend-value">{fmtMetric(c.value, metric, t, loc)}</span>
            <span className="ttm-legend-share muted">{fmtPct(share, loc)}</span>
          </li>
        );
      })}
    </ul>
  );
}

// how many entries an expanded card shows, the rest ends up in Other
function TopPick({ value, onChange }: { value: number; onChange: (n: number) => void }) {
  const { t } = useTranslation();
  return (
    <label className="ttm-top-pick muted small" title={t("toptalk.mgmt.cardTopTitle")}>
      {t("toptalk.mgmt.top")}
      <select value={value} onChange={(e) => onChange(Number(e.target.value))}>
        {CHILD_OPTIONS.map((n) => (
          <option key={n} value={n}>
            {n}
          </option>
        ))}
      </select>
    </label>
  );
}

// one card in the chart row: the main chart (item = null) or an expanded slice
function ChartCard({
  item,
  main,
  rootLabel,
  ring,
  metric,
  total,
  marker,
  options,
  onGroup,
  onLimit,
  onClose,
  onToggle,
  tip,
  markers,
  hl,
  onHover,
}: {
  item: TreeItem | null;
  main?: { items: TreeItem[]; total: number };
  rootLabel: string;
  ring: boolean;
  metric: TalkSort;
  total: number;
  marker?: number;
  options?: TalkDimension[];
  onGroup?: (g: TalkDimension) => void;
  onLimit?: (n: number) => void;
  onClose?: () => void;
  onToggle: (it: TreeItem) => void;
  tip: RefObject<TipHandle | null>;
  markers: Map<string, number>;
  hl: string | null;
  onHover: (id: string | null) => void;
}) {
  const { t, i18n } = useTranslation();
  const loc = i18n.language;
  const list = item ? item.children : main!.items;
  const base = item ? item.value : main!.total;
  const node = item?.node ?? null;
  const last = node ? node.path[node.path.length - 1][0] : null;
  const color = item ? colorOf(ui(), item, false) : "var(--accent)";
  return (
    <div
      className={`ttm-card ${item ? "" : "main"} ${item && hl === item.id ? "hl" : ""}`}
      style={{ "--card-color": color } as CSSProperties}
      onMouseEnter={() => item && onHover(item.id)}
      onMouseLeave={() => item && onHover(null)}
    >
      <div className="ttm-card-head">
        {item && <span className="ttm-badge big">{marker}</span>}
        <span className="ttm-card-path">
          {item ? (
            <>
              <b className="mono">{item.label}</b>
              <span className="muted small"> {t("toptalk.mgmt.cardFrom", { parent: item.parentLabel ?? rootLabel })}</span>
            </>
          ) : (
            <>
              <b>{t("toptalk.mgmt.cardAll")}</b>
              <span className="muted small"> {t("toptalk.mgmt.cardBy", { group: rootLabel })}</span>
            </>
          )}
        </span>
        <span className="ttm-card-value">
          {fmtMetric(base, metric, t, loc)}
          {item && <span className="muted small"> · {fmtPct(total ? (item.value / total) * 100 : 0, loc, 1)}</span>}
        </span>
        {onClose && (
          <button className="ghost small ttm-node-x" onClick={onClose} title={t("toptalk.mgmt.collapse")}>
            ×
          </button>
        )}
      </div>
      {node && options && onGroup && last && (
        <div className="ttm-card-switch">
          <span className="muted small">{t("toptalk.mgmt.splitBy")}</span>
          {options.map((g) => (
            <button key={g} className={`ghost small ${node.group === g ? "active" : ""}`} onClick={() => onGroup(g)}>
              {optionLabel(g, last, t)}
            </button>
          ))}
          {onLimit && <TopPick value={node.limit ?? CHILD_LIMIT} onChange={onLimit} />}
        </div>
      )}
      {item?.loading ? (
        <div className="muted small ttm-card-loading">{t("toptalk.mgmt.loading")}</div>
      ) : list.length === 0 ? (
        <div className="muted small ttm-card-loading">{t("toptalk.mgmt.nothingCounted")}</div>
      ) : (
        <>
          <PieChart
            items={list}
            ring={ring}
            center={base}
            centerLabel={item && node && last ? optionLabel(node.group, last, t) : t(CENTER_KEY[metric])}
            metric={metric}
            onToggle={onToggle}
            tip={tip}
            markers={markers}
            hl={hl}
            onHover={onHover}
          />
          <Legend items={list} base={base} metric={metric} onToggle={onToggle} tip={tip} markers={markers} hl={hl} onHover={onHover} />
        </>
      )}
    </div>
  );
}

function BarTree({
  items,
  max,
  metric,
  onToggle,
  tip,
}: {
  items: TreeItem[];
  max: number;
  metric: TalkSort;
  onToggle: (it: TreeItem) => void;
  tip: RefObject<TipHandle | null>;
}) {
  const { t, i18n } = useTranslation();
  return (
    <>
      {items.map((it) => {
        const clickable = !it.other && it.depth < MAX_LEVELS;
        const open = !!it.node;
        return (
          <Fragment key={it.id}>
            <div
              className={`ttm-bar-row ${it.other ? "other" : ""} ${clickable ? "clickable" : ""} ${open ? "open" : ""}`}
              style={{ paddingLeft: it.depth * 18 }}
              onClick={clickable ? () => onToggle(it) : undefined}
              onMouseMove={(e) => tip.current?.show(e, it)}
              onMouseLeave={() => tip.current?.hide()}
            >
              <span className="ttm-bar-label mono">
                <span className="tt-caret">{clickable ? (open ? "▾" : "▸") : ""}</span>
                {it.label}
              </span>
              <span className="ttm-bar-track">
                <span className="ttm-bar-fill" style={{ width: `${(it.value / max) * 100}%`, background: colorOf(ui(), it, true) }} />
              </span>
              <span className="ttm-bar-value">{fmtMetric(it.value, metric, t, i18n.language)}</span>
            </div>
            {open && (
              <div className="ttm-sub" style={{ "--rows": Math.max(1, it.children.length) } as CSSProperties}>
                {it.loading ? (
                  <div className="ttm-bar-row loading" style={{ paddingLeft: (it.depth + 1) * 18 }}>
                    <span className="ttm-bar-label muted small">{t("toptalk.mgmt.loading")}</span>
                  </div>
                ) : (
                  <BarTree items={it.children} max={max} metric={metric} onToggle={onToggle} tip={tip} />
                )}
              </div>
            )}
          </Fragment>
        );
      })}
    </>
  );
}

export function ManagementView({
  result,
  settings,
  onChange,
  summarize,
  onSummarize,
  dims,
  obfuscated,
  nodes,
  nodeData,
  onNodes,
  meta,
}: {
  result: TalkResult | null;
  settings: MgmtSettings;
  onChange: (next: MgmtSettings) => void;
  summarize: boolean;
  onSummarize: (on: boolean) => void;
  dims: TalkDimension[];
  obfuscated: boolean;
  nodes: TalkNode[];
  nodeData: Record<string, TalkNodeResult>;
  onNodes: (next: TalkNode[]) => void;
  meta: Omit<ExportMeta, "title" | "settingsLine">;
}) {
  const { t, i18n } = useTranslation();
  const loc = i18n.language;
  const { metric, top, chart } = settings;
  const slotMap = useRef(new Map<string, number>());
  const slotKey = useRef("");
  const tipRef = useRef<TipHandle | null>(null);
  // whichever card or slice is under the mouse right now, both light up together
  const [hl, setHl] = useState<string | null>(null);
  const boxRef = useRef<HTMLDivElement | null>(null);
  const [exporting, setExporting] = useState(false);

  const minAbs = metric === "logs" ? settings.minValue : settings.minValue * UNIT_BYTES[settings.minUnit];
  const bar = chart === "bar";

  const tree = useMemo(() => {
    if (!result) return null;
    if (slotKey.current !== `${result.group}|${metric}`) {
      slotMap.current = new Map();
      slotKey.current = `${result.group}|${metric}`;
    }
    return buildTree({
      result,
      metric,
      cap: bar ? top : Math.min(top, MAX_SLICES),
      minAbs,
      nodes,
      data: nodeData,
      slotMap: slotMap.current,
      childColors: bar ? "shade" : "categorical",
      labels: {
        empty: t("toptalk.mgmt.empty"),
        other: t("toptalk.mgmt.other"),
        otherCount: (n) => t("toptalk.mgmt.otherCount", { n: fmtNum(n, loc) }),
      },
    });
  }, [result, metric, top, bar, minAbs, nodes, nodeData, t, loc]);

  const set = (patch: Partial<MgmtSettings>) => onChange({ ...settings, ...patch });
  const isDest = settings.group === "dest" || settings.group === "domain";
  const rootLabel = isDest && summarize ? t("toptalk.dim.destDomain") : t(GROUP_KEY[settings.group]);
  const metricLabel = t(METRIC_KEY[metric]);

  function toggle(it: TreeItem) {
    if (it.node) {
      // collapse it plus everything underneath
      onNodes(nodes.filter((n) => !(n.id === it.id || n.path.length > it.path.length && nodeId(n.path.slice(0, it.path.length)) === it.id)));
      return;
    }
    const opts = nodeOptions(it.path, summarize, obfuscated);
    if (!opts.length) return;
    onNodes([...nodes, { id: it.id, path: it.path, group: opts[0] }]);
  }

  function regroup(n: TalkNode, g: TalkDimension) {
    // split differently: anything opened below doesn't fit anymore, so it goes
    onNodes(
      nodes
        .filter((x) => !(x.path.length > n.path.length && nodeId(x.path.slice(0, n.path.length)) === n.id))
        .map((x) => (x.id === n.id ? { ...x, group: g } : x))
    );
  }

  function setLimit(n: TalkNode, limit: number) {
    onNodes(nodes.map((x) => (x.id === n.id ? { ...x, limit } : x)));
  }

  function close(n: TalkNode) {
    onNodes(nodes.filter((x) => !(x.id === n.id || (x.path.length > n.path.length && nodeId(x.path.slice(0, n.path.length)) === n.id))));
  }

  const flat = tree ? flatten(tree.items) : [];
  // expanded entries in tree order, in pie mode each one becomes a card
  const openItems = flat.filter((it) => it.node);
  // number per expanded entry: on the slice, on the card, and in legend / table
  const markers = useMemo(() => new Map(openItems.map((it, i) => [it.id, i + 1])), [openItems]);
  // table with all the numbers. secondary in the management view, so it sits below the charts
  const table = tree ? (
    <table className="user-table ttm-table">
      <thead>
        <tr>
          <th />
          <th>{rootLabel}</th>
          <th className="num">{metricLabel}</th>
          <th className="num">{t("toptalk.mgmt.share")}</th>
          {metric !== "down" && <th className="num">{t("toptalk.metric.down")}</th>}
          {metric !== "up" && <th className="num">{t("toptalk.metric.up")}</th>}
          {metric !== "logs" && <th className="num">{t("toptalk.metric.logs")}</th>}
        </tr>
      </thead>
      <tbody>
        {flat.map((it) => {
          const share = tree.total ? (it.value / tree.total) * 100 : 0;
          const clickable = !it.other && it.depth < MAX_LEVELS;
          const n = bar ? undefined : markers.get(it.id);
          return (
            <tr
              key={it.id}
              className={`${it.other ? "tt-rest" : ""} ${clickable ? "ttm-click" : ""} ${it.depth ? "ttm-child" : ""}`}
              onClick={clickable ? () => toggle(it) : undefined}
            >
              <td>
                <span className="ttm-swatch" style={swatchStyle(it, bar)} />
              </td>
              <td className={it.other ? "muted" : "mono tt-key"} style={{ paddingLeft: 10 + it.depth * 16 }}>
                {n ? <span className="ttm-badge">{n}</span> : clickable && <span className="tt-caret">{it.node ? "▾" : "▸"}</span>}
                {it.label}
              </td>
              <td className="num">
                <b>{fmtMetric(it.value, metric, t, loc)}</b>
              </td>
              <td className="num">{fmtPct(share, loc)}</td>
              {metric !== "down" && <td className="num muted">{fmtBytes(it.row.down, loc)}</td>}
              {metric !== "up" && <td className="num muted">{fmtBytes(it.row.up, loc)}</td>}
              {metric !== "logs" && <td className="num muted">{fmtNum(it.row.logs, loc)}</td>}
            </tr>
          );
        })}
      </tbody>
    </table>
  ) : null;

  const max = Math.max(1, ...flat.map((i) => i.value));
  const shownTop = bar ? top : Math.min(top, MAX_SLICES);
  const minText =
    settings.minValue > 0
      ? t("toptalk.mgmt.settingsMin", {
          value: fmtNum(settings.minValue, loc),
          unit: metric === "logs" ? t("toptalk.metric.logs") : settings.minUnit,
        })
      : "";
  const settingsLine = t("toptalk.mgmt.settingsLine", { n: shownTop, metric: metricLabel, group: rootLabel }) + minText;

  async function doExport(kind: "png" | "pdf") {
    if (!tree) return;
    setExporting(true);
    try {
      await exportChart(
        kind,
        {
          items: tree.items,
          chart,
          metric,
          total: tree.total,
          rootLabel,
          meta: { ...meta, title: t("toptalk.export.title"), settingsLine },
        },
        t,
        loc
      );
    } finally {
      setExporting(false);
    }
  }

  const openNodes = [...nodes].sort((a, b) => a.path.length - b.path.length || a.id.localeCompare(b.id));
  const labelOf = (path: [TalkDimension, string][]) => path.map(([, v]) => v || t("toptalk.mgmt.empty")).join(" › ");

  return (
    <div className="panel ttm">
      <div className="ttm-controls">
        <div className="ttm-group">
          <span className="muted small">{t("toptalk.mgmt.groupBy")}</span>
          {dims.map((d) => (
            <button
              key={d}
              className={`ghost small ${(d === "dest" ? isDest : settings.group === d) ? "active" : ""}`}
              onClick={() => set({ group: d })}
            >
              {t(GROUP_KEY[d])}
            </button>
          ))}
          {isDest && (
            <button className={`ghost small tt-summarize ${summarize ? "active" : ""}`} onClick={() => onSummarize(!summarize)}>
              {t("toptalk.mgmt.mergeDomains")}
            </button>
          )}
        </div>
        <div className="ttm-group">
          <span className="muted small">{t("toptalk.mgmt.metricLabel")}</span>
          {(["total", "down", "up", "logs"] as TalkSort[]).map((m) => (
            <button key={m} className={`ghost small ${metric === m ? "active" : ""}`} onClick={() => set({ metric: m })}>
              {t(METRIC_KEY[m])}
            </button>
          ))}
        </div>
        <div className="ttm-group">
          <label className="ttm-inline">
            <span className="muted small">{t("toptalk.mgmt.top")}</span>
            <select value={top} onChange={(e) => set({ top: Number(e.target.value) })}>
              {TOP_CHOICES.map((n) => (
                <option key={n} value={n}>
                  {n}
                </option>
              ))}
            </select>
          </label>
          <label className="ttm-inline" title={t("toptalk.mgmt.minHint")}>
            <span className="muted small">{t("toptalk.mgmt.minLabel")}</span>
            <input
              className="ttm-min"
              type="number"
              min={0}
              value={settings.minValue || ""}
              placeholder="0"
              onChange={(e) => set({ minValue: Math.max(0, Number(e.target.value) || 0) })}
            />
            {metric === "logs" ? (
              <span className="muted small">{t("toptalk.metric.logs")}</span>
            ) : (
              <select value={settings.minUnit} onChange={(e) => set({ minUnit: e.target.value as MinUnit })}>
                <option value="KB">KB</option>
                <option value="MB">MB</option>
                <option value="GB">GB</option>
              </select>
            )}
          </label>
        </div>
        <div className="ttm-group">
          <span className="muted small">{t("toptalk.mgmt.chartLabel")}</span>
          {(["bar", "pie", "ring"] as ChartKind[]).map((k) => (
            <button key={k} className={`ghost small ${chart === k ? "active" : ""}`} onClick={() => set({ chart: k })}>
              {t(CHART_KEY[k])}
            </button>
          ))}
        </div>
        <div className="ttm-group">
          <span className="muted small">{t("toptalk.mgmt.export")}</span>
          <button
            className="ghost small"
            onClick={() => doExport("png")}
            disabled={!tree?.items.length || exporting}
            title={t("toptalk.mgmt.exportPngHint")}
          >
            PNG
          </button>
          <button
            className="ghost small"
            onClick={() => doExport("pdf")}
            disabled={!tree?.items.length || exporting}
            title={t("toptalk.mgmt.exportPdfHint")}
          >
            PDF
          </button>
        </div>
      </div>

      {bar && openNodes.length > 0 && (
        <div className="ttm-nodes">
          {openNodes.map((n) => {
            const last = n.path[n.path.length - 1][0];
            const opts = nodeOptions(n.path, summarize, obfuscated);
            return (
              <div key={n.id} className="ttm-node">
                <span className="mono small ttm-node-path" title={labelOf(n.path)}>
                  {labelOf(n.path)}
                </span>
                <span className="muted small">{t("toptalk.mgmt.splitBy")}</span>
                {opts.map((g) => (
                  <button key={g} className={`ghost small ${n.group === g ? "active" : ""}`} onClick={() => regroup(n, g)}>
                    {optionLabel(g, last, t)}
                  </button>
                ))}
                <TopPick value={n.limit ?? CHILD_LIMIT} onChange={(l) => setLimit(n, l)} />
                <button className="ghost small ttm-node-x" onClick={() => close(n)} title={t("toptalk.mgmt.collapse")}>
                  ×
                </button>
              </div>
            );
          })}
          {openNodes.length > 1 && (
            <button className="ghost small" onClick={() => onNodes([])}>
              {t("toptalk.mgmt.collapseAll")}
            </button>
          )}
        </div>
      )}

      {!tree ? (
        <div className="muted center tt-empty">{t("toptalk.mgmt.noData")}</div>
      ) : tree.items.length === 0 ? (
        <div className="muted center tt-empty">{t("toptalk.mgmt.nothingYet")}</div>
      ) : (
        <>
          <div className="ttm-title">
            <Trans
              t={t}
              i18nKey="toptalk.mgmt.title"
              values={{ n: shownTop, metric: metricLabel, group: rootLabel }}
              components={{ b: <b /> }}
            />
            {minText}
            <span className="muted small"> · {t("toptalk.mgmt.clickExpand")}</span>
            {!bar && top > MAX_SLICES && <span className="muted small"> · {t("toptalk.mgmt.maxSlices", { max: MAX_SLICES })}</span>}
            {tree.foldedByMin > 0 && (
              <span className="muted small">
                {" · "}
                {t("toptalk.mgmt.foldedByMin", { count: tree.foldedByMin, n: fmtNum(tree.foldedByMin, loc) })}
              </span>
            )}
          </div>
          <div className="ttm-area" ref={boxRef}>
            {bar ? (
              <div className="ttm-body bar">
                <div className="ttm-bars">
                  <BarTree items={tree.items} max={max} metric={metric} onToggle={toggle} tip={tipRef} />
                </div>
                {table}
              </div>
            ) : (
              <>
                <AutoHeight>
                  <div className="ttm-charts">
                    <ChartCard
                      item={null}
                      main={{ items: tree.items, total: tree.total }}
                      rootLabel={rootLabel}
                      ring={chart === "ring"}
                      metric={metric}
                      total={tree.total}
                      onToggle={toggle}
                      tip={tipRef}
                      markers={markers}
                      hl={hl}
                      onHover={setHl}
                    />
                    {openItems.map((it) => (
                      <ChartCard
                        key={it.id}
                        item={it}
                        rootLabel={rootLabel}
                        ring={chart === "ring"}
                        metric={metric}
                        total={tree.total}
                        marker={markers.get(it.id)}
                        options={nodeOptions(it.path, summarize, obfuscated)}
                        onGroup={(g) => regroup(it.node!, g)}
                        onLimit={(l) => setLimit(it.node!, l)}
                        onClose={() => close(it.node!)}
                        onToggle={toggle}
                        tip={tipRef}
                        markers={markers}
                        hl={hl}
                        onHover={setHl}
                      />
                    ))}
                  </div>
                  {openItems.length > 1 && (
                    <button className="ghost small ttm-cards-close" onClick={() => onNodes([])}>
                      {t("toptalk.mgmt.collapseAll")}
                    </button>
                  )}
                </AutoHeight>
                <div className="ttm-table-wrap">{table}</div>
              </>
            )}
            <TipLayer ref={tipRef} boxRef={boxRef} total={tree.total} metric={metric} bar={bar} />
          </div>
        </>
      )}
    </div>
  );
}
