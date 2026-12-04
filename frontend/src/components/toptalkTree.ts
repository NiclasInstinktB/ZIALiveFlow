// tree, colours and sunburst geometry for the management view. the screen and the
// PNG/PDF export both run through exactly this code, so the picture in the report
// shows the same thing as the app. don't fork it per output, been there
import type { TalkDimension, TalkNode, TalkNodeResult, TalkResult, TalkRow, TalkSort } from "../types";

export const CHILD_LIMIT = 7; // this many entries per expanded node, the rest is Other
export const CHILD_OPTIONS = [3, 5, 7, 10, 16]; // pickable per card, past MAX_SLICES there are no colours left anyway
export const MAX_LEVELS = 3; // this many rings outside the pie
export const MAX_SLICES = 16; // 8 colours, slots 9-16 reuse them hatched, after that Other

// --- colours ---
// categorical series: dark step for the app (checked against #1b222c), light step for the
// export (report / print on white). the ORDER is part of the contrast check, do not resort.
// there are only 8 colours, slots 9 to 16 are the same ones with hatching on top
export interface Theme {
  series: string[];
  other: string;
  bar: string;
  surface: string;
  text: string;
  muted: string;
  hatchInk: string;
  lighten: string;
  darken: string;
  grid: string;
}

export const DARK: Theme = {
  series: ["#3987e5", "#d95926", "#199e70", "#c98500", "#d55181", "#0ca30c", "#9085e9", "#e66767"],
  other: "#5b6470",
  bar: "#3987e5",
  surface: "#1b222c",
  text: "#e6edf3",
  muted: "#8b98a5",
  hatchInk: "rgba(14,17,23,0.55)",
  lighten: "#ffffff",
  darken: "#0e1117",
  grid: "#2b3440",
};

export const LIGHT: Theme = {
  series: ["#2a78d6", "#eb6834", "#1baf7a", "#eda100", "#e87ba4", "#008300", "#6250d6", "#e34948"],
  other: "#b4b2a9",
  bar: "#2a78d6",
  surface: "#ffffff",
  text: "#0b0b0b",
  muted: "#52514e",
  hatchInk: "rgba(255,255,255,0.65)",
  lighten: "#ffffff",
  darken: "#0b0b0b",
  grid: "#e4e3df",
};

function parseHex(h: string): [number, number, number] {
  const v = h.replace("#", "");
  return [parseInt(v.slice(0, 2), 16), parseInt(v.slice(2, 4), 16), parseInt(v.slice(4, 6), 16)];
}

export function mix(a: string, b: string, t: number): string {
  const x = parseHex(a);
  const y = parseHex(b);
  const c = x.map((v, i) => Math.round(v + (y[i] - v) * t));
  return `#${c.map((v) => v.toString(16).padStart(2, "0")).join("")}`;
}

// children get shades of the parent colour, alternating lighter / darker so neighbours
// actually look different. which one is which is the tooltip's and the table's job, colour alone wont cut it
const SHADES = [0, 0.3, -0.25, 0.5, -0.42, 0.65, -0.55, 0.78];

export interface ColorRef {
  slot: number; // -1 = Other
  shades: number[];
  other: boolean;
}

export function colorOf(theme: Theme, c: ColorRef, bar: boolean): string {
  if (c.other) return theme.other;
  let col = bar ? theme.bar : theme.series[((c.slot % 8) + 8) % 8];
  for (const i of c.shades) {
    const t = SHADES[i % SHADES.length];
    col = t >= 0 ? mix(col, theme.lighten, t) : mix(col, theme.darken, -t);
  }
  return col;
}

export function isHatched(c: ColorRef, bar: boolean): boolean {
  return !bar && !c.other && c.slot >= 8;
}

// --- metrics ---
export function metricValue(r: TalkRow, m: TalkSort): number {
  return m === "down" ? r.down : m === "up" ? r.up : m === "logs" ? r.logs : r.down + r.up;
}

const EMPTY: TalkRow = { key: "", down: 0, up: 0, logs: 0, web: 0, fw: 0 };

function addRows(a: TalkRow, b: TalkRow | null | undefined): TalkRow {
  if (!b) return a;
  return { key: a.key, down: a.down + b.down, up: a.up + b.up, logs: a.logs + b.logs, web: a.web + b.web, fw: a.fw + b.fw };
}

function subRows(a: TalkRow, b: TalkRow): TalkRow {
  const z = (v: number) => Math.max(0, v);
  return { key: a.key, down: z(a.down - b.down), up: z(a.up - b.up), logs: z(a.logs - b.logs), web: z(a.web - b.web), fw: z(a.fw - b.fw) };
}

// --- tree ---
export interface TreeItem extends ColorRef {
  id: string;
  key: string;
  label: string;
  value: number;
  row: TalkRow;
  depth: number;
  path: [TalkDimension, string][];
  parentLabel: string | null;
  parentValue: number;
  node: TalkNode | null; // expanded?
  loading: boolean; // expanded but the data is still on its way
  children: TreeItem[];
}

// the tree has no t(), so whoever builds it hands in the few words it needs.
// otherCount gets the raw number, the caller formats it in its own locale
export interface TreeLabels {
  empty: string;
  other: string;
  otherCount: (n: number) => string;
}

const DEFAULT_LABELS: TreeLabels = {
  empty: "(empty)",
  other: "Other",
  otherCount: (n) => `Other (${n})`,
};

export function nodeId(path: [TalkDimension, string][]): string {
  return JSON.stringify(path);
}

// colour belongs to the entry, not to the rank: whoever stays in keeps their colour even
// when they slide from #2 to #5. free slots go to the newcomers
export function assignSlots(keys: string[], map: Map<string, number>, slots: number): void {
  const keep = new Set(keys);
  for (const k of [...map.keys()]) if (!keep.has(k)) map.delete(k);
  const used = new Set(map.values());
  for (const k of keys) {
    if (map.has(k)) continue;
    let free = 0;
    while (used.has(free) && free < slots) free++;
    if (free >= slots) break;
    map.set(k, free);
    used.add(free);
  }
}

export interface BuiltTree {
  items: TreeItem[];
  total: number;
  foldedByMin: number;
  shown: number;
}

export function buildTree(opts: {
  result: TalkResult;
  metric: TalkSort;
  cap: number;
  minAbs: number;
  nodes: TalkNode[];
  data: Record<string, TalkNodeResult>;
  slotMap: Map<string, number>;
  // children: their own categorical colours (pie, every card is its own chart) or
  // shades of the parent colour (bars, everything lives on one scale)
  childColors?: "categorical" | "shade";
  labels?: TreeLabels;
}): BuiltTree {
  const { result, metric, cap, minAbs, nodes, data, slotMap } = opts;
  const L = opts.labels ?? DEFAULT_LABELS;
  const categorical = (opts.childColors ?? "shade") === "categorical";
  const rootGroup = result.group;
  const byId = new Map(nodes.map((n) => [n.id, n]));

  const named: TalkRow[] = [];
  let rest: TalkRow = { ...EMPTY };
  let foldedByMin = 0;
  for (const r of result.rows) {
    const v = metricValue(r, metric);
    if (minAbs > 0 && v < minAbs) {
      rest = addRows(rest, r);
      foldedByMin++;
    } else if (named.length >= cap) {
      rest = addRows(rest, r);
    } else {
      named.push(r);
    }
  }
  rest = addRows(addRows(rest, result.more), result.small);
  assignSlots(
    named.map((r) => r.key),
    slotMap,
    MAX_SLICES
  );
  const total = metricValue(result.scope, metric);

  const expand = (item: TreeItem) => {
    const node = byId.get(item.id) ?? null;
    item.node = node;
    if (!node || item.other) return;
    const d = data[item.id];
    if (!d || d.group !== node.group) {
      item.loading = true;
      return;
    }
    let sum: TalkRow = { ...EMPTY };
    d.rows.forEach((r, i) => {
      const path: [TalkDimension, string][] = [...item.path, [node.group, r.key]];
      const child: TreeItem = {
        id: nodeId(path),
        key: r.key,
        label: r.key || L.empty,
        value: metricValue(r, metric),
        row: r,
        depth: item.depth + 1,
        path,
        parentLabel: item.label,
        parentValue: item.value,
        node: null,
        loading: false,
        children: [],
        slot: categorical ? i : item.slot,
        shades: categorical ? [] : [...item.shades, i],
        other: false,
      };
      sum = addRows(sum, r);
      if (child.depth <= MAX_LEVELS) expand(child);
      item.children.push(child);
    });
    // whatever the combos don't hold or sits beyond the top N gets computed from the
    // parent value, so the kids always add up to exactly the parent. no gaps, no overshoot
    const restRow = subRows(item.row, sum);
    const restValue = Math.max(0, item.value - item.children.reduce((s, c) => s + c.value, 0));
    if (restValue > 0) {
      const othersCount = Math.max(0, d.groups - d.rows.length);
      item.children.push({
        id: `${item.id}#other`,
        key: "",
        label: othersCount ? L.otherCount(othersCount) : L.other,
        value: restValue,
        row: restRow,
        depth: item.depth + 1,
        path: item.path,
        parentLabel: item.label,
        parentValue: item.value,
        node: null,
        loading: false,
        children: [],
        slot: -1,
        shades: [],
        other: true,
      });
    }
  };

  const items: TreeItem[] = named.map((r) => {
    const path: [TalkDimension, string][] = [[rootGroup, r.key]];
    const it: TreeItem = {
      id: nodeId(path),
      key: r.key,
      label: r.key || L.empty,
      value: metricValue(r, metric),
      row: r,
      depth: 0,
      path,
      parentLabel: null,
      parentValue: total,
      node: null,
      loading: false,
      children: [],
      slot: slotMap.get(r.key) ?? 0,
      shades: [],
      other: false,
    };
    expand(it);
    return it;
  });
  const otherValue = metricValue(rest, metric);
  if (otherValue > 0) {
    items.push({
      id: "#other",
      key: "",
      label: L.otherCount(Math.max(0, result.groups - named.length)),
      value: otherValue,
      row: rest,
      depth: 0,
      path: [],
      parentLabel: null,
      parentValue: total,
      node: null,
      loading: false,
      children: [],
      slot: -1,
      shades: [],
      other: true,
    });
  }
  return { items, total, foldedByMin, shown: named.length };
}

export function flatten(items: TreeItem[]): TreeItem[] {
  const out: TreeItem[] = [];
  const walk = (list: TreeItem[]) => {
    for (const it of list) {
      out.push(it);
      walk(it.children);
    }
  };
  walk(items);
  return out;
}

// --- sunburst ---
export interface Arc {
  item: TreeItem;
  level: number;
  r0: number;
  r1: number;
  a0: number;
  a1: number;
  loading?: boolean;
}

export interface Rings {
  levels: number;
  rootInner: number;
  rootOuter: number;
  band: number;
  gap: number;
}

export function rings(items: TreeItem[], ring: boolean): Rings {
  let levels = 0;
  for (const it of flatten(items)) {
    if (it.children.length || it.loading) levels = Math.max(levels, it.depth + 1);
  }
  levels = Math.min(levels, MAX_LEVELS);
  const gap = levels ? 3 : 0;
  const band = levels ? Math.min(22, 42 / levels) : 0;
  const rootOuter = 100 - levels * (band + gap);
  return { levels, rootInner: ring ? rootOuter * 0.6 : 0, rootOuter, band, gap };
}

// a flat pie with no rings around it (main chart and every card)
export function flatRings(ring: boolean): Rings {
  return { levels: 0, rootInner: ring ? 60 : 0, rootOuter: 100, band: 0, gap: 0 };
}

export function layoutArcs(items: TreeItem[], g: Rings): Arc[] {
  const arcs: Arc[] = [];
  const sum = items.reduce((s, i) => s + i.value, 0) || 1;
  const radii = (level: number): [number, number] =>
    level === 0
      ? [g.rootInner, g.rootOuter]
      : [g.rootOuter + g.gap + (level - 1) * (g.band + g.gap), g.rootOuter + g.gap + (level - 1) * (g.band + g.gap) + g.band];

  const place = (list: TreeItem[], a0: number, a1: number, level: number, base: number) => {
    let cur = a0;
    const span = a1 - a0;
    const denom = Math.max(base, list.reduce((s, i) => s + i.value, 0)) || 1;
    for (const it of list) {
      const w = (it.value / denom) * span;
      const [r0, r1] = radii(level);
      arcs.push({ item: it, level, r0, r1, a0: cur, a1: cur + w });
      if (level < g.levels) {
        if (it.children.length) place(it.children, cur, cur + w, level + 1, it.value);
        else if (it.loading) {
          const [c0, c1] = radii(level + 1);
          arcs.push({ item: it, level: level + 1, r0: c0, r1: c1, a0: cur, a1: cur + w, loading: true });
        }
      }
      cur += w;
    }
  };
  place(items, -Math.PI / 2, (Math.PI * 3) / 2, 0, sum);
  return arcs;
}

const f2 = (v: number) => v.toFixed(2);

export function arcPath(r0: number, r1: number, a0: number, a1: number): string {
  const span = a1 - a0;
  if (span <= 0.0001) return "";
  if (span >= Math.PI * 2 - 0.0001) {
    // full circle: two half arcs. a single 360 degree arc draws exactly nothing, thanks SVG
    const outer = `M ${f2(r1)} 0 A ${f2(r1)} ${f2(r1)} 0 1 1 ${f2(-r1)} 0 A ${f2(r1)} ${f2(r1)} 0 1 1 ${f2(r1)} 0 Z`;
    if (r0 <= 0) return outer;
    return `${outer} M ${f2(r0)} 0 A ${f2(r0)} ${f2(r0)} 0 1 0 ${f2(-r0)} 0 A ${f2(r0)} ${f2(r0)} 0 1 0 ${f2(r0)} 0 Z`;
  }
  const large = span > Math.PI ? 1 : 0;
  const p = (r: number, a: number) => `${f2(r * Math.cos(a))} ${f2(r * Math.sin(a))}`;
  if (r0 <= 0) return `M 0 0 L ${p(r1, a0)} A ${f2(r1)} ${f2(r1)} 0 ${large} 1 ${p(r1, a1)} Z`;
  return `M ${p(r1, a0)} A ${f2(r1)} ${f2(r1)} 0 ${large} 1 ${p(r1, a1)} L ${p(r0, a1)} A ${f2(r0)} ${f2(r0)} 0 ${large} 0 ${p(r0, a0)} Z`;
}
