// export the management chart as PNG or PDF, with period, source and settings printed on it.
// no extra package: we build our own SVG (always light, it ends up in reports and on paper),
// PNG rasterises that through a canvas, PDF goes through the browser print dialog
// ("save as PDF"), so it stays vector and sharp. way less hassle than a pdf lib
//
// this isn't a component so there's no useTranslation here. callers hand in their t and
// the UI locale, everything the picture says goes through those
import type { TFunction } from "i18next";
import type { TalkSort } from "../types";
import { fmtBytes, fmtDur, fmtNum, fmtPct } from "./toptalkFormat";
import { arcPath, colorOf, flatRings, flatten, isHatched, layoutArcs, LIGHT, type TreeItem } from "./toptalkTree";

export interface ExportMeta {
  title: string;
  settingsLine: string;
  source: string;
  seconds: number; // how far back the sums reach
  feeds: string;
  blocked: boolean;
  appName?: string; // the configurable app name, goes into the footer
}

interface ExportInput {
  items: TreeItem[];
  chart: "bar" | "pie" | "ring";
  metric: TalkSort;
  total: number;
  rootLabel: string;
  meta: ExportMeta;
}

const DEFAULT_APP = "ZIA Live-Flow";
const FONT = "Segoe UI, Roboto, Helvetica, Arial, sans-serif";
const MONO = "Cascadia Code, Consolas, monospace";

function esc(s: string): string {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

function cut(s: string, n: number): string {
  return s.length > n ? `${s.slice(0, n - 1)}…` : s;
}

function fmtM(v: number, m: TalkSort, t: TFunction, locale?: string): string {
  return m === "logs" ? t("toptalk.metric.logsValue", { count: v, n: fmtNum(v, locale) }) : fmtBytes(v, locale);
}

function stamp(d: Date, locale?: string): string {
  return d.toLocaleString(locale, { year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit" });
}

function clock(d: Date, locale?: string): string {
  return d.toLocaleTimeString(locale, { hour: "2-digit", minute: "2-digit" });
}

// file names stay ISO-ish on purpose, they sort properly in a folder no matter the UI language
function fileStamp(d: Date): string {
  const p = (x: number) => String(x).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}_${p(d.getHours())}-${p(d.getMinutes())}`;
}

function hatchDefs(colors: Set<string>): string {
  return [...colors]
    .map(
      (c) =>
        `<pattern id="h${c.slice(1)}" patternUnits="userSpaceOnUse" width="6" height="6" patternTransform="rotate(45)">` +
        `<rect width="6" height="6" fill="${c}"/><line x1="0" y1="0" x2="0" y2="6" stroke="${LIGHT.hatchInk}" stroke-width="2.6"/></pattern>`
    )
    .join("");
}

export function buildSvg(
  input: ExportInput,
  t: TFunction,
  locale?: string,
  now = new Date()
): { svg: string; width: number; height: number } {
  const { items, chart, metric, total, rootLabel, meta } = input;
  const bar = chart === "bar";
  const T = LIGHT;
  const W = 1240;
  const parts: string[] = [];
  const hatched = new Set<string>();
  const m = (v: number) => fmtM(v, metric, t, locale);
  const pct = (share: number) => fmtPct(share, locale);
  const fill = (it: TreeItem) => {
    const c = colorOf(T, it, bar);
    if (isHatched(it, bar)) {
      hatched.add(c);
      return `url(#h${c.slice(1)})`;
    }
    return c;
  };
  const from = new Date(now.getTime() - meta.seconds * 1000);
  const sameDay = from.toDateString() === now.toDateString();
  const period = t("toptalk.export.range", {
    from: stamp(from, locale),
    to: sameDay ? clock(now, locale) : stamp(now, locale),
    dur: fmtDur(meta.seconds),
  });

  // header
  parts.push(`<text x="32" y="48" font-size="24" font-weight="700" fill="${T.text}">${esc(meta.title)}</text>`);
  parts.push(`<text x="32" y="74" font-size="15" fill="${T.text}">${esc(meta.settingsLine)}</text>`);
  const info = [
    t("toptalk.export.period", { period }),
    t("toptalk.export.source", { source: meta.source }),
    t("toptalk.export.feeds", { feeds: meta.feeds }),
    meta.blocked ? t("toptalk.export.blockedIn") : t("toptalk.export.blockedOut"),
  ].join(" · ");
  parts.push(`<text x="32" y="98" font-size="13" fill="${T.muted}">${esc(info)}</text>`);
  parts.push(
    `<text x="32" y="120" font-size="13" fill="${T.muted}">${esc(
      `${t("toptalk.export.total", { value: m(total) })} · ${t("toptalk.export.estimated")}`
    )}</text>`
  );
  parts.push(`<line x1="32" y1="136" x2="${W - 32}" y2="136" stroke="${T.grid}" stroke-width="1"/>`);

  const valueHead = esc(t("toptalk.export.value"));
  const shareHead = esc(t("toptalk.export.share"));
  const flat = flatten(items);
  const y0 = 160;
  let contentBottom = y0;

  if (bar) {
    const max = Math.max(1, ...flat.map((i) => i.value));
    const rowH = 26;
    const barX = 420;
    const barW = 560;
    parts.push(`<text x="32" y="${y0}" font-size="12" font-weight="600" fill="${T.muted}">${esc(rootLabel)}</text>`);
    parts.push(`<text x="${W - 132}" y="${y0}" font-size="12" font-weight="600" fill="${T.muted}" text-anchor="end">${valueHead}</text>`);
    parts.push(`<text x="${W - 32}" y="${y0}" font-size="12" font-weight="600" fill="${T.muted}" text-anchor="end">${shareHead}</text>`);
    flat.forEach((it, i) => {
      const y = y0 + 14 + i * rowH;
      const share = total ? (it.value / total) * 100 : 0;
      const w = Math.max(2, (it.value / max) * barW);
      parts.push(
        `<text x="${32 + it.depth * 18}" y="${y + 13}" font-size="13" font-family="${it.other ? FONT : MONO}" ` +
          `fill="${it.other ? T.muted : T.text}"${it.other ? ' font-style="italic"' : ""}>${esc(cut(it.label, 46 - it.depth * 2))}</text>`
      );
      parts.push(`<rect x="${barX}" y="${y + 2}" width="${barW}" height="14" fill="${T.grid}" opacity="0.45" rx="3"/>`);
      parts.push(`<rect x="${barX}" y="${y + 2}" width="${w.toFixed(1)}" height="14" fill="${colorOf(T, it, true)}" rx="3"/>`);
      parts.push(`<text x="${W - 132}" y="${y + 13}" font-size="13" fill="${T.text}" text-anchor="end">${esc(m(it.value))}</text>`);
      parts.push(`<text x="${W - 32}" y="${y + 13}" font-size="13" fill="${T.muted}" text-anchor="end">${esc(pct(share))}</text>`);
    });
    contentBottom = y0 + 14 + flat.length * rowH;
  } else {
    const ring = chart === "ring";
    const pie = (list: TreeItem[], scale: number) =>
      layoutArcs(list, flatRings(ring))
        .map((a) => {
          const d = arcPath(a.r0, a.r1, a.a0, a.a1);
          return d
            ? `<path d="${d}" fill="${fill(a.item)}" fill-rule="evenodd" stroke="${T.surface}" stroke-width="${(1.6 / scale).toFixed(2)}"/>`
            : "";
        })
        .join("");
    const legend = (list: TreeItem[], x: number, y: number, right: number, base: number, maxChars: number) => {
      list.forEach((it, i) => {
        const yy = y + i * 24;
        const share = base ? (it.value / base) * 100 : 0;
        parts.push(`<rect x="${x}" y="${yy + 3}" width="12" height="12" rx="2" fill="${fill(it)}"/>`);
        parts.push(
          `<text x="${x + 20}" y="${yy + 13}" font-size="13" font-family="${it.other ? FONT : MONO}" fill="${it.other ? T.muted : T.text}"` +
            `${it.other ? ' font-style="italic"' : ""}>${esc(cut(it.label, maxChars))}</text>`
        );
        parts.push(`<text x="${right - 70}" y="${yy + 13}" font-size="13" fill="${T.text}" text-anchor="end">${esc(m(it.value))}</text>`);
        parts.push(`<text x="${right}" y="${yy + 13}" font-size="13" fill="${T.muted}" text-anchor="end">${esc(pct(share))}</text>`);
      });
      return y + list.length * 24;
    };

    // main pie on the left, legend for the top level on the right
    const cx = 300;
    const cy = y0 + 230;
    const s = 2.25;
    parts.push(`<g transform="translate(${cx} ${cy}) scale(${s})">${pie(items, s)}</g>`);
    if (ring) {
      parts.push(`<text x="${cx}" y="${cy + 6}" font-size="30" font-weight="700" fill="${T.text}" text-anchor="middle">${esc(m(total))}</text>`);
      parts.push(
        `<text x="${cx}" y="${cy + 32}" font-size="14" fill="${T.muted}" text-anchor="middle">${esc(t("toptalk.export.centerTotal"))}</text>`
      );
    }
    const lx = 600;
    parts.push(`<text x="${lx + 20}" y="${y0}" font-size="12" font-weight="600" fill="${T.muted}">${esc(rootLabel)}</text>`);
    parts.push(`<text x="${W - 102}" y="${y0}" font-size="12" font-weight="600" fill="${T.muted}" text-anchor="end">${valueHead}</text>`);
    parts.push(`<text x="${W - 32}" y="${y0}" font-size="12" font-weight="600" fill="${T.muted}" text-anchor="end">${shareHead}</text>`);
    const legEnd = legend(items, lx, y0 + 12, W - 32, total, 48);
    contentBottom = Math.max(cy + 230, legEnd);

    // expanded cards below, two per row: small pie plus legend
    const open = flatten(items).filter((it) => it.node && it.children.length);
    const cardW = (W - 64 - 24) / 2;
    const empty = t("toptalk.mgmt.empty");
    let rowTop = contentBottom + 30;
    for (let i = 0; i < open.length; i += 2) {
      let rowBottom = rowTop;
      for (let j = 0; j < 2 && i + j < open.length; j++) {
        const it = open[i + j];
        const x0 = 32 + j * (cardW + 24);
        const path = it.path.map(([, v]) => v || empty).join(" › ");
        parts.push(`<rect x="${x0}" y="${rowTop}" width="${cardW}" height="10" fill="none"/>`);
        parts.push(`<rect x="${x0}" y="${rowTop + 4}" width="4" height="18" fill="${colorOf(T, it, false)}"/>`);
        parts.push(`<text x="${x0 + 12}" y="${rowTop + 18}" font-size="14" font-weight="600" font-family="${MONO}" fill="${T.text}">${esc(cut(path, 52))}</text>`);
        parts.push(`<text x="${x0 + cardW}" y="${rowTop + 18}" font-size="13" fill="${T.muted}" text-anchor="end">${esc(m(it.value))}</text>`);
        const pcx = x0 + 90;
        const pcy = rowTop + 40 + 85;
        const ps = 0.82;
        parts.push(`<g transform="translate(${pcx} ${pcy}) scale(${ps})">${pie(it.children, ps)}</g>`);
        const end = legend(it.children, x0 + 196, rowTop + 40, x0 + cardW, it.value, 30);
        rowBottom = Math.max(rowBottom, pcy + 85, end);
      }
      rowTop = rowBottom + 30;
    }
    if (open.length) contentBottom = rowTop - 10;
  }

  const footY = contentBottom + 36;
  const app = meta.appName?.trim() || DEFAULT_APP;
  parts.push(`<line x1="32" y1="${footY - 18}" x2="${W - 32}" y2="${footY - 18}" stroke="${T.grid}" stroke-width="1"/>`);
  parts.push(
    `<text x="32" y="${footY}" font-size="11" fill="${T.muted}">${esc(t("toptalk.export.footer", { when: stamp(now, locale), app }))}</text>`
  );
  const H = footY + 24;
  const svg =
    `<svg xmlns="http://www.w3.org/2000/svg" width="${W}" height="${H}" viewBox="0 0 ${W} ${H}" font-family="${FONT}">` +
    `<defs>${hatchDefs(hatched)}</defs><rect width="${W}" height="${H}" fill="${T.surface}"/>${parts.join("")}</svg>`;
  return { svg, width: W, height: H };
}

function download(blob: Blob, name: string) {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

// these errors only land in the console, nobody sees them in the UI, so plain english is fine
function toPng(svg: string, width: number, height: number, scale = 2): Promise<Blob> {
  return new Promise((resolve, reject) => {
    const url = URL.createObjectURL(new Blob([svg], { type: "image/svg+xml;charset=utf-8" }));
    const img = new Image();
    img.onload = () => {
      const canvas = document.createElement("canvas");
      canvas.width = width * scale;
      canvas.height = height * scale;
      const ctx = canvas.getContext("2d");
      if (!ctx) {
        reject(new Error("no canvas context"));
        return;
      }
      ctx.scale(scale, scale);
      ctx.drawImage(img, 0, 0, width, height);
      URL.revokeObjectURL(url);
      canvas.toBlob((b) => (b ? resolve(b) : reject(new Error("PNG encoding failed"))), "image/png");
    };
    img.onerror = () => {
      URL.revokeObjectURL(url);
      reject(new Error("SVG could not be loaded"));
    };
    img.src = url;
  });
}

function printPdf(svg: string, title: string, t: TFunction, locale?: string) {
  // own window with the report, print dialog in there ("save as PDF"). the page title
  // becomes the suggested file name. button on top in case someone closed the dialog too fast
  const html =
    `<!doctype html><html lang="${esc(locale ?? "en")}"><head><meta charset="utf-8"><title>${esc(title)}</title>` +
    `<style>@page{size:A4 landscape;margin:10mm}html,body{margin:0;background:#f4f4f2;font-family:${FONT}}` +
    `.bar{position:sticky;top:0;display:flex;gap:12px;align-items:center;padding:10px 16px;background:#fff;border-bottom:1px solid #e4e3df}` +
    `.bar button{font:inherit;padding:6px 14px;border-radius:6px;border:1px solid #2a78d6;background:#2a78d6;color:#fff;cursor:pointer}` +
    `.bar span{color:#52514e;font-size:13px}.page{max-width:1240px;margin:16px auto;background:#fff;box-shadow:0 2px 12px rgba(0,0,0,.08)}` +
    `svg{width:100%;height:auto;display:block}@media print{.bar{display:none}html,body{background:#fff}.page{margin:0;box-shadow:none;max-width:none}}</style>` +
    `</head><body><div class="bar"><button id="print">${esc(t("toptalk.export.printButton"))}</button>` +
    `<span>${esc(t("toptalk.export.printHint"))}</span></div><div class="page">${svg}</div></body></html>`;
  const url = URL.createObjectURL(new Blob([html], { type: "text/html;charset=utf-8" }));
  const w = window.open(url, "_blank");
  if (!w) {
    // popup blocked. fine, then it's a file, open it yourself and print from there
    download(new Blob([html], { type: "text/html;charset=utf-8" }), `${title}.html`);
    URL.revokeObjectURL(url);
    return;
  }
  w.addEventListener("load", () => {
    w.document.getElementById("print")?.addEventListener("click", () => w.print());
    w.focus();
    w.print();
    URL.revokeObjectURL(url);
  });
}

export async function exportChart(kind: "png" | "pdf", input: ExportInput, t: TFunction, locale?: string): Promise<void> {
  const now = new Date();
  const { svg, width, height } = buildSvg(input, t, locale, now);
  const name = `Top-Talker_${fileStamp(now)}`;
  if (kind === "png") {
    download(await toPng(svg, width, height), `${name}.png`);
  } else {
    printPdf(svg, name, t, locale);
  }
}
