// formatters for top talker, both the admin and the management view use these.
// every helper takes an optional locale. undefined = whatever the browser says, components
// pass i18n.language so numbers match the UI language and not the OS one

const cache = new Map<string, Intl.NumberFormat>();

// Intl.NumberFormat is not free to construct and we format hundreds of cells per render,
// so keep one per locale+options combo around
function fmt(locale: string | undefined, opts: Intl.NumberFormatOptions = {}): Intl.NumberFormat {
  const key = `${locale ?? ""}|${JSON.stringify(opts)}`;
  let f = cache.get(key);
  if (!f) {
    f = new Intl.NumberFormat(locale, opts);
    cache.set(key, f);
  }
  return f;
}

export function numFmt(locale?: string): Intl.NumberFormat {
  return fmt(locale);
}

// old callers still do nf.format(x), keep that working with the browser default
export const nf = numFmt();

export function fmtNum(v: number, locale?: string): string {
  return fmt(locale).format(v);
}

// fixed decimals but locale decimal sign. no grouping, "1.023 KB" would look like a thousand
function fixed(v: number, digits: number, locale?: string): string {
  return fmt(locale, { minimumFractionDigits: digits, maximumFractionDigits: digits, useGrouping: false }).format(v);
}

export function fmtBytes(n: number, locale?: string): string {
  if (!n) return "0 B";
  const u = ["B", "KB", "MB", "GB", "TB", "PB"];
  let i = 0;
  let v = n;
  while (v >= 1024 && i < u.length - 1) {
    v /= 1024;
    i++;
  }
  return `${fixed(v, i === 0 ? 0 : v < 10 ? 2 : v < 100 ? 1 : 0, locale)} ${u[i]}`;
}

export function fmtRate(bytes: number, seconds: number, locale?: string): string {
  const mbit = (bytes * 8) / seconds / 1_000_000;
  if (mbit >= 1000) return `${fixed(mbit / 1000, 2, locale)} Gbit/s`;
  return `${fixed(mbit, mbit < 10 ? 2 : 1, locale)} Mbit/s`;
}

// share is 0..100, not 0..1. small shares get one decimal, otherwise the legend is
// full of "0 %" which tells nobody anything
export function fmtPct(share: number, locale?: string, digits = share < 10 ? 1 : 0): string {
  return fmt(locale, { style: "percent", minimumFractionDigits: digits, maximumFractionDigits: digits }).format(share / 100);
}

// h:mm:ss, no locale needed, colons are colons everywhere we ship
// log time (epoch seconds) with date, in the browser time zone
const dateCache = new Map<string, Intl.DateTimeFormat>();
export function fmtLogTime(epoch: number, locale?: string): string {
  const key = locale ?? "";
  let f = dateCache.get(key);
  if (!f) {
    f = new Intl.DateTimeFormat(locale, {
      day: "2-digit",
      month: "2-digit",
      year: "numeric",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });
    dateCache.set(key, f);
  }
  return f.format(new Date(epoch * 1000));
}

export function fmtDur(sec: number): string {
  const s = Math.max(0, Math.floor(sec));
  const m = Math.floor(s / 60);
  const h = Math.floor(m / 60);
  const pad = (x: number) => String(x).padStart(2, "0");
  return h ? `${h}:${pad(m % 60)}:${pad(s % 60)} h` : `${m}:${pad(s % 60)} min`;
}
