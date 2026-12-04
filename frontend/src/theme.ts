// light or dark, remembered per browser. dark is the default. it's set as data-theme on
// <html>, the colours themselves live in index.css

export type Theme = "dark" | "light";
const KEY = "ui.theme";

export function getTheme(): Theme {
  try {
    return localStorage.getItem(KEY) === "light" ? "light" : "dark";
  } catch {
    return "dark";
  }
}

export function applyTheme(t: Theme): void {
  document.documentElement.dataset.theme = t;
}

export function setTheme(t: Theme): void {
  try {
    localStorage.setItem(KEY, t);
  } catch {
    /* private window or similar, then it only lasts until the next reload */
  }
  applyTheme(t);
}
