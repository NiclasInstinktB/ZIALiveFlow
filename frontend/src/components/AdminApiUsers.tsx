import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { api, ApiError } from "../api";
import type { ApiLimitKey, ApiUser, ApiUserCatalog, ApiUserValues } from "../types";

// API users: which other system may do what. The backend checks everything itself,
// this is only the form. Fields, limits and defaults come from the server.

const FEED_LABELS: Record<string, string> = { web: "Web", fw: "Firewall", dns: "DNS" };
const LIMITS: { key: ApiLimitKey; labelKey: string }[] = [
  { key: "max_records", labelKey: "apiUsers.maxRecords" },
  { key: "max_streams", labelKey: "apiUsers.maxStreams" },
  { key: "max_minutes", labelKey: "apiUsers.maxMinutes" },
];

// In the form the IP lists are plain text (one per line) and the limits are strings.
// Number("") is 0 and 0 means unlimited, so an empty field would open the floodgates.
// Thanks, JavaScript.
interface Draft extends Omit<ApiUserValues, ApiLimitKey | "src_ips" | "client_ips"> {
  src_ips: string;
  client_ips: string;
  limits: Record<ApiLimitKey, string>;
}

// FastAPI's own 422 carries a list instead of a sentence, dont show that to anyone.
const errText = (e: unknown, fallback: string) =>
  e instanceof ApiError && typeof e.message === "string" && !e.message.startsWith("[object") ? e.message : fallback;
const lines = (text: string) => text.split(/[\n,;]+/).map((s) => s.trim()).filter(Boolean);
const toggle = (list: string[], key: string) => (list.includes(key) ? list.filter((k) => k !== key) : [...list, key]);

function toDraft(v: ApiUserValues): Draft {
  return {
    enabled: v.enabled,
    note: v.note,
    personal_data: v.personal_data,
    unfiltered: v.unfiltered,
    all_ips: v.all_ips,
    feeds: v.feeds,
    filter_fields: v.filter_fields,
    expires_on: v.expires_on,
    src_ips: v.src_ips.join("\n"),
    client_ips: v.client_ips.join("\n"),
    limits: {
      max_records: String(v.max_records),
      max_streams: String(v.max_streams),
      max_minutes: String(v.max_minutes),
    },
  };
}

function toValues({ limits, ...d }: Draft): ApiUserValues {
  return {
    ...d,
    src_ips: lines(d.src_ips),
    client_ips: lines(d.client_ips),
    expires_on: d.expires_on || null,
    max_records: Number(limits.max_records),
    max_streams: Number(limits.max_streams),
    max_minutes: Number(limits.max_minutes),
  };
}

export function AdminApiUsers() {
  const { t, i18n } = useTranslation();
  const [users, setUsers] = useState<ApiUser[]>([]);
  const [catalog, setCatalog] = useState<ApiUserCatalog | null>(null);
  // null = form closed, "" = new API user, otherwise the one being edited
  const [editing, setEditing] = useState<string | null>(null);
  const [secret, setSecret] = useState<{ username: string; value: string } | null>(null);
  const [err, setErr] = useState("");
  const [msg, setMsg] = useState("");

  async function load() {
    const data = await api.apiUsers.list();
    setUsers(data.users);
    setCatalog(data.catalog);
  }
  useEffect(() => {
    load().catch((e) => setErr(errText(e, t("apiUsers.loadFailed"))));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  async function act(fn: () => Promise<unknown>, done: string) {
    setErr("");
    setMsg("");
    try {
      await fn();
      setMsg(done);
      await load();
    } catch (e) {
      setErr(errText(e, t("common.actionFailed")));
    }
  }

  function rotate(u: ApiUser) {
    if (!confirm(t("apiUsers.confirmSecret", { name: u.username }))) return;
    act(async () => {
      const r = await api.apiUsers.rotate(u.username);
      setSecret({ username: u.username, value: r.secret });
    }, t("apiUsers.secretCreated"));
  }

  function remove(u: ApiUser) {
    if (!confirm(t("apiUsers.confirmDelete", { name: u.username }))) return;
    act(async () => {
      await api.apiUsers.remove(u.username);
      if (editing === u.username) setEditing(null);
      if (secret?.username === u.username) setSecret(null);
    }, t("apiUsers.deleted"));
  }

  const edited = users.find((u) => u.username === editing);

  return (
    <div className="cfg-page">
      <section className="panel">
        <h2 style={{ marginTop: 0 }}>{t("apiUsers.title")}</h2>
        <p className="muted" style={{ marginTop: 0 }}>
          {t("apiUsers.intro")}
        </p>
        {err && <div className="error-box">{err}</div>}
        {msg && <div className="note-box">{msg}</div>}
        {secret && <SecretBox {...secret} onClose={() => setSecret(null)} />}

        <div style={{ overflowX: "auto" }}>
          <table className="user-table">
            <thead>
              <tr>
                <th>{t("apiUsers.name")}</th>
                <th>{t("apiUsers.rights")}</th>
                <th>{t("apiUsers.streams")}</th>
                <th>{t("apiUsers.status")}</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              {users.map((u) => (
                <tr key={u.username}>
                  <td>
                    {u.username}
                    <div className="muted small">{u.note}</div>
                    <div className="muted small">
                      {t("apiUsers.lastLogin")}:{" "}
                      {u.last_login ? new Date(u.last_login).toLocaleString(i18n.language) : t("apiUsers.never")}
                    </div>
                  </td>
                  <td className="small">
                    <div>{u.personal_data ? t("apiUsers.allFields") : t("apiUsers.noPersonal")}</div>
                    <div>
                      {t("apiUsers.sourceIps")}: {u.all_ips ? t("apiUsers.all") : u.src_ips.join(", ")}
                    </div>
                    <div>
                      {u.feeds.map((f) => FEED_LABELS[f] ?? f).join(", ")} ·{" "}
                      {u.unfiltered ? t("apiUsers.sourceIpOptional") : t("apiUsers.sourceIpRequired")}
                    </div>
                    <div className="muted">
                      {[t("apiUsers.local"), ...u.client_ips].join(", ")}
                    </div>
                  </td>
                  <td>
                    {u.active_streams} / {u.max_streams || "∞"}
                  </td>
                  <td>
                    {!u.enabled ? (
                      <span className="off">{t("apiUsers.locked")}</span>
                    ) : u.expired ? (
                      <span className="off">{t("apiUsers.expired")}</span>
                    ) : (
                      <span className="ok">{t("apiUsers.active")}</span>
                    )}
                    {u.expires_on && <div className="muted small">{u.expires_on}</div>}
                  </td>
                  <td>
                    <div className="row-actions">
                      <button className="ghost" onClick={() => setEditing(u.username)}>
                        {t("apiUsers.edit")}
                      </button>
                      <button
                        className="ghost"
                        onClick={() =>
                          act(() => api.apiUsers.update(u.username, { enabled: !u.enabled }), t("apiUsers.saved"))
                        }
                      >
                        {u.enabled ? t("apiUsers.lock") : t("apiUsers.unlock")}
                      </button>
                      <button className="ghost" onClick={() => rotate(u)}>
                        {t("apiUsers.newSecret")}
                      </button>
                      <button className="danger" onClick={() => remove(u)}>
                        {t("common.delete")}
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
              {catalog && users.length === 0 && (
                <tr>
                  <td colSpan={5} className="muted">
                    {t("apiUsers.empty")}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
        {editing === null && (
          <button className="primary" disabled={!catalog} onClick={() => setEditing("")}>
            {t("apiUsers.add")}
          </button>
        )}
      </section>

      {catalog && editing !== null && (editing === "" || edited) && (
        <ApiUserForm
          key={editing}
          catalog={catalog}
          user={edited}
          onCancel={() => setEditing(null)}
          onSaved={(text, created) => {
            setEditing(null);
            setErr("");
            setMsg(text);
            if (created) setSecret(created);
            load().catch((e) => setErr(errText(e, t("apiUsers.loadFailed"))));
          }}
        />
      )}
    </div>
  );
}

function SecretBox({ username, value, onClose }: { username: string; value: string; onClose: () => void }) {
  const { t } = useTranslation();
  const [copied, setCopied] = useState("");
  async function copy() {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(t("apiUsers.copied"));
    } catch {
      // no clipboard on plain http, so good old select and copy it is
      setCopied(t("apiUsers.copyFailed"));
    }
  }
  return (
    <div className="note-box">
      <b>{username}:</b> {t("apiUsers.secretOnce")}
      <div className="mono" style={{ margin: "8px 0", wordBreak: "break-all", userSelect: "all" }}>
        {value}
      </div>
      <div className="form-actions">
        <button className="primary" onClick={copy}>
          {t("apiUsers.copy")}
        </button>
        <button className="ghost" onClick={onClose}>
          {t("common.close")}
        </button>
        <span className="muted small">{copied}</span>
      </div>
    </div>
  );
}

function ApiUserForm({
  catalog,
  user,
  onCancel,
  onSaved,
}: {
  catalog: ApiUserCatalog;
  user?: ApiUser;
  onCancel: () => void;
  onSaved: (text: string, created?: { username: string; value: string }) => void;
}) {
  const { t } = useTranslation();
  const [name, setName] = useState("");
  const [d, setD] = useState<Draft>(() => toDraft(user ?? catalog.defaults));
  const [err, setErr] = useState("");
  const [saving, setSaving] = useState(false);

  const set = <K extends keyof Draft>(key: K, value: Draft[K]) => setD((prev) => ({ ...prev, [key]: value }));
  const setLimit = (key: ApiLimitKey, value: string) =>
    setD((prev) => ({ ...prev, limits: { ...prev.limits, [key]: value } }));
  const limitsOk = LIMITS.every(({ key }) => /^\d+$/.test(d.limits[key]));

  // Only fills in the form. Nothing is live until somebody presses save.
  function fullAccess() {
    setD((prev) => ({
      ...prev,
      personal_data: true,
      unfiltered: true,
      all_ips: true,
      feeds: catalog.feeds,
      filter_fields: catalog.filter_fields,
      limits: { max_records: "0", max_streams: "0", max_minutes: "0" },
    }));
  }

  async function save(e: React.FormEvent) {
    e.preventDefault();
    setErr("");
    setSaving(true);
    try {
      const values = toValues(d);
      if (user) {
        await api.apiUsers.update(user.username, values);
        onSaved(t("apiUsers.saved"));
      } else {
        const r = await api.apiUsers.create(name.trim(), values);
        onSaved(t("apiUsers.saved"), { username: r.user.username, value: r.secret });
      }
    } catch (e) {
      setErr(errText(e, t("apiUsers.saveFailed")));
      setSaving(false);
    }
  }

  return (
    <section className="panel" style={{ marginTop: 16 }}>
      <h2 style={{ marginTop: 0 }}>{user ? user.username : t("apiUsers.add")}</h2>
      <form className="cfg-form" onSubmit={save}>
        <section className="cfg-section">
          <h3>{t("apiUsers.general")}</h3>
          <div className="cfg-grid">
            {!user && (
              <div className="cfg-field">
                <label htmlFor="au-name">{t("apiUsers.name")}</label>
                <input id="au-name" value={name} autoComplete="off" onChange={(e) => setName(e.target.value)} />
                <span className="hint">{t("apiUsers.nameHint")}</span>
              </div>
            )}
            <div className="cfg-field">
              <label htmlFor="au-note">{t("apiUsers.note")}</label>
              <input id="au-note" value={d.note} maxLength={200} onChange={(e) => set("note", e.target.value)} />
            </div>
            <div className="cfg-field">
              <label htmlFor="au-exp">{t("apiUsers.expiry")}</label>
              <input
                id="au-exp"
                type="date"
                value={d.expires_on ?? ""}
                onChange={(e) => set("expires_on", e.target.value || null)}
              />
              <span className="hint">{t("apiUsers.expiryHint")}</span>
            </div>
          </div>
        </section>

        <section className="cfg-section">
          <h3>{t("apiUsers.rights")}</h3>
          <div className="form-actions" style={{ marginBottom: 14 }}>
            <button type="button" className="ghost" onClick={fullAccess}>
              {t("apiUsers.fullAccess")}
            </button>
            <span className="muted small">{t("apiUsers.fullAccessHint")}</span>
          </div>
          <div className="cfg-grid">
            <div className="cfg-field cfg-check col-2">
              <input
                id="au-nopii"
                type="checkbox"
                checked={!d.personal_data}
                onChange={(e) => set("personal_data", !e.target.checked)}
              />
              <label htmlFor="au-nopii">{t("apiUsers.noPersonal")}</label>
            </div>
            <span className="hint muted small" style={{ gridColumn: "1 / -1" }}>
              {t("apiUsers.noPersonalHint", { fields: catalog.personal_fields.join(", ") })}
            </span>

            <div className="cfg-field col-2">
              <label htmlFor="au-scope">{t("apiUsers.sourceIps")}</label>
              <select
                id="au-scope"
                value={d.all_ips ? "all" : "list"}
                onChange={(e) => set("all_ips", e.target.value === "all")}
              >
                <option value="list">{t("apiUsers.onlyThese")}</option>
                <option value="all">{t("apiUsers.all")}</option>
              </select>
              {!d.all_ips && (
                <textarea
                  aria-label={t("apiUsers.sourceIps")}
                  rows={4}
                  style={{ width: "100%", boxSizing: "border-box" }}
                  value={d.src_ips}
                  placeholder={"10.20.30.40\n10.20.30.0/24\n10.20.30.10-10.20.30.50"}
                  onChange={(e) => set("src_ips", e.target.value)}
                />
              )}
              <span className="hint">{t("apiUsers.sourceIpsHint")}</span>
            </div>

            <div className="cfg-field col-2">
              <label>{t("apiUsers.feeds")}</label>
              <div className="perm-picker">
                {catalog.feeds.map((f) => (
                  <label key={f} className="perm-chip">
                    <input type="checkbox" checked={d.feeds.includes(f)} onChange={() => set("feeds", toggle(d.feeds, f))} />
                    {FEED_LABELS[f] ?? f}
                  </label>
                ))}
              </div>
            </div>

            <div className="cfg-field col-2">
              <label>{t("apiUsers.filterFields")}</label>
              <div className="perm-picker">
                {catalog.filter_fields.map((f) => {
                  const locked = !d.personal_data && catalog.personal_fields.includes(f);
                  return (
                    <label key={f} className={locked ? "perm-chip muted" : "perm-chip"}>
                      <input
                        type="checkbox"
                        disabled={locked}
                        checked={!locked && d.filter_fields.includes(f)}
                        onChange={() => set("filter_fields", toggle(d.filter_fields, f))}
                      />
                      {f}
                    </label>
                  );
                })}
              </div>
              <span className="hint">{t("apiUsers.filterFieldsHint")}</span>
            </div>

            <div className="cfg-field cfg-check col-2">
              <input
                id="au-unf"
                type="checkbox"
                checked={d.unfiltered}
                onChange={(e) => set("unfiltered", e.target.checked)}
              />
              <label htmlFor="au-unf">{t("apiUsers.unfiltered")}</label>
            </div>
            {d.unfiltered && (
              <div className="note-box" style={{ gridColumn: "1 / -1" }}>
                {t("apiUsers.unfilteredHint")}
              </div>
            )}
          </div>
        </section>

        <section className="cfg-section">
          <h3>{t("apiUsers.limits")}</h3>
          <div className="cfg-grid">
            {LIMITS.map(({ key, labelKey }) => (
              <div key={key} className="cfg-field">
                <label htmlFor={`au-${key}`}>{t(labelKey)}</label>
                <input
                  id={`au-${key}`}
                  type="number"
                  min={0}
                  max={catalog.limits[key]}
                  value={d.limits[key]}
                  onChange={(e) => setLimit(key, e.target.value)}
                />
                <span className="hint">{t("apiUsers.zeroUnlimited")}</span>
              </div>
            ))}
          </div>
        </section>

        <section className="cfg-section">
          <h3>{t("apiUsers.accessFrom")}</h3>
          <div className="cfg-field">
            <label htmlFor="au-clients">{t("apiUsers.clientIps")}</label>
            <textarea
              id="au-clients"
              rows={3}
              style={{ width: "100%", boxSizing: "border-box" }}
              value={d.client_ips}
              onChange={(e) => set("client_ips", e.target.value)}
            />
            <span className="hint">{t("apiUsers.clientIpsHint")}</span>
          </div>
        </section>

        {err && <div className="error-box">{err}</div>}
        {!limitsOk && <div className="error-box">{t("apiUsers.limitsInvalid")}</div>}
        <div className="form-actions">
          <button className="primary" type="submit" disabled={saving || !limitsOk || (!user && !name.trim())}>
            {user ? t("common.save") : t("common.create")}
          </button>
          <button type="button" className="ghost" onClick={onCancel}>
            {t("common.cancel")}
          </button>
        </div>
      </form>
    </section>
  );
}
