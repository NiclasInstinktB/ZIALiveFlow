// Account source: "local" = local account (password held by the app), "ad" = signed in via AD/LDAP.
export type AccountSource = "local" | "ad";
// Permission catalogue entry (key plus display name) for the UI checkboxes.
export interface PermissionCatalogItem {
  key: string;
  label: string;
}

export interface Me {
  username: string;
  display_name: string;
  is_admin: boolean;
  source: AccountSource;
  // The user's effective permissions plus the full catalogue (drives tabs and checkboxes).
  permissions: string[];
  permission_catalog: PermissionCatalogItem[];
  idle_timeout_minutes: number;
  session_ttl_minutes: number;
  retention_minutes: number;
  version: string;
  // Instance defaults from the admin backend.
  // Name shown in the header and the browser tab.
  app_name: string;
  // Language for visitors who have not picked one themselves.
  default_language: string;
  // Link to the source, shown in the footer. The AGPL expects people who use the app
  // over a network to be able to reach it.
  source_url: string;
  // Appended to a user filter containing no "@". Empty appends nothing.
  user_domain_suffix: string;
  // biggest allowed net for IP filters (smallest prefix), set in the admin backend
  filter_min_ipv4_prefix?: number;
  filter_min_ipv6_prefix?: number;
}

export type FilterField =
  | "src_ip" | "dst_ip" | "user" | "location"
  | "src_port" | "dst_port" | "server_ip" | "server_port" | "client_public_ip"
  | "proto" | "action" | "host" | "target" | "rule" | "category" | "app_name"
  | "dept" | "device_name" | "device_owner" | "http_status" | "reason"
  | "dns_response" | "dns_error" | "dns_req_type" | "fwd_rule" | "ssl_policy"
  | "url_policy" | "dest_country" | "tunnel_type";

export interface FilterSpec {
  field: FilterField;
  value: string;
}

// AND/OR on two levels: inside a group its `op` joins the items, between the groups the
// `join` does. That makes both readings expressible:
//   (source A OR source B) AND destination C
//   source A OR (source B AND destination C)
// and the user never has to type parentheses or learn a precedence rule.
export type FilterOp = "and" | "or";

export interface FilterGroup {
  op: FilterOp;
  items: FilterSpec[];
}

// The NSS feeds (column 0 of every line). Selectable per view: the server only
// sends what is ticked, so a noisy feed can be switched off for this view alone.
export type FeedType = "web" | "fw" | "dns";
export const ALL_FEEDS: FeedType[] = ["web", "fw", "dns"];

export interface StreamStats {
  filters: FilterSpec[];
  groups?: FilterGroup[];
  join?: FilterOp;
  feeds?: FeedType[];
  buffered: number;
  matched: number;
  dropped_slow: number;
  // Is the NSS feed alive? Kept apart from the WebSocket connection: that one can
  // be up while no line has arrived for hours. Optional, because a server from
  // before this field simply does not send it.
  feed?: FeedState;
}

export interface FeedState {
  // Has a single line been seen since the process started?
  ever: boolean;
  // Seconds since the last line, 0 when none ever arrived.
  idle_seconds: number;
  // Lines arrived earlier, but the newest is older than the configured threshold.
  stale: boolean;
}

export type Verdict =
  | "allowed"
  | "blocked"
  | "no_response"
  | "ssl_failed"
  | "http_error"
  | "dns_error"
  | "unknown";

export interface FlowRecord {
  id: number;
  received_at: number;
  logtype: FeedType;
  ts: string;
  // ts resolved to epoch seconds (the backend knows the feed's time zone). null = not parseable.
  ts_epoch: number | null;
  user: string;
  location: string;
  dept: string;
  src_ip: string;
  src_port: number | null;
  dst_ip: string;
  dst_port: number | null;
  server_ip: string;
  server_port: number | null;
  client_public_ip: string;
  proto: string;
  action: string;
  target: string;
  host: string;
  reason: string;
  rule: string;
  rule_type: string;
  bytes_tx: number;
  bytes_rx: number;
  http_method: string;
  http_status: string;
  category: string;
  url_class: string;
  app_name: string;
  app_class: string;
  nwservice: string;
  tls_version: string;
  tls_cipher: string;
  server_tls_version: string;
  threat_name: string;
  threat_category: string;
  risk_score: number | null;
  user_agent: string;
  device_name: string;
  device_owner: string;
  content_type: string;
  dest_country: string;
  tunnel_type: string;
  dnat: string;
  num_sessions: number | null;
  duration_ms: number | null;
  ssl_inspected: string;
  ssl_policy: string;
  ssl_policy_reason: string;
  url_policy: string;
  fwd_rule: string;
  gateway: string;
  flow_type: string;
  dns_req_type: string;
  dns_req_action: string;
  dns_req_rule: string;
  dns_response: string;
  dns_res_type: string;
  dns_res_action: string;
  dns_res_rule: string;
  dns_error: string;
  dns_res_ip_cat: string;
  verdict: Verdict;
  severity: "good" | "warn" | "bad" | "info";
}

export interface AdminUser {
  username: string;
  display_name: string;
  // Effective permissions (read-only): they come from group membership and nothing else.
  permissions: string[];
  is_admin: boolean;
  source: AccountSource;
  enabled: boolean;
  created_at: string;
  last_login?: string;
  // Names of the groups the account is a DIRECT member of (local or ad_user).
  groups: string[];
}

// ── Admin backend: status and diagnostics ──────────────────────────
export interface FeedColumn {
  name: string;
  index: number;
  fill_pct: number | null;
}
export interface FeedHealth {
  feed: string;
  lines: number;
  expected_cols: number;
  last_field_count: number;
  field_count_min: number;
  field_count_max: number;
  short_lines: number;
  sampled: number;
  last_seen: number;
  columns: FeedColumn[];
}
export interface AdminStatus {
  version: string;
  app_env: string;
  is_production: boolean;
  started_at: number;
  uptime_seconds: number;
  now: number;
  ingest: {
    enabled: boolean;
    bind_host: string;
    web_port: number;
    fw_port: number;
    dns_port: number;
    web_listening: boolean;
    fw_listening: boolean;
    dns_listening: boolean;
  };
  throughput: { total_lines: number; other_lines: number; active_views: number; buffered: number };
  feeds: FeedHealth[];
  retention_minutes: number;
  buffer_max_records: number;
  session: { idle_minutes: number; ttl_minutes: number; cookie_secure: boolean; cookie_samesite: string };
  accounts?: { total: number; admins: number; viewers: number; enabled: number; disabled: number };
  security?: { jwt_secret_is_default: boolean };
}

// ── Admin backend: settings ────────────────────────────────────────
// The form is generated from what the backend sends, not from a list kept here.
// backend/settings_store.py SPECS is the single definition of what exists and what is
// valid; duplicating it in the frontend would guarantee the two drift apart.
export type SettingValue = string | number | boolean;

// "live" applies at once, "restart" is stored now but needs a restart to take effect.
export type SettingTier = "live" | "restart";

export interface SettingSpec {
  kind: "int" | "text" | "bool" | "choice";
  tier: SettingTier;
  hint: string;
  min?: number;
  max?: number;
  max_length?: number;
  choices?: string[];
}

export interface AppSettings {
  editable: Record<string, SettingValue>;
  catalogue: Record<string, SettingSpec>;
  restart_required: string[];
  // Settings just saved that will only take effect after a restart.
  restart_pending: string[];
  read_only: Record<string, string | number | boolean>;
}

// ── API users, see docs/API.md ─────────────────────────────────────
export type ApiLimitKey = "max_records" | "max_streams" | "max_minutes";
export interface ApiUserValues extends Record<ApiLimitKey, number> {
  enabled: boolean;
  note: string;
  personal_data: boolean;
  unfiltered: boolean;
  all_ips: boolean;
  src_ips: string[];
  feeds: string[];
  filter_fields: string[];
  client_ips: string[];
  expires_on: string | null;
}
export interface ApiUser extends ApiUserValues {
  username: string;
  created_at: string;
  created_by: string;
  last_login: string | null;
  expired: boolean;
  active_streams: number;
}
export interface ApiUserCatalog {
  feeds: string[];
  filter_fields: string[];
  personal_fields: string[];
  limits: Record<ApiLimitKey, number>;
  defaults: ApiUserValues;
}

// ── AD/LDAP configuration (admin backend) ──────────────────────────
// Connection and service account only. The bind password is write-only: the backend
// returns just ldap_bind_password_set, never the value. On save, leaving the field out
// keeps it and "" clears it. The mapping from AD group to permissions (AdGroup) now
// lives under "Accounts".
export interface LdapConfig {
  ldap_server: string;
  ldap_port: number;
  ldap_use_ssl: boolean;
  ldap_domain: string;
  ldap_base_dn: string;
  ldap_bind_user: string;
  ldap_bind_password_set: boolean;
  ldap_group_attr: string;
  ldap_connect_timeout_seconds: number;
  configured: boolean;
}

// A group is a local container: name, permissions, members. Members are local accounts,
// AD users (sAMAccountName) or AD groups (CN). A person's effective permissions are the
// union of the permissions of every group they belong to, either directly or through an
// AD group. There are NO permissions attached to an account itself.
export type MemberType = "local" | "ad_user" | "ad_group";
export interface GroupMember {
  type: MemberType;
  ref: string;
}
export interface Group {
  name: string;
  permissions: string[];
  // Full access as a flag rather than a stored list, so future permissions are picked up
  // automatically. A frozen list goes stale as soon as a new version adds a permission:
  // the full administrator would silently become a partial one, and could not even grant
  // themselves the new permission, because the escalation guard blocks that.
  all_permissions?: boolean;
  members: GroupMember[];
  created_at?: string;
}

// AD sign-in without an account: the record is only a trace (a stable UUID plus the last
// sign-in). Directory users get NO account; their permissions are recomputed from their
// AD groups on every sign-in.
export interface AdIdentity {
  id: string;
  username: string;
  display_name: string;
  first_login?: string;
  last_login?: string;
  groups: string[];
}

// A hit from the AD directory search (member picker).
export interface DirectoryEntry {
  type: "ad_user" | "ad_group";
  ref: string;
  display: string;
}
// Search result, including an unambiguous reason when nothing came back.
export type DirectoryStatus =
  | "ok"
  | "too_short"
  | "no_service_account"
  | "package_missing"
  | "bind_failed"
  | "search_failed";
export interface DirectoryResult {
  status: DirectoryStatus;
  detail: string;
  entries: DirectoryEntry[];
}

// ── SSO / OpenID Connect (admin backend) ───────────────────────────
// The client secret is write-only: the backend returns just oidc_client_secret_set, never
// the value. On save, leaving the field out keeps it and "" clears it.
export interface OidcConfig {
  oidc_enabled: boolean;
  oidc_issuer: string;
  oidc_client_id: string;
  oidc_client_secret_set: boolean;
  oidc_redirect_url: string;
  oidc_scopes: string;
  configured: boolean;
}

// ── Personalisation (prefs) ────────────────────────────────────────
// `filters` stays the flat list (older presets and the counter); `groups` and `join` carry
// the AND/OR structure. Presets without `groups` predate the grouping feature and are read
// as ONE OR group when loaded.
export interface FilterPreset {
  name: string;
  filters: FilterSpec[];
  groups?: FilterGroup[];
  join?: FilterOp;
}

// ── Query chips (quick filters on the live flow) ───────────────────
// Each chip is a stored query in the mini query language. Global chips are managed by the
// admin (locked); personal ones live in the account prefs.
// Chip colour: either a preset name (good/bad/warn/info, kept for backward compatibility)
// or a free hex value such as "#8b5cf6". chipHex() in LiveView resolves both.
export type ChipColor = string;
export interface QueryChip {
  id: string;
  label: string;
  query: string;
  color: ChipColor;
}

// ── Audit log (sign-ins and searches) ──────────────────────────────
export interface AuditEntry {
  ts: number;
  event: string;
  user: string;
  ip: string;
  detail: string;
}
export interface AuditResponse {
  entries: AuditEntry[];
  stats: { files: number; entries: number; retention_days: number; enabled: boolean };
}

// ── Error log (in-memory ring buffer of the running process) ───────
export interface LogEntry {
  id: number;
  ts: string;
  level: string;
  logger: string;
  event: string;
  // The structured extra fields of the log line (secrets are replaced with *** on the
  // server side).
  fields: Record<string, unknown>;
}

export interface LogResponse {
  entries: LogEntry[];
  counts: { total: number; errors: number; warnings: number; capacity: number };
  level: string;
}

// ── Self-update (Git) ──────────────────────────────────────────────
export interface UpdateStatus {
  is_repo: boolean;
  branch?: string;
  commit?: string;
  commit_short?: string;
  subject?: string;
  committed_at?: string;
  remote?: string;
  dirty?: boolean;
  update_branch: string;
}
export interface UpdateCheck {
  is_repo: boolean;
  ok?: boolean;
  error?: string;
  branch?: string;
  behind?: number;
  ahead?: number;
  update_available?: boolean;
  remote_latest?: string;
}

// -- Top Talker (backend/api/toptalk_routes.py) ------------------------
export type TalkDimension = "src_ip" | "user" | "location" | "dest" | "domain" | "app";
export type TalkSort = "total" | "down" | "up" | "logs";
export type TalkFeed = "web" | "fw";
export type TalkMode = "src_ip" | "location";

export interface TalkQuery {
  group: TalkDimension;
  where: [TalkDimension, string][];
  feeds: TalkFeed[];
  blocked: boolean;
  sort: TalkSort;
  // top N from the client (management view), otherwise the setting
  limit?: number | null;
}

export interface TalkState {
  sid: string;
  running: boolean;
  has_data: boolean;
  // "" running (or never started), "idle" nobody there, "user" stopped by hand, "error" broke
  stopped_reason: "" | "idle" | "user" | "error";
  source: { mode: TalkMode; values: string[] } | null;
  obfuscated: boolean;
  query: TalkQuery;
  limits: {
    slots: number;
    display_rows: number;
    max_sessions: number;
    running_sessions: number;
    idle_minutes: number;
    window_minutes: number;
    grace_seconds: number;
  };
}

export interface TalkRow {
  key: string;
  down: number;
  up: number;
  logs: number;
  web: number;
  fw: number;
}

export interface TalkResult {
  running: boolean;
  group: TalkDimension;
  where: [TalkDimension, string][];
  sort: TalkSort;
  limit: number;
  rows: TalkRow[];
  groups: number;
  // more entries beyond the top N shown
  more: TalkRow | null;
  // small traffic that isn't tracked one by one any more (folded when a list was full)
  small: TalkRow | null;
  totals: TalkRow;
  // what shares and totals refer to: everything at the top, the selection when drilled down
  scope: TalkRow;
  reference: TalkRow | null;
  // FW entries to the web proxy that don't count (they're in the web feed) and the list used
  fw_skipped: TalkRow | null;
  fw_skip: string[];
  coverage: {
    seconds: number;
    window_seconds: number;
    bucket_seconds: number;
    seen: number;
    slots: number;
    pruned_entries: number;
    // FW packets (aggregate logging, 15 min) and long sessions that only count partly
    aggregated_logs: number;
    prorated_logs: number;
  };
  series: { t: number; down: number; up: number }[];
  series_seconds: number;
  // newest log time per feed (epoch seconds, null = none yet) and the server time next to it
  newest?: { web: number | null; fw: number | null };
  server_now?: number;
  // only with worker processes and only on real overload: how long the feed intake waited
  // for this session inside the window (5 min). null = the server keeps up
  overload?: {
    feed: "web" | "fw";
    stall_seconds: number;
    window_seconds: number;
    stall_total: number;
  } | null;
}

// an expanded row: its top 10, split by whatever was picked
export type TalkDetail = TalkResult & { value: string };

// management view: an open node (path to it + what it's split by) and the breakdown
// the server sends for it
export interface TalkNode {
  id: string;
  path: [TalkDimension, string][];
  group: TalkDimension;
  // own top N for this card, without it CHILD_LIMIT applies
  limit?: number;
}
export interface TalkNodeResult {
  id: string;
  where: [TalkDimension, string][];
  group: TalkDimension;
  rows: TalkRow[];
  more: TalkRow | null;
  groups: number;
}
