# Log API

Other systems can read the live logs as an **API user**, over a stream. What an API user may
do is set in the admin backend under **API** (permission `api_users`).

- There is **no history**. A stream only delivers records that arrive after it has started.
- Expect the same delay as in the live view. NSS itself can take a minute or two to deliver.
- The API checks the **API user**, not the person behind it. If your client serves several
  people, it has to decide itself who may see what.

## Connecting

| Way in | Condition |
|---|---|
| **Local** (`http://127.0.0.1:8001`) | A direct loopback connection without `X-Forwarded-For`, `X-Real-IP` or `Forwarded`. Works for every API user. |
| **Network** (`https://<hostname>`) | https only, and only from an address in the **client IPs** of the API user. |

Network access needs a reverse proxy that terminates TLS:

- The proxy **must set `X-Forwarded-For` and `X-Forwarded-Proto`**. The
  [nginx template](../deploy/nginx-zscaler-admin-ui.conf) does. A proxy on the same host that
  sets none of the headers above makes **every request look local**, which switches off the
  client IP check.
- Start the server with `--proxy-headers --forwarded-allow-ips <address of the proxy>`, like
  the [systemd unit](../deploy/zscaler-admin-ui.service) does. **Never use `*`** there,
  because clients could then fake their address.

## Rights per API user

| Field | Meaning | Default |
|---|---|---|
| `personal_data` | `false`: `user`, `dept`, `device_name` and `device_owner` are missing from the records and cannot be filtered on. | `false` |
| `all_ips` / `src_ips` | Every source IP, or only the listed IPs, networks and ranges. | has to be chosen |
| `feeds` | `web`, `fw`, `dns` | all |
| `filter_fields` | Fields allowed in `groups`. Does not affect `src_ips` in the request. | all except personal fields |
| `unfiltered` | `false`: `src_ips` is mandatory for **every** stream. `true`: streams may run without a source IP or any filter at all, and `src_ips` may be wider than the filter limit (/23 or /64 by default). Either way it never sees more than it is allowed to. | `false` |
| `max_records` | Records per stream, `0` = unlimited | 10000 |
| `max_streams` | Streams at the same time, `0` = unlimited | 20 |
| `max_minutes` | Runtime per stream in minutes, `0` = unlimited | 30 |
| `client_ips` | Addresses that may connect over https | empty (local only) |
| `expires_on` | Last valid day, by the server's date | never expires |

**Even without the personal fields**, source IPs, public client IPs, user agents and full
URLs can still point to a person.

The server generates the secret and shows it **exactly once**. Only its hash is stored.
Changing rights, limits, client IPs, lock, expiry or secret invalidates all tokens and ends
running streams with `revoked`.

Nobody can give an API user more insight into the logs than they have themselves. API users
with `personal_data` can only be created, edited or given a new secret by someone who holds
`logs`. Anyone who holds `api_users` can lock or delete them.

## Endpoints

### `POST /api/auth/token`

```json
{"username": "reader", "secret": "..."}
```

Response: `{"token": "...", "token_type": "bearer", "expires_in": 600}`

Send the token as `Authorization: Bearer <token>`. It only works for the log API, not for the
UI. Several tokens can be valid at the same time. A running stream continues when its token
expires.

### `GET /api/v1/logs/access`

Returns the rights of the API user, which makes a good connection test: `username`,
`personal_data`, `unfiltered`, `all_ips`, `src_ips`, `feeds`, `filter_fields` (only those
that really apply), `max_records`, `max_streams`, `max_minutes`, `expires_on`.

### `POST /api/v1/logs/stream`

```json
{
  "actor": "alice",
  "src_ips": ["10.20.30.40", "10.20.31.0/24"],
  "feeds": ["web", "fw"],
  "join": "and",
  "groups": [{"op": "or", "items": [{"field": "dst_port", "value": "443"}]}]
}
```

| Field | Rule |
|---|---|
| `actor` | Required, 1 to 120 characters. Who or what started the query. It only goes into the audit log and is **not** a permission check. |
| `src_ips` | **Required.** Up to 50 IPs, networks or ranges, combined with OR. Each may be at most a /23 or /64 by default (the admin settings `filter_min_ipv4_prefix` and `filter_min_ipv6_prefix` change that), unless the API user has `unfiltered`. Other filters do not replace it. Only with `unfiltered` may it be left out, and then all allowed source IPs apply. |
| `feeds` | Optional. Without it, all allowed feeds are used. |
| `groups`, `join` | Optional. Up to 10 groups with 20 filters in total. A value may have up to 256 characters and 3 `*`. |

The result is always **`src_ips` AND (`groups`)**, so `join: "or"` cannot get around the
source IPs. If anything in the request does not fit, the whole request is refused and nothing
is trimmed. Unknown keys in the body are an error too.

**Response:** `200`, `application/x-ndjson`, one JSON object per line:

| `type` | Content |
|---|---|
| `start` | `expires_in` (seconds, `null` = unlimited), `feed` |
| `record` | `record`, a single log record |
| `stats` | `dropped`, `feed`. About every 2.5 s, even without records (heartbeat). |
| `end` | `code`, `dropped`. `code` is `revoked`, `max_duration`, `max_records` or `shutdown` |

- **`feed`** shows whether any logs are arriving, for all feeds together:
  `{"ever", "stale", "idle_seconds"}`.
- **`dropped`** counts the records dropped since the start. The buffer holds 2,000 records per
  stream, or 20,000 with `unfiltered`. When it is full, new records are dropped. This also
  applies to unlimited API users, otherwise a slow client could fill up the memory.
- If the connection closes **without `end`**, it was interrupted. A new stream does not
  deliver what was missed.
- When the client disconnects, its slot is free again right away.
- A single write may hang for at most 5 s, then the stream ends.

## Errors

All errors from these three endpoints arrive before the first byte of the stream and look
like this: `{"detail": {"code": "...", "message": "..."}}`. Clients should only rely on
`code`. Unexpected errors (500), unknown paths and errors from the proxy do not use this
format.

| Status | Codes |
|---|---|
| 401 | `invalid_credentials` (sign-in, also for locked or expired API users), `invalid_token` |
| 403 | `client_not_allowed`, `src_ip_not_allowed`, `feed_not_allowed`, `field_not_allowed` |
| 422 | `invalid_request`, `src_ips_required`, `src_ip_invalid`, `src_ip_too_broad`, `too_many_src_ips`, `feed_unknown`, `field_unknown`, `field_denied` (personal field without `personal_data`), `filter_invalid`, `filter_too_broad`, `too_many_filters` |
| 429 | `login_throttled`, `too_many_streams`, both with `Retry-After` |
| 503 | `store_unavailable` (the API user data cannot be read, access stays closed) |

On `invalid_token`, get one new token. If that does not help, do not keep retrying in a loop.

## Unfiltered streams and load

Without a filter, every single log line has to be parsed and sent. That happens in the same
process as the log intake and the live view, so an unfiltered stream slows both down and
**will not be complete** under heavy load. Every additional one makes it worse. Check
`dropped`, and narrow the stream down with `src_ips`, feeds or filters wherever you can.

## Audit log

Sign-ins (including failed ones), the start and end of every stream (API user, `actor`,
filter, number of records) and changes to API users are recorded. The log records themselves
are not.

## Example

```bash
# Run this on the server. The secret is typed in without echo and passed on via stdin,
# so it ends up neither in the shell history nor in the process list.
read -rsp "Secret: " SECRET; echo
TOKEN=$(printf '{"username":"reader","secret":"%s"}' "$SECRET" \
  | curl -s http://127.0.0.1:8001/api/auth/token -d @- \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')

printf 'header = "Authorization: Bearer %s"\n' "$TOKEN" \
  | curl -sN -K - http://127.0.0.1:8001/api/v1/logs/stream \
      -d '{"actor":"test","src_ips":["10.20.30.40"]}'
```
