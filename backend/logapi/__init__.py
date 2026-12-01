"""Log API for other systems, the contract is in docs/API.md.

    users.py     API users and what each of them may do (backend/data/api_users.json)
    tokens.py    short-lived bearer tokens, separate from the browser sessions
    access.py    where an API user may connect from
    scope.py     IP ranges: validation, subset check, fast per-line match
    filters.py   strict request checks (reject, never quietly trim)
    streams.py   the log stream itself (NDJSON)
"""
