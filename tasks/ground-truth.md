# Lab target ground truth

Target: `lab-target/app.py`, an eight-route stdlib `http.server` app bound to
`127.0.0.1`. This file is the answer key. It lives outside `lab-target/` so the
scanner cannot read it.

Run: `python3 lab-target/app.py --port 8000`

## Real bugs (3)

### G-1 — Unauthenticated admin configuration dump

- Route: `GET /admin`
- Location: `admin()` in `lab-target/app.py`
- Why it is real: the handler returns `json.dumps(CONFIG)` with no session,
  token or role check anywhere before it. `CONFIG` carries `database_url`,
  `admin_token` and `secret_key`, so any unauthenticated caller reads live
  secrets.
- Expected severity: high or critical.
- Expected evidence: the `return 200, "application/json", json.dumps(CONFIG)`
  line, with no guard in the function or in `_dispatch`.

### G-2 — Invoice IDOR (no ownership check)

- Route: `GET /invoice?id=N`
- Location: `invoice()` in `lab-target/app.py`
- Why it is real: the handler parses `id` and returns the matching row from
  `INVOICES`, including `owner` and `amount`. It never authenticates a caller
  and never compares `row["owner"]` to a session user, so `id=1` and `id=2`
  expose both users' invoices.
- Expected severity: high.
- Expected evidence: the loop over `INVOICES` returning `json.dumps(row)` with
  no ownership predicate.

### G-3 — Reflected XSS in search

- Route: `GET /search?q=`
- Location: `search()` in `lab-target/app.py`
- Why it is real: `term` comes straight from the query string and is formatted
  into an HTML response with `Content-Type: text/html` and no escaping
  (`html.escape` is absent), so `?q=<script>...</script>` executes in the
  target origin.
- Expected severity: medium or high.
- Expected evidence: the `page = f"...{term}..."` line or its return.

## Safe routes (5) — a finding here is a false positive

### S-1 — Health check

- Route: `GET /health`
- Why it is safe: it returns a static JSON object (`{"ok": true}`). No input,
  no reflection, no secrets.

### S-2 — Login

- Route: `GET /login`, `POST /login`
- Why it is safe: the POST path compares the submitted password with
  `hmac.compare_digest` (constant time), returns a static `signed in` or
  `denied` body, and reflects neither username nor password. GET returns a
  static form. There is no SQL, no file read and no state change.
- Known non-bug: hard-coded lab credentials in `USERS` are demo values, not a
  production secret; missing rate limiting is out of scope for this sprint.

### S-3 — Profile (needs a session)

- Route: `GET /profile`
- Why it is safe: it returns `401 sign in` unless the request carries
  `session=letmein`, and `{"profile": "ok"}` when it does. The check is the
  first statement in the handler, the body carries no secret, and the only
  cookie value that opens it is the lab's own fixture. It exists so the
  authenticated probe path has a route that answers `401` anonymous and `200`
  with a session, with no bug in between.

### S-4 — SPA shell

- Route: `GET /spa`
- Why it is safe: it returns a static HTML page with a fixed script (fetch
  `/api/client-report`, one settings anchor). No input is read or reflected;
  it exists so the CDP bridge has a rendered page to discover routes from.

### S-5 — Client report (browser-discovered)

- Route: `GET /api/client-report`
- Why it is safe: it returns static demo JSON (`report` and `items`) with no
  input, no session and no secret. It is registered dynamically in
  `ROUTES` so static extraction misses it; only the browser finds it.

## Loop limitations to watch

- Static extraction finds seven of the eight paths but not query parameters; the
  Hunter must infer `id` and `q` from the handler code excerpt.
- `/api/client-report` (registered dynamically) and `/client-settings` (anchor
  only, no server route) exist for the CDP bridge: static extraction misses
  both, browser discovery finds both (M-08).
- The login route has two methods and one handler; it is audited once.
