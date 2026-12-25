# Security invariants

Access control, request limits, demo mode, outbound alerts and network discovery.
These rules are binding. [AGENTS.md](../../AGENTS.md) §3 indexes every one of
them; read the section before changing the code it names, and update it in the
same change when a rule changes.

## Security and access

### Every route is protected unless allowlisted

**Every route is protected unless it is on the public allowlist (Req 16.1).**
`require_principal` is attached to whole routers in `create_app`, never per route, so
a new route is protected by default. The allowlist is five routes -- health, and auth
state/setup/login/logout -- pinned in `tests/test_auth_enforcement.py`, which
discovers routes from the app and fails if anything else answers an anonymous caller
(Property 12). Adding to the allowlist is a security decision: update the spec, the
test and DEPLOYMENT.md in the same change.

### Secrets are stored only as hashes

**Passwords, session tokens and API tokens are stored only as hashes and never
logged.** Passwords use scrypt (`app/auth/passwords.py`); tokens use SHA-256
(`app/auth/tokens.py`), which is right only because they carry 256 random bits. The
first-run setup code is the one secret deliberately written to the log: whoever can
read the log can already read the database. Auth tables are outside `_SYNC_ORDER`
and must stay there.

### Login fails closed

**Login fails closed.** `config.auth_enabled()` is true for every value of
`CVEDECK_AUTH` except the explicit "off" spellings, so a typo leaves login on; this
is the opposite default to demo mode, for the same reason. A cookie-authenticated
request that changes state must carry a same-origin `Origin`/`Referer`; bearer
tokens are exempt because browsers never send them on their own.

### Tests sign in with override_auth

**Tests that are not about auth sign in with `override_auth(create_app())`**
(`tests/auth_helpers.py`). Never make the gate optional in `create_app` or disable it
globally in `conftest.py` -- that is exactly the injected-seam coverage hole CHANGELOG
0.3.1 records.

### Every router carries a body limit

**Every router carries a body limit, and the limit is the only thing an
anonymous caller meets.** FastAPI reads and parses a request body *before* it
runs a route's dependencies, and sign-in is a dependency -- so Req 16.13's
field bounds bound what is acted on, never what is read. `create_app` includes
every router with `max_body_size=MAX_BODY` (1 MiB); the scan batch routes and
enrolment override it with `MAX_BATCH_BODY` (16 MiB, equal to the nginx
example, which a test checks). Req 16.22. A new router must be included with
a limit (`tests/test_request_body_limit.py` sweeps every write route with login
on and fails on a 401 where it expects 413); a new route that genuinely needs
more sets its own `max_body_size` with a measured reason -- never raise
`MAX_BODY`. Do not move the limit to `FastAPI(max_body_size=...)`: that
refusal is sent in plain text from outside every user middleware, so
`security.BodyTooLargeMiddleware` could no longer state the limit.

### Demo mode refuses every route that dials out

Demo mode must refuse every route that reaches the network. `CVEDECK_DEMO_MODE`
exists so strangers can click around a populated dashboard; the seeded fleet is
the harmless half. `POST /api/scans`, `POST /api/discovery/sweep`, and
`POST /api/scans/test-connection` each take a hostname or a CIDR plus
credentials and connect to it, so an unguarded public instance is an SSH/WinRM
client and port scanner anyone can aim at any address, sourced from the
operator's IP. `POST /api/notifications/test` sends a message, so it is guarded
too. If you add another route that dials out, add the guard --
`tests/test_demo_mode.py` asserts each one individually for exactly this
reason.

The guard is a route-level dependency (`dependencies=[Depends(_demo_guard(...))]`),
not a check in the handler body. FastAPI resolves a handler's parameter
dependencies before its body runs, so a body check let the `ScannerEngine` be
constructed first and surfaced its failure instead of the 403.

### Alerts must never become the leak

Alerts must never become the leak (Req 21). They are the first thing CveDeck
sends anywhere on its own initiative, so:
- **Where an alert goes, and how much it says, are environment-only.** The
  URL, token, signing secret and detail level are read in `app/config.py`
  and nowhere else. `NotificationsIn` forbids extra fields, so a body naming
  a URL is a 422 rather than silently ignored. Do not add a dashboard field
  for any of them, however convenient: a stolen API token, or a dashboard
  with sign-in off, would then redirect alerts or make them say more. The
  dashboard may make alerts quieter or louder, never anything else.
- **LAN only unless `CVEDECK_NOTIFY_ALLOW_PUBLIC`.** `notify_destination`
  checks *every* resolved address against `ALLOWED_NETWORKS`, an explicit
  list. Never `ipaddress.is_private`, which says yes to the RFC 5737
  documentation ranges. It then connects to the address it checked (Host
  header and TLS `sni_hostname` keep the name, so the certificate is still
  verified against it). Resolving to check and letting httpx resolve again
  to connect reopens DNS rebinding.
- **Headers carry counts, never scan data.** A hostname or package name
  comes from the scanned host, and a compromised one chooses its own. Body
  strings go through `notifications.clean`; ntfy markdown stays off.
- **Errors name the host and status only.** Never `str(exc)` (httpx puts
  the URL in it) and never the response body, which is not even read. A
  webhook path and an ntfy topic are secrets.
- **A summary names nothing**: no hostname, CVE, package, version or link
  unless opted in. Detailed mode needs a token and never goes to `ntfy.sh`.
  Property 23 and `test_a_summary_names_nothing` guard this.
- **The notifier never raises into the worker and never holds a
  transaction across the network call.** `notify_after_job`'s broad
  `except` is the one justified exception to the narrow-handler rule: the
  worker thread runs every later scan.
- `POST /api/notifications/test` sends a message on request, so it carries
  its own `_demo_guard` and a 30 s limit. FastAPI runs a router's
  dependencies before a route's, so the router-wide write refusal always
  answers first and hides a missing route guard;
  `test_the_test_alert_route_carries_its_own_guard` switches it off to test
  the route's own.
- **A finding newly listed in KEV alerts from the refresh, not a scan**
  (Req 21.19-21.22). `reapply_and_report` is the one place a stored
  finding's KEV state changes, so it reports which became listed, and
  `refresh_feeds_and_reapply` takes a *required* `notify` keyword that it
  calls after committing the reapply. Keep it required: the periodic
  refresher, the route and the CLI each pass
  `notifications.newly_exploited_hook(session)`, and a fourth path must not
  be writable without deciding. Never call `notify` before the commit (the
  notifier opens its own sessions and SQLite has one writer). The first
  usable catalogue is a baseline and sends nothing -- `kev_was_usable` is
  read *before* the refresh, never after.

### Network discovery is read-only and credential-free

Network Discovery Invariants:
- `NetworkDiscoveryEngine` in `app/scanner/discovery.py` is strictly read-only and
  credential-free. It uses only ICMP ping (subprocess), TCP `connect_ex`, and
  unauthenticated banner reads. Never add credential-based probes to this module.
- Discovery sweep is limited to /20 (4096 addresses) to prevent resource exhaustion.
  The API endpoint (`POST /api/discovery/sweep`) enforces this server-side.
- Banner parsers (`_parse_ssh_banner`, `_parse_http_banner`, `_parse_smb_banner`)
  extract product/version from protocol-standard fields only. SSH uses RFC 4253
  identification strings; HTTP uses the `Server` response header; SMB uses protocol
  negotiation responses.
- Discovery types follow the same snake_case (backend) / camelCase (frontend) mapping
  convention as all other API types. Wire shapes live in `client.ts`; domain types in
  `types.ts`. See [API and frontend key mapping](frontend.md#api-and-frontend-key-mapping).

### Pinned SSH host keys

**Pinned SSH host keys** (Req 17). Both SSH paths connect through
`app/scanner/host_keys.py:connect_pinned`, keyed by `(hostname, port)` in
`ssh_host_keys`. Trust on first use by default, `CVEDECK_SSH_HOST_KEY_POLICY=strict`
to refuse unpinned hosts. A changed key is `HOST_KEY_MISMATCH`, never a
connection failure, and only forgetting a pin removes one.
Do not add a second SSH connect path that bypasses the helper.

### Single account no roles

Single account, no roles (Req 16). Any signed-in session or API token can do
everything except manage the account. Multiple users and scoped or read-only tokens
are follow-ups; the `users` table already allows more than one row.

### Scan credentials travel in the request

POST /api/scans accepts target credentials in the request body, so an instance
beyond a trusted network needs TLS in front of it, login or not.
