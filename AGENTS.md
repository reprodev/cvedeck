# Notes for future contributors (humans and LLMs)

This project was built spec-first. Read this before changing anything. It is
an index: the rules themselves live in `docs/contributing/`, and §3 links to
every one.

## 0. Read the spec first

The source of truth for intended behavior is:

    .kiro/specs/cvedeck/
      requirements.md   # EARS-style acceptance criteria, glossary
      design.md         # architecture, interfaces, data model, correctness properties
      tasks.md          # the original implementation plan (complete)

Requirements are referenced throughout the code and tests as "Req X.Y". When you
change behavior, update requirements.md and design.md in the same change so the
spec stays accurate. Do not let code and spec drift apart.

Every acceptance criterion and property is cited at least once, at the place
that implements it: a new criterion without a citation is an unfinished change,
and so is a renamed or deleted one that leaves a citation pointing at nothing.
`scripts/check_spec_citations.py` checks both directions, and CI runs it on every
pull request -- run it rather than trusting the convention.

## 1. Project shape

- `backend/` -- Python 3.11+ (FastAPI, Pydantic, SQLAlchemy, Alembic, paramiko,
  pywinrm, Hypothesis).
  - `app/scanner/` -- collectors (SSH/WinRM), `matcher.py`, `engine.py`, the
    data-source clients (`osv_client`, `nvd_client`, `kev_client`,
    `epss_client`, `ubuntu_kernel_feed`, `kernel_feeds`), distro version
    orderings, `host_keys.py`, and `discovery.py` (credential-free network sweep).
  - `app/services/` -- `enrichment.py` (feed refresh and reapply),
    `scan_jobs.py` (the queue and the one scan slot), `scan_schedule.py`,
    `feed_scheduler.py`, `notifications.py` + `notify_destination.py`,
    `remediation.py`, `sync.py`, kernel checks.
  - `app/data/` -- `schema.py` (ORM), `repository.py`, Alembic `migrations/`,
    `demo_seed.py`. `app/models.py` holds the domain models.
  - `app/auth/` -- passwords, tokens, sign-in throttle, `cvedeck-admin` CLI.
  - `app/api/` -- `app.py` (`create_app`), `routes.py` (reads), `actions.py`
    (writes), `schemas.py`, `security.py`, `dependencies.py`, `wiring.py`
    (production engine and clients).
  - `app/config.py` -- every environment setting; nothing else reads `os.environ`.
- `frontend/` -- React + TypeScript (Vite, Vitest, Testing Library, fast-check).
  - `src/views/` -- fleet (`MachineListView`), drill-down, scan form,
    discovery, scan history, settings, sign-in and setup.
  - `src/lib/` -- pure helpers and hooks: labels, severity, intel, remediation,
    platform, routing (`useUrlState`), theme, clipboard, sorting, a11y, CSV.
  - `src/api/client.ts` -- the only place JSON is mapped from snake_case to the
    camelCase types in `src/types.ts`.
  - `src/index.css` -- the only stylesheet, fully tokenised; fonts vendored
    under `src/fonts/`.

Deployment (Dockerfile, docker-compose.yml, deploy/) is documented in
DEPLOYMENT.md. The image serves the API and the built frontend from one origin.
A machine enters the fleet by a credentialed scan or by discovery enrollment;
both use the hostname or IP as the machine id.

## 2. How to run and verify

Backend (from backend/, in the virtualenv):
    pytest
Property-based tests use the Hypothesis profile "cvedeck" (min 100
iterations), registered in tests/conftest.py. Note Hypothesis is installed only
in backend/.venv, so run pytest via that interpreter.

Frontend (from frontend/):
    npm test        # vitest run
    npm run typecheck
    npm run build   # runs tsc --noEmit && vite build

Always run both suites before committing; both must be fully green. The counts are
deliberately not written here -- a count in a document goes stale, and two already
have. `scripts/Verify-Release.ps1` runs everything and reports the numbers.

Never make a live network call in a test. The OSV, NVD, KEV, and EPSS clients are
all tested against recorded fixture payloads through `httpx.MockTransport`; a
suite that depends on CISA or NIST being reachable fails offline and on a plane.

Database migrations run automatically on first engine use. To drive them by hand
from `backend/`: `alembic current`, `alembic upgrade head`,
`alembic revision --autogenerate -m "..."`. The URL comes from the same
environment the app reads, so no alembic.ini edit is needed.

## 3. Invariants you must not break

One line per rule. **Read the linked section before changing the code it
names**: each carries the reason, the history and the test that guards it. A
new or changed invariant goes in the topic file and gets a line here, in the
same change.

### Trust and honesty

- [A severity and a score are independent](docs/contributing/backend.md#a-severity-and-a-score-are-independent): Never invent a score from a severity or the reverse; no published score is null, never 0.0; UNSCORED ranks between Critical and High.
- [Graceful degradation covers outages only](docs/contributing/backend.md#graceful-degradation-covers-outages-only): An unreachable source is recorded and skipped; programming errors re-raise, never reported as an outage.
- [A data-source client must raise](docs/contributing/backend.md#a-data-source-client-must-raise): A client raises when any query goes unanswered, never returns or caches an empty answer; degradation tests drive the real client.
- [Threat-intel enrichment is three-valued](docs/contributing/backend.md#threat-intel-enrichment-is-three-valued): `kev_listed` NULL / False / True are never collapsed; only a usable feed may write False, and the reapply never clears a signal.
- [A failed feed refresh never overwrites a good cache](docs/contributing/backend.md#a-failed-feed-refresh-never-overwrites-a-good-cache): A failed or empty download keeps the previous catalogue; `last_refreshed_at` advances only on success.
- [Enrichment never costs a scan its findings](docs/contributing/backend.md#enrichment-never-costs-a-scan-its-findings): An enrichment failure is logged; the findings persist unenriched.
- [Trust signals](docs/contributing/backend.md#trust-signals): A scan whose advisory source was unreachable is partial, never clean; NEVER_SCANNED renders neutral.
- [A fix the host already has is disputed](docs/contributing/backend.md#a-fix-the-host-already-has-is-disputed): Decided when read, never stored; undecidable is not disputed, kept and counted.
- [The demo seed must not misrepresent anything](docs/contributing/backend.md#the-demo-seed-must-not-misrepresent-anything): The demo seed keeps all three KEV states and real identifier formats; it must not tell a comfortable lie.
- [An unassessed value is never presented as benign](docs/contributing/backend.md#an-unassessed-value-is-never-presented-as-benign): No `?? "low"`-style defaults: `blast_radius`, change counts and enrichment say "not assessed".

### Data and transactions

- [The EPSS cache is swapped by generation](docs/contributing/backend.md#the-epss-cache-is-swapped-by-generation): EPSS is rewritten in parts behind a generation swap; read it only through the live-generation lookups.
- [Sync durability](docs/contributing/backend.md#sync-durability): Local is the source of truth; unreachable online DB leaves rows PENDING_SYNC.
- [No write transaction across the network](docs/contributing/backend.md#no-write-transaction-across-the-network): No write transaction is open while the process waits on the network; scans commit per target, feeds per feed.
- [Scheduled scans queue jobs](docs/contributing/backend.md#scheduled-scans-queue-jobs): Scheduled scans queue ordinary jobs for server-key hosts only; never a second way to scan.
- [SQLite WAL is opt-in](docs/contributing/backend.md#sqlite-wal-is-opt-in): WAL is opt-in and refused on network filesystems; report the mode SQLite read back.
- [Scans are jobs through one slot](docs/contributing/backend.md#scans-are-jobs-through-one-slot): Every scan is a `scan_jobs` row run in the one slot; credentials stay in memory; cancel only between targets.
- [Schema changes ship with a revision](docs/contributing/backend.md#schema-changes-ship-with-a-revision): Every schema change ships with an Alembic revision; enum value changes need a data migration.
- [KEV and EPSS caches](docs/contributing/backend.md#kev-and-epss-caches): KEV and EPSS are downloaded whole, refreshed every 24 h and reapplied; do not grow the refresher into a scheduler.
- [Scan history and finding diffs](docs/contributing/backend.md#scan-history-and-finding-diffs): Diffs key on CVE + package; partial scans resolve nothing; NULL counts are never shown as 0.
- [Fleet-wide reads are batched](docs/contributing/backend.md#fleet-wide-reads-are-batched): Fleet-wide reads cost a fixed number of statements; no per-machine query in a fleet loop.
- [Sync propagates rows never deletions](docs/contributing/backend.md#sync-propagates-rows-never-deletions): Sync copies rows, never deletions.
- [Schema migrations use Alembic](docs/contributing/backend.md#schema-migrations-use-alembic): `upgrade_to_head` handles empty, pre-Alembic and managed databases; Alembic owns the transaction; booleans default to `sa.true()`/`sa.false()`; CI runs the chain on PostgreSQL.
- [One uvicorn worker](docs/contributing/backend.md#one-uvicorn-worker): One uvicorn worker: the scan queue and slot live in that process.
- [A feed refresh reapplies to stored findings](docs/contributing/backend.md#a-feed-refresh-reapplies-to-stored-findings): Every refresh path goes through `refresh_feeds_and_reapply`; a fourth trigger calls it, never rewrites it.
- [A reapply never touches the demo fleet](docs/contributing/backend.md#a-reapply-never-touches-the-demo-fleet): The demo fleet is never reapplied: three separate guards, one per path.
- [Scan history rows are not reapplied](docs/contributing/backend.md#scan-history-rows-are-not-reapplied): Scan-history rows record what was true then and are never reapplied.

### Scanning and matching

- [CVSS to severity bands](docs/contributing/backend.md#cvss-to-severity-bands): CVSS → severity bands are fixed (0-3.9 / 4-6.9 / 7-8.9 / 9-10), total over 0-10, raising outside it.
- [Dependency lists hold only package names](docs/contributing/backend.md#dependency-lists-hold-only-package-names): A dependency list holds only real package names; filters run on the raw token before any split.
- [Per-target fault isolation and timeouts](docs/contributing/backend.md#per-target-fault-isolation-and-timeouts): A failing target never aborts the batch or causes a 500; connect and command timeouts are separate.
- [Collectors are read-only](docs/contributing/backend.md#collectors-are-read-only): Collectors issue inventory reads only; any `>` other than `2>/dev/null` counts as a write.
- [SSH credentials](docs/contributing/backend.md#ssh-credentials): Exactly one of password / private key, both `SecretStr`; keys parsed in memory, never written to disk; encryption read from the key, never from error text.
- [Unmatchable platforms are refused](docs/contributing/backend.md#unmatchable-platforms-are-refused): A platform that cannot be matched (Windows) is refused, not scanned; a mixed batch is refused whole.
- [Judge fixes against the host release](docs/contributing/backend.md#judge-fixes-against-the-host-release): Vulnerabilities and fixes are judged against the host's own distribution release; silence never turns a host clean.
- [Kernel feeds](docs/contributing/backend.md#kernel-feeds): Fedora/Arch, Oracle and AL2023 kernel feeds: whole-set evaluation, series-aware ranges; new feed hosts need the owner's review.
- [Matcher precision](docs/contributing/backend.md#matcher-precision): Matcher precision: package-name checks, Ubuntu trackers, valid OSV ecosystem names, `unknown` fallback, distro version ordering.
- [Remediation is manual only](docs/contributing/backend.md#remediation-is-manual-only): Nothing schedules or runs remediation; the frontend generates commands, never executes them.
- [Linux first](docs/contributing/backend.md#linux-first): Linux is the production target; the covered distributions are listed.
- [SSH key authentication](docs/contributing/backend.md#ssh-key-authentication): Per-scan keys and the server-managed key (Phases A and B) let a target omit credentials.
- [A connection test dials what a scan would dial](docs/contributing/backend.md#a-connection-test-dials-what-a-scan-would-dial): A connection test uses the configured SSH port or WinRM scheme and port, exactly as a scan would.
- [The NVD client](docs/contributing/backend.md#the-nvd-client): NVD is opt-in, matched by CPE (never keyword), capped at 250; off means not configured, not down.

### Security and access

- [Every route is protected unless allowlisted](docs/contributing/security.md#every-route-is-protected-unless-allowlisted): Sign-in is attached to whole routers; the five-route public allowlist is a security decision.
- [Secrets are stored only as hashes](docs/contributing/security.md#secrets-are-stored-only-as-hashes): Passwords (scrypt), session and API tokens (SHA-256) are stored only as hashes and never logged.
- [Login fails closed](docs/contributing/security.md#login-fails-closed): Any `CVEDECK_AUTH` value but an explicit off keeps login on; cookie writes need a same-origin header.
- [Tests sign in with override_auth](docs/contributing/security.md#tests-sign-in-with-override_auth): Tests not about auth use `override_auth(create_app())`; never make the gate optional.
- [Every router carries a body limit](docs/contributing/security.md#every-router-carries-a-body-limit): Every router has `max_body_size`; the limit is all an anonymous caller meets.
- [Demo mode refuses every route that dials out](docs/contributing/security.md#demo-mode-refuses-every-route-that-dials-out): Every route that reaches the network carries a route-level demo guard.
- [Alerts must never become the leak](docs/contributing/security.md#alerts-must-never-become-the-leak): Alert destination and detail are environment-only, LAN-only by default; summaries name nothing; errors leak nothing.
- [Network discovery is read-only and credential-free](docs/contributing/security.md#network-discovery-is-read-only-and-credential-free): Discovery uses only ping, TCP connect and unauthenticated banners, capped at /20.
- [Pinned SSH host keys](docs/contributing/security.md#pinned-ssh-host-keys): Both SSH paths connect through `connect_pinned`; a changed key is a mismatch, never a connection failure.
- [Single account no roles](docs/contributing/security.md#single-account-no-roles): One account, no roles; every session and token can do everything but manage the account.
- [Scan credentials travel in the request](docs/contributing/security.md#scan-credentials-travel-in-the-request): `POST /api/scans` carries credentials, so anything beyond a trusted network needs TLS.

### Frontend

- [Routing is hash-based](docs/contributing/frontend.md#routing-is-hash-based): Navigation lives in the URL fragment, never the path; `parseHash` stays total.
- [Never write a colour literal](docs/contributing/frontend.md#never-write-a-colour-literal): No colour literal outside the palette blocks, in CSS or JSX; add a token.
- [Colour is scarce in the data](docs/contributing/frontend.md#colour-is-scarce-in-the-data): Amber ramp for severity, red for exploitation only, one verdigris accent for the interface; never alias `--exploit` to `--critical`.
- [Hostnames are stamped asset tags](docs/contributing/frontend.md#hostnames-are-stamped-asset-tags): Hostnames render as asset tags whose left edge repeats the exploitation state; the motif stays on hostnames.
- [Fonts are vendored](docs/contributing/frontend.md#fonts-are-vendored): Fonts are vendored under `src/fonts/`, never fetched.
- [Responsive rules are verified by measurement](docs/contributing/frontend.md#responsive-rules-are-verified-by-measurement): Verify responsive rules in a 390px iframe by measurement, never by a headless screenshot.
- [Watch flex-basis in column layouts](docs/contributing/frontend.md#watch-flex-basis-in-column-layouts): `flex-basis` becomes a height under `flex-direction: column`.
- [Card reflow uses data-col names](docs/contributing/frontend.md#card-reflow-uses-data-col-names): Below 700px rows reflow into cards; column priority uses `data-col`, never `nth-child`.
- [The theme is three-valued](docs/contributing/frontend.md#the-theme-is-three-valued): Light / dark / system; system removes `data-theme` rather than pinning one.
- [Display labels live in one place](docs/contributing/frontend.md#display-labels-live-in-one-place): Display labels live in `src/lib/labels.ts`, once.
- [Remediation tooling is chosen from the machine](docs/contributing/frontend.md#remediation-tooling-is-chosen-from-the-machine): Remediation tooling is chosen from the machine, with anchored matching; an unknown distro gets a comment, not a guess.
- [Clipboard access goes through useClipboard](docs/contributing/frontend.md#clipboard-access-goes-through-useclipboard): Clipboard access goes through `useClipboard`, which works on plain http.
- [Fix availability comes from structured fields](docs/contributing/frontend.md#fix-availability-comes-from-structured-fields): Fix availability comes from `has_fix` / `fixed_version`, never from prose.
- [API and frontend key mapping](docs/contributing/frontend.md#api-and-frontend-key-mapping): `src/api/client.ts` owns the snake_case → camelCase mapping; fixtures come from `factories.ts`.
- [Error surfacing](docs/contributing/frontend.md#error-surfacing): Show FastAPI's `detail` through the toast; every request has a deadline; never render a raw enum.
- [Frontend shared modules](docs/contributing/frontend.md#frontend-shared-modules): Shared modules replace view-local copies; never reintroduce one.
- [Interactive elements are keyboard reachable](docs/contributing/frontend.md#interactive-elements-are-keyboard-reachable): Clickable non-buttons use `toggleButtonProps` / `clickableProps`; prefer a real `<button>`.
- [Empty states name the filter](docs/contributing/frontend.md#empty-states-name-the-filter): Empty states name the filter excluding rows and offer to clear it.
- [Bulk scans need the server key](docs/contributing/frontend.md#bulk-scans-need-the-server-key): Bulk-scan controls appear only when `capabilities.server_ssh_key` is true.
- [Build script and drill-down accessibility contracts](docs/contributing/frontend.md#build-script-and-drill-down-accessibility-contracts): Keep `tsc --noEmit && vite build`, the drill-down's accessibility labels, and client-side pagination.
- [Scan form field alignment](docs/contributing/frontend.md#scan-form-field-alignment): Scan-form labels stay single-line; dynamic badges render under the control.
- [Workspaces and navigation](docs/contributing/frontend.md#workspaces-and-navigation): Four URL-backed workspaces; triage cards count hosts and say so; the drill-down header is one summary strip.
- [Server timestamps are UTC with no offset](docs/contributing/frontend.md#server-timestamps-are-utc-with-no-offset): Parse server timestamps with `parseServerTime`, never a bare `Date.parse`.
- [Exports are neutralised and complete](docs/contributing/frontend.md#exports-are-neutralised-and-complete): CSV exports escape formula cells and say in words when a value is unknown.

## 4. Conventions

- Add/extend tests with any behavior change. Pure/logic layers get property-based
  tests (Hypothesis / fast-check, min 100 iterations, tagged with the feature name
  and the property number). I/O layers (SSH/WinRM, API contracts, UI) get
  example/integration tests. This split is described in design.md "Testing Strategy".
- Keep the ORM models (app/data/schema.py) separate from the Pydantic domain models
  (app/models.py) and the API schemas (app/api/schemas.py). Map between layers; do
  not collapse them.
- Enum string values are persisted and serialized. Changing a value is a
  data-migration concern, not a rename.
- FastAPI dependencies (get_session, get_scanner_engine, get_sync_service) are
  overridable so tests inject in-memory sessions / stubbed engines and never touch
  real hosts or an online DB. Preserve that seam. Production implementations live
  in `app/api/wiring.py` (which wires `OsvHttpClient`).
- Read configuration through app/config.py, not os.environ directly, so every knob a
  deployment can turn is discoverable in one place (and documented in DEPLOYMENT.md).
- The frontend has no runtime dependencies beyond react and react-dom, and nothing
  it renders is fetched from a third party at load time. Fonts are vendored and
  icons are inlined SVG (`components/Icon.tsx`) for the same two reasons: this is
  a scanner run on isolated networks, where a CDN request never resolves and the
  design that ships is not the design anyone sees; and a dashboard load should
  not report the IP of a machine running a vulnerability scanner to a third
  party. Do not add an icon font, a CDN stylesheet, or a UI framework.
- Styling conventions (tokens, `light-dark()` pairs, decorative icons) are in
  [docs/contributing/frontend.md](docs/contributing/frontend.md#conventions).
- Pin dependency versions and prefer well-known packages. Runtime pins live in
  backend/requirements.txt and test-only pins in backend/requirements-dev.txt; keep
  them in step with pyproject.toml. Do not commit secrets; credentials are passed at
  request time and Credentials uses SecretStr so it is not logged or serialized.

## 5. Not built yet, and deferred

What has shipped is a constraint on your change and lives in §3; what has not
is context. The research behind each track is in the
[methodology document](docs/SCANNING_PROVENANCE_AND_METHODOLOGY.md), §8-10.

- **Windows matching.** Track 1 (WinRM over HTTPS, Kerberos, the UAC token
  filter), Track 2 (a push-based outbound collector to `POST /api/scans/ingest`)
  and Track 3 (KB and registry correlation against MSRC and NVD CPEs).
- **SSH Phase C**: short-lived signed SSH certificates from an enterprise CA.
- **Phase 2 fingerprinting**: correlating discovery banners with NVD CPEs and
  OSV to flag network-exposed vulnerabilities.
- **Deferred, decided rather than missed:** whether a Windows connection test
  should be refused the way Windows scans are (Req 10.8). It connects today,
  which keeps the WinRM transport settings meaningful before Track 1 lands.

## 6. Workflow expectations

- Make the smallest change that satisfies the requirement; do not refactor unrelated
  code opportunistically.
- Keep the spec (requirements/design) and the code in sync in the same change.
- Never commit secrets, credentials, or real hostnames from your own network --
  including in test fixtures. Placeholders belong in `.env.example`; see the RFC
  5737 addresses used in DEPLOYMENT.md for the house style.

  This rule is enforced rather than requested: `.githooks/pre-commit` refuses a
  staged credential-shaped file or a private key block, and
  `.githooks/pre-push` repeats the check over everything a push would publish,
  history included. Enable them once per clone with
  `git config core.hooksPath .githooks` -- that setting is local, so a fresh
  clone has them off.

  It is worth knowing why the rule names test fixtures specifically. A real host
  address from a developer's own network sat in a test fixture and a form
  placeholder here for several releases, read past by everyone, and was caught
  by the hook on its first run rather than by review. Addresses in this
  repository are loopback, RFC 1918 examples, or RFC 5737 documentation
  addresses, and nothing else -- see the methodology document's provenance
  section.
- Write every document here for a public reader. This repository is published
  as it stands, so no file names a maintainer's local paths, machines, private
  folders or release tooling.
- Work on a branch and open a pull request; `main` is the release branch.
