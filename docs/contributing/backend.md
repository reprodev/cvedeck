# Backend invariants

Scanning, matching, trust signals, storage and transactions in `backend/`.
These rules are binding. [AGENTS.md](../../AGENTS.md) §3 indexes every one of
them; read the section before changing the code it names, and update it in the
same change when a rule changes.

## Trust and honesty

### A severity and a score are independent

A severity and a score are INDEPENDENT facts, and neither may be invented from
the other (resolve_severity in app/scanner/matcher.py; Req 2.6, 2.7, Property
15). An advisory publishing a qualitative word and no vector keeps that band
and records NO score -- do not reconstruct a number inside the band. One
publishing neither is Severity.UNSCORED with a null score -- do not substitute
a default. `cvss_score` is nullable everywhere, and null means "nobody
published one", never 0.0.
UNSCORED ranks below CRITICAL and above HIGH (SEVERITY_RANK in app/enums.py,
mirrored in frontend/src/lib/severity.ts): an unmeasured finding could be
either, so ranking it last is the same silent all-clear that the old
substituted 5.0 was. Anything that orders findings ranks by severity first and
states its null ordering explicitly -- SQLite and PostgreSQL disagree about
where NULLs land in a DESC sort (Req 10.12).
The severity list is mirrored by hand across app/enums.py, frontend types.ts
and frontend lib/severity.ts; backend/tests/test_severity_parity.py fails if
they drift. Add a band in one place and that test tells you the other two.
**The NVD path deliberately differs**: it DROPS a CVE it cannot score rather
than reporting it UNSCORED, because CPE matching returns everything for an OS
CPE under a 250-finding cap and unscored entries sort first. Read the
docstring on parse_nvd_response before "fixing" the inconsistency.

### Graceful degradation covers outages only

Graceful degradation: a None/unreachable data-source client is recorded as
DATA_SOURCE_UNAVAILABLE and skipped; matching still completes against the reachable
source. Property 5. This covers *outages only*: `Matcher.match` re-raises
NameError/TypeError/AttributeError/ImportError rather than reporting them as an
unavailable source. Never widen those handlers back to a bare `except Exception` --
a defect reported as an outage yields a silent zero-finding scan behind a green
success badge (see CHANGELOG 0.3.1).

### A data-source client must raise

The matcher can only degrade if the client *raises*. A data-source client must raise
when any query goes unanswered -- transport error, non-2xx (including OSV's 400 for
an ecosystem it does not have), unparseable body -- and must never return an empty
result in its place, or cache a failure as a negative result. `OsvHttpClient` did
exactly that until 0.6.0: an OSV outage produced a complete, zero-finding scan, and
the matcher's degradation test stayed green because it used a fake client that
raised. So: **tests for degradation drive the real client** through a mocked
transport (`tests/test_osv_client_failures.py`), and a new one is run against the
broken behaviour once to prove it can fail. A seam tested in isolation is a claim
about one side of it.

### Threat-intel enrichment is three-valued

Threat-intel enrichment is three-valued, and the three values are never collapsed.
`kev_listed = NULL` means "not checked"; `kev_listed = False` means "checked, and
genuinely absent from CISA's catalogue"; `True` means listed. This holds in the ORM
column, the API schema, `src/types.ts`, and the rendered table -- which is why
`isKnownExploited` in `src/lib/intel.ts` uses `=== true` rather than a truthiness
check, and why the API client maps with `?? null` rather than `?? false`. Rendering
NULL as "not exploited" would tell an operator their fleet is clear on the basis of
a feed that was never downloaded: the same class of silent false negative as a
partial scan reported clean. `FindingEnricher.enrich` only writes a `False` when the
feed is *usable* (successfully refreshed AND non-empty); an unusable feed leaves
every enrichment field NULL. Same reasoning as `last_scan_sources_ok`.
`FindingEnricher.reapply_to_stored` applies the identical rule to findings already
in the database (Req 10.15). It is the riskier of the two: it runs after every
refresh, over the whole fleet at once, so an unusable feed there would rewrite
every finding rather than one scan's worth. It must never clear a signal -- only
a *usable* catalogue may set `False`, and EPSS only ever writes scores it has.

### A failed feed refresh never overwrites a good cache

A failed feed refresh never overwrites a good cache. `FeedRefreshService` records the
failure and leaves the previous catalogue in place, because yesterday's KEV answer
beats no answer. An empty catalogue returned with HTTP 200 is treated as a *failure*
rather than written -- writing it would erase every exploitation flag in the fleet.
`last_refreshed_at` advances only on success, so the dashboard reports the age of the
data rather than the age of the last attempt.

### Enrichment never costs a scan its findings

Enrichment must never cost a scan its findings. `ScannerEngine._enrich` catches and
logs; the findings persist unenriched (visibly, as NULLs). Collected inventory is the
expensive part of a scan -- an SSH round trip to every host -- and a local cache
lookup layered on top must not be able to discard it.

### Trust signals

Trust signals: a scan is not trustworthy just because it returned. A SUCCESS whose
advisory source was unreachable is a silent false negative, so `MachineScan` carries
`unavailable_sources` / `sources_ok`, it is persisted as
`target_machines.last_scan_sources_ok`, and the UI must render it. Never report a
partial scan as clean. A source that is not *configured* is not "unavailable" --
counting it would mark every scan partial and train users to ignore the warning.
`ScanStatus.NEVER_SCANNED`, not `CONNECTION_FAILURE`, is the state of an enrolled
but unscanned host, and it renders neutral rather than red.

### A fix the host already has is disputed

A fix the host already has is *disputed* -- not fixed, and not deleted
(Req 14.11, 21.18, Property 24). `fix_is_disputed` in
`app/package_identifier.py` compares the `(fixed in V)` note with the
installed version, both read from the identifier, by `version_order` -- the
one dpkg / rpm table the matcher also uses to choose a fix. Keep all of this:
- **Decided when read, never stored.** No column, so it cannot disagree with
  the identifier beside it and needs no backfill.
- **Undecidable is not disputed.** No ordering (Alpine, Wolfi, guessed
  trackers), no installed version, or a comparator that raises: the finding
  is treated as before. A disputed finding is left out of alerts, so only a
  comparison that succeeded may dispute one. Do not "fail safe" the other
  way -- that is a silent false negative.
- **Kept and counted.** The API says `fix_status = "disputed"` (so `has_fix`
  is false and no upgrade is offered) and keeps `fixed_version`. Fleet counts
  and triage cards still include it: the owner's choice, so a wrong flag can
  never quietly lower a headline number.
- **The matcher picks the fix the host needs** (Req 2.11, 2.12): the earliest
  `fixed` event newer than the installed version, within an advisory's
  ranges and across duplicate records. Reverting to "the first listed" would
  dispute -- and silence -- a real vulnerability that was reintroduced.

### The demo seed must not misrepresent anything

The demo seed must not misrepresent anything. It is what strangers and
screenshots see, which makes it the easiest place to introduce a
comfortable-looking lie. `kev_listed` keeps all three states, an unenriched
finding is NULL across every enrichment column rather than half-answered, and
a host that never scanned successfully carries no findings. Package
identifiers are built in the format `routes._parse_fixed_version` and
`_parse_pkg_name` actually parse -- if that drifts, every demo finding
silently becomes "Pending Vendor Patch" with nothing failing.

### An unassessed value is never presented as benign

**An unassessed value is never presented as a benign one** (Req 10.10, and
the enrichment invariant it extends). `blast_radius` is `None` where the
dependency graph was not built -- the fleet-wide list does not load inventory
-- and the dashboard shows "Not assessed" while the export writes
`not assessed`. Do not reintroduce a `?? "low"`: it reads as a default and
lands as a claim. The same applies to the scan-change counts and every
enrichment field.

## Data and transactions

### The EPSS cache is swapped by generation

The EPSS cache is rewritten in parts behind a generation swap (Req 13.12, Property 26),
because 414,000 rows in one transaction held SQLite's only write lock for 9-16 s and,
under the default rollback journal, froze every reader too. Each refresh claims a
generation, writes under it in committed parts nobody reads, and one `UPDATE` makes
it live -- committed together with the refresh's success record. Read `epss_scores`
only through `Repository.get_epss_map` / `count_epss_scores`, which filter on the live
generation; a bare `select(EpssScore)` sees half-written and superseded sets. Never
let clean-up delete anything but generations *below* live: one above it may be
another refresh still writing. Keep the previous generation until the next refresh
starts -- a lookup split into parts is several SELECTs and can straddle the switch.

### Sync durability

Sync durability: local is the source of truth. If the online DB is unreachable,
rows stay PENDING_SYNC and nothing is written online; on reconnect the online DB
converges to local and package_identifier + dependency_path_id are preserved.
Properties 10 and 11.

### No write transaction across the network

**No write transaction is ever open while the process waits on the network**
(Req 13.6-13.8). SQLite has one writer, and a write holds the lock until commit.
Up to 0.10.2 a scan committed once per batch and a feed refresh wrote KEV before
downloading EPSS, so for the whole length of either -- minutes, for a scan --
every other write (a second scan, an enrollment, a remediation note, the
periodic refresh, a session touch) failed as an HTTP 500. Scans now commit per
target, host keys commit at the handshake, and `_scan_one` writes only after its
last network call; `FeedRefreshService` fetches every feed before applying any,
and commits after each one through the `checkpoint` every refresh path passes.
Overlapping writes are now possible, so anything that reads, does slow work,
then writes must cope with the row having changed: the sync flip is
conditional (Req 5.6), and scans run one at a time (Req 13.9).

### Scheduled scans queue jobs

**Scheduled scans queue jobs; they are not a second way to scan** (Req 20,
`services/scan_schedule.py`). Daily, off by default, set from the dashboard. Only
hosts whose last *successful* scan used the server key are included
(`target_machines.last_scan_server_key`) -- credentials are never stored, and a
password host would otherwise fail every night. Do not schedule every host, do
not set the flag on a failed scan, and do not grow `feed_scheduler` into this:
the refresher is idempotent and owns no scan. `next_due` is pure and naive-local
by design (Property 19); keep DST and catch-up reasoning there. No remediation
is ever automatic.

### SQLite WAL is opt-in

**SQLite WAL is opt-in, and never on a network filesystem** (0.16.0, Req 13.10,
`data/sqlite_journal.py`). Do not make it the default without the owner's
decision; do not apply it outside `decide()`; keep the `NETWORK` refusal under an
explicit `wal` -- WAL on NFS/SMB/9p can corrupt the database. Docker Desktop bind
mounts on Windows report `9p` and correctly fall back. Report the mode SQLite
read back, never the one requested. `cp cvedeck.db` is not a safe backup under
WAL while running: point people at `cvedeck-admin backup` (Req 13.11).

### Scans are jobs through one slot

**Scans are jobs, and run through one slot** (Req 19, `services/scan_jobs.py`).
Every scan -- from the dashboard's `POST /api/scans/jobs` or a script's
`POST /api/scans` -- is a `scan_jobs` row run while holding `_scan_slot`. Do not
add a scan path that bypasses it: two scans of one host would overlap again and
record wrong change counts. `POST /api/scans` keeps its request and response
exactly (the owner's decision, 0.11.0); a test pins its keys. Credentials live
in `scan_jobs._credentials`, in memory, until the job starts, and never in a
row or a log -- a test greps the database file for the password. A restart
marks unfinished jobs `INTERRUPTED`; it never resumes them. The job tables are
not synced. 0.10.4's 409 guard is gone: a second request now waits.
**Cancelling** (Req 19.7-19.9) never cuts a host mid-scan: `ScannerEngine`
checks `should_stop` only *between* targets. Who owns a queued job is decided
by who pops its credentials under `_credentials_lock` -- keep the canceller's
pop and `run_job`'s pop under that one lock, or a cancel can race the worker
into a job that runs anyway or reads "interrupted". A job a `POST /api/scans`
request waits on (`_handoffs`) is refused, so that route never meets
`CANCELLED`.
Do not add a write before a network call in either path, and do not go back to
one commit per batch. `tests/test_write_concurrency.py` parks each path
mid-download on a real database file and checks another connection can commit;
an in-memory database on one shared connection cannot show this at all.

### Schema changes ship with a revision

Schema changes ship with an Alembic revision. `app/data/schema.py` and
`app/data/migrations/versions/` must agree; a column added to one without the other
breaks every existing deployment on upgrade. Enum value changes need a data
migration, not just a revision (enum values are persisted). The container image
packages `backend/alembic.ini` to `/app/alembic.ini` and `migrations/env.py` checks
file existence defensively.

### KEV and EPSS caches

**Threat-intel enrichment (KEV + EPSS)** (v0.5.0). Unlike OSV, these are
small complete files published daily, so they are downloaded whole into
`kev_entries` / `epss_scores` and joined locally rather than queried per finding.
The application refreshes them itself every 24 hours since 0.8.7
(`services/feed_scheduler.py`), reapplies them to stored findings since 0.8.8, and
since 0.8.9 skips both when the download carries a digest it already holds. Do not
grow the refresher into the general scheduler -- see AGENTS.md §5.

### Scan history and finding diffs

**Scan history and finding diffs** (Req 18). `Repository.save_findings`
returns a `FindingDiff` keyed on CVE + package name (never version), and
`DeploymentScannerEngine._record_scan_status` writes a `scan_runs` row for every
attempt. Trust rules: a partial scan resolves nothing and keeps unreported findings,
a failed scan records no counts, a machine's first successful run is a baseline.
NULL counts mean "not assessed" and must never be rendered as 0.

### Fleet-wide reads are batched

**Fleet-wide reads are batched.** `GET /api/cves` and `GET /api/machines` cost
a fixed number of statements whatever the fleet size, through
`latest_successful_runs`, `new_finding_keys_for_runs`,
`latest_remediation_records` and `host_key_pins`. A per-machine query inside a
fleet-wide loop is invisible on a fixture and grows in production; there is a
statement-count test guarding it.

### Sync propagates rows never deletions

**Sync propagates rows, never deletions.** A replaced finding, a pruned scan
run and a forgotten host key all stay in the Online_Database. See the
methodology document §14 for why, and do not describe the online store as
converging on the local one.

### Schema migrations use Alembic

Schema migrations use Alembic (`backend/alembic.ini`, `backend/app/data/migrations/`).
`app/data/migrations_runtime.py:upgrade_to_head` runs on first engine use and handles
three cases: an empty database is created from ORM metadata and stamped `head`; a
pre-Alembic database (tables but no `alembic_version`) is stamped at
`BASELINE_REVISION` then migrated forward; an already-managed database is upgraded.
Generate revisions with `alembic revision --autogenerate -m "..."` from `backend/`.
The env resolves the URL through `app/config.py`, never alembic.ini, so migrations
always target the database the app uses. `render_as_batch` is on because SQLite
cannot ALTER COLUMN. Never add a column to `app/data/schema.py` without a revision.

Three rules keep the chain working on PostgreSQL, where the suite does not otherwise
run (Req 13.13): `upgrade_to_head` hands each Alembic command a connection with no
transaction open (`_run_alembic`) -- never wrap `command.upgrade` in `engine.begin()`,
or every revision using `autocommit_block()` fails with a bare `AssertionError`; a
boolean column's default is `sa.true()` / `sa.false()`, never `sa.text("1")`, which
PostgreSQL refuses; and a new enum value is added to the PostgreSQL type, by member
*name*, in an `autocommit_block()` before anything writes it. All three shipped
broken until 0.19.3. CI's "PostgreSQL migrations" job runs the whole chain on a real
server (`tests/test_migrations_postgresql.py`), and an offline render of the chain as
PostgreSQL SQL runs everywhere.

### One uvicorn worker

Deployment runs a single uvicorn worker, and since 0.11.0 must: the scan queue,
the credentials waiting in it and the one scan slot live in that process's
memory (Req 19). A second worker would overlap scans and, on start, mark the
first's running jobs interrupted. PostgreSQL removes the one-writer limit, not
this one.

### A feed refresh reapplies to stored findings

A feed refresh reapplies the feeds to findings already stored (Req 10.15), on all
three trigger paths -- the route, the CLI and the periodic task -- because they
all go through `enrichment.refresh_feeds_and_reapply`. Add a fourth trigger by
calling that, not by writing the sequence out again. Findings it changes go back
to PENDING_SYNC, or an already-synced finding would keep the old exploitation
status in the Online_Database for ever.

### A reapply never touches the demo fleet

**A reapply must never touch the demo fleet** (Req 15.6). It is a fixture with
authored exploitation values, including findings deliberately left unchecked, and
nothing re-seeds a fleet that is no longer empty. Three things enforce it, because
0.8.8 did only the first and left two ways in: the periodic refresher is off
(`config.feed_refresh_hours_in_effect`), `POST /api/feeds/refresh` is refused by
`_demo_guard`, and `refresh_feeds_and_reapply` skips the reapply outright -- which
is the one that also covers `cvedeck-admin refresh-feeds`, since a route dependency
does nothing for a CLI run inside the container. The demo ships its own seeded
KEV/EPSS cache instead, so it needs no refresh at all.

### Scan history rows are not reapplied

**Scan-history rows are deliberately not reapplied.** `ScanFindingChange` carries
`kev_listed` and `cvss_score` and the reapply iterates only `CveFinding`. That is a
decision, not an oversight: a history row records what was true at that scan, and
rewriting it would destroy the record rather than correct it. The Req 10.15 argument
-- do not state the exploitation status of a catalogue you no longer hold -- applies
to what a finding claims *now*, not to what a scan found then.

## Scanning and matching

### CVSS to severity bands

CVSS -> severity bands (derive_severity in app/scanner/matcher.py): 0.0-3.9 Low,
4.0-6.9 Medium, 7.0-8.9 High, 9.0-10.0 Critical. Total over 0.0-10.0; raises
outside that range. Property 4 depends on this.

### Dependency lists hold only package names

A dependency list contains only names the package manager named as packages
(_parse_dependencies in app/scanner/collectors.py; Req 10.13, Property 16). No
file path, soname, apk so:/cmd:/pc: capability, rpm rpmlib()/config()/rtld()
internal or version constraint. The filters run on the RAW token, BEFORE the
"(" and ":" splits -- reversing that order is what made the rpmlib filter
dead code for five releases, and applied to apk it turns
so:libc.musl-x86_64.so.1 into a package named "so" that everything depends on.
An arch-qualified or versioned rpm provide -- rpm-libs(x86-64),
rocky-repos(9) -- IS a real package: do not drop every token with parentheses.
Fixtures live in backend/tests/test_dependency_parsing.py and are real
container output. Add a distro by capturing its output, not by writing it.

### Per-target fault isolation and timeouts

Per-target fault isolation & timeout architecture (ScannerEngine): a ConnectionError /
socket timeout / unhandled runtime exception -> CONNECTION_FAILURE, an AuthError ->
AUTH_FAILURE, and a refused SSH host key -> HOST_KEY_MISMATCH / HOST_KEY_UNKNOWN for
that target; a failing target NEVER aborts the batch or causes an HTTP 500.
LinuxCollector separates TCP connect timeout (_CONNECT_TIMEOUT = 5.0s) from package
database query timeout (_COMMAND_TIMEOUT = 45.0s). Property 1 depends on this.

### Collectors are read-only

Collectors are read-only. They may only issue inventory-read commands (os-release,
package queries, kernel/reboot probes, Get-CimInstance / registry reads). Never add
install/remove/write commands. Req 1.3 and the collector integration tests enforce
this, and `test_linux_ssh_issued_commands_are_read_only` treats ANY `>` other than
`2>/dev/null` as a write -- capture output into a shell variable instead of
redirecting to /dev/null. Do not loosen that guard to make a command pass.

### SSH credentials

SSH auth: `Credentials` carries exactly one of `password` / `private_key` (both
`SecretStr`). Keys are parsed in memory via `parse_private_key` and NEVER written to
disk. Parse before allocating a client so a bad key is reported as a key problem, not
a connection failure. `CVEDECK_DEFAULT_SSH_KEY_PATH` provides the Phase B server
key, re-read per scan so rotation needs no restart; it applies to Linux only, since
WinRM has no SSH-key equivalent. A credential failure isolates to its own target.
Whether a key is encrypted is read from the key's own markers (`_key_is_encrypted`:
PEM `Proc-Type`, PKCS#8 `ENCRYPTED PRIVATE KEY`, the OpenSSH cipher name), never
from a library's error text (Req 11.4, Property 27). Matching on messages called
every wrong passphrase on an OpenSSH-format key a malformed key until 0.19.1.

### Unmatchable platforms are refused

A platform whose inventory cannot be matched is refused, not scanned (Req 10.8).
Windows is refused at `POST /api/scans` with a 422 and a reason, and the dashboard
does not offer what the API refuses (`isScannable` in `src/lib/platform.ts`). A
mixed batch is refused whole -- dropping the unscannable targets would report the
batch as complete when part of it was never attempted. Lift this only together with
real Windows matching and tests that prove a Windows host can produce findings.

### Judge fixes against the host release

**Vulnerabilities and fixes are judged against the host's own distribution release
(Req 14.7, 14.8).** OSV lists one entry per release, each with its own fix. Never take
a fix from another release's entry and call it installable -- that put Debian 14 fixes
into a Debian 13 host's apt plan, where they could never clear. And never *drop* an
advisory unless the release-specific answer is complete and the release is known to
OSV (it appears in the scan's advisories): an untracked release answers with silence,
and silence must not turn a host clean. `app/scanner/releases.py` holds the release
names, verified against the live API; `tests/test_release_matching.py` pins the drop
and no-drop cases. Only the "(fixed in V)" note contains the words "fixed in".

### Kernel feeds

**Kernel feeds (0.15.0, Req 12.12-12.14).** Fedora and Arch kernels are checked
against the kernel CNA's records via OSV, Oracle Linux against Oracle's OVAL,
Amazon Linux 2023 against its repo updateinfo (`scanner/kernel_feeds.py`,
`services/kernel_feeds.py`). OSV's per-version query returns NOTHING for the
`Linux` ecosystem -- do not "simplify" to it; the whole set is fetched and
evaluated locally. The CNA's ranges overlap across stable series: a kernel's own
series decides when it lists a fix (Property 21); do not evaluate the ranges as
written. Oracle's per-release file carries other releases' builds -- keep the
dist-tag filter. `linux-zen`/`linux-hardened` and Amazon Linux 2 stay unchecked
with a stated reason. `linux.oracle.com` and `cdn.amazonlinux.com` are outbound
hosts the owner approved after review; a new feed host needs the same review.

### Matcher precision

Matcher Precision, Concurrency & 3-Tier Classification:
- `_extract_fixed_version` in `osv_client.py` strictly validates `aff["package"]["name"] == package.name` and release-specific range events so companion packages (e.g. `xorg-server`) never leak fixes into target packages (`xwayland`).
- Ubuntu targets query Ubuntu release trackers exclusively to eliminate Debian version suffix contamination (`+deb12u3`).
- Multi-distribution ecosystems (Alpine `apk`, RHEL/CentOS/AlmaLinux/Rocky/Oracle/Amazon/Fedora `rpm`, Arch `pacman`, openSUSE/SLES `zypper`) use a 5-tier resolution pipeline with a universal fallback querying every ecosystem in `_ALL_LINUX_ECOSYSTEMS` in parallel.
- Cross-distribution family normalization in `_extract_fixed_version` ensures Enterprise Linux derivatives (AlmaLinux, Rocky Linux, Oracle Linux) seamlessly inherit upstream Red Hat fixed versions.
- Findings are deduplicated per `(cve_id, package_name)`, prioritizing records with actionable `fixed in ...` versions -- the earliest fix by the distribution's own ordering (`debian_version` for Debian/Ubuntu, `rpm_version` for the RPM families; Property 20). Never go back to comparing fix versions as text, and keep any new ordering total: ties must fall to the fixed `order` key or Property 18 breaks.
- **OSV ecosystem names must be ones OSV actually accepts.** `/querybatch` rejects the
  ENTIRE batch with HTTP 400 on a single invalid ecosystem, so one bad name in
  `_ALL_LINUX_ECOSYSTEMS` defeats batching for every package reaching the universal
  fallback and degrades the scan to one request per package per ecosystem. `Arch Linux`
  and `Fedora` are NOT valid ecosystems; neither are `Oracle Linux` or `Amazon Linux`.
  Distributions without their own tracker map onto the upstream they derive from.
  `Red Hat` is queried UNVERSIONED -- OSV accepts `Red Hat:9` but returns nothing for it,
  so a suffix silently loses every finding. `tests/test_ecosystem_resolution.py` guards this.
- The unknown-distribution fallback is `unknown` (routing to the universal fallback),
  never `deb`. Assuming Debian on an unrecognized distro produces confident wrong answers.
- Advisory querying uses a thread pool of 25 workers (`_DEFAULT_MAX_WORKERS = 25`), HTTP connection pooling (`_DEFAULT_POOL_SIZE = 50` keepalive / 100 max connections), and thread-safe in-memory caching (`self._advisory_cache`) across scans to keep scan times fast even for systems with 1,000+ packages.
- Any test for `OsvHttpClient` that injects an `http_client` skips the branch that
  builds the client itself -- the only branch deployments take. Keep
  `tests/test_osv_client_live_path.py`, which covers that branch with no injected
  client; it exists because a missing constant there went undetected by the entire
  suite, which never exercised it.

### Remediation is manual only

Remediation is manual only. No scheduler, thread, timer, or background trigger may
be added to RemediationService. Req 4.5 and tests/test_remediation_smoke.py guard this.
The frontend generates commands for the user to run; it never executes one.

### Linux first

**Linux-First Execution Focus**: The active production scanner, advisory matching engine (OSV.dev + Ubuntu Tracker), blast-radius reverse dependency graph, and per-distribution remediation commands (`apt`, `dnf`, `apk`, `pacman`, `zypper`) are optimized for Linux, where non-invasive SSH inventory extraction is fully proven. Covered distributions: Debian, Ubuntu, Raspbian, RHEL, CentOS, AlmaLinux, Rocky, Oracle Linux, Amazon Linux, Fedora, Alpine, Arch, openSUSE, SLES, Wolfi, Chainguard.

### SSH key authentication

**SSH key authentication, Phases A and B**: Ed25519/ECDSA/RSA in PEM or OpenSSH
format via `Credentials.private_key` + `passphrase`, parsed in memory by
`parse_private_key`; and the server-managed keyring
(`CVEDECK_DEFAULT_SSH_KEY_PATH` / `CVEDECK_DEFAULT_SSH_USER`), which lets a
target omit credentials entirely.

### A connection test dials what a scan would dial

**A connection test dials what a scan would dial** (Req 10.9): the configured
SSH port, or the configured WinRM scheme and port. Both hardcoded their
defaults once, and a pre-flight that succeeds over a transport the scan does
not use is evidence about the wrong path.

### The NVD client

**Real NVD 2.0 HTTP client** (`NvdHttpClient`, v0.5.0). Opt-in via
`CVEDECK_NVD_ENABLED` because NVD allows only 5 requests / 30s without a key
(50 with one, via `CVEDECK_NVD_API_KEY`). Left off, `wiring.build_nvd_client`
returns `None`, which the matcher reads as "not configured" rather than "down", so
scans are not marked partial. Matches by CPE product+version -- never a free-text
keyword search, which would attach loosely related CVEs to every host -- and caps
results at 250, highest CVSS first, since an OS query can legitimately match
thousands of CVEs spanning a decade.
