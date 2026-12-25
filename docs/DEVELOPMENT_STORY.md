# Development Story

How CveDeck was built, what went wrong along the way, and why the code looks the
way it does. `CHANGELOG.md` records *what* changed; this is the *why*.

If one thread runs through it, it's that the bugs that mattered most rarely
failed loudly. They produced an answer that looked fine — a clean scan, a
working button, a green test — and most of the work was in noticing.

Chapters are in release order, newest last. New entries go at the bottom.

---

## Chapter 0 — Spec-first origins (v0.1.0 – v0.3.0)

CveDeck began in Kiro as a spec-first project. Requirements were written in
EARS form, the design named 11 correctness properties, and `tasks.md` was worked
top to bottom. Behaviour is anchored to the spec by "Req X.Y" references in code
and test names, and `AGENTS.md` §6 requires the spec and the code to move in the
same commit.

Three architectural bets shaped everything after:

1. **Agentless and read-only.** Nothing is ever installed on a target. Collectors
   may issue inventory-read commands only. This isn't a preference; it's what
   makes the tool safe to point at production.
2. **Layer separation.** Pydantic domain models (`app/models.py`), SQLAlchemy ORM
   rows (`app/data/schema.py`), and API schemas (`app/api/schemas.py`) are three
   distinct things that get mapped between, never collapsed.
3. **A property-based test core.** Pure logic (severity derivation, filtering,
   sync convergence) is tested with Hypothesis and fast-check at 100+ iterations;
   I/O layers get example and integration tests.

By v0.3.0 the product had a working OSV.dev matching engine, a blast-radius
reverse-dependency graph, credential-free network discovery, and a React
dashboard with no UI framework — `react` and `react-dom` are the only runtime
dependencies, and `src/index.css` is the single stylesheet.

---

## Chapter 1 — The scan that always found nothing (v0.3.1)

A planning review of the Linux path turned up a reference to `_DEFAULT_POOL_SIZE`
in `app/scanner/osv_client.py` that had no definition anywhere in the module.

It sat inside `OsvHttpClient.match_packages`, in the branch that constructs its
own `httpx.Client`:

```python
client = httpx.Client(
    timeout=self._timeout,
    limits=httpx.Limits(
        max_keepalive_connections=_DEFAULT_POOL_SIZE,   # NameError
        max_connections=_DEFAULT_POOL_SIZE * 2,
    ),
)
```

That branch runs when no `http_client` is injected — which is precisely the
production path, since `wiring.build_osv_client()` passes none.

The resulting `NameError` was then caught by a bare `except Exception` in
`Matcher.match` and recorded as `SourceStatus.DATA_SOURCE_UNAVAILABLE`. So every
live scan completed "successfully" with zero findings, and the dashboard painted
a green `success` badge over it. A thoroughly vulnerable host and a perfectly
patched one were indistinguishable.

### Why 215 passing tests did not catch it

Every existing OSV test injected an `http_client`, because that's the clean way
to test an HTTP client without network access. Injecting a client takes the
*other* branch. The suite had excellent coverage of the code paths tests take
and none at all of the one path deployments take.

That's the part to remember: a dependency-injection seam is also a coverage
hole. The parameter that makes a class testable defines a branch that tests, by
construction, never execute. Anywhere the production wiring passes `None` to get
default behaviour, something has to exercise that default.

### Why the bug was invisible rather than loud

Two design choices combined badly:

- `except Exception` around a data-source call can't distinguish "OSV is down"
  from "this code is broken". Both became `DATA_SOURCE_UNAVAILABLE`.
- Graceful degradation was working exactly as designed — Property 5 says an
  unreachable source is skipped and matching completes against what remains.
  Applied to a defect instead of an outage, that same behaviour turns a crash
  into a silent false negative, which for a security tool is the worst possible
  failure mode.

Graceful degradation needs a blast radius. Degrading around someone else's
outage is resilience; degrading around your own bug is data loss.

### The fix

- Defined `_DEFAULT_POOL_SIZE = 50`, matching the "50 keepalive / 100 max
  connections" figures the AGENTS.md matcher invariant already documented — the
  constant had simply been lost, not mis-designed.
- `Matcher.match` now re-raises `NameError`, `TypeError`, `AttributeError`, and
  `ImportError` instead of reporting them as outages. Per-target fault isolation
  in `ScannerEngine` still prevents one bad target from aborting a batch, so this
  costs no resilience. Genuine network failures still degrade; Property 5 holds.
- Both handlers now log via `logging.exception`. Previously the failure produced
  no log line at all.
- `tests/test_osv_client_live_path.py` exercises `OsvHttpClient` and
  `wiring.build_osv_client()` with **no** injected client, asserting the pool
  limits, that the self-constructed client gets closed, that the matcher reports
  `OK`, that programming errors propagate, and that real outages still degrade.

### Verification

The fix was proved by re-introducing the bug and confirming four targeted test
failures, then by running the production path against the live OSV.dev API: an
Ubuntu 22.04 package set that returned 0 findings before the fix returned 160
after, with correct `fixed in ...` versions.

### What changed in how I work

`AGENTS.md` gained two invariants: never widen the matcher's handlers back to a
bare `except Exception`, and keep a test that covers `OsvHttpClient` with no
injected client. Both record a failure I can't afford to repeat rather than a
style preference.

---

## Chapter 2 — Making failure visible (v0.4.0)

Chapter 1 fixed a bug that had hidden in plain sight for a release. The obvious
follow-up question was: what else can fail without anyone noticing? Quite a lot,
it turned out.

### Four states that all rendered as "0 CVEs"

The fleet table showed a hostname, a platform, a status badge, and four severity
counts. A row reading `web-01 - linux - success - 0 0 0 0` could mean any of:

1. The host is genuinely clean.
2. The host was scanned while OSV was unreachable, so the findings are partial.
3. The host was scanned three months ago and nothing has looked since.
4. The host was enrolled from a discovery sweep and never scanned at all.

Only the first is good news. Case 4 was worse than invisible: enrollment stamped
`CONNECTION_FAILURE` on brand-new rows -- the code even had a comment calling it
"an accurate description of a scan that has not yet reached the host" -- so every
host added from discovery immediately showed a red failure badge for a
connection nobody had attempted. Users learned that red badges were noise, which
is exactly the wrong lesson for a security tool to teach.

### The data was already there

What stood out was how little needed inventing. `MatchResult` had carried
`nvd_status` and `osv_status` since the beginning and simply dead-ended in the
matcher. `target_machines.last_scanned_at` had existed since v0.1.0 and was never
serialized into any API response. `ScannerEngine` captured the originating
exception on every failed scan and discarded it at the API boundary. Three
signals, all collected, none delivered.

Capturing a signal and surfacing it are separate pieces of work, and finishing
the first feels like finishing both. Each of these had a plausible-looking
implementation with a missing last mile.

### One judgement call

Reporting every unreachable source would have marked every scan partial, because
NVD wasn't wired up in any deployment at the time and its status was therefore
always `DATA_SOURCE_UNAVAILABLE`. Technically accurate; practically useless,
since a warning that always fires is a warning nobody reads.

> NVD was finally implemented in v0.5.0 (Chapter 8), but ships disabled by
> default, so this distinction still matters for exactly the same reason.

So `unavailable_sources` counts only sources that were actually configured.
Absent capability is a known limitation, documented once; an outage is a
per-scan anomaly worth interrupting someone about. Mixing the two up would have
thrown away the signal I had just built.

### Small things that turned out to matter

- **`client.ts` never read error response bodies.** Every failure surfaced as
  `Request POST /api/discovery/sweep failed with status 422`. The backend was
  sending `Invalid CIDR: '10.0.0'` the whole time; the client threw it away.
- **No request had a deadline.** A hung backend left the scan button disabled
  permanently, with a page reload the only way out.
- **`statusLabel` existed but was unreachable.** It was defined inside
  `ScanFormView`, so `MachineListView` -- 200 lines away in another file --
  rendered the raw enum `connection_failure` instead. Four error UIs had grown up
  the same way, including a native blocking `alert()` for form validation. All of
  it collapsed into `lib/labels.ts` and one `ToastProvider`.

### A test-fixture detour

Adding two fields to `MachineSummary` broke six test fixtures that had built the
type inline. The tempting fix -- make the new fields optional -- would have
weakened the type to keep tests compiling, which is exactly backwards. Instead
`src/test-utils/factories.ts` gives tests a builder that fills in whatever they
don't assert on. Future fields cost nothing.

### Migrations, finally

This chapter added a column and an enum value, which forced the issue AGENTS.md
had been deferring since v0.1.0: `Base.metadata.create_all` is not a migration
story. Alembic now runs on startup and handles the case that actually matters --
a v0.3.0 database with tables but no `alembic_version` -- by stamping the
baseline and migrating forward.

The backfill needed one piece of local knowledge: SQLAlchemy's `Enum` type
persists member names, not values, so the migration compares against
`CONNECTION_FAILURE` rather than `connection_failure`. That had to be checked
rather than assumed; the wrong guess would have silently matched nothing and
left every enrolled host red.

The test for that backfill was itself wrong at first. It built the "legacy"
database with `Base.metadata.create_all` -- from the current metadata, which
already had the new column -- so the migration ran against a database that did
not need it, and the test proved nothing while passing. It now migrates to the
baseline revision and drops `alembic_version`, reproducing a genuine v0.3.0
schema that stays honest as more revisions land.

---

## Chapter 3 — Linux depth, and a second silent scanner (v0.4.0)

This chapter set out to do three ordinary things: add SSH key authentication,
collect more than two facts about a host, and support a few more
distributions. The third one turned up a bug as serious as Chapter 1's.

### The ecosystem names nobody validated

Extending distribution coverage meant adding Oracle Linux and Amazon Linux to
the OSV ecosystem resolver. Before writing the mapping, I checked what OSV
actually accepts. It rejects both, with HTTP 400 and "invalid ecosystem".

That prompted checking the names already in the code. Two of the ten entries in
`_ALL_LINUX_ECOSYSTEMS` -- the "universal fallback" every unrecognized package
routes through -- were also invalid: `Arch Linux` and `Fedora`.

The consequence isn't what you'd guess. OSV's `/querybatch` doesn't skip a bad
query and answer the rest; it fails the whole batch with
`error in query at index 1: invalid ecosystem`.

The client catches that failure and falls back to querying every item in the
chunk individually. So results were still correct -- and the entire batching
design, the thing AGENTS.md documents as keeping scans fast for hosts with
1,000+ packages, had never once worked for a fallback package. Roughly 10,000
individual HTTP requests where 20 batches were intended.

Chapter 1's bug returned zero findings. This one returned correct findings, just
a hundred times slower, which is even harder to notice. Both have the same
shape: an error path that's too accommodating turns a defect into a
degradation, and degradations don't get reported.

A third finding came out of the same check. OSV accepts `Red Hat:9` and returns
zero results for it, while unversioned `Red Hat` returns 23 for the same
package. Versioning that ecosystem -- which is what I had just written, by
analogy with `AlmaLinux:9` and `Rocky Linux:9`, both of which do work -- would
have silently lost every Red Hat finding while looking entirely reasonable in
code review.

For an external API, the valid values can't be worked out from the pattern of
the ones you already know; they have to be checked. The valid and invalid sets
are now pinned in `tests/test_ecosystem_resolution.py` so an edit can't
reintroduce one, and no input is allowed to resolve to a name OSV would reject.

### A read-only guard worth keeping strict

Batching the new kernel and reboot-required probes into the existing os-release
round trip failed `test_linux_ssh_issued_commands_are_read_only`. The offender
was `>/dev/null` in `command -v needs-restarting >/dev/null 2>&1` -- the guard
allows `2>/dev/null` and treats every other `>` as a filesystem write.

Writing to `/dev/null` is obviously harmless, and the fastest fix was to widen
the guard's allowlist. That would have been the wrong trade. The guard protects
the invariant that makes this tool safe to point at production, and a guard with
exceptions tends to collect more of them. The command was rewritten to capture
output into a shell variable instead, so it contains no write redirect at all
and the guard stays absolute.

### Why the kernel probe exists

A host can have every package updated and still be running the vulnerable kernel
it booted from. A scanner that reads only the package database calls that host
clean. Collecting `uname -r` alongside the installed kernel package, plus a
reboot-required probe, closes a gap that package-list-only scanning can't see by
construction -- the same kind of blind spot as the rest of this chapter, one
layer further out.

### Keys never touch disk

`parse_private_key` loads Ed25519, ECDSA, and RSA keys from memory. The obvious
alternative -- write to a temp file, hand paramiko the path -- would take a
secret scoped to a single HTTP request and give it a lifetime bounded by the
filesystem and whatever cleanup code happens to run. Two smaller decisions
followed:

- Parsing happens before the SSH client is allocated, so a malformed key or a
  wrong passphrase is reported as a key problem instead of surfacing later as a
  generic connection failure. A test asserts the network is never touched.
- A wrong passphrase and a malformed key produce different messages, because
  they call for different actions from the user. Getting this right meant
  checking what paramiko actually raises: a wrong passphrase on an RSA key comes
  back as `SSHException("Bad password or corrupt private key file")`, while the
  Ed25519 and ECDSA loaders report a type mismatch for the same input. Only the
  first means the passphrase is wrong.

### One ordering bug, caught by a table

`opensuse-leap` contains the substring `suse`, so the new SLES branch swallowed
openSUSE before its own branch could match. A parametrized table of eleven
distributions caught it immediately. The same substring hazard is why the
frontend's `getDistroTooling` -- where `includes("ol")` matches `tool`,
`console`, and `golang` -- was next on the list.

---

## Chapter 4 — The fix commands that did not fit the host (v0.4.0)

The dashboard's headline feature is the copy-a-fix-command button. Two things
were wrong with it: the command was often for the wrong package manager, and on
most real deployments the button did nothing at all.

### Tooling chosen from the wrong thing

`getDistroTooling` inferred the distribution by substring-matching the *package
identifier*. Not the machine -- the package. That's the wrong input, and the
matching was unanchored, which made it wrong twice over:

```ts
low.includes("ol")    // matches tool, tools, console, symbol, protocol, golang
low.includes("arch")  // matches libarchive, noarch, search, architecture
```

So a Debian host with `python3-tools` installed was routed to `dnf`, and one
with `libarchive13` to `pacman`. Both produce commands that simply fail.

Worse, a Windows host has no Linux ecosystem prefix at all, so every one of its
findings fell through to the default branch and the UI confidently offered
`sudo apt install --only-upgrade` for a Windows package.

And there were two versions of the truth: `copyFixCommand` -- a *second* copy
helper that hardcoded apt outright -- was wired to the By-CVE list, the
By-Package table, and the inspector pane, the three most-used surfaces. The
modal used the distro-aware path. So for the same CVE on the same AlmaLinux
host, the list said `sudo apt install --only-upgrade openssl` and the modal said
`sudo dnf upgrade -y openssl`. Only one of them was right.

The fix was to change the input, not to patch the matching: tooling now comes
from the machine's platform and OS name, with the ecosystem prefix consulted
only as an anchored fallback. `copyFixCommand` is gone.

Two smaller things fell out of doing this properly:

- **Arch gets `pacman -Syu`, not a single-package upgrade.** Partial upgrades
  are explicitly unsupported on Arch and routinely break the system, so the
  previous `pacman -S <pkg>` was actively harmful advice.
- **An unknown distribution now emits a `#` comment instead of a command.**
  Handing someone a confidently wrong command is worse than admitting it doesn't
  know which package manager applies.

### The button that never worked on a LAN

Both copy helpers were guarded like this:

```ts
if (navigator.clipboard) {
  navigator.clipboard.writeText(cmd).then(() => setCopied(...));
}
```

No `else`. No `.catch()`. `navigator.clipboard` is undefined in any non-secure
context -- every origin except HTTPS and `localhost`. This tool is an internal
scanner reached at `http://192.168.1.50:8000`. So on exactly the deployment this
product is designed for, the headline "1-click fix" silently did nothing: no
error, no fallback, no message. And when the API did exist but rejected on a
permissions failure, the missing `.catch()` turned it into an unhandled
rejection.

`useClipboard` now tries the async API, falls back to `document.execCommand`,
reports failure through a toast, and announces success in an `aria-live` region
-- the confirmation was previously a checkmark swap that a screen reader would
never report.

It's the failure mode from Chapters 1 and 3 again, one layer up: a guard with no
`else` branch is an error path that reports nothing. Three times now, in three
unrelated parts of the codebase, "handle the failure by doing nothing" had
produced a bug that looked like working software.

### Prose as an API contract

`hasFix` was determined by searching the package identifier for the substring
`"fixed in"`, in nine separate places. That made the exact wording of a display
string -- assembled in `osv_client.py` for humans to read -- an unversioned
contract between backend and frontend. Rewording the identifier would have
silently emptied the "Ready to Fix" tab.

The backend now parses that structure once and sends `package_name`,
`fixed_version`, and `has_fix` as fields. The frontend prefers them and keeps the
prose check only as a fallback for findings served by an older backend.

### Persisting what gets collected

Chapter 3 added kernel and reboot-required collection. This chapter noticed they
were being collected and thrown away -- the ORM had no column for either. That's
exactly the missing-last-mile mistake Chapter 2 was about, made again one
chapter later, by me. They're now persisted.

There's a pattern here, and it isn't a flattering one: this codebase kept
getting the hard part right and dropping the trivial part straight after. The
interesting work -- probing the host, matching advisories, computing blast
radius -- was done well. Adding a column, reading a response body, writing an
`else` branch: that's where every bug in this release had been.

### An aside on tooling

Midway through rewiring the 1,791-line drill-down view, a scripted edit failed
partway through writing and truncated the file to zero bytes. The content was
recoverable from git, but the near-miss changed how edits were made from then
on: build the new content in full, check it's plausible (length, key markers
present, encodes cleanly), write to a temp file, and only then atomically replace
the original. It's worth doing for any programmatic edit to a file that isn't
yet committed.

---

## Chapter 5 — The workflow the UI would not let you have (v0.4.0)

The last chapter of this pass was meant to be polish. It turned out to be mostly
about capability that already existed on the backend and had simply never been
exposed.

### An array that only ever held one element

`startScan` took `ScanTargetInput[]`. The backend mapped it to a batch, and
`ScannerEngine` had per-target fault isolation specifically so one bad host could
not abort the others. All of that was built, tested, and documented as an
invariant.

`App.tsx` called it as `api.startScan([target])`. Always exactly one.

So re-scanning a twenty-host fleet meant twenty passes through the form, retyping
a username and password each time, with a Scan button on each row that wasn't a
re-scan at all -- it just pre-filled the form and made you type the credentials
again. Phase 2's server-managed SSH key removed the credential problem; this
chapter removed the rest, and the backend needed no changes.

That was the third time in this release that the fix was to expose something
already built. The pattern is hard to miss by now: the interesting half of a
feature gets finished, and the half that makes it reachable doesn't. The
batching, the fault isolation, the source-status tracking, the
`last_scanned_at` column -- all correct, all invisible.

### Hiding a button is a feature

Fleet re-scan only works when a server key is configured. The options were to
show the button always and let it fail with a credential error, or to ask the
backend what it supports.

`GET /api/health` now reports `capabilities.server_ssh_key`, and the controls are
hidden when it's false. A button that is guaranteed to fail is worse than no
button: it teaches the user the tool is unreliable, when in fact it's correctly
configured for a deployment that didn't opt into unattended scanning.

### Two functions that disagreed about the same host

`inferPlatform` existed in `App.tsx` and in `DiscoveryView.tsx`. Reading them
side by side:

- DiscoveryView treated port 445 as a Windows signal. Samba is ubiquitous on
  Linux file servers, so every one of them was classified Windows.
- App.tsx didn't consider 445 at all, and let an open port 22 force `linux`
  *regardless of an explicit Windows banner* -- so a Windows Server running
  OpenSSH was classified Linux and offered apt commands.

The same host, from the same discovery data, got one answer from the Discovery
tab's Scan button and the opposite answer from typing its IP into the scan form.
Neither copy was right, and nobody had noticed because nobody had read them
together.

The merged version puts the precedence in writing: an explicit banner beats a
port number, because a banner is a claim about what's running while a port is an
inference from it. When both families are named, Windows wins -- misclassifying a
Linux host costs one failed SSH attempt, while misclassifying a Windows host
means confidently handing someone `sudo apt`.

### Empty states that blamed the wrong control

`No machines match ""` was rendered whenever the *platform* filter was what
excluded the rows, because the message assumed the search box was responsible and
interpolated an empty query. The drill-down said "No CVEs match the selected
severity" when the search box or the patch filter had done it.

Both sent the user to adjust a control that wasn't the problem. Empty states now
list the filters actually in effect and offer to clear them, which took less code
than the guessing did.

### The dialog nobody could leave

The CVE modal had `role="dialog"` and `aria-modal="true"` on the **backdrop** --
the element whose entire job is to be clicked to dismiss. There was no Escape
handler, no focus trap, no initial focus, no accessible name, and no focus
restoration on close. A keyboard user who opened it could Tab straight out into
the page behind it and had no way to close it.

Nearby, the fleet view's five metric cards were plain `<div>`s with `onClick`.
Not buttons with a missing handler -- genuinely unreachable, with no `role`, no
`tabIndex`, and no key handling. The drill-down's equivalent cards had
`role="button"` and `tabIndex={0}` and handled `Enter` only, which is the tell of
accessibility added from a checklist rather than from trying it: whoever added
the role never pressed Space.

Both now go through `src/lib/a11y.ts`, which is four lines of shared props and
removes the chance of getting it partly right in one place and differently partly
right in another.

---

## Chapter 6 — The container that couldn't find its config (v0.4.1)

Two problems showed up the first time 0.4.0 ran in a fresh Docker container.
Neither had appeared once in local testing.

### A config file that only existed on the developer's disk

The container started and passed its health check, and then every API call that
touched the database returned HTTP 500. The logs said:

```text
FileNotFoundError: /app/alembic.ini doesn't exist
```

The first database session calls `upgrade_to_head`, which runs Alembic, and
Alembic's `env.py` does this:

```python
if config.config_file_name is not None:
    fileConfig(config.config_file_name)
```

The `Dockerfile` copied `pyproject.toml`, `README.md` and `app/`, but not
`alembic.ini`. Migrations had arrived in 0.4.0 and brought a runtime dependency
on that file with them. Running locally from the repository root,
`backend/alembic.ini` is always there, so nothing had ever exercised its absence.
In a container, only what you copy exists.

The fix was to copy it into `/app`, and to add `Path.is_file()` guards in both
`migrations/env.py` and `migrations_runtime.py`, so a missing ini file can't crash
a programmatic invocation again.

### A badge that pushed a form out of line

The platform auto-detection badge had been placed in the same flex row as the
Platform label:

```tsx
<div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
  <label htmlFor="scan-platform">Platform</label>
  {autoDetected && <span>⚡ Auto-detected...</span>}
</div>
```

At narrower widths the label wrapped onto two lines. `.scan-form-grid` is an
auto-fit CSS grid, so the taller label pushed the Platform dropdown about 20px
below Hostname, Username, Authentication and Password alongside it.

Grid columns don't line their inputs up when the labels above them are different
heights. The badge moved below the control as a hint, and the grid got
`align-items: start`, which keeps the top row of inputs level at any width.

---

## Chapter 7 — Too much on one page (v0.4.2)

By 0.4.2 the main page was carrying everything: the scan form, the
authentication switcher, connection test results, bulk re-scan controls, fleet
KPI cards and the machine table, all stacked on one long scroll. Someone
watching a few hundred servers didn't need the scan form in the way, and someone
running a one-off scan didn't need the fleet table underneath it.

The questions people actually open the fleet list with — which hosts have
critical findings, which have a kernel update pending, which haven't been
scanned in a week — also meant reading down columns and toggling filters to
answer.

### Three workspaces

`App.tsx` was split into three top-level workspaces: **Fleet Overview**, for
monitoring the inventory and running bulk actions; **New Scan**, for entering a
host, choosing an authentication mode (password, SSH private key, or the
server-managed key) and testing the connection first; and **Network Discovery**,
for CIDR sweeps and enrollment.

### Triage cards

Above the fleet table went a row of cards, each applying a common filter in one
click:

- **Critical P0 hosts** — machines with CVSS 9.0–10.0 findings.
- **High risk hosts** — machines with High severity findings.
- **Stale scans** — `lastScannedAt` older than seven days.
- **Enrolled hosts** — newly discovered machines still in `NEVER_SCANNED`.

They use `toggleButtonProps` from `src/lib/a11y.ts`, so they respond to both
Enter and Space, and a second click goes back to showing everything.

### Drill-down tabs

The machine drill-down got the same treatment, split into four tabs:
Vulnerability Findings (with the modal inspector), Overview & Fix Plan (with a
deduplicated bulk fix script), Package Blast Radius (reverse-dependency impact
scoring), and Remediation & Audit, for tracking what's been done.

---

## Chapter 8 — Four hundred findings and no way to choose (v0.5.0)

Nothing broke. This chapter is about a shortcoming no test could fail on,
because the code was doing exactly what it had been designed to do.

A scan of a modest fleet produced several hundred findings. They were accurate,
correctly deduplicated, correctly attributed to packages, and correctly ranked by
CVSS. And they were unusable. Sorting by CVSS puts a hundred 9.8s at the top of
the list, and a hundred items at the top of a list is the same as no list at all.

The missing question wasn't *how bad is this?* CVSS answers that. It was *is
anyone actually exploiting it?* — and nothing in the system had ever asked.

### The two feeds, and why they are not OSV

Two public datasets answer it. CISA's **Known Exploited Vulnerabilities**
catalogue lists CVEs with confirmed, observed exploitation in the wild, each with
a federal remediation deadline. FIRST's **EPSS** assigns every published CVE a
modelled probability of exploitation in the next 30 days.

The instinct was to add them the way OSV was added: a client, a protocol, a call
in the matcher. That would have been wrong, and it's worth saying why.

OSV answers a question about *a package at a version*, which is specific to the
host being scanned and can only be asked during a scan. KEV and EPSS answer
questions about *a CVE* — nothing to do with any particular host — and both are
published once a day as a single complete file. KEV is one JSON document of
around 1,700 entries. EPSS is a gzipped CSV of roughly 367,000 rows.

Querying those per finding would mean thousands of HTTP requests for data that
one daily download already contains in full. So they became the first locally
cached datasets in the system: `kev_entries`, `epss_scores`, and `feed_refreshes`
to record when each last succeeded. Enrichment runs against the local cache and
adds no network dependency to a scan at all.

That also settled where enrichment goes. `Matcher.match` is pure and heavily
property-tested, and enrichment needs only a CVE id — so it runs *after* matching,
as a separate pass, and the matcher wasn't touched.

### The bug I did not write

The whole feature turns on a distinction that's very easy to lose:

```python
kev_listed: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
```

Nullable, not `default=False`.

`False` means *CISA's catalogue was checked and this CVE is not in it*. `NULL`
means *nobody checked*. A boolean column with a default would have collapsed
them, and that collapse produces a dashboard reporting "0 actively exploited"
across an entire fleet, on the authority of a catalogue that was never
downloaded.

That's Chapter 1 again in a new costume. There, a `NameError` laundered into
`DATA_SOURCE_UNAVAILABLE` produced a zero-finding scan behind a green success
badge. Here, a missing feed laundered into `False` would produce a zero-exploited
fleet behind the same reassuring silence. Both are the tool asserting a security
conclusion it has no evidence for, in the direction that stops someone looking
further.

So the three-valued distinction is enforced at every layer, and each layer is
separately tested — nullable columns, a `FindingEnricher` that writes `False` only
when a feed is genuinely usable, `bool | None` in the API schema, `?? null` rather
than `?? false` in the client mapper, and `=== true` rather than a truthiness
check in `isKnownExploited`. The findings table renders three visually distinct
states, and a test asserts they *are* three and not two.

Two supporting rules fell out of the same reasoning. A failed refresh leaves the
previous cache in place, because yesterday's answer beats no answer. And an empty
catalogue arriving with HTTP 200 is treated as a **failure** rather than written —
a feed that changed shape upstream mustn't be allowed to erase every
exploitation flag in the fleet.

### What Hypothesis found

A property test asserted that with a usable cache, `kev_listed` is never `NULL`.
Hypothesis immediately produced the empty catalogue: zero records, status `OK`,
enrichment returning `NULL` for everything.

The interesting part was deciding who was wrong. The code was right — a
zero-record cache genuinely tells you nothing, and `FeedRefreshService` refuses to
write one anyway, so the state is unreachable in production. The *property* was
wrong: it asserted something about a cache that can't exist. It was narrowed to
non-empty catalogues, and the empty case pinned separately as deliberate
defensive behaviour. Loosening the assertion to make it pass would have thrown
away the very guarantee the test existed to hold.

### The stub that had been there since v0.1.0

`NvdClient` had existed as a bare `Protocol` since the first release, with
`wiring.py` passing `nvd=None` and every scan producing package-level findings
only. It was finally implemented — and deliberately shipped **off**.

NVD permits five requests per rolling thirty seconds without an API key. More
importantly, it answers a much looser question than OSV: "which CVEs mention this
product", against a corpus never designed for inventory matching. So the client
queries by CPE product *and version*, never free text, and caps results at 250
sorted by descending CVSS — an OS-level query can legitimately match thousands of
CVEs spanning a decade, and dumping those onto a host would bury the
package-level findings that are actually actionable.

Because it ships off, `MachineScan.sources_ok` had to keep distinguishing *not
configured* from *unreachable*. A deployment that never opted in mustn't have
every scan branded partial — that teaches operators to ignore the warning, which
destroys the signal for the deployments that need it.

### Two things that only break on a real fleet

Both passed every test before being caught.

The migration was chained onto `630af2701d55` because the date-prefixed filenames
made it look like the head. It wasn't; `e451e20b58e2` was. The result was two
Alembic heads — invisible on a fresh database, fatal on a real upgrade. CI now
checks that `alembic heads` returns exactly one.

And the enrichment lookup bound every CVE id into a single `IN` clause. Fine for a
fixture of five findings; `OperationalError` on the first genuine fleet, since
SQLite caps bound parameters at 999. It's chunked at 500 now, with a test at 1,500
findings — because the failure mode is precisely the one a small test can't reach.

### Closing thought

The measure of this release isn't that it added two data sources. It's that a
CVSS 6.5 being exploited today now outranks a CVSS 9.8 nobody has touched, and
that when the tool doesn't know, it says so.

A scanner's worst outcome isn't a crash but a confident wrong answer: a crash
sends someone looking, and a clean report sends them away. The code that
prevents it is usually small. Spotting which silence is the dangerous one is the
hard part.

---

## Chapter 9 — Reading the code was not enough (v0.5.1)

Chapter 8 added exploitation intelligence and a ranking that put a CVSS 6.5
being exploited above a CVSS 9.8 nobody had touched. The dashboard was then
reviewed the way software usually is: by reading it.

That review found the drill-down was 1,761 lines and that navigation lived in
`useState`. Both true, both worth fixing, neither the actual problem.

The actual problem appeared the moment the app was run against a seeded
twelve-host fleet and screenshotted.

### Ten cards, two units, no label

The fleet summary was two rows of five cards. Row one counted **hosts** — "9
Critical P0 Hosts". Row two counted **findings** — "25 Critical". Same size,
same weight, stacked directly on top of each other, and nothing anywhere said
the units differed.

The exploitation card was worse: a host count with a finding-count sublabel. In
the seed data both happened to be 3, so it read as consistent by luck.

You can't see this in the source. Each card is a correct component rendering a
correct number. The defect only exists in the relationship between two of them,
which is to say it only exists on screen.

Now there are four cards, all counting hosts, each stating its unit — "3 hosts ·
25 findings". Findings totals moved to a strip that deliberately doesn't look
like a card. Three weak cards — stale, never-scanned, failed — became one
"Needs attention", because separately they were easy to ignore, and together
they answer a question worth asking daily: *whose data can I not trust right
now?*

### The signal I had just built was not on the table

The second finding from the screenshots was blunter. The fleet table had
CRITICAL, HIGH, MEDIUM and LOW columns and no exploitation column. The three
actively exploited hosts looked identical to the nine that weren't.

Worse, the table sorted alphabetically, so `web-01` — actively exploited — sat
eleventh of twelve. An entire release had gone into establishing that
exploitation outranks severity, and the fleet list still ordered hosts by name.

Both are fixed: an Exploited column carrying the same three states as everywhere
else, and a default sort of KEV, then critical, then high.

Adding a column wasn't really the point. Shipping a signal into the data model
isn't the same as shipping it to the user, and only the first one is visible
from the source.

### The screen that could not be photographed

Screenshotting the drill-down turned out to be impossible. Every screen in the
dashboard lived at `/`. There was no URL for a host.

That's a mildly annoying limitation when described in a planning document. It's
a different thing entirely when it stops you looking at your own product.

Hash routing, not the History API — and the reason is the deployment, not taste.
The dashboard is served by FastAPI's `StaticFiles` mount and typically sits
behind whatever reverse proxy the operator already runs. `/machines/web-01` would
404 on refresh unless every one of those deployments grows an SPA fallback: a
support burden paid by users, to buy a prettier URL. A fragment never reaches the
server.

Writing the tests found two bugs before the code shipped, both of which would
have been someone else's confusing afternoon:

`decodeURIComponent` throws on a malformed escape. A shared link is exactly the
thing that arrives truncated by a chat client, so the first hand-mangled URL
would have taken down the whole app rather than landing on the fleet list.

And the first implementation assigned `location.hash` and let the `hashchange`
listener update React state. That fires asynchronously in a browser and never in
jsdom — so the UI would have lagged a frame behind every click in production
while appearing completely broken under test. State is set at the call site now;
the listener handles only navigation that starts outside the hook.

### Light mode was already broken, quietly

Adding a theme toggle should have been small. The CSS was dark-on-`:root` with a
`prefers-color-scheme: light` override, so light mode looked implemented.

It wasn't. Toasts, partial-scan badges, stale timestamps and empty states were
light-first hardcoded colours, patched back to dark by stray
`prefers-color-scheme: dark` blocks further down the file — leftovers from when
the project was light-first and never tokenised during the switch.

A `data-theme` attribute can't override a media query. A toggle built on top of
that would have half-worked: most of the page would flip and a scatter of
components would stay dark, looking for all the world like a CSS bug in the new
code rather than a five-release-old inconsistency.

Tokenising those (`--warn-bg`, `--surface-muted`) and deleting the stray blocks
was the actual work; the toggle was the easy part.

It cycles system → light → dark → system rather than toggling a boolean. "Follow
the OS" is a real choice, and a two-state toggle pins the theme on the first
click and makes it unreachable forever.

### The duplicate nobody could see

Splitting the drill-down surfaced `severityLabel` and `remediationStatusLabel`
defined both in `lib/labels.ts` and privately in the view. The two
`remediationStatusLabel` implementations disagreed — one rendered "In
progress", the other "In Progress".

No user had ever seen the difference, because nothing imported the shared one.
It was dead code, which is exactly what made it dangerous: a second
implementation isn't redundancy, it's a trap for whoever eventually imports the
wrong one and changes the UI without touching the UI.

It's consolidated on the version that actually ships, so no visible text moved.

### The same mistake, one screen over

Fixing the fleet page made the drill-down reachable by URL, which meant it could
be screenshotted, which meant it could be looked at. It had the identical
problem.

Five KPI cards and a full-width progress card, about 250px before the tabs --
and the cards duplicated the tabs directly beneath them. `All Findings (6)`
appeared twice on the same screen, in two different styles, six pixels apart.

Worse, the host page said nothing about exploitation at all. The fleet page had
just been taught to lead with "3 actively exploited"; click into one of those
three and the signal vanished.

The same lesson arrived twice in one afternoon, which is roughly how often it
needs to arrive before it sticks: the summary at the top of a screen isn't
decoration, and nobody reviews it by reading its source.

### The flaky test

Adding around fifty tests made an unrelated one start failing intermittently --
`ScanFormView`, untouched by any of this work.

The cause was mundane. Vitest defaults to a five-second timeout, `userEvent`
simulates real typing with a delay per keystroke, and those form tests genuinely
take one to two seconds each. Twenty-one test files running in parallel on a
loaded machine tipped the slowest of them over.

It's worth recording not for the fix -- raise the timeout -- but for the
temptation. The failure didn't reproduce in isolation, and the third full run
passed. Everything pointed to "just re-run it". A flaky test is worse than a
failing one precisely because it trains that response, and the next flake will
be the real bug that everyone re-runs past.

### Closing thought

The tests passed the whole time, and they were testing the right things. They
just can't see two cards side by side measuring different quantities, because
that isn't a property of either card.

Some defects are only visible from outside the code, and the only way to find
them is to go and look.

---

## Chapter 10 — The palette was never really mine (v0.5.2)

The dashboard looked like every other AI-generated dashboard. That wasn't a vague
impression, and checking it took about a minute:

| Token | Value | What it actually is |
| :--- | :--- | :--- |
| `--accent` | `#3b82f6` | Tailwind `blue-500`, unmodified |
| `--critical` | `#f43f5e` | Tailwind `rose-500`, unmodified |
| `--text-muted` | `#94a3b8` | Tailwind `slate-400`, unmodified |
| body font | Inter | The most common typeface in generated UI |
| mono font | JetBrains Mono | Its usual partner |

Every single token was Tailwind's stock palette. Nothing had ever been chosen.

It's easy to see how that happens: a model reaches for `slate-900` and
`indigo-600` because those exact strings appear in a million tutorials. Defaults
aren't a style, they're the absence of a decision — and that absence shows on
screen.

### Three directions, and a first attempt that proved nothing

Three directions were mocked as static pages. All three are kept in
[design/](design/), along with the reasoning that chose between them.

The first pass was worthless: one shared template with three colour palettes
swapped in. They rendered as three tints of the same dashboard, which is a fair
comparison of palettes and no comparison at all of *directions*.

The second pass gave each its own structural signature — a gutter lamp, cards
dissolved into ruled rows, hostnames as stamped asset tags — and the difference
was obvious straight away. A direction that lives entirely in its colour values
is a skin, not a direction.

### The comparison that decided itself

Each mockup rendered the findings table twice: severity as four distinct hues,
and severity as a single amber ramp with red reserved for exploitation.

The argument had been theoretical. The screenshot wasn't. With four hues, nine
red Critical counts and three red exploitation marks compete on the same screen
and the eye resolves neither — the actively exploited hosts are simply lost. With
the ramp they're unmissable.

Two releases had gone into establishing that exploitation outranks severity. The
palette had been quietly arguing the opposite the whole time, and no amount of
reasoning about it would have been as convincing as putting the two side by side.

### What the repaint uncovered

Swapping the tokens changed less than expected, which was the interesting part.
The nav tabs stayed indigo. The Scan buttons stayed indigo. Hostnames refused to
become tags.

There were three separate causes, and none of them was cosmetic:

**`var(--primary)` was referenced nine times and defined nowhere.** Every
"active" state had been falling back to transparent since it was written. The
indigo appearance came from a hardcoded `box-shadow`, not a fill — the feature
had never worked, and nobody noticed because the wrong thing still looked
deliberate.

**138 hardcoded colour literals**, 102 in the stylesheet and 36 in JSX `style`
props, all Tailwind values. A colour written into a rule can't be reached by the
token layer, and therefore can't be reached by the theme toggle. Chapter 9 fixed
a handful of these and treated it as a contained bug; it was the visible corner
of something four times larger.

**Duplicate rules where the later definition silently won** — two
`.hostname-link` blocks, two `.workspace-tab-btn` blocks. Nothing errors. The
loser simply never applies, and reading either one in isolation tells you the
wrong thing about what renders.

### The measurement that was lying

An earlier claim in this work — that mobile was badly broken with horizontal
overflow — turned out to be an artifact of the tool. Windows headless Chrome
enforces a minimum window width, so `--window-size=390` renders the page at
roughly 600px and crops the image to 390. That looks *exactly* like overflow.

Rendering the same page inside a 390px iframe, which gets a genuine layout
viewport, showed no overflow at all. The real mobile problems were different and
milder: wasted vertical space, cramped cards, a table that needs a lot of
scrolling to reach.

The correction matters more than the finding. A confident wrong measurement had
already been written into a plan and would have justified a chunk of work aimed
at a problem that didn't exist. Screenshots feel like evidence in a way that
invites less scrutiny than a number does.

### Closing thought

Most of this document is about the product being honest with its users. This
chapter is about the codebase being honest with itself.

An undefined token that falls back silently, a colour literal no theme can reach,
a duplicate rule where the loser never runs — none of these fail. They all render
*something*, and something plausible is hard to see. The palette had been a
default rather than a decision for five releases, and what finally exposed it
wasn't new code, but trying to change it and finding out how much wouldn't move.

---

## Chapter 11 — Publishing is a feature, and it had bugs (v0.6.0)

The project had been developed for five releases in a folder named after a
working title, in a repository that had never had a remote. Making it public
looked like an errand: point the tree at GitHub and push. It turned out to be
rather more than that.

### The history was the leak, not the tree

The first instinct was to preserve the eighty-six commits and publish them. A
sweep for the working title across the tracked files came back clean, which felt
like confirmation.

It was the wrong place to look. The name survived in *history* — in a commit
message, and in a changelog entry that had since been rewritten — and one of
those entries carried an absolute filesystem path from the development machine.
Restarting the history is what removed them. The plan up to that point had
included taking a bundle of the old commits "for provenance", which would have
been the one artifact carrying forward exactly what the reset was for.

The reset is recorded rather than hidden, in `CHANGELOG.md` and here. What
actually preserves continuity isn't the commit graph: it's the specification,
this document, and a changelog that reaches back to 0.1.0. Those travelled
intact.

### Two hundred and forty citations, covering half the spec

The source cites the specification heavily — `Req X.Y` in a docstring, next to
the behaviour that requirement asks for. That density is the most visible
evidence that the spec is real and maintained, and `AGENTS.md` §0 tells
contributors to keep the two in step.

Counting them properly showed that all of them pointed at Requirements 1 to 7.
The eight requirements added after the original task plan was completed —
network discovery, SSH key authentication, trustworthy reporting, host runtime
context, fleet-scale operation, remediation guidance, demonstration mode — had
no citations anywhere in the code. The demo-mode module, the newest thing in the
repository, didn't reference the spec at all.

That's arguably worse than having no citations: the seven covered requirements
make the convention look complete. A reader who spot-checks two references,
finds both resolve, and concludes the codebase is traceable has been misled by a
sample. Only counting reveals it, and nobody counts.

Both directions are now checked mechanically — every reference resolves, and
every criterion is cited — because the first had been true all along and the
second had been false for eight requirements without anyone noticing.

### The measurement kept being wrong

Three times in this work a confident number turned out to be false, and each was
only found by working it out again rather than re-reading it.

The renumbering of the spec was priced at "240 citations across 36 files" and
turned down as too invasive on that basis. Measured, it touched one file: nothing
outside the spec referenced the requirements being renumbered. The estimate was
off by a factor of thirty-six and had already changed a decision.

The "240 citations" figure was itself an undercount. Citations are written in
groups — `(Req 4.1, 4.3, 5.1)` — and a scan requiring a `Req` prefix per pair
reads that as one reference instead of three. The real number is nearly double,
and the wrong one had been sitting in the README.

Then the renumbering broke a cross-reference. One requirement described itself
as extending "Req 12", which was correct while the requirement it meant was
numbered 12 and wrong the moment it became 10. The check written to catch
exactly that kind of breakage looked for `Req N.M` and for the word
"Requirement", and a bare `Req N` matched neither.

Chapter 10 had already recorded a confident wrong measurement — the mobile
overflow that was really an artifact of the screenshot tool. A number written
into a document goes stale, and nobody re-checks it. The documents no longer
state these counts at all; they point at the script that computes them.

### The guard found a real leak before the first commit

The remaining worry was the ordinary one: that something from a development
machine would reach a public repository by accident. The instinct was to solve
it with a second local folder that the public repository would be copied from —
an airlock made of directories.

On its own that's the wrong shape, for a reason this chapter keeps returning to:
copying between trees is what had gone wrong at every previous step, and a copy
alone guarantees nothing `git push` doesn't. What was really needed was a
mechanical check before anything left, and the repository had none.

So the airlock became hooks: a commit-time check for credential-shaped files,
private key blocks and provider tokens, and a push-time check that repeats it
over everything a push would publish — the diff as well as the final tree,
because history is published too.

It refused the very first run. A real host address from the development network
was sitting in an enrollment fixture in the discovery tests, and in the scan
form's hostname placeholder, where it had shipped in the dashboard UI for several
releases. `AGENTS.md` §6 forbids exactly that, in so many words — "including in
test fixtures" — and the sentence had been in the contributor guide the whole
time.

The pre-publication reviews that missed it weren't careless. They searched for
the things that feel like leaks: a username, an old project name, absolute
paths. An address in a test fixture looks just like a placeholder, which is the
whole problem. Every address in the repository is now loopback, an RFC 1918
example, or an RFC 5737 documentation address, and that's stated as a property in
the methodology document rather than left as a habit.

### The last question before pushing

The repository was one command from public. The final review asked something
narrow: should the README call Windows support "coming soon", given that nothing
explained how to prepare a Windows host?

Answering that properly meant asking what a Windows scan actually matched
against. The collector gathered installed programs from the registry and
labelled them with the ecosystem `Windows`. The OSV client queried them under
that name. OSV has no such ecosystem, and says so: HTTP 400, `invalid ecosystem`.
OS-level Windows exposure lives in cumulative KB updates, which nothing mapped,
and NVD was off by default. So a Windows scan couldn't find anything.

That would only have been a wording problem, except for what the client did with
the 400. It caught it — along with every other failure, per query — and returned
no advisories. Chapter 3 had already noticed this client being too accommodating
about batch failures; this was the same generosity one step further down. The
matcher treats a source as unavailable only when the client raises, and the
client never raised. So the scan finished, complete, with zero findings, and
wasn't marked partial.

The same code path meant that **an OSV outage made any Linux host look clean
too.** Pointing the real client at an unreachable address reproduced it in a
few lines: `osv_status=OK`, no findings. It was Chapter 1's bug — the scan that
always found nothing — back again, in the component the whole trust story rests
on, in the release that was about to be published.

The test suite had a test for exactly this, and it passed. It drove the matcher
with a fake client that raised `ConnectError`, and asserted the scan was marked
unavailable, which it was. The test was right about the matcher and said nothing
about the client, and the client was the thing that was broken. It's the same
hole Chapter 1 found: a seam that tests only ever exercise from one side.

The fix was small: raise when any query goes unanswered, and never cache a
failure as a clean result. The tests that matter now drive the real client
through a mocked transport, and before being trusted they were run against the
old client and seen to fail. Windows scans are refused outright, with the
reason, until something can match what they collect; the README stopped
describing Windows as scannable, and the demo stopped showing a Windows host
with findings nobody could have produced.

None of this was found by looking for bugs. It came from taking a small
documentation question seriously enough to follow it into the code.

### Closing thought

Looking back, the worst bugs in this project mostly shared one quality: they
didn't fail, they produced something that looked right. In this chapter alone
that was a clean search for the wrong string, a citation convention covering
half of what it appeared to, a count nobody re-checked, an address that looked
like a placeholder, and a green test watching a seam the real code never
crossed.

What the project has settled on is simple enough to say: where something
matters, make it checkable, and then actually check it — `pytest` for behaviour,
the property tests for the invariants, `check_spec_citations.py` for the spec,
and the hooks for anything that must never leave.

---

## Chapter 12 — Trusting the host, and remembering the last answer (v0.7.x – v0.8.1)

Five releases happened quickly after publication, and they share a shape with
everything before them: each fixed something that had been producing a
confident, wrong answer for months.

0.7.0 put a login in front of an instance that had been open to anyone who could
reach the port. 0.7.2 found that package names were being read from the *left*
of an identifier like `Debian:13:openssl@3.5.1`, which yielded `13:openssl`, so
the generated fix plan asked `apt` to upgrade forty-two packages that do not
exist — and the plan ran, and reported success, because `apt` is quite happy to
be told about nothing. 0.7.3 found that advisories were being matched against a
distribution rather than a distribution *release*, so a fully patched Debian 13
host was "vulnerable" to everything Debian 14 had fixed at a higher version
number. For one package, OSV returned 49 advisories asked one way and 25 asked
the other.

None of those failed. They all produced output that looked like work.

### The check that had to happen before the handshake finished

0.8.0 set out to fix something the security policy had been admitting in writing
for several releases: both SSH paths used paramiko's `AutoAddPolicy`, so every
connection trusted whatever key the host presented, and nothing was ever
remembered. On an untrusted network that is a straightforward interception, and
the credentials go out during the connection being intercepted.

Pinning the key is the easy half. The half worth writing down is *when* the
comparison happens. It has to be after the key exchange, so there is a key to
compare, and before authentication, so a host that fails the comparison never
receives a password or a signature. paramiko does exactly that, which meant the
work was to not get in its way — and the one thing that would have got in the
way was already there. `BadHostKeyException` subclasses `SSHException`, and both
call sites caught `SSHException` and reported `CONNECTION_FAILURE`. Left alone,
the feature would have shipped reporting a possible machine-in-the-middle as a
flaky network, which is the one reading that invites a retry until it works.

So the refusal is caught inside the connect helper and re-raised as something
that is not a connection error at all, and it has its own status. The dashboard
paints it amber rather than red, because red in this project means exploitation
and nothing else, and a changed host key is not an exploit — it is a question
that needs a person.

The tests are where this chapter's lesson actually landed. Everything else in
the suite fakes `paramiko.SSHClient`, and a fake client asserting that no
credential was sent is a fake asserting about itself. The host-key tests run a
real paramiko server on a loopback port, count authentication attempts on the
server side, and assert the count did not move when a key changed. The same
server proved the subtler claim: a host offering both ed25519 and RSA still
matches an RSA pin, because paramiko puts the pinned type first in negotiation.
That is a property of a handshake. There was no way to learn it from a mock.

### "Not assessed" is not zero

The other half of 0.8.0 was scan history: every scan recorded, and each one
diffed against the last so a re-scan can say what a patch cleared.

A diff invites exactly the failure this project keeps meeting. If an advisory
source does not answer, findings vanish from the results — and a finding that
vanishes looks identical to a finding that was fixed. The rule that fell out of
that is one word: a partial scan resolves *nothing*. Its resolved count is not
zero, it is NULL, and NULL travels all the way to the UI as a dash with a reason
attached rather than as a number.

Writing it exposed a second-order version of the same problem that the plan had
not anticipated. A partial scan was going to keep its "nothing resolved" promise
while still rewriting the findings table with the reduced set — so the findings
it could not re-check would disappear from the host anyway, and reappear on the
next complete scan as *new*, with their first-seen dates reset. Two honest-looking
numbers, both wrong, produced by code that obeyed the rule it was given. A
partial scan now keeps what it could not re-assess.

The same care decided the baseline. A machine's first successful run has nothing
to compare against, so it reports neither new nor resolved — which matters most
for the upgrade, where every existing finding would otherwise be announced as
new on the first scan after installing the release.

### The same bug, twice, and the one nobody could see

0.8.1 was the tail, and two of its items are worth recording because of how they
were found.

While wiring the shared pin store, the connection test turned out to dial a
hardcoded port 22 while scans dialled `CVEDECK_SSH_PORT` — so on a fleet with
SSH somewhere else, the pre-flight and the scan reached different ports, and the
"same store" the feature promised covered two different addresses. That was
fixed in 0.8.0. What was not noticed until a documentation audit two days later
was that the WinRM branch of the same function had the identical defect twice
over: a hardcoded port *and* a hardcoded `http://`, while the scanner path
honoured both settings. An instance configured for HTTPS on 5986, exactly as the
security policy instructs, still sent its NTLM exchange over plaintext 5985 from
the pre-flight. The port was hardcoded a second time in the failure message, so
the message named 5985 whatever had actually been dialled.

One fix, two call sites, and only one of them was looked at. The audit that
found it was a plain question — "do the docs need updating?" — which is becoming
a reliable way to find code defects in this project.

The second was invisible by construction. Pins are keyed by address and port,
and a connection test can create one for a host that was never enrolled. That
pin then governs whether a future connection is refused, and there was no page
anywhere that could show it: the machine list only knows about enrolled
machines, and the machine page only shows the pin for the currently configured
port. The only way to remove one was to hand-write a DELETE. Settings now lists
every pin, including the ones with nowhere else to appear, which is the whole
reason that listing exists.

### A test that failed because the machine was busy

0.8.1 also began with a push being refused. The pre-push hook ran the backend
suite, then the frontend suite, and one test failed: the first render in the
end-to-end file, which took 2135ms on a machine that had just spent ninety
seconds running pytest. Testing-library's `findBy*` gives up after one second.

Every other test in that file passed, at the same degraded speed, because only
the first render pays the cold cost. The suite had passed five times in a row
before and after. It would have been easy to re-run the push and move on — and
that is exactly what a flaky gate teaches everyone to do, which is how a gate
stops being a gate.

The fix is one line, and the comment beside it is longer than the line, because
the number needs to justify itself: high enough to survive a loaded machine, and
well below the test timeout, so that a query which will never match still fails
with the rendered DOM printed instead of as a bare timeout. A default of one
second is not a statement about the code. It is a statement about how fast the
machine was when someone chose it.

### Closing thought

Three releases, and the same sentence keeps fitting: the dangerous failures are
the ones that produce a plausible number. A fix plan that runs and changes
nothing. A scan that reports zero because nobody answered. A resolved count of
zero that means "I did not look". A connection test that succeeds over a
transport the scan will never use.

The defence has not changed either, and by now it is a habit rather than a
policy: make the honest answer representable — NULL, a dash, a refusal with its
own status — and then test the claim against the real thing rather than against
a stand-in that agrees with you.

## Chapter 13 — Defaults that answered for us (v0.8.2 – v0.8.3)

0.8.2 was about what leaves the product: the CSV export. Its formula guard is
the obvious security fix, but the one that mattered more was quieter. Blast
radius defaulted to `low` wherever no dependency graph had been built, and the
Dependency Map acted on that — a green "standalone component" card with a
purge command beneath it, recommended on no evidence at all.

### The same bug, one screen over

0.8.3 found it again. The CVE detail dialog had its own copy of the test —
"nobody depends on this" meant an empty list — and the client turns a missing
list into an empty one. So the dialog still said "you can safely remove it"
and offered the purge. Nothing had searched for the other copy, because the fix
had been written as a fix to a screen rather than to a rule.

The export had the same shape in smaller ways. A host never scanned exported
"Counts Complete: yes", because the backend's default for the flag is true and
the export trusted it. A baseline scan compares with nothing, yet every finding
it found exported "New: no". The client read a missing completeness flag as
complete. None of these crashed or looked wrong. Each one was a default that
answered a question nobody had asked.

### The colour that had drifted

The design rule is that red means active exploitation and nothing else,
because the palette is how the dashboard ranks. By 0.8.3, red was on a high
blast radius, the purge button, a dependency warning, a failed connection test
and a close button — and, after a sweep that replaced every emoji with an
icon, a red-circle emoji still led every high-impact row. Impact moved to the
warning colour and escalates by weight instead.

This time the rule got a test: `--exploit` only on exploitation selectors,
never inline, and no pictographs in rendered code. Its first version passed
while checking nothing, because Vitest hands back a stylesheet imported as raw
text as an empty string. The first assertion in the file now proves the
sources were read.

### Closing thought

Twice now, a fix went to the screen where a bug was noticed rather than to
every place the same assumption lived. The cheap defence is to name the rule
and search for it before calling the fix finished; the stronger one is a test
that states the rule instead of the instance.

## Chapter 14 — The scan that resolved everything (v0.8.4)

Two releases had each fixed one place where a missing answer was presentable as
a good one. That is the sort of pattern that deserves a search rather than a
third instance, so this release started with one: every default, every `?? 0`,
every empty list that a screen then described as a finding.

The worst of it was not in the dashboard.

### Four package managers, none of them checked

The Linux collector asks for packages with a chain: `dpkg-query || rpm || apk
|| pacman`. Whichever answers first wins, and if none does, the command exits
non-zero with nothing on stdout. Nothing read that exit status. Nothing read
stderr either.

So a host with a locked dpkg database, or a restricted shell, or an unsupported
distribution, returned an empty string. The parser turned that into zero
packages. The matcher had nothing to query, so it reported that every source
answered. The engine recorded a success with complete counts. And
`save_findings`, seeing a successful scan with no findings, deleted every
finding the previous scan had recorded and reported them all as resolved.

A scan that could not see the host at all produced a green row, a zero, and a
history entry reading "42 resolved". Everything downstream behaved correctly
given its input; the only lie was at the very edge, where an unanswered
question was turned into an empty list.

The fix is one rule stated in one place — an inventory of zero packages from a
host that authenticated is a refusal, not a result — and the collector now
carries the reason with it, which is what made the scan-history column that had
been deferred twice worth building at last.

### The parser that read stderr as software

While proving the refusal, a test fed the collector what a real host actually
prints when `dpkg-query` is missing: `bash: dpkg-query: command not found`. It
came back as a package named `bash:` at version `dpkg-query:`. The whitespace
fallback in the parser was permissive enough to accept any two words, so
advisories had been matched against lines of shell error text.

### The demo could not show the feature

The release ended somewhere unexpected: the demo data. Blast radius is high at
ten dependents, and the seeded graph topped out at three, so the top tier of
the feature the tool argues for had never appeared in a screenshot. The seed
also had no SSH host keys at all, which meant the pinning work of 0.8.0 through
0.8.3 was invisible in the demo that sells it.

A demo is not decoration. It is the only view of the product most people will
ever have, and a state it cannot reach is a state nobody will believe.

### Closing thought

The rule has not changed since Chapter 13 — make the honest answer
representable, then test the claim rather than the instance — but this release
added the second half in earnest. There is now a test that says red is only for
exploitation, a test that says a reflowing table labels its cells, and a test
that says a host which cannot be read is not a host with nothing on it. Each
one replaces a fix to a screen with a rule about the product.

## Chapter 15 — A fact about the scanner (v0.8.5)

0.8.4 ended with a sweep for places where a missing answer was presentable as a
good one, and the sweep had a tail. The largest item in it was not in the
dashboard or the database. It was in the Dockerfile.

Network discovery sends an ICMP echo request before it probes ports. The
container installs `gosu` and `curl`. It has never installed `ping`. So every
probe raised `FileNotFoundError`, and the prober — reasonably, in isolation —
caught it and returned `False`.

Every host on every swept subnet therefore reported "✗ Filtered". Pointing the
released 0.8.4 image at `127.0.0.1`, which answers a ping as reliably as
anything in computing, returns `responds_to_ping: false`.

The second-order effect is worse than the label. A host is kept in the results
if it answered ICMP *or* had an open port among the ones probed. With ICMP
permanently unavailable, a host that answers only a ping is dropped entirely,
and the view then says "No active hosts discovered on 10.0.0.0/24" — a
confident statement about a subnet the scanner could not properly look at.

The fix has two halves, and only having both makes it honest. The image gains
`iputils-ping`, so the question is actually asked. And the probe becomes
three-valued, so that where the question *cannot* be asked — no binary, no
permission to open the socket — the answer is "not checked" rather than a
verdict about the host. A timeout stays a real "no", because that is the host
declining to answer.

### The same bug, told by its shape

Once stated that way, the rest of the release was easy to find, because it is
all the same sentence:

- A sweep that could not probe an address counted it as nothing there.
- A finding with no package name reported "no fix is published", which is a
  statement about a vendor nobody asked.
- Selecting a host showed the previous host's findings under the new host's
  name until the request came back, and indefinitely if it failed.

None of these crash. Every one of them answers a question that was never put.

### Closing thought

The recurring lesson of the last four releases is not "check for nulls". It is
that the boundary between what the system measured and what it merely defaulted
to is the most valuable line in the code, and it is invisible unless something
in the design keeps drawing it: a three-valued field, a status of its own, a
count that travels with the result, a test that states the rule.

A scanner that cannot ping is not looking at a network of filtered hosts. It is
not looking.

---

## Chapter 16 — The number nobody published (v0.8.6)

Four releases had been spent on one question: where does this system state
something it does not know? Chapter 15 ended by saying the boundary between
what was measured and what was defaulted is the most valuable line in the code.

The line had been crossed, for the entire life of the project, on the single
field the whole product ranks by.

`_parse_cvss_score` in the OSV client ended like this:

```python
    # 3. Fallback default
    return 5.0
```

An advisory that published no severity information became a CVSS score of 5.0.
`derive_severity(5.0)` is Medium. From that point on, nothing in the system
could tell it apart from an advisory OSV had genuinely scored 5.0 — not the
API, not the dashboard, not the CSV export a user hands to their manager. The
comment called it a fallback default. It was a fabricated measurement, sitting
in the column every sort, filter, count and triage card reads.

There were three other ways to reach it. A vector that failed to parse returned
5.0. A vector whose prefix was not `CVSS:3.` returned 5.0 — which meant every
advisory published with a CVSS v4.0 vector and no v3 fallback, a share that
grows every month. And any arithmetic that raised returned 5.0.

A quieter one sat just above it. For feeds that publish a severity *word*
instead of a vector, the parser mapped `HIGH` to 8.0, `CRITICAL` to 9.5,
`MODERATE` to 5.5, `LOW` to 2.5. That looks more defensible, and it is worse in
an interesting way: the band was real — a human at a distribution security team
had decided it — and the number was pure invention. The fabrication was
*attached to a true fact*, which is the best possible camouflage.

### The fix was a modelling change, not a null check

The instinct is to make the score nullable and move on. That gets the
representation right and the meaning wrong, because it treats the score as the
primary fact and the band as derived from it. The data says otherwise. A feed
can publish a vector with no word, a word with no vector, or neither. Those are
three real shapes, and only the first fits "severity is a function of score".

So severity and score became independent. A band is recorded whenever a feed
published one, a score whenever a feed published one, and a finding with
neither is `Unscored` — a new Severity_Level that is explicitly *not* a fifth
band of the CVSS range, but the absence of one.

Then the question that decides whether any of this was worth doing: where does
an unscored finding rank? Last is the tempting answer, and it is the same
mistake in a new costume. An advisory nobody has rated could be a 10.0. Ranking
it below every Low tells the reader it is the least of their problems, which is
a claim about a measurement that does not exist. It ranks below Critical and
above High, in a neutral slate that is off the amber severity ramp entirely,
because the ramp is a statement of severity and this is the absence of one.

### The v4.0 detour

Leaving v4-only advisories as unscored would have been honest and useless, so
the release also grew a CVSS v4.0 engine. v4 base scoring is not a formula: the
vector is reduced to a six-digit MacroVector, the MacroVector's score is read
from a 270-entry table, and the result is interpolated down by how far the
vector sits from the most severe one its MacroVector can contain.

The whole point of this release is not substituting plausible numbers for real
ones, so transcribing that table from memory was not an option. The FIRST
reference calculator was ported directly, and then — rather than checking a
handful of hand-picked vectors — 5,455 generated vectors were scored by both
the JavaScript original and the Python port and diffed.

179 disagreed. Every one was exactly 0.1 low.

JavaScript's `Math.round` rounds halves up. Python's `round` rounds halves to
even: `round(42.5)` is 42, not 43. A tie-break, in the last step, on one value
in thirty. A dozen spot-checks would have passed; the release would have
shipped CveDeck quietly disagreeing with every other CVSS implementation on
earth about a published number — while fixing a bug about fabricated numbers.

### Two the compiler found, and one it could not

Making `cvss_score` nullable and `unscored` a *required* field turned the type
checkers into a search. `tsc` named every one of seventeen frontend sites,
including `row.cvssScore.toFixed(1)`, which would have thrown and blanked the
scan-history panel. Pydantic named a third `SeverityCounts` construction site
that a survey of the codebase had missed.

The one nothing found was the ordering. Findings were ordered by
`cvss_score DESC`, and SQLite and PostgreSQL disagree about where a null goes
in a descending sort — SQLite sorts NULL lowest so DESC trails it, PostgreSQL
defaults to NULLS FIRST. Both are supported. The same fleet would have been
triaged in two different orders depending on which database it was in, and no
test run against one of them could ever show it.

The replacement ranked by severity with a SQL `CASE`, and the first version of
it did nothing at all. SQLAlchemy's `Enum` persists a member's *name*, so the
column holds `CRITICAL`; passing the enum members to `case()` binds their
*values*, `critical`. No `WHEN` matched, every row took the `ELSE`, and the
query returned a perfectly plausible order — produced entirely by the
tiebreakers underneath a clause that had silently become a no-op. It was caught
only because the new ordering test asserted the *specific* expected sequence
rather than "is sorted". There is now a test asserting the ranks actually
discriminate.

The same shape of bug turned out to be sitting in the 0.8.4 migration, which
had added a ScanStatus value to the PostgreSQL enum type in lower case. Every
attempt to record a host whose inventory could not be read had been failing on
PostgreSQL ever since. SQLite stores those columns as plain text, which is why
nobody saw it.

### Closing thought

The previous four chapters were about absent answers being presented as good
ones. This one is about an absent answer being given a *number* — and a number
is the most credible lie a system can tell, because everything downstream is
built to trust it. Nulls get checked. Statuses get rendered. A float in a
column called `cvss_score` gets sorted, filtered, counted, exported, and
believed.

The comment above it said "safe default". Nothing that a person will act on
without being able to tell it from a measurement is a safe default.

---

## Chapter 17 — Correct on one distro (v0.8.7)

The blast radius is the feature CveDeck is arguably built around: before you
remove a package to close a CVE, it tells you how much of the host depends on it.
It is not a stub. It has a dedicated test file, a shared vocabulary module, a
careful three-valued "not assessed" state, and five separate commits hardening
it — `stop scoring an unmeasured blast radius as low`, `an uncomputed blast
radius is not a low one`, `one impact vocabulary, and numbering that cannot
skip`. Every one of those was a real fix.

All five were fixes to how the *answer was presented*. Nobody had checked the
input.

### Three bugs, one fixture

The dependency data comes from one shell command with four arms, one per package
manager. Running it in a container took about a minute each and produced this:

- **rpm.** The arm asked for `%{REQUIRES}`. In rpm's format language a bare array
  tag expands to its **first element**, not the list; you need `[%{REQUIRENAME},]`
  to iterate. So every RPM host reported exactly one dependency per package. For
  `bash` that one dependency was `/usr/bin/sh` — a file path, not a package. On a
  stock Rocky 9 container the graph had 16 resolvable edges where there are 120.
  The blast radius was computed, displayed, and 87% absent.

- **apk.** The arm ran `apk info -v`, which prints name and version. No
  dependency column exists, so Alpine hosts always reported "not assessed" — the
  honest fallback doing its job, concealing that the input had never been
  collected.

- **pacman.** This one never ran at all. The four arms were chained with `||`,
  but `|` binds tighter than `||`, so the third arm was the *pipeline*
  `apk info -v | sed ...`, and a pipeline's exit status is its last command's.
  On a host without `apk`, `sed` read empty stdin and exited **0**. The pipeline
  "succeeded". `pacman` was unreachable. Arch hosts collected an empty inventory
  and were refused as un-inventoriable — correctly, for entirely the wrong
  reason.

The obvious fix for the third — wrap the pipeline in braces — does not work, and
took thirty seconds to disprove in a shell: `sed` still exits 0. Only not
depending on a pipeline's exit status does.

And a fourth, in the parser rather than the command. The filter meant to drop
rpm's internal `rpmlib(...)` and `config(...)` requirements read:

```python
pkg_name = item.split("(")[0].strip().split(":")[0].strip()
if pkg_name and not pkg_name.startswith("rpmlib("):
```

The name has already had everything from `(` onwards removed, so it can never
start with `rpmlib(`. The filter had been dead code since it was written. Every
RPM host carried fictional dependencies named `rpmlib` and `config`; applied to
apk's `so:libc.musl-x86_64.so.1`, the same line would have produced a package
called `so` that almost everything depends on — inflating, rather than
deflating, every blast radius on the host.

Why did none of this surface? There is one fixture per distro in the collector
tests, and the RPM one is three lines with **no dependency column at all**. The
tests covered Debian's dependency parsing thoroughly and asserted nothing about
anyone else's. A feature can be live, tested, iterated on across five commits,
and wrong everywhere except the distro the fixtures happened to cover.

### The fix that lost 24 edges

Filtering rpm's noise looks like it has an obvious rule: drop anything with
parentheses. `rpmlib(FileDigests)`, `config(bash)`, `libc.so.6()(64bit)`,
`rtld(GNU_HASH)` — all noise, all parenthesised.

Measuring it against the real container output showed the edge count *dropping*,
from 120 to 96. rpm writes an architecture-qualified package dependency the same
way: `rpm-libs(x86-64)`. And a versioned virtual provide: `rocky-repos(9)`. Both
are real installed packages. The tidy rule quietly deleted 24 genuine
dependencies to remove noise that was never counted in the first place — the
`rpmlib` entries resolve to no installed package, so they only ever polluted the
displayed list.

The correct rule is the inverse: drop by capability namespace and soname, keep
the base name otherwise. It is less elegant and it is right, and the only reason
the elegant version was caught is that the before/after numbers were measured on
real data rather than assumed.

### The checker that exempted itself

While adding the spec criteria for all this, the citation checker — which
enforces that every acceptance criterion is cited somewhere in the code —
flagged a forward reference. Investigating why it had never complained about
anything else turned up something better.

The script scans every `.py` in the repository, including itself. The comment
above its citation regex reads:

```python
# A whole citation group: "Req 4.1, 4.3, 5.1", "Req 5.2-5.4", "Req 2", "Req 10".
```

A dotless `Req N` is parsed as whole-requirement coverage, which short-circuits
the per-criterion check. Its own documentation therefore exempted Requirements 2
and 10 from the half of the check that matters, and a bare `Req 7)` in a
docstring exempted a third. Counting the rest: seven of eighteen requirements
were exempt.

The measurement first, before the fix: were criteria hiding behind those
wildcards? All 137 were explicitly cited anyway. The hole had masked nothing, so
closing it cost nothing — which is the only reason it got closed in a patch
release rather than becoming its own project.

Then, having added a criterion for the periodic feed refresh and cited it as
`Req 13.5`, the checker passed it happily. Requirement 13 is *fleet-scale
operation*; 13.5 is about naming active filters on an empty list. The citation
was structurally valid and semantically nonsense, and no tool will ever catch
that. It moved to a new criterion under "Trustworthy scan reporting", where a
silently ageing exploitation catalogue belongs.

### Closing thought

The previous six chapters were about output: a number presented as measured, an
absence presented as an answer, a default presented as a finding. This one is
about input, and it is the more uncomfortable failure, because every visible
surface was already correct. The "not assessed" fallback worked. The three-valued
state worked. The vocabulary was consistent. The tests passed.

A careful presentation layer over data nobody verified produces something worse
than an obvious bug: a confident, well-designed, internally consistent report of
a graph that was 87% missing. The fix was not cleverness, it was running
`docker run --rm rockylinux:9 rpm -qa --qf ...` and reading what came back.

---

## Chapter 18 — The refresh that changed nothing (v0.8.8)

The previous chapter ended with the feeds learning to refresh themselves. A
container that had been down a week now caught up within a minute of booting,
and kept a current KEV catalogue without an operator's cron. The reasoning was
sound: a missing cron was indistinguishable from good news, so the application
took the job.

Then it put the catalogue on a shelf.

Enrichment ran in exactly one place — `FindingEnricher.enrich`, called on
findings on their way into the database at the end of a scan. Nothing re-read
the cache afterwards. So the 03:00 refresh downloaded CISA's catalogue, wrote it
to the local tables, recorded a successful refresh, and changed nothing on any
screen. A CVE added to KEV overnight sat in the cache, correctly downloaded,
while the finding for it on host `web-01` went on reading *not exploited* until
somebody re-scanned that host by hand.

On a fleet that gets re-scanned daily this would be a one-day lag. There is no
such fleet, because scheduled scanning does not exist: every scan is somebody
clicking a button. The lag was therefore unbounded.

### The shape of the mistake

What makes this worth a chapter is not the bug. It is that the feature shipped,
was tested, was documented, and was *correct* — and still did not do the thing
it existed to do.

`DEPLOYMENT.md` even said so, in the Known limitations list, in the release that
added the refresh:

> **Enrichment applies at scan time, not retroactively.** Refreshing the feeds
> updates the cache; findings pick up the new signals on their next scan.

That sentence had been true and unremarkable since enrichment was built. What
changed in 0.8.7 was the sentence two bullets above it, which now promised
automatic freshness. Nobody read the two together. A limitation that is accurate
in isolation can become the hole in the feature shipped next to it, and nothing
in the process catches that, because every individual statement passes review.

### Getting the write path right

The fix is small — re-read the cache onto stored rows — and the only interesting
part is how much it is allowed to write.

`enrich` runs over one scan's findings. `reapply_to_stored` runs over **every
finding in the deployment, after every refresh.** That is a different risk. The
invariant the whole project rests on says an absent answer must never be
presentable as a good one; here, a feed that failed to download could have
rewritten the entire fleet's exploitation flags from `true` to `false` in a
single pass. The blast radius of a mistake in this function is the database.

So it reuses the same guard, deliberately, rather than growing its own: only a
*usable* feed is applied, where usable means it refreshed successfully and
returned a non-empty catalogue. An unusable one is not applied at all, and its
stored fields are left exactly as they are.

Writing the test for that produced the chapter's real lesson. The obvious test
was "the KEV download fails, assert nothing is cleared". It passed immediately —
and it passed for the wrong reason. `record_feed_refresh` advances
`last_refreshed_at` and `record_count` only on success, precisely so that a
transient outage keeps serving yesterday's answer. A failed refresh therefore
leaves the feed *usable*, by design. The test asserted a guard it never reached.

Trying to force the issue by emptying the cache while leaving the health record
claiming 1,687 entries made it worse: that state cannot occur, and the test then
failed against correct code. The honest version models a database carried onto
an instance whose feeds have never been fetched — a restored backup, a first
boot against existing data — where the catalogue genuinely is absent and the
findings still carry what the last good scan learned.

Both versions of the test were then run against a deliberately broken copy of
the function, with the health check removed, to confirm they actually fail when
the guard is gone. The first one did not, before the rewrite. A test that cannot
fail is not evidence.

### The safeguard that would have eaten its own demonstration

The last piece was found by asking where a fleet-wide write would land that
nobody would think to look.

Demo mode seeds a fictional thirteen-host fleet, and among the hosts it seeds are
findings whose exploitation status was **never checked** — `kev_listed` left
`NULL`, rendered as a muted *unknown*. They are there on purpose. They are how a
visitor sees, in thirty seconds, the distinction the entire tool is built on:
*we don't know* is not *you're fine*.

The periodic refresher did not check `CVEDECK_DEMO_MODE`. Scanning, discovery
and connection tests all refuse in demo mode; the refresher had simply never
needed to care, because until now a refresh touched nothing but the cache. With
the reapply in place, the first boot of any demo container would have downloaded
the real KEV catalogue and enriched those findings into honest `true`/`false`
answers — quietly deleting the illustration of the invariant, in the one place
the project shows it to strangers.

It would not have looked like a bug. The demo would have kept working. The
screenshots would have kept matching. There would just no longer have been an
unknown finding anywhere in it.

The refresher is now off in demo mode, which also made the README true again —
it had been telling readers the feeds start empty for two releases after they
stopped doing so.

### Closing thought

Chapter 17 ended on the difference between a careful presentation layer and
verified input. This one is about a third thing: a feature that is individually
correct at every point and still inert, because the step that would have made it
matter was documented as a limitation somewhere else and never reconciled.

The automation was real. The download happened. The cache was fresh. And for
one release, the only thing that ever read it was a scan that nobody had run.

---

## Chapter 19 — The other door (v0.8.9)

The previous chapter ends well. It describes noticing, before shipping, that a
fleet-wide reapply would enrich the demo's deliberately unchecked findings and
delete the one place the project demonstrates its central distinction to
strangers. It calls that "the safeguard that would have eaten its own
demonstration". The fix went in, the test went in, the chapter was written.

The safeguard covered the periodic refresher. There were three ways to trigger a
refresh.

### What was actually protected

`POST /api/feeds/refresh` had no demo guard. Neither did the button that calls
it. The README instructed demo visitors to press that button. And demo mode
serves the route without a login, because a demo is meant to be clicked around
by strangers.

So the sequence the documentation recommended, to an anonymous visitor, was:
press this, and permanently replace the fixture with live data. All 46 unknown
findings became definite answers. The authored KEV flags and EPSS scores behind
the ranking — the ones chosen so the screenshots show what they show — were
overwritten with whatever CISA and FIRST said that morning. Nothing re-seeds a
fleet that is no longer empty, so it did not come back.

0.8.8's own commit message says it plainly, and it reads differently now:

> Pressing "Refresh intel" still works, which is the demo's own intended
> sequence.

That sentence is the bug. It was written as a reassurance.

### Why it was invisible

Two reasons, and neither is carelessness.

The first is that the fix was reasoned about in terms of the code that had just
been written. The reapply had been added to the periodic task, so the question
asked was "does the periodic task run in demo mode?" — rather than "what can
reach this fixture?" One is a question about a code path, the other about the
thing being protected. Only the second finds three answers.

The second is worse, and is a lesson about documentation rather than code. The
function that decides whether a demo needs a login read:

```python
def login_required() -> bool:
    """...
    Demo mode is a public, read-mostly showcase with its dangerous routes
    already refused, so it stays open.
    """
```

"Already refused" was true when it was written. It was load-bearing — it is the
justification for serving a public instance without authentication — and it was
never rechecked, because a docstring asserting a safety property reads like
evidence of one. It is the same failure as Chapter 18's, where a limitation that
was accurate in isolation became the hole in the feature shipped beside it. Here
a reassurance that was accurate in isolation became the reason nobody looked.

Both sentences have been rewritten to say what is actually enforced and where,
and the demo-mode test module now explains that the intel refresh is refused for
a *different* reason from the others: it reaches the network with no
user-supplied address at all, so the question "does this route take a hostname?"
— which is how the other four were found — was the wrong one to ask of it.

### Closing three doors, and removing the need for any

The route is refused. The service skips the reapply in demo mode however it was
triggered, which is the one that also covers `cvedeck-admin refresh-feeds`,
since a route dependency means nothing to a CLI run inside the container. The
dashboard offers no button rather than one that fails.

That is defence in depth in a release whose entire subject is having relied on a
single layer. But the better half of the fix was to remove the reason anyone
would press the button. The demo now ships a fictional KEV catalogue and EPSS
score set of its own, derived from the same list that authors its findings so
the two cannot disagree. It was pressing *Refresh intel* that made the demo look
right, because the dashboard gates the display of exploitation on feed health;
with its own cache the demo is right on first paint and never needs the network.

### The unrelated thing found on the way

Reading the refresh path closely for the first time since it was written turned
up something with no bearing on the demo. Both feeds publish daily and are
downloaded whole. Every refresh deleted and re-inserted the entire catalogue —
about 270,000 rows for EPSS — and then re-read it onto every stored finding.
Every day. Whether or not a single record had changed, which most days none had.

The fix is a digest, and the only interesting decision is what to hash. The
obvious answer, the response body, is wrong: CISA's KEV JSON carries a catalogue
version and a release date that move every time it is published, so a payload
digest would almost never match and the check would never fire. What matters is
whether anything the deployment *stores* has changed, so the digest is taken
over the normalized records — and EPSS's `scored_at` is excluded, because it is
stamped at write time rather than carried by the feed, and including it would
make every refresh differ from the last.

### Closing thought

The uncomfortable part is not that a door was left open. It is that the release
which left it open was the one that went looking for exactly this, found one
instance, fixed it, wrote it up at length, and stopped. Finding a class of
problem and then fixing a single member of it feels, from the inside, exactly
like finding and fixing the problem.

---

## Chapter 20 — A guard behind the thing it guards (v0.8.10)

Chapter 19 ended on the observation that fixing one member of a class and then
stopping feels, from the inside, exactly like fixing the class. It turns out
0.8.9 did that twice: once in the way it had just written about, and once in
the fix itself.

### The guard was in the wrong place

0.8.9's release notes say the demo "never touches the network", and that the
refusal lives in the service "regardless of how it was triggered (which is what
also covers `cvedeck-admin refresh-feeds`, run inside the container where no
HTTP guard applies)". That sentence is the right idea, written down correctly,
and describing code that did not do it. The function read:

```python
outcomes = build_feed_refresh_service(repository).refresh_all()
if demo_mode():
    return outcomes, 0
```

`refresh_all()` is the half that downloads both feeds and deletes and
re-inserts both catalogues. Only the reapply came after the check. So the demo
still fetched several megabytes from CISA and FIRST, still replaced its own
fictional KEV catalogue and EPSS set with the real ones, and then declined to
push the result onto the stored findings — which is the smallest of the three
things it should have declined to do. Re-seeding is guarded on an empty fleet,
so the fixture it overwrote was not coming back.

The check is now the first statement in the function. That is the whole fix, and
it is two lines moved.

What makes it worth a chapter is that the test which should have caught it could
not have. `refresh_feeds_and_reapply` returned `([], 0)` under demo mode before
and after — truthfully, both times. A test asserting on the return value passes
against both. The only test that can tell them apart is one that refuses to be
called:

```python
class _ExplodingSource:
    def fetch(self):
        raise AssertionError("demo mode reached for a feed")
```

Running the new tests against the old code prints the assertion twice, once per
feed. There had been no test of demo mode in the enrichment suite at all — the
refusal was covered at the HTTP layer and for the scheduler, which are the two
paths that were already closed. The uncovered path was the one the release notes
singled out by name.

### A digest with nothing behind it

The second thing 0.8.9 introduced was the digest short-circuit, and it came with
a guard of its own, described in its docstring as protecting "a database whose
catalogue was cleared out from under the refresh row". The guard read
`row.record_count <= 0`.

`record_count` is written by `record_feed_refresh` — the same statement that
writes the digest. It reports what the last refresh believed it wrote. It agrees
with the digest by construction, whatever the catalogue actually contains, so it
cannot witness the thing it was there to witness. Empty the `kev_entries` table
without touching `feed_refreshes` and the next refresh matches the digest,
reports `unchanged`, rewrites nothing, and reads as usable — after which every
stored finding is recorded as **not exploited**, on the authority of a catalogue
with no rows in it. The enrichment invariant, inverted, by the feature written
to make refreshes cheaper.

The existing test passed because it reset `record_count` to zero by hand, which
is to say it tested the guard against the one input the guard could see. It now
empties the catalogue and leaves the refresh row exactly as it was, which is the
shape the real failure takes. It fails against the old code.

### The headline disagreed with the table

The third thing is older than either, and was found by reading the host page
rather than the diff.

The drill-down decides between "N actively exploited", "None actively
exploited", and "Exploitation unknown". The unknown state existed, was correct,
and was reached by asking whether *any* finding on the host had been checked:

```ts
const anyChecked = findings.some(f => f.kevListed === true || f.kevListed === false);
return anyChecked ? "clear" : "unknown";
```

One checked finding is enough. A host with one answered question and forty
unanswered ones printed **None actively exploited**, under a tooltip saying no
findings on this host appear in CISA's catalogue — directly above a table
rendering those forty as `— unknown`, correctly, because the per-row classifier
had the rule right all along.

The two were never reconciled because they were written at different times and
neither is obviously the same question. But a summary *is* the rows, and the
summary is the part that gets read: nobody opens a host page and audits
forty-one rows to find out whether the sentence at the top was entitled to its
confidence. A clear is now only ever printed when every finding was checked, a
partially-checked host says how far it got, and both live in one helper beside
the per-row classifier so the next person changing one has the other in front of
them.

### What these have in common

All three are the same shape, and it is not carelessness. Each is a correct rule
applied at a point where it cannot see what it needs to see: a guard after the
side effect, a check against a column that agrees with whatever it is checking,
a summary computed from a weaker question than the one it answers. Each reads
correctly in isolation. Each has a docstring or a release note stating the
strong version of the property while the code implements the weak one — and the
prose is what everyone subsequently trusted, including the people who wrote it.

The practical lesson is narrow enough to act on: when a guard and the thing it
guards are in the same function, the only interesting question is which comes
first, and the test has to be one that fails if the guarded thing runs at all.
Asserting on the result is asserting on the part that was already right.

### Elsewhere

The CVE detail dialog gained the exploitation signals its own header comment has
claimed since the day it was extracted. It rendered neither KEV nor EPSS: tap
*Inspect* on a KEV-listed finding and the signal the entire ranking is built on
vanished, at the one moment a person is deciding what to do about that CVE. The
comment was accurate about the intent and nobody re-read the file.

And the push hooks now check who a commit says wrote it. The author check
accepted any address matching `@users.noreply.github.com` or `noreply@` — which
is to say it accepted another account's noreply, and a vendor's, and would have
waved through most of what a misconfigured tool actually produces. It matches
the one identity exactly now, name and address, and refuses a `Co-Authored-By:`
line in any commit message being pushed. Nothing had ever looked at commit
messages, which is precisely where such a line lands. Same shape as the rest of
the release: a check positioned where it could not see the thing it was written
to catch.

---

## Chapter 21 — Guards that picked their own subjects (v0.8.11)

Chapter 20 said the practical lesson was narrow: when a guard and the thing it
guards live in the same function, the only interesting question is which comes
first. The obvious next move was to ask that question of the guards themselves,
and it turned out to be the more productive one.

### A check that examined only the compliant

The design-language suite has a rule that every table cell carries a
`data-label`, because at phone width `.table-container` hides the header row and
prints `attr(data-label)` in its place. An unlabelled cell becomes a value under
no heading. The rule is right. Its first line was:

```ts
if (!text.includes("table-container")) continue;
```

Which is to say: examine a table only if it is already in the card system. A
table left out of the card system — the thing the rule exists to prevent — was
out of scope for the rule, by construction. The check and the defect could not
occupy the same file.

Re-pointing it at `<table` found three tables, not the one the review had
spotted: the discovery sweep's, and both of the Settings page's. All three
carried complete, correct `data-label` attributes. Somebody had written them
carefully. Nothing had ever read them, because none of the three sat inside the
container that does the reading, and the guard that would have said so was
skipping exactly those files.

Two lessons, and the second is the useful one. A guard that selects its subjects
by a property of compliant subjects tests nothing. And the labels being *right*
in all three places is the tell: the convention was understood, the work was
done, and the wiring was missing — which is the failure mode a guard is for.

The emoji rule in the same file had a quieter version of the same shape. It
scanned the components; it did not scan `index.css`. A stylesheet is the one
file that can put a pictograph on screen through `content:`, bypassing the
palette entirely — which is the reason given in the header comment of the very
file that wasn't scanning it. There were no offenders. The hole was closed while
it was still empty, which is the only comfortable time to do it.

### The claim moved up a level

0.8.10 fixed the host page's summary, which had been reporting "None actively
exploited" for a host where one finding of forty-one had been checked. Its
release notes described the fleet view as "already strict and needs no change".

The fleet view is strict about the *feed*. Its Exploited column asked whether
any feed was usable fleet-wide, and if so printed the host's KEV count — so a
host holding unchecked findings got a confident `0`, exactly the claim the host
page had just stopped making, one screen up. Feed health cannot answer the
question that column asks: a host re-scanned while a feed was down carries
unchecked findings no matter how healthy the feed looks by the time you load the
page.

It is a little uncomfortable that the previous release's notes vouched for this
view while fixing its twin. The check that finally caught it was not cleverness;
it was seeding a demo host in the state 0.8.10 had introduced and looking at the
fleet table.

### The fixture could not show the new state

Which was itself the finding. 0.8.10 added a fourth presentation — partially
checked, none exploited — and the demo fleet could not produce one. Every seeded
host either had confirmed exploited findings or had never been checked at all,
so the state the release existed to introduce appeared nowhere a visitor could
see it, and Requirement 15.6 — the seeded findings exercise every state of
exploitation knowledge — was being met per row and not per host.

The fix had to be a story rather than a flag, because the demo is an argument
and a contrived fixture is a weak one. `cache-01.lan` is now a host scanned
again while the KEV feed was unusable: the findings it already had are enriched,
and the ones that scan added were never checked. Those added findings happen to
be the four the catalogue lists as exploited. So every number that can honestly
be computed about that host reads zero, and the host really does carry four
actively exploited findings. That is the case worth being able to see, and until
0.8.10 both screens would have called it clean.

### A comparator that was right by specification accident

Found by mutation rather than by reading. Changing `?? Infinity` to `?? 0` in
`compareBySeverity` left all 412 frontend tests green, which is the sort of
result worth stopping on.

Two things came out of it. The ordering rule the expression implements — a
finding whose advisory published a band but no number leads its band, rather
than falling to the bottom of a list sorted by a number it doesn't have — is
specified in Requirement 10.11 and had no test whatsoever. And the expression
returned `NaN` for any two findings that both lack a score, which is every pair
in the Unscored band. It behaved correctly only because `Array.prototype.sort`
coerces a NaN comparison to zero, which happens to be the right answer. The
docstring immediately above it warned against producing a NaN.

"Correct because the specification rounds our mistake in our favour" is not a
property to rest a ranking on. Both cases are explicit now, and both are pinned.

### And a group that split a set

Dependabot had a React 19 pull request failing CI at `npm ci`, which reads at a
glance like React 19 being hard. It was not: the runtime group covered minor and
patch only, so a major arrived ungrouped and moved `react` and `@types/react`
while leaving `react-dom` and `@types/react-dom` behind. `@types/react-dom@18`
peer-requires `@types/react@^18`, so the lockfile was unsatisfiable.

The same shape once more, in configuration rather than code: a rule that grouped
things which change together, scoped so that it stopped applying in precisely
the case where the grouping matters most.

---

## Chapter 22 — The guard that guarded the guards (v0.8.12)

Three releases in a row have been about checks positioned where they cannot see
what they were written to catch. This one started from a question about a file
on GitHub — *why is `.githooks/pre-push` published at all?* — and it turned out
to have two answers, one editorial and one considerably worse.

### The editorial answer

The hooks have been published since 0.6.0, deliberately. `CONTRIBUTING.md`,
`AGENTS.md` §6 and the pull-request template all tell contributors to enable
them, and the 0.6.0 changelog presents them as a feature. Nothing secret is in
them: the denylist is untracked, and the one email is the GitHub noreply that
appears in the author field of every public commit anyway.

But more than half of `pre-push` had nothing to do with the code. It described a
private three-folder workflow — a staging repository that must never publish, a
clean room that receives only snapshots, the `cvedeck.role` config that tells
them apart, the `CVEDECK_SYNC=1` bypass — none of which does anything in anyone
else's clone. `HANDOVER.md` gives the reason `sync-public.ps1` is kept local:
"names local paths and has nothing to offer a public reader." That applies here
word for word. It simply had never been separated, and for ten releases nobody
read the file closely enough to notice, including the person who edited it two
releases ago.

The split follows a pattern the repository already had. `local-denylist` is
untracked and sourced when present, on the principle that a tracked file naming
the hosts that must never be published would publish them. `local-policy.sh` is
the same idea applied to policy rather than patterns: the tracked hooks define
each seam as a no-op, source the overlay if it exists, and are complete without
it. A contributor gets secret scanning and stops there.

### The worse answer

Testing the split meant testing the halves, and the first test of the published
half was the one the hook exists for: commit a private key, delete it in the
next commit, push both.

It passed. The push went through.

The scan was `git diff "$BASE" "$LOCAL_SHA"` — a two-dot diff, which compares
two *trees*. A file added in one commit and removed in the next nets out to
nothing, so it was never in the diff and never examined. The comment three lines
above read:

> Paths touched anywhere in the range, plus every path in the tree being
> published. The first catches a secret added then deleted

It did not. Nor did `AGENTS.md` §6, which says "history included", nor
`docs/SCANNING_PROVENANCE_AND_METHODOLOGY.md`, which says "a secret removed in a
later commit still leaks". Three documents describing the correct behaviour,
around code that had never implemented it, since 0.6.0.

Running the same test against the pre-split hook confirmed it was not something
the split introduced. It had always been there, in the project's single most
important guard, in the specific scenario that guard was written to cover.

The fix is to scan commits rather than trees — `git log --name-only` and
`git log -p` across the range, so each commit is examined on its own and a
secret is caught by having been committed rather than by surviving to the tip.
The first-push case needed the same care the identity check learned in 0.8.10:
the base is the empty *tree*, not a commit, and `git log <tree>..<sha>` is an
error that reads as "nothing found" if its stderr is discarded.

### What the three releases have in common, now that there are four

Each time, prose was the load-bearing part. A docstring, a release note, a
contributing guide: each stated the strong version of a property, everyone
subsequently trusted the prose, and nobody re-derived it from the code. The
0.8.10 demo guard, the 0.8.11 table guard, and now this.

What is different here is that the documentation was not wrong. `AGENTS.md` and
the methodology document both described exactly the right behaviour, in detail,
with the reasoning. They were a specification nobody had tested against. The
lesson from 0.8.10 — that the test has to be one which fails if the guarded
thing runs at all — applies just as well to a guard as to a fix: the only test
worth having is the one that commits the secret and tries to push it.

### And the docs that were wrong

`CONTRIBUTING.md` told contributors the hooks "refuse to push a branch whose
tests are red or whose version strings disagree". Both lived behind the
public-remote check, so a contributor's clone had neither — the file promised a
gate that only ever ran for one person. It now says what the hooks do, points at
CI for the suites, and says where the release checks went, so that a reader who
looks for them does not conclude their clone is broken.

## Chapter 23 — The doors around the lock (v0.8.13)

This release was asked for as a release with nothing new in it: harden what is
already there. So it began with a review rather than a feature list — three
passes over the codebase, one each for the web surface, the scanner's reach into
other machines, and the container and supply chain — and every finding was read
against the code before it went into the plan.

The headline result was a pleasant one. The lock itself held. Passwords are
scrypt with a dummy hash for unknown users, sessions and tokens are stored as
hashes, the cookie is `HttpOnly` and `SameSite=Strict` with an Origin check
behind it, nothing is interpolated into a remote command, and target credentials
are never written anywhere. What did not hold was everything *around* the lock.

### The demo, a third time

Demo mode needs no login, which is safe exactly as long as nothing a visitor
sends can change anything. 0.8.8 protected the seeded fleet from the periodic
refresh; 0.8.9 found the HTTP route to the same thing; 0.8.10 found the CLI.
This time it was four more routes with no guard at all — remediation add and
update, the sync, and discovery enroll. Enroll is an upsert, and it overwrote an
existing machine's hostname, platform and scan status. One anonymous request
could rewrite the demo for every visitor after it.

The lesson of 0.8.9 was "ask what can reach the thing being protected". This
release applied it one level up: the question is not which routes are dangerous
but whether guarding route by route can ever be complete, and three misses in
three releases answer it. The refusal now sits on the routers, attached the same
way the login gate is, and a test walks every route with an empty body. It fails
against a copy with the guard removed, and the four routes that were open are
named in it so it cannot pass by walking nothing.

### What a scanned host is allowed to say

The scanner's threat model has always said that a scanned host is not trusted.
The code agreed about commands — nothing from a host is ever placed in one — and
disagreed about output. `stdout.read()` ran to EOF with no size limit, and the
45-second timeout applied per read, so a host that sent a byte every 44 seconds
held a scan open for ever.

Bounding it had one trap, and it is the same trap as 0.8.4. A truncated
inventory parses perfectly well; it is just smaller, and every finding on a
package past the cut would be reported resolved. So a bound that is hit is a
failed scan with a reason, never a short answer. The deadline had a second,
smaller trap: paramiko's `read(n)` blocks until `n` bytes arrive, so a check of
the clock between reads is never reached by the host it is meant to stop. The
deadline closes the channel from a timer instead.

The same review found the other direction. The dashboard hands the operator
upgrade and purge commands to paste into a root shell, and put the package name
in them unquoted — a name that comes off the host, from a parser that splits on
the last `@`, so even a crafted version string could land inside it. The
quoting follows `shlex.quote`, so an ordinary name reads exactly as before, and
the property test reads each command back with a strict shell word splitter
rather than checking for a list of dangerous characters. Writing that test found
two more routes out of the fix script: host text in `#` comment lines, which a
newline ends, and a quoted newline, which a shell reads as one word and a person
pasting reads as two commands.

### What a browser was never told

The application sent no security headers at all. Adding them was easy because
the dashboard already met the strictest policy worth writing — no inline script,
no inline style, self-hosted fonts — which is the design language's "nothing
from a CDN" rule paying off somewhere nobody had planned for it to.

Login switched off was the more interesting case. The Origin check was tied to
the session cookie, and with no login there is no session, so there was no
check. The fix could not simply require an Origin, because every script sends
none and scripts are why anyone runs without login; it refuses only a request
that *says* it came from another site, which a browser always does. And an
Origin check cannot see DNS rebinding at all, because the rebinding page is, as
far as the browser knows, same-origin. The `Host` header is what gives it away,
so `CVEDECK_ALLOWED_HOSTS` checks that — off by default, since on by default
would break every install reached by an unlisted LAN name, and with a warning on
every start while login is off and it is unset.

### A test that tested itself

One test is worth recording for the way it was wrong. The bound on concurrent
scrypt verifications was first tested by counting the peak concurrency and
asserting it was at most the semaphore's own value. Run against a copy with the
semaphore widened to 64, it passed — it was comparing the implementation with
itself. It now asserts against a named constant, and asserts the constant
against a ceiling. That is the 0.8.8 lesson again in a new shape: a test is only
evidence if a broken copy makes it fail, and "broken" has to include "configured
to do nothing".

### What was left alone

Two things were found and deliberately not fixed. The WinRM connection test
builds its session with equal read and operation timeouts, which pywinrm 0.5
rejects before any network traffic — so it has never connected, and never sent
a password. The collector behind future Windows scans turns certificate
validation off. Fixing the first would switch the second on, and both belong to
the release that makes Windows scanning real. What was fixed is `SECURITY.md`,
which told readers that a Windows connection test "does connect". It was the
same shape of claim as every other one this project has found out of date: a
confident sentence that nobody had re-derived from the code.

## Chapter 24 — What comes in from outside (v0.8.14)

0.8.13 was about the doors around the lock. It left a list of things it had
found and deliberately not touched, and this release is most of that list: the
pipeline that builds the image, the feeds the scanner trusts, and a page that
spoke to a third party on every visit.

### Measure before you bound

The plan for the feeds had numbers in it, and every one of them was a guess. The
first thing the work did was replace them with measurements, and two of the
guesses would have broken the product.

The OSV limit was going to be 16 MiB. One query -- the kernel on Ubuntu 22.04 --
returns 61 MB. At 16 MiB every Ubuntu host's kernel would have been reported as
unanswered, the scan marked partial, and the fleet made to look worse for a
reason that had nothing to do with the fleet. The limits that shipped are
ceilings far above anything real, because their job is to turn "unbounded" into
"bounded", not to guess what honest data looks like.

The plan also said to stop EPSS following redirects, on the reasonable-sounding
grounds that a feed URL should not send you anywhere else. EPSS's "current" URL
answers with a 302 to the dated file on the same host. Switching redirects off
would have failed every EPSS refresh, on every install, from the moment the
release shipped. Redirects stayed on, bounded in number and required to stay on
the host that was asked.

Both of those were one `curl` away. The lesson is not new -- 0.8.5's ping binary
and 0.8.9's EPSS timestamps were the same shape -- but it is worth keeping in its
plainest form: a limit is a claim about the world, so look at the world first.

### A pin is a claim too

The release job holds the token that publishes the image, and it ran eight
actions by tag. Pinning them to commits is routine; what is worth recording is
how the SHAs were found. `@v7` names no release, so each pin is the newest
release in its major, resolved with `git ls-remote` and peeled -- an annotated
tag's own SHA is not the commit it points at -- then confirmed against the API
as a real commit. A pin taken from memory, or from the tag object instead of the
commit, would have been a confident-looking string that pointed at nothing.

And a pin is exactly the kind of thing a well-meaning edit undoes, so a test
reads the workflows and fails on any `uses:` that is not forty hex digits.

### Is it needed?

The Swagger page was going to be vendored: the CDN load was the problem, and
serving the files locally is the textbook fix. The package that ships them,
`swagger-ui-dist`, depends on `@scarf/scarf`, which reports installs from a
postinstall script. Removing a third-party request by adding a telemetry
dependency is not a fix.

The better question came from outside the plan: why is the page there at all?
Nothing used it. The dashboard never linked to it, no script called it, and the
documentation mentioned it only to say it was behind sign-in. FastAPI adds it by
default, and 0.7 had moved it behind the login rather than asking whether it
should exist. It is gone, the schema it rendered is still served, and every
response now carries one content policy with no exception in it.

### Two broken copies that were not broken

The discipline of running every guard's test against a broken copy caught its
own mistakes twice. The first check of the redirect guard "removed" the check
with a text replacement that silently matched nothing, because the file is CRLF
-- the test passed, and it looked for a moment as if the test were vacuous.
Removing the line properly made it fail as it should. And a test for the
workflow cache first matched the words `cache-from` in the build step's own
comment explaining that there was no cache. A broken copy only proves something
if you have checked that it is broken.

## Chapter 25 — The packages nobody asked about (v0.8.15)

0.8.14 closed with a curiosity written into the handover: a live OSV query for
the Ubuntu kernel returned a 61 MB answer and the client turned it into zero
advisories -- the same with and without that release's bounds, so not caused by
them. The honest note said "probably release filtering; unverified". Verifying
it found the largest under-report in the project's history.

### Asking the right name

CveDeck collected packages the way the package manager lists them: `libssl3`,
`libc6`, `openssl-libs`. The distributions publish their advisories under the
*source* package those binaries are built from: `openssl`, `glibc`. Asked about
the same vulnerable version, OSV had 51 Debian advisories for `openssl` and none
for `libssl3`; 46 for `glibc` and none for `libc6`. A library was checked only
if some binary happened to be named like its source -- Debian ships an `openssl`
command, so OpenSSL was covered by accident. Nothing ships a binary called
`glibc`, so glibc never was.

That is the failure SECURITY.md puts in scope in so many words: a bug that makes
a vulnerable host read as clean. It had been there since the first scan. Nobody
noticed because nothing was *wrong* with any finding it produced -- the
findings it did not produce left no trace. The tests passed because the fixtures
used names like `openssl` and `curl`, which are their own sources.

### Measuring changed the design twice

The plan was to ask by source instead of by binary. The first measurement, on
the package lists of real containers, showed Debian 27 → 104, Ubuntu 8 → 55,
SUSE 103 → 170 -- and AlmaLinux *losing* sixteen advisories. Fifteen of them
turned out to be false positives the old code had always reported, of which
more below. The sixteenth was real: AlmaLinux publishes some advisories under the
binary, `vim-minimal`, and asking about `vim` finds nothing. So every package is
asked about under both names, in the same batch requests, and the answers are
folded into one finding per source.

The fifteen were a second, older bug. The rpm query dropped the epoch: AlmaLinux's
vim is `2:8.2.2637-26.el9_8.13`, collected as `8.2.2637-26...`, and every fix
published as `2:...` compared as newer than anything installed. The end-to-end
scan of a Rocky host found the same thing from the other side: 21 CVEs reported
by 0.8.14 and not by the new build, every one against a package already past its
fix. A lost finding is exactly what this release could not afford, so each was
checked, version by version, before it was called a false positive.

### One CVE, many binaries

Asking by source answers the question once per source; the dashboard has to say
it once, too. Forty-six glibc CVEs reported against each of libc6, libc-bin and
locales would be a hundred and thirty-eight rows describing one fact. Each CVE
is one finding, reported against a representative binary -- the one named like
the source when there is one, which is also what keeps every existing OpenSSL
finding's history intact -- and the finding lists every binary of its source.
That list is what the fix command upgrades: the plan's first draft would have
offered `apt install --only-upgrade libc-bin` and left libc6 vulnerable.

The end-to-end check ran that command on a Debian 12.0 host. CVE-2023-4911 --
Looney Tunables, a local root in glibc's loader -- was one of the findings the
host had always had and had never been told about. The command upgraded both
binaries and the rescan resolved all twenty glibc findings.

### What was left, and said

The kernel is deferred, on purpose and in public. Its source has thousands of
advisories per release, OSV pages the answer -- which the client does not follow
yet -- and which of several installed kernels is running decides which of them
matter. Shipping that half-built would have been worse than shipping it later.
What could not wait was the silence: a kernel with no findings reads as a clean
one, so each host now says how many kernel packages went unchecked. It is the
enrichment invariant again, in a new place: a question that was not asked must
not look answered.

## Chapter 26 — The kernel, and how much of it to say (v0.9.0)

0.8.15 left one package out of source matching, on purpose and in public: the
kernel. The handover named the three things it needed -- follow OSV's pages,
decide which installed kernel is running, and design how hundreds of kernel
CVEs are shown. Each one turned out to be a different size from the estimate.

### The pages nobody read

The first was not about the kernel at all. OSV answers a large query in pages
and says so with a token; the client read the first page and stopped. A first
page looks exactly like a complete answer, so every advisory past it had been
dropped without a trace, for any package large enough to page. The batch
endpoint's paged answers were already treated as unknown; the single-query
endpoint was not. Every page is now read, and a page that fails -- or an answer
that will not stop -- makes the whole lookup unanswered. Partial is never
presented as complete.

### Measuring before building

The kernel's answers were measured before any matching was written, one
distribution at a time. Debian 12's `linux` at an old version: 9,171 advisories
in 5 pages, 56 MB. RHEL, Rocky, Alma, SUSE and Alpine: a page or two. Ubuntu
22.04: still paging after 51 pages, 3.5 GB and twelve minutes, because every
Ubuntu kernel advisory lists every Ubuntu kernel flavour. Building the kernel
"for all distributions" would have made every Ubuntu scan hit the page ceiling
and report the whole OSV source as down -- worse than not checking the kernel at
all. So Ubuntu is not checked, and says so, and a kernel lookup is asked apart
from everything else so that its failure costs the kernel and nothing more.

### Which kernel is running

`uname -r` had been collected since Requirement 12 and read by nothing. Turning
it into "which installed kernel is this" meant real package lists, so kernels
were installed into containers of seven distributions and the collector's own
command run against them. Each package manager names the same thing differently:
dpkg puts the release in the package name, rpm in the version, SUSE drops a
build counter, apk adds the flavour, pacman swaps a dot for a dash. The fixtures
caught two things a guess would have got wrong: Alpine's `linux-virt` is built
from the `linux-lts` source, and Debian's signed image comes from a
`linux-signed-amd64` source with its own version that has no advisories at all.

Building the API found that the stored inventory had never read the running
kernel back -- the column was written on every scan and read by nothing, so
every host would have shown its running kernel as unknown. Seeding the demo
found the next one: on RPM and SUSE every installed kernel has the same name,
and three separate places identified a finding by CVE and package name, so a
CVE in both the running kernel and an old one collapsed into one finding
against whichever came first.

### How much to say

The third item was the one the estimate got most wrong. "Hundreds of kernel
CVEs" was, measured end to end with the real client, 8,137 for a Debian kernel
from early 2024 -- and 2,319 for a fully up-to-date one. None of those 2,319 is
fixable in Debian 12, and Debian publishes no severity for kernel CVEs at all,
so every one was Unscored, and Unscored ranks above High. A fully patched
Debian host would have opened on two thousand findings it could do nothing
about, above everything it could.

The decision went back to the owner of the project, with the numbers. A kernel
CVE is now a finding where the host's release can fix it, where it is known
exploited, or where nobody checked whether it is -- the enrichment invariant,
again: an unchecked one might be exploited, and that must never be reduced to a
number. The rest are counted per installed kernel and stated on the machine
page, by where their fix lives. Unscored kernel findings rank after scored
ones. And the card's main job is the advice: a host that installed the fixed
kernel and never rebooted is told to reboot, not to upgrade again, because the
upgrade it would otherwise be given brings nothing new.

The lesson is the one chapter 25 ended on, turned round. A question not asked
must not look answered; but an answer nobody can act on, repeated two thousand
times, hides the ones they can. Saying everything is not the same as saying it
well.

## Chapter 27 — Asking the one who knows (v0.10.0)

0.9.0 left one kernel unchecked and said why: OSV's answer for an Ubuntu kernel
ran past 3.5 GB. This release checks it, by asking Canonical instead.

### The question before the code

Canonical publishes its tracker as OVAL, one file per release, every day. Using
it meant a new outbound fetch, and this project does not add those lightly, so
the work began as research, and the research began with the risks. Most were
answered. The licence was not: the data says only "Copyright Canonical", the
OVAL page says it is for third-party scanning tools, and the general site terms
say "non-commercial". The owner of the project weighed that, with the fetch
naming the fleet's Ubuntu releases to Canonical, and chose to build it, on by
default, with an off switch. The decision was theirs because the trade-off was.

### Three times the data was right and the obvious reading was not

The first count of unfixed kernel CVEs was 12,436, and it was wrong. Canonical
identifies a kernel flavour by a pattern on `uname -r`, and on 22.04 the
generic kernel and the RISC-V kernel share one, so every 22.04 host matched
both. CveDeck already knew better: since 0.8.15 it records which source package
each binary came from, and the running image's source names the flavour
exactly. The RISC-V kernel's CVEs, and its missing fixes, stay with RISC-V.

The second was in OVAL's own arithmetic. It compares the version fragment in
`uname -r` -- `5.15.0-101` -- with the fixed package version, `5.15.0-101.111`.
The first sorts before the second, so a host running exactly the fixed kernel
is reported vulnerable. The running image's package version is the thing the
fix is stated in, so that is what is compared, by an implementation of dpkg's
ordering checked pair by pair against dpkg itself.

The third was quieter. The fleet view decided whether to show exploitation by
asking whether any feed was usable. With a kernel feed in the list, a fresh
Ubuntu feed beside a KEV catalogue that had never loaded would have answered
"yes", and printed zero exploited as a fact. The decision is now taken on the
two feeds that carry exploitation, and a test fails without it.

### What it says when it cannot

An Ubuntu kernel can go unchecked for eight reasons, from "the feed is off" to
"this release is out of support, so its frozen feed would be missing CVEs, not
fixing them". Each has a sentence on the card. Run end to end against the real
feed, the card said "not fetched yet", then "scan again", then showed the
kernel: 6,451 findings for an old 22.04 kernel, fourteen of them known
exploited, and 4,253 more counted -- the research's numbers, to the one CVE
that was listed only because it is being exploited.

## Chapter 28 — One writer (v0.10.3)

0.10.2 was meant to be a dependency release, and its own test found a bug that
had been in every release before it.

### A test that failed for the wrong reason

The end-to-end run scans four real hosts with the previous image, upgrades the
volume to the new one, and scans again. On the first attempt the previous
image's scan returned HTTP 500: `database is locked`. It had arrived five
seconds after a fresh start, while the startup feed refresh was running. It
did not happen again on demand, which is the shape of a race, and the code
explained it: the refresh wrote KEV and then downloaded EPSS inside the same
transaction, so SQLite's single write lock was held for the length of a
download. A write that waited longer than pysqlite's five seconds failed.

That was the bug the next release was going to fix. Tracing where else a write
could wait on the network turned up a larger one. A scan upserted its targets,
contacted every host and every advisory source, and committed once at the end.
So a scan held the lock from its first second to its last, and an enrollment
fired three seconds into a two-host scan failed with a 500 after exactly five
seconds -- not sometimes, every time. So did a second scan. So would a
remediation note, the periodic refresh, and a signed-in page refreshing its
session. Nobody had seen it because every suite ran on an in-memory database
over one shared connection, which cannot show locking at all, and because one
person clicking through a dashboard rarely writes twice at once.

### The rule, rather than the instance

The fix is a rule: no write transaction is open while the process waits on the
network. A scan commits per target; host keys commit at the handshake; a
target's inventory is written after its last advisory query, not before the
first. A refresh downloads every feed, then writes them all. What contention is
left -- the EPSS rewrite still takes a few seconds -- waits thirty seconds
rather than five, and a request that still loses is told 503 and when to try
again, rather than 500.

The tests park each path halfway through a network call, on a real database
file, and check that a second connection can commit. Run against the old code,
ten of the thirteen fail with the same message the container printed. The cost
was measured rather than assumed: holding every feed until the writes raises the
refresh's peak memory from 292 to 328 MiB, with Canonical's feed parsed in full.

### What the fix let in (v0.10.4)

Removing a lock removes what it was quietly preventing. While a scan held the
database, a sync and a scan could never overlap, and neither could two scans of
one host. 0.10.3 let both happen. The sync marked rows synced by setting a flag
on the copies it had read, so a scan's change made in between was flagged done
without being sent; and two scans of a host each read its findings before the
other wrote, so its history counted the wrong changes. Neither was a guess for
long: a test parked a sync between its online commit and its local flip, and
failed. The sync now marks a row synced only if it still holds what was sent,
and a host is scanned by one request at a time until scans move to a queue.

The measurement that started this was redone with the disk slowed to 5 MB/s,
roughly a homelab's SD card. A write that waited 9.4 seconds on a fast disk
waited 26 there, four seconds from failing; saving each feed on its own brought
both under one. It also showed something the fast disk had hidden: reads, too,
wait up to twenty seconds while the Ubuntu feed commits, on this release and
the one before. The probe that first measured it sent a write and then a read,
so on the older release it was stuck in the write and never saw the read wait --
a comparison that would have blamed the new release for an old cost, had it
not been run again with reads alone.

The release's own end-to-end run then failed: three Ubuntu findings had a fix
in the previous version's scan and none in the new one's. Nothing in the
release touched matching, so the obvious reading was a data change upstream
between the two scans. Scanning the same host again with both images, in the
other order, gave the same split -- and then a third image, built locally from
the previous release's source, gave a third answer. The count of fixable
openssh findings was four, six, seven or eight depending on the run. OSV can
publish several records for one CVE and package; the code that collapsed them
preferred one with a fix, but let a later, higher-scored record without one
replace it, and the records arrive from twenty-five threads in whatever order
they finish. The owner chose the merge -- keep the fix, keep the worst rating --
and four scans of the host now agree to the byte, with nine fixable: more than
any single run had ever kept. A comparison that checked counts alone would
have passed every one of those runs; it took comparing every field.

## Chapter 29 — Waiting your turn (v0.11.0)

A scan had always been one HTTP request held open until every host was done.
That shaped everything around it: a ten-minute timeout in the dashboard, a
900-second read timeout in every proxy, a button that said "Scanning..." and
nothing else, and -- once 0.10.3 let writes overlap -- a refusal for a second
scan of a busy host, because nothing else kept two scans apart.

### A job, written down first

A scan is now a job: a row for the request and a row per host, each host
marked running and then done with its outcome, so the dashboard can say which
host it is on. Credentials are the exception to writing things down. They wait
for their job in memory and are dropped when it starts, which means a restart
cannot resume a job; it says so instead, marked interrupted with the reason.
A test reads the database file looking for the password.

The owner decided the old route would not change. Scripts that call
`POST /api/scans` send the same request and get the same answer, so underneath
it is a job like any other, and the dashboard moved to the new routes beside
it.

### Oldest first, across both doors

The first container run looked right and was not. The old route ran its job
itself and competed for the one scan slot with the worker thread, and it won:
a dashboard job queued earlier sat waiting while a later scripted scan ran. Two
doors into one queue are only fair if they really are one queue, so the old
route now hands its job -- with its own session and engine -- to the worker and
waits in line. The test for it parks a running scan, queues a second, calls the
old route, and checks who went first.

The same release closed a gap in the last one. Hypothesis, run again, found two
duplicate advisories that 0.10.4's tie-break still could not tell apart: alike
but for one naming its severity band and the other leaving it to its score. The
finding looked the same either way, but the property did not hold, so now every
field breaks the tie, and the case is kept as a test.

### What one process means

Moving the queue into the process made a deployment rule into a hard one. One
uvicorn worker had been a consequence of SQLite; with jobs it is a requirement,
because a second process would run scans side by side and, on starting, mark
the first's running scans interrupted. PostgreSQL removes the one-writer limit
but not this one, and the deployment guide now says so.

## Chapter 30 — While nobody is looking (v0.12.0)

The job queue of 0.11.0 was built so that a scan could start without a person
behind it. This release is that scan: once a day, at a time the owner picks,
off until they pick one.

### The credential nobody typed

An unattended scan has no one to type a password, and CveDeck never stores one,
so it has only the server-managed key. Scheduling every host would have turned
every password-scanned host red each morning -- a scheduled scan teaching the
owner to ignore red, the opposite of its point. So each successful scan now
records whether the key reached the host, and only those hosts are scheduled.
A host joins the first time the key gets in; a failed scan leaves the record
alone, so a host whose key access breaks keeps saying so every night, which is
the one alarm worth raising.

### Once per slot, through a restart

When to run is a small pure function, kept pure so it could be tested over
every sequence of moments Hypothesis could think of: the most recent 03:00 that
has not yet been run, and none at all if the schedule was switched on after it.
Only the latest slot ever counts, which settles the awkward cases without
special code: down at 03:00 and back at 07:00 runs once; down for three days
runs once, not three times; 03:00 on the morning the clocks change is still
03:00, because the comparison is in the server's own wall-clock time.

### A page nobody could open

The schedule belongs in Settings, and Settings, it turned out, existed only for
a signed-in account. An instance run without sign-in -- a common way to run a
homelab tool -- had never been able to see its pinned host keys either. Settings
now opens whenever there is an account or sign-in is off, outside a demo, and
keeps its password and token panels for an account.

## Chapter 31 — Stopping, and the first fix (v0.13.0)

Two small things the job queue and the matcher had each left half done.

### A scan you can stop

Since 0.11.0 a scan has been a job, and since 0.12.0 one can start at three in
the morning with nobody watching, but nothing could stop one. A forty-host
re-scan aimed at the wrong filter, or a nightly scan still running when the
working day began, had to run to the end.

The owner settled the two real questions first. A host being scanned when the
cancel arrives finishes and is recorded: cutting an SSH session mid-command
buys a few seconds and leaves a half-read inventory to explain. And a scan
started through `POST /api/scans` cannot be cancelled at all, because its caller
is waiting for every host's outcome, and that route's response was promised
unchanged in 0.11.0. Giving it a "cancelled" host would have broken the promise
to save a script a wait.

The engine now asks `should_stop` before each host, and only then. The awkward
part was a cancel arriving at the moment the worker picks a job up: the database
still says queued, but the worker already owns it. Ownership turned out to be
something the code already had. A queued job's credentials sit in memory until
it starts, and taking them is how the worker starts it, so the canceller takes
them too, under the same lock. Whichever side gets them owns the job. Without
that, a cancel could race the worker into running the job in full, or into
recording it as interrupted, the state a restart leaves behind. The tests drive
that window with a lock that runs the cancel the instant the worker lets go,
and fail if either side takes its credentials outside it.

### The first version that fixes it

Property 18 made the fixed version a finding shows stable in 0.10.4, but it
broke ties by comparing identifiers as text. On Rocky `1.21.1-1.el9` came before
`1.21.1-10.el9_8`, which happened to be right; `1.9-1.el9` against
`1.10-1.el9` would not have been. The fixed version is only shown, since the
remediation command upgrades the package, but it is the number an operator
checks an installed version against, so it should be the first one that clears
the CVE.

Debian ordering already existed for the Ubuntu kernel feed. RPM needed its own:
`rpmvercmp`, which compares digit runs as numbers and letter runs as text,
sorts `~` before everything and `^` just after the end. It is checked against
rpm's own test vectors, and Hypothesis checks that it is reflexive,
antisymmetric and transitive, because "the earliest" means nothing without a
total order. Alpine and Wolfi keep the old order: their trackers publish one fix
per release branch, so their records rarely disagree.

The finding's identity was the thing to check before shipping. The scan diff
keys on the CVE and the package name, not the identifier, so a finding whose
shown fix moves earlier is still the same finding, and the next scan reports it
as neither new nor resolved.

## Chapter 32 — Looking back, and what time it was (v0.14.0)

### A page for what already happened

The server had been keeping the last hundred scans since 0.11.0, each with its
hosts, who asked and how it ended, and the dashboard never showed any of them
once they were over. That mattered more after 0.12.0, when a scan could run at
three in the morning with nobody watching, and after 0.13.0, when one could be
cancelled halfway. The owner chose a fourth tab rather than a corner of New
Scan, and rows that open in place rather than a page per job. The page is built
almost entirely from parts the dashboard already had: the table that turns into
cards on a phone, the drill-down's drawer rows, its pagination, the status
badges, and the progress line's own words for a scan still running.

### An hour that only showed up off UTC

Writing a page whose first column is a time meant looking hard at how times
were read, and they were read wrong. The server stores UTC; SQLite keeps no
offset; so the API sends `2026-10-24T00:01:33` with nothing after it, and a
browser reads that as its own local time. Every age in the dashboard had been
off by the viewer's offset since the first release, which in UK summer time
made a scan that had just finished read "1h ago". On any machine whose clock
agrees with UTC the ages are right, and CI's always does, so nothing had
failed.

The fix is a single parser that treats a bare server time as UTC. The test that
guards it sets the time zone to India's before it parses anything, because a
test of a time-zone bug that runs on a UTC machine cannot fail.

### Three patches first

The release began by taking the three open Dependabot pull requests -- React,
the test runner, FastAPI -- each from its own diff, each committed on its own.

## Chapter 33 — Four more kernels (v0.15.0)

Since 0.9.0 a host's kernel had been checked only where its advisories could be
had at a sane cost, and every other host said so. Four distributions stayed on
the wrong side of that line: Fedora, Arch, Oracle Linux and Amazon Linux. A
homelab has all four, so 0.14.1 shipped with a research report instead of code:
which sources exist, what each costs, what each says about real kernels, and
what each reveals about the fleet that asks. The owner chose per distribution.

### The one that would not answer

The obvious source for Fedora and Arch, which both ship near-unmodified stable
kernels, is the kernel's own CVE records, and OSV carries them. Asked about a
version, though, OSV answered nothing -- not for a current kernel, and not for
5.4.268, which the record for CVE-2024-26581 says was fixed in 5.4.269. The
records were there; the version was simply not evaluated for that ecosystem. So
CveDeck fetches the whole set, about 31,000 records, from the host it already
talks to, and does the comparison itself.

Doing it itself meant reading the ranges correctly. The kernel CNA states a fix
per stable series, and its ranges overlap: "introduced 6.13, fixed 6.19.6" spans
6.18.x as well, which has its own fix at 6.18.16. Read as written, a current
6.18 kernel carried 589 CVEs; it has 126. The rule that settles it -- a
kernel's own series decides whenever it lists a fix -- is now Property 21,
checked with Hypothesis.

### The ones that keep their own version

Oracle's Unbreakable Enterprise Kernel reports 5.15.0 for its whole life and
takes fixes as backports, so no upstream version describes it; Oracle's own
OVAL does. Amazon publishes its advisories in the metadata its repositories
already serve. Both name the release in the request, which is why each went to
the owner first, and each has a switch to stop it. One trap from the data:
Oracle's file for OL9 also lists EL10 builds, which an OL9 host could never
install.

### What the container showed

Four new SSH targets, one per distribution, each with a deliberately old
kernel, reproduced the research to the CVE: 1,529 and 534 on Oracle's two
kernels, 1,728 on Amazon's 6.1, 126 on Arch's LTS. They also showed the scan
reporting 2 findings for the Oracle host that had 2,065. The count had always
been the matcher's own answer, which no kernel feed passes through, and Ubuntu
hosts had been undercounted the same way since 0.10.0. Recognising the new
kernels turned up an older problem too: Oracle's UEK, Amazon's `kernel6.12` and
Arch's `linux-zen` had never been known as kernels at all, so they had been
matched as ordinary packages against a tracker that knew nothing about them,
and could read as clean.

## Chapter 34 — The journal, and a probe that lied (v0.16.0)

The read stall had been known since 0.10.3: with a slow disk, the dashboard
froze for about twenty seconds while the Ubuntu kernel feed's 844,000 rows
committed, because SQLite's rollback journal makes every reader wait out a
commit. Write-ahead logging fixes it, and corrupts databases on network
filesystems. The owner had asked for exactly that trade to be handled
carefully, and chose it carefully now: WAL only when asked for, an allowlist
when CveDeck is asked to decide, and an explicit request refused on NFS, SMB or
9p. Docker Desktop's bind mounts on Windows turned out to be 9p, so they fall
back too, which is the right answer and needed saying in the docs.

### Asking SQLite what it did

Setting the mode is not the same as having it. SQLite keeps its current mode,
quietly, when another connection holds the file, so CveDeck reads the mode back
and reports that. The tests found the less quiet case too: switching away from
WAL with another process holding the database raises "database is locked"
instead of failing silently, which at start-up would have stopped the server
because the admin CLI happened to be open.

### The probe

The first measurement looked like a trade-off: reads 17.3 s down to 1.5 s, but
writes 0.6 s up to 7.1 s. The probe took a write and then a read, one after the
other, so while a read hung for seventeen seconds under the rollback journal no
write was even attempted, and the write stall it would have met was never
measured. With the two probes run independently the rollback journal's worst
write was 17.0 s, and WAL improved both: 16.8 to 1.7 s for reads, 17.0 to 7.1 s
for writes. The same pattern had produced the "0.85 s" write figure recorded
for 0.10.4. The remaining seven seconds are one transaction streaming its pages
out at 5 MB/s, and chunking it is the next step if anyone needs one.

### A backup that is a backup

Under WAL the newest writes live in a file beside the database, so `cp` of the
database alone can miss them. `cvedeck-admin backup` uses SQLite's own online
backup, checks the copy before keeping it, and writes it as a self-contained
file. Taken mid-scan in the container, it opened clean.

## Chapter 35 — Narrowing the history, and a test that only ran on Windows (v0.16.1)

Scan history kept a hundred jobs and could only be paged. The questions put to
it were narrower: did last night's schedule fail anywhere, when did web-01 last
scan. Three filters answer them, in the browser, since the server already sends
all hundred.

The one decision in it was what "Partial" should match. A job is several
outcomes at once, and the obvious design ranks it by its worst host -- which
files a job with one failure and one partial result under "failed" alone, so
the filter for partial results skips it. A job now matches an outcome when any
of its hosts had it, and Property 22 states that against a host-by-host
restatement of the rule.

### The red badge nobody was looking at

0.16.0's CI had failed on `main` while its Release run passed, and nothing in
the routine looked at the first. One test meant "auto on an unknown
filesystem" and said so with `filesystem=None` -- which is how the code is
told to detect the filesystem itself. Every release is verified on Windows,
where detection always answers unknown, so it passed there every time; on the
Linux runner it found ext4 and correctly chose WAL. The code was right. The
routine now runs the backend suite in a Linux container before tagging, and
checks the previous release's CI before starting the next.

## Chapter 36 — The version nothing tested (v0.16.2)

Dependabot's pull request changed one line: the image's base from Python 3.12
to 3.15. Reading it raised a question nobody had asked. CI tested 3.11 and 3.13,
the oldest and newest supported, and the image ran 3.12 -- a version CI had
never run. The old pin's reason, "the widest wheel coverage", was a guess that
had never been rechecked.

So the change grew by two lines and a check. CI's matrix gained 3.15, so the
version the image runs is the newest one tested. Before tagging, the suite ran
on 3.15 and 3.11 under Linux, and the arm64 image was built under emulation,
since the release workflow builds it and a missing wheel there would have shown
up only after the tag was pushed. Every compiled dependency came as a wheel on
both. pip's bundled certifi, which cost 0.13.0 its image, was checked against
the advisory published two weeks earlier, and is past it.

## Chapter 37 — An alert that cannot be aimed (v0.17.0)

Scheduled scans had been running since 0.12.0, and they found things at three
in the morning that nobody saw until they opened the dashboard. An alert was
the obvious next step. It was also the first time CveDeck would send anything
anywhere on its own initiative, and the design spent more time on that than on
the alert.

The owner's question shaped it: how do we make sure nothing about this is
exploitable? Taking each answer in turn produced the rules. Where an alert goes
and how much it says live in the environment, so the dashboard can make alerts
quieter or louder and never redirect them. A stolen API token can't turn
CveDeck into an HTTP client aimed at an address of its choosing. Then: does the
message leak anything? A summary names no machine and carries no version or
link. A detailed message needs a token and never goes to ntfy.sh, where a token
proves the right to publish but not that a topic is private. Then: what about
the IP, and the scan times a public server sees? The default became LAN-only.
A destination is refused if *any* address it resolves to is public, and the
request goes to the address that was checked, with the TLS server name kept so
the certificate is still verified against the name. A random delay to hide the
schedule was considered and left out: knowing that someone scans at about
3 am tells an attacker very little, while a late alert about an exploited CVE
has a real cost.

Two details would have been easy to get wrong. `ipaddress.is_private` says yes
to the RFC 5737 documentation ranges, so the allowlist is written out network
by network. And httpx puts the full URL in its exception messages, while a
webhook path is often a secret and an ntfy topic always is, so a failure is
recorded as the host and a status code, and `str(exc)` never reaches storage.

Each control was checked against a broken copy of the code, and the check
itself went wrong twice. The test-alert route's demo guard first passed with
the guard removed, because the router-wide refusal of writes still answered
403. The outcome was right and the test proved nothing about the route. The
fix tightened the test to expect the route's own message, and the broken-copy
check then reported it caught. But it would have reported that anyway: FastAPI
runs a router's dependencies before a route's, so the router-wide message
always wins, and the tightened test failed with or without the guard. The
release check on Linux showed the failure. The suite had not been rerun
unbroken after the edit. The test now switches the router-wide refusal off so
that only the route's guard can answer. The broken-copy script now refuses to
run until the unbroken suite passes, because a check that fails in both states
proves nothing.

## Chapter 38 — A fix the host already has (v0.17.1)

The upgrade check for 0.17.0 went wrong once. A rescan of the Debian test host
came back with 6,835 more kernel findings than the scan before it, 13 of them
on CISA's KEV list, and every one said "fixed in 6.1.177-1" or similar, on a
host running 6.1.187-1. Five more scans on both versions never reproduced it.
OSV had answered "affected", and CveDeck had believed it. With alerts about to
ship, that one answer would have been a page in the middle of the night. The
owner chose to ship 0.17.0 and fix this next.

The evidence was in the finding itself. An advisory that says a CVE is fixed
in 6.1.177-1 about a host running 6.1.187-1 contradicts itself, and CveDeck
already had the dpkg and rpm orderings it needed: the matcher used them to pick
the earliest fix. Measured on the saved scans before any code changed, the
comparison flagged exactly the 6,835 and none of the 1,130 good findings on
that host, and nothing on twelve clean scans.

The owner's rule was *flag, never delete*: a real advisory with an odd range
must not vanish. So a disputed finding stays listed and counted, the host page
says so, and it never becomes an upgrade command or an alert. It is worked out
when read, from the identifier every finding already stores, so there is no
migration and it covers findings stored before the release. Where versions
can't be compared, nothing is disputed. Disputing takes a finding out of
alerts, and a check that fails open would hide exactly what alerts exist to
report.

That rule had a gap, and closing it changed the matcher. A vulnerability that
was fixed, came back and was fixed again lists two fixes for one release, and
the matcher took the first. On a host between them, that is a fix it already
has, so the guard would have disputed a real finding and kept it out of
alerts. The matcher now takes the earliest fix newer than the installed
version, within an advisory and across duplicate records. Without the first
change, the second would have silenced a real vulnerability.

The failure can't be reproduced against real OSV, so the container check
brought its own: a small proxy that forwards to OSV and adds three advisories
for the test host's bash. One is Shellshock with a fix older than installed.
Another, log4shell's ID, has a newer fix. The third is a made-up CVE that was
reintroduced. A scheduled scan whose only new finding was the contradiction
sent nothing. One with all three new sent one alert counting two, and the
reintroduced CVE named the fix after the installed version.

## Chapter 39 — The news no scan reports (v0.18.0)

0.17.0's alerts answered "what did last night's scan find that is new?". The
most urgent answer CveDeck can give is to a different question: which of the
vulnerabilities you have lived with for months is now being exploited? CISA
adds to its KEV catalogue every few days, and when it adds a CVE the fleet
already carries, nothing about any scan changes. The daily feed refresh
rewrites the stored finding, the dashboard turns it red, and nobody is told.

The fix started from where the state changes. The refresh's reapply already
compared every stored finding with the catalogue, so it now also reports which
ones became listed. The decision was what to do with that list, and the
lesson came from 0.8.8: three paths start a refresh, and a sequence each
spells out for itself is a sequence a fourth will get wrong. So the function
that joins refresh and reapply takes a `notify` hook that every caller must
pass, and calls it only after the reapply is committed, because the notifier
opens its own sessions and SQLite allows one writer.

Two rules keep it from crying wolf. The first catalogue a deployment ever
downloads lists every exploited finding at once, so it is a baseline, as a
host's first scan is. "Was KEV usable before this refresh" is the test, and it
has to be read before the refresh, never after. And a finding whose fix is
already installed, the disputed kind from 0.17.1, never counts.

The container check served CISA's real catalogue from a local server and
added, one refresh at a time, CVEs the Debian test host really has. Each path
-- the automatic refresh, the route, the CLI -- sent exactly one alert. A
refresh with nothing new, the switch turned off and a disputed finding each
sent nothing, and the check confirmed first that the CVE had really arrived,
because a "nothing sent" that never received its input proves nothing. That
lesson was learned the hard way in 0.17.1.

One thing in this release came from the environment rather than the code.
Halfway through, every frontend test file failed to load: `describe` was
undefined in vitest's runner. Stashing the changes changed nothing. The
session's working directory had switched to a lowercase drive letter, and on
Windows Vite then loads its runner twice, once for each spelling of `C:`.
Running from the uppercase path fixed it.

## Chapter 40 — What gets read before the door (v0.18.1)

Since 0.8.13 every list and string a request may carry has had a bound: 4,096
targets, 16 KiB for a key, 10,000 characters for a note. They read like a
limit on the request. They are a limit on what the request may make CveDeck
*do*. Validation runs on a body that has already been read and parsed, and
FastAPI reads the body before it runs a route's dependencies -- sign-in among
them. So the most expensive thing an anonymous caller could do happened
before CveDeck asked who they were.

The measurement settled it before any code did. The published 0.18.0 image,
login on, was sent one 200 MiB POST by a caller with no session. It answered
"Sign in to use CveDeck." -- after its memory had risen by 577 MiB. The same
request to 0.18.1 is refused in 70 milliseconds with nothing added.

The limit is FastAPI's own, new in the release Dependabot happened to offer
that week, and the work was choosing its size and its place. The size came
from building the largest honest body for every route: a fleet re-scan of
4,096 hosts is under half a megabyte, because it sends no credentials, while
a script that gives each of 4,096 targets its own RSA-4096 key sends 14 MiB.
That one sat within twice the planned 16 MiB, so the owner chose, and chose
16 -- the figure the nginx example has carried since the first deployment
guide, now held equal to it by a test. Every other route stops at 1 MiB.

The place mattered more than expected. Set on the application, the refusal
comes back as plain text from a layer outside everything CveDeck adds, so no
amount of wiring could make it say what the limit was. Set on each router, it
passes through a small middleware that states the route's limit and never
touches the body. That makes "every router carries a limit" a rule someone
could break, so a test now walks every write route with login on and expects
413 one byte over its limit. A 401 there would mean sign-in ran -- and sign-in
only runs once the body has been read.

The container check nearly proved nothing. Its first run reported "ALL CHECKS
PASSED" having measured no memory at all: Git Bash had rewritten
`/sys/fs/cgroup/memory.peak` into a path under `C:/Program Files/Git`, the
read failed, and an empty number compared as zero. The same trap had bitten
`docker cp` in 0.12.0. A measurement that can fail silently is not a
measurement, so the harness now fails when it cannot read one.

## Chapter 41 — The write nobody had timed (v0.19.0)

The slow write had a name for a month before anyone checked it. 0.16.0's WAL
work measured a seven-second write stall at 5 MB/s, and the notes put it down
to Canonical's kernel feed, "844,000 rows committing". The harness said so in
a comment. HANDOVER said so. The follow-up was filed as "chunk the Ubuntu
write".

Reading the schema before planning the chunking undid it. The kernel feed had
been stored as compressed blobs since 0.10.0 -- sixty rows, under three
megabytes a release -- a month before the measurement that blamed it. Timing
every commit of a full refresh on four real hosts gave the actual order:
EPSS 9.4 s on a fast disk and 15.7 s at 5 MB/s, the kernel feed 1.3-1.9 s,
KEV 0.2 s, the reapply 0.05 s. The write had been EPSS all along, and a
comment in `dependencies.py` had been saying so the whole time.

### Parts, without a part showing

Committing 414,000 rows in parts is easy; doing it without breaking "a failed
refresh never overwrites a good cache" is the work. A reader must see
yesterday's set or today's, whole. So each refresh writes under a generation
number nobody reads, and one `UPDATE` makes it the live one -- committed in
the same transaction as the refresh's record of success, so the dashboard
never says "refreshed" about a set nobody can read. The owner chose that
over the simpler in-place overwrite, which would have left a mixture of two
days' scores after a crash.

Two details came from reading the driver rather than the design. SQLAlchemy's
SQLite driver opens no transaction for a plain `SELECT`, so the EPSS lookup,
split into parts to stay under SQLite's parameter limit, could straddle the
switch; the previous generation is therefore kept until the next refresh
starts. And nothing serialises the scheduler, the refresh route and the CLI,
so each refresh claims its own number with one `INSERT ... ON CONFLICT DO
UPDATE ... RETURNING`, and `live` only moves forward.

### What it cost

The freeze went: at 5 MB/s on the default journal, the slowest write fell from
18.4 s to 1.1 s and the slowest read from 19.5 s to 3.2 s. The read did not
reach the 2 s target, and could not: 0.18.1 under WAL, where readers never wait
on the lock, shows the same three seconds, which is the refresh's own work in
the same process. The refresh itself got slower and writes more, because
0.18's `DELETE` of a whole table is almost free in SQLite and deleting one
generation's rows is not; and keeping two sets costs 40-55 MB of disk. That was
the trade the owner was shown, with the
numbers, and accepted: the cost lands in a background job once a day, and the
benefit lands on whoever has the dashboard open.

### Two checks that saw nothing

The baseline probe printed "slowest reads: s" and counted every probe as a
failure. Its summary `awk` expected a line format the harness had stopped
writing, and Windows curl added carriage returns; the "slowest writes"
column was in fact the reads. The raw files were intact, and the summary is
now a script that refuses to report on input it cannot parse.

Writing the broken-copy checks found two controls no test watched. Clean-up
deleting every generation but the live one passed, because in the property the
later refresh always wins; it matters only when the later one then stops. And
writing the whole set as one part -- the very write this release removes --
passed, because the delete's commits were counted and the insert's were not.
Both have tests now.

PostgreSQL turned up something older. Running the whole migration chain on an
empty PostgreSQL database fails at a September revision that writes
`BOOLEAN DEFAULT 1`. Real deployments never take that path -- an empty
database is created from the ORM and stamped -- so 0.19.0's migration was
checked the way a deployment meets it: a database created by the published
0.18.1, then upgraded.

## Chapter 42 — The passphrase nobody mistyped in a test (v0.19.1)

A routine Dependabot bump to one GitHub Action failed CI on Python 3.15:
a key with the wrong passphrase had been called "unsupported or malformed".
The change touched only the release workflow, so the failure belonged to
something else, and the obvious suspect was version drift. paramiko pulls in
`cryptography` and `bcrypt` unpinned; the failing run had installed 50.0.2
and 5.0.0, a later green run 51.0.1 and 5.1.0, and the published 0.19.0
image turned out to carry exactly the failing pair.

Reproducing it in that image, before fixing anything, took the version story
apart. Two thousand traditional PEM keys with a wrong passphrase were
reported correctly 1,995 times; the other five had decrypted, with the wrong
passphrase, into bytes that happened to pass the padding check, and failed
later with a message that named no password. One in four hundred, on any
version: the CI failure was luck. The same run found the real defect beside
it. Two thousand keys in the OpenSSH format -- what `ssh-keygen` writes by
default -- were misreported two thousand times. paramiko says "checkints do
not match", and the code had only ever listened for "bad password".

So the fix stopped listening. Whether a key is encrypted is written in the
key: a PEM header, a PKCS#8 marker, the cipher an OpenSSH key names. An
encrypted key that nothing can read is a passphrase problem whatever the
library says, and unreadable material that declares nothing is still a
malformed key -- Property 27 holds both halves, because the easy
overcorrection would tell someone with a truncated key to retype a
passphrase they never set. The rare PEM case is now built on purpose in the
tests, decrypting with valid padding into bytes that are not a key, so it
runs every time rather than once in four hundred.

The pins went in anyway. They were not the cause, but an image should not
carry library versions that no release was tested with, and 0.19.0 did.

The pre-commit hook had the last word. The new test spelled out both a BEGIN
and an END private-key marker, which is exactly what the secret scan
refuses. Nothing secret was in it, and the hook was not bypassed: the END
markers are now written with their trailing dashes as a separate string.

## Chapter 43 — The migrations nobody ran on PostgreSQL (v0.19.3)

CveDeck has supported PostgreSQL since the early releases, and every test of
its migrations ran on SQLite. That was safe for the common case, because an
empty database is never migrated: it is created from the models and stamped
as current. The chain of twenty-two migrations only runs for a database that
already exists, and on PostgreSQL nobody had run it.

The first attempt, during 0.19.0's checks, stopped at the second migration:
a yes/no column with a default of `1`, which SQLite takes and PostgreSQL
refuses. It was written down as pre-existing and harmless, since real
installs never take that path. Fixing it, and then fixing the next failure,
showed that only half of that was true.

The next failure was a status value written before it had been added to
PostgreSQL's list of allowed values, and fixing that exposed a third
failure: an empty `AssertionError` from deep inside Alembic. Migrations that
add such a value must step outside the transaction for a moment, which
Alembic can only do for a transaction it opened itself, and CveDeck opened
it for them. That one was not hypothetical. A PostgreSQL database created
before 0.13.0 meets one of those migrations on its next upgrade, so every
such deployment had been unable to start a newer release, and nothing had
said so but the empty assertion. Reproduced with 0.19.2's own code, the
failed start turned out to leave the database exactly as it was, so the fix
upgrades it cleanly.

Two traps slowed the work down. Three times a corrected file seemed to have
no effect: a script started inside the image was importing the copy of
CveDeck built into it, not the mounted one under test. And a check that
compared schemas restored a stale backup from a shared temporary folder
over a migration file when an earlier step failed; git had the original,
and the file was rebuilt and checked against it.

The chain now runs on a real PostgreSQL server in CI, and a migrated
database must end with the same schema as a fresh one. The only allowed
difference is a status value that is never stored, and so is added by no
migration.
