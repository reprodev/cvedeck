# Changelog

All notable changes to the **CveDeck** project are documented here.

---

## [Unreleased]

---

## [0.19.3] - 2026-12-25

PostgreSQL databases created before 0.13.0 can be upgraded again.

### Fixed

- **A PostgreSQL database created before 0.13.0 can be upgraded again** (Req
  13.13). Starting any later release against one failed while migrating it, with a
  bare `AssertionError`: the migrations that add a status value to a PostgreSQL enum
  type must manage their own transaction, and CveDeck opened it for them. Running
  the whole migration history from scratch on PostgreSQL also failed, earlier, on two
  boolean columns given integer defaults and on a status written before its enum
  value existed. All three are fixed, and the whole history now runs on a real
  PostgreSQL server in CI, ending in the same schema as a fresh database. SQLite
  databases, the default, were never affected and migrate exactly as before.

No new migration; existing ones were corrected. No settings change.

---

## [0.19.2] - 2026-12-25

Dependency updates only.

### Changed

- fastapi 0.168.4, uvicorn 0.58.0; vite 8.4.5, @vitejs/plugin-react 6.4.0;
  hypothesis and the frontend test tooling; `actions/setup-node` 7.2.0
  (Dependabot #59, #60, #61). Nothing here changes how CveDeck behaves:
  uvicorn 0.58 prefers faster HTTP and event-loop libraries only when they
  are installed, and CveDeck's image installs neither.

No migration.

---

## [0.19.1] - 2026-12-25

A wrong passphrase on a modern SSH key now says so.

### Fixed

- **A wrong or missing passphrase is reported as one, for every key format**
  (Req 11.4). CveDeck recognised a wrong passphrase by the words in the
  library's error message, and those words differ by key format. For a key
  in the OpenSSH format -- what `ssh-keygen` writes by default -- a mistyped
  passphrase was always reported as "unsupported or malformed private key",
  which sends you looking for a problem with the key instead of retyping the
  passphrase. Measured in the 0.19.0 image, 2,000 of 2,000 such keys were
  misreported, and so were about 1 in 400 older PEM-format keys. CveDeck now
  reads whether a key is encrypted from the key itself, so the message is
  right whichever format you use and whatever library versions are
  installed. A key that is genuinely malformed is still reported as
  malformed.

### Changed

- **Builds install exactly the versions that were tested.** `cryptography`,
  `bcrypt` and `starlette` are now pinned. They come in through paramiko and
  FastAPI, so until now each image took whatever was current on the day it
  was built: 0.19.0 carries cryptography and bcrypt versions no release had
  been tested with.
- fastapi 0.167.0, sqlalchemy 2.1.10, uvicorn 0.56.0, httpx 0.29.0,
  psycopg 3.3.10; vite 8.4.1, vitest 5.1.2, jest-dom 8.0.0;
  `docker/login-action` 4.8.0 (Dependabot #54, #55, #56, #58).
- parse5 8.1.1 in the frontend's test tooling, for GHSA-wp8c-jm64-5g84 (a denial
  of service in jsdom's HTML parser; test-only, never in the image).

No migration.

---

## [0.19.0] - 2026-11-28

The dashboard no longer freezes while the daily feed refresh writes.

### Changed

- **The EPSS rewrite is committed in parts** (Req 13.12). Each refresh replaced
  the whole EPSS cache, over 400,000 rows, in one transaction. SQLite has one
  write lock, and with the default journal every reader waits on it too, so
  for as long as that took the dashboard stopped answering. Measured on four
  real hosts with disk writes throttled to 5 MB/s, during a full refresh:

  | | 0.18.1 | 0.19.0 |
  | --- | --- | --- |
  | Slowest read, default journal | 19.5 s | 3.2 s |
  | Slowest write, default journal | 18.4 s | 1.1 s |
  | Slowest read, WAL | 3.2 s | 2.6 s |
  | Slowest write, WAL | 7.4 s | 0.8 s |

  What remains of a read is the refresh's own processing in the same process,
  not the lock: 0.18.1 under WAL, where readers never wait on it, shows the
  same three seconds.

  The new scores are written where nobody reads them, and one small commit
  switches every reader over, so a reader sees yesterday's set or today's,
  whole, and never part of each. A refresh that stops partway, a crash or a
  full disk, leaves yesterday's in use, as before.

  The cost is paid in the background. A full refresh now takes longer (26 s
  to 41 s on a fast disk) and writes more (about 126-165 MB instead of 77-97),
  because yesterday's set is deleted row by row instead of being dropped in
  one go, and the database keeps both sets between refreshes: about 40-55 MB
  more on disk, whatever the fleet's size (43 MB to 82-97 MB in the check above),
  from the first start after the upgrade. On an SD card or other flash that is worth knowing;
  DEPLOYMENT.md has the numbers.

### Fixed

- The 0.16.0 notes blamed the slow write on Canonical's kernel feed. That feed
  has been stored compressed since 0.10.0; timing each commit showed the EPSS
  rewrite held the lock for 9.4 s of a fast-disk refresh, and the kernel feed
  for 1.3 s.

### Upgrading

A migration rebuilds `epss_scores` and keeps every stored score. No settings
change.

---

## [0.18.1] - 2026-11-27

A limit on how much of a request CveDeck reads, which holds before sign-in.

### Security

- **CveDeck stops reading a request body at a fixed size** (Req 16.22). Every
  list and string in a request was already bounded, but those bounds are
  checked after the body has been read in full -- and the body is read before
  sign-in is checked. Anyone who could reach the port could make CveDeck hold
  a body of any size in memory. Now it stops at the limit and answers 413 with
  the size it accepts, before sign-in:
  - 16 MiB for `POST /api/scans`, `POST /api/scans/jobs` and
    `POST /api/discovery/enroll`, the same as the nginx example's
    `client_max_body_size`;
  - 1 MiB for every other route.

  The dashboard never comes near either. A script that sends its own key for
  every target in a very large batch can: 4,096 targets with an RSA-8192 key
  each is about 27 MiB. Split it, or let the server key do it. DEPLOYMENT.md,
  *Security*, has the numbers.

### Changed

- fastapi 0.165.0, pydantic 2.14.4, sqlalchemy 2.1.9; hypothesis and
  fast-check (Dependabot #50, #51).

No migration.

---

## [0.18.0] - 2026-11-26

An alert when a finding you already have becomes actively exploited.

### Added

- **Alerts when CISA lists a finding you already have as actively exploited**
  (Req 21.19-21.22). Until now alerts covered only findings new to a
  scheduled scan; a CVE added to the KEV catalogue weeks later changed the
  dashboard and told no one. Now the feed refresh that moves a stored finding
  into the catalogue sends one message, whatever the threshold:
  - it fires after the automatic refresh, `POST /api/feeds/refresh` and
    `cvedeck-admin refresh-feeds` alike;
  - not for the catalogue's first download, which would list every exploited
    finding at once;
  - never for a finding marked *Disputed fix*;
  - the same destination, limits and signature as scan alerts. Webhook
    receivers get `"event": "kev.newly_listed"`; DEPLOYMENT.md has the fields.
- **A switch for it** in Settings → Alerts, on by default. **After upgrading,
  an instance with alerts switched on starts receiving these.**
- Settings → Alerts says what the last alert was about: a scheduled scan, a
  KEV update, or a test.

### Changed

- The master switch reads *Send alerts*, since it now covers both kinds.
- fastapi 0.162.5, pydantic 2.14.3, sqlalchemy 2.1.8, psycopg 3.3.9;
  hypothesis, vite, vitest and other test and build tooling (Dependabot #48,
  #49).

A migration adds the switch and the last alert's event to the alert settings;
it runs on start.

---

## [0.17.1] - 2026-11-14

A finding whose stated fix is already installed is marked, and never alerts.

### Fixed

- **A fix the host already has no longer reads as a fix, or wakes anyone**
  (Req 14.11, 21.18). OSV once reported 6,835 kernel CVEs on a Debian host,
  each "fixed in" a version older than the one installed, 13 of them on CISA's
  KEV list. Such a finding is now marked **Disputed fix**. It is still listed
  and counted, the host page says how many there are, and the finding explains
  which version the advisory names and which is installed. It is never offered
  as an upgrade and never counted toward an alert. Only Debian, Ubuntu and the
  RPM distributions are compared; where CveDeck can't compare versions
  (Alpine, Wolfi), nothing changes.
- **The fix shown is the one the host needs** (Req 2.11, 2.12). When a
  vulnerability was fixed, came back and was fixed again, CveDeck showed the
  first fix, which a host past it already has. It now shows the earliest fix
  newer than the installed version.

No migration: the mark is worked out from what every finding already stores,
so it applies to existing findings too. Upgrading from 0.17.0 kept every
finding and fix version, and a rescan found nothing new or resolved.

---

## [0.17.0] - 2026-11-06

Alerts after scheduled scans.

### Added

- **Alerts when a scheduled scan finds something new** (Req 21). There is one
  message per scheduled scan, sent to a webhook or an ntfy topic. It goes out
  only when a new finding is actively exploited (CISA KEV) or at or above the
  threshold you choose, or when a host could not be checked. There is never an
  all-clear, and nothing for a host's first scan. Set the destination with
  `CVEDECK_NOTIFY_URL`, then switch alerts on in **Settings → Alerts**, which
  can also send a test alert. See DEPLOYMENT.md, "Notifications".
- **Alerts are built so they can't become a leak:**
  - The destination, token and detail level are set only in the environment.
    The dashboard can switch alerts on or off and pick the threshold, but it
    can't redirect them or make them say more.
  - Alerts stay on your network unless `CVEDECK_NOTIFY_ALLOW_PUBLIC` is set.
    Every address the destination resolves to is checked, and CveDeck connects
    to the address it checked.
  - Messages are summaries by default: counts only, nothing that names a
    machine, and no version or link unless you opt in.
  - Detailed messages need a token and are never sent to ntfy.sh. On a public
    ntfy server the topic must be long and random, and Settings will suggest
    one.
  - A token is never sent over plain http unless you allow it. Redirects are
    not followed. Errors name the destination's host, never its URL.
  - Webhook messages can be signed with HMAC-SHA256
    (`CVEDECK_NOTIFY_SECRET`).
- **Scan history shows each scheduled scan's alert**: sent, failed or refused,
  and why.

### Changed

- hypothesis 6.170.14 (test-only).

A migration adds the alert settings table and two columns on scan jobs; it
runs on start. Alerts are off until you configure and enable them, so an
upgraded instance sends nothing new.

---

## [0.16.2] - 2026-11-05

Maintenance: dependency updates, and the image moves to Python 3.15.

### Changed

- **The image runs Python 3.15** (was 3.12), and CI now tests 3.15 alongside
  3.11 and 3.13. Before this the image ran a Python version CI never tested.
  Every compiled dependency installs from a prebuilt wheel on both amd64 and
  arm64.
- **pydantic 2.14.2**, which fixes two security advisories in how extra data is
  handled during validation. CveDeck's models are not affected by its one
  behaviour change.
- GitHub Actions: setup-python 7.1.0, setup-node 7.1.0, docker/login-action
  4.7.0.

---

## [0.16.1] - 2026-11-01

### Added

- **Filters on Scan history.** Search by host, and narrow by outcome (failed or
  interrupted, partial, clean, cancelled, queued or running -- each with a
  count) and by who requested the scan. A job with one failed host and one
  partial host is listed under both, so neither hides the other. When nothing
  matches, the page says which filters are excluding scans and offers to clear
  them.

### Fixed

- **A test that only passed on Windows.** 0.16.0's CI failed on Linux in one
  journal-mode test, which meant to simulate an unknown filesystem but asked
  CveDeck to detect the real one -- and on Linux it found ext4 and correctly
  chose WAL. The test was wrong, not the code; the 0.16.0 image is unaffected.

---

## [0.16.0] - 2026-11-01

Nothing changes unless you turn it on.

### Added

- **Faster reads during feed refreshes, if you want them: SQLite WAL.** Set
  `CVEDECK_SQLITE_JOURNAL=wal` (or `auto`) and the dashboard keeps answering
  while a large feed write commits. Measured with disk writes throttled to
  5 MB/s during a full refresh, the slowest read went from 16.8 s to 1.7 s and
  the slowest write from 17.0 s to 7.1 s. WAL is never used with the database on
  a network filesystem (NFS, SMB/CIFS, sshfs, 9p), where it can corrupt it:
  CveDeck checks the filesystem holding `/data` and refuses, saying why. `auto`
  uses WAL only on a filesystem it knows to be local. On Windows, a Docker
  Desktop bind mount counts as network (9p); use a named volume for WAL. The
  start-up log and `GET /api/health` say which journal is in force. See
  DEPLOYMENT.md.
- **`cvedeck-admin backup <file>`.** A consistent copy of the database taken
  while CveDeck runs, integrity-checked before it is kept. It won't overwrite a
  file without `--force`. DEPLOYMENT.md's backup instructions now use it;
  copying `cvedeck.db` by hand is only safe with the container stopped.

---

## [0.15.0] - 2026-11-01

**Upgrading:** a database migration adds a table for the new kernel feeds; it
runs on start, as always. Three new outbound hosts may be contacted, each only
when your fleet runs that distribution -- see below and DEPLOYMENT.md.

### Added

- **Fedora, Arch, Oracle Linux and Amazon Linux 2023 kernels are checked.**
  These four used to say "CveDeck does not look up the kernel on this
  distribution". Each is now checked against the source that describes the
  kernel it actually ships, and every installed kernel is assessed, not just
  the running one:
  - **Fedora and Arch** against the Linux kernel's own CVE records (from the
    kernel CNA, as OSV publishes them), by upstream kernel version. A fix in
    your kernel's own stable series is listed; a fix only a newer series has
    is counted as "fixed only in Linux 7.2". Arch's `linux-zen` and
    `linux-hardened` carry patch sets of their own and say they are not
    checked.
  - **Oracle Linux** against Oracle's published advisories for your release,
    for the Unbreakable Enterprise Kernel and the Red Hat compatible kernel
    alike.
  - **Amazon Linux 2023** against the advisories its own repositories
    publish, for each kernel series (`kernel`, `kernel6.12`, `kernel6.18`).
    Amazon Linux 2 is past its end of support and says so.
- **New outbound hosts, each with an off switch.** Fedora and Arch use OSV,
  which CveDeck already contacts (`CVEDECK_UPSTREAM_KERNEL_FEED`, about
  165 MB a day while you have such a host). Oracle Linux fetches from
  `linux.oracle.com` (`CVEDECK_ORACLE_KERNEL_FEED`) and Amazon Linux 2023 from
  `cdn.amazonlinux.com` (`CVEDECK_AMAZON_KERNEL_FEED`); both requests name
  the release you run, and nothing about a host. SECURITY.md says what each
  reveals.

### Fixed

- **A scan reports the findings it stored.** The per-host count a scan
  returned -- in the toast, Scan history and `POST /api/scans` -- was the
  matcher's raw answer. It left out findings from Ubuntu's kernel feed (since
  0.10.0) and now the new feeds, and included kernel CVEs that are counted
  rather than listed. An Oracle Linux host with 2,065 stored findings was
  reported as having 2. The count is now what the host's page lists.
- **Oracle's UEK, Amazon's `kernel6.12`/`kernel6.18` and Arch's other kernel
  flavours are recognised as kernels.** They were matched as ordinary
  packages, so an Oracle host's UEK could read as clean instead of as not
  checked. Arch's `linux-lts` is now found as the running kernel too.

### Dependencies

- fastapi 0.162.0; and, for tests only, pytest 9.2.0 and hypothesis 6.170.13.

---

## [0.14.1] - 2026-10-31

### Fixed

- **Ubuntu hosts no longer report their checked kernel as unchecked.** Since
  0.10.0 Ubuntu's running kernel is checked against Canonical's feed, but the
  fleet's "kernel packages not checked" count still included it, so
  `GET /api/machines` overstated it on every Ubuntu host. The count now leaves
  out the packages of the kernel the feed checked; an older kernel still
  installed but not running is still counted, because nothing checked it.

### Dependencies

- fastapi 0.161.0, sqlalchemy 2.1.6, alembic 1.20.1, paramiko 5.1.0; and, for
  builds and tests only, vite 8.3.5 and hypothesis 6.170.6.

---

## [0.14.0] - 2026-10-24

### Added

- **Scan history.** A new **Scan history** tab lists every scan CveDeck keeps
  (the newest 100), newest first: when it ran, who started it -- you, the
  nightly schedule, or an API token -- how many hosts it covered, how it went
  ("4 succeeded · 1 failed", "Cancelled after 1 of 3") and how long it took.
  Open a row to see each host's result, its findings and what changed, with a
  link to the host. A scan still running can be cancelled from here too, and
  the tab says "running" while one is under way.
- **For scripts:** `GET /api/scans/jobs` takes `limit` (1-100, default 20).

### Fixed

- **Times are right if you are not on UTC.** CveDeck stores times in UTC but
  sent them without saying so, and the browser read them as local time. Every
  "3h ago" -- last scanned, feed age, first seen -- and the seven-day staleness
  warning was off by your offset: an hour in UK summer time, five and a half in
  India. They are now read as UTC and shown in your own time zone. The API's
  output is unchanged.

### Dependencies

- react and react-dom 19.3.1; fastapi 0.143.2; and, for tests only, vitest
  5.0.5, @testing-library/user-event 14.6.8 and hypothesis 6.170.0.

---

## [0.13.1] - 2026-10-24

The 0.13.0 image was never published: the release's vulnerability scan stopped
it, and this release carries the same changes with that fixed. See 0.13.0 below
for what is new.

### Security

- **The image's copy of pip no longer bundles compromised root certificates.**
  pip vendors its own copy of certifi, and the pinned pip 26.2.1 carried a
  version that still trusted emSign root CAs whose intermediate keys were
  compromised (GHSA-6q48-6c7w-9gw2, critical). The image now pins pip 26.2.2.
  CveDeck's own certificate bundle, which its network requests use, was already
  current, and pip is not used once the image is built.

---

## [0.13.0] - 2026-10-24 (not published as an image)

**Upgrading:** a small database migration lets scan jobs be recorded as
cancelled; it runs on start, as always.

### Added

- **Cancel a scan.** A running scan's progress line -- on the fleet view and the
  scan form, for a scan started from any page or by the nightly schedule -- now
  has a **Cancel scan** button. A scan still waiting its turn is dropped at
  once, with its credentials. A scan already running stops after the host it is
  scanning: that host finishes and keeps its results, so nothing is cut off
  mid-command, and the hosts it had not reached are left exactly as their last
  scan left them. The line reads "Stopping after web-01..." until it has.
- **For scripts:** `POST /api/scans/jobs/{id}/cancel` answers `202` with the
  job; `GET /api/scans/jobs/{id}` now says whether a job can be cancelled
  (`cancellable`) and whether it is stopping (`cancel_requested`), and hosts it
  never reached read `cancelled`. A scan started through `POST /api/scans` can't
  be cancelled (`409`): its caller is waiting for every host's result, and that
  route's response is unchanged.

### Fixed

- **The fixed version shown is the earliest one, by the distribution's own
  version rules.** When OSV's records for a CVE disagreed on the fix, CveDeck
  picked one by comparing the text, which put `1.10` before `1.9`. It now
  compares the way `dpkg` does on Debian and Ubuntu and the way `rpm` does on
  Red Hat, Rocky Linux, AlmaLinux, SUSE and openSUSE. Some findings may show a
  different, earlier fixed version after their next scan; they are the same
  findings, so nothing is reported as new or resolved. The remediation command,
  which upgrades the package, is unchanged. Alpine and Wolfi keep the previous
  order.

---

## [0.12.0] - 2026-10-18

### Added

- **Scheduled scans.** CveDeck can rescan your hosts every day on its own, so
  new vulnerabilities -- and newly exploited ones -- show up without anyone
  clicking. Switch it on in **Settings → Scheduled scans** and pick a time; it
  is off until you do. It uses the server-managed SSH key, since credentials
  are never stored, and scans only hosts that key has already reached: a host
  you scan with a password is left out rather than failing every night. A host
  joins the schedule the first time a scan reaches it with the key. The time is
  the server's local time (set `TZ`; Settings shows the zone). If CveDeck is
  down at the scheduled time it scans once when it is back that day. Settings
  shows the next run, the last one, and why a run did not scan when it did not.
  See DEPLOYMENT.md.
- **Settings without sign-in.** Settings used to appear only for a signed-in
  account, so an instance run with `CVEDECK_AUTH=off` could not reach it. It is
  now there whenever sign-in is off too (not in demo mode), with the schedule
  and the pinned host keys; the password and token panels still need an
  account.
- **For scripts:** `GET` and `PUT /api/scan-schedule`.

---

## [0.11.0] - 2026-10-18

**Upgrading:** keep a single uvicorn worker (the image's default). Scans are now
queued inside that one process, and a second worker would run them side by side
and mark the first's running scans as interrupted. A database migration adds two
tables for scan jobs; it runs on start, as always.

### Added

- **Scans run in the background, with progress.** Starting a scan, or a fleet
  re-scan, no longer holds the page on "Scanning..." for minutes. The scan is
  queued at once, and the scan form and the fleet's re-scan bar show where it
  is -- "Scanning 2 of 5: web-01". It carries on if you open another page, and
  a reload picks it back up. The same toasts as before report the result.
- **Scans run one at a time, oldest first.** A scan started while another is
  running waits its turn instead of being refused, so two scans of the same
  host can no longer overlap. This replaces 0.10.4's "already being scanned"
  refusal.
- **For scripts:** `POST /api/scans/jobs` queues a scan and answers `202` with
  a job id; `GET /api/scans/jobs/{id}` reports each host as queued, running or
  done, with its outcome; `GET /api/scans/jobs?active=true` lists jobs still
  under way. The newest 100 jobs are kept.

### Changed

- **`POST /api/scans` is unchanged** -- the same request, answered with the
  same response when its scan is done -- but it now waits for any scan queued
  before it. Only callers of this route need a long proxy read timeout; the
  dashboard no longer does (see DEPLOYMENT.md).
- **A restart stops queued and running scans.** Credentials are never written
  down -- they wait for their scan in memory -- so a scan the restart caught
  cannot be resumed. It is marked *interrupted*, with the reason, rather than
  left showing as running.

### Fixed

- **Duplicate advisories are now merged the same way every time.** 0.10.4 made
  this independent of the order OSV's answers arrive in, but two records alike
  apart from one naming its severity band and the other leaving it to its
  score could still go either way. What a finding showed did not change; the
  property now holds.

---

## [0.10.4] - 2026-10-17

0.10.3 let writes overlap instead of failing. This release fixes the two
things that could then go wrong, shortens the longest write that was left, and
fixes a long-standing bug its own testing turned up.

### Fixed

- **Whether a finding shows a fix no longer changes from scan to scan.** When
  OSV published more than one record for a CVE and package, which one CveDeck
  kept depended on the order the answers came back in -- and they come back
  from many threads at once. Scanning one unchanged Ubuntu host repeatedly
  showed between four and eight of its openssh findings as fixable, and their
  severities moved too, so findings jumped between *Ready to fix* and *Pending
  vendor patch* for no reason. This has been the case for many releases. Now a
  finding keeps a fix if any record names one, and the most severe rating any
  record gives; four scans of that host now agree exactly, with nine fixable.

- **A sync no longer loses a change made while it runs.** With an online
  database configured, a scan that recorded a host's new status during a sync
  had it marked synced without it ever being sent, so the online copy kept the
  old one; and a scan that replaced a host's findings during a sync made the
  sync fail. A row that changes mid-sync now stays pending for the next run,
  and one that disappears is not an error.
- **A host is scanned by one request at a time.** Two overlapping scans of the
  same host -- a double-click, or a fleet rescan started while that host was
  still being scanned -- could record the wrong new and resolved counts in its
  scan history. A scan that names a host already being scanned is refused with
  a message naming it; other hosts are not held up.
- **Each threat-intel feed is saved on its own.** A full refresh wrote all its
  feeds in one transaction, and anything else that wrote meanwhile waited for
  it: 9.4 seconds on a fast disk, and 26 seconds -- four short of a 503 -- with
  the disk slowed to 5 MB/s. Saving each feed separately cut the longest wait
  to under a second in both.
- **A busy PostgreSQL database is reported as busy** -- 503 with `Retry-After`,
  as SQLite already was -- for lock timeouts, serialization failures and
  deadlocks.

### Known

- On slow storage, the dashboard can still pause for up to about 20 seconds
  while the daily Ubuntu kernel feed is saved: SQLite holds readers back while a
  large write commits. Nothing fails, and 0.10.3 behaved the same. SQLite's
  write-ahead log would remove the pause, but it does not work on a network
  share, which is where some homelabs keep `/data`; it is being looked at on its
  own.

---

## [0.10.3] - 2026-10-15

### Fixed

- **A scan no longer locks every other change out.** SQLite allows one writer
  at a time, and a scan held the database's write lock from its first second
  to its last -- every SSH session and advisory query, up to the request
  timeout. Anything else that wrote meanwhile failed with HTTP 500 after five
  seconds: a second scan, enrolling a discovered host, a remediation note, the
  daily feed refresh, and with sign-in on, a page load that falls due to
  refresh its session (at most once every five minutes). A scan now
  saves each host as it finishes it, and writes nothing while it waits on the
  network. The fleet view shows a new host as *Never scanned* until its first
  scan completes.
- **A feed refresh no longer holds the lock while it downloads.** KEV was
  written before EPSS and Canonical's kernel feeds were downloaded, in one
  transaction, so the same 500 could hit anything written during a refresh --
  including the scan that first showed this, five seconds after a fresh start.
  Every feed is now downloaded before anything is written. A failed download
  still never replaces a good cache. Holding the feeds until then costs about
  36 MiB more at the refresh's peak (292 to 328 MiB, measured with Canonical's
  feed parsed in full).
- **A busy database is reported as busy.** Writes now wait 30 seconds for the
  lock instead of five, and a request that still cannot write gets HTTP 503
  with `Retry-After` -- "try again in a few seconds" -- rather than a 500.

### Changed

- pydantic 2.14.1 and hypothesis 6.169.0 (Dependabot #33), trialled in a
  scratch copy first; every test passes and the update adds no package.

---

## [0.10.2] - 2026-10-15

### Changed

- FastAPI 0.143.0, pydantic 2.14.0, SQLAlchemy 2.1.4 and hypothesis 6.168.5
  (Dependabot #32), and vite 8.3.4, vitest 5.0.3 and @vitejs/plugin-react
  6.1.2 (Dependabot #31). FastAPI 0.143 makes its OpenTelemetry export opt-in;
  CveDeck ships neither the OpenTelemetry SDK nor an exporter and sets no
  endpoint, so nothing was exported before and nothing is now. Both sets were
  trialled in a scratch copy first; every test passes, and the frontend
  lockfile changes versions only and gains no install script.

---

## [0.10.1] - 2026-10-03

### Fixed

- **A new Ubuntu release's kernel is checked in its first scan.** The Ubuntu
  kernel feed was refreshed for the releases the fleet already ran, so the
  first host of a new release -- the first 24.04 machine, say -- read "feed not
  fetched yet" until the next scheduled refresh, up to a day later. A scan that
  meets an Ubuntu release with no fresh feed now fetches it there and then, once
  per release per batch, and checks the kernel in the same scan. A failed fetch
  leaves the scan whole and the kernel saying why; it is not retried for every
  host. Never when the feed is switched off, nor in demo mode.

### Added

- **Old kernels get a command, not just advice.** When kernels nothing runs
  carry CVEs, the kernel card now offers the distribution's own way to remove
  them -- `apt autoremove --purge`, `dnf remove --oldinstallonly`, `zypper
  purge-kernels` -- each of which keeps the running kernel and the newest. apt
  also offers other packages nothing depends on, and the card says to review
  its list. Alpine and Arch replace the kernel in place, so nothing is offered.

---

## [0.10.0] - 2026-10-03

**Upgrading: Ubuntu hosts' kernels are checked from this release on.** A new
feed is fetched, once a day, for each Ubuntu release the fleet runs:
Canonical's OVAL CVE feed, from `security-metadata.canonical.com`. Nothing
about a host is sent, but the request names the release.
`CVEDECK_UBUNTU_KERNEL_FEED=off` turns it off. The first refresh after
upgrading fetches it; the next scan of each Ubuntu host checks its kernel. The
migration (`a7c2e9d4b1f6`) adds one table and runs on start-up.

### Added

- **Ubuntu's kernel is checked against Canonical's own feed** (Req 12.11).
  OSV's answer for an Ubuntu kernel runs to gigabytes, so 0.9.0 left it
  unchecked. Canonical's per-release feed is 11.9 MB for 22.04; it is
  streamed (144 MB, 23 s) into one compressed table per kernel flavour, and a
  scan checks the running kernel against its own flavour locally. Canonical
  rates every kernel CVE, so they carry a severity. Measured on the real feed
  for the generic 22.04 kernel: 5.15.0-25 has 10,704 applicable CVEs, 6,450 with
  a fix, which are listed; the current 5.15.0-198 has 4,254 with no fix, which
  are counted (Req 12.9).
- **The machine page says why a kernel was not checked**: feed off, not
  fetched yet or stale, release unknown or out of support, running kernel
  unknown or not from a package, flavour not in the feed, or not scanned since
  the feed arrived. On Ubuntu it also says only the running kernel is checked.
- Each Ubuntu release's feed appears with the others, as "Ubuntu 22.04 kernel".

### Security

- **Better than reading the feed as written, in two places.** The kernel
  flavour comes from the running image's package, not from `uname -r`: on 22.04
  the generic and RISC-V kernels share a `uname` pattern, and every host would
  otherwise carry the RISC-V kernel's CVEs. And the image's installed package
  version is compared with each fix, not the fragment of `uname -r`: compared
  that way, a host running exactly the fixed kernel reads as vulnerable.
- **A feed that changes shape is refused, not believed.** Only the shapes found
  in the real 22.04 and 24.04 feeds are accepted; anything else fails the
  refresh and keeps the previous table, and the kernel reads as not checked.
- **A healthy kernel feed cannot stand in for exploit data.** Whether the fleet
  view shows exploitation is decided on the KEV and EPSS feeds alone; counting
  any usable feed would have shown "0 exploited" with no catalogue behind it.

### Changed

- FastAPI 0.142.1, uvicorn 0.54.0, SQLAlchemy 2.1.1, hypothesis 6.168.3
  (Dependabot #28), and vitest 5.0.2 (Dependabot #27), each trialled in a
  scratch copy first.
- The counted kernel CVEs now name every kernel that was assessed, so a kernel
  with nothing counted and one that was not assessed read differently.

---

## [0.9.1] - 2026-10-03

### Changed

- **Kernel lookups take two-thirds the time and three-quarters the memory.**
  Measured with the real client on an old Debian 12 kernel, 8,180 advisories,
  identical results before and after: 95 s and 286 MB at peak, now 61 s and
  221 MB. Each OSV record is cut down to what matching reads as its page
  arrives -- the enumerated affected-version lists were most of the answer --
  and the re-read of a paged release answer now runs alongside the full fetch
  instead of before it.

- SQLAlchemy 2.1.0 and hypothesis 6.168.1 (Dependabot #26), and vite 8.3.1
  (Dependabot #25). SQLAlchemy 2.1 is a minor release and was trialled in a
  scratch copy first; every test passes, the migration tests included, and the
  frontend lockfile gains no install script.

### Fixed

- **A fix in another release is named as people write it.** A fix note read
  "upstream fix in Red Hat:enterprise_linux:10.2: 0:6.12.0-211.58.1.el10_2";
  it now reads "upstream fix in RHEL 10.2: 6.12.0-211.58.1.el10_2". Red Hat's
  extended-support streams read "RHEL 9.2 EUS" and so on. Display only: which
  release a host is, and which advisories are filtered, is unchanged.

---

## [0.9.0] - 2026-10-02

**Upgrading: the first scan after this release will report kernel findings on
Debian, RHEL, Rocky, AlmaLinux, SUSE, openSUSE and Alpine hosts. They were always
there.** 0.8.15 matched every package by its source except the kernel, and each
host said so. The kernel is now matched too, and the machine page shows it apart
from everything else. Ubuntu's kernel is the exception, and its hosts still say
their kernel was not checked. The migration (`f3d9a1c5e7b2`) adds one nullable
column and runs on start-up.

### Security

- **An answer OSV sends in pages is read to the last page.** OSV splits a large
  answer into pages and says so; the client read the first and stopped, and a
  first page looks exactly like a complete answer. Every page is now read, and a
  page that fails -- or an answer past a fixed ceiling -- makes the whole lookup
  unanswered rather than the part that arrived (Req 2.9). A paged answer about
  the host's own release is read in full too, because leaving it unknown
  switched off the release filter (Req 14.7) for exactly the largest answers.

- **The kernel is matched against its advisories** (Req 12.5). It is asked
  under its source, `linux`, wherever that is practical -- measured against live
  OSV for an old kernel: Debian 12's answer is 9,171 advisories in 5 pages
  (56 MB), RHEL, Rocky, AlmaLinux, SUSE and Alpine a page or two. A signed
  kernel image is asked under the source it wraps: Debian's `linux-signed-amd64`
  has no advisories of its own.

- **Ubuntu's kernel is not, and says so.** Each Ubuntu kernel advisory lists
  every Ubuntu kernel flavour, and the answer for one 22.04 kernel was still
  arriving after 51 pages and 3.5 GB. Hosts matched against a tracker their
  kernel was not built from (Arch, Fedora, Oracle Linux, Amazon Linux) are not
  either. Their pages state that the kernel was not checked.

- **What the host can fix is listed; the rest is counted.** Measured with the
  real client against live OSV, an up-to-date Debian 12 kernel matches 2,319
  kernel CVEs: none fixable in Debian 12 -- 2,187 fixed only in Debian 13, 132
  fixed nowhere -- and Debian publishes no severity for any kernel CVE. A kernel
  from early 2024 matches 8,137. A kernel CVE is a finding where the host's
  release has a fix, where it is known exploited, or where its exploitation was
  not checked; the rest are counted per installed kernel and the machine page
  states them, by where their fix is (Req 12.9). An unscored kernel finding
  ranks after every scored one -- under the userland rule thousands would sit
  above every High -- and known exploitation still ranks first (Req 12.10).

- **A kernel lookup that fails costs the kernel, not the scan** (Req 12.7). The
  kernel is asked apart from everything else. If its answer fails, the userland
  findings are kept, the scan is marked partial, and -- as for any partial scan
  -- the kernel findings it could not re-check are kept rather than resolved.

### Added

- **Kernel matching takes time on Debian.** The first host scanned with an old
  Debian kernel waits about 100 seconds for the answer (thousands of
  advisories across several pages); every other host on the same kernel
  version in that scan reuses it.

- **Which installed kernel is running** (Req 12.6). `uname -r` has been
  collected since Req 12 and is now compared with each installed kernel, per
  package manager, against real package lists from Debian, Ubuntu, Rocky,
  AlmaLinux, Alpine, openSUSE and Arch. Every kernel finding says whether it is
  in the running kernel. A host that did not report its kernel has every kernel
  finding treated as live; a container, whose running kernel is its host's,
  says the running kernel was not checked.

- **A kernel card on the machine page** (Req 12.8): the running kernel, how many
  CVEs are in it and how many of those are known exploited, and the one action
  that fixes them. That is a reboot when the kernel a reboot would bring up is
  already installed and does not have the finding -- an upgraded host that was
  never rebooted is told to reboot, not to upgrade again. Otherwise it is an
  upgrade and a reboot, and on Debian the command upgrades the metapackage
  (`linux-image-amd64`): a fixed kernel arrives under a new package name, so
  upgrading the installed one does nothing. CVEs only in kernels installed but
  not running are counted separately and sort after live findings.

- **A Kernel / Userland selector** on the findings list, and `is_kernel` and
  `kernel_running` on every finding, in the API and the CSV export. Kernel
  findings stay in every total. `GET /api/machines/{id}/kernel` lists a host's
  installed kernels.

### Fixed

- **Two installed kernels of the same name are two kernels.** RPM and SUSE
  install each kernel beside the last as `kernel-core` or `kernel-default`, and a
  finding was identified by its CVE and package name alone -- so a CVE in both
  would have been one finding against whichever came first. A kernel finding is
  now identified by version as well.
- The host's bulk fix plan leaves the kernel out and says where its fix is,
  rather than offering an `--only-upgrade` line that cannot bring a newer kernel.
- The stored inventory's running kernel and pending-reboot state were never read
  back. Nothing used them until now; they are read now.

### Changed

- The demo fleet carries kernels: one host upgraded and not rebooted, one with
  an old kernel still installed, and an Ubuntu host whose kernel is not checked.

---

## [0.8.15] - 2026-09-25

**Upgrading: the first scan after this release will report many more
findings. They were always there.** CveDeck had only ever asked about packages
by their binary name, and the distributions publish advisories under the
source package. On out-of-date test hosts scanned end to end, the same hosts
went from 38 findings to 204 (Debian 12.0), 36 to 235 (Ubuntu 22.04), and 6 to
22 (Alpine 3.18.0) -- and not one finding the previous release reported was
lost. Scan history marks the new ones as new, which is true: nothing on the
host changed, the question did.

### Security

- **Packages are looked up under the name the distribution publishes them
  under.** OSV has 46 advisories for Debian 12's `glibc` at 2.36-9 and none for
  `libc6`, the binary actually installed; 51 for `openssl` and none for
  `libssl3`. A library was checked only when some binary happened to share its
  source's name, and glibc never was -- so CVE-2023-4911, the glibc root
  escalation known as Looney Tunables, was never reported on any Debian or
  Ubuntu host. The collector now records each package's source package and
  source version (dpkg, rpm, apk and pacman all report them), and every package
  is asked about under its source *and* its own name: Debian, Ubuntu, Alpine,
  Rocky and SUSE publish under the source, AlmaLinux sometimes under the binary,
  and asking under only one kind loses the other's (Req 1.12, 2.8).

- **A CVE is one finding per source package, however many binaries it ships
  as.** It is reported against one representative installed binary -- the one
  named like the source when there is one, so a finding already matched through
  it keeps its history -- and the finding lists every installed binary of that
  source. The fix commands, the host's fix plan and the CSV export name them
  all: upgrading `libc-bin` alone leaves `libc6` vulnerable. The blast radius is
  what depends on any part of the source (Property 17). Checked end to end:
  running the generated command on a test host upgraded both glibc binaries and
  the rescan resolved every glibc finding.

- **RPM versions carry their epoch.** The rpm query dropped it, so every fix
  published as `1:3.0.7-...` compared as newer than any installed version. On
  a Rocky 9 host 21 CVEs were reported against packages already past their fix,
  each checked version by version; an AlmaLinux 9 image reported 89 advisories
  where 18 are real. All are gone.

### Documented

- **The kernel is not checked yet, and each host now says so.** The kernel's
  source has thousands of advisories per release and OSV pages the answer, so
  it gets its own release. Until then each host's page states how many kernel
  packages were not checked, and `GET /api/machines` reports
  `kernel_packages_unchecked` -- a kernel with no findings no longer reads as a
  clean one (Req 12.5).

### Changed

- React 19.3, and psycopg 3.3.6 (Dependabot #24, #23). React 19 was trialled in
  a scratch copy first: the type check, every frontend test and the build pass
  unchanged, and the lockfile gains no install script.
- The sync to an online database now carries each package's dependencies, which
  it had silently dropped since they were added, and its source.

---

## [0.8.14] - 2026-09-24

0.8.13 hardened what a scanned host, a browser and an anonymous visitor could
reach. This release turns the same question on everything else that comes in
from outside: the actions that build and publish the image, the intel feeds,
and the one page that called a third party.

### Security

- **The release pipeline trusts nothing that can be moved under it.** The
  release job holds the token that publishes the image every user installs, and
  it ran eight third-party actions by movable tag. Every action in both
  workflows is now pinned to a full commit SHA, with the release in a comment
  that Dependabot updates alongside it. The release builds cold -- it no longer
  reads the cache CI writes from every pull request -- and a dispatch tag
  reaches the shell only through the environment, validated as `vX.Y.Z`, never
  expanded into the script. Checkouts no longer keep the job's token.
  `tests/test_workflow_pins.py` holds all of it.

- **The image is scanned before it is published, and signed after.** Trivy
  scans the built image; a critical vulnerability with a published fix stops the
  release. The pushed image carries BuildKit provenance, an SBOM, and a
  Sigstore-signed build-provenance attestation. Verify it with
  `gh attestation verify oci://ghcr.io/reprodev/cvedeck:0.8.14 --owner reprodev`
  -- see DEPLOYMENT.md, "Verifying the image". CI runs the same scan over
  critical and high findings, as advice.

- **The intel feeds are bounded.** Every client read its whole response into
  memory, and EPSS gunzipped it with no limit, so a compromised mirror or a
  misconfigured feed URL could send a small file that expanded until the process
  died. Responses are now read up to a ceiling counted after decoding, and the
  gunzip stops at its own. The ceilings were set from measurement and sit far
  above real data -- the largest OSV answer found was 61 MB, for the kernel on
  Ubuntu 22.04. EPSS redirects stay on, because its "current" URL redirects to a
  dated file, but only to the host that was asked. A breach is a failed refresh
  that keeps yesterday's cache, or an OSV lookup reported as unanswered -- never
  an empty answer (Req 10.18).

- **A collector with no host-key store refuses instead of trusting.** The
  fallback was paramiko's `AutoAddPolicy`, which accepts any key from anyone.
  Every production path passes a store, but the scanner engine's default
  collector did not. It now refuses any unknown host before sending a
  credential, and nothing in the application may construct `AutoAddPolicy`
  (Req 17.12).

### Removed

- **The Swagger page at `/api/docs`.** It loaded its code from jsDelivr, so every
  visit told a third party the address of the instance and that it runs
  CveDeck. Nothing in the product used it. `/api/openapi.json` remains, behind
  sign-in, for scripts and for any API tool you run yourself; every response now
  carries one strict content policy with no exception (Req 16.21).

### Fixed

- **A slow resolver can no longer hold a discovery sweep.** Reverse-DNS lookups
  had no timeout; they now give up after two seconds and the host is listed
  without a name (Req 8.13).
- **A manual release dispatch built images with no version tags.** On a
  `workflow_dispatch` the ref is a branch, so the semver tags came out empty; the
  validated tag is now passed explicitly.

### Changed

- `Verify-Release.ps1` now sends every demo write and requires a refusal, and
  checks the image's content policy, the absent Swagger page and the absent curl.

---

## [0.8.13] - 2026-09-24

A release with no features in it. The lock -- sign-in, sessions, tokens, pinned
host keys -- held up to a full review; what did not were the doors around it:
the routes a demo left open, what a scanned host was allowed to send back, the
commands handed to an operator's root shell, and what a browser was never told.

### Security

- **Demo mode is read-only, for every route at once.** A demo needs no login,
  and through 0.8.12 four write routes had no demo guard: remediation add and
  update, the sync, and discovery enroll. Enroll upserts, and overwrote an
  existing machine's hostname, platform and scan status, so any visitor could
  rewrite the seeded fleet for every visitor after them. Refusals were per
  route, which is how 0.8.8 and 0.8.9 each missed one too; they are now attached
  to the routers as a whole, like the login gate, so a route added later is
  refused without being named. A test walks every route with an empty body and
  asserts the refusal (Req 15.9).

- **Copyable fix commands quote every name that came off a scanned host.** The
  upgrade, purge and check commands copied into a root shell interpolated the
  package name unquoted, and a crafted version string can end up inside that
  name. Names are now quoted the way `shlex.quote` does -- an ordinary name
  stays bare, so commands read as before -- with a PowerShell equivalent for
  Windows ids. Host-derived text in the fix script's comment lines loses its
  line breaks, and a control character in a name becomes `?`. Property-tested
  against a strict shell word splitter over arbitrary Unicode (Req 14.10).

- **What a scanned host sends back is bounded.** Remote output was read to EOF
  with no size limit, and the 45-second timeout applied per read, so a host
  trickling a byte at a time held a scan open indefinitely. Commands now stop at
  32 MiB and 180 seconds, enforced by closing the channel rather than by a clock
  a blocked read never returns to, and either bound fails the scan with the
  reason -- never a truncated inventory, which would report every finding past
  the cut as resolved (Req 1.11).

- **Security headers on every response.** There were none. The dashboard now
  runs under a content policy allowing nothing but itself -- no CDN, no inline
  script or style -- with framing denied, no referrer, `nosniff`, and a
  permissions policy (Req 16.15).

- **With login off, a request from another site is refused.** The cookie
  Origin check never ran without a session, so any page a user visited could
  POST to an instance running with `CVEDECK_AUTH=disabled`. A state-changing
  request whose `Origin`, `Referer` or `Sec-Fetch-Site` names another site is
  now refused; one that names nothing, which is every script, is still served.
  `CVEDECK_CORS_ORIGINS=*` is refused at start-up (Req 16.16).

- **`CVEDECK_ALLOWED_HOSTS`, against DNS rebinding.** An Origin check cannot
  see a rebinding page, which the browser thinks is same-origin; the `Host`
  header can. Set the names you reach CveDeck by and any other gets a 400.
  Loopback always passes, so health checks keep working. Off by default, since
  defaulting it on would break every install reached by an unlisted name, and
  the log warns while login is off and it is unset (Req 16.17).

- **Sign-in attempts with made-up usernames are throttled.** The throttle keyed
  on address and username, so a new username each time never tripped it -- and
  each attempt costs a full scrypt verification, about 32 MiB, by design. Failures
  now also count per address, with a looser limit of 20, and at most four
  verifications run at once (Req 16.20).

- **`cvedeck-admin reset-password` revokes every API token.** It is the
  recovery after a compromise and it ended sessions only, so a token planted by
  whoever got in survived it (Req 16.12). **Settings** gains **Revoke all
  tokens** (Req 16.18).

- **A 422 no longer echoes the rejected value.** FastAPI's default returned it
  as `input` -- for an oversized private key, or a scan target missing its id,
  that was the key or the password. Requests also gain upper bounds on every
  list and string a caller controls, and ports outside 1-65535 are refused
  (Req 16.13, 16.14).

- **The container writes its data readable by its own user only.** The
  database -- the fleet's inventory, token hashes, host-key pins -- was written
  `0644`. The entrypoint now sets `umask 0027` and closes the volume to other
  users on every start, fixing files an older release left open. `PUID=0` and
  `PGID=0` are refused, as is a `CVEDECK_DATA_DIR` inside the image.

### Added

- **A security log.** `app.security` lines record each scan, sweep and
  connection test with who asked, from where and whether the server's SSH key
  was used; each forgotten host key; refused cross-site requests; unknown or
  revoked tokens; and throttled sign-ins. No credential appears in any of them
  (Req 16.19).
- **`BIND_ADDR`** in the compose file and `.env.example`. The default stays
  `0.0.0.0`; the docs now say that Docker's port publishing bypasses ufw.

### Changed

- **The compose file runs least-privilege**: `no-new-privileges`, every
  capability dropped and six added back (`CHOWN`, `DAC_OVERRIDE`, `FOWNER`,
  `SETUID`, `SETGID`, `NET_RAW`), a pids limit. Discovery's ICMP was verified
  working under it. The admin-password secret its comments referred to now has
  the `secrets:` blocks to go with it.
- **curl is gone from the image**; the health check is a Python probe.
- **No dependency install script runs** during the image build or `install.sh`,
  which runs as root. `install.sh` pins pip like the Dockerfile.
- **The systemd units** add `UMask=0077`, `ProtectClock`, `ProtectHostname`,
  `ProtectProc=invisible`, `RestrictRealtime` and `SystemCallArchitectures`.
- **The nginx example** adds HSTS, TLS 1.2+ and `server_tokens off` -- and only
  those, since CveDeck now sends its own content policy.

### Documented

- **WinRM is not usable yet, and SECURITY.md now says so.** It claimed a Windows
  connection test "does connect". It does not: the session is built with equal
  read and operation timeouts, which pywinrm 0.5 rejects before any traffic, so
  no password is ever sent. The collector also turns certificate validation
  off. Both are left for the release that brings Windows matching, and are
  listed under known limitations until then.

---

## [0.8.12] - 2026-09-22

The git hooks are the project's primary guard against publishing a secret, and
nobody had turned the last three releases' question on them: does this check see
what it claims to see? It did not, in two separate ways.

### Fixed

- **A secret added and then deleted was never caught on push.** The pre-push
  content scan used `git diff BASE LOCAL_SHA`, which compares two *trees* -- so a
  file added in one commit and removed in the next nets out to nothing and was
  never examined. That is exactly the case the check was written for, and both
  `AGENTS.md` §6 ("history included") and
  `docs/SCANNING_PROVENANCE_AND_METHODOLOGY.md` ("a secret removed in a later
  commit still leaks") described the behaviour correctly while the code did not
  have it, from 0.6.0 until now.

  It scans per-commit patches across the pushed range instead, so a secret is
  caught by having been committed rather than by surviving to the tip. Verified
  both ways in a scratch repository: a private key block and a forbidden
  filename, each added and deleted before pushing, pass the old hook and are
  refused by the new one -- on a first push against the empty tree as well as an
  incremental one.

### Changed

- **The hooks no longer publish this repository's release machinery.** More than
  half of `pre-push` implemented a workflow specific to one machine -- a private
  staging folder, a clean room that only receives snapshots, the roles that tell
  them apart, the release identity, version consistency and the spec-citation
  gate. None of it does anything in a contributor's clone, and a public
  repository has no reason to carry a description of how one maintainer's disk
  is arranged.

  What stays published is the half that is useful anywhere: the credential,
  filename and content scanning, on commit and on push. The rest moved to an
  untracked local overlay, `.githooks/local-policy.sh`, which the tracked hooks
  source when it exists and are complete without -- the same shape as the
  `local-denylist` that has always worked this way, and for the same reason.

- **`CONTRIBUTING.md` no longer promises a gate contributors do not get.** It
  said the hooks "refuse to push a branch whose tests are red or whose version
  strings disagree". Both checks only ever ran when pushing to this project's
  own remote, so a contributor's clone had neither. It now says what the hooks
  actually do, notes that CI runs both suites and the image build on every pull
  request, and says where the release checks went so that a reader who goes
  looking does not conclude something is missing from their clone.

---

## [0.8.11] - 2026-09-22

0.8.10 fixed three guards that could not see what they guarded. This release is
what happened when that question was asked of the checks themselves: two of the
design-language guards were selecting their subjects by whether those subjects
already complied, the fleet table was making the same claim the host page had
just stopped making, and the demo could not show the state 0.8.10 added.

### Fixed

- **The fleet table no longer clears a host holding unchecked findings.** The
  Exploited column gated its zero on fleet-wide feed health, which answers a
  weaker question than the column asks: a host re-scanned while a feed was down
  carries findings nobody checked, however healthy that feed looks afterwards.
  Such a host showed a confident **0** -- the same claim the host page stopped
  making in 0.8.10, one level up, and 0.8.10's own notes described this view as
  "already strict". It is strict about the feed, not about the host.

  The column now carries the same four states as the host page: a count when
  something is confirmed, a plain zero only when every finding was checked,
  **0 so far** when some were and none are listed, and a dash when none were
  checked at all -- because "0 so far" implies somebody asked, which on a host
  where nobody did is its own small untruth. `GET /api/machines` carries
  `kev_unchecked_count` so the distinction is available to anything reading the
  API (Req 10.16).

- **Three tables were outside the mobile card system, with labels nothing read.**
  The discovery sweep's host table and both of Settings' -- API tokens and pinned
  host keys -- carried correct `data-label` attributes that did nothing, because
  only `.table-container` prints them at phone width. All three now reflow into
  cards like every other table.

- **The guard that should have caught that was selecting on compliance.** Its
  scope test was `if (!text.includes("table-container")) continue;` -- so a table
  was examined only once it was already inside the card system, and every table
  left out of it was exempt precisely because it was the offender. It selects on
  `<table` now, and a companion check requires every table to be in the card
  system at all.

- **The emoji guard never read the stylesheet.** It scanned the components and
  not `index.css`, which is the one file that can inject a pictograph by
  `content:` and so bypass the palette by construction -- the exact reasoning in
  the guard's own header comment. There were none; the hole is closed while it is
  still empty.

- **Two findings with no CVSS score compared as `NaN`.** `compareBySeverity`
  returned `(b ?? Infinity) - (a ?? Infinity)`, and every finding in the Unscored
  band lacks a score by definition, so every comparison within that band produced
  one. It behaved correctly only because `Array.prototype.sort` coerces a NaN
  comparison to zero. The ordering rule it implements -- a finding whose advisory
  published a band but no number leads its band rather than falling to the bottom
  (Req 10.11) -- had no test at all: inverting it left every suite green. Both are
  now explicit and both are pinned.

### Added

- **The demo shows a partially checked host.** 0.8.10 introduced the state and
  the fixture could not produce it: every seeded host either had confirmed
  exploited findings or had never been checked. `cache-01.lan` is now a host
  scanned again while the KEV feed was unusable -- the findings it already had
  are enriched, the ones that scan added were never checked, and those are the
  four this catalogue lists as exploited. So every count that can honestly be
  computed about it reads zero while the host genuinely carries exploited
  findings, which is the case worth being able to see (Req 10.16, 15.6).

- **Contributors are told how their change gets published.** The publishing
  model means a contributor's commit cannot survive into this repository's
  history: it is a snapshot, re-authored, and the push hooks enforce the release
  identity. `CONTRIBUTING.md` now says so plainly, along with the credit that is
  actually on offer -- by name in this changelog -- rather than leaving it to be
  discovered after the work is done.

### Changed

- **Dependabot groups React with its own renderer and types.** A major update
  moved `react` and `@types/react` to 19 while leaving `react-dom` and
  `@types/react-dom` at 18, and `@types/react-dom@18` peer-requires
  `@types/react@^18` -- so the branch could not install and CI failed before a
  test ran. The failure read as "React 19 is hard"; it was a group that split a
  set which must move together. Majors are included in that group deliberately,
  unlike every other group here, because a major is exactly when the set must not
  be split.
- **A jsdom major is ignored, with the reason recorded.** jsdom 30 drops Node
  24.0 through 24.14 for no security benefit. That was decided once and re-made
  weekly, because nothing told Dependabot.
- Dependencies: alembic 1.20.0, SQLAlchemy 2.0.54, uvicorn 0.53.0, psycopg 3.3.5,
  hypothesis 6.168.0, fast-check 4.10, vitest 5.0.1, `@testing-library/user-event`
  14.6.7. TypeScript 7 and React 19 are deliberately not taken here; each is its
  own change.

---

## [0.8.10] - 2026-09-22

0.8.9 said the demo "never touches the network" and that its guard covered
every trigger "regardless of how it was triggered". Neither was true: the check
sat one call after the download. This release moves it, and fixes two places
where a missing answer could be read as a good one -- the failure this project
exists to prevent, found in its own dashboard.

### Fixed

- **A host with mostly unchecked findings no longer reports a clean bill of
  health.** The host page's summary asked whether *any* finding had been checked
  against CISA's catalogue. One checked-and-absent finding among forty unchecked
  ones therefore printed a confident **"None actively exploited"**, with the
  tooltip "No findings on this host appear in CISA's KEV catalogue" -- directly
  above a table that correctly showed those forty as *unknown*. The summary and
  its own table disagreed, and the summary is the part anyone reads: nobody
  audits a host row by row to check whether the headline is entitled to its
  confidence.

  A host is now presented as clear only when **every** finding on it was
  checked. A partially checked host says how far it got -- "1 of 41 checked --
  none exploited so far" -- and carries the quiet styling of an unknown rather
  than the settled styling of a clear one, because the styling is read before
  the words are. The decision moved into one helper next to the per-row
  classifier, so the two cannot drift apart again (Req 10.16).

- **An emptied catalogue can no longer report itself usable.** The
  unchanged-feed short-circuit added in 0.8.9 guarded on a record count taken
  from the feed's own refresh row -- a column written by the same statement that
  writes the digest, so it agrees with the digest whatever the catalogue
  actually holds and can witness nothing. A catalogue emptied underneath it (a
  partial restore, a prune that did not know about `feed_refreshes`) would match
  the digest, report `unchanged`, read as usable, and then stamp every stored
  finding as **not exploited** on the authority of no catalogue at all. The
  guard now counts the rows (Req 10.17).

- **Demo mode refuses a feed refresh before downloading it, not after.** This is
  the half of 0.8.9 that did not land. `refresh_all()` ran first and the demo
  check came after it, so only the reapply was skipped: both feeds were still
  downloaded and both catalogues still deleted and re-inserted. Three
  consequences, all of which 0.8.9's notes claim were closed:

  - `docker exec cvedeck cvedeck-admin refresh-feeds` -- which `DEPLOYMENT.md`
    and the shipped systemd unit tell operators to put on a timer -- replaced
    the demo's fictional KEV catalogue and EPSS set with the real ones.
    Permanently: re-seeding is guarded on an empty fleet, so nothing restores
    them.
  - It recorded a payload digest with no reapply behind it. Switching
    `CVEDECK_DEMO_MODE` off on that data directory then left the next genuine
    refresh matching that digest, reporting `unchanged`, and skipping the
    fleet-wide reapply -- so stored findings were never reconciled with the
    cached catalogue, self-healing only when upstream next moved.
  - The unauthenticated download amplifier survived inside the container.

  The check is now the first thing the function does, and its position is
  written into the requirement rather than left as an implementation detail: a
  guard downstream of the side effect it exists to prevent is not a guard
  (Req 15.8).

- **`cvedeck-admin refresh-feeds` says when it declined.** It previously printed
  an ordinary `kev: ok, 1687 records` after replacing the fixture, so nothing
  told the operator what had happened. A demo instance now reports the refusal
  and exits **0** -- a timer that reports failure every hour on a healthy demo
  teaches its operator to stop reading it.

- **The dashboard cannot paint a "Refresh intel" button it will refuse.** The
  gate read `!capabilities?.demoMode`, which is `true` while capabilities are
  still unresolved, and the capability and feed-health requests race. If feed
  health arrived first, a demo rendered the button for a render -- the failing
  button 0.8.9 removed.

- **The in-app banner no longer tells a demo visitor to refresh the feeds.**
  The instruction is withheld wherever no refresh control is offered. It was the
  twin of the README sentence 0.8.9 removed for the same reason.

### Added

- **The CVE detail dialog shows exploitation signals.** Its own header comment
  has claimed to carry "its exploitation signals" since it was extracted, and it
  rendered neither KEV nor EPSS: tapping **Inspect** on a KEV-listed finding
  lost the single signal the entire ranking is built on, at the moment someone
  is deciding what to do about that one CVE. It now shows both, in the same
  three states and the same wording as the findings table, so one finding cannot
  read as exploited in the row and unknown in the dialog. A missing EPSS score
  is reported as missing rather than omitted, because a blank reads as zero.

- **The push hooks check who a commit says wrote it.** The author check accepted
  any address matching `@users.noreply.github.com` or `noreply@` -- a gate that
  passes nearly everything a misconfigured tool produces, including another
  account's noreply and a vendor's. It now matches this project's one identity
  exactly, name and address, and refuses a `Co-Authored-By:` or
  tool-attribution line in any commit message being pushed. Nothing looked at
  commit messages before, which is exactly where such a line lands.

### Changed

- The demo section of `DEPLOYMENT.md` listed three refused routes; the code
  guards five, and the omitted one was the entire subject of 0.8.9. It now lists
  them all, says where each refusal is enforced, and drops the summary sentence
  "the routes that could do harm are already refused" -- the shape of claim this
  project has now twice found to have gone out of date with the code beneath it.
- Three documents described the demo fleet as twelve hosts; it has been thirteen
  since the Windows host was added. A test now pins the number to the fixture,
  so the prose cannot drift again. `AGENTS.md` also stated a test count in a
  live instruction, in the same file that forbids writing counts into documents.
- The `payload_digest` migration's `downgrade()` wraps its `DROP COLUMN` in
  `batch_alter_table`, matching every other column drop here: SQLite gained a
  native `DROP COLUMN` only in 3.35. It had no test; it now has a round trip and
  a check that upgrading an existing database digests nothing yet.
- `refresh_feeds_and_reapply` builds its enricher with the configured feed age
  rather than the constructor default, so it cannot come to disagree with the
  route and the scheduler about what "stale" means.

---

## [0.8.9] - 2026-09-20

0.8.8 taught a feed refresh to reapply itself to stored findings, saw what that
would do to the demo fleet, and closed one of the two ways in. This closes the
other. It also stops a refresh that carries no news from rewriting the whole
catalogue. **This release includes a database migration.**

### Fixed

- **A demo instance no longer overwrites its own fixture.** The demo fleet is
  seeded with findings whose exploitation status was deliberately never checked
  -- 46 of its 160, the *unknown* state the tool exists to distinguish from
  *safe*. 0.8.8 switched the periodic refresh off in demo mode to protect them
  and left `POST /api/feeds/refresh` open, which demo mode serves **without a
  login**. So any visitor could press **Refresh intel** -- as the README told
  them to -- and reapply the real catalogue over the fixture, turning all 46
  into definite answers and overwriting the authored KEV and EPSS values behind
  the ranking. Permanently: re-seeding is guarded on an empty fleet, so nothing
  brings them back.

  Three things now prevent it, because reasoning about one code path is what
  left the gap: the route is refused, the service skips the reapply in demo mode
  regardless of how it was triggered (which is what also covers
  `cvedeck-admin refresh-feeds`, run inside the container where no HTTP guard
  applies), and the dashboard offers no button rather than one that fails.

- **The demo ships its own intel instead.** The dashboard gates the *display* of
  exploitation on feed health, so a demo with no cache showed an em dash where
  the "actively exploited" count belongs, and the refresh was the only way to
  fill it in. It now seeds a fictional KEV catalogue and EPSS score set derived
  from the findings it already authors, re-stamped as fresh on every start-up so
  a long-running public demo does not drift into reporting itself stale. The
  demo is correct on first paint and never touches the network.

- **Closing the refresh route also closed an unauthenticated amplifier.** Each
  press downloaded both feeds -- several megabytes -- and rewrote the entire
  cache inline, with no rate limiting and no login required.

### Changed

- **A refresh that changes nothing now does nothing.** Both feeds are published
  daily and downloaded whole, and every refresh deleted and re-inserted the
  entire catalogue -- roughly 270,000 rows for EPSS -- then re-read it onto
  every stored finding, whether or not a single record had moved. Each feed's
  records are now digested and compared with the last successful refresh; when
  they match, the rewrite and the reapply are both skipped.

  The digest is taken over the **normalized records**, not the response body:
  CISA's KEV JSON carries a catalogue version and release date that change every
  time it is published, so a digest of the payload would almost never match and
  the check would never fire. EPSS's `scored_at` is excluded for the same
  reason -- it is stamped at write time, not carried by the feed.

  A skipped refresh is still a success and still advances the feed's age: the
  cache genuinely was checked against the upstream. `POST /api/feeds/refresh`
  and `cvedeck-admin refresh-feeds` report such a feed as `unchanged`, which is
  a different fact from having rewritten it with identical numbers. A failed
  download never clears the stored digest, so an outage does not force a
  pointless full rewrite afterwards.

- **Scan-history rows are documented as deliberately not reapplied.**
  `ScanFindingChange` carries its own `kev_listed`, and a reapply does not touch
  it. That is a decision rather than an oversight -- a history row records what
  was true at that scan, and rewriting it would destroy the record rather than
  correct it -- and it is now written down in `AGENTS.md` beside the reapply
  rules.

### Upgrading

The migration adds one nullable column, `feed_refreshes.payload_digest`, and
runs automatically on container start, so a normal
`docker compose pull && docker compose up -d` is all that is needed.

Nothing has been digested yet, so **the first refresh after upgrading does a
full rewrite** and records the digest; identical ones after that do nothing.
Real deployments are otherwise unaffected: a refresh still reapplies to stored
findings exactly as in 0.8.8.

**A demo instance no longer offers Refresh intel**, and `POST /api/feeds/refresh`
returns 403 there. A demo database seeded by an earlier release has no fictional
cache of its own, so its exploitation card will keep showing an em dash; start
it against an empty data directory to get the seeded intel.

---

## [0.8.8] - 2026-09-19

0.8.7 taught the intel feeds to refresh themselves and stopped one step short of
the thing the refresh was for. Enrichment ran only at the scan that produced a
finding, so a catalogue downloaded at 03:00 changed nothing anyone could see
until somebody re-scanned each host by hand. No schema change, and nothing to do
on upgrade.

### Added

- **A feed refresh now reapplies to the findings you already have.** A CVE added
  to CISA's KEV catalogue overnight is marked on the fleet in the morning,
  without re-scanning the hosts that carry it. Before this, the automatic
  refresh added in 0.8.7 updated the cache and nothing else: the dashboard went
  on stating the exploitation status of a catalogue the system no longer held,
  and on a fleet nobody re-scans daily -- which is every fleet, since scheduled
  scanning does not exist -- that gap never closed on its own.

  The rules are the ones enrichment has always followed, because they are the
  same code path's rules and a finding's signals must not depend on which path
  last touched it:

  - A feed that is not *usable* is not applied at all, and its stored fields are
    left as they are. **An outage never clears a signal.** This matters more here
    than at scan time: the reapply runs after every refresh, across the whole
    fleet at once, so getting it wrong would rewrite every finding rather than
    one scan's worth.
  - A usable KEV catalogue is authoritative in both directions. A CVE that has
    left the catalogue goes back to `false`, because a catalogue the system
    actually holds and which omits it is a real answer.
  - A usable EPSS set only writes scores it has. A CVE it does not rank keeps
    the score it was given, rather than losing a real measurement.

  Findings that change are marked `PENDING_SYNC` again, so a deployment with
  `CVEDECK_ONLINE_DB_URL` propagates the new signals rather than leaving the
  remote copy asserting the old ones for ever.

  All three ways of triggering a refresh -- `POST /api/feeds/refresh`,
  `cvedeck-admin refresh-feeds`, and the periodic task -- go through one
  function, so a fourth cannot refresh the cache and forget the findings.

### Fixed

- **Demo mode no longer downloads the feeds it is documented not to have.** The
  periodic refresher started regardless of `CVEDECK_DEMO_MODE`, unlike scanning,
  discovery and connection tests. Two things were wrong with that. The README
  said the feeds start empty and invited you to press **Refresh intel**, which
  had quietly stopped being true; and with the reapply above, the startup
  refresh would have enriched the demo fleet's deliberately unchecked
  findings -- the *unknown* state the demo exists to illustrate. The safeguard
  would have eaten the fixture that demonstrates the safeguard. `GET /api/health`
  now reports `feed_refresh_hours: 0` there, because that is what is running.

- **A systemd install no longer schedules the refresh twice.** `deploy/install.sh`
  enables `cvedeck-feeds.timer` at 03:00 *and* left the in-process refresher on
  its 24-hour interval, and its comment still read "there is no scheduler in the
  application yet". The installer now writes `CVEDECK_FEED_REFRESH_HOURS=0` into
  the env file it generates, leaving the timer as the single owner -- it carries
  `Persistent=true`, so a machine asleep at 03:00 catches up on wake, which an
  in-process interval cannot do.

- **`CVEDECK_FEED_REFRESH_HOURS` is in `.env.example`.** Every neighbouring feed
  setting was already there and `DEPLOYMENT.md` documented this one, but the file
  an operator actually copies never mentioned it. The section header above it
  also still told you to set up a daily cron.

### Changed

- **`POST /api/feeds/refresh` reports `findings_updated`**, the number of stored
  findings the refreshed feeds changed. Zero means the refresh brought no news,
  which is most days -- not that the reapply was skipped.
  `cvedeck-admin refresh-feeds` prints the same count. The dashboard re-reads the
  fleet when it is non-zero, so pressing **Refresh intel** no longer leaves you
  looking at the answer the previous catalogue gave.

---

## [0.8.7] - 2026-09-19

The dependency graph was correct on Debian and wrong everywhere else. No schema
change and nothing to do on upgrade; the intel feeds now refresh themselves, so
there is one less thing to set up.

### Fixed

- **Package dependencies are collected correctly on rpm, apk and pacman hosts.**
  The blast radius -- how much of a host breaks if a package is removed -- is
  computed from each package's declared dependencies. That collection was only
  ever right for dpkg:

  - `rpm -qa --qf '%{REQUIRES}'` expands to the **first element** of rpm's
    requires array, not the whole list, so every RPM host reported exactly one
    dependency per package -- and usually not even a package, but a file path
    such as `/usr/bin/sh`. It now iterates `[%{REQUIRENAME},]`.
  - The apk arm collected name and version only, so Alpine hosts had no
    dependency graph at all and every impact assessment on them read
    "not assessed". It now reads `/lib/apk/db/installed`.
  - The pacman arm was **never reached**. The four arms were chained with `||`,
    but `|` binds tighter, so the third arm was the pipeline
    `apk info -v | sed ...` -- and a pipeline's exit status is its last
    command's. On a host without `apk`, `sed` read empty stdin and exited 0, the
    pipeline "succeeded", and `pacman` was never tried. Arch hosts collected an
    empty inventory and were refused under Req 1.7. Each manager is now
    dispatched on an explicit presence test.

  Measured on stock containers, resolvable dependency edges:

  | Host | Packages seen | Dependency edges |
  | :--- | :--- | :--- |
  | Debian 12 (dpkg) | 88 → 88 | 140 → 140 (unchanged) |
  | Rocky 9 (rpm) | 141 → 141 | **16 → 120** |
  | Alpine 3 (apk) | 16 → 16 | **0 → 9** |
  | Arch (pacman) | **0 → 137** | 0 → 472 |

  Rocky was deriving a blast radius from 16 of its 120 edges. Debian being
  unchanged is why none of this looked wrong: the only fixture with a dependency
  column was Debian's.

- **A dependency list no longer contains things that are not packages.** The
  filter for rpm's `rpmlib(...)` and `config(...)` internals was computed after
  the name had already been split on `(`, so it could never match and every RPM
  host carried dependencies named `rpmlib` and `config`. Applied to apk, the same
  line would have turned `so:libc.musl-x86_64.so.1` into a package named `so`
  that nearly everything depends on. File paths, sonames, apk `so:`/`cmd:`/`pc:`
  capabilities, rpm internals and version constraints are now all dropped -- and
  `glibc >= 2.38`, which rpm writes space-separated, loses its constraint instead
  of keeping it and matching no installed package. An arch-qualified provide like
  `rpm-libs(x86-64)` **is** a real package and is kept.

- **A host with no supported package manager says so**, distinctly from a
  package manager whose command failed, rather than both arriving as an
  unexplained empty inventory.

- **An unscored finding no longer shows a dangling "CVSS" label.** 0.8.6 made the
  score nullable but two renders were left unguarded -- the CVE detail modal's
  header badge and the drill-down's package-group card -- so an unscored finding
  displayed "Unscored • CVSS" with no number after it. Both now read
  "No published CVSS", matching the scan-history panel.

### Added

- **The threat-intel feeds refresh themselves, every 24 hours**, at startup and
  then on the interval. Until now the only refresh was an operator's own cron, so
  a deployment whose owner never set one up ran on a KEV catalogue that aged
  silently -- and unlike a failed scan, nothing about that looks wrong: the
  dashboard renders a confident "0 actively exploited" from a catalogue nobody
  fetched. `CVEDECK_FEED_REFRESH_HOURS` changes the interval, `0` switches it off
  for a deployment that drives it externally, and `GET /api/health` reports the
  interval in effect. The refresh runs in a worker thread, so a multi-megabyte
  EPSS download does not block the application, and a failed cycle keeps the
  previous cache and tries again next time.

- **A parity test between the backend and frontend severity lists.**
  `SEVERITY_RANK` called itself the single definition of the order and named the
  frontend as its mirror, but nothing failed if the two drifted: reorder one side
  and the dashboard ranks findings differently from the API that served them.

- **Tests for `app/api/wiring.py`**, which had none. Every suite that touches a
  scan overrides the scanner engine specifically to avoid it, leaving the
  host-key race tie-break, the machine upsert on rename or re-platform, and the
  scan-status write covered only by hand.

### Changed

- **`scripts/check_spec_citations.py` no longer exempts whole requirements.** It
  scanned itself, and its own comment contains the example tokens `"Req 2"` and
  `"Req 10"`; a dotless citation counted as whole-requirement coverage, which
  short-circuited the per-criterion check. Seven of the eighteen requirements
  were exempt that way, so the invariant AGENTS.md claims was weaker than it
  read. Every criterion turned out to be cited explicitly anyway, so requiring it
  costs nothing.

- **Why the NVD path still drops a CVE it cannot score**, where OSV reports one
  as unscored, is now written down at the drop site. NVD matching is CPE-based
  and capped, and unscored findings deliberately sort first so truncation cannot
  drop them -- so keeping them would let unscored entries crowd out measured
  ones. Sizing that safely needs real NVD data; the behaviour is unchanged and
  the reasoning is no longer folklore.

### Upgrading

Nothing to do. No migration, and no configuration change is required: the feed
refresh is on by default. If you already run a cron for
`POST /api/feeds/refresh` or `cvedeck-admin refresh-feeds`, it remains supported
and harmless -- or set `CVEDECK_FEED_REFRESH_HOURS=0` to leave the schedule
entirely to your own scheduler.

Blast-radius figures will change on rpm, apk and pacman hosts at their next
scan, because the graph behind them was incomplete. They are expected to go up.

---

## [0.8.6] - 2026-09-18

A score CveDeck does not have is now absent rather than invented. This finishes
the sweep 0.8.2-0.8.5 began, in the last place it was still running: the
severity a finding is given. **Includes a database migration.**

### Fixed

- **An advisory with no published severity is no longer reported as Medium.**
  The OSV parser substituted a CVSS score of 5.0 whenever a record carried no
  severity data, and `derive_severity` turned that into Medium -- a
  measurement-shaped answer to a question the advisory never answered, and
  indistinguishable in the API, the dashboard and the CSV export from a record
  OSV genuinely scored 5.0. Three more paths reached the same 5.0: an
  unparseable vector, a vector whose prefix was not `CVSS:3.`, and any
  arithmetic that raised.

  A severity and a score are now independent facts, because that is what the
  data is. A finding carries a band whenever a feed published one and a score
  whenever a feed published one, and either may be absent. A finding with
  neither is **Unscored**, which is a new Severity_Level.

- **A qualitative severity no longer carries an invented number.** A feed
  publishing the word "HIGH" and no vector -- which several distribution
  trackers do -- had that word converted to 8.0, and "CRITICAL", "MODERATE" and
  "LOW" to 9.5, 5.5 and 2.5. The band was real; the figure was not, and
  afterwards nothing distinguished it from a measured one. The band is now
  recorded as published and the score is left absent. The parser also reads the
  per-ecosystem severity block several distribution feeds use instead of the
  database-specific one.

- **CVSS v4.0 vectors are read instead of discarded.** The vector parser
  accepted only a `CVSS:3.` prefix, so every advisory published with a v4 vector
  and no v3 fallback -- an increasing share of them -- fell through to the
  substituted 5.0 and was reported as Medium whatever it actually was. There is
  now a full v4.0 implementation: the MacroVector reduction, the 270-entry
  lookup table from specification section 8.2, and the severity-distance
  interpolation, ported from the FIRST reference calculator and checked against
  it over the whole base-metric space.

- **An unrecognised metric value no longer scores as the most favourable one.**
  Each CVSS metric was looked up with a default, so a garbled vector took
  `AV:N`, `AC:L` and `PR:N` -- the highest-scoring value of each -- and produced
  a confident number from a string nobody could read. A vector with an unknown
  value, or missing a mandatory metric, is now unreadable, which means unscored.
  The v3 engine also uses the specification's `Roundup` function rather than a
  plain ceiling.

- **Findings are ordered the same way on SQLite and PostgreSQL.** Ordering was
  `cvss_score DESC` alone, and the two stores disagree about where a null goes:
  SQLite sorts NULL lowest so DESC trails it, PostgreSQL defaults to NULLS FIRST.
  The same fleet would have been triaged in two different orders depending on
  which database it was in. Every finding query now ranks by severity first and
  states its null ordering explicitly.

- **Deduplicating advisories no longer risks reporting a reachable host as
  unreachable.** Two advisories for the same CVE and package were compared with
  `>` on their scores. Against an absent score that raises `TypeError`, which
  the matcher classifies as a defect rather than an outage and re-raises, so the
  scanner's per-target fault isolation would have recorded the host as a
  connection failure. A single v4-only advisory could have made a healthy
  machine look unreachable.

- **An `INVENTORY_UNAVAILABLE` scan can be recorded on PostgreSQL.** The 0.8.4
  migration added that ScanStatus value to the enum type in lower case, but
  SQLAlchemy persists a member's *name*, so the value actually written was never
  in the type and every insert failed. SQLite was unaffected, which is why it
  went unnoticed. Found while adding the Unscored label, which is the same
  change and would have repeated the mistake.

### Changed

- **Unscored findings rank below Critical and above High**, in the fleet list,
  the drill-down, the KPI cards, the filters and the CSV export. An unmeasured
  finding could be either, so ranking it with the least severe would be the same
  silent all-clear that the substituted 5.0 was. Within a band, a finding whose
  feed published the band but no number sorts ahead of the measured ones: a
  qualitative "High" could be an 8.9.

- **Unscored is painted a neutral slate**, off the severity ramp entirely. The
  ramp is one warm hue by design and red is reserved for exploitation; a fifth
  depth of amber would have stated a severity nobody published.

- **`cvss_score` is nullable in the API and the database.** Clients receive an
  explicit `null` rather than an absent key, so a score can never be read as a
  zero. The CSV export writes "not assessed" rather than an empty cell, which a
  spreadsheet shows as blank and a reader takes for nothing found.

- **The severity counts have a fifth member.** `SeverityCounts` now carries
  `unscored`, and the five still sum to the finding total.

- **The demo fleet carries both scoreless shapes** -- a band with no number, and
  no severity at all -- for the same reason it already carries all three
  `kev_listed` states.

### Upgrading

The migration makes `cvss_score` nullable on `cve_findings` and
`scan_finding_changes`, and adds the `UNSCORED` label to the Severity type on
PostgreSQL. It runs automatically on container start.

**Findings already stored with the substituted 5.0 are deliberately not
rewritten.** They are indistinguishable from findings OSV genuinely scored 5.0
-- that is the defect -- so there is nothing to select on, and rewriting every
5.0 would corrupt the measured ones to correct the invented ones. They correct
themselves the next time their host is scanned.

Findings of equal severity may appear in a different order than before on
SQLite; this is the ordering fix above, not data loss.

---

## [0.8.5] - 2026-09-18

The sweep that produced 0.8.4 had a tail. This release finishes it, and the
first item is the same shape as that one: a fact about the scanner reported as
a fact about the network. No schema change and nothing to do on upgrade.

### Fixed

- **Network discovery no longer reports every host as filtered.** The image
  never contained a `ping` binary -- it installs `gosu` and `curl` -- so every
  ICMP probe failed with "no such file", which the prober turned into "no
  response". Sweeping `127.0.0.1` with the 0.8.4 image reports it as not
  responding to a ping. Worse, a host that answers ICMP but has none of the
  probed ports open is dropped from the results entirely, so a subnet of them
  reported "No active hosts discovered". The image now installs
  `iputils-ping`, the probe is three-valued (answered, did not answer, never
  asked), and a sweep that could not send ICMP says so rather than reporting
  hosts as filtered.
- **A sweep says how many addresses it could not probe.** Failures were
  swallowed by a bare `except`, so a sweep that failed on half its range looked
  exactly like one that covered everything and found nothing.
- **A finding that names no package no longer claims "no fix is published".**
  The fix status was read out of the package identifier and defaulted to
  "none" when there was no identifier to read, so every kernel and
  operating-system advisory carried a statement about a vendor nobody asked.
  It is unknown there now.
- **The host page can no longer show another host's findings.** Selecting a
  machine started a request without clearing the previous machine's findings,
  so until the new ones arrived -- or if the request failed -- the old list sat
  under the new hostname, host-key panel and scan history.

### Changed

- **`GET /api/cves` is paged**: `limit` (default 500, max 5000) and `offset`,
  with `X-Total-Count` carrying the number of matches. It previously returned
  every finding in the database in one response. The dashboard does not use
  this route; the routes it does use stay unpaged deliberately, since capping
  one of those would silently truncate a view.
- The design document's route table gained the eleven live routes it was
  missing -- feeds, sync and the whole auth surface.

## [0.8.4] - 2026-09-17

A release about saying only what was measured. 0.8.2 and 0.8.3 each fixed one
instance of that rule; a sweep for the rest found more, including one that lost
data. **Adds a database migration**, applied automatically on start.

### Fixed

- **A host that cannot be inventoried is no longer recorded as a clean host.**
  The package command is a `dpkg || rpm || apk || pacman` chain and its exit
  status was never read, so a host where all four failed -- an unsupported
  distribution, a locked package database, a restricted shell, a container with
  no package manager -- returned empty output. That became an inventory of zero
  packages, a successful scan with complete counts, and, because the scan
  appeared to find nothing, **every finding from the previous scan was deleted
  and reported as resolved**. Such a scan is now recorded as
  `inventory_unavailable` with the reason, and writes nothing. The package
  parser was also loose enough to read `bash: dpkg-query: command not found` as
  a package; a version must now contain a digit.
- **An unmeasured blast radius no longer reads as "low".** Only one of the four
  ways it goes unmeasured returned null. A finding with no package name -- every
  kernel and OS-level advisory -- scored "low (0 apps)", as did a package absent
  from the collected inventory. On Alpine and Arch, whose package managers
  report no dependencies at all, every package looked like a purgeable leaf.
- **A failed scan run says why it failed.** The history recorded failures but
  showed only "Failed", which does not tell a bad password from an unreachable
  port or a refused host key. The reason is kept with the run, bounded and
  without credentials.
- **The fleet export no longer writes "Exploited (KEV) = 0" when no intel feed
  has loaded**, and a host that was never scanned no longer shows four zero
  severity counts in the table or the export.
- **The impact card, badge and dialog now agree.** A package with three
  dependents showed a "Moderate (3 apps)" badge beside a card reading "HIGH
  SYSTEM IMPACT"; the card asked only whether anything depended on the package.
- **The CVE dialog's mitigations no longer skip a number.** They were numbered
  by hand while the options were conditional, so a package with dependents saw
  a list starting at "2.".
- **An empty findings list is no longer reported as a clean host.** "No CVEs
  identified for this machine" was shown for a host that had never been scanned
  and for one whose every scan had failed.

### Changed

- **The demo fleet can show what the product is about.** Its dependency graph
  topped out at three dependents, so a high blast radius was unreachable, and
  it recorded dependencies backwards. It also had no SSH host keys at all, so
  the pinning feature and the whole Settings panel were empty. Both are fixed,
  including a host refused for a changed key.
- **Tables that reflow into cards on a phone label their cells**, and each scan
  history row's changes button names its own scan rather than reading "Show
  changes" like every other.

## [0.8.3] - 2026-09-17

A release about saying only what is known. Several places filled a missing
answer with a default that read as a real one, and the colour the dashboard
reserves for active exploitation had spread to things that are not. No schema
change and nothing to do on upgrade.

### Fixed

- **The CVE detail dialog no longer offers to purge a package on no evidence.**
  0.8.2 fixed this in the Dependency Map, but the dialog kept the old test: with
  no dependency graph it said "Standalone Component", "you can safely remove
  it", and showed a purge command. It now says the blast radius was not
  assessed, and offers no purge.
- **A host that was never scanned no longer exports "Counts Complete: yes".**
  Its completeness flag is a default, not an answer; it now exports as
  `not assessed`.
- **After a baseline scan, findings no longer export "New: no".** A baseline
  compares with nothing, so that column now reads `not assessed` for it.
- **A missing completeness flag is read as incomplete, not complete.** The
  backend always sends it, so nothing changes today; it is the direction a
  default has to fail.
- **Red means exploitation again.** A high blast radius, the purge button, the
  dependency warning card, "Required by N apps", a failed connection test and
  the dialog's close button all used the exploitation red, so a package with
  many dependents sat beside a CVE CISA says is being exploited, at the same
  volume. Impact now stays on the warning colour and stands out by weight —
  a filled badge and a heavier card edge — and a failed connection test uses
  the error colour. Fourteen emoji the icon sweep missed, including a red
  circle on every high blast-radius row, are now icons.

### Added

- **A machine's page shows its SSH host keys pinned on other ports**, each with
  a confirmed forget. A pin made by a connection test on another port, or before
  `CVEDECK_SSH_PORT` changed, still decides whether a connection there is
  refused, and until now it could only be seen from Settings. The machine
  summary gains `host_key_port`, the port of the pin it already reports.

## [0.8.2] - 2026-09-16

0.8.0 and 0.8.1 were about what the dashboard shows. This one is about what it
hands over: the CSV export, which is how a finding reaches the people who will
patch it. No schema change and nothing to do on upgrade.

### Security

- **An exported CSV can no longer carry a live formula.** Cells were escaped per
  RFC 4180, which is about parsing and not about what a spreadsheet then does
  with the value: a cell beginning `=`, `+`, `-` or `@` is evaluated on open by
  Excel, LibreOffice and Sheets. The values at risk are the ones nobody in your
  team wrote — a remediation note pasted from a ticket, a package identifier
  read off a scanned host, a reverse-DNS hostname from a swept subnet — and this
  tool is pointed at hosts nobody trusts by definition. Such a cell now opens as
  text. Numbers are untouched, so numeric columns still import as numbers.

### Fixed

- **An impact nobody measured no longer reports as "low".** Blast radius is
  derived from a machine's collected inventory; the fleet-wide CVE list does not
  load inventory, and a machine may have none at all, but the field defaulted to
  `low` either way. `blast_radius` is now `null` on the wire where nothing was
  measured — the field is still always present — shown as "Not assessed" and
  exported as `not assessed`. A dependency graph that was built and found
  nothing still reports low, because that is an answer.
- **The Dependency Map no longer offers to purge a package on no evidence.**
  With no dependency graph it drew a green "STANDALONE COMPONENT (0 host
  dependencies)" card and a purge command beneath it. It now says the blast
  radius was not assessed, and offers nothing.

### Changed

- **The findings export carries the exploitation signals**: whether CISA lists
  the CVE as exploited (kept apart from "checked and absent" and "never
  checked"), its KEV due date, its EPSS score and percentile, the fix status and
  fixed version, and whether the finding is new. It previously left with
  severity and CVSS alone, which cannot say what is being exploited today.
- **The fleet export carries when each host was scanned and whether its counts
  are complete**, plus its exploited count and what its last scan changed. A
  sheet of counts with neither is undatable: month-old numbers read as current,
  and an undercount from an unreachable advisory source read as a clean host.
  A count that was not assessed is written as `not assessed`, never as 0.
- Both exports gained columns, so a saved spreadsheet template that assumed the
  old column order will need re-pointing.

---

## [0.8.1] - 2026-09-16

The tail of 0.8.0: a connection test that ignored its own transport settings,
pinned keys that nothing could show you, and a fleet-wide list that got slower
with every host.

### Security

- **A Windows connection test now dials the configured WinRM transport.** It
  hardcoded `http://` on port 5985 while scans have always honoured
  `CVEDECK_WINRM_SCHEME` and `CVEDECK_WINRM_PORT`, so an instance configured for
  HTTPS on 5986 still sent its NTLM exchange over plaintext 5985 from the
  pre-flight. The endpoint it reached is now named in the result, so a run that
  went out over `http://` says so. Windows scans remain refused.

### Added

- **Settings lists every pinned SSH host key**, with its address and port, key
  type, fingerprint, when it was first and last seen, and the machine enrolled
  at that address. A pin made by a connection test to a host nobody enrolled, or
  made while `CVEDECK_SSH_PORT` was something else, had no page that could show
  it and no way to be removed from the dashboard. Forgetting one asks for
  confirmation and sends the port it was pinned under.
- **The machine page names the key type** beside the fingerprint
  (`ssh-ed25519 SHA256:…`), which is what says whether to compare against
  `ssh_host_ed25519_key.pub` or another file on the host.
- **A "New findings" filter in the fleet toolbar**, listing the hosts whose
  latest scan found something the scan before it did not. Hidden when nothing is
  new. A host whose last scan was a baseline counts as not assessed, not as zero.
- **"Show more" in the scan history panel**, which asked for 20 runs while
  retention keeps 50.

### Fixed

- **Two connections first reaching the same new host at the same moment** could
  hit the unique constraint on a pin and surface as a server error, on a scan
  that had in fact completed a successful handshake. The second connection now
  proceeds when it saw the same key and is refused as a mismatch when it did not.
  Neither replaces the pin that got there first.
- **The fleet-wide CVE list queried per machine.** The "new" badge added in 0.8.0
  gave `GET /api/cves` three queries per host with findings; it is now a fixed
  number of statements whatever the fleet size.

### Changed

- **`AGENTS.md` §5 separates what has shipped from what has not**, and records
  three things 0.8.1 deliberately left alone.
- **The methodology document no longer says the online database converges on the
  local one.** Synchronization propagates rows and never deletions, so a replaced
  finding, a pruned scan run or a forgotten host key stays online after it is
  gone locally. That was always true and only the code comments said so.

---

## [0.8.0] - 2026-09-15

CveDeck now remembers each host's SSH key and refuses a host whose key changes,
and it keeps every scan, so a re-scan says what is new, what was cleared, and how
long each finding has been open. **The first scan of each host after upgrading
pins its key and is its baseline**; see Upgrading.

### Security

- **SSH host keys are pinned.** Scans and connection tests used to accept
  whatever key a host presented and remember nothing, so every connection was a
  first use and anything answering in a host's place was trusted with the scan
  credentials. Each host's key is now pinned the first time a connection to it
  succeeds. A host that later presents a different key is refused before any
  credential is sent, with the new status **Host key changed** and both SHA-256
  fingerprints in the message. It is no longer reported as a failed connection.
  A host that offers several key types is held to the type that was pinned.

### Added

- **Scan history, and what changed.** Every scan of a host is recorded, failed
  ones included, with what it found new and what it cleared. The fleet view shows
  each host's latest change ("+3 new / −5 resolved"). A host's page says what its
  last scan changed, marks new findings with a **New** badge and a **New** filter,
  adds a **First seen** column, and has a **Scan history** panel that lists each
  run's new and resolved findings. The findings CSV gains a First Seen column.
  The API gains `GET /api/machines/{id}/scans` and
  `GET /api/machines/{id}/scans/{run_id}/changes`, and scan results report new
  and resolved counts.
- **The same finding is recognised across scans** by CVE and package name, not
  version, so upgrading a package to a build that is still vulnerable does not
  read as one finding fixed and another new.
- **`CVEDECK_SCAN_HISTORY_LIMIT`** (default 50) sets how many runs each host
  keeps.
- **The machine's page shows its pinned SSH host key**, with **Forget host key**
  for a host you have rebuilt or whose keys you regenerated. Forgetting needs a
  confirmation, and the next scan pins whatever key the host presents. Nothing
  else ever replaces a pinned key. Forgetting is refused in demo mode.
- **`CVEDECK_SSH_HOST_KEY_POLICY=strict`** refuses hosts that have no pinned
  key yet (status **Host key not pinned**), for operators who want no trust on
  first use. The default, `tofu`, pins on first contact.
- **Test connection dials `CVEDECK_SSH_PORT`**, as scans do. It always used
  port 22, so on a fleet with SSH elsewhere the test and the scan reached
  different ports.

### Changed

- **A partial scan no longer drops findings it could not re-check.** When an
  advisory source did not answer, the findings that source would have reported
  used to disappear from the host until the next complete scan. They are now kept,
  and nothing is counted as resolved, because an unreachable source is not a
  patch. The host is still marked **Partial**.

### Upgrading

- **The first scan of each host after upgrading is its baseline.** It records no
  new or resolved findings, so the re-scan does not list every finding as new.
  What changed is reported from the scan after it. Existing findings take their
  host's last scan time as their first-seen date.
- **The first scan of each host after upgrading pins the key it presents.** An
  upgraded instance has no pins. On hosts where it matters, compare the
  fingerprint on the machine's page with
  `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` run on the host.

---

## [0.7.3] - 2026-09-14

Findings and fixes are now judged against each host's own distribution release.
**Re-scan your hosts after upgrading**: what is fixable is recorded at scan time.
Expect fewer findings on Debian and Red Hat family hosts, and findings that only
a newer release fixes moved out of "Ready to Fix".

### Fixed

- **Hosts were reported vulnerable to issues their release had already fixed.**
  OSV lists a vulnerability once per distribution release, each with its own
  fix. CveDeck asked about the distribution as a whole -- `Debian` rather than
  `Debian:13` -- so a package was compared against every release's fix, and a
  fully patched Debian 13 `curl` was "vulnerable" to anything Debian 14 fixed at
  a higher version number. For that one package OSV returned 49 advisories asked
  one way and 25 the other. Red Hat hosts were also matched against advisories
  for other Red Hat products. Each package is now also asked about its own
  release, and advisories that do not affect that release are dropped.

  Nothing is dropped when CveDeck cannot be sure: if the release query fails,
  returns only part of its answer, or names a release OSV does not track (an
  end-of-life Ubuntu interim), every advisory is kept.

- **The fix plan listed fixes the host could not install.** A fix was taken from
  whichever release listed one first, so a Debian 13 host was told to upgrade
  packages whose only fix was in Debian 14. apt had nothing newer to install, the
  plan appeared to work, and every re-scan found the same findings. A fix is now
  offered -- in the plan, a **Copy fix** button or the CVE detail view -- only
  when the host's own release ships it.

### Added

- **Findings that need a newer release say so.** They are labelled with the
  release that has the fix ("Fixed only in Debian 14"), the host's page states
  how many there are and that upgrading packages cannot clear them, and the fix
  plan lists them in a comment explaining that a distribution upgrade -- or the
  release publishing the fix -- is what clears them. An Ubuntu Pro-only fix is
  named the same way.
- **Fixes that cannot be confirmed for the host are marked as upstream.**
  Fedora, Amazon Linux and SUSE have no per-release data in OSV; a fix found for
  them is shown as "Upstream fix in RHEL 9" rather than offered as a command.
- **Every Ubuntu release is recognised**, including 26.04 LTS and interim
  releases, and derivatives such as Linux Mint are matched through the Ubuntu
  release they are built on. RHEL, CentOS and openSUSE Leap hosts now record
  their release too.


## [0.7.2] - 2026-09-14

Fix commands name the right packages again. If a copied command or a host's
remediation plan failed with "Unable to locate package", pull this release; no
re-scan is needed, because package names are worked out when findings are read,
not when they are stored.

### Fixed

- **Every fix command on Debian 12/13, Ubuntu, Alpine and RHEL hosts named
  packages that do not exist.** Findings identify their package as
  `<ecosystem>:<name>@<version>`, and the name was taken from after the *first*
  colon. On a Debian 13 host, where the ecosystem is `Debian:13`, that made
  `openssl` into `13:openssl`, so the host's remediation plan read
  `sudo apt install --only-upgrade 13:7zip 13:acl ...` and apt refused every
  package. The same name fed the per-finding **Copy fix** buttons and the CVE
  detail view, so they were wrong too.

  Two more cases broke the same way. A version with an epoch (`bash@1:5.2.37`)
  turned the package name into part of the version in the **By Package** view,
  and the `Red Hat` ecosystem, which contains a space, reduced every RHEL
  package to `Red`.

  The name is now read from the right: the `(fixed in ...)` note is removed, then
  the version after the last `@`, and the name is what follows the last colon.
  The backend and the dashboard share one set of test cases, taken from the
  failing host, so the two parsers cannot drift apart again.


## [0.7.1] - 2026-09-14

The first published image with built-in login. 0.7.0 was tagged, but its image
build hung and was cancelled, so no 0.7.0 image or release was ever published;
everything listed under 0.7.0 below ships in this release. Read its
**Upgrading** notes before moving from 0.6.0.

### Fixed

- **The release image build hung.** Building the arm64 image ran `npm ci` under
  qemu emulation, where Node crashed with "Illegal instruction" and never
  exited, so the v0.7.0 release ran for over an hour without publishing
  anything. The frontend is now built once on the build machine's own
  architecture -- its output is static files, the same for every platform --
  and copied into both images. A local arm64 build now takes about three
  minutes.

### Changed

- **GitHub Actions run on Node 24.** Every action moved to its current major
  version (`checkout` v7, `setup-python` v7, `setup-node` v7, and the Docker
  actions to v4/v6/v7), ahead of Node 20 being removed from the runners. CI
  tests the frontend on Node 24, and the image builds it with `node:24-alpine`.
- **pip is pinned in the image** (26.2.1) rather than left at whatever the base
  image shipped, and its update notice is switched off.

---

## [0.7.0] - 2026-09-14

Login is built in. Every endpoint used to be open to anyone who could reach the
port; now a new or upgraded instance asks you to create an account first.

### Upgrading

- **Every instance now asks for a login.** The first start after upgrading logs
  a one-time setup code (`docker logs cvedeck`); the dashboard asks for it to
  create the account. The fleet, findings and remediation notes are untouched.
  To create the account from configuration instead, set
  `CVEDECK_ADMIN_USERNAME` and `CVEDECK_ADMIN_PASSWORD` (or `_PASSWORD_FILE`).
- **Scripts calling the API need a token.** A cron job that `curl`s
  `POST /api/feeds/refresh` now gets 401. Create a token under **Settings** and
  send it as `Authorization: Bearer ...`, or run
  `docker exec --user 1000:1000 cvedeck cvedeck-admin refresh-feeds`, which
  needs none. The systemd timer installed by `deploy/install.sh` now uses the
  latter; re-run the installer to pick it up.
- **Behind a proxy on another host or container**, set
  `CVEDECK_COOKIE_SECURE=true` (or let uvicorn trust the proxy with
  `FORWARDED_ALLOW_IPS`), and make sure the proxy passes the original `Host`
  header.

### Added

- **Built-in login (Req 16).** Until now every endpoint was open to anyone who
  could reach the port, and the only advice was to put a proxy in front, which
  most self-hosted installs don't have. Now:
  - A single account, with no default password. A fresh instance prints a
    one-time setup code to its log, and the dashboard's setup page needs it, so
    whoever reaches the instance first cannot claim it without also being able
    to read its logs. Passwords are at least 12 characters and stored as scrypt
    hashes.
  - Sessions in an `HttpOnly`, `SameSite=Strict` cookie that end after 7 days
    unused or 30 days in total. Changing the password signs out every other
    session. A cookie-authenticated request that changes something must come
    from the dashboard's own origin.
  - API tokens for scripts, created, listed and revoked under **Settings**,
    shown once and stored as hashes. Tokens cannot manage the account.
  - Failed sign-ins and setup attempts back off per client address and
    username, from 30 seconds doubling to 15 minutes.
  - `cvedeck-admin`, run on the host: `reset-password` for a lost password,
    `create-user`, and `refresh-feeds`.
  - `CVEDECK_AUTH=disabled` for instances already behind an authenticating
    proxy; any other value leaves login on, and a warning is logged while it is
    off. Demo mode needs no login.

  Protection is attached to whole routers, so a route added later is protected
  without asking. `tests/test_auth_enforcement.py` discovers every route from
  the application and fails if one outside the five-route public allowlist
  answers an anonymous request (Property 12); it was run against the app with
  the protection removed and failed as it should.

### Changed

- **`GET /api/health` describes the server's configuration only to a signed-in
  caller.** Anonymously it reports status, version, demo mode and whether login
  is required -- enough for health checks and the sign-in page -- and no longer
  whether a server SSH key is configured.
- **The API documentation moved behind sign-in**, from FastAPI's default public
  `/docs`, `/redoc` and `/openapi.json` to `/api/docs` and `/api/openapi.json`.
- **Application log lines now appear.** Alembic's logging setup silenced every
  `app.*` logger when migrations ran, so messages such as "Demo mode: seeded 12
  machines" had never been printed. Sign-ins, token changes and the setup code
  depend on them.


- **The README leads with the product.** A logo, a one-line summary, links to
  the main documents, and demo-mode screenshots of the fleet overview and a
  host's findings, in light and dark to match the reader's GitHub theme. The
  Windows limitation and the no-authentication warning are callouts, source
  builds and Compose are collapsible, and the documents are listed in a table.
  The logo lives in `docs/assets/`, with the wordmark drawn from Archivo's
  letterforms so it renders without the font.

- **The development story reads as one document.** A light edit for voice and
  cohesion: Chapters 6 and 7 are rewritten to match the rest, repeated recaps
  and closing summaries are trimmed, and the intro says what connects the
  chapters. It is now written in the first person, since this is a personal
  project. No facts, figures or code references changed. Chapters 6 and 7 have
  shorter titles, and Chapter 10's ends "never really mine"; the link to it from
  `docs/design/README.md` follows.

### Fixed

- **The "Actively exploited" card could show a count next to "no exploit data
  loaded".** Findings keep their KEV flag from an earlier refresh, so once the
  feed stopped being usable -- or in demo mode, before Refresh intel -- the card
  showed a number that contradicted its own label. It now shows a dash, like
  the Exploited column.

- **The interface-structure diagram in the methodology document did not render
  on GitHub.** Its arrows pointed at `Drill-Down Workspace`, a subgraph title
  containing spaces rather than a node mermaid can link to, so GitHub showed a
  parse error in its place. The subgraphs now have IDs. All five diagrams in the
  document were checked with mermaid's own parser, which reproduced GitHub's
  exact error before the fix and accepts every diagram after it.

---

## [0.6.0] - 2026-09-13

The first public release. Launch preparation: the design system finished and
enforced, an icon set, a demo mode, and the repository readied for publication.

### Added

- **Publication guards (`.githooks/`).** A `pre-commit` hook that refuses to
  stage a credential-shaped file — `.env`, a database, a key or certificate, a
  private key block, a provider token — and a `pre-push` hook that repeats the
  check over everything a push would publish. It scans the diff as well as the
  final tree, because history is published too and a secret introduced in one
  commit and removed in the next still leaks.

  The push hook is aware of where it is pushing. A private work-in-progress
  remote gets the content checks alone and completes in about a second; the
  public remote additionally gets branch policy (`main` and `v*` tags only), a
  refusal of any non-fast-forward, an author-email check, version-string
  agreement, the spec-citation invariant and both test suites. That split is
  deliberate: work in progress legitimately has failing tests, and a guard that
  refuses to back it up is a guard that gets switched off. The public remote is
  matched on its URL rather than its name, so renaming a remote cannot route
  around it.

  Enable per clone with `git config core.hooksPath .githooks` — the setting is
  local, so a fresh clone has the hooks off. `CVEDECK_SKIP_TESTS=1` skips only
  the suites while keeping every content and policy check, which is a better
  escape hatch than `--no-verify`.

  This makes the rule in `AGENTS.md` §6 enforced rather than requested. It found
  a real violation on its first run, before the repository had a single commit —
  see **Fixed** below.

  Both hooks also refuse any file that is tracked while an ignore rule says it
  should not be — which only happens through `git add -f`, the one move that
  defeats an ignore rule. The check covers `.gitignore`, `.git/info/exclude` and
  the global excludes file together, so local working files stay local without
  the tracked hook having to name any of them.

  A checkout can declare a role in its own local git config, which is never
  pushed: `cvedeck.role staging` makes the push hook refuse the public
  repository outright, and `cvedeck.role public` makes the commit hook refuse
  anything not produced by a sync. A clone with no role set — any
  contributor's — behaves normally. This supports keeping a private working
  history separate from the published one, with the published folder written
  only by snapshots.

- **`scripts/check_spec_citations.py`.** Verifies the specification invariant in
  both directions: every `Req X.Y` and `Property N` reference resolves, and no
  acceptance criterion is left uncited. Two parsing details matter and were both
  wrong in earlier ad-hoc attempts — citations are written in groups, so
  `(Req 4.1, 4.3, 5.1)` is three references and not one, and a bare `Req N`
  with no sub-number is a reference too. Run by the pre-push hook.

- **`scripts/Verify-Release.ps1`.** The pre-release sequence in one command:
  version agreement, spec citations, both suites, one Alembic head, the
  production build, `npm audit`, then a container build and a demo-mode probe.
  The container check is the one that is both most important and easiest to
  skip — it is the only thing that exercises the built dashboard as a user
  receives it, served as static assets by the backend rather than by the Vite
  dev server.

- **Demo mode (`CVEDECK_DEMO_MODE`).** Seeds a fictional twelve-host fleet into
  an empty database — 144 findings across eleven Linux hosts, plus a Windows
  host enrolled but never scanned — and
  **refuses every route that reaches the network**: `POST /api/scans`,
  `POST /api/discovery/sweep`, and `POST /api/scans/test-connection` all return
  403.

  The refusal is the point. Those routes take a hostname or a CIDR plus
  credentials and connect to them, so a public instance with them enabled is an
  SSH/WinRM client and port scanner any visitor can aim at any address, with the
  traffic originating from the host rather than the visitor. The guard is a
  route-level dependency rather than a check in the handler body, because
  FastAPI resolves a handler's parameter dependencies first: as a body check,
  the `ScannerEngine` was constructed before the guard ran and its own failure
  surfaced instead of the 403.

  The seeded fleet deliberately carries the states worth seeing rather than a
  tidy list of healthy hosts: a host that has never been scanned, one whose
  credentials failed, one unreachable, one scanned while an advisory source was
  down, one last scanned a month ago, findings CISA lists as exploited, and
  findings whose exploitation status was never checked. `kev_listed` holds all
  three of its states, and the tests assert that it keeps them.

  Seeding is guarded on an empty fleet, so restarting a demo container does not
  duplicate it and enabling the flag against a database holding real results is
  a no-op. Reported at `GET /api/health` as `capabilities.demo_mode`.

- **An icon set (`components/Icon.tsx`).** 37 Lucide stroke icons plus the Linux
  and Windows marks, inlined as SVG. No icon dependency and nothing fetched at
  runtime — the same reasoning that vendored the fonts: this is a scanner run on
  isolated networks, where a CDN request never resolves, and a dashboard load
  should not report the host's IP to a third party. Icons are sized in `em` and
  coloured with `currentColor`, so they scale with their type and theme for
  free.

- **Loading skeletons (`components/Skeleton.tsx`).** The fleet list had no
  loading affordance: the first fetch rendered an empty table, which on a cold
  container is indistinguishable from "you have no machines" and from "the
  backend is down". Both empty states are now gated on the loading flag —
  gating only the first moved the problem rather than fixing it, since the
  filter branch then claimed no machines matched filters the user had not set.

- **A favicon and page metadata.** The repository previously contained no images
  at all. The mark is a stamped asset tag, drawn from the "rack and label"
  language, with `color-scheme` and `theme-color` set so the browser paints the
  right ground before the stylesheet lands.

- **A source link in the dashboard header.** CveDeck is served over a network
  under the AGPL, whose section 13 exists so people using software over a
  network can still reach its source. Offering the link in the interface is the
  straightforward way to honour that.

- **`frontend/src/fonts/OFL.txt`.** Four `.woff2` files ship with the
  application; OFL clause 2 requires the licence to accompany them.

- **Repository furniture for publication:** Dependabot configuration (pip, npm,
  GitHub Actions, Docker), issue templates with a `config.yml` routing security
  reports to private advisories rather than public issues, a pull-request
  template, and an advisory `pip-audit` / `npm audit` CI job. The audit job is
  deliberately non-blocking: an advisory can land against a transitive
  dependency at any hour, and a red X on unrelated pull requests trains people
  to ignore red Xs.

### Changed

- **The default host port is 3325, not 8080.** 8080 is the most contested port
  in a self-hosted stack — qBittorrent, Jenkins, UniFi, Traefik, Guacamole and a
  long tail of others default to it — so the documented `docker run` and compose
  setup would collide on exactly the kind of host CveDeck is meant for. 3325
  ("DECK" on a phone keypad) is unassigned in the IANA registry, used by no common
  self-hosted or security tool, and far below every OS's ephemeral port range.
  Only the host-side default changes: the container still listens on 8000, so a
  deployment that maps its own port is unaffected, and `PORT` in `.env` still
  overrides it.

- **Windows scans are refused, and the product no longer claims to scan
  Windows.** `POST /api/scans` returns 422 for any batch containing a Windows
  target, with the reason. WinRM collection exists, but nothing can match what it
  collects: OSV has no Windows ecosystem — it rejects the query with HTTP 400 —
  OS-level Windows exposure lives in cumulative KB updates that nothing here maps
  yet, and NVD is off by default. A Windows scan therefore finished with zero
  findings, which is exactly what a clean host looks like. Refusing is the only
  honest answer until matching exists (new **Requirement 10.8**; Requirement 1.2
  is marked deferred rather than removed).

  A mixed batch is refused whole rather than having its Windows targets dropped,
  since dropping them would report the batch as done when part of it was never
  attempted. The dashboard stops offering what the API refuses: the scan form
  labels Windows *not yet supported* and explains why when auto-detection lands
  on it, per-host quick scans are disabled for Windows hosts in the fleet and
  discovery views, and fleet re-scans leave Windows hosts out and say how many.
  Windows hosts can still be discovered and enrolled.

  The demo fleet follows: its Windows domain controller had been shown as
  successfully scanned with sixteen findings, which advertised the very
  capability being withheld. It is now enrolled and never scanned, and the
  Windows host that showed a connection failure — implying a scan was attempted
  — became a Linux bastion host carrying that state instead. README, the page
  description, `DEPLOYMENT.md` and `SECURITY.md` no longer describe Windows as
  scannable.

- **Exploitation is now the only thing painted red.** The "Actively exploited"
  triage card shared `data-tone="critical"` with the "Critical findings" card
  beside it, so the one distinction the entire ranking is built on was not
  encoded in the palette at all, on the screen where it matters most. It now
  uses `--exploit`, the red the palette reserves for exactly this — and drops
  back to a neutral tone when the KEV feed has never loaded, because a zero
  there is an absence of an answer rather than an all-clear.

- **Every emoji in the interface replaced with icons.** 74 in total. Emoji
  render as three different drawings across Windows, macOS and Linux, cannot
  respond to the theme, and were announced by screen readers alongside the
  labels they sat next to. Two of them also contradicted the palette directly:
  a red beacon on the Critical findings card, where severity must stay amber,
  and a yellow bolt on a scan action, where actions are verdigris.

- **A type scale and a spacing scale.** There were 25 distinct font sizes across
  87 declarations, nine of them between 0.72 and 0.90rem doing the same job —
  0.75 and 0.76 were a rounding error apart, not a decision. Now nine named
  steps. Spacing had one token that almost nothing used; it now has a 4px ramp,
  applied to new and touched rules rather than retrofitted blind.

- **The light palette is defined once.** It existed as two byte-identical
  55-line blocks — one in a `prefers-color-scheme` query, one under
  `[data-theme="light"]` — so every light-theme colour had to be changed twice
  and silently drifted if it was not. Colours are now `light-dark()` pairs in
  `:root`, with three small `color-scheme` rules deciding which half applies.

- **`color-scheme` is now declared.** It never was, so native scrollbars, form
  controls and the browser canvas rendered light while the application rendered
  dark.

- **Radii use their tokens.** Twenty hardcoded values (4, 6, 8, 10 and 12px)
  bypassed the 2/3/4px scale, concentrated on modals, cards and toasts — the
  largest and most-noticed surfaces, and precisely where the documented "the
  10-14px radius everywhere is the tell of a template" intent was being
  contradicted.

- **Shadows and scrims are tokenised**, including one `rgba(0, 0, 0, 0.08)`
  hover state that was invisible in the theme it shipped in.

- **The dashboard version badge reads `GET /api/health`** instead of a literal
  in JSX. The version a user quotes in a bug report is now the version actually
  running, and cannot drift by construction.

- **README rewritten for an outside reader.** Quick start moved above the
  from-source instructions, the feature list rewritten out of its
  marketing register into the voice of the rest of the documentation, badges
  added, and the Kiro credit moved in from a file that is not published.

- **`docker-compose.yml` pulls the published image** rather than building from
  source, so `docker compose up -d` works without a checkout. `build: .` is one
  comment away for development.

- **Backend packaging metadata:** `license`, `authors`, classifiers and
  `[project.urls]` added to `pyproject.toml`; `license` added to
  `package.json`.

### Fixed

- **An OSV outage produced a clean scan instead of a partial one.** This broke
  the promise the project is built around (Requirement 10.1, Property 5), on
  Linux as well as Windows, and it shipped undetected through every earlier
  release.

  `OsvHttpClient` caught every per-query failure and returned no advisories. The
  matcher marks a source unavailable only when the client raises, so an
  unreachable OSV, an HTTP 5xx, or a query OSV rejects all came back as a
  complete scan with zero findings. It also cached those failures as negative
  results for the rest of the scan.

  The matcher's own degradation test passed throughout, because it drove the
  matcher with a fake client that *raised* — proving the matcher correct at a seam
  the real client never reached. The client now raises `OsvUnavailableError`
  whenever any query goes unanswered, caches nothing from a failed call, and nine
  new tests drive the **real** client through a mocked transport: unreachable,
  HTTP 503, and OSV's 400 for an invalid ecosystem, each checked at the client and
  again through the matcher. Eight of them fail against the previous client; the
  ninth guards the healthy path. Found in pre-publication review by asking what a
  Windows scan would actually match against.

- **A real host address from the development network was in a test fixture and
  a UI placeholder.** It was used as an enrollment fixture in the discovery
  tests and as the example hostname in the scan form, so it had shipped in the
  dashboard for several releases. Both now use the repository's documentation
  placeholder, and the discovery test's other fixture moved off that subnet too.

  `AGENTS.md` §6 forbids this in exactly those words — "never commit secrets,
  credentials, or real hostnames from your own network -- including in test
  fixtures" — and the sentence had been in the contributor guide the whole time.
  Several deliberate pre-publication reviews missed it, because they searched
  for the markers that feel like leaks: a username, an old project name,
  absolute paths. An address in a test fixture is indistinguishable from a
  placeholder, which is the entire difficulty. The `pre-commit` hook added above
  caught it on its first run.

  Every address in the repository is now loopback, an RFC 1918 private-range
  example, or an RFC 5737 documentation address, and that is recorded as a
  property in the methodology document rather than left as a habit.

- **The push hook's author-email check passed silently on a first push.** When
  the remote has never seen the branch, the range starts from the empty tree,
  and `git log <tree>..<commit>` is an error rather than a range. With stderr
  discarded, that error read as "no offending commits" — so the check that
  exists to keep a personal address out of a public history did nothing on the
  one push where every commit is new. The range is now built from commits only.
  Earlier testing missed it because the throwaway remote already had history.

- **The local version gates checked two of the four version strings.** The push
  hook and `Verify-Release.ps1` compared `backend/pyproject.toml` with
  `frontend/package.json`, but not `backend/app/api/app.py` — which is what
  `/api/health` reports and therefore what a bug report quotes. The release
  workflow checks all four, so a local "all clear" could still fail in CI after
  the tag already existed. Both now use the same expressions as
  `.github/workflows/release.yml`, and the hook reads the versions from the
  commit being pushed rather than from the working tree.

- **`Verify-Release.ps1` could not run under Windows PowerShell 5.1.** It used
  `-SkipHttpErrorCheck`, which exists only in PowerShell 7, so every demo-mode
  refusal check would have reported a failure; and it combined
  `$ErrorActionPreference = 'Stop'` with redirected native stderr, which on 5.1
  aborts the run at the first warning npm or docker prints. It judges every
  check by exit code, so it now continues on stderr.

- **A spec cross-reference broken by the renumbering.** One requirement
  described itself as extending "Req 12", which was correct when the requirement
  it referred to was numbered 12 and wrong once it became 10. The check written
  to catch this class of breakage looked for `Req N.M` and for the word
  "Requirement"; a bare `Req N` matched neither. The checker now parses bare and
  comma-grouped references.

- **A count in the README that was simply wrong.** The specification has 85
  acceptance criteria, not the 79 previously claimed. The published documents no
  longer state these totals at all — an earlier "240 citations" claim had gone
  stale the same way — and point at `scripts/check_spec_citations.py` instead.

- **The README's headline install command did not work.** It named
  `cvedeck:latest`, an image that exists on no registry; releases publish to
  `ghcr.io/reprodev/cvedeck`. This was the first command a visitor would run.

- **`frontend/package.json` was version `0.0.0`** across every release through
  0.5.2. The release workflow gated the tag against `app.py` and
  `pyproject.toml` but not the frontend, so it drifted unobserved. The gate now
  covers it.

- **`.workspace-tab-btn` was defined twice** with conflicting designs, so the
  solid-accent active state intended for the top navigation never rendered —
  both the navigation and the drill-down sub-tabs fell through to the tinted
  treatment and were indistinguishable. The two are now distinct: the
  navigation changes which application you are in, the sub-tabs filter one
  table.

- **`.search-box` was also defined twice**, with a dead twin carrying a
  different flex basis, input background and focus-ring width.

- **`severity-badge` was not a class.** The discovery view's port and service
  pills carried `badge-low` for colour but never `badge` for shape, so they
  rendered with a tint and no pill.

- **Three discovery cells requested JetBrains Mono**, which is not loaded
  anywhere, and silently fell back to generic monospace instead of IBM Plex
  Mono.

- **`.patch-filter-btn` and its four variants were dead**, left behind when that
  filter row became sub-tabs.

- **`SECURITY.md` pointed at a roadmap that was not a public artifact**; it now
  links `AGENTS.md` §5.

- **Four chapters of `docs/DEVELOPMENT_STORY.md` were still marked
  `(Unreleased)`** long after shipping in 0.4.0.

- **`AGENTS.md` §6 addressed "the user"**, who has no referent to an outside
  reader — agent-harness instruction that had leaked into a contributor
  document.

- **`DEPLOYMENT.md`'s upgrade instructions said `--build`**, which no longer
  applies now that compose pulls. Without `docker compose pull` the old image
  keeps running, the database migrates forward, nothing errors, and the only
  symptom is that the release you expected is not the one running.

### Removed

- **`MOVING-TO-LOCAL-FOLDER.md` and a tracked editor artifact are no longer in
  the repository.** Both were `export-ignore`d, which only affects
  `git archive` and does nothing for `git push`. They are now untracked and
  ignored. The two pure-IDE files under `.kiro/specs/cvedeck/` (a spec UUID and
  a map of task run timestamps) went with them; the specification text itself
  stays, because roughly 240 `Req X.Y` and `Property N` citations across the
  source and tests point into it.

### Changed

- **Node 22, and the frontend toolchain brought up to date.** Node 20 left
  maintenance in April 2026, so the Docker build stage and both CI jobs were
  running an end-of-life runtime. `Dockerfile` now builds on `node:22-alpine`
  (v22.23.2) and CI pins `node-version: "22"`.

  The toolchain moved with it: **vite 5.4 to 8.3**, **vitest 2.0 to 5.0**, and
  **@vitejs/plugin-react 4.3 to 6.1**. That clears all five advisories `npm
  audit` reported -- one critical (`@vitest/mocker` arbitrary file read via a
  redirect mock), one high (`vite` path traversal in optimized-deps `.map`
  handling), and three moderate -- and `npm audit` now reports zero. None of
  them ever reached the shipped image, which serves pre-built static assets, but
  a public repository advertising a critical advisory invites a report that
  costs more to answer than the upgrade did.

  Vitest 5 is what forced the Node bump rather than the other way round: it
  requires `^22.12 || ^24 || >=26`, while vite 8 is content with 20.19.

  `package.json` now declares `engines: { node: "^22.13.0 || ^24.0.0 || >=26.0.0" }`
  -- the actual intersection of what vite, vitest and jsdom require, so a
  contributor on an older runtime gets a clear npm warning instead of confusing
  test failures.

  jsdom stayed on 29 deliberately. It was not one of the advisories, and jsdom
  30 requires `^22.22.2 || ^24.15.0`, which is stricter than anything else in
  the toolchain and excludes Node 24.0 through 24.14 -- a constraint with no
  security benefit attached.

  No source change was needed: 249 frontend tests, the typecheck, and the
  production build all pass unaltered, and the built asset hashes are unchanged.

- **Every acceptance criterion in the spec is now cited from the code.** The
  source carried 240 `Req X.Y` citations, and all of them pointed at
  Requirements 1 to 7. Requirements 8 to 15 — network discovery, SSH key
  authentication, trustworthy scan reporting, host runtime context, fleet-scale
  operation, remediation guidance and demonstration mode — had none, and the
  demo-mode module referenced the spec not at all.

  That is the half of the project's own rule that had quietly stopped being
  followed. `AGENTS.md` §0 names the spec as the source of truth and tells
  contributors to update it alongside any behaviour change; `tasks.md` maps
  tasks to requirements, but it was completed before those eight requirements
  existed, so nothing linked them to the code that implements them. A reader
  checking whether the citations were real would have found seven requirements
  covered and eight decorative.

  All **85 criteria across all 15 requirements** are now cited, verified by
  `scripts/check_spec_citations.py`, which resolves every reference against
  `requirements.md` and `design.md` and separately checks that no criterion is
  left uncited. Docstrings and comments only — no behaviour changed, and the 422
  backend and 249 frontend tests pass unaltered.

- **A stale cross-reference in the spec is corrected.** Requirement 15.6 said it
  extended "Req 12", written when the requirement now numbered 10 was numbered
  12. The renumber above moved the headings but not the in-text references, and
  the check that was supposed to catch this looked for `Req N.M` and the word
  "Requirement", so a bare `Req N` slipped through. It now reads Req 10, and the
  checker parses bare and comma-grouped references too.

- **The specification's requirements are renumbered to run contiguously.** The
  six requirements added after `tasks.md` was completed were numbered 12 to 17,
  leaving nothing at 10 or 11 and making the numbering read as an error rather
  than a gap. They now run from 10:

  | Was | Is | |
  | ---: | ---: | :--- |
  | 12 | **10** | Trustworthy scan reporting |
  | 13 | **11** | SSH key-based authentication |
  | 14 | **12** | Host runtime context |
  | 15 | **13** | Fleet-scale operation |
  | 16 | **14** | Accurate and reachable remediation guidance |
  | 17 | **15** | Public demonstration mode |

  No citation changed. All 240 `Req X.Y` references in the source and tests
  point at Requirements 1 to 7, and nothing outside `requirements.md` mentioned
  the renumbered ones -- not the design document, not `tasks.md`, not this
  changelog. Earlier entries here that cite a requirement number are therefore
  still correct as written.

  Requirements 9 and 11 both cover SSH key authentication, which is what made
  the gap look like a mistake in the first place. The addendum now says so and
  explains how they differ.

### Repository

- **The repository was re-established with fresh history.** Development happened
  in a folder named after a working title the project outgrew, and that name --
  along with a local absolute path -- survived in old commit messages and in a
  since-corrected CHANGELOG entry, even though no tracked file at `HEAD`
  mentioned either. Restarting the history is what removes them; rewriting 86
  commits to scrub two strings would have been more disruptive and less
  complete. Nothing is lost: both side branches were fully merged first, and the
  specification, the changelog, and the development story are the continuous
  record of how the project got here.

- **A code of conduct** (`CODE_OF_CONDUCT.md`), Contributor Covenant 2.1, linked
  from `README.md` and `CONTRIBUTING.md`. It was the only standard file a public
  repository is expected to carry that was still missing.

- **The three design mockups are published** as `docs/design/`, with the
  reasoning that chose between them. They had been kept local and git-ignored as
  evaluation artifacts, but Chapter 10 of the development story argues that
  putting two renderings side by side settled a question no amount of discussion
  had, and that argument is considerably weaker when the renderings themselves
  are not in the repository. They are a snapshot of the decision and are
  deliberately not kept in step with the dashboard.

---

## [0.5.2] - 2026-09-03

A visual identity, and the token cleanup it exposed.

### Changed

- **New design language: "rack and label".** A fleet is physical, so hostnames
  render as stamped asset tags rather than links. Archivo (variable, width axis)
  and IBM Plex Mono replace Inter and JetBrains Mono; an industrial enamel
  palette replaces near-black navy.

  The previous look was the AI-default signature almost literally: every colour
  token was Tailwind's stock palette unmodified (`blue-500`, `rose-500`,
  `slate-400`) and the typefaces were the most common pairing in generated UI.

- **Colour is now scarce and earned.** Three tiers and nothing else: neutral for
  interface, a single amber ramp for severity, and red reserved exclusively for
  confirmed exploitation. Previously an unexploited Critical and an actively
  exploited finding were both red — mocking both treatments side by side showed
  the red criticals swamping the exploitation marks entirely, which quietly
  undercut the ranking the previous two releases were built around.

- The asset tag's **left edge repeats the exploitation state**, so it survives
  peripheral scanning and colour-vision deficiency.

### Fixed

- **`var(--primary)` was referenced nine times and defined nowhere.** Every
  "active" state on the nav tabs, platform filters and blast-radius filters had
  been falling back to transparent since it was written; the indigo appearance
  came from a hardcoded box-shadow, not a fill.
- **138 hardcoded colour literals removed** — 102 in `index.css` outside the
  palette blocks, 36 in JSX `style` props, all Tailwind defaults. None could be
  reached by the token layer, which is why the theme toggle was only ever
  partly working and why a palette swap left indigo everywhere. The v0.5.1 fix
  addressed a handful of these; this is the rest.
- Two competing `.hostname-link` rules and a duplicate `.workspace-tab-btn`
  block, where the later definition silently won.

### Changed — second pass

The first pass over-applied its own rule. "Colour is scarce" is right for the
*data*; applying it to the *interface* as well left the primary action grey on
grey and the whole surface at one flat value.

- **Verdigris accent** — what copper does on real equipment. Chromatically
  opposite the amber ramp, so it carries every interactive element without ever
  competing with severity, and it appears nowhere in the data. The primary
  action looks like one again.
- **Wider surface range.** The previous values sat inside about eight levels, so
  nothing read as layered — disciplined but flat.
- **The severity ramp is legible at the bottom.** It now separates by saturation
  rather than by lightness. The first version pushed Medium and Low so far down
  in value they were unreadable, which only surfaced against a real fleet
  carrying 398 Mediums; the seed had none.
- **A wordmark instead of an emoji and a name.** `cve` sits quiet and `DECK` is
  stamped with the same border, inset and letterspacing as the hostname tags, so
  the logo and the host rows are visibly the same idea.

### Fixed — mobile

- **Roughly 360px of dead vertical space at phone width.** `.toolbar` switches to
  `flex-direction: column` below 700px, and a flex-basis is read along the *main*
  axis — so `flex: 1 1 280px` on the search box stopped meaning "280px wide" and
  started meaning "280px tall, and grow". Two children doing that pushed the
  fleet table a full screen below the fold, on the layout with the least room to
  spare.
- **The fleet table now becomes cards below 700px**, with each cell's field name
  supplied from a `data-label`. The `<table>` element is unchanged; this is a
  re-flow, not a restructure.
- **Column priority by information value.** Medium and Low drop out below 1080px,
  the per-row quick-scan button below 1000px, and platform below 900px — so
  Exploited, Critical and High stay on screen at tablet width instead of sitting
  behind a horizontal scroll nobody performs. Targeted by `data-col` name rather
  than `nth-child`, which would shift the moment a deployment with a
  server-managed SSH key adds the select column.
- **Triage cards go to one column below 520px** and turn horizontal, which reads
  faster and costs a third of the height of the stacked form. Two 175px cards
  could not hold "3 hosts · 3 on CISA KEV" without breaking it over three lines.
- `minmax(0, 1fr)` and `min-width: 0` on the triage grid: a `1fr` track carries
  `min-width: auto` and refuses to shrink below its content, so the long mono
  strings were setting the floor.

- **The drill-down sub-tabs overflowed too.** The Dependency Map grid carried a
  hard `minmax(360px, 1fr)` track floor — wider than the content area of a 390px
  phone, so the track could not shrink and the page grew instead. Inside each
  card, a long package identifier and a severity badge both defaulted to
  `min-width: auto` and pushed each other 52px past the card's own edge.
  By Package was worse at +125px, from unbreakable package identifiers and
  nested drawer tables.

Verified by measurement rather than by eye — `scrollWidth === clientWidth` at
360, 390 and 820px, and across all five drill-down sub-tabs.

### Fixed — a blank dashboard after every upgrade

- **The served frontend now sends cache headers.** Without them, upgrading broke
  the dashboard for anyone whose browser had it open before. The build emits
  content-hashed asset names and `index.html` names the current ones, so a
  cached `index.html` outlives the assets it points at: after an upgrade the
  browser requests hashes that no longer exist, and the page loads with no CSS
  and no JavaScript. Nothing errors. The page is simply blank, and the only cure
  a user can find is clearing site data.

  `index.html` is now revalidated on every load; everything under `/assets/` is
  `immutable` for a year, which is safe precisely because the content hash is in
  the filename. The two policies are opposites on purpose, and a test asserts
  they never converge.

  Found while diagnosing a phone that rendered black: it was serving a cached
  entry point from three builds earlier.

### Removed

- **The runtime request to `fonts.googleapis.com`.** Both families are now
  vendored as latin-subset woff2 under `src/fonts/` (136KB total). This is a
  correctness and privacy fix as much as a design one: on the isolated networks
  this scanner is built for, the fonts silently never loaded and the shipped
  design was not the design operators saw — and every dashboard load reported
  the IP of a machine running a vulnerability scanner to a third party.

Frontend tests: 244, unchanged and unmodified. `vite.config.ts` sets
`css: false` for vitest, so the suite cannot see styling — which makes an
untouched green suite the evidence that this stayed in the visual layer.

---

## [0.5.1] - 2026-09-02

Dashboard usability. Reviewed by running the app against a seeded twelve-host
fleet and looking at it, which is how the first two items below were found --
neither is visible by reading the code.

### Added

- **Exploitation column in the fleet table.** The three actively exploited hosts
  previously looked identical to every other row: the KEV signal existed only in
  a summary card. Carries the same three states used everywhere else -- a badge,
  a muted zero for checked-and-clear, and a dimmer dash for never-checked.
- **Risk ordering by default.** The fleet table sorted alphabetically, which put
  an actively exploited host eleventh of twelve. Default order is now KEV, then
  critical, then high -- the ranking the findings table already used, applied to
  hosts.
- **URL-backed navigation** (`#/fleet`, `#/scan`, `#/machines/<id>`). Screens can
  be linked, bookmarked, and reached with browser back. Previously every screen
  lived at `/`, so a refresh dropped you at the fleet list and sharing "look at
  this host" meant describing where to click.
- **Theme toggle**, cycling system → light → dark → system.

### Changed

- **The fleet summary is one row of four cards instead of ten in two rows.** The
  old layout stacked two five-card grids of identical visual weight where one
  counted *hosts* ("9 Critical P0 Hosts") and the other counted *findings* ("25
  Critical"), with nothing on screen saying so. Every card now counts hosts and
  states its unit ("3 hosts · 25 findings"); findings totals moved to a visually
  distinct strip that doubles as the severity filter.
- Stale, never-scanned and failed folded into one **Needs attention** card. Three
  separately-ignorable cards became one that answers a question worth asking
  daily: whose data can I not trust right now.
- Removed two prose panels -- one restated the card directly above it, the other
  was onboarding text that showed forever -- and the severity dropdown, which the
  new chip row duplicated.
- Roughly 900px of chrome before the first host row, down to about 330px at
  1600px wide: eleven hosts visible instead of four. At 820px the card grid
  wrapped 3+2 with an orphan and is now a clean 2×2.
- **The drill-down header got the same treatment as the fleet page.** Five KPI
  cards and a full-width progress card cost roughly 250px above the tabs, and
  duplicated counts the tabs already carried (`All Findings (6)` appeared in
  both). They are now a single strip: exploitation state, severity chips, and
  remediation progress, sharing `.sev-chip` with the fleet view so the two
  screens read as one product.
- **The host page now says whether anything on it is being exploited.** That was
  absent from the drill-down entirely, so a host flagged on the fleet page said
  nothing about it once opened. Three states as everywhere else: a count, "none
  actively exploited", and a quieter "exploitation unknown" when no finding here
  was ever checked.
- `MachineDrillDownView` split 1,761 → 1,377 lines; `CveDetailModal` and
  `RemediationCell` moved to `components/`. All existing tests passed untouched,
  which is the evidence the extraction preserved behaviour.

### Fixed

- **Light mode could not have worked.** Toasts, partial-scan badges, stale
  timestamps and empty states were light-first hardcoded colours patched back to
  dark by stray `prefers-color-scheme` blocks -- and no `data-theme` attribute
  can override a media query. Those are tokenised now (`--surface-muted`,
  `--warn-bg` / `--warn-text` / `--warn-border`), the stray blocks are gone, and
  the light query is guarded with `:not([data-theme="dark"])` so the toggle works
  in both directions rather than only away from the OS setting.
- **A malformed shared link would have crashed the app.**
  `decodeURIComponent` throws on a bad escape, which a truncated or hand-edited
  URL produces easily. `parseHash` now falls back to the raw segment.
- **Navigation would have lagged a frame behind every click.** The first routing
  implementation assigned `location.hash` and waited for the `hashchange`
  listener, which fires asynchronously in a browser and never in jsdom. State is
  now set at the call site; the listener handles only navigation originating
  outside the hook.
- Two implementations of `remediationStatusLabel` existed, in `lib/labels.ts` and
  privately in the drill-down, and they disagreed ("In progress" vs "In
  Progress"). Nothing imported the shared one, so no user ever saw it -- a trap
  waiting for someone to import the wrong one. Consolidated on the version that
  actually ships, so no visible text changed.
- Hostnames no longer break after their hyphen, which made `db-primary.lan` read
  as two hosts at narrow widths.
- **An intermittent test failure.** Vitest defaults to a 5s timeout, and
  `userEvent` simulates real typing with a delay per keystroke, so the form tests
  legitimately take one to two seconds each. Adding roughly fifty tests pushed
  the slowest of them over the default under parallel load, surfacing as a flake
  in `ScanFormView` -- a file none of this work touched. Raised to 20s. A flaky
  test is worse than a failing one: it teaches people to re-run rather than look.

Frontend tests 192 → 244.

---

## [0.5.0] - 2026-09-02

Threat-intelligence enrichment. Findings now carry evidence of whether anyone is
actually exploiting them, not only how bad they would be if someone did.

### Added

- **CISA KEV integration.** The Known Exploited Vulnerabilities catalogue is
  cached locally and joined against every finding. A finding on the KEV list is
  being exploited in the wild right now, and carries CISA's federal remediation
  due date.
- **FIRST EPSS integration.** Every finding is annotated with its modelled
  probability of exploitation in the next 30 days, and that probability's
  percentile rank. The percentile is shown alongside the raw score because the
  EPSS distribution is heavily skewed -- 0.07 reads as negligible and is in fact
  around the 94th percentile.
- **Real NVD 2.0 client** (`backend/app/scanner/nvd_client.py`). `NvdClient` had
  been a bare Protocol with nothing behind it since the first release. OS-level
  matching is opt-in via `CVEDECK_NVD_ENABLED` and self-throttles to NVD's
  published rate limits, treating a 403/429 as a source outage rather than an
  error so a throttled scan reports partial results instead of reading as clean.
- **`GET /api/feeds`** reports each feed's cache age, record count, and staleness.
- **`POST /api/feeds/refresh`** pulls both feeds. They refresh independently, so
  an outage at one upstream does not cost the other's update.
- **Fleet "Actively Exploited" triage card**, placed first in the triage row: a
  vulnerability being exploited today outranks one that merely scores highly.
- **Exploitation column in the findings table**, with EPSS score and percentile.
- **Risk ordering, on by default** -- KEV, then EPSS, then CVSS. A CVSS 6.5 that
  attackers are using outranks a CVSS 9.8 nobody has touched. A toggle restores
  CVSS order for compliance reporting.
- **Enrichment staleness banner**, shown whenever a feed is stale or unusable.
- **`cvedeck-feeds.timer`** (systemd) refreshes both feeds daily at 03:00 with
  a randomised delay and `Persistent=true`, installed and started by
  `deploy/install.sh`. The randomisation is not cosmetic: every instance firing at
  exactly 03:00 would be a self-inflicted thundering herd on two free public
  services this project depends on. Docker deployments get a cron one-liner in
  `DEPLOYMENT.md`.

### Changed -- BREAKING

- **Renamed throughout to CveDeck.** Done now, before the first public release,
  because it is the only moment it costs nothing: there are no external users to
  break, and after launch the environment-variable prefix would be frozen forever.

  | Was | Now |
  | :--- | :--- |
  | `CVE_SCANNER_*` (20 variables) | `CVEDECK_*` |
  | `cve_scanner.db` | `cvedeck.db` |
  | `cve-scanner:latest` (image) | `cvedeck:latest` |
  | `cve-scanner.service` | `cvedeck.service` |
  | `cvescanner` (service user) | `cvedeck` |
  | `/opt`, `/etc`, `/var/lib/cve-scanner` | `.../cvedeck` |
  | `deploy/nginx/cve-scanner.conf.example` | `deploy/nginx/cvedeck.conf.example` |

  **Upgrading an existing local install:** rename every `CVE_SCANNER_*` variable
  in your env file to `CVEDECK_*`, and rename the database file:

  ```bash
  mv /var/lib/cvedeck/cve_scanner.db /var/lib/cvedeck/cvedeck.db
  ```

  The filename change is silent if you skip it -- the application creates a new
  empty database rather than failing, so an un-renamed file looks like a fleet
  that lost all its history. Rename it before the first start.

  No schema change: the database itself is untouched, only its filename.

### Changed

- `MachineSummary` gained `kev_count`; `CveFindingOut` gained `kev_listed`,
  `kev_due_date`, `epss_score`, and `epss_percentile`.
- Findings are enriched after matching and before persistence, so the signals are
  stored rather than merely displayed. `Matcher.match` remains pure and untouched.

### Invariants

- **An unenriched finding is visibly unenriched.** `kev_listed = null` means "not
  checked"; `kev_listed = false` means "checked, and genuinely not in the
  catalogue". These are never collapsed, in the database, the API, or the UI.
  Presenting a stale or failed feed as "nothing here is being exploited" would be
  a silent false negative -- the same failure mode `last_scan_sources_ok` exists
  to prevent for scan sources.
- **A failed refresh never empties a good cache.** Yesterday's KEV answer beats
  no answer, and an empty catalogue from a 200 response is treated as a failure
  rather than written, because writing it would erase every KEV flag in the fleet.
- **Enrichment cannot cost a scan its findings.** A defect in the enrichment pass
  is logged and the findings persist unenriched; collected inventory is the
  expensive part of a scan and a local cache lookup must not put it at risk.

### Migration

`a1c7f3e9d204` adds `kev_entries`, `epss_scores`, and `feed_refreshes`, indexes
`cve_findings.cve_id`, and adds four nullable enrichment columns. Existing
findings migrate to `NULL`, not to `false` -- they were written before enrichment
existed and nothing checked them.

---

## [0.4.2] - 2026-09-01

A major information architecture and user experience restructuring release.

### Added

- **Top-Level Dedicated Workspaces:**
  Split the UI into 3 clean, dedicated workspaces accessed via the top navigation bar:
  - `📊 Fleet Overview`: Clean operational inventory of monitored infrastructure, KPI summary metrics, and 1-click triage action cards.
  - `🚀 New Scan`: Dedicated scanning workspace providing an uncluttered interface for initiating manual Linux (SSH) and Windows (WinRM) scans, live connectivity testing, and key auth.
  - `🔍 Network Discovery`: Zero-touch network sweep and automated asset onboarding.
- **Fleet Overview Quick Action Triage Cards:**
  Added high-signal, keyboard-accessible quick triage cards above the main machine inventory table:
  - 🚨 *Critical P0 Hosts*: Quickly isolates machines with Critical (CVSS 9.0–10.0) findings requiring immediate patching.
  - ⚠️ *High Risk Hosts*: Filters machines with High severity vulnerabilities.
  - ⏳ *Stale Scans*: Flags hosts whose last scan occurred more than 7 days ago.
  - 🆕 *Enrolled Hosts*: Highlights discovered hosts awaiting their baseline scan.
  Clicking any triage card applies an instant filter to the inventory table; clicking it again or using Space/Enter resets the filter.
- **Structured Machine Drill-Down & Findings Explorer:**
  Reorganized the single-pane machine inspection view into structured, focused sub-tabs:
  - `🛡️ Vulnerability Findings`: Full findings table with severity chips, search, patch readiness filters, and 1-click inspection modal.
  - `📋 Overview & Fix Plan`: Machine posture summary, KPI breakdown, actionable bulk fix script generator, and distribution upgrade guidance.
  - `🌳 Package Blast Radius`: Dependency impact assessment, reverse dependency counts, and leaf component purge indicator.
  - `📝 Remediation & Audit`: Dedicated compliance tracking table for auditing status and notes.

### Fixed

- **Eliminated horizontal overflow in Drill-Down Findings Table:**
  Replaced the cramped master-detail split pane with a full-width responsive findings table and rich inspection modal, providing complete horizontal breathing room for CVE details, severity badges, CVSS scores, remediation status, and inline note editors without clipping or horizontal overflow.

---

## [0.4.1] - 2026-09-01

A deployment reliability and UI refinement patch.

### Fixed

- **Docker container startup failure due to missing `alembic.ini`:**
  During database session initialization, the migration runner attempted to load
  `/app/alembic.ini`, causing `FileNotFoundError` and returning HTTP 500 across API
  endpoints on fresh container boots. `Dockerfile` now explicitly packages
  `backend/alembic.ini` into `/app`, and `app/data/migrations/env.py` and
  `app/data/migrations_runtime.py` include defensive `Path.is_file()` existence checks.
- **Scan Form field vertical misalignment:**
  Placing the platform auto-detection badge (`⚡ Auto-detected: Linux (SSH)`) inside a
  flex row with the `PLATFORM` label forced the label container to wrap into multiple
  lines, displacing the platform select input below neighboring fields. The badge is
  now positioned cleanly underneath the select input as a helper hint, and `.scan-form-grid`
  uses `align-items: start` to preserve horizontal alignment across all inputs.

---

## [0.4.0] - 2026-09-01

A correctness and capability release for the Linux path.

Two defects here share a shape with the one fixed in 0.3.1: an error path that
reported nothing, so the software looked like it was working. The OSV batch
endpoint silently stopped batching, and copy-to-clipboard did nothing at all on
the plain-HTTP origins this tool is actually reached on. Neither surfaced as a
failure. The reasoning behind each is in `docs/DEVELOPMENT_STORY.md`.

A second theme was capability that had been built and never exposed: per-source
status, scan timestamps, the engine's captured error message, and multi-target
batching all existed in the backend and stopped short of the API or the UI.

**Upgrading:** the schema is migrated automatically on first start, including
databases created before this release. Back up your database first; see
DEPLOYMENT.md.

### Fixed - Review pass

Found while reviewing this release before hand-off.

- **A marker inside `/etc/os-release` corrupted the batched context split.**
  The three inventory sections are separated by a delimiter, and the first
  section is arbitrary vendor-supplied text; a delimiter appearing inside it (in
  a `HOME_URL`, say) shifted every later section and produced a garbage kernel
  version with no error. Now split from the right, since only the leading
  section is target-controlled.
- **`useClipboard` left its reset timer running on unmount.** Copying a command
  and hitting "Back to machines" inside the two-second window fired setState on
  an unmounted component.
- **The clipboard's `aria-live` announcement was produced and never rendered**,
  so screen-reader users still got no copy confirmation -- the accessibility gap
  this release set out to close. Now rendered in both the drill-down and the
  CVE modal.
- **`DiscoveryView` seeded its enrolled-host set once and never resynced it**, so
  hosts already in the fleet showed "Add" whenever the machine list resolved
  after the view mounted, which is the normal ordering on a fresh page load.
- Credential validation errors no longer leak Pydantic's `"Value error, "`
  prefix into the operator-facing message.

### Fixed - Critical: the universal ecosystem fallback never batched

- **`_ALL_LINUX_ECOSYSTEMS` contained two names OSV.dev does not recognize**
  (`Arch Linux`, `Fedora`). OSV's `/querybatch` rejects the *entire batch* with
  HTTP 400 when a single query names an invalid ecosystem, so every batch that
  reached the universal fallback failed and silently degraded to the per-package
  error path: one HTTP request per package per ecosystem. On a 1,000-package host
  that is ~10,000 individual requests in place of ~20 batches, defeating the
  "fast scan" design the AGENTS.md matcher invariant describes.
- **Distributions without an OSV ecosystem now map onto the tracker they derive
  from** rather than being queried under a name OSV rejects: Oracle Linux and
  Amazon Linux resolve to Red Hat / AlmaLinux / Rocky Linux, Fedora resolves to
  Red Hat, and Arch takes the universal fallback.
- **Red Hat is queried unversioned.** OSV accepts `Red Hat:9` but returns nothing
  for it, so a version suffix succeeded while silently losing every finding.
- `tests/test_ecosystem_resolution.py` pins the valid/invalid ecosystem sets and
  asserts no input can resolve to a name OSV would reject.

Verified against the live API: the fallback batch now returns 200, and Oracle
Linux 9, Rocky Linux 9, Alpine 3.18, and an unknown distribution return 27, 49,
19, and 219 findings respectively.

### Fixed - Copy to clipboard silently did nothing on a LAN

- Both copy helpers guarded on `if (navigator.clipboard)` and did nothing when it
  was absent -- no error, no fallback. `navigator.clipboard` is undefined in any
  non-secure context, i.e. every origin except HTTPS and localhost, which is
  exactly how this tool is reached (`http://192.168.1.50:8000`). The headline
  "1-click fix" was a no-op for most real deployments, and the promise had no
  `.catch()`, so a rejected write became an unhandled rejection.
- New `useClipboard` hook: async API, `document.execCommand` fallback, an error
  toast on failure, and an `aria-live` announcement so the copy confirmation is
  not purely visual.

### Added - Schema migrations (Alembic)

- **Alembic migration story** (`backend/alembic.ini`, `backend/app/data/migrations/`).
  Previously `Base.metadata.create_all` was the entire story: correct for a fresh
  database, and no answer at all for an existing one, so any column added after
  v0.3.0 would have broken every deployed instance on upgrade.
- **`app/data/migrations_runtime.py:upgrade_to_head`** runs on first engine use for
  both the local and online databases, handling three cases: an empty database is
  created from ORM metadata and stamped `head`; a pre-Alembic database (tables but no
  `alembic_version`) is stamped at the baseline revision and migrated forward; an
  already-managed database is upgraded. Idempotent and safe on every startup.
- The Alembic env resolves the database URL through `app/config.py` rather than
  `alembic.ini`, so migrations always target the database the application uses and
  `app/config.py` remains the only module reading the environment.
- `render_as_batch` is enabled because the default SQLite deployment cannot
  `ALTER COLUMN`; it is a no-op on PostgreSQL.
- `tests/test_migrations.py` (5 tests) covers the fresh, pre-Alembic, and idempotent
  paths, and asserts existing rows survive a migration.

---

### Added - SSH key authentication (roadmap Phase A and B)

- **`Credentials` accepts `private_key` and `passphrase`** (both `SecretStr`),
  with `password` now optional and a validator requiring exactly one method.
  Password-only auth excluded every passwordless Linux environment.
- **`parse_private_key`** loads Ed25519/ECDSA/RSA keys in PEM or OpenSSH format
  from memory -- never written to disk, since a per-request credential written to
  a temp file outlives the request that supplied it. A wrong or missing
  passphrase is reported distinctly from a malformed key, and parsing happens
  before a client is allocated so a bad key is never reported as a connection
  failure.
- **Phase B server-managed key**: `CVEDECK_DEFAULT_SSH_KEY_PATH`,
  `CVEDECK_DEFAULT_SSH_KEY_PASSPHRASE`, and `CVEDECK_DEFAULT_SSH_USER`.
  A Linux target may omit credentials entirely and authenticate with the server
  key, which is what makes a credential-free fleet re-scan possible. The key is
  re-read per scan so rotation needs no restart. Windows has no fallback --
  WinRM has no SSH-key equivalent, so a missing credential is an error.
- A credential that cannot be resolved fails **that target only**, matching the
  engine's per-target fault isolation for targets that never reach the engine.
- `POST /api/scans/test-connection` resolves credentials identically, so
  pre-flight and the real scan can never disagree.

### Added - Richer Linux inventory

- **Running kernel (`uname -r`) and reboot-required detection.** A host can be
  fully patched and still running the vulnerable kernel it booted from, which a
  package-list-only scan reports as clean. Detected via
  `/var/run/reboot-required` (Debian/Ubuntu) and `needs-restarting -r` (RHEL).
- **Batched into one SSH round trip** with the os-release read, since each round
  trip pays full network latency. Output is captured into a shell variable rather
  than redirected, so the command contains no write redirect and the read-only
  collector invariant still holds.
- `Inventory` gains `kernel_version` and `reboot_required`.

### Added - Distribution coverage

- Oracle Linux (`ol`), Amazon Linux (`amzn`), SLES (`sles`/`sled`), and Raspbian
  are detected in `_parse_os_release`, with `ID_LIKE` used for derivatives.
- **The unknown-distribution fallback is no longer `deb`.** Silently assuming
  Debian produced confidently wrong matches; unrecognized distributions now
  resolve to `unknown`, which routes to the universal fallback.
- openSUSE is tested before SLES, since `opensuse-leap` contains `suse`.

### Added - Trust signals: telling "clean" apart from "broken"

A scan that ran against an unreachable advisory source reported `success` with a
reduced finding count, rendered as a green badge, and was indistinguishable from
a genuinely clean host. Several other states were equally invisible.

- **Data-source health is now reported.** `MatchResult.nvd_status` / `osv_status`
  previously dead-ended in the matcher. `MachineScan` gains `unavailable_sources`
  and `sources_ok`, persisted per machine as `target_machines.last_scan_sources_ok`
  and surfaced in the fleet table as a `⚠ Partial` badge plus a warning toast.
  A source that is not *configured* (NVD, currently) is not counted as unavailable,
  so the warning stays a signal rather than constant noise.
- **`ScanStatus.NEVER_SCANNED`.** Enrollment stamped `CONNECTION_FAILURE` on new
  rows, so every host added from network discovery showed a red failure badge
  before anything had tried to reach it. The new status renders neutral. Existing
  rows are backfilled where `last_scanned_at IS NULL`; rows that genuinely failed
  to connect keep their status.
- **`MachineScanOut.message`.** The engine already captured the originating
  exception and threw it away at the API boundary, leaving the UI to show a bare
  `auth_failure` with no hint whether the cause was a bad password, a bad
  username, or a rejected key.
- **`last_scanned_at` is exposed.** The column existed since v0.1.0 and was never
  serialized, so staleness was unknowable. The fleet table now shows relative time
  and flags scans older than 7 days.
- **`record_status` hook now receives the whole `MachineScan`** rather than just a
  `ScanStatus`, so it can persist the timestamp and source health together.

### Added - Fleet workflow

- **Bulk re-scan.** `startScan` has always accepted an array and the backend has
  always batched with per-target fault isolation; the UI only ever sent a
  single-element array, so re-scanning twenty hosts meant twenty trips through the
  form, retyping credentials each time. The fleet table now has row selection,
  "Re-scan selected", and "Re-scan all shown", using the server-managed SSH key so
  no credentials are retyped.
- **`GET /api/health` reports deployment capabilities.** The re-scan controls are
  hidden when no server key is configured, rather than offered and then failing.
- **Sortable fleet table.** No table in the app was sortable; "which hosts have the
  most criticals" was answered by whatever order the API returned. Sorting is
  keyboard-operable and exposes `aria-sort`. Timestamps sort on the parsed value,
  not the rendered "3d ago" string, and nulls sort last in both directions.

### Added - Remediation

- **`src/lib/remediation.ts`** owns distro tooling, package-name parsing, and
  fix detection, replacing logic duplicated across five surfaces of a 1,791-line
  view.
- **Bulk fix plan**: one script upgrading every fixable package on a host,
  deduplicated (a host commonly has a dozen CVEs against one `openssl`) and
  sorted. Generated only -- nothing is executed, per the manual-remediation
  invariant.
- **Structured `package_name` / `fixed_version` / `has_fix` on findings.** The
  frontend previously searched `package_identifier` for the substring
  `"fixed in"` in nine places, making the exact prose an unversioned API
  contract. Parsed server-side, once.
- **`inventories.kernel_version` and `reboot_required` are persisted.**
  Collecting them without storing them would repeat the missing-last-mile
  mistake this release already fixed twice.

### Added - Frontend

- **`ToastProvider`** (`src/components/Toast.tsx`) replaces four unrelated error
  surfaces: App's undismissable banner, DiscoveryView's red card, ScanFormView's
  result box, and a native blocking `alert()`. Announced via `aria-live`; errors
  are pinned rather than auto-dismissed.
- **`src/lib/labels.ts`** consolidates `severityLabel` (duplicated in two views),
  `statusLabel` (defined in ScanFormView where MachineListView could not reach it,
  so the fleet table rendered the raw enum `connection_failure`), plus
  `relativeTime` / `isStale` / `statusTone`.
- **`src/test-utils/factories.ts`** so a new domain field does not break every
  test fixture that ever constructed one.
- `prefers-reduced-motion` support.

### Fixed - Remediation commands were wrong for most hosts

Per-distribution tooling was chosen in the frontend by substring-matching the
*package identifier*, which produced confidently wrong commands.

- **`copyFixCommand` hardcoded apt** and was wired to the three most-used copy
  surfaces (the By-CVE list, the By-Package table, and the inspector pane), so an
  AlmaLinux or Alpine host was handed `sudo apt install --only-upgrade <pkg>` --
  while the modal, for the same CVE, correctly said `sudo dnf upgrade -y`. Deleted;
  every site now uses the shared tooling.
- **`includes("ol")` matched `tool`, `tools`, `console`, `symbol`, `protocol`, and
  `golang`**, routing Debian packages to `dnf`; `includes("arch")` matched
  `libarchive`, `noarch`, and `search`, routing them to `pacman`. Matching is now
  anchored to the ecosystem prefix.
- **Windows hosts were offered `sudo apt`.** A Windows finding has no Linux
  ecosystem prefix, so every one fell through to the default branch. Tooling is now
  derived from the machine's platform, with a real `winget` path.
- **Two hardcoded purge commands**, one of which had a label (`apt purge`) that did
  not match the command it copied (`apt remove --purge`).
- **Ubuntu Pro / ESM / `do-release-upgrade` advice rendered on every host**,
  including RHEL and Alpine where those commands do not exist. Now gated on Ubuntu.
- **Arch now gets `pacman -Syu`, not a single-package upgrade.** Partial upgrades
  are explicitly unsupported upstream and routinely break the system.
- An unrecognized distribution emits a `#` comment rather than a guessed command.

### Fixed - Platform inference disagreed with itself

- `inferPlatform` existed in both `App.tsx` and `DiscoveryView.tsx` with different
  rules: DiscoveryView treated port 445 as Windows (misclassifying every Samba
  file server), while App.tsx ignored 445 and let an open port 22 force `linux`
  regardless of an explicit Windows banner. The same host got one answer from the
  Discovery tab's Scan button and the other from the scan form. Now one
  implementation in `src/lib/platform.ts` with the precedence documented.

### Fixed - Empty states named the wrong filter

- The fleet view rendered `No machines match ""` whenever the **platform** filter
  was what excluded the rows, because it assumed the search box was responsible.
  The drill-down blamed severity even when the search box or patch filter was.
  Both now name the filters actually in effect and offer to clear them.
- The first-run state points at network discovery instead of only reporting
  emptiness.

### Fixed - Frontend

- **API errors discarded the response body** (`client.ts`). Every failure read
  `Request POST /api/... failed with status 422`, throwing away FastAPI's `detail`
  -- the only text saying what was actually wrong. Now parsed, including flattening
  422 validation arrays, with HTML error pages ignored rather than dumped into the UI.
- **No request timeout existed**, so a hung backend left the scan button disabled
  with no recourse but a page reload. Requests now abort on a deadline and raise
  `ApiTimeoutError`.
- **Stale UI state on navigation.** The error banner and the scan-result panel
  persisted across tab switches indefinitely; both now clear, and the banner is
  dismissible.

### Fixed - Accessibility

- **The CVE modal was a keyboard trap.** `role="dialog" aria-modal="true"` sat on
  the backdrop -- which was also the click-to-close target -- with no Escape
  handler, no focus trap, no initial focus, no accessible name, and no focus
  restoration. `useDialogA11y` supplies all of it.
- **The fleet view's five metric cards were unreachable by keyboard**: plain
  `<div>`s with `onClick` and no `role`, `tabIndex`, or key handler. The
  drill-down's equivalents had role and tabIndex but handled only Enter, so Space
  did nothing. Both now use `toggleButtonProps`, which handles Enter and Space and
  exposes `aria-pressed`.
- `:focus-visible` styling extended beyond native controls to the elements that
  behave as controls without being one.
- Responsive rules for phone widths: `main` no longer keeps 3rem of fixed
  horizontal padding on a 375px viewport, the workspace tabs scroll rather than
  overflow, and toasts span the viewport.

## [0.3.1] - 2026-09-01

### Fixed - Critical: live scans silently returned zero findings

- **`_DEFAULT_POOL_SIZE` was referenced but never defined** (`app/scanner/osv_client.py`).
  The constant is used to configure `httpx.Limits` in the branch of
  `OsvHttpClient.match_packages` that constructs its own HTTP client - the branch
  taken by every deployment, since `wiring.build_osv_client()` injects no client.
  Every real scan raised `NameError`, which `Matcher.match` caught and recorded as
  `DATA_SOURCE_UNAVAILABLE`, producing **zero findings while the UI reported a green
  `success` badge**. The full test suite passed throughout because every existing OSV
  test injects an `http_client` and so never executed that branch.
  Defined as `50`, matching the pooling figures already documented in the AGENTS.md
  matcher invariant (50 keepalive / 100 max connections).
- **`Matcher.match` no longer launders defects into data-source outages**
  (`app/scanner/matcher.py`). `NameError`, `TypeError`, `AttributeError`, and
  `ImportError` now propagate instead of being reported as
  `DATA_SOURCE_UNAVAILABLE`; per-target fault isolation in `ScannerEngine` still
  prevents a single bad target from aborting a batch or returning HTTP 500.
  Genuine network/HTTP failures still degrade gracefully (Property 5 unchanged).
  Both branches now log via `logging.exception` - previously the failure was
  invisible in logs.

### Added

- **`tests/test_osv_client_live_path.py`** (6 tests) closes the coverage blind spot
  by exercising `OsvHttpClient` and `wiring.build_osv_client()` with **no** injected
  client, asserting the pool limits, that the self-constructed client is closed, that
  the matcher reports `OK` on the live path, that programming errors propagate, and
  that real outages still degrade to `DATA_SOURCE_UNAVAILABLE`.

Verified against the live OSV.dev API: an Ubuntu 22.04 package set that previously
yielded 0 findings now returns 160 with correct `fixed in ...` versions.

## [0.3.0] - 2026-08-31

### Phase 1: Zero-Touch Network Asset Discovery
- **Backend `NetworkDiscoveryEngine`** (`app/scanner/discovery.py`):
  - ICMP ping sweep via subprocess `ping` to detect live hosts regardless of open TCP ports.
  - Multi-port TCP connect scanning on enterprise ports (`22` SSH, `80` HTTP, `443` HTTPS, `445` SMB, `3389` RDP, `5985` WinRM).
  - Unauthenticated banner grabbing: SSH daemon identification strings (RFC 4253), HTTP `Server` headers, and SMB1 protocol negotiation to fingerprint OS and software versions without credentials.
  - Concurrent host scanning with 50-thread `ThreadPoolExecutor` for fast subnet sweeps.
  - Best-effort OS identification from banner content and open port combinations.
  - CIDR validation and `/20` (4096 address) safety limit to prevent resource exhaustion.
- **API Endpoint** (`POST /api/discovery/sweep`):
  - Accepts a CIDR range and optional port list; returns discovered hosts with IP, hostname, open ports, service banners, product/version, and OS guess.
  - 32 new backend tests covering banner parsing, OS guessing, host scanning, engine sweep, and API contract.
- **Frontend `DiscoveryView`** (`src/views/DiscoveryView.tsx`):
  - CIDR input form with instant sweep trigger.
  - 3-column KPI summary (Hosts Scanned, Hosts Discovered, Target Subnet).
  - Master-Detail split pane: host table (IP, hostname, OS, ping, open ports) with sticky detail inspector showing service banners, product versions, and raw banner output.
  - Top-level navigation tabs (`🛡️ Scan & Machines` / `🔍 Network Discovery`) in the app header.
- **Fleet Enrollment & Quick Scan Workflow**:
  - Backend `POST /api/discovery/enroll` endpoint to register discovered network hosts directly into the fleet roster (`target_machines` database table).
  - Repository `upsert_target_machine` helper maintaining `sync_status = PENDING_SYNC` for database synchronization.
  - Frontend "➕ Add to Fleet" per-host action and "➕ Enroll All Discovered Hosts (N)" bulk action in [`DiscoveryView`](frontend/src/views/DiscoveryView.tsx).
  - "⚡ Scan" / "⚡ Launch Credentialed Scan" quick-scan buttons on both Discovery and Fleet views that pre-populate target IP/hostname and platform in the Scan form.
  - **Network Discovery Persistence & Tab Caching**: Discovered network sweep results and CIDR inputs are cached across tab switches and browser refreshes in `sessionStorage`.
  - **Automatic Platform Auto-Detection**: Typing or selecting a host in `ScanFormView` automatically infers and selects `Linux (SSH)` vs `Windows (WinRM)` from fleet roster and network banner sweep records with an `⚡ Auto-detected` indicator.
  - **Fast Connection Failure Handlers**: WinRM and SSH collectors perform 2.5s TCP pre-flight reachability checks and 5s operation timeouts so unreachable or blocked hosts fail fast instead of hanging on 30s urllib socket timeouts.
- **RFC 4180 CSV Export Across Key Views** ([`src/lib/csvExport.ts`](frontend/src/lib/csvExport.ts)):
  - **Fleet Overview**: `📥 Export Fleet CSV` button downloading all fleet machine metrics, severity breakdown, and scan status.
  - **Machine CVE Drill-Down**: `📥 Export Findings CSV` button downloading all visible or filtered vulnerabilities, package identifiers, CVSS scores, remediation notes, and reverse dependency blast-radius indicators.
  - **Network Discovery**: `📥 Export Discovery CSV` button downloading discovered network hosts, IP addresses, hostnames, open ports, detected services, and raw banners.
  - Full cell escaping (commas, quotes, line breaks) and timestamped filenames.
- **Multi-Distribution Linux Ecosystem & Remediation Expansion**:
  - **Comprehensive Package Managers**: `LinuxCollector` queries package databases across Debian/Ubuntu/Mint/Pop!_OS (`dpkg`), RHEL/CentOS/AlmaLinux/Rocky/Fedora/Oracle/Amazon (`rpm`), Alpine Linux (`apk`), Arch Linux/Manjaro (`pacman`), and openSUSE/SLES (`zypper`/`rpm`).
  - **Precise Ecosystem Tagging**: Automatically derives exact OSV ecosystems from `/etc/os-release` (`Ubuntu:XX.YY:LTS`, `Debian:XX`, `AlmaLinux:X`, `Rocky Linux:X`, `Alpine:vX.YY`, `Arch Linux`, `Fedora`, `openSUSE`, `Red Hat`, `Wolfi`).
  - **Universal Linux Family Fallback**: 5-tier resolution pipeline in `_resolve_ecosystems` featuring package format family mappings (`deb`, `rpm`, `apk`, `pacman`, `zypper`), release suffix heuristics (`el8/9`, `fc38-40`, `suse`, `arch`, `-rN`), and a universal fallback querying all 10 canonical Linux ecosystems in parallel for 100% vulnerability coverage across untagged, custom, or embedded environments.
  - **Adaptive Distribution Remediation in UI**: Detail inspector dynamically generates native package manager upgrade and purge commands (`apt`, `dnf`, `apk`, `pacman`, `zypper`) tailored to the target host's specific Linux distribution.
- **Agentless SSH Authentication Architecture & Hardened Environment Strategy** ([`docs/SCANNING_PROVENANCE_AND_METHODOLOGY.md`](docs/SCANNING_PROVENANCE_AND_METHODOLOGY.md)):
  - Documented enterprise authentication architecture for CIS-hardened environments where password authentication is disabled (`PasswordAuthentication no`).
  - Formalized a 3-phase roadmap: **Phase A** (Per-Scan Private Key & Passphrase in `Credentials`, in-memory `paramiko.PKey` parsing, UI key toggle), **Phase B** (Server-Managed Default Scanner Keyring `CVEDECK_DEFAULT_SSH_KEY_PATH` for 1-click fleet scans), and **Phase C** (Ephemeral Signed SSH Certificates via HashiCorp Vault / Teleport).
  - Documented security considerations: `SecretStr` secret sanitization, zero-disk in-memory parsing, Ed25519/RSA format support, target host least-privilege `~/.ssh/authorized_keys` options, and fault isolation.
  - Added Requirement 9 to `.kiro/specs/cvedeck/requirements.md`.
- **Roadmap & Linux-First Execution Strategy** ([`docs/SCANNING_PROVENANCE_AND_METHODOLOGY.md`](docs/SCANNING_PROVENANCE_AND_METHODOLOGY.md)):
  - Established Linux-First operational focus as the primary production scanning workflow (Debian/Ubuntu/RHEL agentless SSH, reverse-dependency graph, OSV tracker, and automated 1-click remediation).
  - Formalized Windows development across three dedicated research tracks: Track 1 (Inbound WinRM, HTTPS 5986, and UAC `LocalAccountTokenFilterPolicy` zero-modification research), Track 2 (Zero-Port Outbound Push Collector `POST /api/scans/ingest`), and Track 3 (Microsoft MSRC API & NIST NVD CPE cumulative Quality Update mapping).
- **Pre-Flight SSH/WinRM Connection & Identity Testing**:
  - **Backend `POST /api/scans/test-connection`** ([`backend/app/api/actions.py`](backend/app/api/actions.py)): Fast 2.5s TCP pre-flight connect checks and 4.0s read-only identity probes (`uname -a`, `os-release`, WMI) returning live latency in ms, connection status (`SUCCESS`, `AUTH_FAILURE`, `CONNECTION_FAILURE`), and detected OS banner.
  - **Frontend "🔌 Test Connection" Pre-Flight Button** ([`frontend/src/views/ScanFormView.tsx`](frontend/src/views/ScanFormView.tsx)): Allows operators to verify host reachability and credentials before launching a full scan, displaying instant inline status badges with round-trip latency and detected OS details.
- **Interactive Package Blast-Radius Explorer & Dependency Inspector** ([`frontend/src/views/MachineDrillDownView.tsx`](frontend/src/views/MachineDrillDownView.tsx)):
  - Dedicated **Dependency Map & Blast Radius Visualizer** (`🌳 Dependency Map` workspace tab) with real-time risk classification (`🚫 High Blast Radius: Required by N installed apps` vs `✓ Standalone Leaf Component: 0 host dependents`).
  - Interactive filter chips (`All Components`, `🚫 High Blast Radius`, `✓ Standalone Leaf Components`) to isolate safe-to-purge packages from critical infrastructure shared libraries.
  - Card-based package tree view displaying dependent applications, required libraries, linked CVEs, and 1-click distro-tailored upgrade or purge commands.
- **Fleet OS & Platform Filtering** ([`frontend/src/views/MachineListView.tsx`](frontend/src/views/MachineListView.tsx)):
  - Interactive platform filter chips (`All`, `🐧 Linux`, `🪟 Windows`) with live fleet host counts in the toolbar.
  - Visual platform chips on table rows for clear fleet segmentation.
- **Linux-First Platform Auto-Detection & Login UX Hardening**:
  - **Port & Banner Precedence** ([`backend/app/scanner/discovery.py`](backend/app/scanner/discovery.py), [`frontend/src/App.tsx`](frontend/src/App.tsx)): Prioritizes Linux distribution banners (`Ubuntu`, `Debian`, `RHEL`, `CentOS`, `AlmaLinux`, `Rocky`, `Alpine`, `Arch`, `Fedora`, `openSUSE`, `OpenSSH`) and port 22 (SSH) over auxiliary file-sharing ports (port 445 / Samba) and web ports, eliminating false-positive Windows classifications on Linux file servers.
  - **Context-Aware Login Forms** ([`frontend/src/views/ScanFormView.tsx`](frontend/src/views/ScanFormView.tsx)): Displays dynamic badges (`⚡ Auto-detected: Linux (SSH)` in green vs `⚡ Auto-detected: Windows (WinRM)` in blue) and dynamically tailored username/password placeholders (`e.g. root, ubuntu, or debian (SSH)` vs `e.g. Administrator or DOMAIN\user (WinRM)`).
- **Scanner Engine Fault Isolation & Timeout Architecture**:
  - **Timeout Separation** ([`backend/app/scanner/collectors.py`](backend/app/scanner/collectors.py)): Separated socket connection timeout (`_CONNECT_TIMEOUT = 5.0s`) from package query execution timeout (`_COMMAND_TIMEOUT = 45.0s`) in `LinuxCollector`, preventing socket timeouts when streaming large package databases (1,000+ packages) over SSH.
  - **Comprehensive Fault Isolation** ([`backend/app/scanner/engine.py`](backend/app/scanner/engine.py)): Enhanced `_scan_target` to isolate all runtime exceptions, recording them cleanly as `CONNECTION_FAILURE` per-target rather than propagating up to the HTTP layer as 500 errors.
  - **Matcher Graceful Degradation** ([`backend/app/scanner/matcher.py`](backend/app/scanner/matcher.py)): Protected upstream advisory querying (`OSV` / `NVD`) with exception isolation to mark data sources as `DATA_SOURCE_UNAVAILABLE` during network glitches without failing the local scan.
- **API Client** (`src/api/client.ts`):
  - `discoverySweep()`, `enrollHosts()`, and `testConnection()` methods with full snake_case → camelCase wire mapping.
- **Types** (`src/types.ts`):
  - Added `DiscoveredService`, `DiscoveredHost`, `DiscoverySweepResult`, `HostEnrollInput`, `TestConnectionInput`, and `TestConnectionResult` interfaces.

---

## [0.2.1] - 2026-08-31

### Performance & UI Scalability Overhaul
- **High-Concurrency OSV Scanner Engine**:
  - Boosted concurrent HTTP advisory fetching workers to 25 (`_DEFAULT_MAX_WORKERS = 25`) with `httpx.Limits(max_keepalive_connections=50, max_connections=100)` connection pooling.
  - Implemented thread-safe in-memory advisory caching (`self._advisory_cache`) across scans to eliminate redundant network round trips for shared/identical packages.
  - Optimized dependency blast-radius mapping with $O(N)$ reverse-dependency lookups.
- **Master-Detail Split Pane & Client-Side Pagination**:
  - Re-architected Machine Drill-Down View into a responsive Master-Detail layout: left-side findings table with right-side live Detail Inspector.
  - Added full client-side pagination (`15 | 25 | 50 | 100` items per page) across all views (By CVE, By Package, Dependency Map) ensuring instant (<5ms) rendering even on machines with 1,000+ findings.
  - Added dedicated top-level **Workspace Tabs** (`🚀 Ready to Fix`, `⏳ Pending Vendor Patch`, `📋 All Findings`, `📦 By Package`, `🌳 Dependency Map`) for fast single-click context switching.
- **Windows NTLM Transport Compatibility**:
  - Configured `WindowsCollector` (`collectors.py`) default session factory with `transport="ntlm"` and `server_cert_validation="ignore"` for native Windows NTLM authentication support.
- **Zero-Touch Network Discovery Roadmap**:
  - Documented Section 8 in [`docs/SCANNING_PROVENANCE_AND_METHODOLOGY.md`](docs/SCANNING_PROVENANCE_AND_METHODOLOGY.md) detailing automated subnet discovery (ARP/ICMP/TCP SYN sweeps) and unauthenticated banner/service fingerprinting (SMB, HTTP, SSH) to discover and evaluate network endpoints without requiring manual per-host dial-in.

---

## [0.2.0] - 2026-08-31

### Added
- **Live OSV.dev Vulnerability Matcher (`OsvHttpClient`)**:
  - Implemented `app.scanner.osv_client.OsvHttpClient` satisfying the `OsvClient` protocol.
  - Added high-performance batch querying via `POST /v1/querybatch` to evaluate hundreds of installed packages in bulk.
  - Added concurrent detailed advisory lookups via `POST /v1/query` with connection pooling and thread pooling.
  - Implemented canonical CVE identifier resolution across OSV advisory IDs, aliases, and upstreams (including Ubuntu security advisories e.g. `UBUNTU-CVE-*`).
  - Implemented official CVSS v3.1 specification vector calculation to derive exact numeric base scores from raw vector strings.
  - Added release-specific fixed version extraction (matching target distribution releases, e.g. Ubuntu 24.04 `noble`).
- **Agentless Dependency Scanner & Blast Radius Analysis**:
  - Enhanced [`LinuxCollector`](backend/app/scanner/collectors.py) to extract package dependencies (`dpkg-query -W -f='${Package}\t${Version}\t${Depends}\n'`).
  - Implemented automated reverse-dependency mapping and blast radius risk assessment (`low`, `medium`, `high`) in the backend API to identify which installed applications depend on a given component.
  - Added **Blast Radius** indicators and expandable **Dependency & Impact Drawers** to the Drill-Down view (`MachineDrillDownView.tsx`).
  - Added dedicated **🌳 Dependency Map** view mode to visualize the full component dependency graph before performing selective package upgrades.
- **Interactive CVE Intelligence & Detail Modal (`CveDetailModal`)**:
  - Made all CVE IDs throughout the application clickable (with interactive `↗` links) to open an in-depth slide-out vulnerability drawer.
  - Added direct 1-click upstream advisory links to:
    - 🏛️ **NIST NVD Database** (`https://nvd.nist.gov/vuln/detail/CVE-...`)
    - 🛡️ **Ubuntu Security Tracker** (`https://ubuntu.com/security/CVE-...`)
    - 📦 **Open Source Vulnerability (OSV) Database** (`https://osv.dev/vulnerability/CVE-...`)
    - 🔍 **MITRE CVE Dictionary** (`https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-...`)
  - Added real-time **Removal & Dependency Impact Assessment**:
    - Displays `🚫 DO NOT REMOVE THIS PACKAGE (High Impact)` with full list of active dependent applications (`depended_on_by`) to prevent breaking services.
    - Displays `⚠️ CHECK USAGE BEFORE PURGING (Standalone Component)` for 0-dependency leaf packages.
  - Added integrated remediation status and audit notes updater directly inside the modal.
- **Patch Availability Filtering & Alternative Remediation Guidance**:
  - Added interactive **Patch Readiness Filter Bar** (`All`, `🚀 Ready to Fix`, `⏳ Pending Patch`) to filter findings based on repository update availability.
  - Added **Strategic Remediation Guidance Banner** for vulnerabilities currently awaiting an upstream vendor patch, providing 1-click command copy helpers:
    - *Purge Unused Leaf Packages:* (`sudo apt remove --purge <pkg>`) for standalone packages with 0 dependencies.
    - *Ubuntu Pro (ESM) Extended Security Check:* (`sudo pro status && sudo pro enable esm-apps`) for LTS community/universe backports.
    - *OS Distribution Upgrade Check:* (`sudo do-release-upgrade -c`) for upstream baseline upgrades.
  - Added inline **`[🗑️ Purge: sudo apt purge <pkg>]`** quick actions in both By Package and Dependency Map views for unpatched leaf packages.
- **Vulnerability Matching Precision & Distribution Isolation**:
  - Implemented strict package-name verification in [`_extract_fixed_version`](backend/app/scanner/osv_client.py) to prevent companion packages (e.g. `xorg-server`) from leaking fix versions into target binaries (e.g. `xwayland`).
  - Isolated Ubuntu targets strictly to Canonical's Ubuntu database in OSV to prevent Debian-specific version suffixes (e.g. `+deb12u3`, `+deb13u1`) from appearing on Ubuntu machines.
  - Verified and documented scanning provenance, 3-tier classification, and parsing methodology in [`docs/SCANNING_PROVENANCE_AND_METHODOLOGY.md`](docs/SCANNING_PROVENANCE_AND_METHODOLOGY.md).
- **Finding Deduplication & Fix Prioritization**:
  - Upgraded [`osv_client.py`](backend/app/scanner/osv_client.py) to deduplicate multi-record OSV responses per `(cve_id, package_name)`, automatically selecting the record with the actionable fix version to eliminate duplicate finding rows.
- **Remediation & Fix Version Display**:
  - Enhanced package identifiers to include the target fix version (e.g. `deb:curl@8.5.0-2ubuntu10 (fixed in 8.5.0-2ubuntu10.6)`).
  - Updated the frontend drill-down view (`MachineDrillDownView.tsx`) to display the affected package and fix version directly underneath each CVE.
  - Added 1-click `sudo apt install --only-upgrade <package>` command copy helpers.
- **Fixed & Resolved Issues**:
  - Fixed duplicate vulnerability accumulation on re-scan: `Repository.save_findings` now replaces prior findings for the machine so subsequent scans reflect the exact current vulnerability state.
  - Fixed false positive fix reporting for unpatched CVEs: packages without released updates cleanly display `⏳ Pending vendor patch` and hide misleading copy commands.
  - Fixed duplicate records appearing when an advisory contains both unversioned and versioned fixed release ranges for the same package.
- **Dashboard UX Overhaul**:
  - Added interactive KPI summary metric cards (`All Findings`, `Critical`, `High`, `Medium`, `Low`) across Fleet Overview and Drill-Down views for 1-click filtering.
  - Added instant client-side search bars in both Fleet and Drill-Down views.
  - Added "By CVE" vs. "By Package" view toggle to consolidate redundant CVE rows by affected software component.
  - Added modern glassmorphism design system in `index.css` with Inter font, glowing severity badges, and responsive layouts.
- **Runtime Dependencies & Configuration**:
  - Added `httpx==0.28.1` to runtime `backend/requirements.txt` and `backend/pyproject.toml` for containerized deployments.
  - Added `CVEDECK_OSV_API_URL` and `CVEDECK_HTTP_TIMEOUT` deployment environment variables in `backend/app/config.py` and documented them in `DEPLOYMENT.md`.
  - Added comprehensive unit and mocked network tests in `backend/tests/test_osv_client.py`.

---

## [0.1.0] - 2026-08-31

### Initial Release (Spec-First Architecture)

#### 1. Core Domain & Severity Engine
- Defined shared domain enums (`Platform`, `Severity`, `ScanStatus`, `SourceStatus`, `SyncStatus`, `RemediationStatus`).
- Total CVSS v3.x severity band derivation (`0.0-3.9 Low`, `4.0-6.9 Medium`, `7.0-8.9 High`, `9.0-10.0 Critical`).
- In-memory domain models (`TargetMachine`, `Inventory`, `Package`, `OsInfo`, `Credentials`).

#### 2. Agentless Collectors
- **Linux Collector (`paramiko`)**: Connects over SSH; executes read-only queries (`cat /etc/os-release`, `dpkg-query`, `rpm -qa`). Installs nothing on target hosts.
- **Windows Collector (`pywinrm`)**: Connects over WinRM; executes read-only PowerShell (`Get-CimInstance Win32_OperatingSystem`, Registry uninstall keys).
- Transport error mapping: maps network failures to `ConnectionError` and invalid credentials to `AuthError`.

#### 3. Fault-Isolated Scanner Engine
- Per-target fault isolation: connection failure (`CONNECTION_FAILURE`) or auth failure (`AUTH_FAILURE`) on one host never aborts scanning of remaining targets in a batch.
- Persists collected inventory and findings per machine upon successful collection.
- Graceful degradation: handles unavailable/unreachable data sources without crashing.

#### 4. Persistence Layer & Extensible Data Model
- SQLAlchemy ORM schema supporting both SQLite and PostgreSQL.
- Identical schema for `Local_Database` and `Online_Database` to enable synchronization.
- First-class support for `package_identifier` and `dependency_path_id` (`DependencyPath` self-referential hierarchy) to support future dependency chain visualizations without schema migrations.
- Complete repository layer providing thread-safe session transactions, machine listings, severity tally queries, and remediation note storage.

#### 5. Remediation Tracking & Synchronization Services
- **Remediation Service**: Manual-only tracking (`add` / `update` status and free-text notes). No background scheduler or automated triggers.
- **Sync Service**: Reconciles local database state with remote `Online_Database`, marking unpropagated rows as `PENDING_SYNC` and converging when online connectivity is restored.

#### 6. Outward-Facing Backend API (FastAPI)
- `GET /api/machines`: Scanned machine list with severity-grouped CVE tallies.
- `GET /api/machines/{id}`: Machine details (404 on unknown).
- `GET /api/machines/{id}/cves?severity=`: Filterable CVE findings list.
- `GET /api/cves?severity=`: Global CVE list filtered by severity.
- `POST /api/scans`: Manually triggered multi-target batch scan.
- `POST /api/machines/{id}/cves/{cve_id}/remediation`: Add remediation record.
- `PUT /api/remediation/{record_id}`: Update remediation record.
- `POST /api/sync`: Manually trigger database sync (503 if online DB unconfigured).
- `GET /api/health`: Liveness probe.

#### 7. Web Dashboard (React + TypeScript)
- Built with Vite, React 18, and custom CSS design system supporting dark/light mode (`prefers-color-scheme`).
- Views:
  - `ScanFormView`: Target registration and scan trigger with per-target status reporting.
  - `MachineListView`: Host listing with interactive severity counts and severity filters.
  - `MachineDrillDownView`: CVE drill-down with severity badges, CVSS scores, remediation status dropdowns, and note editors.
- Wire key mapper (`client.ts`) bridging backend `snake_case` JSON with frontend `camelCase` TypeScript interfaces.

#### 8. Deployment Infrastructure
- Multi-stage Dockerfile packaging Vite frontend build and FastAPI backend into a single container image.
- Non-root runtime user with volume remapping (`PUID`/`PGID`).
- Docker Compose configuration (`docker-compose.yml`, `.env.example`).
- Systemd installation script and Nginx TLS reverse proxy template (`deploy/`).
