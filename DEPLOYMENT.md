# Deployment

The CveDeck ships as a single container image that serves both the
API and the dashboard on one port, with all state in one mounted directory. A
native systemd installation is also supported for hosts without Docker.

> **Read [Authentication](#authentication) and [Security](#security) before
> exposing this anywhere.** Login is built in and on by default, but the scan
> endpoint accepts credentials for the machines it scans, so use HTTPS for
> anything beyond a trusted network.

## Quick start (Docker)

```bash
docker run -d \
  --name cvedeck \
  -p 3325:8000 \
  -v /srv/cvedeck:/data \
  -e PUID="$(id -u)" -e PGID="$(id -g)" \
  --security-opt no-new-privileges:true \
  --restart unless-stopped \
  ghcr.io/reprodev/cvedeck:latest
```

`-p 3325:8000` listens on every interface, and Docker's port publishing
bypasses host firewalls such as ufw. Use `-p 127.0.0.1:3325:8000` when a
reverse proxy on the same host is the only way in. The compose file does the
same with `BIND_ADDR`, and also drops every capability the container does not
need -- see `docker-compose.yml`.

The dashboard is then at `http://<host>:3325` and the API at
`http://<host>:3325/api`. The database is written to `/srv/cvedeck/cvedeck.db`
on the host and survives container replacement.

On first start there is no account. The log prints a one-time setup code:

```bash
docker logs cvedeck
```

Open the dashboard, enter the code, and choose a username and password. See
[Authentication](#authentication) for creating the account without the setup
page, and for API tokens.

To build from source instead -- for an architecture that is not published, or
when developing -- run `docker build -t cvedeck:latest .` from a checkout and
use `cvedeck:latest` in place of the `ghcr.io` reference above.

### Verifying the image

Every release image carries a signed build-provenance attestation, made by the
release workflow in `github.com/reprodev/cvedeck` from the tagged commit.
Check it before you run a new version:

```bash
gh attestation verify oci://ghcr.io/reprodev/cvedeck:0.8.14 --owner reprodev
```

A pass means the image was built by this repository's release workflow and
has not changed since. The image also carries an SBOM and BuildKit provenance,
readable with `docker buildx imagetools inspect ghcr.io/reprodev/cvedeck:0.8.14
--format '{{ json .SBOM }}'`. The release is refused if the image has a critical
vulnerability that has a published fix.

To run exactly the image you verified, pin it by digest rather than by tag -- a
tag can be moved, a digest cannot:

```bash
docker buildx imagetools inspect ghcr.io/reprodev/cvedeck:0.8.14   # prints the digest
# then use ghcr.io/reprodev/cvedeck@sha256:<digest> in `docker run` or compose
```

Images from 0.8.13 and earlier carry no attestation.

## Quick start (Docker Compose)

```bash
cp .env.example .env   # edit PORT, DATA_DIR, PUID/PGID as needed
docker compose up -d
docker compose logs -f
```

## Configuration

Every setting is an environment variable; all of them are optional.

| Variable | Default | Purpose |
| --- | --- | --- |
| `CVEDECK_DATA_DIR` | `.` (`/data` in the image) | Directory holding the SQLite database. Created if missing. |
| `CVEDECK_DB_URL` | SQLite file inside the data directory | Full SQLAlchemy URL. Set to `postgresql+psycopg://user:pass@host/db` to use PostgreSQL. |
| `CVEDECK_STATIC_DIR` | unset (`/app/static` in the image) | Directory holding the built dashboard. Unset means the API serves no static files. |
| `CVEDECK_ONLINE_DB_URL` | unset | Online database for `POST /api/sync`. Unset means sync reports HTTP 503. |
| `CVEDECK_SSH_PORT` | `22` | Port the Linux collector and the connection test dial. |
| `CVEDECK_SCAN_HISTORY_LIMIT` | `50` | Scan runs kept per machine, with what each one found new and resolved. Older runs are pruned when a new one is recorded; a machine's latest successful run is always kept. At least 1. |
| `CVEDECK_SSH_HOST_KEY_POLICY` | `tofu` | What to do with a host whose SSH key is not pinned yet. `tofu` pins the key it presents on the first successful connection; `strict` refuses it. A host that presents a different key from its pinned one is refused under both. Any other value is an error. |
| `CVEDECK_WINRM_PORT` | `5985` | Port the Windows collector and the connection test dial (`5986` for HTTPS). Windows scans are refused in this release, and a Windows connection test currently fails before connecting — see the note under Security. |
| `CVEDECK_WINRM_SCHEME` | `http` | Transport for the WinRM endpoint: `http` or `https`. Any other value is an error. Will apply to the connection test and to scans once WinRM works (see Security). The default sends the NTLM exchange unencrypted. |
| `CVEDECK_OSV_API_URL` | `https://api.osv.dev/v1` | Base URL for the OSV.dev REST API. |
| `CVEDECK_HTTP_TIMEOUT` | `15.0` | Timeout in seconds for vulnerability source HTTP requests. |
| `CVEDECK_KEV_FEED_URL` | CISA KEV catalogue JSON | Source for the Known Exploited Vulnerabilities catalogue. |
| `CVEDECK_EPSS_FEED_URL` | FIRST EPSS current scores (`.csv.gz`) | Source for the EPSS exploitation-probability score set. |
| `CVEDECK_UBUNTU_KERNEL_FEED` | `on` | Fetch Canonical's OVAL CVE feed for each Ubuntu release the fleet runs, to check Ubuntu kernels. `off` (or `0`, `false`, `no`) stops it; Ubuntu kernels then read as not checked. The request names the release. |
| `CVEDECK_UBUNTU_KERNEL_FEED_URL` | Canonical's OVAL feed, `{codename}` filled in | Source of the Ubuntu kernel feed. |
| `CVEDECK_UPSTREAM_KERNEL_FEED` | `on` | Fetch the Linux kernel CNA's CVE records from OSV (the host scans already use) while the fleet has a Fedora or Arch host, to check their kernels. About 165 MB a day. `off` stops it; those kernels then read as not checked. |
| `CVEDECK_ORACLE_KERNEL_FEED` | `on` | Fetch Oracle's ELSA OVAL from `linux.oracle.com` for each Oracle Linux release the fleet runs, to check its kernels (UEK and the Red Hat compatible kernel). `off` stops it. The request names the release. |
| `CVEDECK_ORACLE_KERNEL_FEED_URL` | Oracle's OVAL, `{release}` filled in | Source of the Oracle Linux kernel feed. |
| `CVEDECK_AMAZON_KERNEL_FEED` | `on` | Fetch Amazon Linux 2023's advisories from its repository (`cdn.amazonlinux.com`) while the fleet has such a host, to check its kernels. `off` stops it. The request names the release. |
| `CVEDECK_AMAZON_KERNEL_FEED_URL` | Amazon Linux's mirror list, `{release}` filled in | Source of the Amazon Linux kernel feed. |
| `CVEDECK_SQLITE_JOURNAL` | `delete` | Which journal SQLite keeps. `wal` lets the dashboard keep answering while a large feed write commits (see "Faster reads: WAL" below), and is refused on a network filesystem. `auto` uses WAL only on a filesystem known to be local. Reported at `GET /api/health` once signed in. |
| `CVEDECK_FEED_TIMEOUT` | `120.0` | Timeout in seconds for a whole-feed download. Separate from `CVEDECK_HTTP_TIMEOUT` because the EPSS set is a multi-megabyte file, not a per-package query. |
| `CVEDECK_FEED_REFRESH_HOURS` | `24.0` | How often the application refreshes the intel feeds itself, starting at startup. `0` switches the built-in refresh off, for a deployment that drives it from its own scheduler. Each refresh also reapplies the feeds to findings already stored. Demo mode forces this to `0`. Reported at `GET /api/health`, which reports the interval actually running. |
| `CVEDECK_FEED_MAX_AGE_HOURS` | `48.0` | How old a cached feed may be before the dashboard reports it stale. Both feeds publish daily, so the default tolerates one missed publication. |
| `CVEDECK_NVD_ENABLED` | `false` | Enable OS-level CVE matching against NVD. Off by default: NVD's rate limits make an unkeyed fleet scan slow, and the package-level OSV path already covers most Linux exposure. |
| `CVEDECK_NVD_API_KEY` | _(unset)_ | NVD API key. Raises the request limit from 5 to 50 per 30 seconds. Free from `nvd.nist.gov/developers/request-an-api-key`. Strongly recommended if `CVEDECK_NVD_ENABLED` is on. |
| `CVEDECK_NVD_API_URL` | `https://services.nvd.nist.gov/rest/json/cves/2.0` | Base URL for the NVD 2.0 CVE API. |
| `CVEDECK_DEFAULT_SSH_KEY_PATH` | _(unset)_ | Path to a server-managed SSH private key. When set, a Linux scan target may omit credentials entirely and authenticate with this key -- this is what enables a fleet re-scan without retyping credentials per host. Re-read on every scan, so rotating the file takes effect without a restart. |
| `CVEDECK_DEFAULT_SSH_KEY_PASSPHRASE` | _(unset)_ | Passphrase for the above key, if it is encrypted. |
| `CVEDECK_DEFAULT_SSH_USER` | _(unset)_ | Username paired with the server-managed key when a target supplies none. |
| `CVEDECK_DEMO_MODE` | `false` | Run as a public demo: seed a fictional fleet into an empty database (with its own fictional intel cache), and **refuse every change** -- scans, discovery sweeps, connection tests, the intel refresh, and every edit a visitor could make. See "Demo mode" below. Leave off on any instance you actually scan with. |
| `CVEDECK_CORS_ORIGINS` | unset | Comma-separated origins. Only needed if the dashboard is served from a different host than the API. `*` is refused at start-up: with credentials allowed, it would admit every site. |
| `CVEDECK_ALLOWED_HOSTS` | unset | Comma-separated host names this instance answers to; `*.example.lan` matches subdomains, and loopback is always accepted. Any other `Host` gets a 400. Unset accepts any name. Set it whenever login is off -- see "DNS rebinding" under Security. |
| `CVEDECK_AUTH` | `enabled` | Set to `disabled` to serve the dashboard and API without login, for an instance already behind an authenticating proxy. Any other value, including a typo, leaves login on. A warning is logged on every start while it is off. |
| `CVEDECK_ADMIN_USERNAME` | unset | With a password, creates this account on start-up if none exists. Never changes an existing account. |
| `CVEDECK_ADMIN_PASSWORD` | unset | Password for the account above, at least 12 characters. |
| `CVEDECK_ADMIN_PASSWORD_FILE` | unset | Read the password from this file instead, for Docker secrets. Takes precedence over `CVEDECK_ADMIN_PASSWORD`. |
| `CVEDECK_NOTIFY_URL` and the other `CVEDECK_NOTIFY_*` | unset | Alerts after scheduled scans. See "Notifications" below. |
| `CVEDECK_COOKIE_SECURE` | `auto` | Mark the session cookie `Secure`: `auto` does so when the request arrived over HTTPS, `true` always, `false` never. Set `true` behind a TLS proxy that uvicorn does not trust for `X-Forwarded-Proto`. |

Container-only extras: `PUID` / `PGID` (default `1000`) set the ownership of
files written to the data volume, and `TZ` sets the timezone. `PUID=0` or
`PGID=0` is refused, since it would run CveDeck as root; set
`CVEDECK_ALLOW_ROOT=1` if you really mean it. Everything in the data volume is
readable by that user and group only (files `0640`, the directory `0750`), and
files an older release left world-readable are closed on the next start.

`FORWARDED_ALLOW_IPS` is read by uvicorn, not CveDeck: the addresses whose
`X-Forwarded-*` headers are trusted. See "Behind a reverse proxy".

## Data and backups

Everything persistent lives in one file: `<data dir>/cvedeck.db` (with
`cvedeck.db-wal` and `cvedeck.db-shm` beside it while CveDeck runs, if you turned
WAL on). The schema is created automatically on first start, so a fresh empty
directory is a valid starting state — there is no migration step to run.

To back up while CveDeck keeps running, use the backup command. It takes a
consistent copy with SQLite's online backup API, checks the copy's integrity,
and refuses to overwrite a file unless you pass `--force`:

```bash
docker exec --user 1000:1000 cvedeck cvedeck-admin backup /data/backup-$(date +%F).db
```

Copying `cvedeck.db` with `cp` is only safe with the container stopped: while it
runs, recent writes may still be in the `-wal` file, or caught mid-commit.
PostgreSQL deployments use `pg_dump` instead.

### Faster reads: WAL

By default SQLite uses its rollback journal, which makes every read wait while
a large write commits. A full feed refresh rewrites over 400,000 EPSS scores.
Since 0.19.0 it commits them in parts, so no single write holds the lock for
long. Measured on four hosts with disk writes throttled to 5 MB/s, during a full
refresh:

| | Rollback journal (default) | WAL |
| --- | --- | --- |
| Slowest read | 3.2 s (0.18: 19.5 s) | 2.6 s (0.18: 3.2 s) |
| Slowest write | 1.1 s (0.18: 18.4 s) | 0.8 s (0.18: 7.4 s) |

WAL still helps reads on a slow disk, and the rollback journal is now a
reasonable default there too.

The refresh itself pays for this. Yesterday's scores are deleted row by row
instead of in one statement, so a full refresh writes about 126-165 MB instead
of 77-97 MB and takes longer (41 s instead of 26 s on a fast disk). Between
refreshes the database keeps the previous set beside the live one, so a lookup
that started just before the switch can finish: that is about 40-55 MB of extra
disk, whatever the fleet's size, and SQLite does not shrink the file afterwards. On an SD card or other flash with limited write endurance, budget for
the daily write volume. The refresh runs once a day by default
(`CVEDECK_FEED_REFRESH_HOURS`).

**Never use WAL with the database on a network filesystem** -- NFS, SMB/CIFS,
sshfs or 9p. It relies on locking and shared memory those do not provide, and
the database can be corrupted. CveDeck reads the filesystem holding `/data` and
refuses `wal` on any of those, logging why. `auto` goes further and uses WAL
only on a filesystem it knows to be local (ext4, xfs, btrfs, zfs, overlay,
tmpfs and similar), keeping the rollback journal on anything else.

A Docker named volume is local. A bind mount from Windows through Docker
Desktop shows up as 9p, so WAL is refused there: use a named volume if you want
it. The start-up log says which journal is in force and why, for example
`SQLite journal: wal (auto, on local filesystem ext4)`. Switching back to
`delete` converts the file on the next start; stopping CveDeck cleanly folds
the WAL back into `cvedeck.db`.

To upgrade to a newer release, pull and recreate:

```bash
docker compose pull
docker compose up -d
```

`docker compose pull` is the part that matters. Without it, compose reuses the
image already on the host and silently keeps running the old version -- the
database is migrated forward on start, so nothing errors and the only symptom is
that the release you expected is not the one running. Check with
`curl localhost:3325/api/health`, which reports the running version.

If you are running a source build (`build: .` uncommented in
`docker-compose.yml`), rebuild explicitly instead:

```bash
docker compose up -d --build
```

The data directory is untouched either way.

## PostgreSQL

The image includes the `psycopg` driver, so switching stores needs no rebuild:

```bash
-e CVEDECK_DB_URL=postgresql+psycopg://cve:secret@db.internal/cvedeck
```

Tables are created on first start as with SQLite. This is also the prerequisite
for running more than one uvicorn worker — see [Scaling](#scaling).

**Upgrading a PostgreSQL database created before 0.13.0.** Until 0.19.3, starting a
newer release against such a database failed while migrating it, with a bare
`AssertionError` in the log, because the migrations that add a new status value to
PostgreSQL could not run the way CveDeck started them. 0.19.3 and later upgrade it
normally. Nothing was half-applied: the failed start changed nothing, so the database
is upgraded cleanly once you run 0.19.3. Databases created on 0.13.0 or later, and
every SQLite database, were never affected.

## Native Linux install (systemd)

For hosts without Docker. Requires Python 3.11+ with `venv`, plus Node and npm
to build the dashboard.

```bash
git clone https://github.com/reprodev/cvedeck.git && cd cvedeck
sudo ./deploy/install.sh
```

This creates a `cvedeck` system user, installs the application to
`/opt/cvedeck`, the database to `/var/lib/cvedeck`, and configuration to
`/etc/cvedeck/cvedeck.env`, then enables the service. It binds to
`127.0.0.1:8000` only — put a TLS reverse proxy in front of it using
[`deploy/nginx/cvedeck.conf.example`](deploy/nginx/cvedeck.conf.example).

```bash
systemctl status cvedeck
journalctl -u cvedeck -f
```

The first start logs a setup code for creating the account:

```bash
journalctl -u cvedeck | grep -A4 'no account yet'
```

Re-running `install.sh` upgrades in place and leaves the database and
environment file alone.

## Keeping threat intel fresh

Findings are enriched with two public datasets: the **CISA Known Exploited
Vulnerabilities** catalogue (is this being exploited in the wild right now?) and
the **FIRST EPSS** score set (how likely is it to be, in the next 30 days?).
Together with CVSS these are what let the dashboard rank a fleet's findings by
real-world urgency instead of by theoretical severity alone.

Unlike OSV, these are not queried per package during a scan. Both are small
complete files published daily, so they are downloaded whole and cached locally,
then joined offline. Enrichment therefore adds no network dependency to a scan.

### Refreshing

**The application refreshes them itself, every 24 hours, starting at startup.**
Nothing needs setting up: a fresh container has current intel within a minute of
booting, and keeps it current.

Each refresh also **reapplies the feeds to the findings already stored**, so a
newly catalogued exploitation appears on your existing findings rather than
waiting for the next scan of each host (Req 10.15). A download that carries
exactly the records already cached is recognised and skipped: nothing is
rewritten and no findings are re-read, and the refresh reports the feed as
`unchanged`. Most days, both feeds are. Findings that change are
marked for synchronization again, so a deployment with `CVEDECK_ONLINE_DB_URL`
propagates the new signals too.

Demo mode refuses the refresh entirely and ships a fictional cache of its own
instead, so a demo instance keeps the seeded findings whose exploitation status
was never checked and never reaches the network for intel. `GET /api/health`
reports `feed_refresh_hours: 0` there, because that is what is actually running.

`CVEDECK_FEED_REFRESH_HOURS` changes the interval; `0` switches the built-in
refresh off, for a deployment that would rather drive it from a scheduler it
already runs. `GET /api/health` reports the interval in effect, so you can tell
"this is handled for me" from "I still need a cron" without reading the
container's environment.

This is on by default because the alternative failed quietly. Before 0.8.7 the
refresh was external-only, and a deployment whose owner never set up the cron ran
on a KEV catalogue that aged silently — rendering a confident "0 actively
exploited" from a catalogue nobody had fetched. A missing cron was
indistinguishable from good news.

#### Triggering a refresh yourself

Still supported, and useful for an immediate refresh or when the built-in one is
switched off. The API requires a login, so a script uses an API token (create one
under **Settings** in the dashboard):

```bash
curl -fsS -X POST -H "Authorization: Bearer $CVEDECK_TOKEN" \
  http://localhost:3325/api/feeds/refresh
```

```json
{"ok": true,
 "findings_updated": 14,
 "results": [{"feed_name": "kev",  "status": "ok", "record_count": 1687},
             {"feed_name": "epss", "status": "ok", "record_count": 366848,
              "unchanged": true}]}
```

The two feeds refresh independently, so an outage at one upstream does not cost
the other's update — `ok` is `false` if either failed, with the reason in
`error_detail`. `unchanged: true` means the download succeeded and carried
exactly what was already cached, so the catalogue was not rewritten and no
findings were re-read; `record_count` is still the size of the cache in effect.

**Daily is enough**, because that is how often both upstreams publish.

The systemd installer (`deploy/install.sh`) sets this up for you as
`cvedeck-feeds.timer`, which runs at 03:00 with a 30-minute randomised
delay and `Persistent=true` so a machine that was asleep still catches up. It
runs `cvedeck-admin refresh-feeds` on the host, against the database directly,
so it needs no token. Because the timer owns the job there, the installer also
writes `CVEDECK_FEED_REFRESH_HOURS=0` into `/etc/cvedeck/cvedeck.env`, leaving
one scheduler rather than two; set it back to `24` if you disable the timer:

```bash
systemctl list-timers cvedeck-feeds.timer     # when it next runs
systemctl start cvedeck-feeds.service         # refresh right now
journalctl -u cvedeck-feeds.service           # why a refresh failed
```

For Docker, the built-in refresh covers this. If you have set
`CVEDECK_FEED_REFRESH_HOURS=0` and want to drive it yourself, add a cron entry on
the host. Either run the same command inside the container, which needs no
token:

```cron
17 3 * * * docker exec --user 1000:1000 cvedeck cvedeck-admin refresh-feeds >/dev/null
```

or call the API with a token kept in a file only root can read:

```cron
17 3 * * * curl -fsS -X POST -H "Authorization: Bearer $(cat /root/.cvedeck-token)" http://localhost:3325/api/feeds/refresh >/dev/null
```

### Checking cache health

```bash
curl -fsS -H "Authorization: Bearer $CVEDECK_TOKEN" http://localhost:3325/api/feeds
```

Each feed reports `last_refreshed_at`, `record_count`, `stale`, and `usable`.
`last_refreshed_at` advances **only on success**, so a feed that has been failing
for a week reports week-old data rather than a fresh-looking timestamp from its
last retry. The dashboard raises a banner whenever any feed is stale or unusable.

### What happens when a refresh fails

Two behaviours matter here, and both are deliberate:

**A failed refresh never empties a good cache.** The previous catalogue is left
in place, because yesterday's answer beats no answer. An empty catalogue
returned with HTTP 200 is also treated as a failure rather than written — a feed
that changed shape upstream must not be able to erase every exploitation flag in
your fleet.

**An unenriched finding reports as _unknown_, never as _not exploited_.** If the
KEV feed has never loaded, findings carry `kev_listed: null` and the dashboard
shows a muted `— unknown` rather than a reassuring "Not on KEV". A blank
exploitation column is **not** a clean bill of health; check `GET /api/feeds`
before reading it as one. This is the same reasoning as `last_scan_sources_ok`
for scan sources — a missing answer must never be presentable as a good one.

### Air-gapped or mirrored deployments

Point the feed URLs at an internal mirror:

```bash
CVEDECK_KEV_FEED_URL=https://mirror.internal/known_exploited_vulnerabilities.json
CVEDECK_EPSS_FEED_URL=https://mirror.internal/epss_scores-current.csv.gz
```

The KEV client accepts CISA's JSON verbatim; the EPSS client accepts the CSV
either gzipped or plain, sniffing the magic bytes rather than trusting a
`Content-Encoding` header.

---

## Authentication

Login is built in and required by default. There is one account, with a
password, and any number of API tokens for scripts.

### First run

With no account, CveDeck prints a one-time setup code to its log at start-up:

```text
WARNING [app.api.dependencies] CveDeck has no account yet.
WARNING [app.api.dependencies] Open the dashboard and enter this setup code to create one:
WARNING [app.api.dependencies]     TFMA-FS53-U7RC
```

The dashboard shows a **Create your account** page that asks for it. The code
works once, for 24 hours or until the next restart, which prints a new one.
There is no default password: whoever reaches a new instance first cannot claim
it without also being able to read its logs.

Upgrading from 0.6.0 or earlier follows the same path. The fleet, findings and
remediation notes are untouched; the first start after upgrading prints a setup
code.

### Creating the account without the setup page

Set both of these, and the account is created on start-up if none exists:

```bash
-e CVEDECK_ADMIN_USERNAME=admin \
-e CVEDECK_ADMIN_PASSWORD_FILE=/run/secrets/cvedeck_admin_password
```

`CVEDECK_ADMIN_PASSWORD` works too, but puts the password in your compose file
and in `docker inspect`. Neither variable ever changes an existing account, so
leaving them set does not undo a password changed later in the dashboard.

### Passwords and sessions

- Passwords need at least 12 characters, with no other rules. They are stored as
  salted scrypt hashes.
- Signing in sets an `HttpOnly`, `SameSite=Strict` cookie. A session ends after
  7 days unused, or 30 days after sign-in, whichever comes first.
- Changing the password in **Settings** signs out every other browser.
- After 5 failed attempts from one address for one username, further attempts
  are refused for 30 seconds, doubling up to 15 minutes. After 20 from one
  address across all usernames, the address is slowed the same way -- trying a
  new made-up username each time no longer escapes it. The counts are kept in
  memory, so a restart clears them.

### API tokens

Create tokens under **Settings** in the dashboard. A token is shown once, when it
is created; CveDeck keeps only a hash. Send it as a bearer token:

```bash
curl -H "Authorization: Bearer cvd_..." http://localhost:3325/api/machines
```

A token can do anything the account can, except change the password or manage
tokens. Revoke one in **Settings** and it stops working immediately; **Revoke
all tokens** there ends every one at once, for a leak you cannot pin to one.

### Locked out

Reset the password from the host. Run it as the user that owns the data
directory, so SQLite does not leave a root-owned file behind:

```bash
docker exec -it --user 1000:1000 cvedeck cvedeck-admin reset-password
```

It prompts for the new password (or reads it from stdin with
`--password-stdin`), signs out every session and revokes every API token -- it
is the recovery after a compromise, so it ends every way in. Recreate the tokens
your scripts need afterwards. For a native install, run
`/opt/cvedeck/venv/bin/cvedeck-admin reset-password` as the `cvedeck` user with
`/etc/cvedeck/cvedeck.env` loaded.

### Turning login off

If CveDeck already sits behind something that authenticates people -- Authelia,
Authentik, oauth2-proxy, a VPN you trust -- you can switch the built-in login
off with `CVEDECK_AUTH=disabled`. Everything is then open to anyone who can
reach the port, and the log says so on every start. Only `disabled`, `off`,
`false`, `no` or `0` turn it off; anything else leaves login on.

Demo mode (`CVEDECK_DEMO_MODE=true`) never asks for a login.

With login off, a state-changing request that says it came from another site
-- by its `Origin`, `Referer` or `Sec-Fetch-Site` header -- is refused. A
request that says nothing, which is every script, is still served. That stops
a web page elsewhere from posting to the instance through a user's browser, but
not DNS rebinding: set `CVEDECK_ALLOWED_HOSTS` as well (see Security). The log
warns on start while login is off and it is unset.

### Behind a reverse proxy

- Pass the original `Host` header through (`proxy_set_header Host $host;` in
  nginx). Requests that change something must come from the dashboard's own
  origin, and that check compares the browser's `Origin` with `Host`;
  `CVEDECK_ALLOWED_HOSTS` checks it too.
- CveDeck sends its own content policy, framing, referrer and `nosniff`
  headers. Add only `Strict-Transport-Security` at the proxy, as the example
  config does; a second content policy there would be enforced alongside the
  first.
- For the `Secure` cookie flag and accurate client addresses in the throttle and
  logs, uvicorn has to trust the proxy's `X-Forwarded-*` headers. It trusts
  `127.0.0.1` by default, which covers the systemd install with nginx on the same
  host. For a proxy in another container, set `FORWARDED_ALLOW_IPS` to its
  address, or set `CVEDECK_COOKIE_SECURE=true`.

## Reverse proxies

Since 0.11.0 the dashboard runs scans as background jobs: it queues one with
`POST /api/scans/jobs`, which answers at once, and polls it for progress. A
proxy's default timeouts are fine for that.
A job still queued or running can be cancelled with
`POST /api/scans/jobs/{id}/cancel` (since 0.13.0): a queued one never runs, and a
running one stops after the host it is scanning.

**If scripts call `POST /api/scans` through the proxy, raise its read timeout to
several minutes.** That route keeps its original contract: it answers only once
its scan -- and any scan queued before it -- has finished. Nginx's 60-second
default will cut off a multi-host scan. The example config sets
`proxy_read_timeout 900s`, which is only needed for that route.

## SSH key authentication

Scans authenticate with either a password or an SSH private key
(Ed25519/ECDSA/RSA, PEM or OpenSSH format). Keys supplied per request are parsed
in memory and never written to disk.

For unattended fleet scanning, mount a dedicated key and point the service at it:

```bash
docker run -d   -v /srv/cvedeck/keys:/keys:ro   -e CVEDECK_DEFAULT_SSH_KEY_PATH=/keys/scanner_ed25519   -e CVEDECK_DEFAULT_SSH_USER=cvedeck   ...
```

Keep the key file readable by the container user alone (`chmod 0400`, owned by
`PUID:PGID`) -- anyone who can read it can log in to every host it is
authorized on. Give that key its own unprivileged account on each target. The collector only
issues read commands, so it needs no sudo and no write access anywhere. A
`command=` restriction or `ForceCommand` in `authorized_keys` is a reasonable
extra containment step, but note the collector runs a small set of shell
pipelines rather than a single fixed command.

Windows targets have no equivalent fallback: WinRM has no SSH-key analogue, so a
Windows target without credentials is rejected rather than attempted.

### Scheduled scans

Since 0.12.0 CveDeck can rescan every day on its own. It is off until you switch
it on in **Settings → Scheduled scans** and pick a time; Settings is there with
or without sign-in, except in demo mode.

- **It needs the server-managed key and user** above: credentials are never
  stored, so that key is the only one an unattended scan has. Without
  `CVEDECK_DEFAULT_SSH_KEY_PATH` the schedule cannot be switched on, and without
  `CVEDECK_DEFAULT_SSH_USER` each host fails with an authentication error.
- **It scans only hosts the key has reached.** Each successful scan records
  whether it used the server key; a host scanned with a password is left out,
  rather than failing every night. A host joins the schedule the first time a
  scan reaches it with the key -- a fleet re-scan, or a scan with the credential
  fields left empty.
- **The time is the server's local time.** The image runs in UTC unless you set
  `TZ` (for example `TZ=Europe/London`); Settings names the zone it is using.
- **A missed slot runs once.** If CveDeck was down at the scheduled time, it
  scans once when it next starts that day -- never twice for one day, and never
  a day it was down for entirely.
- A scheduled scan is an ordinary scan job: it runs in its turn with any other
  scan, and an open dashboard shows its progress. Settings shows the last run and,
  when a run did not start a scan, why.

### Notifications

Since 0.17.0 a scheduled scan can send you a message when it finds something new
worth acting on: a new finding CISA lists as actively exploited, or one at or
above the threshold you pick (critical by default), or a host it could not
check. It sends one message per scheduled scan, never an all-clear, and nothing
for a host's first scan, which has nothing to compare with. Scans you start
yourself never send one.

Two kinds of destination are supported:

- **A webhook**: a JSON `POST` to any URL. Home Assistant, n8n, Node-RED and a
  Gotify bridge all accept it.
- **ntfy** (`CVEDECK_NOTIFY_KIND=ntfy`): a topic on an ntfy server, ideally your
  own.

Set the destination in the environment, restart, then switch alerts on in
**Settings → Alerts** and press *Send a test alert*.

| Variable | Default | Purpose |
| --- | --- | --- |
| `CVEDECK_NOTIFY_URL` | unset | Where alerts go: a webhook URL, or `https://ntfy.example.org/<topic>`. Unset means no alerts. |
| `CVEDECK_NOTIFY_KIND` | `webhook` | `webhook` or `ntfy`. Any other value is reported in Settings and nothing is sent. |
| `CVEDECK_NOTIFY_TOKEN` / `_FILE` | unset | Sent as `Authorization: Bearer <token>` (an ntfy access token, or whatever your webhook expects). The `_FILE` form wins, for Docker secrets. |
| `CVEDECK_NOTIFY_DETAIL` | `summary` | `summary` sends counts only. `detailed` adds hostnames, CVE IDs and packages, but only with a token set and never to `ntfy.sh` (see below). |
| `CVEDECK_NOTIFY_SECRET` / `_FILE` | unset | Signs each webhook message, so your receiver can check it came from CveDeck (see below). |
| `CVEDECK_NOTIFY_ALLOW_PUBLIC` | off | Allow a destination outside your network. Off, alerts go only to loopback, private (RFC 1918), link-local, `100.64.0.0/10` (Tailscale) and IPv6 unique-local addresses. |
| `CVEDECK_NOTIFY_ALLOW_HTTP` | off | Allow the token to be sent over plain `http://`. Off, a token with an `http://` URL is refused. |
| `CVEDECK_NOTIFY_LINK` | off | Put a link to the dashboard in each alert, built from `CVEDECK_PUBLIC_URL`. |
| `CVEDECK_PUBLIC_URL` | unset | The dashboard's address as people reach it, for that link. |

**Where alerts go is set only here.** The dashboard can switch alerts on and off,
pick the threshold, and decide whether unchecked hosts are reported. It cannot
change the destination, the token or the detail level, and no API route accepts
them. So someone holding an API token, or anyone reaching a dashboard with
sign-in off, can make alerts quieter or louder but can't redirect them or make
them say more. Settings shows the destination's host and never its path,
because a webhook path often contains a secret and an ntfy topic is one.

**Alerts stay on your network by default.** CveDeck looks up the destination's
name, refuses to send if *any* address it resolves to is public, and then
connects to the address it checked. The TLS certificate is still verified
against the name you configured. Nothing about your fleet reaches a third
party: not the message, not your public IP, not when your scans finish. To
use a public server, such as ntfy.sh or a hosted webhook, set
`CVEDECK_NOTIFY_ALLOW_PUBLIC=1` and read the next paragraphs first.

**What a message says.** A summary is a headline and a few lines of counts:

```
CveDeck: 1 actively exploited, 4 more new
Scheduled scan finished 2026-11-07 03:04 UTC.
2 of 12 hosts have new findings: 5 worth acting on, 1 actively exploited.
1 host could not be checked, so their results are missing or partial.
```

It names no machine, CVE or package, and carries no CveDeck version or link
unless you opt in. Message headers (ntfy's title, priority and tags) are built
from counts alone. A finding whose exploitation status is unknown, because the
KEV catalogue has not been downloaded yet, is counted as unknown and never as
"not exploited".

**Using a public ntfy server.**

- **Use a long random topic.** On ntfy.sh anyone who knows a topic's name can
  read it. With public destinations allowed, CveDeck refuses a topic shorter
  than 20 characters or without both letters and digits. Settings → Alerts
  will suggest one, generated in your browser.
- **Detailed messages are never sent to ntfy.sh.** A token there proves you
  may publish to a topic, not that nobody else can read it. On your own ntfy
  server, require a login to *read* detailed topics, not only to publish
  (`auth-default-access: deny-all`).
- **Your server's IP and scan times are visible to the service.** To hide the
  IP, send through a proxy or VPN. `HTTPS_PROXY` is honoured, but only when
  public destinations are allowed.

**Checking a webhook's signature.** With `CVEDECK_NOTIFY_SECRET` set, each
webhook request carries `X-CveDeck-Timestamp` (Unix seconds) and
`X-CveDeck-Signature: sha256=<hex>`, an HMAC-SHA256 of the timestamp, a dot,
and the raw body:

```python
import hashlib, hmac, time

def from_cvedeck(secret: bytes, timestamp: str, signature: str, body: bytes) -> bool:
    if abs(time.time() - int(timestamp)) > 300:  # reject replays older than 5 minutes
        return False
    expected = hmac.new(secret, timestamp.encode() + b"." + body, hashlib.sha256).hexdigest()
    return hmac.compare_digest("sha256=" + expected, signature)
```

**Treat every field as untrusted text.** In detailed mode, hostnames and
package names come from the scanned machines, and a compromised machine
chooses its own. CveDeck strips control characters and caps their length, but
a receiver that puts them into a template, a shell command or HTML should
escape them as it would any input.

**When a send fails** (the receiver is down, a 401, a public address without the
opt-in), the scan is unaffected. The result shows on the job in Scan history
and in Settings, as the destination's host and the status, never the URL. A
connection error or a 5xx is retried once after 5 seconds. Redirects are not
followed, and the response body is never read.

#### When a finding becomes actively exploited

Since 0.18.0, CveDeck also sends a message when CISA adds a CVE you already
have to its catalogue of actively exploited vulnerabilities (KEV). This is
often the most urgent news there is, and no scan reports it: the finding is
not new, only its status changed.

- **When it fires.** After a refresh of the threat-intel feeds -- the
  automatic one (every `CVEDECK_FEED_REFRESH_HOURS`, 24 by default),
  `POST /api/feeds/refresh`, or `cvedeck-admin refresh-feeds` -- that moved
  at least one stored finding into the catalogue. One message per refresh,
  whatever the threshold. A finding leaving the catalogue sends nothing.
- **Not for the first catalogue.** The first time the KEV catalogue is
  downloaded, every exploited finding becomes listed at once. That is a
  baseline, like a host's first scan, and sends nothing.
- **Same rules as scan alerts.** Same destination, same LAN-only default, same
  summary-unless-detailed rule, same signature. A finding whose stated fix is
  already installed (shown as *Disputed fix*) is never counted.
- **Switch.** *Alert when a finding becomes actively exploited* in Settings →
  Alerts. It is on by default, including after an upgrade: with alerts already
  switched on, these start arriving.

A summary reads:

```
CveDeck: 2 findings newly exploited
CISA added 2 CVEs found on 1 host to its catalogue of actively exploited vulnerabilities (KEV).
They were already among your findings; what changed is that exploitation is now confirmed.
```

A webhook receives `"event": "kev.newly_listed"` (a scan's alert is
`"scheduled_scan.finished"`), with `summary.newly_exploited` and
`summary.hosts`. Detailed mode adds `hosts[].findings[]`, each with `cve_id`,
`severity`, `cvss`, `package` and CISA's `kev_due_date`.

## Demo mode

`CVEDECK_DEMO_MODE=true` turns an instance into a showcase:

```bash
docker run -d -p 3325:8000 -e CVEDECK_DEMO_MODE=true ghcr.io/reprodev/cvedeck:latest
```

It does two things.

**It seeds a fictional thirteen-host fleet** into an empty database, covering the
states worth seeing: a host that has never been scanned, one whose credentials
failed, one that could not be reached, one scanned while an advisory source was
down, a host last scanned a month ago, findings CISA lists as actively
exploited, and findings whose exploitation status was never checked and so
report as unknown. Seeding is guarded on an empty fleet, so restarting the
container does not duplicate it and enabling the flag against a database with
real results in it does nothing.

**It is read-only.** Every request that could change stored state -- every
method but `GET`, `HEAD` and `OPTIONS` outside the sign-in routes -- returns
403. That is enforced once, on the routers as a whole, so a route added later is
refused without anyone naming it. Before 0.8.13 the refusals were per route,
and three write routes were missed: remediation edits, the sync, and discovery
enroll, which overwrites an existing machine's hostname, platform and scan
status. Any visitor could rewrite the demo fleet for every visitor after them.

Among those, the ones that reach the network are the reason the mode exists:
`POST /api/scans`, `POST /api/discovery/sweep`, `POST /api/scans/test-connection`
and `POST /api/feeds/refresh`. The first three take a hostname or a CIDR
plus credentials and connect to them, so a public instance with them enabled is
an SSH/WinRM client and port scanner that any visitor can aim at any address,
with the traffic originating from your server rather than theirs. The feed
refresh downloads several megabytes from CISA and FIRST on every press, with no
login and no rate limit, and rewrites the demo's own seeded intel on the way
through.

The feed refresh is refused in two places, not one. The route is refused like
every other write, and `refresh_feeds_and_reapply` refuses before it downloads
anything, whatever called it -- which is what also covers `cvedeck-admin
refresh-feeds`, run inside the container where no HTTP guard applies. 0.8.9
guarded only the route and placed the second check after the download, so the
CLI still replaced the fixture; the position of that check is the fix in
0.8.10.

The dashboard shows a banner while demo mode is on, and
`GET /api/health` reports it under `capabilities.demo_mode`.

**It needs no login.** A demo is meant to be clicked around by strangers. What
makes that safe is that nothing a visitor sends can change anything, enforced
at the router and pinned by a test that walks every route
(`backend/tests/test_demo_mode.py`). A route added later inherits the refusal.
A background job does not -- it is not a request -- so anything new that
changes stored state on a schedule needs its own demo check, as the feed
refresh has.

## Security

Login is required by default (see [Authentication](#authentication)). Every API
route except the health check and the sign-in routes refuses a request without a
session or an API token, and the OpenAPI schema at `/api/openapi.json` is
behind sign-in too. There is no interactive API page: FastAPI's Swagger UI loads
its code from a CDN, which would tell a third party that your address runs
CveDeck, so it was removed in 0.8.14. Load the schema into an API tool you run
locally instead. `GET /api/health` stays public for container health checks and
proxies, and reports only status, version, demo mode and whether login is
required until you sign in.

There is a single account, and everyone signed in can do everything: scan,
sweep a subnet, edit remediation notes, and manage tokens.

`POST /api/scans` accepts the username and password for each target machine in
the request body. Those credentials are held in memory for the duration of the
request and are never written to the database or the logs, but they do travel
over the wire to this service.

Therefore:

- Prefer not to publish the port to the internet at all. If you do, put a TLS
  reverse proxy in front: over plain HTTP, the password, the session cookie and
  target credentials all cross the network readable.
- If you set `CVEDECK_AUTH=disabled`, the login protection above no longer
  applies. Only do that behind something that authenticates people.
- **DNS rebinding.** A web page elsewhere can point its own host name at your
  instance's address; the browser then treats the dashboard as that page's own,
  so the `Origin` check passes. What gives it away is the `Host` header, which
  still carries the attacker's name. Set `CVEDECK_ALLOWED_HOSTS` to the names you
  use for CveDeck and every other name is refused. It matters most with login
  off, where nothing else stands in the way of a scan with the server's SSH key.
- **Request size.** Since 0.18.1 CveDeck stops reading a request body at a
  fixed size and answers **413** with the size it accepts, before it checks
  sign-in -- the body used to be read in full first, so anyone who could reach
  the port could make it hold a body of any size. `POST /api/scans`,
  `POST /api/scans/jobs` and `POST /api/discovery/enroll` accept 16 MiB; every
  other route 1 MiB. The dashboard never comes close: re-scanning 4,096 hosts
  with the server key is under half a megabyte. A script sending its own key
  for every target can: 4,096 targets with an RSA-4096 key each are about
  14 MiB, with RSA-8192 keys about 27 MiB. Split a batch like that, or omit the
  keys and let the server key (`CVEDECK_DEFAULT_SSH_KEY_PATH`) do it. The nginx
  example's `client_max_body_size 16m` matches, so a proxy and CveDeck refuse
  the same requests; raising the proxy's limit does not raise CveDeck's.
- **The security log.** Lines from the `app.security` logger record each scan,
  discovery sweep and connection test with who asked and from where (and whether
  the server-managed key was used), each forgotten host key, refused cross-site
  requests, unknown or revoked API tokens, throttled sign-ins, and each body
  refused for its size (path and limit only). No credential
  appears in any of them. `docker logs cvedeck 2>&1 | grep app.security`.
- Use TLS end to end if scan requests cross any untrusted network — otherwise
  target credentials are sent in plaintext.
- Give the scanner accounts the least privilege that still allows reading
  package inventory. The collectors only run read-only commands (`cat
  /etc/os-release`, `dpkg-query`/`rpm -qa`, `Get-CimInstance`, and a registry
  read), and install nothing on the target.
- SSH host keys are pinned on the first successful connection to each host, and
  a host that later presents a different key is refused before any credential
  is sent. The machine's page shows the pinned fingerprint and a **Forget host
  key** action for a host you have rebuilt. The first connection is still trust
  on first use; check the fingerprint against the host, or set
  `CVEDECK_SSH_HOST_KEY_POLICY=strict` to refuse hosts that have no pin.
- **Windows scans are refused.** `POST /api/scans` returns 422 for any batch
  containing a Windows target, because collected Windows inventory cannot yet be
  matched against vulnerability data and a scan would report the host as clean
  without having checked it. **A Windows connection test fails too**, before it
  connects: it builds its WinRM session with equal read and operation timeouts,
  which pywinrm 0.5 rejects, so no password is sent anywhere. The collector
  behind future Windows scans also switches certificate validation off. Both
  are known and will be fixed with Windows matching; when that lands, set
  `CVEDECK_WINRM_SCHEME=https` and `CVEDECK_WINRM_PORT=5986` outside a lab.

Outbound access the scanner needs: TCP 22 to Linux targets, and the configured
WinRM port to any Windows host you run a connection test against. The feeds
need HTTPS to `api.osv.dev`, `www.cisa.gov`, `epss.empiricalsecurity.com`, and,
only when the fleet runs them: `security-metadata.canonical.com` (Ubuntu),
`linux.oracle.com` (Oracle Linux) and `cdn.amazonlinux.com` (Amazon Linux 2023).
Fedora and Arch kernels are checked from `api.osv.dev`.

## Scaling

The image runs a single uvicorn worker on purpose, and since 0.11.0 it must
stay that way. Scans are queued and run one at a time by a thread inside that
one process, and the queue, the credentials waiting in it and the guarantee that
two scans never overlap all live in its memory. A second worker process would
run scans side by side again, and on starting would mark the first worker's
running scans as interrupted. PostgreSQL (`CVEDECK_DB_URL`) removes SQLite's
single writer, but not this: keep `--workers 1`.

Scans run one at a time, so a large batch delays the scans queued behind it;
the dashboard shows each job's progress host by host.

## Known limitations

- **On Ubuntu only the running kernel is checked**, against Canonical's feed
  (since 0.10.0); kernels installed but not running read as not assessed. An
  out-of-support interim release is not checked: its feed is frozen, so newer
  CVEs would be missing rather than fixed. Arch, Fedora, Oracle and Amazon
  hosts are matched against trackers their kernel was not built from, so their
  kernel reads as not checked.
- **Matching the kernel takes time.** An old Debian kernel's answer is
  thousands of advisories across several pages. It is asked once per kernel
  version per scan and shared by every host running that kernel, but the first
  host in a scan waits for it.
- **NVD matching is opt-in and off by default.** Package-level matching via
  OSV.dev is fully operational and always on. OS-level matching against NIST NVD
  is implemented but gated behind `CVEDECK_NVD_ENABLED` because NVD's rate
  limits (5 requests per 30 seconds without a key) make an unkeyed fleet scan
  slow. Set `CVEDECK_NVD_API_KEY` before enabling it.
- **Threat-intel feeds refresh themselves every 24 hours** (since 0.8.7), at
  startup and on the interval, with no external trigger. Set
  `CVEDECK_FEED_REFRESH_HOURS=0` to switch that off and drive
  `POST /api/feeds/refresh` or `cvedeck-admin refresh-feeds` yourself.
  `GET /api/feeds` reports each feed's age and whether it is stale, and the
  dashboard shows a banner when enrichment is degraded.
- **A feed refresh reapplies to findings already stored** (since 0.8.8), so a
  CVE added to the KEV catalogue overnight is marked on the findings you already
  have, without re-scanning the hosts that carry it. The refresh response and
  `cvedeck-admin refresh-feeds` both report how many findings changed. What a
  refresh cannot do is find *new* findings: matching a host's packages against
  advisories still happens only during a scan.
- **An unenriched finding is reported as unknown, never as safe.** If the KEV
  feed has never loaded, findings carry `kev_listed: null` rather than `false`,
  and the UI renders that as "unknown". Do not read a blank exploitation column
  as a clean bill of health -- check `GET /api/feeds` first.
- **`POST /api/sync` requires `CVEDECK_ONLINE_DB_URL`.** Without it the
  endpoint returns HTTP 503.
- **No scheduled scanning.** Every scan and every remediation update is manual
  and API-driven, by design.
- **Fixes are judged per distribution release.** A finding counts as fixable only
  when the host's own release ships the fix. When only a newer release does
  (Debian 14 for a Debian 13 host), the dashboard labels it "Fixed only in
  Debian 14" and the fix plan leaves it out: upgrading packages cannot clear it.
  Fedora, Amazon Linux and SUSE have no per-release data in OSV, so fixes for them
  are shown as "upstream fix, unconfirmed". An end-of-life release that OSV no
  longer tracks (an old Ubuntu interim) may return no findings at all -- upgrade
  to a supported release.
- **One account, no roles.** Anyone signed in, and any API token, can do
  everything except manage the account. Multiple users and read-only tokens are
  not implemented.
- **Upgrades migrate automatically.** The schema is brought to head on first
  engine use. A database created by v0.3.0 or earlier (tables, but no
  `alembic_version`) is adopted at the baseline revision and migrated forward on
  the first start after upgrading, so no manual step is needed. **Back up your
  database before upgrading** anyway -- see "Data and backups" above. To inspect
  or drive migrations by hand, run `alembic current` / `alembic upgrade head`
  from `backend/`; the URL is resolved from the same environment the app reads.

## Verifying a deployment

```bash
# Health
curl -fsS http://localhost:3325/api/health

# Dashboard is being served
curl -fsS http://localhost:3325/ | grep -q 'id="root"' && echo "dashboard ok"

# The API refuses anonymous requests...
curl -s -o /dev/null -w '%{http_code}\n' http://localhost:3325/api/machines
# -> 401

# ...and answers with a token created under Settings
export CVEDECK_TOKEN=cvd_...
curl -fsS -H "Authorization: Bearer $CVEDECK_TOKEN" http://localhost:3325/api/machines

# Scans reach the engine (an unreachable host is recorded, not an error)
curl -fsS -X POST http://localhost:3325/api/scans \
  -H "Authorization: Bearer $CVEDECK_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"targets":[{"id":"m1","hostname":"192.0.2.1","platform":"linux",
       "username":"scanner","password":"unused"}]}'
# -> 200 with {"machine_scans":[{"machine_id":"m1","status":"connection_failure",...}]}
```

After that last call, `GET /api/machines` lists `m1` — confirming the scan path
persisted to the mounted database.

```bash
# Threat-intel caches are populated and fresh
curl -fsS -H "Authorization: Bearer $CVEDECK_TOKEN" http://localhost:3325/api/feeds
# -> [{"feed_name":"kev","status":"ok","usable":true,"stale":false,...},
#     {"feed_name":"epss","status":"ok","usable":true,"stale":false,...}]
```

On a brand-new deployment both feeds report `never_refreshed` with
`usable: false` until the first refresh runs. That is expected, and it is why
findings show exploitation status as unknown rather than as "not exploited" —
a zero in the fleet's "Actively Exploited" card means nothing until `usable` is
`true`.
