# Security Policy

CveDeck is given SSH or WinRM access to every host in a fleet, so a vulnerability
in it is a vulnerability in everything it scans. Reports are taken seriously.

## Reporting a vulnerability

**Please do not open a public issue.**

Use either of these — both are monitored, and neither is a second-class route:

- **GitHub Security Advisories** — the *Security* tab on
  [github.com/reprodev/cvedeck](https://github.com/reprodev/cvedeck) →
  *Report a vulnerability*. Opens a private thread visible only to you and the
  maintainers, and is the better channel if you want to be credited on a CVE:
  advisories issue CVE IDs directly and give us a private fork to develop the
  fix in.
- **security@cvedeck.com** — if you would rather not use GitHub, found the issue
  by way of the website rather than the repository, or your disclosure process
  runs on email.

Please include:

- What the issue is and what an attacker could do with it
- Steps to reproduce, or a proof of concept
- The version or commit you tested
- Your deployment shape, if relevant (Docker or systemd, SQLite or PostgreSQL,
  behind a reverse proxy or not)

### What to expect

| | |
|---|---|
| Acknowledgement | within 3 working days |
| Initial assessment | within 7 days |
| Fix or mitigation plan | communicated once the assessment is done |
| Public disclosure | coordinated with you, after a fix ships |

This is a small project, so these are honest targets rather than a contractual
SLA. If you have not heard back within a week, please chase — it means something
went wrong, not that the report was ignored.

You will be credited in the advisory and the changelog unless you would rather
not be.

## Scope

**In scope** — the scanner backend, the dashboard, the collectors, the Docker
image, the deployment scripts under `deploy/`, and anything that could:

- expose or exfiltrate target-host credentials
- turn the scanner into a vector against the hosts it scans
- allow remote code execution, SSRF, SQL injection, or path traversal
- **carry an attack out of the product in an export.** A CSV is opened in a
  spreadsheet that evaluates formulas, and much of what CveDeck exports came off
  a scanned host rather than from the operator.
- **make the product contact a third party.** The only outbound traffic
  CveDeck intends is the intel feeds (OSV, CISA KEV, FIRST EPSS, Canonical's
  Ubuntu kernel feed when the fleet runs Ubuntu, and NVD if you enable it) and
  the hosts you scan. It ships no telemetry, and the dashboard
  loads nothing from a CDN. Anything else reaching out -- from the server or
  from a user's browser -- is a bug.
- **cause the scanner to under-report vulnerabilities.** A bug that makes a
  vulnerable host read as clean is a security issue here, not merely a
  correctness one, because users act on that answer.

**Out of scope** — the known limitations documented below, findings that require
an attacker to already have the privileges the report assumes, and issues in
upstream data sources (report those to CISA, FIRST, OSV, or NVD).

## Known limitations, by design

These are documented rather than hidden, and are **not** vulnerabilities. They
are also why the deployment guidance is what it is.

**One account, no roles.** Login is required by default, but there is a single
account, and anyone signed in -- or holding an API token -- can scan, sweep
subnets and edit remediation records. Tokens cannot change the password or
manage tokens, and nothing finer-grained exists. A bypass of the login itself
*is* in scope.

**Login can be switched off.** `CVEDECK_AUTH=disabled` serves everything without
authentication, for instances behind an authenticating proxy. An instance
configured that way and exposed directly is a deployment choice, not a
vulnerability. Two browser-borne routes in are still closed: a state-changing
request that says it came from another site is refused, and
`CVEDECK_ALLOWED_HOSTS` refuses a `Host` that is not this instance's, which is
what stops DNS rebinding. The second is opt-in, since it needs the names you
use; the log warns on every start while login is off and it is unset.

**Demo mode needs no login, and is read-only.** Every request that could change
stored state is refused, for every route at once rather than route by route. A
way for an anonymous visitor to change what a demo shows *is* in scope.

**Plain HTTP exposes credentials.** CveDeck does not terminate TLS itself. Over
HTTP, the password, the session cookie and scan credentials are readable on the
network; put a TLS reverse proxy in front anywhere beyond a trusted network.

**Failed-login throttling is in memory.** It resets on restart and is per
process, which fits the single-worker deployment. It counts per address and
username, and per address alone with a looser limit, so an attacker with many
addresses can still spread attempts across them; the 12-character minimum is
what bounds that. Behind a proxy that uvicorn does not trust, every client
shares the proxy's address, and one person's failures slow everyone.

**The first connection to a host trusts its SSH key.** CveDeck pins each host's
key the first time a scan or connection test to it succeeds, and refuses the
host, before sending any credential, if it ever presents a different key. That
first connection is still trust on first use: something in the middle of it
gets pinned instead of the host. Compare the fingerprint shown on the machine's
page with `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` on the host, or set
`CVEDECK_SSH_HOST_KEY_POLICY=strict` so unpinned hosts are refused. An instance
upgraded from 0.7.3 or earlier has no pins, so its next scan of each host is a
first use.

**WinRM is not usable yet, and is not hardened.** Windows scans are refused in
this release, so no scan makes a WinRM connection. The connection test does not
make one either, though not by design: it builds its session with equal read
and operation timeouts, which pywinrm 0.5 rejects before any network traffic,
so every Windows connection test fails and no password is sent. The collector
behind future Windows scans also switches certificate validation off, so over
`https` it would not detect an interception. Both will be fixed together with
Windows matching, and until then `CVEDECK_WINRM_SCHEME` and
`CVEDECK_WINRM_PORT` have nothing to apply to. When they do, set them to
`https` and `5986` outside a lab: on the default `http` transport the NTLM
exchange crosses the network unencrypted.

**The Ubuntu kernel feed names your Ubuntu releases to Canonical.** Since
0.10.0 an Ubuntu host's running kernel is checked against Canonical's OVAL CVE
feed, downloaded once a day from `security-metadata.canonical.com` for each
Ubuntu release the fleet runs. Nothing about a host is sent, but the file asked
for is per release (`com.ubuntu.jammy.cve.oval.xml.bz2`), so Canonical can see
that this address runs 22.04. `CVEDECK_UBUNTU_KERNEL_FEED=off` stops it; Ubuntu
kernels then say they were not checked. Canonical states the feed is intended
for third-party scanning tools; each installation downloads its own copy and
none is redistributed. Only the running kernel is checked on Ubuntu.

**The Oracle and Amazon kernel feeds name those releases too.** Since 0.15.0 an
Oracle Linux host's kernels are checked against Oracle's OVAL, fetched from
`linux.oracle.com` per release (`com.oracle.elsa-ol9.xml.bz2`), and an Amazon
Linux 2023 host's against its repository's advisories from
`cdn.amazonlinux.com` (`al2023`). Each reveals the release, nothing about a
host; neither publishes terms in writing, and each installation downloads its
own copy. `CVEDECK_ORACLE_KERNEL_FEED=off` and `CVEDECK_AMAZON_KERNEL_FEED=off`
stop them. Fedora and Arch kernels are checked against the kernel CNA's records
from `api.osv.dev`, which reveals nothing about the fleet
(`CVEDECK_UPSTREAM_KERNEL_FEED=off` stops it). Arch's `linux-zen` and
`linux-hardened`, and Amazon Linux 2, are still not checked, and say so. A
kernel with no findings there is not a clean kernel.

**Credentials are held in memory during a scan.** They arrive in the request
body, are wrapped in `SecretStr` so they are not logged or serialized, and are
never written to disk — but they are in process memory for the duration of the
scan, and in the request body in transit. Use TLS.

**The server-managed SSH key is a standing credential.** When
`CVEDECK_DEFAULT_SSH_KEY_PATH` is set, anyone who can reach the API can
trigger a scan using that key. Give it a dedicated, unprivileged, read-only
account on each target — not root.

**An anonymous caller can still make CveDeck read a request body, up to a
limit.** A request body is read before sign-in is checked, so the only bound
an unauthenticated caller meets is the body limit: 1 MiB on every route, and
16 MiB on the scan-batch and enrollment routes. A larger body is refused with
413 before the rest of it is read (since 0.18.1). The nginx example sets the
same 16 MiB as `client_max_body_size`; keep a proxy limit in front as well.

**Alerts leave the machine, by design.** With a destination configured,
CveDeck sends a webhook or ntfy message after scheduled scans and when CISA
lists a finding you already have as exploited. The destination, its token, the
signing secret and the detail level are set only in the environment; the
dashboard can switch alerts on or off and change the threshold, never redirect
them or make them say more. Destinations must resolve to your own network
unless `CVEDECK_NOTIFY_ALLOW_PUBLIC` is set, and CveDeck connects to the
address it checked. A summary names no host, CVE or package. Detailed messages
need a token and are never sent to ntfy.sh, a token is never sent over plain
http unless allowed, and webhook messages can be signed with HMAC-SHA256
(`CVEDECK_NOTIFY_SECRET`).

## Hardening checklist

- Bind to `127.0.0.1` (`BIND_ADDR=127.0.0.1` in the compose file) and front it
  with a TLS reverse proxy. See `deploy/nginx/cvedeck.conf.example`, which adds
  HSTS; CveDeck sends its own content policy and framing headers.
- Set `CVEDECK_ALLOWED_HOSTS` to the names you reach it by. Essential with login
  off.
- Use the hardened systemd unit in `deploy/systemd/`, or the compose file, which
  runs the container with `no-new-privileges` and every capability dropped but
  the six it needs. `PUID`/`PGID` of 0 is refused.
- Keep the server-managed SSH key readable by the service user alone (`0400`).
- Watch the `app.security` log lines: they record every scan, sweep and
  connection test with who asked, forgotten host keys, refused cross-site
  requests, unknown tokens and throttled sign-ins.
- After a suspected compromise, `cvedeck-admin reset-password` ends every session
  and revokes every API token.
- Give the scanner a dedicated read-only account on each target host.
- Keep the database volume off shared storage — the container now writes it
  readable by its own user and group only, but it holds your fleet's
  full software inventory, which is a useful document for an attacker.
- Keep the image current. Watch releases for security fixes, and verify each
  new one with `gh attestation verify` (see DEPLOYMENT.md, "Verifying the
  image"); pin it by digest if you want exactly what you verified.

## Supported versions

Pre-1.0, only the latest release receives security fixes. Once 1.0 ships, this
will become a proper support window.
