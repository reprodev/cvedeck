# Frontend invariants

The dashboard in `frontend/`: routing, the design system, accessibility and data presentation.
These rules are binding. [AGENTS.md](../../AGENTS.md) §3 indexes every one of
them; read the section before changing the code it names, and update it in the
same change when a rule changes.

## Frontend

### Routing is hash-based

Routing is hash-based, and must stay that way. `src/lib/useUrlState.ts` puts
navigation in the fragment (`#/machines/web-01`), never in the path. The dashboard is
served by FastAPI's StaticFiles mount and typically sits behind whatever reverse proxy
the operator already runs; a path route would 404 on refresh unless every deployment
grows an SPA fallback, which is a support burden paid by users to buy a prettier URL.
A fragment never reaches the server. `parseHash` must also stay total: it falls back to
the fleet view for anything unrecognised, and guards `decodeURIComponent`, which throws
on a malformed escape -- a shared link is exactly the thing that arrives truncated.

### Never write a colour literal

**Never write a colour literal outside the palette blocks.** Not in CSS rules,
not in a JSX `style` prop. A hardcoded colour cannot be reached by the token
layer and therefore cannot be reached by the theme toggle, which is how light
mode was silently half-broken for five releases. v0.5.2 removed 138 of them
(102 in `index.css`, 36 in TSX inline styles), all Tailwind defaults. Black
box-shadows are the one exception. If a colour is needed, add a token.

### Colour is scarce in the data

**Colour is scarce in the DATA, not in the interface.** Three data tiers:
the amber `--critical`/`--high`/`--medium`/`--low` ramp for severity, and
`--exploit` red for confirmed exploitation only. The interface gets exactly
one accent (`--accent`, verdigris) which must never appear in the data and
must stay chromatically clear of both amber and red. Making the accent neutral
to "keep colour scarce" was an over-correction that left the primary action
grey on grey -- the rule governs meaning, not energy. `--exploit` must never be aliased to `--critical`: when
they shared red, nine red criticals and three red exploitation marks competed
and the eye found neither, which defeats the ranking the product is built on.

### Hostnames are stamped asset tags

Hostnames render as stamped asset tags (`.hostname-link`), and the tag's left
edge repeats the exploitation state so it survives without colour vision. Keep
the label motif on hostnames; the moment it spreads to buttons and chips it
stops being a signature and becomes a theme.

### Fonts are vendored

Fonts are vendored under `src/fonts/`, never fetched. A request to
fonts.googleapis.com silently never resolves on the isolated networks this
scanner runs on, and it reports the IP of a machine running a vulnerability
scanner to a third party. Both families are SIL OFL.

### Responsive rules are verified by measurement

**Responsive rules are verified by measurement, not by screenshot.** Windows
headless Chrome enforces a minimum window width, so `--window-size=390` renders
at roughly 600px and crops the image to 390 — which looks exactly like
horizontal overflow and once produced a confident, wrong bug report. Render
inside a 390px iframe, which gets a real layout viewport, and assert
`documentElement.scrollWidth === clientWidth`.

### Watch flex-basis in column layouts

**Watch flex-basis when a container switches to `flex-direction: column`.**
The basis applies to the main axis, so `flex: 1 1 280px` silently becomes a
280px *height* that then grows. That cost about 360px of dead space on the
fleet view before anyone noticed.

### Card reflow uses data-col names

Below 700px the fleet table re-flows into cards using `data-label` on each
`<td>`; column priority below that uses `data-col` names, never `nth-child`,
because the optional select column shifts every index.

### The theme is three-valued

The theme is three-valued: light, dark, or system. `useTheme` stamps `data-theme` on
`<html>` for an explicit choice and *removes* it for "system", which is what hands
control back to the media query. A two-state boolean would pin the theme on first click
and make "follow the OS" unreachable forever. Colours must be reachable from tokens for
this to work at all: a rule hardcoding a colour and a `prefers-color-scheme` block
patching it cannot be overridden by an attribute, which is how light mode was quietly
broken before v0.5.1.

### Display labels live in one place

Display labels live in `src/lib/labels.ts`, once. The drill-down used to carry private
copies of `severityLabel` and `remediationStatusLabel`, and the two remediation
implementations disagreed ("In progress" vs "In Progress") with nothing importing the
shared one. Nobody saw the bug because the duplicate was dead -- which is the point: a
second implementation is a trap, not redundancy.

### Remediation tooling is chosen from the machine

Remediation tooling lives in `src/lib/remediation.ts` and is selected from the
MACHINE (platform + OS name), never by substring-matching a package identifier.
Unanchored matching caused real bugs: `includes("ol")` matches `tool`/`console`/
`golang`, `includes("arch")` matches `libarchive`/`noarch`. Ecosystem matching is
anchored to the prefix. An unknown distro emits a comment, never a guessed command.
Ubuntu-only advice (Ubuntu Pro / ESM / do-release-upgrade) is gated on `isUbuntu`.

### Clipboard access goes through useClipboard

Clipboard access goes through `src/lib/useClipboard.ts`, never `navigator.clipboard`
directly. That API is undefined on plain-http origins -- how a LAN deployment is
reached -- so a bare call silently no-ops. The hook falls back to `execCommand`,
reports failure through a toast, and announces success via `aria-live`.

### Fix availability comes from structured fields

Fix availability comes from the backend's `has_fix` / `fixed_version` fields, not
from searching `package_identifier` for the substring "fixed in". Prose is not an
API contract.

### API and frontend key mapping

API/frontend key mapping: the backend serializes snake_case (machine_id, cve_counts,
cvss_score, remediation_status, ...); the frontend uses camelCase. src/api/client.ts
owns the mapping. If you add a field, update the wire interface AND the mapping
function there. Do not push snake_case into src/types.ts. Build test fixtures with
`src/test-utils/factories.ts` so a new field does not break every fixture.

### Error surfacing

Error surfacing: `src/api/client.ts` must read the response body and report
FastAPI's `detail`; a bare status code tells the user nothing. Every request carries
a deadline. User-facing errors go through `ToastProvider`, not `alert()` or a
view-local banner. Display labels live in `src/lib/labels.ts` -- never render a raw
enum value like `connection_failure` in the UI.

### Frontend shared modules

Frontend shared modules: display labels in `src/lib/labels.ts`, remediation tooling
in `src/lib/remediation.ts`, clipboard in `src/lib/useClipboard.ts`, platform
inference in `src/lib/platform.ts`, sorting in `src/lib/useSort.ts`, control
a11y props in `src/lib/a11y.ts`, dialog a11y in `src/components/Modal.tsx`,
notifications in `src/components/Toast.tsx`, empty states in
`src/components/EmptyState.tsx`. Each replaced logic duplicated across views;
do not reintroduce a view-local copy. `inferPlatform` in particular had two
disagreeing implementations that classified the same host differently.

### Interactive elements are keyboard reachable

Interactive non-button elements (clickable rows, sortable headers) must use
`toggleButtonProps` / `clickableProps` from `src/lib/a11y.ts`: role, tabIndex,
AND both Enter and Space. An `onClick` on a bare `<div>` is unreachable by
keyboard and invisible to assistive technology. Prefer a real `<button>` where
the element is genuinely a control -- the triage cards and severity chips are
buttons with `aria-pressed`, which needs no helper and cannot drift from it.

### Empty states name the filter

Empty states must name the filter actually excluding rows and offer to clear it.
Guessing ("No machines match ''" when the platform filter was responsible) sends
users to the wrong control.

### Bulk scans need the server key

Bulk scans go through `POST /api/scans` with a multi-target array and no
credentials, relying on the server key. `GET /api/health` reports
`capabilities.server_ssh_key`; hide the controls when it is false rather than
offering a button that must fail.

### Build script and drill-down accessibility contracts

Frontend Build, Master-Detail & Accessibility Invariants:
- In `frontend/package.json`, keep `"build": "tsc --noEmit && vite build"`. Do NOT use `tsc -b` as the project does not use TypeScript composite project references.
- In `MachineDrillDownView.tsx`, preserve accessibility labels & headings:
  - `<h2 className="view-title">CVE Findings for {hostname ?? machineId}</h2>`
  - `<label htmlFor="drilldown-severity-filter">Filter by severity</label>`
  - `<input aria-label="Search CVE findings" />`
  - `aria-label="Back to machines"`
  - `remediation-status-${cveId}`, `remediation-note-${cveId}`, `Save remediation for ${cveId}`
- Keep client-side pagination (15 / 25 / 50 / 100 items per page) in Master list and Package views to avoid DOM rendering lags.

### Scan form field alignment

Scan Form field alignment: `.scan-form-grid` uses `align-items: start` and labels
must maintain uniform single-line height across all columns. Dynamic badges (such as
the platform auto-detection indicator) render underneath the form control as a helper
hint rather than inline with the `<label>` so input fields remain aligned across rows.

### Workspaces and navigation

Top-Level Workspaces & Navigation Structure:
- Top navigation bar provides 4 dedicated workspaces (`📊 Fleet Overview`, `🚀 New Scan`, `🔍 Network Discovery`, `🕘 Scan history`). Scan history (`#/jobs`, since 0.14.0) lists every kept scan job; a row opens in place to its hosts (Req 19.10).
- Scanning is isolated into its own dedicated view rather than pinned permanently on top of the fleet list.
- Fleet Overview leads with 4 triage cards (`Actively exploited`, `Critical findings`, `High findings`, `Needs attention`), each a real `<button>` with `aria-pressed`. Every card counts HOSTS and states its unit; findings totals live in a separate strip below that doubles as the severity filter. Keeping those two units visually distinct is the point -- an earlier layout stacked two five-card rows of identical weight where one counted hosts and the other findings.
- `Needs attention` groups stale, never-scanned and failed hosts. Separately they were separately ignorable; together they answer "whose data can I not trust right now".
- Navigation is URL-backed (`#/fleet`, `#/scan`, `#/discovery`, `#/jobs`, `#/machines/<id>`), so screens are linkable and browser back works. See [Routing is hash-based](#routing-is-hash-based).
- Quick-scan triggers (`⚡ Scan`) from Fleet or Discovery pre-fill `ScanFormView` and seamlessly switch to the `"scan"` workspace.
- Drill-down sub-tabs (`🚀 Ready to Fix`, `⏳ Pending Vendor Patch`, `📋 All Findings`, `📦 By Package`, `🌳 Dependency Map`) maintain keyboard navigable tab semantics and preserve all accessibility contracts.
- The drill-down header is a single `host-summary` strip -- exploitation state, severity chips, remediation progress -- sharing `.sev-chip` with the fleet view so the two screens read as one product. It replaced five KPI cards and a full-width progress card that cost ~250px and duplicated counts the sub-tabs already carry.

### Server timestamps are UTC with no offset

**Server timestamps are UTC with no offset** (SQLite drops it). Read them through `parseServerTime` in `src/lib/labels.ts`, never a bare `Date.parse` / `new Date(iso)`, which reads them as the browser's local time -- every age in the dashboard was off by the viewer's UTC offset until 0.14.0 (Req 19.11). `labels.test.ts` sets `TZ` away from UTC so the test bites on a UTC CI runner too.

### Exports are neutralised and complete

**Exports are neutralised and complete** (Req 8.9, 8.10). `escapeCsvCell`
prefixes a cell a spreadsheet would evaluate, and the exports carry the
exploitation signals plus, for the fleet, when each host was scanned and
whether its counts are complete. A new export column that can be unknown must
say so in words; a spreadsheet has no tooltip.

## Conventions

- Use the tokens in `index.css`. Type, spacing, radius, shadow and scrim all have
  scales; a literal in a rule is how the stylesheet drifted to 25 font sizes and
  20 bypassed radii the first time. If a value does not exist, add a step and say
  why rather than writing the number inline.
- Colours are `light-dark()` pairs defined once in `:root`. Do not reintroduce a
  parallel palette block per theme -- there were two identical ones, and every
  light-theme change had to be made twice.
- Icons are decorative and `aria-hidden`; the adjacent text is the accessible
  name. Do not put an icon in a label that tests or screen readers depend on.
