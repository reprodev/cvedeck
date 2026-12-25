# Design Document

## Overview

The CveDeck is an agentless vulnerability management system. A central Python/FastAPI server remotely scans Windows and Linux hosts (SSH via `paramiko` for Linux, WinRM via `pywinrm` for Windows), collects OS and installed-software inventory, and matches that inventory against public vulnerability data (NVD for OS-level CVEs and CVSS scoring, OSV.dev for package-level advisories). Findings, inventory, and manually maintained remediation records are stored in a local database and synchronized to an online database. A React/TypeScript dashboard presents machines, severity-grouped counts, severity filters, and per-machine drill-down views. An outward-facing JSON API exposes the same data to external consumers.

All operations in this version are manually initiated. The data model is deliberately structured so a future dependency/application-path visualization can be added without restructuring stored data: every CVE finding can carry a package identifier and a dependency-path association that persists locally and survives synchronization.

### Design Goals

- Agentless, read-only collection from targets (no software installed on targets).
- Fault isolation: one target's connection/auth failure never aborts the batch.
- Graceful degradation when a public data source is unreachable.
- Durable synchronization: local is the source of truth; online converges eventually.
- Forward-compatible schema: package identifiers and dependency-path associations are first-class from day one.

### Technology Stack

| Layer | Choice | Rationale |
|-------|--------|-----------|
| Backend API | Python 3.11+, FastAPI, Pydantic | Async I/O for concurrent scans; Pydantic gives structured JSON responses (Req 6.5). |
| Linux collection | `paramiko` (SSH) | Agentless remote command execution. |
| Windows collection | `pywinrm` (WinRM/PowerShell remoting) | Agentless remote command execution. |
| Persistence | SQLAlchemy ORM over a relational DB (local + online) | Identical schema on both sides simplifies sync (Req 5.5). |
| Vulnerability data | NVD REST API, OSV.dev API | OS-level CVE/CVSS and package-level advisories. |
| Frontend | React + TypeScript | Dashboard, filters, drill-down. |

## Architecture

```
                         ┌─────────────────────────────────────────────┐
                         │              Central Server                  │
                         │                                              │
 External Consumers ───► │  Backend_API (FastAPI)                       │
                         │     │                                        │
                         │     ▼                                        │
 Web_Dashboard  ───────► │  Service Layer                               │
 (React/TS)              │     ├── ScanService ── Scanner_Engine        │
                         │     │        ├── LinuxCollector (paramiko) ──┼──► Linux Target_Machine (SSH)
                         │     │        └── WindowsCollector (pywinrm) ─┼──► Windows Target_Machine (WinRM)
                         │     │        └── Matcher ── NvdClient ────────┼──► NVD
                         │     │                    └─ OsvClient ────────┼──► OSV.dev
                         │     ├── RemediationService                    │
                         │     └── SyncService ─────────────────────────┼──► Online_Database
                         │              │                               │
                         │              ▼                               │
                         │        Local_Database (SQLAlchemy)           │
                         └─────────────────────────────────────────────┘
```

### Component Responsibilities

- **Scanner_Engine** orchestrates a scan across a batch of targets. It delegates collection to the platform-specific collector, delegates matching to the Matcher, records per-target status, and persists results. It isolates faults per target so the batch continues (Req 1.4, 1.5).
- **Collectors** (`LinuxCollector`, `WindowsCollector`) issue read-only inventory commands over SSH/WinRM and normalize the results into an `Inventory` structure. They install nothing on the target (Req 1.3).
- **Matcher** takes an `Inventory` plus data-source clients and produces `Finding` records. OS inventory → NVD; software inventory → OSV. It derives severity from CVSS and records data-source-unavailable status when a source is unreachable (Req 2).
- **Persistence layer** stores inventory, findings, and remediation records in the Local_Database and exposes read queries for the dashboard and API (Req 5.1).
- **RemediationService** creates and updates manually maintained remediation records (Req 4).
- **SyncService** propagates local writes to the Online_Database, marks unsynced items pending on failure, and reconciles pending items when connectivity returns (Req 5.2–5.4, 7.3).
- **Backend_API** exposes machines, per-machine CVEs, severity filtering, and structured JSON responses (Req 6).
- **Web_Dashboard** renders the machine list with severity-grouped counts, severity filters, and drill-down with remediation status (Req 3, 4.4).

### Scan Flow

1. Administrator initiates a scan for a set of targets (manual trigger).
2. For each target, the engine selects a collector by platform and attempts to connect.
   - Connection failure → record `CONNECTION_FAILURE`, continue to next target (Req 1.4).
   - Auth failure → record `AUTH_FAILURE`, continue (Req 1.5).
3. On success, collect inventory (read-only) and persist it (Req 1.6).
4. Match inventory against NVD (OS) and OSV (software). Unreachable source → record `DATA_SOURCE_UNAVAILABLE` and continue with the reachable source (Req 2.5).
5. Persist findings; enqueue writes for synchronization.
6. SyncService propagates to the Online_Database; on failure, items stay `PENDING_SYNC` (Req 5.3).

## Components and Interfaces

Interfaces below use Python type hints (backend) and TypeScript (frontend).

### Enumerations

```python
class Platform(str, Enum):
    LINUX = "linux"
    WINDOWS = "windows"

class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"

class ScanStatus(str, Enum):
    SUCCESS = "success"
    CONNECTION_FAILURE = "connection_failure"
    AUTH_FAILURE = "auth_failure"

class SourceStatus(str, Enum):
    OK = "ok"
    DATA_SOURCE_UNAVAILABLE = "data_source_unavailable"

class SyncStatus(str, Enum):
    SYNCED = "synced"
    PENDING_SYNC = "pending_sync"

class RemediationStatus(str, Enum):
    OPEN = "open"
    IN_PROGRESS = "in_progress"
    REMEDIATED = "remediated"
    ACCEPTED_RISK = "accepted_risk"
```

### Collector Interface

```python
class InventoryCollector(Protocol):
    def collect(self, target: TargetMachine, credentials: Credentials) -> Inventory:
        """Connect read-only and return normalized inventory.
        Raises ConnectionError on unreachable host, AuthError on auth failure."""
```

`LinuxCollector` runs read-only commands (e.g. OS release files, package manager query) over `paramiko`. `WindowsCollector` runs read-only PowerShell (e.g. OS build, installed products) over `pywinrm`. Neither writes to the target.

### Scanner Engine

```python
class ScannerEngine:
    def scan(self, targets: list[TargetMachine]) -> ScanResult:
        """Scan each target independently. A per-target failure is recorded
        as a ScanStatus and never aborts the remaining targets."""

    def _scan_one(self, target: TargetMachine) -> MachineScan:
        """Connect, collect, match, persist. Returns the per-target outcome
        including status and findings."""
```

### Matcher and Data-Source Clients

```python
class NvdClient(Protocol):
    def match_os(self, os_info: OsInfo) -> list[RawCve]: ...

class OsvClient(Protocol):
    def match_packages(self, packages: list[Package]) -> list[RawAdvisory]: ...

class Matcher:
    def match(self, inventory: Inventory,
              nvd: NvdClient | None, osv: OsvClient | None
              ) -> MatchResult:
        """Produce findings from reachable sources. A None (unreachable)
        client yields DATA_SOURCE_UNAVAILABLE and is skipped."""

def derive_severity(cvss_score: float) -> Severity:
    """Total function mapping a CVSS base score to a Severity band."""
```

Severity bands (CVSS v3.x):

| CVSS score | Severity |
|------------|----------|
| 9.0 – 10.0 | Critical |
| 7.0 – 8.9  | High     |
| 4.0 – 6.9  | Medium   |
| 0.0 – 3.9  | Low      |

### Remediation Service

```python
class RemediationService:
    def add(self, machine_id: str, cve_id: str,
            status: RemediationStatus, note: str) -> RemediationRecord: ...
    def update(self, record_id: str,
               status: RemediationStatus, note: str) -> RemediationRecord: ...
```

Remediation is only ever invoked through these explicit administrator-initiated calls; there is no scheduler or automated trigger (Req 4.5).

### Sync Service

```python
class SyncService:
    def enqueue(self, entity: SyncableEntity) -> None:
        """Mark an entity PENDING_SYNC in the local store."""

    def sync(self) -> SyncReport:
        """Propagate all PENDING_SYNC entities to the online database.
        On online-unreachable, entities remain PENDING_SYNC.
        On success, entities become SYNCED and online converges to local."""
```

### Backend API

| Method | Path | Description | Requirement |
|--------|------|-------------|-------------|
| GET | `/api/machines` | List scanned machines with severity-grouped CVE counts | 6.1, 3.2 |
| GET | `/api/machines/{machine_id}` | Machine detail; 404 if unknown | 6.4 |
| GET | `/api/machines/{machine_id}/cves?severity=` | CVEs for a machine, optional severity filter | 6.2, 6.3 |
| GET | `/api/cves?severity=&limit=&offset=` | CVEs across the fleet, one page at a time; `X-Total-Count` carries the match count | 3.3, 6.3 |
| POST | `/api/machines/{machine_id}/cves/{cve_id}/remediation` | Add remediation record | 4.1 |
| PUT | `/api/remediation/{record_id}` | Update remediation record | 4.3 |
| POST | `/api/scans` | Manually initiate a scan | 1.1, 1.2 |
| POST | `/api/scans/test-connection` | Pre-flight connectivity & credential validation | 1.1, 9.1 |
| GET | `/api/host-keys` | Every pinned SSH host key, with the machine at its address | 17.10, 17.11 |
| DELETE | `/api/host-keys/{hostname}?port=` | Forget a pinned SSH host key | 17.7 |
| GET | `/api/machines/{machine_id}/scans?limit=` | A machine's scan runs, newest first | 18.1, 18.6 |
| GET | `/api/machines/{machine_id}/scans/{run_id}/changes` | A run's new and resolved findings | 18.2, 18.6 |
| POST | `/api/discovery/sweep` | Zero-touch ICMP/TCP/banner network asset sweep | 8.1, 8.2 |
| POST | `/api/discovery/enroll` | Enroll discovered network hosts into fleet roster | 8.4 |
| GET | `/api/feeds` | Threat-intel feed health: age, record count, last error | 10.1, 13.4 |
| POST | `/api/feeds/refresh` | Refresh the intel feeds now | 13.4 |
| POST | `/api/sync` | Push pending local rows to the Online_Database | 5.2, 5.3 |
| GET | `/api/auth/state` | Whether setup is needed, login required, or a session is live | 16.1 |
| POST | `/api/auth/setup` | Create the single account from the setup code | 16.1, 16.2 |
| POST | `/api/auth/login` | Sign in and set the session cookie | 16.3 |
| POST | `/api/auth/logout` | End the session | 16.3 |
| PUT | `/api/auth/password` | Change the account password | 16.6 |
| GET | `/api/auth/tokens` | List API tokens (never their secrets) | 16.7 |
| POST | `/api/auth/tokens` | Create an API token; the secret is shown once | 16.7 |
| DELETE | `/api/auth/tokens/{token_id}` | Revoke an API token | 16.7 |
| GET | `/api/health` | Liveness probe for container orchestrators and reverse proxies | operational |

Only `/api/cves` is paged. The others answer for one machine, one fleet roster
or one account, which are bounded by how many hosts a person enrolled; the
fleet-wide finding list is the one whose size is a multiple of both. Adding a
cap to a route the dashboard reads would silently truncate a view, which is the
failure this project spends most of its effort avoiding.

All responses are Pydantic models serialized to JSON (Req 6.5). Unknown machine ids return HTTP 404 (Req 6.4).

`/api/health` is operational rather than requirement-derived: it exists so a
deployment can be health-checked, and carries no domain data. `POST /api/sync`
returns HTTP 503 when the deployment has configured no Online_Database, so an
unconfigured optional feature reports itself as unavailable rather than as a
server error.

Example response models:

```python
class SeverityCounts(BaseModel):
    critical: int
    high: int
    medium: int
    low: int

class MachineSummary(BaseModel):
    machine_id: str
    hostname: str
    platform: Platform
    last_scan_status: ScanStatus
    cve_counts: SeverityCounts

class CveFindingOut(BaseModel):
    cve_id: str
    severity: Severity
    cvss_score: float
    package_identifier: str | None      # present for OSV-sourced findings
    remediation_status: RemediationStatus | None
    remediation_record_id: str | None   # lets a client PUT an update (Req 4.3)
    remediation_note: str | None        # free-text detail (Req 4.2)
```

The three `remediation_*` fields are all `None` until a remediation record
exists for that CVE on that machine. `remediation_record_id` is what makes
`PUT /api/remediation/{record_id}` reachable from a read: without it a client
could only ever add records, never update the one it just created.

### Frontend Interfaces

```typescript
interface MachineSummary {
  machineId: string;
  hostname: string;
  platform: "linux" | "windows";
  lastScanStatus: string;
  cveCounts: { critical: number; high: number; medium: number; low: number };
}

interface CveFinding {
  cveId: string;
  severity: "critical" | "high" | "medium" | "low";
  cvssScore: number;
  packageIdentifier: string | null;
  remediationStatus: string | null;
  remediationRecordId: string | null;
  remediationNote: string | null;
}

interface ScanTargetInput {
  id: string;                 // the hostname, so a re-scan updates one machine
  hostname: string;
  platform: "linux" | "windows";
  username: string;
  password: string;           // held for the request only, never stored
}

interface ScanOutcome {
  machineId: string;
  status: string;             // success | connection_failure | auth_failure
  findingCount: number;
}

// Pure client-side helpers (unit/property tested)
function filterBySeverity(findings: CveFinding[], severity: Severity): CveFinding[];
function groupCountsBySeverity(findings: CveFinding[]): SeverityCounts;
```

Views: `ScanFormView` (target + credentials, initiating a scan and reporting its per-target outcome), `MachineListView` (list + severity-grouped counts + severity filter), `MachineDrillDownView` (per-CVE id, severity, CVSS score, current remediation status, and the controls to add or update a remediation record).

A scan is the only way a machine enters the system: `POST /api/scans` registers each target before scanning it, and there is no separate create-machine endpoint. The scan form therefore doubles as the machine-registration surface, and uses the hostname as the machine id so re-scanning a host updates its existing row.

## Data Models

The schema is identical on the Local_Database and Online_Database so synchronization is a direct row propagation (Req 5.5). Every syncable row carries a `sync_status`.

```python
class TargetMachine(Base):
    id: str                     # primary key
    hostname: str
    platform: Platform
    last_scan_status: ScanStatus
    last_scanned_at: datetime | None
    sync_status: SyncStatus

class Inventory(Base):
    id: str
    machine_id: str             # FK -> TargetMachine
    os_name: str
    os_version: str
    collected_at: datetime
    sync_status: SyncStatus

class Package(Base):
    id: str
    inventory_id: str           # FK -> Inventory
    name: str
    version: str
    ecosystem: str | None       # e.g. PyPI, npm, deb (for OSV matching)

class CveFinding(Base):
    id: str
    machine_id: str             # FK -> TargetMachine  (CVE ↔ machine association)
    cve_id: str
    cvss_score: float
    severity: Severity
    source: str                 # "nvd" | "osv"
    package_identifier: str | None   # set for OSV/package-level findings (Req 7.1)
    dependency_path_id: str | None   # FK -> DependencyPath (Req 5.5, 7.2)
    sync_status: SyncStatus

class DependencyPath(Base):
    """Future dependency/application-path visualization anchor.
    Present in the schema now so the association survives sync (Req 7.2, 7.3)."""
    id: str
    machine_id: str
    package_identifier: str | None
    path_expression: str | None      # e.g. app -> libA -> libB
    parent_path_id: str | None       # self-reference for dependency chains
    sync_status: SyncStatus

class RemediationRecord(Base):
    id: str
    machine_id: str             # FK -> TargetMachine
    cve_id: str
    status: RemediationStatus
    note: str
    updated_at: datetime
    sync_status: SyncStatus
```

The `CveFinding.dependency_path_id` → `DependencyPath` relationship, plus `DependencyPath.parent_path_id` self-reference, lets a CVE be linked to a chain of dependencies and application paths. This is stored now and is inert until the future visualization consumes it; no restructuring is required to add that feature (Req 7).

## Error Handling

| Condition | Handling | Requirement |
|-----------|----------|-------------|
| Target unreachable | Record `CONNECTION_FAILURE` for that target, continue batch | 1.4 |
| Target auth fails | Record `AUTH_FAILURE` for that target, continue batch | 1.5 |
| Target authenticates but no package inventory can be read | Record `INVENTORY_UNAVAILABLE` with the reason, save nothing, resolve nothing, continue batch | 1.7 |
| Target presents a key other than its pinned SSH host key | Refuse before authenticating, record `HOST_KEY_MISMATCH`, continue batch | 17.3 |
| Target has no pinned key under the `strict` policy | Refuse before authenticating, record `HOST_KEY_UNKNOWN`, continue batch | 17.5 |
| NVD or OSV unreachable | Record `DATA_SOURCE_UNAVAILABLE`, complete matching against the reachable source | 2.5 |
| Online DB unreachable during sync | Retain data locally, mark `PENDING_SYNC` | 5.3 |
| Online DB reachable after outage | Propagate all pending items on next sync; online converges | 5.4 |
| API request for unknown machine | HTTP 404 not-found | 6.4 |
| Malformed API request | HTTP 422 (Pydantic validation) | 6.5 |

Per-target scanning runs in isolation (try/except around `_scan_one`) so a raised `ConnectionError`/`AuthError` is captured as a status rather than propagating and aborting the batch.

## Testing Strategy

A dual approach is used. Property-based tests (minimum 100 iterations each, tagged with the feature name and property number) verify universal behavior of the pure/logic layers using mocked collectors, data-source clients, and an in-memory online store. Example-based and integration tests cover UI rendering, API contracts, error cases, and the SSH/WinRM I/O layers (which are not amenable to property testing).

- **Integration**: Linux SSH collection (1.1), Windows WinRM collection (1.2), read-only command review (1.3), API machine-list read (6.1), 404 for unknown machine (6.4), JSON schema validation (6.5).
- **Example**: dashboard list rendering (3.1), drill-down rendering and remediation status display (3.4, 4.4), remediation field capture (4.2).
- **Smoke**: absence of automated remediation triggers (4.5).
- **Property**: the properties below.

## Correctness Properties

*A property is a characteristic or behavior that should hold true across all valid executions of a system-essentially, a formal statement about what the system should do. Properties serve as the bridge between human-readable specifications and machine-verifiable correctness guarantees.*

### Property 1: Per-target fault isolation

*For any* batch of target machines where each target is assigned a random outcome (reachable, unreachable, or auth-failure), scanning the batch SHALL record `CONNECTION_FAILURE` for every unreachable target, `AUTH_FAILURE` for every auth-failing target, and SHALL still produce a completed scan result for every reachable target.

**Validates: Requirements 1.4, 1.5**

### Property 2: Inventory persistence round-trip

*For any* collected inventory for a machine, persisting it to the Local_Database and then reading it back SHALL yield an inventory equivalent to the one persisted.

**Validates: Requirements 1.6, 5.1**

### Property 3: Matching correctness and finding completeness

*For any* inventory and in-memory NVD/OSV fixtures, the Matcher SHALL produce exactly the findings whose applicability criteria the inventory satisfies, and every produced finding SHALL carry a CVE identifier, a CVSS score, and the affected machine reference; additionally every OSV-sourced (package-level) finding SHALL carry a package identifier.

**Validates: Requirements 2.1, 2.2, 2.3, 7.1**

### Property 4: Severity derivation is total and correct

*For any* CVSS score in the range 0.0 to 10.0, `derive_severity` SHALL return exactly one Severity level matching the documented CVSS band boundaries (0.0–3.9 Low, 4.0–6.9 Medium, 7.0–8.9 High, 9.0–10.0 Critical).

`derive_severity`'s domain is scores only. Unscored lies outside it — it is the absence of a score rather than a region of the range — so it is resolved by `resolve_severity`, not produced here. See Property 15.

**Validates: Requirements 2.4**

### Property 5: Graceful degradation on unavailable data sources

*For any* combination of NVD and OSV availability, matching SHALL record `DATA_SOURCE_UNAVAILABLE` for each unreachable source while still producing findings from every reachable source.

**Validates: Requirements 2.5**

### Property 6: Severity-grouped counts are accurate

*For any* set of findings for a machine, the severity-grouped counts SHALL equal the actual tally of findings per severity level, and the sum of the five counts SHALL equal the total number of findings. A finding falls in exactly one band, Unscored included, so no finding is omitted from the tally or counted twice.

**Validates: Requirements 3.2**

### Property 7: Severity filtering is sound and complete

*For any* set of findings and any selected Severity_Level, filtering (whether applied in the dashboard or via the API) SHALL return every finding with that severity and no finding with any other severity.

**Validates: Requirements 3.3, 6.3**

### Property 8: Finding rendering and serialization completeness

*For any* finding presented in the drill-down view or serialized in an API response, the output SHALL include the CVE identifier, the Severity_Level, and the CVSS_Score — the score being an explicit null exactly when the Severity_Level is Unscored, and a number otherwise. The key is always present, so a client is never left to read an absent score as a zero.

**Validates: Requirements 3.5, 6.2, 10.11**

### Property 9: Remediation persistence reflects last write

*For any* remediation record and any subsequent update to it, reading the record back from the Local_Database SHALL reflect the most recently written status and note.

**Validates: Requirements 4.1, 4.3**

### Property 10: Durable synchronization convergence with field preservation

*For any* set of local writes, if the Online_Database is unreachable then those items SHALL remain in the Local_Database marked `PENDING_SYNC`; and once the Online_Database becomes reachable and synchronization runs, the Online_Database SHALL converge to the Local_Database with no items left pending, preserving each finding's package identifier and dependency-path association.

**Validates: Requirements 5.2, 5.3, 5.4, 7.3**

### Property 11: Dependency-path association round-trip

*For any* CVE finding that carries a dependency-path association, persisting and reading it back SHALL preserve the association linking the CVE to its software dependencies and application path on the target machine.

**Validates: Requirements 5.5, 7.2**

### Property 12: Every API route outside the public allowlist refuses an anonymous caller

*For any* route the application serves under `/api`, other than the health check and the auth state, setup, sign-in and sign-out routes, a request carrying neither a current session nor a current API token SHALL be refused with HTTP 401 while login is required. The route set is discovered from the application itself, so a route added later is covered without being listed.

**Validates: Requirements 16.1**

### Property 13: A scan's diff is exact, and a partial scan resolves nothing

*For any* findings recorded for a machine and any findings from its next successful scan, the new findings SHALL be exactly those whose CVE and package name were not recorded before, and the resolved findings exactly those recorded before and not found now; a finding found in both SHALL keep its first-seen time. When the scan is partial, no finding SHALL be resolved and every previously recorded finding SHALL remain.

**Validates: Requirements 18.2, 18.3, 18.5**

### Property 14: An exported cell survives the round trip and never becomes a formula

*For any* cell value, parsing the generated CSV back SHALL yield that value, or that value behind a single leading apostrophe where a spreadsheet would otherwise have evaluated it; and no parsed cell other than a number SHALL begin with a character a spreadsheet evaluates. The round trip is half the property on purpose: neutralising a cell by mangling what it says would satisfy the safety half alone, and an export that silently alters a remediation note is a different bug rather than a fix.

**Validates: Requirements 8.8, 8.9**


---


### Property 15: A finding's score is measured or absent, never substituted

*For any* advisory payload, the parser SHALL return a CVSS_Score only when the payload carries one that parses under its own version's specification; the resulting finding's Severity_Level SHALL equal the payload's qualitative band when it publishes one, SHALL be derived from the score when it publishes a score and no band, and SHALL be Unscored exactly when it publishes neither.

This is the enrichment invariant applied to the field the entire triage ranking is built on. Before 0.8.6 an advisory with no severity data was given a CVSS_Score of 5.0, and a qualitative "HIGH" was given 8.0 — figures no feed published, indistinguishable afterwards from measured ones.

**Validates: Requirements 2.6, 2.7**

### Property 16: A dependency list names only packages the manager named

*For any* dependency field a supported package manager emits, the parsed result SHALL be exactly the set of package names that field named, and SHALL contain no file path, shared-object name, capability namespace, rpm internal, architecture qualifier or version constraint. Nothing is added that the field did not name, and no name the field did name as a package is dropped.

This is the impact-assessment counterpart of Property 15. Before 0.8.7 the parser was correct only for dpkg: rpm hosts carried dependencies named `rpmlib`, `config` and `/usr/bin/sh`, and kept space-separated constraints such as `glibc >= 2.38` that could never match an installed package; Alpine hosts would have carried three fictional packages named `so`, `cmd` and `pc` that nearly everything depends on. Since `_blast_radius` counts how many installed packages depend on a package, a name that resolves to nothing under-counts, and a name everything requires over-counts.

**Validates: Requirements 1.9, 10.13**

### Property 17: A CVE is one finding per source package, found under any name

*For any* host inventory and any set of advisories, each advisory published under a package's source name, under any of its binary names, or under several of them, SHALL be reported exactly once per source package, against one installed binary of that source -- the binary named like the source when installed, otherwise the first by name. No advisory published under a name the host has installed, as a binary or as a source, is lost.

Before 0.8.15 only binary names were asked about, and the distributions publish under different names: Debian, Ubuntu, Alpine, Rocky and SUSE under the source, AlmaLinux sometimes under the binary. Asking under one kind alone loses the other's advisories; asking under both without collapsing them would report glibc's CVEs once for every binary glibc ships as.

**Validates: Requirements 1.12, 2.8**

### Property 18: Collapsing duplicate advisories ignores their order

*For any* set of advisories for the same CVEs and packages, in any order, deduplication SHALL produce the same findings; each finding SHALL carry a fixed version if any of its records names one, and the most severe rating any of its records gives.

Advisories arrive from a pool of worker threads in whatever order they finish. Before 0.10.4 a record with a fix was preferred, but a later record with a higher score and no fix replaced it, so a host's fixable findings varied between scans of unchanged data -- four to eight openssh fixes on one Ubuntu host, caught by comparing two end-to-end scans field by field.

**Validates: Requirements 2.10**

### Property 19: A scheduled slot runs at most once and is not missed

*For any* daily time and any sequence of moments at which the schedule is checked, the schedule SHALL run each daily slot at most once; SHALL run every slot after it was armed for which some check falls between that slot and the next; and SHALL NOT run a slot at or before the moment it was armed or last ran.

Only the most recent slot is ever considered, so a slot the process slept through entirely is replaced by a newer one rather than run late.

**Validates: Requirements 20.1, 20.4**

### Property 20: The fix shown is the earliest the distribution orders first

*For any* set of records for one CVE and package from ecosystems that share a version ordering (dpkg for Debian and Ubuntu, rpm for the RPM families), each naming a fixed version, in any order, deduplication SHALL keep a record whose fixed version is newer than the installed version whenever any record's is, and among those -- or among all, when none is -- one whose fixed version no other record's precedes under that ordering; and SHALL keep the same record whatever the arrival order.

Until 0.17.1 the earliest fix was chosen regardless of the installed version, so a record naming a fix the host already has could outrank one naming the fix it needs, and the finding would read as disputed (Property 24) when the evidence for a real fix was in hand.

From 0.10.4 to 0.12.0 the choice was stable but made by comparing identifiers as text, which picks `1.10-1.el9` over `1.9-1.el9`. The fixed version is display only -- remediation commands upgrade the package -- but the earliest is the one an operator can check an installed version against.

**Validates: Requirements 2.10, 2.11**

### Property 21: A kernel's own stable series decides

*For any* set of upstream ranges for one CVE and any kernel version, IF the kernel's stable series (major.minor) lists a fix THEN the kernel SHALL be reported affected exactly when its version precedes that fix; and any fix offered from elsewhere SHALL belong to a newer series than the kernel's.

The kernel CNA's ranges overlap across series: "introduced 6.13, fixed 6.19.6" also spans 6.18.x, which has its own fix at 6.18.16. Evaluated as written, a current 6.18 kernel carried 589 CVEs instead of 126 (measured 2026-10-31).

**Validates: Requirements 12.12**

### Property 22: Narrowing the scan history never hides a match

*For any* list of scan jobs and any host, outcome and requester filter, the history SHALL show exactly the jobs that match every filter, in their original order, where a job matches an outcome when any one of its hosts had it; and with no filter set it SHALL show every job.

A job is several outcomes at once -- one host failed, another came back partial -- so classifying it by its worst host would make a filter for partial scans skip the very jobs most worth reading.

**Validates: Requirements 19.12**

### Property 23: An alert is sent exactly when there is something to act on, and says no more than it may

*For any* scheduled job, any set of host outcomes and any notification settings, a message SHALL be produced exactly when the job ended finished or cancelled AND either some non-baseline new finding qualifies (KEV-listed, or at or above the threshold) or, with that option on, some host was not checked; its KEV count SHALL never include a finding whose KEV state is unknown; and a summary SHALL contain no hostname, CVE identifier, package name or CveDeck version, and no link unless the link is opted in.

The first half keeps the channel worth reading: a nightly "all clear" or a baseline's thousand findings teaches people to mute it. The second half is the enrichment invariant again -- an unchecked KEV answer must never read as a clean one -- and the privacy rule that makes a leaked summary say nothing about which machines are exposed.

**Validates: Requirements 21.2, 21.3, 21.4, 21.5, 21.6, 21.7, 21.16**

### Property 24: A fix the host already has never pages anyone

*For any* package identifier, the finding SHALL be disputed exactly when its fix note names a fix in the host's own release, its ecosystem has a version ordering, and that fix is not newer than the installed version under it -- and never when the ordering is missing or the comparison fails. *For any* scheduled job, `build_digest` SHALL never count a disputed new finding, and a job whose only new findings are disputed (with every host checked) SHALL produce no message.

In 0.17.0's upgrade check, OSV once reported 6,835 kernel CVEs against a Debian host, every one "fixed in" a version older than the one installed, 13 of them KEV-listed. The fix note was CveDeck's own evidence that the answer was wrong. The finding is kept -- a real advisory with an odd range must not vanish -- but it must not wake anyone.

**Validates: Requirements 2.12, 14.11, 21.18**

### Property 25: A finding newly listed as exploited is reported once, and only then

*For any* set of findings a feed refresh moved from not listed (or not checked) to listed in the KEV catalogue, and any alert settings, a message SHALL be produced exactly when the catalogue was usable before the refresh AND the newly-exploited alert is switched on AND at least one of those findings is not disputed; it SHALL count exactly the non-disputed ones and the distinct hosts carrying them; and a summary SHALL contain no hostname, CVE identifier, package name or CveDeck version.

"Once" holds by construction rather than by bookkeeping: the refresh writes the new state, so the next refresh sees no change. The baseline clause is the one that stops a fresh install, or a deployment whose feed has never downloaded, from paging for the whole fleet the first time the catalogue arrives.

**Validates: Requirements 21.19, 21.20, 21.22**

### Property 26: The EPSS cache is always one whole set

*For any* stored EPSS set, any new set, and any point at which writing the new set fails -- including a second refresh claiming a generation and publishing before or after the first -- the scores a reader sees SHALL be exactly the previous set or exactly a new set, never a mixture and never a partial set; the live generation SHALL never move backwards; and once two later refreshes have completed, only the live generation and the one live before it SHALL remain.

The rewrite is committed in parts so that a 414,000-row set no longer holds SQLite's single write lock for 9 s on a fast disk and 16 s on a slow one. Parts are only safe if no reader can see them, which is what the generation number is for: a refresh writes under a generation nobody reads, and one small commit makes it the one everybody reads.

**Validates: Requirements 13.12**

### Property 27: A key's passphrase problem is reported as one

*For any* key material that declares itself encrypted -- traditional PEM, PKCS#8 or OpenSSH -- and that no supported loader can read, with any passphrase or none, the error SHALL name the passphrase; and *for any* material that declares no encryption and cannot be read, the error SHALL name the supported key formats and SHALL NOT mention a passphrase.

The two halves pull against each other on purpose. Reading every failure as a passphrase problem would satisfy the first and tell someone with a truncated key to retype a passphrase they never set. Reading the libraries' messages, as 0.19.0 did, satisfied neither for the key format `ssh-keygen` writes by default.

**Validates: Requirements 11.3, 11.4**

## Addendum: design changes after the initial implementation

Covers Requirements 10-16 (see requirements.md addendum).

### Scan result reporting

`MatchResult` already carried `nvd_status` / `osv_status`; that status now
propagates to `MachineScan.unavailable_sources`, is persisted as
`target_machines.last_scan_sources_ok`, and is serialized on both
`MachineScanOut` and `MachineSummary`.

Only **configured** sources count as unavailable. NVD ships disabled by default
(`CVEDECK_NVD_ENABLED`), so counting its absence would mark every scan on a
deployment that never opted in as partial, and train operators to ignore the
warning -- which would destroy the value of the signal. Absent capability is a
documented limitation; an outage is a per-scan anomaly.

`ScannerEngine`'s `record_status` hook takes the whole `MachineScan` rather than
a bare `ScanStatus`, so it can persist the timestamp and source health together.

`ScanStatus.NEVER_SCANNED` is the state of an enrolled-but-unscanned machine.
Enrollment previously stamped `CONNECTION_FAILURE`, which rendered as a failure
for a connection nobody had attempted.

### Credential resolution

`app/api/credentials.py:resolve_credentials` is the single place a scan's
credentials are decided, used by both `POST /api/scans` and
`POST /api/scans/test-connection` so pre-flight and the real scan can never
disagree. Precedence: supplied password, supplied private key, then the
server-managed key (Linux only).

`Credentials` enforces exactly one secret. Accepting both would delegate the
choice to paramiko's argument precedence rather than to an explicit decision.

Keys are parsed by `parse_private_key` from an in-memory buffer, before an SSH
client is allocated, so a malformed key or wrong passphrase is reported as such
rather than surfacing later as a connection failure. Whether a key is encrypted
is read from the key itself -- a PEM `Proc-Type: 4,ENCRYPTED` header, a PKCS#8
`ENCRYPTED PRIVATE KEY`, or the cipher an OpenSSH key names -- and an encrypted
key no loader can read is a passphrase problem (Property 27). Until 0.19.1 this
was inferred from the libraries' error text, which named no password for any
OpenSSH-format key and, about once in 400 tries, for a PEM key whose wrong
passphrase happened to decrypt with valid padding.

### Collector

The Linux collector issues two commands rather than three: `/etc/os-release`,
the running kernel, and the reboot-required probe share one round trip, split on
a marker. Each SSH round trip pays full network latency.

The read-only invariant is enforced by a test treating any `>` other than
`2>/dev/null` as a write, so the probe captures output into a shell variable
instead of redirecting it. The guard is deliberately not loosened.

### Ecosystem resolution

OSV's `/querybatch` rejects an entire batch on one unrecognized ecosystem name,
and the client's error path falls back to per-item queries -- so an invalid name
silently disables batching rather than failing visibly. `_ALL_LINUX_ECOSYSTEMS`
therefore contains only names verified against the live API, and distributions
without their own tracker (Oracle Linux, Amazon Linux, Fedora, Arch) map onto
the upstream they derive from. `Red Hat` is queried unversioned: OSV accepts
`Red Hat:9` and returns nothing for it.

### Release-specific matching

OSV advisories carry one affected entry per distribution release, each with its
own fix (Req 14.7, 14.8). `app/scanner/releases.py` names releases in OSV's
forms, and each package is queried both family-wide (the superset) and
release-specific in the same `/querybatch`. The family-wide advisories are
fetched in full; one is dropped when it describes the host's release and was
not matched there, or describes the family but no release of the host's, and
only when that release appears somewhere in the scan -- so an untracked release,
a failed batch, or a paged answer never removes a finding.

The fix note appended to the identifier says where the fix is:
`(fixed in V)` for the host's own release, `(no fix in Debian 13; fixed only in
Debian 14: V)`, or `(not confirmed for this release; upstream fix in RHEL 9: V)`.
Only the first contains "fixed in", which older dashboards read as installable.
`parse_fix` turns the note into `fix_status`, `fix_release` and
`fix_release_version`; `has_fix` is true only for `available`. Fix notes are
written at scan time, so a host needs a re-scan to pick up the change.

### Migrations

Alembic replaces `Base.metadata.create_all` as the schema story.
`migrations_runtime.upgrade_to_head` runs on first engine use and handles three
cases: an empty database is created from metadata and stamped `head`; a
pre-Alembic database (tables, no `alembic_version`) is stamped at the baseline
and migrated forward; a managed database is upgraded. SQLAlchemy persists enum
*names*, which data migrations touching enum columns must account for.

Req 13.13. Each Alembic command gets a connection with no transaction open, so
Alembic owns the transaction. That is what `autocommit_block()` requires, and
every revision that adds a label to a PostgreSQL enum type uses one, since
`ALTER TYPE ... ADD VALUE` cannot run in the transaction that then uses the
label. Until 0.19.3 `upgrade_to_head` opened the transaction itself, and a
PostgreSQL database created before those revisions failed to upgrade across
them with a bare `AssertionError`. With Alembic in charge, PostgreSQL runs an
upgrade in one transaction (stepping out only for the enum labels) and SQLite,
whose DDL Alembic treats as non-transactional, commits each revision with its
version stamp. Revisions give boolean columns `sa.true()` / `sa.false()`
defaults, never `sa.text("1")`, which PostgreSQL refuses and SQLite renders the
same either way. The whole chain is tested on PostgreSQL in CI
(`tests/test_migrations_postgresql.py`); the one schema difference allowed
against a fresh database is `feed_status`'s `SKIPPED` label, which is never
persisted and so is added by no revision.

### Frontend structure

Logic that had been duplicated across views now lives in shared modules:
`lib/labels.ts`, `lib/remediation.ts`, `lib/useClipboard.ts`, `lib/platform.ts`,
`lib/useSort.ts`, `lib/a11y.ts`, `components/Toast.tsx`, `components/Modal.tsx`,
`components/EmptyState.tsx`.

Two of these merged implementations that had **disagreed**: `inferPlatform`
classified the same host differently depending on which view asked, and
remediation tooling was chosen by unanchored substring matching against a
package identifier rather than from the machine.

`src/api/client.ts` remains the sole owner of snake_case/camelCase mapping.
Credential fields on scan and test-connection requests are mapped explicitly
rather than spread, because a spread would send camelCase keys the backend
ignores silently.

### Demonstration mode

`CVEDECK_DEMO_MODE` (read through `app/config.py`, like every other setting)
turns an instance into a showcase. It has two halves, and the second is the
important one.

**Seeding.** `app/data/demo_seed.py` holds a fixture fleet and a Linux and a
Windows finding catalogue. It is invoked once from `get_engine()` in
`app/api/dependencies.py`, after migrations, guarded on the fleet being empty —
so a restarting container does not accumulate duplicates and pointing the flag
at a database with real results in it is a no-op. A seeding failure is logged
and swallowed: an empty dashboard is a better outcome than an API that will not
start.

The fixture mirrors `frontend/design/build.py`, which was assembled to exercise
the states that matter rather than a tidy list of healthy hosts. Two constraints
on its content are load-bearing rather than cosmetic:

- Findings must cover all three values of `kev_listed`, and an unenriched
  finding must be NULL across *every* enrichment column. A demo that showed a
  confident "0 actively exploited" would be advertising precisely the silent
  false negative the enrichment invariant exists to prevent.
- Package identifiers are constructed in the format the API parses back
  (`<ecosystem>:<name>@<version> (fixed in <fixed>)`), rather than by setting a
  field — there is no `fixed_version` column; `routes._parse_fixed_version`
  derives it. If the seed's format drifts from that parser, every demo finding
  silently reclassifies as "Pending Vendor Patch" with nothing failing, so the
  coupling is asserted directly in `tests/test_demo_seed.py`.

**Refusal.** Every route that opens a connection to a user-supplied address —
`POST /api/scans`, `POST /api/discovery/sweep`, `POST /api/scans/test-connection`
— is disabled with HTTP 403. Without this a public instance is an SSH/WinRM
client and port scanner that any visitor can aim at any address, sourced from
the operator's IP rather than the visitor's.

The guard is attached as a route-level dependency
(`dependencies=[Depends(_demo_guard(...))]`), not as a check inside the handler.
FastAPI resolves a handler's own parameter dependencies before its body runs, so
a body check allowed `get_scanner_engine` to be constructed first and surfaced
its `NotImplementedError` instead of the 403. Decorator-level dependencies are
inserted ahead of the handler's own and therefore run first.

A second class of refusal is not about a user-supplied address at all.
`POST /api/feeds/refresh` and `cvedeck-admin refresh-feeds` download both
catalogues and replace them wholesale, which destroys the seeded fixture — and
because re-seeding is guarded on an empty fleet, nothing brings it back. The
route carries the same dependency, but a route dependency does nothing for the
CLI, which runs against the database inside the container, so the check lives
in `refresh_feeds_and_reapply` where every trigger passes it (Req 15.8).

**It runs before the download, and the position is the design.** 0.8.9 placed
it after `refresh_all()`, so the feeds were still fetched and both catalogues
still deleted and re-inserted; only the reapply was skipped. The result was a
guard that read as complete, a fixture destroyed by the timer the deployment
documentation recommends, and a recorded payload digest with no reapply behind
it — which then suppressed the first genuine refresh after demo mode was
switched off. A guard downstream of the side effect it exists to prevent is
not a guard, and that is the general rule, not a note about this one function.

The state is reported at `GET /api/health` as `capabilities.demo_mode`, which
the dashboard uses to show a banner.

### Frontend design system

`src/index.css` is still the only stylesheet, and now carries full token scales
for type, spacing, radius, shadow and scrim alongside the existing colour
tokens. The scales exist because the stylesheet had drifted to 25 distinct font
sizes across 87 declarations and 20 radii that bypassed the 2/3/4px tokens; the
values were individually defensible and collectively incoherent.

Colour is expressed as `light-dark()` pairs defined once in `:root`, with three
small `color-scheme` rules — bare `:root`, a guarded `prefers-color-scheme`
query, and `:root[data-theme]` — deciding which half resolves. This replaced two
byte-identical 55-line palette blocks that every light-theme change had to touch
twice. Declaring `color-scheme` also fixed native scrollbars and form controls,
which rendered light while the application rendered dark.

`components/Icon.tsx` inlines its SVG rather than depending on an icon package
or a CDN, for the two reasons that vendored the fonts: a scanner runs on
isolated networks where a CDN request never resolves, and a dashboard load
should not report the IP of a machine running a vulnerability scanner to a third
party. Icons are `aria-hidden` and sized in `em`, coloured by `currentColor`, so
they inherit type scale, theme, and hover state from their context. They
replaced emoji, which rendered as three different drawings across operating
systems, could not respond to the theme, and were announced by screen readers
alongside the labels they sat beside.

One palette rule is enforced in the markup as well as the stylesheet: red is
reserved for exploitation. The "Actively exploited" triage card carries
`data-tone="exploit"`, distinct from the amber severity ramp used by the cards
beside it — and drops to a neutral tone when the KEV feed has never loaded,
because a zero there is an absence of an answer rather than an all-clear.

### Access control

Login is built in and on by default (Req 16). The shape follows from who runs
CveDeck: one person, one container, often on a home network, frequently without
a reverse proxy.

- **Protected by default.** `require_principal` (`app/auth/dependencies.py`) is
  attached to whole routers when `create_app` includes them, never to single
  routes. The public allowlist is five routes and lives in
  `tests/test_auth_enforcement.py`, which discovers every route from the
  application and asserts each one outside the list returns 401 (Property 12).
- **Two credentials.** A browser gets an `HttpOnly`, `SameSite=Strict` session
  cookie; a script sends `Authorization: Bearer cvd_...`. Both are 32 random
  bytes stored as SHA-256. Because a browser attaches cookies automatically, a
  cookie-authenticated request that changes state must also carry an `Origin`
  (or `Referer`) matching the request host. Tokens are exempt, and cannot manage
  the account.
- **Passwords** are hashed with the standard library's scrypt (n=2^15, r=8, p=1),
  in a self-describing `scrypt$n$r$p$salt$hash` form so the cost can rise later.
  An unknown username still spends one verification.
- **First run** needs no default password. With no account, start-up issues a
  setup code, stores its hash in `auth_setup`, and prints it to the log; the
  dashboard's setup page asks for it. Whoever can read the container logs can
  already read the database, so the log is the right trust boundary.
  `CVEDECK_ADMIN_USERNAME` / `CVEDECK_ADMIN_PASSWORD` pre-create the account
  instead, and `cvedeck-admin` recovers a lost password from a shell.
- **State.** Accounts, sessions, tokens and the setup code are four tables
  outside `_SYNC_ORDER`: credentials never leave the instance. Failed-attempt
  throttling is in memory, which fits the single-worker process.
- **Opting out.** `CVEDECK_AUTH=disabled` serves everything without login, for
  deployments behind an authenticating proxy, and logs a warning on every
  start. Anything else, including a typo, leaves login on. Demo mode is open.
- **Body size, below sign-in.** FastAPI reads and parses a request body
  before it runs a route's dependencies, sign-in included, so the field bounds
  of Req 16.13 never protected the read itself: an anonymous caller could make
  the process hold a body of any size. Since 0.18.1 every router is included
  with `max_body_size=MAX_BODY` (1 MiB); the scan routes and enrolment override
  it with `MAX_BATCH_BODY` (16 MiB, the nginx example's `client_max_body_size`).
  Starlette counts bytes as they arrive and refuses a declared `Content-Length`
  over the limit before the first read. The limit sits on the routers rather
  than the application because FastAPI answers an application-level refusal
  with plain text from outside every user middleware; at router level it passes
  through `security.BodyTooLargeMiddleware`, which turns any 413 into a JSON
  `detail` stating the route's limit (Req 16.22). Measured honest sizes: a
  4,096-host fleet re-scan with the server key is 0.27-0.45 MiB, the same with
  an RSA-4096 key per target 14.2 MiB, every other route at most 76 KiB.
- **Frontend.** `AuthGate` asks `GET /api/auth/state` before rendering and
  shows the setup page, the sign-in page, or the dashboard. The API client
  reports any 401 so an expired session returns to sign-in. Account settings
  (password, tokens) live at `#/settings`.

### SSH host keys

Both SSH paths used to accept any key a host presented (paramiko's
`AutoAddPolicy`) and remember nothing, so every connection was a first use
(Req 17).

- **One helper.** `app/scanner/host_keys.py:connect_pinned` wraps
  `SSHClient.connect` for the collector and for `POST
  /api/scans/test-connection`. Both reach the same `ssh_host_keys` table
  through `wiring.RepositoryHostKeyStore`, and test connection now dials
  `CVEDECK_SSH_PORT` like a scan does, so one pin covers both (Req 17.6).
- **Keyed by address.** A pin is `(hostname, port)`, with the hostname
  lower-cased, not a machine id, because a connection test has no machine.
- **Order matters.** A pinned key is added to the client's host keys before
  connecting. paramiko then puts that key type first in negotiation (Req 17.4)
  and compares keys after key exchange, before authentication, so a refused host
  never receives a password or a signature. With nothing pinned, `PinningPolicy`
  records the presented key under `tofu` or raises under `strict` (Req 17.5).
  The key is written only after `connect` returns (Req 17.1).
- **Distinct statuses.** `BadHostKeyException` subclasses `SSHException`, which
  every caller mapped to `CONNECTION_FAILURE`; it is caught inside the helper
  and re-raised as `HostKeyMismatchError`, a `CollectorError`. The engine maps
  it to `HOST_KEY_MISMATCH` and `HostKeyUnknownError` to `HOST_KEY_UNKNOWN`
  (Req 17.3). The dashboard shows both in amber, since red means exploitation.
- **No automatic re-trust.** `Repository.pin_host_key` refuses to overwrite a
  pin. Only `DELETE /api/host-keys/{hostname}` removes one, behind login and the
  demo-mode guard (Req 17.7). The machine summary carries the pinned fingerprint
  for the drill-down (Req 17.8).
- **Other ports on the machine page.** The summary's pin is the one on
  `CVEDECK_SSH_PORT`, and it carries `host_key_port`. The drill-down lists the
  machine's pins from `GET /api/host-keys` and shows those on any other port
  beside it, with their own forget action (Req 17.11). It filters by port, not
  fingerprint, because one sshd listening on two ports presents one key.
- **Not synchronized.** Like the auth tables, `ssh_host_keys` has no
  `sync_status`: which keys this instance trusts is its own decision.
- **Migration.** Revision `b3abe7f1ff0c` adds the table and widens the
  PostgreSQL `scan_status` type (with `NEVER_SCANNED`, which the earlier
  revision missed). An upgraded instance has no pins, so its next scan of each
  host pins the key that host presents.

### Scan history

Each scan used to delete a machine's findings and write them again, so nothing
could say what changed (Req 18).

- **Where the diff is made.** `Repository.save_findings` reads the machine's
  findings before replacing them and returns a `FindingDiff`. Findings match on
  `finding_key`: the CVE plus `parse_package_name(package_identifier)`, never
  the version, so an upgrade that stays vulnerable changes nothing. A matched
  finding keeps its `first_seen_at` (Req 18.5).
- **Where it is recorded.** `DeploymentScannerEngine._record_scan_status`
  already runs for every outcome, so it calls `Repository.record_scan_run`,
  which writes a `scan_runs` row and, for a compared run, one
  `scan_finding_changes` row per new or resolved finding. The change rows are
  snapshots, because a resolved finding no longer exists (Req 18.1, 18.2).
- **Why a run failed.** `MachineScan.message` already carried the reason to the
  scan response and was then dropped, so the history said only "Failed".
  `record_scan_run` stores it as `scan_runs.error_detail`, truncated to 500
  characters and cleared on success, and the panel prints it under the status
  badge (Req 18.10). It is the collector's own message, which names hosts and
  ports but no credential.
- **Trust rules.** The engine works out which sources failed *before* saving,
  and a partial scan saves with `suppress_resolved`: findings it reported are
  rewritten, findings it did not are kept, nothing is resolved, and the run's
  `resolved_count` is NULL (Req 18.3). A machine with no successful run gets a
  baseline, with both counts NULL, which covers every machine on its first scan
  after the upgrade. A failed scan never reaches `save_findings` and records
  its run with no counts (Req 18.4). NULL is "not assessed" everywhere, in the
  API and the UI, and is never shown as 0.
- **"New" badges** come from the change rows of the machine's latest
  *successful* run, so a failed attempt afterwards does not clear them.
- **Retention.** `CVEDECK_SCAN_HISTORY_LIMIT` (default 50) runs per machine,
  pruned when a run is written; the latest successful run is never pruned
  (Req 18.7).
- **API.** `MachineSummary` gains `last_scan_new`, `last_scan_resolved` and
  `last_scan_baseline`; `CveFindingOut` gains `first_seen_at` and `is_new`;
  `MachineScanOut` gains `new_count`, `resolved_count` and `baseline`.
  `GET /api/machines/{id}/scans` and `GET /api/machines/{id}/scans/{run_id}/changes`
  are read routes (Req 18.6).
- **Sync.** Both tables follow `CveFinding` in `_SYNC_ORDER` (Req 18.8). Sync
  propagates rows, not deletions, so a pruned run stays in the Online_Database,
  as a replaced finding already does.
- **Remediation** is untouched by a resolution (Req 18.9). The changes route
  returns the CVE's current remediation status, so the UI can show a finding
  cleared by a scan beside a record still marked open.

### Transaction boundaries

The Local_Database is SQLite by default, which allows one writer at a time; a
write transaction holds the lock from its first write until it commits. So the
rule is: **no write transaction is open while the process waits on the
network** (Req 13.6, 13.7).

- **Scans commit per target.** `DeploymentScannerEngine.scan` upserts the batch's
  targets and commits, then scans each target and commits it on its own. Within
  a target, host-key pins and touches commit at the SSH handshake, and
  `_scan_one` writes the inventory, findings and status only after its last
  network call. A target whose results cannot be written is reported failed
  with the driver's message and the batch continues (Property 1). A new host
  therefore reads `NEVER_SCANNED` while its first scan is in flight.
- **Feed refreshes download, then write.** `FeedRefreshService` splits each feed
  into a fetch (network, reads only) returning a pending apply (writes).
  `refresh_all` runs every fetch first and every apply after, calling the
  caller's `checkpoint` (its session's commit) after each feed, so each feed
  is its own transaction and the reapply another (0.10.4; one transaction
  for all three held the lock 9.4 s). A failed or empty download still never
  overwrites a good cache. The EPSS rewrite, by far the largest, is itself committed
  in parts behind a generation swap (0.19.0, *EPSS generations*).
- **Residual contention is a 503.** The engine waits 30 s for the lock
  (`SQLITE_BUSY_TIMEOUT`, also used by the CLI) rather than pysqlite's 5. A
  request that still cannot write gets HTTP 503 with `Retry-After` -- SQLite's
  busy/locked errors, and PostgreSQL's SQLSTATEs 55P03, 40001 and 40P01; any
  other `OperationalError` stays a 500 (Req 13.8).
- **Sync flips only what it sent** (Req 5.6): a conditional UPDATE per row,
  matching every column as it was read, so a row changed mid-sync stays
  pending and one deleted mid-sync is not an error.
- **One scan per host** (Req 13.9): an in-process claim in `POST /api/scans`,
  409 for a host already being scanned, until background jobs replace it.

Up to 0.10.2 a scan committed once per batch and a refresh held one transaction
across its downloads, so either one made every other write fail with a 500 for
as long as it ran.

### Background scanning (0.11.0)

A scan is a job (Req 19). `app/services/scan_jobs.py` writes it down first --
a `scan_jobs` row and a `scan_job_targets` row per host -- and runs it while
holding the process's one **scan slot**, a lock: the worker thread for a job
queued through `POST /api/scans/jobs`, or the request itself for
`POST /api/scans`, which keeps its contract and waits its turn (Req 19.5). One
slot means one scan at a time (Req 13.9, 19.1); one process is the right
scope, since the deployment runs a single uvicorn worker.

- **Progress.** `ScannerEngine` calls `on_target_start` and `on_target_done`
  around each target; the job marks the host running, then writes its outcome,
  committing each at once. A finished job's target rows are exactly its scan
  response (`routes.machine_scan_out`).
- **Credentials** are resolved at request time and held in memory, by job id,
  until the job starts (Req 19.3). A restart therefore cannot resume a job:
  startup marks queued and running jobs `INTERRUPTED` (Req 19.4).
- **Engine seam.** The worker builds `DeploymentScannerEngine` per job from its
  own session; `POST /api/scans` uses the request's injected engine, so test
  overrides of `get_scanner_engine` still apply.
- **Not synced, pruned.** The job tables are operational state. The newest 100
  jobs are kept, plus any still active.
- **Dashboard.** Starts jobs and polls them, so a scan survives navigation and
  a reload (it resumes through `GET /api/scans/jobs?active=true`).
- **Cancelling (0.13.0).** `POST /api/scans/jobs/{id}/cancel` (Req 19.7-19.9).
  A queued job's owner is whoever takes its credentials under
  `_credentials_lock`: if the canceller gets them, the job never starts and is
  written down as cancelled; if `run_job` got them first, the job is running,
  and the request is recorded in `_cancel_requested`. `ScannerEngine` asks
  `should_stop` before each target, so the host in progress always finishes --
  an SSH session is never cut mid-command -- and the hosts not reached are
  `CANCELLED`, their machine rows untouched. A job a `POST /api/scans` request
  is waiting on is listed in `_handoffs` and refused, so that route's response
  never meets the new state.
- **Scan history (0.14.0).** A fourth workspace, `#/jobs`, lists
  `GET /api/scans/jobs?limit=100` -- every job kept -- newest first, each row
  opening in place to its hosts (Req 19.10). It polls only while a job is queued
  or running. Server timestamps carry no offset (SQLite drops it) but are UTC,
  so the dashboard reads them through `parseServerTime`, which appends `Z` to a
  bare date-time; `Date.parse` alone reads them as local time (Req 19.11).
- **Scan history filters (0.16.1).** Host, outcome and requester, applied in
  the browser by `src/lib/jobFilters.ts`: the server keeps a hundred jobs and
  sends them all, so a query parameter would buy nothing. An outcome matches
  when any host had it (Property 22); "clean" needs every host scanned with
  every source answering, so a job with no hosts is never clean. The requester
  list is built from the jobs kept, plus the one selected (Req 19.12).

### Kernel feeds for Fedora, Arch, Oracle Linux and Amazon Linux 2023 (0.15.0)

Req 12.12-12.14, researched and measured on 2026-10-31 and approved by the
owner, host by host. `app/scanner/kernel_feeds.py` holds the three parsers and
clients; `app/services/kernel_feeds.py` checks a host's kernels against the
stored tables, locally, at scan time; the `kernel_feeds` table holds each feed
by stream, compressed, like `ubuntu_kernel_feeds`.

- **Upstream (Fedora, Arch).** The kernel CNA's records, which OSV carries as
  the `Linux` ecosystem. OSV evaluates no version for this ecosystem -- a
  version query returns nothing -- so the whole set (~31,000 records, 14 pages,
  ~165 MB) is fetched on the feed cadence and evaluated here by upstream
  version, own series first (Property 21). No new outbound host. `linux-zen`
  and `linux-hardened` are not checked: they carry their own patch sets.
- **Oracle Linux.** Oracle's ELSA OVAL, one file per release from
  `linux.oracle.com`, for UEK (which keeps one version and backports fixes,
  so no upstream version describes it) and the Red Hat compatible kernel.
  Tests for another release's builds are dropped: the OL9 file carries EL10
  UEK builds.
- **Amazon Linux 2023.** The `updateinfo` its repositories carry, from
  `cdn.amazonlinux.com` through the mirror list and `repomd.xml`, one stream
  per kernel series (`kernel`, `kernel6.12`, `kernel6.18`). Amazon Linux 2 is
  past its end of support and says so.

Unlike Ubuntu's running-kernel check these key on package versions, so every
installed kernel is assessed. Each source has an off switch and a URL
override; the daily refresh fetches only the feeds the fleet needs, and the
first scan of a distribution fetches its feed on demand, as for Ubuntu.

### Journal mode and backups (0.16.0)

Req 13.10, 13.11. `app/data/sqlite_journal.py` decides which journal SQLite
keeps. `CVEDECK_SQLITE_JOURNAL` is `delete` by default (the rollback journal),
`auto` (WAL only on a filesystem on the `LOCAL` allowlist) or `wal` (WAL unless
the filesystem is on the `NETWORK` list). The filesystem comes from
`/proc/self/mountinfo`, by the longest mount point containing the database
directory; elsewhere it is unknown, which `auto` treats as not local. The whole
policy is `decide()`. `configure_sqlite` sets the mode on every connection and
reads it back, because SQLite keeps the old mode when it cannot switch (another
process holding the file); the read-back is what is logged and what
`GET /api/health` reports. A clean stop under WAL runs
`wal_checkpoint(TRUNCATE)`.

Measured on 2026-11-01 with disk writes throttled to 5 MB/s, during a full
refresh, with independent read and write probes: the rollback journal's slowest
read was 16.8 s and slowest write 17.0 s; WAL's were 1.7 s and 7.1 s, medians
unchanged. The remaining write wait was one transaction holding the write lock
while its pages streamed out. It was recorded at the time as Ubuntu's kernel
feed, but that feed had been stored as compressed blobs since 0.10.0; timing
each commit in 0.19.0 showed it was the EPSS rewrite (see *EPSS generations*).

`cvedeck-admin backup <file>` copies the live database with SQLite's online
backup API, integrity-checks the copy, writes it in the rollback journal so it
stands alone, and only then moves it into place.

### Scheduled scanning (0.12.0)

One daily schedule, stored in `scan_schedule` and set from the dashboard
(Req 20). `services/scan_schedule.py` holds the pure `next_due(now,
time_of_day, since)` -- naive local wall-clock time, so 03:00 means 03:00
through daylight-saving changes, and only the latest slot is ever due
(Property 19) -- and a ticker started with the app that checks once a minute.

- **Which hosts.** Every successful scan records on the machine whether it used
  the server key (`target_machines.last_scan_server_key`, from
  `scan_job_targets.server_key`). Only those hosts are scheduled; a failed scan
  leaves the flag alone, so a host whose key access broke keeps reporting it.
- **How it runs.** A due slot queues an ordinary job with `requested_by =
  "schedule"` through `scan_jobs.create_job` and `submit` -- the one queue and
  scan slot (Req 20.6). A slot that cannot run is recorded with the reason and
  not retried (Req 20.5).
- **Arming.** Switching on or changing the time sets `armed_at`, so a slot
  already past that day is not run on the spot.

### Notifications (0.17.0)

One message per scheduled job, to one destination the operator runs, and only
when something new is worth acting on (Req 21). It is the first time CveDeck
pushes data out on its own initiative, so the design is shaped by one rule:
**where data goes, and how much of it goes, is set by the operator in the
environment; the dashboard can only make alerts quieter or louder.** A stolen
API token, or a dashboard left open with sign-in off, then cannot redirect
alerts or make them say more.

- **Configuration.** `CVEDECK_NOTIFY_URL`, `CVEDECK_NOTIFY_KIND` (`webhook` |
  `ntfy`), `CVEDECK_NOTIFY_TOKEN[_FILE]`, `CVEDECK_NOTIFY_SECRET[_FILE]`,
  `CVEDECK_NOTIFY_DETAIL` (`summary` | `detailed`), and three opt-ins that
  default off: `CVEDECK_NOTIFY_ALLOW_HTTP`, `CVEDECK_NOTIFY_ALLOW_PUBLIC`,
  `CVEDECK_NOTIFY_LINK` (with `CVEDECK_PUBLIC_URL`). The dashboard stores only
  `enabled`, the threshold and whether unchecked hosts are reported, in the
  one-row `notification_settings` table. A bad value never stops the app: it is
  reported as a configuration problem and nothing is sent.
- **Destination policy** (`services/notify_destination.py`). Pure checks on the
  configuration -- scheme, no userinfo, a topic for ntfy, no token over plain
  http without the opt-in, topic strength whenever public destinations are
  allowed -- and the
  detail level actually used: detailed only with a token and never to
  `ntfy.sh`, where a token proves the right to publish but not that the topic
  is reserved (Req 21.12, 21.14, 21.17).
- **LAN only by default** (Req 21.15). Every address the destination resolves
  to must fall in an explicit allowlist (127/8, 10/8, 172.16/12, 192.168/16,
  169.254/16, 100.64/10, ::1, fc00::/7, fe80::/10; IPv4-mapped addresses
  unwrapped first). Not `ipaddress.is_private`, which also answers True for the
  RFC 5737 documentation ranges and other special-use blocks. The request is
  then sent to the checked address, with the original `Host` header and, for
  https, the original name as TLS server name, so the certificate is still
  verified against the name and a DNS answer that changes between check and
  connect cannot redirect it. Proxies from the environment are honoured only
  when public destinations are allowed.
- **Digest** (`services/notifications.py`, Property 23). A pure function of the
  job, its hosts' `FindingDiff`s, the settings and whether the KEV feed is
  usable. Baselines contribute nothing; a NULL KEV state is counted as unknown;
  scan-derived strings are stripped of control characters and capped. Headers
  are built from counts alone, so a hostname a compromised host chose can never
  reach one (Req 21.11). ntfy markdown is never switched on.
- **Delivery.** After the job is committed and the scan slot released, from the
  worker thread; bounded by `CVEDECK_HTTP_TIMEOUT`, one retry on a connection
  error or 5xx, no redirects, at most 4 KiB of response read and never parsed.
  The result is stored on the job (`scan_jobs.notification_status`,
  `notification_error`) and on the settings row. Errors are recorded as
  destination host plus status or error class, never the URL -- webhook paths
  often embed secrets, and an ntfy topic is a password (Req 21.10, 21.12). A
  failure, or a bug in the notifier, is logged and never reaches the job's
  outcome or the worker loop (Req 21.8).
- **Signing.** With a secret configured, webhook messages carry
  `X-CveDeck-Timestamp` and `X-CveDeck-Signature: sha256=<hex>` over
  `timestamp + "." + body`, so a receiver can reject forged or replayed alerts
  (Req 21.13).
- **Routes.** `GET /api/notifications` (state, destination host, the detail
  level in effect and why, problems; never the URL, token or secret),
  `PUT /api/notifications`, and `POST /api/notifications/test`, which sends a
  message labelled as a test through the same policy, at most once per 30
  seconds. Both writes are refused in demo mode by route-level guards (Req 21.9)
  and written to the security log.
- **Statuses are strings, not a database enum.** `notification_status` and the
  threshold are `String` columns validated through `NotificationStatus` /
  `NotificationThreshold`, so adding a status later needs no PostgreSQL enum
  migration.

### Disputed findings (0.17.1)

A finding is *disputed* when its fix in the host's own release is not newer
than the installed version (Req 14.11, Property 24). Run 1 of 0.17.0's upgrade
check is the case: OSV answered "affected" for 6,835 Debian kernel CVEs whose
own fix notes named versions older than the installed 6.1.187-1. Measured on
the saved scans, the rule flags exactly those 6,835 and none of the 1,130 good
findings on that host, and nothing on twelve clean Debian, Ubuntu and Rocky
scans.

- **Decided when read, not stored.** `fix_is_disputed` in
  `app/package_identifier.py` reads the ecosystem, the installed version and
  the `(fixed in V)` note from the `package_identifier` every finding already
  carries, and compares with `version_order` -- the same dpkg / rpm orderings
  the matcher uses to pick a fix (Req 2.11), moved there so there is one copy.
  No column, so findings stored before 0.17.1 are judged too, and the flag can
  never disagree with the text shown beside it.
- **Can't decide means not disputed.** No ordering (Alpine, Wolfi, guessed
  trackers), no installed version, or a comparator that raises: the finding
  keeps its 0.17.0 treatment. Disputing takes a finding out of alerts, so only
  a comparison that succeeded may do it.
- **Kept and counted.** The owner chose to keep disputed findings in the fleet
  counts and triage cards so a wrong flag can never quietly lower a headline
  number. The API reports `fix_status = "disputed"` (with `fixed_version`
  still set), which makes `has_fix` false: the finding is not in Ready to Fix,
  a fix script or the kernel's upgrade list, and the dashboard says the fix it
  names is already installed.
- **Never in an alert** (Req 21.18). `build_digest` skips disputed new
  findings before applying the threshold.
- **The applicable fix is chosen first** (Req 2.11, 2.12). An advisory that
  was fixed, reintroduced and fixed again lists several fixes for one release;
  taking the first would dispute a real finding and silence it. The matcher
  takes the earliest fix newer than the installed version, within one
  advisory's ranges and across duplicate records, wherever an ordering exists.

### Newly exploited (0.18.0)

A finding the fleet has carried for months can be added to CISA's KEV
catalogue on any day. Until 0.18.0 that changed the dashboard silently: alerts
covered only findings new to a scheduled scan, and a scan never sees the
change, because the feed refresh has already written it.

- **Detected where the state changes.** `FindingEnricher.reapply_to_stored`
  already compares each stored finding's signals with the catalogue; it now
  also returns the findings whose `kev_listed` became `True`
  (`ReapplyResult.newly_listed`).
- **One join, with a required hook.** `refresh_feeds_and_reapply` notes
  whether KEV was usable *before* refreshing, commits the reapply, then calls
  `notify(newly_listed, kev_was_usable)`. `notify` is a required keyword: the
  three callers (periodic refresher, `POST /api/feeds/refresh`,
  `cvedeck-admin refresh-feeds`) each pass one, and a fourth cannot be written
  without deciding (Req 21.21). The same reasoning made this function the one
  place refresh and reapply are joined.
- **Sent with no transaction open.** The notifier reads in one session, sends,
  and records in another, as `notify_after_job` does; it never raises into the
  refresh, so an alert failure cannot cost the catalogue it reports on.
- **Baseline** (Req 21.20). A NULL `kev_listed` exists only while no catalogue
  has ever been usable; the first refresh that makes one usable turns them all
  `True` at once, and is not news.
- **Pure digest** (`build_exploited_digest`, Property 25). Disputed findings
  are skipped (Req 21.18); every qualifying finding counts whatever the
  threshold, as KEV always has (Req 21.4). Webhook event `kev.newly_listed`;
  summary fields `newly_exploited`, `hosts`; detailed adds per-host CVE,
  package, severity and CISA's due date. All of 0.17.0's limits apply.
- **Settings.** `notification_settings.include_newly_exploited` (default
  true) and `last_event` (`scheduled_scan`, `kev_update` or `test`), so the
  dashboard can say what the last result was about.

### EPSS generations (0.19.0)

Req 13.12, Property 26. Timing each commit of a full refresh on 0.18.1 (four
real hosts, every digest cleared) put the EPSS rewrite far ahead of everything
else: 413,901 rows, 77-97 MB written, the write held for 9.4 s on a fast disk
and 15.7 s with writes throttled to 5 MB/s. Canonical's kernel feed came next
at 1.3-1.9 s, KEV at 0.2 s, the reapply at 0.05 s. One delete and one insert in
a single transaction kept every other writer waiting for all of it, and under
the rollback journal every reader too.

- **Generations.** `epss_scores` is keyed `(generation, cve_id)`, and
  `feed_generations` holds, per feed, the `live` generation and the last one
  `claimed`. Readers (`get_epss_map`, `count_epss_scores`) read `live` first
  and then only rows of that generation. Upgrading keeps the stored scores as
  generation 0; a database with no `feed_generations` row reads generation 0.
- **The rewrite.** `Repository.replace_epss_scores` claims a generation with a
  single `INSERT ... ON CONFLICT DO UPDATE ... RETURNING` (no two refreshes get
  the same number, on SQLite or PostgreSQL), deletes generations older than
  `live` in parts, inserts the new set in parts, calling `on_chunk` (the
  caller's commit) after each part, and finally points `live` at the new
  generation with one `UPDATE` that also requires the new generation to be
  newer than `live` and to hold exactly the rows written. It does not commit
  that last step: the service records the refresh's success and its
  checkpoint commits both together, so the dashboard never says "refreshed"
  about a set nobody can read yet, nor reads a set it has not recorded.
- **Why not delete the old set straight away.** SQLAlchemy's SQLite driver
  does not open a transaction for plain `SELECT`s, so a lookup split into
  parts (`_lookup_by_cve_ids` caps bound parameters) could read `live`, see the
  switch, and find its generation gone. The previous generation is kept until
  the next refresh starts, which costs a second copy of the scores on disk.
- **Overlap.** The periodic refresher, `POST /api/feeds/refresh` and the CLI
  are not serialised against each other. Each claims its own generation; a
  later claim that publishes first wins, and the earlier one's publish then
  matches no row, is logged, and reports the feed as unchanged rather than
  failed. The pointer never moves backwards.
- **A refresh that stops partway** leaves a generation above `live` that no
  reader sees; the next refresh to publish leaves it below `live`, and the one
  after deletes it.
- **Without a checkpoint** (the tests' default, and any caller that passes
  none) every part stays in the caller's one transaction, as before 0.19.0.
