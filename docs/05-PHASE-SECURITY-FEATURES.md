# Implementation Notes 05 — Security Features: Findings Engine, Importers & Log Analytics

> All logic below is implemented under `backend/app/services/` and wired through `backend/app/routers/`. Domain functions are pure and unit-tested in `backend/tests/test_services.py`; HTTP flows are covered in `test_api_core.py` and `test_viewer_cannot_mutate.py`.

## 1. Asset inventory rules

- **Private IPs only** (`app/schemas.py:validate_private_ip`): explicit networks `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `127.0.0.0/8`, `169.254.0.0/16`, `fc00::/7`, `fe80::/10`, `::1/128`. Public addresses, documentation ranges (e.g. `203.0.113.0/24`, which Python's `ipaddress.is_private` would otherwise accept) and malformed values are rejected with `422` on both create and update (`tests/test_no_public_ip_accepted.py` parametrises public/malformed inputs and accepted private ranges).
- **Hostname** normalised to lower case and validated by regex (labels 1–63 chars, total ≤253, alphanumeric/underscore/hyphen).
- **API keys** (`security.random_api_key`): `so_` + 40 alphanumeric characters; returns raw key (shown once), SHA-256 hex hash (stored in `assets.api_key_hash`) and 10-character display prefix. Responses never include the raw key except `POST /assets/{id}/api-key`; the list/detail responses show only `api_key_prefix`, `api_key_created_at`, `api_key_last_used_at`. Revoke sets hash/prefix to `null` (audited).
- **Soft delete**: `is_deleted=true`, deleted assets disappear from reads/updates and their ingestion keys stop working (`logs/batch` query filters `is_deleted=false`); `include_deleted=true` lists them for admins/analysts/viewers who pass the filter.

## 2. Findings engine

`app/services/findings.py`:

- **Severity** — `severity_from_cvss`: ≥ 9.0 critical, ≥ 7.0 high, ≥ 4.0 medium, > 0 low, 0 info. `resolve_severity` prefers CVSS, then the importer's severity hint, then fallback `medium`.
- **SLA** — `SLA_DAYS = {critical: 7, high: 30, medium: 90, low: 180, info: None}`. `compute_sla_due(first_seen, severity)` sets `sla_due_at` at creation/import; `is_overdue` is false for `mitigated`/`accepted_risk` or when no due date exists; `is_sla_breached` checks active states.
- **Fingerprint** — `compute_fingerprint(cve_id, asset_id, path, title)`: key is upper-cased trimmed CVE if present, otherwise `title:` + whitespace-normalised lower-case title; hash is `SHA-256("key|asset_id|path")` (path stripped, empty if absent). Unique index on `findings.fingerprint`.
- **State machine** — `ALLOWED_TRANSITIONS`:
  - `open → triaged | in_progress | mitigated | accepted_risk`
  - `triaged → in_progress | mitigated | accepted_risk`
  - `in_progress → triaged | mitigated | accepted_risk`
  - `mitigated → open`
  - `accepted_risk → open | mitigated`
  `validate_transition` rejects same-state and unknown/illicit transitions (`InvalidTransitionError` → HTTP `422`). Entering `mitigated` sets `mitigated_at`; leaving it clears it.
- **OWASP Top 10:2025 mapping** (`services/mapping_owasp2025.py`):
  - Categories: A01 Broken Access Control, A02 Security Misconfiguration, A03 Software Supply Chain Failures, A04 Cryptographic Failures, A05 Injection, A06 Insecure Design, A07 Authentication Failures, A08 Software or Data Integrity Failures, A09 Security Logging & Alerting Failures, A10 Mishandling of Exceptional Conditions.
  - `CWE_TO_OWASP` maps ~150 CWE IDs to categories (e.g. 22/639/862 → A01, 1021 → A02, 1104 → A03, 327/916 → A04, 89/79/78 → A05, 502/913 → A08, 117/778 → A09, 209/755 → A10). Duplicate keys were eliminated (ruff F601 clean).
  - `classify(cwe_ids, text_hint, explicit)`: explicit category wins → first mapped CWE → keyword heuristics over title/description (SQL injection, XSS, SSRF, misconfiguration, supply chain, crypto, deserialization, logging, exception handling…) → default A06.
  - `label_for(code)` returns the display label.

## 3. Scanner importers

`app/services/importers.py` parses untrusted JSON defensively (type checks, bounds, text cleaning; `ImportParseError` → HTTP `422` with a safe message). `routers/imports.py` maps every finding to an existing, non-deleted asset by hostname (optional payload `asset_hostname` override where applicable), upserts by fingerprint, and records an `import.create` audit event with counts.

| Importer | Endpoint | Input | Key extraction |
|---|---|---|---|
| Trivy | `POST /imports/trivy` | Trivy JSON report | `Results[].Vulnerabilities[]`: `VulnerabilityID` (only `CVE-...` stored, GHSA ignored for CVE field), `Title`, `Description`, `Severity`, `CweIDs`, `CVSS.nvd.V3Score/V4Score` and vectors (v3 preferred then v4), target path. Asset matched from `ArtifactName` (prefix before `:`) or `asset_hostname`. `CreatedAt` → scan date. |
| OWASP ZAP | `POST /imports/zap` | ZAP JSON report | `site[]` (string or object accepted; `@name` hostname), `alerts[]`: `alert`, `riskcode` (0 info, 1 low, 2 medium, 3 high), `cweid` (ignores -1/0), `desc`, one finding per `instances[].uri` path. Optional top-level `asset_hostname`, `scan_date`/`@generated`. |
| Generic | `POST /imports/generic` | documented JSON schema | `scan_date`, optional `asset_hostname`, `findings[]` with `title`, `asset_hostname`, `cve`, `cvss`, `cwe`, `path`, `description`, `owasp`, optional `severity`. |

Import result summary: `scanner`, `scan_date`, `total_processed`, `created`, `updated`, and the list of affected `FindingRead` objects. Re-importing the same finding advances `last_seen` when the scan date is newer, updates CVSS/severity/OWASP when the new report supplies them, fills an empty description, and never creates a duplicate. Importing is restricted to `admin` and `analyst`.

## 4. CSV exports

`app/services/exporters.py`:

- `sanitize_csv_value(value)`: `None → ""`; strings starting with `=`, `+`, `-`, `@`, tab or carriage return are prefixed with a single quote `'` so spreadsheet applications treat them as text (formula-injection protection, OWASP CSV injection). Applied to all exported cells.
- `iter_csv(rows, columns)` streams RFC 4180 CSV using Python's `csv` writer; routers return `text/csv; charset=utf-8` with `Content-Disposition: attachment; filename="..."`.
- Export routes (`/findings/export.csv`, `/alerts/export.csv`, `/audit/export.csv`, each with a `/export` alias) support the same filters as their list endpoints and are declared before `/{id}` routes. Tested: a finding title `=HYPERLINK("http://evil")` is exported as `'=HYPERLINK(...)`.

## 5. Log ingestion and detection rules

`POST /api/v1/logs/batch`:

- Requires `X-Asset-Key` header matching `assets.api_key_hash` (SHA-256) for a non-deleted asset; invalid/missing keys return `401` and write `logs.ingest_denied` with a truncated key prefix and client IP. Successful batches write `logs.ingest` with accepted/alert counts.
- Additional per-asset rate limit (`ASSET_KEY_RATE_LIMIT_PER_MIN`, default 500/min) and the global route limiter.
- Batch size limited by `MAX_LOG_BATCH_EVENTS` (default 5000) and request body by `MAX_BODY_BYTES` (5 MB). Timestamps accept ISO 8601 (including `Z`); invalid timestamps return `422`.
- Persists `LogEvent` rows and builds pure `Event` objects for rule evaluation. `AlertBroadcaster` pushes each created/updated alert to connected clients after commit; `GET /logs` supports filters (asset, level, event type, message search) with pagination.

Rules (`services/log_analysis.py`):

| Rule | Function | Logic | Severity | Source key |
|---|---|---|---|---|
| **R1** Brute force | `detect_bruteforce` | For each source IP, sliding 300-second window over failed-login event types (`login_failed`, `login.failed`, `auth_failed`, `auth.failed`, `failed_login`); alerts when the largest window has ≥ 5 failures. Records users involved, first/last seen. | high | `ip:<ip>` |
| **R2** Impossible travel | `detect_impossible_travel` | For each user, consecutive successful logins (`login_success`, `login.success`, `auth_success`) within 3600 s from different resolved countries. `LOCAL` and `UNKNOWN` are ignored. `resolve_country` uses an offline fixture table for documentation ranges and classifies private/loopback/link-local/reserved IPs as `LOCAL`, others `UNKNOWN`. | critical | `user:<user>` |
| **R3** Off-hours privilege change | `detect_privilege_escalation_offhours` | Privilege event types (`permission_change`, `privilege_change`, `role_change`, `permission.change`) occurring outside 06:00–18:00 UTC or on Saturday/Sunday, grouped per user. | medium | `user:<user>` |
| **R4** Rate anomaly | `detect_rate_anomaly` | Buckets batch events per UTC hour; flags when the busiest hour exceeds `10 × max(baseline_hourly, 1)`. Baseline = count of persisted events for that asset in the 7 days before this batch ÷ 168. | medium | `asset-rate` |

`analyze_batch(events, baseline_hourly)` runs R1–R4 over the ingested batch.

**Alert dedup** (`routers/logs.py`): for each detection, look up alerts with the same `(asset_id, rule_id, source_key)` whose `last_seen_at` is within `ALERT_DEDUP_MINUTES` (30). If found: increment `count`, update `last_seen_at` and `details`, reset acknowledgement to unacknowledged. Otherwise insert a new alert. Response reports `accepted`, `alerts_created`, `alerts_updated`, and serialised `alerts`. Tested: replaying the same batch yields `created=0, updated=4`, `count=2`.

**Alert list/ack** (`routers/alerts.py`): filters `rule_id`, `severity`, `acknowledged`, `asset_id`, `hours`; paginated; CSV export; `POST /alerts/{id}/acknowledge` is idempotent for analyst/admin and audited (`alert.acknowledge`).

## 6. Dashboard statistics

`GET /api/v1/stats/summary` (any authenticated role, aggregates over non-deleted assets) returns:

- `total_assets`, `total_findings`, `open_findings` (open + triaged + in_progress);
- `open_by_severity` and `severity_distribution` maps (all five severities present);
- `sla_breaches` (active findings whose `sla_due_at` is in the past);
- `mttr_hours` (mean hours from `first_seen` to `mitigated_at` across mitigated findings, `null` if none);
- `alerts_24h` and `unacknowledged_alerts`;
- `findings_over_time`: 14 daily buckets (oldest → today) of `first_seen` counts;
- `top_risk_assets`: top 6 assets ranked by risk weight of active findings (`critical=10, high=6, medium=3, low=1`), each with `asset_id`, `hostname`, `risk_score`, `critical`, `high`, `open`;
- `owasp_distribution`: counts per OWASP category among active findings with display labels;
- `recent_alerts`: latest 8 alerts.

See `backend/app/routers/stats.py` for the exact query building; the frontend dashboard consumes this shape directly.

## 7. WebSocket alert feed

`app/ws.py:AlertBroadcaster` keeps the set of connected WebSockets per app instance behind an `asyncio.Lock` and broadcasts sequentially, dropping dead sockets; `routers/ws.py` authenticates `?token=<access JWT>` (type `access`, active user), closes with code `1008` on invalid auth, sends a `hello` frame, handles client `ping` → `pong`, and forwards `{"type": "alert", "alert": {...}}` messages. It is intended for in-process use with a single worker or sticky sessions; with multiple workers, alerts generated on one worker reach clients connected to that worker (documented limitation).
