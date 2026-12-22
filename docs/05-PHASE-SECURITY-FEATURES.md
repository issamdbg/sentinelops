# Phase 5 — Security Features: Vulnerability Ingestion + Log Anomaly Detection

**Goal:** The actual security-engineering core that makes this repo a cybersecurity project, not just a CRUD app.

## 5.1 Scanner Importers (all defensive — parse your own scan results)

- `POST /api/v1/imports/trivy` — parse Trivy JSON (`Results[].Vulnerabilities[]`).
- `POST /api/v1/imports/zap` — parse OWASP ZAP baseline JSON alerts.
- `POST /api/v1/imports/generic` — generic schema: `{title, cve?, cvss?, description, asset_hostname, path}`.
- **Fingerprint dedup:** `sha256(cve|asset|path)` — re-upload updates `last_seen` instead of duplicating.
- OWASP **Top 10:2025** category mapping via CWE→OWASP lookup table (`services/mapping_owasp2025.py`); include the two new 2025 categories in your mapping table.
- Severity: use provided CVSS 4.0 score when present; else map importer severity → enum.
- SLA due dates assigned on create: critical 7d, high 30d, medium 90d.

### Sample generic import (test fixture)
```json
{"scan_date":"2026-11-10","findings":[
  {"title":"SQL Injection in /api/v1/search","cve":"CVE-2026-12345","cvss":9.1,
   "asset_hostname":"api-prod-01","path":"/api/v1/search","description":"Boolean-based SQLi"}]}
```

## 5.2 Log Ingestion & Rule-Based Anomaly Detection

- `POST /api/v1/logs/batch` — authenticated with **per-asset API key** (`X-Asset-Key` header; keys hashed at rest, issued from asset detail page). Max 5,000 events/batch.
- Event schema: `{timestamp, level, message, user?, source_ip?, event_type?}`.
- Rules (`services/log_analysis.py`, pure functions → trivially unit-testable):

| Rule | Logic | Severity |
|---|---|---|
| R1 Brute-force | ≥5 failed logins, same source_ip, ≤5 min | high |
| R2 Impossible travel | same user, distinct countries, ≤60 min | critical |
| R3 Privilege escalation off-hours | permission-change event outside 18:00–06:00 window or weekend | medium |
| R4 Rate anomaly | asset request rate >10× its 7-day hourly baseline | medium |

- Detections create `alerts` rows + dashboard WebSocket push. Alert dedup window: same rule+asset+source within 30 min updates count instead of new alert.
- **Country resolution:** offline MaxMind GeoLite2 mmdb file committed via LFS OR simple IP→country test fixture set (document choice; never call a third-party API from CI tests).

## 5.3 Defensive Design Statement (put in code header + README)

> SentinelOps ingests data produced BY the organization's own systems and scans. It never performs network scanning, exploitation, or any offensive action. All processing is local; no data leaves the deployment.

## Acceptance Criteria

- [ ] Uploading the Trivy sample fixture twice → still the same number of findings (dedup works), `last_seen` updated.
- [ ] Generic import with CVE-2026-12345, cvss 9.1 → severity `critical`, mapped OWASP category, `sla_due_at = +7d`.
- [ ] Log batch replaying a 5×-failed-login sequence → R1 alert appears on dashboard feed; replaying again → no duplicate alert inside 30 min.
- [ ] Unit tests for all 4 rules cover positive + negative cases (e.g., 4 failures = no alert).
- [ ] Upload with an invalid/expired asset key → 401 and an audit event.

## Test Commands

```bash
cd backend && pytest tests/test_importers.py tests/test_log_analysis.py -q
cd backend && python scripts/seed_demo.py --with-alerts   # demo data incl. triggered rules
```
