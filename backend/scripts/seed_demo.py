"""Deterministic demo seed for SentinelOps.

Usage (from backend/):
    DATABASE_URL=sqlite+aiosqlite:///./sentinelops.db REDIS_URL=memory:// python scripts/seed_demo.py
    python scripts/seed_demo.py --with-alerts
"""

from __future__ import annotations

import argparse
import asyncio
import random
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from sqlalchemy import delete, func, select  # noqa: E402

from app.config import Settings  # noqa: E402
from app.db import Database  # noqa: E402
from app.models import (  # noqa: E402
    Alert,
    Asset,
    AuditEvent,
    Finding,
    LogEvent,
    RefreshToken,
    User,
)
from app.security import hash_password  # noqa: E402
from app.services.audit_chain import append_audit  # noqa: E402
from app.services.findings import compute_fingerprint, compute_sla_due  # noqa: E402
from app.services.mapping_owasp2025 import classify, map_cwe  # noqa: E402

DEMO_USERS = [
    ("admin@sentinelops.dev", "Sentinel#Root2026!", "admin", "Amina El Idrissi"),
    ("analyst@sentinelops.dev", "Sentinel#Triage2026!", "analyst", "Youssef Benali"),
    ("viewer@sentinelops.dev", "Sentinel#Guest2026!", "viewer", "Leila Haddad"),
]

ASSET_BLUEPRINTS = [
    ("api-prod-01", "10.20.1.10", "Ubuntu 24.04 LTS", "critical", ["prod", "api"]),
    ("web-prod-01", "10.20.1.11", "Debian 13", "critical", ["prod", "web"]),
    ("web-prod-02", "10.20.1.12", "Debian 13", "high", ["prod", "web"]),
    ("auth-prod-01", "10.20.2.10", "Ubuntu 24.04 LTS", "critical", ["prod", "identity"]),
    ("payments-prod-01", "10.20.2.11", "Ubuntu 24.04 LTS", "critical", ["prod", "pci"]),
    ("search-prod-01", "10.20.3.10", "Ubuntu 24.04 LTS", "high", ["prod", "search"]),
    ("search-prod-02", "10.20.3.11", "Ubuntu 24.04 LTS", "high", ["prod", "search"]),
    ("db-prod-01", "10.20.4.10", "PostgreSQL on Debian 13", "critical", ["prod", "database"]),
    ("db-prod-02", "10.20.4.11", "PostgreSQL on Debian 13", "critical", ["prod", "database"]),
    ("cache-prod-01", "10.20.4.20", "Redis on Alpine 3.22", "high", ["prod", "cache"]),
    ("queue-prod-01", "10.20.4.30", "Ubuntu 24.04 LTS", "high", ["prod", "worker"]),
    ("storage-prod-01", "10.20.5.10", "MinIO on Debian 13", "high", ["prod", "storage"]),
    ("gateway-prod-01", "10.20.0.10", "Nginx on Debian 13", "critical", ["prod", "edge"]),
    ("gateway-prod-02", "10.20.0.11", "Nginx on Debian 13", "critical", ["prod", "edge"]),
    ("worker-prod-01", "10.20.6.10", "Ubuntu 24.04 LTS", "medium", ["prod", "worker"]),
    ("worker-prod-02", "10.20.6.11", "Ubuntu 24.04 LTS", "medium", ["prod", "worker"]),
    ("worker-prod-03", "10.20.6.12", "Ubuntu 24.04 LTS", "medium", ["prod", "worker"]),
    ("ci-runner-01", "10.30.1.10", "Ubuntu 24.04 LTS", "high", ["ci", "build"]),
    ("ci-runner-02", "10.30.1.11", "Ubuntu 24.04 LTS", "high", ["ci", "build"]),
    ("registry-01", "10.30.2.10", "Harbor on Debian 13", "high", ["ci", "registry"]),
    ("staging-api-01", "10.40.1.10", "Ubuntu 24.04 LTS", "medium", ["staging"]),
    ("staging-web-01", "10.40.1.11", "Debian 13", "medium", ["staging"]),
    ("staging-db-01", "10.40.2.10", "PostgreSQL on Debian 13", "medium", ["staging", "database"]),
    ("staging-search-01", "10.40.3.10", "Ubuntu 24.04 LTS", "low", ["staging"]),
    ("staging-cache-01", "10.40.4.10", "Redis on Alpine 3.22", "low", ["staging"]),
    ("dev-api-01", "10.50.1.10", "Ubuntu 24.04 LTS", "low", ["dev"]),
    ("dev-web-01", "10.50.1.11", "Debian 13", "low", ["dev"]),
    ("dev-db-01", "10.50.2.10", "PostgreSQL on Debian 13", "low", ["dev", "database"]),
    ("ops-bastion-01", "10.60.0.10", "Ubuntu 24.04 LTS", "critical", ["ops", "jump"]),
    ("ops-monitor-01", "10.60.0.20", "Ubuntu 24.04 LTS", "high", ["ops", "monitoring"]),
    ("ops-backup-01", "10.60.0.30", "Debian 13", "critical", ["ops", "backup"]),
    ("vpn-gateway-01", "10.60.1.10", "OpenVPN on Debian 13", "critical", ["ops", "network"]),
    ("office-dns-01", "10.70.0.10", "Bind on Debian 13", "high", ["office", "network"]),
    ("office-dhcp-01", "10.70.0.11", "Kea on Debian 13", "medium", ["office", "network"]),
    ("office-print-01", "10.70.1.10", "CUPS on Debian 13", "low", ["office"]),
    ("office-files-01", "10.70.2.10", "Samba on Debian 13", "medium", ["office", "storage"]),
    ("office-wifi-01", "10.70.3.10", "UniFi Controller", "medium", ["office", "network"]),
    ("hr-app-01", "10.80.1.10", "Ubuntu 24.04 LTS", "medium", ["internal", "hr"]),
    ("finance-app-01", "10.80.2.10", "Ubuntu 24.04 LTS", "high", ["internal", "finance"]),
    ("crm-app-01", "10.80.3.10", "Ubuntu 24.04 LTS", "medium", ["internal", "crm"]),
    ("wiki-app-01", "10.80.4.10", "Ubuntu 24.04 LTS", "low", ["internal"]),
    ("helpdesk-app-01", "10.80.5.10", "Ubuntu 24.04 LTS", "medium", ["internal"]),
    ("legacy-erp-01", "10.90.1.10", "Windows Server 2019", "critical", ["legacy", "internal"]),
    ("legacy-erp-02", "10.90.1.11", "Windows Server 2019", "high", ["legacy", "internal"]),
    ("legacy-mail-01", "10.90.2.10", "Debian 12", "high", ["legacy", "mail"]),
    ("legacy-report-01", "10.90.3.10", "CentOS Stream 9", "medium", ["legacy"]),
    ("lab-windows-01", "10.100.1.10", "Windows Server 2022", "low", ["lab"]),
    ("lab-linux-01", "10.100.1.11", "Ubuntu 24.04 LTS", "low", ["lab"]),
    ("lab-k8s-01", "10.100.2.10", "Talos Linux", "medium", ["lab", "k8s"]),
    ("lab-k8s-02", "10.100.2.11", "Talos Linux", "medium", ["lab", "k8s"]),
]

VULN_TEMPLATES = [
    ("SQL Injection in search endpoint", "CVE-2026-12345", "CWE-89", 9.8, "A05", "/api/v1/search"),
    ("Reflected Cross-Site Scripting", "CVE-2026-22014", "CWE-79", 6.1, "A05", "/account/profile"),
    ("OS Command Injection in export job", "CVE-2026-31102", "CWE-78", 9.1, "A05", "/admin/export"),
    ("Broken Object Level Authorization", "CVE-2026-40021", "CWE-639", 8.1, "A01", "/api/v1/invoices/{id}"),
    ("Server-Side Request Forgery", "CVE-2026-41177", "CWE-918", 8.6, "A01", "/api/v1/webhooks/test"),
    ("Path Traversal in document download", "CVE-2026-30991", "CWE-22", 7.5, "A01", "/files/download"),
    ("Outdated OpenSSL with known memory flaw", "CVE-2026-50001", "CWE-327", 7.4, "A03", "libssl3"),
    ("Vulnerable transitive npm dependency", "CVE-2026-51002", "CWE-1104", 5.3, "A03", "package-lock.json"),
    ("Missing Content-Security-Policy header", None, "CWE-693", 4.3, "A02", "/"),
    ("Directory listing enabled on static assets", None, "CWE-548", 5.3, "A02", "/static/"),
    ("Hard-coded database credential in config", None, "CWE-798", 7.8, "A02", "config/database.yml"),
    ("Unrestricted CORS origin reflection", None, "CWE-942", 5.8, "A02", "/api/v1"),
    ("Weak TLS cipher suites enabled", None, "CWE-326", 5.9, "A04", "tls:443"),
    ("JWT signed without expiry validation", None, "CWE-613", 8.8, "A07", "/api/v1/auth"),
    ("Default admin credentials on management UI", None, "CWE-1392", 9.4, "A07", "/admin"),
    ("Session fixation in login flow", None, "CWE-384", 7.1, "A07", "/api/v1/auth/login"),
    ("Insecure deserialization of cache payload", "CVE-2026-61003", "CWE-502", 8.2, "A08", "/api/v1/session"),
    ("Unpinned GitHub Action used in workflow", None, "CWE-829", 6.5, "A03", ".github/workflows/deploy.yml"),
    ("Missing audit logging on permission changes", None, "CWE-778", 5.4, "A09", "/api/v1/users/{id}"),
    ("Unhandled exception leaks stack trace", None, "CWE-209", 5.3, "A10", "/api/v1/reports"),
]

SCANNERS = ["trivy", "zap", "manual"]


def _seed_alerts(rng: random.Random, assets: list[Asset], now: datetime) -> list[Alert]:
    alerts: list[Alert] = []
    rules = [
        ("R1", "high", "Brute-force login attempts", {"source_ip": "203.0.113.10", "failures": 8, "threshold": 5}),
        ("R2", "critical", "Impossible travel detected", {"user": "m.chen", "from_country": "MA", "to_country": "FR", "minutes_between": 18}),
        ("R3", "medium", "Off-hours permission change", {"user": "svc-deploy", "changes": 2}),
        ("R4", "medium", "Request rate anomaly", {"count": 1840, "baseline_hourly": 42.5, "threshold": 425}),
    ]
    for index in range(14):
        rule_id, severity, title, details = rules[index % len(rules)]
        asset = assets[(index * 3) % len(assets)]
        created = now - timedelta(days=index // 2, hours=rng.randint(1, 20))
        source_key = (
            f"ip:{details['source_ip']}" if rule_id == "R1"
            else f"user:{details.get('user', 'asset-rate')}" if rule_id in {"R2", "R3"}
            else "asset-rate"
        )
        alerts.append(
            Alert(
                asset_id=asset.id,
                rule_id=rule_id,
                severity=severity,
                title=f"{title} on {asset.hostname}",
                details=details,
                source_key=source_key,
                count=rng.randint(1, 4),
                is_acknowledged=index >= 9,
                acknowledged_by=None,
                acknowledged_at=(created + timedelta(hours=1)) if index >= 9 else None,
                first_seen_at=created,
                last_seen_at=created,
                created_at=created,
            )
        )
    return alerts


async def seed(with_alerts: bool = False, reset: bool = False) -> None:
    settings = Settings()
    database = Database(settings.database_url)
    await database.create_all()
    now = datetime.now(UTC)
    rng = random.Random(20261223)

    async with database.session_factory() as session:
        existing_users = (await session.execute(select(func.count()).select_from(User))).scalar_one()
        if existing_users and not reset:
            print("Database already contains users; pass --reset to re-seed.")
            await database.dispose()
            return
        if reset:
            for model in (AuditEvent, LogEvent, Alert, Finding, RefreshToken, Asset, User):
                await session.execute(delete(model))
            await session.commit()

        users: list[User] = []
        for email, password, role, full_name in DEMO_USERS:
            user = User(email=email, full_name=full_name, password_hash=hash_password(password), role=role, is_active=True)
            session.add(user)
            users.append(user)
        await session.flush()
        owners = [user for user in users if user.role in {"admin", "analyst"}]
        admin = users[0]

        assets: list[Asset] = []
        for hostname, ip, os_name, criticality, tags in ASSET_BLUEPRINTS:
            asset = Asset(
                hostname=hostname,
                ip=ip,
                os=os_name,
                criticality=criticality,
                owner_id=rng.choice(owners).id,
                tags=tags,
                created_at=now - timedelta(days=45),
                updated_at=now - timedelta(days=45),
            )
            session.add(asset)
            assets.append(asset)
        await session.flush()

        findings: list[Finding] = []
        total_target = 300
        index = 0
        while len(findings) < total_target:
            asset = assets[index % len(assets)]
            template = VULN_TEMPLATES[(index * 7 + rng.randint(0, 4)) % len(VULN_TEMPLATES)]
            title, cve_id, cwe, cvss, owasp, path = template
            fingerprint = compute_fingerprint(cve_id=cve_id, asset_id=asset.id, path=path, title=title)
            if any(f.fingerprint == fingerprint for f in findings):
                # Vary title/path slightly so the same CVE can legitimately appear on more assets.
                path = f"{path}?instance={index}"
                fingerprint = compute_fingerprint(cve_id=cve_id, asset_id=asset.id, path=path, title=title)
                if any(f.fingerprint == fingerprint for f in findings):
                    index += 1
                    continue
            if cvss >= 9.0:
                severity = "critical"
            elif cvss >= 7.0:
                severity = "high"
            elif cvss >= 4.0:
                severity = "medium"
            else:
                severity = "low"
            if cvss < 4.0 and rng.random() < 0.25:
                severity = "info"
            first_seen = now - timedelta(days=rng.randint(0, 29), hours=rng.randint(0, 23))
            state = rng.choices(
                ["open", "triaged", "in_progress", "mitigated", "accepted_risk"],
                weights=[48, 16, 12, 18, 6],
            )[0]
            mitigated_at = None
            if state == "mitigated":
                span = rng.randint(2, 96)
                mitigated_at = min(now, first_seen + timedelta(hours=span))
            description = (
                f"{title} detected in {path or 'the asset configuration'}. "
                "Review the scanner evidence and apply the vendor or configuration remediation."
            )
            owasp_code = owasp or classify([cwe], title) or (map_cwe(cwe) or "A06")
            finding = Finding(
                asset_id=asset.id,
                title=title,
                description=description,
                cve_id=cve_id,
                cwe_ids=[cwe],
                cvss_score=cvss,
                cvss_vector="CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N" if cvss >= 9 else "CVSS:4.0/AV:N/AC:L/AT:P/PR:L/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N",
                severity=severity,
                owasp_category=owasp_code,
                state=state,
                fingerprint=fingerprint,
                path=path,
                scanner=rng.choice(SCANNERS),
                first_seen=first_seen,
                last_seen=min(now, first_seen + timedelta(days=rng.randint(0, 4))),
                sla_due_at=compute_sla_due(first_seen, severity),
                mitigated_at=mitigated_at,
                created_at=first_seen,
                updated_at=mitigated_at or first_seen,
            )
            session.add(finding)
            findings.append(finding)
            index += 1
        await session.flush()

        if with_alerts:
            alerts = _seed_alerts(rng, assets, now)
            session.add_all(alerts)
            session.add(
                Alert(
                    asset_id=assets[0].id,
                    rule_id="R1",
                    severity="high",
                    title="Brute-force login attempts from 203.0.113.10",
                    details={"source_ip": "203.0.113.10", "failures": 6, "threshold": 5},
                    source_key="ip:203.0.113.10",
                    count=1,
                    is_acknowledged=False,
                    first_seen_at=now - timedelta(hours=2),
                    last_seen_at=now - timedelta(hours=2),
                    created_at=now - timedelta(hours=2),
                )
            )
            # A few realistic raw log events for the log viewer.
            for offset in range(6):
                session.add(
                    LogEvent(
                        asset_id=assets[0].id,
                        timestamp=now - timedelta(minutes=40 + offset),
                        level="warning" if offset % 2 else "info",
                        message=f"POST /api/v1/auth/login from 203.0.113.10 (attempt {offset + 1})",
                        user="admin@sentinelops.dev",
                        source_ip="203.0.113.10",
                        country="MA",
                        event_type="login_failed" if offset % 2 else "request",
                        created_at=now - timedelta(minutes=40 + offset),
                    )
                )

        await session.flush()
        await append_audit(
            session,
            None,
            actor=admin,
            action="system.seed",
            entity_type="system",
            entity_id="demo",
            diff={
                "users": len(users),
                "assets": len(assets),
                "findings": len(findings),
                "with_alerts": with_alerts,
            },
            ip="127.0.0.1",
        )
        await session.commit()
        alert_count = 0
        if with_alerts:
            alert_count = (await session.execute(select(func.count()).select_from(Alert))).scalar_one()
        print(
            f"Seeded {len(users)} users, {len(assets)} assets, {len(findings)} findings, "
            f"{alert_count} alerts."
        )
        print("Demo accounts:")
        for email, password, role, _name in DEMO_USERS:
            print(f"  {role:7s} {email} / {password}")

    await database.dispose()


def main() -> None:
    parser = argparse.ArgumentParser(description="Seed SentinelOps demo data")
    parser.add_argument("--with-alerts", action="store_true", help="also seed alerts and raw log events")
    parser.add_argument("--reset", action="store_true", help="delete existing rows before seeding")
    args = parser.parse_args()
    asyncio.run(seed(with_alerts=args.with_alerts, reset=args.reset))


if __name__ == "__main__":
    main()
