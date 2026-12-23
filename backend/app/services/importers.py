"""Defensive scanner importers: Trivy JSON, OWASP ZAP baseline JSON and a generic schema.

SentinelOps only parses files produced by the organization's own scanners. It never performs
network scanning, exploitation or any other offensive action.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlparse

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
CWE_RE = re.compile(r"(\d+)")
TAG_RE = re.compile(r"<[^>]+>")
OWASP_CODES = {f"A{i:02d}" for i in range(1, 11)}

MAX_DESCRIPTION = 5000
MAX_TITLE = 300


class ImportParseError(ValueError):
    """Raised when an uploaded scan payload does not match the expected shape."""


@dataclass
class NormalizedFinding:
    title: str
    asset_hostname: str
    description: str = ""
    cve_id: str | None = None
    cwe_ids: list[str] = field(default_factory=list)
    cvss_score: float | None = None
    cvss_vector: str | None = None
    severity_hint: str | None = None
    owasp_category: str | None = None
    path: str | None = None
    scanner: str = "generic"


@dataclass
class ParsedImport:
    scanner: str
    scan_date: datetime
    findings: list[NormalizedFinding]


def _parse_scan_date(value: Any) -> datetime:
    if value in (None, ""):
        return datetime.now(UTC)
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=UTC)
    try:
        text = str(value).strip().replace("Z", "+00:00")
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise ImportParseError(f"invalid scan_date: {value!r}") from exc
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _clean_text(value: Any, limit: int) -> str:
    if value is None:
        return ""
    text = TAG_RE.sub(" ", str(value))
    text = re.sub(r"\s+", " ", text).strip()
    return text[:limit]


def _normalize_cve(value: Any) -> str | None:
    if not value:
        return None
    text = str(value).strip().upper()
    if not CVE_RE.match(text):
        raise ImportParseError(f"invalid CVE identifier: {value!r}")
    return text


def _normalize_cwes(values: Any) -> list[str]:
    if values in (None, ""):
        return []
    if isinstance(values, (str, int)):
        values = [values]
    result: list[str] = []
    for value in values if isinstance(values, (list, tuple, set)) else []:
        if value is None:
            continue
        raw = str(value).strip()
        if raw.startswith("-"):
            continue
        match = CWE_RE.search(raw)
        if match and int(match.group(1)) > 0:
            cwe = f"CWE-{int(match.group(1))}"
            if cwe not in result:
                result.append(cwe)
    return result


def _normalize_cvss(value: Any) -> tuple[float | None, str | None]:
    if value is None or value == "":
        return None, None
    if isinstance(value, dict):
        return None, None
    try:
        score = float(value)
    except (TypeError, ValueError) as exc:
        raise ImportParseError(f"invalid cvss score: {value!r}") from exc
    if not 0.0 <= score <= 10.0:
        raise ImportParseError(f"cvss score out of range: {value!r}")
    return score, None


def _ensure_dict(payload: Any) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise ImportParseError("scan payload must be a JSON object")
    return payload


# --------------------------------------------------------------------- generic


def parse_generic(payload: Any) -> ParsedImport:
    data = _ensure_dict(payload)
    findings_raw = data.get("findings")
    if not isinstance(findings_raw, list):
        raise ImportParseError("generic payload must contain a 'findings' list")
    default_hostname = data.get("asset_hostname")
    scan_date = _parse_scan_date(data.get("scan_date"))
    findings: list[NormalizedFinding] = []

    for index, item in enumerate(findings_raw):
        if not isinstance(item, dict):
            raise ImportParseError(f"findings[{index}] must be an object")
        title = _clean_text(item.get("title"), MAX_TITLE)
        if not title:
            raise ImportParseError(f"findings[{index}].title is required")
        hostname = str(item.get("asset_hostname") or default_hostname or "").strip()
        if not hostname:
            raise ImportParseError(f"findings[{index}].asset_hostname is required")
        cvss_score, cvss_vector = _normalize_cvss(item.get("cvss"))
        if cvss_vector is None and item.get("cvss_vector"):
            cvss_vector = _clean_text(item.get("cvss_vector"), 255)
        owasp = item.get("owasp") or item.get("owasp_category")
        owasp_code: str | None = None
        if owasp:
            candidate = str(owasp).strip().upper()[:3]
            if candidate not in OWASP_CODES:
                raise ImportParseError(f"findings[{index}].owasp is not a valid category")
            owasp_code = candidate
        findings.append(
            NormalizedFinding(
                title=title,
                asset_hostname=hostname,
                description=_clean_text(item.get("description"), MAX_DESCRIPTION),
                cve_id=_normalize_cve(item.get("cve") or item.get("cve_id")),
                cwe_ids=_normalize_cwes(item.get("cwe") or item.get("cwe_ids")),
                cvss_score=cvss_score,
                cvss_vector=cvss_vector,
                severity_hint=item.get("severity"),
                owasp_category=owasp_code,
                path=_clean_text(item.get("path"), 512) or None,
                scanner="generic",
            )
        )
    return ParsedImport(scanner="generic", scan_date=scan_date, findings=findings)


# ----------------------------------------------------------------------- trivy


def _trivy_cvss(vuln: dict[str, Any]) -> tuple[float | None, str | None]:
    scores: list[float] = []
    vector: str | None = None
    cvss = vuln.get("CVSS")
    if isinstance(cvss, dict):
        for source in cvss.values():
            if not isinstance(source, dict):
                continue
            for key in ("V3Score", "V2Score", "V4Score"):
                value = source.get(key)
                if isinstance(value, (int, float)):
                    scores.append(float(value))
            for key in ("V3Vector", "V2Vector", "V4Vector"):
                if vector is None and source.get(key):
                    vector = str(source[key])[:255]
    for key in ("CVSS4Score", "CVSS3Score", "CVSSScore"):
        value = vuln.get(key)
        if isinstance(value, (int, float)):
            scores.append(float(value))
    if not scores:
        return None, vector
    return max(scores), vector


def parse_trivy(payload: Any) -> ParsedImport:
    data = _ensure_dict(payload)
    results = data.get("Results") or []
    if not isinstance(results, list):
        raise ImportParseError("Trivy payload 'Results' must be a list")
    hostname = str(data.get("asset_hostname") or data.get("ArtifactName") or "").strip()
    if not hostname:
        raise ImportParseError("Trivy payload needs 'asset_hostname' or 'ArtifactName'")
    scan_date = _parse_scan_date(data.get("CreatedAt") or data.get("scan_date"))
    findings: list[NormalizedFinding] = []

    for result in results:
        if not isinstance(result, dict):
            continue
        target = result.get("Target") or result.get("Class") or None
        for vuln in result.get("Vulnerabilities") or []:
            if not isinstance(vuln, dict):
                continue
            vuln_id = str(vuln.get("VulnerabilityID") or "").strip().upper()
            cve_id = vuln_id if CVE_RE.match(vuln_id) else None
            title = _clean_text(vuln.get("Title") or vuln_id or "Trivy vulnerability", MAX_TITLE)
            score, vector = _trivy_cvss(vuln)
            findings.append(
                NormalizedFinding(
                    title=title,
                    asset_hostname=hostname,
                    description=_clean_text(vuln.get("Description"), MAX_DESCRIPTION),
                    cve_id=cve_id,
                    cwe_ids=_normalize_cwes(vuln.get("CweIDs")),
                    cvss_score=score,
                    cvss_vector=vector
                    or (str(vuln.get("CVSSVector"))[:255] if vuln.get("CVSSVector") else None),
                    severity_hint=str(vuln.get("Severity") or "").lower() or None,
                    path=_clean_text(target, 512) or None,
                    scanner="trivy",
                )
            )
    return ParsedImport(scanner="trivy", scan_date=scan_date, findings=findings)


# ------------------------------------------------------------------------- zap

_ZAP_RISK = {"0": "info", "1": "low", "2": "medium", "3": "high"}


def _zap_hostname(site_name: str) -> str:
    text = (site_name or "").strip()
    if not text:
        return ""
    if "://" in text:
        return (urlparse(text).hostname or "").strip()
    return text.split("/")[0].split(":")[0].strip()


def parse_zap(payload: Any) -> ParsedImport:
    data = _ensure_dict(payload)
    sites = data.get("site")
    if sites is None:
        raise ImportParseError("ZAP payload must contain a 'site' list")
    if isinstance(sites, dict):
        sites = [sites]
    if not isinstance(sites, list):
        raise ImportParseError("ZAP payload 'site' must be a list")
    override = data.get("asset_hostname")
    scan_date = _parse_scan_date(data.get("scan_date") or data.get("@generated"))
    findings: list[NormalizedFinding] = []

    for site in sites:
        if not isinstance(site, dict):
            continue
        site_name = str(site.get("@name") or site.get("name") or "")
        hostname = str(override or _zap_hostname(site_name)).strip()
        if not hostname:
            raise ImportParseError("could not determine the asset hostname from ZAP 'site.@name'")
        alerts = site.get("alerts") or []
        if not isinstance(alerts, list):
            continue
        for alert in alerts:
            if not isinstance(alert, dict):
                continue
            title = _clean_text(alert.get("alert") or alert.get("name") or "ZAP alert", MAX_TITLE)
            raw_risk = alert.get("riskcode") if alert.get("riskcode") is not None else alert.get("risk", "0")
            hint = _ZAP_RISK.get(str(raw_risk), None)
            cwe_raw = alert.get("cweid")
            cwe_ids = _normalize_cwes([cwe_raw] if cwe_raw not in (None, "", "0", -1) else [])
            description = _clean_text(alert.get("desc") or alert.get("description"), MAX_DESCRIPTION)
            instances = alert.get("instances") or []
            if not isinstance(instances, list) or not instances:
                instances = [{}]
            for instance in instances:
                instance_path = None
                if isinstance(instance, dict):
                    instance_path = instance.get("uri") or instance.get("url")
                findings.append(
                    NormalizedFinding(
                        title=title,
                        asset_hostname=hostname,
                        description=description,
                        cve_id=None,
                        cwe_ids=list(cwe_ids),
                        cvss_score=None,
                        cvss_vector=None,
                        severity_hint=hint,
                        path=_clean_text(instance_path, 512) or None,
                        scanner="zap",
                    )
                )
    return ParsedImport(scanner="zap", scan_date=scan_date, findings=findings)


def parse_import(scanner: str, payload: Any) -> ParsedImport:
    scanner = scanner.lower()
    if scanner == "trivy":
        return parse_trivy(payload)
    if scanner == "zap":
        return parse_zap(payload)
    if scanner == "generic":
        return parse_generic(payload)
    raise ImportParseError(f"unsupported scanner: {scanner!r}")
