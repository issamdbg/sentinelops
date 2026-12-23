"""OWASP Top 10:2025 category mapping (CWE → category + text heuristics)."""

from __future__ import annotations

import re

# OWASP Top 10:2025 (includes the two new 2025 categories: A02 Security Misconfiguration
# and A03 Software Supply Chain Failures, plus A10 Mishandling of Exceptional Conditions).
OWASP_2025: dict[str, str] = {
    "A01": "A01:2025 - Broken Access Control",
    "A02": "A02:2025 - Security Misconfiguration",
    "A03": "A03:2025 - Software Supply Chain Failures",
    "A04": "A04:2025 - Cryptographic Failures",
    "A05": "A05:2025 - Injection",
    "A06": "A06:2025 - Insecure Design",
    "A07": "A07:2025 - Authentication Failures",
    "A08": "A08:2025 - Software or Data Integrity Failures",
    "A09": "A09:2025 - Security Logging & Alerting Failures",
    "A10": "A10:2025 - Mishandling of Exceptional Conditions",
}

DEFAULT_CATEGORY = "A06"

# CWE → OWASP Top 10:2025 category code.
CWE_TO_OWASP: dict[int, str] = {
    # A01 Broken Access Control
    22: "A01", 23: "A01", 35: "A01", 59: "A01", 200: "A01", 201: "A01", 219: "A01",
    264: "A01", 275: "A01", 276: "A01", 284: "A01", 285: "A01", 352: "A01", 359: "A01",
    377: "A01", 402: "A01", 425: "A01", 441: "A01", 497: "A01", 538: "A01", 540: "A01",
    548: "A01", 639: "A01", 668: "A01", 770: "A01", 862: "A01", 863: "A01",
    918: "A01", 1275: "A01",
    # A02 Security Misconfiguration
    2: "A02", 11: "A02", 13: "A02", 15: "A02", 16: "A02", 260: "A02", 315: "A02",
    489: "A02", 526: "A02", 547: "A02", 611: "A02", 614: "A02", 649: "A02",
    776: "A02", 942: "A02", 1004: "A02", 1021: "A02", 1032: "A02", 1173: "A02",
    # A03 Software Supply Chain Failures
    494: "A03", 829: "A03", 1104: "A03", 1329: "A03", 1357: "A03", 1395: "A03",
    # A04 Cryptographic Failures
    261: "A04", 310: "A04", 319: "A04", 320: "A04", 322: "A04", 323: "A04", 324: "A04",
    325: "A04", 326: "A04", 327: "A04", 328: "A04", 329: "A04", 330: "A04", 331: "A04",
    335: "A04", 336: "A04", 337: "A04", 338: "A04", 340: "A04", 347: "A04", 523: "A04",
    759: "A04", 760: "A04", 780: "A04", 1240: "A04",
    # A05 Injection
    20: "A05", 74: "A05", 75: "A05", 77: "A05", 78: "A05", 79: "A05", 80: "A05",
    83: "A05", 87: "A05", 88: "A05", 89: "A05", 90: "A05", 91: "A05", 93: "A05",
    94: "A05", 95: "A05", 96: "A05", 97: "A05", 98: "A05", 113: "A05", 116: "A05",
    470: "A05", 643: "A05", 644: "A05", 652: "A05", 917: "A05", 943: "A05", 1336: "A05",
    # A06 Insecure Design
    183: "A06", 256: "A06", 257: "A06", 266: "A06", 269: "A06", 280: "A06",
    312: "A06", 313: "A06", 316: "A06", 419: "A06", 434: "A06", 444: "A06",
    451: "A06", 472: "A06", 501: "A06", 522: "A06", 525: "A06", 539: "A06", 579: "A06",
    598: "A06", 602: "A06", 603: "A06", 646: "A06", 650: "A06",
    653: "A06", 656: "A06", 657: "A06", 799: "A06", 807: "A06", 840: "A06", 841: "A06",
    927: "A06", 1176: "A06",
    # A07 Authentication Failures
    255: "A07", 259: "A07", 287: "A07", 288: "A07", 290: "A07", 294: "A07", 295: "A07",
    297: "A07", 300: "A07", 302: "A07", 304: "A07", 306: "A07", 307: "A07", 308: "A07",
    346: "A07", 384: "A07", 521: "A07", 613: "A07", 620: "A07", 640: "A07", 798: "A07",
    804: "A07", 916: "A07", 1391: "A07",
    # A08 Software or Data Integrity Failures
    345: "A08", 353: "A08", 426: "A08", 427: "A08", 502: "A08", 565: "A08", 784: "A08",
    913: "A08", 1325: "A08",
    # A09 Security Logging & Alerting Failures
    117: "A09", 223: "A09", 224: "A09", 311: "A09", 532: "A09", 576: "A09",
    756: "A09", 778: "A09", 1178: "A09", 1326: "A09",
    # A10 Mishandling of Exceptional Conditions
    209: "A10", 248: "A10", 369: "A10", 390: "A10", 391: "A10", 392: "A10", 394: "A10",
    396: "A10", 397: "A10", 703: "A10", 754: "A10", 755: "A10", 1064: "A10", 1068: "A10",
}


def label_for(code: str) -> str:
    return OWASP_2025.get((code or "").upper()[:3], OWASP_2025[DEFAULT_CATEGORY])


def parse_cwe(value: str | int) -> int | None:
    """Accept ``89``, ``"89"``, ``"CWE-89"`` and return the numeric id."""
    if isinstance(value, int):
        return value if value > 0 else None
    match = re.search(r"(\d+)", str(value or ""))
    return int(match.group(1)) if match else None


def map_cwe(value: str | int) -> str | None:
    number = parse_cwe(value)
    if number is None:
        return None
    return CWE_TO_OWASP.get(number)


def map_cwes(values: list[str] | list[int] | None) -> str | None:
    for value in values or []:
        code = map_cwe(value)
        if code:
            return code
    return None


_TEXT_HINTS: list[tuple[tuple[str, ...], str]] = [
    (("sql injection", "sqli", "cross site scripting", "xss", "command injection",
      "code injection", "os command", "ldap injection", "xpath injection", "template injection"), "A05"),
    (("missing anti-clickjacking", "x-content-type-options", "content security policy",
      "strict-transport-security", "referrer policy", "directory browsing", "server leak",
      "information disclosure", "cookie without", "cors misconfiguration", "debug enabled",
      "http trace", "insecure http methods"), "A02"),
    (("broken access control", "idor", "insecure direct object", "csrf", "path traversal",
      "directory traversal", "forced browsing", "missing function level"), "A01"),
    (("outdated component", "vulnerable component", "supply chain", "dependency confusion",
      "typosquatting", "unpinned dependency"), "A03"),
    (("weak cipher", "weak hash", "cleartext", "tls", "ssl", "certificate", "cryptographic",
      "sensitive data exposure"), "A04"),
    (("authentication", "weak password", "session fixation", "session id", "login", "mfa",
      "default credential"), "A07"),
    (("deserialization", "unsigned update", "software integrity", "ci/cd trust"), "A08"),
    (("missing audit", "insufficient logging", "log injection", "monitoring"), "A09"),
    (("unhandled exception", "stack trace", "error handling", "fail open", "improper error"), "A10"),
]


def map_text_hint(text: str | None) -> str | None:
    """Best-effort keyword mapping used for scanner alerts that carry no CWE id."""
    lowered = (text or "").lower()
    for keywords, code in _TEXT_HINTS:
        if any(keyword in lowered for keyword in keywords):
            return code
    return None


def classify(cwe_ids: list[str] | None = None, text_hint: str | None = None) -> str:
    """Resolve the OWASP Top 10:2025 category from CWE ids, falling back to text hints."""
    code = map_cwes(cwe_ids) or map_text_hint(text_hint)
    return code or DEFAULT_CATEGORY
