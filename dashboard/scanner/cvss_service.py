"""
Real-Time CVSS Scoring Service

Provides:
- Official pure-Python CVSS v3.1, v3.0, and v2.0 vector parsing and base score calculation
  (plus CVSS v4.0 vector parsing and API baseScore handling).
- Live multi-source vulnerability score lookup with short-TTL caching:
  1. NVD REST API v2.0 (optional NVD_API_KEY)
  2. CVE.org / CVEAWG API v5 (CNA + ADP containers)
  3. CIRCL CVE API (v5 & legacy v4 formats)
  4. OSV.dev API (for GHSA / PYSEC / ecosystem IDs, with CVE alias follow-through)
- Verified offline CVE fallbacks and defensible CVSS v3.1 baseline vector estimation
  for local/configuration findings without a CVE ID.
- Database refresh, severity synchronization, and aggregate summary helpers.
"""

from __future__ import annotations

import logging
import math
import os
import re
import threading
import time
from typing import Any, Dict, Iterable, List, Optional, Tuple

import requests
from django.conf import settings
from django.utils import timezone

logger = logging.getLogger(__name__)

# Official public API endpoints
NVD_CVE_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CVE_ORG_API_URL = "https://cveawg.mitre.org/api/cve"
CIRCL_CVE_API_URL = "https://cve.circl.lu/api/cve"
OSV_VULN_API_URL = "https://api.osv.dev/v1/vulns"

# Regex identifiers
CVE_ID_PATTERN = re.compile(r"\b(CVE-\d{4}-\d{4,})\b", re.IGNORECASE)
OSV_ID_PATTERN = re.compile(
    r"\b((?:GHSA|PYSEC|RUSTSEC|GO|OSV|DSA|USN|RHSA|ALSA|ELSA|DEBIAN|UBUNTU)-[A-Za-z0-9-]+)\b",
    re.IGNORECASE,
)

# CVSS v3.x Base Metric Weights (FIRST.org CVSS v3.1 Specification)
_V3_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
_V3_AC = {"L": 0.77, "H": 0.44}
_V3_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_V3_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.50}
_V3_UI = {"N": 0.85, "R": 0.62}
_V3_CIA = {"H": 0.56, "L": 0.22, "N": 0.00}

# CVSS v2.0 Base Metric Weights (FIRST.org CVSS v2.0 Specification)
_V2_AV = {"L": 0.395, "A": 0.646, "N": 1.0}
_V2_AC = {"H": 0.35, "M": 0.61, "L": 0.71}
_V2_AU = {"M": 0.45, "S": 0.56, "N": 0.704}
_V2_CIA = {"N": 0.0, "P": 0.275, "C": 0.660}

# Human-readable labels for CVSS sources
CVSS_SOURCE_LABELS = {
    "nvd": "NVD Live",
    "cve_org": "CVE.org Live",
    "circl": "CIRCL Live",
    "osv": "OSV Live",
    "vulners": "Vulners Live",
    "local_cve": "Local CVE DB",
    "vector": "CVSS Vector",
    "estimated": "Baseline Est.",
    "manual": "Manual Calc",
}

# Verified NVD CVSS v3.1 vectors used ONLY as offline fallback when live APIs
# cannot be reached for CVEs embedded in this repository's built-in databases.
_OFFLINE_KNOWN_CVE_VECTORS: Dict[str, str] = {
    "CVE-2021-34527": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",  # PrintNightmare - 8.8 High
    "CVE-2017-0144": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",   # EternalBlue - 8.8 High
    "CVE-2019-0708": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",   # BlueKeep - 9.8 Critical
    "CVE-2018-15473": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",  # OpenSSH enum - 5.3 Medium
    "CVE-2021-41773": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",  # Apache path traversal - 7.5 High
    "CVE-2019-9511": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",   # HTTP/2 Data Dribble - 7.5 High
}

# Baseline CVSS v3.1 vectors for non-CVE local/configuration/network findings.
# Ordered from most specific to most generic.
_BASELINE_PATTERN_VECTORS: List[Tuple[Tuple[str, ...], str]] = [
    (("printnightmare", "print spooler"), "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"),
    (("eternalblue", "ms17-010"), "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"),
    (("bluekeep",), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    (("smbv1", "smb protocol version 1"), "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    (("telnet",), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
    (("redis", "without authentication"), "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    (("alwaysinstallelevated",), "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"),
    (("world-writable system directory",), "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"),
    (("windows defender real-time protection disabled", "defender real-time"), "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H"),
    (("outdated windows operating system",), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
    (("remote code execution", "arbitrary code", "command execution"), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    (("sql injection",), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    (("privilege escalation", "elevation of privilege", "authentication bypass"), "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"),
    (("user account control", "uac"), "CVSS:3.1/AV:L/AC:L/PR:L/UI:R/S:U/C:H/I:H/A:N"),
    (("automatic updates disabled",), "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:L"),
    (("ftp anonymous",), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
    (("mysql exposed",), "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:N/A:N"),
    (("default community strings", "snmp"), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
    (("insecure service exposed",), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
    ((".env", ".git/", "wp-config.php", "config.php"), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
    (("sensitive file exposed", "robots.txt", "sitemap.xml"), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
    (("missing hsts", "missing x-content-type-options", "missing x-frame-options", "missing content-security-policy"), "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N"),
    (("information disclosure in ",), "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"),
    (("cross-site scripting", "xss"), "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"),
    (("denial of service", " dos "), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"),
    (("information disclosure", "information leak"), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
]

# Fallback baseline vectors by qualitative severity
_SEVERITY_FALLBACK_VECTORS: Dict[str, str] = {
    "critical": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",  # 9.8
    "high": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",      # 7.5
    "medium": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",    # 5.3
    "low": "CVSS:3.1/AV:L/AC:H/PR:L/UI:R/S:U/C:L/I:N/A:N",       # 2.5
}

# Thread-safe in-memory TTL cache for live lookups
_cache_lock = threading.Lock()
_live_cache: Dict[str, Tuple[float, Dict[str, Any]]] = {}


def _get_cache_ttl() -> int:
    try:
        return int(getattr(settings, "CVSS_CACHE_TTL_SECONDS", os.environ.get("CVSS_CACHE_TTL_SECONDS", 900)))
    except (TypeError, ValueError):
        return 900


def _get_request_timeout() -> float:
    try:
        return float(getattr(settings, "CVSS_REQUEST_TIMEOUT", os.environ.get("CVSS_REQUEST_TIMEOUT", 8.0)))
    except (TypeError, ValueError):
        return 8.0


def _get_nvd_api_key() -> Optional[str]:
    key = getattr(settings, "NVD_API_KEY", None) or os.environ.get("NVD_API_KEY")
    return key.strip() if isinstance(key, str) and key.strip() else None


def clear_cvss_cache() -> None:
    """Clear the in-memory real-time CVSS lookup cache."""
    with _cache_lock:
        _live_cache.clear()


def _cache_get(key: str) -> Optional[Dict[str, Any]]:
    ttl = _get_cache_ttl()
    if ttl <= 0:
        return None
    now = time.monotonic()
    with _cache_lock:
        entry = _live_cache.get(key)
        if not entry:
            return None
        expires_at, data = entry
        if now >= expires_at:
            del _live_cache[key]
            return None
        return dict(data)


def _cache_set(key: str, data: Dict[str, Any], ttl_override: Optional[int] = None) -> None:
    ttl = _get_cache_ttl() if ttl_override is None else ttl_override
    if ttl <= 0:
        return
    with _cache_lock:
        _live_cache[key] = (time.monotonic() + ttl, dict(data))


def parse_cvss_score(value: Any) -> Optional[float]:
    """Safely parse a CVSS score to a float in [0.0, 10.0], rounded to 1 decimal place."""
    if value is None or isinstance(value, bool):
        return None
    try:
        score = float(value)
    except (TypeError, ValueError):
        return None
    if math.isnan(score) or math.isinf(score):
        return None
    score = max(0.0, min(10.0, score))
    return round(score, 1)


def score_to_severity(score: Optional[float]) -> str:
    """Map a numeric CVSS base score to the model severity band."""
    parsed = parse_cvss_score(score)
    if parsed is None or parsed <= 0.0:
        return "unknown"
    if parsed >= 9.0:
        return "critical"
    if parsed >= 7.0:
        return "high"
    if parsed >= 4.0:
        return "medium"
    return "low"


def get_cvss_source_label(source: Optional[str]) -> str:
    """Return a human-readable label for a CVSS score source."""
    if not source:
        return "Unscored"
    return CVSS_SOURCE_LABELS.get(source, source.replace("_", " ").title())


def get_cvss_badge_class(score: Optional[float]) -> str:
    """Return Bootstrap badge classes for a CVSS score."""
    parsed = parse_cvss_score(score)
    if parsed is None or parsed <= 0.0:
        return "bg-secondary text-white"
    if parsed >= 9.0:
        return "bg-danger text-white"
    if parsed >= 7.0:
        return "bg-warning text-dark"
    if parsed >= 4.0:
        return "bg-info text-dark"
    return "bg-success text-white"


def normalize_cve_id(identifier: Optional[str]) -> Optional[str]:
    """Extract a canonical CVE-YYYY-NNNN identifier if present."""
    if not identifier or not isinstance(identifier, str):
        return None
    match = CVE_ID_PATTERN.search(identifier)
    return match.group(1).upper() if match else None


def normalize_osv_id(identifier: Optional[str]) -> Optional[str]:
    """Extract an OSV/advisory identifier (e.g., GHSA-..., PYSEC-...) if present."""
    if not identifier or not isinstance(identifier, str):
        return None
    match = OSV_ID_PATTERN.search(identifier)
    return match.group(1) if match else None


def _roundup_v31(value: float) -> float:
    """Official FIRST.org CVSS v3.1 Roundup function (integer-scaled)."""
    int_input = round(value * 100000)
    if int_input % 10000 == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


def _roundup_v30(value: float) -> float:
    """Official FIRST.org CVSS v3.0 Roundup function."""
    return math.ceil(round(value, 10) * 10.0) / 10.0


def parse_cvss_vector(vector_string: str) -> Dict[str, Any]:
    """Parse a CVSS vector string into version and base metric dict."""
    if not vector_string or not isinstance(vector_string, str):
        raise ValueError("CVSS vector string must be a non-empty string.")

    cleaned = vector_string.strip()
    if cleaned.startswith("(") and cleaned.endswith(")"):
        cleaned = cleaned[1:-1]

    parts = [p.strip() for p in cleaned.split("/") if p.strip()]
    if not parts:
        raise ValueError("Invalid CVSS vector string.")

    version = "2.0"
    start_idx = 0
    if parts[0].upper().startswith("CVSS:"):
        version = parts[0].split(":", 1)[1].strip()
        start_idx = 1
        canonical_prefix = f"CVSS:{version}"
    else:
        canonical_prefix = None

    metrics: Dict[str, str] = {}
    for token in parts[start_idx:]:
        if ":" not in token:
            raise ValueError(f"Invalid CVSS metric component: {token}")
        k, v = token.split(":", 1)
        metrics[k.strip().upper()] = v.strip().upper()

    if canonical_prefix:
        canonical_vector = "/".join([canonical_prefix] + [f"{k}:{v}" for k, v in metrics.items()])
    else:
        canonical_vector = "(" + "/".join(f"{k}:{v}" for k, v in metrics.items()) + ")"

    return {"version": version, "metrics": metrics, "vector": canonical_vector}


def calculate_cvss_score(vector_string: str, supplied_score: Any = None) -> Dict[str, Any]:
    """
    Calculate the CVSS base score from a CVSS v3.1, v3.0, or v2.0 vector string.
    For CVSS v4.0 vectors, validates the vector and uses supplied_score when provided
    (since v4.0 requires the full MacroVector lookup table).
    """
    parsed = parse_cvss_vector(vector_string)
    version = parsed["version"]
    metrics = parsed["metrics"]
    canonical_vector = parsed["vector"]

    if version in ("3.1", "3.0"):
        required = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
        missing = [k for k in required if k not in metrics]
        if missing:
            raise ValueError(f"Missing required CVSS v{version} metrics: {', '.join(missing)}")

        scope = metrics["S"]
        if scope not in ("U", "C"):
            raise ValueError(f"Invalid Scope (S) value: {scope}")

        try:
            av = _V3_AV[metrics["AV"]]
            ac = _V3_AC[metrics["AC"]]
            pr = _V3_PR_CHANGED[metrics["PR"]] if scope == "C" else _V3_PR_UNCHANGED[metrics["PR"]]
            ui = _V3_UI[metrics["UI"]]
            conf = _V3_CIA[metrics["C"]]
            integ = _V3_CIA[metrics["I"]]
            avail = _V3_CIA[metrics["A"]]
        except KeyError as exc:
            raise ValueError(f"Invalid metric value in CVSS v{version} vector: {exc}") from exc

        iss = 1.0 - ((1.0 - conf) * (1.0 - integ) * (1.0 - avail))
        if scope == "U":
            impact = 6.42 * iss
        else:
            impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)

        exploitability = 8.22 * av * ac * pr * ui
        roundup = _roundup_v31 if version == "3.1" else _roundup_v30

        if impact <= 0:
            base_score = 0.0
        elif scope == "U":
            base_score = roundup(min(impact + exploitability, 10.0))
        else:
            base_score = roundup(min(1.08 * (impact + exploitability), 10.0))

        return {
            "score": round(base_score, 1),
            "severity": score_to_severity(base_score),
            "version": version,
            "vector": canonical_vector,
            "impact_subscore": round(max(0.0, impact), 1),
            "exploitability_subscore": round(exploitability, 1),
            "metrics": metrics,
        }

    if version == "2.0":
        required = ("AV", "AC", "AU", "C", "I", "A")
        missing = [k for k in required if k not in metrics]
        if missing:
            raise ValueError(f"Missing required CVSS v2.0 metrics: {', '.join(missing)}")
        try:
            av = _V2_AV[metrics["AV"]]
            ac = _V2_AC[metrics["AC"]]
            au = _V2_AU[metrics["AU"]]
            conf = _V2_CIA[metrics["C"]]
            integ = _V2_CIA[metrics["I"]]
            avail = _V2_CIA[metrics["A"]]
        except KeyError as exc:
            raise ValueError(f"Invalid metric value in CVSS v2.0 vector: {exc}") from exc

        impact = 10.41 * (1.0 - (1.0 - conf) * (1.0 - integ) * (1.0 - avail))
        exploitability = 20.0 * av * ac * au
        f_impact = 0.0 if impact == 0 else 1.176
        base_score = round(((0.6 * impact) + (0.4 * exploitability) - 1.5) * f_impact, 1)
        base_score = max(0.0, min(10.0, base_score))

        return {
            "score": base_score,
            "severity": score_to_severity(base_score),
            "version": "2.0",
            "vector": canonical_vector,
            "impact_subscore": round(impact, 1),
            "exploitability_subscore": round(exploitability, 1),
            "metrics": metrics,
        }

    if version == "4.0":
        score = parse_cvss_score(supplied_score)
        if score is None:
            raise ValueError("CVSS v4.0 scoring requires a baseScore supplied by the advisory source.")
        return {
            "score": score,
            "severity": score_to_severity(score),
            "version": "4.0",
            "vector": canonical_vector,
            "impact_subscore": None,
            "exploitability_subscore": None,
            "metrics": metrics,
        }

    raise ValueError(f"Unsupported CVSS version: {version}")


def _build_metric_result(
    score: Any,
    vector: Optional[str] = None,
    version: Optional[str] = None,
    source: str = "nvd",
    impact_subscore: Any = None,
    exploitability_subscore: Any = None,
    last_modified: Optional[str] = None,
    cve_id: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """Build a normalized CVSS result dictionary, calculating from vector if score is missing."""
    parsed_score = parse_cvss_score(score)
    calc_info = None

    if vector:
        try:
            calc_info = calculate_cvss_score(vector, supplied_score=parsed_score)
        except ValueError:
            calc_info = None

    if parsed_score is None and calc_info is not None:
        parsed_score = calc_info["score"]

    if parsed_score is None:
        return None

    resolved_version = version or (calc_info["version"] if calc_info else None)
    resolved_vector = (calc_info["vector"] if calc_info else vector) or None
    resolved_impact = (
        round(float(impact_subscore), 1)
        if impact_subscore is not None
        else (calc_info["impact_subscore"] if calc_info else None)
    )
    resolved_exploit = (
        round(float(exploitability_subscore), 1)
        if exploitability_subscore is not None
        else (calc_info["exploitability_subscore"] if calc_info else None)
    )

    result: Dict[str, Any] = {
        "score": parsed_score,
        "severity": score_to_severity(parsed_score),
        "version": str(resolved_version) if resolved_version else None,
        "vector": resolved_vector,
        "source": source,
        "source_label": get_cvss_source_label(source),
        "impact_subscore": resolved_impact,
        "exploitability_subscore": resolved_exploit,
        "last_modified": last_modified,
    }
    if cve_id:
        result["cve_id"] = cve_id
    return result


def extract_nvd_cvss(cve_obj: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Extract the highest-priority CVSS metric from an NVD v2.0 `cve` object."""
    if not isinstance(cve_obj, dict):
        return None

    metrics = cve_obj.get("metrics") or {}
    last_modified = cve_obj.get("lastModified")
    cve_id = cve_obj.get("id")

    priority_keys = (
        ("cvssMetricV31", "3.1"),
        ("cvssMetricV40", "4.0"),
        ("cvssMetricV30", "3.0"),
        ("cvssMetricV2", "2.0"),
    )

    # Prefer Primary entries over Secondary entries within the priority order
    for desired_type in ("Primary", None):
        for metric_key, fallback_version in priority_keys:
            entries = metrics.get(metric_key)
            if not isinstance(entries, list) or not entries:
                continue
            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                if desired_type and entry.get("type") != desired_type:
                    continue
                cvss_data = entry.get("cvssData") or {}
                result = _build_metric_result(
                    score=cvss_data.get("baseScore"),
                    vector=cvss_data.get("vectorString"),
                    version=cvss_data.get("version") or fallback_version,
                    source="nvd",
                    impact_subscore=entry.get("impactScore"),
                    exploitability_subscore=entry.get("exploitabilityScore"),
                    last_modified=last_modified,
                    cve_id=cve_id,
                )
                if result:
                    return result
    return None


def _extract_metrics_list_v5(
    metrics_list: Any, source: str, last_modified: Optional[str], cve_id: Optional[str]
) -> Optional[Dict[str, Any]]:
    if not isinstance(metrics_list, list):
        return None

    priority_keys = (
        ("cvssV3_1", "3.1"),
        ("cvssV4_0", "4.0"),
        ("cvssV3_0", "3.0"),
        ("cvssV2_0", "2.0"),
    )
    for key, fallback_version in priority_keys:
        for metric in metrics_list:
            if not isinstance(metric, dict) or key not in metric:
                continue
            data = metric.get(key)
            if not isinstance(data, dict):
                continue
            result = _build_metric_result(
                score=data.get("baseScore"),
                vector=data.get("vectorString"),
                version=data.get("version") or fallback_version,
                source=source,
                last_modified=last_modified,
                cve_id=cve_id,
            )
            if result:
                return result
    return None


def extract_cve_v5_cvss(cve_data: Dict[str, Any], source: str = "cve_org") -> Optional[Dict[str, Any]]:
    """Extract the best CVSS metric from a CVE JSON v5 document (CVE.org / CIRCL v5 / local DB)."""
    if not isinstance(cve_data, dict):
        return None

    metadata = cve_data.get("cveMetadata") or {}
    cve_id = metadata.get("cveId")
    last_modified = metadata.get("dateUpdated") or metadata.get("datePublished")
    containers = cve_data.get("containers") or {}

    # Check CNA container first
    cna = containers.get("cna") or {}
    result = _extract_metrics_list_v5(cna.get("metrics"), source, last_modified, cve_id)
    if result:
        return result

    # Check ADP containers (e.g., CISA Vulnrichment often adds CVSS v3.1 here)
    adp_list = containers.get("adp") or []
    if isinstance(adp_list, list):
        for adp in adp_list:
            if not isinstance(adp, dict):
                continue
            result = _extract_metrics_list_v5(adp.get("metrics"), source, last_modified, cve_id)
            if result:
                return result

    return None


def extract_circl_cvss(vuln_data: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Extract CVSS information from either CIRCL CVE JSON v5 or legacy v4 responses."""
    if not isinstance(vuln_data, dict):
        return None

    if "containers" in vuln_data:
        result = extract_cve_v5_cvss(vuln_data, source="circl")
        if result:
            return result

    cve_id = vuln_data.get("id")
    last_modified = vuln_data.get("Modified") or vuln_data.get("Published")

    # Prefer CVSS v3 vector/score if present in legacy payload
    cvss_vec = vuln_data.get("cvss-vector") or vuln_data.get("cvssVector")
    cvss3_score = vuln_data.get("cvss3")
    if cvss3_score is not None:
        result = _build_metric_result(
            score=cvss3_score,
            vector=cvss_vec,
            version="3.1" if cvss_vec and "3.1" in cvss_vec else "3.0",
            source="circl",
            last_modified=last_modified,
            cve_id=cve_id,
        )
        if result:
            return result

    # Legacy CVSS v2 field
    cvss_score = vuln_data.get("cvss")
    if cvss_score is not None or cvss_vec:
        version = None
        if isinstance(cvss_vec, str) and cvss_vec.upper().startswith("CVSS:"):
            version = cvss_vec.split(":", 1)[1].split("/", 1)[0]
        elif cvss_score is not None:
            version = "2.0"
        return _build_metric_result(
            score=cvss_score,
            vector=cvss_vec,
            version=version,
            source="circl",
            last_modified=last_modified,
            cve_id=cve_id,
        )

    return None


def extract_osv_cvss(vuln_data: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Extract CVSS information from an OSV.dev vulnerability object."""
    if not isinstance(vuln_data, dict):
        return None

    last_modified = vuln_data.get("modified") or vuln_data.get("published")
    osv_id = vuln_data.get("id")

    severities = vuln_data.get("severity") or []
    if isinstance(severities, list):
        # Prefer CVSS_V3 over CVSS_V4 (since v4 needs external baseScore) over CVSS_V2
        order = {"CVSS_V3": 0, "CVSS_V4": 1, "CVSS_V2": 2}
        sorted_sev = sorted(
            [s for s in severities if isinstance(s, dict)],
            key=lambda s: order.get(str(s.get("type", "")).upper(), 99),
        )
        for sev in sorted_sev:
            raw_score = sev.get("score")
            if isinstance(raw_score, str) and ("CVSS:" in raw_score.upper() or raw_score.startswith("(")):
                result = _build_metric_result(
                    score=None,
                    vector=raw_score,
                    source="osv",
                    last_modified=last_modified,
                    cve_id=osv_id,
                )
                if result:
                    return result
            else:
                result = _build_metric_result(
                    score=raw_score,
                    source="osv",
                    last_modified=last_modified,
                    cve_id=osv_id,
                )
                if result:
                    return result

    db_specific = vuln_data.get("database_specific") or {}
    if isinstance(db_specific, dict):
        cvss_field = db_specific.get("cvss")
        if isinstance(cvss_field, dict):
            return _build_metric_result(
                score=cvss_field.get("score") or cvss_field.get("baseScore"),
                vector=cvss_field.get("vector") or cvss_field.get("vectorString"),
                source="osv",
                last_modified=last_modified,
                cve_id=osv_id,
            )
        if isinstance(cvss_field, (int, float, str)):
            if isinstance(cvss_field, str) and "CVSS:" in cvss_field.upper():
                return _build_metric_result(score=None, vector=cvss_field, source="osv", last_modified=last_modified, cve_id=osv_id)
            return _build_metric_result(score=cvss_field, source="osv", last_modified=last_modified, cve_id=osv_id)

    return None


def extract_vulners_cvss(vuln_data: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Extract CVSS information from a Vulners API search hit."""
    if not isinstance(vuln_data, dict):
        return None

    cve_id = vuln_data.get("id")
    cvss3 = vuln_data.get("cvss3") or {}
    if isinstance(cvss3, dict):
        cvss3_inner = cvss3.get("cvssV3") or cvss3
        if isinstance(cvss3_inner, dict):
            result = _build_metric_result(
                score=cvss3_inner.get("baseScore") or cvss3_inner.get("score"),
                vector=cvss3_inner.get("vectorString") or cvss3_inner.get("vector"),
                version="3.1",
                source="vulners",
                cve_id=cve_id,
            )
            if result:
                return result

    cvss = vuln_data.get("cvss") or {}
    if isinstance(cvss, dict):
        vector = cvss.get("vector") or cvss.get("vectorString")
        version = None
        if isinstance(vector, str) and vector.upper().startswith("CVSS:"):
            version = vector.split(":", 1)[1].split("/", 1)[0]
        elif cvss.get("score") is not None:
            version = "2.0"
        return _build_metric_result(
            score=cvss.get("score") or cvss.get("baseScore"),
            vector=vector,
            version=version,
            source="vulners",
            cve_id=cve_id,
        )

    return None


def _fetch_nvd_by_cve(cve_id: str, timeout: float) -> Optional[Dict[str, Any]]:
    headers = {"User-Agent": "ShadowPulse-ZAMBOT-CVSS/1.0"}
    api_key = _get_nvd_api_key()
    if api_key:
        headers["apiKey"] = api_key
    try:
        response = requests.get(
            NVD_CVE_API_URL,
            params={"cveId": cve_id},
            headers=headers,
            timeout=timeout,
        )
        if response.status_code != 200:
            logger.debug("NVD lookup for %s returned HTTP %s", cve_id, response.status_code)
            return None
        payload = response.json()
        vulns = payload.get("vulnerabilities") or []
        if not vulns:
            return None
        return extract_nvd_cvss(vulns[0].get("cve") or {})
    except Exception as exc:
        logger.debug("NVD live lookup failed for %s: %s", cve_id, exc)
        return None


def _fetch_cve_org_by_id(cve_id: str, timeout: float) -> Optional[Dict[str, Any]]:
    try:
        response = requests.get(
            f"{CVE_ORG_API_URL}/{cve_id}",
            headers={"User-Agent": "ShadowPulse-ZAMBOT-CVSS/1.0"},
            timeout=timeout,
        )
        if response.status_code != 200:
            logger.debug("CVE.org lookup for %s returned HTTP %s", cve_id, response.status_code)
            return None
        return extract_cve_v5_cvss(response.json(), source="cve_org")
    except Exception as exc:
        logger.debug("CVE.org live lookup failed for %s: %s", cve_id, exc)
        return None


def _fetch_circl_by_cve(cve_id: str, timeout: float) -> Optional[Dict[str, Any]]:
    try:
        response = requests.get(
            f"{CIRCL_CVE_API_URL}/{cve_id}",
            headers={"User-Agent": "ShadowPulse-ZAMBOT-CVSS/1.0"},
            timeout=timeout,
        )
        if response.status_code != 200:
            logger.debug("CIRCL lookup for %s returned HTTP %s", cve_id, response.status_code)
            return None
        data = response.json()
        if not data:
            return None
        return extract_circl_cvss(data)
    except Exception as exc:
        logger.debug("CIRCL live lookup failed for %s: %s", cve_id, exc)
        return None


def _fetch_osv_by_id(osv_id: str, timeout: float) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """Fetch vulnerability data from OSV.dev. Returns (cvss_result, cve_alias)."""
    try:
        response = requests.get(
            f"{OSV_VULN_API_URL}/{osv_id}",
            headers={"User-Agent": "ShadowPulse-ZAMBOT-CVSS/1.0"},
            timeout=timeout,
        )
        if response.status_code != 200:
            logger.debug("OSV lookup for %s returned HTTP %s", osv_id, response.status_code)
            return None, None
        data = response.json()
        cve_alias = None
        for alias in data.get("aliases") or []:
            normalized = normalize_cve_id(alias)
            if normalized:
                cve_alias = normalized
                break
        return extract_osv_cvss(data), cve_alias
    except Exception as exc:
        logger.debug("OSV live lookup failed for %s: %s", osv_id, exc)
        return None, None


def lookup_live_cvss(identifier: str, force: bool = False) -> Optional[Dict[str, Any]]:
    """
    Perform a real-time multi-source CVSS lookup for a CVE ID or OSV advisory ID.
    Returns None if no live source responds with a usable score.
    """
    if not identifier:
        return None

    cve_id = normalize_cve_id(identifier)
    osv_id = None if cve_id else normalize_osv_id(identifier)
    cache_key = f"live:{cve_id or osv_id or identifier.strip().upper()}"

    if not force:
        cached = _cache_get(cache_key)
        if cached is not None:
            return cached

    timeout = _get_request_timeout()
    result: Optional[Dict[str, Any]] = None

    if cve_id:
        for fetcher in (_fetch_nvd_by_cve, _fetch_cve_org_by_id, _fetch_circl_by_cve):
            result = fetcher(cve_id, timeout)
            if result:
                break
    elif osv_id:
        osv_result, cve_alias = _fetch_osv_by_id(osv_id, timeout)
        if cve_alias:
            for fetcher in (_fetch_nvd_by_cve, _fetch_cve_org_by_id, _fetch_circl_by_cve):
                result = fetcher(cve_alias, timeout)
                if result:
                    break
        if not result:
            result = osv_result

    if result:
        _cache_set(cache_key, result)
    return result


def estimate_baseline_cvss(
    cve_id: Optional[str] = None,
    title: str = "",
    description: str = "",
    severity: Optional[str] = None,
    affected_component: str = "",
) -> Dict[str, Any]:
    """
    Derive a defensible CVSS v3.1 baseline score from a known offline CVE vector,
    a matched finding pattern, or the qualitative severity label.
    """
    normalized_cve = normalize_cve_id(cve_id)
    if normalized_cve and normalized_cve in _OFFLINE_KNOWN_CVE_VECTORS:
        calc = calculate_cvss_score(_OFFLINE_KNOWN_CVE_VECTORS[normalized_cve])
        return {
            "score": calc["score"],
            "severity": calc["severity"],
            "version": calc["version"],
            "vector": calc["vector"],
            "source": "estimated",
            "source_label": get_cvss_source_label("estimated"),
            "impact_subscore": calc["impact_subscore"],
            "exploitability_subscore": calc["exploitability_subscore"],
            "last_modified": None,
        }

    haystack = f" {title} {description} {affected_component} ".lower()
    for keywords, vector in _BASELINE_PATTERN_VECTORS:
        if any(kw in haystack for kw in keywords):
            calc = calculate_cvss_score(vector)
            return {
                "score": calc["score"],
                "severity": calc["severity"],
                "version": calc["version"],
                "vector": calc["vector"],
                "source": "estimated",
                "source_label": get_cvss_source_label("estimated"),
                "impact_subscore": calc["impact_subscore"],
                "exploitability_subscore": calc["exploitability_subscore"],
                "last_modified": None,
            }

    sev_key = (severity or "").strip().lower()
    fallback_vector = _SEVERITY_FALLBACK_VECTORS.get(sev_key, _SEVERITY_FALLBACK_VECTORS["medium"])
    calc = calculate_cvss_score(fallback_vector)
    return {
        "score": calc["score"],
        "severity": calc["severity"],
        "version": calc["version"],
        "vector": calc["vector"],
        "source": "estimated",
        "source_label": get_cvss_source_label("estimated"),
        "impact_subscore": calc["impact_subscore"],
        "exploitability_subscore": calc["exploitability_subscore"],
        "last_modified": None,
    }


def resolve_cvss(
    cve_id: Optional[str] = None,
    title: str = "",
    description: str = "",
    severity: Optional[str] = None,
    affected_component: str = "",
    existing_score: Any = None,
    existing_vector: Optional[str] = None,
    existing_version: Optional[str] = None,
    existing_source: Optional[str] = None,
    force: bool = False,
    allow_network: bool = True,
) -> Dict[str, Any]:
    """
    Resolve the most accurate available CVSS score for a vulnerability.

    Priority:
    1. Live multi-source API lookup (NVD -> CVE.org -> CIRCL, or OSV -> CVE alias)
    2. Supplied CVSS vector string (exact calculation)
    3. Existing positive authoritative score (when not forcing refresh)
    4. Verified offline CVE vector fallback / finding-pattern CVSS v3.1 baseline
    """
    identifier = cve_id or ""
    if allow_network and (normalize_cve_id(identifier) or normalize_osv_id(identifier)):
        live = lookup_live_cvss(identifier, force=force)
        if live:
            return live

    # Check supplied vector string
    if existing_vector:
        result = _build_metric_result(
            score=existing_score,
            vector=existing_vector,
            version=existing_version,
            source=existing_source or "vector",
            cve_id=normalize_cve_id(cve_id) or (cve_id or None),
        )
        if result and result["score"] > 0:
            return result

    # Retain an already-valid authoritative score if offline/not forced
    parsed_existing = parse_cvss_score(existing_score)
    if (
        not force
        and parsed_existing is not None
        and parsed_existing > 0.0
        and existing_source
        and existing_source != "estimated"
    ):
        return {
            "score": parsed_existing,
            "severity": score_to_severity(parsed_existing),
            "version": existing_version,
            "vector": existing_vector,
            "source": existing_source,
            "source_label": get_cvss_source_label(existing_source),
            "impact_subscore": None,
            "exploitability_subscore": None,
            "last_modified": None,
        }

    # Offline verified CVE or baseline CVSS v3.1 estimation
    return estimate_baseline_cvss(
        cve_id=cve_id,
        title=title,
        description=description,
        severity=severity,
        affected_component=affected_component,
    )


def is_cvss_stale(instance: Any, stale_after_seconds: Optional[int] = None) -> bool:
    """Return True if a vulnerability record needs a CVSS refresh."""
    score = parse_cvss_score(getattr(instance, "cvss_score", None))
    if score is None or score <= 0.0:
        return True
    updated_at = getattr(instance, "cvss_updated_at", None)
    if updated_at is None:
        return True
    source = getattr(instance, "cvss_source", None)
    if source == "estimated" and getattr(instance, "cve_id", None):
        return True
    ttl = _get_cache_ttl() if stale_after_seconds is None else stale_after_seconds
    if ttl > 0 and (timezone.now() - updated_at).total_seconds() >= ttl:
        return True
    return False


def serialize_vulnerability_cvss(instance: Any, model_type: Optional[str] = None) -> Dict[str, Any]:
    """Serialize a vulnerability's CVSS metadata for JSON API responses."""
    score = parse_cvss_score(instance.cvss_score)
    if model_type is None:
        model_type = "software_vulnerability" if hasattr(instance, "software_id") else "vulnerability"
    return {
        "id": instance.id,
        "model_type": model_type,
        "cve_id": instance.cve_id or "",
        "title": instance.title,
        "severity": instance.severity,
        "severity_label": instance.get_severity_display(),
        "cvss_score": score if score is not None else 0.0,
        "cvss_display": f"{score:.1f}" if score and score > 0 else "—",
        "cvss_vector": instance.cvss_vector or "",
        "cvss_version": instance.cvss_version or "",
        "cvss_source": instance.cvss_source or "",
        "cvss_source_label": get_cvss_source_label(instance.cvss_source),
        "cvss_badge_class": get_cvss_badge_class(score),
        "cvss_updated_at": instance.cvss_updated_at.isoformat() if instance.cvss_updated_at else None,
        "cvss_updated_display": (
            instance.cvss_updated_at.strftime("%Y-%m-%d %H:%M UTC") if instance.cvss_updated_at else "Never"
        ),
    }


def sync_checkup_counts(checkup: Any) -> None:
    """Recompute and save severity summary counts on a VulnerabilityCheckup from DB rows."""
    if not checkup:
        return
    vulns = checkup.vulnerabilities.all()
    checkup.total_vulnerabilities = vulns.count()
    checkup.high_vulnerabilities = vulns.filter(severity__in=["critical", "high"]).count()
    checkup.medium_vulnerabilities = vulns.filter(severity="medium").count()
    checkup.low_vulnerabilities = vulns.filter(severity__in=["low", "unknown"]).count()
    checkup.save(
        update_fields=[
            "total_vulnerabilities",
            "high_vulnerabilities",
            "medium_vulnerabilities",
            "low_vulnerabilities",
        ]
    )


def sync_software_scan_counts(scan: Any) -> None:
    """Recompute and save severity and verification summary counts on a SoftwareVulnerabilityScan."""
    if not scan:
        return
    vulns = scan.vulnerabilities.all()
    scan.total_vulnerabilities = vulns.count()
    scan.high_vulnerabilities = vulns.filter(severity__in=["critical", "high"]).count()
    scan.medium_vulnerabilities = vulns.filter(severity="medium").count()
    scan.low_vulnerabilities = vulns.filter(severity__in=["low", "unknown"]).count()
    scan.vulnerable_software = vulns.values("software_id").distinct().count()
    update_fields = [
        "total_vulnerabilities",
        "high_vulnerabilities",
        "medium_vulnerabilities",
        "low_vulnerabilities",
        "vulnerable_software",
    ]
    if hasattr(scan, "confirmed_vulnerabilities"):
        scan.confirmed_vulnerabilities = vulns.filter(verification_status="confirmed").count()
        scan.potential_vulnerabilities = vulns.filter(verification_status="potential").count()
        scan.unverified_vulnerabilities = vulns.filter(verification_status="unverified").count()
        update_fields.extend([
            "confirmed_vulnerabilities",
            "potential_vulnerabilities",
            "unverified_vulnerabilities",
        ])
    scan.save(update_fields=update_fields)


def refresh_vulnerability_cvss(
    instance: Any,
    force: bool = False,
    allow_network: bool = True,
    sync_parent: bool = True,
) -> Dict[str, Any]:
    """
    Refresh and persist the real-time CVSS score for a single Vulnerability or
    SoftwareVulnerability instance.
    """
    affected = getattr(instance, "affected_component", "")
    if not affected and hasattr(instance, "software") and instance.software:
        affected = f"{instance.software.name} {instance.software.version or ''}".strip()

    resolved = resolve_cvss(
        cve_id=instance.cve_id,
        title=instance.title,
        description=instance.description,
        severity=instance.severity,
        affected_component=affected,
        existing_score=instance.cvss_score,
        existing_vector=instance.cvss_vector,
        existing_version=instance.cvss_version,
        existing_source=instance.cvss_source,
        force=force,
        allow_network=allow_network,
    )

    instance.cvss_score = resolved["score"]
    instance.cvss_vector = resolved.get("vector")
    instance.cvss_version = resolved.get("version")
    instance.cvss_source = resolved.get("source")
    instance.cvss_updated_at = timezone.now()

    update_fields = [
        "cvss_score",
        "cvss_vector",
        "cvss_version",
        "cvss_source",
        "cvss_updated_at",
    ]
    new_severity = resolved.get("severity")
    if new_severity and new_severity != "unknown" and instance.severity != new_severity:
        instance.severity = new_severity
        update_fields.append("severity")

    instance.save(update_fields=update_fields)

    if sync_parent:
        if hasattr(instance, "checkup") and instance.checkup_id:
            sync_checkup_counts(instance.checkup)
        elif hasattr(instance, "scan") and instance.scan_id:
            sync_software_scan_counts(instance.scan)

    return serialize_vulnerability_cvss(instance)


def refresh_queryset_cvss(
    queryset: Iterable[Any],
    force: bool = False,
    allow_network: bool = True,
    max_items: int = 50,
    only_stale: bool = False,
    only_cve: bool = False,
) -> Dict[str, Any]:
    """
    Refresh CVSS scores across a queryset/iterable of vulnerabilities, deduplicating
    live API requests per CVE ID within the batch and syncing parent scan counts once.
    """
    items = list(queryset[:max_items]) if max_items and hasattr(queryset, "__getitem__") else list(queryset)
    updated: List[Dict[str, Any]] = []
    skipped = 0
    live_hits = 0
    estimated_hits = 0
    touched_checkups: Dict[int, Any] = {}
    touched_scans: Dict[int, Any] = {}

    for instance in items:
        if only_cve and not (normalize_cve_id(instance.cve_id) or normalize_osv_id(instance.cve_id)):
            skipped += 1
            continue
        if only_stale and not force and not is_cvss_stale(instance):
            skipped += 1
            continue

        result = refresh_vulnerability_cvss(
            instance,
            force=force,
            allow_network=allow_network,
            sync_parent=False,
        )
        updated.append(result)
        if result["cvss_source"] in ("nvd", "cve_org", "circl", "osv", "vulners"):
            live_hits += 1
        else:
            estimated_hits += 1

        if hasattr(instance, "checkup") and instance.checkup_id:
            touched_checkups[instance.checkup_id] = instance.checkup
        elif hasattr(instance, "scan") and instance.scan_id:
            touched_scans[instance.scan_id] = instance.scan

    for checkup in touched_checkups.values():
        sync_checkup_counts(checkup)
    for scan in touched_scans.values():
        sync_software_scan_counts(scan)

    return {
        "updated_count": len(updated),
        "skipped_count": skipped,
        "live_count": live_hits,
        "estimated_count": estimated_hits,
        "items": updated,
    }


def compute_cvss_summary(queryset: Any) -> Dict[str, Any]:
    """Compute real-time aggregate CVSS statistics for a Vulnerability/SoftwareVulnerability queryset."""
    rows = list(
        queryset.values("cvss_score", "severity", "cvss_source", "cvss_updated_at")
    )
    total = len(rows)
    scores: List[float] = []
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "unknown": 0}
    live_count = 0
    estimated_count = 0
    manual_count = 0
    last_updated = None

    for row in rows:
        sev = row.get("severity") or "unknown"
        if sev in severity_counts:
            severity_counts[sev] += 1
        else:
            severity_counts["unknown"] += 1

        score = parse_cvss_score(row.get("cvss_score"))
        if score is not None and score > 0.0:
            scores.append(score)

        source = row.get("cvss_source") or ""
        if source in ("nvd", "cve_org", "circl", "osv", "vulners"):
            live_count += 1
        elif source == "manual":
            manual_count += 1
        elif source in ("estimated", "vector", "local_cve"):
            estimated_count += 1

        ts = row.get("cvss_updated_at")
        if ts and (last_updated is None or ts > last_updated):
            last_updated = ts

    scored = len(scores)
    avg_cvss = round(sum(scores) / scored, 1) if scored else 0.0
    max_cvss = round(max(scores), 1) if scored else 0.0
    min_cvss = round(min(scores), 1) if scored else 0.0
    risk_level = score_to_severity(max_cvss) if scored else "unknown"

    return {
        "total": total,
        "scored": scored,
        "unscored": total - scored,
        "average_cvss": avg_cvss,
        "average_cvss_display": f"{avg_cvss:.1f}" if scored else "—",
        "max_cvss": max_cvss,
        "max_cvss_display": f"{max_cvss:.1f}" if scored else "—",
        "min_cvss": min_cvss,
        "risk_level": risk_level,
        "risk_label": risk_level.title() if risk_level != "unknown" else "None",
        "risk_badge_class": get_cvss_badge_class(max_cvss),
        "avg_badge_class": get_cvss_badge_class(avg_cvss),
        "critical": severity_counts["critical"],
        "high": severity_counts["high"],
        "medium": severity_counts["medium"],
        "low": severity_counts["low"],
        "unknown": severity_counts["unknown"],
        "live_count": live_count,
        "estimated_count": estimated_count,
        "manual_count": manual_count,
        "last_updated": last_updated.isoformat() if last_updated else None,
        "last_updated_display": last_updated.strftime("%Y-%m-%d %H:%M UTC") if last_updated else "Never",
    }
