"""
Real-Time CVSS Scoring API Views

Provides JSON endpoints for:
- Live single/batch CVSS score refreshes from NVD / CVE.org / CIRCL / OSV (with offline fallback)
- Real-time CVE or vector lookup without modifying database records
- Interactive CVSS vector calculation and optional persistence to a vulnerability
- Live aggregate CVSS summary stats for dashboard/page polling
"""

import json
import logging

from django.contrib.auth.decorators import login_required
from django.http import JsonResponse
from django.shortcuts import get_object_or_404
from django.utils import timezone
from django.views.decorators.http import require_GET, require_POST

from .cvss_service import (
    calculate_cvss_score,
    compute_cvss_summary,
    estimate_baseline_cvss,
    get_cvss_badge_class,
    get_cvss_source_label,
    lookup_live_cvss,
    normalize_cve_id,
    normalize_osv_id,
    refresh_queryset_cvss,
    refresh_vulnerability_cvss,
    serialize_vulnerability_cvss,
    sync_checkup_counts,
    sync_software_scan_counts,
)
from .models import (
    PortScanResult,
    SoftwareVulnerability,
    SoftwareVulnerabilityScan,
    Vulnerability,
    VulnerabilityCheckup,
)

logger = logging.getLogger(__name__)


def _parse_json_or_post(request):
    """Support both application/json payloads and form-encoded POST bodies."""
    content_type = request.META.get("CONTENT_TYPE", "")
    if "application/json" in content_type and request.body:
        try:
            data = json.loads(request.body.decode("utf-8"))
            if isinstance(data, dict):
                return data
        except (ValueError, UnicodeDecodeError):
            pass
    return request.POST


def _as_bool(value, default=False):
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("1", "true", "yes", "on")


def _get_scoped_queryset(scope, scope_id=None):
    """Return (queryset, model_type, parent_object) for a given scope."""
    scope = (scope or "vulnerability").strip().lower()

    if scope == "checkup" and scope_id:
        checkup = get_object_or_404(VulnerabilityCheckup, id=scope_id)
        return Vulnerability.objects.filter(checkup=checkup), "vulnerability", checkup

    if scope == "port_scan" and scope_id:
        port_scan = get_object_or_404(PortScanResult, id=scope_id)
        return Vulnerability.objects.filter(port_info__scan_result=port_scan), "vulnerability", port_scan

    if scope == "software_scan" and scope_id:
        sw_scan = get_object_or_404(SoftwareVulnerabilityScan, id=scope_id)
        return SoftwareVulnerability.objects.filter(scan=sw_scan), "software_vulnerability", sw_scan

    if scope == "software" or scope == "software_vulnerability":
        qs = SoftwareVulnerability.objects.all()
        if scope_id:
            qs = qs.filter(software__target_id=scope_id)
        return qs, "software_vulnerability", None

    qs = Vulnerability.objects.all()
    if scope == "target" and scope_id:
        qs = qs.filter(target_id=scope_id)
    return qs, "vulnerability", None


@login_required
@require_POST
def cvss_refresh(request):
    """
    Refresh CVSS scores in real time for a single vulnerability or a scoped batch.

    Accepted params (JSON or form POST):
      - model_type: 'vulnerability' | 'software_vulnerability'
      - vuln_id: int (for single-item refresh)
      - scope: 'vulnerability' | 'software' | 'checkup' | 'port_scan' | 'software_scan' | 'target'
      - scope_id: int (optional)
      - force: bool (bypass TTL cache and force live lookup)
      - only_stale: bool (skip fresh authoritative scores)
      - allow_network: bool (default True)
      - max_items: int (default 50, capped at 200)
    """
    data = _parse_json_or_post(request)
    force = _as_bool(data.get("force"), default=True)
    only_stale = _as_bool(data.get("only_stale"), default=False)
    allow_network = _as_bool(data.get("allow_network"), default=True)

    vuln_id = data.get("vuln_id")
    model_type = (data.get("model_type") or "vulnerability").strip().lower()

    if vuln_id:
        try:
            vuln_id = int(vuln_id)
        except (TypeError, ValueError):
            return JsonResponse({"status": "error", "message": "Invalid vulnerability ID."}, status=400)

        if model_type in ("software", "software_vulnerability"):
            instance = get_object_or_404(SoftwareVulnerability, id=vuln_id)
            summary_qs = SoftwareVulnerability.objects.filter(scan_id=instance.scan_id)
        else:
            instance = get_object_or_404(Vulnerability, id=vuln_id)
            if instance.checkup_id:
                summary_qs = Vulnerability.objects.filter(checkup_id=instance.checkup_id)
            elif instance.port_info_id:
                summary_qs = Vulnerability.objects.filter(port_info__scan_result_id=instance.port_info.scan_result_id)
            else:
                summary_qs = Vulnerability.objects.all()

        updated_item = refresh_vulnerability_cvss(
            instance,
            force=force,
            allow_network=allow_network,
            sync_parent=True,
        )
        summary = compute_cvss_summary(summary_qs)
        return JsonResponse({
            "status": "success",
            "item": updated_item,
            "items": [updated_item],
            "updated_count": 1,
            "live_count": 1 if updated_item["cvss_source"] in ("nvd", "cve_org", "circl", "osv", "vulners") else 0,
            "estimated_count": 0 if updated_item["cvss_source"] in ("nvd", "cve_org", "circl", "osv", "vulners") else 1,
            "summary": summary,
        })

    # Batch refresh by scope
    scope = data.get("scope") or model_type
    scope_id = data.get("scope_id")
    if scope_id in ("", None):
        scope_id = None
    else:
        try:
            scope_id = int(scope_id)
        except (TypeError, ValueError):
            return JsonResponse({"status": "error", "message": "Invalid scope_id."}, status=400)

    try:
        max_items = min(200, max(1, int(data.get("max_items", 50))))
    except (TypeError, ValueError):
        max_items = 50

    queryset, resolved_type, _ = _get_scoped_queryset(scope, scope_id)
    if resolved_type == "software_vulnerability":
        queryset = queryset.select_related("software", "scan").order_by("cvss_score", "-discovered_at")
    else:
        queryset = queryset.select_related("checkup", "port_info", "target").order_by("cvss_score", "-discovered_at")

    batch_result = refresh_queryset_cvss(
        queryset,
        force=force,
        allow_network=allow_network,
        max_items=max_items,
        only_stale=only_stale,
    )
    summary = compute_cvss_summary(queryset)

    return JsonResponse({
        "status": "success",
        "scope": scope,
        "scope_id": scope_id,
        **batch_result,
        "summary": summary,
    })


@login_required
@require_GET
def cvss_live_lookup(request):
    """
    Look up a real-time CVSS score by CVE/OSV identifier or calculate from a CVSS vector.
    """
    identifier = (request.GET.get("cve_id") or request.GET.get("id") or "").strip()
    vector = (request.GET.get("vector") or "").strip()
    force = _as_bool(request.GET.get("force"), default=False)

    if vector:
        try:
            calc = calculate_cvss_score(vector)
        except ValueError as exc:
            return JsonResponse({"status": "error", "message": str(exc)}, status=400)
        return JsonResponse({
            "status": "success",
            "result": {
                **calc,
                "source": "vector",
                "source_label": get_cvss_source_label("vector"),
                "badge_class": get_cvss_badge_class(calc["score"]),
            },
        })

    if not identifier:
        return JsonResponse({"status": "error", "message": "Provide a cve_id or vector parameter."}, status=400)

    cve_id = normalize_cve_id(identifier)
    osv_id = None if cve_id else normalize_osv_id(identifier)
    if not cve_id and not osv_id:
        return JsonResponse(
            {"status": "error", "message": "Invalid identifier. Expected CVE-YYYY-NNNN or advisory ID (e.g. GHSA-...)."},
            status=400,
        )

    live = lookup_live_cvss(cve_id or osv_id, force=force)
    if live:
        return JsonResponse({
            "status": "success",
            "live": True,
            "result": {
                **live,
                "cve_id": cve_id or osv_id,
                "badge_class": get_cvss_badge_class(live["score"]),
            },
        })

    # Return offline verified baseline when available, flagged live=False
    fallback = estimate_baseline_cvss(cve_id=cve_id or osv_id)
    if cve_id and fallback.get("vector"):
        return JsonResponse({
            "status": "success",
            "live": False,
            "message": "Live advisory APIs were unreachable; returning baseline CVSS v3.1 estimate.",
            "result": {
                **fallback,
                "cve_id": cve_id,
                "badge_class": get_cvss_badge_class(fallback["score"]),
            },
        })

    return JsonResponse({
        "status": "error",
        "message": f"No CVSS data could be retrieved for {cve_id or osv_id}.",
    }, status=404)


@login_required
@require_POST
def cvss_calculate(request):
    """
    Calculate a CVSS score from a vector string in real time and optionally save it
    to a specific Vulnerability or SoftwareVulnerability record.
    """
    data = _parse_json_or_post(request)
    vector = (data.get("vector") or "").strip()
    if not vector:
        return JsonResponse({"status": "error", "message": "CVSS vector string is required."}, status=400)

    try:
        calc = calculate_cvss_score(vector)
    except ValueError as exc:
        return JsonResponse({"status": "error", "message": str(exc)}, status=400)

    response = {
        "status": "success",
        "result": {
            **calc,
            "source": "manual",
            "source_label": get_cvss_source_label("manual"),
            "badge_class": get_cvss_badge_class(calc["score"]),
        },
    }

    vuln_id = data.get("vuln_id")
    save = _as_bool(data.get("save"), default=bool(vuln_id))
    if vuln_id and save:
        try:
            vuln_id = int(vuln_id)
        except (TypeError, ValueError):
            return JsonResponse({"status": "error", "message": "Invalid vulnerability ID."}, status=400)

        model_type = (data.get("model_type") or "vulnerability").strip().lower()
        if model_type in ("software", "software_vulnerability"):
            instance = get_object_or_404(SoftwareVulnerability, id=vuln_id)
            summary_qs = SoftwareVulnerability.objects.filter(scan_id=instance.scan_id)
        else:
            instance = get_object_or_404(Vulnerability, id=vuln_id)
            if instance.checkup_id:
                summary_qs = Vulnerability.objects.filter(checkup_id=instance.checkup_id)
            elif instance.port_info_id:
                summary_qs = Vulnerability.objects.filter(port_info__scan_result_id=instance.port_info.scan_result_id)
            else:
                summary_qs = Vulnerability.objects.all()

        instance.cvss_score = calc["score"]
        instance.cvss_vector = calc["vector"]
        instance.cvss_version = calc["version"]
        instance.cvss_source = "manual"
        instance.cvss_updated_at = timezone.now()
        update_fields = [
            "cvss_score",
            "cvss_vector",
            "cvss_version",
            "cvss_source",
            "cvss_updated_at",
        ]
        if calc["severity"] != "unknown" and instance.severity != calc["severity"]:
            instance.severity = calc["severity"]
            update_fields.append("severity")
        instance.save(update_fields=update_fields)

        if hasattr(instance, "checkup") and instance.checkup_id:
            sync_checkup_counts(instance.checkup)
        elif hasattr(instance, "scan") and instance.scan_id:
            sync_software_scan_counts(instance.scan)

        response["item"] = serialize_vulnerability_cvss(instance)
        response["summary"] = compute_cvss_summary(summary_qs)

    return JsonResponse(response)


@login_required
@require_GET
def cvss_summary(request):
    """Return real-time aggregate CVSS metrics for a given scope."""
    scope = request.GET.get("scope", "vulnerability")
    scope_id = request.GET.get("scope_id")
    if scope_id in ("", None):
        scope_id = None
    else:
        try:
            scope_id = int(scope_id)
        except (TypeError, ValueError):
            return JsonResponse({"status": "error", "message": "Invalid scope_id."}, status=400)

    queryset, resolved_type, _ = _get_scoped_queryset(scope, scope_id)
    summary = compute_cvss_summary(queryset)
    return JsonResponse({
        "status": "success",
        "scope": scope,
        "scope_id": scope_id,
        "model_type": resolved_type,
        "summary": summary,
    })
