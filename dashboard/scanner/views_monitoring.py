"""
Views for network monitoring and vulnerability scanning functionality.
"""

import json
from django.shortcuts import render, redirect, get_object_or_404
from django.http import JsonResponse, HttpResponse
from django.contrib.auth.decorators import login_required
from django.contrib import messages
from django.utils import timezone
from django.db.models import Count, Q
from django.views.decorators.csrf import csrf_exempt
from django.core.paginator import Paginator

from .models import (
    Target, NetworkMonitorLog, NetworkTrafficStats, NetworkAlert,
    VulnerabilityCheckup, Vulnerability
)
from .network_monitor import get_monitor
from .vulnerability_scanner import get_scanner, create_scanner, remove_scanner
from .cvss_service import compute_cvss_summary, sync_checkup_counts


@login_required
def network_monitor_dashboard(request):
    """Network monitoring dashboard view."""
    # Get monitor instance
    monitor = get_monitor()

    # Get latest traffic stats
    latest_stats = NetworkTrafficStats.objects.order_by('-timestamp').first()

    # Get recent alerts
    recent_alerts = NetworkAlert.objects.order_by('-timestamp')[:10]

    # Get alert counts by severity
    alert_counts = {
        'critical': NetworkAlert.objects.filter(severity='critical').count(),
        'high': NetworkAlert.objects.filter(severity='high').count(),
        'medium': NetworkAlert.objects.filter(severity='medium').count(),
        'low': NetworkAlert.objects.filter(severity='low').count(),
    }

    # Get monitor status
    monitor_status = {
        'running': monitor.running if monitor else False,
        'start_time': monitor.stats.get('start_time') if monitor and monitor.running else None,
        'packets_captured': monitor.stats.get('packets_captured', 0) if monitor else 0,
    }

    context = {
        'page_title': 'Network Monitoring',
        'monitor_status': monitor_status,
        'latest_stats': latest_stats,
        'recent_alerts': recent_alerts,
        'alert_counts': alert_counts,
    }

    return render(request, 'scanner/network_monitor.html', context)


@login_required
def start_network_monitor(request):
    """Start the network monitoring process."""
    if request.method == 'POST':
        monitor = get_monitor()

        if monitor:
            # Get interface from request if provided
            interface = request.POST.get('interface')
            if interface:
                monitor.interface = interface

            # Start monitoring
            success = monitor.start_monitoring()

            if success:
                messages.success(request, 'Network monitoring started successfully.')
            else:
                messages.error(request, 'Failed to start network monitoring. It may already be running.')
        else:
            messages.error(request, 'Failed to initialize network monitor.')

    return redirect('scanner:network_monitor_dashboard')


@login_required
def stop_network_monitor(request):
    """Stop the network monitoring process."""
    if request.method == 'POST':
        monitor = get_monitor()

        if monitor:
            # Stop monitoring
            success = monitor.stop_monitoring()

            if success:
                messages.success(request, 'Network monitoring stopped successfully.')
            else:
                messages.error(request, 'Failed to stop network monitoring. It may not be running.')
        else:
            messages.error(request, 'Failed to access network monitor.')

    return redirect('scanner:network_monitor_dashboard')


@login_required
def network_monitor_stats(request):
    """Get current network monitoring statistics."""
    monitor = get_monitor()

    if monitor:
        stats = monitor.get_statistics()
        return JsonResponse(stats)
    else:
        return JsonResponse({'error': 'Network monitor not initialized'}, status=500)


@login_required
def network_alerts(request):
    """View for listing network alerts."""
    # Get filter parameters
    severity = request.GET.get('severity')
    resolved = request.GET.get('resolved')
    alert_type = request.GET.get('type')

    # Base queryset
    alerts = NetworkAlert.objects.order_by('-timestamp')

    # Apply filters
    if severity:
        alerts = alerts.filter(severity=severity)

    if resolved is not None:
        is_resolved = resolved.lower() == 'true'
        alerts = alerts.filter(resolved=is_resolved)

    if alert_type:
        alerts = alerts.filter(alert_type=alert_type)

    # Paginate results
    paginator = Paginator(alerts, 20)
    page_number = request.GET.get('page')
    page_obj = paginator.get_page(page_number)

    # Get alert types for filter
    alert_types = NetworkAlert.objects.values('alert_type').annotate(count=Count('id')).order_by('alert_type')

    context = {
        'page_title': 'Network Security Alerts',
        'page_obj': page_obj,
        'alert_types': alert_types,
        'current_filters': {
            'severity': severity,
            'resolved': resolved,
            'type': alert_type,
        }
    }

    return render(request, 'scanner/network_alerts.html', context)


@login_required
def resolve_alert(request, alert_id):
    """Mark an alert as resolved."""
    if request.method == 'POST':
        alert = get_object_or_404(NetworkAlert, id=alert_id)

        # Get resolution notes
        resolution_notes = request.POST.get('resolution_notes', '')

        # Update alert
        alert.resolved = True
        alert.resolution_notes = resolution_notes
        alert.save()

        messages.success(request, 'Alert marked as resolved.')

    return redirect('scanner:network_alerts')


@login_required
def vulnerability_dashboard(request):
    """Vulnerability management dashboard view."""
    # Get recent vulnerability checkups
    recent_checkups = VulnerabilityCheckup.objects.order_by('-timestamp')[:5]

    # Get vulnerability counts by severity
    vuln_counts = {
        'critical': Vulnerability.objects.filter(severity='critical').count(),
        'high': Vulnerability.objects.filter(severity='high').count(),
        'medium': Vulnerability.objects.filter(severity='medium').count(),
        'low': Vulnerability.objects.filter(severity='low').count(),
    }

    # Get vulnerability counts by status
    status_counts = {
        'open': Vulnerability.objects.filter(status='open').count(),
        'in_progress': Vulnerability.objects.filter(status='in_progress').count(),
        'resolved': Vulnerability.objects.filter(status='resolved').count(),
        'false_positive': Vulnerability.objects.filter(status='false_positive').count(),
    }

    # Get targets
    targets = Target.objects.filter(is_active=True).order_by('-last_scan')

    # Real-time aggregate CVSS metrics across all findings
    all_vulns = Vulnerability.objects.all()
    cvss_summary = compute_cvss_summary(all_vulns)

    context = {
        'page_title': 'Vulnerability Management',
        'recent_checkups': recent_checkups,
        'vuln_counts': vuln_counts,
        'status_counts': status_counts,
        'targets': targets,
        'cvss_summary': cvss_summary,
    }

    return render(request, 'scanner/vulnerability_dashboard.html', context)


@login_required
def start_vulnerability_scan(request):
    """Start a vulnerability scan for a target."""
    if request.method == 'POST':
        target_id = request.POST.get('target_id')
        scan_type = request.POST.get('scan_type', 'standard')

        if not target_id:
            messages.error(request, 'No target selected.')
            return redirect('scanner:vulnerability_dashboard')

        # Get target
        target = get_object_or_404(Target, id=target_id)

        # Create scanner
        scanner = create_scanner(target, scan_type)

        # Start scan
        success = scanner.start_scan()

        if success:
            messages.success(request, f'Vulnerability scan started for {target}.')
        else:
            messages.error(request, f'Failed to start vulnerability scan for {target}.')

    return redirect('scanner:vulnerability_dashboard')


@login_required
def stop_vulnerability_scan(request):
    """Stop a vulnerability scan for a target."""
    if request.method == 'POST':
        target_id = request.POST.get('target_id')

        if not target_id:
            messages.error(request, 'No target specified.')
            return redirect('scanner:vulnerability_dashboard')

        # Get scanner
        scanner = get_scanner(target_id)

        if scanner:
            # Stop scan
            success = scanner.stop_scan()

            if success:
                messages.success(request, 'Vulnerability scan stopped.')
            else:
                messages.error(request, 'Failed to stop vulnerability scan.')

            # Remove scanner
            remove_scanner(target_id)
        else:
            messages.error(request, 'No active scan found for this target.')

    return redirect('scanner:vulnerability_dashboard')


@login_required
def vulnerability_scan_status(request, target_id):
    """Get the status of a vulnerability scan, falling back to latest DB checkup."""
    scanner = get_scanner(target_id)

    if scanner:
        status = scanner.get_status()
        return JsonResponse(status)

    latest = VulnerabilityCheckup.objects.filter(target_id=target_id).order_by('-timestamp').first()
    if latest and latest.status == 'failed':
        return JsonResponse({
            'running': False,
            'progress': 0,
            'status_message': f"Last {latest.scan_type} scan failed at stage '{latest.failure_stage or 'unknown'}': {latest.error_message or 'Unknown error'}",
            'failed': True,
            'completed': False,
            'error': latest.error_message or '',
            'failure_stage': latest.failure_stage or '',
            'checkup_id': latest.id,
        })

    return JsonResponse({'running': False, 'progress': 0, 'status_message': 'No active scan'})


@login_required
def vulnerability_checkup_detail(request, checkup_id):
    """View details of a vulnerability checkup."""
    checkup = get_object_or_404(VulnerabilityCheckup, id=checkup_id)

    # Get vulnerabilities for this checkup sorted by highest CVSS score first
    vuln_qs = Vulnerability.objects.filter(checkup=checkup).order_by('-cvss_score', 'title')
    cvss_summary = compute_cvss_summary(vuln_qs)

    context = {
        'page_title': f'Vulnerability Checkup: {checkup.target}',
        'checkup': checkup,
        'vulnerabilities': vuln_qs,
        'cvss_summary': cvss_summary,
        'checkup_warnings': checkup.warnings,
        'checkup_diagnostics': checkup.diagnostics,
    }

    return render(request, 'scanner/vulnerability_checkup_detail.html', context)


@login_required
def vulnerabilities_list(request):
    """View for listing vulnerabilities."""
    # Get filter and sort parameters
    severity = request.GET.get('severity')
    status = request.GET.get('status')
    target_id = request.GET.get('target')
    sort = request.GET.get('sort', '-cvss_score')

    allowed_sorts = {
        '-cvss_score': ('-cvss_score', '-discovered_at'),
        'cvss_score': ('cvss_score', '-discovered_at'),
        '-discovered_at': ('-discovered_at',),
        'title': ('title',),
    }
    order_fields = allowed_sorts.get(sort, ('-cvss_score', '-discovered_at'))

    # Base queryset
    vulnerabilities = Vulnerability.objects.select_related('target').order_by(*order_fields)

    # Apply filters
    if severity:
        vulnerabilities = vulnerabilities.filter(severity=severity)

    if status:
        vulnerabilities = vulnerabilities.filter(status=status)

    if target_id:
        vulnerabilities = vulnerabilities.filter(target_id=target_id)

    # Live CVSS summary across the filtered set
    cvss_summary = compute_cvss_summary(vulnerabilities)

    # Paginate results
    paginator = Paginator(vulnerabilities, 20)
    page_number = request.GET.get('page')
    page_obj = paginator.get_page(page_number)

    # Get targets for filter
    targets = Target.objects.filter(is_active=True).order_by('ip_address')

    context = {
        'page_title': 'Vulnerabilities',
        'page_obj': page_obj,
        'targets': targets,
        'cvss_summary': cvss_summary,
        'severity_choices': Vulnerability.SEVERITY_CHOICES,
        'status_choices': Vulnerability.STATUS_CHOICES,
        'current_filters': {
            'severity': severity or '',
            'status': status or '',
            'target': target_id or '',
            'sort': sort,
        }
    }

    return render(request, 'scanner/vulnerabilities_list.html', context)


@login_required
def update_vulnerability_status(request, vuln_id):
    """Update the status of a vulnerability."""
    if request.method == 'POST':
        vulnerability = get_object_or_404(Vulnerability, id=vuln_id)

        # Get new status and notes
        new_status = request.POST.get('status')
        notes = request.POST.get('notes', '')

        if new_status in dict(Vulnerability.STATUS_CHOICES).keys():
            # Update vulnerability
            vulnerability.status = new_status
            vulnerability.save(update_fields=['status', 'last_updated'])
            if vulnerability.checkup_id:
                sync_checkup_counts(vulnerability.checkup)

            messages.success(request, f'Vulnerability status updated to {new_status}.')
        else:
            messages.error(request, 'Invalid status value.')

    # Redirect back to referring page or vulnerabilities list
    referer = request.META.get('HTTP_REFERER')
    if referer:
        return redirect(referer)
    else:
        return redirect('scanner:vulnerabilities_list')


@login_required
def vanish_network_monitor_data(request):
    """Clear all network monitoring data."""
    if request.method == 'POST':
        try:
            # Clear network traffic stats
            NetworkTrafficStats.objects.all().delete()

            # Clear network monitor logs
            NetworkMonitorLog.objects.all().delete()

            # Reset monitor stats if running
            monitor = get_monitor()
            if monitor:
                monitor.reset_stats()

            messages.success(request, 'Network monitoring data has been cleared successfully.')
        except Exception as e:
            messages.error(request, f'Error clearing network monitoring data: {str(e)}')

    return redirect('scanner:network_monitor_dashboard')


@login_required
def vanish_network_alerts_data(request):
    """Clear all network security alerts."""
    if request.method == 'POST':
        try:
            # Delete all network alerts
            NetworkAlert.objects.all().delete()

            messages.success(request, 'Network security alerts have been cleared successfully.')
        except Exception as e:
            messages.error(request, f'Error clearing network alerts: {str(e)}')

    return redirect('scanner:network_alerts')


@login_required
def vanish_vulnerability_data(request):
    """Clear all vulnerability data."""
    if request.method == 'POST':
        try:
            # Delete all vulnerabilities
            Vulnerability.objects.all().delete()

            # Delete all vulnerability checkups
            VulnerabilityCheckup.objects.all().delete()

            messages.success(request, 'Vulnerability data has been cleared successfully.')
        except Exception as e:
            messages.error(request, f'Error clearing vulnerability data: {str(e)}')

    return redirect('scanner:vulnerability_dashboard')
