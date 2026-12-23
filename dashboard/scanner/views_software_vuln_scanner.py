"""
Views for software vulnerability scanning functionality.
"""

import logging
import time
import csv
from django.shortcuts import render, get_object_or_404
from django.http import JsonResponse, HttpResponse
from django.contrib.auth.decorators import login_required
from django.utils import timezone

from .models import Target, InstalledSoftware, SoftwareVulnerabilityScan, SoftwareVulnerability
from .software_vulnerability_scanner import create_software_vuln_scanner, get_software_vuln_scanner, SoftwareVulnerabilityScanner
from .cvss_service import compute_cvss_summary

# Configure logging
logger = logging.getLogger(__name__)

@login_required
def software_vuln_scan_home(request):
    """
    Display the software vulnerability scanning home page.
    """
    # Get all targets
    targets = Target.objects.filter(is_active=True).order_by('ip_address')

    # Get recent scans
    recent_scans = SoftwareVulnerabilityScan.objects.all().order_by('-start_time')[:10]

    # Get vulnerability statistics
    all_sw_vulns = SoftwareVulnerability.objects.all()
    cvss_summary = compute_cvss_summary(all_sw_vulns)
    total_vulnerabilities = cvss_summary['total']
    high_vulnerabilities = cvss_summary['critical'] + cvss_summary['high']
    medium_vulnerabilities = cvss_summary['medium']
    low_vulnerabilities = cvss_summary['low'] + cvss_summary['unknown']

    context = {
        'page_title': 'Software Vulnerability Scanner',
        'targets': targets,
        'recent_scans': recent_scans,
        'total_vulnerabilities': total_vulnerabilities,
        'high_vulnerabilities': high_vulnerabilities,
        'medium_vulnerabilities': medium_vulnerabilities,
        'low_vulnerabilities': low_vulnerabilities,
        'cvss_summary': cvss_summary,
    }

    return render(request, 'scanner/software_vuln_scan_home.html', context)

@login_required
def start_software_vuln_scan(request, target_id):
    """
    Start a software vulnerability scan for a target.
    """
    if request.method != 'POST':
        return JsonResponse({'status': 'error', 'message': 'Only POST method is allowed'})

    try:
        # Get the target
        target = get_object_or_404(Target, id=target_id)

        # Create a new scan record
        scan = SoftwareVulnerabilityScan.objects.create(
            target=target,
            status='pending'
        )

        # Create a process ID for state management
        process_id = f"software_vuln_scan_{scan.id}"

        # Create and start the scanner
        scanner = create_software_vuln_scanner(target_id, scan.id)
        success = scanner.start_scan(process_id)

        if success:
            return JsonResponse({
                'status': 'success',
                'message': f'Software vulnerability scan started for {target}',
                'scan_id': scan.id,
                'process_id': process_id
            })
        else:
            return JsonResponse({
                'status': 'error',
                'message': 'Failed to start scan. Another scan might be in progress.'
            })

    except Exception as e:
        logger.error(f"Error starting software vulnerability scan: {str(e)}", exc_info=True)
        return JsonResponse({
            'status': 'error',
            'message': f'Error: {str(e)}'
        })

@login_required
def software_vuln_scan_status(request):
    """
    Get the status of a software vulnerability scan.
    """
    process_id = request.GET.get('process_id')

    if not process_id:
        return JsonResponse({
            'running': False,
            'progress': 0,
            'status_message': 'No process ID provided',
            'completed': False,
            'failed': True,
            'error': 'No process ID provided'
        })

    # Extract scan ID from process ID
    try:
        scan_id = int(process_id.split('_')[-1])
    except (ValueError, IndexError):
        return JsonResponse({
            'running': False,
            'progress': 0,
            'status_message': 'Invalid process ID format',
            'completed': False,
            'failed': True,
            'error': 'Invalid process ID format'
        })

    # Try to get the scanner
    scanner = get_software_vuln_scanner(scan_id)

    if scanner:
        # Get status from scanner
        status = scanner.get_status()
        return JsonResponse(status)

    # If scanner not found, check state manager
    from .state_manager import get_process_data

    data = get_process_data(process_id)

    if data:
        # Get thread status
        from .state_manager import is_thread_alive
        thread_alive = is_thread_alive(process_id)

        # Get minimal data based on request parameters
        minimal = request.GET.get('minimal', 'false').lower() == 'true'

        if not thread_alive and data.get('progress', 0) >= 100:
            # Process is complete, but we'll let the delayed_unregister handle cleanup
            pass

        # Return status from state manager
        response_data = {
            'running': thread_alive,
            'progress': data.get('progress', 0),
            'completed': data.get('completed', False),
            'failed': data.get('failed', False),
        }

        # Always include status message for progress bar
        response_data.update({
            'status_message': data.get('status_message', 'Processing...')
        })

        # Add additional data if not minimal request
        if not minimal:
            response_data.update({
                'vulnerabilities_found': data.get('vulnerabilities_found', 0),
                'error': data.get('error', '')
            })

        return JsonResponse(response_data)

    # If not found in state manager, fall back to persisted DB record so errors are never lost
    try:
        scan = SoftwareVulnerabilityScan.objects.get(id=scan_id)
        return JsonResponse({
            'running': scan.status == 'in_progress',
            'progress': 100 if scan.status in ('completed', 'failed') else 0,
            'status_message': (
                f"Scan failed at stage '{scan.failure_stage or 'unknown'}': {scan.error_message}"
                if scan.status == 'failed' and scan.error_message
                else f"Scan {scan.status}"
            ),
            'completed': scan.status == 'completed',
            'failed': scan.status == 'failed',
            'error': scan.error_message or '',
            'failure_stage': scan.failure_stage or '',
            'warnings': scan.warnings,
            'vulnerabilities_found': scan.total_vulnerabilities,
            'scan_id': scan.id,
        })
    except SoftwareVulnerabilityScan.DoesNotExist:
        return JsonResponse({
            'running': False,
            'progress': 0,
            'status_message': 'Scan not found or completed',
            'completed': False,
            'failed': False
        })

@login_required
def stop_software_vuln_scan(request, scan_id):
    """
    Stop a running software vulnerability scan.
    """
    if request.method != 'POST':
        return JsonResponse({'status': 'error', 'message': 'Only POST method is allowed'})

    try:
        # Get the scan
        scan = get_object_or_404(SoftwareVulnerabilityScan, id=scan_id)

        # Try to get the scanner
        scanner = get_software_vuln_scanner(scan_id)

        if scanner:
            # Stop the scanner
            success = scanner.stop_scan()

            if success:
                return JsonResponse({
                    'status': 'success',
                    'message': 'Scan stopped successfully'
                })
            else:
                return JsonResponse({
                    'status': 'error',
                    'message': 'Failed to stop scan'
                })

        # If scanner not found, update the scan record directly
        scan.status = 'cancelled'
        scan.end_time = timezone.now()
        scan.save()

        # Unregister the process if it exists
        from .state_manager import unregister_process

        process_id = f"software_vuln_scan_{scan_id}"
        unregister_process(process_id)

        return JsonResponse({
            'status': 'success',
            'message': 'Scan marked as cancelled'
        })

    except Exception as e:
        logger.error(f"Error stopping software vulnerability scan: {str(e)}", exc_info=True)
        return JsonResponse({
            'status': 'error',
            'message': f'Error: {str(e)}'
        })

@login_required
def software_vuln_scan_results(request, scan_id):
    """
    Display the results of a software vulnerability scan.
    """
    # Get the scan
    scan = get_object_or_404(SoftwareVulnerabilityScan, id=scan_id)

    # Get vulnerabilities sorted by highest CVSS score first
    vulnerabilities = SoftwareVulnerability.objects.filter(scan=scan).select_related('software').order_by('-cvss_score', 'title')
    cvss_summary = compute_cvss_summary(vulnerabilities)

    # Group vulnerabilities by software and calculate severity counts
    software_vulnerabilities = {}
    software_severity_counts = {}

    for vuln in vulnerabilities:
        software_name = vuln.software.name

        # Initialize if not exists
        if software_name not in software_vulnerabilities:
            software_vulnerabilities[software_name] = []
            software_severity_counts[software_name] = {
                'high': 0,
                'medium': 0,
                'low': 0
            }

        # Add vulnerability to list
        software_vulnerabilities[software_name].append(vuln)

        # Count by severity
        if vuln.severity in ['critical', 'high']:
            software_severity_counts[software_name]['high'] += 1
        elif vuln.severity == 'medium':
            software_severity_counts[software_name]['medium'] += 1
        else:  # low or unknown
            software_severity_counts[software_name]['low'] += 1

    # Create process_id for in-progress scans
    process_id = None
    if scan.status == 'in_progress':
        process_id = f"software_vuln_scan_{scan.id}"

    context = {
        'page_title': f'Software Vulnerability Scan Results - {scan.target}',
        'scan': scan,
        'vulnerabilities': vulnerabilities,
        'software_vulnerabilities': software_vulnerabilities,
        'software_severity_counts': software_severity_counts,
        'cvss_summary': cvss_summary,
        'process_id': process_id,
        'verification_counts': {
            'confirmed': scan.confirmed_vulnerabilities,
            'potential': scan.potential_vulnerabilities,
            'unverified': scan.unverified_vulnerabilities,
        },
        'scan_warnings': scan.warnings,
    }

    return render(request, 'scanner/software_vuln_scan_results.html', context)

@login_required
def installed_software_list(request, target_id):
    """
    Display the list of installed software for a target.
    If no software is found, attempt to fetch it from the agent.
    """
    # Get the target
    target = get_object_or_404(Target, id=target_id)

    # Check if we need to refresh the data
    refresh = request.GET.get('refresh', 'false').lower() == 'true'

    # Get installed software
    software = InstalledSoftware.objects.filter(target=target).order_by('name')

    # If no software found or refresh requested, try to fetch from agent using unified framing helper
    fetching = False
    fetch_error = None
    fetch_warnings = []
    if (not software.exists() or refresh) and target.is_active:
        try:
            from .software_vulnerability_scanner import (
                fetch_installed_software_from_agent,
                save_installed_software,
            )

            sw_dicts, fetch_warnings, fetch_err = fetch_installed_software_from_agent(target)
            if fetch_err:
                fetch_error = fetch_err
                logger.error("Error fetching installed software for target %s: %s", target.ip_address, fetch_err)
            elif sw_dicts:
                save_installed_software(target, sw_dicts)
                logger.info("Saved %d installed software items for target %s", len(sw_dicts), target.ip_address)
            else:
                fetch_error = "Agent returned an empty software inventory."

            software = InstalledSoftware.objects.filter(target=target).order_by('name')
        except Exception as e:
            logger.error(f"Error in installed_software_list: {str(e)}", exc_info=True)
            fetch_error = f"{type(e).__name__}: {str(e)}"
            fetching = False

    # Get vulnerability counts
    vulnerable_software = software.filter(is_vulnerable=True).count()

    context = {
        'page_title': f'Installed Software - {target}',
        'target': target,
        'software': software,
        'total_software': software.count(),
        'vulnerable_software': vulnerable_software,
        'fetching': fetching,
        'fetch_error': fetch_error,
        'fetch_warnings': fetch_warnings,
        'refresh': refresh
    }

    return render(request, 'scanner/installed_software_list.html', context)

@login_required
def software_vulnerability_detail(request, vuln_id):
    """
    Display details of a specific software vulnerability.
    """
    # Get the vulnerability
    vulnerability = get_object_or_404(SoftwareVulnerability, id=vuln_id)

    context = {
        'page_title': f'Vulnerability Detail - {vulnerability.cve_id or vulnerability.title}',
        'vulnerability': vulnerability
    }

    return render(request, 'scanner/software_vulnerability_detail.html', context)

@login_required
def vanish_software_vuln_data(request):
    """
    Clear all software vulnerability data.
    """
    if request.method == 'POST':
        try:
            # Delete all software vulnerabilities
            SoftwareVulnerability.objects.all().delete()

            # Delete all software vulnerability scans
            SoftwareVulnerabilityScan.objects.all().delete()

            # Reset vulnerability flags on installed software
            InstalledSoftware.objects.filter(is_vulnerable=True).update(is_vulnerable=False)

            # Return success message
            return JsonResponse({
                'status': 'success',
                'message': 'Software vulnerability data has been cleared successfully.'
            })
        except Exception as e:
            logger.error(f"Error clearing software vulnerability data: {str(e)}")
            return JsonResponse({
                'status': 'error',
                'message': f'Error clearing software vulnerability data: {str(e)}'
            })

    # If not POST, redirect to home
    return JsonResponse({
        'status': 'error',
        'message': 'Only POST method is allowed'
    })

@login_required
def export_installed_software_csv(request, target_id):
    """
    Export the installed software list as a CSV file.
    """
    # Get the target
    target = get_object_or_404(Target, id=target_id)

    # Get installed software
    software = InstalledSoftware.objects.filter(target=target).order_by('name')

    # Create the HttpResponse object with CSV header
    response = HttpResponse(content_type='text/csv')
    response['Content-Disposition'] = f'attachment; filename="installed_software_{target.ip_address}_{timezone.now().strftime("%Y%m%d_%H%M%S")}.csv"'

    # Create CSV writer
    writer = csv.writer(response)

    # Write header row
    writer.writerow(['Name', 'Version', 'Vendor', 'Install Date', 'Install Location', 'Last Checked', 'Vulnerable'])

    # Write data rows
    for sw in software:
        writer.writerow([
            sw.name,
            sw.version or '',
            sw.vendor or '',
            sw.install_date.strftime('%Y-%m-%d') if sw.install_date else '',
            sw.install_location or '',
            sw.last_checked.strftime('%Y-%m-%d %H:%M:%S') if sw.last_checked else '',
            'Yes' if sw.is_vulnerable else 'No'
        ])

    logger.info(f"Exported {software.count()} software items as CSV for target {target.ip_address}")

    return response
