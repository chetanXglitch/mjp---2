"""
Management command to backfill and refresh real-time CVSS scores for stored
Vulnerability and SoftwareVulnerability records.
"""

from django.core.management.base import BaseCommand

from scanner.cvss_service import refresh_queryset_cvss
from scanner.models import SoftwareVulnerability, Vulnerability


class Command(BaseCommand):
    help = "Refresh real-time CVSS scores (NVD/CVE.org/CIRCL/OSV with CVSS v3.1 fallback) for stored vulnerabilities."

    def add_arguments(self, parser):
        parser.add_argument(
            "--model",
            choices=["both", "vulnerability", "software"],
            default="both",
            help="Which vulnerability model(s) to refresh (default: both).",
        )
        parser.add_argument(
            "--force",
            action="store_true",
            help="Force refresh even for records with recent authoritative scores.",
        )
        parser.add_argument(
            "--only-stale",
            action="store_true",
            help="Only refresh unscored, missing-timestamp, or stale records.",
        )
        parser.add_argument(
            "--cve-only",
            action="store_true",
            help="Only refresh records that have a CVE/OSV identifier.",
        )
        parser.add_argument(
            "--offline-only",
            action="store_true",
            help="Do not contact external APIs; compute scores from vectors/baselines only.",
        )
        parser.add_argument(
            "--limit",
            type=int,
            default=0,
            help="Maximum number of records per model to process (0 = no limit).",
        )

    def handle(self, *args, **options):
        target_model = options["model"]
        force = options["force"]
        only_stale = options["only_stale"]
        only_cve = options["cve_only"]
        allow_network = not options["offline_only"]
        max_items = options["limit"] if options["limit"] > 0 else None

        models_to_run = []
        if target_model in ("both", "vulnerability"):
            models_to_run.append(("Vulnerability", Vulnerability.objects.select_related("checkup", "port_info").all()))
        if target_model in ("both", "software"):
            models_to_run.append(("SoftwareVulnerability", SoftwareVulnerability.objects.select_related("software", "scan").all()))

        for label, qs in models_to_run:
            result = refresh_queryset_cvss(
                qs,
                force=force,
                allow_network=allow_network,
                max_items=max_items,
                only_stale=only_stale,
                only_cve=only_cve,
            )
            self.stdout.write(
                self.style.SUCCESS(
                    f"{label}: updated={result['updated_count']} "
                    f"(live={result['live_count']}, baseline/vector={result['estimated_count']}, "
                    f"skipped={result['skipped_count']})"
                )
            )
