import json
from io import StringIO
from unittest.mock import MagicMock, patch

from django.contrib.auth.models import User
from django.core.management import call_command
from django.test import TestCase
from django.urls import reverse
from django.utils import timezone

from scanner.cvss_service import (
    calculate_cvss_score,
    clear_cvss_cache,
    compute_cvss_summary,
    estimate_baseline_cvss,
    extract_circl_cvss,
    extract_cve_v5_cvss,
    extract_nvd_cvss,
    extract_osv_cvss,
    extract_vulners_cvss,
    lookup_live_cvss,
    refresh_vulnerability_cvss,
    score_to_severity,
)
from scanner.models import (
    InstalledSoftware,
    PortInfo,
    PortScanResult,
    SoftwareVulnerability,
    SoftwareVulnerabilityScan,
    Target,
    Vulnerability,
    VulnerabilityCheckup,
)
from scanner.port_vulnerability_scanner import PortVulnerabilityScanner
from scanner.software_vulnerability_scanner import SoftwareVulnerabilityScanner
from scanner.vulnerability_scanner import VulnerabilityScanner


def _mock_response(status_code=200, payload=None):
    resp = MagicMock()
    resp.status_code = status_code
    resp.json.return_value = payload if payload is not None else {}
    return resp


class CvssCalculationTests(TestCase):
    """Verify exact FIRST.org CVSS vector calculation math."""

    def test_known_cvss_v31_vectors(self):
        cases = [
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "critical"),
            ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 8.8, "high"),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1, "medium"),
            ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H", 9.9, "critical"),
            ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H", 8.1, "high"),
            ("CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N", 0.0, "unknown"),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", 5.3, "medium"),
            ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N", 3.7, "low"),
        ]
        for vector, expected_score, expected_severity in cases:
            with self.subTest(vector=vector):
                result = calculate_cvss_score(vector)
                self.assertEqual(result["score"], expected_score)
                self.assertEqual(result["severity"], expected_severity)
                self.assertEqual(result["version"], "3.1")

    def test_cvss_v30_and_v20_vectors(self):
        v30 = calculate_cvss_score("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
        self.assertEqual(v30["score"], 9.8)
        self.assertEqual(v30["version"], "3.0")

        v20 = calculate_cvss_score("(AV:N/AC:L/Au:N/C:C/I:C/A:C)")
        self.assertEqual(v20["score"], 10.0)
        self.assertEqual(v20["version"], "2.0")
        self.assertEqual(v20["severity"], "critical")

    def test_cvss_v40_requires_supplied_score(self):
        vec = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
        res = calculate_cvss_score(vec, supplied_score=9.3)
        self.assertEqual(res["score"], 9.3)
        self.assertEqual(res["version"], "4.0")
        with self.assertRaises(ValueError):
            calculate_cvss_score(vec)

    def test_invalid_vector_raises(self):
        with self.assertRaises(ValueError):
            calculate_cvss_score("CVSS:3.1/AV:Z/AC:L")


class CvssExtractorsAndLiveLookupTests(TestCase):
    """Verify multi-source CVSS extraction and fallback priority."""

    def setUp(self):
        clear_cvss_cache()

    def test_extract_nvd_prefers_primary_and_supports_v40(self):
        cve_v40 = {
            "id": "CVE-2025-0001",
            "metrics": {
                "cvssMetricV40": [
                    {
                        "type": "Primary",
                        "cvssData": {
                            "version": "4.0",
                            "baseScore": 9.3,
                            "vectorString": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
                        },
                    }
                ]
            },
        }
        res = extract_nvd_cvss(cve_v40)
        self.assertEqual(res["score"], 9.3)
        self.assertEqual(res["version"], "4.0")
        self.assertEqual(res["source"], "nvd")

        cve_mixed = {
            "id": "CVE-2021-34527",
            "metrics": {
                "cvssMetricV31": [
                    {
                        "type": "Secondary",
                        "cvssData": {
                            "version": "3.1",
                            "baseScore": 9.8,
                            "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                        },
                    },
                    {
                        "type": "Primary",
                        "cvssData": {
                            "version": "3.1",
                            "baseScore": 8.8,
                            "vectorString": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
                        },
                    },
                ]
            },
        }
        res_mixed = extract_nvd_cvss(cve_mixed)
        self.assertEqual(res_mixed["score"], 8.8)
        self.assertEqual(res_mixed["severity"], "high")

    def test_extract_cve_v5_from_adp(self):
        doc = {
            "cveMetadata": {"cveId": "CVE-2024-9999"},
            "containers": {
                "cna": {"descriptions": [{"lang": "en", "value": "Test"}]},
                "adp": [
                    {
                        "metrics": [
                            {
                                "cvssV3_1": {
                                    "version": "3.1",
                                    "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                                }
                            }
                        ]
                    }
                ],
            },
        }
        res = extract_cve_v5_cvss(doc)
        self.assertEqual(res["score"], 7.5)
        self.assertEqual(res["source"], "cve_org")

    def test_extract_osv_circl_vulners(self):
        osv_doc = {
            "id": "GHSA-test-1234-5678",
            "severity": [
                {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}
            ],
        }
        osv_res = extract_osv_cvss(osv_doc)
        self.assertEqual(osv_res["score"], 9.8)
        self.assertEqual(osv_res["source"], "osv")

        self.assertIsNone(extract_circl_cvss({"id": "CVE-2024-0001", "cvss": None}))
        circl_res = extract_circl_cvss({"id": "CVE-2024-0002", "cvss3": 8.2, "cvss-vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N"})
        self.assertEqual(circl_res["score"], 8.2)

        vulners_res = extract_vulners_cvss({
            "id": "CVE-2024-0003",
            "cvss3": {"cvssV3": {"baseScore": 9.1, "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"}},
        })
        self.assertEqual(vulners_res["score"], 9.1)

    @patch("scanner.cvss_service.requests.get")
    def test_live_lookup_falls_back_from_nvd_to_cve_org_and_caches(self, mock_get):
        cve_org_payload = {
            "cveMetadata": {"cveId": "CVE-2021-34527"},
            "containers": {
                "cna": {
                    "metrics": [
                        {
                            "cvssV3_1": {
                                "version": "3.1",
                                "baseScore": 8.8,
                                "vectorString": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
                            }
                        }
                    ]
                }
            },
        }
        mock_get.side_effect = [
            _mock_response(503),
            _mock_response(200, cve_org_payload),
        ]

        first = lookup_live_cvss("CVE-2021-34527")
        second = lookup_live_cvss("CVE-2021-34527")
        self.assertEqual(first["source"], "cve_org")
        self.assertEqual(first["score"], 8.8)
        self.assertEqual(second["score"], 8.8)
        self.assertEqual(mock_get.call_count, 2)  # Cached on second lookup

    def test_estimate_baseline_for_known_and_non_cve_findings(self):
        pn = estimate_baseline_cvss(cve_id="CVE-2021-34527", title="PrintNightmare")
        self.assertEqual(pn["score"], 8.8)
        self.assertEqual(pn["source"], "estimated")

        smb = estimate_baseline_cvss(title="SMB Protocol Version 1 Enabled", severity="high")
        self.assertEqual(smb["score"], 8.1)
        self.assertEqual(smb["severity"], "high")


class ScannerIntegrationTests(TestCase):
    """Ensure all scanner pipelines persist real-time CVSS metadata properly."""

    def setUp(self):
        clear_cvss_cache()
        self.target = Target.objects.create(ip_address="192.168.1.50", hostname="test-host")

    @patch("scanner.cvss_service.lookup_live_cvss")
    def test_agent_scan_saves_cvss_and_preserves_checkup_counts(self, mock_live):
        mock_live.return_value = {
            "score": 8.8,
            "severity": "high",
            "version": "3.1",
            "vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
            "source": "nvd",
            "source_label": "NVD Live",
        }
        agent_payload = {
            "status": "completed",
            "vulnerabilities": [
                {
                    "title": "Windows Print Spooler RCE (PrintNightmare)",
                    "description": "Remote code execution via Print Spooler.",
                    "severity": "critical",
                    "cve_id": "CVE-2021-34527",
                    "affected_component": "Windows 10",
                    "remediation_steps": "Patch Windows.",
                },
                {
                    "title": "SMB Protocol Version 1 Enabled",
                    "description": "SMBv1 is enabled.",
                    "severity": "high",
                    "cve_id": None,
                    "cvss_score": 8.1,
                    "cvss_version": "3.1",
                    "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
                    "affected_component": "smb on port 445",
                    "remediation_steps": "Disable SMBv1.",
                },
            ],
        }

        scanner = VulnerabilityScanner(self.target, scan_type="quick")
        scanner.checkup = VulnerabilityCheckup.objects.create(target=self.target, status="in_progress", scan_type="quick")

        fake_hc = MagicMock()
        fake_hc.send_command.return_value = json.dumps(agent_payload)
        fake_proto = MagicMock()
        fake_proto.CMD_VULNERABILITY_SCAN = 0x50

        def fake_module(spec):
            if spec.name == "host_controller":
                return fake_hc
            return fake_proto

        with patch("importlib.util.spec_from_file_location") as mock_spec, \
             patch("importlib.util.module_from_spec", side_effect=fake_module):
            spec_hc = MagicMock(name="host_controller")
            spec_hc.name = "host_controller"
            spec_proto = MagicMock(name="protocol")
            spec_proto.name = "protocol"
            mock_spec.side_effect = [spec_hc, spec_proto]
            scanner._run_scan()

        scanner.checkup.refresh_from_db()
        # Regression check: agent scan counts must NOT be overwritten to 0
        self.assertEqual(scanner.checkup.total_vulnerabilities, 2)
        self.assertEqual(scanner.checkup.high_vulnerabilities, 2)

        pn_vuln = Vulnerability.objects.get(checkup=scanner.checkup, cve_id="CVE-2021-34527")
        self.assertEqual(pn_vuln.cvss_score, 8.8)
        self.assertEqual(pn_vuln.cvss_source, "nvd")
        self.assertEqual(pn_vuln.cvss_version, "3.1")
        self.assertEqual(pn_vuln.severity, "high")
        self.assertIsNotNone(pn_vuln.cvss_updated_at)

        smb_vuln = Vulnerability.objects.get(checkup=scanner.checkup, cve_id__isnull=True)
        self.assertEqual(smb_vuln.cvss_score, 8.1)
        self.assertEqual(smb_vuln.cvss_vector, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H")

    @patch("scanner.port_vulnerability_scanner.requests.get")
    def test_port_vuln_scanner_extracts_nvd_cvss_metadata(self, mock_get):
        mock_get.return_value = _mock_response(
            200,
            {
                "vulnerabilities": [
                    {
                        "cve": {
                            "id": "CVE-2019-0708",
                            "descriptions": [{"lang": "en", "value": "BlueKeep RDP RCE"}],
                            "metrics": {
                                "cvssMetricV31": [
                                    {
                                        "type": "Primary",
                                        "cvssData": {
                                            "version": "3.1",
                                            "baseScore": 9.8,
                                            "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                                        },
                                    }
                                ]
                            },
                        }
                    }
                ]
            },
        )

        port_scan = PortScanResult.objects.create(target=self.target, status="completed", open_ports_count=1)
        port_info = PortInfo.objects.create(scan_result=port_scan, port_number=3389, service_name="rdp")
        scanner = PortVulnerabilityScanner(port_scan)
        vulns = scanner._check_nvd_api("rdp", None)
        scanner._apply_vulnerabilities_to_port(port_info, vulns)

        saved = Vulnerability.objects.get(port_info=port_info, cve_id="CVE-2019-0708")
        self.assertEqual(saved.cvss_score, 9.8)
        self.assertEqual(saved.cvss_version, "3.1")
        self.assertEqual(saved.cvss_source, "nvd")
        self.assertEqual(saved.severity, "critical")

    def test_software_vuln_scanner_parses_osv_and_cve_v5(self):
        sw_scan = SoftwareVulnerabilityScan.objects.create(target=self.target, status="in_progress")
        sw = InstalledSoftware.objects.create(target=self.target, name="requests", version="2.20.0")
        scanner = SoftwareVulnerabilityScanner(self.target.id, sw_scan.id)

        osv_items = scanner._parse_osv_vulns(
            [
                {
                    "id": "GHSA-9wx4-h78v-vm56",
                    "aliases": ["CVE-2024-35195"],
                    "summary": "Requests cert verification bypass",
                    "details": "Session verify bug",
                    "severity": [
                        {"type": "CVSS_V3", "score": "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:H/I:H/A:N"}
                    ],
                }
            ],
            "requests",
            "2.20.0",
        )
        self.assertEqual(len(osv_items), 1)
        self.assertEqual(osv_items[0]["cve_id"], "CVE-2024-35195")
        self.assertEqual(osv_items[0]["cvss_score"], 5.6)
        self.assertEqual(osv_items[0]["cvss_source"], "osv")

        local_parsed = scanner._parse_cve_json(
            {
                "cveMetadata": {"cveId": "CVE-2024-1111"},
                "containers": {
                    "cna": {
                        "descriptions": [{"lang": "en", "value": "Example issue"}],
                        "metrics": [
                            {
                                "cvssV3_1": {
                                    "version": "3.1",
                                    "baseScore": 7.5,
                                    "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                                }
                            }
                        ],
                    }
                },
            },
            "example",
            "1.0",
        )
        self.assertEqual(local_parsed["cvss_score"], 7.5)
        self.assertEqual(local_parsed["cvss_source"], "local_cve")

    def test_management_command_offline_backfill(self):
        checkup = VulnerabilityCheckup.objects.create(target=self.target, status="completed")
        vuln = Vulnerability.objects.create(
            checkup=checkup,
            target=self.target,
            title="Windows Print Spooler RCE (PrintNightmare)",
            description="PrintNightmare",
            severity="critical",
            cve_id="CVE-2021-34527",
            cvss_score=0.0,
            affected_component="Windows 10",
            remediation_steps="Patch",
        )
        out = StringIO()
        call_command("refresh_cvss", "--offline-only", stdout=out)
        vuln.refresh_from_db()
        checkup.refresh_from_db()
        self.assertEqual(vuln.cvss_score, 8.8)
        self.assertEqual(vuln.cvss_version, "3.1")
        self.assertEqual(vuln.cvss_source, "estimated")
        self.assertEqual(checkup.total_vulnerabilities, 1)


class CvssApiAndTemplateTests(TestCase):
    """Verify real-time CVSS JSON endpoints and template rendering."""

    def setUp(self):
        clear_cvss_cache()
        self.user = User.objects.create_user(username="tester", password="secret-password")
        self.client.force_login(self.user)
        self.target = Target.objects.create(ip_address="10.0.0.5", hostname="api-host")
        self.checkup = VulnerabilityCheckup.objects.create(target=self.target, status="completed")
        self.vuln = Vulnerability.objects.create(
            checkup=self.checkup,
            target=self.target,
            title="PrintNightmare",
            description="Windows Print Spooler RCE",
            severity="critical",
            cve_id="CVE-2021-34527",
            cvss_score=0.0,
            affected_component="Windows 10",
            remediation_steps="Install update",
        )
        self.port_scan = PortScanResult.objects.create(target=self.target, status="completed", open_ports_count=1)
        self.port_info = PortInfo.objects.create(scan_result=self.port_scan, port_number=445, service_name="smb")
        self.port_vuln = Vulnerability.objects.create(
            port_info=self.port_info,
            target=self.target,
            title="SMB Protocol Version 1 Enabled",
            description="SMBv1 enabled",
            severity="high",
            cvss_score=8.1,
            cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
            cvss_version="3.1",
            cvss_source="estimated",
            cvss_updated_at=timezone.now(),
            affected_component="smb on port 445",
            remediation_steps="Disable SMBv1",
        )
        self.sw = InstalledSoftware.objects.create(target=self.target, name="Apache", version="2.4.49", is_vulnerable=True)
        self.sw_scan = SoftwareVulnerabilityScan.objects.create(target=self.target, status="completed", total_software=1, vulnerable_software=1, total_vulnerabilities=1, high_vulnerabilities=1)
        self.sw_vuln = SoftwareVulnerability.objects.create(
            scan=self.sw_scan,
            software=self.sw,
            title="Apache Path Traversal",
            description="Path traversal",
            severity="high",
            cve_id="CVE-2021-41773",
            cvss_score=7.5,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            cvss_version="3.1",
            cvss_source="nvd",
            cvss_updated_at=timezone.now(),
        )

    @patch("scanner.cvss_service.lookup_live_cvss")
    def test_cvss_refresh_single_and_batch(self, mock_live):
        mock_live.return_value = {
            "score": 8.8,
            "severity": "high",
            "version": "3.1",
            "vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
            "source": "nvd",
            "source_label": "NVD Live",
        }
        resp = self.client.post(
            reverse("scanner:cvss_refresh"),
            data=json.dumps({"model_type": "vulnerability", "vuln_id": self.vuln.id, "force": True}),
            content_type="application/json",
        )
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data["status"], "success")
        self.assertEqual(data["item"]["cvss_score"], 8.8)
        self.assertEqual(data["item"]["cvss_source"], "nvd")
        self.assertEqual(data["summary"]["average_cvss"], 8.8)

        batch = self.client.post(
            reverse("scanner:cvss_refresh"),
            data=json.dumps({"scope": "software_scan", "scope_id": self.sw_scan.id, "allow_network": False}),
            content_type="application/json",
        )
        self.assertEqual(batch.status_code, 200)
        self.assertEqual(batch.json()["updated_count"], 1)

    @patch("scanner.views_cvss.lookup_live_cvss")
    def test_cvss_live_lookup_and_calculate_and_summary(self, mock_live):
        mock_live.return_value = {
            "score": 9.8,
            "severity": "critical",
            "version": "3.1",
            "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "source": "nvd",
            "source_label": "NVD Live",
        }
        lookup_resp = self.client.get(reverse("scanner:cvss_live_lookup"), {"cve_id": "CVE-2019-0708"})
        self.assertEqual(lookup_resp.status_code, 200)
        self.assertTrue(lookup_resp.json()["live"])
        self.assertEqual(lookup_resp.json()["result"]["score"], 9.8)

        calc_resp = self.client.post(
            reverse("scanner:cvss_calculate"),
            data=json.dumps({
                "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                "model_type": "vulnerability",
                "vuln_id": self.vuln.id,
                "save": True,
            }),
            content_type="application/json",
        )
        self.assertEqual(calc_resp.status_code, 200)
        self.vuln.refresh_from_db()
        self.assertEqual(self.vuln.cvss_score, 9.8)
        self.assertEqual(self.vuln.cvss_source, "manual")
        self.assertEqual(self.vuln.severity, "critical")

        summary_resp = self.client.get(reverse("scanner:cvss_summary"), {"scope": "vulnerability"})
        self.assertEqual(summary_resp.status_code, 200)
        self.assertEqual(summary_resp.json()["summary"]["total"], 2)
        self.assertEqual(summary_resp.json()["summary"]["max_cvss"], 9.8)

    def test_cvss_endpoints_require_login(self):
        self.client.logout()
        self.assertEqual(self.client.get(reverse("scanner:cvss_summary")).status_code, 302)
        self.assertEqual(self.client.post(reverse("scanner:cvss_refresh")).status_code, 302)

    def test_all_vulnerability_pages_render_cvss_ui(self):
        # Django 4.2's test-client template_rendered hook hits a known copy() bug on Python 3.14;
        # render each view directly via RequestFactory so full template compilation and output are verified.
        from django.test import RequestFactory
        from scanner import views_monitoring, views_port_vuln_scanner, views_software_vuln_scanner

        rf = RequestFactory()
        cases = [
            (reverse("scanner:vulnerability_dashboard"), views_monitoring.vulnerability_dashboard, {}),
            (reverse("scanner:vulnerabilities_list"), views_monitoring.vulnerabilities_list, {}),
            (reverse("scanner:vulnerability_checkup_detail", args=[self.checkup.id]), views_monitoring.vulnerability_checkup_detail, {"checkup_id": self.checkup.id}),
            (reverse("scanner:port_vuln_scan_results", args=[self.port_scan.id]), views_port_vuln_scanner.port_vuln_scan_results, {"scan_id": self.port_scan.id}),
            (reverse("scanner:software_vuln_scan_home"), views_software_vuln_scanner.software_vuln_scan_home, {}),
            (reverse("scanner:software_vuln_scan_results", args=[self.sw_scan.id]), views_software_vuln_scanner.software_vuln_scan_results, {"scan_id": self.sw_scan.id}),
            (reverse("scanner:software_vulnerability_detail", args=[self.sw_vuln.id]), views_software_vuln_scanner.software_vulnerability_detail, {"vuln_id": self.sw_vuln.id}),
        ]
        for url, view_fn, kwargs in cases:
            with self.subTest(url=url):
                req = rf.get(url)
                req.user = self.user
                resp = view_fn(req, **kwargs)
                self.assertEqual(resp.status_code, 200)
                body = resp.content.decode("utf-8")
                self.assertIn("cvssCalcModal", body)
                self.assertIn("cvss-realtime.js", body)
