"""
Comprehensive regression and integration tests for ZAMBOT debugging & accuracy fixes.
"""

import json
import os
import socket
import sys
import tempfile
import threading
import time
import zlib
from unittest.mock import MagicMock, patch

from django.contrib.auth.models import User
from django.test import RequestFactory, TestCase
from django.urls import reverse

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from proto.agent.agent_listener import handle_client
from proto.agent.software_inventory import _deduplicate_software, collect_installed_software, parse_install_date
from proto.agent.vulnerability_scanner import (
    VulnerabilityScanner as AgentVulnScanner,
    evaluate_printnightmare,
    evaluate_smbv1_status,
)
from proto.host.host_controller import send_command, send_command_detailed
from proto.pro.protocol import (
    CMD_GET_INSTALLED_SOFTWARE_JSON,
    CMD_VULNERABILITY_SCAN,
    FLAG_COMPRESSED,
    HEADER_SIZE,
    MAGIC_HEADER,
    PROTOCOL_VERSION,
    ProtocolError,
    pack_header,
    recv_exact,
    unpack_header,
)

from scanner import views_monitoring, views_port_scanner, views_software_vuln_scanner
from scanner.models import (
    InstalledSoftware,
    SoftwareVulnerability,
    SoftwareVulnerabilityScan,
    Target,
    Vulnerability,
    VulnerabilityCheckup,
)
from scanner.port_scanner import find_nmap_binary, verify_nmap_binary
from scanner.software_vulnerability_scanner import (
    SoftwareVulnerabilityScanner,
    compare_versions,
    evaluate_nvd_cpe_match,
    evaluate_osv_affected,
    is_version_in_bounds,
    normalize_version,
)
from scanner.vulnerability_scanner import VulnerabilityScanner as DashboardVulnScanner


def _start_ephemeral_tcp_server(handler_fn):
    """Start a local TCP server on an OS-assigned loopback port for safe isolated testing."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    port = srv.getsockname()[1]

    def _serve():
        try:
            conn, addr = srv.accept()
            handler_fn(conn, addr)
        except OSError:
            pass
        finally:
            srv.close()

    t = threading.Thread(target=_serve, daemon=True)
    t.start()
    return port, t


class ProtocolAndTransportTests(TestCase):
    """Regression tests for 2048-byte truncation, zlib compression, timeouts, and bad headers."""

    def test_multi_chunk_uncompressed_payload_2800_bytes_not_truncated(self):
        """Regression: payloads between 2049 and 4096 bytes sent in 2048-byte chunks must be read completely."""
        expected_obj = {
            "status": "completed",
            "scan_type": "standard",
            "padding": "X" * 2650,
            "vulnerabilities": [{"title": "Sample", "severity": "low"}],
        }
        expected_bytes = json.dumps(expected_obj).encode("utf-8")
        self.assertGreater(len(expected_bytes), 2048)
        self.assertLess(len(expected_bytes), 4096)

        def _chunked_server(conn, _addr):
            hdr = recv_exact(conn, HEADER_SIZE)
            _, _, _, req_id, _, payload_len, _ = unpack_header(hdr)
            if payload_len:
                recv_exact(conn, payload_len)
            resp_hdr = pack_header(PROTOCOL_VERSION, 0, req_id, 0, len(expected_bytes))
            conn.sendall(resp_hdr)
            # Mimic agent sending in 2048-byte chunks with a tiny gap
            conn.sendall(expected_bytes[:2048])
            time.sleep(0.05)
            conn.sendall(expected_bytes[2048:])
            conn.close()

        port, t = _start_ephemeral_tcp_server(_chunked_server)
        res = send_command_detailed("127.0.0.1", CMD_VULNERABILITY_SCAN, "standard", target_port=port, max_retries=0)
        t.join(timeout=5)
        self.assertTrue(res["ok"], f"Expected ok=True, got: {res}")
        self.assertFalse(res["compressed"])
        parsed = json.loads(res["text"])
        self.assertEqual(parsed["padding"], expected_obj["padding"])

    def test_large_compressed_response_decompressed(self):
        """Regression: responses > 10KB compressed with FLAG_COMPRESSED must decompress cleanly."""
        big_obj = {
            "status": "completed",
            "scan_type": "deep",
            "data": [{"idx": i, "name": f"entry-{i}", "detail": "A" * 120} for i in range(1500)],
        }
        raw = json.dumps(big_obj).encode("utf-8")
        self.assertGreater(len(raw), 200000)
        compressed = zlib.compress(raw, level=6)

        def _compressed_server(conn, _addr):
            hdr = recv_exact(conn, HEADER_SIZE)
            _, _, _, req_id, _, payload_len, _ = unpack_header(hdr)
            if payload_len:
                recv_exact(conn, payload_len)
            resp_hdr = pack_header(PROTOCOL_VERSION, FLAG_COMPRESSED, req_id, 0, len(compressed))
            conn.sendall(resp_hdr)
            for off in range(0, len(compressed), 1024):
                conn.sendall(compressed[off : off + 1024])
            conn.close()

        port, t = _start_ephemeral_tcp_server(_compressed_server)
        res = send_command_detailed("127.0.0.1", CMD_VULNERABILITY_SCAN, "deep", target_port=port, max_retries=0)
        t.join(timeout=5)
        self.assertTrue(res["ok"], f"Expected ok=True, got: {res}")
        self.assertTrue(res["compressed"])
        self.assertEqual(len(res["data"]), len(raw))
        parsed = json.loads(res["text"])
        self.assertEqual(len(parsed["data"]), 1500)

    def test_truncated_payload_and_bad_magic_reported_cleanly(self):
        def _truncated_server(conn, _addr):
            hdr = recv_exact(conn, HEADER_SIZE)
            _, _, _, req_id, _, payload_len, _ = unpack_header(hdr)
            if payload_len:
                recv_exact(conn, payload_len)
            resp_hdr = pack_header(PROTOCOL_VERSION, 0, req_id, 0, 500)
            conn.sendall(resp_hdr + b'{"status":"partial')
            conn.close()

        port, t = _start_ephemeral_tcp_server(_truncated_server)
        res = send_command_detailed("127.0.0.1", CMD_VULNERABILITY_SCAN, "quick", target_port=port, max_retries=0)
        t.join(timeout=5)
        self.assertFalse(res["ok"])
        self.assertEqual(res["error_type"], "protocol")
        self.assertEqual(res["stage"], "recv_payload")

        def _bad_magic_server(conn, _addr):
            recv_exact(conn, HEADER_SIZE)
            conn.sendall(b"NOTZAM" + b"\x00" * 13)
            conn.close()

        port2, t2 = _start_ephemeral_tcp_server(_bad_magic_server)
        res2 = send_command_detailed("127.0.0.1", CMD_VULNERABILITY_SCAN, "quick", target_port=port2, max_retries=0)
        t2.join(timeout=5)
        self.assertFalse(res2["ok"])
        self.assertEqual(res2["error_type"], "protocol")
        self.assertEqual(res2["stage"], "parse_header")

    def test_timeout_and_connection_refused_diagnostics(self):
        def _slow_server(conn, _addr):
            recv_exact(conn, HEADER_SIZE)
            time.sleep(2.5)
            conn.close()

        port, t = _start_ephemeral_tcp_server(_slow_server)
        res = send_command_detailed(
            "127.0.0.1",
            CMD_VULNERABILITY_SCAN,
            "quick",
            target_port=port,
            read_timeout=0.6,
            max_retries=0,
        )
        t.join(timeout=4)
        self.assertFalse(res["ok"])
        self.assertEqual(res["error_type"], "timeout")
        self.assertIn("Timed out", res["error"])

        # Connection refused on unused port
        tmp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        tmp.bind(("127.0.0.1", 0))
        closed_port = tmp.getsockname()[1]
        tmp.close()
        res_refused = send_command_detailed("127.0.0.1", CMD_VULNERABILITY_SCAN, "quick", target_port=closed_port, max_retries=0)
        self.assertFalse(res_refused["ok"])
        self.assertIn(res_refused["error_type"], ("connection_refused", "network"))

    def test_agent_handler_error_returns_structured_json(self):
        def _err_agent(conn, addr):
            with patch("proto.agent.agent_listener.command_dispatcher", side_effect=RuntimeError("boom test failure")):
                handle_client(conn, addr)

        port, t = _start_ephemeral_tcp_server(_err_agent)
        res = send_command_detailed("127.0.0.1", CMD_VULNERABILITY_SCAN, "standard", target_port=port, max_retries=0)
        t.join(timeout=5)
        self.assertFalse(res["ok"])
        self.assertEqual(res["error_type"], "agent_error")
        self.assertIn("boom test failure", res["error"])
        parsed = json.loads(res["text"])
        self.assertEqual(parsed["status"], "failed")
        self.assertIn("traceback", parsed)


class FalsePositivePreventionTests(TestCase):
    """Verify PrintNightmare and SMBv1 logic never fabricate false positives."""

    def test_printnightmare_patched_windows11_and_win10(self):
        # User's Windows 11 build (reported in registry as Windows 10 build 26300.10253)
        self.assertIsNone(
            evaluate_printnightmare(
                {"os_name": "Windows", "product_name": "Windows 10 Home Single Language", "build_number": "26300", "ubr": "10253"},
                spooler_status="Running",
                spooler_start_type="Automatic",
                point_and_print={},
            )
        )
        # Windows 10 21H1 patched by KB5004945 (19043.1083)
        self.assertIsNone(
            evaluate_printnightmare(
                {"os_name": "Windows", "product_name": "Windows 10 Pro", "build_number": "19043", "ubr": "1083"},
                spooler_status="Running",
                spooler_start_type="Automatic",
                point_and_print={},
            )
        )
        # Patched OS but insecure Point-and-Print -> potential policy issue, NOT CVE-2021-34527 RCE
        pnp_finding = evaluate_printnightmare(
            {"os_name": "Windows", "product_name": "Windows 11 Pro", "build_number": "22631", "ubr": "4000"},
            spooler_status="Running",
            spooler_start_type="Automatic",
            point_and_print={"NoWarningNoElevationOnInstall": 1, "RestrictDriverInstallationToAdministrators": 0},
        )
        self.assertIsNotNone(pnp_finding)
        self.assertIsNone(pnp_finding["cve_id"])
        self.assertEqual(pnp_finding["verification_status"], "potential")

    def test_printnightmare_unpatched_and_mitigated(self):
        # Unpatched 19043.1052 + Spooler running -> confirmed CVE-2021-34527
        vuln = evaluate_printnightmare(
            {"os_name": "Windows", "product_name": "Windows 10 Pro", "build_number": "19043", "ubr": "1052"},
            spooler_status="Running",
            spooler_start_type="Automatic",
            point_and_print={},
        )
        self.assertIsNotNone(vuln)
        self.assertEqual(vuln["cve_id"], "CVE-2021-34527")
        self.assertEqual(vuln["verification_status"], "confirmed")

        # Unpatched 19043.1052 + Spooler disabled -> NOT vulnerable
        self.assertIsNone(
            evaluate_printnightmare(
                {"os_name": "Windows", "product_name": "Windows 10 Pro", "build_number": "19043", "ubr": "1052"},
                spooler_status="Stopped",
                spooler_start_type="Disabled",
                point_and_print={},
            )
        )

        # Unpatched 19043.1052 + RestrictDriverInstallationToAdministrators=1 -> potential
        mitigated = evaluate_printnightmare(
            {"os_name": "Windows", "product_name": "Windows 10 Pro", "build_number": "19043", "ubr": "1052"},
            spooler_status="Running",
            spooler_start_type="Automatic",
            point_and_print={"RestrictDriverInstallationToAdministrators": 1},
        )
        self.assertEqual(mitigated["verification_status"], "potential")

        # Missing build number -> unverified notice, NO CVE-2021-34527 claim
        unver = evaluate_printnightmare(
            {"os_name": "Windows", "product_name": "Windows"},
            spooler_status="Running",
            spooler_start_type="Automatic",
        )
        self.assertEqual(unver["verification_status"], "unverified")
        self.assertIsNone(unver["cve_id"])

    def test_smbv1_detection_client_and_server_states(self):
        # User's confirmed state: SMB1 optional feature Disabled, EnableSMB1Protocol False
        disabled = evaluate_smbv1_status(
            os_build=26300,
            server_config_enabled=False,
            feature_states={"SMB1Protocol": "Disabled", "SMB1Protocol-Client": "Disabled", "SMB1Protocol-Server": "Disabled"},
            reg_server_smb1=None,
            reg_mrxsmb10_start=None,
        )
        self.assertFalse(disabled["enabled"])
        self.assertIsNone(disabled["finding"])
        self.assertEqual(disabled["verification_status"], "confirmed")

        # Modern Windows 11 with absent reg key & unavailable PS -> NEVER false positive
        modern_absent = evaluate_smbv1_status(
            os_build=26300,
            server_config_enabled=None,
            feature_states={},
            reg_server_smb1=None,
            reg_mrxsmb10_start=None,
            errors=["CIM unavailable"],
        )
        self.assertFalse(modern_absent["enabled"])
        self.assertIsNone(modern_absent["finding"])

        # Server enabled -> confirmed finding
        srv_on = evaluate_smbv1_status(
            os_build=19045,
            server_config_enabled=True,
            feature_states={"SMB1Protocol-Client": "Disabled"},
        )
        self.assertTrue(srv_on["enabled"])
        self.assertTrue(srv_on["server_enabled"])
        self.assertIn("Server", srv_on["finding"]["title"])

        # Client only enabled -> confirmed finding
        cli_on = evaluate_smbv1_status(
            os_build=19045,
            server_config_enabled=False,
            feature_states={"SMB1Protocol-Client": "Enabled"},
        )
        self.assertTrue(cli_on["enabled"])
        self.assertTrue(cli_on["client_enabled"])
        self.assertIn("Client", cli_on["finding"]["title"])

        # Older unknown OS with zero evidence -> unverified, NO finding
        unknown = evaluate_smbv1_status(os_build=9600, server_config_enabled=None, feature_states={})
        self.assertIsNone(unknown["enabled"])
        self.assertEqual(unknown["verification_status"], "unverified")
        self.assertIsNone(unknown["finding"])

    def test_agent_service_matching_no_blind_smb_or_bluekeep(self):
        scanner = AgentVulnScanner(scan_type="quick")
        scanner._check_service_vulnerability(445, "SMB")
        scanner._check_service_vulnerability(3389, "RDP")
        self.assertEqual(len(scanner.vulnerabilities), 0)
        scanner._check_service_vulnerability(22, "SSH-2.0-OpenSSH_7.4")
        self.assertEqual(len(scanner.vulnerabilities), 1)
        self.assertEqual(scanner.vulnerabilities[0]["cve_id"], "CVE-2018-15473")
        # OpenSSH 9.6 must NOT match
        scanner._check_service_vulnerability(2222, "SSH-2.0-OpenSSH_9.6")
        self.assertEqual(len(scanner.vulnerabilities), 1)


class SoftwareInventoryAndCveMatchingTests(TestCase):
    """Test version normalization, CPE/OSV/local range matching, inventory parsing, and zero mocks."""

    def setUp(self):
        self.target = Target.objects.create(ip_address="127.0.0.1", hostname="local-test")

    def test_version_normalization_and_comparison(self):
        self.assertEqual(normalize_version("v2.4.49 (x64)"), "2.4.49")
        self.assertIsNone(normalize_version("N/A"))
        self.assertEqual(compare_versions("1.0", "1.0.10"), -1)
        self.assertEqual(compare_versions("11.0", "1.0"), 1)
        self.assertEqual(compare_versions("131.0.6778.85", "131.0.6778.108"), -1)
        self.assertEqual(compare_versions("2.4.0", "2.4"), 0)
        self.assertTrue(is_version_in_bounds("131.0.6778.85", start_inc="131.0.6778.0", end_exc="131.0.6778.108"))
        self.assertFalse(is_version_in_bounds("131.0.6778.108", start_inc="131.0.6778.0", end_exc="131.0.6778.108"))
        self.assertFalse(is_version_in_bounds("11.0", start_inc="1.0", end_inc="1.5"))

    def test_nvd_cpe_strict_product_and_version_matching(self):
        from scanner.software_vulnerability_scanner import identify_product

        chrome = identify_product("Google Chrome", "Google LLC")
        cve_chrome = {
            "id": "CVE-2024-99999",
            "configurations": [
                {
                    "nodes": [
                        {
                            "cpeMatch": [
                                {
                                    "vulnerable": True,
                                    "criteria": "cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*",
                                    "versionEndExcluding": "131.0.6778.108",
                                }
                            ]
                        }
                    ]
                }
            ],
        }
        status, reason, rng, fixed = evaluate_nvd_cpe_match(cve_chrome, chrome, "131.0.6778.85")
        self.assertEqual(status, "confirmed")
        self.assertEqual(fixed, "131.0.6778.108")
        self.assertIn("131.0.6778.108", rng)

        status_patched, _, _, _ = evaluate_nvd_cpe_match(cve_chrome, chrome, "131.0.6778.108")
        self.assertEqual(status_patched, "not_affected")

        # Cross-product / wrong vendor must NOT match
        other_vendor = identify_product("Chrome Helper", "Acme Corp")
        status_other, _, _, _ = evaluate_nvd_cpe_match(cve_chrome, other_vendor, "1.0.0")
        self.assertEqual(status_other, "not_affected")

        # Wildcard-only CPE with NO version bounds must NOT report false finding
        cve_wildcard = {
            "id": "CVE-2024-00001",
            "configurations": [
                {"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*"}]}]}
            ],
        }
        self.assertEqual(evaluate_nvd_cpe_match(cve_wildcard, chrome, "131.0.6778.85")[0], "not_affected")

    def test_osv_range_matching(self):
        vuln = {
            "id": "GHSA-xxxx-yyyy-zzzz",
            "aliases": ["CVE-2024-35195"],
            "affected": [
                {
                    "package": {"name": "requests", "ecosystem": "PyPI"},
                    "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.32.0"}]}],
                }
            ],
        }
        st_vuln, _, rng, fixed = evaluate_osv_affected(vuln, "PyPI", "requests", "2.28.2")
        self.assertEqual(st_vuln, "confirmed")
        self.assertEqual(fixed, "2.32.0")
        self.assertIn("2.32.0", rng)

        st_ok, _, _, _ = evaluate_osv_affected(vuln, "PyPI", "requests", "2.32.3")
        self.assertEqual(st_ok, "not_affected")

    def test_no_mock_vulnerabilities_and_skip_missing_version(self):
        scan = SoftwareVulnerabilityScan.objects.create(target=self.target, status="in_progress")
        sw_chrome = InstalledSoftware.objects.create(target=self.target, name="Google Chrome", version="131.0.6778.108")
        sw_nover = InstalledSoftware.objects.create(target=self.target, name="Mystery App", version=None)
        scanner = SoftwareVulnerabilityScanner(self.target.id, scan.id)
        scanner._osv_unavailable = True
        scanner._nvd_rate_limited = True
        scanner._check_software_vulnerabilities(sw_chrome)
        scanner._check_software_vulnerabilities(sw_nover)
        self.assertEqual(SoftwareVulnerability.objects.filter(scan=scan).count(), 0)

    def test_api_rate_limit_and_network_error_handled_gracefully(self):
        scan = SoftwareVulnerabilityScan.objects.create(target=self.target, status="in_progress")
        scanner = SoftwareVulnerabilityScanner(self.target.id, scan.id)
        rate_resp = MagicMock(status_code=429)
        with patch.object(scanner._session, "get", return_value=rate_resp):
            res = scanner._check_nvd_api("Google Chrome", "131.0.6778.85", "Google LLC")
        self.assertEqual(res, [])
        self.assertTrue(scanner._nvd_rate_limited)
        self.assertTrue(any("429" in w for w in scanner.warnings))

    def test_local_cve_v5_structured_matching(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            cve_dir = os.path.join(tmpdir, "2024", "1xxx")
            os.makedirs(cve_dir)
            sample_cve = {
                "cveMetadata": {"cveId": "CVE-2024-1234", "state": "PUBLISHED"},
                "containers": {
                    "cna": {
                        "descriptions": [{"lang": "en", "value": "Test vulnerability in 7-Zip before 24.07"}],
                        "affected": [
                            {
                                "vendor": "7-Zip",
                                "product": "7-Zip",
                                "versions": [{"status": "affected", "version": "0", "lessThan": "24.07", "versionType": "custom"}],
                            }
                        ],
                        "metrics": [
                            {"cvssV3_1": {"version": "3.1", "baseScore": 7.8, "vectorString": "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H"}}
                        ],
                    }
                },
            }
            with open(os.path.join(cve_dir, "CVE-2024-1234.json"), "w", encoding="utf-8") as fh:
                json.dump(sample_cve, fh)

            scan = SoftwareVulnerabilityScan.objects.create(target=self.target, status="in_progress")
            scanner = SoftwareVulnerabilityScanner(self.target.id, scan.id)
            scanner.vuln_db_path = tmpdir
            hits_vuln = scanner._check_local_cve_database("7-Zip 23.01 (x64)", "23.01", "Igor Pavlov")
            self.assertEqual(len(hits_vuln), 1)
            self.assertEqual(hits_vuln[0]["verification_status"], "confirmed")
            hits_safe = scanner._check_local_cve_database("7-Zip 24.09 (x64)", "24.09", "Igor Pavlov")
            self.assertEqual(len(hits_safe), 0)

    def test_windows_software_html_json_and_text_parsing(self):
        scanner = SoftwareVulnerabilityScanner(self.target.id)
        html_sample = """
        <div class="installed-software-container">
            <table class="table">
                <thead><tr><th>Name</th><th>Version</th><th>Publisher</th><th>Install Date</th><th>Size (MB)</th></tr></thead>
                <tbody>
                    <tr class="software-row"><td>Google Chrome</td><td>131.0.6778.85</td><td>Google LLC</td><td>2026-10-01</td><td>310.5</td></tr>
                    <tr class="software-row"><td>7-Zip 24.09 (x64)</td><td>24.09</td><td>Igor Pavlov</td><td>Unknown</td><td>—</td></tr>
                </tbody>
            </table>
        </div>
        """
        parsed_html = scanner._parse_windows_installed_software(html_sample)
        self.assertEqual(len(parsed_html), 2)
        self.assertEqual(parsed_html[0]["name"], "Google Chrome")
        self.assertEqual(parsed_html[0]["vendor"], "Google LLC")

        json_sample = json.dumps({
            "status": "completed",
            "software": [
                {"name": "Notepad++", "version": "8.6.9", "vendor": "Don Ho", "architecture": "x64", "install_date": "2026-09-12"},
            ],
        })
        parsed_json = scanner._parse_windows_installed_software(json_sample)
        self.assertEqual(len(parsed_json), 1)
        self.assertEqual(parsed_json[0]["architecture"], "x64")

        self.assertEqual(parse_install_date("20261015"), "2026-10-15")
        deduped = _deduplicate_software([
            {"name": "Foo", "version": "1.0", "architecture": "x64", "vendor": None},
            {"name": "Foo", "version": "1.0", "architecture": "x64", "vendor": "Acme"},
        ])
        self.assertEqual(len(deduped), 1)
        self.assertEqual(deduped[0]["vendor"], "Acme")

    def test_real_windows_software_collection(self):
        if sys.platform != "win32":
            self.skipTest("Windows-only test")
        inv = collect_installed_software()
        self.assertEqual(inv["status"], "completed")
        self.assertGreater(inv["total_count"], 5)
        self.assertTrue(len(inv["sources_checked"]) >= 1)


class DashboardDiagnosticsAndNmapTests(TestCase):
    """Verify diagnostic fields render clearly and nmap binary detection works."""

    def setUp(self):
        self.user = User.objects.create_user(username="diaguser", password="pw")
        self.rf = RequestFactory()
        self.target = Target.objects.create(ip_address="192.168.10.10", hostname="win-test")

    def test_failed_checkup_and_software_scan_render_diagnostics(self):
        checkup = VulnerabilityCheckup.objects.create(
            target=self.target,
            scan_type="standard",
            status="failed",
            failure_stage="agent_recv_payload",
            error_message="Connection closed prematurely: received 2048 of 3200 bytes",
            error_traceback="Traceback (most recent call last):\n  ProtocolError: truncated",
            warnings_json=json.dumps(["SMBv1 status could not be verified"]),
        )
        req = self.rf.get(reverse("scanner:vulnerability_dashboard"))
        req.user = self.user
        resp = views_monitoring.vulnerability_dashboard(req)
        self.assertEqual(resp.status_code, 200)
        body = resp.content.decode("utf-8")
        self.assertIn("agent_recv_payload", body)
        self.assertIn("received 2048 of 3200 bytes", body)

        req_det = self.rf.get(reverse("scanner:vulnerability_checkup_detail", args=[checkup.id]))
        req_det.user = self.user
        resp_det = views_monitoring.vulnerability_checkup_detail(req_det, checkup_id=checkup.id)
        self.assertEqual(resp_det.status_code, 200)
        det_body = resp_det.content.decode("utf-8")
        self.assertIn("Show Python Traceback", det_body)
        self.assertIn("SMBv1 status could not be verified", det_body)

        sw = InstalledSoftware.objects.create(target=self.target, name="TestApp", version="1.2.3", is_vulnerable=True)
        sw_scan = SoftwareVulnerabilityScan.objects.create(
            target=self.target,
            status="completed",
            total_software=1,
            vulnerable_software=1,
            total_vulnerabilities=1,
            confirmed_vulnerabilities=1,
            warnings_json=json.dumps(["NVD API rate limited (HTTP 429)"]),
        )
        sw_vuln = SoftwareVulnerability.objects.create(
            scan=sw_scan,
            software=sw,
            title="TestApp RCE",
            description="Sample verified advisory",
            severity="high",
            cve_id="CVE-2024-5555",
            cvss_score=8.1,
            cvss_source="nvd",
            affected_versions="< 1.3.0",
            installed_version="1.2.3",
            verification_status="confirmed",
            match_reason="Installed version 1.2.3 matches NVD CPE range (< 1.3.0)",
            data_source="nvd",
            remediation_steps="Upgrade TestApp to version 1.3.0 or later.",
        )
        req_sw = self.rf.get(reverse("scanner:software_vuln_scan_results", args=[sw_scan.id]))
        req_sw.user = self.user
        resp_sw = views_software_vuln_scanner.software_vuln_scan_results(req_sw, scan_id=sw_scan.id)
        sw_body = resp_sw.content.decode("utf-8")
        self.assertIn("Confirmed", sw_body)
        self.assertIn("NVD API rate limited (HTTP 429)", sw_body)
        self.assertIn("1.2.3", sw_body)

        req_sw_det = self.rf.get(reverse("scanner:software_vulnerability_detail", args=[sw_vuln.id]))
        req_sw_det.user = self.user
        resp_sw_det = views_software_vuln_scanner.software_vulnerability_detail(req_sw_det, vuln_id=sw_vuln.id)
        sw_det_body = resp_sw_det.content.decode("utf-8")
        self.assertIn("Match Verification Evidence", sw_det_body)
        self.assertIn("Upgrade TestApp to version 1.3.0 or later.", sw_det_body)

    def test_nmap_availability_endpoint(self):
        req = self.rf.get("/scanner/port-scanner/check-nmap/")
        req.user = self.user
        resp = views_port_scanner.check_nmap_availability(req)
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.content.decode("utf-8"))
        self.assertTrue(data["python_nmap_available"])
        nmap_ok, nmap_path, _ = verify_nmap_binary()
        self.assertEqual(data["nmap_binary_working"], nmap_ok)
        self.assertEqual(data["nmap_available"], nmap_ok and data["python_nmap_available"])
