"""
Cross-platform Installed Software Inventory Collector for ZAMBOT Agent.

On Windows, enumerates uninstall entries directly via winreg across:
- HKLM 64-bit (SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall, KEY_WOW64_64KEY)
- HKLM 32-bit (SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall, KEY_WOW64_32KEY)
- HKCU (per-user applications for the current user)
- HKU\\<SID> (per-user applications for other loaded user profiles, when accessible)

Avoids Win32_Product (which is slow and triggers MSI self-repair events).
Handles permission errors per hive gracefully and reports warnings transparently.
"""

from __future__ import annotations

import json
import logging
import platform
import re
import subprocess
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger("zambot.software_inventory")

_SKIP_RELEASE_TYPES = {"update", "security update", "hotfix", "service pack", "update rollup"}
_SYSTEM_SIDS = {"S-1-5-18", "S-1-5-19", "S-1-5-20"}
_KB_UPDATE_PATTERN = re.compile(r"\bKB\d{6,8}\b", re.IGNORECASE)


def parse_install_date(raw_value: Any) -> Optional[str]:
    """Normalize registry InstallDate values (usually YYYYMMDD) into YYYY-MM-DD."""
    if raw_value is None:
        return None
    text = str(raw_value).strip()
    if not text:
        return None
    if len(text) == 8 and text.isdigit():
        try:
            dt = datetime.strptime(text, "%Y%m%d")
            return dt.strftime("%Y-%m-%d")
        except ValueError:
            return None
    for fmt in ("%Y-%m-%d", "%Y/%m/%d", "%m/%d/%Y", "%d/%m/%Y"):
        try:
            return datetime.strptime(text, fmt).strftime("%Y-%m-%d")
        except ValueError:
            continue
    return None


def _clean_str(val: Any) -> Optional[str]:
    if val is None:
        return None
    text = str(val).strip()
    return text if text else None


def _read_reg_value(key, name: str) -> Any:
    import winreg

    try:
        value, _ = winreg.QueryValueEx(key, name)
        return value
    except OSError:
        return None


def _should_skip_entry(
    display_name: str,
    system_component: Any,
    release_type: Optional[str],
    parent_key_name: Optional[str],
    include_system_components: bool = False,
) -> bool:
    name_lower = display_name.lower().strip()
    if not name_lower:
        return True
    if name_lower in ("windows", "microsoft windows"):
        return True
    if release_type and release_type.lower().strip() in _SKIP_RELEASE_TYPES:
        return True
    # Skip Windows update/hotfix sub-entries attached to a parent product
    if parent_key_name and (_KB_UPDATE_PATTERN.search(display_name) or "update for " in name_lower or "security update for " in name_lower):
        return True
    if not include_system_components:
        try:
            if system_component is not None and int(system_component) == 1:
                return True
        except (TypeError, ValueError):
            pass
    return False


def _enumerate_uninstall_key(
    hive,
    subkey_path: str,
    access_flags: int,
    architecture: str,
    source_label: str,
    include_system_components: bool = False,
) -> Tuple[List[Dict[str, Any]], Optional[str]]:
    import winreg

    items: List[Dict[str, Any]] = []
    try:
        root = winreg.OpenKey(hive, subkey_path, 0, winreg.KEY_READ | access_flags)
    except FileNotFoundError:
        return items, None
    except PermissionError as exc:
        return items, f"Permission denied reading {source_label}: {exc}"
    except OSError as exc:
        return items, f"Could not open {source_label}: {exc}"

    with root:
        try:
            subkey_count = winreg.QueryInfoKey(root)[0]
        except OSError as exc:
            return items, f"Could not enumerate {source_label}: {exc}"

        for idx in range(subkey_count):
            try:
                sub_name = winreg.EnumKey(root, idx)
            except OSError:
                continue

            try:
                app_key = winreg.OpenKey(root, sub_name, 0, winreg.KEY_READ | access_flags)
            except OSError:
                continue

            with app_key:
                display_name = _clean_str(_read_reg_value(app_key, "DisplayName"))
                if not display_name:
                    continue

                system_component = _read_reg_value(app_key, "SystemComponent")
                release_type = _clean_str(_read_reg_value(app_key, "ReleaseType"))
                parent_key_name = _clean_str(_read_reg_value(app_key, "ParentKeyName"))

                if _should_skip_entry(
                    display_name,
                    system_component,
                    release_type,
                    parent_key_name,
                    include_system_components=include_system_components,
                ):
                    continue

                version = _clean_str(_read_reg_value(app_key, "DisplayVersion"))
                vendor = _clean_str(_read_reg_value(app_key, "Publisher"))
                install_date = parse_install_date(_read_reg_value(app_key, "InstallDate"))
                install_location = _clean_str(_read_reg_value(app_key, "InstallLocation"))
                uninstall_string = _clean_str(_read_reg_value(app_key, "UninstallString"))
                estimated_size = _read_reg_value(app_key, "EstimatedSize")

                size_mb = None
                if estimated_size is not None:
                    try:
                        size_mb = round(float(estimated_size) / 1024.0, 2)
                    except (TypeError, ValueError):
                        size_mb = None

                items.append(
                    {
                        "name": display_name,
                        "version": version,
                        "vendor": vendor,
                        "install_date": install_date,
                        "install_location": install_location,
                        "uninstall_string": uninstall_string,
                        "size_mb": size_mb,
                        "architecture": architecture,
                        "registry_source": source_label,
                    }
                )

    return items, None


def _deduplicate_software(entries: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Deduplicate software rows while retaining the richest metadata."""
    merged: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
    for entry in entries:
        name = (entry.get("name") or "").strip()
        if not name:
            continue
        version = (entry.get("version") or "").strip()
        arch = (entry.get("architecture") or "").strip().lower()
        key = (name.lower(), version.lower(), arch)

        existing = merged.get(key)
        if existing is None:
            merged[key] = dict(entry)
        else:
            for field in ("vendor", "install_date", "install_location", "uninstall_string", "size_mb"):
                if not existing.get(field) and entry.get(field):
                    existing[field] = entry[field]

    return sorted(merged.values(), key=lambda x: (x.get("name", "").lower(), (x.get("version") or "").lower()))


def collect_windows_software(include_system_components: bool = False) -> Dict[str, Any]:
    """Collect installed Windows software across 64-bit, 32-bit, and per-user hives."""
    import winreg

    uninstall_path = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
    all_entries: List[Dict[str, Any]] = []
    sources_checked: List[str] = []
    warnings: List[str] = []

    hives_to_scan = [
        (winreg.HKEY_LOCAL_MACHINE, uninstall_path, winreg.KEY_WOW64_64KEY, "x64", r"HKLM\SOFTWARE\...\Uninstall (64-bit)"),
        (winreg.HKEY_LOCAL_MACHINE, uninstall_path, winreg.KEY_WOW64_32KEY, "x86", r"HKLM\SOFTWARE\WOW6432Node\...\Uninstall (32-bit)"),
        (winreg.HKEY_CURRENT_USER, uninstall_path, 0, "user", r"HKCU\SOFTWARE\...\Uninstall (current user)"),
    ]

    for hive, path, flags, arch, label in hives_to_scan:
        entries, warning = _enumerate_uninstall_key(
            hive, path, flags, arch, label, include_system_components=include_system_components
        )
        if warning:
            warnings.append(warning)
        else:
            sources_checked.append(label)
        all_entries.extend(entries)

    # Enumerate other loaded user hives under HKEY_USERS (useful when running as a service / admin)
    try:
        users_root = winreg.OpenKey(winreg.HKEY_USERS, "", 0, winreg.KEY_READ)
        with users_root:
            count = winreg.QueryInfoKey(users_root)[0]
            for idx in range(count):
                try:
                    sid = winreg.EnumKey(users_root, idx)
                except OSError:
                    continue
                if sid in _SYSTEM_SIDS or sid.endswith("_Classes") or sid == ".DEFAULT":
                    continue
                sid_path = f"{sid}\\{uninstall_path}"
                label = f"HKU\\{sid}\\SOFTWARE\\...\\Uninstall (per-user)"
                entries, warning = _enumerate_uninstall_key(
                    winreg.HKEY_USERS,
                    sid_path,
                    0,
                    "user",
                    label,
                    include_system_components=include_system_components,
                )
                if warning:
                    warnings.append(warning)
                elif entries:
                    sources_checked.append(label)
                    all_entries.extend(entries)
    except OSError as exc:
        warnings.append(f"Could not enumerate HKEY_USERS for additional per-user profiles: {exc}")

    # Capture OS build metadata for diagnostics
    os_build = None
    os_ubr = None
    os_product = platform.platform()
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion") as key:
            os_product = _clean_str(_read_reg_value(key, "ProductName")) or os_product
            os_build = _clean_str(_read_reg_value(key, "CurrentBuildNumber"))
            ubr_val = _read_reg_value(key, "UBR")
            os_ubr = str(ubr_val) if ubr_val is not None else None
    except OSError:
        pass

    deduped = _deduplicate_software(all_entries)
    # Cross-arch duplicate collapsing: if identical name+version came from HKCU and HKU\<current SID>, collapse user duplicates
    final_entries: List[Dict[str, Any]] = []
    seen_user_keys = set()
    for item in deduped:
        if item.get("architecture") == "user":
            ukey = (item["name"].lower(), (item.get("version") or "").lower())
            if ukey in seen_user_keys:
                continue
            seen_user_keys.add(ukey)
        final_entries.append(item)

    return {
        "status": "completed",
        "os_name": "Windows",
        "os_product": os_product,
        "os_build": os_build,
        "os_ubr": os_ubr,
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "sources_checked": sources_checked,
        "warnings": warnings,
        "total_count": len(final_entries),
        "software": final_entries,
    }


def collect_linux_software() -> Dict[str, Any]:
    """Collect installed Linux packages via dpkg-query or rpm."""
    entries: List[Dict[str, Any]] = []
    sources_checked: List[str] = []
    warnings: List[str] = []

    try:
        res = subprocess.run(
            ["dpkg-query", "-W", "-f=${Package}\t${Version}\t${Architecture}\t${Maintainer}\n"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if res.returncode == 0 and res.stdout.strip():
            sources_checked.append("dpkg-query")
            for line in res.stdout.splitlines():
                parts = line.split("\t")
                if len(parts) >= 2 and parts[0].strip():
                    entries.append(
                        {
                            "name": parts[0].strip(),
                            "version": parts[1].strip() or None,
                            "vendor": parts[3].strip() if len(parts) > 3 and parts[3].strip() else None,
                            "install_date": None,
                            "install_location": None,
                            "architecture": parts[2].strip() if len(parts) > 2 and parts[2].strip() else None,
                            "registry_source": "dpkg",
                        }
                    )
    except FileNotFoundError:
        pass
    except Exception as exc:
        warnings.append(f"dpkg-query failed: {exc}")

    if not entries:
        try:
            res = subprocess.run(
                ["rpm", "-qa", "--queryformat", "%{NAME}\t%{VERSION}-%{RELEASE}\t%{ARCH}\t%{VENDOR}\n"],
                capture_output=True,
                text=True,
                timeout=30,
            )
            if res.returncode == 0 and res.stdout.strip():
                sources_checked.append("rpm")
                for line in res.stdout.splitlines():
                    parts = line.split("\t")
                    if len(parts) >= 2 and parts[0].strip():
                        entries.append(
                            {
                                "name": parts[0].strip(),
                                "version": parts[1].strip() or None,
                                "vendor": parts[3].strip() if len(parts) > 3 and parts[3].strip() else None,
                                "install_date": None,
                                "install_location": None,
                                "architecture": parts[2].strip() if len(parts) > 2 and parts[2].strip() else None,
                                "registry_source": "rpm",
                            }
                        )
        except FileNotFoundError:
            pass
        except Exception as exc:
            warnings.append(f"rpm query failed: {exc}")

    deduped = _deduplicate_software(entries)
    return {
        "status": "completed",
        "os_name": platform.system(),
        "os_product": platform.platform(),
        "os_build": None,
        "os_ubr": None,
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "sources_checked": sources_checked,
        "warnings": warnings,
        "total_count": len(deduped),
        "software": deduped,
    }


def collect_installed_software(include_system_components: bool = False) -> Dict[str, Any]:
    """Collect installed software inventory for the current OS."""
    if platform.system().lower() == "windows":
        return collect_windows_software(include_system_components=include_system_components)
    return collect_linux_software()


def collect_installed_software_json(include_system_components: bool = False) -> bytes:
    """Return installed software inventory encoded as UTF-8 JSON bytes."""
    data = collect_installed_software(include_system_components=include_system_components)
    return json.dumps(data, ensure_ascii=False).encode("utf-8")


if __name__ == "__main__":
    print(collect_installed_software_json().decode("utf-8"))
