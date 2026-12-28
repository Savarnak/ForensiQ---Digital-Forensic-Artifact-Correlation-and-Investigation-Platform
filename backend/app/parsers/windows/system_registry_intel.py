"""
SYSTEM & SOFTWARE Registry Hive Intelligence Extractor (Phase 8D, Milestone 2C.1).

Performs targeted, read-only, bounded-memory cell traversal of Windows NT/XP
'regf' SYSTEM and SOFTWARE hives without relying on max_keys/max_values caps.

Strict forensic rules:
- Resolves SYSTEM active control set dynamically from Select\\Current (never assumes ControlSet001).
- Evaluates historical DST applicability for a target date (e.g., August 2004)
  using the exact Windows TIME_ZONE_INFORMATION SYSTEMTIME rule stored in the hive.
- Does NOT blindly apply current host timezone to historical events.
- Does NOT treat registry key last-write timestamps as application install timestamps.
- Does NOT touch SAM/SECURITY hives or extract password hashes/credentials.
"""
from __future__ import annotations

import calendar
from datetime import datetime, timezone
import struct
from typing import Any, Dict, List, Optional, Tuple

from app.parsers.windows import filetime_to_timestamp_info

REGF_MAGIC = b"regf"
HBIN_MAGIC = b"hbin"
HBIN_START_OFFSET = 0x1000

_SERVICE_START_MAP = {
    0: "BOOT",
    1: "SYSTEM",
    2: "AUTOMATIC",
    3: "MANUAL",
    4: "DISABLED",
}

_SERVICE_TYPE_MAP = {
    0x001: "KERNEL_DRIVER",
    0x002: "FILE_SYSTEM_DRIVER",
    0x010: "OWN_PROCESS",
    0x020: "SHARE_PROCESS",
    0x110: "INTERACTIVE_OWN_PROCESS",
    0x120: "INTERACTIVE_SHARE_PROCESS",
}

_SENSITIVE_NAMES = ("password", "passwd", "pwd", "secret", "token", "auth", "key", "credential")


def _signed32(val: int) -> int:
    return val - 0x100000000 if val >= 0x80000000 else val


class _HiveReader:
    """Minimal targeted reader for Windows regf hives (pure stdlib, read-only)."""

    def __init__(self, raw_bytes: bytes) -> None:
        self.data = raw_bytes
        self.valid = False
        self.root_off = 0
        self.bins_end = 0
        self.version = "0.0"
        self.is_dirty = False
        self.embedded_name = ""
        if len(raw_bytes) < HBIN_START_OFFSET + 32:
            return
        sig, seq1, seq2, _ft, maj, minv, _htype, _hfmt, root_off, bins_size = struct.unpack_from(
            "<4sIIQIIIIII", raw_bytes, 0
        )
        if sig != REGF_MAGIC:
            return
        if raw_bytes[HBIN_START_OFFSET : HBIN_START_OFFSET + 4] != HBIN_MAGIC:
            return
        self.valid = True
        self.version = f"{maj}.{minv}"
        self.is_dirty = (seq1 != seq2)
        self.root_off = root_off
        self.bins_end = min(len(raw_bytes), HBIN_START_OFFSET + max(bins_size, len(raw_bytes) - HBIN_START_OFFSET))
        self.embedded_name = raw_bytes[0x30:0x70].decode("utf-16-le", errors="replace").split("\x00", 1)[0]

    def _cell(self, rel_off: int) -> Optional[Tuple[int, int]]:
        if rel_off == 0xFFFFFFFF or rel_off < 0:
            return None
        abs_off = HBIN_START_OFFSET + rel_off
        if abs_off + 4 > self.bins_end:
            return None
        size_signed = struct.unpack_from("<i", self.data, abs_off)[0]
        size = abs(size_signed)
        if size < 4 or abs_off + size > len(self.data):
            return None
        return abs_off + 4, abs_off + size

    def _subkey_offsets(self, list_off: int, depth: int = 0) -> List[int]:
        if depth > 6:
            return []
        c = self._cell(list_off)
        if not c:
            return []
        s, e = c
        if e - s < 4:
            return []
        lsig = self.data[s : s + 2]
        count = struct.unpack_from("<H", self.data, s + 2)[0]
        out: List[int] = []
        pos = s + 4
        if lsig in (b"lf", b"lh"):
            for _ in range(count):
                if pos + 8 > e:
                    break
                out.append(struct.unpack_from("<I", self.data, pos)[0])
                pos += 8
        elif lsig == b"li":
            for _ in range(count):
                if pos + 4 > e:
                    break
                out.append(struct.unpack_from("<I", self.data, pos)[0])
                pos += 4
        elif lsig == b"ri":
            for _ in range(count):
                if pos + 4 > e:
                    break
                sub_off = struct.unpack_from("<I", self.data, pos)[0]
                out.extend(self._subkey_offsets(sub_off, depth + 1))
                pos += 4
        return out

    def key_info(self, rel_off: int) -> Optional[Dict[str, Any]]:
        c = self._cell(rel_off)
        if not c:
            return None
        s, e = c
        if e - s < 76 or self.data[s : s + 2] != b"nk":
            return None
        flags = struct.unpack_from("<H", self.data, s + 2)[0]
        ft = struct.unpack_from("<Q", self.data, s + 4)[0]
        sub_cnt = struct.unpack_from("<I", self.data, s + 20)[0]
        sub_list_off = struct.unpack_from("<I", self.data, s + 28)[0]
        val_cnt = struct.unpack_from("<I", self.data, s + 36)[0]
        val_list_off = struct.unpack_from("<I", self.data, s + 40)[0]
        name_len = struct.unpack_from("<H", self.data, s + 72)[0]
        nb = self.data[s + 76 : min(e, s + 76 + name_len)]
        name = nb.decode("cp1252" if (flags & 0x0020) else "utf-16-le", errors="replace")
        return {
            "name": name,
            "filetime": ft,
            "sub_cnt": sub_cnt,
            "sub_list_off": sub_list_off,
            "val_cnt": val_cnt,
            "val_list_off": val_list_off,
        }

    def list_subkeys(self, rel_off: int) -> List[Tuple[str, int]]:
        info = self.key_info(rel_off)
        if not info or info["sub_cnt"] == 0 or info["sub_list_off"] == 0xFFFFFFFF:
            return []
        out: List[Tuple[str, int]] = []
        for so in self._subkey_offsets(info["sub_list_off"]):
            si = self.key_info(so)
            if si:
                out.append((si["name"], so))
        return out

    def find_key(self, path: str) -> Optional[int]:
        parts = [p for p in path.replace("/", "\\").split("\\") if p]
        cur = self.root_off
        for part in parts:
            pl = part.lower()
            nxt = None
            for name, off in self.list_subkeys(cur):
                if name.lower() == pl:
                    nxt = off
                    break
            if nxt is None:
                return None
            cur = nxt
        return cur

    def read_values(self, rel_off: int, *, redact_sensitive: bool = True) -> Dict[str, Any]:
        info = self.key_info(rel_off)
        if not info or info["val_cnt"] == 0 or info["val_list_off"] == 0xFFFFFFFF:
            return {}
        vl = self._cell(info["val_list_off"])
        if not vl:
            return {}
        vl_s, vl_e = vl
        result: Dict[str, Any] = {}
        for i in range(info["val_cnt"]):
            vp = vl_s + i * 4
            if vp + 4 > vl_e:
                break
            vk_off = struct.unpack_from("<I", self.data, vp)[0]
            vc = self._cell(vk_off)
            if not vc:
                continue
            vs, ve = vc
            if ve - vs < 20 or self.data[vs : vs + 2] != b"vk":
                continue
            v_name_len = struct.unpack_from("<H", self.data, vs + 2)[0]
            v_data_len_raw = struct.unpack_from("<I", self.data, vs + 4)[0]
            v_data_off = struct.unpack_from("<I", self.data, vs + 8)[0]
            v_type = struct.unpack_from("<I", self.data, vs + 12)[0]
            v_flags = struct.unpack_from("<H", self.data, vs + 16)[0]
            if v_name_len == 0:
                v_name = "(Default)"
            else:
                nb = self.data[vs + 20 : min(ve, vs + 20 + v_name_len)]
                v_name = nb.decode("cp1252" if (v_flags & 0x0001) else "utf-16-le", errors="replace")

            if redact_sensitive and any(sn in v_name.lower() for sn in _SENSITIVE_NAMES):
                result[v_name] = "<REDACTED_SENSITIVE_VALUE>"
                continue

            is_inline = bool(v_data_len_raw & 0x80000000)
            data_len = v_data_len_raw & 0x7FFFFFFF
            if is_inline:
                vb = self.data[vs + 8 : vs + 8 + min(data_len, 4)]
            elif data_len == 0:
                vb = b""
            else:
                dc = self._cell(v_data_off)
                if dc and not (dc[1] - dc[0] >= 2 and self.data[dc[0] : dc[0] + 2] == b"db"):
                    vb = self.data[dc[0] : min(dc[1], dc[0] + min(data_len, 4096))]
                else:
                    vb = b""

            if v_type in (1, 2):  # REG_SZ / REG_EXPAND_SZ
                result[v_name] = vb.decode("utf-16-le", errors="replace").rstrip("\x00")
            elif v_type == 7:  # REG_MULTI_SZ
                result[v_name] = [p for p in vb.decode("utf-16-le", errors="replace").split("\x00") if p]
            elif v_type == 4 and len(vb) >= 4:  # REG_DWORD
                result[v_name] = struct.unpack_from("<I", vb, 0)[0]
            elif v_type == 11 and len(vb) >= 8:  # REG_QWORD
                result[v_name] = struct.unpack_from("<Q", vb, 0)[0]
            elif v_type == 3:  # REG_BINARY
                result[v_name] = vb
            else:
                result[v_name] = None
        return result


def _parse_systemtime(raw: Any) -> Optional[Dict[str, int]]:
    """
    Parses the 16-byte Windows Registry TimeZoneInformation SYSTEMTIME blob.
    IMPORTANT: Inside the registry (StandardStart / DaylightStart), Microsoft
    orders the fields as: (year, month, day, hour, minute, second, ms, day_of_week)
    with day_of_week (0=Sunday..6=Saturday) at offset 14 — unlike Win32 SYSTEMTIME
    where day_of_week is at offset 4.
    """
    if not isinstance(raw, (bytes, bytearray)) or len(raw) < 16:
        return None
    year, month, day, hour, minute, second, ms, dow = struct.unpack_from("<HHHHHHHH", raw, 0)
    if month == 0:
        return None
    return {
        "year": year,
        "month": month,
        "day_of_week": dow,  # 0=Sunday .. 6=Saturday
        "day": day,          # When year==0, 1..4 = nth occurrence, 5 = last occurrence
        "hour": hour,
        "minute": minute,
        "second": second,
        "millisecond": ms,
    }


def _nth_weekday_in_month(year: int, month: int, win_dow: int, nth: int) -> int:
    """Converts Windows SYSTEMTIME day_of_week (0=Sun..6=Sat) + nth (1..5) to day-of-month."""
    py_dow = (win_dow - 1) % 7  # Python weekday: 0=Mon..6=Sun
    matches = [d for d in range(1, calendar.monthrange(year, month)[1] + 1) if datetime(year, month, d).weekday() == py_dow]
    if nth >= 5:
        return matches[-1]
    return matches[min(max(nth - 1, 0), len(matches) - 1)]


def evaluate_historical_dst(tz_info: Dict[str, Any], target_year: int = 2004, target_month: int = 8) -> Dict[str, Any]:
    """
    Evaluates whether Windows DST rules stored in TimeZoneInformation applied during
    a historical month (default: August 2004). Returns explicit offset and uncertainty.
    """
    bias = tz_info.get("bias_minutes")
    std_bias = tz_info.get("standard_bias_minutes", 0)
    dl_bias = tz_info.get("daylight_bias_minutes", 0)
    dl_start = tz_info.get("daylight_start")
    std_start = tz_info.get("standard_start")
    auto_disabled = bool(tz_info.get("disable_auto_daylight_time_set", 0))

    if bias is None:
        return {
            "evaluated_period": f"{target_year:04d}-{target_month:02d}",
            "utc_offset_minutes": None,
            "is_dst_active": None,
            "status": "UNKNOWN_BIAS",
            "note": "TimeZoneInformation Bias missing; cannot convert UNKNOWN_LOCAL timestamps.",
        }

    # Standard UTC offset = -(Bias + StandardBias); e.g., EST Bias=300 => UTC-5 (-300 min)
    std_offset_min = -(bias + std_bias)
    if not dl_start or not std_start or auto_disabled:
        return {
            "evaluated_period": f"{target_year:04d}-{target_month:02d}",
            "utc_offset_minutes": std_offset_min,
            "is_dst_active": False,
            "status": "STANDARD_TIME_ONLY",
            "note": "No DST transition rules enabled in hive; standard bias applied.",
        }

    dl_day = (
        dl_start["day"]
        if dl_start["year"] != 0
        else _nth_weekday_in_month(target_year, dl_start["month"], dl_start["day_of_week"], dl_start["day"])
    )
    std_day = (
        std_start["day"]
        if std_start["year"] != 0
        else _nth_weekday_in_month(target_year, std_start["month"], std_start["day_of_week"], std_start["day"])
    )
    dl_dt = datetime(target_year, dl_start["month"], dl_day, dl_start["hour"], dl_start["minute"])
    std_dt = datetime(target_year, std_start["month"], std_day, std_start["hour"], std_start["minute"])
    probe_dt = datetime(target_year, target_month, 15, 12, 0)

    if dl_dt < std_dt:
        is_dst = dl_dt <= probe_dt < std_dt  # Northern Hemisphere
    else:
        is_dst = not (std_dt <= probe_dt < dl_dt)  # Southern Hemisphere

    effective_bias = bias + (dl_bias if is_dst else std_bias)
    utc_offset_min = -effective_bias
    sign = "+" if utc_offset_min >= 0 else "-"
    ah, am = divmod(abs(utc_offset_min), 60)

    return {
        "evaluated_period": f"{target_year:04d}-{target_month:02d}",
        "daylight_transition_local": dl_dt.strftime("%Y-%m-%dT%H:%M:%S"),
        "standard_transition_local": std_dt.strftime("%Y-%m-%dT%H:%M:%S"),
        "is_dst_active": is_dst,
        "utc_offset_minutes": utc_offset_min,
        "utc_offset_iso": f"{sign}{ah:02d}:{am:02d}",
        "status": "DST_ACTIVE_INFERRED" if is_dst else "STANDARD_TIME_INFERRED",
        "note": (
            f"Derived from SYSTEM hive TimeZoneInformation rules for {target_year:04d}-{target_month:02d}. "
            "Assumes the hive timezone configuration was unchanged at the time of local log creation; "
            "original UNKNOWN_LOCAL timestamps must still be preserved."
        ),
    }


def extract_system_hive_intelligence(raw_bytes: bytes, *, eval_year: int = 2004, eval_month: int = 8) -> Dict[str, Any]:
    """Extracts structured SYSTEM hive intelligence (computer name, timezone, NICs, services, shutdown)."""
    reader = _HiveReader(raw_bytes)
    if not reader.valid:
        return {"valid": False, "error": "Invalid or truncated SYSTEM regf hive."}

    # 1. Active control set via Select\Current
    select_off = reader.find_key("Select")
    select_vals = reader.read_values(select_off) if select_off is not None else {}
    current_cs_num = select_vals.get("Current")
    active_cs = f"ControlSet{int(current_cs_num):03d}" if isinstance(current_cs_num, int) else None

    if not active_cs or reader.find_key(active_cs) is None:
        return {
            "valid": True,
            "hive_role": "SYSTEM",
            "version": reader.version,
            "is_dirty": reader.is_dirty,
            "active_control_set": None,
            "error": "Could not resolve active ControlSet from Select\\Current.",
        }

    # 2. ComputerName
    cn_off = reader.find_key(f"{active_cs}\\Control\\ComputerName\\ComputerName")
    acn_off = reader.find_key(f"{active_cs}\\Control\\ComputerName\\ActiveComputerName")
    cn_vals = reader.read_values(cn_off) if cn_off is not None else {}
    acn_vals = reader.read_values(acn_off) if acn_off is not None else {}

    # 3. TimeZoneInformation
    tz_off = reader.find_key(f"{active_cs}\\Control\\TimeZoneInformation")
    tz_vals = reader.read_values(tz_off) if tz_off is not None else {}
    tz_info: Dict[str, Any] = {
        "standard_name": tz_vals.get("StandardName"),
        "daylight_name": tz_vals.get("DaylightName"),
        "bias_minutes": _signed32(tz_vals["Bias"]) if isinstance(tz_vals.get("Bias"), int) else None,
        "standard_bias_minutes": _signed32(tz_vals["StandardBias"]) if isinstance(tz_vals.get("StandardBias"), int) else 0,
        "daylight_bias_minutes": _signed32(tz_vals["DaylightBias"]) if isinstance(tz_vals.get("DaylightBias"), int) else 0,
        "active_time_bias_minutes": (
            _signed32(tz_vals["ActiveTimeBias"]) if isinstance(tz_vals.get("ActiveTimeBias"), int) else None
        ),
        "disable_auto_daylight_time_set": tz_vals.get("DisableAutoDaylightTimeSet", 0),
        "standard_start": _parse_systemtime(tz_vals.get("StandardStart")),
        "daylight_start": _parse_systemtime(tz_vals.get("DaylightStart")),
    }
    tz_info["historical_evaluation"] = evaluate_historical_dst(tz_info, target_year=eval_year, target_month=eval_month)

    # 4. Network interfaces
    interfaces: List[Dict[str, Any]] = []
    if_root = reader.find_key(f"{active_cs}\\Services\\Tcpip\\Parameters\\Interfaces")
    if if_root is not None:
        for guid, off in reader.list_subkeys(if_root):
            iv = reader.read_values(off)
            if not iv:
                continue
            lease_raw = iv.get("LeaseObtainedTime")
            lease_utc = None
            if isinstance(lease_raw, int) and lease_raw > 0:
                try:
                    lease_utc = datetime.fromtimestamp(lease_raw, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                except (OSError, ValueError):
                    lease_utc = None
            interfaces.append({
                "interface_guid": guid,
                "enable_dhcp": iv.get("EnableDHCP"),
                "ip_address": iv.get("IPAddress"),
                "dhcp_ip_address": iv.get("DhcpIPAddress"),
                "subnet_mask": iv.get("SubnetMask") or iv.get("DhcpSubnetMask"),
                "default_gateway": iv.get("DefaultGateway") or iv.get("DhcpDefaultGateway"),
                "dhcp_server": iv.get("DhcpServer"),
                "name_server": iv.get("NameServer") or iv.get("DhcpNameServer"),
                "domain": iv.get("Domain") or iv.get("DhcpDomain"),
                "lease_obtained_utc": lease_utc,
            })

    # 5. Services & drivers (compact metadata)
    services: List[Dict[str, Any]] = []
    svc_root = reader.find_key(f"{active_cs}\\Services")
    if svc_root is not None:
        for svc_name, svc_off in reader.list_subkeys(svc_root):
            sv = reader.read_values(svc_off)
            img = sv.get("ImagePath")
            start_code = sv.get("Start")
            svc_type = sv.get("Type")
            if img or isinstance(start_code, int):
                services.append({
                    "service_name": svc_name,
                    "display_name": sv.get("DisplayName") if isinstance(sv.get("DisplayName"), str) else None,
                    "image_path": img if isinstance(img, str) else None,
                    "start_code": start_code if isinstance(start_code, int) else None,
                    "start_type": _SERVICE_START_MAP.get(start_code, "UNKNOWN") if isinstance(start_code, int) else "UNKNOWN",
                    "service_type": _SERVICE_TYPE_MAP.get(svc_type, f"0x{svc_type:X}") if isinstance(svc_type, int) else None,
                })

    # 6. ShutdownTime
    win_off = reader.find_key(f"{active_cs}\\Control\\Windows")
    win_vals = reader.read_values(win_off) if win_off is not None else {}
    shutdown_raw = win_vals.get("ShutdownTime")
    shutdown_ts = None
    if isinstance(shutdown_raw, (bytes, bytearray)) and len(shutdown_raw) >= 8:
        ft = struct.unpack_from("<Q", shutdown_raw, 0)[0]
        shutdown_ts = filetime_to_timestamp_info(ft, "SYSTEM_CONTROL_WINDOWS_SHUTDOWN_TIME")

    return {
        "valid": True,
        "hive_role": "SYSTEM",
        "version": reader.version,
        "is_dirty": reader.is_dirty,
        "embedded_hive_name": reader.embedded_name,
        "active_control_set": active_cs,
        "select_metadata": {
            "current": select_vals.get("Current"),
            "default": select_vals.get("Default"),
            "failed": select_vals.get("Failed"),
            "last_known_good": select_vals.get("LastKnownGood"),
        },
        "computer_name": cn_vals.get("ComputerName") or acn_vals.get("ComputerName"),
        "active_computer_name": acn_vals.get("ComputerName"),
        "timezone": tz_info,
        "network_interfaces": interfaces,
        "services_count": len(services),
        "services": services,
        "shutdown_time": shutdown_ts,
    }


def extract_software_hive_intelligence(raw_bytes: bytes) -> Dict[str, Any]:
    """Extracts structured SOFTWARE hive intelligence (OS build, Uninstall entries, Run keys)."""
    reader = _HiveReader(raw_bytes)
    if not reader.valid:
        return {"valid": False, "error": "Invalid or truncated SOFTWARE regf hive."}

    # 1. OS Version / Build / InstallDate
    cv_off = reader.find_key("Microsoft\\Windows NT\\CurrentVersion")
    cv = reader.read_values(cv_off) if cv_off is not None else {}
    os_install_date_raw = cv.get("InstallDate")
    os_install_utc = None
    if isinstance(os_install_date_raw, int) and os_install_date_raw > 0:
        try:
            os_install_utc = datetime.fromtimestamp(os_install_date_raw, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        except (OSError, ValueError):
            os_install_utc = None

    os_info = {
        "product_name": cv.get("ProductName"),
        "current_version": cv.get("CurrentVersion"),
        "current_build_number": cv.get("CurrentBuildNumber"),
        "csd_version": cv.get("CSDVersion"),
        "current_type": cv.get("CurrentType"),
        "registered_owner": cv.get("RegisteredOwner"),
        "registered_organization": cv.get("RegisteredOrganization"),
        "system_root": cv.get("SystemRoot"),
        "os_install_date_epoch": os_install_date_raw if isinstance(os_install_date_raw, int) else None,
        "os_install_date_utc": os_install_utc,
        "os_install_date_source": "OS_INSTALL_DATE_REG_VALUE (not key last-write timestamp)",
    }

    # 2. Installed applications from Uninstall keys
    installed_apps: List[Dict[str, Any]] = []
    uninst_off = reader.find_key("Microsoft\\Windows\\CurrentVersion\\Uninstall")
    if uninst_off is not None:
        for key_name, app_off in reader.list_subkeys(uninst_off):
            av = reader.read_values(app_off)
            if not av:
                continue
            display_name = av.get("DisplayName")
            if not display_name and not av.get("UninstallString"):
                continue
            kinfo = reader.key_info(app_off)
            kts = filetime_to_timestamp_info(kinfo["filetime"], "REGISTRY_KEY_LAST_WRITE") if kinfo else {}
            installed_apps.append({
                "registry_key_name": key_name,
                "registry_key_path": f"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{key_name}",
                "display_name": display_name if isinstance(display_name, str) else None,
                "display_version": av.get("DisplayVersion") if isinstance(av.get("DisplayVersion"), str) else None,
                "publisher": av.get("Publisher") if isinstance(av.get("Publisher"), str) else None,
                "install_location": av.get("InstallLocation") if isinstance(av.get("InstallLocation"), str) else None,
                "install_date_raw": av.get("InstallDate") if isinstance(av.get("InstallDate"), str) else None,
                "uninstall_string": av.get("UninstallString") if isinstance(av.get("UninstallString"), str) else None,
                "key_last_write_utc": kts.get("timestamp_utc"),
                "timestamp_limitation": (
                    "key_last_write_utc is the registry key modification time — "
                    "NOT guaranteed to equal the application installation timestamp."
                ),
                "evidence_kind": "APPLICATION_INSTALLATION_CONFIG",
            })

    # 3. System-wide Run / RunOnce startup references
    startup_entries: List[Dict[str, Any]] = []
    for sub in ("Run", "RunOnce", "RunOnceEx"):
        r_off = reader.find_key(f"Microsoft\\Windows\\CurrentVersion\\{sub}")
        if r_off is None:
            continue
        rv = reader.read_values(r_off)
        for vname, vval in rv.items():
            if vname == "(Default)" and not vval:
                continue
            startup_entries.append({
                "registry_key_path": f"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\{sub}",
                "value_name": vname,
                "command": vval if isinstance(vval, str) else str(vval),
                "evidence_kind": "STARTUP_CONFIGURATION_REFERENCE",
            })

    return {
        "valid": True,
        "hive_role": "SOFTWARE",
        "version": reader.version,
        "is_dirty": reader.is_dirty,
        "embedded_hive_name": reader.embedded_name,
        "os_info": os_info,
        "installed_applications_count": len(installed_apps),
        "installed_applications": installed_apps,
        "startup_entries_count": len(startup_entries),
        "startup_entries": startup_entries,
    }
