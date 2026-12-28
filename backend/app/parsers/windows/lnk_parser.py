"""
Windows Shell Link (.lnk / MS-SHLLINK) Binary Parser (Phase 3).

Pure standard-library implementation following the Microsoft MS-SHLLINK specification.
Evaluated against LnkParse3: LnkParse3 is not installed in the local Python 3.14.11
venv (and PyPI is unavailable offline in the sandbox); a clean stdlib struct parser
avoids adding external dependencies and guarantees Python 3.14.11 compatibility.

Important forensic rule:
- Embedded header timestamps represent the TARGET file's timestamps at the moment the
  shortcut was created/updated, NOT proof that the shortcut or target was executed.
"""
from __future__ import annotations

import struct
import uuid
from typing import Any, Dict, List, Optional, Tuple

from app.parsers.windows import BaseWindowsParser, filetime_to_timestamp_info

LNK_HEADER_SIZE = 76
LNK_CLSID = b"\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46"

# LinkFlags bitmasks (MS-SHLLINK 2.1.1)
FLAG_HAS_LINK_TARGET_ID_LIST = 0x00000001
FLAG_HAS_LINK_INFO = 0x00000002
FLAG_HAS_NAME = 0x00000004
FLAG_HAS_RELATIVE_PATH = 0x00000008
FLAG_HAS_WORKING_DIR = 0x00000010
FLAG_HAS_ARGUMENTS = 0x00000020
FLAG_HAS_ICON_LOCATION = 0x00000040
FLAG_IS_UNICODE = 0x00000080
FLAG_FORCE_NO_LINK_INFO = 0x00000100

DRIVE_TYPES = {
    0: "DRIVE_UNKNOWN",
    1: "DRIVE_NO_ROOT_DIR",
    2: "DRIVE_REMOVABLE",
    3: "DRIVE_FIXED",
    4: "DRIVE_REMOTE",
    5: "DRIVE_CDROM",
    6: "DRIVE_RAMDISK",
}

SHOW_COMMANDS = {
    1: "SW_SHOWNORMAL",
    3: "SW_SHOWMAXIMIZED",
    7: "SW_SHOWMINNOACTIVE",
}

EXTRA_DATA_TRACKER_SIG = 0xA0000003
EXTRA_DATA_ENV_SIG = 0xA0000001


def _read_c_string(buf: bytes, offset: int, limit: int, encoding: str = "cp1252") -> str:
    if offset < 0 or offset >= limit or offset >= len(buf):
        return ""
    end = min(limit, len(buf))
    if encoding == "utf-16-le":
        pos = offset
        while pos + 1 < end:
            if buf[pos : pos + 2] == b"\x00\x00":
                return buf[offset:pos].decode("utf-16-le", errors="replace")
            pos += 2
        return buf[offset:end].decode("utf-16-le", errors="replace")
    nul = buf.find(b"\x00", offset, end)
    slice_end = nul if nul != -1 else end
    return buf[offset:slice_end].decode(encoding, errors="replace")


def _parse_volume_id(data: bytes, vol_offset: int, link_info_end: int) -> Tuple[Dict[str, Any], List[str]]:
    warnings: List[str] = []
    if vol_offset + 16 > link_info_end or vol_offset + 16 > len(data):
        return {}, ["VolumeID block truncated inside LinkInfo."]
    vol_size, drive_type, drive_serial, label_offset = struct.unpack_from("<IIII", data, vol_offset)
    vol_end = min(vol_offset + vol_size, link_info_end, len(data))
    if vol_size < 16:
        warnings.append(f"VolumeID reported invalid size ({vol_size}).")
        return {}, warnings

    label = ""
    if label_offset == 0x00000014 and vol_offset + 20 <= vol_end:
        label_unicode_offset = struct.unpack_from("<I", data, vol_offset + 16)[0]
        label = _read_c_string(data, vol_offset + label_unicode_offset, vol_end, "utf-16-le")
    elif label_offset > 0:
        label = _read_c_string(data, vol_offset + label_offset, vol_end, "cp1252")

    return {
        "drive_type_code": drive_type,
        "drive_type": DRIVE_TYPES.get(drive_type, f"UNKNOWN_{drive_type}"),
        "drive_serial_hex": f"{drive_serial:08X}",
        "volume_label": label or None,
    }, warnings


def _parse_common_network_relative_link(data: bytes, net_offset: int, link_info_end: int) -> Tuple[Dict[str, Any], List[str]]:
    warnings: List[str] = []
    if net_offset + 20 > link_info_end or net_offset + 20 > len(data):
        return {}, ["CommonNetworkRelativeLink truncated inside LinkInfo."]
    cnrl_size, cnrl_flags, net_name_off, dev_name_off, net_provider_type = struct.unpack_from("<IIIII", data, net_offset)
    cnrl_end = min(net_offset + cnrl_size, link_info_end, len(data))
    if cnrl_size < 20:
        return {}, [f"CommonNetworkRelativeLink invalid size ({cnrl_size})."]

    net_name = _read_c_string(data, net_offset + net_name_off, cnrl_end, "cp1252") if net_name_off else ""
    dev_name = _read_c_string(data, net_offset + dev_name_off, cnrl_end, "cp1252") if dev_name_off else ""

    if net_name_off > 0x14 and net_offset + 28 <= cnrl_end:
        net_name_u_off, dev_name_u_off = struct.unpack_from("<II", data, net_offset + 20)
        if net_name_u_off:
            u_net = _read_c_string(data, net_offset + net_name_u_off, cnrl_end, "utf-16-le")
            if u_net:
                net_name = u_net
        if dev_name_u_off:
            u_dev = _read_c_string(data, net_offset + dev_name_u_off, cnrl_end, "utf-16-le")
            if u_dev:
                dev_name = u_dev

    return {
        "flags": cnrl_flags,
        "network_name": net_name or None,
        "device_name": dev_name or None,
        "provider_type_hex": f"0x{net_provider_type:08X}" if net_provider_type else None,
    }, warnings


def _parse_link_info(data: bytes, offset: int) -> Tuple[Dict[str, Any], int, List[str]]:
    warnings: List[str] = []
    info: Dict[str, Any] = {}
    if offset + 28 > len(data):
        return info, offset, ["LinkInfo structure truncated before header end."]

    link_info_size, link_info_hdr_size, link_info_flags, vol_id_off, local_base_off, cnrl_off, common_suffix_off = (
        struct.unpack_from("<IIIIIII", data, offset)
    )
    if link_info_size < 28 or offset + link_info_size > len(data):
        warnings.append(f"LinkInfo size ({link_info_size}) exceeds available bytes ({len(data) - offset}).")
        end_pos = min(len(data), offset + max(link_info_size, 0))
    else:
        end_pos = offset + link_info_size

    has_volume_and_local = bool(link_info_flags & 0x0001)
    has_cnrl_and_suffix = bool(link_info_flags & 0x0002)

    local_base_u_off = 0
    common_suffix_u_off = 0
    if link_info_hdr_size >= 0x24 and offset + 36 <= end_pos:
        local_base_u_off, common_suffix_u_off = struct.unpack_from("<II", data, offset + 28)

    if has_volume_and_local:
        if vol_id_off:
            vol_info, vw = _parse_volume_id(data, offset + vol_id_off, end_pos)
            info["volume_info"] = vol_info
            warnings.extend(vw)
        if local_base_u_off:
            info["local_base_path"] = _read_c_string(data, offset + local_base_u_off, end_pos, "utf-16-le") or None
        elif local_base_off:
            info["local_base_path"] = _read_c_string(data, offset + local_base_off, end_pos, "cp1252") or None

    if has_cnrl_and_suffix and cnrl_off:
        net_info, nw = _parse_common_network_relative_link(data, offset + cnrl_off, end_pos)
        info["network_location"] = net_info
        warnings.extend(nw)

    if common_suffix_u_off:
        suffix = _read_c_string(data, offset + common_suffix_u_off, end_pos, "utf-16-le")
    elif common_suffix_off:
        suffix = _read_c_string(data, offset + common_suffix_off, end_pos, "cp1252")
    else:
        suffix = ""
    if suffix:
        info["common_path_suffix"] = suffix

    if info.get("local_base_path") and suffix:
        info["target_path_combined"] = info["local_base_path"] + suffix
    elif info.get("local_base_path"):
        info["target_path_combined"] = info["local_base_path"]
    elif info.get("network_location", {}).get("network_name") and suffix:
        net_name = info["network_location"]["network_name"].rstrip("\\")
        info["target_path_combined"] = f"{net_name}\\{suffix.lstrip(chr(92))}"

    return info, end_pos, warnings


def _parse_extra_data(data: bytes, offset: int) -> Tuple[Dict[str, Any], List[str]]:
    extra: Dict[str, Any] = {}
    warnings: List[str] = []
    blocks_seen: List[str] = []
    pos = offset

    while pos + 4 <= len(data):
        block_size = struct.unpack_from("<I", data, pos)[0]
        if block_size < 4:
            # Terminal block (standard end of ExtraData)
            break
        if pos + block_size > len(data):
            warnings.append(f"ExtraData block at offset {pos} truncated ({block_size} bytes declared).")
            break
        if block_size >= 8:
            sig = struct.unpack_from("<I", data, pos + 4)[0]
            blocks_seen.append(f"0x{sig:08X}")
            if sig == EXTRA_DATA_TRACKER_SIG and block_size >= 96:
                machine_id_raw = data[pos + 16 : pos + 32]
                machine_id = machine_id_raw.split(b"\x00", 1)[0].decode("ascii", errors="replace")
                extra["tracker_machine_id"] = machine_id or None
                try:
                    vol_droid = str(uuid.UUID(bytes_le=data[pos + 32 : pos + 48]))
                    file_droid = str(uuid.UUID(bytes_le=data[pos + 48 : pos + 64]))
                    extra["tracker_volume_droid"] = vol_droid
                    extra["tracker_file_droid"] = file_droid
                except Exception:
                    warnings.append("Failed to decode TrackerDataBlock DROID UUIDs.")
            elif sig == EXTRA_DATA_ENV_SIG and block_size >= 788:
                env_ansi = _read_c_string(data, pos + 8, pos + 268, "cp1252")
                env_uni = _read_c_string(data, pos + 268, pos + 788, "utf-16-le")
                extra["environment_target"] = env_uni or env_ansi or None
        pos += block_size

    if blocks_seen:
        extra["extra_data_block_signatures"] = blocks_seen
    return extra, warnings


class LnkParser(BaseWindowsParser):
    """Pure-stdlib MS-SHLLINK (.lnk) binary forensic parser."""

    parser_name = "LnkParser"
    artifact_type = "WINDOWS_LNK"

    @classmethod
    def parse_bytes(
        cls,
        raw_bytes: bytes,
        *,
        case_id: Optional[str] = None,
        evidence_id: Optional[str] = None,
        file_name: str = "",
        source_path: str = "",
        evidence_sha256: Optional[str] = None,
        is_duplicate_source: bool = False,
        is_independent_corroboration_source: bool = True,
    ) -> Dict[str, Any]:
        warnings: List[str] = []

        if len(raw_bytes) == 0:
            return {
                "status": "EMPTY",
                "artifact_type": cls.artifact_type,
                "records": [],
                "summary": {"total_records": 0, "reason": "Zero-byte shortcut file"},
                "warnings": ["Empty .lnk file (0 bytes); no shortcut header or target present."],
            }

        if len(raw_bytes) < LNK_HEADER_SIZE:
            return {
                "status": "MALFORMED",
                "artifact_type": cls.artifact_type,
                "records": [],
                "summary": {"total_records": 0, "reason": "Truncated header"},
                "warnings": [f"LNK file truncated ({len(raw_bytes)} < {LNK_HEADER_SIZE} bytes)."],
            }

        (
            header_size,
            link_clsid,
            link_flags,
            file_attrs,
            creation_ft,
            access_ft,
            write_ft,
            file_size,
            icon_index,
            show_command,
            hotkey,
            _res1,
            _res2,
            _res3,
        ) = struct.unpack_from("<I16sIIQQQIIIHHII", raw_bytes, 0)

        if header_size != LNK_HEADER_SIZE or link_clsid != LNK_CLSID:
            return {
                "status": "MALFORMED",
                "artifact_type": cls.artifact_type,
                "records": [],
                "summary": {"total_records": 0, "reason": "Invalid MS-SHLLINK signature"},
                "warnings": [
                    f"Invalid LNK header (HeaderSize={header_size}, CLSID={link_clsid.hex().upper()})."
                ],
            }

        # Embedded target timestamps (NOT shortcut execution proof!)
        creation_ts = filetime_to_timestamp_info(creation_ft, "LNK_EMBEDDED_TARGET_CREATION_TIME")
        access_ts = filetime_to_timestamp_info(access_ft, "LNK_EMBEDDED_TARGET_ACCESS_TIME")
        write_ts = filetime_to_timestamp_info(write_ft, "LNK_EMBEDDED_TARGET_WRITE_TIME")

        pos = LNK_HEADER_SIZE
        id_list_size = 0
        if link_flags & FLAG_HAS_LINK_TARGET_ID_LIST:
            if pos + 2 > len(raw_bytes):
                warnings.append("LinkTargetIDList declared but file ended before IDListSize.")
            else:
                id_list_size = struct.unpack_from("<H", raw_bytes, pos)[0]
                pos += 2
                if pos + id_list_size > len(raw_bytes):
                    warnings.append("LinkTargetIDList extends beyond EOF; truncated.")
                    pos = len(raw_bytes)
                else:
                    pos += id_list_size

        link_info: Dict[str, Any] = {}
        if (link_flags & FLAG_HAS_LINK_INFO) and not (link_flags & FLAG_FORCE_NO_LINK_INFO):
            if pos < len(raw_bytes):
                link_info, pos, li_warnings = _parse_link_info(raw_bytes, pos)
                warnings.extend(li_warnings)
            else:
                warnings.append("HasLinkInfo flag set but no bytes remain for LinkInfo.")

        is_unicode = bool(link_flags & FLAG_IS_UNICODE)
        string_data: Dict[str, Optional[str]] = {}
        string_order = [
            (FLAG_HAS_NAME, "name_string"),
            (FLAG_HAS_RELATIVE_PATH, "relative_path"),
            (FLAG_HAS_WORKING_DIR, "working_directory"),
            (FLAG_HAS_ARGUMENTS, "command_line_arguments"),
            (FLAG_HAS_ICON_LOCATION, "icon_location"),
        ]
        for flag_bit, field_key in string_order:
            if link_flags & flag_bit:
                if pos + 2 > len(raw_bytes):
                    warnings.append(f"StringData '{field_key}' declared but truncated before CountCharacters.")
                    break
                char_count = struct.unpack_from("<H", raw_bytes, pos)[0]
                pos += 2
                byte_len = char_count * 2 if is_unicode else char_count
                if pos + byte_len > len(raw_bytes):
                    warnings.append(f"StringData '{field_key}' truncated ({byte_len} bytes declared).")
                    raw_str = raw_bytes[pos:]
                    pos = len(raw_bytes)
                else:
                    raw_str = raw_bytes[pos : pos + byte_len]
                    pos += byte_len
                decoded = raw_str.decode("utf-16-le" if is_unicode else "cp1252", errors="replace")
                string_data[field_key] = decoded

        extra_data, ed_warnings = _parse_extra_data(raw_bytes, pos)
        warnings.extend(ed_warnings)

        target_path = (
            link_info.get("target_path_combined")
            or link_info.get("local_base_path")
            or extra_data.get("environment_target")
            or string_data.get("relative_path")
        )

        # Prefer write timestamp only as an embedded target metadata timestamp (never labeled execution time!)
        parsed_fields = {
            "shortcut_name": file_name,
            "target_path": target_path,
            "relative_path": string_data.get("relative_path"),
            "working_directory": string_data.get("working_directory"),
            "command_line_arguments": string_data.get("command_line_arguments"),
            "description": string_data.get("name_string"),
            "icon_location": string_data.get("icon_location"),
            "target_file_size_bytes": file_size,
            "target_file_attributes_hex": f"0x{file_attrs:08X}",
            "icon_index": icon_index,
            "show_command": SHOW_COMMANDS.get(show_command, f"SHOW_{show_command}"),
            "link_flags_hex": f"0x{link_flags:08X}",
            "embedded_target_timestamps": {
                "target_creation_time": creation_ts,
                "target_access_time": access_ts,
                "target_write_time": write_ts,
            },
            "volume_info": link_info.get("volume_info"),
            "network_location": link_info.get("network_location"),
            "tracker_machine_id": extra_data.get("tracker_machine_id"),
            "tracker_volume_droid": extra_data.get("tracker_volume_droid"),
            "tracker_file_droid": extra_data.get("tracker_file_droid"),
            "extra_data_block_signatures": extra_data.get("extra_data_block_signatures", []),
            "execution_interpretation_notice": (
                "A Windows shortcut (.lnk) referencing a target file does NOT prove the target "
                "file was executed. Embedded header timestamps reflect target file metadata."
            ),
        }

        primary_ts = write_ts if write_ts["timestamp_utc"] else creation_ts
        record = cls.build_record(
            case_id=case_id,
            evidence_id=evidence_id,
            record_index=0,
            source_path=source_path,
            evidence_sha256=evidence_sha256,
            record_type="WINDOWS_LNK_SHORTCUT",
            raw_value={
                "header_hex": raw_bytes[:LNK_HEADER_SIZE].hex().upper(),
                "file_size_bytes": len(raw_bytes),
            },
            source_reference="Offset 0..75 (ShellLinkHeader)",
            parsed_fields=parsed_fields,
            timestamp=primary_ts["timestamp_utc"],
            timestamp_raw=primary_ts["timestamp_raw"],
            timestamp_timezone=primary_ts["timestamp_timezone"],
            timestamp_precision=primary_ts["timestamp_precision"],
            timestamp_source=primary_ts["timestamp_source"],
            is_timestamp_ambiguous=primary_ts["is_timestamp_ambiguous"],
            timestamp_uncertainty_note=(
                "Embedded TARGET file timestamp from .lnk header (NOT shortcut creation time "
                "and NOT proof of target execution)."
            ),
            warnings=warnings,
            is_duplicate_source=is_duplicate_source,
            is_independent_corroboration_source=is_independent_corroboration_source,
        )

        return {
            "status": "PARSED_WITH_WARNINGS" if warnings else "PARSED",
            "artifact_type": cls.artifact_type,
            "records": [record],
            "summary": {
                "target_path": target_path,
                "has_arguments": bool(string_data.get("command_line_arguments")),
                "has_network_location": bool(link_info.get("network_location")),
                "total_records": 1,
                "warnings_count": len(warnings),
            },
            "warnings": warnings,
        }
