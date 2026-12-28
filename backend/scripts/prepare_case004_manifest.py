"""
Case 004 (NIST CFReDS Hacking Case - SCHARDT) Read-Only Evidence Manifest Generator.

Phase 2 Utility:
- Strictly read-only: never executes, modifies, renames, or deletes source files.
- Recursively inventories extracted artifacts including hidden and system directories.
- Computes streaming MD5 and SHA-256 hashes (constant memory).
- Parses SCHARDT.LOG acquisition provenance and verifies raw disk image segments.
- Distinguishes original disk image segments from extracted working copies.
- Classifies artifacts by binary signature first (not extension alone).
- Detects duplicate content by SHA-256 without discarding distinct source references.
- Explicitly records executables (metadata-only quarantine), trivial audio templates,
  browser cache images (unclassified), unsupported, malformed, and inaccessible files.
- Persists a single Case 004 UUID and produces deterministic evidence IDs and manifests.
- Never treats host extraction/copy timestamps as original forensic event timestamps.
"""
from __future__ import annotations

import argparse
from collections import defaultdict
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
from typing import Any, Dict, List, Optional, Tuple
import uuid

# Guardrails: Case 003 identifiers must never be targeted or reused
CASE_003_UUID = "f33a71b9-4ab2-4572-859f-8ac27ff7cd9a"
CASE_003_NUMBER = "CASE-2026-UBUNTU-BENCHMARK-003"

DEFAULT_CASE_004_NUMBER = "CASE-2004-NIST-SCHARDT-004"
DEFAULT_CASE_004_PROFILE = "WINDOWS_SCHARDT_004"
DEFAULT_CASE_004_TITLE = "NIST CFReDS Hacking Case (SCHARDT) - Windows Forensic Investigation"

CHUNK_SIZE = 65536
HEADER_READ_SIZE = 4096

# Binary signatures (magic bytes)
LNK_MAGIC = b"\x4c\x00\x00\x00"
LNK_CLSID = b"\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46"
PCAP_LE_MAGIC = b"\xd4\xc3\xb2\xa1"
PCAP_BE_MAGIC = b"\xa1\xb2\xc3\xd4"
PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"
REGF_MAGIC = b"regf"
IE_INDEX_DAT_MAGIC = b"Client UrlCache MMF Ver"
OE_DBX_MAGIC = b"\xcf\xad\x12\xfe"
OE_WAB_MAGIC = b"\x9c\xcb\xcb\x8d\x13\x75\xd2\x11"
MZ_MAGIC = b"MZ"
ELF_MAGIC = b"\x7fELF"
OLE2_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
WINHELP_MAGIC = b"\x3f\x5f\x03\x00"
GIF87_MAGIC = b"GIF87a"
GIF89_MAGIC = b"GIF89a"
JPEG_MAGIC = b"\xff\xd8\xff"
PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
BMP_MAGIC = b"BM"
SWF_MAGICS = (b"FWS", b"CWS", b"ZWS")
PDF_MAGIC = b"%PDF-"
ZIP_MAGIC = b"PK\x03\x04"

# File attribute bitmasks on Windows (for read-only provenance reporting)
FILE_ATTRIBUTE_HIDDEN = 0x2
FILE_ATTRIBUTE_SYSTEM = 0x4


def _assert_not_case_003(case_id: str, case_number: str) -> None:
    if str(case_id).strip().lower() == CASE_003_UUID.lower():
        raise ValueError(f"Refusing to operate on Case 003 UUID: {case_id}")
    if str(case_number).strip().upper() == CASE_003_NUMBER.upper():
        raise ValueError(f"Refusing to operate on Case 003 case number: {case_number}")


def load_or_create_case_identity(
    identity_file: Path,
    case_number: str = DEFAULT_CASE_004_NUMBER,
    case_profile: str = DEFAULT_CASE_004_PROFILE,
) -> Dict[str, str]:
    """Loads persisted Case 004 UUID if present, or generates and saves it once."""
    if identity_file.is_file():
        data = json.loads(identity_file.read_text(encoding="utf-8"))
        cid = str(data.get("case_id", "")).strip()
        cnum = str(data.get("case_number", case_number)).strip()
        _assert_not_case_003(cid, cnum)
        uuid.UUID(cid)  # Validate UUID syntax
        return {
            "case_id": cid,
            "case_number": cnum,
            "case_profile": str(data.get("case_profile", case_profile)),
        }

    new_id = str(uuid.uuid4())
    _assert_not_case_003(new_id, case_number)
    identity = {
        "case_id": new_id,
        "case_number": case_number,
        "case_profile": case_profile,
    }
    identity_file.parent.mkdir(parents=True, exist_ok=True)
    identity_file.write_text(json.dumps(identity, indent=2) + "\n", encoding="utf-8")
    return identity


def deterministic_evidence_id(case_id: str, source_group: str, relative_posix_path: str) -> str:
    """Produces a stable UUIDv5 evidence ID for a given (case, source_group, relative_path)."""
    namespace = uuid.UUID(case_id)
    key = f"{source_group}:{relative_posix_path}"
    return str(uuid.uuid5(namespace, key))


def compute_stream_hashes(file_path: Path, compute_md5: bool = False) -> Tuple[str, Optional[str]]:
    """Computes SHA-256 (and optionally MD5) in streaming 64 KB chunks without buffering file."""
    sha256_h = hashlib.sha256()
    md5_h = hashlib.md5() if compute_md5 else None
    with open(file_path, "rb") as f:
        while chunk := f.read(CHUNK_SIZE):
            sha256_h.update(chunk)
            if md5_h is not None:
                md5_h.update(chunk)
    return sha256_h.hexdigest(), (md5_h.hexdigest().upper() if md5_h is not None else None)


def _format_utc_iso(epoch_seconds: float) -> str:
    return datetime.fromtimestamp(epoch_seconds, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _extract_win_attributes(st: os.stat_result) -> List[str]:
    attrs: List[str] = []
    win_attrs = getattr(st, "st_file_attributes", 0)
    if win_attrs & FILE_ATTRIBUTE_HIDDEN:
        attrs.append("HIDDEN")
    if win_attrs & FILE_ATTRIBUTE_SYSTEM:
        attrs.append("SYSTEM")
    if not (st.st_mode & stat.S_IWRITE):
        attrs.append("READ_ONLY")
    return attrs


def parse_schardt_log(log_path: Path) -> Dict[str, Any]:
    """Parses forensic acquisition metadata and segment MD5 values from SCHARDT.LOG."""
    if not log_path.is_file():
        return {"log_found": False, "log_path": str(log_path), "segments": []}

    raw_text = log_path.read_text(encoding="latin-1", errors="replace")

    def _search(pattern: str) -> Optional[str]:
        m = re.search(pattern, raw_text, re.IGNORECASE)
        return m.group(1).strip() if m else None

    segments: List[Dict[str, Any]] = []
    seg_pattern = re.compile(
        r"\*\s*(SCHARDT\.\d{3}):\s*From:\s*(\d+),\s*To:\s*(\d+),\s*Size:\s*(\d+),\s*MD5 Value:\s*\r?\n"
        r"\*\s*\.\.\.([0-9A-Fa-f\s]+?)\.\.\.",
        re.MULTILINE,
    )
    for m in seg_pattern.finditer(raw_text):
        seg_name = m.group(1).upper()
        md5_clean = re.sub(r"\s+", "", m.group(5)).upper()
        segments.append({
            "segment_name": seg_name,
            "sector_from": int(m.group(2)),
            "sector_to": int(m.group(3)),
            "sector_size_entry": int(m.group(4)),
            "expected_md5": md5_clean,
        })

    # Parse physical drive characteristics (first match = source, second = destination)
    models = re.findall(r"Drive Model:\s*(.+?)\s*\*", raw_text)
    serials = re.findall(r"Serial:\s*([A-Za-z0-9\-]+)", raw_text)
    drive_sizes = re.findall(
        r"\*\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+([0-9.]+\s*[GMK]B)\s*\*",
        raw_text,
    )

    source_drive: Dict[str, Any] = {}
    if models:
        source_drive["model"] = models[0].strip()
    if len(serials) >= 2:
        # serials[0] may be Forensic MD5 device serial "50527", look for labeled drive serials
        labeled_serials = re.findall(r"^\*\s*Serial:\s*([^\s*]+)", raw_text, re.MULTILINE)
        if labeled_serials:
            source_drive["serial"] = labeled_serials[0].strip()
    if drive_sizes:
        cyl, heads, sectors, total_sectors, size_str = drive_sizes[0]
        source_drive.update({
            "cylinders": int(cyl),
            "heads": int(heads),
            "sectors_per_track": int(sectors),
            "total_sectors": int(total_sectors),
            "reported_size": size_str.strip(),
        })

    dest_drive: Dict[str, Any] = {}
    if len(models) >= 2:
        dest_drive["model"] = models[1].strip()
        labeled_serials = re.findall(r"^\*\s*Serial:\s*([^\s*]+)", raw_text, re.MULTILINE)
        if len(labeled_serials) >= 2:
            dest_drive["serial"] = labeled_serials[1].strip()
    if len(drive_sizes) >= 2:
        cyl, heads, sectors, total_sectors, size_str = drive_sizes[1]
        dest_drive.update({
            "cylinders": int(cyl),
            "heads": int(heads),
            "sectors_per_track": int(sectors),
            "total_sectors": int(total_sectors),
            "reported_size": size_str.strip(),
        })

    # Detect duplicate expected MD5 entries in SCHARDT.LOG (known quirk in SCHARDT.006 / .007)
    md5_map: Dict[str, List[str]] = defaultdict(list)
    for seg in segments:
        md5_map[seg["expected_md5"]].append(seg["segment_name"])
    notes: List[str] = []
    for md5_val, names in sorted(md5_map.items()):
        if len(names) > 1:
            notes.append(
                f"Acquisition log records identical expected MD5 ({md5_val}) for segments: {', '.join(names)}. "
                "Verify computed per-segment hashes directly against source files."
            )

    # Parse operating mode cleanly up to "Address Mode:" so "DD Img(650M)" is preserved verbatim
    op_mode = _search(r"Operating Mode:\s*(.+?)\s+Address Mode:")
    if not op_mode:
        op_mode = _search(r"Operating Mode:\s*([^\r\n*]+)")
    return {
        "log_found": True,
        "log_filename": log_path.name,
        "acquisition_tool": "FORENSIC MD5",
        "tool_serial": _search(r"Serial No\.:\s*(\d+)"),
        "tool_version": _search(r"Software:\s*(V[0-9.]+)"),
        "operating_mode": op_mode,
        "verify_mode": _search(r"Verify\s*:\s*([^\s*]+)"),
        "address_mode": _search(r"Address Mode:\s*([^\s*]+)"),
        "source_drive": source_drive,
        "destination_drive": dest_drive,
        "segments_in_log": segments,
        "acquisition_notes": notes,
    }


def inspect_pcap_header(header: bytes) -> Dict[str, Any]:
    """Reads classic PCAP global header (24 bytes) without modifying or loading full file."""
    if len(header) < 24:
        return {"valid": False, "error": "Truncated PCAP header (< 24 bytes)"}
    magic = header[:4]
    if magic == PCAP_LE_MAGIC:
        endian = "<"
        endian_label = "little-endian"
    elif magic == PCAP_BE_MAGIC:
        endian = ">"
        endian_label = "big-endian"
    else:
        return {"valid": False, "error": "Unrecognized PCAP magic bytes"}

    version_major, version_minor, thiszone, sigfigs, snaplen, linktype = struct.unpack(
        f"{endian}HHiiii", header[4:24]
    )
    return {
        "valid": True,
        "format": "PCAP_CLASSIC",
        "endianness": endian_label,
        "version": f"{version_major}.{version_minor}",
        "snaplen": snaplen,
        "linktype": linktype,
        "linktype_name": "ETHERNET" if linktype == 1 else f"LINKTYPE_{linktype}",
    }


def classify_artifact(
    relative_posix_path: str,
    file_name: str,
    file_size: int,
    header: bytes,
) -> Dict[str, Any]:
    """
    Signature-first forensic artifact classification (read-only).
    Returns detected_type, artifact_role, processing_status, relevance_classification,
    signature_hex, warnings, and extra_metadata.
    """
    rel_lower = relative_posix_path.lower()
    fname_lower = file_name.lower()
    _, ext = os.path.splitext(fname_lower)
    sig_hex = header[:16].hex().upper()
    is_browser_cache = (
        "temporary internet files" in rel_lower
        or "content.ie5" in rel_lower
    )
    warnings: List[str] = []
    extra: Dict[str, Any] = {}

    if file_size == 0:
        return {
            "detected_type": "EMPTY_FILE",
            "artifact_role": "EMPTY_FILE",
            "processing_status": "UNSUPPORTED",
            "relevance_classification": "UNCLASSIFIED",
            "is_binary": False,
            "is_executable": False,
            "signature_hex": "",
            "warnings": ["Zero-byte file contains no payload data."],
            "extra_metadata": {},
        }

    # 1. Executables (metadata-only quarantine; NEVER execute)
    if header.startswith(MZ_MAGIC) or ext in (".exe", ".dll", ".sys", ".scr", ".com", ".bat", ".cmd"):
        if not header.startswith(MZ_MAGIC) and ext in (".exe", ".dll", ".sys"):
            warnings.append("Executable extension without MZ header signature.")
        return {
            "detected_type": "EXECUTABLE_PE" if header.startswith(MZ_MAGIC) else "EXECUTABLE_FILE",
            "artifact_role": "EXECUTABLE_QUARANTINED",
            "processing_status": "QUARANTINED_METADATA_ONLY",
            "relevance_classification": "UNCLASSIFIED_EXECUTABLE",
            "is_binary": True,
            "is_executable": True,
            "signature_hex": sig_hex,
            "warnings": ["Quarantined for metadata-only handling. Do NOT execute."],
            "extra_metadata": extra,
        }

    if header.startswith(ELF_MAGIC):
        return {
            "detected_type": "EXECUTABLE_ELF",
            "artifact_role": "EXECUTABLE_QUARANTINED",
            "processing_status": "QUARANTINED_METADATA_ONLY",
            "relevance_classification": "UNCLASSIFIED_EXECUTABLE",
            "is_binary": True,
            "is_executable": True,
            "signature_hex": sig_hex,
            "warnings": ["Quarantined ELF binary for metadata-only handling. Do NOT execute."],
            "extra_metadata": extra,
        }

    # 2. Windows Shortcut (.lnk / MS-SHLLINK)
    if header.startswith(LNK_MAGIC) and len(header) >= 20 and header[4:20] == LNK_CLSID:
        return {
            "detected_type": "WINDOWS_LNK",
            "artifact_role": "USER_ACTIVITY_ARTIFACT",
            "processing_status": "SUPPORTED_PLANNED_PHASE3",
            "relevance_classification": "PENDING_ANALYSIS",
            "is_binary": True,
            "is_executable": False,
            "signature_hex": sig_hex,
            "warnings": warnings,
            "extra_metadata": extra,
        }
    if ext == ".lnk":
        warnings.append("File has .lnk extension but does not match MS-SHLLINK header signature.")
        return {
            "detected_type": "MALFORMED_LNK",
            "artifact_role": "USER_ACTIVITY_ARTIFACT",
            "processing_status": "MALFORMED",
            "relevance_classification": "PENDING_REVIEW",
            "is_binary": True,
            "is_executable": False,
            "signature_hex": sig_hex,
            "warnings": warnings,
            "extra_metadata": extra,
        }

    # 3. Packet captures (PCAP / PCAPNG)
    if header.startswith((PCAP_LE_MAGIC, PCAP_BE_MAGIC)):
        pcap_meta = inspect_pcap_header(header)
        extra["pcap_header"] = pcap_meta
        return {
            "detected_type": "PCAP_CAPTURE",
            "artifact_role": "NETWORK_CAPTURE_ARTIFACT",
            "processing_status": "SUPPORTED_PLANNED_PHASE3" if pcap_meta.get("valid") else "MALFORMED",
            "relevance_classification": "PENDING_ANALYSIS",
            "is_binary": True,
            "is_executable": False,
            "signature_hex": sig_hex,
            "warnings": warnings if pcap_meta.get("valid") else [pcap_meta.get("error", "Invalid PCAP header")],
            "extra_metadata": extra,
        }
    if header.startswith(PCAPNG_MAGIC):
        return {
            "detected_type": "PCAPNG_CAPTURE",
            "artifact_role": "NETWORK_CAPTURE_ARTIFACT",
            "processing_status": "UNSUPPORTED",
            "relevance_classification": "PENDING_ANALYSIS",
            "is_binary": True,
            "is_executable": False,
            "signature_hex": sig_hex,
            "warnings": ["PCAPNG detected; initial Phase 3 parser targets classic PCAP v2.4."],
            "extra_metadata": extra,
        }

    # 4. Windows Registry Hive vs Transaction/Recovery Log (both begin with 'regf')
    if header.startswith(REGF_MAGIC):
        if ext in (".log", ".log1", ".log2") or fname_lower.endswith(".dat.log"):
            return {
                "detected_type": "WINDOWS_REGISTRY_TX_LOG",
                "artifact_role": "SYSTEM_REGISTRY_RECOVERY_LOG",
                "processing_status": "SUPPORTED_PLANNED_PHASE4",
                "relevance_classification": "PENDING_ANALYSIS",
                "is_binary": True,
                "is_executable": False,
                "signature_hex": sig_hex,
                "warnings": [
                    "Registry transaction/recovery log (regf header), distinct from primary registry hive."
                ],
                "extra_metadata": {"registry_artifact_kind": "TRANSACTION_LOG"},
            }
        return {
            "detected_type": "WINDOWS_REGISTRY_HIVE",
            "artifact_role": "SYSTEM_REGISTRY_ARTIFACT",
            "processing_status": "SUPPORTED_PLANNED_PHASE4",
            "relevance_classification": "PENDING_ANALYSIS",
            "is_binary": True,
            "is_executable": False,
            "signature_hex": sig_hex,
            "warnings": warnings,
            "extra_metadata": {"registry_artifact_kind": "PRIMARY_HIVE"},
        }

    # 5. Internet Explorer index.dat
    if header.startswith(IE_INDEX_DAT_MAGIC):
        return {
            "detected_type": "IE_INDEX_DAT",
            "artifact_role": "BROWSER_HISTORY_DATABASE",
            "processing_status": "SUPPORTED_PLANNED_PHASE4",
            "relevance_classification": "PENDING_ANALYSIS",
            "is_binary": True,
            "is_executable": False,
            "signature_hex": sig_hex,
            "warnings": warnings,
            "extra_metadata": extra,
        }
    if fname_lower == "index.dat":
        warnings.append("Named index.dat but missing 'Client UrlCache MMF Ver' signature.")
        return {
            "detected_type": "MALFORMED_INDEX_DAT",
            "artifact_role": "BROWSER_HISTORY_DATABASE",
            "processing_status": "MALFORMED",
            "relevance_classification": "PENDING_REVIEW",
            "is_binary": True,
            "is_executable": False,
            "signature_hex": sig_hex,
            "warnings": warnings,
            "extra_metadata": extra,
        }

    # 6. Outlook Express DBX / WAB
    if header.startswith(OE_DBX_MAGIC):
        return {
            "detected_type": "OUTLOOK_EXPRESS_DBX",
            "artifact_role": "EMAIL_STORE_ARTIFACT",
            "processing_status": "SUPPORTED_PLANNED_PHASE4",
            "relevance_classification": "PENDING_ANALYSIS",
            "is_binary": True,
            "is_executable": False,
            "signature_hex": sig_hex,
            "warnings": warnings,
            "extra_metadata": extra,
        }
    if ext == ".dbx":
        warnings.append("File has .dbx extension but missing Outlook Express DBX magic bytes (0xCFAD12FE).")
        return {
            "detected_type": "MALFORMED_DBX",
            "artifact_role": "EMAIL_STORE_ARTIFACT",
            "processing_status": "MALFORMED",
            "relevance_classification": "PENDING_REVIEW",
            "is_binary": True,
            "is_executable": False,
            "signature_hex": sig_hex,
            "warnings": warnings,
            "extra_metadata": extra,
        }
    if header.startswith(OE_WAB_MAGIC) or ext == ".wab":
        return {
            "detected_type": "WINDOWS_ADDRESS_BOOK_WAB",
            "artifact_role": "EMAIL_ADDRESS_BOOK",
            "processing_status": "UNSUPPORTED",
            "relevance_classification": "UNCLASSIFIED",
            "is_binary": True,
            "is_executable": False,
            "signature_hex": sig_hex,
            "warnings": ["WAB binary address book parser not yet scheduled."],
            "extra_metadata": extra,
        }

    # 7. Audio (WAV) — explicitly flag 58-byte Templates/sndrec.wav as trivial template
    if (len(header) >= 12 and header[:4] == b"RIFF" and header[8:12] == b"WAVE") or ext == ".wav":
        is_trivial_template = (
            file_size <= 64
            and (fname_lower == "sndrec.wav" or "templates/" in rel_lower)
        )
        if is_trivial_template:
            return {
                "detected_type": "AUDIO_WAV_TEMPLATE",
                "artifact_role": "TRIVIAL_AUDIO_TEMPLATE",
                "processing_status": "SKIPPED_TRIVIAL_TEMPLATE",
                "relevance_classification": "NOT_MEANINGFUL_SPEECH_EVIDENCE",
                "is_binary": True,
                "is_executable": False,
                "signature_hex": sig_hex,
                "warnings": [
                    f"Empty/trivial Windows Sound Recorder template ({file_size} bytes). "
                    "Do not process as meaningful speech or audio evidence."
                ],
                "extra_metadata": {"is_meaningful_audio": False},
            }
        return {
            "detected_type": "AUDIO_WAV",
            "artifact_role": "AUDIO_ARTIFACT",
            "processing_status": "SUPPORTED_PLANNED_PHASE6",
            "relevance_classification": "UNCLASSIFIED",
            "is_binary": True,
            "is_executable": False,
            "signature_hex": sig_hex,
            "warnings": warnings,
            "extra_metadata": {"is_meaningful_audio": True},
        }

    # 8. Image files (GIF, JPG, PNG, BMP) — browser cache images marked UNCLASSIFIED
    img_type: Optional[str] = None
    if header.startswith((GIF87_MAGIC, GIF89_MAGIC)):
        img_type = "IMAGE_GIF"
    elif header.startswith(JPEG_MAGIC):
        img_type = "IMAGE_JPEG"
    elif header.startswith(PNG_MAGIC):
        img_type = "IMAGE_PNG"
    elif header.startswith(BMP_MAGIC) and ext == ".bmp":
        img_type = "IMAGE_BMP"
    elif ext in (".gif", ".jpg", ".jpeg", ".png", ".bmp"):
        header_preview = header.decode("latin-1", errors="ignore")[:512]
        looks_html_disguised = bool(
            re.search(r"<!doctype html|<html|<head|<script|<body", header_preview, re.IGNORECASE)
        )
        if looks_html_disguised:
            warnings.append(
                f"Signature mismatch: file has image extension '{ext}' but begins with HTML content (not corrupt binary)."
            )
            return {
                "detected_type": "SIGNATURE_MISMATCH_HTML_AS_IMAGE",
                "artifact_role": "BROWSER_CACHE_CONTENT" if is_browser_cache else "SIGNATURE_MISMATCH_ARTIFACT",
                "processing_status": "SIGNATURE_MISMATCH",
                "relevance_classification": "UNCLASSIFIED_CACHE" if is_browser_cache else "PENDING_REVIEW",
                "is_binary": False,
                "is_executable": False,
                "signature_hex": sig_hex,
                "warnings": warnings,
                "extra_metadata": {
                    "is_browser_cache": is_browser_cache,
                    "claimed_extension": ext,
                    "detected_content_family": "HTML",
                },
            }
        warnings.append(f"Image extension '{ext}' does not match standard image magic bytes.")
        return {
            "detected_type": "SIGNATURE_MISMATCH_IMAGE",
            "artifact_role": "BROWSER_CACHE_IMAGE" if is_browser_cache else "IMAGE_UNCLASSIFIED",
            "processing_status": "SIGNATURE_MISMATCH",
            "relevance_classification": "UNCLASSIFIED_CACHE" if is_browser_cache else "UNCLASSIFIED",
            "is_binary": b"\x00" in header[:512],
            "is_executable": False,
            "signature_hex": sig_hex,
            "warnings": warnings,
            "extra_metadata": {"is_browser_cache": is_browser_cache, "claimed_extension": ext},
        }
    if img_type:
        return {
            "detected_type": img_type,
            "artifact_role": "BROWSER_CACHE_IMAGE" if is_browser_cache else "IMAGE_UNCLASSIFIED",
            "processing_status": "DEFERRED_PHASE6_MULTIMODAL",
            "relevance_classification": "UNCLASSIFIED_CACHE" if is_browser_cache else "UNCLASSIFIED",
            "is_binary": True,
            "is_executable": False,
            "signature_hex": sig_hex,
            "warnings": (
                ["Browser cache image; NOT automatically classified as relevant or suspicious."]
                if is_browser_cache
                else []
            ),
            "extra_metadata": {"is_browser_cache": is_browser_cache},
        }

    # 9. Legacy Office / OLE2 compound files
    if header.startswith(OLE2_MAGIC):
        office_map = {
            ".doc": "LEGACY_OFFICE_DOC",
            ".xls": "LEGACY_OFFICE_XLS",
            ".ppt": "LEGACY_OFFICE_PPT",
            ".db": "THUMBS_DB_OLE2",
        }
        return {
            "detected_type": office_map.get(ext, "OLE2_COMPOUND_DOCUMENT"),
            "artifact_role": "DOCUMENT_ARTIFACT" if ext in (".doc", ".xls", ".ppt") else "SYSTEM_METADATA_OLE2",
            "processing_status": "UNSUPPORTED",
            "relevance_classification": "UNCLASSIFIED",
            "is_binary": True,
            "is_executable": False,
            "signature_hex": sig_hex,
            "warnings": ["OLE2 compound binary recorded for metadata provenance; parser not yet implemented."],
            "extra_metadata": extra,
        }

    # 10. Help / Flash / PDF / ZIP
    if header.startswith(WINHELP_MAGIC) or ext == ".hlp":
        return {
            "detected_type": "WINDOWS_HELP_HLP",
            "artifact_role": "APPLICATION_SUPPORT_FILE",
            "processing_status": "UNSUPPORTED",
            "relevance_classification": "UNCLASSIFIED",
            "is_binary": True,
            "is_executable": False,
            "signature_hex": sig_hex,
            "warnings": ["Legacy Windows .hlp file; do not execute."],
            "extra_metadata": extra,
        }
    if header.startswith(SWF_MAGICS) or ext == ".swf":
        return {
            "detected_type": "FLASH_SWF",
            "artifact_role": "BROWSER_CACHE_MEDIA" if is_browser_cache else "MEDIA_UNSUPPORTED",
            "processing_status": "UNSUPPORTED",
            "relevance_classification": "UNCLASSIFIED_CACHE" if is_browser_cache else "UNCLASSIFIED",
            "is_binary": True,
            "is_executable": False,
            "signature_hex": sig_hex,
            "warnings": ["Legacy Flash SWF artifact; unsupported for automated analysis."],
            "extra_metadata": extra,
        }
    if header.startswith(PDF_MAGIC):
        return {
            "detected_type": "PDF_DOCUMENT",
            "artifact_role": "DOCUMENT_ARTIFACT",
            "processing_status": "UNSUPPORTED",
            "relevance_classification": "UNCLASSIFIED",
            "is_binary": True,
            "is_executable": False,
            "signature_hex": sig_hex,
            "warnings": [],
            "extra_metadata": extra,
        }
    if header.startswith(ZIP_MAGIC):
        return {
            "detected_type": "ZIP_ARCHIVE",
            "artifact_role": "ARCHIVE_ARTIFACT",
            "processing_status": "UNSUPPORTED",
            "relevance_classification": "UNCLASSIFIED",
            "is_binary": True,
            "is_executable": False,
            "signature_hex": sig_hex,
            "warnings": ["Archive detected; contents not automatically extracted or executed."],
            "extra_metadata": extra,
        }

    # 11. mIRC communication logs
    header_text = header.decode("latin-1", errors="ignore")
    is_mirc_header = ("Session Start:" in header_text) or ("Session Ident:" in header_text)
    if is_mirc_header or (ext == ".log" and "mirc" in rel_lower):
        return {
            "detected_type": "MIRC_LOG",
            "artifact_role": "COMMUNICATION_LOG",
            "processing_status": "SUPPORTED_PLANNED_PHASE3",
            "relevance_classification": "PENDING_ANALYSIS",
            "is_binary": False,
            "is_executable": False,
            "signature_hex": sig_hex,
            "warnings": warnings,
            "extra_metadata": {"mirc_session_header_detected": is_mirc_header},
        }

    # 12. IE Cookies text files
    if "cookies/" in rel_lower and ext == ".txt":
        return {
            "detected_type": "IE_COOKIE_TEXT",
            "artifact_role": "BROWSER_COOKIE_ARTIFACT",
            "processing_status": "SUPPORTED_PLANNED_PHASE4",
            "relevance_classification": "PENDING_ANALYSIS",
            "is_binary": False,
            "is_executable": False,
            "signature_hex": sig_hex,
            "warnings": warnings,
            "extra_metadata": extra,
        }

    # 13. Config / shortcut / text / cached web content
    if ext == ".ini":
        return {
            "detected_type": "INI_CONFIG",
            "artifact_role": "CONFIGURATION_FILE",
            "processing_status": "SUPPORTED_PLANNED_PHASE4",
            "relevance_classification": "PENDING_ANALYSIS",
            "is_binary": False,
            "is_executable": False,
            "signature_hex": sig_hex,
            "warnings": warnings,
            "extra_metadata": extra,
        }
    if ext == ".url":
        return {
            "detected_type": "INTERNET_SHORTCUT_URL",
            "artifact_role": "USER_SHORTCUT_ARTIFACT",
            "processing_status": "SUPPORTED_PLANNED_PHASE4",
            "relevance_classification": "PENDING_ANALYSIS",
            "is_binary": False,
            "is_executable": False,
            "signature_hex": sig_hex,
            "warnings": warnings,
            "extra_metadata": extra,
        }
    if ext in (".htm", ".html", ".js", ".css", ".xml", ".php", ".asp", ".aspx", ".htt", ".mspx"):
        return {
            "detected_type": f"WEB_CONTENT_{ext.lstrip('.').upper()}",
            "artifact_role": "BROWSER_CACHE_CONTENT" if is_browser_cache else "WEB_CONTENT",
            "processing_status": "UNSUPPORTED",
            "relevance_classification": "UNCLASSIFIED_CACHE" if is_browser_cache else "UNCLASSIFIED",
            "is_binary": False,
            "is_executable": False,
            "signature_hex": sig_hex,
            "warnings": ["Static web content recorded as passive data only; never execute."],
            "extra_metadata": {"is_browser_cache": is_browser_cache},
        }
    if ext == ".txt":
        return {
            "detected_type": "TEXT_FILE",
            "artifact_role": "TEXT_ARTIFACT",
            "processing_status": "UNSUPPORTED",
            "relevance_classification": "UNCLASSIFIED",
            "is_binary": False,
            "is_executable": False,
            "signature_hex": sig_hex,
            "warnings": warnings,
            "extra_metadata": extra,
        }
    if ext == ".gtk-bookmarks":
        return {
            "detected_type": "BOOKMARK_FILE",
            "artifact_role": "USER_ARTIFACT",
            "processing_status": "SUPPORTED_PLANNED_PHASE4",
            "relevance_classification": "UNCLASSIFIED",
            "is_binary": False,
            "is_executable": False,
            "signature_hex": sig_hex,
            "warnings": warnings,
            "extra_metadata": extra,
        }

    # 14. Check whether extensionless/unknown file is browser cache HTML/text or binary
    looks_html = bool(re.search(r"<!doctype html|<html|<head|<script|<body", header_text[:512], re.IGNORECASE))
    if looks_html:
        return {
            "detected_type": "WEB_CONTENT_HTML_NO_EXT",
            "artifact_role": "BROWSER_CACHE_CONTENT" if is_browser_cache else "WEB_CONTENT",
            "processing_status": "UNSUPPORTED",
            "relevance_classification": "UNCLASSIFIED_CACHE" if is_browser_cache else "UNCLASSIFIED",
            "is_binary": False,
            "is_executable": False,
            "signature_hex": sig_hex,
            "warnings": ["Detected HTML signature without .htm/.html extension; passive data only."],
            "extra_metadata": {"is_browser_cache": is_browser_cache},
        }

    has_nul = b"\x00" in header[:512]
    detected_label = (
        "UNKNOWN_EXTENSIONLESS_BINARY" if (not ext and has_nul)
        else "UNKNOWN_EXTENSIONLESS_TEXT" if not ext
        else f"UNSUPPORTED_{ext.lstrip('.').upper()[:24]}"
    )
    return {
        "detected_type": detected_label,
        "artifact_role": "BROWSER_CACHE_CONTENT" if is_browser_cache else "UNCLASSIFIED_ARTIFACT",
        "processing_status": "UNSUPPORTED",
        "relevance_classification": "UNCLASSIFIED_CACHE" if is_browser_cache else "UNCLASSIFIED",
        "is_binary": has_nul,
        "is_executable": False,
        "signature_hex": sig_hex,
        "warnings": ["Artifact signature/type not supported by current Windows parsers."],
        "extra_metadata": {"extension": ext, "is_browser_cache": is_browser_cache},
    }


def _walk_files_including_hidden(root: Path) -> List[Path]:
    """Recursively enumerates all files including hidden/system dirs without following symlinks."""
    found: List[Path] = []
    for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        dirnames.sort(key=lambda s: s.lower())
        for fn in sorted(filenames, key=lambda s: s.lower()):
            found.append(Path(dirpath) / fn)
    return found


def build_case004_manifest(
    case_identity: Dict[str, str],
    raw_image_dir: Optional[Path] = None,
    extracted_sources: Optional[List[Tuple[str, Path]]] = None,
    skip_segment_hash: bool = False,
) -> Dict[str, Any]:
    """Builds the deterministic Case 004 manifest strictly read-only."""
    case_id = case_identity["case_id"]
    case_number = case_identity["case_number"]
    case_profile = case_identity["case_profile"]
    _assert_not_case_003(case_id, case_number)

    # 1. Acquisition provenance & raw disk image segments
    acquisition_info: Dict[str, Any] = {"log_found": False, "segments_in_log": []}
    raw_segments: List[Dict[str, Any]] = []

    if raw_image_dir and raw_image_dir.is_dir():
        log_path = raw_image_dir / "SCHARDT.LOG"
        acquisition_info = parse_schardt_log(log_path)
        expected_by_name = {
            s["segment_name"].upper(): s for s in acquisition_info.get("segments_in_log", [])
        }

        seg_files = sorted(
            [p for p in raw_image_dir.iterdir() if p.is_file() and re.match(r"^SCHARDT\.\d{3}$", p.name, re.IGNORECASE)],
            key=lambda p: p.name.upper(),
        )
        total_segs = len(seg_files)
        for idx, seg_path in enumerate(seg_files, start=1):
            st = seg_path.stat()
            seg_upper = seg_path.name.upper()
            expected = expected_by_name.get(seg_upper, {})
            rel_posix = seg_path.name
            ev_id = deterministic_evidence_id(case_id, "RAW_DISK_IMAGE", rel_posix)

            sha256_hex: Optional[str] = None
            computed_md5: Optional[str] = None
            md5_status = "SKIPPED"
            if not skip_segment_hash:
                sha256_hex, computed_md5 = compute_stream_hashes(seg_path, compute_md5=True)
                exp_md5 = expected.get("expected_md5")
                if exp_md5 and computed_md5:
                    md5_status = "MATCH" if computed_md5.upper() == exp_md5.upper() else "MISMATCH"
                elif not exp_md5:
                    md5_status = "NO_EXPECTED_MD5"

            raw_segments.append({
                "evidence_id": ev_id,
                "source_group": "RAW_DISK_IMAGE",
                "artifact_role": "ORIGINAL_DISK_IMAGE_SEGMENT",
                "immutable_original": True,
                "is_extracted_working_copy": False,
                "file_name": seg_path.name,
                "relative_path": rel_posix,
                "source_path": str(seg_path),
                "size_bytes": st.st_size,
                "segment_index": idx,
                "segment_total": total_segs,
                "sector_from": expected.get("sector_from"),
                "sector_to": expected.get("sector_to"),
                "expected_md5_from_log": expected.get("expected_md5"),
                "computed_md5": computed_md5,
                "md5_verification_status": md5_status,
                "sha256": sha256_hex,
                "extraction_filesystem_metadata": {
                    "host_mtime_utc": _format_utc_iso(st.st_mtime),
                    "note": "Host download/filesystem timestamp — NOT original forensic event timestamp.",
                },
            })

    # 2. Extracted artifacts inventory (working copies)
    extracted_entries: List[Dict[str, Any]] = []
    inaccessible_artifacts: List[Dict[str, Any]] = []
    quarantined_executables: List[Dict[str, Any]] = []
    unsupported_artifacts: List[Dict[str, Any]] = []
    malformed_artifacts: List[Dict[str, Any]] = []
    signature_mismatch_artifacts: List[Dict[str, Any]] = []
    trivial_templates: List[Dict[str, Any]] = []

    sources = extracted_sources or []
    for source_group, root_path in sources:
        if not root_path.exists():
            inaccessible_artifacts.append({
                "source_group": source_group,
                "source_path": str(root_path),
                "error": "Source path does not exist.",
            })
            continue

        target_files = [root_path] if root_path.is_file() else _walk_files_including_hidden(root_path)
        base_dir = root_path.parent if root_path.is_file() else root_path

        for fpath in target_files:
            rel_posix = fpath.relative_to(base_dir).as_posix()
            ev_id = deterministic_evidence_id(case_id, source_group, rel_posix)
            try:
                st = fpath.stat()
                win_attrs = _extract_win_attributes(st)
                with open(fpath, "rb") as f:
                    header = f.read(HEADER_READ_SIZE)
                sha256_hex, _ = compute_stream_hashes(fpath, compute_md5=False)
                cls_info = classify_artifact(rel_posix, fpath.name, st.st_size, header)

                entry: Dict[str, Any] = {
                    "evidence_id": ev_id,
                    "source_group": source_group,
                    "relative_path": rel_posix,
                    "file_name": fpath.name,
                    "extension": os.path.splitext(fpath.name)[1].lower(),
                    "source_path": str(fpath),
                    "size_bytes": st.st_size,
                    "sha256": sha256_hex,
                    "windows_file_attributes": win_attrs,
                    "immutable_original": False,
                    "is_extracted_working_copy": True,
                    "artifact_role": cls_info["artifact_role"],
                    "detected_type": cls_info["detected_type"],
                    "processing_status": cls_info["processing_status"],
                    "relevance_classification": cls_info["relevance_classification"],
                    "is_binary": cls_info["is_binary"],
                    "is_executable": cls_info["is_executable"],
                    "signature_hex": cls_info["signature_hex"],
                    "warnings": cls_info["warnings"],
                    "metadata": cls_info["extra_metadata"],
                    "extraction_filesystem_metadata": {
                        "host_mtime_utc": _format_utc_iso(st.st_mtime),
                        "host_ctime_utc": _format_utc_iso(st.st_ctime),
                        "note": "Host extraction/copy timestamps — NOT original forensic event timestamps.",
                    },
                }
                extracted_entries.append(entry)
            except OSError as err:
                inaccessible_entry = {
                    "evidence_id": ev_id,
                    "source_group": source_group,
                    "relative_path": rel_posix,
                    "file_name": fpath.name,
                    "source_path": str(fpath),
                    "processing_status": "INACCESSIBLE",
                    "error": f"{type(err).__name__}: {err}",
                }
                inaccessible_artifacts.append(inaccessible_entry)
                extracted_entries.append(inaccessible_entry)

    # Sort deterministically
    extracted_entries.sort(key=lambda e: (e["source_group"], e["relative_path"].lower()))

    # 3. Duplicate content analysis (keep ALL distinct source references!)
    by_sha: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for e in extracted_entries:
        sha = e.get("sha256")
        if sha:
            by_sha[sha].append(e)

    # Canonical source priority ensures authoritative working copies (e.g., MIRC_LOGS_COMPLETE)
    # are preferred over older/incomplete duplicate folders (e.g., MIRC_LOGS).
    _SOURCE_PRIORITY = {
        "MIRC_LOGS_COMPLETE": 0,
        "WINDOWS_USER_ARTIFACTS": 1,
        "MIRC_LOGS": 2,
        "INVESTIGATION_ROOT_SHORTCUTS": 3,
    }
    duplicate_groups: List[Dict[str, Any]] = []
    dup_file_count = 0
    dup_extra_bytes = 0
    for idx, (sha, group) in enumerate(sorted(by_sha.items(), key=lambda kv: (-len(kv[1]), kv[0])), start=1):
        ordered_group = sorted(
            group,
            key=lambda e: (_SOURCE_PRIORITY.get(e["source_group"], 99), e["relative_path"].lower()),
        )
        if len(ordered_group) > 1:
            gid = f"DUP-{idx:04d}"
            dup_file_count += len(ordered_group)
            sz = ordered_group[0].get("size_bytes", 0)
            dup_extra_bytes += sz * (len(ordered_group) - 1)
            canonical_ref_id = ordered_group[0]["evidence_id"]
            for pos, e in enumerate(ordered_group):
                e["is_duplicate_content"] = True
                e["duplicate_group_id"] = gid
                e["duplicate_count"] = len(ordered_group)
                e["canonical_corroboration_evidence_id"] = canonical_ref_id
                e["is_independent_corroboration_source"] = (pos == 0)
            duplicate_groups.append({
                "duplicate_group_id": gid,
                "sha256": sha,
                "count": len(ordered_group),
                "file_size_bytes": sz,
                "canonical_corroboration_evidence_id": canonical_ref_id,
                "corroboration_policy": (
                    "Duplicate extracted copies share identical SHA-256 and MUST NOT be counted "
                    "as independent corroborating evidence."
                ),
                "references": [
                    {
                        "evidence_id": e["evidence_id"],
                        "source_group": e["source_group"],
                        "relative_path": e["relative_path"],
                        "detected_type": e.get("detected_type"),
                        "is_independent_corroboration_source": e["is_independent_corroboration_source"],
                    }
                    for e in ordered_group
                ],
            })
        else:
            ordered_group[0]["is_duplicate_content"] = False
            ordered_group[0]["duplicate_group_id"] = None
            ordered_group[0]["duplicate_count"] = 1
            ordered_group[0]["canonical_corroboration_evidence_id"] = ordered_group[0]["evidence_id"]
            ordered_group[0]["is_independent_corroboration_source"] = True

    # Also mark older/truncated MIRC_LOGS copies as non-authoritative relative to MIRC_LOGS_COMPLETE
    mirc_complete_by_name = {
        e["file_name"].lower(): e["evidence_id"]
        for e in extracted_entries
        if e["source_group"] == "MIRC_LOGS_COMPLETE" and e["file_name"].lower().endswith(".log")
    }
    for e in extracted_entries:
        if e["source_group"] == "MIRC_LOGS" and e["file_name"].lower() in mirc_complete_by_name:
            e["is_authoritative_working_copy"] = False
            e["authoritative_counterpart_evidence_id"] = mirc_complete_by_name[e["file_name"].lower()]
            e["is_independent_corroboration_source"] = False
        else:
            e["is_authoritative_working_copy"] = True

    # 4. Populate specialized review reports
    type_counts: Dict[str, int] = defaultdict(int)
    role_counts: Dict[str, int] = defaultdict(int)
    status_counts: Dict[str, int] = defaultdict(int)
    group_counts: Dict[str, int] = defaultdict(int)
    hidden_count = 0
    system_count = 0

    for e in extracted_entries:
        group_counts[e["source_group"]] += 1
        status_counts[e.get("processing_status", "UNKNOWN")] += 1
        if e.get("detected_type"):
            type_counts[e["detected_type"]] += 1
        if e.get("artifact_role"):
            role_counts[e["artifact_role"]] += 1
        attrs = e.get("windows_file_attributes") or []
        if "HIDDEN" in attrs:
            hidden_count += 1
        if "SYSTEM" in attrs:
            system_count += 1

        st_label = e.get("processing_status")
        compact = {
            "evidence_id": e["evidence_id"],
            "source_group": e["source_group"],
            "relative_path": e["relative_path"],
            "size_bytes": e.get("size_bytes"),
            "sha256": e.get("sha256"),
            "detected_type": e.get("detected_type"),
            "signature_hex": e.get("signature_hex"),
            "warnings": e.get("warnings", []),
        }
        if st_label == "QUARANTINED_METADATA_ONLY":
            quarantined_executables.append(compact)
        elif st_label == "UNSUPPORTED":
            unsupported_artifacts.append(compact)
        elif st_label == "MALFORMED":
            malformed_artifacts.append(compact)
        elif st_label == "SIGNATURE_MISMATCH":
            signature_mismatch_artifacts.append(compact)
        elif st_label == "SKIPPED_TRIVIAL_TEMPLATE":
            trivial_templates.append(compact)

    raw_md5_counts = defaultdict(int)
    for seg in raw_segments:
        raw_md5_counts[seg["md5_verification_status"]] += 1

    # Core deterministic payload (excludes volatile clock timestamp)
    core_payload = {
        "manifest_schema_version": "1.0.0",
        "case_metadata": {
            "case_id": case_id,
            "case_number": case_number,
            "case_profile": case_profile,
            "title": DEFAULT_CASE_004_TITLE,
            "dataset_name": "NIST CFReDS Hacking Case (SCHARDT)",
            "read_only_analysis": True,
            "timestamp_policy": (
                "Host extraction/copy timestamps are stored separately under "
                "'extraction_filesystem_metadata' and MUST NOT be used as forensic event timestamps."
            ),
        },
        "acquisition_provenance": acquisition_info,
        "raw_disk_image_segments": raw_segments,
        "extracted_artifacts": extracted_entries,
        "duplicate_content_report": {
            "total_duplicate_groups": len(duplicate_groups),
            "total_files_in_duplicate_groups": dup_file_count,
            "redundant_bytes_across_duplicates": dup_extra_bytes,
            "unique_sha256_count": len(by_sha),
            "groups": duplicate_groups,
        },
        "quarantined_executables": quarantined_executables,
        "trivial_templates": trivial_templates,
        "signature_mismatch_artifacts": signature_mismatch_artifacts,
        "malformed_artifacts": malformed_artifacts,
        "unsupported_artifacts": unsupported_artifacts,
        "inaccessible_artifacts": inaccessible_artifacts,
        "summary": {
            "raw_image_segments_count": len(raw_segments),
            "raw_image_total_bytes": sum(s["size_bytes"] for s in raw_segments),
            "raw_image_md5_verification": dict(sorted(raw_md5_counts.items())),
            "extracted_artifacts_count": len(extracted_entries),
            "extracted_artifacts_total_bytes": sum(e.get("size_bytes", 0) for e in extracted_entries),
            "hidden_attribute_files": hidden_count,
            "system_attribute_files": system_count,
            "counts_by_source_group": dict(sorted(group_counts.items())),
            "counts_by_detected_type": dict(sorted(type_counts.items())),
            "counts_by_artifact_role": dict(sorted(role_counts.items())),
            "counts_by_processing_status": dict(sorted(status_counts.items())),
        },
    }

    canonical_json = json.dumps(core_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    fingerprint = hashlib.sha256(canonical_json).hexdigest()
    core_payload["manifest_integrity"] = {
        "manifest_fingerprint_sha256": fingerprint,
        "fingerprint_scope": "All fields except manifest_integrity.generated_at_utc",
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    return core_payload


def _default_output_dir() -> Path:
    # backend/data/case004 is covered by .gitignore (/backend/data/)
    return Path(__file__).resolve().parent.parent / "data" / "case004"


def main() -> int:
    home = Path.home()
    default_raw = home / "Downloads" / "SCHARDT_Dataset"
    default_win = home / "Desktop" / "ForensiQ_Investigation" / "Windows_User_Artifacts"
    default_mirc_complete = home / "Desktop" / "ForensiQ_Investigation" / "mIRC_Logs_Complete"
    default_mirc_logs = home / "Desktop" / "ForensiQ_Investigation" / "mIRC_Logs"
    default_inv_root = home / "Desktop" / "ForensiQ_Investigation"

    parser = argparse.ArgumentParser(description="Prepare deterministic read-only Case 004 (SCHARDT) evidence manifest.")
    parser.add_argument("--raw-image-dir", type=Path, default=default_raw)
    parser.add_argument("--windows-artifacts-dir", type=Path, default=default_win)
    parser.add_argument("--mirc-complete-dir", type=Path, default=default_mirc_complete)
    parser.add_argument("--mirc-logs-dir", type=Path, default=default_mirc_logs)
    parser.add_argument("--include-loose-lnk-root", type=Path, default=default_inv_root)
    parser.add_argument("--output-dir", type=Path, default=_default_output_dir())
    parser.add_argument("--case-number", default=DEFAULT_CASE_004_NUMBER)
    parser.add_argument("--skip-segment-hash", action="store_true", help="Skip hashing 4.5 GB raw segments (fast dry-run).")
    args = parser.parse_args()

    out_dir: Path = args.output_dir
    identity_file = out_dir / "case004_identity.json"
    identity = load_or_create_case_identity(identity_file, case_number=args.case_number)

    extracted_sources: List[Tuple[str, Path]] = [
        ("WINDOWS_USER_ARTIFACTS", args.windows_artifacts_dir),
        ("MIRC_LOGS_COMPLETE", args.mirc_complete_dir),
        ("MIRC_LOGS", args.mirc_logs_dir),
    ]
    # Include top-level loose .lnk files if present
    if args.include_loose_lnk_root and args.include_loose_lnk_root.is_dir():
        for loose in sorted(args.include_loose_lnk_root.iterdir(), key=lambda p: p.name.lower()):
            if loose.is_file() and loose.suffix.lower() == ".lnk":
                extracted_sources.append(("INVESTIGATION_ROOT_SHORTCUTS", loose))

    manifest = build_case004_manifest(
        case_identity=identity,
        raw_image_dir=args.raw_image_dir,
        extracted_sources=extracted_sources,
        skip_segment_hash=args.skip_segment_hash,
    )

    out_dir.mkdir(parents=True, exist_ok=True)
    manifest_path = out_dir / "case004_manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

    summary = {
        "status": "MANIFEST_CREATED",
        "case_id": identity["case_id"],
        "case_number": identity["case_number"],
        "identity_file": str(identity_file),
        "manifest_path": str(manifest_path),
        "manifest_fingerprint_sha256": manifest["manifest_integrity"]["manifest_fingerprint_sha256"],
        **manifest["summary"],
        "duplicate_groups": manifest["duplicate_content_report"]["total_duplicate_groups"],
        "quarantined_executables_count": len(manifest["quarantined_executables"]),
        "trivial_templates_count": len(manifest["trivial_templates"]),
        "signature_mismatch_count": len(manifest["signature_mismatch_artifacts"]),
        "malformed_count": len(manifest["malformed_artifacts"]),
        "unsupported_count": len(manifest["unsupported_artifacts"]),
        "inaccessible_count": len(manifest["inaccessible_artifacts"]),
    }
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
