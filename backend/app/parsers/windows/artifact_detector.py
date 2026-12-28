"""
Signature-First Windows Forensic Artifact Detector (Phase 3).

Identifies binary and text Windows artifacts using magic bytes/headers before
file extensions, supports extensionless files (e.g., PCAP 'interception'),
distinguishes registry hives from transaction logs, separates signature mismatches
from confirmed malformed structures, and quarantines executable binaries.
"""
from __future__ import annotations

import os
import re
import struct
from typing import Any, Dict, List, Optional

# Binary signatures (magic bytes)
LNK_MAGIC = b"\x4c\x00\x00\x00"
LNK_CLSID = b"\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46"
PCAP_LE_MAGIC = b"\xd4\xc3\xb2\xa1"
PCAP_BE_MAGIC = b"\xa1\xb2\xc3\xd4"
PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"
REGF_MAGIC = b"regf"
PREFETCH_SCCA_MAGIC = b"SCCA"
PREFETCH_MAM_MAGIC = b"MAM\x04"
EVT_LFLE_MAGIC = b"LfLe"
EVTX_MAGIC = b"ElfFile\x00"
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

HEADER_SAMPLE_BYTES = 4096


def inspect_pcap_global_header(header: bytes) -> Dict[str, Any]:
    """Safely inspects a 24-byte classic PCAP global header."""
    if len(header) < 24:
        return {"valid": False, "error": f"Truncated PCAP global header ({len(header)} < 24 bytes)."}
    magic = header[:4]
    if magic == PCAP_LE_MAGIC:
        endian, endian_label = "<", "little-endian"
    elif magic == PCAP_BE_MAGIC:
        endian, endian_label = ">", "big-endian"
    else:
        return {"valid": False, "error": "Unrecognized PCAP magic bytes."}

    major, minor, thiszone, sigfigs, snaplen, network = struct.unpack(f"{endian}HHiiii", header[4:24])
    return {
        "valid": True,
        "format": "PCAP_CLASSIC",
        "endianness": endian_label,
        "version_major": major,
        "version_minor": minor,
        "version": f"{major}.{minor}",
        "thiszone": thiszone,
        "sigfigs": sigfigs,
        "snaplen": snaplen,
        "linktype": network,
        "linktype_name": "ETHERNET" if network == 1 else f"LINKTYPE_{network}",
    }


def detect_artifact(
    file_name: str,
    header_bytes: bytes,
    file_size: Optional[int] = None,
    source_path: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Classifies a Windows artifact using binary signatures first, then path/extension cues.

    Returned keys:
      - artifact_type: canonical parser key / classification
      - parser_key: 'mirc' | 'lnk' | 'pcap' | None (None when no Phase 3 parser applies)
      - parse_status: 'SUPPORTED' | 'PLANNED_PHASE4' | 'DEFERRED_MULTIMODAL' |
                      'QUARANTINED_EXECUTABLE' | 'TRIVIAL_TEMPLATE' |
                      'SIGNATURE_MISMATCH' | 'MALFORMED' | 'EMPTY' | 'UNSUPPORTED'
      - is_binary: bool
      - is_executable: bool
      - signature_hex: str
      - warnings: list[str]
      - metadata: dict
    """
    fname_lower = (file_name or "").lower()
    path_lower = (source_path or file_name or "").replace("\\", "/").lower()
    _, ext = os.path.splitext(fname_lower)
    size = len(header_bytes) if file_size is None else file_size
    sig_hex = header_bytes[:16].hex().upper()
    is_browser_cache = "temporary internet files" in path_lower or "content.ie5" in path_lower
    warnings: List[str] = []
    meta: Dict[str, Any] = {}

    if size == 0:
        return {
            "artifact_type": "EMPTY_FILE",
            "parser_key": None,
            "parse_status": "EMPTY",
            "is_binary": False,
            "is_executable": False,
            "signature_hex": "",
            "warnings": ["Zero-byte file contains no payload data."],
            "metadata": {"claimed_extension": ext},
        }

    # 1. Executables — metadata-only quarantine
    if header_bytes.startswith(MZ_MAGIC):
        return {
            "artifact_type": "EXECUTABLE_PE",
            "parser_key": None,
            "parse_status": "QUARANTINED_EXECUTABLE",
            "is_binary": True,
            "is_executable": True,
            "signature_hex": sig_hex,
            "warnings": ["PE executable signature (MZ) detected; quarantined for metadata-only handling."],
            "metadata": {"claimed_extension": ext},
        }
    if header_bytes.startswith(ELF_MAGIC):
        return {
            "artifact_type": "EXECUTABLE_ELF",
            "parser_key": None,
            "parse_status": "QUARANTINED_EXECUTABLE",
            "is_binary": True,
            "is_executable": True,
            "signature_hex": sig_hex,
            "warnings": ["ELF executable signature detected; quarantined for metadata-only handling."],
            "metadata": {"claimed_extension": ext},
        }
    if ext in (".exe", ".dll", ".sys", ".scr"):
        return {
            "artifact_type": "SIGNATURE_MISMATCH_EXECUTABLE",
            "parser_key": None,
            "parse_status": "SIGNATURE_MISMATCH",
            "is_binary": b"\x00" in header_bytes[:512],
            "is_executable": True,
            "signature_hex": sig_hex,
            "warnings": [f"Executable extension '{ext}' lacks MZ header; quarantined for safety."],
            "metadata": {"claimed_extension": ext},
        }

    # 2. Windows LNK shortcut (MS-SHLLINK)
    if header_bytes.startswith(LNK_MAGIC) and len(header_bytes) >= 20 and header_bytes[4:20] == LNK_CLSID:
        if size < 76:
            return {
                "artifact_type": "WINDOWS_LNK",
                "parser_key": "lnk",
                "parse_status": "MALFORMED",
                "is_binary": True,
                "is_executable": False,
                "signature_hex": sig_hex,
                "warnings": [f"LNK matches magic/CLSID but is truncated ({size} < 76 header bytes)."],
                "metadata": {},
            }
        return {
            "artifact_type": "WINDOWS_LNK",
            "parser_key": "lnk",
            "parse_status": "SUPPORTED",
            "is_binary": True,
            "is_executable": False,
            "signature_hex": sig_hex,
            "warnings": warnings,
            "metadata": {},
        }
    if ext == ".lnk":
        return {
            "artifact_type": "MALFORMED_LNK",
            "parser_key": "lnk",
            "parse_status": "MALFORMED",
            "is_binary": True,
            "is_executable": False,
            "signature_hex": sig_hex,
            "warnings": ["File has .lnk extension but does not match MS-SHLLINK header signature."],
            "metadata": {},
        }

    # 3. Classic PCAP (supports extensionless files such as 'interception')
    if header_bytes.startswith((PCAP_LE_MAGIC, PCAP_BE_MAGIC)):
        pcap_hdr = inspect_pcap_global_header(header_bytes)
        meta["pcap_header"] = pcap_hdr
        return {
            "artifact_type": "PCAP_CAPTURE",
            "parser_key": "pcap",
            "parse_status": "SUPPORTED" if pcap_hdr.get("valid") else "MALFORMED",
            "is_binary": True,
            "is_executable": False,
            "signature_hex": sig_hex,
            "warnings": [] if pcap_hdr.get("valid") else [pcap_hdr.get("error", "Invalid PCAP header.")],
            "metadata": meta,
        }
    if header_bytes.startswith(PCAPNG_MAGIC):
        return {
            "artifact_type": "PCAPNG_CAPTURE",
            "parser_key": None,
            "parse_status": "UNSUPPORTED",
            "is_binary": True,
            "is_executable": False,
            "signature_hex": sig_hex,
            "warnings": ["PCAPNG detected; Phase 3 parser supports classic PCAP v2.4 only."],
            "metadata": {},
        }

    # 4. Registry Hive vs Registry Transaction/Recovery Log (both use 'regf' header)
    if header_bytes.startswith(REGF_MAGIC):
        if ext in (".log", ".log1", ".log2") or fname_lower.endswith(".dat.log"):
            return {
                "artifact_type": "WINDOWS_REGISTRY_TX_LOG",
                "parser_key": "registry",
                "parse_status": "SUPPORTED",
                "is_binary": True,
                "is_executable": False,
                "signature_hex": sig_hex,
                "warnings": ["Registry transaction/recovery log (regf), distinct from primary hive; header metadata only."],
                "metadata": {"registry_artifact_kind": "TRANSACTION_LOG"},
            }
        return {
            "artifact_type": "WINDOWS_REGISTRY_HIVE",
            "parser_key": "registry",
            "parse_status": "SUPPORTED",
            "is_binary": True,
            "is_executable": False,
            "signature_hex": sig_hex,
            "warnings": warnings,
            "metadata": {"registry_artifact_kind": "PRIMARY_HIVE"},
        }

    # 4b. Windows Prefetch (XP uncompressed SCCA v17 vs unsupported modern versions)
    if len(header_bytes) >= 8 and header_bytes[4:8] == PREFETCH_SCCA_MAGIC:
        pf_ver = struct.unpack_from("<I", header_bytes, 0)[0]
        if pf_ver == 17:
            return {
                "artifact_type": "WINDOWS_PREFETCH",
                "parser_key": "prefetch",
                "parse_status": "SUPPORTED",
                "is_binary": True,
                "is_executable": False,
                "signature_hex": sig_hex,
                "warnings": warnings,
                "metadata": {"format_version": pf_ver, "format": "XP_SCCA_V17"},
            }
        return {
            "artifact_type": "WINDOWS_PREFETCH",
            "parser_key": "prefetch",
            "parse_status": "UNSUPPORTED",
            "is_binary": True,
            "is_executable": False,
            "signature_hex": sig_hex,
            "warnings": [f"Unsupported Prefetch SCCA version {pf_ver}; Windows XP v17 only."],
            "metadata": {"format_version": pf_ver},
        }
    if header_bytes.startswith(PREFETCH_MAM_MAGIC):
        return {
            "artifact_type": "WINDOWS_PREFETCH",
            "parser_key": "prefetch",
            "parse_status": "UNSUPPORTED",
            "is_binary": True,
            "is_executable": False,
            "signature_hex": sig_hex,
            "warnings": ["Compressed modern MAM Prefetch detected; Windows XP SCCA v17 only."],
            "metadata": {"format": "MAM_COMPRESSED_MODERN"},
        }

    # 4c. Legacy Windows XP EVT event log ('LfLe' at offset 4) vs modern EVTX
    if len(header_bytes) >= 8 and header_bytes[4:8] == EVT_LFLE_MAGIC:
        return {
            "artifact_type": "WINDOWS_EVT_LOG",
            "parser_key": "evt",
            "parse_status": "SUPPORTED",
            "is_binary": True,
            "is_executable": False,
            "signature_hex": sig_hex,
            "warnings": warnings,
            "metadata": {"format": "LEGACY_EVT_LFLE"},
        }
    if header_bytes.startswith(EVTX_MAGIC):
        return {
            "artifact_type": "WINDOWS_EVTX_LOG",
            "parser_key": "evt",
            "parse_status": "UNSUPPORTED",
            "is_binary": True,
            "is_executable": False,
            "signature_hex": sig_hex,
            "warnings": ["Modern EVTX detected; legacy Windows XP EVT ('LfLe') supported only."],
            "metadata": {"format": "EVTX_MODERN"},
        }

    # 4d. Windows XP Recycle Bin INFO2 (version 5, record size 800 or 280)
    if (
        len(header_bytes) >= 20
        and struct.unpack_from("<I", header_bytes, 0)[0] == 5
        and struct.unpack_from("<I", header_bytes, 12)[0] in (280, 800)
    ):
        rec_sz = struct.unpack_from("<I", header_bytes, 12)[0]
        return {
            "artifact_type": "WINDOWS_INFO2",
            "parser_key": "info2",
            "parse_status": "SUPPORTED",
            "is_binary": True,
            "is_executable": False,
            "signature_hex": sig_hex,
            "warnings": warnings,
            "metadata": {"format_version": 5, "record_size_bytes": rec_sz},
        }

    # 5. IE index.dat
    if header_bytes.startswith(IE_INDEX_DAT_MAGIC):
        return {
            "artifact_type": "IE_INDEX_DAT",
            "parser_key": "browser",
            "parse_status": "SUPPORTED",
            "is_binary": True,
            "is_executable": False,
            "signature_hex": sig_hex,
            "warnings": warnings,
            "metadata": {},
        }
    if fname_lower == "index.dat":
        return {
            "artifact_type": "MALFORMED_INDEX_DAT",
            "parser_key": "browser",
            "parse_status": "MALFORMED",
            "is_binary": True,
            "is_executable": False,
            "signature_hex": sig_hex,
            "warnings": ["Named index.dat but missing 'Client UrlCache MMF Ver' signature."],
            "metadata": {},
        }

    # 6. Outlook Express DBX
    if header_bytes.startswith(OE_DBX_MAGIC):
        return {
            "artifact_type": "OUTLOOK_EXPRESS_DBX",
            "parser_key": "dbx",
            "parse_status": "SUPPORTED",
            "is_binary": True,
            "is_executable": False,
            "signature_hex": sig_hex,
            "warnings": warnings,
            "metadata": {},
        }
    if ext == ".dbx":
        return {
            "artifact_type": "MALFORMED_DBX",
            "parser_key": "dbx",
            "parse_status": "MALFORMED",
            "is_binary": True,
            "is_executable": False,
            "signature_hex": sig_hex,
            "warnings": ["File has .dbx extension but missing Outlook Express DBX magic bytes (0xCFAD12FE)."],
            "metadata": {},
        }

    # 7. WAV template vs meaningful audio
    if (len(header_bytes) >= 12 and header_bytes[:4] == b"RIFF" and header_bytes[8:12] == b"WAVE") or ext == ".wav":
        if size <= 64 and (fname_lower == "sndrec.wav" or "templates/" in path_lower):
            return {
                "artifact_type": "AUDIO_WAV_TEMPLATE",
                "parser_key": None,
                "parse_status": "TRIVIAL_TEMPLATE",
                "is_binary": True,
                "is_executable": False,
                "signature_hex": sig_hex,
                "warnings": [f"Empty/trivial Sound Recorder template ({size} bytes); not meaningful speech evidence."],
                "metadata": {"is_meaningful_audio": False},
            }
        return {
            "artifact_type": "AUDIO_WAV",
            "parser_key": None,
            "parse_status": "DEFERRED_MULTIMODAL",
            "is_binary": True,
            "is_executable": False,
            "signature_hex": sig_hex,
            "warnings": [],
            "metadata": {"is_meaningful_audio": True},
        }

    # 8. Images & HTML-as-image signature mismatches
    header_text = header_bytes.decode("latin-1", errors="ignore")
    if header_bytes.startswith((GIF87_MAGIC, GIF89_MAGIC)):
        return {
            "artifact_type": "IMAGE_GIF",
            "parser_key": None,
            "parse_status": "DEFERRED_MULTIMODAL",
            "is_binary": True,
            "is_executable": False,
            "signature_hex": sig_hex,
            "warnings": [],
            "metadata": {"is_browser_cache": is_browser_cache, "relevance_classification": "UNCLASSIFIED_CACHE" if is_browser_cache else "UNCLASSIFIED"},
        }
    if header_bytes.startswith(JPEG_MAGIC):
        return {
            "artifact_type": "IMAGE_JPEG",
            "parser_key": None,
            "parse_status": "DEFERRED_MULTIMODAL",
            "is_binary": True,
            "is_executable": False,
            "signature_hex": sig_hex,
            "warnings": [],
            "metadata": {"is_browser_cache": is_browser_cache, "relevance_classification": "UNCLASSIFIED_CACHE" if is_browser_cache else "UNCLASSIFIED"},
        }
    if header_bytes.startswith(PNG_MAGIC):
        return {
            "artifact_type": "IMAGE_PNG",
            "parser_key": None,
            "parse_status": "DEFERRED_MULTIMODAL",
            "is_binary": True,
            "is_executable": False,
            "signature_hex": sig_hex,
            "warnings": [],
            "metadata": {"is_browser_cache": is_browser_cache, "relevance_classification": "UNCLASSIFIED_CACHE" if is_browser_cache else "UNCLASSIFIED"},
        }
    if header_bytes.startswith(BMP_MAGIC) and ext == ".bmp":
        return {
            "artifact_type": "IMAGE_BMP",
            "parser_key": None,
            "parse_status": "DEFERRED_MULTIMODAL",
            "is_binary": True,
            "is_executable": False,
            "signature_hex": sig_hex,
            "warnings": [],
            "metadata": {"is_browser_cache": is_browser_cache, "relevance_classification": "UNCLASSIFIED_CACHE" if is_browser_cache else "UNCLASSIFIED"},
        }
    if ext in (".gif", ".jpg", ".jpeg", ".png", ".bmp"):
        looks_html = bool(re.search(r"<!doctype html|<html|<head|<script|<body", header_text[:512], re.IGNORECASE))
        return {
            "artifact_type": "SIGNATURE_MISMATCH_HTML_AS_IMAGE" if looks_html else "SIGNATURE_MISMATCH_IMAGE",
            "parser_key": None,
            "parse_status": "SIGNATURE_MISMATCH",
            "is_binary": not looks_html and (b"\x00" in header_bytes[:512]),
            "is_executable": False,
            "signature_hex": sig_hex,
            "warnings": [
                f"Extension '{ext}' does not match image magic bytes"
                + ("; content appears to be HTML." if looks_html else ".")
            ],
            "metadata": {"claimed_extension": ext, "is_browser_cache": is_browser_cache, "detected_content_family": "HTML" if looks_html else "UNKNOWN"},
        }

    # 9. mIRC communication logs (check header content before extension)
    is_mirc_header = ("Session Start:" in header_text) or ("Session Ident:" in header_text)
    if is_mirc_header or (ext == ".log" and "mirc" in path_lower):
        return {
            "artifact_type": "MIRC_LOG",
            "parser_key": "mirc",
            "parse_status": "SUPPORTED",
            "is_binary": False,
            "is_executable": False,
            "signature_hex": sig_hex,
            "warnings": [] if is_mirc_header else ["Matched mIRC path/extension without 'Session Start:' header."],
            "metadata": {"mirc_session_header_detected": is_mirc_header},
        }

    # 10. Phase 4 text/config artifacts
    if "cookies/" in path_lower and ext == ".txt":
        return {
            "artifact_type": "IE_COOKIE_TEXT",
            "parser_key": "cookie",
            "parse_status": "SUPPORTED",
            "is_binary": False,
            "is_executable": False,
            "signature_hex": sig_hex,
            "warnings": [],
            "metadata": {},
        }
    if ext in (".ini", ".url", ".gtk-bookmarks") or fname_lower == ".gtk-bookmarks":
        return {
            "artifact_type": (
                "INI_CONFIG"
                if ext == ".ini"
                else ("INTERNET_SHORTCUT_URL" if ext == ".url" else "BOOKMARK_FILE")
            ),
            "parser_key": "config",
            "parse_status": "SUPPORTED",
            "is_binary": False,
            "is_executable": False,
            "signature_hex": sig_hex,
            "warnings": [],
            "metadata": {},
        }

    # 10b. Milestone 2C.3 supplemental routing (install logs, Forte Agent stores, vendor/config files)
    if fname_lower in ("install.log",) and (
        "***  installation started" in header_text.lower() or ("appid=winpcapinst" in header_text.lower())
    ):
        return {
            "artifact_type": "WINDOWS_INSTALL_LOG",
            "parser_key": "install_log",
            "parse_status": "SUPPORTED",
            "is_binary": False,
            "is_executable": False,
            "signature_hex": sig_hex,
            "warnings": [],
            "metadata": {},
        }
    if "program files/agent/data/" in path_lower and (
        fname_lower in ("groups.dat", "grpdat.bak", "errorlog.txt", "xpost.dat", "ranges.dat", "ranges.bak", "grpidx.bak")
        or bool(re.match(r"^[0-9a-f]{8}\.(?:dat|idx)$", fname_lower))
    ):
        return {
            "artifact_type": "FORTE_AGENT_DATABASE",
            "parser_key": "agent_db",
            "parse_status": "SUPPORTED",
            "is_binary": b"\x00" in header_bytes[:512],
            "is_executable": False,
            "signature_hex": sig_hex,
            "warnings": [],
            "metadata": {"is_backup": fname_lower.endswith(".bak")},
        }
    if (
        (fname_lower == "smdata.dat" and "cuteftp" in path_lower)
        or (fname_lower == "wizdata.dat" and "cuteftp" in path_lower)
        or (fname_lower == "servers.dat" and "whois" in path_lower)
        or (fname_lower == "hostlist.dat" and "look@lan" in path_lower)
    ):
        return {
            "artifact_type": "APP_CONFIG_SUPPORTING",
            "parser_key": "app_config_intel",
            "parse_status": "SUPPORTED",
            "is_binary": b"\x00" in header_bytes[:512],
            "is_executable": False,
            "signature_hex": sig_hex,
            "warnings": [],
            "metadata": {},
        }

    # 11. Other binary / unsupported
    if header_bytes.startswith(OLE2_MAGIC):
        return {
            "artifact_type": "OLE2_COMPOUND_DOCUMENT",
            "parser_key": None,
            "parse_status": "UNSUPPORTED",
            "is_binary": True,
            "is_executable": False,
            "signature_hex": sig_hex,
            "warnings": ["OLE2 compound document; parser not yet implemented."],
            "metadata": {"claimed_extension": ext},
        }
    if header_bytes.startswith(SWF_MAGICS) or ext == ".swf":
        return {
            "artifact_type": "FLASH_SWF",
            "parser_key": None,
            "parse_status": "UNSUPPORTED",
            "is_binary": True,
            "is_executable": False,
            "signature_hex": sig_hex,
            "warnings": [],
            "metadata": {},
        }
    if header_bytes.startswith(WINHELP_MAGIC) or ext == ".hlp":
        return {
            "artifact_type": "WINDOWS_HELP_HLP",
            "parser_key": None,
            "parse_status": "UNSUPPORTED",
            "is_binary": True,
            "is_executable": False,
            "signature_hex": sig_hex,
            "warnings": ["Legacy Windows help file; do not execute."],
            "metadata": {},
        }

    has_nul = b"\x00" in header_bytes[:512]
    return {
        "artifact_type": "UNKNOWN_BINARY" if has_nul else "UNSUPPORTED_TEXT_OR_WEB",
        "parser_key": None,
        "parse_status": "UNSUPPORTED",
        "is_binary": has_nul,
        "is_executable": False,
        "signature_hex": sig_hex,
        "warnings": ["No Phase 3 Windows parser registered for this artifact signature/type."],
        "metadata": {"claimed_extension": ext, "is_browser_cache": is_browser_cache},
    }
