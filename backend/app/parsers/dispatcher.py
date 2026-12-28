"""
Shared Case-Aware Forensic Parser Dispatcher (Phase 5).

Routes forensic evidence parsing strictly by explicit case profile and detected
artifact type — never silently falling back to Linux parsing for Windows or
unsupported case profiles.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

from app.parsers.linux.manager import LinuxArtifactParserManager
from app.parsers.windows.artifact_detector import detect_artifact
from app.parsers.windows.manager import WindowsArtifactParserManager

CASE_PROFILE_LINUX_003 = "LINUX_BENCHMARK_003"
CASE_PROFILE_WINDOWS_004 = "WINDOWS_SCHARDT_004"
CASE_PROFILE_SYNTHETIC = "SYNTHETIC_CASE"
CASE_PROFILE_GENERIC = "GENERIC"

SUPPORTED_CASE_PROFILES = {
    CASE_PROFILE_LINUX_003,
    CASE_PROFILE_WINDOWS_004,
    CASE_PROFILE_SYNTHETIC,
    CASE_PROFILE_GENERIC,
}

CASE_003_UUID = "f33a71b9-4ab2-4572-859f-8ac27ff7cd9a"
CASE_003_NUMBER = "CASE-2026-UBUNTU-BENCHMARK-003"

CASE_004_UUID = "3cafbc82-f6b0-4979-a81f-1626a62ee076"
CASE_004_NUMBER = "CASE-2004-NIST-SCHARDT-004"

_LINUX_ARTIFACT_HINTS = {
    "auth.log", "syslog", ".bash_history", "bash_history", "bash_history.txt",
    "passwd", "group", "hosts", "resolv.conf", "bodyfile.txt", "status",
    "dpkg_status", "kern.log", "secure",
}
_WINDOWS_FILE_TYPE_HINTS = {
    "WINDOWS_LNK", "MIRC_LOG", "PCAP_CAPTURE", "WINDOWS_REGISTRY_HIVE",
    "WINDOWS_REGISTRY_TX_LOG", "IE_INDEX_DAT", "OUTLOOK_EXPRESS_DBX",
    "IE_COOKIE_TEXT", "INI_CONFIG", "INTERNET_SHORTCUT_URL", "BOOKMARK_FILE",
}


class UnsupportedCaseProfileError(ValueError):
    """Raised when an unknown or unsupported case profile is explicitly requested."""


def resolve_case_profile(
    *,
    case_id: Optional[str] = None,
    case_number: Optional[str] = None,
    explicit_profile: Optional[str] = None,
    evidence_items: Optional[List[Dict[str, Any]]] = None,
) -> str:
    """
    Determines the authoritative forensic processing profile.

    Priority:
      1. Explicit profile (validated against SUPPORTED_CASE_PROFILES; raises on unknown)
      2. Known case metadata (Case 004 / Case 003)
      3. Artifact-type inspection (Windows artifact types strictly block Linux fallback)
      4. Default GENERIC
    """
    if explicit_profile is not None and str(explicit_profile).strip():
        norm = str(explicit_profile).strip().upper()
        if norm not in SUPPORTED_CASE_PROFILES:
            raise UnsupportedCaseProfileError(
                f"Unsupported forensic case profile '{explicit_profile}'. "
                f"Supported: {sorted(SUPPORTED_CASE_PROFILES)}"
            )
        return norm

    cid = str(case_id or "").strip().lower()
    cnum = str(case_number or "").strip().upper()

    if cid == CASE_004_UUID.lower() or cnum == CASE_004_NUMBER.upper():
        return CASE_PROFILE_WINDOWS_004
    if cid == CASE_003_UUID.lower() or cnum == CASE_003_NUMBER.upper():
        return CASE_PROFILE_LINUX_003

    items = evidence_items or []
    ftypes = {str(e.get("file_type") or e.get("detected_type") or "").upper() for e in items}
    fnames = {str(e.get("file_name") or "").lower() for e in items}

    # Any Windows artifact type strictly routes to Windows profile (never Linux!)
    if ftypes & _WINDOWS_FILE_TYPE_HINTS:
        return CASE_PROFILE_WINDOWS_004
    if any(
        fn.endswith((".lnk", ".dbx", ".reg", ".url")) or fn in ("ntuser.dat", "usrclass.dat", "index.dat", "interception")
        for fn in fnames
    ):
        return CASE_PROFILE_WINDOWS_004

    if cnum.startswith("CASE-2026-CYGNUS") or cnum.startswith("CASE-2026-SYNTH"):
        return CASE_PROFILE_SYNTHETIC

    if fnames & _LINUX_ARTIFACT_HINTS:
        return CASE_PROFILE_LINUX_003

    return CASE_PROFILE_GENERIC


class CaseAwareForensicDispatcher:
    """Routes artifact parsing cleanly across Linux and Windows parser managers."""

    @classmethod
    def supported_profiles(cls) -> List[str]:
        return sorted(SUPPORTED_CASE_PROFILES)

    @classmethod
    def dispatch_local_file(
        cls,
        file_path: str,
        *,
        case_profile: Optional[str] = None,
        case_id: Optional[str] = None,
        case_number: Optional[str] = None,
        evidence_id: Optional[str] = None,
        file_name: Optional[str] = None,
        source_path: Optional[str] = None,
        expected_sha256: Optional[str] = None,
        allowed_roots: Optional[List[str]] = None,
        is_duplicate_source: bool = False,
        is_independent_corroboration_source: bool = True,
    ) -> Dict[str, Any]:
        """Dispatches a local artifact strictly according to resolved case profile."""
        try:
            profile = resolve_case_profile(
                case_id=case_id,
                case_number=case_number,
                explicit_profile=case_profile,
            )
        except UnsupportedCaseProfileError as exc:
            return {
                "status": "UNSUPPORTED_CASE_PROFILE",
                "case_profile": case_profile,
                "records": [],
                "summary": {"total_records": 0},
                "warnings": [str(exc)],
            }

        if profile == CASE_PROFILE_WINDOWS_004:
            result = WindowsArtifactParserManager.parse_local_file(
                file_path,
                case_id=case_id,
                evidence_id=evidence_id,
                file_name=file_name,
                source_path=source_path,
                expected_sha256=expected_sha256,
                allowed_roots=allowed_roots,
                is_duplicate_source=is_duplicate_source,
                is_independent_corroboration_source=is_independent_corroboration_source,
            )
            result["case_profile"] = profile
            return result

        if profile == CASE_PROFILE_LINUX_003:
            # Preserve existing LinuxArtifactParserManager string-based interface untouched
            from app.services.evidence_service import EvidenceService

            text, meta = EvidenceService.read_text_artifact(
                {
                    "id": evidence_id,
                    "file_name": file_name,
                    "file_path": file_path,
                    "hash_sha256": expected_sha256,
                }
            )
            if text is None:
                return {
                    "status": meta.get("status", "READ_ERROR"),
                    "case_profile": profile,
                    "records": [],
                    "summary": {"total_records": 0},
                    "warnings": [f"Linux artifact read failed: {meta.get('status')}."],
                }
            parsed = LinuxArtifactParserManager.parse_artifact(
                content=text,
                evidence_id=evidence_id,
                file_name=file_name or "",
                source_path=source_path,
            )
            return {
                "status": "PARSED" if parsed else "UNSUPPORTED",
                "case_profile": profile,
                "artifact_type": LinuxArtifactParserManager.detect_artifact_type(
                    filename=file_name or "",
                    source_path=source_path,
                    content_sample=text[:2048],
                ) or "UNKNOWN_LINUX",
                "records": parsed,
                "summary": {"total_records": len(parsed)},
                "warnings": [] if parsed else ["No Linux parser matched this artifact."],
            }

        # Do NOT silently fall back to Linux parsing for unknown/generic profiles
        return {
            "status": "UNSUPPORTED_FOR_PROFILE",
            "case_profile": profile,
            "records": [],
            "summary": {"total_records": 0},
            "warnings": [f"No specialized local file dispatcher registered for profile '{profile}'."],
        }
