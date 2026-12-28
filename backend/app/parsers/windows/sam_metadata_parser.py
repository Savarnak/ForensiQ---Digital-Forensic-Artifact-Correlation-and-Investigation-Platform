"""
SAM Hive Safe Account Metadata Extractor (Phase 8D, Milestone 2C.2).

STRICT ALLOW-LIST SECURITY DESIGN:
- Reads ONLY non-secret metadata from Windows SAM registry hives:
  * Account subkey RID (hex folder name under SAM\\Domains\\Account\\Users)
  * Account username from the 'V' value descriptor entry #1 ONLY (offset 0x0C, length 0x10)
  * Account full name & comment descriptor strings ONLY (entries #2 & #3)
  * Domain SID prefix from SAM\\Domains\\Account 'V' (if safely present)
  * Non-secret key last-write timestamp
- HARD BLOCK: NEVER reads, parses, decodes, stores, or returns LM/NTLM password hashes
  or any credential/secret/entropy fields (V value entries beyond metadata strings,
  F binary account control/history secrets, etc.).
- Does NOT equate registered owner, account holder, and physical operator.
"""
from __future__ import annotations

import struct
from typing import Any, Dict, List, Optional

from app.parsers.windows import filetime_to_timestamp_info
from app.parsers.windows.system_registry_intel import _HiveReader

# Explicitly allow-listed V-value string descriptor offsets inside SAM\Domains\Account\Users\<RID>\V
# Each descriptor is 12 bytes: (rel_offset, length, attributes) relative to end of descriptor header (0xCC)
_SAM_V_DESCRIPTOR_HEADER_SIZE = 0xCC
_ALLOWED_V_FIELDS = {
    "account_name": 0x0C,   # Entry 1: Username (UTF-16LE)
    "full_name": 0x18,      # Entry 2: Full name (UTF-16LE)
    "comment": 0x24,        # Entry 3: User comment (UTF-16LE)
}


def _read_allowlisted_v_string(v_bytes: bytes, desc_offset: int) -> Optional[str]:
    if not isinstance(v_bytes, (bytes, bytearray)):
        return None
    if desc_offset + 8 > len(v_bytes):
        return None
    rel_off, length = struct.unpack_from("<II", v_bytes, desc_offset)
    if length == 0 or length > 512:
        return None
    abs_start = _SAM_V_DESCRIPTOR_HEADER_SIZE + rel_off
    abs_end = abs_start + length
    if abs_start < _SAM_V_DESCRIPTOR_HEADER_SIZE or abs_end > len(v_bytes):
        return None
    return v_bytes[abs_start:abs_end].decode("utf-16-le", errors="replace").rstrip("\x00").strip() or None


def _extract_safe_f_activity(f_bytes: Any) -> Dict[str, Any]:
    """
    Extracts strictly allow-listed non-secret account activity metadata from
    the Windows NT/XP 80-byte SAM 'F' structure:
      - offset 0x08 (8 bytes, uint64): last logon FILETIME (UTC)
      - offset 0x42 (2 bytes, uint16): logon count
    NEVER reads hashes, encrypted secrets, or password fields.
    """
    if not isinstance(f_bytes, (bytes, bytearray)) or len(f_bytes) < 0x44:
        return {"last_logon_utc": None, "logon_count": None, "f_struct_validated": False}
    last_logon_ft = struct.unpack_from("<Q", f_bytes, 0x08)[0]
    logon_count = struct.unpack_from("<H", f_bytes, 0x42)[0]
    last_logon_ts = filetime_to_timestamp_info(last_logon_ft, "SAM_F_LAST_LOGON_FILETIME") if last_logon_ft else {}
    return {
        "last_logon_utc": last_logon_ts.get("timestamp_utc"),
        "logon_count": logon_count,
        "f_struct_validated": len(f_bytes) == 80,
    }


def _extract_domain_sid_safe(acct_v_bytes: Any) -> Optional[str]:
    """
    Safely locates the S-1-5-21-... machine account domain SID inside
    SAM\\Domains\\Account\\V (last 24 bytes of Account V on XP/NT).
    Never reads or returns cryptographic keys or secrets.
    """
    if not isinstance(acct_v_bytes, (bytes, bytearray)) or len(acct_v_bytes) < 24:
        return None
    tail = acct_v_bytes[-24:]
    rev, sub_cnt = tail[0], tail[1]
    auth = int.from_bytes(tail[2:8], "big")
    if rev == 1 and sub_cnt == 4 and auth == 5:
        subs = [str(struct.unpack_from("<I", tail, 8 + i * 4)[0]) for i in range(4)]
        return f"S-1-5-{'-'.join(subs)}"
    return None


def extract_sam_safe_account_metadata(raw_bytes: bytes) -> Dict[str, Any]:
    """
    Extracts strictly allow-listed non-secret local account metadata from a SAM hive.
    Guaranteed never to return LM/NTLM password hashes or credential material.
    """
    reader = _HiveReader(raw_bytes)
    if not reader.valid:
        return {"valid": False, "error": "Invalid or truncated SAM regf hive."}

    acct_off = reader.find_key("SAM\\Domains\\Account")
    domain_sid: Optional[str] = None
    if acct_off is not None:
        acct_vals = reader.read_values(acct_off, redact_sensitive=True)
        domain_sid = _extract_domain_sid_safe(acct_vals.get("V"))

    users_off = reader.find_key("SAM\\Domains\\Account\\Users")
    if users_off is None:
        return {
            "valid": True,
            "hive_role": "SAM",
            "version": reader.version,
            "is_dirty": reader.is_dirty,
            "domain_sid": domain_sid,
            "accounts": [],
            "error": "SAM\\Domains\\Account\\Users key not found.",
        }

    accounts: List[Dict[str, Any]] = []
    for sub_name, sub_off in reader.list_subkeys(users_off):
        if sub_name.lower() == "names":
            continue
        # Only valid hex RID subkeys (e.g., 000001F4, 000003EB)
        try:
            rid = int(sub_name, 16)
        except ValueError:
            continue

        kinfo = reader.key_info(sub_off)
        kts = filetime_to_timestamp_info(kinfo["filetime"], "REGISTRY_KEY_LAST_WRITE") if kinfo else {}

        # Read raw V value ONLY to extract the 3 allow-listed descriptive strings
        vals = reader.read_values(sub_off, redact_sensitive=True)
        v_raw = vals.get("V")
        f_raw = vals.get("F")
        account_name = _read_allowlisted_v_string(v_raw, _ALLOWED_V_FIELDS["account_name"]) if v_raw else None
        full_name = _read_allowlisted_v_string(v_raw, _ALLOWED_V_FIELDS["full_name"]) if v_raw else None
        comment = _read_allowlisted_v_string(v_raw, _ALLOWED_V_FIELDS["comment"]) if v_raw else None
        f_meta = _extract_safe_f_activity(f_raw)

        # Explicitly drop raw V/F bytes immediately — NEVER expose or serialize them!
        account_sid = f"{domain_sid}-{rid}" if domain_sid else None
        accounts.append({
            "rid": rid,
            "rid_hex": f"0x{rid:08X}",
            "account_name": account_name,
            "full_name": full_name,
            "comment": comment,
            "account_sid": account_sid,
            "last_logon_utc": f_meta["last_logon_utc"],
            "logon_count": f_meta["logon_count"],
            "f_struct_validated": f_meta["f_struct_validated"],
            "key_last_write_utc": kts.get("timestamp_utc"),
            "is_builtin_rid": rid < 1000,
            "password_hashes_extracted": False,
            "credential_material_excluded": True,
        })

    accounts.sort(key=lambda a: a["rid"])
    return {
        "valid": True,
        "hive_role": "SAM",
        "version": reader.version,
        "is_dirty": reader.is_dirty,
        "domain_sid": domain_sid,
        "accounts_count": len(accounts),
        "accounts": accounts,
        "security_policy": (
            "ALLOW-LIST ONLY: account names, RIDs, derivable SIDs, full names, comments, "
            "and key last-write metadata. Password hashes and authentication secrets are NEVER extracted."
        ),
        "attribution_warning": (
            "Do NOT equate the registered Windows owner, local account holder, "
            "and actual physical computer operator without independent corroborating evidence."
        ),
    }
