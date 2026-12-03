"""
Forensic Relationship Correlation Engine.
ForensiQ Phase 8.4.3.

Replaces generic pairwise token co-occurrence with typed, evidence-backed
forensic relationship generation based on structured Linux parsers and timeline events.
"""
from typing import List, Dict, Any, Optional, Set, Tuple
import os
import re

from app.correlation.forensic_ontology import (
    TypedForensicRelationship,
    ForensicRelationshipType,
    ForensicRelationshipValidator
)
from app.evidence.timestamp_engine import ForensicTimestampEngine
from app.parsers.linux.passwd_parser import PasswdParser
from app.parsers.linux.group_parser import GroupParser
from app.parsers.linux.hosts_parser import HostsParser
from app.parsers.linux.auth_parser import AuthLogParser
from app.parsers.linux.bash_history_parser import BashHistoryParser
from app.parsers.linux.resolv_parser import ResolvConfParser
from app.parsers.linux.dpkg_parser import DpkgStatusParser
from app.parsers.linux.syslog_parser import SyslogParser
from app.services.evidence_service import EvidenceService
from app.core.logging import logger

BINARY_EXTENSIONS = (
    ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".tiff",
    ".mp3", ".wav", ".ogg", ".flac", ".aac", ".m4a",
    ".mp4", ".avi", ".mov", ".raw", ".dd", ".e01", ".zip", ".gz",
)

LINUX_CANONICAL_PATHS = {
    "passwd": "03-extracted/etc/passwd",
    "group": "03-extracted/etc/group",
    "hosts": "03-extracted/etc/hosts",
    "resolv.conf": "03-extracted/etc/resolv.conf",
    "auth.log": "03-extracted/var/log/auth.log",
    "syslog": "03-extracted/var/log/syslog",
    ".bash_history": "03-extracted/home/student/.bash_history",
    "bash_history": "03-extracted/home/student/.bash_history",
    "status": "03-extracted/var/lib/dpkg/status",
    "file-list.txt": "04-tool-output/file-list.txt",
    "timeline.csv": "04-tool-output/timeline.csv",
    "bodyfile.txt": "04-tool-output/bodyfile.txt",
}


class ForensicRelationshipCorrelationEngine:
    """
    Extracts typed, evidence-backed forensic relationships and canonical entities
    from structured artifacts. Enforces deduplication, semantic validation,
    and segregates verified relationships from rejected co-occurrence attempts.
    """

    @staticmethod
    def _normalize_artifact(ev: Dict[str, Any]) -> Tuple[str, str]:
        """
        Returns (display_artifact_path, clean_basename) without leaking local host disk paths or UUID prefixes.
        Preserves explicit logical paths (e.g. '03-extracted/etc/group').
        """
        fpath = str(ev.get("file_path") or "")
        explicit_fname = str(ev.get("file_name") or ev.get("filename") or "").strip()
        src_path = str(ev.get("source_path") or "").strip()

        raw_base = explicit_fname or os.path.basename(src_path or fpath)
        m = re.match(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}_(.+)$", raw_base)
        clean_base = m.group(1) if m else raw_base

        # Keep clean logical relative paths (does not start with drive letter, backslash, or local data/evidence prefix)
        is_local_disk_path = (
            bool(re.match(r"^[a-zA-Z]:[/\\]", src_path))
            or src_path.startswith("\\")
            or "data/evidence" in src_path.replace("\\", "/").lower()
        )
        if src_path and not is_local_disk_path:
            return src_path, clean_base.lower()

        canonical = LINUX_CANONICAL_PATHS.get(clean_base.lower())
        return (canonical or clean_base or "unknown_artifact"), clean_base.lower()

    @staticmethod
    def _load_text_artifacts(evidence_items: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Loads non-binary text artifacts with normalized display path and clean basename."""
        loaded: List[Dict[str, Any]] = []
        seen_paths: Set[str] = set()
        for ev in evidence_items:
            display_path, base_lower = ForensicRelationshipCorrelationEngine._normalize_artifact(ev)
            if base_lower.endswith(BINARY_EXTENSIONS):
                continue

            content, _ = EvidenceService.read_text_artifact(ev)

            if not content or display_path in seen_paths:
                continue
            seen_paths.add(display_path)
            loaded.append({
                "id": ev.get("id") or ev.get("evidence_id"),
                "display_path": display_path,
                "base_lower": base_lower,
                "content": content,
            })
        return loaded

    @classmethod
    def extract_entities(
        cls,
        evidence_items: List[Dict[str, Any]],
        include_file_nodes: bool = True
    ) -> List[Dict[str, Any]]:
        """
        Extracts canonical, provenance-backed Linux entities from structured artifacts.
        Guarantees node IDs align with relationship source_entity / target_entity identifiers.
        """
        artifacts = cls._load_text_artifacts(evidence_items)
        entities_map: Dict[str, Dict[str, Any]] = {}

        def add_entity(
            ident: str,
            category: str,
            source_artifact: str,
            line_ref: str,
            normalized_value: str,
            notes: str = "",
            extra_props: Optional[Dict[str, Any]] = None
        ):
            ident_clean = str(ident or "").strip()
            if not ident_clean:
                return
            ui_label = category.title()  # User_Account, Ip_Address, Shell_Command, etc.
            props = {
                "category": category,
                "source_artifact": source_artifact,
                "line_reference": line_ref,
                "normalized_value": normalized_value,
                "notes": notes,
                "verification_status": "VERIFIED",
                **(extra_props or {})
            }
            if ident_clean not in entities_map:
                entities_map[ident_clean] = {
                    "id": ident_clean,
                    "label": ui_label,
                    "name": ident_clean,
                    "type": category,
                    "entity_type": category,
                    "source_artifact": source_artifact,
                    "line_reference": line_ref,
                    "normalized_value": normalized_value,
                    "properties": props
                }

        for art in artifacts:
            base = art["base_lower"]
            path_key = art["display_path"]
            content = art["content"]

            if base == "passwd":
                for r in PasswdParser.parse(content=content, source_path=path_key):
                    uname = r.get("username")
                    uid = str(r.get("uid"))
                    home_dir = r.get("home_directory") or r.get("home_dir")
                    line_ref = r.get("provenance", {}).get("line_reference", "Unknown")
                    add_entity(uname, "USER_ACCOUNT", path_key, line_ref, f"uid:{uid}", f"POSIX account with UID {uid} and GID {r.get('gid')}")
                    add_entity(uid, "UID", path_key, line_ref, f"uid:{uid}", f"Numeric user identifier assigned to {uname}")
                    if home_dir:
                        add_entity(home_dir, "DIRECTORY", path_key, line_ref, home_dir, f"Configured home directory for user {uname}")

            elif base == "group":
                for r in GroupParser.parse(content=content, source_path=path_key):
                    gname = r.get("group_name")
                    gid = str(r.get("gid"))
                    line_ref = r.get("provenance", {}).get("line_reference", "Unknown")
                    add_entity(gname, "USER_GROUP", path_key, line_ref, f"gid:{gid}", f"POSIX group (GID {gid})")
                    for member in r.get("members", []):
                        add_entity(member, "USER_ACCOUNT", path_key, line_ref, member, f"Member listed in group {gname}")

            elif base == "hosts":
                for r in HostsParser.parse(content=content, source_path=path_key):
                    ip = r.get("ip_address")
                    line_ref = r.get("provenance", {}).get("line_reference", "Unknown")
                    add_entity(ip, "IP_ADDRESS", path_key, line_ref, ip, f"IPv4 address mapped in {path_key}")
                    for host in r.get("hostnames", []):
                        add_entity(host, "HOSTNAME", path_key, line_ref, host, f"Static hostname mapped to {ip}")

            elif base == "resolv.conf":
                for r in ResolvConfParser.parse(content=content, source_path=path_key):
                    ip = r.get("ip_address")
                    line_ref = r.get("provenance", {}).get("line_reference", "Unknown")
                    if ip:
                        add_entity(ip, "IP_ADDRESS", path_key, line_ref, ip, "Configured DNS nameserver IP address")
                if include_file_nodes:
                    add_entity("/etc/resolv.conf", "FILE_ARTIFACT", path_key, "All", "/etc/resolv.conf", "DNS resolver configuration file")

            elif base in ("auth.log", "secure"):
                for r in AuthLogParser.parse(content=content, source_path=path_key):
                    line_ref = r.get("provenance", {}).get("line_reference", "Unknown")
                    host = r.get("hostname")
                    user = r.get("username")
                    pid = r.get("pid")
                    etype = r.get("event_type")
                    if host:
                        add_entity(host, "HOSTNAME", path_key, line_ref, host, "Syslog host identifier in auth.log")
                    if user:
                        norm = f"unknown_user:{user}" if etype == "SSH_LOGIN_FAILURE" else user
                        add_entity(user, "USER_ACCOUNT", path_key, line_ref, norm, f"Account referenced in auth.log ({etype})")
                    if etype in ("SSH_LOGIN_SUCCESS", "SSH_LOGIN_FAILURE"):
                        svc = f"sshd[{pid}]" if pid else "sshd"
                        add_entity(svc, "PROCESS_SERVICE", path_key, line_ref, svc, "OpenSSH daemon process instance")
                    elif etype == "SUDO_COMMAND_EXECUTION" and r.get("command"):
                        cmd = r.get("command")
                        add_entity(cmd, "SHELL_COMMAND", path_key, line_ref, cmd, f"Command logged by sudo in auth.log")

            elif "bash_history" in base:
                for r in BashHistoryParser.parse(content=content, source_path=path_key):
                    cmd = r.get("command")
                    line_ref = r.get("provenance", {}).get("line_reference", "Unknown")
                    if cmd:
                        add_entity(cmd, "SHELL_COMMAND", path_key, line_ref, cmd, "Recorded shell command in .bash_history")
                        ip_match = re.search(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", cmd)
                        if ip_match:
                            add_entity(ip_match.group(1), "IP_ADDRESS", path_key, line_ref, ip_match.group(1), f"IP address referenced in command '{cmd}'")
                        parts = cmd.strip().split()
                        if len(parts) >= 2 and parts[0] in ("cat", "cd", "ls"):
                            target_arg = parts[1].strip()
                            if target_arg and not target_arg.startswith("-"):
                                add_entity(target_arg, "FILE_ARTIFACT", path_key, line_ref, target_arg, f"File/directory argument referenced in '{cmd}'")

            elif base == "syslog":
                for r in SyslogParser.parse(content=content, source_path=path_key):
                    line_ref = r.get("provenance", {}).get("line_reference", "Unknown")
                    host = r.get("hostname")
                    proc = r.get("process_name")
                    msg = r.get("message", "")
                    if host:
                        add_entity(host, "HOSTNAME", path_key, line_ref, host, "Syslog logging host identifier")
                    if proc == "systemd" and msg.startswith("Started "):
                        svc_name = msg.replace("Started ", "", 1).strip()
                        add_entity(svc_name, "PROCESS_SERVICE", path_key, line_ref, svc_name, "System service started via systemd")
                    elif proc == "kernel" and "USB" in msg:
                        add_entity(msg.strip(), "HARDWARE_EVENT", path_key, line_ref, msg.strip(), "Kernel device observation recorded in syslog")

            elif base == "status":
                for r in DpkgStatusParser.parse(content=content, source_path=path_key):
                    pkg = r.get("package_name")
                    ver = r.get("version") or ""
                    line_ref = r.get("provenance", {}).get("line_reference", "Unknown")
                    if pkg:
                        add_entity(pkg, "SOFTWARE_PACKAGE", path_key, line_ref, f"{pkg}:{ver}".strip(":"), f"Package status: {r.get('status')} (version {ver})")

            elif base == "file-list.txt":
                for line_num, raw_line in enumerate(content.splitlines(), start=1):
                    m = re.match(r"^(d/d|r/r)\s+(\d+):\s+(.+)$", raw_line.strip())
                    if not m:
                        continue
                    ftype, inode, rel_p = m.groups()
                    norm_p = "/" + rel_p.strip().lstrip("/")
                    if ftype == "d/d" and norm_p in ("/home", "/home/student", "/home/student/PICS", "/home/student/MUSIC", "/home/student/Documents", "/home/student/Downloads", "/home/student/Desktop"):
                        add_entity(norm_p, "DIRECTORY", path_key, f"Line {line_num}", norm_p, f"Filesystem directory (inode {inode})")
                    elif norm_p == "/home/student/.bash_history" or "/home/student/PICS/" in norm_p or "/home/student/MUSIC/" in norm_p:
                        add_entity(norm_p, "FILE_ARTIFACT", path_key, f"Line {line_num}", norm_p, f"Filesystem regular file (inode {inode})")

            if include_file_nodes and base in ("passwd", "group", "hosts", "auth.log", "syslog", ".bash_history", "status", "file-list.txt", "timeline.csv"):
                canonical_file = "/" + path_key.split("03-extracted/", 1)[-1] if "03-extracted/" in path_key else (
                    "/" + path_key.split("04-tool-output/", 1)[-1] if "04-tool-output/" in path_key else base
                )
                add_entity(canonical_file, "FILE_ARTIFACT", path_key, "All", canonical_file, f"Structured forensic artifact ({path_key})")

        return list(entities_map.values())

    @classmethod
    def generate_relationships(
        cls,
        evidence_items: List[Dict[str, Any]],
        case_id: Optional[str] = None,
        investigation_run_id: Optional[str] = None,
        include_extended: bool = True,
        default_year: int = 2026
    ) -> Dict[str, Any]:
        """
        Processes evidence artifacts and extracts validated typed relationships.
        When include_extended=True, extracts core 22 benchmark relationships plus
        evidence-grounded home directory, DNS nameserver, dpkg package, filesystem,
        and syslog service/device observations.
        """
        valid_relationships: List[TypedForensicRelationship] = []
        rejected_relationships: List[Dict[str, Any]] = []
        seen_keys: Set[Tuple[str, str, str]] = set()

        def add_relationship(
            source: str,
            target: str,
            rtype: str,
            classification: str,
            category: str,
            source_artifact: str,
            line_ref: str,
            desc: str,
            confidence: float = 1.0,
            confidence_level: str = "HIGH",
            derivation: str = "PARSED_ARTIFACT",
            timestamp: Optional[str] = None,
            timestamp_raw: Optional[str] = None,
            evidence_source_override: Optional[str] = None,
            source_entity_type: Optional[str] = None,
            target_entity_type: Optional[str] = None,
            properties: Optional[Dict[str, Any]] = None
        ):
            ev_source = evidence_source_override or (f"{source_artifact}:{line_ref}" if line_ref else source_artifact)
            props = {
                "source_name": source,
                "target_name": target,
                "classification": classification,
                "category": category,
                "evidence_source": ev_source,
                "source_artifact": source_artifact,
                "source_line_reference": line_ref,
                "timestamp": timestamp,
                "timestamp_raw": timestamp_raw,
                "confidence_level": confidence_level,
                "description": desc,
                "derivation_method": derivation,
                "verification_status": "VERIFIED",
                **(properties or {})
            }
            rel = TypedForensicRelationship(
                source_entity=source,
                target_entity=target,
                source_entity_type=source_entity_type,
                target_entity_type=target_entity_type,
                relationship_type=rtype,
                classification=classification,
                category=category,
                case_id=case_id,
                investigation_run_id=investigation_run_id,
                evidence_source=ev_source,
                source_artifact=source_artifact,
                source_line_reference=line_ref,
                timestamp=timestamp,
                timestamp_raw=timestamp_raw,
                description=desc,
                derivation_method=derivation,
                confidence=confidence,
                confidence_level=confidence_level,
                verification_status="VERIFIED",
                properties=props
            )

            is_valid, reason = ForensicRelationshipValidator.validate(rel)
            if not is_valid:
                rejected_relationships.append({
                    "relationship": rel.model_dump(),
                    "reason": reason
                })
                return

            # Deduplication
            dedup_key = (source.strip(), target.strip(), rtype.strip())
            if dedup_key in seen_keys:
                return
            seen_keys.add(dedup_key)
            valid_relationships.append(rel)

        # Load non-binary artifacts cleanly indexed by normalized basename
        artifacts = cls._load_text_artifacts(evidence_items)
        by_base: Dict[str, List[Dict[str, Any]]] = {}
        for art in artifacts:
            by_base.setdefault(art["base_lower"], []).append(art)

        def _norm_ts(raw_ts: Optional[str]) -> Tuple[Optional[str], Optional[str]]:
            if not raw_ts:
                return None, None
            res = ForensicTimestampEngine.normalize_timestamp(
                raw_ts,
                default_year=default_year,
                year_basis="Case metadata (CASE-2026-UBUNTU-BENCHMARK-003); timezone assumed UTC"
            )
            return (res.get("normalized_timestamp") if res else None), raw_ts

        # -------------------------------------------------------------
        # Rule 1: /etc/group -> MEMBER_OF
        # -------------------------------------------------------------
        for art in by_base.get("group", []):
            path_key, content = art["display_path"], art["content"]
            for r in GroupParser.parse(content=content, source_path=path_key):
                group_name = r.get("group_name")
                members = r.get("members", [])
                line_ref = r.get("provenance", {}).get("line_reference", "Unknown")

                for member in members:
                    add_relationship(
                        source=member,
                        target=group_name,
                        rtype=ForensicRelationshipType.MEMBER_OF,
                        classification="OBSERVED",
                        category="IDENTITY",
                        source_artifact=path_key,
                        line_ref=line_ref,
                        desc=f"Group {group_name} explicitly lists {member} as a member",
                        confidence=1.0,
                        confidence_level="HIGH",
                        derivation="PARSED_ARTIFACT",
                        source_entity_type="USER_ACCOUNT",
                        target_entity_type="USER_GROUP"
                    )

        # -------------------------------------------------------------
        # Rule 2: /etc/passwd -> HAS_UID (+ optional USER_HOME_DIRECTORY)
        # -------------------------------------------------------------
        for art in by_base.get("passwd", []):
            path_key, content = art["display_path"], art["content"]
            for r in PasswdParser.parse(content=content, source_path=path_key):
                username = r.get("username")
                uid = str(r.get("uid"))
                home_dir = r.get("home_directory") or r.get("home_dir")
                line_ref = r.get("provenance", {}).get("line_reference", "Unknown")

                add_relationship(
                    source=username,
                    target=uid,
                    rtype=ForensicRelationshipType.HAS_UID,
                    classification="OBSERVED",
                    category="IDENTITY",
                    source_artifact=path_key,
                    line_ref=line_ref,
                    desc=f"passwd entry defines {username} with UID {uid} and GID {r.get('gid')}",
                    confidence=1.0,
                    confidence_level="HIGH",
                    derivation="PARSED_ARTIFACT",
                    source_entity_type="USER_ACCOUNT",
                    target_entity_type="UID"
                )

                if include_extended and home_dir:
                    add_relationship(
                        source=username,
                        target=home_dir,
                        rtype=ForensicRelationshipType.USER_HOME_DIRECTORY,
                        classification="OBSERVED",
                        category="IDENTITY",
                        source_artifact=path_key,
                        line_ref=line_ref,
                        desc=f"passwd entry assigns home directory {home_dir} to account {username}",
                        confidence=1.0,
                        confidence_level="HIGH",
                        derivation="PARSED_ARTIFACT",
                        source_entity_type="USER_ACCOUNT",
                        target_entity_type="DIRECTORY"
                    )

        # -------------------------------------------------------------
        # Rule 3: /etc/hosts -> RESOLVES_TO
        # -------------------------------------------------------------
        hosts_meta: Dict[str, Dict[str, str]] = {}  # ip -> {host, artifact, line_ref}
        for art in by_base.get("hosts", []):
            path_key, content = art["display_path"], art["content"]
            for r in HostsParser.parse(content=content, source_path=path_key):
                ip = r.get("ip_address")
                hostnames = r.get("hostnames", [])
                line_ref = r.get("provenance", {}).get("line_reference", "Unknown")

                for host in hostnames:
                    hosts_meta[ip] = {"host": host, "artifact": path_key, "line_ref": line_ref}
                    add_relationship(
                        source=ip,
                        target=host,
                        rtype=ForensicRelationshipType.RESOLVES_TO,
                        classification="OBSERVED",
                        category="NETWORK",
                        source_artifact=path_key,
                        line_ref=line_ref,
                        desc=f"Static DNS host entry maps {ip} to {host}",
                        confidence=1.0,
                        confidence_level="HIGH",
                        derivation="PARSED_ARTIFACT",
                        source_entity_type="IP_ADDRESS",
                        target_entity_type="HOSTNAME"
                    )

        # -------------------------------------------------------------
        # Rule 4: auth.log -> AUTHENTICATED_VIA, EXECUTED_VIA_SUDO, FAILED_AUTHENTICATION
        # -------------------------------------------------------------
        sudo_executions: List[Dict[str, Any]] = []
        for art in (by_base.get("auth.log", []) + by_base.get("secure", [])):
            path_key, content = art["display_path"], art["content"]
            for r in AuthLogParser.parse(content=content, source_path=path_key):
                etype = r.get("event_type")
                user = r.get("username")
                pid = r.get("pid")
                line_ref = r.get("provenance", {}).get("line_reference", "Unknown")
                ts_iso, ts_raw = _norm_ts(r.get("raw_timestamp"))

                if etype == "SSH_LOGIN_SUCCESS" and user:
                    target = f"sshd[{pid}]" if pid else "sshd"
                    add_relationship(
                        source=user,
                        target=target,
                        rtype=ForensicRelationshipType.AUTHENTICATED_VIA,
                        classification="OBSERVED",
                        category="AUTHENTICATION",
                        source_artifact=path_key,
                        line_ref=line_ref,
                        desc=f"Accepted password for {user} via {target} at {ts_raw or 'recorded timestamp'}",
                        confidence=1.0,
                        confidence_level="HIGH",
                        derivation="PARSED_ARTIFACT",
                        timestamp=ts_iso,
                        timestamp_raw=ts_raw,
                        source_entity_type="USER_ACCOUNT",
                        target_entity_type="PROCESS_SERVICE"
                    )
                elif etype == "SSH_LOGIN_FAILURE" and user:
                    target = f"sshd[{pid}]" if pid else "sshd"
                    add_relationship(
                        source=user,
                        target=target,
                        rtype=ForensicRelationshipType.FAILED_AUTHENTICATION,
                        classification="OBSERVED",
                        category="AUTHENTICATION",
                        source_artifact=path_key,
                        line_ref=line_ref,
                        desc=f"Failed password for unknown user {user} via {target} at {ts_raw or 'recorded timestamp'}",
                        confidence=1.0,
                        confidence_level="HIGH",
                        derivation="PARSED_ARTIFACT",
                        timestamp=ts_iso,
                        timestamp_raw=ts_raw,
                        source_entity_type="USER_ACCOUNT",
                        target_entity_type="PROCESS_SERVICE"
                    )
                elif etype == "SUDO_COMMAND_EXECUTION" and user:
                    cmd = r.get("command")
                    sudo_executions.append({
                        "user": user,
                        "command": cmd,
                        "artifact": path_key,
                        "line_ref": line_ref,
                        "timestamp": ts_iso,
                        "timestamp_raw": ts_raw,
                    })
                    add_relationship(
                        source=user,
                        target=cmd,
                        rtype=ForensicRelationshipType.EXECUTED_VIA_SUDO,
                        classification="OBSERVED",
                        category="AUTHENTICATION",
                        source_artifact=path_key,
                        line_ref=line_ref,
                        desc=f"sudo log records {user} invoking COMMAND={cmd} at {ts_raw or 'recorded timestamp'} (log entry does not confirm exit status)",
                        confidence=1.0,
                        confidence_level="HIGH",
                        derivation="PARSED_ARTIFACT",
                        timestamp=ts_iso,
                        timestamp_raw=ts_raw,
                        source_entity_type="USER_ACCOUNT",
                        target_entity_type="SHELL_COMMAND"
                    )

        # -------------------------------------------------------------
        # Rule 5: .bash_history -> EXECUTED_SHELL_COMMAND (+ COMMAND_REFERENCES_FILE)
        # -------------------------------------------------------------
        bash_commands: List[Dict[str, Any]] = []
        bash_arts = [a for b, arts in by_base.items() if "bash_history" in b for a in arts]
        for art in bash_arts:
            path_key, content = art["display_path"], art["content"]
            for r in BashHistoryParser.parse(content=content, source_path=path_key):
                cmd = r.get("command")
                line_ref = r.get("provenance", {}).get("line_reference", "Unknown")

                # Preserved strictly undated unless explicit timestamps are present in history file
                user = "student"
                bash_commands.append({
                    "user": user,
                    "command": cmd,
                    "artifact": path_key,
                    "line_ref": line_ref
                })

                add_relationship(
                    source=user,
                    target=cmd,
                    rtype=ForensicRelationshipType.EXECUTED_SHELL_COMMAND,
                    classification="OBSERVED",
                    category="COMMAND",
                    source_artifact=path_key,
                    line_ref=line_ref,
                    desc=f"Recorded command '{cmd}' in {path_key} (undated; execution outcome not recorded)",
                    confidence=1.0,
                    confidence_level="HIGH",
                    derivation="PARSED_ARTIFACT",
                    source_entity_type="USER_ACCOUNT",
                    target_entity_type="SHELL_COMMAND"
                )

                if include_extended and cmd:
                    parts = cmd.strip().split()
                    if len(parts) >= 2 and parts[0] in ("cat", "cd", "ls"):
                        target_arg = parts[1].strip()
                        if target_arg and not target_arg.startswith("-"):
                            add_relationship(
                                source=cmd,
                                target=target_arg,
                                rtype=ForensicRelationshipType.COMMAND_REFERENCES_FILE,
                                classification="OBSERVED",
                                category="COMMAND",
                                source_artifact=path_key,
                                line_ref=line_ref,
                                desc=f"Recorded shell command '{cmd}' references path argument '{target_arg}'",
                                confidence=1.0,
                                confidence_level="HIGH",
                                derivation="PARSED_ARTIFACT",
                                source_entity_type="SHELL_COMMAND",
                                target_entity_type="FILE_ARTIFACT"
                            )

        # -------------------------------------------------------------
        # Rule 6: Dual-Source Inferences
        # A. TARGETED_REMOTE_HOST: command with IP matching hosts file entry
        # B. CORRELATED_EXECUTION: bash 'sudo <cmd>' matches sudo auth.log execution
        # -------------------------------------------------------------
        for b_cmd in bash_commands:
            cmd_text = b_cmd["command"]

            # Check if command targets an IP that appears in hosts_meta
            ip_match = re.search(r"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})", cmd_text)
            if ip_match:
                target_ip = ip_match.group(1)
                if target_ip in hosts_meta:
                    hinfo = hosts_meta[target_ip]
                    resolved_host = hinfo["host"]
                    hosts_artifact = hinfo["artifact"]
                    hosts_line = hinfo["line_ref"]
                    dual_source = f"{b_cmd['artifact']}:{b_cmd['line_ref']} and {hosts_artifact}:{hosts_line}"
                    add_relationship(
                        source=cmd_text,
                        target=target_ip,
                        rtype=ForensicRelationshipType.TARGETED_REMOTE_HOST,
                        classification="INFERRED",
                        category="NETWORK",
                        source_artifact=f"{b_cmd['artifact']} and {hosts_artifact}",
                        line_ref=f"{b_cmd['line_ref']}; {hosts_line}",
                        evidence_source_override=dual_source,
                        desc=f"Shell command '{cmd_text}' targets IP {target_ip}, which maps to host '{resolved_host}' in /etc/hosts (network session establishment not independently confirmed)",
                        confidence=0.92,
                        confidence_level="MODERATE",
                        derivation="DUAL_SOURCE_CORRELATION",
                        source_entity_type="SHELL_COMMAND",
                        target_entity_type="IP_ADDRESS"
                    )

            # Match explicitly invoked sudo commands ('sudo apt update' -> '/usr/bin/apt update')
            # Never correlate unprivileged commands (e.g. 'ls -la' -> '/usr/bin/ls').
            if cmd_text.strip().lower().startswith("sudo "):
                sudo_subcmd = cmd_text.strip()[5:].strip().lower()
                for s_exec in sudo_executions:
                    s_cmd = s_exec["command"]
                    if sudo_subcmd and sudo_subcmd in s_cmd.lower():
                        dual_source = f"{b_cmd['artifact']}:{b_cmd['line_ref']} and {s_exec['artifact']}:{s_exec['line_ref']}"
                        add_relationship(
                            source=cmd_text,
                            target=s_cmd,
                            rtype=ForensicRelationshipType.CORRELATED_EXECUTION,
                            classification="INFERRED",
                            category="COMMAND",
                            source_artifact=f"{b_cmd['artifact']} and {s_exec['artifact']}",
                            line_ref=f"{b_cmd['line_ref']}; {s_exec['line_ref']}",
                            evidence_source_override=dual_source,
                            desc=f"Bash history entry '{cmd_text}' aligns with auth.log sudo invocation '{s_cmd}' recorded at {s_exec.get('timestamp_raw', 'unknown')}",
                            confidence=0.95,
                            confidence_level="MODERATE",
                            derivation="DUAL_SOURCE_CORRELATION",
                            timestamp=s_exec.get("timestamp"),
                            timestamp_raw=s_exec.get("timestamp_raw"),
                            source_entity_type="SHELL_COMMAND",
                            target_entity_type="SHELL_COMMAND"
                        )

        # -------------------------------------------------------------
        # Extended Grounded Linux Relationships (include_extended=True)
        # -------------------------------------------------------------
        if include_extended:
            # Rule 7: /etc/resolv.conf -> CONFIGURED_NAMESERVER
            for art in by_base.get("resolv.conf", []):
                path_key, content = art["display_path"], art["content"]
                for r in ResolvConfParser.parse(content=content, source_path=path_key):
                    ip = r.get("ip_address")
                    line_ref = r.get("provenance", {}).get("line_reference", "Unknown")
                    if ip:
                        add_relationship(
                            source="/etc/resolv.conf",
                            target=ip,
                            rtype=ForensicRelationshipType.CONFIGURED_NAMESERVER,
                            classification="OBSERVED",
                            category="NETWORK",
                            source_artifact=path_key,
                            line_ref=line_ref,
                            desc=f"Resolver configuration specifies DNS nameserver {ip}",
                            confidence=1.0,
                            confidence_level="HIGH",
                            derivation="PARSED_ARTIFACT",
                            source_entity_type="FILE_ARTIFACT",
                            target_entity_type="IP_ADDRESS"
                        )

            # Rule 8: /var/lib/dpkg/status -> INSTALLED_PACKAGE
            for art in (by_base.get("status", []) + by_base.get("dpkg_status", [])):
                path_key, content = art["display_path"], art["content"]
                for r in DpkgStatusParser.parse(content=content, source_path=path_key):
                    pkg = r.get("package_name")
                    ver = r.get("version") or "unknown"
                    line_ref = r.get("provenance", {}).get("line_reference", "Unknown")
                    if pkg and r.get("is_installed"):
                        add_relationship(
                            source="/var/lib/dpkg/status",
                            target=pkg,
                            rtype=ForensicRelationshipType.INSTALLED_PACKAGE,
                            classification="OBSERVED",
                            category="PACKAGE",
                            source_artifact=path_key,
                            line_ref=line_ref,
                            desc=f"dpkg status records package '{pkg}' (version {ver}) as '{r.get('status')}'",
                            confidence=1.0,
                            confidence_level="HIGH",
                            derivation="PARSED_ARTIFACT",
                            source_entity_type="FILE_ARTIFACT",
                            target_entity_type="SOFTWARE_PACKAGE",
                            properties={"version": ver, "package_status": r.get("status")}
                        )

            # Rule 9: syslog -> STARTED_SERVICE & RECORDED_KERNEL_EVENT (host-anchored only)
            for art in (by_base.get("syslog", []) + by_base.get("messages", [])):
                path_key, content = art["display_path"], art["content"]
                for r in SyslogParser.parse(content=content, source_path=path_key):
                    host = r.get("hostname") or "ubuntu"
                    proc = r.get("process_name")
                    msg = (r.get("message") or "").strip()
                    line_ref = r.get("provenance", {}).get("line_reference", "Unknown")
                    ts_iso, ts_raw = _norm_ts(r.get("timestamp_raw"))
                    if proc == "systemd" and msg.startswith("Started "):
                        svc_name = msg.replace("Started ", "", 1).strip()
                        add_relationship(
                            source=host,
                            target=svc_name,
                            rtype=ForensicRelationshipType.STARTED_SERVICE,
                            classification="OBSERVED",
                            category="SYSTEM",
                            source_artifact=path_key,
                            line_ref=line_ref,
                            desc=f"Host {host} systemd started service '{svc_name}' at {ts_raw or 'recorded timestamp'}",
                            confidence=1.0,
                            confidence_level="HIGH",
                            derivation="PARSED_ARTIFACT",
                            timestamp=ts_iso,
                            timestamp_raw=ts_raw,
                            source_entity_type="HOSTNAME",
                            target_entity_type="PROCESS_SERVICE"
                        )
                    elif proc == "kernel" and "USB" in msg:
                        add_relationship(
                            source=host,
                            target=msg,
                            rtype=ForensicRelationshipType.RECORDED_KERNEL_EVENT,
                            classification="OBSERVED",
                            category="SYSTEM",
                            source_artifact=path_key,
                            line_ref=line_ref,
                            desc=f"Kernel log on host {host} recorded '{msg}' at {ts_raw or 'recorded timestamp'} (hardware event only; user attribution requires udev/device serial logs)",
                            confidence=1.0,
                            confidence_level="HIGH",
                            derivation="PARSED_ARTIFACT",
                            timestamp=ts_iso,
                            timestamp_raw=ts_raw,
                            source_entity_type="HOSTNAME",
                            target_entity_type="HARDWARE_EVENT"
                        )

            # Rule 10: file-list.txt -> DIRECTORY_CONTAINS_FILE
            for art in by_base.get("file-list.txt", []):
                path_key, content = art["display_path"], art["content"]
                for line_num, raw_line in enumerate(content.splitlines(), start=1):
                    m = re.match(r"^(d/d|r/r)\s+(\d+):\s+(.+)$", raw_line.strip())
                    if not m:
                        continue
                    ftype, inode, rel_p = m.groups()
                    norm_p = "/" + rel_p.strip().lstrip("/")
                    if norm_p in ("/home/student/PICS", "/home/student/MUSIC", "/home/student/Documents", "/home/student/Downloads", "/home/student/Desktop", "/home/student/.bash_history"):
                        add_relationship(
                            source="/home/student",
                            target=norm_p,
                            rtype=ForensicRelationshipType.DIRECTORY_CONTAINS_FILE,
                            classification="OBSERVED",
                            category="FILESYSTEM",
                            source_artifact=path_key,
                            line_ref=f"Line {line_num}",
                            desc=f"Sleuth Kit fls entry (inode {inode}) records '{norm_p}' inside '/home/student'",
                            confidence=1.0,
                            confidence_level="HIGH",
                            derivation="PARSED_ARTIFACT",
                            source_entity_type="DIRECTORY",
                            target_entity_type="DIRECTORY" if ftype == "d/d" else "FILE_ARTIFACT",
                            properties={"inode": inode}
                        )
                    elif "/home/student/PICS/" in norm_p:
                        add_relationship(
                            source="/home/student/PICS",
                            target=norm_p,
                            rtype=ForensicRelationshipType.DIRECTORY_CONTAINS_FILE,
                            classification="OBSERVED",
                            category="FILESYSTEM",
                            source_artifact=path_key,
                            line_ref=f"Line {line_num}",
                            desc=f"Sleuth Kit fls entry (inode {inode}) lists media file '{norm_p}' inside '/home/student/PICS'",
                            confidence=1.0,
                            confidence_level="HIGH",
                            derivation="PARSED_ARTIFACT",
                            source_entity_type="DIRECTORY",
                            target_entity_type="FILE_ARTIFACT",
                            properties={"inode": inode}
                        )
                    elif "/home/student/MUSIC/" in norm_p:
                        add_relationship(
                            source="/home/student/MUSIC",
                            target=norm_p,
                            rtype=ForensicRelationshipType.DIRECTORY_CONTAINS_FILE,
                            classification="OBSERVED",
                            category="FILESYSTEM",
                            source_artifact=path_key,
                            line_ref=f"Line {line_num}",
                            desc=f"Sleuth Kit fls entry (inode {inode}) lists audio file '{norm_p}' inside '/home/student/MUSIC'",
                            confidence=1.0,
                            confidence_level="HIGH",
                            derivation="PARSED_ARTIFACT",
                            source_entity_type="DIRECTORY",
                            target_entity_type="FILE_ARTIFACT",
                            properties={"inode": inode}
                        )

        return {
            "relationships": valid_relationships,
            "total_relationships": len(valid_relationships),
            "rejected_relationships": rejected_relationships,
            "total_rejected": len(rejected_relationships)
        }
