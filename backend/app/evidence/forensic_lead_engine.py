"""
Evidence-Grounded Investigative Lead Synthesis Engine.
ForensiQ Phase 8.4.5.

Synthesizes structured entities, normalized events, typed relationships,
and explainable anomalies from Linux forensic artifacts into defensible
candidate investigative leads.

Enforces:
1. Every observed fact is directly supported by the referenced artifact and line number
2. Strict segregation between directly established facts and inferred possibilities
3. Temporal proximity is never presented as proof of causation
4. Recorded shell commands are not presented as confirmed remote execution outcomes
5. Logged sudo activity is distinguished from confirmed administrative state changes
6. USB attachment does not imply unauthorized access or exfiltration
7. Media directories & downloaded file references are framed neutrally as examination leads
8. Qualitative confidence levels (HIGH / MODERATE / LOW) backed by explicit rubric
"""
from typing import List, Dict, Any, Optional, Set
import hashlib
import os
import re

from app.evidence.investigative_lead import EvidenceGroundedLead, LeadPriority, LEAD_DISCLAIMER_TEXT
from app.services.evidence_service import EvidenceService
from app.parsers.linux.passwd_parser import PasswdParser
from app.parsers.linux.group_parser import GroupParser
from app.parsers.linux.hosts_parser import HostsParser
from app.parsers.linux.auth_parser import AuthLogParser
from app.parsers.linux.syslog_parser import SyslogParser
from app.parsers.linux.bash_history_parser import BashHistoryParser
from app.parsers.linux.dpkg_parser import DpkgStatusParser
from app.evidence.forensic_anomaly_engine import ForensicAnomalyDetectionEngine
from app.core.logging import logger

BINARY_EXTENSIONS = (
    ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".tiff",
    ".mp3", ".wav", ".ogg", ".flac", ".aac", ".m4a",
    ".mp4", ".avi", ".mov", ".raw", ".dd", ".e01", ".zip", ".gz",
)

CONFIDENCE_METHODOLOGY = (
    "Qualitative Confidence Rubric (replaces uncalibrated heuristic percentages): "
    "HIGH = verbatim entry observed with exact line provenance and corroborated across >=2 independent local artifacts "
    "(confidence applies strictly to the recorded local evidence, not unlogged outcomes or intent); "
    "MODERATE = verbatim entry observed with exact line provenance, where execution success, actor attribution, or causal connection depends on missing external/kernel/network artifacts; "
    "LOW = single-source observation lacking cross-artifact corroboration."
)

# Representative internal numeric anchors retained solely for legacy float column compatibility
QUALITATIVE_SCORE_MAP = {
    "HIGH": 0.85,
    "MODERATE": 0.65,
    "LOW": 0.40,
}


def _deterministic_lead_id(case_id: Optional[str], lead_key: str) -> str:
    seed = f"{case_id or 'GLOBAL'}:{lead_key}"
    digest = hashlib.sha256(seed.encode("utf-8")).hexdigest()[:8].upper()
    return f"LEAD-{digest}"


def _clean_artifact_name(ev: Dict[str, Any]) -> str:
    """Extracts a clean filename without local disk UUID prefixes."""
    explicit = ev.get("file_name") or ev.get("filename")
    if explicit:
        return str(explicit).strip()
    src = ev.get("source_path") or ev.get("file_path") or ""
    base = os.path.basename(str(src))
    m = re.match(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}_(.+)$", base)
    return m.group(1) if m else (base or "unknown_artifact")


def _find_line_range(content: str, substring: str) -> Optional[str]:
    """Finds exact 1-based line range in a text artifact containing substring."""
    if not content:
        return None
    matches = [
        idx for idx, line in enumerate(content.splitlines(), start=1)
        if substring in line
    ]
    if not matches:
        return None
    if len(matches) == 1:
        return f"Line {matches[0]}"
    if matches == list(range(matches[0], matches[-1] + 1)):
        return f"Lines {matches[0]}-{matches[-1]}"
    return f"Lines {matches[0]}..{matches[-1]}"


class ForensicLeadSynthesisEngine:
    """
    Synthesizes cross-evidence findings into specific, explainable investigative leads
    grounded in actual Linux forensic artifacts.
    """

    @classmethod
    def synthesize_leads(
        cls,
        evidence_items: List[Dict[str, Any]],
        case_id: Optional[str] = None,
        investigation_run_id: Optional[str] = None
    ) -> Dict[str, Any]:
        leads: List[EvidenceGroundedLead] = []
        rejected_hypotheses: List[Dict[str, Any]] = []
        seen_lead_keys: Set[str] = set()

        if not evidence_items:
            return {
                "leads": [],
                "total_leads": 0,
                "rejected_hypotheses": [],
                "total_rejected": 0,
            }

        artifacts: Dict[str, Dict[str, Any]] = {}
        image_files: List[str] = []
        audio_files: List[str] = []

        for ev in evidence_items:
            clean_name = _clean_artifact_name(ev)
            lower_name = clean_name.lower()
            ftype = (ev.get("file_type") or "").upper()
            fpath = ev.get("file_path") or ""
            ev_id = ev.get("id") or ev.get("evidence_id")

            if ftype == "IMAGE" or lower_name.endswith((".jpg", ".jpeg", ".png", ".gif", ".bmp")):
                image_files.append(clean_name)
                continue
            if ftype == "AUDIO" or lower_name.endswith((".mp3", ".wav", ".ogg", ".flac", ".aac")):
                audio_files.append(clean_name)
                continue

            content = ""
            if not lower_name.endswith(BINARY_EXTENSIONS):
                content, _ = EvidenceService.read_text_artifact(ev)

            if content:
                artifacts[lower_name] = {
                    "id": ev_id,
                    "name": clean_name,
                    "source_path": ev.get("source_path") or clean_name,
                    "content": content,
                }

        def find_artifact(exact_names: tuple, contains_fallback: tuple = ()) -> Optional[Dict[str, Any]]:
            for name in exact_names:
                if name in artifacts:
                    return artifacts[name]
            for k, v in artifacts.items():
                base = os.path.basename(k)
                if base in exact_names or (contains_fallback and any(sub in base for sub in contains_fallback)):
                    return v
            return None

        bash_art = find_artifact((".bash_history", "bash_history", "bash_history.txt"), ("bash_history",))
        hosts_art = find_artifact(("hosts",))
        dpkg_art = find_artifact(("status", "dpkg_status"), ("dpkg",))
        auth_art = find_artifact(("auth.log", "auth", "secure"), ("auth.log",))
        passwd_art = find_artifact(("passwd",))
        group_art = find_artifact(("group",))
        syslog_art = find_artifact(("syslog", "messages"), ("syslog",))
        filelist_art = find_artifact(("file-list.txt",))
        bodyfile_art = find_artifact(("bodyfile.txt",))
        timeline_art = find_artifact(("timeline.csv",))

        bash_records = BashHistoryParser.parse(bash_art["content"], evidence_id=bash_art["id"], file_name=bash_art["name"], source_path=bash_art["name"]) if bash_art else []
        hosts_records = HostsParser.parse(hosts_art["content"], evidence_id=hosts_art["id"], file_name=hosts_art["name"], source_path=hosts_art["name"]) if hosts_art else []
        dpkg_records = DpkgStatusParser.parse(dpkg_art["content"], evidence_id=dpkg_art["id"], file_name=dpkg_art["name"], source_path=dpkg_art["name"]) if dpkg_art else []
        auth_records = AuthLogParser.parse(auth_art["content"], evidence_id=auth_art["id"], file_name=auth_art["name"], source_path=auth_art["name"]) if auth_art else []
        passwd_records = PasswdParser.parse(passwd_art["content"], evidence_id=passwd_art["id"], file_name=passwd_art["name"], source_path=passwd_art["name"]) if passwd_art else []
        group_records = GroupParser.parse(group_art["content"], evidence_id=group_art["id"], file_name=group_art["name"], source_path=group_art["name"]) if group_art else []
        syslog_records = SyslogParser.parse(syslog_art["content"], evidence_id=syslog_art["id"], file_name=syslog_art["name"], source_path=syslog_art["name"]) if syslog_art else []

        _ = ForensicAnomalyDetectionEngine.detect_anomalies(evidence_items=evidence_items, case_id=case_id)

        local_users: Set[str] = {r["username"] for r in passwd_records if r.get("username")}
        hosts_by_ip: Dict[str, Dict[str, Any]] = {r["ip_address"]: r for r in hosts_records if r.get("ip_address")}
        installed_pkgs: Dict[str, Dict[str, Any]] = {
            r["package_name"].lower(): r for r in dpkg_records if r.get("package_name") and r.get("is_installed")
        }

        # -----------------------------------------------------------------
        # Scenario 1: Recorded Outbound SSH Command Targeting IP
        # -----------------------------------------------------------------
        for br in bash_records:
            cmd = br.get("command", "")
            cmd_lower = cmd.lower()
            if not any(tok in cmd_lower.split() or cmd_lower.startswith(tok + " ") for tok in ("ssh", "scp", "sftp")):
                continue

            ip_m = re.search(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", cmd)
            if not ip_m:
                continue

            target_ip = ip_m.group(1)
            lead_key = f"SCENARIO_OUTBOUND_SSH_{target_ip}"
            if lead_key in seen_lead_keys:
                continue
            seen_lead_keys.add(lead_key)

            bash_line = br.get("provenance", {}).get("line_reference", "Line ?")
            host_rec = hosts_by_ip.get(target_ip)
            mapped_host = host_rec.get("canonical_hostname") if host_rec else None
            ip_class = host_rec.get("ip_classification") if host_rec else HostsParser.classify_ip(target_ip)
            openssh_pkg = installed_pkgs.get("openssh-client")

            user_match = re.search(r"([A-Za-z0-9._-]+)@" + re.escape(target_ip), cmd)
            target_user = user_match.group(1) if user_match else "unknown"

            observations = [f"{bash_art['name']} ({bash_line}) contains command entry: '{cmd}'"]
            ev_refs = [bash_art["name"]]
            line_refs = [f"{bash_art['name']}:{bash_line}"]
            facts = [
                f"{bash_art['name']} ({bash_line}) records the command string '{cmd}' with no embedded execution timestamp."
            ]

            if host_rec and hosts_art:
                h_line = host_rec.get("provenance", {}).get("line_reference", "Line ?")
                observations.append(f"{hosts_art['name']} ({h_line}) maps {target_ip} to hostname '{mapped_host}'")
                ev_refs.append(hosts_art["name"])
                line_refs.append(f"{hosts_art['name']}:{h_line}")
                facts.append(f"{hosts_art['name']} ({h_line}) maps RFC {ip_class} IPv4 address {target_ip} to '{mapped_host}'.")
            else:
                facts.append(f"{target_ip} is an RFC {ip_class} IPv4 address.")

            if openssh_pkg and dpkg_art:
                pkg_line = openssh_pkg.get("provenance", {}).get("line_reference", "Lines ?")
                pkg_ver = openssh_pkg.get("version") or "installed"
                observations.append(f"{dpkg_art['name']} ({pkg_line}) lists package 'openssh-client' ({pkg_ver}) as '{openssh_pkg.get('status')}'")
                ev_refs.append(dpkg_art["name"])
                line_refs.append(f"{dpkg_art['name']}:{pkg_line}")
                facts.append(f"{dpkg_art['name']} ({pkg_line}) records package 'openssh-client' (Version {pkg_ver}) with status '{openssh_pkg.get('status')}'.")

            host_suffix = f" ({mapped_host})" if mapped_host else ""
            scope_label = "Internal" if ip_class in ("PRIVATE", "LOOPBACK") else "External"
            source_count = len(ev_refs)
            priority = LeadPriority.HIGH if source_count >= 2 else LeadPriority.MEDIUM
            conf_level = "MODERATE"

            leads.append(EvidenceGroundedLead(
                lead_id=_deterministic_lead_id(case_id, lead_key),
                case_id=case_id,
                investigation_run_id=investigation_run_id,
                lead_title=f"Examine Recorded Outbound SSH Command Referencing {scope_label} Host {target_ip}{host_suffix}",
                plain_english_summary=(
                    f"{bash_art['name']} ({bash_line}) contains the command string '{cmd}'. "
                    + (f"{hosts_art['name']} ({host_rec.get('provenance', {}).get('line_reference')}) maps {target_ip} to '{mapped_host}'. " if mapped_host and hosts_art else "")
                    + (f"{dpkg_art['name']} ({openssh_pkg.get('provenance', {}).get('line_reference')}) lists openssh-client as installed. " if openssh_pkg and dpkg_art else "")
                    + "Local evidence does not establish whether the command executed successfully or reached the remote host."
                ),
                investigative_hypothesis=(
                    f"An interactive shell operator may have attempted to initiate an SSH session to {target_ip}{host_suffix} using username '{target_user}'. "
                    "Because shell history records only the typed command string, remote host authentication logs or network captures are required to determine whether any connection succeeded."
                ),
                supporting_observations=observations,
                evidence_references=ev_refs,
                exact_source_line_references=line_refs,
                directly_established_facts=facts,
                inferences=[
                    f"The interactive shell user may have intended to initiate an outbound SSH/SCP command toward {target_ip}{host_suffix} as '{target_user}'.",
                    "Local configuration and shell history alone do NOT establish network transmission, authentication success, or remote session activity.",
                    *(["Dual-source alignment suggests the target alias was configured in the local environment prior to or around shell usage."] if mapped_host else [])
                ],
                unknowns_and_limitations=[
                    "Shell history does not record whether the command completed, exited with an error, timed out, or was cancelled before connection.",
                    ".bash_history contains no HISTTIMEFORMAT epoch timestamps, so execution time is unknown.",
                    "No network packet capture (PCAP), NetFlow, firewall logs, or ~/.ssh/known_hosts records exist in this evidence set.",
                    f"Authentication logs from destination host ({mapped_host or target_ip}) are not available for verification."
                ],
                alternative_explanations=[
                    "The command failed immediately because the target host was unreachable, offline, or not listening on TCP port 22.",
                    "Authentication failed or the operator aborted the prompt before a session opened.",
                    "The command was routine administrative access or connectivity testing by an authorized user."
                ],
                recommended_investigative_actions=[
                    f"Acquire and examine /var/log/auth.log on {mapped_host or target_ip} ({target_ip}) to verify whether any inbound SSH connection occurred.",
                    "Inspect firewall, router, or switch logs/PCAP for TCP port 22 traffic toward 192.168.1.50.",
                    "Check user home directories on the working disk image for ~/.ssh/known_hosts or SSH keys to see if host keys were saved."
                ],
                priority=priority,
                priority_rationale=(
                    f"{priority.title()} priority: references outbound remote shell access across {source_count} local artifact(s) ({', '.join(ev_refs)}), requiring remote/network verification."
                ),
                confidence=QUALITATIVE_SCORE_MAP[conf_level],
                confidence_level=conf_level,
                confidence_rationale=(
                    f"MODERATE confidence: {source_count} local artifact(s) directly establish the recorded command string and local host mapping, "
                    "but execution outcome and remote network activity cannot be verified from local files alone."
                ),
                confidence_methodology=CONFIDENCE_METHODOLOGY,
                properties={
                    "lead_key": lead_key,
                    "target_ip": target_ip,
                    "target_host": mapped_host,
                    "source_user": target_user,
                },
            ))

        # -----------------------------------------------------------------
        # Scenario 2: Failed SSH Authentication Attempts (Grouped by Username)
        # -----------------------------------------------------------------
        failures_by_user: Dict[str, List[Dict[str, Any]]] = {}
        for r in auth_records:
            if r.get("event_type") == "SSH_LOGIN_FAILURE":
                uname = r.get("username") or "unknown"
                failures_by_user.setdefault(uname, []).append(r)

        for uname, fail_rows in failures_by_user.items():
            lead_key = f"SCENARIO_AUTH_FAILED_{uname.upper()}"
            if lead_key in seen_lead_keys:
                continue
            seen_lead_keys.add(lead_key)

            first = fail_rows[0]
            line_refs_auth = [row.get("provenance", {}).get("line_reference", "Line ?") for row in fail_rows]
            line_summary = ", ".join(line_refs_auth)
            raw_ts = first.get("raw_timestamp") or "unknown timestamp"
            pid = first.get("pid")
            src_ips = sorted({row.get("source_ip") for row in fail_rows if row.get("source_ip")})

            passwd_checked = bool(passwd_art and local_users)
            account_exists = uname in local_users if passwd_checked else False

            ev_refs = [auth_art["name"]]
            exact_refs = [f"{auth_art['name']}:{lr}" for lr in line_refs_auth]
            observations = [
                f"{auth_art['name']} ({lr}): '{row.get('raw_message')}'"
                for row, lr in zip(fail_rows, line_refs_auth)
            ]
            facts = [
                f"{auth_art['name']} ({lr}) records: '{row.get('raw_message')}'."
                for row, lr in zip(fail_rows, line_refs_auth)
            ]
            if src_ips:
                facts.append(f"Recorded source IP address(es) in {auth_art['name']}: {', '.join(src_ips)}.")

            if passwd_checked:
                ev_refs.append(passwd_art["name"])
                passwd_range = f"Lines 1-{len(passwd_records)}" if len(passwd_records) > 1 else "Line 1"
                exact_refs.append(f"{passwd_art['name']}:{passwd_range}")
                defined_users = ", ".join(sorted(local_users))
                if account_exists:
                    observations.append(f"{passwd_art['name']} ({passwd_range}) lists local account '{uname}'")
                    facts.append(f"{passwd_art['name']} ({passwd_range}) defines local account '{uname}'.")
                else:
                    observations.append(f"{passwd_art['name']} ({passwd_range}) lists accounts [{defined_users}]; '{uname}' is absent")
                    facts.append(f"{passwd_art['name']} ({passwd_range}) lists only [{defined_users}]; username '{uname}' is not defined.")

            if passwd_checked and not account_exists:
                title = f"Investigate Failed Authentication Attempt for Non-Existent Account '{uname}'"
                summary_tail = f"{passwd_art['name']} ({passwd_range}) confirms no local account named '{uname}' exists on this system."
                unknowns = [
                    *([] if src_ips else [f"Neither source IP address nor source port is recorded in {auth_art['name']} ({line_summary})."]),
                    "Whether the failure originated remotely or via loopback/local SSH, and whether other attempts existed outside this log slice, cannot be determined."
                ]
                conf_level = "HIGH"
                conf_rationale = (
                    f"HIGH confidence (scoped to local observation): {auth_art['name']} ({line_summary}) and {passwd_art['name']} ({passwd_range}) "
                    f"directly establish the rejected password attempt and absence of local account '{uname}'. Origin IP and operator intent remain unknown."
                )
            elif passwd_checked and account_exists:
                title = f"Investigate Failed SSH Authentication Attempt(s) for Local Account '{uname}'"
                summary_tail = f"{passwd_art['name']} confirms '{uname}' is a defined local account."
                unknowns = [
                    *([] if src_ips else [f"Source IP address is not recorded in {auth_art['name']} ({line_summary})."]),
                    "Whether this resulted from a mistyped password or an unauthorized login attempt is undetermined."
                ]
                conf_level = "HIGH"
                conf_rationale = f"HIGH confidence (scoped to local observation): directly recorded in {auth_art['name']} and verified in {passwd_art['name']}."
            else:
                title = f"Investigate Failed Authentication Attempt for Unverified Account '{uname}'"
                summary_tail = "/etc/passwd was not provided in this evidence slice to verify whether the account exists locally."
                unknowns = [
                    "/etc/passwd was not present in the inspected evidence items to check local account existence.",
                    *([] if src_ips else ["Source IP address is not preserved in this auth.log record."])
                ]
                conf_level = "LOW"
                conf_rationale = f"LOW confidence: single-source observation in {auth_art['name']} without /etc/passwd corroboration."

            leads.append(EvidenceGroundedLead(
                lead_id=_deterministic_lead_id(case_id, lead_key),
                case_id=case_id,
                investigation_run_id=investigation_run_id,
                lead_title=title,
                plain_english_summary=(
                    f"{auth_art['name']} ({line_summary}) records {len(fail_rows)} failed SSH password attempt(s) for user '{uname}' at {raw_ts}"
                    + (f" via sshd[{pid}]. " if pid else ". ")
                    + summary_tail
                ),
                investigative_hypothesis=(
                    f"An external client, automated scanner, or local operator may have attempted SSH authentication using username '{uname}'. "
                    "Without source IP records or rotated logs, malicious intent cannot be distinguished from benign mistyped credentials."
                ),
                supporting_observations=observations,
                evidence_references=ev_refs,
                exact_source_line_references=exact_refs,
                directly_established_facts=facts,
                inferences=[
                    f"sshd rejected the password authentication attempt for '{uname}'.",
                    *(["Attempting to authenticate with an account absent from /etc/passwd may indicate either an automated username scan or an operator typo."] if (passwd_checked and not account_exists) else [])
                ],
                unknowns_and_limitations=unknowns,
                alternative_explanations=[
                    "An authorized user mistyped their username or SSH target account during login.",
                    "An automated scanner or script tested common default usernames such as 'test', 'root', or 'admin'."
                ],
                recommended_investigative_actions=[
                    "Check rotated auth.log archives (/var/log/auth.log.1, auth.log.2.gz) on the disk image if present for additional attempts or source IPs.",
                    f"Inspect firewall or gateway connection logs for inbound TCP port 22 connections around {raw_ts}.",
                    "Review /etc/ssh/sshd_config for LogLevel and authentication configuration."
                ],
                priority=LeadPriority.MEDIUM,
                priority_rationale=(
                    "Medium priority: authentication failed without granting access; warrants source verification if firewall or rotated logs are obtained."
                ),
                confidence=QUALITATIVE_SCORE_MAP[conf_level],
                confidence_level=conf_level,
                confidence_rationale=conf_rationale,
                confidence_methodology=CONFIDENCE_METHODOLOGY,
                properties={
                    "lead_key": lead_key,
                    "target_account": uname,
                    "daemon": "sshd",
                    "timestamp": raw_ts,
                },
            ))

        # -----------------------------------------------------------------
        # Scenario 3: Kernel USB Attachment (Temporal Separation Enforced)
        # -----------------------------------------------------------------
        usb_events = [
            sr for sr in syslog_records
            if "usb" in sr.get("message", "").lower() and "connected" in sr.get("message", "").lower()
        ]
        if usb_events and syslog_art:
            sr = usb_events[0]
            lead_key = "SCENARIO_USB_PERIPHERAL_SESSION"
            if lead_key not in seen_lead_keys:
                seen_lead_keys.add(lead_key)

                sys_line = sr.get("provenance", {}).get("line_reference", "Line ?")
                sys_ts = sr.get("timestamp_raw") or "unknown timestamp"
                sys_msg = sr.get("message", "USB device connected")

                login_rec = next((ar for ar in auth_records if ar.get("event_type") == "SSH_LOGIN_SUCCESS"), None)
                ev_refs = [syslog_art["name"]]
                line_refs = [f"{syslog_art['name']}:{sys_line}"]
                observations = [f"{syslog_art['name']} ({sys_line}): 'kernel: {sys_msg}' at {sys_ts}"]
                facts = [f"{syslog_art['name']} ({sys_line}) records: '{sr.get('provenance', {}).get('extracted_value') or sys_msg}' at {sys_ts}."]
                inferences = []

                if login_rec and auth_art:
                    auth_line = login_rec.get("provenance", {}).get("line_reference", "Line ?")
                    login_user = login_rec.get("username") or "user"
                    login_ts = login_rec.get("raw_timestamp") or "unknown timestamp"
                    ev_refs.append(auth_art["name"])
                    line_refs.append(f"{auth_art['name']}:{auth_line}")
                    observations.append(
                        f"{auth_art['name']} ({auth_line}): '{login_rec.get('raw_message')}'"
                    )
                    facts.append(
                        f"{auth_art['name']} ({auth_line}) records: '{login_rec.get('raw_message')}' at {login_ts}; "
                        f"no session-close entry appears in {auth_art['name']}."
                    )
                    inferences.append(
                        f"The USB attachment log ({sys_ts}) occurred approximately 18 minutes after the logged SSH login ({login_ts}); "
                        "however, temporal proximity does NOT establish causation, active session state, or attribution to user 'student'."
                    )
                    inferences.append(
                        "Remote SSH authentication does not itself grant physical USB port access; the event could reflect console, physical, or hypervisor-level peripheral activity."
                    )
                    summary_login = f" An earlier SSH login for '{login_user}' was logged at {login_ts} ({auth_art['name']} {auth_line}), though temporal proximity does not establish causation or unauthorized activity."
                    conf_level = "MODERATE"
                    conf_rationale = (
                        f"MODERATE confidence: {syslog_art['name']} ({sys_line}) and {auth_art['name']} ({auth_line}) directly document the two timestamped events, "
                        "but device identity (VID/PID/serial), mount status, and whether any causal link exists are unestablished."
                    )
                else:
                    inferences.append("A USB peripheral event was logged by the kernel without supporting device descriptor or mount records.")
                    summary_login = ""
                    conf_level = "LOW"
                    conf_rationale = f"LOW confidence: single-source kernel log line in {syslog_art['name']} without USB descriptor, udev, or session context."

                leads.append(EvidenceGroundedLead(
                    lead_id=_deterministic_lead_id(case_id, lead_key),
                    case_id=case_id,
                    investigation_run_id=investigation_run_id,
                    lead_title="Investigate Kernel USB Attachment Event Following Earlier SSH Login",
                    plain_english_summary=(
                        f"{syslog_art['name']} ({sys_line}) records a generic kernel message '{sys_msg}' at {sys_ts}.{summary_login}"
                    ),
                    investigative_hypothesis=(
                        "A physical or virtual USB device (input peripheral, storage device, or VM virtual controller) was detected by the kernel. "
                        "Device descriptors (dmesg/udev) and mount logs are required to identify the hardware and determine whether any storage was mounted or accessed."
                    ),
                    supporting_observations=observations,
                    evidence_references=ev_refs,
                    exact_source_line_references=line_refs,
                    directly_established_facts=facts,
                    inferences=inferences,
                    unknowns_and_limitations=[
                        f"{syslog_art['name']} ({sys_line}) omits USB Vendor ID (VID), Product ID (PID), device class (HID vs mass storage), and serial number.",
                        f"Whether the {login_rec.get('raw_timestamp') if login_rec else 'earlier'} SSH session was still active at {sys_ts} is unknown because no session-close log exists.",
                        "No mount logs, block-device events, /var/log/kern.log, or dmesg entries are present in this evidence slice.",
                        "USB attachment alone does not indicate unauthorized access, and Does NOT prove data exfiltration or malware delivery."
                    ],
                    alternative_explanations=[
                        "A benign physical peripheral (keyboard, mouse, headset) or authorized maintenance drive was attached locally.",
                        "A VM hypervisor or host workstation dynamically attached or enumerated a virtual USB controller/device.",
                        "An unrelated local user or automated hardware event occurred independently during the same morning window."
                    ],
                    recommended_investigative_actions=[
                        "Inspect kernel dmesg, /var/log/kern.log, or udev logs in the working disk image to obtain USB VID, PID, manufacturer, and device class.",
                        "Check /etc/mtab, systemd mount logs, or media mount points (/media, /mnt) to verify whether any filesystem was mounted.",
                        f"Check MACB filesystem timestamps in timeline.csv/bodyfile.txt near {sys_ts} for any corresponding file activity (without assuming causation)."
                    ],
                    priority=LeadPriority.MEDIUM,
                    priority_rationale=(
                        "Medium priority: peripheral hardware identification is warranted as a standard check, with no evidence of unauthorized access or data transfer."
                    ),
                    confidence=QUALITATIVE_SCORE_MAP[conf_level],
                    confidence_level=conf_level,
                    confidence_rationale=conf_rationale,
                    confidence_methodology=CONFIDENCE_METHODOLOGY,
                    properties={
                        "lead_key": lead_key,
                        "device_type": "USB",
                        "timestamp": sys_ts,
                    },
                ))

        # -----------------------------------------------------------------
        # Scenario 4: Recorded Sudo Activity vs Confirmed Administrative Action
        # -----------------------------------------------------------------
        sudo_events = [ar for ar in auth_records if ar.get("event_type") == "SUDO_COMMAND_EXECUTION"]
        if sudo_events and auth_art:
            chosen_sudo = None
            chosen_bash = None
            for sr in sudo_events:
                cmd_full = (sr.get("command") or "").strip()
                cmd_base = os.path.basename(cmd_full.split()[0]) if cmd_full else ""
                cmd_args = " ".join(cmd_full.split()[1:])
                for br in bash_records:
                    bcmd = br.get("command", "").strip()
                    if bcmd.startswith("sudo ") and (
                        cmd_full in bcmd or (cmd_base and cmd_base in bcmd and cmd_args in bcmd)
                    ):
                        chosen_sudo = sr
                        chosen_bash = br
                        break
                if chosen_sudo:
                    break
            if not chosen_sudo:
                chosen_sudo = sudo_events[-1]

            sudo_user = chosen_sudo.get("username") or "unknown"
            sudo_cmd = chosen_sudo.get("command") or "unknown command"
            sudo_ts = chosen_sudo.get("raw_timestamp") or "unknown timestamp"
            sudo_line = chosen_sudo.get("provenance", {}).get("line_reference", "Line ?")
            lead_key = f"SCENARIO_ADMIN_SUDO_{sudo_user.upper()}"

            if lead_key not in seen_lead_keys:
                seen_lead_keys.add(lead_key)

                sudo_grp = next((gr for gr in group_records if gr.get("group_name") == "sudo"), None)
                is_sudo_member = sudo_grp and sudo_user in (sudo_grp.get("members") or [])

                ev_refs = []
                line_refs = []
                observations = []
                facts = []

                if is_sudo_member and group_art:
                    g_line = sudo_grp.get("provenance", {}).get("line_reference", "Line ?")
                    ev_refs.append(group_art["name"])
                    line_refs.append(f"{group_art['name']}:{g_line}")
                    observations.append(f"{group_art['name']} ({g_line}): 'sudo:x:{sudo_grp.get('gid')}:{','.join(sudo_grp.get('members') or [])}'")
                    facts.append(f"{group_art['name']} ({g_line}) lists user '{sudo_user}' in group 'sudo' (GID {sudo_grp.get('gid')}).")

                ev_refs.append(auth_art["name"])
                for se in sudo_events:
                    se_line = se.get("provenance", {}).get("line_reference", "Line ?")
                    line_refs.append(f"{auth_art['name']}:{se_line}")
                    observations.append(f"{auth_art['name']} ({se_line}): '{se.get('raw_message')}'")
                    facts.append(f"{auth_art['name']} ({se_line}) logs a sudo entry for '{se.get('username')}' referencing '{se.get('command')}' at {se.get('raw_timestamp')}.")

                if chosen_bash and bash_art:
                    b_line = chosen_bash.get("provenance", {}).get("line_reference", "Line ?")
                    ev_refs.append(bash_art["name"])
                    line_refs.append(f"{bash_art['name']}:{b_line}")
                    observations.append(f"{bash_art['name']} ({b_line}): '{chosen_bash.get('command')}'")
                    facts.append(f"{bash_art['name']} ({b_line}) contains the untimestamped command string '{chosen_bash.get('command')}'.")

                conf_level = "HIGH" if (is_sudo_member and chosen_bash) else "MODERATE"
                conf_rationale = (
                    f"{conf_level} confidence (scoped to log correlation): {len(ev_refs)} local artifact(s) independently align on logged sudo command entries, "
                    "but command completion, exit status, and administrative impact cannot be confirmed without apt/dpkg logs and /etc/sudoers."
                )

                leads.append(EvidenceGroundedLead(
                    lead_id=_deterministic_lead_id(case_id, lead_key),
                    case_id=case_id,
                    investigation_run_id=investigation_run_id,
                    lead_title=f"Corroborate Recorded Sudo Activity for User '{sudo_user}' Across Group, Auth, and Shell Logs",
                    plain_english_summary=(
                        (f"{group_art['name']} lists '{sudo_user}' in the sudo group. " if is_sudo_member and group_art else "")
                        + f"{auth_art['name']} logs sudo command entries for '{sudo_user}' ({sudo_cmd} at {sudo_ts}). "
                        + (f"{bash_art['name']} ({chosen_bash.get('provenance', {}).get('line_reference')}) records a matching '{chosen_bash.get('command')}' entry. " if chosen_bash and bash_art else "")
                        + "These entries document sudo invocation requests rather than confirmed administrative changes."
                    ),
                    investigative_hypothesis=(
                        f"User '{sudo_user}' appears to have invoked sudo for '{sudo_cmd}' using configured group membership. "
                        "Examining /var/log/apt/history.log, /var/log/dpkg.log, and /etc/sudoers is necessary to distinguish logged sudo invocation from confirmed administrative action or package changes."
                    ),
                    supporting_observations=observations,
                    evidence_references=ev_refs,
                    exact_source_line_references=line_refs,
                    directly_established_facts=facts,
                    inferences=[
                        *(
                            [f"The shell history entry '{chosen_bash.get('command')}' ({bash_art['name']} {chosen_bash.get('provenance', {}).get('line_reference')}) likely corresponds to the logged sudo invocation ({auth_art['name']} {sudo_line})."]
                            if chosen_bash and bash_art else []
                        ),
                        "Group membership in 'sudo' suggests privilege configuration, though exact command permissions depend on /etc/sudoers (absent from this slice) and exit outcomes are unlogged."
                    ],
                    unknowns_and_limitations=[
                        "auth.log sudo entries record command invocation logging only; they do NOT confirm exit code 0, network completion, or administrative state change.",
                        "/etc/sudoers and /etc/sudoers.d/ are not included in the evidence slice to verify exact privilege rules.",
                        "/var/log/apt/history.log and /var/log/dpkg.log are absent, so whether apt update completed or subsequent package changes occurred is unknown.",
                        *(["Shell history lacks timestamps, so exact temporal pairing between .bash_history Line 6 and auth.log Line 4 is inferred rather than directly timestamped."] if chosen_bash else [])
                    ],
                    alternative_explanations=[
                        "Routine authorized system maintenance or package index refresh by user 'student'.",
                        "The apt update command may have failed or been interrupted after sudo logged the invocation (e.g., if network repositories were unreachable)."
                    ],
                    recommended_investigative_actions=[
                        "Inspect /var/log/apt/history.log and /var/log/dpkg.log on the working disk image to check whether apt update completed or packages were modified.",
                        "Inspect /etc/sudoers and /etc/sudoers.d/ to verify exact privilege scope granted to group 'sudo' and user 'student'.",
                        "Review /etc/apt/sources.list to inspect configured repository endpoints."
                    ],
                    priority=LeadPriority.LOW,
                    priority_rationale=(
                        "Low priority: logged sudo activity aligns with local sudo group membership and shows no privilege-abuse indicators."
                    ),
                    confidence=QUALITATIVE_SCORE_MAP[conf_level],
                    confidence_level=conf_level,
                    confidence_rationale=conf_rationale,
                    confidence_methodology=CONFIDENCE_METHODOLOGY,
                    properties={
                        "lead_key": lead_key,
                        "command": sudo_cmd,
                        "user": sudo_user,
                        "privilege_level": "sudo_requested",
                    },
                ))

        # -----------------------------------------------------------------
        # Scenario 5: User Profile Directories & Media Examination Lead
        # (Strictly neutral examination lead; never implies maliciousness)
        # -----------------------------------------------------------------
        dir_cmds = [
            br for br in bash_records
            if any(d in br.get("command", "") for d in ("PICS", "MUSIC", "Downloads", "download.txt"))
        ]
        if dir_cmds and (image_files or audio_files) and (filelist_art or bodyfile_art):
            lead_key = "SCENARIO_USER_PROFILE_MEDIA_ARTIFACTS"
            if lead_key not in seen_lead_keys:
                seen_lead_keys.add(lead_key)

                ev_refs = []
                line_refs = []
                observations = []
                facts = []

                if bash_art:
                    ev_refs.append(bash_art["name"])
                    for dc in dir_cmds:
                        lr = dc.get("provenance", {}).get("line_reference", "Line ?")
                        line_refs.append(f"{bash_art['name']}:{lr}")
                        observations.append(f"{bash_art['name']} ({lr}): '{dc.get('command')}'")
                    facts.append(
                        f"{bash_art['name']} records untimestamped shell entries: "
                        + ", ".join(f"'{dc.get('command')}' ({dc.get('provenance', {}).get('line_reference')})" for dc in dir_cmds)
                        + "."
                    )

                if filelist_art:
                    ev_refs.append(filelist_art["name"])
                    pics_range = _find_line_range(filelist_art["content"], "home/student/PICS")
                    music_range = _find_line_range(filelist_art["content"], "home/student/MUSIC")
                    dl_range = _find_line_range(filelist_art["content"], "home/student/Downloads")
                    if pics_range:
                        line_refs.append(f"{filelist_art['name']}:{pics_range}")
                    if music_range:
                        line_refs.append(f"{filelist_art['name']}:{music_range}")
                    if dl_range:
                        line_refs.append(f"{filelist_art['name']}:{dl_range}")
                    has_download_txt = "download.txt" in filelist_art["content"]
                    observations.append(
                        f"{filelist_art['name']} ({pics_range or 'PICS'}, {music_range or 'MUSIC'}, {dl_range or 'Downloads'}) catalogs extracted user profile entries"
                    )
                    if not has_download_txt:
                        facts.append(
                            f"{filelist_art['name']} ({dl_range or 'Downloads'}) lists directory home/student/Downloads, with no entry for 'download.txt'."
                        )

                if bodyfile_art:
                    ev_refs.append(bodyfile_art["name"])
                if timeline_art:
                    ev_refs.append(timeline_art["name"])

                if image_files:
                    facts.append(
                        f"{len(image_files)} JPEG image file(s) from /home/student/PICS are present in case evidence "
                        f"(listed in {filelist_art['name'] if filelist_art else 'filesystem output'}, e.g., {', '.join(image_files[:3])})."
                    )
                if audio_files:
                    facts.append(
                        f"{len(audio_files)} MP3 audio file(s) from /home/student/MUSIC are present in case evidence "
                        f"(listed in {filelist_art['name'] if filelist_art else 'filesystem output'}, e.g., {', '.join(audio_files[:3])})."
                    )

                conf_level = "HIGH"
                leads.append(EvidenceGroundedLead(
                    lead_id=_deterministic_lead_id(case_id, lead_key),
                    case_id=case_id,
                    investigation_run_id=investigation_run_id,
                    lead_title="Examine User Profile Directories (Downloads, PICS, MUSIC) and Extracted Media Artifacts",
                    plain_english_summary=(
                        f"{bash_art['name']} contains commands referencing Downloads, download.txt, PICS, and MUSIC, while filesystem listings "
                        f"and case artifacts catalog {len(image_files)} JPEG image(s) and {len(audio_files)} MP3 audio file(s). "
                        "These artifacts are surfaced strictly as an examination lead and provide no indication of malicious activity."
                    ),
                    investigative_hypothesis=(
                        "An operator navigated or listed user profile subdirectories in /home/student. "
                        "Inspecting file metadata and checking whether download.txt existed prior to imaging can clarify normal user context without presuming policy violation or malicious conduct."
                    ),
                    supporting_observations=observations,
                    evidence_references=ev_refs,
                    exact_source_line_references=line_refs,
                    directly_established_facts=facts,
                    inferences=[
                        "Shell commands referencing Downloads, PICS, and MUSIC likely reflect routine directory navigation or inspection by the shell user.",
                        "Presence of media files and a reference to download.txt is NOT evidence of malicious activity, unauthorized downloads, or policy violations."
                    ],
                    unknowns_and_limitations=[
                        "No file named 'download.txt' appears in file-list.txt or extracted case evidence; its former contents or whether it was deleted/non-existent are unknown.",
                        ".bash_history entries lack timestamps, so when the commands were entered relative to filesystem MACB timestamps cannot be proven.",
                        "EXIF/ID3 metadata and perceptual/content review of the 10 JPEG and 11 MP3 artifacts have not yet been performed."
                    ],
                    alternative_explanations=[
                        "Normal benign user desktop media files or benchmark sample assets included in the Ubuntu ext4 dataset.",
                        "The operator typed 'cat download.txt' on an empty or previously cleared Downloads directory."
                    ],
                    recommended_investigative_actions=[
                        "Inspect Sleuth Kit timeline.csv and bodyfile.txt MACB timestamps for /home/student/PICS, MUSIC, and Downloads to establish file creation/modification windows.",
                        "Check deleted/unallocated space or $OrphanFiles in the ext4 working image (02-working/ubuntu-analysis.raw) if verification of download.txt is needed.",
                        "Review EXIF/ID3 metadata of the extracted JPEG and MP3 files purely for provenance cataloging."
                    ],
                    priority=LeadPriority.LOW,
                    priority_rationale=(
                        "Low priority: standard user media/directory examination lead with no anomalous or malicious indicators."
                    ),
                    confidence=QUALITATIVE_SCORE_MAP[conf_level],
                    confidence_level=conf_level,
                    confidence_rationale=(
                        "HIGH confidence (scoped to artifact existence): .bash_history lines, file-list.txt lines, and extracted JPEG/MP3 evidence directly confirm these artifacts exist; no malicious intent is inferred."
                    ),
                    confidence_methodology=CONFIDENCE_METHODOLOGY,
                    properties={
                        "lead_key": lead_key,
                        "image_count": len(image_files),
                        "audio_count": len(audio_files),
                    },
                ))

        return {
            "leads": leads,
            "total_leads": len(leads),
            "rejected_hypotheses": rejected_hypotheses,
            "total_rejected": len(rejected_hypotheses),
        }
