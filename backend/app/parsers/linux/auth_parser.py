import re
from typing import List, Dict, Any, Optional
from datetime import datetime, timezone
from app.parsers.linux import BaseLinuxParser

class AuthLogParser(BaseLinuxParser):
    """
    Parses Linux PAM / OpenSSH auth.log entries into structured security event records with exact provenance.
    Extracts successful logins, failed attempts, and sudo command invocations.
    Preserves actual event timestamps and parses process ID and source IP if present.
    """
    parser_name = "AuthLogParser"

    @classmethod
    def parse(
        cls,
        content: str,
        evidence_id: Optional[str] = None,
        file_name: str = "auth.log",
        source_path: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        records = []
        if not content or not content.strip():
            return records

        lines = content.strip().split("\n")
        for line_num, line in enumerate(lines, start=1):
            line_str = line.strip()
            if not line_str:
                continue

            # Standard syslog date: "Sep 11 09:12:01"
            date_match = re.match(r"^([A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+(.+)$", line_str)
            if not date_match:
                continue

            raw_timestamp = date_match.group(1)
            hostname = date_match.group(2)
            rest = date_match.group(3)

            event_type = "AUTH_EVENT"
            username = None
            pid = None
            source_ip = None
            command = None
            success = None

            # 1. OpenSSH Accepted Password
            if "sshd" in rest and "Accepted password for" in rest:
                event_type = "SSH_LOGIN_SUCCESS"
                success = True
                pid_m = re.search(r"sshd\[(\d+)\]", rest)
                if pid_m:
                    pid = int(pid_m.group(1))

                user_m = re.search(r"Accepted password for (\S+)", rest)
                if user_m:
                    username = user_m.group(1)

                ip_m = re.search(r"from (\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})", rest)
                if ip_m:
                    source_ip = ip_m.group(1)

            # 2. OpenSSH Failed Password
            elif "sshd" in rest and "Failed password for" in rest:
                event_type = "SSH_LOGIN_FAILURE"
                success = False
                pid_m = re.search(r"sshd\[(\d+)\]", rest)
                if pid_m:
                    pid = int(pid_m.group(1))

                user_m = re.search(r"Failed password for (?:unknown user |invalid user )?(\S+)", rest)
                if user_m:
                    username = user_m.group(1)

                ip_m = re.search(r"from (\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})", rest)
                if ip_m:
                    source_ip = ip_m.group(1)

            # 3. Sudo Command Execution
            elif "sudo:" in rest or "sudo[" in rest:
                event_type = "SUDO_COMMAND_EXECUTION"
                success = True
                user_m = re.search(r"sudo(?::|\[\d+\]:)\s*(\S+)\s*:", rest)
                if user_m:
                    username = user_m.group(1)
                cmd_m = re.search(r"COMMAND=(.+)$", rest)
                if cmd_m:
                    command = cmd_m.group(1).strip()

            rec = {
                "raw_timestamp": raw_timestamp,
                "hostname": hostname,
                "event_type": event_type,
                "success": success,
                "username": username,
                "process": "sshd" if "sshd" in rest else ("sudo" if "sudo" in rest else "pam"),
                "pid": pid,
                "source_ip": source_ip,
                "command": command,
                "raw_message": line_str,
                "entity_type": "AUTHENTICATION_RECORD",
                "provenance": cls._create_provenance(
                    evidence_id=evidence_id,
                    file_name=file_name,
                    source_path=source_path,
                    line_number=line_num,
                    extracted_value=line_str
                )
            }
            records.append(rec)
        return records
