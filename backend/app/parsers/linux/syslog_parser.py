import re
from typing import List, Dict, Any, Optional
from app.parsers.linux import BaseLinuxParser

class SyslogParser(BaseLinuxParser):
    """
    Parses standard Linux syslog (/var/log/syslog) entries into structured process, daemon, and event records.
    Extracts timestamps, hostname, process name, PID, and message content with line-level provenance.
    """
    parser_name = "SyslogParser"

    # RFC 3164 standard syslog pattern: "Oct 11 22:14:15 myhost systemd[1]: Started User Manager..."
    SYSLOG_PATTERN = re.compile(
        r"^([A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+([\w\.\-]+)\s+([\w\.\-\(\)]+?)(?:\[(\d+)\])?:\s+(.*)$"
    )

    @classmethod
    def parse(
        cls,
        content: str,
        evidence_id: Optional[str] = None,
        file_name: str = "syslog",
        source_path: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        records = []
        if not content or not content.strip():
            return records

        lines = content.split("\n")
        for line_num, line in enumerate(lines, start=1):
            line_str = line.strip()
            if not line_str:
                continue

            match = cls.SYSLOG_PATTERN.match(line_str)
            if not match:
                continue

            raw_timestamp, hostname, proc_name, pid_str, message = match.groups()
            pid = int(pid_str) if pid_str and pid_str.isdigit() else None

            rec = {
                "timestamp_raw": raw_timestamp,
                "hostname": hostname,
                "process_name": proc_name,
                "pid": pid,
                "message": message,
                "entity_type": "PROCESS",
                "provenance": cls._create_provenance(
                    evidence_id=evidence_id,
                    file_name=file_name,
                    source_path=source_path,
                    line_number=line_num,
                    extracted_value=f"{proc_name}{f'[{pid}]' if pid else ''}: {message[:60]}"
                )
            }
            records.append(rec)

        return records
