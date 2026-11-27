from typing import Dict, Any, List, Optional
import os
import re

from app.parsers.linux import BaseLinuxParser
from app.parsers.linux.passwd_parser import PasswdParser
from app.parsers.linux.group_parser import GroupParser
from app.parsers.linux.hosts_parser import HostsParser
from app.parsers.linux.auth_parser import AuthLogParser
from app.parsers.linux.bash_history_parser import BashHistoryParser
from app.parsers.linux.dpkg_parser import DpkgStatusParser
from app.parsers.linux.syslog_parser import SyslogParser
from app.parsers.linux.resolv_parser import ResolvConfParser

class LinuxArtifactParserManager:
    """
    Coordinates structured Linux artifact parsing for digital forensics.
    Inspects filenames, paths, and content heuristics to dispatch the proper parser.
    """

    PARSER_MAP = {
        "passwd": PasswdParser,
        "group": GroupParser,
        "hosts": HostsParser,
        "auth.log": AuthLogParser,
        "bash_history": BashHistoryParser,
        "dpkg_status": DpkgStatusParser,
        "syslog": SyslogParser,
        "resolv.conf": ResolvConfParser,
    }

    @classmethod
    def detect_artifact_type(cls, filename: str, source_path: Optional[str] = None, content_sample: str = "") -> Optional[str]:
        fn_lower = (filename or "").lower()
        path_lower = (source_path or "").lower()

        # 1. /etc/passwd
        if fn_lower == "passwd" or path_lower.endswith("/passwd") or path_lower.endswith("\\passwd"):
            return "passwd"

        # 2. /etc/group
        if fn_lower == "group" or path_lower.endswith("/group") or path_lower.endswith("\\group"):
            return "group"

        # 3. /etc/hosts
        if fn_lower == "hosts" or path_lower.endswith("/hosts") or path_lower.endswith("\\hosts"):
            return "hosts"

        # 4. /etc/resolv.conf
        if "resolv.conf" in fn_lower or "resolv.conf" in path_lower:
            return "resolv.conf"

        # 5. auth.log
        if "auth.log" in fn_lower or "auth.log" in path_lower or fn_lower.startswith("auth"):
            return "auth.log"

        # 6. .bash_history
        if "bash_history" in fn_lower or ".bash_history" in path_lower:
            return "bash_history"

        # 7. dpkg status
        if fn_lower == "status" and ("dpkg" in path_lower or "dpkg" in fn_lower):
            return "dpkg_status"
        if "dpkg" in fn_lower and "status" in fn_lower:
            return "dpkg_status"

        # 8. syslog
        if "syslog" in fn_lower or "syslog" in path_lower or "messages" in fn_lower:
            return "syslog"

        # Content heuristics
        if content_sample:
            first_lines = content_sample[:1024].splitlines()
            if any(re.match(r"^root:[^:]*:\d+:\d+:", line) for line in first_lines):
                return "passwd"
            if any(re.match(r"^root:[^:]*:\d+:", line) for line in first_lines):
                return "group"
            if any(line.startswith("Package:") for line in first_lines) and any(line.startswith("Status:") for line in first_lines):
                return "dpkg_status"

        return None

    @classmethod
    def parse_artifact(
        cls,
        content: str,
        evidence_id: Optional[str] = None,
        file_name: str = "",
        source_path: Optional[str] = None,
        artifact_type: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        chosen_type = artifact_type or cls.detect_artifact_type(
            filename=file_name,
            source_path=source_path,
            content_sample=content[:2048]
        )

        if not chosen_type or chosen_type not in cls.PARSER_MAP:
            return []

        parser_cls = cls.PARSER_MAP[chosen_type]
        return parser_cls.parse(
            content=content,
            evidence_id=evidence_id,
            file_name=file_name,
            source_path=source_path
        )
