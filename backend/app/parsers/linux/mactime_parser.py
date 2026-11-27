"""
Mactime SleuthKit Timeline Parser for Forensic Filesystem Metadata.
ForensiQ Phase 8.4.2.

Parses sleuthkit mactime tab/space delimited timeline outputs into structured
filesystem activity records with explicit MACB semantics.
"""
from typing import List, Dict, Any, Optional
import re
from app.parsers.linux import BaseLinuxParser

class MactimeParser(BaseLinuxParser):
    """
    Parses SleuthKit / mactime timeline outputs.
    Preserves exact MACB flags (m=modified, a=accessed, c=changed, b=birth/created),
    inode number, file mode, user/group IDs, and byte sizes.
    Distinguishes metadata timestamps from proven user executions.
    """
    parser_name = "MactimeParser"

    # Line format: "Fri Sep 11 2026 16:24:28    16384 macb d/drwx------ 0        0        11       /lost+found"
    # Or continuous lines sharing previous timestamp: "4096 ...b d/drwxr-xr-x 0 0 655362 /home/student"
    RECORD_WITH_DATE = re.compile(
        r"^([A-Z][a-z]{2}\s+[A-Z][a-z]{2}\s+\d{1,2}\s+\d{4}\s+\d{2}:\d{2}:\d{2})\s+(\d+)\s+([macb\.]{4})\s+(\S+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(.+)$"
    )
    RECORD_WITHOUT_DATE = re.compile(
        r"^\s*(\d+)\s+([macb\.]{4})\s+(\S+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(.+)$"
    )

    @classmethod
    def parse(
        cls,
        content: str,
        evidence_id: Optional[str] = None,
        file_name: str = "timeline.csv",
        source_path: Optional[str] = "04-tool-output/timeline.csv"
    ) -> List[Dict[str, Any]]:
        records = []
        if not content or not content.strip():
            return records

        lines = content.split("\n")
        current_date_str = None

        for line_num, line in enumerate(lines, start=1):
            line_str = line.strip()
            if not line_str:
                continue

            match_with = cls.RECORD_WITH_DATE.match(line_str)
            if match_with:
                current_date_str = match_with.group(1).strip()
                size_str, macb_str, mode_str, uid_str, gid_str, inode_str, path_str = match_with.groups()[1:]
            else:
                match_without = cls.RECORD_WITHOUT_DATE.match(line_str)
                if match_without and current_date_str:
                    size_str, macb_str, mode_str, uid_str, gid_str, inode_str, path_str = match_without.groups()
                else:
                    continue

            # Event type naming by MACB flags: e.g. FILESYSTEM_MACB_MACB, FILESYSTEM_MACB_M.CB
            flags_suffix = macb_str.upper()
            event_type = f"FILESYSTEM_MACB_{flags_suffix}"

            rec = {
                "timestamp_raw": current_date_str,
                "size_bytes": int(size_str),
                "macb_flags": macb_str,
                "file_mode": mode_str,
                "uid": int(uid_str),
                "gid": int(gid_str),
                "inode": int(inode_str),
                "file_path": path_str.strip(),
                "event_type": event_type,
                "actor": f"uid_{uid_str}",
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
