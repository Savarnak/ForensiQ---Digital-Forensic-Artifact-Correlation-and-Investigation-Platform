from typing import List, Dict, Any, Optional
from app.parsers.linux import BaseLinuxParser

class BashHistoryParser(BaseLinuxParser):
    """
    Parses interactive shell history (.bash_history) into sequential command records with exact line provenance.
    Strictly preserves sequence order.
    NEVER fabricates timestamps if the history file does not contain timestamps (#<epoch> format).
    """
    parser_name = "BashHistoryParser"

    @classmethod
    def parse(
        cls,
        content: str,
        evidence_id: Optional[str] = None,
        file_name: str = ".bash_history",
        source_path: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        records = []
        if not content or not content.strip():
            return records

        lines = content.strip().split("\n")
        cmd_seq = 1
        current_timestamp = None

        for line_num, line in enumerate(lines, start=1):
            line_str = line.strip()
            if not line_str:
                continue

            # Optional epoch timestamp line in bash history (e.g. #1694423521)
            if line_str.startswith("#") and line_str[1:].isdigit():
                current_timestamp = int(line_str[1:])
                continue

            rec = {
                "sequence_number": cmd_seq,
                "command": line_str,
                "timestamp_epoch": current_timestamp,
                "timestamp_available": current_timestamp is not None,
                "entity_type": "COMMAND",
                "provenance": cls._create_provenance(
                    evidence_id=evidence_id,
                    file_name=file_name,
                    source_path=source_path,
                    line_number=line_num,
                    extracted_value=line_str
                )
            }
            records.append(rec)
            cmd_seq += 1
            current_timestamp = None  # Reset for next entry

        return records
