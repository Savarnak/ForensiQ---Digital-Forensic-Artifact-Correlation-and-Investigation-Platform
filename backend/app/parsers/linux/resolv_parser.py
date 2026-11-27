from typing import List, Dict, Any, Optional
import re
from app.parsers.linux import BaseLinuxParser

class ResolvConfParser(BaseLinuxParser):
    """
    Parses /etc/resolv.conf entries into DNS nameserver and search domain records with exact line provenance.
    """
    parser_name = "ResolvConfParser"

    @classmethod
    def parse(
        cls,
        content: str,
        evidence_id: Optional[str] = None,
        file_name: str = "resolv.conf",
        source_path: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        records = []
        if not content or not content.strip():
            return records

        lines = content.split("\n")
        for line_num, line in enumerate(lines, start=1):
            line_str = line.strip()
            if not line_str or line_str.startswith("#") or line_str.startswith(";"):
                continue

            parts = line_str.split()
            directive = parts[0].lower()

            if directive == "nameserver" and len(parts) >= 2:
                ip_str = parts[1].strip()
                rec = {
                    "directive": "nameserver",
                    "ip_address": ip_str,
                    "entity_type": "IP_ADDRESS",
                    "provenance": cls._create_provenance(
                        evidence_id=evidence_id,
                        file_name=file_name,
                        source_path=source_path,
                        line_number=line_num,
                        extracted_value=ip_str
                    )
                }
                records.append(rec)
            elif directive in ("search", "domain") and len(parts) >= 2:
                domain_val = parts[1].strip()
                rec = {
                    "directive": directive,
                    "domain": domain_val,
                    "entity_type": "DOMAIN",
                    "provenance": cls._create_provenance(
                        evidence_id=evidence_id,
                        file_name=file_name,
                        source_path=source_path,
                        line_number=line_num,
                        extracted_value=domain_val
                    )
                }
                records.append(rec)

        return records
