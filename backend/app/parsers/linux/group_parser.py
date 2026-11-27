from typing import List, Dict, Any, Optional
from app.parsers.linux import BaseLinuxParser

class GroupParser(BaseLinuxParser):
    """
    Parses standard Unix/Linux /etc/group entries into structured records with exact provenance.
    Schema: group_name:password:GID:user_list
    """
    parser_name = "GroupParser"

    @classmethod
    def parse(
        cls,
        content: str,
        evidence_id: Optional[str] = None,
        file_name: str = "group",
        source_path: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        records = []
        if not content or not content.strip():
            return records

        lines = content.strip().split("\n")
        for line_num, line in enumerate(lines, start=1):
            line_str = line.strip()
            if not line_str or line_str.startswith("#"):
                continue

            parts = line_str.split(":")
            if len(parts) >= 3:
                group_name = parts[0].strip()
                gid_str = parts[2].strip()
                members_str = parts[3].strip() if len(parts) >= 4 else ""
                members = [m.strip() for m in members_str.split(",") if m.strip()]

                try:
                    gid = int(gid_str)
                except ValueError:
                    gid = gid_str

                rec = {
                    "group_name": group_name,
                    "gid": gid,
                    "members": members,
                    "entity_type": "GROUP",
                    "provenance": cls._create_provenance(
                        evidence_id=evidence_id,
                        file_name=file_name,
                        source_path=source_path,
                        line_number=line_num,
                        extracted_value=group_name
                    )
                }
                records.append(rec)
        return records
