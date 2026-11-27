from typing import List, Dict, Any, Optional
from app.parsers.linux import BaseLinuxParser

class PasswdParser(BaseLinuxParser):
    """
    Parses standard Unix/Linux /etc/passwd entries into structured records with exact provenance.
    Schema: username:password:UID:GID:GECOS:home_dir:shell
    """
    parser_name = "PasswdParser"

    @classmethod
    def parse(
        cls,
        content: str,
        evidence_id: Optional[str] = None,
        file_name: str = "passwd",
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
            if len(parts) >= 7:
                username = parts[0].strip()
                uid_str = parts[2].strip()
                gid_str = parts[3].strip()
                gecos = parts[4].strip()
                home_dir = parts[5].strip()
                shell = parts[6].strip()

                try:
                    uid = int(uid_str)
                except ValueError:
                    uid = uid_str

                try:
                    gid = int(gid_str)
                except ValueError:
                    gid = gid_str

                rec = {
                    "username": username,
                    "uid": uid,
                    "gid": gid,
                    "comment": gecos,
                    "home_directory": home_dir,
                    "login_shell": shell,
                    "entity_type": "USER",
                    "provenance": cls._create_provenance(
                        evidence_id=evidence_id,
                        file_name=file_name,
                        source_path=source_path,
                        line_number=line_num,
                        extracted_value=username
                    )
                }
                records.append(rec)
        return records
