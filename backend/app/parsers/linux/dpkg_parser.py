from typing import List, Dict, Any, Optional
import re
from app.parsers.linux import BaseLinuxParser

class DpkgStatusParser(BaseLinuxParser):
    """
    Parses Debian package database (/var/lib/dpkg/status) stanzas into structured package records with exact provenance.
    Extracts Package name, Status, Version, Architecture, Section, and installation state.
    """
    parser_name = "DpkgStatusParser"

    @classmethod
    def parse(
        cls,
        content: str,
        evidence_id: Optional[str] = None,
        file_name: str = "status",
        source_path: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        records = []
        if not content or not content.strip():
            return records

        lines = content.split("\n")
        current_pkg = None
        current_version = None
        current_status = None
        current_arch = None
        stanza_start_line = 1

        def flush_stanza(end_line: int):
            nonlocal current_pkg, current_version, current_status, current_arch, stanza_start_line
            if current_pkg:
                is_installed = False
                if current_status and "installed" in current_status.lower() and "not-installed" not in current_status.lower():
                    is_installed = True

                rec = {
                    "package_name": current_pkg,
                    "version": current_version,
                    "status": current_status,
                    "architecture": current_arch,
                    "is_installed": is_installed,
                    "entity_type": "PACKAGE",
                    "provenance": cls._create_provenance(
                        evidence_id=evidence_id,
                        file_name=file_name,
                        source_path=source_path,
                        line_number=f"Lines {stanza_start_line}-{end_line}",
                        extracted_value=current_pkg
                    )
                }
                records.append(rec)
            current_pkg = None
            current_version = None
            current_status = None
            current_arch = None

        for line_num, line in enumerate(lines, start=1):
            line_str = line.strip()
            if not line_str:
                flush_stanza(line_num - 1)
                stanza_start_line = line_num + 1
                continue

            if line.startswith("Package:"):
                current_pkg = line.split(":", 1)[1].strip()
            elif line.startswith("Status:"):
                current_status = line.split(":", 1)[1].strip()
            elif line.startswith("Version:"):
                current_version = line.split(":", 1)[1].strip()
            elif line.startswith("Architecture:"):
                current_arch = line.split(":", 1)[1].strip()

        if current_pkg:
            flush_stanza(len(lines))

        return records
