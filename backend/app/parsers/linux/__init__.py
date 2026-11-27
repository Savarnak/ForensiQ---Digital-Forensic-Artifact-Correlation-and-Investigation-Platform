"""
Structured Linux Forensic Parsers Package
Version: 1.0.0 (ForensiQ Phase 8.4.1)
"""

from typing import Dict, Any, List, Optional
from datetime import datetime, timezone

PARSER_VERSION = "1.0.0"

class BaseLinuxParser:
    """Base class for all structured Linux forensic parsers enforcing line-level provenance."""

    parser_name: str = "BaseLinuxParser"
    parser_version: str = PARSER_VERSION

    @classmethod
    def _create_provenance(
        cls,
        evidence_id: Optional[str],
        file_name: str,
        source_path: Optional[str],
        line_number: Any,
        extracted_value: Any
    ) -> Dict[str, Any]:
        return {
            "evidence_id": evidence_id,
            "original_filename": file_name,
            "source_path": source_path,
            "line_reference": f"Line {line_number}" if isinstance(line_number, int) else str(line_number),
            "extracted_value": extracted_value,
            "parser_name": cls.parser_name,
            "parser_version": cls.parser_version,
            "extraction_timestamp": datetime.now(timezone.utc).isoformat()
        }
