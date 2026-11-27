import ipaddress
from typing import List, Dict, Any, Optional
from app.parsers.linux import BaseLinuxParser

class HostsParser(BaseLinuxParser):
    """
    Parses /etc/hosts entries into structured IP address and hostname records with exact provenance.
    Performs RFC-accurate IP address classification (LOOPBACK, PRIVATE, PUBLIC, LINK_LOCAL).
    """
    parser_name = "HostsParser"

    @staticmethod
    def classify_ip(ip_str: str) -> str:
        try:
            ip_obj = ipaddress.ip_address(ip_str)
            if ip_obj.is_loopback:
                return "LOOPBACK"
            elif ip_obj.is_private:
                return "PRIVATE"
            elif ip_obj.is_link_local:
                return "LINK_LOCAL"
            elif ip_obj.is_multicast:
                return "MULTICAST"
            elif ip_obj.is_reserved:
                return "RESERVED"
            else:
                return "PUBLIC"
        except ValueError:
            return "UNKNOWN"

    @classmethod
    def parse(
        cls,
        content: str,
        evidence_id: Optional[str] = None,
        file_name: str = "hosts",
        source_path: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        records = []
        if not content or not content.strip():
            return records

        lines = content.strip().split("\n")
        for line_num, line in enumerate(lines, start=1):
            line_str = line.strip()
            # Strip inline comments
            if "#" in line_str:
                line_str = line_str.split("#")[0].strip()

            if not line_str:
                continue

            parts = line_str.split()
            if len(parts) >= 2:
                ip_str = parts[0].strip()
                classification = cls.classify_ip(ip_str)
                # If classification is UNKNOWN, this is not a valid IP address line
                if classification == "UNKNOWN":
                    continue

                hostnames = [h.strip() for h in parts[1:] if h.strip()]

                rec = {
                    "ip_address": ip_str,
                    "hostnames": hostnames,
                    "canonical_hostname": hostnames[0] if hostnames else "",
                    "aliases": hostnames[1:] if len(hostnames) > 1 else [],
                    "ip_classification": classification,
                    "entity_type": "IP_ADDRESS",
                    "provenance": cls._create_provenance(
                        evidence_id=evidence_id,
                        file_name=file_name,
                        source_path=source_path,
                        line_number=line_num,
                        extracted_value=f"{ip_str} -> {', '.join(hostnames)}"
                    )
                }
                records.append(rec)
        return records
