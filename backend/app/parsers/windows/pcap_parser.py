"""
Streaming Classic PCAP v2.4 Forensic Parser (Phase 3).

Pure standard-library streaming implementation:
Evaluated against Scapy: Scapy is not installed in backend/venv (Python 3.14.11)
and carries a large transitive dependency footprint. A streaming stdlib struct
parser reads one packet record at a time with constant bounded memory, records
exact byte offsets, handles truncated/malformed packets safely, and never
executes, replays, or connects to captured traffic.
"""
from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone
import ipaddress
import re
import struct
from typing import Any, BinaryIO, Dict, List, Optional, Tuple

_HTTP_METHODS = (b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ")
_SENSITIVE_HTTP_HEADERS = ("authorization", "cookie", "proxy-authorization", "set-cookie")
_SENSITIVE_QS_RE = re.compile(r"(?i)((?:password|passwd|pwd|token|secret|auth|sessionid|sid)=)[^&\s]+")
_WELL_KNOWN_APP_PORTS = {
    21: "FTP", 22: "SSH", 25: "SMTP", 53: "DNS", 67: "DHCP", 68: "DHCP",
    80: "HTTP", 110: "POP3", 119: "NNTP", 123: "NTP", 137: "NETBIOS_NS",
    138: "NETBIOS_DGM", 139: "NETBIOS_SSN", 143: "IMAP", 443: "HTTPS_TLS",
    445: "SMB", 1900: "SSDP", 6667: "IRC", 6668: "IRC", 6669: "IRC",
}


def _redact_uri(uri: str) -> str:
    return _SENSITIVE_QS_RE.sub(r"\1<REDACTED>", uri)[:256]


def _decode_dns_name(payload: bytes, offset: int, depth: int = 0) -> Tuple[Optional[str], int]:
    """Safely decodes a DNS wire-format domain name with compression-pointer loop guards."""
    if depth > 8 or offset >= len(payload):
        return None, offset
    labels: List[str] = []
    pos = offset
    jumped = False
    end_pos = offset
    seen = set()
    while pos < len(payload):
        if pos in seen:
            break
        seen.add(pos)
        length = payload[pos]
        if length == 0:
            if not jumped:
                end_pos = pos + 1
            break
        if (length & 0xC0) == 0xC0:
            if pos + 1 >= len(payload):
                break
            ptr = ((length & 0x3F) << 8) | payload[pos + 1]
            if not jumped:
                end_pos = pos + 2
                jumped = True
            pos = ptr
            depth += 1
            if depth > 8:
                break
            continue
        pos += 1
        if pos + length > len(payload):
            break
        labels.append(payload[pos : pos + length].decode("ascii", errors="replace"))
        pos += length
    return (".".join(labels).lower() if labels else None), end_pos


def _decode_dns_payload(payload: bytes) -> Optional[Dict[str, Any]]:
    """Extracts DNS query names and IPv4 A-record answers passively."""
    if len(payload) < 12:
        return None
    flags, qdcount, ancount = struct.unpack_from("!HHH", payload, 2)
    is_response = bool(flags & 0x8000)
    rcode = flags & 0x000F
    if qdcount == 0 or qdcount > 20:
        return None
    pos = 12
    queries: List[str] = []
    for _ in range(qdcount):
        qname, next_pos = _decode_dns_name(payload, pos)
        if not qname or next_pos + 4 > len(payload):
            return None
        qtype, _qclass = struct.unpack_from("!HH", payload, next_pos)
        if qtype in (1, 5, 12, 15, 28, 255):  # A, CNAME, PTR, MX, AAAA, ANY
            queries.append(qname)
        pos = next_pos + 4
    answers: List[Dict[str, str]] = []
    if is_response and ancount <= 40:
        for _ in range(ancount):
            aname, next_pos = _decode_dns_name(payload, pos)
            if next_pos + 10 > len(payload):
                break
            atype, _aclass, _ttl, rdlen = struct.unpack_from("!HHIH", payload, next_pos)
            rdata_off = next_pos + 10
            if rdata_off + rdlen > len(payload):
                break
            if atype == 1 and rdlen == 4:
                ip_str = str(ipaddress.IPv4Address(payload[rdata_off : rdata_off + 4]))
                answers.append({"domain": aname or (queries[0] if queries else ""), "ip": ip_str, "type": "A"})
            pos = rdata_off + rdlen
    if not queries and not answers:
        return None
    return {"is_response": is_response, "rcode": rcode, "queries": queries, "answers": answers}


def _decode_http_payload(payload: bytes) -> Optional[Dict[str, Any]]:
    """Extracts HTTP request/response metadata while redacting Authorization/Cookie headers."""
    if len(payload) < 12:
        return None
    if any(payload.startswith(m) for m in _HTTP_METHODS):
        header_block = payload.split(b"\r\n\r\n", 1)[0].decode("latin-1", errors="replace")
        lines = header_block.split("\r\n")
        if not lines:
            return None
        parts = lines[0].split(" ")
        if len(parts) < 2:
            return None
        method = parts[0]
        uri = _redact_uri(parts[1])
        host = None
        for ln in lines[1:30]:
            if ":" in ln:
                k, v = ln.split(":", 1)
                kl = k.strip().lower()
                if kl == "host":
                    host = v.strip()[:200]
                elif kl in _SENSITIVE_HTTP_HEADERS:
                    continue  # Never retain sensitive headers/cookies
        url = f"http://{host}{uri}" if host and uri.startswith("/") else uri
        return {"kind": "REQUEST", "method": method, "host": host, "uri": uri, "url": url}
    if payload.startswith(b"HTTP/1."):
        first_line = payload.split(b"\r\n", 1)[0].decode("latin-1", errors="replace")
        parts = first_line.split(" ", 2)
        if len(parts) >= 2 and parts[1].isdigit():
            return {"kind": "RESPONSE", "status_code": int(parts[1])}
    return None

from app.parsers.windows import BaseWindowsParser

PCAP_LE_MAGIC = b"\xd4\xc3\xb2\xa1"
PCAP_BE_MAGIC = b"\xa1\xb2\xc3\xd4"
PCAP_NS_LE_MAGIC = b"\x4d\x3c\xb2\xa1"
PCAP_NS_BE_MAGIC = b"\xa1\xb2\x3c\x4d"

GLOBAL_HEADER_SIZE = 24
PACKET_HEADER_SIZE = 16

IP_PROTOCOLS = {
    1: "ICMP",
    2: "IGMP",
    6: "TCP",
    17: "UDP",
    41: "IPV6",
    47: "GRE",
    50: "ESP",
    58: "ICMPV6",
}


def _decode_packet_summary(frame: bytes, linktype: int) -> Dict[str, Any]:
    """Decodes Ethernet/VLAN/IPv4/IPv6/TCP/UDP/ICMP headers passively without payload execution."""
    info: Dict[str, Any] = {
        "src_ip": None,
        "dst_ip": None,
        "src_port": None,
        "dst_port": None,
        "transport_protocol": "UNKNOWN",
        "ethertype": None,
        "tcp_flags": None,
        "app_protocol": None,
        "dns": None,
        "http": None,
        "notes": [],
    }

    if linktype != 1:
        info["transport_protocol"] = f"UNSUPPORTED_LINKTYPE_{linktype}"
        info["notes"].append(f"Link-layer type {linktype} not decoded beyond capture header.")
        return info

    if len(frame) < 14:
        info["notes"].append(f"Truncated Ethernet header ({len(frame)} < 14 bytes).")
        return info

    ethertype = struct.unpack_from("!H", frame, 12)[0]
    offset = 14

    # Unwrap IEEE 802.1Q VLAN tags if present
    while ethertype in (0x8100, 0x88A8) and offset + 4 <= len(frame):
        ethertype = struct.unpack_from("!H", frame, offset + 2)[0]
        offset += 4

    info["ethertype"] = f"0x{ethertype:04X}"

    if ethertype == 0x0806:
        info["transport_protocol"] = "ARP"
        return info

    if ethertype == 0x0800:  # IPv4
        if offset + 20 > len(frame):
            info["notes"].append("Truncated IPv4 header.")
            return info
        ver_ihl = frame[offset]
        version = ver_ihl >> 4
        ihl = (ver_ihl & 0x0F) * 4
        if version != 4 or ihl < 20 or offset + ihl > len(frame):
            info["notes"].append("Invalid or truncated IPv4 header length.")
            return info
        proto_num = frame[offset + 9]
        info["src_ip"] = str(ipaddress.IPv4Address(frame[offset + 12 : offset + 16]))
        info["dst_ip"] = str(ipaddress.IPv4Address(frame[offset + 16 : offset + 20]))
        info["transport_protocol"] = IP_PROTOCOLS.get(proto_num, f"IP_PROTO_{proto_num}")
        l4_off = offset + ihl
    elif ethertype == 0x86DD:  # IPv6
        if offset + 40 > len(frame):
            info["notes"].append("Truncated IPv6 header.")
            return info
        proto_num = frame[offset + 6]
        info["src_ip"] = str(ipaddress.IPv6Address(frame[offset + 8 : offset + 24]))
        info["dst_ip"] = str(ipaddress.IPv6Address(frame[offset + 24 : offset + 40]))
        info["transport_protocol"] = IP_PROTOCOLS.get(proto_num, f"IP_PROTO_{proto_num}")
        l4_off = offset + 40
    else:
        info["transport_protocol"] = f"ETHERTYPE_0x{ethertype:04X}"
        return info

    proto = info["transport_protocol"]
    if proto == "TCP":
        if l4_off + 20 <= len(frame):
            src_p, dst_p = struct.unpack_from("!HH", frame, l4_off)
            flags_byte = frame[l4_off + 13]
            flag_names = [
                name
                for bit, name in [
                    (0x01, "FIN"), (0x02, "SYN"), (0x04, "RST"),
                    (0x08, "PSH"), (0x10, "ACK"), (0x20, "URG"),
                ]
                if flags_byte & bit
            ]
            info["src_port"] = src_p
            info["dst_port"] = dst_p
            info["tcp_flags"] = ",".join(flag_names) if flag_names else "NONE"
            tcp_hdr_len = ((frame[l4_off + 12] >> 4) & 0x0F) * 4
            if tcp_hdr_len >= 20 and l4_off + tcp_hdr_len < len(frame):
                payload = frame[l4_off + tcp_hdr_len :]
                if src_p == 80 or dst_p == 80 or payload.startswith(_HTTP_METHODS) or payload.startswith(b"HTTP/1."):
                    http_meta = _decode_http_payload(payload)
                    if http_meta:
                        info["http"] = http_meta
                        info["app_protocol"] = "HTTP"
                elif (src_p == 53 or dst_p == 53) and len(payload) > 14:
                    dns_meta = _decode_dns_payload(payload[2:])
                    if dns_meta:
                        info["dns"] = dns_meta
                        info["app_protocol"] = "DNS"
            if not info["app_protocol"]:
                info["app_protocol"] = _WELL_KNOWN_APP_PORTS.get(dst_p) or _WELL_KNOWN_APP_PORTS.get(src_p)
        elif l4_off + 4 <= len(frame):
            src_p, dst_p = struct.unpack_from("!HH", frame, l4_off)
            info["src_port"] = src_p
            info["dst_port"] = dst_p
            info["notes"].append("Truncated TCP header (ports decoded, flags unavailable).")
        else:
            info["notes"].append("Truncated TCP header.")
    elif proto == "UDP":
        if l4_off + 4 <= len(frame):
            src_p, dst_p = struct.unpack_from("!HH", frame, l4_off)
            info["src_port"] = src_p
            info["dst_port"] = dst_p
            if l4_off + 8 < len(frame):
                payload = frame[l4_off + 8 :]
                if src_p == 53 or dst_p == 53:
                    dns_meta = _decode_dns_payload(payload)
                    if dns_meta:
                        info["dns"] = dns_meta
                        info["app_protocol"] = "DNS"
            if not info["app_protocol"]:
                info["app_protocol"] = _WELL_KNOWN_APP_PORTS.get(dst_p) or _WELL_KNOWN_APP_PORTS.get(src_p)
        else:
            info["notes"].append("Truncated UDP header.")
    elif proto == "ICMP" and l4_off + 2 <= len(frame):
        info["notes"].append(f"ICMP type={frame[l4_off]} code={frame[l4_off + 1]}")

    return info


def _format_pcap_ts(ts_sec: int, ts_subsec: int, nanosecond: bool) -> Tuple[Optional[str], str]:
    raw_str = f"{ts_sec}.{ts_subsec:09d}" if nanosecond else f"{ts_sec}.{ts_subsec:06d}"
    usec = ts_subsec // 1000 if nanosecond else ts_subsec
    if usec >= 1_000_000:
        return None, raw_str
    try:
        dt = datetime.fromtimestamp(ts_sec, tz=timezone.utc)
        return dt.strftime("%Y-%m-%dT%H:%M:%S") + f".{usec:06d}Z", raw_str
    except (OSError, OverflowError, ValueError):
        return None, raw_str


class PcapParser(BaseWindowsParser):
    """Streaming pure-stdlib parser for classic PCAP captures (v2.4)."""

    parser_name = "PcapParser"
    artifact_type = "PCAP_CAPTURE"

    @classmethod
    def parse_stream(
        cls,
        stream: BinaryIO,
        *,
        case_id: Optional[str] = None,
        evidence_id: Optional[str] = None,
        source_path: str = "",
        evidence_sha256: Optional[str] = None,
        max_packet_records: int = 5000,
        is_duplicate_source: bool = False,
        is_independent_corroboration_source: bool = True,
    ) -> Dict[str, Any]:
        warnings: List[str] = []
        ghdr = stream.read(GLOBAL_HEADER_SIZE)
        if len(ghdr) == 0:
            return {
                "status": "EMPTY",
                "artifact_type": cls.artifact_type,
                "header": {},
                "records": [],
                "conversations": [],
                "summary": {"packet_count": 0, "total_records": 0},
                "warnings": ["Zero-byte PCAP file."],
            }
        if len(ghdr) < GLOBAL_HEADER_SIZE:
            return {
                "status": "MALFORMED",
                "artifact_type": cls.artifact_type,
                "header": {},
                "records": [],
                "conversations": [],
                "summary": {"packet_count": 0, "total_records": 0},
                "warnings": [f"Truncated PCAP global header ({len(ghdr)} < {GLOBAL_HEADER_SIZE} bytes)."],
            }

        magic = ghdr[:4]
        if magic == PCAP_LE_MAGIC:
            endian, endian_label, is_ns = "<", "little-endian", False
        elif magic == PCAP_BE_MAGIC:
            endian, endian_label, is_ns = ">", "big-endian", False
        elif magic == PCAP_NS_LE_MAGIC:
            endian, endian_label, is_ns = "<", "little-endian", True
        elif magic == PCAP_NS_BE_MAGIC:
            endian, endian_label, is_ns = ">", "big-endian", True
        else:
            return {
                "status": "MALFORMED",
                "artifact_type": cls.artifact_type,
                "header": {},
                "records": [],
                "conversations": [],
                "summary": {"packet_count": 0, "total_records": 0},
                "warnings": [f"Unrecognized PCAP magic bytes: {magic.hex().upper()}."],
            }

        major, minor, thiszone, sigfigs, snaplen, linktype = struct.unpack(f"{endian}HHiiii", ghdr[4:24])
        header_info = {
            "endianness": endian_label,
            "version": f"{major}.{minor}",
            "nanosecond_resolution": is_ns,
            "thiszone": thiszone,
            "sigfigs": sigfigs,
            "snaplen": snaplen,
            "linktype": linktype,
            "linktype_name": "ETHERNET" if linktype == 1 else f"LINKTYPE_{linktype}",
        }

        if thiszone != 0:
            warnings.append(f"Non-zero PCAP thiszone ({thiszone}); timestamps interpreted as Unix epoch UTC per libpcap convention.")

        records: List[Dict[str, Any]] = []
        conversations: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
        proto_counts: Dict[str, int] = defaultdict(int)
        app_proto_counts: Dict[str, int] = defaultdict(int)
        dns_events: List[Dict[str, Any]] = []
        http_events: List[Dict[str, Any]] = []
        truncated_count = 0
        total_bytes_captured = 0
        total_bytes_original = 0
        packet_index = 0
        records_capped = False
        byte_offset = GLOBAL_HEADER_SIZE

        while True:
            pkt_offset = byte_offset
            phdr = stream.read(PACKET_HEADER_SIZE)
            if not phdr:
                break
            if len(phdr) < PACKET_HEADER_SIZE:
                truncated_count += 1
                warnings.append(
                    f"Truncated packet header at byte offset {pkt_offset} ({len(phdr)} < {PACKET_HEADER_SIZE} bytes)."
                )
                break

            ts_sec, ts_subsec, incl_len, orig_len = struct.unpack(f"{endian}IIII", phdr)
            if incl_len > 16 * 1024 * 1024:
                truncated_count += 1
                warnings.append(
                    f"Implausible packet captured length ({incl_len} bytes) at offset {pkt_offset}; stopping stream safely."
                )
                break

            frame = stream.read(incl_len)
            byte_offset += PACKET_HEADER_SIZE + len(frame)
            pkt_warnings: List[str] = []
            if len(frame) < incl_len:
                truncated_count += 1
                pkt_warnings.append(
                    f"Truncated packet payload at offset {pkt_offset} ({len(frame)} < {incl_len} bytes)."
                )

            iso_ts, raw_ts = _format_pcap_ts(ts_sec, ts_subsec, is_ns)
            decoded = _decode_packet_summary(frame, linktype)
            pkt_warnings.extend(decoded["notes"])

            proto = decoded["transport_protocol"]
            proto_counts[proto] += 1
            if decoded.get("app_protocol"):
                app_proto_counts[decoded["app_protocol"]] += 1
            if decoded.get("dns") and len(dns_events) < 200:
                dns_events.append({
                    "packet_index": packet_index,
                    "timestamp_utc": iso_ts,
                    "src_ip": decoded["src_ip"],
                    "dst_ip": decoded["dst_ip"],
                    **decoded["dns"],
                })
            if decoded.get("http") and decoded["http"].get("kind") == "REQUEST" and len(http_events) < 200:
                http_events.append({
                    "packet_index": packet_index,
                    "timestamp_utc": iso_ts,
                    "src_ip": decoded["src_ip"],
                    "dst_ip": decoded["dst_ip"],
                    "dst_port": decoded["dst_port"],
                    **decoded["http"],
                })
            total_bytes_captured += len(frame)
            total_bytes_original += orig_len

            # Bidirectional endpoint conversation summary (neutral — NOT labeled malicious)
            if decoded["src_ip"] and decoded["dst_ip"]:
                ep_a = f"{decoded['src_ip']}:{decoded['src_port']}" if decoded["src_port"] is not None else decoded["src_ip"]
                ep_b = f"{decoded['dst_ip']}:{decoded['dst_port']}" if decoded["dst_port"] is not None else decoded["dst_ip"]
                ordered = sorted([ep_a, ep_b])
                ckey = (ordered[0], ordered[1], proto)
                if ckey not in conversations:
                    conversations[ckey] = {
                        "endpoint_a": ordered[0],
                        "endpoint_b": ordered[1],
                        "protocol": proto,
                        "packet_count": 0,
                        "captured_bytes": 0,
                        "original_bytes": 0,
                        "first_seen_utc": iso_ts,
                        "last_seen_utc": iso_ts,
                    }
                conv = conversations[ckey]
                conv["packet_count"] += 1
                conv["captured_bytes"] += len(frame)
                conv["original_bytes"] += orig_len
                if iso_ts:
                    if not conv["first_seen_utc"] or iso_ts < conv["first_seen_utc"]:
                        conv["first_seen_utc"] = iso_ts
                    if not conv["last_seen_utc"] or iso_ts > conv["last_seen_utc"]:
                        conv["last_seen_utc"] = iso_ts

            if len(records) < max_packet_records:
                records.append(
                    cls.build_record(
                        case_id=case_id,
                        evidence_id=evidence_id,
                        record_index=packet_index,
                        source_path=source_path,
                        evidence_sha256=evidence_sha256,
                        record_type="PCAP_PACKET",
                        raw_value={
                            "packet_index": packet_index,
                            "byte_offset": pkt_offset,
                            "ts_sec": ts_sec,
                            "ts_subsec": ts_subsec,
                            "captured_length": len(frame),
                            "original_length": orig_len,
                        },
                        source_reference=f"Packet #{packet_index} (offset {pkt_offset})",
                        parsed_fields={
                            "packet_index": packet_index,
                            "byte_offset": pkt_offset,
                            "src_ip": decoded["src_ip"],
                            "dst_ip": decoded["dst_ip"],
                            "src_port": decoded["src_port"],
                            "dst_port": decoded["dst_port"],
                            "transport_protocol": proto,
                            "app_protocol": decoded.get("app_protocol"),
                            "ethertype": decoded["ethertype"],
                            "tcp_flags": decoded["tcp_flags"],
                            "dns": decoded.get("dns"),
                            "http": decoded.get("http"),
                            "captured_length": len(frame),
                            "original_length": orig_len,
                        },
                        timestamp=iso_ts,
                        timestamp_raw=raw_ts,
                        timestamp_timezone="UTC" if iso_ts else "UNKNOWN",
                        timestamp_precision="NANOSECOND" if is_ns else "MICROSECOND",
                        timestamp_source="PCAP_PACKET_HEADER",
                        is_timestamp_ambiguous=(iso_ts is None),
                        timestamp_uncertainty_note=(
                            "Classic PCAP timestamps are Unix epoch seconds/microseconds (UTC); "
                            "accuracy depends on capturing host clock."
                        ),
                        warnings=pkt_warnings,
                        is_duplicate_source=is_duplicate_source,
                        is_independent_corroboration_source=is_independent_corroboration_source,
                    )
                )
            else:
                records_capped = True

            packet_index += 1
            if len(frame) < incl_len:
                break

        if records_capped:
            warnings.append(
                f"Per-packet record list capped at {max_packet_records}; all {packet_index} packets were counted in conversation summary."
            )

        conv_list = sorted(
            conversations.values(),
            key=lambda c: (-c["packet_count"], c["protocol"], c["endpoint_a"]),
        )

        status = "PARSED_WITH_WARNINGS" if (truncated_count > 0 or warnings) else "PARSED"
        return {
            "status": status,
            "artifact_type": cls.artifact_type,
            "header": header_info,
            "records": records,
            "conversations": conv_list,
            "dns_events": dns_events,
            "http_events": http_events,
            "summary": {
                "packet_count": packet_index,
                "records_emitted": len(records),
                "records_capped": records_capped,
                "truncated_packets": truncated_count,
                "total_captured_bytes": total_bytes_captured,
                "total_original_bytes": total_bytes_original,
                "protocols": dict(sorted(proto_counts.items())),
                "app_protocols": dict(sorted(app_proto_counts.items())),
                "dns_events_count": len(dns_events),
                "http_requests_count": len(http_events),
                "unique_conversations": len(conv_list),
                "total_records": len(records),
            },
            "warnings": warnings,
        }

    @classmethod
    def parse_file(
        cls,
        file_path: str,
        *,
        case_id: Optional[str] = None,
        evidence_id: Optional[str] = None,
        source_path: Optional[str] = None,
        evidence_sha256: Optional[str] = None,
        max_packet_records: int = 5000,
        is_duplicate_source: bool = False,
        is_independent_corroboration_source: bool = True,
    ) -> Dict[str, Any]:
        with open(file_path, "rb") as f:
            return cls.parse_stream(
                f,
                case_id=case_id,
                evidence_id=evidence_id,
                source_path=source_path or file_path,
                evidence_sha256=evidence_sha256,
                max_packet_records=max_packet_records,
                is_duplicate_source=is_duplicate_source,
                is_independent_corroboration_source=is_independent_corroboration_source,
            )
