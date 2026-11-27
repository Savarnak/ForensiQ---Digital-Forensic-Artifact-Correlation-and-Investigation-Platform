"""
Unit tests for ForensiQ Phase 8.4.2 Forensic Timeline Reconstruction.
Tests:
- Valid timestamps, invalid timestamps, missing year, timezone handling
- Undated shell command preservation and sequence numbers
- MACB filesystem metadata semantics
- Provenance tracking and line references
"""
import pytest
from app.evidence.timestamp_engine import ForensicTimestampEngine
from app.evidence.normalized_event import NormalizedForensicEvent
from app.parsers.linux.mactime_parser import MactimeParser
from app.parsers.linux.bash_history_parser import BashHistoryParser
from app.evidence.forensic_timeline_engine import ForensicTimelineEngine


def test_timestamp_engine_formats():
    # 1. Syslog timestamp (missing year)
    res_syslog = ForensicTimestampEngine.normalize_timestamp(
        "Sep 11 09:12:01",
        default_year=2026,
        year_basis="Case year"
    )
    assert res_syslog["normalized_timestamp"] == "2026-09-11T09:12:01Z"
    assert res_syslog["is_ambiguous"] is True
    assert res_syslog["inferred_year"] == 2026
    assert res_syslog["timezone"] == "UTC"

    # 2. Mactime timestamp
    res_mac = ForensicTimestampEngine.normalize_timestamp("Fri Sep 11 2026 16:24:28")
    assert res_mac["normalized_timestamp"] == "2026-09-11T16:24:28Z"
    assert res_mac["is_ambiguous"] is False
    assert res_mac["inferred_year"] is None

    # 3. Unix epoch
    res_epoch = ForensicTimestampEngine.normalize_timestamp("1726045921")
    assert res_epoch["normalized_timestamp"] is not None
    assert res_epoch["is_ambiguous"] is False

    # 4. Undated / None
    res_none = ForensicTimestampEngine.normalize_timestamp(None)
    assert res_none["normalized_timestamp"] is None
    assert res_none["precision"] == "NONE"


def test_mactime_parser_semantics():
    sample = """Fri Sep 11 2026 16:24:28    16384 macb d/drwx------ 0        0        11       /lost+found
Fri Sep 11 2026 16:24:50     4096 m.cb d/drwxr-xr-x 0        0        655361   /home
4096 ...b d/drwxr-xr-x 0        0        655362   /home/student
"""
    records = MactimeParser.parse(sample, evidence_id="ev-mac", file_name="timeline.csv")
    assert len(records) == 3

    assert records[0]["event_type"] == "FILESYSTEM_MACB_MACB"
    assert records[0]["inode"] == 11
    assert records[0]["file_path"] == "/lost+found"

    assert records[1]["event_type"] == "FILESYSTEM_MACB_M.CB"
    assert records[1]["inode"] == 655361

    # Continues previous timestamp when missing on subsequent line
    assert records[2]["timestamp_raw"] == "Fri Sep 11 2026 16:24:50"
    assert records[2]["event_type"] == "FILESYSTEM_MACB_...B"
    assert records[2]["inode"] == 655362
    assert records[2]["provenance"]["line_reference"] == "Line 3"


def test_bash_history_undated_preservation():
    sample = """whoami
id
ls -la
"""
    records = BashHistoryParser.parse(sample, evidence_id="ev-bash", file_name=".bash_history")
    assert len(records) == 3
    assert records[0]["sequence_number"] == 1
    assert records[0]["timestamp_epoch"] is None
    assert records[0]["timestamp_available"] is False
    assert records[2]["command"] == "ls -la"
    assert records[2]["sequence_number"] == 3


def test_forensic_timeline_engine_reconstruction():
    ev_items = [
        {
            "id": "ev-auth",
            "file_name": "auth.log",
            "text_content": "Sep 11 09:12:01 ubuntu sshd[1200]: Accepted password for student\nSep 11 09:14:32 ubuntu sudo: student : COMMAND=/usr/bin/ls\n"
        },
        {
            "id": "ev-bash",
            "file_name": ".bash_history",
            "text_content": "pwd\nls -la\n"
        }
    ]

    result = ForensicTimelineEngine.reconstruct_from_artifacts(ev_items, case_id="test-case-id")
    assert result["total_dated"] == 2
    assert result["total_undated"] == 2
    assert result["total_events"] == 4

    # Check dated ordering and structure
    d1 = result["dated_events"][0]
    assert d1.event_timestamp == "2026-09-11T09:12:01Z"
    assert d1.actor == "student"
    assert d1.category == "AUTHENTICATION"
    assert d1.source_filename == "auth.log"

    # Check undated
    u1 = result["undated_events"][0]
    assert u1.event_timestamp is None
    assert u1.action == "EXECUTE_COMMAND"
    assert u1.metadata["sequence_number"] == 1
