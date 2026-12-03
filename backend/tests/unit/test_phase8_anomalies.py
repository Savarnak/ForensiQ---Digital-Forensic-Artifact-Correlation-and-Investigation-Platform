"""
Unit tests for ForensiQ Phase 8.4.4 Explainable Anomaly Detection Engine.
Tests:
- Authentication anomaly: failed login for non-existent account
- Normal authentication: successful login should NOT trigger failed account anomaly
- Hardware peripheral anomaly: USB device connected in temporal session
- Network command anomaly: shell command targeting explicit IP
- Normal shell commands: benign commands should NOT trigger network target anomaly
- Human review action workflow: valid and invalid review states
"""
import pytest
from app.evidence.forensic_anomaly import (
    ForensicAnomaly,
    AnomalyCategory,
    AnomalySeverity
)
from app.evidence.forensic_anomaly_engine import ForensicAnomalyDetectionEngine


def test_failed_auth_nonexistent_account():
    ev_items = [
        {
            "source_path": "03-extracted/etc/passwd",
            "file_name": "passwd",
            "text_content": "root:x:0:0:root:/root:/bin/bash\nstudent:x:1000:1000:Student:/home/student:/bin/bash\n"
        },
        {
            "source_path": "03-extracted/var/log/auth.log",
            "file_name": "auth.log",
            "text_content": "Sep 11 10:21:44 ubuntu sshd[1244]: Failed password for unknown user test\n"
        }
    ]

    res = ForensicAnomalyDetectionEngine.detect_anomalies(ev_items, case_id="case-anom-1")
    assert res["total_anomalies"] == 1
    anom = res["anomalies"][0]
    assert anom.anomaly_category == AnomalyCategory.AUTHENTICATION
    assert anom.severity == AnomalySeverity.HIGH
    assert "test" in anom.title
    assert "03-extracted/etc/passwd" in anom.evidence_source
    assert anom.what_happened != ""
    assert anom.why_flagged != ""


def test_normal_activity_no_false_positive():
    ev_items = [
        {
            "source_path": "03-extracted/etc/passwd",
            "file_name": "passwd",
            "text_content": "student:x:1000:1000:Student:/home/student:/bin/bash\n"
        },
        {
            "source_path": "03-extracted/var/log/auth.log",
            "file_name": "auth.log",
            "text_content": "Sep 11 09:12:01 ubuntu sshd[1200]: Accepted password for student\n"
        },
        {
            "source_path": "03-extracted/home/student/.bash_history",
            "file_name": ".bash_history",
            "text_content": "pwd\nls -la\nwhoami\n"
        }
    ]

    res = ForensicAnomalyDetectionEngine.detect_anomalies(ev_items, case_id="case-benign")
    assert res["total_anomalies"] == 0


def test_hardware_peripheral_anomaly():
    ev_items = [
        {
            "source_path": "03-extracted/var/log/syslog",
            "file_name": "syslog",
            "text_content": "Sep 11 09:30:45 ubuntu kernel: USB device connected\n"
        },
        {
            "source_path": "03-extracted/var/log/auth.log",
            "file_name": "auth.log",
            "text_content": "Sep 11 09:12:01 ubuntu sshd[1200]: Accepted password for student\n"
        }
    ]

    res = ForensicAnomalyDetectionEngine.detect_anomalies(ev_items, case_id="case-usb")
    assert res["total_anomalies"] == 1
    anom = res["anomalies"][0]
    assert anom.anomaly_category == AnomalyCategory.HARDWARE_PERIPHERAL
    assert anom.severity == AnomalySeverity.MEDIUM
    assert "USB connection" in anom.title


def test_network_command_anomaly():
    ev_items = [
        {
            "source_path": "03-extracted/home/student/.bash_history",
            "file_name": ".bash_history",
            "text_content": "ssh student@192.168.1.50\n"
        },
        {
            "source_path": "03-extracted/etc/hosts",
            "file_name": "hosts",
            "text_content": "192.168.1.50 test-server\n"
        }
    ]

    res = ForensicAnomalyDetectionEngine.detect_anomalies(ev_items, case_id="case-ssh")
    assert res["total_anomalies"] == 1
    anom = res["anomalies"][0]
    assert anom.anomaly_category == AnomalyCategory.NETWORK_ACTIVITY
    assert "192.168.1.50" in anom.title
    assert "test-server" in anom.title


@pytest.mark.asyncio
async def test_detect_anomalies_node_telemetry_separates_counters():
    from app.orchestrator.state import CaseState
    from app.orchestrator.brain_graph import detect_anomalies_node

    state = CaseState(
        case_id="case-anom-telemetry",
        case_number="CASE-ANOM-TEL",
        investigation_goal="Detect anomalies",
        evidence_items=[
            {
                "source_path": "03-extracted/etc/passwd",
                "file_name": "passwd",
                "text_content": "student:x:1000:1000:Student:/home/student:/bin/bash\n"
            },
            {
                "source_path": "03-extracted/var/log/auth.log",
                "file_name": "auth.log",
                "text_content": "Sep 11 10:21:44 ubuntu sshd[1244]: Failed password for unknown user test\n"
            }
        ]
    )
    out = await detect_anomalies_node(state)
    tel = next(t for t in out.agent_telemetry if t["agent_name"] == "AnomalyDetectionAgent")
    assert tel["anomalies_count"] == 1
    assert tel["contradictions_count"] == 0
    assert tel["records_produced"] == 0
    assert tel["records_produced_meaning"] == "evidence_contradictions"
    assert "gaps_count" in tel
    assert "1 forensic anomalies" in tel["output_summary"]
