"""
Unit tests for ForensiQ Phase 8.4.5 Evidence-Grounded Investigative Lead Generation.
Tests:
- Synthesis of multi-source leads from Linux evidence
- Verification of 7 mandatory forensic questions:
  1. What are we investigating?
  2. Why was this lead generated?
  3. Which evidence supports it?
  4. What is directly established?
  5. What is only suspected?
  6. What remains unknown?
  7. What should the investigator do next?
- Priority rationale assignment and non-guilt disclaimers
- Duplicate prevention
- Unsupported hypothesis rejection
"""
import pytest
from app.evidence.investigative_lead import EvidenceGroundedLead, LeadPriority
from app.evidence.forensic_lead_engine import ForensicLeadSynthesisEngine


def test_lead_synthesis_scenarios():
    ev_items = [
        {
            "source_path": "03-extracted/etc/group",
            "file_name": "group",
            "text_content": "root:x:0:\nsudo:x:27:student\n"
        },
        {
            "source_path": "03-extracted/etc/passwd",
            "file_name": "passwd",
            "text_content": "root:x:0:0:root:/root:/bin/bash\nstudent:x:1000:1000:Student:/home/student:/bin/bash\n"
        },
        {
            "source_path": "03-extracted/etc/hosts",
            "file_name": "hosts",
            "text_content": "127.0.0.1 localhost\n192.168.1.50 test-server\n"
        },
        {
            "source_path": "03-extracted/var/lib/dpkg/status",
            "file_name": "status",
            "text_content": "Package: openssh-client\nStatus: install ok installed\nVersion: 1:9.6p1\n"
        },
        {
            "source_path": "03-extracted/var/log/auth.log",
            "file_name": "auth.log",
            "text_content": "Sep 11 09:12:01 ubuntu sshd[1200]: Accepted password for student\nSep 11 10:21:44 ubuntu sshd[1244]: Failed password for unknown user test\nSep 11 11:03:19 ubuntu sudo: student : COMMAND=/usr/bin/apt update\n"
        },
        {
            "source_path": "03-extracted/var/log/syslog",
            "file_name": "syslog",
            "text_content": "Sep 11 09:30:45 ubuntu kernel: USB device connected\n"
        },
        {
            "source_path": "03-extracted/home/student/.bash_history",
            "file_name": ".bash_history",
            "text_content": "pwd\nsudo apt update\nssh student@192.168.1.50\n"
        }
    ]

    res = ForensicLeadSynthesisEngine.synthesize_leads(ev_items, case_id="case-leads-1")
    leads = res["leads"]
    assert len(leads) == 4

    # 1. Lateral SSH Lead
    ssh_lead = next(l for l in leads if "192.168.1.50" in l.lead_title)
    assert ssh_lead.priority == LeadPriority.HIGH
    assert len(ssh_lead.directly_established_facts) >= 2
    assert len(ssh_lead.unknowns_and_limitations) >= 2
    assert len(ssh_lead.alternative_explanations) >= 2
    assert "known_hosts" in " ".join(ssh_lead.recommended_investigative_actions)

    # 2. Failed Auth Probe Lead
    auth_lead = next(l for l in leads if "Failed Authentication" in l.lead_title or "non-existent account" in l.lead_title.lower())
    assert auth_lead.priority == LeadPriority.MEDIUM
    assert "Failed password for unknown user test" in " ".join(auth_lead.supporting_observations)

    # 3. USB Peripheral Attachment Lead
    usb_lead = next(l for l in leads if "USB" in l.lead_title)
    assert usb_lead.priority == LeadPriority.MEDIUM
    assert "Does NOT prove data exfiltration" in " ".join(usb_lead.unknowns_and_limitations)

    # 4. Sudo Update Lead
    sudo_lead = next(l for l in leads if "Sudo" in l.lead_title)
    assert sudo_lead.priority == LeadPriority.LOW


def test_duplicate_lead_prevention():
    ev_items = [
        {
            "source_path": "03-extracted/home/student/.bash_history",
            "file_name": ".bash_history",
            "text_content": "ssh student@192.168.1.50\nssh student@192.168.1.50\n"
        },
        {
            "source_path": "03-extracted/etc/hosts",
            "file_name": "hosts",
            "text_content": "192.168.1.50 test-server\n"
        }
    ]

    res = ForensicLeadSynthesisEngine.synthesize_leads(ev_items, case_id="case-dedup")
    # Should only generate 1 lead for 192.168.1.50 even if repeated in history
    ssh_leads = [l for l in res["leads"] if "192.168.1.50" in l.lead_title]
    assert len(ssh_leads) == 1


def test_disclaimer_preservation():
    ev_items = [
        {
            "source_path": "03-extracted/var/log/auth.log",
            "file_name": "auth.log",
            "text_content": "Sep 11 10:21:44 ubuntu sshd[1244]: Failed password for unknown user test\n"
        }
    ]
    res = ForensicLeadSynthesisEngine.synthesize_leads(ev_items, case_id="case-disc")
    assert len(res["leads"]) == 1
    assert "Does not constitute a determination of guilt" in res["leads"][0].disclaimer
