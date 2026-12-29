"""
M8C.6F.8C — Isolated Linux Case-Aware Leads API tests.

Uses a disposable temporary SQLite database and temporary evidence files with
valid SHA-256 hashes. NEVER reads or writes argus_local.db, production Neon
PostgreSQL, S3, or real Case 003 benchmark artifacts.

NOTE: These are isolated SYNTHETIC contract tests exercising the real
ForensicLeadEngine and LeadService (no mocking of lead generation).
"""
from __future__ import annotations

import hashlib
import uuid
from pathlib import Path

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.core.auth import get_current_user
from app.core.database import Base, get_db
from app.main import app
from app.models.case import Case, CaseStatus
from app.models.evidence import Evidence
from app.models.lead import LEAD_DISCLAIMER_TEXT, Lead, LeadStatus
from app.models.user import User, UserRole

CASE_003_UUID = "f33a71b9-4ab2-4572-859f-8ac27ff7cd9a"

SYNTHETIC_CASE003_ARTIFACTS = {
    ".bash_history": (
        "ls -la /home/student/PICS\n"
        "ssh test@192.168.1.50\n"
    ),
    "hosts": (
        "127.0.0.1 localhost\n"
        "192.168.1.50 lab-target\n"
    ),
    "auth.log": (
        "Sep 11 09:00:01 ubuntu sshd[1001]: Server listening on 0.0.0.0 port 22.\n"
        "Sep 11 09:12:45 ubuntu sshd[1002]: Accepted password for student from 192.168.1.50 port 51234 ssh2\n"
        "Sep 11 10:21:44 ubuntu sshd[1244]: Failed password for unknown user test from 127.0.0.1 port 41234 ssh2\n"
        "Sep 11 10:25:00 ubuntu sudo:  student : TTY=pts/0 ; PWD=/home/student ; USER=root ; COMMAND=/usr/bin/id\n"
    ),
    "passwd": (
        "root:x:0:0:root:/root:/bin/bash\n"
        "student:x:1000:1000:Student,,,:/home/student:/bin/bash\n"
        "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    ),
    "group": (
        "root:x:0:\n"
        "sudo:x:27:student\n"
    ),
    "syslog": (
        "Sep 11 09:30:45 ubuntu kernel: [  120.123456] usb 1-1: USB device connected\n"
        "Sep 11 09:30:46 ubuntu kernel: [  121.000000] usb-storage 1-1:1.0: USB Mass Storage device detected\n"
    ),
    "file-list.txt": (
        "d/d 100:\thome/student\n"
        "d/d 101:\thome/student/PICS\n"
        "r/r 102:\thome/student/PICS/sample.jpg\n"
    ),
    "sample.jpg": "SYNTHETIC_IMAGE_MARKER",
}


@pytest_asyncio.fixture
async def isolated_leads_env(tmp_path: Path):
    db_path = tmp_path / "test_case_aware_leads_isolated.db"
    ev_dir = tmp_path / "evidence"
    ev_dir.mkdir(parents=True, exist_ok=True)

    engine = create_async_engine(f"sqlite+aiosqlite:///{db_path.as_posix()}", echo=False)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    SessionLocal = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    admin = User(
        id="00000000-0000-0000-0000-000000000001",
        username="test_admin",
        email="test_admin@forensiq.org",
        hashed_password="x",
        role=UserRole.ADMIN,
        is_active=True,
    )

    async with SessionLocal() as session:
        session.add(admin)
        session.add(
            Case(
                id=CASE_003_UUID,
                case_number="CASE-2026-UBUNTU-BENCHMARK-003",
                title="Isolated Synthetic Linux Case 003 Fixture",
                case_profile="LINUX_BENCHMARK_003",
                status=CaseStatus.ACTIVE,
                created_by_id=admin.id,
                assigned_investigator_id=admin.id,
            )
        )
        for fname, text in SYNTHETIC_CASE003_ARTIFACTS.items():
            raw = text.encode("utf-8")
            fpath = ev_dir / fname
            fpath.write_bytes(raw)
            sha = hashlib.sha256(raw).hexdigest()
            session.add(
                Evidence(
                    id=str(uuid.uuid5(uuid.NAMESPACE_URL, f"forensiq:leads:synth:{fname}")),
                    case_id=CASE_003_UUID,
                    file_name=fname,
                    file_path=str(fpath),
                    file_type="IMAGE" if fname.endswith(".jpg") else "LOG",
                    mime_type="image/jpeg" if fname.endswith(".jpg") else "text/plain",
                    hash_sha256=sha,
                    file_size_bytes=str(len(raw)),
                )
            )
        await session.commit()

    async def _override_get_db():
        async with SessionLocal() as s:
            yield s

    app.dependency_overrides[get_db] = _override_get_db
    app.dependency_overrides[get_current_user] = lambda: admin
    try:
        yield SessionLocal, admin, ev_dir
    finally:
        app.dependency_overrides.pop(get_db, None)
        app.dependency_overrides.pop(get_current_user, None)
        await engine.dispose()


@pytest.mark.asyncio
async def test_case_003_grounded_leads_no_synthetic_contamination_and_idempotence(isolated_leads_env):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        res1 = await client.get(f"/api/cases/{CASE_003_UUID}/leads")
        assert res1.status_code == 200, res1.text
        data1 = res1.json()
        assert data1["status"] == "success"
        assert data1["case_id"] == CASE_003_UUID
        leads1 = data1["leads"]
        assert len(leads1) == 5

        res2 = await client.get(f"/api/cases/{CASE_003_UUID}/leads")
        assert res2.status_code == 200
        leads2 = res2.json()["leads"]
        assert len(leads2) == len(leads1)
        assert [l["lead_id"] for l in leads1] == [l["lead_id"] for l in leads2]

        forbidden_terms = ["cell tower cdr", "device geotags", "argus dashboard", "handle linkage"]
        for lead in leads1:
            blob = " ".join([
                str(lead.get("title", "")),
                str(lead.get("summary", "")),
                " ".join(str(x) for x in lead.get("recommended_next_action", [])),
                " ".join(str(x) for x in lead.get("directly_established_facts", [])),
            ]).lower()
            for term in forbidden_terms:
                assert term not in blob, f"Unexpected synthetic phrase '{term}' found in lead: {lead['title']}"

            assert lead.get("title")
            assert lead.get("priority") in ("HIGH", "MEDIUM", "LOW")
            assert lead.get("confidence_level") in ("HIGH", "MODERATE", "LOW")
            assert lead.get("confidence_rationale")
            assert lead.get("confidence_methodology")
            assert lead.get("summary")
            assert len(lead.get("supporting_evidence", [])) >= 1
            assert len(lead.get("directly_established_facts", [])) >= 1
            assert len(lead.get("inferences", [])) >= 1
            assert len(lead.get("alternative_explanations", [])) >= 1
            assert len(lead.get("recommended_next_action", [])) >= 1
            assert len(lead.get("exact_source_line_references", [])) >= 1
            assert lead.get("status")

        ssh_lead = next(l for l in leads1 if "192.168.1.50" in l["title"])
        assert ssh_lead["confidence_level"] == "MODERATE"
        assert "do NOT establish network transmission" in " ".join(ssh_lead["inferences"])

        auth_lead = next(l for l in leads1 if "'test'" in l["title"])
        assert "auth.log:Line 3" in auth_lead["exact_source_line_references"]
        assert "passwd:Lines 1-3" in auth_lead["exact_source_line_references"]

        usb_lead = next(l for l in leads1 if "USB" in l["title"])
        assert usb_lead["confidence_level"] == "MODERATE"
        assert "temporal proximity does NOT establish causation" in " ".join(usb_lead["inferences"])
        assert "does not indicate unauthorized access" in " ".join(usb_lead["unknowns_and_limitations"]).lower()

        sudo_lead = next(l for l in leads1 if "sudo" in l["title"].lower())
        assert "do NOT confirm exit code 0" in " ".join(sudo_lead["unknowns_and_limitations"])
        assert "auth.log:Line 4" in sudo_lead["exact_source_line_references"]
        assert "group:Line 2" in sudo_lead["exact_source_line_references"]

        media_lead = next(l for l in leads1 if "PICS" in l["title"])
        assert media_lead["priority"] == "LOW"
        assert "NOT evidence of malicious activity" in " ".join(media_lead["inferences"])


@pytest.mark.asyncio
async def test_linux_stale_lead_migration_preserves_human_review_and_empty_case(isolated_leads_env):
    SessionLocal, admin, ev_dir = isolated_leads_env
    case_id = str(uuid.uuid4())
    case_num = f"CASE-LINUX-MIG-{uuid.uuid4().hex[:6].upper()}"
    reviewed_lead_id = f"LEAD-REV-{uuid.uuid4().hex[:6].upper()}"
    stale_lead_id = f"LEAD-STL-{uuid.uuid4().hex[:6].upper()}"

    auth_bytes = b"Sep 11 10:21:44 ubuntu sshd[1244]: Failed password for unknown user test\n"
    syslog_bytes = b"Sep 11 09:30:45 ubuntu kernel: USB device connected\n"
    auth_path = ev_dir / "mig_auth.log"
    syslog_path = ev_dir / "mig_syslog"
    auth_path.write_bytes(auth_bytes)
    syslog_path.write_bytes(syslog_bytes)

    async with SessionLocal() as session:
        session.add(
            Case(
                id=case_id,
                case_number=case_num,
                title="Isolated Linux Lead Migration Test",
                status=CaseStatus.ACTIVE,
                created_by_id=admin.id,
                assigned_investigator_id=admin.id,
            )
        )
        session.add(
            Evidence(
                id=str(uuid.uuid4()),
                case_id=case_id,
                file_name="auth.log",
                file_path=str(auth_path),
                file_type="LOG",
                mime_type="text/plain",
                hash_sha256=hashlib.sha256(auth_bytes).hexdigest(),
                file_size_bytes=str(len(auth_bytes)),
            )
        )
        session.add(
            Evidence(
                id=str(uuid.uuid4()),
                case_id=case_id,
                file_name="syslog",
                file_path=str(syslog_path),
                file_type="LOG",
                mime_type="text/plain",
                hash_sha256=hashlib.sha256(syslog_bytes).hexdigest(),
                file_size_bytes=str(len(syslog_bytes)),
            )
        )
        session.add(
            Lead(
                id=stale_lead_id,
                case_id=case_id,
                title="Cross-Source Evidence Correlation & Handle Linkage",
                summary="Identified cross-source linkage linking target handle communications, device geotags, and timeline events.",
                priority="MEDIUM",
                status=LeadStatus.PENDING_REVIEW,
                confidence=0.85,
                supporting_evidence_ids=[],
                supporting_findings=[],
                reasoning_factors=[],
                reasoning_chain=[],
                next_recommended_actions=["Verify cell tower CDR records against device GPS logs"],
                disclaimer=LEAD_DISCLAIMER_TEXT,
            )
        )
        session.add(
            Lead(
                id=reviewed_lead_id,
                case_id=case_id,
                title="Investigate Hardware USB Attachment Occurring During Active User Session",
                summary="USB attachment noted in syslog.",
                priority="MEDIUM",
                status=LeadStatus.APPROVED,
                confidence=0.82,
                supporting_evidence_ids=["syslog"],
                supporting_findings=[],
                reasoning_factors=[],
                reasoning_chain=[],
                next_recommended_actions=[],
                reviewed_by="test_admin",
                reviewer_notes="Preserved investigator decision.",
                disclaimer=LEAD_DISCLAIMER_TEXT,
            )
        )
        await session.commit()

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        res = await client.get(f"/api/cases/{case_id}/leads")
        assert res.status_code == 200
        leads = res.json()["leads"]

        lead_ids = {l["lead_id"] for l in leads}
        assert stale_lead_id not in lead_ids
        assert reviewed_lead_id in lead_ids

        preserved = next(l for l in leads if l["lead_id"] == reviewed_lead_id)
        assert preserved["status"] == "APPROVED"
        assert preserved["reviewed_by"] == "test_admin"
        assert preserved["reviewer_notes"] == "Preserved investigator decision."

        pending_lead = next(l for l in leads if l["lead_id"] != reviewed_lead_id)
        app_res = await client.post(
            f"/api/leads/{pending_lead['lead_id']}/approve",
            json={"investigator_id": "test_admin", "reason": "Verified against auth.log."},
        )
        assert app_res.status_code == 200
        assert app_res.json()["status"] == "APPROVED"

        empty_res = await client.post(
            "/api/cases",
            json={"case_number": f"CASE-EMPTY-{uuid.uuid4().hex[:6]}", "title": "Empty Case"},
        )
        assert empty_res.status_code == 201
        empty_id = empty_res.json()["id"]
        empty_leads_res = await client.get(f"/api/cases/{empty_id}/leads")
        assert empty_leads_res.status_code == 200
        assert empty_leads_res.json()["total_leads"] == 0
        assert empty_leads_res.json()["leads"] == []
