import uuid
import pytest
from httpx import AsyncClient, ASGITransport
from sqlalchemy.future import select

from app.main import app
from app.core.database import init_db, AsyncSessionLocal
from app.models.case import Case, CaseStatus
from app.models.lead import Lead, LeadStatus, LEAD_DISCLAIMER_TEXT
from app.models.user import User, UserRole
from app.core.security import PasswordSecurity
from app.core.jwt import JWTService

CASE_003_UUID = "f33a71b9-4ab2-4572-859f-8ac27ff7cd9a"


async def _get_admin_headers():
    await init_db()
    async with AsyncSessionLocal() as session:
        res = await session.execute(select(User).filter(User.username == "test_admin"))
        admin = res.scalars().first()
        if not admin:
            admin = User(
                id="00000000-0000-0000-0000-000000000001",
                username="test_admin",
                email="test_admin@forensiq.org",
                hashed_password=PasswordSecurity.hash_password("AdminPass123!"),
                role=UserRole.ADMIN,
                is_active=True,
            )
            session.add(admin)
            await session.commit()
        token = JWTService.create_access_token(subject=admin.id, claims={"role": admin.role.value})
        return {"Authorization": f"Bearer {token}"}


@pytest.mark.asyncio
async def test_case_003_grounded_leads_no_synthetic_contamination_and_idempotence():
    headers = await _get_admin_headers()

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        # Call GET /api/cases/{CASE_003}/leads twice to verify idempotence & no duplicates
        res1 = await client.get(f"/api/cases/{CASE_003_UUID}/leads", headers=headers)
        assert res1.status_code == 200, res1.text
        data1 = res1.json()
        assert data1["status"] == "success"
        assert data1["case_id"] == CASE_003_UUID
        leads1 = data1["leads"]
        assert len(leads1) == 5

        res2 = await client.get(f"/api/cases/{CASE_003_UUID}/leads", headers=headers)
        assert res2.status_code == 200
        leads2 = res2.json()["leads"]
        assert len(leads2) == len(leads1)
        assert [l["lead_id"] for l in leads1] == [l["lead_id"] for l in leads2]

        # Verify NO unrelated synthetic CDR, geotag, or ARGUS Dashboard references
        forbidden_terms = ["cell tower cdr", "device geotags", "argus dashboard", "handle linkage"]
        for lead in leads1:
            blob = " ".join([
                str(lead.get("title", "")),
                str(lead.get("summary", "")),
                " ".join(str(x) for x in lead.get("recommended_next_action", [])),
                " ".join(str(x) for x in lead.get("directly_established_facts", [])),
            ]).lower()
            for term in forbidden_terms:
                assert term not in blob, f"Unexpected synthetic phrase '{term}' found in CASE-003 lead: {lead['title']}"

            # Verify required structured UI fields and qualitative confidence are populated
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

        # Forensic accuracy assertions across all 5 CASE-003 leads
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
async def test_linux_stale_lead_migration_preserves_human_review_and_empty_case():
    headers = await _get_admin_headers()

    # Create an isolated temporary Linux case with a reviewed lead + a stale synthetic lead
    case_id = str(uuid.uuid4())
    case_num = f"CASE-LINUX-MIG-{uuid.uuid4().hex[:6].upper()}"
    reviewed_lead_id = f"LEAD-REV-{uuid.uuid4().hex[:6].upper()}"
    stale_lead_id = f"LEAD-STL-{uuid.uuid4().hex[:6].upper()}"

    async with AsyncSessionLocal() as session:
        session.add(Case(
            id=case_id,
            case_number=case_num,
            title="Isolated Linux Lead Migration Test",
            status=CaseStatus.ACTIVE,
        ))
        session.add(Lead(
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
        ))
        session.add(Lead(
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
        ))
        await session.commit()

    empty_id = None
    try:
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            # Upload Linux auth.log & syslog
            await client.post(
                f"/api/cases/{case_id}/evidence",
                headers=headers,
                data={"file_type": "LOG"},
                files={"file": ("auth.log", b"Sep 11 10:21:44 ubuntu sshd[1244]: Failed password for unknown user test\n", "text/plain")},
            )
            await client.post(
                f"/api/cases/{case_id}/evidence",
                headers=headers,
                data={"file_type": "LOG"},
                files={"file": ("syslog", b"Sep 11 09:30:45 ubuntu kernel: USB device connected\n", "text/plain")},
            )

            res = await client.get(f"/api/cases/{case_id}/leads", headers=headers)
            assert res.status_code == 200
            leads = res.json()["leads"]

            lead_ids = {l["lead_id"] for l in leads}
            assert stale_lead_id not in lead_ids
            assert reviewed_lead_id in lead_ids

            preserved = next(l for l in leads if l["lead_id"] == reviewed_lead_id)
            assert preserved["status"] == "APPROVED"
            assert preserved["reviewed_by"] == "test_admin"
            assert preserved["reviewer_notes"] == "Preserved investigator decision."

            # Verify human review actions (approve & reject) still work on synthesized Linux leads
            pending_lead = next(l for l in leads if l["lead_id"] != reviewed_lead_id)
            app_res = await client.post(
                f"/api/leads/{pending_lead['lead_id']}/approve",
                headers=headers,
                json={"investigator_id": "test_admin", "reason": "Verified against auth.log."},
            )
            assert app_res.status_code == 200
            assert app_res.json()["status"] == "APPROVED"

            # Empty case should return 0 leads (no fabricated leads)
            empty_res = await client.post(
                "/api/cases",
                headers=headers,
                json={"case_number": f"CASE-EMPTY-{uuid.uuid4().hex[:6]}", "title": "Empty Case"},
            )
            assert empty_res.status_code == 201
            empty_id = empty_res.json()["id"]
            empty_leads_res = await client.get(f"/api/cases/{empty_id}/leads", headers=headers)
            assert empty_leads_res.status_code == 200
            assert empty_leads_res.json()["total_leads"] == 0
            assert empty_leads_res.json()["leads"] == []
    finally:
        from sqlalchemy import delete as sql_delete
        async with AsyncSessionLocal() as session:
            ids_to_clean = [cid for cid in (case_id, empty_id) if cid]
            await session.execute(sql_delete(Lead).filter(Lead.case_id.in_(ids_to_clean)))
            await session.execute(sql_delete(Case).filter(Case.id.in_(ids_to_clean)))
            await session.commit()
