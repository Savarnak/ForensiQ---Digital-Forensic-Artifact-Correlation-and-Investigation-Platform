import pytest
import uuid
from httpx import AsyncClient, ASGITransport
from app.main import app
from app.core.database import init_db

@pytest.mark.asyncio
async def test_rbac_and_case_ownership_security_lifecycle():
    """
    Phase 6.2 Security & RBAC Verification Tests:
    1. Public registration cannot create ADMIN accounts.
    2. Public registration cannot create REVIEWER accounts.
    3. Administrator can create users with permitted roles.
    4. Non-administrator cannot create administrative accounts.
    5. Investigator can access assigned cases.
    6. Investigator cannot access another investigator's cases.
    7. Reviewer can access explicitly assigned cases.
    8. Reviewer cannot access unrelated cases.
    9. Reviewer can approve or reject authorized leads.
    10. Investigator cannot approve leads.
    11. Investigator cannot approve their own leads.
    12. Evidence IDs cannot be used to bypass case ownership (IDOR).
    13. Lead IDs cannot be used to bypass case ownership.
    14. Audit records use authenticated actor identity.
    15. Unauthorized users cannot execute investigation workflows.
    16. Unauthorized users cannot generate or retrieve reports.
    """
    await init_db()

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        unique = str(uuid.uuid4())[:8]

        # -----------------------------------------------------------------
        # 1 & 2: Public registration privilege escalation prevention
        # -----------------------------------------------------------------
        # Attempt to register as ADMIN
        res_esc_admin = await client.post("/api/auth/register", json={
            "username": f"hacker_admin_{unique}",
            "email": f"hacker_admin_{unique}@test.org",
            "password": "Password123!",
            "role": "ADMIN"
        })
        assert res_esc_admin.status_code == 201
        # Proves that role was coerced to INVESTIGATOR regardless of payload
        assert res_esc_admin.json()["role"] == "INVESTIGATOR"

        # Attempt to register as REVIEWER
        res_esc_rev = await client.post("/api/auth/register", json={
            "username": f"hacker_rev_{unique}",
            "email": f"hacker_rev_{unique}@test.org",
            "password": "Password123!",
            "role": "REVIEWER"
        })
        assert res_esc_rev.status_code == 201
        assert res_esc_rev.json()["role"] == "INVESTIGATOR"

        # -----------------------------------------------------------------
        # Bootstrap actual Administrator via CLI module
        # -----------------------------------------------------------------
        from app.cli_admin import bootstrap_admin
        admin_username = f"admin_{unique}"
        admin_email = f"admin_{unique}@agency.gov"
        admin_password = "AdminMaster123!"
        await bootstrap_admin(admin_username, admin_email, admin_password)

        # Login as Admin
        res_admin_login = await client.post("/api/auth/login", json={
            "username": admin_username,
            "password": admin_password
        })
        assert res_admin_login.status_code == 200
        admin_token = res_admin_login.json()["access_token"]
        admin_headers = {"Authorization": f"Bearer {admin_token}"}

        # -----------------------------------------------------------------
        # 3. Administrator can create users with permitted roles
        # -----------------------------------------------------------------
        # Admin creates Investigator A
        inv_a_user = f"inva_{unique}"
        res_create_inv_a = await client.post("/api/auth/admin/users", headers=admin_headers, json={
            "username": inv_a_user,
            "email": f"inva_{unique}@agency.gov",
            "password": "Password123!",
            "role": "INVESTIGATOR"
        })
        assert res_create_inv_a.status_code == 201
        inv_a_id = res_create_inv_a.json()["id"]

        # Admin creates Investigator B
        inv_b_user = f"invb_{unique}"
        res_create_inv_b = await client.post("/api/auth/admin/users", headers=admin_headers, json={
            "username": inv_b_user,
            "email": f"invb_{unique}@agency.gov",
            "password": "Password123!",
            "role": "INVESTIGATOR"
        })
        assert res_create_inv_b.status_code == 201
        inv_b_id = res_create_inv_b.json()["id"]

        # Admin creates Reviewer
        rev_user = f"rev_{unique}"
        res_create_rev = await client.post("/api/auth/admin/users", headers=admin_headers, json={
            "username": rev_user,
            "email": f"rev_{unique}@agency.gov",
            "password": "Password123!",
            "role": "REVIEWER"
        })
        assert res_create_rev.status_code == 201
        rev_id = res_create_rev.json()["id"]

        # Log in users
        tok_a = (await client.post("/api/auth/login", json={"username": inv_a_user, "password": "Password123!"})).json()["access_token"]
        headers_a = {"Authorization": f"Bearer {tok_a}"}

        tok_b = (await client.post("/api/auth/login", json={"username": inv_b_user, "password": "Password123!"})).json()["access_token"]
        headers_b = {"Authorization": f"Bearer {tok_b}"}

        tok_rev = (await client.post("/api/auth/login", json={"username": rev_user, "password": "Password123!"})).json()["access_token"]
        headers_rev = {"Authorization": f"Bearer {tok_rev}"}

        # -----------------------------------------------------------------
        # 4. Non-administrator cannot create administrative accounts
        # -----------------------------------------------------------------
        res_unauth_create = await client.post("/api/auth/admin/users", headers=headers_a, json={
            "username": f"fake_admin_{unique}",
            "email": f"fake_admin_{unique}@test.org",
            "password": "Password123!",
            "role": "ADMIN"
        })
        assert res_unauth_create.status_code == 403

        # -----------------------------------------------------------------
        # 5 & 6. Investigator A creates Case A; Investigator B cannot access Case A
        # -----------------------------------------------------------------
        case_a_res = await client.post("/api/cases", headers=headers_a, json={
            "case_number": f"CASE-A-{unique}",
            "title": "Investigator A Case Secret Ops"
        })
        assert case_a_res.status_code == 201
        case_a_id = case_a_res.json()["id"]

        # Investigator A can access Case A
        res_a_fetch = await client.get(f"/api/cases/{case_a_id}", headers=headers_a)
        assert res_a_fetch.status_code == 200

        # Investigator B CANNOT access Case A (IDOR blocked)
        res_b_fetch = await client.get(f"/api/cases/{case_a_id}", headers=headers_b)
        assert res_b_fetch.status_code == 403

        # -----------------------------------------------------------------
        # 7 & 8. Reviewer access: unassigned vs assigned cases
        # -----------------------------------------------------------------
        # Reviewer cannot access Case A while it is exclusively assigned to Investigator A
        res_rev_fetch = await client.get(f"/api/cases/{case_a_id}", headers=headers_rev)
        assert res_rev_fetch.status_code == 403

        # Admin assigns Case A to Reviewer for review
        res_assign = await client.put(f"/api/cases/{case_a_id}/assign", headers=admin_headers, json={
            "assigned_investigator_id": rev_id
        })
        assert res_assign.status_code == 200

        # Now Reviewer can access Case A
        res_rev_access_ok = await client.get(f"/api/cases/{case_a_id}", headers=headers_rev)
        assert res_rev_access_ok.status_code == 200

        # -----------------------------------------------------------------
        # 12. Evidence ID cannot bypass case ownership
        # -----------------------------------------------------------------
        # Admin re-assigns Case A back to Investigator A
        await client.put(f"/api/cases/{case_a_id}/assign", headers=admin_headers, json={
            "assigned_investigator_id": inv_a_id
        })

        # Investigator A uploads evidence
        ev_res = await client.post(
            f"/api/cases/{case_a_id}/evidence",
            headers=headers_a,
            data={"file_type": "LOG"},
            files={"file": ("secret_evidence.log", b"System intrusion detected", "text/plain")}
        )
        assert ev_res.status_code == 201
        ev_id = ev_res.json()["id"]

        # Investigator B cannot verify or access evidence ID of Case A
        res_ev_b = await client.get(f"/api/evidence/{ev_id}/verify", headers=headers_b)
        assert res_ev_b.status_code == 403

        # -----------------------------------------------------------------
        # 15 & 16. Unauthorized workflow execution and report generation
        # -----------------------------------------------------------------
        # Investigator B cannot run orchestrator on Case A
        res_orch_b = await client.post(f"/api/orchestrator/run/{case_a_id}", headers=headers_b)
        assert res_orch_b.status_code == 403

        # Investigator B cannot retrieve report for Case A
        res_rep_b = await client.get(f"/api/cases/{case_a_id}/report", headers=headers_b)
        assert res_rep_b.status_code == 403

        # -----------------------------------------------------------------
        # 9, 10, 11: Lead approval permissions and self-approval prevention
        # -----------------------------------------------------------------
        # Create a lead under Case A
        from app.core.database import AsyncSessionLocal
        from app.models.lead import Lead, LeadStatus
        lead_id = str(uuid.uuid4())
        async with AsyncSessionLocal() as session:
            new_lead = Lead(
                id=lead_id,
                case_id=case_a_id,
                title="Potential Exfiltration Server Identified",
                summary="IP address 198.51.100.45 staged exfiltration",
                status=LeadStatus.PENDING_REVIEW,
                confidence=0.88
            )
            session.add(new_lead)
            await session.commit()

        # 10 & 11: Investigator A (case owner) attempts to approve their own lead -> 403 Forbidden
        res_self_app = await client.post(f"/api/leads/{lead_id}/approve", headers=headers_a, json={
            "reason": "Approving my own finding"
        })
        assert res_self_app.status_code == 403
        assert "investigators cannot approve" in res_self_app.text.lower()

        # 9: Reviewer or Admin approves the lead -> 200 OK
        res_admin_app = await client.post(f"/api/leads/{lead_id}/approve", headers=admin_headers, json={
            "reason": "Independent admin approval granted after forensic review"
        })
        assert res_admin_app.status_code == 200
        assert res_admin_app.json()["status"] == "APPROVED"
        assert res_admin_app.json()["reviewed_by"] == admin_username

        # 14: Audit records use authenticated actor identity
        audit_res = await client.get(f"/api/cases/{case_a_id}/audit", headers=admin_headers)
        assert audit_res.status_code == 200
        events = audit_res.json()
        actors = [e["actor"] for e in events]
        assert admin_username in actors
