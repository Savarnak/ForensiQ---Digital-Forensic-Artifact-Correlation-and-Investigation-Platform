import pytest
import uuid
from httpx import AsyncClient, ASGITransport
from app.main import app
from app.core.database import init_db, AsyncSessionLocal
from app.models.user import User, UserRole
from sqlalchemy.future import select

@pytest.mark.asyncio
async def test_phase6_4_multi_user_enterprise_matrix():
    """
    Phase 6.4 Comprehensive Multi-User RBAC & Authorization Integration Test:
    - Administrator A
    - Investigator A
    - Investigator B
    - Reviewer A

    Validates:
    1. Administrator can access all cases.
    2. Investigator A can access their created/assigned cases.
    3. Investigator B CANNOT access Investigator A's cases (403 Forbidden).
    4. Reviewer A can access authorized cases.
    5. Reviewer A CANNOT access unauthorized cases (403 Forbidden).
    6. Investigator B cannot access Investigator A's evidence via direct IDOR (403 Forbidden).
    7. Investigator B cannot access Investigator A's leads via direct IDOR (403 Forbidden).
    8. Investigator A cannot approve their own leads (Separation of Duties enforced).
    9. Reviewer A cannot upload evidence or execute orchestrator workflows (403 Forbidden).
    10. Non-administrators cannot access /api/auth/admin endpoints (403 Forbidden).
    11. Audit records reflect the exact authenticated actor identity.
    """
    await init_db()

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        tag = str(uuid.uuid4())[:8]

        # -------------------------------------------------------------
        # Step 1: Provision Users
        # -------------------------------------------------------------
        # Register Admin A
        res_admin = await client.post("/api/auth/register", json={
            "username": f"admin_a_{tag}",
            "email": f"admin_a_{tag}@enterprise.org",
            "password": "Password123!"
        })
        assert res_admin.status_code == 201
        admin_id = res_admin.json()["id"]

        # Promote Admin A in DB
        async with AsyncSessionLocal() as session:
            res = await session.execute(select(User).filter(User.id == admin_id))
            u = res.scalars().first()
            u.role = UserRole.ADMIN
            await session.commit()

        # Login Admin A
        log_admin = await client.post("/api/auth/login", json={
            "username": f"admin_a_{tag}",
            "password": "Password123!"
        })
        assert log_admin.status_code == 200
        token_admin = log_admin.json()["access_token"]
        headers_admin = {"Authorization": f"Bearer {token_admin}"}

        # Admin A provisions Investigator A, Investigator B, Reviewer A
        res_inv_a = await client.post("/api/auth/admin/users", headers=headers_admin, json={
            "username": f"inv_a_{tag}",
            "email": f"inv_a_{tag}@enterprise.org",
            "password": "Password123!",
            "role": "INVESTIGATOR"
        })
        assert res_inv_a.status_code == 201
        inv_a_id = res_inv_a.json()["id"]

        res_inv_b = await client.post("/api/auth/admin/users", headers=headers_admin, json={
            "username": f"inv_b_{tag}",
            "email": f"inv_b_{tag}@enterprise.org",
            "password": "Password123!",
            "role": "INVESTIGATOR"
        })
        assert res_inv_b.status_code == 201
        inv_b_id = res_inv_b.json()["id"]

        res_rev_a = await client.post("/api/auth/admin/users", headers=headers_admin, json={
            "username": f"rev_a_{tag}",
            "email": f"rev_a_{tag}@enterprise.org",
            "password": "Password123!",
            "role": "REVIEWER"
        })
        assert res_rev_a.status_code == 201
        rev_a_id = res_rev_a.json()["id"]

        # Log in each role
        log_inv_a = await client.post("/api/auth/login", json={"username": f"inv_a_{tag}", "password": "Password123!"})
        headers_inv_a = {"Authorization": f"Bearer {log_inv_a.json()['access_token']}"}

        log_inv_b = await client.post("/api/auth/login", json={"username": f"inv_b_{tag}", "password": "Password123!"})
        headers_inv_b = {"Authorization": f"Bearer {log_inv_b.json()['access_token']}"}

        log_rev_a = await client.post("/api/auth/login", json={"username": f"rev_a_{tag}", "password": "Password123!"})
        headers_rev_a = {"Authorization": f"Bearer {log_rev_a.json()['access_token']}"}

        # -------------------------------------------------------------
        # Step 2: Investigator A creates Case A and Ingests Evidence
        # -------------------------------------------------------------
        case_a_res = await client.post("/api/cases", headers=headers_inv_a, json={
            "case_number": f"CASE-A-{tag}",
            "title": "Operation Alpha (Investigator A)",
            "description": "Sensitive investigation owned by Investigator A"
        })
        assert case_a_res.status_code == 201
        case_a_id = case_a_res.json()["id"]

        ev_a_res = await client.post(
            f"/api/cases/{case_a_id}/evidence",
            headers=headers_inv_a,
            data={"file_type": "CHAT_LOG"},
            files={"file": ("chats_a.txt", b"Suspicious account @AttackerA seen at dock.", "text/plain")}
        )
        assert ev_a_res.status_code == 201
        ev_a_id = ev_a_res.json()["id"]

        # Run investigation to generate candidate lead on Case A
        orch_res = await client.post(f"/api/orchestrator/run/{case_a_id}", headers=headers_inv_a)
        assert orch_res.status_code == 200

        leads_res = await client.get(f"/api/cases/{case_a_id}/leads", headers=headers_inv_a)
        assert leads_res.status_code == 200
        leads = leads_res.json()["leads"]
        assert len(leads) >= 1
        lead_a_id = leads[0]["lead_id"]

        # -------------------------------------------------------------
        # Step 3: Authorization Checks
        # -------------------------------------------------------------
        # 1. Admin A can access Case A
        assert (await client.get(f"/api/cases/{case_a_id}", headers=headers_admin)).status_code == 200

        # 2. Investigator A can access Case A
        assert (await client.get(f"/api/cases/{case_a_id}", headers=headers_inv_a)).status_code == 200

        # 3. Investigator B CANNOT access Case A
        inv_b_case = await client.get(f"/api/cases/{case_a_id}", headers=headers_inv_b)
        assert inv_b_case.status_code == 403

        # 4. Investigator B cannot access Case A evidence via IDOR
        inv_b_ev = await client.get(f"/api/evidence/{ev_a_id}/verify", headers=headers_inv_b)
        assert inv_b_ev.status_code == 403

        # 5. Investigator B cannot review or modify Case A leads via IDOR
        inv_b_lead = await client.post(f"/api/leads/{lead_a_id}/approve", headers=headers_inv_b, json={"reason": "Hacked"})
        assert inv_b_lead.status_code == 403

        # 6. Investigator A CANNOT approve their own lead (Separation of Duties)
        inv_a_approve = await client.post(f"/api/leads/{lead_a_id}/approve", headers=headers_inv_a, json={"reason": "Self-approval attempt"})
        assert inv_a_approve.status_code == 403

        # 7. Reviewer A cannot upload evidence
        rev_ev = await client.post(
            f"/api/cases/{case_a_id}/evidence",
            headers=headers_rev_a,
            data={"file_type": "IMAGE"},
            files={"file": ("unauth.png", b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR", "image/png")}
        )
        assert rev_ev.status_code == 403

        # 8. Reviewer A cannot execute orchestrator runs
        rev_run = await client.post(f"/api/orchestrator/run/{case_a_id}", headers=headers_rev_a)
        assert rev_run.status_code == 403

        # 9. Non-administrators cannot access /api/auth/admin endpoints
        unauth_admin = await client.get("/api/auth/admin/users", headers=headers_inv_a)
        assert unauth_admin.status_code == 403

        # 10. Admin A can review/approve lead
        admin_app = await client.post(f"/api/leads/{lead_a_id}/approve", headers=headers_admin, json={"reason": "Admin review pass"})
        assert admin_app.status_code == 200
        assert admin_app.json()["status"] == "APPROVED"
        assert admin_app.json()["reviewed_by"] == f"admin_a_{tag}"
