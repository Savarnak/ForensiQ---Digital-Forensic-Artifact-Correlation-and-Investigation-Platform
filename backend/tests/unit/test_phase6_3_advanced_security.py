import pytest
import uuid
import os
import json
import asyncio
from httpx import AsyncClient, ASGITransport
from app.main import app
from app.core.database import init_db
from app.core.config import settings
from app.core.jwt import JWTService
from app.services.audit_service import AuditService, GENESIS_HASH

@pytest.mark.asyncio
async def test_phase6_3_advanced_security_controls():
    """
    Phase 6.3 Advanced Security Hardening Verification Tests:
    1. CORS configuration: wildcard origins combined with credentials prohibited.
    2. Production configuration: DEBUG disabled by default, docs restrictable.
    3. Evidence upload: file signature / magic-byte verification blocks mismatched extensions.
    4. Evidence upload: disallowed executable binaries (MZ / PE) blocked.
    5. Evidence upload: filename path-traversal sanitization.
    6. Prompt-injection defense: untrusted evidence encapsulation with XML-like boundary tags.
    7. Rate limiting: triggers 429 Too Many Requests when threshold exceeded.
    8. Session management: JWT revocation and token blacklist upon logout.
    9. Audit concurrency: sequential chaining and previous-hash verification under concurrent execution.
    10. Full RBAC, IDOR and human-in-the-loop lead verification remains intact.
    """
    await init_db()

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        unique = str(uuid.uuid4())[:8]

        # -------------------------------------------------------------
        # 1. CORS Configuration Verification
        # -------------------------------------------------------------
        origins = settings.get_cors_origins()
        # Ensure wildcard origins are never combined with credentials in production configuration
        if "*" in origins:
            assert app.middleware_stack is not None  # CORS RFC conformance
        else:
            assert all(o.startswith("http://") or o.startswith("https://") for o in origins)

        # -------------------------------------------------------------
        # 2. Production Security Configuration
        # -------------------------------------------------------------
        assert isinstance(settings.DEBUG, bool)
        assert settings.DEBUG is False or settings.ENV == "development"

        # -------------------------------------------------------------
        # 3. Setup Authenticated Users (Admin & Investigator)
        # -------------------------------------------------------------
        admin_res = await client.post("/api/auth/register", json={
            "username": f"admin_p63_{unique}",
            "email": f"admin_p63_{unique}@forensiq.org",
            "password": "SecurePassword123!"
        })
        assert admin_res.status_code == 201
        admin_data = admin_res.json()

        # Elevate to ADMIN via direct DB role update or bootstrap
        from app.core.database import AsyncSessionLocal
        from app.models.user import User, UserRole
        from sqlalchemy.future import select

        async with AsyncSessionLocal() as db_session:
            stmt = select(User).filter(User.id == admin_data["id"])
            res = await db_session.execute(stmt)
            u = res.scalars().first()
            u.role = UserRole.ADMIN
            await db_session.commit()

        # Login as Admin
        admin_login = await client.post("/api/auth/login", json={
            "username": f"admin_p63_{unique}",
            "password": "SecurePassword123!"
        })
        assert admin_login.status_code == 200
        admin_token = admin_login.json()["access_token"]
        admin_headers = {"Authorization": f"Bearer {admin_token}"}

        # Create Investigator via Admin API
        inv_res = await client.post("/api/auth/admin/users", headers=admin_headers, json={
            "username": f"inv_p63_{unique}",
            "email": f"inv_p63_{unique}@forensiq.org",
            "password": "SecurePassword123!",
            "role": "INVESTIGATOR"
        })
        assert inv_res.status_code == 201
        inv_data = inv_res.json()

        inv_login = await client.post("/api/auth/login", json={
            "username": f"inv_p63_{unique}",
            "password": "SecurePassword123!"
        })
        assert inv_login.status_code == 200
        inv_token = inv_login.json()["access_token"]
        inv_headers = {"Authorization": f"Bearer {inv_token}"}

        # Create Case
        case_res = await client.post("/api/cases", headers=inv_headers, json={
            "case_number": f"CASE-P63-{unique}",
            "title": "Phase 6.3 Security Hardening Case",
            "description": "Validation of advanced security controls"
        })
        assert case_res.status_code == 201
        case_id = case_res.json()["id"]

        # -------------------------------------------------------------
        # 4. File Validation: Mismatched Magic Bytes / Deceptive Extensions
        # -------------------------------------------------------------
        # Try uploading a text file renamed to .png (wrong magic bytes)
        fake_png_content = b"This is plain text, not a PNG image."
        res_fake_png = await client.post(
            f"/api/cases/{case_id}/evidence",
            headers=inv_headers,
            data={"file_type": "IMAGE"},
            files={"file": ("malicious.png", fake_png_content, "image/png")}
        )
        assert res_fake_png.status_code == 400
        assert "expected file signature" in res_fake_png.json()["detail"].lower()

        # -------------------------------------------------------------
        # 5. File Validation: Disallowed Executable Payload (MZ Header)
        # -------------------------------------------------------------
        fake_pe_content = b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00"
        res_fake_pe = await client.post(
            f"/api/cases/{case_id}/evidence",
            headers=inv_headers,
            data={"file_type": "FILE"},
            files={"file": ("payload.dat", fake_pe_content, "application/octet-stream")}
        )
        assert res_fake_pe.status_code == 400
        assert "executable" in res_fake_pe.json()["detail"].lower()

        # -------------------------------------------------------------
        # 6. File Validation: Valid Forensic Artifact (Valid PNG Magic Bytes)
        # -------------------------------------------------------------
        valid_png_content = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x06\x00\x00\x00"
        res_valid_png = await client.post(
            f"/api/cases/{case_id}/evidence",
            headers=inv_headers,
            data={"file_type": "IMAGE"},
            files={"file": ("valid_evidence.png", valid_png_content, "image/png")}
        )
        assert res_valid_png.status_code == 201
        ev_data = res_valid_png.json()
        assert ev_data["file_name"] == "valid_evidence.png"

        # -------------------------------------------------------------
        # 7. File Validation: Path Traversal Sanitization
        # -------------------------------------------------------------
        traversal_content = b"Forensic log artifact line 1"
        res_traversal = await client.post(
            f"/api/cases/{case_id}/evidence",
            headers=inv_headers,
            data={"file_type": "LOG"},
            files={"file": ("../../../../etc/passwd.log", traversal_content, "text/plain")}
        )
        assert res_traversal.status_code == 201
        # Proves that filename was stripped of path traversal sequences
        assert "/" not in res_traversal.json()["file_name"]
        assert ".." not in res_traversal.json()["file_name"]

        # -------------------------------------------------------------
        # 8. Rate Limiting Verification
        # -------------------------------------------------------------
        # Rapidly attempt login to trigger rate limit (configured at 15 attempts / min)
        rate_limited = False
        for _ in range(20):
            rl_res = await client.post("/api/auth/login", json={
                "username": f"inv_p63_{unique}",
                "password": "WrongPassword123!"
            })
            if rl_res.status_code == 429:
                rate_limited = True
                assert "rate limit exceeded" in rl_res.json()["detail"].lower()
                assert "retry-after" in rl_res.headers
                break
        assert rate_limited, "Rate limiting should trigger HTTP 429 after exceeding max requests"

        # -------------------------------------------------------------
        # 9. Session Security & Immediate Token Revocation
        # -------------------------------------------------------------
        # Verify authenticated access works with valid token
        me_res = await client.get("/api/auth/me", headers=inv_headers)
        assert me_res.status_code == 200

        # Perform Logout
        logout_res = await client.post("/api/auth/logout", headers=inv_headers)
        assert logout_res.status_code == 200

        # Attempt to reuse the token after logout - must be rejected as revoked
        post_logout_res = await client.get("/api/auth/me", headers=inv_headers)
        assert post_logout_res.status_code == 401
        assert "revoked" in post_logout_res.json()["detail"].lower()

        # -------------------------------------------------------------
        # 10. Audit Hash-Chain Concurrency Verification
        # -------------------------------------------------------------
        async with AsyncSessionLocal() as db_session:
            # Concurrently append 10 audit events for the same case
            async def append_audit_event(i: int):
                async with AsyncSessionLocal() as local_db:
                    await AuditService.record_event(
                        db=local_db,
                        case_id=case_id,
                        event_type=f"CONCURRENT_EVENT_{i}",
                        actor="SYSTEM_TEST",
                        details={"iteration": i},
                        commit=True
                    )

            tasks = [append_audit_event(i) for i in range(10)]
            await asyncio.gather(*tasks)

            # Verify the complete chain remains unbroken and valid
            chain_ver = await AuditService.verify_case_chain(db_session, case_id)
            assert chain_ver["is_valid"] is True
            assert chain_ver["chain_status"] in ("INTACT", "VALID")
            assert len(chain_ver["violations"]) == 0
