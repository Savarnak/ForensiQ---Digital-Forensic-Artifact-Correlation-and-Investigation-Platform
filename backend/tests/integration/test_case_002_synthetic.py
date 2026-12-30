import pytest
from httpx import AsyncClient, ASGITransport
from app.main import app
from app.core.database import init_db

@pytest.mark.asyncio
async def test_load_synthetic_case_002_endpoint():
    """Validates the synthetic Case 002 (Citadel) initialization and evidence ingestion."""
    await init_db()
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        res = await client.post("/api/cases/synthetic/case_002")
        assert res.status_code == 201, f"Failed to load synthetic case 002: {res.text}"
        data = res.json()
        assert data["case_number"] == "CASE-2026-SYNTH-002"
        case_id = data["id"]

        # Verify ingested evidence files
        ev_res = await client.get(f"/api/cases/{case_id}/evidence")
        assert ev_res.status_code == 200
        ev_payload = ev_res.json()
        ev_items = ev_payload["items"] if isinstance(ev_payload, dict) and "items" in ev_payload else ev_payload
        assert len(ev_items) >= 4
        fnames = [e["file_name"] for e in ev_items]
        assert "auth.log" in fnames
        assert "bash_history.txt" in fnames
        assert "network_conns.csv" in fnames
        assert "users_accounts.csv" in fnames
        assert "threat_intel.json" in fnames

        # Verify initial audit trail
        audit_res = await client.get(f"/api/cases/{case_id}/audit")
        assert audit_res.status_code == 200
        audit_events = audit_res.json()
        assert len(audit_events) >= 5

        # Verify hash chain
        verify_res = await client.get(f"/api/cases/{case_id}/audit/verify")
        assert verify_res.status_code == 200
        assert verify_res.json()["verified"] is True
