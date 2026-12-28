"""
Unit tests for Phase 8D, Milestone 6B supplemental ingestion safety:
- All 4 RESTRICTED_LOCAL_ONLY files (SAM, SAM.LOG, smdata.dat, AGENT.INI) excluded from upload plan
- SHA-256 mismatch detected and reported
- Missing local file detected and reported
- Case-scoped S3 key isolation enforced (Case 004 prefix only, never Case 003)
- Idempotent repeated planning produces identical counts/keys
"""
from __future__ import annotations

import hashlib
from pathlib import Path

from scripts.ingest_case004_supplemental_m6b import (
    CASE_004_UUID,
    RESTRICTED_NAMES,
    build_ingestion_plan,
)


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def test_restricted_files_always_excluded_even_if_marked_approved(tmp_path: Path):
    entries = []
    for name in sorted(RESTRICTED_NAMES):
        f = tmp_path / name
        content = f"fake-{name}".encode()
        f.write_bytes(content)
        entries.append({
            "evidence_id": f"WSUP-{name.upper()}",
            "original_forensic_source_path": name,
            "file_size_bytes": len(content),
            "sha256": _sha(content),
            "cloud_policy": "APPROVED_UPLOAD",  # deliberately wrong to prove hard guard!
            "proposed_s3_key": f"cases/{CASE_004_UUID}/evidence/supplemental_m2b/{name}",
        })

    plan = build_ingestion_plan({"entries": entries}, tmp_path)
    assert plan["upload_count"] == 0
    assert plan["upload_bytes"] == 0
    assert set(plan["restricted_skipped"]) == RESTRICTED_NAMES
    assert plan["metadata_only_count"] == len(RESTRICTED_NAMES)


def test_valid_upload_plan_sha_mismatch_and_idempotency(tmp_path: Path):
    ok_file = tmp_path / "app.pf"
    ok_bytes = b"\x11\x00\x00\x00SCCA"
    ok_file.write_bytes(ok_bytes)

    bad_file = tmp_path / "corrupt.pf"
    bad_file.write_bytes(b"actual-bytes")

    proposal = {
        "entries": [
            {
                "evidence_id": "WSUP-OK",
                "original_forensic_source_path": "app.pf",
                "file_size_bytes": len(ok_bytes),
                "sha256": _sha(ok_bytes),
                "cloud_policy": "APPROVED_UPLOAD",
                "proposed_s3_key": f"cases/{CASE_004_UUID}/evidence/supplemental_m2b/WSUP-OK_app.pf",
            },
            {
                "evidence_id": "WSUP-BAD",
                "original_forensic_source_path": "corrupt.pf",
                "file_size_bytes": 12,
                "sha256": "0" * 64,
                "cloud_policy": "APPROVED_UPLOAD",
                "proposed_s3_key": f"cases/{CASE_004_UUID}/evidence/supplemental_m2b/WSUP-BAD_corrupt.pf",
            },
            {
                "evidence_id": "WSUP-MISS",
                "original_forensic_source_path": "missing.pf",
                "file_size_bytes": 10,
                "sha256": "1" * 64,
                "cloud_policy": "APPROVED_UPLOAD",
                "proposed_s3_key": f"cases/{CASE_004_UUID}/evidence/supplemental_m2b/WSUP-MISS_missing.pf",
            },
        ]
    }
    p1 = build_ingestion_plan(proposal, tmp_path)
    p2 = build_ingestion_plan(proposal, tmp_path)
    assert p1["upload_count"] == 1
    assert p1["upload_plan"][0]["s3_key"].startswith(f"cases/{CASE_004_UUID}/evidence/supplemental_m2b/")
    assert p1["upload_plan"] == p2["upload_plan"]
    assert "SHA_MISMATCH:corrupt.pf" in p1["hash_mismatches"]
    assert "MISSING:missing.pf" in p1["hash_mismatches"]


def test_supplemental_preflight_matches_actual_sqlalchemy_models(tmp_path: Path):
    from sqlalchemy import create_engine
    from sqlalchemy.orm import Session

    from app.core.database import Base
    from app.models.case import Case
    from app.models.lead import Lead, LeadStatus
    from scripts.preflight_case004_supplemental_m6b import inspect_case004_database

    db_file = tmp_path / "isolated_preflight.sqlite"
    engine = create_engine(f"sqlite:///{db_file}")
    Base.metadata.create_all(engine)

    with Session(engine) as sess:
        c = Case(
            id=CASE_004_UUID,
            case_number="CASE-2004-NIST-SCHARDT-004",
            title="Test Case 004",
            case_profile="WINDOWS_SCHARDT_004",
        )
        lead = Lead(
            id="lead-uuid-1",
            case_id=CASE_004_UUID,
            title="Sample Lead",
            summary="Sample summary",
            status=LeadStatus.PENDING_REVIEW,
            analysis_details={"lead_key": "WLEAD-SAMPLE"},
        )
        sess.add_all([c, lead])
        sess.commit()

    report = inspect_case004_database(engine, CASE_004_UUID)
    assert "id" in report["lead_columns_present"]
    assert "lead_key" not in report["lead_columns_present"]
    assert report["database_counts"]["leads"] == 1
    assert report["existing_leads"][0]["id"] == "lead-uuid-1"
    assert report["existing_leads"][0]["lead_key"] == "WLEAD-SAMPLE"
    assert report["existing_leads"][0]["status"] == "PENDING_REVIEW"
    assert report["existing_leads"][0]["reviewed_at"] is None
