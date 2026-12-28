"""
Isolated End-to-End Transactional Ingestion Tests (Phase 8D, Milestone 6B Stage 2A).

Uses actual SQLAlchemy models (Base.metadata.create_all) on temporary SQLite
and a mocked S3 client. Zero production connections.
"""
from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Dict

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from app.core.database import Base
from app.models.case import Case
from app.models.evidence import Evidence
from app.models.finding import Finding
from app.models.lead import Lead, LeadStatus
from app.models.run import InvestigationRun
from scripts.ingest_case004_supplemental_m6b import (
    CASE_004_UUID,
    apply_supplemental_ingestion,
)

CASE_003_UUID = "f33a71b9-4ab2-4572-859f-8ac27ff7cd9a"


class _FakeS3:
    def __init__(self, fail_on_put: int | None = None) -> None:
        self.objects: Dict[str, bytes] = {}
        self.put_calls = 0
        self.deleted: list[str] = []
        self.fail_on_put = fail_on_put

    def head_object(self, Bucket: str, Key: str):
        if Key not in self.objects:
            raise FileNotFoundError(Key)
        return {"ContentLength": len(self.objects[Key])}

    def put_object(self, Bucket: str, Key: str, Body: bytes, Metadata=None):
        self.put_calls += 1
        if self.fail_on_put is not None and self.put_calls == self.fail_on_put:
            raise RuntimeError("Simulated S3 outage")
        self.objects[Key] = Body

    def delete_object(self, Bucket: str, Key: str):
        self.objects.pop(Key, None)
        self.deleted.append(Key)


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _seed_db(tmp_path: Path):
    engine = create_engine(f"sqlite:///{tmp_path / 'e2e.sqlite'}")
    Base.metadata.create_all(engine)
    with Session(engine) as sess:
        sess.add_all([
            Case(id=CASE_003_UUID, case_number="CASE-2026-UBUNTU-BENCHMARK-003", title="Case 003", case_profile="LINUX_BENCHMARK_003"),
            Case(id=CASE_004_UUID, case_number="CASE-2004-NIST-SCHARDT-004", title="Case 004", case_profile="WINDOWS_SCHARDT_004"),
            Evidence(id="c3-ev-1", case_id=CASE_003_UUID, file_name="auth.log", file_path="cases/c3/auth.log", file_type="LOG"),
            Lead(
                id="existing-lead-1",
                case_id=CASE_004_UUID,
                title="Remote file:// host",
                summary="Existing lead",
                status=LeadStatus.NEEDS_MORE_ANALYSIS,
                reviewed_by="testu",
                analysis_details={"lead_key": "WLEAD-3DFD1A57419D"},
            ),
        ])
        sess.commit()
    return engine


def _make_proposal(tmp_path: Path):
    ok1 = tmp_path / "app1.pf"
    ok2 = tmp_path / "app2.pf"
    sam = tmp_path / "SAM"
    ok1.write_bytes(b"pf-one-bytes")
    ok2.write_bytes(b"pf-two-bytes")
    sam.write_bytes(b"secret-sam-bytes")
    return {
        "entries": [
            {
                "evidence_id": "WSUP-1",
                "original_forensic_source_path": "app1.pf",
                "file_size_bytes": 12,
                "sha256": _sha(b"pf-one-bytes"),
                "artifact_classification": "WINDOWS_XP_PREFETCH",
                "cloud_policy": "APPROVED_UPLOAD",
                "proposed_s3_key": f"cases/{CASE_004_UUID}/evidence/supplemental_m2b/WSUP-1_app1.pf",
            },
            {
                "evidence_id": "WSUP-2",
                "original_forensic_source_path": "app2.pf",
                "file_size_bytes": 12,
                "sha256": _sha(b"pf-two-bytes"),
                "artifact_classification": "WINDOWS_XP_PREFETCH",
                "cloud_policy": "APPROVED_UPLOAD",
                "proposed_s3_key": f"cases/{CASE_004_UUID}/evidence/supplemental_m2b/WSUP-2_app2.pf",
            },
            {
                "evidence_id": "WSUP-SAM",
                "original_forensic_source_path": "SAM",
                "file_size_bytes": 16,
                "sha256": _sha(b"secret-sam-bytes"),
                "artifact_classification": "REGISTRY_HIVES",
                "cloud_policy": "APPROVED_UPLOAD",  # hard-blocked anyway!
                "proposed_s3_key": f"cases/{CASE_004_UUID}/evidence/supplemental_m2b/WSUP-SAM_SAM",
            },
        ]
    }


def test_e2e_initial_ingestion_idempotency_and_preservation(tmp_path: Path):
    engine = _seed_db(tmp_path)
    s3 = _FakeS3()
    proposal = _make_proposal(tmp_path)
    m3 = {
        "supporting_findings": [{"finding_id": "WFND-1", "title": "SID match"}],
        "activities": [{"activity_id": "WACT-1", "action": "PREFETCH"}],
        "hypotheses": [{"hypothesis_id": "WHYP-1", "statement": "Hyp"}],
        "leads": [{
            "lead_id": "WLEAD-B3ACA654EF0865",
            "title": "Install/Exec/Cleanup",
            "plain_language_summary": "Lifecycle",
            "supporting_evidence_ids": ["WSUP-1"],
            "supporting_record_ids": ["WREC-1"],
            "supporting_relationship_ids": ["WREL-1"],
            "supporting_activity_ids": ["WACT-1"],
        }],
    }

    j1 = apply_supplemental_ingestion(engine=engine, s3_client=s3, bucket_name="b", proposal=proposal, supp_root=tmp_path, m3_bundle=m3)
    assert j1["status"] == "COMPLETED"
    assert len(j1["newly_uploaded_s3_keys"]) == 2
    assert len(s3.objects) == 2  # SAM strictly excluded!

    # Second run => 100% idempotent (0 new uploads, 0 new DB rows)
    j2 = apply_supplemental_ingestion(engine=engine, s3_client=s3, bucket_name="b", proposal=proposal, supp_root=tmp_path, m3_bundle=m3)
    assert j2["status"] == "ALREADY_EXISTS_SKIPPED"
    assert len(j2["newly_uploaded_s3_keys"]) == 0
    assert j2["db_rows_inserted"] == {"evidence": 0, "findings": 0, "leads": 0, "investigation_runs": 0}

    with Session(engine) as sess:
        # Case 003 untouched
        assert len(sess.execute(select(Evidence).where(Evidence.case_id == CASE_003_UUID)).all()) == 1
        # Existing Case 004 reviewed lead untouched!
        ex_lead = sess.get(Lead, "existing-lead-1")
        assert ex_lead.status == LeadStatus.NEEDS_MORE_ANALYSIS
        assert ex_lead.reviewed_by == "testu"
        # SAM stored metadata-only with empty file_path
        c4_evs = sess.execute(select(Evidence).where(Evidence.case_id == CASE_004_UUID)).scalars().all()
        sam_ev = next(e for e in c4_evs if e.file_name == "SAM")
        assert sam_ev.file_path == ""
        assert sam_ev.extracted_metadata["storage_policy"] == "RESTRICTED_LOCAL_ONLY"
        # New lead persisted with explicit references
        assert len(sess.execute(select(Lead).where(Lead.case_id == CASE_004_UUID)).all()) == 2
        assert len(sess.execute(select(Finding).where(Finding.case_id == CASE_004_UUID)).all()) == 3
        assert len(sess.execute(select(InvestigationRun).where(InvestigationRun.case_id == CASE_004_UUID)).all()) == 1


def test_partial_s3_failure_triggers_compensation(tmp_path: Path):
    engine = _seed_db(tmp_path)
    s3 = _FakeS3(fail_on_put=2)
    proposal = _make_proposal(tmp_path)
    with pytest.raises(RuntimeError, match="Simulated S3 outage"):
        apply_supplemental_ingestion(engine=engine, s3_client=s3, bucket_name="b", proposal=proposal, supp_root=tmp_path)
    assert len(s3.objects) == 0  # First uploaded object compensated/deleted!
    assert len(s3.deleted) == 1


def test_manifest_fingerprint_mismatch_aborts(tmp_path: Path):
    engine = _seed_db(tmp_path)
    s3 = _FakeS3()
    with pytest.raises(ValueError, match="fingerprint mismatch"):
        apply_supplemental_ingestion(
            engine=engine,
            s3_client=s3,
            bucket_name="b",
            proposal=_make_proposal(tmp_path),
            supp_root=tmp_path,
            expected_proposal_sha256="deadbeef",
            raw_proposal_bytes=b"{}",
        )
    assert len(s3.objects) == 0


def test_db_failure_compensates_new_s3_and_preserves_preexisting(tmp_path: Path):
    engine = _seed_db(tmp_path)
    s3 = _FakeS3()
    proposal = _make_proposal(tmp_path)
    # Pre-seed first object as ALREADY existing in S3
    pre_key = proposal["entries"][0]["proposed_s3_key"]
    s3.objects[pre_key] = b"pf-one-bytes"

    # Inject malformed Finding payload that triggers DB error (non-dict/missing id)
    bad_m3 = {"activities": [{"missing_activity_id": True}]}
    with pytest.raises(KeyError):
        apply_supplemental_ingestion(engine=engine, s3_client=s3, bucket_name="b", proposal=proposal, supp_root=tmp_path, m3_bundle=bad_m3)

    # Pre-existing object MUST survive; newly uploaded object MUST be compensated/deleted!
    assert pre_key in s3.objects
    assert proposal["entries"][1]["proposed_s3_key"] not in s3.objects
    with Session(engine) as sess:
        assert len(sess.execute(select(Evidence).where(Evidence.case_id == CASE_004_UUID)).all()) == 0


def test_persists_relationships_chains_historical_ai_and_telemetry(tmp_path: Path):
    engine = _seed_db(tmp_path)
    s3 = _FakeS3()
    m3 = {
        "activities": [{"activity_id": "WACT-1", "action": "PREFETCH"}],
        "relationships": [{"relationship_id": "WREL-1", "observation_status": "OBSERVED_EXACT_IDENTIFIER"}],
        "activity_chains": [{"chain_id": "WCHN-1", "title": "Chain"}],
        "supporting_findings": [{"finding_id": "WFND-1", "title": "SID"}],
        "hypotheses": [{"hypothesis_id": "WHYP-1", "statement": "Det"}],
        "historical_ai_hypotheses": [{
            "source_run_label": "M4C.2",
            "statement": "Historical Gemini synthesis",
            "claim_verification": {"status": "PARTIALLY_SUPPORTED"},
        }],
        "agent_telemetry": [{"agent_name": "ActivityReconstructionAgent", "milestone": "M6B"}],
    }
    j = apply_supplemental_ingestion(engine=engine, s3_client=s3, bucket_name="b", proposal=_make_proposal(tmp_path), supp_root=tmp_path, m3_bundle=m3)
    assert j["db_rows_inserted"]["findings"] == 7
    with Session(engine) as sess:
        ftypes = {f.finding_type for f in sess.execute(select(Finding).where(Finding.case_id == CASE_004_UUID)).scalars().all()}
        assert ftypes == {
            "RECONSTRUCTED_ACTIVITY",
            "ACTIVITY_RELATIONSHIP",
            "ACTIVITY_CHAIN",
            "SUPPORTING_FINDING",
            "DETERMINISTIC_HYPOTHESIS",
            "HISTORICAL_AI_HYPOTHESIS",
            "AGENT_TELEMETRY",
        }


def test_bundle_fingerprint_mismatch_and_audit_service_hash_chain(tmp_path: Path):
    from app.models.audit import AuditEvent
    from app.services.audit_service import AuditService

    engine = _seed_db(tmp_path)
    s3 = _FakeS3()
    with pytest.raises(ValueError, match="Bundle fingerprint mismatch"):
        apply_supplemental_ingestion(
            engine=engine,
            s3_client=s3,
            bucket_name="b",
            proposal=_make_proposal(tmp_path),
            supp_root=tmp_path,
            expected_bundle_sha256="badhash",
            raw_bundle_bytes=b'{"activities":[]}',
        )
    assert len(s3.objects) == 0

    # Valid run produces AuditEvent matching AuditService.compute_record_hash exactly
    apply_supplemental_ingestion(engine=engine, s3_client=s3, bucket_name="b", proposal=_make_proposal(tmp_path), supp_root=tmp_path)
    with Session(engine) as sess:
        ev = sess.execute(select(AuditEvent).where(AuditEvent.case_id == CASE_004_UUID)).scalars().first()
        assert ev is not None
        expected = AuditService.compute_record_hash(
            sequence_number=ev.sequence_number,
            case_id=ev.case_id,
            event_type=ev.event_type,
            actor=ev.actor,
            timestamp_str=ev.timestamp.isoformat(),
            details=ev.details,
            previous_hash=ev.previous_hash,
        )
        assert ev.current_hash == expected
