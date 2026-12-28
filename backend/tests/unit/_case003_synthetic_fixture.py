"""
Reusable synthetic Case 003 test fixture builder for isolated temporary SQLite databases.

IMPORTANT: This creates SYNTHETIC test data ONLY inside pytest's tmp_path.
It never reads or writes argus_local.db, production Neon PostgreSQL, or S3.
Synthetic contract tests must NOT be reported as real Case 003 benchmark validation.
"""
import hashlib
import uuid
from datetime import datetime, timedelta
from pathlib import Path

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.core.database import Base
from app.models.audit import AuditEvent
from app.models.case import Case
from app.models.entity import Entity
from app.models.evidence import Evidence
from app.models.run import InvestigationRun
from app.models.lead import Lead, LeadStatus
from app.models.relationship import Relationship
from app.services.audit_service import AuditService, GENESIS_HASH

CASE_003_ID = "f33a71b9-4ab2-4572-859f-8ac27ff7cd9a"
CASE_003_NUMBER = "CASE-2026-UBUNTU-BENCHMARK-003"


def build_synthetic_case003_sqlite(tmp_path: Path) -> Path:
    """Builds a self-contained synthetic Case 003 SQLite DB + 36 real files inside tmp_path."""
    db_path = tmp_path / "synthetic_case003_source.db"
    ev_dir = tmp_path / "synthetic_case003_evidence"
    ev_dir.mkdir(parents=True, exist_ok=True)

    sync_engine = create_engine(f"sqlite:///{db_path.as_posix()}")
    Base.metadata.create_all(sync_engine)
    SessionLocal = sessionmaker(bind=sync_engine)
    base_ts = datetime(2026, 9, 11, 9, 0, 0, 123456)

    with SessionLocal() as session:
        session.add(
            Case(
                id=CASE_003_ID,
                case_number=CASE_003_NUMBER,
                title="Synthetic Case 003 Benchmark Fixture",
                description="Isolated synthetic fixture matching Case 003 schema contract.",
                case_profile="LINUX_BENCHMARK_003",
                status="ACTIVE",
                created_at=base_ts,
                updated_at=base_ts,
            )
        )

        # 36 real synthetic evidence files with matching SHA-256 hashes
        ev_ids = []
        for i in range(36):
            eid = str(uuid.uuid5(uuid.NAMESPACE_URL, f"forensiq:synth:case003:ev:{i}"))
            ev_ids.append(eid)
            fname = "auth.log" if i == 0 else (".bash_history" if i == 1 else f"artifact_{i:02d}.log")
            fpath = ev_dir / f"{eid}_{fname}"
            content = (
                f"Sep 11 09:12:{i:02d} ubuntu sshd[1200]: Accepted password for student from 192.168.1.50 port {50000 + i} ssh2\n"
            ).encode("utf-8")
            fpath.write_bytes(content)
            sha = hashlib.sha256(content).hexdigest()
            session.add(
                Evidence(
                    id=eid,
                    case_id=CASE_003_ID,
                    file_name=fname,
                    file_path=str(fpath),
                    file_type="LOG",
                    mime_type="text/plain",
                    hash_sha256=sha,
                    file_size_bytes=str(len(content)),
                    uploaded_at=base_ts + timedelta(seconds=i),
                    extracted_metadata={"original_relative_path": f"var/log/{fname}"},
                )
            )

        # 81 entities (including student, sudo, 192.168.1.50)
        ent_specs = [
            ("student", "ACCOUNT"),
            ("sudo", "GROUP"),
            ("192.168.1.50", "IP_ADDRESS"),
        ] + [(f"entity_{i:02d}", "FILE") for i in range(3, 81)]
        ent_ids = {}
        for idx, (name, etype) in enumerate(ent_specs):
            eid = str(uuid.uuid5(uuid.NAMESPACE_URL, f"forensiq:synth:case003:ent:{idx}"))
            ent_ids[name] = eid
            session.add(
                Entity(
                    id=eid,
                    case_id=CASE_003_ID,
                    name=name,
                    entity_type=etype,
                    identifier=f"ENT-{idx:03d}",
                    properties={"source": "synthetic"},
                    created_at=base_ts + timedelta(seconds=idx),
                )
            )

        # 65 relationships (including student -> sudo MEMBER_OF, student -> 192.168.1.50 TARGETED_REMOTE_HOST)
        rel_specs = [
            ("student", "sudo", "MEMBER_OF", "OBSERVED", "HIGH"),
            ("student", "192.168.1.50", "TARGETED_REMOTE_HOST", "INFERRED", "MODERATE"),
        ] + [
            (f"entity_{(i % 78) + 3:02d}", f"entity_{((i + 1) % 78) + 3:02d}", "ASSOCIATED_WITH", "OBSERVED", "HIGH")
            for i in range(63)
        ]
        for idx, (src, tgt, rtype, cls_label, conf_lvl) in enumerate(rel_specs):
            rid = str(uuid.uuid5(uuid.NAMESPACE_URL, f"forensiq:synth:case003:rel:{idx}"))
            session.add(
                Relationship(
                    id=rid,
                    case_id=CASE_003_ID,
                    source_entity_id=ent_ids[src],
                    target_entity_id=ent_ids[tgt],
                    relationship_type=rtype,
                    confidence=0.9,
                    properties={
                        "classification": cls_label,
                        "confidence_level": conf_lvl,
                        "supporting_evidence": ["auth.log"],
                        "source_evidence_id": ev_ids[0],
                    },
                    created_at=base_ts + timedelta(seconds=idx),
                )
            )

        # 1 completed investigation run so /orchestrator/results returns knowledge_graph
        session.add(
            InvestigationRun(
                id=str(uuid.uuid5(uuid.NAMESPACE_URL, "forensiq:synth:case003:run:0")),
                case_id=CASE_003_ID,
                status="COMPLETED",
                created_at=base_ts,
                completed_at=base_ts + timedelta(seconds=30),
                summary="Synthetic benchmark run fixture",
            )
        )

        # 5 leads
        for i in range(5):
            lid = str(uuid.uuid5(uuid.NAMESPACE_URL, f"forensiq:synth:case003:lead:{i}"))
            session.add(
                Lead(
                    id=lid,
                    case_id=CASE_003_ID,
                    title=f"Synthetic Lead {i + 1}",
                    summary=f"Synthetic summary {i + 1}",
                    priority="MEDIUM",
                    status=LeadStatus.PENDING_REVIEW,
                    confidence=0.85,
                    supporting_evidence_ids=[ev_ids[0]],
                    supporting_findings=[],
                    reasoning_factors=[],
                    reasoning_chain=[],
                    next_recommended_actions=["Verify manually"],
                    analysis_details={},
                    disclaimer="Investigative aid only.",
                    created_at=base_ts + timedelta(minutes=i),
                )
            )

        # 213 audit events: 186 legacy unchained + 27 valid chained
        for i in range(186):
            aid = str(uuid.uuid5(uuid.NAMESPACE_URL, f"forensiq:synth:case003:audit:leg:{i}"))
            session.add(
                AuditEvent(
                    id=aid,
                    case_id=CASE_003_ID,
                    sequence_number=0,
                    event_type="LEGACY_EVENT",
                    actor="FORENSIQ_SYSTEM",
                    details={"idx": i},
                    timestamp=base_ts + timedelta(seconds=i),
                    previous_hash=None,
                    current_hash="",
                )
            )

        prev = GENESIS_HASH
        for i in range(1, 28):
            aid = str(uuid.uuid5(uuid.NAMESPACE_URL, f"forensiq:synth:case003:audit:ch:{i}"))
            ts = base_ts + timedelta(minutes=10, seconds=i)
            details = {"idx": i}
            curr = AuditService.compute_record_hash(
                sequence_number=i,
                case_id=CASE_003_ID,
                event_type="CHAINED_EVENT",
                actor="FORENSIQ_SYSTEM",
                timestamp_str=ts.isoformat(),
                details=details,
                previous_hash=prev,
            )
            session.add(
                AuditEvent(
                    id=aid,
                    case_id=CASE_003_ID,
                    sequence_number=i,
                    event_type="CHAINED_EVENT",
                    actor="FORENSIQ_SYSTEM",
                    details=details,
                    timestamp=ts,
                    previous_hash=prev,
                    current_hash=curr,
                )
            )
            prev = curr

        session.commit()

    sync_engine.dispose()
    return db_path
