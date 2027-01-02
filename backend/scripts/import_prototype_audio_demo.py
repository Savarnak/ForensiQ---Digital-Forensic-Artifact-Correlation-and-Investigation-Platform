"""
Phase D4.2 — Minimal, idempotent prototype audio demo importer.

Imports:
1. Genuine recorded Tamil audio analysis (separate case CASE-PROTO-AUDIO-DEMO-001):
   - Audio:  models/test_samples/tamil_sample_16k.wav
   - Report: models/test_samples/forensiq_audio_report_94c9a92e.json
   - Preserves verbatim transcript, timestamps, speaker segment, AST scores/windows,
     model provenance, warnings, and records original_analysis_id.
   - Blocked for non-SQLite --apply unless --confirm-media-rights is passed because
     source consent/redistribution permissions for tamil_sample_16k.wav are not
     documented locally.

2. Synthetic cross-modal Demo B (separate case CASE-PROTO-SYNTH-CROSSMODAL-002):
   - Audio:  data/synthetic/demo_audio_evidence.wav (placeholder, NOT Tamil audio)
   - Text:   synthetic demo_b_chat.txt containing alice@example.com
   - Explicitly labelled as SYNTHETIC_FIXTURE_NOT_MODEL_OUTPUT.

Dry-run is the default. Never executes AI models, never downloads assets, and never
touches Case 003 or Case 004.
"""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import io
import json
import os
import sys
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Optional

from fastapi import UploadFile
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.datastructures import Headers

SCRIPT_DIR = Path(__file__).resolve().parent
BACKEND_DIR = SCRIPT_DIR.parent
REPO_ROOT = BACKEND_DIR.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.core.config import settings
from app.core.database import AsyncSessionLocal, Base, engine, verify_required_schema
from app.models.audio_evidence import AudioAnalysis
from app.models.case import Case, CaseStatus
from app.models.entity import Entity
from app.models.evidence import Evidence
from app.models.user import User, UserRole
from app.services.audit_service import AuditService
from app.services.evidence_service import EvidenceService

EXPECTED_TAMIL_SHA256 = "D082882A1C21FBD55B3EFE2DEA54E67C042D9F6F35221AF95017A71D0631D0DD"

GENUINE_CASE_NUMBER = "CASE-PROTO-AUDIO-DEMO-001"
SYNTHETIC_CASE_NUMBER = "CASE-PROTO-SYNTH-CROSSMODAL-002"

DEFAULT_TAMIL_WAV = REPO_ROOT / "models" / "test_samples" / "tamil_sample_16k.wav"
DEFAULT_TAMIL_REPORT = REPO_ROOT / "models" / "test_samples" / "forensiq_audio_report_94c9a92e.json"
DEFAULT_SYNTHETIC_WAV = REPO_ROOT / "data" / "synthetic" / "demo_audio_evidence.wav"


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest().upper()


def _parse_iso_naive_utc(raw: Optional[str]) -> Optional[datetime]:
    if not raw:
        return None
    cleaned = raw.replace("Z", "+00:00")
    dt = datetime.fromisoformat(cleaned)
    return dt.replace(tzinfo=None)


def _load_and_verify_genuine_bundle(wav_path: Path, report_path: Path) -> Dict[str, Any]:
    if not wav_path.is_file():
        raise FileNotFoundError(f"Missing genuine audio file: {wav_path}")
    if not report_path.is_file():
        raise FileNotFoundError(f"Missing recorded analysis report: {report_path}")

    actual_sha = _sha256_file(wav_path)
    report = json.loads(report_path.read_text(encoding="utf-8"))
    report_ev = report.get("evidence") or {}
    report_sha = str(report_ev.get("hash_sha256") or "").strip().upper()

    if actual_sha != EXPECTED_TAMIL_SHA256:
        raise ValueError(
            f"SHA-256 mismatch for {wav_path.name}: actual={actual_sha}, expected={EXPECTED_TAMIL_SHA256}"
        )
    if report_sha != actual_sha:
        raise ValueError(
            f"Report evidence hash mismatch: report={report_sha}, audio={actual_sha}"
        )

    prov = report.get("analysis_provenance") or {}
    orig_id = str(prov.get("analysis_id") or "").strip()
    if not orig_id:
        raise ValueError("Recorded report is missing analysis_provenance.analysis_id")

    return {
        "audio_sha256": actual_sha,
        "audio_size": wav_path.stat().st_size,
        "original_analysis_id": orig_id,
        "report": report,
    }


async def _get_or_create_case(
    db: AsyncSession,
    owner: User,
    case_number: str,
    title: str,
    description: str,
    audit_source: str,
    apply: bool,
) -> tuple[Optional[Case], bool]:
    existing = (
        await db.execute(select(Case).filter(Case.case_number == case_number))
    ).scalars().first()
    if existing:
        return existing, False
    if not apply:
        return None, True

    case = Case(
        id=str(uuid.uuid4()),
        case_number=case_number,
        title=title,
        description=description,
        status=CaseStatus.ACTIVE,
        created_by_id=owner.id,
        assigned_investigator_id=owner.id,
    )
    db.add(case)
    await db.flush()
    await AuditService.record_event(
        db=db,
        case_id=case.id,
        event_type="CASE_CREATED",
        actor=owner.username,
        details={"case_number": case_number, "source": audit_source},
    )
    return case, True


async def _get_or_upload_evidence(
    db: AsyncSession,
    case: Case,
    file_name: str,
    file_bytes: bytes,
    file_type: str,
    sha_upper: str,
    metadata: Dict[str, Any],
    content_type: str = "application/octet-stream",
    created_objects: Optional[list[Dict[str, str]]] = None,
) -> tuple[Evidence, bool]:
    existing = (
        await db.execute(
            select(Evidence).filter(
                Evidence.case_id == case.id,
                Evidence.file_name == file_name,
            )
        )
    ).scalars().first()
    if existing:
        existing_sha = (existing.hash_sha256 or "").strip().upper()
        if existing_sha != sha_upper:
            raise ValueError(
                f"Existing evidence '{file_name}' in {case.case_number} has hash mismatch "
                f"({existing_sha} != {sha_upper}); refusing to overwrite."
            )
        return existing, False

    upload = UploadFile(
        file=io.BytesIO(file_bytes),
        filename=file_name,
        headers=Headers({"content-type": content_type}),
    )
    ev = await EvidenceService.upload_evidence(db, case.id, file_type, upload)
    if created_objects is not None:
        created_objects.append({
            "evidence_id": ev.id,
            "file_name": ev.file_name,
            "storage_key_or_path": str(ev.file_path or ""),
            "storage_backend": settings.EVIDENCE_STORAGE_BACKEND,
        })
    merged_meta = dict(ev.extracted_metadata or {})
    merged_meta.update(metadata)
    ev.extracted_metadata = merged_meta
    await db.flush()
    return ev, True


async def _import_genuine_tamil(
    db: AsyncSession,
    owner: User,
    wav_path: Path,
    report_path: Path,
    apply: bool,
    created_objects: Optional[list[Dict[str, str]]] = None,
) -> Dict[str, Any]:
    bundle = _load_and_verify_genuine_bundle(wav_path, report_path)
    report = bundle["report"]
    prov = report["analysis_provenance"]
    models = prov.get("models") or {}
    props = report.get("audio_properties") or {}
    asr = report.get("asr_results") or {}
    diar = report.get("diarization_results") or {}
    evt = report.get("event_detection_results") or {}
    orig_id = bundle["original_analysis_id"]

    case, case_created = await _get_or_create_case(
        db=db,
        owner=owner,
        case_number=GENUINE_CASE_NUMBER,
        title="Prototype Audio Demo — Genuine Recorded Tamil Results",
        description=(
            "Previously generated offline AI inference results imported from "
            "models/test_samples/forensiq_audio_report_94c9a92e.json. "
            "Not live inference; not Case 003 or Case 004."
        ),
        audit_source="PROTOTYPE_IMPORT_GENUINE_TAMIL",
        apply=apply,
    )

    if not apply:
        return {
            "case_number": GENUINE_CASE_NUMBER,
            "mode": "dry_run",
            "case_would_create": case_created,
            "audio_sha256": bundle["audio_sha256"],
            "original_analysis_id": orig_id,
            "detected_language": asr.get("detected_language"),
            "speaker_count": diar.get("speaker_count"),
            "events_count": len(evt.get("events") or []),
            "result_origin": "PREVIOUSLY_GENERATED_OFFLINE_ANALYSIS",
        }

    ev, ev_created = await _get_or_upload_evidence(
        db=db,
        case=case,
        file_name=wav_path.name,
        file_bytes=wav_path.read_bytes(),
        file_type="AUDIO",
        sha_upper=bundle["audio_sha256"],
        content_type="audio/wav",
        created_objects=created_objects,
        metadata={
            "result_origin": "PREVIOUSLY_GENERATED_OFFLINE_ANALYSIS",
            "is_synthetic": False,
            "original_report_file": report_path.name,
            "original_analysis_id": orig_id,
            "notice": "Imported previously generated local analysis; live inference is disabled.",
        },
    )

    existing_analyses = (
        await db.execute(
            select(AudioAnalysis).filter(
                AudioAnalysis.case_id == case.id,
                AudioAnalysis.evidence_id == ev.id,
            )
        )
    ).scalars().all()
    already = next(
        (
            a for a in existing_analyses
            if (a.extracted_entities or {}).get("original_analysis_id") == orig_id
        ),
        None,
    )
    if already:
        return {
            "case_number": GENUINE_CASE_NUMBER,
            "case_id": case.id,
            "evidence_id": ev.id,
            "analysis_id": already.id,
            "original_analysis_id": orig_id,
            "case_created": case_created,
            "evidence_created": ev_created,
            "analysis_created": False,
            "status": "ALREADY_IMPORTED",
        }

    warnings = [
        "Previously generated offline model output imported for prototype demonstration (not live inference).",
        *(report.get("warnings") or []),
    ]
    extracted_entities = dict(report.get("extracted_entities") or {})
    extracted_entities.update({
        "result_origin": "PREVIOUSLY_GENERATED_OFFLINE_ANALYSIS",
        "original_analysis_id": orig_id,
        "imported_from_report": report_path.name,
        "live_inference": False,
    })

    analysis_id = str(uuid.uuid5(uuid.NAMESPACE_URL, f"forensiq:demo:genuine:{case.id}:{orig_id}"))
    asr_meta = models.get("asr") or {}
    diar_meta = models.get("diarization") or {}
    evt_meta = models.get("event_classification") or {}

    analysis = AudioAnalysis(
        id=analysis_id,
        evidence_id=ev.id,
        case_id=case.id,
        status=prov.get("status") or "COMPLETED",
        requested_tasks=list(prov.get("requested_tasks") or ["transcribe", "diarize", "classify"]),
        duration_sec=props.get("duration_sec"),
        sample_rate=props.get("sample_rate"),
        channels=props.get("channels"),
        audio_format=props.get("format") or "wav",
        sha256_hash=bundle["audio_sha256"].lower(),
        sha256_verified=True,
        signal_metrics=props.get("signal_metrics") or {},
        detected_language=asr.get("detected_language"),
        language_probability=asr.get("language_probability"),
        full_transcript=asr.get("full_transcript"),
        transcript_segments=list(asr.get("segments") or []),
        asr_model_name=asr_meta.get("name"),
        asr_model_version=asr_meta.get("version"),
        asr_status=asr_meta.get("status") or "COMPLETED",
        asr_execution_ms=asr_meta.get("execution_ms"),
        speaker_count=diar.get("speaker_count"),
        speaker_segments=list(diar.get("segments") or []),
        diarization_model_name=diar_meta.get("name"),
        diarization_model_version=diar_meta.get("version"),
        diarization_status=diar_meta.get("status") or "COMPLETED",
        diarization_execution_ms=diar_meta.get("execution_ms"),
        audio_events=list(evt.get("events") or []),
        event_model_name=evt_meta.get("name"),
        event_model_version=evt_meta.get("version"),
        event_status=evt_meta.get("status") or "COMPLETED",
        event_execution_ms=evt_meta.get("execution_ms"),
        extracted_entities=extracted_entities,
        warnings=warnings,
        disclaimer=report.get("disclaimer") or AudioAnalysis.disclaimer.default.arg,
        total_execution_ms=prov.get("total_execution_ms"),
        created_by=f"imported:{owner.username}",
        created_at=_parse_iso_naive_utc(prov.get("created_at")) or datetime.utcnow(),
        completed_at=_parse_iso_naive_utc(prov.get("completed_at")) or datetime.utcnow(),
    )
    db.add(analysis)
    await db.flush()
    await AuditService.record_event(
        db=db,
        case_id=case.id,
        event_type="AUDIO_ANALYSIS_IMPORTED",
        actor=owner.username,
        details={
            "analysis_id": analysis.id,
            "original_analysis_id": orig_id,
            "evidence_id": ev.id,
            "audio_sha256": bundle["audio_sha256"],
            "result_origin": "PREVIOUSLY_GENERATED_OFFLINE_ANALYSIS",
            "live_inference": False,
        },
    )
    return {
        "case_number": GENUINE_CASE_NUMBER,
        "case_id": case.id,
        "evidence_id": ev.id,
        "analysis_id": analysis.id,
        "original_analysis_id": orig_id,
        "case_created": case_created,
        "evidence_created": ev_created,
        "analysis_created": True,
        "status": "IMPORTED",
    }


async def _import_synthetic_demo_b(
    db: AsyncSession,
    owner: User,
    synth_wav_path: Path,
    apply: bool,
    created_objects: Optional[list[Dict[str, str]]] = None,
) -> Dict[str, Any]:
    if not synth_wav_path.is_file():
        raise FileNotFoundError(f"Missing synthetic placeholder audio file: {synth_wav_path}")

    wav_bytes = synth_wav_path.read_bytes()
    wav_sha = hashlib.sha256(wav_bytes).hexdigest().upper()
    chat_bytes = (
        b"2026-08-15T10:00:00Z [SYNTHETIC DEMO B] Message log mentioning alice@example.com for cross-modal correlation.\n"
    )
    chat_sha = hashlib.sha256(chat_bytes).hexdigest().upper()

    case, case_created = await _get_or_create_case(
        db=db,
        owner=owner,
        case_number=SYNTHETIC_CASE_NUMBER,
        title="Demo B — Synthetic Cross-Modal Investigation (NOT Real Audio Output)",
        description=(
            "Explicitly labelled SYNTHETIC fixture demonstrating deterministic audio-to-text "
            "correlation for alice@example.com. Does NOT use the genuine Tamil audio or its transcript."
        ),
        audit_source="PROTOTYPE_IMPORT_SYNTHETIC_DEMO_B",
        apply=apply,
    )

    if not apply:
        return {
            "case_number": SYNTHETIC_CASE_NUMBER,
            "mode": "dry_run",
            "case_would_create": case_created,
            "synthetic_audio_sha256": wav_sha,
            "synthetic_chat_sha256": chat_sha,
            "result_origin": "SYNTHETIC_FIXTURE_NOT_MODEL_OUTPUT",
        }

    chat_ev, chat_created = await _get_or_upload_evidence(
        db=db,
        case=case,
        file_name="demo_b_chat.txt",
        file_bytes=chat_bytes,
        file_type="DOCUMENT",
        sha_upper=chat_sha,
        content_type="text/plain",
        created_objects=created_objects,
        metadata={"is_synthetic": True, "result_origin": "SYNTHETIC_FIXTURE_NOT_MODEL_OUTPUT"},
    )
    audio_ev, audio_created = await _get_or_upload_evidence(
        db=db,
        case=case,
        file_name="synthetic_demo_b.wav",
        file_bytes=wav_bytes,
        file_type="AUDIO",
        sha_upper=wav_sha,
        content_type="audio/wav",
        created_objects=created_objects,
        metadata={
            "is_synthetic": True,
            "result_origin": "SYNTHETIC_FIXTURE_NOT_MODEL_OUTPUT",
            "notice": "Synthetic placeholder WAV for cross-modal demo only.",
        },
    )

    ent = (
        await db.execute(
            select(Entity).filter(
                Entity.case_id == case.id,
                Entity.identifier == "alice@example.com",
            )
        )
    ).scalars().first()
    if not ent:
        ent = Entity(
            id=str(uuid.uuid4()),
            case_id=case.id,
            entity_type="EMAIL_ADDRESS",
            name="alice@example.com",
            identifier="alice@example.com",
            properties={"synthetic": True, "source_evidence_id": chat_ev.id},
        )
        db.add(ent)

    orig_synth_key = "synth-demo-b-crossmodal-v1"
    existing_analyses = (
        await db.execute(
            select(AudioAnalysis).filter(
                AudioAnalysis.case_id == case.id,
                AudioAnalysis.evidence_id == audio_ev.id,
            )
        )
    ).scalars().all()
    already = next(
        (
            a for a in existing_analyses
            if (a.extracted_entities or {}).get("original_analysis_id") == orig_synth_key
        ),
        None,
    )
    if already:
        return {
            "case_number": SYNTHETIC_CASE_NUMBER,
            "case_id": case.id,
            "audio_evidence_id": audio_ev.id,
            "chat_evidence_id": chat_ev.id,
            "analysis_id": already.id,
            "case_created": case_created,
            "audio_created": audio_created,
            "chat_created": chat_created,
            "analysis_created": False,
            "status": "ALREADY_IMPORTED",
        }

    analysis_id = str(uuid.uuid5(uuid.NAMESPACE_URL, f"forensiq:demo:synth:{case.id}:{orig_synth_key}"))
    synth_text = "[SYNTHETIC DEMO B TRANSCRIPT] Contact alice@example.com regarding the transfer."
    analysis = AudioAnalysis(
        id=analysis_id,
        evidence_id=audio_ev.id,
        case_id=case.id,
        status="COMPLETED",
        requested_tasks=["transcribe", "diarize", "classify"],
        duration_sec=8.0,
        sample_rate=16000,
        channels=1,
        audio_format="wav",
        sha256_hash=wav_sha.lower(),
        sha256_verified=True,
        detected_language="en",
        full_transcript=synth_text,
        transcript_segments=[{"start_sec": 0.0, "end_sec": 8.0, "text": synth_text}],
        asr_model_name="synthetic-fixture",
        asr_model_version="demo-b-v1",
        asr_status="COMPLETED",
        speaker_count=1,
        speaker_segments=[{"speaker": "SPEAKER_00", "start_sec": 0.0, "end_sec": 8.0, "duration_sec": 8.0}],
        diarization_model_name="synthetic-fixture",
        diarization_model_version="demo-b-v1",
        diarization_status="COMPLETED",
        audio_events=[{"label": "other_or_unclassified_sound", "score": 0.5, "class_id": 9}],
        event_model_name="synthetic-fixture",
        event_model_version="demo-b-v1",
        event_status="COMPLETED",
        signal_metrics={
            "audio_worker_analysis": {
                "schema_version": "audio_orchestration.v1",
                "analysis_id": analysis_id,
                "status": "COMPLETED",
                "requested_workers": ["whisper", "community1", "ast"],
                "unrequested_workers": [],
                "integrity_verified": True,
                "workers": {
                    "whisper": {
                        "worker_type": "whisper",
                        "status": "COMPLETED",
                        "model_id": "synthetic-fixture",
                        "model_provenance": "synthetic",
                        "checkpoint_integrity_status": "not_applicable",
                        "results": {
                            "detected_language": "en",
                            "audio_duration_sec": 8.0,
                            "full_transcript": synth_text,
                            "segments": [{"start_sec": 0.0, "end_sec": 8.0, "text": synth_text}],
                        },
                    }
                },
            }
        },
        extracted_entities={
            "result_origin": "SYNTHETIC_FIXTURE_NOT_MODEL_OUTPUT",
            "original_analysis_id": orig_synth_key,
            "is_synthetic": True,
            "live_inference": False,
        },
        warnings=[
            "[SYNTHETIC DEMO B] Fabricated fixture for deterministic cross-modal correlation demo only.",
            "[SYNTHETIC DEMO B] NOT a real AI transcription and NOT derived from the Tamil audio sample.",
        ],
        created_by=f"synthetic_demo_b:{owner.username}",
        created_at=datetime.utcnow(),
        completed_at=datetime.utcnow(),
    )
    db.add(analysis)
    await db.flush()
    await AuditService.record_event(
        db=db,
        case_id=case.id,
        event_type="SYNTHETIC_AUDIO_DEMO_IMPORTED",
        actor=owner.username,
        details={
            "analysis_id": analysis.id,
            "audio_evidence_id": audio_ev.id,
            "chat_evidence_id": chat_ev.id,
            "result_origin": "SYNTHETIC_FIXTURE_NOT_MODEL_OUTPUT",
            "live_inference": False,
        },
    )
    return {
        "case_number": SYNTHETIC_CASE_NUMBER,
        "case_id": case.id,
        "audio_evidence_id": audio_ev.id,
        "chat_evidence_id": chat_ev.id,
        "analysis_id": analysis.id,
        "case_created": case_created,
        "audio_created": audio_created,
        "chat_created": chat_created,
        "analysis_created": True,
        "status": "IMPORTED",
    }


async def run_import(args: argparse.Namespace) -> Dict[str, Any]:
    if not args.include_genuine and not args.include_synthetic:
        raise ValueError(
            "Explicit demonstration selection required: specify --include-synthetic and/or --include-genuine."
        )

    is_sqlite = settings.get_database_url().startswith("sqlite")
    if args.apply and args.include_genuine and not is_sqlite and not args.confirm_media_rights:
        raise RuntimeError(
            "BLOCKED: Source/redistribution permissions for tamil_sample_16k.wav are not documented locally. "
            "Re-run with --confirm-media-rights only after approving redistribution rights."
        )

    if is_sqlite:
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
    else:
        await verify_required_schema(engine)

    created_objects: list[Dict[str, str]] = []
    async with AsyncSessionLocal() as db:
        owner = (
            await db.execute(select(User).filter(User.username == args.owner_username))
        ).scalars().first()
        if not owner or not owner.is_active:
            raise RuntimeError(f"Authorized active owner user not found: {args.owner_username}")
        if owner.role == UserRole.REVIEWER:
            raise RuntimeError(f"User '{args.owner_username}' has role REVIEWER and cannot own demo cases.")

        summary: Dict[str, Any] = {
            "apply": bool(args.apply),
            "database_type": "sqlite" if is_sqlite else "postgresql",
            "owner_username": owner.username,
            "storage_backend": settings.EVIDENCE_STORAGE_BACKEND,
            "results": {},
            "orphaned_objects_if_failed": [],
        }

        try:
            if args.include_genuine:
                summary["results"]["genuine_tamil"] = await _import_genuine_tamil(
                    db=db,
                    owner=owner,
                    wav_path=Path(args.tamil_wav),
                    report_path=Path(args.tamil_report),
                    apply=bool(args.apply),
                    created_objects=created_objects,
                )

            if args.include_synthetic:
                summary["results"]["synthetic_demo_b"] = await _import_synthetic_demo_b(
                    db=db,
                    owner=owner,
                    synth_wav_path=Path(args.synthetic_wav),
                    apply=bool(args.apply),
                    created_objects=created_objects,
                )

            if args.apply:
                await db.commit()
            else:
                await db.rollback()
            return summary
        except Exception as exc:
            try:
                await db.rollback()
            except Exception:
                pass
            if created_objects:
                # Never auto-delete on uncertain DB commit outcome or broad prefix:
                # explicitly report newly created object IDs/keys for operator review.
                print(
                    json.dumps(
                        {
                            "status": "FAILED_WITH_POTENTIAL_ORPHANS",
                            "error_type": type(exc).__name__,
                            "created_objects_preserved_for_review": created_objects,
                        },
                        indent=2,
                    ),
                    file=sys.stderr,
                )
            raise


def main() -> int:
    parser = argparse.ArgumentParser(description="Idempotent ForensiQ prototype audio demo importer (dry-run by default).")
    parser.add_argument("--owner-username", required=True, help="Existing active INVESTIGATOR/ADMIN username owning the demo cases.")
    parser.add_argument("--apply", action="store_true", help="Persist records (default: dry-run only).")
    parser.add_argument("--include-genuine", action="store_true", help="Include genuine Tamil sample + recorded report.")
    parser.add_argument("--include-synthetic", action="store_true", help="Include synthetic Demo B cross-modal case.")
    parser.add_argument("--confirm-media-rights", action="store_true", help="Confirm rights to upload tamil_sample_16k.wav to non-SQLite/production.")
    parser.add_argument("--tamil-wav", default=str(DEFAULT_TAMIL_WAV))
    parser.add_argument("--tamil-report", default=str(DEFAULT_TAMIL_REPORT))
    parser.add_argument("--synthetic-wav", default=str(DEFAULT_SYNTHETIC_WAV))
    args = parser.parse_args()

    if not args.include_genuine and not args.include_synthetic:
        parser.error("Explicitly specify --include-synthetic and/or --include-genuine (never auto-selects genuine audio).")

    result = asyncio.run(run_import(args))
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
