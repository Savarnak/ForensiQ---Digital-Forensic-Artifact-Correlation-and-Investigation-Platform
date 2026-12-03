import hashlib
import json
import asyncio
from datetime import datetime
from typing import Dict, Any, List, Optional, Tuple
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select
from sqlalchemy import text
from app.models.audit import AuditEvent
from app.core.logging import logger

GENESIS_HASH = "0" * 64

# Process-level lock to ensure thread/coroutine safe sequential chain generation per case
_case_audit_locks: Dict[str, asyncio.Lock] = {}
_global_lock = asyncio.Lock()

async def _get_case_lock(case_id: str) -> asyncio.Lock:
    async with _global_lock:
        if case_id not in _case_audit_locks:
            _case_audit_locks[case_id] = asyncio.Lock()
        return _case_audit_locks[case_id]

class AuditService:
    """Tamper-evident audit trail service utilizing cryptographic SHA-256 hash chaining."""

    @staticmethod
    def canonical_json(data: Any) -> str:
        """Serializes dictionary or payload into deterministic JSON with sorted keys."""
        if data is None:
            return ""
        return json.dumps(data, sort_keys=True, default=str, separators=(',', ':'))

    @classmethod
    def compute_record_hash(
        cls,
        sequence_number: int,
        case_id: str,
        event_type: str,
        actor: str,
        timestamp_str: str,
        details: Any,
        previous_hash: str
    ) -> str:
        """Computes the deterministic SHA-256 signature for an audit block."""
        canonical_details = cls.canonical_json(details)
        raw_payload = f"{sequence_number}|{case_id}|{event_type}|{actor}|{timestamp_str}|{canonical_details}|{previous_hash}"
        return hashlib.sha256(raw_payload.encode("utf-8")).hexdigest()

    @classmethod
    async def record_event(
        cls,
        db: AsyncSession,
        case_id: str,
        event_type: str,
        actor: str,
        details: Optional[Dict[str, Any]] = None,
        timestamp: Optional[datetime] = None,
        commit: bool = False
    ) -> AuditEvent:
        """Appends a new immutable, hash-chained AuditEvent record within the current transaction."""
        lock = await _get_case_lock(case_id)
        async with lock:
            ts = timestamp or datetime.utcnow()
            ts_str = ts.isoformat()
            details_dict = details or {}

            # Retrieve the latest audit record for this case with row locking where supported
            stmt = (
                select(AuditEvent)
                .filter(AuditEvent.case_id == case_id)
                .order_by(AuditEvent.sequence_number.desc(), AuditEvent.timestamp.desc())
                .limit(1)
            )
            # Apply FOR UPDATE row locking if supported by dialect (PostgreSQL)
            bind = db.get_bind()
            dialect = getattr(getattr(bind, "dialect", None), "name", "").lower()
            if dialect in ("postgresql", "postgres"):
                stmt = stmt.with_for_update()

            result = await db.execute(stmt)
            latest_record = result.scalars().first()

            if latest_record:
                seq_num = (latest_record.sequence_number or 0) + 1
                prev_hash = latest_record.current_hash or GENESIS_HASH
            else:
                seq_num = 1
                prev_hash = GENESIS_HASH

            current_hash = cls.compute_record_hash(
                sequence_number=seq_num,
                case_id=case_id,
                event_type=event_type,
                actor=actor,
                timestamp_str=ts_str,
                details=details_dict,
                previous_hash=prev_hash
            )

            event = AuditEvent(
                case_id=case_id,
                sequence_number=seq_num,
                event_type=event_type,
                actor=actor,
                details=details_dict,
                timestamp=ts,
                previous_hash=prev_hash,
                current_hash=current_hash
            )
            db.add(event)
            if commit:
                await db.commit()
            else:
                await db.flush()
            return event

    @classmethod
    async def migrate_legacy_records(cls, db: AsyncSession, case_id: Optional[str] = None) -> int:
        """
        Migrates pre-existing legacy AuditEvent records that lack sequence numbers or hashes.
        Reconstructs the hash chain chronologically for unchained historical events.
        """
        cases_to_migrate = []
        if case_id:
            cases_to_migrate = [case_id]
        else:
            stmt = select(AuditEvent.case_id).filter(
                (AuditEvent.current_hash == None) | (AuditEvent.current_hash == "") | (AuditEvent.sequence_number == 0)
            ).distinct()
            res = await db.execute(stmt)
            cases_to_migrate = [r[0] for r in res.fetchall()]

        total_migrated = 0
        for cid in cases_to_migrate:
            lock = await _get_case_lock(cid)
            async with lock:
                stmt = select(AuditEvent).filter(AuditEvent.case_id == cid).order_by(AuditEvent.timestamp.asc())
                res = await db.execute(stmt)
                events = res.scalars().all()

                prev_hash = GENESIS_HASH
                for idx, ev in enumerate(events):
                    seq = idx + 1
                    ts_str = ev.timestamp.isoformat() if hasattr(ev.timestamp, "isoformat") else str(ev.timestamp)
                    calc_hash = cls.compute_record_hash(
                        sequence_number=seq,
                        case_id=ev.case_id,
                        event_type=ev.event_type,
                        actor=ev.actor,
                        timestamp_str=ts_str,
                        details=ev.details,
                        previous_hash=prev_hash
                    )
                    ev.sequence_number = seq
                    ev.previous_hash = prev_hash
                    ev.current_hash = calc_hash
                    prev_hash = calc_hash
                    total_migrated += 1
        if total_migrated > 0:
            await db.commit()
            logger.info(f"[AuditService] Migrated and hash-chained {total_migrated} legacy audit records.")
        return total_migrated

    @staticmethod
    def _is_legacy_unchained_record(event: AuditEvent) -> bool:
        """
        Identifies historical audit records created prior to hash-chaining rollout:
        sequence_number=0, previous_hash=None, and empty current_hash.
        """
        return (
            (event.sequence_number or 0) == 0
            and event.previous_hash is None
            and (event.current_hash or "") == ""
        )

    @classmethod
    async def verify_case_chain(cls, db: AsyncSession, case_id: str) -> Dict[str, Any]:
        """
        Validates the cryptographic SHA-256 hash chain for a specific case while
        preserving and accurately distinguishing pre-chaining legacy records
        (sequence_number=0) from genuine integrity failures in the chained segment.
        """
        stmt = (
            select(AuditEvent)
            .filter(AuditEvent.case_id == case_id)
            .order_by(AuditEvent.sequence_number.asc(), AuditEvent.timestamp.asc())
        )
        result = await db.execute(stmt)
        events: List[AuditEvent] = result.scalars().all()

        if not events:
            return {
                "verified": True,
                "is_valid": True,
                "chain_status": "EMPTY",
                "total_records": 0,
                "legacy_unchained_records": 0,
                "chained_records": 0,
                "valid_chained_records": 0,
                "verified_count": 0,
                "sequence_errors": 0,
                "linkage_errors": 0,
                "hash_mismatches": 0,
                "limitations": [],
                "warnings": [],
                "message": "No audit events recorded for this case.",
                "broken_links": [],
                "violations": [],
            }

        legacy_events = [e for e in events if cls._is_legacy_unchained_record(e)]
        chained_events = [e for e in events if not cls._is_legacy_unchained_record(e)]

        violations: List[Dict[str, Any]] = []
        sequence_errors = 0
        linkage_errors = 0
        hash_mismatches = 0
        valid_chained_records = 0
        expected_prev_hash = GENESIS_HASH

        for idx, event in enumerate(chained_events):
            expected_seq = idx + 1
            ts_str = event.timestamp.isoformat() if hasattr(event.timestamp, "isoformat") else str(event.timestamp)
            record_has_error = False

            # Check 1: Sequence continuity within chained segment (1..N)
            if event.sequence_number != expected_seq:
                sequence_errors += 1
                record_has_error = True
                violations.append({
                    "record_id": event.id,
                    "type": "SEQUENCE_GAP_OR_REORDERING",
                    "expected_sequence": expected_seq,
                    "actual_sequence": event.sequence_number,
                })

            # Check 2: Previous hash link continuity
            if event.previous_hash != expected_prev_hash:
                linkage_errors += 1
                record_has_error = True
                violations.append({
                    "record_id": event.id,
                    "type": "BROKEN_LINK",
                    "expected_previous_hash": expected_prev_hash,
                    "actual_previous_hash": event.previous_hash,
                })

            # Check 3: Current hash integrity (Detects payload/actor/sequence/timestamp tampering)
            recalculated_hash = cls.compute_record_hash(
                sequence_number=event.sequence_number,
                case_id=event.case_id,
                event_type=event.event_type,
                actor=event.actor,
                timestamp_str=ts_str,
                details=event.details,
                previous_hash=event.previous_hash,
            )

            if event.current_hash != recalculated_hash:
                hash_mismatches += 1
                record_has_error = True
                violations.append({
                    "record_id": event.id,
                    "type": "HASH_MISMATCH_TAMPERED_CONTENT",
                    "stored_hash": event.current_hash,
                    "recalculated_hash": recalculated_hash,
                })

            if not record_has_error:
                valid_chained_records += 1

            expected_prev_hash = event.current_hash

        total_records = len(events)
        legacy_count = len(legacy_events)
        chained_count = len(chained_events)
        limitations: List[str] = []
        warnings: List[str] = []

        if chained_count == 0 and legacy_count > 0:
            is_valid = False
            chain_status = "LEGACY_UNCHAINED"
            limitations.append(
                f"{legacy_count} historical audit records predate SHA-256 hash chaining (sequence_number=0) "
                "and are preserved verbatim without alteration."
            )
            warnings.append(
                "No cryptographically chained records exist yet; verification coverage of legacy records is 0%."
            )
            message = (
                f"{legacy_count} historical unchained audit records preserved unmodified "
                "(no hash chain present; not tampered)."
            )
        elif len(violations) > 0:
            is_valid = False
            chain_status = "CORRUPTED"
            if legacy_count > 0:
                limitations.append(
                    f"{legacy_count} legacy unchained records (sequence_number=0) were evaluated separately "
                    "and preserved unmodified."
                )
            warnings.append(
                f"Detected integrity violations in the {chained_count}-record hash-chained segment."
            )
            message = (
                f"Audit chain verification failed with {len(violations)} violations in hash-chained segment "
                f"({sequence_errors} sequence, {linkage_errors} linkage, {hash_mismatches} hash mismatches)."
            )
        elif legacy_count > 0:
            is_valid = True
            chain_status = "PARTIALLY_VERIFIED_LEGACY"
            limitations.append(
                f"{legacy_count} legacy unchained records (sequence_number=0) predate SHA-256 hash chaining "
                "and are preserved unmodified without cryptographic coverage."
            )
            warnings.append(
                f"Cryptographic verification covers the {chained_count} hash-chained records only; "
                f"{legacy_count} legacy historical records remain unhashed."
            )
            message = (
                f"Verified {valid_chained_records} of {chained_count} hash-chained audit records with 0 tampering "
                f"violations; {legacy_count} legacy unchained historical records preserved unmodified."
            )
        else:
            is_valid = True
            chain_status = "VALID"
            message = "SHA-256 audit hash chain verified successfully with 0 breaks."

        return {
            "verified": is_valid,
            "is_valid": is_valid,
            "chain_status": chain_status,
            "total_records": total_records,
            "legacy_unchained_records": legacy_count,
            "chained_records": chained_count,
            "valid_chained_records": valid_chained_records,
            "verified_count": valid_chained_records if is_valid else 0,
            "sequence_errors": sequence_errors,
            "linkage_errors": linkage_errors,
            "hash_mismatches": hash_mismatches,
            "limitations": limitations,
            "warnings": warnings,
            "message": message,
            "broken_links": violations,
            "violations": violations,
        }

    LEGACY_ACTOR_ALIASES: Dict[str, str] = {
        "ARGUS_LANGGRAPH_ORCHESTRATOR": "FORENSIQ_LANGGRAPH_ORCHESTRATOR",
        "ARGUS_LANGGRAPH_BRAIN": "FORENSIQ_LANGGRAPH_ORCHESTRATOR",
        "ARGUS_SYSTEM": "FORENSIQ_SYSTEM",
        "ARGUS_PLANNER_BRAIN": "FORENSIQ_PLANNER_BRAIN",
        "ARGUS_EXECUTOR": "FORENSIQ_EXECUTOR",
        "ARGUS": "FORENSIQ",
    }

    @classmethod
    def format_display_actor(cls, actor: Optional[str]) -> tuple[str, bool]:
        """Maps legacy ARGUS actor IDs to ForensiQ for display without mutating hashed DB records."""
        if not actor:
            return "UNKNOWN", False
        if actor in cls.LEGACY_ACTOR_ALIASES:
            mapped = cls.LEGACY_ACTOR_ALIASES[actor]
            return mapped, mapped != actor
        if actor.startswith("ARGUS_"):
            return f"FORENSIQ_{actor[len('ARGUS_'):]}", True
        return actor, False

    @classmethod
    def serialize_event(cls, event: AuditEvent, include_chain: bool = True) -> Dict[str, Any]:
        """Serializes an AuditEvent while preserving immutable actor metadata and hash fields."""
        display_actor, is_legacy_actor = cls.format_display_actor(event.actor)
        payload: Dict[str, Any] = {
            "id": event.id,
            "case_id": event.case_id,
            "event_type": event.event_type,
            "actor": event.actor,
            "display_actor": display_actor,
            "is_legacy_actor": is_legacy_actor,
            "details": event.details,
            "timestamp": event.timestamp.isoformat() if hasattr(event.timestamp, "isoformat") else str(event.timestamp),
        }
        if include_chain:
            payload["sequence_number"] = event.sequence_number
            payload["previous_hash"] = event.previous_hash
            payload["current_hash"] = event.current_hash
        return payload
