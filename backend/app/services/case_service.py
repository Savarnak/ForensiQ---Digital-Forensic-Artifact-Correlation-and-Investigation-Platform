from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select
from fastapi import HTTPException
from typing import List, Optional, Any
import uuid

from app.models.case import Case, CaseStatus
from app.models.audit import AuditEvent
from app.schemas.case import CaseCreate

CASE_003_NUMBER = "CASE-2026-UBUNTU-BENCHMARK-003"
CASE_004_NUMBER = "CASE-2004-NIST-SCHARDT-004"
BENCHMARK_CASE_NUMBERS = (CASE_003_NUMBER, CASE_004_NUMBER)

class CaseService:
    @staticmethod
    async def create_case(db: AsyncSession, payload: CaseCreate, creator_user: Optional[Any] = None) -> Case:
        existing = await db.execute(select(Case).filter(Case.case_number == payload.case_number))
        if existing.scalars().first():
            raise HTTPException(status_code=400, detail="Case number already exists.")

        validated_profile: Optional[str] = None
        if payload.case_profile is not None and str(payload.case_profile).strip():
            from app.parsers.dispatcher import UnsupportedCaseProfileError, resolve_case_profile
            try:
                validated_profile = resolve_case_profile(
                    case_number=payload.case_number,
                    explicit_profile=payload.case_profile,
                )
            except UnsupportedCaseProfileError as exc:
                raise HTTPException(status_code=400, detail=str(exc))

        case_id = str(uuid.uuid4())
        creator_id = creator_user.id if creator_user else None
        # Default assigned investigator is creator if not explicitly set
        assigned_id = payload.assigned_investigator_id or creator_id

        new_case = Case(
            id=case_id,
            case_number=payload.case_number,
            case_profile=validated_profile,
            title=payload.title,
            description=payload.description,
            status=CaseStatus.ACTIVE,
            created_by_id=creator_id,
            assigned_investigator_id=assigned_id
        )
        db.add(new_case)

        actor_name = creator_user.username if creator_user else "INVESTIGATOR"
        from app.services.audit_service import AuditService
        await AuditService.record_event(
            db=db,
            case_id=case_id,
            event_type="CASE_CREATED",
            actor=actor_name,
            details={
                "case_number": new_case.case_number,
                "title": new_case.title,
                "created_by": actor_name,
                "assigned_investigator_id": assigned_id
            }
        )

        await db.commit()
        await db.refresh(new_case)
        return new_case


    @staticmethod
    async def list_cases(db: AsyncSession, user: Optional[Any] = None) -> List[Case]:
        stmt = select(Case).order_by(Case.created_at.desc())
        if user:
            role = user.role.value if hasattr(user.role, "value") else str(user.role)
            if role != "ADMIN":
                # Filter to cases assigned to or created by user, unassigned legacy cases,
                # or official benchmark cases accessible to all authenticated investigators
                stmt = select(Case).filter(
                    (Case.assigned_investigator_id == user.id) |
                    (Case.created_by_id == user.id) |
                    ((Case.assigned_investigator_id == None) & (Case.created_by_id == None)) |
                    (Case.case_number.in_(BENCHMARK_CASE_NUMBERS))
                ).order_by(Case.created_at.desc())

        result = await db.execute(stmt)
        return result.scalars().all()

    @staticmethod
    async def get_case_by_id(db: AsyncSession, case_id: str, user: Optional[Any] = None) -> Case:
        from app.services.authorization_service import AuthorizationService
        if user:
            return await AuthorizationService.get_authorized_case(db, case_id, user)

        result = await db.execute(select(Case).filter(Case.id == case_id))
        case_obj = result.scalars().first()
        if not case_obj:
            raise HTTPException(status_code=404, detail="Case not found.")
        return case_obj

    @staticmethod
    async def load_synthetic_case(db: AsyncSession) -> Case:
        import os
        import json
        import hashlib
        from app.models.evidence import Evidence
        from app.models.goal import InvestigationGoal
        from app.core.config import settings
        from app.core.logging import logger

        existing_res = await db.execute(select(Case).filter(Case.case_number == "CASE-2026-CYGNUS"))
        existing_case = existing_res.scalars().first()
        if existing_case:
            ev_check = await db.execute(select(Evidence).filter(Evidence.case_id == existing_case.id))
            if len(ev_check.scalars().all()) >= 4:
                return existing_case
            case_id = existing_case.id
            new_case = existing_case
        else:
            case_id = str(uuid.uuid4())
            new_case = None

        possible_paths = [
            os.path.abspath("./data/synthetic_cases/case_001"),
            os.path.abspath("../data/synthetic_cases/case_001"),
            os.path.join(os.path.dirname(__file__), "../../../data/synthetic_cases/case_001")
        ]
        synthetic_dir = next((p for p in possible_paths if os.path.exists(p)), "./data/synthetic_cases/case_001")
        case_info_path = os.path.join(synthetic_dir, "case.json")

        case_num = "CASE-2026-CYGNUS"
        title = "Operation Cygnus - Online Safety & Evidence Correlation Drill"
        desc = "Synthetic, benign investigation dataset simulating coordinated account handle communications, device geotags, call records, and event timelines for ForensiQ architecture demonstration."
        goal_text = "Identify relevant relationships between accounts, devices, locations and events and highlight evidence requiring investigator review."

        if os.path.exists(case_info_path):
            try:
                with open(case_info_path, "r", encoding="utf-8") as f:
                    cdata = json.load(f)
                    case_num = cdata.get("case_number", case_num)
                    title = cdata.get("title", title)
                    desc = cdata.get("description", desc)
                    goal_text = cdata.get("investigation_goal", goal_text)
            except Exception as e:
                logger.warning(f"Error reading case.json: {e}")

        if new_case is None:
            new_case = Case(
                id=case_id,
                case_number=case_num,
                title=title,
                description=desc,
                status=CaseStatus.ACTIVE
            )
            db.add(new_case)

            audit_case = AuditEvent(
                case_id=case_id,
                event_type="CASE_CREATED",
                actor="INVESTIGATOR",
                details={"case_number": case_num, "title": title, "source": "SYNTHETIC_BENCHMARK_SUITE"}
            )
            db.add(audit_case)

        os.makedirs(settings.EVIDENCE_STORAGE_PATH, exist_ok=True)
        file_type_map = {
            "chats.json": "CHAT_LOG",
            "calls.csv": "CALL_LOG",
            "gps.csv": "GPS_LOG",
            "evidence_photo_01.jpg": "IMAGE",
            "evidence_photo_02.jpg": "IMAGE",
            "screenshot_chat_01.png": "IMAGE",
            "social_messages.json": "SOCIAL_MESSAGE",
            "devices.json": "DEVICE_LOG",
            "events.json": "EVENT_LOG",
        }

        if os.path.exists(synthetic_dir):
            for fname, ftype in file_type_map.items():
                fpath = os.path.join(synthetic_dir, fname)
                if os.path.exists(fpath):
                    with open(fpath, "rb") as f:
                        file_bytes = f.read()

                    file_id = str(uuid.uuid4())
                    saved_filename = f"{file_id}_{fname}"
                    saved_filepath = os.path.join(settings.EVIDENCE_STORAGE_PATH, saved_filename)
                    with open(saved_filepath, "wb") as f:
                        f.write(file_bytes)

                    sha256_hash = hashlib.sha256(file_bytes).hexdigest()
                    mime_type = "application/json" if fname.endswith(".json") else ("text/csv" if fname.endswith(".csv") else "image/jpeg")

                    ev_item = Evidence(
                        id=file_id,
                        case_id=case_id,
                        file_name=fname,
                        file_path=saved_filepath,
                        file_type=ftype,
                        mime_type=mime_type,
                        hash_sha256=sha256_hash,
                        file_size_bytes=str(len(file_bytes)),
                        extracted_metadata={}
                    )
                    db.add(ev_item)

                    audit_ev = AuditEvent(
                        case_id=case_id,
                        event_type="EVIDENCE_UPLOADED",
                        actor="INVESTIGATOR",
                        details={"file_name": fname, "file_type": ftype, "sha256": sha256_hash}
                    )
                    db.add(audit_ev)

        goal_obj = InvestigationGoal(
            id=str(uuid.uuid4()),
            case_id=case_id,
            goal_text=goal_text,
            priority="MEDIUM",
            status="ACTIVE"
        )
        db.add(goal_obj)

        await db.commit()
        await db.refresh(new_case)
        return new_case
    @classmethod
    async def load_synthetic_case_002(cls, db: AsyncSession) -> Case:
        """Loads Synthetic Case 002: Remote Access & Privilege Escalation Scenario."""
        import os
        import json
        import hashlib
        from app.models.evidence import Evidence
        from app.models.goal import InvestigationGoal
        from app.core.config import settings
        from app.core.logging import logger
        from app.services.audit_service import AuditService

        case_num = "CASE-2026-SYNTH-002"
        existing = await db.execute(select(Case).filter(Case.case_number == case_num))
        existing_case = existing.scalars().first()

        if existing_case:
            ev_check = await db.execute(select(Evidence).filter(Evidence.case_id == existing_case.id))
            if len(ev_check.scalars().all()) >= 4:
                return existing_case
            case_id = existing_case.id
            new_case = existing_case
        else:
            case_id = str(uuid.uuid4())
            new_case = None

        possible_paths = [
            os.path.abspath("./data/synthetic_cases/case_002"),
            os.path.abspath("../data/synthetic_cases/case_002"),
            os.path.join(os.path.dirname(__file__), "../../../data/synthetic_cases/case_002")
        ]
        synthetic_dir = next((p for p in possible_paths if os.path.exists(p)), "./data/synthetic_cases/case_002")
        case_info_path = os.path.join(synthetic_dir, "case.json")

        title = "Operation Citadel - Suspicious Remote Access & Privilege Escalation"
        desc = "Synthetic multi-source forensic investigation testing SSH brute-forcing, credential misuse, privileged shell commands, staging exfiltration, and threat intelligence destination correlation with RFC 5737 reserved documentation IP networks."
        goal_text = "Investigate whether the available digital evidence indicates suspicious remote access activity, credential compromise, or staging of sensitive artifacts."

        if os.path.exists(case_info_path):
            try:
                with open(case_info_path, "r", encoding="utf-8") as f:
                    cdata = json.load(f)
                    case_num = cdata.get("case_number", case_num)
                    title = cdata.get("title", title)
                    desc = cdata.get("description", desc)
                    goal_text = cdata.get("investigation_goal", goal_text)
            except Exception as e:
                logger.warning(f"Error reading case_002 case.json: {e}")

        if new_case is None:
            new_case = Case(
                id=case_id,
                case_number=case_num,
                title=title,
                description=desc,
                status=CaseStatus.ACTIVE
            )
            db.add(new_case)

            await AuditService.record_event(
                db=db,
                case_id=case_id,
                event_type="CASE_CREATED",
                actor="INVESTIGATOR",
                details={"case_number": case_num, "title": title, "source": "SYNTHETIC_CASE_002_REMOTE_ACCESS"}
            )

        os.makedirs(settings.EVIDENCE_STORAGE_PATH, exist_ok=True)
        file_type_map = {
            "auth.log": "LOG",
            "bash_history.txt": "FILE",
            "network_conns.csv": "DOCUMENT",
            "users_accounts.csv": "DOCUMENT",
            "threat_intel.json": "DOCUMENT"
        }

        if os.path.exists(synthetic_dir):
            for fname, ftype in file_type_map.items():
                fpath = os.path.join(synthetic_dir, fname)
                if os.path.exists(fpath):
                    with open(fpath, "rb") as f:
                        file_bytes = f.read()

                    file_id = str(uuid.uuid4())
                    saved_filename = f"{file_id}_{fname}"
                    saved_filepath = os.path.join(settings.EVIDENCE_STORAGE_PATH, saved_filename)
                    with open(saved_filepath, "wb") as f:
                        f.write(file_bytes)

                    sha256_hash = hashlib.sha256(file_bytes).hexdigest()
                    mime_type = "application/json" if fname.endswith(".json") else ("text/csv" if fname.endswith(".csv") else "text/plain")

                    ev_item = Evidence(
                        id=file_id,
                        case_id=case_id,
                        file_name=fname,
                        file_path=saved_filepath,
                        file_type=ftype,
                        mime_type=mime_type,
                        hash_sha256=sha256_hash,
                        file_size_bytes=str(len(file_bytes)),
                        extracted_metadata={"synthetic": True, "notice": "RFC 5737 Reserved Documentation Data"}
                    )
                    db.add(ev_item)

                    await AuditService.record_event(
                        db=db,
                        case_id=case_id,
                        event_type="EVIDENCE_UPLOADED",
                        actor="INVESTIGATOR",
                        details={"file_name": fname, "file_type": ftype, "sha256": sha256_hash}
                    )

        goal_obj = InvestigationGoal(
            id=str(uuid.uuid4()),
            case_id=case_id,
            goal_text=goal_text,
            priority="HIGH",
            status="ACTIVE"
        )
        db.add(goal_obj)

        await AuditService.record_event(
            db=db,
            case_id=case_id,
            event_type="GOAL_ADDED",
            actor="INVESTIGATOR",
            details={"goal_text": goal_text, "priority": "HIGH"}
        )

        await db.commit()
        await db.refresh(new_case)
        return new_case
