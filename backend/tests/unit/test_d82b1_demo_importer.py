"""D8.2B.1 — Isolated regression tests for hardened prototype audio demo importer."""
import argparse
import json
import subprocess
import sys
import uuid
from pathlib import Path
from unittest.mock import AsyncMock

import pytest
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.core.config import settings
from app.core.database import Base
from app.core.security import PasswordSecurity
from app.models.audio_evidence import AudioAnalysis
from app.models.case import Case
from app.models.evidence import Evidence
from app.models.user import User, UserRole
from scripts import import_prototype_audio_demo as imp


def _make_args(**overrides):
    defaults = dict(
        owner_username="d82b1_owner",
        apply=False,
        include_genuine=False,
        include_synthetic=False,
        confirm_media_rights=False,
        tamil_wav=str(imp.DEFAULT_TAMIL_WAV),
        tamil_report=str(imp.DEFAULT_TAMIL_REPORT),
        synthetic_wav=str(imp.DEFAULT_SYNTHETIC_WAV),
    )
    defaults.update(overrides)
    return argparse.Namespace(**defaults)


def test_cli_rejects_missing_demo_selection():
    script = Path(imp.__file__).resolve()
    proc = subprocess.run(
        [sys.executable, str(script), "--owner-username", "anyone"],
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert proc.returncode == 2
    assert "Explicitly specify --include-synthetic" in proc.stderr


@pytest.mark.asyncio
async def test_run_import_rejects_missing_demo_selection():
    with pytest.raises(ValueError, match="Explicit demonstration selection required"):
        await imp.run_import(_make_args())


@pytest.mark.asyncio
async def test_postgres_path_uses_verify_required_schema_and_blocks_genuine_without_flag(monkeypatch):
    monkeypatch.setattr(type(settings), "get_database_url", lambda self: "postgresql+asyncpg://u:p@ep-test-pooler.neon.tech/neondb")
    with pytest.raises(RuntimeError, match="BLOCKED: Source/redistribution permissions"):
        await imp.run_import(_make_args(include_genuine=True, apply=True, confirm_media_rights=False))

    verify_mock = AsyncMock(return_value={"schema_verified": True, "alembic_revision": "0004_merge_windows_and_audio", "table_count": 14})
    monkeypatch.setattr(imp, "verify_required_schema", verify_mock)

    # Mock session returning no owner to exit right after schema verification without DB writes
    class _EmptyRes:
        def scalars(self):
            return self
        def first(self):
            return None

    class _FakeSession:
        async def __aenter__(self):
            return self
        async def __aexit__(self, *a):
            return False
        async def execute(self, *_a, **_kw):
            return _EmptyRes()

    monkeypatch.setattr(imp, "AsyncSessionLocal", lambda: _FakeSession())
    with pytest.raises(RuntimeError, match="Authorized active owner user not found"):
        await imp.run_import(_make_args(include_synthetic=True, apply=False))
    verify_mock.assert_awaited_once()


@pytest.mark.asyncio
async def test_synthetic_dry_run_apply_mime_types_and_idempotency(tmp_path: Path, monkeypatch):
    db_file = tmp_path / "d82b1.db"
    ev_dir = tmp_path / "ev"
    ev_dir.mkdir()
    monkeypatch.setattr(settings, "EVIDENCE_STORAGE_BACKEND", "local")
    monkeypatch.setattr(settings, "EVIDENCE_STORAGE_PATH", str(ev_dir))
    monkeypatch.setattr(type(settings), "get_database_url", lambda self: f"sqlite+aiosqlite:///{db_file.as_posix()}")

    eng = create_async_engine(f"sqlite+aiosqlite:///{db_file.as_posix()}")
    sf = async_sessionmaker(eng, class_=AsyncSession, expire_on_commit=False)
    monkeypatch.setattr(imp, "engine", eng)
    monkeypatch.setattr(imp, "AsyncSessionLocal", sf)

    try:
        async with eng.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        async with sf() as s:
            s.add(User(
                id=str(uuid.uuid4()),
                username="d82b1_owner",
                email="d82b1@example.com",
                hashed_password=PasswordSecurity.hash_password("Pass1234!"),
                role=UserRole.INVESTIGATOR,
                is_active=True,
            ))
            await s.commit()

        # 1. Dry-run writes nothing
        dry = await imp.run_import(_make_args(include_synthetic=True, apply=False))
        assert dry["results"]["synthetic_demo_b"]["mode"] == "dry_run"
        assert list(ev_dir.iterdir()) == []
        async with sf() as s:
            assert (await s.execute(select(func.count(Case.id)))).scalar() == 0

        # 2. First apply imports synthetic case with exact MIME types
        first = await imp.run_import(_make_args(include_synthetic=True, apply=True))
        assert first["results"]["synthetic_demo_b"]["status"] == "IMPORTED"
        async with sf() as s:
            ev_rows = (await s.execute(select(Evidence))).scalars().all()
            by_name = {e.file_name: e for e in ev_rows}
            assert by_name["synthetic_demo_b.wav"].mime_type == "audio/wav"
            assert by_name["demo_b_chat.txt"].mime_type == "text/plain"

        # 3. Repeat apply produces zero duplicates
        second = await imp.run_import(_make_args(include_synthetic=True, apply=True))
        assert second["results"]["synthetic_demo_b"]["status"] == "ALREADY_IMPORTED"
        async with sf() as s:
            assert (await s.execute(select(func.count(Case.id)))).scalar() == 1
            assert (await s.execute(select(func.count(Evidence.id)))).scalar() == 2
            assert (await s.execute(select(func.count(AudioAnalysis.id)))).scalar() == 1
    finally:
        await eng.dispose()


@pytest.mark.asyncio
async def test_failed_commit_reports_potential_orphans_without_deleting_existing(tmp_path: Path, monkeypatch, capsys):
    db_file = tmp_path / "d82b1_fail.db"
    ev_dir = tmp_path / "ev"
    ev_dir.mkdir()
    monkeypatch.setattr(settings, "EVIDENCE_STORAGE_BACKEND", "local")
    monkeypatch.setattr(settings, "EVIDENCE_STORAGE_PATH", str(ev_dir))
    monkeypatch.setattr(type(settings), "get_database_url", lambda self: f"sqlite+aiosqlite:///{db_file.as_posix()}")

    eng = create_async_engine(f"sqlite+aiosqlite:///{db_file.as_posix()}")
    sf = async_sessionmaker(eng, class_=AsyncSession, expire_on_commit=False)
    monkeypatch.setattr(imp, "engine", eng)
    monkeypatch.setattr(imp, "AsyncSessionLocal", sf)

    existing_file = ev_dir / "preexisting_case003_evidence.log"
    existing_file.write_text("do not touch", encoding="utf-8")

    try:
        async with eng.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        async with sf() as s:
            s.add(User(
                id=str(uuid.uuid4()),
                username="d82b1_owner",
                email="d82b1@example.com",
                hashed_password=PasswordSecurity.hash_password("Pass1234!"),
                role=UserRole.INVESTIGATOR,
                is_active=True,
            ))
            await s.commit()

        # Simulate commit failure on final commit after uploads have succeeded
        orig_commit = AsyncSession.commit
        commit_count = 0

        async def _boom_final_commit(self):
            nonlocal commit_count
            commit_count += 1
            if commit_count >= 3:
                raise RuntimeError("simulated DB commit failure")
            return await orig_commit(self)

        monkeypatch.setattr(AsyncSession, "commit", _boom_final_commit)

        with pytest.raises(RuntimeError, match="simulated DB commit failure"):
            await imp.run_import(_make_args(include_synthetic=True, apply=True))

        monkeypatch.setattr(AsyncSession, "commit", orig_commit)
        err_out = json.loads(capsys.readouterr().err)
        assert err_out["status"] == "FAILED_WITH_POTENTIAL_ORPHANS"
        assert len(err_out["created_objects_preserved_for_review"]) == 2
        assert existing_file.is_file()
        assert existing_file.read_text(encoding="utf-8") == "do not touch"
    finally:
        await eng.dispose()
