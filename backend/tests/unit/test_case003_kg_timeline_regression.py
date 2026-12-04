import hashlib
import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.api.cases import router as cases_router
from app.api.timeline import router as timeline_router
from app.core.database import Base, get_db

app = FastAPI()
app.include_router(cases_router, prefix="/api")
app.include_router(timeline_router, prefix="/api")
from app.core.auth import get_current_user
from app.models.user import User
from app.models.case import Case
from app.models.evidence import Evidence
from app.models.entity import Entity
from app.models.relationship import Relationship
from app.services.evidence_service import EvidenceService


@pytest.fixture
async def db_session(tmp_path):
    engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'test_kg_timeline.db'}", future=True)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    async_session = async_sessionmaker(bind=engine, class_=AsyncSession, expire_on_commit=False)
    async with async_session() as session:
        yield session
    await engine.dispose()


@pytest.mark.asyncio
async def test_linux_case_entities_and_relationships_prefer_postgres(db_session):
    owner = User(id="u1", username="owner", email="owner@example.com", hashed_password="x", role="INVESTIGATOR")
    case = Case(id="c1", case_number="CASE-2026-UBUNTU-BENCHMARK-003", title="Linux Case", created_by_id="u1")
    ev = Evidence(id="ev1", case_id="c1", file_name="auth.log", file_path="/nonexistent/auth.log", file_type="LOG")
    ent1 = Entity(id="e1", case_id="c1", entity_type="USER", name="root", identifier="root")
    ent2 = Entity(id="e2", case_id="c1", entity_type="IP", name="10.0.0.5", identifier="10.0.0.5")
    rel = Relationship(
        id="r1",
        case_id="c1",
        source_entity_id="e1",
        target_entity_id="e2",
        relationship_type="CONNECTED_FROM",
    )
    db_session.add_all([owner, case, ev, ent1, ent2, rel])
    await db_session.commit()

    app.dependency_overrides[get_db] = lambda: db_session
    app.dependency_overrides[get_current_user] = lambda: owner
    try:
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            ent_resp = await client.get("/api/cases/c1/entities")
            assert ent_resp.status_code == 200
            assert ent_resp.json()["total"] == 2

            rel_resp = await client.get("/api/cases/c1/relationships")
            assert rel_resp.status_code == 200
            assert rel_resp.json()["total"] == 1
    finally:
        app.dependency_overrides.clear()


@pytest.mark.asyncio
async def test_empty_db_triggers_fallback_and_auth_enforced(db_session):
    owner = User(id="u1", username="owner", email="owner@example.com", hashed_password="x", role="INVESTIGATOR")
    other = User(id="u2", username="other", email="other@example.com", hashed_password="x", role="INVESTIGATOR")
    case = Case(id="c2", case_number="CASE-2026-UBUNTU-BENCHMARK-003", title="Empty DB Case", created_by_id="u1")
    db_session.add_all([owner, other, case])
    await db_session.commit()

    app.dependency_overrides[get_db] = lambda: db_session
    app.dependency_overrides[get_current_user] = lambda: other
    try:
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            missing_resp = await client.get("/api/cases/nonexistent-case/entities")
            assert missing_resp.status_code == 404

        app.dependency_overrides[get_current_user] = lambda: owner
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            ent_resp = await client.get("/api/cases/c2/entities")
            assert ent_resp.status_code == 200
            assert ent_resp.json()["total"] == 0
            assert ent_resp.json().get("is_evidence_verified") is True
    finally:
        app.dependency_overrides.clear()


@pytest.mark.asyncio
async def test_timeline_s3_retrieval_and_error_handling(db_session, tmp_path, monkeypatch):
    owner = User(id="u1", username="owner", email="owner@example.com", hashed_password="x", role="INVESTIGATOR")
    case = Case(id="c3", case_number="CASE-2026-UBUNTU-BENCHMARK-003", title="Timeline S3 Case", created_by_id="u1")
    log_file = tmp_path / "auth.log"
    log_content = "Sep 11 09:12:01 ubuntu sshd[1200]: Accepted password for student from 10.0.0.5 port 22 ssh2\n"
    log_bytes = log_content.encode("utf-8")
    log_file.write_bytes(log_bytes)
    good_hash = hashlib.sha256(log_bytes).hexdigest()

    ev = Evidence(id="ev3", case_id="c3", file_name="auth.log", file_path=str(log_file), file_type="LOG", hash_sha256=good_hash)
    db_session.add_all([owner, case, ev])
    await db_session.commit()

    monkeypatch.setattr(EvidenceService, "resolve_accessible_path", staticmethod(lambda *a, **kw: str(log_file)))
    app.dependency_overrides[get_db] = lambda: db_session
    app.dependency_overrides[get_current_user] = lambda: owner
    try:
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            ok_resp = await client.get("/api/cases/c3/timeline")
            assert ok_resp.status_code == 200
            assert len(ok_resp.json()["timeline"]) == 1

            # Missing S3 object -> 503 instead of silent empty timeline
            monkeypatch.setattr(EvidenceService, "resolve_accessible_path", staticmethod(lambda *a, **kw: None))
            err_resp = await client.get("/api/cases/c3/timeline")
            assert err_resp.status_code == 503

            # Hash mismatch -> 503
            monkeypatch.setattr(EvidenceService, "resolve_accessible_path", staticmethod(lambda *a, **kw: str(log_file)))
            ev.hash_sha256 = "0" * 64
            await db_session.commit()
            hash_resp = await client.get("/api/cases/c3/timeline")
            assert hash_resp.status_code == 503
    finally:
        app.dependency_overrides.clear()


def test_s3_client_uses_s3v4_path_style_and_normalizes_config(monkeypatch):
    import sys
    import types
    from app.core.config import settings

    captured = {}

    class FakeConfig:
        def __init__(self, **kwargs):
            self.signature_version = kwargs.get("signature_version")
            self.s3 = kwargs.get("s3")

    fake_boto3 = types.ModuleType("boto3")

    def fake_boto3_client(service_name, **kwargs):
        captured["service_name"] = service_name
        captured["kwargs"] = kwargs
        return object()

    fake_boto3.client = fake_boto3_client
    fake_botocore = types.ModuleType("botocore")
    fake_botocore_config = types.ModuleType("botocore.config")
    fake_botocore_config.Config = FakeConfig

    monkeypatch.setitem(sys.modules, "boto3", fake_boto3)
    monkeypatch.setitem(sys.modules, "botocore", fake_botocore)
    monkeypatch.setitem(sys.modules, "botocore.config", fake_botocore_config)
    monkeypatch.setattr(settings, "S3_ENDPOINT_URL", "  https://s3.us-east-1.amazonaws.com///  ")
    monkeypatch.setattr(settings, "S3_REGION", "  us-east-1 \n")
    monkeypatch.setattr(settings, "S3_ACCESS_KEY_ID", "  test-access-key  ")
    monkeypatch.setattr(settings, "S3_SECRET_ACCESS_KEY", "  test-secret-key\n")

    EvidenceService._get_s3_client()

    assert captured["service_name"] == "s3"
    kw = captured["kwargs"]
    assert kw["endpoint_url"] == "https://s3.us-east-1.amazonaws.com"
    assert kw["region_name"] == "us-east-1"
    assert kw["aws_access_key_id"] == "test-access-key"
    assert kw["aws_secret_access_key"] == "test-secret-key"
    assert kw["config"].signature_version == "s3v4"
    assert kw["config"].s3 == {"addressing_style": "path"}
