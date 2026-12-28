"""
Read-Only Phase 7B Production Preflight Verification Script.

STRICTLY READ-ONLY:
- Never executes migrations, inserts, updates, deletes, or S3 uploads.
- Never prints or logs secret values, connection strings, tokens, or keys.
- Requires explicit --execute-readonly flag before connecting to configured resources.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
from pathlib import Path
import sys
from typing import Any, Dict, List

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from dotenv import load_dotenv

from app.core.config import Settings
from app.parsers.dispatcher import CASE_003_NUMBER, CASE_003_UUID, CASE_004_NUMBER, CASE_004_UUID

ENV_FILE_PATH = BACKEND_DIR / ".env"


def load_backend_dotenv() -> bool:
    """Loads backend/.env relative to script path without overriding existing env vars."""
    if ENV_FILE_PATH.is_file():
        return bool(load_dotenv(dotenv_path=ENV_FILE_PATH, override=False))
    return False


REQUIRED_ENV_VARS = [
    "DATABASE_URL",
    "EVIDENCE_STORAGE_BACKEND",
    "EVIDENCE_CACHE_PATH",
    "S3_ENDPOINT_URL",
    "S3_BUCKET_NAME",
    "S3_REGION",
    "S3_ACCESS_KEY_ID",
    "S3_SECRET_ACCESS_KEY",
]


def check_env_presence() -> Dict[str, Any]:
    """Reports ONLY boolean presence (never reads/prints secret values)."""
    status = {name: bool((os.getenv(name) or "").strip()) for name in REQUIRED_ENV_VARS}
    missing = [k for k, ok in status.items() if not ok]
    return {
        "env_var_presence": status,
        "missing_env_vars": missing,
        "all_required_present": len(missing) == 0,
    }


async def check_database_readonly(db_url: str) -> Dict[str, Any]:
    from sqlalchemy import inspect, text
    from sqlalchemy.ext.asyncio import create_async_engine

    norm_url = Settings.normalize_database_url(db_url)
    engine = create_async_engine(norm_url, future=True)
    try:
        async with engine.connect() as conn:
            # Migration revision
            def _inspect_schema(sync_conn: Any) -> Dict[str, Any]:
                insp = inspect(sync_conn)
                tables = set(insp.get_table_names())
                case_cols = {c["name"] for c in insp.get_columns("cases")} if "cases" in tables else set()
                return {
                    "tables_present": len(tables),
                    "has_alembic_version": "alembic_version" in tables,
                    "has_case_profile_column": "case_profile" in case_cols,
                }

            schema_info = await conn.run_sync(_inspect_schema)
            alembic_rev = None
            if schema_info["has_alembic_version"]:
                row = (await conn.execute(text("SELECT version_num FROM alembic_version LIMIT 1"))).fetchone()
                alembic_rev = row[0] if row else None

            # Case 003 read-only checks
            c3_row = (
                await conn.execute(
                    text("SELECT id, case_number FROM cases WHERE id = :cid OR case_number = :cnum LIMIT 1"),
                    {"cid": CASE_003_UUID, "cnum": CASE_003_NUMBER},
                )
            ).fetchone()

            c3_counts: Dict[str, int] = {}
            c3_s3_keys = 0
            c3_s3_key_list: List[str] = []
            if c3_row:
                for tbl in ("evidence", "entities", "relationships", "investigation_runs", "investigation_tasks", "findings", "leads", "audit_events"):
                    cnt = (await conn.execute(text(f"SELECT COUNT(*) FROM {tbl} WHERE case_id = :cid"), {"cid": c3_row[0]})).scalar()
                    c3_counts[tbl] = int(cnt or 0)
                c3_ev_rows = (
                    await conn.execute(
                        text("SELECT file_path FROM evidence WHERE case_id = :cid AND file_path LIKE :pfx"),
                        {"cid": c3_row[0], "pfx": f"cases/{c3_row[0]}/%"},
                    )
                ).fetchall()
                c3_s3_key_list = [str(r[0]) for r in c3_ev_rows if r and r[0]]
                c3_s3_keys = len(c3_s3_key_list)

            # Case 004 conflict check
            c4_row = (
                await conn.execute(
                    text("SELECT id, case_number FROM cases WHERE id = :cid OR case_number = :cnum LIMIT 1"),
                    {"cid": CASE_004_UUID, "cnum": CASE_004_NUMBER},
                )
            ).fetchone()

            return {
                "connected": True,
                "alembic_revision": alembic_rev,
                "schema": schema_info,
                "case_003": {
                    "present": c3_row is not None,
                    "id_matches": bool(c3_row and c3_row[0] == CASE_003_UUID),
                    "number_matches": bool(c3_row and c3_row[1] == CASE_003_NUMBER),
                    "row_counts": c3_counts,
                    "s3_key_evidence_rows": c3_s3_keys,
                    "_s3_keys": c3_s3_key_list,
                },
                "case_004": {
                    "already_present": c4_row is not None,
                    "existing_id": c4_row[0] if c4_row else None,
                    "existing_number": c4_row[1] if c4_row else None,
                },
            }
    finally:
        await engine.dispose()


def check_s3_readonly(c3_expected_keys: List[str] | None = None) -> Dict[str, Any]:
    import boto3
    from botocore.config import Config

    bucket = (os.getenv("S3_BUCKET_NAME") or "").strip()
    if not bucket:
        return {"connected": False, "error": "S3_BUCKET_NAME not set"}

    endpoint_url = (os.getenv("S3_ENDPOINT_URL") or "").strip().rstrip("/") or None
    region_name = (os.getenv("S3_REGION") or "").strip() or "us-east-1"
    access_key = (os.getenv("S3_ACCESS_KEY_ID") or "").strip() or None
    secret_key = (os.getenv("S3_SECRET_ACCESS_KEY") or "").strip() or None

    s3 = boto3.client(
        "s3",
        endpoint_url=endpoint_url,
        region_name=region_name,
        aws_access_key_id=access_key,
        aws_secret_access_key=secret_key,
        config=Config(
            signature_version="s3v4",
            s3={"addressing_style": "path"},
        ),
    )
    c3_prefix = f"cases/{CASE_003_UUID}/"
    c4_prefix = f"cases/{CASE_004_UUID}/"

    def _count_prefix(prefix: str) -> Dict[str, Any]:
        paginator = s3.get_paginator("list_objects_v2")
        count = 0
        total_bytes = 0
        for page in paginator.paginate(Bucket=bucket, Prefix=prefix):
            for obj in page.get("Contents", []):
                count += 1
                total_bytes += int(obj.get("Size", 0))
        return {"object_count": count, "total_bytes": total_bytes}

    c3_availability: Dict[str, Any] = {"checked": 0, "available": 0, "missing": 0}
    for key in c3_expected_keys or []:
        c3_availability["checked"] += 1
        try:
            s3.head_object(Bucket=bucket, Key=key)
            c3_availability["available"] += 1
        except Exception:
            c3_availability["missing"] += 1

    return {
        "connected": True,
        "case_003_namespace": _count_prefix(c3_prefix),
        "case_003_db_object_availability": c3_availability,
        "case_004_namespace": _count_prefix(c4_prefix),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Read-Only Phase 7B Production Preflight Check")
    parser.add_argument(
        "--execute-readonly",
        action="store_true",
        help="Explicitly connect (read-only) to configured DATABASE_URL and S3 bucket",
    )
    args = parser.parse_args()

    dotenv_loaded = load_backend_dotenv()
    result: Dict[str, Any] = {
        "mode": "READ_ONLY_PREFLIGHT",
        "dotenv_loaded": dotenv_loaded,
        "dotenv_file_exists": ENV_FILE_PATH.is_file(),
        "executed_remote_checks": bool(args.execute_readonly),
        "env_check": check_env_presence(),
    }

    if not args.execute_readonly:
        result["status"] = "ENV_CHECK_ONLY"
        result["note"] = "Pass --execute-readonly only after configuring .env and receiving Phase 7B approval."
        print(json.dumps(result, indent=2))
        return 0

    c3_expected_keys: List[str] = []
    db_url = (os.getenv("DATABASE_URL") or "").strip()
    if db_url:
        try:
            db_res = asyncio.run(check_database_readonly(db_url))
            c3_expected_keys = db_res.get("case_003", {}).pop("_s3_keys", [])
            result["database"] = db_res
        except Exception as exc:
            result["database"] = {"connected": False, "error_type": type(exc).__name__}
    else:
        result["database"] = {"connected": False, "error": "DATABASE_URL not set"}

    try:
        result["s3"] = check_s3_readonly(c3_expected_keys=c3_expected_keys)
    except Exception as exc:
        result["s3"] = {"connected": False, "error_type": type(exc).__name__}

    result["status"] = "PREFLIGHT_COMPLETE"
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
