"""
Read-only supplemental preflight for Case 004 Milestone 6B.

Matches actual SQLAlchemy models (Lead.id, Lead.title, Lead.status, Lead.reviewed_at,
Lead.reviewed_by, Lead.analysis_details) and verifies table/column existence via
SQLAlchemy inspect() before querying. Reuses Settings.normalize_database_url()
and backend/.env loading conventions from preflight_phase7b.py.

NEVER prints credentials and performs ZERO writes.
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, List

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from dotenv import load_dotenv
from sqlalchemy import create_engine, inspect, text

CASE_004_UUID = "3cafbc82-f6b0-4979-a81f-1626a62ee076"
SUPP_PREFIX = f"cases/{CASE_004_UUID}/evidence/supplemental_m2b/"
TARGET_TABLES = (
    "evidence",
    "entities",
    "relationships",
    "investigation_runs",
    "investigation_tasks",
    "findings",
    "leads",
    "audit_events",
)

load_dotenv(BACKEND_DIR / ".env", override=False)


def inspect_case004_database(engine: Any, case_id: str = CASE_004_UUID) -> Dict[str, Any]:
    """Pure read-only inspection reusable with both live PostgreSQL and isolated SQLite fixtures."""
    with engine.connect() as conn:
        insp = inspect(conn)
        existing_tables = set(insp.get_table_names())

        counts: Dict[str, Any] = {}
        for tbl in TARGET_TABLES:
            if tbl not in existing_tables:
                counts[tbl] = "TABLE_NOT_PRESENT"
                continue
            cols = {c["name"] for c in insp.get_columns(tbl)}
            if "case_id" not in cols:
                counts[tbl] = "NO_CASE_ID_COLUMN"
                continue
            counts[tbl] = conn.execute(
                text(f"SELECT COUNT(*) FROM {tbl} WHERE case_id = :cid"),
                {"cid": case_id},
            ).scalar()

        existing_leads: List[Dict[str, Any]] = []
        lead_cols: List[str] = []
        if "leads" in existing_tables:
            col_set = {c["name"] for c in insp.get_columns("leads")}
            lead_cols = sorted(col_set)
            select_cols = [c for c in ("id", "title", "status", "reviewed_at", "reviewed_by", "analysis_details") if c in col_set]
            if select_cols and "case_id" in col_set:
                order_col = "id" if "id" in col_set else select_cols[0]
                rows = conn.execute(
                    text(f"SELECT {', '.join(select_cols)} FROM leads WHERE case_id = :cid ORDER BY {order_col}"),
                    {"cid": case_id},
                ).mappings().fetchall()
                for row in rows:
                    item: Dict[str, Any] = {}
                    for col in select_cols:
                        val = row.get(col)
                        if col == "analysis_details":
                            if isinstance(val, str):
                                try:
                                    val = json.loads(val)
                                except Exception:
                                    val = None
                            item["lead_key"] = val.get("lead_key") if isinstance(val, dict) else None
                        elif col == "reviewed_at":
                            item[col] = str(val) if val else None
                        else:
                            item[col] = val
                    existing_leads.append(item)

        return {
            "tables_checked": list(TARGET_TABLES),
            "existing_tables_count": len(existing_tables),
            "lead_columns_present": lead_cols,
            "database_counts": counts,
            "existing_leads": existing_leads,
        }


def main() -> int:
    report: Dict[str, Any] = {
        "mode": "READ_ONLY_CASE004_SUPPLEMENTAL_PREFLIGHT",
        "case_id": CASE_004_UUID,
    }

    db_url = (os.environ.get("DATABASE_URL") or "").strip()
    if db_url:
        # Use sync psycopg/sqlite URL safely (Settings.normalize_database_url may emit asyncpg/aiosqlite)
        sync_url = db_url
        if sync_url.startswith("postgres://"):
            sync_url = "postgresql+psycopg://" + sync_url[len("postgres://"):]
        elif sync_url.startswith("postgresql://"):
            sync_url = "postgresql+psycopg://" + sync_url[len("postgresql://"):]
        elif "+asyncpg" in sync_url:
            sync_url = sync_url.replace("+asyncpg", "+psycopg")
        eng = create_engine(sync_url)
        report.update(inspect_case004_database(eng, CASE_004_UUID))
    else:
        report["database_counts"] = "MISSING_DATABASE_URL"

    bucket = (os.environ.get("S3_BUCKET_NAME") or "").strip()
    endpoint = (os.environ.get("S3_ENDPOINT_URL") or "").strip()
    if bucket and endpoint:
        import boto3
        s3 = boto3.client(
            "s3",
            endpoint_url=endpoint,
            region_name=os.environ.get("S3_REGION", "us-east-1"),
            aws_access_key_id=os.environ.get("S3_ACCESS_KEY_ID"),
            aws_secret_access_key=os.environ.get("S3_SECRET_ACCESS_KEY"),
        )
        paginator = s3.get_paginator("list_objects_v2")
        s3_keys: List[str] = []
        s3_total_bytes = 0
        for page in paginator.paginate(Bucket=bucket, Prefix=SUPP_PREFIX):
            for obj in page.get("Contents", []):
                s3_keys.append(obj["Key"])
                s3_total_bytes += int(obj.get("Size", 0))
        report["supplemental_s3_prefix"] = SUPP_PREFIX
        report["supplemental_s3_existing_count"] = len(s3_keys)
        report["supplemental_s3_total_bytes"] = s3_total_bytes
        restricted_present = [
            k for k in s3_keys
            if any(k.lower().endswith(f"_{r}") or f"/{r}" in k.lower() for r in ("sam", "sam.log", "smdata.dat", "agent.ini", "system", "system.log", "software", "software.log"))
        ]
        report["restricted_files_found_in_s3"] = restricted_present
    else:
        report["supplemental_s3_existing_count"] = "MISSING_S3_CONFIG"

    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
