"""Add nullable case_profile column to cases table for durable OS/dataset routing.

Revision ID: 0003_add_case_profile_column
Revises: 0002_widen_entity_ids
Create Date: 2026-12-21 23:50:00.000000

Additive, non-destructive migration:
- Adds nullable VARCHAR(50) column `case_profile` to `cases`.
- Preserves all existing rows (Case 003 remains untouched; backfills only Case 003's
  explicit profile label if present — never resets tables or alters audit hashes).
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "0003_add_case_profile_column"
down_revision: Union[str, None] = "0002_widen_entity_ids"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    from alembic import context as alembic_context

    is_offline = False
    try:
        is_offline = bool(alembic_context.is_offline_mode())
    except Exception:
        is_offline = False

    if is_offline:
        op.add_column("cases", sa.Column("case_profile", sa.String(length=50), nullable=True))
        op.create_index("ix_cases_case_profile", "cases", ["case_profile"], unique=False)
    else:
        bind = op.get_bind()
        inspector = sa.inspect(bind)
        cols = {c["name"] for c in inspector.get_columns("cases")}
        if "case_profile" not in cols:
            op.add_column("cases", sa.Column("case_profile", sa.String(length=50), nullable=True))
        existing_indexes = {ix["name"] for ix in inspector.get_indexes("cases")}
        if "ix_cases_case_profile" not in existing_indexes:
            op.create_index("ix_cases_case_profile", "cases", ["case_profile"], unique=False)

    # Safe backfill for existing Case 003 only; never alters unknown cases to Linux
    op.execute(
        sa.text(
            "UPDATE cases SET case_profile = 'LINUX_BENCHMARK_003' "
            "WHERE case_number = 'CASE-2026-UBUNTU-BENCHMARK-003' AND case_profile IS NULL"
        )
    )


def downgrade() -> None:
    from alembic import context as alembic_context

    is_offline = False
    try:
        is_offline = bool(alembic_context.is_offline_mode())
    except Exception:
        is_offline = False

    if is_offline:
        op.drop_index("ix_cases_case_profile", table_name="cases")
        op.drop_column("cases", "case_profile")
        return

    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if "ix_cases_case_profile" in {ix["name"] for ix in inspector.get_indexes("cases")}:
        op.drop_index("ix_cases_case_profile", table_name="cases")
    if "case_profile" in {c["name"] for c in inspector.get_columns("cases")}:
        if bind.dialect.name == "postgresql":
            op.drop_column("cases", "case_profile")
        else:
            with op.batch_alter_table("cases") as batch_op:
                batch_op.drop_column("case_profile")
