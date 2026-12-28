"""Merge Windows Case 004 profile migration and Audio Forensics tables migration

Revision ID: 0004_merge_windows_and_audio
Revises: 0003_add_case_profile_column, 0003_add_audio_forensics
Create Date: 2026-12-28
"""
from typing import Sequence, Union


revision: str = "0004_merge_windows_and_audio"
down_revision: Union[str, Sequence[str], None] = (
    "0003_add_case_profile_column",
    "0003_add_audio_forensics",
)
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Merge revision — no additional schema operations required."""


def downgrade() -> None:
    """Merge revision — no additional schema operations required."""
