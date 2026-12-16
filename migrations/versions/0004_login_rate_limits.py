"""Add shared persistent login throttling state.

Revision ID: 0004_login_rate_limits
Revises: 0003_utc_timestamp_defaults
Create Date: 2026-12-14
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "0004_login_rate_limits"
down_revision: Union[str, None] = "0003_utc_timestamp_defaults"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "login_rate_limits",
        sa.Column("client_key", sa.String(length=64), nullable=False),
        sa.Column("window_started_at", sa.Text(), nullable=False),
        sa.Column("failed_attempts", sa.Integer(), nullable=False),
        sa.Column("cooldown_until", sa.Text(), nullable=True),
        sa.PrimaryKeyConstraint("client_key", name="pk_login_rate_limits"),
    )


def downgrade() -> None:
    op.drop_table("login_rate_limits")
