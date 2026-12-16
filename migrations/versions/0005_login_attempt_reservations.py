"""Add expiring per-request login admission reservations.

Revision ID: 0005_login_attempt_reservations
Revises: 0004_login_rate_limits
Create Date: 2026-12-14
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "0005_login_attempt_reservations"
down_revision: Union[str, None] = "0004_login_rate_limits"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "login_rate_limit_reservations",
        sa.Column("reservation_id", sa.String(length=32), nullable=False),
        sa.Column("client_key", sa.String(length=64), nullable=False),
        sa.Column("window_started_at", sa.Text(), nullable=False),
        sa.Column("expires_at", sa.Text(), nullable=False),
        sa.ForeignKeyConstraint(
            ["client_key"],
            ["login_rate_limits.client_key"],
            name="fk_login_rate_limit_reservations_client_key_login_rate_limits",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("reservation_id", name="pk_login_rate_limit_reservations"),
    )
    op.create_index(
        "ix_login_rate_limit_reservations_client_key",
        "login_rate_limit_reservations",
        ["client_key"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_login_rate_limit_reservations_client_key",
        table_name="login_rate_limit_reservations",
    )
    op.drop_table("login_rate_limit_reservations")
