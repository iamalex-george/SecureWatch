"""Enforce identity for event-linked alerts.

Revision ID: 0002_alert_identity
Revises: 0001_baseline
Create Date: 2026-12-14
"""

from typing import Sequence, Union

from alembic import context, op
import sqlalchemy as sa


revision: str = "0002_alert_identity"
down_revision: Union[str, None] = "0001_baseline"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


INDEX_NAME = "uq_alerts_event_id_rule_name"


def _duplicate_alert_groups():
    connection = op.get_bind()
    groups = connection.execute(sa.text("""
        SELECT event_id, rule_name, COUNT(*) AS duplicate_count
        FROM alerts
        WHERE event_id IS NOT NULL
        GROUP BY event_id, rule_name
        HAVING COUNT(*) > 1
        ORDER BY event_id, rule_name
    """)).mappings().all()

    duplicates = []
    for group in groups:
        ids = connection.execute(sa.text("""
            SELECT id
            FROM alerts
            WHERE event_id = :event_id
              AND rule_name = :rule_name
            ORDER BY id
        """), {
            "event_id": group["event_id"],
            "rule_name": group["rule_name"],
        }).scalars().all()
        duplicates.append({
            "event_id": group["event_id"],
            "rule_name": group["rule_name"],
            "count": group["duplicate_count"],
            "alert_ids": ids,
        })
    return duplicates


def upgrade() -> None:
    # Offline SQL generation cannot inspect existing data. It renders the
    # index DDL only; operators must run duplicate-alerts preflight against
    # the intended disposable copy before applying generated SQL.
    if not context.is_offline_mode():
        duplicates = _duplicate_alert_groups()
        if duplicates:
            raise RuntimeError(
                "Cannot enforce alert identity while duplicate non-null "
                "(event_id, rule_name) keys exist. No rows were changed. "
                f"Review and resolve these groups explicitly: {duplicates}"
            )

    op.create_index(
        INDEX_NAME,
        "alerts",
        ["event_id", "rule_name"],
        unique=True,
    )


def downgrade() -> None:
    op.drop_index(INDEX_NAME, table_name="alerts")
