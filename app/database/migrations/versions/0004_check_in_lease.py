"""License check-in and lease (ADR-006): whether a license requires check-in, and each install's latest check-in and
lease. Licenses issued before this were signed without `leaseDays`, so existing rows are filled with false; new rows
always set the value. Audit actions are a plain string column (no database list), so the two new actions need no
change here.

Revision ID: 0004
Revises: 0003
Create Date: 2026-12-11
"""
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = '0004'
down_revision: str | None = '0003'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column('license', sa.Column('requires_check_in', sa.Boolean(), nullable=False,
                                       server_default=sa.false()))
    op.alter_column('license', 'requires_check_in', server_default=None)    # the app always sets it
    op.add_column('install', sa.Column('last_check_in_at', sa.DateTime(timezone=True), nullable=True))
    op.add_column('install', sa.Column('lease_status', sa.String(length=12), nullable=True))
    op.add_column('install', sa.Column('lease_expires_at', sa.DateTime(timezone=True), nullable=True))


def downgrade() -> None:
    op.drop_column('install', 'lease_expires_at')
    op.drop_column('install', 'lease_status')
    op.drop_column('install', 'last_check_in_at')
    op.drop_column('license', 'requires_check_in')
