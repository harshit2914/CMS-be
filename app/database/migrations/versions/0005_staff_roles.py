"""Staff roles (ADR-007): roles move from a fixed text column to the `staff_role` table, so Super Admins can add
roles and choose their permissions.

Seeds the four system roles, then points every existing staff member at the Super Admin role (the only role that
existed before), so nobody loses access. The seed is a snapshot on purpose: migrations never import app code, and
the app keeps system roles in step with app/core/permissions.py at start-up.

Downgrade maps everyone back to 'super_admin' text; custom roles are dropped.

Revision ID: 0005
Revises: 0004
Create Date: 2026-12-16
"""
from collections.abc import Sequence
from datetime import datetime, timezone

import sqlalchemy as sa
from alembic import op

revision: str = '0005'
down_revision: str | None = '0004'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_SEED = (
    ('super_admin', 'Super Admin', 'Everything, including staff, roles and opening feeds.', 0, ['*']),
    ('license_manager', 'License Manager', 'Runs customers, licenses and installs. Cannot open feeds or manage staff.',
     10, ['CUSTOMERS:CUSTOMERS:VIEW', 'CUSTOMERS:CUSTOMERS:MANAGE', 'LICENSES:LICENSES:VIEW',
          'LICENSES:LICENSES:ISSUE', 'INSTALLS:INSTALLS:VIEW', 'INSTALLS:ENROLLMENT:CREATE',
          'INSTALLS:INSTALLS:REVOKE', 'FEEDS:FEEDS:VIEW']),
    ('support', 'Support', 'Sees customers, licenses, installs and feeds. Changes nothing.', 20,
     ['CUSTOMERS:CUSTOMERS:VIEW', 'LICENSES:LICENSES:VIEW', 'INSTALLS:INSTALLS:VIEW', 'FEEDS:FEEDS:VIEW']),
    ('auditor', 'Auditor', 'Reads the audit log and the customer list.', 30,
     ['AUDIT:LOGS:VIEW', 'CUSTOMERS:CUSTOMERS:VIEW']),
)


def upgrade() -> None:
    role = op.create_table(
        'staff_role',
        sa.Column('id', sa.BigInteger(), nullable=False),
        sa.Column('key', sa.String(length=30), nullable=True),
        sa.Column('name', sa.String(length=50), nullable=False),
        sa.Column('description', sa.String(length=200), nullable=True),
        sa.Column('permissions', sa.JSON(), nullable=False),
        sa.Column('priority', sa.Integer(), nullable=False),
        sa.Column('is_system', sa.Boolean(), nullable=False),
        sa.Column('created_by', sa.BigInteger(), nullable=True),
        sa.Column('updated_by', sa.BigInteger(), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['created_by'], ['staff_user.id'], name='fk_staff_role_created_by',
                                ondelete='SET NULL'),
        sa.ForeignKeyConstraint(['updated_by'], ['staff_user.id'], name='fk_staff_role_updated_by',
                                ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('key'),
        sa.UniqueConstraint('name'),
    )
    now = datetime.now(timezone.utc)
    op.bulk_insert(role, [{'key': key, 'name': name, 'description': description, 'priority': priority,
                           'permissions': permissions, 'is_system': True, 'created_at': now, 'updated_at': now}
                          for key, name, description, priority, permissions in _SEED])

    op.add_column('staff_user', sa.Column('role_id', sa.BigInteger(), nullable=True))
    op.execute("UPDATE staff_user SET role_id = (SELECT id FROM staff_role WHERE key = 'super_admin')")
    op.alter_column('staff_user', 'role_id', nullable=False)
    op.create_foreign_key('fk_staff_user_role_id', 'staff_user', 'staff_role', ['role_id'], ['id'],
                          ondelete='RESTRICT')
    op.create_index('ix_staff_user_role_id', 'staff_user', ['role_id'])
    op.drop_constraint('ck_staff_user_role', 'staff_user', type_='check')
    op.drop_column('staff_user', 'role')


def downgrade() -> None:
    op.add_column('staff_user', sa.Column('role', sa.String(length=30), nullable=False,
                                          server_default='super_admin'))
    op.alter_column('staff_user', 'role', server_default=None)
    op.create_check_constraint('ck_staff_user_role', 'staff_user', "role IN ('super_admin')")
    op.drop_index('ix_staff_user_role_id', table_name='staff_user')
    op.drop_constraint('fk_staff_user_role_id', 'staff_user', type_='foreignkey')
    op.drop_column('staff_user', 'role_id')
    op.drop_table('staff_role')
