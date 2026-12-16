"""Feed IDs unique per customer, not across customers: a repeat is judged inside one tenant only, so no answer says
anything about another customer's feeds (QA, 10 Dec 2026). Plus the index the customer's feed list reads by.

Revision ID: 0003
Revises: 0002
Create Date: 2026-12-10
"""
from collections.abc import Sequence

from alembic import op

revision: str = '0003'
down_revision: str | None = '0002'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.drop_constraint('feed_feed_id_key', 'feed', type_='unique')
    op.create_unique_constraint('uq_feed_customer_feed', 'feed', ['customer_id', 'feed_id'])
    op.create_index('ix_feed_customer_received', 'feed', ['customer_id', 'received_at'], unique=False)


def downgrade() -> None:
    op.drop_index('ix_feed_customer_received', table_name='feed')
    op.drop_constraint('uq_feed_customer_feed', 'feed', type_='unique')
    op.create_unique_constraint('feed_feed_id_key', 'feed', ['feed_id'])
