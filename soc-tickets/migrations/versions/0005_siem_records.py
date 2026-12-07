"""siem records (metrics snapshots and alert emails mirrored from the SIEM)

Revision ID: 0005
Revises: 0004
Create Date: 2026-11-06 02:40:00

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
import sqlmodel


# revision identifiers, used by Alembic.
revision: str = '0005'
down_revision: Union[str, Sequence[str], None] = '0004'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.create_table(
        'siem_records',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('kind', sqlmodel.sql.sqltypes.AutoString(length=16), nullable=False),
        sa.Column('ref', sqlmodel.sql.sqltypes.AutoString(length=255), nullable=False),
        sa.Column('score', sa.Integer(), nullable=True),
        sa.Column('subject', sqlmodel.sql.sqltypes.AutoString(length=256), nullable=True),
        sa.Column('recipient', sqlmodel.sql.sqltypes.AutoString(length=256), nullable=True),
        sa.Column('payload', sa.Text(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('ref'),
    )
    op.create_index(op.f('ix_siem_records_kind'), 'siem_records', ['kind'], unique=False)


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_index(op.f('ix_siem_records_kind'), table_name='siem_records')
    op.drop_table('siem_records')
