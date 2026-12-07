"""users roles and ticket requester

Revision ID: 0002
Revises: 0001
Create Date: 2026-10-22 19:11:54.975555

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '0002'
down_revision: Union[str, Sequence[str], None] = '0001'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

user_role = sa.Enum('REQUESTER', 'AGENT', 'ADMIN', name='userrole')


def upgrade() -> None:
    """Upgrade schema."""
    op.add_column('tickets', sa.Column('requester_id', sa.Integer(), nullable=True))
    op.create_index(op.f('ix_tickets_requester_id'), 'tickets', ['requester_id'], unique=False)
    op.create_foreign_key('fk_tickets_requester_id_users', 'tickets', 'users', ['requester_id'], ['id'])

    # El rol pasa de texto libre a enum. Los valores antiguos se mapean:
    # 'admin' -> ADMIN y el resto (p. ej. el 'analyst' por defecto) -> AGENT.
    user_role.create(op.get_bind(), checkfirst=True)
    op.execute("UPDATE users SET role = CASE WHEN lower(role) = 'admin' THEN 'ADMIN' ELSE 'AGENT' END")
    op.alter_column(
        'users', 'role',
        existing_type=sa.VARCHAR(length=32),
        type_=user_role,
        existing_nullable=False,
        postgresql_using="role::userrole",
    )


def downgrade() -> None:
    """Downgrade schema."""
    op.alter_column(
        'users', 'role',
        existing_type=user_role,
        type_=sa.VARCHAR(length=32),
        existing_nullable=False,
        postgresql_using="lower(role::text)",
    )
    user_role.drop(op.get_bind(), checkfirst=True)

    op.drop_constraint('fk_tickets_requester_id_users', 'tickets', type_='foreignkey')
    op.drop_index(op.f('ix_tickets_requester_id'), table_name='tickets')
    op.drop_column('tickets', 'requester_id')
