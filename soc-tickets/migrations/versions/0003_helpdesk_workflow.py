"""helpdesk workflow: SLA pause, internal comments, ticket source, notification outbox

Sustituye a scripts/migrate_helpdesk_workflow.py (que se aplicaba a mano).

Revision ID: 0003
Revises: 0002
Create Date: 2026-10-22 20:30:00

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
import sqlmodel


# revision identifiers, used by Alembic.
revision: str = '0003'
down_revision: Union[str, Sequence[str], None] = '0002'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

ticket_source = sa.Enum('WEB', 'CLI', 'EMAIL', 'WEBHOOK', 'FORM', name='ticketsource')


def upgrade() -> None:
    """Upgrade schema."""
    # ADD VALUE no puede ejecutarse dentro de una transacción en todas las versiones de Postgres
    with op.get_context().autocommit_block():
        op.execute("ALTER TYPE auditaction ADD VALUE IF NOT EXISTS 'TRANSITION'")
        op.execute("ALTER TYPE auditaction ADD VALUE IF NOT EXISTS 'CLAIM'")

    ticket_source.create(op.get_bind(), checkfirst=True)
    op.add_column('tickets', sa.Column('source', ticket_source, nullable=False, server_default='WEB'))
    op.add_column('tickets', sa.Column('external_ref', sqlmodel.sql.sqltypes.AutoString(length=255), nullable=True))
    op.add_column('tickets', sa.Column('first_response_at', sa.DateTime(timezone=True), nullable=True))
    op.add_column('tickets', sa.Column('sla_paused_at', sa.DateTime(timezone=True), nullable=True))
    op.add_column('tickets', sa.Column('sla_paused_total_s', sa.Integer(), nullable=False, server_default='0'))
    op.create_index(op.f('ix_tickets_external_ref'), 'tickets', ['external_ref'], unique=False)

    op.add_column('ticket_comments', sa.Column('is_internal', sa.Boolean(), nullable=False, server_default=sa.false()))

    op.create_table(
        'notification_outbox',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('event', sqlmodel.sql.sqltypes.AutoString(length=64), nullable=False),
        sa.Column('ticket_id', sa.Integer(), nullable=False),
        sa.Column('recipient_id', sa.Integer(), nullable=True),
        sa.Column('payload', sqlmodel.sql.sqltypes.AutoString(), nullable=True),
        sa.Column('status', sqlmodel.sql.sqltypes.AutoString(length=16), nullable=False),
        sa.Column('attempts', sa.Integer(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('sent_at', sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(['recipient_id'], ['users.id']),
        sa.ForeignKeyConstraint(['ticket_id'], ['tickets.id']),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index(op.f('ix_notification_outbox_event'), 'notification_outbox', ['event'], unique=False)
    op.create_index(op.f('ix_notification_outbox_status'), 'notification_outbox', ['status'], unique=False)
    op.create_index(op.f('ix_notification_outbox_ticket_id'), 'notification_outbox', ['ticket_id'], unique=False)


def downgrade() -> None:
    """Downgrade schema.

    Los valores TRANSITION y CLAIM de `auditaction` se quedan: Postgres no permite quitar
    valores de un enum, y las filas de auditoría existentes podrían usarlos.
    """
    op.drop_index(op.f('ix_notification_outbox_ticket_id'), table_name='notification_outbox')
    op.drop_index(op.f('ix_notification_outbox_status'), table_name='notification_outbox')
    op.drop_index(op.f('ix_notification_outbox_event'), table_name='notification_outbox')
    op.drop_table('notification_outbox')

    op.drop_column('ticket_comments', 'is_internal')

    op.drop_index(op.f('ix_tickets_external_ref'), table_name='tickets')
    op.drop_column('tickets', 'sla_paused_total_s')
    op.drop_column('tickets', 'sla_paused_at')
    op.drop_column('tickets', 'first_response_at')
    op.drop_column('tickets', 'external_ref')
    op.drop_column('tickets', 'source')
    ticket_source.drop(op.get_bind(), checkfirst=True)
