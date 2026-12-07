"""Máquina de estados de tickets y errores de dominio de la mesa de ayuda."""
from typing import Optional
from .models import Role, TicketStatus

S = TicketStatus

ALLOWED_TRANSITIONS: dict[TicketStatus, set[TicketStatus]] = {
    S.OPEN: {S.IN_PROGRESS, S.PENDING, S.ESCALATED, S.FALSE_POSITIVE, S.CLOSED},
    S.IN_PROGRESS: {S.PENDING, S.ESCALATED, S.RESOLVED, S.FALSE_POSITIVE},
    S.PENDING: {S.IN_PROGRESS, S.RESOLVED, S.CLOSED},
    S.ESCALATED: {S.IN_PROGRESS, S.RESOLVED, S.FALSE_POSITIVE},
    S.RESOLVED: {S.CLOSED, S.IN_PROGRESS},
    S.FALSE_POSITIVE: {S.CLOSED, S.IN_PROGRESS},
    S.CLOSED: set(),
}

# Transiciones que un solicitante puede hacer: confirmar cierre o reabrir.
REQUESTER_TRANSITIONS: set[tuple[TicketStatus, TicketStatus]] = {
    (S.RESOLVED, S.CLOSED),
    (S.RESOLVED, S.IN_PROGRESS),
}


class WorkflowError(Exception):
    """Base de errores de dominio; las rutas los traducen a HTTP."""


class InvalidTransition(WorkflowError):
    pass


class PermissionDenied(WorkflowError):
    pass


class AlreadyAssigned(WorkflowError):
    pass


class InvalidAssignee(WorkflowError):
    """El responsable no existe, está inactivo o no es agente/administrador."""


def normalize_role(role: Optional[Role | str]) -> Role:
    """None = llamador interno (CLI, bot, jobs) y se trata como agente."""
    if role is None:
        return Role.AGENT
    return Role(str(role).upper())  # acepta "agent" y "AGENT"


def validate_transition(old: TicketStatus, new: TicketStatus, role: Optional[Role | str]) -> None:
    """Lanza InvalidTransition o PermissionDenied; no hace nada si es válida."""
    if old == new:
        return
    if new not in ALLOWED_TRANSITIONS[old]:
        raise InvalidTransition(f"{old.value} -> {new.value} no está permitido")
    if normalize_role(role) == Role.REQUESTER and (old, new) not in REQUESTER_TRANSITIONS:
        raise PermissionDenied(f"El solicitante no puede mover {old.value} -> {new.value}")
