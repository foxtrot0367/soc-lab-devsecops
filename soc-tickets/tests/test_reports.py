"""Cálculo de métricas (función pura, con un reloj fijo) y página /reports."""
from datetime import datetime, timedelta, timezone

import pytest

from backend.models import Ticket, TicketStatus, UserRole
from backend.reports import build_report

NOW = datetime(2026, 3, 10, 12, 0, tzinfo=timezone.utc)
S = TicketStatus


def _t(status, created_h_ago, *, resolved_after_h=None, sla_h=24, assignee=None, first_resp_after_h=None,
       title="t"):
    created = NOW - timedelta(hours=created_h_ago)
    return Ticket(
        title=title, description="d", status=status, created_at=created, assignee_id=assignee,
        sla_deadline=created + timedelta(hours=sla_h) if sla_h is not None else None,
        resolved_at=created + timedelta(hours=resolved_after_h) if resolved_after_h is not None else None,
        first_response_at=created + timedelta(hours=first_resp_after_h) if first_resp_after_h is not None else None,
    )


def test_empty_window_has_no_averages_and_no_compliance():
    r = build_report([], {}, NOW, 30)

    assert (r.created, r.resolved, r.sla_compliance) == (0, 0, None)
    assert r.avg_resolution_hours is None and r.avg_first_response_hours is None and r.by_agent == []


def test_resolution_time_and_sla_compliance():
    tickets = [
        _t(S.RESOLVED, 50, resolved_after_h=2, sla_h=4),    # cumple, 2 h
        _t(S.CLOSED, 50, resolved_after_h=10, sla_h=4),     # incumple, 10 h
        _t(S.RESOLVED, 50, resolved_after_h=6, sla_h=6),    # cumple justo en el límite, 6 h
    ]

    r = build_report(tickets, {}, NOW, 30)

    assert r.resolved == 3 and r.avg_resolution_hours == pytest.approx(6.0)
    assert (r.sla_met, r.sla_breached) == (2, 1) and r.sla_compliance == pytest.approx(2 / 3)


def test_open_ticket_past_its_deadline_counts_as_breached_but_pending_is_paused():
    tickets = [
        _t(S.OPEN, 30, sla_h=24),          # vencido hace 6 h
        _t(S.IN_PROGRESS, 30, sla_h=48),   # aún en plazo
        _t(S.PENDING, 30, sla_h=24),       # pausado: no se le puede reprochar
    ]

    r = build_report(tickets, {}, NOW, 30)

    assert (r.sla_breached, r.open_overdue, r.sla_met) == (1, 1, 0)


def test_tickets_without_sla_are_not_judged():
    r = build_report([_t(S.RESOLVED, 10, resolved_after_h=1, sla_h=None)], {}, NOW, 30)

    assert r.resolved == 1 and r.sla_compliance is None


def test_first_response_average_ignores_unanswered_tickets():
    tickets = [_t(S.OPEN, 5, first_resp_after_h=1), _t(S.OPEN, 5, first_resp_after_h=3), _t(S.OPEN, 5)]

    assert build_report(tickets, {}, NOW, 30).avg_first_response_hours == pytest.approx(2.0)


def test_load_per_agent_and_unassigned_are_counted_separately():
    tickets = [
        _t(S.IN_PROGRESS, 5, assignee=1), _t(S.ESCALATED, 5, assignee=1),
        _t(S.RESOLVED, 5, resolved_after_h=1, assignee=1),
        _t(S.IN_PROGRESS, 5, assignee=2),
        _t(S.OPEN, 5),                      # sin asignar
        _t(S.FALSE_POSITIVE, 5),            # ni abierto ni resuelto: no cuenta como carga
    ]

    r = build_report(tickets, {1: "Ana", 2: "Beto"}, NOW, 30)

    assert [(a.name, a.active, a.resolved) for a in r.by_agent] == [("Ana", 2, 1), ("Beto", 1, 0)]
    assert r.unassigned == 1 and r.created == 6


def test_unknown_agent_id_gets_a_placeholder_name():
    r = build_report([_t(S.IN_PROGRESS, 1, assignee=77)], {}, NOW, 7)

    assert r.by_agent[0].name == "#77"


# ─── Web ──────────────────────────────────────────────────────────────────────────────────

PASSWORD = "correct-horse-battery"


async def _login(web, username):
    await web.post("/login", data={"username": username, "password": PASSWORD})


async def test_reports_page_is_for_agents_only(web, make_user):
    await make_user("ana", UserRole.REQUESTER)
    await make_user("ag", UserRole.AGENT)

    anon = await web.get("/reports")
    await _login(web, "ana")
    requester = await web.get("/reports")
    await web.post("/logout")
    await _login(web, "ag")
    agent = await web.get("/reports")

    assert anon.status_code == 303 and requester.status_code == 403 and agent.status_code == 200
    assert "Reportes" in agent.text and "Cumplimiento de SLA" in agent.text


async def test_reports_page_shows_real_numbers_and_survives_bad_params(web, make_user, make_ticket):
    ag = await make_user("ag", UserRole.AGENT)
    await make_ticket(None, "uno", assignee_id=ag.id, status=TicketStatus.IN_PROGRESS)
    await make_ticket(None, "dos")
    await _login(web, "ag")

    page = (await web.get("/reports", params={"days": "7"})).text
    weird = await web.get("/reports", params={"days": "9999"})

    assert "Tickets creados" in page and "Sin asignar" in page
    assert ">2<" in page.replace(" ", "")
    assert weird.status_code == 200  # una ventana no permitida cae en 30 días
    assert "Ag" in page  # el agente aparece en la tabla de carga
