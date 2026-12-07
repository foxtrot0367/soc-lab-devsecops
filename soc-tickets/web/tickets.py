import json
from urllib.parse import quote

from fasthtml.common import (
    H2, H3, P, Div, Table, Tr, Th, Td, Span, A, Button, Form, Input, Select, Option, Textarea, Label, Script, Main,
)
from pydantic import ValidationError
from sqlmodel import select
from starlette.datastructures import UploadFile
from starlette.exceptions import HTTPException
from starlette.responses import FileResponse, RedirectResponse

from backend import attachments
from backend.config import get_settings
from backend.database import AsyncSessionLocal
from backend.models import (
    CommentCreate, Severity, TicketCategory, TicketCreate, TicketStatus, TicketUpdate, User, UserRole,
)
from backend.ticket_intake import intake_ticket
from backend.ticket_service import TicketService
from backend.workflow import ALLOWED_TRANSITIONS, WorkflowError
from .layout import is_agent, navbar, rt


def _client_ip(req) -> str:
    return req.client.host if req.client else "unknown"


# ─── Ticket List ─────────────────────────────────────────────────────────────

PAGE_SIZE = 20


def _enum_or_none(enum_cls, value: str):
    """Un filtro con un valor desconocido en la URL se ignora, no rompe la página."""
    try:
        return enum_cls(value) if value else None
    except ValueError:
        return None


def _list_url(page: int, q: str, status: str, severity: str, category: str) -> str:
    params = {"q": q, "status": status, "severity": severity, "category": category, "page": page if page > 1 else ""}
    query = "&".join(f"{k}={quote(str(v))}" for k, v in params.items() if v)
    return "/tickets" + (f"?{query}" if query else "")


def _filter_bar(q: str, status: str, severity: str, category: str):
    def select(name, label, enum_cls, current):
        return Div(
            Label(label, _for=name),
            Select(Option("Todos", value=""),
                   *[Option(m.value.replace("_", " "), value=m.value, selected=(m.value == current)) for m in enum_cls],
                   id=name, name=name),
            cls="field",
        )

    return Form(
        Div(
            Div(Label("Buscar", _for="q"),
                Input(id="q", name="q", value=q, maxlength="100", type="search",
                      placeholder="Título, descripción, ID o IP"),
                cls="field"),
            select("status", "Estado", TicketStatus, status),
            select("severity", "Severidad", Severity, severity),
            select("category", "Categoría", TicketCategory, category),
            cls="filter-grid",
        ),
        Div(Button("Filtrar", type="submit", cls="btn btn-primary"),
            A("Limpiar", href="/tickets", cls="btn btn-secondary"),
            style="display:flex;gap:.5rem;"),
        action="/tickets", method="get", cls="card filter-bar",
    )


@rt("/tickets", methods=["GET"])
async def tickets_page(req, q: str = "", status: str = "", severity: str = "", category: str = "", page: int = 1):
    user = req.scope["user"]
    q = q.strip()[:100]
    page = max(page, 1)
    filters = dict(
        q=q, status=_enum_or_none(TicketStatus, status), severity=_enum_or_none(Severity, severity),
        category=_enum_or_none(TicketCategory, category),
        requester_id=user.id if user.role == UserRole.REQUESTER else None,
    )
    async with AsyncSessionLocal() as session:
        svc = TicketService(session)
        total = await svc.count_tickets(**filters)
        pages = max(-(-total // PAGE_SIZE), 1)
        page = min(page, pages)  # una página fuera de rango cae en la última
        tickets = await svc.list_tickets(limit=PAGE_SIZE, offset=(page - 1) * PAGE_SIZE, **filters)

    rows = [
        Tr(
            Td(A(t.ticket_id, href=f"/tickets/{t.ticket_id}", style="color:#f87171;font-family:monospace;")),
            Td(t.title[:55] + ("…" if len(t.title) > 55 else ""), style="max-width:320px;"),
            Td(Span(t.severity, cls=f"severity-{t.severity}")),
            Td(Span(t.status.replace("_", " "), cls=f"status-badge status-{t.status}")),
            Td(t.category.replace("_", " "), style="color:#a3a3a3;font-size:.85rem;"),
            Td(t.source_ip or "—", style="color:#737373;"),
            Td(t.created_at.strftime("%Y-%m-%d") if t.created_at else "", style="color:#737373;"),
        )
        for t in tickets
    ]
    return (
        navbar(user),
        Main(
            Div(
                Div(
                    H2("Todos los tickets" if is_agent(user) else "Mis tickets", style="margin:0;"),
                    A("+ Create Ticket", href="/tickets/new", cls="btn btn-primary"),
                    style="display:flex;justify-content:space-between;align-items:center;margin-bottom:1rem;",
                ),
                _filter_bar(q, status if filters["status"] else "", severity if filters["severity"] else "",
                            category if filters["category"] else ""),
                P(f"{total} ticket{'s' if total != 1 else ''}" + (f" · página {page} de {pages}" if pages > 1 else ""),
                  style="color:#a3a3a3;font-size:.9rem;margin:.25rem 0 .75rem;"),
                Table(
                    Tr(Th("ID"), Th("Title"), Th("Severity"), Th("Status"), Th("Category"), Th("Source IP"), Th("Date")),
                    *rows,
                ) if rows else Div(P("No hay tickets con esos filtros."), cls="card", style="color:#a3a3a3;"),
                *([Div(
                    A("← Anterior", href=_list_url(page - 1, q, status, severity, category), cls="btn btn-secondary")
                    if page > 1 else Span(),
                    A("Siguiente →", href=_list_url(page + 1, q, status, severity, category), cls="btn btn-secondary")
                    if page < pages else Span(),
                    style="display:flex;justify-content:space-between;margin-top:1rem;",
                )] if pages > 1 else []),
                cls="container",
            )
        ),
    )


FORM_JS = """
(() => {
  const form = document.getElementById('ticket-form');
  const msgs = {valueMissing: 'Este campo es obligatorio.',
                tooShort: 'Es demasiado corto (mínimo %min% caracteres).',
                patternMismatch: 'Formato no válido.'};
  const check = (el) => {
    const err = document.getElementById(el.id + '-error');
    if (!err) return true;
    let m = '';
    if (!el.validity.valid) {
      const k = ['valueMissing', 'tooShort', 'patternMismatch'].find(k => el.validity[k]);
      m = (msgs[k] || 'Valor no válido.').replace('%min%', el.minLength);
    }
    err.textContent = m;
    el.setAttribute('aria-invalid', m ? 'true' : 'false');
    return !m;
  };
  const fields = [...form.querySelectorAll('input, textarea')].filter(e => document.getElementById(e.id + '-error'));
  fields.forEach(el => {
    el.addEventListener('blur', () => check(el));
    el.addEventListener('input', () => { if (el.getAttribute('aria-invalid') === 'true') check(el); });
  });
  form.addEventListener('submit', (e) => {
    const bad = fields.filter(el => !check(el));
    if (bad.length) { e.preventDefault(); bad[0].focus(); return; }
    const b = form.querySelector('button[type=submit]');
    b.disabled = true; b.classList.add('is-loading');
    b.querySelector('.btn-label').textContent = 'Clasificando con IA…';
  });
})();
"""


# ─── New Ticket Form ──────────────────────────────────────────────────────────
# Las rutas fijas (/tickets/new) se registran antes que las dinámicas (/tickets/{ticket_id}).

def _new_ticket_form(user, error: str = ""):
    severities = [s.value for s in Severity]
    categories = [c.value for c in TicketCategory]
    # Solo los agentes fijan severidad y categoría; para un solicitante se ignorarían (ver intake_ticket)
    agent_fields = [] if not is_agent(user) else [
        Div(
            Div(Label("Severidad", _for="severity"),
                Select(*[Option(s, value=s, selected=(s == "MEDIUM")) for s in severities],
                       id="severity", name="severity"),
                cls="field"),
            Div(Label("Categoría", _for="category"),
                Select(*[Option(c.replace("_", " "), value=c, selected=(c == "OTHER")) for c in categories],
                       id="category", name="category"),
                cls="field"),
            cls="field-row",
        ),
    ]
    return (
        navbar(user),
        Main(
            Div(
                A("← Volver a tickets", href="/tickets", cls="back-link",
                  style="display:inline-block;margin-bottom:1rem;"),
                H2("Crear ticket de seguridad", style="margin-bottom:0.25rem;"),
                P("La IA clasificará la severidad y sugerirá acciones de respuesta. "
                  "Los campos con * son obligatorios.",
                  style="color:#a3a3a3;margin-bottom:1.5rem;"),
                *([P(error, cls="field-error", role="alert", style="margin-bottom:1rem;")] if error else []),
                Form(
                    Div(
                        Label("Título", Span("*", cls="req", **{"aria-hidden": "true"}), _for="title"),
                        Input(id="title", name="title", placeholder="Ej: Login sospechoso desde IP desconocida",
                              required=True, minlength=5, maxlength=200,
                              aria_describedby="title-hint title-error"),
                        P("Resume el incidente en una línea.", id="title-hint", cls="hint"),
                        P(id="title-error", cls="field-error", role="alert"),
                        cls="field",
                    ),
                    Div(
                        Label("Descripción", Span("*", cls="req", **{"aria-hidden": "true"}), _for="description"),
                        Textarea(id="description", name="description", rows=5, required=True, minlength=10,
                                 placeholder="Qué pasó, cuándo, qué sistemas y usuarios están involucrados…",
                                 aria_describedby="description-hint description-error"),
                        P("Incluye hora, sistemas y evidencia observada.", id="description-hint", cls="hint"),
                        P(id="description-error", cls="field-error", role="alert"),
                        cls="field",
                    ),
                    *agent_fields,
                    Div(
                        Div(Label("IP de origen", _for="source_ip"),
                            Input(id="source_ip", name="source_ip", placeholder="192.168.1.100",
                                  inputmode="decimal", autocomplete="off", spellcheck="false",
                                  pattern=r"^(\d{1,3}\.){3}\d{1,3}$|^[0-9a-fA-F:]+$",
                                  aria_describedby="source_ip-hint source_ip-error"),
                            P("Opcional. IPv4 o IPv6.", id="source_ip-hint", cls="hint"),
                            P(id="source_ip-error", cls="field-error", role="alert"),
                            cls="field"),
                        Div(Label("Activos afectados", _for="affected_assets"),
                            Input(id="affected_assets", name="affected_assets",
                                  placeholder="web-server-01, db-server-02", autocomplete="off",
                                  aria_describedby="affected_assets-hint"),
                            P("Opcional. Separa con comas.", id="affected_assets-hint", cls="hint"),
                            cls="field"),
                        cls="field-row",
                    ),
                    Button(Span(cls="spinner", **{"aria-hidden": "true"}),
                           Span("Enviar ticket — la IA lo clasificará", cls="btn-label"),
                           cls="btn btn-primary", type="submit",
                           style="width:100%;padding:0.75rem;font-size:1rem;"),
                    Script(FORM_JS),
                    action="/tickets/new", method="post", novalidate=True, id="ticket-form",
                    cls="form-card",
                ),
                cls="container", style="max-width:750px;",
            )
        ),
    )


@rt("/tickets/new", methods=["GET"])
async def new_ticket_page(req):
    return _new_ticket_form(req.scope["user"])


@rt("/tickets/new", methods=["POST"])
async def create_ticket_web(
    req, title: str, description: str, severity: str = "MEDIUM", category: str = "OTHER",
    source_ip: str = "", affected_assets: str = "",
):
    user = req.scope["user"]
    try:
        data = TicketCreate(
            title=title.strip(),
            description=description.strip(),
            severity=severity,
            category=category,
            source_ip=source_ip.strip() or None,
            affected_assets=affected_assets.strip() or None,
        )
    except ValidationError:
        return _new_ticket_form(user, "Revisa los datos: título (máx. 256), IP (máx. 45) y descripción son obligatorios.")

    async with AsyncSessionLocal() as session:
        ticket = await intake_ticket(session, data, user, ip_address=_client_ip(req))
        await session.commit()  # antes de redirigir, para que el GET siguiente ya vea el ticket
        ticket_id = ticket.ticket_id
    return RedirectResponse(f"/tickets/{ticket_id}", status_code=303)


# ─── Ticket Detail ────────────────────────────────────────────────────────────

@rt("/tickets/{ticket_id}", methods=["GET"])
async def ticket_detail(req, sess, ticket_id: str, err: str = ""):
    user = req.scope["user"]
    async with AsyncSessionLocal() as session:
        ticket = await TicketService(session).get_visible_ticket(ticket_id, user)
        files = await attachments.list_attachments(session, ticket) if ticket else []
        comments = await TicketService(session).list_comments(ticket_id, role=user.role) if ticket else []
        author_ids = {c.author_id for c in comments or [] if c.author_id}
        authors = {u.id: u for u in (await session.exec(select(User).where(User.id.in_(author_ids)))).all()} \
            if author_ids else {}

    if not ticket:
        return (
            navbar(user),
            Main(Div(
                P(f"Ticket {ticket_id} not found.", style="color:#ef4444;font-size:1.2rem;"),
                A("← Back to tickets", href="/tickets", cls="btn btn-secondary"),
                cls="container",
            )),
        )

    sev, sta = ticket.severity, ticket.status
    actions = []
    if ticket.ai_suggested_actions:
        try:
            actions = json.loads(ticket.ai_suggested_actions)
        except Exception:
            pass

    ai_section = ""
    if ticket.ai_summary:
        conf = f" ({ticket.ai_confidence:.0%} confidence)" if ticket.ai_confidence else ""
        ai_section = Div(
            P(f"AI Analysis{conf}", cls="ai-title"),
            P(ticket.ai_summary, style="color:#d1fae5;line-height:1.7;"),
            *([] if not actions else [
                P("Suggested Actions:", style="color:#22c55e;font-weight:600;margin-top:0.75rem;"),
                Div(*[P(f"→ {a}", style="color:#d1fae5;margin:0.2rem 0;") for a in actions]),
            ]),
            cls="ai-box",
        )

    # Solo los agentes cambian el estado. Se ofrecen únicamente las
    # transiciones que el flujo permite desde el estado actual.
    allowed = ALLOWED_TRANSITIONS[ticket.status]
    buttons = [
        Button(label, name="status", value=target.value, cls=cls, style=style)
        for label, target, cls, style in (
            ("In Progress", TicketStatus.IN_PROGRESS, "btn btn-secondary", None),
            ("Escalate", TicketStatus.ESCALATED, "btn", "background:#dc2626;color:#fff;"),
            ("Resolve", TicketStatus.RESOLVED, "btn btn-success", None),
        )
        if target in allowed
    ]
    status_actions = Div() if not (is_agent(user) and buttons) else Form(
        *buttons,
        action=f"/tickets/{ticket_id}/status", method="post",
        style="display:flex;gap:0.5rem;margin:0;",
    )

    return (
        navbar(user),
        Main(
            Div(
                # Back link + status actions
                Div(
                    A("← All Tickets", href="/tickets", style="color:#a3a3a3;text-decoration:none;"),
                    status_actions,
                    style="display:flex;justify-content:space-between;align-items:center;margin-bottom:1.5rem;",
                ),
                # Header
                Div(
                    Span(ticket.ticket_id, style="font-family:monospace;color:#f87171;font-size:1rem;font-weight:700;"),
                    Div(
                        Span(sev, cls=f"severity-{sev}"),
                        Span(" "),
                        Span(sta.replace("_", " "), cls=f"status-badge status-{sta}"),
                    ),
                    style="display:flex;justify-content:space-between;align-items:center;margin-bottom:0.5rem;",
                ),
                *([P(err[:200], style="color:#ef4444;margin-bottom:1rem;")] if err else []),
                H2(ticket.title, style="margin:0 0 1.5rem;"),
                # Metadata grid
                Div(
                    Div(P("Category", cls="field-label"), P(ticket.category.replace("_", " "), cls="field-value")),
                    Div(P("Source IP", cls="field-label"), P(ticket.source_ip or "N/A", cls="field-value", style="font-family:monospace;")),
                    Div(P("Affected Assets", cls="field-label"), P(ticket.affected_assets or "N/A", cls="field-value")),
                    Div(P("SLA Deadline", cls="field-label"),
                        P(ticket.sla_deadline.strftime("%Y-%m-%d %H:%M UTC") if ticket.sla_deadline else "N/A", cls="field-value")),
                    Div(P("Created", cls="field-label"), P(ticket.created_at.strftime("%Y-%m-%d %H:%M UTC"), cls="field-value")),
                    Div(P("Updated", cls="field-label"), P(ticket.updated_at.strftime("%Y-%m-%d %H:%M UTC"), cls="field-value")),
                    cls="detail-grid card",
                ),
                # Description
                Div(
                    P("Description", cls="field-label"),
                    P(ticket.description, style="color:#f5f5f5;line-height:1.7;white-space:pre-wrap;"),
                    cls="card",
                ),
                # AI Analysis
                *([] if not ticket.ai_summary else [Div(ai_section, cls="card")]),
                _comments_card(ticket, comments or [], authors, user),
                _attachments_card(ticket, files),
                cls="container", style="max-width:900px;",
            )
        ),
    )


# ─── Comentarios ──────────────────────────────────────────────────────────────

MAX_COMMENT = 5000


def _comments_card(ticket, items, authors, user):
    """Hilo de la mesa de ayuda: solicitante, técnicos y admin. Los internos solo los ven los agentes."""
    def entry(c):
        author = authors.get(c.author_id)
        who = f"{author.full_name} · {author.role.lower()}" if author else "Sistema"
        return Div(
            Div(Span(who, cls="comment-author"),
                *([Span("INTERNO", style="color:#eab308;font-size:.7rem;font-weight:700;margin-left:.5rem;")]
                  if c.is_internal else []),
                Span(c.created_at.strftime("%Y-%m-%d %H:%M UTC"),
                     style="color:#a3a3a3;font-size:.75rem;margin-left:auto;"),
                style="display:flex;align-items:center;gap:.25rem;"),
            P(c.content, style="margin:.35rem 0 0;color:#f5f5f5;line-height:1.6;white-space:pre-wrap;"),
            style="padding:.75rem 0;border-bottom:1px solid #262626;",
        )

    return Div(
        H3(f"Comentarios ({len(items)})", style="margin-top:0;"),
        *([entry(c) for c in items] or [P("Aún no hay comentarios.", style="color:#a3a3a3;")]),
        Form(
            Textarea(name="content", id="comment-content", required=True, maxlength=MAX_COMMENT, rows=3,
                     placeholder="Escribe una respuesta o seguimiento…", aria_label="Comentario",
                     style="width:100%;margin-top:1rem;"),
            Div(
                *([Label(Input(type="checkbox", name="is_internal", value="1"), " Nota interna (solo agentes)",
                         style="color:#a3a3a3;font-size:.85rem;")] if is_agent(user) else []),
                Button("Comentar", type="submit", cls="btn btn-primary", style="margin-left:auto;"),
                style="display:flex;align-items:center;gap:1rem;margin-top:.5rem;",
            ),
            action=f"/tickets/{ticket.ticket_id}/comments", method="post",
        ),
        cls="card",
    )


@rt("/tickets/{ticket_id}/comments", methods=["POST"])
async def add_comment_web(req, ticket_id: str, content: str = "", is_internal: str = ""):
    user = req.scope["user"]
    content = content.strip()
    if not content or len(content) > MAX_COMMENT:
        return RedirectResponse(
            f"/tickets/{ticket_id}?err={quote(f'El comentario es obligatorio (máx. {MAX_COMMENT} caracteres).')}",
            status_code=303)
    async with AsyncSessionLocal() as session:
        svc = TicketService(session)
        if await svc.get_visible_ticket(ticket_id, user) is None:
            raise HTTPException(404, "Ticket no encontrado")
        try:
            await svc.add_comment(
                ticket_id, CommentCreate(content=content, is_internal=bool(is_internal) and is_agent(user)),
                user_id=user.id, role=user.role,
            )
            await session.commit()
        except WorkflowError as e:
            return RedirectResponse(f"/tickets/{ticket_id}?err={quote(str(e))}", status_code=303)
    return RedirectResponse(f"/tickets/{ticket_id}", status_code=303)


# ─── Adjuntos ─────────────────────────────────────────────────────────────────

def _size(n: int) -> str:
    return f"{n / 1024:.0f} KB" if n < 1024 * 1024 else f"{n / 1024 / 1024:.1f} MB"


def _attachments_card(ticket, items, error: str = ""):
    ext = ", ".join(sorted(attachments.ALLOWED))
    return Div(
        H3("Adjuntos", style="margin-top:0;"),
        *([P(error[:200], cls="field-error", role="alert", style="margin-bottom:.75rem;")] if error else []),
        *([Table(Tr(Th("Archivo"), Th("Tamaño"), Th("Subido")),
                 *[Tr(Td(A(a.filename, href=f"/tickets/{ticket.ticket_id}/attachments/{a.id}",
                           style="color:#f87171;")),
                     Td(_size(a.size), style="color:#a3a3a3;"),
                     Td(a.created_at.strftime("%Y-%m-%d %H:%M"), style="color:#737373;")) for a in items])]
          if items else [P("Sin adjuntos.", cls="hint")]),
        Form(
            Input(type="file", name="file", required=True, accept=ext),
            P(f"Admitidos: {ext}. Máximo {get_settings().max_attachment_mb} MB por archivo.", cls="hint"),
            Button("Subir adjunto", type="submit", cls="btn btn-secondary"),
            action=f"/tickets/{ticket.ticket_id}/attachments", method="post", enctype="multipart/form-data",
            style="margin-top:1rem;",
        ),
        cls="card",
    )


async def _upload_chunks(upload):
    while chunk := await upload.read(64 * 1024):
        yield chunk


@rt("/tickets/{ticket_id}/attachments", methods=["POST"])
async def upload_attachment_web(req, ticket_id: str, file: UploadFile):
    user = req.scope["user"]
    async with AsyncSessionLocal() as session:
        ticket = await TicketService(session).get_visible_ticket(ticket_id, user)
        if ticket is None:
            raise HTTPException(404, "Ticket no encontrado")
        try:
            await attachments.save_attachment(
                session, ticket, user, file.filename or "", _upload_chunks(file), ip_address=_client_ip(req),
            )
            await session.commit()
        except attachments.AttachmentError as e:
            return RedirectResponse(f"/tickets/{ticket_id}?err={quote(str(e))}", status_code=303)
    return RedirectResponse(f"/tickets/{ticket_id}", status_code=303)


@rt("/tickets/{ticket_id}/attachments/{attachment_id}", methods=["GET"])
async def download_attachment_web(req, ticket_id: str, attachment_id: int):
    user = req.scope["user"]
    async with AsyncSessionLocal() as session:
        ticket = await TicketService(session).get_visible_ticket(ticket_id, user)
        attachment = await attachments.get_attachment(session, ticket, attachment_id) if ticket else None
    path = attachments.file_path(attachment) if attachment else None
    if path is None:
        raise HTTPException(404, "Adjunto no encontrado")
    return FileResponse(path, media_type=attachment.content_type, headers=attachments.download_headers(attachment))


# ─── Cambio de estado (solo agentes, por POST) ───────────────────────────────

@rt("/tickets/{ticket_id}/status", methods=["POST"])
async def update_status(req, ticket_id: str, status: str):
    user = req.scope["user"]
    if not is_agent(user):
        raise HTTPException(403, "Solo los agentes pueden cambiar el estado de un ticket")
    try:
        new_status = TicketStatus(status)
    except ValueError:
        return RedirectResponse(f"/tickets/{ticket_id}", status_code=303)

    try:
        async with AsyncSessionLocal() as session:
            await TicketService(session).update_ticket(
                ticket_id, TicketUpdate(status=new_status), user_id=user.id, ip_address=_client_ip(req),
            )
            await session.commit()
    except WorkflowError as e:  # transición no permitida, ticket ya reclamado, etc.
        return RedirectResponse(f"/tickets/{ticket_id}?err={quote(str(e))}", status_code=303)
    return RedirectResponse(f"/tickets/{ticket_id}", status_code=303)
