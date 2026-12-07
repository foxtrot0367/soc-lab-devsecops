from fasthtml.common import (
    H2, P, Div, Span, Main,
)

from starlette.exceptions import HTTPException

from backend.feature_flags import get_flags
from backend.models import UserRole
from .layout import navbar, rt


# ─── Feature Flags ────────────────────────────────────────────────────────────

@rt("/flags", methods=["GET"])
async def flags_page(req):
    user = req.scope["user"]
    if user.role != UserRole.ADMIN:
        raise HTTPException(403, "Solo los administradores pueden ver los feature flags")
    flags = get_flags().get_all()
    rows = []
    for name, cfg in flags.items():
        enabled = cfg.get("enabled", False)
        rows.append(
            Div(
                Div(
                    P(name.replace("_", " ").title(),
                      style="font-weight:600;color:#f5f5f5;margin:0;"),
                    P(cfg.get("description", ""),
                      style="color:#a3a3a3;font-size:0.85rem;margin:0;"),
                ),
                Div(
                    Span("● ENABLED" if enabled else "○ DISABLED",
                         cls="flag-on" if enabled else "flag-off"),
                    Span(f"  {cfg.get('rollout_percentage', 0)}% rollout",
                         style="color:#737373;font-size:0.85rem;margin-left:0.5rem;"),
                ),
                cls="flag-row",
            )
        )
    return (
        navbar(user),
        Main(
            Div(
                H2("Feature Flags"),
                P("Current rollout state for all system capabilities.", style="color:#a3a3a3;margin-bottom:1.5rem;"),
                *rows,
                cls="container", style="max-width:800px;",
            )
        ),
    )


