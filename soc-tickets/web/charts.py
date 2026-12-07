"""Gráficos SVG del dashboard (sin librerías de JS): tickets por día y por severidad."""
from fasthtml.common import NotStr

CHART_DAYS = 10
SEVERITY_COLORS = {"CRITICAL": "#ef4444", "HIGH": "#f97316", "MEDIUM": "#eab308",
                   "LOW": "#22c55e", "INFO": "#a3a3a3"}


# De abajo hacia arriba en la barra apilada. Todo estado fuera de estos cuatro cuenta como "OTHER".
STATUS_STACK = [
    ("RESOLVED", "Resolved", "#22c55e"),
    ("OPEN", "Open", "#d4d4d4"),
    ("IN_PROGRESS", "In progress", "#f97316"),
    ("ESCALATED", "Escalated", "#dc2626"),
    ("OTHER", "Otros", "#525252"),
]


def _daily_counts(rows, days=CHART_DAYS):
    """rows: (created_at, status). Devuelve [(fecha, {estado: n})] de los últimos `days` días, en UTC."""
    from datetime import datetime, timedelta, timezone
    today = datetime.now(timezone.utc).date()
    keys = {k for k, _, _ in STATUS_STACK}
    buckets = {today - timedelta(days=i): dict.fromkeys(keys, 0) for i in range(days - 1, -1, -1)}
    for created_at, status in rows:
        if created_at is None:
            continue
        day = created_at.astimezone(timezone.utc).date() if created_at.tzinfo else created_at.date()
        if day in buckets:
            key = getattr(status, "value", status)
            buckets[day][key if key in keys else "OTHER"] += 1
    return list(buckets.items())


def daily_chart(days):
    """Barras apiladas, una por día, divididas por estado del ticket."""
    w, h, left, bottom, top = 640, 230, 34, 28, 18
    plot_h = h - bottom - top
    peak = max([sum(c.values()) for _, c in days] + [1])
    step = 1 if peak <= 5 else -(-peak // 5)  # marcas del eje Y: como mucho ~5
    ymax = -(-peak // step) * step
    slot = (w - left) / len(days)
    bar = slot * 0.62
    y = lambda v: top + plot_h * (1 - v / ymax)
    parts = [f'<svg viewBox="0 0 {w} {h}" role="img" class="chart" aria-label="Tickets creados por día, últimos {len(days)} días">']
    for tick in range(0, ymax + 1, step):
        parts.append(f'<line x1="{left}" x2="{w}" y1="{y(tick):.1f}" y2="{y(tick):.1f}" stroke="#2e2e2e"/>'
                     f'<text x="{left - 6}" y="{y(tick) + 4:.1f}" text-anchor="end" class="ax">{tick}</text>')
    for i, (d, counts) in enumerate(days):
        x = left + i * slot + (slot - bar) / 2
        total = sum(counts.values())
        detail = ", ".join(f"{label} {counts[k]}" for k, label, _ in STATUS_STACK if counts[k])
        parts.append(f'<g><title>{d:%d/%m/%Y}: {total} tickets' + (f' ({detail})' if total else '') + '</title>')
        acc = 0
        for key, _, color in STATUS_STACK:
            n = counts[key]
            if n:
                parts.append(f'<rect x="{x:.1f}" y="{y(acc + n):.1f}" width="{bar:.1f}" '
                             f'height="{y(acc) - y(acc + n):.1f}" fill="{color}" stroke="#0a0a0a" stroke-width="1"/>')
                acc += n
        if total:
            parts.append(f'<text x="{x + bar / 2:.1f}" y="{y(total) - 5:.1f}" text-anchor="middle" class="val">{total}</text>')
        parts.append(f'<text x="{x + bar / 2:.1f}" y="{h - 8}" text-anchor="middle" class="ax">{d:%d/%m}</text></g>')
    parts.append("</svg>")
    return NotStr("".join(parts))


def severity_chart(counts):
    """Barras horizontales: tickets por severidad. counts: {severidad: n}."""
    w, row_h, left = 640, 34, 90
    peak = max(list(counts.values()) + [1])
    h = row_h * len(SEVERITY_COLORS) + 6
    parts = [f'<svg viewBox="0 0 {w} {h}" role="img" class="chart" aria-label="Tickets por severidad, últimos {CHART_DAYS} días">']
    for i, (sev, color) in enumerate(SEVERITY_COLORS.items()):
        n = counts.get(sev, 0)
        y = 4 + i * row_h
        length = (w - left - 40) * n / peak
        parts.append(f'<g><title>{sev}: {n}</title>'
                     f'<text x="{left - 10}" y="{y + 18}" text-anchor="end" class="ax">{sev}</text>'
                     f'<rect x="{left}" y="{y + 4}" width="{max(length, 2 if n else 0):.1f}" height="20" fill="{color}" rx="2"/>'
                     f'<text x="{left + length + 8:.1f}" y="{y + 19}" class="val">{n}</text></g>')
    parts.append("</svg>")
    return NotStr("".join(parts))
