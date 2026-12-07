"""
Migra el SOC al layer de Elastic Security (SIEM):
  1. Crea index template con mappings ECS
  2. Re-indexa tickets con campos ECS + MITRE ATT&CK
  3. Crea Data View en Kibana Security
  4. Crea detection rules para CRITICAL / SLA breach / exfiltración
  5. Crea dashboard SIEM con visualizaciones de threat intel

Uso: .venv/bin/python scripts/provision_security.py
"""
import asyncio
import json
import sys
import os
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from dotenv import load_dotenv
load_dotenv(os.path.join(os.path.dirname(os.path.dirname(__file__)), ".env"))

import httpx
from backend.database import AsyncSessionLocal, init_db
from backend.models import Ticket
from backend.elk.mitre import CATEGORY_TO_MITRE, SEVERITY_ECS
from backend.elk.client import build_ecs_document
from sqlmodel import select

ES      = "http://localhost:9200"
KIBANA  = "http://localhost:5601"
ES_AUTH = ("elastic", "pos472_elastic_dev")
KB_AUTH = ("elastic", "pos472_elastic_dev")
INDEX   = f"soc-tickets-events-{datetime.utcnow().strftime('%Y.%m')}"
DV_ID   = "soc-security-dataview"


# ─── 1. ECS Index Template ────────────────────────────────────────────────────

INDEX_TEMPLATE = {
    "index_patterns": ["soc-tickets-*"],
    "priority": 200,
    "template": {
        "settings": {
            "number_of_shards": 1,
            "number_of_replicas": 0,
        },
        "mappings": {
            "dynamic": True,
            "properties": {
                "@timestamp": {"type": "date"},
                "event": {
                    "properties": {
                        "kind":       {"type": "keyword"},
                        "category":   {"type": "keyword"},
                        "type":       {"type": "keyword"},
                        "severity":   {"type": "integer"},
                        "risk_score": {"type": "float"},
                        "outcome":    {"type": "keyword"},
                        "module":     {"type": "keyword"},
                        "dataset":    {"type": "keyword"},
                        "provider":   {"type": "keyword"},
                        "action":     {"type": "keyword"},
                    }
                },
                "source": {
                    "properties": {
                        "ip": {"type": "ip"}
                    }
                },
                "host": {
                    "properties": {
                        "name": {"type": "keyword"}
                    }
                },
                "threat": {
                    "properties": {
                        "framework": {"type": "keyword"},
                        "tactic": {
                            "properties": {
                                "id":        {"type": "keyword"},
                                "name":      {"type": "keyword"},
                                "reference": {"type": "keyword"},
                            }
                        },
                        "technique": {
                            "type": "nested",
                            "properties": {
                                "id":        {"type": "keyword"},
                                "name":      {"type": "keyword"},
                                "reference": {"type": "keyword"},
                            }
                        },
                    }
                },
                "rule": {
                    "properties": {
                        "id":       {"type": "keyword"},
                        "name":     {"type": "keyword"},
                        "category": {"type": "keyword"},
                    }
                },
                "labels":          {"type": "object",  "dynamic": True},
                "tags":            {"type": "keyword"},
                # flat fields (backward compat + keyword search)
                "ticket_id":       {"type": "keyword"},
                "title":           {"type": "text",    "fields": {"keyword": {"type": "keyword", "ignore_above": 256}}},
                "severity":        {"type": "keyword"},
                "status":          {"type": "keyword"},
                "category":        {"type": "keyword"},
                "source_ip":       {"type": "ip",      "ignore_malformed": True},
                "affected_assets": {"type": "text",    "fields": {"keyword": {"type": "keyword", "ignore_above": 512}}},
                "ai_confidence":   {"type": "float"},
                "sla_deadline":    {"type": "date",    "ignore_malformed": True},
                "resolved_at":     {"type": "date",    "ignore_malformed": True},
                "resolution_hours":{"type": "float"},
                "event_type":      {"type": "keyword"},
                "service":         {"type": "keyword"},
                "ai_summary":      {"type": "text"},
            }
        }
    }
}


async def create_index_template(es: httpx.AsyncClient) -> None:
    r = await es.put(f"{ES}/_index_template/soc-tickets-ecs", json=INDEX_TEMPLATE)
    mark = "✓" if r.status_code in (200, 201) else f"✗ {r.status_code}"
    print(f"  {mark} Index template soc-tickets-ecs")
    if r.status_code not in (200, 201):
        print(f"     {r.text[:200]}")


# ─── 2. Re-index tickets with ECS + MITRE ────────────────────────────────────

async def reindex_tickets(es: httpx.AsyncClient) -> None:
    await init_db()
    async with AsyncSessionLocal() as session:
        result = await session.exec(select(Ticket))
        tickets = list(result.all())

    print(f"\n  Indexing {len(tickets)} tickets with ECS format...")
    for t in tickets:
        data = {
            "ticket_id":       t.ticket_id,
            "title":           t.title,
            "severity":        t.severity if isinstance(t.severity, str) else t.severity.value,
            "status":          t.status if isinstance(t.status, str) else t.status.value,
            "category":        t.category if isinstance(t.category, str) else t.category.value,
            "source_ip":       t.source_ip or "",
            "affected_assets": t.affected_assets or "",
            "ai_confidence":   t.ai_confidence or 0,
            "ai_summary":      t.ai_summary or "",
            "sla_deadline":    t.sla_deadline.isoformat() if t.sla_deadline else None,
            "resolved_at":     t.resolved_at.isoformat() if t.resolved_at else None,
        }
        doc = build_ecs_document("ticket_created", data)
        # Use original created_at timestamp
        if t.created_at:
            doc["@timestamp"] = t.created_at.isoformat()

        r = await es.put(
            f"{ES}/{INDEX}/_doc/{t.ticket_id}",
            json=doc,
        )
        mitre_tactic = CATEGORY_TO_MITRE.get(data["category"], {}).get("tactic", {}).get("name", "?")
        risk         = SEVERITY_ECS.get(data["severity"], {}).get("risk_score", 0)
        mark         = "✓" if r.status_code in (200, 201) else f"✗ {r.status_code}"
        print(f"    {mark} {t.ticket_id} [{data['severity']:8}] risk={risk:3}  ATT&CK: {mitre_tactic}")


# ─── 3. Kibana Security Data View ────────────────────────────────────────────

async def create_security_data_view(kb: httpx.AsyncClient) -> None:
    payload = {
        "data_view": {
            "id":            DV_ID,
            "title":         "soc-tickets-*",
            "timeFieldName": "@timestamp",
            "name":          "SOC Security Events",
            "fieldFormats": {
                "event.risk_score": {"id": "number", "params": {"pattern": "0.0"}},
                "source.ip":        {"id": "ip"},
            },
        },
        "override": True,
    }
    r = await kb.post(f"{KIBANA}/api/data_views/data_view", json=payload,
                      headers={"kbn-xsrf": "true"})
    mark = "✓" if r.status_code in (200, 201) else f"✗ {r.status_code}"
    print(f"  {mark} Security Data View: soc-tickets-*  (id: {DV_ID})")
    if r.status_code not in (200, 201):
        print(f"     {r.text[:200]}")


# ─── 4. Detection Rules ───────────────────────────────────────────────────────

DETECTION_RULES = [
    {
        "name":        "SOC — Ticket CRITICAL creado",
        "description": "Se creó un ticket con severidad CRITICAL. Requiere respuesta inmediata (SLA: 1h).",
        "risk_score":  99,
        "severity":    "critical",
        "type":        "query",
        "query":       'severity: "CRITICAL" AND event.kind: "alert"',
        "language":    "kuery",
        "index":       ["soc-tickets-*"],
        "interval":    "5m",
        "from":        "now-6m",
        "enabled":     True,
        "tags":        ["SOC", "CRITICAL", "SLA"],
        "actions":     [],
        "threat": [
            {
                "framework": "MITRE ATT&CK",
                "tactic": {"id": "TA0001", "name": "Initial Access",
                           "reference": "https://attack.mitre.org/tactics/TA0001"},
                "technique": [{"id": "T1190", "name": "Exploit Public-Facing Application",
                                "reference": "https://attack.mitre.org/techniques/T1190"}],
            }
        ],
    },
    {
        "name":        "SOC — Ticket HIGH sin asignar > 2h",
        "description": "Ticket HIGH sigue OPEN más de 2 horas. Posible SLA breach.",
        "risk_score":  73,
        "severity":    "high",
        "type":        "query",
        "query":       'severity: "HIGH" AND status: "OPEN" AND event.kind: "alert"',
        "language":    "kuery",
        "index":       ["soc-tickets-*"],
        "interval":    "10m",
        "from":        "now-130m",
        "enabled":     True,
        "tags":        ["SOC", "HIGH", "SLA"],
        "actions":     [],
    },
    {
        "name":        "SOC — Data Exfiltration detectada",
        "description": "Ticket categorizado como DATA_EXFILTRATION. ATT&CK T1041.",
        "risk_score":  90,
        "severity":    "high",
        "type":        "query",
        "query":       'category: "DATA_EXFILTRATION" AND event.kind: "alert"',
        "language":    "kuery",
        "index":       ["soc-tickets-*"],
        "interval":    "5m",
        "from":        "now-6m",
        "enabled":     True,
        "tags":        ["SOC", "Exfiltration", "MITRE-T1041"],
        "actions":     [],
        "threat": [
            {
                "framework": "MITRE ATT&CK",
                "tactic": {"id": "TA0010", "name": "Exfiltration",
                           "reference": "https://attack.mitre.org/tactics/TA0010"},
                "technique": [{"id": "T1041", "name": "Exfiltration Over C2 Channel",
                                "reference": "https://attack.mitre.org/techniques/T1041"}],
            }
        ],
    },
    {
        "name":        "SOC — Phishing en curso",
        "description": "Ticket de PHISHING activo. ATT&CK T1566.",
        "risk_score":  67,
        "severity":    "medium",
        "type":        "query",
        "query":       'category: "PHISHING" AND event.kind: "alert"',
        "language":    "kuery",
        "index":       ["soc-tickets-*"],
        "interval":    "5m",
        "from":        "now-6m",
        "enabled":     True,
        "tags":        ["SOC", "Phishing", "MITRE-T1566"],
        "actions":     [],
        "threat": [
            {
                "framework": "MITRE ATT&CK",
                "tactic": {"id": "TA0001", "name": "Initial Access",
                           "reference": "https://attack.mitre.org/tactics/TA0001"},
                "technique": [{"id": "T1566", "name": "Phishing",
                                "reference": "https://attack.mitre.org/techniques/T1566"}],
            }
        ],
    },
    {
        "name":        "SOC — Insider Threat detectado",
        "description": "Ticket INSIDER_THREAT creado. ATT&CK T1078 Valid Accounts.",
        "risk_score":  85,
        "severity":    "high",
        "type":        "query",
        "query":       'category: "INSIDER_THREAT" AND event.kind: "alert"',
        "language":    "kuery",
        "index":       ["soc-tickets-*"],
        "interval":    "5m",
        "from":        "now-6m",
        "enabled":     True,
        "tags":        ["SOC", "Insider", "MITRE-T1078"],
        "actions":     [],
        "threat": [
            {
                "framework": "MITRE ATT&CK",
                "tactic": {"id": "TA0006", "name": "Credential Access",
                           "reference": "https://attack.mitre.org/tactics/TA0006"},
                "technique": [{"id": "T1078", "name": "Valid Accounts",
                                "reference": "https://attack.mitre.org/techniques/T1078"}],
            }
        ],
    },
]


async def create_detection_rules(kb: httpx.AsyncClient) -> None:
    # Ensure detection engine is initialized
    await kb.post(f"{KIBANA}/api/detection_engine/index",
                  headers={"kbn-xsrf": "true"}, json={})

    for rule in DETECTION_RULES:
        # Try update first (by name), then create
        r = await kb.post(
            f"{KIBANA}/api/detection_engine/rules",
            json=rule,
            headers={"kbn-xsrf": "true"},
        )
        if r.status_code == 409:
            # Already exists — patch by name
            await kb.get(
                f"{KIBANA}/api/detection_engine/rules",
                params={"rule_id": rule.get("rule_id", "")},
                headers={"kbn-xsrf": "true"},
            )
            r_data = r.json()
            rule_id = r_data.get("rule_id", "")
            if rule_id:
                await kb.put(f"{KIBANA}/api/detection_engine/rules",
                             json={**rule, "rule_id": rule_id},
                             headers={"kbn-xsrf": "true"})
            mark = "↺"
        else:
            mark = "✓" if r.status_code in (200, 201) else f"✗ {r.status_code}"

        sev = rule["severity"].upper()
        print(f"  {mark} [{sev:8}] {rule['name']}")
        if r.status_code not in (200, 201, 409):
            print(f"     {r.text[:200]}")


# ─── 5. SIEM Dashboard ────────────────────────────────────────────────────────

def siem_dashboard_objects() -> list[dict]:

    def lens_panel(panel_id: str, title: str, x: int, y: int, w: int, h: int,
                   x_field: str, metric: str = "count") -> dict:
        """Simple Lens bar chart panel."""
        return {
            "id": panel_id,
            "type": "lens",
            "attributes": {
                "title": title,
                "visualizationType": "lnsXY",
                "state": {
                    "datasourceStates": {
                        "formBased": {
                            "layers": {
                                "layer1": {
                                    "columnOrder": ["col1", "col2"],
                                    "columns": {
                                        "col1": {
                                            "label":       x_field,
                                            "dataType":    "string",
                                            "operationType": "terms",
                                            "sourceField": x_field,
                                            "isBucketed":  True,
                                            "params":      {"size": 10, "orderBy": {"type": "column", "columnId": "col2"}, "orderDirection": "desc"},
                                        },
                                        "col2": {
                                            "label":       "Count",
                                            "dataType":    "number",
                                            "operationType": "count",
                                            "isBucketed":  False,
                                        },
                                    },
                                }
                            }
                        }
                    },
                    "visualization": {
                        "layers": [
                            {
                                "layerId":       "layer1",
                                "accessors":     ["col2"],
                                "xAccessor":     "col1",
                                "seriesType":    "bar_horizontal",
                                "layerType":     "data",
                            }
                        ],
                        "preferredSeriesType": "bar_horizontal",
                    },
                    "query":  {"query": "", "language": "kuery"},
                    "filters": [],
                },
                "references": [{"type": "index-pattern", "id": DV_ID, "name": "indexpattern-datasource-layer-layer1"}],
            },
            "gridData": {"x": x, "y": y, "w": w, "h": h, "i": panel_id},
            "panelIndex": panel_id,
            "embeddableConfig": {"enhancements": {}},
            "panelRefName": panel_id,
        }

    def vis_metric(vis_id: str, title: str, field: str, x: int, y: int, w: int, h: int) -> dict:
        return {
            "id": vis_id,
            "type": "visualization",
            "attributes": {
                "title": title,
                "visState": json.dumps({
                    "title": title, "type": "metric",
                    "params": {
                        "addTooltip": True, "addLegend": False, "type": "metric",
                        "metric": {
                            "percentageMode": False, "useRanges": False,
                            "colorSchema": "Green to Red", "metricColorMode": "None",
                            "colorsRange": [{"from": 0, "to": 10000}],
                            "labels": {"show": True}, "invertColors": False,
                            "style": {"bgFill": "#000", "bgColor": False, "labelColor": False, "subText": "", "fontSize": 60},
                        },
                    },
                    "aggs": [{"id": "1", "enabled": True, "type": "count", "schema": "metric", "params": {}}],
                }),
                "uiStateJSON": "{}",
                "description": "",
                "kibanaSavedObjectMeta": {
                    "searchSourceJSON": json.dumps({
                        "index": DV_ID, "query": {"match_all": {}}, "filter": [],
                    }),
                },
            },
            "references": [{"name": "kibanaSavedObjectMeta.searchSourceJSON.index", "type": "index-pattern", "id": DV_ID}],
            "gridData": {"x": x, "y": y, "w": w, "h": h, "i": vis_id},
            "panelIndex": vis_id,
            "embeddableConfig": {},
            "panelRefName": vis_id,
        }

    def vis_donut(vis_id: str, title: str, field: str, x: int, y: int, w: int, h: int) -> dict:
        return {
            "id": vis_id,
            "type": "visualization",
            "attributes": {
                "title": title,
                "visState": json.dumps({
                    "title": title, "type": "pie",
                    "params": {"addLegend": True, "addTooltip": True, "isDonut": True, "legendPosition": "right"},
                    "aggs": [
                        {"id": "1", "enabled": True, "type": "count", "schema": "metric", "params": {}},
                        {"id": "2", "enabled": True, "type": "terms", "schema": "segment",
                         "params": {"field": field, "size": 10, "order": "desc", "orderBy": "1"}},
                    ],
                }),
                "uiStateJSON": "{}",
                "description": "",
                "kibanaSavedObjectMeta": {
                    "searchSourceJSON": json.dumps({"index": DV_ID, "query": {"match_all": {}}, "filter": []}),
                },
            },
            "references": [{"name": "kibanaSavedObjectMeta.searchSourceJSON.index", "type": "index-pattern", "id": DV_ID}],
            "gridData": {"x": x, "y": y, "w": w, "h": h, "i": vis_id},
            "panelIndex": vis_id,
            "embeddableConfig": {},
            "panelRefName": vis_id,
        }

    def vis_timeline(vis_id: str, title: str, x: int, y: int, w: int, h: int) -> dict:
        return {
            "id": vis_id,
            "type": "visualization",
            "attributes": {
                "title": title,
                "visState": json.dumps({
                    "title": title, "type": "histogram",
                    "params": {
                        "addLegend": True, "addTimeMarker": True, "addTooltip": True,
                        "categoryAxes": [{"id": "CategoryAxis-1", "labels": {"show": True, "truncate": 100},
                                          "position": "bottom", "scale": {"type": "linear"},
                                          "show": True, "style": {}, "title": {}, "type": "category"}],
                        "grid": {"categoryLines": False},
                        "seriesParams": [{"data": {"id": "1", "label": "Count"},
                                          "drawLinesBetweenPoints": True, "mode": "stacked",
                                          "show": True, "showCircles": True, "type": "histogram",
                                          "valueAxis": "ValueAxis-1"}],
                        "times": [], "type": "histogram",
                        "valueAxes": [{"id": "ValueAxis-1",
                                       "labels": {"filter": False, "rotate": 0, "show": True, "truncate": 100},
                                       "name": "LeftAxis-1", "position": "left",
                                       "scale": {"mode": "normal", "type": "linear"},
                                       "show": True, "style": {}, "title": {"text": "Tickets"}, "type": "value"}],
                    },
                    "aggs": [
                        {"id": "1", "enabled": True, "type": "count", "schema": "metric", "params": {}},
                        {"id": "2", "enabled": True, "type": "date_histogram", "schema": "segment",
                         "params": {"field": "@timestamp", "useNormalizedEsInterval": True,
                                    "interval": "auto", "drop_partials": False,
                                    "min_doc_count": 1, "extended_bounds": {}}},
                        {"id": "3", "enabled": True, "type": "terms", "schema": "group",
                         "params": {"field": "severity.keyword", "size": 5, "order": "desc", "orderBy": "1"}},
                    ],
                }),
                "uiStateJSON": "{}",
                "description": "",
                "kibanaSavedObjectMeta": {
                    "searchSourceJSON": json.dumps({"index": DV_ID, "query": {"match_all": {}}, "filter": []}),
                },
            },
            "references": [{"name": "kibanaSavedObjectMeta.searchSourceJSON.index", "type": "index-pattern", "id": DV_ID}],
            "gridData": {"x": x, "y": y, "w": w, "h": h, "i": vis_id},
            "panelIndex": vis_id,
            "embeddableConfig": {},
            "panelRefName": vis_id,
        }

    # Panels layout:
    #  Row 0 (y=0):  metric total(6w), metric critical(6w), metric high(6w), metric risk_score(6w)
    #  Row 1 (y=6):  severity donut(12w),  MITRE tactic donut(12w)
    #  Row 2 (y=16): status donut(8w),     category donut(16w)
    #  Row 3 (y=26): timeline (24w)

    panels = [
        vis_metric("sec-vis-total",    "Total Eventos",    "ticket_id",       0,  0, 6, 6),
        vis_metric("sec-vis-critical", "Tickets CRITICAL", "ticket_id",       6,  0, 6, 6),
        vis_metric("sec-vis-high",     "Tickets HIGH",     "ticket_id",      12,  0, 6, 6),
        vis_metric("sec-vis-riskscore","Avg Risk Score",   "event.risk_score",18, 0, 6, 6),
        vis_donut ("sec-vis-severity", "Severidad",        "severity.keyword",         0,  6, 12, 10),
        vis_donut ("sec-vis-tactic",   "MITRE Tactic",     "threat.tactic.name.keyword",12, 6, 12, 10),
        vis_donut ("sec-vis-status",   "Estado",           "status.keyword",            0, 16,  8,  10),
        vis_donut ("sec-vis-category", "Categoría",        "category.keyword",          8, 16, 16, 10),
        vis_timeline("sec-vis-timeline","Eventos en el Tiempo — por Severidad", 0, 26, 24, 9),
    ]

    # Build saved object list: visualizations + dashboard
    saved_objects = []
    for p in panels:
        obj = {
            "id":         p["id"],
            "type":       p["type"],
            "attributes": p["attributes"],
            "references": p.get("references", []),
        }
        saved_objects.append(obj)

    # Dashboard — references all panels
    dashboard_refs = []
    panel_defs = []
    for p in panels:
        panel_defs.append({
            "version":     "8.17.0",
            "type":        p["type"],
            "gridData":    p["gridData"],
            "panelIndex":  p["panelIndex"],
            "embeddableConfig": p.get("embeddableConfig", {}),
            "panelRefName": p["panelRefName"],
        })
        dashboard_refs.append({
            "name": p["panelRefName"],
            "type": p["type"],
            "id":   p["id"],
        })

    saved_objects.append({
        "id":   "soc-security-dashboard",
        "type": "dashboard",
        "attributes": {
            "title":       "SOC — Elastic Security SIEM",
            "description": "SIEM dashboard con ECS + MITRE ATT&CK. Layer: Elastic Security.",
            "panelsJSON":  json.dumps(panel_defs),
            "optionsJSON": json.dumps({"useMargins": True, "syncColors": False, "hidePanelTitles": False}),
            "timeRestore": False,
            "kibanaSavedObjectMeta": {
                "searchSourceJSON": json.dumps({"query": {"match_all": {}}, "filter": []}),
            },
        },
        "references": dashboard_refs,
    })

    return saved_objects


async def create_siem_dashboard(kb: httpx.AsyncClient) -> None:
    objects = siem_dashboard_objects()
    r = await kb.post(
        f"{KIBANA}/api/saved_objects/_bulk_create?overwrite=true",
        json=objects,
        headers={"kbn-xsrf": "true"},
    )
    if r.status_code in (200, 201):
        results = r.json().get("saved_objects", [])
        for obj in results:
            err  = obj.get("error")
            mark = "✓" if not err else f"✗ {err.get('message', '')[:60]}"
            name = obj.get("attributes", {}).get("title", obj.get("id", "?"))
            print(f"  {mark} [{obj['type']:15}] {name}")
    else:
        print(f"  Error {r.status_code}: {r.text[:400]}")


# ─── Main ─────────────────────────────────────────────────────────────────────

async def main() -> None:
    sep = "─" * 60
    print(f"\n{'═'*60}")
    print("  SOC → Elastic Security Migration")
    print(f"{'═'*60}\n")

    async with httpx.AsyncClient(auth=ES_AUTH, timeout=20) as es:
        print(f"[1/5] Creando ECS Index Template...\n{sep}")
        await create_index_template(es)

        print(f"\n[2/5] Re-indexando tickets con ECS + MITRE ATT&CK...\n{sep}")
        await reindex_tickets(es)

    async with httpx.AsyncClient(auth=KB_AUTH, timeout=30) as kb:
        print(f"\n[3/5] Creando Security Data View en Kibana...\n{sep}")
        await create_security_data_view(kb)

        print(f"\n[4/5] Creando Detection Rules...\n{sep}")
        await create_detection_rules(kb)

        print(f"\n[5/5] Creando SIEM Dashboard...\n{sep}")
        await create_siem_dashboard(kb)

    print(f"\n{'═'*60}")
    print("  ✓ Migración completa")
    print(f"{'═'*60}")
    print("\n  Acceso:")
    print("  → Security app:   http://localhost:5601/app/security")
    print("  → Detection rules:http://localhost:5601/app/security/rules")
    print("  → SIEM dashboard: http://localhost:5601/app/dashboards#/view/soc-security-dashboard")
    print("  → Discover:       http://localhost:5601/app/discover")
    print()
    print("  MITRE ATT&CK coverage:")
    from backend.elk.mitre import CATEGORY_TO_MITRE
    tactics = {v["tactic"]["name"] for v in CATEGORY_TO_MITRE.values()}
    for t in sorted(tactics):
        print(f"    • {t}")
    print()


if __name__ == "__main__":
    asyncio.run(main())
