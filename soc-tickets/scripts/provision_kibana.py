"""
Provisiona Kibana para el SOC:
  1. Empuja todos los tickets de PostgreSQL a Elasticsearch
  2. Crea el Data View (index pattern) soc-tickets-*
  3. Crea visualizaciones y un dashboard completo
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
from sqlmodel import select

KIBANA   = "http://localhost:5601"
ES       = "http://localhost:9200"
ES_AUTH  = ("elastic", "pos472_elastic_dev")
KB_AUTH  = ("elastic", "pos472_elastic_dev")
INDEX    = "soc-tickets-events-2026.08"


# ─── 1. Push tickets to Elasticsearch ────────────────────────────────────────

async def push_tickets():
    await init_db()
    async with AsyncSessionLocal() as session:
        result = await session.exec(select(Ticket))
        tickets = list(result.all())

    print(f"Indexing {len(tickets)} tickets into Elasticsearch...")
    async with httpx.AsyncClient(auth=ES_AUTH, timeout=15) as es:
        for t in tickets:
            doc = {
                "@timestamp":   t.created_at.isoformat() if t.created_at else datetime.utcnow().isoformat(),
                "event_type":   "ticket",
                "ticket_id":    t.ticket_id,
                "title":        t.title,
                "severity":     t.severity,
                "status":       t.status,
                "category":     t.category,
                "source_ip":    t.source_ip or "",
                "affected_assets": t.affected_assets or "",
                "ai_confidence": t.ai_confidence or 0,
                "service":      "soc-tickets",
                "sla_deadline": t.sla_deadline.isoformat() if t.sla_deadline else None,
                "resolved_at":  t.resolved_at.isoformat() if t.resolved_at else None,
            }
            r = await es.post(f"{ES}/{INDEX}/_doc/{t.ticket_id}", json=doc)
            status = "✓" if r.status_code in (200, 201) else f"✗ {r.status_code}"
            print(f"  {status} {t.ticket_id} [{t.severity}] {t.title[:45]}")

    print()


# ─── 2. Create Kibana Data View ───────────────────────────────────────────────

async def create_data_view(kb: httpx.AsyncClient) -> str:
    payload = {
        "data_view": {
            "id":          "soc-tickets-dataview",
            "title":       "soc-tickets-*",
            "timeFieldName": "@timestamp",
            "name":        "SOC Tickets",
        },
        "override": True,
    }
    r = await kb.post(f"{KIBANA}/api/data_views/data_view", json=payload,
                      headers={"kbn-xsrf": "true"})
    if r.status_code in (200, 201):
        print("✓ Data view created: soc-tickets-*")
    else:
        print(f"  Data view: {r.status_code} {r.text[:120]}")
    return "soc-tickets-dataview"


# ─── 3. Create Saved Objects (visualizations + dashboard) ────────────────────

SEVERITY_COLORS = {
    "CRITICAL": "#ef4444",
    "HIGH":     "#f97316",
    "MEDIUM":   "#eab308",
    "LOW":      "#22c55e",
    "INFO":     "#3b82f6",
}

def vis_severity_donut():
    return {
        "id": "soc-vis-severity",
        "type": "visualization",
        "attributes": {
            "title": "Tickets por Severidad",
            "visState": json.dumps({
                "title": "Tickets por Severidad",
                "type": "pie",
                "params": {
                    "addLegend": True,
                    "addTooltip": True,
                    "isDonut": True,
                    "legendPosition": "right",
                    "palette": {"name": "custom", "type": "palette"},
                },
                "aggs": [
                    {"id": "1", "enabled": True, "type": "count", "schema": "metric", "params": {}},
                    {"id": "2", "enabled": True, "type": "terms", "schema": "segment",
                     "params": {"field": "severity.keyword", "size": 10, "order": "desc", "orderBy": "1"}},
                ],
            }),
            "uiStateJSON": "{}",
            "description": "",
            "kibanaSavedObjectMeta": {
                "searchSourceJSON": json.dumps({
                    "index": "soc-tickets-dataview",
                    "query": {"match_all": {}},
                    "filter": [],
                }),
            },
        },
        "references": [{"name": "kibanaSavedObjectMeta.searchSourceJSON.index",
                         "type": "index-pattern", "id": "soc-tickets-dataview"}],
    }


def vis_status_bar():
    return {
        "id": "soc-vis-status",
        "type": "visualization",
        "attributes": {
            "title": "Tickets por Estado",
            "visState": json.dumps({
                "title": "Tickets por Estado",
                "type": "histogram",
                "params": {
                    "addLegend": True,
                    "addTimeMarker": False,
                    "addTooltip": True,
                    "categoryAxes": [{"id": "CategoryAxis-1", "labels": {"show": True, "truncate": 100},
                                      "position": "bottom", "scale": {"type": "linear"},
                                      "show": True, "style": {}, "title": {}, "type": "category"}],
                    "grid": {"categoryLines": False},
                    "seriesParams": [{"data": {"id": "1", "label": "Count"},
                                      "drawLinesBetweenPoints": True,
                                      "mode": "stacked", "show": True, "showCircles": True,
                                      "type": "histogram",
                                      "valueAxis": "ValueAxis-1"}],
                    "times": [],
                    "type": "histogram",
                    "valueAxes": [{"id": "ValueAxis-1", "labels": {"filter": False, "rotate": 0, "show": True, "truncate": 100},
                                   "name": "LeftAxis-1", "position": "left",
                                   "scale": {"mode": "normal", "type": "linear"},
                                   "show": True, "style": {}, "title": {"text": "Count"}, "type": "value"}],
                },
                "aggs": [
                    {"id": "1", "enabled": True, "type": "count", "schema": "metric", "params": {}},
                    {"id": "2", "enabled": True, "type": "terms", "schema": "segment",
                     "params": {"field": "status.keyword", "size": 10, "order": "desc", "orderBy": "1"}},
                ],
            }),
            "uiStateJSON": "{}",
            "description": "",
            "kibanaSavedObjectMeta": {
                "searchSourceJSON": json.dumps({
                    "index": "soc-tickets-dataview",
                    "query": {"match_all": {}},
                    "filter": [],
                }),
            },
        },
        "references": [{"name": "kibanaSavedObjectMeta.searchSourceJSON.index",
                         "type": "index-pattern", "id": "soc-tickets-dataview"}],
    }


def vis_category_pie():
    return {
        "id": "soc-vis-category",
        "type": "visualization",
        "attributes": {
            "title": "Tickets por Categoría",
            "visState": json.dumps({
                "title": "Tickets por Categoría",
                "type": "pie",
                "params": {
                    "addLegend": True,
                    "addTooltip": True,
                    "isDonut": False,
                    "legendPosition": "right",
                },
                "aggs": [
                    {"id": "1", "enabled": True, "type": "count", "schema": "metric", "params": {}},
                    {"id": "2", "enabled": True, "type": "terms", "schema": "segment",
                     "params": {"field": "category.keyword", "size": 15, "order": "desc", "orderBy": "1"}},
                ],
            }),
            "uiStateJSON": "{}",
            "description": "",
            "kibanaSavedObjectMeta": {
                "searchSourceJSON": json.dumps({
                    "index": "soc-tickets-dataview",
                    "query": {"match_all": {}},
                    "filter": [],
                }),
            },
        },
        "references": [{"name": "kibanaSavedObjectMeta.searchSourceJSON.index",
                         "type": "index-pattern", "id": "soc-tickets-dataview"}],
    }


def vis_total_metric():
    return {
        "id": "soc-vis-total",
        "type": "visualization",
        "attributes": {
            "title": "Total Tickets",
            "visState": json.dumps({
                "title": "Total Tickets",
                "type": "metric",
                "params": {
                    "addTooltip": True,
                    "addLegend": False,
                    "type": "metric",
                    "metric": {
                        "percentageMode": False,
                        "useRanges": False,
                        "colorSchema": "Green to Red",
                        "metricColorMode": "None",
                        "colorsRange": [{"from": 0, "to": 10000}],
                        "labels": {"show": True},
                        "invertColors": False,
                        "style": {"bgFill": "#000", "bgColor": False,
                                  "labelColor": False, "subText": "",
                                  "fontSize": 60},
                    },
                },
                "aggs": [
                    {"id": "1", "enabled": True, "type": "count", "schema": "metric", "params": {}},
                ],
            }),
            "uiStateJSON": "{}",
            "description": "",
            "kibanaSavedObjectMeta": {
                "searchSourceJSON": json.dumps({
                    "index": "soc-tickets-dataview",
                    "query": {"match_all": {}},
                    "filter": [],
                }),
            },
        },
        "references": [{"name": "kibanaSavedObjectMeta.searchSourceJSON.index",
                         "type": "index-pattern", "id": "soc-tickets-dataview"}],
    }


def vis_timeline():
    return {
        "id": "soc-vis-timeline",
        "type": "visualization",
        "attributes": {
            "title": "Tickets en el Tiempo",
            "visState": json.dumps({
                "title": "Tickets en el Tiempo",
                "type": "histogram",
                "params": {
                    "addLegend": True,
                    "addTimeMarker": True,
                    "addTooltip": True,
                    "categoryAxes": [{"id": "CategoryAxis-1",
                                      "labels": {"show": True, "truncate": 100},
                                      "position": "bottom",
                                      "scale": {"type": "linear"},
                                      "show": True, "style": {}, "title": {}, "type": "category"}],
                    "grid": {"categoryLines": False},
                    "seriesParams": [{"data": {"id": "1", "label": "Count"},
                                      "drawLinesBetweenPoints": True,
                                      "mode": "stacked", "show": True,
                                      "showCircles": True, "type": "histogram",
                                      "valueAxis": "ValueAxis-1"}],
                    "times": [],
                    "type": "histogram",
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
                                "scaleMetricValues": False, "interval": "auto",
                                "drop_partials": False, "min_doc_count": 1, "extended_bounds": {}}},
                    {"id": "3", "enabled": True, "type": "terms", "schema": "group",
                     "params": {"field": "severity.keyword", "size": 5, "order": "desc", "orderBy": "1"}},
                ],
            }),
            "uiStateJSON": "{}",
            "description": "",
            "kibanaSavedObjectMeta": {
                "searchSourceJSON": json.dumps({
                    "index": "soc-tickets-dataview",
                    "query": {"match_all": {}},
                    "filter": [],
                }),
            },
        },
        "references": [{"name": "kibanaSavedObjectMeta.searchSourceJSON.index",
                         "type": "index-pattern", "id": "soc-tickets-dataview"}],
    }


def dashboard():
    return {
        "id": "soc-main-dashboard",
        "type": "dashboard",
        "attributes": {
            "title": "SOC — Centro de Operaciones de Seguridad",
            "description": "Dashboard principal de tickets de seguridad",
            "panelsJSON": json.dumps([
                {"version": "8.17.0", "type": "visualization", "gridData": {"x": 0,  "y": 0, "w": 6,  "h": 6,  "i": "1"},
                 "panelIndex": "1", "embeddableConfig": {}, "panelRefName": "panel_1"},
                {"version": "8.17.0", "type": "visualization", "gridData": {"x": 6,  "y": 0, "w": 18, "h": 6,  "i": "2"},
                 "panelIndex": "2", "embeddableConfig": {}, "panelRefName": "panel_2"},
                {"version": "8.17.0", "type": "visualization", "gridData": {"x": 0,  "y": 6, "w": 12, "h": 10, "i": "3"},
                 "panelIndex": "3", "embeddableConfig": {}, "panelRefName": "panel_3"},
                {"version": "8.17.0", "type": "visualization", "gridData": {"x": 12, "y": 6, "w": 12, "h": 10, "i": "4"},
                 "panelIndex": "4", "embeddableConfig": {}, "panelRefName": "panel_4"},
                {"version": "8.17.0", "type": "visualization", "gridData": {"x": 0,  "y": 16, "w": 24, "h": 8, "i": "5"},
                 "panelIndex": "5", "embeddableConfig": {}, "panelRefName": "panel_5"},
            ]),
            "optionsJSON": json.dumps({"useMargins": True, "syncColors": False, "hidePanelTitles": False}),
            "timeRestore": False,
            "kibanaSavedObjectMeta": {
                "searchSourceJSON": json.dumps({"query": {"match_all": {}}, "filter": []}),
            },
        },
        "references": [
            {"name": "panel_1", "type": "visualization", "id": "soc-vis-total"},
            {"name": "panel_2", "type": "visualization", "id": "soc-vis-status"},
            {"name": "panel_3", "type": "visualization", "id": "soc-vis-severity"},
            {"name": "panel_4", "type": "visualization", "id": "soc-vis-category"},
            {"name": "panel_5", "type": "visualization", "id": "soc-vis-timeline"},
        ],
    }


async def create_saved_objects(kb: httpx.AsyncClient):
    objects = [
        vis_total_metric(),
        vis_severity_donut(),
        vis_status_bar(),
        vis_category_pie(),
        vis_timeline(),
        dashboard(),
    ]

    r = await kb.post(
        f"{KIBANA}/api/saved_objects/_bulk_create?overwrite=true",
        json=objects,
        headers={"kbn-xsrf": "true"},
    )

    if r.status_code in (200, 201):
        results = r.json().get("saved_objects", [])
        for obj in results:
            err = obj.get("error")
            mark = "✓" if not err else "✗"
            print(f"  {mark} [{obj['type']}] {obj.get('attributes', {}).get('title', obj['id'])} {('— '+str(err)) if err else ''}")
    else:
        print(f"  Error {r.status_code}: {r.text[:300]}")


# ─── Main ─────────────────────────────────────────────────────────────────────

async def main():
    print("=" * 60)
    print("  SOC Kibana Provisioner")
    print("=" * 60)

    print("\n[1/3] Pushing tickets to Elasticsearch...")
    await push_tickets()

    print("[2/3] Creating Data View in Kibana...")
    async with httpx.AsyncClient(auth=KB_AUTH, timeout=20) as kb:
        await create_data_view(kb)

        print("\n[3/3] Creating visualizations and dashboard...")
        await create_saved_objects(kb)

    print("\n✓ Done!")
    print("\n  → Dashboard: http://localhost:5601/app/dashboards")
    print("  → Direct:    http://localhost:5601/app/dashboards#/view/soc-main-dashboard")


if __name__ == "__main__":
    asyncio.run(main())
