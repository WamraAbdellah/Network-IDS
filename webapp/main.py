"""
Network IDS — FastAPI Web Dashboard
====================================
Serves the HTML dashboard and exposes REST API endpoints
consumed by the live-updating frontend.
"""

import os
from datetime import datetime, timezone, timedelta
from typing import Optional

from fastapi import FastAPI, Request, Query
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pymongo import MongoClient
from dotenv import load_dotenv

load_dotenv()

MONGO_URI = os.getenv(
    "MONGO_URI",
    "mongodb://admin:secret@mongodb:27017/ids?authSource=admin",
)

client = MongoClient(MONGO_URI, serverSelectionTimeoutMS=5_000)
db     = client["ids"]

app = FastAPI(title="Network IDS Dashboard", version="1.0.0")
app.mount("/static", StaticFiles(directory="static"), name="static")
templates = Jinja2Templates(directory="templates")


# ── Helpers ───────────────────────────────────────────────────────────────────

def _since(minutes: int) -> datetime:
    return datetime.now(timezone.utc) - timedelta(minutes=minutes)


def _serialize(docs: list[dict]) -> list[dict]:
    """Convert ObjectId and datetime to JSON-friendly types."""
    for d in docs:
        d.pop("_id", None)
        if "timestamp" in d and isinstance(d["timestamp"], datetime):
            d["timestamp"] = d["timestamp"].isoformat()
    return docs


# ── Pages ─────────────────────────────────────────────────────────────────────

@app.get("/", response_class=HTMLResponse)
async def dashboard(request: Request):
    return templates.TemplateResponse("dashboard.html", {"request": request})


# ── API: summary stats ────────────────────────────────────────────────────────

@app.get("/api/stats")
def stats():
    now = datetime.now(timezone.utc)
    h1  = now - timedelta(hours=1)
    h24 = now - timedelta(hours=24)

    return {
        "total_packets":   db.packets.count_documents({}),
        "packets_1h":      db.packets.count_documents({"timestamp": {"$gte": h1}}),
        "total_alerts":    db.alerts.count_documents({}),
        "alerts_24h":      db.alerts.count_documents({"timestamp": {"$gte": h24}}),
        "high_alerts_24h": db.alerts.count_documents({"severity": "high",  "timestamp": {"$gte": h24}}),
        "med_alerts_24h":  db.alerts.count_documents({"severity": "medium","timestamp": {"$gte": h24}}),
    }


# ── API: alerts ───────────────────────────────────────────────────────────────

@app.get("/api/alerts")
def get_alerts(
    limit:    int           = Query(50,   ge=1,  le=500),
    severity: Optional[str] = Query(None),
    rule:     Optional[str] = Query(None),
    minutes:  int           = Query(1440, ge=1),
):
    filt: dict = {"timestamp": {"$gte": _since(minutes)}}
    if severity:
        filt["severity"] = severity
    if rule:
        filt["rule"] = rule

    docs = list(
        db.alerts.find(filt, {"_id": 0})
          .sort("timestamp", -1)
          .limit(limit)
    )
    return _serialize(docs)


# ── API: packets ──────────────────────────────────────────────────────────────

@app.get("/api/packets")
def get_packets(
    limit:    int           = Query(100, ge=1, le=2000),
    protocol: Optional[str] = Query(None),
    src_ip:   Optional[str] = Query(None),
    minutes:  int           = Query(60,  ge=1),
):
    filt: dict = {"timestamp": {"$gte": _since(minutes)}}
    if protocol:
        filt["protocol"] = protocol.upper()
    if src_ip:
        filt["src_ip"] = src_ip

    docs = list(
        db.packets.find(filt, {"_id": 0})
          .sort("timestamp", -1)
          .limit(limit)
    )
    return _serialize(docs)


# ── API: top talker IPs ───────────────────────────────────────────────────────

@app.get("/api/top_sources")
def top_sources(minutes: int = Query(60), limit: int = Query(10)):
    pipeline = [
        {"$match":   {"timestamp": {"$gte": _since(minutes)}}},
        {"$group":   {"_id": "$src_ip", "count": {"$sum": 1}}},
        {"$sort":    {"count": -1}},
        {"$limit":   limit},
        {"$project": {"ip": "$_id", "count": 1, "_id": 0}},
    ]
    return list(db.packets.aggregate(pipeline))


# ── API: top targeted ports ───────────────────────────────────────────────────

@app.get("/api/top_ports")
def top_ports(minutes: int = Query(60), limit: int = Query(10)):
    pipeline = [
        {"$match":   {"timestamp": {"$gte": _since(minutes)}, "dport": {"$ne": None}}},
        {"$group":   {"_id": "$dport", "count": {"$sum": 1}}},
        {"$sort":    {"count": -1}},
        {"$limit":   limit},
        {"$project": {"port": "$_id", "count": 1, "_id": 0}},
    ]
    return list(db.packets.aggregate(pipeline))


# ── API: protocol breakdown ───────────────────────────────────────────────────

@app.get("/api/protocol_breakdown")
def protocol_breakdown(minutes: int = Query(60)):
    pipeline = [
        {"$match":   {"timestamp": {"$gte": _since(minutes)}, "protocol": {"$ne": None}}},
        {"$group":   {"_id": "$protocol", "count": {"$sum": 1}}},
        {"$project": {"protocol": "$_id", "count": 1, "_id": 0}},
    ]
    return list(db.packets.aggregate(pipeline))


# ── API: alert rule breakdown ─────────────────────────────────────────────────

@app.get("/api/alert_rules")
def alert_rules(minutes: int = Query(1440)):
    pipeline = [
        {"$match":   {"timestamp": {"$gte": _since(minutes)}}},
        {"$group":   {"_id": "$rule", "count": {"$sum": 1}}},
        {"$sort":    {"count": -1}},
        {"$project": {"rule": "$_id", "count": 1, "_id": 0}},
    ]
    return list(db.alerts.aggregate(pipeline))


# ── API: alerts timeline (hourly buckets) ─────────────────────────────────────

@app.get("/api/alerts_timeline")
def alerts_timeline(hours: int = Query(24)):
    pipeline = [
        {"$match": {"timestamp": {"$gte": _since(hours * 60)}}},
        {"$group": {
            "_id":   {"$dateToString": {"format": "%Y-%m-%dT%H:00:00Z", "date": "$timestamp"}},
            "count": {"$sum": 1},
        }},
        {"$sort":    {"_id": 1}},
        {"$project": {"hour": "$_id", "count": 1, "_id": 0}},
    ]
    return list(db.alerts.aggregate(pipeline))


# ── API: packets timeline ─────────────────────────────────────────────────────

@app.get("/api/packets_timeline")
def packets_timeline(hours: int = Query(1)):
    pipeline = [
        {"$match": {"timestamp": {"$gte": _since(hours * 60)}}},
        {"$group": {
            "_id":   {"$dateToString": {"format": "%Y-%m-%dT%H:%M:00Z", "date": "$timestamp"}},
            "count": {"$sum": 1},
        }},
        {"$sort":    {"_id": 1}},
        {"$project": {"minute": "$_id", "count": 1, "_id": 0}},
    ]
    return list(db.packets.aggregate(pipeline))
