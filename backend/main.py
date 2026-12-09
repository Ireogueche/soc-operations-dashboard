from datetime import datetime, timezone, timedelta
import csv, io, hashlib, json

from fastapi import FastAPI, Depends, HTTPException, Header, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, ConfigDict
from sqlalchemy import create_engine, Column, Integer, String, DateTime, ForeignKey, func
from sqlalchemy.orm import declarative_base, sessionmaker, Session, relationship

DATABASE_URL = "sqlite:///./aegis.db"

engine = create_engine(
    DATABASE_URL,
    connect_args={"check_same_thread": False}
)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)
Base = declarative_base()


class Event(Base):
    __tablename__ = "events"

    id = Column(Integer, primary_key=True, index=True)
    source = Column(String, default="Unknown")
    event_type = Column(String, index=True)
    source_ip = Column(String)
    severity = Column(String, default="LOW")
    description = Column(String)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))


class Incident(Base):
    __tablename__ = "incidents"

    id = Column(Integer, primary_key=True, index=True)
    title = Column(String)
    severity = Column(String)
    status = Column(String, default="OPEN")
    source_ip = Column(String)
    event_id = Column(Integer, ForeignKey("events.id"))
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))

    event = relationship("Event")


class Asset(Base):
    __tablename__ = "assets"

    id = Column(Integer, primary_key=True, index=True)
    hostname = Column(String, index=True, unique=True)
    ip_address = Column(String, index=True)
    os = Column(String, default="Unknown")
    role = Column(String, default="workstation")
    criticality = Column(String, default="MEDIUM")
    owner = Column(String, default="Unassigned")
    status = Column(String, default="ACTIVE")
    last_seen = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))


class Case(Base):
    __tablename__ = "cases"

    id = Column(Integer, primary_key=True, index=True)
    case_number = Column(String, unique=True, index=True)
    title = Column(String)
    summary = Column(String, default="")
    severity = Column(String, default="MEDIUM")
    priority = Column(String, default="P2")
    status = Column(String, default="NEW")
    assignee = Column(String, default="Unassigned")
    incident_id = Column(Integer, ForeignKey("incidents.id"), nullable=True)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    updated_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))

    incident = relationship("Incident")


class CaseEvidence(Base):
    __tablename__ = "case_evidence"

    id = Column(Integer, primary_key=True, index=True)
    case_id = Column(Integer, ForeignKey("cases.id"), index=True)
    kind = Column(String, default="note")
    content = Column(String)
    author = Column(String, default="Security Analyst")
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))


class UserSession(Base):
    __tablename__ = "user_sessions"

    id = Column(Integer, primary_key=True, index=True)
    token = Column(String, unique=True, index=True)
    username = Column(String, index=True)
    role = Column(String)
    display = Column(String)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    expires_at = Column(DateTime)


class AuditEntry(Base):
    __tablename__ = "audit_log"

    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime, default=lambda: datetime.now(timezone.utc), index=True)
    actor = Column(String, index=True)
    role = Column(String, default="anonymous")
    action = Column(String, index=True)
    target = Column(String, default="")
    detail = Column(String, default="")
    prev_hash = Column(String, default="")
    hash = Column(String, default="", index=True)


class Indicator(Base):
    __tablename__ = "indicators"

    id = Column(Integer, primary_key=True, index=True)
    kind = Column(String, index=True)           # ip | domain | hash | url
    value = Column(String, index=True)
    source = Column(String, default="manual")    # feed name / analyst
    confidence = Column(String, default="MEDIUM")  # LOW | MEDIUM | HIGH
    ttl_hours = Column(Integer, default=168)
    note = Column(String, default="")
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    expires_at = Column(DateTime)


Base.metadata.create_all(bind=engine)

app = FastAPI(
    title="AEGIS SOC API",
    description="Backend API for the AEGIS Security Operations Center",
    version="1.0.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


class EventCreate(BaseModel):
    source: str
    event_type: str
    source_ip: str
    severity: str = "LOW"
    description: str


class IncidentStatusUpdate(BaseModel):
    status: str


class EventResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    source: str
    event_type: str
    source_ip: str
    severity: str
    description: str
    created_at: datetime


class IncidentResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    title: str
    severity: str
    status: str
    source_ip: str
    event_id: int
    created_at: datetime


class AssetCreate(BaseModel):
    hostname: str
    ip_address: str
    os: str = "Unknown"
    role: str = "workstation"
    criticality: str = "MEDIUM"
    owner: str = "Unassigned"


class AssetUpdate(BaseModel):
    os: str | None = None
    role: str | None = None
    criticality: str | None = None
    owner: str | None = None
    status: str | None = None


class AssetResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    hostname: str
    ip_address: str
    os: str
    role: str
    criticality: str
    owner: str
    status: str
    last_seen: datetime
    created_at: datetime


class CaseCreate(BaseModel):
    title: str
    summary: str = ""
    severity: str = "MEDIUM"
    priority: str = "P2"
    assignee: str = "Unassigned"
    incident_id: int | None = None


class CaseUpdate(BaseModel):
    title: str | None = None
    summary: str | None = None
    severity: str | None = None
    priority: str | None = None
    status: str | None = None
    assignee: str | None = None


class EvidenceCreate(BaseModel):
    kind: str = "note"
    content: str
    author: str = "Security Analyst"


class EvidenceResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    case_id: int
    kind: str
    content: str
    author: str
    created_at: datetime


class CaseResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    case_number: str
    title: str
    summary: str
    severity: str
    priority: str
    status: str
    assignee: str
    incident_id: int | None
    created_at: datetime
    updated_at: datetime


class IndicatorCreate(BaseModel):
    kind: str
    value: str
    source: str = "manual"
    confidence: str = "MEDIUM"
    ttl_hours: int = 168
    note: str = ""


class IndicatorResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    kind: str
    value: str
    source: str
    confidence: str
    ttl_hours: int
    note: str
    created_at: datetime
    expires_at: datetime | None


def _active_indicators(db: Session) -> list[Indicator]:
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    return (
        db.query(Indicator)
        .filter((Indicator.expires_at.is_(None)) | (Indicator.expires_at > now))
        .all()
    )


@app.get("/")
def root():
    return {
        "name": "AEGIS SOC API",
        "status": "operational",
        "version": "1.0.0"
    }


@app.get("/api/health")
def health():
    return {
        "status": "healthy",
        "service": "AEGIS backend",
        "database": "connected"
    }


@app.post("/api/events")
def ingest_event(payload: EventCreate, db: Session = Depends(get_db)):
    event = Event(**payload.model_dump())
    db.add(event)
    db.commit()
    db.refresh(event)

    suspicious_types = {
        "brute_force",
        "privilege_escalation",
        "malware_detection",
        "unauthorised_access"
    }

    severity = payload.severity.upper()
    event_type = payload.event_type.lower()

    incident = None

    if severity in {"HIGH", "CRITICAL"} or event_type in suspicious_types:
        incident = Incident(
            title=payload.description,
            severity=severity if severity in {"HIGH", "CRITICAL"} else "HIGH",
            source_ip=payload.source_ip,
            event_id=event.id
        )
        db.add(incident)
        db.commit()
        db.refresh(incident)

    return {
        "message": "Event ingested successfully",
        "event": EventResponse.model_validate(event),
        "incident_created": incident is not None,
        "incident": (
            IncidentResponse.model_validate(incident)
            if incident else None
        )
    }


@app.get("/api/events", response_model=list[EventResponse])
def get_events(db: Session = Depends(get_db)):
    return db.query(Event).order_by(Event.created_at.desc()).all()


@app.get("/api/incidents", response_model=list[IncidentResponse])
def get_incidents(db: Session = Depends(get_db)):
    return db.query(Incident).order_by(Incident.created_at.desc()).all()

@app.patch("/api/incidents/{incident_id}/status", response_model=IncidentResponse)
def update_incident_status(
    incident_id: int,
    payload: IncidentStatusUpdate,
    db: Session = Depends(get_db)
):
    allowed_statuses = {"OPEN", "ACKNOWLEDGED", "RESOLVED"}
    new_status = payload.status.upper()

    if new_status not in allowed_statuses:
        raise HTTPException(status_code=400, detail="Invalid incident status")

    incident = db.query(Incident).filter(Incident.id == incident_id).first()

    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")

    valid_transitions = {
        "OPEN": {"ACKNOWLEDGED"},
        "ACKNOWLEDGED": {"RESOLVED"},
        "RESOLVED": set()
    }

    if new_status not in valid_transitions[incident.status.upper()]:
        raise HTTPException(
            status_code=409,
            detail=f"Cannot change incident from {incident.status} to {new_status}"
        )

    incident.status = new_status
    db.commit()
    db.refresh(incident)

    return incident

# ---------- Reporting ----------

@app.get("/api/reports/summary")
def report_summary(window_hours: int = 24, db: Session = Depends(get_db)):
    cutoff = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(hours=window_hours)

    events_by_severity = dict(
        db.query(Event.severity, func.count(Event.id))
        .filter(Event.created_at >= cutoff)
        .group_by(Event.severity).all()
    )
    events_by_type = [
        {"event_type": t, "count": c}
        for t, c in db.query(Event.event_type, func.count(Event.id))
        .filter(Event.created_at >= cutoff)
        .group_by(Event.event_type)
        .order_by(func.count(Event.id).desc()).all()
    ]
    incidents_by_status = dict(
        db.query(Incident.status, func.count(Incident.id))
        .filter(Incident.created_at >= cutoff)
        .group_by(Incident.status).all()
    )
    incidents_by_severity = dict(
        db.query(Incident.severity, func.count(Incident.id))
        .filter(Incident.created_at >= cutoff)
        .group_by(Incident.severity).all()
    )
    top_source_ips = [
        {"source_ip": ip, "count": c}
        for ip, c in db.query(Event.source_ip, func.count(Event.id))
        .filter(Event.created_at >= cutoff)
        .group_by(Event.source_ip)
        .order_by(func.count(Event.id).desc()).limit(5).all()
    ]

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "window_hours": window_hours,
        "events_total": db.query(Event).filter(Event.created_at >= cutoff).count(),
        "events_by_severity": events_by_severity,
        "events_by_type": events_by_type,
        "incidents_total": db.query(Incident).filter(Incident.created_at >= cutoff).count(),
        "incidents_by_status": incidents_by_status,
        "incidents_by_severity": incidents_by_severity,
        "top_source_ips": top_source_ips,
    }


# ---------- Report builder (analyst-supplied parameters) ----------

SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def _filtered_events(db: Session, window_hours: int, min_severity: str,
                     event_type: str, source_ip: str):
    cutoff = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(hours=window_hours)
    events = (
        db.query(Event).filter(Event.created_at >= cutoff)
        .order_by(Event.created_at.desc()).all()
    )
    sev = (min_severity or "LOW").upper()
    if sev in SEVERITY_RANK:
        floor = SEVERITY_RANK[sev]
        events = [e for e in events
                  if SEVERITY_RANK.get((e.severity or "").upper(), 0) >= floor]
    if event_type:
        needle = event_type.lower()
        events = [e for e in events if needle in (e.event_type or "").lower()]
    if source_ip:
        events = [e for e in events if source_ip in (e.source_ip or "")]
    return events


class ReportRequest(BaseModel):
    title: str = "AEGIS Security Report"
    analyst: str = "Security Analyst"
    window_hours: int = 24
    min_severity: str = "LOW"
    event_type: str = ""
    source_ip: str = ""
    notes: str = ""
    include_sections: list[str] = ["summary", "by_type", "top_ips", "events"]


@app.post("/api/reports/build")
def build_report(payload: ReportRequest, db: Session = Depends(get_db)):
    events = _filtered_events(
        db, payload.window_hours, payload.min_severity,
        payload.event_type, payload.source_ip,
    )

    by_type: dict[str, int] = {}
    by_ip: dict[str, int] = {}
    for e in events:
        by_type[e.event_type] = by_type.get(e.event_type, 0) + 1
        by_ip[e.source_ip] = by_ip.get(e.source_ip, 0) + 1

    return {
        "title": payload.title,
        "analyst": payload.analyst,
        "notes": payload.notes,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "window_hours": payload.window_hours,
        "filters": {
            "min_severity": payload.min_severity,
            "event_type": payload.event_type,
            "source_ip": payload.source_ip,
        },
        "include_sections": payload.include_sections,
        "events_total": len(events),
        "events_by_type": [
            {"event_type": t, "count": c}
            for t, c in sorted(by_type.items(), key=lambda kv: kv[1], reverse=True)
        ],
        "top_source_ips": [
            {"source_ip": ip, "count": c}
            for ip, c in sorted(by_ip.items(), key=lambda kv: kv[1], reverse=True)[:5]
        ],
        "events": [EventResponse.model_validate(e) for e in events[:50]],
    }


@app.get("/api/reports/export.csv")
def export_csv(
    window_hours: int = 24,
    min_severity: str = "LOW",
    event_type: str = "",
    source_ip: str = "",
    title: str = "AEGIS Security Report",
    analyst: str = "Security Analyst",
    notes: str = "",
    db: Session = Depends(get_db),
):
    events = _filtered_events(db, window_hours, min_severity, event_type, source_ip)

    buffer = io.StringIO()
    writer = csv.writer(buffer)

    # Analyst-supplied metadata, as CSV comment rows
    writer.writerow(["# title", title])
    writer.writerow(["# analyst", analyst])
    writer.writerow(["# generated_at", datetime.now(timezone.utc).isoformat()])
    writer.writerow(["# window_hours", window_hours])
    writer.writerow(["# min_severity", min_severity])
    writer.writerow(["# event_type_filter", event_type])
    writer.writerow(["# source_ip_filter", source_ip])
    writer.writerow(["# notes", notes])
    writer.writerow([])

    writer.writerow(["event_id", "created_at", "source", "event_type",
                     "source_ip", "severity", "description"])
    for e in events:
        writer.writerow([
            e.id,
            e.created_at.isoformat() if e.created_at else "",
            e.source, e.event_type, e.source_ip, e.severity, e.description,
        ])

    buffer.seek(0)
    safe_name = "".join(c if c.isalnum() or c in "-_" else "_" for c in title)[:60]
    return StreamingResponse(
        iter([buffer.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{safe_name or "aegis-report"}.csv"'},
    )


# ---------- Intelligence analytics ----------
# Public frameworks only:
#  - MITRE ATT&CK enterprise tactics (attack.mitre.org)
#  - Lockheed Martin Cyber Kill Chain
#  - NATO Admiralty source-reliability code
#  - ODNI ICD 203 analytic confidence language

ATTACK_TACTICS = {
    "TA0001": "Initial Access",
    "TA0002": "Execution",
    "TA0003": "Persistence",
    "TA0004": "Privilege Escalation",
    "TA0005": "Defense Evasion",
    "TA0006": "Credential Access",
    "TA0007": "Discovery",
    "TA0008": "Lateral Movement",
    "TA0009": "Collection",
    "TA0010": "Exfiltration",
    "TA0011": "Command and Control",
    "TA0040": "Impact",
}

KILL_CHAIN = [
    "Reconnaissance", "Weaponization", "Delivery", "Exploitation",
    "Installation", "Command & Control", "Actions on Objectives",
]


def _classify_event_tactic(event_type: str) -> str:
    t = (event_type or "").lower()
    if "brute" in t or "credential" in t or "login" in t or "identity" in t:
        return "TA0006"
    if "privilege" in t or "escalation" in t or "sudo" in t:
        return "TA0004"
    if "malware" in t or "endpoint" in t or "execution" in t:
        return "TA0002"
    if "unauthor" in t or "initial" in t or "access" in t:
        return "TA0001"
    if "network" in t or "beacon" in t or "command" in t or "c2" in t:
        return "TA0011"
    if "exfil" in t or "data" in t:
        return "TA0010"
    if "lateral" in t or "movement" in t:
        return "TA0008"
    if "persist" in t or "backdoor" in t:
        return "TA0003"
    if "evasion" in t or "obfuscat" in t:
        return "TA0005"
    if "collect" in t or "harvest" in t:
        return "TA0009"
    if "impact" in t or "ransom" in t or "destroy" in t:
        return "TA0040"
    return "TA0007"


def _classify_kill_chain(event_type: str) -> str:
    t = (event_type or "").lower()
    if "scan" in t or "recon" in t or "discovery" in t:
        return "Reconnaissance"
    if "weapon" in t or "payload" in t:
        return "Weaponization"
    if "phish" in t or "delivery" in t or "email" in t:
        return "Delivery"
    if "exploit" in t or "unauthor" in t or "access" in t:
        return "Exploitation"
    if "malware" in t or "install" in t or "persist" in t:
        return "Installation"
    if "c2" in t or "beacon" in t or "network" in t or "command" in t:
        return "Command & Control"
    if "exfil" in t or "impact" in t or "ransom" in t or "destroy" in t:
        return "Actions on Objectives"
    if "brute" in t or "credential" in t or "login" in t or "identity" in t:
        return "Exploitation"
    if "privilege" in t or "endpoint" in t:
        return "Installation"
    return "Exploitation"


def _admiralty_grade(source: str):
    s = (source or "").lower()
    if "backend" in s:
        return ("A1", "Completely reliable / Confirmed")
    if "simulation" in s or "console" in s:
        return ("B2", "Usually reliable / Probably true")
    if "external" in s or "feed" in s:
        return ("C3", "Fairly reliable / Possibly true")
    return ("C3", "Fairly reliable / Possibly true")


@app.get("/api/analytics/intel")
def intel_analytics(window_hours: int = 168, db: Session = Depends(get_db)):
    cutoff = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(hours=window_hours)
    events = (
        db.query(Event).filter(Event.created_at >= cutoff)
        .order_by(Event.created_at.desc()).all()
    )
    total = len(events)

    kc_counts = {s: 0 for s in KILL_CHAIN}
    for e in events:
        kc_counts[_classify_kill_chain(e.event_type)] += 1
    kill_chain = [
        {"stage": s, "count": kc_counts[s],
         "pct": round((kc_counts[s] / total * 100) if total else 0, 1)}
        for s in KILL_CHAIN
    ]

    tac_counts = {t: 0 for t in ATTACK_TACTICS}
    for e in events:
        tac_counts[_classify_event_tactic(e.event_type)] += 1
    attack_tactics = [
        {"id": tid, "name": name, "count": tac_counts[tid],
         "pct": round((tac_counts[tid] / total * 100) if total else 0, 1)}
        for tid, name in ATTACK_TACTICS.items()
    ]

    grid = [[0] * 24 for _ in range(7)]
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    for e in events:
        if not e.created_at:
            continue
        age_days = (now - e.created_at).days
        if 0 <= age_days < 7:
            grid[age_days][e.created_at.hour] += 1
    grid_max = 1
    for row in grid:
        for v in row:
            if v > grid_max:
                grid_max = v
    temporal = {
        "grid": grid,
        "max": grid_max,
        "labels": ["Today", "-1d", "-2d", "-3d", "-4d", "-5d", "-6d"],
    }

    anomalies = []
    by_type = {}
    for e in events:
        by_type.setdefault(e.event_type, []).append(e)
    for et, evs in by_type.items():
        hourly = [0] * 24
        for e in evs:
            if e.created_at:
                hourly[e.created_at.hour] += 1
        if not any(hourly):
            continue
        mean = sum(hourly) / 24
        variance = sum((x - mean) ** 2 for x in hourly) / 24
        std = variance ** 0.5
        peak = max(hourly)
        z = (peak - mean) / std if std > 0 else 0
        flag = "SPIKE" if z >= 2 else ("DROP" if z <= -2 else "NORMAL")
        anomalies.append({
            "event_type": et, "count": len(evs),
            "peak_hour": hourly.index(peak), "peak": peak,
            "mean": round(mean, 2), "z_score": round(z, 2), "flag": flag,
        })
    anomalies.sort(key=lambda a: abs(a["z_score"]), reverse=True)

    reliability = {}
    for e in events:
        grade, desc = _admiralty_grade(e.source)
        bucket = reliability.setdefault(
            grade, {"grade": grade, "description": desc, "count": 0, "sources": set()}
        )
        bucket["count"] += 1
        bucket["sources"].add(e.source)
    source_reliability = [
        {"grade": v["grade"], "description": v["description"],
         "count": v["count"], "sources": sorted(v["sources"])}
        for v in reliability.values()
    ]
    source_reliability.sort(key=lambda r: r["count"], reverse=True)

    edges_map = {}
    ip_counts = {}
    et_counts = {}
    for e in events:
        ip = e.source_ip or "unknown"
        et = e.event_type or "unknown"
        edges_map[(ip, et)] = edges_map.get((ip, et), 0) + 1
        ip_counts[ip] = ip_counts.get(ip, 0) + 1
        et_counts[et] = et_counts.get(et, 0) + 1
    top_ips = sorted(ip_counts.items(), key=lambda kv: kv[1], reverse=True)[:6]
    top_ets = sorted(et_counts.items(), key=lambda kv: kv[1], reverse=True)[:6]
    nodes = (
        [{"id": f"ip:{ip}", "label": ip, "type": "ip", "weight": c} for ip, c in top_ips]
        + [{"id": f"et:{et}", "label": et, "type": "event_type", "weight": c} for et, c in top_ets]
    )
    node_ids = set(n["id"] for n in nodes)
    edges = [
        {"source": f"ip:{ip}", "target": f"et:{et}", "weight": c}
        for (ip, et), c in edges_map.items()
        if f"ip:{ip}" in node_ids and f"et:{et}" in node_ids
    ]
    entity_graph = {"nodes": nodes, "edges": edges}

    assessments = []
    bf = [e for e in events if "brute" in (e.event_type or "").lower()]
    if bf:
        ip_counts_bf = {}
        for e in bf:
            ip_counts_bf[e.source_ip] = ip_counts_bf.get(e.source_ip, 0) + 1
        top_ip, top_n = max(ip_counts_bf.items(), key=lambda kv: kv[1])
        assessments.append({
            "confidence": "HIGH",
            "finding": (
                f"We assess with high confidence that credential-access activity "
                f"is concentrated on {top_ip}, accounting for {top_n} of {len(bf)} "
                f"observed brute-force attempts."
            ),
            "basis": f"Based on {len(bf)} brute-force events in the {window_hours}h window.",
        })
    ca = tac_counts.get("TA0006", 0)
    if ca and total:
        pct = ca / total * 100
        conf = "HIGH" if pct >= 40 else ("MODERATE" if pct >= 15 else "LOW")
        assessments.append({
            "confidence": conf,
            "finding": (
                f"We assess with {conf.lower()} confidence that the environment is "
                f"experiencing elevated credential-access pressure, representing "
                f"{pct:.1f}% of all detected activity."
            ),
            "basis": "MITRE ATT&CK TA0006 event classification.",
        })
    if anomalies and anomalies[0]["flag"] == "SPIKE":
        top = anomalies[0]
        assessments.append({
            "confidence": "MODERATE",
            "finding": (
                f"We assess with moderate confidence that '{top['event_type']}' "
                f"activity spiked at hour {top['peak_hour']:02d}:00 "
                f"(z={top['z_score']}), indicating a burst pattern rather than "
                f"sustained baseline activity."
            ),
            "basis": "Hourly z-score anomaly detection.",
        })
    if not assessments:
        assessments.append({
            "confidence": "LOW",
            "finding": "No significant analytic findings — insufficient telemetry for confident assessment.",
            "basis": "Zero matching events in the window.",
        })

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "window_hours": window_hours,
        "classification": "UNCLASSIFIED // DEMO // AEGIS-TRAINING // EXERCISE ONLY",
        "events_total": total,
        "kill_chain": kill_chain,
        "attack_tactics": attack_tactics,
        "temporal_pattern": temporal,
        "anomalies": anomalies,
        "source_reliability": source_reliability,
        "entity_graph": entity_graph,
        "assessments": assessments,
    }


# ---------- Auth + role gate (stub, training-only) ----------
# NOT production auth. Tokens are in-memory and roles are fixed.
# The point is to demonstrate the *shape* of role-gated mutations.

import secrets

ROLE_RANK = {"viewer": 1, "analyst": 2, "lead": 3}

SESSION_TTL_HOURS = 12

# SHA-256 of the literal password (so plaintext isn't stored in code).
# analyst/analyst, lead/lead, viewer/viewer
DEFAULT_USERS = {
    "analyst": {
        "password_sha256": hashlib.sha256(b"analyst").hexdigest(),
        "role": "analyst", "display": "Security Analyst",
    },
    "lead": {
        "password_sha256": hashlib.sha256(b"lead").hexdigest(),
        "role": "lead", "display": "SOC Lead",
    },
    "viewer": {
        "password_sha256": hashlib.sha256(b"viewer").hexdigest(),
        "role": "viewer", "display": "Read-only Viewer",
    },
}


class LoginRequest(BaseModel):
    username: str
    password: str


def _utcnow_naive() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _audit(db: Session, actor: str, role: str, action: str,
           target: str = "", detail: str = "") -> AuditEntry:
    """Append a tamper-evident audit row. hash = sha256(prev_hash + row content)."""
    last = db.query(AuditEntry).order_by(AuditEntry.id.desc()).first()
    prev_hash = last.hash if last else "GENESIS"
    ts = _utcnow_naive()
    payload = f"{prev_hash}|{ts.isoformat()}|{actor}|{role}|{action}|{target}|{detail}"
    row_hash = hashlib.sha256(payload.encode()).hexdigest()
    entry = AuditEntry(
        timestamp=ts, actor=actor, role=role, action=action,
        target=target, detail=detail, prev_hash=prev_hash, hash=row_hash,
    )
    db.add(entry)
    db.commit()
    db.refresh(entry)
    return entry


def current_user(
    authorization: str | None = Header(default=None),
    db: Session = Depends(get_db),
) -> dict:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing bearer token")
    token = authorization.removeprefix("Bearer ").strip()
    session = db.query(UserSession).filter(UserSession.token == token).first()
    if not session:
        raise HTTPException(status_code=401, detail="Invalid token")
    if session.expires_at and session.expires_at < _utcnow_naive():
        db.delete(session)
        db.commit()
        raise HTTPException(status_code=401, detail="Token expired")
    return {"username": session.username, "role": session.role,
            "display": session.display, "token": token}


def require_role(minimum: str):
    def _checker(user: dict = Depends(current_user)) -> dict:
        if ROLE_RANK.get(user["role"], 0) < ROLE_RANK[minimum]:
            raise HTTPException(status_code=403,
                                detail=f"Requires {minimum} role or higher")
        return user
    return _checker




# ---------- Asset inventory ----------

@app.get("/api/assets", response_model=list[AssetResponse])
def get_assets(db: Session = Depends(get_db)):
    return db.query(Asset).order_by(Asset.hostname).all()


@app.post("/api/assets", response_model=AssetResponse)
def create_asset(payload: AssetCreate, db: Session = Depends(get_db)):
    existing = db.query(Asset).filter(Asset.hostname == payload.hostname).first()
    if existing:
        raise HTTPException(status_code=409, detail="Hostname already exists")
    asset = Asset(**payload.model_dump())
    db.add(asset)
    db.commit()
    db.refresh(asset)
    return asset


@app.patch("/api/assets/{asset_id}", response_model=AssetResponse)
def update_asset(asset_id: int, payload: AssetUpdate, db: Session = Depends(get_db)):
    asset = db.query(Asset).filter(Asset.id == asset_id).first()
    if not asset:
        raise HTTPException(status_code=404, detail="Asset not found")
    for key, value in payload.model_dump(exclude_unset=True).items():
        setattr(asset, key, value)
    asset.last_seen = datetime.now(timezone.utc).replace(tzinfo=None)
    db.commit()
    db.refresh(asset)
    return asset


@app.delete("/api/assets/{asset_id}")
def delete_asset(asset_id: int, db: Session = Depends(get_db),
                 user: dict = Depends(require_role("lead"))):
    asset = db.query(Asset).filter(Asset.id == asset_id).first()
    if not asset:
        raise HTTPException(status_code=404, detail="Asset not found")
    _audit(db, actor=user["username"], role=user["role"],
           action="asset.delete", target=asset.hostname,
           detail=f"id={asset.id} ip={asset.ip_address}")
    db.delete(asset)
    db.commit()
    return {"message": f"Asset {asset_id} deleted"}


@app.get("/api/assets/stats")
def asset_stats(db: Session = Depends(get_db)):
    assets = db.query(Asset).all()
    by_criticality: dict[str, int] = {}
    by_role: dict[str, int] = {}
    by_status: dict[str, int] = {}
    for a in assets:
        by_criticality[a.criticality] = by_criticality.get(a.criticality, 0) + 1
        by_role[a.role] = by_role.get(a.role, 0) + 1
        by_status[a.status] = by_status.get(a.status, 0) + 1
    return {
        "total": len(assets),
        "by_criticality": by_criticality,
        "by_role": by_role,
        "by_status": by_status,
    }


@app.post("/api/assets/seed")
def seed_assets(db: Session = Depends(get_db)):
    """Populate a small demo inventory for the training environment."""
    demo = [
        ("aegis-dc-01", "10.10.1.10", "Windows Server 2022", "domain-controller", "CRITICAL", "IT Operations"),
        ("aegis-web-01", "10.10.2.20", "Ubuntu 24.04", "web-server", "HIGH", "Platform Team"),
        ("aegis-db-01", "10.10.2.30", "PostgreSQL 16 / Ubuntu", "database", "CRITICAL", "Data Team"),
        ("aegis-fw-01", "10.10.0.1", "pfSense 2.7", "firewall", "CRITICAL", "Network Ops"),
        ("aegis-ws-101", "10.10.3.101", "Windows 11", "workstation", "MEDIUM", "Finance"),
        ("aegis-ws-102", "10.10.3.102", "Windows 11", "workstation", "MEDIUM", "Finance"),
        ("aegis-ws-103", "10.10.3.103", "macOS 15", "workstation", "MEDIUM", "Design"),
        ("aegis-mail-01", "10.10.2.40", "Exchange Server 2019", "mail-server", "HIGH", "IT Operations"),
        ("aegis-vpn-01", "10.10.0.2", "OpenVPN / Debian", "vpn-gateway", "HIGH", "Network Ops"),
        ("aegis-bkp-01", "10.10.4.10", "TrueNAS", "backup", "HIGH", "IT Operations"),
    ]
    created = 0
    for hostname, ip, os_name, role, crit, owner in demo:
        if db.query(Asset).filter(Asset.hostname == hostname).first():
            continue
        db.add(Asset(hostname=hostname, ip_address=ip, os=os_name,
                     role=role, criticality=crit, owner=owner))
        created += 1
    db.commit()
    return {"message": f"{created} demo asset(s) created", "total": db.query(Asset).count()}


# ---------- Case management ----------

CASE_STATUSES = {"NEW", "TRIAGED", "INVESTIGATING", "CONTAINED", "CLOSED"}


def _next_case_number(db: Session) -> str:
    count = db.query(Case).count()
    return f"CASE-{count + 1:04d}"


@app.get("/api/cases", response_model=list[CaseResponse])
def get_cases(db: Session = Depends(get_db)):
    return db.query(Case).order_by(Case.created_at.desc()).all()


@app.post("/api/cases", response_model=CaseResponse)
def create_case(payload: CaseCreate, db: Session = Depends(get_db),
                user: dict = Depends(require_role("analyst"))):
    if payload.incident_id is not None:
        incident = db.query(Incident).filter(Incident.id == payload.incident_id).first()
        if not incident:
            raise HTTPException(status_code=404, detail="Linked incident not found")
    case = Case(
        case_number=_next_case_number(db),
        title=payload.title,
        summary=payload.summary,
        severity=payload.severity.upper(),
        priority=payload.priority.upper(),
        assignee=payload.assignee,
        incident_id=payload.incident_id,
    )
    db.add(case)
    db.commit()
    db.refresh(case)
    db.add(CaseEvidence(
        case_id=case.id, kind="created",
        content=f"Case opened from incident #{payload.incident_id}"
                if payload.incident_id else "Case opened manually.",
        author=payload.assignee or "Security Analyst",
    ))
    db.commit()
    _audit(db, actor=user["username"], role=user["role"],
           action="case.create", target=case.case_number,
           detail=f"severity={case.severity} priority={case.priority}")
    return case


@app.patch("/api/cases/{case_id}", response_model=CaseResponse)
def update_case(case_id: int, payload: CaseUpdate, db: Session = Depends(get_db),
                user: dict = Depends(require_role("analyst"))):
    case = db.query(Case).filter(Case.id == case_id).first()
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")
    changes = payload.model_dump(exclude_unset=True)
    if "status" in changes and changes["status"].upper() not in CASE_STATUSES:
        raise HTTPException(status_code=400, detail="Invalid case status")
    for key, value in changes.items():
        setattr(case, key, value.upper() if key in {"severity", "priority", "status"} and value else value)
    case.updated_at = datetime.now(timezone.utc).replace(tzinfo=None)
    db.commit()
    db.refresh(case)
    if "status" in changes:
        db.add(CaseEvidence(
            case_id=case.id, kind="status",
            content=f"Status changed to {case.status}.",
            author=changes.get("assignee", case.assignee),
        ))
        db.commit()
        _audit(db, actor=user["username"], role=user["role"],
               action="case.status", target=case.case_number,
               detail=f"new_status={case.status}")
    return case


@app.get("/api/cases/{case_id}/evidence", response_model=list[EvidenceResponse])
def get_case_evidence(case_id: int, db: Session = Depends(get_db)):
    case = db.query(Case).filter(Case.id == case_id).first()
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")
    return (
        db.query(CaseEvidence).filter(CaseEvidence.case_id == case_id)
        .order_by(CaseEvidence.created_at.asc()).all()
    )


@app.post("/api/cases/{case_id}/evidence", response_model=EvidenceResponse)
def add_case_evidence(case_id: int, payload: EvidenceCreate, db: Session = Depends(get_db),
                      user: dict = Depends(require_role("analyst"))):
    case = db.query(Case).filter(Case.id == case_id).first()
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")
    if not payload.content.strip():
        raise HTTPException(status_code=400, detail="Evidence content cannot be empty")
    ev = CaseEvidence(
        case_id=case_id, kind=payload.kind,
        content=payload.content.strip(), author=payload.author,
    )
    db.add(ev)
    case.updated_at = datetime.now(timezone.utc).replace(tzinfo=None)
    db.commit()
    db.refresh(ev)
    _audit(db, actor=user["username"], role=user["role"],
           action="case.evidence", target=case.case_number,
           detail=f"kind={ev.kind} len={len(ev.content)}")
    return ev


@app.get("/api/cases/stats")
def case_stats(db: Session = Depends(get_db)):
    cases = db.query(Case).all()
    by_status: dict[str, int] = {}
    by_priority: dict[str, int] = {}
    by_assignee: dict[str, int] = {}
    for c in cases:
        by_status[c.status] = by_status.get(c.status, 0) + 1
        by_priority[c.priority] = by_priority.get(c.priority, 0) + 1
        by_assignee[c.assignee] = by_assignee.get(c.assignee, 0) + 1
    return {
        "total": len(cases),
        "open": sum(v for k, v in by_status.items() if k != "CLOSED"),
        "by_status": by_status,
        "by_priority": by_priority,
        "by_assignee": by_assignee,
    }


@app.post("/api/auth/login")
def login(payload: LoginRequest, request: Request, db: Session = Depends(get_db)):
    user = DEFAULT_USERS.get(payload.username.lower())
    supplied = hashlib.sha256(payload.password.encode()).hexdigest()
    if not user or supplied != user["password_sha256"]:
        _audit(db, actor=payload.username or "unknown", role="anonymous",
               action="auth.login.failed",
               detail=f"client={request.client.host if request.client else 'unknown'}")
        raise HTTPException(status_code=401, detail="Invalid credentials")
    token = secrets.token_urlsafe(32)
    session = UserSession(
        token=token, username=payload.username.lower(), role=user["role"],
        display=user["display"],
        expires_at=_utcnow_naive() + timedelta(hours=SESSION_TTL_HOURS),
    )
    db.add(session)
    db.commit()
    _audit(db, actor=payload.username.lower(), role=user["role"],
           action="auth.login", detail=f"ttl={SESSION_TTL_HOURS}h")
    return {"token": token, "role": user["role"], "display": user["display"]}


@app.post("/api/auth/logout")
def logout(user: dict = Depends(current_user), db: Session = Depends(get_db)):
    session = db.query(UserSession).filter(UserSession.token == user["token"]).first()
    if session:
        db.delete(session)
        db.commit()
    _audit(db, actor=user["username"], role=user["role"], action="auth.logout")
    return {"message": "Logged out"}


@app.get("/api/auth/me")
def me(user: dict = Depends(current_user)):
    return {k: v for k, v in user.items() if k != "token"}


@app.get("/api/auth/sessions")
def list_sessions(user: dict = Depends(require_role("lead")),
                  db: Session = Depends(get_db)):
    rows = db.query(UserSession).order_by(UserSession.created_at.desc()).all()
    return [
        {"username": r.username, "role": r.role, "created_at": r.created_at.isoformat(),
         "expires_at": r.expires_at.isoformat() if r.expires_at else None}
        for r in rows
    ]


@app.get("/api/audit")
def list_audit(limit: int = 100, action: str = "",
               user: dict = Depends(require_role("analyst")),
               db: Session = Depends(get_db)):
    q = db.query(AuditEntry)
    if action:
        q = q.filter(AuditEntry.action.contains(action))
    rows = q.order_by(AuditEntry.id.desc()).limit(min(limit, 500)).all()
    return [
        {"id": r.id, "timestamp": r.timestamp.isoformat() if r.timestamp else None,
         "actor": r.actor, "role": r.role, "action": r.action,
         "target": r.target, "detail": r.detail,
         "prev_hash": r.prev_hash, "hash": r.hash}
        for r in rows
    ]


@app.get("/api/audit/verify")
def verify_audit(db: Session = Depends(get_db)):
    """Recompute the hash chain end-to-end. Returns the first broken row, if any."""
    rows = db.query(AuditEntry).order_by(AuditEntry.id.asc()).all()
    prev = "GENESIS"
    for row in rows:
        payload = f"{prev}|{row.timestamp.isoformat() if row.timestamp else ''}|" \
                  f"{row.actor}|{row.role}|{row.action}|{row.target}|{row.detail}"
        expected = hashlib.sha256(payload.encode()).hexdigest()
        if expected != row.hash:
            return {"valid": False, "broken_at": row.id,
                    "expected": expected, "stored": row.hash}
        if row.prev_hash != prev:
            return {"valid": False, "broken_at": row.id,
                    "reason": "prev_hash mismatch"}
        prev = row.hash
    return {"valid": True, "rows": len(rows), "head": prev}


# ---------- Threat intelligence: IOC feeds ----------

VALID_INDICATOR_KINDS = {"ip", "domain", "hash", "url"}


@app.get("/api/indicators", response_model=list[IndicatorResponse])
def list_indicators(db: Session = Depends(get_db)):
    return db.query(Indicator).order_by(Indicator.created_at.desc()).all()


@app.post("/api/indicators", response_model=IndicatorResponse)
def create_indicator(payload: IndicatorCreate, db: Session = Depends(get_db),
                     user: dict = Depends(require_role("analyst"))):
    kind = payload.kind.lower()
    if kind not in VALID_INDICATOR_KINDS:
        raise HTTPException(status_code=400, detail=f"kind must be one of {sorted(VALID_INDICATOR_KINDS)}")
    value = payload.value.strip()
    if not value:
        raise HTTPException(status_code=400, detail="value cannot be empty")
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    ind = Indicator(
        kind=kind, value=value, source=payload.source or "manual",
        confidence=payload.confidence.upper(),
        ttl_hours=payload.ttl_hours, note=payload.note,
        expires_at=now + timedelta(hours=payload.ttl_hours) if payload.ttl_hours else None,
    )
    db.add(ind)
    db.commit()
    db.refresh(ind)
    _audit(db, actor=user["username"], role=user["role"],
           action="ioc.create", target=f"{kind}:{value}",
           detail=f"confidence={ind.confidence} ttl={ind.ttl_hours}h")
    return ind


@app.delete("/api/indicators/{indicator_id}")
def delete_indicator(indicator_id: int, db: Session = Depends(get_db),
                     user: dict = Depends(require_role("lead"))):
    ind = db.query(Indicator).filter(Indicator.id == indicator_id).first()
    if not ind:
        raise HTTPException(status_code=404, detail="Indicator not found")
    _audit(db, actor=user["username"], role=user["role"],
           action="ioc.delete", target=f"{ind.kind}:{ind.value}")
    db.delete(ind)
    db.commit()
    return {"message": "Indicator deleted"}


@app.post("/api/indicators/seed")
def seed_indicators(db: Session = Depends(get_db)):
    """Populate known-bad IPs, one domain, one hash for the demo."""
    demo = [
        ("ip", "198.51.100.10", "abuse.ch", "HIGH", 720, "Brute-force botnet C2"),
        ("ip", "198.51.100.20", "abuse.ch", "HIGH", 720, "Priv-esc exploit staging"),
        ("ip", "198.51.100.30", "alienvault", "HIGH", 720, "Malware distribution"),
        ("ip", "198.51.100.40", "alienvault", "MEDIUM", 720, "Unauthorised access attempts"),
        ("ip", "203.0.113.55", "analyst", "MEDIUM", 168, "Suspicious scanning"),
        ("domain", "malware-c2.example", "manual", "HIGH", 720, "Known C2 domain"),
        ("hash", "44d88612fea8a8f36de82e1278abb02f", "virustotal", "HIGH", 720, "EICAR test hash"),
    ]
    created = 0
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    for kind, value, source, conf, ttl, note in demo:
        if db.query(Indicator).filter(Indicator.kind == kind, Indicator.value == value).first():
            continue
        db.add(Indicator(kind=kind, value=value, source=source, confidence=conf,
                         ttl_hours=ttl, note=note,
                         expires_at=now + timedelta(hours=ttl)))
        created += 1
    db.commit()
    return {"message": f"{created} indicator(s) created", "total": db.query(Indicator).count()}


@app.get("/api/indicators/match/{event_id}")
def match_event(event_id: int, db: Session = Depends(get_db)):
    event = db.query(Event).filter(Event.id == event_id).first()
    if not event:
        raise HTTPException(status_code=404, detail="Event not found")
    hits = []
    for ind in _active_indicators(db):
        if ind.kind == "ip" and ind.value == event.source_ip:
            hits.append({"id": ind.id, "kind": ind.kind, "value": ind.value,
                         "source": ind.source, "confidence": ind.confidence, "note": ind.note})
    return {"event_id": event_id, "source_ip": event.source_ip, "hits": hits}


@app.get("/api/indicators/stats")
def indicator_stats(db: Session = Depends(get_db)):
    all_ind = db.query(Indicator).all()
    active = _active_indicators(db)
    by_kind: dict[str, int] = {}
    by_confidence: dict[str, int] = {}
    for i in all_ind:
        by_kind[i.kind] = by_kind.get(i.kind, 0) + 1
        by_confidence[i.confidence] = by_confidence.get(i.confidence, 0) + 1

    # Match rate: of events in the last 7 days, how many hit an active IP indicator?
    cutoff = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(hours=168)
    bad_ips = {i.value for i in active if i.kind == "ip"}
    events = db.query(Event).filter(Event.created_at >= cutoff).all()
    matched = [e for e in events if e.source_ip in bad_ips]
    by_bad_ip: dict[str, int] = {}
    for e in matched:
        by_bad_ip[e.source_ip] = by_bad_ip.get(e.source_ip, 0) + 1
    return {
        "total_indicators": len(all_ind),
        "active_indicators": len(active),
        "by_kind": by_kind,
        "by_confidence": by_confidence,
        "events_window": len(events),
        "events_matched": len(matched),
        "match_rate_pct": round(len(matched) / len(events) * 100, 1) if events else 0.0,
        "top_bad_ips": sorted(
            [{"ip": ip, "count": c} for ip, c in by_bad_ip.items()],
            key=lambda r: r["count"], reverse=True,
        )[:5],
    }
