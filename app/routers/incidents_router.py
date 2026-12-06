"""Admin-only Alerts, Incident Management, Investigation Notes, and Report Export."""

from __future__ import annotations

import json
import math
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy.orm import Session

from app.auth import require_admin
from app.database import get_db, utcnow
from app.models import Alert, AuditLog, Incident, IncidentNote, SecurityEvent, User
from app.schemas import (
    AlertOut,
    AlertUpdate,
    IncidentDetailOut,
    IncidentNoteCreate,
    IncidentNoteOut,
    IncidentSummaryOut,
    IncidentUpdate,
    PaginatedAlertsResponse,
    PaginatedIncidentsResponse,
    SecurityEventOut,
)

router = APIRouter(prefix="/api", tags=["Alerts & Incidents"])


def _alert_to_out(alert: Alert) -> AlertOut:
    data = AlertOut.model_validate(alert)
    if alert.rule is not None:
        data.rule_name = alert.rule.name
    return data


def _note_to_out(note: IncidentNote) -> IncidentNoteOut:
    data = IncidentNoteOut.model_validate(note)
    if note.author is not None:
        data.author_username = note.author.username
    return data


def _incident_to_summary(incident: Incident) -> IncidentSummaryOut:
    data = IncidentSummaryOut.model_validate(incident)
    data.alert_count = len(incident.alerts)
    if incident.assignee is not None:
        data.assignee_username = incident.assignee.username
    return data


def _collect_incident_events(db: Session, incident: Incident) -> list[SecurityEvent]:
    event_ids: set[int] = set()
    for alert in incident.alerts:
        try:
            ids = json.loads(alert.event_ids or "[]")
            event_ids.update(int(i) for i in ids)
        except (ValueError, json.JSONDecodeError):
            continue

    if not event_ids:
        return []

    return (
        db.query(SecurityEvent)
        .filter(SecurityEvent.id.in_(sorted(event_ids)))
        .order_by(SecurityEvent.timestamp.asc(), SecurityEvent.id.asc())
        .all()
    )


def _build_incident_detail(db: Session, incident: Incident) -> IncidentDetailOut:
    summary = _incident_to_summary(incident)
    alerts = sorted(
        incident.alerts,
        key=lambda a: (a.triggered_at, a.id),
        reverse=True,
    )
    events = _collect_incident_events(db, incident)
    notes = sorted(incident.notes, key=lambda n: (n.created_at, n.id))

    return IncidentDetailOut(
        **summary.model_dump(),
        alerts=[_alert_to_out(a) for a in alerts],
        events=[SecurityEventOut.model_validate(e) for e in events],
        notes=[_note_to_out(n) for n in notes],
    )


@router.get("/alerts", response_model=PaginatedAlertsResponse)
def list_alerts(
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=200),
    severity: Optional[str] = Query(default=None),
    alert_status: Optional[str] = Query(default=None, alias="status"),
    source_ip: Optional[str] = Query(default=None),
    mitre_technique: Optional[str] = Query(default=None),
    _current_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> PaginatedAlertsResponse:
    """List triggered alerts with filtering by severity, status, IP, or MITRE technique."""
    query = db.query(Alert)

    if severity:
        sevs = [s.strip().upper() for s in severity.split(",") if s.strip()]
        query = query.filter(Alert.severity.in_(sevs))
    if alert_status:
        statuses = [s.strip().upper() for s in alert_status.split(",") if s.strip()]
        query = query.filter(Alert.status.in_(statuses))
    if source_ip:
        query = query.filter(Alert.source_ip == source_ip.strip())
    if mitre_technique:
        query = query.filter(Alert.mitre_technique == mitre_technique.strip().upper())

    total = query.count()
    rows = (
        query.order_by(Alert.triggered_at.desc(), Alert.id.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )
    total_pages = math.ceil(total / page_size) if total > 0 else 0

    return PaginatedAlertsResponse(
        items=[_alert_to_out(row) for row in rows],
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages,
    )


@router.patch("/alerts/{alert_id}", response_model=AlertOut)
def update_alert_status(
    alert_id: int,
    payload: AlertUpdate,
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> AlertOut:
    """Update an alert status (e.g., DISMISSED or NEW)."""
    alert = db.query(Alert).filter(Alert.id == alert_id).first()
    if alert is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Alert {alert_id} not found",
        )

    old_status = alert.status
    alert.status = payload.status
    db.add(
        AuditLog(
            actor_username=current_user.username,
            action="ALERT_STATUS_UPDATED",
            target_type="alert",
            target_id=str(alert.id),
            details=f"Alert #{alert.id} status changed {old_status} -> {payload.status}",
        )
    )
    db.commit()
    db.refresh(alert)
    return _alert_to_out(alert)


@router.get("/incidents", response_model=PaginatedIncidentsResponse)
def list_incidents(
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=200),
    incident_status: Optional[str] = Query(default=None, alias="status"),
    severity: Optional[str] = Query(default=None),
    source_ip: Optional[str] = Query(default=None),
    assigned_to: Optional[int] = Query(default=None),
    _current_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> PaginatedIncidentsResponse:
    """List correlated security incidents with status, severity, and IP filters."""
    query = db.query(Incident)

    if incident_status:
        statuses = [s.strip().upper() for s in incident_status.split(",") if s.strip()]
        query = query.filter(Incident.status.in_(statuses))
    if severity:
        sevs = [s.strip().upper() for s in severity.split(",") if s.strip()]
        query = query.filter(Incident.severity.in_(sevs))
    if source_ip and source_ip.strip():
        query = query.filter(Incident.source_ip.ilike(f"%{source_ip.strip()}%"))
    if assigned_to is not None:
        query = query.filter(Incident.assigned_to == assigned_to)

    total = query.count()
    rows = (
        query.order_by(Incident.updated_at.desc(), Incident.id.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )
    total_pages = math.ceil(total / page_size) if total > 0 else 0

    return PaginatedIncidentsResponse(
        items=[_incident_to_summary(row) for row in rows],
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages,
    )


@router.get("/incidents/{incident_id}", response_model=IncidentDetailOut)
def get_incident_detail(
    incident_id: int,
    _current_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> IncidentDetailOut:
    """Return full incident dossier with linked alerts, event timeline, and notes."""
    incident = db.query(Incident).filter(Incident.id == incident_id).first()
    if incident is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident {incident_id} not found",
        )
    return _build_incident_detail(db, incident)


@router.patch("/incidents/{incident_id}", response_model=IncidentDetailOut)
def update_incident(
    incident_id: int,
    payload: IncidentUpdate,
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> IncidentDetailOut:
    """Update incident status, severity, or assigned analyst and record AuditLog."""
    incident = db.query(Incident).filter(Incident.id == incident_id).first()
    if incident is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident {incident_id} not found",
        )

    changes: list[str] = []
    if payload.status is not None and payload.status != incident.status:
        changes.append(f"status: {incident.status} -> {payload.status}")
        incident.status = payload.status

    if payload.severity is not None and payload.severity != incident.severity:
        changes.append(f"severity: {incident.severity} -> {payload.severity}")
        incident.severity = payload.severity

    if "assigned_to" in payload.model_fields_set:
        if payload.assigned_to is not None:
            analyst = db.query(User).filter(User.id == payload.assigned_to).first()
            if analyst is None:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail=f"Assigned user {payload.assigned_to} not found",
                )
            changes.append(f"assigned_to: {analyst.username}")
        else:
            changes.append("assigned_to: unassigned")
        incident.assigned_to = payload.assigned_to

    if payload.title is not None:
        incident.title = payload.title
        changes.append("title")
    if payload.description is not None:
        incident.description = payload.description
        changes.append("description")

    incident.updated_at = utcnow()
    db.add(
        AuditLog(
            actor_username=current_user.username,
            action="INCIDENT_UPDATED",
            target_type="incident",
            target_id=str(incident.id),
            details=(
                f"Updated incident #{incident.id}: "
                + (", ".join(changes) if changes else "no changes")
            ),
        )
    )
    db.commit()
    db.refresh(incident)
    return _build_incident_detail(db, incident)


@router.post(
    "/incidents/{incident_id}/notes",
    response_model=IncidentNoteOut,
    status_code=status.HTTP_201_CREATED,
)
def add_incident_note(
    incident_id: int,
    payload: IncidentNoteCreate,
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> IncidentNoteOut:
    """Append an analyst investigation note to an incident and record AuditLog."""
    incident = db.query(Incident).filter(Incident.id == incident_id).first()
    if incident is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident {incident_id} not found",
        )

    note = IncidentNote(
        incident_id=incident.id,
        author_id=current_user.id,
        content=payload.content.strip(),
    )
    incident.updated_at = utcnow()
    db.add(note)
    db.flush()

    db.add(
        AuditLog(
            actor_username=current_user.username,
            action="INCIDENT_NOTE_ADDED",
            target_type="incident",
            target_id=str(incident.id),
            details=f"Added investigation note #{note.id} to incident #{incident.id}",
        )
    )
    db.commit()
    db.refresh(note)
    return _note_to_out(note)


@router.get("/incidents/{incident_id}/report")
def export_incident_report(
    incident_id: int,
    report_format: str = Query("markdown", alias="format", pattern="^(markdown|json)$"),
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> Response:
    """Export a downloadable Markdown or JSON incident investigation report."""
    incident = db.query(Incident).filter(Incident.id == incident_id).first()
    if incident is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident {incident_id} not found",
        )

    detail = _build_incident_detail(db, incident)

    db.add(
        AuditLog(
            actor_username=current_user.username,
            action="INCIDENT_REPORT_EXPORTED",
            target_type="incident",
            target_id=str(incident.id),
            details=f"Exported {report_format} report for incident #{incident.id}",
        )
    )
    db.commit()

    if report_format == "json":
        return Response(
            content=detail.model_dump_json(indent=2),
            media_type="application/json",
            headers={
                "Content-Disposition": f'attachment; filename="incident-{incident_id}-report.json"'
            },
        )

    lines = [
        f"# Incident Report #{detail.id}: {detail.title}",
        "",
        "## Overview",
        f"- **Severity:** {detail.severity}",
        f"- **Status:** {detail.status}",
        f"- **Source IP:** {detail.source_ip or 'N/A'}",
        f"- **Assigned Analyst:** {detail.assignee_username or 'Unassigned'}",
        f"- **MITRE ATT&CK Techniques:** {', '.join(detail.mitre_techniques) or 'None'}",
        f"- **Created (UTC):** {detail.created_at.isoformat()}",
        f"- **Updated (UTC):** {detail.updated_at.isoformat()}",
        "",
        "## Description",
        detail.description,
        "",
        f"## Linked Alerts ({len(detail.alerts)})",
    ]
    for alert in detail.alerts:
        lines.append(
            f"- **Alert #{alert.id}** [{alert.severity}] `{alert.mitre_technique}` ({alert.mitre_tactic}) — "
            f"{alert.title} | Triggered: {alert.triggered_at.isoformat()} | Events: {alert.event_ids}"
        )

    lines.extend(["", f"## Chronological Event Timeline ({len(detail.events)})"])
    for ev in detail.events:
        lines.append(
            f"- `{ev.timestamp.isoformat()}` | **{ev.severity}** | `{ev.source}` / `{ev.event_type}` | "
            f"IP=`{ev.source_ip or 'N/A'}` Actor=`{ev.username_actor or 'N/A'}` — {ev.summary}"
        )

    lines.extend(["", f"## Investigation Notes ({len(detail.notes)})"])
    if not detail.notes:
        lines.append("- No investigation notes recorded.")
    else:
        for note in detail.notes:
            lines.append(
                f"- `{note.created_at.isoformat()}` **{note.author_username or 'analyst'}**: {note.content}"
            )

    markdown_body = "\n".join(lines) + "\n"
    return Response(
        content=markdown_body,
        media_type="text/markdown; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="incident-{incident_id}-report.md"'
        },
    )
