"""Collaborative URL triage endpoints accessible to both employee and admin roles."""

from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Depends, Request, status
from sqlalchemy.orm import Session

from app.auth import require_authenticated
from app.database import get_db
from app.models import AuditLog, SecurityEvent, User
from app.schemas import URLCheckRequest, URLSubmissionOut, URLTriageResponse
from app.services.detection_engine import evaluate_events
from app.services.normalizer import normalize_event
from app.services.url_triage import analyze_url

router = APIRouter(prefix="/api/triage", tags=["Employee URL Triage"])


def _safe_json_dict(text: str | None) -> dict[str, Any]:
    if not text:
        return {}
    try:
        parsed = json.loads(text)
        return parsed if isinstance(parsed, dict) else {}
    except json.JSONDecodeError:
        return {}


@router.post(
    "/check-url",
    response_model=URLTriageResponse,
    status_code=status.HTTP_201_CREATED,
)
def check_and_submit_url(
    payload: URLCheckRequest,
    request: Request,
    current_user: User = Depends(require_authenticated),
    db: Session = Depends(get_db),
) -> URLTriageResponse:
    """Analyze a suspicious URL locally, ingest it as a SIEM event, and run detection."""
    analysis = analyze_url(payload.url)
    client_ip = request.client.host if request.client and request.client.host else "127.0.0.1"

    raw_event = {
        "source": "web_scanner",
        "event_type": "suspicious_url_report",
        "url": analysis.normalized_url,
        "risk_score": analysis.risk_score,
        "verdict": analysis.verdict,
        "triggered_rules": analysis.triggered_rules,
        "comment": payload.comment,
        "reported_by": current_user.username,
        "reporter_ip": client_ip,
        "tags": list(analysis.triggered_rules),
    }
    event = normalize_event(raw_event)
    db.add(event)
    db.flush()

    detection_result = evaluate_events(db, [event])

    db.add(
        AuditLog(
            actor_username=current_user.username,
            action="URL_TRIAGE_SUBMITTED",
            target_type="security_event",
            target_id=str(event.id),
            details=(
                f"Submitted URL '{analysis.normalized_url}' "
                f"(risk_score={analysis.risk_score}, verdict={analysis.verdict})"
            ),
        )
    )
    db.commit()
    db.refresh(event)

    return URLTriageResponse(
        event_id=event.id,
        url=analysis.normalized_url,
        risk_score=analysis.risk_score,
        verdict=analysis.verdict,
        triggered_rules=analysis.triggered_rules,
        advice=analysis.advice,
        alerts_triggered=detection_result.total_alerts_triggered,
        incidents_affected=len(detection_result.unique_incident_ids),
        timestamp=event.timestamp,
    )


@router.get("/my-submissions", response_model=list[URLSubmissionOut])
def get_my_submissions(
    current_user: User = Depends(require_authenticated),
    db: Session = Depends(get_db),
) -> list[URLSubmissionOut]:
    """Return all suspicious URL checks submitted by the authenticated user."""
    rows = (
        db.query(SecurityEvent)
        .filter(
            SecurityEvent.source == "web_analyzer",
            SecurityEvent.event_type == "suspicious_url_report",
            SecurityEvent.username_actor == current_user.username,
        )
        .order_by(SecurityEvent.timestamp.desc(), SecurityEvent.id.desc())
        .all()
    )

    submissions: list[URLSubmissionOut] = []
    for row in rows:
        raw = _safe_json_dict(row.raw_payload)
        submissions.append(
            URLSubmissionOut(
                id=row.id,
                timestamp=row.timestamp,
                url=row.target_resource or str(raw.get("url", "")),
                risk_score=int(raw.get("risk_score", 0)),
                verdict=str(raw.get("verdict", "UNKNOWN")),
                triggered_rules=[str(r) for r in raw.get("triggered_rules", [])],
                comment=raw.get("comment"),
                severity=row.severity,
                summary=row.summary,
            )
        )
    return submissions
