"""Event ingestion, file upload, and filtered event query endpoints."""

from __future__ import annotations

import csv
import io
import json
import math
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from fastapi import APIRouter, Body, Depends, File, HTTPException, Query, UploadFile, status
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.auth import require_authenticated
from app.database import get_db
from app.models import AuditLog, SecurityEvent, User
from app.schemas import (
    IngestEventsResponse,
    PaginatedEventsResponse,
    SecurityEventOut,
    UploadEventsResponse,
)
from app.services.detection_engine import evaluate_events
from app.services.normalizer import (
    EVENT_TYPE_ALIASES,
    SOURCE_ALIASES,
    normalize_events,
)

router = APIRouter(prefix="/api/events", tags=["Events"])

MAX_UPLOAD_BYTES = 10 * 1024 * 1024  # 10 MB limit for uploaded telemetry files


def _extract_raw_event_list(payload: Any) -> list[dict[str, Any]]:
    """Accept a single event object, a list of objects, or {'events': [...]}."""
    if isinstance(payload, list):
        if not payload:
            raise ValueError("Event list cannot be empty")
        if not all(isinstance(item, dict) for item in payload):
            raise ValueError("All elements in the event list must be JSON objects")
        return payload

    if isinstance(payload, dict):
        if set(payload.keys()) == {"events"} and isinstance(payload["events"], list):
            events_list = payload["events"]
            if not events_list:
                raise ValueError("Event list cannot be empty")
            if not all(isinstance(item, dict) for item in events_list):
                raise ValueError("All elements in 'events' must be JSON objects")
            return events_list
        return [payload]

    raise ValueError("Payload must be a JSON object or list of JSON objects")


def _parse_json_upload(text: str) -> list[dict[str, Any]]:
    try:
        parsed = json.loads(text)
        return _extract_raw_event_list(parsed)
    except json.JSONDecodeError:
        # Fall back to NDJSON (one JSON object per line)
        lines = [line.strip() for line in text.splitlines() if line.strip()]
        if not lines:
            raise ValueError("Uploaded JSON file is empty")
        records: list[dict[str, Any]] = []
        for idx, line in enumerate(lines, start=1):
            try:
                obj = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"Invalid JSON at line {idx}: {exc.msg}") from exc
            if not isinstance(obj, dict):
                raise ValueError(f"Line {idx} must be a JSON object")
            records.append(obj)
        return records


def _parse_csv_upload(text: str) -> list[dict[str, Any]]:
    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames:
        raise ValueError("CSV file is missing a header row")

    records: list[dict[str, Any]] = []
    for row in reader:
        cleaned = {
            k.strip(): v.strip() if isinstance(v, str) else v
            for k, v in row.items()
            if k is not None and v is not None and str(v).strip() != ""
        }
        if cleaned:
            records.append(cleaned)

    if not records:
        raise ValueError("CSV file contains no event rows")
    return records


def _ensure_utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


@router.post(
    "/ingest",
    response_model=IngestEventsResponse,
    status_code=status.HTTP_201_CREATED,
)
def ingest_events(
    payload: dict[str, Any] | list[dict[str, Any]] = Body(...),
    current_user: User = Depends(require_authenticated),
    db: Session = Depends(get_db),
) -> IngestEventsResponse:
    """Ingest a single raw telemetry event or batch list, normalize, and persist."""
    try:
        raw_events = _extract_raw_event_list(payload)
        normalized = normalize_events(raw_events)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    db.add_all(normalized)
    db.flush()

    detection_result = evaluate_events(db, normalized)

    db.add(
        AuditLog(
            actor_username=current_user.username,
            action="EVENTS_INGESTED",
            target_type="security_event",
            target_id=f"{normalized[0].id}..{normalized[-1].id}"
            if len(normalized) > 1
            else str(normalized[0].id),
            details=f"Ingested and normalized {len(normalized)} security event(s)",
        )
    )
    db.commit()

    for ev in normalized:
        db.refresh(ev)

    return IngestEventsResponse(
        ingested_count=len(normalized),
        alerts_triggered=detection_result.total_alerts_triggered,
        incidents_affected=len(detection_result.unique_incident_ids),
        events=[SecurityEventOut.model_validate(ev) for ev in normalized],
    )


@router.post(
    "/upload",
    response_model=UploadEventsResponse,
    status_code=status.HTTP_201_CREATED,
)
async def upload_events_file(
    file: UploadFile = File(...),
    default_source: Optional[str] = Query(
        default=None,
        description="Fallback source if rows in uploaded file omit 'source'",
    ),
    current_user: User = Depends(require_authenticated),
    db: Session = Depends(get_db),
) -> UploadEventsResponse:
    """Upload a .json or .csv dummy log file, normalize all records, and store them."""
    filename = file.filename or "upload"
    suffix = Path(filename).suffix.lower()
    if suffix not in {".json", ".csv"}:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Unsupported file type. Only .json and .csv files are accepted.",
        )

    raw_bytes = await file.read(MAX_UPLOAD_BYTES + 1)
    if len(raw_bytes) > MAX_UPLOAD_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail="Uploaded file exceeds 10 MB limit.",
        )
    if not raw_bytes.strip():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded file is empty.",
        )

    try:
        text = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="File must be UTF-8 encoded.",
        ) from exc

    try:
        raw_events = (
            _parse_json_upload(text) if suffix == ".json" else _parse_csv_upload(text)
        )
        normalized = normalize_events(raw_events, default_source=default_source)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    db.add_all(normalized)
    db.flush()

    detection_result = evaluate_events(db, normalized)

    db.add(
        AuditLog(
            actor_username=current_user.username,
            action="EVENTS_UPLOADED",
            target_type="file",
            target_id=filename,
            details=f"Uploaded {suffix.lstrip('.')} file '{filename}' with {len(normalized)} event(s)",
        )
    )
    db.commit()

    for ev in normalized:
        db.refresh(ev)

    return UploadEventsResponse(
        filename=filename,
        format=suffix.lstrip("."),
        ingested_count=len(normalized),
        alerts_triggered=detection_result.total_alerts_triggered,
        incidents_affected=len(detection_result.unique_incident_ids),
        events=[SecurityEventOut.model_validate(ev) for ev in normalized],
    )


@router.get("", response_model=PaginatedEventsResponse)
def list_events(
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=200),
    source: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    event_type: Optional[str] = Query(default=None),
    source_ip: Optional[str] = Query(default=None),
    search: Optional[str] = Query(default=None),
    date_from: Optional[datetime] = Query(default=None),
    date_to: Optional[datetime] = Query(default=None),
    _current_user: User = Depends(require_authenticated),
    db: Session = Depends(get_db),
) -> PaginatedEventsResponse:
    """Query normalized security events with pagination and multi-field filters."""
    query = db.query(SecurityEvent)

    if source:
        src_key = source.strip().lower().replace("-", "_").replace(" ", "_")
        canonical_source = SOURCE_ALIASES.get(src_key, src_key)
        query = query.filter(SecurityEvent.source == canonical_source)

    if severity:
        severities = [s.strip().upper() for s in severity.split(",") if s.strip()]
        if len(severities) == 1:
            query = query.filter(SecurityEvent.severity == severities[0])
        elif severities:
            query = query.filter(SecurityEvent.severity.in_(severities))

    if event_type:
        ev_key = event_type.strip().lower().replace("-", "_").replace(" ", "_")
        canonical_event_type = EVENT_TYPE_ALIASES.get(ev_key, ev_key)
        query = query.filter(SecurityEvent.event_type == canonical_event_type)

    if source_ip and source_ip.strip():
        query = query.filter(SecurityEvent.source_ip.ilike(f"%{source_ip.strip()}%"))

    if search and search.strip():
        pattern = f"%{search.strip()}%"
        query = query.filter(
            or_(
                SecurityEvent.summary.ilike(pattern),
                SecurityEvent.target_resource.ilike(pattern),
                SecurityEvent.username_actor.ilike(pattern),
                SecurityEvent.source_ip.ilike(pattern),
                SecurityEvent.event_type.ilike(pattern),
                SecurityEvent.raw_payload.ilike(pattern),
                SecurityEvent.normalized_tags.ilike(pattern),
            )
        )

    if date_from is not None:
        query = query.filter(SecurityEvent.timestamp >= _ensure_utc(date_from))

    if date_to is not None:
        query = query.filter(SecurityEvent.timestamp <= _ensure_utc(date_to))

    total = query.count()
    items = (
        query.order_by(SecurityEvent.timestamp.desc(), SecurityEvent.id.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )
    total_pages = math.ceil(total / page_size) if total > 0 else 0

    return PaginatedEventsResponse(
        items=[SecurityEventOut.model_validate(item) for item in items],
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages,
    )
