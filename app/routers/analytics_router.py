"""Admin-only SOC analytics, ML anomaly detection, and audit trail endpoints."""

from __future__ import annotations

import math
from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.auth import require_admin
from app.database import get_db
from app.models import Alert, AuditLog, DetectionRule, Incident, SecurityEvent, User
from app.schemas import (
    AnalyticsOverviewOut,
    AnomalyDetectionResponse,
    AuditLogOut,
    PaginatedAuditLogsResponse,
    TimeSeriesPoint,
    TopAttackerIP,
)
from app.services.anomaly_detector import detect_anomalies

router = APIRouter(prefix="/api", tags=["Analytics & Audit"])


@router.get("/analytics/overview", response_model=AnalyticsOverviewOut)
def get_analytics_overview(
    hours: int = Query(24, ge=1, le=168),
    _current_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> AnalyticsOverviewOut:
    """Return SOC KPI metrics, top attacker IPs, MITRE tactics, and event time-series."""
    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(hours=hours)

    all_events = db.query(SecurityEvent).all()
    recent_events = [ev for ev in all_events if ev.timestamp >= cutoff]

    all_alerts = db.query(Alert).filter(Alert.status != "DISMISSED").all()
    all_incidents = db.query(Incident).all()
    all_rules = db.query(DetectionRule).all()

    severity_dist = {sev: 0 for sev in ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL")}
    source_counts = {
        src: 0 for src in ("auth_system", "file_monitor", "web_analyzer", "firewall")
    }
    ip_total: Counter[str] = Counter()
    ip_high: Counter[str] = Counter()

    for ev in all_events:
        severity_dist[ev.severity] = severity_dist.get(ev.severity, 0) + 1
        source_counts[ev.source] = source_counts.get(ev.source, 0) + 1
        if ev.source_ip:
            ip_total[ev.source_ip] += 1
            if ev.severity in {"HIGH", "CRITICAL"}:
                ip_high[ev.source_ip] += 1

    top_attackers = [
        TopAttackerIP(
            source_ip=ip,
            event_count=count,
            high_severity_count=ip_high.get(ip, 0),
        )
        for ip, count in ip_total.most_common(8)
    ]

    mitre_tactic_counts: dict[str, int] = dict(
        Counter(alert.mitre_tactic for alert in all_alerts)
    )
    incidents_by_status: dict[str, int] = dict(
        Counter(inc.status for inc in all_incidents)
    )

    active_incidents = sum(
        1 for inc in all_incidents if inc.status in {"OPEN", "INVESTIGATING", "CONTAINED"}
    )
    open_incidents = sum(
        1 for inc in all_incidents if inc.status in {"OPEN", "INVESTIGATING"}
    )
    critical_alerts = sum(1 for alert in all_alerts if alert.severity == "CRITICAL")
    high_alerts = sum(1 for alert in all_alerts if alert.severity == "HIGH")
    active_rules = sum(1 for rule in all_rules if rule.is_active)

    # Hourly buckets across the requested lookback window
    hourly_buckets: dict[datetime, dict[str, int]] = {}
    start_hour = cutoff.replace(minute=0, second=0, microsecond=0)
    end_hour = now.replace(minute=0, second=0, microsecond=0)
    cursor = start_hour
    while cursor <= end_hour:
        hourly_buckets[cursor] = {"count": 0, "high_severity_count": 0}
        cursor += timedelta(hours=1)

    for ev in recent_events:
        ev_hour = ev.timestamp.replace(minute=0, second=0, microsecond=0)
        if ev_hour in hourly_buckets:
            hourly_buckets[ev_hour]["count"] += 1
            if ev.severity in {"HIGH", "CRITICAL"}:
                hourly_buckets[ev_hour]["high_severity_count"] += 1

    events_over_time = [
        TimeSeriesPoint(
            timestamp=ts,
            count=vals["count"],
            high_severity_count=vals["high_severity_count"],
        )
        for ts, vals in sorted(hourly_buckets.items(), key=lambda item: item[0])
    ]

    return AnalyticsOverviewOut(
        events_24h=len(recent_events),
        total_events=len(all_events),
        active_incidents=active_incidents,
        open_incidents=open_incidents,
        critical_alerts=critical_alerts,
        high_alerts=high_alerts,
        critical_high_alerts=critical_alerts + high_alerts,
        total_alerts=len(all_alerts),
        active_rules=active_rules,
        total_rules=len(all_rules),
        top_attacker_ips=top_attackers,
        severity_distribution=severity_dist,
        events_by_source=source_counts,
        mitre_tactic_counts=mitre_tactic_counts,
        incidents_by_status=incidents_by_status,
        events_over_time=events_over_time,
    )


@router.get("/analytics/anomalies", response_model=AnomalyDetectionResponse)
def get_anomaly_series(
    bucket_minutes: int = Query(5, ge=1, le=60),
    hours: int = Query(24, ge=1, le=168),
    contamination: float = Query(0.1, gt=0.0, lt=0.5),
    _current_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> AnomalyDetectionResponse:
    """Run Isolation Forest (or Z-score fallback) over time-bucketed telemetry."""
    return detect_anomalies(
        db=db,
        bucket_minutes=bucket_minutes,
        hours=hours,
        contamination=contamination,
    )


@router.get("/audit-logs", response_model=PaginatedAuditLogsResponse)
def list_audit_logs(
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=200),
    actor_username: Optional[str] = Query(default=None),
    action: Optional[str] = Query(default=None),
    target_type: Optional[str] = Query(default=None),
    _current_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> PaginatedAuditLogsResponse:
    """Query the immutable SOC audit trail."""
    query = db.query(AuditLog)
    if actor_username:
        query = query.filter(AuditLog.actor_username == actor_username.strip())
    if action:
        query = query.filter(AuditLog.action == action.strip().upper())
    if target_type:
        query = query.filter(AuditLog.target_type == target_type.strip().lower())

    total = query.count()
    items = (
        query.order_by(AuditLog.timestamp.desc(), AuditLog.id.desc())
        .offset((page - 1) * page_size)
        .limit(page_size)
        .all()
    )
    total_pages = math.ceil(total / page_size) if total > 0 else 0

    return PaginatedAuditLogsResponse(
        items=[AuditLogOut.model_validate(item) for item in items],
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages,
    )
