"""Real-time SIEM rule evaluation, alert deduplication, and incident correlation engine."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy.orm import Session

from app.models import Alert, AuditLog, DetectionRule, Incident, SecurityEvent

SEVERITY_RANK = {
    "INFO": 1,
    "LOW": 2,
    "MEDIUM": 3,
    "HIGH": 4,
    "CRITICAL": 5,
}

ACTIVE_INCIDENT_STATUSES = ("OPEN", "INVESTIGATING")
INCIDENT_CORRELATION_WINDOW_MINUTES = 30
DEFAULT_DEDUP_WINDOW_SECONDS = 300


@dataclass
class DetectionResult:
    """Summary of alerts and incidents created or updated during rule evaluation."""

    alerts_created: list[Alert] = field(default_factory=list)
    alerts_updated: list[Alert] = field(default_factory=list)
    incidents_created: list[Incident] = field(default_factory=list)
    incidents_updated: list[Incident] = field(default_factory=list)

    @property
    def total_alerts_triggered(self) -> int:
        return len(self.alerts_created) + len(self.alerts_updated)

    @property
    def unique_incident_ids(self) -> set[int]:
        return {inc.id for inc in self.incidents_created + self.incidents_updated if inc.id}


def _parse_json(text: str | None, fallback: Any) -> Any:
    if not text:
        return fallback
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return fallback


def _ensure_utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def _rule_event_types(rule: DetectionRule, condition: dict[str, Any]) -> set[str]:
    types: set[str] = set()
    for part in (rule.event_type_match or "").split(","):
        cleaned = part.strip().lower()
        if cleaned:
            types.add(cleaned)
    for item in condition.get("event_types") or []:
        cleaned = str(item).strip().lower()
        if cleaned:
            types.add(cleaned)
    return types


def _infer_condition_type(condition: dict[str, Any]) -> str:
    explicit = condition.get("type")
    if explicit:
        return str(explicit).strip().lower()
    if "prior_event_type" in condition:
        return "sequence"
    if "entropy_threshold" in condition and "threshold" in condition:
        return "composite_or"
    if "field" in condition and "threshold" in condition:
        return "field_threshold"
    if "start_hour_utc" in condition and "end_hour_utc" in condition:
        return "off_hours_privileged"
    if "threshold" in condition and "window_seconds" in condition:
        return "threshold"
    return "threshold"


def _compare_numeric(actual: float, operator: str, threshold: float) -> bool:
    if operator == ">=":
        return actual >= threshold
    if operator == ">":
        return actual > threshold
    if operator == "<=":
        return actual <= threshold
    if operator == "<":
        return actual < threshold
    if operator == "==":
        return actual == threshold
    if operator == "!=":
        return actual != threshold
    return False


def _query_window_events(
    db: Session,
    event_types: set[str],
    window_start: datetime,
    window_end: datetime,
    group_by: str | None,
    group_value: str | None,
) -> list[SecurityEvent]:
    query = db.query(SecurityEvent).filter(
        SecurityEvent.timestamp >= window_start,
        SecurityEvent.timestamp <= window_end,
    )
    if event_types:
        query = query.filter(SecurityEvent.event_type.in_(sorted(event_types)))

    if group_by == "source_ip":
        if group_value is not None:
            query = query.filter(SecurityEvent.source_ip == group_value)
        else:
            query = query.filter(SecurityEvent.source_ip.is_(None))
    elif group_by == "username_actor":
        if group_value is not None:
            query = query.filter(SecurityEvent.username_actor == group_value)
        else:
            query = query.filter(SecurityEvent.username_actor.is_(None))
    elif group_by == "target_resource":
        if group_value is not None:
            query = query.filter(SecurityEvent.target_resource == group_value)
        else:
            query = query.filter(SecurityEvent.target_resource.is_(None))

    return query.order_by(SecurityEvent.timestamp.asc(), SecurityEvent.id.asc()).all()


def _resolve_group_key(
    ev: SecurityEvent, group_by: str | None
) -> tuple[str | None, str | None]:
    if not group_by or group_by == "none":
        return None, None
    if group_by == "source_ip":
        if ev.source_ip:
            return "source_ip", ev.source_ip
        if ev.username_actor:
            return "username_actor", ev.username_actor
        return "source_ip", None
    if group_by == "username_actor":
        return "username_actor", ev.username_actor
    if group_by == "target_resource":
        return "target_resource", ev.target_resource
    return "source_ip", ev.source_ip


def _evaluate_rule_for_event(
    db: Session,
    rule: DetectionRule,
    condition: dict[str, Any],
    ev: SecurityEvent,
) -> list[int] | None:
    """Return matched SecurityEvent IDs if `ev` triggers `rule`, else None."""
    matched_types = _rule_event_types(rule, condition)
    if matched_types and "*" not in matched_types and ev.event_type.lower() not in matched_types:
        return None

    cond_type = _infer_condition_type(condition)
    raw_payload = _parse_json(ev.raw_payload, {})
    ev_ts = _ensure_utc(ev.timestamp)

    if cond_type == "threshold":
        threshold = int(condition.get("threshold", 5))
        window_seconds = int(condition.get("window_seconds", 60))
        group_by, group_val = _resolve_group_key(ev, condition.get("group_by", "source_ip"))
        matches = _query_window_events(
            db=db,
            event_types=matched_types,
            window_start=ev_ts - timedelta(seconds=window_seconds),
            window_end=ev_ts,
            group_by=group_by,
            group_value=group_val,
        )
        if len(matches) >= threshold:
            return [m.id for m in matches]
        return None

    if cond_type == "sequence":
        prior_type = str(condition.get("prior_event_type", "")).strip().lower()
        prior_threshold = int(condition.get("prior_threshold", 3))
        window_seconds = int(condition.get("window_seconds", 120))
        if not prior_type:
            return None
        group_by, group_val = _resolve_group_key(ev, condition.get("group_by", "source_ip"))
        prior_matches = _query_window_events(
            db=db,
            event_types={prior_type},
            window_start=ev_ts - timedelta(seconds=window_seconds),
            window_end=ev_ts,
            group_by=group_by,
            group_value=group_val,
        )
        prior_matches = [m for m in prior_matches if m.id != ev.id]
        if len(prior_matches) >= prior_threshold:
            return [m.id for m in prior_matches] + [ev.id]
        return None

    if cond_type == "composite_or":
        threshold = int(condition.get("threshold", 5))
        window_seconds = int(condition.get("window_seconds", 30))
        entropy_threshold = condition.get("entropy_threshold")
        group_by, group_val = _resolve_group_key(ev, condition.get("group_by", "source_ip"))

        matches = _query_window_events(
            db=db,
            event_types=matched_types,
            window_start=ev_ts - timedelta(seconds=window_seconds),
            window_end=ev_ts,
            group_by=group_by,
            group_value=group_val,
        )
        window_hit = len(matches) >= threshold

        entropy_hit = False
        if entropy_threshold is not None and raw_payload.get("entropy") is not None:
            try:
                entropy_hit = float(raw_payload["entropy"]) >= float(entropy_threshold)
            except (TypeError, ValueError):
                entropy_hit = False

        if window_hit or entropy_hit:
            ids = [m.id for m in matches]
            if ev.id not in ids:
                ids.append(ev.id)
            return ids
        return None

    if cond_type == "field_threshold":
        field_name = condition.get("field")
        if not field_name:
            return None
        raw_val = raw_payload.get(field_name)
        if raw_val is None and hasattr(ev, field_name):
            raw_val = getattr(ev, field_name)
        if raw_val is None:
            return None
        try:
            numeric_val = float(raw_val)
            threshold_val = float(condition.get("threshold", 0))
        except (TypeError, ValueError):
            return None

        operator = str(condition.get("operator", ">="))
        if _compare_numeric(numeric_val, operator, threshold_val):
            return [ev.id]
        return None

    if cond_type == "off_hours_privileged":
        start_hour = int(condition.get("start_hour_utc", 0))
        end_hour = int(condition.get("end_hour_utc", 5))
        hour = ev_ts.hour

        if start_hour <= end_hour:
            in_hours = start_hour <= hour < end_hour
        else:
            in_hours = hour >= start_hour or hour < end_hour

        if not in_hours:
            return None

        priv_list = condition.get("privileged_users") or []
        if priv_list:
            priv_set = {str(u).strip().lower() for u in priv_list}
            actor = (ev.username_actor or "").strip().lower()
            if actor not in priv_set:
                return None
        return [ev.id]

    return None


def _find_recent_matching_alert(
    db: Session,
    rule: DetectionRule,
    source_ip: str | None,
    window_seconds: int,
    reference_now: datetime,
) -> Alert | None:
    cutoff = reference_now - timedelta(seconds=max(window_seconds, 60))
    query = db.query(Alert).filter(
        Alert.rule_id == rule.id,
        Alert.status.in_(["NEW", "LINKED"]),
        Alert.triggered_at >= cutoff,
    )
    if source_ip is not None:
        query = query.filter(Alert.source_ip == source_ip)
    else:
        query = query.filter(Alert.source_ip.is_(None))

    return query.order_by(Alert.triggered_at.desc(), Alert.id.desc()).first()


def _find_correlatable_incident(
    db: Session,
    alert: Alert,
    matched_events: list[SecurityEvent],
    reference_now: datetime,
) -> Incident | None:
    cutoff = reference_now - timedelta(minutes=INCIDENT_CORRELATION_WINDOW_MINUTES)
    recent_incidents = (
        db.query(Incident)
        .filter(
            Incident.status.in_(ACTIVE_INCIDENT_STATUSES),
            Incident.created_at >= cutoff,
        )
        .order_by(Incident.updated_at.desc(), Incident.id.desc())
        .all()
    )
    if not recent_incidents:
        return None

    if alert.source_ip:
        for inc in recent_incidents:
            if inc.source_ip and inc.source_ip == alert.source_ip:
                return inc

    # Fallback: correlate by shared target_resource among linked alerts' events
    target_resources = {
        ev.target_resource for ev in matched_events if ev.target_resource
    }
    if target_resources:
        for inc in recent_incidents:
            linked_event_ids: list[int] = []
            for linked_alert in inc.alerts:
                linked_event_ids.extend(_parse_json(linked_alert.event_ids, []))
            if not linked_event_ids:
                continue
            shared = (
                db.query(SecurityEvent.id)
                .filter(
                    SecurityEvent.id.in_(linked_event_ids),
                    SecurityEvent.target_resource.in_(sorted(target_resources)),
                )
                .first()
            )
            if shared is not None:
                return inc

    return None


def _correlate_alert_to_incident(
    db: Session,
    alert: Alert,
    rule: DetectionRule,
    matched_events: list[SecurityEvent],
    reference_now: datetime,
    result: DetectionResult,
) -> None:
    existing_inc = _find_correlatable_incident(db, alert, matched_events, reference_now)

    if existing_inc is not None:
        alert.incident_id = existing_inc.id
        alert.status = "LINKED"

        if SEVERITY_RANK.get(alert.severity, 0) > SEVERITY_RANK.get(
            existing_inc.severity, 0
        ):
            existing_inc.severity = alert.severity

        techniques = [str(t) for t in _parse_json(existing_inc.mitre_techniques, [])]
        if alert.mitre_technique not in techniques:
            techniques.append(alert.mitre_technique)
            existing_inc.mitre_techniques = json.dumps(techniques)

        if not existing_inc.source_ip and alert.source_ip:
            existing_inc.source_ip = alert.source_ip

        existing_inc.updated_at = reference_now
        if existing_inc not in result.incidents_updated and existing_inc not in result.incidents_created:
            result.incidents_updated.append(existing_inc)
        return

    # Create a brand new Incident
    targets = sorted({ev.target_resource for ev in matched_events if ev.target_resource})
    actors = sorted({ev.username_actor for ev in matched_events if ev.username_actor})
    subject = alert.source_ip or (targets[0] if targets else "Internal Host")

    description_parts = [
        f"Automatically correlated incident triggered by rule '{rule.name}' "
        f"({rule.mitre_tactic} / {rule.mitre_technique}).",
        f"Matched {len(matched_events)} security event(s).",
    ]
    if alert.source_ip:
        description_parts.append(f"Source IP: {alert.source_ip}.")
    if actors:
        description_parts.append(f"Actor(s): {', '.join(actors[:5])}.")
    if targets:
        description_parts.append(f"Target resource(s): {', '.join(targets[:5])}.")

    incident = Incident(
        title=f"[{alert.severity}] {rule.name} — {subject}",
        description=" ".join(description_parts),
        severity=alert.severity,
        status="OPEN",
        source_ip=alert.source_ip,
        mitre_techniques=json.dumps([alert.mitre_technique]),
        created_at=reference_now,
        updated_at=reference_now,
    )
    db.add(incident)
    db.flush()

    alert.incident_id = incident.id
    alert.status = "LINKED"

    db.add(
        AuditLog(
            actor_username="detection_engine",
            action="INCIDENT_AUTO_CREATED",
            target_type="incident",
            target_id=str(incident.id),
            details=(
                f"Auto-created {incident.severity} incident from rule '{rule.name}' "
                f"({rule.mitre_technique}) for {subject}"
            ),
        )
    )
    result.incidents_created.append(incident)


def evaluate_events(db: Session, new_events: list[SecurityEvent]) -> DetectionResult:
    """Evaluate all active DetectionRules against newly ingested events and correlate incidents."""
    result = DetectionResult()
    if not new_events:
        return result

    active_rules = (
        db.query(DetectionRule)
        .filter(DetectionRule.is_active.is_(True))
        .order_by(DetectionRule.id.asc())
        .all()
    )
    if not active_rules:
        return result

    ordered_events = sorted(
        new_events, key=lambda ev: (_ensure_utc(ev.timestamp), ev.id or 0)
    )
    now = datetime.now(timezone.utc)

    for rule in active_rules:
        condition = _parse_json(rule.condition_json, {})
        dedup_window = int(condition.get("window_seconds", DEFAULT_DEDUP_WINDOW_SECONDS))

        for ev in ordered_events:
            matched_ids = _evaluate_rule_for_event(db, rule, condition, ev)
            if not matched_ids:
                continue

            existing_alert = _find_recent_matching_alert(
                db=db,
                rule=rule,
                source_ip=ev.source_ip,
                window_seconds=dedup_window,
                reference_now=now,
            )

            if existing_alert is not None:
                prior_ids = [int(i) for i in _parse_json(existing_alert.event_ids, [])]
                merged_ids = sorted(set(prior_ids) | set(matched_ids))
                if merged_ids != prior_ids:
                    existing_alert.event_ids = json.dumps(merged_ids)
                    existing_alert.triggered_at = now
                    if existing_alert not in result.alerts_updated and existing_alert not in result.alerts_created:
                        result.alerts_updated.append(existing_alert)
                    if existing_alert.incident is not None:
                        existing_alert.incident.updated_at = now
                        if (
                            existing_alert.incident not in result.incidents_updated
                            and existing_alert.incident not in result.incidents_created
                        ):
                            result.incidents_updated.append(existing_alert.incident)
                continue

            unique_ids = sorted(set(matched_ids))
            alert = Alert(
                rule_id=rule.id,
                event_ids=json.dumps(unique_ids),
                title=f"{rule.name}" + (f" ({ev.source_ip})" if ev.source_ip else ""),
                severity=rule.severity,
                mitre_tactic=rule.mitre_tactic,
                mitre_technique=rule.mitre_technique,
                source_ip=ev.source_ip,
                triggered_at=now,
                status="NEW",
            )
            db.add(alert)
            db.flush()

            matched_events = (
                db.query(SecurityEvent)
                .filter(SecurityEvent.id.in_(unique_ids))
                .order_by(SecurityEvent.timestamp.asc(), SecurityEvent.id.asc())
                .all()
            )
            _correlate_alert_to_incident(
                db=db,
                alert=alert,
                rule=rule,
                matched_events=matched_events,
                reference_now=now,
                result=result,
            )
            result.alerts_created.append(alert)

    db.flush()
    return result
