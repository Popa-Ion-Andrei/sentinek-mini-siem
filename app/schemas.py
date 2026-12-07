"""Pydantic v2 request and response schemas for Sentinel Mini-SIEM."""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator

SeverityLevel = Literal["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
AlertStatus = Literal["NEW", "LINKED", "DISMISSED"]
IncidentStatus = Literal[
    "OPEN", "INVESTIGATING", "CONTAINED", "RESOLVED", "FALSE_POSITIVE"
]


def _parse_json_dict(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        return value
    if isinstance(value, str):
        try:
            parsed = json.loads(value)
            return parsed if isinstance(parsed, dict) else {"raw": parsed}
        except json.JSONDecodeError:
            return {"raw": value}
    return {}


def _parse_json_list(value: Any) -> list[Any]:
    if isinstance(value, list):
        return value
    if isinstance(value, str):
        try:
            parsed = json.loads(value)
            if isinstance(parsed, list):
                return parsed
        except json.JSONDecodeError:
            return []
    return []


# ---------------------------------------------------------------------------
# Phase 1: Auth, Events & Simulator
# ---------------------------------------------------------------------------


class LoginRequest(BaseModel):
    """Credentials payload for user authentication."""

    username: str = Field(..., min_length=1, max_length=64)
    password: str = Field(..., min_length=1, max_length=256)


class UserOut(BaseModel):
    """Public user representation returned in auth responses."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    username: str
    email: str
    role: str
    created_at: datetime


class TokenResponse(BaseModel):
    """JWT login response containing token metadata and user role."""

    access_token: str
    token_type: str = "bearer"
    expires_in: int
    role: str
    user: UserOut


class SecurityEventOut(BaseModel):
    """Normalized SIEM SecurityEvent returned by ingestion and query endpoints."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    timestamp: datetime
    source: str
    event_type: str
    severity: str
    source_ip: Optional[str] = None
    username_actor: Optional[str] = None
    target_resource: Optional[str] = None
    summary: str
    raw_payload: dict[str, Any]
    normalized_tags: list[str]

    @field_validator("raw_payload", mode="before")
    @classmethod
    def _parse_raw_payload(cls, value: Any) -> dict[str, Any]:
        return _parse_json_dict(value)

    @field_validator("normalized_tags", mode="before")
    @classmethod
    def _parse_normalized_tags(cls, value: Any) -> list[str]:
        return [str(item) for item in _parse_json_list(value)]


class IngestEventsResponse(BaseModel):
    """Result summary after ingesting one or more raw telemetry events."""

    ingested_count: int
    alerts_triggered: int = 0
    incidents_affected: int = 0
    events: list[SecurityEventOut]


class UploadEventsResponse(BaseModel):
    """Result summary after uploading a JSON or CSV log file."""

    filename: str
    format: str
    ingested_count: int
    alerts_triggered: int = 0
    incidents_affected: int = 0
    events: list[SecurityEventOut]


class PaginatedEventsResponse(BaseModel):
    """Paginated response wrapper for querying normalized security events."""

    items: list[SecurityEventOut]
    total: int
    page: int
    page_size: int
    total_pages: int


class SimulatorRunResponse(BaseModel):
    """Summary of simulated telemetry generated for a scenario."""

    scenario: str
    generated_count: int
    alerts_triggered: int = 0
    incidents_affected: int = 0
    incident_ids: list[int] = Field(default_factory=list)
    sources_breakdown: dict[str, int]
    events: list[SecurityEventOut]


# ---------------------------------------------------------------------------
# Phase 2: Detection Rules, Alerts, Incidents, Triage & Analytics
# ---------------------------------------------------------------------------


class DetectionRuleCreate(BaseModel):
    """Payload to create a new SIEM detection rule."""

    name: str = Field(..., min_length=2, max_length=150)
    description: str = Field(..., min_length=2)
    event_type_match: str = Field(..., min_length=1, max_length=200)
    condition_json: dict[str, Any]
    severity: SeverityLevel
    mitre_tactic: str = Field(..., min_length=2, max_length=100)
    mitre_technique: str = Field(..., min_length=2, max_length=32)
    is_active: bool = True


class DetectionRuleUpdate(BaseModel):
    """Partial update payload for modifying a detection rule."""

    name: Optional[str] = Field(default=None, min_length=2, max_length=150)
    description: Optional[str] = Field(default=None, min_length=2)
    event_type_match: Optional[str] = Field(default=None, min_length=1, max_length=200)
    condition_json: Optional[dict[str, Any]] = None
    severity: Optional[SeverityLevel] = None
    mitre_tactic: Optional[str] = Field(default=None, min_length=2, max_length=100)
    mitre_technique: Optional[str] = Field(default=None, min_length=2, max_length=32)
    is_active: Optional[bool] = None


class DetectionRuleOut(BaseModel):
    """Serialized detection rule representation."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    description: str
    event_type_match: str
    condition_json: dict[str, Any]
    severity: str
    mitre_tactic: str
    mitre_technique: str
    is_active: bool
    created_at: datetime

    @field_validator("condition_json", mode="before")
    @classmethod
    def _parse_condition(cls, value: Any) -> dict[str, Any]:
        return _parse_json_dict(value)


class AlertOut(BaseModel):
    """Alert generated when telemetry matches an active detection rule."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    rule_id: int
    rule_name: Optional[str] = None
    incident_id: Optional[int] = None
    event_ids: list[int]
    title: str
    severity: str
    mitre_tactic: str
    mitre_technique: str
    source_ip: Optional[str] = None
    triggered_at: datetime
    status: str

    @field_validator("event_ids", mode="before")
    @classmethod
    def _parse_event_ids(cls, value: Any) -> list[int]:
        return [int(item) for item in _parse_json_list(value)]


class AlertUpdate(BaseModel):
    """Update status of an alert (e.g., DISMISSED or NEW)."""

    status: AlertStatus


class PaginatedAlertsResponse(BaseModel):
    """Paginated alert list response."""

    items: list[AlertOut]
    total: int
    page: int
    page_size: int
    total_pages: int


class IncidentNoteCreate(BaseModel):
    """Body for adding an analyst investigation note."""

    content: str = Field(..., min_length=1, max_length=4000)


class IncidentNoteOut(BaseModel):
    """Investigation note attached to an incident."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    incident_id: int
    author_id: int
    author_username: Optional[str] = None
    content: str
    created_at: datetime


class IncidentSummaryOut(BaseModel):
    """Incident list item representation."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    title: str
    description: str
    severity: str
    status: str
    assigned_to: Optional[int] = None
    assignee_username: Optional[str] = None
    source_ip: Optional[str] = None
    mitre_techniques: list[str]
    alert_count: int = 0
    created_at: datetime
    updated_at: datetime

    @field_validator("mitre_techniques", mode="before")
    @classmethod
    def _parse_techniques(cls, value: Any) -> list[str]:
        return [str(item) for item in _parse_json_list(value)]


class IncidentDetailOut(IncidentSummaryOut):
    """Full incident dossier with linked alerts, event timeline, and analyst notes."""

    alerts: list[AlertOut] = Field(default_factory=list)
    events: list[SecurityEventOut] = Field(default_factory=list)
    notes: list[IncidentNoteOut] = Field(default_factory=list)


class IncidentUpdate(BaseModel):
    """Partial update payload for managing incident lifecycle and assignment."""

    status: Optional[IncidentStatus] = None
    severity: Optional[SeverityLevel] = None
    assigned_to: Optional[int] = None
    title: Optional[str] = Field(default=None, min_length=2, max_length=255)
    description: Optional[str] = Field(default=None, min_length=2)


class PaginatedIncidentsResponse(BaseModel):
    """Paginated incident list response."""

    items: list[IncidentSummaryOut]
    total: int
    page: int
    page_size: int
    total_pages: int


class URLCheckRequest(BaseModel):
    """Employee/admin URL triage submission payload."""

    url: str = Field(..., min_length=4, max_length=2048)
    comment: Optional[str] = Field(default=None, max_length=1000)


class URLTriageResponse(BaseModel):
    """Immediate defensive phishing heuristic assessment + SIEM ingestion confirmation."""

    event_id: int
    url: str
    risk_score: int
    verdict: str
    triggered_rules: list[str]
    advice: str
    alerts_triggered: int = 0
    incidents_affected: int = 0
    timestamp: datetime


class URLSubmissionOut(BaseModel):
    """Historical URL submission record returned by /api/triage/my-submissions."""

    id: int
    timestamp: datetime
    url: str
    risk_score: int
    verdict: str
    triggered_rules: list[str]
    comment: Optional[str] = None
    severity: str
    summary: str


class TopAttackerIP(BaseModel):
    """Top source IP aggregate for analytics overview."""

    source_ip: str
    event_count: int
    high_severity_count: int


class TimeSeriesPoint(BaseModel):
    """Hourly or bucketed event count point."""

    timestamp: datetime
    count: int
    high_severity_count: int


class AnalyticsOverviewOut(BaseModel):
    """SOC KPI and visualization summary returned by /api/analytics/overview."""

    events_24h: int
    total_events: int
    active_incidents: int
    open_incidents: int
    critical_alerts: int
    high_alerts: int = 0
    critical_high_alerts: int = 0
    total_alerts: int
    active_rules: int = 0
    total_rules: int = 0
    top_attacker_ips: list[TopAttackerIP]
    severity_distribution: dict[str, int]
    events_by_source: dict[str, int]
    mitre_tactic_counts: dict[str, int]
    incidents_by_status: dict[str, int]
    events_over_time: list[TimeSeriesPoint]


class AnomalyBucketOut(BaseModel):
    """Time bucket scored by Isolation Forest or Z-score fallback."""

    bucket_start: datetime
    bucket_end: datetime
    total_events: int
    failed_logins: int
    unique_ips: int
    high_severity_events: int
    anomaly_score: float
    is_anomaly: bool


class AnomalyDetectionResponse(BaseModel):
    """Anomaly detection time-series analysis response."""

    method: Literal["isolation_forest", "z_score"]
    bucket_minutes: int
    hours_analyzed: int
    total_buckets: int
    anomaly_count: int
    buckets: list[AnomalyBucketOut]


class AuditLogOut(BaseModel):
    """Immutable audit log entry."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    actor_username: str
    action: str
    target_type: str
    target_id: Optional[str] = None
    details: Optional[str] = None
    timestamp: datetime


class PaginatedAuditLogsResponse(BaseModel):
    """Paginated audit log list response."""

    items: list[AuditLogOut]
    total: int
    page: int
    page_size: int
    total_pages: int


class PortalGuideOut(BaseModel):
    """Usage guide panel content shown to employees and editable by admins."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    slug: str
    title: str
    content: str
    updated_by: Optional[str] = None
    updated_at: datetime


class PortalGuideUpdate(BaseModel):
    """Payload to update the portal usage guide."""

    title: str = Field(..., min_length=2, max_length=200)
    content: str = Field(..., min_length=10, max_length=10000)
