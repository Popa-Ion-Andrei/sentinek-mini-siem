"""SQLAlchemy ORM models for Sentinel Mini-SIEM."""

from __future__ import annotations

from datetime import datetime
from typing import Optional

from sqlalchemy import Boolean, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base, UTCDateTime, utcnow


class User(Base):
    """Platform user account supporting RBAC ('admin' or 'employee')."""

    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    username: Mapped[str] = mapped_column(
        String(64), unique=True, index=True, nullable=False
    )
    email: Mapped[str] = mapped_column(String(255), unique=True, nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[str] = mapped_column(String(32), nullable=False, default="employee")
    created_at: Mapped[datetime] = mapped_column(
        UTCDateTime, nullable=False, default=utcnow
    )

    assigned_incidents: Mapped[list["Incident"]] = relationship(
        "Incident", back_populates="assignee", foreign_keys="Incident.assigned_to"
    )
    incident_notes: Mapped[list["IncidentNote"]] = relationship(
        "IncidentNote", back_populates="author"
    )


class SecurityEvent(Base):
    """Normalized SIEM telemetry record ingested from heterogeneous sources."""

    __tablename__ = "security_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    timestamp: Mapped[datetime] = mapped_column(
        UTCDateTime, index=True, nullable=False, default=utcnow
    )
    source: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    event_type: Mapped[str] = mapped_column(String(100), index=True, nullable=False)
    severity: Mapped[str] = mapped_column(String(20), index=True, nullable=False)
    source_ip: Mapped[Optional[str]] = mapped_column(
        String(64), index=True, nullable=True
    )
    username_actor: Mapped[Optional[str]] = mapped_column(
        String(128), index=True, nullable=True
    )
    target_resource: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    raw_payload: Mapped[str] = mapped_column(Text, nullable=False)
    normalized_tags: Mapped[str] = mapped_column(Text, nullable=False, default="[]")


class DetectionRule(Base):
    """Configurable correlation/threshold detection rule mapped to MITRE ATT&CK."""

    __tablename__ = "detection_rules"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    name: Mapped[str] = mapped_column(String(150), unique=True, nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    event_type_match: Mapped[str] = mapped_column(
        String(200), index=True, nullable=False
    )
    condition_json: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str] = mapped_column(String(20), nullable=False)
    mitre_tactic: Mapped[str] = mapped_column(String(100), nullable=False)
    mitre_technique: Mapped[str] = mapped_column(String(32), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(
        UTCDateTime, nullable=False, default=utcnow
    )

    alerts: Mapped[list["Alert"]] = relationship("Alert", back_populates="rule")


class Alert(Base):
    """Security alert generated when events match an active DetectionRule."""

    __tablename__ = "alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    rule_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("detection_rules.id"), index=True, nullable=False
    )
    incident_id: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey("incidents.id"), index=True, nullable=True
    )
    event_ids: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    severity: Mapped[str] = mapped_column(String(20), index=True, nullable=False)
    mitre_tactic: Mapped[str] = mapped_column(String(100), nullable=False)
    mitre_technique: Mapped[str] = mapped_column(String(32), nullable=False)
    source_ip: Mapped[Optional[str]] = mapped_column(
        String(64), index=True, nullable=True
    )
    triggered_at: Mapped[datetime] = mapped_column(
        UTCDateTime, index=True, nullable=False, default=utcnow
    )
    status: Mapped[str] = mapped_column(
        String(32), index=True, nullable=False, default="NEW"
    )

    rule: Mapped["DetectionRule"] = relationship("DetectionRule", back_populates="alerts")
    incident: Mapped[Optional["Incident"]] = relationship(
        "Incident", back_populates="alerts"
    )


class Incident(Base):
    """Correlated security incident tracked through the analyst response lifecycle."""

    __tablename__ = "incidents"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str] = mapped_column(String(20), index=True, nullable=False)
    status: Mapped[str] = mapped_column(
        String(32), index=True, nullable=False, default="OPEN"
    )
    assigned_to: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey("users.id"), index=True, nullable=True
    )
    source_ip: Mapped[Optional[str]] = mapped_column(
        String(64), index=True, nullable=True
    )
    mitre_techniques: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    created_at: Mapped[datetime] = mapped_column(
        UTCDateTime, nullable=False, default=utcnow
    )
    updated_at: Mapped[datetime] = mapped_column(
        UTCDateTime, nullable=False, default=utcnow, onupdate=utcnow
    )

    assignee: Mapped[Optional["User"]] = relationship(
        "User", back_populates="assigned_incidents", foreign_keys=[assigned_to]
    )
    alerts: Mapped[list["Alert"]] = relationship("Alert", back_populates="incident")
    notes: Mapped[list["IncidentNote"]] = relationship(
        "IncidentNote", back_populates="incident", cascade="all, delete-orphan"
    )


class IncidentNote(Base):
    """Analyst investigation note attached to an Incident."""

    __tablename__ = "incident_notes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    incident_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("incidents.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    author_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("users.id"), nullable=False
    )
    content: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        UTCDateTime, nullable=False, default=utcnow
    )

    incident: Mapped["Incident"] = relationship("Incident", back_populates="notes")
    author: Mapped["User"] = relationship("User", back_populates="incident_notes")


class AuditLog(Base):
    """Immutable audit trail recording authentication, ingestion, and admin actions."""

    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    actor_username: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    action: Mapped[str] = mapped_column(String(100), index=True, nullable=False)
    target_type: Mapped[str] = mapped_column(String(64), nullable=False)
    target_id: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    details: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    timestamp: Mapped[datetime] = mapped_column(
        UTCDateTime, index=True, nullable=False, default=utcnow
    )


class PortalGuide(Base):
    """Admin-editable usage instructions displayed in the user/employee portal."""

    __tablename__ = "portal_guides"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    slug: Mapped[str] = mapped_column(
        String(64), unique=True, index=True, nullable=False
    )
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    updated_by: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        UTCDateTime, nullable=False, default=utcnow, onupdate=utcnow
    )
