"""Database engine, session management, and startup seeding for Sentinel Mini-SIEM."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Callable, Generator

from sqlalchemy import DateTime, Engine, create_engine, event
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker
from sqlalchemy.types import TypeDecorator

from app.config import settings


def utcnow() -> datetime:
    """Return a timezone-aware UTC datetime."""
    return datetime.now(timezone.utc)


class UTCDateTime(TypeDecorator):
    """Store UTC datetimes in SQLite and always hydrate as timezone-aware UTC."""

    impl = DateTime(timezone=True)
    cache_ok = True

    def process_bind_param(self, value: datetime | None, dialect) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)

    def process_result_value(self, value: datetime | None, dialect) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)


class Base(DeclarativeBase):
    """Base declarative class for all SQLAlchemy ORM models."""


def create_db_engine(database_url: str | None = None) -> Engine:
    """Create a configured SQLAlchemy engine (with SQLite foreign keys enabled)."""
    url = database_url or settings.DATABASE_URL
    connect_args = {"check_same_thread": False} if url.startswith("sqlite") else {}
    db_engine = create_engine(url, connect_args=connect_args, future=True)

    if url.startswith("sqlite"):

        @event.listens_for(db_engine, "connect")
        def _set_sqlite_pragma(dbapi_connection, _connection_record) -> None:
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.close()

    return db_engine


engine = create_db_engine()
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine, future=True)


def get_db() -> Generator[Session, None, None]:
    """Yield a SQLAlchemy session per request and ensure closure."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


DEFAULT_USERS = [
    ("admin", "admin@sentinel-siem.local", "admin123", "admin"),
    ("employee", "employee@sentinel-siem.local", "employee123", "employee"),
]

DEFAULT_DETECTION_RULES = [
    {
        "name": "SSH/Web Brute Force Attack",
        "description": (
            "Detects repeated authentication failures (>= 5 login_failed events within 60 seconds) "
            "originating from the same source IP address."
        ),
        "event_type_match": "login_failed",
        "condition_json": json.dumps(
            {
                "type": "threshold",
                "threshold": 5,
                "window_seconds": 60,
                "group_by": "source_ip",
            }
        ),
        "severity": "HIGH",
        "mitre_tactic": "Credential Access",
        "mitre_technique": "T1110",
        "is_active": True,
    },
    {
        "name": "Compromised Account After Brute Force",
        "description": (
            "Detects a successful login within 120 seconds after 3 or more failed login attempts "
            "from the same source IP address."
        ),
        "event_type_match": "login_success",
        "condition_json": json.dumps(
            {
                "type": "sequence",
                "prior_event_type": "login_failed",
                "prior_threshold": 3,
                "window_seconds": 120,
                "group_by": "source_ip",
            }
        ),
        "severity": "CRITICAL",
        "mitre_tactic": "Initial Access",
        "mitre_technique": "T1078",
        "is_active": True,
    },
    {
        "name": "Ransomware Mass File Encryption Behavior",
        "description": (
            "Detects potential ransomware encryption activity via >= 5 high_entropy_write or "
            "file_mass_modify events within 30 seconds, or any file write with Shannon entropy >= 7.5."
        ),
        "event_type_match": "high_entropy_write,file_mass_modify",
        "condition_json": json.dumps(
            {
                "type": "composite_or",
                "event_types": ["high_entropy_write", "file_mass_modify"],
                "threshold": 5,
                "window_seconds": 30,
                "entropy_threshold": 7.5,
                "group_by": "source_ip",
            }
        ),
        "severity": "CRITICAL",
        "mitre_tactic": "Impact",
        "mitre_technique": "T1486",
        "is_active": True,
    },
    {
        "name": "Critical Phishing / Malicious URL Reported",
        "description": (
            "Triggers when a suspicious URL report has a computed threat risk score of 70 or higher."
        ),
        "event_type_match": "suspicious_url_report",
        "condition_json": json.dumps(
            {
                "type": "field_threshold",
                "field": "risk_score",
                "operator": ">=",
                "threshold": 70,
            }
        ),
        "severity": "HIGH",
        "mitre_tactic": "Initial Access",
        "mitre_technique": "T1566",
        "is_active": True,
    },
    {
        "name": "Off-Hours Privileged Access",
        "description": (
            "Detects successful logins by privileged accounts between 00:00 and 05:00 UTC."
        ),
        "event_type_match": "login_success",
        "condition_json": json.dumps(
            {
                "type": "off_hours_privileged",
                "start_hour_utc": 0,
                "end_hour_utc": 5,
                "privileged_users": ["admin", "root", "sysadmin", "secops", "dbadmin"],
            }
        ),
        "severity": "MEDIUM",
        "mitre_tactic": "Privilege Escalation",
        "mitre_technique": "T1078",
        "is_active": True,
    },
    {
        "name": "Reconnaissance / Port Sweep Detected",
        "description": (
            "Detects network port scanning activity when >= 3 port_scan events occur within 60 seconds "
            "from the same source IP."
        ),
        "event_type_match": "port_scan",
        "condition_json": json.dumps(
            {
                "type": "threshold",
                "threshold": 3,
                "window_seconds": 60,
                "group_by": "source_ip",
            }
        ),
        "severity": "MEDIUM",
        "mitre_tactic": "Discovery",
        "mitre_technique": "T1046",
        "is_active": True,
    },
]


DEFAULT_PORTAL_GUIDE = {
    "slug": "usage_guide",
    "title": "How to Use Sentinel Mini-SIEM — Security Triage Guide",
    "content": (
        "1. Submit Suspicious Links\n"
        "Paste any suspicious URL received via email, chat, SMS, or document into the URL field and add brief context (who sent it and where it appeared).\n\n"
        "2. Understand Your Instant Risk Verdict\n"
        "- Safe (0-39): No local phishing or malware indicators detected. Still verify unexpected senders.\n"
        "- Suspicious (40-69): Unusual domain or lure indicators detected. Do not enter credentials until IT verifies.\n"
        "- Dangerous (70-100): High-risk threat detected. Do NOT open the link or download files — an alert is automatically escalated to the SOC Admin console.\n\n"
        "3. Track Previous Submissions\n"
        "Review your submitted checks in the history table to see risk scores, severity levels, and triggered indicators.\n\n"
        "4. Already Clicked a Dangerous Link?\n"
        "Disconnect from the network/VPN immediately and notify Security Operations referencing your Event ID."
    ),
    "updated_by": "system",
}


def seed_initial_data(db: Session, password_hasher: Callable[[str], str]) -> None:
    """Idempotently seed default users, MITRE ATT&CK rules, and portal guide."""
    from app.models import DetectionRule, PortalGuide, User

    for username, email, raw_password, role in DEFAULT_USERS:
        existing_user = db.query(User).filter(User.username == username).first()
        if not existing_user:
            db.add(
                User(
                    username=username,
                    email=email,
                    password_hash=password_hasher(raw_password),
                    role=role,
                )
            )

    for rule_data in DEFAULT_DETECTION_RULES:
        existing_rule = (
            db.query(DetectionRule)
            .filter(DetectionRule.name == rule_data["name"])
            .first()
        )
        if not existing_rule:
            db.add(DetectionRule(**rule_data))

    existing_guide = (
        db.query(PortalGuide)
        .filter(PortalGuide.slug == DEFAULT_PORTAL_GUIDE["slug"])
        .first()
    )
    if not existing_guide:
        db.add(PortalGuide(**DEFAULT_PORTAL_GUIDE))

    db.commit()


def init_db(target_engine: Engine | None = None) -> None:
    """Create all database tables and seed baseline users and detection rules."""
    import app.models  # noqa: F401 - ensures ORM models are registered on Base.metadata
    from app.auth import hash_password

    active_engine = target_engine or engine
    Base.metadata.create_all(bind=active_engine)

    with Session(bind=active_engine, future=True) as db:
        seed_initial_data(db, hash_password)
