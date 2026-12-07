"""Automated pytest suite covering Phase 1 functionality for Sentinel Mini-SIEM."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import inspect
from sqlalchemy.orm import sessionmaker

from app.auth import create_access_token
from app.database import create_db_engine, get_db, init_db
from app.main import app
from app.models import AuditLog, DetectionRule, SecurityEvent, User


@pytest.fixture()
def client_and_db(tmp_path: Path):
    """Provide an isolated SQLite database and FastAPI TestClient per test."""
    db_file = tmp_path / "test_siem.db"
    test_engine = create_db_engine(f"sqlite:///{db_file.as_posix()}")
    TestingSessionLocal = sessionmaker(
        autocommit=False, autoflush=False, bind=test_engine, future=True
    )

    init_db(target_engine=test_engine)

    def _override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_get_db

    # Ensure TestClient triggers lifespan cleanly without touching prod DB during override
    with TestClient(app) as client:
        yield client, TestingSessionLocal, test_engine

    app.dependency_overrides.clear()
    test_engine.dispose()


def _login(client: TestClient, username: str, password: str) -> dict:
    resp = client.post(
        "/api/auth/login",
        json={"username": username, "password": password},
    )
    assert resp.status_code == 200, resp.text
    return resp.json()


def _auth_header(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def test_schema_and_seed_data(client_and_db) -> None:
    _client, SessionCls, test_engine = client_and_db

    inspector = inspect(test_engine)
    tables = set(inspector.get_table_names())
    assert {
        "users",
        "security_events",
        "detection_rules",
        "alerts",
        "incidents",
        "incident_notes",
        "audit_logs",
    }.issubset(tables)

    # Verify idempotent re-seeding
    init_db(target_engine=test_engine)

    with SessionCls() as db:  # type: Session
        users = db.query(User).order_by(User.username).all()
        assert [(u.username, u.role) for u in users] == [
            ("admin", "admin"),
            ("employee", "employee"),
        ]

        rules = db.query(DetectionRule).all()
        assert len(rules) == 6
        techniques = {r.mitre_technique for r in rules}
        assert techniques == {"T1110", "T1078", "T1486", "T1566", "T1046"}
        assert all(r.is_active for r in rules)


def test_auth_login_me_and_rbac_errors(client_and_db) -> None:
    client, SessionCls, _ = client_and_db

    # Unauthenticated access rejected
    assert client.get("/api/auth/me").status_code == 401
    assert client.get("/api/events").status_code == 401

    # Invalid password rejected and logged
    bad_resp = client.post(
        "/api/auth/login", json={"username": "admin", "password": "wrong"}
    )
    assert bad_resp.status_code == 401

    with SessionCls() as db:
        failed_audit = (
            db.query(AuditLog)
            .filter(AuditLog.action == "LOGIN_FAILED")
            .order_by(AuditLog.id.desc())
            .first()
        )
        assert failed_audit is not None
        assert failed_audit.actor_username == "admin"

    # Valid admin & employee login
    admin_data = _login(client, "admin", "admin123")
    assert admin_data["role"] == "admin"
    assert admin_data["user"]["username"] == "admin"

    emp_data = _login(client, "employee", "employee123")
    assert emp_data["role"] == "employee"

    # /me returns profile
    me_resp = client.get("/api/auth/me", headers=_auth_header(emp_data["access_token"]))
    assert me_resp.status_code == 200
    assert me_resp.json()["username"] == "employee"
    assert me_resp.json()["role"] == "employee"

    # Expired token rejected
    expired_token = create_access_token(
        {"sub": "admin", "user_id": 1, "role": "admin"},
        expires_delta=timedelta(seconds=-10),
    )
    assert (
        client.get("/api/auth/me", headers=_auth_header(expired_token)).status_code
        == 401
    )


def test_ingest_single_and_batch_normalization(client_and_db) -> None:
    client, _, _ = client_and_db
    token = _login(client, "employee", "employee123")["access_token"]

    # 1. Single raw event from auth_logs
    single_payload = {
        "source": "auth_logs",
        "timestamp": "2026-12-06T10:15:00Z",
        "status": "failed",
        "username": "root",
        "src_ip": "185.220.101.42",
        "target_host": "ssh-gw-01",
        "auth_method": "ssh_password",
    }
    res1 = client.post(
        "/api/events/ingest",
        json=single_payload,
        headers=_auth_header(token),
    )
    assert res1.status_code == 201, res1.text
    body1 = res1.json()
    assert body1["ingested_count"] == 1
    ev1 = body1["events"][0]
    assert ev1["source"] == "auth_system"
    assert ev1["event_type"] == "login_failed"
    assert ev1["severity"] == "MEDIUM"  # privileged user failure
    assert ev1["source_ip"] == "185.220.101.42"
    assert ev1["username_actor"] == "root"
    assert "privileged_account" in ev1["normalized_tags"]
    assert "mitre_candidate:T1110" in ev1["normalized_tags"]

    # 2. Batch ingestion from file_monitor, web_scanner, and network_firewall
    batch_payload = [
        {
            "source": "file_monitor",
            "user": "m.popescu",
            "host_ip": "10.10.24.108",
            "file_path": r"C:\Finance\Payroll.xlsx.locked",
            "entropy": 7.91,
            "process_name": "enc.exe",
        },
        {
            "source": "web_scanner",
            "reported_by": "employee",
            "reporter_ip": "10.10.12.19",
            "url": "https://micros0ft-verify.xyz/auth",
            "risk_score": 88,
        },
        {
            "source": "network_firewall",
            "src_ip": "45.155.205.91",
            "dst_ip": "10.10.1.15",
            "ports": [22, 80, 443, 3389],
            "protocol": "TCP",
        },
    ]
    res2 = client.post(
        "/api/events/ingest",
        json=batch_payload,
        headers=_auth_header(token),
    )
    assert res2.status_code == 201, res2.text
    body2 = res2.json()
    assert body2["ingested_count"] == 3

    ev_file, ev_web, ev_fw = body2["events"]
    assert ev_file["source"] == "file_monitor"
    assert ev_file["event_type"] == "high_entropy_write"
    assert ev_file["severity"] == "CRITICAL"
    assert "high_entropy" in ev_file["normalized_tags"]

    assert ev_web["source"] == "web_analyzer"
    assert ev_web["event_type"] == "suspicious_url_report"
    assert ev_web["severity"] == "CRITICAL"
    assert "high_risk_url" in ev_web["normalized_tags"]

    assert ev_fw["source"] == "firewall"
    assert ev_fw["event_type"] == "port_scan"
    assert ev_fw["severity"] == "MEDIUM"
    assert "mitre_candidate:T1046" in ev_fw["normalized_tags"]

    # 3. Invalid payload returns 400
    bad = client.post(
        "/api/events/ingest",
        json=[],
        headers=_auth_header(token),
    )
    assert bad.status_code == 400


def test_upload_json_and_csv_files(client_and_db) -> None:
    client, _, _ = client_and_db
    token = _login(client, "admin", "admin123")["access_token"]

    # JSON upload
    json_content = json.dumps(
        [
            {
                "source": "auth_logs",
                "event_type": "login_failed",
                "username": "j.smith",
                "src_ip": "203.0.113.10",
            },
            {
                "source": "web_scanner",
                "reported_by": "a.ionescu",
                "url": "http://bad-phish.top/login",
                "risk_score": 74,
            },
        ]
    ).encode("utf-8")
    res_json = client.post(
        "/api/events/upload",
        files={"file": ("telemetry.json", json_content, "application/json")},
        headers=_auth_header(token),
    )
    assert res_json.status_code == 201, res_json.text
    assert res_json.json()["format"] == "json"
    assert res_json.json()["ingested_count"] == 2

    # CSV upload with numeric fields represented as strings
    csv_content = (
        "source,timestamp,username,src_ip,file_path,entropy,url,risk_score,ports\n"
        "file_monitor,2026-12-06T11:00:00Z,m.popescu,10.10.24.108,C:\\data\\secret.enc,7.85,,,\n"
        "network_firewall,2026-12-06T11:01:00Z,,45.155.205.91,,,,,"
        '"22,80,443,8080"\n'
    ).encode("utf-8")
    res_csv = client.post(
        "/api/events/upload",
        files={"file": ("batch_logs.csv", csv_content, "text/csv")},
        headers=_auth_header(token),
    )
    assert res_csv.status_code == 201, res_csv.text
    csv_body = res_csv.json()
    assert csv_body["format"] == "csv"
    assert csv_body["ingested_count"] == 2
    assert csv_body["events"][0]["event_type"] == "high_entropy_write"
    assert csv_body["events"][0]["raw_payload"]["entropy"] == pytest.approx(7.85)
    assert csv_body["events"][1]["event_type"] == "port_scan"

    # Unsupported extension rejected
    res_bad = client.post(
        "/api/events/upload",
        files={"file": ("notes.txt", b"hello", "text/plain")},
        headers=_auth_header(token),
    )
    assert res_bad.status_code == 400


def test_query_events_pagination_and_filters(client_and_db) -> None:
    client, _, _ = client_and_db
    token = _login(client, "admin", "admin123")["access_token"]

    now = datetime.now(timezone.utc)
    events = [
        {
            "source": "auth_logs",
            "timestamp": (now - timedelta(minutes=30)).isoformat(),
            "event_type": "login_failed",
            "username": "admin",
            "src_ip": "185.220.101.42",
            "summary": "SSH brute attempt alpha",
        },
        {
            "source": "file_monitor",
            "timestamp": (now - timedelta(minutes=15)).isoformat(),
            "event_type": "high_entropy_write",
            "user": "m.popescu",
            "host_ip": "10.10.24.108",
            "file_path": r"C:\Finance\report.locked",
            "entropy": 7.95,
        },
        {
            "source": "web_scanner",
            "timestamp": (now - timedelta(minutes=5)).isoformat(),
            "event_type": "suspicious_url_report",
            "reported_by": "employee",
            "reporter_ip": "10.10.12.19",
            "url": "https://evil-login-check.xyz",
            "risk_score": 80,
        },
    ]
    assert (
        client.post("/api/events/ingest", json=events, headers=_auth_header(token)).status_code
        == 201
    )

    # Pagination
    p1 = client.get("/api/events?page=1&page_size=2", headers=_auth_header(token)).json()
    assert p1["total"] == 3
    assert p1["total_pages"] == 2
    assert len(p1["items"]) == 2
    # Newest first
    assert p1["items"][0]["source"] == "web_analyzer"

    # Filter by source alias & source_ip
    f_auth = client.get(
        "/api/events?source=auth_logs&source_ip=185.220.101.42",
        headers=_auth_header(token),
    ).json()
    assert f_auth["total"] == 1
    assert f_auth["items"][0]["event_type"] == "login_failed"

    # Filter by severity & search
    f_crit = client.get(
        "/api/events?severity=CRITICAL&search=report.locked",
        headers=_auth_header(token),
    ).json()
    assert f_crit["total"] == 1
    assert f_crit["items"][0]["source"] == "file_monitor"

    # Filter by date_from / date_to
    date_from = (now - timedelta(minutes=20)).isoformat()
    date_to = (now - timedelta(minutes=10)).isoformat()
    f_date = client.get(
        "/api/events",
        params={"date_from": date_from, "date_to": date_to},
        headers=_auth_header(token),
    ).json()
    assert f_date["total"] == 1
    assert f_date["items"][0]["source"] == "file_monitor"


def test_simulator_admin_only_and_all_scenarios(client_and_db) -> None:
    client, SessionCls, _ = client_and_db
    emp_token = _login(client, "employee", "employee123")["access_token"]
    admin_token = _login(client, "admin", "admin123")["access_token"]

    # Unauthenticated & employee RBAC enforcement
    assert client.post("/api/simulator/run/brute_force").status_code == 401
    assert (
        client.post(
            "/api/simulator/run/brute_force", headers=_auth_header(emp_token)
        ).status_code
        == 403
    )

    # Unknown scenario
    assert (
        client.post(
            "/api/simulator/run/nonexistent_scenario",
            headers=_auth_header(admin_token),
        ).status_code
        == 400
    )

    # All 5 valid scenarios succeed
    for scenario in (
        "baseline_traffic",
        "brute_force",
        "ransomware_burst",
        "phishing_wave",
        "full_demo_dataset",
    ):
        resp = client.post(
            f"/api/simulator/run/{scenario}",
            headers=_auth_header(admin_token),
        )
        assert resp.status_code == 200, f"{scenario} failed: {resp.text}"
        body = resp.json()
        assert body["scenario"] == scenario
        assert body["generated_count"] > 0
        assert len(body["events"]) == body["generated_count"]

    with SessionCls() as db:
        total_events = db.query(SecurityEvent).count()
        assert total_events >= 60
        sim_audits = (
            db.query(AuditLog).filter(AuditLog.action == "SIMULATOR_RUN").count()
        )
        assert sim_audits == 5
