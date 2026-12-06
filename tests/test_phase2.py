"""Automated pytest suite covering Phase 2 detection, correlation, ML anomaly, triage, and SOC management."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker

from app.database import create_db_engine, get_db, init_db
from app.main import app
from app.models import Alert, AuditLog, Incident


@pytest.fixture()
def client_and_db(tmp_path: Path):
    """Provide an isolated SQLite database and FastAPI TestClient per test."""
    db_file = tmp_path / "test_phase2.db"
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


def _headers(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def test_brute_force_scenario_triggers_rules_alerts_incident_and_audit(
    client_and_db,
) -> None:
    client, SessionCls, _ = client_and_db
    admin_token = _login(client, "admin", "admin123")["access_token"]

    resp = client.post(
        "/api/simulator/run/brute_force",
        headers=_headers(admin_token),
    )
    assert resp.status_code == 200, resp.text
    sim_body = resp.json()
    assert sim_body["alerts_triggered"] >= 3
    assert sim_body["incidents_affected"] == 1

    # Verify alerts & single correlated incident via API
    alerts_resp = client.get("/api/alerts", headers=_headers(admin_token))
    assert alerts_resp.status_code == 200
    alerts = alerts_resp.json()["items"]
    # Exactly 3 rules fire: T1046 (port sweep), T1110 (brute force), T1078 (post-brute-force compromise)
    assert len(alerts) == 3
    assert {a["mitre_technique"] for a in alerts} == {"T1046", "T1110", "T1078"}
    assert all(a["status"] == "LINKED" for a in alerts)
    # No duplicate brute force alerts; single T1110 alert aggregates all 7 failed login IDs
    brute_alert = next(a for a in alerts if a["mitre_technique"] == "T1110")
    assert len(brute_alert["event_ids"]) == 7

    incidents_resp = client.get("/api/incidents", headers=_headers(admin_token))
    assert incidents_resp.status_code == 200
    incidents = incidents_resp.json()["items"]
    assert len(incidents) == 1
    incident = incidents[0]
    assert incident["severity"] == "CRITICAL"
    assert incident["status"] == "OPEN"
    assert incident["source_ip"] == "185.220.101.42"
    assert set(incident["mitre_techniques"]) == {"T1046", "T1110", "T1078"}
    assert incident["alert_count"] == 3

    with SessionCls() as db:
        actions = {row.action for row in db.query(AuditLog).all()}
        assert "SIMULATOR_RUN" in actions
        assert "INCIDENT_AUTO_CREATED" in actions


def test_ransomware_burst_triggers_rule_alert_incident_and_timeline(
    client_and_db,
) -> None:
    client, SessionCls, _ = client_and_db
    admin_token = _login(client, "admin", "admin123")["access_token"]

    resp = client.post(
        "/api/simulator/run/ransomware_burst",
        headers=_headers(admin_token),
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["alerts_triggered"] >= 1
    assert body["incidents_affected"] == 1

    with SessionCls() as db:
        alerts = db.query(Alert).all()
        assert len(alerts) == 1
        assert alerts[0].mitre_technique == "T1486"
        assert alerts[0].severity == "CRITICAL"
        assert alerts[0].status == "LINKED"

        incidents = db.query(Incident).all()
        assert len(incidents) == 1
        inc = incidents[0]
        assert inc.severity == "CRITICAL"
        assert inc.source_ip == "10.10.24.108"

    # Fetch detailed incident dossier
    detail_resp = client.get(
        f"/api/incidents/{inc.id}", headers=_headers(admin_token)
    )
    assert detail_resp.status_code == 200
    detail = detail_resp.json()
    assert len(detail["alerts"]) == 1
    assert len(detail["events"]) == 8  # 6 high_entropy_write + 2 file_mass_modify
    timestamps = [ev["timestamp"] for ev in detail["events"]]
    assert timestamps == sorted(timestamps)


def test_baseline_quiet_and_full_demo_triggers_all_mitre_techniques(
    client_and_db,
) -> None:
    client, _, _ = client_and_db
    admin_token = _login(client, "admin", "admin123")["access_token"]

    base_resp = client.post(
        "/api/simulator/run/baseline_traffic",
        headers=_headers(admin_token),
    )
    assert base_resp.status_code == 200
    assert base_resp.json()["alerts_triggered"] == 0
    assert base_resp.json()["incidents_affected"] == 0

    full_resp = client.post(
        "/api/simulator/run/full_demo_dataset",
        headers=_headers(admin_token),
    )
    assert full_resp.status_code == 200
    assert full_resp.json()["alerts_triggered"] >= 6

    alerts = client.get("/api/alerts?page_size=50", headers=_headers(admin_token)).json()[
        "items"
    ]
    techniques = {a["mitre_technique"] for a in alerts}
    assert {"T1110", "T1078", "T1486", "T1566", "T1046"}.issubset(techniques)
    rule_names = {a["rule_name"] for a in alerts}
    assert {
        "SSH/Web Brute Force Attack",
        "Compromised Account After Brute Force",
        "Ransomware Mass File Encryption Behavior",
        "Critical Phishing / Malicious URL Reported",
        "Off-Hours Privileged Access",
        "Reconnaissance / Port Sweep Detected",
    }.issubset(rule_names)


def test_alert_deduplication_appends_event_ids_without_spam(client_and_db) -> None:
    client, SessionCls, _ = client_and_db
    admin_token = _login(client, "admin", "admin123")["access_token"]

    now = datetime.now(timezone.utc)
    batch1 = [
        {
            "source": "auth_logs",
            "timestamp": (now - timedelta(seconds=20 - i * 2)).isoformat(),
            "event_type": "login_failed",
            "username": "admin",
            "src_ip": "203.0.113.50",
        }
        for i in range(5)
    ]
    r1 = client.post(
        "/api/events/ingest", json=batch1, headers=_headers(admin_token)
    )
    assert r1.status_code == 201
    assert r1.json()["alerts_triggered"] == 1

    # Second batch from same IP within window appends event IDs to existing alert
    batch2 = [
        {
            "source": "auth_logs",
            "timestamp": (now - timedelta(seconds=5 - i)).isoformat(),
            "event_type": "login_failed",
            "username": "root",
            "src_ip": "203.0.113.50",
        }
        for i in range(2)
    ]
    r2 = client.post(
        "/api/events/ingest", json=batch2, headers=_headers(admin_token)
    )
    assert r2.status_code == 201

    alerts = client.get(
        "/api/alerts?source_ip=203.0.113.50", headers=_headers(admin_token)
    ).json()["items"]
    assert len(alerts) == 1
    assert len(alerts[0]["event_ids"]) == 7


def test_incident_lifecycle_notes_report_and_rbac(client_and_db) -> None:
    client, _, _ = client_and_db
    emp_token = _login(client, "employee", "employee123")["access_token"]
    admin_login = _login(client, "admin", "admin123")
    admin_token = admin_login["access_token"]
    admin_id = admin_login["user"]["id"]

    # Employee cannot access admin management endpoints
    for path in (
        "/api/rules",
        "/api/alerts",
        "/api/incidents",
        "/api/analytics/overview",
        "/api/analytics/anomalies",
        "/api/audit-logs",
    ):
        assert client.get(path, headers=_headers(emp_token)).status_code == 403

    # Trigger an incident
    client.post("/api/simulator/run/ransomware_burst", headers=_headers(admin_token))
    inc_id = client.get("/api/incidents", headers=_headers(admin_token)).json()["items"][0][
        "id"
    ]

    # Update status & assign analyst
    patch_resp = client.patch(
        f"/api/incidents/{inc_id}",
        json={"status": "INVESTIGATING", "assigned_to": admin_id},
        headers=_headers(admin_token),
    )
    assert patch_resp.status_code == 200
    assert patch_resp.json()["status"] == "INVESTIGATING"
    assert patch_resp.json()["assignee_username"] == "admin"

    # Add investigation note
    note_resp = client.post(
        f"/api/incidents/{inc_id}/notes",
        json={"content": "Isolated FINANCE-WS-04 from corporate VLAN pending forensics."},
        headers=_headers(admin_token),
    )
    assert note_resp.status_code == 201
    assert note_resp.json()["author_username"] == "admin"

    # Export Markdown & JSON reports
    md_resp = client.get(
        f"/api/incidents/{inc_id}/report?format=markdown",
        headers=_headers(admin_token),
    )
    assert md_resp.status_code == 200
    assert "attachment;" in md_resp.headers.get("content-disposition", "")
    assert "FINANCE-WS-04" in md_resp.text
    assert "Isolated FINANCE-WS-04" in md_resp.text

    json_resp = client.get(
        f"/api/incidents/{inc_id}/report?format=json",
        headers=_headers(admin_token),
    )
    assert json_resp.status_code == 200
    assert json_resp.json()["id"] == inc_id

    # Audit log records management actions
    audit_resp = client.get("/api/audit-logs?page_size=50", headers=_headers(admin_token))
    assert audit_resp.status_code == 200
    actions = {item["action"] for item in audit_resp.json()["items"]}
    assert {
        "INCIDENT_UPDATED",
        "INCIDENT_NOTE_ADDED",
        "INCIDENT_REPORT_EXPORTED",
    }.issubset(actions)


def test_rules_crud_and_toggling(client_and_db) -> None:
    client, _, _ = client_and_db
    admin_token = _login(client, "admin", "admin123")["access_token"]

    # List seeded rules
    list_resp = client.get("/api/rules", headers=_headers(admin_token))
    assert list_resp.status_code == 200
    assert len(list_resp.json()) == 6

    # Create custom rule
    create_resp = client.post(
        "/api/rules",
        json={
            "name": "Custom Firewall Drop Spike",
            "description": "Triggers on >= 2 connection_blocked events in 60s",
            "event_type_match": "connection_blocked",
            "condition_json": {
                "type": "threshold",
                "threshold": 2,
                "window_seconds": 60,
                "group_by": "source_ip",
            },
            "severity": "MEDIUM",
            "mitre_tactic": "Discovery",
            "mitre_technique": "T1595",
            "is_active": False,
        },
        headers=_headers(admin_token),
    )
    assert create_resp.status_code == 201, create_resp.text
    rule_id = create_resp.json()["id"]

    # Inactive rule does not trigger
    now = datetime.now(timezone.utc)
    fw_batch = [
        {
            "source": "network_firewall",
            "timestamp": (now - timedelta(seconds=5 - i)).isoformat(),
            "firewall_action": "drop",
            "src_ip": "198.51.100.123",
            "dst_ip": "10.10.1.5",
            "dst_port": 445,
        }
        for i in range(2)
    ]
    r1 = client.post(
        "/api/events/ingest", json=fw_batch, headers=_headers(admin_token)
    )
    assert r1.status_code == 201
    assert r1.json()["alerts_triggered"] == 0

    # Delete inactive untriggered rule works
    del_resp = client.delete(f"/api/rules/{rule_id}", headers=_headers(admin_token))
    assert del_resp.status_code == 200

    # Recreate active rule, trigger it, and verify triggered rule refuses deletion (409)
    create_active = client.post(
        "/api/rules",
        json={
            "name": "Custom Firewall Drop Spike Active",
            "description": "Triggers on >= 2 connection_blocked events in 60s",
            "event_type_match": "connection_blocked",
            "condition_json": {
                "type": "threshold",
                "threshold": 2,
                "window_seconds": 60,
                "group_by": "source_ip",
            },
            "severity": "HIGH",
            "mitre_tactic": "Discovery",
            "mitre_technique": "T1595",
            "is_active": True,
        },
        headers=_headers(admin_token),
    )
    active_rule_id = create_active.json()["id"]

    r2 = client.post(
        "/api/events/ingest", json=fw_batch, headers=_headers(admin_token)
    )
    assert r2.status_code == 201
    assert r2.json()["alerts_triggered"] >= 1

    patch_rule = client.patch(
        f"/api/rules/{active_rule_id}",
        json={"is_active": False, "severity": "LOW"},
        headers=_headers(admin_token),
    )
    assert patch_rule.status_code == 200
    assert patch_rule.json()["is_active"] is False
    assert patch_rule.json()["severity"] == "LOW"

    conflict_del = client.delete(
        f"/api/rules/{active_rule_id}", headers=_headers(admin_token)
    )
    assert conflict_del.status_code == 409


def test_employee_url_triage_and_alert_escalation(client_and_db) -> None:
    client, _, _ = client_and_db
    emp_token = _login(client, "employee", "employee123")["access_token"]
    admin_token = _login(client, "admin", "admin123")["access_token"]

    # Safe URL check
    safe_resp = client.post(
        "/api/triage/check-url",
        json={"url": "https://docs.python.org/3/library/json.html", "comment": "Docs check"},
        headers=_headers(emp_token),
    )
    assert safe_resp.status_code == 201
    safe_body = safe_resp.json()
    assert safe_body["verdict"] == "SAFE"
    assert safe_body["risk_score"] < 40
    assert safe_body["alerts_triggered"] == 0

    # Malicious phishing URL triggers Rule 4 (T1566) for Admin
    bad_resp = client.post(
        "/api/triage/check-url",
        json={
            "url": "http://micros0ft-login-verify.xyz/oauth2/authorize",
            "comment": "Received in HR email",
        },
        headers=_headers(emp_token),
    )
    assert bad_resp.status_code == 201
    bad_body = bad_resp.json()
    assert bad_body["verdict"] == "MALICIOUS"
    assert bad_body["risk_score"] >= 70
    assert bad_body["alerts_triggered"] == 1
    assert bad_body["incidents_affected"] == 1

    # Employee sees only own submissions
    mine_resp = client.get(
        "/api/triage/my-submissions", headers=_headers(emp_token)
    )
    assert mine_resp.status_code == 200
    mine = mine_resp.json()
    assert len(mine) == 2
    assert mine[0]["verdict"] == "MALICIOUS"

    # Admin verifies phishing alert & incident created
    alerts = client.get(
        "/api/alerts?mitre_technique=T1566", headers=_headers(admin_token)
    ).json()["items"]
    assert len(alerts) == 1


def test_anomaly_detector_zscore_fallback_and_isolation_forest_and_overview(
    client_and_db,
) -> None:
    client, _, _ = client_and_db
    admin_token = _login(client, "admin", "admin123")["access_token"]

    now = datetime.now(timezone.utc).replace(second=15, microsecond=0)

    # 1. Fewer than 15 buckets -> Z-score fallback flags traffic spike
    small_events = []
    for m in (30, 25, 20, 15, 10):
        small_events.append(
            {
                "source": "auth_logs",
                "timestamp": (now - timedelta(minutes=m)).isoformat(),
                "event_type": "login_success",
                "username": "j.smith",
                "src_ip": "10.10.12.24",
            }
        )
    # Burst of 12 failed logins in current bucket
    for s in range(12):
        small_events.append(
            {
                "source": "auth_logs",
                "timestamp": (now - timedelta(seconds=s)).isoformat(),
                "event_type": "login_failed",
                "username": "admin",
                "src_ip": "185.220.101.99",
            }
        )

    assert (
        client.post(
            "/api/events/ingest", json=small_events, headers=_headers(admin_token)
        ).status_code
        == 201
    )

    z_resp = client.get(
        "/api/analytics/anomalies?bucket_minutes=5&hours=2",
        headers=_headers(admin_token),
    )
    assert z_resp.status_code == 200
    z_data = z_resp.json()
    assert z_data["method"] == "z_score"
    assert z_data["total_buckets"] < 15
    assert z_data["anomaly_count"] >= 1
    assert any(b["is_anomaly"] and b["failed_logins"] == 12 for b in z_data["buckets"])

    # 2. 15+ buckets -> Isolation Forest runs cleanly and flags spike
    many_events = []
    for m in range(2, 22):
        many_events.append(
            {
                "source": "auth_logs",
                "timestamp": (now - timedelta(minutes=m)).isoformat(),
                "event_type": "login_success",
                "username": "m.popescu",
                "src_ip": "10.10.12.25",
            }
        )
    assert (
        client.post(
            "/api/events/ingest", json=many_events, headers=_headers(admin_token)
        ).status_code
        == 201
    )

    iso_resp = client.get(
        "/api/analytics/anomalies?bucket_minutes=1&hours=2",
        headers=_headers(admin_token),
    )
    assert iso_resp.status_code == 200
    iso_data = iso_resp.json()
    assert iso_data["method"] == "isolation_forest"
    assert iso_data["total_buckets"] >= 15
    assert iso_data["anomaly_count"] >= 1
    assert any(b["is_anomaly"] and b["failed_logins"] == 12 for b in iso_data["buckets"])

    # 3. Analytics overview KPI verification
    overview_resp = client.get(
        "/api/analytics/overview", headers=_headers(admin_token)
    )
    assert overview_resp.status_code == 200
    ov = overview_resp.json()
    assert ov["events_24h"] == ov["total_events"]
    assert ov["total_events"] >= 37
    assert ov["active_incidents"] >= 1
    assert ov["total_alerts"] >= 1
    assert len(ov["top_attacker_ips"]) >= 1
    assert "Credential Access" in ov["mitre_tactic_counts"]
    assert len(ov["events_over_time"]) >= 1
