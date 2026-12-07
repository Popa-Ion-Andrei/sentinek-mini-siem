"""Automated pytest suite verifying Phase 3 static UI, asset integrity, and end-to-end UI workflows."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker

from app.config import STATIC_DIR
from app.database import create_db_engine, get_db, init_db
from app.main import app


@pytest.fixture()
def client_and_db(tmp_path: Path):
    """Provide an isolated SQLite database and FastAPI TestClient per test."""
    db_file = tmp_path / "test_phase3.db"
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


def test_frontend_static_routes_served(client_and_db) -> None:
    client, _, _ = client_and_db

    root = client.get("/")
    assert root.status_code == 200
    assert "text/html" in root.headers.get("content-type", "")
    assert "Sentinel Mini-SIEM" in root.text
    assert "bootstrap@5.3.9" in root.text
    assert "cdn.tailwindcss.com" not in root.text
    assert "/static/js/main.js" in root.text

    for asset in (
        "/static/js/api.js",
        "/static/js/admin_views.js",
        "/static/js/employee_view.js",
        "/static/js/main.js",
    ):
        res = client.get(asset)
        assert res.status_code == 200, f"Missing static asset: {asset}"

    status_resp = client.get("/api/status")
    assert status_resp.status_code == 200
    assert status_resp.json()["health"] == "/health"


def test_frontend_modules_dom_ids_and_api_contracts() -> None:
    """Verify static HTML DOM IDs, ES module exports/imports, and OpenAPI routes align."""
    index_html = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
    js_files = {
        path.name: path.read_text(encoding="utf-8")
        for path in (STATIC_DIR / "js").glob("*.js")
    }

    # 1. Verify ES module imports match actual exports in sibling files
    exports_by_file: dict[str, set[str]] = {}
    for fname, content in js_files.items():
        exports = set(
            re.findall(r"export\s+(?:async\s+)?(?:function|const|let)\s+(\w+)", content)
        )
        exports_by_file[fname] = exports

    for fname, content in js_files.items():
        for block, target in re.findall(
            r'import\s*\{([^}]+)\}\s*from\s*"\.\/([^"]+)";', content, flags=re.S
        ):
            imported = [
                sym.strip().split(" as ")[0].strip()
                for sym in block.split(",")
                if sym.strip()
            ]
            assert target in exports_by_file, f"{fname} imports unknown module {target}"
            missing = set(imported) - exports_by_file[target]
            assert not missing, f"{fname} imports missing symbols from {target}: {missing}"

    # 2. Verify all shell IDs referenced in main.js exist in index.html
    html_ids = set(re.findall(r'id="([^"]+)"', index_html))
    main_js_ids = set(re.findall(r'document\.getElementById\("([^"]+)"\)', js_files["main.js"]))
    assert main_js_ids.issubset(html_ids), (
        f"main.js references IDs missing from index.html: {main_js_ids - html_ids}"
    )

    # 3. Verify all static /api/... endpoints referenced in api.js exist in OpenAPI spec
    openapi_paths = set(app.openapi()["paths"].keys())
    api_calls = re.findall(r'["`](/api/[^"`?]+)', js_files["api.js"])
    for raw_path in api_calls:
        # Normalize template expressions like ${id} -> parameter placeholder regex
        normalized_pattern = "^" + re.sub(r"\$\{[^}]+\}", r"[^/]+", raw_path) + "$"
        assert any(re.match(normalized_pattern, op) for op in openapi_paths), (
            f"api.js calls {raw_path!r} which is not in OpenAPI paths"
        )


def test_phase3_ui_helper_fields_and_end_to_end_flows(client_and_db) -> None:
    client, _, _ = client_and_db
    emp_login = _login(client, "employee", "employee123")
    emp_token = emp_login["access_token"]
    admin_login = _login(client, "admin", "admin123")
    admin_token = admin_login["access_token"]
    admin_headers = {"Authorization": f"Bearer {admin_token}"}
    emp_headers = {"Authorization": f"Bearer {emp_token}"}

    # Admin users endpoint for analyst assignment dropdown
    assert client.get("/api/auth/users", headers=emp_headers).status_code == 403
    users_resp = client.get("/api/auth/users", headers=admin_headers)
    assert users_resp.status_code == 200
    assert [u["username"] for u in users_resp.json()] == ["admin", "employee"]

    # Admin Simulator -> Full Demo Dataset
    sim_resp = client.post("/api/simulator/run/full_demo_dataset", headers=admin_headers)
    assert sim_resp.status_code == 200
    sim_body = sim_resp.json()
    assert sim_body["generated_count"] >= 30
    assert len(sim_body["incident_ids"]) >= 1

    # Admin Overview & Anomalies
    ov = client.get("/api/analytics/overview", headers=admin_headers).json()
    assert ov["active_rules"] == 6
    assert ov["total_rules"] == 6
    assert ov["critical_high_alerts"] >= 2
    assert ov["open_incidents"] >= 1

    anomalies = client.get(
        "/api/analytics/anomalies?bucket_minutes=5&hours=24", headers=admin_headers
    )
    assert anomalies.status_code == 200
    assert anomalies.json()["total_buckets"] >= 1

    # Admin Incident Workbench drawer actions
    inc_id = sim_body["incident_ids"][0]
    detail = client.get(f"/api/incidents/{inc_id}", headers=admin_headers)
    assert detail.status_code == 200
    assert len(detail.json()["events"]) >= 1

    patch_inc = client.patch(
        f"/api/incidents/{inc_id}",
        json={"status": "INVESTIGATING", "assigned_to": admin_login["user"]["id"]},
        headers=admin_headers,
    )
    assert patch_inc.status_code == 200
    assert patch_inc.json()["status"] == "INVESTIGATING"

    note_res = client.post(
        f"/api/incidents/{inc_id}/notes",
        json={"content": "Phase 3 UI verification note"},
        headers=admin_headers,
    )
    assert note_res.status_code == 201

    report_res = client.get(
        f"/api/incidents/{inc_id}/report?format=markdown", headers=admin_headers
    )
    assert report_res.status_code == 200
    assert "Phase 3 UI verification note" in report_res.text

    # Employee Portal flow
    triage_res = client.post(
        "/api/triage/check-url",
        json={
            "url": "http://micros0ft-login-verify.xyz/oauth2/authorize",
            "comment": "Suspicious payroll verification link",
        },
        headers=emp_headers,
    )
    assert triage_res.status_code == 201
    assert triage_res.json()["verdict"] == "MALICIOUS"

    mine_res = client.get("/api/triage/my-submissions", headers=emp_headers)
    assert mine_res.status_code == 200
    submissions = mine_res.json()
    assert len(submissions) == 4  # 3 from full_demo_dataset + 1 newly submitted
    assert submissions[0]["comment"] == "Suspicious payroll verification link"


def test_portal_guide_read_and_admin_update(client_and_db) -> None:
    client, _, _ = client_and_db
    emp_token = _login(client, "employee", "employee123")["access_token"]
    admin_token = _login(client, "admin", "admin123")["access_token"]
    emp_headers = {"Authorization": f"Bearer {emp_token}"}
    admin_headers = {"Authorization": f"Bearer {admin_token}"}

    # Unauthenticated rejected
    assert client.get("/api/portal-guide").status_code == 401

    # Employee can read seeded guide
    emp_get = client.get("/api/portal-guide", headers=emp_headers)
    assert emp_get.status_code == 200
    assert emp_get.json()["slug"] == "usage_guide"
    assert "Sentinel Mini-SIEM" in emp_get.json()["title"]

    # Employee cannot modify guide
    emp_put = client.put(
        "/api/portal-guide",
        json={"title": "Hacked Title", "content": "Unauthorized edit attempt"},
        headers=emp_headers,
    )
    assert emp_put.status_code == 403

    # Admin updates guide and employee sees updated content
    admin_put = client.put(
        "/api/portal-guide",
        json={
            "title": "Updated Security Portal Instructions",
            "content": "1. Paste link\n- Never click suspicious links.\n- Contact SOC immediately.",
        },
        headers=admin_headers,
    )
    assert admin_put.status_code == 200
    assert admin_put.json()["updated_by"] == "admin"

    emp_get_after = client.get("/api/portal-guide", headers=emp_headers)
    assert emp_get_after.status_code == 200
    assert emp_get_after.json()["title"] == "Updated Security Portal Instructions"

    # Audit log captures guide edit
    audit = client.get(
        "/api/audit-logs?action=PORTAL_GUIDE_UPDATED", headers=admin_headers
    ).json()
    assert audit["total"] == 1


def test_partial_ip_search_on_incidents_and_events(client_and_db) -> None:
    client, _, _ = client_and_db
    admin_token = _login(client, "admin", "admin123")["access_token"]
    admin_headers = {"Authorization": f"Bearer {admin_token}"}

    sim_resp = client.post("/api/simulator/run/full_demo_dataset", headers=admin_headers)
    assert sim_resp.status_code == 200

    # Searching partial "194" matches off-hours privileged incident 194.165.16.84
    inc_194 = client.get("/api/incidents?source_ip=194", headers=admin_headers).json()
    assert inc_194["total"] == 1
    assert inc_194["items"][0]["source_ip"] == "194.165.16.84"

    # Searching single digit "1" matches multiple incidents containing "1"
    inc_1 = client.get("/api/incidents?source_ip=1", headers=admin_headers).json()
    assert inc_1["total"] >= 3

    # Searching partial "185" on events returns brute-force / scan events from 185.220.101.42
    ev_185 = client.get("/api/events?source_ip=185", headers=admin_headers).json()
    assert ev_185["total"] >= 10
    assert all("185" in (ev["source_ip"] or "") for ev in ev_185["items"])
