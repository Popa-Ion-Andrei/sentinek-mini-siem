# Sentinel Mini-SIEM

Modular cybersecurity SIEM platform built for a bachelor's thesis project using **Python 3.11+**, **FastAPI**, **SQLite** (SQLAlchemy ORM), **scikit-learn**, and a responsive dark-mode **Bootstrap 5.3.9 + Chart.js + Vanilla JS** web interface.

## Implemented Capabilities (Phases 1–3 Complete)

- **Phase 1 — Foundation & Ingestion**:
  - Relational SQLAlchemy models (`User`, `SecurityEvent`, `DetectionRule`, `Alert`, `Incident`, `IncidentNote`, `AuditLog`) with automatic startup seeding.
  - PBKDF2-HMAC-SHA256 password hashing, JWT Bearer auth, and strict `admin` / `employee` RBAC.
  - Heterogeneous log normalizer (`auth_logs` → `auth_system`, `file_monitor`, `web_scanner` → `web_analyzer`, `network_firewall` → `firewall`) supporting single/batch JSON ingestion and `.json`/`.csv` uploads.
- **Phase 2 — Detection, ML Anomaly & SOC Management**:
  - Real-time detection engine evaluating threshold, sequence, composite entropy/count, payload field threshold, and off-hours privileged rules, with alert deduplication and 30-minute incident correlation.
  - Time-bucketed `IsolationForest` anomaly detector (with Z-score fallback when `< 15` buckets exist).
  - Collaborative employee URL triage analyzer + full SOC Admin API (Rules CRUD, Incidents & Notes, Markdown/JSON Incident Report Export, Overview KPIs, Audit Trail).
- **Phase 3 — Role-Based Dark-Mode Web Console (`app/static/`)**:
  - **Login Screen**: Quick-fill demo credential buttons (`Login as SOC Admin` / `Login as Employee`) and JWT session handling.
  - **SOC Admin Console (8 sidebar views)**:
    1. `SOC Overview` (KPI cards + Chart.js ML anomaly timeline, severity doughnut, MITRE ATT&CK tactics bar, top source IPs)
    2. `Incident Workbench` (filterable incidents + Bootstrap offcanvas detail drawer with status workflow, analyst assignment, linked alerts, chronological timeline, notes, and `.md`/`.json` report download)
    3. `Event & Log Explorer` (searchable/paginated event table, expandable raw JSON payload, `.json`/`.csv` upload)
    4. `Detection Rules Engine` (live enable/disable toggle switches, Bootstrap modal create/edit, delete protection)
    5. `Dummy Attack Simulator` (1-click scenario lab with direct links to newly correlated incidents)
    6. `Audit Trail` (immutable actor/action log)
    7. `URL Triage Tool` (manual URL check from the admin sidebar)
    8. `Portal Usage Guide` (live editor + preview to customize the help guide displayed to employees)
  - **Employee Security Triage Portal**: Responsive 2-zone portal with suspicious URL submission + verdict card, submission history, and the Admin-editable **Portal Usage Guide** info panel.

## Project Structure

```text
sentinel-mini-siem/
├── app/
│   ├── __init__.py
│   ├── main.py                  # FastAPI app, lifespan init_db, static mount, root UI route
│   ├── config.py                # Pydantic settings (DB URL, JWT settings)
│   ├── database.py              # Engine, SessionLocal, UTCDateTime, Base, init_db seeding
│   ├── models.py                # SQLAlchemy ORM models
│   ├── schemas.py                # Pydantic v2 request/response schemas
│   ├── auth.py                  # PBKDF2 password hashing, JWT helpers, RBAC dependencies
│   ├── static/                  # Phase 3 dark-mode web frontend served at / and /static
│   │   ├── index.html
│   │   └── js/
│   │       ├── api.js           # Fetch wrapper, JWT persistence, 401 redirect, blob download
│   │       ├── admin_views.js   # 7 Admin SOC views + Chart.js charts + incident drawer
│   │       ├── employee_view.js # Employee Security Triage Portal + reusable URL triage view
│   │       └── main.js          # App bootstrap, login/logout, role-based routing
│   ├── services/
│   │   ├── __init__.py
│   │   ├── normalizer.py        # Multi-source telemetry normalization pipeline
│   │   ├── dummy_generator.py   # Attack & baseline telemetry generator
│   │   ├── detection_engine.py  # Rule evaluation, alert dedup & incident correlation
│   │   ├── anomaly_detector.py  # Isolation Forest + Z-score traffic anomaly detector
│   │   └── url_triage.py        # Defensive phishing URL heuristic scorer
│   └── routers/
│       ├── __init__.py
│       ├── auth_router.py       # POST /api/auth/login, GET /api/auth/me, GET /api/auth/users
│       ├── events_router.py     # POST /api/events/ingest, /upload, GET /api/events
│       ├── simulator_router.py  # POST /api/simulator/run/{scenario}
│       ├── triage_router.py     # POST /api/triage/check-url, GET /api/triage/my-submissions
│       ├── rules_router.py      # GET/POST/PATCH/DELETE /api/rules
│       ├── incidents_router.py  # GET/PATCH /api/alerts, /api/incidents, notes & report export
│       ├── analytics_router.py  # GET /api/analytics/overview, /anomalies, /api/audit-logs
│       └── guide_router.py      # GET/PUT /api/portal-guide
├── tests/
│   ├── test_phase1.py           # Phase 1 automated pytest suite
│   ├── test_phase2.py           # Phase 2 detection, ML anomaly, triage & SOC pytest suite
│   └── test_phase3.py           # Phase 3 static UI routes & helper endpoints suite
├── requirements.txt
└── README.md
```

## Quick Start

1. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```

2. Start the server:
   ```bash
   uvicorn app.main:app --reload
   ```

3. Open the web application in your browser:
   - **Web UI**: `http://127.0.0.1:8000/`
   - **Swagger API Docs**: `http://127.0.0.1:8000/docs`
   - **Health Check**: `http://127.0.0.1:8000/health`

## Default Demo Accounts

| Role | Username | Password | Interface |
|---|---|---|---|
| SOC Admin | `admin` | `admin123` | Full 7-view SOC Admin Console |
| Employee | `employee` | `employee123` | Simplified Employee Security Triage Portal |

*(Use the **Quick Fill Demo Credentials** buttons on the login screen for 1-click sign-in during demos.)*

## Running Automated Tests

```bash
pytest -v
```
