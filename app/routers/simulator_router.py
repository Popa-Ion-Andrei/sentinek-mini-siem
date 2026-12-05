"""Admin-only telemetry simulator endpoints."""

from __future__ import annotations

from collections import Counter

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.auth import require_admin
from app.database import get_db
from app.models import AuditLog, User
from app.schemas import SecurityEventOut, SimulatorRunResponse
from app.services.detection_engine import evaluate_events
from app.services.dummy_generator import generate_scenario_events

router = APIRouter(prefix="/api/simulator", tags=["Simulator"])


@router.post("/run/{scenario}", response_model=SimulatorRunResponse)
def run_simulator_scenario(
    scenario: str,
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> SimulatorRunResponse:
    """Generate and persist realistic dummy telemetry for an attack or baseline scenario."""
    try:
        events = generate_scenario_events(scenario)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    db.add_all(events)
    db.flush()

    detection_result = evaluate_events(db, events)

    breakdown = dict(Counter(ev.source for ev in events))
    db.add(
        AuditLog(
            actor_username=current_user.username,
            action="SIMULATOR_RUN",
            target_type="simulator",
            target_id=scenario,
            details=(
                f"Generated {len(events)} simulated event(s) for scenario '{scenario}'; "
                f"triggered {detection_result.total_alerts_triggered} alert event(s) across "
                f"{len(detection_result.unique_incident_ids)} incident(s)"
            ),
        )
    )
    db.commit()

    for ev in events:
        db.refresh(ev)

    return SimulatorRunResponse(
        scenario=scenario,
        generated_count=len(events),
        alerts_triggered=detection_result.total_alerts_triggered,
        incidents_affected=len(detection_result.unique_incident_ids),
        incident_ids=sorted(detection_result.unique_incident_ids),
        sources_breakdown=breakdown,
        events=[SecurityEventOut.model_validate(ev) for ev in events],
    )
