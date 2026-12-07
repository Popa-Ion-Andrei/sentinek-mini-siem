"""Admin-only detection rule CRUD endpoints."""

from __future__ import annotations

import json
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.auth import require_admin
from app.database import get_db
from app.models import Alert, AuditLog, DetectionRule, User
from app.schemas import DetectionRuleCreate, DetectionRuleOut, DetectionRuleUpdate

router = APIRouter(prefix="/api/rules", tags=["Detection Rules"])


@router.get("", response_model=list[DetectionRuleOut])
def list_rules(
    is_active: Optional[bool] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    _current_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> list[DetectionRuleOut]:
    """List all SIEM detection rules, optionally filtered by active flag or severity."""
    query = db.query(DetectionRule)
    if is_active is not None:
        query = query.filter(DetectionRule.is_active.is_(is_active))
    if severity:
        query = query.filter(DetectionRule.severity == severity.strip().upper())
    rules = query.order_by(DetectionRule.id.asc()).all()
    return [DetectionRuleOut.model_validate(rule) for rule in rules]


@router.post(
    "",
    response_model=DetectionRuleOut,
    status_code=status.HTTP_201_CREATED,
)
def create_rule(
    payload: DetectionRuleCreate,
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> DetectionRuleOut:
    """Create a new detection rule with MITRE ATT&CK metadata."""
    existing = db.query(DetectionRule).filter(DetectionRule.name == payload.name).first()
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"A detection rule named '{payload.name}' already exists",
        )

    rule = DetectionRule(
        name=payload.name,
        description=payload.description,
        event_type_match=payload.event_type_match.strip().lower(),
        condition_json=json.dumps(payload.condition_json),
        severity=payload.severity,
        mitre_tactic=payload.mitre_tactic,
        mitre_technique=payload.mitre_technique.strip().upper(),
        is_active=payload.is_active,
    )
    db.add(rule)
    db.flush()

    db.add(
        AuditLog(
            actor_username=current_user.username,
            action="RULE_CREATED",
            target_type="detection_rule",
            target_id=str(rule.id),
            details=f"Created rule '{rule.name}' ({rule.mitre_technique}, severity={rule.severity})",
        )
    )
    db.commit()
    db.refresh(rule)
    return DetectionRuleOut.model_validate(rule)


@router.patch("/{rule_id}", response_model=DetectionRuleOut)
def update_rule(
    rule_id: int,
    payload: DetectionRuleUpdate,
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> DetectionRuleOut:
    """Update a rule's threshold condition, severity, metadata, or active status."""
    rule = db.query(DetectionRule).filter(DetectionRule.id == rule_id).first()
    if rule is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Detection rule {rule_id} not found",
        )

    changes: list[str] = []
    if payload.name is not None and payload.name != rule.name:
        dup = (
            db.query(DetectionRule)
            .filter(DetectionRule.name == payload.name, DetectionRule.id != rule_id)
            .first()
        )
        if dup is not None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"A detection rule named '{payload.name}' already exists",
            )
        rule.name = payload.name
        changes.append("name")

    if payload.description is not None:
        rule.description = payload.description
        changes.append("description")
    if payload.event_type_match is not None:
        rule.event_type_match = payload.event_type_match.strip().lower()
        changes.append("event_type_match")
    if payload.condition_json is not None:
        rule.condition_json = json.dumps(payload.condition_json)
        changes.append("condition_json")
    if payload.severity is not None:
        rule.severity = payload.severity
        changes.append(f"severity={payload.severity}")
    if payload.mitre_tactic is not None:
        rule.mitre_tactic = payload.mitre_tactic
        changes.append("mitre_tactic")
    if payload.mitre_technique is not None:
        rule.mitre_technique = payload.mitre_technique.strip().upper()
        changes.append("mitre_technique")
    if payload.is_active is not None:
        rule.is_active = payload.is_active
        changes.append(f"is_active={payload.is_active}")

    db.add(
        AuditLog(
            actor_username=current_user.username,
            action="RULE_UPDATED",
            target_type="detection_rule",
            target_id=str(rule.id),
            details=f"Updated rule '{rule.name}' ({', '.join(changes) if changes else 'no-op'})",
        )
    )
    db.commit()
    db.refresh(rule)
    return DetectionRuleOut.model_validate(rule)


@router.delete("/{rule_id}")
def delete_rule(
    rule_id: int,
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    """Delete a custom detection rule (if no historical alerts depend on it)."""
    rule = db.query(DetectionRule).filter(DetectionRule.id == rule_id).first()
    if rule is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Detection rule {rule_id} not found",
        )

    has_alerts = db.query(Alert.id).filter(Alert.rule_id == rule_id).first() is not None
    if has_alerts:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Cannot delete rule with existing triggered alerts; disable it via PATCH is_active=false instead",
        )

    rule_name = rule.name
    db.delete(rule)
    db.add(
        AuditLog(
            actor_username=current_user.username,
            action="RULE_DELETED",
            target_type="detection_rule",
            target_id=str(rule_id),
            details=f"Deleted detection rule '{rule_name}'",
        )
    )
    db.commit()
    return {"status": "deleted", "rule_id": rule_id}
