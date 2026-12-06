"""Portal usage guide endpoints (readable by all users, editable by admins)."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.auth import require_admin, require_authenticated
from app.database import DEFAULT_PORTAL_GUIDE, get_db, utcnow
from app.models import AuditLog, PortalGuide, User
from app.schemas import PortalGuideOut, PortalGuideUpdate

router = APIRouter(prefix="/api/portal-guide", tags=["Portal Guide"])


def _get_or_create_guide(db: Session) -> PortalGuide:
    guide = (
        db.query(PortalGuide)
        .filter(PortalGuide.slug == DEFAULT_PORTAL_GUIDE["slug"])
        .first()
    )
    if guide is None:
        guide = PortalGuide(**DEFAULT_PORTAL_GUIDE)
        db.add(guide)
        db.commit()
        db.refresh(guide)
    return guide


@router.get("", response_model=PortalGuideOut)
def get_portal_guide(
    _current_user: User = Depends(require_authenticated),
    db: Session = Depends(get_db),
) -> PortalGuideOut:
    """Return the site usage guide displayed on the user/employee portal."""
    guide = _get_or_create_guide(db)
    return PortalGuideOut.model_validate(guide)


@router.put("", response_model=PortalGuideOut)
def update_portal_guide(
    payload: PortalGuideUpdate,
    current_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> PortalGuideOut:
    """Update the portal usage guide title and instructions (admin only)."""
    guide = _get_or_create_guide(db)
    guide.title = payload.title.strip()
    guide.content = payload.content.strip()
    guide.updated_by = current_user.username
    guide.updated_at = utcnow()

    db.add(
        AuditLog(
            actor_username=current_user.username,
            action="PORTAL_GUIDE_UPDATED",
            target_type="portal_guide",
            target_id=guide.slug,
            details=f"Updated portal usage guide '{guide.title}'",
        )
    )
    db.commit()
    db.refresh(guide)
    return PortalGuideOut.model_validate(guide)
