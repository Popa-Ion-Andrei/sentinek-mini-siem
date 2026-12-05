"""Authentication and current-user endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.auth import (
    create_access_token,
    require_admin,
    require_authenticated,
    verify_password,
)
from app.config import settings
from app.database import get_db
from app.models import AuditLog, User
from app.schemas import LoginRequest, TokenResponse, UserOut

router = APIRouter(prefix="/api/auth", tags=["Authentication"])


@router.post("/login", response_model=TokenResponse)
def login(payload: LoginRequest, db: Session = Depends(get_db)) -> TokenResponse:
    """Authenticate a user by username and password and issue a JWT bearer token."""
    user = db.query(User).filter(User.username == payload.username).first()
    if user is None or not verify_password(payload.password, user.password_hash):
        db.add(
            AuditLog(
                actor_username=payload.username,
                action="LOGIN_FAILED",
                target_type="user",
                target_id=str(user.id) if user else None,
                details="Invalid username or password",
            )
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )

    token = create_access_token(
        data={
            "sub": user.username,
            "user_id": user.id,
            "role": user.role,
        }
    )
    db.add(
        AuditLog(
            actor_username=user.username,
            action="LOGIN_SUCCESS",
            target_type="user",
            target_id=str(user.id),
            details=f"Authenticated with role={user.role}",
        )
    )
    db.commit()

    return TokenResponse(
        access_token=token,
        token_type="bearer",
        expires_in=settings.JWT_EXPIRE_MINUTES * 60,
        role=user.role,
        user=UserOut.model_validate(user),
    )


@router.get("/me", response_model=UserOut)
def get_me(current_user: User = Depends(require_authenticated)) -> UserOut:
    """Return profile details for the currently authenticated user."""
    return UserOut.model_validate(current_user)


@router.get("/users", response_model=list[UserOut])
def list_users(
    _current_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> list[UserOut]:
    """List platform users for analyst assignment in the SOC Incident Workbench."""
    users = db.query(User).order_by(User.id.asc()).all()
    return [UserOut.model_validate(user) for user in users]
