"""Authentication and RBAC user management endpoints."""

from typing import List
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import User
from app.schemas import LoginRequest, RegisterUserRequest, TokenResponse, UserOut
from app.security import create_access_token, get_current_user, hash_password, require_roles, verify_password
from app.services.audit_service import record_audit

router = APIRouter(prefix="/api/auth", tags=["Authentication"])


@router.post("/login", response_model=TokenResponse)
def login(payload: LoginRequest, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.username == payload.username).first()
    if not user or not verify_password(payload.password, user.password_hash):
        record_audit(
            db,
            actor=payload.username or "anonymous",
            role="unknown",
            action="LOGIN_FAILED",
            resource_type="auth",
            details="Invalid username or password attempt.",
            status="FAILURE",
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password.",
        )
    if not user.is_active:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Account is disabled.")

    token = create_access_token(user)
    record_audit(
        db,
        actor=user.username,
        role=user.role,
        action="LOGIN_SUCCESS",
        resource_type="auth",
        resource_id=user.username,
        details="User authenticated via JWT.",
    )
    return TokenResponse(access_token=token, user=UserOut.model_validate(user))


@router.get("/me", response_model=UserOut)
def get_me(current_user: User = Depends(get_current_user)):
    return current_user


@router.post("/register", response_model=UserOut, status_code=status.HTTP_201_CREATED)
def register_user(
    payload: RegisterUserRequest,
    db: Session = Depends(get_db),
    admin: User = Depends(require_roles(["admin"])),
):
    if payload.role not in ("admin", "investigator", "viewer"):
        raise HTTPException(status_code=400, detail="Role must be admin, investigator, or viewer.")
    existing = db.query(User).filter((User.username == payload.username) | (User.email == payload.email)).first()
    if existing:
        raise HTTPException(status_code=409, detail="Username or email already exists.")

    new_user = User(
        username=payload.username,
        email=payload.email,
        full_name=payload.full_name,
        role=payload.role,
        password_hash=hash_password(payload.password),
        is_active=True,
    )
    db.add(new_user)
    db.commit()
    db.refresh(new_user)
    record_audit(
        db,
        actor=admin.username,
        role=admin.role,
        action="USER_CREATED",
        resource_type="user",
        resource_id=new_user.username,
        details=f"Created user with role {new_user.role}.",
    )
    return new_user


@router.get("/users", response_model=List[UserOut])
def list_users(
    db: Session = Depends(get_db),
    _admin: User = Depends(require_roles(["admin"])),
):
    return db.query(User).order_by(User.id.asc()).all()
