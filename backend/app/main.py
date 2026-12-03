"""FastAPI entry point for AI-Powered Wearable Device Forensics and Anomaly Detection System."""

from contextlib import asynccontextmanager
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy.orm import Session

from app.config import CORS_ORIGINS, FRONTEND_DIST_DIR
from app.database import Base, SessionLocal, engine
from app.models import SystemSetting, User
from app.routers import auth, dashboard, evidence, investigations, live, ml_routes, offline, reports, settings
from app.security import hash_password


def _seed_initial_data(db: Session) -> None:
    """Create default RBAC accounts and default ML configuration if missing."""
    defaults = [
        ("admin", "admin@wearforensics.local", "Lead Forensic Admin", "admin", "Admin@123"),
        ("investigator", "analyst@wearforensics.local", "Forensic Investigator", "investigator", "Forensics@123"),
        ("viewer", "viewer@wearforensics.local", "SOC Auditor (Read-Only)", "viewer", "Viewer@123"),
    ]
    for username, email, full_name, role, password in defaults:
        if not db.query(User).filter(User.username == username).first():
            db.add(
                User(
                    username=username,
                    email=email,
                    full_name=full_name,
                    role=role,
                    password_hash=hash_password(password),
                    is_active=True,
                )
            )

    if not db.query(SystemSetting).filter(SystemSetting.key == "ml_config").first():
        db.add(
            SystemSetting(
                key="ml_config",
                value={
                    "sensitivity_threshold": 0.52,
                    "contamination": 0.12,
                    "enable_autoencoder": True,
                    "retention_days": 365,
                },
                updated_by="system",
            )
        )
    db.commit()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        _seed_initial_data(db)
    finally:
        db.close()
    yield


app = FastAPI(
    title="AI-Powered Wearable Device Forensics and Anomaly Detection System",
    description=(
        "Digital forensics & ML anomaly detection platform supporting Offline Forensic File Analysis "
        "and authorized Real Device Live Analysis."
    ),
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth.router)
app.include_router(dashboard.router)
app.include_router(offline.router)
app.include_router(live.router)
app.include_router(ml_routes.router)
app.include_router(investigations.router)
app.include_router(evidence.router)
app.include_router(reports.router)
app.include_router(settings.router)


@app.get("/api/health")
def health_check():
    return {
        "status": "ok",
        "service": "WearForensics AI",
        "version": "1.0.0",
    }


# Serve built React SPA when frontend/dist (or bundled frontend_dist) is available
if FRONTEND_DIST_DIR.exists() and (FRONTEND_DIST_DIR / "index.html").exists():
    assets_dir = FRONTEND_DIST_DIR / "assets"
    if assets_dir.exists():
        app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

    @app.get("/{full_path:path}")
    def serve_spa(full_path: str):
        if full_path.startswith("api/"):
            raise HTTPException(status_code=404, detail="API endpoint not found")
        candidate = FRONTEND_DIST_DIR / full_path
        if full_path and candidate.is_file():
            return FileResponse(str(candidate))
        return FileResponse(str(FRONTEND_DIST_DIR / "index.html"))
