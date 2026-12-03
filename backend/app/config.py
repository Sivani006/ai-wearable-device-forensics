"""Application configuration for WearForensics AI (dev + frozen desktop EXE)."""

import os
import sys
from pathlib import Path

IS_FROZEN = getattr(sys, "frozen", False)
BUNDLE_DIR = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent.parent))
BASE_DIR = Path(__file__).resolve().parent.parent

if IS_FROZEN:
    _default_data = Path(os.getenv("LOCALAPPDATA", str(Path.home()))) / "WearForensicsAI"
    FRONTEND_DIST_DIR = Path(os.getenv("WEARFORENSICS_FRONTEND_DIR", BUNDLE_DIR / "frontend_dist"))
else:
    _default_data = BASE_DIR / "data"
    FRONTEND_DIST_DIR = Path(
        os.getenv("WEARFORENSICS_FRONTEND_DIR", BASE_DIR.parent / "frontend" / "dist")
    )

DATA_DIR = Path(os.getenv("WEARFORENSICS_DATA_DIR", _default_data))
EVIDENCE_VAULT_DIR = Path(os.getenv("WEARFORENSICS_VAULT_DIR", DATA_DIR / "evidence_vault"))
MODEL_STORE_DIR = Path(os.getenv("WEARFORENSICS_MODEL_DIR", DATA_DIR / "models"))
REPORTS_DIR = Path(os.getenv("WEARFORENSICS_REPORTS_DIR", DATA_DIR / "reports"))

for _dir in (DATA_DIR, EVIDENCE_VAULT_DIR, MODEL_STORE_DIR, REPORTS_DIR):
    _dir.mkdir(parents=True, exist_ok=True)

DATABASE_URL = os.getenv(
    "DATABASE_URL",
    f"sqlite:///{(DATA_DIR / 'wearforensics.db').as_posix()}",
)

SECRET_KEY = os.getenv(
    "WEARFORENSICS_SECRET_KEY",
    "wf-ai-forensics-dev-secret-change-in-production-9f4c2a1b",
)
JWT_ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "480"))

ALLOWED_UPLOAD_EXTENSIONS = {".log", ".csv", ".txt", ".json"}
MAX_UPLOAD_SIZE_BYTES = int(os.getenv("MAX_UPLOAD_SIZE_BYTES", str(25 * 1024 * 1024)))  # 25 MB

CORS_ORIGINS = [
    "http://localhost:5179",
    "http://127.0.0.1:5179",
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "http://localhost:5174",
    "http://127.0.0.1:5174",
    "http://localhost:3000",
    "http://127.0.0.1:3000",
]
