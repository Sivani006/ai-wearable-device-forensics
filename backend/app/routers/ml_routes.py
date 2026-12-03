"""AI/ML model management, training, evaluation, and feature-importance endpoints."""

import uuid
from datetime import datetime, timezone

import numpy as np
from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from sqlalchemy.orm import Session

from app.database import get_db
from app.ml.anomaly_engine import ml_engine
from app.ml.feature_extractor import extract_feature_matrix
from app.models import ForensicEvent, MLModelRun, User
from app.schemas import MLTrainRequest
from app.security import get_current_user, require_roles, validate_uploaded_file
from app.services.audit_service import record_audit
from app.services.parser_service import extract_raw_records, normalize_records

router = APIRouter(prefix="/api/ml", tags=["AI/ML Engine"])


@router.get("/status")
def get_ml_status(
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
):
    runs = db.query(MLModelRun).order_by(MLModelRun.trained_at.desc()).limit(10).all()
    return {
        "engine_metadata": ml_engine.metadata,
        "algorithms": [
            {
                "id": "isolation_forest",
                "name": "Isolation Forest",
                "type": "Unsupervised Tree Ensemble",
                "role": "Detects unknown and globally anomalous wearable activity patterns.",
                "active": ml_engine.iso_forest is not None,
            },
            {
                "id": "local_outlier_factor",
                "name": "Local Outlier Factor (LOF)",
                "type": "Unsupervised Density Estimator",
                "role": "Identifies locally abnormal events relative to neighboring device behavior.",
                "active": ml_engine.lof is not None,
            },
            {
                "id": "random_forest",
                "name": "Random Forest Classifier",
                "type": "Supervised Ensemble Classifier",
                "role": "Classifies suspicious patterns when labelled training records are available.",
                "active": ml_engine.random_forest is not None,
            },
            {
                "id": "statistical_anomaly",
                "name": "Statistical Z-Score & Burst Detector",
                "type": "Parametric & Temporal Baseline",
                "role": "Flags extreme transfer volumes, auth failure streaks, and unusual-hour timing.",
                "active": True,
            },
            {
                "id": "autoencoder",
                "name": "Neural Bottleneck Autoencoder (MLP)",
                "type": "Deep Learning Reconstruction Error",
                "role": "Detects nonlinear behavioral drift via reconstruction MSE when >=40 samples exist.",
                "active": ml_engine.autoencoder is not None,
            },
        ],
        "recent_runs": [
            {
                "run_uid": r.run_uid,
                "algorithm": r.algorithm,
                "status": r.status,
                "training_samples": r.training_samples,
                "contamination": r.contamination,
                "metrics": r.metrics,
                "trained_by": r.trained_by,
                "trained_at": r.trained_at.isoformat(),
            }
            for r in runs
        ],
    }


@router.post("/train")
def train_ml_models(
    payload: MLTrainRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(["admin", "investigator"])),
):
    """Retrain ML models using persisted database events and analyst feedback labels."""
    db_events = db.query(ForensicEvent).order_by(ForensicEvent.event_timestamp.asc()).all()
    if len(db_events) < 15:
        raise HTTPException(
            status_code=400,
            detail=f"At least 15 stored forensic events are needed for retraining (currently {len(db_events)}). Upload an offline dataset first.",
        )

    event_dicts = []
    y_vals = []
    has_feedback = False
    for ev in db_events:
        event_dicts.append(
            {
                "event_timestamp": ev.event_timestamp,
                "device_id": ev.device_id,
                "device_type": ev.device_type,
                "event_type": ev.event_type,
                "auth_status": ev.auth_status,
                "bluetooth_mac": ev.bluetooth_mac,
                "bluetooth_event": ev.bluetooth_event,
                "data_volume_bytes": ev.data_volume_bytes,
                "connection_status": ev.connection_status,
            }
        )
        if ev.investigation_status == "Confirmed Suspicious":
            y_vals.append(1)
            has_feedback = True
        elif ev.investigation_status == "False Positive":
            y_vals.append(0)
            has_feedback = True
        else:
            y_vals.append(1 if ev.is_suspicious else 0)

    X, _ = extract_feature_matrix(event_dicts)
    y_arr = np.asarray(y_vals, dtype=int) if (has_feedback and len(set(y_vals)) > 1) else None
    meta = ml_engine.train(
        X,
        y_arr,
        contamination=payload.contamination,
        enable_autoencoder=payload.enable_autoencoder,
        source_tag="db_retrain_with_feedback" if y_arr is not None else "db_retrain_unsupervised",
    )

    run_uid = f"ML-{datetime.now(timezone.utc).strftime('%Y%m%d')}-{uuid.uuid4().hex[:6].upper()}"
    run = MLModelRun(
        run_uid=run_uid,
        algorithm="Ensemble (IF + LOF + RF + Stat + AE)",
        status=meta["status"],
        training_samples=meta["training_samples"],
        contamination=meta["contamination"],
        metrics=meta.get("last_metrics"),
        feature_importances=meta.get("feature_importances"),
        trained_by=current_user.username,
    )
    db.add(run)
    db.commit()

    record_audit(
        db,
        actor=current_user.username,
        role=current_user.role,
        action="ML_MODELS_RETRAINED",
        resource_type="ml_engine",
        resource_id=run_uid,
        details=f"Samples={meta['training_samples']}, Contamination={payload.contamination}",
    )
    return {"run_uid": run_uid, "metadata": meta}


@router.post("/evaluate")
async def evaluate_labelled_dataset(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(["admin", "investigator"])),
):
    """Evaluate ML models against a labelled CSV/JSON test dataset (Precision, Recall, F1, FPR)."""
    content = await file.read()
    safe_name, _ = validate_uploaded_file(file.filename or "eval.csv", content)
    raw_records, detected_columns = extract_raw_records(safe_name, content)
    normalized, prep_stats = normalize_records(raw_records, detected_columns)

    labelled = [e for e in normalized if e.get("label") in (0, 1)]
    if len(labelled) < 10 or len({e["label"] for e in labelled}) < 2:
        raise HTTPException(
            status_code=400,
            detail="Dataset must include a ground-truth 'label' column with both normal (0) and suspicious (1) classes.",
        )

    _, metrics = ml_engine.score_events(
        labelled,
        sensitivity_threshold=0.52,
        retrain_unsupervised_on_batch=True,
    )

    run_uid = f"EVAL-{datetime.now(timezone.utc).strftime('%Y%m%d')}-{uuid.uuid4().hex[:6].upper()}"
    run = MLModelRun(
        run_uid=run_uid,
        algorithm="Ensemble Evaluation",
        status="EVALUATED",
        training_samples=len(labelled),
        contamination=ml_engine.contamination,
        metrics=metrics,
        feature_importances=ml_engine.metadata.get("feature_importances"),
        trained_by=current_user.username,
    )
    db.add(run)
    db.commit()

    record_audit(
        db,
        actor=current_user.username,
        role=current_user.role,
        action="ML_MODEL_EVALUATED",
        resource_type="ml_engine",
        resource_id=run_uid,
        details=f"File={safe_name}, F1={metrics.get('f1_score') if metrics else 'N/A'}",
    )

    return {
        "run_uid": run_uid,
        "filename": safe_name,
        "preprocessing": prep_stats,
        "metrics": metrics,
        "feature_importances": ml_engine.metadata.get("feature_importances", {}),
    }
