"""Real-time cybersecurity dashboard metrics computed strictly from persisted DB records."""

from collections import Counter, defaultdict
from fastapi import APIRouter, Depends
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.database import get_db
from app.ml.anomaly_engine import ml_engine
from app.models import EvidenceFile, ForensicEvent, Investigation, LiveDeviceSession, User
from app.security import get_current_user

router = APIRouter(prefix="/api/dashboard", tags=["Dashboard"])


@router.get("/summary")
def get_dashboard_summary(
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
):
    total_files = db.query(func.count(EvidenceFile.id)).scalar() or 0
    total_events = db.query(func.count(ForensicEvent.id)).scalar() or 0
    suspicious_count = (
        db.query(func.count(ForensicEvent.id)).filter(ForensicEvent.is_suspicious.is_(True)).scalar() or 0
    )
    normal_count = max(0, total_events - suspicious_count)
    critical_alerts = (
        db.query(func.count(ForensicEvent.id))
        .filter(ForensicEvent.severity == "Critical", ForensicEvent.is_suspicious.is_(True))
        .scalar()
        or 0
    )
    total_devices = db.query(func.count(func.distinct(ForensicEvent.device_id))).scalar() or 0
    anomaly_pct = round((suspicious_count / total_events) * 100.0, 2) if total_events > 0 else 0.0

    # Active live device status
    active_sessions = (
        db.query(LiveDeviceSession)
        .filter(LiveDeviceSession.connection_status == "CONNECTED")
        .order_by(LiveDeviceSession.connected_at.desc())
        .all()
    )

    recent_investigations = (
        db.query(Investigation).order_by(Investigation.started_at.desc()).limit(6).all()
    )

    # Chart data computed from actual stored events
    events = db.query(ForensicEvent).order_by(ForensicEvent.event_timestamp.asc()).all()

    # 1. Anomaly score distribution (10 bins: 0.0-0.1 .. 0.9-1.0)
    bins = [0] * 10
    severity_counter = Counter({"Low": 0, "Medium": 0, "High": 0, "Critical": 0})
    timeline_buckets = defaultdict(lambda: {"normal": 0, "suspicious": 0})
    device_patterns = defaultdict(lambda: {"normal": 0, "suspicious": 0, "total": 0})

    for ev in events:
        idx = min(9, max(0, int(ev.anomaly_score * 10)))
        bins[idx] += 1

        if ev.is_suspicious and ev.severity in severity_counter:
            severity_counter[ev.severity] += 1

        day_key = ev.event_timestamp.strftime("%Y-%m-%d %H:00")
        if ev.is_suspicious:
            timeline_buckets[day_key]["suspicious"] += 1
        else:
            timeline_buckets[day_key]["normal"] += 1

        dev = device_patterns[ev.device_id]
        dev["total"] += 1
        if ev.is_suspicious:
            dev["suspicious"] += 1
        else:
            dev["normal"] += 1

    anomaly_distribution = [
        {"range": f"{i/10:.1f}-{(i+1)/10:.1f}", "count": bins[i]} for i in range(10)
    ]

    suspicious_over_time = [
        {"timestamp": k, "normal": v["normal"], "suspicious": v["suspicious"]}
        for k, v in sorted(timeline_buckets.items())[-24:]
    ]

    threat_severity_distribution = [
        {"severity": sev, "count": severity_counter[sev]}
        for sev in ("Low", "Medium", "High", "Critical")
    ]

    top_devices = sorted(
        [{"device_id": dev, **vals} for dev, vals in device_patterns.items()],
        key=lambda d: d["total"],
        reverse=True,
    )[:8]

    return {
        "kpis": {
            "total_devices_analysed": total_devices,
            "total_files_uploaded": total_files,
            "total_events_analysed": total_events,
            "normal_activities": normal_count,
            "suspicious_activities": suspicious_count,
            "critical_alerts": critical_alerts,
            "anomaly_detection_percentage": anomaly_pct,
        },
        "device_connection_status": {
            "active_connections": len(active_sessions),
            "status": "CONNECTED" if active_sessions else "NO_ACTIVE_DEVICE",
            "sessions": [
                {
                    "session_uid": s.session_uid,
                    "device_name": s.device_name,
                    "adapter_id": s.adapter_id,
                    "data_collection_status": s.data_collection_status,
                    "events_received": s.events_received,
                }
                for s in active_sessions
            ],
        },
        "ml_model_status": {
            "status": ml_engine.metadata.get("status", "READY"),
            "last_trained_at": ml_engine.metadata.get("last_trained_at"),
            "training_samples": ml_engine.metadata.get("training_samples", 0),
            "autoencoder_enabled": ml_engine.metadata.get("autoencoder_enabled", False),
            "algorithms": [
                "Isolation Forest",
                "Local Outlier Factor",
                "Random Forest",
                "Statistical Anomaly",
                *(["Autoencoder"] if ml_engine.metadata.get("autoencoder_enabled") else []),
            ],
            "last_metrics": ml_engine.metadata.get("last_metrics"),
        },
        "recent_investigations": [
            {
                "investigation_uid": inv.investigation_uid,
                "title": inv.title,
                "mode": inv.mode,
                "source_name": inv.source_name,
                "total_events": inv.total_events,
                "suspicious_events": inv.suspicious_events,
                "critical_alerts": inv.critical_alerts,
                "status": inv.status,
                "started_at": inv.started_at.isoformat() if inv.started_at else None,
            }
            for inv in recent_investigations
        ],
        "charts": {
            "normal_vs_suspicious": [
                {"name": "Normal", "value": normal_count},
                {"name": "Suspicious", "value": suspicious_count},
            ],
            "anomaly_distribution": anomaly_distribution,
            "suspicious_over_time": suspicious_over_time,
            "threat_severity_distribution": threat_severity_distribution,
            "device_activity_patterns": top_devices,
        },
    }
