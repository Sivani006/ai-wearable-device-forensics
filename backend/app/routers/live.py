"""Option 2: Real Device Live Analysis module (modular adapters, strict no-fake-data policy)."""

import json
import uuid
from datetime import datetime, timezone
from typing import Dict, List

from fastapi import APIRouter, Depends, HTTPException, WebSocket, WebSocketDisconnect
from sqlalchemy.orm import Session

from app.database import get_db
from app.ml.anomaly_engine import ml_engine
from app.models import ForensicEvent, Investigation, LiveDeviceSession, SystemSetting, User
from app.schemas import LiveBatchIngestRequest, LiveConnectRequest
from app.security import get_current_user, require_roles
from app.services.audit_service import record_audit
from app.services.live_adapters import adapter_registry
from app.services.parser_service import parse_timestamp

router = APIRouter(prefix="/api/live", tags=["Live Device Analysis"])


class LiveSocketManager:
    def __init__(self) -> None:
        self.connections: Dict[str, List[WebSocket]] = {}

    async def connect(self, session_uid: str, websocket: WebSocket) -> None:
        await websocket.accept()
        self.connections.setdefault(session_uid, []).append(websocket)

    def disconnect(self, session_uid: str, websocket: WebSocket) -> None:
        if session_uid in self.connections and websocket in self.connections[session_uid]:
            self.connections[session_uid].remove(websocket)

    async def broadcast(self, session_uid: str, payload: dict) -> None:
        for ws in list(self.connections.get(session_uid, [])):
            try:
                await ws.send_json(payload)
            except Exception:
                self.disconnect(session_uid, ws)


ws_manager = LiveSocketManager()


def _get_threshold(db: Session) -> float:
    setting = db.query(SystemSetting).filter(SystemSetting.key == "ml_config").first()
    if setting and isinstance(setting.value, dict):
        return float(setting.value.get("sensitivity_threshold", 0.52))
    return 0.52


@router.get("/adapters")
def list_supported_adapters(_user: User = Depends(get_current_user)):
    """Return modular wearable adapters with real-time environment capability checks."""
    return {"adapters": adapter_registry.list_capabilities()}


@router.get("/sessions")
def list_live_sessions(
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
):
    sessions = db.query(LiveDeviceSession).order_by(LiveDeviceSession.connected_at.desc()).limit(25).all()
    return {
        "sessions": [
            {
                "session_uid": s.session_uid,
                "adapter_id": s.adapter_id,
                "device_name": s.device_name,
                "device_identifier": s.device_identifier,
                "transport": s.transport,
                "authorization_granted": s.authorization_granted,
                "connection_status": s.connection_status,
                "data_collection_status": s.data_collection_status,
                "events_received": s.events_received,
                "suspicious_detected": s.suspicious_detected,
                "connected_at": s.connected_at.isoformat(),
                "disconnected_at": s.disconnected_at.isoformat() if s.disconnected_at else None,
            }
            for s in sessions
        ]
    }


@router.post("/connect")
def connect_live_device(
    payload: LiveConnectRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(["admin", "investigator"])),
):
    """Attempt authorized connection to a real wearable interface. Never fakes success."""
    adapter = adapter_registry.get(payload.adapter_id)
    if not adapter:
        raise HTTPException(status_code=404, detail=f"Unknown adapter '{payload.adapter_id}'.")

    result = adapter.authorize_and_connect(
        authorization_granted=payload.authorization_granted,
        device_name=payload.device_name,
        device_identifier=payload.device_identifier,
        credentials=payload.credentials,
    )

    if not result.get("connected"):
        record_audit(
            db,
            actor=current_user.username,
            role=current_user.role,
            action="LIVE_DEVICE_CONNECT_UNAVAILABLE",
            resource_type="live_adapter",
            resource_id=payload.adapter_id,
            details=result.get("reason"),
            status="BLOCKED",
        )
        raise HTTPException(
            status_code=409,
            detail={
                "connected": False,
                "adapter_id": payload.adapter_id,
                "reason": result.get("reason", "Device or API is unsupported or unauthorized."),
                "use_offline_alternative": True,
                "offline_route": "/offline-analysis",
            },
        )

    inv_uid = f"INV-LIVE-{datetime.now(timezone.utc).strftime('%Y%m%d')}-{uuid.uuid4().hex[:6].upper()}"
    investigation = Investigation(
        investigation_uid=inv_uid,
        title=f"Live Session: {result['device_name']}",
        mode="LIVE_DEVICE",
        source_name=f"{adapter.name} ({result['device_identifier']})",
        adapter_id=adapter.adapter_id,
        analyst_username=current_user.username,
        status="ACTIVE_STREAM",
        models_used=["Isolation Forest", "Local Outlier Factor", "Random Forest", "Statistical Anomaly"],
        summary="Live authorized wearable stream active; awaiting real device events.",
    )
    db.add(investigation)
    db.commit()
    db.refresh(investigation)

    session_uid = f"LIVE-{uuid.uuid4().hex[:10].upper()}"
    session = LiveDeviceSession(
        session_uid=session_uid,
        adapter_id=adapter.adapter_id,
        device_name=result["device_name"],
        device_identifier=result["device_identifier"],
        transport=adapter.transport,
        authorization_granted=True,
        connection_status="CONNECTED",
        data_collection_status=result.get("data_collection_status", "CONNECTED"),
        investigation_id=investigation.id,
        session_metadata=result.get("metadata"),
        started_by=current_user.username,
    )
    db.add(session)
    db.commit()
    db.refresh(session)

    record_audit(
        db,
        actor=current_user.username,
        role=current_user.role,
        action="LIVE_DEVICE_CONNECTED",
        resource_type="live_session",
        resource_id=session_uid,
        details=f"Adapter={adapter.adapter_id}, Device={session.device_name} ({session.device_identifier})",
    )

    return {
        "connected": True,
        "session_uid": session.session_uid,
        "investigation_uid": investigation.investigation_uid,
        "device_name": session.device_name,
        "device_identifier": session.device_identifier,
        "transport": session.transport,
        "connection_status": session.connection_status,
        "data_collection_status": session.data_collection_status,
    }


@router.post("/ingest")
async def ingest_live_events(
    payload: LiveBatchIngestRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(["admin", "investigator"])),
):
    """Ingest real events from an authorized BLE/USB/Companion stream and run real-time ML scoring."""
    session = (
        db.query(LiveDeviceSession)
        .filter(LiveDeviceSession.session_uid == payload.session_uid)
        .first()
    )
    if not session:
        raise HTTPException(status_code=404, detail="Live device session not found.")
    if session.connection_status != "CONNECTED":
        raise HTTPException(status_code=409, detail="Live session is disconnected.")

    investigation = db.query(Investigation).filter(Investigation.id == session.investigation_id).first()
    if not investigation:
        raise HTTPException(status_code=404, detail="Associated investigation record missing.")

    normalized = []
    for idx, ev in enumerate(payload.events):
        normalized.append(
            {
                "source_record_index": session.events_received + idx + 1,
                "event_timestamp": parse_timestamp(ev.timestamp),
                "device_id": ev.device_id,
                "device_type": ev.device_type or session.transport,
                "event_type": ev.event_type.upper(),
                "auth_status": ev.auth_status.upper() if ev.auth_status else None,
                "bluetooth_mac": ev.bluetooth_mac.upper() if ev.bluetooth_mac else None,
                "bluetooth_event": ev.bluetooth_event.upper() if ev.bluetooth_event else None,
                "data_volume_bytes": float(ev.data_volume_bytes or 0.0),
                "connection_status": (ev.connection_status or "SUCCESS").upper(),
                "ip_or_gateway": ev.ip_or_gateway,
                "label": None,
                "raw_record": json.dumps(ev.raw_payload or ev.model_dump(), default=str),
            }
        )

    scored, _ = ml_engine.score_events(
        normalized,
        sensitivity_threshold=_get_threshold(db),
        retrain_unsupervised_on_batch=False,
    )

    saved_events = []
    suspicious_new = 0
    critical_new = 0
    for item in scored:
        if item["is_suspicious"]:
            suspicious_new += 1
            if item["severity"] == "Critical":
                critical_new += 1
        db_ev = ForensicEvent(
            event_uid=f"EVT-{uuid.uuid4().hex[:12].upper()}",
            investigation_id=investigation.id,
            source_record_index=item["source_record_index"],
            event_timestamp=item["event_timestamp"],
            device_id=item["device_id"],
            device_type=item["device_type"],
            event_type=item["event_type"],
            auth_status=item["auth_status"],
            bluetooth_mac=item["bluetooth_mac"],
            bluetooth_event=item["bluetooth_event"],
            data_volume_bytes=item["data_volume_bytes"],
            connection_status=item["connection_status"],
            ip_or_gateway=item["ip_or_gateway"],
            raw_record=item["raw_record"],
            is_suspicious=item["is_suspicious"],
            anomaly_score=item["anomaly_score"],
            confidence=item["confidence"],
            severity=item["severity"],
            detection_algorithm=item["detection_algorithm"],
            algorithm_scores=item["algorithm_scores"],
            reason_for_detection=item["reason_for_detection"],
            explainability=item["explainability"],
            investigation_status="Open" if item["is_suspicious"] else "Closed",
        )
        db.add(db_ev)
        saved_events.append(db_ev)

    session.events_received += len(scored)
    session.suspicious_detected += suspicious_new
    session.data_collection_status = "RECEIVING_LIVE_EVENTS"

    investigation.total_events += len(scored)
    investigation.suspicious_events += suspicious_new
    investigation.normal_events = max(0, investigation.total_events - investigation.suspicious_events)
    investigation.critical_alerts += critical_new
    investigation.summary = (
        f"Live stream processed {investigation.total_events} real event(s); "
        f"{investigation.suspicious_events} flagged as suspicious."
    )

    db.commit()

    response_events = [
        {
            "event_uid": e.event_uid,
            "event_timestamp": e.event_timestamp.isoformat(),
            "device_id": e.device_id,
            "event_type": e.event_type,
            "is_suspicious": e.is_suspicious,
            "anomaly_score": e.anomaly_score,
            "severity": e.severity,
            "detection_algorithm": e.detection_algorithm,
            "reason_for_detection": e.reason_for_detection,
            "raw_record": e.raw_record,
        }
        for e in saved_events
    ]

    await ws_manager.broadcast(
        session.session_uid,
        {"type": "LIVE_EVENTS", "session_uid": session.session_uid, "events": response_events},
    )

    return {
        "ingested": len(response_events),
        "suspicious_detected": suspicious_new,
        "events": response_events,
    }


@router.post("/poll/{session_uid}")
async def poll_adapter_events(
    session_uid: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(["admin", "investigator"])),
):
    """Trigger an authorized server-side poll (for USB ADB / API adapters that support polling)."""
    session = db.query(LiveDeviceSession).filter(LiveDeviceSession.session_uid == session_uid).first()
    if not session:
        raise HTTPException(status_code=404, detail="Live session not found.")
    if session.connection_status != "CONNECTED":
        raise HTTPException(status_code=409, detail="Session is disconnected.")

    adapter = adapter_registry.get(session.adapter_id)
    if not adapter:
        raise HTTPException(status_code=404, detail="Adapter not found.")

    raw_events = adapter.collect_events(session.session_metadata or {})
    if not raw_events:
        return {"polled": 0, "message": "No new real events available from adapter.", "events": []}

    batch = LiveBatchIngestRequest(
        session_uid=session_uid,
        events=[
            {
                "timestamp": ev.get("timestamp"),
                "device_id": ev.get("device_id", session.device_identifier),
                "device_type": ev.get("device_type", session.transport),
                "event_type": ev.get("event_type", "SYSTEM_ACTIVITY"),
                "data_volume_bytes": ev.get("data_volume_bytes", 0.0),
                "connection_status": ev.get("connection_status", "SUCCESS"),
                "raw_payload": ev.get("raw_payload"),
            }
            for ev in raw_events
        ],
    )
    return await ingest_live_events(batch, db=db, current_user=current_user)


@router.post("/disconnect/{session_uid}")
def disconnect_live_device(
    session_uid: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(["admin", "investigator"])),
):
    session = db.query(LiveDeviceSession).filter(LiveDeviceSession.session_uid == session_uid).first()
    if not session:
        raise HTTPException(status_code=404, detail="Live device session not found.")

    session.connection_status = "DISCONNECTED"
    session.data_collection_status = "STOPPED"
    session.disconnected_at = datetime.now(timezone.utc)

    if session.investigation_id:
        inv = db.query(Investigation).filter(Investigation.id == session.investigation_id).first()
        if inv:
            inv.status = "COMPLETED"
            inv.completed_at = datetime.now(timezone.utc)

    db.commit()
    record_audit(
        db,
        actor=current_user.username,
        role=current_user.role,
        action="LIVE_DEVICE_DISCONNECTED",
        resource_type="live_session",
        resource_id=session_uid,
        details=f"Disconnected {session.device_name}; events_received={session.events_received}",
    )
    return {"disconnected": True, "session_uid": session_uid, "status": "DISCONNECTED"}


@router.websocket("/ws/{session_uid}")
async def live_stream_ws(websocket: WebSocket, session_uid: str):
    await ws_manager.connect(session_uid, websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        ws_manager.disconnect(session_uid, websocket)
