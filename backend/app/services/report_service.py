"""Forensic Investigation Report generation service (JSON, CSV, HTML Dossier)."""

import csv
import html
import io
import json
from datetime import datetime, timezone
from typing import List, Optional

from app.models import EvidenceFile, ForensicEvent, Investigation


def generate_json_report(
    investigation: Investigation,
    events: List[ForensicEvent],
    evidence: Optional[EvidenceFile],
    generated_by: str,
) -> str:
    suspicious = [e for e in events if e.is_suspicious]
    payload = {
        "report_title": "WearForensics AI — Digital Forensic Investigation Report",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "generated_by": generated_by,
        "disclaimer": (
            "Anomaly detections represent suspicious behavioral patterns requiring analyst investigation "
            "and do not constitute definitive proof of a cyberattack without corroborating evidence."
        ),
        "investigation": {
            "investigation_uid": investigation.investigation_uid,
            "title": investigation.title,
            "mode": investigation.mode,
            "source_name": investigation.source_name,
            "analyst": investigation.analyst_username,
            "started_at": investigation.started_at.isoformat() if investigation.started_at else None,
            "completed_at": investigation.completed_at.isoformat() if investigation.completed_at else None,
            "total_events": investigation.total_events,
            "normal_events": investigation.normal_events,
            "suspicious_events": investigation.suspicious_events,
            "critical_alerts": investigation.critical_alerts,
            "models_used": investigation.models_used,
            "summary": investigation.summary,
        },
        "evidence_metadata": (
            {
                "evidence_uid": evidence.evidence_uid,
                "original_filename": evidence.original_filename,
                "sha256_hash": evidence.sha256_hash,
                "file_size_bytes": evidence.file_size_bytes,
                "upload_timestamp": evidence.upload_timestamp.isoformat(),
                "integrity_status": evidence.integrity_status,
            }
            if evidence
            else None
        ),
        "suspicious_findings": [
            {
                "event_uid": ev.event_uid,
                "source_record_index": ev.source_record_index,
                "event_timestamp": ev.event_timestamp.isoformat(),
                "device_id": ev.device_id,
                "event_type": ev.event_type,
                "severity": ev.severity,
                "anomaly_score": ev.anomaly_score,
                "confidence": ev.confidence,
                "detection_algorithm": ev.detection_algorithm,
                "algorithm_scores": ev.algorithm_scores,
                "reason_for_detection": ev.reason_for_detection,
                "investigation_status": ev.investigation_status,
                "raw_record": ev.raw_record,
            }
            for ev in suspicious
        ],
    }
    return json.dumps(payload, indent=2)


def generate_csv_report(events: List[ForensicEvent]) -> str:
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(
        [
            "event_uid",
            "source_record_index",
            "event_timestamp",
            "device_id",
            "event_type",
            "auth_status",
            "bluetooth_mac",
            "bluetooth_event",
            "data_volume_bytes",
            "connection_status",
            "is_suspicious",
            "anomaly_score",
            "confidence",
            "severity",
            "detection_algorithm",
            "investigation_status",
            "reason_for_detection",
            "raw_record",
        ]
    )
    for ev in events:
        writer.writerow(
            [
                ev.event_uid,
                ev.source_record_index,
                ev.event_timestamp.isoformat(),
                ev.device_id,
                ev.event_type,
                ev.auth_status or "",
                ev.bluetooth_mac or "",
                ev.bluetooth_event or "",
                ev.data_volume_bytes,
                ev.connection_status or "",
                ev.is_suspicious,
                ev.anomaly_score,
                ev.confidence,
                ev.severity,
                ev.detection_algorithm or "",
                ev.investigation_status,
                ev.reason_for_detection or "",
                ev.raw_record,
            ]
        )
    return output.getvalue()


def generate_html_report(
    investigation: Investigation,
    events: List[ForensicEvent],
    evidence: Optional[EvidenceFile],
    generated_by: str,
) -> str:
    suspicious = [e for e in events if e.is_suspicious]
    rows_html = []
    for ev in suspicious[:250]:
        rows_html.append(
            f"""
            <tr>
              <td><code>{html.escape(ev.event_uid)}</code></td>
              <td>{html.escape(ev.event_timestamp.strftime('%Y-%m-%d %H:%M:%S UTC'))}</td>
              <td>{html.escape(ev.device_id)}</td>
              <td>{html.escape(ev.event_type)}</td>
              <td><span class="badge badge-{html.escape(ev.severity.lower())}">{html.escape(ev.severity)}</span></td>
              <td>{ev.anomaly_score:.3f}</td>
              <td>{html.escape(ev.detection_algorithm or '')}</td>
              <td>{html.escape(ev.reason_for_detection or '')}</td>
              <td>#{ev.source_record_index or '-'}</td>
            </tr>
            """
        )

    evidence_block = (
        f"""
        <section class="card">
          <h2>Chain of Custody &amp; Evidence Integrity</h2>
          <p><strong>Evidence ID:</strong> <code>{html.escape(evidence.evidence_uid)}</code></p>
          <p><strong>Original Filename:</strong> {html.escape(evidence.original_filename)} ({evidence.file_size_bytes:,} bytes)</p>
          <p><strong>SHA-256 Digest:</strong> <code>{html.escape(evidence.sha256_hash)}</code></p>
          <p><strong>Integrity Status:</strong> {html.escape(evidence.integrity_status)}</p>
          <p><strong>Upload Timestamp:</strong> {evidence.upload_timestamp.isoformat()}</p>
        </section>
        """
        if evidence
        else ""
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<title>Forensic Investigation Report - {html.escape(investigation.investigation_uid)}</title>
<style>
  body {{ font-family: 'Segoe UI', Arial, sans-serif; background: #0b1120; color: #e2e8f0; margin: 32px; line-height: 1.5; }}
  h1, h2 {{ color: #38bdf8; }}
  .header {{ border-bottom: 1px solid #1e293b; padding-bottom: 16px; margin-bottom: 24px; }}
  .grid {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin: 16px 0 24px; }}
  .stat {{ background: #111827; border: 1px solid #1e293b; border-radius: 8px; padding: 14px; }}
  .stat .label {{ font-size: 12px; color: #94a3b8; text-transform: uppercase; }}
  .stat .val {{ font-size: 24px; font-weight: 700; color: #f8fafc; margin-top: 4px; }}
  .card {{ background: #111827; border: 1px solid #1e293b; border-radius: 8px; padding: 18px; margin-bottom: 20px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 12px; }}
  th, td {{ border-bottom: 1px solid #1e293b; padding: 8px 10px; text-align: left; vertical-align: top; }}
  th {{ background: #0f172a; color: #94a3b8; text-transform: uppercase; font-size: 11px; }}
  code {{ background: #1e293b; padding: 2px 6px; border-radius: 4px; font-size: 11px; color: #7dd3fc; }}
  .badge {{ padding: 2px 8px; border-radius: 12px; font-weight: 600; font-size: 11px; }}
  .badge-critical {{ background: #7f1d1d; color: #fecaca; }}
  .badge-high {{ background: #7c2d12; color: #fed7aa; }}
  .badge-medium {{ background: #78350f; color: #fde68a; }}
  .badge-low {{ background: #1e3a8a; color: #bfdbfe; }}
  .notice {{ background: #0f172a; border-left: 4px solid #38bdf8; padding: 12px 16px; margin-bottom: 20px; font-size: 13px; color: #cbd5e1; }}
  @media print {{ body {{ background: #fff; color: #111; }} .card, .stat {{ background: #f8fafc; border-color: #cbd5e1; }} }}
</style>
</head>
<body>
  <div class="header">
    <h1>AI-Powered Wearable Device Forensics — Investigation Report</h1>
    <p><strong>Investigation ID:</strong> <code>{html.escape(investigation.investigation_uid)}</code> &nbsp;|&nbsp;
       <strong>Mode:</strong> {html.escape(investigation.mode)} &nbsp;|&nbsp;
       <strong>Generated:</strong> {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')} by {html.escape(generated_by)}</p>
  </div>

  <div class="notice">
    <strong>Forensic Interpretation Notice:</strong> Flagged items indicate statistically or behaviorally unusual patterns
    detected by machine learning models and require analyst verification. They are not definitive proof of a cyberattack.
  </div>

  <div class="grid">
    <div class="stat"><div class="label">Total Events</div><div class="val">{investigation.total_events}</div></div>
    <div class="stat"><div class="label">Normal Events</div><div class="val">{investigation.normal_events}</div></div>
    <div class="stat"><div class="label">Suspicious Events</div><div class="val">{investigation.suspicious_events}</div></div>
    <div class="stat"><div class="label">Critical Alerts</div><div class="val">{investigation.critical_alerts}</div></div>
  </div>

  {evidence_block}

  <section class="card">
    <h2>Suspicious Activity Findings ({len(suspicious)})</h2>
    <table>
      <thead>
        <tr>
          <th>Event ID</th><th>Timestamp</th><th>Device ID</th><th>Type</th>
          <th>Severity</th><th>Score</th><th>Algorithm</th><th>Detection Reason</th><th>Src</th>
        </tr>
      </thead>
      <tbody>
        {"".join(rows_html) if rows_html else '<tr><td colspan="9">No suspicious activities detected in this investigation.</td></tr>'}
      </tbody>
    </table>
  </section>
</body>
</html>"""
