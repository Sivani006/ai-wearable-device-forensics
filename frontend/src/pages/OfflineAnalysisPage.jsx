import React, { useState } from "react";
import { CheckCircle, Download, FileUp, Play, Shield, SlidersHorizontal } from "lucide-react";
import { apiRequest, downloadAuthenticatedFile } from "../api/client";
import SeverityBadge from "../components/SeverityBadge";

const STANDARD_FIELDS = [
  { key: "timestamp", label: "Timestamp" },
  { key: "device_id", label: "Device ID" },
  { key: "device_type", label: "Device Type" },
  { key: "event_type", label: "Event Type" },
  { key: "auth_status", label: "Auth Status" },
  { key: "bluetooth_mac", label: "Bluetooth MAC" },
  { key: "bluetooth_event", label: "Bluetooth Event" },
  { key: "data_volume_bytes", label: "Data Volume (Bytes)" },
  { key: "connection_status", label: "Connection Status" },
  { key: "ip_or_gateway", label: "IP / Gateway" },
  { key: "label", label: "Ground Truth Label (Optional)" },
];

export default function OfflineAnalysisPage() {
  const [file, setFile] = useState(null);
  const [title, setTitle] = useState("");
  const [notes, setNotes] = useState("");
  const [preview, setPreview] = useState(null);
  const [mapping, setMapping] = useState({});
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  const handleFileChange = async (selected) => {
    if (!selected) return;
    setFile(selected);
    setResult(null);
    setError("");
    setLoading(true);
    try {
      const form = new FormData();
      form.append("file", selected);
      const data = await apiRequest("/offline/preview", { method: "POST", body: form });
      setPreview(data);
      setMapping(data.suggested_mapping || {});
      if (!title) {
        setTitle(`Forensic Audit — ${selected.name}`);
      }
    } catch (err) {
      setPreview(null);
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  const handleRunAnalysis = async () => {
    if (!file) return;
    setLoading(true);
    setError("");
    try {
      const form = new FormData();
      form.append("file", file);
      form.append("title", title || `Offline Analysis: ${file.name}`);
      form.append("notes", notes);
      form.append("column_mapping_json", JSON.stringify(mapping));
      const res = await apiRequest("/offline/analyze", { method: "POST", body: form });
      setResult(res);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold text-slate-100">Option 1: Offline Forensic File Analysis</h1>
        <p className="text-xs text-slate-400 mt-0.5">
          Upload wearable .log, .csv, .txt, or .json files. Originals are preserved unmodified with SHA-256 verification.
        </p>
      </div>

      {/* Upload Box */}
      <div className="bg-[#0B1120] border border-slate-800 rounded-xl p-6 space-y-4">
        <label className="block border-2 border-dashed border-slate-700 hover:border-cyan-500/70 rounded-xl p-8 text-center cursor-pointer transition-colors bg-[#060913]/60">
          <FileUp className="w-8 h-8 text-cyan-400 mx-auto mb-2" />
          <div className="text-sm font-semibold text-slate-200">
            {file ? file.name : "Click to select a wearable forensic dataset (.csv, .log, .txt, .json)"}
          </div>
          <div className="text-xs text-slate-400 mt-1">
            Automatically detects columns, cleans records, and preserves an immutable SHA-256 copy
          </div>
          <input
            type="file"
            accept=".csv,.log,.txt,.json"
            className="hidden"
            onChange={(e) => handleFileChange(e.target.files?.[0])}
          />
        </label>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div>
            <label className="block text-xs text-slate-400 mb-1">Investigation Title</label>
            <input
              type="text"
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              placeholder="e.g., Smartwatch Night Sync Investigation"
              className="w-full px-3 py-2 rounded-lg bg-[#060913] border border-slate-700 text-sm text-slate-100"
            />
          </div>
          <div>
            <label className="block text-xs text-slate-400 mb-1">Chain-of-Custody Notes (Optional)</label>
            <input
              type="text"
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
              placeholder="Case # or acquisition source notes"
              className="w-full px-3 py-2 rounded-lg bg-[#060913] border border-slate-700 text-sm text-slate-100"
            />
          </div>
        </div>

        {error && (
          <div className="p-3 rounded-lg bg-red-950/60 border border-red-700/60 text-xs text-red-300">{error}</div>
        )}
      </div>

      {/* Column Mapping Preview */}
      {preview && (
        <div className="bg-[#0B1120] border border-slate-800 rounded-xl p-6 space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2">
              <SlidersHorizontal className="w-4 h-4 text-cyan-400" />
              <h2 className="text-sm font-semibold">
                Configurable Column Mapping ({preview.total_preview_rows} records detected)
              </h2>
            </div>
            <button
              onClick={handleRunAnalysis}
              disabled={loading}
              className="px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-xs font-semibold text-white flex items-center gap-2"
            >
              <Play className="w-3.5 h-3.5" />
              {loading ? "Running ML Engine..." : "Run AI/ML Forensic Analysis"}
            </button>
          </div>

          <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
            {STANDARD_FIELDS.map(({ key, label }) => (
              <div key={key}>
                <label className="block text-[11px] text-slate-400 mb-1">{label}</label>
                <select
                  value={mapping[key] || ""}
                  onChange={(e) => setMapping((prev) => ({ ...prev, [key]: e.target.value || null }))}
                  className="w-full px-2.5 py-1.5 rounded-lg bg-[#060913] border border-slate-700 text-xs text-slate-200"
                >
                  <option value="">(Auto / None)</option>
                  {preview.detected_columns.map((col) => (
                    <option key={col} value={col}>
                      {col}
                    </option>
                  ))}
                </select>
              </div>
            ))}
          </div>

          <div className="overflow-x-auto border border-slate-800 rounded-lg">
            <table className="w-full text-[11px] text-left">
              <thead className="bg-slate-900 text-slate-400">
                <tr>
                  {preview.detected_columns.slice(0, 8).map((c) => (
                    <th key={c} className="px-3 py-2 font-mono">{c}</th>
                  ))}
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {preview.sample_rows.slice(0, 4).map((row, idx) => (
                  <tr key={idx}>
                    {preview.detected_columns.slice(0, 8).map((c) => (
                      <td key={c} className="px-3 py-1.5 text-slate-300 font-mono truncate max-w-[160px]">
                        {String(row[c] ?? "")}
                      </td>
                    ))}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Analysis Output */}
      {result && (
        <div className="space-y-4">
          <div className="bg-[#0B1120] border border-emerald-800/60 rounded-xl p-6 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-2 text-emerald-400">
                <CheckCircle className="w-5 h-5" />
                <h2 className="text-base font-bold">Analysis Complete — {result.investigation.investigation_uid}</h2>
              </div>
              <div className="flex items-center gap-2">
                {["html", "json", "csv"].map((fmt) => (
                  <button
                    key={fmt}
                    onClick={() =>
                      downloadAuthenticatedFile(
                        `/reports/${result.investigation.investigation_uid}/export?format=${fmt}`,
                        `${result.investigation.investigation_uid}_report.${fmt}`
                      )
                    }
                    className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs text-slate-200 flex items-center gap-1"
                  >
                    <Download className="w-3.5 h-3.5 text-cyan-400" />
                    {fmt.toUpperCase()}
                  </button>
                ))}
              </div>
            </div>

            <div className="grid grid-cols-2 md:grid-cols-4 gap-3 text-xs">
              <div className="p-3 rounded-lg bg-slate-900/70 border border-slate-800">
                <div className="text-slate-400">Total Cleaned Events</div>
                <div className="text-lg font-bold font-mono mt-1">{result.investigation.total_events}</div>
              </div>
              <div className="p-3 rounded-lg bg-slate-900/70 border border-slate-800">
                <div className="text-slate-400">Suspicious Flagged</div>
                <div className="text-lg font-bold font-mono text-amber-400 mt-1">
                  {result.investigation.suspicious_events}
                </div>
              </div>
              <div className="p-3 rounded-lg bg-slate-900/70 border border-slate-800">
                <div className="text-slate-400">Critical Alerts</div>
                <div className="text-lg font-bold font-mono text-red-400 mt-1">
                  {result.investigation.critical_alerts}
                </div>
              </div>
              <div className="p-3 rounded-lg bg-slate-900/70 border border-slate-800">
                <div className="text-slate-400">Evidence Integrity</div>
                <div className="text-sm font-bold font-mono text-emerald-400 mt-1 flex items-center gap-1">
                  <Shield className="w-3.5 h-3.5" />
                  {result.evidence.integrity_status}
                </div>
              </div>
            </div>

            <div className="p-3 rounded-lg bg-[#060913] border border-slate-800 text-xs font-mono text-cyan-300 break-all">
              Evidence UID: {result.evidence.evidence_uid} | SHA-256: {result.evidence.sha256_hash}
            </div>

            {result.evaluation_metrics && (
              <div className="p-3 rounded-lg bg-purple-950/30 border border-purple-800/50 text-xs flex flex-wrap gap-5">
                <span className="font-semibold text-purple-300">Labelled Evaluation:</span>
                <span>Precision: <b>{result.evaluation_metrics.precision}</b></span>
                <span>Recall: <b>{result.evaluation_metrics.recall}</b></span>
                <span>F1-Score: <b>{result.evaluation_metrics.f1_score}</b></span>
                <span>FPR: <b>{result.evaluation_metrics.false_positive_rate}</b></span>
              </div>
            )}
          </div>

          {/* Flagged Suspicious Table */}
          <div className="bg-[#0B1120] border border-slate-800 rounded-xl p-5">
            <h3 className="text-sm font-semibold mb-3">
              Flagged Suspicious Events ({result.suspicious_events.length})
            </h3>
            <div className="overflow-x-auto">
              <table className="w-full text-xs text-left">
                <thead className="text-slate-400 border-b border-slate-800">
                  <tr>
                    <th className="py-2 pr-3">Event ID</th>
                    <th className="py-2 pr-3">Timestamp</th>
                    <th className="py-2 pr-3">Device</th>
                    <th className="py-2 pr-3">Severity</th>
                    <th className="py-2 pr-3">Score</th>
                    <th className="py-2 pr-3">Lead Algorithm</th>
                    <th className="py-2">Explainable Reason</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60">
                  {result.suspicious_events.map((ev) => (
                    <tr key={ev.event_uid} className="hover:bg-slate-900/50">
                      <td className="py-2.5 pr-3 font-mono text-cyan-300">{ev.event_uid}</td>
                      <td className="py-2.5 pr-3 font-mono text-slate-300">{ev.event_timestamp.slice(0, 19)}</td>
                      <td className="py-2.5 pr-3 font-mono">{ev.device_id}</td>
                      <td className="py-2.5 pr-3"><SeverityBadge severity={ev.severity} /></td>
                      <td className="py-2.5 pr-3 font-mono">{ev.anomaly_score.toFixed(3)}</td>
                      <td className="py-2.5 pr-3 text-slate-300">{ev.detection_algorithm}</td>
                      <td className="py-2.5 text-slate-300">{ev.reason_for_detection}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
