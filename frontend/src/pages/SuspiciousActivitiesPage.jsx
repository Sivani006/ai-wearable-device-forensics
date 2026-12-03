import React, { useEffect, useState } from "react";
import { AlertTriangle, Eye, Filter, X } from "lucide-react";
import { apiRequest } from "../api/client";
import SeverityBadge from "../components/SeverityBadge";

export default function SuspiciousActivitiesPage() {
  const [events, setEvents] = useState([]);
  const [facets, setFacets] = useState({ devices: [], event_types: [], severities: [], statuses: [] });
  const [filters, setFilters] = useState({
    device_id: "",
    severity: "",
    event_type: "",
    status: "",
    date_from: "",
    date_to: "",
  });
  const [selected, setSelected] = useState(null);
  const [triageStatus, setTriageStatus] = useState("Under Investigation");
  const [triageNotes, setTriageNotes] = useState("");
  const [loading, setLoading] = useState(true);
  const [message, setMessage] = useState("");

  const fetchEvents = async () => {
    setLoading(true);
    try {
      const params = new URLSearchParams();
      Object.entries(filters).forEach(([k, v]) => {
        if (v) params.set(k, v);
      });
      const res = await apiRequest(`/events/suspicious?${params.toString()}`);
      setEvents(res.events || []);
      if (res.facets) setFacets(res.facets);
    } catch (err) {
      setMessage(err.message);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchEvents();
  }, []);

  const openInspector = (ev) => {
    setSelected(ev);
    setTriageStatus(ev.investigation_status || "Open");
    setTriageNotes(ev.analyst_notes || "");
  };

  const handleSaveTriage = async () => {
    if (!selected) return;
    try {
      const res = await apiRequest(`/events/${selected.event_uid}/status`, {
        method: "PATCH",
        body: JSON.stringify({
          investigation_status: triageStatus,
          analyst_notes: triageNotes,
        }),
      });
      setSelected(res.event);
      setMessage(`Updated ${selected.event_uid} -> ${triageStatus}`);
      await fetchEvents();
    } catch (err) {
      setMessage(err.message);
    }
  };

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-bold text-slate-100">Suspicious Activity Investigation</h1>
        <p className="text-xs text-slate-400 mt-0.5">
          Triage flagged wearable anomalies, inspect original source records, and manage false positives.
        </p>
      </div>

      {/* Filters */}
      <div className="bg-[#0B1120] border border-slate-800 rounded-xl p-4">
        <div className="flex items-center gap-2 text-xs font-semibold text-slate-300 mb-3">
          <Filter className="w-3.5 h-3.5 text-cyan-400" />
          Forensic Filters
        </div>
        <div className="grid grid-cols-2 md:grid-cols-6 gap-3 text-xs">
          <select
            value={filters.device_id}
            onChange={(e) => setFilters({ ...filters, device_id: e.target.value })}
            className="px-2.5 py-2 rounded-lg bg-[#060913] border border-slate-700 text-slate-200"
          >
            <option value="">All Devices</option>
            {facets.devices.map((d) => (
              <option key={d} value={d}>{d}</option>
            ))}
          </select>

          <select
            value={filters.severity}
            onChange={(e) => setFilters({ ...filters, severity: e.target.value })}
            className="px-2.5 py-2 rounded-lg bg-[#060913] border border-slate-700 text-slate-200"
          >
            <option value="">All Severities</option>
            {facets.severities.map((s) => (
              <option key={s} value={s}>{s}</option>
            ))}
          </select>

          <select
            value={filters.event_type}
            onChange={(e) => setFilters({ ...filters, event_type: e.target.value })}
            className="px-2.5 py-2 rounded-lg bg-[#060913] border border-slate-700 text-slate-200"
          >
            <option value="">All Event Types</option>
            {facets.event_types.map((t) => (
              <option key={t} value={t}>{t}</option>
            ))}
          </select>

          <select
            value={filters.status}
            onChange={(e) => setFilters({ ...filters, status: e.target.value })}
            className="px-2.5 py-2 rounded-lg bg-[#060913] border border-slate-700 text-slate-200"
          >
            <option value="">All Statuses</option>
            {facets.statuses.map((st) => (
              <option key={st} value={st}>{st}</option>
            ))}
          </select>

          <input
            type="date"
            value={filters.date_from}
            onChange={(e) => setFilters({ ...filters, date_from: e.target.value })}
            className="px-2.5 py-2 rounded-lg bg-[#060913] border border-slate-700 text-slate-200"
          />

          <div className="flex gap-2">
            <button
              onClick={fetchEvents}
              className="flex-1 px-3 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white font-semibold"
            >
              Apply
            </button>
            <button
              onClick={() => {
                setFilters({ device_id: "", severity: "", event_type: "", status: "", date_from: "", date_to: "" });
              }}
              className="px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300"
            >
              Reset
            </button>
          </div>
        </div>
      </div>

      {message && (
        <div className="p-3 rounded-lg bg-cyan-950/50 border border-cyan-800 text-xs text-cyan-200">{message}</div>
      )}

      {/* Table */}
      <div className="bg-[#0B1120] border border-slate-800 rounded-xl p-5">
        {loading ? (
          <div className="text-xs text-slate-400">Searching forensic findings...</div>
        ) : events.length === 0 ? (
          <div className="text-xs text-slate-400 flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 text-slate-500" />
            No suspicious events matched the current filters.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-xs text-left">
              <thead className="text-slate-400 border-b border-slate-800">
                <tr>
                  <th className="py-2 pr-3">Event ID</th>
                  <th className="py-2 pr-3">Device ID</th>
                  <th className="py-2 pr-3">Timestamp</th>
                  <th className="py-2 pr-3">Event Type</th>
                  <th className="py-2 pr-3">Score</th>
                  <th className="py-2 pr-3">Severity</th>
                  <th className="py-2 pr-3">Algorithm</th>
                  <th className="py-2 pr-3">Evidence</th>
                  <th className="py-2 pr-3">Status</th>
                  <th className="py-2">Inspect</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {events.map((ev) => (
                  <tr key={ev.event_uid} className="hover:bg-slate-900/60">
                    <td className="py-2.5 pr-3 font-mono text-cyan-300">{ev.event_uid}</td>
                    <td className="py-2.5 pr-3 font-mono">{ev.device_id}</td>
                    <td className="py-2.5 pr-3 font-mono text-slate-300">{ev.event_timestamp.slice(0, 19)}</td>
                    <td className="py-2.5 pr-3">{ev.event_type}</td>
                    <td className="py-2.5 pr-3 font-mono font-bold">{ev.anomaly_score.toFixed(3)}</td>
                    <td className="py-2.5 pr-3"><SeverityBadge severity={ev.severity} /></td>
                    <td className="py-2.5 pr-3 text-slate-300">{ev.detection_algorithm}</td>
                    <td className="py-2.5 pr-3 font-mono text-slate-400">
                      {ev.evidence_uid ? `${ev.evidence_uid} (#${ev.source_record_index})` : `#${ev.source_record_index}`}
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-amber-300">{ev.investigation_status}</td>
                    <td className="py-2.5">
                      <button
                        onClick={() => openInspector(ev)}
                        className="px-2.5 py-1 rounded bg-slate-800 hover:bg-cyan-600 text-slate-200 flex items-center gap-1"
                      >
                        <Eye className="w-3.5 h-3.5" />
                        Details
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Forensic Event Inspector Modal */}
      {selected && (
        <div className="fixed inset-0 z-50 bg-black/70 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="w-full max-w-2xl bg-[#0B1120] border border-slate-700 rounded-2xl p-6 space-y-4 max-h-[90vh] overflow-y-auto">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <div>
                <h2 className="text-base font-bold font-mono text-cyan-300">{selected.event_uid}</h2>
                <p className="text-xs text-slate-400">
                  Device: {selected.device_id} | Timestamp: {selected.event_timestamp}
                </p>
              </div>
              <button onClick={() => setSelected(null)} className="p-1.5 rounded-lg hover:bg-slate-800 text-slate-400">
                <X className="w-5 h-5" />
              </button>
            </div>

            <div className="p-3 rounded-lg bg-amber-950/30 border border-amber-700/50 text-xs text-amber-200">
              {selected.reason_for_detection}
            </div>

            {/* Algorithm Score Breakdown */}
            <div className="grid grid-cols-2 sm:grid-cols-3 gap-2 text-xs">
              {Object.entries(selected.algorithm_scores || {}).map(([algo, val]) => (
                <div key={algo} className="p-2.5 rounded-lg bg-slate-900 border border-slate-800">
                  <div className="text-slate-400 text-[11px]">{algo}</div>
                  <div className="font-mono font-bold text-cyan-300 mt-0.5">{Number(val).toFixed(3)}</div>
                </div>
              ))}
            </div>

            {/* Explainability Factors */}
            {selected.explainability?.length > 0 && (
              <div className="space-y-2">
                <div className="text-xs font-semibold text-slate-300">Explainable AI Contributing Factors</div>
                {selected.explainability.map((item) => (
                  <div key={item.factor} className="text-xs">
                    <div className="flex justify-between mb-1">
                      <span className="text-slate-300">{item.factor}</span>
                      <span className="font-mono text-cyan-400">{Math.round(item.impact * 100)}%</span>
                    </div>
                    <div className="h-1.5 rounded bg-slate-800 overflow-hidden">
                      <div
                        className="h-full bg-cyan-500"
                        style={{ width: `${Math.min(100, Math.round(item.impact * 100))}%` }}
                      />
                    </div>
                  </div>
                ))}
              </div>
            )}

            {/* Original Event Details */}
            <div>
              <div className="text-xs font-semibold text-slate-300 mb-1">
                Original Source Record (Record #{selected.source_record_index || "-"})
              </div>
              <pre className="p-3 rounded-lg bg-[#060913] border border-slate-800 text-[11px] font-mono text-slate-300 overflow-x-auto whitespace-pre-wrap">
                {selected.raw_record}
              </pre>
            </div>

            {/* Triage Workflow */}
            <div className="pt-3 border-t border-slate-800 space-y-3">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
                <div>
                  <label className="block text-slate-400 mb-1">Investigation Status</label>
                  <select
                    value={triageStatus}
                    onChange={(e) => setTriageStatus(e.target.value)}
                    className="w-full px-3 py-2 rounded-lg bg-[#060913] border border-slate-700 text-slate-100"
                  >
                    {["Open", "Under Investigation", "Confirmed Suspicious", "False Positive", "Closed"].map((st) => (
                      <option key={st} value={st}>{st}</option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="block text-slate-400 mb-1">Analyst Notes</label>
                  <input
                    type="text"
                    value={triageNotes}
                    onChange={(e) => setTriageNotes(e.target.value)}
                    placeholder="Document verification or false-positive rationale"
                    className="w-full px-3 py-2 rounded-lg bg-[#060913] border border-slate-700 text-slate-100"
                  />
                </div>
              </div>
              <div className="flex justify-end gap-2">
                <button
                  onClick={() => setSelected(null)}
                  className="px-4 py-2 rounded-lg bg-slate-800 text-xs text-slate-300"
                >
                  Close
                </button>
                <button
                  onClick={handleSaveTriage}
                  className="px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-xs font-semibold text-white"
                >
                  Save Triage Decision
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
