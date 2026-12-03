import React, { useEffect, useState } from "react";
import { Download, FileText } from "lucide-react";
import { apiRequest, downloadAuthenticatedFile } from "../api/client";

export default function ReportsPage() {
  const [investigations, setInvestigations] = useState([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    apiRequest("/investigations")
      .then((res) => setInvestigations(res.investigations || []))
      .finally(() => setLoading(false));
  }, []);

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold text-slate-100">Forensic Investigation Reports</h1>
        <p className="text-xs text-slate-400 mt-0.5">
          Export court-ready HTML dossiers, machine-readable JSON evidence packages, or CSV event sheets.
        </p>
      </div>

      <div className="bg-[#0B1120] border border-slate-800 rounded-xl p-5">
        {loading ? (
          <div className="text-xs text-slate-400">Loading investigation records...</div>
        ) : investigations.length === 0 ? (
          <div className="text-xs text-slate-400">
            No investigations found. Run an Offline File Analysis or Live Device Session first.
          </div>
        ) : (
          <div className="space-y-3">
            {investigations.map((inv) => (
              <div
                key={inv.investigation_uid}
                className="p-4 rounded-xl bg-slate-900/60 border border-slate-800 flex flex-wrap items-center justify-between gap-4"
              >
                <div className="space-y-1">
                  <div className="flex items-center gap-2">
                    <FileText className="w-4 h-4 text-cyan-400" />
                    <span className="font-semibold text-sm text-slate-100">{inv.title}</span>
                    <span className="px-2 py-0.5 rounded bg-slate-800 text-[10px] font-mono text-cyan-300">
                      {inv.mode}
                    </span>
                  </div>
                  <div className="text-xs text-slate-400 font-mono">
                    {inv.investigation_uid} | Analyst: {inv.analyst_username} | Total: {inv.total_events} | Suspicious:{" "}
                    <span className="text-amber-400">{inv.suspicious_events}</span> | Critical:{" "}
                    <span className="text-red-400">{inv.critical_alerts}</span>
                  </div>
                  {inv.summary && <p className="text-xs text-slate-300">{inv.summary}</p>}
                </div>

                <div className="flex items-center gap-2">
                  {[
                    { fmt: "html", label: "HTML Dossier" },
                    { fmt: "json", label: "JSON Package" },
                    { fmt: "csv", label: "CSV Events" },
                  ].map(({ fmt, label }) => (
                    <button
                      key={fmt}
                      onClick={() =>
                        downloadAuthenticatedFile(
                          `/reports/${inv.investigation_uid}/export?format=${fmt}`,
                          `${inv.investigation_uid}_report.${fmt}`
                        )
                      }
                      className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-cyan-600 border border-slate-700 text-xs text-slate-200 flex items-center gap-1.5 transition-colors"
                    >
                      <Download className="w-3.5 h-3.5" />
                      {label}
                    </button>
                  ))}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
