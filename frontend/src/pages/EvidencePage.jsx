import React, { useEffect, useState } from "react";
import { CheckCircle2, Download, ShieldAlert, ShieldCheck } from "lucide-react";
import { apiRequest, downloadAuthenticatedFile } from "../api/client";

export default function EvidencePage() {
  const [files, setFiles] = useState([]);
  const [logs, setLogs] = useState([]);
  const [verifyBanner, setVerifyBanner] = useState(null);

  const loadData = async () => {
    const [evRes, logRes] = await Promise.all([apiRequest("/evidence"), apiRequest("/audit-logs?limit=50")]);
    setFiles(evRes.evidence_files || []);
    setLogs(logRes.audit_logs || []);
  };

  useEffect(() => {
    loadData();
  }, []);

  const handleVerify = async (evidenceUid) => {
    const res = await apiRequest(`/evidence/${evidenceUid}/verify`, { method: "POST" });
    setVerifyBanner(res);
    await loadData();
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold text-slate-100">Forensic Evidence Vault &amp; Audit Trail</h1>
        <p className="text-xs text-slate-400 mt-0.5">
          Immutable original file preservation, cryptographic SHA-256 verification, and chain-of-custody audit logs
        </p>
      </div>

      {verifyBanner && (
        <div
          className={`p-4 rounded-xl border text-xs flex items-center gap-3 ${
            verifyBanner.verified
              ? "bg-emerald-950/40 border-emerald-700/60 text-emerald-200"
              : "bg-red-950/50 border-red-700 text-red-200"
          }`}
        >
          {verifyBanner.verified ? (
            <CheckCircle2 className="w-5 h-5 text-emerald-400 shrink-0" />
          ) : (
            <ShieldAlert className="w-5 h-5 text-red-400 shrink-0" />
          )}
          <div className="font-mono break-all">
            {verifyBanner.evidence_uid}: Integrity <b>{verifyBanner.integrity_status}</b> — Expected SHA-256:{" "}
            {verifyBanner.expected_sha256}
          </div>
        </div>
      )}

      {/* Evidence Files */}
      <div className="bg-[#0B1120] border border-slate-800 rounded-xl p-5">
        <h2 className="text-sm font-semibold mb-3 flex items-center gap-2">
          <ShieldCheck className="w-4 h-4 text-cyan-400" />
          Preserved Evidence Files ({files.length})
        </h2>
        {files.length === 0 ? (
          <p className="text-xs text-slate-400">No evidence files uploaded yet.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-xs text-left">
              <thead className="text-slate-400 border-b border-slate-800">
                <tr>
                  <th className="py-2 pr-3">Evidence ID</th>
                  <th className="py-2 pr-3">Original Filename</th>
                  <th className="py-2 pr-3">Size</th>
                  <th className="py-2 pr-3">SHA-256 Digest</th>
                  <th className="py-2 pr-3">Uploaded By</th>
                  <th className="py-2 pr-3">Integrity</th>
                  <th className="py-2">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {files.map((f) => (
                  <tr key={f.evidence_uid}>
                    <td className="py-2.5 pr-3 font-mono text-cyan-300">{f.evidence_uid}</td>
                    <td className="py-2.5 pr-3 font-medium">{f.original_filename}</td>
                    <td className="py-2.5 pr-3 font-mono">{(f.file_size_bytes / 1024).toFixed(1)} KB</td>
                    <td className="py-2.5 pr-3 font-mono text-[11px] text-slate-400 max-w-[220px] truncate" title={f.sha256_hash}>
                      {f.sha256_hash}
                    </td>
                    <td className="py-2.5 pr-3">{f.uploaded_by}</td>
                    <td className="py-2.5 pr-3 font-mono text-emerald-400">{f.integrity_status}</td>
                    <td className="py-2.5 flex items-center gap-2">
                      <button
                        onClick={() => handleVerify(f.evidence_uid)}
                        className="px-2.5 py-1 rounded bg-cyan-700/80 hover:bg-cyan-600 text-white"
                      >
                        Verify SHA-256
                      </button>
                      <button
                        onClick={() => downloadAuthenticatedFile(`/evidence/${f.evidence_uid}/download`, f.original_filename)}
                        className="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-200 flex items-center gap-1"
                      >
                        <Download className="w-3 h-3" />
                        Original
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Audit Logs */}
      <div className="bg-[#0B1120] border border-slate-800 rounded-xl p-5">
        <h2 className="text-sm font-semibold mb-3">Forensic Audit Log</h2>
        <div className="overflow-x-auto max-h-80">
          <table className="w-full text-xs text-left">
            <thead className="text-slate-400 border-b border-slate-800">
              <tr>
                <th className="py-2 pr-3">Timestamp</th>
                <th className="py-2 pr-3">Actor</th>
                <th className="py-2 pr-3">Action</th>
                <th className="py-2 pr-3">Resource</th>
                <th className="py-2 pr-3">Status</th>
                <th className="py-2">Details</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {logs.map((log) => (
                <tr key={log.id}>
                  <td className="py-2 pr-3 font-mono text-slate-400">{log.timestamp.slice(0, 19)}</td>
                  <td className="py-2 pr-3 font-mono text-cyan-300">{log.actor} ({log.role})</td>
                  <td className="py-2 pr-3 font-mono">{log.action}</td>
                  <td className="py-2 pr-3 font-mono text-slate-300">{log.resource_id || log.resource_type}</td>
                  <td className="py-2 pr-3 font-mono text-emerald-400">{log.status}</td>
                  <td className="py-2 text-slate-400">{log.details}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
