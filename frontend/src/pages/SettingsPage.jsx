import React, { useEffect, useState } from "react";
import { Database, Save, Sliders, Users } from "lucide-react";
import { apiRequest } from "../api/client";
import { useAuth } from "../context/AuthContext";

export default function SettingsPage() {
  const { user } = useAuth();
  const [config, setConfig] = useState(null);
  const [users, setUsers] = useState([]);
  const [msg, setMsg] = useState("");
  const [err, setErr] = useState("");

  useEffect(() => {
    apiRequest("/settings").then((res) => setConfig(res.settings));
    if (user?.role === "admin") {
      apiRequest("/auth/users").then(setUsers).catch(() => {});
    }
  }, [user]);

  const handleSave = async (e) => {
    e.preventDefault();
    setMsg("");
    setErr("");
    try {
      const res = await apiRequest("/settings", {
        method: "PUT",
        body: JSON.stringify({
          sensitivity_threshold: Number(config.sensitivity_threshold),
          contamination: Number(config.contamination),
          enable_autoencoder: Boolean(config.enable_autoencoder),
          retention_days: Number(config.retention_days),
        }),
      });
      setConfig(res.settings);
      setMsg("ML & Forensic retention settings saved.");
    } catch (error) {
      setErr(error.message);
    }
  };

  if (!config) return <div className="text-xs text-slate-400">Loading settings...</div>;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold text-slate-100">System &amp; ML Sensitivity Settings</h1>
        <p className="text-xs text-slate-400 mt-0.5">
          Tune false-positive sensitivity, anomaly contamination prior, and evidence retention controls.
        </p>
      </div>

      {msg && <div className="p-3 rounded-lg bg-emerald-950/60 border border-emerald-700 text-xs text-emerald-300">{msg}</div>}
      {err && <div className="p-3 rounded-lg bg-red-950/60 border border-red-700 text-xs text-red-300">{err}</div>}

      <form onSubmit={handleSave} className="bg-[#0B1120] border border-slate-800 rounded-xl p-6 space-y-5 max-w-2xl">
        <div className="flex items-center gap-2 text-sm font-semibold">
          <Sliders className="w-4 h-4 text-cyan-400" />
          False-Positive &amp; ML Threshold Management
        </div>

        <div>
          <div className="flex justify-between text-xs mb-1">
            <span className="text-slate-300">Anomaly Score Sensitivity Threshold</span>
            <span className="font-mono text-cyan-300">{config.sensitivity_threshold}</span>
          </div>
          <input
            type="range"
            min="0.25"
            max="0.90"
            step="0.01"
            value={config.sensitivity_threshold}
            onChange={(e) => setConfig({ ...config, sensitivity_threshold: parseFloat(e.target.value) })}
            className="w-full accent-cyan-500"
          />
          <p className="text-[11px] text-slate-400 mt-1">
            Higher values reduce false positives; lower values maximize recall for subtle anomalies.
          </p>
        </div>

        <div>
          <div className="flex justify-between text-xs mb-1">
            <span className="text-slate-300">Expected Contamination Prior (Isolation Forest / LOF)</span>
            <span className="font-mono text-cyan-300">{config.contamination}</span>
          </div>
          <input
            type="range"
            min="0.02"
            max="0.35"
            step="0.01"
            value={config.contamination}
            onChange={(e) => setConfig({ ...config, contamination: parseFloat(e.target.value) })}
            className="w-full accent-cyan-500"
          />
        </div>

        <label className="flex items-center gap-2.5 text-xs text-slate-300">
          <input
            type="checkbox"
            checked={config.enable_autoencoder}
            onChange={(e) => setConfig({ ...config, enable_autoencoder: e.target.checked })}
            className="rounded border-slate-600 bg-slate-900"
          />
          Enable Neural Autoencoder reconstruction anomaly detection (when &ge; 40 events)
        </label>

        <div>
          <label className="block text-xs text-slate-300 mb-1">Evidence Retention Period (Days)</label>
          <input
            type="number"
            min="7"
            max="3650"
            value={config.retention_days}
            onChange={(e) => setConfig({ ...config, retention_days: parseInt(e.target.value, 10) || 365 })}
            className="w-40 px-3 py-1.5 rounded-lg bg-[#060913] border border-slate-700 text-xs font-mono"
          />
        </div>

        <button
          type="submit"
          className="px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-xs font-semibold text-white flex items-center gap-1.5"
        >
          <Save className="w-3.5 h-3.5" />
          Save Configuration
        </button>
      </form>

      <div className="bg-[#0B1120] border border-slate-800 rounded-xl p-5 max-w-2xl">
        <div className="flex items-center gap-2 text-sm font-semibold mb-2">
          <Database className="w-4 h-4 text-emerald-400" />
          Database Engine Architecture
        </div>
        <p className="text-xs text-slate-300">
          Active Engine: <span className="font-mono text-cyan-300">{config.database_backend}</span>. Configured via
          SQLAlchemy ORM with portable types for zero-code migration to PostgreSQL using the{" "}
          <code className="text-cyan-300">DATABASE_URL</code> environment variable.
        </p>
      </div>

      {user?.role === "admin" && users.length > 0 && (
        <div className="bg-[#0B1120] border border-slate-800 rounded-xl p-5 max-w-2xl">
          <div className="flex items-center gap-2 text-sm font-semibold mb-3">
            <Users className="w-4 h-4 text-purple-400" />
            RBAC Accounts
          </div>
          <div className="space-y-2 text-xs">
            {users.map((u) => (
              <div key={u.id} className="flex justify-between p-2.5 rounded-lg bg-slate-900/70 border border-slate-800">
                <span>{u.full_name} (<code className="text-cyan-300">{u.username}</code>)</span>
                <span className="font-mono uppercase text-emerald-400">{u.role}</span>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
