import React, { useState } from "react";
import { useNavigate } from "react-router-dom";
import { Activity, Lock, Shield, UserCheck } from "lucide-react";
import { useAuth } from "../context/AuthContext";

const DEMO_ACCOUNTS = [
  { label: "Lead Admin", username: "admin", pass: "Admin@123", role: "Full Access & Settings" },
  { label: "Investigator", username: "investigator", pass: "Forensics@123", role: "Upload, ML & Triage" },
  { label: "SOC Viewer", username: "viewer", pass: "Viewer@123", role: "Read-Only Audit" },
];

export default function LoginPage() {
  const { login } = useAuth();
  const navigate = useNavigate();
  const [username, setUsername] = useState("investigator");
  const [password, setPassword] = useState("Forensics@123");
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError("");
    setSubmitting(true);
    try {
      await login(username, password);
      navigate("/");
    } catch (err) {
      setError(err.message || "Authentication failed.");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen bg-[#060913] flex items-center justify-center p-6 relative overflow-hidden">
      <div className="absolute inset-0 bg-[radial-gradient(circle_at_top_right,rgba(6,182,212,0.12),transparent_45%),radial-gradient(circle_at_bottom_left,rgba(59,130,246,0.10),transparent_45%)]" />
      <div className="relative w-full max-w-md bg-[#0B1120] border border-slate-800 rounded-2xl p-8 shadow-2xl">
        <div className="flex items-center gap-3 mb-6">
          <div className="w-11 h-11 rounded-xl bg-cyan-500/15 border border-cyan-500/40 flex items-center justify-center text-cyan-400">
            <Activity className="w-6 h-6" />
          </div>
          <div>
            <h1 className="text-lg font-bold text-slate-100">WearForensics AI</h1>
            <p className="text-xs text-slate-400">Wearable Device Forensics &amp; Anomaly Detection</p>
          </div>
        </div>

        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1.5">Username</label>
            <input
              type="text"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              className="w-full px-3.5 py-2.5 rounded-lg bg-[#060913] border border-slate-700 text-sm text-slate-100 focus:outline-none focus:border-cyan-500"
              required
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1.5">Password</label>
            <input
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className="w-full px-3.5 py-2.5 rounded-lg bg-[#060913] border border-slate-700 text-sm text-slate-100 focus:outline-none focus:border-cyan-500"
              required
            />
          </div>

          {error && (
            <div className="p-3 rounded-lg bg-red-950/60 border border-red-700/60 text-xs text-red-300">
              {error}
            </div>
          )}

          <button
            type="submit"
            disabled={submitting}
            className="w-full py-2.5 px-4 rounded-lg bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-white font-semibold text-sm flex items-center justify-center gap-2 transition-colors"
          >
            <Lock className="w-4 h-4" />
            {submitting ? "Authenticating..." : "Sign In to Forensic Console"}
          </button>
        </form>

        <div className="mt-6 pt-5 border-t border-slate-800">
          <div className="flex items-center gap-1.5 text-xs text-slate-400 mb-3">
            <Shield className="w-3.5 h-3.5 text-cyan-400" />
            <span>RBAC Demo Credentials (Click to Populate)</span>
          </div>
          <div className="grid grid-cols-3 gap-2">
            {DEMO_ACCOUNTS.map((acc) => (
              <button
                key={acc.username}
                type="button"
                onClick={() => {
                  setUsername(acc.username);
                  setPassword(acc.pass);
                }}
                className="p-2 rounded-lg bg-slate-900/80 hover:bg-slate-800 border border-slate-800 text-left transition-colors"
              >
                <div className="flex items-center gap-1 text-xs font-semibold text-cyan-300">
                  <UserCheck className="w-3 h-3" />
                  {acc.label}
                </div>
                <div className="text-[10px] text-slate-400 mt-0.5 truncate">{acc.role}</div>
              </button>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
