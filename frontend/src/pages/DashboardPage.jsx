import React, { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  Activity,
  AlertOctagon,
  AlertTriangle,
  Bluetooth,
  BrainCircuit,
  CheckCircle2,
  FileCheck2,
  FileSearch,
  HardDrive,
  RefreshCw,
} from "lucide-react";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { apiRequest } from "../api/client";

const TOOLTIP_STYLE = {
  backgroundColor: "#0B1120",
  borderColor: "#1E293B",
  borderRadius: "8px",
  color: "#F8FAFC",
  fontSize: "12px",
};

export default function DashboardPage() {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const loadDashboard = async () => {
    setLoading(true);
    setError("");
    try {
      const res = await apiRequest("/dashboard/summary");
      setData(res);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadDashboard();
  }, []);

  if (loading) {
    return <div className="text-sm text-slate-400 animate-pulse">Loading forensic telemetry dashboard...</div>;
  }
  if (error) {
    return <div className="p-4 rounded-xl bg-red-950/50 border border-red-800 text-red-300 text-sm">{error}</div>;
  }

  const kpis = data.kpis;
  const charts = data.charts;
  const conn = data.device_connection_status;
  const ml = data.ml_model_status;

  const kpiCards = [
    { label: "Devices Analysed", value: kpis.total_devices_analysed, icon: HardDrive, accent: "text-cyan-400" },
    { label: "Files Uploaded", value: kpis.total_files_uploaded, icon: FileCheck2, accent: "text-blue-400" },
    { label: "Events Analysed", value: kpis.total_events_analysed, icon: Activity, accent: "text-slate-200" },
    { label: "Normal Activities", value: kpis.normal_activities, icon: CheckCircle2, accent: "text-emerald-400" },
    { label: "Suspicious Activities", value: kpis.suspicious_activities, icon: AlertTriangle, accent: "text-amber-400" },
    { label: "Critical Alerts", value: kpis.critical_alerts, icon: AlertOctagon, accent: "text-red-400" },
    {
      label: "Anomaly Rate",
      value: `${kpis.anomaly_detection_percentage}%`,
      icon: BrainCircuit,
      accent: "text-purple-400",
    },
  ];

  const PIE_COLORS = ["#10B981", "#EF4444"];
  const SEV_COLORS = { Low: "#38BDF8", Medium: "#F59E0B", High: "#F97316", Critical: "#EF4444" };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-slate-100">Cybersecurity Forensics Dashboard</h1>
          <p className="text-xs text-slate-400 mt-0.5">
            Live metrics computed directly from persisted forensic investigations and ML evaluations
          </p>
        </div>
        <div className="flex items-center gap-2.5">
          <Link
            to="/offline-analysis"
            className="px-3.5 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-semibold flex items-center gap-1.5"
          >
            <FileSearch className="w-3.5 h-3.5" />
            Analyze Forensic File
          </Link>
          <button
            onClick={loadDashboard}
            className="px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs text-slate-200 flex items-center gap-1.5"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            Refresh
          </button>
        </div>
      </div>

      {kpis.total_events_analysed === 0 && (
        <div className="p-5 rounded-xl bg-cyan-950/30 border border-cyan-800/50 flex flex-wrap items-center justify-between gap-4">
          <div>
            <h2 className="text-sm font-semibold text-cyan-300">No Forensic Datasets Analysed Yet</h2>
            <p className="text-xs text-slate-300 mt-1">
              All statistics are strictly real. Upload a wearable CSV, JSON, LOG, or TXT file in Offline File Analysis
              or connect an authorized device in Live Device Analysis to populate telemetry.
            </p>
          </div>
          <Link
            to="/offline-analysis"
            className="px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-xs font-semibold text-white"
          >
            Start Offline Analysis
          </Link>
        </div>
      )}

      {/* KPI Grid */}
      <div className="grid grid-cols-2 md:grid-cols-4 xl:grid-cols-7 gap-3">
        {kpiCards.map(({ label, value, icon: Icon, accent }) => (
          <div key={label} className="bg-[#0B1120] border border-slate-800/90 rounded-xl p-4">
            <div className="flex items-center justify-between">
              <span className="text-[11px] text-slate-400 font-medium">{label}</span>
              <Icon className={`w-4 h-4 ${accent}`} />
            </div>
            <div className="text-2xl font-bold text-slate-100 mt-2 font-mono">{value}</div>
          </div>
        ))}
      </div>

      {/* Status Cards */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="bg-[#0B1120] border border-slate-800/90 rounded-xl p-5">
          <div className="flex items-center justify-between mb-3">
            <div className="flex items-center gap-2">
              <Bluetooth className="w-4 h-4 text-cyan-400" />
              <h2 className="text-sm font-semibold">Live Device Connection Status</h2>
            </div>
            <span
              className={`px-2.5 py-0.5 rounded-full text-xs font-mono border ${
                conn.active_connections > 0
                  ? "bg-emerald-950/70 text-emerald-300 border-emerald-700"
                  : "bg-slate-900 text-slate-400 border-slate-700"
              }`}
            >
              {conn.status}
            </span>
          </div>
          {conn.sessions.length === 0 ? (
            <p className="text-xs text-slate-400">
              No live wearable devices currently connected.{" "}
              <Link to="/live-analysis" className="text-cyan-400 hover:underline">
                Open Live Device Analysis
              </Link>
            </p>
          ) : (
            <div className="space-y-2">
              {conn.sessions.map((s) => (
                <div key={s.session_uid} className="text-xs bg-slate-900/70 p-2.5 rounded-lg border border-slate-800 flex justify-between">
                  <span className="font-semibold text-slate-200">{s.device_name} ({s.adapter_id})</span>
                  <span className="font-mono text-emerald-400">{s.events_received} events</span>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="bg-[#0B1120] border border-slate-800/90 rounded-xl p-5">
          <div className="flex items-center justify-between mb-3">
            <div className="flex items-center gap-2">
              <BrainCircuit className="w-4 h-4 text-purple-400" />
              <h2 className="text-sm font-semibold">AI / ML Anomaly Engine Status</h2>
            </div>
            <span className="px-2.5 py-0.5 rounded-full text-xs font-mono bg-emerald-950/70 text-emerald-300 border border-emerald-700">
              {ml.status}
            </span>
          </div>
          <div className="flex flex-wrap gap-1.5 mb-2">
            {ml.algorithms.map((algo) => (
              <span key={algo} className="px-2 py-0.5 rounded bg-slate-900 border border-slate-700 text-[11px] text-cyan-300">
                {algo}
              </span>
            ))}
          </div>
          <p className="text-xs text-slate-400">
            Training samples: <span className="text-slate-200 font-mono">{ml.training_samples}</span>
            {ml.last_metrics && (
              <>
                {" "}
                | Latest F1: <span className="text-emerald-400 font-mono">{ml.last_metrics.f1_score}</span>
              </>
            )}
          </p>
        </div>
      </div>

      {/* Charts Row 1 */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="bg-[#0B1120] border border-slate-800/90 rounded-xl p-5">
          <h3 className="text-sm font-semibold mb-4">Normal vs Suspicious Activities</h3>
          <div className="h-60">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={charts.normal_vs_suspicious}
                  dataKey="value"
                  nameKey="name"
                  innerRadius={55}
                  outerRadius={85}
                  paddingAngle={4}
                >
                  {charts.normal_vs_suspicious.map((entry, idx) => (
                    <Cell key={entry.name} fill={PIE_COLORS[idx % PIE_COLORS.length]} />
                  ))}
                </Pie>
                <Tooltip contentStyle={TOOLTIP_STYLE} />
                <Legend wrapperStyle={{ fontSize: "12px" }} />
              </PieChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="bg-[#0B1120] border border-slate-800/90 rounded-xl p-5">
          <h3 className="text-sm font-semibold mb-4">Anomaly Score Distribution</h3>
          <div className="h-60">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={charts.anomaly_distribution}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                <XAxis dataKey="range" tick={{ fill: "#94A3B8", fontSize: 10 }} />
                <YAxis tick={{ fill: "#94A3B8", fontSize: 11 }} />
                <Tooltip contentStyle={TOOLTIP_STYLE} />
                <Bar dataKey="count" fill="#06B6D4" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="bg-[#0B1120] border border-slate-800/90 rounded-xl p-5">
          <h3 className="text-sm font-semibold mb-4">Threat Severity Distribution</h3>
          <div className="h-60">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={charts.threat_severity_distribution}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                <XAxis dataKey="severity" tick={{ fill: "#94A3B8", fontSize: 11 }} />
                <YAxis tick={{ fill: "#94A3B8", fontSize: 11 }} />
                <Tooltip contentStyle={TOOLTIP_STYLE} />
                <Bar dataKey="count" radius={[4, 4, 0, 0]}>
                  {charts.threat_severity_distribution.map((entry) => (
                    <Cell key={entry.severity} fill={SEV_COLORS[entry.severity] || "#38BDF8"} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Charts Row 2 */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="bg-[#0B1120] border border-slate-800/90 rounded-xl p-5">
          <h3 className="text-sm font-semibold mb-4">Suspicious Events Over Time</h3>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={charts.suspicious_over_time}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                <XAxis dataKey="timestamp" tick={{ fill: "#94A3B8", fontSize: 10 }} />
                <YAxis tick={{ fill: "#94A3B8", fontSize: 11 }} />
                <Tooltip contentStyle={TOOLTIP_STYLE} />
                <Legend wrapperStyle={{ fontSize: "12px" }} />
                <Area type="monotone" dataKey="normal" stroke="#10B981" fill="#10B981" fillOpacity={0.18} />
                <Area type="monotone" dataKey="suspicious" stroke="#EF4444" fill="#EF4444" fillOpacity={0.28} />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="bg-[#0B1120] border border-slate-800/90 rounded-xl p-5">
          <h3 className="text-sm font-semibold mb-4">Device Activity Patterns</h3>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={charts.device_activity_patterns}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                <XAxis dataKey="device_id" tick={{ fill: "#94A3B8", fontSize: 10 }} />
                <YAxis tick={{ fill: "#94A3B8", fontSize: 11 }} />
                <Tooltip contentStyle={TOOLTIP_STYLE} />
                <Legend wrapperStyle={{ fontSize: "12px" }} />
                <Bar dataKey="normal" stackId="a" fill="#3B82F6" />
                <Bar dataKey="suspicious" stackId="a" fill="#EF4444" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Recent Investigations */}
      <div className="bg-[#0B1120] border border-slate-800/90 rounded-xl p-5">
        <div className="flex items-center justify-between mb-4">
          <h3 className="text-sm font-semibold">Recent Forensic Investigations</h3>
          <Link to="/reports" className="text-xs text-cyan-400 hover:underline">
            View All &amp; Export Reports
          </Link>
        </div>
        {data.recent_investigations.length === 0 ? (
          <p className="text-xs text-slate-400">No investigations recorded yet.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-xs text-left">
              <thead className="text-slate-400 border-b border-slate-800">
                <tr>
                  <th className="py-2 pr-4">ID</th>
                  <th className="py-2 pr-4">Title</th>
                  <th className="py-2 pr-4">Mode</th>
                  <th className="py-2 pr-4">Events</th>
                  <th className="py-2 pr-4">Suspicious</th>
                  <th className="py-2 pr-4">Critical</th>
                  <th className="py-2">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {data.recent_investigations.map((inv) => (
                  <tr key={inv.investigation_uid} className="hover:bg-slate-900/50">
                    <td className="py-2.5 pr-4 font-mono text-cyan-300">{inv.investigation_uid}</td>
                    <td className="py-2.5 pr-4 font-medium text-slate-200">{inv.title}</td>
                    <td className="py-2.5 pr-4 font-mono text-slate-400">{inv.mode}</td>
                    <td className="py-2.5 pr-4 font-mono">{inv.total_events}</td>
                    <td className="py-2.5 pr-4 font-mono text-amber-400">{inv.suspicious_events}</td>
                    <td className="py-2.5 pr-4 font-mono text-red-400">{inv.critical_alerts}</td>
                    <td className="py-2.5 font-mono text-emerald-400">{inv.status}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
