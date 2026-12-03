import React, { useEffect, useState } from "react";
import { BrainCircuit, CheckCircle2, RefreshCw, Upload } from "lucide-react";
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { apiRequest } from "../api/client";

export default function MLDetectionPage() {
  const [status, setStatus] = useState(null);
  const [evalResult, setEvalResult] = useState(null);
  const [msg, setMsg] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const loadStatus = async () => {
    try {
      const data = await apiRequest("/ml/status");
      setStatus(data);
    } catch (err) {
      setError(err.message);
    }
  };

  useEffect(() => {
    loadStatus();
  }, []);

  const handleRetrain = async () => {
    setBusy(true);
    setMsg("");
    setError("");
    try {
      const res = await apiRequest("/ml/train", {
        method: "POST",
        body: JSON.stringify({ contamination: 0.12, enable_autoencoder: true }),
      });
      setMsg(`Models retrained successfully (Run ID: ${res.run_uid}, Samples: ${res.metadata.training_samples}).`);
      await loadStatus();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  const handleEvaluateUpload = async (file) => {
    if (!file) return;
    setBusy(true);
    setMsg("");
    setError("");
    try {
      const form = new FormData();
      form.append("file", file);
      const res = await apiRequest("/ml/evaluate", { method: "POST", body: form });
      setEvalResult(res);
      await loadStatus();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  if (!status) {
    return <div className="text-sm text-slate-400">Loading AI/ML engine telemetry...</div>;
  }

  const importances = Object.entries(status.engine_metadata?.feature_importances || {})
    .slice(0, 10)
    .map(([feature, importance]) => ({ feature, importance }));

  const metrics = evalResult?.metrics || status.engine_metadata?.last_metrics;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-slate-100">AI &amp; Machine Learning Detection Engine</h1>
          <p className="text-xs text-slate-400 mt-0.5">
            Scikit-learn multi-model ensemble combining unsupervised outlier detection, supervised Random Forest, and Autoencoder
          </p>
        </div>
        <div className="flex items-center gap-2.5">
          <label className="px-3.5 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs font-semibold text-slate-200 cursor-pointer flex items-center gap-1.5">
            <Upload className="w-3.5 h-3.5 text-cyan-400" />
            Evaluate Labelled Dataset
            <input
              type="file"
              accept=".csv,.json"
              className="hidden"
              onChange={(e) => handleEvaluateUpload(e.target.files?.[0])}
            />
          </label>
          <button
            onClick={handleRetrain}
            disabled={busy}
            className="px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-xs font-semibold text-white flex items-center gap-1.5"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            Retrain on Stored Events
          </button>
        </div>
      </div>

      {msg && (
        <div className="p-3 rounded-lg bg-emerald-950/60 border border-emerald-700/60 text-xs text-emerald-300">{msg}</div>
      )}
      {error && (
        <div className="p-3 rounded-lg bg-red-950/60 border border-red-700/60 text-xs text-red-300">{error}</div>
      )}

      {/* Algorithm Cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
        {status.algorithms.map((algo) => (
          <div key={algo.id} className="bg-[#0B1120] border border-slate-800 rounded-xl p-5">
            <div className="flex items-center justify-between mb-2">
              <div className="flex items-center gap-2 font-semibold text-sm text-slate-100">
                <BrainCircuit className="w-4 h-4 text-cyan-400" />
                {algo.name}
              </div>
              <span
                className={`text-[10px] px-2 py-0.5 rounded-full font-mono border ${
                  algo.active
                    ? "bg-emerald-950/70 text-emerald-300 border-emerald-700"
                    : "bg-slate-900 text-slate-400 border-slate-700"
                }`}
              >
                {algo.active ? "ACTIVE" : "STANDBY (<40 rows)"}
              </span>
            </div>
            <div className="text-[11px] text-cyan-400 mb-1.5">{algo.type}</div>
            <p className="text-xs text-slate-400">{algo.role}</p>
          </div>
        ))}
      </div>

      {/* Metrics & Feature Importances */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="bg-[#0B1120] border border-slate-800 rounded-xl p-5">
          <h2 className="text-sm font-semibold mb-3">Feature Importance (Random Forest Explainability)</h2>
          <div className="h-72">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={importances} layout="vertical" margin={{ left: 30 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                <XAxis type="number" tick={{ fill: "#94A3B8", fontSize: 11 }} />
                <YAxis type="category" dataKey="feature" width={135} tick={{ fill: "#CBD5E1", fontSize: 10 }} />
                <Tooltip
                  contentStyle={{ backgroundColor: "#0B1120", borderColor: "#1E293B", fontSize: "12px" }}
                />
                <Bar dataKey="importance" fill="#06B6D4" radius={[0, 4, 4, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="bg-[#0B1120] border border-slate-800 rounded-xl p-5 space-y-4">
          <h2 className="text-sm font-semibold">Model Evaluation Metrics (Labelled Benchmark)</h2>
          {!metrics ? (
            <p className="text-xs text-slate-400">
              Upload a labelled evaluation CSV (such as <code>wearable_labelled_eval.csv</code>) to view Precision,
              Recall, F1-score, Confusion Matrix, and False Positive Rate.
            </p>
          ) : (
            <>
              <div className="grid grid-cols-2 sm:grid-cols-3 gap-3 text-xs">
                {[
                  ["Precision", metrics.precision],
                  ["Recall", metrics.recall],
                  ["F1-Score", metrics.f1_score],
                  ["Accuracy", metrics.accuracy],
                  ["False Positive Rate", metrics.false_positive_rate],
                  ["ROC-AUC", metrics.roc_auc],
                ].map(([k, v]) => (
                  <div key={k} className="p-3 rounded-lg bg-slate-900/70 border border-slate-800">
                    <div className="text-slate-400">{k}</div>
                    <div className="text-lg font-bold font-mono text-cyan-300 mt-1">{v}</div>
                  </div>
                ))}
              </div>
              <div className="p-3 rounded-lg bg-[#060913] border border-slate-800 text-xs font-mono flex flex-wrap gap-5">
                <span className="text-emerald-400">TP: {metrics.true_positives}</span>
                <span className="text-emerald-300">TN: {metrics.true_negatives}</span>
                <span className="text-amber-400">FP: {metrics.false_positives}</span>
                <span className="text-red-400">FN: {metrics.false_negatives}</span>
              </div>
            </>
          )}

          <div className="pt-2 border-t border-slate-800 text-xs text-slate-400 flex items-center gap-2">
            <CheckCircle2 className="w-4 h-4 text-emerald-400" />
            <span>
              Last trained: {status.engine_metadata?.last_trained_at?.slice(0, 19) || "Bootstrapped"} (
              {status.engine_metadata?.training_samples || 0} samples)
            </span>
          </div>
        </div>
      </div>
    </div>
  );
}
