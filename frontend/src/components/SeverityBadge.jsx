import React from "react";

const STYLES = {
  Critical: "bg-red-950/80 text-red-300 border-red-700/60",
  High: "bg-orange-950/80 text-orange-300 border-orange-700/60",
  Medium: "bg-amber-950/80 text-amber-300 border-amber-700/60",
  Low: "bg-sky-950/80 text-sky-300 border-sky-700/60",
  Normal: "bg-emerald-950/70 text-emerald-300 border-emerald-700/50",
};

export default function SeverityBadge({ severity }) {
  const cls = STYLES[severity] || STYLES.Normal;
  return (
    <span className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-semibold border ${cls}`}>
      {severity === "Critical" && (
        <span className="w-1.5 h-1.5 rounded-full bg-red-400 mr-1.5 animate-pulse" />
      )}
      {severity}
    </span>
  );
}
