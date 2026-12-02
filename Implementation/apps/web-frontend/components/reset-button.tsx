"use client";

import { useState } from "react";
import { useAuth } from "@clerk/nextjs";
import { RotateCcw } from "lucide-react";
import { api } from "@/lib/api";
import { useLive } from "@/lib/live";

// Clears all flows, alerts, feedback, AI briefings, the allowlist and notification
// state so a new test run starts from nothing. Settings and API keys are kept.
export function ResetButton() {
  const { getToken } = useAuth();
  const { refresh } = useLive();
  const [busy, setBusy] = useState(false);

  const reset = async () => {
    if (!confirm(
      "Reset everything?\n\nThis deletes all flows, alerts, analyst feedback, AI briefings and allowlist rules, " +
      "and clears notifications. Settings and API keys are kept.\n\nThis can't be undone.",
    )) return;
    setBusy(true);
    try {
      await api("/api/reset", { method: "POST" }, await getToken());
      await refresh();
    } catch (e) {
      alert(`Reset failed: ${(e as Error).message}`);
    } finally {
      setBusy(false);
    }
  };

  return (
    <button onClick={reset} disabled={busy} title="Clear all data and start over (settings and keys are kept)"
      className="flex items-center gap-1.5 rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-300 transition hover:border-red-700 hover:bg-red-950/40 hover:text-red-300 disabled:opacity-50">
      <RotateCcw size={14} className={busy ? "animate-spin" : ""} />
      {busy ? "Resetting…" : "Reset"}
    </button>
  );
}
