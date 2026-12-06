"use client";

import { useEffect, useRef, useState } from "react";
import { useUser } from "@clerk/nextjs";
import { Check, Copy, Download, ExternalLink, MonitorDown } from "lucide-react";

// Where the installer is served from. By default it is a file in public/downloads/
// (copy installer\Output\PcapAgent-Setup-<version>.exe there after building it).
// Override with NEXT_PUBLIC_EDGE_AGENT_URL in the root .env, e.g. a GitHub release link.
const AGENT_URL = process.env.NEXT_PUBLIC_EDGE_AGENT_URL || "/downloads/PcapAgent-Setup-1.1.0.exe";
// The address users type into the installer: where ingest-api listens (docker compose, port 8080).
const INGEST_URL = process.env.NEXT_PUBLIC_EDGE_SERVER_URL || "http://localhost:8080";
const NPCAP_URL = "https://npcap.com/#download";

// navigator.clipboard only works on https:// or localhost; fall back to a selected-text copy
// so the buttons also work when the dashboard is opened over http://<lan-ip>.
async function copyText(text: string, el: HTMLInputElement | null): Promise<boolean> {
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    /* fall through */
  }
  if (!el) return false;
  el.select();
  try {
    return document.execCommand("copy");
  } finally {
    el.setSelectionRange(0, 0);
  }
}

function CopyField({ label, value, hint }: { label: string; value: string; hint?: string }) {
  const ref = useRef<HTMLInputElement>(null);
  const [state, setState] = useState<"idle" | "copied" | "failed">("idle");

  const copy = async () => {
    setState((await copyText(value, ref.current)) ? "copied" : "failed");
    setTimeout(() => setState("idle"), 2000);
  };

  return (
    <div className="text-sm">
      <span className="text-slate-300">{label}</span>
      <div className="mt-1 flex gap-2">
        <input ref={ref} readOnly value={value} onFocus={(e) => e.target.select()}
          className="w-full rounded-lg border border-slate-800 bg-slate-950 px-3 py-2 font-mono text-sm text-sky-300 focus:border-sky-500 focus:outline-none" />
        <button type="button" onClick={copy} disabled={!value}
          className={`flex shrink-0 items-center gap-1.5 rounded-lg px-3 text-sm transition disabled:opacity-50 ${state === "copied"
            ? "bg-emerald-700 text-white" : "bg-slate-800 hover:bg-slate-700"}`}>
          {state === "copied" ? <Check size={14} /> : <Copy size={14} />}
          {state === "copied" ? "Copied" : state === "failed" ? "Press Ctrl+C" : "Copy"}
        </button>
      </div>
      {hint && <p className="mt-1 text-xs text-slate-500">{hint}</p>}
    </div>
  );
}

export function EdgeAgentSetup() {
  const { user, isLoaded } = useUser();
  // null = still checking, true/false = whether the installer file is actually on the server.
  const [available, setAvailable] = useState<boolean | null>(null);

  useEffect(() => {
    let cancelled = false;
    fetch(AGENT_URL, { method: "HEAD" })
      .then((r) => !cancelled && setAvailable(r.ok))
      .catch(() => !cancelled && setAvailable(false));
    return () => { cancelled = true; };
  }, []);

  const fileName = AGENT_URL.split("/").pop() || "PcapAgent-Setup.exe";

  return (
    <section className="rounded-xl border border-slate-800 bg-slate-900/60 p-5">
      <h2 className="flex items-center gap-2 font-semibold text-white">
        <MonitorDown size={18} className="text-sky-400" /> Edge agent (Windows)
      </h2>
      <p className="mt-0.5 text-xs text-slate-500">
        Install the agent on a Windows PC to capture its network traffic and send it to this dashboard for analysis.
      </p>

      <div className="mt-4 space-y-4">
        <div className="flex flex-wrap items-center gap-3">
          <a href={available === false ? undefined : AGENT_URL} download={fileName}
            aria-disabled={available === false}
            className={`flex items-center gap-2 rounded-lg px-4 py-2 text-sm font-medium ${available === false
              ? "pointer-events-none bg-slate-800 text-slate-500" : "bg-sky-600 hover:bg-sky-500"}`}>
            <Download size={16} /> Download installer
          </a>
          <span className="text-xs text-slate-500">
            {fileName} · Windows 10/11, 64-bit
          </span>
        </div>
        {available === false && (
          <p className="text-xs text-amber-300">
            The installer isn&apos;t on the server yet. Build it, then copy{" "}
            <code>installer\Output\{fileName}</code> to <code>web-frontend/public/downloads/</code>.
          </p>
        )}

        <CopyField label="Your User ID"
          value={isLoaded ? user?.id ?? "" : "Loading…"}
          hint={user?.primaryEmailAddress
            ? `Signed in as ${user.primaryEmailAddress.emailAddress}. Paste this into the installer's "User ID" box.`
            : 'Paste this into the installer\'s "User ID" box.'} />

        <CopyField label="Server address" value={INGEST_URL}
          hint={'Paste this into the installer\'s "Server address" box (it may already be filled in).'} />

        <ol className="list-decimal space-y-1 rounded-lg border border-slate-800 bg-slate-950/60 py-3 pl-8 pr-3 text-xs text-slate-400">
          <li>
            Install <a href={NPCAP_URL} target="_blank" rel="noreferrer"
              className="inline-flex items-center gap-0.5 text-sky-400 hover:underline">Npcap <ExternalLink size={11} /></a>{" "}
            with its default options (the free capture driver Wireshark uses).
          </li>
          <li>Run the installer and approve the administrator prompt. If Windows warns about an unknown publisher, choose More info → Run anyway.</li>
          <li>Paste your User ID and the server address, keep or change the suggested Computer ID, and click Next.</li>
          <li>Done: the agent runs in the background and starts with Windows. Its traffic appears on the dashboard within a minute.</li>
        </ol>
      </div>
    </section>
  );
}
