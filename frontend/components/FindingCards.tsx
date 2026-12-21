"use client";
import { useState } from "react";
import { getRepro } from "@/lib/api";
import { explain } from "@/lib/explain";
import type { Finding, Replay } from "@/lib/types";

const SEV: Record<string, string> = {
  high: "bg-red-500/15 text-red-300 ring-red-500/30",
  medium: "bg-amber-500/15 text-amber-300 ring-amber-500/30",
  low: "bg-zinc-500/15 text-zinc-300 ring-zinc-500/30",
};

function Status({ label, v }: { label: string; v?: string }) {
  const cls = v === "fail" ? "text-red-300" : v === "pass" ? "text-emerald-300" : "text-zinc-500";
  return (
    <span className="text-xs">
      <span className="text-zinc-500">{label}: </span>
      <span className={`font-mono font-medium ${cls}`}>{v ? v.toUpperCase() : "not replayed"}</span>
    </span>
  );
}

function Card({ runId, f, replay }: { runId: string; f: Finding; replay?: Replay[string] }) {
  const { title, summary } = explain(f);
  const [open, setOpen] = useState(false);
  const [tab, setTab] = useState<"curl" | "pytest">("curl");
  const [repro, setRepro] = useState<{ curl: string; pytest: string } | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  async function toggle() {
    setOpen(!open);
    if (!open && !repro) {
      try {
        setRepro(await getRepro(runId, f.fingerprint));
      } catch (e) {
        setErr((e as Error).message);
      }
    }
  }
  const text = repro?.[tab] ?? "";
  return (
    <article className="card p-4">
      <div className="flex flex-wrap items-center gap-2">
        <span className={`rounded-full px-2 py-0.5 text-xs font-medium ring-1 ${SEV[f.severity] ?? SEV.low}`}>{f.severity}</span>
        <span className="rounded bg-zinc-800 px-1.5 py-0.5 font-mono text-xs text-zinc-300">{f.layer}</span>
        <h3 className="text-sm font-medium text-zinc-100">{title}</h3>
        <span className="ml-auto font-mono text-xs text-zinc-600">{f.fingerprint}</span>
      </div>
      <p className="mt-2 text-sm leading-relaxed text-zinc-300">{summary}</p>
      <div className="mt-3 flex flex-wrap items-center gap-x-4 gap-y-1 rounded-md bg-zinc-950/60 px-3 py-2">
        <Status label="Buggy" v={replay?.buggy} />
        <Status label="Patched" v={replay?.patched} />
        {replay?.verdict && (
          <span className={`rounded px-1.5 py-0.5 text-xs font-semibold ${replay.verdict === "TP" ? "bg-emerald-500/15 text-emerald-300" : "bg-red-500/15 text-red-300"}`}>
            {replay.verdict === "TP" ? "verified bug" : "false positive"}
          </span>
        )}
        {!replay && <span className="text-xs text-zinc-600">run <code className="font-mono">catena replay --bug-id &lt;id&gt; --run {runId}</code></span>}
      </div>
      <button onClick={toggle} className="mt-3 text-xs text-emerald-400 hover:text-emerald-300">{open ? "Hide reproducer" : "Show reproducer"}</button>
      {open && (
        <div className="mt-2">
          {err && <p className="text-xs text-red-400">{err}</p>}
          {repro && (
            <>
              <div className="mb-1 flex items-center gap-1">
                {(["curl", "pytest"] as const).map((t) => (
                  <button key={t} onClick={() => setTab(t)} className={`rounded px-2 py-0.5 text-xs ${tab === t ? "bg-zinc-700 text-zinc-100" : "text-zinc-400 hover:text-zinc-200"}`}>{t}</button>
                ))}
                <button
                  className="ml-auto text-xs text-zinc-400 hover:text-zinc-200"
                  onClick={() => navigator.clipboard.writeText(text).then(() => { setCopied(true); setTimeout(() => setCopied(false), 1200); })}
                >{copied ? "copied" : "copy"}</button>
              </div>
              <pre className="max-h-72 overflow-auto rounded-md border border-zinc-800 bg-zinc-950 p-3 font-mono text-xs leading-relaxed text-zinc-300">{text}</pre>
            </>
          )}
        </div>
      )}
      <details className="mt-2">
        <summary className="cursor-pointer text-xs text-zinc-500">Evidence</summary>
        <pre className="mt-1 max-h-48 overflow-auto rounded-md bg-zinc-950 p-2 font-mono text-[11px] text-zinc-400">{JSON.stringify(f.evidence, null, 2)}</pre>
      </details>
    </article>
  );
}

export default function FindingCards({ runId, findings, replay }: { runId: string | null; findings: Finding[]; replay: Replay }) {
  return (
    <section className="space-y-3">
      <h2 className="text-sm font-medium">Findings <span className="text-zinc-500">({findings.length})</span></h2>
      {!runId || findings.length === 0 ? (
        <p className="card p-4 text-sm text-zinc-500">{runId ? "No findings yet. They appear when the run completes." : "Select a run."}</p>
      ) : (
        <div className="grid gap-3 xl:grid-cols-2">
          {findings.map((f) => <Card key={f.fingerprint} runId={runId} f={f} replay={replay[f.fingerprint]} />)}
        </div>
      )}
    </section>
  );
}
