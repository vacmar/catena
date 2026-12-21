"use client";
import type { RunInfo } from "@/lib/types";

type Props = { runs: RunInfo[]; selected: string | null; onSelect: (id: string) => void };

function dot(r: RunInfo) {
  if (r.running) return "bg-emerald-400 animate-pulse";
  if (r.summary?.stopped) return "bg-amber-400";
  return r.complete ? "bg-zinc-500" : "bg-zinc-700";
}

export default function RunList({ runs, selected, onSelect }: Props) {
  return (
    <aside className="card max-h-[70vh] overflow-y-auto p-2">
      <h2 className="px-2 py-1 text-xs uppercase tracking-wide text-zinc-500">Runs</h2>
      {runs.length === 0 && <p className="px-2 py-3 text-sm text-zinc-500">No runs yet. Start one above.</p>}
      <ul className="space-y-1">
        {runs.map((r) => (
          <li key={r.run_id}>
            <button
              onClick={() => onSelect(r.run_id)}
              className={`w-full rounded-md px-2 py-2 text-left text-sm hover:bg-zinc-800 ${selected === r.run_id ? "bg-zinc-800 ring-1 ring-zinc-700" : ""}`}
            >
              <div className="flex items-center gap-2">
                <span className={`h-2 w-2 shrink-0 rounded-full ${dot(r)}`} />
                <span className="truncate font-mono text-xs">{r.run_id}</span>
              </div>
              <div className="mt-0.5 pl-4 text-xs text-zinc-500">
                {r.running ? "running" : r.summary?.stopped ? "stopped" : r.complete ? "done" : "pending"}
                {r.summary?.requests != null && ` · ${r.summary.requests} req`}
                {r.summary?.findings != null && ` · ${r.summary.findings} findings`}
              </div>
            </button>
          </li>
        ))}
      </ul>
    </aside>
  );
}
