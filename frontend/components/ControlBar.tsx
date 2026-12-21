"use client";
import { useState } from "react";
import { startRun, stopRun } from "@/lib/api";

type Props = { activeRunId: string | null; running: boolean; onStarted: (id: string) => void; onChanged: () => void };

export default function ControlBar({ activeRunId, running, onStarted, onChanged }: Props) {
  const [target, setTarget] = useState("http://127.0.0.1:8000");
  const [spec, setSpec] = useState("benchmark/specs/example-service/openapi.yaml");
  const [seeds, setSeeds] = useState("1,2,3");
  const [budget, setBudget] = useState("30");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  async function start() {
    setErr(null);
    const parsed = seeds.split(",").map((x) => x.trim()).filter(Boolean).map(Number);
    if (!parsed.length || parsed.some((n) => !Number.isInteger(n) || n < 0)) return setErr("Seeds must be comma-separated non-negative integers");
    const b = Number(budget);
    if (!(b > 0)) return setErr("Budget must be a positive number of seconds");
    setBusy(true);
    try {
      const { run_id } = await startRun({ target_url: target, spec_path: spec, seeds: parsed, budget_s: b });
      onStarted(run_id);
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function stop() {
    if (!activeRunId) return;
    setBusy(true);
    try {
      await stopRun(activeRunId);
      onChanged();
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  const label = "mb-1 block text-xs uppercase tracking-wide text-zinc-500";
  return (
    <section className="card p-4">
      <div className="grid gap-3 md:grid-cols-[2fr_2fr_1fr_1fr_auto] md:items-end">
        <label><span className={label}>Target URL</span><input className="input" value={target} onChange={(e) => setTarget(e.target.value)} /></label>
        <label><span className={label}>Spec path (server side)</span><input className="input" value={spec} onChange={(e) => setSpec(e.target.value)} /></label>
        <label><span className={label}>Seeds</span><input className="input" value={seeds} onChange={(e) => setSeeds(e.target.value)} /></label>
        <label><span className={label}>Budget (s)</span><input className="input" inputMode="decimal" value={budget} onChange={(e) => setBudget(e.target.value)} /></label>
        <div className="flex gap-2">
          <button className="btn bg-emerald-600 text-white hover:bg-emerald-500" disabled={busy || running} onClick={start}>Start</button>
          <button className="btn border border-red-500/50 text-red-300 hover:bg-red-500/10" disabled={busy || !running} onClick={stop}>Stop</button>
        </div>
      </div>
      {err && <p className="mt-3 text-sm text-red-400">{err}</p>}
    </section>
  );
}
