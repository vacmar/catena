"use client";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import Charts from "@/components/Charts";
import ControlBar from "@/components/ControlBar";
import FindingCards from "@/components/FindingCards";
import GraphView from "@/components/GraphView";
import RunList from "@/components/RunList";
import { API, getBench, getFindings, getGraph, getReplay, listRuns } from "@/lib/api";
import { useRunStream } from "@/hooks/useRunStream";
import type { Bench, Finding, GraphData, Replay, RunInfo } from "@/lib/types";

const POLL_FAST = 2000;
const POLL_MAX = 30000;

export default function Page() {
  const [runs, setRuns] = useState<RunInfo[]>([]);
  const [runId, setRunId] = useState<string | null>(null);
  const [graph, setGraph] = useState<GraphData | null>(null);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [replay, setReplay] = useState<Replay>({});
  const [bench, setBench] = useState<Bench | null>(null);
  const [apiErr, setApiErr] = useState<string | null>(null);
  const stream = useRunStream(runId);

  // /runs polling: 2s while any run is running, otherwise back off 2s -> 30s. Paused while the tab is hidden.
  const delay = useRef(POLL_FAST);
  const refresh = useCallback(async (reset = false) => {
    if (reset) delay.current = POLL_FAST;
    try {
      const r = await listRuns();
      setRuns(r);
      setApiErr(null);
      setRunId((cur) => cur ?? r[0]?.run_id ?? null);
      delay.current = r.some((x) => x.running) ? POLL_FAST : Math.min(delay.current * 2, POLL_MAX);
    } catch (e) {
      setApiErr((e as Error).message);
      delay.current = Math.min(delay.current * 2, POLL_MAX);
    }
  }, []);

  useEffect(() => {
    let stop = false;
    let timer: ReturnType<typeof setTimeout>;
    const tick = async () => {
      if (!document.hidden) await refresh();
      if (!stop) timer = setTimeout(tick, delay.current);
    };
    const onVisible = () => { if (!document.hidden) refresh(true); };
    tick();
    document.addEventListener("visibilitychange", onVisible);
    return () => {
      stop = true;
      clearTimeout(timer);
      document.removeEventListener("visibilitychange", onVisible);
    };
  }, [refresh]);

  useEffect(() => {
    getBench().then((b) => setBench(b[0] ?? null)).catch(() => setBench(null));
  }, []);

  // graph: the server returns an empty graph until the run writes it, so retry a few times with backoff
  // (no polling after that), and reload once on completion to pick up runtime edges.
  useEffect(() => {
    if (!runId) return setGraph(null);
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout>;
    let attempt = 0;
    const load = () =>
      getGraph(runId)
        .then((g) => {
          if (cancelled) return;
          setGraph(g);
          if (g.nodes.length === 0) retry();
        })
        .catch(() => !cancelled && retry());
    const retry = () => {
      if (attempt < 6) timer = setTimeout(load, Math.min(500 * 2 ** attempt++, 8000));
    };
    load();
    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [runId, stream.done]);

  useEffect(() => {
    setFindings([]);
    setReplay({});
  }, [runId]);

  useEffect(() => {
    if (!runId || !stream.done) return;
    getFindings(runId).then(setFindings).catch(() => setFindings([]));
    getReplay(runId).then(setReplay).catch(() => setReplay({}));
  }, [runId, stream.done]);

  const current = runs.find((r) => r.run_id === runId);
  const findingOps = useMemo(() => new Set(findings.map((f) => f.evidence.op_id as string).filter(Boolean)), [findings]);

  return (
    <main className="mx-auto max-w-7xl space-y-4 p-4">
      <header className="flex items-baseline justify-between">
        <div>
          <h1 className="text-lg font-semibold tracking-tight">CATENA</h1>
          <p className="text-xs text-zinc-500">Dependency-aware stateful sequence generation and semantic defect localization</p>
        </div>
        <span className="flex items-center gap-2 text-xs text-zinc-500">
          <i className={`h-2 w-2 rounded-full ${apiErr ? "bg-red-500" : "bg-emerald-500"}`} />
          {apiErr ? "API unreachable" : API}
        </span>
      </header>

      {apiErr && (
        <p className="card border-red-500/40 p-3 text-sm text-red-300">
          Cannot reach the API ({apiErr}). Start it with <code className="font-mono">catena serve</code>.
        </p>
      )}

      <ControlBar
        activeRunId={runId}
        running={!!current?.running}
        onStarted={(id) => { setRunId(id); refresh(true); }}
        onChanged={() => refresh(true)}
      />

      <div className="grid gap-4 lg:grid-cols-[250px_1fr]">
        <RunList runs={runs} selected={runId} onSelect={setRunId} />
        <div className="min-w-0 space-y-4">
          <GraphView graph={graph} ops={stream.ops} findingOps={findingOps} />
          <Charts bench={bench} series={stream.series} live={stream} />
          <FindingCards runId={runId} findings={findings} replay={replay} />
        </div>
      </div>
    </main>
  );
}
