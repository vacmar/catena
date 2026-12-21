"use client";
import { useEffect, useState } from "react";
import { wsUrl } from "@/lib/api";
import type { OpStatus } from "@/lib/graph";
import type { TraceRecord } from "@/lib/types";

export type Stream = {
  ops: Record<string, OpStatus>;
  total: number;
  ok2xx: number;
  repaired: number;
  errors: number;
  series: { n: number; rate: number }[]; // cumulative 2xx rate, decimated
  stride: number;
  connected: boolean;
  done: boolean;
};

const empty = (): Stream => ({ ops: {}, total: 0, ok2xx: 0, repaired: 0, errors: 0, series: [], stride: 1, connected: false, done: false });
const rank: Record<OpStatus, number> = { ok: 1, repaired: 2, bad: 3 };

function apply(s: Stream, recs: TraceRecord[]): Stream {
  const ops = { ...s.ops };
  let { total, ok2xx, repaired, errors, stride } = s;
  let series = s.series.slice();
  const raise = (op: string, st: OpStatus) => {
    if (!ops[op] || rank[st] > rank[ops[op]]) ops[op] = st;
  };
  for (const r of recs) {
    total++;
    const good = r.status !== null && r.status >= 200 && r.status < 300;
    if (good) ok2xx++;
    if (r.status === null || r.status >= 500) {
      errors++;
      if (r.status !== null) raise(r.op_id, "bad");
    } else if (r.repaired && good) {
      repaired++;
      raise(r.op_id, "repaired");
    } else if (good) raise(r.op_id, "ok");
    if (total % stride === 0) {
      series.push({ n: total, rate: ok2xx / total });
      if (series.length > 300) {
        series = series.filter((_, i) => i % 2 === 0);
        stride *= 2;
      }
    }
  }
  return { ...s, ops, total, ok2xx, repaired, errors, series, stride };
}

/** Streams traces for a run over /ws/runs/{id}; the socket closes when the run completes. */
export function useRunStream(runId: string | null): Stream {
  const [s, setS] = useState<Stream>(empty);
  useEffect(() => {
    setS(empty());
    if (!runId) return;
    let buf: TraceRecord[] = [];
    const flush = () => {
      if (!buf.length) return;
      const batch = buf;
      buf = [];
      setS((cur) => apply(cur, batch));
    };
    const ws = new WebSocket(wsUrl(runId));
    const timer = setInterval(flush, 150);
    ws.onopen = () => setS((c) => ({ ...c, connected: true }));
    ws.onmessage = (m) => {
      try {
        buf.push(JSON.parse(m.data));
      } catch {}
    };
    ws.onclose = () => {
      flush();
      setS((c) => ({ ...c, connected: false, done: true }));
    };
    return () => {
      clearInterval(timer);
      ws.onclose = null;
      ws.close();
    };
  }, [runId]);
  return s;
}
