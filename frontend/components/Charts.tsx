"use client";
import { Bar, BarChart, CartesianGrid, Legend, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import type { Bench, MetricSet } from "@/lib/types";

const C = { catena: "#34d399", schemathesis: "#a78bfa" };
const axis = { stroke: "#71717a", fontSize: 11 };
const tip = { contentStyle: { background: "#18181b", border: "1px solid #3f3f46", borderRadius: 8, fontSize: 12 }, cursor: { fill: "#27272a66" } };
const pct = (v: number) => `${Math.round(v * 100)}%`;

function Panel({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <div className="card p-3">
      <h3 className="mb-2 text-xs uppercase tracking-wide text-zinc-500">{title}</h3>
      <div className="h-48">{children}</div>
    </div>
  );
}

function compare(b: Bench, key: keyof MetricSet) {
  return b.comparison.targets.map((t) => ({
    name: t.bug_id,
    catena: (t.catena?.[key] as number | null) ?? undefined,
    schemathesis: (t.schemathesis?.[key] as number | null) ?? undefined,
  }));
}

function BarPanel({ title, data, percent }: { title: string; data: ReturnType<typeof compare>; percent?: boolean }) {
  return (
    <Panel title={title}>
      <ResponsiveContainer>
        <BarChart data={data} margin={{ left: -10, right: 8, top: 4 }}>
          <CartesianGrid stroke="#27272a" vertical={false} />
          <XAxis dataKey="name" {...axis} />
          <YAxis {...axis} tickFormatter={percent ? pct : undefined} domain={percent ? [0, 1] : [0, "auto"]} allowDecimals={!!percent} />
          <Tooltip {...tip} formatter={(v: number) => (percent ? pct(v) : v)} />
          <Legend wrapperStyle={{ fontSize: 11 }} />
          <Bar dataKey="catena" name="CATENA" fill={C.catena} radius={[4, 4, 0, 0]} />
          <Bar dataKey="schemathesis" name="Schemathesis" fill={C.schemathesis} radius={[4, 4, 0, 0]} />
        </BarChart>
      </ResponsiveContainer>
    </Panel>
  );
}

type Props = { bench: Bench | null; series: { n: number; rate: number }[]; live: { total: number; ok2xx: number; repaired: number } };

export default function Charts({ bench, series, live }: Props) {
  const empty = !bench || bench.comparison.dry_run || bench.comparison.targets.length === 0;
  return (
    <section className="space-y-3">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h2 className="text-sm font-medium">CATENA vs Schemathesis</h2>
        <span className="text-xs text-zinc-500">
          {bench ? `${bench.bench_id} · budget ${bench.comparison.budget_s}s · seeds ${bench.comparison.seeds.join(",")}${bench.comparison.dry_run ? " · dry run" : ""}` : "no benchmark yet"}
        </span>
      </div>
      {empty ? (
        <p className="card p-4 text-sm text-zinc-500">
          No benchmark data. Run <code className="rounded bg-zinc-800 px-1.5 py-0.5 font-mono text-xs text-zinc-300">catena bench --targets benchmark/targets.yaml</code> (not a dry run) to populate the comparison.
        </p>
      ) : (
        <div className="grid gap-3 md:grid-cols-3">
          <BarPanel title="Valid 2xx rate" data={compare(bench!, "valid_2xx_rate")} percent />
          <BarPanel title="Operation coverage" data={compare(bench!, "op_coverage")} percent />
          <BarPanel title="Verified true positives" data={compare(bench!, "verified_tp")} />
        </div>
      )}
      <Panel title={`Live run: cumulative 2xx rate (${live.total} requests, ${live.repaired} repaired)`}>
        {series.length ? (
          <ResponsiveContainer>
            <LineChart data={series} margin={{ left: -10, right: 8, top: 4 }}>
              <CartesianGrid stroke="#27272a" vertical={false} />
              <XAxis dataKey="n" {...axis} />
              <YAxis {...axis} tickFormatter={pct} domain={[0, 1]} />
              <Tooltip {...tip} formatter={(v: number) => pct(v)} labelFormatter={(n) => `request ${n}`} />
              <Line type="monotone" dataKey="rate" name="2xx rate" stroke={C.catena} dot={false} strokeWidth={2} isAnimationActive={false} />
            </LineChart>
          </ResponsiveContainer>
        ) : (
          <p className="text-sm text-zinc-500">Waiting for traces.</p>
        )}
      </Panel>
    </section>
  );
}
