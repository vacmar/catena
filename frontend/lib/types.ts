export type TraceRecord = {
  step: number;
  user: string;
  op_id: string;
  method: string;
  url: string;
  status: number | null;
  repaired: boolean;
  mutation: string | null;
  elapsed_ms: number;
  t_s: number;
  error: string | null;
};

export type Finding = {
  severity: "high" | "medium" | "low";
  layer: string;
  fingerprint: string;
  evidence: Record<string, any>;
  trace_indices: number[];
};

export type GraphData = {
  nodes: { op_id: string; method: string; path: string }[];
  edges: { source: string; target: string; kind: string; params: string[]; score: number }[];
};

export type Summary = {
  run_id: string;
  requests?: number;
  findings?: number | null;
  target?: string;
  stopped?: boolean;
  timed_out?: boolean;
  duration_s?: number;
};

export type RunInfo = { run_id: string; summary: Summary | null; complete: boolean; running: boolean };

export type Replay = Record<string, { buggy?: string; patched?: string; verdict?: string }>;

export type MetricSet = {
  valid_2xx_rate: number | null;
  op_coverage: number | null;
  verified_tp: number | null;
  time_to_first_bug_s: number | null;
  false_positive_rate: number | null;
  repairs_cached: number | null;
  status: string;
};

export type Bench = {
  bench_id: string;
  comparison: {
    budget_s: number;
    seeds: number[];
    dry_run: boolean;
    targets: { target: string; bug_id: string; catena?: MetricSet; schemathesis?: MetricSet }[];
  };
};

export type StartBody = { target_url: string; spec_path: string; seeds: number[]; budget_s: number; semantic?: boolean };
