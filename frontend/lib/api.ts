import type { Bench, Finding, GraphData, Replay, RunInfo, StartBody } from "./types";

export const API = process.env.NEXT_PUBLIC_API_URL ?? "http://127.0.0.1:8080";

async function req<T>(path: string, init?: RequestInit): Promise<T> {
  const r = await fetch(API + path, { cache: "no-store", ...init });
  if (!r.ok) {
    let msg = await r.text();
    try {
      const d = JSON.parse(msg).detail;
      msg = typeof d === "string" ? d : JSON.stringify(d);
    } catch {}
    throw new Error(`${r.status}: ${msg}`);
  }
  return r.json() as Promise<T>;
}

const enc = encodeURIComponent;

export const listRuns = () => req<RunInfo[]>("/runs");
export const getFindings = (id: string) => req<Finding[]>(`/runs/${enc(id)}/findings`);
export const getGraph = (id: string) => req<GraphData>(`/runs/${enc(id)}/graph`);
export const getReplay = (id: string) => req<Replay>(`/runs/${enc(id)}/replay`);
export const getRepro = (id: string, fp: string) =>
  req<{ curl: string; pytest: string }>(`/runs/${enc(id)}/findings/${enc(fp)}/repro`);
export const getBench = () => req<Bench[]>("/bench");
export const startRun = (b: StartBody) =>
  req<{ run_id: string }>("/runs", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(b),
  });
export const stopRun = (id: string) => req<{ running: boolean }>(`/runs/${enc(id)}/stop`, { method: "POST" });
export const wsUrl = (id: string) => API.replace(/^http/, "ws") + `/ws/runs/${enc(id)}`;
