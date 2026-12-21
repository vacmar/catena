import type { GraphData } from "./types";

export type OpStatus = "ok" | "repaired" | "bad";

export const COLORS = { idle: "#3f3f46", ok: "#10b981", repaired: "#f59e0b", bad: "#ef4444" } as const;

/** Layered layout: x by dependency depth, y by position within the layer. */
export function layout(g: GraphData): Record<string, { x: number; y: number }> {
  const depth: Record<string, number> = Object.fromEntries(g.nodes.map((n) => [n.op_id, 0]));
  for (let i = 0; i < g.nodes.length; i++) {
    let changed = false;
    for (const e of g.edges) {
      if (depth[e.target] < depth[e.source] + 1 && depth[e.source] + 1 < g.nodes.length) {
        depth[e.target] = depth[e.source] + 1;
        changed = true;
      }
    }
    if (!changed) break;
  }
  const rows: Record<number, number> = {};
  const pos: Record<string, { x: number; y: number }> = {};
  for (const n of g.nodes) {
    const d = depth[n.op_id];
    const r = (rows[d] = (rows[d] ?? -1) + 1);
    pos[n.op_id] = { x: d * 280, y: r * 100 };
  }
  return pos;
}
