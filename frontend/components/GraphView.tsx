"use client";
import { useMemo } from "react";
import ReactFlow, { Background, Controls, MarkerType, type Edge, type Node } from "reactflow";
import "reactflow/dist/style.css";
import { COLORS, layout, type OpStatus } from "@/lib/graph";
import type { GraphData } from "@/lib/types";

type Props = { graph: GraphData | null; ops: Record<string, OpStatus>; findingOps: Set<string> };

const EDGE_COLOR: Record<string, string> = { structural: "#71717a", semantic: "#a78bfa", runtime: "#38bdf8" };

export default function GraphView({ graph, ops, findingOps }: Props) {
  const { nodes, edges } = useMemo(() => {
    if (!graph) return { nodes: [] as Node[], edges: [] as Edge[] };
    const pos = layout(graph);
    const nodes: Node[] = graph.nodes.map((n) => {
      let st: keyof typeof COLORS = "idle";
      if (findingOps.has(n.op_id)) st = "bad";
      else if (ops[n.op_id]) st = ops[n.op_id];
      return {
        id: n.op_id,
        position: pos[n.op_id],
        draggable: false,
        data: {
          label: (
            <div className="text-left">
              <div className="font-mono text-[10px] font-semibold tracking-wide text-zinc-400">{n.method}</div>
              <div className="font-mono text-xs text-zinc-100">{n.path}</div>
              <div className="text-[10px] text-zinc-500">{n.op_id}</div>
            </div>
          ),
        },
        style: {
          background: "#18181b",
          border: `2px solid ${COLORS[st]}`,
          boxShadow: st === "idle" ? "none" : `0 0 14px ${COLORS[st]}55`,
          borderRadius: 10,
          padding: 8,
          width: 200,
        },
      };
    });
    const edges: Edge[] = graph.edges.map((e) => ({
      id: `${e.source}->${e.target}`,
      source: e.source,
      target: e.target,
      animated: e.kind === "runtime",
      label: e.params.join(", "),
      labelStyle: { fill: "#a1a1aa", fontSize: 10 },
      labelBgStyle: { fill: "#09090b" },
      style: { stroke: EDGE_COLOR[e.kind] ?? "#71717a" },
      markerEnd: { type: MarkerType.ArrowClosed, color: EDGE_COLOR[e.kind] ?? "#71717a" },
    }));
    return { nodes, edges };
  }, [graph, ops, findingOps]);

  const legend: [string, string][] = [["2xx", COLORS.ok], ["400/422 repaired", COLORS.repaired], ["finding / 5xx", COLORS.bad], ["not hit", COLORS.idle]];
  return (
    <section className="card overflow-hidden">
      <header className="flex flex-wrap items-center justify-between gap-2 border-b border-zinc-800 px-4 py-2">
        <h2 className="text-sm font-medium">Dependency graph</h2>
        <div className="flex flex-wrap gap-3 text-xs text-zinc-400">
          {legend.map(([l, c]) => (
            <span key={l} className="flex items-center gap-1.5"><i className="h-2.5 w-2.5 rounded-sm" style={{ background: c }} />{l}</span>
          ))}
        </div>
      </header>
      <div className="h-[380px]">
        {graph && graph.nodes.length > 0 ? (
          <ReactFlow key={graph.nodes.map((n) => n.op_id).join("|")} nodes={nodes} edges={edges} fitView nodesConnectable={false} minZoom={0.3}>
            <Background color="#27272a" gap={20} />
            <Controls showInteractive={false} />
          </ReactFlow>
        ) : (
          <p className="p-6 text-sm text-zinc-500">{graph ? "Waiting for the run to start." : "Select a run to see its graph."}</p>
        )}
      </div>
    </section>
  );
}
