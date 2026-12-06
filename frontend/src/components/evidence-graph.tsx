"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import {
  Background,
  Controls,
  Handle,
  MarkerType,
  Position,
  ReactFlow,
  type Edge,
  type Node,
  type NodeProps,
  type ReactFlowInstance,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { graphlib, layout } from "@dagrejs/dagre";
import { Activity, Cpu, FileText, Globe, Server, ShieldAlert, User } from "lucide-react";
import type { GraphData, GraphEdge, GraphNode } from "@/lib/api";
import { SEVERITY_DOT, truncate } from "@/lib/format";
import { cn } from "@/lib/utils";

const W = 190;
const H = 46;

const ICONS = {
  user: User,
  host: Server,
  ip: Globe,
  process: Cpu,
  file: FileText,
  event: Activity,
  incident: ShieldAlert,
} as const;

const TYPE_STYLE: Record<GraphNode["type"], string> = {
  user: "border-sky-500/60",
  host: "border-emerald-500/60",
  ip: "border-amber-500/60",
  process: "border-violet-500/60",
  file: "border-pink-500/60",
  event: "border-slate-500/60",
  incident: "border-red-500/70",
};

type NodeData = { node: GraphNode; selected: boolean };
type FlowNode = Node<NodeData, "entity">;

function EntityNode({ data }: NodeProps<FlowNode>) {
  const { node, selected } = data;
  const Icon = ICONS[node.type];
  return (
    <div
      className={cn(
        "flex w-47.5 items-center gap-2 rounded-lg border bg-card px-2.5 py-2 text-xs shadow-sm",
        TYPE_STYLE[node.type],
        node.type === "event" && node.role === "context" && "border-dashed",
        selected && "ring-2 ring-ring",
      )}
      title={`${node.type}: ${node.label}`}
    >
      <Handle type="target" position={Position.Left} className="size-1.5! bg-muted-foreground!" />
      <Icon className="size-4 shrink-0 text-muted-foreground" />
      <div className="min-w-0">
        <p className="truncate font-medium">{truncate(node.label, 26)}</p>
        <p className="text-[10px] text-muted-foreground uppercase tracking-wide">
          {node.type}
          {node.type === "event" && node.role === "context" ? " · context" : ""}
        </p>
      </div>
      {node.type === "event" && node.severity && node.severity !== "info" && (
        <span className={cn("ml-auto size-2 shrink-0 rounded-full", SEVERITY_DOT[node.severity])} />
      )}
      <Handle type="source" position={Position.Right} className="size-1.5! bg-muted-foreground!" />
    </div>
  );
}

const nodeTypes = { entity: EntityNode };

export type GraphSelection = { kind: "node"; id: string } | { kind: "edge"; id: string } | null;

export function EvidenceGraph({
  graph,
  selection,
  onSelect,
}: {
  graph: GraphData;
  selection: GraphSelection;
  onSelect: (s: GraphSelection) => void;
}) {
  const [showEvents, setShowEvents] = useState(false);
  const wrapRef = useRef<HTMLDivElement>(null);
  const rfRef = useRef<ReactFlowInstance<FlowNode, Edge> | null>(null);

  // Re-fit when the canvas is resized (e.g. the detail panel opens beside it).
  useEffect(() => {
    const el = wrapRef.current;
    if (!el) return;
    let timer: ReturnType<typeof setTimeout>;
    const ro = new ResizeObserver(() => {
      clearTimeout(timer);
      timer = setTimeout(() => rfRef.current?.fitView({ padding: 0.15, duration: 200 }), 150);
    });
    ro.observe(el);
    return () => {
      ro.disconnect();
      clearTimeout(timer);
    };
  }, []);

  const { nodes, edges } = useMemo(() => {
    const keep = (n: GraphNode) => showEvents || (n.type !== "event" && n.type !== "incident");
    const visible = graph.nodes.filter(keep);
    const ids = new Set(visible.map((n) => n.id));
    const visEdges = graph.edges.filter((e) => ids.has(e.source) && ids.has(e.target));

    const g = new graphlib.Graph();
    g.setGraph({ rankdir: "LR", nodesep: 22, ranksep: 110 });
    g.setDefaultEdgeLabel(() => ({}));
    visible.forEach((n) => g.setNode(n.id, { width: W, height: H }));
    visEdges.forEach((e) => g.setEdge(e.source, e.target));
    layout(g);

    const flowNodes: FlowNode[] = visible.map((n) => {
      const p = g.node(n.id);
      return {
        id: n.id,
        type: "entity",
        position: { x: p.x - W / 2, y: p.y - H / 2 },
        data: { node: n, selected: selection?.kind === "node" && selection.id === n.id },
      };
    });
    const flowEdges: Edge[] = visEdges.map((e: GraphEdge) => {
      const inferred = e.kind === "inferred";
      const isSel = selection?.kind === "edge" && selection.id === e.id;
      return {
        id: e.id,
        source: e.source,
        target: e.target,
        label: inferred ? `correlated (${e.score?.toFixed(2)})` : (e.detail ?? e.type),
        markerEnd: { type: MarkerType.ArrowClosed },
        style: {
          strokeDasharray: inferred ? "6 4" : undefined,
          strokeWidth: isSel ? 2.5 : 1.25,
          stroke: isSel ? "var(--ring)" : undefined,
        },
        labelStyle: { fontSize: 10 },
        labelBgPadding: [4, 2] as [number, number],
      };
    });
    return { nodes: flowNodes, edges: flowEdges };
  }, [graph, showEvents, selection]);

  return (
    <div className="space-y-2">
      <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted-foreground">
        <label className="flex cursor-pointer items-center gap-2">
          <input type="checkbox" checked={showEvents} onChange={(e) => setShowEvents(e.target.checked)} />
          Show event nodes and correlation links
        </label>
        <span className="flex items-center gap-3">
          <span className="flex items-center gap-1"><span className="inline-block h-0 w-5 border-t-2 border-foreground/70" /> observed in event fields</span>
          <span className="flex items-center gap-1"><span className="inline-block h-0 w-5 border-t-2 border-dashed border-foreground/70" /> inferred by correlation</span>
        </span>
      </div>
      <div ref={wrapRef} className="h-140 overflow-hidden rounded-lg border" aria-label="Evidence graph">
        <ReactFlow
          key={showEvents ? "with-events" : "entities"}
          onInit={(instance) => {
            rfRef.current = instance;
          }}
          nodes={nodes}
          edges={edges}
          nodeTypes={nodeTypes}
          fitView
          fitViewOptions={{ padding: 0.15 }}
          minZoom={0.15}
          nodesConnectable={false}
          onNodeClick={(_, n) => onSelect({ kind: "node", id: n.id })}
          onEdgeClick={(_, e) => onSelect({ kind: "edge", id: e.id })}
          onPaneClick={() => onSelect(null)}
        >
          <Background gap={20} />
          <Controls showInteractive={false} />
        </ReactFlow>
      </div>
      <p className="text-xs text-muted-foreground">
        {graph.stats.nodes} nodes, {graph.stats.edges} edges. Click any node or edge to see the events that support it.
      </p>
    </div>
  );
}
