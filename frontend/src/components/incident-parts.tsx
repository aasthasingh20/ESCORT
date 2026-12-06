"use client";

import { SeverityBadge } from "@/components/common";
import { Badge } from "@/components/ui/badge";
import type { GraphData, IncidentDetail, IncidentEvent } from "@/lib/api";
import { fmtTime, SEVERITY_DOT, summarize } from "@/lib/format";
import type { GraphSelection } from "@/components/evidence-graph";
import { cn } from "@/lib/utils";

export type Selection = { kind: "event"; id: string } | { kind: "graph"; sel: NonNullable<GraphSelection> } | null;

/** Chronological events with the reason each context event was pulled in. */
export function Timeline({
  incident,
  selectedEvent,
  onSelect,
}: {
  incident: IncidentDetail;
  selectedEvent: string | null;
  onSelect: (id: string) => void;
}) {
  const detTitle = new Map(incident.detections.map((d) => [d.detection_id, d]));
  const byId = new Map(incident.events.map((e) => [e.event_id, e]));
  const why = new Map<string, string>();
  for (const r of incident.relationships) {
    for (const [self, other] of [[r.dst, r.src], [r.src, r.dst]] as const) {
      const me = byId.get(self);
      const them = byId.get(other);
      if (me?.role === "context" && them?.role === "detected" && !why.has(self)) {
        why.set(self, `${r.reasons.map((x) => x.explanation).join(" ")} (link score ${r.score.toFixed(2)})`);
      }
    }
  }

  return (
    <ol className="relative space-y-1 border-l pl-5">
      {incident.events.map((e: IncidentEvent) => {
        const dets = e.detection_ids.map((id) => detTitle.get(id)).filter(Boolean);
        const top = dets.length ? dets[0]!.severity : "info";
        return (
          <li key={e.event_id} className="relative">
            <span className={cn("absolute top-3 -left-[26px] size-2.5 rounded-full ring-4 ring-background", SEVERITY_DOT[top])} />
            <button
              type="button"
              onClick={() => onSelect(e.event_id)}
              className={cn(
                "w-full rounded-lg border border-transparent px-3 py-2 text-left transition-colors hover:bg-muted",
                selectedEvent === e.event_id && "border-ring bg-muted",
                e.role === "context" && "border-dashed border-border",
              )}
            >
              <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
                <span className="font-mono">{fmtTime(e.timestamp, false)}</span>
                <span className="font-mono">{e.event_type}</span>
                {e.role === "context" && <Badge variant="outline">context</Badge>}
              </div>
              <p className="mt-0.5 text-sm break-words">{summarize(e)}</p>
              {dets.length > 0 && (
                <div className="mt-1 flex flex-wrap gap-1.5">
                  {dets.map((d) => (
                    <span key={d!.detection_id} className="flex items-center gap-1 text-xs">
                      <SeverityBadge severity={d!.severity} className="h-4 px-1.5 text-[10px]" />
                      {d!.title}
                    </span>
                  ))}
                </div>
              )}
              {e.role === "context" && why.get(e.event_id) && (
                <p className="mt-1 text-xs text-muted-foreground">
                  <span className="font-medium text-foreground/80">Why it is here:</span> {why.get(e.event_id)}
                </p>
              )}
            </button>
          </li>
        );
      })}
    </ol>
  );
}

/** What supports the selected graph node or edge. Nothing is shown that lacks evidence. */
export function GraphSelectionPanel({
  graph,
  incident,
  sel,
  onEvent,
}: {
  graph: GraphData;
  incident: IncidentDetail;
  sel: NonNullable<GraphSelection>;
  onEvent: (id: string) => void;
}) {
  const byId = new Map(incident.events.map((e) => [e.event_id, e]));
  const node = sel.kind === "node" ? graph.nodes.find((n) => n.id === sel.id) : undefined;
  const edge = sel.kind === "edge" ? graph.edges.find((e) => e.id === sel.id) : undefined;
  const nodeLabel = (id: string) => graph.nodes.find((n) => n.id === id)?.label ?? id;
  const evidence = node?.evidence_event_ids ?? edge?.evidence_event_ids ?? [];

  return (
    <section aria-label="Graph selection" className="space-y-3 rounded-lg border bg-card p-4 text-sm">
      {node && (
        <>
          <div className="flex items-center gap-2">
            <Badge variant="outline" className="uppercase">{node.type}</Badge>
            <h2 className="font-semibold break-all">{node.label}</h2>
          </div>
          <p className="text-xs text-muted-foreground">
            Seen {fmtTime(node.first_seen)} → {fmtTime(node.last_seen, false)}
          </p>
          {node.type === "event" && node.raw_ref && (
            <p className="font-mono text-xs break-all text-muted-foreground">raw {node.raw_ref}</p>
          )}
        </>
      )}
      {edge && (
        <>
          <div className="flex flex-wrap items-center gap-2">
            <Badge variant="outline" className={cn(edge.kind === "inferred" && "border-dashed")}>{edge.kind}</Badge>
            <span className="font-medium">{nodeLabel(edge.source)} — {edge.type} → {nodeLabel(edge.target)}</span>
          </div>
          <p className="leading-6">{edge.explanation}</p>
          <p className="text-xs text-muted-foreground">Derived from: <span className="font-mono">{edge.derivation}</span></p>
          {edge.kind === "inferred" && edge.reasons && (
            <div className="text-xs">
              <p className="mb-1 text-muted-foreground">
                Score {edge.score?.toFixed(2)} (heuristic ranking, not a probability). A correlation link is a lead for the analyst, not proof.
              </p>
              <ul className="list-disc space-y-0.5 pl-4">
                {edge.reasons.map((r) => (
                  <li key={r.type}><span className="font-mono">{r.type}</span> ({r.weight}): {r.explanation}</li>
                ))}
              </ul>
            </div>
          )}
        </>
      )}
      <div>
        <h3 className="mb-1 text-xs uppercase tracking-wide text-muted-foreground">Supporting events ({evidence.length})</h3>
        <ul className="max-h-64 space-y-0.5 overflow-auto">
          {evidence.map((id) => {
            const e = byId.get(id);
            return (
              <li key={id}>
                <button type="button" onClick={() => onEvent(id)} className="flex w-full gap-2 rounded px-1.5 py-1 text-left hover:bg-muted">
                  <span className="font-mono text-xs whitespace-nowrap text-muted-foreground">{e ? fmtTime(e.timestamp, false) : ""}</span>
                  <span className="truncate">{e ? summarize(e) : id}</span>
                </button>
              </li>
            );
          })}
        </ul>
      </div>
    </section>
  );
}
