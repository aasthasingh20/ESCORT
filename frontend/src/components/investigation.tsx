"use client";

import { ErrorNote, TableSkeleton } from "@/components/common";
import { MitreBadges } from "@/components/detection-parts";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent } from "@/components/ui/card";
import type { Hypothesis, Investigation, InvestigationFinding } from "@/lib/api";
import { useApi } from "@/lib/hooks";
import { cn } from "@/lib/utils";

const VERDICT_STYLE: Record<Hypothesis["verdict"], string> = {
  likely: "border-red-500/40 text-red-400",
  possible: "border-amber-500/40 text-amber-400",
  unlikely: "border-border text-muted-foreground",
};

function Findings({
  title,
  items,
  mark,
  onEvent,
}: {
  title: string;
  items: InvestigationFinding[];
  mark: string;
  onEvent: (id: string) => void;
}) {
  if (!items.length) return null;
  return (
    <div className="space-y-1">
      <h4 className="text-xs uppercase tracking-wide text-muted-foreground">{title}</h4>
      <ul className="space-y-1.5">
        {items.map((f) => (
          <li key={f.check_id + f.statement} className="text-sm leading-6">
            <span className="mr-1.5 font-mono text-xs text-muted-foreground">{mark}</span>
            {f.statement}
            {f.collected && <Badge variant="outline" className="ml-1.5">collected</Badge>}
            <span className="ml-1.5 inline-flex flex-wrap gap-1 align-middle">
              {f.event_ids.slice(0, 4).map((id) => (
                <button
                  key={id}
                  type="button"
                  onClick={() => onEvent(id)}
                  className="rounded border px-1 font-mono text-[11px] text-muted-foreground hover:bg-muted hover:text-foreground"
                  title="Open event"
                >
                  {id.slice(0, 8)}
                </button>
              ))}
              {f.event_ids.length > 4 && <span className="text-xs text-muted-foreground">+{f.event_ids.length - 4}</span>}
            </span>
          </li>
        ))}
      </ul>
    </div>
  );
}

function HypothesisCard({ h, onEvent }: { h: Hypothesis; onEvent: (id: string) => void }) {
  return (
    <Card size="sm">
      <CardContent className="space-y-3">
        <div className="flex flex-wrap items-center gap-2">
          <Badge variant="outline" className={cn("capitalize", VERDICT_STYLE[h.verdict])}>{h.verdict}</Badge>
          <Badge variant="outline">{h.kind === "benign" ? "benign explanation" : "malicious explanation"}</Badge>
          <span className="font-medium">{h.title}</span>
          <span className="ml-auto font-mono text-xs text-muted-foreground" title="Heuristic ranking score, not a probability">
            score {h.confidence.toFixed(2)}
          </span>
        </div>
        <p className="text-sm text-muted-foreground">{h.description}</p>
        <Findings title="Supporting evidence" items={h.supporting} mark="+" onEvent={onEvent} />
        <Findings title="Contradicting evidence" items={h.contradicting} mark="−" onEvent={onEvent} />
        <Findings title="Gaps: not found in the stored logs" items={h.gaps} mark="?" onEvent={onEvent} />
        <MitreBadges refs={h.mitre} />
      </CardContent>
    </Card>
  );
}

export function InvestigationPanel({ incidentId, onEvent }: { incidentId: string; onEvent: (id: string) => void }) {
  const { data, error, loading } = useApi<Investigation>(`/api/v1/incidents/${encodeURIComponent(incidentId)}/investigation`);
  if (error) return <ErrorNote error={error} />;
  if (loading && !data) return <TableSkeleton rows={3} />;
  if (!data) return null;
  return (
    <div className="space-y-3">
      <p className="text-sm text-muted-foreground">
        {data.summary.hypotheses} competing explanations, ranked. {data.summary.findings_from_collected_evidence} findings came from
        extra queries beyond the incident’s own events (marked “collected”).
      </p>
      {data.hypotheses.length === 0 && <p className="text-sm">No hypothesis templates apply to this incident’s detections yet.</p>}
      {data.hypotheses.map((h) => <HypothesisCard key={h.hypothesis_id} h={h} onEvent={onEvent} />)}
      {data.unexplained_detections.length > 0 && (
        <p className="text-xs text-muted-foreground">
          No hypothesis template for: {data.unexplained_detections.map((d) => d.title).join(", ")}.
        </p>
      )}
      <p className="text-xs text-muted-foreground">{data.method}</p>
    </div>
  );
}
