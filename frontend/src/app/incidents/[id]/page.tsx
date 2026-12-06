"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { useState } from "react";
import { ArrowLeft } from "lucide-react";
import { ErrorNote, SeverityBadge, StatusBadge, TableSkeleton } from "@/components/common";
import { MitreBadges } from "@/components/detection-parts";
import { EventPanel } from "@/components/event-panel";
import { EvidenceGraph } from "@/components/evidence-graph";
import { InvestigationPanel } from "@/components/investigation";
import { GraphSelectionPanel, Timeline, type Selection } from "@/components/incident-parts";
import { Badge } from "@/components/ui/badge";
import { Button, buttonVariants } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { ApiError, patch, type GraphData, type IncidentDetail, type IncidentStatus } from "@/lib/api";
import { fmtDuration, fmtTime, summarize } from "@/lib/format";
import { useApi } from "@/lib/hooks";
import { cn } from "@/lib/utils";

const STATUSES: IncidentStatus[] = ["new", "investigating", "confirmed", "dismissed"];

function AnalystControls({ incident, onSaved }: { incident: IncidentDetail; onSaved: () => void }) {
  const [status, setStatus] = useState<IncidentStatus | null>(null);
  const [notes, setNotes] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);

  const curStatus = status ?? incident.status;
  const curNotes = notes ?? incident.notes ?? "";
  const dirty = curStatus !== incident.status || curNotes !== (incident.notes ?? "");

  async function save() {
    setBusy(true);
    setError(null);
    setSaved(false);
    try {
      await patch(`/api/v1/incidents/${incident.incident_id}`, { status: curStatus, notes: curNotes || null });
      setStatus(null);
      setNotes(null);
      setSaved(true);
      onSaved();
    } catch (e) {
      setError(e instanceof ApiError ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card size="sm">
      <CardContent className="space-y-2">
        <div className="flex flex-wrap items-center gap-2">
          <label className="text-xs uppercase tracking-wide text-muted-foreground" htmlFor="status">Status</label>
          <select
            id="status"
            value={curStatus}
            onChange={(e) => setStatus(e.target.value as IncidentStatus)}
            className="h-8 rounded-lg border border-input bg-background px-2 text-sm capitalize dark:bg-input/30"
          >
            {STATUSES.map((s) => <option key={s} value={s}>{s}</option>)}
          </select>
          <Button size="sm" onClick={save} disabled={busy || !dirty}>{busy ? "Saving…" : "Save"}</Button>
          {saved && !dirty && <span className="text-xs text-emerald-400">Saved</span>}
        </div>
        <Textarea aria-label="Investigation notes" placeholder="Investigation notes…" rows={2} value={curNotes} onChange={(e) => setNotes(e.target.value)} />
        {error && <ErrorNote error={error} />}
      </CardContent>
    </Card>
  );
}

function Chips({ label, items }: { label: string; items: string[] }) {
  if (!items.length) return null;
  return (
    <div className="flex flex-wrap items-center gap-1.5 text-sm">
      <span className="w-12 text-xs uppercase tracking-wide text-muted-foreground">{label}</span>
      {items.map((i) => <Badge key={i} variant="outline" className="font-mono">{i}</Badge>)}
    </div>
  );
}

export default function WorkspacePage() {
  const { id } = useParams<{ id: string }>();
  const inc = useApi<IncidentDetail>(`/api/v1/incidents/${encodeURIComponent(id)}`);
  const graph = useApi<GraphData>(`/api/v1/incidents/${encodeURIComponent(id)}/graph`);
  const [sel, setSel] = useState<Selection>(null);
  const incident = inc.data;

  const detected = incident?.events.filter((e) => e.role === "detected").length ?? 0;
  const byId = new Map(incident?.events.map((e) => [e.event_id, e]));

  return (
    <>
      <Link href="/incidents" className="mb-3 inline-flex items-center gap-1 text-sm text-muted-foreground hover:text-foreground">
        <ArrowLeft className="size-4" /> Incidents
      </Link>
      {inc.error && <ErrorNote error={inc.error} />}
      {inc.loading && !incident && <TableSkeleton rows={5} />}

      {incident && (
        <div className="space-y-5">
          <div className="flex flex-wrap items-start justify-between gap-4">
            <div className="min-w-0 space-y-2">
              <div className="flex flex-wrap items-center gap-2">
                <SeverityBadge severity={incident.severity} />
                <StatusBadge status={incident.status} />
                <span className="font-mono text-xs text-muted-foreground">{incident.incident_id}</span>
              </div>
              <h1 className="text-xl font-semibold tracking-tight">{incident.title}</h1>
              <p className="text-sm text-muted-foreground">
                {fmtTime(incident.first_seen)} → {fmtTime(incident.last_seen, false)} ({fmtDuration(incident.first_seen, incident.last_seen)}) ·{" "}
                {incident.events.length} events ({detected} detected, {incident.events.length - detected} context) · {incident.detections.length} detections
              </p>
              <div className="space-y-1">
                <Chips label="Hosts" items={incident.entities.hosts} />
                <Chips label="Users" items={incident.entities.users} />
                <Chips label="IPs" items={incident.entities.ips} />
              </div>
            </div>
            <div className="w-full max-w-md space-y-2">
              <AnalystControls incident={incident} onSaved={inc.reload} />
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-xs uppercase tracking-wide text-muted-foreground">Report</span>
                <a className={buttonVariants({ variant: "outline", size: "sm" })} href={`/api/v1/incidents/${encodeURIComponent(id)}/report?format=md&download=true`}>
                  Markdown
                </a>
                <a className={buttonVariants({ variant: "outline", size: "sm" })} href={`/api/v1/incidents/${encodeURIComponent(id)}/report?format=html`} target="_blank" rel="noopener noreferrer">
                  HTML / print to PDF
                </a>
              </div>
            </div>
          </div>

          <div className={cn("grid gap-4", sel && "xl:grid-cols-[1fr_440px]")}>
            <Tabs defaultValue="timeline" className="min-w-0">
              <TabsList>
                <TabsTrigger value="timeline">Timeline</TabsTrigger>
                <TabsTrigger value="graph">Evidence graph</TabsTrigger>
                <TabsTrigger value="hypotheses">Hypotheses</TabsTrigger>
                <TabsTrigger value="detections">Detections &amp; ATT&amp;CK</TabsTrigger>
                <TabsTrigger value="links">Why linked</TabsTrigger>
              </TabsList>

              <TabsContent value="timeline" className="pt-3">
                <Timeline incident={incident} selectedEvent={sel?.kind === "event" ? sel.id : null} onSelect={(eid) => setSel({ kind: "event", id: eid })} />
              </TabsContent>

              <TabsContent value="graph" className="pt-3">
                {graph.error && <ErrorNote error={graph.error} />}
                {graph.loading && !graph.data && <TableSkeleton rows={4} />}
                {graph.data && (
                  <EvidenceGraph graph={graph.data} selection={sel?.kind === "graph" ? sel.sel : null} onSelect={(s) => setSel(s ? { kind: "graph", sel: s } : null)} />
                )}
              </TabsContent>

              <TabsContent value="hypotheses" className="pt-3">
                <InvestigationPanel incidentId={id} onEvent={(eid) => setSel({ kind: "event", id: eid })} />
              </TabsContent>

              <TabsContent value="detections" className="space-y-3 pt-3">
                {incident.detections.map((d) => (
                  <Card key={d.detection_id} size="sm">
                    <CardContent className="space-y-2">
                      <div className="flex flex-wrap items-center gap-2">
                        <SeverityBadge severity={d.severity} />
                        <span className="font-medium">{d.title}</span>
                        <StatusBadge status={d.status} />
                      </div>
                      <p className="text-sm leading-6">{d.explanation}</p>
                      <MitreBadges refs={d.mitre} />
                      <Link href={`/detections?id=${d.detection_id}`} className="text-xs text-muted-foreground hover:underline">
                        Review this detection →
                      </Link>
                    </CardContent>
                  </Card>
                ))}
                <p className="text-xs text-muted-foreground">
                  ATT&amp;CK mappings are context for the analyst. “Observed” means the behavior appears in the events; “inferred” needs confirmation. Neither is proof of an attack.
                </p>
              </TabsContent>

              <TabsContent value="links" className="space-y-2 pt-3">
                <p className="text-sm text-muted-foreground">
                  Every link between events has an explanation. Events are never connected by time alone.
                </p>
                {incident.relationships.length === 0 && <p className="text-sm">No links: this incident is a single event.</p>}
                {incident.relationships.map((r) => (
                  <Card key={`${r.src}-${r.dst}`} size="sm">
                    <CardContent className="space-y-1 text-sm">
                      <div className="flex flex-wrap items-center gap-2">
                        <button type="button" className="truncate text-left hover:underline" onClick={() => setSel({ kind: "event", id: r.src })}>
                          {byId.get(r.src) ? summarize(byId.get(r.src)!) : r.src}
                        </button>
                        <span className="text-muted-foreground">→</span>
                        <button type="button" className="truncate text-left hover:underline" onClick={() => setSel({ kind: "event", id: r.dst })}>
                          {byId.get(r.dst) ? summarize(byId.get(r.dst)!) : r.dst}
                        </button>
                        <Badge variant="outline" className="ml-auto">score {r.score.toFixed(2)}</Badge>
                      </div>
                      <ul className="list-disc pl-5 text-xs text-muted-foreground">
                        {r.reasons.map((x) => <li key={x.type}><span className="font-mono">{x.type}</span>: {x.explanation}</li>)}
                      </ul>
                    </CardContent>
                  </Card>
                ))}
              </TabsContent>
            </Tabs>

            {sel && (
              <div className="xl:sticky xl:top-4 xl:max-h-[calc(100vh-2rem)] xl:self-start xl:overflow-auto">
                {sel.kind === "event" && <EventPanel key={sel.id} eventId={sel.id} onClose={() => setSel(null)} />}
                {sel.kind === "graph" && graph.data && (
                  <GraphSelectionPanel graph={graph.data} incident={incident} sel={sel.sel} onEvent={(eid) => setSel({ kind: "event", id: eid })} />
                )}
              </div>
            )}
          </div>
        </div>
      )}
    </>
  );
}
