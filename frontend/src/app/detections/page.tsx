"use client";

import { useSearchParams } from "next/navigation";
import { useState } from "react";
import { EmptyState, ErrorNote, FilterSelect, PageHeader, SeverityBadge, StatusBadge, TableSkeleton } from "@/components/common";
import { MitreBadges } from "@/components/detection-parts";
import { EventPanel } from "@/components/event-panel";
import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/textarea";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { ApiError, patch, qs, type Detection, type Paged } from "@/lib/api";
import { fmtTime, SEVERITIES, summarize } from "@/lib/format";
import { useApi } from "@/lib/hooks";
import { cn } from "@/lib/utils";

function DetectionPanel({ id, onChanged }: { id: string; onChanged: () => void }) {
  const { data, error, loading, reload } = useApi<Detection>(`/api/v1/detections/${encodeURIComponent(id)}`);
  const [note, setNote] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState<string | null>(null);
  const [eventId, setEventId] = useState<string | null>(null);

  async function review(status: "open" | "confirmed" | "false_positive") {
    setSaving(true);
    setSaveError(null);
    try {
      await patch(`/api/v1/detections/${encodeURIComponent(id)}/review`, {
        status,
        note: (note ?? data?.review_note ?? "") || null,
      });
      reload();
      onChanged();
    } catch (e) {
      setSaveError(e instanceof ApiError ? e.message : String(e));
    } finally {
      setSaving(false);
    }
  }

  return (
    <section aria-label="Detection details" className="space-y-4 rounded-lg border bg-card p-4">
      {error && <ErrorNote error={error} />}
      {loading && !data && <TableSkeleton rows={4} />}
      {data && (
        <>
          <div>
            <div className="mb-1 flex flex-wrap items-center gap-2">
              <SeverityBadge severity={data.severity} />
              <StatusBadge status={data.status} />
              <span className="font-mono text-xs text-muted-foreground">{data.rule_id}</span>
            </div>
            <h2 className="font-semibold">{data.title}</h2>
            <p className="mt-2 text-sm leading-6">{data.explanation}</p>
          </div>

          <div>
            <h3 className="mb-1 text-xs uppercase tracking-wide text-muted-foreground">MITRE ATT&amp;CK</h3>
            <MitreBadges refs={data.mitre} />
          </div>

          <div>
            <h3 className="mb-1 text-xs uppercase tracking-wide text-muted-foreground">
              Triggering evidence ({data.events?.length ?? 0} events)
            </h3>
            <ul className="max-h-56 space-y-0.5 overflow-auto text-sm">
              {data.events?.map((e) => (
                <li key={e.event_id}>
                  <button
                    type="button"
                    onClick={() => setEventId(e.event_id)}
                    className={cn("flex w-full gap-2 rounded px-1.5 py-1 text-left hover:bg-muted", eventId === e.event_id && "bg-muted")}
                  >
                    <span className="font-mono text-xs whitespace-nowrap text-muted-foreground">{fmtTime(e.timestamp, false)}</span>
                    <span className="truncate">{summarize(e)}</span>
                  </button>
                </li>
              ))}
            </ul>
          </div>
          {eventId && <EventPanel key={eventId} eventId={eventId} onClose={() => setEventId(null)} />}

          <div className="space-y-2 border-t pt-3">
            <h3 className="text-xs uppercase tracking-wide text-muted-foreground">Analyst review</h3>
            <Textarea
              aria-label="Review note"
              placeholder="Why is this a false positive / confirmed? (optional)"
              value={note ?? data.review_note ?? ""}
              onChange={(e) => setNote(e.target.value)}
              rows={2}
            />
            {saveError && <ErrorNote error={saveError} />}
            <div className="flex flex-wrap gap-2">
              <Button size="sm" variant="outline" disabled={saving} onClick={() => review("confirmed")}>Confirm</Button>
              <Button size="sm" variant="outline" disabled={saving} onClick={() => review("false_positive")}>Mark false positive</Button>
              <Button size="sm" variant="ghost" disabled={saving || data.status === "open"} onClick={() => review("open")}>Reopen</Button>
            </div>
            <p className="text-xs text-muted-foreground">
              False positives stay stored and reviewable; they stop seeding incidents and raising event severity.
              {data.reviewed_at && ` Last reviewed ${fmtTime(data.reviewed_at)}.`}
            </p>
          </div>
        </>
      )}
    </section>
  );
}

export default function DetectionsPage() {
  const params = useSearchParams();
  const [selected, setSelected] = useState<string | null>(params.get("id"));
  const [severity, setSeverity] = useState("");
  const [status, setStatus] = useState("");
  const [rule, setRule] = useState("");
  const [offset, setOffset] = useState(0);
  const PAGE = 25;

  const rules = useApi<{ items: { rule_id: string; title: string }[] }>("/api/v1/detection-rules");
  const { data, error, loading, reload } = useApi<Paged<Detection>>(
    `/api/v1/detections${qs({ limit: PAGE, offset, severity, status, rule_id: rule })}`,
  );
  const reset = <T,>(set: (v: T) => void) => (v: T) => { set(v); setOffset(0); };

  return (
    <>
      <PageHeader title="Detections" description="Rule-based findings. Each one cites the exact events that triggered it." />
      <div className="mb-3 flex flex-wrap gap-2">
        <FilterSelect label="Rule" value={rule} onChange={reset(setRule)} options={(rules.data?.items ?? []).map((r) => ({ value: r.rule_id, label: r.title }))} />
        <FilterSelect label="Severity" value={severity} onChange={reset(setSeverity)} options={SEVERITIES.map((v) => ({ value: v, label: v }))} />
        <FilterSelect label="Status" value={status} onChange={reset(setStatus)} options={["open", "confirmed", "false_positive"].map((v) => ({ value: v, label: v.replace("_", " ") }))} />
      </div>
      {error && <ErrorNote error={error} />}
      <div className={cn("grid gap-4", selected && "xl:grid-cols-[1fr_480px]")}>
        <div className="min-w-0">
          {loading && !data && <TableSkeleton />}
          {data && data.items.length === 0 && (
            <EmptyState title="No detections" hint="Import events, then use “Run analysis” on the Overview page." />
          )}
          {data && data.items.length > 0 && (
            <>
              <div className="rounded-lg border">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Severity</TableHead>
                      <TableHead>Detection</TableHead>
                      <TableHead className="text-right">Events</TableHead>
                      <TableHead>First seen</TableHead>
                      <TableHead>Status</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {data.items.map((d) => (
                      <TableRow key={d.detection_id} data-state={selected === d.detection_id ? "selected" : undefined} onClick={() => setSelected(d.detection_id)} className="cursor-pointer">
                        <TableCell><SeverityBadge severity={d.severity} /></TableCell>
                        <TableCell className="w-full max-w-0">
                          <button type="button" className="block max-w-full truncate text-left font-medium hover:underline focus-visible:underline focus-visible:outline-none" onClick={(e) => { e.stopPropagation(); setSelected(d.detection_id); }}>
                            {d.title}
                          </button>
                          <p className="truncate text-xs text-muted-foreground">{d.explanation}</p>
                        </TableCell>
                        <TableCell className="text-right tabular-nums">{d.event_count}</TableCell>
                        <TableCell className="font-mono text-xs whitespace-nowrap">{fmtTime(d.first_seen)}</TableCell>
                        <TableCell><StatusBadge status={d.status} /></TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>
              <div className="mt-3 flex items-center justify-between text-sm text-muted-foreground">
                <span>{offset + 1}–{Math.min(offset + PAGE, data.total)} of {data.total}</span>
                <div className="flex gap-2">
                  <Button variant="outline" size="sm" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE))}>Prev</Button>
                  <Button variant="outline" size="sm" disabled={offset + PAGE >= data.total} onClick={() => setOffset(offset + PAGE)}>Next</Button>
                </div>
              </div>
            </>
          )}
        </div>
        {selected && (
          <div className="xl:sticky xl:top-4 xl:max-h-[calc(100vh-2rem)] xl:self-start xl:overflow-auto">
            <DetectionPanel key={selected} id={selected} onChanged={reload} />
          </div>
        )}
      </div>
    </>
  );
}
