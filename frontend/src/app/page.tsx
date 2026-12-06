"use client";

import Link from "next/link";
import { useState } from "react";
import { Play, Sparkles } from "lucide-react";
import { EmptyState, ErrorNote, PageHeader, SeverityBadge, Stat, StatusBadge, TableSkeleton } from "@/components/common";
import { Button, buttonVariants } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { ApiError, post, type Overview } from "@/lib/api";
import { useApi } from "@/lib/hooks";
import { fmtTime } from "@/lib/format";
import { cn } from "@/lib/utils";

interface RunSummary {
  detection?: { detections_found: number; new: number };
  correlation?: { incidents: number; new: number };
}

export default function OverviewPage() {
  const { data, error, loading, reload } = useApi<Overview>("/api/v1/overview");
  const [busy, setBusy] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [lastRun, setLastRun] = useState<string | null>(null);

  async function run(kind: "analysis" | "demo") {
    setBusy(kind);
    setActionError(null);
    try {
      if (kind === "demo") {
        const r = await post<RunSummary>("/api/v1/demo/load");
        setLastRun(`Demo data loaded: ${r.detection?.detections_found ?? 0} detections, ${r.correlation?.incidents ?? 0} incidents.`);
      } else {
        const d = await post<{ detections_found: number; new: number }>("/api/v1/detections/run");
        const c = await post<{ incidents: number; new: number }>("/api/v1/correlation/run");
        setLastRun(`Analysis complete: ${d.detections_found} detections (${d.new} new), ${c.incidents} incident candidates (${c.new} new).`);
      }
      reload();
    } catch (e) {
      setActionError(e instanceof ApiError ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  }

  const sources = data ? Object.entries(data.events_by_source) : [];
  const maxSource = Math.max(1, ...sources.map(([, n]) => n));

  return (
    <>
      <PageHeader
        title="Overview"
        description="What has been ingested, what was detected, and what needs investigating."
        actions={
          <>
            <Button variant="outline" onClick={() => run("demo")} disabled={busy !== null}>
              <Sparkles /> {busy === "demo" ? "Loading…" : "Load demo data"}
            </Button>
            <Button onClick={() => run("analysis")} disabled={busy !== null || !data?.total_events}>
              <Play /> {busy === "analysis" ? "Running…" : "Run analysis"}
            </Button>
          </>
        }
      />
      {error && <ErrorNote error={error} />}
      {actionError && <ErrorNote error={actionError} />}
      {lastRun && <p className="mb-4 text-sm text-emerald-400">{lastRun}</p>}
      {loading && !data && <TableSkeleton rows={4} />}

      {data && data.total_events === 0 && (
        <EmptyState
          title="No events yet"
          hint="Upload a log file on the Events page, or load the built-in synthetic scenarios to explore the platform."
          action={
            <Link href="/events" className={buttonVariants({ variant: "outline" })}>
              Go to Events
            </Link>
          }
        />
      )}

      {data && data.total_events > 0 && (
        <div className="space-y-6">
          <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
            <Stat label="Events ingested" value={data.total_events.toLocaleString()} sub={`${sources.length} source${sources.length === 1 ? "" : "s"}`} />
            <Stat label="Active incidents" value={data.active_incidents} tone={data.active_incidents ? "warn" : undefined} sub="new + investigating" />
            <Stat label="Critical detections" value={data.critical_detections} tone={data.critical_detections ? "danger" : undefined} />
            <Stat label="Open detections" value={data.open_detections} sub={`of ${data.total_detections} total`} />
          </div>

          <div className="grid gap-6 lg:grid-cols-3">
            <Card className="lg:col-span-2">
              <CardHeader>
                <CardTitle>Incident candidates</CardTitle>
              </CardHeader>
              <CardContent>
                {data.recent_incidents.length === 0 ? (
                  <p className="text-sm text-muted-foreground">
                    None yet. Run analysis to detect and correlate.
                  </p>
                ) : (
                  <ul className="divide-y">
                    {data.recent_incidents.map((i) => (
                      <li key={i.incident_id} className="flex items-center gap-3 py-2.5">
                        <SeverityBadge severity={i.severity} />
                        <div className="min-w-0 flex-1">
                          <Link href={`/incidents/${i.incident_id}`} className="block truncate text-sm font-medium hover:underline">
                            {i.title}
                          </Link>
                          <p className="truncate text-xs text-muted-foreground">
                            {i.entities.hosts.join(", ")} · {i.event_count} events · {fmtTime(i.first_seen)}
                          </p>
                        </div>
                        <StatusBadge status={i.status} />
                      </li>
                    ))}
                  </ul>
                )}
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle>Events by source</CardTitle>
              </CardHeader>
              <CardContent className="space-y-3">
                {sources.map(([name, n]) => (
                  <div key={name}>
                    <div className="mb-1 flex justify-between text-xs">
                      <span className="font-mono">{name}</span>
                      <span className="tabular-nums text-muted-foreground">{n.toLocaleString()}</span>
                    </div>
                    <div className="h-2 rounded-full bg-muted">
                      <div className="h-2 rounded-full bg-emerald-500/70" style={{ width: `${(n / maxSource) * 100}%` }} />
                    </div>
                  </div>
                ))}
              </CardContent>
            </Card>
          </div>

          <Card>
            <CardHeader>
              <CardTitle>Recent ingestion</CardTitle>
            </CardHeader>
            <CardContent>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>File</TableHead>
                    <TableHead>Source</TableHead>
                    <TableHead className="text-right">Accepted</TableHead>
                    <TableHead className="text-right">Rejected</TableHead>
                    <TableHead>Status</TableHead>
                    <TableHead>Started</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {data.recent_ingestions.map((r) => (
                    <TableRow key={r.run_id}>
                      <TableCell className="max-w-48 truncate">{r.file_name}</TableCell>
                      <TableCell className="font-mono text-xs">{r.source}</TableCell>
                      <TableCell className="text-right tabular-nums">{r.accepted}</TableCell>
                      <TableCell className={cn("text-right tabular-nums", r.rejected > 0 && "text-amber-400")}>{r.rejected}</TableCell>
                      <TableCell><StatusBadge status={r.status} /></TableCell>
                      <TableCell className="text-xs text-muted-foreground">{fmtTime(r.started_at)}</TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </CardContent>
          </Card>
        </div>
      )}
    </>
  );
}
