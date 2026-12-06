"use client";

import { useState } from "react";
import { ChevronLeft, ChevronRight, Search } from "lucide-react";
import { EmptyState, ErrorNote, FilterSelect, PageHeader, TableSkeleton } from "@/components/common";
import { EventPanel } from "@/components/event-panel";
import { UploadForm } from "@/components/upload-form";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { qs, type Paged, type SecEvent } from "@/lib/api";
import { fmtTime, SEVERITIES, SEVERITY_DOT, summarize } from "@/lib/format";
import { useApi, useDebounced } from "@/lib/hooks";
import { cn } from "@/lib/utils";

const PAGE = 25;

export default function EventsPage() {
  const [q, setQ] = useState("");
  const [host, setHost] = useState("");
  const [user, setUser] = useState("");
  const [source, setSource] = useState("");
  const [severity, setSeverity] = useState("");
  const [offset, setOffset] = useState(0);
  const [selected, setSelected] = useState<string | null>(null);

  const dq = useDebounced(q);
  const dhost = useDebounced(host);
  const duser = useDebounced(user);
  const { data, error, loading, reload } = useApi<Paged<SecEvent>>(
    `/api/v1/events${qs({ limit: PAGE, offset, q: dq, hostname: dhost, username: duser, source, severity })}`,
  );

  // Any filter change returns to the first page.
  const filter = <T,>(set: (v: T) => void) => (v: T) => {
    set(v);
    setOffset(0);
  };

  const total = data?.total ?? 0;
  const from = total === 0 ? 0 : offset + 1;
  const to = Math.min(offset + PAGE, total);

  return (
    <>
      <PageHeader title="Event explorer" description="Normalized events. Select one to inspect the untouched raw record and its integrity." />
      <div className="mb-4">
        <UploadForm onDone={() => { setOffset(0); reload(); }} />
      </div>

      <div className="mb-3 flex flex-wrap items-center gap-2">
        <div className="relative">
          <Search className="pointer-events-none absolute top-2 left-2 size-4 text-muted-foreground" />
          <Input value={q} onChange={(e) => filter(setQ)(e.target.value)} placeholder="Search events…" aria-label="Search events" className="w-56 pl-8" />
        </div>
        <Input value={host} onChange={(e) => filter(setHost)(e.target.value)} placeholder="Host" aria-label="Filter by host" className="w-32" />
        <Input value={user} onChange={(e) => filter(setUser)(e.target.value)} placeholder="User" aria-label="Filter by user" className="w-32" />
        <FilterSelect label="Source" value={source} onChange={filter(setSource)} options={["linux_auth", "sysmon", "windows_event", "generic_json", "csv"].map((v) => ({ value: v, label: v }))} />
        <FilterSelect label="Severity" value={severity} onChange={filter(setSeverity)} options={SEVERITIES.map((v) => ({ value: v, label: v }))} />
      </div>

      {error && <ErrorNote error={error} />}
      <div className={cn("grid gap-4", selected && "xl:grid-cols-[1fr_440px]")}>
        <div className="min-w-0">
          {loading && !data && <TableSkeleton />}
          {data && data.items.length === 0 && (
            <EmptyState title="No events match" hint="Adjust the filters, or import a log file above." />
          )}
          {data && data.items.length > 0 && (
            <>
              <div className="rounded-lg border">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead className="w-44">Time (UTC)</TableHead>
                      <TableHead>Event</TableHead>
                      <TableHead>Host</TableHead>
                      <TableHead>User</TableHead>
                      <TableHead>Source</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {data.items.map((e) => (
                      <TableRow
                        key={e.event_id}
                        data-state={selected === e.event_id ? "selected" : undefined}
                        onClick={() => setSelected(e.event_id)}
                        className="cursor-pointer"
                      >
                        <TableCell className="font-mono text-xs whitespace-nowrap">{fmtTime(e.timestamp)}</TableCell>
                        <TableCell className="w-full max-w-0">
                          <div className="flex min-w-0 items-center gap-2">
                            <span
                              className={cn("size-2 shrink-0 rounded-full", SEVERITY_DOT[e.detection_severity ?? "info"])}
                              title={`Detection severity: ${e.detection_severity ?? "info"}`}
                            />
                            <span className="truncate">
                              <button
                                type="button"
                                className="text-left hover:underline focus-visible:underline focus-visible:outline-none"
                                onClick={(ev) => { ev.stopPropagation(); setSelected(e.event_id); }}
                              >
                                {summarize(e)}
                              </button>
                            </span>
                          </div>
                          <span className="ml-4 font-mono text-[11px] text-muted-foreground">{e.event_type}</span>
                        </TableCell>
                        <TableCell className="text-xs">{e.hostname ?? "—"}</TableCell>
                        <TableCell className="text-xs">{e.username ?? "—"}</TableCell>
                        <TableCell className="font-mono text-xs">{e.source}</TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>
              <div className="mt-3 flex items-center justify-between text-sm text-muted-foreground">
                <span>
                  {from}–{to} of {total.toLocaleString()}
                </span>
                <div className="flex gap-2">
                  <Button variant="outline" size="sm" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE))}>
                    <ChevronLeft /> Prev
                  </Button>
                  <Button variant="outline" size="sm" disabled={to >= total} onClick={() => setOffset(offset + PAGE)}>
                    Next <ChevronRight />
                  </Button>
                </div>
              </div>
            </>
          )}
        </div>
        {selected && (
          <div className="xl:sticky xl:top-4 xl:self-start">
            <EventPanel key={selected} eventId={selected} onClose={() => setSelected(null)} />
          </div>
        )}
      </div>
    </>
  );
}
