"use client";

import Link from "next/link";
import { useState } from "react";
import { EmptyState, ErrorNote, FilterSelect, PageHeader, SeverityBadge, StatusBadge, TableSkeleton } from "@/components/common";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { qs, type Incident, type Paged } from "@/lib/api";
import { fmtDuration, fmtTime, SEVERITIES } from "@/lib/format";
import { useApi } from "@/lib/hooks";

export default function IncidentsPage() {
  const [severity, setSeverity] = useState("");
  const [status, setStatus] = useState("");
  const { data, error, loading } = useApi<Paged<Incident>>(`/api/v1/incidents${qs({ limit: 100, severity, status })}`);

  return (
    <>
      <PageHeader
        title="Incident candidates"
        description="Related events grouped by shared entities (process, file, address, account) — never by time alone."
      />
      <div className="mb-3 flex flex-wrap gap-2">
        <FilterSelect label="Severity" value={severity} onChange={setSeverity} options={SEVERITIES.map((v) => ({ value: v, label: v }))} />
        <FilterSelect label="Status" value={status} onChange={setStatus} options={["new", "investigating", "confirmed", "dismissed"].map((v) => ({ value: v, label: v }))} />
      </div>
      {error && <ErrorNote error={error} />}
      {loading && !data && <TableSkeleton />}
      {data && data.items.length === 0 && (
        <EmptyState title="No incident candidates" hint="Run analysis from the Overview page after importing events." />
      )}
      {data && data.items.length > 0 && (
        <div className="rounded-lg border">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Severity</TableHead>
                <TableHead>Incident</TableHead>
                <TableHead>Affected</TableHead>
                <TableHead className="text-right">Events</TableHead>
                <TableHead className="text-right">Detections</TableHead>
                <TableHead>Started</TableHead>
                <TableHead>Status</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {data.items.map((i) => (
                <TableRow key={i.incident_id}>
                  <TableCell><SeverityBadge severity={i.severity} /></TableCell>
                  <TableCell className="max-w-sm">
                    <Link href={`/incidents/${i.incident_id}`} className="block truncate font-medium hover:underline">
                      {i.title}
                    </Link>
                    <span className="font-mono text-[11px] text-muted-foreground">{i.incident_id}</span>
                  </TableCell>
                  <TableCell className="max-w-56 text-xs">
                    <p className="truncate">{i.entities.hosts.join(", ") || "—"}</p>
                    <p className="truncate text-muted-foreground">{i.entities.users.slice(0, 3).join(", ")}</p>
                  </TableCell>
                  <TableCell className="text-right tabular-nums">{i.event_count}</TableCell>
                  <TableCell className="text-right tabular-nums">{i.detection_count}</TableCell>
                  <TableCell className="text-xs whitespace-nowrap">
                    {fmtTime(i.first_seen)}
                    <span className="ml-1 text-muted-foreground">({fmtDuration(i.first_seen, i.last_seen)})</span>
                  </TableCell>
                  <TableCell><StatusBadge status={i.status} /></TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      )}
    </>
  );
}
