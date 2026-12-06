"use client";

import { CheckCircle2, ShieldX, X } from "lucide-react";
import Link from "next/link";
import { ErrorNote, SeverityBadge } from "@/components/common";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import type { EventDetail } from "@/lib/api";
import { useApi } from "@/lib/hooks";
import { fmtTime, summarize } from "@/lib/format";

function Row({ k, v }: { k: string; v: React.ReactNode }) {
  if (v === null || v === undefined || v === "") return null;
  return (
    <div className="grid grid-cols-[110px_1fr] gap-2 py-1 text-sm">
      <dt className="text-muted-foreground">{k}</dt>
      <dd className="min-w-0 break-words font-mono text-xs leading-5">{v}</dd>
    </div>
  );
}

/** Evidence panel: normalized event, the untouched raw record, and its integrity check. */
export function EventPanel({ eventId, onClose }: { eventId: string; onClose?: () => void }) {
  const { data, error, loading } = useApi<EventDetail>(`/api/v1/events/${encodeURIComponent(eventId)}`);

  return (
    <section aria-label="Event details" className="rounded-lg border bg-card p-4">
      <div className="mb-2 flex items-start justify-between gap-2">
        <h2 className="text-sm font-semibold">Event evidence</h2>
        {onClose && (
          <Button variant="ghost" size="icon-xs" onClick={onClose} aria-label="Close event details">
            <X />
          </Button>
        )}
      </div>
      {error && <ErrorNote error={error} />}
      {loading && !data && <Skeleton className="h-40 w-full" />}
      {data && (
        <div className="space-y-4">
          <p className="text-sm">{summarize(data.event)}</p>
          <dl>
            <Row k="Event ID" v={data.event.event_id} />
            <Row k="Time (UTC)" v={fmtTime(data.event.timestamp)} />
            <Row k="Original time" v={data.event.timestamp_original} />
            <Row k="Source" v={data.event.source} />
            <Row k="Type" v={data.event.event_type} />
            <Row k="Host" v={data.event.hostname} />
            <Row k="User" v={data.event.username} />
            <Row k="Process" v={data.event.process?.name && `${data.event.process.name} (pid ${data.event.process.pid ?? "?"})`} />
            <Row k="Parent" v={data.event.process?.parent_name && `${data.event.process.parent_name} (pid ${data.event.process.ppid ?? "?"})`} />
            <Row k="Command line" v={data.event.process?.command_line} />
            <Row k="Source addr" v={data.event.network?.src_ip && `${data.event.network.src_ip}:${data.event.network.src_port ?? ""}`} />
            <Row k="Destination" v={data.event.network?.dst_ip && `${data.event.network.dst_ip}:${data.event.network.dst_port ?? ""}`} />
            <Row k="File" v={data.event.file?.path} />
          </dl>

          {data.detections.length > 0 && (
            <div>
              <h3 className="mb-1 text-xs uppercase tracking-wide text-muted-foreground">Cited by detections</h3>
              <ul className="space-y-1">
                {data.detections.map((d) => (
                  <li key={d.detection_id} className="flex items-center gap-2 text-sm">
                    <SeverityBadge severity={d.severity} />
                    <Link href={`/detections?id=${d.detection_id}`} className="hover:underline">
                      {d.title}
                    </Link>
                    {d.status === "false_positive" && <Badge variant="outline">false positive</Badge>}
                  </li>
                ))}
              </ul>
            </div>
          )}

          <div>
            <div className="mb-1 flex items-center justify-between">
              <h3 className="text-xs uppercase tracking-wide text-muted-foreground">
                Raw record <span className="font-mono normal-case">({data.event.raw_ref.slice(0, 10)}…:{data.event.raw_ref.split(":").pop()})</span>
              </h3>
              {data.integrity_verified ? (
                <span className="flex items-center gap-1 text-xs text-emerald-400">
                  <CheckCircle2 className="size-3.5" /> integrity verified
                </span>
              ) : (
                <span className="flex items-center gap-1 text-xs text-red-400">
                  <ShieldX className="size-3.5" /> integrity check FAILED
                </span>
              )}
            </div>
            <pre className="max-h-48 overflow-auto rounded-md bg-muted/50 p-2 font-mono text-xs leading-5 break-all whitespace-pre-wrap">
              {data.raw_record ?? "Raw evidence unavailable."}
            </pre>
            <p className="mt-1 truncate font-mono text-[11px] text-muted-foreground" title={data.event.raw_hash}>
              sha256 {data.event.raw_hash}
            </p>
          </div>
        </div>
      )}
    </section>
  );
}
