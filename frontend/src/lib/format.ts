import type { SecEvent, Severity } from "@/lib/api";

export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];

export function fmtTime(iso: string | null | undefined, withDate = true): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const time = d.toISOString().slice(11, 19);
  return withDate ? `${d.toISOString().slice(0, 10)} ${time}Z` : `${time}Z`;
}

export function fmtDuration(a: string, b: string): string {
  const s = Math.max(0, (new Date(b).getTime() - new Date(a).getTime()) / 1000);
  if (s < 90) return `${Math.round(s)}s`;
  if (s < 5400) return `${Math.round(s / 60)}m`;
  return `${(s / 3600).toFixed(1)}h`;
}

/** One-line human summary of an event, built only from fields the event actually has. */
export function summarize(e: SecEvent): string {
  const who = [e.username, e.hostname].filter(Boolean).join("@");
  switch (e.event_type) {
    case "auth.failure":
    case "auth.success":
    case "auth.invalid_user": {
      const verb = e.event_type === "auth.success" ? "Login" : "Failed login";
      return `${verb} for ${e.username ?? "?"} from ${e.network?.src_ip ?? "unknown source"} on ${e.hostname ?? "?"}`;
    }
    case "privilege.sudo":
      return `${e.username ?? "?"} ran sudo: ${e.process?.command_line ?? "?"}`;
    case "process.create":
      return `${e.process?.parent_name ?? "?"} → ${e.process?.name ?? "?"}${
        e.process?.command_line ? `: ${truncate(e.process.command_line, 90)}` : ""
      }`;
    case "network.connect":
      return `${e.process?.name ?? "process"} → ${e.network?.dst_ip ?? "?"}:${e.network?.dst_port ?? "?"}`;
    case "file.create":
      return `${e.process?.name ?? "process"} created ${e.file?.path ?? "?"}`;
    default:
      return `${e.event_type}${who ? ` (${who})` : ""}`;
  }
}

export function truncate(s: string, n: number): string {
  return s.length > n ? `${s.slice(0, n - 1)}…` : s;
}

export const SEVERITY_STYLE: Record<Severity, string> = {
  critical: "bg-red-500/15 text-red-400 border-red-500/30",
  high: "bg-orange-500/15 text-orange-400 border-orange-500/30",
  medium: "bg-amber-500/15 text-amber-400 border-amber-500/30",
  low: "bg-sky-500/15 text-sky-400 border-sky-500/30",
  info: "bg-slate-500/15 text-slate-400 border-slate-500/30",
};

export const SEVERITY_DOT: Record<Severity, string> = {
  critical: "bg-red-500",
  high: "bg-orange-500",
  medium: "bg-amber-500",
  low: "bg-sky-500",
  info: "bg-slate-500",
};
