// Typed client for the EscortX API (proxied through Next.js at /api).

export type Severity = "info" | "low" | "medium" | "high" | "critical";
export type IncidentStatus = "new" | "investigating" | "confirmed" | "dismissed";
export type DetectionStatus = "open" | "confirmed" | "false_positive";

export interface ProcessInfo {
  pid: number | null;
  ppid: number | null;
  name: string | null;
  command_line: string | null;
  parent_name: string | null;
}
export interface NetworkInfo {
  src_ip: string | null;
  src_port: number | null;
  dst_ip: string | null;
  dst_port: number | null;
  protocol: string | null;
}
export interface FileInfo {
  path: string | null;
  sha256: string | null;
}
export interface SecEvent {
  event_id: string;
  timestamp: string;
  timestamp_original: string;
  source: string;
  event_type: string;
  hostname: string | null;
  username: string | null;
  process: ProcessInfo | null;
  network: NetworkInfo | null;
  file: FileInfo | null;
  severity: Severity;
  raw_ref: string;
  raw_hash: string;
  extra: Record<string, string | number | boolean | null>;
  // Derived from the detections citing this event (present on list responses).
  detection_severity?: Severity;
  detection_count?: number;
}
export interface Paged<T> {
  items: T[];
  total: number;
  limit: number;
  offset: number;
}
export interface MitreRef {
  id: string;
  name: string;
  tactic: string;
  url: string;
  basis: "observed" | "inferred";
}
export interface Detection {
  detection_id: string;
  rule_id: string;
  title: string;
  severity: Severity;
  explanation: string;
  mitre: MitreRef[];
  entities: Record<string, unknown>;
  details: Record<string, unknown>;
  rule_params: Record<string, unknown>;
  first_seen: string;
  last_seen: string;
  status: DetectionStatus;
  review_note: string | null;
  reviewed_at: string | null;
  event_count?: number;
  events?: SecEvent[];
}
export interface Incident {
  incident_id: string;
  title: string;
  severity: Severity;
  first_seen: string;
  last_seen: string;
  entities: { users: string[]; hosts: string[]; ips: string[] };
  event_count: number;
  detection_count?: number;
  status: IncidentStatus;
  notes: string | null;
}
export interface IncidentEvent extends SecEvent {
  role: "detected" | "context";
  detection_ids: string[];
}
export interface Relationship {
  src: string;
  dst: string;
  score: number;
  reasons: { type: string; weight: number; explanation: string }[];
}
export interface IncidentDetail extends Incident {
  events: IncidentEvent[];
  detections: Detection[];
  relationships: Relationship[];
}
export interface EventDetail {
  event: SecEvent;
  detections: { detection_id: string; rule_id: string; title: string; severity: Severity; status: string }[];
  raw_record: string | null;
  integrity_verified: boolean;
}
export interface GraphNode {
  id: string;
  type: "user" | "host" | "ip" | "process" | "file" | "event" | "incident";
  label: string;
  evidence_event_ids: string[];
  first_seen: string;
  last_seen: string;
  // event nodes
  event_id?: string;
  role?: "detected" | "context";
  severity?: Severity;
  raw_ref?: string;
  raw_hash?: string;
  rule_ids?: string[];
  status?: string;
}
export interface GraphEdge {
  id: string;
  source: string;
  target: string;
  type: string;
  kind: "observed" | "inferred";
  derivation: string;
  explanation: string;
  detail: string | null;
  evidence_event_ids: string[];
  score: number | null;
  reasons: { type: string; weight: number; explanation: string }[] | null;
}
export interface GraphData {
  incident_id: string;
  nodes: GraphNode[];
  edges: GraphEdge[];
  stats: { nodes: number; edges: number; node_types: Record<string, number> };
}
export interface IngestRun {
  run_id: string;
  file_name: string;
  source: string;
  started_at?: string;
  status: string;
  total_records: number;
  accepted: number;
  rejected: number;
  duplicate_of_run?: string | null;
  error?: string | null;
}
export interface Overview {
  total_events: number;
  events_by_source: Record<string, number>;
  total_detections: number;
  critical_detections: number;
  open_detections: number;
  active_incidents: number;
  incidents_by_status: Record<string, number>;
  recent_ingestions: IngestRun[];
  recent_incidents: (Omit<Incident, "last_seen" | "notes" | "detection_count">)[];
}

export class ApiError extends Error {
  constructor(
    public status: number,
    public code: string,
    message: string,
    public details?: unknown,
  ) {
    super(message);
  }
}

export async function api<T>(path: string, init?: RequestInit): Promise<T> {
  let res: Response;
  try {
    res = await fetch(path, { cache: "no-store", ...init });
  } catch {
    throw new ApiError(0, "network_error", "Cannot reach the EscortX API. Is the backend running?");
  }
  if (!res.ok) {
    let body: { error?: { code?: string; message?: string; details?: unknown } } = {};
    try {
      body = await res.json();
    } catch {
      /* non-JSON error body */
    }
    throw new ApiError(
      res.status,
      body.error?.code ?? "http_error",
      body.error?.message ?? `Request failed (${res.status})`,
      body.error?.details,
    );
  }
  return (await res.json()) as T;
}

export const post = <T>(path: string, body?: unknown) =>
  api<T>(path, {
    method: "POST",
    headers: body ? { "Content-Type": "application/json" } : undefined,
    body: body ? JSON.stringify(body) : undefined,
  });

export const patch = <T>(path: string, body: unknown) =>
  api<T>(path, {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });

export function qs(params: Record<string, string | number | undefined | null>): string {
  const sp = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null && v !== "") sp.set(k, String(v));
  }
  const s = sp.toString();
  return s ? `?${s}` : "";
}

export interface InvestigationFinding {
  check_id: string;
  outcome: "supports" | "contradicts" | "inconclusive";
  statement: string;
  event_ids: string[];
  weight: number;
  /** true when the evidence was collected from outside the incident's own events */
  collected: boolean;
}

export interface Hypothesis {
  hypothesis_id: string;
  kind: "malicious" | "benign";
  title: string;
  description: string;
  detection_ids: string[];
  confidence: number;
  verdict: "likely" | "possible" | "unlikely";
  supporting: InvestigationFinding[];
  contradicting: InvestigationFinding[];
  gaps: InvestigationFinding[];
  mitre: MitreRef[];
}

export interface Investigation {
  incident_id: string;
  hypotheses: Hypothesis[];
  unexplained_detections: { detection_id: string; rule_id: string; title: string }[];
  summary: { hypotheses: number; likely: number; findings_from_collected_evidence: number };
  method: string;
}
