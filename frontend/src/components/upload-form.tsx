"use client";

import { useRef, useState } from "react";
import { Upload } from "lucide-react";
import { ErrorNote, StatusBadge } from "@/components/common";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { api, ApiError, type IngestRun } from "@/lib/api";

const SOURCES = [
  { value: "linux_auth", label: "Linux auth.log" },
  { value: "sysmon", label: "Sysmon (JSON Lines)" },
  { value: "generic_json", label: "Generic JSON Lines" },
  { value: "csv", label: "CSV (with header)" },
];

export function UploadForm({ onDone }: { onDone: () => void }) {
  const fileRef = useRef<HTMLInputElement>(null);
  const [source, setSource] = useState("linux_auth");
  const [year, setYear] = useState(String(new Date().getFullYear()));
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<IngestRun | null>(null);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    const file = fileRef.current?.files?.[0];
    if (!file) {
      setError("Choose a file first.");
      return;
    }
    const fd = new FormData();
    fd.set("file", file);
    fd.set("source", source);
    if (source === "linux_auth") fd.set("default_year", year);
    setBusy(true);
    setError(null);
    setResult(null);
    try {
      setResult(await api<IngestRun>("/api/v1/events/ingest", { method: "POST", body: fd }));
      if (fileRef.current) fileRef.current.value = "";
      onDone();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <form onSubmit={submit} className="space-y-3 rounded-lg border bg-card p-4">
      <div className="flex flex-wrap items-end gap-3">
        <label className="space-y-1 text-xs text-muted-foreground">
          Log file
          <Input ref={fileRef} type="file" className="w-64 text-foreground" />
        </label>
        <label className="space-y-1 text-xs text-muted-foreground">
          Format
          <select
            value={source}
            onChange={(e) => setSource(e.target.value)}
            className="block h-8 rounded-lg border border-input bg-background px-2 text-sm text-foreground dark:bg-input/30"
          >
            {SOURCES.map((s) => (
              <option key={s.value} value={s.value}>
                {s.label}
              </option>
            ))}
          </select>
        </label>
        {source === "linux_auth" && (
          <label className="space-y-1 text-xs text-muted-foreground">
            Year (syslog has none)
            <Input value={year} onChange={(e) => setYear(e.target.value)} inputMode="numeric" className="w-24 text-foreground" />
          </label>
        )}
        <Button type="submit" disabled={busy}>
          <Upload /> {busy ? "Importing…" : "Import"}
        </Button>
      </div>
      {error && <ErrorNote error={error} />}
      {result && (
        <p className="flex flex-wrap items-center gap-2 text-sm">
          <StatusBadge status={result.status} />
          <span>
            {result.file_name}: {result.accepted} accepted, {result.rejected} rejected of {result.total_records} records
            {result.status === "duplicate" && " (identical file was already imported; nothing added)"}
            {result.error && ` — ${result.error}`}
          </span>
        </p>
      )}
    </form>
  );
}
