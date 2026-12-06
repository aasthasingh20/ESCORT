"use client";

import { ExternalLink } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import type { MitreRef } from "@/lib/api";
import { cn } from "@/lib/utils";

/** ATT&CK mappings. Observed = seen in the events; inferred = needs analyst confirmation. */
export function MitreBadges({ refs }: { refs: MitreRef[] }) {
  return (
    <div className="flex flex-wrap gap-1.5">
      {refs.map((m) => (
        <a
          key={m.id}
          href={m.url}
          target="_blank"
          rel="noreferrer noopener"
          title={`${m.name} — ${m.tactic}. Mapping is ${m.basis}; it is context, not proof of an attack.`}
          className="inline-flex"
        >
          <Badge
            variant="outline"
            className={cn("gap-1 font-mono", m.basis === "inferred" && "border-dashed text-muted-foreground")}
          >
            {m.id}
            <span className="font-sans font-normal">{m.name.split(":").pop()?.trim()}</span>
            <span className="font-sans text-[10px] opacity-70">({m.basis})</span>
            <ExternalLink className="size-3" />
          </Badge>
        </a>
      ))}
    </div>
  );
}
