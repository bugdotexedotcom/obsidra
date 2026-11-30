"use client";

import * as React from "react";

import { BracesIcon, FileCode2Icon } from "lucide-react";

import { CopyButton } from "@/components/copy-button";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";

import { parseJsonDocument } from "./content-model";
import { ScrollableJson } from "./json-value";
import { TextBlock } from "./text-block";

interface StructuredContentProps {
  text: string;
  /** Human label used for accessible names and copy toasts. */
  label: string;
  /** Exact original text is available as an alternate view. */
  allowRaw?: boolean;
  /** Compact presentation for inline panels. */
  compact?: boolean;
  /** Long summaries and notes use readable prose rather than terminal text. */
  prose?: boolean;
  className?: string;
  /** Restrict the default structured view height. */
  maxHeight?: string;
}

export function StructuredContent({
  text,
  label,
  allowRaw = true,
  compact = false,
  prose = false,
  className,
  maxHeight,
}: StructuredContentProps) {
  const [raw, setRaw] = React.useState(false);
  const parsed = React.useMemo(() => parseJsonDocument(text), [text]);

  if (!text.trim()) {
    return <p className={cn("text-muted-foreground", compact ? "text-xs" : "text-sm")}>No content recorded.</p>;
  }

  return (
    <section className={cn("flex min-w-0 flex-col gap-2", className)} aria-label={label}>
      <div className="flex min-w-0 flex-wrap items-center justify-between gap-2">
        <div className="flex min-w-0 items-center gap-2">
          <FileCode2Icon className="size-3.5 shrink-0 text-muted-foreground" aria-hidden="true" />
          <span className="truncate font-medium text-muted-foreground text-xs">{label}</span>
          {parsed.ok && (
            <span className="shrink-0 font-mono text-[9px] uppercase tracking-[0.08em] text-muted-foreground">
              JSON
            </span>
          )}
        </div>
        <div className="flex shrink-0 items-center gap-1">
          {allowRaw && (
            <Button
              type="button"
              variant={raw ? "secondary" : "ghost"}
              size="sm"
              className="h-6 px-2 text-[10px]"
              aria-pressed={raw}
              onClick={() => setRaw((current) => !current)}
            >
              <BracesIcon aria-hidden="true" />
              {raw ? "Structured" : "Raw"}
            </Button>
          )}
          <CopyButton text={text} successMessage={`${label} copied`} variant="ghost" className="h-6 px-2 text-[10px]" />
        </div>
      </div>
      {parsed.ok && !raw ? (
        <ScrollableJson value={parsed.value} label={`${label} structured JSON`} className={maxHeight ?? "max-h-80"} />
      ) : (
        <TextBlock text={text} label={label} maxHeight={maxHeight} prose={prose} />
      )}
    </section>
  );
}
