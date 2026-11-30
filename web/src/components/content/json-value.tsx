"use client";

import * as React from "react";

import { ChevronDownIcon, ChevronRightIcon } from "lucide-react";

import { cn } from "@/lib/utils";

interface ScrollableJsonProps {
  value: unknown;
  label: string;
  className?: string;
}

export function ScrollableJson({ value, label, className }: ScrollableJsonProps) {
  return (
    // biome-ignore lint/a11y/useSemanticElements: a scrollable structured JSON region is intentionally labelled
    <div
      role="region"
      aria-label={label}
      // biome-ignore lint/a11y/noNoninteractiveTabindex: keyboard scrolling and selection are intentional
      tabIndex={0}
      className={cn(
        "min-w-0 overflow-auto rounded-lg border bg-muted/20 p-3 font-mono text-[11px] leading-relaxed focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
        className,
      )}
    >
      <JsonValue value={value} />
    </div>
  );
}

interface JsonValueProps {
  value: unknown;
  /** Internal recursion depth. */
  depth?: number;
  /** Render object keys inside an already-open row. */
  inline?: boolean;
}

function JsonValue({ value, depth = 0, inline = false }: JsonValueProps) {
  if (value === null || value === undefined) return <span className="text-chart-3">null</span>;
  if (typeof value === "boolean") return <span className="text-chart-3">{String(value)}</span>;
  if (typeof value === "number") {
    return <span className="text-chart-4">{String(value)}</span>;
  }
  if (typeof value === "string") {
    return <span className="text-chart-2">&quot;{value}&quot;</span>;
  }
  if (Array.isArray(value)) return <JsonArray items={value} depth={depth} inline={inline} />;
  if (typeof value === "object")
    return <JsonObject value={value as Record<string, unknown>} depth={depth} inline={inline} />;
  return <span>{String(value)}</span>;
}

function JsonObject({ value, depth, inline }: { value: Record<string, unknown>; depth: number; inline: boolean }) {
  const entries = Object.entries(value);
  if (entries.length === 0) return <span className="text-muted-foreground">{"{}"}</span>;
  return (
    <div className={cn(!inline && "block", depth > 0 && !inline && "border-l border-border/60 pl-3")}>
      <span className="text-muted-foreground">{"{"}</span>
      <div className={cn("block", !inline && "mt-0.5")}>
        {entries.map(([key, item], index) => {
          const nested = item !== null && typeof item === "object";
          const hasChildren = nested && (Array.isArray(item) ? item.length > 0 : Object.keys(item).length > 0);
          if (hasChildren) {
            return (
              <details key={key} open={depth < 1} className="group/json my-0.5">
                <summary className="inline-flex cursor-pointer list-none items-baseline gap-1.5 rounded px-1 hover:bg-muted/40 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring [&::-webkit-details-marker]:hidden">
                  <ChevronRightIcon
                    className="size-3 shrink-0 translate-y-0.5 text-muted-foreground group-open/json:hidden"
                    aria-hidden="true"
                  />
                  <ChevronDownIcon
                    className="hidden size-3 shrink-0 translate-y-0.5 text-muted-foreground group-open/json:inline"
                    aria-hidden="true"
                  />
                  <span className="text-primary">&quot;{key}&quot;</span>
                  <span className="text-muted-foreground">:</span>
                  <span className="text-[10px] text-muted-foreground">
                    {Array.isArray(item) ? `${item.length} items` : `${Object.keys(item).length} keys`}
                  </span>
                </summary>
                <div className="ml-3 border-l border-border/60 pl-3">
                  <JsonValue value={item} depth={depth + 1} />
                </div>
              </details>
            );
          }
          return (
            <div key={key} className="flex min-w-0 items-baseline gap-1.5 py-0.5 leading-relaxed">
              <span className="text-primary">&quot;{key}&quot;</span>
              <span className="text-muted-foreground">:</span>
              <span className="min-w-0 break-words">
                <JsonValue value={item} depth={depth + 1} />
              </span>
              {index < entries.length - 1 && <span className="text-muted-foreground">,</span>}
            </div>
          );
        })}
      </div>
      <span className="text-muted-foreground">{"}"}</span>
    </div>
  );
}

function JsonArray({ items, depth, inline }: { items: unknown[]; depth: number; inline: boolean }) {
  if (items.length === 0) return <span className="text-muted-foreground">[]</span>;
  return (
    <div className={cn(!inline && "block")}>
      <span className="text-muted-foreground">[</span>
      <div className="block">
        {items.map((item, index) => (
          <div key={index} className="flex min-w-0 items-baseline gap-2 py-0.5 leading-relaxed">
            <span className="shrink-0 select-none text-[10px] text-muted-foreground">{index + 1}</span>
            <span className="min-w-0 break-words">
              <JsonValue value={item} depth={depth + 1} />
            </span>
            {index < items.length - 1 && <span className="text-muted-foreground">,</span>}
          </div>
        ))}
      </div>
      <span className="text-muted-foreground">]</span>
    </div>
  );
}

export { JsonValue };
