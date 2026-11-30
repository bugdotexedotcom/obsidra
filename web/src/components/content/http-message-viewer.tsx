"use client";

import * as React from "react";

import { BracesIcon, Code2Icon } from "lucide-react";

import { CopyButton } from "@/components/copy-button";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";

import { type HttpMessage, parseHttpMessage } from "./content-model";
import { JsonValue, ScrollableJson } from "./json-value";
import { TextBlock } from "./text-block";

function statusTone(status?: number): string {
  if (!status) return "text-muted-foreground";
  if (status >= 500) return "text-red-600 dark:text-red-400";
  if (status >= 400) return "text-amber-700 dark:text-amber-400";
  if (status >= 300) return "text-blue-700 dark:text-blue-400";
  if (status >= 200) return "text-emerald-700 dark:text-emerald-400";
  return "text-muted-foreground";
}

function MessageSummaryLine({ message }: { message: HttpMessage }) {
  if (message.kind === "request") {
    return (
      <code className="block font-mono text-[11px] leading-relaxed break-all">
        <span className="font-semibold text-primary">{message.method}</span>{" "}
        <span className="text-chart-2">{message.target}</span>{" "}
        <span className="text-muted-foreground">{message.version}</span>
      </code>
    );
  }
  return (
    <code className="block font-mono text-[11px] leading-relaxed break-all">
      <span className="text-muted-foreground">{message.version}</span>{" "}
      <span className={cn("font-semibold", statusTone(message.status))}>{message.status}</span>
      {message.statusText ? <span className="text-muted-foreground"> {message.statusText}</span> : null}
    </code>
  );
}

export function HttpMessageViewer({
  raw,
  label = "HTTP message",
  compact = false,
}: {
  raw: string;
  label?: string;
  compact?: boolean;
}) {
  const [showCode, setShowCode] = React.useState(false);
  const message = React.useMemo(() => parseHttpMessage(raw), [raw]);
  const isJson = message.bodyFormat === "json";

  return (
    <section className="flex min-w-0 flex-col gap-2" aria-label={label}>
      <div className="flex min-w-0 flex-wrap items-center justify-between gap-2">
        <div className="flex min-w-0 items-center gap-2">
          <Badge variant="outline" className="shrink-0 font-mono text-[9px]">
            {message.kind === "request" ? "Request" : message.kind === "response" ? "Response" : "Text"}
          </Badge>
          {message.status !== undefined && (
            <span className={cn("font-mono text-xs font-semibold", statusTone(message.status))}>{message.status}</span>
          )}
        </div>
        <div className="flex shrink-0 items-center gap-1">
          {message.isHttp && (
            <Button
              type="button"
              size="sm"
              variant={showCode ? "secondary" : "ghost"}
              className="h-6 px-2 text-[10px]"
              aria-pressed={showCode}
              onClick={() => setShowCode((current) => !current)}
            >
              {showCode ? <BracesIcon aria-hidden="true" /> : <Code2Icon aria-hidden="true" />}
              {showCode ? "Structured" : "Code"}
            </Button>
          )}
          <CopyButton text={raw} successMessage={`${label} copied`} variant="ghost" className="h-6 px-2 text-[10px]" />
        </div>
      </div>

      {message.isHttp && !showCode ? (
        <div className="flex min-w-0 flex-col gap-3">
          <div className="rounded-lg border bg-muted/20 p-3">
            <code className="block font-mono text-[11px] leading-relaxed break-all text-foreground">
              <MessageSummaryLine message={message} />
            </code>
          </div>
          {message.headers.length > 0 && (
            <details open={!compact} className="rounded-lg border">
              <summary className="cursor-pointer px-3 py-2 font-medium text-muted-foreground text-xs hover:text-foreground">
                Headers <span className="font-mono text-[10px]">{message.headers.length}</span>
              </summary>
              <section
                aria-label={`${label} headers`}
                // biome-ignore lint/a11y/noNoninteractiveTabindex: keyboard scrolling is intentional for long HTTP headers
                tabIndex={0}
                className="max-h-64 overflow-auto border-t px-3 py-1 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring"
              >
                {message.headers.map((header, index) => (
                  <div
                    key={`${header.name}-${index}`}
                    className="grid grid-cols-[minmax(6rem,10rem)_minmax(0,1fr)] gap-x-3 border-b py-1.5 last:border-b-0 text-[11px] leading-relaxed"
                  >
                    <span className="font-medium text-primary break-words">{header.name}</span>
                    <code className="min-w-0 break-words text-foreground/90">{header.value}</code>
                  </div>
                ))}
              </section>
            </details>
          )}
          {message.body && (
            <details open className="rounded-lg border">
              <summary className="cursor-pointer px-3 py-2 font-medium text-muted-foreground text-xs hover:text-foreground">
                Body <span className="font-mono text-[10px]">{message.body.length.toLocaleString()} chars</span>
                {isJson && <span className="ml-2 font-mono text-[9px] uppercase tracking-[0.08em]">JSON</span>}
              </summary>
              <div className="border-t p-2">
                {isJson ? (
                  <ScrollableJson
                    value={JSON.parse(message.body)}
                    label={`${label} JSON body`}
                    className="max-h-80 rounded-md"
                  />
                ) : (
                  <TextBlock text={message.body} label={`${label} body`} />
                )}
              </div>
            </details>
          )}
        </div>
      ) : (
        <TextBlock text={raw} label={label} />
      )}
    </section>
  );
}
