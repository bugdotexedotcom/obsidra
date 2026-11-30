"use client";

import * as React from "react";

import { WrapTextIcon } from "lucide-react";

import { CopyButton } from "@/components/copy-button";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";

import { type HighlightToken, highlightHttpTokens } from "./content-model";

const TONE_CLASSES: Record<string, string> = {
  method: "font-semibold text-primary",
  url: "text-chart-2",
  key: "text-primary",
  "status-2": "font-semibold text-emerald-700 dark:text-emerald-400",
  "status-3": "font-semibold text-blue-700 dark:text-blue-400",
  "status-4": "font-semibold text-amber-700 dark:text-amber-400",
  "status-5": "font-semibold text-red-700 dark:text-red-400",
};

export function HighlightedLine({ line }: { line: string }) {
  if (!line) return <>{"\u00a0"}</>;
  const tokens: HighlightToken[] = highlightHttpTokens(line);
  if (tokens.length === 1 && !tokens[0].tone) return <>{line}</>;
  return (
    <>
      {tokens.map((token, index) =>
        token.tone ? (
          <span key={`${index}-${token.text}`} className={TONE_CLASSES[token.tone]}>
            {token.text}
          </span>
        ) : (
          <span key={`${index}-${token.text}`}>{token.text}</span>
        ),
      )}
    </>
  );
}

interface TextBlockProps {
  text: string;
  label: string;
  maxHeight?: string;
  error?: boolean;
  /** Show line numbers for terminal and multi-line text. */
  lineNumbers?: boolean;
  /** Render long prose in readable text instead of terminal styling. */
  prose?: boolean;
  className?: string;
}

export function TextBlock({
  text,
  label,
  maxHeight = "max-h-80",
  error = false,
  lineNumbers = false,
  prose = false,
  className,
}: TextBlockProps) {
  const [wrap, setWrap] = React.useState(true);
  const lines = (text || "(empty)").replaceAll("\r\n", "\n").split("\n");

  return (
    <div className={cn("relative overflow-hidden rounded-lg border bg-background", className)}>
      <div className="flex min-w-0 items-center justify-end gap-1 border-b bg-muted/20 px-2 py-1">
        <CopyButton text={text} successMessage={`${label} copied`} variant="ghost" className="h-6 px-2 text-[10px]" />
        <Button
          type="button"
          variant="ghost"
          size="sm"
          className="h-6 px-2 text-[10px]"
          aria-pressed={wrap}
          aria-label={`${label}: ${wrap ? "Wrap on" : "Wrap off"}`}
          title={wrap ? "Disable line wrap" : "Enable line wrap"}
          onClick={() => setWrap((current) => !current)}
        >
          <WrapTextIcon aria-hidden="true" />
          {wrap ? "Wrap on" : "Wrap off"}
        </Button>
      </div>
      {/* biome-ignore lint/a11y/useSemanticElements: line numbers and wrapping cannot be represented by a textarea */}
      <div
        role="textbox"
        aria-label={label}
        aria-multiline="true"
        aria-readonly="true"
        tabIndex={0}
        className={cn(
          "min-w-0 overflow-auto p-3 text-[11px] leading-relaxed focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring",
          prose ? "font-sans text-[13px] leading-6" : "font-mono",
          maxHeight,
        )}
        onKeyDown={(event) => {
          if (!(event.ctrlKey || event.metaKey) || event.key.toLowerCase() !== "a") return;
          event.preventDefault();
          const selection = window.getSelection();
          if (!selection) return;
          const range = document.createRange();
          range.selectNodeContents(event.currentTarget);
          selection.removeAllRanges();
          selection.addRange(range);
        }}
      >
        {lines.map((line, index) => (
          <div
            key={`${index}-${line}`}
            className={cn("min-w-0", lineNumbers && "grid grid-cols-[2rem_minmax(0,1fr)] gap-2")}
          >
            {lineNumbers && (
              <span className="select-none border-r pr-2 text-right text-[10px] text-muted-foreground tabular-nums">
                {index + 1}
              </span>
            )}
            <code
              className={cn(
                "min-w-0 [tab-size:4]",
                wrap ? "break-words whitespace-pre-wrap" : "whitespace-pre",
                error && "text-red-600 dark:text-red-400",
                prose && "font-sans",
              )}
            >
              <HighlightedLine line={line} />
            </code>
          </div>
        ))}
      </div>
    </div>
  );
}
