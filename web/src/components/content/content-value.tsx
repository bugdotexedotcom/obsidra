"use client";

import * as React from "react";

import { EvidenceViewer } from "@/components/evidence/evidence-viewer";

import { detectContentKind } from "./content-model";
import { HttpMessageViewer } from "./http-message-viewer";
import { StructuredContent } from "./structured-content";

interface ContentValueProps {
  /** Exact stored text. Never rewritten here; only presentation changes. */
  text: string;
  /** Accessible name and copy-toast label for this payload. */
  label: string;
  compact?: boolean;
  /** Finding context, when the payload is evidence. */
  vulnclass?: string;
  assets?: { id: string; label: string; type: string }[];
  className?: string;
  maxHeight?: string;
}

function isEvidenceEnvelope(text: string): boolean {
  return text.trimStart().startsWith("{") && /"(poc|evidence)"\s*:/.test(text);
}

/**
 * The single renderer for every payload the console displays.
 *
 * Detection lives in detectContentKind; this component only maps a detected kind to a
 * renderer, and every renderer keeps the exact original text available. New output
 * formats are added to the detector plus one branch here, so no screen needs its own
 * handler and no future payload falls back to a raw text dump.
 */
export function ContentValue({
  text,
  label,
  compact = false,
  vulnclass,
  assets,
  className,
  maxHeight,
}: ContentValueProps) {
  const kind = React.useMemo(() => detectContentKind(text), [text]);

  if (kind === "http") {
    return <HttpMessageViewer raw={text} label={label} compact={compact} />;
  }

  if (kind === "json" && !isEvidenceEnvelope(text)) {
    return (
      <StructuredContent text={text} label={label} compact={compact} className={className} maxHeight={maxHeight} />
    );
  }

  return <EvidenceViewer text={text} vulnclass={vulnclass} assets={assets} compact={compact} />;
}
