"use client";

import * as React from "react";

import { toast } from "sonner";

import { api } from "@/lib/api";
import type { ScopeDiff } from "@/lib/types";

export type ScopeDiffState =
  | { status: "loading" }
  | { status: "ready"; diff: ScopeDiff }
  | { status: "error"; message: string };

// The contract promises [] for empty lists. A null from a Go nil slice would otherwise crash the tab.
function normalizeDiff(raw: ScopeDiff): ScopeDiff {
  const loose = raw as Partial<ScopeDiff>;
  const added = loose.added ?? [];
  const readded = loose.readded ?? [];
  const removed = loose.removed ?? [];
  const edited = (loose.edited ?? []).map((edit) => ({ ...edit, fields: edit.fields ?? [] }));
  return {
    since: raw.since,
    until: raw.until,
    counts: {
      added: loose.counts?.added ?? added.length,
      readded: loose.counts?.readded ?? readded.length,
      removed: loose.counts?.removed ?? removed.length,
      edited: loose.counts?.edited ?? edited.length,
    },
    added,
    readded,
    removed,
    edited,
  };
}

export function useScopeDiff(programId: number, since: string, enabled: boolean) {
  const [state, setState] = React.useState<ScopeDiffState>({ status: "loading" });
  const requestRef = React.useRef(0);

  const load = React.useCallback(() => {
    const request = ++requestRef.current;
    setState({ status: "loading" });
    api.programs
      .scopeDiff(programId, since)
      .then((result) => {
        if (request === requestRef.current) setState({ status: "ready", diff: normalizeDiff(result) });
      })
      .catch((e: unknown) => {
        if (request !== requestRef.current) return;
        const message = (e as Error).message || "request failed";
        setState({ status: "error", message });
        toast.error(`Failed to load scope changes: ${message}`);
      });
  }, [programId, since]);

  React.useEffect(() => {
    if (enabled) load();
  }, [enabled, load]);

  React.useEffect(() => {
    const requests = requestRef;
    return () => {
      requests.current++;
    };
  }, []);

  return { state, retry: load };
}
