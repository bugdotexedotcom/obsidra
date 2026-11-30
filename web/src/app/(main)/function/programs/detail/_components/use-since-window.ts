"use client";

import * as React from "react";

import { getLocalStorageValue, setLocalStorageValue } from "@/lib/local-storage.client";
import { DEFAULT_SINCE, isSinceWindow, type SinceWindow } from "@/lib/program-detail";

const SINCE_STORAGE_KEY = "obsidra_program_scope_window";

/**
 * The scope window, remembered across programs and visits. The stored value is read after mount so
 * the first render matches the static export; `ready` tells callers when to trust `since`.
 */
export function useSinceWindow() {
  const [since, setSinceState] = React.useState<SinceWindow>(DEFAULT_SINCE);
  const [ready, setReady] = React.useState(false);

  React.useEffect(() => {
    const stored = getLocalStorageValue(SINCE_STORAGE_KEY);
    if (isSinceWindow(stored)) setSinceState(stored);
    setReady(true);
  }, []);

  const setSince = React.useCallback((next: SinceWindow) => {
    setSinceState(next);
    setLocalStorageValue(SINCE_STORAGE_KEY, next);
  }, []);

  return { since, setSince, ready };
}
