"use client";

import * as React from "react";

import { PauseIcon, PlayIcon } from "lucide-react";

import { Button } from "@/components/ui/button";

const STORAGE_KEY = "obsidra_motion";

/**
 * Pause control for the ambient motion layer: drifting gradients, aurora
 * clouds, scan lines and the activity ticker. Data spinners and live status
 * dots keep working, because those report real state.
 */
export function MotionToggle() {
  const [paused, setPaused] = React.useState(false);

  React.useEffect(() => {
    const stored = window.localStorage.getItem(STORAGE_KEY) === "paused";
    setPaused(stored);
    document.documentElement.dataset.motion = stored ? "paused" : "on";
  }, []);

  const toggle = () => {
    const next = !paused;
    setPaused(next);
    document.documentElement.dataset.motion = next ? "paused" : "on";
    window.localStorage.setItem(STORAGE_KEY, next ? "paused" : "on");
  };

  return (
    <Button
      size="icon"
      variant="outline"
      className="bg-background/40"
      onClick={toggle}
      aria-label={paused ? "Resume ambient motion" : "Pause ambient motion"}
      aria-pressed={paused}
      title={paused ? "Ambient motion paused" : "Pause ambient motion"}
    >
      {paused ? <PlayIcon aria-hidden="true" /> : <PauseIcon aria-hidden="true" />}
    </Button>
  );
}
