"use client";

import * as React from "react";

import { cn } from "@/lib/utils";

interface CountUpProps {
  value: number | null | undefined;
  /** Formats the rendered number. Defaults to a grouped integer. */
  format?: (value: number) => string;
  duration?: number;
  className?: string;
  /** Shown when the value is null or undefined. */
  fallback?: string;
}

const easeOutCubic = (t: number) => 1 - (1 - t) ** 3;

/**
 * Counts a real metric from its previous value to its next one. The accessible
 * name always carries the final value, so assistive tech never reads a frame.
 */
export function CountUp({
  value,
  format = (n) => Math.round(n).toLocaleString(),
  duration = 1200,
  className,
  fallback = "n/a",
}: CountUpProps) {
  const target = typeof value === "number" && Number.isFinite(value) ? value : null;
  const [display, setDisplay] = React.useState(target ?? 0);
  const fromRef = React.useRef(0);

  React.useEffect(() => {
    if (target === null) return;

    const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (reduced || duration <= 0) {
      fromRef.current = target;
      setDisplay(target);
      return;
    }

    const from = fromRef.current;
    if (from === target) {
      setDisplay(target);
      return;
    }

    let frame = 0;
    const started = performance.now();
    const tick = (now: number) => {
      const progress = Math.min(1, (now - started) / duration);
      const next = from + (target - from) * easeOutCubic(progress);
      setDisplay(next);
      if (progress < 1) {
        frame = requestAnimationFrame(tick);
      } else {
        fromRef.current = target;
      }
    };

    frame = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(frame);
  }, [target, duration]);

  if (target === null) {
    return <span className={cn("tabular-nums", className)}>{fallback}</span>;
  }

  return (
    <span className={cn("tabular-nums", className)}>
      <span aria-hidden="true">{format(display)}</span>
      <span className="sr-only">{format(target)}</span>
    </span>
  );
}
