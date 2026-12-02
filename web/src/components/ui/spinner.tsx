import type * as React from "react";

import { cn } from "@/lib/utils";

/**
 * Obsidra split-ring orbital spinner: dual counter-weighted arcs in signal and
 * currentColor, matching the sheared-ring brand geometry.
 */
function Spinner({ className, ...props }: React.ComponentProps<"svg">) {
  return (
    <svg
      data-slot="spinner"
      role="status"
      aria-label="Loading"
      viewBox="0 0 24 24"
      fill="none"
      className={cn("size-4 shrink-0", className)}
      {...props}
    >
      <circle cx="12" cy="12" r="9" stroke="currentColor" strokeOpacity="0.18" strokeWidth="2.2" />
      <circle
        cx="12"
        cy="12"
        r="9"
        stroke="currentColor"
        strokeWidth="2.2"
        strokeLinecap="round"
        strokeDasharray="19 38"
        className="obsidra-orbit-fast"
      />
      <circle
        cx="12"
        cy="12"
        r="4.5"
        stroke="var(--signal)"
        strokeWidth="1.8"
        strokeLinecap="round"
        strokeDasharray="9 20"
        className="obsidra-orbit-rev"
      />
    </svg>
  );
}

export { Spinner };
