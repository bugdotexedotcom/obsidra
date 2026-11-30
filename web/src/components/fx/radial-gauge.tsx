import type * as React from "react";

import { cn } from "@/lib/utils";

interface RadialGaugeProps {
  /** 0 to 100. */
  value: number;
  size?: number;
  strokeWidth?: number;
  color?: string;
  className?: string;
  label?: string;
  children?: React.ReactNode;
}

export function RadialGauge({
  value,
  size = 76,
  strokeWidth = 6,
  color = "var(--signal)",
  className,
  label,
  children,
}: RadialGaugeProps) {
  const radius = (size - strokeWidth) / 2;
  const center = size / 2;
  const circumference = 2 * Math.PI * radius;
  const safe = Math.max(0, Math.min(100, Number.isFinite(value) ? value : 0));
  const offset = circumference * (1 - safe / 100);

  return (
    <div
      className={cn("relative inline-flex shrink-0 items-center justify-center", className)}
      style={{ width: size, height: size }}
      role="img"
      aria-label={label ?? `${Math.round(safe)} percent`}
    >
      <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`} className="-rotate-90" aria-hidden="true">
        <circle cx={center} cy={center} r={radius} fill="none" stroke="var(--border)" strokeWidth={strokeWidth} />
        <circle
          cx={center}
          cy={center}
          r={radius}
          fill="none"
          stroke={color}
          strokeWidth={strokeWidth}
          strokeLinecap="round"
          className="gauge-draw"
          style={
            {
              "--gauge-circumference": circumference,
              "--gauge-offset": offset,
            } as React.CSSProperties
          }
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center leading-none">{children}</div>
    </div>
  );
}
