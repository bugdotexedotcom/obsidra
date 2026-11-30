import * as React from "react";

import { cn } from "@/lib/utils";

interface SparklineProps {
  values: number[];
  width?: number;
  height?: number;
  /** Stroke colour. Defaults to the plasma signal. */
  color?: string;
  className?: string;
  /** Accessible summary. Decorative by default because the number sits next to it. */
  label?: string;
  /** Draw the area under the line. */
  area?: boolean;
}

function buildPath(values: number[], width: number, height: number, pad: number) {
  const max = Math.max(...values, 1);
  const min = Math.min(...values, 0);
  const span = max - min || 1;
  const innerH = height - pad * 2;
  const step = values.length > 1 ? (width - pad * 2) / (values.length - 1) : 0;

  const points = values.map((value, index) => {
    const x = pad + index * step;
    const y = pad + innerH - ((value - min) / span) * innerH;
    return [x, y] as const;
  });

  if (points.length === 1) {
    return { line: `M ${points[0][0]} ${points[0][1]} L ${width - pad} ${points[0][1]}`, points };
  }

  // A sharp polyline reads as instrumentation; a smoothed curve reads as a
  // marketing chart. The console uses the former.
  const line = points.map(([x, y], index) => `${index === 0 ? "M" : "L"} ${x.toFixed(2)} ${y.toFixed(2)}`).join(" ");
  return { line, points };
}

export function Sparkline({
  values,
  width = 260,
  height = 56,
  color = "var(--signal)",
  className,
  label,
  area = true,
}: SparklineProps) {
  const id = React.useId().replace(/[:]/g, "");
  const data = values.length > 0 ? values : [0];
  const pad = 4;
  const { line } = buildPath(data, width, height, pad);
  const areaPath = `${line} L ${width - pad} ${height - pad} L ${pad} ${height - pad} Z`;

  return (
    <svg
      viewBox={`0 0 ${width} ${height}`}
      width="100%"
      height={height}
      preserveAspectRatio="none"
      className={cn("overflow-visible", className)}
      role={label ? "img" : undefined}
      aria-label={label}
      aria-hidden={label ? undefined : true}
    >
      <defs>
        <linearGradient id={`spark-${id}`} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor={color} stopOpacity="0.28" />
          <stop offset="100%" stopColor={color} stopOpacity="0" />
        </linearGradient>
      </defs>
      {area && <path d={areaPath} fill={`url(#spark-${id})`} />}
      <path
        d={line}
        fill="none"
        stroke={color}
        strokeWidth="1.5"
        strokeLinecap="round"
        strokeLinejoin="round"
        pathLength={1}
        className="spark-draw"
        vectorEffect="non-scaling-stroke"
      />
    </svg>
  );
}
