// Elapsed status for a long model turn: the engine writes one "generating" record at turn
// start, and the clock is derived from its timestamp so a slow turn still looks alive.

export interface ActivityTimestamp {
  kind: string;
  ts: string;
}

/** Formats a duration as "42s", "2m 10s", or "1h 05m". Never negative. */
export function formatElapsed(ms: number): string {
  const total = Math.max(0, Math.floor(ms / 1000));
  if (total < 60) return `${total}s`;
  const minutes = Math.floor(total / 60);
  const seconds = total % 60;
  if (minutes < 60) return `${minutes}m ${String(seconds).padStart(2, "0")}s`;
  const hours = Math.floor(minutes / 60);
  return `${hours}h ${String(minutes % 60).padStart(2, "0")}m`;
}

/** Elapsed label for an in-flight turn, or null when the latest activity is not generating. */
export function generatingElapsed(last: ActivityTimestamp | undefined | null, now: number): string | null {
  if (!last || last.kind !== "generating") return null;
  const started = Date.parse(last.ts);
  if (Number.isNaN(started)) return null;
  return formatElapsed(now - started);
}
