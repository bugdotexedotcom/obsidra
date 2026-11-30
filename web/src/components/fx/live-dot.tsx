import { cn } from "@/lib/utils";

type LiveTone = "ion" | "signal" | "amber" | "rose" | "muted";

const toneClass: Record<LiveTone, string> = {
  ion: "text-ion",
  signal: "text-signal",
  amber: "text-amber-400",
  rose: "text-rose-400",
  muted: "text-muted-foreground",
};

/**
 * Marks a state that is genuinely live (a running task, an open capture).
 * The ping runs three times on mount and then rests: the colour and label
 * carry the state after that, so nothing pulses forever.
 */
export function LiveDot({ tone = "ion", className }: { tone?: LiveTone; className?: string }) {
  return <span aria-hidden="true" className={cn("live-dot", toneClass[tone], className)} />;
}
