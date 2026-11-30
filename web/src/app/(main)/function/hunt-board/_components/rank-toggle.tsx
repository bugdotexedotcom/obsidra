"use client";

import * as React from "react";

import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";

export type BoardRank = "llm" | "score";

interface RankToggleProps {
  value: BoardRank;
  llmAvailable: boolean;
  /** Why the LLM ordering cannot be chosen; shown on hover and read by screen readers. */
  disabledReason: string | null;
  onChange: (rank: BoardRank) => void;
}

/** Switches the board between the model's priority and the deterministic HuntScore. */
export function RankToggle({ value, llmAvailable, disabledReason, onChange }: RankToggleProps) {
  const reasonId = React.useId();
  const group = (
    <ToggleGroup
      type="single"
      value={value}
      onValueChange={(next) => {
        if (next === "llm" || next === "score") onChange(next);
      }}
      variant="outline"
      size="sm"
      spacing={0}
      aria-label="Board ordering"
      aria-describedby={llmAvailable ? undefined : reasonId}
    >
      <ToggleGroupItem value="llm" disabled={!llmAvailable}>
        LLM priority
      </ToggleGroupItem>
      <ToggleGroupItem value="score">HuntScore</ToggleGroupItem>
    </ToggleGroup>
  );

  if (llmAvailable) return group;
  return (
    <>
      <Tooltip>
        <TooltipTrigger asChild>
          <span className="inline-flex">{group}</span>
        </TooltipTrigger>
        <TooltipContent side="bottom">{disabledReason}</TooltipContent>
      </Tooltip>
      <span id={reasonId} className="sr-only">
        {disabledReason}
      </span>
    </>
  );
}
