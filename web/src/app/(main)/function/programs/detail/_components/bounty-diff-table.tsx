import { ArrowDownIcon, ArrowUpIcon } from "lucide-react";

import { Table, TableBody, TableCaption, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import type { BountyRowChange } from "@/lib/program-detail";
import { cn } from "@/lib/utils";

import { severityTextClass } from "./scope-chips";

const UP = "text-emerald-700 dark:text-emerald-400";
const DOWN = "text-rose-700 dark:text-rose-400";

// The arrow carries direction and the sign carries it again, so the change reads without color.
function ChangeCell({ row }: { row: BountyRowChange }) {
  if (row.direction === "up" || row.direction === "down") {
    const up = row.direction === "up";
    const Arrow = up ? ArrowUpIcon : ArrowDownIcon;
    return (
      <span className={cn("inline-flex flex-wrap items-center gap-x-1.5", up ? UP : DOWN)}>
        <Arrow className="size-3.5 shrink-0" aria-hidden="true" />
        <span className="sr-only">{up ? "Increased by " : "Decreased by "}</span>
        <span className="font-semibold">{row.percentText || row.deltaText}</span>
        {row.percentText && <span className="font-normal opacity-90">({row.deltaText})</span>}
        {row.bound === "lower" && <span className="font-normal text-muted-foreground">lower end</span>}
      </span>
    );
  }
  if (row.direction === "added") {
    return (
      <span className={cn("inline-flex items-center gap-1", UP)}>
        <ArrowUpIcon className="size-3.5 shrink-0" aria-hidden="true" />
        Added
      </span>
    );
  }
  if (row.direction === "removed") {
    return (
      <span className={cn("inline-flex items-center gap-1", DOWN)}>
        <ArrowDownIcon className="size-3.5 shrink-0" aria-hidden="true" />
        Removed
      </span>
    );
  }
  if (row.direction === "text") return <span className="text-muted-foreground">Wording changed</span>;
  return <span className="text-muted-foreground">No change</span>;
}

export function BountyDiffTable({ rows }: { rows: readonly BountyRowChange[] }) {
  return (
    <Table>
      <TableCaption className="sr-only">Bounty payouts by severity before and after the change</TableCaption>
      <TableHeader>
        <TableRow>
          <TableHead>Severity</TableHead>
          <TableHead>Before</TableHead>
          <TableHead>After</TableHead>
          <TableHead>Delta</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {rows.map((row) => (
          <TableRow key={row.severity}>
            <TableCell
              className={cn("font-mono text-[10px] uppercase tracking-[0.08em]", severityTextClass(row.severity))}
            >
              {row.severity}
            </TableCell>
            <TableCell className="whitespace-normal font-mono text-[11px] text-muted-foreground tabular-nums">
              {row.beforeText}
            </TableCell>
            <TableCell className="whitespace-normal font-mono text-[11px] tabular-nums">{row.afterText}</TableCell>
            <TableCell className="whitespace-normal font-mono text-[11px] tabular-nums">
              <ChangeCell row={row} />
            </TableCell>
          </TableRow>
        ))}
      </TableBody>
    </Table>
  );
}
