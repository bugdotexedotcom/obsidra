"use client";

import * as React from "react";

import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Label } from "@/components/ui/label";
import { api } from "@/lib/api";
import { composeFilledDescription } from "@/lib/task-fill";
import type { CompanyProgramDetail, CompanyProgramSummary } from "@/lib/types";

/**
 * Shows the program snapshots behind the selected companies and can append their facts,
 * policy and in-scope list to the task description. It only edits the draft: no task is
 * created and the goal is never touched.
 */
export function CompanyProgramFill({
  companyIDs,
  onInsert,
}: {
  companyIDs: number[];
  onInsert: (text: string, suggestedName: string) => void;
}) {
  const [programs, setPrograms] = React.useState<CompanyProgramSummary[]>([]);
  const [detail, setDetail] = React.useState<CompanyProgramDetail | null>(null);
  const [include, setInclude] = React.useState({ facts: true, policy: false, scope: true });
  const [loading, setLoading] = React.useState(false);

  React.useEffect(() => {
    // Selection changed: the old program's detail must never survive, or Fill would
    // append a program the operator no longer selected.
    setDetail(null);
    if (companyIDs.length === 0) {
      setPrograms([]);
      return;
    }
    let cancelled = false;
    setLoading(true);
    Promise.all(
      companyIDs.map((id) =>
        api.companyPrograms(id).catch((e) => {
          toast.error(`Failed to load linked programs: ${(e as Error).message}`);
          return [];
        }),
      ),
    )
      .then((lists) => {
        if (!cancelled) setPrograms(lists.flat());
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [companyIDs]);

  async function open(program: CompanyProgramSummary) {
    setLoading(true);
    try {
      setDetail(await api.companyProgramDetail(program.company_id, program.program_id));
    } catch (e) {
      toast.error(`Failed to load the program snapshot: ${(e as Error).message}`);
    } finally {
      setLoading(false);
    }
  }

  if (programs.length === 0) return null;

  return (
    <div className="grid gap-2 rounded-lg border bg-muted/20 p-3">
      <p className="font-medium text-xs">Linked programs</p>
      <div className="flex flex-wrap gap-2">
        {programs.map((program) => (
          <Button
            key={program.id}
            type="button"
            size="sm"
            variant="outline"
            disabled={loading}
            onClick={() => void open(program)}
          >
            {program.name || program.handle} · {program.scope_total} scope
          </Button>
        ))}
      </div>
      {detail && (
        <div className="grid gap-2 border-t pt-2">
          <p className="text-muted-foreground text-xs">
            {detail.program.name} ({detail.program.platform}) — {detail.scope_total} scope rows
            {detail.scope_truncated ? `, first ${detail.scope_limit} shown` : ""}
          </p>
          <div className="rounded-md border bg-background p-2">
            <p className="font-medium text-xs">Facts</p>
            <p className="mt-1 whitespace-pre-wrap text-muted-foreground text-xs">{detail.facts}</p>
            <p className="mt-2 font-medium text-xs">Policy (read before ticking)</p>
            <p className="mt-1 max-h-40 overflow-y-auto whitespace-pre-wrap text-muted-foreground text-xs">
              {detail.policy || "No policy text stored."}
            </p>
          </div>
          <div className="flex flex-wrap gap-3">
            {(["facts", "policy", "scope"] as const).map((key) => (
              <span key={key} className="flex items-center gap-1.5">
                <Checkbox
                  id={`fill-${detail.program.id}-${key}`}
                  checked={include[key]}
                  onCheckedChange={(value) => setInclude((prev) => ({ ...prev, [key]: value === true }))}
                />
                <Label htmlFor={`fill-${detail.program.id}-${key}`} className="font-normal text-xs capitalize">
                  {key}
                </Label>
              </span>
            ))}
          </div>
          <div className="flex items-center gap-2">
            <Button
              type="button"
              size="sm"
              onClick={() => {
                if (!companyIDs.includes(detail.program.company_id)) {
                  toast.error("That program's company is no longer selected");
                  return;
                }
                const text = composeFilledDescription(
                  {
                    facts: detail.facts,
                    policy: detail.policy,
                    lines: detail.fill_lines,
                    oosLines: detail.scope_lines
                      .filter((line) => !line.eligible_for_submission)
                      .map((line) => line.identifier),
                    truncated: detail.fill_truncated,
                    eligibleTotal: detail.eligible_total,
                  },
                  include,
                  detail.program.name
                    ? `${detail.program.name} (${detail.program.platform})`
                    : `${detail.program.handle} (${detail.program.platform})`,
                );
                if (!text) {
                  const anySelected = include.facts || include.policy || include.scope;
                  toast.error(
                    anySelected
                      ? "The selected parts have no content for this program"
                      : "Tick at least one part to fill",
                  );
                  return;
                }
                onInsert(text, detail.program.name || detail.program.handle);
              }}
            >
              Fill description
            </Button>
            <Button type="button" size="sm" variant="ghost" onClick={() => setDetail(null)}>
              Close
            </Button>
          </div>
        </div>
      )}
    </div>
  );
}
