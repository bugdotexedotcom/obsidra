"use client";

import { useId } from "react";

import { CheckIcon } from "lucide-react";

import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import type { NotificationFilter } from "@/lib/types";

// asText / inputType are local value helpers (tightly coupled to control rendering), so
// they stay out of channel-fields.
import { type FieldDef, type FieldKind, PROGRAM_PLATFORMS, SEVERITY_OPTIONS } from "./channel-fields";

// asText renders any config value as a string an input can hold.
// config comes from JSON, so values may be string / number / boolean / array / null.
// All that matters here is whether it fits in a text box; buildConfig serializes it.
function asText(v: unknown): string {
  if (typeof v === "string") return v;
  if (v === null || v === undefined) return "";
  return String(v);
}

// inputType maps a field type to the input type attribute.
function inputType(kind: FieldKind): "text" | "password" | "number" {
  if (kind === "password") return "password";
  if (kind === "number") return "number";
  return "text";
}

// ConfigField renders the control that matches a field definition.
//
// Masked fields are the one subtle part: the input does **not** show the mask itself,
// only a "Saved" hint. That leaves one rule on screen - text in the box is user input,
// an empty box is empty. Putting "__masked__:...abc123" in the input would read as
// placeholder text to delete, and users would wipe the credential more often.
export function ConfigField({
  def,
  value,
  isSecret,
  onChange,
}: {
  def: FieldDef;
  value: unknown;
  isSecret: boolean;
  onChange: (v: unknown) => void;
}) {
  const id = `n-cfg-${def.key}`;
  const raw = asText(value);
  // Mask echoed by the backend, like "__masked__:...abc123"; the tail is a recognizable
  // slice of the real value.
  const masked = isSecret && raw.startsWith("__masked__");
  const maskedTail = masked ? (raw.split("…")[1] ?? "") : "";

  if (def.kind === "switch") {
    return (
      <div className="flex items-center gap-2 text-sm">
        <Switch checked={value === true} onCheckedChange={onChange} aria-label={def.label} />
        {def.label}
        {def.help && <span className="text-muted-foreground">({def.help})</span>}
      </div>
    );
  }

  if (def.kind === "select") {
    return (
      <div className="grid gap-2">
        <Label>{def.label}</Label>
        <Select value={raw || def.options?.[0]?.value} onValueChange={onChange}>
          <SelectTrigger>
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {(def.options ?? []).map((o) => (
              <SelectItem key={o.value} value={o.value}>
                {o.label}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      </div>
    );
  }

  // Dispatch by field type. An if chain rather than nested ternaries because there are
  // four controls to tell apart, and three levels of ternary already need bracket counting.
  function control() {
    if (def.kind === "textarea" || def.kind === "kv") {
      return (
        <Textarea
          id={id}
          className="font-mono"
          placeholder={def.placeholder}
          value={masked ? "" : raw}
          onChange={(e) => onChange(e.target.value)}
        />
      );
    }
    if (def.kind === "list") {
      return (
        <Input
          id={id}
          value={Array.isArray(value) ? (value as string[]).join(", ") : raw}
          onChange={(e) => onChange(e.target.value)}
          placeholder={def.placeholder}
        />
      );
    }
    return (
      <Input
        id={id}
        className={def.kind === "text" ? "font-mono" : ""}
        type={inputType(def.kind)}
        placeholder={def.placeholder}
        value={masked ? "" : raw}
        onChange={(e) => onChange(e.target.value)}
      />
    );
  }

  const hint = masked ? (
    <p className="text-muted-foreground flex items-center gap-1 text-xs">
      <CheckIcon className="size-3" />
      Saved{maskedTail ? ` (tail ${maskedTail})` : ""} · enter a new value to replace, clear to remove
    </p>
  ) : (
    def.help && <p className="text-muted-foreground text-xs">{def.help}</p>
  );

  return (
    <div className="grid gap-2">
      <Label htmlFor={id}>{def.label}</Label>
      {control()}
      {hint}
    </div>
  );
}

// ProgramAlertFields is the "Program alerts" group of the channel editor.
//
// Bounty program alerts are their own opt-in with their own conditions, so they sit apart from the
// finding filters. The intro says which of those filters still apply: someone who limited findings
// to a task or a vuln class would otherwise expect the same limits to narrow alerts.
export function ProgramAlertFields({
  enabled,
  platforms,
  bountyOnly,
  onEnabledChange,
  onPlatformsChange,
  onBountyOnlyChange,
}: {
  enabled: boolean;
  platforms: string[];
  bountyOnly: boolean;
  onEnabledChange: (v: boolean) => void;
  onPlatformsChange: (v: string[]) => void;
  onBountyOnlyChange: (v: boolean) => void;
}) {
  const uid = useId();
  const enabledId = `${uid}-enabled`;
  const bountyId = `${uid}-bounty`;

  function togglePlatform(value: string, on: boolean) {
    const rest = platforms.filter((p) => p !== value);
    onPlatformsChange(on ? [...rest, value] : rest);
  }

  return (
    <fieldset className="grid min-w-0 gap-4 rounded-lg border p-4">
      <legend className="px-1 font-medium text-sm">Program alerts</legend>
      <p className="text-muted-foreground text-xs">
        Alerts about bounty programs, kept apart from findings and off by default. The minimum severity above applies to
        them (an alert with no known severity always passes); task, asset and Vuln Class filters do not.
      </p>
      <div className="flex items-start gap-2">
        <Switch id={enabledId} checked={enabled} onCheckedChange={onEnabledChange} className="mt-0.5" />
        <Label htmlFor={enabledId} className="font-normal leading-snug">
          Send bounty program alerts (new assets, new programs, reopened programs)
        </Label>
      </div>
      <fieldset className="grid min-w-0 gap-2">
        <legend className="mb-2 font-medium text-sm">Platforms</legend>
        <div className="flex flex-wrap gap-x-6 gap-y-2">
          {PROGRAM_PLATFORMS.map((p) => {
            const id = `${uid}-platform-${p.value}`;
            return (
              <div key={p.value} className="flex items-center gap-2">
                <Checkbox
                  id={id}
                  checked={platforms.includes(p.value)}
                  disabled={!enabled}
                  onCheckedChange={(on) => togglePlatform(p.value, on === true)}
                />
                <Label htmlFor={id} className="font-normal">
                  {p.label}
                </Label>
              </div>
            );
          })}
        </div>
        <p className="text-muted-foreground text-xs">Leave both unchecked to receive alerts from every platform.</p>
      </fieldset>
      <div className="grid gap-2">
        <div className="flex items-center gap-2">
          <Switch id={bountyId} checked={bountyOnly} disabled={!enabled} onCheckedChange={onBountyOnlyChange} />
          <Label htmlFor={bountyId} className="font-normal">
            Bounty programs only
          </Label>
        </div>
        <p className="text-muted-foreground text-xs">Skip alerts from programs that do not pay bounties.</p>
      </div>
    </fieldset>
  );
}

// programSummary names the program alert conditions, or "" when the channel gets none.
function programSummary(filter: NotificationFilter): string {
  if (!filter.on_program_events) return "";
  const detail: string[] = [];
  const names = (filter.program_platforms ?? []).map((v) => PROGRAM_PLATFORMS.find((p) => p.value === v)?.label ?? v);
  if (names.length > 0) detail.push(names.join(", "));
  if (filter.program_bounty_only) detail.push("bounty only");
  return detail.length > 0 ? `program alerts: ${detail.join(", ")}` : "program alerts";
}

// FilterSummary condenses the filter into one line, so a card shows what it pushes at a glance.
export function FilterSummary({ filter }: { filter: NotificationFilter }) {
  const parts: string[] = [];
  if (filter.min_severity) {
    parts.push(SEVERITY_OPTIONS.find((o) => o.value === filter.min_severity)?.label ?? filter.min_severity);
  }
  if (filter.vulnclass_include?.length) parts.push(`includes ${filter.vulnclass_include.length} classes`);
  if (filter.vulnclass_exclude?.length) parts.push(`excludes ${filter.vulnclass_exclude.length} classes`);
  if (filter.task_ids?.length) parts.push(`${filter.task_ids.length} tasks`);
  if (filter.asset_ids?.length) parts.push(`${filter.asset_ids.length} assets`);
  if (filter.on_status_change) parts.push("on status change");
  if (parts.length === 0) parts.push("All findings");
  const program = programSummary(filter);
  if (program) parts.push(program);
  return <p className="text-muted-foreground text-sm">{parts.join(" · ")}</p>;
}
