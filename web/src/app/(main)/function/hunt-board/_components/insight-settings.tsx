"use client";

import * as React from "react";

import { SlidersHorizontalIcon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import {
  Popover,
  PopoverContent,
  PopoverDescription,
  PopoverHeader,
  PopoverTitle,
  PopoverTrigger,
} from "@/components/ui/popover";
import { Skeleton } from "@/components/ui/skeleton";
import { Switch } from "@/components/ui/switch";
import { api } from "@/lib/api";
import type { InsightConfig, LLMProfile } from "@/lib/types";

const ACTIVE_PROFILE = "active";
const MIN_PER_RUN = 1;
const MAX_PER_RUN = 50;

interface Draft {
  enabled: boolean;
  profile: string;
  auto: boolean;
  maxPerRun: string;
}

function toDraft(config: InsightConfig): Draft {
  return {
    enabled: config.enabled,
    profile: config.profile_id === null ? ACTIVE_PROFILE : String(config.profile_id),
    auto: config.auto,
    maxPerRun: String(config.max_per_run),
  };
}

function parsePerRun(text: string): number | null {
  if (!/^\d+$/.test(text.trim())) return null;
  const value = Number.parseInt(text, 10);
  return value >= MIN_PER_RUN && value <= MAX_PER_RUN ? value : null;
}

/** One line under the profile select saying which profile will actually be used. */
function profileHint(profile: string, known: boolean, activeName: string | undefined): string {
  if (!known) return "The chosen profile no longer exists. Pick another one or follow the active profile.";
  if (profile !== ACTIVE_PROFILE) return "Always uses this profile, whichever one is active.";
  return activeName
    ? `Follows the active profile, currently ${activeName}.`
    : "Follows the active profile. No profile is active right now.";
}

function sameDraft(a: Draft, b: Draft): boolean {
  return (
    a.enabled === b.enabled && a.profile === b.profile && a.auto === b.auto && a.maxPerRun.trim() === b.maxPerRun.trim()
  );
}

interface InsightSettingsProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  /** Called after a successful save so the board can re-read whether insights are available. */
  onSaved: () => void;
}

/** Settings for the LLM hunt board insights, opened from the page header. */
export function InsightSettings({ open, onOpenChange, onSaved }: InsightSettingsProps) {
  const ids = React.useId();
  const [saved, setSaved] = React.useState<Draft | null>(null);
  const [draft, setDraft] = React.useState<Draft | null>(null);
  const [profiles, setProfiles] = React.useState<LLMProfile[]>([]);
  const [loading, setLoading] = React.useState(false);
  const [loadError, setLoadError] = React.useState<string | null>(null);
  const [saving, setSaving] = React.useState(false);
  const [saveError, setSaveError] = React.useState<string | null>(null);

  const load = React.useCallback(() => {
    setLoading(true);
    setLoadError(null);
    Promise.all([api.programs.insightConfig(), api.llmProfiles()])
      .then(([config, list]) => {
        const next = toDraft(config);
        setSaved(next);
        setDraft(next);
        setProfiles(list);
      })
      .catch((e: unknown) => setLoadError((e as Error).message))
      .finally(() => setLoading(false));
  }, []);

  React.useEffect(() => {
    if (open) load();
  }, [open, load]);

  const perRun = draft ? parsePerRun(draft.maxPerRun) : null;
  const dirty = !!draft && !!saved && !sameDraft(draft, saved);
  const canSave = !!draft && dirty && perRun !== null && !saving;
  const profileKnown =
    !draft || draft.profile === ACTIVE_PROFILE || profiles.some((p) => String(p.id) === draft.profile);
  const activeProfile = profiles.find((p) => p.is_default);

  const save = () => {
    if (!draft || perRun === null) return;
    const body: InsightConfig = {
      enabled: draft.enabled,
      profile_id: draft.profile === ACTIVE_PROFILE ? null : Number(draft.profile),
      auto: draft.auto,
      max_per_run: perRun,
    };
    setSaving(true);
    setSaveError(null);
    api.programs
      .saveInsightConfig(body)
      .then((config) => {
        const next = toDraft(config);
        setSaved(next);
        setDraft(next);
        toast.success("Insight settings saved.");
        onOpenChange(false);
        onSaved();
      })
      .catch((e: unknown) => setSaveError((e as Error).message))
      .finally(() => setSaving(false));
  };

  let body: React.ReactNode;
  if (loading && !draft) {
    body = (
      <div className="space-y-2" aria-busy="true">
        <Skeleton className="h-5 w-40" />
        <Skeleton className="h-8 w-full" />
        <Skeleton className="h-5 w-48" />
        <Skeleton className="h-8 w-24" />
      </div>
    );
  } else if (loadError || !draft) {
    body = (
      <div className="space-y-2">
        <p role="alert" className="text-destructive text-xs leading-relaxed">
          The settings could not be read{loadError ? `: ${loadError}` : "."}
        </p>
        <Button size="sm" variant="outline" onClick={load}>
          Retry
        </Button>
      </div>
    );
  } else {
    body = (
      <div className="space-y-3.5">
        <div className="flex items-center justify-between gap-3">
          <Label htmlFor={`${ids}-enabled`} className="text-xs">
            Use LLM insights
          </Label>
          <Switch
            id={`${ids}-enabled`}
            checked={draft.enabled}
            onCheckedChange={(checked) => setDraft({ ...draft, enabled: checked })}
          />
        </div>

        <div className="space-y-1.5">
          <Label htmlFor={`${ids}-profile`} className="text-xs">
            Model profile
          </Label>
          <NativeSelect
            id={`${ids}-profile`}
            size="sm"
            className="w-full"
            value={draft.profile}
            onChange={(event) => setDraft({ ...draft, profile: event.target.value })}
            aria-describedby={`${ids}-profile-hint`}
          >
            <NativeSelectOption value={ACTIVE_PROFILE}>Active profile</NativeSelectOption>
            {profiles.map((profile) => (
              <NativeSelectOption key={profile.id} value={String(profile.id)}>
                {profile.name} ({profile.model})
              </NativeSelectOption>
            ))}
            {!profileKnown && (
              <NativeSelectOption value={draft.profile}>Profile {draft.profile} (missing)</NativeSelectOption>
            )}
          </NativeSelect>
          <p id={`${ids}-profile-hint`} className="text-[11px] text-muted-foreground leading-snug">
            {profileHint(draft.profile, profileKnown, activeProfile?.name)}
          </p>
        </div>

        <div className="flex items-start justify-between gap-3">
          <div className="space-y-0.5">
            <Label htmlFor={`${ids}-auto`} className="text-xs">
              Refresh after each poll
            </Label>
            <p className="text-[11px] text-muted-foreground leading-snug">
              Re-analyzes the top 7 day programs whose facts changed, at most every 20 minutes.
            </p>
          </div>
          <Switch
            id={`${ids}-auto`}
            checked={draft.auto}
            onCheckedChange={(checked) => setDraft({ ...draft, auto: checked })}
          />
        </div>

        <div className="space-y-1.5">
          <Label htmlFor={`${ids}-max`} className="text-xs">
            Programs per run
          </Label>
          <Input
            id={`${ids}-max`}
            type="text"
            inputMode="numeric"
            className="h-7 w-24 text-xs"
            value={draft.maxPerRun}
            onChange={(event) => setDraft({ ...draft, maxPerRun: event.target.value })}
            aria-invalid={perRun === null}
            aria-describedby={`${ids}-max-hint`}
          />
          <p
            id={`${ids}-max-hint`}
            className={
              perRun === null
                ? "text-[11px] text-destructive leading-snug"
                : "text-[11px] text-muted-foreground leading-snug"
            }
          >
            {perRun === null
              ? `Enter a whole number from ${MIN_PER_RUN} to ${MAX_PER_RUN}.`
              : `The top programs by HuntScore, from ${MIN_PER_RUN} to ${MAX_PER_RUN}.`}
          </p>
        </div>

        {saveError && (
          <p role="alert" className="text-destructive text-xs leading-relaxed">
            Could not save: {saveError}
          </p>
        )}

        <div className="flex items-center justify-end gap-2">
          <Button size="sm" variant="ghost" onClick={() => onOpenChange(false)}>
            Cancel
          </Button>
          <Button size="sm" onClick={save} disabled={!canSave} aria-busy={saving}>
            {saving ? "Saving" : "Save settings"}
          </Button>
        </div>
      </div>
    );
  }

  return (
    <Popover open={open} onOpenChange={onOpenChange}>
      <PopoverTrigger asChild>
        <Button size="icon-sm" variant="outline" aria-label="LLM insight settings" title="LLM insight settings">
          <SlidersHorizontalIcon aria-hidden="true" />
        </Button>
      </PopoverTrigger>
      <PopoverContent align="end" className="w-80 gap-3 p-3">
        <PopoverHeader>
          <PopoverTitle>LLM insights</PopoverTitle>
          <PopoverDescription className="text-xs leading-relaxed">
            A cached verdict per program: a priority, first steps and risks, built only from what this console already
            tracks.
          </PopoverDescription>
        </PopoverHeader>
        {body}
      </PopoverContent>
    </Popover>
  );
}
