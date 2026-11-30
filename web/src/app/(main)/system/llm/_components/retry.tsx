"use client";

// Shared pieces of the LLM retry config: attempts + interval for each of the five layers.
//
// Five layers, innermost first: connect (SDK) -> empty response (SDK) -> same-provider safety
// window -> polling breaker -> intent rerun.
// The first three follow the endpoint, so each model profile can override the global default;
// the last two are process-wide with a single global copy.
//
// Every input follows the same "empty = not configured" rule, matching db.RetryRule on the
// backend:
//   attempts  empty/0 = built-in default | -1 = disable this layer | >0 = use this count
//   interval  empty/0 = the layer's own exponential backoff | >0 = use this fixed ms interval

import * as React from "react";

import { Loader2Icon, SaveIcon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { api } from "@/lib/api";
import type { LLMRetryOverride, LLMRetryPolicy, LLMRetryRule } from "@/lib/types";

export const ZERO_RULE: LLMRetryRule = { attempts: 0, interval_ms: 0 };
export const ZERO_OVERRIDE: LLMRetryOverride = {
  connect: ZERO_RULE,
  empty: ZERO_RULE,
  stream: ZERO_RULE,
};
const ZERO_POLICY: LLMRetryPolicy = {
  ...ZERO_OVERRIDE,
  breaker: ZERO_RULE,
  intent: ZERO_RULE,
};

type LayerMeta = {
  title: string;
  /** Where this retry layer runs and who performs it */
  where: string;
  /** Which errors reach this layer, down to status codes, so nobody has to guess */
  trigger: string;
  /** Errors that look similar but do [not] reach this layer, so a silent knob is not mistaken
   *  for a bug */
  skips?: string;
  desc: string;
  attemptsLabel: string;
  /** Default attempt count when the field is empty, used as the placeholder */
  defAttempts: number;
  /** Default interval policy when the field is empty, used as the placeholder */
  defInterval: string;
  /** What -1 in the attempts field means */
  offHint: string;
};

export const RETRY_LAYERS = {
  connect: {
    title: "Connect retry",
    where: "SDK · before the 200 arrives",
    trigger:
      "Cannot connect or no 200 yet: network-layer errors such as connection reset, read/write timeout and DNS failure, plus HTTP 408, 429, 500, 502, 503 and 504.",
    skips:
      "Any other status (400 / 401 / 403 / 404 / 413 / 422 and so on) is a deterministic rejection; resending fails the same way, so it is raised immediately.",
    desc: "Resends the same request unchanged. Once the stream starts (200 received), a mid-stream drop is outside this layer.",
    attemptsLabel: "Retries",
    defAttempts: 3,
    defInterval: "0.5s -> 1s -> 2s exponential (capped at 8s)",
    offHint: "-1 = never retry, raise the failure at once",
  },
  empty: {
    title: "Empty response retry",
    where: "SDK · openai format only",
    trigger:
      "HTTP 200 with finish_reason stop, but the whole response has no content block - gateway empty frames, dropped thinking fields and sampling hiccups all look like this.",
    skips:
      "Empty because max_tokens truncated it does not count (raise the output limit instead; a resend just hits the same wall).",
    desc: "Resends the whole prompt, so it is expensive on long contexts; keep the count low.",
    attemptsLabel: "Retries",
    defAttempts: 2,
    defInterval: "0.5s -> 1s -> 2s exponential (capped at 8s)",
    offHint: "-1 = hand the empty response straight back",
  },
  stream: {
    title: "Same-provider safety window retry",
    where: "This app · before any output is delivered",
    trigger:
      "Something breaks after the stream opened (200 received): a mid-stream drop, the provider overloaded, an in-stream 429 / 5xx error event - and not one token has reached the caller yet.",
    skips:
      "Quota exhausted (402 / insufficient_quota, left to polling to switch profiles), context too long (413 / context length, left to compaction) and deterministic 400 / 401 / 403 / 404 / 422 rejections are all skipped.",
    desc: "Replays the same request on the same profile. Nothing was delivered yet, so the replay cannot duplicate model output or tool calls.",
    attemptsLabel: "Retries",
    defAttempts: 2,
    defInterval: "0.5s -> 1s exponential (capped at 4s)",
    offHint: "-1 = hand a dropped stream straight to the outer intent rerun",
  },
  breaker: {
    title: "Polling breaker",
    where: "This app · process-wide, one global copy",
    trigger:
      "Transient failures (429, 5xx, network errors) trip the breaker once they reach the threshold in a row; deterministic failures - no balance (402), invalid key (401 / 403), missing model (404) - ignore the threshold and trip on the first one.",
    skips: "One success resets the count, so an occasionally flaky profile never drifts into the breaker.",
    desc: "Tripping starts a cooldown during which polling skips this profile entirely. The state is persisted and survives restarts.",
    attemptsLabel: "Failures before tripping",
    defAttempts: 3,
    defInterval: "1min -> 5min -> 30min steps",
    offHint: "-1 = transient failures never trip it (deterministic ones still do)",
  },
  intent: {
    title: "Intent rerun",
    where: "This app · process-wide, one global copy",
    trigger:
      "Every inner layer failed: the worker ends with model_error - either all inner retries were used up, or the stream dropped after output started (a replay is unsafe then, so the whole thing runs again).",
    skips:
      "Quota exhaustion is handled by polling switching profiles, not by a rerun here; a paused / cancelled / finishing task yields immediately instead of sitting out the backoff.",
    desc: "Runs the whole intent again from the start. Being outermost, one rerun multiplies every inner layer's count again.",
    attemptsLabel: "Reruns",
    defAttempts: 2,
    defInterval: "fixed 3s",
    offHint: "-1 = no rerun, the intent is marked blocked",
  },
} satisfies Record<string, LayerMeta>;

type LayerKey = keyof typeof RETRY_LAYERS;

/** Human-readable milliseconds, only echoed next to the input so nobody counts zeros. */
function humanMs(ms: number) {
  if (!Number.isFinite(ms) || ms <= 0) return "";
  if (ms < 1000) return `${ms}ms`;
  if (ms < 60_000) return `${Number((ms / 1000).toFixed(2))}s`;
  return `${Number((ms / 60_000).toFixed(2))}min`;
}

/** Controlled number input: empty string <-> 0, while intermediate states ("-" , "1e") stay
 *  local so the parent is not disturbed. */
function NumField({
  id,
  value,
  onChange,
  placeholder,
  min,
}: {
  id: string;
  value: number;
  onChange: (n: number) => void;
  placeholder: string;
  min: number;
}) {
  const [text, setText] = React.useState(value === 0 ? "" : String(value));
  // Follow the parent when it swaps in a whole new set of values (policy loaded, profile
  // switched); typing never lands here because value already equals the parsed local text.
  React.useEffect(() => {
    const incoming = value === 0 ? "" : String(value);
    setText((cur) => (Number(cur || 0) === value ? cur : incoming));
  }, [value]);
  return (
    <Input
      id={id}
      type="number"
      min={min}
      className="w-28 shrink-0"
      value={text}
      placeholder={placeholder}
      onChange={(e) => {
        setText(e.target.value);
        const n = Number(e.target.value);
        onChange(e.target.value.trim() === "" || !Number.isFinite(n) ? 0 : Math.trunc(n));
      }}
    />
  );
}

/** The two knobs of one retry layer. idPrefix keeps label htmlFor unique when the page renders
 *  this more than once. */
export function RetryRuleFields({
  layer,
  idPrefix,
  value,
  onChange,
  compact,
}: {
  layer: LayerKey;
  idPrefix: string;
  value: LLMRetryRule;
  onChange: (r: LLMRetryRule) => void;
  /** true = compact version for the profile drawer: drop the expanded notes and keep only
   *  "which errors reach this layer" */
  compact?: boolean;
}) {
  const meta = RETRY_LAYERS[layer];
  const human = humanMs(value.interval_ms);
  return (
    <div className={compact ? "grid gap-2" : "grid gap-3 rounded-lg border p-3"}>
      <div className="grid gap-0.5">
        <div className="flex flex-wrap items-baseline gap-2">
          <Label className="text-sm">{meta.title}</Label>
          <span className="text-muted-foreground text-xs">{meta.where}</span>
        </div>
        {/* Which errors reach this layer, down to status codes: a knob with no visible effect
            usually means the error never lands here. */}
        <p className="text-muted-foreground text-xs">
          <span className="font-medium text-foreground">Triggered by</span>: {meta.trigger}
        </p>
        {!compact && meta.skips && (
          <p className="text-muted-foreground text-xs">
            <span className="font-medium text-foreground">Skips this layer</span>: {meta.skips}
          </p>
        )}
        {!compact && <p className="text-muted-foreground text-xs">{meta.desc}</p>}
      </div>
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
        <div className="flex items-center gap-2">
          <Label htmlFor={`${idPrefix}-${layer}-n`} className="text-muted-foreground text-xs">
            {meta.attemptsLabel}
          </Label>
          <NumField
            id={`${idPrefix}-${layer}-n`}
            min={-1}
            value={value.attempts}
            placeholder={`default ${meta.defAttempts}`}
            onChange={(n) => onChange({ ...value, attempts: n })}
          />
        </div>
        <div className="flex items-center gap-2">
          <Label htmlFor={`${idPrefix}-${layer}-ms`} className="text-muted-foreground text-xs">
            Interval ms
          </Label>
          <NumField
            id={`${idPrefix}-${layer}-ms`}
            min={0}
            value={value.interval_ms}
            placeholder="default backoff"
            onChange={(n) => onChange({ ...value, interval_ms: n })}
          />
          <span className="text-muted-foreground text-xs">{human ? `fixed ${human}` : meta.defInterval}</span>
        </div>
      </div>
      {!compact && <p className="text-muted-foreground text-xs">Empty = default; {meta.offHint}.</p>}
    </div>
  );
}

/** The three-layer override in the model profile drawer (the endpoint-bound layers). */
export function ProfileRetryFields({
  value,
  onChange,
}: {
  value: LLMRetryOverride;
  onChange: (o: LLMRetryOverride) => void;
}) {
  return (
    <div className="grid gap-3 rounded-lg border p-3">
      <div className="grid gap-0.5">
        <Label className="text-sm">Retry overrides</Label>
        <p className="text-muted-foreground text-xs">
          Applies to this profile only, overriding the global defaults under Retry and backoff. Empty cells follow the
          global; -1 attempts disables that layer; a filled interval replaces the exponential backoff. The breaker and
          intent rerun are process-wide and only tunable on the global page.
        </p>
      </div>
      {(["connect", "empty", "stream"] as const).map((k) => (
        <div key={k} className="border-t pt-3 first:border-t-0 first:pt-0">
          <RetryRuleFields
            compact
            layer={k}
            idPrefix="pf"
            value={value[k]}
            onChange={(r) => onChange({ ...value, [k]: r })}
          />
        </div>
      ))}
    </div>
  );
}

/** The "Retry and backoff" tab: global defaults for all five layers. */
export function RetryPolicyPanel() {
  const [policy, setPolicy] = React.useState<LLMRetryPolicy>(ZERO_POLICY);
  const [loading, setLoading] = React.useState(true);
  const [saving, setSaving] = React.useState(false);

  const load = React.useCallback(async () => {
    setLoading(true);
    try {
      const p = await api.llmRetryPolicy();
      setPolicy({ ...ZERO_POLICY, ...p });
    } catch (e) {
      toast.error(`Failed to load retry policy: ${(e as Error).message}`);
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  async function save() {
    if (saving) return;
    setSaving(true);
    try {
      // The backend clamps out-of-range values and returns them; refresh from that response so
      // what you see is what is stored.
      const saved = await api.saveLLMRetryPolicy(policy);
      setPolicy({ ...ZERO_POLICY, ...saved });
      toast.success("Saved and effective immediately (the call already in flight keeps the old values)");
    } catch (e) {
      toast.error(`Save failed: ${(e as Error).message}`);
    } finally {
      setSaving(false);
    }
  }

  const set = (k: LayerKey) => (r: LLMRetryRule) => setPolicy((p) => ({ ...p, [k]: r }));

  if (loading) {
    return (
      <div className="flex items-center gap-2 rounded-lg border border-dashed p-10 text-muted-foreground text-sm">
        <Loader2Icon className="size-4 animate-spin" /> Loading retry policy...
      </div>
    );
  }

  return (
    <div className="grid gap-4">
      <div className="rounded-lg border bg-muted/30 p-3 text-muted-foreground text-xs leading-relaxed">
        A failed model call passes through five retry layers, innermost first:
        <span className="text-foreground">
          {" "}
          connect to empty response to same-provider safety window to polling breaker to intent rerun
        </span>
        . An outer layer only runs once the inner ones are exhausted, so the counts
        <span className="text-foreground">multiply</span>- maxing every layer out can burn dozens of requests on one
        blip. Leaving everything empty gives the current defaults, identical to before this page existed. The first
        three can be overridden per model profile.
      </div>

      <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
        {(Object.keys(RETRY_LAYERS) as LayerKey[]).map((k) => (
          <RetryRuleFields key={k} layer={k} idPrefix="gl" value={policy[k]} onChange={set(k)} />
        ))}
      </div>

      <div className="flex gap-2">
        <Button onClick={save} disabled={saving}>
          {saving ? <Loader2Icon className="animate-spin" /> : <SaveIcon />}
          Save
        </Button>
        <Button variant="outline" onClick={() => setPolicy(ZERO_POLICY)} disabled={saving}>
          Reset all to defaults
        </Button>
      </div>
    </div>
  );
}
