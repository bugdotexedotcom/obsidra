"use client";

import * as React from "react";

import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { api } from "@/lib/api";
import type { LLMProfile } from "@/lib/types";

const UNBOUND = "0";

/**
 * Chooses which model profile reads screenshots for the analyze_image tool. Unbound is the
 * default and means agents are not offered the tool at all, which is the honest state on an
 * install that never configured a vision model.
 *
 * The note about image capability is deliberate: a text-only model accepts the request and
 * answers nothing, so picking one silently produces empty descriptions.
 */
export function VisionProfileCard() {
  const [profiles, setProfiles] = React.useState<LLMProfile[]>([]);
  const [savedId, setSavedId] = React.useState(UNBOUND);
  const [selected, setSelected] = React.useState(UNBOUND);
  const [savedAuto, setSavedAuto] = React.useState(false);
  const [autoApprove, setAutoApprove] = React.useState(false);
  const [loading, setLoading] = React.useState(true);
  const [saving, setSaving] = React.useState(false);
  const [error, setError] = React.useState("");

  const load = React.useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const [list, vision] = await Promise.all([api.llmProfiles(), api.vision()]);
      setProfiles(list);
      const id = String(vision?.profile_id ?? 0);
      setSavedId(id);
      setSelected(id);
      setSavedAuto(Boolean(vision?.auto_approve));
      setAutoApprove(Boolean(vision?.auto_approve));
    } catch (err) {
      setError(err instanceof Error ? err.message : "could not load the vision setting");
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  async function save() {
    setSaving(true);
    setError("");
    try {
      const result = await api.saveVision(Number(selected), autoApprove);
      setSavedId(String(result?.profile_id ?? Number(selected)));
      setSavedAuto(Boolean(result?.auto_approve ?? autoApprove));
      toast.success(Number(selected) === 0 ? "Vision lane disabled" : "Vision profile saved");
    } catch (err) {
      const message = err instanceof Error ? err.message : "could not save the vision setting";
      setError(message);
      toast.error(message);
    } finally {
      setSaving(false);
    }
  }

  const dirty = selected !== savedId || autoApprove !== savedAuto;
  const chosen = profiles.find((p) => String(p.id) === selected);
  // Only the three wire formats the provider can send images with are useful here.
  const usable = profiles.filter((p) => ["openai", "openai-responses", "anthropic"].includes(p.format));

  return (
    <Card className="gap-0 py-4">
      <CardContent className="grid gap-3 px-4">
        <div>
          <h3 className="font-medium text-sm">Vision lane</h3>
          <p className="mt-1 text-muted-foreground text-xs">
            The profile that reads screenshots when an agent calls analyze_image. Images go to this provider and only a
            text summary comes back, so nothing lands in the main conversation. Leave it unbound to keep the tool away
            from agents entirely.
          </p>
        </div>

        {loading ? (
          <p className="text-muted-foreground text-xs">Loading profiles...</p>
        ) : (
          <>
            <div className="grid max-w-md gap-1.5">
              <Label htmlFor="vision-profile">Reading profile</Label>
              <Select value={selected} onValueChange={setSelected}>
                <SelectTrigger id="vision-profile" aria-label="Vision reading profile">
                  <SelectValue placeholder="Unbound" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value={UNBOUND}>Unbound (analyze_image is not offered)</SelectItem>
                  {usable.map((p) => (
                    <SelectItem key={p.id} value={String(p.id)}>
                      {p.name}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>

            {chosen && !chosen.context_window_k && (
              <p className="text-amber-600 text-xs dark:text-amber-400">
                This profile does not declare a context window. Check that its model actually accepts image input: a
                text-only model accepts the request and returns nothing.
              </p>
            )}
            {profiles.length > 0 && usable.length === 0 && (
              <p className="text-muted-foreground text-xs">
                None of the configured profiles use an image-capable wire format. Create an openai, openai-responses or
                anthropic profile to use the vision lane.
              </p>
            )}

            <div className="flex items-start justify-between gap-3 rounded-md border px-3 py-2">
              <div>
                <Label htmlFor="vision-auto-approve">Approve every image automatically</Label>
                <p className="text-muted-foreground text-xs">
                  Off by default: each analyze_image call asks first, because the screenshot goes to a third-party
                  provider. Turn this on only for unattended hunts you are comfortable letting send screenshots.
                </p>
              </div>
              <Switch id="vision-auto-approve" checked={autoApprove} onCheckedChange={setAutoApprove} />
            </div>

            <div className="flex items-center gap-2">
              <Button size="sm" onClick={() => void save()} disabled={!dirty || saving}>
                {saving ? "Saving..." : "Save"}
              </Button>
              {dirty && (
                <Button
                  size="sm"
                  variant="ghost"
                  onClick={() => {
                    setSelected(savedId);
                    setAutoApprove(savedAuto);
                  }}
                  disabled={saving}
                >
                  Reset
                </Button>
              )}
              {error && <span className="text-destructive text-xs">{error}</span>}
            </div>
          </>
        )}
      </CardContent>
    </Card>
  );
}
