"use client";

import * as React from "react";

import { CheckIcon, CopyIcon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { copyText } from "@/lib/utils";

// Scope tables run to thousands of rows, so the Markdown is built when the button is pressed instead
// of on every keystroke in the search box.
export function LazyCopyButton({
  label,
  getText,
  successMessage,
  disabled,
}: {
  label: string;
  getText: () => string;
  successMessage: string;
  disabled?: boolean;
}) {
  const [copied, setCopied] = React.useState(false);
  const timer = React.useRef<ReturnType<typeof setTimeout> | null>(null);

  React.useEffect(() => {
    return () => {
      if (timer.current) clearTimeout(timer.current);
    };
  }, []);

  async function handleCopy() {
    const text = getText();
    if (!text) return;
    const ok = await copyText(text);
    if (!ok) {
      toast.error("Copy failed; select the text and copy it manually");
      return;
    }
    setCopied(true);
    toast.success(successMessage);
    if (timer.current) clearTimeout(timer.current);
    timer.current = setTimeout(() => setCopied(false), 1500);
  }

  return (
    <Button type="button" size="sm" variant="outline" disabled={disabled} onClick={() => void handleCopy()}>
      {copied ? <CheckIcon aria-hidden="true" /> : <CopyIcon aria-hidden="true" />}
      {label}
    </Button>
  );
}
