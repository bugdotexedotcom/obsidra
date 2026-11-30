"use client";

import Link from "next/link";

import { CompassIcon } from "lucide-react";

import { Button } from "@/components/ui/button";

export default function NotFound() {
  return (
    <div className="relative flex min-h-dvh items-center justify-center overflow-hidden bg-background px-6">
      <div className="hero-atmosphere hero-shear absolute inset-0 border-0" aria-hidden="true" />
      <div className="relative flex max-w-md flex-col items-center text-center">
        <div className="relative mb-6 flex size-28 items-center justify-center" aria-hidden="true">
          <span className="absolute size-28 rounded-full border border-border/50" />
          <span className="absolute size-20 rounded-full border border-border/70" />
          <span className="absolute size-12 rounded-full border border-[var(--signal-line)] bg-[var(--signal-soft)]" />
          <CompassIcon className="relative size-5 text-signal" />
        </div>
        <div className="eyebrow eyebrow-plain justify-center">Route not found</div>
        <h1 className="mt-3 text-[30px] font-semibold leading-tight tracking-[-0.03em]">
          <span className="plasma-text">404.</span>{" "}
          <span className="text-foreground">This route is not on the map.</span>
        </h1>
        <p className="mt-2 text-[12px] leading-relaxed text-muted-foreground">
          The address does not match any console screen. Return to the hunt queue to keep working.
        </p>
        <Button asChild className="mt-6 h-9 px-4">
          <Link prefetch={false} replace href="/function/tasks">
            Return to hunts
          </Link>
        </Button>
      </div>
    </div>
  );
}
