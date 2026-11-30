import type * as React from "react";

import { AnimatedWords } from "@/components/fx/animated-words";
import { cn } from "@/lib/utils";

interface PageHeaderMeta {
  label: string;
  value: React.ReactNode;
}

interface PageHeaderProps {
  /** Lead words rendered in the plasma gradient. */
  title: string;
  /** Optional remainder of the title, rendered in chrome. */
  accent?: string;
  eyebrow?: React.ReactNode;
  description?: React.ReactNode;
  actions?: React.ReactNode;
  meta?: PageHeaderMeta[];
  status?: React.ReactNode;
  className?: string;
  /** Hero for primary screens, compact for utility pages. */
  size?: "hero" | "compact";
}

/**
 * The one place a page introduces itself. The gradient title is the identity
 * moment; everything below it is neutral so the accent keeps its meaning.
 */
export function PageHeader({
  title,
  accent,
  eyebrow,
  description,
  actions,
  meta,
  status,
  className,
  size = "hero",
}: PageHeaderProps) {
  if (size === "compact") {
    return (
      <header className={cn("flex flex-wrap items-end justify-between gap-4", className)}>
        <div className="min-w-0">
          {eyebrow && <div className="eyebrow">{eyebrow}</div>}
          <h1 className="mt-2 text-[24px] font-semibold leading-none tracking-[-0.025em]">
            <AnimatedWords text={title} gradient />
            {accent && (
              <span className="text-foreground">
                {" "}
                <AnimatedWords text={accent} delay={title.split(" ").length * 75} />
              </span>
            )}
          </h1>
          {description && (
            <p className="mt-2 max-w-2xl text-[12px] leading-relaxed text-muted-foreground">{description}</p>
          )}
          {status && <div className="mt-3 flex flex-wrap items-center gap-2">{status}</div>}
          {meta && meta.length > 0 && (
            <div className="mt-3 flex flex-wrap items-center gap-x-5 gap-y-1.5">
              {meta.map((item) => (
                <div key={item.label} className="flex items-baseline gap-1.5">
                  <span className="font-mono text-[9px] uppercase tracking-[0.12em] text-muted-foreground">
                    {item.label}
                  </span>
                  <span className="font-mono text-[10px] tabular-nums text-foreground/85">{item.value}</span>
                </div>
              ))}
            </div>
          )}
        </div>
        {actions && <div className="flex shrink-0 flex-wrap items-center gap-2">{actions}</div>}
      </header>
    );
  }

  return (
    <header className={cn("hero-atmosphere hero-shear rounded-2xl border px-5 py-5 md:px-7 md:py-6", className)}>
      <div className="flex flex-wrap items-start justify-between gap-5">
        <div className="min-w-0">
          {eyebrow && <div className="eyebrow">{eyebrow}</div>}
          <h1 className="mt-3 text-[26px] font-semibold leading-[1.05] tracking-[-0.025em] md:text-[32px]">
            <AnimatedWords text={title} gradient />
            {accent && (
              <span className="text-foreground">
                {" "}
                <AnimatedWords text={accent} delay={title.split(" ").length * 75} />
              </span>
            )}
          </h1>
          {description && (
            <p className="mt-2.5 max-w-2xl text-[13px] leading-relaxed text-muted-foreground">{description}</p>
          )}
          {status && <div className="mt-4 flex flex-wrap items-center gap-2">{status}</div>}
        </div>
        {actions && <div className="flex shrink-0 flex-wrap items-center gap-2">{actions}</div>}
      </div>

      {meta && meta.length > 0 && (
        <div className="mt-5 flex flex-wrap items-center gap-x-6 gap-y-2 border-t pt-4">
          {meta.map((item) => (
            <div key={item.label} className="flex items-baseline gap-2">
              <span className="font-mono text-[9px] uppercase tracking-[0.14em] text-muted-foreground">
                {item.label}
              </span>
              <span className="font-mono text-[11px] tabular-nums text-foreground/90">{item.value}</span>
            </div>
          ))}
        </div>
      )}
    </header>
  );
}
