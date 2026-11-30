"use client";

import * as React from "react";

import { cn } from "@/lib/utils";

type RevealTag = "div" | "section" | "article" | "header" | "li" | "ul";

interface RevealProps extends React.HTMLAttributes<HTMLElement> {
  /** Stagger offset in milliseconds. Keep the whole sequence under ~400ms. */
  delay?: number;
  /** Render tag. Defaults to a div. */
  as?: RevealTag;
  /** Reveal once, when the element enters the viewport. */
  once?: boolean;
}

/**
 * Entrance reveal for first paint. Content is visible when JavaScript is off
 * or the user prefers reduced motion; the animation only adds the arrival.
 */
export function Reveal({ delay = 0, as = "div", once = true, className, children, style, ...props }: RevealProps) {
  const ref = React.useRef<HTMLElement | null>(null);
  const [shown, setShown] = React.useState(false);

  React.useEffect(() => {
    const node = ref.current;
    if (!node) return;

    const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (reduced || typeof IntersectionObserver === "undefined") {
      setShown(true);
      return;
    }

    const observer = new IntersectionObserver(
      (entries) => {
        for (const entry of entries) {
          if (entry.isIntersecting) {
            setShown(true);
            if (once) observer.disconnect();
          } else if (!once) {
            setShown(false);
          }
        }
      },
      { threshold: 0.08, rootMargin: "0px 0px -6% 0px" },
    );

    observer.observe(node);
    // Safety net: never leave content hidden if the observer never fires.
    const fallback = window.setTimeout(() => setShown(true), 1600);
    return () => {
      observer.disconnect();
      window.clearTimeout(fallback);
    };
  }, [once]);

  const Tag = as as React.ElementType;

  return (
    <Tag
      ref={ref}
      className={cn("reveal", shown && "is-in", className)}
      style={{ "--reveal-delay": `${delay}ms`, ...style } as React.CSSProperties}
      {...props}
    >
      {children}
    </Tag>
  );
}
