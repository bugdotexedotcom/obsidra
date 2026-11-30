"use client";

import * as React from "react";

import { cn } from "@/lib/utils";

interface AnimatedWordsProps {
  text: string;
  /** Apply the plasma gradient to each word. */
  gradient?: boolean;
  className?: string;
  /** Delay before the first word, in milliseconds. */
  delay?: number;
  /** Delay added per word, in milliseconds. */
  step?: number;
}

/**
 * Page-title reveal: each word rises out of a mask, then the gradient keeps
 * drifting. The visible words are aria-hidden and a complete text node is
 * exposed instead, so assistive tech reads the title once, not one span at a
 * time.
 */
export function AnimatedWords({ text, gradient = false, className, delay = 0, step = 75 }: AnimatedWordsProps) {
  const words = text.split(" ");

  return (
    <span className={cn("inline", className)}>
      <span className="sr-only">{text}</span>
      <span aria-hidden="true">
        {words.map((word, index) => (
          <React.Fragment key={`${word}-${index}`}>
            <span className="title-word-mask">
              <span
                className={cn("title-word", gradient && "plasma-text")}
                style={{ "--word-delay": `${delay + index * step}ms` } as React.CSSProperties}
              >
                {word}
              </span>
            </span>
            {index < words.length - 1 ? " " : null}
          </React.Fragment>
        ))}
      </span>
    </span>
  );
}
