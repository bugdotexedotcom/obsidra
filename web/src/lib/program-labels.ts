// Platforms do not always report every label. HackerProof programs come from a
// public sitemap that carries no state or submission state, and HackerOne leaves
// the field out for some programs, so a badge must never assume a string.

/** Normalize a platform label to its comparison form; missing values become "". */
export function labelKey(value?: string | null): string {
  return (value ?? "").trim().toLowerCase();
}

/** The text a badge shows: the normalized label, or a readable fallback. */
export function labelText(value?: string | null, fallback = "unknown"): string {
  return labelKey(value) || fallback;
}
