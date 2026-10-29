import type { Severity } from "@/types/operator";

export const severityOrder: Severity[] = ["critical", "high", "medium", "low", "info"];

export function severityClass(value: Severity | null | undefined): string {
  return `severity-${value ?? "unknown"}`;
}

export function dateTime(value: string | null | undefined, utc = false, locale?: string): string {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "—";
  return new Intl.DateTimeFormat(locale, {
    year: "numeric", month: "short", day: "2-digit",
    hour: "2-digit", minute: "2-digit", second: "2-digit",
    timeZone: utc ? "UTC" : undefined,
    timeZoneName: "short",
  }).format(date);
}

export function score(value: number | null | undefined): string {
  return value === null || value === undefined ? "—" : value.toFixed(3);
}

export function count(value: number | null | undefined): string {
  return value === null || value === undefined ? "—" : new Intl.NumberFormat().format(value);
}

export function shortId(value: string | null | undefined): string {
  return value ? value.slice(0, 8) : "—";
}

/** Detection levels from most to least severe; "unleveled" predates dynamic levels. */
export const levelOrder = ["critical", "high", "medium", "low", "none", "unleveled"] as const;

export function percent(part: number, whole: number): string {
  return whole > 0 ? `${((part / whole) * 100).toFixed(1)}%` : "—";
}

/** "3 h ago" style age of an instant, relative to `now` (milliseconds), optionally translated. */
type Translator = (key: string, vars?: Record<string, string | number>) => string;
const english: Translator = (key, vars) => key.replace(/\{(\w+)\}/g, (match, name: string) => (vars && name in vars ? String(vars[name]) : match));

export function ago(value: string | null | undefined, now = Date.now(), t: Translator = english): string {
  if (!value) return t("never");
  const at = Date.parse(value);
  if (Number.isNaN(at)) return "—";
  const seconds = Math.max(0, Math.round((now - at) / 1000));
  if (seconds < 60) return t("just now");
  if (seconds >= 86400) return t("{count} d ago", { count: Math.floor(seconds / 86400) });
  if (seconds >= 3600) return t("{count} h ago", { count: Math.floor(seconds / 3600) });
  return t("{count} min ago", { count: Math.floor(seconds / 60) });
}

/** The smallest dashboard range (hours) that still contains `latest`, if any. */
export function rangeCovering(latest: string | null | undefined, ranges: number[], now = Date.now()): number | null {
  if (!latest) return null;
  const hours = (now - Date.parse(latest)) / 3_600_000;
  return ranges.find(range => range >= hours) ?? null;
}

/**
 * Hourly buckets covering the last `rangeHours`, with hours the server did not return
 * set to zero. PostgreSQL only returns hours that have rows; drawing those alone would
 * interpolate across empty hours.
 */
export function fillHours<T extends { at: string; count: number }>(points: T[], rangeHours: number, now = Date.now()): (Partial<T> & { at: string; count: number })[] {
  const hour = 3_600_000;
  const byHour = new Map(points.map(point => [Math.floor(Date.parse(point.at) / hour), point]));
  const last = Math.floor(now / hour);
  return Array.from({ length: rangeHours + 1 }, (_, index) => {
    const slot = last - rangeHours + index;
    const empty: Partial<T> & { at: string; count: number } = { at: new Date(slot * hour).toISOString(), count: 0 } as Partial<T> & { at: string; count: number };
    return byHour.get(slot) ?? empty;
  });
}

/** A detector's recorded model version; registry references are objects with a `version`. */
export function modelVersion(value: unknown): string {
  if (value && typeof value === "object" && "version" in value) return String((value as { version: unknown }).version);
  return typeof value === "string" ? value : JSON.stringify(value);
}
