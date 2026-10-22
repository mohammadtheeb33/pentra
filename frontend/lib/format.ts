import type { Severity } from "@/types/operator";

export const severityOrder: Severity[] = ["critical", "high", "medium", "low", "info"];

export function severityClass(value: Severity | null | undefined): string {
  return `severity-${value ?? "unknown"}`;
}

export function dateTime(value: string | null | undefined, utc = false): string {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return "—";
  return new Intl.DateTimeFormat(undefined, {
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
