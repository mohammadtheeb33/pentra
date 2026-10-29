"use client";

import * as Dialog from "@radix-ui/react-dialog";
import { AlertCircle, Inbox, Loader2, type LucideIcon } from "lucide-react";
import type { ReactNode } from "react";
import { useTheme } from "@/components/theme-provider";
import { useI18n } from "@/lib/i18n";
import { count, dateTime, score, severityClass } from "@/lib/format";
import type { DetectionLevel, Severity } from "@/types/operator";

export function Panel({ title, action, children, className = "" }: { title?: string; action?: ReactNode; children: ReactNode; className?: string }) {
  return <section className={`panel ${className}`}>
    {(title || action) && <div className="panel-heading"><h2>{title}</h2>{action}</div>}
    {children}
  </section>;
}

export function MetricCard({ label, value, note, tone, icon: Icon }: { label: string; value: string | number; note?: string; tone?: string; icon?: LucideIcon }) {
  return <div className={`metric-card tone-${tone ?? "accent"}`}><div className="metric-head"><span>{label}</span>{Icon ? <span className="metric-icon"><Icon size={16} /></span> : <span className={`metric-dot ${tone ?? ""}`} />}</div><strong>{typeof value === "number" ? count(value) : value}</strong>{note && <small>{note}</small>}</div>;
}

export function LevelBadge({ value }: { value: DetectionLevel | null | undefined }) {
  const { t } = useI18n();
  return <span className={`badge level-${value ?? "unleveled"}`} title={t("Detection level under dynamic thresholds")}>{t(value ?? "unleveled")}</span>;
}

/** A 0 to 1 score as a number plus a proportional bar; the number carries the value. */
export function ScoreBar({ value, label = "score", level }: { value: number | null | undefined; label?: string; level?: DetectionLevel | null }) {
  const width = value === null || value === undefined ? 0 : Math.max(0, Math.min(1, value)) * 100;
  return <span className="score-bar" title={`${label}: ${score(value)} (0–1)`}><span className="score">{score(value)}</span><span className="score-track" aria-hidden="true"><span className={`score-fill level-fill-${level ?? "none"}`} style={{ width: `${width}%` }} /></span></span>;
}

export function Segmented<T extends string | number>({ label, value, options, onChange }: { label: string; value: T; options: { value: T; label: string }[]; onChange: (value: T) => void }) {
  return <div className="segmented" role="radiogroup" aria-label={label}>{options.map(option => <button key={String(option.value)} type="button" role="radio" aria-checked={option.value === value} className={option.value === value ? "active" : ""} onClick={() => onChange(option.value)}>{option.label}</button>)}</div>;
}

/** Labelled horizontal bars for a small ordered distribution; every row shows its count. */
export function DistributionBars({ rows, max, format = count }: { rows: { key: string; label: ReactNode; value: number; color: string; title?: string }[]; max?: number; format?: (value: number) => string }) {
  const top = max ?? Math.max(1, ...rows.map(row => row.value));
  const sum = rows.reduce((acc, row) => acc + row.value, 0);
  return <div className="dist-rows">{rows.map(row => <div className="dist-row" key={row.key} title={row.title ?? `${format(row.value)} (${sum ? ((row.value / sum) * 100).toFixed(1) : "0.0"}% of total)`}><span className="dist-label">{row.label}</span><span className="dist-track"><span className="dist-fill" style={{ width: `${Math.min(1, row.value / top) * 100}%`, background: row.color }} /></span><strong className="dist-value">{format(row.value)}</strong></div>)}</div>;
}

export function StatusBadge({ value }: { value: string | null | undefined }) {
  const { t } = useI18n();
  const normalized = value?.toLowerCase() ?? "unknown";
  return <span className={`badge status status-${normalized.replace(/[^a-z_]/g, "")}`}>{value ? t(value) : t("Unknown")}</span>;
}

export function SeverityBadge({ value }: { value: Severity | null | undefined }) {
  const { t } = useI18n();
  return <span className={`badge ${severityClass(value)}`}>{t(value ?? "unknown")}</span>;
}

export function HealthIndicator({ value, label }: { value: string; label: string }) {
  const { t } = useI18n();
  return <span className="health-indicator"><i className={`health-dot health-${value}`} /><span>{label}</span><small>{t(value)}</small></span>;
}

export function EmptyState({ title, description }: { title?: string; description?: string }) {
  const { t } = useI18n();
  return <div className="state-box"><Inbox size={26} /><strong>{title ?? t("No records found")}</strong><p>{description ?? t("Adjust the filters or try a different time range.")}</p></div>;
}

export function ErrorState({ message, retry }: { message?: string; retry?: () => void }) {
  const { t } = useI18n();
  return <div role="alert" className="state-box state-error"><AlertCircle size={26} /><strong>{t("Unable to load data")}</strong><p>{message ? t(message) : t("The request failed.")}</p>{retry && <button className="button secondary" onClick={retry}>{t("Retry")}</button>}</div>;
}

export function LoadingSkeleton({ rows = 5 }: { rows?: number }) {
  const { t } = useI18n();
  return <div aria-label={t("Loading")} className="loading-block">{Array.from({ length: rows }, (_, index) => <div className="skeleton" key={index} />)}</div>;
}

export function LoadingPage() {
  const { t } = useI18n();
  return <div className="state-box"><Loader2 className="spin" size={26} /><strong>{t("Loading console…")}</strong></div>;
}

export function TimestampDisplay({ value }: { value: string | null | undefined }) {
  const { utc } = useTheme();
  const { locale } = useI18n();
  return <time dateTime={value ?? undefined} title={value ?? undefined}>{dateTime(value, utc, locale === "ar" ? "ar-u-nu-latn" : undefined)}</time>;
}

export function ScoreDisplay({ value, label = "score" }: { value: number | null | undefined; label?: string }) {
  return <span title={`${label}: ${score(value)} (0 to 1 scale)`} className="score">{score(value)}</span>;
}

export function SearchInput({ value, onChange, placeholder }: { value: string; onChange: (value: string) => void; placeholder?: string }) {
  const { t } = useI18n();
  return <label className="search-field"><span className="sr-only">{t("Search")}</span><input type="search" value={value} onChange={event => onChange(event.target.value)} placeholder={placeholder ?? t("Search")} /></label>;
}

export function FilterBar({ children }: { children: ReactNode }) { return <div className="filter-bar">{children}</div>; }

export function Pagination({ page, hasMore, onChange }: { page: number; hasMore: boolean; onChange: (next: number) => void }) {
  const { t } = useI18n();
  return <nav aria-label={t("Pagination")} className="pagination"><button className="button secondary" disabled={page <= 1} onClick={() => onChange(page - 1)}>{t("Previous")}</button><span>{t("Page {page}", { page })}</span><button className="button secondary" disabled={!hasMore} onClick={() => onChange(page + 1)}>{t("Next")}</button></nav>;
}

export type Column<T> = { key: string; label: string; render: (row: T) => ReactNode };

export function DataTable<T>({ columns, rows, rowKey }: { columns: Column<T>[]; rows: T[]; rowKey: (row: T) => string }) {
  return <div className="table-scroll"><table><thead><tr>{columns.map(column => <th scope="col" key={column.key}>{column.label}</th>)}</tr></thead><tbody>{rows.map(row => <tr key={rowKey(row)}>{columns.map(column => <td key={column.key}>{column.render(row)}</td>)}</tr>)}</tbody></table></div>;
}

export function ConfirmDialog({ title, description, confirmLabel, onConfirm, disabled, children }: { title: string; description: ReactNode; confirmLabel: string; onConfirm: () => void; disabled?: boolean; children: ReactNode }) {
  const { t } = useI18n();
  return <Dialog.Root><Dialog.Trigger asChild>{children}</Dialog.Trigger><Dialog.Portal><Dialog.Overlay className="dialog-overlay" /><Dialog.Content className="dialog-content"><Dialog.Title>{title}</Dialog.Title><Dialog.Description asChild><div className="dialog-description">{description}</div></Dialog.Description><div className="dialog-actions"><Dialog.Close className="button secondary">{t("Cancel")}</Dialog.Close><Dialog.Close className="button danger" disabled={disabled} onClick={onConfirm}>{confirmLabel}</Dialog.Close></div></Dialog.Content></Dialog.Portal></Dialog.Root>;
}
