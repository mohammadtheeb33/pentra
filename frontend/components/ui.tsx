"use client";

import * as Dialog from "@radix-ui/react-dialog";
import { AlertCircle, Inbox, Loader2 } from "lucide-react";
import type { ReactNode } from "react";
import { useTheme } from "@/components/theme-provider";
import { count, dateTime, score, severityClass } from "@/lib/format";
import type { Severity } from "@/types/operator";

export function Panel({ title, action, children, className = "" }: { title?: string; action?: ReactNode; children: ReactNode; className?: string }) {
  return <section className={`panel ${className}`}>
    {(title || action) && <div className="panel-heading"><h2>{title}</h2>{action}</div>}
    {children}
  </section>;
}

export function MetricCard({ label, value, note, tone }: { label: string; value: string | number; note?: string; tone?: string }) {
  return <div className="metric-card"><div className="metric-head"><span>{label}</span><span className={`metric-dot ${tone ?? ""}`} /></div><strong>{typeof value === "number" ? count(value) : value}</strong>{note && <small>{note}</small>}</div>;
}

export function StatusBadge({ value }: { value: string | null | undefined }) {
  const normalized = value?.toLowerCase() ?? "unknown";
  return <span className={`badge status status-${normalized.replace(/[^a-z_]/g, "")}`}>{value ?? "Unknown"}</span>;
}

export function SeverityBadge({ value }: { value: Severity | null | undefined }) {
  return <span className={`badge ${severityClass(value)}`}>{value ?? "unknown"}</span>;
}

export function HealthIndicator({ value, label }: { value: string; label: string }) {
  return <span className="health-indicator"><i className={`health-dot health-${value}`} /><span>{label}</span><small>{value}</small></span>;
}

export function EmptyState({ title = "No records found", description }: { title?: string; description?: string }) {
  return <div className="state-box"><Inbox size={26} /><strong>{title}</strong><p>{description ?? "Adjust the filters or try a different time range."}</p></div>;
}

export function ErrorState({ message, retry }: { message?: string; retry?: () => void }) {
  return <div role="alert" className="state-box state-error"><AlertCircle size={26} /><strong>Unable to load data</strong><p>{message ?? "The request failed."}</p>{retry && <button className="button secondary" onClick={retry}>Retry</button>}</div>;
}

export function LoadingSkeleton({ rows = 5 }: { rows?: number }) {
  return <div aria-label="Loading" className="loading-block">{Array.from({ length: rows }, (_, index) => <div className="skeleton" key={index} />)}</div>;
}

export function LoadingPage() { return <div className="state-box"><Loader2 className="spin" size={26} /><strong>Loading console…</strong></div>; }

export function TimestampDisplay({ value }: { value: string | null | undefined }) {
  const { utc } = useTheme();
  return <time dateTime={value ?? undefined} title={value ?? undefined}>{dateTime(value, utc)}</time>;
}

export function ScoreDisplay({ value, label = "score" }: { value: number | null | undefined; label?: string }) {
  return <span title={`${label}: ${score(value)} (0 to 1 scale)`} className="score">{score(value)}</span>;
}

export function SearchInput({ value, onChange, placeholder = "Search" }: { value: string; onChange: (value: string) => void; placeholder?: string }) {
  return <label className="search-field"><span className="sr-only">Search</span><input type="search" value={value} onChange={event => onChange(event.target.value)} placeholder={placeholder} /></label>;
}

export function FilterBar({ children }: { children: ReactNode }) { return <div className="filter-bar">{children}</div>; }

export function Pagination({ page, hasMore, onChange }: { page: number; hasMore: boolean; onChange: (next: number) => void }) {
  return <nav aria-label="Pagination" className="pagination"><button className="button secondary" disabled={page <= 1} onClick={() => onChange(page - 1)}>Previous</button><span>Page {page}</span><button className="button secondary" disabled={!hasMore} onClick={() => onChange(page + 1)}>Next</button></nav>;
}

export type Column<T> = { key: string; label: string; render: (row: T) => ReactNode };

export function DataTable<T>({ columns, rows, rowKey }: { columns: Column<T>[]; rows: T[]; rowKey: (row: T) => string }) {
  return <div className="table-scroll"><table><thead><tr>{columns.map(column => <th scope="col" key={column.key}>{column.label}</th>)}</tr></thead><tbody>{rows.map(row => <tr key={rowKey(row)}>{columns.map(column => <td key={column.key}>{column.render(row)}</td>)}</tr>)}</tbody></table></div>;
}

export function ConfirmDialog({ title, description, confirmLabel, onConfirm, disabled, children }: { title: string; description: ReactNode; confirmLabel: string; onConfirm: () => void; disabled?: boolean; children: ReactNode }) {
  return <Dialog.Root><Dialog.Trigger asChild>{children}</Dialog.Trigger><Dialog.Portal><Dialog.Overlay className="dialog-overlay" /><Dialog.Content className="dialog-content"><Dialog.Title>{title}</Dialog.Title><Dialog.Description asChild><div className="dialog-description">{description}</div></Dialog.Description><div className="dialog-actions"><Dialog.Close className="button secondary">Cancel</Dialog.Close><Dialog.Close className="button danger" disabled={disabled} onClick={onConfirm}>{confirmLabel}</Dialog.Close></div></Dialog.Content></Dialog.Portal></Dialog.Root>;
}
