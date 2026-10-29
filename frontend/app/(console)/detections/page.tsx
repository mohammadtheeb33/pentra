"use client";

import { X } from "lucide-react";
import { useSearchParams } from "next/navigation";
import { Suspense, useState } from "react";
import { DataTable, EmptyState, ErrorState, FilterBar, LevelBadge, LoadingSkeleton, Pagination, Panel, ScoreBar, ScoreDisplay, Segmented, TimestampDisplay, type Column } from "@/components/ui";
import { usePage } from "@/hooks/use-page";
import { modelVersion, shortId } from "@/lib/format";
import { type Translate, useI18n } from "@/lib/i18n";
import type { AnomalyResult } from "@/types/operator";

const levelOptions = [
  { value: "", label: "All levels" },
  { value: "critical", label: "Critical" },
  { value: "high", label: "High" },
  { value: "medium", label: "Medium" },
  { value: "low", label: "Low" },
  { value: "none", label: "None" },
  { value: "unleveled", label: "Unleveled" },
];

function columns(t: Translate, select: (row: AnomalyResult) => void): Column<AnomalyResult>[] {
  return [
    { key: "id", label: t("Detection"), render: row => <button className="link-button mono" onClick={() => select(row)} aria-label={t("Inspect detection {id}", { id: shortId(row.id) })}>{shortId(row.id)}</button> },
    { key: "time", label: t("Detected"), render: row => <span className="nowrap"><TimestampDisplay value={row.created_at} /></span> },
    { key: "host", label: t("Host"), render: row => <span className="mono">{row.host_id}</span> },
    { key: "level", label: t("Level"), render: row => <LevelBadge value={row.detection_level} /> },
    { key: "final", label: t("Final score"), render: row => <ScoreBar value={row.final_score} level={row.detection_level} label={t("Final fused score")} /> },
    { key: "if", label: t("IF"), render: row => <ScoreDisplay value={row.if_score} label={t("Isolation Forest score")} /> },
    { key: "ae", label: t("AE"), render: row => <ScoreDisplay value={row.ae_score} label={t("Autoencoder score")} /> },
    { key: "stat", label: t("Stat"), render: row => <ScoreDisplay value={row.stat_score} label={t("Statistical detector score")} /> },
    { key: "health", label: t("Ensemble"), render: row => row.degraded ? <span className="badge severity-medium" title={t("Missing: {detectors}", { detectors: row.missing_detectors.join(", ") })}>{t("Degraded")}</span> : <span className="badge severity-low">{t("Complete")}</span> },
    { key: "reasons", label: t("Reasons"), render: row => <span className="reason-list" title={row.reason_codes.join(", ")}>{row.reason_codes.join(", ") || "—"}</span> },
  ];
}

function DetectionDetail({ item, close }: { item: AnomalyResult; close: () => void }) {
  const { t } = useI18n();
  return <Panel title={t("Detection {id}", { id: shortId(item.id) })} action={<button className="icon-button" aria-label={t("Close detection detail")} onClick={close}><X size={17} /></button>}>
    <div className="detail-grid">
      <div className="detail-item"><small>{t("Level")}</small><strong><LevelBadge value={item.detection_level} /></strong></div>
      <div className="detail-item"><small>{t("Final fused score")}</small><strong><ScoreBar value={item.final_score} level={item.detection_level} /></strong></div>
      <div className="detail-item"><small>{t("Host")}</small><strong className="mono">{item.host_id}</strong></div>
      <div className="detail-item"><small>{t("Detected")}</small><strong><TimestampDisplay value={item.created_at} /></strong></div>
      <div className="detail-item"><small>{t("Isolation Forest")}</small><strong><ScoreBar value={item.if_score} /></strong></div>
      <div className="detail-item"><small>{t("Autoencoder")}</small><strong><ScoreBar value={item.ae_score} /></strong></div>
      <div className="detail-item"><small>{t("Statistical")}</small><strong><ScoreBar value={item.stat_score} /></strong></div>
      <div className="detail-item"><small>{t("Fusion version")}</small><strong className="mono">{item.fusion_version}</strong></div>
      <div className="detail-item"><small>{t("Feature schema")}</small><strong>{item.feature_schema_version}</strong></div>
      <div className="detail-item"><small>{t("Event")}</small><strong className="mono">{item.event_id}</strong></div>
      <div className="detail-item"><small>{t("Feature vector")}</small><strong className="mono">{item.feature_vector_id}</strong></div>
      <div className="detail-item"><small>{t("Missing detectors")}</small><strong>{item.missing_detectors.join(", ") || "None"}</strong></div>
    </div>
    <div className="section-stack" style={{ marginTop: 18 }}>
      <div><p className="eyebrow">{t("REASON CODES")}</p><div className="chips">{item.reason_codes.length ? item.reason_codes.map(code => <span className="chip" key={code}>{code}</span>) : <span className="chip">{t("None recorded")}</span>}</div></div>
      <div><p className="eyebrow">{t("MODEL VERSIONS")}</p><div className="chips">{Object.entries(item.model_versions).length ? Object.entries(item.model_versions).map(([key, value]) => <span className="chip" key={key} title={JSON.stringify(value)}>{key} <strong>{modelVersion(value)}</strong></span>) : <span className="chip">{t("None recorded")}</span>}</div></div>
    </div>
  </Panel>;
}

function Detections() {
  const { t } = useI18n();
  const levels = levelOptions.map(option => ({ ...option, label: t(option.label) }));
  const params = useSearchParams();
  const [level, setLevel] = useState("");
  const [host, setHost] = useState(params.get("host") ?? "");
  const [degraded, setDegraded] = useState("");
  const [selected, setSelected] = useState<AnomalyResult | null>(null);
  const data = usePage<AnomalyResult>("anomalies", { level, host: host.trim(), degraded });
  const update = (apply: () => void) => { apply(); data.resetPage(); };

  return <div className="section-stack">
    <div className="notice info">{t("Each row is one final result of the detector ensemble (Isolation Forest, Autoencoder, Statistical) for a stored feature vector. A detection is evidence, not a response: responses follow only from policy decisions and Phase 4 gates.")}</div>
    {selected && <DetectionDetail item={selected} close={() => setSelected(null)} />}
    <Panel title={t("Fused detection results")} action={<span className="subtle-note">{t("Newest first · server-paginated")}</span>}>
      <FilterBar>
        <Segmented label={t("Detection level filter")} value={level} options={levels} onChange={value => update(() => setLevel(value))} />
        <input aria-label={t("Host filter")} placeholder={t("Exact host ID")} value={host} onChange={event => update(() => setHost(event.target.value))} />
        <select aria-label={t("Ensemble health filter")} value={degraded} onChange={event => update(() => setDegraded(event.target.value))}><option value="">{t("Any ensemble state")}</option><option value="false">{t("Complete ensemble")}</option><option value="true">{t("Degraded only")}</option></select>
      </FilterBar>
      {data.isPending ? <LoadingSkeleton /> : data.isError ? <ErrorState message={data.error.message} retry={() => data.refetch()} /> : data.data.items.length ? <><DataTable columns={columns(t, setSelected)} rows={data.data.items} rowKey={row => row.id} /><Pagination page={data.page} hasMore={data.data.has_more} onChange={data.updatePage} /></> : <EmptyState title={t("No records found")} description={t("No stored detection matches these filters.")} />}
    </Panel>
  </div>;
}

export default function DetectionsPage() {
  return <Suspense fallback={<LoadingSkeleton />}><Detections /></Suspense>;
}
