"use client";

import { useQuery } from "@tanstack/react-query";
import dynamic from "next/dynamic";
import Link from "next/link";
import { useParams } from "next/navigation";
import { useMemo } from "react";
import { DataTable, EmptyState, ErrorState, LoadingSkeleton, Panel, ScoreDisplay, SeverityBadge, StatusBadge, TimestampDisplay, type Column } from "@/components/ui";
import { api } from "@/lib/api";
import { modelVersion, shortId } from "@/lib/format";
import { type Translate, useI18n } from "@/lib/i18n";
import type { GraphData, ResponseAction, SecurityEvent, ThreatDetail } from "@/types/operator";

const ThreatGraph = dynamic(() => import("@/features/threat-graph").then(module => module.ThreatGraph), { ssr: false });

function eventColumns(t: Translate): Column<SecurityEvent>[] {
  return [
    { key: "time", label: t("Time"), render: row => <TimestampDisplay value={row.timestamp} /> },
    { key: "type", label: t("Event"), render: row => row.event_type },
    { key: "source", label: t("Source"), render: row => row.source_name },
    { key: "host", label: t("Host"), render: row => row.host_id ?? "—" },
    { key: "id", label: t("Event ID"), render: row => <span className="mono">{shortId(row.id)}</span> },
  ];
}

function responseColumns(t: Translate): Column<ResponseAction>[] {
  return [
    { key: "id", label: t("Response"), render: row => <Link href="/responses" className="mono">{shortId(row.id)}</Link> },
    { key: "action", label: t("Action"), render: row => row.action_type },
    { key: "status", label: t("Status"), render: row => <StatusBadge value={row.status} /> },
    { key: "mode", label: t("Mode"), render: row => row.dry_run ? t("Dry run") : row.lab_mode ? t("Lab live") : t("No lab") },
    { key: "verification", label: t("Verification"), render: row => row.verification_result ? t("Recorded") : "—" },
    { key: "rollback", label: t("Rollback"), render: row => row.rollback_result ? t("Recorded") : row.rollback_requested_at ? t("Requested") : "—" },
  ];
}

type TimelineEntry = { id: string; at: string; title: string; detail: string };

function timeline(threat: ThreatDetail, t: Translate): TimelineEntry[] {
  const entries: TimelineEntry[] = [
    { id: "threat-open", at: threat.first_seen, title: t("Threat first observed"), detail: threat.threat_type },
    ...threat.events.map(item => ({ id: `event-${item.id}`, at: item.timestamp, title: t("Security event"), detail: item.event_type })),
    ...threat.anomalies.map(item => ({ id: `anomaly-${item.id}`, at: item.created_at, title: t("Final anomaly"), detail: t("Fused score {score}", { score: item.final_score.toFixed(3) }) + (item.detection_level ? ` · ${t("level")} ${t(item.detection_level)}` : "") })),
    ...threat.decisions.map(item => ({ id: `decision-${item.id}`, at: item.created_at, title: t("Policy recommendation"), detail: `${item.decision} · ${item.policy_type} ${item.role}` })),
    ...threat.responses.flatMap(item => [
      { id: `response-${item.id}`, at: item.created_at, title: t("Response created"), detail: `${item.action_type} · ${item.status}` },
      ...(item.approved_at ? [{ id: `approved-${item.id}`, at: item.approved_at, title: t("Response approved"), detail: item.approved_by ?? "" }] : []),
      ...(item.started_at ? [{ id: `started-${item.id}`, at: item.started_at, title: t("Execution started"), detail: item.dry_run ? t("Dry run") : t("Lab live") }] : []),
      ...(item.completed_at ? [{ id: `completed-${item.id}`, at: item.completed_at, title: t("Response completed"), detail: item.status }] : []),
    ]),
  ];
  return entries.sort((a, b) => Date.parse(a.at) - Date.parse(b.at));
}

export default function ThreatDetailPage() {
  const { t } = useI18n();
  const { id } = useParams<{ id: string }>();
  const detail = useQuery({ queryKey: ["threat", id], queryFn: () => api<ThreatDetail>(`/threats/${id}`) });
  const graph = useQuery({ queryKey: ["threat-graph", id], queryFn: () => api<GraphData>(`/threats/${id}/graph`) });
  const history = useMemo(() => detail.data ? timeline(detail.data, t) : [], [detail.data, t]);
  if (detail.isPending) return <LoadingSkeleton rows={8} />;
  if (detail.isError) return <ErrorState message={detail.error.message} retry={() => detail.refetch()} />;
  const threat = detail.data;
  return <div className="section-stack">
    <div className="filter-bar"><Link href="/threats" className="button secondary">← {t("All threats")}</Link><span className="mono subtle-note">{threat.id}</span></div>
    <Panel title={t("Threat summary")}><div className="detail-grid">
      <div className="detail-item"><small>{t("Status")}</small><strong><StatusBadge value={threat.status} /></strong></div>
      <div className="detail-item"><small>{t("Severity")}</small><strong><SeverityBadge value={threat.severity} /></strong></div>
      <div className="detail-item"><small>{t("Affected host")}</small><strong className="mono">{threat.host_id}</strong></div>
      <div className="detail-item"><small>{t("Threat type")}</small><strong>{threat.threat_type}</strong></div>
      <div className="detail-item"><small>{t("Threat anomaly score")}</small><strong><ScoreDisplay value={threat.anomaly_score} /></strong></div>
      <div className="detail-item"><small>{t("Assessment confidence")}</small><strong><ScoreDisplay value={threat.confidence} label={t("Threat confidence")} /></strong></div>
      <div className="detail-item"><small>{t("First seen")}</small><strong><TimestampDisplay value={threat.first_seen} /></strong></div>
      <div className="detail-item"><small>{t("Last seen")}</small><strong><TimestampDisplay value={threat.last_seen} /></strong></div>
      <div className="detail-item"><small>{t("Events linked")}</small><strong>{threat.event_count}</strong></div>
      <div className="detail-item"><small>{t("Known threat flag")}</small><strong>{threat.known_threat ? t("Known") : t("Unknown")}</strong></div>
      <div className="detail-item"><small>{t("Cluster")}</small><strong className="mono">{threat.cluster_id ?? "—"}</strong></div>
    </div></Panel>
    <div className="section-grid"><Panel title={t("Detector evidence")}><div className="list-rows">{threat.anomalies.length ? threat.anomalies.map(item => <div className="list-row" key={item.id}><div><strong>{t("Final fused anomaly")} <span className="mono">{shortId(item.id)}</span></strong><small>{t("Feature vector")} {shortId(item.feature_vector_id)} · {t("Fusion")} {item.fusion_version}</small><small>{t("IF")} <ScoreDisplay value={item.if_score} /> · {t("AE")} <ScoreDisplay value={item.ae_score} /> · {t("Statistical")} <ScoreDisplay value={item.stat_score} /></small><small>{t("Models:")} {Object.entries(item.model_versions).map(([key, value]) => `${key} ${modelVersion(value)}`).join(" · ") || "—"}</small>{item.degraded && <small>{t("Degraded · missing {detectors}", { detectors: item.missing_detectors.join(", ") })}</small>}{item.reason_codes.length > 0 && <small>{t("Reasons:")} {item.reason_codes.join(", ")}</small>}</div><div><strong><ScoreDisplay value={item.final_score} label={t("Final fused anomaly score")} /></strong><small>{t("FINAL SCORE")}</small><small>{t("Level")} {item.detection_level ? t(item.detection_level) : "—"}</small></div></div>) : <EmptyState title={t("No linked anomaly results")} />}</div></Panel>
      <Panel title={t("Phase 3 policy decisions")}><div className="notice info">{t("These are recommendations. They do not execute a response.")}</div><div className="list-rows">{threat.decisions.length ? threat.decisions.map(item => <div className="list-row" key={item.id}><div><strong>{item.decision}</strong><small>{item.policy_type.toUpperCase()} · {item.role} · {item.policy_version}</small>{item.reason_codes.length > 0 && <small>{t("Reasons:")} {item.reason_codes.join(", ")}</small>}</div><span><TimestampDisplay value={item.created_at} /></span></div>) : <EmptyState title={t("No linked policy decisions")} />}</div></Panel></div>
    <Panel title={t("Phase 4 responses")}>{threat.responses.length ? <DataTable columns={responseColumns(t)} rows={threat.responses} rowKey={row => row.id} /> : <EmptyState title={t("No response recorded")} description={t("A policy recommendation is not an executed response.")} />}</Panel>
    <Panel title={t("Phase 5 memory context")} action={<Link href="/memory" className="subtle-note">{t("Immune memory")} <span className="arrow">→</span></Link>}><div className="notice warn">{threat.known_threat ? t("This threat is recognized as known.") : t("This threat is not recognized as known.")} {t("Learned behavior aggregates are listed on the immune memory page; memory is advisory and does not authorize a current response.")}</div></Panel>
    {graph.isPending ? <LoadingSkeleton rows={4} /> : graph.isError ? <ErrorState message={graph.error.message} retry={() => graph.refetch()} /> : <ThreatGraph data={graph.data} />}
    <div className="section-grid"><Panel title={t("Chronological timeline")}><div className="timeline">{history.map(item => <div className="timeline-item" key={item.id}><span className="timeline-dot" /><div className="timeline-content"><div><strong>{item.title}</strong><small>{item.detail}</small></div><TimestampDisplay value={item.at} /></div></div>)}</div>{threat.lineage_truncated && <p className="subtle-note">{t("Timeline limited to the newest {limit} records of each type.", { limit: threat.lineage_limit })}</p>}</Panel><Panel title={t("Linked security events")}>{threat.events.length ? <DataTable columns={eventColumns(t)} rows={threat.events} rowKey={row => row.id} /> : <EmptyState title={t("No linked events")} />}</Panel></div>
  </div>;
}
