"use client";

import { useQuery } from "@tanstack/react-query";
import dynamic from "next/dynamic";
import Link from "next/link";
import { useParams } from "next/navigation";
import { useMemo } from "react";
import { DataTable, EmptyState, ErrorState, LoadingSkeleton, Panel, ScoreDisplay, SeverityBadge, StatusBadge, TimestampDisplay, type Column } from "@/components/ui";
import { api } from "@/lib/api";
import { shortId } from "@/lib/format";
import type { GraphData, ResponseAction, SecurityEvent, ThreatDetail } from "@/types/operator";

const ThreatGraph = dynamic(() => import("@/features/threat-graph").then(module => module.ThreatGraph), { ssr: false });

const eventColumns: Column<SecurityEvent>[] = [
  { key: "time", label: "Time", render: row => <TimestampDisplay value={row.timestamp} /> },
  { key: "type", label: "Event", render: row => row.event_type },
  { key: "source", label: "Source", render: row => row.source_name },
  { key: "host", label: "Host", render: row => row.host_id ?? "—" },
  { key: "id", label: "Event ID", render: row => <span className="mono">{shortId(row.id)}</span> },
];

const responseColumns: Column<ResponseAction>[] = [
  { key: "id", label: "Response", render: row => <Link href="/responses" className="mono">{shortId(row.id)}</Link> },
  { key: "action", label: "Action", render: row => row.action_type },
  { key: "status", label: "Status", render: row => <StatusBadge value={row.status} /> },
  { key: "mode", label: "Mode", render: row => row.dry_run ? "Dry run" : row.lab_mode ? "Lab live" : "No lab" },
  { key: "verification", label: "Verification", render: row => row.verification_result ? "Recorded" : "—" },
  { key: "rollback", label: "Rollback", render: row => row.rollback_result ? "Recorded" : row.rollback_requested_at ? "Requested" : "—" },
];

type TimelineEntry = { id: string; at: string; title: string; detail: string };

function timeline(threat: ThreatDetail): TimelineEntry[] {
  const entries: TimelineEntry[] = [
    { id: "threat-open", at: threat.first_seen, title: "Threat first observed", detail: threat.threat_type },
    ...threat.events.map(item => ({ id: `event-${item.id}`, at: item.timestamp, title: "Security event", detail: item.event_type })),
    ...threat.anomalies.map(item => ({ id: `anomaly-${item.id}`, at: item.created_at, title: "Final anomaly", detail: `Fused score ${item.final_score.toFixed(3)}${item.detection_level ? ` · level ${item.detection_level}` : ""}` })),
    ...threat.decisions.map(item => ({ id: `decision-${item.id}`, at: item.created_at, title: "Policy recommendation", detail: `${item.decision} · ${item.policy_type} ${item.role}` })),
    ...threat.responses.flatMap(item => [
      { id: `response-${item.id}`, at: item.created_at, title: "Response created", detail: `${item.action_type} · ${item.status}` },
      ...(item.approved_at ? [{ id: `approved-${item.id}`, at: item.approved_at, title: "Response approved", detail: item.approved_by ?? "" }] : []),
      ...(item.started_at ? [{ id: `started-${item.id}`, at: item.started_at, title: "Execution started", detail: item.dry_run ? "Dry run" : "Lab live" }] : []),
      ...(item.completed_at ? [{ id: `completed-${item.id}`, at: item.completed_at, title: "Response completed", detail: item.status }] : []),
    ]),
  ];
  return entries.sort((a, b) => Date.parse(a.at) - Date.parse(b.at));
}

export default function ThreatDetailPage() {
  const { id } = useParams<{ id: string }>();
  const detail = useQuery({ queryKey: ["threat", id], queryFn: () => api<ThreatDetail>(`/threats/${id}`) });
  const graph = useQuery({ queryKey: ["threat-graph", id], queryFn: () => api<GraphData>(`/threats/${id}/graph`) });
  const history = useMemo(() => detail.data ? timeline(detail.data) : [], [detail.data]);
  if (detail.isPending) return <LoadingSkeleton rows={8} />;
  if (detail.isError) return <ErrorState message={detail.error.message} retry={() => detail.refetch()} />;
  const threat = detail.data;
  return <div className="section-stack">
    <div className="filter-bar"><Link href="/threats" className="button secondary">← All threats</Link><span className="mono subtle-note">{threat.id}</span></div>
    <Panel title="Threat summary"><div className="detail-grid">
      <div className="detail-item"><small>Status</small><strong><StatusBadge value={threat.status} /></strong></div>
      <div className="detail-item"><small>Severity</small><strong><SeverityBadge value={threat.severity} /></strong></div>
      <div className="detail-item"><small>Affected host</small><strong className="mono">{threat.host_id}</strong></div>
      <div className="detail-item"><small>Threat type</small><strong>{threat.threat_type}</strong></div>
      <div className="detail-item"><small>Threat anomaly score</small><strong><ScoreDisplay value={threat.anomaly_score} /></strong></div>
      <div className="detail-item"><small>Assessment confidence</small><strong><ScoreDisplay value={threat.confidence} label="Threat confidence" /></strong></div>
      <div className="detail-item"><small>First seen</small><strong><TimestampDisplay value={threat.first_seen} /></strong></div>
      <div className="detail-item"><small>Last seen</small><strong><TimestampDisplay value={threat.last_seen} /></strong></div>
      <div className="detail-item"><small>Events linked</small><strong>{threat.event_count}</strong></div>
      <div className="detail-item"><small>Known threat flag</small><strong>{threat.known_threat ? "Known" : "Unknown"}</strong></div>
      <div className="detail-item"><small>Cluster</small><strong className="mono">{threat.cluster_id ?? "—"}</strong></div>
    </div></Panel>
    <div className="section-grid"><Panel title="Detector evidence"><div className="list-rows">{threat.anomalies.length ? threat.anomalies.map(item => <div className="list-row" key={item.id}><div><strong>Final fused anomaly <span className="mono">{shortId(item.id)}</span></strong><small>Feature vector {shortId(item.feature_vector_id)} · Fusion {item.fusion_version}</small><small>IF <ScoreDisplay value={item.if_score} /> · AE <ScoreDisplay value={item.ae_score} /> · Statistical <ScoreDisplay value={item.stat_score} /></small><small>Models: {Object.entries(item.model_versions).map(([key, value]) => `${key}: ${String(value)}`).join(" · ") || "—"}</small>{item.degraded && <small>Degraded · missing {item.missing_detectors.join(", ")}</small>}{item.reason_codes.length > 0 && <small>Reasons: {item.reason_codes.join(", ")}</small>}</div><div><strong><ScoreDisplay value={item.final_score} label="Final fused anomaly score" /></strong><small>FINAL SCORE</small><small>Level {item.detection_level ?? "—"}</small></div></div>) : <EmptyState title="No linked anomaly results" />}</div></Panel>
      <Panel title="Phase 3 policy decisions"><div className="notice info">These are recommendations. They do not execute a response.</div><div className="list-rows">{threat.decisions.length ? threat.decisions.map(item => <div className="list-row" key={item.id}><div><strong>{item.decision}</strong><small>{item.policy_type.toUpperCase()} · {item.role} · {item.policy_version}</small>{item.reason_codes.length > 0 && <small>Reasons: {item.reason_codes.join(", ")}</small>}</div><span><TimestampDisplay value={item.created_at} /></span></div>) : <EmptyState title="No linked policy decisions" />}</div></Panel></div>
    <Panel title="Phase 4 responses">{threat.responses.length ? <DataTable columns={responseColumns} rows={threat.responses} rowKey={row => row.id} /> : <EmptyState title="No response recorded" description="A policy recommendation is not an executed response." />}</Panel>
    <Panel title="Phase 5 memory context"><div className="notice warn">Aggregate immune memory and encounter history are not implemented in this checkout. The persisted known-threat flag is {threat.known_threat ? "true" : "false"}; it does not authorize a current response.</div></Panel>
    {graph.isPending ? <LoadingSkeleton rows={4} /> : graph.isError ? <ErrorState message={graph.error.message} retry={() => graph.refetch()} /> : <ThreatGraph data={graph.data} />}
    <div className="section-grid"><Panel title="Chronological timeline"><div className="timeline">{history.map(item => <div className="timeline-item" key={item.id}><span className="timeline-dot" /><div className="timeline-content"><div><strong>{item.title}</strong><small>{item.detail}</small></div><TimestampDisplay value={item.at} /></div></div>)}</div>{threat.lineage_truncated && <p className="subtle-note">Timeline limited to the newest {threat.lineage_limit} records of each type.</p>}</Panel><Panel title="Linked security events">{threat.events.length ? <DataTable columns={eventColumns} rows={threat.events} rowKey={row => row.id} /> : <EmptyState title="No linked events" />}</Panel></div>
  </div>;
}
