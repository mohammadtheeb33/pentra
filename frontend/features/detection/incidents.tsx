"use client";

import { ShieldAlert, ShieldCheck } from "lucide-react";
import { useState } from "react";
import { EmptyState, ErrorState, LevelBadge, LoadingSkeleton, Pagination, Panel, Segmented, TimestampDisplay } from "@/components/ui";
import { ReasonDialog } from "@/features/control/jobs";
import { useIncident, useIncidents, useVerdict } from "@/features/detection/hooks";
import { useAuth } from "@/components/auth-provider";
import { useI18n } from "@/lib/i18n";
import type { DetectionLevel } from "@/types/operator";

function level(value: string | null): DetectionLevel | null {
  return (value ?? null) as DetectionLevel | null;
}

function IncidentDetailPanel({ id, onClose }: { id: string; onClose: () => void }) {
  const { t } = useI18n();
  const { operator } = useAuth();
  const canLabel = operator?.permissions.includes("detections:label") ?? false;
  const detail = useIncident(id);
  const verdict = useVerdict();
  const [pending, setPending] = useState<"malicious" | "benign" | null>(null);
  if (detail.isPending) return <LoadingSkeleton rows={4} />;
  if (detail.isError) return <ErrorState message={detail.error.message} retry={() => detail.refetch()} />;
  const incident = detail.data;
  return <div className="incident-detail">
    <div className="kv-list">
      <div><span>{t("Entity")}</span><span className="mono">{incident.entity}</span></div>
      <div><span>{t("Level")}</span><LevelBadge value={level(incident.max_level)} /></div>
      <div><span>{t("First seen")}</span><TimestampDisplay value={incident.first_seen} /></div>
      <div><span>{t("Last seen")}</span><TimestampDisplay value={incident.last_seen} /></div>
      <div><span>{t("Activities")}</span><span className="chips">{incident.activities.map(activity => <span key={activity.id} className="chip">{t(activity.behavior_class)}</span>)}</span></div>
    </div>
    <table className="data-table compact">
      <thead><tr><th>{t("Observed")}</th><th>{t("Level")}</th><th>{t("Score")}</th><th>{t("Activity")}</th><th>{t("Source")}</th><th>{t("Label")}</th></tr></thead>
      <tbody>{incident.results.map(result => <tr key={`${result.anomaly_result_id}-${result.behavior_class}`}>
        <td><TimestampDisplay value={result.observed_at} /></td>
        <td><LevelBadge value={level(result.detection_level)} /></td>
        <td className="mono">{result.final_score.toFixed(3)}</td>
        <td>{t(result.behavior_class)}</td>
        <td className="mono">{result.source_ip ?? "—"}</td>
        <td>{result.label ? t(result.label) : "—"}</td>
      </tr>)}</tbody>
    </table>
    {incident.results_truncated && <p className="subtle-note">{t("Showing the first 500 results.")}</p>}
    {verdict.data && verdict.data.incident_id === id && <p className="notice info">{t("{labelled} events labelled, {already} already had a label.", { labelled: verdict.data.labelled, already: verdict.data.already_labelled })}</p>}
    <div className="card-actions">
      {canLabel && <>
        <button className="button danger" onClick={() => setPending("malicious")}><ShieldAlert size={14} /> {t("Confirm as an attack")}</button>
        <button className="button secondary" onClick={() => setPending("benign")}><ShieldCheck size={14} /> {t("Mark as benign")}</button>
      </>}
      <button className="link-button" onClick={onClose}>{t("Close")}</button>
    </div>
    <ReasonDialog
      open={pending !== null}
      title={pending === "malicious" ? t("Confirm as an attack") : t("Mark as benign")}
      confirmLabel={t("Record verdict")}
      pending={verdict.isPending}
      error={verdict.error?.message ?? null}
      onClose={() => { setPending(null); verdict.reset(); }}
      onConfirm={reason => pending && verdict.mutate({ id, verdict: pending, reason }, { onSuccess: () => setPending(null) })}
      description={<p>{t("The incident's events become confirmed labels for this network's known-threat model. Events already labelled keep their label.")}</p>}
    />
  </div>;
}

export function IncidentsPanel({ networkId }: { networkId: string }) {
  const { t } = useI18n();
  const [status, setStatus] = useState<"open" | "closed" | "">("");
  const [page, setPage] = useState(1);
  const [selected, setSelected] = useState<string | null>(null);
  const incidents = useIncidents(networkId, status, page);
  return <Panel title={t("Incidents")} action={<Segmented label={t("Incident status")} value={status} options={[{ value: "", label: t("All") }, { value: "open", label: t("open") }, { value: "closed", label: t("closed") }]} onChange={value => { setStatus(value); setPage(1); }} />}>
    {incidents.isPending ? <LoadingSkeleton rows={5} /> : incidents.isError ? <ErrorState message={incidents.error.message} retry={() => incidents.refetch()} /> : incidents.data.items.length === 0
      ? <EmptyState title={t("No incidents")} description={t("Incidents appear when the network's results reach the medium level under weighted-mean-v6.")} />
      : <>
        <table className="data-table">
          <thead><tr><th>{t("Entity")}</th><th>{t("Level")}</th><th>{t("Status")}</th><th>{t("First seen")}</th><th>{t("Last seen")}</th><th>{t("Activities")}</th></tr></thead>
          <tbody>{incidents.data.items.map(incident => <tr key={incident.id} className={`clickable ${selected === incident.id ? "selected" : ""}`} onClick={() => setSelected(incident.id)}>
            <td className="mono">{incident.entity}</td>
            <td><LevelBadge value={level(incident.max_level)} /></td>
            <td>{t(incident.status)}</td>
            <td><TimestampDisplay value={incident.first_seen} /></td>
            <td><TimestampDisplay value={incident.last_seen} /></td>
            <td><span className="chips">{incident.activities.map(activity => <span key={activity.id} className="chip">{t(activity.behavior_class)}</span>)}</span></td>
          </tr>)}</tbody>
        </table>
        <Pagination page={page} hasMore={incidents.data.has_more} onChange={setPage} />
      </>}
    {selected && <IncidentDetailPanel id={selected} onClose={() => setSelected(null)} />}
  </Panel>;
}
