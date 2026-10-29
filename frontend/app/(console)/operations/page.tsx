"use client";

import { ArrowRight, Play, RotateCw, ShieldCheck, Square } from "lucide-react";
import { Fragment, useState } from "react";
import { EmptyState, Panel, TimestampDisplay } from "@/components/ui";
import { useCanManage, useControlOverview, useCreateJob } from "@/features/control/hooks";
import { JobsPanel, ReasonDialog } from "@/features/control/jobs";
import { WorkerStrip } from "@/features/control/worker-strip";
import { ago } from "@/lib/format";
import { useI18n } from "@/lib/i18n";
import type { PipelineService, ServiceState } from "@/types/operator";

const FLOW: { service: string; label: string; role: string }[] = [
  { service: "sensors", label: "Sensors / agents", role: "Collect telemetry" },
  { service: "api", label: "Ingestion API", role: "Authenticate and accept" },
  { service: "kafka", label: "Kafka", role: "Transport" },
  { service: "normalizer", label: "Normalizer", role: "Canonical events, storage" },
  { service: "feature-generator", label: "Feature generator", role: "Behavioral features" },
  { service: "fusion", label: "Detectors + fusion", role: "IF, AE, statistics, levels" },
  { service: "immune-engine", label: "Immune engine", role: "Threats, memory, policy" },
  { service: "response-engine", label: "Response engine", role: "Gated, audited responses" },
];

const DESCRIPTIONS: Record<PipelineService, string> = {
  api: "Receives agent events (bearer tokens), validates and publishes them.",
  normalizer: "Normalizes events to the canonical schema and stores them in PostgreSQL.",
  "feature-generator": "Computes per-host behavioral feature vectors over rolling windows.",
  fusion: "Runs Isolation Forest, Autoencoder and statistical detectors and fuses their scores.",
  "immune-engine": "Opens threats, consults immune memory and records policy recommendations.",
  "response-engine": "Executes approved responses through the safety gates (dry-run by default).",
};

function tone(state: ServiceState | undefined): "good" | "warn" | "bad" | "idle" {
  if (!state) return "idle";
  if (state.state === "running") return state.health === "unhealthy" ? "bad" : state.health === "starting" ? "warn" : "good";
  if (state.state === "absent") return "idle";
  return state.state === "exited" ? "bad" : "warn";
}

export default function OperationsPage() {
  const { t } = useI18n();
  const canManage = useCanManage();
  const overview = useControlOverview();
  const createJob = useCreateJob();
  const [pending, setPending] = useState<{ service: PipelineService; action: "start" | "stop" | "restart" } | null>(null);
  const worker = overview.data?.workers.find(item => item.online) ?? overview.data?.workers[0];
  const report = worker?.report;
  const services = new Map((report?.services?.items ?? []).map(item => [item.service, item]));
  const sensorsRunning = (report?.sensors ?? []).filter(sensor => sensor.running).length;
  const configuration = report?.configuration ?? {};
  const dryRun = (configuration.DRY_RUN ?? "true").toLowerCase() !== "false";
  const lab = (configuration.RESPONSE_LAB_MODE ?? "false").toLowerCase() === "true";
  const actionLabel = { start: t("Start"), stop: t("Stop"), restart: t("Restart") };

  return <div className="section-stack">
    <WorkerStrip worker={worker} loading={overview.isPending} />
    <Panel title={t("Detection pipeline")} action={<span className="subtle-note">{report?.services?.available ? t("Live container states from the control worker") : t("Container states unavailable (Docker not reachable)")}</span>}>
      <div className="flow">{FLOW.map((stage, index) => {
        const state = stage.service === "sensors" ? undefined : services.get(stage.service);
        const stageTone = stage.service === "sensors" ? (sensorsRunning ? "good" : "idle") : tone(state);
        return <Fragment key={stage.service}>
          {index > 0 && <ArrowRight size={16} className="flow-arrow flip-rtl" />}
          <div className={`flow-stage tone-${stageTone}`}><i className="sensor-dot" /><strong>{t(stage.label)}</strong><small>{t(stage.role)}</small><small className="mono">{stage.service === "sensors" ? t("{count} running here", { count: sensorsRunning }) : state ? `${t(state.state)}${state.health ? ` · ${t(state.health)}` : ""}` : t("unknown")}</small></div>
        </Fragment>;
      })}</div>
    </Panel>

    <div className="grid-2">
      <Panel title={t("Pipeline services")}>
        {!report?.services?.available ? <EmptyState title={t("No service states")} description={t("The control worker reports container states when Docker is reachable on its host.")} /> : <div className="service-list">{(report.services.items.filter(item => item.controllable)).map(item => {
          const service = item.service as PipelineService;
          const running = item.state === "running";
          return <div className="service-row" key={service}>
            <div className="grow"><strong><i className={`sensor-dot tone-dot-${tone(item)}`} /> {service}</strong><small>{t(DESCRIPTIONS[service])}</small><small className="mono">{item.status || t(item.state)}</small></div>
            {canManage && <div className="graph-controls">
              {running ? <>
                <button className="button secondary" onClick={() => setPending({ service, action: "restart" })}><RotateCw size={14} /> {t("Restart")}</button>
                <button className="button secondary" onClick={() => setPending({ service, action: "stop" })}><Square size={14} /> {t("Stop")}</button>
              </> : <button className="button primary" onClick={() => setPending({ service, action: "start" })}><Play size={14} /> {t("Start")}</button>}
            </div>}
          </div>;
        })}</div>}
        {!canManage && <p className="subtle-note">{t("Only an admin can start, stop or restart services.")}</p>}
      </Panel>
      <div className="section-stack">
        <Panel title={t("Safety configuration")} action={<ShieldCheck size={18} className="muted" />}>
          <div className={`notice ${dryRun && !lab ? "info" : "warn"}`}>{dryRun && !lab ? t("Dry run is on and lab mode is off: responses are recorded and simulated, nothing outside ADIS changes.") : t("Dry run is off or lab mode is on: approved responses may act on the configured lab. Review the allowlist before starting the response engine.")}</div>
          <div className="kv-list">{Object.entries(configuration).map(([key, value]) => <div key={key}><span className="mono">{key}</span><strong className="mono">{value ?? t("default")}</strong></div>)}</div>
          <p className="subtle-note">{t("Changed in .env on the ADIS host; restart the service to apply. Only these switches are shown, never addresses or credentials.")}</p>
        </Panel>
        <Panel title={t("Control worker")}>
          {worker ? <div className="kv-list">
            <div><span>{t("Worker")}</span><strong className="mono">{worker.worker_id}</strong></div>
            <div><span>{t("Host")}</span><strong>{worker.hostname}</strong></div>
            <div><span>{t("Started")}</span><TimestampDisplay value={worker.started_at} /></div>
            <div><span>{t("Last heartbeat")}</span><strong>{ago(worker.heartbeat_at, undefined, t)}</strong></div>
            <div><span>{t("Runtime")}</span><span className="mono">Python {report?.runtime?.python} · {report?.runtime?.platform}</span></div>
            <div><span>{t("Jobs")}</span><span className="chips">{Object.entries(overview.data?.jobs ?? {}).map(([status, value]) => <span className="chip" key={status}>{t(status)} <strong>{value}</strong></span>)}</span></div>
          </div> : <EmptyState title={t("No control worker")} description={t("Start it on the ADIS host: python -m apps.control_worker")} />}
        </Panel>
        <Panel title={t("Network interfaces of the ADIS host")}>
          {report?.interfaces?.interfaces.length ? <div className="kv-list">{report.interfaces.interfaces.filter(item => item.addresses.length).map(item => <div key={item.name}><span>{item.name}</span><span className="mono">{item.addresses.join(", ")}</span></div>)}</div> : <EmptyState title={t("No interfaces reported")} />}
          {!report?.interfaces?.capture_available && <p className="notice warn">{t("Packet capture needs Npcap (Windows, with WinPcap compatibility) or libpcap (Linux) on this host.")}</p>}
        </Panel>
      </div>
    </div>

    <JobsPanel title={t("All control jobs")} />
    <ReasonDialog open={pending !== null} danger={pending?.action !== "start"} title={pending ? `${actionLabel[pending.action]} · ${pending.service}` : ""} confirmLabel={pending ? actionLabel[pending.action] : ""} pending={createJob.isPending} error={createJob.error?.message ?? null} onClose={() => { setPending(null); createJob.reset(); }} onConfirm={reason => pending && createJob.mutate({ kind: "service_action", params: { service: pending.service, action: pending.action }, reason }, { onSuccess: () => setPending(null) })} description={pending && <><p>{t(DESCRIPTIONS[pending.service])}</p>{pending.service === "response-engine" && pending.action !== "stop" && <p className="notice warn">{t("The worker refuses to start the response engine unless DRY_RUN=true and lab mode is off in .env.")}</p>}{pending.action === "stop" && <p>{t("While stopped, this stage does not process new data; Kafka keeps it until the service returns.")}</p>}</>} />
  </div>;
}
