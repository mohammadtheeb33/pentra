"use client";

import { CheckCircle2, Circle, Play } from "lucide-react";
import { useMemo, useState } from "react";
import { EmptyState, ErrorState, LoadingSkeleton, Panel, TimestampDisplay } from "@/components/ui";
import { JOB_LABELS, suggestedVersion, useCanManage, useCreateJob, useJobs } from "@/features/control/hooks";
import { ReasonDialog } from "@/features/control/jobs";
import { useDetectionState } from "@/features/detection/hooks";
import { STEP_LABELS, availableActions, coverageLevel, coverageMax, nextStep } from "@/features/detection/model";
import { useI18n } from "@/lib/i18n";
import { useViewMode } from "@/lib/view-mode";
import type { DetectionState, JobKind, LifecycleStep } from "@/types/operator";

const WEEKDAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
const LEVELS = ["medium", "high", "critical"] as const;

function stepDetail(step: LifecycleStep, t: (key: string, vars?: Record<string, string | number>) => string): string {
  const detail = step.detail as Record<string, number>;
  if (step.key === "data_collected") return t("{days} of {needed} days", { days: detail.days ?? 0, needed: detail.needed ?? 0 });
  if (step.key === "week_covered") return t("{covered} of {needed} weekday-hours", { covered: detail.covered ?? 0, needed: detail.needed ?? 168 });
  return "";
}

function Coverage({ state }: { state: DetectionState }) {
  const { t } = useI18n();
  const max = coverageMax(state);
  return <div className="coverage-grid" role="table" aria-label={t("Data per weekday and hour (UTC)")}>
    {state.data.coverage.map((row, day) => <div key={WEEKDAYS[day]} className="coverage-row" role="row">
      <span className="coverage-day" role="rowheader">{t(WEEKDAYS[day])}</span>
      {row.map((value, hour) => <span key={hour} role="cell" className={`coverage-cell level-${coverageLevel(value, max)}`} title={t("{day} {hour}:00 UTC · {count} vectors", { day: t(WEEKDAYS[day]), hour, count: value })} />)}
    </div>)}
  </div>;
}

type Draft = { kind: JobKind; version: string; hosts: string; featureSet: string; since: string; until: string; bundle: string; mode: string };

function local(offsetDays: number): string {
  const date = new Date(Date.now() + offsetDays * 86_400_000);
  date.setSeconds(0, 0);
  return new Date(date.getTime() - date.getTimezoneOffset() * 60_000).toISOString().slice(0, 16);
}

function params(networkId: string, draft: Draft): Record<string, unknown> {
  const base = { network_id: networkId };
  const iso = (value: string) => new Date(value).toISOString();
  switch (draft.kind) {
    case "train_network_detectors":
      return { ...base, model_version: draft.version, feature_set: draft.featureSet, normal_hosts: draft.hosts.split(",").map(host => host.trim()).filter(Boolean) };
    case "calibrate_network_fusion":
      return { ...base, model_version: draft.version, since: iso(draft.since), until: iso(draft.until) };
    case "train_known_threat":
      return { ...base, model_version: draft.version, feature_set: draft.featureSet, since: iso(draft.since), until: iso(draft.until) };
    case "activate_detector_bundle":
      return { ...base, bundle_id: draft.bundle.trim() };
    case "set_detection_mode":
      return { ...base, mode: draft.mode };
    default:
      return base;
  }
}

function lastBundle(results: { result: Record<string, unknown> | null }[]): string {
  for (const job of results) {
    const bundle = job.result?.bundle_id;
    if (typeof bundle === "string") return bundle;
  }
  return "";
}

export function LifecyclePanel({ networkId, title }: { networkId: string; title?: string }) {
  const { t } = useI18n();
  const { advanced } = useViewMode();
  const canManage = useCanManage();
  const state = useDetectionState(networkId);
  const createJob = useCreateJob();
  const produced = useJobs({ status: "succeeded", kinds: ["train_network_detectors", "calibrate_network_fusion", "train_known_threat"] });
  const [draft, setDraft] = useState<Draft | null>(null);
  const actions = useMemo(() => (state.data ? availableActions(state.data) : []), [state.data]);
  const heading = title ?? t("Detection lifecycle");
  if (state.isPending) return <Panel title={heading}><LoadingSkeleton rows={6} /></Panel>;
  if (state.isError) return <Panel title={heading}><ErrorState message={state.error.message} retry={() => state.refetch()} /></Panel>;
  const data = state.data;
  const next = nextStep(data.steps);
  const open = (kind: JobKind) => setDraft({
    kind,
    version: suggestedVersion(),
    hosts: "",
    featureSet: "4.0",
    since: local(-2),
    until: local(0),
    bundle: lastBundle(produced.items.filter(job => job.params.network_id === networkId)),
    mode: data.mode === "learning" ? "shadow" : "enforcing",
  });
  const field = (key: keyof Draft, label: string, type = "text") => draft && <label>{label}<input type={type} value={draft[key]} onChange={event => setDraft({ ...draft, [key]: event.target.value })} /></label>;
  return <Panel title={heading} action={<span className={`badge mode-${data.mode}`}>{t(data.mode)}</span>}>
    <div className="lifecycle">
      {advanced && <><p className="lifecycle-next">{next ? <>{t("Next")}: <strong>{t(STEP_LABELS[next.key])}</strong></> : t("Every step is complete.")}</p>
      <ol className="lifecycle-steps">
        {data.steps.map(step => <li key={step.key} className={step.met ? "met" : "unmet"}>
          {step.met ? <CheckCircle2 size={16} aria-label={t("met")} /> : <Circle size={16} aria-label={t("not met")} />}
          <span>{t(STEP_LABELS[step.key])}</span>
          {stepDetail(step, t) && <small>{stepDetail(step, t)}</small>}
        </li>)}
      </ol></>}
      <p className="eyebrow">{t("DATA COVERAGE")}</p>
      <p className="subtle-note">{t("{complete} complete vectors, {incomplete} incomplete, over {days} days.", { complete: data.data.complete, incomplete: data.data.incomplete, days: data.data.days.toFixed(1) })}</p>
      <Coverage state={data} />
      {data.bundle ? <>
        <p className="eyebrow">{t("ACTIVE BUNDLE")}</p>
        <div className="kv-list">
          {advanced && <div><span>{t("Bundle")}</span><span className="mono">{data.bundle.id.slice(0, 8)}</span></div>}
          <div><span>{t("Activated")}</span><TimestampDisplay value={data.bundle.activated_at} /></div>
          <div><span>{t("Calibrated")}</span><strong>{data.bundle.calibrated ? t("yes") : t("no")}</strong></div>
          <div><span>{t("Critical gate")}</span><strong>{data.bundle.critical_verified ? t("passed") : t("not verified")}</strong></div>
          {data.bundle.members.map(member => <div key={member.family}><span>{t(member.family)}</span><span className={advanced ? "mono" : ""}>{advanced ? `${member.model_name} · ${member.version}` : t("trained")}{member.family === "known_threat" ? ` · ${member.known_eligible ? t("eligible") : t("shadow only")}` : ""}</span></div>)}
        </div>
      </> : <EmptyState title={t("No detector bundle yet")} description={t("Train the network's detectors once enough data is collected, then activate the bundle to run it in shadow.")} />}
      {data.test && <>
        <p className="eyebrow">{t("TEST PERIOD · ATTEMPT {attempt}", { attempt: data.test.attempt })}</p>
        <div className="gate-grid">
          {LEVELS.map(level => {
            const gate = data.test?.gates?.[level];
            const design = data.test?.plan[level];
            const verdict = data.test?.verdicts?.[level] ?? "pending";
            return <div key={level} className={`gate gate-${verdict}`}>
              <strong>{t(level)}</strong>
              <span>{t(verdict)}</span>
              {design && <small>{t("{observed} of at most {max} incidents in {days} days", { observed: gate?.incidents.observed ?? 0, max: design.max_incidents, days: design.days })}</small>}
            </div>;
          })}
        </div>
        <p className="subtle-note">{t("Started")} <TimestampDisplay value={data.test.start} /> · {t("Evaluated")} <TimestampDisplay value={data.test.evaluated_at} /></p>
      </>}
      {canManage
        ? advanced
          ? <><p className="eyebrow">{t("OTHER ACTIONS")}</p><div className="card-actions">{actions.map(kind => <button key={kind} className="button secondary" onClick={() => open(kind as JobKind)}><Play size={14} /> {t(JOB_LABELS[kind as JobKind])}</button>)}</div></>
          : <p className="subtle-note">{t("Other lifecycle actions are in the Advanced view.")}</p>
        : <p className="subtle-note">{t("Only an admin can change the detection lifecycle.")}</p>}
      {data.journal.length > 0 && <>
        <p className="eyebrow">{t("JOURNAL")}</p>
        <ul className="journal">{data.journal.slice(0, 10).map((entry, index) => <li key={`${entry.at}-${index}`}><TimestampDisplay value={entry.at} /> <strong>{t(entry.action)}</strong> {entry.from_mode !== entry.to_mode && <span>{t(entry.from_mode ?? "")} → {t(entry.to_mode)}</span>} <small>{entry.reason}</small></li>)}</ul>
      </>}
    </div>
    <ReasonDialog
      open={draft !== null}
      title={draft ? t(JOB_LABELS[draft.kind]) : ""}
      confirmLabel={t("Request")}
      danger={draft?.kind === "set_detection_mode" && draft.mode === "enforcing"}
      pending={createJob.isPending}
      error={createJob.error?.message ?? null}
      onClose={() => { setDraft(null); createJob.reset(); }}
      onConfirm={reason => draft && createJob.mutate({ kind: draft.kind, params: params(networkId, draft), reason }, { onSuccess: () => setDraft(null) })}
      description={draft && <div className="form-grid">
        <p>{t("Network")}: <strong>{data.network}</strong></p>
        {["train_network_detectors", "calibrate_network_fusion", "train_known_threat"].includes(draft.kind) && field("version", t("Model version"))}
        {draft.kind === "train_network_detectors" && field("hosts", t("Hosts you vouch for (comma separated)"))}
        {(draft.kind === "train_network_detectors" || draft.kind === "train_known_threat") && <label>{t("Feature set")}<select value={draft.featureSet} onChange={event => setDraft({ ...draft, featureSet: event.target.value })}><option value="4.0">4.0</option><option value="3.0">3.0</option></select></label>}
        {(draft.kind === "calibrate_network_fusion" || draft.kind === "train_known_threat") && <>{field("since", t("From"), "datetime-local")}{field("until", t("Until"), "datetime-local")}</>}
        {draft.kind === "activate_detector_bundle" && field("bundle", t("Bundle id (from a training or calibration job)"))}
        {draft.kind === "set_detection_mode" && <label>{t("Mode")}<select value={draft.mode} onChange={event => setDraft({ ...draft, mode: event.target.value })}>{["learning", "shadow", "enforcing"].map(mode => <option key={mode} value={mode}>{t(mode)}</option>)}</select></label>}
        {draft.kind === "set_detection_mode" && draft.mode === "enforcing" && <p className="notice info">{t("Enforcing is refused until this network's medium and high gates passed on its TEST period.")}</p>}
      </div>}
    />
  </Panel>;
}
