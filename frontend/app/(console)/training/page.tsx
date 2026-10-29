"use client";

import { useMutation, useQuery } from "@tanstack/react-query";
import { CheckCircle2, CircleAlert, FlaskConical, Play } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { EmptyState, ErrorState, LoadingSkeleton, MetricCard, Panel, Segmented, TimestampDisplay } from "@/components/ui";
import { suggestedVersion, useCanManage, useControlOverview, useCreateJob, useJobs } from "@/features/control/hooks";
import { JobsPanel, ReasonDialog } from "@/features/control/jobs";
import { WorkerStrip } from "@/features/control/worker-strip";
import { api } from "@/lib/api";
import { count, shortId } from "@/lib/format";
import { useI18n } from "@/lib/i18n";
import type { BaselineReadiness, DataRange, JobKind, TrainingReadiness } from "@/types/operator";

type Mode = "forest" | "autoencoder" | "baseline" | "drift";
const DAY = 86_400_000;
const TRAINING_KINDS: JobKind[] = ["train_isolation_forest", "train_autoencoder", "learn_novelty_baseline", "check_novelty_drift"];

/** ``datetime-local`` value of an instant, in the browser's time zone. */
function localInput(date: Date): string {
  const shifted = new Date(date.getTime() - date.getTimezoneOffset() * 60_000);
  return shifted.toISOString().slice(0, 16);
}

function iso(value: string): string {
  return new Date(value).toISOString();
}

function lines(text: string): string[] {
  return text.split(/[\n,]/).map(item => item.trim().toLowerCase()).filter(Boolean);
}

function Readiness({ readiness }: { readiness: TrainingReadiness | BaselineReadiness }) {
  const { t } = useI18n();
  const split = "partitions" in readiness ? readiness : null;
  const baseline = "partitions" in readiness ? null : readiness;
  return <div className={`readiness ${readiness.ready ? "ready" : "blocked"}`}>
    <div className="readiness-head">{readiness.ready ? <CheckCircle2 size={18} /> : <CircleAlert size={18} />}<strong>{readiness.ready ? t("Ready to train") : t("Not ready yet")}</strong></div>
    {split ? <table className="compact-table"><thead><tr><th>{t("Partition")}</th><th>{t("Vectors")}</th><th>{t("Received too late")}</th></tr></thead><tbody>{(["train", "validation", "test"] as const).map(name => <tr key={name}><td>{t(name)}</td><td className="mono">{count(split.partitions[name].rows)}</td><td className="mono">{count(split.partitions[name].known_too_late)}</td></tr>)}</tbody></table>
      : baseline && <div className="kv-list"><div><span>{t("Vectors in period")}</span><strong className="mono">{count(baseline.vectors)}</strong></div><div><span>{t("Feature sets")}</span><span className="chips">{Object.entries(baseline.feature_schemas).map(([schema, value]) => <span className="chip" key={schema}>{schema} <strong>{count(value)}</strong></span>)}</span></div></div>}
    {split && <p className="subtle-note">{t("Calendar coverage of the training partition: {weekdays}/7 weekdays, {hours}/24 hours · {hosts} hosts", { weekdays: split.calendar.weekdays, hours: split.calendar.hours, hosts: split.hosts })}</p>}
    {readiness.problems.length > 0 && <ul className="notice error problem-list">{readiness.problems.map(item => <li key={item}>{item}</li>)}</ul>}
    {readiness.warnings.length > 0 && <ul className="notice warn problem-list">{readiness.warnings.map(item => <li key={item}>{item}</li>)}</ul>}
  </div>;
}

export default function TrainingPage() {
  const { t } = useI18n();
  const canManage = useCanManage();
  const overview = useControlOverview();
  const worker = overview.data?.workers.find(item => item.online) ?? overview.data?.workers[0];
  const range = useQuery({ queryKey: ["training-range"], queryFn: ({ signal }) => api<DataRange>("/training/data-range", { signal }) });
  const createJob = useCreateJob();
  const [mode, setMode] = useState<Mode>("forest");
  const end = range.data?.last_window_end ? new Date(range.data.last_window_end) : new Date();
  const [since, setSince] = useState("");
  const [trainUntil, setTrainUntil] = useState("");
  const [validationUntil, setValidationUntil] = useState("");
  const [testUntil, setTestUntil] = useState("");
  const [modelName, setModelName] = useState("network");
  const [version, setVersion] = useState(suggestedVersion());
  const [coverage, setCoverage] = useState(true);
  const [maxVectors, setMaxVectors] = useState(100_000);
  const [hostsText, setHostsText] = useState("");
  const [budgets, setBudgets] = useState<[number, number, number]>([0.01, 0.001, 0.0001]);
  const [baselineJob, setBaselineJob] = useState("");
  const [confirming, setConfirming] = useState(false);
  const baselines = useJobs({ kind: "learn_novelty_baseline", status: "succeeded" });

  const preset = (days: number, calendar: boolean) => {
    const stop = new Date(Math.ceil(end.getTime() / 3_600_000) * 3_600_000 + 3_600_000);
    const start = new Date(stop.getTime() - days * DAY);
    const train = new Date(start.getTime() + days * 0.6 * DAY);
    const validation = new Date(train.getTime() + days * 0.2 * DAY);
    setSince(localInput(start)); setTrainUntil(localInput(train)); setValidationUntil(localInput(validation)); setTestUntil(localInput(stop));
    setCoverage(calendar);
  };
  useEffect(() => { if (range.data && !since) preset(14, true); }, [range.data]); // eslint-disable-line react-hooks/exhaustive-deps

  const params = useMemo<Record<string, unknown>>(() => {
    if (!since) return {};
    if (mode === "baseline") return { since: iso(since), until: iso(testUntil), budgets };
    if (mode === "drift") return { baseline_job_id: baselineJob, since: iso(since), until: iso(testUntil) };
    const base = { since: iso(since), train_until: iso(trainUntil), validation_until: iso(validationUntil), test_until: iso(testUntil), model_name: modelName, model_version: version, require_calendar_coverage: coverage, max_vectors: maxVectors };
    return mode === "autoencoder" ? { ...base, normal_hosts: lines(hostsText) } : base;
  }, [mode, since, trainUntil, validationUntil, testUntil, modelName, version, coverage, maxVectors, hostsText, budgets, baselineJob]);

  const readiness = useMutation({
    mutationFn: () => api<TrainingReadiness | BaselineReadiness>("/training/readiness", { method: "POST", body: { kind: mode === "baseline" ? "baseline" : "train", params: mode === "baseline" ? { since: params.since, until: params.until, budgets } : Object.fromEntries(Object.entries(params).filter(([key]) => key !== "normal_hosts")) } }),
    retry: false,
  });
  useEffect(() => { readiness.reset(); }, [params]); // eslint-disable-line react-hooks/exhaustive-deps

  const kind: JobKind = mode === "forest" ? "train_isolation_forest" : mode === "autoencoder" ? "train_autoencoder" : mode === "baseline" ? "learn_novelty_baseline" : "check_novelty_drift";
  const ready = mode === "drift" ? Boolean(baselineJob) : readiness.data?.ready === true && (mode !== "autoencoder" || lines(hostsText).length > 0);
  const modes = [{ value: "forest" as const, label: t("Isolation Forest") }, { value: "autoencoder" as const, label: t("Autoencoder") }, { value: "baseline" as const, label: t("Novelty baseline") }, { value: "drift" as const, label: t("Drift check") }];
  const explanations: Record<Mode, string> = {
    forest: "Fits a new Isolation Forest on this deployment's stored feature vectors with a chronological, purged train/validation/test split. The result is a registry candidate; activate it on the Models page after reviewing its evaluation.",
    autoencoder: "Fits a new Autoencoder on hosts you vouch were behaving normally in the training period (no labels exist). The result is a registry candidate; nothing activates it automatically.",
    baseline: "Learns what normal looks like on this network from a period you declare clean, for the novelty fusion (weighted-mean-v5). Choose a period without attacks.",
    drift: "Measures how much a later period departs from a learned baseline. High drift means the network changed and the baseline should be relearned.",
  };
  const field = (label: string, control: React.ReactNode, hint?: string) => <label className="form-field">{label}{control}{hint && <small className="subtle-note">{hint}</small>}</label>;

  return <div className="section-stack">
    <WorkerStrip worker={worker} loading={overview.isPending} />
    <Panel title={t("Data available for training")} action={<span className="subtle-note">{t("Stored feature vectors of this deployment")}</span>}>
      {range.isPending ? <LoadingSkeleton rows={2} /> : range.isError ? <ErrorState message={range.error.message} retry={() => range.refetch()} /> : <>
        <div className="metric-grid">
          <MetricCard label={t("Feature vectors")} value={range.data.vectors} note={t("{hosts} hosts", { hosts: count(range.data.hosts) })} tone="blue" />
          <MetricCard label={t("Earliest window")} value={range.data.first_window_end ? new Date(range.data.first_window_end).toLocaleDateString() : "—"} note={t("Event time")} tone="accent" />
          <MetricCard label={t("Latest window")} value={range.data.last_window_end ? new Date(range.data.last_window_end).toLocaleDateString() : "—"} note={t("Event time")} tone="accent" />
          <MetricCard label={t("Received between")} value={range.data.first_received_at ? new Date(range.data.first_received_at).toLocaleDateString() : "—"} note={range.data.last_received_at ? t("and {date}", { date: new Date(range.data.last_received_at).toLocaleDateString() }) : ""} tone="amber" />
        </div>
        <p className="subtle-note">{t("A vector counts for a partition only if it was received before that partition's cutoff, so a model never learns from data that arrived later. Bulk-replayed history fails this check; live telemetry from a connected network passes it as days go by.")}</p>
      </>}
    </Panel>

    <Panel title={t("New training run")} action={<FlaskConical size={18} className="muted" />}>
      <Segmented label={t("Training type")} value={mode} options={modes} onChange={setMode} />
      <p className="subtle-note mode-note">{t(explanations[mode])}</p>
      {mode !== "drift" && mode !== "baseline" && <div className="chips preset-row"><span className="subtle-note">{t("Presets")}:</span><button type="button" className="chip button-chip" onClick={() => preset(14, true)}>{t("Last 14 days (60/20/20)")}</button><button type="button" className="chip button-chip" onClick={() => preset(28, true)}>{t("Last 28 days (60/20/20)")}</button><button type="button" className="chip button-chip" onClick={() => preset(7, false)}>{t("Last 7 days, no calendar check")}</button></div>}
      {(mode === "baseline" || mode === "drift") && <div className="chips preset-row"><span className="subtle-note">{t("Presets")}:</span><button type="button" className="chip button-chip" onClick={() => { setSince(localInput(new Date(end.getTime() - 7 * DAY))); setTestUntil(localInput(new Date(end.getTime() + 3_600_000))); }}>{t("Last 7 days")}</button><button type="button" className="chip button-chip" onClick={() => { setSince(localInput(new Date(end.getTime() - DAY))); setTestUntil(localInput(new Date(end.getTime() + 3_600_000))); }}>{t("Last 24 hours")}</button></div>}
      <div className="form-grid">
        {mode === "drift" && field(t("Baseline"), <select value={baselineJob} onChange={event => setBaselineJob(event.target.value)}><option value="">{t("Choose a learned baseline")}</option>{baselines.items.map(job => <option key={job.id} value={job.id}>{shortId(job.id)} · {new Date(job.created_at).toLocaleString()}</option>)}</select>, baselines.items.length ? undefined : t("Learn a baseline first."))}
        {field(mode === "baseline" || mode === "drift" ? t("Period start") : t("Training starts"), <input type="datetime-local" value={since} onChange={event => setSince(event.target.value)} />)}
        {(mode === "forest" || mode === "autoencoder") && <>
          {field(t("Training ends / validation starts"), <input type="datetime-local" value={trainUntil} onChange={event => setTrainUntil(event.target.value)} />, t("A one-day gap separates partitions so no window spans two of them."))}
          {field(t("Validation ends / test starts"), <input type="datetime-local" value={validationUntil} onChange={event => setValidationUntil(event.target.value)} />)}
        </>}
        {field(mode === "baseline" || mode === "drift" ? t("Period end") : t("Test ends"), <input type="datetime-local" value={testUntil} onChange={event => setTestUntil(event.target.value)} />)}
        {(mode === "forest" || mode === "autoencoder") && <>
          {field(t("Model name"), <input value={modelName} onChange={event => setModelName(event.target.value)} />, t("The detector loads the active version of its configured model name."))}
          {field(t("Version label"), <input value={version} onChange={event => setVersion(event.target.value)} />, t("Unique per model name; letters, digits, _ and -."))}
          {field(t("Maximum vectors"), <input type="number" min={1000} max={1000000} step={1000} value={maxVectors} onChange={event => setMaxVectors(Number(event.target.value))} />)}
          <label className="check-field"><input type="checkbox" checked={coverage} onChange={event => setCoverage(event.target.checked)} /> <span>{t("Require every weekday and hour of day in training (recommended: otherwise unseen times look anomalous).")}</span></label>
        </>}
        {mode === "autoencoder" && field(t("Hosts known to be normal (one per line)"), <textarea rows={3} value={hostsText} onChange={event => setHostsText(event.target.value)} placeholder={"ws-alice\nws-bob"} />, t("Only these hosts' vectors train the model. Choose hosts with no incidents in the period."))}
        {mode === "baseline" && field(t("Alert budgets (medium, high, critical)"), <div className="row-inputs">{budgets.map((value, index) => <input key={index} type="number" step="0.0001" min={0} max={0.5} value={value} onChange={event => { const next = [...budgets] as [number, number, number]; next[index] = Number(event.target.value); setBudgets(next); }} aria-label={t(["Medium budget", "High budget", "Critical budget"][index])} />)}</div>, t("Share of clean traffic allowed to reach each level: 1%, 0.1%, 0.01% by default."))}
      </div>
      <div className="wizard-actions">
        {mode !== "drift" && <button type="button" className="button secondary" disabled={!since || readiness.isPending} onClick={() => readiness.mutate()}>{readiness.isPending ? t("Checking…") : t("Check readiness")}</button>}
        {canManage ? <button type="button" className="button primary" disabled={!ready} onClick={() => setConfirming(true)}><Play size={15} /> {t("Start training job")}</button> : <span className="subtle-note">{t("Only an admin can start training.")}</span>}
      </div>
      {readiness.error && <p className="notice error">{readiness.error.message}</p>}
      {readiness.data && <Readiness readiness={readiness.data} />}
    </Panel>

    <JobsPanel title={t("Training jobs")} kinds={TRAINING_KINDS} emptyHint={t("Training runs in the detector's own image on the ADIS host; the output streams here live.")} />
    {!baselines.isPending && baselines.items.length === 0 && mode === "drift" && <Panel><EmptyState title={t("No baseline yet")} description={t("Learn a novelty baseline from a clean period first.")} /></Panel>}
    <ReasonDialog open={confirming} title={t("Start training job")} confirmLabel={t("Start training job")} pending={createJob.isPending} error={createJob.error?.message ?? null} onClose={() => { setConfirming(false); createJob.reset(); }} onConfirm={reason => createJob.mutate({ kind, params, reason }, { onSuccess: () => setConfirming(false) })} description={<p>{t("The control worker runs this in the detector's image and streams its output below. The model becomes a candidate; it is not activated.")}{since && <> <br /><TimestampDisplay value={iso(since)} /> → <TimestampDisplay value={iso(testUntil)} /></>}</p>} />
  </div>;
}
