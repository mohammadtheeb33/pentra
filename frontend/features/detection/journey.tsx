"use client";

import { AlertTriangle, CheckCircle2, Circle, Clock, Hourglass, Loader2, PlayCircle, ShieldCheck } from "lucide-react";
import { useMemo, useState } from "react";
import { ErrorState, LoadingSkeleton, Panel } from "@/components/ui";
import { JOB_LABELS, suggestedVersion, useCanManage, useCreateJob, useJobs } from "@/features/control/hooks";
import { ReasonDialog } from "@/features/control/jobs";
import { useDetectionState } from "@/features/detection/hooks";
import { daysLeft, JOURNEY_JOBS, type Move, nextMove, STATIONS, stations, type StationKey } from "@/features/detection/model";
import { config } from "@/lib/config";
import { type Translate, useI18n } from "@/lib/i18n";
import { useViewMode } from "@/lib/view-mode";
import type { ControlJob, DetectionState, JobKind } from "@/types/operator";

/** The plain-language glossary: the operator's words and the system's terms behind them. */
export const GLOSSARY: { term: string; plain: string; meaning: string }[] = [
  { term: "learning", plain: "Learning your network", meaning: "ADIS only collects data; nothing is scored or alerted." },
  { term: "detector bundle", plain: "Detector set", meaning: "The trained models that score this network's activity together." },
  { term: "shadow", plain: "Silent monitoring", meaning: "The detectors score everything, but alert levels do not use them yet." },
  { term: "calibration", plain: "Calibration", meaning: "Tuning how the detectors' scores combine, on what they saw in silent monitoring." },
  { term: "gates", plain: "Acceptance checks", meaning: "Limits on how many incidents each level may raise during the test period." },
  { term: "enforcing", plain: "Active protection", meaning: "Detections raise alerts and responses. Responses stay simulated while DRY_RUN is on." },
  { term: "CIDR", plain: "Network address range", meaning: "The addresses of a network, written like 192.168.1.0/24." },
];

/** This network's journey jobs, newest first, plus the move that advances it now. */
export function useJourney(networkId: string | null) {
  const state = useDetectionState(networkId);
  const jobs = useJobs({ kinds: JOURNEY_JOBS });
  const mine = useMemo(() => jobs.items.filter(job => job.params.network_id === networkId), [jobs.items, networkId]);
  const move = state.data && !jobs.isPending ? nextMove(state.data, mine, { version: suggestedVersion(), calibrationDays: config.calibrationMinDays }) : null;
  return { state, jobs: mine, jobsPending: jobs.isPending, move };
}

/** What a station waits for, in the operator's words. */
function waitText(move: Extract<Move, { type: "wait" }>, state: DetectionState, t: Translate): string {
  const left = daysLeft(move.remainingDays);
  switch (move.reason) {
    case "collecting": return t("{days} of {needed} days collected. About {left} days left.", { days: String(state.steps[0]?.detail.days ?? 0), needed: String(state.steps[0]?.detail.needed ?? 0), left: left ?? "?" });
    case "covering": return t("Enough days collected; {covered} of 168 hours of the week seen so far. The missing hours fill in as the week goes by.", { covered: state.data.covered_slots });
    case "silent_days": return t("The detectors are watching silently. Calibration is possible in about {left} days.", { left: left ?? "?" });
    case "test_days": return t("The acceptance test is running. Its checks can be evaluated in about {left} days.", { left: left ?? "?" });
    case "job_running": return move.job ? t("{job} is in progress. It usually takes a few minutes.", { job: t(JOB_LABELS[move.job.kind]) }) : "";
  }
}

/** What went wrong with a failed job, and what to do about it. */
function blockedText(job: ControlJob, t: Translate): { problem: string; fix: string } {
  const error = job.error ?? "";
  if (error.includes("BASELINE_NOT_REPRESENTATIVE")) return {
    problem: t("The collected data does not represent this network well enough yet."),
    fix: t("Let ADIS collect a few more normal working days, then try again. The exclusion report is in the job's details under Activity."),
  };
  return {
    problem: t("{job} failed: {error}", { job: t(JOB_LABELS[job.kind]), error: error || t("no reason given") }),
    fix: t("Open the job under Activity to read its output, fix the cause, then try again."),
  };
}

function expectedDate(remaining: number | null, locale: string): string | null {
  if (remaining === null || remaining <= 0) return null;
  return new Date(Date.now() + remaining * 86_400_000).toLocaleDateString(locale === "ar" ? "ar" : undefined, { day: "numeric", month: "long" });
}

/** The five stations from learning to active protection. */
export function JourneyTimeline({ state, compact = false }: { state: DetectionState; compact?: boolean }) {
  const { t } = useI18n();
  const items = stations(state.steps);
  return <ol className={`journey ${compact ? "compact" : ""}`} aria-label={t("Protection journey")}>
    {items.map((item, index) => {
      const station = STATIONS[index];
      const Icon = item.status === "done" ? CheckCircle2 : item.status === "current" ? PlayCircle : Circle;
      return <li key={item.key} className={`station ${item.status}`} aria-current={item.status === "current" ? "step" : undefined}>
        <span className="station-dot"><Icon size={compact ? 14 : 18} aria-hidden /></span>
        {!compact && <span className="station-label"><small>{index + 1}</small>{t(station.label)}</span>}
        <span className="sr-only">{t(item.status === "done" ? "done" : item.status === "current" ? "current" : "upcoming")}</span>
      </li>;
    })}
  </ol>;
}

/** The current station's index (0-4), or 5 when the journey is complete. */
export function currentStation(state: DetectionState): number {
  const index = stations(state.steps).findIndex(item => item.status === "current");
  return index === -1 ? STATIONS.length : index;
}

type Sheet = { job: JobKind; params: Record<string, unknown>; reason: string; danger: boolean };

/** The current station: what it means, how far along it is, and the one next step. */
function StationCard({ state, move, onAct }: { state: DetectionState; move: Move; onAct: (sheet: Sheet) => void }) {
  const { t, locale } = useI18n();
  const canManage = useCanManage();
  const index = currentStation(state);
  const station = STATIONS[Math.min(index, STATIONS.length - 1)];
  const key: StationKey = station.key;
  if (move.type === "done") return <section className="station-card done">
    <span className="station-card-icon"><ShieldCheck size={26} /></span>
    <div><p className="eyebrow">{t("ACTIVE PROTECTION")}</p><h2>{t("This network is protected")}</h2><p>{t("Detections raise alerts and responses. ADIS keeps checking the alert budgets every day; nothing is needed from you.")}</p></div>
  </section>;
  return <section className={`station-card ${move.type}`} aria-label={t("Current step")}>
    <span className="station-card-icon">{move.type === "blocked" ? <AlertTriangle size={26} /> : move.type === "act" ? <PlayCircle size={26} /> : move.reason === "job_running" ? <Loader2 size={26} className="spin" /> : <Hourglass size={26} />}</span>
    <div className="grow">
      <p className="eyebrow">{t("STEP {n} OF 5", { n: index + 1 })} · {t(station.label).toUpperCase()}</p>
      {move.type === "wait" && <>
        <h2>{move.reason === "job_running" ? t("Working on it") : t("Nothing is needed from you right now")}</h2>
        <p>{t(station.body)}</p>
        <p className="station-progress-text">{waitText(move, state, t)}</p>
        {move.reason !== "job_running" && <div className="progress" role="progressbar" aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round(move.progress * 100)} aria-label={t(station.label)}><span style={{ width: `${Math.round(move.progress * 100)}%` }} /></div>}
        {expectedDate(move.remainingDays, locale) && <p className="subtle-note"><Clock size={13} aria-hidden /> {t("Expected around {date}", { date: expectedDate(move.remainingDays, locale) ?? "" })}</p>}
      </>}
      {move.type === "act" && <>
        <h2>{t(JOB_LABELS[move.job])}</h2>
        <p>{t(station.body)}</p>
        <p className="station-progress-text">{t(move.reason, move.vars)}</p>
        {canManage
          ? <div className="card-actions"><button className={move.danger ? "button danger large" : "button primary large"} onClick={() => onAct({ job: move.job, params: move.params, reason: t(move.reason, move.vars), danger: Boolean(move.danger) })}>{t("Next step")}: {t(JOB_LABELS[move.job])}</button></div>
          : <p className="notice info">{t("This step is ready. Ask an administrator of this workspace to do it.")}</p>}
      </>}
      {move.type === "blocked" && (() => {
        const text = blockedText(move.job, t);
        return <>
          <h2>{t("This step needs attention")}</h2>
          <div className="blocked-grid">
            <div><strong>{t("What happened")}</strong><p>{text.problem}</p></div>
            <div><strong>{t("What to do")}</strong><p>{text.fix}</p></div>
          </div>
          {canManage && <div className="card-actions"><button className="button primary" onClick={() => onAct({ job: move.job.kind, params: { ...move.job.params, ...("model_version" in move.job.params ? { model_version: suggestedVersion() } : {}) }, reason: t("Try again: {job} for {network}", { job: t(JOB_LABELS[move.job.kind]), network: state.network }), danger: false })}>{t("Try again")}</button></div>}
        </>;
      })()}
      {key === "learning" && move.type === "wait" && <p className="subtle-note">{t("Keep the sensor running. Coverage below fills in hour by hour.")}</p>}
    </div>
  </section>;
}

/** The Journey tab's top: timeline, the current station, the next-step sheet and a glossary. */
export function JourneyPanel({ networkId }: { networkId: string }) {
  const { t } = useI18n();
  const { advanced } = useViewMode();
  const { state, move, jobsPending } = useJourney(networkId);
  const createJob = useCreateJob();
  const [sheet, setSheet] = useState<Sheet | null>(null);
  if (state.isPending || jobsPending) return <Panel title={t("Protection journey")}><LoadingSkeleton rows={4} /></Panel>;
  if (state.isError) return <Panel title={t("Protection journey")}><ErrorState message={state.error.message} retry={() => state.refetch()} /></Panel>;
  const data = state.data;
  return <div className="section-stack">
    <JourneyTimeline state={data} />
    {move && <StationCard state={data} move={move} onAct={setSheet} />}
    <details className="glossary">
      <summary>{t("What do these words mean?")}</summary>
      <dl>{GLOSSARY.map(item => <div key={item.term}><dt>{t(item.plain)} <span className="mono muted">({item.term})</span></dt><dd>{t(item.meaning)}</dd></div>)}</dl>
    </details>
    <ReasonDialog
      open={sheet !== null}
      title={sheet ? t(JOB_LABELS[sheet.job]) : ""}
      confirmLabel={t("Confirm")}
      danger={sheet?.danger ?? false}
      pending={createJob.isPending}
      error={createJob.error?.message ?? null}
      initialReason={sheet?.reason ?? ""}
      onClose={() => { setSheet(null); createJob.reset(); }}
      onConfirm={reason => sheet && createJob.mutate({ kind: sheet.job, params: sheet.params, reason }, { onSuccess: () => setSheet(null) })}
      description={sheet && <div className="sheet-summary">
        <p>{t("Network")}: <strong>{data.network}</strong></p>
        <p>{t("ADIS records this request in the audit log; the control worker carries it out and its progress appears on this page.")}</p>
        {sheet.danger && <p className="notice warn">{t("Detections will raise alerts and responses. Responses stay simulated while simulation mode (DRY_RUN) is on.")}</p>}
        <details open={advanced}><summary>{t("Advanced: parameters")}</summary><pre className="code-block small">{JSON.stringify(sheet.params, null, 2)}</pre></details>
      </div>}
    />
  </div>;
}
