"use client";

import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Building2, Check, ChevronLeft, ChevronRight, Monitor, Plus, Router, ShieldCheck, Wifi } from "lucide-react";
import { useMemo, useState } from "react";
import { LoadingSkeleton, Panel } from "@/components/ui";
import { slugName } from "@/features/control/connect-device";
import { useCanManage, useControlOverview, useCreateJob } from "@/features/control/hooks";
import { CIDR, lines, NAME, NetworkWizard } from "@/features/control/network-wizard";
import { readinessChecks, ReadinessList } from "@/features/setup/readiness";
import { VerifyConnection } from "@/features/setup/verify";
import { useWorkspace, workspaceLabel } from "@/features/workspaces/workspace-provider";
import { api } from "@/lib/api";
import { useI18n } from "@/lib/i18n";
import type { NetworkProfile } from "@/types/operator";

type Step = 0 | 1 | 2 | 3;
const STEPS = ["Check this computer", "Company & permission", "How we read the network", "Check the data arrives"] as const;
const RESUME_KEY = "adis-setup-resume";

/** Step 1 after a new company workspace was created (the page remounted), else step 0. */
function initialStep(): Step {
  try {
    if (sessionStorage.getItem(RESUME_KEY) === "1") { sessionStorage.removeItem(RESUME_KEY); return 1; }
  } catch { /* no storage */ }
  return 0;
}

/** A team workspace for the company being set up (platform admins only). */
function CompanyWorkspace() {
  const { t } = useI18n();
  const { workspace, platformAdmin, switchTo, refresh } = useWorkspace();
  const queryClient = useQueryClient();
  const [name, setName] = useState("");
  const create = useMutation({
    mutationFn: () => api<{ id: string }>("/workspaces", { method: "POST", body: { name: name.trim() } }),
    retry: false,
    onSuccess: async created => {
      await queryClient.invalidateQueries({ queryKey: ["workspaces"] });
      await refresh();
      // The page remounts in the new workspace; come back to this step.
      try { sessionStorage.setItem(RESUME_KEY, "1"); } catch { /* starts over at step 1 */ }
      switchTo(created.id);
    },
  });
  return <div className="company-box">
    <Building2 size={18} aria-hidden />
    <div className="grow">
      <small>{t("This network will belong to")}</small>
      <strong>{workspace ? workspaceLabel(workspace, t) : "—"}</strong>
      {platformAdmin && <div className="row-inputs">
        <input aria-label={t("New company workspace")} placeholder={t("Company name, e.g. Al-Noor Trading")} value={name} maxLength={80} onChange={event => setName(event.target.value)} />
        <button type="button" className="button secondary" disabled={!name.trim() || create.isPending} onClick={() => create.mutate()}><Plus size={14} /> {t("New company workspace")}</button>
      </div>}
      {create.error && <p className="notice error">{create.error.message}</p>}
      <small className="subtle-note">{platformAdmin ? t("A company workspace keeps its networks and alerts apart; add its staff under Settings.") : t("Only a platform admin creates company workspaces.")}</small>
    </div>
  </div>;
}

/**
 * Setting up a network in four steps, one question each: is this computer ready, whose
 * network is it and who approved it, how ADIS reads it, and does its data arrive.
 */
export default function SetupPage() {
  const { t } = useI18n();
  const queryClient = useQueryClient();
  const { workspace } = useWorkspace();
  const canManage = useCanManage() && workspace?.role === "admin";
  const overview = useControlOverview();
  const createJob = useCreateJob();
  const worker = overview.data?.workers.find(item => item.online) ?? overview.data?.workers[0];
  const detected = worker?.online ? worker.report.interfaces?.local_network ?? null : null;
  const capture = worker?.report.interfaces?.capture_available ?? false;

  const [step, setStep] = useState<Step>(initialStep);
  const [name, setName] = useState("office-lan");
  const [description, setDescription] = useState("");
  const [cidrsText, setCidrsText] = useState<string | null>(null);
  const [note, setNote] = useState("");
  const [authorized, setAuthorized] = useState(false);
  const [other, setOther] = useState(false);
  const [done, setDone] = useState<{ profile: NetworkProfile; jobId: string | null } | null>(null);

  const cidrsValue = cidrsText ?? detected?.cidr ?? "";
  const cidrs = lines(cidrsValue);
  const checks = useMemo(() => readinessChecks(worker, t), [worker, t]);
  const ready = checks.every(check => check.state !== "fail");
  const problems = [
    ...(NAME.test(name) ? [] : [t("Name: 2–63 lowercase letters, digits or hyphens, starting with a letter or digit.")]),
    ...(cidrs.length && cidrs.every(item => CIDR.test(item)) ? [] : [t("Give the network's address range, such as 192.168.1.0/24.")]),
    ...(note.trim().length >= 10 ? [] : [t("Say who approved monitoring this network (at least 10 characters).")]),
    ...(authorized ? [] : [t("Confirm that you are authorized to monitor these networks.")]),
  ];

  const connectThis = useMutation({
    mutationFn: async () => {
      if (!detected) throw new Error(t("This computer is not connected to a private network right now."));
      const packets = capture;
      const profile = await api<NetworkProfile>("/networks", { method: "POST", body: {
        name, description: description || `${detected.cidr} via ${detected.interface}`,
        source_kind: packets ? "live_capture" : "windows_logs",
        cidrs,
        settings: packets ? { interface: detected.interface, promiscuous: false, snaplen: 160 } : { channels: ["System", "Application"], security_enabled: false, backfill_minutes: 0 },
        deployment: "this_host", authorization_note: note.trim(), authorized: true,
      } });
      const job = await createJob.mutateAsync({ kind: "start_sensor", params: { network_id: profile.id }, reason: `Connect network ${profile.name}: ${note.trim()}`.slice(0, 1000) }).catch(() => null);
      return { profile, jobId: job?.id ?? null };
    },
    retry: false,
    onSuccess: async result => {
      await Promise.all(["networks", "workspaces"].map(key => queryClient.invalidateQueries({ queryKey: [key] })));
      setDone(result);
      setStep(3);
    },
  });

  if (!canManage) return <div className="notice info">{t("Only an admin of this workspace can connect networks and control sensors.")}</div>;
  if (overview.isPending) return <Panel><LoadingSkeleton rows={5} /></Panel>;

  const next = (to: Step) => () => setStep(to);
  return <div className="setup">
    <ol className="stepper setup-stepper" aria-label={t("Setup steps")}>{STEPS.map((label, index) => <li key={label} className={index === step ? "current" : index < step ? "done" : ""} aria-current={index === step ? "step" : undefined}><span>{index < step ? <Check size={13} /> : index + 1}</span>{t(label)}</li>)}</ol>
    <div className="setup-body">
      <section className="setup-main">
        {step === 0 && <Panel title={t("Is this computer ready?")}>
          <p className="subtle-note">{t("ADIS checks what it needs on the computer it runs on. Only the helper is required; the rest explains what would be missing.")}</p>
          <ReadinessList checks={checks} loading={overview.isFetching} onRecheck={() => void overview.refetch()} />
          <div className="wizard-actions"><span />{<button type="button" className="button primary" disabled={!ready} onClick={next(1)}>{t("Next")} <ChevronRight size={15} className="flip-rtl" /></button>}</div>
        </Panel>}

        {step === 1 && <Panel title={t("Whose network is it, and who approved it?")}>
          <CompanyWorkspace />
          <div className="form-grid">
            <label className="form-field">{t("Network name")}<input value={name} onChange={event => setName(slugName(event.target.value))} maxLength={63} /><small className="subtle-note">{t("Lower-case letters, digits and dashes, e.g. office-lan or branch-2.")}</small></label>
            <label className="form-field">{t("Description")}<input value={description} maxLength={500} onChange={event => setDescription(event.target.value)} placeholder={t("Head office LAN, 2nd floor")} /></label>
            <label className="form-field span-2">{t("Network address range")}<textarea rows={2} value={cidrsValue} onChange={event => setCidrsText(event.target.value)} placeholder="192.168.1.0/24" /><small className="subtle-note">{detected ? t("Found automatically: {cidr} (this computer's network). Add one range per line if the company has more.", { cidr: detected.cidr }) : t("One range per line, such as 192.168.1.0/24.")}</small></label>
            <label className="form-field span-2">{t("Who approved monitoring this network?")}<textarea rows={2} maxLength={1000} value={note} onChange={event => setNote(event.target.value)} placeholder={t("e.g. Approved by the IT manager on 14 Nov, ticket 1234")} /><small className="subtle-note">{t("Recorded in the audit log.")}</small></label>
            <label className="check-field span-2"><input type="checkbox" checked={authorized} onChange={event => setAuthorized(event.target.checked)} /> <span>{t("I confirm the organization owns these networks or is explicitly authorized to monitor them. ADIS only observes; it never changes the network from this step.")}</span></label>
          </div>
          {problems.length > 0 && <ul className="notice warn problem-list">{problems.map(problem => <li key={problem}>{problem}</li>)}</ul>}
          <div className="wizard-actions">
            <button type="button" className="button secondary" onClick={next(0)}><ChevronLeft size={15} className="flip-rtl" /> {t("Back")}</button>
            <button type="button" className="button primary" disabled={problems.length > 0} onClick={next(2)}>{t("Next")} <ChevronRight size={15} className="flip-rtl" /></button>
          </div>
        </Panel>}

        {step === 2 && !other && <Panel title={t("How do we read your network?")}>
          <div className="source-grid">
            <button type="button" className="source-card selected recommended" disabled={!detected} onClick={() => connectThis.mutate()}>
              <span className="source-icon"><Monitor size={20} /></span>
              <strong>{t("From this computer")} <span className="badge status-active">{t("Recommended")}</span></strong>
              <span>{capture ? t("Records this computer's network flows (headers only, no content).") : t("Reads this computer's Windows logs; install Npcap to also record network flows.")}</span>
              {detected && <span className="detected-mini"><Wifi size={14} aria-hidden /> <span className="mono">{detected.cidr}</span> · <Router size={14} aria-hidden /> <span className="mono">{detected.gateway}</span> · <ShieldCheck size={14} aria-hidden /> <span className="mono">{detected.address}</span></span>}
              {!detected && <small className="badge severity-medium">{t("This computer is not connected to a private network right now.")}</small>}
              <small><b>{connectThis.isPending ? t("Registering…") : t("Connect and start the sensor")}</b></small>
            </button>
            <button type="button" className="source-card" onClick={() => setOther(true)}>
              <span className="source-icon"><Router size={20} /></span>
              <strong>{t("Another source")}</strong>
              <span>{t("Router or firewall flows, syslog from servers, Windows logs of another computer, or capture and log files.")}</span>
              <small><b>{t("Choose the source")}</b></small>
            </button>
          </div>
          {connectThis.error && <p role="alert" className="notice error">{connectThis.error.message}</p>}
          <div className="wizard-actions"><button type="button" className="button secondary" onClick={next(1)}><ChevronLeft size={15} className="flip-rtl" /> {t("Back")}</button><span /></div>
        </Panel>}
        {step === 2 && other && <NetworkWizard worker={worker} initial={{ name, description, cidrs, note: note.trim(), authorized }} onCancel={() => setOther(false)} onDone={(profile, jobId) => { setDone({ profile, jobId }); setStep(3); }} />}

        {step === 3 && done && <Panel title={t("Is the data arriving?")}><VerifyConnection network={done.profile} sensorJobId={done.jobId} /></Panel>}
      </section>
      <aside className="setup-rail" aria-label={t("What happens next")}>
        <p className="eyebrow">{t("WHAT HAPPENS NEXT")}</p>
        <ol>
          <li><strong>{t("Today, about 10 minutes")}</strong><span>{t("Connect the network and see its first data.")}</span></li>
          <li><strong>{t("About 11 days")}</strong><span>{t("ADIS learns the network's normal activity. Nothing is needed from you.")}</span></li>
          <li><strong>{t("One click, then 2 days")}</strong><span>{t("Train the detectors and let them watch silently.")}</span></li>
          <li><strong>{t("About 3 weeks")}</strong><span>{t("An acceptance test checks the alert levels.")}</span></li>
          <li><strong>{t("One click")}</strong><span>{t("Turn on active protection.")}</span></li>
        </ol>
        <p className="subtle-note">{t("Each step waits for your confirmation and is recorded in the audit log.")}</p>
      </aside>
    </div>
  </div>;
}
