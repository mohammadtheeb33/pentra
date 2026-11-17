"use client";

import { AlertTriangle, CheckCircle2, Copy, Info, Loader2, RefreshCw, XCircle } from "lucide-react";
import { useState } from "react";
import { useI18n } from "@/lib/i18n";
import type { ControlWorker } from "@/types/operator";

/** The pipeline services telemetry passes through before it can be learned from. */
export const CORE_SERVICES = ["api", "normalizer", "feature-generator", "fusion"] as const;

export type CheckState = "ok" | "warn" | "fail" | "unknown";
export type Check = { key: string; state: CheckState; title: string; detail: string; fix?: string; command?: string; link?: { href: string; label: string } };

/** Copy a command to the clipboard, with a short confirmation. */
export function CopyCommand({ command }: { command: string }) {
  const { t } = useI18n();
  const [copied, setCopied] = useState(false);
  return <div className="command">
    <pre className="code-block small">{command}</pre>
    <button type="button" className="button secondary" onClick={() => { void navigator.clipboard?.writeText(command).then(() => { setCopied(true); window.setTimeout(() => setCopied(false), 1500); }).catch(() => undefined); }}><Copy size={14} /> {copied ? t("Copied") : t("Copy")}</button>
  </div>;
}

/**
 * What must be true before a network is connected, from the control worker's host report.
 * Only the worker is required; the rest are warnings that explain what will be missing.
 */
export function readinessChecks(worker: ControlWorker | undefined, t: (key: string, vars?: Record<string, string | number>) => string): Check[] {
  if (!worker?.online) return [{
    key: "worker", state: "fail", title: t("ADIS helper on this computer"),
    detail: worker ? t("The control worker stopped reporting. It runs jobs and sensors for the console.") : t("The control worker is not running. It runs jobs and sensors for the console."),
    fix: t("Start it from the ADIS folder, then press Check again:"), command: "python -m apps.control_worker",
  }];
  const report = worker.report;
  const services = report.services;
  const missing = CORE_SERVICES.filter(name => services?.items.find(item => item.service === name)?.state !== "running");
  const dryRun = (report.configuration?.DRY_RUN ?? "true").toLowerCase() !== "false";
  const capture = report.interfaces?.capture_available ?? false;
  return [
    { key: "worker", state: "ok", title: t("ADIS helper on this computer"), detail: t("Running on {host}.", { host: worker.hostname }) },
    !services?.available
      ? { key: "services", state: "unknown", title: t("Core services"), detail: t("Docker is not reachable from the helper, so their state is unknown."), fix: t("Start Docker Desktop, then press Check again.") }
      : missing.length
        ? { key: "services", state: "warn", title: t("Core services"), detail: t("Not running: {names}. Events will not be stored until they run.", { names: missing.join(", ") }), fix: t("Start them from the ADIS folder:"), command: `docker compose up -d ${missing.join(" ")}`, link: { href: "/operations", label: t("Open Operations") } }
        : { key: "services", state: "ok", title: t("Core services"), detail: t("Ingestion, normalizer, feature generator and detectors are running.") },
    capture
      ? { key: "capture", state: "ok", title: t("Packet capture driver"), detail: t("Installed: ADIS can record network flows on this computer.") }
      : { key: "capture", state: "warn", title: t("Packet capture driver"), detail: t("Not installed: on this computer ADIS can read Windows logs only, or flows from routers."), fix: t("Install Npcap (free, choose “WinPcap API-compatible mode”), then press Check again."), link: { href: "https://npcap.com/#download", label: "npcap.com" } },
    dryRun
      ? { key: "dry-run", state: "ok", title: t("Simulation mode"), detail: t("On: automated responses are simulated and never change the network.") }
      : { key: "dry-run", state: "warn", title: t("Simulation mode"), detail: t("Off: approved responses may change the lab network."), fix: t("For a first installation set DRY_RUN=true in .env and restart the response engine.") },
  ];
}

const ICONS = { ok: CheckCircle2, warn: AlertTriangle, fail: XCircle, unknown: Info } as const;

/** The checklist, each failing row with what to do about it. */
export function ReadinessList({ checks, loading, onRecheck }: { checks: Check[]; loading: boolean; onRecheck: () => void }) {
  const { t } = useI18n();
  return <div className="readiness">
    <ul className="check-list">{checks.map(check => {
      const Icon = ICONS[check.state];
      return <li key={check.key} className={`check-row ${check.state}`}>
        <Icon size={20} aria-hidden />
        <div className="grow">
          <strong>{check.title}</strong>
          <span className="sr-only"> · {t(check.state === "ok" ? "ready" : check.state === "fail" ? "required" : "attention")}</span>
          <p>{check.detail}</p>
          {check.fix && <p className="check-fix">{check.fix}</p>}
          {check.command && <CopyCommand command={check.command} />}
          {check.link && (check.link.href.startsWith("http")
            ? <a className="link-button" href={check.link.href} target="_blank" rel="noreferrer">{check.link.label}</a>
            : <a className="link-button" href={check.link.href}>{check.link.label}</a>)}
        </div>
      </li>;
    })}</ul>
    <button type="button" className="button secondary" onClick={onRecheck} disabled={loading}>{loading ? <Loader2 size={14} className="spin" /> : <RefreshCw size={14} />} {t("Check again")}</button>
  </div>;
}
