"use client";

import { Cpu, KeyRound, Radio, Server } from "lucide-react";
import { ago } from "@/lib/format";
import { useI18n } from "@/lib/i18n";
import type { ControlWorker } from "@/types/operator";

function Item({ icon: Icon, label, value, tone }: { icon: typeof Server; label: string; value: string; tone: "good" | "warn" | "bad" | "idle" }) {
  return <div className={`strip-item tone-${tone}`}><Icon size={16} /><div><small>{label}</small><strong>{value}</strong></div></div>;
}

/** Whether the control worker can act now, and what this host can collect. */
export function WorkerStrip({ worker, loading }: { worker: ControlWorker | undefined; loading: boolean }) {
  const { t } = useI18n();
  if (loading) return <div className="worker-strip"><Item icon={Server} label={t("Control worker")} value={t("Checking…")} tone="idle" /></div>;
  if (!worker) {
    return <div className="notice warn">
      <strong>{t("No control worker has reported yet.")}</strong> {t("Requests are recorded but nothing executes them. On the ADIS host run:")}
      <pre className="code-block small">python -m apps.control_worker</pre>
    </div>;
  }
  const report = worker.report;
  return <div className="worker-strip">
    <Item icon={Server} label={t("Control worker")} value={worker.online ? t("Online · {host}", { host: worker.hostname }) : t("Offline since {age}", { age: ago(worker.heartbeat_at, undefined, t) })} tone={worker.online ? "good" : "bad"} />
    <Item icon={Cpu} label={t("Current job")} value={report.current_job ? report.current_job.slice(0, 8) : t("Idle")} tone={report.current_job ? "warn" : "idle"} />
    <Item icon={Radio} label={t("Packet capture")} value={report.interfaces?.capture_available ? t("Available") : t("Not installed (Npcap/libpcap)")} tone={report.interfaces?.capture_available ? "good" : "warn"} />
    <Item icon={KeyRound} label={t("Sensor ingest token")} value={report.sensor_token_configured ? t("Configured · {url}", { url: report.sensor_server_url ?? "" }) : t("Missing: set AGENT_TOKEN")} tone={report.sensor_token_configured ? "good" : "bad"} />
  </div>;
}
