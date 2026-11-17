"use client";

import { ArrowLeft } from "lucide-react";
import Link from "next/link";
import { useParams, usePathname, useRouter, useSearchParams } from "next/navigation";
import { Suspense, useEffect } from "react";
import { ErrorState, LoadingSkeleton, Panel, TimestampDisplay } from "@/components/ui";
import { useCanManage, useControlOverview } from "@/features/control/hooks";
import { JobsPanel } from "@/features/control/jobs";
import { SOURCES } from "@/features/control/network-wizard";
import { IncidentsPanel } from "@/features/detection/incidents";
import { JourneyPanel } from "@/features/detection/journey";
import { LifecyclePanel } from "@/features/detection/lifecycle-panel";
import { MODE_LABELS } from "@/features/networks/network-bar";
import { NetworkCard, useNetworkActions, useNetworkDetail } from "@/features/networks/network-card";
import { useCurrentNetwork } from "@/features/networks/network-context";
import { useDetectionState } from "@/features/detection/hooks";
import { useI18n } from "@/lib/i18n";
import type { JobKind, NetworkProfile } from "@/types/operator";

const TABS = [
  { key: "journey", label: "Journey" },
  { key: "sensors", label: "Sensors" },
  { key: "incidents", label: "Incidents" },
  { key: "activity", label: "Activity" },
  { key: "settings", label: "Settings" },
] as const;
type Tab = (typeof TABS)[number]["key"];

const LIFECYCLE_JOBS: JobKind[] = [
  "train_network_detectors", "calibrate_network_fusion", "activate_detector_bundle", "start_detection_test",
  "evaluate_detection_gates", "set_detection_mode", "monitor_detection", "train_known_threat",
];

function isTab(value: string | null): value is Tab {
  return TABS.some(tab => tab.key === value);
}

/** Address ranges, the authorization record and archiving. */
function SettingsTab({ network, onArchive }: { network: NetworkProfile; onArchive: () => void }) {
  const { t } = useI18n();
  const canManage = useCanManage();
  const source = SOURCES.find(item => item.kind === network.source_kind);
  return <Panel title={t("Network settings")}>
    <div className="kv-list">
      <div><span>{t("Network name")}</span><strong className="mono">{network.name}</strong></div>
      <div><span>{t("Description")}</span><span>{network.description || "—"}</span></div>
      <div><span>{t("Monitored networks")}</span><span className="chips">{network.cidrs.length ? network.cidrs.map(cidr => <span key={cidr} className="chip mono">{cidr}</span>) : <span className="muted">{t("None listed")}</span>}</span></div>
      <div><span>{t("Telemetry source")}</span><strong>{t(source?.title ?? network.source_kind)}</strong></div>
      <div><span>{t("Detection unit")}</span><strong>{network.scope_mode === "entity" ? t("Each address in the network") : t("The reporting host")}</strong></div>
      <div><span>{t("Sensor location")}</span><strong>{network.deployment === "this_host" ? t("On the ADIS host (managed)") : t("On another host (download config)")}</strong></div>
      <div><span>{t("Authorized by")}</span><span className="mono">{network.authorized_by}</span></div>
      <div><span>{t("Authorization")}</span><span>{network.authorization_note}</span></div>
      <div><span>{t("Registered")}</span><TimestampDisplay value={network.created_at} /></div>
    </div>
    {canManage && network.status === "active" && <div className="card-actions danger-zone">
      <p className="subtle-note">{t("Archiving stops collecting this network's data. Its history and audit record are kept.")}</p>
      <button className="button danger" onClick={onArchive}>{t("Archive network")}</button>
    </div>}
  </Panel>;
}

function NetworkPageBody() {
  const { t } = useI18n();
  const params = useParams<{ id: string }>();
  const id = params.id;
  const router = useRouter();
  const pathname = usePathname();
  const search = useSearchParams();
  const requested = search.get("tab");
  const tab: Tab = isTab(requested) ? requested : "journey";
  const { network: current, select } = useCurrentNetwork();
  const detail = useNetworkDetail(id);
  const detection = useDetectionState(id);
  const overview = useControlOverview();
  const worker = overview.data?.workers.find(item => item.online) ?? overview.data?.workers[0];
  const actions = useNetworkActions();

  // Opening a network's page makes it the console's current network.
  useEffect(() => {
    if (detail.data?.status === "active" && current?.id !== id) select(id);
  }, [detail.data?.status, current?.id, id, select]);

  if (detail.isPending) return <Panel><LoadingSkeleton rows={6} /></Panel>;
  if (detail.isError) return <Panel><ErrorState message={detail.error.message} retry={() => detail.refetch()} /></Panel>;
  const network = detail.data;
  const source = SOURCES.find(item => item.kind === network.source_kind);
  const Icon = source?.icon;
  const mode = detection.data?.mode;
  const open = (next: Tab) => router.replace(next === "journey" ? pathname : `${pathname}?tab=${next}`, { scroll: false });

  return <div className="section-stack">
    <Link href="/networks" className="subtle-note back-link"><ArrowLeft size={14} className="flip-rtl" /> {t("All networks")}</Link>
    <section className="network-head">
      <span className="source-icon">{Icon && <Icon size={20} />}</span>
      <div className="grow">
        <h2 className="mono">{network.name}</h2>
        <p>{network.description || t(source?.title ?? network.source_kind)}</p>
      </div>
      {network.status === "archived" && <span className="badge status-cancelled">{t("archived")}</span>}
      {mode && <span className={`badge mode-${mode}`} title={t(mode)}>{t(MODE_LABELS[mode])}</span>}
    </section>
    <div className="tabs" role="tablist" aria-label={t("Network sections")}>
      {TABS.map(item => <button key={item.key} type="button" role="tab" id={`tab-${item.key}`} aria-selected={tab === item.key} aria-controls={`panel-${item.key}`} className={tab === item.key ? "active" : ""} onClick={() => open(item.key)}>{t(item.label)}</button>)}
    </div>
    <div role="tabpanel" id={`panel-${tab}`} aria-labelledby={`tab-${tab}`} className="section-stack">
      {tab === "journey" && <>
        <JourneyPanel networkId={id} />
        <LifecyclePanel networkId={id} title={t("Details and other actions")} />
      </>}
      {tab === "sensors" && <>
        <NetworkCard network={network} worker={worker} linked={false} onAction={action => actions.request(network, action)} />
        <JobsPanel title={t("Sensor jobs")} kinds={["start_sensor", "stop_sensor"]} networkId={id} />
      </>}
      {tab === "incidents" && <IncidentsPanel networkId={id} />}
      {tab === "activity" && <JobsPanel title={t("Detection lifecycle jobs")} kinds={LIFECYCLE_JOBS} networkId={id} emptyHint={t("Training, calibration and mode changes of this network appear here.")} />}
      {tab === "settings" && <SettingsTab network={network} onArchive={() => actions.request(network, "archive")} />}
    </div>
    {actions.dialog}
  </div>;
}

export default function NetworkPage() {
  return <Suspense fallback={<Panel><LoadingSkeleton rows={6} /></Panel>}><NetworkPageBody /></Suspense>;
}
