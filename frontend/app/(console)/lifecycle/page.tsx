"use client";

import { useRouter } from "next/navigation";
import { useEffect } from "react";
import { EmptyState, ErrorState, LoadingSkeleton, Panel } from "@/components/ui";
import { JobsPanel } from "@/features/control/jobs";
import { useActiveNetworks, useCurrentNetwork } from "@/features/networks/network-context";
import { useI18n } from "@/lib/i18n";

const LIFECYCLE_JOBS = [
  "train_network_detectors", "calibrate_network_fusion", "activate_detector_bundle", "start_detection_test",
  "evaluate_detection_gates", "set_detection_mode", "monitor_detection", "train_known_threat",
] as const;

/**
 * The detection lifecycle now lives on each network's Journey tab; this address keeps old
 * links working by opening the current network there.
 */
export default function LifecyclePage() {
  const { t } = useI18n();
  const router = useRouter();
  const networks = useActiveNetworks();
  const { network } = useCurrentNetwork();
  useEffect(() => {
    if (network) router.replace(`/networks/${network.id}`);
  }, [network, router]);
  if (networks.isPending || network) return <Panel><LoadingSkeleton rows={4} /></Panel>;
  if (networks.isError) return <Panel><ErrorState message={networks.error.message} retry={() => networks.refetch()} /></Panel>;
  return <div className="section-stack">
    <Panel><EmptyState title={t("No networks connected yet")} description={t("Connect a network on the Networks page; its detection lifecycle starts with learning.")} /></Panel>
    <JobsPanel title={t("Detection lifecycle jobs")} kinds={[...LIFECYCLE_JOBS]} />
  </div>;
}
