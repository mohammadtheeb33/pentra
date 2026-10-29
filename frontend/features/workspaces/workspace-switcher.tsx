"use client";

import { Building2, FlaskConical, UserRound } from "lucide-react";
import { useI18n } from "@/lib/i18n";
import { useWorkspace, workspaceLabel } from "@/features/workspaces/workspace-provider";
import type { WorkspaceKind } from "@/types/operator";

const ICONS: Record<WorkspaceKind, typeof UserRound> = { personal: UserRound, shared: Building2, lab: FlaskConical };

/** Which workspace's networks and telemetry the console shows. */
export function WorkspaceSwitcher() {
  const { t } = useI18n();
  const { workspace, workspaces, switchTo } = useWorkspace();
  if (!workspace) return null;
  const Icon = ICONS[workspace.kind];
  return <div className="workspace-switcher">
    <span className="workspace-icon"><Icon size={16} /></span>
    <label className="grow">
      <small>{t("WORKSPACE")}</small>
      {workspaces.length > 1
        ? <select aria-label={t("Workspace")} value={workspace.id} onChange={event => switchTo(event.target.value)}>
          {workspaces.map(item => <option key={item.id} value={item.id}>{workspaceLabel(item, t)}</option>)}
        </select>
        : <strong>{workspaceLabel(workspace, t)}</strong>}
    </label>
  </div>;
}
