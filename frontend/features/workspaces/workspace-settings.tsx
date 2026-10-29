"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Plus, UserPlus } from "lucide-react";
import { useState } from "react";
import { EmptyState, ErrorState, LoadingSkeleton, Panel, TimestampDisplay } from "@/components/ui";
import { useWorkspace, workspaceLabel } from "@/features/workspaces/workspace-provider";
import { api } from "@/lib/api";
import { useI18n } from "@/lib/i18n";
import type { Role, Workspace, WorkspaceMember } from "@/types/operator";

const ROLES: Role[] = ["viewer", "analyst", "admin"];
const KIND_NOTES: Record<Workspace["kind"], string> = {
  personal: "Only you see this workspace's networks and their data.",
  shared: "Everyone listed below sees this workspace's networks and their data.",
  lab: "Replayed datasets and telemetry that no network claims. Platform administrators only.",
};

/** The current workspace: who sees it, adding team members, creating a team workspace. */
export function WorkspaceSettings() {
  const { t } = useI18n();
  const queryClient = useQueryClient();
  const { workspace, platformAdmin, switchTo } = useWorkspace();
  const [userId, setUserId] = useState("");
  const [role, setRole] = useState<Role>("viewer");
  const [teamName, setTeamName] = useState("");
  const members = useQuery({
    queryKey: ["workspace-members", workspace?.id],
    queryFn: ({ signal }) => api<{ items: WorkspaceMember[] }>(`/workspaces/${workspace?.id}/members`, { signal }),
    enabled: Boolean(workspace),
  });
  const addMember = useMutation({
    mutationFn: () => api(`/workspaces/${workspace?.id}/members`, { method: "POST", body: { user_id: userId.trim(), role } }),
    retry: false,
    onSuccess: async () => { setUserId(""); await queryClient.invalidateQueries({ queryKey: ["workspace-members"] }); },
  });
  const createTeam = useMutation({
    mutationFn: () => api<Workspace>("/workspaces", { method: "POST", body: { name: teamName.trim() } }),
    retry: false,
    onSuccess: async created => { setTeamName(""); await queryClient.invalidateQueries({ queryKey: ["workspaces"] }); switchTo(created.id); },
  });
  if (!workspace) return null;
  const canAdd = workspace.kind === "shared" && workspace.role === "admin";

  return <Panel title={t("Workspace")}>
    <div className="detail-grid">
      <div className="detail-item"><small>{t("Current workspace")}</small><strong>{workspaceLabel(workspace, t)}</strong></div>
      <div className="detail-item"><small>{t("Your role here")}</small><strong>{t(workspace.role)}</strong></div>
      <div className="detail-item"><small>{t("Networks")}</small><strong>{workspace.networks}</strong></div>
    </div>
    <p className="subtle-note">{t(KIND_NOTES[workspace.kind])}</p>
    <p className="eyebrow">{t("MEMBERS")}</p>
    {members.isPending ? <LoadingSkeleton rows={2} /> : members.isError ? <ErrorState message={members.error.message} retry={() => members.refetch()} /> : members.data.items.length
      ? <div className="list-rows">{members.data.items.map(member => <div key={member.user_id} className="list-row"><div><strong className="mono">{member.user_id}</strong><small>{member.you ? t("You") : t("Added by {actor}", { actor: member.added_by.slice(0, 8) })} · <TimestampDisplay value={member.created_at} /></small></div><span className="badge">{t(member.role)}</span></div>)}</div>
      : <EmptyState title={t("No members")} description={t("Nobody else sees this workspace.")} />}
    {canAdd && <form className="inline-form" onSubmit={event => { event.preventDefault(); addMember.mutate(); }}>
      <label className="form-field grow"><span>{t("Operator user id")}</span><input value={userId} onChange={event => setUserId(event.target.value)} placeholder="00000000-0000-0000-0000-000000000000" className="mono" /></label>
      <label className="form-field"><span>{t("Role")}</span><select value={role} onChange={event => setRole(event.target.value as Role)}>{ROLES.map(item => <option key={item} value={item}>{t(item)}</option>)}</select></label>
      <button className="button primary" disabled={!userId.trim() || addMember.isPending}><UserPlus size={15} /> {t("Add member")}</button>
    </form>}
    {addMember.error && <p className="notice error">{addMember.error.message}</p>}
    {workspace.kind === "personal" && <p className="subtle-note">{t("To share networks with your team, create a team workspace and add its members there.")}</p>}
    {platformAdmin && <form className="inline-form" onSubmit={event => { event.preventDefault(); createTeam.mutate(); }}>
      <label className="form-field grow"><span>{t("New team workspace")}</span><input value={teamName} maxLength={80} onChange={event => setTeamName(event.target.value)} placeholder={t("e.g. Office")} /></label>
      <button className="button secondary" disabled={!teamName.trim() || createTeam.isPending}><Plus size={15} /> {t("Create")}</button>
    </form>}
    {createTeam.error && <p className="notice error">{createTeam.error.message}</p>}
  </Panel>;
}
