"use client";

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { createContext, Fragment, useCallback, useContext, useMemo, useState } from "react";
import { ErrorState, LoadingPage } from "@/components/ui";
import { api } from "@/lib/api";
import { useI18n } from "@/lib/i18n";
import { activeWorkspace, storeWorkspace } from "@/lib/workspace-store";
import type { Workspace, WorkspaceList } from "@/types/operator";

/** Queries that do not depend on the workspace and survive a switch. */
const SHARED_QUERIES = new Set(["workspaces", "operator", "status"]);

interface WorkspaceState {
  workspace: Workspace | null;
  workspaces: Workspace[];
  platformAdmin: boolean;
  loading: boolean;
  error: string | null;
  switchTo: (id: string) => void;
  refresh: () => Promise<unknown>;
}

const WorkspaceContext = createContext<WorkspaceState | null>(null);

export function useWorkspace(): WorkspaceState {
  const state = useContext(WorkspaceContext);
  if (!state) throw new Error("useWorkspace must be used inside WorkspaceProvider");
  return state;
}

/** The operator's workspaces and the one this browser works in (personal by default). */
export function WorkspaceProvider({ children }: { children: React.ReactNode }) {
  const queryClient = useQueryClient();
  const list = useQuery({ queryKey: ["workspaces"], queryFn: ({ signal }) => api<WorkspaceList>("/workspaces", { signal }), staleTime: 60000 });
  const [chosen, setChosen] = useState<string | null>(() => activeWorkspace());
  const items = useMemo(() => list.data?.items ?? [], [list.data]);
  const workspace = items.find(item => item.id === chosen) ?? items.find(item => item.kind === "personal") ?? items[0] ?? null;
  // Requests read the stored id, so it must be current before any page query runs.
  if (workspace && activeWorkspace() !== workspace.id) storeWorkspace(workspace.id);

  const switchTo = useCallback((id: string) => {
    storeWorkspace(id);
    setChosen(id);
    queryClient.removeQueries({ predicate: query => !SHARED_QUERIES.has(String(query.queryKey[0])) });
  }, [queryClient]);

  const value = useMemo<WorkspaceState>(() => ({
    workspace,
    workspaces: items,
    platformAdmin: list.data?.platform_admin ?? false,
    loading: list.isPending,
    error: list.isError ? list.error.message : null,
    switchTo,
    refresh: () => list.refetch(),
  }), [workspace, items, list, switchTo]);

  return <WorkspaceContext.Provider value={value}>{children}</WorkspaceContext.Provider>;
}

/** Renders the page only once the workspace is known, and afresh after each switch. */
export function WorkspaceGate({ children }: { children: React.ReactNode }) {
  const { t } = useI18n();
  const { workspace, loading, error, refresh } = useWorkspace();
  if (loading) return <LoadingPage />;
  if (error || !workspace) return <ErrorState message={error ?? t("No workspace is available for this account.")} retry={() => void refresh()} />;
  return <Fragment key={workspace.id}>{children}</Fragment>;
}

/** A workspace's display name: the built-in ones are named by kind, in the UI language. */
export function workspaceLabel(workspace: Workspace, t: (key: string) => string): string {
  if (workspace.kind === "personal") return t("My workspace");
  if (workspace.kind === "lab") return t("Lab (replayed data)");
  return workspace.name;
}
