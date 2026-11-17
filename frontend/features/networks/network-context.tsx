"use client";

import { useQuery } from "@tanstack/react-query";
import { createContext, useCallback, useContext, useMemo, useState } from "react";
import { useWorkspace } from "@/features/workspaces/workspace-provider";
import { api } from "@/lib/api";
import { pickNetwork, storedNetwork, storeNetwork } from "@/lib/network-store";
import type { NetworkProfile, Page } from "@/types/operator";

/** The active networks of the workspace; one cached list shared by every page that needs it. */
export function useActiveNetworks(enabled = true) {
  return useQuery({
    queryKey: ["networks", "active"],
    queryFn: ({ signal }) => api<Page<NetworkProfile>>("/networks?size=100&status=active", { signal }),
    staleTime: 30000,
    enabled,
  });
}

interface NetworkState {
  /** The network the console is focused on (null while loading or without networks). */
  network: NetworkProfile | null;
  networks: NetworkProfile[];
  loading: boolean;
  select: (id: string) => void;
}

const NetworkContext = createContext<NetworkState | null>(null);

export function useCurrentNetwork(): NetworkState {
  const state = useContext(NetworkContext);
  if (!state) throw new Error("useCurrentNetwork must be used inside NetworkProvider");
  return state;
}

/** Remembers which network of the current workspace the operator works on. */
export function NetworkProvider({ children }: { children: React.ReactNode }) {
  const { workspace } = useWorkspace();
  // Only once the workspace is known: requests name it, and the list is cached per switch.
  const list = useActiveNetworks(Boolean(workspace));
  const [chosen, setChosen] = useState<Record<string, string>>({});
  const networks = useMemo(() => list.data?.items ?? [], [list.data]);
  const workspaceId = workspace?.id ?? "";
  const network = workspaceId ? pickNetwork(networks, chosen[workspaceId] ?? storedNetwork(workspaceId)) : null;

  const select = useCallback((id: string) => {
    if (!workspaceId) return;
    storeNetwork(workspaceId, id);
    setChosen(previous => ({ ...previous, [workspaceId]: id }));
  }, [workspaceId]);

  const loading = !workspace || list.isPending;
  const value = useMemo<NetworkState>(() => ({ network, networks, loading, select }), [network, networks, loading, select]);
  return <NetworkContext.Provider value={value}>{children}</NetworkContext.Provider>;
}
