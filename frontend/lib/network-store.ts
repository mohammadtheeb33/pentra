/**
 * The network this browser last worked on, per workspace. Only a navigation convenience:
 * pages still name the network in their URL and the server checks access on every request.
 */

const PREFIX = "adis-network:";

export function storedNetwork(workspaceId: string): string | null {
  try {
    return typeof window === "undefined" ? null : window.localStorage.getItem(PREFIX + workspaceId);
  } catch {
    return null;
  }
}

export function storeNetwork(workspaceId: string, networkId: string | null): void {
  try {
    if (networkId) window.localStorage.setItem(PREFIX + workspaceId, networkId);
    else window.localStorage.removeItem(PREFIX + workspaceId);
  } catch {
    // Storage blocked: the console falls back to the workspace's first network.
  }
}

/** The stored network if it is still listed, else the first one (null without networks). */
export function pickNetwork<T extends { id: string }>(networks: readonly T[], stored: string | null): T | null {
  return networks.find(network => network.id === stored) ?? networks[0] ?? null;
}
