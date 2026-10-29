/**
 * The workspace this browser works in. Every API request names it (`X-ADIS-Workspace`) so
 * the server returns only that workspace's networks and telemetry. Stored per browser;
 * the server still checks membership on every request.
 */

const KEY = "adis-workspace";
export const WORKSPACE_HEADER = "X-ADIS-Workspace";

export function activeWorkspace(): string | null {
  try {
    return typeof window === "undefined" ? null : window.localStorage.getItem(KEY);
  } catch {
    return null;
  }
}

export function storeWorkspace(id: string | null): void {
  try {
    if (id) window.localStorage.setItem(KEY, id);
    else window.localStorage.removeItem(KEY);
  } catch {
    // Storage blocked: requests fall back to the personal workspace.
  }
}
