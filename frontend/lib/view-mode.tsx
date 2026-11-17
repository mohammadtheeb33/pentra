"use client";

import { createContext, useCallback, useContext, useEffect, useMemo, useState } from "react";

/**
 * Simple or advanced view. Simple speaks in the operator's words and hides identifiers, raw
 * parameters and every lifecycle job but the next one; advanced shows everything. A per-browser
 * display preference only: it never changes what the server allows.
 */
type ViewMode = { advanced: boolean; setAdvanced: (value: boolean) => void };

const KEY = "adis-view";
const ViewModeContext = createContext<ViewMode>({ advanced: false, setAdvanced: () => {} });

export function ViewModeProvider({ children }: { children: React.ReactNode }) {
  const [advanced, setState] = useState(false);
  useEffect(() => {
    try { setState(localStorage.getItem(KEY) === "advanced"); } catch { /* simple by default */ }
  }, []);
  const setAdvanced = useCallback((value: boolean) => {
    setState(value);
    try { localStorage.setItem(KEY, value ? "advanced" : "simple"); } catch { /* not persisted */ }
  }, []);
  const value = useMemo(() => ({ advanced, setAdvanced }), [advanced, setAdvanced]);
  return <ViewModeContext.Provider value={value}>{children}</ViewModeContext.Provider>;
}

export const useViewMode = (): ViewMode => useContext(ViewModeContext);
