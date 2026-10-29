"use client";

import { useQuery, useQueryClient } from "@tanstack/react-query";
import type { Session } from "@supabase/supabase-js";
import { createContext, useContext, useEffect, useState } from "react";
import { api } from "@/lib/api";
import { configured } from "@/lib/config";
import { supabase } from "@/lib/supabase";
import type { Operator } from "@/types/operator";

type AuthContextValue = {
  session: Session | null;
  operator: Operator | null;
  loading: boolean;
  error: string | null;
  signOut: () => Promise<void>;
};

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [session, setSession] = useState<Session | null>(null);
  const [restoring, setRestoring] = useState(true);
  const queryClient = useQueryClient();

  useEffect(() => {
    if (!configured()) { setRestoring(false); return; }
    const client = supabase();
    let mounted = true;
    client.auth.getSession().then(({ data }) => {
      if (mounted) { setSession(data.session); setRestoring(false); }
    }).catch(() => { if (mounted) setRestoring(false); });
    let user = "";
    const { data: listener } = client.auth.onAuthStateChange((_event, next) => {
      setSession(next);
      // A refreshed token for the same operator keeps the page and its data; another
      // operator (or none) must not see the previous one's cached records.
      const nextUser = next?.user.id ?? "";
      if (nextUser !== user) queryClient.clear();
      user = nextUser;
    });
    return () => { mounted = false; listener.subscription.unsubscribe(); };
  }, [queryClient]);

  const operatorQuery = useQuery({
    queryKey: ["operator", session?.user.id],
    queryFn: () => api<Operator>("/me"),
    enabled: Boolean(session),
    retry: false,
  });

  const signOut = async () => {
    if (configured()) await supabase().auth.signOut();
    queryClient.clear();
    setSession(null);
  };

  return <AuthContext.Provider value={{
    session,
    operator: operatorQuery.data ?? null,
    loading: restoring || (Boolean(session) && operatorQuery.isPending),
    error: operatorQuery.error instanceof Error ? operatorQuery.error.message : null,
    signOut,
  }}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const context = useContext(AuthContext);
  if (!context) throw new Error("AuthProvider is missing");
  return context;
}
