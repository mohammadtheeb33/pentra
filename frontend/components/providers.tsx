"use client";

import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { useState } from "react";
import { AuthProvider } from "@/components/auth-provider";
import { ThemeProvider } from "@/components/theme-provider";
import { I18nProvider } from "@/lib/i18n";

export function Providers({ children }: { children: React.ReactNode }) {
  const [client] = useState(() => new QueryClient({
    defaultOptions: { queries: { retry: false, staleTime: 10000, refetchOnWindowFocus: false } },
  }));
  return (
    <QueryClientProvider client={client}>
      <I18nProvider><ThemeProvider><AuthProvider>{children}</AuthProvider></ThemeProvider></I18nProvider>
    </QueryClientProvider>
  );
}
