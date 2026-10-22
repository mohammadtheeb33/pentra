"use client";

import { createContext, useContext, useEffect, useState } from "react";

type Theme = "dark" | "light";
const ThemeContext = createContext<{
  theme: Theme;
  toggle: () => void;
  utc: boolean;
  setUtc: (value: boolean) => void;
}>({ theme: "dark", toggle: () => {}, utc: false, setUtc: () => {} });

export function ThemeProvider({ children }: { children: React.ReactNode }) {
  const [theme, setTheme] = useState<Theme>("dark");
  const [utc, setUtc] = useState(false);
  useEffect(() => {
    const stored = localStorage.getItem("adis-theme");
    if (stored === "dark" || stored === "light") setTheme(stored);
    setUtc(localStorage.getItem("adis-utc") === "true");
  }, []);
  useEffect(() => { document.documentElement.dataset.theme = theme; localStorage.setItem("adis-theme", theme); }, [theme]);
  useEffect(() => { localStorage.setItem("adis-utc", String(utc)); }, [utc]);
  return <ThemeContext.Provider value={{ theme, toggle: () => setTheme(theme === "dark" ? "light" : "dark"), utc, setUtc }}>{children}</ThemeContext.Provider>;
}

export const useTheme = () => useContext(ThemeContext);
