"use client";

import { useTheme } from "@/components/theme-provider";
import type { DetectionLevel, Severity } from "@/types/operator";

/** Chart ink per theme; mirrors the surface tokens in app/globals.css. */
const palettes = {
  dark: {
    series: "#41d5c0",
    seriesSoft: "rgba(65, 213, 192, .18)",
    secondary: "#8aa8f0",
    grid: "#24364a",
    axis: "#8fa1b7",
    tooltipBg: "#152337",
    tooltipBorder: "#33495f",
    text: "#e7edf5",
    cursor: "rgba(143, 161, 183, .12)",
  },
  light: {
    series: "#007f72",
    seriesSoft: "rgba(0, 127, 114, .14)",
    secondary: "#3f63c4",
    grid: "#e1e8ee",
    axis: "#64758a",
    tooltipBg: "#ffffff",
    tooltipBorder: "#d8e1e8",
    text: "#172334",
    cursor: "rgba(100, 117, 138, .1)",
  },
} as const;

/** Severity and detection-level colors are status colors: always shown with a text label. */
const levelColors = {
  dark: { critical: "#f0727a", high: "#f0a066", medium: "#e8c26a", low: "#5fd0b5", info: "#8fb0ec", none: "#6f8299", unleveled: "#53657a" },
  light: { critical: "#c8343f", high: "#c96a1f", medium: "#a8800f", low: "#14866f", info: "#3c66b8", none: "#8494a7", unleveled: "#a8b5c3" },
} as const;

export type LevelKey = Severity | DetectionLevel | "unleveled";

export function useChartTheme() {
  const { theme } = useTheme();
  const ink = palettes[theme];
  const levels = levelColors[theme];
  return {
    ...ink,
    level: (key: LevelKey) => levels[key],
    tooltip: {
      contentStyle: { background: ink.tooltipBg, border: `1px solid ${ink.tooltipBorder}`, borderRadius: 8, color: ink.text, fontSize: 12 },
      labelStyle: { color: ink.axis, marginBottom: 4 },
      itemStyle: { color: ink.text },
      cursor: { fill: ink.cursor },
    },
    tick: { fill: ink.axis, fontSize: 11 },
  };
}
