import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { DYNAMIC_KEYS } from "@/lib/i18n-keys";
import { translate } from "@/lib/i18n";
import { ar } from "@/lib/messages-ar";

const ROOT = join(__dirname, "..");

function sources(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap(entry => {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) return entry.name === "node_modules" || entry.name.startsWith(".") ? [] : sources(full);
    return /\.tsx?$/.test(entry.name) && !entry.name.includes(".test.") ? [full] : [];
  });
}

/** Every key the console translates: t("...") literals and the labels of lookup tables. */
function usedKeys(): Set<string> {
  const keys = new Set<string>(DYNAMIC_KEYS);
  for (const file of ["app", "components", "features", "lib"].flatMap(dir => sources(join(ROOT, dir)))) {
    if (file.endsWith("messages-ar.ts") || file.endsWith("i18n-keys.ts")) continue;
    const text = readFileSync(file, "utf8");
    for (const match of text.matchAll(/\bt\(("(?:[^"\\]|\\.)*")/g)) keys.add(JSON.parse(match[1]) as string);
    for (const match of text.matchAll(/\b(?:label|title|subtitle|body|gives|needs|role|heading): ("(?:[^"\\]|\\.)*")/g)) keys.add(JSON.parse(match[1]) as string);
    // Lookup tables written one entry per line: key: "Visible text",
    for (const match of text.matchAll(/^\s+(?:"[\w-]+"|\w+): ("[A-Z](?:[^"\\]|\\.)*"),?\s*$/gm)) keys.add(JSON.parse(match[1]) as string);
  }
  return keys;
}

const placeholders = (text: string) => [...text.matchAll(/\{(\w+)\}/g)].map(match => match[1]).sort();

describe("Arabic interface", () => {
  it("translates every key the console uses", () => {
    const missing = [...usedKeys()].filter(key => /[A-Za-z]/.test(key) && !(key in ar));
    expect(missing).toEqual([]);
  });

  it("keeps every placeholder of the English text", () => {
    const broken = Object.entries(ar).filter(([key, value]) => placeholders(key).join() !== placeholders(value).join());
    expect(broken).toEqual([]);
  });

  it("falls back to English and fills placeholders", () => {
    expect(translate("ar", "Page {page}", { page: 3 })).toBe("الصفحة 3");
    expect(translate("en", "Page {page}", { page: 3 })).toBe("Page 3");
    expect(translate("ar", "not in the dictionary")).toBe("not in the dictionary");
    expect(translate("en", "{missing} stays", {})).toBe("{missing} stays");
  });
});
