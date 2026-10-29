"use client";

import { useAuth } from "@/components/auth-provider";
import { useTheme } from "@/components/theme-provider";
import { useI18n } from "@/lib/i18n";
import { Panel, Segmented } from "@/components/ui";
import { WorkspaceSettings } from "@/features/workspaces/workspace-settings";

export default function SettingsPage() {
  const { t, locale, setLocale } = useI18n();
  const { operator } = useAuth();
  const { theme, toggle, utc, setUtc } = useTheme();
  return <div className="section-stack"><Panel title={t("Display preferences")}><div className="list-rows"><div className="list-row"><div><strong>{t("Language")}</strong><small>{t("Arabic switches the whole console to right-to-left.")}</small></div><Segmented label={t("Language")} value={locale} options={[{ value: "en" as const, label: "English" }, { value: "ar" as const, label: "العربية" }]} onChange={setLocale} /></div><div className="list-row"><div><strong>{t("Appearance")}</strong><small>{t("Saved in this browser only")}</small></div><button className="button secondary" onClick={toggle}>{theme === "dark" ? t("Dark theme") : t("Light theme")} · {t("Change")}</button></div><div className="list-row"><div><strong>{t("Timezone")}</strong><small>{t("Stored timestamps stay UTC")}</small></div><button className="button secondary" onClick={() => setUtc(!utc)}>{utc ? t("Show UTC") : t("Show local")} · {t("Change")}</button></div></div></Panel><WorkspaceSettings /><Panel title={t("Your access")}><div className="detail-grid"><div className="detail-item"><small>{t("Subject")}</small><strong className="mono">{operator?.id ?? "—"}</strong></div><div className="detail-item"><small>{t("Role")}</small><strong>{operator?.role ?? "—"}</strong></div><div className="detail-item"><small>{t("Response permissions")}</small><strong>{operator?.permissions.join(", ") ?? "—"}</strong></div></div><p className="subtle-note">{t("The operator API verifies identity and permissions for each request. This page does not expose server configuration or credentials.")}</p></Panel></div>;
}
