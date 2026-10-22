"use client";

import { useAuth } from "@/components/auth-provider";
import { useTheme } from "@/components/theme-provider";
import { Panel } from "@/components/ui";

export default function SettingsPage() {
  const { operator } = useAuth();
  const { theme, toggle, utc, setUtc } = useTheme();
  return <div className="section-stack"><Panel title="Display preferences"><div className="list-rows"><div className="list-row"><div><strong>Appearance</strong><small>Saved in this browser only</small></div><button className="button secondary" onClick={toggle}>{theme === "dark" ? "Dark" : "Light"} theme · Change</button></div><div className="list-row"><div><strong>Timezone</strong><small>Stored timestamps stay UTC</small></div><button className="button secondary" onClick={() => setUtc(!utc)}>{utc ? "Show UTC" : "Show local"} · Change</button></div></div></Panel><Panel title="Your access"><div className="detail-grid"><div className="detail-item"><small>Subject</small><strong className="mono">{operator?.id ?? "—"}</strong></div><div className="detail-item"><small>Role</small><strong>{operator?.role ?? "—"}</strong></div><div className="detail-item"><small>Response permissions</small><strong>{operator?.permissions.join(", ") ?? "—"}</strong></div></div><p className="subtle-note">The operator API verifies identity and permissions for each request. This page does not expose server configuration or credentials.</p></Panel></div>;
}
