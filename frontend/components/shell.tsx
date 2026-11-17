"use client";

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Activity, Bot, Brain, ChevronDown, ClipboardList, FlaskConical, Gauge, Languages, LayoutDashboard, LogOut, Menu, Moon, Network, Radio, ScanSearch, Server, Settings, ShieldCheck, Sun, Workflow, X } from "lucide-react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import { useAuth } from "@/components/auth-provider";
import { useTheme } from "@/components/theme-provider";
import { ErrorState, HealthIndicator, LoadingPage } from "@/components/ui";
import { NetworkBar } from "@/features/networks/network-bar";
import { NetworkProvider } from "@/features/networks/network-context";
import { WorkspaceGate, WorkspaceProvider } from "@/features/workspaces/workspace-provider";
import { WorkspaceSwitcher } from "@/features/workspaces/workspace-switcher";
import { api } from "@/lib/api";
import { config, configured } from "@/lib/config";
import { useI18n } from "@/lib/i18n";
import { useViewMode, ViewModeProvider } from "@/lib/view-mode";
import type { SystemStatus } from "@/types/operator";

type NavItem = { href: string; label: string; icon: typeof Network; also?: string[] };
type NavGroup = { heading: string | null; collapsible?: boolean; items: NavItem[] };

/** Organised around the operator's work: the networks first, then alerts, response, the system. */
const groups: NavGroup[] = [
  { heading: null, items: [
    { href: "/", label: "Overview", icon: LayoutDashboard },
    { href: "/networks", label: "Networks", icon: Network, also: ["/setup", "/lifecycle"] },
  ] },
  { heading: "ALERTS", items: [
    { href: "/threats", label: "Threats", icon: ScanSearch },
    { href: "/detections", label: "Detections", icon: Gauge },
    { href: "/events", label: "Live events", icon: Radio },
  ] },
  { heading: "RESPONSE", items: [
    { href: "/responses", label: "Responses", icon: Activity },
    { href: "/memory", label: "Immune memory", icon: Brain },
  ] },
  { heading: "SYSTEM", collapsible: true, items: [
    { href: "/models", label: "Models", icon: Workflow },
    { href: "/training", label: "Training", icon: FlaskConical },
    { href: "/operations", label: "Operations", icon: Server },
    { href: "/agents", label: "Agents", icon: Bot },
    { href: "/audit", label: "Audit log", icon: ClipboardList },
  ] },
];

const SYSTEM_OPEN_KEY = "adis-nav-system";

function isActive(item: NavItem, pathname: string): boolean {
  if (item.href === "/") return pathname === "/";
  return [item.href, ...(item.also ?? [])].some(prefix => pathname === prefix || pathname.startsWith(`${prefix}/`));
}

/** One sidebar link. */
function NavLink({ item, pathname, onNavigate }: { item: NavItem; pathname: string; onNavigate: () => void }) {
  const { t } = useI18n();
  const active = isActive(item, pathname);
  const Icon = item.icon;
  return <Link href={item.href} onClick={onNavigate} className={`nav-link ${active ? "active" : ""}`} aria-current={active ? "page" : undefined}><Icon size={18} /><span>{t(item.label)}</span>{active && <i />}</Link>;
}

/** The sidebar: main groups always open, the system group folded until needed. */
function SidebarNav({ pathname, onNavigate }: { pathname: string; onNavigate: () => void }) {
  const { t } = useI18n();
  const [systemOpen, setSystemOpen] = useState(false);
  useEffect(() => {
    try { setSystemOpen(localStorage.getItem(SYSTEM_OPEN_KEY) === "1"); } catch { /* folded by default */ }
  }, []);
  const toggle = () => {
    const next = !systemOpen;
    setSystemOpen(next);
    try { localStorage.setItem(SYSTEM_OPEN_KEY, next ? "1" : "0"); } catch { /* not persisted */ }
  };
  return <nav aria-label={t("Main navigation")} className="nav-groups">
    {groups.map(group => {
      const key = group.heading ?? "main";
      // A folded group still opens on its own pages so the current page stays visible.
      const open = !group.collapsible || systemOpen || group.items.some(item => isActive(item, pathname));
      return <div key={key}>
        {group.heading && (group.collapsible
          ? <button type="button" className="nav-heading nav-toggle" aria-expanded={open} aria-controls={`nav-${key}`} onClick={toggle}>{t(group.heading)}<ChevronDown size={13} className={open ? "open" : ""} aria-hidden /></button>
          : <p className="nav-heading">{t(group.heading)}</p>)}
        {open && <div className="nav-links" id={`nav-${key}`}>{group.items.map(item => <NavLink key={item.href} item={item} pathname={pathname} onNavigate={onNavigate} />)}</div>}
      </div>;
    })}
    <div className="nav-links nav-settings"><NavLink item={{ href: "/settings", label: "Settings", icon: Settings }} pathname={pathname} onNavigate={onNavigate} /></div>
  </nav>;
}

const titles: Record<string, { title: string; subtitle: string }> = {
  "/": { title: "Security overview", subtitle: "Operational posture and current activity" },
  "/events": { title: "Security events", subtitle: "Live telemetry and searchable history" },
  "/detections": { title: "Detections", subtitle: "Fused anomaly results from the detector ensemble" },
  "/lifecycle": { title: "Detection lifecycle", subtitle: "Learning, shadow and enforcing per network, its gates and incidents" },
  "/threats": { title: "Threats", subtitle: "Investigate open and historical incidents" },
  "/memory": { title: "Immune memory", subtitle: "Learned behavior fingerprints and known threats" },
  "/models": { title: "Model registry", subtitle: "Deployed detectors and measured versions" },
  "/training": { title: "Training", subtitle: "Train detectors and baselines on this network's own telemetry" },
  "/networks": { title: "Networks & sensors", subtitle: "Connect the networks you monitor and run their sensors" },
  "/agents": { title: "Agents", subtitle: "Telemetry collectors and last contact" },
  "/operations": { title: "Operations", subtitle: "Pipeline services, control worker and every control job" },
  "/responses": { title: "Responses", subtitle: "Recommendations, approvals and outcomes" },
  "/audit": { title: "Audit log", subtitle: "Read-only accountability record" },
  "/settings": { title: "Settings", subtitle: "Language, display, your workspace and access" },
  "/setup": { title: "Set up a network", subtitle: "Connect a network, start its sensor and check that its data arrives" },
};

/** Simple (plain words, the next step only) or advanced (every detail and job). */
function ViewToggle() {
  const { t } = useI18n();
  const { advanced, setAdvanced } = useViewMode();
  return <div className="segmented view-toggle" role="radiogroup" aria-label={t("View")}>
    <button type="button" role="radio" aria-checked={!advanced} className={!advanced ? "active" : ""} onClick={() => setAdvanced(false)}>{t("Simple")}</button>
    <button type="button" role="radio" aria-checked={advanced} className={advanced ? "active" : ""} onClick={() => setAdvanced(true)}>{t("Advanced")}</button>
  </div>;
}

function pageTitle(pathname: string): { title: string; subtitle: string } {
  if (pathname.startsWith("/threats/")) return { title: "Threat investigation", subtitle: "Evidence, policy and response lineage" };
  if (/^\/networks\/[^/]+$/.test(pathname)) return { title: "Network", subtitle: "Its protection journey, sensors, incidents and settings" };
  return titles[pathname] ?? titles["/"];
}

export function AppShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const router = useRouter();
  const queryClient = useQueryClient();
  const { session, operator, loading, error, signOut } = useAuth();
  const { theme, toggle } = useTheme();
  const { t, locale, setLocale } = useI18n();
  const [mobile, setMobile] = useState(false);
  const [profile, setProfile] = useState(false);
  const status = useQuery({ queryKey: ["status"], queryFn: () => api<SystemStatus>("/status"), enabled: Boolean(operator), refetchInterval: 30000 });
  const page = pageTitle(pathname);

  useEffect(() => { if (!loading && !session) router.replace("/login"); }, [loading, session, router]);

  if (!configured()) return <div className="center-page"><ErrorState message={t("Set NEXT_PUBLIC_SUPABASE_URL, NEXT_PUBLIC_SUPABASE_ANON_KEY and NEXT_PUBLIC_OPERATOR_API_URL.")} /></div>;
  if (loading) return <div className="center-page"><LoadingPage /></div>;
  if (!session) return <div className="center-page"><LoadingPage /></div>;
  if (error || !operator) return <div className="center-page"><ErrorState message={error ?? t("Operator access is not provisioned.")} retry={() => queryClient.invalidateQueries({ queryKey: ["operator"] })} /><button className="button secondary" onClick={signOut}>{t("Sign out")}</button></div>;

  return <WorkspaceProvider><NetworkProvider><ViewModeProvider><div className="app-shell">
    <aside className={`sidebar ${mobile ? "sidebar-open" : ""}`}>
      <div className="sidebar-top"><Link href="/" className="brand" onClick={() => setMobile(false)}><span className="brand-icon"><ShieldCheck size={23} /></span><span><strong>ADIS</strong><small>{t("SECURITY OPERATIONS")}</small></span></Link><button className="icon-button mobile-only" aria-label={t("Close navigation")} onClick={() => setMobile(false)}><X size={19} /></button></div>
      <WorkspaceSwitcher />
      <SidebarNav pathname={pathname} onNavigate={() => setMobile(false)} />
      <div className="sidebar-bottom"><div className="sidebar-system"><span className="pulse" /> {t("SYSTEM STATUS")} <strong>{status.data?.database === "healthy" ? t("ONLINE") : status.isError ? t("UNKNOWN") : t("CHECKING")}</strong></div><p>{t("ADIS operator console")}<br />{t("Authorized personnel only")}</p></div>
    </aside>
    {mobile && <button className="mobile-scrim" aria-label={t("Close navigation")} onClick={() => setMobile(false)} />}
    <div className="main-area">
      <header className="topbar"><div className="topbar-left"><button className="icon-button mobile-only" aria-label={t("Open navigation")} onClick={() => setMobile(true)}><Menu size={20} /></button><span className="breadcrumb">{t("OPERATIONS")} <span>/</span> {t(page.title).toUpperCase()}</span><NetworkBar />{config.demoMode && <span className="badge severity-medium">{t("LOCAL DEMO")}</span>}</div><div className="topbar-right"><div className="top-status"><HealthIndicator label="API" value={status.isError ? "unavailable" : status.data?.api ?? "unknown"} /><HealthIndicator label="DB" value={status.isError ? "unknown" : status.data?.database ?? "unknown"} /></div><ViewToggle /><button className="lang-button" aria-label={t("Switch language")} title={t("Switch language")} onClick={() => setLocale(locale === "ar" ? "en" : "ar")}><Languages size={16} /> {locale === "ar" ? "English" : "العربية"}</button><button className="icon-button" aria-label={t("Toggle theme")} onClick={toggle}>{theme === "dark" ? <Sun size={19} /> : <Moon size={19} />}</button><div className="profile-wrap"><button className="profile-button" onClick={() => setProfile(!profile)} aria-expanded={profile}><span className="avatar">{operator.role.slice(0, 1).toUpperCase()}</span><span className="profile-copy"><strong>{operator.role}</strong><small>{operator.id.slice(0, 8)}</small></span><ChevronDown size={15} /></button>{profile && <div className="profile-menu"><button onClick={async () => { await signOut(); router.replace("/login"); }}><LogOut size={16} /> {t("Sign out")}</button></div>}</div></div></header>
      <main className="content"><div className="page-heading"><div><p className="eyebrow">ADIS / {t(page.title).toUpperCase()}</p><h1>{t(page.title)}</h1><p>{t(page.subtitle)}</p></div></div><WorkspaceGate>{children}</WorkspaceGate></main>
    </div>
  </div></ViewModeProvider></NetworkProvider></WorkspaceProvider>;
}
