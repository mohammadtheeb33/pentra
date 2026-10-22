"use client";

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Activity, Bell, Bot, Brain, ChevronDown, ClipboardList, LayoutDashboard, LogOut, Menu, Moon, Radio, ScanSearch, Settings, ShieldCheck, Sun, Workflow, X } from "lucide-react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import { useAuth } from "@/components/auth-provider";
import { useTheme } from "@/components/theme-provider";
import { ErrorState, HealthIndicator, LoadingPage } from "@/components/ui";
import { api } from "@/lib/api";
import { config, configured } from "@/lib/config";
import type { SystemStatus } from "@/types/operator";

const nav = [
  { href: "/", label: "Overview", icon: LayoutDashboard },
  { href: "/events", label: "Live events", icon: Radio },
  { href: "/threats", label: "Threats", icon: ScanSearch },
  { href: "/memory", label: "Immune memory", icon: Brain },
  { href: "/models", label: "Models", icon: Workflow },
  { href: "/agents", label: "Agents", icon: Bot },
  { href: "/responses", label: "Responses", icon: Activity },
  { href: "/audit", label: "Audit log", icon: ClipboardList },
  { href: "/settings", label: "Settings", icon: Settings },
];

const titles: Record<string, { title: string; subtitle: string }> = {
  "/": { title: "Security overview", subtitle: "Operational posture and current activity" },
  "/events": { title: "Security events", subtitle: "Live telemetry and searchable history" },
  "/threats": { title: "Threats", subtitle: "Investigate open and historical incidents" },
  "/memory": { title: "Immune memory", subtitle: "Persisted threat recognition context" },
  "/models": { title: "Model registry", subtitle: "Deployed detectors and measured versions" },
  "/agents": { title: "Agents", subtitle: "Telemetry collectors and last contact" },
  "/responses": { title: "Responses", subtitle: "Recommendations, approvals and outcomes" },
  "/audit": { title: "Audit log", subtitle: "Read-only accountability record" },
  "/settings": { title: "Display settings", subtitle: "Local operator preferences" },
};

export function AppShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const router = useRouter();
  const queryClient = useQueryClient();
  const { session, operator, loading, error, signOut } = useAuth();
  const { theme, toggle } = useTheme();
  const [mobile, setMobile] = useState(false);
  const [profile, setProfile] = useState(false);
  const status = useQuery({ queryKey: ["status"], queryFn: () => api<SystemStatus>("/status"), enabled: Boolean(operator), refetchInterval: 30000 });
  const page = pathname.startsWith("/threats/") ? { title: "Threat investigation", subtitle: "Evidence, policy and response lineage" } : titles[pathname] ?? titles["/"];

  useEffect(() => { if (!loading && !session) router.replace("/login"); }, [loading, session, router]);

  if (!configured()) return <div className="center-page"><ErrorState message="Set NEXT_PUBLIC_SUPABASE_URL, NEXT_PUBLIC_SUPABASE_ANON_KEY and NEXT_PUBLIC_OPERATOR_API_URL." /></div>;
  if (loading) return <div className="center-page"><LoadingPage /></div>;
  if (!session) return <div className="center-page"><LoadingPage /></div>;
  if (error || !operator) return <div className="center-page"><ErrorState message={error ?? "Operator access is not provisioned."} retry={() => queryClient.invalidateQueries({ queryKey: ["operator"] })} /><button className="button secondary" onClick={signOut}>Sign out</button></div>;

  return <div className="app-shell">
    <aside className={`sidebar ${mobile ? "sidebar-open" : ""}`}>
      <div className="sidebar-top"><Link href="/" className="brand" onClick={() => setMobile(false)}><span className="brand-icon"><ShieldCheck size={23} /></span><span><strong>ADIS</strong><small>SECURITY OPERATIONS</small></span></Link><button className="icon-button mobile-only" aria-label="Close navigation" onClick={() => setMobile(false)}><X size={19} /></button></div>
      <p className="nav-heading">WORKSPACE</p>
      <nav aria-label="Main navigation" className="nav-links">{nav.map(item => { const active = item.href === "/" ? pathname === "/" : pathname.startsWith(item.href); const Icon = item.icon; return <Link key={item.href} href={item.href} onClick={() => setMobile(false)} className={`nav-link ${active ? "active" : ""}`}><Icon size={18} /><span>{item.label}</span>{active && <i />}</Link>; })}</nav>
      <div className="sidebar-bottom"><div className="sidebar-system"><span className="pulse" /> SYSTEM STATUS <strong>{status.data?.database === "healthy" ? "ONLINE" : status.isError ? "UNKNOWN" : "CHECKING"}</strong></div><p>ADIS operator console<br />Authorized personnel only</p></div>
    </aside>
    {mobile && <button className="mobile-scrim" aria-label="Close navigation" onClick={() => setMobile(false)} />}
    <div className="main-area">
      <header className="topbar"><div className="topbar-left"><button className="icon-button mobile-only" aria-label="Open navigation" onClick={() => setMobile(true)}><Menu size={20} /></button><span className="breadcrumb">OPERATIONS <span>/</span> {page.title.toUpperCase()}</span>{config.demoMode && <span className="badge severity-medium">LOCAL DEMO</span>}</div><div className="topbar-right"><div className="top-status"><HealthIndicator label="API" value={status.isError ? "unavailable" : status.data?.api ?? "unknown"} /><HealthIndicator label="DB" value={status.isError ? "unknown" : status.data?.database ?? "unknown"} /></div><button className="icon-button" aria-label="Toggle theme" onClick={toggle}>{theme === "dark" ? <Sun size={19} /> : <Moon size={19} />}</button><div className="profile-wrap"><button className="profile-button" onClick={() => setProfile(!profile)} aria-expanded={profile}><span className="avatar">{operator.role.slice(0, 1).toUpperCase()}</span><span className="profile-copy"><strong>{operator.role}</strong><small>{operator.id.slice(0, 8)}</small></span><ChevronDown size={15} /></button>{profile && <div className="profile-menu"><button onClick={async () => { await signOut(); router.replace("/login"); }}><LogOut size={16} /> Sign out</button></div>}</div></div></header>
      <main className="content"><div className="page-heading"><div><p className="eyebrow">ADIS / {page.title.toUpperCase()}</p><h1>{page.title}</h1><p>{page.subtitle}</p></div><div className="page-heading-icon"><Bell size={20} /></div></div>{children}</main>
    </div>
  </div>;
}
