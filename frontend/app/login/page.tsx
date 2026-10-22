"use client";

import { useRouter } from "next/navigation";
import { FormEvent, useEffect, useState } from "react";
import { ShieldCheck } from "lucide-react";
import { useAuth } from "@/components/auth-provider";
import { config, configured } from "@/lib/config";
import { supabase } from "@/lib/supabase";

export default function LoginPage() {
  const router = useRouter();
  const { operator } = useAuth();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  useEffect(() => { if (operator) router.replace("/"); }, [operator, router]);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true); setError(null);
    try {
      const result = await supabase().auth.signInWithPassword({ email, password });
      if (result.error) throw result.error;
      router.replace("/");
    } catch {
      setError("Sign in failed. Check your credentials and operator access.");
    } finally { setBusy(false); }
  }

  return <main className="login-page">
    <section className="login-aside">
      <div className="brand-mark"><ShieldCheck size={30} /> ADIS</div>
      <div>
        <p className="eyebrow">SECURITY OPERATIONS</p>
        <h1>Clarity across the defense chain.</h1>
        <p>Observe events, investigate threats, and review every defensive decision from one operator console.</p>
      </div>
      <p className="login-caption">Adaptive Digital Immune System · Authorized access only</p>
    </section>
    <section className="login-form-wrap">
      <div className="login-form-card">
        <p className="eyebrow">OPERATOR ACCESS</p>
        <h2>Sign in</h2>
        <p className="muted">{config.demoMode ? "Use the local demo account." : "Use your provisioned Supabase account."}</p>
        {!configured() ? <div className="notice error">Console configuration is missing. Set the public Supabase and operator API variables.</div> :
          <form onSubmit={submit} className="stack gap-4">
            <label>Email <input autoComplete="username" type="email" value={email} onChange={e => setEmail(e.target.value)} required /></label>
            <label>Password <input autoComplete="current-password" type="password" value={password} onChange={e => setPassword(e.target.value)} required /></label>
            {error && <div role="alert" className="notice error">{error}</div>}
            <button className="button primary full" disabled={busy} type="submit">{busy ? "Signing in…" : "Sign in"}</button>
          </form>}
        <p className="login-footnote">Access and permissions are verified by the ADIS operator API.</p>
      </div>
    </section>
  </main>;
}
