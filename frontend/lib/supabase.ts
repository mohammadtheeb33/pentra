import { createClient, type SupabaseClient } from "@supabase/supabase-js";
import { config, configured } from "@/lib/config";

let client: SupabaseClient | null = null;

export function supabase(): SupabaseClient {
  if (!configured()) throw new Error("Operator console is not configured");
  client ??= createClient(config.supabaseUrl, config.supabaseAnonKey, {
    auth: { autoRefreshToken: true, persistSession: true, detectSessionInUrl: false },
  });
  return client;
}
