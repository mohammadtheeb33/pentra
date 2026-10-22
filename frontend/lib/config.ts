export const config = {
  supabaseUrl: process.env.NEXT_PUBLIC_SUPABASE_URL ?? "",
  supabaseAnonKey: process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY ?? "",
  apiUrl: process.env.NEXT_PUBLIC_OPERATOR_API_URL ?? "",
  demoMode: process.env.NEXT_PUBLIC_DEMO_MODE === "true",
};

export function configured(): boolean {
  return Boolean(config.supabaseUrl && config.supabaseAnonKey && config.apiUrl);
}
