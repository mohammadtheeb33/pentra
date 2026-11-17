export const config = {
  supabaseUrl: process.env.NEXT_PUBLIC_SUPABASE_URL ?? "",
  supabaseAnonKey: process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY ?? "",
  apiUrl: process.env.NEXT_PUBLIC_OPERATOR_API_URL ?? "",
  demoMode: process.env.NEXT_PUBLIC_DEMO_MODE === "true",
  /**
   * Days of silent monitoring before calibration, for the console's time estimate only; the
   * server enforces its own DETECTION_CALIBRATION_MIN_DAYS. Keep the two equal.
   */
  calibrationMinDays: positive(process.env.NEXT_PUBLIC_DETECTION_CALIBRATION_MIN_DAYS, 2),
};

function positive(value: string | undefined, fallback: number): number {
  const parsed = Number(value);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback;
}

export function configured(): boolean {
  return Boolean(config.supabaseUrl && config.supabaseAnonKey && config.apiUrl);
}
