import { config } from "@/lib/config";
import { supabase } from "@/lib/supabase";

export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
    this.name = "ApiError";
  }
}

const messages: Record<number, string> = {
  401: "Your session has expired. Sign in again.",
  403: "Your role does not allow this action.",
  404: "The requested record was not found.",
  409: "This record changed or the action is no longer available.",
  422: "The request contains invalid values.",
  429: "Too many requests. Wait a moment and retry.",
  500: "The service encountered an error.",
  503: "The service is temporarily unavailable.",
};

export function queryString(params: Record<string, string | number | boolean | undefined | null>): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== null && value !== "") search.set(key, String(value));
  }
  return search.toString();
}

export async function api<T>(
  path: string,
  options: { method?: "GET" | "POST"; body?: object; signal?: AbortSignal } = {},
): Promise<T> {
  const { data } = await supabase().auth.getSession();
  const token = data.session?.access_token;
  if (!token) throw new ApiError(401, messages[401]);
  const timeout = new AbortController();
  const timer = setTimeout(() => timeout.abort(), 12000);
  const onAbort = () => timeout.abort();
  options.signal?.addEventListener("abort", onAbort, { once: true });
  try {
    const response = await fetch(`${config.apiUrl}/api/v1/operator${path}`, {
      method: options.method ?? "GET",
      headers: {
        Authorization: `Bearer ${token}`,
        ...(options.body ? { "Content-Type": "application/json" } : {}),
      },
      body: options.body ? JSON.stringify(options.body) : undefined,
      signal: timeout.signal,
      cache: "no-store",
    });
    if (!response.ok) throw new ApiError(response.status, messages[response.status] ?? "Request failed.");
    return (await response.json()) as T;
  } catch (error) {
    if (error instanceof ApiError) throw error;
    if (timeout.signal.aborted && !options.signal?.aborted) throw new ApiError(0, "Request timed out. Retry.");
    if (options.signal?.aborted) throw error;
    throw new ApiError(0, "Network unavailable. Check your connection and retry.");
  } finally {
    clearTimeout(timer);
    options.signal?.removeEventListener("abort", onAbort);
  }
}
