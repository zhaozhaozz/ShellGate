import type { Meta } from "./types";

export class ApiError extends Error {
  constructor(public status: number, message: string, public code?: string, public body?: Record<string, unknown>) { super(message); }
}

// The human UI authenticates with the sg_session cookie only; a 401 from any
// protected endpoint means the session is gone, so the app falls back to Login.
async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = {};
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const res = await fetch(path, { method, headers, credentials: "same-origin", body: body !== undefined ? JSON.stringify(body) : undefined });
  const text = await res.text();
  let data: unknown = null;
  try { data = text ? JSON.parse(text) : null; } catch { data = { error: text }; }
  if (!res.ok) {
    if (res.status === 401 && path.startsWith("/api/") && path !== "/api/login") window.dispatchEvent(new Event("shellgate:unauthorized"));
    const d = data as { error?: string; code?: string } | null;
    throw new ApiError(res.status, d?.error ?? res.statusText, d?.code, d ?? undefined);
  }
  return data as T;
}

// Optional "remember password": the password is kept in this browser's
// localStorage (the user opts in on the login page) and replayed when the
// session cookie is missing or expired.
const PW_KEY = "shellgate_password";
export function savedPassword(): string {
  try { return localStorage.getItem(PW_KEY) ?? ""; } catch { return ""; }
}
export function savePassword(p: string) {
  try { p ? localStorage.setItem(PW_KEY, p) : localStorage.removeItem(PW_KEY); } catch { /* private mode */ }
}
// autoLogin replays the saved password once; a rejected password is forgotten.
export async function autoLogin(): Promise<boolean> {
  const p = savedPassword();
  if (!p) return false;
  try { await request("POST", "/api/login", { password: p }); return true; } catch { savePassword(""); return false; }
}

export const get = <T,>(p: string) => request<T>("GET", p);
export const post = <T,>(p: string, b?: unknown) => request<T>("POST", p, b ?? {});
export const put = <T,>(p: string, b: unknown) => request<T>("PUT", p, b);
export const patch = <T,>(p: string, b: unknown) => request<T>("PATCH", p, b);
export const del = <T,>(p: string) => request<T>("DELETE", p);

let metaCache: Promise<Meta> | null = null;
export function loadMeta(): Promise<Meta> {
  if (!metaCache) metaCache = get<Meta>("/api/meta");
  return metaCache;
}

export function wsUrl(path: string): string {
  const proto = location.protocol === "https:" ? "wss:" : "ws:";
  return `${proto}//${location.host}${path}`;
}
