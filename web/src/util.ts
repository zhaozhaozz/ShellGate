export function fmtTime(s?: string): string {
  if (!s) return "-";
  const d = new Date(s);
  if (isNaN(d.getTime()) || d.getFullYear() < 2) return "-";
  return d.toLocaleString("zh-CN", { hour12: false });
}
export function fmtClock(s?: string): string {
  if (!s) return "-";
  const d = new Date(s);
  if (isNaN(d.getTime())) return "-";
  return d.toLocaleTimeString("zh-CN", { hour12: false });
}
export function timeAgo(s?: string): string {
  if (!s) return "从未";
  const diff = (Date.now() - new Date(s).getTime()) / 1000;
  if (diff < 60) return "刚刚";
  if (diff < 3600) return `${Math.floor(diff / 60)} 分钟前`;
  if (diff < 86400) return `${Math.floor(diff / 3600)} 小时前`;
  return `${Math.floor(diff / 86400)} 天前`;
}
export function remaining(s?: string): string {
  if (!s) return "长期";
  const diff = (new Date(s).getTime() - Date.now()) / 1000;
  if (diff <= 0) return "已过期";
  if (diff < 60) return `剩余 ${Math.floor(diff)} 秒`;
  if (diff < 3600) return `剩余 ${Math.floor(diff / 60)} 分 ${Math.floor(diff % 60)} 秒`;
  if (diff < 86400) return `剩余 ${Math.floor(diff / 3600)} 小时 ${Math.floor((diff % 3600) / 60)} 分钟`;
  return `剩余 ${Math.floor(diff / 86400)} 天`;
}
export function fmtDuration(sec: number): string {
  if (!sec) return "-";
  if (sec < 60) return `${sec} 秒`;
  if (sec < 3600) return `${Math.round(sec / 60)} 分钟`;
  if (sec < 86400) return `${Math.round(sec / 360) / 10} 小时`;
  return `${Math.round(sec / 8640) / 10} 天`;
}
export function elapsed(a?: string, b?: string): string {
  if (!a) return "";
  const end = b ? new Date(b).getTime() : Date.now();
  const ms = end - new Date(a).getTime();
  if (ms < 0) return "";
  if (ms < 1000) return `${ms} ms`;
  if (ms < 60000) return `${(ms / 1000).toFixed(1)} s`;
  return `${Math.floor(ms / 60000)} 分 ${Math.floor((ms % 60000) / 1000)} 秒`;
}
export function fmtBytes(n: number): string {
  if (!n) return "0 B";
  const u = ["B", "KB", "MB", "GB"];
  let i = 0; let v = n;
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return `${v < 10 ? v.toFixed(1) : Math.round(v)} ${u[i]}`;
}
export async function copy(text: string): Promise<boolean> {
  try { await navigator.clipboard.writeText(text); return true; } catch {
    const ta = document.createElement("textarea");
    ta.value = text; document.body.appendChild(ta); ta.select();
    const ok = document.execCommand("copy"); ta.remove(); return ok;
  }
}
export function errMsg(e: unknown): string { return e instanceof Error ? e.message : String(e); }

export function truncate(s: string, n = 120): string { return s.length > n ? s.slice(0, n) + "…" : s; }

// parseEnvLines turns "KEY=VALUE" lines into a map, ignoring blanks and comments.
export function parseEnvLines(text: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const raw of text.split("\n")) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    const i = line.indexOf("=");
    if (i <= 0) throw new Error(`环境变量格式应为 KEY=VALUE：${line}`);
    out[line.slice(0, i).trim()] = line.slice(i + 1);
  }
  return out;
}
export function envToLines(env?: Record<string, string>): string {
  return Object.entries(env ?? {}).map(([k, v]) => `${k}=${v}`).join("\n");
}
