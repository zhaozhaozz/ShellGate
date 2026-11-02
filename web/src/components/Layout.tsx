import { useEffect, useState } from "react";
import { NavLink, Outlet } from "react-router-dom";
import { get, post } from "../api";
import { useEvents } from "../events";
import type { Op } from "../types";

// [path, Chinese label (primary), English name (secondary)]
const NAV = [
  ["/sessions", "会话", "Sessions"],
  ["/keys", "密钥", "Keys"],
  ["/approvals", "待审批", "Approvals"],
  ["/grants", "授权", "Grants"],
  ["/policy", "策略", "Policy"],
  ["/audit", "审计", "Audit"],
  ["/settings", "设置", "Settings"],
] as const;

export function Logo({ size = 26 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 32 32" aria-hidden="true">
      <rect width="32" height="32" rx="6" fill="#14213D" />
      <path d="M9 11l6 5-6 5M17 21h7" stroke="#F2C14E" strokeWidth="2.6" fill="none" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

export function Layout({ version, onLogout }: { version: string; onLogout: () => void }) {
  const [pending, setPending] = useState(0);
  const refresh = () => get<Op[]>("/api/approvals").then((xs) => setPending(xs.length)).catch(() => {});
  useEffect(() => { refresh(); }, []);
  useEvents(["op", "session"], refresh);

  return (
    <div className="shell">
      <aside className="sidebar">
        <div className="brand"><Logo /><span>ShellGate<small>Shared shell sessions for humans and agents</small></span></div>
        <nav className="nav">
          {NAV.map(([to, zh, en]) => (
            <NavLink key={to} to={to}>
              <span className="zh">{zh}</span><span className="en">{en}</span>
              {to === "/approvals" && pending > 0 && <span className="nav-badge">{pending}</span>}
            </NavLink>
          ))}
        </nav>
        <div className="sidebar-foot">
          <div>v{version}</div>
          <button onClick={async () => { try { await post("/api/logout"); } catch { /* ignore */ } onLogout(); }}>退出登录</button>
        </div>
      </aside>
      <main className="main"><Outlet /></main>
    </div>
  );
}
