import { useEffect, useState } from "react";
import { NavLink, Outlet } from "react-router-dom";
import { get, post } from "../api";
import { useEvents } from "../events";
import type { Op } from "../types";

const NAV = [
  ["/sessions", "Sessions", "会话"],
  ["/connections", "Connections", "连接"],
  ["/keys", "Keys", "密钥"],
  ["/approvals", "Approvals", "待审批"],
  ["/grants", "Grants", "授权"],
  ["/policy", "Policy", "策略"],
  ["/audit", "Audit", "审计"],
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
          {NAV.map(([to, label, k]) => (
            <NavLink key={to} to={to}>
              <span className="k">{k}</span>{label}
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
