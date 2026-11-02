import { useEffect, useState } from "react";
import { NavLink, Outlet } from "react-router-dom";
import { get, post } from "../api";
import { useEvents } from "../events";
import type { Op } from "../types";

// Navigation groups; each item is [path, Chinese label (primary), English name (secondary)].
const NAV: { group: string; items: [string, string, string][] }[] = [
  { group: "工作", items: [["/sessions", "会话", "Sessions"], ["/approvals", "待审批", "Approvals"]] },
  { group: "访问控制", items: [["/grants", "授权", "Grants"], ["/policy", "策略", "Policy"], ["/keys", "密钥", "Keys"]] },
  { group: "系统", items: [["/audit", "审计", "Audit"], ["/settings", "设置", "Settings"]] },
];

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
          {NAV.map(({ group, items }) => (
            <div className="nav-group" key={group}>
              <div className="nav-title">{group}</div>
              {items.map(([to, zh, en]) => (
                <NavLink key={to} to={to}>
                  <span className="zh">{zh}</span><span className="en">{en}</span>
                  {to === "/approvals" && pending > 0 && <span className="nav-badge">{pending}</span>}
                </NavLink>
              ))}
            </div>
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
