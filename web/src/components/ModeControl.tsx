import { useEffect, useState } from "react";
import { post } from "../api";
import type { Session } from "../types";
import { errMsg, remaining } from "../util";
import { MODE_HELP } from "./Bits";
import { useToast } from "./Toast";

const INTERACT_MINUTES = [["5", "5 分钟"], ["15", "15 分钟"], ["60", "1 小时"]] as const;

// ModeControl switches how agents are reviewed in this session: command mode
// (every command goes through the policy) or a time-limited interactive window
// in which agents holding the "interact" capability send raw keystrokes. Human
// input is not affected, so it sits in the agent panel next to the command rules.
export function ModeControl({ session, onSession, canInteract }: { session: Session; onSession: (s: Session) => void; canInteract: boolean }) {
  const toast = useToast();
  const [busy, setBusy] = useState(false);
  const [mins, setMins] = useState("15");
  const interactive = session.mode === "interactive";
  const [, tick] = useState(0);
  useEffect(() => {
    if (!interactive) return;
    const t = setInterval(() => tick((x) => x + 1), 1000);
    return () => clearInterval(t);
  }, [interactive]);

  const setMode = async (body: unknown, ok: string) => {
    setBusy(true);
    try { onSession(await post<Session>(`/api/sessions/${encodeURIComponent(session.id)}/mode`, body)); toast(ok); }
    catch (e) { toast(errMsg(e), "err"); } finally { setBusy(false); }
  };

  if (interactive) {
    return (
      <div className="mode-ctl interactive" title={MODE_HELP}>
        <div><b>交互模式（按键直通）</b>{session.interactive_until && <span className="note"> · {remaining(session.interactive_until)}</span>}</div>
        <div className="note">Agent 直接向终端发送按键，不逐条审核；到时自动回到命令模式。</div>
        <button className="btn sm" disabled={busy} onClick={() => setMode({ mode: "command" }, "已回到命令模式")}>结束交互模式</button>
      </div>
    );
  }
  return (
    <div className="mode-ctl" title={MODE_HELP}>
      <div><b>命令模式（按授权配置）</b><span className="note"> · 按各授权的执行策略处理，选「按策略」时使用下面的规则</span></div>
      <div className="inline">
        <button className="btn sm" disabled={busy || session.state !== "running" || !canInteract} onClick={() => setMode({ mode: "interactive", duration: Number(mins) * 60 }, "已开放交互模式")}
          title={canInteract ? undefined : "没有生效中的授权勾选「交互模式」，开放后 Agent 也无法发送按键"}>开放交互模式</button>
        <select value={mins} onChange={(e) => setMins(e.target.value)} disabled={busy || !canInteract}>
          {INTERACT_MINUTES.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
        </select>
      </div>
      <div className="note">用于 vim、y/N 确认等交互程序，期间按键不逐条审核。{!canInteract && "要开放，先在上面的授权里勾选「交互模式」。"}</div>
    </div>
  );
}
