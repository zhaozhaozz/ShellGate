import { useState } from "react";
import { post } from "../api";
import type { Session } from "../types";
import { errMsg } from "../util";
import { useToast } from "./Toast";

// ControlPanel holds the human-side controls. Three stop-like actions are kept
// visibly separate on purpose: pausing the agent (take control), interrupting
// the foreground program (Ctrl-C) and terminating the whole session. The live
// state itself (controller, mode, sensitive, busy) is shown once, in the
// status strip above the terminal, so this panel only holds the actions.
// How agents are reviewed (command / interactive mode) is agent access, not
// human control: see ModeControl in the agent panel.
export function ControlPanel({ session, onSession, onReconnect, onTerminate }: { session: Session; onSession: (s: Session) => void; onReconnect: () => void; onTerminate: () => void }) {
  const toast = useToast();
  const [busy, setBusy] = useState(false);

  const call = async (path: string, body?: unknown, okMsg?: string) => {
    setBusy(true);
    try {
      const r = await post<Session | null>(`/api/sessions/${encodeURIComponent(session.id)}/${path}`, body);
      if (r && typeof r === "object" && "id" in r) onSession(r);
      if (okMsg) toast(okMsg);
    } catch (e) { toast(errMsg(e), "err"); } finally { setBusy(false); }
  };

  const running = session.state === "running";
  const human = session.controller === "human";
  return (
    <div className="control">
      <div className="control-group">
        <h3>输入控制权</h3>
        {human
          ? <button className="btn" disabled={busy || !running || session.sensitive || session.active_grants === 0} title={session.active_grants === 0 ? "没有生效中的授权" : session.sensitive ? "请先结束敏感模式" : ""} onClick={() => call("control", { action: "release" }, "已交还给 Agent")}>交还给 Agent</button>
          : <button className="btn primary" disabled={busy} onClick={() => call("control", { action: "take" }, "已接管，Agent 输入已暂停")}>接管（暂停 Agent 输入）</button>}
        <span className="hint">接管后 Agent 的新输入会被拒绝，尚未执行的排队操作会被取消；正在执行的前台命令不受影响。</span>
      </div>

      <div className="control-group">
        <h3>敏感输入</h3>
        {session.sensitive
          ? <button className="btn" disabled={busy} onClick={() => call("sensitive", { on: false }, "已结束敏感模式")}>结束敏感模式</button>
          : <button className="btn danger" disabled={busy || !running} onClick={() => call("sensitive", { on: true }, "已进入敏感模式")}>进入敏感模式</button>}
        <span className="hint">敏感模式下输入输出不进入 Agent 输出流、日志和历史回放；只保护本服务的转发与记录，不保证目标程序不记录。</span>
      </div>

      <div className="control-group stops">
        <h3>停止</h3>
        <div className="inline">
          <button className="btn" disabled={busy || !running} onClick={() => call("interrupt", {}, "已发送 Ctrl-C")}>中断前台 (Ctrl-C)</button>
          {session.state === "disconnected" && <button className="btn primary" disabled={busy} onClick={onReconnect}>重新连接</button>}
          {session.state !== "terminated" && <button className="btn danger" disabled={busy} onClick={onTerminate}>终止会话</button>}
        </div>
        <span className="hint">中断只影响当前前台程序；终止会结束整个 Shell，授权仍保留，需要你重新连接后才能继续使用。</span>
      </div>
      {session.error && session.state !== "disconnected" && <div className="err">{session.error}</div>}
    </div>
  );
}
