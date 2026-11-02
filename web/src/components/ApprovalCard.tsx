import { useState } from "react";
import { Link } from "react-router-dom";
import { categoryLabel, decisionSummary } from "../policy";
import type { Op } from "../types";
import { fmtDuration, fmtTime } from "../util";
import { OpKindLabel, OpStateBadge } from "./Bits";
import { TEMP_DURATIONS, useOpActions } from "./useOpActions";

// ApprovalCard shows one op that needs the human: a command / interactive
// request awaiting approval, or an assist request. Every action targets this
// exact op record; approval never applies to a different command.
export function ApprovalCard({ op, sessionName, showSession, onChanged }: { op: Op; sessionName?: string; showSession?: boolean; onChanged: (op: Op) => void }) {
  const { busy, act, sensitiveOn } = useOpActions(op, onChanged);
  const [tempDur, setTempDur] = useState("1800");

  const isAssist = op.kind === "assist";
  return (
    <div className={`approval ${isAssist ? "assist" : ""}`}>
      <div className="who">
        <span><b>{op.agent_name}</b> <span className="muted">·</span> <OpKindLabel kind={op.kind} /></span>
        <OpStateBadge state={op.state} />
      </div>
      {showSession && <div className="meta">会话：<Link to={`/sessions/${op.session_id}`}>{sessionName ?? op.session_id}</Link></div>}
      {op.kind === "exec" && <pre className="cmd" tabIndex={0} aria-label="待审批命令">{op.command}</pre>}
      {op.kind === "interact" && (
        <div className="body">申请进入<b>交互模式</b> {op.duration ? `（${fmtDuration(op.duration)}）` : ""}{op.message ? `：${op.message}` : ""}
          <div className="note">交互模式：Agent 不再提交整条命令，而是直接向终端发送按键（用于 vim、y/N 确认等），这些按键不经命令策略逐条审核，直到时限结束或你收回。</div>
        </div>
      )}
      {isAssist && (
        <div className="body">
          <div className="msg">{op.message || "（无说明）"}</div>
          {op.sensitive && <div className="warn" style={{ marginTop: 6 }}>Agent 请求你进入<b>敏感模式</b>完成密码 / MFA 等输入：期间 Agent 输入暂停，输入输出不记录、不转发给 Agent。</div>}
        </div>
      )}
      {op.decision && (
        <div className="meta">
          触发：<b>{decisionSummary(op.decision)}</b>
          {op.decision.category && op.decision.source !== "policy" && op.decision.source !== "default" && <span className="note">（策略：{categoryLabel(op.decision.category)}）</span>}
          {op.decision.reason && op.decision.source !== "grant" && <span className="note"> · {op.decision.reason}</span>}
          {op.decision.rule_id && <span className="mono note"> [{op.decision.rule_id}]</span>}
          {op.kind === "exec" && <div className="note">目录：<span className="mono">{op.decision.cwd || "未知（相对路径按白名单外处理）"}</span></div>}
        </div>
      )}
      <div className="meta">{fmtTime(op.created_at)} · <span className="mono">{op.id}</span></div>
      <div className="ops">
        {op.state === "pending_approval" && (
          <>
            <button className="btn sm primary" disabled={busy} onClick={() => act("approve", { scope: "once" }, "已批准本次")}>批准本次</button>
            {op.kind === "exec" && (
              <span className="inline">
                <button className="btn sm" disabled={busy} title="有效期内，同一授权在同一会话、同一目录下提交完全相同的命令时自动放行" onClick={() => act("approve", { scope: "temp", duration: Number(tempDur) }, "已批准并临时放行相同命令")}>批准并临时放行</button>
                <select value={tempDur} onChange={(e) => setTempDur(e.target.value)} disabled={busy}>
                  {TEMP_DURATIONS.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
                </select>
              </span>
            )}
            <button className="btn sm danger" disabled={busy} onClick={() => act("deny", {}, "已拒绝")}>拒绝</button>
          </>
        )}
        {op.state === "waiting_human" && (
          <>
            {op.sensitive && <button className="btn sm danger" disabled={busy} onClick={sensitiveOn}>进入敏感模式</button>}
            <button className="btn sm primary" disabled={busy} onClick={() => act("resolve", {}, "已通知 Agent 可以继续")}>已完成，通知 Agent</button>
            <button className="btn sm" disabled={busy} onClick={() => act("cancel", {}, "已取消")}>取消请求</button>
          </>
        )}
      </div>
    </div>
  );
}
