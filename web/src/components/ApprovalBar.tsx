import { useState } from "react";
import type { Op } from "../types";
import { fmtDuration } from "../util";
import { OpKindLabel } from "./Bits";
import { TEMP_DURATIONS, useOpActions } from "./useOpActions";

// ApprovalBar sits directly above the terminal output so a pending request
// can be answered without leaving the shell view: one row per op showing the
// exact command (or message) and the decision buttons. It acts on the same op
// records as the sidebar cards, so both views stay consistent.
export function ApprovalBar({ ops, onChanged }: { ops: Op[]; onChanged: (op: Op) => void }) {
  if (ops.length === 0) return null;
  return (
    <div className="term-approvals" role="region" aria-label="待处理请求">
      {ops.map((op) => <Row key={op.id} op={op} onChanged={onChanged} />)}
    </div>
  );
}

function Row({ op, onChanged }: { op: Op; onChanged: (op: Op) => void }) {
  const { busy, act, sensitiveOn } = useOpActions(op, onChanged);
  const [tempDur, setTempDur] = useState("1800");
  return (
    <div className={`term-approval ${op.kind}`}>
      <span className="lead"><b>{op.agent_name}</b> <OpKindLabel kind={op.kind} /></span>
      {op.kind === "exec" && <pre className="cmd">{op.command}</pre>}
      {op.kind === "interact" && <span className="msg">申请进入授权交互模式{op.duration ? `（${fmtDuration(op.duration)}）` : ""}{op.message ? `：${op.message}` : ""}</span>}
      {op.kind === "assist" && <span className="msg">{op.sensitive ? <b>[敏感] </b> : null}{op.message || "（无说明）"}</span>}
      <span className="acts">
        {op.state === "pending_approval" && (
          <>
            <button className="btn primary" disabled={busy} onClick={() => act("approve", { scope: "once" }, "已批准本次")}>批准</button>
            {op.kind === "exec" && (
              <>
                <button className="btn" disabled={busy} title="批准，并在所选时间内放行相同命令" onClick={() => act("approve", { scope: "temp", duration: Number(tempDur) }, "已批准并临时放行相同命令")}>临时放行</button>
                <select value={tempDur} onChange={(e) => setTempDur(e.target.value)} disabled={busy} aria-label="临时放行时长">
                  {TEMP_DURATIONS.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
                </select>
              </>
            )}
            <button className="btn danger" disabled={busy} onClick={() => act("deny", {}, "已拒绝")}>拒绝</button>
          </>
        )}
        {op.state === "waiting_human" && (
          <>
            {op.sensitive && <button className="btn danger" disabled={busy} onClick={sensitiveOn}>进入敏感模式</button>}
            <button className="btn primary" disabled={busy} onClick={() => act("resolve", {}, "已通知 Agent 可以继续")}>已完成</button>
            <button className="btn" disabled={busy} onClick={() => act("cancel", {}, "已取消")}>取消</button>
          </>
        )}
      </span>
    </div>
  );
}
