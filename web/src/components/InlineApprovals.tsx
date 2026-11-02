import { useLayoutEffect, useRef, useState } from "react";
import { decisionSummary } from "../policy";
import type { Op } from "../types";
import { fmtDuration } from "../util";
import { useOpActions } from "./useOpActions";

// InlineApprovals is rendered inside the terminal at the shell cursor (see
// Terminal.tsx): the pending command shows on the prompt line where it would
// be typed, in a distinct style, and a floating bar with the decision buttons
// hangs right under it. Mouse events must not reach xterm, which would
// otherwise start a text selection or steal focus.
export function InlineApprovals({ ops, onChanged }: { ops: Op[]; onChanged: (op: Op) => void }) {
  return (
    <div className="inline-approvals" onMouseDown={(e) => e.stopPropagation()} onClick={(e) => e.stopPropagation()}>
      {ops.map((op) => <Row key={op.id} op={op} onChanged={onChanged} />)}
    </div>
  );
}

const KIND_TEXT: Record<Op["kind"], string> = { exec: "请求执行", interact: "请求交互模式", assist: "请求协助" };

function Row({ op, onChanged }: { op: Op; onChanged: (op: Op) => void }) {
  const { busy, act, sensitiveOn } = useOpActions(op, onChanged);
  const barRef = useRef<HTMLDivElement>(null);
  const [shift, setShift] = useState(0);
  // The anchor is the cursor column; when the bar is wider than the room to
  // the right of it, slide the bar left so it ends at the terminal's edge.
  useLayoutEffect(() => {
    const bar = barRef.current;
    const box = bar?.closest<HTMLElement>(".inline-approvals");
    if (!bar || !box) return;
    setShift(Math.min(0, box.clientWidth - bar.offsetWidth - 2));
  });

  const label = op.kind === "exec" ? (op.command ?? "")
    : op.kind === "interact" ? `申请交互模式${op.duration ? ` ${fmtDuration(op.duration)}` : ""}${op.message ? `：${op.message}` : ""}`
    : `${op.sensitive ? "[敏感] " : ""}${op.message || "（无说明）"}`;
  return (
    <div className={`inline-approval ${op.kind}`}>
      <div className="cmdrow" title={label}><span className="cmd">{label}</span></div>
      <div className="ia-bar" ref={barRef} style={{ marginLeft: shift }}>
        <span className="ia-who"><b>{op.agent_name}</b> {KIND_TEXT[op.kind]}{op.decision && op.state === "pending_approval" && <span className="ia-why" title={op.decision.reason}>{decisionSummary(op.decision)}</span>}</span>
        {op.state === "pending_approval" && (
          <>
            <button className="btn primary" disabled={busy} onClick={() => act("approve", { scope: "once" }, "已批准本次")}>批准</button>
            {op.kind === "exec" && <button className="btn ghost" disabled={busy} title="批准，并在 30 分钟内放行同一授权在同一目录下的相同命令；其他时长请在侧栏选择" onClick={() => act("approve", { scope: "temp", duration: 1800 }, "已批准并临时放行 30 分钟")}>放行 30 分钟</button>}
            <button className="btn danger" disabled={busy} onClick={() => act("deny", {}, "已拒绝")}>拒绝</button>
          </>
        )}
        {op.state === "waiting_human" && (
          <>
            {op.sensitive && <button className="btn danger" disabled={busy} onClick={sensitiveOn}>进入敏感模式</button>}
            <button className="btn primary" disabled={busy} onClick={() => act("resolve", {}, "已通知 Agent 可以继续")}>已完成</button>
            <button className="btn ghost" disabled={busy} onClick={() => act("cancel", {}, "已取消")}>取消</button>
          </>
        )}
      </div>
    </div>
  );
}
