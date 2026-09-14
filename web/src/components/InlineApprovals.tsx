import type { Op } from "../types";
import { fmtDuration } from "../util";
import { useOpActions } from "./useOpActions";

// InlineApprovals is rendered inside the terminal at the shell cursor (see
// Terminal.tsx): a pending command shows where it would be typed, in a
// distinct style, with the decision buttons right after it. Assist and
// interactive-mode requests use the same row. Mouse events must not reach
// xterm, which would otherwise start a text selection or steal focus.
export function InlineApprovals({ ops, onChanged }: { ops: Op[]; onChanged: (op: Op) => void }) {
  return (
    <div className="inline-approvals" onMouseDown={(e) => e.stopPropagation()} onClick={(e) => e.stopPropagation()}>
      {ops.map((op) => <Row key={op.id} op={op} onChanged={onChanged} />)}
    </div>
  );
}

function Row({ op, onChanged }: { op: Op; onChanged: (op: Op) => void }) {
  const { busy, act, sensitiveOn } = useOpActions(op, onChanged);
  const label = op.kind === "exec" ? (op.command ?? "")
    : op.kind === "interact" ? `申请交互模式${op.duration ? ` ${fmtDuration(op.duration)}` : ""}${op.message ? `：${op.message}` : ""}`
    : `${op.sensitive ? "[敏感] " : ""}请求协助：${op.message || "（无说明）"}`;
  return (
    <div className={`inline-approval ${op.kind}`} title={label}>
      <span className="cmd">{label}</span>
      {op.state === "pending_approval" && (
        <>
          <button className="ia-btn ok" disabled={busy} onClick={() => act("approve", { scope: "once" }, "已批准本次")}>批准</button>
          <button className="ia-btn no" disabled={busy} onClick={() => act("deny", {}, "已拒绝")}>拒绝</button>
          {op.kind === "exec" && <button className="ia-btn" disabled={busy} title="批准，并在 30 分钟内放行相同命令；其他时长请在侧栏选择" onClick={() => act("approve", { scope: "temp", duration: 1800 }, "已批准并临时放行 30 分钟")}>放行 30 分钟</button>}
        </>
      )}
      {op.state === "waiting_human" && (
        <>
          {op.sensitive && <button className="ia-btn no" disabled={busy} onClick={sensitiveOn}>进入敏感模式</button>}
          <button className="ia-btn ok" disabled={busy} onClick={() => act("resolve", {}, "已通知 Agent 可以继续")}>已完成</button>
          <button className="ia-btn" disabled={busy} onClick={() => act("cancel", {}, "已取消")}>取消</button>
        </>
      )}
      <span className="who">{op.agent_name}</span>
    </div>
  );
}
