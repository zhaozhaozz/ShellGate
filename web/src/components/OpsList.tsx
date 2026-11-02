import { useState } from "react";
import { get, post } from "../api";
import { decisionSummary } from "../policy";
import type { Op, OpOutput } from "../types";
import { elapsed, errMsg, fmtClock, truncate } from "../util";
import { Empty, OpKindLabel, OpStateBadge } from "./Bits";
import { useToast } from "./Toast";

// OpsList is the per-session operation log (newest first). Clicking a row
// loads that op's captured output on demand.
export function OpsList({ ops, onChanged }: { ops: Op[]; onChanged?: (op: Op) => void }) {
  const toast = useToast();
  const [open, setOpen] = useState<string | null>(null);
  const [outputs, setOutputs] = useState<Record<string, OpOutput | "loading" | undefined>>({});

  const toggle = async (op: Op) => {
    if (open === op.id) { setOpen(null); return; }
    setOpen(op.id);
    if (op.kind !== "exec" || outputs[op.id]) return;
    setOutputs((m) => ({ ...m, [op.id]: "loading" }));
    try {
      const o = await get<OpOutput>(`/api/ops/${encodeURIComponent(op.id)}/output?strip=1`);
      setOutputs((m) => ({ ...m, [op.id]: o }));
    } catch (e) { toast(errMsg(e), "err"); setOutputs((m) => ({ ...m, [op.id]: undefined })); }
  };
  const cancel = async (op: Op) => {
    try { const r = await post<Op>(`/api/ops/${encodeURIComponent(op.id)}/cancel`); onChanged?.(r); toast("已取消"); } catch (e) { toast(errMsg(e), "err"); }
  };

  if (ops.length === 0) return <Empty title="还没有操作记录">Agent 提交的命令和请求会显示在这里。</Empty>;
  return (
    <div className="oplist">
      {ops.map((op) => {
        const isOpen = open === op.id;
        const out = outputs[op.id];
        const cancellable = op.state === "queued" || op.state === "pending_approval" || op.state === "waiting_human";
        return (
          <div key={op.id} className={`op ${isOpen ? "open" : ""}`}>
            <div className="op-head" onClick={() => toggle(op)}>
              <OpStateBadge state={op.state} />
              <OpKindLabel kind={op.kind} />
              <span className="op-cmd mono" title={op.command ?? op.message}>{isOpen ? (op.command ?? op.message) : truncate(op.command ?? op.message ?? "", 90)}</span>
              <span className="op-meta">
                {op.exit_code !== undefined && op.exit_code !== null && <span className={`mono ${op.exit_code === 0 ? "" : "bad"}`}>exit {op.exit_code}</span>}
                <span>{fmtClock(op.created_at)}</span>
                {op.started_at && <span>{elapsed(op.started_at, op.finished_at)}</span>}
              </span>
            </div>
            {isOpen && (
              <div className="op-body">
                <div className="meta">
                  <span className="mono">{op.id}</span> · {op.agent_name}
                  {op.decision && <> · 判定 {op.decision.action}（{decisionSummary(op.decision)}{op.decision.reason && op.decision.source !== "grant" ? `：${op.decision.reason}` : ""}）</>}
                  {op.decision?.cwd && <> · 目录 <span className="mono">{op.decision.cwd}</span></>}
                  {op.error && <span className="bad"> · {op.error}</span>}
                  {op.truncated && <span className="bad"> · 输出已截断</span>}
                  {cancellable && <> · <button className="btn link sm" onClick={() => cancel(op)}>取消</button></>}
                </div>
                {op.kind === "exec" && (
                  out === "loading" ? <div className="note">加载输出…</div>
                    : out ? <pre className="exec-out">{out.data || "（无输出）"}{out.truncated ? "\n…（已截断）" : ""}</pre>
                    : null
                )}
                {op.kind !== "exec" && op.message && <div className="note">{op.message}</div>}
              </div>
            )}
          </div>
        );
      })}
    </div>
  );
}
