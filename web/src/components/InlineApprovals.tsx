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
  const ref = useRef<HTMLDivElement>(null);
  const offset = useRef({ x: 0, y: 0 });
  const [position, setPosition] = useState({ x: 0, y: 0, height: 0, width: 0 });
  // Wrapped commands can reach below the cursor row. Keep the complete widget,
  // including its action buttons, within the terminal instead of clipping it.
  useLayoutEffect(() => {
    const el = ref.current;
    const terminal = el?.closest<HTMLElement>(".term-wrap");
    if (!el || !terminal) return;
    const place = () => {
      const bounds = terminal.getBoundingClientRect();
      const top = bounds.top + (terminal.querySelector(".term-strip")?.getBoundingClientRect().height ?? 0) + 8;
      const height = Math.max(0, bounds.bottom - 8 - top);
      const rect = el.getBoundingClientRect();
      const naturalTop = rect.top - offset.current.y;
      const naturalLeft = rect.left - offset.current.x;
      // xterm refits after a short debounce. Until then, its decoration still
      // uses the old column grid, so clamp the widget to the actual container.
      const width = Math.max(0, Math.min(el.parentElement?.clientWidth ?? el.clientWidth, terminal.clientWidth - 16));
      const x = Math.max(bounds.left + 8 - naturalLeft, Math.min(0, bounds.right - 8 - naturalLeft - width));
      const y = Math.max(top - naturalTop, Math.min(0, bounds.bottom - 8 - naturalTop - Math.min(el.scrollHeight, height)));
      offset.current = { x, y };
      setPosition((p) => p.x === x && p.y === y && p.height === height && p.width === width ? p : { x, y, height, width });
    };
    const ro = new ResizeObserver(place);
    ro.observe(el);
    ro.observe(terminal);
    terminal.addEventListener("scroll", place, true);
    place();
    return () => { ro.disconnect(); terminal.removeEventListener("scroll", place, true); };
  }, [ops]);
  return (
    <div className="inline-approvals" ref={ref}
      style={{ transform: `translate(${position.x}px, ${position.y}px)`, maxHeight: position.height || undefined, width: position.width || undefined }}
      onWheel={(e) => e.stopPropagation()} onMouseDown={(e) => e.stopPropagation()} onClick={(e) => e.stopPropagation()}>
      {ops.map((op) => <Row key={op.id} op={op} onChanged={onChanged} />)}
    </div>
  );
}

const KIND_TEXT: Record<Op["kind"], string> = { exec: "请求执行", interact: "请求交互模式", assist: "请求协助" };

function Row({ op, onChanged }: { op: Op; onChanged: (op: Op) => void }) {
  const { busy, act, sensitiveOn } = useOpActions(op, onChanged);
  const label = op.kind === "exec" ? (op.command ?? "")
    : op.kind === "interact" ? `申请交互模式${op.duration ? ` ${fmtDuration(op.duration)}` : ""}${op.message ? `：${op.message}` : ""}`
    : `${op.sensitive ? "[敏感] " : ""}${op.message || "（无说明）"}`;
  return (
    <div className={`inline-approval ${op.kind}`}>
      <div className="cmdrow" title={label}><span className="cmd" tabIndex={0} aria-label="Agent 请求内容">{label}</span></div>
      <div className="ia-bar">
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
