import type { ReactNode } from "react";
import type { Action, Capability, Controller, Mode, OpKind, OpState, SessionState } from "../types";

export type Tone = "green" | "amber" | "red" | "grey" | "teal";

export function Badge({ tone, children, title }: { tone?: Tone; children: ReactNode; title?: string }) {
  return <span className={`badge ${tone ?? ""}`} title={title}>{children}</span>;
}

export function Empty({ title, children }: { title: string; children?: ReactNode }) {
  return <div className="empty"><b>{title}</b>{children}</div>;
}

export function SessionStateBadge({ state }: { state: SessionState }) {
  const m: Record<SessionState, { tone: Tone; label: string }> = {
    starting: { tone: "amber", label: "启动中" },
    running: { tone: "green", label: "运行中" },
    disconnected: { tone: "red", label: "已断开" },
    terminated: { tone: "grey", label: "已终止" },
  };
  const x = m[state] ?? { tone: "grey", label: state };
  return <Badge tone={x.tone}>{x.label}</Badge>;
}

export function ControllerBadge({ controller, big }: { controller: Controller; big?: boolean }) {
  const human = controller === "human";
  return <span className={`ctl-badge ${human ? "human" : "agent"} ${big ? "big" : ""}`}>{human ? "人类控制" : "Agent 控制"}</span>;
}

// MODE_HELP defines the two agent modes wherever they are shown.
export const MODE_HELP = "交互模式：Agent 在限定时间内直接向终端发送按键（用于 vim、y/N 确认、全屏程序等），按键不经命令策略逐条审核，只审核能否进入、允许多久。命令模式：Agent 提交整条命令，按授权的执行策略（全部放行 / 按策略 / 每条询问）处理。";

export function ModeBadge({ mode }: { mode: Mode }) {
  return mode === "interactive" ? <Badge tone="teal" title={MODE_HELP}>交互模式</Badge> : <Badge tone="grey" title={MODE_HELP}>命令模式</Badge>;
}

export function OpStateBadge({ state }: { state: OpState }) {
  const m: Record<OpState, { tone: Tone; label: string }> = {
    pending_approval: { tone: "amber", label: "待审批" },
    queued: { tone: "amber", label: "排队中" },
    running: { tone: "teal", label: "执行中" },
    waiting_human: { tone: "amber", label: "等待人类" },
    completed: { tone: "green", label: "完成" },
    failed: { tone: "red", label: "失败" },
    denied: { tone: "red", label: "已拒绝" },
    cancelled: { tone: "grey", label: "已取消" },
    unknown: { tone: "grey", label: "结果未知" },
  };
  const x = m[state] ?? { tone: "grey", label: state };
  return <Badge tone={x.tone}>{x.label}</Badge>;
}

export function OpKindLabel({ kind }: { kind: OpKind }) {
  const m: Record<OpKind, string> = { exec: "命令", interact: "申请交互模式", assist: "请求协助" };
  return <span className="kind">{m[kind] ?? kind}</span>;
}

export function ActionBadge({ action }: { action: Action }) {
  const m: Record<Action, { tone: Tone; label: string }> = {
    allow: { tone: "green", label: "允许" },
    deny: { tone: "red", label: "拒绝" },
    ask: { tone: "amber", label: "询问" },
  };
  const x = m[action] ?? { tone: "grey", label: action };
  return <Badge tone={x.tone}>{x.label}</Badge>;
}

export const CAP_LABEL: Record<Capability, string> = { observe: "观察", exec: "提交命令", interact: "交互模式", assist: "请求协助" };
export function CapChips({ caps }: { caps: Capability[] }) {
  return <span className="chips">{caps.map((c) => <Badge key={c} tone="teal">{CAP_LABEL[c] ?? c}</Badge>)}</span>;
}

export function GrantStatusBadge({ status }: { status: string }) {
  const map: Record<string, { tone: Tone; label: string }> = {
    active: { tone: "green", label: "生效中" },
    expired: { tone: "grey", label: "已过期" },
    revoked: { tone: "red", label: "已撤销" },
    session_ended: { tone: "grey", label: "会话已结束" },
  };
  const m = map[status] ?? { tone: "grey" as const, label: status };
  return <Badge tone={m.tone}>{m.label}</Badge>;
}

// Tabs: same name and shape as DockGate's.
export function Tabs<T extends string>({ value, onChange, items }: { value: T; onChange: (v: T) => void; items: { key: T; label: string }[] }) {
  return (
    <div className="tabs" role="tablist">
      {items.map((it) => (
        <button key={it.key} type="button" role="tab" aria-selected={value === it.key} className={value === it.key ? "on" : ""} onClick={() => onChange(it.key)}>{it.label}</button>
      ))}
    </div>
  );
}

const ACTION_CHOICES: { value: Action; label: string }[] = [
  { value: "allow", label: "允许" },
  { value: "ask", label: "询问" },
  { value: "deny", label: "拒绝" },
];

// ActionPicker is the allow / ask / deny three-way choice, coloured by value.
export function ActionPicker({ value, onChange, disabled, name }: { value?: Action; onChange: (a: Action) => void; disabled?: boolean; name: string }) {
  return (
    <div className="choice effect" role="radiogroup">
      {ACTION_CHOICES.map((c) => (
        <label key={c.value} className={c.value}>
          <input type="radio" name={name} checked={value === c.value} disabled={disabled} onChange={() => onChange(c.value)} />{c.label}
        </label>
      ))}
    </div>
  );
}
