import { useCallback, useEffect, useState } from "react";
import { get } from "../api";
import { ApprovalCard } from "../components/ApprovalCard";
import { Empty } from "../components/Bits";
import { useEvents } from "../events";
import type { Op, Session } from "../types";
import { errMsg } from "../util";

export function Approvals() {
  const [items, setItems] = useState<Op[] | null>(null);
  const [sessions, setSessions] = useState<Record<string, Session>>({});
  const [err, setErr] = useState("");
  const load = useCallback(() => {
    get<Op[]>("/api/approvals").then(setItems).catch((e) => setErr(errMsg(e)));
    get<Session[]>("/api/sessions").then((xs) => setSessions(Object.fromEntries(xs.map((s) => [s.id, s])))).catch(() => {});
  }, []);
  useEffect(() => { load(); }, [load]);
  useEvents(["op", "session"], load);

  const onChanged = (op: Op) => setItems((xs) => (!xs ? xs : op.state === "pending_approval" || op.state === "waiting_human" ? xs.map((x) => (x.id === op.id ? op : x)) : xs.filter((x) => x.id !== op.id)));

  return (
    <>
      <div className="page-head">
        <div><h1>待审批</h1><div className="sub">所有会话中等待你批准的命令、交互请求和协助请求。批准只对具体请求有效。</div></div>
      </div>
      {err && <div className="err">{err}</div>}
      {items === null ? <div className="empty">加载中…</div> : items.length === 0 ? <Empty title="没有待处理的请求">Agent 的命令命中「询问」规则、申请交互模式或请求人工协助时会出现在这里，同时显示在对应会话的终端里。</Empty> : (
        <div className="approvals">
          {items.map((op) => <ApprovalCard key={op.id} op={op} showSession sessionName={sessions[op.session_id]?.name} onChanged={onChanged} />)}
        </div>
      )}
    </>
  );
}
