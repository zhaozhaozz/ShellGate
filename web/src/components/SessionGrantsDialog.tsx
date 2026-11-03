import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { get } from "../api";
import { useEvents } from "../events";
import type { Grant, Session } from "../types";
import { errMsg, fmtTime } from "../util";
import { Empty } from "./Bits";
import { GrantEditor } from "./GrantEditor";
import { Modal } from "./Modal";

export function SessionGrantsDialog({ session, onClose }: { session: Session; onClose: () => void }) {
  const [items, setItems] = useState<Grant[] | null>(null);
  const [showAll, setShowAll] = useState(false);
  const [error, setError] = useState("");
  const load = useCallback(() => {
    get<Grant[]>(`/api/grants?${new URLSearchParams({ session_id: session.id })}`).then((value) => { setItems(value); setError(""); }).catch((e) => setError(errMsg(e)));
  }, [session.id]);
  useEffect(() => { load(); }, [load]);
  useEvents(["grant"], (event) => { if (!event.session_id || event.session_id === session.id) load(); });
  const all = items ?? [];
  const live = all.filter((g) => g.status === "active");
  const shown = showAll ? all : live;
  const ended = all.length - live.length;
  return (
    <Modal title={`会话授权：${session.name}`} onClose={onClose} wide foot={<><Link className="btn" to="/grants">管理全部授权</Link><button className="btn primary" onClick={onClose}>关闭</button></>}>
      <p className="note">授权按设定的有效期保留，不随会话断线或服务重启失效。点击「查看接入信息」可再次复制密码和提示词。</p>
      {error && <div className="err">{error}</div>}
      {items === null ? <div className="empty">加载中…</div> : shown.length === 0 ? <Empty title={all.length === 0 ? "此会话还没有授权" : "此会话没有生效中的授权"} /> : shown.map((g) => (
        <div className="panel section" key={g.id}><div className="panel-body"><GrantEditor grant={g} onChanged={load} /><div className="note">创建于 {fmtTime(g.created_at)}</div></div></div>
      ))}
      {ended > 0 && <button className="btn link sm" onClick={() => setShowAll(!showAll)}>{showAll ? "只看有效的" : `显示 ${ended} 条已失效的授权`}</button>}
    </Modal>
  );
}
