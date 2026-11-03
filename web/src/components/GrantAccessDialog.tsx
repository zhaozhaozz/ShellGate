import { useEffect, useState } from "react";
import { ApiError, get, post } from "../api";
import type { Grant, GrantCreated } from "../types";
import { errMsg, fmtTime } from "../util";
import { GrantStatusBadge } from "./Bits";
import { useConfirm } from "./Confirm";
import { Modal } from "./Modal";
import { Ticket } from "./Ticket";

export function GrantAccessDialog({ grant, onClose }: { grant: Grant; onClose: () => void }) {
  const confirm = useConfirm();
  const [result, setResult] = useState<GrantCreated | null>(null);
  const [error, setError] = useState("");
  const [legacy, setLegacy] = useState(false);
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    let active = true;
    get<GrantCreated>(`/api/grants/${encodeURIComponent(grant.id)}/ticket`).then((value) => { if (active) setResult(value); }).catch((e) => {
      if (active) { setError(errMsg(e)); setLegacy(e instanceof ApiError && e.code === "token_unavailable"); }
    });
    return () => { active = false; };
  }, [grant.id]);
  const regenerate = async () => {
    if (!(await confirm({ title: "重新生成此授权的接入凭证？", body: "原密码将无法用于后续认证，需要把新密码更新给使用者。授权范围、有效期和会话保持不变；已接入的 SSH 连接仍受此授权控制。", confirmLabel: "重新生成", danger: true }))) return;
    setBusy(true);
    try {
      const value = await post<GrantCreated>(`/api/grants/${encodeURIComponent(grant.id)}/ticket/regenerate`);
      setResult(value); setError(""); setLegacy(false);
    } catch (e) {
      // A concurrent legacy login may already have saved the original token.
      if (e instanceof ApiError && e.code === "token_saved") {
        try { setResult(await get<GrantCreated>(`/api/grants/${encodeURIComponent(grant.id)}/ticket`)); setError(""); setLegacy(false); }
        catch (readError) { setError(errMsg(readError)); }
      } else { setError(errMsg(e)); }
    } finally { setBusy(false); }
  };
  const current = result?.grant ?? grant;
  return (
    <Modal title={`接入信息：${current.agent_name}`} onClose={onClose} wide foot={<button className="btn primary" onClick={onClose}>关闭</button>}>
      <p className="sub"><GrantStatusBadge status={current.status} /> · 创建于 {fmtTime(current.created_at)} · {current.expires_at ? `有效期至 ${fmtTime(current.expires_at)}` : "长期有效"}</p>
      {current.status !== "active" && <div className="warn">这条授权已失效，下面的密码和说明仅供查看记录，无法凭此接入。</div>}
      {error && <div className={legacy ? "note" : "err"}>{error}</div>}
      {legacy && current.status === "active" && <p><button className="btn" disabled={busy} onClick={regenerate}>{busy ? "生成中…" : "重新生成接入凭证"}</button></p>}
      {result ? <Ticket result={result} /> : !error && <div className="empty">加载中…</div>}
    </Modal>
  );
}
