import { useState } from "react";
import { post } from "../api";
import { ALL_CAPABILITIES, type Capability, type GrantCreated } from "../types";
import { errMsg } from "../util";
import { CAP_LABEL } from "./Bits";
import { Modal } from "./Modal";
import { Ticket } from "./Ticket";

const CAP_HINT: Record<Capability, string> = {
  observe: "读取输出和状态",
  exec: "命令审核模式下提交命令、发送 Ctrl-C",
  interact: "申请交互模式并在其中发送按键",
  assist: "请求人类协助 / 进入敏感模式",
};
const EXPIRES = [["1800", "30 分钟"], ["3600", "1 小时"], ["28800", "8 小时"], ["86400", "24 小时"], ["0", "长期"]] as const;

export function GrantDialog({ sessionId, sessionName, onClose, onCreated }: { sessionId: string; sessionName: string; onClose: () => void; onCreated: () => void }) {
  const [agent, setAgent] = useState("");
  const [caps, setCaps] = useState<Capability[]>(["observe", "exec", "assist"]);
  const [requireApproval, setRequireApproval] = useState(false);
  const [expires, setExpires] = useState("3600");
  const [note, setNote] = useState("");
  const [pubkey, setPubkey] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [result, setResult] = useState<GrantCreated | null>(null);

  const toggle = (c: Capability) => setCaps((xs) => (xs.includes(c) ? xs.filter((x) => x !== c) : [...xs, c]));
  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true); setErr("");
    try {
      const r = await post<GrantCreated>("/api/grants", {
        session_id: sessionId,
        agent_name: agent.trim(),
        capabilities: ALL_CAPABILITIES.filter((c) => caps.includes(c)),
        require_approval: requireApproval,
        expires_in: Number(expires),
        note: note.trim(),
        ssh_public_key: pubkey.trim() || undefined,
      });
      setResult(r);
      onCreated();
    } catch (x) { setErr(errMsg(x)); } finally { setBusy(false); }
  };

  if (result) {
    return (
      <Modal title={`已为 ${result.grant.agent_name} 创建授权`} onClose={onClose} wide foot={<button className="btn primary" onClick={onClose}>完成</button>}>
        <div className="warn">令牌只显示这一次，关闭后无法再次查看；如遗失请撤销后重新创建。</div>
        <Ticket result={result} />
      </Modal>
    );
  }
  return (
    <Modal title={`共享会话「${sessionName}」给 Agent`} onClose={onClose} foot={<>
      <button className="btn" onClick={onClose}>取消</button>
      <button className="btn primary" form="grant-form" type="submit" disabled={busy || !agent.trim() || caps.length === 0}>{busy ? "创建中…" : "创建授权"}</button>
    </>}>
      <form id="grant-form" onSubmit={submit}>
        <div className="field">
          <label>Agent 名称</label>
          <input type="text" value={agent} onChange={(e) => setAgent(e.target.value)} placeholder="例如 Claude Code / MacBook" autoFocus />
          <span className="hint">用于区分不同 Agent 的授权、审计和单独撤销。</span>
        </div>
        <div className="field">
          <label>能力</label>
          <div className="checks">
            {ALL_CAPABILITIES.map((c) => (
              <label key={c}><input type="checkbox" checked={caps.includes(c)} onChange={() => toggle(c)} /><span>{CAP_LABEL[c]}<small>{CAP_HINT[c]}</small></span></label>
            ))}
          </div>
          <span className="hint">未勾选的能力默认不可用。授权只针对此会话，不包含重新连接或创建其他会话。</span>
        </div>
        <div className="field">
          <label className="inline" style={{ fontWeight: 600 }}><input type="checkbox" checked={requireApproval} onChange={(e) => setRequireApproval(e.target.checked)} /> 每条命令 / 交互请求都需要我审批</label>
          <span className="hint">开启后即使策略允许也会进入审批；策略中的拒绝规则仍然直接拒绝。</span>
        </div>
        <div className="field">
          <label>有效期</label>
          <div className="choice">
            {EXPIRES.map(([v, l]) => <label key={v}><input type="radio" name="exp" checked={expires === v} onChange={() => setExpires(v)} />{l}</label>)}
          </div>
        </div>
        <div className="field"><label>备注（可选）</label><input type="text" value={note} onChange={(e) => setNote(e.target.value)} /></div>
        <div className="field">
          <label>Agent 的 SSH 公钥（可选）</label>
          <textarea style={{ minHeight: 60 }} value={pubkey} onChange={(e) => setPubkey(e.target.value)} placeholder="ssh-ed25519 AAAA… 用于让 Agent 以公钥而非令牌通过本服务的 SSH 入口认证" />
        </div>
        {err && <div className="err">{err}</div>}
      </form>
    </Modal>
  );
}
