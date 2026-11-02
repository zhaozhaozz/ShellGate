import { useCallback, useEffect, useState } from "react";
import { del, get, patch } from "../api";
import { Badge, Empty } from "../components/Bits";
import { useConfirm, usePrompt } from "../components/Confirm";
import { GenerateKeyDialog, ImportKeyDialog, KEY_SOURCE_LABEL, PublicKeyPanel } from "../components/KeyDialogs";
import { Modal } from "../components/Modal";
import { useToast } from "../components/Toast";
import type { KeyPair } from "../types";
import { errMsg, fmtTime } from "../util";

export function Keys() {
  const toast = useToast();
  const confirm = useConfirm();
  const prompt = usePrompt();
  const [items, setItems] = useState<KeyPair[] | null>(null);
  const [err, setErr] = useState("");
  const [dialog, setDialog] = useState<"generate" | "file" | "paste" | null>(null);
  const [showing, setShowing] = useState<KeyPair | null>(null);

  const load = useCallback(() => get<KeyPair[]>("/api/keys").then(setItems).catch((e) => setErr(errMsg(e))), []);
  useEffect(() => { load(); }, [load]);

  const rename = async (k: KeyPair) => {
    const name = await prompt({ title: "重命名密钥对", label: "名称", initial: k.name, confirmLabel: "保存" });
    if (!name || name === k.name) return;
    try { await patch(`/api/keys/${encodeURIComponent(k.id)}`, { name }); toast("已重命名"); load(); } catch (e) { toast(errMsg(e), "err"); }
  };
  const remove = async (k: KeyPair) => {
    if (!(await confirm({ title: `删除密钥对「${k.name}」？`, body: "私钥会从本服务中移除，无法恢复。", confirmLabel: "删除", danger: true }))) return;
    try { await del(`/api/keys/${encodeURIComponent(k.id)}`); toast("已删除"); load(); } catch (e) { toast(errMsg(e), "err"); }
  };

  return (
    <>
      <div className="page-head">
        <div><h1>密钥对</h1><div className="sub">ShellGate 保管的 SSH 密钥对。私钥加密存储、永不通过 API 返回；把公钥加入目标服务器的 ~/.ssh/authorized_keys 后，连接即可选用。</div></div>
        <div className="actions">
          <button className="btn primary" onClick={() => setDialog("generate")}>生成密钥对</button>
          <button className="btn" onClick={() => setDialog("file")}>从本机选择私钥</button>
          <button className="btn" onClick={() => setDialog("paste")}>粘贴私钥</button>
        </div>
      </div>
      {err && <div className="err">{err}</div>}
      {items === null ? <div className="empty">加载中…</div> : items.length === 0 ? <Empty title="还没有密钥对">生成一对新密钥，或导入 ShellGate 所在主机上已有的私钥。</Empty> : (
        <div className="tbl-wrap">
          <table>
            <thead><tr><th>名称</th><th className="nowrap">类型</th><th>指纹</th><th className="nowrap">来源</th><th className="nowrap">口令</th><th className="nowrap">使用</th><th className="nowrap">创建时间</th><th></th></tr></thead>
            <tbody>
              {items.map((k) => (
                <tr key={k.id}>
                  <td><b>{k.name}</b><div className="note mono">{k.id}</div></td>
                  <td className="mono nowrap">{k.type}</td>
                  <td className="mono note fingerprint">{k.fingerprint}</td>
                  <td>{KEY_SOURCE_LABEL[k.source] ?? k.source}{k.source === "file" && k.path && <div className="note mono" title={k.path}>{k.path}</div>}</td>
                  <td className="nowrap">{!k.has_passphrase ? "无" : k.passphrase_saved ? <Badge tone="green">已保存</Badge> : <Badge tone="amber">连接时输入</Badge>}</td>
                  <td className="nowrap">{k.used_by > 0 ? `${k.used_by} 个连接` : <span className="note">未使用</span>}</td>
                  <td className="nowrap">{fmtTime(k.created_at)}</td>
                  <td className="actions">
                    <button className="btn sm" onClick={() => setShowing(k)}>查看公钥</button>
                    <button className="btn sm" onClick={() => rename(k)}>重命名</button>
                    <button className="btn sm danger" onClick={() => remove(k)} disabled={k.used_by > 0} title={k.used_by > 0 ? `仍被 ${k.used_by} 个连接使用` : undefined}>删除</button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {dialog === "generate" && <GenerateKeyDialog onClose={() => { setDialog(null); load(); }} onCreated={() => load()} />}
      {(dialog === "file" || dialog === "paste") && (
        <ImportKeyDialog initialMode={dialog} onClose={() => setDialog(null)} onImported={(k) => { setDialog(null); toast(`已导入 ${k.name}`); load(); setShowing(k); }} />
      )}
      {showing && (
        <Modal title={`公钥：${showing.name}`} onClose={() => setShowing(null)} foot={<button className="btn primary" onClick={() => setShowing(null)}>关闭</button>}>
          <PublicKeyPanel k={showing} />
        </Modal>
      )}
    </>
  );
}
