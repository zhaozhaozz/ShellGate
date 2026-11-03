import { useCallback, useEffect, useRef, useState } from "react";
import { Terminal as XTerm } from "@xterm/xterm";
import { FitAddon } from "@xterm/addon-fit";
import { get } from "../api";
import { errMsg } from "../util";
import { Modal } from "./Modal";

interface Record { id: number; kind: "input" | "output"; source: string; data: string; ts: string }
interface Page { records: Record[]; has_earlier: boolean; has_later: boolean; started_at?: string }
const bytes = (data: string) => Uint8Array.from(atob(data), (c) => c.charCodeAt(0));

// This terminal is a reader only. It never opens a WebSocket or sends a resize,
// so browsing old sessions cannot start a shell or affect the live terminal.
export function TerminalHistory({ sessionId, name, onClose }: { sessionId: string; name: string; onClose: () => void }) {
  const host = useRef<HTMLDivElement>(null);
  const [page, setPage] = useState<Page | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const load = useCallback(async (query = "") => {
    setLoading(true); setError("");
    try { setPage(await get<Page>(`/api/sessions/${encodeURIComponent(sessionId)}/history${query}`)); }
    catch (e) { setError(errMsg(e)); }
    finally { setLoading(false); }
  }, [sessionId]);
  useEffect(() => { void load(); }, [load]);

  useEffect(() => {
    if (!host.current || !page) return;
    const term = new XTerm({
      disableStdin: true, cursorBlink: false, screenReaderMode: true, fontSize: 13,
      // A page contains at most 128 KiB, including input. Even one newline
      // per byte fits, so the browser never discards output within a page.
      scrollback: 128 << 10,
      fontFamily: '"MesloLGS NF", ui-monospace, monospace',
      theme: { background: "#0d1321", foreground: "#d6deeb" },
    });
    const fit = new FitAddon(); term.loadAddon(fit); term.open(host.current);
    const resize = () => { try { fit.fit(); } catch { /* modal is closing */ } };
    resize();
    for (const record of page.records) if (record.kind === "output") term.write(bytes(record.data));
    const ro = new ResizeObserver(resize); ro.observe(host.current);
    return () => { ro.disconnect(); term.dispose(); };
  }, [page]);

  const records = page?.records ?? [];
  const first = records[0], last = records[records.length - 1];
  // Raw input is separate from PTY echo. Keep control keys visible as text;
  // never feed them into the replay terminal.
  const decoder = new TextDecoder();
  const input = records.filter((r) => r.kind === "input").map((r) => decoder.decode(bytes(r.data), { stream: true })).join("") + decoder.decode();
  const inputText = input.replace(/\r\n?/g, "\n").replace(/[\x00-\x08\x0b-\x1f\x7f]/g, (c) => `⟨${c.charCodeAt(0).toString(16).padStart(2, "0")}⟩`);

  return <Modal title={`会话记录：${name}`} onClose={onClose} wide>
    <p className="sub">终端回显与原始输入会持续保存；敏感模式期间不记录。翻页查看更早或更新的内容，不会重新连接 Shell。</p>
    <div className="actions history-nav">
      <button className="btn sm" disabled={loading || !page?.has_earlier} onClick={() => void load("?after=0")}>最早记录</button>
      <button className="btn sm" disabled={loading || !page?.has_earlier} onClick={() => void load(`?before=${first.id}`)}>上一页</button>
      <button className="btn sm" disabled={loading || !page?.has_later} onClick={() => void load(`?after=${last.id}`)}>下一页</button>
      <button className="btn sm" disabled={loading} onClick={() => void load()}>最新记录</button>
      {first && last && <span className="note">{new Date(first.ts).toLocaleString()} — {new Date(last.ts).toLocaleTimeString()}</span>}
    </div>
    {loading && <p className="note" role="status">正在读取记录…</p>}
    {error && <p className="err" role="alert">{error}</p>}
    {page && !first && <p className="note">尚无已保存的记录。旧版本未持久保存的终端内容无法补回；之后产生的内容会自动保存。</p>}
    <div className="history-terminal" ref={host} aria-label="历史终端输出" />
    <details className="history-input"><summary>本页的原始输入</summary><pre>{inputText || "本页没有输入记录。"}</pre></details>
    {page?.started_at && <p className="note">记录起于 {new Date(page.started_at).toLocaleString()}；长记录按页读取，每页都可在终端内向上滚动。</p>}
  </Modal>;
}
