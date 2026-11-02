import { useEffect, useState } from "react";
import { get } from "../api";
import { copy, errMsg } from "../util";
import { headingId, Markdown, parseMarkdown } from "./Markdown";
import { Modal } from "./Modal";
import { useToast } from "./Toast";

// PolicyGuide shows shell-policy's rule writing guide (served from the
// binary, so it always matches the engine in use) with a section index, a
// copy button on every code block and one for the whole text.
export function PolicyGuide({ onClose }: { onClose: () => void }) {
  const toast = useToast();
  const [md, setMd] = useState<string | null>(null);
  const [err, setErr] = useState("");
  useEffect(() => { get<{ markdown: string }>("/api/policy/guide").then((r) => setMd(r.markdown)).catch((e) => setErr(errMsg(e))); }, []);
  const cp = async (text: string) => toast((await copy(text)) ? "已复制" : "复制失败，请手动选择文本", "ok");
  const sections = md ? parseMarkdown(md).filter((b): b is { t: "h"; level: number; text: string } => b.t === "h" && b.level === 2) : [];
  return (
    <Modal title="规则文件语法" wide onClose={onClose} foot={<>
      <button className="btn" onClick={onClose}>关闭</button>
      <button className="btn primary" disabled={!md} onClick={() => md && cp(md)}>复制全文（Markdown）</button>
    </>}>
      {err && <div className="err">{err}</div>}
      {md === null && !err && <div className="empty">加载中…</div>}
      {md && (
        <>
          <nav className="md-toc">
            {sections.map((s) => <button key={s.text} className="btn link sm" onClick={() => document.getElementById(headingId(s.text))?.scrollIntoView({ behavior: "smooth", block: "start" })}>{s.text}</button>)}
          </nav>
          <Markdown source={md} onCopy={cp} />
        </>
      )}
    </Modal>
  );
}
