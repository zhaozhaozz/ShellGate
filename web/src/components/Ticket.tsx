import { useState } from "react";
import type { GrantCreated } from "../types";
import { copy } from "../util";
import { useToast } from "./Toast";

type Tab = "mcp" | "ssh";

// Ticket shows a saved grant's token and current paste-ready instructions.
export function Ticket({ result }: { result: GrantCreated }) {
  const toast = useToast();
  const cp = async (text: string) => toast((await copy(text)) ? "已复制" : "复制失败，请手动选择文本", "ok");
  const tabs: [Tab, string][] = [["mcp", "MCP"]];
  if (result.ssh_command) tabs.push(["ssh", "SSH"]);
  const [tab, setTab] = useState<Tab>("mcp");
  const mcp = JSON.stringify(result.mcp_config, null, 2);

  return (
    <div className="ticket-v2">
      <div className="ticket-token">
        <div className="lbl">接入密码（令牌）</div>
        <code className="token">{result.token}</code>
        <button className="btn sm" onClick={() => cp(result.token)}>复制密码 / 令牌</button>
      </div>
      <div className="note">可从会话列表、会话详情或授权页再次查看。SSH 接入使用同一个密码；其中不包含目标服务器的密码或私钥。</div>
      <div className="tabs">
        {tabs.map(([k, l]) => <button key={k} type="button" className={tab === k ? "on" : ""} onClick={() => setTab(k)}>{l}</button>)}
      </div>
      {/* Each tab shows the complete, paste-ready note for that method; the
          note already embeds the commands / config, so one copy is enough. */}
      {tab === "mcp" && (
        <div className="ticket-pane">
          <pre className="snippet">{result.notes.mcp}</pre>
          <div className="ticket-actions">
            <button className="btn sm primary" onClick={() => cp(result.notes.mcp)}>复制完整说明</button>
            <button className="btn sm" onClick={() => cp(mcp)}>只复制 MCP 配置</button>
          </div>
          <p className="tips">Streamable HTTP，地址 <span className="mono">{result.mcp_url}</span>。</p>
        </div>
      )}
      {tab === "ssh" && result.ssh_command && result.notes.ssh && (
        <div className="ticket-pane">
          <pre className="snippet">{result.notes.ssh}</pre>
          <div className="ticket-actions">
            <button className="btn sm primary" onClick={() => cp(result.notes.ssh ?? "")}>复制完整说明</button>
            <button className="btn sm" onClick={() => cp(result.ssh_command ?? "")}>只复制 SSH 命令</button>
          </div>
          <p className="tips">用户名 <span className="mono">{result.ssh_user}</span> 是目标 shell 的真实用户；密码就是令牌，不是目标服务器的密码。</p>
        </div>
      )}
    </div>
  );
}
