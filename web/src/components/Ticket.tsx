import { useState } from "react";
import type { GrantCreated } from "../types";
import { copy } from "../util";
import { useToast } from "./Toast";

type Tab = "cli" | "mcp" | "ssh";

// Ticket is the one-time hand-off shown right after a grant is created: the
// token, then one tab per access method with a copyable snippet and tips.
export function Ticket({ result }: { result: GrantCreated }) {
  const toast = useToast();
  const cp = async (text: string) => toast((await copy(text)) ? "已复制" : "复制失败，请手动选择文本", "ok");
  const tabs: [Tab, string][] = [["cli", "CLI"], ["mcp", "MCP"]];
  if (result.ssh_command) tabs.push(["ssh", "SSH"]);
  const [tab, setTab] = useState<Tab>("cli");
  const mcp = JSON.stringify(result.mcp_config, null, 2);

  return (
    <div className="ticket-v2">
      <div className="ticket-token">
        <div className="lbl">令牌</div>
        <code className="token">{result.token}</code>
        <button className="btn sm" onClick={() => cp(result.token)}>复制令牌</button>
      </div>
      <div className="warn">令牌只显示这一次，关闭后无法再次查看；如遗失请撤销后重新创建。其中不包含任何 SSH 凭据。</div>
      <div className="tabs">
        {tabs.map(([k, l]) => <button key={k} type="button" className={tab === k ? "on" : ""} onClick={() => setTab(k)}>{l}</button>)}
      </div>
      {/* Each tab shows the complete, paste-ready note for that method; the
          note already embeds the commands / config, so one copy is enough. */}
      {tab === "cli" && (
        <div className="ticket-pane">
          <pre className="snippet">{result.notes.cli}</pre>
          <div className="ticket-actions">
            <button className="btn sm primary" onClick={() => cp(result.notes.cli)}>复制完整说明</button>
            <button className="btn sm" onClick={() => cp(result.cli_commands)}>只复制命令</button>
          </div>
          <p className="tips">把这段说明整体交给 Agent；sgsh 是 ShellGate 的命令行助手（bin/sgsh）。</p>
        </div>
      )}
      {tab === "mcp" && (
        <div className="ticket-pane">
          <pre className="snippet">{result.notes.mcp}</pre>
          <div className="ticket-actions">
            <button className="btn sm primary" onClick={() => cp(result.notes.mcp)}>复制完整说明</button>
            <button className="btn sm" onClick={() => cp(mcp)}>只复制 MCP 配置</button>
          </div>
          <p className="tips">Streamable HTTP，地址 <span className="mono">{result.mcp_url}</span>；工具与 CLI 一一对应。</p>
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
