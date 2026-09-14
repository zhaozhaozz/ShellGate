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
      {tab === "cli" && (
        <div className="ticket-pane">
          <pre className="snippet">{result.cli_commands}</pre>
          <div className="ticket-actions">
            <button className="btn sm primary" onClick={() => cp(result.cli_commands)}>复制命令</button>
            <button className="btn sm" onClick={() => cp(result.ticket)}>复制完整接入说明</button>
          </div>
          <p className="tips">sgsh 是 ShellGate 的命令行助手（bin/sgsh）；先 connect 保存令牌，再用 exec 提交命令。退出码：命令自身状态；126 拒绝；125 取消/未知；124 超时；75 人类接管中。</p>
        </div>
      )}
      {tab === "mcp" && (
        <div className="ticket-pane">
          <pre className="snippet">{mcp}</pre>
          <div className="ticket-actions"><button className="btn sm primary" onClick={() => cp(mcp)}>复制 MCP 配置</button></div>
          <p className="tips">Streamable HTTP，地址 <span className="mono">{result.mcp_url}</span>，请求头 <span className="mono">Authorization: Bearer {result.token}</span>。工具与 CLI 一一对应。</p>
        </div>
      )}
      {tab === "ssh" && result.ssh_command && (
        <div className="ticket-pane">
          <pre className="snippet">{result.ssh_command}</pre>
          <div className="ticket-actions"><button className="btn sm primary" onClick={() => cp(result.ssh_command ?? "")}>复制 SSH 命令</button></div>
          <p className="tips">用户名 <span className="mono">{result.ssh_user}</span> 是目标 shell 的真实用户；密码就是上面的令牌。<span className="mono">ssh … 'cmd'</span> 提交单条命令，直接 ssh 则附加到会话并申请交互模式。</p>
        </div>
      )}
    </div>
  );
}
