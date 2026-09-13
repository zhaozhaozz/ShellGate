import type { GrantCreated } from "../types";
import { copy, remaining } from "../util";
import { useToast } from "./Toast";

// Ticket is the hand-off shown once after a grant is created: the sentence
// the user pastes to the agent, plus the raw token / MCP config / SSH command.
export function Ticket({ result }: { result: GrantCreated }) {
  const toast = useToast();
  const cp = async (text: string) => toast((await copy(text)) ? "已复制" : "复制失败，请手动选择文本", "ok");
  const mcp = JSON.stringify(result.mcp_config, null, 2);
  return (
    <div className="ticket">
      <span className="stamp">复制给 Agent</span>
      <p className="sentence">{result.ticket}</p>
      <div className="meta">
        <span>令牌只显示这一次；授权 {remaining(result.grant.expires_at)}。其中不包含任何 SSH 凭据。</span>
        <span className="actions"><button className="btn sm" onClick={() => cp(result.ticket)}>复制接入说明</button></span>
      </div>
      <div className="ticket-extra">
        <div className="row"><span className="lbl">令牌</span><code>{result.token}</code><button className="btn sm ghost" onClick={() => cp(result.token)}>复制</button></div>
        {result.ssh_command && <div className="row"><span className="lbl">SSH</span><code>{result.ssh_command}</code><button className="btn sm ghost" onClick={() => cp(result.ssh_command)}>复制</button></div>}
        <div className="row top"><span className="lbl">MCP</span><pre>{mcp}</pre><button className="btn sm ghost" onClick={() => cp(mcp)}>复制</button></div>
      </div>
    </div>
  );
}
