import { useEffect, useRef, useState, type ReactNode } from "react";
import { Terminal as XTerm } from "@xterm/xterm";
import { FitAddon } from "@xterm/addon-fit";
import "@xterm/xterm/css/xterm.css";
import { wsUrl } from "../api";
import type { Op, Session } from "../types";

type ServerMsg =
  | { t: "hello"; session: Session; offset: number }
  | { t: "session"; session: Session }
  | { t: "op"; op: Op }
  | { t: "notice"; level: "info" | "warn"; text: string };

export interface TerminalProps {
  sessionId: string;
  session: Session | null;
  onSession: (s: Session) => void;
  onOp: (op: Op) => void;
  onNotice: (level: "info" | "warn", text: string) => void;
  onTakeControl: () => void;
  // Rendered between the status strip and the terminal output (approval bar).
  toolbar?: ReactNode;
}

// Terminal renders the shared session in xterm.js and speaks the WebSocket
// protocol from docs/api.md: binary frames are raw terminal output (the server
// replays scrollback right after "hello", so the screen is reset then), text
// frames carry session/op/notice updates. Keystrokes are only forwarded while
// the human holds control and the session is running; otherwise a banner
// offers to take control instead of silently dropping input.
export function Terminal({ sessionId, session, onSession, onOp, onNotice, onTakeControl, toolbar }: TerminalProps) {
  const hostRef = useRef<HTMLDivElement>(null);
  const termRef = useRef<XTerm | null>(null);
  const fitRef = useRef<FitAddon | null>(null);
  const wsRef = useRef<WebSocket | null>(null);
  const sessionRef = useRef<Session | null>(session);
  const cbRef = useRef({ onSession, onOp, onNotice });
  const [connected, setConnected] = useState(false);
  const [blockedHint, setBlockedHint] = useState<string | null>(null);
  sessionRef.current = session;
  cbRef.current = { onSession, onOp, onNotice };

  useEffect(() => {
    const host = hostRef.current;
    if (!host) return;
    const term = new XTerm({
      cursorBlink: true,
      scrollback: 5000,
      fontSize: 13,
      fontFamily: '"MesloLGS NF", ui-monospace, "JetBrains Mono", "SFMono-Regular", Menlo, Consolas, monospace',
      theme: { background: "#0d1321", foreground: "#d6deeb", cursor: "#f2c14e", selectionBackground: "rgba(242,193,78,0.35)" },
      allowProposedApi: true,
    });
    const fit = new FitAddon();
    term.loadAddon(fit);
    termRef.current = term;
    fitRef.current = fit;

    let closed = false;
    let retry = 0;
    let reconnectTimer: number | undefined;
    let pingTimer: number | undefined;
    let hintTimer: number | undefined;

    const send = (msg: unknown) => {
      const ws = wsRef.current;
      if (ws && ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify(msg));
    };
    const sendResize = () => {
      const t = termRef.current;
      if (t) send({ t: "resize", cols: t.cols, rows: t.rows });
    };

    const connect = () => {
      if (closed) return;
      const ws = new WebSocket(wsUrl(`/api/sessions/${encodeURIComponent(sessionId)}/ws`));
      ws.binaryType = "arraybuffer";
      wsRef.current = ws;
      ws.onopen = () => {
        retry = 0;
        setConnected(true);
        sendResize();
        pingTimer = window.setInterval(() => send({ t: "ping" }), 25000);
      };
      ws.onmessage = (ev) => {
        if (ev.data instanceof ArrayBuffer) { term.write(new Uint8Array(ev.data)); return; }
        let msg: ServerMsg;
        try { msg = JSON.parse(ev.data as string) as ServerMsg; } catch { return; }
        switch (msg.t) {
          case "hello":
            term.reset(); // scrollback replay follows
            cbRef.current.onSession(msg.session);
            break;
          case "session": cbRef.current.onSession(msg.session); break;
          case "op": cbRef.current.onOp(msg.op); break;
          case "notice": cbRef.current.onNotice(msg.level, msg.text); break;
        }
      };
      ws.onclose = () => {
        setConnected(false);
        if (pingTimer) { clearInterval(pingTimer); pingTimer = undefined; }
        if (closed) return;
        const s = sessionRef.current;
        if (s && s.state === "terminated") return;
        retry = Math.min(retry + 1, 6);
        reconnectTimer = window.setTimeout(connect, 500 * 2 ** retry);
      };
      ws.onerror = () => { /* onclose follows */ };
    };
    // Open the terminal only once the bundled MesloLGS NF is available: xterm
    // measures the cell size at open, so a late font swap would misalign the
    // grid. After a short wait fall back to the system monospace font.
    const fontReady = Promise.race([
      document.fonts.load('13px "MesloLGS NF"').catch(() => undefined),
      new Promise<void>((resolve) => setTimeout(resolve, 3000)),
    ]);
    fontReady.then(() => {
      if (closed) return;
      term.open(host);
      try { fit.fit(); } catch { /* container hidden */ }
      connect();
    });

    const dataSub = term.onData((data) => {
      const s = sessionRef.current;
      if (!s || s.state !== "running") {
        setBlockedHint(s?.state === "disconnected" ? "会话已断开，请先重新连接" : "会话未运行");
      } else if (s.controller !== "human") {
        setBlockedHint("Agent 控制中 — 点击「接管」以输入");
      } else {
        send({ t: "input", data });
        return;
      }
      if (hintTimer) clearTimeout(hintTimer);
      hintTimer = window.setTimeout(() => setBlockedHint(null), 2500);
    });

    // Fit on container resize (debounced) and tell the server the new size.
    let fitTimer: number | undefined;
    const ro = new ResizeObserver(() => {
      if (fitTimer) clearTimeout(fitTimer);
      fitTimer = window.setTimeout(() => {
        const before = `${term.cols}x${term.rows}`;
        try { fit.fit(); } catch { /* not visible */ }
        if (`${term.cols}x${term.rows}` !== before) sendResize();
      }, 80);
    });
    ro.observe(host);

    return () => {
      closed = true;
      ro.disconnect();
      dataSub.dispose();
      if (reconnectTimer) clearTimeout(reconnectTimer);
      if (pingTimer) clearInterval(pingTimer);
      if (fitTimer) clearTimeout(fitTimer);
      if (hintTimer) clearTimeout(hintTimer);
      wsRef.current?.close();
      wsRef.current = null;
      term.dispose();
      termRef.current = null;
    };
  }, [sessionId]);

  const s = session;
  const stripClass = !s ? "" : s.sensitive ? "sensitive" : s.controller === "agent" ? "agent" : "human";
  return (
    <div className="term-wrap">
      <div className={`term-strip ${stripClass}`}>
        <span>控制权：<b>{!s ? "-" : s.controller === "human" ? "人类" : "Agent"}</b></span>
        <span>模式：<b>{!s ? "-" : s.mode === "interactive" ? "授权交互" : "命令审核"}</b></span>
        <span>敏感模式：<b>{s?.sensitive ? "开启（不记录、不转发给 Agent）" : "关闭"}</b></span>
        <span>{s?.busy ? <b>前台命令执行中{s.running_op ? `（${s.running_op}）` : ""}</b> : "空闲"}</span>
        <span className="right">{connected ? <b className="ok">● 已连接</b> : <b className="off">○ 连接中…</b>}</span>
      </div>
      {toolbar}
      <div className="term-host" ref={hostRef} onClick={() => termRef.current?.focus()} />
      {blockedHint && (
        <div className="term-banner">
          <span>{blockedHint}</span>
          {s?.controller === "agent" && s.state === "running" && <button className="btn sm" onClick={() => { setBlockedHint(null); onTakeControl(); }}>接管</button>}
        </div>
      )}
    </div>
  );
}
