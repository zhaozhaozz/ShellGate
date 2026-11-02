import { useEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { Terminal as XTerm, type IDecoration } from "@xterm/xterm";
import { FitAddon } from "@xterm/addon-fit";
import "@xterm/xterm/css/xterm.css";
import { wsUrl } from "../api";
import type { Op, Session } from "../types";
import { remaining } from "../util";
import { InlineApprovals } from "./InlineApprovals";
import { MODE_HELP } from "./Bits";

type ServerMsg =
  | { t: "hello"; session: Session; offset: number }
  | { t: "session"; session: Session }
  | { t: "op"; op: Op }
  | { t: "notice"; level: "info" | "warn"; text: string };

export interface TerminalProps {
  sessionId: string;
  session: Session | null;
  // Ops waiting for the human; shown inline at the shell cursor.
  pending: Op[];
  onSession: (s: Session) => void;
  onOp: (op: Op) => void;
  onNotice: (level: "info" | "warn", text: string) => void;
  onTakeControl: () => void;
}

// Fewer free cells than this after the prompt: start the inline widget at column 0.
const MIN_INLINE_CELLS = 40;

// Terminal renders the shared session in xterm.js and speaks the WebSocket
// protocol from docs/api.md: binary frames are raw terminal output (the server
// replays scrollback right after "hello", so the screen is reset then), text
// frames carry session/op/notice updates. Keystrokes are only forwarded while
// the human holds control and the session is running; otherwise a banner
// offers to take control instead of silently dropping input.
//
// Pending requests are drawn inside the terminal with an xterm decoration
// anchored at the cursor row, i.e. right after the prompt where the command
// would be typed. The anchor follows the cursor (re-placed after every parsed
// write and after resizes), and the React content is portalled into the
// element xterm creates for the decoration.
export function Terminal({ sessionId, session, pending, onSession, onOp, onNotice, onTakeControl }: TerminalProps) {
  const hostRef = useRef<HTMLDivElement>(null);
  const termRef = useRef<XTerm | null>(null);
  const fitRef = useRef<FitAddon | null>(null);
  const wsRef = useRef<WebSocket | null>(null);
  const sessionRef = useRef<Session | null>(session);
  const cbRef = useRef({ onSession, onOp, onNotice });
  const pendingRef = useRef<Op[]>(pending);
  const placeRef = useRef<() => void>(() => {});
  const [connected, setConnected] = useState(false);
  const [blockedHint, setBlockedHint] = useState<string | null>(null);
  const [decoEl, setDecoEl] = useState<HTMLElement | null>(null);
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
    let opened = false;
    let retry = 0;
    let reconnectTimer: number | undefined;
    let pingTimer: number | undefined;
    let hintTimer: number | undefined;

    // ---- inline approval decoration ----
    let deco: IDecoration | null = null;
    let placeKey = "";
    const dropDeco = () => {
      const d = deco;
      deco = null;
      placeKey = "";
      d?.dispose();
    };
    const place = () => {
      if (closed || !opened) return;
      const ops = pendingRef.current;
      if (ops.length === 0) { if (deco) { dropDeco(); setDecoEl(null); } return; }
      const buf = term.buffer.active;
      const line = buf.baseY + buf.cursorY;
      const x = term.cols - buf.cursorX >= MIN_INLINE_CELLS ? buf.cursorX : 0;
      const key = `${line}:${x}:${term.cols}:${ops.length}`;
      if (deco && !deco.marker.isDisposed && placeKey === key) return;
      dropDeco();
      const marker = term.registerMarker(0);
      if (!marker) return;
      const d = term.registerDecoration({ marker, x, width: term.cols - x, height: ops.length, layer: "top" });
      if (!d) { marker.dispose(); return; }
      deco = d;
      placeKey = key;
      d.onRender((el) => setDecoEl((cur) => (cur === el ? cur : el)));
      // xterm disposes the marker itself on reset or when the row leaves the
      // scrollback; re-anchor at the new cursor once the buffer settles.
      d.onDispose(() => {
        if (deco !== d) return;
        deco = null; placeKey = "";
        setDecoEl(null);
        window.setTimeout(place, 0);
      });
    };
    placeRef.current = place;
    const parsedSub = term.onWriteParsed(place);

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
      opened = true;
      place();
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
        place();
      }, 80);
    });
    ro.observe(host);

    return () => {
      closed = true;
      placeRef.current = () => {};
      ro.disconnect();
      dataSub.dispose();
      parsedSub.dispose();
      dropDeco();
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

  // Re-anchor whenever the set of pending ops changes (new request, decision made).
  useEffect(() => { pendingRef.current = pending; placeRef.current(); }, [pending]);

  const s = session;
  return (
    <div className="term-wrap">
      <StatusStrip s={s} connected={connected} />
      <div className="term-host" onClick={() => termRef.current?.focus()}><div className="term-box" ref={hostRef} /></div>
      {decoEl && pending.length > 0 && createPortal(<InlineApprovals ops={pending} onChanged={onOp} />, decoEl)}
      {blockedHint && (
        <div className="term-banner">
          <span>{blockedHint}</span>
          {s?.controller === "agent" && s.state === "running" && <button className="btn sm" onClick={() => { setBlockedHint(null); onTakeControl(); }}>接管</button>}
        </div>
      )}
    </div>
  );
}

// StatusStrip is the one place the session's live state is shown: who holds
// input, the mode (with the interactive time left), sensitive mode, the
// foreground command and queue, and the browser's own connection. It ticks
// on its own so the countdown does not re-render the terminal.
function StatusStrip({ s, connected }: { s: Session | null; connected: boolean }) {
  const [, tick] = useState(0);
  const counting = s?.mode === "interactive" && !!s.interactive_until;
  useEffect(() => {
    if (!counting) return;
    const t = setInterval(() => tick((x) => x + 1), 1000);
    return () => clearInterval(t);
  }, [counting]);
  // Once the shell is gone, controller / mode / activity no longer mean anything.
  if (s && s.state !== "running" && s.state !== "starting") {
    return (
      <div className="term-strip ended">
        <span>会话状态：<b>{s.state === "terminated" ? "已终止" : "已断开"}</b></span>
        <span>{s.state === "terminated" ? "下面是结束前的输出，不能再输入。" : "重新连接后才能继续输入。"}</span>
      </div>
    );
  }
  const cls = !s ? "" : s.sensitive ? "sensitive" : s.controller === "agent" ? "agent" : "human";
  return (
    <div className={`term-strip ${cls}`}>
      <span>控制权：<b>{!s ? "-" : s.controller === "human" ? "人类" : "Agent"}</b></span>
      <span title={MODE_HELP}>模式：<b>{!s ? "-" : s.mode === "interactive" ? "交互模式（按键直通）" : "命令模式（逐条审核）"}</b>{counting && <>（{remaining(s!.interactive_until)}）</>}</span>
      <span>敏感模式：<b>{s?.sensitive ? "开启（不记录、不转发给 Agent）" : "关闭"}</b></span>
      <span>{s?.busy ? <b>前台命令执行中{s.running_op ? `（${s.running_op}）` : ""}</b> : "空闲"}{s && s.queued_ops > 0 && <>，排队 <b>{s.queued_ops}</b></>}</span>
      <span className="right">{connected ? <b className="ok">● 已连接</b> : <b className="off">○ 连接中…</b>}</span>
    </div>
  );
}
