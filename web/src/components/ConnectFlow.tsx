import { useCallback, useEffect, useRef, useState } from "react";
import { get, post } from "../api";
import type { Challenge, ConnectResult, Credential, Session } from "../types";
import { errMsg } from "../util";
import { Modal } from "./Modal";

export interface ConnectFlowProps {
  title: string;
  // Which credential to collect before the first request (null = none needed).
  askCredential: "password" | "key" | null;
  // Performs the first request (POST .../sessions or .../reconnect) with the collected credential.
  begin: (cred?: Credential) => Promise<ConnectResult>;
  onDone: (s: Session) => void;
  onCancel: () => void;
}

interface ConnectLog { lines: string[]; next: number; done: boolean; error?: string }

const LOG_POLL_MS = 400;

// ConnectFlow drives the in-app authentication loop: optionally collect the
// SSH credential in the trusted UI, send the connect request, then answer
// every challenge the server raises (host key confirmation, keyboard-
// interactive prompts such as MFA) until a session is returned or it fails.
// While an SSH attempt runs, the server's verbose connect log is polled and
// shown so the user can see where a slow or failing connection is stuck.
export function ConnectFlow({ title, askCredential, begin, onDone, onCancel }: ConnectFlowProps) {
  const [step, setStep] = useState<"credential" | "working" | "challenge" | "error">(askCredential ? "credential" : "working");
  const [challenge, setChallenge] = useState<Challenge | null>(null);
  const [err, setErr] = useState("");
  const [password, setPassword] = useState("");
  const [privateKey, setPrivateKey] = useState("");
  const [passphrase, setPassphrase] = useState("");
  const [answers, setAnswers] = useState<string[]>([]);
  const [log, setLog] = useState<string[]>([]);
  const [attemptId, setAttemptId] = useState<string | null>(null);
  const started = useRef(false);
  const lastCred = useRef<Credential | undefined>(undefined);
  // Log polling state lives in refs so the timer callbacks never see stale values.
  const attemptRef = useRef<string | null>(null);
  const logNext = useRef(0);
  const logTimer = useRef<number | undefined>(undefined);
  const logDone = useRef(false);
  const closed = useRef(false);
  const preRef = useRef<HTMLPreElement | null>(null);

  const stopLogPolling = useCallback(() => {
    if (logTimer.current) { clearTimeout(logTimer.current); logTimer.current = undefined; }
  }, []);

  // fetchLog appends any new log lines of the current attempt; returns whether the attempt is finished.
  const fetchLog = useCallback(async (): Promise<boolean> => {
    const id = attemptRef.current;
    if (!id) return true;
    const after = logNext.current;
    try {
      const r = await get<ConnectLog>(`/api/connect-attempts/${encodeURIComponent(id)}/log?after=${after}`);
      if (closed.current) return true;
      // Two fetches can race (poll + final fetch); only the first one to
      // return for a given cursor may append, otherwise lines would repeat.
      if (attemptRef.current !== id || logNext.current !== after) return r.done;
      if (r.lines.length > 0) setLog((xs) => [...xs, ...r.lines]);
      logNext.current = r.next;
      if (r.done) logDone.current = true;
      return r.done;
    } catch {
      return false; // transient; keep polling while the attempt is alive
    }
  }, []);

  const pollLog = useCallback(() => {
    stopLogPolling();
    const tick = async () => {
      if (closed.current) return;
      const done = await fetchLog();
      if (closed.current || done) return;
      logTimer.current = window.setTimeout(tick, LOG_POLL_MS);
    };
    void tick();
  }, [fetchLog, stopLogPolling]);

  // trackAttempt starts (or continues) log polling for the attempt id found in a response.
  const trackAttempt = useCallback((id: string) => {
    if (attemptRef.current === id) return;
    attemptRef.current = id;
    logNext.current = 0;
    logDone.current = false;
    setLog([]);
    setAttemptId(id);
    pollLog();
  }, [pollLog]);

  const handle = useCallback((p: Promise<ConnectResult>) => {
    setStep("working");
    p.then(async (r) => {
      if (closed.current) return;
      if (r.attempt_id) trackAttempt(r.attempt_id);
      if (r.session) {
        // Pull the final lines (PTY/shell messages) before handing over.
        stopLogPolling();
        await fetchLog();
        if (!closed.current) onDone(r.session);
        return;
      }
      // The server answers "pending" while the connect is still in progress;
      // keep waiting on the same attempt.
      if (r.pending && r.attempt_id) { handle(post<ConnectResult>(`/api/connect-attempts/${encodeURIComponent(r.attempt_id)}`, {})); return; }
      if (r.challenge) {
        if (r.challenge.attempt_id) trackAttempt(r.challenge.attempt_id);
        setChallenge(r.challenge);
        setAnswers(r.challenge.type === "prompt" ? r.challenge.prompts.map(() => "") : []);
        setStep("challenge");
        return;
      }
      setErr("服务端返回了未知结果"); setStep("error");
    }).catch(async (e) => {
      // A failed connect still reports its attempt id so the log can be shown.
      const failedId = (e as { body?: { attempt_id?: string } }).body?.attempt_id;
      if (failedId) trackAttempt(failedId);
      if (closed.current) return;
      // Finished attempts stay readable, so the failure reason lands in the log too.
      stopLogPolling();
      await fetchLog();
      if (closed.current) return;
      setErr(errMsg(e)); setStep("error");
    });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [trackAttempt, fetchLog, stopLogPolling, onDone]);

  useEffect(() => {
    if (askCredential || started.current) return;
    started.current = true;
    handle(begin());
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => () => { closed.current = true; stopLogPolling(); }, [stopLogPolling]);

  // Keep the newest log line in view.
  useEffect(() => {
    const el = preRef.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [log, step]);

  const submitCredential = (e: React.FormEvent) => {
    e.preventDefault();
    const cred: Credential = askCredential === "password" ? { password } : { private_key: privateKey, passphrase: passphrase || undefined };
    lastCred.current = cred;
    handle(begin(cred));
  };
  const answer = (body: unknown) => {
    if (!challenge) return;
    handle(post<ConnectResult>(`/api/connect-attempts/${encodeURIComponent(challenge.attempt_id)}`, body));
  };
  const finish = (cb: () => void) => { closed.current = true; stopLogPolling(); cb(); };
  const cancelAttempt = () => {
    const id = challenge?.attempt_id ?? attemptRef.current;
    if (id) post(`/api/connect-attempts/${encodeURIComponent(id)}`, { cancel: true }).catch(() => {});
    finish(onCancel);
  };
  // retry restarts the whole flow with the credential collected earlier (if any).
  const retry = () => {
    stopLogPolling();
    attemptRef.current = null;
    logNext.current = 0;
    logDone.current = false;
    setLog([]);
    setAttemptId(null);
    setChallenge(null);
    setErr("");
    handle(begin(lastCred.current));
  };

  // Only SSH connects produce an attempt id; local shells show no log panel.
  const logPanel = attemptId ? (
    <div className="connlog-wrap">
      <div className="connlog-title">连接日志<span className="note mono"> · {attemptId}</span></div>
      <pre className="connlog" ref={preRef}>{log.length > 0 ? log.join("\n") : "等待日志…"}</pre>
    </div>
  ) : null;

  if (step === "credential") {
    return (
      <Modal title={title} onClose={() => finish(onCancel)}>
        <form onSubmit={submitCredential}>
          <p className="note">凭据只在本服务内用于建立连接，不会交给 Agent。</p>
          {askCredential === "password" ? (
            <div className="field"><label>SSH 密码</label><input type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoFocus /></div>
          ) : (
            <>
              <div className="field"><label>私钥（PEM）</label><textarea value={privateKey} onChange={(e) => setPrivateKey(e.target.value)} placeholder="-----BEGIN OPENSSH PRIVATE KEY-----" /></div>
              <div className="field"><label>私钥口令（可选）</label><input type="password" value={passphrase} onChange={(e) => setPassphrase(e.target.value)} /></div>
            </>
          )}
          <div className="modal-foot" style={{ padding: "8px 0 0" }}>
            <button type="button" className="btn" onClick={() => finish(onCancel)}>取消</button>
            <button type="submit" className="btn primary" disabled={askCredential === "password" ? !password : !privateKey}>连接</button>
          </div>
        </form>
      </Modal>
    );
  }
  if (step === "working") {
    return (
      <Modal title={title} onClose={cancelAttempt}>
        <div className="connecting"><span className="spinner" aria-hidden="true" />正在连接…</div>
        {logPanel}
      </Modal>
    );
  }
  if (step === "error") {
    return (
      <Modal title={title} onClose={() => finish(onCancel)} foot={<>
        <button className="btn" onClick={() => finish(onCancel)}>关闭</button>
        <button className="btn primary" onClick={retry}>重试</button>
      </>}>
        <div className="err">{err}</div>
        {logPanel}
      </Modal>
    );
  }
  if (challenge?.type === "hostkey") {
    return (
      <Modal title="确认主机身份" onClose={cancelAttempt} foot={<>
        <button className="btn" onClick={cancelAttempt}>取消</button>
        <button className={`btn ${challenge.changed ? "danger" : "primary"}`} onClick={() => answer({ accept_hostkey: true })}>{challenge.changed ? "我确认主机密钥已更换，接受" : "接受并继续"}</button>
      </>}>
        {challenge.changed && <div className="err">警告：{challenge.host} 的主机密钥与之前记录的不同。这可能意味着中间人攻击或主机已重装。除非你确定原因，否则不要接受。</div>}
        {!challenge.changed && <p>首次连接 <span className="mono">{challenge.host}</span>，请核对主机指纹。</p>}
        <dl className="kv">
          <dt>主机</dt><dd className="mono">{challenge.host}</dd>
          <dt>密钥类型</dt><dd className="mono">{challenge.key_type}</dd>
          <dt>指纹</dt><dd className="mono">{challenge.fingerprint}</dd>
        </dl>
        {logPanel}
      </Modal>
    );
  }
  if (challenge?.type === "prompt") {
    return (
      <Modal title="需要补充认证信息" onClose={cancelAttempt}>
        <form onSubmit={(e) => { e.preventDefault(); answer({ answers }); }}>
          {challenge.instruction && <p className="note" style={{ whiteSpace: "pre-wrap" }}>{challenge.instruction}</p>}
          {challenge.prompts.map((p, i) => (
            <div className="field" key={i}>
              <label>{p.text || `输入 ${i + 1}`}</label>
              <input type={p.echo ? "text" : "password"} value={answers[i] ?? ""} autoFocus={i === 0} onChange={(e) => setAnswers((xs) => xs.map((x, j) => (j === i ? e.target.value : x)))} />
            </div>
          ))}
          {challenge.prompts.length === 0 && <p className="note">服务端要求确认，无需输入。</p>}
          <div className="modal-foot" style={{ padding: "8px 0 0" }}>
            <button type="button" className="btn" onClick={cancelAttempt}>取消</button>
            <button type="submit" className="btn primary">提交</button>
          </div>
        </form>
        {logPanel}
      </Modal>
    );
  }
  return null;
}

// credentialNeeded says which credential the UI must collect before opening a
// session on a connection: none for local shells, when one is saved, or when
// the connection references an identity file the server reads itself.
export function credentialNeeded(kind: string, authMethod: string | undefined, hasCredential: boolean, identityFile?: string, keyId?: string): "password" | "key" | null {
  if (kind !== "ssh" || hasCredential || identityFile || keyId) return null;
  return authMethod === "key" ? "key" : "password";
}
