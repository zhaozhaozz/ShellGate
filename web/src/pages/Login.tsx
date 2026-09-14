import { useState } from "react";
import { post, savePassword, savedPassword } from "../api";
import { Logo } from "../components/Layout";
import { errMsg } from "../util";

export function Login({ onLogin }: { onLogin: () => void }) {
  const [pw, setPw] = useState("");
  const [remember, setRemember] = useState(true);
  const [err, setErr] = useState(savedPassword() ? "保存的密码已失效，请重新输入。" : "");
  const [busy, setBusy] = useState(false);
  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true); setErr("");
    try {
      await post("/api/login", { password: pw });
      savePassword(remember ? pw : "");
      onLogin();
    } catch (x) { setErr(errMsg(x)); } finally { setBusy(false); }
  };
  return (
    <div className="login">
      <form className="box" onSubmit={submit}>
        <div className="brand"><Logo size={30} /><span>ShellGate<small>Shared shell sessions for humans and agents</small></span></div>
        <div className="field">
          <label htmlFor="pw">登录密码</label>
          <input id="pw" type="password" value={pw} onChange={(e) => setPw(e.target.value)} autoFocus autoComplete="current-password" />
          <span className="hint">首次启动时密码打印在服务日志里；也可以通过 SHELLGATE_PASSWORD 固定，或运行 <span className="mono">shellgate reset-password</span> 重新生成。</span>
        </div>
        <div className="field">
          <label className="inline" style={{ fontWeight: 600 }}><input type="checkbox" checked={remember} onChange={(e) => setRemember(e.target.checked)} /> 记住密码</label>
          <span className="hint">保存在本浏览器的 localStorage，登录状态失效时自动重新登录；退出登录会清除。登录本身在服务端有效 30 天，服务重启也不会失效。</span>
        </div>
        {err && <div className="err">{err}</div>}
        <button className="btn primary" type="submit" disabled={busy || !pw} style={{ width: "100%", justifyContent: "center" }}>{busy ? "验证中…" : "登录"}</button>
      </form>
    </div>
  );
}
