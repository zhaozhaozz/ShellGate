import { useEffect, useState } from "react";
import { Navigate, Route, Routes } from "react-router-dom";
import { autoLogin, get, loadMeta, savePassword } from "./api";
import { Layout } from "./components/Layout";
import { stopEvents } from "./events";
import { Approvals } from "./pages/Approvals";
import { Audit } from "./pages/Audit";
import { Grants } from "./pages/Grants";
import { Keys } from "./pages/Keys";
import { Login } from "./pages/Login";
import { Policy } from "./pages/Policy";
import { SessionView } from "./pages/SessionView";
import { Sessions } from "./pages/Sessions";
import { Settings } from "./pages/Settings";

export function App() {
  const [authed, setAuthed] = useState<boolean | null>(null);
  const [version, setVersion] = useState("dev");

  useEffect(() => {
    loadMeta().then((m) => setVersion(m.version)).catch(() => {});
    // No valid cookie (first visit, expiry, or a password change): replay the
    // remembered password before showing the login form.
    get("/api/me").then(() => setAuthed(true)).catch(async () => setAuthed(await autoLogin()));
    let retrying = false;
    const onUnauth = async () => {
      stopEvents();
      if (!retrying) {
        retrying = true;
        if (await autoLogin()) { window.location.reload(); return; }
        retrying = false;
      }
      setAuthed(false);
    };
    window.addEventListener("shellgate:unauthorized", onUnauth);
    return () => window.removeEventListener("shellgate:unauthorized", onUnauth);
  }, []);

  if (authed === null) return <div className="empty">加载中…</div>;
  if (!authed) return <Login onLogin={() => setAuthed(true)} />;
  return (
    <Routes>
      <Route path="/" element={<Layout version={version} onLogout={() => { savePassword(""); stopEvents(); setAuthed(false); }} />}>
        <Route index element={<Navigate to="/sessions" replace />} />
        <Route path="sessions" element={<Sessions />} />
        <Route path="sessions/:id" element={<SessionView />} />
        <Route path="connections" element={<Navigate to="/sessions" replace />} />
        <Route path="keys" element={<Keys />} />
        <Route path="approvals" element={<Approvals />} />
        <Route path="grants" element={<Grants />} />
        <Route path="policy" element={<Policy />} />
        <Route path="audit" element={<Audit />} />
        <Route path="settings" element={<Settings />} />
        <Route path="*" element={<Navigate to="/sessions" replace />} />
      </Route>
    </Routes>
  );
}
