import { useEffect, useState } from "react";
import { Navigate, Route, Routes } from "react-router-dom";
import { get, loadMeta } from "./api";
import { Layout } from "./components/Layout";
import { stopEvents } from "./events";
import { Approvals } from "./pages/Approvals";
import { Audit } from "./pages/Audit";
import { Connections } from "./pages/Connections";
import { Grants } from "./pages/Grants";
import { Login } from "./pages/Login";
import { Policy } from "./pages/Policy";
import { SessionView } from "./pages/SessionView";
import { Sessions } from "./pages/Sessions";

export function App() {
  const [authed, setAuthed] = useState<boolean | null>(null);
  const [version, setVersion] = useState("dev");

  useEffect(() => {
    loadMeta().then((m) => setVersion(m.version)).catch(() => {});
    get("/api/me").then(() => setAuthed(true)).catch(() => setAuthed(false));
    const onUnauth = () => { stopEvents(); setAuthed(false); };
    window.addEventListener("shellgate:unauthorized", onUnauth);
    return () => window.removeEventListener("shellgate:unauthorized", onUnauth);
  }, []);

  if (authed === null) return <div className="empty">加载中…</div>;
  if (!authed) return <Login onLogin={() => setAuthed(true)} />;
  return (
    <Routes>
      <Route path="/" element={<Layout version={version} onLogout={() => { stopEvents(); setAuthed(false); }} />}>
        <Route index element={<Navigate to="/sessions" replace />} />
        <Route path="sessions" element={<Sessions />} />
        <Route path="sessions/:id" element={<SessionView />} />
        <Route path="connections" element={<Connections />} />
        <Route path="approvals" element={<Approvals />} />
        <Route path="grants" element={<Grants />} />
        <Route path="policy" element={<Policy />} />
        <Route path="audit" element={<Audit />} />
        <Route path="*" element={<Navigate to="/sessions" replace />} />
      </Route>
    </Routes>
  );
}
