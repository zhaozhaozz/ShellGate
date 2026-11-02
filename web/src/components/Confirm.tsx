import { createContext, useCallback, useContext, useMemo, useRef, useState, type ReactNode } from "react";
import { Modal } from "./Modal";

// Confirm dialogs: same name and shape in ShellGate and DockGate. They replace
// window.confirm / window.prompt so a destructive action can name its verb
// ("删除", "终止"), explain the consequence and use the danger colour.

export interface ConfirmOptions {
  title: string;
  body?: ReactNode;      // what happens, in plain words
  confirmLabel?: string; // the concrete verb; defaults to 确定
  danger?: boolean;      // destructive: red confirm button, focus starts on 取消
}

export interface PromptOptions {
  title: string;
  label: string;
  initial?: string;
  placeholder?: string;
  confirmLabel?: string;
}

type Request = { id: number } & (
  | { kind: "confirm"; opts: ConfirmOptions; resolve: (ok: boolean) => void }
  | { kind: "prompt"; opts: PromptOptions; resolve: (value: string | null) => void });

type Api = {
  confirm: (o: ConfirmOptions) => Promise<boolean>;
  prompt: (o: PromptOptions) => Promise<string | null>;
};

const Ctx = createContext<Api>({ confirm: async () => false, prompt: async () => null });

export function ConfirmProvider({ children }: { children: ReactNode }) {
  const [req, setReq] = useState<Request | null>(null);
  const current = useRef<Request | null>(null);
  const seq = useRef(0);
  // A new request replaces an open one; the replaced one resolves as cancelled.
  const open = useCallback((r: Request) => {
    const prev = current.current;
    if (prev) { if (prev.kind === "confirm") prev.resolve(false); else prev.resolve(null); }
    current.current = r;
    setReq(r);
  }, []);
  const api = useMemo<Api>(() => ({
    confirm: (opts) => new Promise<boolean>((resolve) => open({ id: ++seq.current, kind: "confirm", opts, resolve })),
    prompt: (opts) => new Promise<string | null>((resolve) => open({ id: ++seq.current, kind: "prompt", opts, resolve })),
  }), [open]);
  const done = useCallback(() => { current.current = null; setReq(null); }, []);
  return (
    <Ctx.Provider value={api}>
      {children}
      {req && <Dialog key={req.id} req={req} onDone={done} />}
    </Ctx.Provider>
  );
}

export const useConfirm = () => useContext(Ctx).confirm;
export const usePrompt = () => useContext(Ctx).prompt;

function Dialog({ req, onDone }: { req: Request; onDone: () => void }) {
  const [text, setText] = useState(req.kind === "prompt" ? req.opts.initial ?? "" : "");
  const finish = (ok: boolean) => {
    if (req.kind === "confirm") req.resolve(ok);
    else req.resolve(ok && text.trim() ? text.trim() : null);
    onDone();
  };
  const danger = req.kind === "confirm" && !!req.opts.danger;
  const label = req.opts.confirmLabel ?? "确定";
  return (
    <Modal title={req.opts.title} narrow onClose={() => finish(false)} foot={<>
      <button className="btn" onClick={() => finish(false)} autoFocus={danger}>取消</button>
      <button className={`btn ${danger ? "danger solid" : "primary"}`} onClick={() => finish(true)} autoFocus={req.kind === "confirm" && !danger}
        disabled={req.kind === "prompt" && !text.trim()}>{label}</button>
    </>}>
      {req.kind === "confirm"
        ? (req.opts.body ? <div className="confirm-body">{req.opts.body}</div> : null)
        : (
          <form onSubmit={(e) => { e.preventDefault(); if (text.trim()) finish(true); }}>
            <div className="field" style={{ marginBottom: 0 }}>
              <label>{req.opts.label}</label>
              <input type="text" value={text} placeholder={req.opts.placeholder} autoFocus onChange={(e) => setText(e.target.value)} />
            </div>
          </form>
        )}
    </Modal>
  );
}
