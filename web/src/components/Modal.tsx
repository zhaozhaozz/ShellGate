import { useEffect, useRef, type ReactNode } from "react";

// Open dialogs, innermost last: Escape closes only the topmost one (a confirm
// dialog opened over an editor must not close both).
const stack: object[] = [];

export function Modal({ title, onClose, children, foot, wide, narrow }: { title: string; onClose: () => void; children: ReactNode; foot?: ReactNode; wide?: boolean; narrow?: boolean }) {
  const self = useRef({});
  const close = useRef(onClose);
  close.current = onClose;
  useEffect(() => {
    const me = self.current;
    stack.push(me);
    const onKey = (e: KeyboardEvent) => { if (e.key === "Escape" && stack[stack.length - 1] === me) close.current(); };
    window.addEventListener("keydown", onKey);
    return () => { window.removeEventListener("keydown", onKey); stack.splice(stack.indexOf(me), 1); };
  }, []);
  return (
    <div className="modal-bg" onMouseDown={(e) => { if (e.target === e.currentTarget) onClose(); }}>
      <div className="modal" role="dialog" aria-modal="true" aria-label={title} style={wide ? { maxWidth: 860 } : narrow ? { maxWidth: 460 } : undefined}>
        <div className="modal-head"><h2>{title}</h2><button className="x" onClick={onClose} aria-label="关闭">×</button></div>
        <div className="modal-body">{children}</div>
        {foot && <div className="modal-foot">{foot}</div>}
      </div>
    </div>
  );
}
