import { useEffect, useRef } from "react";
import type { ChangeEvent } from "./types";

type Listener = (ev: ChangeEvent) => void;
const listeners = new Set<Listener>();
let source: EventSource | null = null;
let retry = 0;

// One shared EventSource for the whole app. Cookie auth works for SSE, so no
// custom headers are needed. Reconnects with a small backoff on error.
function ensureSource() {
  if (source) return;
  const es = new EventSource("/api/events");
  source = es;
  es.addEventListener("change", (e) => {
    retry = 0;
    try {
      const ev = JSON.parse((e as MessageEvent).data) as ChangeEvent;
      listeners.forEach((l) => l(ev));
    } catch { /* ignore malformed */ }
  });
  es.onerror = () => {
    es.close();
    source = null;
    if (listeners.size === 0) return;
    retry = Math.min(retry + 1, 6);
    setTimeout(() => { if (listeners.size > 0) ensureSource(); }, 1000 * 2 ** retry);
  };
}

export function stopEvents() {
  source?.close();
  source = null;
}

// useEvents calls cb for change events whose kind is in kinds ("*" = all).
export function useEvents(kinds: (ChangeEvent["kind"] | "*")[], cb: Listener) {
  const ref = useRef(cb);
  ref.current = cb;
  const key = kinds.join(",");
  useEffect(() => {
    const l: Listener = (ev) => { if (kinds.includes("*") || kinds.includes(ev.kind)) ref.current(ev); };
    listeners.add(l);
    ensureSource();
    return () => { listeners.delete(l); if (listeners.size === 0) stopEvents(); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key]);
}
