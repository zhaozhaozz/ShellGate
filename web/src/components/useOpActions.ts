import { useState } from "react";
import { post } from "../api";
import type { Op } from "../types";
import { errMsg } from "../util";
import { useToast } from "./Toast";

export const TEMP_DURATIONS = [["600", "10 分钟"], ["1800", "30 分钟"], ["3600", "1 小时"], ["21600", "6 小时"]] as const;

// useOpActions holds the human-side actions on one op record (approve, deny,
// resolve, cancel, enter sensitive mode). Both the sidebar card and the bar
// above the terminal use it, so a decision always targets the exact op it was
// shown for.
export function useOpActions(op: Op, onChanged: (op: Op) => void) {
  const toast = useToast();
  const [busy, setBusy] = useState(false);

  const act = async (path: string, body?: unknown, okMsg?: string) => {
    setBusy(true);
    try {
      const r = await post<Op>(`/api/ops/${encodeURIComponent(op.id)}/${path}`, body);
      onChanged(r);
      if (okMsg) toast(okMsg);
    } catch (e) { toast(errMsg(e), "err"); } finally { setBusy(false); }
  };
  const sensitiveOn = async () => {
    setBusy(true);
    try { await post(`/api/sessions/${encodeURIComponent(op.session_id)}/sensitive`, { on: true }); toast("已进入敏感模式，Agent 输入已暂停"); }
    catch (e) { toast(errMsg(e), "err"); } finally { setBusy(false); }
  };
  return { busy, act, sensitiveOn };
}
