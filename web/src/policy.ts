import type { Decision } from "./types";

// Short names of the command-policy categories for approval cards and the
// op log. The policy page shows the full labels served by GET /api/policy
// (internal/policy.Categories); keep the two in step.
export const CATEGORY_LABEL: Record<string, string> = {
  ask_privilege: "提权",
  ask_write_outside_writable: "白名单外写删",
  deny_destructive: "破坏性操作",
  ask_sensitive_read: "读取敏感文件",
  ask_broad_read: "范围不确定的读取",
  deny_secret_exfiltration: "敏感文件外传",
  ask_network: "网络访问",
  ask_remote: "远程或容器内执行",
  ask_package_manager: "包管理",
  deny_inline_eval: "内联脚本",
  default: "默认规则",
  ask: "改变 shell 状态 / 退出",
  allow: "白名单目录",
  allow_readonly: "只读命令",
};

export const categoryLabel = (c?: string) => (c ? CATEGORY_LABEL[c] ?? c : "");

// decisionSummary is the one-line "why" shown on approval cards.
export function decisionSummary(d: Decision): string {
  if (d.source === "grant") return d.action === "allow" ? "授权设置为全部放行" : "授权要求每条命令都经人工批准";
  if (d.source === "approval") return "临时放行";
  if (!d.category) return d.reason;
  return categoryLabel(d.category);
}

// Templates of the per-connection command policy: appended, never replacing.
export const SENSITIVE_TEMPLATE = ["~/.ssh/", ".env", ".env.*", "*.pem", "*.key", "*.p12", "~/.aws/", "~/.kube/config", "~/.docker/config.json", "~/.gnupg/", "~/.netrc", "~/.git-credentials", "~/.npmrc", "~/.pypirc"];
export const TMP_TEMPLATE = ["/tmp"];

export function appendUnique(list: string[], add: string[]): string[] {
  const out = [...list];
  for (const v of add) if (v && !out.includes(v)) out.push(v);
  return out;
}

// exactCommand turns the anchored, quoted pattern of a temporary approval
// back into the command text.
export function exactCommand(p?: string): string {
  if (!p) return "";
  return p.replace(/^\^/, "").replace(/\$$/, "").replace(/\\([\\.+*?()|[\]{}^$])/g, "$1");
}
