// Wire types mirroring internal/model/model.go (JSON tags are the contract).

export type SessionKind = "local" | "ssh";
export type SessionState = "starting" | "running" | "disconnected" | "terminated";
export type Controller = "human" | "agent";
export type Mode = "command" | "interactive";
export type OpKind = "exec" | "interact" | "assist";
export type OpState =
  | "pending_approval" | "queued" | "running" | "waiting_human"
  | "completed" | "failed" | "denied" | "cancelled" | "unknown";
export type Action = "allow" | "deny" | "ask";
export type Capability = "observe" | "exec" | "interact" | "assist";
export type Marker = "auto" | "suffix";

export const ALL_CAPABILITIES: Capability[] = ["observe", "exec", "interact", "assist"];
export const TERMINAL_OP_STATES: OpState[] = ["completed", "failed", "denied", "cancelled", "unknown"];

export interface LocalConfig { shell: string; dir?: string; env?: Record<string, string> }
export interface SSHConfig {
  host: string;
  port: number;
  user: string;
  auth_method: string;
  host_key?: string;
  identity_file?: string; // private-key path on the ShellGate host, read at connect time
  key_id?: string;        // a key pair managed by ShellGate (GET /api/keys)
  proxy_jump?: string;    // ssh_config ProxyJump spec, resolved through ssh_config at connect time
  jump_ids?: string[];    // jump hosts as saved SSH connections, first hop first
  proxy_id?: string;      // "" = follow the default proxy, "direct" = no proxy, else a Proxy id
  proxy_from_config?: boolean; // proxy set by the ssh_config ProxyCommand (read-only)
  alias?: string;         // set when imported from ssh_config
}

// Key pairs managed by ShellGate (GET /api/keys). Private keys never leave the server.
export interface KeyPair {
  id: string;
  name: string;
  type: string;            // ssh-ed25519, ssh-rsa, ...
  public_key: string;      // authorized_keys line
  fingerprint: string;     // SHA256:...
  source: "generated" | "file" | "pasted";
  path?: string;           // file it was imported from (source "file")
  has_passphrase: boolean;
  passphrase_saved: boolean;
  used_by: number;         // connections referencing it
  created_at: string;
}
// One entry of GET /api/keys/browse.
export interface KeyBrowseEntry {
  name: string;
  path: string;
  is_dir: boolean;
  size: number;
  modified: string;
  is_key: boolean;         // PEM private key header
  encrypted: boolean;
  public_key?: string;     // known when the key is unencrypted or <name>.pub exists
}
export interface KeyBrowseResult { dir: string; parent: string; entries: KeyBrowseEntry[] }

// One host resolved from the service user's ssh_config (GET /api/ssh-config/hosts).
export interface SSHConfigHost {
  alias: string;
  hostname: string;
  port: number;
  user: string;
  identity_files?: string[];
  identity_file?: string; // first existing identity file
  proxy_jump?: string;
  proxy_command?: string;
  proxy?: string;         // HTTP / SOCKS5 proxy recognized in proxy_command
  source?: string;
  connection_id?: string; // set when already imported
  importable: boolean;
  reason?: string;        // why not importable
}
export interface SSHConfigListing { path: string; exists: boolean; hosts: SSHConfigHost[] }
// Result of POST /api/ssh-config/sync (also what the server does on its own).
export interface SSHConfigSyncResult { path: string; added: string[]; updated: string[]; removed: string[]; errors?: Record<string, string>; synced_at: string }

export interface Connection {
  id: string;
  name: string;
  kind: SessionKind;
  local?: LocalConfig;
  ssh?: SSHConfig;
  has_credential: boolean;
  created_at: string;
  updated_at: string;
}

// A global HTTP / SOCKS5 proxy (GET /api/proxies); the password never leaves the server.
export interface Proxy {
  id: string;
  name: string;
  url: string;          // socks5:// | socks5h:// | http:// | https:// [user@]host:port
  has_password: boolean;
  is_default: boolean;
  source: "user" | "ssh_config";
  used_by: number;      // connections that pick it explicitly
  created_at: string;
  updated_at: string;
}
// Proxy test: the proxy accepting the request and the target answering are reported separately.
export interface ProxyTestResult {
  target: string;
  proxy_ok: boolean;
  error?: string;
  proxy_ms: number;
  target_status?: "responded" | "closed" | "silent";
  target_ms?: number;
  banner?: string;
}

export interface Credential { password?: string; private_key?: string; passphrase?: string }

export interface Session {
  recording_error?: string;
  id: string;
  name: string;
  connection_id?: string;
  connection_name?: string;
  kind: SessionKind;
  target: string;
  state: SessionState;
  error?: string;
  controller: Controller;
  mode: Mode;
  interactive_until?: string;
  sensitive: boolean;
  busy: boolean;
  running_op?: string;
  queued_ops: number;
  pending_approvals: number;
  waiting_human: number;
  integration: string;
  cols: number;
  rows: number;
  viewers: number;
  agent_viewers: number;
  active_grants: number;
  shell_user?: string;
  cwd?: string;        // last directory reported by the shell hook
  start_dir?: string;  // first directory reported by this shell
  home?: string;
  created_at: string;
  ended_at?: string;
}

// category: the shell-policy action that decided (e.g. ask_privilege; see
// policy.ts); cwd: directory relative paths were resolved against.
export interface Decision { action: Action; rule_id?: string; reason: string; source: string; category?: string; cwd?: string }

export interface Op {
  id: string;
  session_id: string;
  grant_id: string;
  agent_name: string;
  kind: OpKind;
  command?: string;
  message?: string;
  duration?: number;
  sensitive?: boolean;
  marker?: Marker;
  timeout?: number;
  state: OpState;
  decision?: Decision;
  exit_code?: number;
  error?: string;
  output_len: number;
  truncated: boolean;
  created_at: string;
  started_at?: string;
  finished_at?: string;
}

export type ExecutionMode = "allow" | "policy" | "ask";

export interface Grant {
  id: string;
  session_id: string;
  agent_name: string;
  capabilities: Capability[];
  require_approval: boolean;
  execution_mode: ExecutionMode;
  note?: string;
  ssh_public_key?: string;
  expires_at?: string;
  created_at: string;
  revoked_at?: string;
  last_used_at?: string;
  status: string;
}

// Grant creation and human-only retrieval return the same access ticket.
export interface GrantCreated {
  grant: Grant;
  token: string;
  ticket: string;
  mcp_config: Record<string, unknown>;
  mcp_url: string;
  base_url: string;
  ssh_command?: string;
  ssh_user?: string;
  notes: { mcp: string; ssh?: string };
}
export type GrantResult = GrantCreated;

// Body of PATCH /api/grants/{id}; omitted fields stay unchanged.
export interface GrantUpdate {
  agent_name?: string;
  capabilities?: Capability[];
  require_approval?: boolean;
  execution_mode?: ExecutionMode;
  expires_in?: number;
  note?: string;
  ssh_public_key?: string;
}

// A temporary approval ("放行 30 分钟"): the exact command of one agent in one session.
export interface Rule {
  id: string;
  agent?: string;
  session_id?: string;
  grant_id?: string;
  kind?: OpKind | "";
  cwd?: string;
  pattern?: string;
  action: Action;
  reason: string;
  expires_at?: string;
  source: string;
  created_at: string;
}

export interface Settings {
  default_interact_action: Action;
  max_interactive_seconds: number;
  audit_retention_days: number;
  output_buffer_bytes: number;
  op_output_max_bytes: number;
}

// GET /api/policy
export interface CategoryView {
  action: string;
  label: string;
  hint: string;
  defined: boolean;      // the rule file defines this action
  effect?: Action;       // in force (simple setting, else the rule file's)
  file_effect?: Action;  // as written in the rule file
  rules: number;
}
// Command policy of one scope: the global one (scope "") or a connection's.
export interface PolicyView {
  scope: string;
  inherited?: boolean;      // connection follows the global policy (view shows the global one)
  own_policies?: string[];  // global view: connections with their own policy
  rule_file: string;
  custom: boolean;
  default_rule_file: string;
  categories: CategoryView[];
  load_error?: string;
  updated_at?: string;
}

// Whitelist and sensitive paths of one connection ("adhoc" = ad-hoc local shells).
export interface ConnectionPolicy {
  connection_id: string;
  writable_dirs: string[];
  sensitive_paths: string[];
  start_dir?: string;  // observed first directory of the last shell
  home?: string;
  // The connection's own rule file and simple settings; absent = follows the global policy.
  command_policy?: { rule_file?: string; categories?: Record<string, Action> };
  updated_at?: string;
}

// shell-policy explain result (POST /api/policy/test).
export interface PolicyStep { command: string; rule_id: string; mode: string; action?: string; effect?: Action; reason?: string; partial?: boolean }
export interface PolicyPath { raw: string; absolute?: string; scope: string; writable?: boolean; sensitive?: boolean; maybe_sensitive?: boolean }
export interface PolicyOperation { type: string; target?: string; paths?: PolicyPath[] }
export interface PolicyResult { effect: Action; action: string; rule_id?: string; reason?: string; risk_score: number; tags?: string[]; steps?: PolicyStep[]; operations?: PolicyOperation[] }
export interface PolicyTestResult {
  decision: Decision;
  result?: PolicyResult;
  env: { cwd: string; home: string; writable_dirs: string[] | null; sensitive_paths: string[] | null };
  own_policy: boolean; // judged by the connection's own policy
}

export interface AuditEvent {
  id: number;
  ts: string;
  type: string;
  session_id?: string;
  agent?: string;
  op_id?: string;
  detail?: Record<string, unknown>;
}

export interface Meta { version: string; public_url: string; ssh_addr: string; ssh_host_fingerprint: string }

// Connect flow (POST /api/connections/{id}/sessions, /api/connect-attempts/{id}, /api/sessions/{id}/reconnect).
export interface HostKeyChallenge {
  attempt_id: string;
  type: "hostkey";
  fingerprint: string;
  key_type: string;
  host: string;
  changed: boolean;
}
export interface PromptChallenge {
  attempt_id: string;
  type: "prompt";
  instruction?: string;
  prompts: { text: string; echo: boolean }[];
}
export type Challenge = HostKeyChallenge | PromptChallenge;
export interface ConnectResult { session?: Session; challenge?: Challenge; pending?: boolean; attempt_id?: string }

export interface OutputChunk { data: string; offset: number; gap: boolean }
export interface OpOutput { data: string; truncated: boolean }

// SSE change event payload.
export interface ChangeEvent { kind: "session" | "op" | "grant" | "rule" | "connection" | "policy" | "proxy"; id?: string; session_id?: string }
