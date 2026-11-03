# ShellGate HTTP API

All JSON. Errors: `{"error": "<message>", "code": "<machine_code>"}` with a 4xx/5xx status.
Common codes: `unauthorized`, `forbidden`, `not_found`, `invalid`, `human_in_control`,
`sensitive_mode`, `not_interactive`, `session_not_running`, `capability_missing`,
`grant_revoked`, `grant_expired`, `op_not_pending`, `busy`.

Types are defined in `internal/model/model.go`; the JSON tags there are the wire format.

## Authentication

- **Human (web UI)**: `POST /api/login {"password"}` sets an HttpOnly cookie `sg_session` (30 days; sessions are stored hashed in SQLite, so they survive restarts, and are invalidated by a password change).
  `POST /api/logout`. `GET /api/me` → `{"role":"user"}` or 401. Everything under `/api/` except
  `/api/login`, `/api/health`, `/api/meta` and `/api/agent/...` requires the cookie.
- **Agent**: `Authorization: Bearer sg_<token>` (the grant token) on `/api/agent/...` and `/mcp`.

`GET /api/health` → `{"ok":true,"version"}`; `GET /api/meta` → `{"version","public_url","ssh_addr","ssh_host_fingerprint"}`.

## Human API

### Connections (saved configs)

- `GET /api/connections` → `Connection[]`
- `POST /api/connections` body: `{name, kind, local?, ssh?, credential?: {password, private_key, passphrase}, save_credential: bool}` → `Connection`
- `PUT /api/connections/{id}` same body (credential omitted = keep; `clear_credential: true` removes) → `Connection`
- `DELETE /api/connections/{id}`
- `POST /api/connections/{id}/duplicate` body: the create body plus `copy_credential: bool` → `Connection` (201). Creates a new connection from the edited copy; with `copy_credential` and no new credential in the body, the source's saved credential is copied server-side. `ssh.alias` and `ssh.host_key` are never carried over, so a copy of a synced host is an ordinary editable connection.

`SSHConfig` fields: `host, port, user, auth_method ("password"|"key"), host_key, identity_file, key_id, proxy_jump, jump_ids, proxy_id, proxy_from_config, alias`.
`jump_ids` is the jump-host chain as saved SSH connections, first hop first: each hop authenticates with that connection's saved
credential, managed key or key file (its own jumps and proxy are not used). It cannot include the connection itself and cannot be
combined with `proxy_jump` (400); a connection used as a jump cannot be deleted (`409 in_use`). Synced hosts keep the file's
`proxy_jump`; when the file sets none, `jump_ids` can be chosen and survives refreshes.
`proxy_id` picks the proxy for the first hop (the target, or the first `proxy_jump` host): empty = the default proxy (direct when
there is none), `"direct"` = no proxy, otherwise a proxy id (400 when it does not exist). `proxy_from_config` is set by the
ssh_config sync when the proxy comes from the host's `ProxyCommand`; such a choice cannot be changed through the API.
`identity_file` is a private-key path on the ShellGate host, read at connect time (never returned); when set, no credential
prompt is needed to open a session. `proxy_jump` is an ssh_config ProxyJump spec (`[user@]host[:port][,...]`) whose hosts are
resolved through ssh_config at connect time. `alias` marks connections imported from ssh_config.

### Proxies (global)

- `GET /api/proxies` → `Proxy[]` `{id, name, url, has_password, is_default, source: "user"|"ssh_config", used_by, created_at, updated_at}` — `url` never carries a password; `used_by` counts connections that pick the proxy explicitly.
- `POST /api/proxies` `{name?, url, password?, is_default?}` → `Proxy` (201). `url` is `socks5://`, `socks5h://` (the proxy resolves the target name), `http://` or `https://` `[user@]host:port`; a password written into it (`user:pass@`) is moved to the sealed password. `name` defaults to `host:port`.
- `PUT /api/proxies/{id}` `{name?, url, password?, clear_password?, is_default?}` → `Proxy` (password omitted = keep). `is_default: true` makes it the only default; `false` clears it if it was the default.
- `DELETE /api/proxies/{id}` → 204; `409 in_use` while connections pick it explicitly. Deleting the default leaves connections that follow the default going direct.
- `POST /api/proxies/{id}/test` `{target: "host:port"}` → `{target, proxy_ok, error?, proxy_ms, target_status?, target_ms?, banner?}` — asks the proxy for a tunnel to `target`, then waits up to 12 s for the target's first bytes. The stages are reported separately because many proxies accept before they have reached the target: `target_status` is `responded` (data arrived; `banner` is its first line, e.g. `SSH-2.0-…`), `closed` (the proxy closed the tunnel without data: it could not reach the target) or `silent` (nothing arrived; normal for services where the client speaks first).

### Key pairs (managed by ShellGate)

`KeyPair`: `{id, name, type, public_key, fingerprint, source, path, has_passphrase, passphrase_saved, used_by, created_at}` —
`type` is the SSH key type (`ssh-ed25519`, `ssh-rsa`, `ecdsa-sha2-nistp256`, ...), `public_key` the authorized_keys line
(with comment), `fingerprint` `SHA256:...`, `source` one of `generated` | `file` | `pasted`, `path` the file it was imported
from (source `file`), `has_passphrase` whether the stored PEM is encrypted, `passphrase_saved` whether the passphrase is
stored alongside (otherwise it is asked for in the browser at connect time), `used_by` the number of connections referencing
it. Private keys are stored AES-GCM sealed and are never returned by any endpoint.

- `GET /api/keys` → `KeyPair[]`
- `POST /api/keys/generate` `{name, type: "ed25519" | "rsa"}` → `KeyPair` (201). rsa is 4096 bits.
- `POST /api/keys/import` `{name, path?, private_key?, passphrase?, save_passphrase?: bool}` → `KeyPair` (201). Exactly one of
  `path` (a private key file on the ShellGate host) or `private_key` (PEM text). An encrypted key needs `passphrase`
  (otherwise 400 with code `passphrase_required`); with `save_passphrase` (default true) it is stored sealed with the key.
- `PATCH /api/keys/{id}` `{name}` → `KeyPair`
- `DELETE /api/keys/{id}` → 204, or 409 `in_use` when `used_by > 0`.
- `GET /api/keys/browse?dir=<absolute path>` → `{dir, parent, entries: [{name, path, is_dir, size, modified, is_key, encrypted, public_key}]}`.
  `dir` defaults to `~/.ssh` of the service user; `parent` is empty at `/`. `is_key` = the file starts with a PEM
  `-----BEGIN ... PRIVATE KEY-----` header; `public_key` is filled when the key is unencrypted or a sibling `<name>.pub` exists.
  Directories come first, then files, both sorted by name; hidden entries are included.

Connections: `ssh.key_id` references a key pair. When set, no credential prompt is needed to open a session. Precedence at
connect time: a credential passed in the request > the connection's saved credential > `key_id` > `identity_file`.

### ssh_config hosts (synced automatically)

The service mirrors the importable hosts of its user's ssh_config (`SHELLGATE_SSH_CONFIG`, default `~/.ssh/config`) into
connections: at startup and within a few seconds of any change to the file or its `Include`s, one connection per concrete
`Host` alias is created or refreshed (name = alias, `ssh.alias` set, `auth_method` = `key` when an identity file is configured),
and alias-bound connections whose Host disappeared are removed. Saved credentials and accepted host keys survive refreshes.
A `ProxyCommand` that only relays through an HTTP / SOCKS5 proxy (`nc -X 5|connect -x`, `ncat --proxy`, `connect -S|-H`,
`corkscrew`, ending in `%h %p`) is mapped to a global proxy with that URL (an existing one, or a new one with `source: "ssh_config"`)
and set as the connection's `proxy_id` with `proxy_from_config`; hosts with any other `ProxyCommand`, or with both `ProxyJump` and
`ProxyCommand`, are skipped. Synced connections cannot be deleted through the API (409); only their credential, managed key and
(when the file sets no proxy) proxy choice can be edited; the target is owned by ssh_config.

- `GET /api/ssh-config/hosts` → `{"path", "exists", "hosts": [{alias, hostname, port, user, identity_files, identity_file,
  proxy_jump, proxy_command, proxy, source, connection_id, importable, reason}]}` — the resolved view of the file.
- `POST /api/ssh-config/sync` → `{"path", "added": [alias], "updated": [alias], "removed": [alias], "errors": {alias: reason}, "synced_at"}` — force a reconciliation now.

### Opening a session (connect flow with in-app authentication)

- `POST /api/connections/{id}/sessions` body: `{name?, credential?: {password, private_key, passphrase}, cols?, rows?}`
  - `200 {"session": Session}` when the shell is up.
  - `200 {"challenge": Challenge}` when the server needs the user:
    ```json
    {"challenge": {"attempt_id": "att_...", "type": "hostkey", "fingerprint": "SHA256:...", "key_type": "ssh-ed25519", "host": "1.2.3.4:22", "changed": false}}
    {"challenge": {"attempt_id": "att_...", "type": "prompt", "instruction": "...", "prompts": [{"text": "Verification code: ", "echo": false}]}}
    ```
  - `4xx {"error", "code": "connect_failed", "attempt_id"}` on failure (auth failed, host key changed and refused, dial error); `attempt_id` lets the client fetch the connect log of the failed attempt.
- `POST /api/connect-attempts/{attempt_id}` body: `{accept_hostkey: true}` or `{answers: ["..."]}` or `{cancel: true}` → same response shape as above (may chain into another challenge).
  - The first request returns `{"pending": true, "attempt_id"}` after about a second when the connect is still in progress; keep calling `POST /api/connect-attempts/{attempt_id}` with `{}` to wait (each call waits up to 60 s).
- `GET /api/connect-attempts/{attempt_id}/log?after=N` → `{"lines": ["[+0.01s] 连接 host:22 …", ...], "next": M, "done": bool, "error": "<final error, when failed>"}` — the verbose connect log (dial, server version, host key check, authentication methods tried, jump hops, PTY/shell). Poll with `after=next` while the attempt runs; finished attempts stay readable for five minutes, so the log can be fetched after an error response too.

Quick local shell without a saved connection: `POST /api/sessions` body `{name?, kind:"local", local:{shell,dir,env}}` → `{"session"}`.

### Sessions

- `GET /api/sessions?all=1` → `Session[]` (live ones; `all=1` includes terminated history)
- `GET /api/sessions/{id}` → `Session` (`shell_user` = OS account the shell runs as: the service user for local shells, the remote user for SSH; `cwd` = last directory the shell hook reported, `start_dir` = the first one, both absent for shells without the hook)
- `PATCH /api/sessions/{id}` `{name}` → `Session`
- `POST /api/sessions/{id}/reconnect` `{credential?}` → `{"session"}` / `{"challenge"}` (when disconnected or terminated; starts a new shell under the same id; grants stay valid; resuming a terminated session starts under human control)
- `POST /api/sessions/{id}/terminate` → `Session`
- `POST /api/sessions/{id}/control` `{"action": "take" | "release"}` → `Session`
  - `take`: human owns input; queued/pending agent ops are cancelled; agent input rejected from now on.
  - `release`: agent may operate again (requires at least one active grant).
- `POST /api/sessions/{id}/sensitive` `{"on": bool}` → `Session` (on: also takes control; output stops being recorded/forwarded to agents)
- `POST /api/sessions/{id}/mode` `{"mode": "command" | "interactive", "duration": seconds}` → `Session` (human-initiated mode switch)
- `POST /api/sessions/{id}/interrupt` → sends Ctrl-C to the foreground program (does not change control)
- `POST /api/sessions/{id}/input` `{"data": "..."}` → 204 (human input outside the WebSocket; same rules as WS input)
- `GET /api/sessions/{id}/ops?limit=100` → `Op[]` newest first
- `GET /api/sessions/{id}/output?offset=&max=` → `{"data","offset","gap"}` (same as agent endpoint, no wait)

### Terminal recordings (cookie auth only)

- `GET /api/sessions/{id}/history` returns the latest page: `{records: [{id, kind: "input"|"output", source, data, ts}], has_earlier, has_later, started_at?}`. `data` is base64 of the original bytes, preserving escape sequences and binary input.
- `?after=0` starts at the beginning; `?after=<last id>` moves forward; `?before=<first id>` moves backward. Cursors are exclusive and scoped to the requested session. Supply only one nonnegative integer cursor. Each page holds at most 128 records / 128 KiB; each stored chunk is at most 32 KiB.
- Raw input is recorded separately from PTY output. Replay only output into xterm to avoid duplicate command echo; display input separately as escaped text. Human and agent input are recorded after successful/partial terminal writes; sensitive-mode input/output is excluded. Shell integration markers are stripped before output is recorded.
- Recordings are written synchronously to SQLite, retained across reconnects, termination and restarts, and not purged by audit retention or bounded ring/op-output settings. `Session.recording_error`, when present, warns that a storage failure made the archive incomplete, including after a restart. Never log terminal bytes on write failure.
- History reads do not restore or reconnect the backend, extend grants or permit input. Agent bearer tokens cannot access this endpoint. Responses use `Cache-Control: no-store`. Old sessions without saved output return an empty page; content never recorded by an older release cannot be recovered.

### WebSocket terminal `GET /api/sessions/{id}/ws` (cookie auth)

Server → client:
- text `{"t":"hello","session":Session,"offset":N}` first; then binary frames = terminal output (bounded scrollback replay followed by live data). After a restart the live buffer is seeded from the saved output tail; older output remains available through the paged history endpoint.
- text `{"t":"session","session":Session}` whenever session state changes.
- text `{"t":"op","op":Op}` whenever an op of this session changes.
- text `{"t":"notice","level":"info|warn","text":"..."}` human-readable notices (input ignored because agent controls, disconnected, ...).

Client → server:
- text `{"t":"input","data":"..."}` (ignored with a notice unless `controller == "human"`)
- text `{"t":"resize","cols":N,"rows":N}`
- text `{"t":"ping"}`

### Ops / approvals

- `GET /api/approvals` → `Op[]` all ops in `pending_approval` or `waiting_human` across sessions (for badges/inbox)
- `GET /api/ops/{id}` → `Op` ; `GET /api/ops/{id}/output?strip=1` → `{"data","truncated"}`
- `POST /api/ops/{id}/approve` `{"scope":"once"}` or `{"scope":"temp","duration":1800}` → `Op`
  - `once`: only this record executes. `temp`: also creates an `approval`-sourced allow rule bound to this agent, grant, session, kind, the exact command text and (for exec) the directory the op was judged in (`decision.cwd`, "" = unknown), expiring after `duration` seconds.
  - An exec op judged in a known directory only runs there: if the shell's reported directory differs when the op reaches the front of the queue (a `cd` ran while it waited for approval or behind other ops), the op is cancelled with an error asking to resubmit, never re-judged. While the directory is unknown (a typed line has not returned to the prompt) it waits.
- `POST /api/ops/{id}/deny` `{"reason"?}` → `Op`
- `POST /api/ops/{id}/cancel` → `Op` (queued / pending / waiting_human)
- `POST /api/ops/{id}/resolve` `{"note"?}` → `Op` (assist request done; the agent is told "human interaction completed"; if the assist asked for sensitive mode, this also turns it off)

### Grants

- `GET /api/grants?session_id=` → `Grant[]`
- `POST /api/grants` `{session_id, agent_name?, capabilities?, execution_mode?: allow|policy|ask, require_approval?, expires_in?: seconds|0, note?, ssh_public_key?}` → `{"grant": Grant, "token": "sg_...", "ticket": "<full copyable text>", "notes": {"mcp": "<complete paste-ready note including the MCP config JSON>", "ssh": "<complete paste-ready SSH note, when enabled>"}, "mcp_config": {...}, "mcp_url", "base_url", "ssh_command": "ssh -p 2222 <shell_user>@host", "ssh_user"}` (token also retrievable through the human ticket endpoint). Only `session_id` is required: the name defaults to `agent-N`, capabilities to observe+exec+assist, no approval requirement, no expiry — all editable afterwards. Only MCP and SSH access instructions are returned; `notes.cli` and `cli_commands` have been removed. The ssh snippet uses the session's `shell_user` (the ingress ignores the user name; the token identifies the agent).
- `PATCH /api/grants/{id}` `{agent_name?, capabilities?, execution_mode?: allow|policy|ask, require_approval?, expires_in?: seconds (0 = never), note?, ssh_public_key?}` → `Grant` — takes effect on the agent's next request; 409 for revoked grants.
  `execution_mode` defaults to `policy`: deny → temporary approval → policy result. `allow` skips command policy (including deny rules); `ask` always requires approval (including policy allows/denies). This does not bypass capabilities, human control, sensitive mode or command validation. Deprecated `require_approval` remains accepted (`true` → `ask`, `false` → `policy`); when both are supplied, `execution_mode` wins. Responses include both fields; `require_approval` is true only for `ask`. Existing grants migrate their previous flag to `ask` or `policy`.
- `GET /api/grants/{id}` → `Grant`
- `GET /api/grants/{id}/ticket` → the same access-ticket shape as creation, with the saved token and current grant settings; human cookie authentication only, `Cache-Control: no-store`. Reading a ticket never opens/reconnects a session or changes the grant. Revoked/expired tickets remain readable with their inactive status. `409 token_unavailable` means a legacy record only has a hash; the original token is cached after its next successful authentication.
- `POST /api/grants/{id}/ticket/regenerate` → a saved access ticket; explicitly replaces only an active legacy grant's token, preserving its ID, session, capabilities and expiry. Existing saved tokens cannot be rotated by this endpoint. `409` for inactive, already-saved or concurrently changed records. Old credentials stop authenticating; existing SSH connections remain governed by the grant. Plaintext and encrypted tokens never appear in grant metadata or agent responses.
- `POST /api/grants/{id}/revoke` → `Grant` (pending ops of that grant are cancelled)
- `DELETE /api/grants/{id}` (revoked/expired only)

### Command policy

Commands are judged by shell-policy (see README "Command policy"). Changes apply to the next submission.

There is a global policy and, optionally, one per connection (`adhoc` for ad-hoc local shells): a connection either follows the global rule file and simple settings, or has its own (`command_policy` in its `ConnectionPolicy`), started as a copy of the global one and no longer affected by global changes. The policy endpoints below take `?connection_id=<id>` to work on a connection's own policy; without it they work on the global one.

- `GET /api/policy[?connection_id=]` → `{scope, inherited?, own_policies?, rule_file, custom, default_rule_file, categories: [{action, label, hint, defined, effect, file_effect, rules}], load_error?, updated_at?}` — `rule_file` is the text in force (the built-in default unless `custom`); each category is a named action of the rule file, `effect` is the simple setting (or the file's own effect), `defined: false` when the rule file has no such action; `load_error` reports a saved rule file that no longer compiles (the built-in default, or for a connection the global policy, is used). `scope` is `""` for the global view or the connection id; `inherited: true` means the connection follows the global policy (the view shows the global one and cannot be edited through this scope); `own_policies` (global view) lists the connection ids that have their own policy.
- `PUT /api/policy/categories[?connection_id=]` `{"categories": {"ask_privilege": "deny", "default": "allow", ...}}` → same view. Values `allow | ask | deny`; categories the rule file does not define are rejected. Setting a category to `allow` allows the operations it covers while the other categories still apply to them; for `ask_privilege` and `ask_remote` it lets the wrapper (sudo, ssh, docker exec) through and judges the inner command alone. `default` applies to commands no rule decided.
- `PUT /api/policy/rule-file[?connection_id=]` `{"rule_file": "<YAML>"}` → same view; `400 invalid` with the reason when the file does not parse or validate (unknown keys, match fields or operators, bad regex, undefined action). Saving the built-in text clears the customization.
- `DELETE /api/policy/rule-file[?connection_id=]` → same view (back to the built-in default). For a connection that follows the global policy these three return `409 invalid`.
- `PUT /api/policy/connections/{id}/own` `{"own": true|false}` → the connection's policy view. `true` copies the global rule file and simple settings into the connection's own policy; `false` drops it so the connection follows the global policy again.
- `GET /api/policy/guide` → `{markdown}`: shell-policy's rule writing guide (`docs/AUTHORING_RULES.md` of shell_permission, embedded in the binary).
- `GET /api/policy/connections/{id}` → `ConnectionPolicy` `{connection_id, writable_dirs, sensitive_paths, start_dir?, home?, command_policy?: {rule_file?, categories?}, updated_at?}` for a connection id, or `adhoc` for ad-hoc local shells. `start_dir` / `home` are what the last shell of that connection reported.
- `PUT /api/policy/connections/{id}` `{writable_dirs, sensitive_paths}` → `ConnectionPolicy` (the connection's own command policy, if any, is kept). Directories must be absolute or start with `~/` (expanded with the session's HOME); sensitive paths are prefixes or globs (`~/.aws/`, `*.key`); duplicates are dropped.
- `POST /api/policy/test` `{command, connection_id?, cwd?, home?, kind?, agent?}` → `{decision: Decision, result?: {effect, action, rule_id?, reason, risk_score, tags, steps: [{command, rule_id, mode, action, effect, reason, partial}], operations: [{type, target, paths: [{raw, absolute, scope, writable, sensitive}]}]}, env: {cwd, home, writable_dirs, sensitive_paths}, own_policy}` — dry run as an agent submission on a session of that connection starting in `cwd` (empty = unknown); `own_policy` tells whether the connection's own policy (rather than the global one) judged it.
- `GET /api/policy/rules` → temporary approvals (`Rule[]`: agent, `grant_id`, session, kind, `cwd`, anchored `pattern` of the exact command, `expires_at`); `DELETE /api/policy/rules/{id}` revokes one.
- `GET /api/settings` → `Settings` `{default_interact_action, max_interactive_seconds, audit_retention_days, output_buffer_bytes, op_output_max_bytes}` ; `PUT /api/settings` → `Settings`

`Decision` (on every `Op`): `{action, reason, source: "policy" | "default" | "grant" | "approval", rule_id?, category?, cwd?}` — `category` is the shell-policy action that decided (e.g. `ask_privilege`, `default`), `cwd` the directory relative paths were resolved against (absent when unknown).

### Audit

- `GET /api/audit?session_id=&agent=&type=&since=RFC3339&until=&limit=200&before_id=` → `AuditEvent[]` newest first

### Events `GET /api/events` (SSE, cookie auth)

`event: change` / `data: {"kind":"session|op|grant|rule|connection|key|policy|proxy","id":"...","session_id":"..."}`.
Clients refetch the affected list. A `ping` comment is sent every 20s.

## Agent API (`Authorization: Bearer sg_...`)

Every call is checked against the grant (revoked / expired → 401 with `grant_revoked` / `grant_expired`), its
capabilities (403 `capability_missing`) and the session state. Sensitive mode → 409 `sensitive_mode` for any
input/exec; human control → 409 `human_in_control` for exec/input/interact.

Grant status is `active`, `expired` or `revoked`, independent of session state. Disconnects and server restarts preserve the token and original expiry. The next authorized session access automatically reconnects using saved settings under the same session ID. Concurrent requests share one reconnect. Commands and raw input are never replayed. SSH challenges stay human-only: `409 reconnect_failed` asks the human to reconnect through the UI, without exposing addresses or credentials. A deliberately terminated session is not automatically resumed; the human can reconnect it explicitly. Restored sessions retain input ownership; sensitive sessions restart under human control.

Agents never see where an SSH session really goes: in every `Session` they receive (and in the grant ticket) `target` is
`<user>@hidden-host（非真实地址）`, and a disconnect `error` is replaced by a generic
message. Session and connection names are shown as the human chose them.

- `GET /api/agent/me` → `{"grant": Grant, "session": Session, "server_time"}`
- `GET /api/agent/sessions` → `Session[]` (only the granted session)
- `GET /api/agent/sessions/{id}` → `Session`
- `GET /api/agent/sessions/{id}/output?offset=N&max=65536&wait=20&strip=1` → `{"data","offset","gap","busy","running_op","state","controller","mode","sensitive"}`
  - `offset` = byte cursor (start with 0 or the `offset` from `me`); `wait` seconds long-polls for new data; `gap: true` means data before `offset` was lost (buffer wrapped) — nothing is silently skipped; `strip=1` removes ANSI escapes. Sensitive-mode output is never included.
- `POST /api/agent/sessions/{id}/exec` `{"command","timeout"?: seconds,"marker"?: "auto"|"suffix"}` → `Op` (state may be `pending_approval`, `queued` or `running`; `denied` returns 200 with the decision so the agent can read the reason)
- `GET /api/agent/ops/{id}` → `Op` ; `GET /api/agent/ops/{id}/output?strip=1` → `{"data","truncated","state","exit_code"}`
- `GET /api/agent/ops/{id}/wait?timeout=30` → `Op` — returns as soon as the op is terminal or `waiting_human`, or after timeout (still non-terminal → the caller must not assume success).
- `POST /api/agent/ops/{id}/cancel` → `Op` (own pending/queued ops)

All `/api/agent/ops/{id}` routes require the operation's `grant_id` to match the caller's grant, even when several grants share the same session. A foreign operation and a nonexistent operation both return `not_found`. Session scrollback remains shared among authorized observers.

- `POST /api/agent/sessions/{id}/interrupt` → 204 (Ctrl-C; cap `exec`)
- `POST /api/agent/sessions/{id}/interact` `{"duration": seconds, "reason"}` → `Op` (kind `interact`; when approved the session enters interactive mode until the deadline)
- `POST /api/agent/sessions/{id}/interact/end` → `Session` (back to command mode)
- `POST /api/agent/sessions/{id}/input` `{"data"}` → 204 (interactive mode only; cap `interact`)
- `POST /api/agent/sessions/{id}/assist` `{"message","sensitive": bool}` → `Op` (kind `assist`, state `waiting_human`; `wait` on it; completes when the human resolves it)

## SSH ingress (port 2222 by default)

`ssh -p 2222 <anything>@host` with the grant token as password (or the grant's registered public key).

- `ssh ... 'command'` → submits an exec op, waits, prints its output, exits with the command's exit code (126 denied, 125 cancelled/unknown, 124 timeout).
- interactive `ssh ...` → attaches to the session output. Typing sends input only while the session is in interactive mode and the agent controls it; otherwise the client sees a notice. An `interact` request is submitted automatically on attach when the mode is `command`.

## MCP (`POST /mcp`, Streamable HTTP, bearer token)

Tools map 1:1 to the agent API: `session_info`, `read_output`, `exec_command`, `get_operation`,
`wait_operation`, `cancel_operation`, `interrupt`, `request_interactive`, `end_interactive`,
`send_input`, `request_assist`.
