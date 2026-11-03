# ShellGate

ShellGate is a shared shell service for humans and AI agents. A user opens a local or SSH terminal session in the browser, then shares that session with an agent under a persistent, revocable grant. Grants remain valid for their configured duration across disconnects and server restarts; the next authorized access reconnects a disconnected session automatically. The agent operates it through standard SSH or MCP while the user watches the same terminal live, approves risky commands, takes over the keyboard for passwords or MFA, and hands control back.

ShellGate does not run a model and does not plan tasks. It manages **terminal sessions and who may type into them**.

```text
browser (xterm)  ──┐                                   ┌── local PTY (bash/zsh/sh)
sgsh CLI  ─────────┼─► REST/WS ─► service ─► session ──┤
ssh client ────────┼─► SSH ingress ─┘  │       │       └── upstream SSH (password / key / MFA in the UI)
MCP client ────────┘                   │  command policy: shell-policy (allow / ask / deny)
                                       └─ SQLite: connections (encrypted creds), grants, command policy, terminal/op history, audit
```

## What it guarantees (and what it does not)

- **One real session.** Human and agent share the same shell process: working directory, environment, foreground program, scrollback.
- **Persistent terminal history.** Each session retains its non-sensitive PTY output and raw human/agent input in SQLite, across termination, reconnects and server restarts. Reopening an old session replays recent output without starting a shell; **会话记录** provides paged terminal replay and separate raw input, including keys that the shell did not echo. The live buffer size and audit retention do not delete recordings. Content lost before recording was introduced cannot be recovered.
- **Single input owner, human first.** Input belongs to either the human or the agent. The human can take over at any moment; taking over cancels the agent's queued and pending commands and rejects new input until control is released.
- **Two agent modes with different review semantics.** In *command mode* submitted commands follow the grant's execution setting: command policy by default (`allow` / `ask` / `deny`, see below), unconditional execution, or asking for every command. In *interactive mode* the agent gets raw keystrokes for a bounded time; the *entry* is reviewed, individual keystrokes are not, and the UI says so.
- **Credentials stay in the server.** SSH passwords, private keys, passphrases and MFA prompts are entered in the browser. Agents receive a session token, never the upstream credential, and cannot open other targets. They are not told where an SSH session goes either: the address, jump hosts and proxy are replaced by `<user>@hidden-host` with a note that it is not the real address.
- **Sensitive mode.** The human (or the agent, subject to confirmation) can enter sensitive mode: agent input is blocked, and terminal output is forwarded only to the human's browser; it is not stored in terminal recordings, the scrollback, op output, audit log or server log. The agent only learns "done".
- **Same rules on every interface.** CLI, SSH ingress and MCP all call the same service layer; there is no path around policy or control ownership.
- **Operation ownership.** Agents can inspect, wait for, cancel and read captured output only for operations submitted under their own grant. Observers still share the session's non-sensitive terminal scrollback.
- **Approvals bind to the request.** An approval executes exactly the recorded command in the recorded session. "Approve temporarily" adds a time-limited allow rule for that exact command text, agent and session, distinct from editing policy.
- **Honest execution states.** `pending_approval`, `queued`, `running`, `waiting_human`, `completed`, `failed`, `denied`, `cancelled`, `unknown`. Disconnects and timeouts report `unknown`; commands are never retried automatically. Reconnecting opens a new shell and does not restore its former processes, directory or environment changes.

Not a sandbox: command review limits what an agent can *submit*; the agent still has whatever the shell account can do. Sensitive mode controls ShellGate's own forwarding and recording, not what a remote program might capture.

## Running

```bash
make web server            # build the UI (Node 22) and the binaries bin/shellgate, bin/sgsh
./bin/shellgate            # http://localhost:8080, agent SSH ingress on :2222, data in ./data
```

The web password is printed once on first start (or set `SHELLGATE_PASSWORD`; `shellgate reset-password` prints a new one and logs every browser out). A browser login stays valid for 30 days and survives server restarts; ticking **记住密码** on the login page additionally keeps the password in that browser's localStorage and re-logs in automatically when the session expires.

| Variable | Default | Meaning |
|---|---|---|
| `SHELLGATE_LISTEN` | `:8080` | HTTP(S) bind address |
| `SHELLGATE_PUBLIC_URL` | `http://localhost:8080` | base URL written into agent tickets |
| `SHELLGATE_DATA_DIR` | `./data` | SQLite db, master key, known_hosts, ingress host key |
| `SHELLGATE_PASSWORD` | generated | web UI password |
| `SHELLGATE_TLS_CERT` / `SHELLGATE_TLS_KEY` | | enable HTTPS |
| `SHELLGATE_SSH_LISTEN` | `:2222` | agent SSH ingress (`off` to disable) |
| `SHELLGATE_SSH_HOST` | host of public URL | host name printed in the SSH ticket line |
| `SHELLGATE_SSH_CONFIG` | `~/.ssh/config` | OpenSSH client config whose hosts are synced into connections |
| `SHELLGATE_LOG_LEVEL` | `info` | |

## Workflow

1. The **会话与连接** page lists every connection as an expandable item with its sessions underneath, plus a "本地 Shell" item for ad-hoc local shells. **新建会话** on a connection (or **新建本地会话**) starts a session. Host keys are confirmed on first contact and refused when they change; passwords, key passphrases and MFA codes are asked for in the browser.
   Hosts defined in the service user's `~/.ssh/config` (or `SHELLGATE_SSH_CONFIG`) appear as connections automatically: the server syncs the file at startup and within seconds of any edit (`Include`, `Host` patterns with `Host *` defaults, `HostName`/`User`/`Port`/`IdentityFile`/`ProxyJump` and `%h` tokens are honoured; hosts removed from the file disappear again). Synced connections reference the key file by path (read at connect time; encrypted keys ask for the passphrase in the browser) and can only have a credential attached in the UI, not be edited or deleted. `ProxyJump` hops are resolved through the same config. A `ProxyCommand` that only relays through an HTTP or SOCKS5 proxy (`nc -X 5|connect -x proxy:port %h %p`, `ncat --proxy … %h %p`, `connect -S|-H proxy %h %p`, `corkscrew proxy port %h %p`) becomes the connection's proxy (an existing global proxy with the same URL, or a new one marked "来自 ssh_config"); other `ProxyCommand` hosts are skipped and listed under "未同步".
   A connection can reach its target through jump hosts chosen among the saved SSH connections (**跳板机**, one or more hops in order; **新增跳板连接…** creates one in place and selects it). Each hop logs in with its own saved credential, key pair or key file; a connection used as a jump cannot be deleted.
   SSH connections can go through HTTP CONNECT or SOCKS5 proxies. Proxies are global: the **设置 (Settings)** page lists them (`socks5://127.0.0.1:1080`, `socks5h://user@proxy:1080` to let the proxy resolve the host name, `http://proxy:8080`, `https://…`), marks one as the default and can test it against any `host:port` (the proxy accepting and the target answering are shown separately: many proxies accept before they have reached the target). The connect log does the same, so "proxy accepted" is never mistaken for "SSH server reached". Each connection picks **默认** (follow the default proxy; direct when there is none), **不使用代理**, or a specific proxy. The proxy carries the first hop — the target, or the first ProxyJump host; later hops are tunnelled through SSH. Proxy passwords are stored encrypted and never returned. The same page holds the other service-wide settings (interactive-mode default and limit, audit retention, buffer sizes) and shows the public URL and SSH ingress.
   **密钥 (Keys)** manages SSH key pairs: generate a new ed25519/RSA pair (the public key is shown for `authorized_keys`), pick an existing private key from the ShellGate host through a file browser, or paste one. Private keys are stored encrypted and never returned; connections simply reference a key pair, and the connection dialog can generate or pick a key inline.
2. Open the session. The terminal is yours until you press **交还给 Agent**.
3. **Agent 访问 → 创建授权** creates a grant with one click and shows the access password (token) with MCP / SSH tabs to copy to the agent. The **共享与观看** cell in the session list opens that session's grants, including a toggle for revoked and expired records. **查看接入信息** on a grant in the session list, session detail or grants page reopens its saved password and current copyable instructions. Its name, capabilities (`observe`, `exec`, `interact`, `assist`), **执行策略** (全部放行 / 按策略 / 每条询问; defaults to 按策略) and expiry are edited under **授权与能力** in the same panel at any time and apply to the agent's next request. The session side panel is grouped by who it concerns: **Agent 访问** (待审批, 授权与能力, 命令审核 — the review mode with the button that opens a time-limited interactive window, the whitelist, sensitive paths and temporary approvals), **人工控制** (takeover, sensitive mode, interrupt / terminate) and **操作记录**. The session page fills the browser height: terminal scrollback and the right-hand panel scroll independently. On narrow screens they stack vertically while retaining separate scroll areas; hiding the panel gives the terminal all remaining space. Interactive mode only affects agents, and only those whose grant has the `interact` capability. The SSH snippet uses the shell's real user name; the ingress identifies the agent by the token, not the user name.
4. Watch the agent work. A pending command appears inside the terminal at the prompt, where it would be typed, in a highlighted style, with a floating bar right under it holding 批准 / 放行 30 分钟 / 拒绝 (assist requests show 已完成 and 进入敏感模式), so it can be answered without leaving the shell view. Command previews in the terminal, approval cards and operation history wrap at the available width, show up to six lines and scroll to reveal the complete command; inline approval actions stay within the terminal. The **待审批** section of the Agent 访问 panel and the **待审批** inbox list the same requests with the full text, the category that triggered (for example 提权 or 白名单外写删), the directory the command starts in and other temporary-allow durations. Temporary approvals granted in a session are listed under **命令审核** next to the whitelist and can be revoked there; one only covers the same command from the same grant, in the same session and directory. A command approved after the shell moved to another directory is cancelled instead of run, and the agent has to submit it again.
5. **接管** to type yourself (this pauses the agent), **中断前台** to send Ctrl-C, **终止会话** to end it. These are three different buttons on purpose.
6. When the agent asks for help (password, MFA, a choice), enter **敏感模式** if secrets are involved, do the step, then **已完成，通知 Agent**.
7. Revoke the grant when access should end. Revocation is immediate and cancels the agent's pending requests. Terminating a session stops its shell and automatic reconnect, while the grant keeps its configured expiry; the human can reconnect it under the same ID to resume access. Ordinary disconnects and server restarts reconnect on the next authorized access using the saved local shell or SSH connection settings, without changing the grant's expiry. Input ownership is preserved (sensitive sessions restart under human control). SSH reconnect uses saved credentials, keys, jumps and proxies; if a new host key, password or MFA is required, the human must complete the connection in the UI.

Grant authentication still uses token hashes. A second, encrypted copy is kept under the installation's `data/master.key` for human-only ticket retrieval; grant metadata and agent responses never contain it. Viewing access information does not create or reconnect a shell, extend expiry or restore a revoked grant. Old hash-only grants keep working: a successful request with the original token saves its encrypted copy automatically. If the original token is lost, **重新生成接入凭证** explicitly replaces a legacy grant's password while preserving its scope and expiry; old credentials stop authenticating, while already-connected SSH clients remain subject to the grant. Old revoked/expired records without a saved token cannot recover the original password. Target SSH passwords and private keys remain unavailable to agents.

## Command policy

Agent commands are judged by [shell-policy](../shell_permission) (the `shellpolicy` package of the sibling `shell_permission` repository, linked through a `replace` in `go.mod`, so building needs that checkout next to this one). It parses the command, finds the files it reads, writes and deletes, sudo, network, remote and container use, and runs a rule chain. Everything is on the **命令策略** page; the **配置对象** selector at the top picks the global policy, 本地临时会话 (ad-hoc local shells) or one connection. A connection follows the global danger categories and rule file until it is switched to **单独配置**, which copies the global ones as a starting point; after that global changes no longer affect it, and **恢复跟随全局** drops the copy. Whitelist directories and sensitive paths are always per connection. The session side panel shows which policy the connection uses; **命令审核 → 配置执行策略** opens the connection's unified policy page, with a return link to the session. Configuration lives in three places:

- **命令策略 · 简单设置** (global, or a connection's own): for each danger category — 提权, 白名单外写删, 破坏性操作, 读取敏感文件, 范围不确定的读取 (`grep -r`, `rg` and globs such as `cat *` that may reach sensitive files the command does not name), 敏感文件外传, 网络访问, 远程或容器内执行, 包管理, 内联脚本 — choose 允许 / 询问 / 拒绝, plus the **默认规则** for commands no category decides (initially 询问). Choosing 允许 for a category allows the operations it covers, while the other categories still apply to the same operations (allowing 网络访问 lets `curl` run, yet `curl -o ~/.bashrc` still asks as a write outside the whitelist). For 提权 and 远程或容器内执行, 允许 lets `sudo` / `ssh` / `docker exec` itself through and judges the inner command on its own (`sudo ls` runs, `sudo rm /etc/x` still asks). The risk score is only shown, never a reason to deny. Shell builtins without side effects (`cd`, `pwd`, `echo`, plain `export`) are always allowed; changing `PATH`, aliases, traps, defining functions and `exit` ask.
- **命令策略 · 规则文件** (global, or a connection's own): the full shell-policy YAML for advanced rules, validated before saving and restorable to the built-in default. **语法说明** opens shell-policy's rule writing guide (embedded in the binary from `shell_permission/docs/AUTHORING_RULES.md`) with a section index and copy buttons for the whole guide and every example; **复制** copies the rule file. Each category is a named action of this file; the simple settings set the effect of that action, the file decides how commands are matched.
- **白名单与敏感路径** (per connection: the 命令策略 page with that connection selected, alongside danger categories in 简单设置, or the connection dialog): **白名单目录** — reads, writes and deletes inside are allowed automatically — and extra **敏感路径**. Templates add common sensitive files (`~/.ssh/`, `.env`, `*.pem`, `~/.aws/` …), `/tmp`, or the shell's start directory, without duplicates. It is ShellGate's own setting, so ssh_config-synced connections can have it too.

Before any of this, the command text itself must reach the shell unchanged: ShellGate types it into the shell's line editor, so text containing control characters (Ctrl-U erases the line, Tab completes, ESC starts key sequences …) or bash/zsh history expansion (`!!`, `!-2`, `!$`, a leading `^old^new`) is rejected with a 400; otherwise the command that runs would differ from the one that was judged.

The grant's **执行策略** defaults to **按策略**: shell-policy *deny* → a temporary approval of this exact command → the shell-policy result. **全部放行** skips command policy, including deny rules; **每条询问** sends every command to the human, including commands the policy would allow or deny, and temporary approvals do not skip the question. These choices never bypass grant capabilities, input ownership, sensitive mode or command-text validation. A command that cannot be parsed asks. Interactive-mode requests are not command text and use the 交互模式申请 default in the settings.

Inside a whitelist directory, sensitive files, sudo, remote/container commands and deletes with dynamic arguments (`rm -rf "$X"`) still go through their categories. Every operation and path of a command is judged on its own (`cat README.md > ~/.bashrc` asks), and `cd` inside the command is followed (`cd /etc && rm -f passwd` asks). Relative paths are resolved against the directory the shell hook reported; while it is unknown (a command still running, a line typed by the human, sh/dash without the hook) relative paths are never auto-allowed. The **测试命令** tab on the policy page judges a command for a chosen connection and directory and shows the operations found and the rules that matched.

Upgrading from the regexp rule chain: the former rules (seeded and custom) are removed on the first start; only temporary approvals remain, and the old "default command action" setting is replaced by the default rule. Note that the default rule starts as 询问 and nothing is whitelisted, so until whitelist directories are set most commands ask.

This is a policy gate, not a sandbox: it judges what a command says, statically. Shell functions or aliases defined earlier in the session, `CDPATH` and programs that act on files they were not given on the command line are outside what it can see.

## Agent interfaces

Grant tickets offer MCP and SSH. Both use the grant token and go through the same policy and control checks. MCP is shown by default; SSH is offered when the SSH ingress is enabled.

**SSH ingress**: `ssh -p 2222 <agent>@host 'command'` runs one reviewed command (token as password, or a public key registered on the grant). An interactive `ssh` attaches to the shared terminal and requests interactive mode automatically.

**MCP**: Streamable HTTP at `/mcp` with `Authorization: Bearer sg_...`. Tools: `session_info`, `read_output`, `exec_command`, `get_operation`, `wait_operation`, `cancel_operation`, `interrupt`, `request_interactive`, `end_interactive`, `send_input`, `request_assist`. The rules agents get (review, approvals, interactive mode, assistance, exit codes) are written once in `internal/agentguide` and rendered for each interface: the MCP / SSH notes of the grant ticket, the MCP server instructions and the SSH ingress greeting.

The full HTTP contract is in `docs/api.md`.

## Terminal font

The web terminal ships MesloLGS NF (the Nerd Font build of Meslo used by powerlevel10k, Apache 2.0, in `web/public/fonts/`), so prompt glyphs and icons render without installing anything on the client. The terminal waits for the font before opening so the cell grid is measured with the right metrics.

## How command completion is detected

After the shell starts, ShellGate types one POSIX line that defines a hook printing `OSC 133;D;<exit>` before every prompt (bash `PROMPT_COMMAND`, zsh `precmd`). The same hook reports `$PWD` and `$HOME` just before the marker, so the command policy can resolve relative paths against the directory the next command will run in. Both are stripped from what humans see. The directory counts as known only while the shell sits at a prompt that reported it: once an agent command starts or someone types a line, it is unknown again until the next prompt, and relative paths are then treated as outside every whitelist. For shells without the hook (sh/dash), or when the agent passes `--marker suffix` for a nested shell, the marker is appended to the command itself. A command whose marker never arrives stays `running` until the agent interrupts it or its timeout reports `unknown`; the session's `busy` flag tells agents the prompt is not back.

## Development

`bin/sgsh` remains a REST helper for diagnostics and regression tests; it is not included in grant tickets.

```bash
make test          # go vet + unit tests (term parser/ring, policy); needs ../shell_permission
python3 scripts/test_ship.py  # delivery preflight and readiness checks, without changing the dev instance
make server        # binaries only
scripts/smoke.sh   # end-to-end: real bash session, CLI, SSH ingress, MCP, approvals, takeover, sensitive mode,
                   # plus upstream SSH (throwaway sshd), proxies (scripts/testproxy.py), ssh_config auto-sync
                   # and ProxyJump when sshd is installed
scripts/e2e.sh     # browser tests of the web UI (Playwright, web/e2e) against a throwaway instance on :18190;
                   # first run downloads headless Chromium into temp/ms-playwright; screenshots in temp/e2e/shots
scripts/dev.sh start|stop|log   # throwaway instance on :18090 / :18222 (all interfaces; BIND=127.0.0.1 to restrict), data in temp/dev, password devpass
cd web && npm run dev            # UI on :5173 proxied to :8080 (or SHELLGATE_DEV_API)
```

Data layout: `data/shellgate.db` (config, grants, command policy and temporary approvals, op history, audit), `data/master.key` (credential encryption key, 0600), `data/known_hosts`, `data/ssh_host_ed25519_key`. Terminal output lives in memory only and is not persisted.

## Not in this version

Multi-user or multi-tenant management, several agents typing at once, file transfer, port forwarding, agent forwarding, and any sandboxing claim about what commands do.
