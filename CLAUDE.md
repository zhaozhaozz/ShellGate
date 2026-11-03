# ShellGate

Shared shell sessions for humans and AI agents (Go backend + React/xterm UI). Requirements live in `first-design.md`; the HTTP contract in `docs/api.md`; user-facing docs in `README.md`.

## Architecture rules

- Every operation from the web UI, agent REST API, SSH ingress or MCP goes through `internal/service`. Adapters never touch `internal/session` state directly except through the service's helpers (reading the ring, subscribing to events).
- Behavioural guarantees are enforced in `internal/session`, not in the UI: control ownership (`SetController`), modes (`SetMode`), sensitive mode (`SetSensitive`), the op queue and completion markers. If the UI hides a button, the backend must still reject the action.
- Policy decisions are made once, at submission, in `internal/policy`; an op record is immutable afterwards and approvals bind to that record. Never re-evaluate or rewrite a command after approval. Approvals also bind to the directory the op was judged in (`decision.cwd`): `Session.dispatchLocked` cancels an exec op whose shell has moved since (resubmit, never re-judge), and a temporary approval only matches the same grant, session, command text and directory.
- Commands are judged by shell-policy (`github.com/zhaozhaozz/shell-policy/shellpolicy`, hosted at `github.com/zhaozhaozz/shell-policy`). `go.mod` replaces it with the sibling checkout `../shell_permission`, so the build needs that checkout and compiles its working tree. Grant `execution_mode` defaults to `policy` (shell-policy deny → temporary approval → shell-policy result; parse errors ask). Explicit `allow` skips command policy; `ask` asks for every command, including policy denies. The legacy `require_approval` API flag maps to ask/policy. Capabilities, control ownership, sensitive mode and command-text validation still apply. Exec ops are decided inside `Session.SubmitExec` under the session lock, using the directory reported by the prompt hook (`OSC 6973`, only while idle at a prompt) and the connection's whitelist / sensitive paths, so nothing can move the shell between decision and submission. Matching improvements belong in shell_permission, not in ShellGate.
- Agents only ever receive `model.Op`, `model.Session`, output bytes and `model.Grant` for their own grant. Connection configs, credentials, other sessions and the command policy (rule file, categories, whitelists) are human-only. "Not found" and "not authorized" must be the same error for agents.
- Rules for agents are written once, in `internal/agentguide` (one rule list, worded per interface: CLI / MCP / SSH). The grant ticket notes, the MCP server instructions and tool descriptions, `sgsh guide` and the SSH ingress greeting render from it; never write rule text directly in those places. Interface-specific access instructions (how to connect, tool lists) stay with each adapter.
- Sensitive-mode output must never enter the ring buffer, op capture, audit or logs. The only path is the human WebSocket sinks.
- Secrets at rest: grant tokens and the UI password are stored as SHA-256 hashes; SSH credentials are AES-GCM sealed with `data/master.key`.
- Completion detection is the OSC 133;D marker (`internal/term/marker.go`). Do not add heuristics that guess completion from prompt text.
- ssh_config hosts are synced automatically (`internal/sshconfig`, `service/sshimport.go`: startup + 5s watcher + `POST /api/ssh-config/sync`). Sync never copies key material: connections reference `identity_file` paths that `term.DialSSH` reads at connect time, and `proxy_jump` hops are resolved through the same config. Alias-bound connections are owned by the file (no delete, credential-only edits). Keep the parser deterministic (no `ssh -G` shell-outs). `ProxyCommand` is only supported when `sshconfig.ProxyFromCommand` recognizes a plain HTTP / SOCKS5 relay; it maps to a global proxy (`ssh.proxy_id` + `proxy_from_config`).
- Proxies are global (`proxies` table, `service/proxies.go`, managed on the Settings page); a connection's `ssh.proxy_id` is empty (follow the default), `direct`, or a proxy id, resolved at connect time by `Service.proxyFor` and dialed by `term.Proxy` for the first hop only. Proxy passwords are sealed like SSH credentials and never returned.

## Workflow on this machine

- The local instance runs via `scripts/dev.sh` on port 18090 of every interface (SSH ingress 18222, data in `temp/dev`, password `devpass` unless `SHELLGATE_PASSWORD` is set; `BIND=127.0.0.1` keeps it local). Agent tickets carry the host's primary address (`PUBLIC_HOST` overrides it).
- After every change set that builds and passes tests, commit it and restart the local instance without being asked: `scripts/ship.sh "<commit message>"` runs vet/tests/UI build, builds the binaries, commits all changes (refusing binaries and runtime data), then restarts the instance. Add `--smoke` to run `scripts/smoke.sh` first when session, service, policy or SSH code changed.
- Commit messages describe the change in plain engineering terms only.

## Commands

- `make test` runs `go vet` and the unit tests (`internal/term`, `internal/policy`, `internal/store`, `internal/sshconfig`).
- `make web` builds the UI into `internal/webembed/dist` (embedded via `go:embed`; rebuild the Go binary afterwards). `make server` builds `bin/shellgate` and `bin/sgsh`.
- `scripts/smoke.sh` is the end-to-end test against a real local bash session (CLI, SSH ingress, MCP, approvals, takeover, sensitive mode). Run it after any change to session, service or policy.
- `scripts/e2e.sh [playwright args]` builds the UI and binaries, then runs the Playwright browser tests in `web/e2e` against a throwaway instance on :18190 (fresh data in `temp/e2e`, password `e2epass`, SSH ingress off, empty ssh_config). Browsers are installed into `temp/ms-playwright`, never the user cache; full-page screenshots for visual review land in `temp/e2e/shots`. Run it after UI changes; add a spec when a page or flow changes. `cd web && npm run e2e:check` type-checks the specs.
- `scripts/dev.sh start|stop|restart|log` runs a throwaway instance on :18090 (SSH :18222, all interfaces) with data in `temp/dev` and password `devpass`. Port 18080 on this machine is taken by Jenkins.
- Do not `pkill -f shellgate` from an agent shell: the pattern matches the shell itself. Use `scripts/dev.sh stop`.
