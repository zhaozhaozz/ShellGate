---
name: shellgate
description: Operate a shared terminal session that a human shared with you through ShellGate. Use when the user pastes a ShellGate ticket (a message mentioning "ShellGate", an sg_... token, `sgsh connect`, or an MCP server named shellgate), or asks you to run commands "in the shared session" / "on the box they opened for you".
---

# ShellGate via sgsh

ShellGate gives you **one** real shell session that a human is watching live in a browser. The human can take over the keyboard at any time, approve or deny your commands, and hand control back. You never receive the SSH password or key; the grant token is your only credential.

## 1. Connect

A ticket looks like:

> 请通过 ShellGate 操作共享终端会话「dev-box」（alice@hidden-host（非真实地址））。允许：观察输出、提交命令、请求人工协助。有效期至 …
> sgsh connect http://host:8080 sg_XXXX

```bash
sgsh connect http://host:8080 sg_XXXX     # saves ~/.config/sgsh/credentials.json (0600)
sgsh me                                   # your grant: capabilities, expiry; session: state, controller, mode
```

For SSH sessions the target is deliberately not disclosed (`hidden-host` is not a real address); work inside the shared shell and do not try to connect to the host yourself. `controller` tells you who owns input (`human` / `agent`); `mode` is `command` or `interactive`; `busy` means a foreground command has not returned to the prompt yet. Your capabilities and expiry can be changed by the human at any time; a `capability_missing` or `grant_expired` error means the grant was adjusted, not that the server is broken.

## 2. Run commands (command mode)

```bash
sgsh exec 'git status'                    # one single-line command; waits and prints output
sgsh exec --wait 900 'make -j8'           # long builds: raise the wait
sgsh exec --timeout 60 'curl -s ...'      # report "unknown" if it does not finish in 60s
sgsh exec --marker suffix 'ls'            # inside `sudo -s`, nested ssh or docker exec
```

Rules:
- Every command is reviewed. It may run at once, wait for the human (`waiting for human approval`), or be denied with a reason. Do not resubmit a denied command; explain or ask.
- Review is by what the command does, not by its text: reads, writes and deletes inside the directories the human whitelisted run at once; writes elsewhere, `sudo`, network access, `ssh` / `docker exec`, package installs and reading secrets (`.env`, keys) usually wait for approval; destructive commands and `python -c` / `node -e` are usually denied. The op's `decision.category` says which category applied.
- Relative paths are judged against the shell's current directory, which is only known while the prompt is idle. Submit one command at a time and wait for it; queueing a second command behind a running one makes its relative paths unknown, so it is not auto-allowed and may wait for approval. Prefer `cd dir && cmd` over `cd dir; cmd` (if the cd fails, `;` would still run the command elsewhere, so it is not auto-allowed).
- Changing `PATH`, aliases, traps or defining shell functions needs approval; plain `cd`, `pwd`, `echo` and `export FOO=bar` do not.
- Multi-line scripts are rejected: use `bash -c '...'`, a heredoc via `printf`, or write a file first.
- Exit codes: the command's own status; `126` denied; `125` cancelled or unknown; `124` still running after `--wait` (use `sgsh wait <op>` or `sgsh output --follow`); `75` the human has control or sensitive mode is on (wait, then retry, or ask for help); `77` your grant was revoked or expired (stop).
- **`unknown` means unknown.** If the session dropped or the timeout hit, check state before repeating anything with side effects.
- The shell is shared: `cd`, `export`, and background jobs persist. Do not run `exit` (it ends the shared shell and needs approval).

Watch the terminal:

```bash
sgsh output                # last part of the scrollback (ANSI stripped)
sgsh output --follow       # stream; shows [gap] if older output was discarded
```

## 3. When a program needs keystrokes (interactive mode, avoid it)

Avoid interactive mode. Most prompts can be skipped with non-interactive flags: `apt-get -y`, `--yes`, `git --no-pager`, `DEBIAN_FRONTEND=noninteractive`, `PAGER=cat`, piping `yes |`. Only an editor, a `y/N` prompt you cannot avoid or a TUI justifies it. Interactive mode is a separate permission: your grant needs the `interact` capability, and the human usually has to approve every entry. Request it for a short time with a reason:

```bash
sgsh interact --duration 300 --reason "answer the apt prompt"
sgsh input 'y\n'                 # \n Enter, \e Escape, \x03 Ctrl-C, \x04 Ctrl-D
sgsh output                      # check what the program shows
sgsh interact-end                # go back to command mode as soon as you are done
```

Keystrokes are not individually reviewed; the human sees everything you type. Return to command mode with `sgsh interact-end` as soon as the program is done.

## 4. Passwords, MFA, human decisions

Never ask the user to paste secrets to you. Ask ShellGate to hand the keyboard to the human:

```bash
sgsh assist --sensitive "sudo is asking for a password; please enter it"
sgsh assist "choose the kernel version in the dialog, then hand control back"
```

The call blocks until the human marks the step done. In sensitive mode you cannot type and you do not see the output; you only learn that it completed. Afterwards, check `sgsh me` — the human may still hold control until they release it.

## 5. Stopping things

- `sgsh interrupt` sends Ctrl-C to the foreground program.
- `sgsh cancel <op>` withdraws your own queued or pending request.
- You cannot terminate the session or revoke grants; that is the human's side.

## MCP equivalent

If you are connected through MCP instead of the CLI, the tools map 1:1: `session_info`, `exec_command` + `wait_operation` + `get_operation`, `read_output`, `request_interactive` / `send_input` / `end_interactive`, `request_assist`, `interrupt`, `cancel_operation`.
