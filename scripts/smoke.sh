#!/usr/bin/env bash
# End-to-end smoke test: starts a throwaway ShellGate on free ports with data
# under temp/smoke, drives a local bash session through the human API, the
# agent CLI, the SSH ingress and MCP, and checks the design's behavioural
# guarantees (approval binding, takeover, sensitive mode, revocation).
set -euo pipefail
cd "$(dirname "$0")/.."

DIR=temp/smoke; rm -rf "$DIR"; mkdir -p "$DIR/xdg"
SHELLDIR=$PWD/$DIR/shared; mkdir -p "$SHELLDIR"
PORT=$(python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1])')
SSHPORT=$(python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1])')
B=http://127.0.0.1:$PORT
J='Content-Type: application/json'
CJ=$DIR/cj
S=./bin/sgsh
export XDG_CONFIG_HOME=$PWD/$DIR/xdg

[ -x bin/shellgate ] && [ -x bin/sgsh ] || { echo "build first: make server"; exit 1; }
# Upstream sshd port and an ssh_config describing it (used by the import checks below).
UPPORT=$(python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1])')
# Test proxies (started with the throwaway sshd): SOCKS5 with a password, plain HTTP CONNECT.
SOCKSPORT=$(python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1])')
HTTPPORT=$(python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1])')
ssh-keygen -q -t ed25519 -N '' -f "$DIR/key" -C smoke
mkdir -p "$DIR/sshcfg.d"
printf 'Host smoke-up\n  HostName 127.0.0.1\n  Port %s\n\nHost smoke-jump\n  HostName 127.0.0.1\n  Port %s\n  ProxyJump smoke-up\n\nHost smoke-proxy\n  HostName 127.0.0.1\n  Port %s\n  ProxyCommand nc -X connect -x 127.0.0.1:%s %%h %%p\n\nHost smoke-cmd\n  HostName 127.0.0.1\n  ProxyCommand nc %%h %%p\n' "$UPPORT" "$UPPORT" "$UPPORT" "$HTTPPORT" > "$DIR/sshcfg.d/hosts"
printf 'Include %s/sshcfg.d/*\n\nHost *\n  User %s\n  IdentityFile %s/key\n' "$PWD/$DIR" "${USER:-test}" "$PWD/$DIR" > "$DIR/ssh_config"
SHELLGATE_LISTEN=127.0.0.1:$PORT SHELLGATE_SSH_LISTEN=127.0.0.1:$SSHPORT SHELLGATE_DATA_DIR=$DIR/data SHELLGATE_SSH_CONFIG=$PWD/$DIR/ssh_config \
SHELLGATE_PASSWORD=smokepass SHELLGATE_PUBLIC_URL=$B ./bin/shellgate serve >"$DIR/server.log" 2>&1 &
PID=$!
trap 'kill $PID 2>/dev/null || true' EXIT
for _ in $(seq 1 50); do curl -sf "$B/api/health" >/dev/null && break; sleep 0.1; done

pass=0; fail=0
check() { if [ "$2" = "$3" ]; then pass=$((pass+1)); echo "ok   $1"; else fail=$((fail+1)); echo "FAIL $1: got '$2' want '$3'"; fi; }
jq() { python3 -c "import json,sys;d=json.load(sys.stdin);print($1)"; }
human() { curl -s -b "$CJ" -H "$J" "$@"; }
pending() { human "$B/api/approvals" | jq "d[0]['id'] if d else ''"; }
# bg FILE CMD...: run CMD in the background, record its exit code in FILE (set -e safe).
bg() { local f=$1; shift; ( c=0; "$@" >/dev/null 2>&1 || c=$?; echo "$c" > "$f" ) & BG=$!; }

# --- human login & session
check "bad password rejected" "$(curl -s -c "$CJ" -H "$J" -d '{"password":"wrong"}' -o /dev/null -w '%{http_code}' "$B/api/login")" 401
curl -s -c "$CJ" -H "$J" -d '{"password":"smokepass"}' -o /dev/null "$B/api/login"
# The flow checks below run assorted commands (tr, sleep, cut ...): let the
# default rule allow what no category decides; the policy section tests asks.
check "default rule set to allow" "$(human -X PUT -d '{"categories":{"default":"allow"}}' -o /dev/null -w '%{http_code}' "$B/api/policy/categories")" 200
SID=$(human -d '{"name":"smoke","kind":"local","local":{"shell":"/bin/bash"}}' "$B/api/sessions" | jq "d['session']['id']")
sleep 1.5
check "bash integration detected" "$(human "$B/api/sessions/$SID" | jq "d['integration']")" prompt

# --- grant & agent CLI
TOK=$(human -d "{\"session_id\":\"$SID\",\"agent_name\":\"smoke-agent\",\"capabilities\":[\"observe\",\"exec\",\"interact\",\"assist\"],\"expires_in\":600}" "$B/api/grants" | jq "d['token']")
$S connect "$B" "$TOK" >/dev/null
check "agent blocked while human controls" "$($S exec 'true' >/dev/null 2>&1; echo $?)" 75
human -d '{"action":"release"}' "$B/api/sessions/$SID/control" >/dev/null
check "exec output" "$($S exec 'echo hello | tr a-z A-Z' 2>/dev/null)" HELLO
check "exec exit code" "$($S exec 'exit_code=3; (exit $exit_code)' >/dev/null 2>&1; echo $?)" 3
$S exec "cd '$SHELLDIR' && export SMOKE=1" >/dev/null 2>&1
check "shared cwd/env" "$($S exec 'pwd; echo $SMOKE' 2>/dev/null | tr '\n' ' ')" "$SHELLDIR 1 "
check "suffix marker" "$($S exec --marker suffix 'echo sfx' 2>/dev/null)" sfx
check "multi-line rejected" "$($S exec "$(printf 'a\nb')" >/dev/null 2>&1; echo $?)" 1
check "control characters rejected (Ctrl-U would rewrite the line)" "$($S exec "$(printf 'echo ok\025touch smoke-ctrlu')" >/dev/null 2>&1; echo $?; test -e "$SHELLDIR/smoke-ctrlu" && echo created)" 1
check "history expansion rejected" "$($S exec 'echo !!' >/dev/null 2>&1; echo $?)" 1

# --- policy: deny, ask+deny, ask+approve once, temp approval
check "deny rule" "$($S exec 'mkfs.ext4 /dev/sda' >/dev/null 2>&1; echo $?)" 126
$S exec --wait 1 'rm -rf ./nothing' >/dev/null 2>&1 || true
OP=$(pending); check "ask rule pending" "$(test -n "$OP" && echo yes)" yes
human -d '{"reason":"no"}' "$B/api/ops/$OP/deny" >/dev/null
check "agent sees denial" "$($S op "$OP" | jq "d['state']")" denied
bg "$DIR/exit1" $S exec --wait 20 'sudo -n true'; sleep 1
OP=$(pending); human -d '{"scope":"once"}' "$B/api/ops/$OP/approve" >/dev/null; wait "$BG" || true
check "approve once runs command" "$(cat "$DIR/exit1")" 1
bg "$DIR/exit1b" $S exec --wait 20 'sudo -n true'; sleep 1
OP=$(pending); human -d '{"scope":"temp","duration":300}' "$B/api/ops/$OP/approve" >/dev/null; wait "$BG" || true
check "temp approval creates rule" "$(human "$B/api/policy/rules" | jq "len([r for r in d if r['source']=='approval'])")" 1
check "temp rule allows same command" "$($S exec 'sudo -n true' >/dev/null 2>&1; echo $?)" 1
check "temp rule does not cover other command" "$($S exec --wait 1 'sudo -n id' >/dev/null 2>&1; echo $?)" 124
human -d '{}' "$B/api/ops/$(pending)/cancel" >/dev/null
check "temp rule records grant and directory" "$(human "$B/api/policy/rules" | jq "(d[0]['cwd'], bool(d[0]['grant_id']))")" "('$SHELLDIR', True)"
$S exec 'cd /' >/dev/null 2>&1
check "temp rule does not apply in another directory" "$($S exec --wait 1 'sudo -n true' >/dev/null 2>&1; echo $?)" 124
OP=$(pending)
$S exec "cd '$SHELLDIR'" >/dev/null 2>&1
human -d '{"scope":"once"}' "$B/api/ops/$OP/approve" >/dev/null; sleep 0.5
check "approved op cancelled when the directory changed" "$($S op "$OP" | jq "(d['state'], d['error'].startswith('目录已从 / 变为 $SHELLDIR'))")" "('cancelled', True)"

# --- command policy: whitelist, cd tracking, sensitive files, categories, rule file
WORK=$PWD/$DIR/work; mkdir -p "$WORK"
check "session reports its directory" "$(human "$B/api/sessions/$SID" | jq "d['cwd']")" "$SHELLDIR"
check "whitelist saved without duplicates" "$(human -X PUT -d "{\"writable_dirs\":[\"$WORK/\",\"$WORK\"],\"sensitive_paths\":[\"*.key\",\"*.key\"]}" "$B/api/policy/connections/adhoc" | jq "(len(d['writable_dirs']), len(d['sensitive_paths']))")" "(1, 1)"
check "relative whitelist dir rejected" "$(human -X PUT -d '{"writable_dirs":["rel/dir"]}' -o /dev/null -w '%{http_code}' "$B/api/policy/connections/adhoc")" 400
check "write and delete inside whitelist run" "$($S exec "cd $WORK && touch a.txt && rm a.txt" >/dev/null 2>&1; echo $?)" 0
check "relative delete after cd /etc asks" "$($S exec --wait 1 'cd /etc && rm -f passwd' >/dev/null 2>&1; echo $?)" 124
OP=$(pending); check "approval card carries the category" "$(human "$B/api/ops/$OP" | jq "d['decision']['category']")" ask_write_outside_writable
human -d '{"reason":"no"}' "$B/api/ops/$OP/deny" >/dev/null
check "sensitive file inside whitelist asks" "$($S exec --wait 1 "cat $WORK/.env" >/dev/null 2>&1; echo $?)" 124
human -d '{}' "$B/api/ops/$(pending)/cancel" >/dev/null
check "recursive search inside whitelist asks as a broad read" "$($S exec --wait 1 "grep -r token $WORK" >/dev/null 2>&1; echo $?; human "$B/api/ops/$(pending)" | jq "d['decision']['category']")" "124
ask_broad_read"
human -d '{}' "$B/api/ops/$(pending)/cancel" >/dev/null
check "policy test explains the decision" "$(human -d "{\"command\":\"rm build/x\",\"cwd\":\"$WORK\"}" "$B/api/policy/test" | jq "(d['decision']['action'], d['result']['rule_id'])")" "('allow', 'allow-writable-dir-mutation')"
check "policy test shows sudo category" "$(human -d '{"command":"sudo ls"}' "$B/api/policy/test" | jq "d['decision']['category']")" ask_privilege
human -X PUT -d '{"categories":{"ask_privilege":"allow"}}' "$B/api/policy/categories" >/dev/null
check "allowing privilege allows sudo itself, not the inner write" "$(human -d '{"command":"sudo ls"}' "$B/api/policy/test" | jq "d['decision']['action']") $(human -d '{"command":"sudo rm /etc/x"}' "$B/api/policy/test" | jq "d['decision']['category']")" "allow ask_write_outside_writable"
human -X PUT -d '{"categories":{"ask_privilege":"ask"}}' "$B/api/policy/categories" >/dev/null
human -X PUT -d '{"categories":{"default":"deny"}}' "$B/api/policy/categories" >/dev/null
check "default rule change applies at once" "$($S exec 'make -v' >/dev/null 2>&1; echo $?)" 126
human -X PUT -d '{"categories":{"default":"allow"}}' "$B/api/policy/categories" >/dev/null
check "invalid rule file rejected" "$(human -X PUT -d '{"rule_file":"policy:\n  id: x\nrules:\n  - id: r\n    match: {command.prog: ls}\n    action: ask\n"}' "$B/api/policy/rule-file" | jq "d['code']")" invalid
check "built-in rule file in use" "$(human "$B/api/policy" | jq "(d['custom'], len(d['categories']))")" "(False, 11)"

# --- grants are editable after creation; defaults and ssh snippet
G2=$(human -d "{\"session_id\":\"$SID\"}" "$B/api/grants")
check "one-click grant gets defaults" "$(echo "$G2" | jq "(d['grant']['agent_name'].startswith('agent-'), sorted(d['grant']['capabilities']), d['grant'].get('expires_at'), d['ssh_user']==d['grant']['agent_name'])")" "(True, ['assist', 'exec', 'observe'], None, False)"
check "ssh snippet uses the shell user" "$(echo "$G2" | jq "d['ssh_command'].split()[-1].split('@')[0] == '${USER:-test}' and d['ssh_user']=='${USER:-test}'")" True
G2ID=$(echo "$G2" | jq "d['grant']['id']"); G2TOK=$(echo "$G2" | jq "d['token']")
check "grant ticket only offers MCP and SSH" "$(echo "$G2" | jq "(sorted(d['notes']), 'cli_commands' in d, 'sgsh' in d['ticket'], 'CLI' in d['ticket'])")" "(['mcp', 'ssh'], False, False, False)"
check "MCP and SSH notes carry the same rules" "$(echo "$G2" | jq "all('单独开通「交互模式」' in d['notes'][k] and '不要执行 exit' in d['notes'][k] for k in ('mcp','ssh'))")" True
check "sgsh guide prints the rules" "$($S guide | head -1)" "规则："
human -X PATCH -d '{"capabilities":["observe"],"agent_name":"renamed bot","expires_in":3600,"require_approval":true}' "$B/api/grants/$G2ID" >/dev/null
check "grant update applied" "$(human "$B/api/grants/$G2ID" | jq "(d['agent_name'], d['capabilities'], d['require_approval'], d['expires_at'] is not None)")" "('renamed bot', ['observe'], True, True)"
check "capability change hits the agent immediately" "$(SHELLGATE_URL=$B SHELLGATE_TOKEN=$G2TOK $S exec 'true' >/dev/null 2>&1; echo $?)" 1
human -X PATCH -d '{"expires_in":0}' "$B/api/grants/$G2ID" >/dev/null
check "expiry can be removed" "$(human "$B/api/grants/$G2ID" | jq "d.get('expires_at')")" None
human -d '{}' "$B/api/grants/$G2ID/revoke" >/dev/null
check "revoked grant rejects updates" "$(human -X PATCH -d '{"note":"x"}' -o /dev/null -w '%{http_code}' "$B/api/grants/$G2ID")" 409

# --- takeover cancels queued work and blocks input
bg "$DIR/exit2" $S exec --wait 15 'sleep 3; echo slow'; sleep 0.5
$S exec --wait 1 'echo queued' >/dev/null 2>&1 || true
human -d '{"action":"take"}' "$B/api/sessions/$SID/control" >/dev/null
check "queued op cancelled on takeover" "$(human "$B/api/sessions/$SID/ops" | jq "[o['state'] for o in d if o['command']=='echo queued'][0]")" cancelled
wait "$BG" || true; check "running op still completes" "$(cat "$DIR/exit2")" 0
check "agent input blocked" "$($S exec 'true' >/dev/null 2>&1; echo $?)" 75
human -d '{"action":"release"}' "$B/api/sessions/$SID/control" >/dev/null

# --- interactive mode
check "input outside interactive rejected" "$($S input 'x' >/dev/null 2>&1; echo $?)" 1
bg "$DIR/exit4" $S interact --duration 60 --reason test; sleep 1
human -d '{"scope":"once"}' "$B/api/ops/$(pending)/approve" >/dev/null; wait "$BG" || true
check "interactive mode entered" "$($S status | jq "d['mode']")" interactive
$S input 'read -p "n? " N; echo got-$N\n' >/dev/null; sleep 0.3; $S input 'bob\n' >/dev/null; sleep 0.5
check "raw input reaches shell" "$($S output 2>/dev/null | grep -c got-bob)" 1
$S interact-end >/dev/null

# --- sensitive mode
bg "$DIR/exit3" $S assist --sensitive --timeout 30 'type the password'; sleep 1
OP=$(pending)
human -d '{"on":true}' "$B/api/sessions/$SID/sensitive" >/dev/null
OFF=$(human "$B/api/sessions/$SID/output" | jq "d['offset']")
human -d '{"data":"echo TOPSECRET-77\n"}' "$B/api/sessions/$SID/input" >/dev/null; sleep 0.5
check "sensitive output not buffered" "$(human "$B/api/sessions/$SID/output" | jq "d['offset']")" "$OFF"
check "agent blocked in sensitive mode" "$($S exec 'true' >/dev/null 2>&1; echo $?)" 75
human -d '{"note":"done"}' "$B/api/ops/$OP/resolve" >/dev/null; wait "$BG" || true
check "assist completes for agent" "$(cat "$DIR/exit3")" 0
check "sensitive mode off after resolve" "$(human "$B/api/sessions/$SID" | jq "d['sensitive']")" False
check "secret absent from audit" "$(python3 -c "import sqlite3;print(sqlite3.connect('$DIR/data/shellgate.db').execute(\"select count(*) from audit where detail like '%TOPSECRET%'\").fetchone()[0])")" 0
check "secret absent from server log" "$(grep -c TOPSECRET "$DIR/server.log" || true)" 0
human -d '{"action":"release"}' "$B/api/sessions/$SID/control" >/dev/null

# --- SSH ingress with a registered key
python3 -c "import json;print(json.dumps({'session_id':'$SID','agent_name':'ssh-agent','capabilities':['observe','exec'],'expires_in':600,'ssh_public_key':open('$DIR/key.pub').read().strip()}))" > "$DIR/g2.json"
human -d @"$DIR/g2.json" "$B/api/grants" >/dev/null
SSH="ssh -i $DIR/key -o StrictHostKeyChecking=no -o UserKnownHostsFile=$DIR/kh -o IdentitiesOnly=yes -o LogLevel=ERROR -p $SSHPORT ssh-agent@127.0.0.1"
check "ssh exec output" "$($SSH 'echo via-ssh' 2>/dev/null | tr -d '\r' | grep -o via-ssh)" via-ssh
check "ssh exec denied" "$($SSH 'mkfs.ext4 /dev/sda' >/dev/null 2>&1; echo $?)" 126
check "ssh wrong key rejected" "$(ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=$DIR/kh -o BatchMode=yes -o LogLevel=ERROR -p $SSHPORT x@127.0.0.1 true >/dev/null 2>&1; echo $?)" 255

# --- MCP
MCP() { curl -s -H "Authorization: Bearer $TOK" -H "$J" -H 'Accept: application/json, text/event-stream' -d "$1" "$B/mcp"; }
check "mcp tools listed" "$(MCP '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' | jq "len(d['result']['tools'])")" 11
OP=$(MCP '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"exec_command","arguments":{"command":"echo from-mcp"}}}' | jq "json.loads(d['result']['content'][0]['text'])['id']")
check "mcp exec completes" "$(MCP "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"wait_operation\",\"arguments\":{\"operation_id\":\"$OP\",\"timeout_seconds\":10}}}" | jq "json.loads(d['result']['content'][0]['text'])['output'].strip()")" from-mcp
check "mcp requires token" "$(curl -s -o /dev/null -w '%{http_code}' -H "$J" -d '{"jsonrpc":"2.0","id":4,"method":"tools/list"}' "$B/mcp")" 401

# --- upstream SSH: throwaway sshd under this user (skipped when sshd is missing)
if command -v sshd >/dev/null || [ -x /usr/sbin/sshd ]; then
  SSHD=$(command -v sshd || echo /usr/sbin/sshd); SD=$PWD/$DIR/sshd; mkdir -p "$SD"
  ssh-keygen -q -t ed25519 -N '' -f "$SD/hostkey"; cp "$DIR/key.pub" "$SD/authorized_keys"
  printf 'Port %s\nListenAddress 127.0.0.1\nHostKey %s/hostkey\nPidFile %s/sshd.pid\nAuthorizedKeysFile %s/authorized_keys\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nUsePAM no\nStrictModes no\nLogLevel ERROR\n' "$UPPORT" "$SD" "$SD" "$SD" > "$SD/sshd_config"
  "$SSHD" -f "$SD/sshd_config" -E "$SD/sshd.log"; sleep 0.5
  python3 scripts/testproxy.py socks5 "$SOCKSPORT" "$DIR/socks.log" alice:s3cret & SOCKSPID=$!
  python3 scripts/testproxy.py http "$HTTPPORT" "$DIR/http.log" & HTTPPID=$!
  trap 'kill $PID $(cat "$SD/sshd.pid" 2>/dev/null) $SOCKSPID $HTTPPID 2>/dev/null || true' EXIT
  python3 -c "import json,os;print(json.dumps({'name':'upstream','kind':'ssh','ssh':{'host':'127.0.0.1','port':$UPPORT,'user':os.environ.get('USER','test'),'auth_method':'key'},'credential':{'private_key':open('$DIR/key').read()},'save_credential':True}))" > "$DIR/conn.json"
  CID=$(human -d @"$DIR/conn.json" "$B/api/connections" | jq "d['id']")
  R=$(human -d '{"name":"up1"}' "$B/api/connections/$CID/sessions")
  check "ssh connect asks to confirm host key" "$(echo "$R" | jq "(d.get('challenge') or {}).get('type')")" hostkey
  ATT=$(echo "$R" | jq "d['challenge']['attempt_id']")
  check "connect log streams before accept" "$(human "$B/api/connect-attempts/$ATT/log" | jq "(d['done'], any('收到主机密钥' in l for l in d['lines']), any('TCP 已连接' in l for l in d['lines']))")" "(False, True, True)"
  R=$(human -d '{"accept_hostkey":true}' "$B/api/connect-attempts/$ATT")
  USID=$(echo "$R" | jq "(d.get('session') or {}).get('id','')")
  check "ssh session running after accept" "$(echo "$R" | jq "(d.get('session') or {}).get('state')")" running
  check "connect log complete after success" "$(human "$B/api/connect-attempts/$ATT/log?after=0" | jq "(d['done'], d.get('error',''), any('尝试公钥认证' in l for l in d['lines']), any('已连接' in l for l in d['lines']))")" "(True, '', True, True)"
  BAD=$(human -d "{\"name\":\"bad-port\",\"kind\":\"ssh\",\"ssh\":{\"host\":\"127.0.0.1\",\"port\":1,\"user\":\"x\"}}" "$B/api/connections" | jq "d['id']")
  RB=$(human -d '{"name":"bad1"}' "$B/api/connections/$BAD/sessions")
  check "failed connect returns its attempt id" "$(echo "$RB" | jq "(d.get('code'), bool(d.get('attempt_id')))")" "('connect_failed', True)"
  BATT=$(echo "$RB" | jq "d['attempt_id']")
  check "failed connect keeps its log with the error" "$(human "$B/api/connect-attempts/$BATT/log" | jq "(d['done'], 'refused' in d.get('error','') or 'dial' in d.get('error',''), any('TCP 连接失败' in l for l in d['lines']))")" "(True, True, True)"
  sleep 3
  check "ssh session shell integration" "$(human "$B/api/sessions/$USID" | jq "d['integration']")" prompt
  UG=$(human -d "{\"session_id\":\"$USID\",\"agent_name\":\"up-agent\",\"capabilities\":[\"observe\",\"exec\"],\"expires_in\":600}" "$B/api/grants")
  UTOK=$(echo "$UG" | jq "d['token']")
  # The ShellGate URL in the ticket is 127.0.0.1 too; the upstream is 127.0.0.1:$UPPORT.
  check "agent ticket hides the upstream address" "$(echo "$UG" | jq "(':$UPPORT' in d['ticket'] + ''.join(d['notes'].values()), 'hidden-host' in d['ticket'])")" "(False, True)"
  check "agent session view hides the upstream address" "$(curl -s -H "Authorization: Bearer $UTOK" "$B/api/agent/me" | jq "('127.0.0.1' in d['session']['target'], 'hidden-host' in d['session']['target'])")" "(False, True)"
  human -d '{"action":"release"}' "$B/api/sessions/$USID/control" >/dev/null
  check "agent exec over upstream ssh" "$(SHELLGATE_URL=$B SHELLGATE_TOKEN=$UTOK $S exec 'echo $SSH_CONNECTION | cut -d" " -f4' 2>/dev/null)" "$UPPORT"
  UGRANT=$(echo "$UG" | jq "d['grant']['id']")
  human -X PATCH -d '{"execution_mode":"allow"}' "$B/api/grants/$UGRANT" >/dev/null
  curl -s -H "Authorization: Bearer $UTOK" -H "$J" -d '{"command":"exit"}' "$B/api/agent/sessions/$USID/exec" >/dev/null
  for _ in $(seq 1 50); do [ "$(human "$B/api/sessions/$USID" | jq "d['state']")" = disconnected ] && break; sleep 0.1; done
  check "SSH disconnect keeps the grant active" "$(human "$B/api/grants/$UGRANT" | jq "d['status']")" active
  check "agent access automatically reconnects SSH" "$(curl -s -H "Authorization: Bearer $UTOK" "$B/api/agent/me" | jq "(d['session']['id'], d['session']['state'], d['grant']['expires_at'])")" "('$USID', 'running', '$(echo "$UG" | jq "d['grant']['expires_at']")')"
  check "agent can execute after SSH reconnect" "$(SHELLGATE_URL=$B SHELLGATE_TOKEN=$UTOK $S exec 'echo reconnected' 2>/dev/null)" reconnected
  check "known host reopens without challenge" "$(human -d '{"name":"up2"}' "$B/api/connections/$CID/sessions" | jq "bool(d.get('session')) and not d.get('challenge')")" True

  # proxies are global: a SOCKS5 proxy with a password (moved out of the URL and sealed), an HTTP CONNECT proxy
  # used as the default; connections pick one, follow the default, or go direct
  KEYJSON=$(python3 -c "import json;print(json.dumps(open('$DIR/key').read()))")
  conn() { human -d "{\"name\":\"$1\",\"kind\":\"ssh\",\"ssh\":{\"host\":\"127.0.0.1\",\"port\":$UPPORT,\"user\":\"${USER:-test}\",\"auth_method\":\"key\",\"proxy_id\":\"$2\"},\"credential\":{\"private_key\":$KEYJSON},\"save_credential\":true}" "$B/api/connections" | jq "d['id']"; }
  open_state() { human -d "{\"name\":\"$2\"}" "$B/api/connections/$1/sessions" | jq "(d.get('session') or {}).get('state') or d.get('error')"; }
  SP=$(human -d "{\"name\":\"socks\",\"url\":\"socks5://alice:s3cret@127.0.0.1:$SOCKSPORT\"}" "$B/api/proxies")
  check "proxy password kept out of the URL" "$(echo "$SP" | jq "(d['url'], d['has_password'], 's3cret' in json.dumps(d))")" "('socks5://alice@127.0.0.1:$SOCKSPORT', True, False)"
  SPID=$(echo "$SP" | jq "d['id']")
  HPID=$(human -d "{\"name\":\"http\",\"url\":\"http://127.0.0.1:$HTTPPORT\"}" "$B/api/proxies" | jq "d['id']")
  check "proxy test reports proxy and target separately" "$(human -d "{\"target\":\"127.0.0.1:$UPPORT\"}" "$B/api/proxies/$SPID/test" | jq "(d['proxy_ok'], d['target_status'], d.get('banner','').startswith('SSH-2.0'))")" "(True, 'responded', True)"
  VS=$(conn via-socks "$SPID")
  check "session opens through the chosen proxy" "$(open_state "$VS" up-socks)" running
  check "SOCKS5 proxy carried the connection" "$(grep -c "127.0.0.1:$UPPORT" "$DIR/socks.log")" 2
  check "session label shows the proxy" "$(human "$B/api/sessions" | jq "any('proxy 127.0.0.1:$SOCKSPORT' in s['target'] for s in d if s['name']=='up-socks')")" True
  human -X PUT -d "{\"name\":\"http\",\"url\":\"http://127.0.0.1:$HTTPPORT\",\"is_default\":true}" "$B/api/proxies/$HPID" >/dev/null
  check "one default proxy" "$(human "$B/api/proxies" | jq "[p['name'] for p in d if p['is_default']]")" "['http']"
  VD=$(conn via-default "")
  check "connection following the default uses it" "$(open_state "$VD" up-default)" running
  check "default proxy carried the connection" "$(grep -c "127.0.0.1:$UPPORT" "$DIR/http.log")" 1
  VX=$(conn direct direct)
  check "direct connection skips the default" "$(open_state "$VX" up-direct)" running
  check "direct connection did not use a proxy" "$(grep -c "127.0.0.1:$UPPORT" "$DIR/http.log")" 1
  human -X PUT -d "{\"name\":\"http\",\"url\":\"http://127.0.0.1:$HTTPPORT\",\"is_default\":false}" "$B/api/proxies/$HPID" >/dev/null
  check "used proxy cannot be deleted" "$(curl -s -b "$CJ" -X DELETE -o /dev/null -w '%{http_code}' "$B/api/proxies/$SPID")" 409
  BPID=$(human -d "{\"name\":\"bad\",\"url\":\"socks5://alice:wrong@127.0.0.1:$SOCKSPORT\"}" "$B/api/proxies" | jq "d['id']")
  WX=$(conn bad-proxy "$BPID")
  RW=$(human -d '{"name":"bad-px"}' "$B/api/connections/$WX/sessions")
  check "wrong proxy password fails with a clear error" "$(echo "$RW" | jq "(d.get('code'), '用户名或密码' in d.get('error',''))")" "('connect_failed', True)"
  check "connect log separates proxy and SSH stages" "$(human "$B/api/connect-attempts/$(echo "$RW" | jq "d['attempt_id']")/log" | jq "(any('代理已连接' in l for l in d['lines']), any('SSH 服务器已响应' in l for l in d['lines']))")" "(True, False)"
  check "proxy URL is validated" "$(human -d '{"name":"x","url":"socks4://h:1080"}' -o /dev/null -w '%{http_code}' "$B/api/proxies")" 400
  check "unknown proxy id rejected" "$(human -d '{"name":"x","kind":"ssh","ssh":{"host":"h","user":"u","proxy_id":"prx_nope"}}' -o /dev/null -w '%{http_code}' "$B/api/connections")" 400

  # jump hosts chosen among saved connections: the hop uses its own saved key
  JX=$(human -d "{\"name\":\"via-jump\",\"kind\":\"ssh\",\"ssh\":{\"host\":\"127.0.0.1\",\"port\":$UPPORT,\"user\":\"${USER:-test}\",\"auth_method\":\"key\",\"jump_ids\":[\"$CID\"]},\"credential\":{\"private_key\":$KEYJSON},\"save_credential\":true}" "$B/api/connections")
  check "jump stored as a connection id" "$(echo "$JX" | jq "d['ssh']['jump_ids']")" "['$CID']"
  RJX=$(human -d '{"name":"up-via-jump"}' "$B/api/connections/$(echo "$JX" | jq "d['id']")/sessions")
  check "session opens through a jump connection" "$(echo "$RJX" | jq "((d.get('session') or {}).get('state'), 'via' in (d.get('session') or {}).get('target',''))")" "('running', True)"
  check "connection used as a jump cannot be deleted" "$(curl -s -b "$CJ" -X DELETE -o /dev/null -w '%{http_code}' "$B/api/connections/$CID")" 409
  check "jump cannot be the connection itself" "$(human -X PUT -d "{\"name\":\"via-jump\",\"kind\":\"ssh\",\"ssh\":{\"host\":\"127.0.0.1\",\"port\":$UPPORT,\"user\":\"x\",\"jump_ids\":[\"$(echo "$JX" | jq "d['id']")\"]}}" -o /dev/null -w '%{http_code}' "$B/api/connections/$(echo "$JX" | jq "d['id']")")" 400
  check "jump ids and ProxyJump are exclusive" "$(human -d "{\"name\":\"x\",\"kind\":\"ssh\",\"ssh\":{\"host\":\"h\",\"user\":\"u\",\"proxy_jump\":\"b\",\"jump_ids\":[\"$CID\"]}}" -o /dev/null -w '%{http_code}' "$B/api/connections")" 400

  # copy a connection: the saved credential is copied server-side, alias/host key are not
  DUP=$(human -d "{\"name\":\"upstream-copy\",\"kind\":\"ssh\",\"ssh\":{\"host\":\"127.0.0.1\",\"port\":$UPPORT,\"user\":\"${USER:-test}\",\"auth_method\":\"key\"},\"copy_credential\":true}" "$B/api/connections/$CID/duplicate")
  check "copy keeps credential, no alias" "$(echo "$DUP" | jq "(d['name'], d['has_credential'], (d.get('ssh') or {}).get('alias',''), (d.get('ssh') or {}).get('host_key',''))")" "('upstream-copy', True, '', '')"
  DUPID=$(echo "$DUP" | jq "d['id']")
  check "copy opens with the copied key" "$(human -d '{"name":"up-copy"}' "$B/api/connections/$DUPID/sessions" | jq "(d.get('session') or {}).get('state')")" running
  check "copy without credential flag has none" "$(human -d "{\"name\":\"bare-copy\",\"kind\":\"ssh\",\"ssh\":{\"host\":\"127.0.0.1\",\"port\":$UPPORT,\"user\":\"x\"},\"copy_credential\":false}" "$B/api/connections/$CID/duplicate" | jq "d['has_credential']")" False

  # managed key pairs: generate, authorize on the throwaway sshd, connect with key_id; import from file; browse; delete rules
  K=$(human -d '{"name":"smoke-gen","type":"ed25519"}' "$B/api/keys/generate")
  check "generate key returns public key" "$(echo "$K" | jq "(d['type'], d['public_key'].startswith('ssh-ed25519 '), d['fingerprint'].startswith('SHA256:'), d['source'])")" "('ssh-ed25519', True, True, 'generated')"
  KID=$(echo "$K" | jq "d['id']")
  echo "$K" | jq "d['public_key']" >> "$SD/authorized_keys"
  KC=$(human -d "{\"name\":\"key-conn\",\"kind\":\"ssh\",\"ssh\":{\"host\":\"127.0.0.1\",\"port\":$UPPORT,\"user\":\"${USER:-test}\",\"auth_method\":\"key\",\"key_id\":\"$KID\"}}" "$B/api/connections")
  check "connection with generated key opens" "$(human -d '{"name":"up-key"}' "$B/api/connections/$(echo "$KC" | jq "d['id']")/sessions" | jq "(d.get('session') or {}).get('state')")" running
  check "key reports usage" "$(human "$B/api/keys" | jq "[k['used_by'] for k in d if k['id']=='$KID'][0]")" 1
  check "used key cannot be deleted" "$(curl -s -b "$CJ" -X DELETE -o /dev/null -w '%{http_code}' "$B/api/keys/$KID")" 409
  check "unknown key_id rejected" "$(human -d '{"name":"bad","kind":"ssh","ssh":{"host":"h","user":"u","key_id":"key_nope"}}' -o /dev/null -w '%{http_code}' "$B/api/connections")" 400
  IMP=$(human -d "{\"name\":\"smoke-file\",\"path\":\"$PWD/$DIR/key\"}" "$B/api/keys/import")
  check "import key from file derives public key" "$(echo "$IMP" | jq "(d['fingerprint'], d['source'], d['has_passphrase'])")" "('$(ssh-keygen -lf "$DIR/key.pub" | awk '{print $2}')', 'file', False)"
  ssh-keygen -q -t ed25519 -N 'pp' -f "$DIR/enckey" -C enc
  check "encrypted key needs passphrase" "$(human -d "{\"name\":\"enc\",\"path\":\"$PWD/$DIR/enckey\"}" "$B/api/keys/import" | jq "d.get('code')")" passphrase_required
  check "encrypted key imports with passphrase" "$(human -d "{\"name\":\"enc\",\"path\":\"$PWD/$DIR/enckey\",\"passphrase\":\"pp\"}" "$B/api/keys/import" | jq "(d['has_passphrase'], d['passphrase_saved'], d['type'])")" "(True, True, 'ssh-ed25519')"
  check "browse marks key files" "$(human "$B/api/keys/browse?dir=$PWD/$DIR" | jq "sorted((e['name'], e['is_key'], e['encrypted'], bool(e.get('public_key'))) for e in d['entries'] if e['name'] in ('key','enckey','key.pub'))")" "[('enckey', True, True, True), ('key', True, False, True), ('key.pub', False, False, False)]"
  check "unused key can be deleted" "$(curl -s -b "$CJ" -X DELETE -o /dev/null -w '%{http_code}' "$B/api/keys/$(echo "$IMP" | jq "d['id']")")" 204

  # ssh_config auto-sync: Include + Host * defaults + identity file + ProxyJump + unsupported ProxyCommand
  L=$(human "$B/api/ssh-config/hosts")
  check "ssh_config hosts listed" "$(echo "$L" | jq "[h['alias'] for h in d['hosts']]")" "['smoke-up', 'smoke-jump', 'smoke-proxy', 'smoke-cmd']"
  check "proxy ProxyCommand recognized" "$(echo "$L" | jq "[(h['importable'], h.get('proxy')) for h in d['hosts'] if h['alias']=='smoke-proxy'][0]")" "(True, 'http://127.0.0.1:$HTTPPORT')"
  check "ssh_config defaults and identity resolved" "$(echo "$L" | jq "[(h['user'],h['port'],h['identity_file'].endswith('/key')) for h in d['hosts'] if h['alias']=='smoke-up'][0]")" "('${USER:-test}', $UPPORT, True)"
  check "ProxyCommand host not synced" "$(echo "$L" | jq "[(h['importable'], bool(h.get('connection_id'))) for h in d['hosts'] if h['alias']=='smoke-cmd'][0]")" "(False, False)"
  CL=$(human "$B/api/connections")
  check "hosts synced at startup" "$(echo "$CL" | jq "sorted(c['name'] for c in d if (c.get('ssh') or {}).get('alias'))")" "['smoke-jump', 'smoke-proxy', 'smoke-up']"
  SPXID=$(echo "$CL" | jq "[c['ssh'].get('proxy_id') for c in d if c['name']=='smoke-proxy' and c['ssh'].get('proxy_from_config')][0]")
  check "synced ProxyCommand becomes a global proxy" "$(human "$B/api/proxies" | jq "[(p['url'], p['source']) for p in d if p['id']=='$SPXID'][0]")" "('http://127.0.0.1:$HTTPPORT', 'ssh_config')"
  check "open synced host through its proxy" "$(human -d '{"name":"up-sync-proxy"}' "$B/api/connections/$(echo "$CL" | jq "[c['id'] for c in d if c['name']=='smoke-proxy'][0]")/sessions" | jq "(d.get('session') or {}).get('state')")" running
  check "synced proxy carried the connection" "$(grep -c "127.0.0.1:$UPPORT" "$DIR/http.log")" 2
  check "synced connection uses key file" "$(echo "$CL" | jq "[(c['ssh']['auth_method'], c['ssh']['identity_file'].endswith('/key'), c['ssh']['alias']) for c in d if c['name']=='smoke-up'][0]")" "('key', True, 'smoke-up')"
  UPC=$(echo "$CL" | jq "[c['id'] for c in d if c['name']=='smoke-up'][0]")
  JC=$(echo "$CL" | jq "[c['id'] for c in d if c['name']=='smoke-jump'][0]")
  check "synced connection cannot be deleted" "$(curl -s -b "$CJ" -X DELETE -o /dev/null -w '%{http_code}' "$B/api/connections/$UPC")" 409
  SC=$(human -d "{\"name\":\"smoke-up-copy\",\"kind\":\"ssh\",\"ssh\":{\"host\":\"127.0.0.1\",\"port\":$UPPORT,\"user\":\"${USER:-test}\",\"auth_method\":\"key\",\"identity_file\":\"$PWD/$DIR/key\"}}" "$B/api/connections/$UPC/duplicate")
  check "copy of synced host is editable" "$(echo "$SC" | jq "(d.get('ssh') or {}).get('alias','')")" ""
  check "copy of synced host can be deleted" "$(curl -s -b "$CJ" -X DELETE -o /dev/null -w '%{http_code}' "$B/api/connections/$(echo "$SC" | jq "d['id']")")" 204
  check "open synced host directly (known key, no prompt)" "$(human -d '{"name":"up-sync"}' "$B/api/connections/$UPC/sessions" | jq "(d.get('session') or {}).get('state')")" running
  RJ=$(human -d '{"name":"up-jump"}' "$B/api/connections/$JC/sessions")
  check "open host through ProxyJump" "$(echo "$RJ" | jq "(d.get('session') or {}).get('state')")" running
  check "session label shows jump" "$(echo "$RJ" | jq "'via' in (d.get('session') or {}).get('target','')")" True
  # edit the config: change smoke-up's user, drop smoke-jump -> explicit sync reconciles (the watcher does the same within seconds)
  printf 'Host smoke-up\n  HostName 127.0.0.1\n  Port %s\n  User someone\n' "$UPPORT" > "$DIR/sshcfg.d/hosts"
  SY=$(human -d '{}' "$B/api/ssh-config/sync")
  check "sync updates changed host" "$(echo "$SY" | jq "(d['updated'], sorted(d['removed']))")" "(['smoke-up'], ['smoke-jump', 'smoke-proxy'])"
  check "updated connection keeps id, new user" "$(human "$B/api/connections" | jq "[(c['id']=='$UPC', c['ssh']['user']) for c in d if c['name']=='smoke-up'][0]")" "(True, 'someone')"
  check "removed host connection is gone" "$(human "$B/api/connections" | jq "len([c for c in d if c['name']=='smoke-jump'])")" 0
  kill "$(cat "$SD/sshd.pid")"; rm -f "$SD/hostkey" "$SD/hostkey.pub"; ssh-keygen -q -t ed25519 -N '' -f "$SD/hostkey"; "$SSHD" -f "$SD/sshd_config" -E "$SD/sshd.log"; sleep 0.5
  R=$(human -d '{"name":"up3"}' "$B/api/connections/$CID/sessions")
  check "changed host key is flagged" "$(echo "$R" | jq "(d.get('challenge') or {}).get('changed')")" True
  ATT=$(echo "$R" | jq "d['challenge']['attempt_id']")
  human -d '{"cancel":true}' "$B/api/connect-attempts/$ATT" >/dev/null || true
  check "refused connect leaves session disconnected" "$(human "$B/api/sessions" | jq "[s['state'] for s in d if s['name']=='up3'][0]")" disconnected
  curl -s -H "Authorization: Bearer $UTOK" -H "$J" -d '{"command":"exit"}' "$B/api/agent/sessions/$USID/exec" >/dev/null
  for _ in $(seq 1 50); do [ "$(human "$B/api/sessions/$USID" | jq "d['state']")" = disconnected ] && break; sleep 0.1; done
  AUTOERR=$(curl -s -H "Authorization: Bearer $UTOK" "$B/api/agent/me")
  check "automatic SSH reconnect leaves changed keys to the human" "$(echo "$AUTOERR" | jq "(d['code'], '127.0.0.1' in json.dumps(d), ':$UPPORT' in json.dumps(d), 'SHA256:' in json.dumps(d))")" "('reconnect_failed', False, False, False)"
  check "failed automatic reconnect keeps the grant active" "$(human "$B/api/grants/$UGRANT" | jq "d['status']")" active
  human -d '{}' "$B/api/sessions/$USID/terminate" >/dev/null
else
  echo "skip upstream ssh checks: sshd not installed"
fi

# --- revoke, reconnect, terminate
G1=$(human "$B/api/grants?session_id=$SID" | jq "[g['id'] for g in d if g['agent_name']=='smoke-agent'][0]")
human -d '{}' "$B/api/grants/$G1/revoke" >/dev/null
check "revoked token rejected" "$($S me >/dev/null 2>&1; echo $?)" 77
bg "$DIR/exit5" $SSH 'exit'; sleep 1          # exiting the shared shell needs approval
check "exit needs approval" "$(test -n "$(pending)" && echo yes)" yes
human -d '{}' "$B/api/ops/$(pending)/cancel" >/dev/null; wait "$BG" || true
check "ssh exec cancelled -> 125" "$(cat "$DIR/exit5")" 125
human -d '{"action":"take"}' "$B/api/sessions/$SID/control" >/dev/null
human -d '{"data":"exit\n"}' "$B/api/sessions/$SID/input" >/dev/null; sleep 1
check "shell exit -> disconnected" "$(human "$B/api/sessions/$SID" | jq "d['state']")" disconnected
human -d '{}' "$B/api/sessions/$SID/reconnect" >/dev/null; sleep 1.5
check "reconnect keeps shell choice" "$(human "$B/api/sessions/$SID" | jq "d['target']")" "bash @ localhost"
check "terminate" "$(human -d '{}' "$B/api/sessions/$SID/terminate" | jq "d['state']")" terminated
check "audit has events" "$(human "$B/api/audit?session_id=$SID&limit=5" | jq "len(d) > 0")" True

# A live session and its grant must survive the process, including settings
# and input ownership; a manual termination remains stopped across restart.
PSID=$(human -d "{\"name\":\"persistent\",\"kind\":\"local\",\"local\":{\"shell\":\"/bin/bash\",\"dir\":\"$SHELLDIR\",\"env\":{\"PERSISTENT_SETTING\":\"saved\"}}}" "$B/api/sessions" | jq "d['session']['id']")
PG=$(human -d "{\"session_id\":\"$PSID\",\"execution_mode\":\"allow\",\"expires_in\":3600}" "$B/api/grants")
PTOK=$(echo "$PG" | jq "d['token']")
human -d '{"action":"release"}' "$B/api/sessions/$PSID/control" >/dev/null

# --- browser logins survive a restart and die with a password reset
start_server() {
  SHELLGATE_LISTEN=127.0.0.1:$PORT SHELLGATE_SSH_LISTEN=127.0.0.1:$SSHPORT SHELLGATE_DATA_DIR=$DIR/data SHELLGATE_SSH_CONFIG=$PWD/$DIR/ssh_config \
  SHELLGATE_PASSWORD=${1-smokepass} SHELLGATE_PUBLIC_URL=$B ./bin/shellgate serve >>"$DIR/server.log" 2>&1 &
  PID=$!
  for _ in $(seq 1 50); do curl -sf "$B/api/health" >/dev/null && break; sleep 0.1; done
}
kill "$PID"; wait "$PID" 2>/dev/null || true
start_server
check "login cookie valid after restart" "$(curl -s -b "$CJ" -o /dev/null -w '%{http_code}' "$B/api/me")" 200
check "original token reconnects after restart" "$(curl -s -H "Authorization: Bearer $PTOK" "$B/api/agent/me" | jq "(d['session']['id'],d['session']['state'],d['session']['controller'],d['grant']['expires_at'])")" "('$PSID', 'running', 'agent', '$(echo "$PG" | jq "d['grant']['expires_at']")')"
check "local settings survive restart" "$(SHELLGATE_URL=$B SHELLGATE_TOKEN=$PTOK $S exec 'printf "%s:%s" "$PWD" "$PERSISTENT_SETTING"' 2>/dev/null)" "$SHELLDIR:saved"
check "manual termination survives restart" "$(human "$B/api/sessions/$SID" | jq "d['state']")" terminated
kill "$PID"; wait "$PID" 2>/dev/null || true
NEWPW=$(SHELLGATE_DATA_DIR=$DIR/data ./bin/shellgate reset-password | sed 's/.*: //')
start_server ""   # no fixed password: the freshly generated one is in effect
check "password reset invalidates old logins" "$(curl -s -b "$CJ" -o /dev/null -w '%{http_code}' "$B/api/me")" 401
check "new password works" "$(curl -s -c "$CJ" -H "$J" -d "{\"password\":\"$NEWPW\"}" -o /dev/null -w '%{http_code}' "$B/api/login")" 200

echo; echo "passed=$pass failed=$fail"
[ "$fail" -eq 0 ]
