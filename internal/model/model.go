// Package model holds the domain types shared by the store, the session
// manager, the service layer and every client-facing adapter (REST, WebSocket,
// SSH ingress, MCP). JSON tags define the wire format documented in docs/api.md.
package model

import "time"

type SessionKind string

const (
	KindLocal SessionKind = "local"
	KindSSH   SessionKind = "ssh"
)

type SessionState string

const (
	SessionStarting     SessionState = "starting"
	SessionRunning      SessionState = "running"
	SessionDisconnected SessionState = "disconnected" // shell exited, SSH dropped or server restarted; reconnect on access
	SessionTerminated   SessionState = "terminated"   // explicitly ended; final
)

// Controller says who currently owns terminal input. Output is always shared.
type Controller string

const (
	ControlHuman Controller = "human"
	ControlAgent Controller = "agent"
)

// Mode is the agent operating mode (section 三 of the design).
type Mode string

const (
	ModeCommand     Mode = "command"     // agent submits whole commands, each one is reviewed
	ModeInteractive Mode = "interactive" // agent holds bounded raw input rights; entry is reviewed, keystrokes are not
)

type OpKind string

const (
	OpExec     OpKind = "exec"     // run a command in command mode
	OpInteract OpKind = "interact" // request to enter interactive mode
	OpAssist   OpKind = "assist"   // ask the human to handle something (password, MFA, choice)
)

type OpState string

const (
	OpPendingApproval OpState = "pending_approval"
	OpQueued          OpState = "queued"
	OpRunning         OpState = "running"
	OpWaitingHuman    OpState = "waiting_human"
	OpCompleted       OpState = "completed"
	OpFailed          OpState = "failed"
	OpDenied          OpState = "denied"
	OpCancelled       OpState = "cancelled"
	OpUnknown         OpState = "unknown" // result could not be confirmed (timeout, disconnect)
)

// Terminal reports whether an op state is final.
func (s OpState) Terminal() bool {
	switch s {
	case OpCompleted, OpFailed, OpDenied, OpCancelled, OpUnknown:
		return true
	}
	return false
}

type Action string

const (
	ActionAllow Action = "allow"
	ActionDeny  Action = "deny"
	ActionAsk   Action = "ask"
)

type Capability string

const (
	CapObserve  Capability = "observe"  // read output and state
	CapExec     Capability = "exec"     // submit commands in command mode, interrupt
	CapInteract Capability = "interact" // request interactive mode and send raw input while in it
	CapAssist   Capability = "assist"   // request human assistance / sensitive mode
)

var AllCapabilities = []Capability{CapObserve, CapExec, CapInteract, CapAssist}

// Marker selects how command completion is detected for one exec op.
type Marker string

const (
	MarkerAuto   Marker = "auto"   // use shell integration if the session has it, otherwise a suffix
	MarkerSuffix Marker = "suffix" // always append a printf marker; works inside nested shells (sudo -s, ssh, docker exec)
)

// Connection is a saved connection configuration. Credentials are stored
// encrypted and never leave the server; clients only see HasCredential.
type Connection struct {
	ID            string       `json:"id"`
	Name          string       `json:"name"`
	Kind          SessionKind  `json:"kind"`
	Local         *LocalConfig `json:"local,omitempty"`
	SSH           *SSHConfig   `json:"ssh,omitempty"`
	HasCredential bool         `json:"has_credential"`
	CreatedAt     time.Time    `json:"created_at"`
	UpdatedAt     time.Time    `json:"updated_at"`
}

type LocalConfig struct {
	Shell string            `json:"shell"`         // e.g. /bin/bash; empty = $SHELL or /bin/sh
	Dir   string            `json:"dir,omitempty"` // initial working directory
	Env   map[string]string `json:"env,omitempty"`
}

type SSHConfig struct {
	Host         string `json:"host"`
	Port         int    `json:"port"`
	User         string `json:"user"`
	AuthMethod   string `json:"auth_method"`             // "password" | "key"
	HostKey      string `json:"host_key,omitempty"`      // accepted host key fingerprint (SHA256:...); empty until first confirm
	IdentityFile string `json:"identity_file,omitempty"` // private key path on the ShellGate host, read at connect time (never returned decrypted)
	KeyID        string `json:"key_id,omitempty"`        // managed key pair (see KeyPair); takes precedence over IdentityFile
	ProxyJump    string `json:"proxy_jump,omitempty"`    // ssh_config ProxyJump: [user@]host[:port][,...]; hosts are resolved through ssh_config
	// JumpIDs is the jump-host chain as saved connections, first hop first.
	// Each hop authenticates with that connection's saved credential, managed
	// key or key file; its own jumps and proxy are not used. Mutually
	// exclusive with ProxyJump (which ssh_config-synced hosts may carry).
	JumpIDs []string `json:"jump_ids,omitempty"`
	// ProxyID picks the global proxy (see Proxy) for the first hop (the
	// target, or the first ProxyJump host): empty follows the default proxy,
	// ProxyDirect connects without one, anything else is a proxy id.
	ProxyID string `json:"proxy_id,omitempty"`
	// ProxyFromConfig marks a proxy set by the ssh_config ProxyCommand of a
	// synced host; it is owned by the file and not editable here.
	ProxyFromConfig bool   `json:"proxy_from_config,omitempty"`
	Alias           string `json:"alias,omitempty"` // ssh_config Host alias this connection was imported from
}

// Proxy is a global HTTP CONNECT or SOCKS5 proxy that SSH connections can
// use for their first hop. At most one is the default, used by connections
// whose ProxyID is empty. The password is stored sealed and never returned.
type Proxy struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	URL         string    `json:"url"` // socks5:// | socks5h:// | http:// | https:// [user@]host:port, never with a password
	HasPassword bool      `json:"has_password"`
	IsDefault   bool      `json:"is_default"`
	Source      string    `json:"source"`  // "user" | "ssh_config" (created by the ssh_config sync)
	UsedBy      int       `json:"used_by"` // connections that pick it explicitly
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// ProxyDirect as a connection's ProxyID means "no proxy", even when a
// default proxy exists.
const ProxyDirect = "direct"

// KeyPair is an SSH key pair managed by ShellGate. The private key (and an
// optionally saved passphrase) is stored sealed and never returned.
type KeyPair struct {
	ID              string    `json:"id"`
	Name            string    `json:"name"`
	Type            string    `json:"type"`       // ssh-ed25519, ssh-rsa, ...
	PublicKey       string    `json:"public_key"` // authorized_keys line
	Fingerprint     string    `json:"fingerprint"`
	Source          string    `json:"source"` // generated | file | pasted
	Path            string    `json:"path,omitempty"`
	HasPassphrase   bool      `json:"has_passphrase"`
	PassphraseSaved bool      `json:"passphrase_saved"`
	UsedBy          int       `json:"used_by"`
	CreatedAt       time.Time `json:"created_at"`
}

// KeyMaterial is the sealed part of a KeyPair.
type KeyMaterial struct {
	PrivateKey string `json:"private_key"`
	Passphrase string `json:"passphrase,omitempty"`
}

// Credential is the secret half of a connection. Stored AES-GCM encrypted.
type Credential struct {
	Password   string `json:"password,omitempty"`
	PrivateKey string `json:"private_key,omitempty"` // PEM
	Passphrase string `json:"passphrase,omitempty"`
}

// Session is the client view of a live (or historical) terminal session.
type Session struct {
	RecordingError   string       `json:"recording_error,omitempty"`
	ID               string       `json:"id"`
	Name             string       `json:"name"`
	ConnectionID     string       `json:"connection_id,omitempty"`
	ConnectionName   string       `json:"connection_name,omitempty"`
	Kind             SessionKind  `json:"kind"`
	Target           string       `json:"target"`     // "bash @ localhost" or "user@host:port"
	ShellUser        string       `json:"shell_user"` // OS user the shell runs as (local: service user; ssh: remote user)
	State            SessionState `json:"state"`
	Error            string       `json:"error,omitempty"` // last disconnect reason
	Controller       Controller   `json:"controller"`
	Mode             Mode         `json:"mode"`
	InteractiveUntil *time.Time   `json:"interactive_until,omitempty"`
	Sensitive        bool         `json:"sensitive"`
	Busy             bool         `json:"busy"`                 // a foreground command is running (no prompt yet)
	RunningOp        string       `json:"running_op,omitempty"` // op currently executing
	QueuedOps        int          `json:"queued_ops"`
	PendingApprovals int          `json:"pending_approvals"`
	WaitingHuman     int          `json:"waiting_human"`       // assist requests awaiting the human
	Integration      string       `json:"integration"`         // "pending" | "prompt" | "suffix"
	Cwd              string       `json:"cwd,omitempty"`       // last directory reported by the shell hook
	StartDir         string       `json:"start_dir,omitempty"` // first directory reported by this shell
	Home             string       `json:"home,omitempty"`      // HOME reported by this shell
	Cols             int          `json:"cols"`
	Rows             int          `json:"rows"`
	Viewers          int          `json:"viewers"` // connected human terminals
	AgentViewers     int          `json:"agent_viewers"`
	ActiveGrants     int          `json:"active_grants"`
	CreatedAt        time.Time    `json:"created_at"`
	EndedAt          *time.Time   `json:"ended_at,omitempty"`
}

type Decision struct {
	Action Action `json:"action"`
	RuleID string `json:"rule_id,omitempty"` // shell-policy rule, or the temporary approval rule
	Reason string `json:"reason"`
	Source string `json:"source"` // "policy" | "default" | "grant" | "approval"
	// Category is the shell-policy action that decided, e.g. ask_privilege
	// (see policy.Categories); "default" when no rule decided.
	Category string `json:"category,omitempty"`
	// Cwd is the directory relative paths were resolved against; empty when
	// the shell's directory was unknown at submission.
	Cwd string `json:"cwd,omitempty"`
}

// Op is one agent operation. Its command/message is immutable after creation;
// an approval binds to this exact record.
type Op struct {
	ID         string     `json:"id"`
	SessionID  string     `json:"session_id"`
	GrantID    string     `json:"grant_id"`
	AgentName  string     `json:"agent_name"`
	Kind       OpKind     `json:"kind"`
	Command    string     `json:"command,omitempty"`   // exec
	Message    string     `json:"message,omitempty"`   // interact reason / assist message
	Duration   int        `json:"duration,omitempty"`  // interact: requested seconds
	Sensitive  bool       `json:"sensitive,omitempty"` // assist: asks the human to enter sensitive mode
	Marker     Marker     `json:"marker,omitempty"`
	Timeout    int        `json:"timeout,omitempty"` // exec: seconds before the result is reported unknown (0 = none)
	State      OpState    `json:"state"`
	Decision   *Decision  `json:"decision,omitempty"`
	ExitCode   *int       `json:"exit_code,omitempty"`
	Error      string     `json:"error,omitempty"`
	OutputLen  int        `json:"output_len"`
	Truncated  bool       `json:"truncated"`
	CreatedAt  time.Time  `json:"created_at"`
	StartedAt  *time.Time `json:"started_at,omitempty"`
	FinishedAt *time.Time `json:"finished_at,omitempty"`
}

type ExecutionMode string

const (
	ExecutionPolicy ExecutionMode = "policy"
	ExecutionAllow  ExecutionMode = "allow"
	ExecutionAsk    ExecutionMode = "ask"
)

func (m ExecutionMode) Valid() bool {
	return m == ExecutionPolicy || m == ExecutionAllow || m == ExecutionAsk
}

// Grant shares one session with one agent. Authentication uses the token hash;
// an encrypted copy supports human-only retrieval of access instructions.
type Grant struct {
	ID              string        `json:"id"`
	SessionID       string        `json:"session_id"`
	AgentName       string        `json:"agent_name"`
	Capabilities    []Capability  `json:"capabilities"`
	ExecutionMode   ExecutionMode `json:"execution_mode"`
	RequireApproval bool          `json:"require_approval"` // legacy alias for execution_mode=ask
	Note            string        `json:"note,omitempty"`
	SSHPublicKey    string        `json:"ssh_public_key,omitempty"` // optional: authenticate the agent's SSH client by key instead of token
	ExpiresAt       *time.Time    `json:"expires_at,omitempty"`
	CreatedAt       time.Time     `json:"created_at"`
	RevokedAt       *time.Time    `json:"revoked_at,omitempty"`
	LastUsedAt      *time.Time    `json:"last_used_at,omitempty"`
	Status          string        `json:"status"` // computed from expiry/revocation only: active | expired | revoked
	TokenSaved      bool          `json:"-"`      // internal: legacy grants may lack the encrypted token
}

// EffectiveExecutionMode also supports records and callers using the old flag.
func (g Grant) EffectiveExecutionMode() ExecutionMode {
	if g.ExecutionMode.Valid() {
		return g.ExecutionMode
	}
	if g.RequireApproval {
		return ExecutionAsk
	}
	return ExecutionPolicy
}

func (g *Grant) Has(c Capability) bool {
	for _, x := range g.Capabilities {
		if x == c {
			return true
		}
	}
	return false
}

// Rule is a temporary allow created by "放行 30 分钟" on an approval. It
// matches the exact command (Pattern is an anchored RE2 regexp; empty for an
// interact request) of one agent in one session until it expires.
type Rule struct {
	ID        string `json:"id"`
	Order     int    `json:"order"`
	Enabled   bool   `json:"enabled"`
	Agent     string `json:"agent,omitempty"`
	SessionID string `json:"session_id,omitempty"`
	// GrantID binds the approval to the grant that submitted the op; empty
	// only for rules created before it was recorded.
	GrantID string `json:"grant_id,omitempty"`
	Kind    OpKind `json:"kind,omitempty"`
	// Cwd is the directory the approved exec op was judged in ("" = unknown).
	// An exec approval only applies to the same command judged in the same
	// directory, because relative paths name different files elsewhere.
	Cwd       string     `json:"cwd,omitempty"`
	Pattern   string     `json:"pattern,omitempty"`
	Action    Action     `json:"action"`
	Reason    string     `json:"reason"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	Source    string     `json:"source"` // always "approval"
	CreatedAt time.Time  `json:"created_at"`
}

// CommandPolicy is the global command-review configuration: a shell-policy
// rule file (empty = the built-in default) and the simple settings, which set
// the effect of each category, i.e. of the rule file's action of that name.
type CommandPolicy struct {
	RuleFile   string            `json:"rule_file,omitempty"`
	Categories map[string]Action `json:"categories,omitempty"`
	UpdatedAt  *time.Time        `json:"updated_at,omitempty"`
}

// ConnectionPolicy is the part of the command policy each connection sets
// for itself. Ad-hoc local sessions share the one stored as AdhocPolicyID.
type ConnectionPolicy struct {
	ConnectionID string `json:"connection_id"`
	// WritableDirs (the whitelist): reads, writes and deletes inside are
	// auto-allowed, except sensitive files, sudo, remote/container commands
	// and deletes with dynamic arguments. Absolute or ~/ paths.
	WritableDirs []string `json:"writable_dirs"`
	// SensitivePaths are added to shell-policy's built-in sensitive paths:
	// path prefixes or globs such as ~/.aws/ or *.key.
	SensitivePaths []string `json:"sensitive_paths"`
	// StartDir is the first directory the last shell of this connection
	// reported; it backs the "起始目录可写" template.
	StartDir string `json:"start_dir,omitempty"`
	// Home is the HOME that shell reported (for ~ in tests and templates).
	Home string `json:"home,omitempty"`
	// CommandPolicy, when set, is this connection's own rule file and simple
	// settings, used instead of the global command policy (it starts as a
	// copy of the global one). nil = the connection follows the global policy.
	CommandPolicy *CommandPolicy `json:"command_policy,omitempty"`
	UpdatedAt     *time.Time     `json:"updated_at,omitempty"`
}

// AdhocPolicyID keys the ConnectionPolicy of local sessions started without
// a saved connection.
const AdhocPolicyID = "adhoc"

type Settings struct {
	DefaultInteractAction Action `json:"default_interact_action"` // interact requests (exec ops are decided by the command policy)
	MaxInteractiveSeconds int    `json:"max_interactive_seconds"`
	AuditRetentionDays    int    `json:"audit_retention_days"`
	OutputBufferBytes     int    `json:"output_buffer_bytes"` // bounded live scrollback, independent of persistent recordings
	OpOutputMaxBytes      int    `json:"op_output_max_bytes"` // per-op capture cap
}

func DefaultSettings() Settings {
	return Settings{
		DefaultInteractAction: ActionAsk,
		MaxInteractiveSeconds: 3600,
		AuditRetentionDays:    90,
		OutputBufferBytes:     1 << 20,
		OpOutputMaxBytes:      256 << 10,
	}
}

type AuditEvent struct {
	ID        int64          `json:"id"`
	TS        time.Time      `json:"ts"`
	Type      string         `json:"type"`
	SessionID string         `json:"session_id,omitempty"`
	Agent     string         `json:"agent,omitempty"` // "human" or "<grant_id>/<agent_name>"
	OpID      string         `json:"op_id,omitempty"`
	Detail    map[string]any `json:"detail,omitempty"`
}
