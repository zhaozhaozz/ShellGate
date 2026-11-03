package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/self/shellgate/internal/model"
	"github.com/self/shellgate/internal/secret"
	"github.com/self/shellgate/internal/session"
	"github.com/self/shellgate/internal/store"
	"github.com/self/shellgate/internal/term"
)

// Challenge is something only the human can answer during an SSH connect.
type Challenge struct {
	AttemptID   string        `json:"attempt_id"`
	Type        string        `json:"type"` // hostkey | prompt
	Host        string        `json:"host,omitempty"`
	KeyType     string        `json:"key_type,omitempty"`
	Fingerprint string        `json:"fingerprint,omitempty"`
	Changed     bool          `json:"changed,omitempty"`
	Instruction string        `json:"instruction,omitempty"`
	Prompts     []term.Prompt `json:"prompts,omitempty"`
}

// ConnectResult is the response of every step of the connect flow.
type ConnectResult struct {
	Session   *model.Session `json:"session,omitempty"`
	Challenge *Challenge     `json:"challenge,omitempty"`
	Pending   bool           `json:"pending,omitempty"` // still working; call again
	AttemptID string         `json:"attempt_id,omitempty"`
}

// Answer is what the UI sends back for a challenge.
type Answer struct {
	AcceptHostKey bool     `json:"accept_hostkey"`
	Answers       []string `json:"answers"`
	Cancel        bool     `json:"cancel"`
}

type attemptEvent struct {
	challenge *Challenge
	session   *model.Session
	err       error
}

// attempt is one in-flight SSH connection. The dial runs in a goroutine and
// hands decisions to the UI through channels; it implements term.Interactor.
type attempt struct {
	id      string
	ctx     context.Context
	cancel  context.CancelFunc
	events  chan attemptEvent
	answers chan Answer
	started time.Time

	logMu    sync.Mutex
	lines    []string
	done     bool
	finalErr string
}

// logf appends a timestamped line to the attempt's verbose log.
func (a *attempt) logf(format string, args ...any) {
	a.logMu.Lock()
	a.lines = append(a.lines, fmt.Sprintf("[+%.2fs] ", time.Since(a.started).Seconds())+fmt.Sprintf(format, args...))
	a.logMu.Unlock()
}

// AttemptLog is the verbose connect log of one attempt.
type AttemptLog struct {
	Lines []string `json:"lines"`
	Next  int      `json:"next"`
	Done  bool     `json:"done"`
	Error string   `json:"error,omitempty"`
}

// AttemptLogSince returns log lines after index `after`.
func (s *Service) AttemptLogSince(id string, after int) (AttemptLog, error) {
	s.mu.RLock()
	a := s.attempts[id]
	s.mu.RUnlock()
	if a == nil {
		return AttemptLog{}, errf(404, "not_found", "连接尝试不存在或已过期")
	}
	a.logMu.Lock()
	defer a.logMu.Unlock()
	if after < 0 || after > len(a.lines) {
		after = len(a.lines)
	}
	return AttemptLog{Lines: append([]string{}, a.lines[after:]...), Next: len(a.lines), Done: a.done, Error: a.finalErr}, nil
}

func (a *attempt) ConfirmHostKey(ctx context.Context, host, keyType, fp string, changed bool) (bool, error) {
	a.logf("请求用户确认主机密钥 %s（%s）", host, keyType)
	a.events <- attemptEvent{challenge: &Challenge{AttemptID: a.id, Type: "hostkey", Host: host, KeyType: keyType, Fingerprint: fp, Changed: changed}}
	select {
	case ans := <-a.answers:
		if ans.Cancel {
			return false, errors.New("cancelled by user")
		}
		return ans.AcceptHostKey, nil
	case <-ctx.Done():
		return false, ctx.Err()
	}
}

func (a *attempt) Prompt(ctx context.Context, instruction string, prompts []term.Prompt) ([]string, error) {
	a.logf("请求用户输入 %d 项（%s）", len(prompts), strings.TrimSpace(strings.SplitN(instruction, "\n", 2)[0]))
	a.events <- attemptEvent{challenge: &Challenge{AttemptID: a.id, Type: "prompt", Instruction: instruction, Prompts: prompts}}
	select {
	case ans := <-a.answers:
		if ans.Cancel {
			return nil, errors.New("cancelled by user")
		}
		if len(ans.Answers) != len(prompts) {
			return nil, fmt.Errorf("expected %d answers, got %d", len(prompts), len(ans.Answers))
		}
		return ans.Answers, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// ---- connections (saved configs) ----

type ConnectionInput struct {
	Name            string             `json:"name"`
	Kind            model.SessionKind  `json:"kind"`
	Local           *model.LocalConfig `json:"local,omitempty"`
	SSH             *model.SSHConfig   `json:"ssh,omitempty"`
	Credential      *model.Credential  `json:"credential,omitempty"`
	SaveCredential  bool               `json:"save_credential"`
	ClearCredential bool               `json:"clear_credential"`
}

func (in *ConnectionInput) validate() error {
	if strings.TrimSpace(in.Name) == "" {
		return errf(400, "invalid", "name is required")
	}
	switch in.Kind {
	case model.KindLocal:
		if in.Local == nil {
			in.Local = &model.LocalConfig{}
		}
	case model.KindSSH:
		if in.SSH == nil || in.SSH.Host == "" || in.SSH.User == "" {
			return errf(400, "invalid", "ssh host and user are required")
		}
		if in.SSH.Port == 0 {
			in.SSH.Port = 22
		}
		if in.SSH.AuthMethod == "" {
			in.SSH.AuthMethod = "password"
		}
		if f := strings.TrimSpace(in.SSH.IdentityFile); strings.HasPrefix(f, "~/") {
			if home, err := os.UserHomeDir(); err == nil {
				in.SSH.IdentityFile = filepath.Join(home, f[2:])
			}
		}
		in.SSH.KeyID = strings.TrimSpace(in.SSH.KeyID)
		in.SSH.ProxyID = strings.TrimSpace(in.SSH.ProxyID)
		in.SSH.ProxyJump = strings.TrimSpace(in.SSH.ProxyJump)
		var jumps []string
		for _, j := range in.SSH.JumpIDs {
			if j = strings.TrimSpace(j); j != "" {
				jumps = append(jumps, j)
			}
		}
		in.SSH.JumpIDs = jumps
		in.SSH.ProxyFromConfig = false // only the ssh_config sync sets it
	default:
		return errf(400, "invalid", "kind must be local or ssh")
	}
	return nil
}

func (s *Service) ListConnections() ([]model.Connection, error) { return s.store.ListConnections() }

func (s *Service) GetConnection(id string) (model.Connection, error) {
	c, err := s.store.GetConnection(id)
	if errors.Is(err, store.ErrNotFound) {
		return c, ErrNotFound
	}
	return c, err
}

// checkKeyRef verifies that a referenced managed key exists.
func (s *Service) checkKeyRef(in ConnectionInput) error {
	if in.SSH == nil {
		return nil
	}
	if err := s.checkProxyRef(in.SSH.ProxyID); err != nil {
		return err
	}
	if in.SSH.KeyID == "" {
		return nil
	}
	if _, err := s.store.GetKey(in.SSH.KeyID); err != nil {
		return errf(400, "invalid", "密钥 %s 不存在", in.SSH.KeyID)
	}
	return nil
}

func (s *Service) CreateConnection(in ConnectionInput) (model.Connection, error) {
	if err := in.validate(); err != nil {
		return model.Connection{}, err
	}
	if err := s.checkKeyRef(in); err != nil {
		return model.Connection{}, err
	}
	if err := s.checkJumps("", in.SSH); err != nil {
		return model.Connection{}, err
	}
	now := time.Now()
	c := model.Connection{ID: secret.RandomID("con_"), Name: in.Name, Kind: in.Kind, Local: in.Local, SSH: in.SSH, CreatedAt: now, UpdatedAt: now}
	var cred []byte
	if in.SaveCredential && in.Credential != nil {
		b, err := s.sealCredential(*in.Credential)
		if err != nil {
			return c, err
		}
		cred = b
	}
	if err := s.store.PutConnection(c, cred); err != nil {
		return c, err
	}
	s.Audit(model.AuditEvent{Type: "connection.create", Agent: "human", Detail: map[string]any{"id": c.ID, "name": c.Name, "kind": c.Kind, "saved_credential": cred != nil, "proxy_id": proxyOf(c)}})
	s.publish(Event{Kind: "connection", ID: c.ID})
	return s.GetConnection(c.ID)
}

func (s *Service) UpdateConnection(id string, in ConnectionInput) (model.Connection, error) {
	c, err := s.GetConnection(id)
	if err != nil {
		return c, err
	}
	if err := in.validate(); err != nil {
		return c, err
	}
	if err := s.checkKeyRef(in); err != nil {
		return c, err
	}
	if err := s.checkJumps(id, in.SSH); err != nil {
		return c, err
	}
	if c.SSH != nil && c.SSH.Alias != "" {
		// Synced from ssh_config: the target is owned by the config file;
		// only the saved credential and the managed key choice can change.
		if in.Kind != model.KindSSH {
			return c, errf(409, "invalid", "该连接由 ssh_config 自动同步，只能修改凭据")
		}
		if in.SSH != nil {
			c.SSH.KeyID = in.SSH.KeyID
			// A proxy from the file's ProxyCommand stays; otherwise the proxy
			// choice is ShellGate's own setting and can be changed.
			if !c.SSH.ProxyFromConfig {
				c.SSH.ProxyID = in.SSH.ProxyID
			}
			// Likewise jumps: chosen here unless the file sets ProxyJump.
			if c.SSH.ProxyJump == "" {
				c.SSH.JumpIDs = in.SSH.JumpIDs
			}
		}
	} else {
		c.Name, c.Kind, c.Local, c.SSH = in.Name, in.Kind, in.Local, in.SSH
	}
	var cred []byte // nil = keep
	if in.ClearCredential {
		cred = []byte{}
	} else if in.SaveCredential && in.Credential != nil {
		b, err := s.sealCredential(*in.Credential)
		if err != nil {
			return c, err
		}
		cred = b
	}
	if err := s.store.PutConnection(c, cred); err != nil {
		return c, err
	}
	s.Audit(model.AuditEvent{Type: "connection.update", Agent: "human", Detail: map[string]any{"id": c.ID, "name": c.Name, "proxy_id": proxyOf(c)}})
	s.publish(Event{Kind: "connection", ID: c.ID})
	return s.GetConnection(c.ID)
}

// DuplicateConnection creates a new connection from the caller's edited copy
// of an existing one. The source's sealed credential can be carried over
// server-side (it never reaches the browser); the ssh_config alias and the
// accepted host key are not copied, so the copy is an ordinary editable
// connection even when the source is synced.
func (s *Service) DuplicateConnection(srcID string, in ConnectionInput, copyCredential bool) (model.Connection, error) {
	src, err := s.GetConnection(srcID)
	if err != nil {
		return src, err
	}
	if err := in.validate(); err != nil {
		return model.Connection{}, err
	}
	if err := s.checkKeyRef(in); err != nil {
		return model.Connection{}, err
	}
	if err := s.checkJumps("", in.SSH); err != nil {
		return model.Connection{}, err
	}
	if in.SSH != nil {
		in.SSH.Alias = ""
		in.SSH.HostKey = ""
	}
	now := time.Now()
	c := model.Connection{ID: secret.RandomID("con_"), Name: in.Name, Kind: in.Kind, Local: in.Local, SSH: in.SSH, CreatedAt: now, UpdatedAt: now}
	var cred []byte
	if in.SaveCredential && in.Credential != nil {
		cred, err = s.sealCredential(*in.Credential)
		if err != nil {
			return c, err
		}
	}
	if cred == nil && copyCredential && src.HasCredential {
		cred, err = s.store.GetCredential(src.ID)
		if err != nil {
			return c, err
		}
	}
	if err := s.store.PutConnection(c, cred); err != nil {
		return c, err
	}
	s.Audit(model.AuditEvent{Type: "connection.copy", Agent: "human", Detail: map[string]any{"id": c.ID, "name": c.Name, "source": src.ID, "copied_credential": cred != nil && !(in.SaveCredential && in.Credential != nil)}})
	s.publish(Event{Kind: "connection", ID: c.ID})
	return s.GetConnection(c.ID)
}

func (s *Service) DeleteConnection(id string) error {
	c, err := s.GetConnection(id)
	if err != nil {
		return err
	}
	if c.SSH != nil && c.SSH.Alias != "" {
		return errf(409, "invalid", "该连接由 ssh_config 自动同步；请在 ssh_config 中删除 Host %q", c.SSH.Alias)
	}
	if users, err := s.jumpUsers(id); err != nil {
		return err
	} else if len(users) > 0 {
		return errf(409, "in_use", "连接「%s」是 %s 的跳板，请先修改这些连接", c.Name, strings.Join(users, "、"))
	}
	if err := s.store.DeleteConnection(id); err != nil {
		return err
	}
	s.Audit(model.AuditEvent{Type: "connection.delete", Agent: "human", Detail: map[string]any{"id": id}})
	s.publish(Event{Kind: "connection", ID: id})
	return nil
}

// proxyOf is the connection's proxy choice for audit records.
func proxyOf(c model.Connection) string {
	if c.SSH == nil {
		return ""
	}
	return c.SSH.ProxyID
}

func (s *Service) sealCredential(c model.Credential) ([]byte, error) {
	if c.Password == "" && c.PrivateKey == "" {
		return nil, nil
	}
	b, _ := json.Marshal(c)
	return s.box.Seal(b)
}

func (s *Service) loadCredential(id string) (model.Credential, error) {
	var c model.Credential
	b, err := s.store.GetCredential(id)
	if err != nil || len(b) == 0 {
		return c, nil
	}
	plain, err := s.box.Unseal(b)
	if err != nil {
		return c, fmt.Errorf("decrypt credential: %w", err)
	}
	err = json.Unmarshal(plain, &c)
	return c, err
}

// ---- opening sessions ----

type OpenInput struct {
	Name       string             `json:"name"`
	Kind       model.SessionKind  `json:"kind"`
	Local      *model.LocalConfig `json:"local,omitempty"`
	Credential *model.Credential  `json:"credential,omitempty"`
	Cols       int                `json:"cols"`
	Rows       int                `json:"rows"`
}

// localUser is the OS account the service (and therefore local shells) runs as.
func localUser() string {
	if u, err := user.Current(); err == nil && u.Username != "" {
		return u.Username
	}
	return os.Getenv("USER")
}

func (s *Service) newSession(id, name, connID, connName string, kind model.SessionKind, cols, rows int, local *model.LocalConfig, shellUser string) *session.Session {
	sess := s.makeSession(model.Session{ID: id, Name: name, ConnectionID: connID, ShellUser: shellUser, Kind: kind, Cols: cols, Rows: rows}, connName, local, nil)
	s.mu.Lock()
	s.sessions[id] = sess
	s.mu.Unlock()
	return sess
}

func (s *Service) makeSession(v model.Session, connName string, local *model.LocalConfig, restored *model.Session) *session.Session {
	st := s.policy.Settings()
	return session.New(session.Params{
		ID: v.ID, Name: v.Name, ConnectionID: v.ConnectionID, ConnectionName: connName, ShellUser: v.ShellUser, Kind: v.Kind, Cols: v.Cols, Rows: v.Rows, Local: local,
		Limits: session.Limits{RingBytes: st.OutputBufferBytes, OpOutputBytes: st.OpOutputMaxBytes},
		Record: func(kind, source string, data []byte) error {
			return s.store.AppendTerminal(v.ID, kind, source, data)
		},
		Sink: sink{s: s, local: local}, ActiveGrants: s.activeGrantCount, Restored: restored,
	})
}

// persistSession waits for the ordered writer before returning a durable
// session or grant to the caller, without blocking from a session callback.
func (s *Service) persistSession(sess *session.Session) error {
	v, local := sess.View(), sess.LocalConfig()
	done := make(chan error, 1)
	s.work <- func() { done <- s.store.PutSession(v, local) }
	return <-done
}

// OpenLocal starts an ad-hoc local shell session.
func (s *Service) OpenLocal(in OpenInput) (model.Session, error) {
	if in.Local == nil {
		in.Local = &model.LocalConfig{}
	}
	name := in.Name
	if name == "" {
		name = "local-" + time.Now().Format("0102-1504")
	}
	b, err := term.StartLocal(term.LocalOptions{Shell: in.Local.Shell, Dir: in.Local.Dir, Env: in.Local.Env, Cols: in.Cols, Rows: in.Rows})
	if err != nil {
		return model.Session{}, errf(400, "invalid", "start shell: %v", err)
	}
	sess := s.newSession(secret.RandomID("ses_"), name, "", "", model.KindLocal, in.Cols, in.Rows, in.Local, localUser())
	sess.Attach(b)
	if err := s.persistSession(sess); err != nil {
		sess.Terminate()
		return model.Session{}, err
	}
	s.Audit(model.AuditEvent{Type: "session.create", SessionID: sess.ID(), Agent: "human", Detail: map[string]any{"kind": "local", "shell": in.Local.Shell}})
	return sess.View(), nil
}

// OpenFromConnection starts a session from a saved connection. SSH connects
// run as an attempt so host-key and MFA prompts can be relayed to the UI.
func (s *Service) OpenFromConnection(connID string, in OpenInput) (ConnectResult, error) {
	c, err := s.GetConnection(connID)
	if err != nil {
		return ConnectResult{}, err
	}
	name := in.Name
	if name == "" {
		name = c.Name
	}
	if c.Kind == model.KindLocal {
		in.Kind = model.KindLocal
		in.Local = c.Local
		b, err := term.StartLocal(term.LocalOptions{Shell: c.Local.Shell, Dir: c.Local.Dir, Env: c.Local.Env, Cols: in.Cols, Rows: in.Rows})
		if err != nil {
			return ConnectResult{}, errf(400, "invalid", "start shell: %v", err)
		}
		sess := s.newSession(secret.RandomID("ses_"), name, c.ID, c.Name, model.KindLocal, in.Cols, in.Rows, c.Local, localUser())
		sess.Attach(b)
		if err := s.persistSession(sess); err != nil {
			sess.Terminate()
			return ConnectResult{}, err
		}
		v := sess.View()
		s.Audit(model.AuditEvent{Type: "session.create", SessionID: v.ID, Agent: "human", Detail: map[string]any{"kind": "local", "connection": c.ID}})
		return ConnectResult{Session: &v}, nil
	}
	sess := s.newSession(secret.RandomID("ses_"), name, c.ID, c.Name, model.KindSSH, in.Cols, in.Rows, nil, c.SSH.User)
	if err := s.persistSession(sess); err != nil {
		return ConnectResult{}, err
	}
	s.Audit(model.AuditEvent{Type: "session.create", SessionID: sess.ID(), Agent: "human", Detail: map[string]any{"kind": "ssh", "connection": c.ID, "target": fmt.Sprintf("%s@%s:%d", c.SSH.User, c.SSH.Host, c.SSH.Port)}})
	return s.startSSHAttempt(sess, c, in.Credential)
}

// Reconnect re-establishes a disconnected session under the same id.
func (s *Service) Reconnect(sessionID string, cred *model.Credential) (ConnectResult, error) {
	lock := s.connectLock(sessionID)
	lock.Lock()
	defer lock.Unlock()
	sess, err := s.Session(sessionID)
	if err != nil {
		return ConnectResult{}, err
	}
	v := sess.View()
	if err := sess.BeginReconnect(true); err != nil {
		return ConnectResult{}, errf(409, "invalid", "只有断开或终止的会话可以重新连接")
	}
	if v.Kind == model.KindLocal {
		var lc model.LocalConfig
		if l := sess.LocalConfig(); l != nil {
			lc = *l
		}
		if v.ConnectionID != "" {
			if c, err := s.GetConnection(v.ConnectionID); err == nil && c.Local != nil {
				lc = *c.Local
			}
		}
		b, err := term.StartLocal(term.LocalOptions{Shell: lc.Shell, Dir: lc.Dir, Env: lc.Env, Cols: v.Cols, Rows: v.Rows})
		if err != nil {
			sess.Fail(err.Error())
			return ConnectResult{}, errf(400, "invalid", "start shell: %v", err)
		}
		if !sess.Attach(b) {
			return ConnectResult{}, errf(409, "session_not_running", "会话已被用户终止")
		}
		if err := s.persistSession(sess); err != nil {
			return ConnectResult{}, err
		}
		nv := sess.View()
		return ConnectResult{Session: &nv}, nil
	}
	c, err := s.GetConnection(v.ConnectionID)
	if err != nil {
		sess.Fail("原连接配置已删除，无法重连")
		return ConnectResult{}, errf(409, "invalid", "原连接配置已删除，无法重连")
	}
	if c.Kind != v.Kind || c.SSH == nil {
		sess.Fail("原连接类型已更改，无法重连")
		return ConnectResult{}, errf(409, "invalid", "原连接类型已更改，无法重连")
	}
	return s.startSSHAttempt(sess, c, cred)
}

// dialSessionSSH shares credential, jump-host and proxy resolution between
// human connects and non-interactive reconnects. A nil interactor never
// accepts a new host key or answers a secret challenge.
func (s *Service) dialSessionSSH(ctx context.Context, sess *session.Session, c model.Connection, provided *model.Credential, interactor term.Interactor, logf func(string, ...any)) (term.Backend, error) {
	if c.Kind != model.KindSSH || c.SSH == nil {
		return nil, errors.New("原连接类型已更改，无法重连")
	}
	cred, err := s.loadCredential(c.ID)
	if err != nil {
		return nil, err
	}
	if provided != nil {
		if provided.Password != "" {
			cred.Password = provided.Password
		}
		if provided.PrivateKey != "" {
			cred.PrivateKey = provided.PrivateKey
		}
		if provided.Passphrase != "" {
			cred.Passphrase = provided.Passphrase
		}
	}
	v := sess.View()
	opts := term.SSHOptions{
		Host: c.SSH.Host, Port: c.SSH.Port, User: c.SSH.User,
		Password: cred.Password, PrivateKey: cred.PrivateKey, Passphrase: cred.Passphrase,
		Cols: v.Cols, Rows: v.Rows, KnownHosts: filepath.Join(s.cfg.DataDir, "known_hosts"), Interactor: interactor,
		Log: func(line string) { logf("%s", line) },
	}
	// Key precedence: provided/saved credential > managed key pair > a
	// key file on the ShellGate host (ssh_config IdentityFile).
	var fallbackKey model.KeyMaterial
	if opts.PrivateKey == "" && c.SSH.KeyID != "" {
		if km, kerr := s.keyMaterial(c.SSH.KeyID); kerr == nil {
			opts.PrivateKey, fallbackKey = km.PrivateKey, km
			if opts.Passphrase == "" {
				opts.Passphrase = km.Passphrase
			}
		} else {
			s.logger.Warn("managed key unavailable", "key", c.SSH.KeyID, "err", kerr)
		}
	}
	if opts.PrivateKey == "" && c.SSH.IdentityFile != "" {
		opts.IdentityFile = c.SSH.IdentityFile
	}
	var jumps []term.JumpHost
	err = nil
	if len(c.SSH.JumpIDs) > 0 {
		var names []string
		if jumps, names, err = s.jumpsFromConnections(c.SSH.JumpIDs); err == nil {
			logf("跳板：%s", strings.Join(names, " → "))
		} else {
			logf("跳板不可用：%v", err)
		}
	} else if jumps, err = s.resolveJumps(c.SSH.ProxyJump, *c.SSH, fallbackKey); err == nil {
		if len(jumps) > 0 {
			logf("ProxyJump %q 解析为 %d 跳", c.SSH.ProxyJump, len(jumps))
		}
	} else {
		logf("ProxyJump 解析失败：%v", err)
	}
	opts.Jumps = jumps
	if err == nil {
		var via string
		if opts.Proxy, via, err = s.proxyFor(c); err != nil {
			logf("代理不可用：%v", err)
		} else if opts.Proxy != nil {
			first := "目标"
			if len(jumps) > 0 {
				first = "第一个跳板"
			}
			logf("经%s连接%s", via, first)
		} else if c.SSH.ProxyID == model.ProxyDirect {
			logf("该连接设置为不使用代理")
		}
	}
	var b term.Backend
	var fp string
	if err == nil {
		b, fp, err = term.DialSSH(ctx, opts)
	}
	if err != nil {
		return nil, err
	}

	if fp != "" && c.SSH.HostKey != fp {
		c.SSH.HostKey = fp
		_ = s.store.PutConnection(c, nil)
	}
	return b, nil
}

func (s *Service) startSSHAttempt(sess *session.Session, c model.Connection, provided *model.Credential) (ConnectResult, error) {
	cred, err := s.loadCredential(c.ID)
	if err != nil {
		sess.Fail(err.Error())
		return ConnectResult{}, err
	}
	if provided != nil {
		if provided.Password != "" {
			cred.Password = provided.Password
		}
		if provided.PrivateKey != "" {
			cred.PrivateKey = provided.PrivateKey
		}
		if provided.Passphrase != "" {
			cred.Passphrase = provided.Passphrase
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	a := &attempt{id: secret.RandomID("att_"), ctx: ctx, cancel: cancel, events: make(chan attemptEvent, 1), answers: make(chan Answer), started: time.Now()}
	s.mu.Lock()
	s.attempts[a.id] = a
	s.mu.Unlock()
	a.logf("连接「%s」：%s@%s:%d", c.Name, c.SSH.User, c.SSH.Host, c.SSH.Port)
	switch {
	case provided != nil && (provided.Password != "" || provided.PrivateKey != ""):
		a.logf("使用本次输入的凭据")
	case cred.Password != "" || cred.PrivateKey != "":
		a.logf("使用已保存的凭据")
	case c.SSH.KeyID != "":
		a.logf("使用托管密钥对 %s", c.SSH.KeyID)
	case c.SSH.IdentityFile != "":
		a.logf("使用私钥文件 %s", c.SSH.IdentityFile)
	default:
		a.logf("没有可用凭据，将依赖服务器的交互式认证")
	}
	go func() {
		defer cancel()
		b, err := s.dialSessionSSH(ctx, sess, c, provided, a, a.logf)
		if err != nil {
			a.logf("连接失败：%v", err)
			sess.Fail(err.Error())
			s.Audit(model.AuditEvent{Type: "session.connect_fail", SessionID: sess.ID(), Agent: "human", Detail: map[string]any{"error": err.Error()}})
			a.events <- attemptEvent{err: err}
			return
		}
		if !sess.Attach(b) {
			a.events <- attemptEvent{err: errors.New("会话已被用户终止")}
			return
		}
		if err := s.persistSession(sess); err != nil {
			a.events <- attemptEvent{err: err}
			return
		}
		a.logf("会话 %s 已就绪", sess.ID())
		nv := sess.View()
		a.events <- attemptEvent{session: &nv}
	}()
	// Return quickly so the UI can show the attempt id and start streaming
	// the log; the client keeps waiting through AnswerAttempt.
	return s.awaitAttempt(a, 1500*time.Millisecond)
}

// awaitAttempt waits up to `wait` for the next challenge or the final result.
func (s *Service) awaitAttempt(a *attempt, wait time.Duration) (ConnectResult, error) {
	select {
	case ev := <-a.events:
		if ev.err != nil {
			s.finishAttempt(a, ev.err)
			// A failed first connect leaves the session disconnected so the
			// user can retry with other credentials. The attempt id lets the
			// client fetch the connect log even when the failure was immediate.
			return ConnectResult{}, &Error{Code: "connect_failed", Status: 400, Message: ev.err.Error(), Fields: map[string]any{"attempt_id": a.id}}
		}
		if ev.challenge != nil {
			return ConnectResult{Challenge: ev.challenge, AttemptID: a.id}, nil
		}
		s.finishAttempt(a, nil)
		return ConnectResult{Session: ev.session}, nil
	case <-time.After(wait):
		return ConnectResult{Pending: true, AttemptID: a.id}, nil
	case <-a.ctx.Done():
		s.finishAttempt(a, errors.New("连接超时"))
		return ConnectResult{}, &Error{Code: "connect_failed", Status: 408, Message: "连接超时", Fields: map[string]any{"attempt_id": a.id}}
	}
}

// finishAttempt marks the attempt done, keeps its log readable for a few
// minutes, then forgets it.
func (s *Service) finishAttempt(a *attempt, err error) {
	a.logMu.Lock()
	a.done = true
	if err != nil {
		a.finalErr = err.Error()
	}
	a.logMu.Unlock()
	a.cancel()
	time.AfterFunc(5*time.Minute, func() {
		s.mu.Lock()
		delete(s.attempts, a.id)
		s.mu.Unlock()
	})
}

func (s *Service) dropAttempt(a *attempt) { s.finishAttempt(a, errors.New("已取消")) }

// AnswerAttempt feeds the user's answer to a challenge (or just keeps waiting).
func (s *Service) AnswerAttempt(id string, ans Answer, hasAnswer bool) (ConnectResult, error) {
	s.mu.RLock()
	a := s.attempts[id]
	s.mu.RUnlock()
	if a == nil {
		return ConnectResult{}, errf(404, "not_found", "连接尝试不存在或已结束")
	}
	a.logMu.Lock()
	done, ferr := a.done, a.finalErr
	a.logMu.Unlock()
	if done {
		if ferr != "" {
			return ConnectResult{}, &Error{Code: "connect_failed", Status: 400, Message: ferr, Fields: map[string]any{"attempt_id": a.id}}
		}
		return ConnectResult{}, errf(409, "invalid", "该连接尝试已结束")
	}
	if ans.Cancel {
		a.logf("用户取消")
		s.dropAttempt(a)
		return ConnectResult{}, errf(400, "connect_failed", "已取消")
	}
	if hasAnswer {
		select {
		case a.answers <- ans:
		case <-time.After(5 * time.Second):
			return ConnectResult{}, errf(409, "invalid", "当前没有待回答的问题")
		}
	}
	return s.awaitAttempt(a, 60*time.Second)
}

// ---- session control (human) ----

func (s *Service) RenameSession(id, name string) (model.Session, error) {
	sess, err := s.Session(id)
	if err != nil {
		return model.Session{}, err
	}
	if strings.TrimSpace(name) == "" {
		return model.Session{}, errf(400, "invalid", "name is required")
	}
	sess.Rename(name)
	return sess.View(), nil
}

func (s *Service) TerminateSession(id string) (model.Session, error) {
	sess, err := s.Session(id)
	if err != nil {
		return model.Session{}, err
	}
	sess.Terminate()
	if err := s.persistSession(sess); err != nil {
		return model.Session{}, err
	}
	s.publish(Event{Kind: "grant", SessionID: id})
	return sess.View(), nil
}

func (s *Service) SetController(id string, c model.Controller) (model.Session, error) {
	sess, err := s.Session(id)
	if err != nil {
		return model.Session{}, err
	}
	if c != model.ControlHuman && c != model.ControlAgent {
		return model.Session{}, errf(400, "invalid", "action must be take or release")
	}
	if err := sess.SetController(c); err != nil {
		return sess.View(), mapSessionErr(err)
	}
	if err := s.persistSession(sess); err != nil {
		return model.Session{}, err
	}
	return sess.View(), nil
}

func (s *Service) SetSensitive(id string, on bool) (model.Session, error) {
	sess, err := s.Session(id)
	if err != nil {
		return model.Session{}, err
	}
	sess.SetSensitive(on)
	if err := s.persistSession(sess); err != nil {
		return model.Session{}, err
	}
	return sess.View(), nil
}

func (s *Service) SetMode(id string, m model.Mode, seconds int) (model.Session, error) {
	sess, err := s.Session(id)
	if err != nil {
		return model.Session{}, err
	}
	if m != model.ModeCommand && m != model.ModeInteractive {
		return model.Session{}, errf(400, "invalid", "mode must be command or interactive")
	}
	max := s.policy.Settings().MaxInteractiveSeconds
	if seconds <= 0 || (max > 0 && seconds > max) {
		seconds = max
		if seconds <= 0 {
			seconds = 600
		}
	}
	sess.SetMode(m, time.Duration(seconds)*time.Second, "human")
	return sess.View(), nil
}

func (s *Service) HumanInterrupt(id string) error {
	sess, err := s.Session(id)
	if err != nil {
		return err
	}
	return mapSessionErr(sess.Interrupt("human"))
}

func (s *Service) HumanInput(id string, data []byte) error {
	sess, err := s.Session(id)
	if err != nil {
		return err
	}
	if err := sess.HumanInput(data); err != nil {
		if errors.Is(err, session.ErrHumanInControl) {
			return &Error{Code: "agent_in_control", Status: 409, Message: "Agent 控制中，请先接管"}
		}
		return mapSessionErr(err)
	}
	return nil
}
