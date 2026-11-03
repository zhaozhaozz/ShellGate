// Package service is the application layer every adapter goes through: the
// Web UI, the agent REST API, the SSH ingress and MCP all call the same
// methods, so authorization, policy and audit cannot be bypassed by picking a
// different interface.
package service

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/self/shellgate/internal/config"
	"github.com/self/shellgate/internal/model"
	"github.com/self/shellgate/internal/policy"
	"github.com/self/shellgate/internal/secret"
	"github.com/self/shellgate/internal/session"
	"github.com/self/shellgate/internal/store"
	"github.com/self/shellgate/internal/term"
)

// Error carries a machine code for the HTTP layer. Fields are merged into
// the JSON error body (e.g. the attempt id of a failed connect).
type Error struct {
	Code    string
	Status  int
	Message string
	Fields  map[string]any
}

func (e *Error) Error() string { return e.Message }

func errf(status int, code, format string, a ...any) error {
	return &Error{Code: code, Status: status, Message: fmt.Sprintf(format, a...)}
}

var ErrNotFound = &Error{Code: "not_found", Status: 404, Message: "not found"}

// mapSessionErr converts session package errors into coded errors.
func mapSessionErr(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, session.ErrNotRunning):
		return &Error{Code: "session_not_running", Status: 409, Message: "会话未在运行"}
	case errors.Is(err, session.ErrHumanInControl):
		return &Error{Code: "human_in_control", Status: 409, Message: "当前由人类控制输入，Agent 操作已暂停"}
	case errors.Is(err, session.ErrSensitive):
		return &Error{Code: "sensitive_mode", Status: 409, Message: "会话处于敏感输入模式，Agent 操作已暂停"}
	case errors.Is(err, session.ErrNotInteractive):
		return &Error{Code: "not_interactive", Status: 409, Message: "会话不在交互模式，请先申请交互模式或改用 exec"}
	case errors.Is(err, session.ErrOpNotFound):
		return &Error{Code: "not_found", Status: 404, Message: "操作不存在"}
	case errors.Is(err, session.ErrOpNotPending):
		return &Error{Code: "op_not_pending", Status: 409, Message: "操作不处于可处理状态"}
	case errors.Is(err, term.ErrMultiline):
		return &Error{Code: "invalid", Status: 400, Message: "命令必须是单行；多行脚本请用 bash -c '...' 或先写入文件"}
	case errors.Is(err, term.ErrControlChar):
		return &Error{Code: "invalid", Status: 400, Message: "命令里不能有控制字符（Tab、Ctrl-U、ESC 等），终端会把它们当作按键改写命令：" + err.Error()}
	case errors.Is(err, term.ErrHistoryExpansion):
		return &Error{Code: "invalid", Status: 400, Message: "命令会触发 shell 的历史展开（如 !!、!-2、!$），实际执行的会是别的命令；请把 ! 放进单引号或写成 \\!：" + err.Error()}
	case errors.Is(err, session.ErrNoGrant):
		return &Error{Code: "invalid", Status: 409, Message: "该会话没有有效授权，无法交还给 Agent"}
	}
	return err
}

// Event is broadcast to SSE subscribers.
type Event struct {
	Kind      string `json:"kind"` // session | op | grant | rule | connection
	ID        string `json:"id,omitempty"`
	SessionID string `json:"session_id,omitempty"`
}

type Principal struct {
	Human bool
	Grant *model.Grant
}

func (p Principal) Label() string {
	if p.Human {
		return "human"
	}
	if p.Grant != nil {
		return p.Grant.ID + "/" + p.Grant.AgentName
	}
	return "anonymous"
}

type Service struct {
	cfg    config.Config
	store  *store.Store
	box    *secret.Box
	policy *policy.Engine
	// policyMu serializes command-policy writes; policyErr reports a stored
	// rule file that no longer compiles (the built-in default is used).
	policyMu  sync.Mutex
	policyErr string
	// startDirs caches the start directory last stored per connection
	// policy, so session updates only write when it changes.
	startMu   sync.Mutex
	startDirs map[string]string
	logger    *slog.Logger
	version   string

	mu           sync.RWMutex
	sessions     map[string]*session.Session
	attempts     map[string]*attempt
	connectLocks sync.Map // session id -> *sync.Mutex; one dial per session

	subMu sync.Mutex
	subs  map[chan Event]struct{}

	work chan func() // serial background writer (persist ops, audit)

	authMu   sync.Mutex
	pwHash   string
	cookies  map[string]time.Time
	failures map[string][]time.Time

	syncMu   sync.Mutex
	lastSync SyncResult
}

func New(cfg config.Config, st *store.Store, box *secret.Box, version string, logger *slog.Logger) (*Service, error) {
	if logger == nil {
		logger = slog.Default()
	}
	settings, err := st.LoadSettings()
	if err != nil {
		return nil, err
	}
	// Commands are judged by shell-policy; the regexp rules of the former
	// engine are dropped, only temporary approvals stay.
	if n, err := st.DeletePolicyRules(); err != nil {
		return nil, err
	} else if n > 0 {
		logger.Info("removed regexp policy rules (replaced by shell-policy)", "rules", n)
	}
	rules, err := st.ListRules()
	if err != nil {
		return nil, err
	}
	cp, _, err := st.LoadCommandPolicy()
	if err != nil {
		return nil, err
	}
	eng, perr := policy.New(cp, rules, settings)
	if perr != nil {
		logger.Error("stored command policy is invalid; using the built-in default", "err", perr)
	}
	if err := st.MarkSessionsDisconnected(); err != nil {
		return nil, err
	}
	s := &Service{
		cfg: cfg, store: st, box: box, policy: eng, policyErr: errString(perr), logger: logger, version: version,
		sessions: map[string]*session.Session{}, attempts: map[string]*attempt{}, subs: map[chan Event]struct{}{},
		work: make(chan func(), 8192), cookies: map[string]time.Time{}, failures: map[string][]time.Time{},
		startDirs: map[string]string{},
	}
	if err := s.initPassword(); err != nil {
		return nil, err
	}
	go s.worker()
	go s.housekeeping()
	// Mirror ssh_config hosts into connections now and whenever the file changes.
	if res, err := s.SyncSSHConfig(); err != nil {
		logger.Warn("ssh_config sync failed", "path", cfg.SSHConfig, "err", err)
	} else {
		logger.Info("ssh_config synced", "path", cfg.SSHConfig, "added", len(res.Added), "updated", len(res.Updated), "removed", len(res.Removed), "skipped", len(res.Errors))
	}
	go s.watchSSHConfig(5 * time.Second)
	return s, nil
}

func (s *Service) Version() string       { return s.version }
func (s *Service) Config() config.Config { return s.cfg }

func (s *Service) worker() {
	for fn := range s.work {
		fn()
	}
}

func (s *Service) async(fn func()) {
	select {
	case s.work <- fn:
	default:
		s.logger.Warn("background queue full; dropping write")
	}
}

func (s *Service) housekeeping() {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for range t.C {
		st := s.policy.Settings()
		if st.AuditRetentionDays > 0 {
			if n, err := s.store.PurgeAudit(time.Now().AddDate(0, 0, -st.AuditRetentionDays)); err == nil && n > 0 {
				s.logger.Info("audit purged", "rows", n)
			}
		}
		s.store.PurgeExpiredRules()
		s.store.PurgeWebSessions(time.Now())
		s.reloadPolicy()
	}
}

// ---- session sink ----

type sink struct {
	s     *Service
	local *model.LocalConfig
}

func (k sink) SessionChanged(v model.Session) {
	k.s.async(func() { _ = k.s.store.PutSession(v, k.local) })
	k.s.recordStartDir(v)
	k.s.publish(Event{Kind: "session", ID: v.ID, SessionID: v.ID})
}

func (k sink) OpChanged(op model.Op) {
	k.s.async(func() { _ = k.s.store.PutOp(op) })
	k.s.publish(Event{Kind: "op", ID: op.ID, SessionID: op.SessionID})
}

func (k sink) Audit(e model.AuditEvent) { k.s.Audit(e) }

func (s *Service) Audit(e model.AuditEvent) {
	if e.TS.IsZero() {
		e.TS = time.Now()
	}
	s.async(func() {
		if err := s.store.AppendAudit(e); err != nil {
			s.logger.Error("audit write failed", "err", err)
		}
	})
}

// ---- events ----

func (s *Service) Subscribe() (chan Event, func()) {
	ch := make(chan Event, 64)
	s.subMu.Lock()
	s.subs[ch] = struct{}{}
	s.subMu.Unlock()
	return ch, func() {
		s.subMu.Lock()
		delete(s.subs, ch)
		s.subMu.Unlock()
	}
}

func (s *Service) publish(e Event) {
	s.subMu.Lock()
	defer s.subMu.Unlock()
	for ch := range s.subs {
		select {
		case ch <- e:
		default:
		}
	}
}

// ---- policy ----

// reloadPolicy rereads temporary approvals, settings and the command policy.
func (s *Service) reloadPolicy() {
	rules, err := s.store.ListRules()
	if err != nil {
		s.logger.Error("load rules", "err", err)
		return
	}
	settings, err := s.store.LoadSettings()
	if err != nil {
		s.logger.Error("load settings", "err", err)
		return
	}
	cp, _, err := s.store.LoadCommandPolicy()
	if err != nil {
		s.logger.Error("load command policy", "err", err)
		return
	}
	if err := s.policy.Reload(cp, rules, settings); err != nil {
		s.logger.Error("command policy does not compile", "err", err)
	}
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func (s *Service) Settings() model.Settings { return s.policy.Settings() }

// ---- human authentication ----

func (s *Service) initPassword() error {
	if s.cfg.Password != "" {
		s.pwHash = secret.Hash(s.cfg.Password)
		return nil
	}
	if h, ok := s.store.GetSetting("password_hash"); ok && h != "" {
		s.pwHash = h
		return nil
	}
	pw, h := secret.NewToken("")
	if err := s.store.SetSetting("password_hash", h); err != nil {
		return err
	}
	s.pwHash = h
	s.logger.Warn("generated web UI password (shown once)", "password", pw)
	fmt.Printf("\n==============================================\n ShellGate web password: %s\n (set SHELLGATE_PASSWORD or run `shellgate reset-password` to change)\n==============================================\n\n", pw)
	return nil
}

// ResetPassword generates a new password, stores its hash, invalidates every
// browser login and returns it.
func ResetPassword(st *store.Store) (string, error) {
	pw, h := secret.NewToken("")
	if err := st.SetSetting("password_hash", h); err != nil {
		return "", err
	}
	_ = st.DeleteAllWebSessions()
	return pw, nil
}

func (s *Service) Login(password, remote string) (string, error) {
	s.authMu.Lock()
	defer s.authMu.Unlock()
	now := time.Now()
	var recent []time.Time
	for _, t := range s.failures[remote] {
		if now.Sub(t) < 10*time.Minute {
			recent = append(recent, t)
		}
	}
	s.failures[remote] = recent
	if len(recent) >= 10 {
		return "", errf(429, "rate_limited", "登录失败次数过多，请稍后再试")
	}
	if !secret.Equal(s.pwHash, password) {
		s.failures[remote] = append(recent, now)
		s.Audit(model.AuditEvent{Type: "login.fail", Agent: "human", Detail: map[string]any{"remote": remote}})
		return "", errf(401, "unauthorized", "密码错误")
	}
	tok, hash := secret.NewToken("")
	exp := now.Add(WebSessionTTL)
	// Persist (hashed) so a server restart does not log the browser out.
	if err := s.store.PutWebSession(hash, s.pwHash, exp); err != nil {
		return "", err
	}
	s.cookies[tok] = exp
	delete(s.failures, remote)
	s.Audit(model.AuditEvent{Type: "login.success", Agent: "human", Detail: map[string]any{"remote": remote}})
	return tok, nil
}

// WebSessionTTL is how long a browser login stays valid.
const WebSessionTTL = 30 * 24 * time.Hour

// CheckCookie validates a login cookie against the in-memory cache and, on a
// miss (e.g. after a restart), the persisted sessions. Sessions created under
// a previous password are rejected.
func (s *Service) CheckCookie(tok string) bool {
	if tok == "" {
		return false
	}
	s.authMu.Lock()
	defer s.authMu.Unlock()
	now := time.Now()
	if exp, ok := s.cookies[tok]; ok {
		if now.Before(exp) {
			return true
		}
		delete(s.cookies, tok)
	}
	hash := secret.Hash(tok)
	pw, exp, ok := s.store.GetWebSession(hash)
	if !ok || now.After(exp) || pw != s.pwHash {
		if ok {
			s.store.DeleteWebSession(hash)
		}
		return false
	}
	s.cookies[tok] = exp
	return true
}

func (s *Service) Logout(tok string) {
	s.authMu.Lock()
	delete(s.cookies, tok)
	s.authMu.Unlock()
	s.store.DeleteWebSession(secret.Hash(tok))
}

// ---- agent authentication ----

func grantStatus(g *model.Grant, now time.Time) string {
	switch {
	case g.RevokedAt != nil:
		return "revoked"
	case g.ExpiresAt != nil && !now.Before(*g.ExpiresAt):
		return "expired"
	}
	return "active"
}

func (s *Service) decorateGrant(g *model.Grant) {
	g.Status = grantStatus(g, time.Now())
}

// AuthenticateAgent resolves a bearer token to an active grant.
func (s *Service) AuthenticateAgent(token string) (Principal, error) {
	token = strings.TrimSpace(token)
	if token == "" {
		return Principal{}, errf(401, "unauthorized", "missing agent token")
	}
	g, err := s.store.GetGrantByTokenHash(secret.Hash(token))
	if errors.Is(err, store.ErrNotFound) {
		s.Audit(model.AuditEvent{Type: "grant.auth_fail", Agent: "unknown"})
		return Principal{}, errf(401, "unauthorized", "invalid agent token")
	}
	if err != nil {
		return Principal{}, err
	}
	s.decorateGrant(&g)
	switch g.Status {
	case "revoked":
		return Principal{}, errf(401, "grant_revoked", "该授权已被撤销")
	case "expired":
		return Principal{}, errf(401, "grant_expired", "该授权已过期")
	}
	if !g.TokenSaved {
		sealed, err := s.sealGrantToken(g.ID, token)
		if err == nil {
			err = s.store.CacheGrantToken(g.ID, secret.Hash(token), sealed)
		}
		if err != nil {
			s.logger.Warn("could not save legacy grant token", "grant_id", g.ID, "err", err)
		}
	}
	if g.LastUsedAt == nil || time.Since(*g.LastUsedAt) > 10*time.Second {
		s.store.TouchGrant(g.ID, time.Now())
	}
	return Principal{Grant: &g}, nil
}

// AuthenticateAgentKey resolves an SSH public key (authorized_keys format) to a grant.
func (s *Service) AuthenticateAgentKey(pubkey string) (Principal, error) {
	pubkey = strings.TrimSpace(pubkey)
	grants, err := s.store.ListGrants("")
	if err != nil {
		return Principal{}, err
	}
	for i := range grants {
		g := grants[i]
		if g.SSHPublicKey == "" {
			continue
		}
		f := strings.Fields(g.SSHPublicKey)
		p := strings.Fields(pubkey)
		if len(f) >= 2 && len(p) >= 2 && f[0] == p[0] && f[1] == p[1] {
			s.decorateGrant(&g)
			if g.Status != "active" {
				return Principal{}, errf(401, "grant_"+g.Status, "授权不可用: %s", g.Status)
			}
			return Principal{Grant: &g}, nil
		}
	}
	return Principal{}, errf(401, "unauthorized", "unknown public key")
}

func (s *Service) activeGrantCount(sessionID string) int {
	grants, err := s.store.ListGrants(sessionID)
	if err != nil {
		return 0
	}
	now := time.Now()
	n := 0
	for i := range grants {
		if grantStatus(&grants[i], now) == "active" {
			n++
		}
	}
	return n
}

// ---- session registry ----

func (s *Service) session(id string) *session.Session {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.sessions[id]
}

func (s *Service) Session(id string) (*session.Session, error) {
	if sess := s.session(id); sess != nil {
		return sess, nil
	}
	v, cfg, err := s.store.GetSession(id)
	if errors.Is(err, store.ErrNotFound) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	connName := ""
	if v.ConnectionID != "" {
		if c, err := s.GetConnection(v.ConnectionID); err == nil {
			connName = c.Name
			if v.ShellUser == "" && c.SSH != nil {
				v.ShellUser = c.SSH.User
			}
		}
	} else if v.Kind == model.KindLocal && v.ShellUser == "" {
		v.ShellUser = localUser()
	}
	tail, err := s.store.TerminalTail(id, s.policy.Settings().OutputBufferBytes)
	if err != nil {
		return nil, err
	}
	sess := s.makeSession(v, connName, cfg.Local, &v)
	sess.Ring().Write(tail)
	s.mu.Lock()
	defer s.mu.Unlock()
	if existing := s.sessions[id]; existing != nil {
		return existing, nil
	}
	s.sessions[id] = sess
	return sess, nil
}

func (s *Service) ListSessions(includeEnded bool) ([]model.Session, error) {
	s.mu.RLock()
	live := make([]model.Session, 0, len(s.sessions))
	for _, sess := range s.sessions {
		live = append(live, sess.View())
	}
	s.mu.RUnlock()
	seen := map[string]bool{}
	for _, v := range live {
		seen[v.ID] = true
	}
	hist, err := s.store.ListSessions()
	if err != nil {
		return nil, err
	}
	for _, h := range hist {
		if !seen[h.ID] {
			h.ActiveGrants = s.activeGrantCount(h.ID)
			live = append(live, h)
		}
	}
	if !includeEnded {
		out := live[:0]
		for _, v := range live {
			if v.State != model.SessionTerminated {
				out = append(out, v)
			}
		}
		live = out
	}
	sort.Slice(live, func(i, j int) bool { return live[i].CreatedAt.After(live[j].CreatedAt) })
	return live, nil
}

// findOp locates the session owning an op id.
func (s *Service) findOp(opID string) (*session.Session, model.Op, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, sess := range s.sessions {
		if op, ok := sess.Op(opID); ok {
			return sess, op, nil
		}
	}
	return nil, model.Op{}, ErrNotFound
}

// Shutdown disconnects live shells, retaining resumable session records.
func (s *Service) Shutdown(ctx context.Context) {
	s.mu.RLock()
	list := make([]*session.Session, 0, len(s.sessions))
	for _, sess := range s.sessions {
		list = append(list, sess)
	}
	s.mu.RUnlock()
	for _, sess := range list {
		sess.Disconnect()
	}
	// Give the writer a moment to flush audit rows.
	done := make(chan struct{})
	s.async(func() { close(done) })
	select {
	case <-done:
	case <-ctx.Done():
	}
}
