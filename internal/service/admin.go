package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/self/shellgate/internal/model"
	"github.com/self/shellgate/internal/policy"
	"github.com/self/shellgate/internal/secret"
	"github.com/self/shellgate/internal/store"
)

// ---- approvals ----

func (s *Service) PendingOps() []model.Op {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []model.Op
	for _, sess := range s.sessions {
		for _, op := range sess.Ops(0) {
			if op.State == model.OpPendingApproval || op.State == model.OpWaitingHuman {
				out = append(out, op)
			}
		}
	}
	return out
}

func (s *Service) GetOp(opID string) (model.Op, error) {
	_, op, err := s.findOp(opID)
	return op, err
}

func (s *Service) HumanOpOutput(opID string, strip bool) (OpOutputResult, error) {
	sess, _, err := s.findOp(opID)
	if err != nil {
		return OpOutputResult{}, err
	}
	return s.OpOutput(sess, opID, strip)
}

type ApproveInput struct {
	Scope    string `json:"scope"`    // once | temp
	Duration int    `json:"duration"` // temp: seconds
}

// Approve executes the pending op as recorded. scope=temp additionally adds an
// allow rule for this exact command, agent and session for a limited time.
func (s *Service) Approve(opID string, in ApproveInput) (model.Op, error) {
	sess, op, err := s.findOp(opID)
	if err != nil {
		return model.Op{}, err
	}
	if in.Scope == "temp" {
		if in.Duration <= 0 {
			in.Duration = 1800
		}
		exp := time.Now().Add(time.Duration(in.Duration) * time.Second)
		pattern := "^" + regexp.QuoteMeta(op.Command) + "$"
		if op.Kind == model.OpInteract {
			pattern = ""
		}
		r := model.Rule{
			ID: secret.RandomID("rule_"), Order: 1, Enabled: true, Agent: op.AgentName, SessionID: op.SessionID, Kind: op.Kind,
			Pattern: pattern, Action: model.ActionAllow, Reason: fmt.Sprintf("临时放行（批准 %s）", op.ID), ExpiresAt: &exp, Source: "approval", CreatedAt: time.Now(),
		}
		if err := s.store.PutRule(r); err != nil {
			return model.Op{}, err
		}
		s.reloadPolicy()
		s.Audit(model.AuditEvent{Type: "rule.create", Agent: "human", SessionID: op.SessionID, OpID: op.ID, Detail: map[string]any{"rule_id": r.ID, "source": "approval", "expires_at": exp}})
		s.publish(Event{Kind: "rule", ID: r.ID})
	}
	out, err := sess.Approve(opID)
	return out, mapSessionErr(err)
}

func (s *Service) Deny(opID, reason string) (model.Op, error) {
	sess, _, err := s.findOp(opID)
	if err != nil {
		return model.Op{}, err
	}
	out, err := sess.Deny(opID, reason)
	if err == nil {
		s.Audit(model.AuditEvent{Type: "op.deny", Agent: "human", SessionID: out.SessionID, OpID: opID, Detail: map[string]any{"reason": reason}})
	}
	return out, mapSessionErr(err)
}

func (s *Service) HumanCancel(opID string) (model.Op, error) {
	sess, _, err := s.findOp(opID)
	if err != nil {
		return model.Op{}, err
	}
	out, err := sess.Cancel(opID, "human")
	return out, mapSessionErr(err)
}

func (s *Service) Resolve(opID, note string) (model.Op, error) {
	sess, _, err := s.findOp(opID)
	if err != nil {
		return model.Op{}, err
	}
	out, err := sess.Resolve(opID, note)
	return out, mapSessionErr(err)
}

// ---- grants ----

type GrantInput struct {
	SessionID       string             `json:"session_id"`
	AgentName       string             `json:"agent_name"`
	Capabilities    []model.Capability `json:"capabilities"`
	RequireApproval bool               `json:"require_approval"`
	ExpiresIn       int                `json:"expires_in"` // seconds; 0 = no expiry
	Note            string             `json:"note"`
	SSHPublicKey    string             `json:"ssh_public_key"`
}

type GrantResult struct {
	Grant       model.Grant    `json:"grant"`
	Token       string         `json:"token"`
	Ticket      string         `json:"ticket"`       // full text for one-shot pasting
	CLICommands string         `json:"cli_commands"` // sgsh snippet
	MCPConfig   map[string]any `json:"mcp_config"`
	SSHCommand  string         `json:"ssh_command,omitempty"`
	SSHUser     string         `json:"ssh_user,omitempty"` // user name in the ssh snippet (the shell's real user)
	MCPURL      string         `json:"mcp_url"`
	BaseURL     string         `json:"base_url"`
}

// GrantUpdate carries the editable fields; nil means unchanged.
type GrantUpdate struct {
	AgentName       *string             `json:"agent_name"`
	Capabilities    *[]model.Capability `json:"capabilities"`
	RequireApproval *bool               `json:"require_approval"`
	ExpiresIn       *int                `json:"expires_in"` // seconds from now; 0 = no expiry
	Note            *string             `json:"note"`
	SSHPublicKey    *string             `json:"ssh_public_key"`
}

// UpdateGrant changes capabilities, approval requirement, expiry, name or
// note of a live grant. Changes apply to the agent's next request.
func (s *Service) UpdateGrant(id string, in GrantUpdate) (model.Grant, error) {
	g, err := s.GetGrant(id)
	if err != nil {
		return g, err
	}
	if g.RevokedAt != nil {
		return g, errf(409, "invalid", "授权已撤销，不能修改")
	}
	if in.AgentName != nil {
		n := strings.TrimSpace(*in.AgentName)
		if n == "" {
			return g, errf(400, "invalid", "agent_name is required")
		}
		g.AgentName = n
	}
	if in.Capabilities != nil {
		caps, err := normalizeCaps(*in.Capabilities)
		if err != nil {
			return g, err
		}
		g.Capabilities = caps
	}
	if in.RequireApproval != nil {
		g.RequireApproval = *in.RequireApproval
	}
	if in.ExpiresIn != nil {
		if *in.ExpiresIn <= 0 {
			g.ExpiresAt = nil
		} else {
			exp := time.Now().Add(time.Duration(*in.ExpiresIn) * time.Second)
			g.ExpiresAt = &exp
		}
	}
	if in.Note != nil {
		g.Note = *in.Note
	}
	if in.SSHPublicKey != nil {
		g.SSHPublicKey = strings.TrimSpace(*in.SSHPublicKey)
	}
	if err := s.store.UpdateGrant(g); err != nil {
		return g, err
	}
	s.Audit(model.AuditEvent{Type: "grant.update", Agent: "human", SessionID: g.SessionID, Detail: map[string]any{"grant_id": g.ID, "agent": g.AgentName, "capabilities": g.Capabilities, "require_approval": g.RequireApproval, "expires_at": g.ExpiresAt}})
	s.publish(Event{Kind: "grant", ID: g.ID, SessionID: g.SessionID})
	s.publish(Event{Kind: "session", ID: g.SessionID, SessionID: g.SessionID})
	return s.GetGrant(id)
}

func normalizeCaps(in []model.Capability) ([]model.Capability, error) {
	caps := []model.Capability{model.CapObserve}
	for _, c := range in {
		switch c {
		case model.CapObserve:
		case model.CapExec, model.CapInteract, model.CapAssist:
			caps = append(caps, c)
		default:
			return nil, errf(400, "invalid", "unknown capability %q", c)
		}
	}
	return caps, nil
}

func (s *Service) CreateGrant(in GrantInput) (GrantResult, error) {
	sess, err := s.Session(in.SessionID)
	if err != nil {
		return GrantResult{}, errf(404, "not_found", "session not found")
	}
	v := sess.View()
	if v.State == model.SessionTerminated {
		return GrantResult{}, errf(409, "invalid", "会话已终止")
	}
	in.AgentName = strings.TrimSpace(in.AgentName)
	if in.AgentName == "" {
		// One-click creation: name the grant after its position in the session.
		existing, _ := s.store.ListGrants(in.SessionID)
		in.AgentName = fmt.Sprintf("agent-%d", len(existing)+1)
	}
	if in.Capabilities == nil {
		in.Capabilities = []model.Capability{model.CapObserve, model.CapExec, model.CapAssist}
	}
	caps, err := normalizeCaps(in.Capabilities)
	if err != nil {
		return GrantResult{}, err
	}
	if k := strings.TrimSpace(in.SSHPublicKey); k != "" {
		f := strings.Fields(k)
		if len(f) < 2 || !strings.HasPrefix(f[0], "ssh-") && !strings.HasPrefix(f[0], "ecdsa-") && !strings.HasPrefix(f[0], "sk-") {
			return GrantResult{}, errf(400, "invalid", "ssh_public_key must be in authorized_keys format")
		}
		in.SSHPublicKey = k
	}
	token, hash := secret.NewToken("sg_")
	now := time.Now()
	g := model.Grant{
		ID: secret.RandomID("grant_"), SessionID: in.SessionID, AgentName: in.AgentName, Capabilities: caps,
		RequireApproval: in.RequireApproval, Note: in.Note, SSHPublicKey: in.SSHPublicKey, CreatedAt: now, Status: "active",
	}
	if in.ExpiresIn > 0 {
		exp := now.Add(time.Duration(in.ExpiresIn) * time.Second)
		g.ExpiresAt = &exp
	}
	if err := s.store.CreateGrant(g, hash); err != nil {
		return GrantResult{}, err
	}
	s.Audit(model.AuditEvent{Type: "grant.create", Agent: "human", SessionID: g.SessionID, Detail: map[string]any{"grant_id": g.ID, "agent": g.AgentName, "capabilities": caps, "require_approval": g.RequireApproval, "expires_at": g.ExpiresAt}})
	s.publish(Event{Kind: "grant", ID: g.ID, SessionID: g.SessionID})
	s.publish(Event{Kind: "session", ID: g.SessionID, SessionID: g.SessionID})
	return s.ticket(g, v, token), nil
}

func (s *Service) sshAdvertised() (host string, port string) {
	if s.cfg.SSHListen == "" {
		return "", ""
	}
	_, port, _ = net.SplitHostPort(s.cfg.SSHListen)
	host = s.cfg.SSHHost
	if host == "" {
		if u, err := url.Parse(s.cfg.PublicURL); err == nil {
			host = u.Hostname()
		}
	}
	if host == "" {
		host = "localhost"
	}
	return host, port
}

func (s *Service) ticket(g model.Grant, v model.Session, token string) GrantResult {
	base := strings.TrimRight(s.cfg.PublicURL, "/")
	capsCN := map[model.Capability]string{model.CapObserve: "观察输出", model.CapExec: "提交命令", model.CapInteract: "交互式输入", model.CapAssist: "请求人工协助"}
	var caps []string
	for _, c := range g.Capabilities {
		caps = append(caps, capsCN[c])
	}
	validity := "长期有效"
	if g.ExpiresAt != nil {
		validity = "有效期至 " + g.ExpiresAt.Local().Format("2006-01-02 15:04")
	}
	approval := ""
	if g.RequireApproval {
		approval = "每条命令都需要人工批准；"
	}
	cli := fmt.Sprintf("sgsh connect %s %s\nsgsh exec 'pwd'            # 提交命令并等待结果\nsgsh output --follow       # 观察终端输出", base, token)
	sshHost, sshPort := s.sshAdvertised()
	// The ingress ignores the user name (the token identifies the agent), so
	// show the shell's real user: it must be a valid login name and it tells
	// the agent whose shell it is landing in.
	sshUser := v.ShellUser
	if sshUser == "" {
		sshUser = "agent"
	}
	sshCmd := ""
	if sshHost != "" {
		sshCmd = fmt.Sprintf("ssh -p %s %s@%s", sshPort, sshUser, sshHost)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "请通过 ShellGate 操作共享终端会话「%s」（%s）。允许：%s。%s%s。\n", v.Name, v.Target, strings.Join(caps, "、"), approval, validity)
	fmt.Fprintf(&b, "接入方式一（CLI）：\n  %s\n", strings.ReplaceAll(cli, "\n", "\n  "))
	fmt.Fprintf(&b, "接入方式二（MCP）：POST %s/mcp，请求头 Authorization: Bearer %s\n", base, token)
	if sshCmd != "" {
		fmt.Fprintf(&b, "接入方式三（SSH）：%s  （密码即上面的令牌；`ssh ... 'cmd'` 提交单条命令）\n", sshCmd)
	}
	b.WriteString("说明：命令会经过规则审核，可能需要人工批准；人类可随时接管，接管期间你的操作会被拒绝，请稍后重试或请求协助。")
	mcp := map[string]any{
		"mcpServers": map[string]any{
			"shellgate": map[string]any{
				"type":    "http",
				"url":     base + "/mcp",
				"headers": map[string]string{"Authorization": "Bearer " + token},
			},
		},
	}
	return GrantResult{Grant: g, Token: token, Ticket: b.String(), CLICommands: cli, MCPConfig: mcp, SSHCommand: sshCmd, SSHUser: sshUser, MCPURL: base + "/mcp", BaseURL: base}
}

func (s *Service) ListGrants(sessionID string) ([]model.Grant, error) {
	grants, err := s.store.ListGrants(sessionID)
	if err != nil {
		return nil, err
	}
	for i := range grants {
		s.decorateGrant(&grants[i])
	}
	return grants, nil
}

func (s *Service) GetGrant(id string) (model.Grant, error) {
	g, err := s.store.GetGrant(id)
	if errors.Is(err, store.ErrNotFound) {
		return g, ErrNotFound
	}
	if err != nil {
		return g, err
	}
	s.decorateGrant(&g)
	return g, nil
}

// RevokeGrant stops the grant immediately and withdraws its pending ops.
func (s *Service) RevokeGrant(id string) (model.Grant, error) {
	g, err := s.GetGrant(id)
	if err != nil {
		return g, err
	}
	if g.RevokedAt == nil {
		if err := s.store.RevokeGrant(id, time.Now()); err != nil {
			return g, err
		}
	}
	if sess := s.session(g.SessionID); sess != nil {
		sess.CancelGrantOps(id, "grant revoked")
		if s.activeGrantCount(g.SessionID) == 0 && sess.View().Controller == model.ControlAgent {
			_ = sess.SetController(model.ControlHuman)
		}
	}
	s.Audit(model.AuditEvent{Type: "grant.revoke", Agent: "human", SessionID: g.SessionID, Detail: map[string]any{"grant_id": id, "agent": g.AgentName}})
	s.publish(Event{Kind: "grant", ID: id, SessionID: g.SessionID})
	s.publish(Event{Kind: "session", ID: g.SessionID, SessionID: g.SessionID})
	return s.GetGrant(id)
}

func (s *Service) DeleteGrant(id string) error {
	g, err := s.GetGrant(id)
	if err != nil {
		return err
	}
	if g.Status == "active" {
		return errf(409, "invalid", "请先撤销授权")
	}
	if err := s.store.DeleteGrant(id); err != nil {
		return err
	}
	s.publish(Event{Kind: "grant", ID: id, SessionID: g.SessionID})
	return nil
}

// ---- policy rules & settings ----

func (s *Service) ListRules() ([]model.Rule, error) { return s.store.ListRules() }

func (s *Service) CreateRule(r model.Rule) (model.Rule, error) {
	r.ID = secret.RandomID("rule_")
	r.Source = "policy"
	r.CreatedAt = time.Now()
	if r.Kind == "*" {
		r.Kind = ""
	}
	if err := policy.Validate(r); err != nil {
		return r, errf(400, "invalid", "%v", err)
	}
	if err := s.store.PutRule(r); err != nil {
		return r, err
	}
	s.reloadPolicy()
	s.Audit(model.AuditEvent{Type: "rule.create", Agent: "human", Detail: map[string]any{"rule": r}})
	s.publish(Event{Kind: "rule", ID: r.ID})
	return s.store.GetRule(r.ID)
}

func (s *Service) UpdateRule(id string, r model.Rule) (model.Rule, error) {
	old, err := s.store.GetRule(id)
	if errors.Is(err, store.ErrNotFound) {
		return r, ErrNotFound
	}
	if err != nil {
		return r, err
	}
	r.ID, r.Source, r.CreatedAt = old.ID, old.Source, old.CreatedAt
	if r.ExpiresAt == nil {
		r.ExpiresAt = old.ExpiresAt
	}
	if r.Kind == "*" {
		r.Kind = ""
	}
	if err := policy.Validate(r); err != nil {
		return r, errf(400, "invalid", "%v", err)
	}
	if err := s.store.PutRule(r); err != nil {
		return r, err
	}
	s.reloadPolicy()
	s.Audit(model.AuditEvent{Type: "rule.update", Agent: "human", Detail: map[string]any{"rule": r}})
	s.publish(Event{Kind: "rule", ID: r.ID})
	return s.store.GetRule(r.ID)
}

func (s *Service) DeleteRule(id string) error {
	if _, err := s.store.GetRule(id); errors.Is(err, store.ErrNotFound) {
		return ErrNotFound
	}
	if err := s.store.DeleteRule(id); err != nil {
		return err
	}
	s.reloadPolicy()
	s.Audit(model.AuditEvent{Type: "rule.delete", Agent: "human", Detail: map[string]any{"rule_id": id}})
	s.publish(Event{Kind: "rule", ID: id})
	return nil
}

type PolicyTest struct {
	Command   string       `json:"command"`
	Agent     string       `json:"agent"`
	SessionID string       `json:"session_id"`
	Kind      model.OpKind `json:"kind"`
}

func (s *Service) TestPolicy(t PolicyTest) model.Decision {
	if t.Kind == "" {
		t.Kind = model.OpExec
	}
	return s.policy.Evaluate(policy.Input{Kind: t.Kind, Command: t.Command, AgentName: t.Agent, SessionID: t.SessionID})
}

func (s *Service) UpdateSettings(in model.Settings) (model.Settings, error) {
	def := model.DefaultSettings()
	for _, a := range []*model.Action{&in.DefaultExecAction, &in.DefaultInteractAction} {
		switch *a {
		case model.ActionAllow, model.ActionAsk, model.ActionDeny:
		default:
			return in, errf(400, "invalid", "action must be allow, ask or deny")
		}
	}
	if in.MaxInteractiveSeconds <= 0 {
		in.MaxInteractiveSeconds = def.MaxInteractiveSeconds
	}
	if in.AuditRetentionDays < 0 {
		in.AuditRetentionDays = 0
	}
	if in.OutputBufferBytes < 64<<10 {
		in.OutputBufferBytes = def.OutputBufferBytes
	}
	if in.OpOutputMaxBytes < 4<<10 {
		in.OpOutputMaxBytes = def.OpOutputMaxBytes
	}
	if err := s.store.SaveSettings(in); err != nil {
		return in, err
	}
	s.reloadPolicy()
	b, _ := json.Marshal(in)
	s.Audit(model.AuditEvent{Type: "settings.update", Agent: "human", Detail: map[string]any{"settings": json.RawMessage(b)}})
	return in, nil
}

// ---- audit ----

func (s *Service) ListAudit(ctx context.Context, f store.AuditFilter) ([]model.AuditEvent, error) {
	return s.store.ListAudit(ctx, f)
}
