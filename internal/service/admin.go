package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/self/shellgate/internal/agentguide"
	"github.com/self/shellgate/internal/model"
	"github.com/self/shellgate/internal/policy"
	"github.com/self/shellgate/internal/secret"
	"github.com/self/shellgate/internal/store"
	"github.com/zhaozhaozz/shell-policy/shellpolicy"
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
// allow rule for this exact command, grant, session and directory for a
// limited time.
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
		cwd := ""
		if op.Kind == model.OpInteract {
			pattern = ""
		} else if op.Decision != nil {
			cwd = op.Decision.Cwd
		}
		r := model.Rule{
			ID: secret.RandomID("rule_"), Order: 1, Enabled: true, Agent: op.AgentName, SessionID: op.SessionID, GrantID: op.GrantID,
			Kind: op.Kind, Cwd: cwd, Pattern: pattern, Action: model.ActionAllow, Reason: fmt.Sprintf("临时放行（批准 %s）", op.ID), ExpiresAt: &exp, Source: "approval", CreatedAt: time.Now(),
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
	SessionID       string              `json:"session_id"`
	AgentName       string              `json:"agent_name"`
	Capabilities    []model.Capability  `json:"capabilities"`
	RequireApproval bool                `json:"require_approval"`
	ExecutionMode   model.ExecutionMode `json:"execution_mode"`
	ExpiresIn       int                 `json:"expires_in"` // seconds; 0 = no expiry
	Note            string              `json:"note"`
	SSHPublicKey    string              `json:"ssh_public_key"`
}

type GrantResult struct {
	Grant       model.Grant    `json:"grant"`
	Token       string         `json:"token"`
	Ticket      string         `json:"ticket"`       // full text covering every access method
	Notes       TicketNotes    `json:"notes"`        // one complete, self-contained note per access method
	CLICommands string         `json:"cli_commands"` // sgsh snippet
	MCPConfig   map[string]any `json:"mcp_config"`
	SSHCommand  string         `json:"ssh_command,omitempty"`
	SSHUser     string         `json:"ssh_user,omitempty"` // user name in the ssh snippet (the shell's real user)
	MCPURL      string         `json:"mcp_url"`
	BaseURL     string         `json:"base_url"`
}

// TicketNotes are the paste-ready instructions for an agent, one per method.
type TicketNotes struct {
	CLI string `json:"cli"`
	MCP string `json:"mcp"`
	SSH string `json:"ssh,omitempty"`
}

// GrantUpdate carries the editable fields; nil means unchanged.
type GrantUpdate struct {
	AgentName       *string              `json:"agent_name"`
	Capabilities    *[]model.Capability  `json:"capabilities"`
	RequireApproval *bool                `json:"require_approval"`
	ExecutionMode   *model.ExecutionMode `json:"execution_mode"`
	ExpiresIn       *int                 `json:"expires_in"` // seconds from now; 0 = no expiry
	Note            *string              `json:"note"`
	SSHPublicKey    *string              `json:"ssh_public_key"`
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
		g.ExecutionMode = model.ExecutionPolicy
		if *in.RequireApproval {
			g.ExecutionMode = model.ExecutionAsk
		}
	}
	if in.ExecutionMode != nil {
		if !in.ExecutionMode.Valid() {
			return g, errf(400, "invalid", "execution_mode must be allow, policy or ask")
		}
		g.ExecutionMode = *in.ExecutionMode
	}
	g.RequireApproval = g.EffectiveExecutionMode() == model.ExecutionAsk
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
	s.Audit(model.AuditEvent{Type: "grant.update", Agent: "human", SessionID: g.SessionID, Detail: map[string]any{"grant_id": g.ID, "agent": g.AgentName, "capabilities": g.Capabilities, "require_approval": g.RequireApproval, "execution_mode": g.ExecutionMode, "expires_at": g.ExpiresAt}})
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
	mode := in.ExecutionMode
	if mode == "" {
		mode = (model.Grant{RequireApproval: in.RequireApproval}).EffectiveExecutionMode()
	}
	if !mode.Valid() {
		return GrantResult{}, errf(400, "invalid", "execution_mode must be allow, policy or ask")
	}
	sess, err := s.Session(in.SessionID)
	if err != nil {
		return GrantResult{}, errf(404, "not_found", "session not found")
	}
	v := sess.View()
	if v.State == model.SessionTerminated {
		return GrantResult{}, errf(409, "invalid", "会话已终止")
	}
	if err := s.persistSession(sess); err != nil {
		return GrantResult{}, err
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
		ExecutionMode: mode, RequireApproval: mode == model.ExecutionAsk, Note: in.Note, SSHPublicKey: in.SSHPublicKey, CreatedAt: now, Status: "active",
	}
	if in.ExpiresIn > 0 {
		exp := now.Add(time.Duration(in.ExpiresIn) * time.Second)
		g.ExpiresAt = &exp
	}
	if err := s.store.CreateGrant(g, hash); err != nil {
		return GrantResult{}, err
	}
	s.Audit(model.AuditEvent{Type: "grant.create", Agent: "human", SessionID: g.SessionID, Detail: map[string]any{"grant_id": g.ID, "agent": g.AgentName, "capabilities": caps, "require_approval": g.RequireApproval, "execution_mode": g.ExecutionMode, "expires_at": g.ExpiresAt}})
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
	capsCN := map[model.Capability]string{model.CapObserve: "观察输出", model.CapExec: "提交命令", model.CapInteract: "交互模式（直接发送按键）", model.CapAssist: "请求人工协助"}
	var caps []string
	for _, c := range g.Capabilities {
		caps = append(caps, capsCN[c])
	}
	validity := "长期有效"
	if g.ExpiresAt != nil {
		validity = "有效期至 " + g.ExpiresAt.Local().Format("2006-01-02 15:04")
	}
	approval := "命令按策略判定；"
	switch g.EffectiveExecutionMode() {
	case model.ExecutionAsk:
		approval = "每条命令都需要人工批准；"
	case model.ExecutionAllow:
		approval = "命令全部放行，不经命令策略；"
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
	mcp := map[string]any{
		"mcpServers": map[string]any{
			"shellgate": map[string]any{
				"type":    "http",
				"url":     base + "/mcp",
				"headers": map[string]string{"Authorization": "Bearer " + token},
			},
		},
	}
	mcpJSON, _ := json.MarshalIndent(mcp, "", "  ")

	// The ticket goes to the agent: SSH targets are described, not disclosed.
	// Every note carries the same rules from agentguide, worded for its
	// interface; only the access instructions differ here.
	intro := fmt.Sprintf("请通过 ShellGate 操作共享终端会话「%s」（%s）。允许：%s。%s%s。", v.Name, agentView(v).Target, strings.Join(caps, "、"), approval, validity)
	indent := func(t string) string { return "  " + strings.ReplaceAll(t, "\n", "\n  ") }

	notes := TicketNotes{}
	notes.CLI = strings.Join([]string{
		intro,
		"接入方式（CLI，sgsh 是 ShellGate 的命令行助手）：",
		indent(cli),
		agentguide.Text(agentguide.CLI),
		"随时可用 sgsh guide 重新查看这些规则。",
	}, "\n")
	notes.MCP = strings.Join([]string{
		intro,
		fmt.Sprintf("接入方式（MCP，Streamable HTTP）：地址 %s/mcp，请求头 Authorization: Bearer %s。客户端配置：", base, token),
		indent(string(mcpJSON)),
		"工具：session_info 查看状态；exec_command 提交单行命令，wait_operation / get_operation 取结果；read_output 读终端；request_interactive / send_input / end_interactive 交互模式；request_assist 交给人类；interrupt 发送 Ctrl-C；cancel_operation 撤回请求。",
		agentguide.Text(agentguide.MCP),
	}, "\n")
	if sshCmd != "" {
		notes.SSH = strings.Join([]string{
			intro,
			"接入方式（SSH，用任意 ssh 客户端）：",
			indent(fmt.Sprintf("%s 'pwd'      # 提交单条命令并等待结果", sshCmd)),
			fmt.Sprintf("用户名 %s 是目标 shell 的真实用户；密码就是令牌 %s（不是目标服务器的密码）。", sshUser, token),
			agentguide.Text(agentguide.SSH),
		}, "\n")
	}
	var b strings.Builder
	b.WriteString(intro + "\n")
	fmt.Fprintf(&b, "接入方式一（CLI）：\n%s\n", indent(cli))
	fmt.Fprintf(&b, "接入方式二（MCP）：POST %s/mcp，请求头 Authorization: Bearer %s\n", base, token)
	if sshCmd != "" {
		fmt.Fprintf(&b, "接入方式三（SSH）：%s  （密码即上面的令牌；`ssh ... 'cmd'` 提交单条命令）\n", sshCmd)
	}
	b.WriteString(agentguide.Text(agentguide.CLI) + "\n（以上规则以 CLI 为例；MCP / SSH 的对应写法见各自的说明，或运行 sgsh guide。）")
	return GrantResult{Grant: g, Token: token, Ticket: b.String(), Notes: notes, CLICommands: cli, MCPConfig: mcp, SSHCommand: sshCmd, SSHUser: sshUser, MCPURL: base + "/mcp", BaseURL: base}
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

// ---- command policy ----

// ListRules returns the temporary approvals ("放行 30 分钟").
func (s *Service) ListRules() ([]model.Rule, error) { return s.store.ListRules() }

// DeleteRule revokes a temporary approval.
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

// PolicyView is the command policy page for one scope: the global policy, or
// one connection (model.AdhocPolicyID for ad-hoc local shells). A connection
// either follows the global policy (Inherited: the view shows the global one,
// read-only) or has its own rule file and simple settings.
type PolicyView struct {
	Scope           string         `json:"scope"`               // "" = global, else the connection id
	Inherited       bool           `json:"inherited,omitempty"` // connection without its own policy
	RuleFile        string         `json:"rule_file"`           // text in effect (the built-in default when not customized)
	Custom          bool           `json:"custom"`              // a rule file was saved
	DefaultRuleFile string         `json:"default_rule_file"`   // built-in default, for "restore default"
	Categories      []CategoryView `json:"categories"`
	LoadError       string         `json:"load_error,omitempty"` // the saved rule file no longer compiles; a fallback is used
	UpdatedAt       *time.Time     `json:"updated_at,omitempty"`
	// OwnPolicies (global view) lists the connections with their own policy,
	// which global changes do not affect.
	OwnPolicies []string `json:"own_policies,omitempty"`
}

type CategoryView struct {
	policy.Category
	Defined    bool         `json:"defined"`               // the rule file defines this action
	Effect     model.Action `json:"effect,omitempty"`      // in force: the simple setting, else the file's
	FileEffect model.Action `json:"file_effect,omitempty"` // as written in the rule file
	Rules      int          `json:"rules"`                 // rules using the action
}

// GetPolicy returns the policy view of a scope ("" = global).
func (s *Service) GetPolicy(scope string) (PolicyView, error) {
	global, _, err := s.store.LoadCommandPolicy()
	if err != nil {
		return PolicyView{}, err
	}
	if scope == "" {
		v := s.policyView(global, s.policy.Compiled())
		v.OwnPolicies = s.ownPolicies()
		return v, nil
	}
	if err := s.checkPolicyConnection(scope); err != nil {
		return PolicyView{}, err
	}
	conn, err := s.store.GetConnectionPolicy(scope)
	if err != nil {
		return PolicyView{}, err
	}
	if conn.CommandPolicy == nil {
		v := s.policyView(global, s.policy.Compiled())
		v.Scope, v.Inherited = scope, true
		return v, nil
	}
	v := s.policyView(*conn.CommandPolicy, s.policy.Compiled())
	v.Scope = scope
	return v, nil
}

// ownPolicies lists the connection ids (and "adhoc") that have their own policy.
func (s *Service) ownPolicies() []string {
	ids := []string{model.AdhocPolicyID}
	if conns, err := s.store.ListConnections(); err == nil {
		for _, c := range conns {
			ids = append(ids, c.ID)
		}
	}
	var out []string
	for _, id := range ids {
		if cp, err := s.store.GetConnectionPolicy(id); err == nil && cp.CommandPolicy != nil {
			out = append(out, id)
		}
	}
	return out
}

// policyView renders a command policy; fallback is shown when the stored rule
// file no longer compiles.
func (s *Service) policyView(cp model.CommandPolicy, fallback policy.Compiled) PolicyView {
	v := PolicyView{Custom: strings.TrimSpace(cp.RuleFile) != "", DefaultRuleFile: string(shellpolicy.DefaultYAML()), UpdatedAt: cp.UpdatedAt}
	v.RuleFile = cp.RuleFile
	if !v.Custom {
		v.RuleFile = v.DefaultRuleFile
	}
	c, err := policy.Compile(cp)
	if err != nil {
		v.LoadError = err.Error()
		c = fallback
	}
	for _, cat := range policy.Categories {
		cv := CategoryView{Category: cat}
		if a, ok := c.File.Action(cat.Action); ok {
			cv.Defined, cv.FileEffect, cv.Rules = true, model.Action(a.Effect), a.Rules
			cv.Effect = cv.FileEffect
			if e, ok := cp.Categories[cat.Action]; ok {
				cv.Effect = e
			}
		}
		v.Categories = append(v.Categories, cv)
	}
	return v
}

// loadScope returns the command policy a scope edits. A connection that
// follows the global policy has nothing to edit until it gets its own.
func (s *Service) loadScope(scope string) (model.CommandPolicy, *model.ConnectionPolicy, error) {
	if scope == "" {
		cp, _, err := s.store.LoadCommandPolicy()
		return cp, nil, err
	}
	if err := s.checkPolicyConnection(scope); err != nil {
		return model.CommandPolicy{}, nil, err
	}
	conn, err := s.store.GetConnectionPolicy(scope)
	if err != nil {
		return model.CommandPolicy{}, nil, err
	}
	if conn.CommandPolicy == nil {
		return model.CommandPolicy{}, nil, errf(409, "invalid", "这个连接跟随全局命令策略；先切换为单独配置再修改")
	}
	return *conn.CommandPolicy, &conn, nil
}

// UpdateCategories saves simple settings (action → allow / ask / deny) of a
// scope. Categories the rule file does not define cannot be set.
func (s *Service) UpdateCategories(scope string, in map[string]model.Action) (PolicyView, error) {
	s.policyMu.Lock()
	defer s.policyMu.Unlock()
	cp, conn, err := s.loadScope(scope)
	if err != nil {
		return PolicyView{}, err
	}
	c, err := policy.Compile(cp)
	if err != nil {
		return PolicyView{}, errf(409, "invalid", "规则文件无法加载，请先修复规则文件：%v", err)
	}
	if cp.Categories == nil {
		cp.Categories = map[string]model.Action{}
	}
	for action, eff := range in {
		if !policy.IsCategory(action) {
			return PolicyView{}, errf(400, "invalid", "未知类别 %q", action)
		}
		if _, ok := c.File.Action(action); !ok {
			return PolicyView{}, errf(400, "invalid", "规则文件中未定义 %q，不能设置", action)
		}
		switch eff {
		case model.ActionAllow, model.ActionAsk, model.ActionDeny:
		default:
			return PolicyView{}, errf(400, "invalid", "%s: action must be allow, ask or deny", action)
		}
		cp.Categories[action] = eff
	}
	return s.savePolicy(scope, conn, cp, map[string]any{"categories": in})
}

// UpdateRuleFile saves a scope's rule file after validating it. Saving the
// built-in default text (or "") goes back to the built-in default.
func (s *Service) UpdateRuleFile(scope, text string) (PolicyView, error) {
	s.policyMu.Lock()
	defer s.policyMu.Unlock()
	cp, conn, err := s.loadScope(scope)
	if err != nil {
		return PolicyView{}, err
	}
	if strings.TrimSpace(text) == strings.TrimSpace(string(shellpolicy.DefaultYAML())) {
		text = ""
	}
	cp.RuleFile = text
	if _, err := policy.Compile(cp); err != nil {
		return PolicyView{}, errf(400, "invalid", "规则文件无效：%v", err)
	}
	return s.savePolicy(scope, conn, cp, map[string]any{"rule_file_bytes": len(text), "custom": text != ""})
}

// savePolicy stores a scope's command policy: the global one (and reloads
// the engine) or a connection's own (picked up on the next command).
func (s *Service) savePolicy(scope string, conn *model.ConnectionPolicy, cp model.CommandPolicy, detail map[string]any) (PolicyView, error) {
	now := time.Now()
	cp.UpdatedAt = &now
	if conn == nil {
		if err := s.store.SaveCommandPolicy(cp); err != nil {
			return PolicyView{}, err
		}
		s.reloadPolicy()
	} else {
		conn.CommandPolicy = &cp
		if err := s.store.PutConnectionPolicy(*conn); err != nil {
			return PolicyView{}, err
		}
		detail["connection_id"] = scope
	}
	s.Audit(model.AuditEvent{Type: "policy.update", Agent: "human", Detail: detail})
	s.publish(Event{Kind: "policy", ID: scope})
	return s.GetPolicy(scope)
}

// SetOwnPolicy switches a connection between the global command policy and
// its own. Turning it on copies the global rule file and simple settings as
// the starting point; turning it off drops the connection's own policy.
func (s *Service) SetOwnPolicy(id string, own bool) (PolicyView, error) {
	if err := s.checkPolicyConnection(id); err != nil {
		return PolicyView{}, err
	}
	s.policyMu.Lock()
	conn, err := s.store.GetConnectionPolicy(id)
	if err != nil {
		s.policyMu.Unlock()
		return PolicyView{}, err
	}
	changed := own != (conn.CommandPolicy != nil)
	if changed {
		if own {
			global, _, err := s.store.LoadCommandPolicy()
			if err != nil {
				s.policyMu.Unlock()
				return PolicyView{}, err
			}
			now := time.Now()
			copied := model.CommandPolicy{RuleFile: global.RuleFile, Categories: map[string]model.Action{}, UpdatedAt: &now}
			for a, e := range global.Categories {
				copied.Categories[a] = e
			}
			conn.CommandPolicy = &copied
		} else {
			conn.CommandPolicy = nil
		}
		err = s.store.PutConnectionPolicy(conn)
	}
	s.policyMu.Unlock()
	if err != nil {
		return PolicyView{}, err
	}
	if changed {
		s.Audit(model.AuditEvent{Type: "connection_policy.update", Agent: "human", Detail: map[string]any{"connection_id": id, "own_policy": own}})
		s.publish(Event{Kind: "policy", ID: id})
	}
	return s.GetPolicy(id)
}

// PolicyGuide is shell-policy's rule writing guide (Markdown) for the UI.
func (s *Service) PolicyGuide() string { return string(shellpolicy.AuthoringGuide()) }

// GetConnectionPolicy returns the whitelist and sensitive paths of a
// connection, or of ad-hoc local sessions for model.AdhocPolicyID.
func (s *Service) GetConnectionPolicy(id string) (model.ConnectionPolicy, error) {
	if err := s.checkPolicyConnection(id); err != nil {
		return model.ConnectionPolicy{}, err
	}
	return s.store.GetConnectionPolicy(id)
}

type ConnectionPolicyInput struct {
	WritableDirs   []string `json:"writable_dirs"`
	SensitivePaths []string `json:"sensitive_paths"`
}

func (s *Service) UpdateConnectionPolicy(id string, in ConnectionPolicyInput) (model.ConnectionPolicy, error) {
	if err := s.checkPolicyConnection(id); err != nil {
		return model.ConnectionPolicy{}, err
	}
	s.policyMu.Lock()
	defer s.policyMu.Unlock()
	cp, err := s.store.GetConnectionPolicy(id)
	if err != nil {
		return cp, err
	}
	cp.WritableDirs, cp.SensitivePaths = in.WritableDirs, in.SensitivePaths
	if err := policy.ValidateConnectionPolicy(&cp); err != nil {
		return cp, errf(400, "invalid", "%v", err)
	}
	if err := s.store.PutConnectionPolicy(cp); err != nil {
		return cp, err
	}
	s.Audit(model.AuditEvent{Type: "connection_policy.update", Agent: "human", Detail: map[string]any{"connection_id": id, "writable_dirs": cp.WritableDirs, "sensitive_paths": cp.SensitivePaths}})
	s.publish(Event{Kind: "policy", ID: id})
	return s.store.GetConnectionPolicy(id)
}

// isLocalPolicy reports whether a connection policy belongs to local shells.
func (s *Service) isLocalPolicy(id string) bool {
	if id == model.AdhocPolicyID {
		return true
	}
	c, err := s.GetConnection(id)
	return err == nil && c.Kind == model.KindLocal
}

func (s *Service) checkPolicyConnection(id string) error {
	if id == model.AdhocPolicyID {
		return nil
	}
	_, err := s.GetConnection(id)
	return err
}

// recordStartDir remembers where a connection's shell starts (and its
// HOME), for the "起始目录可写" template. Called from session updates.
func (s *Service) recordStartDir(v model.Session) {
	if v.StartDir == "" {
		return
	}
	id := v.ConnectionID
	if id == "" {
		id = model.AdhocPolicyID
	}
	s.startMu.Lock()
	seen := s.startDirs[id] == v.StartDir+"\x00"+v.Home
	s.startDirs[id] = v.StartDir + "\x00" + v.Home
	s.startMu.Unlock()
	if seen {
		return
	}
	s.async(func() {
		s.policyMu.Lock()
		defer s.policyMu.Unlock()
		cp, err := s.store.GetConnectionPolicy(id)
		if err != nil || cp.StartDir == v.StartDir && cp.Home == v.Home {
			return
		}
		cp.StartDir, cp.Home = v.StartDir, v.Home
		if err := s.store.PutConnectionPolicy(cp); err == nil {
			s.publish(Event{Kind: "policy", ID: id})
		}
	})
}

type PolicyTest struct {
	Command      string       `json:"command"`
	Kind         model.OpKind `json:"kind"`
	ConnectionID string       `json:"connection_id"` // empty or "adhoc": ad-hoc local sessions
	Cwd          string       `json:"cwd"`           // directory the command starts in; empty = unknown
	Home         string       `json:"home"`          // empty: the HOME the connection's shell reported
	Agent        string       `json:"agent"`
}

type PolicyTestResult struct {
	Decision model.Decision      `json:"decision"`
	Result   *shellpolicy.Result `json:"result,omitempty"`
	Env      PolicyTestEnv       `json:"env"`
	// OwnPolicy: judged by the connection's own command policy, not the global one.
	OwnPolicy bool `json:"own_policy"`
}

// PolicyTestEnv is the environment the test command was judged in.
type PolicyTestEnv struct {
	Cwd            string   `json:"cwd"`
	Home           string   `json:"home"`
	WritableDirs   []string `json:"writable_dirs"`
	SensitivePaths []string `json:"sensitive_paths"`
}

// TestPolicy judges a command like an agent submission on a session of the
// given connection, and returns the shell-policy trace.
func (s *Service) TestPolicy(t PolicyTest) (PolicyTestResult, error) {
	if t.Kind == "" {
		t.Kind = model.OpExec
	}
	id := t.ConnectionID
	if id == "" {
		id = model.AdhocPolicyID
	}
	conn, err := s.GetConnectionPolicy(id)
	if err != nil {
		return PolicyTestResult{}, err
	}
	if t.Home == "" {
		t.Home = conn.Home
	}
	if t.Home == "" && s.isLocalPolicy(id) {
		// Local shells run as the service user until one reports its HOME.
		t.Home, _ = os.UserHomeDir()
	}
	in := policy.Input{Kind: t.Kind, Command: t.Command, AgentName: t.Agent, Cwd: t.Cwd, Home: t.Home, Conn: conn}
	dec, res := s.policy.Explain(in)
	env := policy.Env(in)
	_, own := s.policy.For(conn)
	return PolicyTestResult{Decision: dec, Result: res, OwnPolicy: own, Env: PolicyTestEnv{Cwd: env.Cwd, Home: env.Home, WritableDirs: env.WritableDirs, SensitivePaths: env.SensitivePaths}}, nil
}

func (s *Service) UpdateSettings(in model.Settings) (model.Settings, error) {
	def := model.DefaultSettings()
	switch in.DefaultInteractAction {
	case model.ActionAllow, model.ActionAsk, model.ActionDeny:
	default:
		return in, errf(400, "invalid", "action must be allow, ask or deny")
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
