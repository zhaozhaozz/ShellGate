package service

import (
	"context"
	"strings"
	"time"

	"github.com/self/shellgate/internal/model"
	"github.com/self/shellgate/internal/policy"
	"github.com/self/shellgate/internal/secret"
	"github.com/self/shellgate/internal/session"
	"github.com/self/shellgate/internal/term"
)

// agentSession checks that the principal is an agent whose grant covers the
// session and the capability.
func (s *Service) agentSession(p *Principal, sessionID string, cap model.Capability) (*session.Session, error) {
	if p.Grant == nil {
		return nil, errf(401, "unauthorized", "agent token required")
	}
	fresh, err := s.PrincipalForGrant(p.Grant.ID)
	if err != nil {
		return nil, err
	}
	p.Grant = fresh.Grant
	if sessionID != "" && p.Grant.SessionID != sessionID {
		// Same message as not-found so agents cannot probe other sessions.
		return nil, errf(404, "not_found", "session not found or not authorized")
	}
	if !p.Grant.Has(cap) {
		return nil, errf(403, "capability_missing", "该授权不包含能力 %q", cap)
	}
	sess, err := s.Session(p.Grant.SessionID)
	if err != nil {
		return nil, errf(404, "not_found", "session not found or not authorized")
	}
	if err := s.reconnectForAgent(sess, *p); err != nil {
		return nil, err
	}
	// A dial may outlast the grant or overlap a capability edit/revocation.
	fresh, err = s.PrincipalForGrant(p.Grant.ID)
	if err != nil {
		return nil, err
	}
	p.Grant = fresh.Grant
	if !p.Grant.Has(cap) {
		return nil, errf(403, "capability_missing", "该授权不包含能力 %q", cap)
	}
	return sess, nil
}

// hiddenHost replaces the upstream address in everything agents receive.
const hiddenHost = "hidden-host"

// HiddenTarget is the label agents get instead of an SSH session's real
// target: it names the login user and says plainly the address is not real.
func HiddenTarget(user string) string {
	if user == "" {
		return hiddenHost + "（非真实地址）"
	}
	return user + "@" + hiddenHost + "（非真实地址）"
}

// agentView is a session as agents see it. For SSH sessions the target
// (host, port, jump hosts, proxy) is replaced by HiddenTarget, and the last
// disconnect reason, which quotes addresses, by a generic one.
func agentView(v model.Session) model.Session {
	if v.Kind != model.KindSSH {
		return v
	}
	v.Target = HiddenTarget(v.ShellUser)
	if v.Error != "" {
		v.Error = "上游 SSH 连接已断开（具体原因含真实地址，只对人可见）"
	}
	return v
}

type MeResult struct {
	Grant      model.Grant   `json:"grant"`
	Session    model.Session `json:"session"`
	ServerTime time.Time     `json:"server_time"`
	Offset     int64         `json:"offset"` // current end of the output stream
}

func (s *Service) AgentMe(p Principal) (MeResult, error) {
	sess, err := s.agentSession(&p, "", model.CapObserve)
	if err != nil {
		return MeResult{}, err
	}
	return MeResult{Grant: *p.Grant, Session: agentView(sess.View()), ServerTime: time.Now(), Offset: sess.Ring().Total()}, nil
}

func (s *Service) AgentSession(p Principal, id string) (model.Session, error) {
	sess, err := s.agentSession(&p, id, model.CapObserve)
	if err != nil {
		return model.Session{}, err
	}
	return agentView(sess.View()), nil
}

type OutputResult struct {
	Data       string             `json:"data"`
	Offset     int64              `json:"offset"`
	Gap        bool               `json:"gap"`
	Busy       bool               `json:"busy"`
	RunningOp  string             `json:"running_op,omitempty"`
	State      model.SessionState `json:"state"`
	Controller model.Controller   `json:"controller"`
	Mode       model.Mode         `json:"mode"`
	Sensitive  bool               `json:"sensitive"`
}

// ReadOutput returns scrollback after offset; with wait>0 it long-polls.
// Sensitive-mode output never enters the ring, so it can never be read here.
func (s *Service) ReadOutput(ctx context.Context, sess *session.Session, offset int64, max int, wait time.Duration, strip bool) OutputResult {
	if max <= 0 || max > 1<<20 {
		max = 64 << 10
	}
	ring := sess.Ring()
	deadline := time.Now().Add(wait)
	for {
		// Grab the wake-up channels before reading so a write that lands
		// between the read and the select is never missed.
		wake, changed := ring.Wait(), sess.StateChanged()
		data, next, gap := ring.ReadFrom(offset, max)
		if len(data) > 0 || wait <= 0 || time.Now().After(deadline) {
			v := sess.View()
			txt := string(data)
			if strip {
				txt = term.StripANSI(data)
			}
			return OutputResult{Data: txt, Offset: next, Gap: gap, Busy: v.Busy, RunningOp: v.RunningOp, State: v.State, Controller: v.Controller, Mode: v.Mode, Sensitive: v.Sensitive}
		}
		select {
		case <-wake:
		case <-changed:
		case <-time.After(time.Until(deadline)):
		case <-ctx.Done():
			v := sess.View()
			return OutputResult{Offset: next, Gap: gap, Busy: v.Busy, RunningOp: v.RunningOp, State: v.State, Controller: v.Controller, Mode: v.Mode, Sensitive: v.Sensitive}
		}
	}
}

func (s *Service) AgentReadOutput(ctx context.Context, p Principal, id string, offset int64, max int, wait time.Duration, strip bool) (OutputResult, error) {
	sess, err := s.agentSession(&p, id, model.CapObserve)
	if err != nil {
		return OutputResult{}, err
	}
	return s.ReadOutput(ctx, sess, offset, max, wait, strip), nil
}

type ExecInput struct {
	Command string       `json:"command"`
	Timeout int          `json:"timeout"`
	Marker  model.Marker `json:"marker"`
}

// AgentExec submits a command in command-review mode.
func (s *Service) AgentExec(p Principal, id string, in ExecInput) (model.Op, error) {
	sess, err := s.agentSession(&p, id, model.CapExec)
	if err != nil {
		return model.Op{}, err
	}
	cmd := strings.TrimRight(in.Command, " \t\r\n")
	if strings.TrimSpace(cmd) == "" {
		return model.Op{}, errf(400, "invalid", "command is required")
	}
	if len(cmd) > 16384 {
		return model.Op{}, errf(400, "invalid", "command too long")
	}
	if in.Marker == "" {
		in.Marker = model.MarkerAuto
	}
	if in.Marker != model.MarkerAuto && in.Marker != model.MarkerSuffix {
		return model.Op{}, errf(400, "invalid", "marker must be auto or suffix")
	}
	conn, err := s.connectionPolicyOf(sess)
	if err != nil {
		return model.Op{}, err
	}
	op := model.Op{
		ID: secret.RandomID("op_"), SessionID: sess.ID(), GrantID: p.Grant.ID, AgentName: p.Grant.AgentName, Kind: model.OpExec,
		Command: cmd, Marker: in.Marker, Timeout: in.Timeout, CreatedAt: time.Now(),
	}
	// The decision is made under the session lock, against the directory
	// the command will start in and the connection's whitelist.
	out, err := sess.SubmitExec(op, func(st session.PolicyState) model.Decision {
		return s.policy.Evaluate(policy.Input{
			Kind: model.OpExec, Command: cmd, AgentName: p.Grant.AgentName, SessionID: sess.ID(), Grant: p.Grant,
			Cwd: st.Cwd, Home: st.Home, Conn: conn,
		})
	})
	return out, mapSessionErr(err)
}

// connectionPolicyOf returns the whitelist and sensitive paths that apply
// to a session: its connection's, or the shared ad-hoc one.
func (s *Service) connectionPolicyOf(sess *session.Session) (model.ConnectionPolicy, error) {
	id := sess.ConnectionID()
	if id == "" {
		id = model.AdhocPolicyID
	}
	return s.store.GetConnectionPolicy(id)
}

// agentOperation applies the same ownership boundary to reads, waits and
// cancellation. Session scrollback is shared; operation records are grant-local.
func (s *Service) agentOperation(p *Principal, opID string) (*session.Session, model.Op, error) {
	sess, err := s.agentSession(p, "", model.CapObserve)
	if err != nil {
		return nil, model.Op{}, err
	}
	op, ok := sess.Op(opID)
	if !ok || op.GrantID != p.Grant.ID {
		return nil, model.Op{}, ErrNotFound
	}
	return sess, op, nil
}

func (s *Service) AgentOp(p Principal, opID string) (model.Op, error) {
	_, op, err := s.agentOperation(&p, opID)
	return op, err
}

type OpOutputResult struct {
	Data      string        `json:"data"`
	Truncated bool          `json:"truncated"`
	State     model.OpState `json:"state"`
	ExitCode  *int          `json:"exit_code,omitempty"`
}

// OpOutput returns the captured output of an exec op. The echoed command
// line is removed so agents see only what the command printed.
func (s *Service) OpOutput(sess *session.Session, opID string, strip bool) (OpOutputResult, error) {
	raw, op, ok := sess.OpOutput(opID)
	if !ok {
		return OpOutputResult{}, ErrNotFound
	}
	var txt string
	if strip {
		txt = term.StripANSI(raw)
	} else {
		txt = string(raw)
	}
	txt = dropEcho(txt, op.Command)
	return OpOutputResult{Data: txt, Truncated: op.Truncated, State: op.State, ExitCode: op.ExitCode}, nil
}

// dropEcho removes the first line if it is the terminal's echo of the command,
// plus any leading blank lines (zsh emits one when it leaves the prompt line).
func dropEcho(txt, command string) string {
	txt = strings.TrimLeft(txt, "\r\n")
	nl := strings.IndexAny(txt, "\r\n")
	if nl < 0 {
		if strings.Contains(txt, command) {
			return ""
		}
		return txt
	}
	first := txt[:nl]
	probe := command
	if len(probe) > 24 {
		probe = probe[:24]
	}
	if strings.Contains(first, probe) {
		rest := strings.TrimLeft(txt[nl:], "\r\n")
		// bash prints "bracketed paste off" right after the echoed line.
		rest = strings.TrimPrefix(rest, "\x1b[?2004l\r")
		return rest
	}
	return txt
}

func (s *Service) AgentOpOutput(p Principal, opID string, strip bool) (OpOutputResult, error) {
	sess, _, err := s.agentOperation(&p, opID)
	if err != nil {
		return OpOutputResult{}, err
	}
	return s.OpOutput(sess, opID, strip)
}

func (s *Service) AgentWaitOp(ctx context.Context, p Principal, opID string, timeout time.Duration) (model.Op, error) {
	sess, _, err := s.agentOperation(&p, opID)
	if err != nil {
		return model.Op{}, err
	}
	if timeout <= 0 || timeout > 10*time.Minute {
		timeout = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	op, err := sess.WaitOp(ctx, opID)
	return op, mapSessionErr(err)
}

func (s *Service) AgentCancelOp(p Principal, opID string) (model.Op, error) {
	sess, _, err := s.agentOperation(&p, opID)
	if err != nil {
		return model.Op{}, err
	}
	out, err := sess.Cancel(opID, p.Label())
	return out, mapSessionErr(err)
}

func (s *Service) AgentInterrupt(p Principal, id string) error {
	sess, err := s.agentSession(&p, id, model.CapExec)
	if err != nil {
		return err
	}
	v := sess.View()
	if v.Controller != model.ControlAgent {
		return &Error{Code: "human_in_control", Status: 409, Message: "当前由人类控制输入"}
	}
	return mapSessionErr(sess.Interrupt(p.Label()))
}

type InteractInput struct {
	Duration int    `json:"duration"`
	Reason   string `json:"reason"`
}

// AgentInteract asks to enter interactive mode. Policy decides allow/ask/deny
// for the *entry*; keystrokes inside the window are not individually reviewed.
func (s *Service) AgentInteract(p Principal, id string, in InteractInput) (model.Op, error) {
	sess, err := s.agentSession(&p, id, model.CapInteract)
	if err != nil {
		return model.Op{}, err
	}
	max := s.policy.Settings().MaxInteractiveSeconds
	if in.Duration <= 0 {
		in.Duration = 600
	}
	if max > 0 && in.Duration > max {
		in.Duration = max
	}
	dec := s.policy.Evaluate(policy.Input{Kind: model.OpInteract, Command: in.Reason, AgentName: p.Grant.AgentName, SessionID: sess.ID(), Grant: p.Grant})
	op := model.Op{
		ID: secret.RandomID("op_"), SessionID: sess.ID(), GrantID: p.Grant.ID, AgentName: p.Grant.AgentName, Kind: model.OpInteract,
		Message: in.Reason, Duration: in.Duration, Decision: &dec, CreatedAt: time.Now(),
	}
	switch dec.Action {
	case model.ActionAllow:
		op.State = model.OpQueued
	case model.ActionAsk:
		op.State = model.OpPendingApproval
	default:
		op.State = model.OpDenied
		op.Error = "policy: " + dec.Reason
	}
	out, err := sess.Submit(op)
	return out, mapSessionErr(err)
}

func (s *Service) AgentEndInteract(p Principal, id string) (model.Session, error) {
	sess, err := s.agentSession(&p, id, model.CapInteract)
	if err != nil {
		return model.Session{}, err
	}
	if sess.View().Mode == model.ModeInteractive {
		sess.SetMode(model.ModeCommand, 0, p.Label())
	}
	return agentView(sess.View()), nil
}

func (s *Service) AgentInput(p Principal, id string, data []byte) error {
	sess, err := s.agentSession(&p, id, model.CapInteract)
	if err != nil {
		return err
	}
	if len(data) == 0 {
		return nil
	}
	return mapSessionErr(sess.AgentInput(p.Label(), data))
}

type AssistInput struct {
	Message   string `json:"message"`
	Sensitive bool   `json:"sensitive"`
}

// AgentAssist asks the human to handle a manual step. The op waits until the
// human resolves it; the agent only ever learns "done".
func (s *Service) AgentAssist(p Principal, id string, in AssistInput) (model.Op, error) {
	sess, err := s.agentSession(&p, id, model.CapAssist)
	if err != nil {
		return model.Op{}, err
	}
	if strings.TrimSpace(in.Message) == "" {
		return model.Op{}, errf(400, "invalid", "message is required")
	}
	op := model.Op{
		ID: secret.RandomID("op_"), SessionID: sess.ID(), GrantID: p.Grant.ID, AgentName: p.Grant.AgentName, Kind: model.OpAssist,
		Message: in.Message, Sensitive: in.Sensitive, State: model.OpWaitingHuman, CreatedAt: time.Now(),
	}
	out, err := sess.Submit(op)
	return out, mapSessionErr(err)
}
