// Package session owns live terminal sessions: the PTY backend, the shared
// scrollback ring, input control ownership, operating modes, sensitive mode
// and the agent op queue. Everything that must be enforced "by the backend,
// not just the UI" (design §四) lives here; the service layer only decides
// policy and audits.
package session

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/self/shellgate/internal/model"
	"github.com/self/shellgate/internal/term"
)

// Errors returned to callers; the HTTP layer maps them to codes.
var (
	ErrNotRunning     = errors.New("session is not running")
	ErrHumanInControl = errors.New("human has taken control")
	ErrSensitive      = errors.New("session is in sensitive mode")
	ErrNotInteractive = errors.New("session is not in interactive mode")
	ErrOpNotFound     = errors.New("operation not found")
	ErrOpNotPending   = errors.New("operation is not pending")
	ErrNoGrant        = errors.New("no active grant to hand control to")
)

// Sink receives notifications. They are delivered while the session lock is
// held, so implementations must not block or call back into the session;
// everything they need is passed by value.
type Sink interface {
	SessionChanged(v model.Session)
	OpChanged(op model.Op)
	Audit(e model.AuditEvent)
}

type Limits struct {
	RingBytes     int
	OpOutputBytes int
}

type op struct {
	model.Op
	output []byte
	notify chan struct{} // closed & replaced on every change
	timer  *time.Timer
}

type Session struct {
	record         func(kind, source string, data []byte) error
	recordingError string
	mu             sync.Mutex

	id, name       string
	connID         string
	connName       string
	shellUser      string
	kind           model.SessionKind
	target         string
	state          model.SessionState
	lastErr        string
	createdAt      time.Time
	endedAt        *time.Time
	backend        term.Backend
	gen            int // bumps on every (re)attach; goroutines ignore stale generations
	ring           *term.Ring
	parser         term.MarkerParser
	cols, rows     int
	controller     model.Controller
	mode           model.Mode
	interactiveEnd time.Time
	sensitive      bool
	integration    string // pending | prompt | suffix
	ready          bool   // integration detection finished
	sawOutput      bool
	busy           bool
	graceUntil     time.Time // after a tagged completion in prompt mode: swallow one hook marker
	// Working directory reported by the prompt hook. cwdKnown is cleared
	// whenever something may have moved the shell since the last report (an
	// op started, a typed line), so a policy decision never relies on a stale
	// directory.
	cwd, home    string
	cwdKnown     bool
	startDir     string // first directory reported by this shell
	running      *op
	queue        []*op
	ops          map[string]*op
	order        []*op
	viewers      int
	agentViewers int
	humanSinks   map[chan []byte]struct{} // sensitive-mode output goes only here
	sink         Sink
	limits       Limits
	stateNotify  chan struct{}
	activeGrants func(sessionID string) int
	local        *model.LocalConfig
}

type Params struct {
	// Record is called synchronously under the session lock, before publishing output.
	Record                                 func(kind, source string, data []byte) error
	ID, Name, ConnectionID, ConnectionName string
	ShellUser                              string
	Kind                                   model.SessionKind
	Local                                  *model.LocalConfig // ad-hoc local shell settings, reused on reconnect
	Cols, Rows                             int
	Limits                                 Limits
	Sink                                   Sink
	ActiveGrants                           func(sessionID string) int
	Restored                               *model.Session
}

func New(p Params) *Session {
	if p.Cols <= 0 {
		p.Cols = 120
	}
	if p.Rows <= 0 {
		p.Rows = 36
	}
	if p.Limits.RingBytes <= 0 {
		p.Limits.RingBytes = 1 << 20
	}
	if p.Limits.OpOutputBytes <= 0 {
		p.Limits.OpOutputBytes = 256 << 10
	}
	s := &Session{
		record: p.Record,
		id:     p.ID, name: p.Name, connID: p.ConnectionID, connName: p.ConnectionName, shellUser: p.ShellUser, kind: p.Kind,
		state: model.SessionStarting, createdAt: time.Now(), ring: term.NewRing(p.Limits.RingBytes),
		cols: p.Cols, rows: p.Rows, controller: model.ControlHuman, mode: model.ModeCommand, integration: "pending",
		ops: map[string]*op{}, humanSinks: map[chan []byte]struct{}{}, sink: p.Sink, limits: p.Limits,
		stateNotify: make(chan struct{}), activeGrants: p.ActiveGrants, local: p.Local,
	}
	if v := p.Restored; v != nil {
		s.state, s.target, s.createdAt, s.endedAt = v.State, v.Target, v.CreatedAt, v.EndedAt
		s.recordingError = v.RecordingError
		if v.Controller == model.ControlAgent {
			s.controller = model.ControlAgent
		}
	}
	return s
}

// ConnectionID is the saved connection the session was opened from; empty
// for ad-hoc local shells.
func (s *Session) ConnectionID() string { return s.connID }

// LocalConfig returns the shell settings an ad-hoc local session was started with.
func (s *Session) LocalConfig() *model.LocalConfig { return s.local }

func (s *Session) ID() string { return s.id }

// ---- views ----

func (s *Session) View() model.Session {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.viewLocked()
}

func (s *Session) viewLocked() model.Session {
	v := model.Session{
		ID: s.id, Name: s.name, ConnectionID: s.connID, ConnectionName: s.connName, ShellUser: s.shellUser, Kind: s.kind, Target: s.target,
		State: s.state, Error: s.lastErr, RecordingError: s.recordingError, Controller: s.controller, Mode: s.mode, Sensitive: s.sensitive, Busy: s.busy,
		QueuedOps: len(s.queue), Integration: s.integration, Cols: s.cols, Rows: s.rows, Viewers: s.viewers,
		AgentViewers: s.agentViewers, CreatedAt: s.createdAt, EndedAt: s.endedAt, Cwd: s.cwd, StartDir: s.startDir, Home: s.home,
	}
	if s.mode == model.ModeInteractive && !s.interactiveEnd.IsZero() {
		t := s.interactiveEnd
		v.InteractiveUntil = &t
	}
	if s.running != nil {
		v.RunningOp = s.running.ID
	}
	for _, o := range s.order {
		switch o.State {
		case model.OpPendingApproval:
			v.PendingApprovals++
		case model.OpWaitingHuman:
			v.WaitingHuman++
		}
	}
	if s.activeGrants != nil {
		v.ActiveGrants = s.activeGrants(s.id)
	}
	return v
}

func (s *Session) changed() { // call with lock held
	close(s.stateNotify)
	s.stateNotify = make(chan struct{})
	if s.sink != nil {
		s.sink.SessionChanged(s.viewLocked())
	}
}

func (s *Session) opChanged(o *op) { // lock held
	close(o.notify)
	o.notify = make(chan struct{})
	if s.sink != nil {
		s.sink.OpChanged(o.Op)
	}
}

func (s *Session) audit(typ, agent, opID string, detail map[string]any) {
	if s.sink != nil {
		s.sink.Audit(model.AuditEvent{TS: time.Now(), Type: typ, SessionID: s.id, Agent: agent, OpID: opID, Detail: detail})
	}
}

// StateChanged returns a channel closed on the next state change.
func (s *Session) StateChanged() <-chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stateNotify
}

func (s *Session) Ring() *term.Ring { return s.ring }

// ---- lifecycle ----

// Attach starts serving a backend (first start or reconnect).
func (s *Session) Attach(b term.Backend) bool {
	s.mu.Lock()
	if s.state != model.SessionStarting {
		s.mu.Unlock()
		_ = b.Close()
		return false
	}
	s.gen++
	gen := s.gen
	reconnect := s.target != ""
	s.backend = b
	s.target = b.Describe()
	s.state = model.SessionRunning
	s.endedAt = nil
	s.lastErr = ""
	s.parser = term.MarkerParser{}
	s.integration = "pending"
	s.ready, s.sawOutput, s.busy = false, false, false
	s.cwd, s.home, s.cwdKnown, s.startDir = "", "", false, ""
	s.running = nil
	s.mode = model.ModeCommand
	_ = b.Resize(s.cols, s.rows)
	if reconnect {
		s.outputLocked([]byte("\r\n\x1b[33m[ShellGate] 已重新连接，这是一个新的 shell，之前的进程状态不会恢复。\x1b[0m\r\n"))
	}
	s.changed()
	s.mu.Unlock()
	s.audit("session.attach", "human", "", map[string]any{"target": b.Describe(), "reconnect": reconnect})

	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		s.readLoop(b, gen)
	}()
	go func() {
		err := b.Wait()
		// Process exit can arrive before the PTY/SSH reader drains its final
		// bytes. Keep reading to EOF (or an explicit disconnect/terminate),
		// including output from descendants still holding the PTY open.
		<-readDone
		s.backendEnded(gen, err)
	}()
	return true
}

// BeginReconnect reserves a disconnected session before dialing. Only a
// human may resume a deliberately terminated session, starting in control.
func (s *Session) BeginReconnect(human bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state != model.SessionDisconnected && !(human && s.state == model.SessionTerminated) {
		return ErrNotRunning
	}
	if s.state == model.SessionTerminated {
		s.controller = model.ControlHuman
	}
	s.state = model.SessionStarting
	s.changed()
	return nil
}

func (s *Session) readLoop(b term.Backend, gen int) {
	buf := make([]byte, 32*1024)
	for {
		n, err := b.Read(buf)
		if n > 0 {
			s.handleOutput(gen, buf[:n])
		}
		if err != nil {
			s.backendEnded(gen, nil)
			return
		}
	}
}

func (s *Session) handleOutput(gen int, chunk []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.gen != gen {
		return
	}
	if !s.sawOutput && len(chunk) > 0 {
		s.sawOutput = true
		// The shell has printed its first prompt: install the integration
		// hook now (so it is echoed once) and start the detection timer. The
		// typed line stays visible on purpose; a notice explains it.
		s.outputLocked([]byte("\x1b[36m[ShellGate] 正在安装 shell 钩子（用于检测命令何时结束及其退出码），下一行是自动输入的：\x1b[0m\r\n"))
		if s.backend != nil {
			_, _ = s.backend.Write([]byte(term.IntegrationScript))
		}
		go s.integrationTimeout(gen)
	}
	for _, seg := range s.parser.Feed(chunk) {
		if seg.Cwd != nil {
			s.onCwd(*seg.Cwd)
			continue
		}
		if seg.Marker != nil {
			s.onMarker(*seg.Marker)
			continue
		}
		if s.sensitive {
			for ch := range s.humanSinks {
				select {
				case ch <- seg.Data:
				default:
				}
			}
			continue
		}
		s.outputLocked(seg.Data)
		if s.running != nil {
			s.capture(s.running, seg.Data)
		}
	}
}

// outputLocked persists already-filtered PTY bytes and safe status banners.
func (s *Session) outputLocked(data []byte) {
	s.saveRecordLocked("output", "shell", data)
	s.ring.Write(data)
}

func (s *Session) recordLocked(kind, source string, data []byte) {
	if !s.sensitive {
		s.saveRecordLocked(kind, source, data)
	}
}

func (s *Session) saveRecordLocked(kind, source string, data []byte) {
	if s.record == nil || len(data) == 0 {
		return
	}
	if err := s.record(kind, source, data); err != nil && s.recordingError == "" {
		// Keep the live display usable, but make any incomplete archive explicit.
		s.recordingError = "会话记录写入失败，部分内容可能未保存，请检查服务器存储。"
		s.audit("session.recording_error", "system", "", nil)
		s.changed()
	}
}

func (s *Session) capture(o *op, b []byte) {
	room := s.limits.OpOutputBytes - len(o.output)
	if room > 0 {
		if len(b) > room {
			b = b[:room]
			o.Truncated = true
		}
		o.output = append(o.output, b...)
	} else {
		o.Truncated = true
	}
	o.OutputLen += len(b)
}

func (s *Session) integrationTimeout(gen int) {
	time.Sleep(5 * time.Second)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.gen != gen || s.ready || s.state != model.SessionRunning {
		return
	}
	s.ready = true
	s.integration = "suffix"
	s.outputLocked([]byte("\r\n\x1b[36m[ShellGate] 未检测到 shell 钩子（bash/zsh 之外的 shell），改为在每条命令后附加完成标记。\x1b[0m\r\n"))
	s.changed()
	s.dispatchLocked()
}

// onCwd records the prompt hook's directory report (lock held). The hook
// prints it right before its completion marker, so the directory is current
// when the next op is dispatched.
func (s *Session) onCwd(r term.CwdReport) {
	if r.Dir == "" {
		return
	}
	changed := s.cwd != r.Dir || s.startDir == ""
	s.cwd, s.home, s.cwdKnown = r.Dir, r.Home, true
	if s.startDir == "" {
		s.startDir = r.Dir
	}
	if changed {
		s.changed()
	}
}

// PolicyState is what the policy needs to know about the shell when it
// decides an exec op.
type PolicyState struct {
	Cwd  string // empty when unknown
	Home string
}

// policyStateLocked returns the directory a newly submitted op will start
// in. It is only known when the shell is idle at a prompt that reported it:
// with a command running or ops queued ahead, the op runs wherever those
// leave the shell.
func (s *Session) policyStateLocked() PolicyState {
	st := PolicyState{Home: s.home}
	if s.cwdKnown && s.running == nil && len(s.queue) == 0 && !s.busy {
		st.Cwd = s.cwd
	}
	return st
}

// onMarker handles one completion marker (lock held).
func (s *Session) onMarker(m term.Marker) {
	if !s.ready {
		s.ready = true
		s.integration = "prompt"
		s.busy = false
		s.outputLocked([]byte("\x1b[36m[ShellGate] shell 钩子已就绪，Agent 提交的命令会被跟踪完成状态。\x1b[0m\r\n"))
		s.changed()
		s.dispatchLocked()
		return
	}
	r := s.running
	switch {
	case r == nil:
		// A prompt hook fired for a human command or after a tagged
		// completion: the shell is idle again.
		if m.Tag == "" && time.Now().Before(s.graceUntil) {
			s.graceUntil = time.Time{}
		}
		if s.busy {
			s.busy = false
			s.changed()
		}
		s.dispatchLocked()
	case r.Marker == model.MarkerSuffix && m.Tag != r.ID:
		// Untagged marker while a suffix op runs: ignore (hook of a nested
		// shell cannot exist; an outer-shell hook is handled by grace).
	case r.Marker != model.MarkerSuffix && m.Tag != "":
		// Tagged marker for a hook-tracked op: not ours.
	default:
		if m.Tag != "" && s.integration == "prompt" {
			s.graceUntil = time.Now().Add(400 * time.Millisecond)
		}
		s.finishLocked(r, m.Exit)
		s.dispatchLocked()
	}
}

func (s *Session) finishLocked(o *op, exit int) {
	if o.timer != nil {
		o.timer.Stop()
	}
	now := time.Now()
	o.FinishedAt = &now
	code := exit
	o.ExitCode = &code
	if exit == 0 {
		o.State = model.OpCompleted
	} else {
		o.State = model.OpFailed
	}
	s.running = nil
	s.busy = false
	s.opChanged(o)
	s.changed()
	s.audit("op.finish", agentLabel(o), o.ID, map[string]any{"state": o.State, "exit_code": exit, "output_len": o.OutputLen, "truncated": o.Truncated})
}

func agentLabel(o *op) string { return o.GrantID + "/" + o.AgentName }

func (s *Session) backendEnded(gen int, err error) {
	s.mu.Lock()
	if s.gen != gen || s.backend == nil {
		s.mu.Unlock()
		return
	}
	b := s.backend
	s.backend = nil
	s.mu.Unlock()
	_ = b.Close()
	s.mu.Lock()
	if s.gen != gen {
		s.mu.Unlock()
		return
	}
	if s.state != model.SessionTerminated {
		s.state = model.SessionDisconnected
		if err != nil {
			s.lastErr = err.Error()
		} else {
			s.lastErr = "shell exited"
		}
		s.outputLocked([]byte(fmt.Sprintf("\r\n\x1b[31m[ShellGate] 连接已断开：%s\x1b[0m\r\n", s.lastErr)))
	}
	s.busy = false
	if s.running != nil {
		s.abandonLocked(s.running, model.OpUnknown, "session disconnected before completion was confirmed")
		s.running = nil
	}
	s.cancelQueueLocked("session disconnected")
	s.sensitive = false
	s.mode = model.ModeCommand
	s.changed()
	reason, state := s.lastErr, s.state
	s.mu.Unlock()
	s.audit("session.disconnect", "system", "", map[string]any{"reason": reason, "state": state})
}

func (s *Session) abandonLocked(o *op, st model.OpState, reason string) {
	if o.timer != nil {
		o.timer.Stop()
	}
	now := time.Now()
	o.FinishedAt = &now
	o.State = st
	o.Error = reason
	s.opChanged(o)
	s.audit("op.finish", agentLabel(o), o.ID, map[string]any{"state": st, "reason": reason})
}

func (s *Session) cancelQueueLocked(reason string) {
	for _, o := range s.queue {
		s.abandonLocked(o, model.OpCancelled, reason)
	}
	s.queue = nil
}

// Fail marks a session whose backend never came up (connect error) as
// disconnected so the user can retry with other credentials or terminate it.
func (s *Session) Fail(reason string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.backend != nil || s.state == model.SessionTerminated {
		return
	}
	s.state = model.SessionDisconnected
	s.lastErr = reason
	s.outputLocked([]byte(fmt.Sprintf("\r\n\x1b[31m[ShellGate] 连接失败：%s\x1b[0m\r\n", reason)))
	s.changed()
}

// Disconnect closes the backend for a service shutdown, retaining the session
// and control ownership so the next process can reconnect it.
func (s *Session) Disconnect() { s.stop(false) }

// Terminate stops the session until a human explicitly reconnects it.
func (s *Session) Terminate() { s.stop(true) }

func (s *Session) stop(terminate bool) {
	s.mu.Lock()
	if s.state == model.SessionTerminated {
		s.mu.Unlock()
		return
	}
	reason := "server stopped"
	s.state = model.SessionDisconnected
	s.endedAt = nil
	if terminate {
		reason = "session terminated"
		s.state = model.SessionTerminated
		now := time.Now()
		s.endedAt = &now
	}
	b := s.backend
	s.backend = nil
	s.gen++
	if s.running != nil {
		s.abandonLocked(s.running, model.OpUnknown, reason)
		s.running = nil
	}
	s.cancelQueueLocked(reason)
	for _, o := range s.order {
		if o.State == model.OpPendingApproval || o.State == model.OpWaitingHuman {
			s.abandonLocked(o, model.OpCancelled, reason)
		}
	}
	if s.sensitive {
		s.controller = model.ControlHuman
	}
	s.sensitive = false
	s.mode = model.ModeCommand
	s.busy = false
	if terminate {
		s.outputLocked([]byte("\r\n\x1b[31m[ShellGate] 会话已终止。\x1b[0m\r\n"))
	}
	s.changed()
	s.mu.Unlock()
	if b != nil {
		_ = b.Close()
	}
	if terminate {
		s.audit("session.terminate", "human", "", nil)
	} else {
		s.audit("session.disconnect", "system", "", map[string]any{"reason": reason})
	}
}

func (s *Session) Rename(name string) {
	s.mu.Lock()
	s.name = name
	s.changed()
	s.mu.Unlock()
}

func (s *Session) Resize(cols, rows int) {
	if cols < 10 || rows < 3 || cols > 500 || rows > 300 {
		return
	}
	s.mu.Lock()
	s.cols, s.rows = cols, rows
	b := s.backend
	s.mu.Unlock()
	if b != nil {
		_ = b.Resize(cols, rows)
	}
}

// ---- viewers ----

func (s *Session) AddViewer(human bool) {
	s.mu.Lock()
	if human {
		s.viewers++
	} else {
		s.agentViewers++
	}
	s.changed()
	s.mu.Unlock()
}

func (s *Session) RemoveViewer(human bool) {
	s.mu.Lock()
	if human {
		s.viewers--
	} else {
		s.agentViewers--
	}
	s.changed()
	s.mu.Unlock()
}

// AddHumanSink registers a channel that receives output during sensitive mode
// (the only path such output takes).
func (s *Session) AddHumanSink(ch chan []byte) {
	s.mu.Lock()
	s.humanSinks[ch] = struct{}{}
	s.mu.Unlock()
}

func (s *Session) RemoveHumanSink(ch chan []byte) {
	s.mu.Lock()
	delete(s.humanSinks, ch)
	s.mu.Unlock()
}

// ---- input & control ----

func (s *Session) HumanInput(data []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state != model.SessionRunning || s.backend == nil {
		return ErrNotRunning
	}
	if s.controller != model.ControlHuman {
		return ErrHumanInControl // reused: "not your turn"; callers phrase it
	}
	s.noteInputLocked(data)
	n, err := s.backend.Write(data)
	s.recordLocked("input", "human", data[:n])
	return err
}

// noteInputLocked forgets the reported directory once a typed line may run
// a command (it could be a cd); the next prompt reports it again.
func (s *Session) noteInputLocked(data []byte) {
	for _, b := range data {
		if b == '\r' || b == '\n' {
			s.cwdKnown = false
			return
		}
	}
}

// AgentInput is raw input in interactive mode.
func (s *Session) AgentInput(agent string, data []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.agentMayActLocked(); err != nil {
		return err
	}
	if s.mode != model.ModeInteractive || time.Now().After(s.interactiveEnd) {
		return ErrNotInteractive
	}
	s.noteInputLocked(data)
	n, err := s.backend.Write(data)
	s.recordLocked("input", "agent", data[:n])
	if err == nil {
		preview := string(data)
		if len(preview) > 120 {
			preview = preview[:120] + "…"
		}
		s.audit("input", agent, "", map[string]any{"bytes": len(data), "preview": preview})
	}
	return err
}

func (s *Session) agentMayActLocked() error {
	if s.state != model.SessionRunning || s.backend == nil {
		return ErrNotRunning
	}
	if s.sensitive {
		return ErrSensitive
	}
	if s.controller != model.ControlAgent {
		return ErrHumanInControl
	}
	return nil
}

// Interrupt sends ETX (Ctrl-C) to the foreground program.
func (s *Session) Interrupt(actor string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state != model.SessionRunning || s.backend == nil {
		return ErrNotRunning
	}
	if actor != "human" && s.sensitive {
		return ErrSensitive
	}
	n, err := s.backend.Write([]byte{0x03})
	if n > 0 {
		s.recordLocked("input", actor, []byte{0x03})
	}
	s.audit("interrupt", actor, "", nil)
	return err
}

// SetController switches input ownership. Taking control cancels queued and
// pending agent ops; the running command keeps running (the human may Ctrl-C it).
func (s *Session) SetController(c model.Controller) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if c == model.ControlAgent {
		if s.sensitive {
			return ErrSensitive
		}
		if s.activeGrants != nil && s.activeGrants(s.id) == 0 {
			return ErrNoGrant
		}
	}
	if s.controller == c {
		return nil
	}
	s.controller = c
	if c == model.ControlHuman {
		s.cancelQueueLocked("human took control")
		for _, o := range s.order {
			if o.State == model.OpPendingApproval {
				s.abandonLocked(o, model.OpCancelled, "human took control")
			}
		}
	}
	s.changed()
	s.audit("control."+string(c), "human", "", nil)
	if c == model.ControlAgent {
		s.dispatchLocked()
	}
	return nil
}

// SetSensitive toggles sensitive mode. Entering also gives the human control.
func (s *Session) SetSensitive(on bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sensitive == on {
		return
	}
	s.sensitive = on
	if on {
		s.controller = model.ControlHuman
		s.cancelQueueLocked("sensitive mode entered")
		s.outputLocked([]byte("\r\n\x1b[35m[ShellGate] 进入敏感输入模式：此后的输入输出不会被记录或转发给 Agent。\x1b[0m\r\n"))
		s.audit("sensitive.enter", "human", "", nil)
	} else {
		s.outputLocked([]byte("\r\n\x1b[35m[ShellGate] 敏感输入模式结束。\x1b[0m\r\n"))
		s.audit("sensitive.exit", "human", "", nil)
	}
	s.changed()
}

// SetMode switches command/interactive mode (human-initiated or approved).
func (s *Session) SetMode(m model.Mode, d time.Duration, actor string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.setModeLocked(m, d, actor)
}

func (s *Session) setModeLocked(m model.Mode, d time.Duration, actor string) {
	s.mode = m
	if m == model.ModeInteractive {
		if d <= 0 {
			d = 10 * time.Minute
		}
		s.interactiveEnd = time.Now().Add(d)
		gen := s.gen
		end := s.interactiveEnd
		time.AfterFunc(d+50*time.Millisecond, func() { s.expireInteractive(gen, end) })
	} else {
		s.interactiveEnd = time.Time{}
	}
	s.changed()
	s.audit("mode."+string(m), actor, "", map[string]any{"seconds": int(d.Seconds())})
}

func (s *Session) expireInteractive(gen int, end time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.gen != gen || s.mode != model.ModeInteractive || !s.interactiveEnd.Equal(end) {
		return
	}
	s.mode = model.ModeCommand
	s.interactiveEnd = time.Time{}
	s.changed()
	s.audit("mode.command", "system", "", map[string]any{"reason": "interactive window expired"})
	s.dispatchLocked()
}

// ---- ops ----

// Submit registers an op whose initial state was decided by the caller
// (pending_approval, queued, waiting_human or denied) and dispatches it.
func (s *Session) Submit(o model.Op) (model.Op, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkSubmitLocked(o); err != nil {
		return o, err
	}
	return s.submitLocked(o), nil
}

// SubmitExec registers an exec op whose decision decide makes while the
// session lock is held. The directory and queue it sees are therefore the
// ones the op is queued behind: no other op or typed line can move the shell
// between the decision and the submission. decide must not call back into
// the session.
func (s *Session) SubmitExec(o model.Op, decide func(PolicyState) model.Decision) (model.Op, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkSubmitLocked(o); err != nil {
		return o, err
	}
	dec := decide(s.policyStateLocked())
	o.Decision = &dec
	switch dec.Action {
	case model.ActionAllow:
		o.State = model.OpQueued
	case model.ActionAsk:
		o.State = model.OpPendingApproval
	default:
		o.State = model.OpDenied
		o.Error = "policy: " + dec.Reason
	}
	return s.submitLocked(o), nil
}

func (s *Session) checkSubmitLocked(o model.Op) error {
	if o.Kind == model.OpExec {
		// The text is typed into the line editor: reject anything it or the
		// shell would rewrite, so what runs is what was judged.
		if err := term.CheckCommandText(o.Command); err != nil {
			return err
		}
	}
	if o.Kind != model.OpAssist {
		if s.state != model.SessionRunning {
			return ErrNotRunning
		}
		if s.sensitive {
			return ErrSensitive
		}
		if s.controller != model.ControlAgent {
			return ErrHumanInControl
		}
	}
	return nil
}

func (s *Session) submitLocked(o model.Op) model.Op {
	x := &op{Op: o, notify: make(chan struct{})}
	if x.CreatedAt.IsZero() {
		x.CreatedAt = time.Now()
	}
	s.ops[x.ID] = x
	s.order = append(s.order, x)
	if len(s.order) > 500 { // keep memory bounded; history lives in the store
		drop := s.order[0]
		if drop.State.Terminal() {
			delete(s.ops, drop.ID)
			s.order = s.order[1:]
		}
	}
	s.audit("op.submit", agentLabel(x), x.ID, map[string]any{"kind": x.Kind, "command": x.Command, "message": x.Message, "state": x.State, "decision": x.Decision})
	switch x.State {
	case model.OpQueued:
		if x.Kind == model.OpInteract {
			s.enterInteractiveLocked(x)
		} else {
			s.queue = append(s.queue, x)
			s.dispatchLocked()
		}
	case model.OpDenied:
		now := time.Now()
		x.FinishedAt = &now
	}
	s.opChanged(x)
	s.changed()
	return x.Op
}

func (s *Session) enterInteractiveLocked(x *op) {
	d := time.Duration(x.Duration) * time.Second
	s.setModeLocked(model.ModeInteractive, d, agentLabel(x))
	now := time.Now()
	x.StartedAt, x.FinishedAt = &now, &now
	x.State = model.OpCompleted
	s.opChanged(x)
}

func (s *Session) dispatchLocked() {
	if s.running != nil || s.busy || !s.ready || s.state != model.SessionRunning || s.backend == nil ||
		s.controller != model.ControlAgent || s.sensitive || len(s.queue) == 0 {
		return
	}
	if !s.graceUntil.IsZero() && time.Now().Before(s.graceUntil) {
		wait := time.Until(s.graceUntil)
		gen := s.gen
		time.AfterFunc(wait, func() {
			s.mu.Lock()
			if s.gen == gen {
				s.graceUntil = time.Time{}
				s.dispatchLocked()
			}
			s.mu.Unlock()
		})
		return
	}
	x := s.queue[0]
	if x.Decision != nil && x.Decision.Cwd != "" {
		// The op was judged in Decision.Cwd. Until the prompt reports where
		// the shell is (a typed line may still be running), wait; if it is
		// elsewhere now (a cd ran while the op waited for approval or
		// behind other ops), the judgment no longer holds: cancel it rather
		// than re-judge or run it, and let the agent submit it again.
		if !s.cwdKnown {
			return
		}
		if s.cwd != x.Decision.Cwd {
			s.queue = s.queue[1:]
			s.abandonLocked(x, model.OpCancelled, fmt.Sprintf("目录已从 %s 变为 %s，原审核结果不再适用，请重新提交", x.Decision.Cwd, s.cwd))
			s.changed()
			s.dispatchLocked()
			return
		}
	}
	s.queue = s.queue[1:]
	now := time.Now()
	x.StartedAt = &now
	x.State = model.OpRunning
	s.running = x
	s.busy = true
	s.cwdKnown = false // the command may change directory
	line := x.Command
	if x.Marker == model.MarkerSuffix || s.integration == "suffix" {
		x.Marker = model.MarkerSuffix
		line += term.Suffix(x.ID)
	} else {
		x.Marker = model.MarkerAuto
	}
	data := []byte(line + "\n")
	n, err := s.backend.Write(data)
	s.recordLocked("input", "agent", data[:n])
	if err != nil {
		s.abandonLocked(x, model.OpFailed, "write to terminal failed: "+err.Error())
		s.running = nil
		s.busy = false
		return
	}
	if x.Timeout > 0 {
		gen := s.gen
		id := x.ID
		x.timer = time.AfterFunc(time.Duration(x.Timeout)*time.Second, func() { s.opTimeout(gen, id) })
	}
	s.opChanged(x)
	s.changed()
	s.audit("op.start", agentLabel(x), x.ID, map[string]any{"marker": x.Marker})
}

func (s *Session) opTimeout(gen int, id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.gen != gen || s.running == nil || s.running.ID != id {
		return
	}
	x := s.running
	// The command may still be running: keep the shell marked busy until a
	// prompt comes back, but stop attributing output to this op.
	s.abandonLocked(x, model.OpUnknown, "timeout: completion was not confirmed")
	s.running = nil
	s.changed()
}

func (s *Session) Approve(id string) (model.Op, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	x, ok := s.ops[id]
	if !ok {
		return model.Op{}, ErrOpNotFound
	}
	if x.State != model.OpPendingApproval {
		return x.Op, ErrOpNotPending
	}
	if x.Decision != nil {
		x.Decision = &model.Decision{Action: model.ActionAllow, RuleID: x.Decision.RuleID, Reason: "人工批准：" + x.Decision.Reason, Source: "approval",
			Category: x.Decision.Category, Cwd: x.Decision.Cwd}
	}
	s.audit("op.approve", "human", x.ID, map[string]any{"kind": x.Kind, "command": x.Command})
	if s.state != model.SessionRunning || s.controller != model.ControlAgent || s.sensitive {
		s.abandonLocked(x, model.OpCancelled, "approved but the agent no longer controls the session")
		return x.Op, nil
	}
	x.State = model.OpQueued
	if x.Kind == model.OpInteract {
		s.enterInteractiveLocked(x)
	} else {
		s.queue = append(s.queue, x)
		s.opChanged(x)
		s.dispatchLocked()
	}
	s.changed()
	return x.Op, nil
}

func (s *Session) Deny(id, reason string) (model.Op, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	x, ok := s.ops[id]
	if !ok {
		return model.Op{}, ErrOpNotFound
	}
	if x.State != model.OpPendingApproval {
		return x.Op, ErrOpNotPending
	}
	if reason == "" {
		reason = "人工拒绝"
	}
	x.Decision = &model.Decision{Action: model.ActionDeny, Reason: reason, Source: "approval"}
	s.abandonLocked(x, model.OpDenied, reason)
	s.changed()
	return x.Op, nil
}

// Cancel withdraws a pending, queued or waiting op. Running commands cannot be
// cancelled (use Interrupt).
func (s *Session) Cancel(id, actor string) (model.Op, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	x, ok := s.ops[id]
	if !ok {
		return model.Op{}, ErrOpNotFound
	}
	switch x.State {
	case model.OpPendingApproval, model.OpWaitingHuman:
	case model.OpQueued:
		for i, q := range s.queue {
			if q == x {
				s.queue = append(s.queue[:i], s.queue[i+1:]...)
				break
			}
		}
	default:
		return x.Op, ErrOpNotPending
	}
	s.abandonLocked(x, model.OpCancelled, "cancelled by "+actor)
	s.changed()
	return x.Op, nil
}

// Resolve completes an assist request: the human did the manual step.
func (s *Session) Resolve(id, note string) (model.Op, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	x, ok := s.ops[id]
	if !ok {
		return model.Op{}, ErrOpNotFound
	}
	if x.State != model.OpWaitingHuman {
		return x.Op, ErrOpNotPending
	}
	now := time.Now()
	x.FinishedAt = &now
	x.State = model.OpCompleted
	x.Error = ""
	if note != "" {
		x.Message = x.Message + "\n— " + note
	}
	if x.Sensitive && s.sensitive {
		s.sensitive = false
		s.outputLocked([]byte("\r\n\x1b[35m[ShellGate] 敏感输入模式结束。\x1b[0m\r\n"))
		s.audit("sensitive.exit", "human", "", nil)
	}
	s.opChanged(x)
	s.changed()
	s.audit("assist.resolve", "human", x.ID, map[string]any{"note": note})
	return x.Op, nil
}

func (s *Session) Op(id string) (model.Op, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	x, ok := s.ops[id]
	if !ok {
		return model.Op{}, false
	}
	return x.Op, true
}

func (s *Session) OpOutput(id string) ([]byte, model.Op, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	x, ok := s.ops[id]
	if !ok {
		return nil, model.Op{}, false
	}
	return append([]byte(nil), x.output...), x.Op, true
}

// Ops lists ops newest first.
func (s *Session) Ops(limit int) []model.Op {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]model.Op, 0, len(s.order))
	for i := len(s.order) - 1; i >= 0 && (limit <= 0 || len(out) < limit); i-- {
		out = append(out, s.order[i].Op)
	}
	return out
}

// WaitOp blocks until the op is terminal or waiting for a human, or ctx ends.
func (s *Session) WaitOp(ctx context.Context, id string) (model.Op, error) {
	for {
		s.mu.Lock()
		x, ok := s.ops[id]
		if !ok {
			s.mu.Unlock()
			return model.Op{}, ErrOpNotFound
		}
		cur := x.Op
		ch := x.notify
		s.mu.Unlock()
		if cur.State.Terminal() || cur.State == model.OpWaitingHuman {
			return cur, nil
		}
		select {
		case <-ch:
		case <-ctx.Done():
			return cur, nil
		}
	}
}

// CancelGrantOps withdraws every non-final op of a grant (on revoke).
func (s *Session) CancelGrantOps(grantID, reason string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, x := range s.order {
		if x.GrantID != grantID || x.State.Terminal() || x.State == model.OpRunning {
			continue
		}
		if x.State == model.OpQueued {
			for i, q := range s.queue {
				if q == x {
					s.queue = append(s.queue[:i], s.queue[i+1:]...)
					break
				}
			}
		}
		s.abandonLocked(x, model.OpCancelled, reason)
	}
	s.changed()
}

// Snapshot of fields the service needs without a full view.
func (s *Session) State() model.SessionState {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state
}
