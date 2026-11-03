package service

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/self/shellgate/internal/config"
	"github.com/self/shellgate/internal/model"
	"github.com/self/shellgate/internal/policy"
	"github.com/self/shellgate/internal/secret"
	"github.com/self/shellgate/internal/session"
	"github.com/self/shellgate/internal/store"
)

func reconnectService(t *testing.T, dir string) *Service {
	t.Helper()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	box, err := secret.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.MarkSessionsDisconnected(); err != nil {
		t.Fatal(err)
	}
	eng, err := policy.New(model.CommandPolicy{}, nil, model.DefaultSettings())
	if err != nil {
		t.Fatal(err)
	}
	s := &Service{
		cfg: config.Config{DataDir: dir, PublicURL: "http://localhost"}, store: st, box: box, policy: eng,
		logger: slog.New(slog.NewTextHandler(io.Discard, nil)), sessions: map[string]*session.Session{},
		attempts: map[string]*attempt{}, subs: map[chan Event]struct{}{}, startDirs: map[string]string{}, work: make(chan func(), 8192),
	}
	go s.worker()
	t.Cleanup(func() {
		for _, sess := range s.sessions {
			sess.Terminate()
		}
		done := make(chan struct{})
		s.work <- func() { close(done) }
		<-done
		close(s.work)
	})
	return s
}

func reconnectGrant(t *testing.T, s *Service, dir string) (model.Session, GrantResult) {
	t.Helper()
	v, err := s.OpenLocal(OpenInput{Name: "persistent", Local: &model.LocalConfig{Shell: "/bin/bash", Dir: dir, Env: map[string]string{"RECONNECT_SETTING": "saved"}}, Cols: 91, Rows: 27})
	if err != nil {
		t.Fatal(err)
	}
	g, err := s.CreateGrant(GrantInput{SessionID: v.ID, ExpiresIn: 3600, ExecutionMode: model.ExecutionAllow})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetController(v.ID, model.ControlAgent); err != nil {
		t.Fatal(err)
	}
	return v, g
}

func waitSessionState(t *testing.T, sess *session.Session, want model.SessionState) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		changed := sess.StateChanged()
		if sess.State() == want {
			return
		}
		select {
		case <-changed:
		case <-time.After(time.Until(deadline)):
			t.Fatalf("session state = %s, want %s", sess.State(), want)
		}
	}
}

func disconnectShell(t *testing.T, s *Service, v model.Session, g GrantResult) {
	t.Helper()
	sess, err := s.Session(v.ID)
	if err != nil {
		t.Fatal(err)
	}
	// Exiting the shell disconnects it without a human termination.
	if sess.View().Controller == model.ControlHuman {
		if err := s.HumanInput(v.ID, []byte("exit\r")); err != nil {
			t.Fatal(err)
		}
	} else {
		p, err := s.AuthenticateAgent(g.Token)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.AgentExec(p, v.ID, ExecInput{Command: "exit"}); err != nil {
			t.Fatal(err)
		}
	}
	waitSessionState(t, sess, model.SessionDisconnected)
}

func requireServiceCode(t *testing.T, err error, code string) {
	t.Helper()
	var e *Error
	if !errors.As(err, &e) || e.Code != code {
		t.Fatalf("error = %v, want %s", err, code)
	}
}

func TestGrantSurvivesDisconnectAndConcurrentReconnect(t *testing.T) {
	dir := t.TempDir()
	s := reconnectService(t, dir)
	v, g := reconnectGrant(t, s, dir)
	// Read output is enough to trigger reconnection; no separate CLI step.
	disconnectShell(t, s, v, g)
	var wg sync.WaitGroup
	for range 12 {
		wg.Go(func() {
			p, err := s.AuthenticateAgent(g.Token)
			if err != nil {
				t.Error(err)
				return
			}
			me, err := s.AgentMe(p)
			if err != nil {
				t.Error(err)
				return
			}
			if me.Session.ID != v.ID || me.Session.State != model.SessionRunning || me.Grant.Status != "active" || !me.Grant.ExpiresAt.Equal(*g.Grant.ExpiresAt) {
				t.Errorf("reconnected session/grant = %+v / %+v", me.Session, me.Grant)
			}
		})
	}
	wg.Wait()
	p, _ := s.AuthenticateAgent(g.Token)
	op, err := s.AgentExec(p, v.ID, ExecInput{Command: "printf '%s:%s' \"$PWD\" \"$RECONNECT_SETTING\""})
	if err != nil {
		t.Fatal(err)
	}
	op, err = s.AgentWaitOp(context.Background(), p, op.ID, 10*time.Second)
	if err != nil || op.State != model.OpCompleted {
		t.Fatalf("exec after reconnect: %+v, %v", op, err)
	}
	out, err := s.AgentOpOutput(p, op.ID, true)
	if err != nil || !strings.HasSuffix(out.Data, dir+":saved") {
		t.Fatalf("saved shell settings: %+v, %v", out, err)
	}
	done := make(chan struct{})
	s.work <- func() { close(done) }
	<-done
	audit, err := s.store.ListAudit(context.Background(), store.AuditFilter{SessionID: v.ID, Type: "session.reconnect"})
	if err != nil || len(audit) != 1 {
		t.Fatalf("reconnect audit count = %d, %v; want one dial", len(audit), err)
	}
}

func TestGrantAndLocalSettingsSurviveRestart(t *testing.T) {
	dir := t.TempDir()
	s := reconnectService(t, dir)
	v, g := reconnectGrant(t, s, dir)
	p, err := s.AuthenticateAgent(g.Token)
	if err != nil {
		t.Fatal(err)
	}
	count := filepath.Join(dir, "executions")
	op, err := s.AgentExec(p, v.ID, ExecInput{Command: "printf x >> '" + count + "'; read RECONNECT_WAIT"})
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		if data, _ := os.ReadFile(count); string(data) == "x" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("command did not start before shutdown")
		}
		time.Sleep(10 * time.Millisecond)
	}
	s.Shutdown(context.Background())
	if ended, _ := s.session(v.ID).Op(op.ID); ended.State != model.OpUnknown {
		t.Fatalf("interrupted command = %+v, want unknown", ended)
	}
	// A graceful shutdown must leave a resumable record, just like a crash.
	restarted := reconnectService(t, dir)
	listed, err := restarted.ListSessions(false)
	if err != nil || len(listed) != 1 || listed[0].State != model.SessionDisconnected || listed[0].ActiveGrants != 1 {
		t.Fatalf("restored sessions = %+v, %v", listed, err)
	}
	p, err = restarted.AuthenticateAgent(g.Token)
	if err != nil {
		t.Fatal(err)
	}
	me, err := restarted.AgentMe(p)
	if err != nil || me.Session.ID != v.ID || me.Session.Controller != model.ControlAgent || me.Session.Cols != 91 || me.Session.Rows != 27 || !me.Session.CreatedAt.Equal(v.CreatedAt) {
		t.Fatalf("restored info = %+v, %v", me, err)
	}
	sess := restarted.session(v.ID)
	if lc := sess.LocalConfig(); lc == nil || lc.Shell != "/bin/bash" || lc.Dir != dir || lc.Env["RECONNECT_SETTING"] != "saved" {
		t.Fatalf("restored local config = %+v", lc)
	}
	if data, err := os.ReadFile(count); err != nil || string(data) != "x" {
		t.Fatalf("command was replayed after restart: %q, %v", data, err)
	}
}

func TestReconnectPreservesHumanControlAndTermination(t *testing.T) {
	dir := t.TempDir()
	s := reconnectService(t, dir)
	v, g := reconnectGrant(t, s, dir)
	if _, err := s.SetController(v.ID, model.ControlHuman); err != nil {
		t.Fatal(err)
	}
	disconnectShell(t, s, v, g)
	p, _ := s.AuthenticateAgent(g.Token)
	if _, err := s.AgentExec(p, v.ID, ExecInput{Command: "echo forbidden"}); err == nil {
		t.Fatal("reconnect bypassed human control")
	} else {
		requireServiceCode(t, err, "human_in_control")
	}
	if _, err := s.TerminateSession(v.ID); err != nil {
		t.Fatal(err)
	}
	me, err := s.AgentMe(p)
	if err != nil || me.Grant.Status != "active" || me.Session.State != model.SessionTerminated {
		t.Fatalf("terminated session info = %+v, %v", me, err)
	}
	if _, err := s.AgentExec(p, v.ID, ExecInput{Command: "echo forbidden"}); err == nil {
		t.Fatal("agent revived a manually terminated session")
	}
	if _, err := s.Reconnect(v.ID, nil); err != nil {
		t.Fatal(err)
	}
	me, err = s.AgentMe(p)
	if err != nil || me.Session.State != model.SessionRunning || me.Session.Controller != model.ControlHuman || me.Grant.Status != "active" {
		t.Fatalf("human resumed session = %+v, %v", me, err)
	}
}

func TestInvalidGrantCannotReconnect(t *testing.T) {
	for _, status := range []string{"expired", "revoked", "capability"} {
		t.Run(status, func(t *testing.T) {
			dir := t.TempDir()
			s := reconnectService(t, dir)
			v, g := reconnectGrant(t, s, dir)
			p, _ := s.AuthenticateAgent(g.Token)
			disconnectShell(t, s, v, g)
			code := "grant_" + status
			switch status {
			case "expired":
				exp := time.Now().Add(-time.Second)
				g.Grant.ExpiresAt = &exp
				if err := s.store.UpdateGrant(g.Grant); err != nil {
					t.Fatal(err)
				}
			case "revoked":
				if _, err := s.RevokeGrant(g.Grant.ID); err != nil {
					t.Fatal(err)
				}
			case "capability":
				caps := []model.Capability{model.CapObserve}
				if _, err := s.UpdateGrant(g.Grant.ID, GrantUpdate{Capabilities: &caps}); err != nil {
					t.Fatal(err)
				}
				code = "capability_missing"
			}
			_, err := s.AgentExec(p, v.ID, ExecInput{Command: "echo forbidden"})
			requireServiceCode(t, err, code)
			if state := s.session(v.ID).State(); state != model.SessionDisconnected {
				t.Fatalf("invalid access changed session state to %s", state)
			}
		})
	}
}

func TestGrantExpiryBoundary(t *testing.T) {
	now := time.Now()
	if got := grantStatus(&model.Grant{ExpiresAt: &now}, now); got != "expired" {
		t.Fatalf("grant at expiry = %s", got)
	}
}
