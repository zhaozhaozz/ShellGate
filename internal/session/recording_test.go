package session

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/self/shellgate/internal/model"
)

func TestRecordingFiltersSensitiveContentAndKeepsRawInput(t *testing.T) {
	var inputs, output []byte
	s := New(Params{ID: "recorded", Limits: Limits{RingBytes: 4096}, Record: func(kind, source string, data []byte) error {
		if kind == "input" {
			inputs = append(inputs, data...)
		} else {
			output = append(output, data...)
		}
		return nil
	}})
	s.state, s.backend, s.gen, s.sawOutput, s.ready = model.SessionRunning, &unopenedBackend{}, 1, true, true
	if err := s.HumanInput([]byte("human-command\r")); err != nil {
		t.Fatal(err)
	}
	s.handleOutput(1, []byte("visible\x1b]6973;/work\x1f/home/me\x07\x1b]133;D;0\x07"))
	s.SetSensitive(true)
	if err := s.HumanInput([]byte("secret-input\r")); err != nil {
		t.Fatal(err)
	}
	s.handleOutput(1, []byte("secret-output"))
	s.SetSensitive(false)
	if err := s.SetController(model.ControlAgent); err != nil {
		t.Fatal(err)
	}
	s.SetMode(model.ModeInteractive, time.Minute, "human")
	if err := s.AgentInput("agent", []byte("raw-agent\r")); err != nil {
		t.Fatal(err)
	}
	s.SetMode(model.ModeCommand, 0, "human")
	_, err := s.Submit(model.Op{ID: "command", Kind: model.OpExec, Command: "agent-command", State: model.OpQueued, Decision: &model.Decision{Action: model.ActionAllow}})
	if err != nil {
		t.Fatal(err)
	}
	s.handleOutput(1, bytes.Repeat([]byte("overflow\n"), 2000))
	if !strings.Contains(string(inputs), "human-command") || !strings.Contains(string(inputs), "raw-agent") || !strings.Contains(string(inputs), "agent-command") {
		t.Fatalf("missing input: %q", inputs)
	}
	for _, data := range [][]byte{inputs, output} {
		if bytes.Contains(data, []byte("secret-")) || bytes.Contains(data, []byte("6973")) || bytes.Contains(data, []byte("133;D")) {
			t.Fatal("sensitive content or integration markers reached recording")
		}
	}
	if !bytes.Contains(output, []byte("visible")) || s.Ring().Start() == 0 {
		t.Fatal("recording did not survive bounded buffer overflow")
	}
}

func TestRecordingFailureIsVisibleAndRestorable(t *testing.T) {
	s := New(Params{ID: "failed", Record: func(string, string, []byte) error { return errors.New("disk full") }})
	s.Fail("unavailable")
	v := s.View()
	if v.RecordingError == "" {
		t.Fatal("archive failure was silent")
	}
	restored := New(Params{ID: v.ID, Restored: &v})
	if restored.View().RecordingError != v.RecordingError {
		t.Fatal("history warning was lost")
	}
}

// A process can exit while its terminal still has unread output. Closing the
// backend from Wait used to lose those bytes before the reader could save them.
type drainingBackend struct {
	waited, release, closed chan struct{}
	once                    sync.Once
}

func (b *drainingBackend) Read(p []byte) (int, error) {
	<-b.waited
	select {
	case <-b.release:
		return copy(p, []byte("final-output\r\n")), io.EOF
	case <-b.closed:
		return 0, io.EOF
	}
}
func (*drainingBackend) Write(p []byte) (int, error) { return len(p), nil }
func (*drainingBackend) Resize(int, int) error       { return nil }
func (*drainingBackend) Describe() string            { return "draining" }
func (b *drainingBackend) Wait() error               { close(b.waited); return nil }
func (b *drainingBackend) Close() error              { b.once.Do(func() { close(b.closed) }); return nil }

func TestRecordingDrainsFinalOutputBeforeClosingExitedShell(t *testing.T) {
	var output []byte
	s := New(Params{ID: "drain", Record: func(kind, source string, data []byte) error {
		if kind == "output" {
			output = append(output, data...)
		}
		return nil
	}})
	b := &drainingBackend{waited: make(chan struct{}), release: make(chan struct{}), closed: make(chan struct{})}
	if !s.Attach(b) {
		t.Fatal("attach failed")
	}
	defer s.Terminate()
	<-b.waited
	select {
	case <-b.closed:
		t.Fatal("backend closed before unread output was drained")
	case <-time.After(30 * time.Millisecond):
	}
	close(b.release)
	deadline := time.After(time.Second)
	for {
		wake := s.StateChanged()
		if s.State() == model.SessionDisconnected {
			break
		}
		select {
		case <-wake:
		case <-deadline:
			t.Fatal("exited shell did not disconnect")
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !bytes.Contains(output, []byte("final-output")) {
		t.Fatal("final terminal output was lost")
	}
}
